//! Conservative DPOR conflict tracking and hostile copy-boundary fault
//! injection for LAB.02 (`fos-vh0`).
//!
//! Records `(object, incarnation, byte_interval, mode, ordering)` for every
//! simulated access, treats unknown aliases / atomic synchronization / timer
//! and external dependencies conservatively as conflicts, cross-checks reduced
//! vs exhaustive schedules at small bounds, and injects shared-memory mutations
//! precisely between validation and use to expose double-fetch defects.
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AccessMode {
    Read,
    Write,
    AtomicSync,
    UnknownAlias,
    TimerOrExternal,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum OrderingKind {
    Relaxed,
    Acquire,
    Release,
    AcqRel,
    SeqCst,
}

/// Conservative DPOR conflict range emitted at every memory/object access.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ConflictRecord {
    pub step: usize,
    pub actor: usize,
    pub object: u64,
    pub incarnation: u64,
    pub start: u64,
    pub len: u64,
    pub mode: AccessMode,
    pub ordering: OrderingKind,
}

impl ConflictRecord {
    pub fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// Conservative conflict predicate for DPOR.
///
/// - Same actor steps never commute past each other (program order).
/// - Unknown aliases, atomic syncs, and timer/external edges always conflict.
/// - Different `(object, incarnation)` pairs do not conflict.
/// - Disjoint byte intervals `[start, end)` do not conflict.
/// - Overlapping `Read` vs `Read` commutes (admits reduction); any `Write`
///   against an overlapping `Read` or `Write` conflicts (retains both orders).
pub fn conflicts(a: &ConflictRecord, b: &ConflictRecord) -> bool {
    if a.actor == b.actor {
        return true;
    }
    if matches!(
        a.mode,
        AccessMode::UnknownAlias | AccessMode::AtomicSync | AccessMode::TimerOrExternal
    ) || matches!(
        b.mode,
        AccessMode::UnknownAlias | AccessMode::AtomicSync | AccessMode::TimerOrExternal
    ) {
        return true;
    }
    if a.object != b.object || a.incarnation != b.incarnation {
        return false;
    }
    let overlaps = a.start < b.end() && b.start < a.end();
    if !overlaps {
        return false;
    }
    matches!(a.mode, AccessMode::Write) || matches!(b.mode, AccessMode::Write)
}

/// One step in a bounded two-actor program used to cross-check exhaustive vs
/// DPOR-reduced schedule sets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StepSpec {
    pub actor: usize,
    pub object: u64,
    pub incarnation: u64,
    pub start: u64,
    pub len: u64,
    pub mode: AccessMode,
    pub ordering: OrderingKind,
    pub write_byte: Option<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExplorationComparison {
    pub exhaustive_schedules: Vec<Vec<usize>>,
    pub reduced_schedules: Vec<Vec<usize>>,
    pub exhaustive_outcomes: BTreeSet<Vec<u8>>,
    pub reduced_outcomes: BTreeSet<Vec<u8>>,
}

/// Execute a 2-actor bounded program exhaustively, then keep one representative
/// per Mazurkiewicz trace class (adjacent non-conflicting steps commute). This
/// is the small-bound oracle a DPOR search must match: it enumerates every
/// history first, so it is not itself a DPOR search. Returns both schedule
/// lists and all reachable final byte states for cross-checking.
pub fn compare_exhaustive_vs_dpor(
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    initial_buf: &[u8],
) -> ExplorationComparison {
    let mut exhaustive_schedules = Vec::new();
    let mut exhaustive_outcomes = BTreeSet::new();
    enumerate_all(
        actor0,
        actor1,
        0,
        0,
        Vec::new(),
        initial_buf.to_vec(),
        &mut exhaustive_schedules,
        &mut exhaustive_outcomes,
    );

    let mut reduced_schedules = Vec::new();
    let mut reduced_outcomes = BTreeSet::new();
    let mut canonical_seen = BTreeSet::new();

    for sched in &exhaustive_schedules {
        let canonical = canonicalize_mazurkiewicz(sched, actor0, actor1);
        if canonical_seen.insert(canonical) {
            let final_buf = run_schedule(sched, actor0, actor1, initial_buf);
            reduced_outcomes.insert(final_buf);
            reduced_schedules.push(sched.clone());
        }
    }

    ExplorationComparison {
        exhaustive_schedules,
        reduced_schedules,
        exhaustive_outcomes,
        reduced_outcomes,
    }
}

fn step_record(spec: StepSpec, step: usize) -> ConflictRecord {
    ConflictRecord {
        step,
        actor: spec.actor,
        object: spec.object,
        incarnation: spec.incarnation,
        start: spec.start,
        len: spec.len,
        mode: spec.mode,
        ordering: spec.ordering,
    }
}

/// Compute the lexicographically minimal equivalent schedule under Mazurkiewicz
/// trace equivalence (adjacent non-conflicting steps commute).
fn canonicalize_mazurkiewicz(
    sched: &[usize],
    actor0: &[StepSpec],
    actor1: &[StepSpec],
) -> Vec<usize> {
    let mut cur = sched.to_vec();
    let mut changed = true;
    while changed {
        changed = false;
        let mut p0 = 0usize;
        let mut p1 = 0usize;
        let mut specs = Vec::with_capacity(cur.len());
        for &a in &cur {
            if a == 0 {
                specs.push(actor0[p0]);
                p0 += 1;
            } else {
                specs.push(actor1[p1]);
                p1 += 1;
            }
        }
        for i in 0..cur.len().saturating_sub(1) {
            if cur[i] > cur[i + 1] {
                let ra = step_record(specs[i], i);
                let rb = step_record(specs[i + 1], i + 1);
                if !conflicts(&ra, &rb) {
                    cur.swap(i, i + 1);
                    changed = true;
                    break;
                }
            }
        }
    }
    cur
}

fn apply_step(spec: StepSpec, buf: &mut [u8]) {
    if let Some(byte) = spec.write_byte {
        let len = buf.len();
        let start = (spec.start as usize).min(len);
        let end = (spec.start.saturating_add(spec.len) as usize).min(len);
        for slot in &mut buf[start..end] {
            *slot = byte;
        }
    }
}

fn run_schedule(
    sched: &[usize],
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    initial_buf: &[u8],
) -> Vec<u8> {
    let mut buf = initial_buf.to_vec();
    let mut p0 = 0usize;
    let mut p1 = 0usize;
    for &a in sched {
        if a == 0 {
            apply_step(actor0[p0], &mut buf);
            p0 += 1;
        } else {
            apply_step(actor1[p1], &mut buf);
            p1 += 1;
        }
    }
    buf
}

#[allow(clippy::too_many_arguments)]
fn enumerate_all(
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    i0: usize,
    i1: usize,
    path: Vec<usize>,
    buf: Vec<u8>,
    schedules: &mut Vec<Vec<usize>>,
    outcomes: &mut BTreeSet<Vec<u8>>,
) {
    if i0 == actor0.len() && i1 == actor1.len() {
        schedules.push(path);
        outcomes.insert(buf);
        return;
    }
    if i0 < actor0.len() {
        let mut next_path = path.clone();
        next_path.push(0);
        let mut next_buf = buf.clone();
        apply_step(actor0[i0], &mut next_buf);
        enumerate_all(
            actor0,
            actor1,
            i0 + 1,
            i1,
            next_path,
            next_buf,
            schedules,
            outcomes,
        );
    }
    if i1 < actor1.len() {
        let mut next_path = path;
        next_path.push(1);
        let mut next_buf = buf;
        apply_step(actor1[i1], &mut next_buf);
        enumerate_all(
            actor0,
            actor1,
            i0,
            i1 + 1,
            next_path,
            next_buf,
            schedules,
            outcomes,
        );
    }
}

/// Fault plan applying one hostile user-memory or shared-ring write when the
/// copy subject reaches yield point `at_yield`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CopyFaultPlan {
    pub at_yield: usize,
    pub target_offset: usize,
    pub replacement_bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CopyViolation {
    LengthExceedsBound { observed_len: usize, max_len: usize },
}

/// Simulated shared user buffer with copy-boundary fault injection and conflict logging.
pub struct SharedUserBuffer {
    object_id: u64,
    incarnation: u64,
    bytes: Vec<u8>,
    yields: usize,
    fault: Option<CopyFaultPlan>,
    trace: Vec<ConflictRecord>,
}

impl SharedUserBuffer {
    pub fn new(
        object_id: u64,
        incarnation: u64,
        bytes: Vec<u8>,
        fault: Option<CopyFaultPlan>,
    ) -> Self {
        Self {
            object_id,
            incarnation,
            bytes,
            yields: 0,
            fault,
            trace: Vec::new(),
        }
    }

    fn record(&mut self, actor: usize, start: usize, len: usize, mode: AccessMode) {
        let ordering = match mode {
            AccessMode::Write => OrderingKind::Release,
            _ => OrderingKind::Acquire,
        };
        self.trace.push(ConflictRecord {
            step: self.trace.len(),
            actor,
            object: self.object_id,
            incarnation: self.incarnation,
            start: start as u64,
            len: len as u64,
            mode,
            ordering,
        });
    }

    /// A point where the subject gives up the CPU. The hostile writer (actor 1)
    /// may run here, and only here.
    pub fn yield_point(&mut self) {
        let at = self.yields;
        self.yields += 1;
        let Some(plan) = self.fault.take_if(|plan| plan.at_yield == at) else {
            return;
        };
        let start = plan.target_offset.min(self.bytes.len());
        let end = (start + plan.replacement_bytes.len()).min(self.bytes.len());
        self.bytes[start..end].copy_from_slice(&plan.replacement_bytes[..end - start]);
        self.record(1, start, end - start, AccessMode::Write);
    }

    pub fn read_slice(&mut self, offset: usize, len: usize) -> Vec<u8> {
        let start = offset.min(self.bytes.len());
        let end = offset.saturating_add(len).min(self.bytes.len());
        let out = self.bytes[start..end].to_vec();
        self.record(0, start, out.len(), AccessMode::Read);
        out
    }

    pub fn trace(&self) -> &[ConflictRecord] {
        &self.trace
    }
}

fn header_len(bytes: &[u8]) -> usize {
    let mut word = [0; 4];
    let n = bytes.len().min(4);
    word[..n].copy_from_slice(&bytes[..n]);
    u32::from_le_bytes(word) as usize
}

/// Defective copy subject: it validates the shared length, then fetches the
/// length again from shared memory and copies that many bytes.
pub fn copy_double_fetch(
    shared: &mut SharedUserBuffer,
    max_len: usize,
) -> Result<Vec<u8>, CopyViolation> {
    shared.yield_point();
    let validated = header_len(&shared.read_slice(0, 4));
    if validated > max_len {
        return Err(CopyViolation::LengthExceedsBound {
            observed_len: validated,
            max_len,
        });
    }
    shared.yield_point();
    let len = header_len(&shared.read_slice(0, 4));
    shared.yield_point();
    Ok(shared.read_slice(4, len))
}

/// Repaired copy subject: one bounded snapshot, then validation and parsing
/// strictly from the private copy.
pub fn copy_snapshot_once(
    shared: &mut SharedUserBuffer,
    max_len: usize,
) -> Result<Vec<u8>, CopyViolation> {
    shared.yield_point();
    let snapshot = shared.read_slice(0, 4 + max_len);
    let len = header_len(&snapshot);
    if len > max_len || 4 + len > snapshot.len() {
        return Err(CopyViolation::LengthExceedsBound {
            observed_len: len,
            max_len,
        });
    }
    shared.yield_point();
    Ok(snapshot[4..4 + len].to_vec())
}

/// A double fetch found in a conflict trace: the validating actor read some
/// bytes, another actor overwrote them, and the validating actor read them again.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DoubleFetch {
    pub validation: ConflictRecord,
    pub mutation: ConflictRecord,
    pub refetch: ConflictRecord,
}

impl DoubleFetch {
    /// The minimized schedule: only the three conflicting accesses.
    pub fn schedule(&self) -> [ConflictRecord; 3] {
        [self.validation, self.mutation, self.refetch]
    }
}

fn same_bytes(a: &ConflictRecord, b: &ConflictRecord) -> bool {
    (a.object, a.incarnation) == (b.object, b.incarnation) && a.start < b.end() && b.start < a.end()
}

/// Independent checker over a recorded trace. It knows nothing of the subject.
pub fn find_double_fetch(trace: &[ConflictRecord]) -> Option<DoubleFetch> {
    trace.iter().enumerate().find_map(|(i, validation)| {
        (validation.mode == AccessMode::Read).then_some(())?;
        trace
            .iter()
            .enumerate()
            .skip(i + 1)
            .find_map(|(j, mutation)| {
                let foreign =
                    mutation.actor != validation.actor && mutation.mode == AccessMode::Write;
                (foreign && same_bytes(validation, mutation)).then_some(())?;
                let refetch = trace[j + 1..].iter().find(|r| {
                    r.actor == validation.actor
                        && r.mode == AccessMode::Read
                        && same_bytes(r, validation)
                        && same_bytes(r, mutation)
                })?;
                Some(DoubleFetch {
                    validation: *validation,
                    mutation: *mutation,
                    refetch: *refetch,
                })
            })
    })
}
