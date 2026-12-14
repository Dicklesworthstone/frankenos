//! Conservative DPOR conflict tracking and hostile copy-boundary fault
//! injection for LAB.02 (`fos-vh0`).
//!
//! Records `(object, incarnation, byte_interval, mode, ordering)` for every
//! simulated access, treats unknown aliases / atomic synchronization / timer
//! and external dependencies conservatively as conflicts, cross-checks reduced
//! vs exhaustive schedules at small bounds, and injects shared-memory mutations
//! precisely between validation and use to expose double-fetch defects.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use super::{CpuTrace, Stop};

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
    // The exclusive end of even a valid one-byte access may be 2^64.
    pub fn end(&self) -> u128 {
        u128::from(self.start) + u128::from(self.len)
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
    same_bytes(a, b) && (a.mode == AccessMode::Write || b.mode == AccessMode::Write)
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

/// Reads are compared in program order, independent of how the actors interleave.
#[derive(Clone, Debug, Default, Eq, Ord, PartialEq, PartialOrd)]
pub struct History {
    pub objects: BTreeMap<(u64, u64), Vec<u8>>,
    pub reads: [Vec<Vec<u8>>; 2],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExplorationComparison {
    pub exhaustive_schedules: Vec<Vec<usize>>,
    pub reduced_schedules: Vec<Vec<usize>>,
    pub exhaustive_outcomes: BTreeSet<History>,
    pub reduced_outcomes: BTreeSet<History>,
}

/// A dependence relation between two recorded accesses: `true` keeps both
/// orders. [`conflicts`] is the conservative one; a weaker relation is a
/// seeded defect that the comparison against full enumeration must expose.
pub type ConflictRelation = fn(&ConflictRecord, &ConflictRecord) -> bool;

impl ExplorationComparison {
    /// Outcomes full enumeration reaches that the reduced search lost.
    pub fn lost(&self) -> Vec<&History> {
        self.exhaustive_outcomes
            .difference(&self.reduced_outcomes)
            .collect()
    }
}

/// Compare two fixed streams of accesses at small bounds. The reduced search
/// does not consume the exhaustive schedules. Both execute the same byte model.
pub fn compare_exhaustive_vs_dpor(
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    initial_buf: &[u8],
) -> Result<ExplorationComparison, String> {
    compare_exhaustive_vs_reduction(actor0, actor1, initial_buf, conflicts)
}

/// [`compare_exhaustive_vs_dpor`] under an explicit dependence relation, so a
/// relation that calls dependent events independent can be shown to lose an
/// outcome (LAB.05, `fos-gbe`).
pub fn compare_exhaustive_vs_reduction(
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    initial_buf: &[u8],
    relation: ConflictRelation,
) -> Result<ExplorationComparison, String> {
    let programs = [actor0, actor1];
    validate(programs, initial_buf)?;
    let reduced_schedules = schedules(programs, Some(relation));
    let exhaustive_schedules = schedules(programs, None);
    Ok(ExplorationComparison {
        exhaustive_outcomes: outcomes(&exhaustive_schedules, programs, initial_buf),
        reduced_outcomes: outcomes(&reduced_schedules, programs, initial_buf),
        exhaustive_schedules,
        reduced_schedules,
    })
}

/// Bounded-preemption exploration checked against full enumeration
/// (LAB.05 §29.4, `fos-gbe`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BoundedComparison {
    pub bound: usize,
    pub schedules: Vec<Vec<usize>>,
    pub outcomes: BTreeSet<History>,
    pub exhaustive_schedules: Vec<Vec<usize>>,
    pub exhaustive_outcomes: BTreeSet<History>,
}

impl BoundedComparison {
    /// Outcomes full enumeration reaches that the bounded search did not.
    pub fn missing(&self) -> Vec<&History> {
        self.exhaustive_outcomes
            .difference(&self.outcomes)
            .collect()
    }
}

/// Forced context switches in a two-actor order. A switch counts only when the
/// actor that ran last still had a step left, so the first step and a switch
/// after an actor finishes are free. `None` for an order that names an actor
/// other than 0 or 1, or runs an actor past its length.
pub fn preemptions(order: &[usize], lens: [usize; 2]) -> Option<usize> {
    let mut done = [0usize; 2];
    let mut count = 0;
    let mut last: Option<usize> = None;
    for &actor in order {
        // `actor < 2` from here on, and so is every earlier `prev`.
        if *lens.get(actor)? <= done[actor] {
            return None;
        }
        if let Some(prev) = last
            && prev != actor
            && done[prev] < lens[prev]
        {
            count += 1;
        }
        done[actor] += 1;
        last = Some(actor);
    }
    Some(count)
}

/// Every interleaving of the two programs with at most `bound` preemptions.
/// The bounded search never reduces, so it keeps every order of dependent
/// events that fits the bound.
pub fn compare_bounded_preemptions(
    actor0: &[StepSpec],
    actor1: &[StepSpec],
    initial_buf: &[u8],
    bound: usize,
) -> Result<BoundedComparison, String> {
    let programs = [actor0, actor1];
    validate(programs, initial_buf)?;
    let bounded = bounded_schedules(programs.map(<[_]>::len), bound);
    let exhaustive_schedules = schedules(programs, None);
    Ok(BoundedComparison {
        bound,
        outcomes: outcomes(&bounded, programs, initial_buf),
        schedules: bounded,
        exhaustive_outcomes: outcomes(&exhaustive_schedules, programs, initial_buf),
        exhaustive_schedules,
    })
}

fn validate(programs: [&[StepSpec]; 2], initial_buf: &[u8]) -> Result<(), String> {
    for (actor, program) in programs.iter().enumerate() {
        for (index, spec) in program.iter().enumerate() {
            if spec.actor != actor
                || (spec.mode == AccessMode::Read && spec.write_byte.is_some())
                || (spec.mode == AccessMode::Write && spec.write_byte.is_none())
                || step_record(*spec, index).end() > initial_buf.len() as u128
            {
                return Err(format!("invalid access actor={actor} index={index}"));
            }
        }
    }
    Ok(())
}

fn outcomes(
    orders: &[Vec<usize>],
    programs: [&[StepSpec]; 2],
    initial_buf: &[u8],
) -> BTreeSet<History> {
    orders
        .iter()
        .map(|order| run_schedule(order, programs, initial_buf))
        .collect()
}

fn bounded_schedules(lens: [usize; 2], bound: usize) -> Vec<Vec<usize>> {
    let mut pending = vec![([0usize, 0], Vec::new(), 0usize)];
    let mut orders = Vec::new();
    while let Some((next, path, used)) = pending.pop() {
        if next == lens {
            orders.push(path);
            continue;
        }
        for actor in [1, 0] {
            if next[actor] == lens[actor] {
                continue;
            }
            let forced = path
                .last()
                .is_some_and(|&prev: &usize| prev != actor && next[prev] < lens[prev]);
            let cost = used + usize::from(forced);
            if cost > bound {
                continue;
            }
            let mut advanced = next;
            advanced[actor] += 1;
            let mut extended = path.clone();
            extended.push(actor);
            pending.push((advanced, extended, cost));
        }
    }
    orders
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

// Two fixed actors only. Visit 0 first. After choosing 1, suppress an
// independent adjacent 0: the 01 branch already covers that prefix. Every
// such swap decreases the word and two 10 swaps cannot overlap, so the
// remaining words are unique representatives. Data-dependent programs must
// supply their actual accesses, never predict a read from its final value.
fn schedules(programs: [&[StepSpec]; 2], reduce: Option<ConflictRelation>) -> Vec<Vec<usize>> {
    let mut pending = vec![([0, 0], Vec::new())];
    let mut orders = Vec::new();
    while let Some((next, path)) = pending.pop() {
        if next == programs.map(<[_]>::len) {
            orders.push(path);
            continue;
        }
        for actor in [1, 0] {
            let Some(&spec) = programs[actor].get(next[actor]) else {
                continue;
            };
            if let Some(relation) = reduce
                && actor == 0
                && path.last() == Some(&1)
            {
                let prev = programs[1][next[1] - 1];
                if !relation(
                    &step_record(prev, path.len() - 1),
                    &step_record(spec, path.len()),
                ) {
                    continue;
                }
            }
            let mut advanced = next;
            advanced[actor] += 1;
            let mut extended = path.clone();
            extended.push(actor);
            pending.push((advanced, extended));
        }
    }
    orders
}

fn run_schedule(order: &[usize], programs: [&[StepSpec]; 2], initial: &[u8]) -> History {
    let mut history = History::default();
    let mut next = [0, 0];
    for &actor in order {
        let spec = programs[actor][next[actor]];
        next[actor] += 1;
        let buf = history
            .objects
            .entry((spec.object, spec.incarnation))
            .or_insert_with(|| initial.to_vec());
        // Both endpoints were checked against the actual buffer before search.
        let start = spec.start as usize;
        let bytes = &mut buf[start..start + spec.len as usize];
        if let Some(byte) = spec.write_byte {
            bytes.fill(byte);
        } else if spec.mode == AccessMode::Read {
            history.reads[actor].push(bytes.to_vec());
        }
    }
    history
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
    Truncated { available: usize },
    Interrupted(Stop),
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
        self.write_slice(plan.target_offset, &plan.replacement_bytes);
    }

    fn write_slice(&mut self, offset: usize, bytes: &[u8]) {
        let start = offset.min(self.bytes.len());
        let end = start.saturating_add(bytes.len()).min(self.bytes.len());
        self.bytes[start..end].copy_from_slice(&bytes[..end - start]);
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

fn header_len(bytes: &[u8]) -> Result<usize, CopyViolation> {
    let header = bytes.first_chunk::<4>().ok_or(CopyViolation::Truncated {
        available: bytes.len(),
    })?;
    Ok(u32::from_le_bytes(*header) as usize)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Subject {
    DoubleFetch,
    Snapshot,
}

// Both the inline fault plan and the vCPU driver execute this copy. Only the
// source of scheduling decisions differs. No shared borrow survives a read.
fn copy_from(
    subject: Subject,
    max_len: usize,
    mut read: impl FnMut(usize, usize) -> Result<Vec<u8>, CopyViolation>,
) -> Result<Vec<u8>, CopyViolation> {
    let size = match subject {
        Subject::DoubleFetch => 4,
        Subject::Snapshot => max_len.saturating_add(4),
    };
    let first = read(0, size)?;
    let validated = header_len(&first)?;
    if validated > max_len {
        return Err(CopyViolation::LengthExceedsBound {
            observed_len: validated,
            max_len,
        });
    }
    match subject {
        Subject::DoubleFetch => {
            // Deliberate negative control. The second length can break the
            // simulated bound, but never the Rust slice boundary.
            let len = header_len(&read(0, 4)?)?;
            let bytes = read(4, len)?;
            if bytes.len() != len {
                return Err(CopyViolation::Truncated {
                    available: bytes.len(),
                });
            }
            Ok(bytes)
        }
        Subject::Snapshot => {
            first[4..]
                .get(..validated)
                .map(<[u8]>::to_vec)
                .ok_or(CopyViolation::Truncated {
                    available: first.len() - 4,
                })
        }
    }
}

/// Defective copy subject: it validates the shared length, then fetches the
/// length again from shared memory and copies that many bytes.
pub fn copy_double_fetch(
    shared: &mut SharedUserBuffer,
    max_len: usize,
) -> Result<Vec<u8>, CopyViolation> {
    copy_from(Subject::DoubleFetch, max_len, |start, len| {
        shared.yield_point();
        Ok(shared.read_slice(start, len))
    })
}

/// Repaired copy subject: one bounded snapshot, then validation and parsing
/// strictly from the private copy.
pub fn copy_snapshot_once(
    shared: &mut SharedUserBuffer,
    max_len: usize,
) -> Result<Vec<u8>, CopyViolation> {
    let payload = copy_from(Subject::Snapshot, max_len, |start, len| {
        shared.yield_point();
        Ok(shared.read_slice(start, len))
    })?;
    shared.yield_point();
    Ok(payload)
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
    (a.object, a.incarnation) == (b.object, b.incarnation)
        && a.len != 0
        && b.len != 0
        && u128::from(a.start) < b.end()
        && u128::from(b.start) < a.end()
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

/// Run every writer placement on fresh cooperative vCPUs.
pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    copy_corpus(tree, None).map(crate::simulated)
}

pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    copy_corpus(tree, Some(record)).map(drop)
}

const LIMIT: usize = 8;
const REPLACEMENT: u8 = 32;

fn fixture() -> Vec<u8> {
    let mut bytes = vec![0; 4 + usize::from(REPLACEMENT)];
    bytes[..4].copy_from_slice(&4u32.to_le_bytes());
    bytes[4..8].copy_from_slice(b"good");
    bytes
}

// Re-execute just the recorded conflicting accesses from the original bytes.
// Comparing final storage would miss the defect: the writer always wins there.
fn replay_witness(witness: DoubleFetch) -> Result<(), String> {
    let [first, store, last] = witness.schedule().map(|access| StepSpec {
        actor: access.actor,
        object: access.object,
        incarnation: access.incarnation,
        start: access.start,
        len: access.len,
        mode: access.mode,
        ordering: access.ordering,
        write_byte: (access.mode == AccessMode::Write).then_some(REPLACEMENT),
    });
    let reads = [first, last];
    let writes = [store];
    let initial = fixture();
    let comparison = compare_exhaustive_vs_dpor(&reads, &writes, &initial)?;
    let order = [first.actor, store.actor, last.actor];
    if comparison.reduced_schedules.len() != 3
        || !comparison.reduced_schedules.iter().any(|s| s == &order)
        || comparison.reduced_outcomes.len() != 3
        || comparison.reduced_outcomes != comparison.exhaustive_outcomes
    {
        return Err("lost conflicting header order".into());
    }
    let history = run_schedule(&order, [&reads, &writes], &initial);
    if history.reads[0] != [[4, 0, 0, 0], [REPLACEMENT, 0, 0, 0]] {
        return Err("minimal witness did not reproduce the changed length".into());
    }
    Ok(())
}

fn copy_case(
    trace: &mut CpuTrace<'_>,
    subject: Subject,
    seed: u64,
    placement: usize,
    reader_turns: usize,
) -> Result<usize, String> {
    // An early write ends the reader at validation. Successful readers have
    // one turn per read and a final publication turn.
    let mut order = vec![0; if placement == 0 { 1 } else { reader_turns }];
    order.insert(placement, 1);
    let case = format!("{subject:?} seed={seed} writer={placement}");
    let shared = Mutex::new(SharedUserBuffer::new(9, 1, fixture(), None));
    let published = Mutex::new(None);
    trace.run(&case, 2, &order, |cpu| {
        let lock = || shared.lock().map_err(|_| Stop::Disconnected);
        if cpu.id() == 1 {
            lock()?.write_slice(0, &[REPLACEMENT]);
            return Ok(());
        }
        let mut first = true;
        let result = copy_from(subject, LIMIT, |offset, len| {
            if !first {
                cpu.yield_now().map_err(CopyViolation::Interrupted)?;
            }
            first = false;
            Ok(lock()
                .map_err(CopyViolation::Interrupted)?
                .read_slice(offset, len))
        });
        if let Err(CopyViolation::Interrupted(stop)) = result {
            return Err(stop);
        }
        if result.is_ok() {
            cpu.yield_now()?;
        }
        *published.lock().map_err(|_| Stop::Disconnected)? = Some(result);
        Ok(())
    })?;
    let shared = shared.into_inner().map_err(|_| "poisoned copy input")?;
    let result = published
        .into_inner()
        .map_err(|_| "poisoned copy result")?
        .ok_or("missing copy result")?;
    let broken = subject == Subject::DoubleFetch && placement == 1;
    let expected = if placement == 0 {
        Err(CopyViolation::LengthExceedsBound {
            observed_len: 32,
            max_len: LIMIT,
        })
    } else if broken {
        Ok(fixture()[4..].to_vec())
    } else {
        Ok(b"good".to_vec())
    };
    if result != expected {
        return Err(format!(
            "{case} expected {:?} observed {:?}",
            expected.as_ref().map(Vec::len),
            result.as_ref().map(Vec::len)
        ));
    }
    let accesses = shared.trace();
    for access in accesses {
        trace.emit(format!(
            "access={} cpu={} object={} incarnation={} start={} len={} {:?} {:?}",
            access.step,
            access.actor,
            access.object,
            access.incarnation,
            access.start,
            access.len,
            access.mode,
            access.ordering,
        ))?;
    }
    let witness = find_double_fetch(accesses);
    if witness.is_some() != broken {
        return Err(format!(
            "{case} expected double-fetch={broken} observed={witness:?}"
        ));
    }
    if let Some(witness) = witness {
        replay_witness(witness)?;
        let [a, b, c] = witness.schedule().map(|record| record.step);
        trace.emit(format!("double-fetch steps={a},{b},{c} reproduced=true"))?;
    }
    trace.emit(format!("result={:?}", result.as_ref().map(Vec::len)))?;
    Ok(accesses.len())
}

fn copy_corpus(tree: &str, record: Option<&str>) -> Result<String, String> {
    crate::validate_tree(tree)?;
    let mut trace = CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!(
        "copy-v1 Simulated tree={tree} initial=4 limit={LIMIT} replacement={REPLACEMENT}"
    ))?;
    let mut accesses = 0;
    for (subject, turns) in [(Subject::DoubleFetch, 4), (Subject::Snapshot, 2)] {
        let mut covered = BTreeSet::new();
        for seed in 0..64 {
            let mut state = seed;
            let placement = (super::draw(&mut state) % (turns as u64 + 1)) as usize;
            if covered.insert(placement) {
                accesses += copy_case(&mut trace, subject, seed, placement, turns)?;
            }
        }
        if covered.len() != turns + 1 {
            return Err(format!("incomplete writer placements for {subject:?}"));
        }
    }
    if (trace.cases, trace.turns, accesses) != (8, 30, 24) {
        return Err("incomplete shared copy corpus".into());
    }
    trace.emit(format!(
        "end cases={} turns={} accesses={accesses}",
        trace.cases, trace.turns
    ))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!("copy replay diverged at line {}", trace.line + 1));
    }
    Ok(trace.output)
}
