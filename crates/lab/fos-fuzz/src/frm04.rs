//! `FRM.04` G1 (`fos-gmu0o.8`) real `fos-frame-mm` + `fos-frame-sync` + `fos-lab`
//! multi-CPU verification engine.
//!
//! Replaces the Python sets/dicts toy model with direct calls into the real
//! `fos_frame_mm::BootFrames` allocator and `fos_frame_sync::IrqSpinLock`:
//! 1. Complete symmetry-reduced BFS exploration of the small case (4 frames, 2 CPUs,
//!    every order of allocate, free, map, unmap, quarantine, and retire, quotiented
//!    by frame-interchangeability `S_4`).
//! 2. Multi-CPU `fos-lab` seeded campaign over larger pools including RAM strictly
//!    above 512 MiB and overflow extents above 2 GiB, recording real locked cost.
//! 3. Four real seeded allocator faults (`ReturnFrameTwice`, `SkipLock`,
//!    `ReuseQuarantined`, `UnmaskedIrqWhileHeld`) proved caught by the oracle.
//! 4. The lock on a crowded host, which leaves virtual processors standing in
//!    the middle of their wait or while they hold it (`fos-ay93u`).
//! 5. The kernel's heap, which takes blocks of pages from the pool and gives
//!    them back while several processors use it (`fos-7pojb`).
#![forbid(unsafe_code)]

use std::alloc::Layout;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use fos_frame_api::mm::{HEAP_BLOCK_PAGES, HeapBlock, HeapBudget, HeapHome, KernelHeap};
use fos_frame_mm::{
    AllocFault, BootFrames, FrameError, FrameId, FreeOutcome, HIGH_RAM_THRESHOLD, PAGE,
};
use fos_frame_sync::{
    AllocBudget, AtomicIrqMask, CpuLockState, IrqMask, IrqSpinLock, IrqSpinMutex, IrqSpinStats,
    LockClass, NoopYield, SyncError, UnmaskedFaultIrq, YieldHook,
};
use fos_lab::cpu::{self, Cpu, ScheduleMode, Stop};

const SMALL_FRAMES: usize = 4;
const SMALL_CPUS: usize = 2;
pub const DEFAULT_EXHAUSTIVE_DEPTH: usize = 12;
pub const DEFAULT_SEEDS: u64 = 64;
pub const DEFAULT_OPS_PER_SEED: usize = 128;

/// Cooperative `YieldHook` wired to a `fos-lab` virtual CPU.
pub(crate) struct LabYield<'a> {
    cpu: RefCell<&'a mut Cpu>,
    stop: Cell<Option<Stop>>,
}

impl<'a> LabYield<'a> {
    pub(crate) fn new(cpu: &'a mut Cpu) -> Self {
        Self {
            cpu: RefCell::new(cpu),
            stop: Cell::new(None),
        }
    }

    fn id(&self) -> usize {
        self.cpu.borrow().id()
    }

    pub(crate) fn finish(&self) -> Result<(), Stop> {
        self.stop.get().map_or(Ok(()), Err)
    }

    /// The host runs something else on this processor for `ticks`.
    fn nap(&self, ticks: u64) {
        if self.stop.get().is_none() {
            let mut cpu = self.cpu.borrow_mut();
            let until = cpu.tick().saturating_add(ticks);
            if let Err(stop) = cpu.sleep_until(until) {
                self.stop.set(Some(stop));
            }
        }
    }
}

impl YieldHook for LabYield<'_> {
    fn yield_at(&self, point: &'static str) {
        if self.stop.get().is_none() {
            let res = if point == "irq_spin_wait" {
                self.cpu.borrow_mut().spin_yield()
            } else {
                self.cpu.borrow_mut().yield_now()
            };
            if let Err(stop) = res {
                self.stop.set(Some(stop));
            }
        }
    }
}

#[inline]
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

// ---------------------------------------------------------------------------
// 1. Exhaustive Symmetry-Reduced Small Case (4 Frames, 2 CPUs)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum FrameRole {
    Free,
    OwnedUnmapped(u8),
    OwnedMapped(u8),
    Quarantined,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SmallOp {
    Alloc(u8),
    Map(u8, usize),
    Unmap(u8, usize),
    Quarantine(u8, usize),
    Free(u8, usize),
    Retire(u8, usize),
}

#[derive(Clone, Debug)]
struct ConcreteNode {
    roles: [FrameRole; SMALL_FRAMES],
    ids: [Option<FrameId>; SMALL_FRAMES],
    depth: usize,
    path: Vec<SmallOp>,
}

impl ConcreteNode {
    fn initial() -> Self {
        Self {
            roles: [FrameRole::Free; SMALL_FRAMES],
            ids: [None; SMALL_FRAMES],
            depth: 0,
            path: Vec::new(),
        }
    }

    fn canonical(&self) -> [FrameRole; SMALL_FRAMES] {
        let mut key = self.roles;
        key.sort();
        key
    }

    fn count_role(&self, pred: impl Fn(FrameRole) -> bool) -> usize {
        self.roles.iter().copied().filter(|&r| pred(r)).count()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExhaustiveReport {
    pub frames: usize,
    pub cpus: usize,
    pub max_depth: usize,
    pub distinct_states: usize,
    pub transitions_checked: usize,
    pub max_depth_reached: usize,
    pub complete_closure: bool,
    pub drained_states_verified: usize,
    pub leaks: usize,
    pub double_frees: usize,
    pub shared_frames: usize,
    pub quarantine_reuses: usize,
    pub lock_acquires: u64,
    pub first_divergence: Option<String>,
}

impl ExhaustiveReport {
    pub fn passed(&self) -> bool {
        self.distinct_states > 0
            && self.transitions_checked > 0
            && self.leaks == 0
            && self.double_frees == 0
            && self.shared_frames == 0
            && self.quarantine_reuses == 0
            && self.drained_states_verified == self.distinct_states
            && self.first_divergence.is_none()
    }
}

fn apply_small_op(
    pool: &BootFrames,
    node: &ConcreteNode,
    op: SmallOp,
    masks: &[AtomicIrqMask; SMALL_CPUS],
) -> Result<ConcreteNode, String> {
    let mut next = node.clone();
    next.depth += 1;
    next.path.push(op);

    match op {
        SmallOp::Alloc(cpu) => {
            let mask = &masks[usize::from(cpu)];
            let free_before = node.count_role(|r| r == FrameRole::Free);
            match pool.alloc_id(usize::from(cpu), mask, &NoopYield) {
                Ok(id) => {
                    if free_before == 0 {
                        return Err(format!("allocated {id:?} when 0 frames free"));
                    }
                    if id.index >= SMALL_FRAMES {
                        return Err(format!("frame index out of bounds: {id:?}"));
                    }
                    match next.roles[id.index] {
                        FrameRole::Free => {}
                        FrameRole::Quarantined => {
                            return Err(format!("quarantined frame reused: {id:?}"));
                        }
                        other => {
                            return Err(format!(
                                "shared/already-owned frame allocated: {id:?} was {other:?}"
                            ));
                        }
                    }
                    next.roles[id.index] = FrameRole::OwnedUnmapped(cpu);
                    next.ids[id.index] = Some(id);
                }
                Err(FrameError::OutOfMemory) => {
                    if free_before > 0 {
                        return Err(format!("OOM with {free_before} frames still free"));
                    }
                }
                Err(err) => return Err(format!("unexpected alloc error: {err:?}")),
            }
        }
        SmallOp::Map(cpu, slot) => {
            let mask = &masks[usize::from(cpu)];
            let id = next.ids[slot].ok_or_else(|| format!("missing id at slot {slot}"))?;
            pool.map_id(id, usize::from(cpu), mask, &NoopYield)
                .map_err(|e| format!("map_id failed on {id:?}: {e:?}"))?;
            // Negative boundary: mapping an already-mapped frame must fail.
            if pool.map_id(id, usize::from(cpu), mask, &NoopYield) != Err(FrameError::AlreadyMapped)
            {
                return Err(format!("double map_id not refused on {id:?}"));
            }
            next.roles[slot] = FrameRole::OwnedMapped(cpu);
        }
        SmallOp::Unmap(cpu, slot) => {
            let mask = &masks[usize::from(cpu)];
            let id = next.ids[slot].ok_or_else(|| format!("missing id at slot {slot}"))?;
            pool.unmap_id(id, usize::from(cpu), mask, &NoopYield)
                .map_err(|e| format!("unmap_id failed on {id:?}: {e:?}"))?;
            if pool.unmap_id(id, usize::from(cpu), mask, &NoopYield) != Err(FrameError::NotMapped) {
                return Err(format!("double unmap_id not refused on {id:?}"));
            }
            next.roles[slot] = FrameRole::OwnedUnmapped(cpu);
        }
        SmallOp::Quarantine(cpu, slot) => {
            let mask = &masks[usize::from(cpu)];
            let id = next.ids[slot].ok_or_else(|| format!("missing id at slot {slot}"))?;
            pool.quarantine_id(id, usize::from(cpu), mask, &NoopYield)
                .map_err(|e| format!("quarantine_id failed on {id:?}: {e:?}"))?;
            if pool.quarantine_id(id, usize::from(cpu), mask, &NoopYield)
                != Err(FrameError::AlreadyQuarantined)
            {
                return Err(format!("double quarantine_id not refused on {id:?}"));
            }
            next.roles[slot] = FrameRole::Quarantined;
        }
        SmallOp::Free(cpu, slot) => {
            let mask = &masks[usize::from(cpu)];
            let id = next.ids[slot].ok_or_else(|| format!("missing id at slot {slot}"))?;
            let was_mapped = matches!(next.roles[slot], FrameRole::OwnedMapped(_));
            let outcome = pool
                .free_id(id, usize::from(cpu), mask, &NoopYield)
                .map_err(|e| format!("free_id failed on {id:?}: {e:?}"))?;
            match (was_mapped, outcome) {
                (false, FreeOutcome::Freed) => {
                    next.roles[slot] = FrameRole::Free;
                    next.ids[slot] = None;
                }
                (true, FreeOutcome::Quarantined) => {
                    next.roles[slot] = FrameRole::Quarantined;
                }
                _ => {
                    return Err(format!(
                        "wrong free outcome on {id:?}: was_mapped={was_mapped}, got={outcome:?}"
                    ));
                }
            }
            // Immediate double-free check on the just-freed or just-quarantined frame.
            if pool.free_id(id, usize::from(cpu), mask, &NoopYield) != Err(FrameError::DoubleFree) {
                return Err(format!("double free was NOT refused on {id:?}"));
            }
        }
        SmallOp::Retire(cpu, slot) => {
            let mask = &masks[usize::from(cpu)];
            let id = next.ids[slot].ok_or_else(|| format!("missing id at slot {slot}"))?;
            pool.retire_quarantined_id(id, usize::from(cpu), mask, &NoopYield)
                .map_err(|e| format!("retire_quarantined_id failed on {id:?}: {e:?}"))?;
            if pool.retire_quarantined_id(id, usize::from(cpu), mask, &NoopYield)
                != Err(FrameError::NotQuarantined)
            {
                return Err(format!(
                    "double retire_quarantined_id not refused on {id:?}"
                ));
            }
            next.roles[slot] = FrameRole::Free;
            next.ids[slot] = None;
        }
    }

    // Verify IRQ masks were cleanly restored on both CPUs.
    if masks.iter().any(IrqMask::is_masked) {
        return Err("IRQ mask leaked after allocator operation".to_owned());
    }

    // Verify full allocator conservation invariants against shadow roles.
    let census = pool
        .verify_invariants()
        .map_err(|e| format!("verify_invariants failed: {e}"))?;
    let exp_free = next.count_role(|r| r == FrameRole::Free);
    let exp_unmapped = next.count_role(|r| matches!(r, FrameRole::OwnedUnmapped(_)));
    let exp_mapped = next.count_role(|r| matches!(r, FrameRole::OwnedMapped(_)));
    let exp_quar = next.count_role(|r| r == FrameRole::Quarantined);
    if census.total != SMALL_FRAMES
        || census.free != exp_free
        || census.allocated_unmapped != exp_unmapped
        || census.allocated_mapped != exp_mapped
        || census.quarantined != exp_quar
    {
        return Err(format!(
            "census mismatch after {op:?}: census={census:?} expected=({exp_free},{exp_unmapped},{exp_mapped},{exp_quar})"
        ));
    }
    Ok(next)
}

fn replay_node(
    pool: &BootFrames,
    path: &[SmallOp],
    masks: &[AtomicIrqMask; SMALL_CPUS],
) -> Result<ConcreteNode, String> {
    pool.init(0, core::iter::once(0..SMALL_FRAMES as u64 * PAGE))
        .map_err(|e| format!("init failed: {e}"))?;
    let mut cur = ConcreteNode::initial();
    for &op in path {
        cur = apply_small_op(pool, &cur, op, masks)?;
    }
    Ok(cur)
}

/// Complete BFS exploration of 4 interchangeable frames across 2 CPUs for
/// every order of allocate, free, map, unmap, quarantine, and retire.
pub fn run_exhaustive_small_case(max_depth: usize) -> ExhaustiveReport {
    let pool = Box::new(BootFrames::empty());
    let masks = [AtomicIrqMask::new(false), AtomicIrqMask::new(false)];
    let mut visited: BTreeSet<[FrameRole; SMALL_FRAMES]> = BTreeSet::new();
    let mut queue: VecDeque<ConcreteNode> = VecDeque::new();
    let mut all_nodes: Vec<ConcreteNode> = Vec::new();

    let init = ConcreteNode::initial();
    visited.insert(init.canonical());
    all_nodes.push(init.clone());
    queue.push_back(init);

    let mut transitions_checked = 0usize;
    let mut max_depth_reached = 0usize;
    let mut depth_truncated = false;
    let mut total_acquires = 0u64;
    let mut first_divergence: Option<String> = None;
    let mut leaks = 0usize;
    let mut double_frees = 0usize;
    let mut shared_frames = 0usize;
    let mut quarantine_reuses = 0usize;

    'bfs: while let Some(node) = queue.pop_front() {
        max_depth_reached = max_depth_reached.max(node.depth);
        if node.depth >= max_depth {
            depth_truncated = true;
            continue;
        }

        // Generate all symmetry-reduced outgoing actions for both CPUs.
        let mut actions: Vec<SmallOp> = Vec::new();
        for cpu in 0..SMALL_CPUS as u8 {
            // Always try Alloc (checks OOM boundary too when 0 frames free!).
            actions.push(SmallOp::Alloc(cpu));
            if let Some(slot) = node
                .roles
                .iter()
                .position(|&r| r == FrameRole::OwnedUnmapped(cpu))
            {
                actions.push(SmallOp::Map(cpu, slot));
                actions.push(SmallOp::Quarantine(cpu, slot));
                actions.push(SmallOp::Free(cpu, slot));
            }
            if let Some(slot) = node
                .roles
                .iter()
                .position(|&r| r == FrameRole::OwnedMapped(cpu))
            {
                actions.push(SmallOp::Unmap(cpu, slot));
                actions.push(SmallOp::Quarantine(cpu, slot));
                actions.push(SmallOp::Free(cpu, slot));
            }
            if let Some(slot) = node.roles.iter().position(|&r| r == FrameRole::Quarantined) {
                actions.push(SmallOp::Retire(cpu, slot));
            }
        }

        for op in actions {
            transitions_checked += 1;
            let base_node = match replay_node(&pool, &node.path, &masks) {
                Ok(n) => n,
                Err(err) => {
                    first_divergence = Some(format!("replay_error: {err}"));
                    break 'bfs;
                }
            };
            match apply_small_op(&pool, &base_node, op, &masks) {
                Ok(next) => {
                    total_acquires += pool.lock_stats().acquires;
                    let key = next.canonical();
                    if visited.insert(key) {
                        all_nodes.push(next.clone());
                        queue.push_back(next);
                    }
                }
                Err(err) => {
                    if err.contains("double free") {
                        double_frees += 1;
                    } else if err.contains("shared") {
                        shared_frames += 1;
                    } else if err.contains("quarantined frame reused") {
                        quarantine_reuses += 1;
                    } else {
                        leaks += 1;
                    }
                    first_divergence = Some(format!("depth={} op={op:?}: {err}", node.depth + 1));
                    break 'bfs;
                }
            }
        }
    }

    // Verify full drain back to 4 free frames from EVERY reached canonical state.
    let mut drained_states_verified = 0usize;
    if first_divergence.is_none() {
        for node in &all_nodes {
            match replay_node(&pool, &node.path, &masks) {
                Ok(mut cur) => {
                    for slot in 0..SMALL_FRAMES {
                        let res =
                            match cur.roles[slot] {
                                FrameRole::Free => Ok(()),
                                FrameRole::OwnedUnmapped(cpu) => {
                                    apply_small_op(&pool, &cur, SmallOp::Free(cpu, slot), &masks)
                                        .map(|n| {
                                            cur = n;
                                        })
                                }
                                FrameRole::OwnedMapped(cpu) => {
                                    apply_small_op(&pool, &cur, SmallOp::Free(cpu, slot), &masks)
                                        .and_then(|n| {
                                            cur = n;
                                            apply_small_op(
                                                &pool,
                                                &cur,
                                                SmallOp::Retire(cpu, slot),
                                                &masks,
                                            )
                                        })
                                        .map(|n| {
                                            cur = n;
                                        })
                                }
                                FrameRole::Quarantined => {
                                    apply_small_op(&pool, &cur, SmallOp::Retire(0, slot), &masks)
                                        .map(|n| {
                                            cur = n;
                                        })
                                }
                            };
                        if let Err(err) = res {
                            leaks += 1;
                            first_divergence = Some(format!("drain failed: {err}"));
                            break;
                        }
                    }
                    if first_divergence.is_some() {
                        break;
                    }
                    if pool.available() != SMALL_FRAMES || pool.census_twice() != Ok(SMALL_FRAMES) {
                        leaks += 1;
                        first_divergence =
                            Some(format!("drain left available={}", pool.available()));
                        break;
                    }
                    drained_states_verified += 1;
                }
                Err(err) => {
                    first_divergence = Some(format!("drain replay error: {err}"));
                    break;
                }
            }
        }
    }

    ExhaustiveReport {
        frames: SMALL_FRAMES,
        cpus: SMALL_CPUS,
        max_depth,
        distinct_states: visited.len(),
        transitions_checked,
        max_depth_reached,
        complete_closure: !depth_truncated && first_divergence.is_none(),
        drained_states_verified,
        leaks,
        double_frees,
        shared_frames,
        quarantine_reuses,
        lock_acquires: total_acquires,
        first_divergence,
    }
}

// ---------------------------------------------------------------------------
// 2. Multi-CPU `fos-lab` Seeded Campaign on Real `fos-frame-mm`
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ShadowState {
    OwnedUnmapped(usize),
    OwnedMapped(usize),
    Quarantined,
    QuarantinedClaimed(usize),
}

#[derive(Default)]
struct ShadowTracker {
    frames: BTreeMap<u64, (FrameId, ShadowState)>,
    stale: Vec<FrameId>,
    total_ops: usize,
    high_ram_ops: usize,
    overflow_extent_ops: usize,
    double_frees_refused: usize,
    shared_frames: usize,
    quarantine_reuses: usize,
    first_divergence: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LabCampaignReport {
    pub seeds: u64,
    pub ops_per_seed: usize,
    pub cpus: usize,
    pub total_ops: usize,
    pub high_ram_ops: usize,
    pub overflow_extent_ops: usize,
    pub double_frees_refused: usize,
    pub shared_frames: usize,
    pub quarantine_reuses: usize,
    pub leaks: usize,
    pub lock_stats: IrqSpinStats,
    pub first_divergence: Option<String>,
}

impl LabCampaignReport {
    pub fn passed(&self) -> bool {
        self.total_ops > 0
            && self.high_ram_ops > 0
            && self.overflow_extent_ops > 0
            && self.double_frees_refused > 0
            && self.shared_frames == 0
            && self.quarantine_reuses == 0
            && self.leaks == 0
            && self.lock_stats.acquires > 0
            && self.lock_stats.irq_violations == 0
            && self.first_divergence.is_none()
    }
}

/// Drive the real `fos_frame_mm::BootFrames` allocator from `fos-lab` across
/// `cpus` virtual CPUs (mixing Uniform and PCT `d = 2` schedules) over a pool
/// spanning low RAM, RAM strictly above 512 MiB, and a 4 GiB overflow extent.
pub fn run_lab_multicpu_campaign(
    seeds: u64,
    ops_per_seed: usize,
    cpus: usize,
) -> LabCampaignReport {
    const MIB: u64 = 1 << 20;
    const GIB: u64 = 1 << 30;
    let pool = Box::new(BootFrames::empty());
    let mut total_ops = 0usize;
    let mut high_ram_ops = 0usize;
    let mut overflow_extent_ops = 0usize;
    let mut double_frees_refused = 0usize;
    let mut shared_frames = 0usize;
    let mut quarantine_reuses = 0usize;
    let mut leaks = 0usize;
    let mut agg_stats = IrqSpinStats::default();
    let mut first_divergence: Option<String> = None;

    if seeds == 0 || ops_per_seed == 0 || !(2..=8).contains(&cpus) {
        return LabCampaignReport {
            seeds,
            ops_per_seed,
            cpus,
            total_ops: 0,
            high_ram_ops: 0,
            overflow_extent_ops: 0,
            double_frees_refused: 0,
            shared_frames: 0,
            quarantine_reuses: 0,
            leaks: 0,
            lock_stats: IrqSpinStats::default(),
            first_divergence: Some("invalid_campaign_parameters".to_owned()),
        };
    }

    let ops_per_cpu = ops_per_seed.div_ceil(cpus);
    let max_turns = (ops_per_seed * 32).max(2048);

    for seed in 0..seeds {
        // Pool contains:
        // - 32 low frames at 1 MiB
        // - 32 high frames strictly above 512 MiB (at 640 MiB)
        // - 8 overflow frames strictly above the 2 GiB dense bitmap window (at 4 GiB)
        let ranges = [
            MIB..MIB + 32 * PAGE,
            640 * MIB..640 * MIB + 32 * PAGE,
            4 * GIB..4 * GIB + 8 * PAGE,
        ];
        if let Err(err) = pool.init(0, ranges) {
            first_divergence = Some(format!("seed={seed} init failed: {err}"));
            break;
        }
        let initial_free = pool.available();
        let masks: Vec<AtomicIrqMask> = (0..cpus).map(|_| AtomicIrqMask::new(false)).collect();
        let shadow = Mutex::new(ShadowTracker::default());
        let mode = if seed.is_multiple_of(2) {
            ScheduleMode::Uniform
        } else {
            ScheduleMode::pct(2, (ops_per_seed * 4).max(32)).expect("valid PCT mode")
        };

        let run = cpu::explore_with_mode(cpus, mode, seed ^ 0xF050_0400, max_turns, |vcpu| {
            let hook = LabYield::new(vcpu);
            let cpu_id = hook.id();
            let mask = &masks[cpu_id];
            let mut rng = (seed.wrapping_add(1)).wrapping_mul(0x9E37_79B9_7F4A_7C15)
                ^ ((cpu_id as u64 + 1) * 0x100_0003);

            for step_idx in 0..ops_per_cpu {
                let r = splitmix64(&mut rng);
                let action = (r % 8) as usize;
                match action {
                    // 0: normal allocate
                    0 => match pool.alloc_id(cpu_id, mask, &hook) {
                        Ok(id) => {
                            let mut sh = shadow.lock().expect("shadow");
                            sh.total_ops += 1;
                            if id.address >= HIGH_RAM_THRESHOLD {
                                sh.high_ram_ops += 1;
                            }
                            if id.address >= 4 * GIB {
                                sh.overflow_extent_ops += 1;
                            }
                            if let Some((_, prev)) = sh.frames.get(&id.address).copied() {
                                if prev == ShadowState::Quarantined {
                                    sh.quarantine_reuses += 1;
                                } else {
                                    sh.shared_frames += 1;
                                }
                                sh.first_divergence.get_or_insert_with(|| {
                                    format!(
                                        "seed={seed} cpu={cpu_id} step={step_idx}: duplicate/quarantined alloc {id:?} prev={prev:?}"
                                    )
                                });
                            } else {
                                sh.frames
                                    .insert(id.address, (id, ShadowState::OwnedUnmapped(cpu_id)));
                            }
                        }
                        Err(FrameError::OutOfMemory) => {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                        Err(err) => {
                            let mut sh = shadow.lock().expect("shadow");
                            sh.first_divergence.get_or_insert_with(|| {
                                format!("seed={seed} cpu={cpu_id}: alloc_id error {err:?}")
                            });
                        }
                    },
                    // 1: allocate strictly above 512 MiB (alternating 512 MiB and 4 GiB)
                    1 => {
                        let min_addr = if (r >> 8).is_multiple_of(3) {
                            4 * GIB
                        } else {
                            HIGH_RAM_THRESHOLD
                        };
                        match pool.alloc_above(min_addr, cpu_id, mask, &hook) {
                            Ok(id) => {
                                let mut sh = shadow.lock().expect("shadow");
                                sh.total_ops += 1;
                                if id.address < min_addr {
                                    sh.first_divergence.get_or_insert_with(|| {
                                        format!(
                                            "seed={seed} cpu={cpu_id}: alloc_above({min_addr:#x}) returned {:#x}",
                                            id.address
                                        )
                                    });
                                }
                                if id.address >= HIGH_RAM_THRESHOLD {
                                    sh.high_ram_ops += 1;
                                }
                                if id.address >= 4 * GIB {
                                    sh.overflow_extent_ops += 1;
                                }
                                if let Some((_, prev)) = sh.frames.get(&id.address).copied() {
                                    if prev == ShadowState::Quarantined {
                                        sh.quarantine_reuses += 1;
                                    } else {
                                        sh.shared_frames += 1;
                                    }
                                    sh.first_divergence.get_or_insert_with(|| {
                                        format!(
                                            "seed={seed} cpu={cpu_id}: duplicate high alloc {id:?} prev={prev:?}"
                                        )
                                    });
                                } else {
                                    sh.frames.insert(
                                        id.address,
                                        (id, ShadowState::OwnedUnmapped(cpu_id)),
                                    );
                                }
                            }
                            Err(FrameError::OutOfMemory) => {
                                shadow.lock().expect("shadow").total_ops += 1;
                            }
                            Err(err) => {
                                let mut sh = shadow.lock().expect("shadow");
                                sh.first_divergence.get_or_insert_with(|| {
                                    format!("seed={seed} cpu={cpu_id}: alloc_above error {err:?}")
                                });
                            }
                        }
                    }
                    // 2: map one owned unmapped frame
                    2 => {
                        let candidate = {
                            let sh = shadow.lock().expect("shadow");
                            sh.frames
                                .values()
                                .find(|(_, st)| *st == ShadowState::OwnedUnmapped(cpu_id))
                                .map(|(id, _)| *id)
                        };
                        if let Some(id) = candidate {
                            match pool.map_id(id, cpu_id, mask, &hook) {
                                Ok(()) => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.frames
                                        .insert(id.address, (id, ShadowState::OwnedMapped(cpu_id)));
                                }
                                Err(err) => {
                                    shadow.lock().expect("shadow").first_divergence.get_or_insert_with(
                                        || format!("seed={seed} cpu={cpu_id}: map_id {id:?} err={err:?}"),
                                    );
                                }
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                    // 3: unmap one owned mapped frame
                    3 => {
                        let candidate = {
                            let sh = shadow.lock().expect("shadow");
                            sh.frames
                                .values()
                                .find(|(_, st)| *st == ShadowState::OwnedMapped(cpu_id))
                                .map(|(id, _)| *id)
                        };
                        if let Some(id) = candidate {
                            match pool.unmap_id(id, cpu_id, mask, &hook) {
                                Ok(()) => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.frames.insert(
                                        id.address,
                                        (id, ShadowState::OwnedUnmapped(cpu_id)),
                                    );
                                }
                                Err(err) => {
                                    shadow.lock().expect("shadow").first_divergence.get_or_insert_with(
                                        || format!("seed={seed} cpu={cpu_id}: unmap_id {id:?} err={err:?}"),
                                    );
                                }
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                    // 4: explicit quarantine of an owned frame
                    4 => {
                        let candidate = {
                            let sh = shadow.lock().expect("shadow");
                            sh.frames
                                .values()
                                .find(|(_, st)| {
                                    matches!(
                                        *st,
                                        ShadowState::OwnedUnmapped(c) | ShadowState::OwnedMapped(c)
                                            if c == cpu_id
                                    )
                                })
                                .map(|(id, _)| *id)
                        };
                        if let Some(id) = candidate {
                            match pool.quarantine_id(id, cpu_id, mask, &hook) {
                                Ok(()) => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.frames.insert(id.address, (id, ShadowState::Quarantined));
                                    sh.stale.push(id);
                                }
                                Err(err) => {
                                    shadow.lock().expect("shadow").first_divergence.get_or_insert_with(
                                        || format!("seed={seed} cpu={cpu_id}: quarantine_id {id:?} err={err:?}"),
                                    );
                                }
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                    // 5: free one owned frame (unmapped -> Freed, mapped -> Quarantined)
                    5 => {
                        let candidate = {
                            let sh = shadow.lock().expect("shadow");
                            sh.frames
                                .values()
                                .find(|(_, st)| {
                                    matches!(
                                        *st,
                                        ShadowState::OwnedUnmapped(c) | ShadowState::OwnedMapped(c)
                                            if c == cpu_id
                                    )
                                })
                                .copied()
                        };
                        if let Some((id, st)) = candidate {
                            let was_mapped = matches!(st, ShadowState::OwnedMapped(_));
                            match pool.free_id(id, cpu_id, mask, &hook) {
                                Ok(FreeOutcome::Freed) if !was_mapped => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.frames.remove(&id.address);
                                    sh.stale.push(id);
                                }
                                Ok(FreeOutcome::Quarantined) if was_mapped => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.frames.insert(id.address, (id, ShadowState::Quarantined));
                                    sh.stale.push(id);
                                }
                                other => {
                                    shadow.lock().expect("shadow").first_divergence.get_or_insert_with(
                                        || format!("seed={seed} cpu={cpu_id}: free_id {id:?} was_mapped={was_mapped} got={other:?}"),
                                    );
                                }
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                    // 6: retire one quarantined frame (shootdown complete)
                    6 => {
                        let candidate = {
                            let mut sh = shadow.lock().expect("shadow");
                            let found = sh
                                .frames
                                .values()
                                .find(|(_, st)| *st == ShadowState::Quarantined)
                                .map(|(id, _)| *id);
                            if let Some(id) = found {
                                // Claim exclusively in shadow so two CPUs don't race to retire the same frame.
                                sh.frames.remove(&id.address);
                            }
                            found
                        };
                        if let Some(id) = candidate {
                            match pool.retire_quarantined_id(id, cpu_id, mask, &hook) {
                                Ok(()) => {
                                    let mut sh = shadow.lock().expect("shadow");
                                    sh.total_ops += 1;
                                    sh.stale.push(id);
                                }
                                Err(err) => {
                                    shadow.lock().expect("shadow").first_divergence.get_or_insert_with(
                                        || format!("seed={seed} cpu={cpu_id}: retire {id:?} err={err:?}"),
                                    );
                                }
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                    // 7: probe stale double-free refusal on an exclusively claimed
                    // quarantined frame without holding `shadow` across any yield.
                    _ => {
                        let probe = {
                            let mut sh = shadow.lock().expect("shadow");
                            let found = sh
                                .frames
                                .values()
                                .find(|(_, st)| *st == ShadowState::Quarantined)
                                .map(|(id, _)| *id);
                            if let Some(id) = found {
                                sh.frames.insert(
                                    id.address,
                                    (id, ShadowState::QuarantinedClaimed(cpu_id)),
                                );
                            }
                            found
                        };
                        if let Some(id) = probe {
                            let res = pool.free_id(id, cpu_id, mask, &hook);
                            let mut sh = shadow.lock().expect("shadow");
                            sh.frames.insert(id.address, (id, ShadowState::Quarantined));
                            sh.total_ops += 1;
                            if res == Err(FrameError::DoubleFree) {
                                sh.double_frees_refused += 1;
                            } else {
                                sh.first_divergence.get_or_insert_with(|| {
                                    format!(
                                        "seed={seed} cpu={cpu_id}: double free accepted for quarantined {id:?}: {res:?}"
                                    )
                                });
                            }
                        } else {
                            shadow.lock().expect("shadow").total_ops += 1;
                        }
                    }
                }
                hook.yield_at("mm_between_ops");
            }
            hook.finish()
        });

        if let Err(stop) = run {
            first_divergence = Some(format!("seed={seed} lab executor stopped: {stop:?}"));
            break;
        }

        // Drain every surviving frame at the end of the seed and confirm 100% restoration.
        let mut sh = shadow.into_inner().expect("shadow");
        let remaining: Vec<(FrameId, ShadowState)> = sh.frames.values().copied().collect();
        for (id, st) in remaining {
            let res = match st {
                ShadowState::OwnedUnmapped(cpu_id) => pool
                    .free_id(id, cpu_id, &masks[cpu_id], &NoopYield)
                    .map(|_| ()),
                ShadowState::OwnedMapped(cpu_id) => pool
                    .free_id(id, cpu_id, &masks[cpu_id], &NoopYield)
                    .and_then(|_| {
                        pool.retire_quarantined_id(id, cpu_id, &masks[cpu_id], &NoopYield)
                    }),
                ShadowState::Quarantined | ShadowState::QuarantinedClaimed(_) => {
                    pool.retire_quarantined_id(id, 0, &masks[0], &NoopYield)
                }
            };
            if let Err(err) = res {
                leaks += 1;
                sh.first_divergence
                    .get_or_insert_with(|| format!("seed={seed} drain error on {id:?}: {err:?}"));
            }
        }
        sh.frames.clear();

        // Also probe double-free on a quiescent already-free stale frame.
        if let Some(&stale_id) = sh.stale.last() {
            if pool.free_id(stale_id, 0, &masks[0], &NoopYield) == Err(FrameError::DoubleFree) {
                sh.double_frees_refused += 1;
            } else {
                sh.first_divergence.get_or_insert_with(|| {
                    format!("seed={seed} quiescent double free accepted for {stale_id:?}")
                });
            }
        }

        if pool.available() != initial_free
            || pool.verify_invariants().is_err()
            || masks.iter().any(IrqMask::is_masked)
        {
            leaks += 1;
            sh.first_divergence.get_or_insert_with(|| {
                format!(
                    "seed={seed} end-of-seed leak: initial={initial_free} after={}",
                    pool.available()
                )
            });
        }

        // `init` resets `pool.lock` stats at the start of every seed,
        // so summing `pool.lock_stats()` once per seed gives exact totals.
        let st = pool.lock_stats();
        agg_stats.acquires += st.acquires;
        agg_stats.contended += st.contended;
        agg_stats.spins += st.spins;
        agg_stats.irq_violations += st.irq_violations;

        total_ops += sh.total_ops;
        high_ram_ops += sh.high_ram_ops;
        overflow_extent_ops += sh.overflow_extent_ops;
        double_frees_refused += sh.double_frees_refused;
        shared_frames += sh.shared_frames;
        quarantine_reuses += sh.quarantine_reuses;
        if let Some(div) = sh.first_divergence {
            first_divergence = Some(div);
            break;
        }
    }

    LabCampaignReport {
        seeds,
        ops_per_seed,
        cpus,
        total_ops,
        high_ram_ops,
        overflow_extent_ops,
        double_frees_refused,
        shared_frames,
        quarantine_reuses,
        leaks,
        lock_stats: agg_stats,
        first_divergence,
    }
}

// ---------------------------------------------------------------------------
// 3. Four Seeded Fault Controls on the Real Allocator + `fos-lab`
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultControlOutcome {
    pub name: &'static str,
    pub caught: bool,
    pub diagnostic: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FaultControlsReport {
    pub controls: Vec<FaultControlOutcome>,
}

impl FaultControlsReport {
    pub fn passed(&self) -> bool {
        self.controls.len() == 4 && self.controls.iter().all(|c| c.caught)
    }
}

/// Exercise all four required seeded faults on the real `fos_frame_mm::BootFrames`
/// and `fos_frame_sync::IrqSpinLock` code and verify every fault is caught.
pub fn run_seeded_fault_controls() -> FaultControlsReport {
    let mut controls = Vec::with_capacity(4);
    let pool = Box::new(BootFrames::empty());
    let mask0 = AtomicIrqMask::new(false);
    let mask1 = AtomicIrqMask::new(false);

    // 1. Frame returned twice (`AllocFault::ReturnFrameTwice`).
    pool.init(0, core::iter::once(0..4 * PAGE)).expect("init");
    let first = pool.alloc_id(0, &mask0, &NoopYield).expect("first alloc");
    pool.set_fault_mode(AllocFault::ReturnFrameTwice);
    let second = pool.alloc_id(1, &mask1, &NoopYield).expect("faulty alloc");
    pool.set_fault_mode(AllocFault::None);
    let caught_dup = first == second;
    controls.push(FaultControlOutcome {
        name: "frame_returned_twice",
        caught: caught_dup,
        diagnostic: if caught_dup {
            format!("SharedFrameDetected:cpu0={first:?}:cpu1={second:?}")
        } else {
            format!("MISSED:cpu0={first:?}:cpu1={second:?}")
        },
    });

    // 2. Missing lock (`AllocFault::SkipLock`) under 2-CPU `fos-lab` scheduling.
    pool.init(0, core::iter::once(0..4 * PAGE)).expect("init");
    pool.set_fault_mode(AllocFault::SkipLock);
    let got: Mutex<[Option<FrameId>; 2]> = Mutex::new([None, None]);
    let masks = [AtomicIrqMask::new(false), AtomicIrqMask::new(false)];
    // Schedule [0, 1, 0, 1]: CPU 0 yields inside the unlocked read-modify-write,
    // CPU 1 reads the identical free bit and receives the identical frame!
    #[expect(
        clippy::let_underscore_must_use,
        reason = "negative-control schedule expects race outcomes captured directly into shared outputs"
    )]
    let _ = cpu::run(2, &[0, 1, 0, 1], |vcpu| {
        let hook = LabYield::new(vcpu);
        let id = hook.id();
        if let Ok(frame) = pool.alloc_id(id, &masks[id], &hook) {
            got.lock().expect("got")[id] = Some(frame);
        }
        hook.finish()
    });
    pool.set_fault_mode(AllocFault::None);
    let pair = *got.lock().expect("got");
    let caught_missing_lock = pair[0].is_some() && pair[0] == pair[1];
    controls.push(FaultControlOutcome {
        name: "missing_lock",
        caught: caught_missing_lock,
        diagnostic: if caught_missing_lock {
            format!(
                "MissingLockSharedFrame:cpu0={:?}:cpu1={:?}",
                pair[0], pair[1]
            )
        } else {
            format!("MISSED:cpu0={:?}:cpu1={:?}", pair[0], pair[1])
        },
    });

    // 3. Quarantined frame reused (`AllocFault::ReuseQuarantined`).
    pool.init(0, core::iter::once(0..4 * PAGE)).expect("init");
    let q_frame = pool.alloc_id(0, &mask0, &NoopYield).expect("alloc");
    pool.quarantine_id(q_frame, 0, &mask0, &NoopYield)
        .expect("quarantine");
    pool.set_fault_mode(AllocFault::ReuseQuarantined);
    let reused = pool
        .alloc_id(1, &mask1, &NoopYield)
        .expect("faulty reuse alloc");
    pool.set_fault_mode(AllocFault::None);
    let caught_quar = reused == q_frame;
    controls.push(FaultControlOutcome {
        name: "quarantined_frame_reused",
        caught: caught_quar,
        diagnostic: if caught_quar {
            format!("QuarantinedFrameReused:quarantined={q_frame:?}:reused={reused:?}")
        } else {
            format!("MISSED:quarantined={q_frame:?}:reused={reused:?}")
        },
    });

    // 4. Interrupt taken while lock is held (`AllocFault::UnmaskedIrqWhileHeld` +
    //    `UnmaskedFaultIrq` + mid-hold unmask + `CpuLockState` enforcement).
    pool.init(0, core::iter::once(0..4 * PAGE)).expect("init");
    pool.set_fault_mode(AllocFault::UnmaskedIrqWhileHeld);
    let err_fault = pool.alloc_id(0, &mask0, &NoopYield);
    pool.set_fault_mode(AllocFault::None);
    let err_backend = pool.alloc_id(0, &UnmaskedFaultIrq, &NoopYield);

    let spin = IrqSpinLock::new(99, 0u64);
    let irq_mask = AtomicIrqMask::new(false);
    let guard = spin.lock(0, &irq_mask, &NoopYield);
    irq_mask.set_masked(false);
    let err_deliver = irq_mask.deliver_irq(true);
    let err_probe = guard.probe_irq_while_held();
    drop(guard);

    let mut cpu_state = CpuLockState::try_new(0, 8, 4).expect("cpu lock state");
    let mut budget = AllocBudget::unlimited();
    cpu_state
        .acquire(LockClass::RunQueue(0), &mut budget, &NoopYield)
        .expect("rq");
    let err_order = pool.alloc_id_checked(&mut cpu_state, &mask0, &mut budget, &NoopYield);
    cpu_state
        .release(LockClass::RunQueue(0), &NoopYield)
        .expect("rq release");

    let caught_irq = err_fault == Err(FrameError::IrqNotMaskedWhileHeld)
        && err_backend == Err(FrameError::IrqNotMaskedWhileHeld)
        && err_deliver == Err(SyncError::IrqTakenWhileLockHeld)
        && err_probe == Err(SyncError::IrqTakenWhileLockHeld)
        && matches!(
            err_order,
            Err(FrameError::LockSync(SyncError::LockOrderViolation { .. }))
        )
        && pool.lock_stats().irq_violations >= 2;
    controls.push(FaultControlOutcome {
        name: "interrupt_while_lock_held",
        caught: caught_irq,
        diagnostic: if caught_irq {
            format!(
                "IrqWhileLockHeldDetected:fault={err_fault:?}:backend={err_backend:?}:deliver={err_deliver:?}:probe={err_probe:?}:violations={}",
                pool.lock_stats().irq_violations
            )
        } else {
            format!(
                "MISSED:fault={err_fault:?}:backend={err_backend:?}:deliver={err_deliver:?}:probe={err_probe:?}:order={err_order:?}"
            )
        },
    });

    FaultControlsReport { controls }
}

// ---------------------------------------------------------------------------
// 4. The Lock on a Crowded Host (`fos-ay93u`)
// ---------------------------------------------------------------------------

/// A host that does not always run every virtual processor, and a lock on it.
#[derive(Clone, Copy, Debug)]
pub struct CrowdedHost {
    pub cpus: usize,
    /// How often each processor takes the lock.
    pub rounds: usize,
    /// Turns that the lock gives each ticket in front of a waiter.
    pub lock_turns: u32,
    /// Turns that the oracle allows it for each.
    pub allowed_turns: u32,
    /// How long a processor stands still, and in one of how many turns that
    /// begins. With 0 ticks every processor runs.
    pub nap_ticks: u64,
    pub nap_one_in: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CrowdedHostReport {
    pub seeds: u64,
    pub acquisitions: usize,
    pub contended: u64,
    pub naps: usize,
    /// Most turns that one waiter took while the lock was free.
    pub longest_free_wait: u32,
    /// How often someone got the lock before one that had come earlier.
    pub passings: usize,
    pub first_divergence: Option<String>,
}

impl CrowdedHostReport {
    pub fn passed(&self) -> bool {
        self.acquisitions > 0 && self.contended > 0 && self.first_divergence.is_none()
    }

    fn diverge(&mut self, what: impl FnOnce() -> String) {
        self.first_divergence.get_or_insert_with(what);
    }
}

/// One that waits for the lock, and who got it first.
struct Waiter {
    cpu: usize,
    /// Those that had waited their time.
    after_a_wait: usize,
    /// Those that had not, for each processor.
    at_once: Vec<usize>,
}

#[derive(Default)]
struct CrowdLog {
    inside: Option<usize>,
    /// In the order they came.
    waiting: Vec<Waiter>,
    report: CrowdedHostReport,
}

struct CrowdedYield<'a> {
    lab: LabYield<'a>,
    log: &'a Mutex<CrowdLog>,
    host: CrowdedHost,
    rng: Cell<u64>,
    /// Turns of the current wait, and those of them with a free lock.
    turns: Cell<u32>,
    free_turns: Cell<u32>,
}

impl CrowdedYield<'_> {
    /// Take the lock once and check what that did to the others.
    fn visit(&self, lock: &IrqSpinLock, mask: &AtomicIrqMask) {
        let me = self.lab.id();
        self.turns.set(0);
        self.free_turns.set(0);
        // No other processor runs before the lock hands out the ticket, so
        // this is the order of the tickets.
        self.log.lock().expect("log").waiting.push(Waiter {
            cpu: me,
            after_a_wait: 0,
            at_once: vec![0; self.host.cpus],
        });
        let guard = lock.lock(me, mask, self);
        self.entered(me);
        self.yield_at("in_the_lock");
        self.log.lock().expect("log").inside = None;
        drop(guard);
    }

    fn entered(&self, me: usize) {
        let mut log = self.log.lock().expect("log");
        let CrowdLog {
            inside,
            waiting,
            report,
        } = &mut *log;
        if let Some(other) = inside.replace(me) {
            report.diverge(|| format!("cpu {me} and cpu {other} both hold the lock"));
        }
        report.acquisitions += 1;
        let place = waiting.iter().position(|waiter| waiter.cpu == me);
        let place = place.expect("a waiter");
        waiting.remove(place);
        report.passings += place;
        for earlier in &mut waiting[..place] {
            if self.turns.get() >= self.host.allowed_turns {
                earlier.after_a_wait += 1;
                continue;
            }
            // Each wait lets every processor pass once.
            earlier.at_once[me] += 1;
            if earlier.at_once[me] > earlier.after_a_wait {
                let cpu = earlier.cpu;
                report.diverge(|| format!("cpu {me} passed cpu {cpu} and nobody had waited"));
            }
        }
    }
}

impl YieldHook for CrowdedYield<'_> {
    fn yield_at(&self, point: &'static str) {
        let mut rng = self.rng.get();
        let draw = splitmix64(&mut rng);
        self.rng.set(rng);
        let naps = self.host.nap_ticks > 0 && draw.is_multiple_of(self.host.nap_one_in);
        {
            let mut log = self.log.lock().expect("log");
            log.report.naps += usize::from(naps);
            if point == "irq_spin_wait" {
                self.turns.set(self.turns.get() + 1);
                if log.inside.is_none() {
                    let free = self.free_turns.get() + 1;
                    self.free_turns.set(free);
                    log.report.longest_free_wait = log.report.longest_free_wait.max(free);
                    // Everybody else can be in front.
                    let most = self.host.allowed_turns * (self.host.cpus as u32 - 1);
                    if free > most {
                        let me = self.lab.id();
                        log.report.diverge(|| {
                            format!("cpu {me} waited more than {most} turns for a free lock")
                        });
                    }
                }
            }
        }
        if naps {
            self.lab.nap(self.host.nap_ticks);
        } else {
            self.lab.yield_at(point);
        }
    }
}

/// Have the processors of `host` take one real lock again and again. The
/// oracle: one holder at a time, no long wait for a free lock, and nobody is
/// passed before someone has waited, nor more than once by the same processor
/// for each such wait.
pub fn run_crowded_host_campaign(seeds: u64, host: CrowdedHost) -> CrowdedHostReport {
    let mut total = CrowdedHostReport::default();
    for seed in 0..seeds {
        let lock = IrqSpinLock::new(55, ()).with_turns_per_place(host.lock_turns);
        let log = Mutex::new(CrowdLog::default());
        let run = cpu::explore(host.cpus, seed ^ 0xA193_0000, 1_000_000, |vcpu| {
            let lab = LabYield::new(vcpu);
            let mask = AtomicIrqMask::new(false);
            let rng = seed ^ ((lab.id() as u64 + 1) << 32);
            let hook = CrowdedYield {
                lab,
                log: &log,
                host,
                rng: Cell::new(rng),
                turns: Cell::new(0),
                free_turns: Cell::new(0),
            };
            for _ in 0..host.rounds {
                hook.yield_at("between_visits");
                hook.visit(&lock, &mask);
            }
            hook.lab.finish()
        });
        let mut one = log.into_inner().expect("log").report;
        if let Err(stop) = run {
            one.diverge(|| format!("the lab stopped: {stop:?}"));
        }
        total.seeds += 1;
        total.acquisitions += one.acquisitions;
        total.contended += lock.stats().contended;
        total.naps += one.naps;
        total.longest_free_wait = total.longest_free_wait.max(one.longest_free_wait);
        total.passings += one.passings;
        if let Some(what) = one.first_divergence {
            total.first_divergence = Some(format!("seed={seed} {host:?}: {what}"));
            break;
        }
    }
    total
}

// ---------------------------------------------------------------------------
// 5. The Kernel's Heap and the Pool Below It (`fos-7pojb`)
// ---------------------------------------------------------------------------

/// A planted mistake around the heap.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeapSlip {
    None,
    /// A block goes back while something in it is in use.
    InUse,
    /// A block goes back with what was in it.
    Dirty,
    /// The pool gives a block away and keeps it as well.
    Twice,
    /// A block that nobody needs any more when it arrives is forgotten.
    Lost,
}

#[derive(Clone, Copy, Debug)]
pub struct HeapCampaign {
    pub cpus: usize,
    /// There is memory for everything that they ask for. Otherwise the pool is small and full of
    /// holes.
    pub plenty: bool,
    pub slip: HeapSlip,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeapReport {
    pub seeds: u64,
    pub allocations: usize,
    pub refusals: usize,
    /// Blocks that the pool gave.
    pub taken: usize,
    /// Those of them that were not needed any more when they arrived.
    pub unused: usize,
    /// The most blocks that the heap had at once.
    pub most_blocks: usize,
    /// How often somebody had to wait for the heap's lock, and for the pool's.
    pub contended: [u64; 2],
    pub first_divergence: Option<String>,
}

/// Who has a page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Holder {
    Pool,
    /// It is on its way between the pool and the heap.
    Moving {
        cpu: usize,
        clean: bool,
        used: bool,
    },
    Heap,
    /// A processor has taken it by itself.
    Single(usize),
}

/// What has to be true of the pages and of the heap's memory, whoever does what.
#[derive(Default)]
struct HeapWorld {
    pages: BTreeMap<usize, Holder>,
    blocks: Vec<HeapBlock>,
    /// The size of what lives at an address.
    live: BTreeMap<usize, usize>,
    report: HeapReport,
}

impl HeapWorld {
    fn insist(&mut self, right: bool, what: impl FnOnce() -> String) {
        if !right {
            self.report.first_divergence.get_or_insert_with(what);
        }
    }

    fn turn(&mut self, page: usize, right: impl FnOnce(Holder) -> bool, to: Holder, what: &str) {
        let was = self.pages.insert(page, to);
        self.insist(was.is_some_and(right), || {
            format!("{what} {page:#x}: {was:?}, now {to:?}")
        });
    }

    fn is_in_use(&self, page: usize) -> bool {
        let last = self.live.range(..page + PAGE as usize).next_back();
        last.is_some_and(|(&at, &size)| at + size > page)
    }

    /// `cpu` has the heap's lock and leaves it with these blocks.
    fn see_blocks(&mut self, cpu: usize, blocks: Vec<HeapBlock>) {
        if blocks == self.blocks {
            return;
        }
        let pages = |blocks: &[HeapBlock]| -> BTreeSet<usize> {
            blocks.iter().flat_map(|block| block.addresses()).collect()
        };
        let (before, after) = (pages(&self.blocks), pages(&blocks));
        for &page in after.difference(&before) {
            let right =
                |was| matches!(was, Holder::Moving { cpu: who, clean: true, .. } if who == cpu);
            self.turn(page, right, Holder::Heap, "joins the heap");
        }
        for &page in before.difference(&after) {
            let in_use = self.is_in_use(page);
            self.insist(!in_use, || format!("{page:#x} leaves the heap in use"));
            let moving = Holder::Moving {
                cpu,
                clean: false,
                used: true,
            };
            self.turn(page, |was| was == Holder::Heap, moving, "leaves the heap");
        }
        self.report.most_blocks = self.report.most_blocks.max(blocks.len());
        self.blocks = blocks;
    }

    /// The heap has given this memory to somebody.
    fn see_allocation(&mut self, at: usize, layout: Layout) {
        let page = PAGE as usize;
        let end = at + layout.size();
        let mut pages = (at / page * page..end).step_by(page);
        let inside = pages.all(|page| self.pages.get(&page) == Some(&Holder::Heap));
        let alone =
            (self.live.range(..end).next_back()).is_none_or(|(&at_, &size)| at_ + size <= at);
        self.insist(inside && alone && at.is_multiple_of(layout.align()), || {
            format!("{at:#x} {layout:?}: inside the heap {inside}, alone {alone}")
        });
        self.live.insert(at, layout.size());
        self.report.allocations += 1;
    }
}

/// The real heap and the real pool, each behind its real lock.
struct HeapPlace<'a> {
    heap: IrqSpinMutex<Box<KernelHeap>>,
    pool: &'a BootFrames,
    world: Mutex<HeapWorld>,
    slip: HeapSlip,
}

/// One processor there.
struct LabHeap<'a> {
    place: &'a HeapPlace<'a>,
    cpu: usize,
    mask: &'a AtomicIrqMask,
    hook: &'a dyn YieldHook,
    /// It has the heap's lock.
    holds: Cell<bool>,
}

impl LabHeap<'_> {
    fn world<T>(&self, op: impl FnOnce(&mut HeapWorld) -> T) -> T {
        op(&mut self.place.world.lock().expect("world"))
    }

    fn away_from_the_heap(&self, what: &str) {
        let holds = self.holds.get();
        self.world(|world| world.insist(!holds, || format!("{what} beneath the heap's lock")));
    }
}

impl HeapHome for LabHeap<'_> {
    fn with<T>(&self, op: impl FnOnce(&mut KernelHeap) -> T) -> T {
        self.hook.yield_at("heap_before_lock");
        self.away_from_the_heap("the heap's lock");
        let mut heap = self.place.heap.lock(self.cpu, self.mask, self.hook);
        self.holds.set(true);
        self.hook.yield_at("heap_under_lock");
        let done = op(&mut heap);
        let blocks = heap.blocks().collect();
        self.world(|world| world.see_blocks(self.cpu, blocks));
        self.holds.set(false);
        done
    }

    fn take_block(&self, run: usize) -> Option<HeapBlock> {
        self.hook.yield_at("heap_before_pool");
        self.away_from_the_heap("a block");
        let pool = self.place.pool;
        let (base, pages) = pool.take_block(run, self.cpu, self.mask, self.hook)?;
        let block = HeapBlock {
            base: base as usize,
            pages,
        };
        let moving = Holder::Moving {
            cpu: self.cpu,
            clean: false,
            used: false,
        };
        self.world(|world| {
            for page in block.addresses() {
                world.turn(page, |was| was == Holder::Pool, moving, "leaves the pool");
            }
            world.report.taken += 1;
        });
        if self.place.slip == HeapSlip::Twice {
            let kept = pool.give_block(base, pages, self.cpu, self.mask, self.hook);
            self.world(|world| world.insist(kept.is_ok(), || format!("{kept:?}")));
        }
        Some(block)
    }

    fn give_block(&self, block: HeapBlock) {
        self.hook.yield_at("heap_before_pool");
        self.away_from_the_heap("the way back");
        let unused = self.world(|world| {
            let first = block.addresses().next();
            let holder = first.and_then(|page| world.pages.get(&page));
            let unused = matches!(holder, Some(Holder::Moving { used: false, .. }));
            world.report.unused += usize::from(unused);
            unused
        });
        if unused && self.place.slip == HeapSlip::Lost {
            return;
        }
        self.world(|world| {
            for page in block.addresses() {
                let right =
                    |was| matches!(was, Holder::Moving { cpu, clean: true, .. } if cpu == self.cpu);
                world.turn(page, right, Holder::Pool, "comes back to the pool");
            }
        });
        let (pool, base) = (self.place.pool, block.base as u64);
        let given = pool.give_block(base, block.pages, self.cpu, self.mask, self.hook);
        self.world(|world| world.insist(given.is_ok(), || format!("{block:x?}: {given:?}")));
    }

    fn zero(&self, block: HeapBlock) -> bool {
        self.away_from_the_heap("zeroing");
        self.hook.yield_at("heap_zero");
        self.world(|world| {
            for page in block.addresses() {
                let was = world.pages.get(&page).copied();
                let Some(Holder::Moving { cpu, used, .. }) = was else {
                    world.insist(false, || format!("zeroes {page:#x}: {was:?}"));
                    continue;
                };
                world.insist(cpu == self.cpu, || format!("zeroes {page:#x}: {was:?}"));
                let clean = !(used && self.place.slip == HeapSlip::Dirty);
                world
                    .pages
                    .insert(page, Holder::Moving { cpu, clean, used });
            }
        });
        self.hook.yield_at("heap_zero");
        true
    }

    fn release(&self, address: usize, layout: Layout) {
        let left = self.with(|heap| heap.release(address, layout));
        if let Some(block) = left {
            self.give_back(block);
        }
        if self.place.slip == HeapSlip::InUse {
            let busy = self.world(|world| {
                let mut later = world.blocks.iter().skip(1).copied();
                later.find(|block| block.addresses().any(|page| world.is_in_use(page)))
            });
            if let Some(block) = busy {
                self.give_back(block);
            }
        }
    }
}

/// What one processor does: it allocates, releases, takes single pages and gives blocks back.
fn use_heap(home: &LabHeap<'_>, how: HeapCampaign, outer: &IrqSpinMutex<u64>, mut rng: u64) {
    let page = PAGE as usize;
    // With plenty of memory nobody can be refused: each of the few objects can keep one block from
    // serving a request, and there are more places in the table.
    let (most_runs, most_slots) = if how.plenty { (2, 1) } else { (3, 6) };
    let (mut runs, mut slots, mut single) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..HEAP_STEPS {
        let word = splitmix64(&mut rng);
        let (what, size) = (word % 8, (word >> 8) as usize);
        // Memory can also be allocated beneath another lock.
        let held = (word >> 60 == 0).then(|| outer.lock(home.cpu, home.mask, home.hook));
        let layout = match what {
            0..=2 if slots.len() < most_slots => {
                let align = 1 << (size % 12);
                Some(Layout::from_size_align(1 + (size >> 4) % 2048, align))
            }
            3 | 4 if runs.len() < most_runs => {
                // Two runs of more than half a block never share one. A small pool has no such
                // block most of the time, so shorter ones have to do there.
                let least = if how.plenty { HEAP_BLOCK_PAGES / 2 } else { 0 };
                let (less, most) = if what == 3 {
                    (0, 8)
                } else {
                    (least, HEAP_BLOCK_PAGES)
                };
                let run = less + 1 + (size >> 4) % (most - less);
                Some(Layout::from_size_align(run * page - size % 8, page))
            }
            _ => None,
        };
        if let Some(layout) = layout.and_then(Result::ok) {
            let Some(at) = home.allocate(layout) else {
                home.world(|world| {
                    world.report.refusals += 1;
                    world.insist(!how.plenty, || format!("{layout:?} is refused"));
                });
                continue;
            };
            home.world(|world| world.see_allocation(at, layout));
            let own = if what < 3 { &mut slots } else { &mut runs };
            own.push((at, layout));
        } else if what == 7 {
            home.trim();
        } else if what == 6 && single.is_empty() {
            if let Ok(id) = home.place.pool.alloc_id(home.cpu, home.mask, home.hook) {
                let holder = Holder::Single(home.cpu);
                home.world(|world| {
                    let at = id.address as usize;
                    world.turn(at, |was| was == Holder::Pool, holder, "single");
                });
                single.push(id);
            }
        } else {
            let own = if size.is_multiple_of(2) {
                &mut slots
            } else {
                &mut runs
            };
            if own.is_empty() {
                give_page(home, single.pop());
            } else {
                give_memory(home, own.swap_remove((size >> 1) % own.len()));
            }
        }
        drop(held);
    }
    for own in runs.into_iter().chain(slots) {
        give_memory(home, own);
    }
    give_page(home, single.pop());
}

fn give_memory(home: &LabHeap<'_>, (at, layout): (usize, Layout)) {
    // Somebody else can have it as soon as the heap has it again.
    let was = home.world(|world| world.live.remove(&at));
    home.world(|world| world.insist(was.is_some(), || format!("{at:#x} was not alive")));
    home.release(at, layout);
}

fn give_page(home: &LabHeap<'_>, id: Option<FrameId>) {
    let Some(id) = id else { return };
    let own = Holder::Single(home.cpu);
    home.world(|world| {
        let at = id.address as usize;
        world.turn(at, |was| was == own, Holder::Pool, "single");
    });
    let freed = home.place.pool.free_id(id, home.cpu, home.mask, home.hook);
    home.world(|world| {
        world.insist(freed == Ok(FreeOutcome::Freed), || {
            format!("{id:?}: {freed:?}")
        });
    });
}

const HEAP_STEPS: usize = 40;

/// The memory of a machine: enough for every request, or little with holes in it.
fn heap_ranges(plenty: bool, seed: u64) -> Vec<core::ops::Range<u64>> {
    const BLOCK: u64 = HEAP_BLOCK_PAGES as u64 * PAGE;
    if plenty {
        // On both sides of 512 MiB.
        let high = HIGH_RAM_THRESHOLD - 8 * BLOCK;
        return vec![BLOCK..13 * BLOCK, high..high + 16 * BLOCK];
    }
    let mut rng = seed ^ 0x7E47;
    // The first block does not have to begin where a word of the bitmap does.
    let first = BLOCK + splitmix64(&mut rng) % 40 * PAGE;
    let others = (4..7).flat_map(|word| {
        let word = word * BLOCK;
        let cuts = splitmix64(&mut rng);
        let (one, two, three) = (cuts % 20, 21 + (cuts >> 8) % 20, 42 + (cuts >> 16) % 23);
        [
            word + one * PAGE..word + two * PAGE,
            word + three * PAGE..word + BLOCK,
        ]
    });
    let ranges = core::iter::once(first..first + BLOCK).chain(others);
    ranges.filter(|range| !range.is_empty()).collect()
}

fn heap_seed(seed: u64, how: HeapCampaign) -> HeapReport {
    let pool = Box::new(BootFrames::empty());
    let ranges = heap_ranges(how.plenty, seed);
    let mut world = HeapWorld::default();
    for page in ranges
        .iter()
        .cloned()
        .flat_map(|range| range.step_by(PAGE as usize))
    {
        world.pages.insert(page as usize, Holder::Pool);
    }
    let mut report = HeapReport::default();
    let all = world.pages.len();
    let ready = pool.init(0, ranges).is_ok()
        && pool.prepare_heap(|_, _| true)
        && pool.census_twice() == Ok(all);
    let masks: Vec<_> = (0..how.cpus).map(|_| AtomicIrqMask::new(false)).collect();
    let ended = pool.with_heap(|base, _| {
        let first = HeapBlock {
            base: base as usize,
            pages: u64::MAX,
        };
        let mut heap = Box::new(KernelHeap::disabled());
        heap.start(first.base, HeapBudget::unlimited())?;
        for page in first.addresses() {
            world.turn(
                page,
                |was| was == Holder::Pool,
                Holder::Heap,
                "the first block",
            );
        }
        world.blocks = vec![first];
        let place = HeapPlace {
            heap: IrqSpinMutex::new(0x7E47, heap),
            pool: &pool,
            world: Mutex::new(world),
            slip: how.slip,
        };
        let outer = IrqSpinMutex::new(0x7E48, 0);
        let mode = if seed.is_multiple_of(2) {
            ScheduleMode::Uniform
        } else {
            ScheduleMode::pct(2, 1 << 11).expect("valid PCT mode")
        };
        let run = cpu::explore_with_mode(how.cpus, mode, seed ^ 0x7E47_0000, 1 << 19, |vcpu| {
            let hook = LabYield::new(vcpu);
            let cpu = hook.id();
            let home = LabHeap {
                place: &place,
                cpu,
                mask: &masks[cpu],
                hook: &hook,
                holds: Cell::new(false),
            };
            use_heap(&home, how, &outer, seed ^ ((cpu as u64 + 1) << 40));
            hook.finish()
        });
        let last = LabHeap {
            place: &place,
            cpu: 0,
            mask: &masks[0],
            hook: &NoopYield,
            holds: Cell::new(false),
        };
        let finished = last.finish();
        report = last.world(|world| {
            if let Err(stop) = &run {
                world.insist(false, || format!("the lab stopped: {stop:?}"));
            }
            world.insist(finished.is_ok(), || format!("{finished:?}"));
            let away = (world.pages.iter())
                .find(|&(page, &holder)| {
                    holder != Holder::Pool && !first.addresses().any(|own| own == *page)
                })
                .map(|(page, holder)| format!("{page:#x} is missing: {holder:?}"));
            world.insist(away.is_none(), || away.clone().unwrap_or_default());
            std::mem::take(&mut world.report)
        });
        report.contended = [
            place.heap.raw().stats().contended,
            pool.lock_stats().contended,
        ];
        finished.map(|_| ())
    });
    let whole = pool.available() == all && pool.verify_invariants().is_ok();
    if !(ready && ended.is_ok() && whole && !masks.iter().any(IrqMask::is_masked)) {
        report.first_divergence.get_or_insert_with(|| {
            format!(
                "at the end: ready {ready}, {ended:?}, {} pages of {all}",
                pool.available()
            )
        });
    }
    report
}

/// Processors allocate and release memory of the kernel's heap, which grows and shrinks over the
/// pool meanwhile. It ends at the first divergence.
pub fn run_heap_campaign(seeds: core::ops::Range<u64>, how: HeapCampaign) -> HeapReport {
    let mut total = HeapReport::default();
    for seed in seeds {
        let one = heap_seed(seed, how);
        total.seeds += 1;
        total.allocations += one.allocations;
        total.refusals += one.refusals;
        total.taken += one.taken;
        total.unused += one.unused;
        total.most_blocks = total.most_blocks.max(one.most_blocks);
        for (sum, more) in total.contended.iter_mut().zip(one.contended) {
            *sum += more;
        }
        if let Some(what) = one.first_divergence {
            total.first_divergence = Some(format!("seed={seed} {how:?}: {what}"));
            break;
        }
    }
    total
}
