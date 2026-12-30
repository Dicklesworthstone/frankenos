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
//!    them back while several processors use it (`fos-7pojb`), and their caches
//!    of small objects in front of it (`fos-gmu0o.20`).
//! 6. The processors' caches in front of the pool. A model follows every page
//!    through them (`fos-gmu0o.20`).
#![forbid(unsafe_code)]

use std::alloc::Layout;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Mutex;

use fos_frame_api::mm::{
    HEAP_BLOCK_PAGES, HeapBlock, HeapBudget, HeapCache, HeapHome, HeapMarks, KernelHeap,
    SLAB_CLASS_COUNT, SLAB_CLASSES, cache_room,
};
use fos_frame_mm::{
    AllocFault, BootFrames, FrameError, FrameId, FrameLock, FreeOutcome, HIGH_RAM_THRESHOLD, PAGE,
    PAGE_CACHES,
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
    // Each CPU first looks into its own cache, which is closed. Then CPU 0 yields inside
    // the unlocked read-modify-write, and CPU 1 reads the identical free bit and receives
    // the identical frame!
    #[expect(
        clippy::let_underscore_must_use,
        reason = "negative-control schedule expects race outcomes captured directly into shared outputs"
    )]
    let _ = cpu::run(2, &[0, 1, 0, 1, 0, 1], |vcpu| {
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
// 5. The Kernel's Heap, the Pool Below It (`fos-7pojb`), and the Processors' Caches in Front of It
//    (`fos-gmu0o.20`)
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
    /// An object in a cache moves to those of the next smaller class.
    OtherClass,
    /// An object lies in a cache twice.
    TwoPlaces,
    /// When half a stack goes back, one object of the rest is forgotten.
    LosesOne,
    /// Before a refusal only the own cache is emptied.
    OwnOnly,
    /// Before a refusal the caches may open again too early.
    OpensEarly,
    /// The own cache is changed without its lock.
    Unlocked,
    /// Everybody counts as the one who changes the volume.
    Everybody,
    /// Whoever changes the volume counts as somebody else as soon as the step has begun, as a
    /// thread would that is known by its processor and moves to another one.
    Moves,
    /// Whoever changes the volume is refused what the kept block has room for.
    RefusesStep,
    /// A step of the volume never ends.
    StepStays,
    /// Something that a step has asked for is still there after it.
    Outlives,
    /// The kept block does not go back to the pool.
    KeepsBlock,
}

/// What memory the machine has.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HeapMemory {
    /// Enough for everything that they ask for.
    Plenty,
    /// Little, and full of holes.
    Holes,
    /// The first block of the heap, and most of that is in use. They ask for small objects there.
    OneBlock,
    /// Two later blocks of the heap have one address and different pages. The pool has a whole
    /// block. Each of two callers does one thing, and the first one stops once for the second.
    OneAddress,
    /// The first block alone. Two pages in a row are free but for an object in the cache of the
    /// second caller. They do as with [`Self::OneAddress`].
    OneRow,
    /// As [`Self::OneBlock`], with a few pages in the pool and a block that is kept for the volume
    /// (`fos-hs0yo.2`). One caller at a time changes that, and the others take what they can get.
    Kept,
}

impl HeapMemory {
    /// How many things a caller can do where the first one stops for the second.
    const fn parts(self) -> Option<u64> {
        match self {
            Self::OneAddress => Some(6),
            Self::OneRow => Some(2),
            Self::Plenty | Self::Holes | Self::OneBlock | Self::Kept => None,
        }
    }
}

/// The number of the cache of a processor that has none.
pub const NO_CACHE: usize = usize::MAX;

#[derive(Clone, Copy, Debug)]
pub struct HeapCampaign {
    /// For each caller the number of the cache of the processor on which it is. Two callers with
    /// one number are threads of the same processor. Each can go on between two steps of the other.
    pub homes: &'static [usize],
    pub memory: HeapMemory,
    pub slip: HeapSlip,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct HeapReport {
    pub seeds: u64,
    pub allocations: usize,
    pub refusals: usize,
    /// Those of them that the model could judge: of small objects, and of whole pages.
    pub judged: [usize; 2],
    /// Blocks that the pool gave.
    pub taken: usize,
    /// Those of them that were not needed any more when they arrived.
    pub unused: usize,
    /// The most blocks that the heap had at once.
    pub most_blocks: usize,
    /// For each class the calls that took the lock of the own cache and no other.
    pub alone: [usize; SLAB_CLASS_COUNT],
    /// Those of them that gave back what another caller had got.
    pub foreign: usize,
    /// How often objects went from the heap into a cache, back because that was full, and back
    /// because somebody wanted all caches empty.
    pub moves: [usize; 3],
    /// How often a cache had something again when its caller came back with the heap's lock.
    pub second_looks: usize,
    /// How often somebody had to wait for the heap's lock, and for the pool's.
    pub contended: [u64; 2],
    /// How often the first caller stopped for the second.
    pub stopped: usize,
    /// How often a block with another address came into the place at which a release was looking.
    pub swapped: usize,
    /// The refusals while the pool had pages all the time, but too few of them in a row.
    pub scattered: usize,
    /// The steps of the volume, and how often others were refused something during one.
    pub steps: [usize; 2],
    /// What the kept block served: small requests, and those of whole pages.
    pub kept: [usize; 2],
    /// The most of its pages that were out at once.
    pub most_kept: usize,
    pub first_divergence: Option<String>,
}

impl HeapReport {
    fn add(&mut self, one: Self) {
        fn sum<T: core::ops::AddAssign + Copy, const N: usize>(total: &mut [T; N], one: [T; N]) {
            for (total, one) in total.iter_mut().zip(one) {
                *total += one;
            }
        }
        self.seeds += 1;
        self.allocations += one.allocations;
        self.refusals += one.refusals;
        sum(&mut self.judged, one.judged);
        self.taken += one.taken;
        self.unused += one.unused;
        self.most_blocks = self.most_blocks.max(one.most_blocks);
        sum(&mut self.alone, one.alone);
        self.foreign += one.foreign;
        sum(&mut self.moves, one.moves);
        self.second_looks += one.second_looks;
        sum(&mut self.contended, one.contended);
        self.stopped += one.stopped;
        self.swapped += one.swapped;
        self.scattered += one.scattered;
        sum(&mut self.steps, one.steps);
        sum(&mut self.kept, one.kept);
        self.most_kept = self.most_kept.max(one.most_kept);
        self.first_divergence = one.first_divergence;
    }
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
    /// The heap keeps it for the volume.
    Kept,
    /// A processor has taken it by itself.
    Single(usize),
}

/// What lies at an address that the heap has given to somebody.
#[derive(Clone, Copy, Debug)]
struct Living {
    size: usize,
    /// The caller that got it.
    by: usize,
    /// This caller gives it back just now. Others can have its place before that call returns.
    leaves: Option<usize>,
}

/// A request that is under way.
#[derive(Clone, Copy, Debug)]
struct HeapCall {
    /// So many pages or objects at most can be its own already.
    most: usize,
    began: u64,
}

/// The class of the object that a request gets, or `None` for whole pages.
fn class_of(layout: Layout) -> Option<usize> {
    let size = layout.size().max(layout.align());
    SLAB_CLASSES.iter().position(|&class| size <= class)
}

/// What has to be true of the pages and of the heap's memory, whoever does what.
#[derive(Default)]
struct HeapWorld {
    pages: BTreeMap<usize, Holder>,
    /// The pages that the pool can give, and since which event it can.
    pooled: BTreeMap<usize, u64>,
    blocks: Vec<HeapBlock>,
    /// The block that is kept for the volume, and the caller that changes the volume now.
    kept: Option<HeapBlock>,
    in_step: Option<usize>,
    live: BTreeMap<usize, Living>,
    /// The number of the last event.
    now: u64,
    /// The pages of the heap in which nothing lies, and since which event that is so.
    quiet: BTreeMap<usize, u64>,
    /// The class of a page in which somebody has an object, and since which event somebody always
    /// had one.
    slabs: BTreeMap<usize, (usize, u64)>,
    /// The event at which the last object at an address was back.
    back: BTreeMap<usize, u64>,
    /// The requests under way, by their callers.
    calls: BTreeMap<usize, HeapCall>,
    /// What somebody has offered, for whoever wants to give it back.
    basket: Vec<(usize, Layout)>,
    report: HeapReport,
}

/// The pages in which something of this size lies.
fn pages_of(at: usize, size: usize) -> impl Iterator<Item = usize> {
    let page = PAGE as usize;
    (at / page * page..at + size).step_by(page)
}

impl HeapWorld {
    fn insist(&mut self, right: bool, what: impl FnOnce() -> String) {
        if !right {
            self.report.first_divergence.get_or_insert_with(what);
        }
    }

    fn turn(&mut self, page: usize, right: impl FnOnce(Holder) -> bool, to: Holder, what: &str) {
        let was = self.pages.insert(page, to);
        self.pooled.remove(&page);
        self.insist(was.is_some_and(right), || {
            format!("{what} {page:#x}: {was:?}, now {to:?}")
        });
    }

    /// The call that gave these pages to the pool has just returned.
    fn see_pooled(&mut self, pages: impl IntoIterator<Item = usize>) {
        self.now += 1;
        let now = self.now;
        self.pooled
            .extend(pages.into_iter().map(|page| (page, now)));
    }

    /// What lies in a page or reaches into it.
    fn inside(&self, page: usize) -> impl Iterator<Item = Living> {
        let before = self.live.range(..page).next_back();
        let before = before.filter(|&(&at, living)| at + living.size > page);
        let within = self.live.range(page..page + PAGE as usize);
        before.into_iter().chain(within).map(|(_, &living)| living)
    }

    fn is_in_use(&self, page: usize) -> bool {
        self.inside(page).any(|living| living.leaves.is_none())
    }

    /// `cpu` has the heap's lock and leaves it with these blocks.
    fn see_blocks(&mut self, cpu: usize, blocks: Vec<HeapBlock>) {
        if blocks == self.blocks {
            return;
        }
        self.now += 1;
        let pages = |blocks: &[HeapBlock]| -> BTreeSet<usize> {
            blocks.iter().flat_map(|block| block.addresses()).collect()
        };
        let (before, after) = (pages(&self.blocks), pages(&blocks));
        for &page in after.difference(&before) {
            let right =
                |was| matches!(was, Holder::Moving { cpu: who, clean: true, .. } if who == cpu);
            self.turn(page, right, Holder::Heap, "joins the heap");
            self.quiet.insert(page, self.now);
        }
        for &page in before.difference(&after) {
            let in_use = self.is_in_use(page);
            self.insist(!in_use, || format!("{page:#x} leaves the heap in use"));
            self.quiet.remove(&page);
            self.slabs.remove(&page);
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

    /// `cpu` has the heap's lock and leaves it with this block kept for the volume.
    fn see_kept(&mut self, cpu: usize, kept: Option<HeapBlock>) {
        if kept == self.kept {
            return;
        }
        self.now += 1;
        let before = std::mem::replace(&mut self.kept, kept);
        for page in kept.into_iter().flat_map(HeapBlock::addresses) {
            let right =
                |was| matches!(was, Holder::Moving { cpu: who, clean: true, .. } if who == cpu);
            self.turn(page, right, Holder::Kept, "is kept");
        }
        for page in before.into_iter().flat_map(HeapBlock::addresses) {
            let in_use = self.is_in_use(page);
            self.insist(!in_use, || {
                format!("{page:#x} leaves the kept block in use")
            });
            let moving = Holder::Moving {
                cpu,
                clean: false,
                used: true,
            };
            self.turn(
                page,
                |was| was == Holder::Kept,
                moving,
                "leaves the kept block",
            );
        }
    }

    fn is_kept(&self, at: usize) -> bool {
        self.pages.get(&(at / PAGE as usize * PAGE as usize)) == Some(&Holder::Kept)
    }

    fn begin(&mut self, cpu: usize, most: usize) {
        self.now += 1;
        let began = self.now;
        self.calls.insert(cpu, HeapCall { most, began });
    }

    /// The heap has given this memory to `cpu`, which had asked for it.
    fn see_allocation(&mut self, cpu: usize, at: usize, layout: Layout) {
        self.now += 1;
        self.calls.remove(&cpu);
        let (size, end) = (layout.size(), at + layout.size());
        // Whoever changes the volume gets pages of the kept block, and nobody else does.
        let in_step = self.in_step == Some(cpu);
        let holder = if in_step { Holder::Kept } else { Holder::Heap };
        let inside = pages_of(at, size).all(|page| self.pages.get(&page) == Some(&holder));
        let over = |&(&other, living): &(&usize, &Living)| other + living.size > at;
        let over: Vec<(usize, Living)> = (self.live.range(..end).rev())
            .take_while(over)
            .map(|(&other, &living)| (other, living))
            .collect();
        let alone = over.iter().all(|(_, living)| living.leaves.is_some());
        self.insist(inside && alone && at.is_multiple_of(layout.align()), || {
            format!("{at:#x} {layout:?}: inside {holder:?} {inside}, alone {alone}")
        });
        for (other, _) in over {
            self.live.remove(&other);
        }
        let living = Living {
            size,
            by: cpu,
            leaves: None,
        };
        self.live.insert(at, living);
        self.report.allocations += 1;
        if in_step {
            self.report.kept[usize::from(class_of(layout).is_none())] += 1;
            return;
        }
        for page in pages_of(at, size) {
            self.quiet.remove(&page);
            match class_of(layout) {
                Some(class) => {
                    let since = (class, self.now);
                    let slab = self.slabs.entry(page).or_insert(since);
                    if slab.0 != class {
                        *slab = since;
                    }
                }
                None => drop(self.slabs.remove(&page)),
            }
        }
    }

    /// `cpu` begins to give this back. The result is the caller that got it.
    fn see_leaving(&mut self, cpu: usize, at: usize) -> Option<usize> {
        self.now += 1;
        let living = self.live.get_mut(&at).filter(|it| it.leaves.is_none());
        let Some(living) = living else {
            self.insist(false, || format!("{at:#x} was not alive"));
            return None;
        };
        living.leaves = Some(cpu);
        let Living { size, by, .. } = *living;
        // Without this one, the heap may do with the page what it likes.
        for page in pages_of(at, size) {
            if !self.is_in_use(page) {
                self.slabs.remove(&page);
            }
        }
        Some(by)
    }

    /// The call in which `cpu` gave this back has returned.
    fn see_return(&mut self, cpu: usize, at: usize) {
        self.now += 1;
        // Otherwise somebody has its place already.
        let gone = self
            .live
            .get(&at)
            .filter(|living| living.leaves == Some(cpu));
        let Some(&Living { size, .. }) = gone else {
            return;
        };
        self.live.remove(&at);
        self.back.insert(at, self.now);
        for page in pages_of(at, size) {
            if self.pages.get(&page) == Some(&Holder::Heap) && self.inside(page).next().is_none() {
                self.quiet.insert(page, self.now);
            }
        }
    }

    /// The heap has refused what `cpu` had asked for.
    fn see_refusal(&mut self, cpu: usize, layout: Layout) {
        self.now += 1;
        self.report.refusals += 1;
        let Some(HeapCall { began, .. }) = self.calls.remove(&cpu) else {
            return;
        };
        let in_step = self.in_step == Some(cpu);
        self.insist(!in_step, || {
            format!("{layout:?} is refused in a step of the volume")
        });
        self.report.steps[1] += usize::from(self.in_step.is_some());
        let (pages, pooled) = (
            layout.size().div_ceil(PAGE as usize),
            self.longest_pooled_run(began),
        );
        self.report.scattered += usize::from(pooled > 0);
        self.insist(pooled < pages, || {
            format!("{layout:?} is refused: the pool had {pooled} pages in a row all the time")
        });
        // The others that ask for something may have it already.
        let others: usize = self.calls.values().map(|call| call.most).sum();
        let (free, enough) = match class_of(layout) {
            Some(class) => (self.free_objects(class, began), others + 1),
            // A single page in the middle can be what is missing in a row.
            None if others != 0 => return,
            None => (self.longest_free_run(began), pages),
        };
        self.report.judged[usize::from(class_of(layout).is_none())] += 1;
        self.insist(free < enough, || {
            format!(
                "{layout:?} is refused: {free} were free all the time, others may have {others}"
            )
        });
    }

    /// Whether nothing has been in this page of the heap since before `began`.
    fn is_free_since(&self, page: usize, began: u64) -> bool {
        self.quiet.get(&page).is_some_and(|&since| since < began)
    }

    /// How many objects of a class the heap could have given at any time since before `began`: one
    /// in each page in which nothing was, and the free ones between others of the class.
    fn free_objects(&self, class: usize, began: u64) -> usize {
        let quiet = self.quiet.values().filter(|&&since| since < began).count();
        let slabs = (self.slabs.iter()).filter(|(_, slab)| slab.0 == class && slab.1 < began);
        let slots =
            slabs.flat_map(|(&page, _)| (page..page + PAGE as usize).step_by(SLAB_CLASSES[class]));
        let is_free = |at: &usize| {
            !self.live.contains_key(at) && self.back.get(at).is_none_or(|&back| back < began)
        };
        quiet + slots.filter(is_free).count()
    }

    /// The most pages in a row that the pool could have given at any time since before `began`. It
    /// gives only those with one word in its bitmap at once.
    fn longest_pooled_run(&self, began: u64) -> usize {
        let block = HEAP_BLOCK_PAGES * PAGE as usize;
        let (mut longest, mut run, mut next) = (0, 0, 0);
        for (&page, _) in self.pooled.iter().filter(|&(_, &since)| since < began) {
            let goes_on = page == next && !page.is_multiple_of(block);
            run = if goes_on { run + 1 } else { 1 };
            next = page + PAGE as usize;
            longest = longest.max(run);
        }
        longest
    }

    /// The same for the blocks of the heap.
    fn longest_free_run(&self, began: u64) -> usize {
        let mut longest = 0;
        for block in &self.blocks {
            let (mut run, mut next) = (0, 0);
            for page in block.addresses() {
                if !self.is_free_since(page, began) {
                    run = 0;
                } else if page == next {
                    run += 1;
                } else {
                    run = 1;
                }
                next = page + PAGE as usize;
                longest = longest.max(run);
            }
        }
        longest
    }
}

/// The real heap, the real caches and the real pool, each behind its real lock.
struct HeapPlace<'a> {
    heap: IrqSpinMutex<Box<KernelHeap>>,
    marks: HeapMarks,
    caches: Vec<IrqSpinMutex<HeapCache>>,
    pool: &'a BootFrames,
    world: Mutex<HeapWorld>,
}

/// A lock that a call takes. All of those of the pool count as one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum HeapLock {
    Heap,
    Cache(usize),
    Pool,
}

/// What the call under way is about: a class, and whether an object of it comes back.
#[derive(Clone, Copy, Debug)]
struct About {
    class: usize,
    comes_back: bool,
}

/// One caller there.
struct LabHeap<'a> {
    place: &'a HeapPlace<'a>,
    cpu: usize,
    /// The number of its cache.
    own: usize,
    mask: &'a AtomicIrqMask,
    hook: &'a dyn YieldHook,
    slip: HeapSlip,
    /// It has the heap's lock.
    holds: Cell<bool>,
    /// The cache of which it has the lock.
    at_cache: Cell<Option<usize>>,
    about: Cell<Option<About>>,
    /// The locks that the call under way has taken so far.
    locks: RefCell<Vec<HeapLock>>,
    /// How often it has asked the pool for a block.
    asked: Cell<usize>,
    /// The first look at the own cache was enough.
    served: Cell<bool>,
}

impl<'a> LabHeap<'a> {
    fn new(
        place: &'a HeapPlace<'a>,
        (cpu, own): (usize, usize),
        mask: &'a AtomicIrqMask,
        hook: &'a dyn YieldHook,
        slip: HeapSlip,
    ) -> Self {
        Self {
            place,
            cpu,
            own,
            mask,
            hook,
            slip,
            holds: Cell::new(false),
            at_cache: Cell::new(None),
            about: Cell::new(None),
            locks: RefCell::new(Vec::new()),
            asked: Cell::new(0),
            served: Cell::new(false),
        }
    }

    fn world<T>(&self, op: impl FnOnce(&mut HeapWorld) -> T) -> T {
        op(&mut self.place.world.lock().expect("world"))
    }

    fn away_from_every_lock(&self, what: &str) {
        let (holds, cache) = (self.holds.get(), self.at_cache.get());
        self.world(|world| {
            world.insist(!holds && cache.is_none(), || {
                format!("{what} beneath a lock: the heap's {holds}, that of a cache {cache:?}")
            });
        });
    }

    /// Run `op` with a cache and its lock. The results after that of `op` are the numbers of its
    /// objects before and after that.
    fn step_at_cache<T>(
        &self,
        at: usize,
        op: impl FnOnce(&mut HeapCache) -> T,
    ) -> Option<(T, [[usize; SLAB_CLASS_COUNT]; 2])> {
        let lock = self.place.caches.get(at)?;
        self.hook.yield_at("heap_before_cache");
        let other = self.at_cache.replace(Some(at));
        self.world(|world| {
            world.insist(other.is_none(), || {
                format!("cache {at} beneath cache {other:?}")
            });
        });
        let is_first = self.locks.borrow().is_empty();
        self.locks.borrow_mut().push(HeapLock::Cache(at));
        let mut cache = lock.lock(self.cpu, self.mask, self.hook);
        self.hook.yield_at("heap_under_cache");
        let counts = |cache: &HeapCache| -> [usize; SLAB_CLASS_COUNT] {
            core::array::from_fn(|class| cache.count(class))
        };
        let before = counts(&cache);
        if is_first && let Some(About { class, comes_back }) = self.about.get() {
            let has_room = cache.is_open() && before[class] < cache_room(class);
            self.served.set(if comes_back {
                has_room
            } else {
                before[class] != 0
            });
        }
        let done = if self.slip == HeapSlip::Unlocked && !self.holds.get() {
            let mut own = std::mem::replace(&mut *cache, HeapCache::closed());
            drop(cache);
            self.hook.yield_at("heap_unlocked");
            let done = op(&mut own);
            self.hook.yield_at("heap_unlocked");
            cache = lock.lock(self.cpu, self.mask, self.hook);
            *cache = own;
            done
        } else {
            op(&mut cache)
        };
        let after = counts(&cache);
        if let Some(About { class, .. }) = self.about.get() {
            self.slip_in_a_cache(&mut cache, class, before[class]);
        }
        drop(cache);
        self.at_cache.set(None);
        self.hook.yield_at("heap_after_cache");
        Some((done, [before, after]))
    }

    /// The planted mistakes in a cache that had so many objects of the class before.
    fn slip_in_a_cache(&self, cache: &mut HeapCache, class: usize, before: usize) {
        let has_room = |class: usize| cache.count(class) < cache_room(class);
        let (has_twin, has_smaller) = (has_room(class), class != 0 && has_room(class - 1));
        match self.slip {
            HeapSlip::OtherClass if has_smaller => {
                if let Some(spot) = cache.pop(class) {
                    cache.push(class - 1, spot);
                }
            }
            HeapSlip::TwoPlaces if has_twin => {
                if let Some(spot) = cache.pop(class) {
                    cache.push(class, spot);
                    cache.push(class, spot);
                }
            }
            HeapSlip::LosesOne if cache.count(class) + 1 < before => drop(cache.pop(class)),
            _ => {}
        }
    }

    /// Make one call of the heap, and look at its locks. The caller's own cache comes first. If it
    /// can serve the call, that is the only lock. Otherwise the caller takes the heap's once and
    /// its own again beneath it, and goes on only if a block comes from the pool or goes there.
    fn call<T>(&self, about: Option<About>, call: impl FnOnce() -> T) -> T {
        self.about.set(about);
        self.locks.borrow_mut().clear();
        self.asked.set(0);
        self.served.set(false);
        let done = call();
        self.about.set(None);
        let locks = self.locks.take();
        let own = HeapLock::Cache(self.own);
        let is_cached = about.is_some() && self.own < self.place.caches.len();
        let closed = self.place.marks.is_closed();
        self.world(|world| {
            world.insist(!closed, || format!("the books are wrong after {about:?}"));
            let first: &[HeapLock] = match (is_cached, self.served.get()) {
                (true, true) => &[own],
                (true, false) => &[own, HeapLock::Heap, own],
                (false, _) => &[HeapLock::Heap],
            };
            // Only with a full table would nobody ask the pool, and it never gets full here.
            let rest = locks.strip_prefix(first);
            let right = rest.is_some_and(|rest| match rest {
                [] => true,
                [next, ..] => !self.served.get() && *next == HeapLock::Pool,
            });
            world.insist(right, || {
                format!("{about:?} takes the locks {locks:?}, not {first:?}")
            });
            if let Some(About { class, .. }) = about.filter(|_| locks == [own]) {
                world.report.alone[class] += 1;
            }
        });
        done
    }

    /// Ask the heap for memory.
    fn get(&self, layout: Layout) -> Option<usize> {
        let class = class_of(layout);
        let pages = layout.size().div_ceil(PAGE as usize);
        let in_step = self.is_in_step();
        let most = match class {
            _ if in_step => 0,
            Some(_) => 1,
            None => pages,
        };
        self.world(|world| world.begin(self.cpu, most));
        // In a step of the volume no cache serves it, and the heap's lock is enough.
        let about = class.filter(|_| !in_step).map(|class| About {
            class,
            comes_back: false,
        });
        let got = self.call(about, || {
            if self.slip == HeapSlip::OpensEarly {
                Early(self).allocate(layout)
            } else if in_step && self.slip == HeapSlip::RefusesStep {
                self.with(|_| None)
            } else {
                self.allocate(layout)
            }
        });
        self.world(|world| match got {
            Some(at) => world.see_allocation(self.cpu, at, layout),
            None => {
                world.see_refusal(self.cpu, layout);
                // Others can give a block back after the first time.
                let asked = self.asked.get();
                world.insist(asked == 2, || {
                    format!("{layout:?} is refused: the pool was asked {asked} times")
                });
            }
        });
        got
    }

    /// Give memory back to the heap.
    fn put(&self, (at, layout): (usize, Layout)) {
        let by = self.world(|world| world.see_leaving(self.cpu, at));
        let is_kept = self.world(|world| world.is_kept(at));
        let about = class_of(layout).filter(|_| !is_kept).map(|class| About {
            class,
            comes_back: true,
        });
        self.call(about, || self.release(at, layout));
        self.world(|world| {
            world.see_return(self.cpu, at);
            let is_foreign = self.served.get() && by != Some(self.cpu);
            world.report.foreign += usize::from(is_foreign);
        });
        if self.slip == HeapSlip::InUse {
            let busy = self.world(|world| {
                let mut later = world.blocks.iter().skip(1).copied();
                later.find(|block| block.addresses().any(|page| world.is_in_use(page)))
            });
            if let Some(block) = busy {
                self.give_back(block);
            }
        }
    }

    /// Give back what somebody has offered, or offer something.
    fn exchange(&self, own: &mut Vec<(usize, Layout)>, pick: usize, most: usize) {
        let offered = self.world(|world| {
            if world.basket.len() < most && !own.is_empty() {
                world.basket.push(own.swap_remove(pick % own.len()));
                return None;
            }
            world.basket.pop()
        });
        if let Some(offered) = offered {
            self.put(offered);
        }
    }

    /// Give back what lies in the basket. Whoever offers something does this at its end.
    fn empty_basket(&self) {
        while let Some(offered) = self.world(|world| world.basket.pop()) {
            self.put(offered);
        }
    }

    fn is_in_step(&self) -> bool {
        self.world(|world| world.in_step == Some(self.cpu))
    }

    /// A step of the volume. The caller has the volume's lock, and `own` is what it had before.
    ///
    /// When it asks for something it has at most five things: one of up to eight pages, and others of
    /// up to two. With the large one at least 48 pages of the kept block are free in at most six
    /// gaps, and nothing larger than two pages comes. Without it 54 are free, and one of the gaps
    /// has nine. So the next thing fits, however the others lie. It does so with a further small
    /// thing in the way, too, which is what [`HeapSlip::Outlives`] leaves there.
    fn change_volume(&self, own: &mut Vec<(usize, Layout)>, rng: &mut u64) {
        const MOST_THINGS: usize = 6;
        let page = PAGE as usize;
        let is_large = |&(_, layout): &(usize, Layout)| layout.size() > 2 * page;
        self.with_kept(|| {
            let is_first = self.world(|world| {
                world.in_step = Some(self.cpu);
                world.report.steps[0] += 1;
                world.report.steps[0] == 1
            });
            let mut things = Vec::new();
            for _ in 0..2 * MOST_THINGS {
                let word = splitmix64(rng);
                let (what, size) = (word % 8, (word >> 8) as usize);
                if what == 0 && !own.is_empty() {
                    // Something from before the step goes back where it came from.
                    self.put(own.swap_remove(size % own.len()));
                } else if things.len() == MOST_THINGS || what < 3 && !things.is_empty() {
                    self.put(things.swap_remove(size % things.len()));
                } else {
                    let most = match what {
                        3 if !things.iter().any(is_large) => 8 * page,
                        3 | 4 => 2 * page,
                        _ => 512,
                    };
                    let align = 1 << ((word >> 40) % 13);
                    let layout = Layout::from_size_align(1 + size % most, align);
                    let layout = layout.expect("a page at most");
                    let got = if (word >> 48).is_multiple_of(4) {
                        self.with_kept(|| self.get(layout))
                    } else {
                        self.get(layout)
                    };
                    things.extend(got.map(|at| (at, layout)));
                }
            }
            if is_first && self.slip == HeapSlip::Outlives {
                let small = things.iter().position(|thing| !is_large(thing));
                own.extend(small.map(|at| things.swap_remove(at)));
            }
            for thing in things {
                self.put(thing);
            }
            self.world(|world| world.in_step = None);
        });
        if self.slip == HeapSlip::StepStays {
            self.with(|heap| heap.begin_step(self.marks(), self.who()));
        }
    }
}

/// A caller that lets the caches open again before it looks for the last time.
struct Early<'a, 'b>(&'a LabHeap<'b>);

impl HeapHome for Early<'_, '_> {
    fn with<T>(&self, op: impl FnOnce(&mut KernelHeap) -> T) -> T {
        self.0.with(op)
    }

    fn marks(&self) -> &HeapMarks {
        self.0.marks()
    }

    fn with_own<T>(&self, op: impl FnOnce(usize, &mut HeapCache) -> T) -> Option<T> {
        self.0.with_own(op)
    }

    fn with_cache<T>(&self, at: usize, op: impl FnOnce(&mut HeapCache) -> T) -> Option<T> {
        self.0.with_cache(at, op)
    }

    fn with_empty_caches<T>(&self, op: impl FnOnce() -> T) -> T {
        self.0.with_empty_caches(|| ());
        op()
    }

    fn take_block(&self, run: usize) -> Option<HeapBlock> {
        self.0.take_block(run)
    }

    fn give_block(&self, block: HeapBlock) {
        self.0.give_block(block);
    }

    fn zero(&self, block: HeapBlock) -> bool {
        self.0.zero(block)
    }

    fn who(&self) -> usize {
        self.0.who()
    }
}

impl HeapHome for LabHeap<'_> {
    fn marks(&self) -> &HeapMarks {
        &self.place.marks
    }

    fn with_own<T>(&self, op: impl FnOnce(usize, &mut HeapCache) -> T) -> Option<T> {
        let (done, [before, after]) = self.step_at_cache(self.own, |cache| op(self.own, cache))?;
        if self.holds.get()
            && let Some(About { class, comes_back }) = self.about.get()
        {
            let (before, after) = (before[class], after[class]);
            self.world(|world| {
                let report = &mut world.report;
                if comes_back {
                    report.moves[1] += usize::from(after < before);
                } else {
                    report.moves[0] += usize::from(after > before);
                    report.second_looks += usize::from(after < before);
                }
            });
        }
        Some(done)
    }

    fn with_cache<T>(&self, at: usize, op: impl FnOnce(&mut HeapCache) -> T) -> Option<T> {
        let holds = self.holds.get();
        self.world(|world| {
            world.insist(holds, || format!("cache {at} without the heap's lock"));
        });
        if self.slip == HeapSlip::OwnOnly && at != self.own {
            return None;
        }
        let (done, [before, after]) = self.step_at_cache(at, op)?;
        self.world(|world| world.report.moves[2] += usize::from(before != after));
        Some(done)
    }

    fn with<T>(&self, op: impl FnOnce(&mut KernelHeap) -> T) -> T {
        self.hook.yield_at("heap_before_lock");
        self.away_from_every_lock("the heap's lock");
        self.locks.borrow_mut().push(HeapLock::Heap);
        let mut heap = self.place.heap.lock(self.cpu, self.mask, self.hook);
        self.holds.set(true);
        self.hook.yield_at("heap_under_lock");
        let done = op(&mut heap);
        let (blocks, kept) = (heap.blocks().collect(), heap.kept());
        self.world(|world| {
            world.see_blocks(self.cpu, blocks);
            world.see_kept(self.cpu, kept);
        });
        self.holds.set(false);
        done
    }

    fn take_block(&self, run: usize) -> Option<HeapBlock> {
        self.hook.yield_at("heap_before_pool");
        self.away_from_every_lock("a block");
        self.locks.borrow_mut().push(HeapLock::Pool);
        self.asked.set(self.asked.get() + 1);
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
        if self.slip == HeapSlip::Twice {
            let kept = pool.give_block(base, pages, self.cpu, self.mask, self.hook);
            self.world(|world| world.insist(kept.is_ok(), || format!("{kept:?}")));
        }
        Some(block)
    }

    fn give_block(&self, block: HeapBlock) {
        self.hook.yield_at("heap_before_pool");
        self.away_from_every_lock("the way back");
        self.locks.borrow_mut().push(HeapLock::Pool);
        let unused = self.world(|world| {
            let first = block.addresses().next();
            let holder = first.and_then(|page| world.pages.get(&page));
            let unused = matches!(holder, Some(Holder::Moving { used: false, .. }));
            world.report.unused += usize::from(unused);
            unused
        });
        if unused && self.slip == HeapSlip::Lost {
            return;
        }
        // Where a block is kept, no other one is whole.
        if block.pages == u64::MAX && self.slip == HeapSlip::KeepsBlock {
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
        self.world(|world| {
            world.insist(given.is_ok(), || format!("{block:x?}: {given:?}"));
            world.see_pooled(block.addresses());
        });
    }

    fn zero(&self, block: HeapBlock) -> bool {
        self.away_from_every_lock("zeroing");
        self.hook.yield_at("heap_zero");
        self.world(|world| {
            for page in block.addresses() {
                let was = world.pages.get(&page).copied();
                let Some(Holder::Moving { cpu, used, .. }) = was else {
                    world.insist(false, || format!("zeroes {page:#x}: {was:?}"));
                    continue;
                };
                world.insist(cpu == self.cpu, || format!("zeroes {page:#x}: {was:?}"));
                let clean = !(used && self.slip == HeapSlip::Dirty);
                world
                    .pages
                    .insert(page, Holder::Moving { cpu, clean, used });
            }
        });
        self.hook.yield_at("heap_zero");
        true
    }

    fn between_looks(&self, place: usize) {
        // As long as no place up to it is empty, this is the block there. If it has only left, the next
        // one of the list is not taken for a new one: with [`HeapMemory::OneAddress`] it has the same
        // address.
        let there = || self.world(|world| world.blocks.get(place).copied());
        let before = there();
        self.hook.yield_at("heap_between_looks");
        if let (Some(before), Some(now)) = (before, there()) {
            let is_swapped = now.base != before.base;
            self.world(|world| world.report.swapped += usize::from(is_swapped));
        }
    }

    /// Each caller is a thread of its own, also if two of them share a processor.
    fn who(&self) -> usize {
        match self.slip {
            HeapSlip::Everybody => 0,
            HeapSlip::Moves if self.is_in_step() => usize::MAX / 2,
            _ => self.cpu,
        }
    }
}

/// What one processor does: it allocates, releases, takes single pages and gives blocks back.
fn use_heap(home: &LabHeap<'_>, plenty: bool, outer: &IrqSpinMutex<u64>, mut rng: u64) {
    let page = PAGE as usize;
    // With plenty of memory nobody can be refused: each of the few objects can keep one block from
    // serving a request, and there are more places in the table. Two more objects can lie in the
    // basket.
    let (most_runs, most_slots) = if plenty { (2, 1) } else { (3, 6) };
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
                let least = if plenty { HEAP_BLOCK_PAGES / 2 } else { 0 };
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
            let Some(at) = home.get(layout) else {
                home.world(|world| world.insist(!plenty, || format!("{layout:?} is refused")));
                continue;
            };
            let own = if what < 3 { &mut slots } else { &mut runs };
            own.push((at, layout));
        } else if what == 7 {
            home.trim();
        } else if what == 6 && single.is_empty() {
            single.extend(take_page(home));
        } else {
            let own = if size.is_multiple_of(2) {
                &mut slots
            } else {
                &mut runs
            };
            if own.is_empty() {
                give_page(home, single.pop());
            } else if (size >> 12).is_multiple_of(4) {
                home.exchange(own, size >> 1, 2);
            } else {
                home.put(own.swap_remove((size >> 1) % own.len()));
            }
        }
        drop(held);
    }
    for own in runs.into_iter().chain(slots) {
        home.put(own);
    }
    home.empty_basket();
    give_page(home, single.pop());
}

/// What one caller does where a block is kept for the volume. It takes all the memory that it can
/// get and gives some of it back. Now and then it changes the volume, for which it needs the lock.
fn use_beside_volume(home: &LabHeap<'_>, volume: &IrqSpinMutex<u64>, mut rng: u64) {
    let mut own = Vec::new();
    for _ in 0..HEAP_STEPS {
        let word = splitmix64(&mut rng);
        let (what, size) = (word % 8, (word >> 8) as usize);
        match what {
            0 | 1 => {
                let held = volume.lock(home.cpu, home.mask, home.hook);
                home.change_volume(&mut own, &mut rng);
                drop(held);
            }
            2 if !own.is_empty() => home.put(own.swap_remove(size % own.len())),
            _ => {
                let most = if what < 5 { 4 * PAGE as usize } else { 2048 };
                let layout = Layout::from_size_align(1 + size % most, 8);
                let layout = layout.expect("a small alignment");
                own.extend(home.get(layout).map(|at| (at, layout)));
            }
        }
    }
    for thing in own {
        home.put(thing);
    }
}

/// A caller does so many steps with small objects, and after so many it changes its mind about how
/// many it wants and of which class most of them are.
const OBJECT_STEPS: usize = 5 * OBJECT_PHASE;
const OBJECT_PHASE: usize = 40;

/// What one caller does where there is only one block: for a while it wants many small objects, and
/// then only a few. At times it wants some whole pages.
fn use_objects(home: &LabHeap<'_>, mut rng: u64) {
    let (mut own, mut goal, mut favourite) = (Vec::new(), 0, 0);
    let start = splitmix64(&mut rng) as usize % (2 * OBJECT_PHASE);
    for step in start..start + OBJECT_STEPS {
        let word = splitmix64(&mut rng);
        let (what, pick) = (word % 16, (word >> 8) as usize);
        if step == start || step.is_multiple_of(OBJECT_PHASE) {
            goal = if (step / OBJECT_PHASE).is_multiple_of(2) {
                24 + pick % 40
            } else {
                pick % 6
            };
            favourite = (pick >> 8) % SLAB_CLASS_COUNT;
        }
        match what {
            0 if pick.is_multiple_of(8) => home.trim(),
            1 => home.exchange(&mut own, pick, 8),
            _ if own.len() < goal => {
                let layout = if what == 2 {
                    Layout::from_size_align((1 + pick % 3) * PAGE as usize, PAGE as usize)
                } else {
                    let class = if what < 6 {
                        (pick >> 16) % SLAB_CLASS_COUNT
                    } else {
                        favourite
                    };
                    // More than half of the class, so that it is this one and no other.
                    let most = SLAB_CLASSES[class];
                    let align = 1 << ((pick >> 32) % (most.ilog2() as usize + 1));
                    Layout::from_size_align(most - (pick >> 20) % (most / 2), align)
                };
                let layout = layout.expect("a layout");
                own.extend(home.get(layout).map(|at| (at, layout)));
            }
            _ if !own.is_empty() => home.put(own.swap_remove(pick % own.len())),
            _ => {}
        }
        home.hook.yield_at("heap_between_calls");
        if home.world(|world| world.report.first_divergence.is_some()) {
            break;
        }
    }
    for own in own {
        home.put(own);
    }
    home.empty_basket();
}

/// What callers of the heap have.
type Things = Vec<(usize, Layout)>;

/// What a pair of callers begins with, and what is left of it.
#[derive(Default)]
struct PairThings {
    /// What each of them has.
    own: [Things; 2],
    /// All that lives in the second block of the heap, for whoever comes first.
    block: Things,
    rest: Things,
}

/// So many whole pages.
fn pages_in_a_row(count: usize) -> Layout {
    Layout::from_size_align(count * PAGE as usize, PAGE as usize).expect("a layout")
}

/// An object of this class.
fn object_of(class: usize) -> Layout {
    Layout::from_size_align(SLAB_CLASSES[class], 8).expect("a layout")
}

const LAST_CLASS: usize = SLAB_CLASS_COUNT - 1;

impl LabHeap<'_> {
    fn get_thing(&self, layout: Layout) -> Option<(usize, Layout)> {
        self.get(layout).map(|at| (at, layout))
    }

    /// Bring [`HeapMemory::OneAddress`] about, with a full first block. `None` if the heap or the
    /// pool did something else than this needs.
    fn prepare_one_address(&self) -> Option<PairThings> {
        let whole = self.take_block(HEAP_BLOCK_PAGES)?;
        let singles = [(); HEAP_BLOCK_PAGES / 2].map(|()| take_page(self));
        // The second block has the other pages with the address of these.
        let object = self.get_thing(object_of(LAST_CLASS))?;
        let pages = self.world(|world| Some(world.blocks.get(1)?.pages.count_ones()))? as usize;
        let block = vec![object, self.get_thing(pages_in_a_row(pages - 1))?];
        for single in singles {
            give_page(self, single);
        }
        let own = [(); 2].map(|()| Vec::from_iter(self.get_thing(object_of(0))));
        self.zero(whole);
        self.give_block(whole);
        let is_there = self.world(|world| match world.blocks[..] {
            [_, one, two] => one.base == two.base,
            _ => false,
        });
        is_there.then_some(PairThings {
            own,
            block,
            rest: Vec::new(),
        })
    }

    /// Bring [`HeapMemory::OneRow`] about. `second` is on the processor of the second caller.
    fn prepare_one_row(&self, second: &Self) -> Option<PairThings> {
        let get = |layout| self.get_thing(layout);
        let far = get(pages_in_a_row(HEAP_BLOCK_PAGES - 7))?;
        let [alone, wall] = [get(pages_in_a_row(1))?, get(pages_in_a_row(1))?];
        // Two of these fill a page.
        let half = object_of(LAST_CLASS);
        let [a, b, c, d] = [get(half)?, get(half)?, get(half)?, get(half)?];
        let [next, end] = [get(pages_in_a_row(1))?, get(pages_in_a_row(2))?];
        // The two pages in a row are that of `c` and `d`, and `next`. Another one is free, too, so a
        // second cache may open. `b` lies in it beneath `c`. The next object that the heap gives is
        // `b` once the cache is empty, and `c` comes after it.
        self.put(alone);
        self.put(next);
        second.put(b);
        second.put(c);
        self.put(d);
        let at = [alone, wall, a, b, c, d, next, end].map(|(at, _)| (at - far.0) * 2);
        let wanted = [114, 116, 118, 119, 120, 121, 122, 124].map(|half| half * PAGE as usize);
        let is_cached = second.place.caches[second.own]
            .lock(self.cpu, self.mask, self.hook)
            .count(LAST_CLASS)
            == 2;
        (at == wanted && is_cached).then(|| PairThings {
            rest: vec![far, wall, a, end],
            ..PairThings::default()
        })
    }

    /// What this caller of a pair does. It keeps the rest until both have ended.
    fn do_part(&self, memory: HeapMemory, part: u64, things: &Mutex<PairThings>) {
        let things = || things.lock().expect("things");
        let mut own = std::mem::take(&mut things().own[self.cpu]);
        // What it asks for, and whether it gives all that it has back after that.
        let (wants, gives) = match (memory, part) {
            (HeapMemory::OneRow, 0) => (Some(pages_in_a_row(2)), false),
            (HeapMemory::OneRow, _) => (Some(object_of(LAST_CLASS)), false),
            (_, 0) => (None, true),
            (_, 1) => {
                // The second block goes, and a whole one takes its place.
                let block = std::mem::take(&mut things().block);
                block.into_iter().for_each(|thing| self.put(thing));
                self.trim();
                (Some(pages_in_a_row(HEAP_BLOCK_PAGES)), false)
            }
            (_, 2) => (Some(object_of(0)), true),
            (_, 3) => {
                self.trim();
                (None, false)
            }
            (_, 4) => (Some(pages_in_a_row(3)), true),
            _ => (Some(pages_in_a_row(HEAP_BLOCK_PAGES)), false),
        };
        own.extend(wants.and_then(|layout| self.get_thing(layout)));
        if gives {
            own.drain(..).for_each(|thing| self.put(thing));
        }
        things().rest.append(&mut own);
    }
}

/// Who goes on where the first of two callers stops once for the second.
struct HeapTurns {
    /// Nobody waits for the other one any more if it is `None`.
    now: Option<usize>,
    /// The first one stops after so many steps.
    left: u64,
    stopped: bool,
}

/// A caller that goes on only while it is its turn.
struct TurnYield<'a> {
    lab: LabYield<'a>,
    turns: &'a Mutex<HeapTurns>,
}

impl TurnYield<'_> {
    fn turns(&self) -> std::sync::MutexGuard<'_, HeapTurns> {
        self.turns.lock().expect("turns")
    }

    fn finish(&self) -> Result<(), Stop> {
        self.turns().now = None;
        self.lab.finish()
    }
}

impl YieldHook for TurnYield<'_> {
    /// The other one goes on when this one stops, and when it waits for a lock.
    fn yield_at(&self, point: &'static str) {
        let me = self.lab.id();
        let mut turns = self.turns();
        if turns.now == Some(me) {
            let may_stop = me == 0 && !turns.stopped;
            let stops = may_stop && turns.left == 0;
            turns.left -= u64::from(may_stop && !stops);
            turns.stopped |= stops;
            if stops || point == "irq_spin_wait" {
                turns.now = Some(1 - me);
            }
        }
        drop(turns);
        let mut point = point;
        loop {
            self.lab.yield_at(point);
            if self.lab.finish().is_err() || self.turns().now.is_none_or(|now| now == me) {
                return;
            }
            point = "irq_spin_wait";
        }
    }
}

/// Take a single page out of the pool.
fn take_page(home: &LabHeap<'_>) -> Option<FrameId> {
    let id = (home.place.pool)
        .alloc_id(home.cpu, home.mask, home.hook)
        .ok()?;
    let own = Holder::Single(home.cpu);
    home.world(|world| {
        let at = id.address as usize;
        world.turn(at, |was| was == Holder::Pool, own, "single");
    });
    Some(id)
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
        world.see_pooled([id.address as usize]);
    });
}

const HEAP_STEPS: usize = 40;

/// The memory of a machine.
fn heap_ranges(memory: HeapMemory, seed: u64) -> Vec<core::ops::Range<u64>> {
    const BLOCK: u64 = HEAP_BLOCK_PAGES as u64 * PAGE;
    match memory {
        // On both sides of 512 MiB.
        HeapMemory::Plenty => {
            let high = HIGH_RAM_THRESHOLD - 8 * BLOCK;
            return vec![BLOCK..13 * BLOCK, high..high + 16 * BLOCK];
        }
        HeapMemory::OneBlock | HeapMemory::OneRow => {
            return core::iter::once(BLOCK..2 * BLOCK).collect();
        }
        HeapMemory::OneAddress => return vec![BLOCK..2 * BLOCK, 3 * BLOCK..5 * BLOCK],
        HeapMemory::Kept => {
            let few = 5 * BLOCK..5 * BLOCK + 6 * PAGE;
            return vec![BLOCK..2 * BLOCK, 3 * BLOCK..4 * BLOCK, few];
        }
        HeapMemory::Holes => {}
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
    let ranges = heap_ranges(how.memory, seed);
    let mut world = HeapWorld::default();
    for page in ranges
        .iter()
        .cloned()
        .flat_map(|range| range.step_by(PAGE as usize))
    {
        world.pages.insert(page as usize, Holder::Pool);
        world.pooled.insert(page as usize, 0);
    }
    let mut report = HeapReport::default();
    let all = world.pages.len();
    let ready = pool.init(0, ranges).is_ok()
        && pool.prepare_heap(|_, _| true)
        && pool.census_twice() == Ok(all);
    let cpus = how.homes.len();
    let masks: Vec<_> = (0..cpus).map(|_| AtomicIrqMask::new(false)).collect();
    let with_cache = how.homes.iter().filter(|&&home| home != NO_CACHE);
    let caches = with_cache.max().map_or(0, |last| last + 1);
    let ended = pool.with_heap(|base, _| {
        let first = HeapBlock {
            base: base as usize,
            pages: u64::MAX,
        };
        let (mut heap, marks) = (Box::new(KernelHeap::disabled()), HeapMarks::new());
        heap.start(&marks, first.base, HeapBudget::unlimited())?;
        for page in first.addresses() {
            world.turn(
                page,
                |was| was == Holder::Pool,
                Holder::Heap,
                "the first block",
            );
            world.quiet.insert(page, 0);
        }
        world.blocks = vec![first];
        let place = HeapPlace {
            heap: IrqSpinMutex::new(0x7E47, heap),
            marks,
            caches: (0..caches)
                .map(|_| IrqSpinMutex::new(0x7E49, HeapCache::closed()))
                .collect(),
            pool: &pool,
            world: Mutex::new(world),
        };
        // What is left at the end lies in the caches of the others, too.
        let last_slip = match how.slip {
            HeapSlip::OwnOnly => HeapSlip::None,
            slip => slip,
        };
        let last = LabHeap::new(&place, (0, NO_CACHE), &masks[0], &NoopYield, last_slip);
        let has_kept = how.memory != HeapMemory::Kept || last.keep_block();
        // So many pages of the first block are for the callers.
        let left = match how.memory {
            HeapMemory::OneBlock | HeapMemory::Kept => {
                let mut word = seed ^ 0x7E4A;
                Some(8 + splitmix64(&mut word) as usize % 17)
            }
            HeapMemory::OneAddress => Some(0),
            HeapMemory::Plenty | HeapMemory::Holes | HeapMemory::OneRow => None,
        };
        let full = left.and_then(|left| last.get_thing(pages_in_a_row(HEAP_BLOCK_PAGES - left)));
        let things = match how.memory {
            HeapMemory::OneAddress => last.prepare_one_address(),
            HeapMemory::OneRow => {
                let who = (1, how.homes[1]);
                let none = HeapSlip::None;
                last.prepare_one_row(&LabHeap::new(&place, who, &masks[1], &NoopYield, none))
            }
            _ => Some(PairThings::default()),
        };
        let is_ready = has_kept && things.is_some();
        let things = Mutex::new(things.unwrap_or_default());
        let outer = IrqSpinMutex::new(0x7E48, 0);
        let parts = how.memory.parts();
        let mode = if parts.is_none() && seed.is_multiple_of(2) {
            ScheduleMode::Uniform
        } else {
            // In a pair only the turns say who runs.
            ScheduleMode::pct(1 + usize::from(parts.is_none()), 1 << 11).expect("valid PCT mode")
        };
        let turns = Mutex::new(HeapTurns {
            now: parts.map(|_| 0),
            left: parts.map_or(0, |parts| seed / (parts * parts)),
            stopped: false,
        });
        let run = cpu::explore_with_mode(cpus, mode, seed ^ 0x7E47_0000, 1 << 19, |vcpu| {
            let hook = TurnYield {
                lab: LabYield::new(vcpu),
                turns: &turns,
            };
            let cpu = hook.lab.id();
            let who = (cpu, how.homes[cpu]);
            let home = LabHeap::new(&place, who, &masks[cpu], &hook, how.slip);
            let rng = seed ^ ((cpu as u64 + 1) << 40);
            match (how.memory, parts) {
                (memory, Some(parts)) => {
                    hook.yield_at("heap_before_part");
                    home.do_part(memory, seed / parts.pow(cpu as u32) % parts, &things);
                }
                (HeapMemory::OneBlock, None) => use_objects(&home, rng),
                (HeapMemory::Kept, None) => use_beside_volume(&home, &outer, rng),
                (memory, None) => use_heap(&home, memory == HeapMemory::Plenty, &outer, rng),
            }
            hook.finish()
        });
        let PairThings { own, block, rest } = things.into_inner().expect("things");
        (own.into_iter()
            .flatten()
            .chain(block)
            .chain(rest)
            .chain(full))
        .for_each(|thing| last.put(thing));
        let marked = place.marks.count();
        let kept = last.with(|heap| heap.kept_use());
        let finished = last.finish();
        let stopped = turns.into_inner().expect("turns").stopped;
        report = last.world(|world| {
            world.report.stopped = usize::from(stopped);
            world.insist(is_ready, || "it does not begin as it should".to_owned());
            if let Err(stop) = &run {
                world.insist(false, || format!("the lab stopped: {stop:?}"));
            }
            world.report.most_kept = kept.most;
            world.insist(kept.missed == 0, || format!("{kept:?}"));
            world.insist(finished.is_ok(), || format!("{finished:?}"));
            world.insist(marked == 0, || format!("{marked} objects are still marked"));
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
        total.add(heap_seed(seed, how));
        if let Some(what) = &mut total.first_divergence {
            *what = format!("seed={seed} {how:?}: {what}");
            break;
        }
    }
    total
}

/// Run all that two callers can do there, once for each step before which the first one can stop.
/// The result is that of all runs without a divergence, and the first divergence of each pair.
pub fn run_heap_pairs(how: HeapCampaign) -> (HeapReport, Vec<String>) {
    let parts = how.memory.parts().unwrap_or(0);
    let pairs = crate::each(0..parts * parts, |pair| {
        let mut total = HeapReport::default();
        for seed in (pair..).step_by((parts * parts) as usize) {
            let one = run_heap_campaign(seed..seed + 1, how);
            if one.first_divergence.is_some() {
                return (total, one.first_divergence);
            }
            let stopped = one.stopped != 0;
            total.add(one);
            if !stopped {
                break;
            }
        }
        (total, None)
    });
    let (mut total, mut found) = (HeapReport::default(), Vec::new());
    for (one, divergence) in pairs {
        let seeds = total.seeds + one.seeds;
        total.add(one);
        total.seeds = seeds;
        found.extend(divergence);
    }
    (total, found)
}

// ---------------------------------------------------------------------------
// 6. The Processors' Caches in Front of the Pool (`fos-gmu0o.20`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
pub struct CacheCampaign {
    pub cpus: usize,
    /// There is a page for everybody at any time. Otherwise the processors want more pages than the
    /// pool has.
    pub plenty: bool,
    pub fault: AllocFault,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct CacheReport {
    pub seeds: u64,
    pub calls: usize,
    /// Requests for one page that got none.
    pub refused_pages: usize,
    /// Requests for a block that got none, and those of them at whose end nobody else was
    /// allocating. Only then does the model know who has each page.
    pub refused_blocks: [usize; 2],
    pub counts: usize,
    /// How often a processor came to each place where another one can go on.
    pub points: BTreeMap<&'static str, usize>,
    /// How often somebody had to wait for the pool's lock, and for that of a cache.
    pub contended: [u64; 2],
    /// Pages that were in the caches when everything had been given back.
    pub cached: usize,
    pub first_divergence: Option<String>,
}

const MIB: u64 = 1 << 20;
/// The pages from here on lie above the window and have no number.
const BEYOND: u64 = 4 << 30;
/// A processor does so many steps, and after so many it changes its mind about how many pages it
/// wants. That is enough to empty a cache and to fill it beyond its room.
const CACHE_STEPS: usize = 5 * CACHE_PHASE;
const CACHE_PHASE: usize = 48;

/// Below 512 MiB, above it, or above the window.
fn zone(address: u64) -> usize {
    match address {
        BEYOND.. => 2,
        HIGH_RAM_THRESHOLD.. => 1,
        _ => 0,
    }
}
const NUMBERED: [bool; 3] = [true, true, false];

/// What a request for one page accepts.
#[derive(Clone, Copy, Debug)]
enum Want {
    Any,
    Numbered,
    High,
}

impl Want {
    const fn zones(self) -> [bool; 3] {
        match self {
            Self::Any => [true; 3],
            Self::Numbered => NUMBERED,
            Self::High => [false, true, true],
        }
    }
}

/// Who has a page, for the model.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PageUse {
    Free,
    /// This processor gives it back just now. Others can have it before that call returns.
    Leaving(usize),
    Lent(usize),
    Mapped(usize),
    Quarantined(usize),
    /// It lies in the basket, for whoever wants it.
    Offered,
}

impl PageUse {
    fn is_held(self) -> bool {
        !matches!(self, Self::Free | Self::Leaving(_))
    }
}

#[derive(Clone, Copy, Debug)]
struct ModelPage {
    by: PageUse,
    /// Since this event it is free, held or on its way back.
    since: u64,
}

/// A call that is under way.
#[derive(Clone, Copy, Debug)]
struct PageCall {
    /// It takes so many pages at most. It may have them already.
    most: usize,
    zones: [bool; 3],
    began: u64,
    /// At each moment so far at least so many pages of these zones were free.
    least: isize,
}

struct PageWorld {
    pages: BTreeMap<u64, ModelPage>,
    /// The free pages of each zone.
    free: [usize; 3],
    /// So many times somebody has begun to give back a page with a number.
    returns: usize,
    calls: Vec<Option<PageCall>>,
    now: u64,
    basket: Vec<FrameId>,
    report: CacheReport,
}

impl PageWorld {
    fn new(ranges: &[core::ops::Range<u64>], cpus: usize) -> Self {
        let addresses = ranges.iter().cloned();
        let free = ModelPage {
            by: PageUse::Free,
            since: 0,
        };
        let pages: BTreeMap<_, _> = addresses
            .flat_map(|range| range.step_by(PAGE as usize))
            .map(|address| (address, free))
            .collect();
        let of = |wanted| pages.keys().filter(|&&at| zone(at) == wanted).count();
        Self {
            free: core::array::from_fn(of),
            pages,
            returns: 0,
            calls: vec![None; cpus],
            now: 0,
            basket: Vec::new(),
            report: CacheReport::default(),
        }
    }

    fn insist(&mut self, right: bool, what: impl FnOnce() -> String) {
        if !right {
            self.report.first_divergence.get_or_insert_with(what);
        }
    }

    fn turn(&mut self, address: u64, right: impl FnOnce(PageUse) -> bool, to: PageUse) {
        self.now += 1;
        let Some(page) = self.pages.get_mut(&address) else {
            return self.insist(false, || format!("{address:#x} is no page, now {to:?}"));
        };
        let was = page.by;
        page.by = to;
        if !(was.is_held() && to.is_held()) {
            page.since = self.now;
        }
        let comes_back = was.is_held() && !to.is_held() && NUMBERED[zone(address)];
        self.returns += usize::from(comes_back);
        let free = &mut self.free[zone(address)];
        *free = *free + usize::from(to == PageUse::Free) - usize::from(was == PageUse::Free);
        self.insist(right(was), || format!("{address:#x}: {was:?}, now {to:?}"));
    }

    /// A processor has got this page from the pool.
    fn comes(&mut self, cpu: usize, address: u64) {
        let right = |was: PageUse| !was.is_held();
        self.turn(address, right, PageUse::Lent(cpu));
    }

    /// A processor's call that gave this page back has returned.
    fn is_back(&mut self, cpu: usize, address: u64) {
        let by = self.pages.get(&address).map(|page| page.by);
        // Otherwise somebody has it already.
        if by == Some(PageUse::Leaving(cpu)) {
            self.turn(address, |_| true, PageUse::Free);
        }
    }

    /// The calls under way may have taken so many pages that still look free here.
    fn under_way(&self) -> usize {
        self.calls.iter().flatten().map(|call| call.most).sum()
    }

    /// Nothing but this can make fewer pages certain to be free: a page that a call returns was
    /// among its `most` before, and one that somebody gives back has not been free since then.
    fn begin(&mut self, cpu: usize, most: usize, zones: [bool; 3]) {
        self.now += 1;
        self.calls[cpu] = Some(PageCall {
            most,
            zones,
            began: self.now,
            least: isize::MAX,
        });
        let under_way = self.under_way();
        for call in self.calls.iter_mut().flatten() {
            let zones = self.free.iter().zip(call.zones);
            let free: usize = zones.filter_map(|(&free, of)| of.then_some(free)).sum();
            let certain = free as isize - (under_way - call.most) as isize;
            call.least = call.least.min(certain);
        }
    }

    fn end(&mut self, cpu: usize) -> PageCall {
        self.report.calls += 1;
        self.calls[cpu].take().expect("a call")
    }

    /// The pages with a number, and what each has been since before `began`.
    fn numbered_since(&self, began: u64) -> impl Iterator<Item = (u64, Option<PageUse>)> {
        let numbered = self.pages.iter().filter(|&(&at, _)| NUMBERED[zone(at)]);
        numbered.map(move |(&at, page)| (at, (page.since < began).then_some(page.by)))
    }

    /// The most pages in a row that lie in one word of the bitmap and were free since before `began`.
    fn longest_free_run(&self, began: u64) -> usize {
        const WORD: u64 = HEAP_BLOCK_PAGES as u64 * PAGE;
        let (mut longest, mut run, mut last) = (0, 0, 0);
        for (at, by) in self.numbered_since(began) {
            if by != Some(PageUse::Free) {
                run = 0;
                continue;
            }
            run = if at == last + PAGE && at / WORD == last / WORD {
                run + 1
            } else {
                1
            };
            last = at;
            longest = longest.max(run);
        }
        longest
    }
}

/// The addresses of a block's pages.
fn block_pages((base, pages): (u64, u64)) -> impl Iterator<Item = u64> {
    (0..64u64)
        .filter(move |bit| (pages >> bit) & 1 != 0)
        .map(move |bit| base + bit * PAGE)
}

/// One processor that uses the pool.
struct CacheUser<'a> {
    pool: &'a BootFrames,
    world: &'a Mutex<PageWorld>,
    cpu: usize,
    mask: &'a AtomicIrqMask,
    hook: &'a dyn YieldHook,
}

impl CacheUser<'_> {
    fn world<T>(&self, op: impl FnOnce(&mut PageWorld) -> T) -> T {
        op(&mut self.world.lock().expect("world"))
    }

    fn take(&self, want: Want) -> Option<FrameId> {
        let (pool, cpu, mask, hook) = (self.pool, self.cpu, self.mask, self.hook);
        self.world(|world| world.begin(cpu, 1, want.zones()));
        let got = match want {
            Want::Any => pool.alloc_id(cpu, mask, hook),
            Want::Numbered => pool.alloc_numbered(cpu, mask, hook),
            Want::High => pool.alloc_above(HIGH_RAM_THRESHOLD, cpu, mask, hook),
        };
        self.world(|world| {
            let least = world.end(cpu).least;
            match got {
                Ok(id) => {
                    let fits = want.zones()[zone(id.address)];
                    world.insist(fits, || format!("{want:?} gets {id:?}"));
                    world.comes(cpu, id.address);
                }
                Err(FrameError::OutOfMemory) => {
                    world.report.refused_pages += 1;
                    world.insist(least <= 0, || {
                        format!("{want:?} is refused, {least} pages were free all the time")
                    });
                }
                Err(error) => world.insist(false, || format!("{want:?}: {error:?}")),
            }
        });
        got.ok()
    }

    /// Give one page back. If it was mapped, the processor still has it and has to retire it.
    fn give(&self, id: FrameId, was: PageUse) -> Option<PageUse> {
        let (cpu, at) = (self.cpu, id.address);
        let is_mapped = matches!(was, PageUse::Mapped(_));
        if !is_mapped {
            self.world(|world| world.turn(at, |by| by == was, PageUse::Leaving(cpu)));
        }
        let done = if matches!(was, PageUse::Quarantined(_)) {
            let retired = (self.pool).retire_quarantined_id(id, cpu, self.mask, self.hook);
            retired.map(|()| FreeOutcome::Freed)
        } else {
            self.pool.free_id(id, cpu, self.mask, self.hook)
        };
        self.world(|world| {
            let right = if is_mapped {
                FreeOutcome::Quarantined
            } else {
                FreeOutcome::Freed
            };
            world.insist(done == Ok(right), || {
                format!("gives back {id:?}, {was:?}: {done:?}")
            });
            if is_mapped {
                world.turn(at, |by| by == was, PageUse::Quarantined(cpu));
            } else {
                world.is_back(cpu, at);
            }
        });
        is_mapped.then_some(PageUse::Quarantined(cpu))
    }

    /// Map a page, take its mapping away, or put it into quarantine.
    fn change(&self, id: FrameId, was: PageUse, pick: usize) -> PageUse {
        let (pool, cpu, mask, hook) = (self.pool, self.cpu, self.mask, self.hook);
        let is_mapped = matches!(was, PageUse::Mapped(_));
        let (done, to) = if pick.is_multiple_of(4) {
            let done = pool.quarantine_id(id, cpu, mask, hook);
            (done, PageUse::Quarantined(cpu))
        } else if is_mapped {
            (pool.unmap_id(id, cpu, mask, hook), PageUse::Lent(cpu))
        } else {
            (pool.map_id(id, cpu, mask, hook), PageUse::Mapped(cpu))
        };
        self.world(|world| {
            world.insist(done.is_ok(), || format!("{id:?}, {was:?}: {done:?}"));
            world.turn(id.address, |by| by == was, to);
        });
        to
    }

    fn take_block(&self, run: usize) -> Option<(u64, u64)> {
        let cpu = self.cpu;
        self.world(|world| world.begin(cpu, HEAP_BLOCK_PAGES, NUMBERED));
        let got = self.pool.take_block(run, cpu, self.mask, self.hook);
        self.world(|world| {
            let began = world.end(cpu).began;
            if let Some((base, pages)) = got {
                let wanted = u64::MAX >> (64 - run);
                let has_run = (0..=64 - run).any(|first| (pages >> first) & wanted == wanted);
                world.insist(has_run, || format!("no {run} in {base:#x} {pages:#x}"));
                block_pages((base, pages)).for_each(|at| world.comes(cpu, at));
                return;
            }
            world.report.refused_blocks[0] += 1;
            if world.under_way() == 0 {
                world.report.refused_blocks[1] += 1;
                let longest = world.longest_free_run(began);
                world.insist(longest < run, || {
                    format!(
                        "a block of {run} is refused, {longest} in a row were free all the time"
                    )
                });
            }
        });
        got
    }

    fn give_block(&self, block: (u64, u64)) {
        let cpu = self.cpu;
        let own = |by| by == PageUse::Lent(cpu);
        self.world(|world| {
            block_pages(block).for_each(|at| world.turn(at, own, PageUse::Leaving(cpu)));
        });
        let (base, pages) = block;
        let done = (self.pool).give_block(base, pages, cpu, self.mask, self.hook);
        self.world(|world| {
            world.insist(done.is_ok(), || {
                format!("gives back {base:#x} {pages:#x}: {done:?}")
            });
            block_pages(block).for_each(|at| world.is_back(cpu, at));
        });
    }

    /// Whatever was free all the time is in the number, and nothing that somebody had all the time. A
    /// page that comes back meanwhile can be in it once more each time.
    fn count(&self) {
        let (loose, before) = self.world(|world| {
            world.begin(self.cpu, 0, NUMBERED);
            let now = world.numbered_since(u64::MAX);
            let loose = now.filter(|(_, by)| !by.is_some_and(PageUse::is_held));
            (loose.count(), world.returns)
        });
        let counted = (self.pool).count_numbered(self.cpu, self.mask, self.hook);
        self.world(|world| {
            let began = world.end(self.cpu).began;
            let since = world.numbered_since(began);
            let free = since.filter(|&(_, by)| by == Some(PageUse::Free)).count();
            let possible = loose + (world.returns - before);
            let least = free.saturating_sub(world.under_way());
            let right = matches!(counted, Ok(count) if (least..=possible).contains(&count));
            world.report.counts += 1;
            world.insist(right, || {
                format!("counts {counted:?}, between {least} and {possible} are free")
            });
        });
    }

    /// Take a page that somebody has offered, or offer one.
    fn exchange(&self, own: &mut Vec<(FrameId, PageUse)>) {
        let lent = PageUse::Lent(self.cpu);
        self.world(|world| {
            if let Some(id) = world.basket.pop() {
                world.turn(id.address, |by| by == PageUse::Offered, lent);
                own.push((id, lent));
            } else if let Some(at) = own.iter().position(|&(_, was)| was == lent) {
                let (id, _) = own.swap_remove(at);
                world.turn(id.address, |by| by == lent, PageUse::Offered);
                world.basket.push(id);
            }
        });
    }
}

/// What one processor does: for a while it wants many pages, and then only a few.
fn use_pool(user: &CacheUser<'_>, mut rng: u64) {
    let (mut own, mut block, mut goal) = (Vec::new(), None, 0);
    let start = splitmix64(&mut rng) as usize % (2 * CACHE_PHASE);
    for step in start..start + CACHE_STEPS {
        let word = splitmix64(&mut rng);
        let (what, pick) = (word % 16, (word >> 8) as usize);
        if step == start || step.is_multiple_of(CACHE_PHASE) {
            goal = if (step / CACHE_PHASE).is_multiple_of(2) {
                24 + pick % 25
            } else {
                pick % 8
            };
        }
        match what {
            0 => user.count(),
            1 => match block.take() {
                Some(block) => user.give_block(block),
                None => block = user.take_block(1 + pick % 8),
            },
            2 if !own.is_empty() => {
                let (id, was) = own.swap_remove(pick % own.len());
                if matches!(was, PageUse::Quarantined(_)) {
                    user.give(id, was);
                } else {
                    own.push((id, user.change(id, was, pick >> 16)));
                }
            }
            3 => user.exchange(&mut own),
            _ if own.len() < goal => {
                let want = match what {
                    4 => Want::High,
                    5 | 6 => Want::Numbered,
                    _ => Want::Any,
                };
                own.extend(user.take(want).map(|id| (id, PageUse::Lent(user.cpu))));
            }
            _ if !own.is_empty() => {
                let (id, was) = own.swap_remove(pick % own.len());
                own.extend(user.give(id, was).map(|now| (id, now)));
            }
            _ => {}
        }
        user.hook.yield_at("mm_between_calls");
        if user.world(|world| world.report.first_divergence.is_some()) {
            break;
        }
    }
    if let Some(block) = block {
        user.give_block(block);
    }
    while let Some((id, was)) = own.pop() {
        own.extend(user.give(id, was).map(|now| (id, now)));
    }
}

/// Reads at each switch which locks this processor has.
struct CacheYield<'a> {
    lab: LabYield<'a>,
    pool: &'a BootFrames,
    world: &'a Mutex<PageWorld>,
    cpus: usize,
}

impl YieldHook for CacheYield<'_> {
    fn yield_at(&self, point: &'static str) {
        let me = self.lab.id();
        let has = |lock| self.pool.holder(lock) == Some(me);
        let pool = has(FrameLock::Pool);
        let caches: Vec<usize> = (0..self.cpus)
            .filter(|&cpu| has(FrameLock::Cache(cpu)))
            .collect();
        let right = match caches[..] {
            [] => true,
            // Nobody who has a cache waits for a lock.
            [cache] => (pool || cache == me) && point != "irq_spin_wait",
            _ => false,
        };
        {
            let mut world = self.world.lock().expect("world");
            *world.report.points.entry(point).or_default() += 1;
            world.insist(right, || {
                format!("cpu {me} at {point}: the pool's lock {pool}, those of caches {caches:?}")
            });
        }
        self.lab.yield_at(point);
    }
}

/// The memory of a machine: on both sides of 512 MiB and above the window, with a hole if it is
/// little.
fn cache_ranges(how: CacheCampaign, seed: u64) -> Vec<core::ops::Range<u64>> {
    let some = |start: u64, pages: u64| start..start + pages * PAGE;
    if how.plenty {
        // A block is a whole word from the top, and each processor can have one. The rest is still
        // enough if all of them want nothing but high pages.
        return vec![
            some(MIB, 8 * 64),
            some(HIGH_RAM_THRESHOLD, 8 * 64),
            some(BEYOND, 8),
        ];
    }
    let mut rng = seed ^ 0xCAC4E;
    let pages = 28 * how.cpus as u64 + splitmix64(&mut rng) % 24;
    let first = 1 + splitmix64(&mut rng) % (pages - 1);
    let hole = 1 + splitmix64(&mut rng) % 40;
    vec![
        some(MIB, first),
        some(MIB + (first + hole) * PAGE, pages - first),
        some(HIGH_RAM_THRESHOLD, 4),
        some(BEYOND, 4),
    ]
}

fn cache_seed(seed: u64, how: CacheCampaign) -> CacheReport {
    let pool = Box::new(BootFrames::empty());
    let ranges = cache_ranges(how, seed);
    let world = PageWorld::new(&ranges, how.cpus);
    let all = world.pages.len();
    let ready = pool.init(0, ranges);
    pool.set_fault_mode(how.fault);
    let world = Mutex::new(world);
    let masks: Vec<_> = (0..how.cpus).map(|_| AtomicIrqMask::new(false)).collect();
    let mode = if seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2, 1 << 12).expect("valid PCT mode")
    };
    let run = cpu::explore_with_mode(how.cpus, mode, seed ^ 0xCAC4_E000, 1 << 19, |vcpu| {
        let hook = CacheYield {
            lab: LabYield::new(vcpu),
            pool: &pool,
            world: &world,
            cpus: how.cpus,
        };
        let cpu = hook.lab.id();
        let user = CacheUser {
            pool: &pool,
            world: &world,
            cpu,
            mask: &masks[cpu],
            hook: &hook,
        };
        use_pool(&user, seed ^ ((cpu as u64 + 1) << 40));
        hook.lab.finish()
    });
    let mut world = world.into_inner().expect("world");
    world.insist(ready.is_ok(), || format!("{ready:?}"));
    if let Err(stop) = &run {
        world.insist(false, || format!("the lab stopped: {stop:?}"));
    }
    for id in core::mem::take(&mut world.basket) {
        let freed = pool.free_id(id, 0, &masks[0], &NoopYield);
        world.insist(freed == Ok(FreeOutcome::Freed), || {
            format!("gives back {id:?}: {freed:?}")
        });
    }
    let waits = |lock| pool.stats(lock).contended;
    let caches = (0..how.cpus).map(|cpu| waits(FrameLock::Cache(cpu))).sum();
    world.report.contended = [waits(FrameLock::Pool), caches];
    // Counted while the caches still have some.
    let free = pool.available();
    let census = pool.verify_invariants();
    world.report.cached = census.map_or(0, |census| census.cached);
    let whole = free == all && census.is_ok_and(|census| census.free == all);
    world.insist(whole, || {
        format!("at the end {free} of {all} are free: {census:?}")
    });
    let masked = masks.iter().any(IrqMask::is_masked);
    world.insist(!masked, || "interrupts stay masked".to_owned());
    world.report
}

/// Processors take pages and give them back through their caches, and a model follows every page. It
/// ends at the first divergence.
pub fn run_cache_campaign(seeds: core::ops::Range<u64>, how: CacheCampaign) -> CacheReport {
    let mut total = CacheReport::default();
    for seed in seeds {
        let one = cache_seed(seed, how);
        total.seeds += 1;
        total.calls += one.calls;
        total.refused_pages += one.refused_pages;
        for (sum, more) in total.refused_blocks.iter_mut().zip(one.refused_blocks) {
            *sum += more;
        }
        total.counts += one.counts;
        for (point, more) in one.points {
            *total.points.entry(point).or_default() += more;
        }
        for (sum, more) in total.contended.iter_mut().zip(one.contended) {
            *sum += more;
        }
        total.cached += one.cached;
        if let Some(what) = one.first_divergence {
            total.first_divergence = Some(format!("seed={seed} {how:?}: {what}"));
            break;
        }
    }
    total
}

/// So many calls each processor makes in [`run_with_warm_caches`].
pub const WARM_CALLS: usize = 64;

/// Processors take pages and give them back while their caches have some, and have room. The answer
/// names each lock that they took meanwhile, how often, and how often somebody waited for it.
pub fn run_with_warm_caches(cpus: usize, seed: u64) -> Result<Vec<(FrameLock, u64, u64)>, String> {
    let pool = Box::new(BootFrames::empty());
    pool.init(0, core::iter::once(MIB..MIB + 512 * PAGE))?;
    let masks: Vec<_> = (0..cpus).map(|_| AtomicIrqMask::new(false)).collect();
    // Each cache has 15 pages after this.
    let first: Result<Vec<FrameId>, _> = (0..cpus)
        .map(|cpu| pool.alloc_id(cpu, &masks[cpu], &NoopYield))
        .collect();
    let first = first.map_err(|error| format!("{error:?}"))?;
    let locks = || {
        let caches = (0..PAGE_CACHES).map(FrameLock::Cache);
        core::iter::once(FrameLock::Pool).chain(caches)
    };
    let before: Vec<_> = locks().map(|lock| pool.stats(lock)).collect();
    let wrong = Mutex::new(None);
    let run = cpu::explore(cpus, seed, 1 << 16, |vcpu| {
        let hook = LabYield::new(vcpu);
        let cpu = hook.id();
        let mask = &masks[cpu];
        let mut rng = seed ^ ((cpu as u64 + 1) << 40);
        let mut own = vec![first[cpu]];
        for _ in 0..WARM_CALLS {
            let takes = splitmix64(&mut rng).is_multiple_of(2);
            let done = if own.is_empty() || takes && own.len() < 15 {
                let got = pool.alloc_id(cpu, mask, &hook);
                got.map(|id| own.push(id))
            } else {
                let id = own.swap_remove(0);
                pool.free_id(id, cpu, mask, &hook).map(|_| ())
            };
            if let Err(error) = done {
                *wrong.lock().expect("wrong") = Some(error);
            }
        }
        hook.finish()
    });
    run.map_err(|stop| format!("the lab stopped: {stop:?}"))?;
    if let Some(error) = wrong.into_inner().expect("wrong") {
        return Err(format!("{error:?}"));
    }
    let taken = locks().zip(before).map(|(lock, before)| {
        let after = pool.stats(lock);
        let waits = after.contended - before.contended;
        (lock, after.acquires - before.acquires, waits)
    });
    Ok(taken.filter(|&(_, times, _)| times != 0).collect())
}

/// What one processor does with a page that another one gives back at the same moment.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rival {
    /// It gives the page back too. Both caches have room.
    Release,
    /// The same, but its cache is closed, so the page has to go through the pool.
    ReleaseToPool,
    /// It gives back a whole block, to which the page belongs.
    GiveBlock,
    /// It puts the page into quarantine.
    Quarantine,
}

/// Two processors do away with the same page at the same moment. The second one gives it back into
/// its cache. Only one of them may succeed. The answer says how often that was the first, and how
/// often the second.
pub fn run_double_release(
    seeds: core::ops::Range<u64>,
    rival: Rival,
    fault: AllocFault,
) -> Result<[usize; 2], String> {
    let block = rival == Rival::GiveBlock;
    let pool = Box::new(BootFrames::empty());
    let mut won = [0; 2];
    for seed in seeds {
        pool.init(0, core::iter::once(MIB..MIB + 128 * PAGE))?;
        pool.set_fault_mode(fault);
        let masks = [AtomicIrqMask::new(false), AtomicIrqMask::new(false)];
        // The cache of whoever takes a page is open after this and has room.
        let take = |cpu: usize| {
            let id = pool.alloc_id(cpu, &masks[cpu], &NoopYield);
            id.map_err(|error| format!("{error:?}"))
        };
        let first = take(0)?;
        if rival == Rival::ReleaseToPool {
            // This closes all caches.
            pool.verify_invariants()?;
        }
        let second = take(1)?;
        let taken = pool.take_block(1, 0, &masks[0], &NoopYield);
        let (base, pages) = taken.ok_or("no block")?;
        let of_block = base + u64::from(pages.trailing_zeros()) * PAGE;
        let page = if block {
            FrameId {
                index: (of_block / PAGE) as usize,
                address: of_block,
            }
        } else {
            first
        };
        let answers = Mutex::new([None; 2]);
        let run = cpu::explore(2, seed, 1 << 12, |vcpu| {
            let hook = LabYield::new(vcpu);
            let cpu = hook.id();
            let mask = &masks[cpu];
            let answer = match (cpu, rival) {
                (0, Rival::GiveBlock) => pool.give_block(base, pages, cpu, mask, &hook),
                (0, Rival::Quarantine) => pool.quarantine_id(page, cpu, mask, &hook),
                _ => pool.free_id(page, cpu, mask, &hook).map(|_| ()),
            };
            answers.lock().expect("answers")[cpu] = Some(answer);
            hook.finish()
        });
        run.map_err(|stop| format!("seed={seed}: the lab stopped: {stop:?}"))?;
        let answers = answers.into_inner().expect("answers");
        let too_late = if rival == Rival::Quarantine {
            FrameError::InvalidFrame
        } else {
            FrameError::DoubleFree
        };
        let winner = match &answers {
            [Some(Ok(())), Some(Err(FrameError::DoubleFree))] => 0,
            [Some(Err(error)), Some(Ok(()))] if *error == too_late => 1,
            _ => return Err(format!("seed={seed}: {answers:?}")),
        };
        won[winner] += 1;
        let retired = rival != Rival::Quarantine
            || winner == 1
            || (pool.retire_quarantined_id(page, 0, &masks[0], &NoopYield)).is_ok();
        // Everything else is still lent and comes back once.
        let rest = match (block, winner) {
            (true, 0) => 0,
            (true, _) => pages & (pages - 1),
            (false, _) => pages,
        };
        let give = |id| pool.free_id(id, 0, &masks[0], &NoopYield);
        let others = [Some(second), block.then_some(first)];
        let singles = others.into_iter().flatten().all(|id| give(id).is_ok());
        let gives_rest = || pool.give_block(base, rest, 0, &masks[0], &NoopYield);
        let whole = rest == 0 || gives_rest().is_ok();
        let census = pool.verify_invariants();
        if !(retired && singles && whole && census.is_ok_and(|census| census.free == 128)) {
            return Err(format!(
                "seed={seed}: {retired} {singles} {whole} {census:?}"
            ));
        }
    }
    Ok(won)
}
