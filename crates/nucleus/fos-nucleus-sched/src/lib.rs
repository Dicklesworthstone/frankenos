//! `NUC.03` (`fos-8jmrg`): FrankenOS Nucleus per-CPU scheduler (`docs/spec/sched.md`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
//! Built directly on `fos-frame-sync` (`MpscInbox`, `CpuLockState`, `LockClass::RunQueue`,
//! `AllocBudget`) and `fos-nucleus-collections` (`FallibleVec`, `FallibleMap`).
//!
//! No global run-queue lock (DEC-19, Doctrine C9). Each CPU owns its own run queue
//! and lock-free `MpscInbox` for remote wakes; stealing uses try-lock discipline and
//! never holds two queue locks (`docs/spec/locking.md`, `FOS-INV-09`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod port;
pub mod timer;

use fos_frame_sync::{AllocBudget, CpuLockState, LockClass, MpscInbox, SyncError, YieldHook};
use fos_nucleus_collections::{CollectionError, FallibleMap, FallibleVec};
use fos_nucleus_region::{RegionError, RegionOp, RegionReply, RegionRuntime};
use port::{PortPacket, TimerPort};
use timer::{TimerError, TimerHandle};

/// Fixed priority levels (`0..=7`, higher integer = higher priority, §8.2).
pub const PRIORITY_LEVELS: usize = 8;
pub const MAX_PRIORITY: u8 = (PRIORITY_LEVELS - 1) as u8;

/// Consecutive cancel-lane dispatches before a group serves another eligible lane (§8.2).
pub const CANCEL_STREAK_LIMIT: u32 = 16;

/// Base timeslice quantum in nanoseconds (4 ms, normalized by core capacity).
pub const DEFAULT_TIMESLICE_NS: u64 = 4_000_000;

/// Group-weight rebalancing interval in nanoseconds (10 ms, `docs/spec/sched.md`).
pub const BALANCE_INTERVAL_NS: u64 = 10_000_000;

/// Nominal 1.0x core capacity scale (§8.8).
pub const NOMINAL_CAPACITY: u32 = 1024;

/// Guaranteed per-CPU finalizer service floor (1/10 = 10%, §8.2).
pub const FINALIZER_FLOOR_NUM: u64 = 1;
pub const FINALIZER_FLOOR_DEN: u64 = 10;

/// Contention ceiling for aggregate finalizer service (6/10 = 60%, leaving >= 40% R_crit).
pub const FINALIZER_CEILING_NUM: u64 = 6;
pub const FINALIZER_CEILING_DEN: u64 = 10;

/// Maximum CPUs supported by the G1 scheduler model (B7).
pub const MAX_CPUS: usize = 128;

pub type CpuId = usize;
pub type ThreadId = u64;
pub type GroupId = u64;
pub type RegionId = usize;
pub type SlotId = usize;
pub type SlotRelinquishToken = (GroupId, SlotId, u64);

/// Wheel slots and generations are local to one CPU. Keep the owner with
/// the token so an equal slot on a different CPU cannot be cancelled.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledTimer {
    cpu: CpuId,
    handle: TimerHandle,
}

const WAKE_THREAD_BITS: u32 = 40;
const WAKE_THREAD_MASK: u64 = (1u64 << WAKE_THREAD_BITS) - 1;
const WAKE_GEN_MASK: u64 = (1u64 << (64 - WAKE_THREAD_BITS)) - 1;

/// Pack `(thread_id, wake_gen)` into one lock-free `MpscInbox` wake ticket.
pub fn pack_wake_ticket(thread_id: ThreadId, wake_gen: u64) -> Result<u64, SchedError> {
    if thread_id > WAKE_THREAD_MASK {
        return Err(SchedError::InvalidThread);
    }
    Ok(((wake_gen & WAKE_GEN_MASK) << WAKE_THREAD_BITS) | (thread_id & WAKE_THREAD_MASK))
}

/// Unpack `(thread_id, wake_gen_low24)` from an `MpscInbox` wake ticket.
pub const fn unpack_wake_ticket(ticket: u64) -> (ThreadId, u64) {
    let thread_id = ticket & WAKE_THREAD_MASK;
    let gen_low = (ticket >> WAKE_THREAD_BITS) & WAKE_GEN_MASK;
    (thread_id, gen_low)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SchedError {
    OutOfMemory,
    InvalidCpuCount,
    InvalidCpu,
    InvalidGroup,
    InvalidThread,
    InvalidPriority,
    InvalidCapacity,
    DuplicateId,
    InboxFull,
    LockOrder(SyncError),
    WrongState,
    SlotBusy,
    StaleSlotHandoff,
    FinalizerOvercommitted,
    DuplicateTicketDebit,
    BudgetExhausted,
    Timer(TimerError),
    Region(RegionError),
}

impl From<RegionError> for SchedError {
    fn from(err: RegionError) -> Self {
        match err {
            RegionError::OutOfMemory => Self::OutOfMemory,
            other => Self::Region(other),
        }
    }
}

impl From<TimerError> for SchedError {
    fn from(err: TimerError) -> Self {
        match err {
            TimerError::OutOfMemory => Self::OutOfMemory,
            other => Self::Timer(other),
        }
    }
}

impl From<CollectionError> for SchedError {
    fn from(err: CollectionError) -> Self {
        match err {
            CollectionError::AllocFailed => Self::OutOfMemory,
            _ => Self::InvalidCapacity,
        }
    }
}

impl From<SyncError> for SchedError {
    fn from(err: SyncError) -> Self {
        match err {
            SyncError::AllocFailed => Self::OutOfMemory,
            SyncError::InboxFull => Self::InboxFull,
            other => Self::LockOrder(other),
        }
    }
}

/// Three scheduling lanes within each scheduling group (§8.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneKind {
    Cancel,
    Timed,
    Ready,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lane {
    Cancel { severity: u8, enqueue_seq: u64 },
    Timed { deadline_ns: u64, enqueue_seq: u64 },
    Ready { enqueue_seq: u64 },
}

impl Lane {
    pub const fn kind(self) -> LaneKind {
        match self {
            Self::Cancel { .. } => LaneKind::Cancel,
            Self::Timed { .. } => LaneKind::Timed,
            Self::Ready { .. } => LaneKind::Ready,
        }
    }

    pub const fn enqueue_seq(self) -> u64 {
        match self {
            Self::Cancel { enqueue_seq, .. }
            | Self::Timed { enqueue_seq, .. }
            | Self::Ready { enqueue_seq } => enqueue_seq,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ThreadState {
    Ready,
    Running {
        cpu: CpuId,
        slot: Option<(SlotId, u64)>,
    },
    Blocked,
    Throttled,
    Exited,
}

/// Budget exhaustion policy for a thread's own budget (§8.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExhaustionPolicy {
    Throttle,
    Cancel,
    Fail,
}

/// Execution budget mode enforcing `FOS-INV-34` structurally.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetMode {
    Own {
        remaining_ns: u64,
        exhaustion: ExhaustionPolicy,
    },
    /// Thread is serving a call on a caller's donated/adopted budget (§8.4).
    /// Exhausting `caller_remaining_ns` NEVER throttles the server thread: it cancels
    /// the call with `CostBudget`, debits `server_grace_ns` once, and records `caller_debt_ns`.
    Donated {
        caller_region: RegionId,
        caller_remaining_ns: u64,
        server_grace_ns: u64,
        caller_debt_ns: u64,
        call_cancelled: bool,
    },
}

/// Observable budget event emitted at tick/switch boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetEvent {
    None,
    ThreadThrottled {
        thread: ThreadId,
        group: GroupId,
    },
    RegionCancelledCostBudget {
        thread: ThreadId,
        region: RegionId,
    },
    DonatedCallCancelledCostBudget {
        server_thread: ThreadId,
        caller_region: RegionId,
        grace_charged_ns: u64,
        debt_recorded_ns: u64,
    },
}

/// Physical topology descriptor for one CPU (§8.5, §8.8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuTopology {
    pub cpu: CpuId,
    pub cache_domain: usize,
    pub numa_node: usize,
    /// Core capacity relative to `NOMINAL_CAPACITY` (1024 = 1.0x).
    pub capacity: u32,
    /// Dedicated core lease owner, if any (§8.9). Leased cores never steal/lend.
    pub leased_to: Option<GroupId>,
}

impl CpuTopology {
    pub const fn uniform(cpu: CpuId, cache_domain: usize, numa_node: usize) -> Self {
        Self {
            cpu,
            cache_domain,
            numa_node,
            capacity: NOMINAL_CAPACITY,
            leased_to: None,
        }
    }
}

/// Per-thread scheduling record (§8.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ThreadRecord {
    pub id: ThreadId,
    pub home_region: RegionId,
    pub group: GroupId,
    pub base_priority: u8,
    pub budget_ceiling: u8,
    pub pi_boost: Option<u8>,
    pub lane: Lane,
    pub state: ThreadState,
    pub last_cpu: CpuId,
    pub home_node: usize,
    pub pinned: bool,
    pub direct_switch_partner: Option<ThreadId>,
    pub team_id: Option<u64>,
    pub budget: BudgetMode,
    pub slice_remaining_ns: u64,
    pub total_runtime_ns: u64,
    pub wake_gen: u64,
    pub in_cancel_cohort: bool,
    pub on_queue_cpu: Option<CpuId>,
}

impl ThreadRecord {
    /// Effective priority: own priority capped by budget ceiling, raised by PI boost (§8.3).
    pub fn effective_priority(&self) -> u8 {
        let base = self.base_priority.min(self.budget_ceiling);
        let boosted = match self.pi_boost {
            Some(boost) => base.max(boost),
            None => base,
        };
        boosted.min(MAX_PRIORITY)
    }

    pub fn is_boosted(&self) -> bool {
        let base = self.base_priority.min(self.budget_ceiling);
        self.pi_boost.is_some_and(|b| b > base)
    }

    pub fn is_stealable(&self) -> bool {
        !self.pinned && self.direct_switch_partner.is_none() && self.team_id.is_none()
    }
}

/// Specification for registering a new thread in the scheduler.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThreadSpec {
    pub id: ThreadId,
    pub home_region: RegionId,
    pub group: GroupId,
    pub base_priority: u8,
    pub budget_ceiling: u8,
    pub lane: LaneKind,
    pub deadline_ns: Option<u64>,
    pub cancel_severity: u8,
    pub initial_cpu: CpuId,
    pub home_node: usize,
    pub pinned: bool,
    pub budget: BudgetMode,
}

/// Kernel finalizer work item carrying a protected ticket (§8.2, `fos-lwt2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizerWork {
    pub region: RegionId,
    pub group: GroupId,
    pub inherited_priority: u8,
    pub protected_ticket_id: u64,
    pub work_ns: u64,
    pub deadline_ns: u64,
    pub debited: bool,
}

/// Exclusive virtual-CPU slot state (`fos-5gru`, `fos-2pri`, DEC-60).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuSlot {
    pub slot_id: SlotId,
    pub occupant: Option<ThreadId>,
    pub generation: u64,
    pub relinquishing: bool,
}

/// Per-group virtual-CPU concurrency cap (`NUC.03` G1 model, `NUC.04` G3 full).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSlotPool {
    pub cap: Option<usize>,
    pub slots: FallibleVec<VcpuSlot>,
}

impl GroupSlotPool {
    pub fn try_new(cap: Option<usize>, budget: &mut AllocBudget) -> Result<Self, SchedError> {
        let mut slots = FallibleVec::new();
        if let Some(n) = cap {
            if n == 0 || n > MAX_CPUS {
                return Err(SchedError::InvalidCapacity);
            }
            for slot_id in 0..n {
                slots.try_push(
                    VcpuSlot {
                        slot_id,
                        occupant: None,
                        generation: 1,
                        relinquishing: false,
                    },
                    budget,
                )?;
            }
        }
        Ok(Self { cap, slots })
    }

    pub fn has_free_slot(&self) -> bool {
        match self.cap {
            None => true,
            Some(_) => self
                .slots
                .as_slice()
                .iter()
                .any(|s| s.occupant.is_none() && !s.relinquishing),
        }
    }

    pub fn acquire_any(&mut self, thread: ThreadId) -> Result<Option<(SlotId, u64)>, SchedError> {
        if self.cap.is_none() {
            return Ok(None);
        }
        for idx in 0..self.slots.len() {
            let slot = self.slots.get_mut(idx).ok_or(SchedError::SlotBusy)?;
            if slot.occupant.is_none() && !slot.relinquishing {
                slot.generation = slot.generation.wrapping_add(1).max(1);
                slot.occupant = Some(thread);
                return Ok(Some((slot.slot_id, slot.generation)));
            }
        }
        Err(SchedError::SlotBusy)
    }

    /// Direct handoff attempt into a specific slot with an expected generation (`fos-5gru`).
    pub fn acquire_specific(
        &mut self,
        slot_id: SlotId,
        expected_gen: u64,
        thread: ThreadId,
    ) -> Result<(SlotId, u64), SchedError> {
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(SchedError::InvalidCapacity)?;
        if slot.relinquishing || slot.occupant.is_some() {
            return Err(SchedError::SlotBusy);
        }
        if slot.generation != expected_gen {
            return Err(SchedError::StaleSlotHandoff);
        }
        slot.generation = slot.generation.wrapping_add(1).max(1);
        slot.occupant = Some(thread);
        Ok((slot.slot_id, slot.generation))
    }

    /// Begin delayed relinquishment: removes occupant, invalidates prior generation,
    /// and blocks reassignment until `ack_relinquish` runs (`fos-5gru`).
    pub fn begin_relinquish(
        &mut self,
        slot_id: SlotId,
        expected_gen: u64,
        thread: ThreadId,
    ) -> Result<u64, SchedError> {
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(SchedError::InvalidCapacity)?;
        if slot.occupant != Some(thread) || slot.generation != expected_gen || slot.relinquishing {
            return Err(SchedError::StaleSlotHandoff);
        }
        slot.occupant = None;
        slot.relinquishing = true;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        Ok(slot.generation)
    }

    /// Acknowledge slot relinquishment so the slot becomes eligible for fresh dispatch.
    pub fn ack_relinquish(
        &mut self,
        slot_id: SlotId,
        relinquish_gen: u64,
    ) -> Result<u64, SchedError> {
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(SchedError::InvalidCapacity)?;
        if !slot.relinquishing || slot.generation != relinquish_gen {
            return Err(SchedError::StaleSlotHandoff);
        }
        slot.relinquishing = false;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        Ok(slot.generation)
    }

    /// Immediate single-step release for synchronous preemption/exit.
    pub fn release_immediate(
        &mut self,
        slot_id: SlotId,
        expected_gen: u64,
        thread: ThreadId,
    ) -> Result<u64, SchedError> {
        let rel_gen = self.begin_relinquish(slot_id, expected_gen, thread)?;
        self.ack_relinquish(slot_id, rel_gen)
    }
}

/// Scheduling group (nearest enclosing region declaring a CPU weight, §8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulingGroup {
    pub id: GroupId,
    pub weight: u64,
    /// Weighted virtual service runtime for O(groups) fair-share selection (§8.3).
    pub vruntime_ns: u128,
    /// Deficit round-robin credit in scaled nanosecond units (positive = owed CPU).
    pub deficit_ns: i64,
    /// Fractional credit preserved across rebalances (in 1/1024 ns sub-units, §8.3).
    pub fractional_credit: u64,
    pub total_service_ns: u64,
    pub cancel_streak: u32,
    pub cancel_cohort_open: bool,
    pub slots: GroupSlotPool,
    pub throttled: bool,
    /// Per-CPU effective weight share computed by `rebalance` (scaled by `NOMINAL_CAPACITY`).
    pub per_cpu_share: FallibleVec<u64>,
}

/// Per-CPU run queue — completely CPU-owned with its own `MpscInbox` and `CpuLockState`.
pub struct CpuRunQueue {
    pub topology: CpuTopology,
    pub lock_state: CpuLockState,
    pub inbox: MpscInbox,
    pub current: Option<ThreadId>,
    pub idle: bool,
    pub now_ns: u64,
    pub slice_deadline_ns: Option<u64>,
    // Allocated on the first arm. CPUs with no timers never need the
    // wheel's 1024 buckets, including during early boot.
    timers: Option<TimerPort>,
    pub finalizers: FallibleVec<FinalizerWork>,
    pub finalizer_served_ns: u64,
    pub total_dispatched_ns: u64,
    pub local_threads: FallibleVec<ThreadId>,
    pub deferred_irqs: FallibleVec<u64>,
}

impl CpuRunQueue {
    pub fn try_new(
        topology: CpuTopology,
        inbox_capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, SchedError> {
        budget.charge()?;
        let lock_state = CpuLockState::try_new(topology.cpu, 16, 8)?;
        budget.charge()?;
        let inbox = MpscInbox::try_new(inbox_capacity)?;
        Ok(Self {
            topology,
            lock_state,
            inbox,
            current: None,
            idle: true,
            now_ns: 0,
            slice_deadline_ns: None,
            timers: None,
            finalizers: FallibleVec::new(),
            finalizer_served_ns: 0,
            total_dispatched_ns: 0,
            local_threads: FallibleVec::new(),
            deferred_irqs: FallibleVec::new(),
        })
    }

    fn contains_thread(&self, tid: ThreadId) -> bool {
        self.local_threads.as_slice().contains(&tid)
    }

    fn remove_thread(&mut self, tid: ThreadId) -> bool {
        if let Some(pos) = self.local_threads.as_slice().iter().position(|&t| t == tid) {
            let _ = self.local_threads.try_swap_remove(pos);
            true
        } else {
            false
        }
    }
}

/// Context-switch command returned by Nucleus scheduler to Frame (`FRM.08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DispatchAction {
    Continue {
        thread: ThreadId,
        lane: LaneKind,
        next_deadline_ns: Option<u64>,
    },
    Switch {
        from: Option<ThreadId>,
        to: ThreadId,
        lane: LaneKind,
        next_deadline_ns: Option<u64>,
    },
    RunFinalizer {
        from: Option<ThreadId>,
        region: RegionId,
        ticket_id: u64,
        work_ns: u64,
        next_deadline_ns: Option<u64>,
    },
    Idle {
        from: Option<ThreadId>,
        next_deadline_ns: Option<u64>,
    },
}

/// Result of a timer tick on a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TickOutcome {
    pub action: DispatchAction,
    pub budget_event: BudgetEvent,
    pub charged_ns: u64,
}

/// Per-CPU scheduler coordinator over `N` independent `CpuRunQueue`s (no global run-queue lock).
pub struct Scheduler<'r> {
    regions: Option<&'r mut RegionRuntime>,
    cpus: FallibleVec<CpuRunQueue>,
    groups: FallibleMap<GroupId, SchedulingGroup>,
    threads: FallibleMap<ThreadId, ThreadRecord>,
    debited_finalizer_tickets: FallibleVec<u64>,
    next_seq: u64,
    last_rebalance_ns: u64,
}

impl<'r> Scheduler<'r> {
    /// Construct a multi-CPU scheduler from explicit per-CPU topologies.
    pub fn try_new(
        topologies: &[CpuTopology],
        inbox_capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, SchedError> {
        if topologies.is_empty() || topologies.len() > MAX_CPUS {
            return Err(SchedError::InvalidCpuCount);
        }
        let mut cpus = FallibleVec::try_with_capacity(topologies.len(), budget)?;
        for (idx, &topo) in topologies.iter().enumerate() {
            if topo.cpu != idx || topo.capacity == 0 {
                return Err(SchedError::InvalidCpu);
            }
            cpus.try_push(CpuRunQueue::try_new(topo, inbox_capacity, budget)?, budget)?;
        }
        Ok(Self {
            regions: None,
            cpus,
            groups: FallibleMap::new(),
            threads: FallibleMap::new(),
            debited_finalizer_tickets: FallibleVec::new(),
            next_seq: 1,
            last_rebalance_ns: 0,
        })
    }

    pub fn cpu_count(&self) -> usize {
        self.cpus.len()
    }

    pub fn cpu(&self, cpu: CpuId) -> Result<&CpuRunQueue, SchedError> {
        self.cpus.get(cpu).ok_or(SchedError::InvalidCpu)
    }

    pub fn cpu_mut(&mut self, cpu: CpuId) -> Result<&mut CpuRunQueue, SchedError> {
        self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)
    }

    pub fn group(&self, group_id: GroupId) -> Result<&SchedulingGroup, SchedError> {
        self.groups.get(&group_id).ok_or(SchedError::InvalidGroup)
    }

    pub fn group_mut(&mut self, group_id: GroupId) -> Result<&mut SchedulingGroup, SchedError> {
        self.groups
            .get_mut(&group_id)
            .ok_or(SchedError::InvalidGroup)
    }

    pub fn thread(&self, tid: ThreadId) -> Result<&ThreadRecord, SchedError> {
        self.threads.get(&tid).ok_or(SchedError::InvalidThread)
    }

    pub fn thread_mut(&mut self, tid: ThreadId) -> Result<&mut ThreadRecord, SchedError> {
        self.threads.get_mut(&tid).ok_or(SchedError::InvalidThread)
    }

    pub fn debited_tickets(&self) -> &[u64] {
        self.debited_finalizer_tickets.as_slice()
    }

    pub fn threads_slice(&self) -> &[(ThreadId, ThreadRecord)] {
        self.threads.as_slice()
    }

    pub fn groups_slice(&self) -> &[(GroupId, SchedulingGroup)] {
        self.groups.as_slice()
    }

    pub fn cpus_slice(&self) -> &[CpuRunQueue] {
        self.cpus.as_slice()
    }

    /// Register a scheduling group with CPU weight and optional virtual-CPU concurrency cap.
    pub fn add_group(
        &mut self,
        id: GroupId,
        weight: u64,
        slot_cap: Option<usize>,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        if weight == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        if self.groups.get(&id).is_some() {
            return Err(SchedError::DuplicateId);
        }
        let cpu_count = self.cpus.len();
        let slots = GroupSlotPool::try_new(slot_cap, budget)?;
        let mut per_cpu_share = FallibleVec::try_with_capacity(cpu_count, budget)?;
        let base_share = weight
            .saturating_mul(u64::from(NOMINAL_CAPACITY))
            .checked_div(cpu_count as u64)
            .unwrap_or(weight);
        for _ in 0..cpu_count {
            per_cpu_share.try_push(base_share.max(1), budget)?;
        }
        let min_vruntime = self
            .groups
            .as_slice()
            .iter()
            .map(|(_, g)| g.vruntime_ns)
            .min()
            .unwrap_or(0);
        let group = SchedulingGroup {
            id,
            weight,
            vruntime_ns: min_vruntime,
            deficit_ns: 0,
            fractional_credit: 0,
            total_service_ns: 0,
            cancel_streak: 0,
            cancel_cohort_open: false,
            slots,
            throttled: false,
            per_cpu_share,
        };
        let _ = self.groups.try_insert(id, group, budget)?;
        Ok(())
    }

    /// Spawn a runnable thread and enqueue it on its initial CPU under that CPU's run-queue lock.
    pub fn spawn_thread(
        &mut self,
        spec: ThreadSpec,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SchedError> {
        if spec.id > WAKE_THREAD_MASK {
            return Err(SchedError::InvalidThread);
        }
        if spec.base_priority > MAX_PRIORITY || spec.budget_ceiling > MAX_PRIORITY {
            return Err(SchedError::InvalidPriority);
        }
        if spec.initial_cpu >= self.cpus.len() {
            return Err(SchedError::InvalidCpu);
        }
        if self.groups.get(&spec.group).is_none() {
            return Err(SchedError::InvalidGroup);
        }
        if self.threads.get(&spec.id).is_some() {
            return Err(SchedError::DuplicateId);
        }
        if let BudgetMode::Own {
            remaining_ns: 0,
            exhaustion: ExhaustionPolicy::Fail,
        } = spec.budget
        {
            return Err(SchedError::BudgetExhausted);
        }

        let seq = self.alloc_seq();
        let lane = match spec.lane {
            LaneKind::Cancel => Lane::Cancel {
                severity: spec.cancel_severity,
                enqueue_seq: seq,
            },
            LaneKind::Timed => Lane::Timed {
                deadline_ns: spec.deadline_ns.unwrap_or(u64::MAX),
                enqueue_seq: seq,
            },
            LaneKind::Ready => Lane::Ready { enqueue_seq: seq },
        };

        // Acquire ONLY `spec.initial_cpu`'s run-queue lock (docs/spec/locking.md).
        {
            let rq = self
                .cpus
                .get_mut(spec.initial_cpu)
                .ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(spec.initial_cpu), budget, hook)?;
            let push_res = rq.local_threads.try_push(spec.id, budget);
            let _ = rq
                .lock_state
                .release(LockClass::RunQueue(spec.initial_cpu), hook);
            push_res?;
        }

        let rec = ThreadRecord {
            id: spec.id,
            home_region: spec.home_region,
            group: spec.group,
            base_priority: spec.base_priority,
            budget_ceiling: spec.budget_ceiling,
            pi_boost: None,
            lane,
            state: ThreadState::Ready,
            last_cpu: spec.initial_cpu,
            home_node: spec.home_node,
            pinned: spec.pinned,
            direct_switch_partner: None,
            team_id: None,
            budget: spec.budget,
            slice_remaining_ns: DEFAULT_TIMESLICE_NS,
            total_runtime_ns: 0,
            wake_gen: 1,
            in_cancel_cohort: false,
            on_queue_cpu: Some(spec.initial_cpu),
        };
        if let Err(err) = self.threads.try_insert(spec.id, rec, budget) {
            // Roll back run-queue entry on OOM so no dangling thread ID remains.
            if let Some(rq) = self.cpus.get_mut(spec.initial_cpu) {
                rq.remove_thread(spec.id);
            }
            return Err(err.into());
        }
        Ok(())
    }

    /// Set or clear a priority-inheritance donation on a thread (`fos-dej1`, `fos-2pri`).
    pub fn set_pi_boost(&mut self, tid: ThreadId, boost: Option<u8>) -> Result<(), SchedError> {
        if let Some(level) = boost
            && level > MAX_PRIORITY
        {
            return Err(SchedError::InvalidPriority);
        }
        let t = self.thread_mut(tid)?;
        t.pi_boost = boost;
        Ok(())
    }

    /// Move a thread into the `Cancel` lane with severity (e.g., on region cancel).
    /// If a cancel sweep cohort is already frozen on its group, newly cancelled threads
    /// join the NEXT sweep so they cannot starve the original cohort (`fos-2pri`).
    pub fn mark_cancel(&mut self, tid: ThreadId, severity: u8) -> Result<(), SchedError> {
        let seq = self.alloc_seq();
        let t = self.thread_mut(tid)?;
        t.lane = Lane::Cancel {
            severity,
            enqueue_seq: seq,
        };
        t.in_cancel_cohort = false;
        Ok(())
    }

    /// Park the currently running thread on `cpu` (e.g., blocking on a lock or channel).
    /// If `delayed_slot_relinquish` is true and the thread holds a virtual-CPU slot,
    /// returns `Some((slot_id, relinquish_gen))` requiring explicit `ack_slot_relinquish`
    /// before another thread may enter that slot (`fos-5gru`).
    pub fn block_current(
        &mut self,
        cpu: CpuId,
        delayed_slot_relinquish: bool,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(ThreadId, Option<SlotRelinquishToken>), SchedError> {
        let tid = {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)?;
            let cur = rq.current.take();
            if cur.is_some() {
                rq.idle = true;
                rq.slice_deadline_ns = None;
            }
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
            cur.ok_or(SchedError::WrongState)?
        };
        let (group_id, held_slot) = {
            let t = self.thread_mut(tid)?;
            let held = match t.state {
                ThreadState::Running { cpu: run_cpu, slot } if run_cpu == cpu => slot,
                _ => return Err(SchedError::WrongState),
            };
            t.state = ThreadState::Blocked;
            t.on_queue_cpu = None;
            (t.group, held)
        };
        let pending_relinquish = if let Some((slot_id, slot_gen)) = held_slot {
            let grp = self.group_mut(group_id)?;
            if delayed_slot_relinquish {
                let rel_gen = grp.slots.begin_relinquish(slot_id, slot_gen, tid)?;
                Some((group_id, slot_id, rel_gen))
            } else {
                let _ = grp.slots.release_immediate(slot_id, slot_gen, tid)?;
                None
            }
        } else {
            None
        };
        Ok((tid, pending_relinquish))
    }

    /// Relinquish only the caller's current slice. Reuse normal queue placement,
    /// accounting and slot release without advancing the scheduler clock.
    pub fn yield_current(
        &mut self,
        cpu: CpuId,
        caller: ThreadId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        if self.cpu(cpu)?.current != Some(caller)
            || !matches!(self.thread(caller)?.state, ThreadState::Running { cpu: owner, .. } if owner == cpu)
        {
            return Err(SchedError::WrongState);
        }
        self.reschedule(cpu, true, budget, hook)
    }

    /// Exit the currently running thread on `cpu`, immediately releasing any held
    /// virtual-CPU slot and marking the thread `ThreadState::Exited` (§36.7 guest milestone).
    pub fn exit_current(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<ThreadId, SchedError> {
        let tid = {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)?;
            let cur = rq.current.take();
            if cur.is_some() {
                rq.idle = true;
                rq.slice_deadline_ns = None;
            }
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
            cur.ok_or(SchedError::WrongState)?
        };
        let (group_id, held_slot) = {
            let t = self.thread_mut(tid)?;
            let held = match t.state {
                ThreadState::Running { cpu: run_cpu, slot } if run_cpu == cpu => slot,
                _ => return Err(SchedError::WrongState),
            };
            t.state = ThreadState::Exited;
            t.on_queue_cpu = None;
            (t.group, held)
        };
        if let Some((slot_id, slot_gen)) = held_slot {
            let grp = self.group_mut(group_id)?;
            let _ = grp.slots.release_immediate(slot_id, slot_gen, tid)?;
        }
        Ok(tid)
    }

    /// Acknowledge delayed virtual-CPU slot relinquishment (`fos-5gru`).
    pub fn ack_slot_relinquish(
        &mut self,
        group_id: GroupId,
        slot_id: SlotId,
        relinquish_gen: u64,
    ) -> Result<u64, SchedError> {
        let grp = self.group_mut(group_id)?;
        grp.slots.ack_relinquish(slot_id, relinquish_gen)
    }

    /// Direct-dispatch attempt into a specific virtual-CPU slot (`fos-5gru`).
    /// Rejects simultaneous dispatch into an occupied/relinquishing slot (`SlotBusy`)
    /// and ignores stale handoffs (`StaleSlotHandoff`).
    pub fn direct_dispatch_slot(
        &mut self,
        cpu: CpuId,
        tid: ThreadId,
        slot_id: SlotId,
        expected_gen: u64,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        if cpu >= self.cpus.len() {
            return Err(SchedError::InvalidCpu);
        }
        let (group_id, lane_kind, slice, was_on_cpu) = {
            let t = self.thread(tid)?;
            if t.state != ThreadState::Ready {
                return Err(SchedError::WrongState);
            }
            (
                t.group,
                t.lane.kind(),
                t.slice_remaining_ns.max(1),
                t.on_queue_cpu,
            )
        };
        let prev_cur = self.cpus.as_slice()[cpu].current;
        if prev_cur.is_some() {
            self.preempt_current_to_queue(cpu, budget, hook)?;
        }
        let new_slot = {
            let grp = self.group_mut(group_id)?;
            grp.slots.acquire_specific(slot_id, expected_gen, tid)?
        };
        if let Some(old_cpu) = was_on_cpu {
            let old_rq = self.cpus.get_mut(old_cpu).ok_or(SchedError::InvalidCpu)?;
            if let Err(err) = old_rq
                .lock_state
                .acquire(LockClass::RunQueue(old_cpu), budget, hook)
            {
                if let Some(grp) = self.groups.get_mut(&group_id) {
                    let _ = grp.slots.release_immediate(new_slot.0, new_slot.1, tid);
                }
                return Err(err.into());
            }
            old_rq.remove_thread(tid);
            let _ = old_rq
                .lock_state
                .release(LockClass::RunQueue(old_cpu), hook);
        }
        {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            if let Err(err) = rq
                .lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)
            {
                if let Some(old_cpu) = was_on_cpu
                    && let Some(old_rq) = self.cpus.get_mut(old_cpu)
                {
                    let mut rollback = AllocBudget::unlimited();
                    let _ = old_rq.local_threads.try_push(tid, &mut rollback);
                }
                if let Some(grp) = self.groups.get_mut(&group_id) {
                    let _ = grp.slots.release_immediate(new_slot.0, new_slot.1, tid);
                }
                return Err(err.into());
            }
            rq.current = Some(tid);
            rq.idle = false;
            rq.slice_deadline_ns = Some(rq.now_ns.saturating_add(slice));
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
        }
        let t = self.thread_mut(tid)?;
        t.state = ThreadState::Running {
            cpu,
            slot: Some(new_slot),
        };
        t.last_cpu = cpu;
        t.on_queue_cpu = None;
        let next_deadline = self.compute_next_deadline(cpu)?;
        Ok(DispatchAction::Switch {
            from: prev_cur,
            to: tid,
            lane: lane_kind,
            next_deadline_ns: next_deadline,
        })
    }

    /// Wake placement rule (§8.5):
    /// 1. Thread's last CPU if idle or running lower-priority work (and compatible with lease/pin)
    /// 2. Idle CPU sharing cache domain with last CPU
    /// 3. Idle CPU on thread's home NUMA node
    /// 4. Thread's last CPU
    pub fn choose_wake_cpu(&self, tid: ThreadId) -> Result<CpuId, SchedError> {
        let t = self.thread(tid)?;
        let last = t.last_cpu;
        let last_rq = self.cpus.get(last).ok_or(SchedError::InvalidCpu)?;
        if t.pinned {
            return Ok(last);
        }
        let t_prio = t.effective_priority();
        let last_acceptable = last_rq.idle
            || last_rq
                .current
                .and_then(|cur| self.threads.get(&cur))
                .is_some_and(|cur| cur.effective_priority() < t_prio);
        if last_acceptable {
            return Ok(last);
        }
        let cache = last_rq.topology.cache_domain;
        for rq in self.cpus.as_slice() {
            if rq.idle
                && rq.topology.cache_domain == cache
                && (rq.topology.leased_to.is_none() || rq.topology.leased_to == Some(t.group))
            {
                return Ok(rq.topology.cpu);
            }
        }
        for rq in self.cpus.as_slice() {
            if rq.idle
                && rq.topology.numa_node == t.home_node
                && (rq.topology.leased_to.is_none() || rq.topology.leased_to == Some(t.group))
            {
                return Ok(rq.topology.cpu);
            }
        }
        Ok(last)
    }

    /// Lock-free cross-CPU remote wake via target `MpscInbox` (`fos-7dr8`, §8.1).
    /// Never takes the target CPU's run-queue lock.
    /// Returns `(target_cpu, needs_ipi, wake_gen)`.
    pub fn wake_remote(
        &mut self,
        tid: ThreadId,
        hook: &dyn YieldHook,
    ) -> Result<(CpuId, bool, u64), SchedError> {
        let target = self.choose_wake_cpu(tid)?;
        let (wake_gen, t_prio, gid, woke_from_blocked) = {
            let t = self.thread_mut(tid)?;
            if matches!(t.state, ThreadState::Exited | ThreadState::Throttled) {
                return Err(SchedError::WrongState);
            }
            t.wake_gen = t.wake_gen.wrapping_add(1).max(1);
            let from_blocked = t.state == ThreadState::Blocked;
            if from_blocked {
                t.state = ThreadState::Ready;
            }
            (t.wake_gen, t.effective_priority(), t.group, from_blocked)
        };
        // Prevent a long-sleeping group from hoarding unlimited virtual-runtime credit on wake.
        if woke_from_blocked {
            let other_active_in_group =
                self.threads.as_slice().iter().any(|&(other_id, ref rec)| {
                    other_id != tid
                        && rec.group == gid
                        && matches!(rec.state, ThreadState::Ready | ThreadState::Running { .. })
                });
            if !other_active_in_group
                && let Some(min_active) = self
                    .groups
                    .as_slice()
                    .iter()
                    .filter(|&&(other_gid, _)| {
                        other_gid != gid
                            && self.threads.as_slice().iter().any(|(_, rec)| {
                                rec.group == other_gid
                                    && matches!(
                                        rec.state,
                                        ThreadState::Ready | ThreadState::Running { .. }
                                    )
                            })
                    })
                    .map(|(_, g)| g.vruntime_ns)
                    .min()
                && let Some(grp) = self.groups.get_mut(&gid)
            {
                grp.vruntime_ns = grp.vruntime_ns.max(min_active);
            }
        }
        let ticket = pack_wake_ticket(tid, wake_gen)?;
        let rq = self.cpus.get(target).ok_or(SchedError::InvalidCpu)?;
        rq.inbox.push(ticket, hook)?;
        let needs_ipi = rq.idle
            || rq
                .current
                .and_then(|cur| self.threads.get(&cur))
                .is_some_and(|cur| cur.effective_priority() < t_prio);
        Ok((target, needs_ipi, wake_gen))
    }

    /// Drain lock-free `MpscInbox` wake tickets on `cpu` under `LockClass::RunQueue(cpu)`.
    /// Ignores stale generations, already-running threads, or already-queued threads so
    /// every thread maintains at most one runnable instance (`fos-7dr8`). On allocation
    /// failure, re-pushes the popped ticket so no wake is silently dropped.
    pub fn drain_inbox(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<usize, SchedError> {
        if cpu >= self.cpus.len() {
            return Err(SchedError::InvalidCpu);
        }
        let mut admitted = 0usize;
        while let Some(ticket) = self.cpus.as_slice()[cpu].inbox.pop(hook) {
            let (tid, gen_low) = unpack_wake_ticket(ticket);
            let eligible = match self.threads.get(&tid) {
                Some(t) => {
                    t.state == ThreadState::Ready
                        && (t.wake_gen & WAKE_GEN_MASK) == gen_low
                        && t.on_queue_cpu.is_none()
                }
                None => false,
            };
            if !eligible {
                continue;
            }
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            if let Err(err) = rq
                .lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)
            {
                let _ = rq.inbox.push(ticket, hook);
                return Err(err.into());
            }
            let res = if !rq.contains_thread(tid) {
                rq.local_threads.try_push(tid, budget)
            } else {
                Ok(())
            };
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
            if let Err(err) = res {
                let _ = rq.inbox.push(ticket, hook);
                return Err(err.into());
            }
            if let Some(t) = self.threads.get_mut(&tid) {
                t.on_queue_cpu = Some(cpu);
                t.last_cpu = cpu;
            }
            admitted += 1;
        }
        Ok(admitted)
    }

    /// Admit a kernel finalizer work item with bounded floor-deadline admission check (§8.2, `fos-lwt2`).
    pub fn admit_finalizer(
        &mut self,
        cpu: CpuId,
        item: FinalizerWork,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SchedError> {
        if item.inherited_priority > MAX_PRIORITY || item.work_ns == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        if item.debited
            || self
                .debited_finalizer_tickets
                .as_slice()
                .contains(&item.protected_ticket_id)
            || self.cpus.as_slice().iter().any(|rq| {
                rq.finalizers
                    .as_slice()
                    .iter()
                    .any(|f| f.protected_ticket_id == item.protected_ticket_id)
            })
        {
            return Err(SchedError::DuplicateTicketDebit);
        }
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        rq.lock_state
            .acquire(LockClass::RunQueue(cpu), budget, hook)?;
        // Floor admission test: total pending finalizer work + new item must fit inside
        // the floor share (10%) of the remaining deadline window when a finite deadline is set.
        let pending_ns: u64 = rq
            .finalizers
            .as_slice()
            .iter()
            .map(|f| f.work_ns)
            .fold(item.work_ns, u64::saturating_add);
        let floor_budget = if item.deadline_ns > rq.now_ns {
            (item.deadline_ns - rq.now_ns).saturating_mul(FINALIZER_FLOOR_NUM) / FINALIZER_FLOOR_DEN
        } else {
            0
        };
        let admitted = if item.deadline_ns < u64::MAX && pending_ns > floor_budget {
            Err(SchedError::FinalizerOvercommitted)
        } else {
            rq.finalizers
                .try_push(item, budget)
                .map_err(SchedError::from)
        };
        let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
        admitted
    }

    /// Rebalance group weight shares across CPUs using capped local demand
    /// `min(eligible_runnable, 1) * capacity` normalized over eligible CPUs (§8.3, `fos-htx4`).
    pub fn rebalance(&mut self, now_ns: u64, budget: &mut AllocBudget) -> Result<(), SchedError> {
        let cpu_count = self.cpus.len();
        let group_ids: FallibleVec<GroupId> = {
            let mut ids = FallibleVec::try_with_capacity(self.groups.len(), budget)?;
            for &(gid, _) in self.groups.as_slice() {
                ids.try_push(gid, budget)?;
            }
            ids
        };

        for &gid in group_ids.as_slice() {
            let mut capped_demand = FallibleVec::try_with_capacity(cpu_count, budget)?;
            let mut total_demand: u64 = 0;
            for c in 0..cpu_count {
                let rq = &self.cpus.as_slice()[c];
                let has_runnable = rq
                    .local_threads
                    .as_slice()
                    .iter()
                    .chain(rq.current.iter())
                    .filter_map(|tid| self.threads.get(tid))
                    .any(|t| {
                        t.group == gid
                            && matches!(t.state, ThreadState::Ready | ThreadState::Running { .. })
                    });
                let demand = if has_runnable {
                    u64::from(rq.topology.capacity)
                } else {
                    0
                };
                capped_demand.try_push(demand, budget)?;
                total_demand = total_demand.saturating_add(demand);
            }

            let grp = self.groups.get_mut(&gid).ok_or(SchedError::InvalidGroup)?;
            let scaled_weight = grp
                .weight
                .saturating_mul(u64::from(NOMINAL_CAPACITY))
                .saturating_add(grp.fractional_credit);
            if total_demand == 0 {
                let even = scaled_weight / (cpu_count as u64);
                grp.fractional_credit = scaled_weight % (cpu_count as u64);
                for c in 0..cpu_count {
                    if let Some(slot) = grp.per_cpu_share.get_mut(c) {
                        *slot = even.max(1);
                    }
                }
            } else {
                let mut assigned: u64 = 0;
                for c in 0..cpu_count {
                    let d = capped_demand.as_slice()[c];
                    let share = scaled_weight
                        .saturating_mul(d)
                        .checked_div(total_demand)
                        .unwrap_or(0);
                    assigned = assigned.saturating_add(share);
                    if let Some(slot) = grp.per_cpu_share.get_mut(c) {
                        *slot = share;
                    }
                }
                grp.fractional_credit = scaled_weight.saturating_sub(assigned);
            }
        }
        self.last_rebalance_ns = now_ns;
        Ok(())
    }

    /// Charge elapsed runtime (normalized by core capacity) to the currently running
    /// thread on `cpu` and advance its group deficit/service accounting (§8.4, `FOS-INV-34`).
    pub fn charge_running(
        &mut self,
        cpu: CpuId,
        elapsed_ns: u64,
    ) -> Result<(u64, BudgetEvent), SchedError> {
        let (cur_tid, capacity) = {
            let rq = self.cpus.get(cpu).ok_or(SchedError::InvalidCpu)?;
            (rq.current, rq.topology.capacity)
        };
        let Some(tid) = cur_tid else {
            return Ok((0, BudgetEvent::None));
        };
        let norm_ns = elapsed_ns.saturating_mul(u64::from(capacity)) / u64::from(NOMINAL_CAPACITY);
        let charge = if elapsed_ns > 0 { norm_ns.max(1) } else { 0 };

        let (group_id, event) = {
            let t = self.thread_mut(tid)?;
            t.total_runtime_ns = t.total_runtime_ns.saturating_add(charge);
            t.slice_remaining_ns = t.slice_remaining_ns.saturating_sub(charge);
            let gid = t.group;
            let region = t.home_region;
            let ev = match &mut t.budget {
                BudgetMode::Own {
                    remaining_ns,
                    exhaustion,
                } => {
                    *remaining_ns = remaining_ns.saturating_sub(charge);
                    if *remaining_ns == 0 {
                        match *exhaustion {
                            ExhaustionPolicy::Throttle => {
                                t.state = ThreadState::Throttled;
                                BudgetEvent::ThreadThrottled {
                                    thread: tid,
                                    group: gid,
                                }
                            }
                            ExhaustionPolicy::Cancel => BudgetEvent::RegionCancelledCostBudget {
                                thread: tid,
                                region,
                            },
                            ExhaustionPolicy::Fail => BudgetEvent::None,
                        }
                    } else {
                        BudgetEvent::None
                    }
                }
                BudgetMode::Donated {
                    caller_region,
                    caller_remaining_ns,
                    server_grace_ns,
                    caller_debt_ns,
                    call_cancelled,
                } => {
                    // FOS-INV-34: NEVER throttle the server on a donated budget!
                    if *caller_remaining_ns >= charge {
                        *caller_remaining_ns -= charge;
                        BudgetEvent::None
                    } else {
                        let overshoot = charge - *caller_remaining_ns;
                        *caller_remaining_ns = 0;
                        let grace_used = overshoot.min(*server_grace_ns);
                        *server_grace_ns -= grace_used;
                        *caller_debt_ns = caller_debt_ns.saturating_add(grace_used);
                        *call_cancelled = true;
                        BudgetEvent::DonatedCallCancelledCostBudget {
                            server_thread: tid,
                            caller_region: *caller_region,
                            grace_charged_ns: grace_used,
                            debt_recorded_ns: grace_used,
                        }
                    }
                }
            };
            (gid, ev)
        };

        if let Some(grp) = self.groups.get_mut(&group_id) {
            grp.total_service_ns = grp.total_service_ns.saturating_add(charge);
            let share = grp
                .per_cpu_share
                .as_slice()
                .get(cpu)
                .copied()
                .unwrap_or(1)
                .max(1);
            let vdelta = (u128::from(charge)
                .saturating_mul(u128::from(NOMINAL_CAPACITY))
                .saturating_mul(100))
                / u128::from(share);
            if charge > 0 {
                grp.vruntime_ns = grp.vruntime_ns.saturating_add(vdelta.max(1));
            }
            grp.deficit_ns = grp.deficit_ns.saturating_sub(charge as i64);
        }
        if let Some(rq) = self.cpus.get_mut(cpu) {
            rq.total_dispatched_ns = rq.total_dispatched_ns.saturating_add(charge);
        }
        if matches!(event, BudgetEvent::RegionCancelledCostBudget { .. }) {
            let _ = self.mark_cancel(tid, 1);
        }
        Ok((charge, event))
    }

    /// Borrow one tree for the lifetime of these CPU ports. Do not rebind
    /// numeric region IDs to a different tree or skip an elapsed deadline.
    pub fn bind_regions(&mut self, regions: &'r mut RegionRuntime) -> Result<(), SchedError> {
        if self.regions.is_some()
            || self
                .cpus_slice()
                .iter()
                .any(|rq| rq.now_ns != regions.now())
        {
            return Err(SchedError::WrongState);
        }
        self.regions = Some(regions);
        Ok(())
    }

    pub fn regions(&self) -> Result<&RegionRuntime, SchedError> {
        self.regions.as_deref().ok_or(SchedError::WrongState)
    }

    /// Serialize cancellation with delivery. NUC.02 is authoritative for
    /// inherited deadlines and first cause, including subtree cancellation.
    pub fn region_step(
        &mut self,
        op: RegionOp,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, SchedError> {
        let regions = self.regions.as_deref_mut().ok_or(SchedError::WrongState)?;
        let may_cancel = match op {
            RegionOp::Cancel(_) => true,
            RegionOp::AdvanceTo(now) => {
                now == u64::MAX || regions.next_deadline().is_some_and(|at| at <= now)
            }
            _ => false,
        };
        let reply = regions.step(op, budget)?;
        if may_cancel {
            for cpu in 0..self.cpus.len() {
                if let Some(timers) = self.cpus.get_mut(cpu).and_then(|rq| rq.timers.as_mut()) {
                    timers.cancel_matching(|id| regions.core.open(id).is_err());
                }
            }
        }
        Ok(reply)
    }

    /// Register a region-owned one-shot signal on the local timer port.
    /// Recheck `compute_next_deadline` before parking or returning to the caller.
    pub fn arm_timer(
        &mut self,
        cpu: CpuId,
        region: RegionId,
        key: u64,
        deadline_ns: u64,
        slack_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<ScheduledTimer, SchedError> {
        self.regions()?.core.open(region)?;
        let rq = self.cpu_mut(cpu)?;
        let timers = match &mut rq.timers {
            Some(timers) => timers,
            None => rq.timers.insert(TimerPort::try_new(rq.now_ns, budget)?),
        };
        let handle = timers.arm(region, key, deadline_ns, slack_ns, budget)?;
        Ok(ScheduledTimer { cpu, handle })
    }

    /// A delivered signal belongs to the port even after the wheel slot is reused.
    pub fn cancel_timer(&mut self, timer: ScheduledTimer) -> Result<(), SchedError> {
        self.cpu_mut(timer.cpu)?
            .timers
            .as_mut()
            .ok_or(TimerError::InvalidHandle)?
            .cancel(timer.handle)?;
        Ok(())
    }

    /// Quiesce armed timers and unread signals for a retiring region, one
    /// CPU at a time. Return the number of registrations retired.
    pub fn cancel_region_timers(&mut self, region: RegionId) -> usize {
        let mut retired = 0;
        for cpu in 0..self.cpus.len() {
            if let Some(timers) = self.cpus.get_mut(cpu).and_then(|rq| rq.timers.as_mut()) {
                retired += timers.cancel_matching(|id| id == region);
            }
        }
        retired
    }

    pub fn take_timer_packet(
        &mut self,
        cpu: CpuId,
        region: RegionId,
    ) -> Result<Option<PortPacket>, SchedError> {
        self.regions()?.core.open(region)?;
        match &mut self.cpu_mut(cpu)?.timers {
            Some(timers) => Ok(timers.take(region)?),
            None => Ok(None),
        }
    }

    /// Both ticks and bounded finalizers advance the same local wheel.
    /// Reserve before a finalizer can preempt or consume its ticket.
    fn prepare_time(
        &mut self,
        cpu: CpuId,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        if let Some(timers) = &mut self.cpu_mut(cpu)?.timers {
            timers.prepare_advance(now_ns, budget)?;
        }
        Ok(())
    }

    fn publish_time(
        &mut self,
        cpu: CpuId,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        // Another CPU may already have sampled a later instant. Retire
        // closing owners before publishing even a simultaneous expiry.
        if self
            .regions
            .as_ref()
            .is_some_and(|tree| now_ns > tree.now())
        {
            self.region_step(RegionOp::AdvanceTo(now_ns), budget)?;
        }
        let rq = self.cpu_mut(cpu)?;
        if let Some(timers) = &mut rq.timers {
            timers.fire_prepared(now_ns, budget)?;
        }
        rq.now_ns = now_ns;
        Ok(())
    }

    /// Deferred timer work for `cpu`. Signal expiries, charge elapsed runtime,
    /// drain the inbox and dispatch with the next tickless deadline (§8.10).
    pub fn on_timer_tick(
        &mut self,
        cpu: CpuId,
        now_ns: u64,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<TickOutcome, SchedError> {
        let elapsed = now_ns
            .checked_sub(self.cpu(cpu)?.now_ns)
            .ok_or(TimerError::ClockRegression)?;
        self.prepare_time(cpu, now_ns, budget)?;
        self.publish_time(cpu, now_ns, budget)?;
        let (charged_ns, budget_event) = self.charge_running(cpu, elapsed)?;
        if now_ns.saturating_sub(self.last_rebalance_ns) >= BALANCE_INTERVAL_NS {
            self.rebalance(now_ns, budget)?;
        }
        let action = self.dispatch_cpu(cpu, budget, hook)?;
        Ok(TickOutcome {
            action,
            budget_event,
            charged_ns,
        })
    }

    /// Execute one DEC-55 dispatch decision on `cpu`.
    pub fn dispatch_cpu(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        self.reschedule(cpu, false, budget, hook)
    }

    fn reschedule(
        &mut self,
        cpu: CpuId,
        voluntary_yield: bool,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        let _ = self.drain_inbox(cpu, budget, hook)?;

        // Check if current thread was throttled or slice expired, or if higher-priority work awaits.
        let prev_cur = self.cpu(cpu)?.current;
        if let Some(cur_tid) = prev_cur {
            let cur_throttled_or_expired = match self.threads.get(&cur_tid) {
                Some(t) => t.state == ThreadState::Throttled || t.slice_remaining_ns == 0,
                None => true,
            };
            if voluntary_yield || cur_throttled_or_expired {
                self.preempt_current_to_queue(cpu, budget, hook)?;
            }
        }

        // Step 1: Check kernel finalizer floor / contention ceiling (§8.2, `fos-lwt2`).
        if let Some(fin_action) = self.try_dispatch_finalizer(cpu, budget, hook)? {
            return Ok(fin_action);
        }

        // Step 2: Check whether any higher-priority / eligible local thread should preempt `current`.
        let mut candidate = self.pick_best_local_thread(cpu)?;
        if candidate.is_none() && self.cpu(cpu)?.current.is_none() {
            // Step 3: Steal before idling (§8.5), never holding two run-queue locks!
            if let Some(stolen) = self.try_steal_for_cpu(cpu, budget, hook)? {
                candidate = Some(stolen);
            }
        }

        let current_now = self.cpu(cpu)?.current;
        if let Some(cur_tid) = current_now {
            if let Some(next_tid) = candidate
                && self.should_preempt(cur_tid, next_tid)
            {
                self.preempt_current_to_queue(cpu, budget, hook)?;
                return self.activate_thread(cpu, Some(cur_tid), next_tid, budget, hook);
            }
            let lane = self.thread(cur_tid)?.lane.kind();
            let next_deadline = self.compute_next_deadline(cpu)?;
            return Ok(DispatchAction::Continue {
                thread: cur_tid,
                lane,
                next_deadline_ns: next_deadline,
            });
        }

        if let Some(next_tid) = candidate {
            return self.activate_thread(cpu, prev_cur, next_tid, budget, hook);
        }

        // No eligible work -> idle (recheck inbox was already drained above).
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        rq.idle = true;
        rq.slice_deadline_ns = None;
        let next_deadline = self.compute_next_deadline(cpu)?;
        Ok(DispatchAction::Idle {
            from: prev_cur,
            next_deadline_ns: next_deadline,
        })
    }

    /// Explicitly verify that acquiring a second run-queue lock fails closed (`docs/spec/locking.md`).
    pub fn probe_double_runqueue_lock(
        &mut self,
        cpu_a: CpuId,
        cpu_b: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SchedError> {
        if cpu_a >= self.cpus.len() || cpu_b >= self.cpus.len() {
            return Err(SchedError::InvalidCpu);
        }
        let rq = self.cpus.get_mut(cpu_a).ok_or(SchedError::InvalidCpu)?;
        rq.lock_state
            .acquire(LockClass::RunQueue(cpu_a), budget, hook)?;
        let second = rq
            .lock_state
            .acquire(LockClass::RunQueue(cpu_b), budget, hook);
        let _ = rq.lock_state.release(LockClass::RunQueue(cpu_a), hook);
        second.map_err(SchedError::from)
    }

    fn alloc_seq(&mut self) -> u64 {
        let s = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        s
    }

    fn preempt_current_to_queue(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SchedError> {
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        let Some(tid) = rq.current else {
            return Ok(());
        };
        let t = self
            .threads
            .get_mut(&tid)
            .ok_or(SchedError::InvalidThread)?;
        let requeue = !matches!(t.state, ThreadState::Throttled | ThreadState::Exited);
        let lock = LockClass::RunQueue(cpu);
        rq.lock_state.acquire(lock, budget, hook)?;
        // Keep the caller running until its queue cell is guaranteed. In
        // particular, a failed growth must not strand a Ready thread off-queue.
        let result = (|| {
            let insert = requeue && !rq.contains_thread(tid);
            if insert {
                rq.local_threads.try_push(tid, budget)?;
            }
            if let ThreadState::Running {
                slot: Some((id, generation)),
                ..
            } = t.state
                && let Err(err) = self
                    .groups
                    .get_mut(&t.group)
                    .ok_or(SchedError::InvalidGroup)
                    .and_then(|g| g.slots.release_immediate(id, generation, tid))
            {
                if insert {
                    let _ = rq.local_threads.pop();
                }
                return Err(err);
            }
            rq.current = None;
            rq.slice_deadline_ns = None;
            if requeue {
                t.state = ThreadState::Ready;
                t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
                t.on_queue_cpu = Some(cpu);
                if let Lane::Ready { enqueue_seq } = &mut t.lane {
                    *enqueue_seq = self.next_seq;
                }
            }
            self.next_seq = self.next_seq.wrapping_add(1);
            Ok(())
        })();
        rq.lock_state.release(lock, hook)?;
        result
    }

    fn try_dispatch_finalizer(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<Option<DispatchAction>, SchedError> {
        let (has_fin, has_other_work, floor_owed, under_ceiling, best_idx, prev_cur) = {
            let rq = self.cpus.get(cpu).ok_or(SchedError::InvalidCpu)?;
            if rq.finalizers.is_empty() {
                return Ok(None);
            }
            let has_other = !rq.local_threads.is_empty() || rq.current.is_some();
            let mut idx = 0usize;
            for (i, f) in rq.finalizers.as_slice().iter().enumerate().skip(1) {
                let best = &rq.finalizers.as_slice()[idx];
                if f.inherited_priority > best.inherited_priority
                    || (f.inherited_priority == best.inherited_priority
                        && f.deadline_ns < best.deadline_ns)
                {
                    idx = i;
                }
            }
            let cand_work = rq.finalizers.as_slice()[idx].work_ns;
            let floor = rq.finalizer_served_ns.saturating_mul(FINALIZER_FLOOR_DEN)
                <= rq.total_dispatched_ns.saturating_mul(FINALIZER_FLOOR_NUM);
            let ceiling_ok = !has_other
                || rq
                    .finalizer_served_ns
                    .saturating_add(cand_work)
                    .saturating_mul(FINALIZER_CEILING_DEN)
                    <= rq
                        .total_dispatched_ns
                        .saturating_add(cand_work)
                        .saturating_mul(FINALIZER_CEILING_NUM);
            (true, has_other, floor, ceiling_ok, idx, rq.current)
        };
        if !has_fin {
            return Ok(None);
        }
        let top_fin_prio =
            self.cpus.as_slice()[cpu].finalizers.as_slice()[best_idx].inherited_priority;
        let best_local_prio = self
            .pick_best_local_thread(cpu)?
            .and_then(|tid| self.threads.get(&tid))
            .map(|t| t.effective_priority())
            .unwrap_or(0);
        let current_prio = prev_cur
            .and_then(|tid| self.threads.get(&tid))
            .map(|t| t.effective_priority())
            .unwrap_or(0);
        let top_thread_prio = best_local_prio.max(current_prio);
        let should_run =
            !has_other_work || floor_owed || (under_ceiling && top_fin_prio >= top_thread_prio);
        if !should_run {
            return Ok(None);
        }

        let cand_ticket =
            self.cpus.as_slice()[cpu].finalizers.as_slice()[best_idx].protected_ticket_id;
        let cand_debited = self.cpus.as_slice()[cpu].finalizers.as_slice()[best_idx].debited;
        if cand_debited
            || self
                .debited_finalizer_tickets
                .as_slice()
                .contains(&cand_ticket)
        {
            return Err(SchedError::DuplicateTicketDebit);
        }
        let rq = self.cpu(cpu)?;
        let finish = rq
            .now_ns
            .saturating_add(rq.finalizers.as_slice()[best_idx].work_ns);
        self.prepare_time(cpu, finish, budget)?;
        // Record debit BEFORE popping so an OOM can never drop a queued finalizer.
        self.debited_finalizer_tickets
            .try_push(cand_ticket, budget)?;

        if prev_cur.is_some()
            && let Err(err) = self.preempt_current_to_queue(cpu, budget, hook)
        {
            let _ = self.debited_finalizer_tickets.pop();
            return Err(err);
        }

        let mut item = {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            if let Err(err) = rq
                .lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)
            {
                let _ = self.debited_finalizer_tickets.pop();
                return Err(err.into());
            }
            let popped = rq.finalizers.try_swap_remove(best_idx);
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
            match popped {
                Ok(it) => it,
                Err(err) => {
                    let _ = self.debited_finalizer_tickets.pop();
                    return Err(err.into());
                }
            }
        };
        item.debited = true;
        self.publish_time(cpu, finish, budget)?;
        {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            rq.finalizer_served_ns = rq.finalizer_served_ns.saturating_add(item.work_ns);
            rq.total_dispatched_ns = rq.total_dispatched_ns.saturating_add(item.work_ns);
            rq.idle = false;
        }
        Ok(Some(DispatchAction::RunFinalizer {
            from: prev_cur,
            region: item.region,
            ticket_id: item.protected_ticket_id,
            work_ns: item.work_ns,
            next_deadline_ns: Some(finish),
        }))
    }

    fn pick_best_local_thread(&mut self, cpu: CpuId) -> Result<Option<ThreadId>, SchedError> {
        let local_ids: &[ThreadId] = self.cpus.as_slice()[cpu].local_threads.as_slice();
        if local_ids.is_empty() {
            return Ok(None);
        }

        // Find highest effective priority among eligible Ready threads whose group has a free slot.
        let mut best_prio: Option<u8> = None;
        for &tid in local_ids {
            let Some(t) = self.threads.get(&tid) else {
                continue;
            };
            if t.state != ThreadState::Ready {
                continue;
            }
            let Some(grp) = self.groups.get(&t.group) else {
                continue;
            };
            if grp.throttled || !grp.slots.has_free_slot() {
                continue;
            }
            let p = t.effective_priority();
            best_prio = Some(best_prio.map_or(p, |cur| cur.max(p)));
        }
        let Some(target_prio) = best_prio else {
            return Ok(None);
        };

        // Within `target_prio`, pick the eligible group with minimum weighted virtual runtime
        // (computed from capped-demand per-CPU share, §8.3, `fos-htx4`).
        let mut chosen_group: Option<GroupId> = None;
        let mut chosen_vruntime: u128 = u128::MAX;
        let mut chosen_service: u64 = u64::MAX;
        for &tid in local_ids {
            let Some(t) = self.threads.get(&tid) else {
                continue;
            };
            if t.state != ThreadState::Ready || t.effective_priority() != target_prio {
                continue;
            }
            let Some(grp) = self.groups.get(&t.group) else {
                continue;
            };
            if grp.throttled || !grp.slots.has_free_slot() {
                continue;
            }
            let better = chosen_group.is_none()
                || grp.vruntime_ns < chosen_vruntime
                || (grp.vruntime_ns == chosen_vruntime && grp.total_service_ns < chosen_service)
                || (grp.vruntime_ns == chosen_vruntime
                    && grp.total_service_ns == chosen_service
                    && Some(grp.id) < chosen_group);
            if better {
                chosen_group = Some(grp.id);
                chosen_vruntime = grp.vruntime_ns;
                chosen_service = grp.total_service_ns;
            }
        }
        let Some(gid) = chosen_group else {
            return Ok(None);
        };

        let (cancel_streak, cohort_open, is_single_slot) = {
            let grp = self.groups.get(&gid).ok_or(SchedError::InvalidGroup)?;
            (
                grp.cancel_streak,
                grp.cancel_cohort_open,
                grp.slots.cap == Some(1),
            )
        };

        // One-slot cancel storm rule (`fos-2pri`): a PI-boosted lock holder in this group
        // at `target_prio` runs ahead of unboosted cancel threads so it releases its lock!
        if is_single_slot {
            let mut best_boosted: Option<(u64, ThreadId)> = None;
            for &tid in self.cpus.as_slice()[cpu].local_threads.as_slice() {
                let Some(t) = self.threads.get(&tid) else {
                    continue;
                };
                if t.group == gid
                    && t.state == ThreadState::Ready
                    && t.effective_priority() == target_prio
                    && t.is_boosted()
                {
                    let seq = t.lane.enqueue_seq();
                    if best_boosted.is_none_or(|(bseq, _)| seq < bseq) {
                        best_boosted = Some((seq, tid));
                    }
                }
            }
            if let Some((_, tid)) = best_boosted {
                return Ok(Some(tid));
            }
        }

        // Partition this group's eligible threads at `target_prio` across the three lanes.
        let mut has_non_cancel = false;
        let mut has_cohort_cancel = false;
        let mut has_any_cancel = false;
        for &tid in self.cpus.as_slice()[cpu].local_threads.as_slice() {
            let Some(t) = self.threads.get(&tid) else {
                continue;
            };
            if t.group != gid
                || t.state != ThreadState::Ready
                || t.effective_priority() != target_prio
            {
                continue;
            }
            match t.lane {
                Lane::Cancel { .. } => {
                    has_any_cancel = true;
                    if t.in_cancel_cohort {
                        has_cohort_cancel = true;
                    }
                }
                Lane::Timed { .. } | Lane::Ready { .. } => has_non_cancel = true,
            }
        }

        // Freeze a new cancel sweep cohort when no cohort is active (prevents starvation inside Cancel).
        if has_any_cancel && (!cohort_open || !has_cohort_cancel) {
            let cpu_len = self.cpus.as_slice()[cpu].local_threads.len();
            for i in 0..cpu_len {
                let tid = self.cpus.as_slice()[cpu].local_threads.as_slice()[i];
                if let Some(t) = self.threads.get_mut(&tid)
                    && t.group == gid
                    && t.state == ThreadState::Ready
                    && t.effective_priority() == target_prio
                    && matches!(t.lane, Lane::Cancel { .. })
                {
                    t.in_cancel_cohort = true;
                }
            }
            if let Some(grp) = self.groups.get_mut(&gid) {
                grp.cancel_cohort_open = true;
            }
        }

        let use_cancel = has_any_cancel && (cancel_streak < CANCEL_STREAK_LIMIT || !has_non_cancel);
        if use_cancel {
            // Highest severity first, then FIFO enqueue_seq, strictly within the frozen cohort.
            let mut best: Option<(u8, u64, ThreadId)> = None;
            for &tid in self.cpus.as_slice()[cpu].local_threads.as_slice() {
                let Some(t) = self.threads.get(&tid) else {
                    continue;
                };
                if t.group != gid
                    || t.state != ThreadState::Ready
                    || t.effective_priority() != target_prio
                    || !t.in_cancel_cohort
                {
                    continue;
                }
                if let Lane::Cancel {
                    severity,
                    enqueue_seq,
                } = t.lane
                {
                    let better = match best {
                        None => true,
                        Some((bsev, bseq, _)) => {
                            severity > bsev || (severity == bsev && enqueue_seq < bseq)
                        }
                    };
                    if better {
                        best = Some((severity, enqueue_seq, tid));
                    }
                }
            }
            if let Some((_, _, tid)) = best {
                return Ok(Some(tid));
            }
        }

        // Timed lane: Earliest Deadline First, tie-break FIFO (`fos-dej1`).
        let mut best_timed: Option<(u64, u64, ThreadId)> = None;
        for &tid in self.cpus.as_slice()[cpu].local_threads.as_slice() {
            let Some(t) = self.threads.get(&tid) else {
                continue;
            };
            if t.group != gid
                || t.state != ThreadState::Ready
                || t.effective_priority() != target_prio
            {
                continue;
            }
            if let Lane::Timed {
                deadline_ns,
                enqueue_seq,
            } = t.lane
            {
                let better = match best_timed {
                    None => true,
                    Some((bdl, bseq, _)) => {
                        deadline_ns < bdl || (deadline_ns == bdl && enqueue_seq < bseq)
                    }
                };
                if better {
                    best_timed = Some((deadline_ns, enqueue_seq, tid));
                }
            }
        }
        if let Some((_, _, tid)) = best_timed {
            return Ok(Some(tid));
        }

        // Ready lane: FIFO / round-robin by enqueue_seq.
        let mut best_ready: Option<(u64, ThreadId)> = None;
        for &tid in self.cpus.as_slice()[cpu].local_threads.as_slice() {
            let Some(t) = self.threads.get(&tid) else {
                continue;
            };
            if t.group != gid
                || t.state != ThreadState::Ready
                || t.effective_priority() != target_prio
            {
                continue;
            }
            if let Lane::Ready { enqueue_seq } = t.lane
                && best_ready.is_none_or(|(bseq, _)| enqueue_seq < bseq)
            {
                best_ready = Some((enqueue_seq, tid));
            }
        }
        Ok(best_ready.map(|(_, tid)| tid))
    }

    fn should_preempt(&self, current_tid: ThreadId, candidate_tid: ThreadId) -> bool {
        let (Some(cur), Some(cand)) = (
            self.threads.get(&current_tid),
            self.threads.get(&candidate_tid),
        ) else {
            return false;
        };
        if cand.effective_priority() > cur.effective_priority() {
            return true;
        }
        if cand.effective_priority() == cur.effective_priority() && cand.group == cur.group {
            // Equal-priority displacement by PI-boosted holder or Cancel against ordinary Ready (§8.3).
            if cand.is_boosted() && !cur.is_boosted() {
                return true;
            }
            if cand.lane.kind() == LaneKind::Cancel && cur.lane.kind() == LaneKind::Ready {
                return true;
            }
        }
        false
    }

    fn activate_thread(
        &mut self,
        cpu: CpuId,
        from: Option<ThreadId>,
        tid: ThreadId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        let (gid, lane_kind, slice) = {
            let t = self.thread(tid)?;
            (t.group, t.lane.kind(), t.slice_remaining_ns.max(1))
        };
        let slot = {
            let grp = self.group_mut(gid)?;
            let acquired = grp.slots.acquire_any(tid)?;
            if lane_kind == LaneKind::Cancel {
                grp.cancel_streak = grp.cancel_streak.saturating_add(1);
            } else {
                grp.cancel_streak = 0;
            }
            acquired
        };

        {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            if let Err(err) = rq
                .lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)
            {
                if let Some((slot_id, slot_gen)) = slot
                    && let Some(grp) = self.groups.get_mut(&gid)
                {
                    let _ = grp.slots.release_immediate(slot_id, slot_gen, tid);
                }
                return Err(err.into());
            }
            rq.remove_thread(tid);
            rq.current = Some(tid);
            rq.idle = false;
            rq.slice_deadline_ns = Some(rq.now_ns.saturating_add(slice));
            let _ = rq.lock_state.release(LockClass::RunQueue(cpu), hook);
        }

        let t = self.thread_mut(tid)?;
        t.state = ThreadState::Running { cpu, slot };
        t.last_cpu = cpu;
        t.on_queue_cpu = None;
        if lane_kind == LaneKind::Cancel {
            t.in_cancel_cohort = false;
        }

        let next_deadline = self.compute_next_deadline(cpu)?;
        Ok(DispatchAction::Switch {
            from,
            to: tid,
            lane: lane_kind,
            next_deadline_ns: next_deadline,
        })
    }

    /// Work stealing before idling (§8.5): topology order (cache sibling -> home NUMA -> remote),
    /// Cancel first -> Timed (EDF) -> cold Ready, never stealing pinned/direct-switch/leased/team,
    /// and strictly releasing victim lock before acquiring thief lock (`FOS-INV-09`).
    fn try_steal_for_cpu(
        &mut self,
        thief_cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<Option<ThreadId>, SchedError> {
        let thief_topo = self.cpus.as_slice()[thief_cpu].topology;
        if thief_topo.leased_to.is_some() {
            return Ok(None);
        }
        let cpu_count = self.cpus.len();
        // Three topology tiers: 0 = same cache domain, 1 = same NUMA node, 2 = remote node.
        for tier in 0..3u8 {
            for victim in 0..cpu_count {
                if victim == thief_cpu {
                    continue;
                }
                let vtopo = self.cpus.as_slice()[victim].topology;
                if vtopo.leased_to.is_some() {
                    continue;
                }
                let matches_tier = match tier {
                    0 => vtopo.cache_domain == thief_topo.cache_domain,
                    1 => {
                        vtopo.cache_domain != thief_topo.cache_domain
                            && vtopo.numa_node == thief_topo.numa_node
                    }
                    _ => vtopo.numa_node != thief_topo.numa_node,
                };
                if !matches_tier {
                    continue;
                }
                let v_len = self.cpus.as_slice()[victim].local_threads.len();
                if v_len == 0 || (tier == 2 && v_len < 2) {
                    continue;
                }

                // Pick best stealable candidate on victim: highest prio, Cancel -> Timed -> oldest Ready.
                let mut best: Option<(u8, u8, u64, ThreadId)> = None;
                for &tid in self.cpus.as_slice()[victim].local_threads.as_slice() {
                    let Some(t) = self.threads.get(&tid) else {
                        continue;
                    };
                    if t.state != ThreadState::Ready || !t.is_stealable() {
                        continue;
                    }
                    let Some(grp) = self.groups.get(&t.group) else {
                        continue;
                    };
                    if grp.throttled || !grp.slots.has_free_slot() {
                        continue;
                    }
                    let (lane_rank, order_key) = match t.lane {
                        Lane::Cancel { enqueue_seq, .. } => (2u8, enqueue_seq),
                        Lane::Timed { deadline_ns, .. } => (1u8, deadline_ns),
                        Lane::Ready { enqueue_seq } => (0u8, enqueue_seq),
                    };
                    let prio = t.effective_priority();
                    let better = match best {
                        None => true,
                        Some((bp, bl, bk, _)) => {
                            prio > bp
                                || (prio == bp && lane_rank > bl)
                                || (prio == bp && lane_rank == bl && order_key < bk)
                        }
                    };
                    if better {
                        best = Some((prio, lane_rank, order_key, tid));
                    }
                }
                let Some((_, _, _, stolen_tid)) = best else {
                    continue;
                };

                // Lock ONLY victim to remove, release victim BEFORE locking thief!
                let removed = {
                    let vrq = self.cpus.get_mut(victim).ok_or(SchedError::InvalidCpu)?;
                    vrq.lock_state
                        .acquire(LockClass::RunQueue(victim), budget, hook)?;
                    let ok = vrq.remove_thread(stolen_tid);
                    let _ = vrq.lock_state.release(LockClass::RunQueue(victim), hook);
                    ok
                };
                if !removed {
                    continue;
                }
                // Now lock ONLY thief to enqueue.
                {
                    let trq = self.cpus.get_mut(thief_cpu).ok_or(SchedError::InvalidCpu)?;
                    trq.lock_state
                        .acquire(LockClass::RunQueue(thief_cpu), budget, hook)?;
                    let res = trq.local_threads.try_push(stolen_tid, budget);
                    let _ = trq.lock_state.release(LockClass::RunQueue(thief_cpu), hook);
                    if let Err(err) = res {
                        // Roll back to victim (capacity already covers the removed slot).
                        let vrq = self.cpus.get_mut(victim).ok_or(SchedError::InvalidCpu)?;
                        let mut rollback_budget = AllocBudget::unlimited();
                        let _ = vrq.local_threads.try_push(stolen_tid, &mut rollback_budget);
                        return Err(err.into());
                    }
                }
                if let Some(t) = self.threads.get_mut(&stolen_tid) {
                    t.on_queue_cpu = Some(thief_cpu);
                    t.last_cpu = thief_cpu;
                }
                return Ok(Some(stolen_tid));
            }
        }
        Ok(None)
    }

    /// A due shot is immediate, even if finalizer work advanced the CPU clock.
    pub fn compute_next_deadline(&self, cpu: CpuId) -> Result<Option<u64>, SchedError> {
        let rq = self.cpu(cpu)?;
        let mut earliest = match &rq.timers {
            Some(timers) => timers.next_shot_ns(rq.slice_deadline_ns),
            None => rq.slice_deadline_ns,
        };
        if cpu == 0
            && let Some(at) = self.regions.as_ref().and_then(|tree| tree.next_deadline())
        {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        }
        for &tid in rq.local_threads.as_slice() {
            if let Some(t) = self.threads.get(&tid)
                && let Lane::Timed { deadline_ns, .. } = t.lane
            {
                earliest = Some(earliest.map_or(deadline_ns, |e| e.min(deadline_ns)));
            }
        }
        for fin in rq.finalizers.as_slice() {
            if fin.deadline_ns < u64::MAX {
                earliest = Some(earliest.map_or(fin.deadline_ns, |e| e.min(fin.deadline_ns)));
            }
        }
        Ok(earliest.map(|deadline| deadline.max(rq.now_ns)))
    }
}

/// Independent scheduler oracle verifying `NUC.03` invariants (§8.13) without sharing
/// scheduler transition helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleFault {
    DuplicateRunnableInstance(ThreadId),
    RunningThreadStillQueued(ThreadId),
    RunningCpuMismatch(ThreadId),
    QueueMetadataMismatch(ThreadId),
    ThreadRunningOnTwoCpus(ThreadId),
    LeakedRunQueueLock(CpuId),
    SlotExclusivityViolation(GroupId, SlotId),
    SlotOwnershipMismatch(GroupId, SlotId),
    RelinquishingSlotOccupied(GroupId, SlotId),
    DuplicateFinalizerDebit(u64),
    DonatedBudgetThrottled(ThreadId),
}

pub struct SchedulerOracle;

impl SchedulerOracle {
    /// Independently audit every CPU queue, slot pool, thread record, and debited ticket.
    pub fn verify(sched: &Scheduler) -> Result<(), OracleFault> {
        // 1. No leaked locks at quiescent boundary (FOS-INV-09).
        for rq in sched.cpus_slice() {
            if rq.lock_state.hold_count() != 0 {
                return Err(OracleFault::LeakedRunQueueLock(rq.topology.cpu));
            }
        }

        // 2. Duplicate finalizer ticket debit check (fos-lwt2).
        let tickets = sched.debited_tickets();
        for (i, &t) in tickets.iter().enumerate() {
            if tickets[i + 1..].contains(&t) {
                return Err(OracleFault::DuplicateFinalizerDebit(t));
            }
        }

        // 3. Virtual-CPU slot exclusivity and relinquishment fence (fos-5gru, DEC-60).
        for &(gid, ref grp) in sched.groups_slice() {
            for slot in grp.slots.slots.as_slice() {
                if slot.relinquishing && slot.occupant.is_some() {
                    return Err(OracleFault::RelinquishingSlotOccupied(gid, slot.slot_id));
                }
                if let Some(occ) = slot.occupant {
                    let count = grp
                        .slots
                        .slots
                        .as_slice()
                        .iter()
                        .filter(|s| s.occupant == Some(occ))
                        .count();
                    if count > 1 {
                        return Err(OracleFault::SlotExclusivityViolation(gid, slot.slot_id));
                    }
                    let matches_thread = sched.thread(occ).ok().is_some_and(|t| {
                        t.group == gid
                            && matches!(
                                t.state,
                                ThreadState::Running {
                                    slot: Some((sid, sgen)),
                                    ..
                                } if sid == slot.slot_id && sgen == slot.generation
                            )
                    });
                    if !matches_thread {
                        return Err(OracleFault::SlotOwnershipMismatch(gid, slot.slot_id));
                    }
                }
            }
        }

        // 4. Single runnable instance, single running CPU, bidirectional Running/slot consistency,
        // and FOS-INV-34 donated non-throttling.
        for &(tid, ref rec) in sched.threads_slice() {
            if matches!(rec.budget, BudgetMode::Donated { .. })
                && rec.state == ThreadState::Throttled
            {
                return Err(OracleFault::DonatedBudgetThrottled(tid));
            }
            let running_cpus: usize = sched
                .cpus_slice()
                .iter()
                .filter(|rq| rq.current == Some(tid))
                .count();
            if running_cpus > 1 {
                return Err(OracleFault::ThreadRunningOnTwoCpus(tid));
            }
            match rec.state {
                ThreadState::Running { cpu, slot } => {
                    let on_cpu = sched
                        .cpus_slice()
                        .get(cpu)
                        .is_some_and(|rq| rq.current == Some(tid));
                    if !on_cpu || running_cpus != 1 {
                        return Err(OracleFault::RunningCpuMismatch(tid));
                    }
                    if let Some((sid, sgen)) = slot {
                        let slot_ok = sched.group(rec.group).ok().is_some_and(|grp| {
                            grp.slots.slots.as_slice().get(sid).is_some_and(|s| {
                                s.occupant == Some(tid) && s.generation == sgen && !s.relinquishing
                            })
                        });
                        if !slot_ok {
                            return Err(OracleFault::SlotOwnershipMismatch(rec.group, sid));
                        }
                    }
                }
                _ => {
                    if running_cpus != 0 {
                        return Err(OracleFault::RunningCpuMismatch(tid));
                    }
                }
            }
            let mut queued_count = 0usize;
            let mut queued_cpu = None;
            for rq in sched.cpus_slice() {
                let c = rq
                    .local_threads
                    .as_slice()
                    .iter()
                    .filter(|&&id| id == tid)
                    .count();
                queued_count += c;
                if c > 0 {
                    queued_cpu = Some(rq.topology.cpu);
                }
            }
            if queued_count > 1 {
                return Err(OracleFault::DuplicateRunnableInstance(tid));
            }
            if running_cpus == 1 && queued_count > 0 {
                return Err(OracleFault::RunningThreadStillQueued(tid));
            }
            if rec.on_queue_cpu != queued_cpu {
                return Err(OracleFault::QueueMetadataMismatch(tid));
            }
        }
        Ok(())
    }
}
