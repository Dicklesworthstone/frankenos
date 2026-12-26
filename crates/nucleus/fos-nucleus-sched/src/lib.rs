//! `NUC.03` (`fos-8jmrg`): FrankenOS Nucleus per-CPU scheduler (`docs/spec/sched.md`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
//! Built directly on `fos-frame-sync` (`MpscInbox`, `CpuLockState`, `LockClass::RunQueue`,
//! `AllocBudget`) and `fos-nucleus-collections` (`FallibleVec`, `FallibleMap`).
//!
//! No global run-queue lock (DEC-19, Doctrine C9). Each CPU owns its own run queue
//! and lock-free `MpscInbox` for remote wakes; stealing uses try-lock discipline and
//! never holds two queue locks (`docs/spec/locking.md`, DEC-19).
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

pub mod finalizers;
pub mod port;
pub mod shared;
pub mod smp;
pub mod threads;
pub mod timer;

use core::cmp::Reverse;
use finalizers::{FinalizerLane, FinalizerRun, FinalizerTicket, FinalizerWork};
use fos_frame_sync::{AllocBudget, CpuLockState, LockClass, MpscInbox, SyncError, YieldHook};
use fos_nucleus_collections::{CollectionError, FallibleMap, FallibleVec};
use fos_nucleus_region::{ProcessAccess, RegionError, RegionOp, RegionReply, RegionRuntime};
use port::{PortPacket, TimerPort};
use timer::{PeriodicTimer, TimerError, TimerHandle};

/// Fixed priority levels (`0..=7`, higher integer = higher priority, §8.2).
pub const PRIORITY_LEVELS: usize = 8;
pub const MAX_PRIORITY: u8 = (PRIORITY_LEVELS - 1) as u8;

/// Consecutive cancel-lane dispatches before a group serves another eligible lane (§8.2).
pub const CANCEL_STREAK_LIMIT: u32 = 16;

/// Base timeslice quantum in nanoseconds (4 ms, normalized by core capacity).
pub const DEFAULT_TIMESLICE_NS: u64 = 4_000_000;

/// Group-weight rebalancing interval in nanoseconds (10 ms, `docs/spec/sched.md`).
pub const BALANCE_INTERVAL_NS: u64 = 10_000_000;

/// A group is overdue on a CPU when a thread of it has been ready there for this long and the
/// group had no turn (`docs/spec/sched.md`, "No group waits for ever").
pub const GROUP_WAIT_NS: u64 = 64 * BALANCE_INTERVAL_NS;

/// After this long without a turn of its group, a thread that may move goes to a CPU where the
/// group gets its share (§8.3).
pub const SEND_AFTER_NS: u64 = 4 * BALANCE_INTERVAL_NS;

/// Turns that the clocks give in a row, on one CPU and level, before an overdue group gets one.
pub const CLOCK_TURN_LIMIT: u32 = 16;

/// Nominal 1.0x core capacity scale (§8.8).
pub const NOMINAL_CAPACITY: u32 = 1024;

/// Virtual ns of a group with weight 1 for one nominal ns of service.
const VRUNTIME_SCALE: u128 = 100;

/// Guaranteed per-CPU finalizer service floor (1/10 = 10%, §8.2).
pub const FINALIZER_FLOOR_NUM: u64 = 1;
pub const FINALIZER_FLOOR_DEN: u64 = 10;

/// Contention ceiling for aggregate finalizer service (6/10 = 60%, leaving >= 40% R_crit).
/// It and the floor hold over a few slices, not over the time since the boot.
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

/// Carry the region cutoff across fallible finalizer admission. At a cutoff
/// the timer wheel promotes survivors only after the tree has advanced.
struct PreparedTime {
    now_ns: u64,
    grant_expires: bool,
}

impl PreparedTime {
    fn new(now_ns: u64, tree: Option<&RegionRuntime>) -> Self {
        // Cleanup deadlines wake the coordinator but do not close open grants.
        // A grant at u64::MAX expires at the terminal sample too.
        let grant_expires = tree.is_some_and(|tree| {
            now_ns > tree.now()
                && tree
                    .accounts()
                    .iter()
                    .enumerate()
                    .any(|(id, a)| a.grant.deadline <= now_ns && tree.core.open(id).is_ok())
        });
        Self {
            now_ns,
            grant_expires,
        }
    }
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
    QueueBusy,
    LockOrder(SyncError),
    WrongState,
    SlotBusy,
    StaleSlotHandoff,
    FinalizerOvercommitted,
    DuplicateTicketDebit,
    BudgetExhausted,
    /// A wake came since the thread looked. It keeps running and looks again.
    WakePending,
    /// The table of threads has no free cell.
    ThreadTableFull,
    Timer(TimerError),
    Region(RegionError),
}

impl SchedError {
    /// The name, for the kernel's serial line, which prints nothing by `Debug`.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::OutOfMemory => "OutOfMemory",
            Self::InvalidCpuCount => "InvalidCpuCount",
            Self::InvalidCpu => "InvalidCpu",
            Self::InvalidGroup => "InvalidGroup",
            Self::InvalidThread => "InvalidThread",
            Self::InvalidPriority => "InvalidPriority",
            Self::InvalidCapacity => "InvalidCapacity",
            Self::DuplicateId => "DuplicateId",
            Self::InboxFull => "InboxFull",
            Self::QueueBusy => "QueueBusy",
            Self::LockOrder(_) => "LockOrder",
            Self::WrongState => "WrongState",
            Self::SlotBusy => "SlotBusy",
            Self::StaleSlotHandoff => "StaleSlotHandoff",
            Self::FinalizerOvercommitted => "FinalizerOvercommitted",
            Self::DuplicateTicketDebit => "DuplicateTicketDebit",
            Self::BudgetExhausted => "BudgetExhausted",
            Self::WakePending => "WakePending",
            Self::ThreadTableFull => "ThreadTableFull",
            Self::Timer(_) => "Timer",
            Self::Region(_) => "Region",
        }
    }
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

    fn requeue(&mut self, next: &mut u64) {
        match self {
            Self::Cancel { enqueue_seq, .. }
            | Self::Timed { enqueue_seq, .. }
            | Self::Ready { enqueue_seq } => *enqueue_seq = alloc_seq(next),
        }
    }
}

fn alloc_seq(next: &mut u64) -> u64 {
    let seq = *next;
    *next = seq.wrapping_add(1);
    seq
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
    /// the call with `CostBudget`. Only subsequent work draws grace and incurs debt.
    Donated {
        caller_region: RegionId,
        caller_remaining_ns: u64,
        server_grace_ns: u64,
        caller_debt_ns: u64,
        call_cancelled: bool,
    },
}

impl BudgetMode {
    /// Stop first at the caller boundary, even if cleanup is fully funded.
    fn active_ns(&self) -> u64 {
        match *self {
            Self::Own { remaining_ns, .. } => remaining_ns,
            Self::Donated {
                caller_remaining_ns,
                call_cancelled: false,
                ..
            } => caller_remaining_ns,
            Self::Donated {
                server_grace_ns, ..
            } => server_grace_ns,
        }
    }

    /// Whether a new thread can start with it.
    fn admissible(&self) -> bool {
        self.active_ns() != 0
            && !matches!(
                self,
                Self::Donated {
                    server_grace_ns: 0,
                    ..
                } | Self::Donated {
                    call_cancelled: true,
                    ..
                }
            )
    }

    fn exhausted_state(&self) -> Option<ThreadState> {
        if self.active_ns() != 0 {
            return None;
        }
        Some(match self {
            Self::Own {
                exhaustion: ExhaustionPolicy::Throttle,
                ..
            } => ThreadState::Throttled,
            _ => ThreadState::Blocked,
        })
    }
}

/// Observable budget event emitted at tick/switch boundaries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BudgetEvent {
    None,
    ThreadBudgetExhausted {
        thread: ThreadId,
    },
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
    fn admits(&self, group: GroupId) -> bool {
        self.leased_to.is_none_or(|owner| owner == group)
    }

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
    // Fraction of a nominal work unit, in 1/NOMINAL_CAPACITY increments.
    // Belongs to the thread even when it moves between dissimilar CPUs.
    service_remainder: u32,
    pub total_runtime_ns: u64,
    pub wake_gen: u64,
    // The packed generation alone can alias an old post after 2^24 wakes.
    // While pending, this position cannot be reused by the bounded ring.
    pending_wake: Option<(CpuId, usize)>,
    pub in_cancel_cohort: bool,
    /// By the turn that it has now.
    ended: Ended,
    pub on_queue_cpu: Option<CpuId>,
    /// When it entered the run queue that it waits in.
    ready_since_ns: u64,
}

impl ThreadRecord {
    /// The CPU whose inbox holds the wake of this thread.
    pub fn posted_to(&self) -> Option<CpuId> {
        self.pending_wake.map(|(cpu, _)| cpu)
    }

    fn wall_slice_ns(&self, capacity: u32) -> u64 {
        let units = self.slice_remaining_ns.min(self.budget.active_ns());
        units
            .saturating_mul(u64::from(NOMINAL_CAPACITY))
            .saturating_sub(u64::from(self.service_remainder))
            .div_ceil(u64::from(capacity))
    }

    /// Account for the time that the thread ran on a CPU of this capacity. The
    /// answer is its nominal service, the part that its budget paid for and
    /// whether that spent the budget.
    fn charge(&mut self, elapsed_ns: u64, capacity: u32) -> (u128, u64, BudgetEvent) {
        // u64 wall time times u32 capacity fits with room for the carry.
        // Round once per thread, including across yields and migration.
        let scaled =
            u128::from(elapsed_ns) * u128::from(capacity) + u128::from(self.service_remainder);
        let unit = u128::from(NOMINAL_CAPACITY);
        self.service_remainder = (scaled % unit) as u32;
        let service = scaled / unit;
        let counted = u64::try_from(service).unwrap_or(u64::MAX);
        self.total_runtime_ns = self.total_runtime_ns.saturating_add(counted);
        self.slice_remaining_ns = self.slice_remaining_ns.saturating_sub(counted);
        let (charged, event) = self.debit(service);
        (service, charged, event)
    }

    /// Return the funded debit and report only transitions into exhaustion.
    fn debit(&mut self, service: u128) -> (u64, BudgetEvent) {
        if service == 0 || self.budget.active_ns() == 0 {
            return (0, BudgetEvent::None);
        }
        let thread = self.id;
        let demand = u64::try_from(service).unwrap_or(u64::MAX);
        match &mut self.budget {
            BudgetMode::Own {
                remaining_ns,
                exhaustion,
            } => {
                let paid = demand.min(*remaining_ns);
                *remaining_ns -= paid;
                let event = if *remaining_ns > 0 {
                    BudgetEvent::None
                } else {
                    match exhaustion {
                        ExhaustionPolicy::Fail => BudgetEvent::ThreadBudgetExhausted { thread },
                        ExhaustionPolicy::Throttle => BudgetEvent::ThreadThrottled {
                            thread,
                            group: self.group,
                        },
                        ExhaustionPolicy::Cancel => BudgetEvent::RegionCancelledCostBudget {
                            thread,
                            region: self.home_region,
                        },
                    }
                };
                (paid, event)
            }
            BudgetMode::Donated {
                caller_region,
                caller_remaining_ns,
                server_grace_ns,
                caller_debt_ns,
                call_cancelled,
            } => {
                let paid = if *call_cancelled {
                    0
                } else {
                    demand.min(*caller_remaining_ns)
                };
                *caller_remaining_ns -= paid;
                // The sum of two legitimate grants can exceed u64. Saturate
                // only the reported total, after charging both grants.
                let grace = (service - u128::from(paid)).min(u128::from(*server_grace_ns)) as u64;
                *server_grace_ns -= grace;
                *caller_debt_ns = caller_debt_ns.saturating_add(grace);
                let event = if !*call_cancelled && *caller_remaining_ns == 0 {
                    *call_cancelled = true;
                    BudgetEvent::DonatedCallCancelledCostBudget {
                        server_thread: thread,
                        caller_region: *caller_region,
                        grace_charged_ns: grace,
                        debt_recorded_ns: grace,
                    }
                } else if *server_grace_ns == 0 {
                    BudgetEvent::ThreadBudgetExhausted { thread }
                } else {
                    BudgetEvent::None
                };
                (paid.saturating_add(grace), event)
            }
        }
    }

    /// Move into the `Cancel` lane, behind a sweep that has begun.
    fn cancel(&mut self, severity: u8, next_seq: &mut u64) {
        // A repeat is not a new arrival. Keep the waiter's place even
        // when another cancellation source raises its urgency.
        if let Lane::Cancel {
            severity: current, ..
        } = &mut self.lane
        {
            *current = (*current).max(severity);
            return;
        }
        self.lane = Lane::Cancel {
            severity,
            enqueue_seq: alloc_seq(next_seq),
        };
        self.in_cancel_cohort = false;
    }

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

impl ThreadSpec {
    /// The record of the new thread, ready on its first CPU.
    fn record(&self, enqueue_seq: u64) -> ThreadRecord {
        ThreadRecord {
            id: self.id,
            home_region: self.home_region,
            group: self.group,
            base_priority: self.base_priority,
            budget_ceiling: self.budget_ceiling,
            pi_boost: None,
            lane: match self.lane {
                LaneKind::Cancel => Lane::Cancel {
                    severity: self.cancel_severity,
                    enqueue_seq,
                },
                LaneKind::Timed => Lane::Timed {
                    deadline_ns: self.deadline_ns.unwrap_or(u64::MAX),
                    enqueue_seq,
                },
                LaneKind::Ready => Lane::Ready { enqueue_seq },
            },
            state: ThreadState::Ready,
            last_cpu: self.initial_cpu,
            home_node: self.home_node,
            pinned: self.pinned,
            direct_switch_partner: None,
            team_id: None,
            budget: self.budget,
            slice_remaining_ns: DEFAULT_TIMESLICE_NS,
            service_remainder: 0,
            total_runtime_ns: 0,
            wake_gen: 1,
            pending_wake: None,
            in_cancel_cohort: false,
            ended: Ended::Nothing,
            on_queue_cpu: Some(self.initial_cpu),
            ready_since_ns: 0,
        }
    }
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
        self.check_specific(slot_id, expected_gen)?;
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(SchedError::InvalidCapacity)?;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        slot.occupant = Some(thread);
        Ok((slot.slot_id, slot.generation))
    }

    fn check_specific(&self, slot_id: SlotId, expected_gen: u64) -> Result<(), SchedError> {
        let slot = self.slots.get(slot_id).ok_or(SchedError::InvalidCapacity)?;
        if slot.relinquishing || slot.occupant.is_some() {
            return Err(SchedError::SlotBusy);
        }
        if slot.generation != expected_gen {
            return Err(SchedError::StaleSlotHandoff);
        }
        Ok(())
    }

    fn check_owner(
        &self,
        slot_id: SlotId,
        expected_gen: u64,
        thread: ThreadId,
    ) -> Result<(), SchedError> {
        let slot = self.slots.get(slot_id).ok_or(SchedError::InvalidCapacity)?;
        if slot.occupant != Some(thread) || slot.generation != expected_gen || slot.relinquishing {
            return Err(SchedError::StaleSlotHandoff);
        }
        Ok(())
    }

    /// Begin delayed relinquishment: removes occupant, invalidates prior generation,
    /// and blocks reassignment until `ack_relinquish` runs (`fos-5gru`).
    pub fn begin_relinquish(
        &mut self,
        slot_id: SlotId,
        expected_gen: u64,
        thread: ThreadId,
    ) -> Result<u64, SchedError> {
        self.check_owner(slot_id, expected_gen, thread)?;
        let slot = self
            .slots
            .get_mut(slot_id)
            .ok_or(SchedError::InvalidCapacity)?;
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

/// Dispatches in a row, for each priority level.
pub type Streaks = [u32; PRIORITY_LEVELS];

/// Which long run of others a turn has ended. They may not take the CPU back within it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Ended {
    #[default]
    Nothing,
    Cancels,
    Holders,
}

/// Who goes first among threads of one level in a group: those with a lock that others wait for,
/// or for once the rest (§8.3). Without a cap a boost says nothing beyond its level.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Holders {
    AsOthers,
    First,
    Last,
}

/// Count a turn that a CPU has given out of its own queue.
fn count_turn(clock_turns: &mut Streaks, level: u8, overdue: bool) {
    if let Some(turns) = clock_turns.get_mut(usize::from(level)) {
        *turns = if overdue { 0 } else { turns.saturating_add(1) };
    }
}

/// The turns that a group had out of one run queue (§§8.2, 8.3). Some threads there only the
/// owner CPU may run, and a theft brings them no closer to a turn. So thefts have their own
/// count and end no wait. In a one-slot group a thief follows the owner's order, and its
/// thefts count as turns of the owner.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TurnHistory {
    /// `Cancel` dispatches in a row.
    pub own: Streaks,
    pub stolen: Streaks,
    /// Dispatches in a row of threads with a donated priority, if the group has a cap: those of
    /// the owner, and thefts.
    pub holders: [Streaks; 2],
    /// When the owner last gave it a turn, for each priority level.
    pub last_ns: [u64; PRIORITY_LEVELS],
}

impl TurnHistory {
    const NONE: Self = Self {
        own: [0; PRIORITY_LEVELS],
        stolen: [0; PRIORITY_LEVELS],
        holders: [[0; PRIORITY_LEVELS]; 2],
        last_ns: [0; PRIORITY_LEVELS],
    };

    /// `Cancel` dispatches in a row at this priority level.
    fn streak(&self, theft: bool, level: u8) -> u32 {
        let streaks = if theft { &self.stolen } else { &self.own };
        streaks.get(usize::from(level)).copied().unwrap_or(0)
    }

    /// When the owner last gave it a turn at this priority level.
    fn last_turn_ns(&self, level: u8) -> u64 {
        self.last_ns.get(usize::from(level)).copied().unwrap_or(0)
    }

    /// Whether those with a donated priority go first at this level of a group with a cap. After
    /// a long run of theirs somebody else has a whole turn, so a boost that never ends cannot
    /// hold up a cancellation for ever.
    fn holders(&self, theft: bool, level: u8) -> Holders {
        let turns = self.holders[usize::from(theft)].get(usize::from(level));
        if turns.is_some_and(|turns| *turns >= CANCEL_STREAK_LIMIT) {
            Holders::Last
        } else {
            Holders::First
        }
    }

    /// Count a dispatch. `boosted` is there if the group has a cap. The answer is which long run
    /// of others it has ended.
    fn count(
        &mut self,
        theft: bool,
        level: u8,
        lane: LaneKind,
        boosted: Option<bool>,
        now_ns: u64,
    ) -> Ended {
        let turns = self.holders[usize::from(theft)].get_mut(usize::from(level));
        let mut ended = Ended::Nothing;
        if let Some((turns, boosted)) = turns.zip(boosted) {
            if !boosted {
                if core::mem::take(turns) >= CANCEL_STREAK_LIMIT {
                    ended = Ended::Holders;
                }
            } else if *turns >= CANCEL_STREAK_LIMIT {
                // The others had their chance, and none was there.
                *turns = 1;
            } else {
                *turns += 1;
            }
        }
        let streaks = if theft {
            &mut self.stolen
        } else {
            if let Some(last) = self.last_ns.get_mut(usize::from(level)) {
                *last = now_ns;
            }
            &mut self.own
        };
        let Some(streak) = streaks.get_mut(usize::from(level)) else {
            return ended;
        };
        if lane == LaneKind::Cancel {
            *streak = streak.saturating_add(1);
        } else if core::mem::take(streak) >= CANCEL_STREAK_LIMIT && ended == Ended::Nothing {
            ended = Ended::Cancels;
        }
        ended
    }
}

/// One CPU's account of a group. Between two balancing passes only that
/// CPU's charges write the clock (§8.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupQueue {
    /// Service since the last pass over this CPU's part of the weight.
    pub vruntime_ns: u128,
    // Unbilled fraction of a virtual ns, distinct from the group's weight
    // credit. Retain it even across switches between threads in this group.
    remainder: u64,
    divisor: u64,
    // The same service without a weight, for the next pass to add up.
    service_ns: u128,
    pub history: TurnHistory,
}

impl GroupQueue {
    const EMPTY: Self = Self {
        vruntime_ns: 0,
        remainder: 0,
        divisor: 1,
        service_ns: 0,
        history: TurnHistory::NONE,
    };
}

/// Scheduling group (nearest enclosing region declaring a CPU weight, §8.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedulingGroup {
    pub id: GroupId,
    pub weight: u64,
    /// Machine clock at the last balancing pass: service over the whole weight.
    pub vruntime_ns: u128,
    vruntime_remainder: u64,
    /// Fractional credit preserved across rebalances (in 1/1024 ns sub-units, §8.3).
    pub fractional_credit: u64,
    pub total_service_ns: u64,
    pub cancel_cohort_open: bool,
    pub slots: GroupSlotPool,
    pub throttled: bool,
    /// Per-CPU effective weight share computed by `rebalance` (scaled by `NOMINAL_CAPACITY`).
    pub per_cpu_share: FallibleVec<u64>,
    pub queues: FallibleVec<GroupQueue>,
}

impl SchedulingGroup {
    /// The clock that a dispatch on `cpu` compares.
    pub fn vruntime_on(&self, cpu: CpuId) -> u128 {
        let local = self.queues.get(cpu).map_or(0, |q| q.vruntime_ns);
        self.vruntime_ns.saturating_add(local)
    }

    /// The machine clock with the service since the last pass, and its fraction.
    fn folded_clock(&self) -> (u128, u64) {
        let weight = u128::from(self.weight);
        let units = self
            .queues
            .as_slice()
            .iter()
            .fold(0u128, |sum, q| sum.saturating_add(q.service_ns))
            .saturating_mul(VRUNTIME_SCALE)
            .saturating_add(u128::from(self.vruntime_remainder));
        (
            self.vruntime_ns.saturating_add(units / weight),
            (units % weight) as u64,
        )
    }

    /// Move the local clocks into the machine clock. The history goes on.
    fn fold(&mut self) {
        (self.vruntime_ns, self.vruntime_remainder) = self.folded_clock();
        for cpu in 0..self.queues.len() {
            if let Some(queue) = self.queues.get_mut(cpu) {
                *queue = GroupQueue {
                    history: queue.history,
                    ..GroupQueue::EMPTY
                };
            }
        }
    }
}

/// Per-CPU run queue — completely CPU-owned with its own `MpscInbox` and `CpuLockState`.
pub struct CpuRunQueue {
    pub topology: CpuTopology,
    pub lock_state: CpuLockState,
    pub inbox: MpscInbox,
    pub current: Option<ThreadId>,
    pub idle: bool,
    pub now_ns: u64,
    /// Turns since the last one of an overdue group, for each priority level.
    clock_turns: Streaks,
    pub slice_deadline_ns: Option<u64>,
    // A failed dispatch cannot undo service already observed at now_ns.
    pending_budget_event: BudgetEvent,
    // Allocated on the first arm. CPUs with no timers never need the
    // wheel's 1024 buckets, including during early boot.
    timers: Option<TimerPort>,
    finalizers: FinalizerLane,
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
            clock_turns: [0; PRIORITY_LEVELS],
            slice_deadline_ns: None,
            pending_budget_event: BudgetEvent::None,
            timers: None,
            finalizers: FinalizerLane::new(topology.cpu),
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
            let _removed = self
                .local_threads
                .try_swap_remove(pos)
                .expect("local_threads index returned by position() is in bounds");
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
    /// Nominal work paid for by this tick, including cleanup grace, saturating at u64::MAX.
    pub charged_ns: u64,
}

/// Only the owner may project the incumbent's return; work-stealing still
/// forwards any slot the thief CPU is about to release locally.
#[derive(Clone, Copy, PartialEq, Eq)]
enum QueueTurn {
    Local {
        returning: Option<ThreadId>,
        turn_over: bool,
    },
    Steal {
        local_slot: Option<GroupId>,
    },
}

/// Selection can be superseded by a finalizer or refused at lock
/// admission. Only a committed switch starts a cancellation sweep.
struct QueueChoice {
    tid: ThreadId,
    start_sweep: bool,
    /// Its group had waited for too long. The clocks did not choose it.
    overdue: bool,
}

/// What the wait of a group is measured against at the end of a turn (§8.3).
struct Floor {
    now_ns: u64,
    clock_turns: Streaks,
}

impl Floor {
    /// Since when the group of `t` has waited for a turn at the level of `t`, if that is too long.
    fn overdue_since(&self, t: &ThreadRecord, group: &GroupTurn) -> Option<u64> {
        let since = t.ready_since_ns.max(group.last_turn_ns);
        let turns = self.clock_turns.get(usize::from(t.effective_priority()))?;
        let due = *turns >= CLOCK_TURN_LIMIT;
        (due && self.now_ns.saturating_sub(since) >= GROUP_WAIT_NS).then_some(since)
    }
}

/// What the rules of a dispatch know about the group of a thread on one CPU (§§8.2, 8.3). It
/// lies on the stack several times while a dispatch chooses, so it has only what the priority
/// level of this thread needs.
#[derive(Clone, Copy)]
struct GroupTurn {
    id: GroupId,
    one_slot: bool,
    holders: Holders,
    /// Its threads may run: it is not throttled, and a slot is free or comes
    /// back with this switch.
    open: bool,
    vruntime_ns: u128,
    total_service_ns: u64,
    cancel_streak: u32,
    last_turn_ns: u64,
}

/// Choose among the ready threads of one run queue without touching a slot, a
/// slice, the queue or a cohort. `returning` is the running thread at the end
/// of its turn, with the FIFO number that it gets if it goes back. A thief says
/// which threads it may move. `floor` is there at the end of a turn. Every scheduler here
/// chooses with this function.
fn pick<'a>(
    ready: impl Iterator<Item = &'a ThreadRecord> + Clone,
    groups: impl Iterator<Item = GroupId>,
    facts: impl Fn(&ThreadRecord) -> Option<GroupTurn>,
    returning: Option<(ThreadId, u64)>,
    movable: Option<&dyn Fn(&ThreadRecord) -> bool>,
    floor: Option<Floor>,
) -> Option<QueueChoice> {
    // In a one-slot group, moving a sibling also prevents the owner
    // from dispatching its winner. Choose first, then check mobility.
    let competes =
        |t: &ThreadRecord, g: &GroupTurn| g.one_slot || movable.is_none_or(|moves| moves(t));
    let candidates = ready
        .clone()
        .filter_map(|t| Some((t, facts(t)?)))
        .filter(|(t, g)| g.open && competes(t, g));
    let choose = |leader: &ThreadRecord, group: &GroupTurn| {
        let peers = ready.clone().filter(|t| {
            t.group == group.id && t.effective_priority() == leader.effective_priority()
        });
        // Members of the last sweep can be left that a thief may not take.
        let sweeping = peers.clone().any(|t| t.in_cancel_cohort);
        let eligible = peers.filter(|t| competes(t, group));
        let streak = group.cancel_streak;
        pick_lane(eligible, group.holders, streak, sweeping, returning)
    };
    let Some(moves) = movable else {
        let waits = |t: &ThreadRecord| returning.is_none_or(|(id, _)| id != t.id);
        let overdue = |t: &ThreadRecord, g: &GroupTurn| {
            let floor = floor.as_ref().filter(|_| waits(t))?;
            floor.overdue_since(t, g)
        };
        let (leader, group) = candidates.min_by_key(|(t, g)| {
            let since = overdue(t, g);
            (
                Reverse(t.effective_priority()),
                since.is_none(),
                since,
                g.vruntime_ns,
                g.total_service_ns,
                g.id,
            )
        })?;
        return choose(leader, &group).map(|choice| QueueChoice {
            overdue: overdue(leader, &group).is_some(),
            ..choice
        });
    };
    // A thief ranks groups by cleanup, deadline and FIFO at the
    // highest priority. The group's lane rules still choose its winner.
    let rank = |(t, _): &(&ThreadRecord, GroupTurn)| {
        let lane = match t.lane {
            Lane::Cancel { .. } => (0, 0),
            Lane::Timed { deadline_ns, .. } => (1, deadline_ns),
            Lane::Ready { .. } => (2, 0),
        };
        (Reverse(t.effective_priority()), lane, t.lane.enqueue_seq())
    };
    let can_move = |choice: &QueueChoice| ready.clone().any(|t| t.id == choice.tid && moves(t));
    let (leader, group) = candidates.clone().min_by_key(rank)?;
    if let Some(choice) = choose(leader, &group).filter(can_move) {
        return Some(choice);
    }
    if !candidates
        .clone()
        .any(|(t, g)| g.id != group.id && moves(t))
    {
        return None;
    }
    // Only a fixed winner can require this second search. Check each
    // other group once without allocating a list of skipped siblings.
    groups
        .filter(|id| *id != group.id)
        .filter_map(|id| {
            let pair = candidates
                .clone()
                .filter(|(t, _)| t.group == id)
                .min_by_key(rank)?;
            let choice = choose(pair.0, &pair.1).filter(can_move)?;
            Some((rank(&pair), choice))
        })
        .min_by_key(|(key, _)| *key)
        .map(|(_, choice)| choice)
}

/// Apply the lane rules to one group's threads of one priority in one run queue.
fn pick_lane<'a>(
    eligible: impl Iterator<Item = &'a ThreadRecord> + Clone,
    holders: Holders,
    cancel_streak: u32,
    sweeping: bool,
    returning: Option<(ThreadId, u64)>,
) -> Option<QueueChoice> {
    let sequence = |t: &ThreadRecord| match returning {
        Some((tid, seq)) if tid == t.id => seq,
        _ => t.lane.enqueue_seq(),
    };
    // Others wait for the locks of boosted threads, so these go first, or for once the rest does.
    // Among those who go first the lanes count.
    let first = match holders {
        Holders::AsOthers => None,
        Holders::First => Some(true),
        Holders::Last => Some(false),
    };
    let first = first.filter(|&boosted| eligible.clone().any(|t| t.is_boosted() == boosted));
    let eligible = eligible.filter(move |t| first.is_none_or(|first| t.is_boosted() == first));

    // Timed precedes Ready. Both can break a long cancellation streak.
    let ordinary = eligible
        .clone()
        .filter_map(|t| match t.lane {
            Lane::Timed { deadline_ns, .. } => Some((0, deadline_ns, sequence(t), t.id)),
            Lane::Ready { .. } => Some((1, 0, sequence(t), t.id)),
            Lane::Cancel { .. } => None,
        })
        .min();
    if ordinary.is_none() || cancel_streak < CANCEL_STREAK_LIMIT {
        // An existing cohort always outranks a later arrival. Without
        // one, the first successful Cancel dispatch freezes the sweep. If only
        // the owner may run what is left of one, a thief takes who came first.
        let cancel = eligible
            .filter_map(|t| {
                let Lane::Cancel { severity, .. } = t.lane else {
                    return None;
                };
                let next = !t.in_cancel_cohort;
                let severity = if next && sweeping { 0 } else { severity };
                Some((next, Reverse(severity), sequence(t), t.id))
            })
            .min();
        if let Some((next, _, _, tid)) = cancel {
            let start_sweep = next && !sweeping;
            return Some(QueueChoice {
                tid,
                start_sweep,
                overdue: false,
            });
        }
    }
    ordinary.map(|(_, _, _, tid)| QueueChoice {
        tid,
        start_sweep: false,
        overdue: false,
    })
}

/// Whether a ready thread takes the CPU from the running one before its slice ends.
fn preempts(cand: &ThreadRecord, cur: &ThreadRecord) -> bool {
    if cand.group != cur.group {
        return cand.effective_priority() > cur.effective_priority();
    }
    claim_of(cand) > hold_of(cur)
}

/// How strong a ready thread is against a running one of its group. The level counts most. At the
/// same level the holder of a lock is ahead of all others, and a cancellation is ahead of `Ready`
/// (§8.3). A claim is above 0 for each thread with a donated priority.
fn claim_of(t: &ThreadRecord) -> u32 {
    let cancel = t.lane.kind() == LaneKind::Cancel;
    4 * u32::from(t.effective_priority()) + 2 * u32::from(t.is_boosted()) + u32::from(cancel)
}

/// What a claim has to exceed for this thread to give way before its slice ends.
fn hold_of(t: &ThreadRecord) -> u32 {
    let holds = match t.ended {
        Ended::Holders => 3,
        Ended::Nothing if t.lane.kind() == LaneKind::Ready => 2 * u32::from(t.is_boosted()),
        Ended::Nothing | Ended::Cancels => 2 * u32::from(t.is_boosted()) + 1,
    };
    4 * u32::from(t.effective_priority()) + holds
}

/// How far a CPU is from another one. A thief looks at the nearest first (§8.5).
fn distance(a: &CpuTopology, b: &CpuTopology) -> u8 {
    if a.cache_domain == b.cache_domain {
        0
    } else if a.numa_node == b.numa_node {
        1
    } else {
        2
    }
}

/// What a waker can know about a CPU.
struct CpuLoad {
    topology: CpuTopology,
    idle: bool,
    priority: Option<u8>,
}

/// Wake placement rule (§8.5):
/// 1. Thread's last CPU if idle or running lower-priority work (and compatible with lease/pin)
/// 2. Idle CPU sharing cache domain with last CPU
/// 3. Idle CPU on thread's home NUMA node
/// 4. Thread's last CPU
fn place_wake(
    t: &ThreadRecord,
    cpus: impl Iterator<Item = CpuLoad> + Clone,
) -> Result<CpuId, SchedError> {
    let last = cpus.clone().nth(t.last_cpu).ok_or(SchedError::InvalidCpu)?;
    let compatible = last.topology.admits(t.group);
    let fallback = compatible
        .then_some(t.last_cpu)
        .ok_or(SchedError::WrongState);
    let acceptable = last.idle
        || last
            .priority
            .is_some_and(|priority| priority < t.effective_priority());
    if t.pinned || (compatible && acceptable) {
        return fallback;
    }
    let mut idle = cpus.filter(|cpu| cpu.idle && cpu.topology.admits(t.group));
    let near = |cpu: &CpuLoad| cpu.topology.cache_domain == last.topology.cache_domain;
    let home = |cpu: &CpuLoad| cpu.topology.numa_node == t.home_node;
    idle.clone()
        .find(near)
        .or_else(|| idle.find(home))
        .map_or(fallback, |cpu| Ok(cpu.topology.cpu))
}

/// The part of a group's weight that a CPU has for its demand (§8.3).
fn share_of(weight: u64, demand: u64, total_demand: u64) -> u64 {
    // demand <= total_demand, so the result fits even if the
    // intermediate product exceeds the share counter.
    (u128::from(weight) * u128::from(demand) / u128::from(total_demand)) as u64
}

/// The part before the first balancing pass, and while a CPU had no demand at
/// the last one. Without it the first charge there would leap ahead.
fn even_share(weight: u64, cpu_count: usize) -> u64 {
    weight
        .saturating_mul(u64::from(NOMINAL_CAPACITY))
        .checked_div(cpu_count as u64)
        .unwrap_or(weight)
        .max(1)
}

/// What all CPUs can serve in one balancing interval and two slices.
fn balance_room<'a>(cpus: impl Iterator<Item = &'a CpuTopology>) -> u128 {
    cpus.map(|topology| {
        u128::from(BALANCE_INTERVAL_NS) * u128::from(topology.capacity)
            / u128::from(NOMINAL_CAPACITY)
            + 2 * u128::from(DEFAULT_TIMESLICE_NS)
    })
    .sum()
}

/// The next group in front of one in a balancing pass, with its clock before and after it.
#[derive(Clone, Copy)]
struct Ahead {
    was: u128,
    now: u128,
    weight: u64,
}

/// The clock of a group after a balancing pass. Only the distance to the next one in front
/// shrinks. One can owe what the CPUs serve in this time and the other can have it to come,
/// each over its own weight. One slice of a light group is worth many of a heavy one.
/// Equal clocks stay equal.
fn limit_credit(clock: u128, weight: u64, ahead: Option<Ahead>, room: u128) -> u128 {
    let most = |weight: u64| room * VRUNTIME_SCALE / u128::from(weight);
    ahead.map_or(clock, |front| {
        front.now - (front.was - clock).min(most(weight) + most(front.weight))
    })
}

/// Per-CPU scheduler coordinator over `N` independent `CpuRunQueue`s (no global run-queue lock).
pub struct Scheduler<'r> {
    regions: Option<&'r mut RegionRuntime>,
    cpus: FallibleVec<CpuRunQueue>,
    groups: FallibleMap<GroupId, SchedulingGroup>,
    threads: FallibleMap<ThreadId, ThreadRecord>,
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
        for cpu in 0..cpu_count {
            let rq = self.cpu_mut(cpu)?;
            rq.finalizers.admits_group(weight, rq.now_ns, budget)?;
        }
        let slots = GroupSlotPool::try_new(slot_cap, budget)?;
        let mut per_cpu_share = FallibleVec::try_with_capacity(cpu_count, budget)?;
        for _ in 0..cpu_count {
            per_cpu_share.try_push(even_share(weight, cpu_count), budget)?;
        }
        let mut queues = FallibleVec::try_with_capacity(cpu_count, budget)?;
        for _ in 0..cpu_count {
            queues.try_push(GroupQueue::EMPTY, budget)?;
        }
        let min_vruntime = self
            .groups
            .as_slice()
            .iter()
            .filter(|&&(other_gid, ref g)| {
                !g.throttled
                    && self.threads.as_slice().iter().any(|(_, rec)| {
                        rec.group == other_gid
                            && matches!(rec.state, ThreadState::Ready | ThreadState::Running { .. })
                    })
            })
            .map(|(_, g)| g.folded_clock().0)
            .min()
            .unwrap_or(0);
        let group = SchedulingGroup {
            id,
            weight,
            vruntime_ns: min_vruntime,
            vruntime_remainder: 0,
            fractional_credit: 0,
            total_service_ns: 0,
            cancel_cohort_open: false,
            slots,
            throttled: false,
            per_cpu_share,
            queues,
        };
        let _ = self.groups.try_insert(id, group, budget)?;
        for cpu in 0..cpu_count {
            let rq = self.cpu_mut(cpu)?;
            rq.finalizers.add_group(id, weight, rq.now_ns);
        }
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
        if !self.cpu(spec.initial_cpu)?.topology.admits(spec.group) {
            return Err(SchedError::WrongState);
        }
        if self.groups.get(&spec.group).is_none() {
            return Err(SchedError::InvalidGroup);
        }
        if self.threads.get(&spec.id).is_some() {
            return Err(SchedError::DuplicateId);
        }
        if let Some(regions) = self.regions.as_deref() {
            regions.core.open(spec.home_region)?;
            if let BudgetMode::Donated { caller_region, .. } = spec.budget {
                regions.core.open(caller_region)?;
            }
        }
        if !spec.budget.admissible() {
            return Err(SchedError::BudgetExhausted);
        }

        let seq = alloc_seq(&mut self.next_seq);
        // Acquire ONLY `spec.initial_cpu`'s run-queue lock (docs/spec/locking.md).
        {
            let rq = self
                .cpus
                .get_mut(spec.initial_cpu)
                .ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(spec.initial_cpu), budget, hook)?;
            let push_res = rq.local_threads.try_push(spec.id, budget);
            rq.lock_state
                .release(LockClass::RunQueue(spec.initial_cpu), hook)
                .expect("run-queue lock just acquired must release cleanly");
            push_res?;
        }

        let mut rec = spec.record(seq);
        rec.ready_since_ns = self.cpu(spec.initial_cpu)?.now_ns;
        let eff_prio = rec.effective_priority();
        if let Err(err) = self.threads.try_insert(spec.id, rec, budget) {
            // Roll back run-queue entry on OOM so no dangling thread ID remains.
            if let Some(rq) = self.cpus.get_mut(spec.initial_cpu) {
                rq.remove_thread(spec.id);
            }
            return Err(err.into());
        }
        self.clamp_group_vruntime(spec.group, spec.id, eff_prio);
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
        let t = self
            .threads
            .get_mut(&tid)
            .ok_or(SchedError::InvalidThread)?;
        t.cancel(severity, &mut self.next_seq);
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
        self.before_dispatch(cpu)?;
        let _ = self.local_slot_group(cpu)?;
        let tid = {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)?;
            let cur = rq.current.take();
            if cur.is_some() {
                rq.idle = true;
                rq.slice_deadline_ns = None;
            }
            rq.lock_state
                .release(LockClass::RunQueue(cpu), hook)
                .expect("run-queue lock just acquired must release cleanly");
            cur.ok_or(SchedError::WrongState)?
        };
        let (group_id, held_slot) = {
            let t = self.thread_mut(tid)?;
            let held = match t.state {
                ThreadState::Running { cpu: run_cpu, slot } if run_cpu == cpu => slot,
                _ => return Err(SchedError::WrongState),
            };
            t.state = ThreadState::Blocked;
            t.ended = Ended::Nothing;
            t.on_queue_cpu = None;
            if t.slice_remaining_ns == 0 {
                t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
            }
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
        if self.before_dispatch(cpu)?.current != Some(caller)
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
        self.before_dispatch(cpu)?;
        let _ = self.local_slot_group(cpu)?;
        let tid = {
            let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            rq.lock_state
                .acquire(LockClass::RunQueue(cpu), budget, hook)?;
            let cur = rq.current.take();
            if cur.is_some() {
                rq.idle = true;
                rq.slice_deadline_ns = None;
            }
            rq.lock_state
                .release(LockClass::RunQueue(cpu), hook)
                .expect("run-queue lock just acquired must release cleanly");
            cur.ok_or(SchedError::WrongState)?
        };
        let (group_id, held_slot) = {
            let t = self.thread_mut(tid)?;
            let held = match t.state {
                ThreadState::Running { cpu: run_cpu, slot } if run_cpu == cpu => slot,
                _ => return Err(SchedError::WrongState),
            };
            t.state = ThreadState::Exited;
            t.ended = Ended::Nothing;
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
        let current = self.before_dispatch(cpu)?.current;
        self.activate_thread(
            cpu,
            current,
            tid,
            Some((slot_id, expected_gen)),
            budget,
            hook,
        )
    }

    /// Where a wake of this thread goes (§8.5), see [`place_wake`].
    pub fn choose_wake_cpu(&self, tid: ThreadId) -> Result<CpuId, SchedError> {
        let loads = self.cpus.as_slice().iter().map(|rq| CpuLoad {
            topology: rq.topology,
            idle: rq.idle,
            priority: rq
                .current
                .and_then(|cur| self.threads.get(&cur))
                .map(ThreadRecord::effective_priority),
        });
        place_wake(self.thread(tid)?, loads)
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
            let t = self
                .threads
                .get_mut(&tid)
                .ok_or(SchedError::InvalidThread)?;
            if matches!(t.state, ThreadState::Exited | ThreadState::Throttled) {
                return Err(SchedError::WrongState);
            }
            if t.budget.active_ns() == 0 {
                return Err(SchedError::BudgetExhausted);
            }
            let generation = t.wake_gen.wrapping_add(1).max(1);
            let ticket = pack_wake_ticket(tid, generation)?;
            // Posting is the last fallible step. The scheduler's exclusive
            // borrow prevents a drain between publication and this commit.
            let rq = self.cpus.get(target).ok_or(SchedError::InvalidCpu)?;
            let pos = rq.inbox.post(ticket, hook)?;
            t.wake_gen = generation;
            let from_blocked = t.state == ThreadState::Blocked;
            if from_blocked {
                t.lane.requeue(&mut self.next_seq);
                t.state = ThreadState::Ready;
            }
            if t.state == ThreadState::Ready && t.on_queue_cpu.is_none() {
                t.pending_wake = Some((target, pos));
            }
            (t.wake_gen, t.effective_priority(), t.group, from_blocked)
        };
        // Prevent a long-sleeping group from hoarding unlimited virtual-runtime credit on wake.
        if woke_from_blocked {
            self.clamp_group_vruntime(gid, tid, t_prio);
        }
        let rq = self.cpus.get(target).ok_or(SchedError::InvalidCpu)?;
        let needs_ipi = rq.idle
            || rq
                .current
                .and_then(|cur| self.threads.get(&cur))
                .is_some_and(|cur| cur.effective_priority() < t_prio);
        Ok((target, needs_ipi, wake_gen))
    }

    /// Add CPU time to a thread's own budget (§8.4). A throttled thread
    /// becomes ready again through the inbox and the call returns that wake.
    /// A refusal changes neither the budget nor the thread.
    pub fn refill_thread(
        &mut self,
        tid: ThreadId,
        grant_ns: u64,
        hook: &dyn YieldHook,
    ) -> Result<Option<(CpuId, bool, u64)>, SchedError> {
        let undelivered = match self.thread(tid)?.state {
            ThreadState::Exited => return Err(SchedError::WrongState),
            ThreadState::Running { cpu, .. } => {
                self.cpu(cpu)?.pending_budget_event != BudgetEvent::None
            }
            _ => false,
        };
        let t = self.thread_mut(tid)?;
        let BudgetMode::Own { remaining_ns, .. } = &mut t.budget else {
            return Err(SchedError::WrongState);
        };
        if undelivered {
            return Err(SchedError::WrongState);
        }
        let before = *remaining_ns;
        *remaining_ns = before
            .checked_add(grant_ns)
            .filter(|_| grant_ns != 0)
            .ok_or(SchedError::InvalidCapacity)?;
        if t.state != ThreadState::Throttled {
            return Ok(None);
        }
        t.state = ThreadState::Blocked;
        let woken = self.wake_remote(tid, hook);
        if woken.is_err() {
            let t = self.thread_mut(tid)?;
            t.state = ThreadState::Throttled;
            if let BudgetMode::Own { remaining_ns, .. } = &mut t.budget {
                *remaining_ns = before;
            }
        }
        woken.map(Some)
    }

    /// Drain lock-free `MpscInbox` wake tickets on `cpu` under `LockClass::RunQueue(cpu)`.
    /// Ignores stale generations, already-running threads, or already-queued threads so
    /// every thread maintains at most one runnable instance (`fos-7dr8`). On allocation
    /// failure, retain the current ticket at the head, ahead of newer work.
    pub fn drain_inbox(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<usize, SchedError> {
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        let mut admitted = 0usize;
        while let Some((pos, ticket)) = rq.inbox.front() {
            let (tid, gen_low) = unpack_wake_ticket(ticket);
            if let Some(t) = self.threads.get_mut(&tid)
                && t.pending_wake == Some((cpu, pos))
                && t.state == ThreadState::Ready
                && (t.wake_gen & WAKE_GEN_MASK) == gen_low
                && t.on_queue_cpu.is_none()
            {
                if !rq.topology.admits(t.group) || (t.pinned && t.last_cpu != cpu) {
                    return Err(SchedError::WrongState);
                }
                let lock = LockClass::RunQueue(cpu);
                rq.lock_state.acquire(lock, budget, hook)?;
                let result = rq.local_threads.try_push(tid, budget);
                rq.lock_state.release(lock, hook)?;
                result?;
                t.pending_wake = None;
                t.on_queue_cpu = Some(cpu);
                t.ready_since_ns = rq.now_ns;
                t.last_cpu = cpu;
                admitted += 1;
            }
            // The exclusive consumer has not advanced the head since front().
            let _ = rq.inbox.pop(hook);
        }
        Ok(admitted)
    }

    // Finalizers (§8.2, `fos-lwt2`). The rules are those of `FinalizerLane`.

    /// Reserve time on a CPU for the cleanup of a region that opens.
    pub fn reserve_finalizer(
        &mut self,
        cpu: CpuId,
        work: FinalizerWork,
        budget: &mut AllocBudget,
    ) -> Result<FinalizerTicket, SchedError> {
        let rq = self.cpu_mut(cpu)?;
        if work.group.is_some_and(|group| !rq.topology.admits(group)) {
            return Err(SchedError::WrongState);
        }
        rq.finalizers.make_room(budget)?;
        rq.finalizers.reserve(work, rq.now_ns)
    }

    /// The region needs no cleanup.
    pub fn release_finalizer(&mut self, ticket: FinalizerTicket) -> Result<(), SchedError> {
        self.cpu_mut(ticket.cpu)?.finalizers.release(ticket)?;
        Ok(())
    }

    /// The work of an open region goes to another CPU. That one has time for it first. A
    /// refusal leaves the old ticket as it was.
    pub fn move_finalizer(
        &mut self,
        ticket: FinalizerTicket,
        to: CpuId,
        budget: &mut AllocBudget,
    ) -> Result<FinalizerTicket, SchedError> {
        let work = self.cpu(ticket.cpu)?.finalizers.held(ticket)?;
        if work.pinned || to == ticket.cpu {
            return Err(SchedError::WrongState);
        }
        let there = self.reserve_finalizer(to, work, budget)?;
        self.release_finalizer(ticket)?;
        Ok(there)
    }

    /// The region closes. `priority` is the highest among the region, the closer and those
    /// who wait for the end.
    pub fn close_finalizer(
        &mut self,
        ticket: FinalizerTicket,
        priority: u8,
    ) -> Result<(), SchedError> {
        let rq = self.cpu_mut(ticket.cpu)?;
        rq.finalizers.close(ticket, priority, rq.now_ns)
    }

    pub fn raise_finalizer(
        &mut self,
        ticket: FinalizerTicket,
        priority: u8,
    ) -> Result<(), SchedError> {
        self.cpu_mut(ticket.cpu)?.finalizers.raise(ticket, priority)
    }

    /// Ask this after each dispatch, before the CPU goes to its thread or sleeps. The thread
    /// stays where it is meanwhile and does not pay. A CPU without a thread helps another one.
    pub fn next_finalizer(&mut self, cpu: CpuId) -> Result<Option<FinalizerRun>, SchedError> {
        let rq = self.before_dispatch(cpu)?;
        let (now_ns, here) = (rq.now_ns, rq.topology);
        let current = rq.current.map(|tid| self.thread(tid)).transpose()?;
        let level = current.map(ThreadRecord::effective_priority);
        let own = self.cpu_mut(cpu)?.finalizers.next(now_ns, level);
        if own.is_some() || level.is_some() || here.leased_to.is_some() {
            return Ok(own);
        }
        let others = self.cpus.as_slice().iter();
        let nearest = others
            .filter(|rq| rq.topology.cpu != cpu && rq.finalizers.has_work_for_others())
            .min_by_key(|rq| (distance(&here, &rq.topology), rq.topology.cpu));
        let Some(owner) = nearest.map(|rq| rq.topology.cpu) else {
            return Ok(None);
        };
        Ok(self.cpu_mut(owner)?.finalizers.next_for_idle(now_ns))
    }

    /// Clean for the region of this slice, at `steps` places. Says whether it is clean. Tell
    /// [`Self::finalizer_ran`].
    pub fn clean_region(
        &mut self,
        run: FinalizerRun,
        steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<bool, SchedError> {
        self.cpu(run.ticket.cpu)?.finalizers.takes(run)?;
        let regions = self.regions.as_deref_mut().ok_or(SchedError::WrongState)?;
        Ok(regions.clean(run.region, steps, budget)?)
    }

    /// The slice on `cpu` is over after `ran_ns`. A refusal changes nothing. If `cpu` helped
    /// and the region is not clean, the CPU of the ticket has to look again too.
    pub fn finalizer_ran(
        &mut self,
        cpu: CpuId,
        run: FinalizerRun,
        ran_ns: u64,
        done: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        self.cpu(run.ticket.cpu)?.finalizers.takes(run)?;
        let end_ns = self.cpu(cpu)?.now_ns.saturating_add(ran_ns);
        let sample = self.prepare_time(cpu, end_ns, budget)?;
        self.publish_time(cpu, sample, budget)?;
        let owner = self.cpu_mut(run.ticket.cpu)?;
        owner.finalizers.ran(run, ran_ns, done)?;
        let rq = self.cpu_mut(cpu)?;
        rq.total_dispatched_ns = rq.total_dispatched_ns.saturating_add(ran_ns);
        // The thread has as much of its slice left as before.
        rq.slice_deadline_ns = rq.slice_deadline_ns.map(|end| end.saturating_add(ran_ns));
        Ok(())
    }

    /// The balancing pass (§8.3, `fos-htx4`). Divide each group's weight among
    /// the CPUs by capped local demand `min(eligible_runnable, 1) * capacity`,
    /// add the service since the last pass to its machine clock, and limit the
    /// credit of a group that could not use its share.
    pub fn rebalance(&mut self, now_ns: u64, budget: &mut AllocBudget) -> Result<(), SchedError> {
        if self.groups.is_empty() {
            self.last_rebalance_ns = now_ns;
            return Ok(());
        }
        let cpu_count = self.cpus.len();
        // From the clock furthest ahead to the one furthest back.
        let mut order: FallibleVec<(u128, GroupId)> =
            FallibleVec::try_with_capacity(self.groups.len(), budget)?;
        for &(gid, ref grp) in self.groups.as_slice() {
            let clock = grp.folded_clock().0;
            let at = order.as_slice().partition_point(|&(c, _)| c >= clock);
            order.try_insert(at, (clock, gid), budget)?;
        }
        let room = balance_room(self.cpus.as_slice().iter().map(|rq| &rq.topology));
        let mut ahead: Option<Ahead> = None;

        // Fund the entire pass before updating any fractional credit. A
        // retry after allocation failure must not credit early groups twice.
        let mut capped_demand = FallibleVec::try_with_capacity(cpu_count, budget)?;
        for &(clock, gid) in order.as_slice() {
            capped_demand.clear();
            let mut total_demand: u64 = 0;
            for c in 0..cpu_count {
                let rq = &self.cpus.as_slice()[c];
                let has_runnable = rq.topology.admits(gid)
                    && rq
                        .local_threads
                        .as_slice()
                        .iter()
                        .chain(rq.current.iter())
                        .filter_map(|tid| self.threads.get(tid))
                        .any(|t| {
                            t.group == gid
                                && t.budget.active_ns() != 0
                                && matches!(
                                    t.state,
                                    ThreadState::Ready | ThreadState::Running { .. }
                                )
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
            grp.fold();
            if total_demand != 0 {
                grp.vruntime_ns = limit_credit(clock, grp.weight, ahead, room);
                ahead = Some(Ahead {
                    was: clock,
                    now: grp.vruntime_ns,
                    weight: grp.weight,
                });
            }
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
                    let share = share_of(scaled_weight, d, total_demand);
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
    /// thread on `cpu` and advance its group's local clock and service (§8.4, `FOS-INV-34`).
    pub fn charge_running(
        &mut self,
        cpu: CpuId,
        elapsed_ns: u64,
    ) -> Result<(u64, BudgetEvent), SchedError> {
        let (cur_tid, capacity) = {
            let rq = self.before_dispatch(cpu)?;
            (rq.current, rq.topology.capacity)
        };
        let Some(tid) = cur_tid else {
            return Ok((0, BudgetEvent::None));
        };
        let (group_id, service, charged, event, slice) = {
            let t = self.thread_mut(tid)?;
            let (service, charged, event) = t.charge(elapsed_ns, capacity);
            (t.group, service, charged, event, t.wall_slice_ns(capacity))
        };

        // A late sample still counts in full against fairness. It cannot
        // create budget or turn an unsigned overrun into positive credit.
        if service != 0 {
            let cpu_count = self.cpus.len();
            let grp = self.group_mut(group_id)?;
            let counted = u64::try_from(service).unwrap_or(u64::MAX);
            grp.total_service_ns = grp.total_service_ns.saturating_add(counted);
            // A thread waking or stolen onto a CPU that had zero demand at the
            // last rebalance has `per_cpu_share[cpu] == 0`. Fall back to the
            // group's provisional even per-CPU share rather than `1`, avoiding
            // a massive vruntime cliff before the next rebalance tick.
            let raw_share = grp.per_cpu_share.as_slice().get(cpu).copied().unwrap_or(0);
            let share = if raw_share != 0 {
                raw_share
            } else {
                even_share(grp.weight, cpu_count)
            };
            // Convert only the fraction when the share changes. For a fixed
            // share, arbitrarily many samples cost exactly one whole sample.
            let queue = grp.queues.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
            let divisor = u128::from(share);
            let carry = u128::from(queue.remainder) * divisor / u128::from(queue.divisor);
            let weighted = service * u128::from(NOMINAL_CAPACITY) * VRUNTIME_SCALE + carry;
            queue.vruntime_ns = queue.vruntime_ns.saturating_add(weighted / divisor);
            queue.remainder = (weighted % divisor) as u64;
            queue.divisor = share;
            queue.service_ns = queue.service_ns.saturating_add(service);
        }
        let rq = self.cpu_mut(cpu)?;
        rq.total_dispatched_ns = rq.total_dispatched_ns.saturating_add(elapsed_ns);
        rq.slice_deadline_ns = Some(rq.now_ns.saturating_add(slice));
        if matches!(event, BudgetEvent::RegionCancelledCostBudget { .. }) {
            self.mark_cancel(tid, 1)?;
        }
        Ok((charged, event))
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

    /// Operate on the bound process tables without exposing a mutable tree.
    pub fn process_access(&mut self) -> Result<ProcessAccess<'_>, SchedError> {
        self.regions
            .as_deref_mut()
            .map(RegionRuntime::process_access)
            .ok_or(SchedError::WrongState)
    }

    /// Serialize cancellation with delivery. NUC.02 is authoritative for
    /// inherited deadlines and first cause, including subtree cancellation.
    pub fn region_step(
        &mut self,
        op: RegionOp,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, SchedError> {
        let may_cancel = match op {
            RegionOp::Cancel(_) | RegionOp::CancelWith { .. } => true,
            RegionOp::AdvanceTo(now) => {
                PreparedTime::new(now, self.regions.as_deref()).grant_expires
            }
            _ => false,
        };
        self.apply_region_step(op, may_cancel, budget)
    }

    fn apply_region_step(
        &mut self,
        op: RegionOp,
        may_cancel: bool,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, SchedError> {
        match op {
            RegionOp::Finalize(id) | RegionOp::Close(id)
                if self
                    .threads
                    .as_slice()
                    .iter()
                    .any(|(_, t)| t.home_region == id && t.state != ThreadState::Exited) =>
            {
                return Err(SchedError::Region(fos_nucleus_region::RegionError::Busy));
            }
            RegionOp::Close(id)
                if self
                    .cpus
                    .as_slice()
                    .iter()
                    .any(|rq| rq.finalizers.cleans(id)) =>
            {
                return Err(SchedError::Region(fos_nucleus_region::RegionError::Busy));
            }
            _ => {}
        }
        let regions = self.regions.as_deref_mut().ok_or(SchedError::WrongState)?;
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

    fn timer_port(
        &mut self,
        cpu: CpuId,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<&mut TimerPort, SchedError> {
        self.regions()?.core.open(region)?;
        let rq = self.cpu_mut(cpu)?;
        Ok(match &mut rq.timers {
            Some(timers) => timers,
            None => rq.timers.insert(TimerPort::try_new(rq.now_ns, budget)?),
        })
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
        let timers = self.timer_port(cpu, region, budget)?;
        let handle = timers.arm(region, key, deadline_ns, None, slack_ns, budget)?;
        Ok(ScheduledTimer { cpu, handle })
    }

    /// Repeat on the original phase until cancelled. Unread expiries accumulate
    /// on the same generation, including when several deadlines pass in a tick.
    pub fn arm_periodic_timer(
        &mut self,
        cpu: CpuId,
        region: RegionId,
        key: u64,
        timer: PeriodicTimer,
        budget: &mut AllocBudget,
    ) -> Result<ScheduledTimer, SchedError> {
        let timers = self.timer_port(cpu, region, budget)?;
        let handle = timers.arm(
            region,
            key,
            timer.first_deadline_ns,
            Some(timer.period_ns),
            timer.slack_ns,
            budget,
        )?;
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

    /// Both ticks and finalizers advance the same local wheel.
    fn prepare_time(
        &mut self,
        cpu: CpuId,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<PreparedTime, SchedError> {
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        let sample = PreparedTime::new(now_ns, self.regions.as_deref());
        if let Some(timers) = &mut rq.timers {
            let tree = self.regions.as_deref().ok_or(SchedError::WrongState)?;
            // Carving has already clamped each grant to its ancestors.
            let survives = |owner| {
                tree.core
                    .account(owner)
                    .is_ok_and(|account| account.grant.deadline > now_ns)
            };
            timers.prepare_advance(now_ns, sample.grant_expires.then_some(&survives), budget)?;
        }
        Ok(sample)
    }

    fn publish_time(
        &mut self,
        cpu: CpuId,
        sample: PreparedTime,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        let now_ns = sample.now_ns;
        // Another CPU may already have sampled a later instant. Retire
        // closing owners before publishing even a simultaneous expiry.
        if self
            .regions
            .as_ref()
            .is_some_and(|tree| now_ns > tree.now())
        {
            self.apply_region_step(RegionOp::AdvanceTo(now_ns), sample.grant_expires, budget)?;
        }
        let rq = self.cpu_mut(cpu)?;
        if let Some(timers) = &mut rq.timers {
            timers.fire_prepared(now_ns, sample.grant_expires, budget)?;
        }
        rq.now_ns = now_ns;
        Ok(())
    }

    // Validate the incumbent before publishing time or changing queues.
    fn checked_cpu(&self, cpu: CpuId) -> Result<&CpuRunQueue, SchedError> {
        let rq = self.cpu(cpu)?;
        if rq.topology.capacity == 0 {
            return Err(SchedError::InvalidCapacity);
        }
        if let Some(tid) = rq.current
            && !rq.topology.admits(self.thread(tid)?.group)
        {
            return Err(SchedError::WrongState);
        }
        Ok(rq)
    }

    // Recover an undelivered budget event through the original tick before
    // any other path can switch threads or advance the clock (finalizers).
    fn before_dispatch(&self, cpu: CpuId) -> Result<&CpuRunQueue, SchedError> {
        let rq = self.checked_cpu(cpu)?;
        if rq.pending_budget_event != BudgetEvent::None {
            return Err(SchedError::WrongState);
        }
        Ok(rq)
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
        let rq = self.checked_cpu(cpu)?;
        let elapsed = now_ns
            .checked_sub(rq.now_ns)
            .ok_or(TimerError::ClockRegression)?;
        let (charged_ns, budget_event) = if rq.pending_budget_event == BudgetEvent::None {
            let sample = self.prepare_time(cpu, now_ns, budget)?;
            self.publish_time(cpu, sample, budget)?;
            self.charge_running(cpu, elapsed)?
        } else if elapsed == 0 {
            (
                0,
                core::mem::replace(
                    &mut self.cpu_mut(cpu)?.pending_budget_event,
                    BudgetEvent::None,
                ),
            )
        } else {
            return Err(SchedError::WrongState);
        };
        let dispatch = (|| {
            if now_ns.saturating_sub(self.last_rebalance_ns) >= BALANCE_INTERVAL_NS {
                self.rebalance(now_ns, budget)?;
            }
            self.dispatch_cpu(cpu, budget, hook)
        })();
        if dispatch.is_err() {
            self.cpu_mut(cpu)?.pending_budget_event = budget_event;
        }
        Ok(TickOutcome {
            action: dispatch?,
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
        self.before_dispatch(cpu)?;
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

        let prev_cur = self.cpu(cpu)?.current;
        let current = prev_cur.map(|tid| self.thread(tid)).transpose()?;
        let cur_throttled =
            current.is_some_and(|t| self.groups.get(&t.group).is_some_and(|g| g.throttled));
        let expired = voluntary_yield
            || cur_throttled
            || current.is_some_and(|t| t.budget.active_ns() == 0 || t.slice_remaining_ns == 0);
        // Include the caller at the tail on voluntary yield or slice expiry,
        // but leave it running until the winner's admission can commit.
        let runnable = current.filter(|t| t.budget.active_ns() != 0 && !cur_throttled);
        let returning = runnable.filter(|_| expired).map(|t| t.id);
        let turn = QueueTurn::Local {
            returning,
            turn_over: expired || prev_cur.is_none(),
        };
        let candidate = self.pick_from_queue(cpu, turn)?;
        if let Some(choice) = candidate
            && (expired || prev_cur.is_none_or(|cur| self.should_preempt(cur, choice.tid)))
        {
            let action = self.activate_thread(cpu, prev_cur, choice.tid, None, budget, hook)?;
            let level = self.thread(choice.tid)?.effective_priority();
            count_turn(&mut self.cpu_mut(cpu)?.clock_turns, level, choice.overdue);
            if choice.start_sweep {
                self.freeze_cancel_cohort(cpu, choice.tid)?;
            }
            return Ok(action);
        }
        if let Some(cur_tid) = prev_cur
            && !expired
        {
            return Ok(DispatchAction::Continue {
                thread: cur_tid,
                lane: self.thread(cur_tid)?.lane.kind(),
                next_deadline_ns: self.compute_next_deadline(cpu)?,
            });
        }

        // Try work-stealing before retiring `prev_cur` so an OOM refusal inside
        // stealing leaves `prev_cur` intact rather than stranding `current == None && !idle`.
        if let Some(action) = self.try_steal_for_cpu(cpu, prev_cur, budget, hook)? {
            return Ok(action);
        }
        if prev_cur.is_some() {
            self.preempt_current_to_queue(cpu, budget, hook)?;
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
        rq.lock_state
            .release(LockClass::RunQueue(cpu_a), hook)
            .expect("first run-queue lock just acquired must release cleanly");
        second.map_err(SchedError::from)
    }

    fn preempt_current_to_queue(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SchedError> {
        if self.cpu(cpu)?.current.is_none() {
            return Ok(());
        }
        let lock = LockClass::RunQueue(cpu);
        self.cpu_mut(cpu)?.lock_state.acquire(lock, budget, hook)?;
        let result = self.requeue_current_locked(cpu, budget);
        self.cpu_mut(cpu)?.lock_state.release(lock, hook)?;
        result
    }

    fn requeue_current_locked(
        &mut self,
        cpu: CpuId,
        budget: &mut AllocBudget,
    ) -> Result<(), SchedError> {
        let rq = self.cpus.get_mut(cpu).ok_or(SchedError::InvalidCpu)?;
        let Some(tid) = rq.current else {
            return Ok(());
        };
        let t = self
            .threads
            .get_mut(&tid)
            .ok_or(SchedError::InvalidThread)?;
        let stop = t.budget.exhausted_state();
        let requeue =
            stop.is_none() && !matches!(t.state, ThreadState::Throttled | ThreadState::Exited);
        // Keep the caller running until its queue cell is guaranteed. In
        // particular, a failed growth must not strand a Ready thread off-queue.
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
        t.ended = Ended::Nothing;
        if let Some(state) = stop {
            t.state = state;
            t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
        } else if requeue {
            t.state = ThreadState::Ready;
            t.slice_remaining_ns = DEFAULT_TIMESLICE_NS;
            t.on_queue_cpu = Some(cpu);
            t.ready_since_ns = rq.now_ns;
            t.lane.requeue(&mut self.next_seq);
        }
        Ok(())
    }

    /// Only a slot held by this CPU can be returned as part of a local
    /// switch. Explicit handoffs must still name a free generation.
    fn local_slot_group(&self, cpu: CpuId) -> Result<Option<GroupId>, SchedError> {
        let Some(tid) = self.cpu(cpu)?.current else {
            return Ok(None);
        };
        let t = self.thread(tid)?;
        let ThreadState::Running { cpu: owner, slot } = t.state else {
            return Err(SchedError::WrongState);
        };
        if owner != cpu {
            return Err(SchedError::WrongState);
        }
        if let Some((id, generation)) = slot {
            self.group(t.group)?
                .slots
                .check_owner(id, generation, tid)?;
            return Ok(Some(t.group));
        }
        Ok(None)
    }

    fn clamp_group_vruntime(&mut self, gid: GroupId, exclude_tid: ThreadId, prio: u8) {
        let other_active_in_group = self.threads.as_slice().iter().any(|&(other_id, ref rec)| {
            other_id != exclude_tid
                && rec.group == gid
                && rec.effective_priority() == prio
                && matches!(rec.state, ThreadState::Ready | ThreadState::Running { .. })
        });
        if !other_active_in_group
            && let Some(min_active) = self
                .groups
                .as_slice()
                .iter()
                .filter(|&&(other_gid, ref g)| {
                    other_gid != gid
                        && !g.throttled
                        && self.threads.as_slice().iter().any(|(_, rec)| {
                            rec.group == other_gid
                                && rec.effective_priority() == prio
                                && matches!(
                                    rec.state,
                                    ThreadState::Ready | ThreadState::Running { .. }
                                )
                        })
                })
                .map(|(_, g)| g.folded_clock().0)
                .min()
            && let Some(grp) = self.groups.get_mut(&gid)
        {
            let behind = min_active.saturating_sub(grp.folded_clock().0);
            grp.vruntime_ns = grp.vruntime_ns.saturating_add(behind);
        }
    }

    /// Choose out of the run queue of `cpu`, see [`pick`]. Requeue assigns the
    /// same FIFO sequence to a returning thread at commit.
    fn pick_from_queue(
        &self,
        cpu: CpuId,
        turn: QueueTurn,
    ) -> Result<Option<QueueChoice>, SchedError> {
        let rq = self.cpu(cpu)?;
        let movable: &dyn Fn(&ThreadRecord) -> bool = &ThreadRecord::is_stealable;
        let (returning, local_slot, movable, turn_over) = match turn {
            QueueTurn::Local {
                returning,
                turn_over,
            } => (returning, self.local_slot_group(cpu)?, None, turn_over),
            QueueTurn::Steal { local_slot } => (None, local_slot, Some(movable), false),
        };
        let ready = rq
            .local_threads
            .as_slice()
            .iter()
            .copied()
            .chain(returning)
            .filter_map(|tid| self.threads.get(&tid))
            .filter(|t| t.state == ThreadState::Ready || Some(t.id) == returning)
            .filter(|t| t.budget.active_ns() != 0 && rq.topology.admits(t.group));
        let steals = matches!(turn, QueueTurn::Steal { .. });
        let facts = |t: &ThreadRecord| {
            let (id, level) = (t.group, t.effective_priority());
            let g = self.groups.get(&id)?;
            let history = &g.queues.get(cpu)?.history;
            let theft = steals && g.slots.cap != Some(1);
            Some(GroupTurn {
                id,
                one_slot: g.slots.cap == Some(1),
                holders: match g.slots.cap {
                    Some(_) => history.holders(theft, level),
                    None => Holders::AsOthers,
                },
                open: !g.throttled && (Some(id) == local_slot || g.slots.has_free_slot()),
                vruntime_ns: g.vruntime_on(cpu),
                total_service_ns: g.total_service_ns,
                cancel_streak: history.streak(theft, level),
                last_turn_ns: history.last_turn_ns(level),
            })
        };
        let groups = self.groups.as_slice().iter().map(|(id, _)| *id);
        let returning = returning.map(|tid| (tid, self.next_seq));
        let floor = turn_over.then_some(Floor {
            now_ns: rq.now_ns,
            clock_turns: rq.clock_turns,
        });
        Ok(pick(ready, groups, facts, returning, movable, floor))
    }

    /// The winner is already running. Freeze only its remaining peers
    /// before another scheduler operation can post or requeue work.
    fn freeze_cancel_cohort(&mut self, cpu: CpuId, winner: ThreadId) -> Result<(), SchedError> {
        let t = self.thread(winner)?;
        let (gid, priority) = (t.group, t.effective_priority());
        self.group_mut(gid)?.cancel_cohort_open = true;
        let rq = self.cpus.get(cpu).ok_or(SchedError::InvalidCpu)?;
        for &tid in rq.local_threads.as_slice() {
            if let Some(t) = self.threads.get_mut(&tid)
                && t.group == gid
                && t.state == ThreadState::Ready
                && t.effective_priority() == priority
                && t.lane.kind() == LaneKind::Cancel
            {
                t.in_cancel_cohort = true;
            }
        }
        Ok(())
    }

    fn should_preempt(&self, current_tid: ThreadId, candidate_tid: ThreadId) -> bool {
        match (
            self.threads.get(&current_tid),
            self.threads.get(&candidate_tid),
        ) {
            (Some(cur), Some(cand)) => preempts(cand, cur),
            _ => false,
        }
    }

    fn activate_thread(
        &mut self,
        cpu: CpuId,
        from: Option<ThreadId>,
        tid: ThreadId,
        requested: Option<(SlotId, u64)>,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<DispatchAction, SchedError> {
        let t = self.thread(tid)?;
        let group = self.group(t.group)?;
        let current = self.cpu(cpu)?.current;
        let local_slot = self.local_slot_group(cpu)?;
        if t.budget.active_ns() == 0 {
            return Err(SchedError::BudgetExhausted);
        }
        let redispatch = requested.is_none() && current == Some(tid);
        let ready =
            t.state == ThreadState::Ready && (t.on_queue_cpu.is_some() || t.pending_wake.is_some());
        if !(redispatch || ready)
            || group.throttled
            || (t.pinned && t.last_cpu != cpu)
            || !self.cpu(cpu)?.topology.admits(t.group)
        {
            return Err(SchedError::WrongState);
        }
        if let Some((slot, generation)) = requested {
            group.slots.check_specific(slot, generation)?;
        } else if local_slot != Some(t.group) && !group.slots.has_free_slot() {
            return Err(SchedError::SlotBusy);
        }
        let (gid, level, lane_kind) = (t.group, t.effective_priority(), t.lane.kind());
        let boosted = t.is_boosted();
        let source = if redispatch {
            Some(cpu)
        } else {
            t.on_queue_cpu
        };
        let lock = LockClass::RunQueue(cpu);
        if let Some(remote) = source.filter(|&owner| owner != cpu) {
            // Check and fund the incumbent's return before the remote queue
            // gives up its only copy. Never debit a slot on a failed try-lock.
            if current.is_some() {
                self.cpu_mut(cpu)?.local_threads.try_reserve(1, budget)?;
            }
            let (dst, src) = self
                .cpus
                .get_pair_mut(cpu, remote)
                .ok_or(SchedError::InvalidCpu)?;
            if !dst
                .lock_state
                .try_take_remote(&src.lock_state, budget, hook, || {
                    let Some(index) = src
                        .local_threads
                        .as_slice()
                        .iter()
                        .position(|&id| id == tid)
                    else {
                        return false;
                    };
                    src.local_threads.try_swap_remove(index).is_ok()
                })?
            {
                return Err(SchedError::QueueBusy);
            }
        } else {
            self.cpu_mut(cpu)?.lock_state.acquire(lock, budget, hook)?;
        }

        // Local and remote dispatch share the slot and lane bookkeeping.
        // Exclusive access keeps the checked admission valid. Requeue
        // acknowledges the local slot before reacquiring any generation.
        let result = (|| {
            self.requeue_current_locked(cpu, budget)?;
            let rq = self.cpu(cpu)?;
            let now_ns = rq.now_ns;
            let slice = self.thread(tid)?.wall_slice_ns(rq.topology.capacity);
            let grp = self.group_mut(gid)?;
            let slot = match requested {
                Some((id, generation)) => Some(grp.slots.acquire_specific(id, generation, tid)?),
                None => grp.slots.acquire_any(tid)?,
            };
            // The history belongs to the queue that the thread waited in.
            let owner = source.unwrap_or(cpu);
            let theft = owner != cpu && grp.slots.cap != Some(1);
            let boosted = grp.slots.cap.map(|_| boosted);
            let queue = grp.queues.get_mut(owner).ok_or(SchedError::InvalidCpu)?;
            let ended = (queue.history).count(theft, level, lane_kind, boosted, now_ns);
            let rq = self.cpu_mut(cpu)?;
            if source == Some(cpu) {
                rq.remove_thread(tid);
            }
            rq.current = Some(tid);
            rq.idle = false;
            rq.slice_deadline_ns = Some(rq.now_ns.saturating_add(slice));
            let t = self.thread_mut(tid)?;
            t.state = ThreadState::Running { cpu, slot };
            t.last_cpu = cpu;
            t.on_queue_cpu = None;
            t.pending_wake = None;
            t.in_cancel_cohort = false;
            t.ended = ended;
            Ok::<(), SchedError>(())
        })();
        self.cpu_mut(cpu)?.lock_state.release(lock, hook)?;
        result?;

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
    /// and strictly releasing victim lock before acquiring thief lock (DEC-19).
    fn try_steal_for_cpu(
        &mut self,
        thief_cpu: CpuId,
        from: Option<ThreadId>,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<Option<DispatchAction>, SchedError> {
        let thief_topo = self.cpus.as_slice()[thief_cpu].topology;
        if thief_topo.leased_to.is_some() {
            return Ok(None);
        }
        let local_slot = self.local_slot_group(thief_cpu)?;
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
                if distance(&thief_topo, &vtopo) != tier {
                    continue;
                }
                let v_len = self.cpus.as_slice()[victim].local_threads.len();
                if v_len == 0 || (tier == 2 && v_len < 2) {
                    continue;
                }

                let Some(choice) = self.pick_from_queue(victim, QueueTurn::Steal { local_slot })?
                else {
                    continue;
                };

                let action =
                    match self.activate_thread(thief_cpu, from, choice.tid, None, budget, hook) {
                        Err(SchedError::QueueBusy) => continue,
                        other => other?,
                    };
                if choice.start_sweep {
                    self.freeze_cancel_cohort(victim, choice.tid)?;
                }
                return Ok(Some(action));
            }
        }
        Ok(None)
    }

    /// A due shot is immediate, even if finalizer work advanced the CPU clock.
    pub fn compute_next_deadline(&self, cpu: CpuId) -> Result<Option<u64>, SchedError> {
        let rq = self.cpu(cpu)?;
        if rq.pending_budget_event != BudgetEvent::None {
            return Ok(Some(rq.now_ns));
        }
        let mut earliest = match &rq.timers {
            Some(timers) => timers.next_shot_ns(rq.slice_deadline_ns),
            None => rq.slice_deadline_ns,
        };
        if cpu == 0
            && let Some(at) = self.regions.as_ref().and_then(|tree| tree.next_deadline())
        {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        }
        let local_slot = self.local_slot_group(cpu)?;
        for &tid in rq.local_threads.as_slice() {
            if let Some(t) = self.threads.get(&tid)
                && let Lane::Timed { deadline_ns, .. } = t.lane
                && deadline_ns > rq.now_ns
                && t.state == ThreadState::Ready
                && t.budget.active_ns() != 0
                && rq.topology.admits(t.group)
                && let Some(g) = self.groups.get(&t.group)
                && !g.throttled
                && (Some(g.id) == local_slot || g.slots.has_free_slot())
                && rq.current.is_none_or(|cur| self.should_preempt(cur, tid))
            {
                earliest = Some(earliest.map_or(deadline_ns, |e| e.min(deadline_ns)));
            }
        }
        let cur_prio = rq
            .current
            .and_then(|cur| self.threads.get(&cur))
            .map(ThreadRecord::effective_priority);
        if let Some(at) = rq.finalizers.next_look_ns(rq.now_ns, cur_prio) {
            earliest = Some(earliest.map_or(at, |e| e.min(at)));
        }
        Ok(earliest.map(|deadline| deadline.max(rq.now_ns)))
    }
}

/// Independent scheduler oracle verifying `NUC.03` invariants (§8.13) without sharing
/// scheduler transition helpers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OracleFault {
    DuplicateRunnableInstance(ThreadId),
    LostRunnableInstance(ThreadId),
    RunningThreadStillQueued(ThreadId),
    RunningCpuMismatch(ThreadId),
    QueueMetadataMismatch(ThreadId),
    ThreadRunningOnTwoCpus(ThreadId),
    LeakedRunQueueLock(CpuId),
    SlotExclusivityViolation(GroupId, SlotId),
    SlotOwnershipMismatch(GroupId, SlotId),
    RelinquishingSlotOccupied(GroupId, SlotId),
    FinalizerAccount(CpuId),
    DonatedBudgetThrottled(ThreadId),
    LeaseMismatch(ThreadId, CpuId),
}

pub struct SchedulerOracle;

impl SchedulerOracle {
    /// Independently audit every CPU queue, slot pool, thread record and finalizer place.
    pub fn verify(sched: &Scheduler) -> Result<(), OracleFault> {
        // 1. No leaked locks at quiescent boundary (DEC-19).
        for rq in sched.cpus_slice() {
            if rq.lock_state.hold_count() != 0 {
                return Err(OracleFault::LeakedRunQueueLock(rq.topology.cpu));
            }
        }

        // 2. Each accepted cleanup has one place, and its group can still pay for it (fos-lwt2).
        for rq in sched.cpus_slice() {
            if !rq.finalizers.adds_up() {
                return Err(OracleFault::FinalizerAccount(rq.topology.cpu));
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
            let placement = match rec.state {
                ThreadState::Running { cpu, .. } => Some(cpu),
                ThreadState::Ready => queued_cpu.or(rec.posted_to()),
                _ => None,
            };
            if let Some(cpu) = placement
                && let Some(owner) = sched
                    .cpus_slice()
                    .get(cpu)
                    .and_then(|rq| rq.topology.leased_to)
                && owner != rec.group
            {
                return Err(OracleFault::LeaseMismatch(tid, cpu));
            }
            if let Some((cpu, pos)) = rec.pending_wake {
                let published = sched
                    .cpus_slice()
                    .get(cpu)
                    .and_then(|rq| rq.inbox.published_at(pos));
                if rec.state != ThreadState::Ready || queued_count != 0 {
                    return Err(OracleFault::DuplicateRunnableInstance(tid));
                }
                if published.map(unpack_wake_ticket) != Some((tid, rec.wake_gen & WAKE_GEN_MASK)) {
                    return Err(OracleFault::LostRunnableInstance(tid));
                }
            } else if rec.state == ThreadState::Ready && queued_count == 0 {
                return Err(OracleFault::LostRunnableInstance(tid));
            }
        }
        Ok(())
    }
}
