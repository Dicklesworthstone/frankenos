//! `NUC.02` (`fos-yvfi6`): FrankenOS Nucleus region, obligation, budget, and
//! cancellation state machines driven in the lab without a scheduler.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
//! crates, fallible allocation discipline, and direct composition over
//! `fos-nucleus-object` (`NUC.01`), `fos-nucleus-collections` (`NUC.21`), and
//! `fos-frame-sync` (`FRM.18`).
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

pub mod atlas;
pub mod block_ring;
pub mod bootfs;
pub mod channel;
pub mod containment;
pub mod cx;
pub mod drv_framework;
pub mod egress_broker;
pub mod elf_loader;
pub mod evidence;
pub mod finalizer;
pub mod fs_proto;
pub mod gateway;
pub mod graft_signals;
pub mod graft_sockets;
pub mod graft_tier0;
pub mod hybrid_rtm;
pub mod init_supervisor;
pub mod label_flow;
pub mod labels;
pub mod mail_leases;
pub mod mcp_gateway;
pub mod memfs_pipe;
pub mod model_adapter;
pub mod net_config;
pub mod net_proto;
pub mod netd_shards;
pub mod page_cache;
pub mod proc_sys_dev;
pub mod process;
pub mod pty_custody;
pub mod reclaim_ctrl;
pub mod ring;
pub mod seccomp_landlock;
pub mod service_route;
pub mod sessiond;
pub mod shared;
pub mod socket_obj;
pub mod vfs;
pub mod virtio_pci;
pub mod virtio_ring_io;
pub mod virtqueue_guard;
pub mod warden;
pub mod witness;
pub mod zone;

use fos_frame_sync::{AllocBudget, CpuLockState, LockClass, NoopYield, SyncError};
use fos_nucleus_collections::{CollectionError, FallibleVec};
use fos_nucleus_object::{
    Cleanup, CleanupPlace, CreateOptions, HandleValue, ObjectError, ObjectManager,
    RegionAccounting, RegionId, RegionPhase, Rights, SlotState, TableId, TransferSpec,
};

/// Root region coordinate (always index 0).
pub const ROOT_REGION: RegionId = 0;

/// Supported architectural page sizes for two-granule trace replay (`fos-vn5h`, §6.9).
pub const SUPPORTED_PAGE_SIZES: [u32; 2] = fos_frame_sync::SUPPORTED_PAGE_SIZES;

/// Opaque obligation ticket identifier (append-only, never reused).
pub type TicketId = usize;

/// Opaque cooperative guest-scope identifier (append-only, never reused).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GuestId(pub usize);

/// Caller scope paying for a service turn (`docs/spec/nucleus-objects.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Payer {
    Member(RegionId),
    Guest(GuestId),
}

/// Active or retired guest-scope entry (DEC-52, `fos-we21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestFrame {
    pub home: RegionId,
    pub region: RegionId,
    pub active: bool,
}

/// All eleven asupersync cancellation kinds in Plan §7.7 severity order:
/// `User < Timeout | Deadline < PollQuota | CostBudget < FailFast | RaceLost | LinkedExit < ParentCancelled | ResourceUnavailable < Shutdown`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CancelKind {
    User,
    Timeout,
    Deadline,
    PollQuota,
    CostBudget,
    FailFast,
    RaceLost,
    LinkedExit,
    ParentCancelled,
    ResourceUnavailable,
    Shutdown,
}

/// Kernel-originated cancellation sub-reasons (`§7.7`, `§7.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CancelSubReason {
    Revoked,
    OutOfMemory,
    ComponentFault,
}

/// Cancellation request pairing a Plan §7.7 kind with an optional kernel sub-reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CancelRequest {
    pub kind: CancelKind,
    pub sub_reason: Option<CancelSubReason>,
}

/// Canonical Plan §7.7 table: `(kind, severity_tier, canonical_rank)`.
pub const PLAN_7_7_CANCEL_TABLE: [(CancelKind, u8, u8); 11] = [
    (CancelKind::User, 0, 0),
    (CancelKind::Timeout, 1, 1),
    (CancelKind::Deadline, 1, 2),
    (CancelKind::PollQuota, 2, 3),
    (CancelKind::CostBudget, 2, 4),
    (CancelKind::FailFast, 3, 5),
    (CancelKind::RaceLost, 3, 6),
    (CancelKind::LinkedExit, 3, 7),
    (CancelKind::ParentCancelled, 4, 8),
    (CancelKind::ResourceUnavailable, 4, 9),
    (CancelKind::Shutdown, 5, 10),
];

impl CancelKind {
    pub const ALL: [Self; 11] = [
        Self::User,
        Self::Timeout,
        Self::Deadline,
        Self::PollQuota,
        Self::CostBudget,
        Self::FailFast,
        Self::RaceLost,
        Self::LinkedExit,
        Self::ParentCancelled,
        Self::ResourceUnavailable,
        Self::Shutdown,
    ];

    /// Plan §7.7 severity tier (`0` = mildest `User`, `5` = severest `Shutdown`).
    pub const fn severity(self) -> u8 {
        match self {
            Self::User => 0,
            Self::Timeout | Self::Deadline => 1,
            Self::PollQuota | Self::CostBudget => 2,
            Self::FailFast | Self::RaceLost | Self::LinkedExit => 3,
            Self::ParentCancelled | Self::ResourceUnavailable => 4,
            Self::Shutdown => 5,
        }
    }

    /// Canonical order within the Plan §7.7 listing so merging equal-severity ties is
    /// strictly associative, commutative, and idempotent.
    pub const fn canonical_rank(self) -> u8 {
        match self {
            Self::User => 0,
            Self::Timeout => 1,
            Self::Deadline => 2,
            Self::PollQuota => 3,
            Self::CostBudget => 4,
            Self::FailFast => 5,
            Self::RaceLost => 6,
            Self::LinkedExit => 7,
            Self::ParentCancelled => 8,
            Self::ResourceUnavailable => 9,
            Self::Shutdown => 10,
        }
    }

    /// Commutative, associative, idempotent join by Plan §7.7 severity (with canonical tie-break).
    pub const fn strengthen(self, other: Self) -> Self {
        let sa = self.severity();
        let sb = other.severity();
        if sb > sa || (sb == sa && other.canonical_rank() > self.canonical_rank()) {
            other
        } else {
            self
        }
    }
}

impl CancelSubReason {
    pub const ALL: [Self; 3] = [Self::Revoked, Self::OutOfMemory, Self::ComponentFault];

    pub const fn rank(self) -> u8 {
        match self {
            Self::Revoked => 1,
            Self::OutOfMemory => 2,
            Self::ComponentFault => 3,
        }
    }
}

impl CancelRequest {
    pub const fn new(kind: CancelKind, sub_reason: Option<CancelSubReason>) -> Self {
        Self { kind, sub_reason }
    }

    pub const fn of(kind: CancelKind) -> Self {
        Self {
            kind,
            sub_reason: None,
        }
    }

    /// Total-order join key `(severity, canonical_rank, sub_reason_rank)`.
    pub const fn join_key(self) -> (u8, u8, u8) {
        let sub = match self.sub_reason {
            None => 0,
            Some(r) => r.rank(),
        };
        (self.kind.severity(), self.kind.canonical_rank(), sub)
    }

    /// Keep the strictly more severe request (commutative, associative, idempotent).
    pub const fn strengthen(self, other: Self) -> Self {
        let a = self.join_key();
        let b = other.join_key();
        if b.0 > a.0 || (b.0 == a.0 && (b.1 > a.1 || (b.1 == a.1 && b.2 > a.2))) {
            other
        } else {
            self
        }
    }

    /// Cancellation propagated to a descendant region (`§7.7`): at least `ParentCancelled`,
    /// escalating to `ResourceUnavailable`/`Shutdown`, and preserving zero-grace `ComponentFault`.
    pub const fn for_descendant(self) -> Self {
        let base = Self::of(CancelKind::ParentCancelled).strengthen(self);
        if matches!(self.sub_reason, Some(CancelSubReason::ComponentFault))
            && base.sub_reason.is_none()
        {
            Self {
                kind: base.kind,
                sub_reason: Some(CancelSubReason::ComponentFault),
            }
        } else {
            base
        }
    }

    /// Pack `(kind, sub_reason)` into a stable evidence detail code (`§7.7`, `§7.10`).
    pub const fn encode_detail_code(self) -> u64 {
        let sub = match self.sub_reason {
            None => 0u64,
            Some(r) => r.rank() as u64,
        };
        ((self.kind.canonical_rank() as u64 + 1) << 8) | sub
    }
}

/// Plan §7.7 user cleanup grace cap for `(initial_grace, req)`:
/// linearly non-increasing across the 6 severity tiers (`5/5 -> 4/5 -> 3/5 -> 2/5 -> 1/5 -> 0/5`
/// with ceiling division so positive grants below `Shutdown` keep at least 1 unit and small
/// G0 2-unit deadline budgets stay intact), never lengthens `initial_grace`, never reduces the
/// finalizer reserve (`cpu_protected`), and gives zero user grace on `Shutdown` or
/// `CancelSubReason::ComponentFault` (`§7.9`).
pub const fn grace_cap(initial_grace: u64, req: CancelRequest) -> u64 {
    if initial_grace == 0 {
        return 0;
    }
    if matches!(req.sub_reason, Some(CancelSubReason::ComponentFault)) {
        return 0;
    }
    let sev = req.kind.severity();
    if sev >= 5 {
        return 0;
    }
    let weight = (5 - sev) as u128;
    ((initial_grace as u128) * weight).div_ceil(5) as u64
}

/// Four-valued outcome preserved on a closed region's tombstone (§7.3, `fos-5f7m`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionOutcome {
    Ok,
    Cancelled(CancelKind),
    Faulted,
    Panicked,
}

/// Timed or untimed cooperative drain state (`docs/spec/nucleus-objects.md`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CleanupState {
    Untimed,
    PendingUntil(u64),
    /// The local member finished; only inbound guests still owe departure.
    GuestsUntil(u64),
    Finished,
    Expired,
}

impl CleanupState {
    fn sample(&mut self, now: u64) {
        if matches!(
            *self,
            Self::PendingUntil(deadline) | Self::GuestsUntil(deadline) if now >= deadline
        ) {
            *self = Self::Expired;
        }
    }

    pub const fn fenced(self) -> bool {
        matches!(self, Self::GuestsUntil(_) | Self::Finished | Self::Expired)
    }
}

/// Four consumable traffic dimensions (§7.5, DEC-51).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Traffic {
    pub io_bytes: u64,
    pub io_ops: u64,
    pub network_bytes: u64,
    pub audit_bytes: u64,
}

impl Traffic {
    pub const ZERO: Self = Self {
        io_bytes: 0,
        io_ops: 0,
        network_bytes: 0,
        audit_bytes: 0,
    };

    pub fn checked_sub(self, other: Self) -> Result<Self, RegionError> {
        Ok(Self {
            io_bytes: self
                .io_bytes
                .checked_sub(other.io_bytes)
                .ok_or(RegionError::Exhausted)?,
            io_ops: self
                .io_ops
                .checked_sub(other.io_ops)
                .ok_or(RegionError::Exhausted)?,
            network_bytes: self
                .network_bytes
                .checked_sub(other.network_bytes)
                .ok_or(RegionError::Exhausted)?,
            audit_bytes: self
                .audit_bytes
                .checked_sub(other.audit_bytes)
                .ok_or(RegionError::Exhausted)?,
        })
    }

    pub fn checked_add(self, other: Self) -> Result<Self, RegionError> {
        Ok(Self {
            io_bytes: self
                .io_bytes
                .checked_add(other.io_bytes)
                .ok_or(RegionError::Exhausted)?,
            io_ops: self
                .io_ops
                .checked_add(other.io_ops)
                .ok_or(RegionError::Exhausted)?,
            network_bytes: self
                .network_bytes
                .checked_add(other.network_bytes)
                .ok_or(RegionError::Exhausted)?,
            audit_bytes: self
                .audit_bytes
                .checked_add(other.audit_bytes)
                .ok_or(RegionError::Exhausted)?,
        })
    }
}

/// Multi-dimensional region budget (DEC-51, §7.5, `fos-u2qg`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Budget {
    pub cost: u64,
    pub cpu: u64,
    pub traffic: Traffic,
    pub memory_guarantee: u64,
    pub memory_limit: u64,
    pub priority_ceiling: u8,
    pub deadline: u64,
}

impl Budget {
    pub const fn cost(cost: u64) -> Self {
        Self {
            cost,
            cpu: 0,
            traffic: Traffic::ZERO,
            memory_guarantee: 0,
            memory_limit: u64::MAX,
            priority_ceiling: u8::MAX,
            deadline: u64::MAX,
        }
    }
}

/// Asupersync + kernel obligation kinds (§7.4, `fos-r8g6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationKind {
    SendPermit,
    Ack,
    Lease,
    IoOp,
    SemaphorePermit,
    Transaction,
    ServiceTurn,
}

/// Linear obligation disposition (`Reserved` -> exactly one terminal state, FOS-INV-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationDecision {
    Reserved,
    Committed,
    Aborted,
    /// Scheduler-custodied service turn finished cleanly.
    Retired,
    /// Holder abandoned the obligation (fault, never silently repaired).
    Leaked,
}

/// Obligation custodian (`fos-r8g6`, `fos-we21`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationHolder {
    SoleMember(RegionId),
    Scheduler(Payer),
}

/// Obligation ledger record (retained terminally for duplicate-settlement & leak detection).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObligationRecord {
    pub id: TicketId,
    pub owner: RegionId,
    pub holder: ObligationHolder,
    pub kind: ObligationKind,
    pub amount: u64,
    pub decision: ObligationDecision,
}

/// Explicit non-silent fault record emitted whenever an obligation leaks (FOS-INV-06).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObligationLeakRecord {
    pub ticket: TicketId,
    pub kind: ObligationKind,
    pub holder: ObligationHolder,
    pub region: RegionId,
    pub amount: u64,
}

/// Tombstone retained separately from active region counts after `Closed` (`fos-5f7m`, §7.3, §7.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionTombstone {
    pub region: RegionId,
    pub parent: Option<RegionId>,
    pub outcome: RegionOutcome,
    pub first_cancel: Option<CancelKind>,
    pub cancel_sub_reason: Option<CancelSubReason>,
    pub historical_grant: Budget,
    pub final_cost_spent: u64,
    pub final_cpu_spent: u64,
    pub final_traffic_spent: Traffic,
    pub leaked_obligations: usize,
}

/// Evidence record emitted when a region completes `Finalizing -> Closed` (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionClosedEvent {
    pub region: RegionId,
    pub parent: RegionId,
    pub returned_cost: u64,
    pub returned_cpu: u64,
    pub returned_memory_guarantee: u64,
    pub charged_cost_spent: u64,
    pub charged_cpu_spent: u64,
    pub outcome: RegionOutcome,
}

/// Cancellation evidence record emitted on region closure so both kind and kernel sub-reason
/// survive in the evidence log (`§7.7`, `fos-gmu0o.9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionCancelEvidence {
    pub region: RegionId,
    pub parent: RegionId,
    pub outcome: RegionOutcome,
    pub cancel_kind: Option<CancelKind>,
    pub cancel_sub_reason: Option<CancelSubReason>,
}

/// Per-region accounting record (live or tombstoned).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionAccount {
    pub parent: Option<RegionId>,
    pub process_id: u64,
    pub phase: RegionPhase,
    /// Winning (most severe) cancellation kind under Plan §7.7 severity ordering.
    pub first_cancel: Option<CancelKind>,
    /// Kernel-originated cancellation sub-reason attached to the winning request (`§7.7`).
    pub cancel_sub_reason: Option<CancelSubReason>,
    pub cleanup: CleanupState,
    /// How far [`RegionRuntime::clean`] has come.
    pub cleaned: CleanupPlace,
    pub grant: Budget,
    pub free: u64,
    pub spent: u64,
    pub escrow: u64,
    pub memory_unassigned: u64,
    pub memory_local: u64,
    pub cpu_free: u64,
    pub initial_cpu_grace: Option<u64>,
    pub cpu_grace: Option<u64>,
    pub cpu_protected: Option<u64>,
    pub cpu_spent: u64,
    pub traffic_free: Traffic,
    pub traffic_spent: Traffic,
    pub tombstone: Option<RegionTombstone>,
}

impl RegionAccount {
    fn new(parent: Option<RegionId>, process_id: u64, grant: Budget) -> Self {
        Self {
            parent,
            process_id,
            phase: RegionPhase::Open,
            first_cancel: None,
            cancel_sub_reason: None,
            cleanup: CleanupState::Untimed,
            cleaned: CleanupPlace::Start,
            grant,
            free: grant.cost,
            spent: 0,
            escrow: 0,
            memory_unassigned: grant.memory_guarantee,
            memory_local: 0,
            cpu_free: grant.cpu,
            initial_cpu_grace: None,
            cpu_grace: None,
            cpu_protected: None,
            cpu_spent: 0,
            traffic_free: grant.traffic,
            traffic_spent: Traffic::ZERO,
            tombstone: None,
        }
    }

    pub const fn active_cancel(&self) -> Option<CancelRequest> {
        match self.first_cancel {
            None => None,
            Some(kind) => Some(CancelRequest {
                kind,
                sub_reason: self.cancel_sub_reason,
            }),
        }
    }

    fn request_cancel(&mut self, req: CancelRequest) {
        if self.phase == RegionPhase::Closed {
            return;
        }
        if self.phase == RegionPhase::Open {
            self.phase = RegionPhase::Closing;
        }
        let merged = match self.first_cancel {
            None => req,
            Some(existing) => CancelRequest {
                kind: existing,
                sub_reason: self.cancel_sub_reason,
            }
            .strengthen(req),
        };
        self.first_cancel = Some(merged.kind);
        self.cancel_sub_reason = merged.sub_reason;

        // Shorten remaining user cleanup grace to match severity.
        if let Some(initial) = self.initial_cpu_grace {
            self.trim_grace(grace_cap(initial, req));
        }
    }

    /// Never lengthen the grace, never reduce `cpu_protected` (finalizer reserve), and
    /// conserve trimmed CPU in `cpu_free`.
    fn trim_grace(&mut self, cap: u64) {
        if let Some(rem) = self.cpu_grace
            && cap < rem
        {
            self.cpu_grace = Some(cap);
            self.cpu_free = self.cpu_free.saturating_add(rem - cap);
            if cap == 0
                && self.phase == RegionPhase::Draining
                && matches!(self.cleanup, CleanupState::PendingUntil(_))
            {
                self.cleanup = CleanupState::Expired;
            }
        }
    }

    pub fn user_fenced(&self) -> bool {
        self.cleanup.fenced() || (self.cpu_grace.is_some() && self.phase == RegionPhase::Closing)
    }

    fn debit(&mut self, cost: u64, cpu: u64) -> Result<(), RegionError> {
        let free = self.free.checked_sub(cost).ok_or(RegionError::Exhausted)?;
        let cpu_free = self
            .cpu_free
            .checked_sub(cpu)
            .ok_or(RegionError::Exhausted)?;
        self.free = free;
        self.cpu_free = cpu_free;
        Ok(())
    }

    /// Spend all of it or nothing.
    fn spend(&mut self, cost: u64, cpu: u64, traffic: Traffic) -> Result<(), RegionError> {
        let traffic_free = self.traffic_free.checked_sub(traffic)?;
        let traffic_spent = self.traffic_spent.checked_add(traffic)?;
        self.debit(cost, cpu)?;
        self.spent += cost;
        self.cpu_spent += cpu;
        self.traffic_free = traffic_free;
        self.traffic_spent = traffic_spent;
        Ok(())
    }

    fn spend_grace(&mut self, cpu: u64) -> Result<(), RegionError> {
        if !matches!(self.cleanup, CleanupState::PendingUntil(_)) {
            return Err(RegionError::WrongPhase);
        }
        let grace = self.cpu_grace.as_mut().ok_or(RegionError::WrongPhase)?;
        *grace = grace.checked_sub(cpu).ok_or(RegionError::Exhausted)?;
        self.cpu_spent += cpu;
        if *grace == 0 {
            self.cleanup = CleanupState::Expired;
        }
        Ok(())
    }

    /// Take this grant out of these books and make the books of the child that gets it. After a
    /// refusal both are of no use, so the caller gives a copy of its own. `fits` asks all regions
    /// above for the memory that the grant guarantees.
    fn grant_to_child(
        &mut self,
        child: &mut Self,
        mut grant: Budget,
        grace: Option<u64>,
        now: u64,
        fits: impl FnOnce() -> Result<(), RegionError>,
    ) -> Result<(), RegionError> {
        grant.priority_ceiling = grant.priority_ceiling.min(self.grant.priority_ceiling);
        grant.deadline = grant.deadline.min(self.grant.deadline);
        grant.memory_limit = grant.memory_limit.min(self.grant.memory_limit);
        if grant.deadline <= now {
            return Err(RegionError::DeadlineElapsed);
        }
        if grant.memory_guarantee > grant.memory_limit
            || grant.memory_guarantee > self.memory_unassigned.saturating_sub(self.memory_local)
        {
            return Err(RegionError::Exhausted);
        }
        fits()?;
        *child = Self::new(None, self.process_id, grant);
        if self.cpu_protected.is_some() {
            child.cpu_protected = Some(0);
            child.admit(0, 1)?;
        }
        if let Some(units) = grace {
            child.debit(0, units)?;
            child.initial_cpu_grace = grace;
            child.cpu_grace = grace;
        }
        self.traffic_free = self.traffic_free.checked_sub(grant.traffic)?;
        self.debit(grant.cost, grant.cpu)?;
        self.memory_unassigned -= grant.memory_guarantee;
        Ok(())
    }

    /// Close the books. What is left goes back to the parent, and what is protected for
    /// the teardown has been spent.
    fn end(&mut self) -> Returned {
        self.charge_teardown(self.cpu_protected.unwrap_or(0));
        let returned = Returned {
            free: self.free,
            spent: self.spent,
            cpu: self.cpu_free + self.cpu_grace.unwrap_or(0),
            cpu_spent: self.cpu_spent,
            guarantee: self.grant.memory_guarantee,
        };
        self.traffic_free = Traffic::ZERO;
        self.memory_local = 0;
        self.memory_unassigned = 0;
        self.free = 0;
        self.cpu_free = 0;
        self.cpu_grace = None;
        returned
    }

    fn take_back(&mut self, returned: Returned) {
        self.free += returned.free;
        self.spent += returned.spent;
        self.cpu_free += returned.cpu;
        self.cpu_spent += returned.cpu_spent;
        self.memory_unassigned += returned.guarantee;
    }

    fn can_admit(&self, cost: u64, items: u64) -> Result<(), RegionError> {
        let short = self.cpu_protected.is_some() && self.cpu_free < items;
        if short || self.free < cost {
            return Err(RegionError::Exhausted);
        }
        Ok(())
    }

    fn admit(&mut self, cost: u64, items: u64) -> Result<(), RegionError> {
        if let Some(held) = self.cpu_protected {
            self.debit(cost, items)?;
            self.cpu_protected = Some(held.checked_add(items).ok_or(RegionError::Exhausted)?);
            Ok(())
        } else {
            self.debit(cost, 0)
        }
    }

    fn refund_teardown(&mut self, units: u64) {
        if let Some(held) = &mut self.cpu_protected {
            let r = units.min(*held);
            *held -= r;
            self.cpu_free = self.cpu_free.saturating_add(r);
        }
    }

    fn charge_teardown(&mut self, units: u64) {
        if let Some(held) = &mut self.cpu_protected {
            let s = units.min(*held);
            *held -= s;
            self.cpu_spent = self.cpu_spent.saturating_add(s);
        }
    }
}

/// What a region hands back to its parent when it closes.
#[derive(Clone, Copy)]
struct Returned {
    free: u64,
    spent: u64,
    cpu: u64,
    cpu_spent: u64,
    guarantee: u64,
}

/// Typed fail-closed errors aligning directly with `fos-reference::Refusal` and `ObjectError`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionError {
    Exhausted,
    DeadlineElapsed,
    ClockRegression,
    Closing,
    Busy,
    ForcedFinalizationRequired,
    WrongPhase,
    NoRegion,
    NoTicket,
    Settled,
    Stale,
    Revoked,
    Denied,
    OutOfMemory,
    InvalidPageSize,
    LockOrderViolation,
    /// No region can lie that deep.
    TooDeep,
    /// The region has no such handle table.
    NoTable,
    /// Every slot of the handle table is taken or used up.
    NoSlot,
    /// The object is of another kind.
    WrongKind,
}

impl RegionError {
    /// Its name, for places where a derived `Debug` is too deep for the stack.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Exhausted => "Exhausted",
            Self::DeadlineElapsed => "DeadlineElapsed",
            Self::ClockRegression => "ClockRegression",
            Self::Closing => "Closing",
            Self::Busy => "Busy",
            Self::ForcedFinalizationRequired => "ForcedFinalizationRequired",
            Self::WrongPhase => "WrongPhase",
            Self::NoRegion => "NoRegion",
            Self::NoTicket => "NoTicket",
            Self::Settled => "Settled",
            Self::Stale => "Stale",
            Self::Revoked => "Revoked",
            Self::Denied => "Denied",
            Self::OutOfMemory => "OutOfMemory",
            Self::InvalidPageSize => "InvalidPageSize",
            Self::LockOrderViolation => "LockOrderViolation",
            Self::TooDeep => "TooDeep",
            Self::NoTable => "NoTable",
            Self::NoSlot => "NoSlot",
            Self::WrongKind => "WrongKind",
        }
    }
}

impl From<CollectionError> for RegionError {
    fn from(err: CollectionError) -> Self {
        match err {
            CollectionError::AllocFailed => Self::OutOfMemory,
            _ => Self::Busy,
        }
    }
}

impl From<SyncError> for RegionError {
    fn from(err: SyncError) -> Self {
        match err {
            SyncError::AllocFailed => Self::OutOfMemory,
            SyncError::LockOrderViolation { .. } => Self::LockOrderViolation,
            _ => Self::Busy,
        }
    }
}

impl From<ObjectError> for RegionError {
    fn from(err: ObjectError) -> Self {
        match err {
            ObjectError::StaleHandle => Self::Stale,
            ObjectError::Revoked => Self::Revoked,
            ObjectError::RegionClosing => Self::Closing,
            ObjectError::Busy => Self::Busy,
            ObjectError::RightsDenied
            | ObjectError::WrongObjectKind
            | ObjectError::ExecuteDenied
            | ObjectError::NotRehomeable
            | ObjectError::RehomeDeniedByRevocationCell
            | ObjectError::EntryNotRehomeable
            | ObjectError::UnmapsRequired => Self::Denied,
            ObjectError::BudgetExhausted => Self::Exhausted,
            ObjectError::NoRegion => Self::NoRegion,
            ObjectError::OutOfMemory => Self::OutOfMemory,
            ObjectError::LockOrderViolation => Self::LockOrderViolation,
            ObjectError::SlotsExhausted
            | ObjectError::NoTable
            | ObjectError::InvalidSnapshot
            | ObjectError::RevocationDepthExceeded
            | ObjectError::ForeignConsumerLimitExceeded
            | ObjectError::NoConsumer
            | ObjectError::DmaStalled => Self::Exhausted,
        }
    }
}

/// Unified operation command matching `fos-reference::Op` for direct differential replay.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionOp {
    AdvanceTo(u64),
    Carve(RegionId, u64),
    CarveBudget(RegionId, Budget),
    CarveWithGrace(RegionId, Budget, u64),
    Spend(RegionId, u64),
    SpendCpu(RegionId, u64),
    Charge(RegionId, Traffic),
    SpendCleanup(RegionId, u64),
    EnterGuest { home: RegionId, region: RegionId },
    SpendGuestCpu(GuestId, u64),
    ChargeGuest(GuestId, Traffic),
    LeaveGuest(GuestId),
    Reserve(RegionId, u64),
    ReserveKind(RegionId, ObligationKind, u64),
    Commit(TicketId),
    Abort(TicketId),
    QueueService(Payer),
    FinishService(TicketId),
    AbandonService(TicketId),
    Create(RegionId, u64),
    Duplicate(HandleValue, Rights),
    Transfer(HandleValue, RegionId),
    Rehome(HandleValue),
    Read(HandleValue),
    Write(HandleValue, u64),
    Revoke(HandleValue),
    Release(HandleValue),
    Cancel(RegionId),
    CancelWith {
        region: RegionId,
        kind: CancelKind,
        sub_reason: Option<CancelSubReason>,
    },
    Drain(RegionId),
    DrainUntil(RegionId, u64),
    FinishCleanup(RegionId),
    ExitMember(RegionId),
    ExpireDrain(RegionId),
    Finalize(RegionId),
    Close(RegionId),
}

/// Operation reply matching `fos-reference::Reply`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionReply {
    Done,
    Exited { leaked: usize },
    Child(RegionId),
    Permit(TicketId),
    Queued(TicketId),
    Entered(GuestId),
    Handle(HandleValue),
    Value(u64),
}

/// Independent verification fault reported by `RegionRuntime::verify_invariants`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvariantViolation {
    QuiescenceChildLive(RegionId),
    QuiescenceGuestPresent(RegionId),
    QuiescenceObligationPending(RegionId),
    QuiescenceHandleSurviving(RegionId),
    QuiescenceHomeObjectUnrevoked(RegionId),
    QuiescenceClosedBalanceNonZero(RegionId),
    BudgetCostConservation(RegionId),
    BudgetCpuConservation(RegionId),
    BudgetTrafficConservation(RegionId),
    BudgetMemoryGuaranteeConservation(RegionId),
    OwnershipCensusMismatch {
        region: RegionId,
        expected: u64,
        observed: u64,
    },
    ObligationLeakUnrecorded(TicketId),
    TombstoneMissing(RegionId),
    /// A close or a leak still to come has no room for its record.
    CloseNotPaidFor,
    /// The cleanup of this region left something behind.
    CleanupMissed(RegionId),
}

/// Independent census of active regions vs tombstones (`fos-5f7m`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionCensus {
    pub live_regions: usize,
    pub closed_tombstones: usize,
    pub active_guests: usize,
    pub reserved_obligations: usize,
    pub leaked_obligations: usize,
    pub live_handles: usize,
    pub active_consumers_on_revoked: usize,
}

/// Disjoint region-accounting core implementing `fos_nucleus_object::RegionAccounting`
/// so `RegionRuntime` delegates all object/handle ops directly to `ObjectManager`.
pub struct RegionCore {
    pub now: u64,
    pub page_size: u32,
    accounts: FallibleVec<RegionAccount>,
    scratch_load: FallibleVec<u128>,
    guests: FallibleVec<GuestFrame>,
    lock_state: CpuLockState,
}

impl RegionCore {
    fn new(
        grant: Budget,
        funded_close: bool,
        page_size: u32,
        budget: &mut AllocBudget,
    ) -> Result<Self, RegionError> {
        if !SUPPORTED_PAGE_SIZES.contains(&page_size) {
            return Err(RegionError::InvalidPageSize);
        }
        if grant.memory_guarantee > grant.memory_limit {
            return Err(RegionError::Exhausted);
        }
        let mut root = RegionAccount::new(None, 0, grant);
        if grant.deadline == 0 {
            root.request_cancel(CancelRequest::of(CancelKind::Deadline));
        }
        if funded_close {
            root.cpu_protected = Some(0);
            root.admit(0, 1)?;
        }
        let lock_state = CpuLockState::try_new(0, 8, 4)?;
        let mut accounts = FallibleVec::new();
        accounts.try_push(root, budget)?;
        let mut scratch_load = FallibleVec::new();
        scratch_load.try_push(0, budget)?;
        Ok(Self {
            now: 0,
            page_size,
            accounts,
            scratch_load,
            guests: FallibleVec::new(),
            lock_state,
        })
    }

    pub fn accounts(&self) -> &[RegionAccount] {
        self.accounts.as_slice()
    }

    pub fn guests(&self) -> &[GuestFrame] {
        self.guests.as_slice()
    }

    pub fn account(&self, id: RegionId) -> Result<&RegionAccount, RegionError> {
        self.accounts.get(id).ok_or(RegionError::NoRegion)
    }

    /// Check the admission fence without creating or charging a member.
    pub fn open(&self, id: RegionId) -> Result<(), RegionError> {
        if self.account(id)?.phase != RegionPhase::Open {
            return Err(RegionError::Closing);
        }
        Ok(())
    }

    fn is_descendant(&self, mut candidate: RegionId, ancestor: RegionId) -> bool {
        while candidate > ancestor {
            let Some(parent) = self
                .accounts
                .as_slice()
                .get(candidate)
                .and_then(|a| a.parent)
            else {
                return false;
            };
            if parent == ancestor {
                return true;
            }
            candidate = parent;
        }
        false
    }

    fn top_guest(&self, home: RegionId) -> Option<usize> {
        self.guests
            .as_slice()
            .iter()
            .rposition(|g| g.active && g.home == home)
    }

    fn at_home(&self, id: RegionId) -> Result<(), RegionError> {
        if self.top_guest(id).is_some() {
            return Err(RegionError::Busy);
        }
        Ok(())
    }

    fn has_visitors(&self, region: RegionId) -> bool {
        self.guests
            .as_slice()
            .iter()
            .any(|g| g.active && g.region == region)
    }

    fn payer_mut(&mut self, id: RegionId) -> Result<&mut RegionAccount, RegionError> {
        self.open(id)?;
        self.at_home(id)?;
        self.accounts.get_mut(id).ok_or(RegionError::NoRegion)
    }

    fn current_guest(&self, id: GuestId) -> Result<GuestFrame, RegionError> {
        let g = self
            .guests
            .get(id.0)
            .copied()
            .filter(|g| g.active)
            .ok_or(RegionError::Stale)?;
        if self.top_guest(g.home) != Some(id.0) {
            return Err(RegionError::Busy);
        }
        Ok(g)
    }

    fn guest_region(&self, id: GuestId) -> Result<RegionId, RegionError> {
        let guest = self.current_guest(id)?;
        self.open(guest.home)?;
        self.open(guest.region)?;
        Ok(guest.region)
    }

    fn guest_payer_mut(&mut self, id: GuestId) -> Result<&mut RegionAccount, RegionError> {
        let region = self.guest_region(id)?;
        self.accounts.get_mut(region).ok_or(RegionError::NoRegion)
    }

    fn retire_guest(&mut self, index: usize) {
        let region = {
            let frame = match self.guests.get_mut(index) {
                Some(f) => f,
                None => return,
            };
            frame.active = false;
            frame.region
        };
        if matches!(
            self.accounts.get(region).map(|a| a.cleanup),
            Some(CleanupState::GuestsUntil(_))
        ) && !self.has_visitors(region)
            && let Some(acc) = self.accounts.get_mut(region)
        {
            acc.cleanup = CleanupState::Finished;
        }
    }

    /// Zero-allocation hierarchical memory guarantee/limit projection (DEC-51).
    fn project_memory(
        &mut self,
        dest: RegionId,
        add_units: u64,
        src: Option<RegionId>,
        sub_units: u64,
    ) -> Result<(), RegionError> {
        let count = self.accounts.len();
        debug_assert_eq!(self.scratch_load.len(), count);
        for id in 0..count {
            let local = u128::from(self.accounts.as_slice()[id].memory_local);
            if let Some(slot) = self.scratch_load.get_mut(id) {
                *slot = local;
            }
        }
        if let Some(owner) = src {
            let slot = self
                .scratch_load
                .get_mut(owner)
                .ok_or(RegionError::NoRegion)?;
            *slot = slot
                .checked_sub(u128::from(sub_units))
                .ok_or(RegionError::Exhausted)?;
        }
        {
            let slot = self
                .scratch_load
                .get_mut(dest)
                .ok_or(RegionError::NoRegion)?;
            *slot = slot
                .checked_add(u128::from(add_units))
                .ok_or(RegionError::Exhausted)?;
        }
        // Children are always allocated after their parents.
        for id in (0..count).rev() {
            let acc = &self.accounts.as_slice()[id];
            if acc.phase == RegionPhase::Closed {
                continue;
            }
            let cur = self.scratch_load.as_slice()[id];
            if cur > u128::from(acc.grant.memory_limit) {
                return Err(RegionError::Exhausted);
            }
            if let Some(parent) = acc.parent {
                let contrib = cur.max(u128::from(acc.grant.memory_guarantee));
                let pslot = self
                    .scratch_load
                    .get_mut(parent)
                    .ok_or(RegionError::NoRegion)?;
                *pslot = pslot.checked_add(contrib).ok_or(RegionError::Exhausted)?;
            }
        }
        Ok(())
    }
}

impl RegionAccounting for RegionCore {
    fn region_phase(&self, region: RegionId) -> Result<RegionPhase, ObjectError> {
        Ok(self
            .accounts
            .get(region)
            .ok_or(ObjectError::NoRegion)?
            .phase)
    }

    fn is_cleanup_fenced(&self, region: RegionId) -> Result<bool, ObjectError> {
        Ok(self
            .accounts
            .get(region)
            .ok_or(ObjectError::NoRegion)?
            .user_fenced())
    }

    fn is_member_at_home(&self, region: RegionId) -> Result<bool, ObjectError> {
        let _ = self.accounts.get(region).ok_or(ObjectError::NoRegion)?;
        Ok(self.top_guest(region).is_none())
    }

    fn is_same_process_ancestor(
        &self,
        child: RegionId,
        ancestor: RegionId,
    ) -> Result<bool, ObjectError> {
        let c = self.accounts.get(child).ok_or(ObjectError::NoRegion)?;
        let a = self.accounts.get(ancestor).ok_or(ObjectError::NoRegion)?;
        if child == ancestor || c.process_id != a.process_id {
            return Ok(false);
        }
        let mut cursor = c.parent;
        let mut hops = 0usize;
        while let Some(p) = cursor {
            if p == ancestor {
                return Ok(true);
            }
            hops += 1;
            if hops > self.accounts.len() {
                return Ok(false);
            }
            cursor = self.accounts.get(p).ok_or(ObjectError::NoRegion)?.parent;
        }
        Ok(false)
    }

    fn charge_local(
        &mut self,
        region: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        let _ = self.accounts.get(region).ok_or(ObjectError::NoRegion)?;
        if memory_units > 0 {
            self.project_memory(region, memory_units, None, 0)
                .map_err(|_| ObjectError::BudgetExhausted)?;
        }
        let acc = self.accounts.get_mut(region).ok_or(ObjectError::NoRegion)?;
        acc.admit(0, teardown_units)
            .map_err(|_| ObjectError::BudgetExhausted)?;
        acc.memory_local = acc
            .memory_local
            .checked_add(memory_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        Ok(())
    }

    fn refund_local(&mut self, region: RegionId, memory_units: u64, teardown_units: u64) {
        if let Some(acc) = self.accounts.get_mut(region) {
            acc.memory_local = acc.memory_local.saturating_sub(memory_units);
            acc.refund_teardown(teardown_units);
        }
    }

    fn spend_teardown(&mut self, region: RegionId, teardown_units: u64) {
        if let Some(acc) = self.accounts.get_mut(region) {
            acc.charge_teardown(teardown_units);
        }
    }

    fn move_charge(
        &mut self,
        src: RegionId,
        dst: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        if src == dst {
            let _ = self.accounts.get(src).ok_or(ObjectError::NoRegion)?;
            return Ok(());
        }
        // Strict ascending `RegionId` lock ordering via CpuLockState (§7.3, DEC-52).
        let (first, second) = if src < dst { (src, dst) } else { (dst, src) };
        let mut lock_budget = AllocBudget::unlimited();
        self.lock_state.acquire(
            LockClass::PageTable(first as u64),
            &mut lock_budget,
            &NoopYield,
        )?;
        if let Err(e) = self.lock_state.acquire(
            LockClass::PageTable(second as u64),
            &mut lock_budget,
            &NoopYield,
        ) {
            self.lock_state
                .release(LockClass::PageTable(first as u64), &NoopYield)
                .expect("first page-table lock just acquired must release cleanly");
            return Err(e.into());
        }

        let res = (|| {
            let src_local = self
                .accounts
                .get(src)
                .ok_or(ObjectError::NoRegion)?
                .memory_local;
            let _ = self.accounts.get(dst).ok_or(ObjectError::NoRegion)?;
            if src_local < memory_units {
                return Err(ObjectError::BudgetExhausted);
            }
            if memory_units > 0 {
                self.project_memory(dst, memory_units, Some(src), memory_units)
                    .map_err(|_| ObjectError::BudgetExhausted)?;
            }
            // Receiver pays BEFORE source is refunded (§7.5).
            {
                let dst_mut = self.accounts.get_mut(dst).ok_or(ObjectError::NoRegion)?;
                dst_mut
                    .admit(0, teardown_units)
                    .map_err(|_| ObjectError::BudgetExhausted)?;
                dst_mut.memory_local = dst_mut
                    .memory_local
                    .checked_add(memory_units)
                    .ok_or(ObjectError::BudgetExhausted)?;
            }
            {
                let src_mut = self.accounts.get_mut(src).ok_or(ObjectError::NoRegion)?;
                src_mut.memory_local -= memory_units;
                src_mut.refund_teardown(teardown_units);
            }
            Ok(())
        })();

        self.lock_state
            .release(LockClass::PageTable(second as u64), &NoopYield)
            .expect("second page-table lock just acquired must release cleanly");
        self.lock_state
            .release(LockClass::PageTable(first as u64), &NoopYield)
            .expect("first page-table lock just acquired must release cleanly");
        res
    }
}

/// Complete scheduler-free Nucleus Region + Obligation + Budget + Object runtime (`NUC.02`).
pub struct RegionRuntime {
    pub core: RegionCore,
    pub objects: ObjectManager,
    pub table_id: TableId,
    obligations: FallibleVec<ObligationRecord>,
    leak_faults: FallibleVec<ObligationLeakRecord>,
    closed_events: FallibleVec<RegionClosedEvent>,
    cancel_evidence: FallibleVec<RegionCancelEvidence>,
    /// Obligations that nobody has settled yet. `leak_faults` keeps room for each.
    unsettled: usize,
}

/// A short borrow for process setup and handle calls. The scheduler keeps
/// exclusive control of the region clock, cancellation and timer teardown.
pub struct ProcessAccess<'a>(&'a mut RegionRuntime);

impl ProcessAccess<'_> {
    pub fn inspect(&self) -> &RegionRuntime {
        self.0
    }

    pub fn carve_process(
        &mut self,
        parent: RegionId,
        grant: Budget,
        max_slots: usize,
        max_generation: u64,
        budget: &mut AllocBudget,
    ) -> Result<(RegionId, TableId), RegionError> {
        self.0
            .carve_process(parent, grant, max_slots, max_generation, budget)
    }

    pub fn transfer(
        &mut self,
        spec: TransferSpec,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        self.0.objects.transfer(&mut self.0.core, spec, budget)
    }

    pub fn write_value(
        &mut self,
        table: TableId,
        handle: HandleValue,
        value: u64,
    ) -> Result<(), ObjectError> {
        self.0
            .objects
            .write_value(&self.0.core, table, handle, value)
    }

    pub fn native_handle_call(
        &mut self,
        region: RegionId,
        table: TableId,
        bits: u64,
        operation: gateway::HandleOperation,
        budget: &mut AllocBudget,
    ) -> gateway::AbiOutcome {
        self.0
            .native_handle_call(region, table, bits, operation, budget)
    }

    pub fn create_object(
        &mut self,
        table_id: TableId,
        home: RegionId,
        opts: fos_nucleus_object::CreateOptions,
        region_target: Option<RegionId>,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        self.0
            .objects
            .create_object(&mut self.0.core, table_id, home, opts, region_target, budget)
    }

    pub fn release_handle(
        &mut self,
        table: TableId,
        handle: HandleValue,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        self.0.objects.release(&mut self.0.core, table, handle, budget)
    }

    pub fn revoke_whole_object(
        &mut self,
        table: TableId,
        handle: HandleValue,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<fos_nucleus_object::RevokeOutcome, ObjectError> {
        self.0.objects.revoke_whole_object(
            &mut self.0.core,
            table,
            handle,
            max_teardown_steps,
            budget,
        )
    }

    pub fn carve_subregion(
        &mut self,
        parent: RegionId,
        grant: Budget,
        budget: &mut AllocBudget,
    ) -> Result<RegionId, RegionError> {
        self.0
            .carve(parent, grant, None, None, budget)
            .map(|(child, _)| child)
    }

    pub fn create_escrow_table(
        &mut self,
        region: RegionId,
        max_slots: usize,
        budget: &mut AllocBudget,
    ) -> Result<TableId, ObjectError> {
        let process_id = self
            .0
            .core
            .account(region)
            .map_err(|_| ObjectError::NoRegion)?
            .process_id;
        self.0
            .objects
            .create_table(process_id, max_slots, u64::from(u32::MAX), budget)
    }
}

impl RegionRuntime {
    pub fn process_access(&mut self) -> ProcessAccess<'_> {
        ProcessAccess(self)
    }

    /// Construct a new runtime with cost-only root grant (`fos-reference::Model::new`).
    pub fn new_cost(
        cost_grant: u64,
        page_size: u32,
        budget: &mut AllocBudget,
    ) -> Result<Self, RegionError> {
        Self::with_budget(Budget::cost(cost_grant), false, page_size, budget)
    }

    /// Construct a new runtime with full `Budget` and optional funded close reserves (`fos-7t7q`).
    pub fn with_budget(
        grant: Budget,
        funded_close: bool,
        page_size: u32,
        budget: &mut AllocBudget,
    ) -> Result<Self, RegionError> {
        let core = RegionCore::new(grant, funded_close, page_size, budget)?;
        let mut objects = ObjectManager::new(false);
        let table_id = objects.create_table(0, usize::MAX, u64::MAX, budget)?;
        Ok(Self {
            core,
            objects,
            table_id,
            obligations: FallibleVec::new(),
            leak_faults: FallibleVec::new(),
            closed_events: FallibleVec::new(),
            cancel_evidence: FallibleVec::new(),
            unsettled: 0,
        })
    }

    pub fn obligations(&self) -> &[ObligationRecord] {
        self.obligations.as_slice()
    }

    pub fn leak_faults(&self) -> &[ObligationLeakRecord] {
        self.leak_faults.as_slice()
    }

    pub fn closed_events(&self) -> &[RegionClosedEvent] {
        self.closed_events.as_slice()
    }

    pub fn cancel_evidence(&self) -> &[RegionCancelEvidence] {
        self.cancel_evidence.as_slice()
    }

    pub fn accounts(&self) -> &[RegionAccount] {
        self.core.accounts()
    }

    pub fn guests(&self) -> &[GuestFrame] {
        self.core.guests()
    }

    pub fn now(&self) -> u64 {
        self.core.now
    }

    /// First wake needed by the region tree, independent of runnable threads.
    pub fn next_deadline(&self) -> Option<u64> {
        self.accounts()
            .iter()
            .filter_map(|account| match account.cleanup {
                CleanupState::PendingUntil(at) | CleanupState::GuestsUntil(at) => Some(at),
                _ if account.phase == RegionPhase::Open && account.grant.deadline != u64::MAX => {
                    Some(account.grant.deadline)
                }
                _ => None,
            })
            .min()
    }

    pub fn page_size(&self) -> u32 {
        self.core.page_size
    }

    fn has_reservations(&self, region: RegionId) -> bool {
        self.obligations
            .as_slice()
            .iter()
            .any(|t| t.owner == region && t.decision == ObligationDecision::Reserved)
    }

    /// Fund a process root and publish its first handle table together.
    /// Account indices are never reused, even after closure. The index of
    /// the root thus names the process for all of its ordinary descendants.
    pub fn carve_process(
        &mut self,
        parent: RegionId,
        grant: Budget,
        max_slots: usize,
        max_generation: u64,
        budget: &mut AllocBudget,
    ) -> Result<(RegionId, TableId), RegionError> {
        let (child, table) = self.carve(
            parent,
            grant,
            None,
            Some((max_slots, max_generation)),
            budget,
        )?;
        Ok((child, table.ok_or(RegionError::Denied)?))
    }

    fn carve(
        &mut self,
        parent: RegionId,
        grant: Budget,
        grace: Option<u64>,
        process_table: Option<(usize, u64)>,
        budget: &mut AllocBudget,
    ) -> Result<(RegionId, Option<TableId>), RegionError> {
        let now = self.core.now;
        self.core.open(parent)?;
        self.core.at_home(parent)?;
        let mut left = self.core.account(parent)?.clone();
        let mut child = RegionAccount::new(Some(parent), left.process_id, grant);
        left.grant_to_child(&mut child, grant, grace, now, || {
            if grant.memory_guarantee == 0 {
                return Ok(());
            }
            self.core
                .project_memory(parent, grant.memory_guarantee, None, 0)
        })?;
        let id = self.core.accounts.len();
        if process_table.is_some() {
            child.process_id = u64::try_from(id).map_err(|_| RegionError::Exhausted)?;
        }
        child.parent = Some(parent);
        let process_id = child.process_id;

        // Closing must not need memory (plan §7.5, "Paying for close"): the two records
        // of every close still to come, this region's included, get their room now. All
        // accounts but the root close once, and the root stands for the one opened here.
        let closes = self.core.accounts.len() - self.closed_events.len();
        self.closed_events.try_reserve(closes, budget)?;
        self.cancel_evidence.try_reserve(closes, budget)?;
        // Allocate vectors fallibly with rollback before modifying parent balances.
        self.core.scratch_load.try_push(0, budget)?;
        if let Err(err) = self.core.accounts.try_push(child, budget) {
            let _ = self.core.scratch_load.pop();
            return Err(err.into());
        }
        let table = if let Some((slots, generation)) = process_table {
            match self
                .objects
                .create_table(process_id, slots, generation, budget)
            {
                Ok(table) => Some(table),
                Err(err) => {
                    let _ = self.core.accounts.pop();
                    let _ = self.core.scratch_load.pop();
                    return Err(err.into());
                }
            }
        } else {
            None
        };

        *self.core.accounts.get_mut(parent).expect("parent checked") = left;
        Ok((id, table))
    }

    fn enter_guest(
        &mut self,
        home: RegionId,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, RegionError> {
        self.core.open(home)?;
        self.core.open(region)?;
        let target = self.core.account(region)?;
        if region == home || target.cpu_protected.is_none() {
            return Err(RegionError::Denied);
        }
        if let Some(index) = self.core.top_guest(home) {
            let outer = self.core.guests.as_slice()[index].region;
            self.core.open(outer)?;
            if target.parent != Some(outer) {
                return Err(RegionError::Denied);
            }
        }
        let id = GuestId(self.core.guests.len());
        self.core.guests.try_push(
            GuestFrame {
                home,
                region,
                active: true,
            },
            budget,
        )?;
        if let Err(err) = self
            .core
            .accounts
            .get_mut(region)
            .expect("target checked")
            .admit(0, 1)
        {
            let _ = self.core.guests.pop();
            return Err(err);
        }
        Ok(RegionReply::Entered(id))
    }

    fn reserve_obligation(
        &mut self,
        owner: RegionId,
        kind: ObligationKind,
        amount: u64,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, RegionError> {
        if kind == ObligationKind::ServiceTurn {
            return Err(RegionError::Denied);
        }
        self.core.open(owner)?;
        self.core.at_home(owner)?;
        let next_escrow = self
            .core
            .account(owner)?
            .escrow
            .checked_add(amount)
            .ok_or(RegionError::Exhausted)?;
        self.reserve_leak_record(budget)?;
        let id = self.obligations.len();
        self.obligations.try_push(
            ObligationRecord {
                id,
                owner,
                holder: ObligationHolder::SoleMember(owner),
                kind,
                amount,
                decision: ObligationDecision::Reserved,
            },
            budget,
        )?;
        let payer = self.core.accounts.get_mut(owner).expect("owner checked");
        if let Err(err) = payer.admit(amount, 1) {
            let _ = self.obligations.pop();
            return Err(err);
        }
        payer.escrow = next_escrow;
        self.unsettled += 1;
        Ok(RegionReply::Permit(id))
    }

    fn settle(&mut self, id: TicketId, commit: bool) -> Result<(), RegionError> {
        let ticket = *self.obligations.get(id).ok_or(RegionError::NoTicket)?;
        if ticket.kind == ObligationKind::ServiceTurn {
            return Err(RegionError::Denied);
        }
        if ticket.decision != ObligationDecision::Reserved {
            return Err(RegionError::Settled);
        }
        let acc = self.core.account(ticket.owner)?;
        if acc.user_fenced() || (commit && acc.phase != RegionPhase::Open) {
            return Err(RegionError::Closing);
        }
        self.core.at_home(ticket.owner)?;

        let rec = self.obligations.get_mut(id).expect("ticket checked");
        let acc_mut = self
            .core
            .accounts
            .get_mut(ticket.owner)
            .expect("owner checked");
        acc_mut.escrow -= ticket.amount;
        acc_mut.refund_teardown(1);
        if commit {
            acc_mut.spent += ticket.amount;
            rec.decision = ObligationDecision::Committed;
        } else {
            acc_mut.free += ticket.amount;
            rec.decision = ObligationDecision::Aborted;
        }
        self.unsettled -= 1;
        Ok(())
    }

    fn queue_service(
        &mut self,
        payer: Payer,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, RegionError> {
        let owner = match payer {
            Payer::Member(home) => {
                self.core.open(home)?;
                self.core.at_home(home)?;
                home
            }
            Payer::Guest(gid) => self.core.guest_region(gid)?,
        };
        if self.core.account(owner)?.cpu_protected.is_none() {
            return Err(RegionError::Denied);
        }
        self.reserve_leak_record(budget)?;
        let id = self.obligations.len();
        self.obligations.try_push(
            ObligationRecord {
                id,
                owner,
                holder: ObligationHolder::Scheduler(payer),
                kind: ObligationKind::ServiceTurn,
                amount: 0,
                decision: ObligationDecision::Reserved,
            },
            budget,
        )?;
        if let Err(err) = self
            .core
            .accounts
            .get_mut(owner)
            .expect("owner checked")
            .admit(0, 1)
        {
            let _ = self.obligations.pop();
            return Err(err);
        }
        self.unsettled += 1;
        Ok(RegionReply::Queued(id))
    }

    /// Room for the leak records of all unsettled obligations and of one more, so that
    /// reporting a leak while a region closes needs no memory.
    fn reserve_leak_record(&mut self, budget: &mut AllocBudget) -> Result<(), RegionError> {
        Ok(self.leak_faults.try_reserve(self.unsettled + 1, budget)?)
    }

    fn retire_service(
        &mut self,
        id: TicketId,
        abandoned: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), RegionError> {
        let ticket = *self.obligations.get(id).ok_or(RegionError::NoTicket)?;
        if ticket.kind != ObligationKind::ServiceTurn {
            return Err(RegionError::Denied);
        }
        if ticket.decision != ObligationDecision::Reserved {
            return Err(RegionError::Settled);
        }
        if abandoned {
            self.leak_faults.try_push(
                ObligationLeakRecord {
                    ticket: id,
                    kind: ticket.kind,
                    holder: ticket.holder,
                    region: ticket.owner,
                    amount: ticket.amount,
                },
                budget,
            )?;
            self.core
                .accounts
                .get_mut(ticket.owner)
                .expect("owner checked")
                .charge_teardown(1);
            self.obligations
                .get_mut(id)
                .expect("ticket checked")
                .decision = ObligationDecision::Leaked;
        } else {
            self.core
                .accounts
                .get_mut(ticket.owner)
                .expect("owner checked")
                .refund_teardown(1);
            self.obligations
                .get_mut(id)
                .expect("ticket checked")
                .decision = ObligationDecision::Retired;
        }
        self.unsettled -= 1;
        Ok(())
    }

    fn cancel_subtree(&mut self, id: RegionId) -> Result<(), RegionError> {
        self.core.open(id)?;
        self.apply_cancel_subtree(id, CancelRequest::of(CancelKind::User))
    }

    fn cancel_with_subtree(
        &mut self,
        id: RegionId,
        req: CancelRequest,
    ) -> Result<(), RegionError> {
        if id == ROOT_REGION && req.kind == CancelKind::User {
            return Err(RegionError::Denied);
        }
        if self.core.account(id)?.phase == RegionPhase::Closed {
            return Err(RegionError::WrongPhase);
        }
        self.apply_cancel_subtree(id, req)
    }

    fn apply_cancel_subtree(
        &mut self,
        id: RegionId,
        req: CancelRequest,
    ) -> Result<(), RegionError> {
        self.core
            .accounts
            .get_mut(id)
            .ok_or(RegionError::NoRegion)?
            .request_cancel(req);
        let desc_req = req.for_descendant();
        let count = self.core.accounts.len();
        for child in id + 1..count {
            if self.core.is_descendant(child, id)
                && let Some(acc) = self.core.accounts.get_mut(child)
            {
                acc.request_cancel(desc_req);
            }
        }
        Ok(())
    }

    fn finish_member(
        &mut self,
        id: RegionId,
        exiting: bool,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, RegionError> {
        let acc = self.core.account(id)?;
        let (RegionPhase::Draining, CleanupState::PendingUntil(deadline)) =
            (acc.phase, acc.cleanup)
        else {
            return Err(RegionError::WrongPhase);
        };
        if !exiting && (self.has_reservations(id) || self.core.top_guest(id).is_some()) {
            return Err(RegionError::Busy);
        }
        let mut leaked = 0usize;
        if exiting {
            // Phase 1: record every leak BEFORE mutating any guest, account, or obligation.
            // Taking the obligation reserved this room; were it missing, nothing changes.
            let mut pushed_leaks = 0usize;
            let total_tickets = self.obligations.len();
            for tid in 0..total_tickets {
                let t = self.obligations.as_slice()[tid];
                if t.holder == ObligationHolder::SoleMember(id)
                    && t.decision == ObligationDecision::Reserved
                {
                    if let Err(err) = self.leak_faults.try_push(
                        ObligationLeakRecord {
                            ticket: tid,
                            kind: t.kind,
                            holder: t.holder,
                            region: t.owner,
                            amount: t.amount,
                        },
                        budget,
                    ) {
                        for _ in 0..pushed_leaks {
                            let _ = self.leak_faults.pop();
                        }
                        return Err(err.into());
                    }
                    pushed_leaks += 1;
                }
            }

            // Phase 2 (100% infallible): unwind guest frames in LIFO order and settle leaked permits.
            for idx in (0..self.core.guests.len()).rev() {
                let g = self.core.guests.as_slice()[idx];
                if g.active && g.home == id {
                    if let Some(entered) = self.core.accounts.get_mut(g.region) {
                        entered.charge_teardown(1);
                    }
                    self.core.retire_guest(idx);
                }
            }
            for tid in 0..total_tickets {
                let t = self.obligations.as_slice()[tid];
                if t.holder == ObligationHolder::SoleMember(id)
                    && t.decision == ObligationDecision::Reserved
                {
                    if let Some(payer) = self.core.accounts.get_mut(t.owner) {
                        payer.escrow -= t.amount;
                        payer.free += t.amount;
                        payer.charge_teardown(1);
                    }
                    if let Some(rec) = self.obligations.get_mut(tid) {
                        rec.decision = ObligationDecision::Leaked;
                    }
                    self.unsettled -= 1;
                    leaked += 1;
                }
            }
            debug_assert_eq!(leaked, pushed_leaks);
        }
        let has_visitors = self.core.has_visitors(id);
        if let Some(acc_mut) = self.core.accounts.get_mut(id) {
            acc_mut.cleanup = if has_visitors {
                CleanupState::GuestsUntil(deadline)
            } else {
                CleanupState::Finished
            };
        }
        if exiting {
            Ok(RegionReply::Exited { leaked })
        } else {
            Ok(RegionReply::Done)
        }
    }

    /// One slice of the cleanup of a region in Finalizing: look at `steps` places for its
    /// handles, objects and consumers. Says whether it is clean. `Busy` means that a device still
    /// works on an object. `Close` does what is left.
    pub fn clean(
        &mut self,
        id: RegionId,
        steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<bool, RegionError> {
        let acc = self.core.account(id)?;
        if acc.phase != RegionPhase::Finalizing {
            return Err(RegionError::WrongPhase);
        }
        if acc.parent.is_none() {
            return Err(RegionError::Denied);
        }
        let mut place = acc.cleaned;
        let outcome = self
            .objects
            .clean_region(&mut self.core, id, &mut place, steps, budget);
        if let Some(acc) = self.core.accounts.get_mut(id) {
            acc.cleaned = place;
        }
        match outcome? {
            Cleanup::Retired => Ok(true),
            Cleanup::More => Ok(false),
            Cleanup::InUse => Err(RegionError::Busy),
        }
    }

    fn advance_phase(
        &mut self,
        id: RegionId,
        expected: RegionPhase,
        budget: &mut AllocBudget,
    ) -> Result<(), RegionError> {
        let acc = self.core.account(id)?.clone();
        if acc.phase != expected {
            return Err(RegionError::WrongPhase);
        }
        let next = match expected {
            RegionPhase::Closing => RegionPhase::Draining,
            RegionPhase::Draining => {
                if acc.cleanup == CleanupState::Expired {
                    return Err(RegionError::ForcedFinalizationRequired);
                }
                let live_children = self
                    .core
                    .accounts
                    .as_slice()
                    .iter()
                    .any(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed);
                let active_guest_link = self
                    .core
                    .guests
                    .as_slice()
                    .iter()
                    .any(|g| g.active && (g.home == id || g.region == id));
                if matches!(
                    acc.cleanup,
                    CleanupState::PendingUntil(_) | CleanupState::GuestsUntil(_)
                ) || live_children
                    || self.has_reservations(id)
                    || active_guest_link
                {
                    return Err(RegionError::Busy);
                }
                RegionPhase::Finalizing
            }
            RegionPhase::Finalizing => {
                let parent = acc.parent.ok_or(RegionError::Denied)?;
                let p = self.core.account(parent)?;
                let available_traffic = p.traffic_free.checked_add(acc.traffic_free)?;
                let spent_traffic = p.traffic_spent.checked_add(acc.traffic_spent)?;

                let leaked_here = self
                    .obligations
                    .as_slice()
                    .iter()
                    .filter(|t| t.owner == id && t.decision == ObligationDecision::Leaked)
                    .count();
                let outcome = match acc.first_cancel {
                    Some(kind) => RegionOutcome::Cancelled(kind),
                    None if leaked_here > 0 => RegionOutcome::Faulted,
                    None => RegionOutcome::Ok,
                };

                // Take the closed event & cancel-evidence slots, whose room `carve` reserved,
                // BEFORE retiring objects or mutating balances, then populate final balances
                // from LIVE post-teardown state!
                let event_idx = self.closed_events.len();
                self.closed_events.try_push(
                    RegionClosedEvent {
                        region: id,
                        parent,
                        returned_cost: 0,
                        returned_cpu: 0,
                        returned_memory_guarantee: acc.grant.memory_guarantee,
                        charged_cost_spent: 0,
                        charged_cpu_spent: 0,
                        outcome,
                    },
                    budget,
                )?;
                if let Err(err) = self.cancel_evidence.try_push(
                    RegionCancelEvidence {
                        region: id,
                        parent,
                        outcome,
                        cancel_kind: acc.first_cancel,
                        cancel_sub_reason: acc.cancel_sub_reason,
                    },
                    budget,
                ) {
                    let _ = self.closed_events.pop();
                    return Err(err.into());
                }

                // What the slices before have left.
                if let Err(err) = self.clean(id, usize::MAX, budget) {
                    let _ = self.cancel_evidence.pop();
                    let _ = self.closed_events.pop();
                    return Err(err);
                }

                // Re-read LIVE post-teardown balances so any teardown CPU spent by the cleanup
                // (e.g. foreign consumer teardown) is reflected exactly.
                let retiring = self.core.accounts.get_mut(id).expect("region checked");
                let returned = retiring.end();
                retiring.tombstone = Some(RegionTombstone {
                    region: id,
                    parent: Some(parent),
                    outcome,
                    first_cancel: retiring.first_cancel,
                    cancel_sub_reason: retiring.cancel_sub_reason,
                    historical_grant: retiring.grant,
                    final_cost_spent: returned.spent,
                    final_cpu_spent: returned.cpu_spent,
                    final_traffic_spent: retiring.traffic_spent,
                    leaked_obligations: leaked_here,
                });

                if let Some(ev) = self.closed_events.get_mut(event_idx) {
                    ev.returned_cost = returned.free;
                    ev.returned_cpu = returned.cpu;
                    ev.returned_memory_guarantee = returned.guarantee;
                    ev.charged_cost_spent = returned.spent;
                    ev.charged_cpu_spent = returned.cpu_spent;
                }

                let p_mut = self.core.accounts.get_mut(parent).expect("parent checked");
                p_mut.traffic_free = available_traffic;
                p_mut.traffic_spent = spent_traffic;
                p_mut.take_back(returned);
                RegionPhase::Closed
            }
            _ => return Err(RegionError::WrongPhase),
        };
        self.core
            .accounts
            .get_mut(id)
            .expect("region checked")
            .phase = next;
        Ok(())
    }

    /// Execute one deterministic transition against the integrated `NUC.01` + `NUC.02` runtime.
    pub fn step(
        &mut self,
        op: RegionOp,
        budget: &mut AllocBudget,
    ) -> Result<RegionReply, RegionError> {
        match op {
            RegionOp::AdvanceTo(now) => {
                if now < self.core.now {
                    return Err(RegionError::ClockRegression);
                }
                self.core.now = now;
                let count = self.core.accounts.len();
                for id in 0..count {
                    if let Some(acc) = self.core.accounts.get_mut(id) {
                        if acc.grant.deadline <= now {
                            acc.request_cancel(CancelRequest::of(CancelKind::Deadline));
                        }
                        acc.cleanup.sample(now);
                    }
                }
                Ok(RegionReply::Done)
            }
            RegionOp::Carve(parent, cost) => self
                .carve(parent, Budget::cost(cost), None, None, budget)
                .map(|(id, _)| RegionReply::Child(id)),
            RegionOp::CarveBudget(parent, grant) => self
                .carve(parent, grant, None, None, budget)
                .map(|(id, _)| RegionReply::Child(id)),
            RegionOp::CarveWithGrace(parent, grant, units) => self
                .carve(parent, grant, Some(units), None, budget)
                .map(|(id, _)| RegionReply::Child(id)),
            RegionOp::Spend(id, amount) => {
                let payer = self.core.payer_mut(id)?;
                payer.spend(amount, 0, Traffic::ZERO)?;
                Ok(RegionReply::Done)
            }
            RegionOp::SpendCpu(id, amount) => {
                let payer = self.core.payer_mut(id)?;
                payer.spend(0, amount, Traffic::ZERO)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Charge(id, amount) => {
                self.core.payer_mut(id)?.spend(0, 0, amount)?;
                Ok(RegionReply::Done)
            }
            RegionOp::SpendCleanup(id, amount) => {
                self.core.at_home(id)?;
                let acc = self
                    .core
                    .accounts
                    .get_mut(id)
                    .ok_or(RegionError::NoRegion)?;
                acc.spend_grace(amount)?;
                Ok(RegionReply::Done)
            }
            RegionOp::EnterGuest { home, region } => self.enter_guest(home, region, budget),
            RegionOp::SpendGuestCpu(gid, units) => {
                let payer = self.core.guest_payer_mut(gid)?;
                payer.spend(0, units, Traffic::ZERO)?;
                Ok(RegionReply::Done)
            }
            RegionOp::ChargeGuest(gid, amount) => {
                self.core.guest_payer_mut(gid)?.spend(0, 0, amount)?;
                Ok(RegionReply::Done)
            }
            RegionOp::LeaveGuest(gid) => {
                let g = self.core.current_guest(gid)?;
                if self.core.account(g.home)?.cleanup == CleanupState::Expired {
                    return Err(RegionError::Closing);
                }
                if let Some(entered) = self.core.accounts.get_mut(g.region) {
                    entered.refund_teardown(1);
                }
                self.core.retire_guest(gid.0);
                Ok(RegionReply::Done)
            }
            RegionOp::Reserve(owner, amount) => {
                self.reserve_obligation(owner, ObligationKind::SemaphorePermit, amount, budget)
            }
            RegionOp::ReserveKind(owner, kind, amount) => {
                self.reserve_obligation(owner, kind, amount, budget)
            }
            RegionOp::Commit(id) => {
                self.settle(id, true)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Abort(id) => {
                self.settle(id, false)?;
                Ok(RegionReply::Done)
            }
            RegionOp::QueueService(payer) => self.queue_service(payer, budget),
            RegionOp::FinishService(id) => {
                self.retire_service(id, false, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::AbandonService(id) => {
                self.retire_service(id, true, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Create(home, value) => {
                let mut opts = CreateOptions::memory_object(value, 0);
                opts.initial_rights = Rights::MODEL_ALL.union(Rights::REHOME);
                let handle = self.objects.create_object(
                    &mut self.core,
                    self.table_id,
                    home,
                    opts,
                    None,
                    budget,
                )?;
                Ok(RegionReply::Handle(handle))
            }
            RegionOp::Duplicate(h, mask) => {
                let handle =
                    self.objects
                        .duplicate(&mut self.core, self.table_id, h, mask, budget)?;
                Ok(RegionReply::Handle(handle))
            }
            RegionOp::Transfer(h, target) => {
                let handle = self.objects.transfer(
                    &mut self.core,
                    TransferSpec {
                        src_table: self.table_id,
                        handle: h,
                        dst_table: self.table_id,
                        dst_region: target,
                        mask: None,
                    },
                    budget,
                )?;
                Ok(RegionReply::Handle(handle))
            }
            RegionOp::Rehome(h) => {
                let new_home = self
                    .objects
                    .table(self.table_id)
                    .ok()
                    .and_then(|table| table.slots().get(h.slot))
                    .and_then(|slot| match slot.state {
                        SlotState::Occupied(e) if e.slot_generation == h.generation => {
                            Some(e.owner)
                        }
                        _ => None,
                    })
                    .unwrap_or(ROOT_REGION);
                self.objects
                    .object_rehome(&mut self.core, self.table_id, h, new_home, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Read(h) => {
                let value = self.objects.read_value(&self.core, self.table_id, h)?;
                Ok(RegionReply::Value(value))
            }
            RegionOp::Write(h, value) => {
                self.objects
                    .write_value(&self.core, self.table_id, h, value)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Revoke(h) => {
                let _ = self.objects.revoke_whole_object(
                    &mut self.core,
                    self.table_id,
                    h,
                    usize::MAX,
                    budget,
                )?;
                Ok(RegionReply::Done)
            }
            RegionOp::Release(h) => {
                self.objects
                    .release(&mut self.core, self.table_id, h, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Cancel(id) => {
                if id == ROOT_REGION {
                    return Err(RegionError::Denied);
                }
                self.cancel_subtree(id)?;
                Ok(RegionReply::Done)
            }
            RegionOp::CancelWith {
                region,
                kind,
                sub_reason,
            } => {
                self.cancel_with_subtree(region, CancelRequest::new(kind, sub_reason))?;
                Ok(RegionReply::Done)
            }
            RegionOp::Drain(id) => {
                if self.core.account(id)?.cpu_grace.is_some() {
                    return Err(RegionError::WrongPhase);
                }
                self.advance_phase(id, RegionPhase::Closing, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::DrainUntil(id, deadline) => {
                self.advance_phase(id, RegionPhase::Closing, budget)?;
                let now = self.core.now;
                let acc = self.core.accounts.get_mut(id).expect("region checked");
                acc.cleanup = if acc.cpu_grace == Some(0) {
                    CleanupState::Expired
                } else {
                    CleanupState::PendingUntil(deadline)
                };
                acc.cleanup.sample(now);
                Ok(RegionReply::Done)
            }
            RegionOp::FinishCleanup(id) => self.finish_member(id, false, budget),
            RegionOp::ExitMember(id) => self.finish_member(id, true, budget),
            RegionOp::ExpireDrain(id) => {
                let acc = self
                    .core
                    .accounts
                    .get_mut(id)
                    .ok_or(RegionError::NoRegion)?;
                if acc.phase != RegionPhase::Draining
                    || matches!(acc.cleanup, CleanupState::Finished | CleanupState::Expired)
                    || acc.cpu_grace.is_some()
                {
                    return Err(RegionError::WrongPhase);
                }
                acc.cleanup = CleanupState::Expired;
                Ok(RegionReply::Done)
            }
            RegionOp::Finalize(id) => {
                self.advance_phase(id, RegionPhase::Draining, budget)?;
                Ok(RegionReply::Done)
            }
            RegionOp::Close(id) => {
                self.advance_phase(id, RegionPhase::Finalizing, budget)?;
                Ok(RegionReply::Done)
            }
        }
    }

    /// Independent census walking active regions, tombstones, guests, obligations, and handles (`fos-5f7m`).
    pub fn census(&self) -> RegionCensus {
        let mut live_regions = 0usize;
        let mut closed_tombstones = 0usize;
        for acc in self.core.accounts() {
            if acc.phase == RegionPhase::Closed {
                closed_tombstones += 1;
            } else {
                live_regions += 1;
            }
        }
        let active_guests = self.core.guests().iter().filter(|g| g.active).count();
        let reserved_obligations = self
            .obligations
            .as_slice()
            .iter()
            .filter(|t| t.decision == ObligationDecision::Reserved)
            .count();
        let leaked_obligations = self
            .obligations
            .as_slice()
            .iter()
            .filter(|t| t.decision == ObligationDecision::Leaked)
            .count();
        let obj_census = self.objects.census();
        RegionCensus {
            live_regions,
            closed_tombstones,
            active_guests,
            reserved_obligations,
            leaked_obligations,
            live_handles: obj_census.total_live_handles,
            active_consumers_on_revoked: obj_census.active_consumers_on_revoked_objects
                + obj_census.active_consumers_on_revoked_cells,
        }
    }

    /// Independent verification of FOS-INV-04 (quiescence), FOS-INV-05 (ownership census),
    /// FOS-INV-06 (obligation linearity/leak recording), and FOS-INV-07 (budget conservation).
    pub fn verify_invariants(&self) -> Result<(), InvariantViolation> {
        let accounts = self.core.accounts();

        let closes = accounts
            .iter()
            .filter(|a| a.parent.is_some() && a.phase != RegionPhase::Closed)
            .count();
        let leaks = self
            .obligations
            .as_slice()
            .iter()
            .filter(|t| t.decision == ObligationDecision::Reserved)
            .count();
        if self.unsettled != leaks
            || self.closed_events.capacity() - self.closed_events.len() < closes
            || self.cancel_evidence.capacity() - self.cancel_evidence.len() < closes
            || self.leak_faults.capacity() - self.leak_faults.len() < leaks
        {
            return Err(InvariantViolation::CloseNotPaidFor);
        }

        for (id, acc) in accounts.iter().enumerate() {
            let entries = self.objects.owned_entry_count(id);
            let ends = matches!(acc.phase, RegionPhase::Finalizing | RegionPhase::Closed);
            if (!ends && acc.cleaned != CleanupPlace::Start)
                || (acc.phase == RegionPhase::Closed && acc.cleaned != CleanupPlace::Clean)
                || !self.objects.is_clean_behind(id, acc.cleaned)
            {
                return Err(InvariantViolation::CleanupMissed(id));
            }
            if acc.phase == RegionPhase::Closed {
                if acc.tombstone.is_none() {
                    return Err(InvariantViolation::TombstoneMissing(id));
                }
                if accounts
                    .iter()
                    .any(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
                {
                    return Err(InvariantViolation::QuiescenceChildLive(id));
                }
                if self
                    .core
                    .guests()
                    .iter()
                    .any(|g| g.active && (g.home == id || g.region == id))
                {
                    return Err(InvariantViolation::QuiescenceGuestPresent(id));
                }
                if self
                    .obligations
                    .as_slice()
                    .iter()
                    .any(|t| t.owner == id && t.decision == ObligationDecision::Reserved)
                {
                    return Err(InvariantViolation::QuiescenceObligationPending(id));
                }
                if entries != 0 {
                    return Err(InvariantViolation::QuiescenceHandleSurviving(id));
                }
                if self
                    .objects
                    .objects()
                    .iter()
                    .any(|o| o.home == id && !o.revoked)
                {
                    return Err(InvariantViolation::QuiescenceHomeObjectUnrevoked(id));
                }
                if acc.free != 0
                    || acc.escrow != 0
                    || acc.cpu_free != 0
                    || acc.cpu_grace.is_some()
                    || acc.cpu_protected.unwrap_or(0) != 0
                    || acc.traffic_free != Traffic::ZERO
                    || acc.memory_local != 0
                    || acc.memory_unassigned != 0
                {
                    return Err(InvariantViolation::QuiescenceClosedBalanceNonZero(id));
                }
                continue;
            }

            // Live region conservation (FOS-INV-07) across cost, CPU, all 4 traffic dims, and memory guarantee.
            let mut child_cost: u128 = 0;
            let mut child_cpu: u128 = 0;
            let mut child_mem_guar: u128 = 0;
            let mut child_io_bytes: u128 = 0;
            let mut child_io_ops: u128 = 0;
            let mut child_net_bytes: u128 = 0;
            let mut child_audit_bytes: u128 = 0;
            for c in accounts {
                if c.parent == Some(id) && c.phase != RegionPhase::Closed {
                    child_cost += u128::from(c.grant.cost);
                    child_cpu += u128::from(c.grant.cpu);
                    child_mem_guar += u128::from(c.grant.memory_guarantee);
                    child_io_bytes += u128::from(c.grant.traffic.io_bytes);
                    child_io_ops += u128::from(c.grant.traffic.io_ops);
                    child_net_bytes += u128::from(c.grant.traffic.network_bytes);
                    child_audit_bytes += u128::from(c.grant.traffic.audit_bytes);
                }
            }
            if u128::from(acc.grant.cost)
                != child_cost
                    + u128::from(acc.free)
                    + u128::from(acc.escrow)
                    + u128::from(acc.spent)
            {
                return Err(InvariantViolation::BudgetCostConservation(id));
            }
            if u128::from(acc.grant.cpu)
                != child_cpu
                    + u128::from(acc.cpu_free)
                    + u128::from(acc.cpu_grace.unwrap_or(0))
                    + u128::from(acc.cpu_protected.unwrap_or(0))
                    + u128::from(acc.cpu_spent)
            {
                return Err(InvariantViolation::BudgetCpuConservation(id));
            }
            if u128::from(acc.grant.memory_guarantee)
                != child_mem_guar + u128::from(acc.memory_unassigned)
            {
                return Err(InvariantViolation::BudgetMemoryGuaranteeConservation(id));
            }
            let traffic_ok = u128::from(acc.grant.traffic.io_bytes)
                == child_io_bytes
                    + u128::from(acc.traffic_free.io_bytes)
                    + u128::from(acc.traffic_spent.io_bytes)
                && u128::from(acc.grant.traffic.io_ops)
                    == child_io_ops
                        + u128::from(acc.traffic_free.io_ops)
                        + u128::from(acc.traffic_spent.io_ops)
                && u128::from(acc.grant.traffic.network_bytes)
                    == child_net_bytes
                        + u128::from(acc.traffic_free.network_bytes)
                        + u128::from(acc.traffic_spent.network_bytes)
                && u128::from(acc.grant.traffic.audit_bytes)
                    == child_audit_bytes
                        + u128::from(acc.traffic_free.audit_bytes)
                        + u128::from(acc.traffic_spent.audit_bytes);
            if !traffic_ok {
                return Err(InvariantViolation::BudgetTrafficConservation(id));
            }

            // Independent ownership census (FOS-INV-05): home objects + owned entries + active consumers.
            let expected_homes: u64 = self
                .objects
                .objects()
                .iter()
                // Whom somebody can reach, and not what the refund has noted (`fos-1zh46`).
                .filter(|o| o.home == id && (o.refcount != 0 || o.active_consumers != 0))
                .map(|o| o.memory_charge())
                .sum();
            let expected_consumers: u64 = self
                .objects
                .consumers()
                .iter()
                .filter(|c| c.active && c.consumer_region == id)
                .count() as u64;
            let expected_local = expected_homes + entries as u64 + expected_consumers;
            if acc.memory_local != expected_local {
                return Err(InvariantViolation::OwnershipCensusMismatch {
                    region: id,
                    expected: expected_local,
                    observed: acc.memory_local,
                });
            }
        }

        // Every leaked obligation must be recorded in `leak_faults` (FOS-INV-06).
        for t in self.obligations.as_slice() {
            if t.decision == ObligationDecision::Leaked
                && !self.leak_faults.as_slice().iter().any(|f| f.ticket == t.id)
            {
                return Err(InvariantViolation::ObligationLeakUnrecorded(t.id));
            }
        }

        Ok(())
    }
}
