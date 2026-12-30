//! Executable specification for budget, capability and cancellation scenarios.
//! A region index or ticket is a model coordinate, never an OS capability.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod cx;
pub mod kernel_profile;
pub mod ring;
pub mod several;
pub mod timer;

use std::collections::BTreeMap;

pub type Region = usize;
pub type Ticket = usize;
pub const ROOT: Region = 0;

/// A scope in this history, never reused or interchangeable with a permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestId(pub usize);

/// The driver binds work to one scope, with no fallback to a guest's home.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Payer {
    Member(Region),
    Guest(GuestId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Guest {
    pub home: Region,
    pub region: Region,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Open,
    Closing,
    Draining,
    Finalizing,
    Closed,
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

    /// Canonical order within the Plan §7.7 listing for deterministic commutative ties.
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

    /// Cancellation propagated to a descendant region (`§7.7`).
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
}

/// Plan §7.7 user cleanup grace cap for `(initial_grace, req)`:
/// linearly non-increasing across the 6 severity tiers (`5/5 -> 4/5 -> 3/5 -> 2/5 -> 1/5 -> 0/5`
/// with ceiling division), never lengthens `initial_grace`, never reduces the finalizer reserve
/// (`cpu_protected`), and gives zero user grace on `Shutdown` or `CancelSubReason::ComponentFault` (`§7.9`).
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

/// A timed drain covers the local member and all visiting guests.
/// Untimed drains rely on explicit driver events.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    Untimed,
    PendingUntil(u64),
    /// The local member has finished. Only guests still owe a departure.
    GuestsUntil(u64),
    Finished,
    Expired,
}

impl Cleanup {
    fn sample(&mut self, now: u64) {
        if matches!(*self, Self::PendingUntil(deadline) | Self::GuestsUntil(deadline) if now >= deadline)
        {
            *self = Self::Expired;
        }
    }

    fn fenced(self) -> bool {
        matches!(self, Self::GuestsUntil(_) | Self::Finished | Self::Expired)
    }
}

/// Independent consumables at simulated admission (§7.5). No device work is issued.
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

    fn checked(self, other: Self, op: fn(u64, u64) -> Option<u64>) -> Result<Self, Refusal> {
        let apply = |a, b| op(a, b).ok_or(Refusal::Exhausted);
        Ok(Self {
            io_bytes: apply(self.io_bytes, other.io_bytes)?,
            io_ops: apply(self.io_ops, other.io_ops)?,
            network_bytes: apply(self.network_bytes, other.network_bytes)?,
            audit_bytes: apply(self.audit_bytes, other.audit_bytes)?,
        })
    }
}

/// Consumables and ordering attributes at region open (§7.5). The deadline
/// is absolute in model ticks, independent of the user cleanup allowance.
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

    /// Nucleus `meet` covers ordering attributes only (deadline and priority ceiling)
    /// and takes the **minimum** ceiling so a child never outranks its parent (§7.11,
    /// `DIV-ASY-03`). Consumable quantities are carved rather than met.
    pub const fn meet_attributes(self, other: Self) -> (u8, u64) {
        let ceiling = if self.priority_ceiling < other.priority_ceiling {
            self.priority_ceiling
        } else {
            other.priority_ceiling
        };
        let deadline = if self.deadline < other.deadline {
            self.deadline
        } else {
            other.deadline
        };
        (ceiling, deadline)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Account {
    pub parent: Option<Region>,
    pub phase: Phase,
    /// Winning (most severe) cancellation kind under Plan §7.7 severity ordering.
    pub first_cancel: Option<CancelKind>,
    /// Kernel-originated cancellation sub-reason attached to the winning request (`§7.7`).
    pub cancel_sub_reason: Option<CancelSubReason>,
    pub cleanup: Cleanup,
    pub grant: Budget,
    pub free: u64,
    pub spent: u64,
    pub escrow: u64,
    /// Guarantee remaining after carving live children, including local use.
    pub memory_unassigned: u64,
    /// Home objects and owned entries. This may exceed the local guarantee.
    pub memory_local: u64,
    /// Available to ordinary work and child carves, excluding both reserves.
    pub cpu_free: u64,
    /// Initial encumbered cleanup grace carved for this region (never lengthened by cancels).
    pub initial_cpu_grace: Option<u64>,
    /// Remaining encumbered CPU. None means the driver supplies expiry.
    pub cpu_grace: Option<u64>,
    /// Teardown liability in the funded profile. Closed accounts retain Some(0).
    pub cpu_protected: Option<u64>,
    pub cpu_spent: u64,
    pub traffic_free: Traffic,
    pub traffic_spent: Traffic,
}

impl Account {
    fn new(parent: Option<Region>, grant: Budget) -> Self {
        Self {
            parent,
            phase: Phase::Open,
            first_cancel: None,
            cancel_sub_reason: None,
            cleanup: Cleanup::Untimed,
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
        if self.phase == Phase::Closed {
            return;
        }
        if self.phase == Phase::Open {
            self.phase = Phase::Closing;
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

        if let (Some(initial), Some(rem)) = (self.initial_cpu_grace, self.cpu_grace) {
            let cap = grace_cap(initial, req);
            if cap < rem {
                let trimmed = rem - cap;
                self.cpu_grace = Some(cap);
                self.cpu_free = self.cpu_free.saturating_add(trimmed);
                if cap == 0
                    && self.phase == Phase::Draining
                    && matches!(self.cleanup, Cleanup::PendingUntil(_))
                {
                    self.cleanup = Cleanup::Expired;
                }
            }
        }
    }

    fn user_fenced(&self) -> bool {
        self.cleanup.fenced() || (self.cpu_grace.is_some() && self.phase == Phase::Closing)
    }

    fn debit(&mut self, cost: u64, cpu: u64) -> Result<(), Refusal> {
        // Publish neither balance until the entire request fits (kp.budget.carve_refused, K2).
        let free = self.free.checked_sub(cost).ok_or(Refusal::Exhausted)?;
        let cpu_free = self.cpu_free.checked_sub(cpu).ok_or(Refusal::Exhausted)?;
        (self.free, self.cpu_free) = (free, cpu_free);
        Ok(())
    }

    fn charge(&mut self, amount: Traffic) -> Result<(), Refusal> {
        let free = self.traffic_free.checked(amount, u64::checked_sub)?;
        let spent = self.traffic_spent.checked(amount, u64::checked_add)?;
        (self.traffic_free, self.traffic_spent) = (free, spent);
        Ok(())
    }

    // Each live item requires one teardown unit in the funded simulation.
    // Debit cost and CPU together before publishing anything.
    fn admit(&mut self, cost: u64, items: u64) -> Result<(), Refusal> {
        if let Some(held) = self.cpu_protected {
            self.debit(cost, items)?;
            self.cpu_protected = Some(held + items);
            Ok(())
        } else {
            self.debit(cost, 0)
        }
    }

    fn refund_teardown(&mut self) {
        if let Some(held) = &mut self.cpu_protected {
            *held -= 1;
            self.cpu_free += 1;
        }
    }

    fn charge_teardown(&mut self, units: u64) {
        if let Some(held) = &mut self.cpu_protected {
            *held -= units;
            self.cpu_spent += units;
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    Reserved,
    Committed,
    Aborted,
    /// A scheduler turn finished. Its effect has a separate result.
    Retired,
    /// The holder abandoned an obligation. This terminal decision is a fault.
    Leaked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObligationKind {
    SemaphorePermit,
    ServiceTurn,
}

/// The timed model has a single user holder per region and no kernel custody.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Holder {
    SoleMember(Region),
    Scheduler(Payer),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reservation {
    pub owner: Region,
    pub holder: Holder,
    pub kind: ObligationKind,
    pub amount: u64,
    pub decision: Decision,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handle {
    pub slot: usize,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rights(u16);

impl Rights {
    pub const NONE: Self = Self(0);
    pub const READ: Self = Self(1);
    pub const WRITE: Self = Self(2);
    pub const DUPLICATE: Self = Self(4);
    pub const REVOKE: Self = Self(8);
    pub const TRANSFER: Self = Self(16);
    pub const REHOME: Self = Self(32);
    pub const ALL: Self = Self(63);

    /// Those that the steps in [`Op`] know.
    pub const fn bits(self) -> u8 {
        (self.0 & Self::ALL.0) as u8
    }

    pub const fn with(self, extra: Self) -> Self {
        Self(self.0 | extra.0)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub owner: Region,
    pub object: usize,
    pub generation: u64,
    pub rights: Rights,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Object {
    pub home: Region,
    pub value: u64,
    pub revoked: bool,
}

/// Closed accounts and terminal tickets are retained for inspection, never reused.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct State {
    pub now: u64,
    pub accounts: Vec<Account>,
    pub tickets: Vec<Reservation>,
    /// Append-only in entry order. Each home's active subsequence is its stack.
    pub guests: Vec<Guest>,
    pub entries: BTreeMap<usize, Entry>,
    pub generations: Vec<u64>,
    pub objects: Vec<Object>,
    pub several: several::Several,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// Sample the trusted driver's virtual clock before work at this tick.
    AdvanceTo(u64),
    /// Cost-only input for the objects-v1 trace.
    Carve(Region, u64),
    CarveBudget(Region, Budget),
    /// The final argument earmarks part of the grant for one cleanup member.
    CarveWithGrace(Region, Budget, u64),
    Spend(Region, u64),
    SpendCpu(Region, u64),
    Charge(Region, Traffic),
    SpendCleanup(Region, u64),
    /// Already authorized by the driver. Only the funded model admits guests.
    EnterGuest {
        home: Region,
        region: Region,
    },
    SpendGuestCpu(GuestId, u64),
    ChargeGuest(GuestId, Traffic),
    LeaveGuest(GuestId),
    Reserve(Region, u64),
    Commit(Ticket),
    Abort(Ticket),
    QueueService(Payer),
    FinishService(Ticket),
    AbandonService(Ticket),
    Create(Region, u64),
    Duplicate(Handle, Rights),
    Transfer(Handle, Region),
    /// Move the object's home and its one home-unit memory/teardown charge to
    /// the handle holder's region (§7.3, DEC-52). Holder and rights do not change.
    Rehome(Handle),
    Read(Handle),
    Write(Handle, u64),
    Revoke(Handle),
    Release(Handle),
    Cancel(Region),
    /// Request or strengthen cancellation with a Plan §7.7 kind and optional kernel sub-reason.
    CancelWith {
        region: Region,
        kind: CancelKind,
        sub_reason: Option<CancelSubReason>,
    },
    Drain(Region),
    /// Begin draining with a remaining member and an absolute cleanup cutoff.
    DrainUntil(Region, u64),
    /// Cooperative completion requires the member's reservations settled.
    FinishCleanup(Region),
    /// An observed exit cannot be rejected because a user permit is live.
    ExitMember(Region),
    /// The user cleanup CPU allowance ran out (§7.3).
    ExpireDrain(Region),
    Finalize(Region),
    Close(Region),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reply {
    Done,
    Exited { leaked: usize },
    Child(Region),
    Permit(Ticket),
    Queued(Ticket),
    Entered(GuestId),
    Handle(Handle),
    Value(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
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
    /// These four come only from the steps in [`several`].
    NoTable,
    NoSlot,
    WrongKind,
    TooDeep,
}

#[derive(Clone, Debug)]
pub struct Model(State);

use several::Member;

impl Model {
    pub fn new(grant: u64) -> Self {
        Self::root(Budget::cost(grant))
    }

    pub fn with_budget(grant: Budget) -> Result<Self, Refusal> {
        if grant.memory_guarantee > grant.memory_limit {
            return Err(Refusal::Exhausted);
        }
        Ok(Self::root(grant))
    }

    fn root(grant: Budget) -> Self {
        let mut root = Account::new(None, grant);
        if grant.deadline == 0 {
            root.request_cancel(CancelRequest::of(CancelKind::Deadline));
        }
        Self(State {
            now: 0,
            accounts: vec![root],
            tickets: Vec::new(),
            guests: Vec::new(),
            entries: BTreeMap::new(),
            generations: Vec::new(),
            objects: Vec::new(),
            several: several::Several::default(),
        })
    }

    /// Fund fixed teardown even for the root. Children inherit this policy.
    pub fn with_funded_close(grant: Budget) -> Result<Self, Refusal> {
        let mut model = Self::with_budget(grant)?;
        let root = &mut model.0.accounts[ROOT];
        root.cpu_protected = Some(0);
        root.admit(0, 1)?;
        Ok(model)
    }

    pub fn state(&self) -> &State {
        &self.0
    }

    fn account(&self, id: Region) -> Result<&Account, Refusal> {
        let account = self.0.accounts.get(id);
        let account = account.filter(|_| !self.0.several.gone.contains(&id));
        account.ok_or(Refusal::NoRegion)
    }

    fn open(&self, id: Region) -> Result<(), Refusal> {
        if self.account(id)?.phase != Phase::Open {
            return Err(Refusal::Closing);
        }
        Ok(())
    }

    fn payer(&mut self, id: Region) -> Result<&mut Account, Refusal> {
        self.open(id)?;
        self.at_home(id)?;
        Ok(&mut self.0.accounts[id])
    }

    fn top(&self, home: Region) -> Option<usize> {
        self.top_of(Member::first(home))
    }

    fn top_of(&self, who: Member) -> Option<usize> {
        self.0.guests.iter().enumerate().rposition(|(id, g)| {
            g.active && g.home == who.region && self.0.several.guest(id) == who.index
        })
    }

    fn at_home(&self, id: Region) -> Result<(), Refusal> {
        if self.top(id).is_some() {
            return Err(Refusal::Busy);
        }
        Ok(())
    }

    fn enter_guest(
        &mut self,
        home: Region,
        region: Region,
        outer: Option<usize>,
    ) -> Result<Reply, Refusal> {
        self.open(home)?;
        self.open(region)?;
        let target = self.account(region)?;
        if region == home || target.cpu_protected.is_none() {
            return Err(Refusal::Denied);
        }
        if let Some(index) = outer {
            let outer = self.0.guests[index].region;
            self.open(outer)?;
            if target.parent != Some(outer) {
                return Err(Refusal::Denied);
            }
        }
        self.0.accounts[region].admit(0, 1)?;
        let id = GuestId(self.0.guests.len());
        self.0.guests.push(Guest {
            home,
            region,
            active: true,
        });
        Ok(Reply::Entered(id))
    }

    fn current_guest(&self, id: GuestId) -> Result<Guest, Refusal> {
        let g = self
            .0
            .guests
            .get(id.0)
            .filter(|g| g.active)
            .ok_or(Refusal::Stale)?;
        let who = Member {
            region: g.home,
            index: self.0.several.guest(id.0),
        };
        if self.top_of(who) != Some(id.0) {
            return Err(Refusal::Busy);
        }
        Ok(*g)
    }

    fn guest_region(&self, id: GuestId) -> Result<Region, Refusal> {
        let guest = self.current_guest(id)?;
        self.open(guest.home)?;
        self.open(guest.region)?;
        Ok(guest.region)
    }

    fn guest_payer(&mut self, id: GuestId) -> Result<&mut Account, Refusal> {
        let region = self.guest_region(id)?;
        Ok(&mut self.0.accounts[region])
    }

    fn has_visitors(&self, region: Region) -> bool {
        self.0.guests.iter().any(|g| g.active && g.region == region)
    }

    fn retire_guest(&mut self, index: usize) {
        let frame = &mut self.0.guests[index];
        frame.active = false;
        let region = frame.region;
        // A late departure cannot erase expiry or finish a pending member.
        if matches!(self.0.accounts[region].cleanup, Cleanup::GuestsUntil(_))
            && !self.has_visitors(region)
        {
            self.0.accounts[region].cleanup = Cleanup::Finished;
        }
    }

    /// Project new local charges or child guarantees before publishing them.
    /// Transfer removes the source charge in the same projection. Only the
    /// part above a child's guarantee increases its parent's existing load.
    fn check_memory(&self, changes: &[(Region, i128)]) -> Result<(), Refusal> {
        let accounts = &self.0.accounts;
        let mut load: Vec<i128> = accounts
            .iter()
            .map(|a| i128::from(a.memory_local))
            .collect();
        for &(region, units) in changes {
            load[region] += units;
        }
        // Children are always allocated after their parents.
        for (id, account) in accounts.iter().enumerate().rev() {
            if account.phase == Phase::Closed {
                continue;
            }
            if load[id] > i128::from(account.grant.memory_limit) {
                return Err(Refusal::Exhausted);
            }
            if let Some(parent) = account.parent {
                load[parent] += load[id].max(i128::from(account.grant.memory_guarantee));
            }
        }
        Ok(())
    }

    fn carve(
        &mut self,
        parent: Region,
        grant: Budget,
        grace: Option<u64>,
    ) -> Result<Reply, Refusal> {
        self.open(parent)?;
        self.at_home(parent)?;
        self.carve_named(parent, grant, grace, 0)
    }

    /// The parent also pays `units` of memory for the name of the child.
    fn carve_named(
        &mut self,
        parent: Region,
        mut grant: Budget,
        grace: Option<u64>,
        units: u64,
    ) -> Result<Reply, Refusal> {
        let now = self.0.now;
        let payer = self.account(parent)?;
        // kp.budget.meet_attributes (K3): the minimum ceiling, unlike asupersync's `combine`.
        let (priority_ceiling, deadline) = grant.meet_attributes(payer.grant);
        grant.priority_ceiling = priority_ceiling;
        grant.deadline = deadline;
        grant.memory_limit = grant.memory_limit.min(payer.grant.memory_limit);
        if grant.deadline <= now {
            return Err(Refusal::DeadlineElapsed);
        }
        if grant.memory_guarantee > grant.memory_limit
            || grant.memory_guarantee > payer.memory_unassigned.saturating_sub(payer.memory_local)
        {
            return Err(Refusal::Exhausted);
        }
        let units_now = i128::from(grant.memory_guarantee) + i128::from(units);
        if units_now != 0 {
            self.check_memory(&[(parent, units_now)])?;
        }
        let mut child = Account::new(Some(parent), grant);
        if payer.cpu_protected.is_some() {
            child.cpu_protected = Some(0);
            child.admit(0, 1)?;
        }
        if let Some(units) = grace {
            child.debit(0, units)?;
            child.initial_cpu_grace = grace;
            child.cpu_grace = grace;
        }
        let traffic = payer
            .traffic_free
            .checked(grant.traffic, u64::checked_sub)?;
        let payer = &mut self.0.accounts[parent];
        payer.debit(grant.cost, grant.cpu)?;
        payer.traffic_free = traffic;
        payer.memory_unassigned -= grant.memory_guarantee;
        payer.memory_local += units;
        let id = self.0.accounts.len();
        self.0.accounts.push(child);
        Ok(Reply::Child(id))
    }

    fn allocate(&mut self, owner: Region, object: usize, rights: Rights) -> Reply {
        let state = &mut self.0;
        let slot = state
            .generations
            .iter()
            .enumerate()
            .position(|(i, g)| *g < u64::MAX && !state.entries.contains_key(&i))
            .unwrap_or(state.generations.len());
        if slot == state.generations.len() {
            state.generations.push(0);
        }
        state.generations[slot] += 1;
        let generation = state.generations[slot];
        state.entries.insert(
            slot,
            Entry {
                owner,
                object,
                rights,
                generation,
            },
        );
        Reply::Handle(Handle { slot, generation })
    }

    fn lookup(&self, h: Handle) -> Result<Entry, Refusal> {
        self.0
            .entries
            .get(&h.slot)
            .filter(|e| e.generation == h.generation)
            .copied()
            .ok_or(Refusal::Stale)
    }

    fn authorize(&self, h: Handle, right: Rights) -> Result<Entry, Refusal> {
        let entry = self.lookup(h)?;
        let object = self.0.objects.get(entry.object).ok_or(Refusal::Stale)?;
        if object.revoked {
            return Err(Refusal::Revoked);
        }
        // Local cell IO and revocation are the cleanup subset in this model.
        // Neither endpoint may create new authority while retiring.
        for id in [entry.owner, object.home] {
            let account = self.account(id)?;
            match account.phase {
                Phase::Open => {}
                Phase::Draining
                    if !account.cleanup.fenced()
                        && matches!(right, Rights::READ | Rights::WRITE | Rights::REVOKE) => {}
                _ => return Err(Refusal::Closing),
            }
        }
        if entry.rights.0 & right.0 != right.0 {
            return Err(Refusal::Denied);
        }
        self.at_home(entry.owner)?;
        Ok(entry)
    }

    /// An entry that named `object` is gone. If it was the last one, nobody can reach the
    /// object again, and its home stops paying for it. A home that is already ending spends
    /// the teardown unit, any other gets it back.
    fn stop_paying(&mut self, object: usize) {
        if self.0.entries.values().any(|e| e.object == object) {
            return;
        }
        let home = self.0.objects[object].home;
        let home = &mut self.0.accounts[home];
        match home.phase {
            Phase::Closed => {}
            Phase::Finalizing => {
                home.memory_local -= 1;
                home.charge_teardown(1);
            }
            _ => {
                home.memory_local -= 1;
                home.refund_teardown();
            }
        }
    }

    /// Region `id` closes. Its entries go, and what it is the home of is revoked for everyone
    /// who still holds an entry. The close itself settles the charges of `id`.
    fn drop_entries_of(&mut self, id: Region) {
        let mut foreign = Vec::new();
        let objects = &self.0.objects;
        self.0.entries.retain(|_, e| {
            if e.owner == id && objects[e.object].home != id && !foreign.contains(&e.object) {
                foreign.push(e.object);
            }
            e.owner != id
        });
        for object in &mut self.0.objects {
            if object.home == id {
                object.revoked = true;
            }
        }
        for object in foreign {
            self.stop_paying(object);
        }
    }

    fn settle(&mut self, id: Ticket, commit: bool) -> Result<(), Refusal> {
        let ticket = self.0.tickets.get(id).ok_or(Refusal::NoTicket)?;
        if ticket.kind != ObligationKind::SemaphorePermit {
            return Err(Refusal::Denied);
        }
        if ticket.decision != Decision::Reserved {
            return Err(Refusal::Settled);
        }
        let account = self.account(ticket.owner)?;
        if account.user_fenced() || (commit && account.phase != Phase::Open) {
            return Err(Refusal::Closing);
        }
        self.here(Member {
            region: ticket.owner,
            index: self.0.several.permit(id),
        })?;
        let ticket = &mut self.0.tickets[id];
        let account = &mut self.0.accounts[ticket.owner];
        account.escrow -= ticket.amount;
        account.refund_teardown();
        if commit {
            account.spent += ticket.amount;
            ticket.decision = Decision::Committed;
        } else {
            account.free += ticket.amount;
            ticket.decision = Decision::Aborted;
        }
        Ok(())
    }

    fn queue_service(&mut self, payer: Payer) -> Result<Reply, Refusal> {
        let owner = match payer {
            Payer::Member(home) => {
                self.open(home)?;
                self.at_home(home)?;
                home
            }
            Payer::Guest(id) => self.guest_region(id)?,
        };
        self.add_turn(owner, payer).map(Reply::Queued)
    }

    /// The payer may act.
    fn add_turn(&mut self, owner: Region, payer: Payer) -> Result<Ticket, Refusal> {
        let account = &mut self.0.accounts[owner];
        if account.cpu_protected.is_none() {
            return Err(Refusal::Denied);
        }
        account.admit(0, 1)?;
        let id = self.0.tickets.len();
        self.0.tickets.push(Reservation {
            owner,
            holder: Holder::Scheduler(payer),
            kind: ObligationKind::ServiceTurn,
            amount: 0,
            decision: Decision::Reserved,
        });
        Ok(id)
    }

    /// Whoever spends it may act.
    fn spend_grace(&mut self, id: Region, amount: u64) -> Result<(), Refusal> {
        let a = self.0.accounts.get_mut(id).ok_or(Refusal::NoRegion)?;
        if !matches!(a.cleanup, Cleanup::PendingUntil(_)) {
            return Err(Refusal::WrongPhase);
        }
        let grace = a.cpu_grace.as_mut().ok_or(Refusal::WrongPhase)?;
        *grace = grace.checked_sub(amount).ok_or(Refusal::Exhausted)?;
        a.cpu_spent += amount;
        if *grace == 0 {
            a.cleanup = Cleanup::Expired;
        }
        Ok(())
    }

    fn retire_service(&mut self, id: Ticket, abandoned: bool) -> Result<(), Refusal> {
        let ticket = self.0.tickets.get_mut(id).ok_or(Refusal::NoTicket)?;
        if ticket.kind != ObligationKind::ServiceTurn {
            return Err(Refusal::Denied);
        }
        if ticket.decision != Decision::Reserved {
            return Err(Refusal::Settled);
        }
        // Custody stays with the scheduler even after the member has exited.
        let account = &mut self.0.accounts[ticket.owner];
        if abandoned {
            account.charge_teardown(1);
            ticket.decision = Decision::Leaked;
        } else {
            account.refund_teardown();
            ticket.decision = Decision::Retired;
        }
        Ok(())
    }

    fn is_descendant(&self, mut candidate: Region, ancestor: Region) -> bool {
        while candidate > ancestor {
            let Some(parent) = self.0.accounts.get(candidate).and_then(|a| a.parent) else {
                return false;
            };
            if parent == ancestor {
                return true;
            }
            candidate = parent;
        }
        false
    }

    fn apply_cancel_subtree(&mut self, id: Region, req: CancelRequest) {
        self.0.accounts[id].request_cancel(req);
        let desc_req = req.for_descendant();
        for child in id + 1..self.0.accounts.len() {
            if self.is_descendant(child, id) {
                self.0.accounts[child].request_cancel(desc_req);
            }
        }
    }

    fn cancel(&mut self, id: Region) -> Result<(), Refusal> {
        self.open(id)?;
        self.apply_cancel_subtree(id, CancelRequest::of(CancelKind::User));
        Ok(())
    }

    fn cancel_with(&mut self, id: Region, req: CancelRequest) -> Result<(), Refusal> {
        if id == ROOT && req.kind == CancelKind::User {
            return Err(Refusal::Denied);
        }
        if self.account(id)?.phase == Phase::Closed {
            return Err(Refusal::WrongPhase);
        }
        self.apply_cancel_subtree(id, req);
        Ok(())
    }

    fn has_reservations(&self, id: Region) -> bool {
        self.0
            .tickets
            .iter()
            .any(|t| t.owner == id && t.decision == Decision::Reserved)
    }

    fn finish_member(&mut self, id: Region, exiting: bool) -> Result<Reply, Refusal> {
        let a = self.account(id)?;
        let (Phase::Draining, Cleanup::PendingUntil(deadline)) = (a.phase, a.cleanup) else {
            return Err(Refusal::WrongPhase);
        };
        if !exiting && (self.has_reservations(id) || self.top(id).is_some()) {
            return Err(Refusal::Busy);
        }
        let mut leaked = 0;
        if exiting {
            // Home exit unwinds only this member. Guests visiting this region
            // belong to other homes and continue to block finalization.
            for index in (0..self.0.guests.len()).rev() {
                let g = self.0.guests[index];
                if g.active && g.home == id {
                    self.0.accounts[g.region].charge_teardown(1);
                    self.retire_guest(index);
                }
            }
            for t in &mut self.0.tickets {
                if t.holder == Holder::SoleMember(id) && t.decision == Decision::Reserved {
                    // §7.4 releases capacity but retains the evidence of abandonment
                    // (kp.close.leak_abort, K10).
                    let payer = &mut self.0.accounts[t.owner];
                    payer.escrow -= t.amount;
                    payer.free += t.amount;
                    payer.charge_teardown(1);
                    t.decision = Decision::Leaked;
                    leaked += 1;
                }
            }
        }
        self.0.accounts[id].cleanup = if self.has_visitors(id) {
            Cleanup::GuestsUntil(deadline)
        } else {
            Cleanup::Finished
        };
        if exiting {
            Ok(Reply::Exited { leaked })
        } else {
            Ok(Reply::Done)
        }
    }

    fn advance(&mut self, id: Region, expected: Phase) -> Result<(), Refusal> {
        let a = self.account(id)?;
        if a.phase != expected {
            return Err(Refusal::WrongPhase);
        }
        let next = match expected {
            Phase::Closing => Phase::Draining,
            Phase::Draining => {
                if a.cleanup == Cleanup::Expired {
                    // G0 cannot terminate a member or settle on its behalf
                    // (kp.close.forced_finalization_required, K9). Forced retirement is NUC.20.
                    return Err(Refusal::ForcedFinalizationRequired);
                }
                let children = self
                    .0
                    .accounts
                    .iter()
                    .any(|c| c.parent == Some(id) && c.phase != Phase::Closed);
                if matches!(
                    a.cleanup,
                    Cleanup::PendingUntil(_) | Cleanup::GuestsUntil(_)
                ) || children
                    || self.has_reservations(id)
                    || self
                        .0
                        .guests
                        .iter()
                        .any(|g| g.active && (g.home == id || g.region == id))
                {
                    return Err(Refusal::Busy);
                }
                Phase::Finalizing
            }
            // kp.budget.return (K5) and kp.close.retire_authority (K11).
            Phase::Finalizing => {
                let parent = a.parent.ok_or(Refusal::Denied)?;
                let p = &self.0.accounts[parent];
                let available = p.traffic_free.checked(a.traffic_free, u64::checked_add)?;
                let spent_traffic = p.traffic_spent.checked(a.traffic_spent, u64::checked_add)?;
                let (free, spent) = (a.free, a.spent);
                let guarantee = a.grant.memory_guarantee;
                let cpu_return = a.cpu_free + a.cpu_grace.unwrap_or(0);
                let remaining = a.cpu_protected.unwrap_or(0);
                let retiring = &mut self.0.accounts[id];
                retiring.traffic_free = Traffic::ZERO;
                retiring.memory_local = 0;
                retiring.memory_unassigned = 0;
                retiring.charge_teardown(remaining);
                let cpu_spent = retiring.cpu_spent;
                self.drop_entries_of(id);
                let p = &mut self.0.accounts[parent];
                p.traffic_free = available;
                p.traffic_spent = spent_traffic;
                p.free += free;
                p.memory_unassigned += guarantee;
                p.spent += spent;
                p.cpu_free += cpu_return;
                p.cpu_spent += cpu_spent;
                self.0.accounts[id].free = 0;
                self.0.accounts[id].cpu_free = 0;
                self.0.accounts[id].cpu_grace = None;
                Phase::Closed
            }
            _ => return Err(Refusal::WrongPhase),
        };
        self.0.accounts[id].phase = next;
        Ok(())
    }

    pub fn step(&mut self, op: Op) -> Result<Reply, Refusal> {
        match op {
            Op::AdvanceTo(now) => {
                if now < self.0.now {
                    return Err(Refusal::ClockRegression);
                }
                self.0.now = now;
                // Each effective deadline already includes every ancestor.
                for a in &mut self.0.accounts {
                    if a.grant.deadline <= now {
                        a.request_cancel(CancelRequest::of(CancelKind::Deadline));
                    }
                    a.cleanup.sample(now);
                }
            }
            Op::Carve(parent, cost) => return self.carve(parent, Budget::cost(cost), None),
            Op::CarveBudget(parent, grant) => return self.carve(parent, grant, None),
            Op::CarveWithGrace(parent, grant, units) => {
                return self.carve(parent, grant, Some(units));
            }
            // kp.budget.spend (K4).
            Op::Spend(id, amount) => {
                let payer = self.payer(id)?;
                payer.debit(amount, 0)?;
                payer.spent += amount;
            }
            Op::SpendCpu(id, amount) => {
                let payer = self.payer(id)?;
                payer.debit(0, amount)?;
                payer.cpu_spent += amount;
            }
            Op::Charge(id, amount) => self.payer(id)?.charge(amount)?,
            // kp.close.drain_expiry (K8): exhausting the grace expires the drain for good.
            Op::SpendCleanup(id, amount) => {
                self.at_home(id)?;
                self.spend_grace(id, amount)?;
            }
            Op::EnterGuest { home, region } => {
                return self.enter_guest(home, region, self.top(home));
            }
            Op::SpendGuestCpu(id, units) => {
                let payer = self.guest_payer(id)?;
                payer.debit(0, units)?;
                payer.cpu_spent += units;
            }
            Op::ChargeGuest(id, amount) => self.guest_payer(id)?.charge(amount)?,
            Op::LeaveGuest(id) => {
                let g = self.current_guest(id)?;
                if self.account(g.home)?.cleanup == Cleanup::Expired {
                    return Err(Refusal::Closing);
                }
                self.0.accounts[g.region].refund_teardown();
                self.retire_guest(id.0);
            }
            Op::Reserve(owner, amount) => {
                let payer = self.payer(owner)?;
                payer.admit(amount, 1)?;
                payer.escrow += amount;
                let id = self.0.tickets.len();
                self.0.tickets.push(Reservation {
                    owner,
                    holder: Holder::SoleMember(owner),
                    kind: ObligationKind::SemaphorePermit,
                    amount,
                    decision: Decision::Reserved,
                });
                return Ok(Reply::Permit(id));
            }
            Op::Commit(id) => self.settle(id, true)?,
            Op::Abort(id) => self.settle(id, false)?,
            Op::QueueService(payer) => return self.queue_service(payer),
            Op::FinishService(id) => self.retire_service(id, false)?,
            Op::AbandonService(id) => self.retire_service(id, true)?,
            Op::Create(home, value) => {
                self.open(home)?;
                self.at_home(home)?;
                self.check_memory(&[(home, 2)])?;
                self.0.accounts[home].admit(0, 2)?;
                self.0.accounts[home].memory_local += 2;
                let object = self.0.objects.len();
                self.0.objects.push(Object {
                    home,
                    value,
                    revoked: false,
                });
                return Ok(self.allocate(home, object, Rights::ALL));
            }
            Op::Duplicate(h, mask) => {
                let e = self.authorize(h, Rights::DUPLICATE)?;
                self.check_memory(&[(e.owner, 1)])?;
                self.0.accounts[e.owner].admit(0, 1)?;
                self.0.accounts[e.owner].memory_local += 1;
                return Ok(self.allocate(e.owner, e.object, Rights(e.rights.0 & mask.0)));
            }
            Op::Transfer(h, target) => {
                let entry = self.authorize(h, Rights::TRANSFER)?;
                if entry.owner != target {
                    // Receiving an entry does not execute the destination member.
                    self.open(target)?;
                    self.check_memory(&[(target, 1), (entry.owner, -1)])?;
                    self.0.accounts[target].admit(0, 1)?;
                    self.0.accounts[target].memory_local += 1;
                    self.0.accounts[entry.owner].memory_local -= 1;
                    self.0.accounts[entry.owner].refund_teardown();
                }
                // Install in a distinct slot before removing the old reference.
                let moved = self.allocate(target, entry.object, entry.rights);
                self.0.entries.remove(&h.slot);
                return Ok(moved);
            }
            Op::Rehome(h) => {
                let entry = self.authorize(h, Rights::REHOME)?;
                let home = self.0.objects[entry.object].home;
                if entry.owner != home {
                    self.check_memory(&[(entry.owner, 1), (home, -1)])?;
                    self.0.accounts[entry.owner].admit(0, 1)?;
                    self.0.accounts[entry.owner].memory_local += 1;
                    self.0.accounts[home].memory_local -= 1;
                    self.0.accounts[home].refund_teardown();
                    self.0.objects[entry.object].home = entry.owner;
                }
            }
            Op::Read(h) => {
                let e = self.authorize(h, Rights::READ)?;
                return Ok(Reply::Value(self.0.objects[e.object].value));
            }
            Op::Write(h, value) => {
                let e = self.authorize(h, Rights::WRITE)?;
                self.0.objects[e.object].value = value;
            }
            Op::Revoke(h) => {
                let e = self.authorize(h, Rights::REVOKE)?;
                self.0.objects[e.object].revoked = true;
            }
            Op::Release(h) => {
                let id = self.lookup(h)?.owner;
                let owner = self.account(id)?;
                if owner.user_fenced() || matches!(owner.phase, Phase::Finalizing | Phase::Closed) {
                    return Err(Refusal::Closing);
                }
                self.at_home(id)?;
                let entry = self.0.entries.remove(&h.slot).ok_or(Refusal::Stale)?;
                self.0.accounts[id].memory_local -= 1;
                self.0.accounts[id].refund_teardown();
                self.stop_paying(entry.object);
            }
            Op::Cancel(id) => {
                if id == ROOT {
                    return Err(Refusal::Denied);
                }
                self.cancel(id)?;
            }
            Op::CancelWith {
                region,
                kind,
                sub_reason,
            } => {
                self.cancel_with(region, CancelRequest::new(kind, sub_reason))?;
            }
            Op::Drain(id) => {
                // A metered member cannot bypass the cutoff via an untimed drain.
                if self.account(id)?.cpu_grace.is_some() {
                    return Err(Refusal::WrongPhase);
                }
                self.advance(id, Phase::Closing)?;
            }
            Op::DrainUntil(id, deadline) => {
                self.advance(id, Phase::Closing)?;
                let a = &mut self.0.accounts[id];
                a.cleanup = if a.cpu_grace == Some(0) {
                    Cleanup::Expired
                } else {
                    Cleanup::PendingUntil(deadline)
                };
                a.cleanup.sample(self.0.now);
            }
            Op::FinishCleanup(id) => return self.finish_member(id, false),
            Op::ExitMember(id) => return self.finish_member(id, true),
            Op::ExpireDrain(id) => {
                let a = self.0.accounts.get_mut(id).ok_or(Refusal::NoRegion)?;
                if a.phase != Phase::Draining
                    || matches!(a.cleanup, Cleanup::Finished | Cleanup::Expired)
                    || a.cpu_grace.is_some()
                {
                    return Err(Refusal::WrongPhase);
                }
                a.cleanup = Cleanup::Expired;
            }
            Op::Finalize(id) => self.advance(id, Phase::Draining)?,
            Op::Close(id) => self.advance(id, Phase::Finalizing)?,
        }
        Ok(Reply::Done)
    }

    pub(crate) fn lookup_entry(&self, h: Handle) -> Result<Entry, Refusal> {
        self.lookup(h)
    }

    /// Propagate cancellation from a user fault or contained component panic without
    /// rejecting a region that is already `Closing` or `Draining` (§7.11 `DIV-ASY-02`).
    pub(crate) fn cancel_for_fault(&mut self, id: Region) -> Result<(), Refusal> {
        if id == ROOT {
            return Err(Refusal::Denied);
        }
        let phase = self.account(id)?.phase;
        if phase == Phase::Closed {
            return Err(Refusal::WrongPhase);
        }
        self.apply_cancel_subtree(
            id,
            CancelRequest::new(CancelKind::User, Some(CancelSubReason::ComponentFault)),
        );
        Ok(())
    }

    /// Reserve protected CPU units for a bounded synchronous kernel finalizer (`DIV-ASY-08`).
    pub(crate) fn reserve_finalizer_cpu(&mut self, id: Region, units: u64) -> Result<(), Refusal> {
        self.open(id)?;
        self.0.accounts[id].admit(0, units)
    }

    /// Charge reserved CPU units for a synchronous kernel finalizer during `Phase::Finalizing`.
    pub(crate) fn charge_finalizer_cpu(&mut self, id: Region, units: u64) -> Result<(), Refusal> {
        let account = self.account(id)?;
        if account.phase != Phase::Finalizing {
            return Err(Refusal::WrongPhase);
        }
        if let Some(held) = account.cpu_protected
            && held < units
        {
            return Err(Refusal::Exhausted);
        }
        self.0.accounts[id].charge_teardown(units);
        Ok(())
    }

    /// Forced finalization at a trap boundary once cleanup has expired (§7.11 `DIV-ASY-01`,
    /// §7.12, `NUC.20`). Validates every precondition before mutating state so refusals are
    /// atomic (K2) and preserves exact hierarchical budget conservation (K6).
    ///
    /// Returns `(leaked_permits, detached_guests)`.
    pub(crate) fn force_finalize_expired(&mut self, id: Region) -> Result<(usize, usize), Refusal> {
        if id == ROOT {
            return Err(Refusal::Denied);
        }
        let a = self.account(id)?;
        if a.phase != Phase::Draining || a.cleanup != Cleanup::Expired {
            return Err(Refusal::WrongPhase);
        }
        let parent = a.parent.ok_or(Refusal::Denied)?;
        let live_children = self
            .0
            .accounts
            .iter()
            .any(|c| c.parent == Some(id) && c.phase != Phase::Closed);
        let pending_service_turns = self.0.tickets.iter().any(|t| {
            t.owner == id
                && t.kind == ObligationKind::ServiceTurn
                && t.decision == Decision::Reserved
        });
        if live_children || pending_service_turns {
            return Err(Refusal::Busy);
        }
        let p = &self.0.accounts[parent];
        let available_traffic = p.traffic_free.checked(a.traffic_free, u64::checked_add)?;
        let spent_traffic = p.traffic_spent.checked(a.traffic_spent, u64::checked_add)?;

        // Outbound guests owned by this region are unwound first.
        for index in (0..self.0.guests.len()).rev() {
            let g = self.0.guests[index];
            if g.active && g.home == id {
                self.0.accounts[g.region].charge_teardown(1);
                self.retire_guest(index);
            }
        }

        // Inbound guests still visiting this expired region are detached; their home
        // threads survive under their own `Cx` (§7.12).
        let mut detached_guests = 0usize;
        for index in (0..self.0.guests.len()).rev() {
            let g = self.0.guests[index];
            if g.active && g.region == id {
                self.0.accounts[id].charge_teardown(1);
                self.0.guests[index].active = false;
                detached_guests += 1;
            }
        }

        // Unsettled user semaphore permits held by this region are aborted as Leaked,
        // refunding escrow to free while consuming their teardown reserve.
        let mut leaked_permits = 0usize;
        for t in &mut self.0.tickets {
            if t.owner == id
                && t.kind == ObligationKind::SemaphorePermit
                && t.decision == Decision::Reserved
            {
                let payer = &mut self.0.accounts[id];
                payer.escrow -= t.amount;
                payer.free += t.amount;
                payer.charge_teardown(1);
                t.decision = Decision::Leaked;
                leaked_permits += 1;
            }
        }

        // Transition through Finalizing -> Closed, revoking home objects, clearing owned
        // entries, charging remaining protected teardown units once, and rolling balances up.
        let a = &self.0.accounts[id];
        let (free, spent) = (a.free, a.spent);
        let guarantee = a.grant.memory_guarantee;
        let cpu_return = a.cpu_free + a.cpu_grace.unwrap_or(0);
        let remaining = a.cpu_protected.unwrap_or(0);
        let retiring = &mut self.0.accounts[id];
        retiring.phase = Phase::Finalizing;
        retiring.traffic_free = Traffic::ZERO;
        retiring.memory_local = 0;
        retiring.memory_unassigned = 0;
        retiring.charge_teardown(remaining);
        let cpu_spent = retiring.cpu_spent;
        self.drop_entries_of(id);
        let p = &mut self.0.accounts[parent];
        p.traffic_free = available_traffic;
        p.traffic_spent = spent_traffic;
        p.free += free;
        p.memory_unassigned += guarantee;
        p.spent += spent;
        p.cpu_free += cpu_return;
        p.cpu_spent += cpu_spent;
        let retired = &mut self.0.accounts[id];
        retired.free = 0;
        retired.cpu_free = 0;
        retired.cpu_grace = None;
        retired.phase = Phase::Closed;

        Ok((leaked_permits, detached_guests))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retire_the_last_generation_instead_of_wrapping_the_slot() {
        let mut m = Model::new(0);
        m.0.generations.push(u64::MAX - 1);
        let last = Handle {
            slot: 0,
            generation: u64::MAX,
        };
        assert_eq!(m.step(Op::Create(ROOT, 3)), Ok(Reply::Handle(last)));
        assert_eq!(m.step(Op::Release(last)), Ok(Reply::Done));
        let other = Handle {
            slot: 1,
            generation: 1,
        };
        assert_eq!(m.step(Op::Create(ROOT, 7)), Ok(Reply::Handle(other)));
        assert_eq!(m.step(Op::Read(last)), Err(Refusal::Stale));
        assert_eq!(m.step(Op::Read(other)), Ok(Reply::Value(7)));

        // REF-1: RefCxModel::charge_current must reject total_cost/cpu overflow atomically
        // without mutating attributions or context limits.
        let mut cxm = crate::cx::RefCxModel::new(1);
        let p = cxm
            .create_principal(crate::cx::RefPrincipalKind::System, 1, 0xA1, None)
            .expect("principal");
        let lim = crate::cx::RefCxLimits {
            effects: crate::cx::RefEffects(0xFF),
            deadline: crate::cx::DEADLINE_NEVER,
            priority: 10,
            budget_cost: u64::MAX,
            budget_cpu: u64::MAX,
            labels: crate::cx::RefLabelSet::new(0, 0, 0, 1),
            mode: crate::cx::RefMode::Strict,
        };
        let cx1 = cxm.create_root_cx(p, 100, 1, 0, lim).expect("cx1");
        let cx2 = cxm.create_root_cx(p, 101, 1, 0, lim).expect("cx2");
        cxm.cx_enter(0, cx1).expect("enter cx1");
        cxm.charge_current(0, u64::MAX, 5).expect("charge u64::MAX");
        assert_eq!(cxm.cx_exit(0), Ok(cx1));
        cxm.cx_enter(0, cx2).expect("enter cx2");
        assert_eq!(
            cxm.charge_current(0, 1, 0),
            Err(crate::cx::RefCxErr::BudgetExhausted)
        );
        assert_eq!(cxm.remaining_budget(cx2), Ok((u64::MAX, u64::MAX)));
        assert_eq!(cxm.attributions().len(), 1);
        assert_eq!(cxm.verify_attribution_completeness(), Ok((u64::MAX, 5)));
        assert_eq!(cxm.cx_exit(0), Ok(cx2));

        // REF-2: check_once_per_expiry must reject one-shot packets with edge_count != 1.
        let zero_edge_pkt = crate::timer::RefPortPacket {
            key: 7,
            observed_bits: crate::timer::REF_SIGNAL_SIGNALLED,
            seq: 1,
            edge_count: 0,
            periodic: false,
        };
        let one_edge_pkt = crate::timer::RefPortPacket {
            edge_count: 1,
            ..zero_edge_pkt
        };
        let coalesced_pkt = crate::timer::RefPortPacket {
            edge_count: 2,
            ..zero_edge_pkt
        };
        assert_eq!(
            crate::timer::check_once_per_expiry(&[7], &[one_edge_pkt, zero_edge_pkt]),
            Err(
                crate::timer::TimerOracleFault::DuplicateOrDroppedOneShotSignal {
                    key: 7,
                    expected_count: 1,
                    observed_count: 0,
                }
            )
        );
        assert_eq!(
            crate::timer::check_once_per_expiry(&[7, 7], &[coalesced_pkt]),
            Err(
                crate::timer::TimerOracleFault::DuplicateOrDroppedOneShotSignal {
                    key: 7,
                    expected_count: 1,
                    observed_count: 2,
                }
            )
        );
    }
}
