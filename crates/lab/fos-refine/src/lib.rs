//! `NUC.01` + `NUC.02` differential refinement and `LAB.04` kernel-oracle harness
//! (`CrateFamily::Lab`, §29.3, §29.4, §32.1).
//!
//! Drives the real Nucleus crates (`fos-nucleus-object` + `fos-nucleus-region`)
//! side-by-side against the independent specification (`fos-reference::Model`)
//! and validates every projected Nucleus transition with `fos-lab::oracle::check`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod nuc13;
pub mod sha256;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use sha256::{Sha256, hex_encode};

use fos_frame_sync::AllocBudget;
use fos_lab::oracle::{self, Fault};
use fos_nucleus_object::{HandleValue, RegionPhase, Rights as NucRights, SlotState};
use fos_nucleus_region::ring::{
    CompletionRing, RegBufSlot, RegBufState, RingError, RingPageLayout,
};
use fos_nucleus_region::{
    Budget as NucBudget, CancelKind as NucCancel, CancelRequest as NucCancelRequest,
    CancelSubReason as NucSubReason, CleanupState as NucCleanup, GuestId as NucGuestId,
    ObligationDecision as NucDecision, ObligationHolder as NucHolder, ObligationKind as NucObKind,
    PLAN_7_7_CANCEL_TABLE as NUC_CANCEL_TABLE, Payer as NucPayer, RegionError, RegionOp,
    RegionOutcome, RegionReply, RegionRuntime, SUPPORTED_PAGE_SIZES, Traffic as NucTraffic,
};
use fos_reference::{
    Account as RefAccount, Budget as RefBudget, CancelKind as RefCancel,
    CancelSubReason as RefSubReason, Cleanup as RefCleanup, Decision as RefDecision,
    Entry as RefEntry, Guest as RefGuest, GuestId as RefGuestId, Handle as RefHandle,
    Holder as RefHolder, Model as RefModel, Object as RefObject, ObligationKind as RefObKind,
    Op as RefOp, PLAN_7_7_CANCEL_TABLE as REF_CANCEL_TABLE, Payer as RefPayer, Phase as RefPhase,
    ROOT, Refusal, Reply as RefReply, Reservation as RefReservation, Rights as RefRights,
    State as RefState, Traffic as RefTraffic,
};

pub const OBJECTS_V1_SEEDS: u64 = 16_384;
pub const OBJECTS_V1_STEPS: usize = 64;
pub const TARGET_IDENTITY: &str = "fos-nucleus-object+fos-nucleus-region";
pub const MAX_SEED_RECORDS_CLI: u64 = 256;

/// The next number of the generator that makes the schedules of this crate.
pub fn draw(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Exact `objects-v1` 64-step schedule matching `crates/lab/fos-lab/src/objects.rs`.
pub fn objects_v1_schedule(mut seed: u64) -> [RefOp; OBJECTS_V1_STEPS] {
    use RefOp::*;
    let mut next = || draw(&mut seed);
    let mut mask = RefRights::READ;
    for bit in [RefRights::WRITE, RefRights::TRANSFER, RefRights::REVOKE] {
        if next() & 1 != 0 {
            mask = mask.with(bit);
        }
    }
    let original = RefHandle {
        slot: 0,
        generation: 1,
    };
    let alias = RefHandle {
        slot: 1,
        generation: 1,
    };
    let reused = RefHandle {
        slot: 0,
        generation: 2,
    };
    let foreign = RefHandle {
        slot: 2,
        generation: 1,
    };
    let mut ops = vec![
        Carve(ROOT, 8 + next() % 9),
        Carve(ROOT, 8),
        Carve(1, 4),
        Create(1, next()),
        Duplicate(original, mask),
        Transfer(original, 2),
        Create(3, next()),
        Reserve(3, 1 + next() % 4),
        Reserve(2, 0),
    ];
    let start = ops.len();
    ops.extend([
        Commit(0),
        Cancel(1),
        Write(alias, next()),
        Transfer(alias, 3),
        Revoke(alias),
        Read(original),
    ]);
    for _ in 0..34 {
        let id = 1 + (next() % 4) as usize;
        let h = [
            original,
            alias,
            reused,
            RefHandle {
                slot: 3,
                generation: 1,
            },
        ][(next() % 4) as usize];
        ops.push(match next() % 14 {
            0 => Create(id, next()),
            1 => Duplicate(h, mask),
            2 => Release(h),
            3 => Transfer(h, id),
            4 => Write(h, next()),
            5 => Spend(id, next() % 10),
            6 => Reserve(id, u64::MAX),
            7 => Abort(2),
            8 => Cancel(ROOT),
            9 => Close(id),
            10 => Revoke(h),
            11 => Read(foreign),
            _ => Read(h),
        });
    }
    for i in (start + 1..ops.len()).rev() {
        ops.swap(i, start + (next() % (i - start + 1) as u64) as usize);
    }
    ops.extend([
        Drain(1),
        Drain(3),
        Finalize(1),
        Abort(0),
        Finalize(3),
        Close(3),
    ]);
    let home = [Finalize(1), Close(1)];
    let receiver = [
        Cancel(2),
        Drain(2),
        Finalize(2),
        Abort(1),
        Finalize(2),
        Close(2),
    ];
    if next() & 1 == 0 {
        ops.extend(home);
        ops.push(Read(foreign));
        ops.extend(receiver);
    } else {
        ops.extend(receiver);
        ops.push(Read(foreign));
        ops.extend(home);
    }
    ops.try_into().expect("objects-v1 schedule length")
}

fn to_nuc_traffic(t: RefTraffic) -> NucTraffic {
    NucTraffic {
        io_bytes: t.io_bytes,
        io_ops: t.io_ops,
        network_bytes: t.network_bytes,
        audit_bytes: t.audit_bytes,
    }
}

fn to_ref_traffic(t: NucTraffic) -> RefTraffic {
    RefTraffic {
        io_bytes: t.io_bytes,
        io_ops: t.io_ops,
        network_bytes: t.network_bytes,
        audit_bytes: t.audit_bytes,
    }
}

pub fn to_nuc_budget(b: RefBudget) -> NucBudget {
    NucBudget {
        cost: b.cost,
        cpu: b.cpu,
        traffic: to_nuc_traffic(b.traffic),
        memory_guarantee: b.memory_guarantee,
        memory_limit: b.memory_limit,
        priority_ceiling: b.priority_ceiling,
        deadline: b.deadline,
    }
}

fn to_ref_budget(b: NucBudget) -> RefBudget {
    RefBudget {
        cost: b.cost,
        cpu: b.cpu,
        traffic: to_ref_traffic(b.traffic),
        memory_guarantee: b.memory_guarantee,
        memory_limit: b.memory_limit,
        priority_ceiling: b.priority_ceiling,
        deadline: b.deadline,
    }
}

fn to_nuc_rights(r: RefRights) -> NucRights {
    let bits = r.bits();
    let mut out = NucRights::NONE;
    for (ref_flag, nuc_flag) in [
        (RefRights::READ, NucRights::READ),
        (RefRights::WRITE, NucRights::WRITE),
        (RefRights::DUPLICATE, NucRights::DUPLICATE),
        (RefRights::REVOKE, NucRights::REVOKE),
        (RefRights::TRANSFER, NucRights::TRANSFER),
        (RefRights::REHOME, NucRights::REHOME),
    ] {
        if bits & ref_flag.bits() != 0 {
            out = out.union(nuc_flag);
        }
    }
    out
}

fn empty_ref_rights() -> RefRights {
    static EMPTY: OnceLock<RefRights> = OnceLock::new();
    *EMPTY.get_or_init(|| {
        let mut m = RefModel::new(4);
        m.step(RefOp::Carve(ROOT, 2))
            .expect("seed carve in empty_ref_rights fixture");
        let Ok(RefReply::Handle(h0)) = m.step(RefOp::Create(1, 0)) else {
            unreachable!("empty_ref_rights seed create");
        };
        let Ok(RefReply::Handle(h1)) = m.step(RefOp::Duplicate(
            h0,
            RefRights::READ.with(RefRights::DUPLICATE),
        )) else {
            unreachable!("empty_ref_rights seed dup1");
        };
        let Ok(RefReply::Handle(h2)) = m.step(RefOp::Duplicate(h1, RefRights::WRITE)) else {
            unreachable!("empty_ref_rights seed dup2");
        };
        m.state().entries[&h2.slot].rights
    })
}

fn try_to_ref_rights(r: NucRights) -> Result<RefRights, String> {
    let allowed = NucRights::MODEL_ALL.union(NucRights::REHOME).bits();
    let extra = r.bits() & !allowed;
    if extra != 0 {
        return Err(format!("unmodeled NucRights bits {extra:#x}"));
    }
    let bits = r.bits();
    let mut built: Option<RefRights> = None;
    for (nuc_flag, ref_flag) in [
        (NucRights::READ, RefRights::READ),
        (NucRights::WRITE, RefRights::WRITE),
        (NucRights::DUPLICATE, RefRights::DUPLICATE),
        (NucRights::REVOKE, RefRights::REVOKE),
        (NucRights::TRANSFER, RefRights::TRANSFER),
        (NucRights::REHOME, RefRights::REHOME),
    ] {
        if bits & nuc_flag.bits() != 0 {
            built = Some(match built {
                None => ref_flag,
                Some(prev) => prev.with(ref_flag),
            });
        }
    }
    Ok(built.unwrap_or_else(empty_ref_rights))
}

fn to_nuc_handle(h: RefHandle) -> HandleValue {
    HandleValue::new(h.slot, h.generation)
}

fn to_ref_handle(h: HandleValue) -> RefHandle {
    RefHandle {
        slot: h.slot,
        generation: h.generation.0,
    }
}

fn to_nuc_payer(p: RefPayer) -> NucPayer {
    match p {
        RefPayer::Member(r) => NucPayer::Member(r),
        RefPayer::Guest(g) => NucPayer::Guest(NucGuestId(g.0)),
    }
}

fn to_ref_payer(p: NucPayer) -> RefPayer {
    match p {
        NucPayer::Member(r) => RefPayer::Member(r),
        NucPayer::Guest(g) => RefPayer::Guest(RefGuestId(g.0)),
    }
}

pub fn to_nuc_op(op: RefOp) -> RegionOp {
    match op {
        RefOp::AdvanceTo(t) => RegionOp::AdvanceTo(t),
        RefOp::Carve(r, c) => RegionOp::Carve(r, c),
        RefOp::CarveBudget(r, b) => RegionOp::CarveBudget(r, to_nuc_budget(b)),
        RefOp::CarveWithGrace(r, b, g) => RegionOp::CarveWithGrace(r, to_nuc_budget(b), g),
        RefOp::Spend(r, a) => RegionOp::Spend(r, a),
        RefOp::SpendCpu(r, a) => RegionOp::SpendCpu(r, a),
        RefOp::Charge(r, t) => RegionOp::Charge(r, to_nuc_traffic(t)),
        RefOp::SpendCleanup(r, a) => RegionOp::SpendCleanup(r, a),
        RefOp::EnterGuest { home, region } => RegionOp::EnterGuest { home, region },
        RefOp::SpendGuestCpu(g, u) => RegionOp::SpendGuestCpu(NucGuestId(g.0), u),
        RefOp::ChargeGuest(g, t) => RegionOp::ChargeGuest(NucGuestId(g.0), to_nuc_traffic(t)),
        RefOp::LeaveGuest(g) => RegionOp::LeaveGuest(NucGuestId(g.0)),
        RefOp::Reserve(r, a) => RegionOp::Reserve(r, a),
        RefOp::Commit(t) => RegionOp::Commit(t),
        RefOp::Abort(t) => RegionOp::Abort(t),
        RefOp::QueueService(p) => RegionOp::QueueService(to_nuc_payer(p)),
        RefOp::FinishService(t) => RegionOp::FinishService(t),
        RefOp::AbandonService(t) => RegionOp::AbandonService(t),
        RefOp::Create(r, v) => RegionOp::Create(r, v),
        RefOp::Duplicate(h, m) => RegionOp::Duplicate(to_nuc_handle(h), to_nuc_rights(m)),
        RefOp::Transfer(h, dst) => RegionOp::Transfer(to_nuc_handle(h), dst),
        RefOp::Rehome(h) => RegionOp::Rehome(to_nuc_handle(h)),
        RefOp::Read(h) => RegionOp::Read(to_nuc_handle(h)),
        RefOp::Write(h, v) => RegionOp::Write(to_nuc_handle(h), v),
        RefOp::Revoke(h) => RegionOp::Revoke(to_nuc_handle(h)),
        RefOp::Release(h) => RegionOp::Release(to_nuc_handle(h)),
        RefOp::Cancel(r) => RegionOp::Cancel(r),
        RefOp::CancelWith {
            region,
            kind,
            sub_reason,
        } => RegionOp::CancelWith {
            region,
            kind: to_nuc_cancel(kind),
            sub_reason: sub_reason.map(to_nuc_sub_reason),
        },
        RefOp::Drain(r) => RegionOp::Drain(r),
        RefOp::DrainUntil(r, d) => RegionOp::DrainUntil(r, d),
        RefOp::FinishCleanup(r) => RegionOp::FinishCleanup(r),
        RefOp::ExitMember(r) => RegionOp::ExitMember(r),
        RefOp::ExpireDrain(r) => RegionOp::ExpireDrain(r),
        RefOp::Finalize(r) => RegionOp::Finalize(r),
        RefOp::Close(r) => RegionOp::Close(r),
    }
}

pub fn to_ref_result(
    res: Result<RegionReply, RegionError>,
) -> Result<Result<RefReply, Refusal>, RegionError> {
    match res {
        Ok(RegionReply::Done) => Ok(Ok(RefReply::Done)),
        Ok(RegionReply::Exited { leaked }) => Ok(Ok(RefReply::Exited { leaked })),
        Ok(RegionReply::Child(id)) => Ok(Ok(RefReply::Child(id))),
        Ok(RegionReply::Permit(t)) => Ok(Ok(RefReply::Permit(t))),
        Ok(RegionReply::Queued(t)) => Ok(Ok(RefReply::Queued(t))),
        Ok(RegionReply::Entered(g)) => Ok(Ok(RefReply::Entered(RefGuestId(g.0)))),
        Ok(RegionReply::Handle(h)) => Ok(Ok(RefReply::Handle(to_ref_handle(h)))),
        Ok(RegionReply::Value(v)) => Ok(Ok(RefReply::Value(v))),
        Err(RegionError::Exhausted) => Ok(Err(Refusal::Exhausted)),
        Err(RegionError::DeadlineElapsed) => Ok(Err(Refusal::DeadlineElapsed)),
        Err(RegionError::ClockRegression) => Ok(Err(Refusal::ClockRegression)),
        Err(RegionError::Closing) => Ok(Err(Refusal::Closing)),
        Err(RegionError::Busy) => Ok(Err(Refusal::Busy)),
        Err(RegionError::ForcedFinalizationRequired) => {
            Ok(Err(Refusal::ForcedFinalizationRequired))
        }
        Err(RegionError::WrongPhase) => Ok(Err(Refusal::WrongPhase)),
        Err(RegionError::NoRegion) => Ok(Err(Refusal::NoRegion)),
        Err(RegionError::NoTicket) => Ok(Err(Refusal::NoTicket)),
        Err(RegionError::Settled) => Ok(Err(Refusal::Settled)),
        Err(RegionError::Stale) => Ok(Err(Refusal::Stale)),
        Err(RegionError::Revoked) => Ok(Err(Refusal::Revoked)),
        Err(RegionError::Denied) => Ok(Err(Refusal::Denied)),
        Err(RegionError::NoTable) => Ok(Err(Refusal::NoTable)),
        Err(RegionError::NoSlot) => Ok(Err(Refusal::NoSlot)),
        Err(RegionError::WrongKind) => Ok(Err(Refusal::WrongKind)),
        Err(
            fatal @ (RegionError::OutOfMemory
            | RegionError::TooDeep
            | RegionError::InvalidPageSize
            | RegionError::LockOrderViolation),
        ) => Err(fatal),
    }
}

fn to_nuc_cancel(kind: RefCancel) -> NucCancel {
    match kind {
        RefCancel::User => NucCancel::User,
        RefCancel::Timeout => NucCancel::Timeout,
        RefCancel::Deadline => NucCancel::Deadline,
        RefCancel::PollQuota => NucCancel::PollQuota,
        RefCancel::CostBudget => NucCancel::CostBudget,
        RefCancel::FailFast => NucCancel::FailFast,
        RefCancel::RaceLost => NucCancel::RaceLost,
        RefCancel::LinkedExit => NucCancel::LinkedExit,
        RefCancel::ParentCancelled => NucCancel::ParentCancelled,
        RefCancel::ResourceUnavailable => NucCancel::ResourceUnavailable,
        RefCancel::Shutdown => NucCancel::Shutdown,
    }
}

fn to_ref_cancel(kind: NucCancel) -> RefCancel {
    match kind {
        NucCancel::User => RefCancel::User,
        NucCancel::Timeout => RefCancel::Timeout,
        NucCancel::Deadline => RefCancel::Deadline,
        NucCancel::PollQuota => RefCancel::PollQuota,
        NucCancel::CostBudget => RefCancel::CostBudget,
        NucCancel::FailFast => RefCancel::FailFast,
        NucCancel::RaceLost => RefCancel::RaceLost,
        NucCancel::LinkedExit => RefCancel::LinkedExit,
        NucCancel::ParentCancelled => RefCancel::ParentCancelled,
        NucCancel::ResourceUnavailable => RefCancel::ResourceUnavailable,
        NucCancel::Shutdown => RefCancel::Shutdown,
    }
}

fn to_nuc_sub_reason(sub: RefSubReason) -> NucSubReason {
    match sub {
        RefSubReason::Revoked => NucSubReason::Revoked,
        RefSubReason::OutOfMemory => NucSubReason::OutOfMemory,
        RefSubReason::ComponentFault => NucSubReason::ComponentFault,
    }
}

fn to_ref_sub_reason(sub: NucSubReason) -> RefSubReason {
    match sub {
        NucSubReason::Revoked => RefSubReason::Revoked,
        NucSubReason::OutOfMemory => RefSubReason::OutOfMemory,
        NucSubReason::ComponentFault => RefSubReason::ComponentFault,
    }
}

/// Fallibly project live Nucleus (`fos-nucleus-object` + `fos-nucleus-region`) state into an
/// exact `fos_reference::State` observation, refusing to alias unmodeled rights, cancellation
/// causes, or obligation kinds.
pub fn try_project_state(rt: &RegionRuntime) -> Result<RefState, String> {
    let mut accounts = Vec::with_capacity(rt.accounts().len());
    for a in rt.accounts().iter() {
        let first_cancel = a.first_cancel.map(to_ref_cancel);
        let cancel_sub_reason = a.cancel_sub_reason.map(to_ref_sub_reason);
        accounts.push(RefAccount {
            parent: a.parent,
            phase: match a.phase {
                RegionPhase::Open => RefPhase::Open,
                RegionPhase::Closing => RefPhase::Closing,
                RegionPhase::Draining => RefPhase::Draining,
                RegionPhase::Finalizing => RefPhase::Finalizing,
                RegionPhase::Closed => RefPhase::Closed,
            },
            first_cancel,
            cancel_sub_reason,
            cleanup: match a.cleanup {
                NucCleanup::Untimed => RefCleanup::Untimed,
                NucCleanup::PendingUntil(d) => RefCleanup::PendingUntil(d),
                NucCleanup::GuestsUntil(d) => RefCleanup::GuestsUntil(d),
                NucCleanup::Finished => RefCleanup::Finished,
                NucCleanup::Expired => RefCleanup::Expired,
            },
            grant: to_ref_budget(a.grant),
            free: a.free,
            spent: a.spent,
            escrow: a.escrow,
            memory_unassigned: a.memory_unassigned,
            memory_local: a.memory_local,
            cpu_free: a.cpu_free,
            initial_cpu_grace: a.initial_cpu_grace,
            cpu_grace: a.cpu_grace,
            cpu_protected: a.cpu_protected,
            cpu_spent: a.cpu_spent,
            traffic_free: to_ref_traffic(a.traffic_free),
            traffic_spent: to_ref_traffic(a.traffic_spent),
        });
    }

    let mut tickets = Vec::with_capacity(rt.obligations().len());
    for (idx, t) in rt.obligations().iter().enumerate() {
        let kind = match t.kind {
            NucObKind::ServiceTurn => RefObKind::ServiceTurn,
            NucObKind::SemaphorePermit => RefObKind::SemaphorePermit,
            other => {
                return Err(format!(
                    "unmodeled NucObKind::{other:?} on obligation {idx}"
                ));
            }
        };
        tickets.push(RefReservation {
            owner: t.owner,
            holder: match t.holder {
                NucHolder::SoleMember(r) => RefHolder::SoleMember(r),
                NucHolder::Scheduler(p) => RefHolder::Scheduler(to_ref_payer(p)),
            },
            kind,
            amount: t.amount,
            decision: match t.decision {
                NucDecision::Reserved => RefDecision::Reserved,
                NucDecision::Committed => RefDecision::Committed,
                NucDecision::Aborted => RefDecision::Aborted,
                NucDecision::Retired => RefDecision::Retired,
                NucDecision::Leaked => RefDecision::Leaked,
            },
        });
    }

    let guests = rt
        .guests()
        .iter()
        .map(|g| RefGuest {
            home: g.home,
            region: g.region,
            active: g.active,
        })
        .collect();

    let table = rt
        .objects
        .table(rt.table_id)
        .map_err(|e| format!("runtime handle table missing: {e:?}"))?;
    let mut entries = BTreeMap::new();
    let mut generations = Vec::with_capacity(table.slots().len());
    for (idx, slot) in table.slots().iter().enumerate() {
        generations.push(slot.high_water_generation);
        if let SlotState::Occupied(e) = slot.state {
            entries.insert(
                idx,
                RefEntry {
                    owner: e.owner,
                    object: e.object_id,
                    generation: e.slot_generation.0,
                    rights: try_to_ref_rights(e.rights)
                        .map_err(|msg| format!("slot {idx}: {msg}"))?,
                },
            );
        }
    }

    let objects = rt
        .objects
        .objects()
        .iter()
        .map(|o| RefObject {
            home: o.home,
            value: o.value,
            revoked: o.revoked,
        })
        .collect();

    Ok(RefState {
        now: rt.now(),
        accounts,
        tickets,
        guests,
        entries,
        generations,
        objects,
        several: Default::default(),
    })
}

/// Project live Nucleus (`fos-nucleus-object` + `fos-nucleus-region`) state into an
/// exact `fos_reference::State` observation for step-level equality and `fos_lab::oracle::check`.
pub fn project_state(rt: &RegionRuntime) -> RefState {
    try_project_state(rt).expect("unmodeled nucleus state in project_state")
}

/// Classification of a differential divergence or oracle fault (`fos-yoqv9` / `fos-ldap6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivergenceKind {
    InitError,
    InvalidCampaign,
    PreProjection,
    PostProjection,
    UnrepresentableError,
    ReplyMismatch,
    StateMismatch,
    OracleFault,
    InvariantViolation,
}

impl DivergenceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InitError => "InitError",
            Self::InvalidCampaign => "InvalidCampaign",
            Self::PreProjection => "PreProjection",
            Self::PostProjection => "PostProjection",
            Self::UnrepresentableError => "UnrepresentableError",
            Self::ReplyMismatch => "ReplyMismatch",
            Self::StateMismatch => "StateMismatch",
            Self::OracleFault => "OracleFault",
            Self::InvariantViolation => "InvariantViolation",
        }
    }
}

/// First divergence or oracle fault recorded during differential refinement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub kind: DivergenceKind,
    pub page_size: u32,
    pub seed: u64,
    pub step: usize,
    pub op: RefOp,
    pub expected_transition: String,
    pub observed_transition: String,
    pub detail: String,
}

/// Cause-preserving minimization outcome (`fos-yoqv9`, `fos-ldap6`).
/// If a reduced candidate alters the failure cause, the unminimized failing input is retained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MinimizedReport {
    pub minimized: bool,
    pub unminimized_retained: bool,
    pub cause_preserved: bool,
    pub ops: Vec<RefOp>,
    pub divergence: Box<Divergence>,
    pub reduced_cause: Option<DivergenceKind>,
}

/// Per-seed sequential commitment binding page size, seed, step count, and every transition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeedRecord {
    pub seed: u64,
    pub steps: u32,
    pub chain_sha256: [u8; 32],
    pub committed: bool,
    pub home_first_revoked: bool,
}

impl SeedRecord {
    pub fn chain_hex(&self) -> String {
        hex_encode(&self.chain_sha256)
    }
}

fn hash_traffic(h: &mut Sha256, t: RefTraffic) {
    h.update_u64(t.io_bytes);
    h.update_u64(t.io_ops);
    h.update_u64(t.network_bytes);
    h.update_u64(t.audit_bytes);
}

fn hash_budget(h: &mut Sha256, b: RefBudget) {
    h.update_u64(b.cost);
    h.update_u64(b.cpu);
    hash_traffic(h, b.traffic);
    h.update_u64(b.memory_guarantee);
    h.update_u64(b.memory_limit);
    h.update_u8(b.priority_ceiling);
    h.update_u64(b.deadline);
}

fn hash_payer(h: &mut Sha256, p: RefPayer) {
    match p {
        RefPayer::Member(r) => {
            h.update_u8(1);
            h.update_usize(r);
        }
        RefPayer::Guest(g) => {
            h.update_u8(2);
            h.update_usize(g.0);
        }
    }
}

fn hash_handle(h: &mut Sha256, handle: RefHandle) {
    h.update_usize(handle.slot);
    h.update_u64(handle.generation);
}

fn hash_op(h: &mut Sha256, op: RefOp) {
    match op {
        RefOp::AdvanceTo(t) => {
            h.update_u8(1);
            h.update_u64(t);
        }
        RefOp::Carve(r, c) => {
            h.update_u8(2);
            h.update_usize(r);
            h.update_u64(c);
        }
        RefOp::CarveBudget(r, b) => {
            h.update_u8(3);
            h.update_usize(r);
            hash_budget(h, b);
        }
        RefOp::CarveWithGrace(r, b, g) => {
            h.update_u8(4);
            h.update_usize(r);
            hash_budget(h, b);
            h.update_u64(g);
        }
        RefOp::Spend(r, a) => {
            h.update_u8(5);
            h.update_usize(r);
            h.update_u64(a);
        }
        RefOp::SpendCpu(r, a) => {
            h.update_u8(6);
            h.update_usize(r);
            h.update_u64(a);
        }
        RefOp::Charge(r, t) => {
            h.update_u8(7);
            h.update_usize(r);
            hash_traffic(h, t);
        }
        RefOp::SpendCleanup(r, a) => {
            h.update_u8(8);
            h.update_usize(r);
            h.update_u64(a);
        }
        RefOp::EnterGuest { home, region } => {
            h.update_u8(9);
            h.update_usize(home);
            h.update_usize(region);
        }
        RefOp::SpendGuestCpu(g, u) => {
            h.update_u8(10);
            h.update_usize(g.0);
            h.update_u64(u);
        }
        RefOp::ChargeGuest(g, t) => {
            h.update_u8(11);
            h.update_usize(g.0);
            hash_traffic(h, t);
        }
        RefOp::LeaveGuest(g) => {
            h.update_u8(12);
            h.update_usize(g.0);
        }
        RefOp::Reserve(r, a) => {
            h.update_u8(13);
            h.update_usize(r);
            h.update_u64(a);
        }
        RefOp::Commit(t) => {
            h.update_u8(14);
            h.update_usize(t);
        }
        RefOp::Abort(t) => {
            h.update_u8(15);
            h.update_usize(t);
        }
        RefOp::QueueService(p) => {
            h.update_u8(16);
            hash_payer(h, p);
        }
        RefOp::FinishService(t) => {
            h.update_u8(17);
            h.update_usize(t);
        }
        RefOp::AbandonService(t) => {
            h.update_u8(18);
            h.update_usize(t);
        }
        RefOp::Create(r, v) => {
            h.update_u8(19);
            h.update_usize(r);
            h.update_u64(v);
        }
        RefOp::Duplicate(handle, rights) => {
            h.update_u8(20);
            hash_handle(h, handle);
            h.update_u8(rights.bits());
        }
        RefOp::Transfer(handle, dst) => {
            h.update_u8(21);
            hash_handle(h, handle);
            h.update_usize(dst);
        }
        RefOp::Rehome(handle) => {
            h.update_u8(22);
            hash_handle(h, handle);
        }
        RefOp::Read(handle) => {
            h.update_u8(23);
            hash_handle(h, handle);
        }
        RefOp::Write(handle, v) => {
            h.update_u8(24);
            hash_handle(h, handle);
            h.update_u64(v);
        }
        RefOp::Revoke(handle) => {
            h.update_u8(25);
            hash_handle(h, handle);
        }
        RefOp::Release(handle) => {
            h.update_u8(26);
            hash_handle(h, handle);
        }
        RefOp::Cancel(r) => {
            h.update_u8(27);
            h.update_usize(r);
        }
        RefOp::CancelWith {
            region,
            kind,
            sub_reason,
        } => {
            h.update_u8(35);
            h.update_usize(region);
            h.update_u8(kind.canonical_rank() + 1);
            h.update_u8(sub_reason.map_or(0, RefSubReason::rank));
        }
        RefOp::Drain(r) => {
            h.update_u8(28);
            h.update_usize(r);
        }
        RefOp::DrainUntil(r, d) => {
            h.update_u8(29);
            h.update_usize(r);
            h.update_u64(d);
        }
        RefOp::FinishCleanup(r) => {
            h.update_u8(30);
            h.update_usize(r);
        }
        RefOp::ExitMember(r) => {
            h.update_u8(31);
            h.update_usize(r);
        }
        RefOp::ExpireDrain(r) => {
            h.update_u8(32);
            h.update_usize(r);
        }
        RefOp::Finalize(r) => {
            h.update_u8(33);
            h.update_usize(r);
        }
        RefOp::Close(r) => {
            h.update_u8(34);
            h.update_usize(r);
        }
    }
}

fn hash_outcome(h: &mut Sha256, res: Result<RefReply, Refusal>) {
    match res {
        Ok(reply) => {
            h.update_u8(0);
            match reply {
                RefReply::Done => h.update_u8(1),
                RefReply::Exited { leaked } => {
                    h.update_u8(2);
                    h.update_usize(leaked);
                }
                RefReply::Child(r) => {
                    h.update_u8(3);
                    h.update_usize(r);
                }
                RefReply::Permit(t) => {
                    h.update_u8(4);
                    h.update_usize(t);
                }
                RefReply::Queued(t) => {
                    h.update_u8(5);
                    h.update_usize(t);
                }
                RefReply::Entered(g) => {
                    h.update_u8(6);
                    h.update_usize(g.0);
                }
                RefReply::Handle(handle) => {
                    h.update_u8(7);
                    hash_handle(h, handle);
                }
                RefReply::Value(v) => {
                    h.update_u8(8);
                    h.update_u64(v);
                }
            }
        }
        Err(refusal) => {
            h.update_u8(1);
            h.update_u8(match refusal {
                Refusal::Exhausted => 1,
                Refusal::DeadlineElapsed => 2,
                Refusal::ClockRegression => 3,
                Refusal::Closing => 4,
                Refusal::Busy => 5,
                Refusal::ForcedFinalizationRequired => 6,
                Refusal::WrongPhase => 7,
                Refusal::NoRegion => 8,
                Refusal::NoTicket => 9,
                Refusal::Settled => 10,
                Refusal::Stale => 11,
                Refusal::Revoked => 12,
                Refusal::Denied => 13,
                Refusal::NoTable => 14,
                Refusal::NoSlot => 15,
                Refusal::WrongKind => 16,
                Refusal::TooDeep => 17,
            });
        }
    }
}

fn hash_state(h: &mut Sha256, s: &RefState) {
    h.update_u64(s.now);
    h.update_usize(s.accounts.len());
    for a in &s.accounts {
        match a.parent {
            None => h.update_u8(0),
            Some(p) => {
                h.update_u8(1);
                h.update_usize(p);
            }
        }
        h.update_u8(match a.phase {
            RefPhase::Open => 0,
            RefPhase::Closing => 1,
            RefPhase::Draining => 2,
            RefPhase::Finalizing => 3,
            RefPhase::Closed => 4,
        });
        h.update_u8(match a.first_cancel {
            None => 0,
            Some(RefCancel::User) => 1,
            Some(RefCancel::ParentCancelled) => 2,
            Some(RefCancel::Deadline) => 3,
            Some(RefCancel::Timeout) => 4,
            Some(RefCancel::PollQuota) => 5,
            Some(RefCancel::CostBudget) => 6,
            Some(RefCancel::FailFast) => 7,
            Some(RefCancel::RaceLost) => 8,
            Some(RefCancel::LinkedExit) => 9,
            Some(RefCancel::ResourceUnavailable) => 10,
            Some(RefCancel::Shutdown) => 11,
        });
        h.update_u8(a.cancel_sub_reason.map_or(0, RefSubReason::rank));
        match a.cleanup {
            RefCleanup::Untimed => h.update_u8(0),
            RefCleanup::PendingUntil(d) => {
                h.update_u8(1);
                h.update_u64(d);
            }
            RefCleanup::GuestsUntil(d) => {
                h.update_u8(2);
                h.update_u64(d);
            }
            RefCleanup::Finished => h.update_u8(3),
            RefCleanup::Expired => h.update_u8(4),
        }
        hash_budget(h, a.grant);
        h.update_u64(a.free);
        h.update_u64(a.spent);
        h.update_u64(a.escrow);
        h.update_u64(a.memory_unassigned);
        h.update_u64(a.memory_local);
        h.update_u64(a.cpu_free);
        match a.initial_cpu_grace {
            None => h.update_u8(0),
            Some(v) => {
                h.update_u8(1);
                h.update_u64(v);
            }
        }
        match a.cpu_grace {
            None => h.update_u8(0),
            Some(v) => {
                h.update_u8(1);
                h.update_u64(v);
            }
        }
        match a.cpu_protected {
            None => h.update_u8(0),
            Some(v) => {
                h.update_u8(1);
                h.update_u64(v);
            }
        }
        h.update_u64(a.cpu_spent);
        hash_traffic(h, a.traffic_free);
        hash_traffic(h, a.traffic_spent);
    }
    h.update_usize(s.tickets.len());
    for t in &s.tickets {
        h.update_usize(t.owner);
        match t.holder {
            RefHolder::SoleMember(r) => {
                h.update_u8(1);
                h.update_usize(r);
            }
            RefHolder::Scheduler(p) => {
                h.update_u8(2);
                hash_payer(h, p);
            }
        }
        h.update_u8(match t.kind {
            RefObKind::SemaphorePermit => 1,
            RefObKind::ServiceTurn => 2,
        });
        h.update_u64(t.amount);
        h.update_u8(match t.decision {
            RefDecision::Reserved => 0,
            RefDecision::Committed => 1,
            RefDecision::Aborted => 2,
            RefDecision::Retired => 3,
            RefDecision::Leaked => 4,
        });
    }
    h.update_usize(s.guests.len());
    for g in &s.guests {
        h.update_usize(g.home);
        h.update_usize(g.region);
        h.update_u8(u8::from(g.active));
    }
    h.update_usize(s.entries.len());
    for (&slot, e) in &s.entries {
        h.update_usize(slot);
        h.update_usize(e.owner);
        h.update_usize(e.object);
        h.update_u64(e.generation);
        h.update_u8(e.rights.bits());
    }
    h.update_usize(s.generations.len());
    for &g in &s.generations {
        h.update_u64(g);
    }
    h.update_usize(s.objects.len());
    for o in &s.objects {
        h.update_usize(o.home);
        h.update_u64(o.value);
        h.update_u8(u8::from(o.revoked));
    }
}

/// One bound per-step differential transition sample for deterministic hashing.
#[derive(Clone, Copy, Debug)]
pub struct TransitionSample<'a> {
    pub page_size: u32,
    pub seed: u64,
    pub step: u32,
    pub op: RefOp,
    pub ref_reply: Result<RefReply, Refusal>,
    pub nuc_reply: Result<RefReply, Refusal>,
    pub after_state: &'a RefState,
    pub permitted_divergence: Option<&'a str>,
}

/// Sequentially absorb one bound transition comparison into a per-seed SHA-256 chain.
/// Binds page size, seed, operation ordinal, target identity, operation, reference reply,
/// Nucleus reply, full post-step state, and any permitted divergence tag so an earlier
/// mismatch can never be erased by a matching final state.
pub fn hash_transition_step(h: &mut Sha256, sample: &TransitionSample<'_>) {
    h.update(b"step\0");
    h.update_u32(sample.page_size);
    h.update_u64(sample.seed);
    h.update_u32(sample.step);
    hash_op(h, sample.op);
    hash_outcome(h, sample.ref_reply);
    hash_outcome(h, sample.nuc_reply);
    hash_state(h, sample.after_state);
    match sample.permitted_divergence {
        None => h.update_u8(0),
        Some(tag) => {
            h.update_u8(1);
            h.update_usize(tag.len());
            h.update(tag.as_bytes());
        }
    }
}

fn new_seed_hasher(page_size: u32, seed: u64) -> Sha256 {
    let mut h = Sha256::new();
    h.update(b"fos-lab11-seed-v1\0");
    h.update_u32(page_size);
    h.update_u64(seed);
    h.update(TARGET_IDENTITY.as_bytes());
    h.update_u8(0);
    h
}

/// Hash an explicit ordered transition sequence for one seed, returning its chain digest.
pub fn hash_transition_trace(
    page_size: u32,
    seed: u64,
    transitions: &[TransitionSample<'_>],
) -> [u8; 32] {
    let mut h = new_seed_hasher(page_size, seed);
    for sample in transitions {
        hash_transition_step(&mut h, sample);
    }
    h.finalize()
}

/// Lockstep differential pair running Nucleus (`NUC.01` + `NUC.02`) alongside `fos-reference::Model`
/// and checking every step with `fos_lab::oracle::check`.
pub struct DifferentialPair {
    pub reference: RefModel,
    pub nucleus: RegionRuntime,
    budget: AllocBudget,
    page_size: u32,
}

impl DifferentialPair {
    pub fn new_cost(grant: u64, page_size: u32) -> Result<Self, String> {
        let mut budget = AllocBudget::unlimited();
        let nucleus = RegionRuntime::new_cost(grant, page_size, &mut budget)
            .map_err(|e| format!("nucleus init failed: {e:?}"))?;
        let reference = RefModel::new(grant);
        Ok(Self {
            reference,
            nucleus,
            budget,
            page_size,
        })
    }

    pub fn with_budget(
        grant: RefBudget,
        funded_close: bool,
        page_size: u32,
    ) -> Result<Self, String> {
        let mut budget = AllocBudget::unlimited();
        let reference = if funded_close {
            RefModel::with_funded_close(grant)
        } else {
            RefModel::with_budget(grant)
        }
        .map_err(|e| format!("ref init failed: {e:?}"))?;
        let nucleus =
            RegionRuntime::with_budget(to_nuc_budget(grant), funded_close, page_size, &mut budget)
                .map_err(|e| format!("nucleus init failed: {e:?}"))?;
        Ok(Self {
            reference,
            nucleus,
            budget,
            page_size,
        })
    }

    /// Execute one operation on both `fos-reference` and Nucleus, enforcing:
    /// 1. Exact reply/refusal agreement,
    /// 2. Exact full state equality,
    /// 3. `fos_lab::oracle::check` on the projected Nucleus transition,
    /// 4. `nucleus.verify_invariants()`.
    pub fn step_checked(
        &mut self,
        seed: u64,
        step: usize,
        op: RefOp,
        allow_obligation_leaked: bool,
    ) -> Result<Result<RefReply, Refusal>, Box<Divergence>> {
        let page_size = self.page_size;
        let before_nuc = try_project_state(&self.nucleus).map_err(|detail| {
            Box::new(Divergence {
                kind: DivergenceKind::PreProjection,
                page_size,
                seed,
                step,
                op,
                expected_transition: "projectable pre-step state".into(),
                observed_transition: detail.clone(),
                detail: format!("pre-step projection failed: {detail}"),
            })
        })?;
        // A driver may have the region cleaned in slices before it closes (`fos-gmu0o.3.11`).
        // The model knows nothing of that and has to agree all the same. Often a rest is left.
        if let RefOp::Close(id) = op {
            let mut random = seed ^ step as u64;
            for _ in 0..draw(&mut random) % 24 {
                let steps = draw(&mut random) as usize % 4;
                if self.nucleus.clean(id, steps, &mut self.budget) != Ok(false) {
                    break;
                }
                self.verify(seed, step, op)?;
            }
        }
        let ref_reply = self.reference.step(op);
        let nuc_reply =
            to_ref_result(self.nucleus.step(to_nuc_op(op), &mut self.budget)).map_err(|fatal| {
                Box::new(Divergence {
                    kind: DivergenceKind::UnrepresentableError,
                    page_size,
                    seed,
                    step,
                    op,
                    expected_transition: format!("{ref_reply:?}"),
                    observed_transition: format!("RegionError::{fatal:?}"),
                    detail: format!("unrepresentable nucleus error: {fatal:?} (ref={ref_reply:?})"),
                })
            })?;
        let after_nuc = try_project_state(&self.nucleus).map_err(|detail| {
            Box::new(Divergence {
                kind: DivergenceKind::PostProjection,
                page_size,
                seed,
                step,
                op,
                expected_transition: format!("{ref_reply:?}"),
                observed_transition: detail.clone(),
                detail: format!("post-step projection failed: {detail}"),
            })
        })?;

        if nuc_reply != ref_reply {
            return Err(Box::new(Divergence {
                kind: DivergenceKind::ReplyMismatch,
                page_size,
                seed,
                step,
                op,
                expected_transition: format!("{ref_reply:?}"),
                observed_transition: format!("{nuc_reply:?}"),
                detail: format!("reply mismatch: ref={ref_reply:?} nuc={nuc_reply:?}"),
            }));
        }
        if after_nuc != *self.reference.state() {
            return Err(Box::new(Divergence {
                kind: DivergenceKind::StateMismatch,
                page_size,
                seed,
                step,
                op,
                expected_transition: format!("state={:?}", self.reference.state()),
                observed_transition: format!("state={after_nuc:?}"),
                detail: format!(
                    "state mismatch:\nref={:?}\nnuc={:?}",
                    self.reference.state(),
                    after_nuc
                ),
            }));
        }
        match oracle::check(&before_nuc, op, nuc_reply, &after_nuc) {
            Ok(()) => {}
            Err(Fault::ObligationLeaked { .. }) if allow_obligation_leaked => {}
            Err(fault) => {
                return Err(Box::new(Divergence {
                    kind: DivergenceKind::OracleFault,
                    page_size,
                    seed,
                    step,
                    op,
                    expected_transition: "oracle::Ok(())".into(),
                    observed_transition: format!("oracle::Err({fault:?})"),
                    detail: format!("LAB.04 oracle rejected Nucleus transition: {fault:?}"),
                }));
            }
        }
        self.verify(seed, step, op)?;
        Ok(nuc_reply)
    }

    fn verify(&self, seed: u64, step: usize, op: RefOp) -> Result<(), Box<Divergence>> {
        self.nucleus.verify_invariants().map_err(|v| {
            Box::new(Divergence {
                kind: DivergenceKind::InvariantViolation,
                page_size: self.page_size,
                seed,
                step,
                op,
                expected_transition: "verify_invariants::Ok(())".into(),
                observed_transition: format!("verify_invariants::Err({v:?})"),
                detail: format!("Nucleus internal invariant violation: {v:?}"),
            })
        })
    }
}

/// Summary of the `objects-v1` differential campaign against Nucleus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignStats {
    pub page_size: u32,
    pub seeds: u64,
    pub total_steps: u64,
    pub commits: u64,
    pub aborts: u64,
    pub home_first_revoked: u64,
    pub receiver_first_stale: u64,
    pub coverage_sha256: [u8; 32],
}

impl CampaignStats {
    pub fn coverage_hex(&self) -> String {
        hex_encode(&self.coverage_sha256)
    }
}

/// Shrinks a failing input to a 1-minimal subsequence (`fos-93u`): `fails`
/// holds for the result, and removing any single remaining element makes it
/// pass. Returns `None` when the whole input does not fail.
pub fn minimize<T: Clone>(input: &[T], fails: impl Fn(&[T]) -> bool) -> Option<Vec<T>> {
    if !fails(input) {
        return None;
    }
    let mut current = input.to_vec();
    loop {
        let before = current.len();
        let mut index = 0;
        while index < current.len() {
            let mut candidate = current.clone();
            candidate.remove(index);
            if fails(&candidate) {
                current = candidate;
            } else {
                index += 1;
            }
        }
        if current.len() == before {
            break;
        }
    }
    Some(current)
}

fn fault_discriminant(observed: &str) -> &str {
    let inner = observed
        .strip_prefix("oracle::Err(")
        .or_else(|| observed.strip_prefix("verify_invariants::Err("))
        .unwrap_or(observed);
    let end = inner.find(['{', '(', ')', ' ']).unwrap_or(inner.len());
    &inner[..end]
}

fn is_subsequence(needle: &[RefOp], haystack: &[RefOp]) -> bool {
    let mut hi = 0usize;
    for op in needle {
        let mut found = false;
        while hi < haystack.len() {
            let cur = haystack[hi];
            hi += 1;
            if cur == *op {
                found = true;
                break;
            }
        }
        if !found {
            return false;
        }
    }
    true
}

fn same_divergence_cause(orig: &Divergence, cand: &Divergence) -> bool {
    if cand.kind != orig.kind || cand.page_size != orig.page_size || cand.op != orig.op {
        return false;
    }
    match orig.kind {
        DivergenceKind::OracleFault
        | DivergenceKind::UnrepresentableError
        | DivergenceKind::InvariantViolation => {
            fault_discriminant(&orig.observed_transition)
                == fault_discriminant(&cand.observed_transition)
        }
        DivergenceKind::ReplyMismatch => {
            orig.expected_transition == cand.expected_transition
                && orig.observed_transition == cand.observed_transition
        }
        DivergenceKind::PreProjection | DivergenceKind::PostProjection => {
            fault_discriminant(&orig.expected_transition)
                == fault_discriminant(&cand.expected_transition)
                && fault_discriminant(&orig.observed_transition)
                    == fault_discriminant(&cand.observed_transition)
        }
        _ => true,
    }
}

/// Shrink `ops` ONLY while every reduction preserves `(kind, page_size, op)` and fault
/// discriminant (`fos-yoqv9`/`fos-ldap6`). Repeats to a 1-minimal fixed point.
/// If a supplied reduced candidate changes the failure cause, retain the unminimized trace.
pub fn minimize_divergence_preserving_cause<F>(ops: &[RefOp], eval: F) -> Option<MinimizedReport>
where
    F: Fn(&[RefOp]) -> Result<(), Box<Divergence>>,
{
    let mut current = ops.to_vec();
    let mut current_div = eval(ops).err()?;
    loop {
        let before = current.len();
        let mut index = 0;
        while index < current.len() {
            let mut candidate = current.clone();
            candidate.remove(index);
            match eval(&candidate) {
                Err(div) if same_divergence_cause(&current_div, &div) => {
                    current = candidate;
                    current_div = div;
                }
                _ => {
                    index += 1;
                }
            }
        }
        if current.len() == before {
            break;
        }
    }
    let shrunk = current.len() < ops.len();
    Some(MinimizedReport {
        minimized: shrunk,
        unminimized_retained: !shrunk,
        cause_preserved: true,
        ops: current,
        divergence: current_div,
        reduced_cause: None,
    })
}

/// Verify a proposed reduced example against the original failure. If the reduction changes
/// `(kind, page_size, op)` or fault discriminant, or stops reproducing, retain the unminimized
/// failure honestly.
pub fn verify_reduced_or_retain_unminimized<F>(
    original_ops: &[RefOp],
    reduced_ops: &[RefOp],
    eval: F,
) -> Option<MinimizedReport>
where
    F: Fn(&[RefOp]) -> Result<(), Box<Divergence>>,
{
    let orig = eval(original_ops).err()?;
    let is_valid_shrink =
        reduced_ops.len() < original_ops.len() && is_subsequence(reduced_ops, original_ops);
    if !is_valid_shrink {
        return Some(MinimizedReport {
            minimized: false,
            unminimized_retained: true,
            cause_preserved: false,
            ops: original_ops.to_vec(),
            divergence: orig,
            reduced_cause: None,
        });
    }
    match eval(reduced_ops) {
        Err(div) if same_divergence_cause(&orig, &div) => Some(MinimizedReport {
            minimized: true,
            unminimized_retained: false,
            cause_preserved: true,
            ops: reduced_ops.to_vec(),
            divergence: div,
            reduced_cause: Some(orig.kind),
        }),
        Err(other) => Some(MinimizedReport {
            minimized: false,
            unminimized_retained: true,
            cause_preserved: false,
            ops: original_ops.to_vec(),
            divergence: orig,
            reduced_cause: Some(other.kind),
        }),
        Ok(()) => Some(MinimizedReport {
            minimized: false,
            unminimized_retained: true,
            cause_preserved: false,
            ops: original_ops.to_vec(),
            divergence: orig,
            reduced_cause: None,
        }),
    }
}

/// Replays `ops` from a fresh `objects-v1` pair and returns the first divergence.
pub fn replay_objects_v1(seed: u64, ops: &[RefOp], page_size: u32) -> Result<(), Box<Divergence>> {
    let mut pair = DifferentialPair::new_cost(32, page_size).map_err(|detail| {
        Box::new(Divergence {
            kind: DivergenceKind::InitError,
            page_size,
            seed,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "DifferentialPair::Ok".into(),
            observed_transition: detail.clone(),
            detail,
        })
    })?;
    for (idx, &op) in ops.iter().enumerate() {
        // A refusal both sides agree on is a legal step, not a divergence.
        let _reply = pair.step_checked(seed, idx + 1, op, false)?;
    }
    Ok(())
}

/// The minimal differing input for a diverging `objects-v1` seed, replayed preserving cause.
pub fn minimal_objects_v1_divergence(
    seed: u64,
    page_size: u32,
) -> Option<(Vec<RefOp>, Box<Divergence>)> {
    let ops = objects_v1_schedule(seed);
    let report = minimize_divergence_preserving_cause(&ops, |cand| {
        replay_objects_v1(seed, cand, page_size)
    })?;
    Some((report.ops, report.divergence))
}

/// Execute one complete 64-step `objects-v1` seed and return its bound `SeedRecord`.
pub fn run_objects_v1_seed(seed: u64, page_size: u32) -> Result<SeedRecord, Box<Divergence>> {
    let ops = objects_v1_schedule(seed);
    let mut pair = DifferentialPair::new_cost(32, page_size).map_err(|detail| {
        Box::new(Divergence {
            kind: DivergenceKind::InitError,
            page_size,
            seed,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "DifferentialPair::Ok".into(),
            observed_transition: detail.clone(),
            detail,
        })
    })?;
    let mut hasher = new_seed_hasher(page_size, seed);
    let mut home_first_revoked = None;
    for (idx, op) in ops.into_iter().enumerate() {
        let step = (idx + 1) as u32;
        let reply = pair.step_checked(seed, idx + 1, op, false)?;
        hash_transition_step(
            &mut hasher,
            &TransitionSample {
                page_size,
                seed,
                step,
                op,
                ref_reply: reply,
                nuc_reply: reply,
                after_state: pair.reference.state(),
                permitted_divergence: None,
            },
        );
        if idx + 1 >= 57
            && matches!(
                op,
                RefOp::Read(RefHandle {
                    slot: 2,
                    generation: 1
                })
            )
        {
            match reply {
                Err(Refusal::Revoked) => home_first_revoked = Some(true),
                Err(Refusal::Stale) => home_first_revoked = Some(false),
                _ => {}
            }
        }
    }
    let committed = match pair.reference.state().tickets[0].decision {
        RefDecision::Committed => true,
        RefDecision::Aborted => false,
        other => {
            return Err(Box::new(Divergence {
                kind: DivergenceKind::InvariantViolation,
                page_size,
                seed,
                step: OBJECTS_V1_STEPS,
                op: ops[OBJECTS_V1_STEPS - 1],
                expected_transition: "Committed|Aborted".into(),
                observed_transition: format!("{other:?}"),
                detail: format!("ticket 0 unsettled at seed {seed}: {other:?}"),
            }));
        }
    };
    let Some(revoked) = home_first_revoked else {
        return Err(Box::new(Divergence {
            kind: DivergenceKind::InvariantViolation,
            page_size,
            seed,
            step: OBJECTS_V1_STEPS,
            op: ops[OBJECTS_V1_STEPS - 1],
            expected_transition: "Revoked|Stale on foreign probe".into(),
            observed_transition: "missing foreign probe outcome".into(),
            detail: format!("foreign handle probe missing at seed {seed}"),
        }));
    };
    Ok(SeedRecord {
        seed,
        steps: OBJECTS_V1_STEPS as u32,
        chain_sha256: hasher.finalize(),
        committed,
        home_first_revoked: revoked,
    })
}

/// Order-independent canonical aggregation over per-seed `SeedRecord`s (`fos-yoqv9`/`fos-ldap6`).
/// Accepts any permutation of independent seeds `0..expected_seeds`, rejects duplicate/omitted
/// seeds, truncated terminal steps, zero digests, or mismatched counts, and computes `coverage_sha256`.
pub fn aggregate_seed_records(
    page_size: u32,
    expected_seeds: u64,
    records: &[SeedRecord],
) -> Result<CampaignStats, String> {
    if !SUPPORTED_PAGE_SIZES.contains(&page_size) {
        return Err(format!("unsupported page_size {page_size}"));
    }
    if expected_seeds == 0
        || expected_seeds
            .checked_mul(OBJECTS_V1_STEPS as u64)
            .is_none()
    {
        return Err("expected a nonempty campaign with a representable step count".into());
    }
    if records.len() as u64 != expected_seeds {
        return Err(format!(
            "seed record count mismatch: expected {expected_seeds}, observed {}",
            records.len()
        ));
    }
    let mut sorted = records.to_vec();
    sorted.sort_by_key(|r| r.seed);
    let mut cov = Sha256::new();
    cov.update(b"fos-lab11-coverage-v1\0");
    cov.update_u32(page_size);
    cov.update_u64(expected_seeds);
    cov.update(TARGET_IDENTITY.as_bytes());
    cov.update_u8(0);

    let mut total_steps = 0u64;
    let mut commits = 0u64;
    let mut aborts = 0u64;
    let mut home_first_revoked = 0u64;
    let mut receiver_first_stale = 0u64;

    for (expected_seed, rec) in sorted.iter().enumerate() {
        let want = expected_seed as u64;
        if rec.seed != want {
            return Err(format!(
                "seed coverage mismatch at index {want}: observed seed {} (duplicate or omitted seed)",
                rec.seed
            ));
        }
        if rec.steps != OBJECTS_V1_STEPS as u32 {
            return Err(format!(
                "truncated seed {}: expected {} steps, observed {}",
                rec.seed, OBJECTS_V1_STEPS, rec.steps
            ));
        }
        if rec.chain_sha256 == [0u8; 32] {
            return Err(format!("all-zero chain digest on seed {}", rec.seed));
        }
        cov.update_u64(rec.seed);
        cov.update_u32(rec.steps);
        cov.update(&rec.chain_sha256);
        cov.update_u8(u8::from(rec.committed));
        cov.update_u8(u8::from(rec.home_first_revoked));
        total_steps += u64::from(rec.steps);
        if rec.committed {
            commits += 1;
        } else {
            aborts += 1;
        }
        if rec.home_first_revoked {
            home_first_revoked += 1;
        } else {
            receiver_first_stale += 1;
        }
    }

    Ok(CampaignStats {
        page_size,
        seeds: expected_seeds,
        total_steps,
        commits,
        aborts,
        home_first_revoked,
        receiver_first_stale,
        coverage_sha256: cov.finalize(),
    })
}

fn check_campaign_page_size(page_size: u32) -> Result<(), Box<Divergence>> {
    if SUPPORTED_PAGE_SIZES.contains(&page_size) {
        Ok(())
    } else {
        Err(Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "page_size in [4096, 16384]".into(),
            observed_transition: format!("page_size={page_size}"),
            detail: format!("unsupported page_size {page_size}"),
        }))
    }
}

fn try_alloc_seed_records(
    seed_count: u64,
    page_size: u32,
) -> Result<Vec<SeedRecord>, Box<Divergence>> {
    let cap = usize::try_from(seed_count).map_err(|_| {
        Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "allocatable seed_count".into(),
            observed_transition: format!("seed_count={seed_count}"),
            detail: format!("seed_count {seed_count} exceeds addressable capacity"),
        })
    })?;
    let mut records = Vec::new();
    if let Err(err) = records.try_reserve_exact(cap) {
        return Err(Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "allocatable seed_count".into(),
            observed_transition: format!("seed_count={seed_count}"),
            detail: format!("cannot allocate seed record buffer for {seed_count} seeds: {err}"),
        }));
    }
    Ok(records)
}

/// Run the exact `objects-v1` schedule across `seed_count` seeds (16,384 => 1,048,576 steps!)
/// comparing real `fos-nucleus-object` + `fos-nucleus-region` vs `fos-reference::Model`
/// and running `fos-lab::oracle::check` on EVERY step, returning the bound `coverage_sha256`.
pub fn run_objects_v1_differential(
    seed_count: u64,
    page_size: u32,
) -> Result<CampaignStats, Box<Divergence>> {
    check_campaign_page_size(page_size)?;
    if seed_count == 0 || seed_count.checked_mul(OBJECTS_V1_STEPS as u64).is_none() {
        return Err(Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "seed_count >= 1".into(),
            observed_transition: format!("seed_count={seed_count}"),
            detail: "expected a nonempty campaign with a representable step count".into(),
        }));
    }
    let mut records = try_alloc_seed_records(seed_count, page_size)?;
    for seed in 0..seed_count {
        records.push(run_objects_v1_seed(seed, page_size)?);
    }
    aggregate_seed_records(page_size, seed_count, &records).map_err(|detail| {
        Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "valid coverage aggregation".into(),
            observed_transition: detail.clone(),
            detail,
        })
    })
}

/// Execute `0..seed_count` and return both the per-seed `SeedRecord`s and aggregated `CampaignStats`.
pub fn run_objects_v1_seed_records(
    seed_count: u64,
    page_size: u32,
) -> Result<(Vec<SeedRecord>, CampaignStats), Box<Divergence>> {
    check_campaign_page_size(page_size)?;
    if seed_count == 0 || seed_count > MAX_SEED_RECORDS_CLI {
        return Err(Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: format!("1..={MAX_SEED_RECORDS_CLI}"),
            observed_transition: format!("seed_count={seed_count}"),
            detail: format!("seed-records supports 1..={MAX_SEED_RECORDS_CLI} seeds"),
        }));
    }
    let mut records = try_alloc_seed_records(seed_count, page_size)?;
    for seed in 0..seed_count {
        records.push(run_objects_v1_seed(seed, page_size)?);
    }
    let stats = aggregate_seed_records(page_size, seed_count, &records).map_err(|detail| {
        Box::new(Divergence {
            kind: DivergenceKind::InvalidCampaign,
            page_size,
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            expected_transition: "valid coverage aggregation".into(),
            observed_transition: detail.clone(),
            detail,
        })
    })?;
    Ok((records, stats))
}

type Registration = Result<(usize, u64), RingError>;

// The implementation gets the selected Nucleus geometry. The lab model
// independently gets the requested profile, including in the fault control.
fn register_buffers(runtime: &RegionRuntime) -> Result<Vec<Registration>, String> {
    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: runtime.page_size(),
        kernel_header_pfn: 11,
        cqe_ring_pfn: 21,
        user_index_pfn: 31,
        sqe_ring_pfn: 41,
    };
    let mut ring = CompletionRing::try_new(layout, 8, 8, 1, 1, 1, 0, &mut alloc)
        .map_err(|e| format!("ring layout {layout:?}: {e:?}"))?;
    let mut slots = Vec::new();
    let mut replies = Vec::new();
    for (pfn, len, writable) in fos_lab::BUFFER_REQUESTS {
        let reply = ring.register_buffer(pfn, len, writable, &mut alloc);
        replies.push(reply);
        if reply.is_ok() {
            slots.push(RegBufSlot {
                generation: 1,
                pfn,
                len,
                state: RegBufState::Free,
            });
        }
        // Inspect every previous registration and the first unused slot
        // after refusals too. A refusal must not allocate or damage a slot.
        if slots
            .iter()
            .enumerate()
            .any(|(i, expected)| ring.buffer_slot(i) != Ok(*expected))
            || ring.buffer_slot(slots.len()) != Err(RingError::InvalidBufferSlot)
        {
            return Err(format!(
                "page={} corrupt buffer table after step {}: {replies:?}",
                layout.page_size,
                replies.len()
            ));
        }
    }
    Ok(replies)
}

fn first_registration_difference(
    page: u32,
    actual: &[Registration],
) -> Option<(usize, Registration, Registration)> {
    fos_lab::buffer_slots(page)
        .into_iter()
        .zip(actual)
        .enumerate()
        .find_map(|(i, (slot, &got))| {
            let expected = slot
                .map(|index| (index, 1))
                .ok_or(RingError::WritableAliasToAuthoritativePage);
            (got != expected).then_some((i + 1, expected, got))
        })
}

/// Return measured registration counts separately from the page-independent
/// hand-worked cost trace. Both use the same runtime profile.
pub fn run_hand_worked_and_seeded_faults() -> Result<[usize; 2], String> {
    let mut admitted = [0; 2];
    for (cell, page_size) in SUPPORTED_PAGE_SIZES.into_iter().enumerate() {
        let mut pair = DifferentialPair::new_cost(12, page_size)?;
        let registrations = register_buffers(&pair.nucleus)?;
        if registrations.len() != fos_lab::BUFFER_REQUESTS.len()
            || registrations != register_buffers(&pair.nucleus)?
        {
            return Err(format!(
                "page={page_size}: incomplete or unstable registration trace"
            ));
        }
        if let Some((step, expected, got)) =
            first_registration_difference(page_size, &registrations)
        {
            return Err(format!(
                "page={page_size} step={step} prefix={:?} expected={expected:?} got={got:?}",
                &fos_lab::BUFFER_REQUESTS[..step],
            ));
        }
        admitted[cell] = registrations.iter().filter(|reply| reply.is_ok()).count();
        let ops = [
            RefOp::Carve(ROOT, 5),
            RefOp::Carve(ROOT, 8),
            RefOp::Spend(1, 2),
            RefOp::Reserve(1, 1),
            RefOp::Create(1, 42),
            RefOp::Duplicate(
                RefHandle {
                    slot: 0,
                    generation: 1,
                },
                RefRights::READ,
            ),
            RefOp::Write(
                RefHandle {
                    slot: 1,
                    generation: 1,
                },
                99,
            ),
            RefOp::Read(RefHandle {
                slot: 1,
                generation: 1,
            }),
            RefOp::Cancel(1),
            RefOp::Drain(1),
            RefOp::Abort(0),
            RefOp::Finalize(1),
            RefOp::Close(1),
            RefOp::Read(RefHandle {
                slot: 0,
                generation: 1,
            }),
            RefOp::Read(RefHandle {
                slot: 1,
                generation: 1,
            }),
        ];
        for (idx, op) in ops.into_iter().enumerate() {
            // Seeded fault checks on projected Nucleus state across all LAB.04 fault classes!
            if idx == 1 {
                // RefusalMutated: refused Carve(ROOT, 8) mutates free balance in a corrupted copy!
                let before = project_state(&pair.nucleus);
                let reply = pair
                    .step_checked(0, idx + 1, op, false)
                    .map_err(|d| format!("{d:?}"))?;
                let mut corrupted = project_state(&pair.nucleus);
                corrupted.accounts[ROOT].free -= 1;
                if oracle::check(&before, op, reply, &corrupted) != Err(Fault::RefusalMutated) {
                    return Err("oracle failed to catch seeded RefusalMutated on Nucleus".into());
                }
                continue;
            }
            if idx == 5 {
                // Rights: rights resurrection (WRITE bit resurrected on READ-only Duplicate) into a copy!
                let before = project_state(&pair.nucleus);
                let reply = pair
                    .step_checked(0, idx + 1, op, false)
                    .map_err(|d| format!("{d:?}"))?;
                let mut corrupted = project_state(&pair.nucleus);
                corrupted.entries.get_mut(&1).unwrap().rights =
                    RefRights::READ.with(RefRights::WRITE);
                if oracle::check(&before, op, reply, &corrupted) != Err(Fault::Rights) {
                    return Err(
                        "oracle failed to catch seeded rights resurrection on Nucleus".into(),
                    );
                }
                continue;
            }
            if idx == 10 {
                // Premature closure (`fos-vn5h`): with ticket #0 still reserved, a Finalize
                // reported as done with the child moved to Finalizing is caught at that
                // transition, before the real Abort runs.
                let before = project_state(&pair.nucleus);
                let mut corrupted = before.clone();
                corrupted.accounts[1].phase = RefPhase::Finalizing;
                let seen =
                    oracle::check(&before, RefOp::Finalize(1), Ok(RefReply::Done), &corrupted);
                if seen != Err(Fault::Quiescence) {
                    return Err(format!(
                        "oracle failed to catch seeded premature closure on Nucleus: {seen:?}"
                    ));
                }
            }
            if idx == 11 {
                // Settlement: forging a second transition on already-Aborted ticket #0!
                let before = project_state(&pair.nucleus);
                let reply = pair
                    .step_checked(0, idx + 1, op, false)
                    .map_err(|d| format!("{d:?}"))?;
                let mut corrupted = project_state(&pair.nucleus);
                corrupted.tickets[0].decision = RefDecision::Committed;
                if oracle::check(&before, op, reply, &corrupted) != Err(Fault::Settlement) {
                    return Err(
                        "oracle failed to catch seeded Settlement mutation on Nucleus".into(),
                    );
                }
                continue;
            }
            if idx == 12 {
                // Budget (double refund) AND Quiescence (unrevoked home object surviving Close)!
                let before = project_state(&pair.nucleus);
                let reply = pair
                    .step_checked(0, idx + 1, op, false)
                    .map_err(|d| format!("{d:?}"))?;
                let mut bad_budget = project_state(&pair.nucleus);
                bad_budget.accounts[ROOT].free += 1;
                if oracle::check(&before, op, reply, &bad_budget) != Err(Fault::Budget) {
                    return Err("oracle failed to catch seeded double refund on Nucleus".into());
                }
                let mut bad_quiescence = project_state(&pair.nucleus);
                bad_quiescence.objects[0].revoked = false;
                if oracle::check(&before, op, reply, &bad_quiescence) != Err(Fault::Quiescence) {
                    return Err(
                        "oracle failed to catch seeded Quiescence violation on Nucleus".into(),
                    );
                }
                continue;
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "step_checked already verified lockstep Nucleus/reference reply equality across mixed accepted and refused ops"
            )]
            let _ = pair
                .step_checked(0, idx + 1, op, false)
                .map_err(|d| format!("{d:?}"))?;
        }
        let root = &pair.nucleus.accounts()[ROOT];
        if (root.free, root.spent, root.escrow) != (10, 2, 0) {
            return Err(format!("page_size={page_size}: wrong final root {root:?}"));
        }

        // Exact `docs/spec/nucleus-objects.md` transferred-handle + stale-reuse vector,
        // PLUS Ownership (implicit home move), Authority (stale read returning Ok),
        // AND empty-rights Duplicate (`(READ|DUPLICATE) & WRITE == 0`) with zero panic!
        let mut xfer = DifferentialPair::new_cost(16, page_size)?;
        xfer.step_checked(1, 1, RefOp::Carve(ROOT, 6), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal carving region 1: {r:?}"))?;
        xfer.step_checked(1, 2, RefOp::Carve(ROOT, 6), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal carving region 2: {r:?}"))?;
        let Ok(RefReply::Handle(h0)) = xfer
            .step_checked(1, 3, RefOp::Create(1, 77), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from Create".into());
        };
        let Ok(RefReply::Handle(h1)) = xfer
            .step_checked(
                1,
                4,
                RefOp::Duplicate(
                    h0,
                    RefRights::READ
                        .with(RefRights::TRANSFER)
                        .with(RefRights::DUPLICATE),
                ),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from Duplicate".into());
        };
        // Step 5: Transfer slot 1 -> slot 2 (region 1 -> region 2); verify seeded Ownership fault!
        let before_xfer = project_state(&xfer.nucleus);
        let xfer_op = RefOp::Transfer(h1, 2);
        let xfer_reply = xfer
            .step_checked(1, 5, xfer_op, false)
            .map_err(|d| format!("{d:?}"))?;
        let Ok(RefReply::Handle(h2)) = xfer_reply else {
            return Err("expected Handle from Transfer".into());
        };
        let mut bad_owner = project_state(&xfer.nucleus);
        bad_owner.objects[0].home = 2;
        if oracle::check(&before_xfer, xfer_op, xfer_reply, &bad_owner) != Err(Fault::Ownership) {
            return Err("oracle failed to catch seeded Ownership mutation on Transfer".into());
        }
        // Also verify empty-rights Duplicate (`(READ|TRANSFER|DUPLICATE) & WRITE == 0`) works cleanly!
        let Ok(RefReply::Handle(empty_h)) = xfer
            .step_checked(1, 6, RefOp::Duplicate(h2, RefRights::WRITE), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from empty-rights Duplicate".into());
        };
        if xfer.reference.state().entries[&empty_h.slot].rights.bits() != 0 {
            return Err("expected empty rights bits == 0".into());
        }
        xfer.step_checked(1, 7, RefOp::Release(empty_h), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal releasing empty_h: {r:?}"))?;
        // Release slot 2 (h2), then Create twice to reuse slots 1 & 2 at generation 2!
        xfer.step_checked(1, 8, RefOp::Release(h2), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal releasing h2: {r:?}"))?;
        xfer.step_checked(1, 9, RefOp::Create(1, 100), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal creating slot 1 reuse object: {r:?}"))?;
        xfer.step_checked(1, 10, RefOp::Create(2, 200), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal creating slot 2 reuse object: {r:?}"))?;
        // Stale read of h2 (slot 2, gen 1) MUST return Err(Stale); forging Ok(Value(77)) triggers Authority!
        let before_stale = project_state(&xfer.nucleus);
        let stale_op = RefOp::Read(h2);
        let stale_reply = xfer
            .step_checked(1, 11, stale_op, false)
            .map_err(|d| format!("{d:?}"))?;
        if stale_reply != Err(Refusal::Stale) {
            return Err(format!(
                "expected Stale on reused slot read, got {stale_reply:?}"
            ));
        }
        let after_stale = project_state(&xfer.nucleus);
        if oracle::check(
            &before_stale,
            stale_op,
            Ok(RefReply::Value(77)),
            &after_stale,
        ) != Err(Fault::Authority)
        {
            return Err(
                "oracle failed to catch seeded Authority fault on stale handle read".into(),
            );
        }
        // Differential lockstep rehome check (`fos-3xbya`): valid move preserves holder/rights
        // and moves home/memory/teardown; missing REHOME and unfunded/closing targets refuse identically.
        let mut rehome = DifferentialPair::with_budget(
            RefBudget {
                cost: 12,
                cpu: 14,
                memory_guarantee: 4,
                memory_limit: 8,
                priority_ceiling: 4,
                deadline: 90,
                ..RefBudget::cost(12)
            },
            true,
            page_size,
        )?;
        rehome
            .step_checked(
                2,
                1,
                RefOp::CarveBudget(
                    ROOT,
                    RefBudget {
                        cost: 4,
                        cpu: 5,
                        memory_guarantee: 2,
                        memory_limit: 4,
                        ..RefBudget::cost(4)
                    },
                ),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal carving rehome region 1: {r:?}"))?;
        rehome
            .step_checked(
                2,
                2,
                RefOp::CarveBudget(
                    ROOT,
                    RefBudget {
                        cost: 4,
                        cpu: 4,
                        memory_guarantee: 1,
                        memory_limit: 3,
                        ..RefBudget::cost(4)
                    },
                ),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal carving rehome region 2: {r:?}"))?;
        rehome
            .step_checked(
                2,
                3,
                RefOp::CarveBudget(
                    ROOT,
                    RefBudget {
                        cost: 2,
                        cpu: 2,
                        memory_guarantee: 0,
                        memory_limit: 1,
                        ..RefBudget::cost(2)
                    },
                ),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal carving rehome region 3: {r:?}"))?;
        let Ok(RefReply::Handle(orig)) = rehome
            .step_checked(2, 4, RefOp::Create(1, 55), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from rehome Create".into());
        };
        let Ok(RefReply::Handle(ro_h)) = rehome
            .step_checked(
                2,
                5,
                RefOp::Duplicate(orig, RefRights::READ.with(RefRights::TRANSFER)),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from rehome attenuated Duplicate".into());
        };
        let Ok(RefReply::Handle(rehome_h)) = rehome
            .step_checked(
                2,
                6,
                RefOp::Duplicate(
                    orig,
                    RefRights::READ
                        .with(RefRights::TRANSFER)
                        .with(RefRights::REHOME),
                ),
                false,
            )
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from rehome-capable Duplicate".into());
        };
        let Ok(RefReply::Handle(moved_ok)) = rehome
            .step_checked(2, 7, RefOp::Transfer(rehome_h, 2), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from Transfer to region 2".into());
        };
        let Ok(RefReply::Handle(moved_no_right)) = rehome
            .step_checked(2, 8, RefOp::Transfer(ro_h, 3), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from Transfer to region 3".into());
        };
        // Missing REHOME right -> Denied.
        let r_denied = rehome
            .step_checked(2, 9, RefOp::Rehome(moved_no_right), false)
            .map_err(|d| format!("{d:?}"))?;
        if r_denied != Err(Refusal::Denied) {
            return Err(format!("expected Denied without REHOME, got {r_denied:?}"));
        }
        // Valid rehome to region 2 -> Done; home moves 1 -> 2 with unchanged holder & rights.
        let r_ok = rehome
            .step_checked(2, 10, RefOp::Rehome(moved_ok), false)
            .map_err(|d| format!("{d:?}"))?;
        if r_ok != Ok(RefReply::Done) || rehome.reference.state().objects[0].home != 2 {
            return Err(format!("expected valid rehome to region 2, got {r_ok:?}"));
        }
        // Same-home rehome -> no-op Done.
        let r_noop = rehome
            .step_checked(2, 11, RefOp::Rehome(moved_ok), false)
            .map_err(|d| format!("{d:?}"))?;
        if r_noop != Ok(RefReply::Done) {
            return Err(format!(
                "expected same-home rehome no-op Done, got {r_noop:?}"
            ));
        }
        // Transfer to unfunded region 3 (memory_limit=1 already full after transfer) -> Exhausted.
        rehome
            .step_checked(2, 12, RefOp::Release(moved_no_right), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal releasing moved_no_right: {r:?}"))?;
        let Ok(RefReply::Handle(in_poor)) = rehome
            .step_checked(2, 13, RefOp::Transfer(moved_ok, 3), false)
            .map_err(|d| format!("{d:?}"))?
        else {
            return Err("expected Handle from Transfer to region 3".into());
        };
        let r_exh = rehome
            .step_checked(2, 14, RefOp::Rehome(in_poor), false)
            .map_err(|d| format!("{d:?}"))?;
        if r_exh != Err(Refusal::Exhausted) {
            return Err(format!(
                "expected Exhausted on unfunded rehome target, got {r_exh:?}"
            ));
        }
        // Closing target -> Closing.
        rehome
            .step_checked(2, 15, RefOp::Cancel(3), false)
            .map_err(|d| format!("{d:?}"))?
            .map_err(|r| format!("unexpected refusal cancelling region 3: {r:?}"))?;
        let r_cls = rehome
            .step_checked(2, 16, RefOp::Rehome(in_poor), false)
            .map_err(|d| format!("{d:?}"))?;
        if r_cls != Err(Refusal::Closing) {
            return Err(format!(
                "expected Closing on cancelled rehome target, got {r_cls:?}"
            ));
        }
    }
    // Inject a real small-page ring in the large-page scenario. Require
    // the first unexpected refusal, not just any unrelated test failure.
    let wrong = DifferentialPair::new_cost(12, 4 << 10)?;
    let mismatch = first_registration_difference(16 << 10, &register_buffers(&wrong.nucleus)?);
    if mismatch
        != Some((
            2,
            Ok((1, 1)),
            Err(RingError::WritableAliasToAuthoritativePage),
        ))
    {
        return Err(format!("wrong-granule control missed step 2: {mismatch:?}"));
    }
    if admitted != [3, 5] {
        return Err(format!("unexpected registered slot counts: {admitted:?}"));
    }
    Ok(admitted)
}

/// Differential verification of funded-close, guest scopes, metered grace, deadlines,
/// service turns, memory guarantees, and leak detection (`ObligationLeaked`) against `fos-reference`.
/// `fos-we21`: home membership, guest presence and custody, compared with
/// `fos-reference` and checked by the LAB.04 oracle at every step. A nested guest may
/// only enter a child of the region it is in, a member away cannot spend at home,
/// closing a region refuses new guests but keeps the way out for every guest already
/// inside (innermost first, each exactly once), and closing it leaves the members of
/// unrelated regions at home. A guest left inside when the region's last member exits
/// still blocks finalization. While guests are inside, three forged states must each
/// be named by the oracle: a guest dropped without leaving (an early zero), a guest
/// moved to another home, and a guest counted into a finalizing region. Returns the
/// replies in order.
pub fn run_guest_transitions_differential(page_size: u32) -> Result<Vec<String>, String> {
    let traffic = |io_bytes, io_ops| RefTraffic {
        io_bytes,
        io_ops,
        network_bytes: 0,
        audit_bytes: 0,
    };
    let budget = |cost, cpu, io_bytes, io_ops| RefBudget {
        cost,
        cpu,
        traffic: traffic(io_bytes, io_ops),
        memory_guarantee: 0,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let (a, r, c, u) = (1, 2, 3, 4);
    let ops = [
        RefOp::CarveBudget(ROOT, budget(4, 6, 10, 1)),
        RefOp::CarveBudget(ROOT, budget(8, 12, 10, 1)),
        RefOp::CarveBudget(r, budget(4, 6, 5, 1)),
        RefOp::CarveBudget(ROOT, budget(4, 6, 10, 1)),
        RefOp::EnterGuest { home: a, region: r },
        RefOp::EnterGuest { home: a, region: u },
        RefOp::EnterGuest { home: a, region: c },
        RefOp::EnterGuest { home: u, region: r },
        RefOp::Spend(a, 1),
        RefOp::Cancel(r),
        RefOp::EnterGuest { home: u, region: c },
        RefOp::EnterGuest {
            home: ROOT,
            region: r,
        },
        RefOp::DrainUntil(c, 10),
        RefOp::ExitMember(c),
        RefOp::Finalize(c),
        RefOp::LeaveGuest(RefGuestId(0)),
        RefOp::LeaveGuest(RefGuestId(1)),
        RefOp::LeaveGuest(RefGuestId(1)),
        RefOp::LeaveGuest(RefGuestId(0)),
        RefOp::LeaveGuest(RefGuestId(0)),
        RefOp::LeaveGuest(RefGuestId(2)),
        RefOp::Spend(a, 1),
        RefOp::Spend(u, 1),
        RefOp::Finalize(c),
        RefOp::Close(c),
        RefOp::Drain(r),
        RefOp::Finalize(r),
        RefOp::Close(r),
    ];
    let root = budget(30, 30, 100, 10);
    let mut pair = DifferentialPair::with_budget(
        RefBudget {
            memory_guarantee: 8,
            ..root
        },
        true,
        page_size,
    )?;
    let mut replies = Vec::new();
    for (idx, op) in ops.into_iter().enumerate() {
        let before = project_state(&pair.nucleus);
        let reply = pair
            .step_checked(2_100, idx + 1, op, false)
            .map_err(|d| format!("{d:?}"))?;
        replies.push(format!("{op:?} -> {reply:?}"));
        // After c's member exits, guests 0 (a in r), 1 (a in c) and 2 (u in r) are inside.
        if op == RefOp::ExitMember(c) {
            let after = project_state(&pair.nucleus);
            let mut early_zero = after.clone();
            early_zero.guests[1].active = false;
            let mut moved = after.clone();
            moved.guests[2].home = a;
            let mut finalizing = after.clone();
            finalizing.accounts[c].phase = RefPhase::Finalizing;
            for (name, forged, fault) in [
                ("early zero", early_zero, Fault::Quiescence),
                ("moved home", moved, Fault::Ownership),
                ("guest in finalizing region", finalizing, Fault::Quiescence),
            ] {
                let seen = oracle::check(&before, op, reply, &forged);
                if seen != Err(fault) {
                    return Err(format!(
                        "forged {name}: oracle returned {seen:?}, not {fault:?}"
                    ));
                }
            }
        }
    }
    Ok(replies)
}

/// `fos-8s40`: cooperative close with a live ticket and a held guest, compared with
/// `fos-reference` and checked by the LAB.04 oracle at every step. Cleanup read, write
/// and revoke work in Draining while admission (carve, reserve, commit) stays fenced.
/// The live ticket holds cleanup until it is aborted during drain, which settles it
/// once; the guest then holds finalization alone until it leaves. Protected funds pay
/// the cleanup. Returns the replies in order.
pub fn run_close_with_held_guest_differential(page_size: u32) -> Result<Vec<String>, String> {
    let root = RefBudget {
        cost: 20,
        cpu: 12,
        traffic: RefTraffic {
            io_bytes: 100,
            io_ops: 10,
            network_bytes: 0,
            audit_bytes: 0,
        },
        memory_guarantee: 8,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let grant = RefBudget {
        cost: 8,
        cpu: 8,
        traffic: RefTraffic {
            io_bytes: 10,
            io_ops: 1,
            network_bytes: 0,
            audit_bytes: 0,
        },
        memory_guarantee: 2,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let h = RefHandle {
        slot: 0,
        generation: 1,
    };
    let c = 1;
    let ops = [
        RefOp::CarveWithGrace(ROOT, grant, 2),
        RefOp::Create(c, 41),
        RefOp::Reserve(c, 1),
        RefOp::EnterGuest {
            home: ROOT,
            region: c,
        },
        RefOp::Cancel(c),
        RefOp::Drain(c),
        RefOp::DrainUntil(c, 50),
        RefOp::Carve(c, 1),
        RefOp::Read(h),
        RefOp::Write(h, 42),
        RefOp::Read(h),
        RefOp::Reserve(c, 1),
        RefOp::Commit(0),
        RefOp::SpendCleanup(c, 1),
        RefOp::Finalize(c),
        RefOp::FinishCleanup(c),
        RefOp::Revoke(h),
        RefOp::Read(h),
        RefOp::Abort(0),
        RefOp::FinishCleanup(c),
        RefOp::Finalize(c),
        RefOp::LeaveGuest(RefGuestId(0)),
        RefOp::Finalize(c),
        RefOp::Abort(0),
        RefOp::Close(c),
        RefOp::Read(h),
        RefOp::Carve(c, 1),
    ];
    let mut pair = DifferentialPair::with_budget(root, true, page_size)?;
    let mut replies = Vec::new();
    for (idx, op) in ops.into_iter().enumerate() {
        let reply = pair
            .step_checked(8_840, idx + 1, op, false)
            .map_err(|d| format!("{d:?}"))?;
        replies.push(format!("{op:?} -> {reply:?}"));
    }
    Ok(replies)
}

pub fn run_funded_guests_grace_differential() -> Result<(), String> {
    let root_b = RefBudget {
        cost: 24,
        cpu: 32,
        traffic: RefTraffic {
            io_bytes: 1000,
            io_ops: 20,
            network_bytes: 600,
            audit_bytes: 300,
        },
        memory_guarantee: 16,
        memory_limit: 16,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut pair = DifferentialPair::with_budget(root_b, true, 4096)?;
    let child_b = RefBudget {
        cost: 6,
        cpu: 10,
        traffic: RefTraffic {
            io_bytes: 200,
            io_ops: 4,
            network_bytes: 100,
            audit_bytes: 50,
        },
        memory_guarantee: 4,
        memory_limit: 10,
        priority_ceiling: 9,
        deadline: 80,
    };

    let ops = [
        RefOp::CarveWithGrace(ROOT, child_b, 2),
        RefOp::CarveBudget(ROOT, child_b),
        RefOp::Spend(1, 2),
        RefOp::SpendCpu(1, 1),
        RefOp::Charge(
            1,
            RefTraffic {
                io_bytes: 40,
                io_ops: 1,
                network_bytes: 20,
                audit_bytes: 10,
            },
        ),
        RefOp::EnterGuest { home: 1, region: 2 },
        RefOp::Spend(1, 1), // Busy while away
        RefOp::SpendGuestCpu(RefGuestId(0), 1),
        RefOp::ChargeGuest(
            RefGuestId(0),
            RefTraffic {
                io_bytes: 10,
                io_ops: 1,
                network_bytes: 5,
                audit_bytes: 5,
            },
        ),
        RefOp::QueueService(RefPayer::Guest(RefGuestId(0))),
        RefOp::LeaveGuest(RefGuestId(0)),
        RefOp::Reserve(1, 2),
        RefOp::Cancel(1),
        RefOp::DrainUntil(1, 50),
        RefOp::SpendCleanup(1, 1),
        RefOp::FinishCleanup(1), // Busy due to permit
        RefOp::ExitMember(1),    // Leaks permit #1 -> ObligationLeaked!
        RefOp::Finalize(1),
        RefOp::Close(1),
        RefOp::FinishService(0),
        RefOp::AdvanceTo(80),     // Cancels region 2 via Deadline!
        RefOp::DrainUntil(2, 80), // Already past deadline -> Expired!
        RefOp::Finalize(2),       // ForcedFinalizationRequired!
    ];

    let mut saw_oracle_leak_at_exit = false;
    let mut saw_persistent_leak_at_close = false;
    for (idx, op) in ops.into_iter().enumerate() {
        let before = project_state(&pair.nucleus);
        // Once ExitMember(1) leaks ticket #1 at idx 16, fos_lab::oracle::check intentionally
        // reports ObligationLeaked on every subsequent transition ("retirement cannot hide the fault").
        let leak_already_present = idx >= 16;
        let reply = pair
            .step_checked(42, idx + 1, op, leak_already_present)
            .map_err(|d| format!("{d:?}"))?;
        if idx == 16 || matches!(op, RefOp::Close(1)) {
            let after = project_state(&pair.nucleus);
            match oracle::check(&before, op, reply, &after) {
                Err(Fault::ObligationLeaked {
                    ticket: 1,
                    kind: RefObKind::SemaphorePermit,
                    region: 1,
                    amount: 2,
                    ..
                }) => {
                    if idx == 16 {
                        saw_oracle_leak_at_exit = true;
                    } else {
                        saw_persistent_leak_at_close = true;
                    }
                }
                other => {
                    return Err(format!(
                        "expected LAB.04 ObligationLeaked at step {} ({op:?}), got {other:?}",
                        idx + 1
                    ));
                }
            }
        }
    }
    if !saw_oracle_leak_at_exit || !saw_persistent_leak_at_close {
        return Err("did not verify both exit and post-close ObligationLeaked persistence".into());
    }
    // Also exercise Plan §7.7 cancellation severity strengthening (including shutdown during
    // a user cancel) against both fos-reference and fos-lab::oracle (`fos-gmu0o.9`).
    let _ = run_cancel_severity_differential(64)?;
    Ok(())
}

/// Summary statistics for `fos-gmu0o.9` cancellation severity differential campaign.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CancelSeverityStats {
    pub seeds: u64,
    pub total_cases: u64,
    pub permutation_checks: u64,
    pub shutdown_during_user_cancel_verified: bool,
    pub table_kinds_verified: usize,
    pub first_wins_control_rejected: bool,
}

/// Canonical Plan §7.7 table checked simultaneously against `fos-nucleus-region` AND `fos-reference`.
pub const CANONICAL_PLAN_7_7_SPEC: [(&str, u8, u8); 11] = [
    ("User", 0, 0),
    ("Timeout", 1, 1),
    ("Deadline", 1, 2),
    ("PollQuota", 2, 3),
    ("CostBudget", 2, 4),
    ("FailFast", 3, 5),
    ("RaceLost", 3, 6),
    ("LinkedExit", 3, 7),
    ("ParentCancelled", 4, 8),
    ("ResourceUnavailable", 4, 9),
    ("Shutdown", 5, 10),
];

/// Differential campaign for `fos-gmu0o.9` (`NUC.02 G1`):
/// 1. Verifies all 11 `CancelKind`s and Plan §7.7 severity order in BOTH `fos-nucleus-region`
///    and `fos-reference` against `CANONICAL_PLAN_7_7_SPEC`.
/// 2. Runs a funded shutdown-during-user-cancel scenario at both 4 KiB and 16 KiB comparing
///    Nucleus vs `fos-reference` vs `fos-lab::oracle`, proving grace shortening, milder-ignored,
///    intact finalizer reserve (`cpu_protected`), and kind + sub-reason preservation on both
///    `RegionTombstone` and `RegionCancelEvidence`.
/// 3. Runs `seeds` deterministic multi-request permutation & repetition differential trials across
///    all 11 kinds and 3 sub-reasons.
/// 4. Verifies restoring first-request-wins makes the commutativity/severity property fail.
pub fn run_cancel_severity_differential(seeds: u64) -> Result<CancelSeverityStats, String> {
    if seeds == 0 {
        return Err("cancel-severity campaign requires seeds >= 1".into());
    }

    // 1. Check both Nucleus and fos-reference against ONE canonical Plan §7.7 table!
    if NUC_CANCEL_TABLE.len() != CANONICAL_PLAN_7_7_SPEC.len()
        || REF_CANCEL_TABLE.len() != CANONICAL_PLAN_7_7_SPEC.len()
    {
        return Err("cancel table length mismatch".into());
    }
    for (idx, &(name, tier, rank)) in CANONICAL_PLAN_7_7_SPEC.iter().enumerate() {
        let (nk, n_tier, n_rank) = NUC_CANCEL_TABLE[idx];
        let (rk, r_tier, r_rank) = REF_CANCEL_TABLE[idx];
        if format!("{nk:?}") != name
            || format!("{rk:?}") != name
            || to_ref_cancel(nk) != rk
            || nk.severity() != tier
            || rk.severity() != tier
            || n_tier != tier
            || r_tier != tier
            || nk.canonical_rank() != rank
            || rk.canonical_rank() != rank
            || n_rank != rank
            || r_rank != rank
        {
            return Err(format!(
                "Plan §7.7 table mismatch at index {idx}: spec=({name},{tier},{rank}) nuc=({nk:?},{n_tier},{n_rank}) ref=({rk:?},{r_tier},{r_rank})"
            ));
        }
    }

    // 2. Shutdown during a user cancel (at both 4 KiB and 16 KiB), plus milder follow-up &
    // closed tombstone / evidence-log preservation of both kind and sub-reason!
    for page_size in SUPPORTED_PAGE_SIZES {
        let root_b = RefBudget {
            cost: 20,
            cpu: 40,
            traffic: RefTraffic::ZERO,
            memory_guarantee: 8,
            memory_limit: 16,
            priority_ceiling: 4,
            deadline: 100,
        };
        let child_b = RefBudget {
            cost: 6,
            cpu: 28,
            traffic: RefTraffic::ZERO,
            memory_guarantee: 4,
            memory_limit: 8,
            priority_ceiling: 4,
            deadline: 80,
        };
        let mut pair = DifferentialPair::with_budget(root_b, true, page_size)?;
        let ops = [
            // Carve child 1 with initial_grace=20 under funded_close (reserve starts at 1).
            RefOp::CarveWithGrace(ROOT, child_b, 20),
            // Create 1 object + handle (+2 protected reserve -> cpu_protected = 3!).
            RefOp::Create(1, 0xA11CE),
            // User cancel: grace stays 20, protected reserve stays 3.
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::User,
                sub_reason: None,
            },
            // Enter timed drain and spend 2 units of cleanup -> remaining grace = 18.
            RefOp::DrainUntil(1, 50),
            RefOp::SpendCleanup(1, 2),
            // Escalate to CostBudget (tier 2 -> cap = 20*3/5 = 12 < 18): shortens grace 18 -> 12!
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::CostBudget,
                sub_reason: Some(RefSubReason::Revoked),
            },
            // Milder request (Timeout, tier 1 -> cap = 16 >= 12): changes NOTHING!
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::Timeout,
                sub_reason: None,
            },
            // Shutdown during active user cancel: shortens grace 12 -> 0, immediately expires cleanup,
            // preserves OutOfMemory sub-reason, and keeps finalizer reserve intact (= 3)!
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::Shutdown,
                sub_reason: Some(RefSubReason::OutOfMemory),
            },
            // Milder follow-up after Shutdown: changes NOTHING!
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::User,
                sub_reason: None,
            },
            // Further SpendCleanup is refused because Shutdown expired user cleanup!
            RefOp::SpendCleanup(1, 1),
            // Cooperative Finalize refuses with ForcedFinalizationRequired.
            RefOp::Finalize(1),
        ];
        for (idx, op) in ops.into_iter().enumerate() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "step_checked already proved Nucleus and reference replies match across expected Ok and post-Shutdown Err steps"
            )]
            let _ = pair
                .step_checked(9_001, idx + 1, op, false)
                .map_err(|d| format!("{d:?}"))?;
            let a = &pair.nucleus.accounts()[1];
            if a.cpu_protected != Some(if idx == 0 { 1 } else { 3 }) {
                return Err(format!(
                    "page={page_size} step={} mutated finalizer reserve: {:?}",
                    idx + 1,
                    a.cpu_protected
                ));
            }
            if idx == 5
                && (a.first_cancel != Some(NucCancel::CostBudget) || a.cpu_grace != Some(12))
            {
                return Err(format!("expected CostBudget grace=12 at step 6, got {a:?}"));
            }
            if idx == 6
                && (a.first_cancel != Some(NucCancel::CostBudget) || a.cpu_grace != Some(12))
            {
                return Err(format!("milder Timeout mutated state at step 7: {a:?}"));
            }
            if idx == 7
                && (a.first_cancel != Some(NucCancel::Shutdown)
                    || a.cancel_sub_reason != Some(NucSubReason::OutOfMemory)
                    || a.cpu_grace != Some(0)
                    || a.cleanup != NucCleanup::Expired)
            {
                return Err(format!("Shutdown did not shorten/expire at step 8: {a:?}"));
            }
        }

        // Also close a region cancelled with (ResourceUnavailable, Some(OutOfMemory)) and verify
        // BOTH kind and sub-reason survive on tombstone AND cancel_evidence log!
        let mut pair_close = DifferentialPair::with_budget(root_b, true, page_size)?;
        let close_ops = [
            RefOp::CarveWithGrace(ROOT, child_b, 16),
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::User,
                sub_reason: None,
            },
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::ResourceUnavailable,
                sub_reason: Some(RefSubReason::OutOfMemory),
            },
            RefOp::DrainUntil(1, 50),
            RefOp::SpendCleanup(1, 1),
            RefOp::FinishCleanup(1),
            RefOp::Finalize(1),
            RefOp::Close(1),
        ];
        for (idx, op) in close_ops.into_iter().enumerate() {
            pair_close
                .step_checked(9_002, idx + 1, op, false)
                .map_err(|d| format!("{d:?}"))?
                .map_err(|r| format!("unexpected refusal in close_ops step {}: {r:?}", idx + 1))?;
        }
        let tomb = pair_close.nucleus.accounts()[1]
            .tombstone
            .ok_or("missing closed tombstone")?;
        let ev = pair_close
            .nucleus
            .cancel_evidence()
            .last()
            .copied()
            .ok_or("missing RegionCancelEvidence record")?;
        if tomb.outcome != RegionOutcome::Cancelled(NucCancel::ResourceUnavailable)
            || tomb.first_cancel != Some(NucCancel::ResourceUnavailable)
            || tomb.cancel_sub_reason != Some(NucSubReason::OutOfMemory)
            || ev.outcome != RegionOutcome::Cancelled(NucCancel::ResourceUnavailable)
            || ev.cancel_kind != Some(NucCancel::ResourceUnavailable)
            || ev.cancel_sub_reason != Some(NucSubReason::OutOfMemory)
        {
            return Err(format!(
                "kind/sub-reason lost on close: tomb={tomb:?} ev={ev:?}"
            ));
        }
    }

    // 3. Seeded multi-request permutation & repetition differential campaign against fos-reference!
    let mut permutation_checks = 0u64;
    let sub_choices = [
        None,
        Some(RefSubReason::Revoked),
        Some(RefSubReason::OutOfMemory),
        Some(RefSubReason::ComponentFault),
    ];
    for seed in 0..seeds {
        let mut rng = seed.wrapping_add(0xCACE_1109);
        let initial_grace = 8 + (draw(&mut rng) % 57); // 8..=64 so all 6 tiers are distinct!
        let req_len = 2 + (draw(&mut rng) % 4) as usize;
        let mut set = Vec::with_capacity(req_len);
        for _ in 0..req_len {
            let kind = RefCancel::ALL[(draw(&mut rng) as usize) % RefCancel::ALL.len()];
            let sub = sub_choices[(draw(&mut rng) as usize) % sub_choices.len()];
            set.push((kind, sub));
        }
        let mut rev = set.clone();
        rev.reverse();
        let mut dup = set.clone();
        dup.push(set[0]);
        dup.push(set[req_len - 1]);

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        struct CancelSummary {
            kind: Option<RefCancel>,
            sub_reason: Option<RefSubReason>,
            cpu_grace: Option<u64>,
            cpu_protected: Option<u64>,
        }
        let mut expected_final: Option<CancelSummary> = None;
        for variant in [&set, &rev, &dup] {
            let root_b = RefBudget {
                cost: 10,
                cpu: initial_grace + 16,
                traffic: RefTraffic::ZERO,
                memory_guarantee: 4,
                memory_limit: 8,
                priority_ceiling: 4,
                deadline: 100,
            };
            let child_b = RefBudget {
                cost: 4,
                cpu: initial_grace + 4,
                traffic: RefTraffic::ZERO,
                memory_guarantee: 2,
                memory_limit: 4,
                priority_ceiling: 4,
                deadline: 80,
            };
            let page_size = SUPPORTED_PAGE_SIZES[(seed as usize) % SUPPORTED_PAGE_SIZES.len()];
            let mut pair = DifferentialPair::with_budget(root_b, true, page_size)?;
            let carve_reply = pair
                .step_checked(
                    seed,
                    1,
                    RefOp::CarveWithGrace(ROOT, child_b, initial_grace),
                    false,
                )
                .map_err(|d| format!("{d:?}"))?;
            if carve_reply != Ok(RefReply::Child(1)) {
                return Err(format!("seed={seed} carve failed: {carve_reply:?}"));
            }
            let reserve_before = pair.nucleus.accounts()[1].cpu_protected;
            for (step_idx, &(kind, sub_reason)) in variant.iter().enumerate() {
                let cancel_reply = pair
                    .step_checked(
                        seed,
                        step_idx + 2,
                        RefOp::CancelWith {
                            region: 1,
                            kind,
                            sub_reason,
                        },
                        false,
                    )
                    .map_err(|d| format!("{d:?}"))?;
                if cancel_reply != Ok(RefReply::Done) {
                    return Err(format!("seed={seed} cancel failed: {cancel_reply:?}"));
                }
                if pair.nucleus.accounts()[1].cpu_protected != reserve_before {
                    return Err(format!("seed={seed} mutated finalizer reserve"));
                }
            }
            let r_acc = &pair.reference.state().accounts[1];
            let obs = CancelSummary {
                kind: r_acc.first_cancel,
                sub_reason: r_acc.cancel_sub_reason,
                cpu_grace: r_acc.cpu_grace,
                cpu_protected: r_acc.cpu_protected,
            };
            if let Some(prev) = expected_final {
                if obs != prev {
                    return Err(format!(
                        "seed={seed} order/repetition non-commutativity: prev={prev:?} obs={obs:?} set={set:?}"
                    ));
                }
            } else {
                expected_final = Some(obs);
            }
            permutation_checks += 1;
        }
    }

    // 4. Negative control: execute [User, Shutdown] through DifferentialPair and construct
    //    a mutated first-request-wins post-step state (keeping User + untrimmed grace); verify
    //    that BOTH differential state equality AND the live lab oracle reject it.
    let ctrl_root_b = RefBudget {
        cost: 10,
        cpu: 32,
        traffic: RefTraffic::ZERO,
        memory_guarantee: 4,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 100,
    };
    let ctrl_child_b = RefBudget {
        cost: 4,
        cpu: 20,
        traffic: RefTraffic::ZERO,
        memory_guarantee: 2,
        memory_limit: 4,
        priority_ceiling: 4,
        deadline: 80,
    };
    let mut ctrl_pair = DifferentialPair::with_budget(ctrl_root_b, true, 4096)?;
    ctrl_pair
        .step_checked(0, 1, RefOp::CarveWithGrace(ROOT, ctrl_child_b, 16), false)
        .map_err(|d| format!("{d:?}"))?
        .map_err(|r| format!("unexpected refusal carving negative-control child: {r:?}"))?;
    ctrl_pair
        .step_checked(
            0,
            2,
            RefOp::CancelWith {
                region: 1,
                kind: RefCancel::User,
                sub_reason: None,
            },
            false,
        )
        .map_err(|d| format!("{d:?}"))?
        .map_err(|r| format!("unexpected refusal on initial user cancel: {r:?}"))?;
    let user_grace = ctrl_pair.reference.state().accounts[1].cpu_grace;
    let before_shutdown = ctrl_pair.reference.state().clone();
    let shutdown_op = RefOp::CancelWith {
        region: 1,
        kind: RefCancel::Shutdown,
        sub_reason: Some(RefSubReason::OutOfMemory),
    };
    let shutdown_reply = ctrl_pair
        .step_checked(0, 3, shutdown_op, false)
        .map_err(|d| format!("{d:?}"))?;
    let mut first_wins_state = ctrl_pair.reference.state().clone();
    first_wins_state.accounts[1].first_cancel = Some(RefCancel::User);
    first_wins_state.accounts[1].cancel_sub_reason = None;
    first_wins_state.accounts[1].cpu_grace = user_grace;
    let projected = try_project_state(&ctrl_pair.nucleus)
        .map_err(|e| format!("projection failed during negative control: {e:?}"))?;
    if first_wins_state == *ctrl_pair.reference.state() || first_wins_state == projected {
        return Err("first-request-wins negative control matched live state".into());
    }
    let oracle_rejected = oracle::check(
        &before_shutdown,
        shutdown_op,
        shutdown_reply,
        &first_wins_state,
    )
    .is_err();
    let severity_ab = NucCancelRequest::of(NucCancel::User).strengthen(NucCancelRequest::new(
        NucCancel::Shutdown,
        Some(NucSubReason::OutOfMemory),
    ));
    let severity_ba = NucCancelRequest::new(NucCancel::Shutdown, Some(NucSubReason::OutOfMemory))
        .strengthen(NucCancelRequest::of(NucCancel::User));
    if severity_ab != severity_ba
        || first_wins_state.accounts[1].cpu_grace == projected.accounts[1].cpu_grace
        || !oracle_rejected
    {
        return Err("first-request-wins negative control did not diverge as required".into());
    }

    Ok(CancelSeverityStats {
        seeds,
        total_cases: 2 + seeds,
        permutation_checks,
        shutdown_during_user_cancel_verified: true,
        table_kinds_verified: CANONICAL_PLAN_7_7_SPEC.len(),
        first_wins_control_rejected: true,
    })
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn same_divergence_cause_distinguishes_reply_mismatches_and_rejects_non_shrinking_candidates() {
        let orig_ops = vec![RefOp::AdvanceTo(1), RefOp::AdvanceTo(2)];
        let eval = |ops: &[RefOp]| -> Result<(), Box<Divergence>> {
            if ops.len() == 2 {
                Err(Box::new(Divergence {
                    kind: DivergenceKind::ReplyMismatch,
                    page_size: 4096,
                    seed: 1,
                    step: 1,
                    op: RefOp::AdvanceTo(2),
                    expected_transition: "Ok(Done)".into(),
                    observed_transition: "Err(Exhausted)".into(),
                    detail: "orig".into(),
                }))
            } else {
                Err(Box::new(Divergence {
                    kind: DivergenceKind::ReplyMismatch,
                    page_size: 4096,
                    seed: 1,
                    step: 1,
                    op: RefOp::AdvanceTo(2),
                    expected_transition: "Err(NoRegion)".into(),
                    observed_transition: "Err(WrongPhase)".into(),
                    detail: "different cause".into(),
                }))
            }
        };
        let reduced = vec![RefOp::AdvanceTo(2)];
        let rep = verify_reduced_or_retain_unminimized(&orig_ops, &reduced, eval).unwrap();
        assert!(!rep.minimized);
        assert!(rep.unminimized_retained);
        assert!(!rep.cause_preserved);
        assert_eq!(rep.ops, orig_ops);

        // Non-shrinking (same-length or longer) candidate must retain original with consistent flags.
        let same_len_rep =
            verify_reduced_or_retain_unminimized(&orig_ops, &orig_ops, eval).unwrap();
        assert!(!same_len_rep.minimized);
        assert!(same_len_rep.unminimized_retained);
        assert_eq!(same_len_rep.ops, orig_ops);
    }
}
