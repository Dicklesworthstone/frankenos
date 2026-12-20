//! `NUC.01` + `NUC.02` differential refinement and `LAB.04` kernel-oracle harness
//! (`CrateFamily::Lab`, §29.3, §29.4, §32.1).
//!
//! Drives the real Nucleus crates (`fos-nucleus-object` + `fos-nucleus-region`)
//! side-by-side against the independent specification (`fos-reference::Model`)
//! and validates every projected Nucleus transition with `fos-lab::oracle::check`.
#![forbid(unsafe_code)]

pub mod nuc13;

use std::collections::BTreeMap;
use std::sync::OnceLock;

use fos_frame_sync::AllocBudget;
use fos_lab::oracle::{self, Fault};
use fos_nucleus_object::{HandleValue, RegionPhase, Rights as NucRights, SlotState};
use fos_nucleus_region::ring::{
    CompletionRing, RegBufSlot, RegBufState, RingError, RingPageLayout,
};
use fos_nucleus_region::{
    Budget as NucBudget, CancelKind as NucCancel, CleanupState as NucCleanup,
    GuestId as NucGuestId, ObligationDecision as NucDecision, ObligationHolder as NucHolder,
    ObligationKind as NucObKind, Payer as NucPayer, RegionError, RegionOp, RegionReply,
    RegionRuntime, SUPPORTED_PAGE_SIZES, Traffic as NucTraffic,
};
use fos_reference::{
    Account as RefAccount, Budget as RefBudget, CancelKind as RefCancel, Cleanup as RefCleanup,
    Decision as RefDecision, Entry as RefEntry, Guest as RefGuest, GuestId as RefGuestId,
    Handle as RefHandle, Holder as RefHolder, Model as RefModel, Object as RefObject,
    ObligationKind as RefObKind, Op as RefOp, Payer as RefPayer, Phase as RefPhase, ROOT, Refusal,
    Reply as RefReply, Reservation as RefReservation, Rights as RefRights, State as RefState,
    Traffic as RefTraffic,
};

pub const OBJECTS_V1_SEEDS: u64 = 16_384;
pub const OBJECTS_V1_STEPS: usize = 64;

fn draw(seed: &mut u64) -> u64 {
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
        let _ = m.step(RefOp::Carve(ROOT, 2));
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
        Err(
            fatal @ (RegionError::OutOfMemory
            | RegionError::InvalidPageSize
            | RegionError::LockOrderViolation),
        ) => Err(fatal),
    }
}

/// Fallibly project live Nucleus (`fos-nucleus-object` + `fos-nucleus-region`) state into an
/// exact `fos_reference::State` observation, refusing to alias unmodeled rights, cancellation
/// causes, or obligation kinds.
pub fn try_project_state(rt: &RegionRuntime) -> Result<RefState, String> {
    let mut accounts = Vec::with_capacity(rt.accounts().len());
    for (idx, a) in rt.accounts().iter().enumerate() {
        let first_cancel = match a.first_cancel {
            None => None,
            Some(NucCancel::User) => Some(RefCancel::User),
            Some(NucCancel::ParentCancelled) => Some(RefCancel::ParentCancelled),
            Some(NucCancel::Deadline) => Some(RefCancel::Deadline),
            Some(NucCancel::CostBudget) => {
                return Err(format!("unmodeled NucCancel::CostBudget on region {idx}"));
            }
        };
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
    })
}

/// Project live Nucleus (`fos-nucleus-object` + `fos-nucleus-region`) state into an
/// exact `fos_reference::State` observation for step-level equality and `fos_lab::oracle::check`.
pub fn project_state(rt: &RegionRuntime) -> RefState {
    try_project_state(rt).expect("unmodeled nucleus state in project_state")
}

/// First divergence or oracle fault recorded during differential refinement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Divergence {
    pub seed: u64,
    pub step: usize,
    pub op: RefOp,
    pub detail: String,
}

/// Lockstep differential pair running Nucleus (`NUC.01` + `NUC.02`) alongside `fos-reference::Model`
/// and checking every step with `fos_lab::oracle::check`.
pub struct DifferentialPair {
    pub reference: RefModel,
    pub nucleus: RegionRuntime,
    budget: AllocBudget,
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
        let before_nuc = try_project_state(&self.nucleus).map_err(|detail| {
            Box::new(Divergence {
                seed,
                step,
                op,
                detail: format!("pre-step projection failed: {detail}"),
            })
        })?;
        let ref_reply = self.reference.step(op);
        let nuc_reply = to_ref_result(self.nucleus.step(to_nuc_op(op), &mut self.budget))
            .map_err(|fatal| {
                Box::new(Divergence {
                    seed,
                    step,
                    op,
                    detail: format!("unrepresentable nucleus error: {fatal:?} (ref={ref_reply:?})"),
                })
            })?;
        let after_nuc = try_project_state(&self.nucleus).map_err(|detail| {
            Box::new(Divergence {
                seed,
                step,
                op,
                detail: format!("post-step projection failed: {detail}"),
            })
        })?;

        if nuc_reply != ref_reply {
            return Err(Box::new(Divergence {
                seed,
                step,
                op,
                detail: format!("reply mismatch: ref={ref_reply:?} nuc={nuc_reply:?}"),
            }));
        }
        if after_nuc != *self.reference.state() {
            return Err(Box::new(Divergence {
                seed,
                step,
                op,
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
                    seed,
                    step,
                    op,
                    detail: format!("LAB.04 oracle rejected Nucleus transition: {fault:?}"),
                }));
            }
        }
        if let Err(v) = self.nucleus.verify_invariants() {
            return Err(Box::new(Divergence {
                seed,
                step,
                op,
                detail: format!("Nucleus internal invariant violation: {v:?}"),
            }));
        }
        Ok(nuc_reply)
    }
}

/// Summary of the `objects-v1` differential campaign against Nucleus.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CampaignStats {
    pub seeds: u64,
    pub total_steps: u64,
    pub commits: u64,
    pub aborts: u64,
    pub home_first_revoked: u64,
    pub receiver_first_stale: u64,
}

/// Shrinks a failing input to a 1-minimal subsequence (`fos-93u`): `fails`
/// holds for the result, and removing any single remaining element makes it
/// pass. Returns `None` when the whole input does not fail.
pub fn minimize<T: Clone>(input: &[T], fails: impl Fn(&[T]) -> bool) -> Option<Vec<T>> {
    if !fails(input) {
        return None;
    }
    let mut current = input.to_vec();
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
    Some(current)
}

/// Replays `ops` from a fresh `objects-v1` pair and returns the first divergence.
pub fn replay_objects_v1(seed: u64, ops: &[RefOp], page_size: u32) -> Result<(), Box<Divergence>> {
    let mut pair = DifferentialPair::new_cost(32, page_size).map_err(|detail| {
        Box::new(Divergence {
            seed,
            step: 0,
            op: RefOp::AdvanceTo(0),
            detail,
        })
    })?;
    for (idx, &op) in ops.iter().enumerate() {
        // A refusal both sides agree on is a legal step, not a divergence.
        let _reply = pair.step_checked(seed, idx + 1, op, false)?;
    }
    Ok(())
}

/// The minimal differing input for a diverging `objects-v1` seed, replayed:
/// the shrunk operations and the divergence they reproduce (`fos-93u`).
pub fn minimal_objects_v1_divergence(
    seed: u64,
    page_size: u32,
) -> Option<(Vec<RefOp>, Box<Divergence>)> {
    let ops = objects_v1_schedule(seed);
    let minimal = minimize(&ops, |ops| replay_objects_v1(seed, ops, page_size).is_err())?;
    let divergence = replay_objects_v1(seed, &minimal, page_size).err()?;
    Some((minimal, divergence))
}

/// Run the exact `objects-v1` schedule across `seed_count` seeds (16,384 => 1,048,576 steps!)
/// comparing real `fos-nucleus-object` + `fos-nucleus-region` vs `fos-reference::Model`
/// and running `fos-lab::oracle::check` on EVERY step.
pub fn run_objects_v1_differential(
    seed_count: u64,
    page_size: u32,
) -> Result<CampaignStats, Box<Divergence>> {
    if seed_count == 0 || seed_count.checked_mul(OBJECTS_V1_STEPS as u64).is_none() {
        return Err(Box::new(Divergence {
            seed: 0,
            step: 0,
            op: RefOp::AdvanceTo(0),
            detail: "expected a nonempty campaign with a representable step count".into(),
        }));
    }
    let mut stats = CampaignStats {
        seeds: seed_count,
        total_steps: 0,
        commits: 0,
        aborts: 0,
        home_first_revoked: 0,
        receiver_first_stale: 0,
    };

    for seed in 0..seed_count {
        let ops = objects_v1_schedule(seed);
        let mut pair = DifferentialPair::new_cost(32, page_size).map_err(|detail| {
            Box::new(Divergence {
                seed,
                step: 0,
                op: RefOp::AdvanceTo(0),
                detail,
            })
        })?;
        for (idx, op) in ops.into_iter().enumerate() {
            let reply = pair.step_checked(seed, idx + 1, op, false)?;
            stats.total_steps += 1;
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
                    Err(Refusal::Revoked) => stats.home_first_revoked += 1,
                    Err(Refusal::Stale) => stats.receiver_first_stale += 1,
                    _ => {}
                }
            }
        }
        match pair.reference.state().tickets[0].decision {
            RefDecision::Committed => stats.commits += 1,
            RefDecision::Aborted => stats.aborts += 1,
            _ => {}
        }
    }
    Ok(stats)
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
        let _ = xfer
            .step_checked(1, 1, RefOp::Carve(ROOT, 6), false)
            .map_err(|d| format!("{d:?}"))?;
        let _ = xfer
            .step_checked(1, 2, RefOp::Carve(ROOT, 6), false)
            .map_err(|d| format!("{d:?}"))?;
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
        let _ = xfer
            .step_checked(1, 7, RefOp::Release(empty_h), false)
            .map_err(|d| format!("{d:?}"))?;
        // Release slot 2 (h2), then Create twice to reuse slots 1 & 2 at generation 2!
        let _ = xfer
            .step_checked(1, 8, RefOp::Release(h2), false)
            .map_err(|d| format!("{d:?}"))?;
        let _ = xfer
            .step_checked(1, 9, RefOp::Create(1, 100), false)
            .map_err(|d| format!("{d:?}"))?;
        let _ = xfer
            .step_checked(1, 10, RefOp::Create(2, 200), false)
            .map_err(|d| format!("{d:?}"))?;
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
        let _ = rehome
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
            .map_err(|d| format!("{d:?}"))?;
        let _ = rehome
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
            .map_err(|d| format!("{d:?}"))?;
        let _ = rehome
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
            .map_err(|d| format!("{d:?}"))?;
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
        let _ = rehome
            .step_checked(2, 12, RefOp::Release(moved_no_right), false)
            .map_err(|d| format!("{d:?}"))?;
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
        let _ = rehome
            .step_checked(2, 15, RefOp::Cancel(3), false)
            .map_err(|d| format!("{d:?}"))?;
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
    Ok(())
}
