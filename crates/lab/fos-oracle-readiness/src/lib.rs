//! Independent `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0 (`fos-3iml4`, `fos-vfw`,
//! `fos-1iq`, `fos-lt0`, `fos-ofj`, `fos-wse`) readiness suite driven directly against
//! `fos-reference::Model` and `fos-lab::oracle::check`.
#![forbid(unsafe_code)]

pub mod sha256;

use crate::sha256::sha256_hex;
use fos_lab::oracle::{Fault, check};
use fos_reference::{
    Budget, Decision, GuestId, Handle, Model, Op, Phase, ROOT, Refusal, Region, Reply, Rights,
    State,
};
use std::collections::BTreeMap;

pub const VALID_PAGE_SIZES: [u32; 2] = [4096, 16384];

/// Independent census reconstructed solely from `State` without consulting `Model` internals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndependentCensus {
    pub live_regions: usize,
    pub closed_tombstones: usize,
    pub home_objects_by_region: BTreeMap<Region, usize>,
    pub entries_by_owner: BTreeMap<Region, usize>,
    pub active_guests_by_region: BTreeMap<Region, usize>,
    pub reserved_obligations_by_region: BTreeMap<Region, usize>,
}

/// Walk `state` independently to reconstruct live resource ownership and tombstones (`fos-vfw`).
pub fn independent_census(state: &State) -> IndependentCensus {
    let mut live_regions = 0usize;
    let mut closed_tombstones = 0usize;
    let mut home_objects_by_region: BTreeMap<Region, usize> = BTreeMap::new();
    let mut entries_by_owner: BTreeMap<Region, usize> = BTreeMap::new();
    let mut active_guests_by_region: BTreeMap<Region, usize> = BTreeMap::new();
    let mut reserved_obligations_by_region: BTreeMap<Region, usize> = BTreeMap::new();

    for acc in &state.accounts {
        if acc.phase == Phase::Closed {
            closed_tombstones += 1;
        } else {
            live_regions += 1;
        }
    }
    for obj in &state.objects {
        if state
            .accounts
            .get(obj.home)
            .is_some_and(|a| a.phase != Phase::Closed)
        {
            *home_objects_by_region.entry(obj.home).or_insert(0) += 1;
        }
    }
    for entry in state.entries.values() {
        *entries_by_owner.entry(entry.owner).or_insert(0) += 1;
    }
    for guest in &state.guests {
        if guest.active {
            *active_guests_by_region.entry(guest.region).or_insert(0) += 1;
        }
    }
    for ticket in &state.tickets {
        if ticket.decision == Decision::Reserved {
            *reserved_obligations_by_region
                .entry(ticket.owner)
                .or_insert(0) += 1;
        }
    }

    IndependentCensus {
        live_regions,
        closed_tombstones,
        home_objects_by_region,
        entries_by_owner,
        active_guests_by_region,
        reserved_obligations_by_region,
    }
}

/// Compare an observed per-region census (`memory_local`) against our independent reference walk.
/// Returns `Err((missing_owner, expected_units, observed_units))` on the first mismatch (`fos-vfw`).
pub fn verify_live_census(state: &State) -> Result<IndependentCensus, (Region, u64, u64)> {
    let census = independent_census(state);
    for (region_id, acc) in state.accounts.iter().enumerate() {
        let expected_homes = census
            .home_objects_by_region
            .get(&region_id)
            .copied()
            .unwrap_or(0) as u64;
        let expected_entries = census
            .entries_by_owner
            .get(&region_id)
            .copied()
            .unwrap_or(0) as u64;
        let expected_local = expected_homes + expected_entries;
        if acc.memory_local != expected_local {
            return Err((region_id, expected_local, acc.memory_local));
        }
    }
    Ok(census)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceStepRecord {
    pub step: usize,
    pub op_name: String,
    pub reply_name: String,
    pub root_free: u64,
    pub root_spent: u64,
    pub child_phase: String,
    pub oracle_verdict: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandWorkedReport {
    pub page_size: u32,
    pub status: &'static str,
    pub root_free: u64,
    pub root_spent: u64,
    pub root_escrow: u64,
    pub child_live_resources: usize,
    pub child_tombstone_verified: bool,
    pub closed_tombstones: usize,
    pub trace_sha256: String,
    pub steps: Vec<TraceStepRecord>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeededFaultReport {
    pub unit: &'static str,
    pub control_id: &'static str,
    pub page_size: u32,
    pub detected: bool,
    pub failing_step: usize,
    pub expected_fault: &'static str,
    pub observed_fault: String,
    pub missing_owner: Option<Region>,
    pub trace_sha256: String,
}

fn validate_page_size(page_size: u32) -> Result<(), String> {
    if VALID_PAGE_SIZES.contains(&page_size) {
        Ok(())
    } else {
        Err(format!(
            "unsupported page size {page_size}; expected 4096 or 16384"
        ))
    }
}

fn fault_label(fault: Fault) -> &'static str {
    match fault {
        Fault::Executor(_) => "Executor",
        Fault::RefusalMutated => "RefusalMutated",
        Fault::Ownership => "Ownership",
        Fault::Authority => "Authority",
        Fault::Rights => "Rights",
        Fault::Quiescence => "Quiescence",
        Fault::Settlement => "Settlement",
        Fault::ObligationLeaked { .. } => "ObligationLeaked",
        Fault::Budget => "Budget",
        Fault::Clock => "Clock",
        Fault::Phase => "Phase",
        Fault::UnexpectedReply => "UnexpectedReply",
    }
}

/// Execute the canonical G0 hand-worked 12-unit reference trace (`fos-t6oo6`, `fos-1iq`,
/// plan §29.3 & `docs/spec/nucleus-objects.md`) at `page_size` (4096 or 16384), checking
/// EVERY transition independently with `fos_lab::oracle::check` and `verify_live_census`.
pub fn run_hand_worked_12_unit_trace(page_size: u32) -> Result<HandWorkedReport, String> {
    validate_page_size(page_size)?;

    let root_budget = Budget {
        cost: 12,
        cpu: 10,
        memory_guarantee: 4,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(12)
    };
    let mut model = Model::with_funded_close(root_budget)
        .map_err(|e| format!("failed to construct funded model: {e:?}"))?;

    let mut steps = Vec::new();
    let mut trace_lines = vec![format!(
        "lab11-hand-worked|page_size={page_size}|root_cost=12"
    )];
    let mut step_no = 0usize;

    let mut apply = |model: &mut Model,
                     op: Op,
                     expected: Result<Reply, Refusal>|
     -> Result<(), String> {
        step_no += 1;
        let before = model.state().clone();
        let reply = model.step(op);
        let after = model.state();
        if reply != expected {
            return Err(format!(
                "step {step_no} ({op:?}): expected {expected:?}, observed {reply:?}"
            ));
        }
        check(&before, op, reply, after)
            .map_err(|f| format!("step {step_no} ({op:?}): oracle fault {f:?}"))?;
        verify_live_census(after).map_err(|(owner, exp, obs)| {
            format!("step {step_no}: census mismatch on region {owner} (exp {exp}, obs {obs})")
        })?;

        let root_acc = &after.accounts[ROOT];
        let child_phase = after
            .accounts
            .get(1)
            .map(|a| format!("{:?}", a.phase))
            .unwrap_or_else(|| "None".to_string());
        let line = format!(
            "step={step_no}|page={page_size}|op={op:?}|reply={reply:?}|root_free={}|root_spent={}|child_phase={child_phase}",
            root_acc.free, root_acc.spent
        );
        trace_lines.push(line);
        steps.push(TraceStepRecord {
            step: step_no,
            op_name: format!("{op:?}"),
            reply_name: format!("{reply:?}"),
            root_free: root_acc.free,
            root_spent: root_acc.spent,
            child_phase,
            oracle_verdict: "ok".to_string(),
        });
        Ok(())
    };

    // 1. Carve 5 cost units + 5 CPU units for child 1.
    let child_budget = Budget {
        cost: 5,
        cpu: 5,
        memory_guarantee: 2,
        memory_limit: 4,
        priority_ceiling: 9,
        deadline: 70,
        ..Budget::cost(5)
    };
    apply(
        &mut model,
        Op::CarveBudget(ROOT, child_budget),
        Ok(Reply::Child(1)),
    )?;

    // 2. Second carve of 8 cost units from root MUST fail with Exhausted without moving anything.
    let over_carve = Budget {
        cost: 8,
        cpu: 2,
        ..Budget::cost(8)
    };
    apply(
        &mut model,
        Op::CarveBudget(ROOT, over_carve),
        Err(Refusal::Exhausted),
    )?;

    // 3. Child spends 2 cost units and reserves 1 cost unit (permit 0).
    apply(&mut model, Op::Spend(1, 2), Ok(Reply::Done))?;
    apply(&mut model, Op::Reserve(1, 1), Ok(Reply::Permit(0)))?;

    // 4. Child creates writable handle h0 (slot 0, gen 1, value 42) and duplicates read-only h1 (slot 1, gen 1).
    let h0 = Handle {
        slot: 0,
        generation: 1,
    };
    let h1 = Handle {
        slot: 1,
        generation: 1,
    };
    apply(&mut model, Op::Create(1, 42), Ok(Reply::Handle(h0)))?;
    apply(
        &mut model,
        Op::Duplicate(h0, Rights::READ),
        Ok(Reply::Handle(h1)),
    )?;

    // 5. Using the removed WRITE right on h1 MUST fail without changing the object!
    apply(&mut model, Op::Write(h1, 99), Err(Refusal::Denied))?;
    apply(&mut model, Op::Read(h1), Ok(Reply::Value(42)))?;

    // 6. Cancel child 1, drain, abort reserved permit 0, finalize, and close.
    apply(&mut model, Op::Cancel(1), Ok(Reply::Done))?;
    apply(&mut model, Op::Drain(1), Ok(Reply::Done))?;
    apply(&mut model, Op::Abort(0), Ok(Reply::Done))?;
    apply(&mut model, Op::Finalize(1), Ok(Reply::Done))?;
    apply(&mut model, Op::Close(1), Ok(Reply::Done))?;

    // 7. Probe stale handles after close -> Stale.
    apply(&mut model, Op::Read(h0), Err(Refusal::Stale))?;
    apply(&mut model, Op::Read(h1), Err(Refusal::Stale))?;

    // Independent terminal state verification (`fos-t6oo6`, `fos-1iq`).
    let final_state = model.state();
    let census = verify_live_census(final_state).map_err(|(owner, exp, obs)| {
        format!("final census mismatch region {owner}: {exp}!={obs}")
    })?;
    let root = &final_state.accounts[ROOT];
    let child = &final_state.accounts[1];

    if root.free != 10 || root.spent != 2 || root.escrow != 0 {
        return Err(format!(
            "terminal root accounting mismatch: expected free=10 spent=2 escrow=0, got free={} spent={} escrow={}",
            root.free, root.spent, root.escrow
        ));
    }
    let child_live_resources = census.home_objects_by_region.get(&1).copied().unwrap_or(0)
        + census.entries_by_owner.get(&1).copied().unwrap_or(0)
        + census.active_guests_by_region.get(&1).copied().unwrap_or(0)
        + census
            .reserved_obligations_by_region
            .get(&1)
            .copied()
            .unwrap_or(0);
    if child_live_resources != 0 {
        return Err(format!(
            "closed child still owns {child_live_resources} live resources"
        ));
    }
    let child_tombstone_verified = child.phase == Phase::Closed
        && child.free == 0
        && child.escrow == 0
        && child.spent == 2
        && child.grant.cost == 5
        && census.closed_tombstones == 1
        && census.live_regions == 1;
    if !child_tombstone_verified {
        return Err(format!(
            "child tombstone check failed: {child:?} / {census:?}"
        ));
    }

    let trace_sha256 = sha256_hex(trace_lines.join("\n").as_bytes());
    Ok(HandWorkedReport {
        page_size,
        status: "passed",
        root_free: root.free,
        root_spent: root.spent,
        root_escrow: root.escrow,
        child_live_resources,
        child_tombstone_verified,
        closed_tombstones: census.closed_tombstones,
        trace_sha256,
        steps,
    })
}

/// `fos-vfw`: Omit a retained mapping/entry from the live census; require BOTH the
/// independent census walk AND `fos_lab::oracle::check` to identify the missing owner.
pub fn run_fos_vfw_omitted_retained_mapping(page_size: u32) -> Result<SeededFaultReport, String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    let Ok(Reply::Handle(h0)) = model.step(Op::Create(1, 77)) else {
        return Err("create failed".to_string());
    };
    let before = model.state().clone();
    // Transfer handle from home region 1 to receiver region 2 -> region 2 now owns a retained entry
    // while region 1 still owns the home object!
    let op = Op::Transfer(h0, 2);
    let reply = model.step(op);
    if reply.is_err() {
        return Err(format!("transfer failed unexpectedly: {reply:?}"));
    }
    check(&before, op, reply, model.state()).map_err(|f| format!("clean transfer fault: {f:?}"))?;

    // Seed defect: omit region 2's retained entry from its live census count (`memory_local = 0`).
    let mut damaged = model.state().clone();
    damaged.accounts[2].memory_local = 0;

    let missing_owner = match verify_live_census(&damaged) {
        Err((owner, _exp, _obs)) => Some(owner),
        Ok(_) => None,
    };
    let oracle_err = check(&before, op, reply, &damaged).err();
    let detected = missing_owner == Some(2) && oracle_err == Some(Fault::Budget);
    let observed = oracle_err.map(fault_label).unwrap_or("NONE").to_string();
    let digest = sha256_hex(
        format!("fos-vfw|page={page_size}|step=4|owner={missing_owner:?}|fault={observed}")
            .as_bytes(),
    );

    Ok(SeededFaultReport {
        unit: "fos-vfw",
        control_id: "omitted-retained-mapping-census",
        page_size,
        detected,
        failing_step: 4,
        expected_fault: "Budget",
        observed_fault: observed,
        missing_owner,
        trace_sha256: digest,
    })
}

/// `fos-vfw` positive control: foreign reference survives sender/receiver close ordering properly.
pub fn run_fos_vfw_foreign_reference_survival() -> Result<(), String> {
    let mut model = Model::new(12);
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    let Ok(Reply::Handle(src)) = model.step(Op::Create(1, 55)) else {
        return Err("create failed".to_string());
    };
    let Ok(Reply::Handle(alias)) =
        model.step(Op::Duplicate(src, Rights::READ.with(Rights::TRANSFER)))
    else {
        return Err("dup failed".to_string());
    };
    let Ok(Reply::Handle(foreign)) = model.step(Op::Transfer(alias, 2)) else {
        return Err("transfer failed".to_string());
    };
    // Sender releases its original entry (`src`), while home region 1 stays open ->
    // receiver's foreign reference `foreign` MUST remain readable!
    let before_rel = model.state().clone();
    let rel_reply = model.step(Op::Release(src));
    check(&before_rel, Op::Release(src), rel_reply, model.state())
        .map_err(|f| format!("release oracle fault: {f:?}"))?;
    let before_read = model.state().clone();
    let read_reply = model.step(Op::Read(foreign));
    if read_reply != Ok(Reply::Value(55)) {
        return Err(format!(
            "foreign ref failed to survive sender entry release: {read_reply:?}"
        ));
    }
    check(&before_read, Op::Read(foreign), read_reply, model.state())
        .map_err(|f| format!("foreign read oracle fault: {f:?}"))?;
    verify_live_census(model.state())
        .map_err(|(owner, exp, obs)| format!("census mismatch region {owner}: {exp}!={obs}"))?;
    Ok(())
}

/// `fos-1iq`: Seed a double refund on the 12-unit cancellation trace; oracle MUST catch `Fault::Budget`!
pub fn run_fos_1iq_double_refund(page_size: u32) -> Result<SeededFaultReport, String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    let _ = model.step(Op::Carve(ROOT, 8)); // refused
    model.step(Op::Spend(1, 2)).map_err(|e| format!("{e:?}"))?;
    model.step(Op::Cancel(1)).map_err(|e| format!("{e:?}"))?;
    model.step(Op::Drain(1)).map_err(|e| format!("{e:?}"))?;
    model.step(Op::Finalize(1)).map_err(|e| format!("{e:?}"))?;

    let before = model.state().clone();
    let op = Op::Close(1);
    let reply = model.step(op);
    check(&before, op, reply, model.state()).map_err(|f| format!("clean close fault: {f:?}"))?;
    if model.state().accounts[ROOT].free != 10 || model.state().accounts[ROOT].spent != 2 {
        return Err("clean close did not land at 10 free, 2 spent".to_string());
    }

    // Seed defect: apply a second refund (+3 unused cost refunded twice -> root.free = 13!).
    let mut damaged = model.state().clone();
    damaged.accounts[ROOT].free += 3;
    let oracle_err = check(&before, op, reply, &damaged).err();
    let detected = oracle_err == Some(Fault::Budget);
    let observed = oracle_err.map(fault_label).unwrap_or("NONE").to_string();
    let digest = sha256_hex(
        format!("fos-1iq|double-refund|page={page_size}|step=7|fault={observed}").as_bytes(),
    );

    Ok(SeededFaultReport {
        unit: "fos-1iq",
        control_id: "double-refund-after-cancel",
        page_size,
        detected,
        failing_step: 7,
        expected_fault: "Budget",
        observed_fault: observed,
        missing_owner: None,
        trace_sha256: digest,
    })
}

/// `fos-lt0`: Attenuated transferred handle after slot reuse — catch BOTH revived rights
/// (`Fault::Rights`) AND acceptance of the obsolete generation (`Fault::Authority`).
pub fn run_fos_lt0_controls(
    page_size: u32,
) -> Result<(SeededFaultReport, SeededFaultReport), String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    let Ok(Reply::Handle(h0)) = model.step(Op::Create(1, 100)) else {
        return Err("create failed".to_string());
    };
    let Ok(Reply::Handle(ro)) = model.step(Op::Duplicate(h0, Rights::READ.with(Rights::TRANSFER)))
    else {
        return Err("dup failed".to_string());
    };
    // Transfer attenuated read-only handle to region 2 (holder != home!).
    let before_xfer = model.state().clone();
    let op_xfer = Op::Transfer(ro, 2);
    let reply_xfer = model.step(op_xfer);
    let Ok(Reply::Handle(moved_ro)) = reply_xfer else {
        return Err(format!("transfer failed: {reply_xfer:?}"));
    };
    check(&before_xfer, op_xfer, reply_xfer, model.state())
        .map_err(|f| format!("clean transfer fault: {f:?}"))?;

    // Defect A: Revive WRITE right on the attenuated transferred handle!
    let mut revived = model.state().clone();
    if let Some(entry) = revived.entries.get_mut(&moved_ro.slot) {
        entry.rights = Rights::ALL;
    }
    let err_a = check(&before_xfer, op_xfer, reply_xfer, &revived).err();
    let obs_a = err_a.map(fault_label).unwrap_or("NONE").to_string();
    let rep_a = SeededFaultReport {
        unit: "fos-lt0",
        control_id: "revived-rights-on-attenuated-handle",
        page_size,
        detected: err_a == Some(Fault::Rights),
        failing_step: 5,
        expected_fault: "Rights",
        observed_fault: obs_a.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-lt0|revived-rights|page={page_size}|step=5|fault={obs_a}").as_bytes(),
        ),
    };

    // Release `moved_ro` (freeing slot 2; slot 1 was already freed by Transfer(ro, 2)) and allocate
    // fresh handles until `moved_ro.slot` is reused at a higher generation!
    model
        .step(Op::Release(moved_ro))
        .map_err(|e| format!("{e:?}"))?;
    let Ok(Reply::Handle(reused_sender_slot)) = model.step(Op::Create(2, 200)) else {
        return Err("recreate sender slot failed".to_string());
    };
    let reused = if reused_sender_slot.slot == moved_ro.slot {
        reused_sender_slot
    } else {
        let Ok(Reply::Handle(second)) = model.step(Op::Create(2, 201)) else {
            return Err("recreate moved slot failed".to_string());
        };
        second
    };
    if reused.slot != moved_ro.slot || reused.generation <= moved_ro.generation {
        return Err(format!(
            "expected slot reuse with higher generation: old={moved_ro:?} new={reused:?}"
        ));
    }

    // Defect B: Attempt to accept obsolete generation `moved_ro` on the reused slot!
    let before_stale = model.state().clone();
    let op_stale = Op::Read(moved_ro);
    let real_reply = model.step(op_stale);
    if real_reply != Err(Refusal::Stale) {
        return Err(format!(
            "model must refuse obsolete generation: {real_reply:?}"
        ));
    }
    check(&before_stale, op_stale, real_reply, model.state())
        .map_err(|f| format!("clean stale refusal fault: {f:?}"))?;
    // Mutate reply to falsely accept the stale generation with the reused object's value!
    let reused_val = model.state().objects[model.state().entries[&reused.slot].object].value;
    let err_b = check(
        &before_stale,
        op_stale,
        Ok(Reply::Value(reused_val)),
        model.state(),
    )
    .err();
    let obs_b = err_b.map(fault_label).unwrap_or("NONE").to_string();
    let rep_b = SeededFaultReport {
        unit: "fos-lt0",
        control_id: "obsolete-generation-accepted-after-reuse",
        page_size,
        detected: err_b == Some(Fault::Authority),
        failing_step: 8,
        expected_fault: "Authority",
        observed_fault: obs_b.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-lt0|obsolete-gen|page={page_size}|step=8|fault={obs_b}").as_bytes(),
        ),
    };

    Ok((rep_a, rep_b))
}

/// `fos-ofj`: Break and detect quiescence and obligation linearity:
/// (1) retain an obligation past `Closed` (`Fault::Quiescence`),
/// (2) resolve an obligation twice (`Fault::Settlement`),
/// (3) close with an active guest (`Fault::Quiescence`).
pub fn run_fos_ofj_controls(
    page_size: u32,
) -> Result<(SeededFaultReport, SeededFaultReport, SeededFaultReport), String> {
    validate_page_size(page_size)?;

    // 1. Retain an obligation past `Closed`!
    let mut m1 = Model::new(12);
    m1.step(Op::Carve(ROOT, 5)).map_err(|e| format!("{e:?}"))?;
    m1.step(Op::Reserve(1, 1)).map_err(|e| format!("{e:?}"))?;
    m1.step(Op::Cancel(1)).map_err(|e| format!("{e:?}"))?;
    m1.step(Op::Drain(1)).map_err(|e| format!("{e:?}"))?;
    m1.step(Op::Abort(0)).map_err(|e| format!("{e:?}"))?;
    m1.step(Op::Finalize(1)).map_err(|e| format!("{e:?}"))?;
    let before_close = m1.state().clone();
    let reply_close = m1.step(Op::Close(1));
    check(&before_close, Op::Close(1), reply_close, m1.state())
        .map_err(|f| format!("clean close fault: {f:?}"))?;
    let mut leaked_past_close = m1.state().clone();
    leaked_past_close.tickets[0].decision = Decision::Reserved;
    let err1 = check(&before_close, Op::Close(1), reply_close, &leaked_past_close).err();
    let obs1 = err1.map(fault_label).unwrap_or("NONE").to_string();
    let rep1 = SeededFaultReport {
        unit: "fos-ofj",
        control_id: "obligation-retained-past-closed",
        page_size,
        detected: err1 == Some(Fault::Quiescence) || err1 == Some(Fault::Settlement),
        failing_step: 7,
        expected_fault: "Settlement|Quiescence",
        observed_fault: obs1.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-ofj|past-closed|page={page_size}|step=7|fault={obs1}").as_bytes(),
        ),
    };

    // 2. Resolve the same obligation twice (duplicate settlement)!
    let mut m2 = Model::new(12);
    m2.step(Op::Carve(ROOT, 5)).map_err(|e| format!("{e:?}"))?;
    m2.step(Op::Reserve(1, 2)).map_err(|e| format!("{e:?}"))?;
    m2.step(Op::Commit(0)).map_err(|e| format!("{e:?}"))?;
    let before_dup = m2.state().clone();
    let real_dup = m2.step(Op::Abort(0));
    if real_dup != Err(Refusal::Settled) {
        return Err(format!(
            "model must refuse duplicate settlement: {real_dup:?}"
        ));
    }
    check(&before_dup, Op::Abort(0), real_dup, m2.state())
        .map_err(|f| format!("clean settled refusal fault: {f:?}"))?;
    let mut forged_second = m2.state().clone();
    forged_second.tickets[0].decision = Decision::Aborted;
    forged_second.accounts[1].free += 2;
    forged_second.accounts[1].spent -= 2;
    let err2 = check(&before_dup, Op::Abort(0), Ok(Reply::Done), &forged_second).err();
    let obs2 = err2.map(fault_label).unwrap_or("NONE").to_string();
    let rep2 = SeededFaultReport {
        unit: "fos-ofj",
        control_id: "duplicate-obligation-settlement",
        page_size,
        detected: err2 == Some(Fault::Settlement),
        failing_step: 4,
        expected_fault: "Settlement",
        observed_fault: obs2.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-ofj|dup-settle|page={page_size}|step=4|fault={obs2}").as_bytes(),
        ),
    };

    // 3. Premature close with an active guest!
    let mut m3 = Model::with_funded_close(Budget {
        cost: 12,
        cpu: 8,
        ..Budget::cost(12)
    })
    .map_err(|e| format!("{e:?}"))?;
    m3.step(Op::CarveBudget(
        ROOT,
        Budget {
            cost: 5,
            cpu: 4,
            ..Budget::cost(5)
        },
    ))
    .map_err(|e| format!("{e:?}"))?;
    m3.step(Op::EnterGuest {
        home: ROOT,
        region: 1,
    })
    .map_err(|e| format!("{e:?}"))?;
    m3.step(Op::Cancel(1)).map_err(|e| format!("{e:?}"))?;
    m3.step(Op::Drain(1)).map_err(|e| format!("{e:?}"))?;
    let before_guest_fin = m3.state().clone();
    let real_fin = m3.step(Op::Finalize(1));
    if real_fin != Err(Refusal::Busy) {
        return Err(format!(
            "finalize with active guest must be Busy: {real_fin:?}"
        ));
    }
    check(&before_guest_fin, Op::Finalize(1), real_fin, m3.state())
        .map_err(|f| format!("clean guest busy refusal fault: {f:?}"))?;
    let mut forged_fin = m3.state().clone();
    forged_fin.accounts[1].phase = Phase::Finalizing;
    let err3 = check(
        &before_guest_fin,
        Op::Finalize(1),
        Ok(Reply::Done),
        &forged_fin,
    )
    .err();
    let obs3 = err3.map(fault_label).unwrap_or("NONE").to_string();
    // Clean guest departure + close succeeds on the real model!
    m3.step(Op::LeaveGuest(GuestId(0)))
        .map_err(|e| format!("{e:?}"))?;
    m3.step(Op::Finalize(1)).map_err(|e| format!("{e:?}"))?;
    m3.step(Op::Close(1)).map_err(|e| format!("{e:?}"))?;
    let rep3 = SeededFaultReport {
        unit: "fos-ofj",
        control_id: "premature-finalize-with-active-guest",
        page_size,
        detected: err3 == Some(Fault::Quiescence),
        failing_step: 5,
        expected_fault: "Quiescence",
        observed_fault: obs3.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-ofj|active-guest|page={page_size}|step=5|fault={obs3}").as_bytes(),
        ),
    };

    Ok((rep1, rep2, rep3))
}
