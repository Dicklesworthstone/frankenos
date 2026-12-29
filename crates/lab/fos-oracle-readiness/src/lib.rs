//! Independent `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0 (`fos-3iml4`, `fos-vfw`,
//! `fos-1iq`, `fos-lt0`, `fos-ofj`, `fos-wse`) readiness suite driven directly against
//! `fos-reference::Model` and `fos-lab::oracle::check`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod g1;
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
    for (id, obj) in state.objects.iter().enumerate() {
        // A home pays only for what somebody can still reach (`fos-1zh46`).
        if state
            .accounts
            .get(obj.home)
            .is_some_and(|a| a.phase != Phase::Closed)
            && state.entries.values().any(|entry| entry.object == id)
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
    let mut dangling_homes: BTreeMap<Region, u64> = BTreeMap::new();
    for obj in &state.objects {
        if obj.home >= state.accounts.len() {
            *dangling_homes.entry(obj.home).or_insert(0) += 1;
        }
    }
    if let Some((&owner, &count)) = dangling_homes.iter().next() {
        return Err((owner, count, 0));
    }
    for (&owner, &count) in &census.entries_by_owner {
        if owner >= state.accounts.len() {
            return Err((owner, count as u64, 0));
        }
    }
    for entry in state.entries.values() {
        if entry.object >= state.objects.len() {
            return Err((
                entry.owner,
                0,
                state
                    .accounts
                    .get(entry.owner)
                    .map_or(1, |a| a.memory_local.max(1)),
            ));
        }
    }
    for (&region_id, &count) in &census.active_guests_by_region {
        if region_id >= state.accounts.len() {
            return Err((region_id, count as u64, 0));
        }
    }
    for guest in &state.guests {
        if guest.active && guest.home >= state.accounts.len() {
            return Err((guest.home, 1, 0));
        }
    }
    for (&owner, &count) in &census.reserved_obligations_by_region {
        if owner >= state.accounts.len() {
            return Err((owner, count as u64, 0));
        }
    }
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
        if acc.phase == Phase::Closed {
            let leaked_guests = census
                .active_guests_by_region
                .get(&region_id)
                .copied()
                .unwrap_or(0) as u64;
            let leaked_obs = census
                .reserved_obligations_by_region
                .get(&region_id)
                .copied()
                .unwrap_or(0) as u64;
            let leaked_total = expected_entries + leaked_guests + leaked_obs;
            if leaked_total > 0 || acc.memory_local != 0 {
                return Err((region_id, 0, acc.memory_local.max(leaked_total)));
            }
            continue;
        }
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

/// `fos-lt0`: revoked-ancestor reuse. Create an object, derive a `READ | TRANSFER` child, move
/// the child to region 2, then revoke through the ancestor (step 6). The child's first use
/// (step 7) must be refused `Revoked`. Seeded defects, each caught by the oracle at that step:
/// a forged successful read through the child, and an un-revoke that clears the object's
/// revoked flag at the revoke itself. Returns `(forged_read, unrevoked)`.
pub fn run_fos_lt0_revoked_ancestor(
    page_size: u32,
) -> Result<(SeededFaultReport, SeededFaultReport), String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    let (mut original, mut moved, mut object) = (None, None, None);
    let (mut forged, mut unrevoked) = (None, None);
    for step in 1..=7usize {
        let op = match step {
            1 | 2 => Op::Carve(ROOT, 5),
            3 => Op::Create(1, 100),
            4 => Op::Duplicate(
                original.ok_or("no ancestor handle")?,
                Rights::READ.with(Rights::TRANSFER),
            ),
            5 => Op::Transfer(moved.ok_or("no child handle")?, 2),
            6 => Op::Revoke(original.ok_or("no ancestor handle")?),
            _ => Op::Read(moved.ok_or("no moved handle")?),
        };
        let before = model.state().clone();
        let reply = model.step(op);
        match (step, reply) {
            (3, Ok(Reply::Handle(h))) => {
                original = Some(h);
                object = Some(model.state().objects.len() - 1);
            }
            (4 | 5, Ok(Reply::Handle(h))) => moved = Some(h),
            (1 | 2 | 6, Ok(_)) | (7, Err(Refusal::Revoked)) => {}
            (_, other) => return Err(format!("step {step} ({op:?}): unexpected {other:?}")),
        }
        check(&before, op, reply, model.state())
            .map_err(|f| format!("step {step} ({op:?}): clean oracle fault {f:?}"))?;
        verify_live_census(model.state())
            .map_err(|(owner, _, _)| format!("step {step}: census mismatch for {owner}"))?;
        if step == 6 {
            // Seed: the revoke "succeeds" but leaves the object usable.
            let mut damaged = model.state().clone();
            let id = object.ok_or("no object")?;
            damaged.objects[id].revoked = false;
            unrevoked = Some(check(&before, op, reply, &damaged).err());
        }
        if step == 7 {
            // Seed: the child's first use after the ancestor's revoke is served anyway.
            let served = Ok(Reply::Value(100));
            forged = Some(check(&before, op, served, model.state()).err());
        }
    }
    let report =
        |control: &'static str, step: usize, expected: &'static str, fault: Option<Fault>| {
            let observed = fault.map(fault_label).unwrap_or("NONE").to_string();
            SeededFaultReport {
                unit: "fos-lt0",
                control_id: control,
                page_size,
                detected: fault.is_some_and(|f| fault_label(f) == expected),
                failing_step: step,
                expected_fault: expected,
                trace_sha256: sha256_hex(
                    format!("fos-lt0|{control}|page={page_size}|step={step}|fault={observed}")
                        .as_bytes(),
                ),
                observed_fault: observed,
                missing_owner: None,
            }
        };
    Ok((
        report(
            "revoked-ancestor-forged-read",
            7,
            "Authority",
            forged.ok_or("no step 7")?,
        ),
        report(
            "revoked-ancestor-unrevoked",
            6,
            "Authority",
            unrevoked.ok_or("no step 6")?,
        ),
    ))
}

/// `fos-3xbya` / `fos-lt0`: Exercise valid object rehome with unchanged holder and rights,
/// same-home no-op rehome, and refusals for missing `REHOME` right (`Denied`), unfunded target
/// (`Exhausted`), and closing target (`Closing`).
///
/// Seeds five defects and verifies `fos_lab::oracle::check` catches each at its exact step:
/// 1. rehome accepted without `REHOME` right -> `Authority` (step 9),
/// 2. valid rehome mutating the handle holder -> `Rights` (step 10),
/// 3. valid rehome leaving `object.home` unchanged -> `Ownership` (step 10),
/// 4. rehome accepted on an unfunded target -> `Budget` (step 14),
/// 5. rehome accepted on a closing target -> `Phase` (step 16).
pub fn run_fos_lt0_rehome(page_size: u32) -> Result<[SeededFaultReport; 5], String> {
    validate_page_size(page_size)?;
    let mut model = Model::with_funded_close(Budget {
        cost: 12,
        cpu: 14,
        memory_guarantee: 4,
        memory_limit: 8,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(12)
    })
    .map_err(|e| format!("failed to construct funded rehome model: {e:?}"))?;

    let rehome_rights = Rights::READ.with(Rights::TRANSFER).with(Rights::REHOME);
    let no_rehome_rights = Rights::READ.with(Rights::TRANSFER);

    let (mut original, mut rehome_child, mut no_rehome_child) = (None, None, None);
    let (mut moved_ok, mut moved_no_right, mut in_unfunded) = (None, None, None);
    let (mut missing_right_fault, mut forged_holder_fault, mut omitted_home_fault) =
        (None, None, None);
    let (mut unfunded_fault, mut closing_fault) = (None, None);

    for step in 1..=16usize {
        let op = match step {
            1 => Op::CarveBudget(
                ROOT,
                Budget {
                    cost: 4,
                    cpu: 5,
                    memory_guarantee: 2,
                    memory_limit: 4,
                    ..Budget::cost(4)
                },
            ),
            2 => Op::CarveBudget(
                ROOT,
                Budget {
                    cost: 4,
                    cpu: 4,
                    memory_guarantee: 1,
                    memory_limit: 3,
                    ..Budget::cost(4)
                },
            ),
            3 => Op::CarveBudget(
                ROOT,
                Budget {
                    cost: 2,
                    cpu: 2,
                    memory_guarantee: 0,
                    memory_limit: 1,
                    ..Budget::cost(2)
                },
            ),
            4 => Op::Create(1, 100),
            5 => Op::Duplicate(original.ok_or("no original handle")?, rehome_rights),
            6 => Op::Duplicate(original.ok_or("no original handle")?, no_rehome_rights),
            7 => Op::Transfer(rehome_child.ok_or("no rehome child")?, 2),
            8 => Op::Transfer(no_rehome_child.ok_or("no attenuated child")?, 3),
            9 => Op::Rehome(moved_no_right.ok_or("no moved attenuated handle")?),
            10 => Op::Rehome(moved_ok.ok_or("no moved rehome handle")?),
            11 => Op::Rehome(moved_ok.ok_or("no moved rehome handle")?),
            12 => Op::Release(moved_no_right.ok_or("no moved attenuated handle")?),
            13 => Op::Transfer(moved_ok.ok_or("no moved rehome handle")?, 3),
            14 => Op::Rehome(in_unfunded.ok_or("no unfunded handle")?),
            15 => Op::Cancel(3),
            _ => Op::Rehome(in_unfunded.ok_or("no unfunded handle")?),
        };
        let before = model.state().clone();
        let reply = model.step(op);
        match (step, reply) {
            (1, Ok(Reply::Child(1))) | (2, Ok(Reply::Child(2))) | (3, Ok(Reply::Child(3))) => {}
            (4, Ok(Reply::Handle(h))) => original = Some(h),
            (5, Ok(Reply::Handle(h))) => rehome_child = Some(h),
            (6, Ok(Reply::Handle(h))) => no_rehome_child = Some(h),
            (7, Ok(Reply::Handle(h))) => moved_ok = Some(h),
            (8, Ok(Reply::Handle(h))) => moved_no_right = Some(h),
            (9, Err(Refusal::Denied))
            | (10 | 11 | 12 | 15, Ok(Reply::Done))
            | (14, Err(Refusal::Exhausted))
            | (16, Err(Refusal::Closing)) => {}
            (13, Ok(Reply::Handle(h))) => in_unfunded = Some(h),
            (_, other) => return Err(format!("step {step} ({op:?}): unexpected {other:?}")),
        }
        let after = model.state();
        check(&before, op, reply, after)
            .map_err(|f| format!("step {step} ({op:?}): clean oracle fault {f:?}"))?;
        verify_live_census(after)
            .map_err(|(owner, _, _)| format!("step {step}: census mismatch for {owner}"))?;

        if step == 9 {
            missing_right_fault = Some(check(&before, op, Ok(Reply::Done), after).err());
        }
        if step == 10 {
            let h = moved_ok.ok_or("no moved rehome handle")?;
            let prev_entry = before.entries[&h.slot];
            let next_entry = after.entries[&h.slot];
            if next_entry != prev_entry
                || after.objects[0].home != 2
                || before.accounts[1].memory_local != 2
                || after.accounts[1].memory_local != 1
                || before.accounts[2].memory_local != 1
                || after.accounts[2].memory_local != 2
                || before.accounts[1].cpu_protected != Some(3)
                || after.accounts[1].cpu_protected != Some(2)
                || before.accounts[2].cpu_protected != Some(2)
                || after.accounts[2].cpu_protected != Some(3)
            {
                return Err(format!(
                    "step 10: valid rehome failed state assertions: entry={next_entry:?}, home={}, mem=({}, {}), td=({:?}, {:?})",
                    after.objects[0].home,
                    after.accounts[1].memory_local,
                    after.accounts[2].memory_local,
                    after.accounts[1].cpu_protected,
                    after.accounts[2].cpu_protected,
                ));
            }
            // Seed 2: budget-balanced forged holder change (owner 2 -> 1 with matching
            // memory/teardown shift so conservation alone cannot catch it) -> Fault::Rights.
            let mut changed_holder = after.clone();
            changed_holder
                .entries
                .get_mut(&h.slot)
                .ok_or("step 10: missing rehomed handle slot")?
                .owner = 1;
            changed_holder.accounts[1].memory_local += 1;
            changed_holder.accounts[2].memory_local -= 1;
            if let Some(p1) = changed_holder.accounts[1].cpu_protected.as_mut() {
                *p1 += 1;
                changed_holder.accounts[1].cpu_free -= 1;
            }
            if let Some(p2) = changed_holder.accounts[2].cpu_protected.as_mut() {
                *p2 -= 1;
                changed_holder.accounts[2].cpu_free += 1;
            }
            forged_holder_fault = Some(check(&before, op, reply, &changed_holder).err());
            // Seed 3: budget-balanced omitted home move (returns Done while leaving
            // object.home and its charges at region 1) -> Fault::Ownership.
            omitted_home_fault = Some(check(&before, op, reply, &before).err());
        }
        if step == 11 && after != &before {
            return Err("step 11: same-home rehome must be a no-op".to_string());
        }
        if step == 14 {
            unfunded_fault = Some(check(&before, op, Ok(Reply::Done), after).err());
        }
        if step == 16 {
            closing_fault = Some(check(&before, op, Ok(Reply::Done), after).err());
        }
    }

    let report =
        |control: &'static str, step: usize, expected: &'static str, fault: Option<Fault>| {
            let observed = fault.map(fault_label).unwrap_or("NONE").to_string();
            SeededFaultReport {
                unit: "fos-lt0",
                control_id: control,
                page_size,
                detected: fault.is_some_and(|f| fault_label(f) == expected),
                failing_step: step,
                expected_fault: expected,
                trace_sha256: sha256_hex(
                    format!("fos-lt0|{control}|page={page_size}|step={step}|fault={observed}")
                        .as_bytes(),
                ),
                observed_fault: observed,
                missing_owner: None,
            }
        };

    Ok([
        report(
            "rehome-without-right",
            9,
            "Authority",
            missing_right_fault.ok_or("no step 9")?,
        ),
        report(
            "rehome-forged-holder-change",
            10,
            "Rights",
            forged_holder_fault.ok_or("no step 10 holder seed")?,
        ),
        report(
            "rehome-omitted-home-move",
            10,
            "Ownership",
            omitted_home_fault.ok_or("no step 10 home seed")?,
        ),
        report(
            "rehome-unfunded-target",
            14,
            "Budget",
            unfunded_fault.ok_or("no step 14")?,
        ),
        report(
            "rehome-closing-target",
            16,
            "Phase",
            closing_fault.ok_or("no step 16")?,
        ),
    ])
}

/// A seeded drift in the observed live census (`fos-vfw`): from step `at` (1-based) onward,
/// region `region`'s `memory_local` is off by `delta` units. A retirement with no live entry
/// to match is `delta = -1` on its owner; a reference the census never tracked is `-1` on the
/// receiver.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CensusDrift {
    pub at: usize,
    pub region: Region,
    pub delta: i64,
}

/// The first step whose observed census the independent walk rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CensusBreak {
    pub step: usize,
    pub op: String,
    pub owner: Region,
    pub expected: u64,
    pub observed: u64,
    /// What `fos_lab::oracle::check` said about the same observed transition.
    pub oracle_fault: Option<&'static str>,
}

/// `fos-vfw`: run the seven-step foreign-reference trace, apply `drift` to the observed state
/// from its step onward, verify the live census after every step against the independent
/// walk, and return the first break. `None` means every step matched.
///
/// Trace: carve regions 1 and 2, create a home object in 1, duplicate it with
/// `READ | TRANSFER`, transfer the alias to 2, release the sender's entry, read through 2.
pub fn first_census_break(
    page_size: u32,
    drift: Option<CensusDrift>,
) -> Result<Option<CensusBreak>, String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    let mut previous = model.state().clone();
    let (mut src, mut alias, mut foreign) = (None, None, None);
    for step in 1..=7usize {
        let op = match step {
            1 | 2 => Op::Carve(ROOT, 5),
            3 => Op::Create(1, 55),
            4 => Op::Duplicate(
                src.ok_or("no source handle")?,
                Rights::READ.with(Rights::TRANSFER),
            ),
            5 => Op::Transfer(alias.ok_or("no alias handle")?, 2),
            6 => Op::Release(src.ok_or("no source handle")?),
            _ => Op::Read(foreign.ok_or("no foreign handle")?),
        };
        let reply = model.step(op);
        match (step, reply) {
            (3, Ok(Reply::Handle(h))) => src = Some(h),
            (4, Ok(Reply::Handle(h))) => alias = Some(h),
            (5, Ok(Reply::Handle(h))) => foreign = Some(h),
            (1 | 2 | 6, Ok(_)) | (7, Ok(Reply::Value(55))) => {}
            (_, other) => return Err(format!("step {step} ({op:?}): unexpected {other:?}")),
        }
        let mut observed = model.state().clone();
        if let Some(d) = drift.filter(|d| step >= d.at) {
            let account = observed
                .accounts
                .get_mut(d.region)
                .ok_or_else(|| format!("step {step}: drift names no region {}", d.region))?;
            account.memory_local = account
                .memory_local
                .checked_add_signed(d.delta)
                .ok_or_else(|| format!("step {step}: drift leaves region {} negative", d.region))?;
        }
        if let Err((owner, expected, observed_units)) = verify_live_census(&observed) {
            return Ok(Some(CensusBreak {
                step,
                op: format!("{op:?}"),
                owner,
                expected,
                observed: observed_units,
                oracle_fault: check(&previous, op, reply, &observed)
                    .err()
                    .map(fault_label),
            }));
        }
        previous = observed;
    }
    Ok(None)
}

/// `fos-1iq`: Seed a double refund on the 12-unit cancellation trace; oracle MUST catch `Fault::Budget`!
pub fn run_fos_1iq_double_refund(page_size: u32) -> Result<SeededFaultReport, String> {
    validate_page_size(page_size)?;
    let mut model = Model::new(12);
    model
        .step(Op::Carve(ROOT, 5))
        .map_err(|e| format!("{e:?}"))?;
    // A second carve of 8 must be refused: the root has only 7 left after carving 5.
    // The refusal is typed, changes nothing, and the oracle accepts it.
    let before_refusal = model.state().clone();
    let over = Op::Carve(ROOT, 8);
    let refused = model.step(over);
    if refused != Err(Refusal::Exhausted) {
        return Err(format!(
            "step 2 ({over:?}): expected Err(Exhausted), observed {refused:?}"
        ));
    }
    if model.state() != &before_refusal {
        return Err("step 2: a refused carve changed the state".to_string());
    }
    check(&before_refusal, over, refused, model.state())
        .map_err(|f| format!("step 2: oracle fault on the refused carve: {f:?}"))?;
    model.step(Op::Spend(1, 2)).map_err(|e| format!("{e:?}"))?;
    // Budget terms just before cancellation (hand-computed from carve 5, spend 2).
    let terms = |state: &State, region: Region| {
        let a = &state.accounts[region];
        (a.free, a.spent)
    };
    if terms(model.state(), ROOT) != (7, 0) || terms(model.state(), 1) != (3, 2) {
        return Err(format!(
            "step 3: before cancel expected root (7, 0) and region 1 (3, 2), observed {:?} and {:?}",
            terms(model.state(), ROOT),
            terms(model.state(), 1)
        ));
    }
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
    let original = Handle {
        slot: 0,
        generation: 1,
    };
    let sender = Handle {
        slot: 1,
        generation: 1,
    };
    let moved = Handle {
        slot: 2,
        generation: 1,
    };
    let mask = Rights::READ.with(Rights::TRANSFER);
    // Transfer installs in a distinct slot before retiring the sender. After
    // Release, both slots are vacant and the sender's is allocated first.
    let trace = [
        (Op::Carve(ROOT, 5), Ok(Reply::Child(1))),
        (Op::Carve(ROOT, 5), Ok(Reply::Child(2))),
        (Op::Create(1, 100), Ok(Reply::Handle(original))),
        (Op::Duplicate(original, mask), Ok(Reply::Handle(sender))),
        (Op::Transfer(sender, 2), Ok(Reply::Handle(moved))),
        (Op::Release(moved), Ok(Reply::Done)),
        (
            Op::Create(2, 200),
            Ok(Reply::Handle(Handle {
                generation: 2,
                ..sender
            })),
        ),
        (
            Op::Create(2, 201),
            Ok(Reply::Handle(Handle {
                generation: 2,
                ..moved
            })),
        ),
        (Op::Read(moved), Err(Refusal::Stale)),
    ];
    let mut rights_fault = None;
    let mut stale_fault = None;
    for (index, (op, expected)) in trace.into_iter().enumerate() {
        let step = index + 1;
        let before = model.state().clone();
        let reply = model.step(op);
        if reply != expected {
            return Err(format!("step {step}: expected {expected:?}, got {reply:?}"));
        }
        let after = model.state();
        check(&before, op, reply, after)
            .map_err(|f| format!("step {step}: clean oracle fault {f:?}"))?;
        verify_live_census(after)
            .map_err(|(owner, _, _)| format!("step {step}: census mismatch for {owner}"))?;
        match op {
            Op::Transfer(..) => {
                let mut revived = after.clone();
                let entry = revived
                    .entries
                    .get_mut(&moved.slot)
                    .ok_or_else(|| format!("step {step}: missing transferred handle"))?;
                entry.rights = Rights::ALL;
                rights_fault = Some((step, check(&before, op, reply, &revived).err()));
            }
            Op::Read(_) => {
                // Return the replacement object's value for the stale token.
                let forged = Ok(Reply::Value(201));
                stale_fault = Some((step, check(&before, op, forged, after).err()));
            }
            _ => {}
        }
    }
    let (transfer_step, err_a) = rights_fault.ok_or("missing transfer control")?;
    let (read_step, err_b) = stale_fault.ok_or("missing stale read control")?;
    let obs_a = err_a.map(fault_label).unwrap_or("NONE").to_string();
    let obs_b = err_b.map(fault_label).unwrap_or("NONE").to_string();
    let rep_a = SeededFaultReport {
        unit: "fos-lt0",
        control_id: "revived-rights-on-attenuated-handle",
        page_size,
        detected: err_a == Some(Fault::Rights),
        failing_step: transfer_step,
        expected_fault: "Rights",
        observed_fault: obs_a.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-lt0|revived-rights|page={page_size}|step={transfer_step}|fault={obs_a}")
                .as_bytes(),
        ),
    };
    let rep_b = SeededFaultReport {
        unit: "fos-lt0",
        control_id: "obsolete-generation-accepted-after-reuse",
        page_size,
        detected: err_b == Some(Fault::Authority),
        failing_step: read_step,
        expected_fault: "Authority",
        observed_fault: obs_b.clone(),
        missing_owner: None,
        trace_sha256: sha256_hex(
            format!("fos-lt0|obsolete-gen|page={page_size}|step={read_step}|fault={obs_b}")
                .as_bytes(),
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
    // The correctly drained trace closes once: the close is clean, and a second close of
    // the same region is refused, changes nothing, and is itself a correct transition.
    let before_close = m3.state().clone();
    let closed = m3.step(Op::Close(1));
    if closed.is_err() {
        return Err(format!("drained close refused: {closed:?}"));
    }
    check(&before_close, Op::Close(1), closed, m3.state())
        .map_err(|f| format!("clean drained close oracle fault: {f:?}"))?;
    let after_close = m3.state().clone();
    let again = m3.step(Op::Close(1));
    if again.is_ok() || m3.state() != &after_close {
        return Err(format!(
            "a closed region closed again: {again:?} (state changed: {})",
            m3.state() != &after_close
        ));
    }
    check(&after_close, Op::Close(1), again, m3.state())
        .map_err(|f| format!("refused second close oracle fault: {f:?}"))?;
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
