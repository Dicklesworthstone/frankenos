//! Runnable CLI harness for `NUC.02` (`fos-yvfi6`, `fos-vn5h`, `fos-wcev`).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{HandleValue, ObjectKind, RegionPhase, Rights};
use fos_nucleus_region::channel::{
    ActivationPhase, CallTerminal, ChannelError, DirectSwitchDecline, DispatchPath,
    HandleTransferItem, IpcRuntime, PortKey, ReceiveScope, SealedDispatcherProfile,
    SharedRingMode, SharedRingUpgradeRequest, ThreadConfig,
};
use fos_nucleus_region::cx::{
    CxError, CxManager, CxWire, DEADLINE_NEVER, DeriveRequest, EffectMask, EnforcementMode,
    LabelSet, PrincipalKind, PrincipalRef, reference_derive_limits,
};
use fos_nucleus_region::{
    Budget, CancelKind, CleanupState, ObligationDecision, Payer, ROOT_REGION, RegionError,
    RegionOp, RegionOutcome, RegionReply, RegionRuntime, SUPPORTED_PAGE_SIZES, Traffic,
};

/// Exact two-granule (4 KiB & 16 KiB) hand-worked 12-unit cost trace (`fos-vn5h`).
fn run_hand_worked_12_unit(page_size: u32) -> Result<String, String> {
    let mut budget = AllocBudget::unlimited();
    let mut rt = RegionRuntime::new_cost(12, page_size, &mut budget)
        .map_err(|e| format!("init({page_size}) failed: {e:?}"))?;

    let mut trace_lines = Vec::new();
    let ops: [(RegionOp, Result<RegionReply, RegionError>); 15] = [
        (RegionOp::Carve(ROOT_REGION, 5), Ok(RegionReply::Child(1))),
        (RegionOp::Carve(ROOT_REGION, 8), Err(RegionError::Exhausted)),
        (RegionOp::Spend(1, 2), Ok(RegionReply::Done)),
        (RegionOp::Reserve(1, 1), Ok(RegionReply::Permit(0))),
        (
            RegionOp::Create(1, 42),
            Ok(RegionReply::Handle(HandleValue::new(0, 1))),
        ),
        (
            RegionOp::Duplicate(HandleValue::new(0, 1), Rights::READ),
            Ok(RegionReply::Handle(HandleValue::new(1, 1))),
        ),
        (
            RegionOp::Write(HandleValue::new(1, 1), 99),
            Err(RegionError::Denied),
        ),
        (
            RegionOp::Read(HandleValue::new(1, 1)),
            Ok(RegionReply::Value(42)),
        ),
        (RegionOp::Cancel(1), Ok(RegionReply::Done)),
        (RegionOp::Drain(1), Ok(RegionReply::Done)),
        (RegionOp::Abort(0), Ok(RegionReply::Done)),
        (RegionOp::Finalize(1), Ok(RegionReply::Done)),
        (RegionOp::Close(1), Ok(RegionReply::Done)),
        (
            RegionOp::Read(HandleValue::new(0, 1)),
            Err(RegionError::Stale),
        ),
        (
            RegionOp::Read(HandleValue::new(1, 1)),
            Err(RegionError::Stale),
        ),
    ];

    for (step_idx, (op, expected)) in ops.into_iter().enumerate() {
        let actual = rt.step(op, &mut budget);
        if actual != expected {
            return Err(format!(
                "page_size={page_size} step={} op={op:?}: expected {expected:?}, got {actual:?}",
                step_idx + 1
            ));
        }
        rt.verify_invariants().map_err(|v| {
            format!(
                "page_size={page_size} step={} invariant={v:?}",
                step_idx + 1
            )
        })?;
        let root = &rt.accounts()[ROOT_REGION];
        let child = &rt.accounts()[1];
        trace_lines.push(format!(
            "step={} op={op:?} reply={actual:?} root={}/{} child_phase={:?}",
            step_idx + 1,
            root.free,
            root.spent,
            child.phase
        ));
    }

    let root = &rt.accounts()[ROOT_REGION];
    let child = &rt.accounts()[1];
    let census = rt.census();
    if root.free != 10
        || root.spent != 2
        || root.escrow != 0
        || child.phase != RegionPhase::Closed
        || child.tombstone.is_none()
        || child.tombstone.unwrap().outcome != RegionOutcome::Cancelled(CancelKind::User)
        || census.live_regions != 1
        || census.closed_tombstones != 1
        || census.live_handles != 0
        || census.reserved_obligations != 0
    {
        return Err(format!(
            "unexpected terminal state: root={root:?} child={child:?} census={census:?}"
        ));
    }
    Ok(trace_lines.join("\n"))
}

fn cmd_hand_worked() -> Result<(), String> {
    let trace_4k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[0])?;
    let trace_16k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[1])?;
    if trace_4k != trace_16k {
        return Err("4 KiB and 16 KiB replay traces diverged!".into());
    }
    // Byte-for-byte deterministic repeat check.
    let repeat_4k = run_hand_worked_12_unit(SUPPORTED_PAGE_SIZES[0])?;
    if repeat_4k != trace_4k {
        return Err("replay was non-deterministic!".into());
    }
    println!(
        "{{\"check\":\"hand-worked\",\"status\":\"passed\",\"page_sizes\":[4096,16384],\"root_free\":10,\"root_spent\":2,\"tombstones\":1,\"byte_identical_across_granules\":true}}"
    );
    Ok(())
}

/// Exercise funded close reserves, guest scopes, leak injection (`ObligationLeaked`),
/// deadline cancellation, grace exhaustion -> `ForcedFinalizationRequired`, and resurrection refusal.
fn cmd_scenario() -> Result<(), String> {
    let mut budget = AllocBudget::unlimited();
    let root_budget = Budget {
        cost: 20,
        cpu: 30,
        traffic: Traffic {
            io_bytes: 1000,
            io_ops: 20,
            network_bytes: 500,
            audit_bytes: 250,
        },
        memory_guarantee: 20,
        memory_limit: 20,
        priority_ceiling: 4,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root_budget, true, 4096, &mut budget)
        .map_err(|e| format!("root init failed: {e:?}"))?;

    // Carve child 1 (with user grace = 2 CPU) and sibling 2.
    let child_budget = Budget {
        cost: 6,
        cpu: 10,
        traffic: Traffic {
            io_bytes: 200,
            io_ops: 4,
            network_bytes: 100,
            audit_bytes: 50,
        },
        memory_guarantee: 6,
        memory_limit: 10,
        priority_ceiling: 9, // capped to parent's 4
        deadline: 80,
    };
    let c1 = match rt.step(RegionOp::CarveWithGrace(0, child_budget, 2), &mut budget) {
        Ok(RegionReply::Child(id)) => id,
        other => return Err(format!("carve c1 failed: {other:?}")),
    };
    if rt.accounts()[c1].grant.priority_ceiling != 4 {
        return Err("priority ceiling was not capped by meet".into());
    }
    let c2 = match rt.step(RegionOp::CarveBudget(0, child_budget), &mut budget) {
        Ok(RegionReply::Child(id)) => id,
        other => return Err(format!("carve c2 failed: {other:?}")),
    };

    // Member of c1 enters guest scope in c2, spends guest CPU + traffic, queues service turn, then exits while holding permit!
    let gid = match rt.step(
        RegionOp::EnterGuest {
            home: c1,
            region: c2,
        },
        &mut budget,
    ) {
        Ok(RegionReply::Entered(g)) => g,
        other => return Err(format!("enter guest failed: {other:?}")),
    };
    rt.step(RegionOp::SpendGuestCpu(gid, 1), &mut budget)
        .map_err(|e| format!("spend guest cpu failed: {e:?}"))?;
    let svc_ticket = match rt.step(RegionOp::QueueService(Payer::Guest(gid)), &mut budget) {
        Ok(RegionReply::Queued(t)) => t,
        other => return Err(format!("queue service failed: {other:?}")),
    };
    rt.step(RegionOp::LeaveGuest(gid), &mut budget)
        .map_err(|e| format!("leave guest failed: {e:?}"))?;

    // Reserve a permit in c1, cancel c1, drain until tick 50, spend 1 grace unit, then exit holding permit -> ObligationLeaked!
    let permit = match rt.step(RegionOp::Reserve(c1, 2), &mut budget) {
        Ok(RegionReply::Permit(t)) => t,
        other => return Err(format!("reserve failed: {other:?}")),
    };
    rt.step(RegionOp::Cancel(c1), &mut budget)
        .map_err(|e| format!("cancel c1 failed: {e:?}"))?;
    rt.step(RegionOp::DrainUntil(c1, 50), &mut budget)
        .map_err(|e| format!("drain until failed: {e:?}"))?;
    rt.step(RegionOp::SpendCleanup(c1, 1), &mut budget)
        .map_err(|e| format!("spend cleanup failed: {e:?}"))?;
    let exit_reply = rt
        .step(RegionOp::ExitMember(c1), &mut budget)
        .map_err(|e| format!("exit member failed: {e:?}"))?;
    if exit_reply != (RegionReply::Exited { leaked: 1 }) {
        return Err(format!("expected 1 leak on exit, got {exit_reply:?}"));
    }
    if rt.leak_faults().len() != 1 || rt.leak_faults()[0].ticket != permit {
        return Err(format!("leak fault missing: {:?}", rt.leak_faults()));
    }
    if rt.obligations()[permit].decision != ObligationDecision::Leaked {
        return Err("permit not marked Leaked".into());
    }

    // Complete c1 close and verify resurrection refusal!
    rt.step(RegionOp::Finalize(c1), &mut budget)
        .map_err(|e| format!("finalize c1 failed: {e:?}"))?;
    rt.step(RegionOp::Close(c1), &mut budget)
        .map_err(|e| format!("close c1 failed: {e:?}"))?;
    if rt.step(RegionOp::Spend(c1, 1), &mut budget) != Err(RegionError::Closing)
        || rt.step(RegionOp::Carve(c1, 1), &mut budget) != Err(RegionError::Closing)
        || rt.step(RegionOp::Drain(c1), &mut budget) != Err(RegionError::WrongPhase)
    {
        return Err("closed region permitted resurrection".into());
    }

    // Retire queued service turn on c2, then advance clock to 80 -> deadline cancels c2 automatically!
    rt.step(RegionOp::FinishService(svc_ticket), &mut budget)
        .map_err(|e| format!("finish service failed: {e:?}"))?;
    rt.step(RegionOp::AdvanceTo(80), &mut budget)
        .map_err(|e| format!("advance_to(80) failed: {e:?}"))?;
    if rt.accounts()[c2].phase != RegionPhase::Closing
        || rt.accounts()[c2].first_cancel != Some(CancelKind::Deadline)
    {
        return Err("deadline did not cancel c2".into());
    }
    // DrainUntil past deadline latches Expired -> Finalize returns ForcedFinalizationRequired!
    rt.step(RegionOp::DrainUntil(c2, 80), &mut budget)
        .map_err(|e| format!("drain c2 failed: {e:?}"))?;
    if rt.accounts()[c2].cleanup != CleanupState::Expired
        || rt.step(RegionOp::Finalize(c2), &mut budget)
            != Err(RegionError::ForcedFinalizationRequired)
    {
        return Err("expired drain did not require forced finalization".into());
    }

    rt.verify_invariants()
        .map_err(|v| format!("final invariant check failed: {v:?}"))?;

    println!(
        "{{\"check\":\"scenario\",\"status\":\"passed\",\"obligation_leaks_recorded\":{},\"c1_closed_tombstone\":true,\"resurrection_refused\":true,\"c2_forced_finalization_required\":true}}",
        rt.leak_faults().len()
    );
    Ok(())
}

/// Exact 120-order permutation matrix for one permit with metered grace (`docs/spec/nucleus-objects.md` §LAB.10).
/// Expected exact split: 24 commits + 34 aborts (24 before cancel + 10 during drain) + 15 leaks + 47 cutoff wins = 120!
fn cmd_permit_matrix() -> Result<(), String> {
    let mut perms = Vec::new();
    // Cancel < DrainUntil < ExitMember stay ordered; interleave Commit, Abort, AdvanceTo(10):
    // 6 operations with 3 fixed in relative order => 6! / 3! = 120 orders.
    fn gen_orders(ordered_pos: usize, rem_mask: u8, cur: &mut Vec<u8>, out: &mut Vec<Vec<u8>>) {
        if ordered_pos == 3 && rem_mask == 0 {
            out.push(cur.clone());
            return;
        }
        if ordered_pos < 3 {
            cur.push(ordered_pos as u8);
            gen_orders(ordered_pos + 1, rem_mask, cur, out);
            cur.pop();
        }
        for bit in 0..3u8 {
            if (rem_mask & (1 << bit)) != 0 {
                cur.push(3 + bit);
                gen_orders(ordered_pos, rem_mask & !(1 << bit), cur, out);
                cur.pop();
            }
        }
    }
    let mut scratch = Vec::with_capacity(6);
    gen_orders(0, 0b111, &mut scratch, &mut perms);
    if perms.len() != 120 {
        return Err(format!("expected 120 permutations, got {}", perms.len()));
    }

    let mut commits = 0usize;
    let mut aborts = 0usize;
    let mut leaks = 0usize;
    let mut still_reserved = 0usize;

    for order in &perms {
        let mut budget = AllocBudget::unlimited();
        let root_b = Budget {
            cost: 12,
            cpu: 10,
            traffic: Traffic::ZERO,
            memory_guarantee: 0,
            memory_limit: u64::MAX,
            priority_ceiling: 8,
            deadline: 100,
        };
        let mut rt = RegionRuntime::with_budget(root_b, false, 4096, &mut budget)
            .map_err(|e| format!("init failed: {e:?}"))?;
        let child_b = Budget {
            cost: 5,
            cpu: 4,
            traffic: Traffic::ZERO,
            memory_guarantee: 0,
            memory_limit: u64::MAX,
            priority_ceiling: 8,
            deadline: 100,
        };
        let c = match rt.step(RegionOp::CarveWithGrace(0, child_b, 2), &mut budget) {
            Ok(RegionReply::Child(id)) => id,
            other => return Err(format!("carve failed: {other:?}")),
        };
        let t = match rt.step(RegionOp::Reserve(c, 1), &mut budget) {
            Ok(RegionReply::Permit(tid)) => tid,
            other => return Err(format!("reserve failed: {other:?}")),
        };
        for &code in order {
            let op = match code {
                0 => RegionOp::Cancel(c),
                1 => RegionOp::DrainUntil(c, 10),
                2 => RegionOp::ExitMember(c),
                3 => RegionOp::Commit(t),
                4 => RegionOp::Abort(t),
                5 => RegionOp::AdvanceTo(10),
                _ => unreachable!(),
            };
            let _ = rt.step(op, &mut budget);
            rt.verify_invariants()
                .map_err(|v| format!("matrix invariant violation: {v:?}"))?;
        }
        match rt.obligations()[t].decision {
            ObligationDecision::Committed => commits += 1,
            ObligationDecision::Aborted => aborts += 1,
            ObligationDecision::Leaked => leaks += 1,
            ObligationDecision::Reserved => still_reserved += 1,
            ObligationDecision::Retired => {
                return Err("unexpected Retired on SemaphorePermit".into());
            }
        }
    }

    if commits != 24 || aborts != 34 || leaks != 15 || still_reserved != 47 {
        return Err(format!(
            "120-order matrix mismatch: commits={commits} aborts={aborts} leaks={leaks} reserved={still_reserved} (expected 24/34/15/47)"
        ));
    }
    println!(
        "{{\"check\":\"permit-matrix\",\"status\":\"passed\",\"orders\":120,\"commits\":{commits},\"aborts\":{aborts},\"leaks\":{leaks},\"cutoff_reserved\":{still_reserved}}}"
    );
    Ok(())
}

fn cmd_nuc13(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    let mut mgr = CxManager::try_new(7);
    let alice = mgr
        .create_principal(PrincipalKind::Agent, 1001, 0xA11C, None, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;
    let svc = mgr
        .create_principal(PrincipalKind::Service, 2001, 0x5E7C, None, &mut alloc)
        .map_err(|e| format!("{e:?}"))?;
    let root_cx = mgr
        .create_root_cx(
            alice,
            0xDEAD_BEEF_CAFE_0001u128,
            10,
            ROOT_REGION,
            500,
            5,
            100,
            1000,
            LabelSet::new(2, 8, 0x01, 1),
            EffectMask::TIME.union(EffectMask::IO),
            EnforcementMode::Strict,
            &mut alloc,
        )
        .map_err(|e| format!("{e:?}"))?;

    match case_id {
        "fos-7lj5-strict-widening-refused" => {
            let req = DeriveRequest {
                child_region: 1,
                effects: EffectMask::ALL, // broader than TIME|IO!
                deadline: 900,            // later than 500!
                priority: 9,              // higher than 5!
                budget_cost: 200,
                budget_cpu: 2000,
                extra_labels: LabelSet::new(1, 10, 0, 1),
                mode: EnforcementMode::Hardened,
            };
            let refused =
                mgr.derive_strict(root_cx, &req, &mut alloc) == Err(CxError::WideningRefused);
            let clamped_id = mgr
                .derive_clamped(root_cx, &req, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let parent_w = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            let child_w = mgr.project_wire(clamped_id).map_err(|e| format!("{e:?}"))?;
            let ref_lim = reference_derive_limits(&parent_w, &req);
            let matches_ref = child_w.effects == ref_lim.effects
                && child_w.deadline == ref_lim.deadline
                && child_w.priority == ref_lim.priority
                && child_w.budget_cost == ref_lim.budget_cost
                && child_w.budget_cpu == ref_lim.budget_cpu
                && child_w.labels == ref_lim.labels
                && child_w.mode == ref_lim.mode;
            if !refused || !matches_ref {
                return Err(format!(
                    "widening/clamp mismatch: refused={refused} matches_ref={matches_ref}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"widening_refused\":true,\"matches_reference\":true}}"
            );
            Ok(())
        }
        "fos-7lj5-property-1000-derived-never-exceeds-parent" => {
            let parent_w = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            let mut seed: u64 = 0x517C_C1B7_2722_0A95;
            for _ in 0..1000 {
                seed = seed
                    .wrapping_mul(6364136223846793005)
                    .wrapping_add(1442695040888963407);
                let req = DeriveRequest {
                    child_region: 1,
                    effects: EffectMask((seed as u32) & 0x1F),
                    deadline: (seed >> 8) % 1200,
                    priority: ((seed >> 20) % 16) as u8,
                    budget_cost: (seed >> 24) % 250,
                    budget_cpu: (seed >> 32) % 2500,
                    extra_labels: LabelSet::new(
                        ((seed >> 40) % 8) as u16,
                        ((seed >> 44) % 12) as u16,
                        ((seed >> 48) as u32) & 0xFF,
                        2,
                    ),
                    mode: if (seed & 1) == 0 {
                        EnforcementMode::Strict
                    } else {
                        EnforcementMode::Hardened
                    },
                };
                let cid = mgr
                    .derive_clamped(root_cx, &req, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let cw = mgr.project_wire(cid).map_err(|e| format!("{e:?}"))?;
                let rf = reference_derive_limits(&parent_w, &req);
                if cw.effects != rf.effects
                    || cw.deadline != rf.deadline
                    || cw.priority != rf.priority
                    || cw.budget_cost != rf.budget_cost
                    || cw.budget_cpu != rf.budget_cpu
                    || cw.labels != rf.labels
                    || cw.mode != rf.mode
                    || !parent_w.effects.contains(cw.effects)
                    || cw.deadline > parent_w.deadline
                    || cw.priority > parent_w.priority
                    || cw.budget_cost > parent_w.budget_cost
                    || cw.budget_cpu > parent_w.budget_cpu
                    || !cw.labels.dominates(parent_w.labels)
                {
                    return Err(format!("property violation at seed {seed}"));
                }
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"iterations\":1000}}"
            );
            Ok(())
        }
        "fos-7lj5-delegation-adoption-guest-and-caller-budget" => {
            let tok = mgr
                .mint_delegation(root_cx, svc, 42, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let adopted = mgr
                .cx_adopt(tok, svc, 2, LabelSet::new(1, 9, 0x02, 2), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            // Double adoption MUST fail!
            let double_rejected = mgr.cx_adopt(tok, svc, 2, LabelSet::default(), &mut alloc)
                == Err(CxError::TokenAlreadyConsumed);
            // Parked adopted Cx does NOT count as active guest yet!
            let parked_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.cx_enter(0, adopted, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let active_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.charge_current(0, 15, 250, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (rem_cost, rem_cpu) = mgr
                .remaining_budget(root_cx)
                .map_err(|e| format!("{e:?}"))?;
            let _ = mgr.cx_exit(0).map_err(|e| format!("{e:?}"))?;
            let exited_guests = mgr.region_guest_count(ROOT_REGION);
            mgr.end_call_adoption(42);
            let post_end_rejected = mgr.cx_enter(0, adopted, &mut alloc) == Err(CxError::CxRevoked);
            let summary = mgr
                .verify_attribution_completeness()
                .map_err(|e| format!("{e:?}"))?;
            mgr.verify_zero_active_guests()
                .map_err(|e| format!("{e:?}"))?;
            if !double_rejected
                || parked_guests != 0
                || active_guests != 1
                || exited_guests != 0
                || rem_cost != 85
                || rem_cpu != 750
                || !post_end_rejected
                || summary.attributed_cost != 15
                || summary.attributed_cpu != 250
            {
                return Err("delegation accounting mismatch".into());
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-7lj5\",\"case\":\"{case_id}\",\"caller_remaining_cost\":{rem_cost},\"caller_remaining_cpu\":{rem_cpu},\"active_guests\":{active_guests},\"exited_guests\":{exited_guests}}}"
            );
            Ok(())
        }
        "fos-mowf-stale-principal-slot-reuse-fenced" => {
            let wire = mgr.send_one_way(root_cx).map_err(|e| format!("{e:?}"))?;
            let encoded = wire.encode_bytes();
            let decoded = CxWire::decode_bytes(&encoded).map_err(|e| format!("{e:?}"))?;
            mgr.validate_wire_identity(&decoded)
                .map_err(|e| format!("{e:?}"))?;
            // Retire alice and reuse the exact same principal slot for mallory!
            mgr.retire_principal(alice).map_err(|e| format!("{e:?}"))?;
            let mallory = mgr
                .create_principal(PrincipalKind::Agent, 9999, 0xBAD, None, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if mallory.slot != alice.slot || mallory.generation <= alice.generation {
                return Err("expected slot reuse with bumped generation".into());
            }
            let stale_wire_rejected =
                mgr.validate_wire_identity(&decoded) == Err(CxError::StalePrincipalGeneration);
            // Forged wire claiming mallory's generation with alice's stable_id MUST fail!
            let mut forged = decoded;
            forged.principal_chain.entries[0].generation = mallory.generation;
            let forged_rejected =
                mgr.validate_wire_identity(&forged) == Err(CxError::ForgedWireIdentity);
            // Ambient CxWire NEVER confers authority!
            let ambient_rejected =
                mgr.adopt_from_wire_rejected(&decoded) == Err(CxError::WireConfersNoAuthority);
            if !stale_wire_rejected || !forged_rejected || !ambient_rejected {
                return Err(format!(
                    "fencing failed: stale={stale_wire_rejected} forged={forged_rejected} ambient={ambient_rejected}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mowf\",\"case\":\"{case_id}\",\"reused_slot\":{},\"new_gen\":{},\"stale_rejected\":true,\"forged_rejected\":true,\"ambient_rejected\":true}}",
                mallory.slot, mallory.generation
            );
            Ok(())
        }
        "fos-mowf-policy-epoch-and-unattributed-charge-oracle" => {
            let wire = mgr.project_wire(root_cx).map_err(|e| format!("{e:?}"))?;
            mgr.advance_policy_epoch(8);
            let epoch_fenced = mgr.validate_wire_identity(&wire)
                == Err(CxError::PolicyEpochMismatch)
                && mgr.mint_delegation(root_cx, svc, 99, &mut alloc)
                    == Err(CxError::PolicyEpochMismatch);
            // Seeded unattributed charge MUST trip FOS-INV-19 attribution oracle!
            mgr.inject_unattributed_charge_for_test(5, 50);
            let oracle_caught = matches!(
                mgr.verify_attribution_completeness(),
                Err(CxError::AttributionMismatch {
                    attributed_cost: 0,
                    total_cost: 5,
                    attributed_cpu: 0,
                    total_cpu: 50
                })
            );
            if !epoch_fenced || !oracle_caught || DEADLINE_NEVER != u64::MAX {
                return Err(format!(
                    "epoch/oracle control failed: epoch={epoch_fenced} oracle={oracle_caught}"
                ));
            }
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-mowf\",\"case\":\"{case_id}\",\"policy_epoch_fenced\":true,\"unattributed_charge_caught\":true}}"
            );
            Ok(())
        }
        other => Err(format!("unknown nuc13 case `{other}`")),
    }
}

fn default_dispatcher(unit_id: u64, cont: u64, grace: u64) -> SealedDispatcherProfile {
    SealedDispatcherProfile {
        adopt_on_receive: true,
        recovery_unit_id: unit_id,
        supervisor_continuation: cont,
        reserved_grace_cpu: grace,
        supervisory_grace_window: 1000,
    }
}

#[allow(clippy::too_many_arguments)]
fn thread_cfg(
    slot: u32,
    region: usize,
    cpu: u32,
    tag: u64,
    prio: u8,
    cost: u64,
    cpu_b: u64,
    dispatcher: Option<SealedDispatcherProfile>,
) -> ThreadConfig {
    ThreadConfig {
        principal: PrincipalRef {
            slot,
            generation: 1,
            stable_id: 1000 + u64::from(slot),
        },
        home_region: region,
        cpu_id: cpu,
        affinity_mask: 0xFF,
        security_tag: tag,
        smt_sibling_tag: Some(tag),
        team_id: 1,
        lease_epoch: 1,
        priority: prio,
        budget_cost: cost,
        budget_cpu: cpu_b,
        label: LabelSet::new(1, 8, 0, 1),
        dispatcher,
    }
}

fn cmd_nuc07(case_id: &str) -> Result<(), String> {
    let mut alloc = AllocBudget::unlimited();
    match case_id {
        "fos-s2ye-atomic-nontransferable-handle-rejection" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 5, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(1, 2, 0, 10, 2, 100, 1000, Some(default_dispatcher(1, 0xA000, 50))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let valid_h = ipc
                .insert_handle(
                    client,
                    ObjectKind::File,
                    Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
                    LabelSet::new(1, 8, 0, 1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            // Lease objects are non-transferable by ObjectKind AND lack Rights::TRANSFER!
            let nontransferable_h = ipc
                .insert_handle(
                    client,
                    ObjectKind::Lease,
                    Rights::READ,
                    LabelSet::new(1, 8, 0, 1),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;

            let before_valid = ipc.inspect_handle(client, valid_h).map_err(|e| format!("{e:?}"))?;
            let before_nt = ipc
                .inspect_handle(client, nontransferable_h)
                .map_err(|e| format!("{e:?}"))?;

            let send_err = ipc.channel_send_one_way(
                None,
                c_ep,
                b"must-not-deliver",
                &[
                    HandleTransferItem {
                        handle: valid_h,
                        requested_rights: Rights::READ,
                    },
                    HandleTransferItem {
                        handle: nontransferable_h,
                        requested_rights: Rights::READ,
                    },
                ],
                &mut alloc,
            );
            if send_err != Err(ChannelError::HandleNotTransferable) {
                return Err(format!("expected HandleNotTransferable, got {send_err:?}"));
            }
            // BOTH handles must remain completely intact at original generations, and NO payload delivered!
            let after_valid = ipc.inspect_handle(client, valid_h).map_err(|e| format!("{e:?}"))?;
            let after_nt = ipc
                .inspect_handle(client, nontransferable_h)
                .map_err(|e| format!("{e:?}"))?;
            let recv_empty = ipc.channel_receive(s_ep, &mut alloc).map_err(|e| format!("{e:?}"))?;
            if after_valid != before_valid || after_nt != before_nt || recv_empty.is_some() {
                return Err("failed atomic rollback on nontransferable handle".into());
            }

            // Passing control: attenuated valid transfer via SendPermit succeeds; one-way cannot be adopted!
            let permit = ipc
                .reserve_send_permit(c_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let seq = ipc
                .channel_send_one_way(
                    Some(permit),
                    c_ep,
                    b"ok-payload",
                    &[HandleTransferItem {
                        handle: valid_h,
                        requested_rights: Rights::READ,
                    }],
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if ipc.inspect_handle(client, valid_h) != Err(ChannelError::StaleHandle) {
                return Err("sender handle still live after move".into());
            }
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("expected delivered message")?;
            if msg.payload.as_slice() != b"ok-payload" || msg.handles.len() != 1 {
                return Err("delivered message mismatch".into());
            }
            let rx_slot = ipc
                .inspect_handle(server, msg.handles.as_slice()[0])
                .map_err(|e| format!("{e:?}"))?;
            if rx_slot.rights != Rights::READ {
                return Err("transferred handle rights not attenuated".into());
            }
            if ipc.adopt_received_message(server, &msg, &mut alloc)
                != Err(ChannelError::OneWayCannotAdopt)
            {
                return Err("one-way message unexpectedly allowed adoption".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-s2ye\",\"case\":\"{case_id}\",\"seq\":{seq},\"atomic_rollback\":true,\"one_way_adopt_refused\":true}}"
            );
            Ok(())
        }
        "fos-wwtn-peer-close-single-result-and-late-token-rejected" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 6, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(1, 2, 0, 10, 2, 100, 1000, Some(default_dispatcher(1, 0xB000, 50))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let helper = ipc
                .spawn_thread(
                    thread_cfg(2, 2, 1, 10, 2, 100, 1000, Some(default_dispatcher(2, 0xB100, 50))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Scenario A: Peer closes before reply commit -> single PEER_CLOSED result, late token fails!
            let (call_id, _) = ipc
                .channel_call(c_ep, b"req1", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req1")?;
            let tok = msg.reply_token.ok_or("missing reply token")?;
            let settled = ipc
                .close_endpoint(s_ep, false)
                .map_err(|e| format!("{e:?}"))?;
            if settled != 1
                || ipc.call_terminal(call_id).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::PeerClosed)
                || ipc.call_decision_count(call_id).map_err(|e| format!("{e:?}"))? != 1
            {
                return Err("expected single PeerClosed decision".into());
            }
            let late = ipc.channel_reply(server, tok, b"late", &[], &mut alloc);
            if late != Err(ChannelError::StaleToken) {
                return Err(format!("expected StaleToken on late reply, got {late:?}"));
            }
            // Dropping a retired token is NOT a leak!
            let leaked_retired = ipc
                .drop_reply_token(server, tok, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if leaked_retired || !ipc.leaks().is_empty() {
                return Err("retired token drop falsely recorded as leak".into());
            }

            // Scenario B: Call-only timeout AFTER adoption & reply token transfer leaves 0 guests,
            // stops caller charges, and rejects transferred late reply with StaleToken!
            let (c_ep2, s_ep2) = ipc
                .create_channel(client, server, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server, ReceiveScope::Endpoint(s_ep2))
                .map_err(|e| format!("{e:?}"))?;
            let (call2, path2) = ipc
                .channel_call(c_ep2, b"req2", &[], 100, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act2 = match path2 {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected DirectSwitch, got {other:?}")),
            };
            let msg2 = ipc
                .channel_receive(s_ep2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req2")?;
            let tok2 = msg2.reply_token.ok_or("missing tok2")?;
            let xfer_tok = ipc
                .transfer_reply_token(server, helper, tok2)
                .map_err(|e| format!("{e:?}"))?;
            // Charge donor before timeout succeeds!
            let payer = ipc
                .charge_work(server, 4, 40, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if payer != client || ipc.region_guest_count(1) != 1 {
                return Err("expected active adopted guest charging client".into());
            }
            // Call-only timeout while BOTH regions stay open!
            let timed_out = ipc.advance_clock(100);
            if timed_out != 1
                || ipc.call_terminal(call2).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || ipc.region_guest_count(1) != 0
            {
                return Err("call-only timeout did not fence guest & settle TimedOut".into());
            }
            // Transferred token late reply & post-timeout charge MUST fail!
            let xfer_late = ipc.channel_reply(helper, xfer_tok, b"late2", &[], &mut alloc);
            let post_charge = ipc.charge_work(server, 1, 10, &mut alloc);
            if xfer_late != Err(ChannelError::StaleToken)
                || post_charge != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err(format!(
                    "expected StaleToken & fenced post-charge: late={xfer_late:?} charge={post_charge:?}"
                ));
            }
            let _ = ipc
                .cx_exit_finish(server, act2)
                .map_err(|e| format!("{e:?}"))?;

            // Scenario C: Call-only timeout BEFORE adoption (while queued, both regions open):
            // later receive + adopt and late reply MUST fail with StaleToken, 0 guests!
            let (call3, _) = ipc
                .channel_call(c_ep2, b"req3-pre-adopt", &[], 150, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let timed_out_pre = ipc.advance_clock(150);
            let msg3 = ipc
                .channel_receive(s_ep2, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing req3")?;
            let adopt_after_to = ipc.adopt_received_message(server, &msg3, &mut alloc);
            let reply_after_to = ipc.channel_reply(
                server,
                msg3.reply_token.ok_or("tok3")?,
                b"late3",
                &[],
                &mut alloc,
            );
            if timed_out_pre != 1
                || ipc.call_terminal(call3).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || adopt_after_to != Err(ChannelError::StaleToken)
                || reply_after_to != Err(ChannelError::StaleToken)
                || ipc.region_guest_count(1) != 0
            {
                return Err("pre-adoption timeout did not fence adoption & late reply".into());
            }

            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-wwtn\",\"case\":\"{case_id}\",\"peer_closed_single_decision\":true,\"transferred_late_rejected\":true,\"post_timeout_guests\":0}}"
            );
            Ok(())
        }
        "fos-qf1j-incompatible-tag-declines-direct-switch-and-donor-charging" => {
            let mut ipc = IpcRuntime::new(1);
            // Same CPU (0), DIFFERENT security tags (10 vs 20)!
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 7, 200, 2000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server_diff_tag = ipc
                .spawn_thread(
                    thread_cfg(1, 2, 0, 20, 2, 200, 2000, Some(default_dispatcher(1, 0xC000, 50))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server_diff_tag, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server_diff_tag, ReceiveScope::Endpoint(s_ep))
                .map_err(|e| format!("{e:?}"))?;

            let (call_id, path) = ipc
                .channel_call(c_ep, b"cross-tag", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if path
                != (DispatchPath::QueuedFallback {
                    caller: client,
                    reason: DirectSwitchDecline::IncompatibleSecurityTag,
                })
            {
                return Err(format!(
                    "expected QueuedFallback(IncompatibleSecurityTag), got {path:?}"
                ));
            }
            // Later explicit receive & adoption charges DONOR (client), NOT server!
            let msg = ipc
                .channel_receive(s_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing queued msg")?;
            let _act = ipc
                .adopt_received_message(server_diff_tag, &msg, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let payer = ipc
                .charge_work(server_diff_tag, 12, 120, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let client_b = ipc.thread_budget(client).map_err(|e| format!("{e:?}"))?;
            let server_b = ipc
                .thread_budget(server_diff_tag)
                .map_err(|e| format!("{e:?}"))?;
            if payer != client || client_b != (188, 1880) || server_b != (200, 2000) {
                return Err(format!(
                    "donor charging mismatch: payer={payer:?} client={client_b:?} server={server_b:?}"
                ));
            }
            let rtok = msg.reply_token.ok_or("missing reply token")?;
            ipc.channel_reply(server_diff_tag, rtok, b"done", &[], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let _ = call_id;

            // Matching security tag + bound port + consecutive `channel_reply_and_receive` loop -> 100% DirectSwitch (`PL-ipc`)!
            let server_same_tag = ipc
                .spawn_thread(
                    thread_cfg(2, 3, 0, 10, 2, 200, 2000, Some(default_dispatcher(2, 0xC100, 50))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let (c_fast, s_fast) = ipc
                .create_channel(client, server_same_tag, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let port = PortKey(77);
            ipc.bind_endpoint_to_port(s_fast, port)
                .map_err(|e| format!("{e:?}"))?;
            // Bare port_wait MUST decline direct switch!
            ipc.park_receive(server_same_tag, ReceiveScope::BarePortWait(port))
                .map_err(|e| format!("{e:?}"))?;
            let (_cb, bare_path) = ipc
                .channel_call(c_fast, b"bare", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if bare_path
                != (DispatchPath::QueuedFallback {
                    caller: client,
                    reason: DirectSwitchDecline::BarePortWaitOnly,
                })
            {
                return Err(format!("expected BarePortWaitOnly, got {bare_path:?}"));
            }
            let bare_msg = ipc
                .channel_receive(s_fast, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing bare msg")?;
            ipc.channel_reply(
                server_same_tag,
                bare_msg.reply_token.ok_or("tok")?,
                b"ok",
                &[],
                &mut alloc,
            )
            .map_err(|e| format!("{e:?}"))?;

            // PL-ipc: 32 consecutive calls via `channel_reply_and_receive` on bound port = 100% DirectSwitch!
            let pl = ipc
                .run_pl_ipc_direct_switch_loop(
                    c_fast,
                    s_fast,
                    server_same_tag,
                    ReceiveScope::Port(port),
                    32,
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            if pl.calls_completed != 32 || pl.direct_switches != 32 || pl.queued_fallbacks != 0 {
                return Err(format!("PL-ipc missed direct switch path: {pl:?}"));
            }

            // DEC-53 shared ring upgrade: refused unless BOTH manifests name peer; once active, non-transferable!
            let bad_req = SharedRingUpgradeRequest {
                schema_hash: 0x5151,
                max_messages: 64,
                max_bytes: 4096,
                pairing_nonce: 9001,
                mode: SharedRingMode::Ordinary,
                peer_named_in_manifest: false,
                admitted_explicit_multi_level: false,
            };
            if ipc.ring_channel_upgrade(c_fast, bad_req) != Err(ChannelError::ManifestPeerDenied) {
                return Err("shared ring allowed unnamed peer".into());
            }
            let ok_req = SharedRingUpgradeRequest {
                peer_named_in_manifest: true,
                ..bad_req
            };
            let first = ipc
                .ring_channel_upgrade(c_fast, ok_req)
                .map_err(|e| format!("{e:?}"))?;
            let second = ipc
                .ring_channel_upgrade(s_fast, ok_req)
                .map_err(|e| format!("{e:?}"))?;
            if first
                || !second
                || ipc.transfer_endpoint(c_fast) != Err(ChannelError::SharedRingNonTransferable)
            {
                return Err("DEC-53 shared ring handshake/non-transferable rule failed".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-qf1j\",\"case\":\"{case_id}\",\"incompatible_tag_declined\":true,\"donor_charged\":true,\"pl_ipc_direct_switches\":{},\"pl_ipc_pct\":{},\"dec53_enforced\":true}}",
                pl.direct_switches, pl.direct_switch_pct
            );
            Ok(())
        }
        "fos-hh7k-suspend-cancel-resume-refused-no-home-fallback" => {
            let mut ipc = IpcRuntime::new(1);
            let client = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 6, 100, 1000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server = ipc
                .spawn_thread(
                    thread_cfg(1, 2, 0, 10, 2, 100, 1000, Some(default_dispatcher(1, 0xD000, 20))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            ipc.register_private_release_key(server, 0xCAFE_1234, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (c_ep, s_ep) = ipc
                .create_channel(client, server, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            ipc.park_receive(server, ReceiveScope::Endpoint(s_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (call_id, path) = ipc
                .channel_call(c_ep, b"async-poll", &[], 500, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act = match path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected DirectSwitch, got {other:?}")),
            };
            // Suspension inside unregistered critical section MUST be refused!
            ipc.set_critical_section(act, true)
                .map_err(|e| format!("{e:?}"))?;
            if ipc.cx_exit_suspend(server, act) != Err(ChannelError::SuspensionInCriticalSection) {
                return Err("allowed suspension inside critical section".into());
            }
            ipc.set_critical_section(act, false)
                .map_err(|e| format!("{e:?}"))?;
            // Clean suspend -> 0 active guests while parked!
            let _cont = ipc
                .cx_exit_suspend(server, act)
                .map_err(|e| format!("{e:?}"))?;
            if ipc.region_guest_count(1) != 0 {
                return Err("suspended activation still counted as guest".into());
            }
            // Cancel caller while server activation is parked!
            let won = ipc
                .cancel_call(call_id, CancelKind::User)
                .map_err(|e| format!("{e:?}"))?;
            if !won {
                return Err("cancel did not win pending call".into());
            }
            // Worker tries to resume stale activation -> MUST fail with ActivationFenced, NOT fall back to home privileges!
            if ipc.cx_enter_activation(server, act, &mut alloc)
                != Err(ChannelError::ActivationFenced)
            {
                return Err("stale activation resume was not refused".into());
            }
            // Route cleanup strictly through fenced tombstone continuation!
            let (tomb_id, fenced_cont) = ipc
                .enter_fenced_cleanup(server, act.index, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if fenced_cont != 0xD000 {
                return Err("wrong fenced continuation".into());
            }
            // Under tombstone: ordinary send & donor charge are DENIED; registered private mutex release SUCCEEDS on server grace!
            let send_under_tomb = ipc.channel_send_one_way(None, s_ep, b"escape", &[], &mut alloc);
            let charge_under_tomb = ipc.charge_work(server, 1, 10, &mut alloc);
            if send_under_tomb != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || charge_under_tomb != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err(format!(
                    "tombstone leaked ordinary ops: send={send_under_tomb:?} charge={charge_under_tomb:?}"
                ));
            }
            // Unregistered release key refused; registered private mutex key succeeds!
            if ipc.tombstone_private_release(server, act.index, 0xBAD, 5)
                != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err("unregistered release key allowed".into());
            }
            ipc.tombstone_private_release(server, act.index, 0xCAFE_1234, 5)
                .map_err(|e| format!("{e:?}"))?;
            let sup_cont = ipc
                .cx_exit_finish(server, tomb_id)
                .map_err(|e| format!("{e:?}"))?;
            if sup_cont != 0xD000 || ipc.region_guest_count(1) != 0 {
                return Err("fenced finish did not return cleanly to supervisor continuation".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-hh7k\",\"case\":\"{case_id}\",\"stale_resume_refused\":true,\"tombstone_send_denied\":true,\"private_release_ok\":true,\"supervisor_cont\":{sup_cont}}}"
            );
            Ok(())
        }
        "fos-bvo4-nested-outer-timeout-fences-inner-and-sibling-isolated" => {
            let mut ipc = IpcRuntime::new(1);
            let client_a = ipc
                .spawn_thread(thread_cfg(0, 1, 0, 10, 8, 500, 5000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let server_b = ipc
                .spawn_thread(
                    thread_cfg(1, 2, 0, 10, 3, 500, 5000, Some(default_dispatcher(1, 0xE000, 30))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let server_c = ipc
                .spawn_thread(
                    thread_cfg(2, 3, 0, 10, 2, 500, 5000, Some(default_dispatcher(2, 0xE100, 30))),
                    &mut alloc,
                )
                .map_err(|e| format!("{e:?}"))?;
            let sibling_d = ipc
                .spawn_thread(thread_cfg(3, 4, 0, 10, 5, 500, 5000, None), &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            let (a_ep, b_ep) = ipc
                .create_channel(client_a, server_b, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (b_to_c, c_ep) = ipc
                .create_channel(server_b, server_c, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let (d_ep, b_from_d) = ipc
                .create_channel(sibling_d, server_b, 8, 4096, 8, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;

            // Nested adoption chain: A -> B (deadline=200) -> C (deadline=900)!
            ipc.park_receive(server_b, ReceiveScope::Endpoint(b_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (outer_call, outer_path) = ipc
                .channel_call(a_ep, b"outer", &[], 200, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act_b = match outer_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected outer DirectSwitch, got {other:?}")),
            };
            let _msg_b = ipc
                .channel_receive(b_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing outer msg")?;

            ipc.park_receive(server_c, ReceiveScope::Endpoint(c_ep))
                .map_err(|e| format!("{e:?}"))?;
            let (inner_call, inner_path) = ipc
                .channel_call(b_to_c, b"inner", &[], 900, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let act_c = match inner_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected inner DirectSwitch, got {other:?}")),
            };
            let msg_c = ipc
                .channel_receive(c_ep, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing inner msg")?;
            let inner_tok = msg_c.reply_token.ok_or("missing inner token")?;

            // Nested work on C charges ROOT donor A along the adoption chain!
            let root_payer = ipc
                .charge_work(server_c, 7, 70, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            if root_payer != client_a
                || ipc.region_guest_count(1) != 1
                || ipc.region_guest_count(2) != 1
            {
                return Err("nested chain did not attribute to root donor A / count both guests".into());
            }

            // Outer call times out at t=200 -> fences BOTH act_b AND act_c, removes each guest ONCE,
            // settles inner_call with ParentCancelled, and stops ALL donor charges!
            let expired = ipc.advance_clock(200);
            if expired != 1
                || ipc.call_terminal(outer_call).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::TimedOut)
                || ipc.call_terminal(inner_call).map_err(|e| format!("{e:?}"))?
                    != Some(&CallTerminal::Cancelled(CancelKind::ParentCancelled))
                || ipc.region_guest_count(1) != 0
                || ipc.region_guest_count(2) != 0
            {
                return Err("outer timeout did not transitively fence inner activation & zero both guests".into());
            }
            // Late inner reply and late charges MUST fail closed!
            if ipc.channel_reply(server_c, inner_tok, b"late-inner", &[], &mut alloc)
                != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || ipc.charge_work(server_c, 1, 10, &mut alloc)
                    != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
                || ipc.charge_work(server_b, 1, 10, &mut alloc)
                    != Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
            {
                return Err("nested tombstone failed to fence late reply/charges".into());
            }
            let _ = ipc
                .cx_exit_finish(server_c, act_c)
                .map_err(|e| format!("{e:?}"))?;
            let _ = ipc
                .cx_exit_finish(server_b, act_b)
                .map_err(|e| format!("{e:?}"))?;

            // Multiplexed sibling D survives 10 suspensions + 100 zero-grace cancels on A with 0 collateral restarts!
            ipc.park_receive(server_b, ReceiveScope::Endpoint(b_from_d))
                .map_err(|e| format!("{e:?}"))?;
            let (sib_call, sib_path) = ipc
                .channel_call(d_ep, b"sibling-survives", &[], 5000, &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            let sib_act = match sib_path {
                DispatchPath::DirectSwitch { activation, .. } => activation,
                other => return Err(format!("expected sibling DirectSwitch, got {other:?}")),
            };
            let sib_msg = ipc
                .channel_receive(b_from_d, &mut alloc)
                .map_err(|e| format!("{e:?}"))?
                .ok_or("missing sibling msg")?;
            let sib_tok = sib_msg.reply_token.ok_or("missing sib tok")?;

            // Suspend sibling across 10 poll cycles while firing 100 zero-grace cancels from client A!
            let mut zero_grace_cancels = 0u32;
            for round in 0..10u32 {
                let _ = ipc
                    .cx_exit_suspend(server_b, sib_act)
                    .map_err(|e| format!("{e:?}"))?;
                for _ in 0..10 {
                    let (zc, _) = ipc
                        .channel_call(a_ep, b"cancel-me", &[], 5000, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?;
                    let zmsg = ipc
                        .channel_receive(b_ep, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?
                        .ok_or("missing zmsg")?;
                    let zact = ipc
                        .adopt_received_message(server_b, &zmsg, &mut alloc)
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = ipc
                        .cancel_call(zc, CancelKind::User)
                        .map_err(|e| format!("{e:?}"))?;
                    let _ = ipc
                        .cx_exit_finish(server_b, zact)
                        .map_err(|e| format!("{e:?}"))?;
                    zero_grace_cancels += 1;
                }
                let _ = ipc
                    .cx_enter_activation(server_b, sib_act, &mut alloc)
                    .map_err(|e| format!("{e:?}"))?;
                let _ = round;
            }
            ipc.channel_reply(server_b, sib_tok, b"sibling-ok", &[], &mut alloc)
                .map_err(|e| format!("{e:?}"))?;
            match ipc.call_terminal(sib_call).map_err(|e| format!("{e:?}"))? {
                Some(CallTerminal::Replied { payload, .. })
                    if payload.as_slice() == b"sibling-ok" => {}
                other => return Err(format!("sibling call did not complete cleanly: {other:?}")),
            }
            let restarts = ipc
                .thread_quarantined_restarts(server_b)
                .map_err(|e| format!("{e:?}"))?;
            if restarts != 0 || ipc.region_guest_count(1) != 0 || ipc.region_guest_count(4) != 0 {
                return Err("collateral restart or leaked guest during sibling stress".into());
            }
            ipc.verify_invariants().map_err(|e| format!("{e:?}"))?;
            println!(
                "{{\"status\":\"passed\",\"unit\":\"fos-bvo4\",\"case\":\"{case_id}\",\"outer_fenced_inner\":true,\"zero_grace_cancels\":{zero_grace_cancels},\"sibling_completed\":true,\"collateral_restarts\":{restarts},\"activation_phase_finished\":{}}}",
                matches!(
                    ipc.activation_phase(sib_act),
                    Err(ChannelError::ActivationFenced) | Ok(ActivationPhase::Finished)
                )
            );
            Ok(())
        }
        other => Err(format!("unknown nuc07 case `{other}`")),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("hand-worked") => cmd_hand_worked(),
        Some("scenario") => cmd_scenario(),
        Some("permit-matrix") => cmd_permit_matrix(),
        Some("nuc13") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc13(c),
            None => Err("usage: fos-nucleus-region nuc13 <case>".into()),
        },
        Some("nuc07") => match args.get(2).map(String::as_str) {
            Some(c) => cmd_nuc07(c),
            None => Err("usage: fos-nucleus-region nuc07 <case>".into()),
        },
        _ => Err("usage: fos-nucleus-region <hand-worked|scenario|permit-matrix|nuc13|nuc07>".into()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
