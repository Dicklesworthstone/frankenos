//! Runnable CLI harness for `NUC.02` (`fos-yvfi6`, `fos-vn5h`, `fos-wcev`).
#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{HandleValue, RegionPhase, Rights};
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
    let mut items = [0u8, 1, 2, 3, 4]; // 0=Cancel, 1=DrainUntil(10), 2=ExitMember, 3=Commit, 4=Abort... wait:
    // Wait: Cancel < DrainUntil < ExitMember stay ordered; interleave Commit, Abort, AdvanceTo(10)!
    // 6 operations with 3 fixed in relative order => 6! / 3! = 120 orders!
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
    let _ = &mut items;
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

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let res = match args.get(1).map(String::as_str) {
        Some("hand-worked") => cmd_hand_worked(),
        Some("scenario") => cmd_scenario(),
        Some("permit-matrix") => cmd_permit_matrix(),
        _ => Err("usage: fos-nucleus-region <hand-worked|scenario|permit-matrix>".into()),
    };
    match res {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{{\"status\":\"failed\",\"error\":{msg:?}}}");
            ExitCode::FAILURE
        }
    }
}
