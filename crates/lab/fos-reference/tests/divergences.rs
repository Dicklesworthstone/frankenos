//! Executable verification for all 8 plan §7.11 asupersync-to-Nucleus divergences
//! registered in `registries/divergences.toml` (`fos-c9pv9`, `LAB.11`, `DEC-03`).
//!
//! Every `#[test]` here maps 1:1 to a `[[divergence]]` row in `registries/divergences.toml`.
//! Verified strictly against `fos-reference` alone (no Nucleus imports — plan §29.3).
#![forbid(unsafe_code)]

use fos_reference::kernel_profile::{
    ContainmentResult, Cx, EffectMask, ForcedFinalizeRecord, IrqCx, IrqEvent, KernelProfile,
    MAX_SYNC_FINALIZER_UNITS, Outcome, TimesliceStep,
};
use fos_reference::{
    Budget, Cleanup, Decision, GuestId, Handle, Op, Payer, Phase, ROOT, Refusal, Reply, Rights,
    State, Traffic,
};

fn assert_k6_conservation(state: &State) {
    for (r, a) in state.accounts.iter().enumerate() {
        if a.phase == Phase::Closed {
            continue;
        }
        let mut child_cost = 0u64;
        let mut child_cpu = 0u64;
        let mut child_io_bytes = 0u64;
        let mut child_io_ops = 0u64;
        let mut child_net = 0u64;
        let mut child_audit = 0u64;
        for c in state
            .accounts
            .iter()
            .filter(|c| c.parent == Some(r) && c.phase != Phase::Closed)
        {
            child_cost += c.grant.cost;
            child_cpu += c.grant.cpu;
            child_io_bytes += c.grant.traffic.io_bytes;
            child_io_ops += c.grant.traffic.io_ops;
            child_net += c.grant.traffic.network_bytes;
            child_audit += c.grant.traffic.audit_bytes;
        }
        let held_cpu = a.cpu_free + a.cpu_grace.unwrap_or(0) + a.cpu_protected.unwrap_or(0);
        assert_eq!(
            a.grant.cost,
            a.free + a.escrow + a.spent + child_cost,
            "K6 cost mismatch in region {r}"
        );
        assert_eq!(
            a.grant.cpu,
            held_cpu + a.cpu_spent + child_cpu,
            "K6 cpu mismatch in region {r}"
        );
        assert_eq!(
            a.grant.traffic.io_bytes,
            a.traffic_free.io_bytes + a.traffic_spent.io_bytes + child_io_bytes,
            "K6 io_bytes mismatch in region {r}"
        );
        assert_eq!(
            a.grant.traffic.io_ops,
            a.traffic_free.io_ops + a.traffic_spent.io_ops + child_io_ops,
            "K6 io_ops mismatch in region {r}"
        );
        assert_eq!(
            a.grant.traffic.network_bytes,
            a.traffic_free.network_bytes + a.traffic_spent.network_bytes + child_net,
            "K6 network_bytes mismatch in region {r}"
        );
        assert_eq!(
            a.grant.traffic.audit_bytes,
            a.traffic_free.audit_bytes + a.traffic_spent.audit_bytes + child_audit,
            "K6 audit_bytes mismatch in region {r}"
        );
    }
}

fn unwrap_handle(reply: Result<Reply, Refusal>) -> Handle {
    match reply {
        Ok(Reply::Handle(h)) => h,
        other => panic!("expected Handle, got {other:?}"),
    }
}

/// DIV-ASY-01: Cancellation is cooperative only in asupersync; Nucleus adds forced finalization
/// at trap boundaries because unmodified Linux code never checkpoints (plan §7.11, §7.12, NUC.20).
#[test]
fn div_asy_01_forced_finalization_at_trap_boundaries() {
    let root = Budget {
        cost: 20,
        cpu: 24,
        traffic: Traffic {
            io_bytes: 100,
            io_ops: 10,
            network_bytes: 50,
            audit_bytes: 25,
        },
        memory_guarantee: 6,
        memory_limit: 8,
        priority_ceiling: 8,
        deadline: 100,
    };
    let mut kp = KernelProfile::with_funded_close(root).unwrap();
    let child_grant = Budget {
        cost: 8,
        cpu: 12,
        traffic: Traffic {
            io_bytes: 40,
            io_ops: 4,
            network_bytes: 20,
            audit_bytes: 10,
        },
        memory_guarantee: 3,
        memory_limit: 6,
        priority_ceiling: 6,
        deadline: 80,
    };
    assert_eq!(
        kp.step(Op::CarveWithGrace(ROOT, child_grant, 2)),
        Ok(Reply::Child(1))
    );
    assert_eq!(
        kp.step(Op::CarveBudget(
            ROOT,
            Budget {
                cost: 4,
                cpu: 4,
                ..Budget::cost(4)
            }
        )),
        Ok(Reply::Child(2))
    );
    let h = unwrap_handle(kp.step(Op::Create(1, 0xCAFE)));
    assert_eq!(kp.step(Op::Reserve(1, 3)), Ok(Reply::Permit(0)));
    assert_eq!(
        kp.step(Op::EnterGuest { home: 2, region: 1 }),
        Ok(Reply::Entered(GuestId(0)))
    );
    assert_eq!(
        kp.step(Op::QueueService(Payer::Member(1))),
        Ok(Reply::Queued(1))
    );

    // Forced finalization cannot bypass cooperative open/draining phases before expiry.
    let before = kp.state().clone();
    assert_eq!(kp.force_finalize_at_trap(1), Err(Refusal::WrongPhase));
    assert_eq!(*kp.state(), before);

    assert_eq!(kp.step(Op::Cancel(1)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::DrainUntil(1, 20)), Ok(Reply::Done));
    assert_eq!(kp.force_finalize_at_trap(1), Err(Refusal::WrongPhase));

    // Expire the cleanup cutoff without cooperative exit; normal Finalize demands forced path.
    assert_eq!(kp.step(Op::AdvanceTo(20)), Ok(Reply::Done));
    assert_eq!(kp.state().accounts[1].cleanup, Cleanup::Expired);
    assert_eq!(
        kp.step(Op::Finalize(1)),
        Err(Refusal::ForcedFinalizationRequired)
    );

    // A separately funded broker/scheduler turn still blocks forced finalization (B1, §7.5)
    // and leaves state untouched on refusal.
    let before_busy = kp.state().clone();
    assert_eq!(kp.force_finalize_at_trap(1), Err(Refusal::Busy));
    assert_eq!(*kp.state(), before_busy);

    // Once the scheduler finishes its turn, forced finalization at the trap boundary detaches
    // the guest (leaving region 2 alive under its own Cx), aborts the unsettled permit as
    // Leaked, revokes region 1's home object, closes region 1, and conserves every unit.
    assert_eq!(kp.step(Op::FinishService(1)), Ok(Reply::Done));
    let record = kp.force_finalize_at_trap(1).unwrap();
    assert_eq!(
        record,
        ForcedFinalizeRecord {
            region: 1,
            leaked_permits: 1,
            detached_guests: 1,
            at_tick: 20,
        }
    );
    assert_eq!(kp.forced_finalizations(), &[record]);
    assert_eq!(kp.state().accounts[1].phase, Phase::Closed);
    assert_eq!(kp.state().accounts[1].cpu_protected, Some(0));
    assert_eq!(kp.state().tickets[0].decision, Decision::Leaked);
    assert!(kp.state().objects[0].revoked);
    assert_eq!(kp.step(Op::Read(h)), Err(Refusal::Stale));
    // Guest's home region 2 survives under its own Cx and can spend again immediately.
    assert_eq!(kp.step(Op::Spend(2, 1)), Ok(Reply::Done));
    assert_k6_conservation(kp.state());
}

/// DIV-ASY-02: asupersync produces `Outcome::Panicked` via `catch_unwind` around each task;
/// Nucleus maps a user thread's fatal fault to `Panicked` for its region, and contains kernel
/// panics ONLY at the component boundary because a kernel cannot unwind arbitrary core state
/// (plan §7.11, §7.9, NUC.16).
#[test]
fn div_asy_02_user_fault_panics_region_and_kernel_panic_component_boundary() {
    let mut kp = KernelProfile::new(20);
    assert_eq!(kp.step(Op::Carve(ROOT, 6)), Ok(Reply::Child(1)));
    assert_eq!(kp.step(Op::Carve(1, 2)), Ok(Reply::Child(2)));
    assert_eq!(kp.step(Op::Carve(ROOT, 6)), Ok(Reply::Child(3)));
    assert_eq!(kp.step(Op::Carve(ROOT, 6)), Ok(Reply::Child(4)));

    // User thread fatal fault in region 1 marks region 1 Panicked and cancels its child subtree,
    // without touching sibling regions 3 or 4.
    assert_eq!(kp.fault_user_thread(ROOT), Err(Refusal::Denied));
    assert_eq!(kp.fault_user_thread(99), Err(Refusal::NoRegion));
    assert_eq!(kp.fault_user_thread(1), Ok(Outcome::Panicked));
    assert_eq!(kp.outcome(1), Ok(Outcome::Panicked));
    assert_eq!(kp.outcome(2), Ok(Outcome::Cancelled));
    assert_eq!(kp.outcome(3), Ok(Outcome::Ok));
    assert_eq!(kp.state().accounts[1].phase, Phase::Closing);
    assert_eq!(kp.state().accounts[2].phase, Phase::Closing);
    assert_eq!(kp.state().accounts[3].phase, Phase::Open);
    assert_eq!(kp.step(Op::Spend(3, 1)), Ok(Reply::Done));

    // Kernel panic at core_depth == 0 inside a confined component is contained to that component.
    assert_eq!(kp.register_component(700, 3), Ok(()));
    assert_eq!(kp.register_component(700, 4), Err(Refusal::Denied));
    assert_eq!(kp.register_component(701, ROOT), Err(Refusal::Denied));
    assert_eq!(kp.kernel_panic_at(Some(999)), Err(Refusal::NoRegion));
    assert!(!kp.core_faulted());
    assert_eq!(
        kp.kernel_panic_at(Some(700)),
        Ok(ContainmentResult::ComponentContained {
            region: 3,
            component_id: 700,
        })
    );
    assert_eq!(kp.outcome(3), Ok(Outcome::Panicked));
    assert_eq!(kp.state().accounts[3].phase, Phase::Closing);
    assert!(!kp.core_faulted());
    // Unrelated region 4 continues running normally after contained component panic.
    assert_eq!(kp.step(Op::Spend(4, 2)), Ok(Reply::Done));

    // Kernel panic at non-zero core depth CANNOT be contained (even with a component id):
    // emits CoreFaultCrashpack and latches core_faulted so further operations fail closed.
    assert_eq!(kp.register_component(702, 4), Ok(()));
    assert_eq!(kp.enter_core_section(), Ok(1));
    assert_eq!(
        kp.kernel_panic_at(Some(702)),
        Ok(ContainmentResult::CoreFaultCrashpack { core_depth: 1 })
    );
    assert!(kp.core_faulted());
    assert_eq!(kp.step(Op::Spend(4, 1)), Err(Refusal::Denied));

    // Panic in core kernel outside any component boundary at depth 0 also crashpacks.
    let mut core_only = KernelProfile::new(4);
    assert_eq!(
        core_only.kernel_panic_at(None),
        Ok(ContainmentResult::CoreFaultCrashpack { core_depth: 0 })
    );
    assert!(core_only.core_faulted());
}

/// DIV-ASY-03: asupersync's `Budget::meet` combines every field and takes max priority;
/// Nucleus `meet_attributes` covers deadline and priority ceiling only taking the **minimum**
/// ceiling, carves quantities with escrow separate, and priority donation across a call takes
/// the **maximum** priority (plan §7.11, §7.5, §8.1, NUC.02/03/07).
#[test]
fn div_asy_03_budget_meet_carve_escrow_and_priority_donation() {
    let parent_budget = Budget {
        cost: 20,
        cpu: 10,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(20)
    };
    let higher_child_req = Budget {
        cost: 7,
        cpu: 4,
        priority_ceiling: 9,
        deadline: 120,
        ..Budget::cost(7)
    };
    // meet_attributes covers deadline and ceiling ONLY and takes MINIMUM ceiling (not max!).
    assert_eq!(parent_budget.meet_attributes(higher_child_req), (4, 90));

    let mut kp = KernelProfile::with_budget(parent_budget).unwrap();
    // Child requests higher ceiling (9) and later deadline (120): clamped to parent's (4, 90).
    assert_eq!(
        kp.step(Op::CarveBudget(ROOT, higher_child_req)),
        Ok(Reply::Child(1))
    );
    let server_grant = Budget {
        cost: 6,
        cpu: 4,
        priority_ceiling: 2,
        deadline: 80,
        ..Budget::cost(6)
    };
    assert_eq!(
        kp.step(Op::CarveBudget(ROOT, server_grant)),
        Ok(Reply::Child(2))
    );
    // Low-priority caller region 3 (ceiling 1) to prove donation never lowers a server.
    let low_caller = Budget {
        cost: 2,
        cpu: 1,
        priority_ceiling: 1,
        deadline: 70,
        ..Budget::cost(2)
    };
    assert_eq!(
        kp.step(Op::CarveBudget(ROOT, low_caller)),
        Ok(Reply::Child(3))
    );

    assert_eq!(kp.state().accounts[1].grant.priority_ceiling, 4);
    assert_eq!(kp.state().accounts[1].grant.deadline, 90);
    // Quantities are carved rather than met: root has 20 - 7 - 6 - 2 = 5 free.
    assert_eq!(kp.state().accounts[ROOT].free, 5);
    // Escrow is a separate accounting term inside the carved region.
    assert_eq!(kp.step(Op::Reserve(1, 3)), Ok(Reply::Permit(0)));
    assert_eq!(
        (
            kp.state().accounts[1].free,
            kp.state().accounts[1].escrow,
            kp.state().accounts[1].spent
        ),
        (4, 3, 0)
    );
    assert_k6_conservation(kp.state());

    // Priority donation across a call takes MAXIMUM priority:
    // - low caller (1) -> server (2) keeps server at 2.
    let (low_call, eff_low) = kp.donate_priority(3, 2).unwrap();
    assert_eq!(eff_low, 2);
    // - high caller (4) -> server (2) boosts server to 4 (server never runs below caller).
    let (high_call, eff_high) = kp.donate_priority(1, 2).unwrap();
    assert_eq!(eff_high, 4);
    assert_eq!(kp.effective_priority(2), Ok(4));
    // Self-donation is refused without mutation.
    assert_eq!(kp.donate_priority(2, 2), Err(Refusal::Denied));
    // Ending high_call restores server to max(base=2, low_call=1) = 2; double-end is Stale.
    assert_eq!(kp.end_priority_donation(high_call), Ok(2));
    assert_eq!(kp.end_priority_donation(high_call), Err(Refusal::Stale));
    assert_eq!(kp.end_priority_donation(low_call), Ok(2));
    assert_eq!(kp.effective_priority(2), Ok(2));

    // Wave 10 regressions (DIV-ASY-03):
    // 1. Transitive chain 1 (prio 4) -> 2 (prio 2) -> 3 (prio 1): ending 1 -> 2 must immediately
    //    restore 3's effective priority to 2 (not leave 3 stuck at stale snapshot 4).
    let (call_1_2, eff_2) = kp.donate_priority(1, 2).expect("donate 1 -> 2");
    assert_eq!(eff_2, 4);
    let (call_2_3, eff_3) = kp.donate_priority(2, 3).expect("donate 2 -> 3");
    assert_eq!(eff_3, 4);
    // 2. Cyclic donations (2 -> 1 and 3 -> 1) must be refused without mutating state.
    assert_eq!(kp.donate_priority(2, 1), Err(Refusal::Denied));
    assert_eq!(kp.donate_priority(3, 1), Err(Refusal::Denied));
    assert_eq!(kp.effective_priority(3), Ok(4));
    // Ending upstream 1 -> 2 immediately drops both 2 and 3 to 2!
    assert_eq!(kp.end_priority_donation(call_1_2), Ok(2));
    assert_eq!(kp.effective_priority(3), Ok(2));
    // 3. Active outgoing caller (2 -> 3) must block Finalize(2) with Busy until ended.
    assert_eq!(kp.step(Op::Cancel(2)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::Drain(2)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::Finalize(2)), Err(Refusal::Busy));
    assert_eq!(kp.end_priority_donation(call_2_3), Ok(1));
    assert_eq!(kp.step(Op::Finalize(2)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::Close(2)), Ok(Reply::Done));

    // 4. Forced finalization of a caller with an active donation must drop the phantom boost on server.
    let mut kp_force = KernelProfile::with_funded_close(parent_budget).expect("funded");
    let g_hi = Budget {
        cost: 4,
        cpu: 4,
        priority_ceiling: 4,
        deadline: 90,
        ..Budget::cost(4)
    };
    let g_lo = Budget {
        cost: 4,
        cpu: 4,
        priority_ceiling: 1,
        deadline: 90,
        ..Budget::cost(4)
    };
    assert_eq!(
        kp_force.step(Op::CarveWithGrace(ROOT, g_hi, 1)),
        Ok(Reply::Child(1))
    );
    assert_eq!(
        kp_force.step(Op::CarveBudget(ROOT, g_lo)),
        Ok(Reply::Child(2))
    );
    let (_call, eff_srv) = kp_force.donate_priority(1, 2).expect("donate 1 -> 2");
    assert_eq!(eff_srv, 4);
    assert_eq!(kp_force.step(Op::Cancel(1)), Ok(Reply::Done));
    assert_eq!(kp_force.step(Op::DrainUntil(1, 10)), Ok(Reply::Done));
    assert_eq!(kp_force.step(Op::AdvanceTo(10)), Ok(Reply::Done));
    assert!(kp_force.force_finalize_at_trap(1).is_ok());
    assert_eq!(kp_force.effective_priority(2), Ok(1));
}

/// DIV-ASY-04: A task belongs to one region in asupersync; in Nucleus a thread can also be a
/// counted guest of another region while running under that region's `Cx`, and quiescence must
/// count active guests (plan §7.11, §7.3, NUC.02/13).
#[test]
fn div_asy_04_counted_guest_of_another_region() {
    let traffic = Traffic {
        io_bytes: 100,
        io_ops: 10,
        network_bytes: 50,
        audit_bytes: 20,
    };
    let root = Budget {
        cost: 16,
        cpu: 20,
        traffic,
        memory_guarantee: 4,
        memory_limit: 8,
        priority_ceiling: 5,
        deadline: 100,
    };
    let mut kp = KernelProfile::with_funded_close(root).unwrap();
    let child_a = Budget {
        cost: 6,
        cpu: 8,
        traffic: Traffic {
            io_bytes: 40,
            io_ops: 4,
            network_bytes: 20,
            audit_bytes: 8,
        },
        ..Budget::cost(6)
    };
    let child_b = Budget {
        cost: 6,
        cpu: 8,
        traffic: Traffic {
            io_bytes: 40,
            io_ops: 4,
            network_bytes: 20,
            audit_bytes: 8,
        },
        ..Budget::cost(6)
    };
    assert_eq!(kp.step(Op::CarveBudget(ROOT, child_a)), Ok(Reply::Child(1)));
    assert_eq!(
        kp.step(Op::CarveWithGrace(ROOT, child_b, 1)),
        Ok(Reply::Child(2))
    );

    // Region 1 enters region 2 as a counted guest.
    assert_eq!(
        kp.step(Op::EnterGuest { home: 1, region: 2 }),
        Ok(Reply::Entered(GuestId(0)))
    );
    // Home region 1 cannot spend at home while executing under foreign region 2's Cx.
    assert_eq!(kp.step(Op::SpendCpu(1, 1)), Err(Refusal::Busy));
    // Guest CPU and traffic bill against the entered region 2, not home region 1.
    assert_eq!(kp.step(Op::SpendGuestCpu(GuestId(0), 2)), Ok(Reply::Done));
    let charge = Traffic {
        io_bytes: 15,
        io_ops: 1,
        network_bytes: 5,
        audit_bytes: 2,
    };
    assert_eq!(
        kp.step(Op::ChargeGuest(GuestId(0), charge)),
        Ok(Reply::Done)
    );
    assert_eq!(kp.state().accounts[2].cpu_spent, 2);
    assert_eq!(kp.state().accounts[2].traffic_spent, charge);
    assert_eq!(kp.state().accounts[1].cpu_spent, 0);

    // Cancel and drain region 2: even after region 2's own member finishes cleanup, the
    // counted guest keeps region 2 in GuestsUntil and blocks Finalize until LeaveGuest.
    assert_eq!(kp.step(Op::Cancel(2)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::DrainUntil(2, 50)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::FinishCleanup(2)), Ok(Reply::Done));
    assert_eq!(kp.state().accounts[2].cleanup, Cleanup::GuestsUntil(50));
    assert_eq!(kp.step(Op::Finalize(2)), Err(Refusal::Busy));

    // Leaving once transitions region 2 to Finished; double leave is Stale; close now succeeds.
    assert_eq!(kp.step(Op::LeaveGuest(GuestId(0))), Ok(Reply::Done));
    assert_eq!(kp.step(Op::LeaveGuest(GuestId(0))), Err(Refusal::Stale));
    assert_eq!(kp.state().accounts[2].cleanup, Cleanup::Finished);
    assert_eq!(kp.step(Op::Finalize(2)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::Close(2)), Ok(Reply::Done));
    // Home region 1 can resume spending at home once returned.
    assert_eq!(kp.step(Op::SpendCpu(1, 1)), Ok(Reply::Done));
    assert_k6_conservation(kp.state());
}

/// DIV-ASY-05: asupersync has scalar `cost_quota` and `poll_quota` counting polls; Nucleus
/// meters a vector of real resource dimensions plus a preemptive timeslice (plan §7.11, §7.5,
/// §8.1, NUC.02/03).
#[test]
fn div_asy_05_resource_dimension_vector_and_timeslice_preemption() {
    let root = Budget {
        cost: 12,
        cpu: 10,
        traffic: Traffic {
            io_bytes: 64,
            io_ops: 4,
            network_bytes: 32,
            audit_bytes: 16,
        },
        memory_guarantee: 4,
        memory_limit: 6,
        priority_ceiling: 7,
        deadline: 100,
    };
    let mut kp = KernelProfile::with_budget(root).unwrap();
    let child = Budget {
        cost: 6,
        cpu: 7,
        traffic: Traffic {
            io_bytes: 32,
            io_ops: 2,
            network_bytes: 16,
            audit_bytes: 8,
        },
        memory_guarantee: 2,
        memory_limit: 4,
        priority_ceiling: 5,
        deadline: 80,
    };
    assert_eq!(kp.step(Op::CarveBudget(ROOT, child)), Ok(Reply::Child(1)));

    // Vector metering: exceeding ANY single dimension refuses the whole charge atomically.
    let before = kp.state().clone();
    assert_eq!(
        kp.step(Op::Charge(
            1,
            Traffic {
                io_bytes: 16,
                io_ops: 3, // exceeds child's io_ops = 2
                network_bytes: 8,
                audit_bytes: 4,
            }
        )),
        Err(Refusal::Exhausted)
    );
    assert_eq!(*kp.state(), before);
    assert_eq!(
        kp.step(Op::Charge(
            1,
            Traffic {
                io_bytes: 16,
                io_ops: 2,
                network_bytes: 8,
                audit_bytes: 4,
            }
        )),
        Ok(Reply::Done)
    );

    // Timeslice preemption alongside the real CPU dimension:
    assert_eq!(kp.configure_timeslice(1, 0), Err(Refusal::Denied));
    assert_eq!(kp.configure_timeslice(1, 3), Ok(()));
    assert_eq!(kp.run_timeslice(1, 0), Err(Refusal::Denied));
    // Trying to overrun the remaining quantum in one step refuses without charging CPU.
    assert_eq!(kp.run_timeslice(1, 4), Err(Refusal::Exhausted));
    assert_eq!(kp.state().accounts[1].cpu_spent, 0);

    // 2 + 1 ticks hit the 3-tick quantum -> preempts and renews the quantum.
    assert_eq!(
        kp.run_timeslice(1, 2),
        Ok(TimesliceStep::Continued { remaining: 1 })
    );
    assert_eq!(
        kp.run_timeslice(1, 1),
        Ok(TimesliceStep::Preempted {
            preemptions: 1,
            renewed: 3,
        })
    );
    // Second quantum (3 ticks) preempts again; 6 of 7 CPU units are now spent.
    assert_eq!(
        kp.run_timeslice(1, 3),
        Ok(TimesliceStep::Preempted {
            preemptions: 2,
            renewed: 3,
        })
    );
    // Requesting 2 ticks when only 1 CPU unit remains in the budget fails atomically
    // without advancing the timeslice or preemptions.
    let ts_before = kp.timeslice(1);
    assert_eq!(kp.run_timeslice(1, 2), Err(Refusal::Exhausted));
    assert_eq!(kp.timeslice(1), ts_before);
    assert_eq!(
        kp.run_timeslice(1, 1),
        Ok(TimesliceStep::Continued { remaining: 2 })
    );
    assert_eq!(kp.state().accounts[1].cpu_spent, 7);
    assert_eq!(kp.state().accounts[1].cpu_free, 0);
    assert_k6_conservation(kp.state());

    // Wave 10 regression (DIV-ASY-05): run_timeslice on a closing/closed region must report
    // Closing even when cpu_units exceeds the remaining timeslice quantum.
    assert_eq!(kp.step(Op::Cancel(1)), Ok(Reply::Done));
    assert_eq!(kp.run_timeslice(1, 99), Err(Refusal::Closing));
    assert_eq!(kp.run_timeslice(1, 1), Err(Refusal::Closing));
}

/// DIV-ASY-06: asupersync uses a capability row of five booleans; Nucleus uses a coarse effect
/// mask in `Cx` PLUS per-object handles because objects need individual authority (plan §7.11,
/// §7.1, §7.7, NUC.01/13).
#[test]
fn div_asy_06_coarse_cx_effect_mask_and_per_object_handles() {
    let mut kp = KernelProfile::new(10);
    assert_eq!(kp.step(Op::Carve(ROOT, 4)), Ok(Reply::Child(1)));
    assert_eq!(kp.step(Op::Carve(ROOT, 4)), Ok(Reply::Child(2)));

    let full_cx = Cx::new(1, EffectMask::ALL);
    let ro_cx = full_cx.derive(EffectMask::OBJECT_READ.with(EffectMask::HANDLE_DERIVE));
    // Monotonicity: deriving with EffectMask::ALL from a restricted Cx can NEVER regain bits.
    let attempted_escalate = ro_cx.derive(EffectMask::ALL);
    assert_eq!(attempted_escalate.effects(), ro_cx.effects());
    assert!(
        !attempted_escalate
            .effects()
            .contains(EffectMask::OBJECT_WRITE)
    );

    // Create requires MEMORY_ALLOC in Cx; attenuated ro_cx is refused without mutation.
    let before = kp.state().clone();
    assert_eq!(
        kp.authorize_handle_op(&ro_cx, Op::Create(1, 55)),
        Err(Refusal::Denied)
    );
    assert_eq!(*kp.state(), before);

    let full_h = unwrap_handle(kp.authorize_handle_op(&full_cx, Op::Create(1, 55)));
    let ro_h = unwrap_handle(kp.authorize_handle_op(&ro_cx, Op::Duplicate(full_h, Rights::READ)));

    // Case 1: Handle HAS Rights::WRITE, but coarse Cx LACKS EffectMask::OBJECT_WRITE -> Denied.
    assert_eq!(
        kp.authorize_handle_op(&ro_cx, Op::Write(full_h, 99)),
        Err(Refusal::Denied)
    );
    assert_eq!(
        kp.authorize_handle_op(&ro_cx, Op::Read(full_h)),
        Ok(Reply::Value(55))
    );

    // Case 2: Coarse Cx HAS EffectMask::ALL, but per-object handle `ro_h` LACKS Rights::WRITE -> Denied.
    assert_eq!(
        kp.authorize_handle_op(&full_cx, Op::Write(ro_h, 99)),
        Err(Refusal::Denied)
    );

    // Case 3: Foreign region's Cx with EffectMask::ALL cannot use region 1's handle -> Denied.
    let foreign_cx = Cx::new(2, EffectMask::ALL);
    assert_eq!(
        kp.authorize_handle_op(&foreign_cx, Op::Read(full_h)),
        Err(Refusal::Denied)
    );

    // Case 4: BOTH coarse Cx effect mask AND per-object handle right present -> succeeds.
    assert_eq!(
        kp.authorize_handle_op(&full_cx, Op::Write(full_h, 77)),
        Ok(Reply::Done)
    );
    assert_eq!(
        kp.authorize_handle_op(&ro_cx, Op::Read(ro_h)),
        Ok(Reply::Value(77))
    );
}

/// DIV-ASY-07: asupersync has no interrupt context; Nucleus interrupt handlers run with `IrqCx`,
/// own no obligations, cannot join a region, and may only enqueue onto a bounded deferred queue
/// (plan §7.11, §8.1, FRM.06).
#[test]
fn div_asy_07_irq_cx_owns_no_obligations_and_only_enqueues() {
    let mut kp = KernelProfile::new(10).with_irq_queue_capacity(2);
    assert_eq!(kp.step(Op::Carve(ROOT, 4)), Ok(Reply::Child(1)));
    let irq = IrqCx::new(42);
    assert_eq!(irq.irq_line(), 42);

    // Interrupt handlers cannot join a region and cannot reserve/own obligations.
    let before = kp.state().clone();
    assert_eq!(kp.irq_join_region(irq, 1), Err(Refusal::Denied));
    assert_eq!(kp.irq_reserve_obligation(irq, 1, 0), Err(Refusal::Denied));
    assert_eq!(kp.irq_reserve_obligation(irq, 1, 2), Err(Refusal::Denied));
    assert_eq!(*kp.state(), before);
    assert!(kp.state().tickets.is_empty());
    assert!(kp.state().guests.is_empty());

    // Enqueueing onto the bounded deferred queue succeeds up to capacity, then refuses atomically.
    assert_eq!(kp.irq_enqueue(irq, 0x1001), Ok(1));
    assert_eq!(kp.irq_enqueue(IrqCx::new(43), 0x1002), Ok(2));
    assert_eq!(kp.irq_enqueue(irq, 0x1003), Err(Refusal::Exhausted));
    assert_eq!(kp.irq_queue_len(), 2);

    // Draining hands events to thread context in FIFO order and frees queue capacity.
    assert_eq!(
        kp.drain_irq_events(),
        vec![
            IrqEvent {
                irq_line: 42,
                payload: 0x1001,
            },
            IrqEvent {
                irq_line: 43,
                payload: 0x1002,
            },
        ]
    );
    assert_eq!(kp.irq_queue_len(), 0);
    assert_eq!(kp.irq_enqueue(irq, 0x1004), Ok(1));
}

/// DIV-ASY-08: asupersync has asynchronous finalizers; Nucleus kernel finalizers are bounded
/// synchronous actions running in `Finalizing` (never scheduling user code), while user cleanup
/// runs strictly during `Draining` (plan §7.11, §7.3, NUC.02).
#[test]
fn div_asy_08_bounded_sync_kernel_finalizers_and_draining_cleanup() {
    let root = Budget {
        cost: 12,
        cpu: 20,
        memory_guarantee: 4,
        memory_limit: 8,
        priority_ceiling: 6,
        deadline: 100,
        ..Budget::cost(12)
    };
    let mut kp = KernelProfile::with_funded_close(root).unwrap();
    let child = Budget {
        cost: 6,
        cpu: 12,
        ..Budget::cost(6)
    };
    assert_eq!(
        kp.step(Op::CarveWithGrace(ROOT, child, 2)),
        Ok(Reply::Child(1))
    );

    // Unbounded (0 or > MAX_SYNC_FINALIZER_UNITS) synchronous finalizers are refused atomically.
    assert_eq!(kp.register_kernel_finalizer(1, 0), Err(Refusal::Denied));
    assert_eq!(
        kp.register_kernel_finalizer(1, MAX_SYNC_FINALIZER_UNITS + 1),
        Err(Refusal::Denied)
    );
    // Register two bounded synchronous kernel finalizers (2 + 1 = 3 protected teardown units).
    assert_eq!(kp.register_kernel_finalizer(1, 2), Ok(0));
    assert_eq!(kp.register_kernel_finalizer(1, 1), Ok(1));
    assert_eq!(kp.state().accounts[1].cpu_protected, Some(4)); // 1 fixed close + 3 finalizer units

    // REF-3: Pre-Finalizing Close with uncompleted finalizers must report WrongPhase (not Busy),
    // and pre-Draining / Cleanup::Expired Finalize with an active donation must not mask
    // WrongPhase or ForcedFinalizationRequired behind Busy.
    assert_eq!(kp.step(Op::Close(1)), Err(Refusal::WrongPhase));
    let mut kp_don = KernelProfile::with_funded_close(root).unwrap();
    assert_eq!(
        kp_don.step(Op::CarveWithGrace(ROOT, child, 2)),
        Ok(Reply::Child(1))
    );
    assert_eq!(
        kp_don.step(Op::CarveBudget(
            ROOT,
            Budget {
                cost: 2,
                cpu: 4,
                ..Budget::cost(2)
            }
        )),
        Ok(Reply::Child(2))
    );
    let _call = kp_don.donate_priority(2, 1).expect("donate priority");
    assert_eq!(kp_don.step(Op::Finalize(1)), Err(Refusal::WrongPhase));
    assert_eq!(kp_don.step(Op::Cancel(1)), Ok(Reply::Done));
    assert_eq!(kp_don.step(Op::DrainUntil(1, 10)), Ok(Reply::Done));
    assert_eq!(kp_don.step(Op::Finalize(1)), Err(Refusal::Busy));
    assert_eq!(kp_don.step(Op::AdvanceTo(10)), Ok(Reply::Done));
    assert_eq!(
        kp_don.step(Op::Finalize(1)),
        Err(Refusal::ForcedFinalizationRequired)
    );

    let h = unwrap_handle(kp.step(Op::Create(1, 88)));
    assert_eq!(kp.step(Op::Reserve(1, 2)), Ok(Reply::Permit(0)));

    // Cancel and enter Draining: user cleanup runs here, while kernel finalizers are refused.
    assert_eq!(kp.step(Op::Cancel(1)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::DrainUntil(1, 40)), Ok(Reply::Done));
    assert_eq!(kp.run_sync_kernel_finalizers(1), Err(Refusal::WrongPhase));
    assert_eq!(kp.step(Op::SpendCleanup(1, 1)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::Read(h)), Ok(Reply::Value(88)));
    assert_eq!(kp.step(Op::Abort(0)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::FinishCleanup(1)), Ok(Reply::Done));

    // Enter Finalizing: user cleanup and handle ops are fenced out; Close waits for sync finalizers.
    assert_eq!(kp.step(Op::Finalize(1)), Ok(Reply::Done));
    assert_eq!(kp.step(Op::SpendCleanup(1, 1)), Err(Refusal::WrongPhase));
    assert_eq!(kp.step(Op::Read(h)), Err(Refusal::Closing));
    assert_eq!(kp.step(Op::Close(1)), Err(Refusal::Busy));

    // Run bounded synchronous kernel finalizers in Finalizing, then close with exact K6 conservation.
    assert_eq!(kp.run_sync_kernel_finalizers(1), Ok(2));
    assert!(kp.finalizers().iter().all(|f| f.completed));
    assert_eq!(kp.step(Op::Close(1)), Ok(Reply::Done));
    assert_eq!(kp.state().accounts[1].phase, Phase::Closed);
    assert_eq!(kp.state().accounts[1].cpu_protected, Some(0));
    assert_k6_conservation(kp.state());
}
