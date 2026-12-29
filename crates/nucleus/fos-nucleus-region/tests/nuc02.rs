//! Unit and Miri suite for `NUC.02` (`fos-yvfi6` and all 8 child units).
#![forbid(unsafe_code)]

use fos_frame_sync::{AllocBudget, AlreadyMaskedIrq, NoopYield};
use fos_nucleus_object::{CreateOptions, HandleValue, RegionPhase, Rights};
use fos_nucleus_region::shared::{
    At, Cleaned, CountTables, Destination, Evidence, Host, MemberKey, RecountError, RegionKey,
    RegionTree,
};
use fos_nucleus_region::{
    Budget, CancelKind, CancelRequest, CleanupState, ObligationDecision, ObligationKind, Payer,
    ROOT_REGION, RegionError, RegionOp, RegionOutcome, RegionReply, RegionRuntime,
    SUPPORTED_PAGE_SIZES, Traffic,
};

/// `fos-7t7q` + `fos-u2qg`: funded close reserves, multi-dimensional carving, attribute meet,
/// memory guarantees/limits, failed reservation rollback, and OOM atomicity.
#[test]
fn fos_7t7q_u2qg_funded_tree_carving_memory_guarantees_and_rollback() {
    let mut budget = AllocBudget::unlimited();
    let root_grant = Budget {
        cost: 12,
        cpu: 10,
        traffic: Traffic {
            io_bytes: 500,
            io_ops: 10,
            network_bytes: 200,
            audit_bytes: 100,
        },
        memory_guarantee: 8,
        memory_limit: 10,
        priority_ceiling: 4,
        deadline: 90,
    };
    let mut rt = RegionRuntime::with_budget(root_grant, true, 4096, &mut budget).unwrap();
    // Root withholds 1 protected CPU unit at creation.
    assert_eq!(rt.accounts()[ROOT_REGION].cpu_protected, Some(1));
    assert_eq!(rt.accounts()[ROOT_REGION].cpu_free, 9);

    // Guarantee > limit rejected cleanly.
    let bad_guar = Budget {
        cost: 1,
        cpu: 2,
        traffic: Traffic::ZERO,
        memory_guarantee: 5,
        memory_limit: 4,
        priority_ceiling: 8,
        deadline: 80,
    };
    assert_eq!(
        rt.step(RegionOp::CarveBudget(ROOT_REGION, bad_guar), &mut budget),
        Err(RegionError::Exhausted)
    );

    // Valid carve caps priority_ceiling (9 -> 4) and deadline (120 -> 90), withholds 1 CPU teardown.
    let child_grant = Budget {
        cost: 5,
        cpu: 4,
        traffic: Traffic {
            io_bytes: 100,
            io_ops: 2,
            network_bytes: 50,
            audit_bytes: 25,
        },
        memory_guarantee: 4,
        memory_limit: 20, // capped to root's 10
        priority_ceiling: 9,
        deadline: 120,
    };
    let c1 = match rt
        .step(
            RegionOp::CarveWithGrace(ROOT_REGION, child_grant, 2),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("expected Child"),
    };
    assert_eq!(rt.accounts()[c1].grant.priority_ceiling, 4);
    assert_eq!(rt.accounts()[c1].grant.deadline, 90);
    assert_eq!(rt.accounts()[c1].grant.memory_limit, 10);
    assert_eq!(rt.accounts()[c1].cpu_protected, Some(1));
    assert_eq!(rt.accounts()[c1].cpu_grace, Some(2));
    assert_eq!(rt.accounts()[c1].cpu_free, 1);

    // Carve failing on any single dimension (e.g., cost=8 or cpu=6 or traffic.io_ops=99) leaves root untouched.
    let snap_root = rt.accounts()[ROOT_REGION].clone();
    assert_eq!(
        rt.step(RegionOp::Carve(ROOT_REGION, 8), &mut budget),
        Err(RegionError::Exhausted)
    );
    let bad_traffic = Budget {
        cost: 1,
        cpu: 1,
        traffic: Traffic {
            io_bytes: 0,
            io_ops: 99,
            network_bytes: 0,
            audit_bytes: 0,
        },
        memory_guarantee: 0,
        memory_limit: 10,
        priority_ceiling: 4,
        deadline: 80,
    };
    assert_eq!(
        rt.step(RegionOp::CarveBudget(ROOT_REGION, bad_traffic), &mut budget),
        Err(RegionError::Exhausted)
    );
    assert_eq!(rt.accounts()[ROOT_REGION], snap_root);

    // Exhaust spare Vec capacity, then inject OOM on allocation #1 and #2 to prove exact rollback
    // of both `scratch_load` and `accounts` plus parent balances!
    let mut hit_oom = false;
    let mut oom_probe_rt = RegionRuntime::new_cost(100, 4096, &mut budget).unwrap();
    for step_idx in 0..8 {
        let before = oom_probe_rt.accounts()[ROOT_REGION].clone();
        let len_before = oom_probe_rt.accounts().len();
        let mut oom = AllocBudget::fail_on(1);
        match oom_probe_rt.step(RegionOp::Carve(ROOT_REGION, 1), &mut oom) {
            Err(RegionError::OutOfMemory) => {
                assert_eq!(oom_probe_rt.accounts()[ROOT_REGION], before);
                assert_eq!(oom_probe_rt.accounts().len(), len_before);
                hit_oom = true;
                break;
            }
            Ok(RegionReply::Child(_)) => {
                // Spare capacity absorbed this carve; keep filling until growth hits OOM.
                let _ = step_idx;
            }
            other => panic!("unexpected carve outcome during OOM probe: {other:?}"),
        }
    }
    assert!(hit_oom, "must trigger real Vec growth OOM during carve");
    oom_probe_rt.verify_invariants().unwrap();
    rt.verify_invariants().unwrap();
}

/// `fos-we21` + `fos-r8g6`: cooperative guest scopes, stack ordering, scheduler service turns,
/// linear obligation settlement, and non-silent `ObligationLeaked` fault reporting.
#[test]
fn fos_we21_r8g6_guests_obligations_and_injected_leaks() {
    let mut budget = AllocBudget::unlimited();
    let root_grant = Budget {
        cost: 30,
        cpu: 30,
        traffic: Traffic {
            io_bytes: 400,
            io_ops: 20,
            network_bytes: 400,
            audit_bytes: 200,
        },
        memory_guarantee: 16,
        memory_limit: 16,
        priority_ceiling: 8,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root_grant, true, 4096, &mut budget).unwrap();
    let sub = Budget {
        cost: 8,
        cpu: 10,
        traffic: Traffic {
            io_bytes: 100,
            io_ops: 5,
            network_bytes: 100,
            audit_bytes: 50,
        },
        memory_guarantee: 4,
        memory_limit: 10,
        priority_ceiling: 8,
        deadline: 100,
    };
    let a = match rt
        .step(RegionOp::CarveBudget(ROOT_REGION, sub), &mut budget)
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("child a"),
    };
    let b = match rt
        .step(RegionOp::CarveBudget(ROOT_REGION, sub), &mut budget)
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("child b"),
    };

    // Self-entry denied.
    assert_eq!(
        rt.step(RegionOp::EnterGuest { home: a, region: a }, &mut budget),
        Err(RegionError::Denied)
    );

    // Enter guest a -> b: while away, home operations in `a` return Busy; guest spends b's CPU.
    let g1 = match rt
        .step(RegionOp::EnterGuest { home: a, region: b }, &mut budget)
        .unwrap()
    {
        RegionReply::Entered(g) => g,
        _ => panic!("guest"),
    };
    assert_eq!(
        rt.step(RegionOp::Spend(a, 1), &mut budget),
        Err(RegionError::Busy)
    );
    rt.step(RegionOp::SpendGuestCpu(g1, 2), &mut budget)
        .unwrap();

    // Queue a scheduler-custodied service turn while visiting `b`, then abandon it -> ObligationLeaked!
    let svc = match rt
        .step(RegionOp::QueueService(Payer::Guest(g1)), &mut budget)
        .unwrap()
    {
        RegionReply::Queued(t) => t,
        _ => panic!("queued"),
    };
    rt.step(RegionOp::AbandonService(svc), &mut budget).unwrap();
    assert_eq!(rt.obligations()[svc].decision, ObligationDecision::Leaked);
    assert_eq!(rt.leak_faults().len(), 1);
    assert_eq!(rt.leak_faults()[0].ticket, svc);
    // Double settlement rejected cleanly.
    assert_eq!(
        rt.step(RegionOp::FinishService(svc), &mut budget),
        Err(RegionError::Settled)
    );

    // Visiting guest keeps `b` from Finalizing even after `b` cancels and drains!
    rt.step(RegionOp::Cancel(b), &mut budget).unwrap();
    rt.step(RegionOp::DrainUntil(b, 50), &mut budget).unwrap();
    rt.step(RegionOp::FinishCleanup(b), &mut budget).unwrap();
    assert_eq!(rt.accounts()[b].cleanup, CleanupState::GuestsUntil(50));
    assert_eq!(
        rt.step(RegionOp::Finalize(b), &mut budget),
        Err(RegionError::Busy)
    );

    // Departing guest completes `b`'s `GuestsUntil` wait -> `Finished` -> `Finalize` + `Close` succeed!
    rt.step(RegionOp::LeaveGuest(g1), &mut budget).unwrap();
    assert_eq!(rt.accounts()[b].cleanup, CleanupState::Finished);
    // Repeated return is Stale.
    assert_eq!(
        rt.step(RegionOp::LeaveGuest(g1), &mut budget),
        Err(RegionError::Stale)
    );
    rt.step(RegionOp::Finalize(b), &mut budget).unwrap();
    rt.step(RegionOp::Close(b), &mut budget).unwrap();

    // Test user obligation leak on `ExitMember` for a zero-cost `Lease` obligation!
    let lease_ticket = match rt
        .step(
            RegionOp::ReserveKind(a, ObligationKind::Lease, 0),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Permit(t) => t,
        _ => panic!("permit"),
    };
    rt.step(RegionOp::Cancel(a), &mut budget).unwrap();
    rt.step(RegionOp::DrainUntil(a, 60), &mut budget).unwrap();
    // Voluntary FinishCleanup refuses even a zero-cost reservation!
    assert_eq!(
        rt.step(RegionOp::FinishCleanup(a), &mut budget),
        Err(RegionError::Busy)
    );
    assert_eq!(
        rt.step(RegionOp::ExitMember(a), &mut budget),
        Ok(RegionReply::Exited { leaked: 1 })
    );
    assert_eq!(rt.leak_faults().len(), 2);
    assert_eq!(rt.leak_faults()[1].ticket, lease_ticket);
    assert_eq!(rt.leak_faults()[1].kind, ObligationKind::Lease);

    rt.step(RegionOp::Finalize(a), &mut budget).unwrap();
    rt.step(RegionOp::Close(a), &mut budget).unwrap();
    rt.verify_invariants().unwrap();
}

/// `fos-8s40` + `fos-5f7m`: cooperative close phases, cancellation propagation, grace exhaustion
/// (`ForcedFinalizationRequired`), clock regression refusal, resurrection refusal, and tombstones.
#[test]
fn fos_8s40_5f7m_cooperative_close_cancellation_and_resurrection_refusal() {
    for page_size in SUPPORTED_PAGE_SIZES {
        verify_process_table_isolation(page_size);
    }
    verify_handle_calls();
    let mut budget = AllocBudget::unlimited();
    let root_b = Budget {
        cost: 20,
        cpu: 20,
        traffic: Traffic::ZERO,
        memory_guarantee: 10,
        memory_limit: 10,
        priority_ceiling: 5,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(root_b, false, 16384, &mut budget).unwrap();
    let parent_c = match rt
        .step(
            RegionOp::CarveWithGrace(
                ROOT_REGION,
                Budget {
                    cost: 8,
                    cpu: 6,
                    ..Budget::cost(8)
                },
                2,
            ),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("parent_c"),
    };
    let grand_c = match rt.step(RegionOp::Carve(parent_c, 3), &mut budget).unwrap() {
        RegionReply::Child(id) => id,
        _ => panic!("grand_c"),
    };
    let sibling = match rt
        .step(RegionOp::Carve(ROOT_REGION, 4), &mut budget)
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("sibling"),
    };

    // Root cannot be user-cancelled.
    assert_eq!(
        rt.step(RegionOp::Cancel(ROOT_REGION), &mut budget),
        Err(RegionError::Denied)
    );
    // Cancel parent_c -> User on parent_c, ParentCancelled on grand_c, sibling untouched!
    rt.step(RegionOp::Cancel(parent_c), &mut budget).unwrap();
    assert_eq!(rt.accounts()[parent_c].first_cancel, Some(CancelKind::User));
    assert_eq!(
        rt.accounts()[grand_c].first_cancel,
        Some(CancelKind::ParentCancelled)
    );
    assert_eq!(rt.accounts()[sibling].phase, RegionPhase::Open);

    // Metered parent_c cannot bypass cutoff via untimed Drain.
    assert_eq!(
        rt.step(RegionOp::Drain(parent_c), &mut budget),
        Err(RegionError::WrongPhase)
    );
    rt.step(RegionOp::DrainUntil(parent_c, 50), &mut budget)
        .unwrap();
    // Spend last 2 units of cleanup grace -> immediate Expired -> ForcedFinalizationRequired!
    rt.step(RegionOp::SpendCleanup(parent_c, 1), &mut budget)
        .unwrap();
    assert_eq!(
        rt.step(RegionOp::SpendCleanup(parent_c, 2), &mut budget),
        Err(RegionError::Exhausted)
    );
    rt.step(RegionOp::SpendCleanup(parent_c, 1), &mut budget)
        .unwrap();
    assert_eq!(rt.accounts()[parent_c].cleanup, CleanupState::Expired);
    assert_eq!(
        rt.step(RegionOp::Finalize(parent_c), &mut budget),
        Err(RegionError::ForcedFinalizationRequired)
    );

    // Close grandchild cleanly and verify resurrection is impossible + tombstone preserved.
    rt.step(RegionOp::Drain(grand_c), &mut budget).unwrap();
    rt.step(RegionOp::Finalize(grand_c), &mut budget).unwrap();
    rt.step(RegionOp::Close(grand_c), &mut budget).unwrap();
    assert_eq!(rt.accounts()[grand_c].phase, RegionPhase::Closed);
    assert_eq!(
        rt.accounts()[grand_c].tombstone.unwrap().outcome,
        RegionOutcome::Cancelled(CancelKind::ParentCancelled)
    );
    assert_eq!(
        rt.step(RegionOp::Spend(grand_c, 1), &mut budget),
        Err(RegionError::Closing)
    );
    assert_eq!(
        rt.step(RegionOp::Create(grand_c, 7), &mut budget),
        Err(RegionError::Closing)
    );

    // Clock regression refused cleanly.
    rt.step(RegionOp::AdvanceTo(25), &mut budget).unwrap();
    assert_eq!(
        rt.step(RegionOp::AdvanceTo(24), &mut budget),
        Err(RegionError::ClockRegression)
    );

    // Regression: when `retire_region_objects` spends teardown CPU for a foreign consumer
    // owned by the closing region, RegionClosedEvent and RegionTombstone must record LIVE
    // post-teardown balances matching parent accounting (never stale pre-retire clones).
    let mut rt_funded = RegionRuntime::with_budget(
        Budget {
            cost: 20,
            cpu: 30,
            traffic: Traffic::ZERO,
            memory_guarantee: 16,
            memory_limit: 16,
            priority_ceiling: 4,
            deadline: 100,
        },
        true,
        4096,
        &mut budget,
    )
    .unwrap();
    let owner_r = match rt_funded
        .step(
            RegionOp::CarveBudget(
                ROOT_REGION,
                Budget {
                    cost: 6,
                    cpu: 10,
                    traffic: Traffic::ZERO,
                    memory_guarantee: 6,
                    memory_limit: 10,
                    priority_ceiling: 4,
                    deadline: 100,
                },
            ),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("owner_r"),
    };
    let consumer_r = match rt_funded
        .step(
            RegionOp::CarveBudget(
                ROOT_REGION,
                Budget {
                    cost: 6,
                    cpu: 10,
                    traffic: Traffic::ZERO,
                    memory_guarantee: 6,
                    memory_limit: 10,
                    priority_ceiling: 4,
                    deadline: 100,
                },
            ),
            &mut budget,
        )
        .unwrap()
    {
        RegionReply::Child(id) => id,
        _ => panic!("consumer_r"),
    };
    let obj_h = match rt_funded
        .step(RegionOp::Create(owner_r, 77), &mut budget)
        .unwrap()
    {
        RegionReply::Handle(h) => h,
        _ => panic!("obj_h"),
    };
    let table_id = rt_funded.table_id;
    let _cid = rt_funded
        .objects
        .register_consumer(
            &mut rt_funded.core,
            fos_nucleus_object::ConsumerSpec {
                table_id,
                handle: obj_h,
                consumer_region: consumer_r,
                kind: fos_nucleus_object::ConsumerKind::IoBuffer,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();
    // consumer_r now has cpu_protected = Some(2): 1 base region + 1 IoBuffer consumer!
    assert_eq!(rt_funded.accounts()[consumer_r].cpu_protected, Some(2));
    rt_funded
        .step(RegionOp::Cancel(consumer_r), &mut budget)
        .unwrap();
    rt_funded
        .step(RegionOp::Drain(consumer_r), &mut budget)
        .unwrap();
    rt_funded
        .step(RegionOp::Finalize(consumer_r), &mut budget)
        .unwrap();
    rt_funded
        .step(RegionOp::Close(consumer_r), &mut budget)
        .unwrap();
    let tomb = rt_funded.accounts()[consumer_r].tombstone.unwrap();
    let ev = rt_funded.closed_events().last().unwrap();
    assert_eq!(ev.region, consumer_r);
    assert_eq!(ev.charged_cpu_spent, 2);
    assert_eq!(tomb.final_cpu_spent, 2);
    assert_eq!(rt_funded.accounts()[consumer_r].cpu_protected, Some(0));
    assert_eq!(rt_funded.accounts()[ROOT_REGION].cpu_spent, 2);
    rt_funded.verify_invariants().unwrap();

    rt.verify_invariants().unwrap();
}

fn verify_process_table_isolation(page_size: u32) {
    use fos_nucleus_object::{ObjectError, RegionAccounting, TransferSpec};
    use fos_nucleus_region::gateway::{
        AbiErr, AbiOutcome, HandleOperation, decode_handle, encode_handle,
    };

    let mut budget = AllocBudget::unlimited();
    // Fail each vector growth in turn. A retry can reuse reserved capacity
    // but must never see a partial account, table, or debit.
    for nth in 1..=3 {
        let mut probe = RegionRuntime::new_cost(20, page_size, &mut budget).unwrap();
        let mut fail = AllocBudget::fail_on(nth);
        let mut refused = false;
        for next in 1..=12 {
            let before = probe.accounts().to_vec();
            let grant = Budget::cost(1);
            let mut result = probe.carve_process(ROOT_REGION, grant, 2, 9, &mut fail);
            if result == Err(RegionError::OutOfMemory) {
                assert!(!refused);
                refused = true;
                assert_eq!(probe.accounts(), before);
                assert_eq!(probe.objects.table(next).err(), Some(ObjectError::NoTable));
                probe.verify_invariants().unwrap();
                result = probe.carve_process(ROOT_REGION, grant, 2, 9, &mut fail);
            }
            assert_eq!(result, Ok((next, next)));
        }
        assert!(refused);
        probe.verify_invariants().unwrap();
    }

    let mut rt = RegionRuntime::new_cost(20, page_size, &mut budget).unwrap();
    let (child, table) = rt
        .carve_process(
            ROOT_REGION,
            Budget::cost(8),
            2,
            u32::MAX.into(),
            &mut budget,
        )
        .unwrap();
    let process = rt.accounts()[child].process_id;
    assert_ne!(process, rt.accounts()[ROOT_REGION].process_id);
    assert_eq!(rt.objects.table(table).unwrap().process_id, process);
    assert_eq!(
        rt.core.is_same_process_ancestor(child, ROOT_REGION),
        Ok(false)
    );
    let RegionReply::Child(nested) = rt.step(RegionOp::Carve(child, 1), &mut budget).unwrap()
    else {
        panic!("subregion required");
    };
    assert_eq!(rt.core.is_same_process_ancestor(nested, child), Ok(true));
    assert_eq!(
        rt.core.is_same_process_ancestor(nested, ROOT_REGION),
        Ok(false)
    );
    for op in [
        RegionOp::Cancel(nested),
        RegionOp::Drain(nested),
        RegionOp::Finalize(nested),
        RegionOp::Close(nested),
    ] {
        assert_eq!(rt.step(op, &mut budget), Ok(RegionReply::Done));
    }
    let RegionReply::Handle(private) = rt
        .step(RegionOp::Create(ROOT_REGION, 17), &mut budget)
        .unwrap()
    else {
        panic!("supervisor object required");
    };
    let RegionReply::Handle(source) = rt
        .step(RegionOp::Create(ROOT_REGION, 29), &mut budget)
        .unwrap()
    else {
        panic!("mailbox required");
    };
    let issued = rt
        .objects
        .transfer(
            &mut rt.core,
            TransferSpec {
                src_table: rt.table_id,
                handle: source,
                dst_table: table,
                dst_region: child,
                mask: Some(Rights::READ.union(Rights::DUPLICATE)),
            },
            &mut budget,
        )
        .unwrap();
    // Equal wire values name different objects. A user lookup never falls
    // through to the supervisor, including after the child goes away.
    assert_eq!(private, issued);
    assert_eq!(rt.objects.read_value(&rt.core, table, private), Ok(29));
    assert_eq!(
        rt.objects.write_value(&rt.core, table, private, 0),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        rt.step(RegionOp::Read(issued), &mut budget),
        Ok(RegionReply::Value(17))
    );
    assert_eq!(
        rt.step(RegionOp::Read(source), &mut budget),
        Err(RegionError::Stale)
    );
    rt.verify_invariants().unwrap();
    let bits = encode_handle(issued).unwrap();
    assert_eq!(bits, 1 << 32);
    assert_eq!(decode_handle(1), Err(AbiErr::BadHandle));
    assert_eq!(
        decode_handle(u64::MAX).and_then(encode_handle),
        Ok(u64::MAX)
    );
    assert_eq!(
        encode_handle(HandleValue::new(0, 1 << 32)),
        Err(AbiErr::LimitExceeded)
    );
    let close = HandleOperation::Close;
    let duplicate = HandleOperation::Duplicate(Rights::READ);
    let before = rt.census();
    assert_eq!(
        rt.native_handle_call(child, rt.table_id, bits, close, &mut budget),
        AbiOutcome::Err(AbiErr::AccessDenied)
    );
    assert_eq!(
        rt.native_handle_call(nested, table, bits, close, &mut budget),
        AbiOutcome::Err(AbiErr::RegionClosing)
    );
    assert_eq!(rt.census(), before);
    // The copy uses slot one, with no DUPLICATE right. A stale retry
    // must also fail after the same slot is recycled below.
    let returned = bits | 1;
    assert_eq!(
        rt.native_handle_call(child, table, bits, duplicate, &mut budget),
        AbiOutcome::Ok(returned)
    );
    assert_eq!(
        rt.native_handle_call(child, table, returned, duplicate, &mut budget),
        AbiOutcome::Err(AbiErr::AccessDenied)
    );
    assert_eq!(
        rt.native_handle_call(child, table, bits, duplicate, &mut budget),
        AbiOutcome::Err(AbiErr::LimitExceeded)
    );
    // A full table still permits replacement in place. A zero mask
    // removes READ, and requesting all the original rights cannot restore it.
    let full = rt.census();
    let remove = HandleOperation::Replace(Rights::NONE);
    let successor = (2 << 32) | 1;
    assert_eq!(
        rt.native_handle_call(child, table, returned, remove, &mut budget),
        AbiOutcome::Ok(successor)
    );
    assert_eq!(
        rt.native_handle_call(child, table, returned, remove, &mut budget),
        AbiOutcome::Err(AbiErr::BadHandle)
    );
    assert_eq!(
        rt.native_handle_call(child, table, returned, close, &mut budget),
        AbiOutcome::Err(AbiErr::BadHandle)
    );
    let restore = HandleOperation::Replace(Rights::READ.union(Rights::DUPLICATE));
    let denied = (3 << 32) | 1;
    assert_eq!(
        rt.native_handle_call(child, table, successor, restore, &mut budget),
        AbiOutcome::Ok(denied)
    );
    assert_eq!(
        rt.objects
            .read_value(&rt.core, table, decode_handle(denied).unwrap()),
        Err(ObjectError::RightsDenied)
    );
    assert_eq!(
        rt.native_handle_call(child, table, denied, duplicate, &mut budget),
        AbiOutcome::Err(AbiErr::AccessDenied)
    );
    assert_eq!(rt.census(), full);
    assert_eq!(rt.accounts()[child].memory_local, 2);
    assert_eq!(
        rt.native_handle_call(child, table, denied, close, &mut budget),
        AbiOutcome::Ok(0)
    );
    assert_eq!(rt.census(), before);
    let copy = rt
        .objects
        .duplicate(&mut rt.core, table, issued, Rights::READ, &mut budget)
        .unwrap();
    assert_eq!(encode_handle(copy), Ok((4 << 32) | 1));
    assert_eq!(
        rt.native_handle_call(child, table, returned, close, &mut budget),
        AbiOutcome::Err(AbiErr::BadHandle)
    );
    assert_eq!(rt.objects.read_value(&rt.core, table, copy), Ok(29));
    assert_eq!(
        rt.objects
            .duplicate(&mut rt.core, table, issued, Rights::READ, &mut budget),
        Err(ObjectError::SlotsExhausted)
    );
    assert_eq!(rt.census().live_handles, 3);
    assert_eq!(rt.accounts()[child].memory_local, 2);
    rt.verify_invariants().unwrap();
    // Leave both entries to finalization, even though their home survives.
    for op in [
        RegionOp::Cancel(child),
        RegionOp::Drain(child),
        RegionOp::Finalize(child),
        RegionOp::Close(child),
    ] {
        assert_eq!(rt.step(op, &mut budget), Ok(RegionReply::Done));
    }
    for handle in [issued, copy] {
        assert_eq!(
            rt.objects.read_value(&rt.core, table, handle),
            Err(ObjectError::StaleHandle)
        );
    }
    assert_eq!(rt.census().live_handles, 1);
    assert_eq!(
        rt.step(RegionOp::Read(private), &mut budget),
        Ok(RegionReply::Value(17))
    );
    rt.verify_invariants().unwrap();

    // A refused replacement must leave the only handle usable. Exercise
    // generation exhaustion and the ABI width check independently.
    for gen_limit in [1, 1u64 << 32] {
        let mut rt = RegionRuntime::new_cost(20, page_size, &mut budget).unwrap();
        let (child, table) = rt
            .carve_process(ROOT_REGION, Budget::cost(8), 1, gen_limit, &mut budget)
            .unwrap();
        let RegionReply::Handle(mail) = rt
            .step(RegionOp::Create(ROOT_REGION, 31), &mut budget)
            .unwrap()
        else {
            panic!("mailbox required");
        };
        let grant = rt
            .objects
            .transfer(
                &mut rt.core,
                TransferSpec {
                    src_table: rt.table_id,
                    handle: mail,
                    dst_table: table,
                    dst_region: child,
                    mask: Some(Rights::READ),
                },
                &mut budget,
            )
            .unwrap();
        let before = rt.census();
        assert_eq!(
            rt.native_handle_call(
                child,
                table,
                encode_handle(grant).unwrap(),
                remove,
                &mut budget
            ),
            AbiOutcome::Err(AbiErr::LimitExceeded)
        );
        assert_eq!(rt.census(), before);
        assert_eq!(rt.objects.read_value(&rt.core, table, grant), Ok(31));
        rt.verify_invariants().unwrap();
    }
}

/// A kernel in which nothing happens by itself.
struct Quiet;

impl Host for Quiet {
    type Mask = AlreadyMaskedIrq;

    fn now(&self, _cpu: usize) -> u64 {
        0
    }

    fn wake(&self, _cpu: usize, _thread: u64) {}

    fn record(&self, _cpu: usize, _evidence: &Evidence) {}
}

/// The handle calls of a program (§10.3), which has a region and a table of its own.
fn verify_handle_calls() {
    use fos_nucleus_region::gateway::{
        AbiErr, HandleOperation, HandleReply, decode_handle, encode_handle,
    };

    let alloc = &mut AllocBudget::unlimited();
    let at = &At {
        cpu: 0,
        host: &Quiet,
        mask: &AlreadyMaskedIrq,
        hook: &NoopYield,
    };
    let root = MemberKey::first(RegionKey::ROOT);
    let tables = &mut CountTables::default();
    // Fail each allocation in turn. Then nothing has changed, and a retry gets through.
    let mut nth = 0;
    loop {
        nth += 1;
        let tree = &RegionTree::try_new(0, Budget::cost(20), false, alloc).unwrap();
        let fail = &mut AllocBudget::fail_on(nth);
        let mut refused = false;
        // More than the first block of places holds.
        for _ in 0..6 {
            let before = tree.recount(at, tables, alloc).unwrap();
            let mut open = || tree.open(at, root, 1, Budget::cost(1), None, fail);
            let child = open().or_else(|error| {
                assert_eq!(error, RegionError::OutOfMemory);
                assert_eq!(tree.recount(at, tables, alloc), Ok(before));
                refused = true;
                open()
            });
            let child = child.unwrap();
            let before = tree.recount(at, tables, alloc).unwrap();
            let mut make = || tree.make_table(at, child, 2, 9, fail);
            let table = make().or_else(|error| {
                assert_eq!(error, RegionError::OutOfMemory);
                assert_eq!(tree.recount(at, tables, alloc), Ok(before));
                refused = true;
                make()
            });
            assert_eq!(table.unwrap().region, child);
        }
        if !refused {
            break;
        }
    }
    assert!(nth > 3, "only {nth} allocations");

    let tree = &RegionTree::try_new(0, Budget::cost(20), false, alloc).unwrap();
    let own = tree.make_table(at, root.region, 8, 9, alloc).unwrap();
    let child = tree.open(at, root, 1, Budget::cost(8), None, alloc);
    let child = child.unwrap();
    let program = MemberKey::first(child);
    let table = tree.make_table(at, child, 2, u32::MAX, alloc).unwrap();
    let nested = tree.open(at, program, 2, Budget::cost(1), None, alloc);
    let nested = nested.unwrap();
    let mut cell = |value| {
        let options = CreateOptions::value_cell(value);
        tree.create(at, root, own, root.region, &options, alloc)
            .unwrap()
    };
    let (private, source) = (cell(17), cell(29));
    let value = |who, table, handle| {
        let found = tree.find(at, who, table, handle, None, Rights::READ);
        found.map(|found| found.value)
    };
    let to_program = |mask| Destination {
        table,
        owner: child,
        mask,
    };
    let to = to_program(Rights::READ.union(Rights::DUPLICATE));
    let issued = tree.transfer(at, root, own, source, to, alloc).unwrap();
    // Equal wire values name different objects. A user lookup never falls
    // through to the supervisor, including after the child goes away.
    assert_eq!(private, issued);
    assert_eq!(value(program, table, private), Ok(29));
    assert_eq!(
        tree.write(at, program, table, private, 0),
        Err(RegionError::Denied)
    );
    assert_eq!(value(root, own, issued), Ok(17));
    assert_eq!(value(root, own, source), Err(RegionError::Stale));
    let bits = encode_handle(issued).unwrap();
    assert_eq!(bits, 1 << 32);
    assert_eq!(decode_handle(1), Err(AbiErr::BadHandle));
    assert_eq!(
        decode_handle(u64::MAX).and_then(encode_handle),
        Ok(u64::MAX)
    );
    assert_eq!(
        encode_handle(HandleValue::new(0, 1 << 32)),
        Err(AbiErr::LimitExceeded)
    );

    let mut call = |who, table, bits, what| tree.handle_call(at, who, table, bits, what, alloc);
    // Each count with its own tables first. The one with the tables of the earlier ones says the
    // same, and it needs no memory if there was as much to count before.
    let recount =
        |tables: &mut CountTables, budget: &mut AllocBudget| tree.recount(at, tables, budget);
    let mut most = (0, 0);
    let mut count = || {
        let fresh = &mut CountTables::default();
        let refused = recount(fresh, &mut AllocBudget::fail_on(1));
        assert_eq!(refused, Err(RecountError::OutOfMemory));
        let census = recount(fresh, &mut AllocBudget::unlimited()).unwrap();
        let mut budget = if census.entries > most.0 || census.objects > most.1 {
            AllocBudget::unlimited()
        } else {
            AllocBudget::fail_on(1)
        };
        assert_eq!(recount(tables, &mut budget), Ok(census));
        most = (census.entries.max(most.0), census.objects.max(most.1));
        census
    };
    let close = HandleOperation::Close;
    let duplicate = HandleOperation::Duplicate(Rights::READ);
    let before = count();
    // Nobody but the program itself, and it nowhere but in its own table.
    for (who, table) in [
        (root, table),
        (program, own),
        (MemberKey::first(nested), table),
    ] {
        for what in [close, duplicate] {
            assert_eq!(call(who, table, bits, what), Err(AbiErr::AccessDenied));
        }
    }
    assert_eq!(count(), before);
    // The copy uses slot one, with no DUPLICATE right. A stale retry
    // must also fail after the same slot is recycled below.
    let returned = bits | 1;
    assert_eq!(
        call(program, table, bits, duplicate),
        Ok(HandleReply::New(returned))
    );
    assert_eq!(
        call(program, table, returned, duplicate),
        Err(AbiErr::AccessDenied)
    );
    assert_eq!(
        call(program, table, bits, duplicate),
        Err(AbiErr::LimitExceeded)
    );
    // A full table still permits replacement in place. A zero mask
    // removes READ, and requesting all the original rights cannot restore it.
    let full = count();
    let remove = HandleOperation::Replace(Rights::NONE);
    let successor = (2 << 32) | 1;
    assert_eq!(
        call(program, table, returned, remove),
        Ok(HandleReply::New(successor))
    );
    for what in [remove, close, duplicate] {
        assert_eq!(call(program, table, returned, what), Err(AbiErr::BadHandle));
    }
    let restore = HandleOperation::Replace(Rights::READ.union(Rights::DUPLICATE));
    let denied = (3 << 32) | 1;
    assert_eq!(
        call(program, table, successor, restore),
        Ok(HandleReply::New(denied))
    );
    let handle = decode_handle(denied).unwrap();
    assert_eq!(value(program, table, handle), Err(RegionError::Denied));
    assert_eq!(
        call(program, table, denied, duplicate),
        Err(AbiErr::AccessDenied)
    );
    assert_eq!(count(), full);
    // Its two entries, and the name of the region that it opened without a handle.
    let books = || tree.look(at, child).unwrap().memory_local;
    assert_eq!(books(), 3);
    let stays = Ok(HandleReply::Closed {
        object_ended: false,
    });
    assert_eq!(call(program, table, denied, close), stays);
    assert_eq!(count(), before);
    let again = (4 << 32) | 1;
    assert_eq!(
        call(program, table, bits, duplicate),
        Ok(HandleReply::New(again))
    );
    assert_eq!(
        call(program, table, returned, close),
        Err(AbiErr::BadHandle)
    );
    let copy = decode_handle(again).unwrap();
    assert_eq!(value(program, table, copy), Ok(29));
    assert_eq!(count(), full);

    // Leave both entries to finalization. A program that is told to go gets nothing new.
    let end = |region| {
        let user = CancelRequest::of(CancelKind::User);
        tree.cancel(at, region, user).unwrap();
        tree.drain(at, region, None).unwrap();
        tree.finalize(at, region).unwrap();
        assert_eq!(tree.clean(at, region, 99), Ok(Cleaned::All));
        tree.close(at, region).unwrap();
    };
    end(nested);
    assert_eq!(books(), 3);
    tree.give_up(at, nested).unwrap();
    assert_eq!(books(), 2);
    let user = CancelRequest::of(CancelKind::User);
    tree.cancel(at, child, user).unwrap();
    for what in [duplicate, remove] {
        assert_eq!(call(program, table, bits, what), Err(AbiErr::RegionClosing));
    }
    end(child);
    for handle in [issued, copy] {
        assert_eq!(value(program, table, handle), Err(RegionError::NoTable));
    }
    assert_eq!(call(program, table, bits, close), Err(AbiErr::BadState));
    tree.give_up(at, child).unwrap();
    assert_eq!(value(program, table, issued), Err(RegionError::NoRegion));
    let left = count();
    assert_eq!((left.live, left.closed), (1, 0));
    assert_eq!((left.entries, left.objects), (1, 1));
    assert_eq!(value(root, own, private), Ok(17));

    // A refused replacement must leave the only handle usable. Its close ends the object.
    let child = tree.open(at, root, 1, Budget::cost(8), None, alloc);
    let program = MemberKey::first(child.unwrap());
    let table = tree.make_table(at, program.region, 1, 1, alloc).unwrap();
    let options = CreateOptions::value_cell(31);
    let only = tree
        .create(at, program, table, program.region, &options, alloc)
        .unwrap();
    let before = count();
    let bits = encode_handle(only).unwrap();
    let mut call = |what| tree.handle_call(at, program, table, bits, what, alloc);
    assert_eq!(call(remove), Err(AbiErr::LimitExceeded));
    assert_eq!(count(), before);
    assert_eq!(value(program, table, only), Ok(31));
    assert_eq!(call(close), Ok(HandleReply::Closed { object_ended: true }));
    assert_eq!(call(close), Err(AbiErr::BadHandle));
    assert_eq!(count().objects, before.objects - 1);
}

/// `fos-vn5h`: exact two-granule (4 KiB and 16 KiB) hand-worked 12-unit cost trace replay.
#[test]
fn fos_vn5h_two_granule_hand_worked_12_unit_cost_trace() {
    let mut snapshots = Vec::new();
    for page_size in SUPPORTED_PAGE_SIZES {
        let mut budget = AllocBudget::unlimited();
        let mut rt = RegionRuntime::new_cost(12, page_size, &mut budget).unwrap();
        assert_eq!(rt.page_size(), page_size);

        assert_eq!(
            rt.step(RegionOp::Carve(ROOT_REGION, 5), &mut budget),
            Ok(RegionReply::Child(1))
        );
        assert_eq!(
            rt.step(RegionOp::Carve(ROOT_REGION, 8), &mut budget),
            Err(RegionError::Exhausted)
        );
        assert_eq!(
            rt.step(RegionOp::Spend(1, 2), &mut budget),
            Ok(RegionReply::Done)
        );
        assert_eq!(
            rt.step(RegionOp::Reserve(1, 1), &mut budget),
            Ok(RegionReply::Permit(0))
        );
        let h0 = match rt.step(RegionOp::Create(1, 42), &mut budget).unwrap() {
            RegionReply::Handle(h) => h,
            _ => panic!("handle"),
        };
        assert_eq!(h0, HandleValue::new(0, 1));
        let h1 = match rt
            .step(RegionOp::Duplicate(h0, Rights::READ), &mut budget)
            .unwrap()
        {
            RegionReply::Handle(h) => h,
            _ => panic!("dup"),
        };
        assert_eq!(h1, HandleValue::new(1, 1));
        assert_eq!(
            rt.step(RegionOp::Write(h1, 99), &mut budget),
            Err(RegionError::Denied)
        );
        assert_eq!(
            rt.step(RegionOp::Read(h1), &mut budget),
            Ok(RegionReply::Value(42))
        );
        rt.step(RegionOp::Cancel(1), &mut budget).unwrap();
        rt.step(RegionOp::Drain(1), &mut budget).unwrap();
        rt.step(RegionOp::Abort(0), &mut budget).unwrap();
        rt.step(RegionOp::Finalize(1), &mut budget).unwrap();
        rt.step(RegionOp::Close(1), &mut budget).unwrap();

        assert_eq!(
            rt.step(RegionOp::Read(h0), &mut budget),
            Err(RegionError::Stale)
        );
        assert_eq!(
            rt.step(RegionOp::Read(h1), &mut budget),
            Err(RegionError::Stale)
        );
        rt.verify_invariants().unwrap();

        let root = &rt.accounts()[ROOT_REGION];
        assert_eq!((root.free, root.spent, root.escrow), (10, 2, 0));
        assert_eq!(rt.census().live_regions, 1);
        assert_eq!(rt.census().closed_tombstones, 1);
        assert_eq!(rt.census().live_handles, 0);
        snapshots.push((root.free, root.spent, rt.accounts()[1].tombstone));
    }
    assert_eq!(snapshots[0], snapshots[1]);

    // `NUC.13 G1` (`fos-u7st2`: `fos-7lj5`, `fos-mowf`): Principals, Cx derivation monotonicity,
    // delegation adoption, guest counting, CxWire round-trip, stale slot reuse fencing, and FOS-INV-19!
    use fos_nucleus_region::cx::{
        CxError, CxManager, CxWire, DeriveRequest, EffectMask, EnforcementMode, LabelSet,
        PrincipalKind, reference_derive_limits,
    };
    let mut cx_alloc = AllocBudget::unlimited();
    let mut mgr = CxManager::try_new(11);
    let p_agent = mgr
        .create_principal(PrincipalKind::Agent, 501, 0x1234, None, &mut cx_alloc)
        .unwrap();
    let p_svc = mgr
        .create_principal(PrincipalKind::Service, 601, 0x5678, None, &mut cx_alloc)
        .unwrap();
    let root_cx = mgr
        .create_root_cx(
            p_agent,
            42,
            1,
            ROOT_REGION,
            1000,
            6,
            50,
            500,
            LabelSet::new(1, 9, 0x04, 1),
            EffectMask::TIME.union(EffectMask::IO),
            EnforcementMode::Strict,
            &mut cx_alloc,
        )
        .unwrap();
    let wide_req = DeriveRequest {
        child_region: 1,
        effects: EffectMask::ALL,
        deadline: 2000,
        priority: 10,
        budget_cost: 99,
        budget_cpu: 999,
        extra_labels: LabelSet::new(0, 10, 0, 1),
        mode: EnforcementMode::Hardened,
    };
    assert_eq!(
        mgr.derive_strict(root_cx, &wide_req, &mut cx_alloc),
        Err(CxError::WideningRefused)
    );
    let clamped = mgr
        .derive_clamped(root_cx, &wide_req, &mut cx_alloc)
        .unwrap();
    let pw = mgr.project_wire(root_cx).unwrap();
    let cw = mgr.project_wire(clamped).unwrap();
    let rl = reference_derive_limits(&pw, &wide_req);
    assert_eq!(cw.effects, rl.effects);
    assert_eq!(cw.deadline, rl.deadline);
    assert_eq!(cw.priority, rl.priority);
    assert_eq!(cw.budget_cost, rl.budget_cost);
    assert_eq!(cw.budget_cpu, rl.budget_cpu);
    assert_eq!(cw.labels, rl.labels);
    assert_eq!(cw.mode, rl.mode);
    // Wire encode/decode round-trip + stale slot reuse fencing
    let bytes = pw.encode_bytes();
    assert_eq!(CxWire::decode_bytes(&bytes).unwrap(), pw);
    let tok = mgr
        .mint_delegation(root_cx, p_svc, 7, &mut cx_alloc)
        .unwrap();
    let adopted = mgr
        .cx_adopt(tok, p_svc, 2, LabelSet::new(2, 7, 0x08, 2), &mut cx_alloc)
        .unwrap();
    assert_eq!(mgr.region_guest_count(ROOT_REGION), 0);
    mgr.cx_enter(0, adopted, &mut cx_alloc).unwrap();
    assert_eq!(mgr.region_guest_count(ROOT_REGION), 1);
    mgr.charge_current(0, 10, 120, &mut cx_alloc).unwrap();
    assert_eq!(mgr.remaining_budget(root_cx).unwrap(), (40, 380));
    mgr.cx_exit(0).unwrap();
    assert_eq!(mgr.region_guest_count(ROOT_REGION), 0);
    assert_eq!(
        mgr.verify_attribution_completeness()
            .unwrap()
            .attributed_cost,
        10
    );
    // Wave F14b regression: multi-hop adoption debits full ancestor chain & end_call_adoption
    // transitively revokes nested adoptions + unconsumed tokens; sibling derivations share parent budget.
    let p_svc2 = mgr
        .create_principal(PrincipalKind::Service, 303, 0x3030, None, &mut cx_alloc)
        .unwrap();
    let tok2 = mgr
        .mint_delegation(adopted, p_svc2, 8, &mut cx_alloc)
        .unwrap();
    let adopted2 = mgr
        .cx_adopt(tok2, p_svc2, 3, LabelSet::new(2, 7, 0x10, 2), &mut cx_alloc)
        .unwrap();
    let tok_pending = mgr
        .mint_delegation(adopted, p_svc2, 9, &mut cx_alloc)
        .unwrap();
    mgr.cx_enter(0, adopted2, &mut cx_alloc).unwrap();
    mgr.charge_current(0, 15, 100, &mut cx_alloc).unwrap();
    // Root `root_cx` must be debited by 10 + 15 = 25 (remaining 25, 280), preventing budget amplification!
    assert_eq!(mgr.remaining_budget(root_cx).unwrap(), (25, 280));
    mgr.cx_exit(0).unwrap();
    // Ending outer call 7 must transitively revoke nested `adopted2` AND `tok_pending`.
    mgr.end_call_adoption(7);
    assert_eq!(
        mgr.cx_enter(0, adopted2, &mut cx_alloc),
        Err(CxError::CxRevoked)
    );
    assert_eq!(
        mgr.cx_adopt(
            tok_pending,
            p_svc2,
            3,
            LabelSet::new(2, 7, 0, 2),
            &mut cx_alloc
        ),
        Err(CxError::TokenRevoked)
    );
    // Sibling derivation `clamped` also shares `root_cx`'s remaining budget (25, 280).
    mgr.cx_enter(0, clamped, &mut cx_alloc).unwrap();
    assert_eq!(
        mgr.charge_current(0, 30, 10, &mut cx_alloc),
        Err(CxError::BudgetExhausted)
    );
    mgr.cx_exit(0).unwrap();
    // Retiring ancestor `p_agent` must prevent child principal `p_child` from creating a root Cx or grandchild.
    let p_child = mgr
        .create_principal(
            PrincipalKind::Agent,
            202,
            0x2020,
            Some(p_agent),
            &mut cx_alloc,
        )
        .unwrap();
    mgr.retire_principal(p_agent).unwrap();
    assert_eq!(
        mgr.create_principal(
            PrincipalKind::Agent,
            203,
            0x2030,
            Some(p_child),
            &mut cx_alloc
        ),
        Err(CxError::StalePrincipalGeneration)
    );
    assert_eq!(
        mgr.create_root_cx(
            p_child,
            43,
            1,
            ROOT_REGION,
            1000,
            6,
            10,
            100,
            LabelSet::new(1, 9, 0, 1),
            EffectMask::TIME,
            EnforcementMode::Strict,
            &mut cx_alloc,
        ),
        Err(CxError::StalePrincipalGeneration)
    );
    let p_new = mgr
        .create_principal(PrincipalKind::Agent, 999, 0xABCD, None, &mut cx_alloc)
        .unwrap();
    assert_eq!(p_new.slot, p_agent.slot);
    assert_eq!(
        mgr.validate_wire_identity(&pw),
        Err(CxError::StalePrincipalGeneration)
    );

    // `NUC.07 G1` (`fos-1a1ce`: `fos-s2ye`, `fos-wwtn`, `fos-qf1j`, `fos-hh7k`, `fos-bvo4`):
    // Focused unit & negative controls for atomic handle transfer, reply token / peer close,
    // same-CPU direct switch & SMT tag refusal, poll-scoped activation suspend/fence, nested timeout!
    verify_nuc07_unit_suite();
}

fn verify_nuc07_unit_suite() {
    use fos_nucleus_object::ObjectKind;
    use fos_nucleus_region::channel::{
        CallTerminal, ChannelError, DirectSwitchDecline, DispatchPath, HandleTransferItem,
        IpcRuntime, PortKey, ReceiveScope, SealedDispatcherProfile, SharedRingMode,
        SharedRingUpgradeRequest, ThreadConfig,
    };
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};

    let mut alloc = AllocBudget::unlimited();
    let mut ipc = IpcRuntime::new(1);
    let disp = SealedDispatcherProfile {
        adopt_on_receive: true,
        recovery_unit_id: 7,
        supervisor_continuation: 0xF000,
        reserved_grace_cpu: 25,
        supervisory_grace_window: 500,
    };
    let mk_cfg =
        |slot: u32, reg: usize, tag: u64, d: Option<SealedDispatcherProfile>| ThreadConfig {
            principal: PrincipalRef {
                slot,
                generation: 1,
                stable_id: 2000 + u64::from(slot),
            },
            home_region: reg,
            cpu_id: 0,
            affinity_mask: 0xF,
            security_tag: tag,
            smt_sibling_tag: Some(tag),
            team_id: 1,
            lease_epoch: 1,
            priority: 5,
            budget_cost: 500,
            budget_cpu: 5000,
            label: LabelSet::new(1, 8, 0, 1),
            dispatcher: d,
        };

    let client = ipc
        .spawn_thread(mk_cfg(0, 1, 10, None), &mut alloc)
        .unwrap();
    let server = ipc
        .spawn_thread(mk_cfg(1, 2, 10, Some(disp)), &mut alloc)
        .unwrap();
    let bad_tag_srv = ipc
        .spawn_thread(mk_cfg(2, 3, 99, Some(disp)), &mut alloc)
        .unwrap();
    let (c_ep, s_ep) = ipc
        .create_channel(client, server, 4, 256, 4, &mut alloc)
        .unwrap();

    // fos-s2ye: valid transferable + nontransferable handle in ONE send -> atomic refusal & rollback!
    let h_ok = ipc
        .insert_handle(
            client,
            ObjectKind::File,
            Rights::READ.union(Rights::TRANSFER),
            LabelSet::new(1, 8, 0, 1),
            &mut alloc,
        )
        .unwrap();
    let h_no = ipc
        .insert_handle(
            client,
            ObjectKind::DelegationToken,
            Rights::READ,
            LabelSet::new(1, 8, 0, 1),
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        ipc.channel_send_one_way(
            None,
            c_ep,
            b"atomic",
            &[
                HandleTransferItem {
                    handle: h_ok,
                    requested_rights: Rights::READ,
                },
                HandleTransferItem {
                    handle: h_no,
                    requested_rights: Rights::READ,
                },
            ],
            &mut alloc,
        ),
        Err(ChannelError::HandleNotTransferable)
    );
    assert!(ipc.inspect_handle(client, h_ok).is_ok());
    assert!(ipc.inspect_handle(client, h_no).is_ok());
    assert!(ipc.channel_receive(s_ep, &mut alloc).unwrap().is_none());
    // Capability widening denied!
    assert_eq!(
        ipc.channel_send_one_way(
            None,
            c_ep,
            b"widen",
            &[HandleTransferItem {
                handle: h_ok,
                requested_rights: Rights::READ.union(Rights::WRITE),
            }],
            &mut alloc,
        ),
        Err(ChannelError::CapabilityWideningDenied)
    );
    // Duplicate handle slot in same message denied!
    assert_eq!(
        ipc.channel_send_one_way(
            None,
            c_ep,
            b"dup",
            &[
                HandleTransferItem {
                    handle: h_ok,
                    requested_rights: Rights::READ,
                },
                HandleTransferItem {
                    handle: h_ok,
                    requested_rights: Rights::READ,
                },
            ],
            &mut alloc,
        ),
        Err(ChannelError::DuplicateHandleInMessage)
    );

    // fos-qf1j: incompatible security tag declines direct switch, later adoption charges donor!
    let (c_bad, s_bad) = ipc
        .create_channel(client, bad_tag_srv, 4, 256, 4, &mut alloc)
        .unwrap();
    ipc.park_receive(bad_tag_srv, ReceiveScope::Endpoint(s_bad))
        .unwrap();
    let (_call_bad, path_bad) = ipc
        .channel_call(c_bad, b"tag-check", &[], 1000, &mut alloc)
        .unwrap();
    assert_eq!(
        path_bad,
        DispatchPath::QueuedFallback {
            caller: client,
            reason: DirectSwitchDecline::IncompatibleSecurityTag,
        }
    );
    let qmsg = ipc.channel_receive(s_bad, &mut alloc).unwrap().unwrap();
    let _qact = ipc
        .adopt_received_message(bad_tag_srv, &qmsg, &mut alloc)
        .unwrap();
    assert_eq!(ipc.charge_work(bad_tag_srv, 5, 50, &mut alloc), Ok(client));
    assert_eq!(ipc.thread_budget(client).unwrap(), (495, 4950));
    assert_eq!(ipc.thread_budget(bad_tag_srv).unwrap(), (500, 5000));
    ipc.channel_reply(
        bad_tag_srv,
        qmsg.reply_token.unwrap(),
        b"reply",
        &[],
        &mut alloc,
    )
    .unwrap();

    // fos-wwtn: abandoned live reply token logs leak fault and settles caller once!
    let (c_leak, s_leak) = ipc
        .create_channel(client, server, 4, 256, 4, &mut alloc)
        .unwrap();
    let (leak_cid, _) = ipc
        .channel_call(c_leak, b"leak-test", &[], 1000, &mut alloc)
        .unwrap();
    let lmsg = ipc.channel_receive(s_leak, &mut alloc).unwrap().unwrap();
    let ltok = lmsg.reply_token.unwrap();
    assert_eq!(ipc.drop_reply_token(server, ltok, &mut alloc), Ok(true));
    assert_eq!(ipc.leaks().len(), 1);
    assert_eq!(
        ipc.call_terminal(leak_cid).unwrap(),
        Some(&CallTerminal::PeerClosed)
    );
    assert_eq!(
        ipc.channel_reply(server, ltok, b"late", &[], &mut alloc),
        Err(ChannelError::StaleToken)
    );

    // fos-hh7k + fos-bvo4: suspend + cancel + fenced resume refusal + PL-ipc direct-switch loop!
    let port = PortKey(55);
    ipc.bind_endpoint_to_port(s_ep, port).unwrap();
    let pl = ipc
        .run_pl_ipc_direct_switch_loop(c_ep, s_ep, server, ReceiveScope::Port(port), 16, &mut alloc)
        .unwrap();
    assert_eq!(pl.direct_switches, 16);
    assert_eq!(pl.queued_fallbacks, 0);
    assert_eq!(pl.direct_switch_pct, 100);

    // DEC-53: mismatched upgrade nonce refused cleanly!
    let req_a = SharedRingUpgradeRequest {
        schema_hash: 0xAA,
        max_messages: 16,
        max_bytes: 256,
        pairing_nonce: 1,
        mode: SharedRingMode::Ordinary,
        peer_named_in_manifest: true,
        admitted_explicit_multi_level: false,
    };
    let req_b_bad = SharedRingUpgradeRequest {
        pairing_nonce: 2,
        ..req_a
    };
    assert_eq!(ipc.ring_channel_upgrade(c_ep, req_a), Ok(false));
    assert_eq!(
        ipc.ring_channel_upgrade(s_ep, req_b_bad),
        Err(ChannelError::UpgradeParameterMismatch)
    );
    assert_eq!(ipc.ring_channel_upgrade(s_ep, req_a), Ok(true));
    assert_eq!(
        ipc.transfer_endpoint(c_ep),
        Err(ChannelError::SharedRingNonTransferable)
    );

    ipc.verify_invariants().unwrap();
    verify_nuc08_unit_suite();
}

fn verify_nuc08_unit_suite() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{
        CompletionRing, CqeStatus, OpId, RingError, RingPageLayout, SQE_FLAG_LINK, Sqe, SqeOp,
        ring_distance, ring_slot,
    };

    // Exhaustive wraparound ring-index arithmetic check across u32::MAX boundary!
    for cap in [2u32, 4, 8, 16, 64] {
        for base in [0u32, 1, cap - 1, u32::MAX - cap, u32::MAX - 1, u32::MAX] {
            for len in 0..=cap {
                let tail = base.wrapping_add(len);
                assert_eq!(ring_distance(tail, base), len);
                assert!(ring_slot(tail, cap) < cap as usize);
            }
        }
    }

    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let lbl = LabelSet::new(1, 8, 0, 1);

    // Linked chain failure cascade: pre-cancel entry 0 of 2-op LINK chain -> BOTH receive Cancelled,
    // NEITHER is dispatched!
    let mut ring =
        CompletionRing::try_new(layout, 4, 4, 3, 1, 1, u32::MAX - 1, &mut alloc).unwrap();
    let s0 = ring.user_publish_sqe(Sqe::nop(1, SQE_FLAG_LINK)).unwrap();
    let _s1 = ring.user_publish_sqe(Sqe::nop(2, 0)).unwrap();
    assert_eq!(ring.cancel_position(3, s0, 0, &mut alloc), Ok(true));
    let out = ring
        .ring_enter(1, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    assert_eq!(out.admitted, 2);
    assert_eq!(out.pre_cancelled, 1);
    assert!(!ring.op_dispatched(OpId(0)).unwrap());
    assert!(!ring.op_dispatched(OpId(1)).unwrap());
    assert_eq!(ring.unread_cqes(), 2);
    assert_eq!(
        ring.peek_unread_cqe(0).unwrap().status,
        CqeStatus::Cancelled
    );
    assert_eq!(
        ring.peek_unread_cqe(1).unwrap().status,
        CqeStatus::Cancelled
    );
    // Corrupt proposed sq_tail beyond capacity refused!
    ring.user_index.sq_tail.value = ring.header().sq_head.wrapping_add(9);
    assert_eq!(
        ring.ring_enter(1, 1, 1, Rights::READ, lbl, 0, &mut alloc),
        Err(RingError::CorruptProposedSqTail)
    );
    // Address-space incarnation mismatch refused!
    ring.user_index.sq_tail.value = ring.header().sq_head;
    assert_eq!(
        ring.ring_enter(99, 1, 1, Rights::READ, lbl, 0, &mut alloc),
        Err(RingError::AddressSpaceIncarnationMismatch)
    );
    // Multishot ADD_CREDITS live op succeeds; zero credits fails!
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 50,
            flags: 0,
            op: SqeOp::TimerMultishot {
                interval_ns: 5,
                initial_credits: 1,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.ring_enter(1, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    let op_gen = ring.op_generation(OpId(2)).unwrap();
    assert_eq!(
        ring.add_credits(OpId(2), op_gen, 0),
        Err(RingError::InvalidCredits)
    );
    assert_eq!(ring.add_credits(OpId(2), op_gen, 2), Ok(3));
    assert_eq!(ring.op_credits_remaining(OpId(2)), Ok(3));
    ring.close_and_drain(0, &mut alloc).unwrap();
    ring.verify_invariants(true).unwrap();
    verify_nuc17_unit_suite();
}

fn verify_nuc17_unit_suite() {
    use fos_nucleus_region::gateway::{
        AbiErr, AbiOutcome, ControlPage, GATEWAY_STUB_STRIDE, GatewayDispatcher, GatewayMapping,
        NATIVE_ABI_VERSION, NATIVE_CALL_TABLE, Personality, ProcessSpace, TeamPage,
        TrapDisposition, TrapRequest, bounded_team_deferral_ns, gateway_checkpoint,
        gateway_clock_read, run_abi_fuzz_campaign,
    };

    let gw = GatewayMapping {
        base_va: 0x0000_7FFF_F000_0000,
        mapping_id: 0x5EA1,
        sealed: true,
        pinned: true,
    };
    let mut disp = GatewayDispatcher::new();
    let mut native = ProcessSpace::new(1, Personality::Native, Some(gw)).unwrap();
    // First process_exit(42) wins; second exit(99) cannot overwrite!
    let exit_req = TrapRequest {
        trap_pc: gw.base_va + 8 * GATEWAY_STUB_STRIDE,
        observed_mapping_id: gw.mapping_id,
        observed_as_gen: native.as_generation,
        abi_version: NATIVE_ABI_VERSION,
        call_number: 8,
        handle: 42,
        arg_size_bytes: 8,
        unknown_tail_nonzero: false,
        reserved_flags: 0,
        call_deadline_expired: false,
        cx_deadline_expired: false,
        audit_degraded: false,
        ring_gen_operand: None,
    };
    // Routing failures must precede every side effect, including the
    // caller's CPU debit. Check the callback independently of counters.
    let mut live = GatewayDispatcher::new();
    let mut calls = 0;
    for rejected in [
        TrapRequest {
            observed_as_gen: 0,
            ..exit_req
        },
        TrapRequest {
            observed_mapping_id: 0,
            ..exit_req
        },
        TrapRequest {
            trap_pc: gw.base_va,
            ..exit_req
        },
        TrapRequest {
            reserved_flags: 1,
            ..exit_req
        },
        TrapRequest {
            abi_version: u32::MAX,
            ..exit_req
        },
        TrapRequest {
            cx_deadline_expired: true,
            ..exit_req
        },
        TrapRequest {
            call_deadline_expired: true,
            ..exit_req
        },
        TrapRequest {
            ring_gen_operand: Some(9),
            ..exit_req
        },
    ] {
        let result = live.dispatch_with(&mut native, &rejected, |_, _| {
            calls += 1;
            AbiOutcome::Ok(42)
        });
        assert!(!matches!(
            result,
            TrapDisposition::NativeDispatched {
                outcome: AbiOutcome::Ok(_),
                ..
            }
        ));
    }
    assert_eq!((calls, live.privileged_dispatches()), (0, 0));
    for outcome in [
        AbiOutcome::Ok(0x1_0000_0001),
        AbiOutcome::Err(AbiErr::BadHandle),
        AbiOutcome::Cancelled(CancelKind::Deadline),
        AbiOutcome::Panicked(fos_nucleus_region::gateway::PanicOrigin::ThreadFault),
    ] {
        assert_eq!(
            live.dispatch_with(&mut native, &exit_req, |_, desc| {
                calls += 1;
                assert_eq!(desc.number, 8);
                outcome
            }),
            TrapDisposition::NativeDispatched {
                call_name: "process_exit",
                outcome
            }
        );
    }
    assert_eq!((calls, live.privileged_dispatches()), (4, 4));
    assert_eq!(
        disp.dispatch_trap(&mut native, &exit_req),
        TrapDisposition::NativeDispatched {
            call_name: "process_exit",
            outcome: AbiOutcome::Ok(42),
        }
    );
    assert_eq!(
        disp.dispatch_trap(
            &mut native,
            &TrapRequest {
                handle: 99,
                ..exit_req
            }
        ),
        TrapDisposition::NativeDispatched {
            call_name: "process_exit",
            outcome: AbiOutcome::Ok(42),
        }
    );
    // Stub mismatch (trap_pc for call 0, call_number = 8) rejected!
    assert_eq!(
        disp.dispatch_trap(
            &mut native,
            &TrapRequest {
                trap_pc: gw.base_va,
                call_number: 8,
                ..exit_req
            }
        ),
        TrapDisposition::NativeDispatched {
            call_name: "unknown",
            outcome: AbiOutcome::Err(AbiErr::NotImplemented),
        }
    );
    // Control & Team page helpers + 512-iteration ABI fuzz oracle!
    let cp = ControlPage {
        generation: 1,
        cancel_pending: false,
        cancel_kind: None,
        coarse_budget_cost: 10,
        coarse_budget_cpu: 100,
        deadline_ns: u64::MAX,
        cpu_id: 0,
        team_generation: 1,
        team_running: false,
        clone_generation: 1,
        clock_now_ns: 777,
    };
    assert_eq!(gateway_clock_read(&cp), 777);
    assert_eq!(gateway_checkpoint(&cp), AbiOutcome::Ok(0));
    assert_eq!(
        bounded_team_deferral_ns(
            &TeamPage {
                barrier_mark: 1,
                requested_deferral_ns: 100_000,
            },
            10_000
        ),
        10_000
    );
    assert_eq!(NATIVE_CALL_TABLE.len(), 27);
    assert_eq!(run_abi_fuzz_campaign(0x1234_5678, 512), Ok(512));

    // Fresh-eyes hardening regressions across channel.rs, ring.rs, and gateway.rs!
    verify_fresh_eyes_hardening_regressions();
}

/// A call that is made counts even if its trace entry finds no memory, and the lost entry is
/// counted (`fos-gmu0o.19`). A call refused for lack of memory leaves neither.
#[test]
fn fos_gmu0o_19_lost_call_traces_are_counted() {
    use fos_nucleus_region::channel::{CallId, ChannelError, IpcRuntime, ThreadConfig};
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
    const CALLS: usize = 9;
    let budget = &mut AllocBudget::unlimited();
    let mut lost = 0;
    for nth in 1.. {
        let mut reached = false;
        for mut out in [AllocBudget::fail_on(nth), AllocBudget::fail_from(nth)] {
            let mut ipc = IpcRuntime::new(1);
            let config = |home_region| ThreadConfig {
                principal: PrincipalRef::default(),
                home_region,
                cpu_id: 0,
                affinity_mask: 1,
                security_tag: 1,
                smt_sibling_tag: None,
                team_id: 0,
                lease_epoch: 1,
                priority: 4,
                budget_cost: 0,
                budget_cpu: 0,
                label: LabelSet::new(0, 0, 0, 1),
                dispatcher: None,
            };
            let from = ipc.spawn_thread(config(1), budget).unwrap();
            let to = ipc.spawn_thread(config(2), budget).unwrap();
            let (from, to) = ipc.create_channel(from, to, CALLS, 16, 1, budget).unwrap();
            let told =
                |ipc: &IpcRuntime| ipc.dispatch_trace().len() as u64 + ipc.dispatch_trace_dropped();
            for call in 0..CALLS {
                let made = match ipc.channel_call(from, b"?", &[], 1000, &mut out) {
                    Err(ChannelError::OutOfMemory) => {
                        assert_eq!(told(&ipc), call as u64, "allocation {nth}");
                        ipc.channel_call(from, b"?", &[], 1000, budget)
                    }
                    made => made,
                };
                assert_eq!(made.unwrap().0, CallId(call));
                assert_eq!(told(&ipc), call as u64 + 1, "allocation {nth}");
            }
            for call in 0..CALLS {
                let heard = ipc.channel_receive(to, budget).unwrap().unwrap();
                assert_eq!(heard.call_id, Some(CallId(call)), "allocation {nth}");
            }
            assert!(ipc.channel_receive(to, budget).unwrap().is_none());
            ipc.verify_invariants().unwrap();
            lost += ipc.dispatch_trace_dropped();
            reached |= out.allocations >= nth;
        }
        if !reached {
            break;
        }
    }
    assert!(lost > 0);
}

/// A send permit keeps a place in the peer's queue and the memory for it. Its record serves again
/// after that, but an old permit does not (`fos-gmu0o.19`).
#[test]
fn fos_gmu0o_19_a_send_permit_keeps_its_place_and_its_memory() {
    use fos_nucleus_region::channel::{ChannelError, IpcRuntime, MsgPayload, ThreadConfig};
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
    const PLACES: u8 = 9;
    let text = |b: u8| MsgPayload::try_from_slice(&[b], &mut AllocBudget::unlimited()).unwrap();
    let used = ChannelError::PermitAlreadyUsed;
    // The memory of a queue grows in steps, so try each number of permits beside plain messages.
    for kept in 0..=PLACES {
        let budget = &mut AllocBudget::unlimited();
        let mut ipc = IpcRuntime::new(1);
        let config = |home_region| ThreadConfig {
            principal: PrincipalRef::default(),
            home_region,
            cpu_id: 0,
            affinity_mask: 1,
            security_tag: 1,
            smt_sibling_tag: None,
            team_id: 0,
            lease_epoch: 1,
            priority: 4,
            budget_cost: 0,
            budget_cpu: 0,
            label: LabelSet::new(0, 0, 0, 1),
            dispatcher: None,
        };
        let from = ipc.spawn_thread(config(1), budget).unwrap();
        let to = ipc.spawn_thread(config(2), budget).unwrap();
        let ends = ipc.create_channel(from, to, usize::from(PLACES), 16, 1, budget);
        let (from, to) = ends.unwrap();

        let permits: Vec<_> = (0..kept)
            .map(|_| ipc.reserve_send_permit(from, budget).unwrap())
            .collect();
        for nth in kept..PLACES {
            let sent = ipc.channel_send_payload(None, from, text(nth), &[], budget);
            assert!(sent.is_ok(), "{kept} {nth} {sent:?}");
        }
        let full = ChannelError::QueueFull;
        let sent = ipc.channel_send_payload(None, from, text(99), &[], budget);
        assert_eq!(sent, Err(full), "{kept}");
        let more = ipc.reserve_send_permit(from, budget);
        assert_eq!(more, Err(full), "{kept}");

        let none = &mut AllocBudget::fail_on(1);
        for (&permit, nth) in permits.iter().zip(0..) {
            let sent = ipc.channel_send_payload(Some(permit), from, text(nth), &[], none);
            assert!(sent.is_ok(), "{kept} {nth} {sent:?}");
        }
        for wanted in (kept..PLACES).chain(0..kept) {
            let heard = ipc.channel_receive(to, budget).unwrap().unwrap();
            assert_eq!(heard.payload.as_slice(), [wanted], "{kept}");
        }

        // However many messages a program sends, the kernel keeps no more records of them.
        let Some(&old) = permits.first() else {
            continue;
        };
        for _ in 0..100 {
            let permit = ipc.reserve_send_permit(from, none).unwrap();
            assert_eq!(ipc.abort_send_permit(permit), Ok(()));
        }
        assert_eq!(none.allocations, 0);

        let new = ipc.reserve_send_permit(from, none).unwrap();
        let sent = ipc.channel_send_payload(Some(old), from, text(99), &[], none);
        assert_eq!(sent, Err(used));
        assert_eq!(ipc.abort_send_permit(old), Err(used));
        // It is no permit for the other direction either.
        let sent = ipc.channel_send_payload(Some(new), to, text(99), &[], none);
        assert_eq!(sent, Err(used));
        let sent = ipc.channel_send_payload(Some(new), from, text(7), &[], none);
        assert!(sent.is_ok(), "{sent:?}");
        assert_eq!(ipc.abort_send_permit(new), Err(used));
        let heard = ipc.channel_receive(to, budget).unwrap().unwrap();
        assert_eq!(heard.payload.as_slice(), [7]);
        assert!(ipc.channel_receive(to, budget).unwrap().is_none());
        // Every place is free again.
        for _ in 0..PLACES {
            assert!(ipc.reserve_send_permit(from, budget).is_ok());
        }
    }
}

fn verify_fresh_eyes_hardening_regressions() {
    use fos_nucleus_object::ObjectKind;
    use fos_nucleus_region::channel::{
        ChannelError, DispatchPath, HandleTransferItem, IpcRuntime, ReceiveScope,
        SealedDispatcherProfile, ThreadConfig,
    };
    use fos_nucleus_region::cx::{LabelSet, PrincipalRef};
    use fos_nucleus_region::gateway::{
        AbiErr, AbiOutcome, GATEWAY_STUB_STRIDE, GatewayDispatcher, GatewayMapping,
        NATIVE_ABI_VERSION, Personality, ProcessSpace, TrapDisposition, TrapRequest,
    };
    use fos_nucleus_region::ring::{
        CompletionRing, CqeError, CqeStatus, OpId, RegBufState, RingError, RingPageLayout, Sqe,
        SqeOp,
    };

    let mut alloc = AllocBudget::unlimited();
    let lbl = LabelSet::new(1, 8, 0, 1);

    // 1. Multi-page writable alias bypass MUST be refused (`pfn=0x0F`, `len=8192` hits `kernel_header_pfn=0x10`)!
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let mut ring = CompletionRing::try_new(layout, 4, 4, 1, 1, 1, 0, &mut alloc).unwrap();
    assert_eq!(
        ring.register_buffer(0x0F, 8192, true, &mut alloc),
        Err(RingError::WritableAliasToAuthoritativePage)
    );
    assert_eq!(
        ring.register_buffer(0x50, 0, true, &mut alloc),
        Err(RingError::InvalidCapacity)
    );
    // 2. Cancelled InFlight ReadRegisteredBuf MUST release its slot back to Free with bumped generation!
    let (bslot, bgen) = ring.register_buffer(0x50, 4096, true, &mut alloc).unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 77,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: bgen,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(1, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    assert_eq!(
        ring.buffer_slot(bslot).unwrap().state,
        RegBufState::InFlight(OpId(0))
    );
    // Second concurrent read into the same InFlight buffer MUST be consumed with a FaultDenied
    // (`BufferInUseByReader`) CQE without wedging the ring or disturbing OpId(0), and a trailing
    // valid NOP MUST complete Ok!
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 78,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: bgen,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(79, 0)).unwrap();
    let busy_out = ring
        .ring_enter(1, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    assert_eq!(busy_out.admitted, 2);
    let c0 = ring.peek_unread_cqe(0).unwrap();
    let c1 = ring.peek_unread_cqe(1).unwrap();
    assert_eq!(c0.user_data, 78);
    assert_eq!(c0.status, CqeStatus::FaultDenied);
    assert_eq!(c0.error, Some(CqeError::BufferInUseByReader));
    assert_eq!(c1.user_data, 79);
    assert_eq!(c1.status, CqeStatus::Ok);
    assert_eq!(
        ring.buffer_slot(bslot).unwrap().state,
        RegBufState::InFlight(OpId(0))
    );
    ring.complete_op(OpId(0), 0, CqeStatus::Cancelled, 0, &mut alloc)
        .unwrap();
    let after_cancel = ring.buffer_slot(bslot).unwrap();
    assert_eq!(after_cancel.state, RegBufState::Free);
    assert_eq!(after_cancel.generation, bgen + 1);

    // 3. channel_receive OOM during handle installation MUST NOT drop the message or advance seq!
    let mut ipc = IpcRuntime::new(1);
    let disp = SealedDispatcherProfile {
        adopt_on_receive: true,
        recovery_unit_id: 1,
        supervisor_continuation: 0x1111,
        reserved_grace_cpu: 10,
        supervisory_grace_window: 50,
    };
    let mk = |slot: u32, reg: usize, d: Option<SealedDispatcherProfile>| ThreadConfig {
        principal: PrincipalRef {
            slot,
            generation: 1,
            stable_id: 3000 + u64::from(slot),
        },
        home_region: reg,
        cpu_id: 0,
        affinity_mask: 0xF,
        security_tag: 10,
        smt_sibling_tag: Some(10),
        team_id: 1,
        lease_epoch: 1,
        priority: 4,
        budget_cost: 100,
        budget_cpu: 1000,
        label: lbl,
        dispatcher: d,
    };
    let a = ipc.spawn_thread(mk(0, 1, None), &mut alloc).unwrap();
    let b = ipc.spawn_thread(mk(1, 2, Some(disp)), &mut alloc).unwrap();
    ipc.register_private_release_key(b, 0x99, &mut alloc)
        .unwrap();
    let (ep_a, ep_b) = ipc.create_channel(a, b, 4, 256, 4, &mut alloc).unwrap();
    let h = ipc
        .insert_handle(
            a,
            ObjectKind::File,
            Rights::READ.union(Rights::TRANSFER),
            lbl,
            &mut alloc,
        )
        .unwrap();
    ipc.channel_send_one_way(
        None,
        ep_a,
        b"oom-safe",
        &[HandleTransferItem {
            handle: h,
            requested_rights: Rights::READ,
        }],
        &mut alloc,
    )
    .unwrap();
    let mut oom = AllocBudget::fail_on(1);
    assert_eq!(
        ipc.channel_receive(ep_b, &mut oom).err(),
        Some(ChannelError::OutOfMemory)
    );
    // Retry with budget succeeds and delivers the exact intact message + handle!
    let msg = ipc.channel_receive(ep_b, &mut alloc).unwrap().unwrap();
    assert_eq!(msg.payload.as_slice(), b"oom-safe");
    assert_eq!(msg.handles.len(), 1);

    // 4. Tombstone supervisory_deadline expiry quarantines the activation!
    ipc.park_receive(b, ReceiveScope::Endpoint(ep_b)).unwrap();
    let (cid, path) = ipc
        .channel_call(ep_a, b"sup-dead", &[], 500, &mut alloc)
        .unwrap();
    assert!(matches!(path, DispatchPath::DirectSwitch { .. }));
    ipc.cancel_call(cid, CancelKind::User).unwrap();
    let tomb = ipc.current_activation(b).unwrap().unwrap();
    // Advance clock past supervisory_grace_window (50) -> tombstone_private_release MUST quarantine!
    ipc.advance_clock(60);
    assert_eq!(
        ipc.tombstone_private_release(b, tomb, 0x99, 1),
        Err(ChannelError::BudgetExhausted)
    );
    assert_eq!(ipc.thread_quarantined_restarts(b), Ok(1));
    assert_eq!(
        ipc.cx_exit_finish(b, tomb),
        Err(ChannelError::ActivationFenced)
    );
    ipc.verify_invariants().unwrap();

    // 5. Linux ProcessSpace refuses attach_handle AND trapping onto CallKind::NoTrap (`clock_read`) returns Unsupported!
    let mut linux = ProcessSpace::new(10, Personality::Linux, None).unwrap();
    assert_eq!(
        linux.attach_handle(1, &mut alloc),
        Err(AbiErr::AccessDenied)
    );
    let gw = GatewayMapping {
        base_va: 0x0000_7FFF_F000_0000,
        mapping_id: 0x1234,
        sealed: true,
        pinned: true,
    };
    let mut native = ProcessSpace::new(11, Personality::Native, Some(gw)).unwrap();
    let mut gdisp = GatewayDispatcher::new();
    let trap_clock = TrapRequest {
        trap_pc: gw.base_va + 25 * GATEWAY_STUB_STRIDE,
        observed_mapping_id: gw.mapping_id,
        observed_as_gen: native.as_generation,
        abi_version: NATIVE_ABI_VERSION,
        call_number: 25,
        handle: 0,
        arg_size_bytes: 8,
        unknown_tail_nonzero: false,
        reserved_flags: 0,
        call_deadline_expired: false,
        cx_deadline_expired: false,
        audit_degraded: false,
        ring_gen_operand: None,
    };
    assert_eq!(
        gdisp.dispatch_trap(&mut native, &trap_clock),
        TrapDisposition::NativeDispatched {
            call_name: "clock_read",
            outcome: AbiOutcome::Err(AbiErr::Unsupported),
        }
    );
    assert_eq!(gdisp.privileged_dispatches(), 0);

    // 6. VirtqueueGuard: refuse submit/reap/GPU-backing/net-control while reset_in_progress is true!
    {
        use fos_nucleus_region::virtqueue_guard::{
            DmaDirection, GuardDescRequest, GuardError, MsixWindow, VIRTIO_F_VERSION_1,
            VIRTIO_NET_F_CTRL_VQ, VIRTIO_NET_F_MQ, VirtioDeviceClass, VirtqueueGuard,
        };
        let msix = MsixWindow {
            table_pa: 0xFEB0_2000,
            table_len: 0x1000,
            pba_pa: 0xFEB0_3000,
            pba_len: 0x1000,
        };
        let mut vg = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Net,
            false,
            VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ,
            true,
            false,
            msix,
            2,
        )
        .unwrap();
        let rw = Rights::READ.union(Rights::WRITE);
        for (h, pfn) in [(1, 0x100), (2, 0x101), (3, 0x102), (4, 0x200)] {
            vg.register_buffer(h, pfn, 4096, rw, false, false, &mut alloc)
                .unwrap();
        }
        vg.create_guarded_queue(0, 4, 1, 2, 3, &mut alloc).unwrap();
        let req = [GuardDescRequest {
            buf_handle: 4,
            offset: 0,
            len: 64,
            direction: DmaDirection::DeviceWrite,
        }];
        let (head, _) = vg.poll_submit_chain(0, &req, &mut alloc).unwrap();
        let ep = vg.begin_device_reset(false);
        assert_eq!(
            vg.poll_submit_chain(0, &req, &mut alloc),
            Err(GuardError::QueueQuarantined)
        );
        assert_eq!(
            vg.reap_used_element(0, 1, u32::from(head), 64, None, &mut alloc),
            Err(GuardError::QueueQuarantined)
        );
        assert_eq!(
            vg.gpu_attach_backing(7, 0, 4, 0, 64, 1, false, &mut alloc),
            Err(GuardError::QueueQuarantined)
        );
        assert_eq!(
            vg.authorize_net_control(&[4, 0, 2, 0], &mut alloc),
            Err(GuardError::InvalidMqCommand)
        );
        vg.complete_verified_reset(ep, true, &mut alloc).unwrap();
        vg.verify_invariants().unwrap();
    }

    // 7. IpcRuntime: server trapped in a DetachedCancelled tombstone CANNOT bypass the fence via
    //    cx_enter_activation or transfer_reply_token!
    {
        let mut ipc2 = IpcRuntime::new(1);
        let c1 = ipc2.spawn_thread(mk(10, 1, None), &mut alloc).unwrap();
        let srv = ipc2
            .spawn_thread(mk(11, 2, Some(disp)), &mut alloc)
            .unwrap();
        let helper = ipc2
            .spawn_thread(mk(12, 3, Some(disp)), &mut alloc)
            .unwrap();
        let (c_ep, s_ep) = ipc2.create_channel(c1, srv, 8, 256, 4, &mut alloc).unwrap();
        // Call 1: adopt and suspend so we have a valid Suspended activation on `srv`.
        let (_cid1, _) = ipc2
            .channel_call(c_ep, b"first", &[], 1000, &mut alloc)
            .unwrap();
        let m1 = ipc2.channel_receive(s_ep, &mut alloc).unwrap().unwrap();
        let tok1 = m1.reply_token.unwrap();
        let act1 = ipc2.adopt_received_message(srv, &m1, &mut alloc).unwrap();
        ipc2.cx_exit_suspend(srv, act1).unwrap();
        // Call 2: adopt and cancel so `srv` now sits inside a DetachedCancelled tombstone!
        let (cid2, _) = ipc2
            .channel_call(c_ep, b"second", &[], 1000, &mut alloc)
            .unwrap();
        let m2 = ipc2.channel_receive(s_ep, &mut alloc).unwrap().unwrap();
        let _act2 = ipc2.adopt_received_message(srv, &m2, &mut alloc).unwrap();
        ipc2.cancel_call(cid2, CancelKind::User).unwrap();
        assert_eq!(
            ipc2.cx_enter_activation(srv, act1, &mut alloc),
            Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
        );
        assert_eq!(
            ipc2.transfer_reply_token(srv, helper, tok1),
            Err(ChannelError::DetachedCancelledOnlyReleaseAllowed)
        );
        let tomb2 = ipc2.current_activation(srv).unwrap().unwrap();
        ipc2.cx_exit_finish(srv, tomb2).unwrap();
        // After cleanly exiting the tombstone, entering act1 and transferring tok1 succeed!
        ipc2.cx_enter_activation(srv, act1, &mut alloc).unwrap();
        let _tok1_h = ipc2.transfer_reply_token(srv, helper, tok1).unwrap();
        ipc2.verify_invariants().unwrap();
    }

    // 8. DriverFramework: interrupt_arm refuses unmasking on quarantined, topology-fenced, and
    //    permanently faulted devices; crash_and_quarantine refuses permanently faulted devices!
    {
        use fos_nucleus_region::drv_framework::{DriverFramework, DrvError};
        let mut fw = DriverFramework::new();
        fw.discover_function(1, 0x0100, 1, 1, true, 1, &mut alloc)
            .unwrap();
        let tg = fw.topology_gen();
        fw.admit_isolation_group(&[1], tg).unwrap();
        fw.bind_irq(1, 1, &mut alloc).unwrap();
        fw.interrupt_arm(1, 0).unwrap();
        assert!(!fw.irq(1).unwrap().masked);
        // Crash & quarantine -> IRQ must stay masked and interrupt_arm MUST refuse!
        let _ = fw.crash_and_quarantine(1, &mut alloc).unwrap();
        assert!(fw.irq(1).unwrap().masked);
        assert_eq!(fw.interrupt_arm(1, 0), Err(DrvError::RetirementNotProven));
        assert!(fw.irq(1).unwrap().masked);
        // Trusted reset -> re-arm succeeds; topology change -> masked & interrupt_arm refuses!
        fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc)
            .unwrap();
        fw.interrupt_arm(1, 0).unwrap();
        let _ = fw.on_topology_change();
        assert_eq!(fw.interrupt_arm(1, 0), Err(DrvError::TopologyStale));
        assert!(fw.irq(1).unwrap().masked);
        // Re-admit and exceed restart limit -> permanently faulted -> interrupt_arm & crash refuse!
        let tg2 = fw.topology_gen();
        fw.admit_isolation_group(&[1], tg2).unwrap();
        let _ = fw.crash_and_quarantine(1, &mut alloc).unwrap();
        assert_eq!(
            fw.trusted_reset_and_restore_routing(1, true, true, true, true, true, &mut alloc),
            Err(DrvError::RestartLimitExceeded)
        );
        assert_eq!(fw.interrupt_arm(1, 0), Err(DrvError::DeviceFaulted));
        assert_eq!(
            fw.crash_and_quarantine(1, &mut alloc),
            Err(DrvError::DeviceFaulted)
        );
        fw.verify_invariants().unwrap();
    }

    // 9. SocketRuntime: close_region cancels pending reader waiters on closed sockets so none strand!
    {
        use fos_nucleus_region::socket_obj::{
            RegionNetLifecycle, SOCK_RIGHT_RECV, SOCK_RIGHT_SEND, SocketAddr, SocketKind,
            SocketRuntime, WaitTerminal,
        };
        let mut srt = SocketRuntime::new();
        srt.register_region(1, &mut alloc).unwrap();
        let sid = srt
            .create_socket(
                1,
                SocketKind::StreamNativePeer {
                    remote: SocketAddr {
                        ip: [10, 0, 0, 2],
                        port: 8080,
                    },
                },
                SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
                &[],
                &mut alloc,
            )
            .unwrap();
        let wid = srt.register_recv_waiter(sid, &mut alloc).unwrap();
        assert_eq!(srt.active_waiter_count(), 1);
        assert_eq!(srt.close_region(1), Ok(RegionNetLifecycle::Closed));
        assert_eq!(srt.active_waiter_count(), 0);
        assert_eq!(srt.waiter_terminal(wid), Ok(WaitTerminal::Cancelled));
        srt.verify_invariants().unwrap();
    }

    // 10. InitSupervisor: full audit pool refuses stop_service_clean BEFORE tearing down region/process!
    {
        use fos_nucleus_region::bootfs::{
            BootfsArchive, BootfsInput, MODE_EXEC, MODE_READ, build_bootfs,
        };
        use fos_nucleus_region::elf_loader::{
            DEFAULT_PIE_LOAD_BIAS, ET_DYN, PF_R, PF_X, TargetIsa, build_minimal_elf64_image,
        };
        use fos_nucleus_region::init_supervisor::{
            InitError, KernelServiceError, KernelServiceLaunchSpec, KernelServiceSupervisor,
            RestartPolicy, ServiceManifest,
        };
        use fos_nucleus_region::process::ProcessManager;
        use fos_nucleus_region::{Budget, ROOT_REGION, RegionRuntime};

        let elf = build_minimal_elf64_image(
            TargetIsa::X86_64,
            ET_DYN,
            0x0,
            0x1000,
            b"\x48\xc7\xc0\x3c\x00\x00\x00\x0f\x05",
            PF_R | PF_X,
            true,
            false,
            None,
            &mut alloc,
        )
        .unwrap();
        let inputs = [BootfsInput {
            path: "/bin/svc",
            mode: MODE_READ | MODE_EXEC,
            body: elf.as_slice(),
        }];
        let built = build_bootfs(&inputs, &mut alloc).unwrap();
        let mut bootfs =
            BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc)
                .unwrap();
        let sealed = bootfs.open_sealed("/bin/svc", &mut alloc).unwrap();
        // Exact ordinary_capacity = 2 (ServiceStart + ServiceReady), init_reserve = 0, pinned = false.
        let mut ksup = KernelServiceSupervisor::new(Rights::READ.bits(), 1, None, 2, 0);
        let manifest = ServiceManifest::new(
            77,
            b"svc",
            Rights::READ.bits(),
            &[],
            &[],
            RestartPolicy::Permanent,
            2,
            100,
            5,
            20,
            false,
            false,
        )
        .unwrap()
        .with_artifact_digest(sealed.file_hash);
        ksup.register_manifest(manifest, &mut alloc).unwrap();
        ksup.validate_and_plan_boot_order(&mut alloc).unwrap();
        let root_budget = Budget {
            cpu: 128,
            memory_guarantee: 64,
            memory_limit: 64,
            priority_ceiling: 7,
            ..Budget::cost(100)
        };
        let mut regions = RegionRuntime::with_budget(root_budget, true, 4096, &mut alloc).unwrap();
        let mut procs = ProcessManager::try_new(ROOT_REGION, &mut alloc).unwrap();
        let svc_grant = Budget {
            cpu: 16,
            memory_guarantee: 4,
            memory_limit: 4,
            priority_ceiling: 4,
            ..Budget::cost(10)
        };
        let launch = KernelServiceLaunchSpec {
            service_id: 77,
            bootfs_path: "/bin/svc",
            isa: TargetIsa::X86_64,
            pie_load_bias: DEFAULT_PIE_LOAD_BIAS,
            region_grant: svc_grant,
            max_handle_slots: 8,
            argv: &["/bin/svc"],
            envp: &[],
            stack_top: 0x0000_7FFF_F000_0000,
            vdso_base: 0x0000_7FFF_E000_0000,
            random_bytes: [1u8; 16],
            service_mailbox_initial: 1,
        };
        // Regression: OOM during audit/roots/bindings pre-reservation MUST fail atomically before
        // mutating InitSupervisor, RegionRuntime, or ProcessManager!
        let mut oom_budget = AllocBudget::fail_on(1);
        assert_eq!(
            ksup.launch_service(
                &launch,
                &mut bootfs,
                built.image.as_slice(),
                &mut regions,
                &mut procs,
                1,
                &mut oom_budget,
            ),
            Err(KernelServiceError::Init(InitError::OutOfMemory))
        );
        assert!(ksup.active_instance(77).is_none());
        assert_eq!(
            ksup.supervisor().service_slot(77).unwrap().active_instances,
            0
        );
        ksup.verify_all_invariants(&regions, &procs).unwrap();
        let _inst = ksup
            .launch_service(
                &launch,
                &mut bootfs,
                built.image.as_slice(),
                &mut regions,
                &mut procs,
                1,
                &mut alloc,
            )
            .unwrap();
        ksup.mark_service_ready(77, 2, &mut alloc).unwrap();
        // Audit pool is now 2/2 full! stop_service_clean MUST fail closed BEFORE closing region/process!
        assert_eq!(
            ksup.stop_service_clean(77, &mut regions, &mut procs, 3, &mut alloc),
            Err(KernelServiceError::Init(InitError::OrdinaryAuditFull))
        );
        assert!(ksup.active_instance(77).is_some());
        ksup.verify_all_invariants(&regions, &procs).unwrap();
        // After draining audit to serial sink, stop_service_clean succeeds cleanly!
        ksup.supervisor_mut().drain_to_serial_sink();
        ksup.stop_service_clean(77, &mut regions, &mut procs, 4, &mut alloc)
            .unwrap();
        ksup.verify_all_invariants(&regions, &procs).unwrap();
    }

    // NUC.11 G1 (`fos-fn8tz`) & NUC.20 G1 (`fos-l1jou`) focused unit & negative controls!
    verify_nuc11_and_nuc20_unit_suite();
}

fn verify_nuc11_and_nuc20_unit_suite() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::finalizer::{
        BudgetPacer, FinalizerError, FinalizerRuntime, GuestPhase, PREEMPTION_POINT_BOUND,
        PerCpuEscrow, TEARDOWN_RESERVE_PER_MAPPING,
    };
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::process::{
        MAPPING_BYTES, ProcessError, ProcessHygiene, ProcessManager, ProcessMapping,
        SpawnHandleEntry, SpawnParent, SpawnSpec,
    };

    let mut alloc = AllocBudget::unlimited();
    let lbl = LabelSet::new(1, 0xFF, 1, 1);

    // NUC.11: parent cannot exit while child process under its root_region is still live;
    // NO_DUMP mapping forbids template_create; duplicate target slot refused; distinct unbacked (0)
    // mappings are NOT accidentally wiped when another unbacked mapping has wipe_on_clone = true!
    let mut pm = ProcessManager::try_new(ROOT_REGION, &mut alloc).unwrap();
    let (g1, g1_gen) = pm
        .register_grant(50, Rights::READ, lbl, &mut alloc)
        .unwrap();
    let dup_handles = [
        SpawnHandleEntry {
            target_slot: 0,
            grant_id: g1,
            expected_gen: g1_gen,
            requested_rights: Rights::READ,
        },
        SpawnHandleEntry {
            target_slot: 0,
            grant_id: g1,
            expected_gen: g1_gen,
            requested_rights: Rights::READ,
        },
    ];
    let mappings_with_nodump = [ProcessMapping {
        va: 0x1000,
        backing_id: 0,
        wipe_on_clone: false,
        no_dump: true,
        is_alias_of_wipe: false,
        bytes: [0xEE; MAPPING_BYTES],
    }];
    let spec_dup = SpawnSpec {
        executable_digest: 0x55,
        executable_sealed: true,
        depot_admitted: true,
        personality: Personality::Native,
        isolation_domain: 1,
        parent: SpawnParent::CallerRegion(ROOT_REGION),
        spawner_label: lbl,
        derived_cx_label: lbl,
        args_label: lbl,
        handles: &dup_handles,
        mappings: &mappings_with_nodump,
        deadline_ns: 100,
        cancelled: false,
    };
    assert_eq!(
        pm.process_spawn(&spec_dup, &mut alloc),
        Err(ProcessError::DuplicateHandleSlot)
    );
    let parent_pid = pm
        .process_spawn(
            &SpawnSpec {
                handles: &dup_handles[..1],
                ..spec_dup.clone()
            },
            &mut alloc,
        )
        .unwrap();
    // NO_DUMP forbids template_create!
    assert_eq!(
        pm.template_create(parent_pid, true, &mut alloc),
        Err(ProcessError::NoDumpStateForbidden)
    );
    // Child spawned under parent's root_region prevents parent from exiting first!
    let parent_root = pm.process(parent_pid).unwrap().root_region;
    let anon_maps = [
        ProcessMapping {
            va: 0x2000,
            backing_id: 0,
            wipe_on_clone: false,
            no_dump: false,
            is_alias_of_wipe: false,
            bytes: [0x33; MAPPING_BYTES],
        },
        ProcessMapping {
            va: 0x3000,
            backing_id: 0,
            wipe_on_clone: true,
            no_dump: false,
            is_alias_of_wipe: false,
            bytes: [0x77; MAPPING_BYTES],
        },
    ];
    let child_pid = pm
        .process_spawn(
            &SpawnSpec {
                parent: SpawnParent::ExplicitRegion {
                    region: parent_root,
                    has_open_child: true,
                },
                handles: &dup_handles[..1],
                mappings: &anon_maps,
                ..spec_dup
            },
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        pm.exit_process(parent_pid, RegionOutcome::Ok, 0),
        Err(ProcessError::LiveChildrenRemain)
    );
    // Template from child preserves non-wipe unbacked mapping [0x33] while zeroing wipe unbacked mapping!
    pm.set_hygiene(
        child_pid,
        ProcessHygiene {
            declared_snapshot_safe: false,
            ..ProcessHygiene::default()
        },
    )
    .unwrap();
    assert_eq!(
        pm.template_create(child_pid, true, &mut alloc),
        Err(ProcessError::NotDeclaredSnapshotSafe)
    );
    pm.set_hygiene(child_pid, ProcessHygiene::default())
        .unwrap();
    let tpl = pm.template_create(child_pid, true, &mut alloc).unwrap();
    let clone_pid = pm
        .template_spawn(
            tpl,
            &SpawnSpec {
                executable_digest: 0x55,
                executable_sealed: true,
                depot_admitted: true,
                personality: Personality::Native,
                isolation_domain: 1,
                parent: SpawnParent::CallerRegion(ROOT_REGION),
                spawner_label: lbl,
                derived_cx_label: lbl,
                args_label: lbl,
                handles: &dup_handles[..1],
                mappings: &[],
                deadline_ns: 100,
                cancelled: false,
            },
            false,
            &mut alloc,
        )
        .unwrap();
    let cloned = pm.process(clone_pid).unwrap();
    assert_eq!(cloned.mappings.as_slice()[0].bytes, [0x33; MAPPING_BYTES]);
    assert_eq!(cloned.mappings.as_slice()[1].bytes, [0u8; MAPPING_BYTES]);
    assert_ne!(
        cloned.clone_generation,
        pm.process(child_pid).unwrap().clone_generation
    );
    // Template spawn with empty handle manifest MUST inherit ZERO handles from source process!
    let empty_clone = pm
        .template_spawn(
            tpl,
            &SpawnSpec {
                executable_digest: 0x55,
                executable_sealed: true,
                depot_admitted: true,
                personality: Personality::Native,
                isolation_domain: 1,
                parent: SpawnParent::CallerRegion(ROOT_REGION),
                spawner_label: lbl,
                derived_cx_label: lbl,
                args_label: lbl,
                handles: &[],
                mappings: &[],
                deadline_ns: 100,
                cancelled: false,
            },
            false,
            &mut alloc,
        )
        .unwrap();
    assert!(pm.process(empty_clone).unwrap().handles.is_empty());
    assert_ne!(
        pm.process(empty_clone).unwrap().clone_generation,
        pm.process(clone_pid).unwrap().clone_generation
    );
    pm.exit_process(empty_clone, RegionOutcome::Ok, 0).unwrap();
    pm.exit_process(clone_pid, RegionOutcome::Ok, 0).unwrap();
    pm.exit_process(child_pid, RegionOutcome::Ok, 7).unwrap();
    // First exit code wins!
    assert_eq!(
        pm.exit_process(child_pid, RegionOutcome::Faulted, 99),
        Ok((RegionOutcome::Ok, 7))
    );
    pm.exit_process(parent_pid, RegionOutcome::Ok, 0).unwrap();
    pm.verify_invariants().unwrap();

    // NUC.20: BudgetPacer at u64::MAX saturation never double-releases; PerCpuEscrow rejects overdraw;
    // atomic drive_forced_finalization leaves member intact when guest exceeds PREEMPTION_POINT_BOUND!
    let mut pacer = BudgetPacer::new(100, 10, 1000, u64::MAX).unwrap();
    assert_eq!(pacer.tick(u64::MAX), 10);
    assert_eq!(pacer.tick(u64::MAX), 0);
    let mut esc = PerCpuEscrow::new(4, 100).unwrap();
    assert_eq!(esc.draw(0, 101), Err(FinalizerError::InsufficientEscrow));
    assert_eq!(esc.draw(4, 1), Err(FinalizerError::InvalidCpu));
    assert_eq!(esc.spend_local(4, 0), Err(FinalizerError::InvalidCpu));
    esc.draw(1, 40).unwrap();
    esc.spend_local(1, 15).unwrap();
    assert_eq!(esc.recall_cpu(1), Ok(25));
    esc.verify_conservation().unwrap();

    let mut fin = FinalizerRuntime::new();
    let reg = fin
        .create_region(TEARDOWN_RESERVE_PER_MAPPING, 0, &mut alloc)
        .unwrap();
    fin.register_foreign_mapping(1, reg, &mut alloc).unwrap();
    fin.add_member(1, reg, false, 4, &mut alloc).unwrap();
    fin.add_guest(
        2,
        reg,
        1,
        true,
        false,
        GuestPhase::Destructor,
        false,
        5,
        PREEMPTION_POINT_BOUND + 5,
        &mut alloc,
    )
    .unwrap();
    fin.cancel_region(reg, CancelKind::User).unwrap();
    assert_eq!(
        fin.drive_forced_finalization(reg, &mut alloc),
        Err(FinalizerError::PreemptionBoundExceeded {
            steps_without_yield: PREEMPTION_POINT_BOUND + 5,
            bound: PREEMPTION_POINT_BOUND,
        })
    );
    // Atomic failure preserved exact region state and protected teardown CPU!
    assert_eq!(fin.region(reg).unwrap().phase, RegionPhase::Draining);
    assert_eq!(
        fin.region(reg).unwrap().protected_teardown_cpu,
        TEARDOWN_RESERVE_PER_MAPPING
    );
    fin.verify_invariants().unwrap();

    // NUC.12 G1 (`fos-u5o0i`) & SEC.02 G1 (`fos-b9wwz`) focused unit controls!
    verify_nuc12_and_sec02_unit_suite();
}

fn verify_nuc12_and_sec02_unit_suite() {
    use fos_nucleus_object::ObjectKind;
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::evidence::{
        AUDIT_RECORD_BYTES, AuditKind, EffectClass, EvidenceError, EvidenceRuntime,
    };
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::zone::{
        ChildZoneSpec, NetworkCapKind, ZoneCapGrant, ZoneError, ZoneId, ZoneManager, ZoneRole,
    };

    let mut alloc = AllocBudget::unlimited();

    // NUC.12: telemetry overwrite cursor resets cleanly after drain; invalid target region releases
    // reserved audit slot; supervision reserve saturation latches audit_degraded and blocks R2/R3!
    let mut ev = EvidenceRuntime::try_new(2, 1, 1, 2, &mut alloc).unwrap();
    ev.add_region_node(0, None, 0, &mut alloc).unwrap();
    ev.register_zone(1, 0, 4 * AUDIT_RECORD_BYTES, &mut alloc)
        .unwrap();
    ev.register_handle(1, 0, ObjectKind::File, &mut alloc)
        .unwrap();
    assert_eq!(
        ev.register_handle(1, 0, ObjectKind::File, &mut alloc),
        Err(EvidenceError::HandleNotOwnedByCaller)
    );
    assert_eq!(
        ev.audited_sync_handle_move(1, 1, 0, 999, false, &mut alloc),
        Err(EvidenceError::InvalidRegion)
    );
    // Reservation was cleanly released -> both ordinary slots still free!
    let r = ev.try_reserve_ordinary_sync(1, &mut alloc).unwrap();
    ev.release_reservation(r.id).unwrap();
    // Saturate supervision reserve (cap=1, emit 2) -> audit_degraded set & R2/R3 denied!
    ev.bind_supervision(0, &[1, 2], &mut alloc).unwrap();
    assert_eq!(ev.emit_supervision_restart(0, 1, &mut alloc), Ok(true));
    assert_eq!(ev.emit_supervision_restart(0, 2, &mut alloc), Ok(false));
    assert!(ev.audit_degraded());
    assert_eq!(ev.supervision_drops(), 1);
    assert_eq!(
        ev.check_permit_allowed(EffectClass::R2),
        Err(EvidenceError::AuditDegraded)
    );
    // Telemetry ring overwrite cursor resets after drain!
    for i in 0..3 {
        ev.emit_telemetry(1, i, 1, 1, 0, &mut alloc).unwrap();
    }
    let rep = ev.witnessd_drain_and_record_gap(true);
    assert!(rep.degraded_cleared);
    assert_eq!(rep.supervision_drops_recorded, 1);
    assert_eq!(rep.telemetry_gaps_recorded, 1);
    ev.emit_telemetry(1, 10, 1, 1, 0, &mut alloc).unwrap();
    ev.emit_telemetry(1, 11, 1, 1, 0, &mut alloc).unwrap();
    ev.emit_telemetry(1, 12, 1, 1, 0, &mut alloc).unwrap();
    ev.verify_invariants().unwrap();

    // fos-3c5l boundaries: the supervision reserve refuses every caller until bound, binds
    // once to a non-empty chain, then admits only init restarting a chain service; the
    // teardown reserve refuses ordinary records. Each refusal changes nothing.
    let mut sup = EvidenceRuntime::try_new(1, 1, 2, 1, &mut alloc).unwrap();
    sup.add_region_node(0, None, 0, &mut alloc).unwrap();
    sup.add_region_node(1, Some(0), 0, &mut alloc).unwrap();
    assert_eq!(
        sup.emit_supervision_restart(0, 7, &mut alloc),
        Err(EvidenceError::NotSupervisor)
    );
    assert_eq!(
        sup.bind_supervision(0, &[], &mut alloc),
        Err(EvidenceError::InvalidConfig)
    );
    sup.bind_supervision(0, &[7], &mut alloc).unwrap();
    assert_eq!(
        sup.bind_supervision(1, &[8], &mut alloc),
        Err(EvidenceError::InvalidConfig)
    );
    assert_eq!(
        sup.emit_supervision_restart(1, 7, &mut alloc),
        Err(EvidenceError::NotSupervisor)
    );
    assert_eq!(
        sup.emit_supervision_restart(0, 8, &mut alloc),
        Err(EvidenceError::NotSupervisor)
    );
    for kind in [
        AuditKind::FlowDenial,
        AuditKind::EffectPermit,
        AuditKind::SupervisionRestart,
        AuditKind::BudgetExhaustedTombstone,
    ] {
        assert_eq!(
            sup.emit_teardown_audit(1, 1, kind, 0, &mut alloc),
            Err(EvidenceError::NotTeardownRecord)
        );
    }
    assert_eq!(
        (
            sup.supervision_len(),
            sup.teardown_len(),
            sup.audit_degraded()
        ),
        (0, 0, false)
    );
    assert_eq!(sup.emit_supervision_restart(0, 7, &mut alloc), Ok(true));
    assert_eq!(
        sup.emit_teardown_audit(1, 1, AuditKind::Revocation, 0, &mut alloc),
        Ok(true)
    );
    sup.verify_invariants().unwrap();

    // fos-14yn boundaries: a fresh cut revalidates; a change outside the anchor's subtree keeps
    // it; an object entering beneath the anchor, or one moving inside it, makes it stale.
    let mut cut_rt = EvidenceRuntime::try_new(2, 1, 1, 1, &mut alloc).unwrap();
    cut_rt.add_region_node(0, None, 0, &mut alloc).unwrap();
    cut_rt.add_region_node(1, Some(0), 1, &mut alloc).unwrap();
    cut_rt.add_region_node(2, Some(0), 2, &mut alloc).unwrap();
    cut_rt
        .register_zone(1, 0, 4 * AUDIT_RECORD_BYTES, &mut alloc)
        .unwrap();
    cut_rt
        .register_handle(10, 1, ObjectKind::File, &mut alloc)
        .unwrap();
    let cut = cut_rt.enumerate_subtree(1, true, &mut alloc).unwrap();
    assert_eq!(cut_rt.revalidate_enumeration_cut(&cut), Ok(()));
    cut_rt
        .register_handle(20, 2, ObjectKind::File, &mut alloc)
        .unwrap();
    assert_eq!(cut_rt.revalidate_enumeration_cut(&cut), Ok(()));
    cut_rt
        .register_handle(11, 1, ObjectKind::File, &mut alloc)
        .unwrap();
    assert_eq!(
        cut_rt.revalidate_enumeration_cut(&cut),
        Err(EvidenceError::StaleCut)
    );
    let cut = cut_rt.enumerate_subtree(1, true, &mut alloc).unwrap();
    assert_eq!(
        cut_rt.audited_sync_handle_move(1, 11, 1, 2, false, &mut alloc),
        Ok(true)
    );
    assert_eq!(
        cut_rt.revalidate_enumeration_cut(&cut),
        Err(EvidenceError::StaleCut)
    );
    cut_rt.verify_invariants().unwrap();

    // fos-vlfai boundaries the order-variation model rests on: a zone holding a slot may not take
    // the last one its neighbour has not claimed; a released reservation refunds its charge, a
    // drained record does not, so the allowance runs out and latches while the neighbour proceeds.
    let mut acct = EvidenceRuntime::try_new(2, 1, 1, 1, &mut alloc).unwrap();
    acct.add_region_node(1, None, 1, &mut alloc).unwrap();
    for zone in [1, 2] {
        acct.register_zone(zone, 0, 2 * AUDIT_RECORD_BYTES, &mut alloc)
            .unwrap();
    }
    let r = acct.try_reserve_ordinary_sync(1, &mut alloc).unwrap();
    assert_eq!(
        acct.try_reserve_ordinary_sync(1, &mut alloc).map(|_| ()),
        Err(EvidenceError::WouldBlockAuditCapacity)
    );
    acct.release_reservation(r.id).unwrap();
    assert_eq!(acct.zone(1).unwrap().bytes_used_pending, 0);
    for _ in 0..2 {
        let r = acct.try_reserve_ordinary_sync(1, &mut alloc).unwrap();
        acct.commit_ordinary_audit(r.id, 1, AuditKind::FlowDenial, 0, &mut alloc)
            .unwrap();
        acct.witnessd_drain_and_record_gap(false);
        assert_eq!(acct.zone(1).unwrap().pending_ordinary_slots, 0);
    }
    assert_eq!(
        acct.zone(1).unwrap().bytes_used_pending,
        2 * AUDIT_RECORD_BYTES
    );
    assert_eq!(
        acct.try_reserve_ordinary_sync(1, &mut alloc).map(|_| ()),
        Err(EvidenceError::BudgetExhausted)
    );
    assert!(acct.zone(1).unwrap().tombstone_latched);
    assert!(acct.try_reserve_ordinary_sync(2, &mut alloc).is_ok());
    acct.verify_invariants().unwrap();

    // fos-5danj boundaries: a finalization refused for an actor past the preemption bound writes
    // no record and leaves the region draining; with the reserve full the region still closes and
    // only the drop is counted.
    {
        use fos_nucleus_object::RegionPhase;
        use fos_nucleus_region::CancelKind;
        use fos_nucleus_region::finalizer::{
            FinalizerError, FinalizerRuntime, PREEMPTION_POINT_BOUND,
        };
        let mut ev = EvidenceRuntime::try_new(1, 1, 1, 1, &mut alloc).unwrap();
        let mut fin = FinalizerRuntime::new();
        let over = fin.create_region(10, 0, &mut alloc).unwrap();
        let idle = fin.create_region(10, 0, &mut alloc).unwrap();
        fin.add_member(1, over, false, PREEMPTION_POINT_BOUND + 1, &mut alloc)
            .unwrap();
        fin.cancel_region(over, CancelKind::User).unwrap();
        fin.cancel_region(idle, CancelKind::User).unwrap();
        assert_eq!(
            ev.finalize_region(&mut fin, 1, over, &mut alloc),
            Err(FinalizerError::PreemptionBoundExceeded {
                steps_without_yield: PREEMPTION_POINT_BOUND + 1,
                bound: PREEMPTION_POINT_BOUND,
            })
        );
        assert_eq!(fin.region(over).unwrap().phase, RegionPhase::Draining);
        assert_eq!(ev.teardown_len(), 0);
        assert_eq!(
            ev.emit_teardown_audit(1, 1, AuditKind::Revocation, 0, &mut alloc),
            Ok(true)
        );
        let closed = ev.finalize_region(&mut fin, 1, idle, &mut alloc).unwrap();
        assert_eq!(closed.records_dropped, 1);
        assert_eq!(fin.region(idle).unwrap().phase, RegionPhase::Closed);
        assert_eq!(
            ev.audit_drops_by_kind()[AuditKind::ForcedFinalization as usize],
            1
        );
        assert!(ev.audit_degraded());
    }

    // fos-gkmu6 boundaries: a ring filled exactly to capacity loses nothing; one hit more
    // overwrites the oldest and is counted; the per-CPU sequence carries on across a drain; a
    // child's enable does not reach its parent; more CPUs than the evidence limit are refused.
    {
        use fos_nucleus_object::Rights;
        use fos_nucleus_region::evidence::{MAX_EVIDENCE_CPUS, Tracepoint};
        let mut tr = EvidenceRuntime::try_new(1, 1, 1, 1, &mut alloc).unwrap();
        tr.add_region_node(0, None, 0, &mut alloc).unwrap();
        tr.add_region_node(1, Some(0), 0, &mut alloc).unwrap();
        let too_many = u16::try_from(MAX_EVIDENCE_CPUS + 1).unwrap();
        assert_eq!(
            tr.configure_tracing(too_many, 2, &mut alloc),
            Err(EvidenceError::InvalidConfig)
        );
        assert_eq!(
            tr.configure_tracing(1, 0, &mut alloc),
            Err(EvidenceError::InvalidConfig)
        );
        tr.configure_tracing(1, 2, &mut alloc).unwrap();
        tr.enable_tracepoints(1, Rights::INSPECT, Tracepoint::Wake.bit(), &mut alloc)
            .unwrap();
        assert_eq!(tr.trace(0, 0, Tracepoint::Wake, 0, &mut alloc), Ok(false));
        for arg in 0..2 {
            assert_eq!(tr.trace(0, 1, Tracepoint::Wake, arg, &mut alloc), Ok(true));
        }
        let full = tr.drain_trace_ring(0, &mut alloc).unwrap();
        assert_eq!((full.overwritten, full.records.len()), (0, 2));
        for arg in 2..5 {
            tr.trace(0, 1, Tracepoint::Wake, arg, &mut alloc).unwrap();
        }
        tr.verify_invariants().unwrap();
        let over = tr.drain_trace_ring(0, &mut alloc).unwrap();
        let kept: Vec<_> = over
            .records
            .as_slice()
            .iter()
            .map(|r| (r.cpu_seq, r.arg))
            .collect();
        assert_eq!((over.overwritten, kept), (1, vec![(3, 3), (4, 4)]));
        tr.verify_invariants().unwrap();
    }

    // SEC.02: AgentExec MUST reject standing grants (§22.4 session pair); parent cannot close while
    // child zone is still open; child cannot exceed parent's deadline or priority ceiling!
    let caps = [ZoneCapGrant {
        object_id: 1,
        rights: Rights::READ,
        path_hash: 0xAA,
        standing_grant: true,
        network: NetworkCapKind::None,
    }];
    let root_b = Budget {
        cost: 100,
        cpu: 200,
        traffic: Traffic::ZERO,
        memory_guarantee: 16,
        memory_limit: 32,
        priority_ceiling: 3,
        deadline: 500,
    };
    let clr = LabelSet::new(0xF, 0xFF, 0xF, 0xF);
    let init = LabelSet::new(0x1, 0xFF, 0x1, 0x1);
    let mut zm = ZoneManager::try_new_root(0, 1, &caps, root_b, clr, init, &mut alloc).unwrap();
    let exec_standing = ChildZoneSpec {
        name_hash: 1,
        template_hash: 1,
        owner_principal: 2,
        personality: Personality::Native,
        role: ZoneRole::AgentExec,
        depot_image_digest: 1,
        capabilities: &caps,
        budget: Budget {
            cost: 20,
            cpu: 40,
            traffic: Traffic::ZERO,
            memory_guarantee: 4,
            memory_limit: 16,
            priority_ceiling: 5,
            deadline: 400,
        },
        clearance: clr,
        initial_label: init,
        allow_zone_create: false,
        allow_egress: true,
        mediation_level: 1,
    };
    assert_eq!(
        zm.create_child_zone(ZoneId(0), &exec_standing, &mut alloc),
        Err(ZoneError::SessionSplitViolated)
    );
    let non_standing = [ZoneCapGrant {
        standing_grant: false,
        ..caps[0]
    }];
    // Priority ceiling lower (more privileged) than parent or deadline later than parent refused!
    assert_eq!(
        zm.create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                capabilities: &non_standing,
                budget: Budget {
                    priority_ceiling: 1,
                    ..exec_standing.budget
                },
                ..exec_standing.clone()
            },
            &mut alloc,
        ),
        Err(ZoneError::PriorityCeilingInvalid)
    );
    assert_eq!(
        zm.create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                capabilities: &non_standing,
                budget: Budget {
                    deadline: 600,
                    ..exec_standing.budget
                },
                ..exec_standing.clone()
            },
            &mut alloc,
        ),
        Err(ZoneError::DeadlineExceedsParent)
    );
    let c = zm
        .create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                capabilities: &non_standing,
                ..exec_standing
            },
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        zm.close_zone(ZoneId(0), &mut alloc),
        Err(ZoneError::LiveChildZonesRemain)
    );
    // Standing grant escalation from non-standing parent grant MUST be refused!
    let non_standing_parent_caps = [ZoneCapGrant {
        object_id: 2,
        rights: Rights::READ.union(Rights::WRITE),
        path_hash: 0xBB,
        standing_grant: false,
        network: NetworkCapKind::None,
    }];
    let mut zm2 = ZoneManager::try_new_root(
        0,
        1,
        &non_standing_parent_caps,
        root_b,
        clr,
        init,
        &mut alloc,
    )
    .unwrap();
    let bad_standing = [ZoneCapGrant {
        standing_grant: true,
        ..non_standing_parent_caps[0]
    }];
    assert_eq!(
        zm2.create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                role: ZoneRole::AgentHarness,
                capabilities: &bad_standing,
                budget: exec_standing.budget,
                clearance: clr,
                initial_label: init,
                allow_zone_create: true,
                allow_egress: true,
                mediation_level: 1,
                name_hash: 2,
                template_hash: 2,
                owner_principal: 2,
                personality: Personality::Native,
                depot_image_digest: 1,
            },
            &mut alloc,
        ),
        Err(ZoneError::CapabilityExceedsParent)
    );
    // Zero or >4 mediation level MUST be refused!
    assert_eq!(
        zm2.create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                role: ZoneRole::AgentHarness,
                capabilities: &non_standing_parent_caps,
                budget: exec_standing.budget,
                clearance: clr,
                initial_label: init,
                allow_zone_create: false,
                allow_egress: true,
                mediation_level: 0,
                name_hash: 3,
                template_hash: 2,
                owner_principal: 2,
                personality: Personality::Native,
                depot_image_digest: 1,
            },
            &mut alloc,
        ),
        Err(ZoneError::MediationLevelInvalid)
    );
    // Closed zone refuses settle_obligation with ZoneNotOpen!
    zm.close_zone(c, &mut alloc).unwrap();
    assert_eq!(zm.settle_obligation(c), Err(ZoneError::ZoneNotOpen));
    assert_eq!(
        zm.attenuate_zone_capabilities(c, &[], 2, &mut alloc),
        Err(ZoneError::ZoneNotOpen)
    );
    zm.verify_invariants().unwrap();
    zm2.verify_invariants().unwrap();

    // SEC.02 64-seed randomized multi-level zone hierarchy vs independent shadow oracle:
    // exercises child/grandchild creation, invalid capability/clearance/mediation refusals,
    // budget spends, obligations, monotonic attenuation, policy epoch bumps, and quiescent close!
    let mut seed_state: u64 = 0x5EC0_2026_1218_0001;
    let mut next_u64 = || -> u64 {
        seed_state ^= seed_state << 13;
        seed_state ^= seed_state >> 7;
        seed_state ^= seed_state << 17;
        seed_state
    };
    for _seed in 0..64u64 {
        let mut s_alloc = AllocBudget::unlimited();
        let root_caps_s = [
            ZoneCapGrant {
                object_id: 100,
                rights: Rights::READ.union(Rights::WRITE),
                path_hash: 0x1000,
                standing_grant: true,
                network: NetworkCapKind::None,
            },
            ZoneCapGrant {
                object_id: 200,
                rights: Rights::READ,
                path_hash: 0x2000,
                standing_grant: false,
                network: NetworkCapKind::None,
            },
        ];
        let root_budget_s = Budget {
            cost: 1_000,
            cpu: 2_000,
            traffic: Traffic::ZERO,
            memory_guarantee: 256,
            memory_limit: 512,
            priority_ceiling: 2,
            deadline: 10_000,
        };
        let root_clr_s = LabelSet::new(0xF, 0xFF, 0xF, 0xF);
        let root_init_s = LabelSet::new(0x1, 0xFF, 0x1, 0x1);
        let mut m = ZoneManager::try_new_root(
            0,
            1,
            &root_caps_s,
            root_budget_s,
            root_clr_s,
            root_init_s,
            &mut s_alloc,
        )
        .unwrap();
        let mut shadow_open: Vec<(ZoneId, u64, u32)> = vec![(ZoneId(0), 1_000, 0)];
        let mut total_spent_shadow: u64 = 0;

        for step in 0..24u64 {
            let op = next_u64() % 6;
            let idx = (next_u64() as usize) % shadow_open.len();
            let (target_id, _, _) = shadow_open[idx];
            match op {
                0 => {
                    // Create attenuated child or deliberately hostile child (must leave state unchanged).
                    let hostile = (next_u64() % 3) == 0;
                    let p_desc = m.zone(target_id).unwrap();
                    let p_free = p_desc.free_cost;
                    let p_cpu = p_desc.free_cpu;
                    let p_mem = p_desc.free_mem_guarantee;
                    let p_clr = p_desc.clearance;
                    let p_med = p_desc.mediation_level;
                    let p_allow = p_desc.allow_zone_create;
                    let p_has_cap100 = p_desc
                        .capabilities
                        .as_slice()
                        .iter()
                        .any(|c| c.object_id == 100);
                    let carve_cost = if p_free >= 40 { 40 } else { 0 };
                    let carve_cpu = if p_cpu >= 80 { 80 } else { 0 };
                    let carve_mem = if p_mem >= 8 { 8 } else { 0 };
                    let child_caps_ok = [ZoneCapGrant {
                        object_id: 100,
                        rights: Rights::READ,
                        path_hash: 0x1000,
                        standing_grant: false,
                        network: NetworkCapKind::None,
                    }];
                    let child_caps_bad = [ZoneCapGrant {
                        object_id: 200,
                        rights: Rights::READ,
                        path_hash: 0x2000,
                        standing_grant: true, // escalates non-standing parent cap 200!
                        network: NetworkCapKind::None,
                    }];
                    let req_caps: &[ZoneCapGrant] = if hostile {
                        &child_caps_bad
                    } else if p_has_cap100 {
                        &child_caps_ok
                    } else {
                        &[]
                    };
                    let spec = ChildZoneSpec {
                        name_hash: 0x5000 + step,
                        template_hash: 0x7000,
                        owner_principal: 10 + step,
                        personality: Personality::Native,
                        role: if hostile {
                            ZoneRole::AgentHarness
                        } else {
                            ZoneRole::Helper
                        },
                        depot_image_digest: 1,
                        capabilities: req_caps,
                        budget: Budget {
                            cost: carve_cost,
                            cpu: carve_cpu,
                            traffic: Traffic::ZERO,
                            memory_guarantee: carve_mem,
                            memory_limit: 64,
                            priority_ceiling: 4,
                            deadline: 8_000,
                        },
                        clearance: if hostile {
                            LabelSet::new(0x1F, 0xFF, 0xF, 0xF)
                        } else {
                            p_clr
                        },
                        initial_label: root_init_s,
                        allow_zone_create: (step % 2) == 0,
                        allow_egress: true,
                        mediation_level: p_med,
                    };
                    let res = m.create_child_zone(target_id, &spec, &mut s_alloc);
                    if hostile || !p_allow {
                        assert!(res.is_err());
                    } else {
                        let cid = res.unwrap();
                        shadow_open[idx].1 -= carve_cost;
                        shadow_open.push((cid, carve_cost, 0));
                    }
                }
                1 => {
                    let amt = (next_u64() % 15) + 1;
                    let can_spend = {
                        let z = m.zone(target_id).unwrap();
                        z.free_cost >= amt && z.free_cpu >= amt
                    };
                    let res = m.spend_zone_budget(target_id, amt, amt);
                    assert_eq!(res.is_ok(), can_spend);
                    if can_spend {
                        shadow_open[idx].1 -= amt;
                        total_spent_shadow += amt;
                    }
                }
                2 => {
                    m.open_obligation(target_id).unwrap();
                    shadow_open[idx].2 += 1;
                }
                3 => {
                    let has_ob = shadow_open[idx].2 > 0;
                    let res = m.settle_obligation(target_id);
                    assert_eq!(res.is_ok(), has_ob);
                    if has_ob {
                        shadow_open[idx].2 -= 1;
                    }
                }
                4 => {
                    let next_ep = m.zone(target_id).unwrap().policy_epoch + 1;
                    m.bump_policy_epoch(target_id, next_ep, &mut s_alloc)
                        .unwrap();
                }
                _ => {
                    if target_id != ZoneId(0) {
                        let has_live_child = shadow_open.iter().any(|(id, _, _)| {
                            *id != target_id && m.zone(*id).unwrap().parent == Some(target_id)
                        });
                        let has_ob = shadow_open[idx].2 > 0;
                        let res = m.close_zone(target_id, &mut s_alloc);
                        assert_eq!(res.is_ok(), !has_live_child && !has_ob);
                        if res.is_ok() {
                            let parent_id = m.zone(target_id).unwrap().parent.unwrap();
                            let refunded = shadow_open[idx].1;
                            shadow_open.remove(idx);
                            if let Some(p_entry) =
                                shadow_open.iter_mut().find(|(id, _, _)| *id == parent_id)
                            {
                                p_entry.1 += refunded;
                            }
                        }
                    }
                }
            }
            m.verify_invariants().unwrap();
            let shadow_free_sum: u64 = shadow_open.iter().map(|(_, free, _)| *free).sum();
            assert_eq!(shadow_free_sum + total_spent_shadow, 1_000);
        }
    }

    // SEC.02 G2 (`fos-qiva4`): Native-plane zone limits, signed Depot templates, session pairs,
    // linearized descriptor transfer vs zone limit change races, and 64-seed randomized shadow oracle!
    verify_sec02_g2_unit_and_race_suite();

    // STO.02 G1 (`fos-23osp`) & NUC.19 G1 (`fos-udb3k`) focused unit controls!
    verify_sto02_and_nuc19_unit_suite();
}

fn verify_sec02_g2_unit_and_race_suite() {
    use fos_nucleus_object::HandleValue;
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::gateway::Personality;
    use fos_nucleus_region::zone::{
        AutonomyGrades, ChildZoneSpec, DescriptorTransferRequest, DomainIsolationMask,
        ExecutablePolicy, NativeZonePlane, NetworkCapKind, PendingTransferId, RaceOrder,
        ReservationState, ZoneCapGrant, ZoneError, ZoneId, ZoneLimitUpdate, ZoneLimits, ZoneRole,
        ZoneTemplate, ZoneTemplateKind,
    };

    let mut alloc = AllocBudget::unlimited();
    let root_caps = [
        ZoneCapGrant {
            object_id: 10,
            rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
            path_hash: 0x1111,
            standing_grant: false,
            network: NetworkCapKind::None,
        },
        ZoneCapGrant {
            object_id: 20,
            rights: Rights::READ.union(Rights::TRANSFER),
            path_hash: 0x2222,
            standing_grant: true,
            network: NetworkCapKind::None,
        },
    ];
    let root_budget = Budget {
        cost: 2_000,
        cpu: 4_000,
        traffic: Traffic::ZERO,
        memory_guarantee: 64,
        memory_limit: 256,
        priority_ceiling: 1,
        deadline: 20_000,
    };
    let clr = LabelSet::new(0x000F, 0x00FF, 0x000F, 0x000F);
    let init = LabelSet::new(0x0001, 0x00FF, 0x0001, 0x0001);

    // 1. Focused unit control: ALL 7 standard Depot templates verify cleanly, while tampered,
    //    unsigned, zero-version, invalid-autonomy, or standing-grant AgentExec templates fail closed!
    for kind in [
        ZoneTemplateKind::AgentDefault,
        ZoneTemplateKind::AgentReadonly,
        ZoneTemplateKind::DevDefault,
        ZoneTemplateKind::BuildHermetic,
        ZoneTemplateKind::ConnectorStrict,
        ZoneTemplateKind::AgentExec,
        ZoneTemplateKind::NetFacing,
    ] {
        let tpl = ZoneTemplate::standard(kind, 1);
        tpl.verify().unwrap();
        let mut tampered = tpl;
        tampered.signature_tag ^= 0x55;
        assert_eq!(tampered.verify(), Err(ZoneError::InvalidTemplate));
        let mut unsigned = tpl;
        unsigned.signature_tag = 0;
        assert_eq!(unsigned.verify(), Err(ZoneError::InvalidTemplate));
    }
    let mut bad_exec_tpl = ZoneTemplate::standard(ZoneTemplateKind::AgentExec, 1);
    bad_exec_tpl.allow_standing_grants = true;
    bad_exec_tpl.signature_tag = bad_exec_tpl.compute_signature_tag();
    assert_eq!(bad_exec_tpl.verify(), Err(ZoneError::InvalidTemplate));

    // 2. Focused unit control for fos-qiva4 Notes:
    //    - In-flight source handle cannot be double-transferred or released while reserved.
    //    - Limit change before commit refuses transfer, leaves 0 handles in sink, releases 100%
    //      of reserved slot/cost/cpu/obligations, and rejects double-commit / double-abort!
    //    - Transfer committing before limit change blocks conflicting limit tightening!
    let mut plane = NativeZonePlane::try_new_root(
        0,
        1,
        &root_caps,
        root_budget,
        clr,
        init,
        ZoneLimits::default_root(),
        &mut alloc,
    )
    .unwrap();
    let zb = Budget {
        cost: 200,
        cpu: 400,
        traffic: Traffic::ZERO,
        memory_guarantee: 4,
        memory_limit: 16,
        priority_ceiling: 2,
        deadline: 10_000,
    };
    let src = plane
        .create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                name_hash: 0xAA01,
                template_hash: 0x7001,
                owner_principal: 10,
                personality: Personality::Native,
                role: ZoneRole::Developer,
                depot_image_digest: 1,
                capabilities: &root_caps,
                budget: zb,
                clearance: clr,
                initial_label: init,
                allow_zone_create: false,
                allow_egress: true,
                mediation_level: 1,
            },
            ZoneLimits {
                max_descriptors: 4,
                max_children: 0,
                executable_policy: ExecutablePolicy::SignedDepot,
                autonomy_grades: AutonomyGrades::FULL,
                domain_split: DomainIsolationMask::ALL,
            },
            &mut alloc,
        )
        .unwrap();
    let dst = plane
        .create_child_zone(
            ZoneId(0),
            &ChildZoneSpec {
                name_hash: 0xAA02,
                template_hash: 0x7002,
                owner_principal: 11,
                personality: Personality::Native,
                role: ZoneRole::AgentHarness,
                depot_image_digest: 2,
                capabilities: &root_caps[..1],
                budget: zb,
                clearance: LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
                initial_label: init,
                allow_zone_create: false,
                allow_egress: true,
                mediation_level: 1,
            },
            ZoneLimits {
                max_descriptors: 1,
                max_children: 2,
                executable_policy: ExecutablePolicy::SealedOnly,
                autonomy_grades: AutonomyGrades::AGENT_DEFAULT,
                domain_split: DomainIsolationMask::ALL,
            },
            &mut alloc,
        )
        .unwrap();
    let h = plane
        .create_zone_descriptor(
            src,
            10,
            0x1111,
            Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
            LabelSet::new(0x0007, 0x00FF, 0x0007, 0x0007),
            false,
            0xBEEF,
            &mut alloc,
        )
        .unwrap();

    // Reserve transfer -> check double-transfer refusal, release-while-in-flight refusal,
    // close-while-in-flight refusal, then race limit tightening before commit!
    let src_cost_pre = plane.zones().zone(src).unwrap().free_cost;
    let src_cpu_pre = plane.zones().zone(src).unwrap().free_cpu;
    let rid = plane
        .begin_descriptor_transfer(
            &DescriptorTransferRequest {
                src,
                dst,
                src_handle: h,
                requested_rights: Rights::READ.union(Rights::WRITE),
                standing_grant: false,
                transfer_cost: 35,
                transfer_cpu: 45,
            },
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        plane.begin_descriptor_transfer(
            &DescriptorTransferRequest {
                src,
                dst,
                src_handle: h,
                requested_rights: Rights::READ,
                standing_grant: false,
                transfer_cost: 1,
                transfer_cpu: 1,
            },
            &mut alloc,
        ),
        Err(ZoneError::DescriptorInFlight)
    );
    assert_eq!(
        plane.release_zone_descriptor(src, h, &mut alloc),
        Err(ZoneError::DescriptorInFlight)
    );
    assert_eq!(
        plane.close_zone(dst, &mut alloc),
        Err(ZoneError::PendingObligationsRemain)
    );
    assert_eq!(plane.zones().zone(dst).unwrap().reserved_descriptors, 1);
    assert_eq!(plane.zones().zone(src).unwrap().reserved_cost, 35);
    assert_eq!(plane.zones().zone(src).unwrap().reserved_cpu, 45);
    plane.verify_invariants().unwrap();

    // Race: tighten dst capabilities to READ-only while READ|WRITE transfer is pending!
    let ro_caps = [ZoneCapGrant {
        object_id: 10,
        rights: Rights::READ,
        path_hash: 0x1111,
        standing_grant: false,
        network: NetworkCapKind::None,
    }];
    plane
        .apply_limit_update(
            dst,
            &ZoneLimitUpdate {
                new_epoch: 2,
                max_descriptors: None,
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: Some(&ro_caps),
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: None,
            },
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        plane.commit_descriptor_transfer(rid, &mut alloc),
        Err(ZoneError::CapabilityExceedsParent)
    );
    // Exact release + zero unauthorized sink output + single linearized decision!
    let sink_denied = plane.observe_zone_sink(dst).unwrap();
    assert_eq!(sink_denied.occupied_handles, 0);
    assert_eq!(sink_denied.reserved_descriptors, 0);
    assert_eq!(plane.zones().zone(src).unwrap().free_cost, src_cost_pre);
    assert_eq!(plane.zones().zone(src).unwrap().free_cpu, src_cpu_pre);
    assert_eq!(plane.zones().zone(src).unwrap().reserved_cost, 0);
    assert_eq!(plane.zones().zone(src).unwrap().pending_obligations, 0);
    assert_eq!(plane.zones().zone(dst).unwrap().pending_obligations, 0);
    assert_eq!(
        plane.commit_descriptor_transfer(rid, &mut alloc),
        Err(ZoneError::InvalidReservation)
    );
    assert_eq!(
        plane.abort_descriptor_transfer(rid, &mut alloc),
        Err(ZoneError::InvalidReservation)
    );
    assert_eq!(
        plane.transfer_record(rid).unwrap().state,
        ReservationState::Aborted
    );
    plane.verify_invariants().unwrap();

    // Matched permitted control: attenuated READ-only transfer at epoch 2 succeeds and reaches sink,
    // then conflicting max_descriptors -> 0 limit change is refused cleanly!
    let race_ok = plane
        .race_transfer_and_limit_change(
            &DescriptorTransferRequest {
                src,
                dst,
                src_handle: h,
                requested_rights: Rights::READ,
                standing_grant: false,
                transfer_cost: 20,
                transfer_cpu: 25,
            },
            &ZoneLimitUpdate {
                new_epoch: 3,
                max_descriptors: Some(0),
                max_children: None,
                memory_limit: None,
                clearance: None,
                capabilities: None,
                executable_policy: None,
                autonomy_grades: None,
                domain_split: None,
                allow_egress: None,
            },
            RaceOrder::TransferCommitsBeforeLimitChange,
            &mut alloc,
        )
        .unwrap();
    let delivered = race_ok.transfer_result.unwrap();
    assert_eq!(
        race_ok.limit_result,
        Err(ZoneError::ActiveDescriptorsExceedLimit)
    );
    assert_eq!(race_ok.sink_after.occupied_handles, 1);
    assert_eq!(race_ok.sink_after.rights_union_bits, Rights::READ.bits());
    assert_eq!(race_ok.sink_after.policy_epoch, 2);
    // Closing dst while holding a live descriptor MUST fail!
    assert_eq!(
        plane.close_zone(dst, &mut alloc),
        Err(ZoneError::ActiveDescriptorsRemain)
    );
    plane
        .release_zone_descriptor(dst, delivered, &mut alloc)
        .unwrap();
    plane.close_zone(dst, &mut alloc).unwrap();
    plane.close_zone(src, &mut alloc).unwrap();
    plane.verify_invariants().unwrap();

    // 3. Atomic create_session_pair OOM sweep: every failed alloc leaves 0 leaked zones or budget!
    let harness_tpl = ZoneTemplate::standard(ZoneTemplateKind::AgentDefault, 1);
    let exec_tpl = ZoneTemplate::standard(ZoneTemplateKind::AgentExec, 1);
    let mut pair_oom_hits = 0u32;
    let zones_pre_pair = plane.zones().zone_count();
    let root_cost_pre_pair = plane.zones().zone(ZoneId(0)).unwrap().free_cost;
    for nth in 1..=12usize {
        let mut oom = AllocBudget::fail_on(nth);
        match plane.create_session_pair(
            ZoneId(0),
            &harness_tpl,
            &exec_tpl,
            0x8001,
            0x8002,
            70,
            71,
            &root_caps[..1],
            &root_caps[..1],
            zb,
            zb,
            &mut oom,
        ) {
            Err(ZoneError::OutOfMemory) => {
                pair_oom_hits += 1;
                assert_eq!(plane.zones().zone_count(), zones_pre_pair);
                assert_eq!(
                    plane.zones().zone(ZoneId(0)).unwrap().free_cost,
                    root_cost_pre_pair
                );
                plane.verify_invariants().unwrap();
            }
            Ok(ids) => {
                plane.close_zone(ids.exec, &mut alloc).unwrap();
                plane.close_zone(ids.harness, &mut alloc).unwrap();
                plane.verify_invariants().unwrap();
                break;
            }
            Err(other) => panic!("unexpected session pair OOM error: {other:?}"),
        }
    }
    assert!(pair_oom_hits >= 1);

    // 4. 64-seed x 48-step randomized native-plane descriptor-transfer vs limit-change race fuzz
    //    checked at EVERY step against an independent shadow oracle!
    let mut rng: u64 = 0x5EC0_2620_F050_4A11;
    let mut next = || -> u64 {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    for _seed in 0..64u64 {
        let mut s_alloc = AllocBudget::unlimited();
        let caps_s = [ZoneCapGrant {
            object_id: 10,
            rights: Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER),
            path_hash: 0x1111,
            standing_grant: false,
            network: NetworkCapKind::None,
        }];
        let mut p = NativeZonePlane::try_new_root(
            0,
            1,
            &caps_s,
            root_budget,
            clr,
            init,
            ZoneLimits::default_root(),
            &mut s_alloc,
        )
        .unwrap();
        let z_a = p
            .create_child_zone(
                ZoneId(0),
                &ChildZoneSpec {
                    name_hash: 1,
                    template_hash: 1,
                    owner_principal: 100,
                    personality: Personality::Native,
                    role: ZoneRole::Developer,
                    depot_image_digest: 1,
                    capabilities: &caps_s,
                    budget: Budget {
                        cost: 600,
                        cpu: 1000,
                        traffic: Traffic::ZERO,
                        memory_guarantee: 8,
                        memory_limit: 32,
                        priority_ceiling: 2,
                        deadline: 15_000,
                    },
                    clearance: clr,
                    initial_label: init,
                    allow_zone_create: false,
                    allow_egress: true,
                    mediation_level: 1,
                },
                ZoneLimits {
                    max_descriptors: 4,
                    max_children: 0,
                    executable_policy: ExecutablePolicy::SignedDepot,
                    autonomy_grades: AutonomyGrades::FULL,
                    domain_split: DomainIsolationMask::ALL,
                },
                &mut s_alloc,
            )
            .unwrap();
        let z_b = p
            .create_child_zone(
                ZoneId(0),
                &ChildZoneSpec {
                    name_hash: 2,
                    template_hash: 2,
                    owner_principal: 101,
                    personality: Personality::Native,
                    role: ZoneRole::AgentHarness,
                    depot_image_digest: 2,
                    capabilities: &caps_s,
                    budget: Budget {
                        cost: 600,
                        cpu: 1000,
                        traffic: Traffic::ZERO,
                        memory_guarantee: 8,
                        memory_limit: 32,
                        priority_ceiling: 2,
                        deadline: 15_000,
                    },
                    clearance: clr,
                    initial_label: init,
                    allow_zone_create: false,
                    allow_egress: true,
                    mediation_level: 1,
                },
                ZoneLimits {
                    max_descriptors: 4,
                    max_children: 4,
                    executable_policy: ExecutablePolicy::SignedDepot,
                    autonomy_grades: AutonomyGrades::FULL,
                    domain_split: DomainIsolationMask::ALL,
                },
                &mut s_alloc,
            )
            .unwrap();

        // Independent shadow state tracking live handles per zone, pending transfers, and epoch!
        let mut live_a: Vec<(HandleValue, Rights, bool)> = Vec::new();
        let mut live_b: Vec<(HandleValue, Rights, bool)> = Vec::new();
        let mut pending: Vec<(
            PendingTransferId,
            ZoneId,
            ZoneId,
            HandleValue,
            Rights,
            u64,
            u64,
        )> = Vec::new();
        let mut shadow_b_max_desc: u32 = 4;
        let mut shadow_b_can_write: bool = true;
        let mut shadow_b_epoch: u64 = 1;
        let mut shadow_a_cost_spent: u64 = 0;

        for _step in 0..48u64 {
            match next() % 6 {
                0 => {
                    // Create descriptor in z_a (subject to max_descriptors=4).
                    let can = live_a.len() < 4;
                    let rights = if (next() % 2) == 0 {
                        Rights::READ.union(Rights::WRITE).union(Rights::TRANSFER)
                    } else {
                        Rights::READ.union(Rights::TRANSFER)
                    };
                    let res = p.create_zone_descriptor(
                        z_a,
                        10,
                        0x1111,
                        rights,
                        init,
                        false,
                        next(),
                        &mut s_alloc,
                    );
                    assert_eq!(res.is_ok(), can);
                    if let Ok(hv) = res {
                        live_a.push((hv, rights, false));
                    }
                }
                1 => {
                    // Begin transfer z_a -> z_b (including occasional hostile amplification attempt!).
                    if !live_a.is_empty() {
                        let idx = (next() as usize) % live_a.len();
                        let (hv, h_rights, in_flight) = live_a[idx];
                        let want_write = (next() % 2) == 0;
                        let req_rights = if want_write {
                            Rights::READ.union(Rights::WRITE)
                        } else {
                            Rights::READ
                        };
                        let fee = 5u64;
                        let dst_used = (live_b.len() + pending.len()) as u32;
                        let expected_ok = !in_flight
                            && req_rights.is_subset_of(h_rights)
                            && (!want_write || shadow_b_can_write)
                            && dst_used < shadow_b_max_desc;
                        let res = p.begin_descriptor_transfer(
                            &DescriptorTransferRequest {
                                src: z_a,
                                dst: z_b,
                                src_handle: hv,
                                requested_rights: req_rights,
                                standing_grant: false,
                                transfer_cost: fee,
                                transfer_cpu: fee,
                            },
                            &mut s_alloc,
                        );
                        assert_eq!(res.is_ok(), expected_ok);
                        if let Ok(rid) = res {
                            live_a[idx].2 = true;
                            pending.push((rid, z_a, z_b, hv, req_rights, fee, shadow_b_epoch));
                        }
                    }
                }
                2 => {
                    // Commit a pending transfer (may race against a limit change!).
                    if !pending.is_empty() {
                        let idx = (next() as usize) % pending.len();
                        let (rid, _, _, src_h, req_r, fee, snap_ep) = pending.remove(idx);
                        let want_write = req_r.contains(Rights::WRITE);
                        let expected_ok = (live_b.len() as u32) < shadow_b_max_desc
                            && (!want_write || shadow_b_can_write)
                            && shadow_b_epoch == snap_ep;
                        let res = p.commit_descriptor_transfer(rid, &mut s_alloc);
                        assert_eq!(res.is_ok(), expected_ok);
                        if let Ok(new_h) = res {
                            let pos = live_a.iter().position(|(h, _, _)| *h == src_h).unwrap();
                            live_a.remove(pos);
                            live_b.push((new_h, req_r, false));
                            shadow_a_cost_spent += fee;
                            // Re-commit MUST fail closed!
                            assert_eq!(
                                p.commit_descriptor_transfer(rid, &mut s_alloc),
                                Err(ZoneError::InvalidReservation)
                            );
                        } else {
                            let pos = live_a.iter().position(|(h, _, _)| *h == src_h).unwrap();
                            live_a[pos].2 = false;
                            assert_eq!(
                                p.transfer_record(rid).unwrap().state,
                                ReservationState::Aborted
                            );
                        }
                    }
                }
                3 => {
                    // Explicitly abort a pending transfer.
                    if !pending.is_empty() {
                        let idx = (next() as usize) % pending.len();
                        let (rid, _, _, src_h, _, _, _) = pending.remove(idx);
                        p.abort_descriptor_transfer(rid, &mut s_alloc).unwrap();
                        let pos = live_a.iter().position(|(h, _, _)| *h == src_h).unwrap();
                        live_a[pos].2 = false;
                    }
                }
                4 => {
                    // Tighten z_b limits (max_descriptors or capability rights) — racing pending transfers!
                    let kind = next() % 3;
                    let next_ep = shadow_b_epoch + 1;
                    match kind {
                        0 => {
                            let target_md = (next() % 5) as u32;
                            let expected_ok = target_md <= shadow_b_max_desc
                                && target_md >= (live_b.len() as u32);
                            let res = p.apply_limit_update(
                                z_b,
                                &ZoneLimitUpdate {
                                    new_epoch: next_ep,
                                    max_descriptors: Some(target_md),
                                    max_children: None,
                                    memory_limit: None,
                                    clearance: None,
                                    capabilities: None,
                                    executable_policy: None,
                                    autonomy_grades: None,
                                    domain_split: None,
                                    allow_egress: None,
                                },
                                &mut s_alloc,
                            );
                            assert_eq!(res.is_ok(), expected_ok);
                            if res.is_ok() {
                                shadow_b_max_desc = target_md;
                                shadow_b_epoch = next_ep;
                            }
                        }
                        1 => {
                            let ro = [ZoneCapGrant {
                                object_id: 10,
                                rights: Rights::READ,
                                path_hash: 0x1111,
                                standing_grant: false,
                                network: NetworkCapKind::None,
                            }];
                            let any_b_write =
                                live_b.iter().any(|(_, r, _)| r.contains(Rights::WRITE));
                            let expected_ok = !any_b_write;
                            let res = p.apply_limit_update(
                                z_b,
                                &ZoneLimitUpdate {
                                    new_epoch: next_ep,
                                    max_descriptors: None,
                                    max_children: None,
                                    memory_limit: None,
                                    clearance: None,
                                    capabilities: Some(&ro),
                                    executable_policy: None,
                                    autonomy_grades: None,
                                    domain_split: None,
                                    allow_egress: None,
                                },
                                &mut s_alloc,
                            );
                            assert_eq!(res.is_ok(), expected_ok);
                            if res.is_ok() {
                                shadow_b_can_write = false;
                                shadow_b_epoch = next_ep;
                            }
                        }
                        _ => {
                            // Attempt illegal widening of max_descriptors -> MUST ALWAYS fail!
                            let res = p.apply_limit_update(
                                z_b,
                                &ZoneLimitUpdate {
                                    new_epoch: next_ep,
                                    max_descriptors: Some(shadow_b_max_desc + 1),
                                    max_children: None,
                                    memory_limit: None,
                                    clearance: None,
                                    capabilities: None,
                                    executable_policy: None,
                                    autonomy_grades: None,
                                    domain_split: None,
                                    allow_egress: None,
                                },
                                &mut s_alloc,
                            );
                            assert_eq!(res, Err(ZoneError::LimitWideningForbidden));
                        }
                    }
                }
                _ => {
                    // Release a descriptor from z_b or non-in-flight descriptor from z_a.
                    if !live_b.is_empty() && (next() % 2) == 0 {
                        let idx = (next() as usize) % live_b.len();
                        let (hv, _, _) = live_b.remove(idx);
                        p.release_zone_descriptor(z_b, hv, &mut s_alloc).unwrap();
                    } else if let Some(idx) = live_a.iter().position(|(_, _, inf)| !*inf) {
                        let (hv, _, _) = live_a.remove(idx);
                        p.release_zone_descriptor(z_a, hv, &mut s_alloc).unwrap();
                    }
                }
            }

            // Independent sink & invariant check after EVERY step!
            p.verify_invariants().unwrap();
            let obs_b = p.observe_zone_sink(z_b).unwrap();
            assert_eq!(obs_b.occupied_handles, live_b.len());
            assert_eq!(obs_b.reserved_descriptors as usize, pending.len());
            assert_eq!(obs_b.max_descriptors, shadow_b_max_desc);
            assert_eq!(obs_b.policy_epoch, shadow_b_epoch);
            assert!(!obs_b.any_handle_exceeds_policy);
            assert!(!obs_b.exceeds_descriptor_limit);
            assert_eq!(p.zones().zone(z_a).unwrap().spent_cost, shadow_a_cost_spent);
        }

        // Drain all remaining pending transfers & handles, then close both zones cleanly!
        for (rid, _, _, _, _, _, _) in pending.drain(..) {
            p.abort_descriptor_transfer(rid, &mut s_alloc).unwrap();
        }
        for (hv, _, _) in live_b.drain(..) {
            p.release_zone_descriptor(z_b, hv, &mut s_alloc).unwrap();
        }
        for (hv, _, _) in live_a.drain(..) {
            p.release_zone_descriptor(z_a, hv, &mut s_alloc).unwrap();
        }
        p.close_zone(z_b, &mut s_alloc).unwrap();
        p.close_zone(z_a, &mut s_alloc).unwrap();
        p.verify_invariants().unwrap();
        assert_eq!(
            p.zones().zone(ZoneId(0)).unwrap().free_cost
                + p.zones().zone(ZoneId(0)).unwrap().spent_cost,
            root_budget.cost
        );
    }
}

fn verify_sto02_and_nuc19_unit_suite() {
    use fos_nucleus_region::bootfs::{
        BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, BootfsInput, MODE_READ, blake3_hash,
        build_bootfs,
    };
    use fos_nucleus_region::virtqueue_guard::{
        DmaDirection, GuardDescRequest, GuardError, MsixWindow, VIRTIO_F_VERSION_1,
        VirtioDeviceClass, VirtqueueGuard,
    };

    let mut alloc = AllocBudget::unlimited();

    // 1. Official BLAKE3-256 test vector for empty input `""`!
    let expected_empty_blake3: [u8; 32] = [
        0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9,
        0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f,
        0x32, 0x62,
    ];
    assert_eq!(blake3_hash(b""), expected_empty_blake3);

    // 2. STO.02: 0-byte file, path traversal rejection, duplicate path rejection, and full 1-byte
    //    body tamper check!
    assert_eq!(
        build_bootfs(
            &[BootfsInput {
                path: "/etc/../shadow",
                mode: MODE_READ,
                body: b"x",
            }],
            &mut alloc
        )
        .err(),
        Some(BootfsError::InvalidPath)
    );
    let empty_and_file = [
        BootfsInput {
            path: "/empty",
            mode: MODE_READ,
            body: b"",
        },
        BootfsInput {
            path: "/hello.txt",
            mode: MODE_READ,
            body: b"franken-bootfs",
        },
    ];
    let built = build_bootfs(&empty_and_file, &mut alloc).unwrap();
    let mut ar =
        BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc).unwrap();
    let empty_obj = ar.open_sealed("/empty", &mut alloc).unwrap();
    assert_eq!(empty_obj.page_count, 0);
    assert_eq!(empty_obj.file_hash, expected_empty_blake3);
    assert_eq!(
        ar.fault_page_from_image(&empty_obj, 0, built.image.as_slice(), &mut alloc),
        Err(BootfsError::PageOutOfRange)
    );
    let hello = ar.open_sealed("/hello.txt", &mut alloc).unwrap();
    let page = ar
        .fault_page_from_image(&hello, 0, built.image.as_slice(), &mut alloc)
        .unwrap();
    assert_eq!(&page[..14], b"franken-bootfs");
    assert!(page[14..BOOTFS_PAGE_SIZE].iter().all(|&b| b == 0));
    // Cross-archive handle forgery MUST be rejected even when object_id overlaps!
    let other_built = build_bootfs(
        &[BootfsInput {
            path: "/other.txt",
            mode: MODE_READ,
            body: b"different-archive-bytes",
        }],
        &mut alloc,
    )
    .unwrap();
    let mut other_ar = BootfsArchive::mount(
        other_built.image.as_slice(),
        Some(other_built.root_digest),
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        other_ar.fault_page_from_image(&hello, 0, other_built.image.as_slice(), &mut alloc),
        Err(BootfsError::FileNotFound)
    );

    // 3. NUC.19: MSI-X zero-length rejection, queue-ring handle aliasing refused, and queue-full
    //    chain refused BEFORE advancing avail_idx!
    assert_eq!(
        VirtqueueGuard::negotiate(
            VirtioDeviceClass::Block,
            false,
            VIRTIO_F_VERSION_1,
            true,
            false,
            MsixWindow {
                table_pa: 0x1000,
                table_len: 0,
                pba_pa: 0x2000,
                pba_len: 0x1000,
            },
            1
        )
        .err(),
        Some(GuardError::InvalidConfig)
    );
    let mut g = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        MsixWindow {
            table_pa: 0xFEB0_2000,
            table_len: 0x1000,
            pba_pa: 0xFEB0_3000,
            pba_len: 0x1000,
        },
        1,
    )
    .unwrap();
    let rw = Rights::READ.union(Rights::WRITE);
    for hid in 1..=4u64 {
        g.register_buffer(hid, 0x100 + hid, 4096, rw, false, false, &mut alloc)
            .unwrap();
    }
    // Queue size = 2: 3-descriptor chain exceeds queue size -> refused atomically!
    g.create_guarded_queue(0, 2, 1, 2, 3, &mut alloc).unwrap();
    // Submitting a queue-ring handle (1) as a DMA buffer MUST fail!
    assert_eq!(
        g.poll_submit_chain(
            0,
            &[GuardDescRequest {
                buf_handle: 1,
                offset: 0,
                len: 64,
                direction: DmaDirection::DeviceRead,
            }],
            &mut alloc
        ),
        Err(GuardError::DuplicateOrInteriorPublication)
    );
    // Submitting 3 disjoint descriptors into a 2-slot queue MUST fail before avail_idx advances!
    let over_q = [
        GuardDescRequest {
            buf_handle: 4,
            offset: 0,
            len: 64,
            direction: DmaDirection::DeviceRead,
        },
        GuardDescRequest {
            buf_handle: 4,
            offset: 64,
            len: 64,
            direction: DmaDirection::DeviceRead,
        },
        GuardDescRequest {
            buf_handle: 4,
            offset: 128,
            len: 64,
            direction: DmaDirection::DeviceRead,
        },
    ];
    assert_eq!(
        g.poll_submit_chain(0, &over_q, &mut alloc),
        Err(GuardError::InvalidChainShape)
    );
    assert_eq!(g.queue(0).unwrap().avail_idx, 0);
    g.verify_invariants().unwrap();

    // 4. NUC.19 CopperGate `#48155`/`#48161` regression: 4-slot queue out-of-order completion!
    //    Chain A takes [0, 1], Chain B takes [2, 3], complete B FIRST, submit Chain C ->
    //    Chain C MUST take [2, 3] (oldest freed!) and NEVER touch live [0, 1], while avail_idx
    //    advances by 1 per chain and used_idx advances by 1 per completed chain!
    let mut ooo = VirtqueueGuard::negotiate(
        VirtioDeviceClass::Block,
        false,
        VIRTIO_F_VERSION_1,
        true,
        false,
        MsixWindow {
            table_pa: 0xFEB0_2000,
            table_len: 0x1000,
            pba_pa: 0xFEB0_3000,
            pba_len: 0x1000,
        },
        1,
    )
    .unwrap();
    for hid in 1..=6u64 {
        ooo.register_buffer(hid, 0x200 + hid, 4096, rw, false, false, &mut alloc)
            .unwrap();
    }
    ooo.create_guarded_queue(0, 4, 1, 2, 3, &mut alloc).unwrap();
    // DeviceWrite before DeviceRead violates Virtio 1.2 §2.7.13 -> refused BEFORE taking slots!
    assert_eq!(
        ooo.poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceWrite,
                },
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 64,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
            ],
            &mut alloc
        ),
        Err(GuardError::InvalidChainShape)
    );
    let (head_a, gen_a) = ooo
        .poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 64,
                    len: 128,
                    direction: DmaDirection::DeviceWrite,
                },
            ],
            &mut alloc,
        )
        .unwrap();
    let (head_b, gen_b) = ooo
        .poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 5,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
                GuardDescRequest {
                    buf_handle: 5,
                    offset: 64,
                    len: 128,
                    direction: DmaDirection::DeviceWrite,
                },
            ],
            &mut alloc,
        )
        .unwrap();
    assert_eq!(head_a, 0);
    assert_eq!(head_b, 2);
    assert_eq!(ooo.queue(0).unwrap().avail_idx, 2);
    assert_eq!(ooo.queue(0).unwrap().in_flight, 2);
    assert_eq!(ooo.queue(0).unwrap().free_descriptors, 0);
    // Queue full -> QueueFull!
    assert_eq!(
        ooo.poll_submit_chain(
            0,
            &[GuardDescRequest {
                buf_handle: 6,
                offset: 0,
                len: 64,
                direction: DmaDirection::DeviceRead,
            }],
            &mut alloc
        ),
        Err(GuardError::QueueFull)
    );
    // Complete Chain B FIRST (out of order!) with written_len=128 (within writable_capacity=128)!
    ooo.complete_chain(0, head_b, gen_b, 128, &mut alloc)
        .unwrap();
    assert_eq!(ooo.queue(0).unwrap().used_idx, 1);
    assert_eq!(ooo.queue(0).unwrap().in_flight, 1);
    assert_eq!(ooo.queue(0).unwrap().free_descriptors, 2);
    // Submit Chain C (2 descriptors) -> MUST receive slots [2, 3], NEVER touching live Chain A [0, 1]!
    let (head_c, gen_c) = ooo
        .poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 6,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
                GuardDescRequest {
                    buf_handle: 6,
                    offset: 64,
                    len: 128,
                    direction: DmaDirection::DeviceWrite,
                },
            ],
            &mut alloc,
        )
        .unwrap();
    assert_eq!(head_c, 2);
    assert_eq!(ooo.queue(0).unwrap().avail_idx, 3);
    assert_eq!(ooo.queue(0).unwrap().in_flight, 2);
    ooo.verify_invariants().unwrap();
    // Used-ring anomaly: overlong written_len > 128 quarantines queue & frees NOTHING!
    assert_eq!(
        ooo.complete_chain(0, head_a, gen_a, 129, &mut alloc),
        Err(GuardError::UsedOverlong)
    );
    assert!(ooo.queue(0).unwrap().quarantined);
    assert_eq!(ooo.queue(0).unwrap().in_flight, 2);
    // Subsequent submit or reap on quarantined queue fails closed with QueueQuarantined!
    assert_eq!(
        ooo.complete_chain(0, head_c, gen_c, 64, &mut alloc),
        Err(GuardError::QueueQuarantined)
    );
    // Verified device reset clears quarantine, retires pins, and restores full FIFO free list!
    let ep = ooo.begin_device_reset(false);
    ooo.complete_verified_reset(ep, true, &mut alloc).unwrap();
    assert!(!ooo.queue(0).unwrap().quarantined);
    assert_eq!(ooo.queue(0).unwrap().free_descriptors, 4);
    assert_eq!(ooo.queue(0).unwrap().avail_idx, 0);
    assert_eq!(ooo.queue(0).unwrap().used_idx, 0);
    // Also test UsedIndexJump and non-head interior descriptor index quarantine!
    let (h1, _) = ooo
        .poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 64,
                    len: 64,
                    direction: DmaDirection::DeviceWrite,
                },
            ],
            &mut alloc,
        )
        .unwrap();
    assert_eq!(h1, 0);
    // UsedIndexJump: seen_used_idx=2 while only 1 chain in flight!
    assert_eq!(
        ooo.reap_used_element(0, 2, 0, 0, None, &mut alloc),
        Err(GuardError::UsedIndexJump)
    );
    let ep2 = ooo.begin_device_reset(false);
    ooo.complete_verified_reset(ep2, true, &mut alloc).unwrap();
    let _ = ooo
        .poll_submit_chain(
            0,
            &[
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 0,
                    len: 64,
                    direction: DmaDirection::DeviceRead,
                },
                GuardDescRequest {
                    buf_handle: 4,
                    offset: 64,
                    len: 64,
                    direction: DmaDirection::DeviceWrite,
                },
            ],
            &mut alloc,
        )
        .unwrap();
    // Interior slot index 1 (not a chain head!) MUST be rejected with StaleDescriptorIndex & quarantined!
    assert_eq!(
        ooo.reap_used_element(0, 1, 1, 0, None, &mut alloc),
        Err(GuardError::StaleDescriptorIndex)
    );
    assert!(ooo.queue(0).unwrap().quarantined);
    ooo.verify_invariants().unwrap();

    // 5. NUC.19 CopperGate `#48233` regression:
    //    (a) 8-slot queue doing 10,000 submit+reap cycles MUST keep `live_descriptors().len()`
    //        bounded (0 when idle, <= 1 during cycle) with ZERO steady-state heap allocations!
    //    (b) `chain_slots`, `live_descriptor`, and `buffer` read-only publication accessors work
    //        across multi-queue out-of-order chains and O(1) swap-remove retirements!
    {
        use fos_nucleus_region::virtqueue_guard::MAX_CHAIN_LEN;
        let mut steady_alloc = AllocBudget::unlimited();
        let mut vg = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Entropy,
            false,
            VIRTIO_F_VERSION_1,
            true,
            false,
            MsixWindow {
                table_pa: 0xFEB0_2000,
                table_len: 0x1000,
                pba_pa: 0xFEB0_3000,
                pba_len: 0x1000,
            },
            1,
        )
        .unwrap();
        for hid in 1..=9u64 {
            vg.register_buffer(hid, 0x300 + hid, 4096, rw, false, false, &mut steady_alloc)
                .unwrap();
        }
        vg.create_guarded_queue(0, 8, 1, 2, 3, &mut steady_alloc)
            .unwrap();
        vg.create_guarded_queue(1, 4, 4, 5, 6, &mut steady_alloc)
            .unwrap();

        // Warm up 1 cycle so `live_descs` acquires its initial bounded buffer.
        let (h0, g0) = vg
            .poll_submit_chain(
                0,
                &[GuardDescRequest {
                    buf_handle: 7,
                    offset: 0,
                    len: 32,
                    direction: DmaDirection::DeviceWrite,
                }],
                &mut steady_alloc,
            )
            .unwrap();
        vg.complete_chain(0, h0, g0, 32, &mut steady_alloc).unwrap();
        let allocs_after_warmup = steady_alloc.allocations;

        // 10,000 submit+reap cycles MUST perform ZERO additional heap allocations!
        for _ in 0..10_000 {
            let (head, dgen) = vg
                .poll_submit_chain(
                    0,
                    &[GuardDescRequest {
                        buf_handle: 7,
                        offset: 0,
                        len: 32,
                        direction: DmaDirection::DeviceWrite,
                    }],
                    &mut steady_alloc,
                )
                .unwrap();
            assert_eq!(vg.live_descriptors().len(), 1);
            let mut slots = [0u16; MAX_CHAIN_LEN];
            assert_eq!(vg.chain_slots(0, head, &mut slots), Some(1));
            assert_eq!(slots[0], head);
            let ld = vg.live_descriptor(0, head).unwrap();
            assert_eq!(ld.buf_handle, 7);
            assert_eq!(ld.len, 32);
            vg.complete_chain(0, head, dgen, 32, &mut steady_alloc)
                .unwrap();
            assert_eq!(vg.live_descriptors().len(), 0);
            assert_eq!(vg.chain_slots(0, head, &mut slots), None);
            assert_eq!(vg.live_descriptor(0, head), None);
        }
        assert_eq!(
            steady_alloc.allocations, allocs_after_warmup,
            "steady-state submit/reap MUST NOT grow kernel heap!"
        );
        vg.verify_invariants().unwrap();

        // Multi-queue out-of-order chains + cross-queue swap-remove bijection + `chain_slots`!
        let (qa_head, qa_gen) = vg
            .poll_submit_chain(
                0,
                &[
                    GuardDescRequest {
                        buf_handle: 7,
                        offset: 0,
                        len: 64,
                        direction: DmaDirection::DeviceRead,
                    },
                    GuardDescRequest {
                        buf_handle: 7,
                        offset: 64,
                        len: 64,
                        direction: DmaDirection::DeviceRead,
                    },
                    GuardDescRequest {
                        buf_handle: 7,
                        offset: 128,
                        len: 64,
                        direction: DmaDirection::DeviceWrite,
                    },
                ],
                &mut steady_alloc,
            )
            .unwrap();
        let (qb_head, qb_gen) = vg
            .poll_submit_chain(
                1,
                &[
                    GuardDescRequest {
                        buf_handle: 8,
                        offset: 0,
                        len: 64,
                        direction: DmaDirection::DeviceRead,
                    },
                    GuardDescRequest {
                        buf_handle: 8,
                        offset: 64,
                        len: 64,
                        direction: DmaDirection::DeviceWrite,
                    },
                ],
                &mut steady_alloc,
            )
            .unwrap();
        let (qc_head, qc_gen) = vg
            .poll_submit_chain(
                0,
                &[
                    GuardDescRequest {
                        buf_handle: 9,
                        offset: 0,
                        len: 32,
                        direction: DmaDirection::DeviceRead,
                    },
                    GuardDescRequest {
                        buf_handle: 9,
                        offset: 32,
                        len: 32,
                        direction: DmaDirection::DeviceWrite,
                    },
                ],
                &mut steady_alloc,
            )
            .unwrap();

        let mut slots = [0u16; MAX_CHAIN_LEN];
        assert_eq!(vg.chain_slots(0, qa_head, &mut slots), Some(3));
        // Interior slot of qa MUST return None from chain_slots!
        assert_eq!(vg.chain_slots(0, slots[1], &mut slots), None);
        assert_eq!(vg.chain_slots(99, 0, &mut slots), None);
        assert_eq!(vg.chain_slots(1, qb_head, &mut slots), Some(2));
        assert_eq!(&slots[..2], &[0, 1]);
        assert_eq!(vg.buffer(8).unwrap().base_pfn, 0x308);

        // Retire qa on queue 0 first (swapping entries from queue 1 & queue 0 inside `live_descs`)!
        vg.complete_chain(0, qa_head, qa_gen, 64, &mut steady_alloc)
            .unwrap();
        vg.verify_invariants().unwrap();
        assert_eq!(vg.live_descriptors().len(), 4);
        assert_eq!(vg.chain_slots(0, qa_head, &mut slots), None);
        assert_eq!(vg.chain_slots(1, qb_head, &mut slots), Some(2));
        assert_eq!(vg.live_descriptor(1, 0).unwrap().buf_handle, 8);
        assert_eq!(vg.live_descriptor(0, qc_head).unwrap().buf_handle, 9);

        // Retire remaining chains and release buffers cleanly!
        vg.complete_chain(1, qb_head, qb_gen, 64, &mut steady_alloc)
            .unwrap();
        vg.complete_chain(0, qc_head, qc_gen, 32, &mut steady_alloc)
            .unwrap();
        assert_eq!(vg.live_descriptors().len(), 0);
        vg.release_buffer(8, &mut steady_alloc).unwrap();
        assert_eq!(vg.buffer(8), None);
        vg.verify_invariants().unwrap();
    }

    // 6. Pass-3 fresh-eyes regressions (STO.02 OOM DoS + NUC.19 MSI-X/PFN/GPU/MQ hardening):
    {
        use fos_nucleus_region::virtqueue_guard::{
            NET_CTRL_MQ, NET_CTRL_MQ_VQ_PAIRS_SET, NET_CTRL_OK, VIRTIO_NET_F_CTRL_VQ,
            VIRTIO_NET_F_MQ,
        };
        // (a) BootfsArchive::mount rejects huge entry_count BEFORE allocating `entries` (0 allocs!).
        let mut dos_img = vec![0u8; BOOTFS_PAGE_SIZE];
        dos_img[0..64].copy_from_slice(&built.image.as_slice()[0..64]);
        dos_img[16..20].copy_from_slice(&u32::MAX.to_le_bytes()); // entry_count
        dos_img[24..32].copy_from_slice(&64u64.to_le_bytes()); // page_hashes_offset
        dos_img[32..40].copy_from_slice(&(BOOTFS_PAGE_SIZE as u64).to_le_bytes()); // bodies_offset
        dos_img[40..48].copy_from_slice(&(BOOTFS_PAGE_SIZE as u64).to_le_bytes()); // total_size
        let mut zero_alloc = AllocBudget::fail_on(1);
        assert_eq!(
            BootfsArchive::mount(&dos_img, None, &mut zero_alloc)
                .err()
                .map(|(e, _)| e),
            Some(BootfsError::MalformedOffset)
        );

        // (b) MSI-X table near u64::MAX whose page-rounded span overflows MUST fail closed!
        let mut hi_msix = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Block,
            false,
            VIRTIO_F_VERSION_1,
            true,
            false,
            MsixWindow {
                table_pa: u64::MAX - 0x100,
                table_len: 0x100,
                pba_pa: 0x2000,
                pba_len: 0x100,
            },
            1,
        )
        .unwrap();
        assert_eq!(
            hi_msix.check_register_window(0xFEB0_0000, 0x1000, 4096, &mut alloc),
            Err(GuardError::MsixAliasOrWriteDenied)
        );
        // (c) Overflowing base_pfn * 4096 + len_bytes rejected upfront at register_buffer!
        assert_eq!(
            hi_msix.register_buffer(99, u64::MAX / 4096, 8192, rw, false, false, &mut alloc),
            Err(GuardError::ExtentOutOfBounds)
        );
        // (d) Write-only buffer refused for GPU host-read backing (ReversedDmaDirection)!
        hi_msix
            .register_buffer(100, 0x400, 4096, Rights::WRITE, false, false, &mut alloc)
            .unwrap();
        assert_eq!(
            hi_msix.gpu_attach_backing(7, 0, 100, 0, 4096, 1, false, &mut alloc),
            Err(GuardError::ReversedDmaDirection)
        );
        // (e) Quarantined virtio-net control queue MUST refuse reconcile_net_control!
        let mut net_g = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Net,
            false,
            VIRTIO_F_VERSION_1 | VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ,
            true,
            false,
            MsixWindow {
                table_pa: 0xFEB0_2000,
                table_len: 0x1000,
                pba_pa: 0xFEB0_3000,
                pba_len: 0x1000,
            },
            4,
        )
        .unwrap();
        for hid in 1..=5u64 {
            net_g
                .register_buffer(hid, 0x500 + hid, 4096, rw, false, false, &mut alloc)
                .unwrap();
        }
        let ctrl_q = net_g.net_control_queue().unwrap();
        net_g
            .create_guarded_queue(ctrl_q, 4, 1, 2, 3, &mut alloc)
            .unwrap();
        let ep = net_g.reset_epoch();
        net_g
            .authorize_net_control(&[NET_CTRL_MQ, NET_CTRL_MQ_VQ_PAIRS_SET, 2, 0], &mut alloc)
            .unwrap();
        let _ = net_g
            .poll_submit_chain(
                ctrl_q,
                &[
                    GuardDescRequest {
                        buf_handle: 4,
                        offset: 0,
                        len: 4,
                        direction: DmaDirection::DeviceRead,
                    },
                    GuardDescRequest {
                        buf_handle: 5,
                        offset: 0,
                        len: 1,
                        direction: DmaDirection::DeviceWrite,
                    },
                ],
                &mut alloc,
            )
            .unwrap();
        // Quarantine the control queue with an overlong used element!
        assert_eq!(
            net_g.reap_used_element(ctrl_q, 1, 0, 2, None, &mut alloc),
            Err(GuardError::UsedOverlong)
        );
        assert_eq!(
            net_g.reconcile_net_control(ep, 1, NET_CTRL_OK, &mut alloc),
            Err(GuardError::QueueQuarantined)
        );
        assert_eq!(net_g.active_mq_pairs(), 1);
    }

    // NUC.16 G1 (`fos-eq97v`): cross-instance lock acquisition denied, retired instance denies
    // pivot & hold acquisition, and panic at core_depth > 0 produces crashpack!
    verify_nuc16_unit_suite();
}

fn verify_nuc16_unit_suite() {
    use fos_nucleus_region::containment::{
        ComponentFaultKind, ContainmentError, ContainmentRuntime, PivotStep,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = ContainmentRuntime::new(128);
    let a = rt
        .create_instance(1, 1, 0x1000_0000, 8, 500, &mut alloc)
        .unwrap();
    let b = rt
        .create_instance(2, 2, 0x2000_0000, 8, 500, &mut alloc)
        .unwrap();
    // Overlapping arena with active instance `a` (`0x1000_0000..0x1000_8000`) MUST be denied!
    assert_eq!(
        rt.create_instance(3, 3, 0x1000_4000, 4, 500, &mut alloc),
        Err(ContainmentError::CrossArenaAccessDenied)
    );
    rt.register_thread(1, a, 0xAA00, &mut alloc).unwrap();
    assert_eq!(
        rt.register_thread(1, a, 0xAA01, &mut alloc),
        Err(ContainmentError::InvalidThread)
    );
    rt.register_thread(2, b, 0xBB00, &mut alloc).unwrap();
    rt.create_lock(1, a, &mut alloc).unwrap();
    assert_eq!(
        rt.create_lock(1, a, &mut alloc),
        Err(ContainmentError::InvalidLock)
    );
    // Recursive self-acquire by current owner MUST be refused!
    assert_eq!(rt.lock_acquire_or_wait(1, 1, 5), Ok(true));
    assert_eq!(
        rt.lock_acquire_or_wait(1, 1, 5),
        Err(ContainmentError::InvalidLock)
    );
    assert_eq!(
        rt.lock_acquire_or_wait(1, 2, 1),
        Err(ContainmentError::CrossArenaAccessDenied)
    );
    rt.inject_component_fault(a, 1, ComponentFaultKind::WatchdogExpiry, &mut alloc)
        .unwrap();
    assert_eq!(
        rt.enter_core_mutation(1),
        Err(ContainmentError::InstanceFaulted)
    );
    assert_eq!(
        rt.expire_nested_handler_during_core(1, true, &mut alloc),
        Err(ContainmentError::InstanceFaulted)
    );
    assert_eq!(
        rt.interrupt_pivot(1, PivotStep::CoreSide, a),
        Err(ContainmentError::InstanceFaulted)
    );
    assert_eq!(
        rt.acquire_hold(a, 9, 2, true, &mut alloc),
        Err(ContainmentError::InstanceFaulted)
    );
    rt.enter_core_mutation(2).unwrap();
    assert_eq!(
        rt.inject_component_fault(b, 2, ComponentFaultKind::Panic, &mut alloc),
        Err(ContainmentError::CoreFaultEscalated)
    );
    assert_eq!(rt.crashpacks().len(), 1);
    let c = rt
        .create_instance(3, 3, 0x3000_0000, 8, 500, &mut alloc)
        .unwrap();
    rt.register_thread(3, c, 0xCC00, &mut alloc).unwrap();
    rt.enter_core_mutation(3).unwrap();
    assert_eq!(
        rt.expire_nested_handler_during_core(3, false, &mut alloc),
        Err(ContainmentError::CoreFaultEscalated)
    );
    assert_eq!(rt.crashpacks().len(), 2);
    let exposed = |pack: usize| rt.crashpacks()[pack].partial_state_exposed;
    assert_eq!([exposed(0), exposed(1)], [false; 2]);
    rt.verify_invariants().unwrap();

    // SEC.04 G1 (`fos-97wyz`): stale policy revision on endorsement rejected, lattice monotonicity
    // laws (idempotence, commutativity, associativity), and non-endorseable sink refusal!
    verify_sec04_unit_suite();
}

fn verify_sec04_unit_suite() {
    use fos_nucleus_region::labels::{
        CAT_PUBLIC, CAT_REPO_FIRST_PARTY, CAT_SECRET_CRED, Clearance, EndorsementReceipt,
        InfoLabel, Integrity, LabelError, LabelPolicyEngine, SinkPolicy, TAINT_EXTERNAL_TEXT,
        TAINT_NONE, TAINT_PII,
    };
    let mut alloc = AllocBudget::unlimited();
    let a = InfoLabel::new(CAT_REPO_FIRST_PARTY, Integrity::Agent, TAINT_NONE);
    let b = InfoLabel::new(CAT_SECRET_CRED, Integrity::Vetted, TAINT_PII);
    assert_eq!(a.join(b), b.join(a));
    assert_eq!(a.join(a), a);
    assert!(a.flows_to(a.join(b)));
    assert!(b.flows_to(a.join(b)));
    assert!(!a.join(b).flows_to(a));

    let mut eng = LabelPolicyEngine::new(3);
    eng.add_node(
        1,
        InfoLabel::new(CAT_PUBLIC, Integrity::Untrusted, TAINT_EXTERNAL_TEXT),
        Clearance {
            max_conf: CAT_PUBLIC,
            min_integrity: Integrity::Untrusted,
            allowed_taint: TAINT_EXTERNAL_TEXT,
        },
        &mut alloc,
    )
    .unwrap();
    eng.add_sink(
        SinkPolicy {
            sink_id: 1,
            max_conf: CAT_PUBLIC,
            min_integrity: Integrity::Agent,
            forbidden_taint: TAINT_EXTERNAL_TEXT,
            allows_endorsement: true,
        },
        &mut alloc,
    )
    .unwrap();
    // Stale policy_revision (2 != 3) MUST be refused!
    eng.issue_endorsement(
        EndorsementReceipt {
            receipt_id: 1,
            sink_id: 1,
            artifact_digest: 42,
            policy_revision: 2,
            clears_taint: TAINT_EXTERNAL_TEXT,
            endorses_to_integrity: Integrity::Agent,
            releases_conf: 0,
            remaining_uses: 1,
        },
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        eng.evaluate_sink(1, 1, 42, Some(1), &mut alloc),
        Err(LabelError::EndorsementPolicyStale)
    );
    assert_eq!(eng.sink_outputs_emitted(), 0);
    // DEC-61: adding an edge from high-confidentiality node to low-clearance reader MUST refuse at creation!
    eng.add_node(
        2,
        InfoLabel::new(CAT_SECRET_CRED, Integrity::Operator, TAINT_NONE),
        Clearance {
            max_conf: CAT_SECRET_CRED,
            min_integrity: Integrity::Untrusted,
            allowed_taint: 0,
        },
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        eng.add_edge(2, 1, false, &mut alloc),
        Err(LabelError::FlowDeniedByClearance)
    );
    // Duplicate receipt_id and zero-use receipt MUST be refused!
    assert_eq!(
        eng.issue_endorsement(
            EndorsementReceipt {
                receipt_id: 1,
                sink_id: 1,
                artifact_digest: 42,
                policy_revision: 3,
                clears_taint: TAINT_EXTERNAL_TEXT,
                endorses_to_integrity: Integrity::Agent,
                releases_conf: 0,
                remaining_uses: 1,
            },
            &mut alloc,
        ),
        Err(LabelError::EndorsementScopeDenied)
    );
    assert_eq!(
        eng.issue_endorsement(
            EndorsementReceipt {
                receipt_id: 2,
                sink_id: 1,
                artifact_digest: 42,
                policy_revision: 3,
                clears_taint: TAINT_EXTERNAL_TEXT,
                endorses_to_integrity: Integrity::Agent,
                releases_conf: 0,
                remaining_uses: 0,
            },
            &mut alloc,
        ),
        Err(LabelError::EndorsementScopeDenied)
    );
    eng.verify_invariants().unwrap();

    // `fos-bsitw`: a cleared log goes on with the next number.
    let refused = |eng: &mut LabelPolicyEngine, alloc: &mut AllocBudget| {
        eng.evaluate_sink(1, 1, 42, Some(99), alloc).unwrap_err();
        eng.audit_log().last().unwrap().seq
    };
    let last = refused(&mut eng, &mut alloc);
    assert_eq!(last as usize, eng.audit_log().len());
    eng.clear_audit_log();
    assert_eq!(refused(&mut eng, &mut alloc), last + 1);
    assert_eq!(eng.audit_log().len(), 1);

    // NUC.09 G1 (`fos-hs0yo`): sticky writeback error reported to EVERY live holder, Physical
    // executable denial, SealedFileSnapshot isolation after parent overwrite, and per-zone dirty
    // quota enforcement across repeated child open/dirty/close cycles!
    verify_nuc09_unit_suite();
}

fn verify_nuc09_unit_suite() {
    use fos_nucleus_region::page_cache::{CacheError, PageCacheRuntime, VmoKind, WritebackOutcome};
    let mut alloc = AllocBudget::unlimited();
    let mut pc = PageCacheRuntime::try_new(16, 4, &mut alloc).unwrap();
    pc.register_zone(1, 16, 3, &mut alloc).unwrap();
    let mgen = pc.register_mount(1, 16, &mut alloc).unwrap();

    // 1. Physical VMO cannot be mapped executable; unsealed Anonymous cannot be mapped executable!
    let phys = pc
        .create_vmo(
            VmoKind::Physical { device_grant: 9 },
            1,
            1,
            1,
            1,
            false,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        pc.open_handle(phys, false, true, true, &mut alloc),
        Err(CacheError::PhysicalExecutableDenied)
    );
    let anon = pc
        .create_vmo(VmoKind::Anonymous, 2, 1, 1, 1, false, &mut alloc)
        .unwrap();
    assert_eq!(
        pc.open_handle(anon, false, true, true, &mut alloc),
        Err(CacheError::ExecutableRequiresSealed)
    );

    // 2. Sticky writeback error (`FOS-INV-31`): dirty bit NEVER discarded on I/O failure AND EVERY
    //    live holder observes StickyWritebackError independently!
    let file = pc
        .create_vmo(
            VmoKind::PagerBacked {
                mount_id: 1,
                mount_gen: mgen,
                inode_id: 10,
            },
            10,
            4,
            1,
            1,
            true,
            &mut alloc,
        )
        .unwrap();
    let h1 = pc
        .open_handle(file, true, false, false, &mut alloc)
        .unwrap();
    let h2 = pc
        .open_handle(file, false, false, false, &mut alloc)
        .unwrap();
    let ep1 = pc
        .write_via_handle(h1, 0, 0, b"ORIG-SNAP", &mut alloc)
        .unwrap();
    // Take SealedFileSnapshot (inherits NO_DUMP=true & keeps ORIG-SNAP independent of overwrites!)
    let snap = pc.seal_file_snapshot(file, 1, 1, &mut alloc).unwrap();
    assert!(pc.vmo(snap).unwrap().no_dump);
    let snap_h = pc
        .open_handle(snap, false, false, false, &mut alloc)
        .unwrap();

    // Fail writeback -> dirty bit retained, BOTH h1 and h2 observe StickyWritebackError!
    let wb_fail = pc.begin_writeback(file, 0, &mut alloc).unwrap();
    assert_eq!(
        pc.complete_writeback(wb_fail, false),
        Ok(WritebackOutcome::IoErrorSticky)
    );
    let (fid, _) = pc.read_via_handle(h1, 0).unwrap();
    assert!(pc.frame(fid).unwrap().dirty);
    assert_eq!(
        pc.sync_via_handle(h1, ep1),
        Err(CacheError::StickyWritebackError)
    );
    assert_eq!(
        pc.sync_via_handle(h2, ep1),
        Err(CacheError::StickyWritebackError)
    );
    // Overwrite parent file -> snapshot STILL reads exact ORIG-SNAP!
    let _ = pc
        .write_via_handle(h1, 0, 0, b"OVERWRITTEN", &mut alloc)
        .unwrap();
    let (_, snap_bytes) = pc.read_via_handle(snap_h, 0).unwrap();
    assert_eq!(&snap_bytes[..9], b"ORIG-SNAP");

    // 3. Zone dirty quota (limit=3; 2 dirty pages currently charged: file page 0 + snap page 0):
    //    3rd dirty page succeeds, 4th MUST fail with DirtyQuotaExceeded!
    let _ = pc
        .write_via_handle(h1, 1, 0, b"DIRTY-3", &mut alloc)
        .unwrap();
    assert_eq!(
        pc.write_via_handle(h1, 2, 0, b"OVER-QUOTA", &mut alloc),
        Err(CacheError::DirtyQuotaExceeded)
    );
    pc.verify_invariants().unwrap();

    // 4. Memory pressure takes the clean pages first, and a dirty one only
    //    through a write-back slot. Reading rights do not allow a truncation.
    let mut pc = PageCacheRuntime::try_new(4, 1, &mut alloc).unwrap();
    pc.register_zone(1, 4, 4, &mut alloc).unwrap();
    let kind = VmoKind::PagerBacked {
        mount_id: 1,
        mount_gen: pc.register_mount(1, 4, &mut alloc).unwrap(),
        inode_id: 10,
    };
    let file = pc.create_vmo(kind, 10, 4, 1, 1, false, &mut alloc).unwrap();
    let writer = pc
        .open_handle(file, true, false, false, &mut alloc)
        .unwrap();
    let reader = pc
        .open_handle(file, false, false, false, &mut alloc)
        .unwrap();
    for page in 0..3 {
        pc.write_via_handle(writer, page, 0, b"page", &mut alloc)
            .unwrap();
    }
    for page in 0..2 {
        let write = pc.begin_writeback(file, page, &mut alloc).unwrap();
        assert_eq!(
            pc.complete_writeback(write, true),
            Ok(WritebackOutcome::Cleaned)
        );
    }
    for (target, frames, slots) in [(3, 2, 0), (4, 0, 1)] {
        let (id, bytes) = pc.read_via_handle(writer, 2).unwrap();
        assert!(pc.frame(id).unwrap().dirty && bytes.starts_with(b"page"));
        let report = pc
            .reclaim_under_pressure_zero_alloc(target, &mut alloc)
            .unwrap();
        assert_eq!(
            (report.frames_reclaimed, report.reserve_slots_used),
            (frames, slots)
        );
    }
    // A page that is written again during its own write-back stays dirty.
    pc.write_via_handle(writer, 2, 0, b"more", &mut alloc)
        .unwrap();
    for outcome in [
        WritebackOutcome::RedirtiedPreserved,
        WritebackOutcome::Cleaned,
    ] {
        let (id, bytes) = pc.read_via_handle(writer, 2).unwrap();
        assert!(pc.frame(id).unwrap().dirty && bytes.starts_with(b"more"));
        assert_eq!(pc.complete_staged_writeback(0, true), Ok(outcome));
        pc.verify_invariants().unwrap();
        pc.reclaim_under_pressure_zero_alloc(4, &mut alloc).unwrap();
    }
    assert_eq!(pc.free_frame_count(), 4);
    assert_eq!(
        pc.complete_staged_writeback(0, true),
        Err(CacheError::InvalidWriteback)
    );
    assert_eq!(
        pc.truncate_via_handle(reader, 1),
        Err(CacheError::ReadOnlyHandle)
    );
    assert_eq!(pc.vmo(file).unwrap().size_pages, 4);
    pc.truncate_via_handle(writer, 1).unwrap();
    assert_eq!(pc.vmo(file).unwrap().size_pages, 1);
    pc.verify_invariants().unwrap();

    // SEC.03 G1 (`fos-s85xr`): R2 missing compensation denied, incomplete coverage denied, double
    // spend refused, IrrecoverablyUnknown escalation past probe deadline, and at-most-one final receipt!
    verify_sec03_unit_suite();
}

fn verify_sec03_unit_suite() {
    use fos_nucleus_region::warden::{
        DecisionContext, EffectClass, EffectCommitment, EffectFamily, EffectIdentity,
        EffectProposal, ExecutionProvenance, HostedPolicyAdapter, IndependentReceiver, IntentLog,
        IntentRecord, MediationPosture, ReceiptOutcome, RepoRefScope, ResolvedTarget,
        RetryResolution, StandingGrant, WardenEngine, WardenError,
    };
    let mut alloc = AllocBudget::unlimited();
    // HostedPolicyAdapter refuses non-Hosted posture!
    assert_eq!(
        HostedPolicyAdapter::new(1, 1, MediationPosture::NativeBrokeredEffects).err(),
        Some(WardenError::InvalidConfig)
    );
    let mut eng = WardenEngine::new(5, 2, MediationPosture::HostedBrokeredEffects);
    // The fourth place stays free: the reserve must not run out before the grant does.
    eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 4 })
        .unwrap();
    let mut recv = IndependentReceiver::new();
    let grant = StandingGrant {
        grant_id: 1,
        family: EffectFamily::RepoPublish,
        broker_id: 9,
        session_principal: 42,
        session_id: 1,
        zone_id: 1,
        repo_scope_filter: Some(RepoRefScope::Staging),
        max_conf: 0x0F,
        forbidden_taint: 0xFF,
        policy_epoch: 5,
        principal_generation: 2,
        requires_full_coverage: true,
        max_uses: 2,
        uses_remaining: 2,
        max_bytes: 1024,
        bytes_remaining: 1024,
        max_cost: 50,
        cost_remaining: 50,
        expires_ns: 10_000,
        revoked: false,
    };
    eng.register_standing_grant(grant, &mut alloc).unwrap();
    let base = EffectProposal {
        identity: EffectIdentity {
            family: EffectFamily::RepoPublish,
            class: EffectClass::R2,
            session_principal: 42,
            session_id: 1,
            zone_id: 1,
            execution: ExecutionProvenance {
                principal_generation: 2,
                manifest_digest: [1; 32],
                execution_generation: 1,
                full_coverage: true,
            },
            target: ResolvedTarget::RepoRef {
                repo_id: 1,
                ref_scope: RepoRefScope::Staging,
                ref_name_hash: 1,
                expected_old_oid: 1,
                target_new_oid: 2,
            },
            commitment: EffectCommitment::FrozenEffect {
                payload_digest: [2; 32],
                payload_size: 128,
            },
            broker_id: 9,
            contract_version: 1,
        },
        context: DecisionContext {
            region_id: 1,
            trace_id: 1,
            effective_label_conf: 1,
            effective_label_taint: 0,
            qty_bytes: 128,
            qty_calls: 1,
            qty_cost: 5,
            operation_key: [7; 32],
            has_compensation: true,
            deadline_ns: 9_000,
            policy_epoch: 5,
            decision_snapshot_seq: 1,
        },
    };
    // FOS-INV-33: while audit is degraded an R2 or R3 proposal is refused before any decision
    // or permit exists; once the kernel reports the gap recorded, policy decides again.
    eng.observe_audit_degraded(true);
    assert_eq!(
        eng.reserve_permit_and_intent(&base, 100, &mut alloc),
        Err(WardenError::AuditDegraded)
    );
    let mut r3 = base;
    r3.identity.class = EffectClass::R3;
    assert_eq!(
        eng.reserve_permit_and_intent(&r3, 100, &mut alloc),
        Err(WardenError::AuditDegraded)
    );
    assert!(eng.permits().is_empty());
    eng.observe_audit_degraded(false);
    // R2 without compensation refused; incomplete execution coverage refused!
    let mut no_comp = base;
    no_comp.context.has_compensation = false;
    assert_eq!(
        eng.reserve_permit_and_intent(&no_comp, 100, &mut alloc),
        Err(WardenError::MissingCompensationForR2)
    );
    let mut inc_cov = base;
    inc_cov.identity.execution.full_coverage = false;
    assert_eq!(
        eng.reserve_permit_and_intent(&inc_cov, 100, &mut alloc),
        Err(WardenError::IncompleteExecutionCoverage)
    );
    // Reserve + sync + broker mismatch refused + lost-reply dispatch -> Unknown -> second spend refused!
    let RetryResolution::FreshReservation {
        permit_id,
        intent_id,
    } = eng
        .reserve_permit_and_intent(&base, 100, &mut alloc)
        .unwrap()
    else {
        panic!("expected fresh reservation");
    };
    let ack = eng.intents().last().unwrap().acknowledged_by(1);
    assert_eq!(ack.intent_id, intent_id);
    eng.acknowledge_intent(ack).unwrap();
    assert_eq!(
        eng.broker_dispatch(permit_id, 999, 200, false, 1_000, &mut recv, &mut alloc),
        Err(WardenError::BrokerMismatch)
    );
    let unk = eng
        .broker_dispatch(permit_id, 9, 200, true, 1_000, &mut recv, &mut alloc)
        .unwrap();
    assert_eq!(unk.outcome, ReceiptOutcome::Unknown);
    assert_eq!(
        eng.broker_dispatch(permit_id, 9, 201, false, 1_000, &mut recv, &mut alloc),
        Err(WardenError::PermitAlreadySpent)
    );
    // Resolving past probe deadline escalates to IrrecoverablyUnknown; second final receipt refused!
    let irrec = eng
        .resolve_unknown_receipt(intent_id, ReceiptOutcome::Confirmed, 1_500, &mut alloc)
        .unwrap();
    assert_eq!(irrec.outcome, ReceiptOutcome::IrrecoverablyUnknown);
    assert_eq!(
        eng.resolve_unknown_receipt(intent_id, ReceiptOutcome::Confirmed, 1_600, &mut alloc),
        Err(WardenError::AtMostOneFinalReceipt)
    );
    eng.verify_invariants(&recv).unwrap();

    // `fos-bsitw`: the engine drops what is settled and keeps the count. An
    // effect without a final receipt stays, with the key that finds it again.
    let made = eng.totals();
    assert_eq!((made.permits, made.intents, made.receipts), (1, 1, 2));
    assert_eq!(made.decisions as usize, eng.decisions().len());
    let mut open = base;
    open.context.operation_key = [8; 32];
    let RetryResolution::FreshReservation {
        permit_id: open_permit,
        intent_id: open_intent,
    } = eng
        .reserve_permit_and_intent(&open, 300, &mut alloc)
        .unwrap()
    else {
        panic!("expected fresh reservation");
    };
    let ack = eng.intents().last().unwrap().acknowledged_by(1);
    assert_eq!(ack.intent_id, open_intent);
    eng.acknowledge_intent(ack).unwrap();
    eng.broker_dispatch(open_permit, 9, 300, true, 1_000, &mut recv, &mut alloc)
        .unwrap();
    eng.retire_settled(&mut recv);
    assert_eq!(eng.intents().len(), 1);
    assert_eq!(eng.intents()[0].intent_id, open_intent);
    assert_eq!((eng.permits().len(), eng.receipts().len()), (1, 1));
    assert_eq!((eng.decisions().len(), recv.dispatches().len()), (1, 1));
    assert_eq!(
        eng.reserve_permit_and_intent(&open, 400, &mut alloc),
        Ok(RetryResolution::ExistingIntent {
            intent_id: open_intent,
            receipt: Some(ReceiptOutcome::Unknown),
        })
    );
    // Its two uses are gone, and dropping records gives none back.
    let mut third = base;
    third.context.operation_key = [9; 32];
    assert_eq!(
        eng.reserve_permit_and_intent(&third, 400, &mut alloc),
        Err(WardenError::GrantAllowanceExhausted)
    );
    eng.verify_invariants(&recv).unwrap();
    eng.resolve_unknown_receipt(open_intent, ReceiptOutcome::Confirmed, 500, &mut alloc)
        .unwrap();
    eng.retire_settled(&mut recv);
    assert!(eng.intents().is_empty() && eng.permits().is_empty() && eng.receipts().is_empty());
    assert!(eng.decisions().is_empty() && recv.dispatches().is_empty());
    let made = eng.totals();
    assert_eq!((made.permits, made.intents, made.receipts), (2, 2, 4));
    assert_eq!(recv.total(), 2);

    // `fos-sqciw`: the hosted path needs the service's answer to this very intent.
    let mut adapter =
        HostedPolicyAdapter::new(5, 2, MediationPosture::HostedBrokeredEffects).unwrap();
    let log = IntentLog::Durable { epoch: 1, room: 8 };
    adapter.engine.report_intent_log(log).unwrap();
    let (max_uses, uses_remaining) = (3, 3);
    let grant = StandingGrant {
        max_uses,
        uses_remaining,
        ..grant
    };
    adapter
        .engine
        .register_standing_grant(grant, &mut alloc)
        .unwrap();
    let mut sink = IndependentReceiver::new();
    // A proposal without its answer can come again and keeps its permit. Once it has left, it
    // cannot.
    for (key, answered_by, came_out, uses, sent) in [
        (20, None, Err(WardenError::IntentNotDurable), 2, 0),
        (21, Some(2), Err(WardenError::StaleWitnessEpoch), 1, 0),
        (20, Some(2), Err(WardenError::StaleWitnessEpoch), 1, 0),
        (20, Some(1), Ok(ReceiptOutcome::Confirmed), 1, 1),
        (20, Some(1), Err(WardenError::PermitAlreadySpent), 1, 1),
        (22, Some(1), Ok(ReceiptOutcome::Confirmed), 0, 2),
    ] {
        let mut asked = base;
        asked.context.operation_key = [key; 32];
        let answer = |intent: &IntentRecord| answered_by.map(|epoch| intent.acknowledged_by(epoch));
        let got = adapter.authorize_and_dispatch(&asked, 100, answer, &mut sink, &mut alloc);
        assert_eq!(got.map(|receipt| receipt.outcome), came_out);
        let now = adapter.engine.capture_snapshot(&mut alloc).unwrap();
        let left = now.standing_grants.as_slice()[0].uses_remaining;
        assert_eq!((left, sink.dispatches().len()), (uses, sent), "{key}");
    }
    assert_eq!(sink.dispatches()[0].commitment, base.identity.commitment);

    // STO.03 G1 (`fos-sukll`): symlink loop refusal, exclusive lock conflict, label clearance
    // denial (`FOS-INV-12`), and system-authorized `fos.*` xattr allowed vs non-system refused!
    verify_sto03_unit_suite();
}

fn verify_sto03_unit_suite() {
    use fos_nucleus_region::vfs::{NodeKind, VfsError, VfsRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    let root = vfs.mount_zone_root(1, 1, &mut alloc).unwrap();
    let _ = vfs
        .create_entry(
            root,
            "loop_a",
            2,
            NodeKind::Symlink,
            Some("loop_b"),
            0,
            0,
            0o777,
            0,
            &mut alloc,
        )
        .unwrap();
    let _ = vfs
        .create_entry(
            root,
            "loop_b",
            3,
            NodeKind::Symlink,
            Some("loop_a"),
            0,
            0,
            0o777,
            0,
            &mut alloc,
        )
        .unwrap();
    let r_cap = vfs
        .open_node(1, 1, root, Rights::READ, 0, None, &mut alloc)
        .unwrap();
    assert_eq!(
        vfs.resolve_beneath(r_cap, "loop_a"),
        Err(VfsError::SymlinkLoop)
    );
    // Label clearance check (`FOS-INV-12`): secret file (`label_conf = 0x4`) refused under `max_conf = 0x1`!
    let sec = vfs
        .create_entry(
            root,
            "secret.key",
            4,
            NodeKind::File,
            None,
            0,
            0,
            0o644,
            0x4,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        vfs.open_node(1, 1, sec, Rights::READ, 0x1, None, &mut alloc),
        Err(VfsError::LabelDenied)
    );
    let h1 = vfs
        .open_node(
            1,
            1,
            sec,
            Rights::READ.union(Rights::WRITE),
            0x7,
            None,
            &mut alloc,
        )
        .unwrap();
    let h2 = vfs
        .open_node(
            2,
            1,
            sec,
            Rights::READ.union(Rights::WRITE),
            0x7,
            None,
            &mut alloc,
        )
        .unwrap();
    let _ = vfs.acquire_lock(h1, true, true, &mut alloc).unwrap();
    assert_eq!(
        vfs.acquire_lock(h2, true, false, &mut alloc),
        Err(VfsError::LockConflict)
    );
    assert_eq!(
        vfs.set_xattr(h1, "fos.label", false),
        Err(VfsError::ReservedNamespaceDenied)
    );
    assert_eq!(vfs.set_xattr(h1, "fos.label", true), Ok(()));

    // A truncation needs the write right, ends every lease on the old size,
    // and the cut bytes read as zeros if the file grows again. Two readers can
    // lock a file together, but no writer with them.
    let file = vfs
        .create_entry(
            root,
            "plain.txt",
            5,
            NodeKind::File,
            None,
            0,
            0,
            0o644,
            0,
            &mut alloc,
        )
        .unwrap();
    let both = Rights::READ.union(Rights::WRITE);
    let [writer, other, reader] = [(1, both), (2, both), (3, Rights::READ)].map(|(pid, rights)| {
        vfs.open_node(pid, 1, file, rights, 0x7, None, &mut alloc)
            .unwrap()
    });
    vfs.acquire_lock(writer, true, false, &mut alloc).unwrap();
    assert_eq!(
        vfs.acquire_lock(other, true, true, &mut alloc),
        Err(VfsError::LockConflict)
    );
    vfs.acquire_lock(other, true, false, &mut alloc).unwrap();
    vfs.write_file(writer, 0, b"0123456789").unwrap();
    let lease = vfs
        .grant_attribute_lease(file, file.mount_gen, &mut alloc)
        .unwrap();
    assert_eq!(
        vfs.truncate_file(reader, 4),
        Err(VfsError::PermissionDenied)
    );
    assert_eq!(vfs.read_leased_attr(lease).unwrap().cached_size, 10);
    vfs.truncate_file(writer, 4).unwrap();
    assert_eq!(vfs.read_leased_attr(lease), Err(VfsError::LeaseInvalidated));
    vfs.truncate_file(writer, 10).unwrap();
    let mut bytes = [0xFF; 10];
    assert_eq!(vfs.read_file(reader, 0, &mut bytes), Ok(10));
    assert_eq!(&bytes, b"0123\0\0\0\0\0\0");
    vfs.verify_invariants().unwrap();

    // NET.01 G1 (`fos-5cdmi`): IPv4 bad checksum rejection, IPv6 fragment header decode, non-overlapping
    // reassembly success, and deterministic ISN reproducibility!
    verify_net01_unit_suite();
}

fn verify_net01_unit_suite() {
    use fos_nucleus_region::net_proto::{
        IPV6_NEXT_FRAGMENT, IpFamily, NetError, PROTO_UDP, ReassemblyTable, decode_ipv4,
        decode_ipv6_fragment, derive_deterministic_isn, encode_ipv4,
    };
    let mut alloc = AllocBudget::unlimited();
    let ip_a = [10, 0, 0, 1];
    let ip_b = [10, 0, 0, 2];
    let mut ip_buf = [0u8; 64];
    let n = encode_ipv4(ip_a, ip_b, PROTO_UDP, 5, 0, false, b"ok", &mut ip_buf).unwrap();
    ip_buf[11] ^= 0xFF; // corrupt IPv4 header checksum!
    assert_eq!(decode_ipv4(&ip_buf[..n]), Err(NetError::BadChecksum));

    // Real IPv6 base header (40B) + Fragment Extension Header (8B, offset=16, M=0, id=0x12345678)!
    let mut v6 = [0u8; 56];
    v6[0] = 0x60; // version 6
    v6[4..6].copy_from_slice(&16u16.to_be_bytes()); // payload_len = 8 frag hdr + 8 data
    v6[6] = IPV6_NEXT_FRAGMENT;
    v6[40] = PROTO_UDP;
    v6[42..44].copy_from_slice(&16u16.to_be_bytes()); // offset 16, M=0
    v6[44..48].copy_from_slice(&0x1234_5678u32.to_be_bytes());
    v6[48..56].copy_from_slice(b"V6FRAG!!");
    let (fh, fdata) = decode_ipv6_fragment(&v6).unwrap();
    assert_eq!(fh.frag_offset_bytes, 16);
    assert!(!fh.more_fragments);
    assert_eq!(fh.ident, 0x1234_5678);
    assert_eq!(fdata, b"V6FRAG!!");

    // Non-overlapping out-of-order reassembly succeeds and reconciles charge to 0!
    let mut rt = ReassemblyTable::new(256);
    assert_eq!(
        rt.insert_fragment(
            IpFamily::V4,
            &ip_a,
            &ip_b,
            42,
            PROTO_UDP,
            8,
            false,
            b"WORLD!!!",
            10,
            500,
            &mut alloc
        ),
        Ok(None)
    );
    let done = rt
        .insert_fragment(
            IpFamily::V4,
            &ip_a,
            &ip_b,
            42,
            PROTO_UDP,
            0,
            true,
            b"HELLO---",
            20,
            500,
            &mut alloc,
        )
        .unwrap()
        .unwrap();
    assert_eq!(done.0, 16);
    assert_eq!(&done.1[..16], b"HELLO---WORLD!!!");
    assert_eq!(rt.budget_bytes_used(), 0);
    rt.verify_invariants().unwrap();

    // Deterministic ISN depends strictly on seed + 4-tuple!
    let i1 = derive_deterministic_isn(7, ip_a, 1000, ip_b, 80);
    let i2 = derive_deterministic_isn(7, ip_a, 1000, ip_b, 80);
    let i3 = derive_deterministic_isn(8, ip_a, 1000, ip_b, 80);
    assert_eq!(i1, i2);
    assert_ne!(i1, i3);

    // Reality Check §4C / Priority 5: complete L2 Ethernet+IPv4+TCP echo & HTTP/1.0 GET exchange!
    verify_net01_l2_tcp_and_http_exchange();

    // NET.01 G1 (`fos-gmu0o.10`): packet scripts, RFC 6582 NewReno, IPv4/IPv6 reassembly &
    // RFC 8200 key without protocol, and all-8-parsers fuzz corpus + 3 seeded defects!
    verify_net01_fos_gmu0o_10_suite();

    // GFT.02 G1 (`fos-d5mun`): bad ELF magic refused, non-executable entry refused, and PIE load
    // bias shifts entry_va cleanly on both architectures!
    verify_gft02_unit_suite();
}

fn verify_net01_fos_gmu0o_10_suite() {
    use fos_nucleus_region::net_proto::scripts::{
        ParserTarget, parse_packet_script, run_packet_script, run_parser_fuzz_campaign,
    };
    use fos_nucleus_region::net_proto::{
        IpFamily, MAX_REASSEMBLY_BYTES, NetError, PROTO_TCP, PROTO_UDP, ReassemblyTable,
        TcpEndpoint,
    };

    let mut alloc = AllocBudget::unlimited();
    let ip_a = [10, 0, 0, 1];
    let ip_b = [10, 0, 0, 2];
    let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];

    // 1. Reassembly up to MAX_REASSEMBLY_BYTES (8192) & IPv6 key excludes protocol (RFC 8200 §4.5).
    assert_eq!(MAX_REASSEMBLY_BYTES, 8192);
    let mut rt = ReassemblyTable::new(MAX_REASSEMBLY_BYTES * 2);
    let mut big = Vec::with_capacity(4096);
    for i in 0..4096usize {
        big.push((i.wrapping_mul(13) ^ 0x3C) as u8);
    }
    let mut reassembled = None;
    for chunk in [15, 0, 14, 1, 13, 2, 12, 3, 11, 4, 10, 5, 9, 6, 8, 7] {
        let off = chunk * 256;
        let more = chunk != 15;
        if let Some(done) = rt
            .insert_fragment(
                IpFamily::V4,
                &ip_a,
                &ip_b,
                99,
                PROTO_UDP,
                off,
                more,
                &big[off..off + 256],
                10,
                500,
                &mut alloc,
            )
            .unwrap()
        {
            reassembled = Some(done);
        }
    }
    let (len, buf) = reassembled.expect("4096B IPv4 fragmented datagram must reassemble");
    assert_eq!(len, 4096);
    assert_eq!(&buf[..4096], big.as_slice());

    // IPv6 fragments with DIFFERENT protocol fields & same ident share ONE reassembly key!
    assert_eq!(
        rt.insert_fragment_with_header(
            IpFamily::V6,
            &v6_a,
            &v6_b,
            0x7777,
            PROTO_UDP,
            0,
            true,
            b"PART-ONE",
            20,
            500,
            &mut alloc
        ),
        Ok(None)
    );
    let (v6_len, v6_nh, v6_buf) = rt
        .insert_fragment_with_header(
            IpFamily::V6,
            &v6_a,
            &v6_b,
            0x7777,
            PROTO_TCP,
            8,
            false,
            b"PART-TWO",
            25,
            500,
            &mut alloc,
        )
        .unwrap()
        .expect("IPv6 fragments with different proto must share one key");
    assert_eq!(v6_len, 16);
    assert_eq!(v6_nh, PROTO_UDP);
    assert_eq!(&v6_buf[..16], b"PART-ONEPART-TWO");

    // IPv4 fragments with DIFFERENT protocol fields do NOT share a key (RFC 791).
    assert_eq!(
        rt.insert_fragment(
            IpFamily::V4,
            &ip_a,
            &ip_b,
            0x8888,
            PROTO_UDP,
            0,
            true,
            b"12345678",
            30,
            500,
            &mut alloc
        ),
        Ok(None)
    );
    assert_eq!(
        rt.insert_fragment(
            IpFamily::V4,
            &ip_a,
            &ip_b,
            0x8888,
            PROTO_TCP,
            8,
            false,
            b"ABCDEFGH",
            35,
            500,
            &mut alloc
        ),
        Ok(None)
    );
    assert_eq!(rt.active_count(), 2);
    assert_eq!(rt.expire(1000), 2);
    assert_eq!(rt.budget_bytes_used(), 0);
    rt.verify_invariants().unwrap();

    // 2. Packet script parser rejects missing RFC section; all 9 stored RFC scripts pass
    //    deterministically twice each, and removing NewReno fails the slow-link script!
    assert!(parse_packet_script("script no_rfc\nconnect s 0\n").is_err());
    let root = {
        let env_root = std::env::var_os("FOS_REPO_ROOT").map(std::path::PathBuf::from);
        let manifest_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        if let Some(r) = env_root.filter(|p| p.join("tests/fixtures/net01/scripts").is_dir()) {
            r
        } else if manifest_root.join("tests/fixtures/net01/scripts").is_dir() {
            manifest_root
        } else {
            let mut cur = std::env::current_dir().expect("cwd");
            loop {
                if cur.join("tests/fixtures/net01/scripts").is_dir() {
                    break cur;
                }
                if !cur.pop() {
                    break manifest_root;
                }
            }
        }
    };
    let scripts_dir = root.join("tests/fixtures/net01/scripts");
    let mut script_files: Vec<_> = std::fs::read_dir(&scripts_dir)
        .expect("tests/fixtures/net01/scripts")
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("pkt"))
        .collect();
    script_files.sort();
    assert!(script_files.len() >= 9);
    let mut checked_slow_link_control = false;
    for path in &script_files {
        let src = std::fs::read_to_string(path).unwrap();
        let parsed =
            parse_packet_script(&src).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(parsed.rfc_section.starts_with("RFC "));
        let r1 =
            run_packet_script(&parsed, None).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let r2 =
            run_packet_script(&parsed, None).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert_eq!(r1, r2, "script {} must be deterministic", parsed.name);
        if parsed.name == "newreno_slow_link_cap" {
            assert!(
                run_packet_script(&parsed, Some(false)).is_err(),
                "removing NewReno MUST fail the slow-link script"
            );
            checked_slow_link_control = true;
        }
    }
    assert!(checked_slow_link_control);

    // 3. Property test on NewReno congestion window: for 64 seeded loss patterns,
    //    `bytes_in_flight <= cwnd` holds after every accepted send when cc_enabled=true.
    for seed in 0..64u64 {
        let mut c = TcpEndpoint::new(seed + 1, ip_a, 41000, ip_b, 80, false);
        let mut s = TcpEndpoint::new(seed + 1001, ip_b, 80, ip_a, 41000, true);
        c.set_initial_cwnd(256);
        let syn = c.connect(0, &mut alloc).unwrap();
        let sa = s.on_segment(&syn, 5, &mut alloc).unwrap().unwrap();
        let ak = c.on_segment(&sa, 10, &mut alloc).unwrap().unwrap();
        let _ = s.on_segment(&ak, 15, &mut alloc).unwrap();
        let mut t = 20u64;
        for step in 0..12u64 {
            let chunk = [((seed + step) & 0xFF) as u8; 64];
            match c.send_data(&chunk, t, &mut alloc) {
                Ok(seg) => {
                    assert!(c.bytes_in_flight() <= c.cwnd);
                    // Pseudo-randomly drop ~1/4 of segments and recover via RTO or dup-ACKs.
                    if (seed.wrapping_mul(31) + step) % 4 != 0
                        && let Some(ack) = s.on_segment(&seg, t + 5, &mut alloc).unwrap()
                        && let Some(retx) = c.on_segment(&ack, t + 10, &mut alloc).unwrap()
                        && let Some(ack2) = s.on_segment(&retx, t + 15, &mut alloc).unwrap()
                    {
                        let _ = c.on_segment(&ack2, t + 20, &mut alloc).unwrap();
                    }
                }
                Err(NetError::CongestionWindowFull) => {
                    // Advance to RTO to drain stalled flight.
                    if let Some(dl) = c.rto_deadline_ms {
                        t = dl;
                        if let Some(retx) = c.on_timer(t, &mut alloc).unwrap()
                            && let Some(ack) = s.on_segment(&retx, t + 5, &mut alloc).unwrap()
                        {
                            let _ = c.on_segment(&ack, t + 10, &mut alloc).unwrap();
                        }
                    }
                }
                Err(other) => panic!("unexpected tcp error: {other:?}"),
            }
            t += 25;
        }
    }

    // 4. Stored fuzz corpus for all 8 parsers + mutations + 3 seeded parser defects caught!
    let seeds_text =
        std::fs::read_to_string(root.join("tests/fixtures/net01/fuzz_corpus/seeds.txt")).unwrap();
    let mut corpus = Vec::new();
    for line in seeds_text.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let target = ParserTarget::from_name(parts.next().unwrap()).unwrap();
        let hex = parts.next().unwrap();
        let bytes: Vec<u8> = hex
            .as_bytes()
            .as_chunks::<2>()
            .0
            .iter()
            .map(|p| u8::from_str_radix(std::str::from_utf8(p).unwrap(), 16).unwrap())
            .collect();
        corpus.push((target, bytes));
    }
    let stats = run_parser_fuzz_campaign(&corpus, 64, 0xF050_2026).unwrap();
    assert_eq!(stats.parsers_covered, 8);
    assert_eq!(stats.seeded_defects_caught, 3);
}

fn verify_net01_l2_tcp_and_http_exchange() {
    use fos_nucleus_region::net_proto::{
        L2LinkConfig, MAX_ETH_FRAME_BYTES, NetError, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST,
        TcpEndpoint, TcpHeader, TcpSegment, TcpState, decode_tcp_eth_frame, encode_tcp_eth_frame,
        http_get_l2, tcp_l2_request_response,
    };
    use std::collections::VecDeque;

    let mut alloc = AllocBudget::unlimited();
    let cfg = L2LinkConfig {
        local_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        gateway_mac: [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49152,
        remote_port: 8080,
        seed: 0xF050_0001,
    };

    // 1. Multi-chunk L2 Ethernet+IPv4+TCP echo (200 bytes > 128-byte chunk size) with a stray
    //    non-matching Ethernet frame injected to prove demux isolation!
    let echo_req: Vec<u8> = (0..200u8).map(|i| b'A' + (i % 26)).collect();
    let mut srv = TcpEndpoint::new(
        99,
        cfg.remote_ip,
        cfg.remote_port,
        cfg.local_ip,
        cfg.local_port,
        true,
    );
    let mut srv_ident = 100u16;
    let mut srv_out: VecDeque<Vec<u8>> = VecDeque::new();
    let mut echoed_offset = 0usize;
    let mut injected_stray = false;

    let echo_rep = tcp_l2_request_response(
        cfg,
        &echo_req,
        echo_req.len(),
        64,
        |tx_opt, rx_buf| {
            let mut srv_alloc = AllocBudget::unlimited();
            if let Some(tx) = tx_opt {
                let (_eth, ip, tcp, payload) = decode_tcp_eth_frame(tx)?;
                assert_eq!(ip.src, cfg.local_ip);
                assert_eq!(ip.dst, cfg.remote_ip);
                let mut seg_buf = [0u8; 128];
                seg_buf[..payload.len()].copy_from_slice(payload);
                let seg = TcpSegment {
                    hdr: tcp,
                    len: payload.len(),
                    payload: seg_buf,
                };
                if let Some(reply) = srv.on_segment(&seg, 10, &mut srv_alloc)? {
                    let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                    let n = encode_tcp_eth_frame(
                        cfg.gateway_mac,
                        cfg.local_mac,
                        cfg.remote_ip,
                        cfg.local_ip,
                        srv_ident,
                        reply.hdr,
                        reply.payload_slice(),
                        &mut f,
                    )?;
                    srv_ident = srv_ident.wrapping_add(1);
                    srv_out.push_back(f[..n].to_vec());
                }
                while echoed_offset < srv.delivered_bytes().len()
                    && srv.state == TcpState::Established
                    && srv.cwnd_available() > 0
                {
                    let step = srv.cwnd_available().min(128);
                    let end = (echoed_offset + step).min(srv.delivered_bytes().len());
                    let chunk = srv.delivered_bytes()[echoed_offset..end].to_vec();
                    echoed_offset = end;
                    let dseg = srv.send_data(&chunk, 10, &mut srv_alloc)?;
                    let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                    let n = encode_tcp_eth_frame(
                        cfg.gateway_mac,
                        cfg.local_mac,
                        cfg.remote_ip,
                        cfg.local_ip,
                        srv_ident,
                        dseg.hdr,
                        dseg.payload_slice(),
                        &mut f,
                    )?;
                    srv_ident = srv_ident.wrapping_add(1);
                    srv_out.push_back(f[..n].to_vec());
                }
                if srv.state == TcpState::CloseWait {
                    let fseg = srv.close(20, &mut srv_alloc)?;
                    let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                    let n = encode_tcp_eth_frame(
                        cfg.gateway_mac,
                        cfg.local_mac,
                        cfg.remote_ip,
                        cfg.local_ip,
                        srv_ident,
                        fseg.hdr,
                        &[],
                        &mut f,
                    )?;
                    srv_ident = srv_ident.wrapping_add(1);
                    srv_out.push_back(f[..n].to_vec());
                }
            }
            if !injected_stray && !srv_out.is_empty() {
                injected_stray = true;
                // Deliver a stray ARP EtherType frame that MUST be ignored cleanly!
                rx_buf[..14].copy_from_slice(&[
                    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x08,
                    0x06,
                ]);
                return Ok(Some(60));
            }
            if let Some(next_f) = srv_out.pop_front() {
                rx_buf[..next_f.len()].copy_from_slice(&next_f);
                Ok(Some(next_f.len()))
            } else {
                Ok(None)
            }
        },
        &mut alloc,
    )
    .expect("L2 TCP echo exchange must succeed");
    assert_eq!(echo_rep.response.as_slice(), echo_req.as_slice());
    assert!(echo_rep.peer_closed);
    assert!(echo_rep.frames_sent >= 5);
    assert!(echo_rep.frames_received >= 4);

    // 2. Real HTTP/1.0 GET returning a >200-byte single Ethernet TCP segment WITH piggybacked FIN!
    let http_body = b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\nSOURCE=\"guest-l2-http\"\n\
                      LINE_PADDING_TO_EXCEED_128_BYTES_AND_TEST_LARGE_MTU_INGEST_0123456789\n\
                      SECOND_LINE_PADDING_FOR_EXACT_REASSEMBLY_VERIFICATION_ABCDEFGH\n";
    let mut http_wire = Vec::new();
    http_wire.extend_from_slice(b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n");
    http_wire.extend_from_slice(http_body);
    assert!(http_wire.len() > 200);

    let mut h_srv = TcpEndpoint::new(777, cfg.remote_ip, 80, cfg.local_ip, 49153, true);
    let mut h_out: VecDeque<Vec<u8>> = VecDeque::new();
    let mut h_replied = false;
    let mut h_ident = 500u16;
    let http_cfg = L2LinkConfig {
        local_port: 49153,
        remote_port: 80,
        seed: 0xF050_0002,
        ..cfg
    };
    let http_res = http_get_l2(
        http_cfg,
        "10.0.2.2",
        "/etc/os-release",
        48,
        |tx_opt, rx_buf| {
            let mut srv_alloc = AllocBudget::unlimited();
            if let Some(tx) = tx_opt {
                let (_eth, _ip, tcp, payload) = decode_tcp_eth_frame(tx)?;
                let mut seg_buf = [0u8; 128];
                seg_buf[..payload.len()].copy_from_slice(payload);
                let seg = TcpSegment {
                    hdr: tcp,
                    len: payload.len(),
                    payload: seg_buf,
                };
                if let Some(reply) = h_srv.on_segment(&seg, 10, &mut srv_alloc)? {
                    let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                    let n = encode_tcp_eth_frame(
                        http_cfg.gateway_mac,
                        http_cfg.local_mac,
                        http_cfg.remote_ip,
                        http_cfg.local_ip,
                        h_ident,
                        reply.hdr,
                        reply.payload_slice(),
                        &mut f,
                    )?;
                    h_ident = h_ident.wrapping_add(1);
                    h_out.push_back(f[..n].to_vec());
                }
                if !h_replied && h_srv.delivered_bytes().ends_with(b"\r\n\r\n") {
                    assert!(
                        h_srv
                            .delivered_bytes()
                            .starts_with(b"GET /etc/os-release HTTP/1.0\r\nHost: 10.0.2.2\r\n")
                    );
                    h_replied = true;
                    // Send entire >200-byte HTTP/1.0 response in ONE MTU TCP segment with FIN!
                    let resp_hdr = TcpHeader {
                        src_port: http_cfg.remote_port,
                        dst_port: http_cfg.local_port,
                        seq: h_srv.snd_nxt,
                        ack: h_srv.rcv_nxt,
                        flags: TCP_ACK | TCP_PSH | TCP_FIN,
                        window: 4096,
                    };
                    let mut f = [0u8; MAX_ETH_FRAME_BYTES];
                    let n = encode_tcp_eth_frame(
                        http_cfg.gateway_mac,
                        http_cfg.local_mac,
                        http_cfg.remote_ip,
                        http_cfg.local_ip,
                        h_ident,
                        resp_hdr,
                        &http_wire,
                        &mut f,
                    )?;
                    h_ident = h_ident.wrapping_add(1);
                    h_out.push_back(f[..n].to_vec());
                }
            }
            if let Some(next_f) = h_out.pop_front() {
                rx_buf[..next_f.len()].copy_from_slice(&next_f);
                Ok(Some(next_f.len()))
            } else {
                Ok(None)
            }
        },
        &mut alloc,
    )
    .expect("L2 HTTP/1.0 GET must succeed");
    assert_eq!(http_res.status_code, 200);
    assert_eq!(http_res.body(), http_body);

    // 3. Negative controls: peer RST fails closed, bad checksum rejected, CRLF injection refused!
    assert_eq!(
        http_get_l2(
            http_cfg,
            "10.0.2.2",
            "/ok\r\nInjected: yes",
            8,
            |_, _| Ok(None),
            &mut alloc,
        )
        .err(),
        Some(NetError::InvalidIpHeader)
    );
    let rst_res = tcp_l2_request_response(
        http_cfg,
        b"hi",
        2,
        8,
        |tx_opt, rx_buf| {
            if let Some(tx) = tx_opt {
                let (_eth, _ip, tcp, _) = decode_tcp_eth_frame(tx)?;
                let rst = TcpHeader {
                    src_port: http_cfg.remote_port,
                    dst_port: http_cfg.local_port,
                    seq: 0,
                    ack: tcp.seq.wrapping_add(1),
                    flags: TCP_RST | TCP_ACK,
                    window: 0,
                };
                let n = encode_tcp_eth_frame(
                    http_cfg.gateway_mac,
                    http_cfg.local_mac,
                    http_cfg.remote_ip,
                    http_cfg.local_ip,
                    1,
                    rst,
                    &[],
                    rx_buf,
                )?;
                return Ok(Some(n));
            }
            Ok(None)
        },
        &mut alloc,
    );
    assert_eq!(rst_res.err(), Some(NetError::InvalidTcpState));

    // 4. L2 UDP request/response with live ARP Who-Has responder + checksum validation.
    {
        use fos_nucleus_region::net_proto::{
            ARP_LEN, ArpPacket, ETHERTYPE_ARP, EthHeader, decode_arp, decode_eth,
            decode_udp_eth_frame, encode_arp, encode_eth, encode_udp_eth_frame,
            udp_l2_request_response,
        };
        let udp_cfg = L2LinkConfig {
            local_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
            gateway_mac: [0x52, 0x55, 0x0a, 0x00, 0x02, 0x02],
            local_ip: [10, 0, 2, 15],
            remote_ip: [10, 0, 2, 2],
            local_port: 49_210,
            remote_port: 18_530,
            seed: 0x0D0B_0001,
        };
        let mut arp_probed = false;
        let mut arp_replied = false;
        let mut out_q: std::collections::VecDeque<Vec<u8>> = std::collections::VecDeque::new();
        let udp_rep = udp_l2_request_response(
            udp_cfg,
            b"dns-or-udp-ping",
            32,
            |tx_opt, rx_buf| {
                if let Some(tx) = tx_opt {
                    if let Ok((eth, pay)) = decode_eth(tx)
                        && eth.ethertype == ETHERTYPE_ARP
                        && let Ok(arp) = decode_arp(pay)
                        && arp.oper == 2
                        && arp.spa == udp_cfg.local_ip
                        && arp.sha == udp_cfg.local_mac
                    {
                        arp_replied = true;
                    } else if let Ok((_eth, ip, sport, dport, pay)) = decode_udp_eth_frame(tx) {
                        assert_eq!(ip.src, udp_cfg.local_ip);
                        assert_eq!(ip.dst, udp_cfg.remote_ip);
                        assert_eq!(sport, udp_cfg.local_port);
                        assert_eq!(dport, udp_cfg.remote_port);
                        if !arp_probed {
                            arp_probed = true;
                            let mut ab = [0u8; ARP_LEN];
                            let al = encode_arp(
                                ArpPacket {
                                    oper: 1,
                                    sha: udp_cfg.gateway_mac,
                                    spa: udp_cfg.remote_ip,
                                    tha: [0; 6],
                                    tpa: udp_cfg.local_ip,
                                },
                                &mut ab,
                            )?;
                            let mut af = [0u8; 64];
                            let fl = encode_eth(
                                EthHeader {
                                    dst: [0xff; 6],
                                    src: udp_cfg.gateway_mac,
                                    ethertype: ETHERTYPE_ARP,
                                },
                                &ab[..al],
                                &mut af,
                            )?;
                            out_q.push_back(af[..fl].to_vec());
                        }
                        let mut reply_payload = b"PONG:".to_vec();
                        reply_payload.extend_from_slice(pay);
                        let mut uf = [0u8; 512];
                        let mut ualloc = AllocBudget::unlimited();
                        let ulen = encode_udp_eth_frame(
                            udp_cfg.gateway_mac,
                            udp_cfg.local_mac,
                            udp_cfg.remote_ip,
                            udp_cfg.local_ip,
                            9,
                            udp_cfg.remote_port,
                            udp_cfg.local_port,
                            &reply_payload,
                            &mut uf,
                            &mut ualloc,
                        )?;
                        out_q.push_back(uf[..ulen].to_vec());
                    }
                }
                if let Some(next_f) = out_q.pop_front() {
                    rx_buf[..next_f.len()].copy_from_slice(&next_f);
                    Ok(Some(next_f.len()))
                } else {
                    Ok(None)
                }
            },
            &mut alloc,
        )
        .expect("L2 UDP exchange with ARP responder must succeed");
        assert!(arp_probed && arp_replied);
        assert_eq!(udp_rep.response.as_slice(), b"PONG:dns-or-udp-ping");
    }
    verify_track_i_rfc1035_dns_l2_resolver_and_controls();
}

fn verify_gft02_unit_suite() {
    use fos_nucleus_region::elf_loader::{
        DEFAULT_PIE_LOAD_BIAS, ET_DYN, ET_EXEC, ElfError, LoaderResourceLedger, PF_R, PF_X,
        TargetIsa, build_minimal_elf64_image, load_static_elf64, release_staged_elf,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut ledger = LoaderResourceLedger::default();
    assert_eq!(
        load_static_elf64(
            &[0u8; 64],
            TargetIsa::X86_64,
            4096,
            DEFAULT_PIE_LOAD_BIAS,
            false,
            &mut ledger,
            &mut alloc
        )
        .err(),
        Some(ElfError::InvalidMagic)
    );
    // Entry point outside executable segment (`PF_R` only) MUST be rejected!
    let no_exec = build_minimal_elf64_image(
        TargetIsa::X86_64,
        ET_EXEC,
        0x40_0000,
        0x1000,
        &[0xC3; 16],
        PF_R,
        false,
        false,
        None,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(
        load_static_elf64(
            no_exec.as_slice(),
            TargetIsa::X86_64,
            4096,
            DEFAULT_PIE_LOAD_BIAS,
            false,
            &mut ledger,
            &mut alloc
        )
        .err(),
        Some(ElfError::InvalidSegmentBounds)
    );
    // PIE image relocates entry_va by exact pie_load_bias!
    let pie = build_minimal_elf64_image(
        TargetIsa::Aarch64,
        ET_DYN,
        0x0,
        0x1000,
        &[0xD6; 16],
        PF_R | PF_X,
        false,
        false,
        None,
        &mut alloc,
    )
    .unwrap();
    let staged = load_static_elf64(
        pie.as_slice(),
        TargetIsa::Aarch64,
        4096,
        DEFAULT_PIE_LOAD_BIAS,
        false,
        &mut ledger,
        &mut alloc,
    )
    .unwrap();
    assert_eq!(staged.entry_va, DEFAULT_PIE_LOAD_BIAS + 0x1000);
    assert!(staged.is_pie);
    release_staged_elf(staged, &mut ledger);
    assert_eq!(ledger.live_staged_pages, 0);

    // Chain STA.01 + RTM.07 + STO.01 + GFT.03 focused unit suites!
    verify_sta01_unit_suite();
    verify_rtm07_unit_suite();
    verify_sto01_unit_suite();
    verify_gft03_unit_suite();
}

fn verify_sta01_unit_suite() {
    use fos_nucleus_region::witness::{DurabilityClass, WitnessError, WitnessKind, WitnessStore};
    let mut alloc = AllocBudget::unlimited();
    let mut ws = WitnessStore::new(7, 2, 2);
    ws.register_region_quota(10, 1, &mut alloc).unwrap();
    // Ordinary quota = 1 for region 10 -> 2nd ordinary write fails without consuming reserve, while Containment uses reserve!
    let _ = ws
        .append_framed(
            7,
            7,
            1,
            10,
            0,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"ok1",
            true,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        ws.append_framed(
            7,
            7,
            1,
            10,
            0,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"over",
            true,
            &mut alloc
        ),
        Err(WitnessError::RegionBudgetExhausted)
    );
    let _ = ws
        .append_framed(
            7,
            7,
            1,
            10,
            0,
            DurabilityClass::Sync,
            WitnessKind::Containment,
            b"contain",
            true,
            &mut alloc,
        )
        .unwrap();
    let _ = ws.publish_commit_slot(true).unwrap();
    // Corrupting genesis record prev_hash MUST be caught by verify_chain!
    ws.inject_corrupt_record_hash(1).unwrap();
    assert_eq!(
        ws.verify_chain(),
        Err(WitnessError::IntegrityBrokenChain { seq: 1 })
    );
}

fn verify_rtm07_unit_suite() {
    use fos_nucleus_region::init_supervisor::{
        InitError, InitSupervisor, RestartPolicy, ServiceManifest, SupervisorMode,
    };
    let mut alloc = AllocBudget::unlimited();
    // Critical service exceeding restart intensity enters RecoveryMode; reverse shutdown stops all!
    let mut sup = InitSupervisor::new(0xFF, 42, None, 16, 8);
    let m1 = ServiceManifest::new(
        1,
        b"core",
        0x01,
        &[],
        &[],
        RestartPolicy::Permanent,
        1,
        1000,
        10,
        50,
        true,
        true,
    )
    .unwrap();
    let m2 = ServiceManifest::new(
        2,
        b"child",
        0x02,
        &[1],
        &[],
        RestartPolicy::Temporary,
        0,
        1000,
        10,
        50,
        false,
        false,
    )
    .unwrap();
    sup.register_manifest(m1, &mut alloc).unwrap();
    sup.register_manifest(m2, &mut alloc).unwrap();
    sup.validate_and_plan_boot_order(&mut alloc).unwrap();
    let _ = sup.start_service(1, 0, &mut alloc).unwrap();
    sup.signal_ready(1, 1, &mut alloc).unwrap();
    let _ = sup.start_service(2, 2, &mut alloc).unwrap();
    sup.signal_ready(2, 3, &mut alloc).unwrap();
    // First fault & restart succeeds (1/1 in window); second exceeds intensity -> RecoveryMode!
    let r1 = sup.fault_service(1, 10, &mut alloc).unwrap();
    let t1 = sup.complete_region_closure(1, r1, 15, &mut alloc).unwrap();
    let _ = sup.spawn_replacement(1, t1, &mut alloc).unwrap();
    sup.signal_ready(1, t1 + 1, &mut alloc).unwrap();
    let r2 = sup.fault_service(1, t1 + 5, &mut alloc).unwrap();
    let t2 = sup
        .complete_region_closure(1, r2, t1 + 10, &mut alloc)
        .unwrap();
    assert_eq!(
        sup.spawn_replacement(1, t2, &mut alloc),
        Err(InitError::RestartIntensityExceeded { service_id: 1 })
    );
    assert_eq!(sup.mode(), SupervisorMode::RecoveryMode);
    assert_eq!(
        sup.shutdown_in_reverse_order(t2 + 5, &mut alloc).unwrap(),
        1
    );
    sup.verify_invariants().unwrap();

    // Integrated KernelServiceSupervisor E2E: bootfs sealed ELF64 -> elf_loader -> RegionRuntime
    // funded child region + isolated process table -> ProcessManager -> fault -> retirement ->
    // non-overlapping restart -> dead predecessor authority proof (both x86_64 and aarch64)!
    verify_kernel_service_supervisor_e2e();
}

fn verify_kernel_service_supervisor_e2e() {
    use fos_nucleus_object::{ObjectError, RegionPhase, Rights};
    use fos_nucleus_region::bootfs::{
        BootfsArchive, BootfsError, BootfsInput, MODE_EXEC, MODE_READ, build_bootfs,
    };
    use fos_nucleus_region::elf_loader::{
        DEFAULT_PIE_LOAD_BIAS, ET_DYN, ET_EXEC, ElfError, PF_R, PF_X, TargetIsa,
        build_minimal_elf64_image,
    };
    use fos_nucleus_region::gateway::{AbiErr, AbiOutcome, HandleOperation, decode_handle};
    use fos_nucleus_region::init_supervisor::{
        InitError, KernelServiceError, KernelServiceLaunchSpec, KernelServiceSupervisor,
        RestartPolicy, ServiceManifest,
    };
    use fos_nucleus_region::process::ProcessManager;
    use fos_nucleus_region::{Budget, ROOT_REGION, RegionOutcome, RegionRuntime};

    let mut alloc = AllocBudget::unlimited();

    // 1. Build real sealed ELF64 binaries for both x86_64 (ET_DYN PIE) and aarch64 (ET_EXEC).
    let x86_elf = build_minimal_elf64_image(
        TargetIsa::X86_64,
        ET_DYN,
        0x0,
        0x1000,
        b"\x48\xc7\xc0\x3c\x00\x00\x00\x0f\x05",
        PF_R | PF_X,
        true,
        false,
        None,
        &mut alloc,
    )
    .unwrap();
    let arm_elf = build_minimal_elf64_image(
        TargetIsa::Aarch64,
        ET_EXEC,
        0x0040_0000,
        0x1000,
        b"\xd2\x80\x00\x00\xd4\x00\x00\x01",
        PF_R | PF_X,
        true,
        false,
        None,
        &mut alloc,
    )
    .unwrap();

    let inputs = [
        BootfsInput {
            path: "/etc/os-release",
            mode: MODE_READ,
            body: b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\n",
        },
        BootfsInput {
            path: "/sbin/exampled",
            mode: MODE_READ | MODE_EXEC,
            body: x86_elf.as_slice(),
        },
        BootfsInput {
            path: "/sbin/workerd-arm64",
            mode: MODE_READ | MODE_EXEC,
            body: arm_elf.as_slice(),
        },
    ];
    let built = build_bootfs(&inputs, &mut alloc).unwrap();
    let mut bootfs =
        BootfsArchive::mount(built.image.as_slice(), Some(built.root_digest), &mut alloc).unwrap();
    let example_sealed = bootfs.open_sealed("/sbin/exampled", &mut alloc).unwrap();
    let worker_sealed = bootfs
        .open_sealed("/sbin/workerd-arm64", &mut alloc)
        .unwrap();

    // 2. Initialize real RegionRuntime (funded close) and ProcessManager under ROOT_REGION.
    let root_budget = Budget {
        cpu: 128,
        memory_guarantee: 64,
        memory_limit: 64,
        priority_ceiling: 7,
        ..Budget::cost(100)
    };
    let mut regions = RegionRuntime::with_budget(root_budget, true, 4096, &mut alloc).unwrap();
    let mut processes = ProcessManager::try_new(ROOT_REGION, &mut alloc).unwrap();

    let root_rights = Rights::READ.union(Rights::WRITE).union(Rights::DUPLICATE);
    let example_rights = Rights::READ.union(Rights::DUPLICATE);
    let worker_rights = Rights::READ;

    let mut ksup = KernelServiceSupervisor::new(root_rights.bits(), 1337, None, 32, 16);
    let m_example = ServiceManifest::new(
        10,
        b"exampled",
        example_rights.bits(),
        &[],
        &[],
        RestartPolicy::Permanent,
        3,
        10_000,
        25,
        200,
        false,
        true,
    )
    .unwrap()
    .with_artifact_digest(example_sealed.file_hash);
    let m_worker = ServiceManifest::new(
        20,
        b"workerd-arm64",
        worker_rights.bits(),
        &[10],
        &[],
        RestartPolicy::Permanent,
        2,
        10_000,
        25,
        200,
        false,
        false,
    )
    .unwrap()
    .with_artifact_digest(worker_sealed.file_hash);
    ksup.register_manifest(m_example, &mut alloc).unwrap();
    ksup.register_manifest(m_worker, &mut alloc).unwrap();
    ksup.validate_and_plan_boot_order(&mut alloc).unwrap();

    let svc_grant = Budget {
        cpu: 16,
        memory_guarantee: 4,
        memory_limit: 4,
        priority_ceiling: 4,
        ..Budget::cost(10)
    };
    let example_spec = KernelServiceLaunchSpec {
        service_id: 10,
        bootfs_path: "/sbin/exampled",
        isa: TargetIsa::X86_64,
        pie_load_bias: DEFAULT_PIE_LOAD_BIAS,
        region_grant: svc_grant,
        max_handle_slots: 4,
        argv: &["/sbin/exampled", "--serve"],
        envp: &["FOS_MODE=native"],
        stack_top: 0x0000_7FFF_F000_0000,
        vdso_base: 0x0000_7FFF_E000_0000,
        random_bytes: [0xA5; 16],
        service_mailbox_initial: 0xCAFE_BABE,
    };

    // 3. Negative controls BEFORE real launch: tampered bootfs byte, wrong ISA, non-exec file!
    let mut tampered = built.image.as_slice().to_vec();
    let body_off = example_sealed.body_offset as usize;
    tampered[body_off] ^= 0xFF;
    assert_eq!(
        ksup.launch_service(
            &example_spec,
            &mut bootfs,
            &tampered,
            &mut regions,
            &mut processes,
            1,
            &mut alloc,
        ),
        Err(KernelServiceError::Bootfs(BootfsError::PageHashMismatch))
    );
    let wrong_isa_spec = KernelServiceLaunchSpec {
        isa: TargetIsa::Aarch64,
        ..example_spec
    };
    assert_eq!(
        ksup.launch_service(
            &wrong_isa_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            1,
            &mut alloc,
        ),
        Err(KernelServiceError::Elf(ElfError::ForeignMachine))
    );
    let non_exec_spec = KernelServiceLaunchSpec {
        bootfs_path: "/etc/os-release",
        ..example_spec
    };
    assert_eq!(
        ksup.launch_service(
            &non_exec_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            1,
            &mut alloc,
        ),
        Err(KernelServiceError::ExecutableNotSealedOrWx)
    );
    let wrong_digest_spec = KernelServiceLaunchSpec {
        bootfs_path: "/sbin/workerd-arm64",
        ..example_spec
    };
    assert_eq!(
        ksup.launch_service(
            &wrong_digest_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            1,
            &mut alloc,
        ),
        Err(KernelServiceError::ArtifactDigestMismatch)
    );
    // Refused launches leaked ZERO staged pages, ZERO child regions, ZERO processes!
    assert_eq!(ksup.loader_ledger().live_images, 0);
    assert_eq!(ksup.loader_ledger().live_staged_pages, 0);
    assert_eq!(processes.process_count(), 0);
    ksup.verify_all_invariants(&regions, &processes).unwrap();

    // 4. Launch `exampled` (x86_64 PIE) and exercise real attenuated handles & ABI gateway!
    let inst1 = ksup
        .launch_service(
            &example_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            10,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(inst1.generation, 1);
    assert_eq!(inst1.entry_va, DEFAULT_PIE_LOAD_BIAS + 0x1000);
    assert_eq!(inst1.initial_sp % 16, 0);
    assert!(inst1.staged_pages > 0);
    assert_eq!(inst1.granted_rights, example_rights);
    assert_ne!(inst1.kernel_region, ROOT_REGION);
    assert_ne!(inst1.handle_table, regions.table_id);

    // Granted READ succeeds; ungranted WRITE is refused with RightsDenied!
    assert_eq!(
        regions.objects.read_value(
            &regions.core,
            inst1.handle_table,
            inst1.service_mailbox_handle
        ),
        Ok(0xCAFE_BABE)
    );
    assert_eq!(
        regions.objects.write_value(
            &regions.core,
            inst1.handle_table,
            inst1.service_mailbox_handle,
            0xDEAD,
        ),
        Err(ObjectError::RightsDenied)
    );
    // Duplicate handle across the real sealed ABI gateway while live!
    let AbiOutcome::Ok(dup_bits) = regions.native_handle_call(
        inst1.kernel_region,
        inst1.handle_table,
        inst1.service_handle_bits,
        HandleOperation::Duplicate(Rights::READ),
        &mut alloc,
    ) else {
        panic!("expected Duplicate(READ) to succeed on live service handle");
    };
    let dup_handle = decode_handle(dup_bits).unwrap();
    assert_eq!(
        regions
            .objects
            .read_value(&regions.core, inst1.handle_table, dup_handle),
        Ok(0xCAFE_BABE)
    );

    ksup.mark_service_ready(10, 12, &mut alloc).unwrap();

    // Launch dependent `workerd-arm64` (aarch64 ET_EXEC) now that service 10 is Ready!
    let worker_spec = KernelServiceLaunchSpec {
        service_id: 20,
        bootfs_path: "/sbin/workerd-arm64",
        isa: TargetIsa::Aarch64,
        pie_load_bias: 0,
        region_grant: svc_grant,
        max_handle_slots: 4,
        argv: &["/sbin/workerd-arm64"],
        envp: &[],
        stack_top: 0x0000_7FFF_F000_0000,
        vdso_base: 0x0000_7FFF_E000_0000,
        random_bytes: [0x5A; 16],
        service_mailbox_initial: 0x1234_5678,
    };
    let worker1 = ksup
        .launch_service(
            &worker_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            15,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(worker1.entry_va, 0x0040_1000);
    assert_eq!(worker1.initial_sp % 16, 0);
    ksup.mark_service_ready(20, 16, &mut alloc).unwrap();
    ksup.verify_all_invariants(&regions, &processes).unwrap();

    // 5. Fault `exampled` while it still holds BOTH handles: prove non-overlap & gateway fencing!
    let _tok = ksup
        .fault_service(10, &mut regions, 30, &mut alloc)
        .unwrap();
    assert_eq!(
        ksup.restart_service(
            &example_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            500,
            &mut alloc,
        ),
        Err(KernelServiceError::Init(
            InitError::PredecessorRegionNotClosed {
                service_id: 10,
                old_region_id: inst1.supervisor_region_token,
            }
        ))
    );
    assert_eq!(
        regions.native_handle_call(
            inst1.kernel_region,
            inst1.handle_table,
            inst1.service_handle_bits,
            HandleOperation::Duplicate(Rights::READ),
            &mut alloc,
        ),
        AbiOutcome::Err(AbiErr::RegionClosing)
    );

    // 6. Complete retirement: child region closes, ALL handles die, unused budget returns to root!
    let root_cost_before_close = regions.core.account(ROOT_REGION).unwrap().free;
    let ret = ksup
        .complete_service_retirement(10, &mut regions, &mut processes, 35, &mut alloc)
        .unwrap();
    assert_eq!(ret.retired_region, inst1.kernel_region);
    assert_eq!(ret.retired_table, inst1.handle_table);
    assert_eq!(ret.retired_process, inst1.process_id);
    assert_eq!(ret.freed_staged_pages, inst1.staged_pages);
    assert_eq!(ret.closed_event.returned_cost, svc_grant.cost);
    assert_eq!(
        regions.core.account(ROOT_REGION).unwrap().free,
        root_cost_before_close + svc_grant.cost
    );
    assert_eq!(
        regions.core.account(inst1.kernel_region).unwrap().phase,
        RegionPhase::Closed
    );
    assert!(
        regions
            .core
            .account(inst1.kernel_region)
            .unwrap()
            .tombstone
            .is_some()
    );
    assert_eq!(
        processes.process(inst1.process_id).unwrap().exit_result,
        Some((RegionOutcome::Faulted, -1))
    );
    // BOTH the original handle AND the duplicated handle of the crashed service are DEAD!
    assert_eq!(
        regions.objects.read_value(
            &regions.core,
            inst1.handle_table,
            inst1.service_mailbox_handle
        ),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(
        regions
            .objects
            .read_value(&regions.core, inst1.handle_table, dup_handle),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(
        regions.native_handle_call(
            inst1.kernel_region,
            inst1.handle_table,
            inst1.service_handle_bits,
            HandleOperation::Close,
            &mut alloc,
        ),
        AbiOutcome::Err(AbiErr::RegionClosing)
    );

    // 7. Backoff enforcement before restart, then clean non-overlapping restart!
    let earliest = ret.earliest_restart_tick.unwrap();
    assert_eq!(
        ksup.restart_service(
            &example_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            earliest - 1,
            &mut alloc,
        ),
        Err(KernelServiceError::Init(InitError::BackoffNotElapsed {
            earliest_tick: earliest,
        }))
    );

    // Supervisor updates root mailbox while service is down; restarted instance sees updated state!
    regions
        .objects
        .write_value(
            &regions.core,
            regions.table_id,
            inst1.root_mailbox_handle,
            0xFACE_FEED,
        )
        .unwrap();

    let inst2 = ksup
        .restart_service(
            &example_spec,
            &mut bootfs,
            built.image.as_slice(),
            &mut regions,
            &mut processes,
            earliest,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(inst2.generation, 2);
    assert_ne!(inst2.kernel_region, inst1.kernel_region);
    assert_ne!(inst2.handle_table, inst1.handle_table);
    assert_ne!(inst2.process_id, inst1.process_id);
    assert_ne!(
        processes
            .process(inst2.process_id)
            .unwrap()
            .clone_generation,
        processes
            .process(inst1.process_id)
            .unwrap()
            .clone_generation
    );
    // New handle works and reads updated mailbox value; old crashed handle stays permanently dead!
    assert_eq!(
        regions.objects.read_value(
            &regions.core,
            inst2.handle_table,
            inst2.service_mailbox_handle
        ),
        Ok(0xFACE_FEED)
    );
    assert_eq!(
        regions.objects.read_value(
            &regions.core,
            inst1.handle_table,
            inst1.service_mailbox_handle
        ),
        Err(ObjectError::StaleHandle)
    );
    ksup.mark_service_ready(10, earliest + 1, &mut alloc)
        .unwrap();

    // Clean stop both services and prove 0 staged pages remain!
    let _ = ksup
        .stop_service_clean(20, &mut regions, &mut processes, earliest + 5, &mut alloc)
        .unwrap();
    let _ = ksup
        .stop_service_clean(10, &mut regions, &mut processes, earliest + 6, &mut alloc)
        .unwrap();
    assert_eq!(ksup.loader_ledger().live_images, 0);
    assert_eq!(ksup.loader_ledger().live_staged_pages, 0);
    ksup.verify_all_invariants(&regions, &processes).unwrap();
}

fn verify_sto01_unit_suite() {
    use fos_nucleus_region::block_ring::{
        BlockDeviceRuntime, BlockError, BlockOp, BlockSqe, BlockStatus, GptPartitionSpec,
        IoPriority, SIM_BLOCK_BYTES, SQE_FLAG_FUA, VOL_RIGHT_READ, VOL_RIGHT_WRITE,
        build_gpt_fixture, parse_gpt_slice,
    };
    let mut alloc = AllocBudget::unlimited();
    // Corrupt GPT header CRC32 MUST fail closed!
    let parts = [GptPartitionSpec {
        slot_index: 0,
        type_guid: [1; 16],
        unique_guid: [2; 16],
        first_lba: 2,
        last_lba: 9,
    }];
    let mut bad_gpt = build_gpt_fixture(16, &parts, &mut alloc).unwrap();
    if let Some(b) = bad_gpt.get_mut(16) {
        *b ^= 0xFF;
    }
    assert_eq!(
        parse_gpt_slice(bad_gpt.as_slice(), 16, &mut alloc).err(),
        Some(BlockError::InvalidGpt)
    );
    // FUA write with delayed persistence holds ack until confirm_shard_persistence!
    let mut dev = BlockDeviceRuntime::try_new(1, 1, 16, 1, &mut alloc).unwrap();
    let vol = dev
        .mint_or_replace_volume(
            0,
            2,
            4,
            VOL_RIGHT_READ | VOL_RIGHT_WRITE,
            Some(1),
            &mut alloc,
        )
        .unwrap();
    let (tid, ack) = dev
        .submit_write_block(
            0,
            BlockSqe {
                op: BlockOp::Write,
                flags: SQE_FLAG_FUA,
                priority: IoPriority::Deadline,
                volume_slot: vol.slot_index,
                volume_gen: vol.volume_gen,
                lba: 0,
                blocks: 1,
                region_id: 1,
                trace_id: 1,
                user_data: 0xF0A1,
            },
            [0x99; SIM_BLOCK_BYTES],
            true,
            false,
            &mut alloc,
        )
        .unwrap();
    assert!(ack.is_none());
    dev.confirm_shard_persistence(tid.unwrap(), &mut alloc)
        .unwrap();
    assert_eq!(dev.completions().last().unwrap().user_data, 0xF0A1);
    assert_eq!(dev.completions().last().unwrap().status, BlockStatus::Ok);
    dev.verify_invariants().unwrap();
}

fn verify_gft03_unit_suite() {
    use fos_nucleus_region::elf_loader::TargetIsa;
    use fos_nucleus_region::graft_tier0::{
        EBADF, GraftError, GraftTier0Runtime, ProcessPersona, Tier0Call, decode_probed_syscall,
    };
    let mut alloc = AllocBudget::unlimited();
    // Clean-room probed syscall table parity across x86_64 & aarch64!
    assert_eq!(
        decode_probed_syscall(TargetIsa::X86_64, 39),
        Some(Tier0Call::Getpid)
    );
    assert_eq!(
        decode_probed_syscall(TargetIsa::Aarch64, 172),
        Some(Tier0Call::Getpid)
    );
    assert_eq!(
        decode_probed_syscall(TargetIsa::X86_64, 293),
        Some(Tier0Call::Pipe2)
    );
    assert_eq!(
        decode_probed_syscall(TargetIsa::Aarch64, 59),
        Some(Tier0Call::Pipe2)
    );
    let mut rt = GraftTier0Runtime::new();
    let pid = rt
        .spawn_process(
            0,
            TargetIsa::Aarch64,
            ProcessPersona::PureLinux,
            1,
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        rt.dispatch_raw_trap(pid, 172, &mut alloc).unwrap(),
        pid as i64
    );
    // DEC-60: `rseq` answers ENOSYS until the scheduler gives a zone CPU numbers of its own (`NUC.04`),
    // and C libraries go on without it. The table knows the call, so this is no unknown number.
    for (isa, nr) in [(TargetIsa::X86_64, 334), (TargetIsa::Aarch64, 293)] {
        assert_eq!(decode_probed_syscall(isa, nr), Some(Tier0Call::Rseq));
        let caller = rt
            .spawn_process(0, isa, ProcessPersona::PureLinux, 1, &mut alloc)
            .unwrap();
        assert_eq!(rt.dispatch_raw_trap(caller, nr, &mut alloc), Ok(-38));
    }
    // Double close returns -EBADF!
    let (r, _w) = rt.sys_pipe2(pid, true, &mut alloc).unwrap();
    rt.sys_close(pid, r).unwrap();
    assert_eq!(rt.sys_close(pid, r), Err(GraftError::Errno(EBADF)));
    // CLOEXEC write end closes automatically on sys_exec!
    rt.sys_exec(pid, 2).unwrap();
    assert_eq!(rt.pipe_write(pid, _w, b"x"), Err(GraftError::Errno(EBADF)));
    rt.verify_invariants().unwrap();

    // RTM.01 G1 (`fos-y1h26`): vfork child exec'ing into PureLinux stays permanently gateway-denied!
    verify_rtm01_unit_suite();

    // Integrated confined-zone dual-ISA static ELF64 execution + real Linux x86_64 binary parity!
    verify_graft_zone_exec_dual_isa_and_linux_parity();
}

fn verify_rtm01_unit_suite() {
    use fos_nucleus_region::graft_tier0::ProcessPersona;
    use fos_nucleus_region::hybrid_rtm::{HybridError, HybridRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = HybridRuntime::new();
    let _p = rt
        .spawn_worker(1, 1, ProcessPersona::Hybrid, 0x1, &mut alloc)
        .unwrap();
    let vf = rt.vfork_hybrid(1, 1, 2, 1, &mut alloc).unwrap();
    assert_eq!(
        rt.attempt_native_gateway(2, 1, vf.control_gen),
        Err(HybridError::VforkGatewayFencedBeforeExec)
    );
    // Exec into PureLinux -> gateway remains PERMANENTLY denied while parent resumes!
    let post = rt
        .exec_after_vfork(2, 1, ProcessPersona::PureLinux, &mut alloc)
        .unwrap();
    assert_eq!(
        rt.attempt_native_gateway(2, 1, post.control_gen),
        Err(HybridError::PureLinuxGatewayDenied)
    );
    assert!(!rt.worker(1, 1).unwrap().suspended_for_vfork);
    rt.verify_invariants().unwrap();

    // NET.02 + NET.03 + STO.04 + STO.06 + DRV.01 focused unit suites!
    verify_net02_unit_suite();
    verify_net03_unit_suite();
    verify_sto04_unit_suite();
    verify_sto06_unit_suite();
    verify_drv01_unit_suite();
    verify_sta03_unit_suite();
    verify_agt04_unit_suite();
    verify_agt06_unit_suite();
    verify_agt05_unit_suite();
    verify_gft07_unit_suite();
}

fn verify_net02_unit_suite() {
    use fos_nucleus_region::netd_shards::{FlowTuple, NetdCluster, NetdError};
    let mut alloc = AllocBudget::unlimited();
    let mut cl = NetdCluster::try_new([0x11; 16], 2, 1, &mut alloc).unwrap();
    let t = FlowTuple {
        proto: 17,
        local_ip: [10, 0, 0, 1],
        local_port: 5000,
        remote_ip: [10, 0, 0, 2],
        remote_port: 53,
    };
    let _ = cl.allocate_snat_binding(0, t, &mut alloc).unwrap();
    let _ = cl.allocate_snat_binding(0, t, &mut alloc).unwrap();
    assert_eq!(
        cl.allocate_snat_binding(0, t, &mut alloc),
        Err(NetdError::SnatPortsExhausted)
    );
    cl.verify_invariants().unwrap();

    // Each part of the tuple has a say in which shard owns a flow, and
    // steering has none.
    let mut cl = NetdCluster::try_new([0x11; 16], 4, 4, &mut alloc).unwrap();
    let changes: [fn(&mut FlowTuple, u8); 5] = [
        |flow, i| flow.proto = i,
        |flow, i| flow.local_ip[3] = i,
        |flow, i| flow.local_port = u16::from(i),
        |flow, i| flow.remote_ip[3] = i,
        |flow, i| flow.remote_port = u16::from(i),
    ];
    for change in changes {
        let mut owners = [0; 4];
        for i in 0..64 {
            let mut flow = t;
            change(&mut flow, i);
            cl.set_steering_enabled(false);
            let owner = cl.assign_flow_owner(flow);
            cl.set_steering_enabled(true);
            assert_eq!(cl.assign_flow_owner(flow), owner);
            owners[owner] += 1;
        }
        assert!(owners.iter().all(|&flows| flows > 0), "{owners:?}");
    }

    // A shard that restarts resets its own streams and no others.
    let streams = [0, 1].map(|shard| {
        let control = cl.shard(shard).unwrap().control_gen;
        let id = cl.open_stream(shard, control, t, 0, &mut alloc).unwrap();
        cl.append_stream_bytes(id, b"before").unwrap();
        id
    });
    cl.stop_and_restart_shard(0).unwrap();
    assert_eq!(
        streams.map(|id| cl.stream(id).unwrap().reset),
        [true, false]
    );
    assert_eq!(
        streams.map(|id| cl.append_stream_bytes(id, b"after")),
        [Err(NetdError::StreamReset), Ok(())]
    );
    cl.verify_invariants().unwrap();
}

fn verify_net03_unit_suite() {
    use fos_nucleus_region::socket_obj::{
        PeerObserver, SOCK_RIGHT_RECV, SOCK_RIGHT_SEND, SocketAddr, SocketError, SocketKind,
        SocketRuntime,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SocketRuntime::new();
    let mut obs = PeerObserver::new();
    rt.register_region(1, &mut alloc).unwrap();
    let dst = SocketAddr {
        ip: [10, 0, 0, 2],
        port: 9000,
    };
    // Socket with RECV-only right MUST refuse datagram send!
    let s = rt
        .create_socket(1, SocketKind::Datagram, SOCK_RIGHT_RECV, &[dst], &mut alloc)
        .unwrap();
    assert_eq!(
        rt.send_datagram_to(s, dst, b"NO_SEND", &mut obs, &mut alloc),
        Err(SocketError::MissingSocketRight)
    );
    assert!(obs.packets().is_empty());
    // Regression: Socket with SEND-only right MUST refuse register_recv_waiter!
    let send_only = rt
        .create_socket(
            1,
            SocketKind::StreamNativePeer { remote: dst },
            SOCK_RIGHT_SEND,
            &[],
            &mut alloc,
        )
        .unwrap();
    assert_eq!(
        rt.register_recv_waiter(send_only, &mut alloc),
        Err(SocketError::MissingSocketRight)
    );
    assert_eq!(rt.active_waiter_count(), 0);
    rt.verify_invariants().unwrap();
}

fn verify_sto04_unit_suite() {
    use fos_nucleus_region::fs_proto::{FsProtoError, FsProtoMount, MutationKind, StagingRef};
    let mut alloc = AllocBudget::unlimited();
    let mut m = FsProtoMount::try_new(7, 4, &mut alloc).unwrap();
    // Write-back ticket fencing across truncate + sticky error persistence (`FOS-INV-16/31`)!
    m.register_node(42, 2, &mut alloc).unwrap();
    let ep1 = m.stage_file_write(42).unwrap();
    let t1 = m.issue_write_ticket(42, 0, 4096, &mut alloc).unwrap();
    assert_eq!(ep1, 1);
    // Truncate bumps node_gen -> old write-back ticket MUST be rejected as StaleWriteTicket!
    let _ = m.truncate_node(42).unwrap();
    assert_eq!(
        m.complete_write_ticket(t1.ticket_id, None),
        Err(FsProtoError::StaleWriteTicket)
    );
    assert!(m.node_state(42).unwrap().dirty);
    // Fresh ticket hits I/O error -> sticky error stays until BOTH open holders observe it!
    let t2 = m.issue_write_ticket(42, 0, 4096, &mut alloc).unwrap();
    m.complete_write_ticket(t2.ticket_id, Some(5)).unwrap();
    // A ticket settles once, so a late second answer cannot call the page clean.
    assert_eq!(
        m.complete_write_ticket(t2.ticket_id, None),
        Err(FsProtoError::StaleWriteTicket)
    );
    assert_eq!(m.node_state(42).unwrap().sticky_error, Some(5));
    assert!(m.node_state(42).unwrap().dirty);
    assert_eq!(m.consume_holder_sticky_error(42).unwrap(), Some(5));
    assert_eq!(m.node_state(42).unwrap().sticky_error, Some(5));
    assert_eq!(m.consume_holder_sticky_error(42).unwrap(), Some(5));
    assert_eq!(m.node_state(42).unwrap().sticky_error, None);
    // Atomic MetaBatch + fail-stop server kill revokes layouts and preserves committed verdicts!
    m.grant_direct_layout().unwrap();
    let sg = m.reserve_slot(0, 900, 0).unwrap();
    let sref = StagingRef::freeze(
        7,
        1,
        0,
        sg,
        900,
        m.namespace_version(),
        MutationKind::MetaBatchAtomic {
            ops_count: 3,
            root_hash: 0xBA7C,
        },
        0x7777,
        0,
        0xC900,
    );
    m.submit_prepared(sref).unwrap();
    let (lsn, _) = m.commit_cas(0, sg, 900, 0x7777, &mut alloc).unwrap();
    let sg2 = m.reserve_slot(1, 901, 0).unwrap();
    let _ = sg2;
    m.fail_stop_server();
    assert!(m.server_fenced());
    assert_eq!(m.direct_layouts_active(), 0);
    assert_eq!(m.committed_lsn(), lsn);
    m.verify_invariants().unwrap();
}

/// The owner is the mount, even after the opening that made the file closes.
/// Names and open descriptions can go away in either order.
#[test]
fn fos_9tcu_names_and_openings_keep_one_charge() {
    use fos_nucleus_region::memfs_pipe::{MemfsError as Error, MemfsRuntime, MountBacking};
    use fos_nucleus_region::vfs::Moment;
    let mut a = AllocBudget::unlimited();
    let mut fs = MemfsRuntime::new();
    let date = Moment::default();
    for owner in [10, 20] {
        fs.create_region(owner, 8, &mut a).unwrap();
        let files = MountBacking::MemoryFiles {
            region: owner,
            slots: 3,
        };
        fs.create_mount(owner + 1, files, &mut a).unwrap();
    }
    let old = fs.create_named(11, "item", 0o640, date, &mut a).unwrap();
    let other = fs.create_named(21, "item", 0o600, date, &mut a).unwrap();
    assert_ne!(old, other);
    fs.write_mem_file_at(old, 3, b"abc", &mut a).unwrap();
    fs.write_mem_file(other, b"separate", &mut a).unwrap();
    fs.link_mem_file(11, old, "alias", date, &mut a).unwrap();
    assert_eq!(
        fs.link_mem_file(21, old, "cross", date, &mut a),
        Err(Error::InvalidConfig)
    );
    fs.close_mem_file(old).unwrap();
    assert_eq!(fs.read_mem_file(old), Err(Error::HandleInvalid));
    assert_eq!(fs.region_budget(10).unwrap().used_bytes, 6);
    assert!(fs.close_region(10).is_err());
    let by_name = fs.lookup_file(11, "alias").unwrap();
    assert_eq!((by_name.id, by_name.links, by_name.mode), (old, 2, 0o640));
    assert_eq!(fs.lookup_file(11, "item").unwrap(), by_name);
    fs.open_mem_file(by_name.id).unwrap();
    fs.open_mem_file(by_name.id).unwrap();
    assert_eq!(fs.read_mem_file(old).unwrap(), b"\0\0\0abc");
    fs.unlink_mem_file(11, "item", date).unwrap();
    fs.unlink_mem_file(11, "alias", date).unwrap();
    assert_eq!(fs.lookup_file(11, "alias"), Err(Error::PathNotFound));
    assert_eq!(fs.file_info(old).unwrap().links, 0);
    let new = fs.create_named(11, "item", 0o600, date, &mut a).unwrap();
    assert_ne!(old, new);
    fs.write_mem_file(new, b"xy", &mut a).unwrap();
    assert_eq!(fs.region_budget(10).unwrap().used_bytes, 8);
    fs.close_mem_file(old).unwrap();
    assert_eq!(fs.read_mem_file(old).unwrap(), b"\0\0\0abc");
    fs.close_mem_file(old).unwrap();
    assert_eq!(fs.file_info(old), Err(Error::HandleInvalid));
    assert_eq!(fs.region_budget(10).unwrap().used_bytes, 2);
    assert_eq!(fs.read_mem_file(new).unwrap(), b"xy");
    let victim = fs.create_named(11, "victim", 0o600, date, &mut a).unwrap();
    fs.write_mem_file(victim, b"lose", &mut a).unwrap();
    fs.close_mem_file(victim).unwrap();
    fs.rename_mem_file(11, "item", "victim", false, date)
        .unwrap();
    assert_eq!(fs.lookup_file(11, "victim").unwrap().id, new);
    assert_eq!(fs.lookup_file(11, "item"), Err(Error::PathNotFound));
    assert_eq!(fs.region_budget(10).unwrap().used_bytes, 2);
    fs.close_mem_file(new).unwrap();
    fs.unlink_mem_file(11, "victim", date).unwrap();
    assert_eq!(fs.region_budget(10).unwrap().used_bytes, 0);
    fs.close_region(10).unwrap();
    assert_eq!(
        fs.create_named(11, "item", 0, date, &mut a),
        Err(Error::RegionClosed)
    );
    assert_eq!(fs.read_mem_file(other).unwrap(), b"separate");
    let same_home = MountBacking::MemoryFiles {
        region: 20,
        slots: 2,
    };
    fs.create_mount(22, same_home, &mut a).unwrap();
    let y = fs.create_named(22, "item", 0, date, &mut a).unwrap();
    fs.link_mem_file(22, y, "two", date, &mut a).unwrap();
    fs.close_mem_file(y).unwrap();
    let z = fs.create_named(21, "last", 0, date, &mut a).unwrap();
    fs.close_mem_file(z).unwrap();
    fs.rename_mem_file(21, "last", "item", true, date).unwrap();
    assert_eq!(fs.lookup_file(21, "last").unwrap().id, other);
    assert_eq!(fs.free_inodes(21).unwrap(), 1);
    assert!(fs.retire_files(21).is_err());
    assert_eq!(fs.lookup_file(21, "item").unwrap().id, z);
    assert_eq!(fs.region_budget(20).unwrap().used_bytes, 8);
    fs.close_mem_file(other).unwrap();
    fs.retire_files(21).unwrap();
    assert_eq!(fs.region_budget(20).unwrap().used_bytes, 0);
    assert_eq!(fs.lookup_file(21, "item"), Err(Error::MountNotFound));
    assert_eq!(fs.lookup_file(22, "item").unwrap().links, 2);
    fs.retire_files(22).unwrap();
    fs.close_region(20).unwrap();
    fs.verify_invariants().unwrap();
}

/// The home pays for it as for any other file, no directory has it, and only it has seals.
#[test]
fn fos_gmu0o_3_7_a_file_without_a_name_goes_with_its_last_opening() {
    use fos_nucleus_region::memfs_pipe::{MemfsError as Error, MemfsRuntime, MountBacking};
    use fos_nucleus_region::vfs::Moment;
    let date = Moment::default();
    let mut a = AllocBudget::unlimited();
    let mut fs = MemfsRuntime::new();
    let files = MountBacking::MemoryFiles {
        region: 7,
        slots: 1,
    };
    fs.create_region(7, 8, &mut a).unwrap();
    fs.create_mount(5, files, &mut a).unwrap();
    // Neither a label nor an inode is left of one that could not be made.
    for nth in [1, 2] {
        let mut fail = AllocBudget::fail_from(nth);
        let made = fs.create_unnamed(7, b"m", (0o777, 0), date, &mut fail);
        assert_eq!(made, Err(Error::OutOfMemory), "{nth}");
        fs.verify_invariants().unwrap();
    }

    let made = fs.create_unnamed(7, b"a/\xff", (0o666, 32), date, &mut a);
    let file = made.unwrap();
    let info = fs.file_info(file).unwrap();
    assert_eq!(
        (info.links, info.mode, info.size, info.seals),
        (0, 0o666, 0, Some(32))
    );
    assert_eq!(fs.file_label(file).unwrap(), b"a/\xff");
    assert_eq!(fs.names(5).count(), 0);
    assert_eq!(fs.free_inodes(5).unwrap(), 1);
    let named = fs.link_mem_file(5, file, "n", date, &mut a);
    assert_eq!(named, Err(Error::InvalidConfig));
    fs.set_file_seals(file, 33).unwrap();
    assert_eq!(fs.file_info(file).unwrap().seals, Some(33));

    let other = fs.create_named(5, "n", 0o600, date, &mut a).unwrap();
    assert_eq!(fs.file_info(other).unwrap().seals, None);
    assert_eq!(fs.file_label(other).unwrap(), b"");
    assert_eq!(fs.set_file_seals(other, 1), Err(Error::InvalidConfig));
    assert_eq!(fs.file_info(other).unwrap().seals, None);

    // Both have the bytes of one home.
    fs.write_mem_file(file, b"01234", &mut a).unwrap();
    let too_many = fs.write_mem_file(other, b"0123", &mut a);
    assert_eq!(too_many, Err(Error::BudgetExhausted));
    fs.write_mem_file(other, b"012", &mut a).unwrap();
    fs.close_mem_file(other).unwrap();
    fs.retire_files(5).unwrap();
    assert_eq!(fs.region_budget(7).unwrap().used_bytes, 5);
    fs.open_mem_file(file).unwrap();
    fs.close_mem_file(file).unwrap();
    assert_eq!(fs.read_mem_file(file).unwrap(), b"01234");
    assert!(fs.close_region(7).is_err());
    fs.close_mem_file(file).unwrap();
    assert_eq!(fs.file_info(file), Err(Error::HandleInvalid));
    assert_eq!(fs.region_budget(7).unwrap().used_bytes, 0);
    fs.close_region(7).unwrap();
    let late = fs.create_unnamed(7, b"m", (0o777, 0), date, &mut a);
    assert_eq!(late, Err(Error::RegionClosed));
    fs.verify_invariants().unwrap();
}

/// Refuse separately at the directory entry, inode and file body allocations.
#[test]
fn fos_9tcu_refused_growth_and_publication_are_atomic() {
    use fos_nucleus_region::memfs_pipe::{MemfsError as Error, MemfsRuntime, MountBacking};
    use fos_nucleus_region::vfs::Moment;
    let date = Moment::default();
    let mut a = AllocBudget::unlimited();
    for nth in [1, 2] {
        let mut fs = MemfsRuntime::new();
        let files = MountBacking::MemoryFiles {
            region: 7,
            slots: 2,
        };
        fs.create_region(7, 128, &mut a).unwrap();
        fs.create_mount(5, files, &mut a).unwrap();
        let mut fail = AllocBudget::fail_from(nth);
        assert_eq!(
            fs.create_named(5, "n", 0, date, &mut fail),
            Err(Error::OutOfMemory)
        );
        assert_eq!(fs.lookup_file(5, "n"), Err(Error::PathNotFound));
        fs.verify_invariants().unwrap();
        let id = fs.create_named(5, "n", 0o600, date, &mut a).unwrap();
        assert_eq!(
            fs.create_named(5, "n", 0, date, &mut a),
            Err(Error::PathExists)
        );
        for invalid in ["", ".", "..", "a/b", "z\0"] {
            assert_eq!(
                fs.create_named(5, invalid, 0, date, &mut a),
                Err(Error::InvalidConfig)
            );
        }
        fs.write_mem_file(id, b"abcdef", &mut a).unwrap();
        let mut fail = AllocBudget::fail_from(1);
        // A six-byte charge cannot leave room for a seventh byte. Even
        // the smallest extension must ask the allocator before publishing.
        assert_eq!(
            fs.write_mem_file(id, b"g", &mut fail),
            Err(Error::OutOfMemory)
        );
        assert_eq!(
            fs.truncate_mem_file(id, 2, &mut fail),
            Err(Error::OutOfMemory)
        );
        assert_eq!(fs.read_mem_file(id).unwrap(), b"abcdef");
        assert_eq!(fs.region_budget(7).unwrap().used_bytes, 6);
        fs.verify_invariants().unwrap();
        assert_eq!(
            fs.write_mem_file_at(id, 3, &[42; 80], &mut fail),
            Err(Error::OutOfMemory)
        );
        assert_eq!(
            fs.write_mem_file_at(id, 128, b"x", &mut a),
            Err(Error::BudgetExhausted)
        );
        fs.write_mem_file_at(id, usize::MAX, b"", &mut fail)
            .unwrap();
        assert_eq!(fs.read_mem_file(id).unwrap(), b"abcdef");
        assert_eq!(fs.region_budget(7).unwrap().used_bytes, 6);
        fs.write_mem_file_at(id, 1, b"BC", &mut fail).unwrap();
        fs.truncate_mem_file(id, 3, &mut a).unwrap();
        assert_eq!(fs.region_budget(7).unwrap().used_bytes, 3);
        fs.truncate_mem_file(id, 128, &mut a).unwrap();
        assert_eq!(fs.region_budget(7).unwrap().used_bytes, 128);
        let data = fs.read_mem_file(id).unwrap();
        assert_eq!(&data[..3], b"aBC");
        assert_eq!(&data[3..], &[0; 125]);
        fs.link_mem_file(5, id, "alias", date, &mut a).unwrap();
        assert_eq!(
            fs.link_mem_file(5, id, "extra", date, &mut a),
            Err(Error::NoSpace)
        );
        fs.unlink_mem_file(5, "n", date).unwrap();
        fs.unlink_mem_file(5, "alias", date).unwrap();
        let next = fs.create_named(5, "n", 0o600, date, &mut a).unwrap();
        assert_eq!(
            fs.create_named(5, "extra", 0, date, &mut a),
            Err(Error::NoSpace)
        );
        assert_eq!(
            fs.write_mem_file(next, b"x", &mut a),
            Err(Error::BudgetExhausted)
        );
        fs.close_mem_file(id).unwrap();
        fs.write_mem_file(next, b"x", &mut a).unwrap();
        fs.close_mem_file(next).unwrap();
        fs.unlink_mem_file(5, "n", date).unwrap();
        fs.close_region(7).unwrap();
        fs.verify_invariants().unwrap();
    }
}

fn verify_sto06_unit_suite() {
    use fos_nucleus_region::memfs_pipe::{
        MemfsError, MemfsRuntime, MountBacking, PseudoDeviceKind,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MemfsRuntime::new();
    rt.create_mount(1, MountBacking::MemoryDev, &mut alloc)
        .unwrap();
    let null_t = rt
        .register_pseudo_target(PseudoDeviceKind::Null, 0, &mut alloc)
        .unwrap();
    let zero_t = rt
        .register_pseudo_target(PseudoDeviceKind::Zero, 0, &mut alloc)
        .unwrap();
    let full_t = rt
        .register_pseudo_target(PseudoDeviceKind::Full, 0, &mut alloc)
        .unwrap();
    rt.mknod_device(1, 1, null_t, true, &mut alloc).unwrap();
    rt.mknod_device(1, 2, zero_t, true, &mut alloc).unwrap();
    rt.mknod_device(1, 3, full_t, true, &mut alloc).unwrap();
    // A random device goes on from read to read.
    let random_t = rt
        .register_pseudo_target(PseudoDeviceKind::Random, 7, &mut alloc)
        .unwrap();
    rt.mknod_device(1, 4, random_t, true, &mut alloc).unwrap();
    let hr = rt.open_device_node(1, 4, &mut alloc).unwrap();
    let (mut one, mut two) = ([0u8; 16], [0u8; 16]);
    assert_eq!(rt.device_read(hr, &mut one).unwrap(), 16);
    assert_eq!(rt.device_read(hr, &mut two).unwrap(), 16);
    assert_ne!(one, two);
    assert_ne!(one[..8], one[8..]);
    rt.close_device_handle(hr).unwrap();
    let hn = rt.open_device_node(1, 1, &mut alloc).unwrap();
    let hz = rt.open_device_node(1, 2, &mut alloc).unwrap();
    let hf = rt.open_device_node(1, 3, &mut alloc).unwrap();
    let mut buf = [0xAA; 8];
    assert_eq!(rt.device_read(hn, &mut buf).unwrap(), 0);
    assert_eq!(rt.device_write(hn, b"discard").unwrap(), 7);
    assert_eq!(rt.device_read(hz, &mut buf).unwrap(), 8);
    assert_eq!(buf, [0u8; 8]);
    assert_eq!(rt.device_write(hf, b"x"), Err(MemfsError::NoSpace));
    rt.close_device_handle(hn).unwrap();
    rt.close_device_handle(hz).unwrap();
    rt.close_device_handle(hf).unwrap();
    rt.verify_invariants().unwrap();
}

fn verify_drv01_unit_suite() {
    use fos_nucleus_region::drv_framework::{DriverFramework, DrvError};
    let mut alloc = AllocBudget::unlimited();
    let mut fw = DriverFramework::new();
    // Transitive 3-function chain: 1 shares reset with 2, 2 shares non-ACS peer with 3!
    fw.discover_function(1, 1, 100, 1, true, 2, &mut alloc)
        .unwrap();
    fw.discover_function(2, 2, 100, 200, false, 2, &mut alloc)
        .unwrap();
    fw.discover_function(3, 3, 101, 200, false, 2, &mut alloc)
        .unwrap();
    let tg = fw.topology_gen();
    assert_eq!(
        fw.admit_isolation_group(&[1, 2], tg),
        Err(DrvError::InseparableIsolationGroup)
    );
    let _ = fw.admit_isolation_group(&[1, 2, 3], tg).unwrap();
    // Topology change fences all active grants & bumps topology_gen!
    let tg2 = fw.on_topology_change();
    assert_eq!(tg2, tg + 1);
    assert_eq!(
        fw.admit_isolation_group(&[1, 2, 3], tg),
        Err(DrvError::TopologyStale)
    );
    fw.verify_invariants().unwrap();
}

fn verify_sta03_unit_suite() {
    use fos_nucleus_region::atlas::{
        AtlasError, AtlasLogRecord, AtlasRecordKind, AtlasReplica, CallerScope,
        SUPPORTED_SCHEMA_VERSION, StatementKind,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut r = AtlasReplica::new();
    // Optional telemetry with newer schema version skips cleanly & marks incomplete; as-of cut works!
    let log = [
        AtlasLogRecord {
            seq: 1,
            schema_ver: SUPPORTED_SCHEMA_VERSION,
            kind: AtlasRecordKind::RowUpsert,
            optional_hint: false,
            row_id: 1,
            zone_id: 1,
            principal_id: 1,
            label_level: 1,
            join_key: 1,
            value: 100,
            poison_predicate: false,
        },
        AtlasLogRecord {
            seq: 2,
            schema_ver: 99,
            kind: AtlasRecordKind::OptionalTelemetry,
            optional_hint: true,
            row_id: 0,
            zone_id: 1,
            principal_id: 1,
            label_level: 1,
            join_key: 0,
            value: 0,
            poison_predicate: false,
        },
        AtlasLogRecord {
            seq: 3,
            schema_ver: SUPPORTED_SCHEMA_VERSION,
            kind: AtlasRecordKind::RowDelete,
            optional_hint: false,
            row_id: 1,
            zone_id: 1,
            principal_id: 1,
            label_level: 1,
            join_key: 1,
            value: 0,
            poison_predicate: false,
        },
    ];
    r.apply_batch_with_cut(&log, None, &mut alloc).unwrap();
    assert_eq!(r.meta_skips(), 1);
    assert!(r.is_incomplete());
    let scope = CallerScope {
        allowed_zone: 1,
        max_label: 1,
        budget_rows: 10,
    };
    // As-of seq 1 sees row 1 (value 100); current seq 3 sees 0 live rows!
    let q_hist = r
        .execute_scoped_query(StatementKind::Select, scope, None, Some(1), &mut alloc)
        .unwrap();
    let q_now = r
        .execute_scoped_query(StatementKind::Select, scope, None, None, &mut alloc)
        .unwrap();
    assert_eq!(q_hist.visible_count, 1);
    assert_eq!(q_hist.value_sum, 100);
    assert_eq!(q_now.visible_count, 0);
    // Ahead-of-projector as-of cut fails closed with SequenceGap!
    assert_eq!(
        r.execute_scoped_query(StatementKind::Select, scope, None, Some(99), &mut alloc),
        Err(AtlasError::SequenceGap)
    );
    r.verify_invariants().unwrap();
}

fn verify_agt04_unit_suite() {
    use fos_nucleus_region::mcp_gateway::{
        CAP_ATLAS_QUERY, GatewayError, McpCallRequest, McpGateway, McpResponse, NativeErrorCode,
        ToolDef, ToolTier,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut gw = McpGateway::new();
    gw.register_tool(
        ToolDef {
            tool_id: 1,
            method_id: 10,
            category_tag: 1,
            required_cap: CAP_ATLAS_QUERY,
            tier: ToolTier::Core,
            requires_non_zero_arg: false,
        },
        &mut alloc,
    )
    .unwrap();
    // Alias with mismatched required_cap MUST be rejected at registration!
    assert_eq!(
        gw.register_tool(
            ToolDef {
                tool_id: 2,
                method_id: 10,
                category_tag: 1,
                required_cap: 0,
                tier: ToolTier::CompatAlias {
                    target_method_id: 10,
                },
                requires_non_zero_arg: false,
            },
            &mut alloc
        ),
        Err(GatewayError::InvalidConfig)
    );
    gw.open_session(1, 5, CAP_ATLAS_QUERY, &mut alloc).unwrap();
    gw.close_session(1).unwrap();
    assert!(matches!(
        gw.invoke_mcp(
            1,
            McpCallRequest {
                framing_valid: true,
                params_well_typed: true,
                tool_id: 1,
                arg_value: 1,
            }
        ),
        McpResponse::ToolResult { is_error: true, envelope }
        if !envelope.ok && envelope.error_code == NativeErrorCode::SessionClosed
    ));
    gw.verify_invariants().unwrap();
}

fn verify_agt06_unit_suite() {
    use fos_nucleus_region::mail_leases::{
        AdmissionReply, ContactPolicy, D2AdmissionKey, MailLeaseError, MailLeaseRuntime,
        MediationLevel, SemanticMailArgs, SubmissionMode,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MailLeaseRuntime::new(MediationLevel::CooperativeGate);
    assert_eq!(rt.mediation(), MediationLevel::CooperativeGate);
    rt.register_mailbox(1, 2, ContactPolicy::Open, &mut alloc)
        .unwrap();
    rt.register_mailbox(2, 1, ContactPolicy::ContactsOnly, &mut alloc)
        .unwrap();
    rt.register_mailbox(3, 1, ContactPolicy::Open, &mut alloc)
        .unwrap();
    assert_eq!(
        rt.send_mail(1, 1, 2, 1, 0, 0x1, &mut alloc),
        Err(MailLeaseError::ContactBlocked)
    );
    rt.add_contact(2, 1, &mut alloc).unwrap();
    assert_eq!(
        rt.add_contact(0, 1, &mut alloc),
        Err(MailLeaseError::InvalidConfig)
    );
    assert_eq!(
        rt.send_mail(0, 0, 2, 1, 0, 0x1, &mut alloc),
        Err(MailLeaseError::InvalidConfig)
    );
    assert_eq!(rt.send_mail(1, 1, 2, 1, 0, 0x1, &mut alloc), Ok(1));
    // Exact duplicate retry is idempotent, while reusing `client_msg_key` with different
    // payload, higher taint label, OR DIFFERENT RECIPIENT MUST fail closed with D.2 Conflict (4)
    // and ZERO second enqueue (`fos-3a9uy` AC #4)!
    assert_eq!(rt.send_mail(1, 1, 2, 1, 0, 0x1, &mut alloc), Ok(1));
    assert_eq!(
        rt.send_mail(1, 1, 2, 1, 0, 0x2, &mut alloc),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(MailLeaseError::AdmissionConflict.exit_code(), 4);
    assert_eq!(
        rt.send_mail(1, 1, 2, 1, 2, 0x1, &mut alloc),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(
        rt.send_mail(1, 1, 3, 1, 0, 0x1, &mut alloc),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(
        rt.event_count(),
        1,
        "conflict must enqueue zero second events"
    );

    // Appendix D.2 full admission boundary (`fos-3a9uy` AC #4):
    // 1. Simulated mode NEVER populates live mailbox or collides with Live key!
    let sim_key = D2AdmissionKey {
        principal: 1,
        session_id: 7,
        idempotency_epoch: 2,
        interface_major: 1,
        method_id: 1,
        mode: SubmissionMode::Simulated,
        client_msg_key: 77,
    };
    let live_key = D2AdmissionKey {
        mode: SubmissionMode::Live,
        ..sim_key
    };
    let args_a = SemanticMailArgs {
        recipient_principal: 2,
        label: 2,
        body_hash: 0xABCD,
    };
    assert_eq!(
        rt.submit_mail_d2(sim_key, 1, 3, args_a, false, false, &mut alloc),
        Ok(AdmissionReply::SimulatedOnly {
            replayed: false,
            exit_code: 0
        })
    );
    assert_eq!(
        rt.event_count(),
        1,
        "simulated mode must not write live mailbox"
    );

    // 2. Live DB commit with deferred archive publication -> Pending (12), idempotent retry
    //    stays Pending (12) with zero duplicate enqueue; different recipient -> Conflict (4)!
    assert_eq!(
        rt.submit_mail_d2(live_key, 1, 3, args_a, true, false, &mut alloc),
        Ok(AdmissionReply::AcceptedFresh {
            event_seq: 2,
            archive_pending: true,
            exit_code: 12,
        })
    );
    assert_eq!(rt.event_count(), 2);
    assert_eq!(
        rt.submit_mail_d2(live_key, 1, 3, args_a, true, false, &mut alloc),
        Ok(AdmissionReply::Pending {
            db_receipt_seq: 2,
            recipient_principal: 2,
            exit_code: 12,
        })
    );
    assert_eq!(
        rt.submit_mail_d2(
            live_key,
            1,
            3,
            SemanticMailArgs {
                recipient_principal: 3,
                ..args_a
            },
            true,
            false,
            &mut alloc
        ),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(rt.event_count(), 2);

    // 3. Lost reply after possible dispatch -> UnknownOutcome (11, wrote=unknown, retryable=false)!
    //    Varying ONLY target recipient (2 -> 3) under same D.2 key MUST return Conflict (4) with
    //    zero event at 3 (`fos-q9ba0` AC #4)!
    let lost_key = D2AdmissionKey {
        client_msg_key: 78,
        ..live_key
    };
    assert_eq!(
        rt.submit_mail_d2(lost_key, 1, 3, args_a, false, true, &mut alloc),
        Ok(AdmissionReply::UnknownOutcome {
            probe_ref: 1,
            wrote_unknown: true,
            retryable: false,
            exit_code: 11,
        })
    );
    assert_eq!(
        rt.submit_mail_d2(
            lost_key,
            1,
            3,
            SemanticMailArgs {
                recipient_principal: 3,
                ..args_a
            },
            false,
            false,
            &mut alloc
        ),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(rt.poll_inbox_from_cursor(3, &mut alloc).unwrap().len(), 0);
    assert_eq!(
        rt.query_admission_by_key(lost_key, 1, 3),
        Ok(Some(AdmissionReply::UnknownOutcome {
            probe_ref: 1,
            wrote_unknown: true,
            retryable: false,
            exit_code: 11,
        }))
    );

    // 3b. Independent sender (4) with EQUAL local key (77) and identical body retains its own
    //     valid operation; recipient 3 gets event_seq=1, and exchanging receipts between (1->2)
    //     and (4->3) fails closed even when body hashes match (`fos-q9ba0` AC #4)!
    rt.register_mailbox(4, 2, ContactPolicy::Open, &mut alloc)
        .unwrap();
    let indep_key = D2AdmissionKey {
        principal: 4,
        ..live_key
    };
    let args_indep = SemanticMailArgs {
        recipient_principal: 3,
        ..args_a
    };
    assert_eq!(
        rt.submit_mail_d2(indep_key, 4, 3, args_indep, true, false, &mut alloc),
        Ok(AdmissionReply::AcceptedFresh {
            event_seq: 1,
            archive_pending: true,
            exit_code: 12,
        })
    );
    assert_eq!(rt.pending_archive_count(), 2);
    assert_eq!(rt.verify_receipt_binding(live_key, 2, 2), Ok(()));
    assert_eq!(rt.verify_receipt_binding(indep_key, 3, 1), Ok(()));
    assert_eq!(
        rt.verify_receipt_binding(live_key, 3, 1),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(
        rt.verify_receipt_binding(indep_key, 2, 2),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(rt.complete_pending_archive(indep_key), Ok(1));
    assert_eq!(rt.pending_archive_count(), 1);

    // 4. Compaction retains BOTH unresolved (`Pending`, `UnknownOutcome`) entries and terminal
    //    entries above watermark!
    let compacted = rt.compact_admissions(10);
    assert!(compacted >= 1, "terminal entries <= watermark may compact");
    assert!(rt.query_admission_by_key(live_key, 1, 3).unwrap().is_some());
    assert!(rt.query_admission_by_key(lost_key, 1, 3).unwrap().is_some());

    // 5. Bounded archive repair promotes Pending (12) -> TerminalCommitted (0) with zero dup event;
    //    terminal replay rechecks current disclosure rights (clearance=3 ok; clearance=1 withheld)!
    assert_eq!(rt.complete_pending_archive(live_key), Ok(2));
    assert_eq!(rt.event_count(), 3);
    assert_eq!(
        rt.query_admission_by_key(live_key, 1, 3),
        Ok(Some(AdmissionReply::TerminalReplay {
            db_receipt_seq: 2,
            recipient_principal: 2,
            label: 2,
            body_hash: 0xABCD,
            replayed: true,
            exit_code: 0,
        }))
    );
    assert_eq!(
        rt.query_admission_by_key(live_key, 1, 1),
        Ok(Some(AdmissionReply::TerminalReplayDisclosureWithheld {
            db_receipt_seq: 2,
            replayed: true,
            withheld: true,
            exit_code: 5,
        }))
    );

    // 5b. Restart (`reboot()`) preserves durable D.2 admission dispositions (Terminal + Pending +
    //     UnknownOutcome) and conflict protection across recipients!
    let pending_key = D2AdmissionKey {
        client_msg_key: 79,
        ..live_key
    };
    assert_eq!(
        rt.submit_mail_d2(pending_key, 1, 3, args_a, true, false, &mut alloc),
        Ok(AdmissionReply::AcceptedFresh {
            event_seq: 3,
            archive_pending: true,
            exit_code: 12,
        })
    );
    assert_eq!(rt.reboot(), 2);
    assert_eq!(
        rt.query_admission_by_key(pending_key, 1, 3),
        Ok(Some(AdmissionReply::Pending {
            db_receipt_seq: 3,
            recipient_principal: 2,
            exit_code: 12,
        }))
    );
    assert_eq!(
        rt.query_admission_by_key(lost_key, 1, 3),
        Ok(Some(AdmissionReply::UnknownOutcome {
            probe_ref: 1,
            wrote_unknown: true,
            retryable: false,
            exit_code: 11,
        }))
    );
    assert_eq!(
        rt.submit_mail_d2(
            pending_key,
            1,
            3,
            SemanticMailArgs {
                recipient_principal: 3,
                ..args_a
            },
            true,
            false,
            &mut alloc
        ),
        Err(MailLeaseError::AdmissionConflict)
    );
    assert_eq!(rt.complete_pending_archive(pending_key), Ok(3));
    assert_eq!(rt.event_count(), 4);

    // 6. Bounded admission store refuses fresh admission BEFORE dropping required duplicate protection!
    let current_adms = rt.admission_count();
    rt.set_max_admission_entries(Some(current_adms));
    let fresh_key = D2AdmissionKey {
        client_msg_key: 99,
        ..live_key
    };
    assert_eq!(
        rt.submit_mail_d2(fresh_key, 1, 3, args_a, false, false, &mut alloc),
        Err(MailLeaseError::AdmissionStoreFull)
    );
    assert_eq!(MailLeaseError::AdmissionStoreFull.exit_code(), 6);
    rt.set_max_admission_entries(None);

    // 7. Principal revocation blocks subsequent replay, fresh sends, and lease acquisition!
    rt.bind_path_alias(0x5555, 55, &mut alloc).unwrap();
    rt.revoke_principal(1, &mut alloc).unwrap();
    assert_eq!(
        rt.query_admission_by_key(live_key, 1, 3),
        Err(MailLeaseError::PrincipalRevoked)
    );
    assert_eq!(
        rt.submit_mail_d2(fresh_key, 1, 3, args_a, false, false, &mut alloc),
        Err(MailLeaseError::PrincipalRevoked)
    );
    assert_eq!(
        rt.acquire_lease(1, 1, 0x5555, 0x1, 10, &mut alloc),
        Err(MailLeaseError::PrincipalRevoked)
    );

    // `acquire_lease` on OOM must NOT leak `next_lease_id` or `next_fence_token`, and
    // overflowing `now_tick + ttl_ticks` must fail closed instead of minting an expired lease!
    let mut empty_budget = AllocBudget::fail_on(1);
    assert_eq!(
        rt.acquire_lease(2, 1, 0x5555, 0x1, 10, &mut empty_budget),
        Err(MailLeaseError::OutOfMemory)
    );
    let tok = rt.acquire_lease(2, 1, 0x5555, 0x1, 10, &mut alloc).unwrap();
    assert_eq!(tok.lease_id, 1);
    assert_eq!(tok.fence_token, 1);
    rt.advance_tick(u64::MAX);
    assert_eq!(
        rt.acquire_lease(2, 1, 0x5555, 0x1, 1, &mut alloc),
        Err(MailLeaseError::InvalidConfig)
    );
    rt.verify_invariants().unwrap();
}

fn verify_agt05_unit_suite() {
    use fos_nucleus_region::sessiond::{JournalEventKind, SessionError, SessionRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SessionRuntime::new();
    // §23.6 local handoff unresolved 4-of-10 reservation test: successor can get at most 6!
    let pred = rt.register_session(1, 0x99, 1, 1, 10, &mut alloc).unwrap();
    // Reject dangling prompt_id references before appending to the causal journal!
    assert_eq!(
        rt.append_journal_event(
            pred.session_id,
            10,
            JournalEventKind::PromptRef,
            0,
            Some(999),
            false,
            &mut alloc
        ),
        Err(SessionError::InvalidConfig)
    );
    let pid = rt
        .store_labelled_prompt(2, b"secret-prompt", &mut alloc)
        .unwrap();
    let other = rt.store_labelled_prompt(2, b"other", &mut alloc).unwrap();
    assert_ne!(pid, other);
    let e_real = rt
        .append_journal_event(
            pred.session_id,
            10,
            JournalEventKind::PromptRef,
            0,
            Some(pid),
            false,
            &mut alloc,
        )
        .unwrap();
    // `self_reported` must affect `entry_hash` (two parallel sessions differing only in self_reported).
    let mut rt_cmp = SessionRuntime::new();
    let p_cmp = rt_cmp
        .register_session(1, 0x99, 1, 1, 10, &mut alloc)
        .unwrap();
    let pid_cmp = rt_cmp
        .store_labelled_prompt(2, b"secret-prompt", &mut alloc)
        .unwrap();
    let e_self = rt_cmp
        .append_journal_event(
            p_cmp.session_id,
            10,
            JournalEventKind::PromptRef,
            0,
            Some(pid_cmp),
            true,
            &mut alloc,
        )
        .unwrap();
    assert_ne!(e_real.entry_hash, e_self.entry_hash);
    rt_cmp.verify_invariants().unwrap();
    rt.set_unresolved_reservation(pred.session_id, 4).unwrap();
    assert_eq!(
        rt.handoff_session(pred.session_id, 7, &mut alloc),
        Err(SessionError::BudgetOvercommitted)
    );
    let succ = rt.handoff_session(pred.session_id, 6, &mut alloc).unwrap();
    assert_eq!(succ.total_budget_units, 6);
    assert_eq!(succ.handed_over_from, Some(pred.session_id));
    // Second handoff from fenced predecessor MUST fail closed!
    assert_eq!(
        rt.handoff_session(pred.session_id, 1, &mut alloc),
        Err(SessionError::AlreadyHandedOff)
    );
    rt.verify_invariants().unwrap();
}

fn verify_gft07_unit_suite() {
    use fos_nucleus_region::graft_sockets::{
        ENOTCONN, EPIPE, GraftSockError, GraftStreamSocket, SHUT_RD, SockAddrIn,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut s = GraftStreamSocket::new(7);
    let mut out = [0u8; 8];
    // tests/linux_connections.txt, "A socket that never had a connection".
    assert_eq!(s.sys_recv(&mut out), Err(GraftSockError::Errno(ENOTCONN)));
    assert_eq!(
        s.sys_send(b"x", &mut alloc),
        Err(GraftSockError::Errno(EPIPE))
    );
    let peer = SockAddrIn::from_host([10, 0, 0, 1], 443);
    s.connect(peer).unwrap();
    s.peer_deliver_chunk(b"DATA", &mut alloc).unwrap();
    s.sys_shutdown(SHUT_RD).unwrap();
    assert_eq!(s.sys_recv(&mut out), Ok(4));
    assert_eq!(&out[..4], b"DATA");
    assert_eq!(s.sys_recv(&mut out), Ok(0));
    assert_eq!(s.sys_send(b"x", &mut alloc), Ok(1));
    s.verify_invariants().unwrap();
}

fn build_real_static_elf64(machine: u16, code: &[u8], data: &[u8]) -> Vec<u8> {
    // Align PT_LOAD segments at 16 KiB (`0x4000`) boundaries so the identical ELF64 binary
    // is W^X-disjoint and valid on both 4 KiB (x86_64/Linux) and 16 KiB (aarch64/Apple Silicon)
    // page granules!
    assert!(code.len() <= 0x1000 && data.len() <= 0x1000);
    let mut img = vec![0u8; 0xC000];
    // ELF64 header at 0x0000
    img[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    img[4] = 2; // ELFCLASS64
    img[5] = 1; // ELFDATA2LSB
    img[6] = 1; // EV_CURRENT
    img[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    img[18..20].copy_from_slice(&machine.to_le_bytes());
    img[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    img[24..32].copy_from_slice(&0x40_4000u64.to_le_bytes()); // e_entry
    img[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    img[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    img[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    img[56..58].copy_from_slice(&4u16.to_le_bytes()); // e_phnum

    let mut write_phdr = |idx: usize,
                          p_type: u32,
                          p_flags: u32,
                          p_offset: u64,
                          p_vaddr: u64,
                          p_filesz: u64,
                          p_memsz: u64,
                          p_align: u64| {
        let o = 64 + idx * 56;
        img[o..o + 4].copy_from_slice(&p_type.to_le_bytes());
        img[o + 4..o + 8].copy_from_slice(&p_flags.to_le_bytes());
        img[o + 8..o + 16].copy_from_slice(&p_offset.to_le_bytes());
        img[o + 16..o + 24].copy_from_slice(&p_vaddr.to_le_bytes());
        img[o + 24..o + 32].copy_from_slice(&p_vaddr.to_le_bytes());
        img[o + 32..o + 40].copy_from_slice(&p_filesz.to_le_bytes());
        img[o + 40..o + 48].copy_from_slice(&p_memsz.to_le_bytes());
        img[o + 48..o + 56].copy_from_slice(&p_align.to_le_bytes());
    };
    // Phdr 0: PF_R header page (0x40_0000)
    write_phdr(0, 1, 4, 0x0000, 0x40_0000, 0x1000, 0x1000, 0x4000);
    // Phdr 1: PF_R|PF_X .text (0x40_4000)
    write_phdr(
        1,
        1,
        5,
        0x4000,
        0x40_4000,
        code.len().max(1) as u64,
        code.len().max(1) as u64,
        0x4000,
    );
    // Phdr 2: PF_R|PF_W .data/.bss (0x40_8000)
    write_phdr(
        2,
        1,
        6,
        0x8000,
        0x40_8000,
        data.len().max(1) as u64,
        0x1000,
        0x4000,
    );
    // Phdr 3: PT_GNU_STACK non-executable (PF_R|PF_W)
    write_phdr(3, 0x6474_E551, 6, 0, 0, 0, 0, 16);

    img[0x4000..0x4000 + code.len()].copy_from_slice(code);
    img[0x8000..0x8000 + data.len()].copy_from_slice(data);
    img
}

fn verify_graft_zone_exec_dual_isa_and_linux_parity() {
    use fos_nucleus_object::Rights;
    use fos_nucleus_region::elf_loader::{EM_AARCH64, EM_X86_64, ElfError, TargetIsa};
    use fos_nucleus_region::graft_tier0::{GraftExecFault, GraftZoneExec};
    use fos_nucleus_region::vfs::NodeKind;

    let mut alloc = AllocBudget::unlimited();

    // 1. REAL unmodified static x86_64 ELF64 binary:
    //    Reads argv[1] from real System V stack [rsp+16], openat+read+write(1)+close,
    //    pipe2(O_CLOEXEC)+writev(2 iovecs)+readv(1 iovec)+write(1)+close both+exit_group(0).
    let x86_code: &[u8] = &[
        0x48, 0x8B, 0x74, 0x24, 0x10, // mov rsi, [rsp + 16] (argv[1])
        0xB8, 0x01, 0x01, 0x00, 0x00, // mov eax, 257 (SYS_openat)
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, // mov rdi, -100 (AT_FDCWD)
        0x31, 0xD2, // xor edx, edx (O_RDONLY)
        0x45, 0x31, 0xD2, // xor r10d, r10d (mode 0)
        0x0F, 0x05, // syscall
        0x49, 0x89, 0xC4, // mov r12, rax (fd)
        0x31, 0xC0, // xor eax, eax (SYS_read)
        0x4C, 0x89, 0xE7, // mov rdi, r12
        0xBE, 0x00, 0x80, 0x40, 0x00, // mov esi, 0x408000
        0xBA, 0x40, 0x00, 0x00, 0x00, // mov edx, 64
        0x0F, 0x05, // syscall
        0x49, 0x89, 0xC5, // mov r13, rax (nread)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (stdout)
        0xBE, 0x00, 0x80, 0x40, 0x00, // mov esi, 0x408000
        0x4C, 0x89, 0xEA, // mov rdx, r13
        0x0F, 0x05, // syscall
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (SYS_close)
        0x4C, 0x89, 0xE7, // mov rdi, r12
        0x0F, 0x05, // syscall
        0xB8, 0x25, 0x01, 0x00, 0x00, // mov eax, 293 (SYS_pipe2)
        0xBF, 0x00, 0x81, 0x40, 0x00, // mov edi, 0x408100
        0xBE, 0x00, 0x00, 0x08, 0x00, // mov esi, 0x80000 (O_CLOEXEC)
        0x0F, 0x05, // syscall
        0xBB, 0x00, 0x81, 0x40, 0x00, // mov ebx, 0x408100
        0x44, 0x8B, 0x33, // mov r14d, [rbx] (r_fd)
        0x44, 0x8B, 0x7B, 0x04, // mov r15d, [rbx + 4] (w_fd)
        0xB8, 0x14, 0x00, 0x00, 0x00, // mov eax, 20 (SYS_writev)
        0x4C, 0x89, 0xFF, // mov rdi, r15 (w_fd)
        0xBE, 0x00, 0x82, 0x40, 0x00, // mov esi, 0x408200 (write_iov)
        0xBA, 0x02, 0x00, 0x00, 0x00, // mov edx, 2
        0x0F, 0x05, // syscall
        0xB8, 0x13, 0x00, 0x00, 0x00, // mov eax, 19 (SYS_readv)
        0x4C, 0x89, 0xF7, // mov rdi, r14 (r_fd)
        0xBE, 0x40, 0x82, 0x40, 0x00, // mov esi, 0x408240 (read_iov)
        0xBA, 0x01, 0x00, 0x00, 0x00, // mov edx, 1
        0x0F, 0x05, // syscall
        0x49, 0x89, 0xC5, // mov r13, rax (pipe_n)
        0xB8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
        0xBF, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
        0xBE, 0x80, 0x83, 0x40, 0x00, // mov esi, 0x408380
        0x4C, 0x89, 0xEA, // mov rdx, r13
        0x0F, 0x05, // syscall
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (close r_fd)
        0x4C, 0x89, 0xF7, // mov rdi, r14
        0x0F, 0x05, // syscall
        0xB8, 0x03, 0x00, 0x00, 0x00, // mov eax, 3 (close w_fd)
        0x4C, 0x89, 0xFF, // mov rdi, r15
        0x0F, 0x05, // syscall
        0xB8, 0xE7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
        0x31, 0xFF, // xor edi, edi
        0x0F, 0x05, // syscall
    ];
    let mut x86_data = vec![0u8; 0x400];
    // write_iov[0] = (0x408300, 5), write_iov[1] = (0x408310, 3)
    x86_data[0x200..0x208].copy_from_slice(&0x40_8300u64.to_le_bytes());
    x86_data[0x208..0x210].copy_from_slice(&5u64.to_le_bytes());
    x86_data[0x210..0x218].copy_from_slice(&0x40_8310u64.to_le_bytes());
    x86_data[0x218..0x220].copy_from_slice(&3u64.to_le_bytes());
    // read_iov[0] = (0x408380, 8)
    x86_data[0x240..0x248].copy_from_slice(&0x40_8380u64.to_le_bytes());
    x86_data[0x248..0x250].copy_from_slice(&8u64.to_le_bytes());
    x86_data[0x300..0x305].copy_from_slice(b"PIPE:");
    x86_data[0x310..0x313].copy_from_slice(b"OK\n");
    let x86_elf = build_real_static_elf64(EM_X86_64, x86_code, &x86_data);

    let mut zone = GraftZoneExec::try_new_confined_zone(
        Rights::READ.union(Rights::WRITE),
        100,
        100_000,
        &mut alloc,
    )
    .expect("create confined zone");
    zone.seed_file("etc/os-release", b"NAME=\"FrankenOS\"\n", 0o644, &mut alloc)
        .expect("seed /etc/os-release");

    let x86_rep = zone
        .exec_static_elf64(
            &x86_elf,
            TargetIsa::X86_64,
            &["/bin/zone_cat", "/etc/os-release"],
            &["PATH=/bin"],
            b"",
            4096,
            &mut alloc,
        )
        .expect("run x86_64 ELF64 in GraftZoneExec");
    assert_eq!(x86_rep.exit_code, Some(0));
    assert!(x86_rep.fault.is_none());
    assert_eq!(x86_rep.stdout.as_slice(), b"NAME=\"FrankenOS\"\nPIPE:OK\n");
    assert_eq!(x86_rep.live_images_after, 0);
    assert_eq!(x86_rep.live_staged_pages_after, 0);
    assert_eq!(x86_rep.syscalls_executed, 11);

    // REAL Linux x86_64 kernel binary-identical parity check on Linux x86_64 hosts!
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        use std::fs::{DirBuilder, File, Permissions};
        use std::io::{ErrorKind, Write};
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        // Cargo can reuse a test area and Linux a PID. Only a successful
        // exclusive mkdir admits a directory. Leave earlier runs alone.
        let root = std::path::Path::new(env!("CARGO_TARGET_TMPDIR"));
        let dir = (0..1024)
            .find_map(|i| {
                let path = root.join(format!("graft-parity-{}-{i}", std::process::id()));
                match DirBuilder::new().mode(0o700).create(&path) {
                    Ok(()) => Some(Ok(path)),
                    Err(e) if e.kind() == ErrorKind::AlreadyExists => None,
                    Err(e) => Some(Err(e)),
                }
            })
            .expect("no free parity test directory")
            .expect("create private parity test directory");
        let release = dir.join("os-release");
        File::create_new(&release)
            .unwrap()
            .write_all(b"NAME=\"FrankenOS\"\n")
            .unwrap();
        let program = dir.join("zone_cat");
        {
            let mut image = File::create_new(&program).unwrap();
            image.write_all(&x86_elf).unwrap();
            image
                .set_permissions(Permissions::from_mode(0o500))
                .unwrap();
        }
        let linux_out = std::process::Command::new(program)
            .arg(release)
            .output()
            .expect("execute identical ELF64 directly on Linux x86_64 kernel");
        assert!(
            linux_out.status.success(),
            "Linux kernel execution failed: status={:?}, stderr={:?}",
            linux_out.status,
            String::from_utf8_lossy(&linux_out.stderr)
        );
        assert_eq!(
            linux_out.stdout.as_slice(),
            x86_rep.stdout.as_slice(),
            "GraftZoneExec stdout MUST match real Linux x86_64 kernel byte-for-byte"
        );
    }

    // 2. REAL static AArch64 ELF64 binary (`EM_AARCH64`, `SVC #0`):
    //    Exercises uname + getcwd + memfd_create + pwrite64 + ftruncate + fsync + fdatasync +
    //    pread64 + write(1) + close + unsupported syscall 999 (-ENOSYS gap record) + exit_group(0).
    let movz = |rd: u32, imm16: u32, hw: u32| -> u32 {
        0xD280_0000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)
    };
    let movk = |rd: u32, imm16: u32, hw: u32| -> u32 {
        0xF280_0000 | (hw << 21) | ((imm16 & 0xFFFF) << 5) | (rd & 31)
    };
    let mov_reg = |rd: u32, rm: u32| -> u32 { 0xAA00_03E0 | ((rm & 31) << 16) | (rd & 31) };
    let add_imm = |rd: u32, rn: u32, imm12: u32| -> u32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
    };
    let adds_imm = |rd: u32, rn: u32, imm12: u32| -> u32 {
        0xB100_0000 | ((imm12 & 0xFFF) << 10) | ((rn & 31) << 5) | (rd & 31)
    };
    let b_ne = |delta_insns: i32| -> u32 { 0x5400_0001 | (((delta_insns as u32) & 0x7_FFFF) << 5) };
    let svc0 = 0xD400_0001u32;

    let arm_insns: &[u32] = &[
        // x19 = 0x40_8000 (data base)
        movz(19, 0x8000, 0),
        movk(19, 0x0040, 1),
        // uname(0x402000) -> x8 = 160
        mov_reg(0, 19),
        movz(8, 160, 0),
        svc0,
        // write(1, 0x402000, 5) -> "Linux"
        movz(0, 1, 0),
        mov_reg(1, 19),
        movz(2, 5, 0),
        movz(8, 64, 0),
        svc0,
        // write(1, 0x402000 + 260, 7) -> "aarch64"
        movz(0, 1, 0),
        add_imm(1, 19, 260),
        movz(2, 7, 0),
        movz(8, 64, 0),
        svc0,
        // getcwd(0x402400, 64) -> x8 = 17
        add_imm(0, 19, 0x400),
        movz(1, 64, 0),
        movz(8, 17, 0),
        svc0,
        // write(1, 0x402400, 1) -> "/"
        movz(0, 1, 0),
        add_imm(1, 19, 0x400),
        movz(2, 1, 0),
        movz(8, 64, 0),
        svc0,
        // memfd_create(0x402500, 0) -> x8 = 279, x20 = fd
        add_imm(0, 19, 0x500),
        movz(1, 0, 0),
        movz(8, 279, 0),
        svc0,
        mov_reg(20, 0),
        // pwrite64(x20, 0x402520, 12, 0) -> x8 = 68 ("ARM64_MEMFD\n")
        mov_reg(0, 20),
        add_imm(1, 19, 0x520),
        movz(2, 12, 0),
        movz(3, 0, 0),
        movz(8, 68, 0),
        svc0,
        // ftruncate(x20, 6) -> x8 = 46 ("ARM64_")
        mov_reg(0, 20),
        movz(1, 6, 0),
        movz(8, 46, 0),
        svc0,
        // fsync(x20) -> 82; fdatasync(x20) -> 83
        mov_reg(0, 20),
        movz(8, 82, 0),
        svc0,
        mov_reg(0, 20),
        movz(8, 83, 0),
        svc0,
        // pread64(x20, 0x402600, 12, 0) -> x8 = 67, x21 = n
        mov_reg(0, 20),
        add_imm(1, 19, 0x600),
        movz(2, 12, 0),
        movz(3, 0, 0),
        movz(8, 67, 0),
        svc0,
        mov_reg(21, 0),
        // write(1, 0x402600, x21) -> "ARM64_"
        movz(0, 1, 0),
        add_imm(1, 19, 0x600),
        mov_reg(2, 21),
        movz(8, 64, 0),
        svc0,
        // close(x20) -> 57
        mov_reg(0, 20),
        movz(8, 57, 0),
        svc0,
        // Unsupported syscall 999 -> MUST return -38 (-ENOSYS) + log UnsupportedCallGapRecord!
        movz(8, 999, 0),
        svc0,
        adds_imm(31, 0, 38), // x0 + 38 == 0 iff x0 == -38
        b_ne(3),             // fail -> exit_group(99)
        movz(0, 0, 0),
        movz(8, 94, 0),
        svc0,
        // fail path
        movz(0, 99, 0),
        movz(8, 94, 0),
        svc0,
    ];
    let mut arm_code = Vec::with_capacity(arm_insns.len() * 4);
    for &w in arm_insns {
        arm_code.extend_from_slice(&w.to_le_bytes());
    }
    let mut arm_data = vec![0u8; 0x700];
    arm_data[0x500..0x506].copy_from_slice(b"graft\0");
    arm_data[0x520..0x52C].copy_from_slice(b"ARM64_MEMFD\n");
    let arm_elf = build_real_static_elf64(EM_AARCH64, &arm_code, &arm_data);

    let arm_rep = zone
        .exec_static_elf64(
            &arm_elf,
            TargetIsa::Aarch64,
            &["/bin/arm_probe"],
            &[],
            b"",
            4096,
            &mut alloc,
        )
        .expect("run aarch64 ELF64 in GraftZoneExec");
    assert_eq!(arm_rep.exit_code, Some(0));
    assert!(arm_rep.fault.is_none());
    assert_eq!(arm_rep.stdout.as_slice(), b"Linuxaarch64/ARM64_");
    assert_eq!(arm_rep.fsync_calls, 2);
    assert_eq!(arm_rep.gap_count, 1);
    assert_eq!(zone.graft.gap_records()[0].syscall_nr, 999);
    assert_eq!(zone.graft.gap_records()[0].returned_errno, -38);
    assert_eq!(arm_rep.live_images_after, 0);
    assert_eq!(arm_rep.live_staged_pages_after, 0);

    // 3. Negative control: Zone escape via `../../outside_secret` AND hostile symlink
    //    `/escape_link`! As on Linux, `..` stays at the root of the zone, in a path and in a link.
    //    Two directories above the root of this zone is a file of that name.
    let read_write = Rights::READ.union(Rights::WRITE);
    let mut held = GraftZoneExec::try_new_confined_zone(read_write, 100, 100_000, &mut alloc)
        .expect("create the zone that is to hold");
    held.seed_file("outside_secret", b"outside\n", 0o644, &mut alloc)
        .expect("seed the file above the root");
    let mut root = held.zone_root_key;
    for (name, number) in [("zones", 90), ("root", 91)] {
        root = (held.vfs)
            .create_entry(
                root,
                name,
                number,
                NodeKind::Directory,
                None,
                1000,
                1000,
                0o755,
                0,
                &mut alloc,
            )
            .expect("make the directories down to the root of the zone");
    }
    (held.vfs.close_handle(held.zone_root_dir_handle)).expect("close the outer directory");
    let zone_id = held.zone_id.0 as u64;
    held.zone_root_dir_handle = (held.vfs)
        .open_node(0, zone_id, root, read_write, 0, None, &mut alloc)
        .expect("open the root of the zone");
    held.zone_root_key = root;
    held.seed_symlink("escape_link", "../../outside_secret", &mut alloc)
        .expect("seed hostile escape symlink");
    //    Both openat calls MUST return -2 (-ENOENT); binary exits with (-ret1) + (-ret2) == 4.
    let escape_code: &[u8] = &[
        0xB8, 0x01, 0x01, 0x00, 0x00, // openat
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, // AT_FDCWD
        0xBE, 0x00, 0x80, 0x40, 0x00, // "../../outside_secret"
        0x31, 0xD2, // O_RDONLY
        0x0F, 0x05, 0x49, 0x89, 0xC4, // r12 = ret1 (-2)
        0xB8, 0x01, 0x01, 0x00, 0x00, // openat
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, 0xBE, 0x40, 0x80, 0x40,
        0x00, // "/escape_link"
        0x31, 0xD2, 0x0F, 0x05, 0x49, 0x01, 0xC4, // add r12, rax (ret1 + ret2 == -4)
        0x31, 0xFF, // xor edi, edi
        0x4C, 0x29, 0xE7, // sub rdi, r12 (0 - (-4) == 4)
        0xB8, 0xE7, 0x00, 0x00, 0x00, // exit_group(rdi)
        0x0F, 0x05,
    ];
    let mut escape_data = vec![0u8; 0x100];
    escape_data[0x00..0x15].copy_from_slice(b"../../outside_secret\0");
    escape_data[0x40..0x4D].copy_from_slice(b"/escape_link\0");
    let escape_elf = build_real_static_elf64(EM_X86_64, escape_code, &escape_data);
    let esc_rep = held
        .exec_static_elf64(
            &escape_elf,
            TargetIsa::X86_64,
            &["/bin/esc"],
            &[],
            b"",
            512,
            &mut alloc,
        )
        .expect("escape control runs and returns ENOENT");
    assert_eq!(
        esc_rep.exit_code,
        Some(4),
        "both zone escape attempts must return -ENOENT (-2)"
    );
    //    Once the zone has a file of that name, both ways lead to this one.
    held.seed_file("outside_secret", b"inside\n", 0o644, &mut alloc)
        .expect("seed the file in the zone");
    for path in ["../../outside_secret", "/escape_link"] {
        let found = held
            .exec_static_elf64(
                &x86_elf,
                TargetIsa::X86_64,
                &["/bin/zone_cat", path],
                &[],
                b"",
                4096,
                &mut alloc,
            )
            .expect("read the zone's own file");
        assert_eq!(found.exit_code, Some(0));
        assert_eq!(found.stdout.as_slice(), b"inside\nPIPE:OK\n", "{path}");
    }
    assert_eq!(held.vfs.outside_nodes_consulted(), 0);

    // 4. Negative control: W^X `.text` write fault + non-executable stack jump fault (both ISAs)!
    let wx_write_elf = build_real_static_elf64(
        EM_X86_64,
        &[
            0xB9, 0x00, 0x40, 0x40, 0x00, // mov ecx, 0x404000 (.text RX!)
            0x48, 0x89, 0x01, // mov [rcx], rax -> MUST FAULT WriteProtected!
        ],
        &[0],
    );
    let wx_rep = zone
        .exec_static_elf64(
            &wx_write_elf,
            TargetIsa::X86_64,
            &["/bin/wx"],
            &[],
            b"",
            64,
            &mut alloc,
        )
        .expect("wx fault returns clean retired report");
    assert_eq!(
        wx_rep.fault,
        Some(GraftExecFault::WriteProtected { va: 0x40_4000 })
    );
    assert_eq!(wx_rep.live_images_after, 0);
    assert_eq!(wx_rep.live_staged_pages_after, 0);

    let stack_jmp_x86 = build_real_static_elf64(EM_X86_64, &[0xFF, 0xE4], &[0]); // jmp rsp
    let sj_x86 = zone
        .exec_static_elf64(
            &stack_jmp_x86,
            TargetIsa::X86_64,
            &["/bin/sj"],
            &[],
            b"",
            64,
            &mut alloc,
        )
        .expect("x86 stack jump faults");
    assert_eq!(
        sj_x86.fault,
        Some(GraftExecFault::ExecProtected {
            va: sj_x86.initial_sp
        })
    );
    assert_eq!(sj_x86.live_images_after, 0);

    let mut stack_jmp_arm_code = Vec::new();
    for w in [add_imm(9, 31, 0), 0xD61F_0120u32] {
        // add x9, sp, #0; br x9
        stack_jmp_arm_code.extend_from_slice(&w.to_le_bytes());
    }
    let stack_jmp_arm = build_real_static_elf64(EM_AARCH64, &stack_jmp_arm_code, &[0]);
    let sj_arm = zone
        .exec_static_elf64(
            &stack_jmp_arm,
            TargetIsa::Aarch64,
            &["/bin/sj_arm"],
            &[],
            b"",
            64,
            &mut alloc,
        )
        .expect("aarch64 stack jump faults");
    assert_eq!(
        sj_arm.fault,
        Some(GraftExecFault::ExecProtected {
            va: sj_arm.initial_sp
        })
    );
    assert_eq!(sj_arm.live_images_after, 0);

    // 5. Negative control: Foreign ISA refused pre-exec with 0 leaked pages!
    let foreign_err = zone
        .exec_static_elf64(
            &arm_elf,
            TargetIsa::X86_64,
            &["/bin/foreign"],
            &[],
            b"",
            64,
            &mut alloc,
        )
        .err()
        .expect("EM_AARCH64 on X86_64 must refuse");
    assert_eq!(foreign_err, GraftExecFault::Elf(ElfError::ForeignMachine));
    assert_eq!(zone.ledger.live_images, 0);
    assert_eq!(zone.ledger.live_staged_pages, 0);

    // 6. Negative control: Read-only zone refuses O_WRONLY | O_CREAT with -EACCES (-13)!
    let mut ro_zone = GraftZoneExec::try_new_confined_zone(Rights::READ, 50, 10_000, &mut alloc)
        .expect("create read-only zone");
    let ro_write_code: &[u8] = &[
        0xB8, 0x01, 0x01, 0x00, 0x00, // openat
        0x48, 0xC7, 0xC7, 0x9C, 0xFF, 0xFF, 0xFF, // AT_FDCWD
        0xBE, 0x00, 0x80, 0x40, 0x00, // "/pwn.txt"
        0xBA, 0x41, 0x00, 0x00, 0x00, // O_WRONLY | O_CREAT (0o101 = 0x41)
        0x0F, 0x05, 0x31, 0xFF, 0x48, 0x29, 0xC7, // sub rdi, rax (0 - (-13) == 13)
        0xB8, 0xE7, 0x00, 0x00, 0x00, 0x0F, 0x05,
    ];
    let mut ro_data = vec![0u8; 32];
    ro_data[0..9].copy_from_slice(b"/pwn.txt\0");
    let ro_elf = build_real_static_elf64(EM_X86_64, ro_write_code, &ro_data);
    let ro_rep = ro_zone
        .exec_static_elf64(
            &ro_elf,
            TargetIsa::X86_64,
            &["/bin/ro"],
            &[],
            b"",
            128,
            &mut alloc,
        )
        .expect("ro control executes and returns EACCES");
    assert_eq!(
        ro_rep.exit_code,
        Some(13),
        "read-only zone must refuse O_WRONLY|O_CREAT with -EACCES"
    );
    let _ = ro_zone.close(&mut alloc).expect("close ro zone");

    // 7. Cleanly close the main zone and verify Witness audit chain & budget refund!
    let closed_zones = zone.close(&mut alloc).expect("close main zone cleanly");
    assert_eq!(closed_zones.witness_log().len(), 3);
}

fn verify_track_i_rfc1035_dns_l2_resolver_and_controls() {
    use fos_nucleus_region::net_proto::{
        ARP_LEN, ArpPacket, DnsARecord, ETHERTYPE_ARP, EthHeader, L2LinkConfig, NetError,
        decode_dns_a_response, decode_udp_eth_frame, dns_l2_resolve_a, encode_arp,
        encode_dns_a_query, encode_eth, encode_udp_eth_frame,
    };

    let mut qbuf = [0u8; 300];
    let qlen = encode_dns_a_query(0x4242, b"api.frankenos.local.", &mut qbuf)
        .expect("encode valid DNS query");
    assert_eq!(&qbuf[0..2], &[0x42, 0x42]);
    assert_eq!(&qbuf[2..4], &[0x01, 0x00]); // RD=1
    assert_eq!(&qbuf[4..6], &[0x00, 0x01]); // QDCOUNT=1
    assert_eq!(qbuf[12], 3);
    assert_eq!(&qbuf[13..16], b"api");
    assert_eq!(qbuf[16], 9);
    assert_eq!(&qbuf[17..26], b"frankenos");
    assert_eq!(qbuf[26], 5);
    assert_eq!(&qbuf[27..32], b"local");
    assert_eq!(qbuf[32], 0);
    assert_eq!(&qbuf[33..37], &[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
    assert_eq!(qlen, 37);

    // Negative controls for encoder.
    assert_eq!(
        encode_dns_a_query(1, b"", &mut qbuf),
        Err(NetError::InvalidIpHeader)
    );
    assert_eq!(
        encode_dns_a_query(1, b"a..b", &mut qbuf),
        Err(NetError::InvalidIpHeader)
    );
    assert_eq!(
        encode_dns_a_query(1, b"bad host", &mut qbuf),
        Err(NetError::InvalidIpHeader)
    );
    let mut tiny = [0u8; 16];
    assert_eq!(
        encode_dns_a_query(1, b"a.b", &mut tiny),
        Err(NetError::BufferFull)
    );

    // Build a realistic DNS response with CNAME + compressed A record (0xC0 0x0C).
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x4242u16.to_be_bytes());
    resp.extend_from_slice(&0x8180u16.to_be_bytes()); // QR=1, RD=1, RA=1, RCODE=0
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT=1
    resp.extend_from_slice(&2u16.to_be_bytes()); // ANCOUNT=2 (CNAME + A)
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&0u16.to_be_bytes());
    resp.extend_from_slice(&qbuf[12..qlen]); // echoed question
    // Answer 1: CNAME (TYPE=5, CLASS=1, TTL=60, RDATA = compression ptr 0xC0 0x0C)
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 0x0C]);
    // Answer 2: A (TYPE=1, CLASS=1, TTL=300, IP=93.184.216.34)
    resp.extend_from_slice(&[0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 1, 44, 0, 4, 93, 184, 216, 34]);

    assert_eq!(
        decode_dns_a_response(&resp, 0x4242),
        Ok(DnsARecord {
            ip: [93, 184, 216, 34],
            ttl: 300,
        })
    );
    // Negative controls for decoder: wrong txid, NXDOMAIN, truncated.
    assert_eq!(
        decode_dns_a_response(&resp, 0x9999),
        Err(NetError::NoMatchingFlow)
    );
    let mut nxdomain = resp.clone();
    nxdomain[3] = 0x83; // RCODE=3 (NXDOMAIN)
    assert_eq!(
        decode_dns_a_response(&nxdomain, 0x4242),
        Err(NetError::NoMatchingFlow)
    );
    assert_eq!(
        decode_dns_a_response(&resp[..10], 0x4242),
        Err(NetError::TruncatedPacket)
    );

    // Full L2 ARP + IPv4/UDP DNS exchange through `dns_l2_resolve_a`.
    let local_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
    let gw_mac = [0x52, 0x55, 0x0a, 0x00, 0x02, 0x03];
    let local_ip = [10, 0, 2, 15];
    let dns_ip = [10, 0, 2, 3];
    let cfg = L2LinkConfig {
        local_mac,
        gateway_mac: gw_mac,
        local_ip,
        remote_ip: dns_ip,
        local_port: 49200,
        remote_port: 53,
        seed: 7,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut arp_sent = false;
    let mut arp_answered = false;
    let mut pending_reply: Option<Vec<u8>> = None;
    let mut step_budget = AllocBudget::unlimited();
    let rec = dns_l2_resolve_a(
        cfg,
        0x4242,
        b"api.frankenos.local",
        64,
        |tx, rx| {
            if let Some(frame) = tx {
                if frame.len() >= 14 && frame[12..14] == [0x08, 0x06] {
                    arp_answered = true;
                } else if let Ok((_eth, ip, sport, dport, payload)) = decode_udp_eth_frame(frame)
                    && ip.dst == dns_ip
                    && dport == 53
                {
                    assert_eq!(sport, 49200);
                    assert_eq!(&payload[0..2], &[0x42, 0x42]);
                    let mut reply = vec![0u8; 512];
                    let n = encode_udp_eth_frame(
                        gw_mac,
                        local_mac,
                        dns_ip,
                        local_ip,
                        1,
                        53,
                        sport,
                        &resp,
                        &mut reply,
                        &mut step_budget,
                    )?;
                    reply.truncate(n);
                    pending_reply = Some(reply);
                }
            }
            if !arp_sent {
                arp_sent = true;
                let mut ab = [0u8; ARP_LEN];
                let al = encode_arp(
                    ArpPacket {
                        oper: 1,
                        sha: gw_mac,
                        spa: dns_ip,
                        tha: [0; 6],
                        tpa: local_ip,
                    },
                    &mut ab,
                )?;
                let n = encode_eth(
                    EthHeader {
                        dst: [0xFF; 6],
                        src: gw_mac,
                        ethertype: ETHERTYPE_ARP,
                    },
                    &ab[..al],
                    rx,
                )?;
                return Ok(Some(n));
            }
            if arp_answered && let Some(reply) = pending_reply.take() {
                rx[..reply.len()].copy_from_slice(&reply);
                return Ok(Some(reply.len()));
            }
            Ok(None)
        },
        &mut alloc,
    )
    .expect("L2 DNS lookup resolves A record after answering ARP");
    assert!(arp_answered);
    assert_eq!(
        rec,
        DnsARecord {
            ip: [93, 184, 216, 34],
            ttl: 300,
        }
    );
}

/// The far end of one [`TcpStream`], on a wire that may lose frames. It hears
/// and answers only while the stream's device runs, and stops when told that
/// there is no room.
struct FarEnd {
    ep: fos_nucleus_region::net_proto::TcpEndpoint,
    link: fos_nucleus_region::net_proto::L2LinkConfig,
    /// The window it tells of.
    window: u16,
    /// What it sends once it has heard `after` bytes.
    script: Vec<u8>,
    after: usize,
    told: usize,
    /// Bytes in each segment it sends.
    chunk: usize,
    ends: bool,
    refuses: bool,
    silent: bool,
    /// One frame in this many is lost, in both directions. 0 loses none.
    loses: u32,
    chance: u32,
    room: u16,
    now_ms: u64,
    wire: std::collections::VecDeque<Vec<u8>>,
    /// The most bytes it was sent beyond the window it had told of.
    beyond: u32,
}

impl FarEnd {
    fn new(link: fos_nucleus_region::net_proto::L2LinkConfig) -> Self {
        Self {
            ep: fos_nucleus_region::net_proto::TcpEndpoint::new(
                7,
                link.remote_ip,
                link.remote_port,
                link.local_ip,
                link.local_port,
                true,
            ),
            link,
            window: 4096,
            script: Vec::new(),
            after: 0,
            told: 0,
            chunk: 128,
            ends: false,
            refuses: false,
            silent: false,
            loses: 0,
            chance: 1,
            room: 0,
            now_ms: 0,
            wire: std::collections::VecDeque::new(),
            beyond: 0,
        }
    }

    fn lost(&mut self) -> bool {
        self.chance = self.chance.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        self.loses != 0 && (self.chance >> 16).is_multiple_of(self.loses)
    }

    fn put(&mut self, mut hdr: fos_nucleus_region::net_proto::TcpHeader, payload: &[u8]) {
        hdr.window = self.window;
        let mut frame = vec![0u8; 1514];
        let n = fos_nucleus_region::net_proto::encode_tcp_eth_frame(
            self.link.gateway_mac,
            self.link.local_mac,
            self.link.remote_ip,
            self.link.local_ip,
            1,
            hdr,
            payload,
            &mut frame,
        )
        .expect("encode");
        frame.truncate(n);
        if !self.lost() {
            self.wire.push_back(frame);
        }
    }

    fn step(&mut self, tx: Option<&[u8]>, rx: &mut [u8], wait: bool) -> Option<usize> {
        use fos_nucleus_region::net_proto::{
            TCP_ACK, TCP_RST, TcpHeader, TcpSegment, TcpState, decode_tcp_eth_frame,
        };
        let budget = &mut AllocBudget::unlimited();
        if let Some(frame) = tx
            && !self.lost()
            && !self.silent
        {
            let (_, _, hdr, payload) = decode_tcp_eth_frame(frame).expect("a valid frame");
            if self.refuses {
                let reset = TcpHeader {
                    src_port: hdr.dst_port,
                    dst_port: hdr.src_port,
                    seq: 0,
                    ack: hdr.seq.wrapping_add(1),
                    flags: TCP_RST | TCP_ACK,
                    window: 0,
                };
                self.put(reset, &[]);
            } else {
                self.room = hdr.window;
                if self.ep.state != TcpState::Listen && !payload.is_empty() {
                    let end = hdr.seq.wrapping_add(payload.len() as u32);
                    let over = end.wrapping_sub(self.ep.rcv_nxt) as i32 - i32::from(self.window);
                    self.beyond = self.beyond.max(over.max(0) as u32);
                }
                // With no room it keeps nothing, and only says so.
                let full = self.window == 0 && !payload.is_empty();
                // What is from before what it expects gets an answer too (RFC 9293 §3.10.7.4).
                let old = (hdr.seq.wrapping_sub(self.ep.rcv_nxt) as i32) < 0
                    && self.ep.state == TcpState::Established;
                let mut buf = [0u8; 128];
                let len = if full { 0 } else { payload.len() };
                buf[..len].copy_from_slice(&payload[..len]);
                let segment = TcpSegment {
                    hdr,
                    len,
                    payload: buf,
                };
                if (hdr.flags & TCP_ACK) != 0
                    && hdr.ack != self.ep.snd_una
                    && hdr.ack.wrapping_sub(self.ep.snd_una)
                        <= self.ep.snd_nxt.wrapping_sub(self.ep.snd_una)
                {
                    self.ep.rto_ms = 200;
                }
                let answer = self.ep.on_segment(&segment, self.now_ms, budget).unwrap();
                if let Some(answer) = answer {
                    self.put(answer.hdr, answer.payload_slice());
                } else if full || old {
                    let hdr = TcpHeader {
                        src_port: self.link.remote_port,
                        dst_port: self.link.local_port,
                        seq: self.ep.snd_nxt,
                        ack: self.ep.rcv_nxt,
                        flags: TCP_ACK,
                        window: 0,
                    };
                    self.put(hdr, &[]);
                }
            }
        }
        if wait && self.wire.is_empty() {
            self.now_ms += 50;
            if let Some(again) = self.ep.on_timer(self.now_ms, budget).unwrap() {
                self.put(again.hdr, again.payload_slice());
            }
        }
        // Its own bytes, as far as the stream has room.
        if self.ep.state == TcpState::Established && self.ep.delivered_bytes().len() >= self.after {
            let under_way = self.ep.snd_nxt.wrapping_sub(self.ep.snd_una) as usize;
            let left = self.script.len() - self.told;
            let free = usize::from(self.room)
                .saturating_sub(under_way)
                .min(self.ep.cwnd_available());
            let n = self.chunk.min(left).min(free);
            if n > 0 {
                let bytes = self.script[self.told..self.told + n].to_vec();
                self.told += n;
                let segment = self.ep.send_data(&bytes, self.now_ms, budget).unwrap();
                self.put(segment.hdr, segment.payload_slice());
            } else if left == 0 && self.ends && self.room > 0 {
                self.ends = false;
                let segment = self.ep.close(self.now_ms, budget).unwrap();
                self.put(segment.hdr, segment.payload_slice());
            }
        }
        let frame = self.wire.pop_front()?;
        rx[..frame.len()].copy_from_slice(&frame);
        Some(frame.len())
    }
}

/// A connection that lasts across calls (`fos-75pq`): nothing is lost,
/// repeated or reordered by lossy wires, small windows or a device that is
/// off between calls, and every way to fail is told apart.
#[test]
fn fos_75pq_tcp_stream_survives_loss_windows_and_calls() {
    use fos_nucleus_region::net_proto::{
        L2LinkConfig, NetError, STREAM_WINDOW, StreamCall, StreamError, TCP_ACK, TCP_RST,
        TcpHeader, TcpState, TcpStream,
    };
    let link = L2LinkConfig {
        local_mac: [2, 0, 0, 0, 0, 1],
        gateway_mac: [2, 0, 0, 0, 0, 2],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49_200,
        remote_port: 80,
        seed: 11,
    };
    let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i * 31 + i / 251) as u8).collect() };
    fn run(
        stream: &mut TcpStream,
        far: &mut FarEnd,
        call: StreamCall<'_>,
    ) -> Result<usize, StreamError> {
        stream.run(
            call,
            1_200,
            |tx, rx, wait| Ok(far.step(tx, rx, wait)),
            &mut AllocBudget::unlimited(),
        )
    }
    /// Read to the end, at most `piece` bytes at once.
    fn read_all(stream: &mut TcpStream, far: &mut FarEnd, piece: usize) -> Vec<u8> {
        let mut all = Vec::new();
        loop {
            if stream.ready().is_empty() {
                if stream.at_end() {
                    return all;
                }
                let heard = run(stream, far, StreamCall::Receive);
                assert_eq!(heard, Ok(0), "{} after {}", far.loses, all.len());
            }
            assert!(stream.ready().len() <= STREAM_WINDOW);
            let n = stream.ready().len().min(piece);
            all.extend_from_slice(&stream.ready()[..n]);
            stream.consume(n);
        }
    }

    // Two exchanges, then each end finishes, over wires that lose frames.
    for loses in [0, 4, 5, 7, 11, 20] {
        let question = pattern(3_000);
        let mut far = FarEnd::new(link);
        far.loses = loses;
        far.script = pattern(40_000);
        far.after = question.len();
        far.chunk = 97;
        far.ends = true;
        let mut stream = TcpStream::new(link);
        assert!(!stream.at_end());
        assert_eq!(
            run(&mut stream, &mut far, StreamCall::Connect),
            Ok(0),
            "{loses}"
        );
        for part in question.chunks(1_100) {
            assert_eq!(
                run(&mut stream, &mut far, StreamCall::Send(part)),
                Ok(part.len()),
                "{loses}"
            );
        }
        assert_eq!(far.ep.delivered_bytes(), &question[..], "{loses}");
        assert_eq!(
            read_all(&mut stream, &mut far, 1_000),
            pattern(40_000),
            "{loses}"
        );
        // The peer has finished, and can still be sent to.
        assert_eq!(run(&mut stream, &mut far, StreamCall::Send(b"late")), Ok(4));
        assert_eq!(run(&mut stream, &mut far, StreamCall::Finish), Ok(0));
        assert_eq!(&far.ep.delivered_bytes()[question.len()..], b"late");
        assert_eq!(far.ep.state, TcpState::Closed, "{loses}");
        assert_eq!(far.beyond, 0);
    }

    // This end finishes first, and still hears the answer.
    let mut far = FarEnd::new(link);
    far.script = b"the answer".to_vec();
    far.after = 4;
    far.ends = true;
    let mut stream = TcpStream::new(link);
    assert_eq!(run(&mut stream, &mut far, StreamCall::Connect), Ok(0));
    assert_eq!(run(&mut stream, &mut far, StreamCall::Send(b"ask?")), Ok(4));
    let before = stream.ready().len();
    assert_eq!(run(&mut stream, &mut far, StreamCall::Finish), Ok(0));
    assert!(far.ep.state != TcpState::Established, "{before}");
    far.ep.state = TcpState::Established;
    assert_eq!(read_all(&mut stream, &mut far, 3), b"the answer");

    // A window that is small, then closed, then open again. At most the one
    // byte that asks goes beyond it.
    let mut far = FarEnd::new(link);
    far.window = 300;
    let mut stream = TcpStream::new(link);
    assert_eq!(run(&mut stream, &mut far, StreamCall::Connect), Ok(0));
    let first = pattern(2_000);
    assert_eq!(
        run(&mut stream, &mut far, StreamCall::Send(&first)),
        Ok(2_000)
    );
    assert_eq!(far.beyond, 0);
    far.window = 0;
    // It hears of the closed window with the first answer.
    let closed = stream.run(
        StreamCall::Send(&first),
        40,
        |tx, rx, wait| Ok(far.step(tx, rx, wait)),
        &mut AllocBudget::unlimited(),
    );
    let Ok(taken) = closed else {
        panic!("{closed:?}")
    };
    assert!(taken < 2_000, "{taken}");
    far.window = 1_000;
    assert_eq!(
        run(&mut stream, &mut far, StreamCall::Send(&first[taken..])),
        Ok(2_000 - taken)
    );
    let heard = far.ep.delivered_bytes();
    assert_eq!((&heard[..2_000], &heard[2_000..]), (&first[..], &first[..]));

    // Once this end abandons a connection no call touches the wire any more, whatever waits
    // there, and what had come can still be read.
    let mut far = FarEnd::new(link);
    far.script = b"said before".to_vec();
    let mut stream = TcpStream::new(link);
    assert_eq!(run(&mut stream, &mut far, StreamCall::Connect), Ok(0));
    assert_eq!(run(&mut stream, &mut far, StreamCall::Receive), Ok(0));
    stream.abandon();
    for call in [
        StreamCall::Receive,
        StreamCall::Send(b"more"),
        StreamCall::Finish,
    ] {
        let mut touched = false;
        let done = stream.run(
            call,
            40,
            |_, _, _| {
                touched = true;
                Ok(None)
            },
            &mut AllocBudget::unlimited(),
        );
        assert_eq!((done, touched), (Err(StreamError::Reset), false));
    }
    assert!(stream.at_end() && stream.was_reset());
    assert_eq!(stream.ready(), b"said before");
    assert_eq!(far.ep.state, TcpState::Established);

    // Nobody there, and nothing to hear.
    let mut far = FarEnd::new(link);
    far.refuses = true;
    let mut stream = TcpStream::new(link);
    let refused = run(&mut stream, &mut far, StreamCall::Connect);
    assert_eq!(refused, Err(StreamError::Refused));
    let mut far = FarEnd::new(link);
    far.silent = true;
    let mut stream = TcpStream::new(link);
    let silent = run(&mut stream, &mut far, StreamCall::Connect);
    assert_eq!(silent, Err(StreamError::TimedOut));
    let mut far = FarEnd::new(link);
    let mut stream = TcpStream::new(link);
    assert_eq!(
        run(&mut stream, &mut far, StreamCall::Receive),
        Err(StreamError::Net(NetError::InvalidTcpState))
    );
    assert_eq!(run(&mut stream, &mut far, StreamCall::Connect), Ok(0));
    let quiet = run(&mut stream, &mut far, StreamCall::Receive);
    assert_eq!(quiet, Err(StreamError::TimedOut));

    // A reset from outside the window changes nothing. One from the peer ends
    // the connection for good, after what had come before it.
    let reset = |far: &FarEnd, seq: u32| TcpHeader {
        src_port: link.remote_port,
        dst_port: link.local_port,
        seq,
        ack: far.ep.rcv_nxt,
        flags: TCP_RST | TCP_ACK,
        window: 0,
    };
    let forged = reset(&far, far.ep.snd_nxt.wrapping_sub(1));
    far.put(forged, &[]);
    assert_eq!(run(&mut stream, &mut far, StreamCall::Send(b"on")), Ok(2));
    far.script = b"last words".to_vec();
    assert_eq!(run(&mut stream, &mut far, StreamCall::Receive), Ok(0));
    let genuine = reset(&far, far.ep.snd_nxt);
    far.put(genuine, &[]);
    assert_eq!(
        run(&mut stream, &mut far, StreamCall::Send(b"anyone?")),
        Err(StreamError::Reset)
    );
    assert!(stream.at_end() && stream.was_reset());
    assert_eq!(stream.ready(), b"last words");
    stream.consume(usize::MAX);
    assert_eq!(
        run(&mut stream, &mut far, StreamCall::Receive),
        Err(StreamError::Reset)
    );
}

/// A program waits for a silent peer in turns of one step, so that others run
/// between two of them (`fos-zqnn7`). A call that is made again goes on: no
/// second handshake, no byte twice and none lost, and what the wire loses is
/// sent again.
#[test]
fn fos_zqnn7_a_call_goes_on_where_its_last_turn_ended() {
    use fos_nucleus_region::net_proto::{
        L2LinkConfig, NetError, STREAM_WINDOW, StreamCall, StreamError, TCP_SYN, TcpState,
        TcpStream, decode_tcp_eth_frame,
    };
    let link = L2LinkConfig {
        local_mac: [2, 0, 0, 0, 0, 1],
        gateway_mac: [2, 0, 0, 0, 0, 2],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49_200,
        remote_port: 80,
        seed: 11,
    };
    let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i * 31 + i / 251) as u8).collect() };
    fn turn(
        stream: &mut TcpStream,
        far: &mut FarEnd,
        call: StreamCall<'_>,
    ) -> Result<usize, StreamError> {
        stream.run(
            call,
            1,
            |tx, rx, wait| Ok(far.step(tx, rx, wait)),
            &mut AllocBudget::unlimited(),
        )
    }
    /// Make `call` again until it is done, and return its turns.
    fn turns(stream: &mut TcpStream, far: &mut FarEnd, call: StreamCall<'_>) -> usize {
        for turns in 1..5_000 {
            match turn(stream, far, call) {
                Ok(_) => return turns,
                Err(error) => assert_eq!(error, StreamError::TimedOut, "{call:?} {turns}"),
            }
        }
        panic!(
            "{call:?} is never done, with one frame in {} lost",
            far.loses
        );
    }
    /// The bytes of `data` that went out in at most `most` turns of one write.
    fn write(stream: &mut TcpStream, far: &mut FarEnd, data: &[u8], most: usize) -> usize {
        let mut sent = 0;
        for _ in 0..most {
            if sent == data.len() && !stream.unacknowledged() {
                break;
            }
            match turn(stream, far, StreamCall::Send(&data[sent..])) {
                Ok(more) => sent += more,
                Err(error) => assert_eq!(error, StreamError::TimedOut),
            }
        }
        sent
    }

    for loses in [0, 4, 5, 7, 11, 20] {
        let question = pattern(3_000);
        let mut far = FarEnd::new(link);
        far.loses = loses;
        far.script = pattern(40_000);
        far.after = question.len();
        far.chunk = 97;
        far.ends = true;
        let mut stream = TcpStream::new(link);
        turns(&mut stream, &mut far, StreamCall::Connect);
        for part in question.chunks(1_100) {
            let sent = write(&mut stream, &mut far, part, 5_000);
            assert_eq!((sent, stream.unacknowledged()), (part.len(), false));
        }
        assert_eq!(far.ep.delivered_bytes(), &question[..], "{loses}");
        let mut answer = Vec::new();
        while !(stream.at_end() && stream.ready().is_empty()) {
            if stream.ready().is_empty() {
                turns(&mut stream, &mut far, StreamCall::Receive);
            }
            assert!(stream.ready().len() <= STREAM_WINDOW);
            answer.extend_from_slice(stream.ready());
            stream.consume(usize::MAX);
        }
        assert!(answer == pattern(40_000), "{loses} after {}", answer.len());
        turns(&mut stream, &mut far, StreamCall::Finish);
        assert_eq!(far.ep.state, TcpState::Closed, "{loses}");
        assert_eq!(far.beyond, 0);
    }

    // Nobody answers the handshake. It is asked for again now and then, always the same one, and
    // the stream says how long the peer has been silent.
    let mut far = FarEnd::new(link);
    let mut asked = Vec::new();
    let mut stream = TcpStream::new(link);
    for turn in 1..=1_200 {
        let silent = stream.run(
            StreamCall::Connect,
            1,
            |tx, _, _| {
                asked.extend(tx.map(|frame| {
                    let (_, _, hdr, _) = decode_tcp_eth_frame(frame).unwrap();
                    (hdr.flags, hdr.seq)
                }));
                Ok(None)
            },
            &mut AllocBudget::unlimited(),
        );
        assert_eq!(silent, Err(StreamError::TimedOut));
        assert_eq!((stream.quiet(), stream.opening()), (turn, true));
    }
    assert!((5..20).contains(&asked.len()), "{asked:?}");
    assert!(asked.iter().all(|one| *one == (TCP_SYN, asked[0].1)));
    // Until it is there, no other call can use it.
    for call in [
        StreamCall::Receive,
        StreamCall::Send(b"x"),
        StreamCall::Room,
    ] {
        let early = turn(&mut stream, &mut far, call);
        assert_eq!(early, Err(StreamError::Net(NetError::InvalidTcpState)));
    }
    assert!(!stream.takes_more());
    turns(&mut stream, &mut far, StreamCall::Connect);
    assert_eq!((stream.quiet(), stream.opening()), (0, false));
    assert_eq!(far.ep.state, TcpState::Established);
    let again = turn(&mut stream, &mut far, StreamCall::Connect);
    assert_eq!(again, Err(StreamError::Net(NetError::InvalidTcpState)));

    // A write that a signal cuts while the peer hears nothing. What it says it sent arrives once,
    // and so does what a later write sends.
    let all = pattern(9_000);
    far.silent = true;
    let cut = write(&mut stream, &mut far, &all, 9);
    assert!(
        0 < cut && cut < all.len() && stream.unacknowledged(),
        "{cut}"
    );
    assert!(stream.quiet() > 0);
    far.silent = false;
    assert_eq!(
        write(&mut stream, &mut far, &all[cut..], 5_000),
        all.len() - cut
    );
    assert!(far.ep.delivered_bytes() == &all[..]);
    // The rest of a cut write also goes out while the program only waits for an answer.
    far.silent = true;
    let cut = write(&mut stream, &mut far, &all, 9);
    far.silent = false;
    far.script = b"heard".to_vec();
    far.after = all.len() + cut;
    turns(&mut stream, &mut far, StreamCall::Receive);
    assert_eq!(stream.ready(), b"heard");
    assert!(far.ep.delivered_bytes()[all.len()..] == all[..cut]);

    // A peer that has no room, but answers, is not silent. When it has room again, and what says
    // so is lost, the stream asks.
    let mut far = FarEnd::new(link);
    let mut stream = TcpStream::new(link);
    turns(&mut stream, &mut far, StreamCall::Connect);
    assert!(stream.takes_more());
    assert_eq!(turns(&mut stream, &mut far, StreamCall::Room), 1);
    far.window = 0;
    let sent = write(&mut stream, &mut far, &all, 400);
    assert!(sent < all.len() && !stream.takes_more());
    assert!(stream.quiet() < 100, "{}", stream.quiet());
    for _ in 0..40 {
        let full = turn(&mut stream, &mut far, StreamCall::Room);
        assert_eq!(full, Err(StreamError::TimedOut));
    }
    far.window = 4_096;
    let asked = turns(&mut stream, &mut far, StreamCall::Room);
    assert!(asked < 100 && stream.takes_more(), "{asked}");
    write(&mut stream, &mut far, &all[sent..], 5_000);
    assert!(far.ep.delivered_bytes() == &all[..]);

    // The same when the peer has acknowledged all it was sent, so that nothing is due again. Only a
    // question brings its answer: a segment from before, or the next byte for a write.
    for writes in [false, true] {
        let mut far = FarEnd::new(link);
        let mut stream = TcpStream::new(link);
        turns(&mut stream, &mut far, StreamCall::Connect);
        assert_eq!(write(&mut stream, &mut far, b"a", 50), 1);
        // It has room no more, and says so with its next byte.
        (far.window, far.script) = (0, b"x".to_vec());
        turns(&mut stream, &mut far, StreamCall::Receive);
        assert!(!stream.unacknowledged() && !stream.takes_more());
        far.window = 4_096;
        if writes {
            assert_eq!(write(&mut stream, &mut far, b"bcd", 40), 3);
            assert_eq!(far.ep.delivered_bytes(), b"abcd");
        } else {
            let asked = turns(&mut stream, &mut far, StreamCall::Room);
            assert!(asked < 40 && stream.takes_more(), "{asked}");
        }
    }

    // A peer that has nothing to say is not silent, however long a read waits for it.
    let mut far = FarEnd::new(link);
    let mut stream = TcpStream::new(link);
    turns(&mut stream, &mut far, StreamCall::Connect);
    for _ in 0..2_000 {
        let nothing = turn(&mut stream, &mut far, StreamCall::Receive);
        assert_eq!(nothing, Err(StreamError::TimedOut));
    }
    assert_eq!(stream.quiet(), 0);
}

/// A peer can keep a call busy, but not for ever, and a handshake that it never completes runs out
/// of time whatever it sends (`fos-zqnn7`). What went out counts, whatever fails after that.
#[test]
fn fos_zqnn7_no_peer_keeps_a_call_for_ever() {
    use fos_nucleus_region::net_proto::{
        L2LinkConfig, NetError, StreamCall, StreamError, TCP_ACK, TCP_FIN, TCP_PSH, TCP_RST,
        TCP_SYN, TcpHeader, TcpState, TcpStream, decode_tcp_eth_frame, encode_tcp_eth_frame,
        tcp_listen,
    };
    let link = L2LinkConfig {
        local_mac: [2, 0, 0, 0, 0, 1],
        gateway_mac: [2, 0, 0, 0, 0, 2],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49_200,
        remote_port: 80,
        seed: 11,
    };
    let own = (link.local_mac, link.local_ip);
    /// The longest that a call takes here, with all it sends.
    const LONG: usize = 200;
    let budget = &mut AllocBudget::unlimited();
    // A frame of the peer.
    let says = |(seq, ack): (u32, u32), flags: u8, window: u16, data: &[u8], rx: &mut [u8]| {
        let hdr = TcpHeader {
            src_port: link.remote_port,
            dst_port: link.local_port,
            seq,
            ack,
            flags,
            window,
        };
        let macs = (link.gateway_mac, link.local_mac);
        let ips = (link.remote_ip, link.local_ip);
        Some(encode_tcp_eth_frame(macs.0, macs.1, ips.0, ips.1, 1, hdr, data, rx).expect("encode"))
    };
    // An open connection to a peer with so much room, and the next numbers of both.
    let open = |window: u16| {
        let (mut stream, mut first) = (TcpStream::new(link), 0);
        let budget = &mut AllocBudget::unlimited();
        let answers = |tx: Option<&[u8]>, rx: &mut [u8], _: bool| {
            let hdr = tx.map(|frame| decode_tcp_eth_frame(frame).expect("a valid frame").2);
            Ok(hdr.filter(|hdr| hdr.flags == TCP_SYN).and_then(|hdr| {
                first = hdr.seq.wrapping_add(1);
                says((1_000, first), TCP_SYN | TCP_ACK, window, &[], rx)
            }))
        };
        assert_eq!(stream.run(StreamCall::Connect, 5, answers, budget), Ok(0));
        (stream, 1_001u32, first)
    };

    // One that opens its window, and closes it with the next segment. An old segment opens nothing.
    for (old, sent) in [(0, Ok(5)), (1, Err(StreamError::TimedOut))] {
        let (mut stream, seq, ack) = open(0);
        let mut steps = 0;
        let done = stream.run(
            StreamCall::Send(b"hello"),
            1,
            |_, rx, _| {
                steps += 1;
                assert!(steps < LONG, "it never ends");
                let (before, window) = [(0, 0), (old, 500)][steps % 2];
                Ok(says((seq - before, ack), TCP_ACK, window, &[], rx))
            },
            budget,
        );
        assert_eq!(done, sent, "{old} numbers before the next one");
    }

    // One that says a byte in each step: the read has something, and ends.
    let (mut stream, seq, ack) = open(500);
    let mut steps = 0;
    let done = stream.run(
        StreamCall::Receive,
        1,
        |_, rx, _| {
            steps += 1;
            assert!(steps < LONG, "it never ends");
            let next = seq + steps as u32 - 1;
            Ok(says((next, ack), TCP_ACK | TCP_PSH, 500, b"x", rx))
        },
        budget,
    );
    assert_eq!(done, Ok(0));
    assert!(stream.ready().len() > 1);

    // One that says something and resets the connection: the read has that, and the next one hears
    // of the reset.
    let (mut stream, seq, ack) = open(500);
    let last = [
        (seq, TCP_ACK | TCP_PSH, &b"bye"[..]),
        (seq + 3, TCP_RST | TCP_ACK, b""),
    ];
    let mut last = last.into_iter();
    let mut both = |_: Option<&[u8]>, rx: &mut [u8], _| {
        let next = last.next();
        Ok(next.and_then(|(seq, flags, data)| says((seq, ack), flags, 500, data, rx)))
    };
    let done = stream.run(StreamCall::Receive, 3, &mut both, budget);
    assert_eq!((done, stream.ready()), (Ok(0), &b"bye"[..]));
    let done = stream.run(StreamCall::Receive, 3, &mut both, budget);
    assert_eq!(done, Err(StreamError::Reset));

    // One that acknowledges a byte now and then while the connection is to be closed.
    let (mut stream, seq, ack) = open(5_000);
    let sent = stream.run(StreamCall::Send(&[7; 1_000]), 1, |_, _, _| Ok(None), budget);
    assert_eq!(sent, Ok(1_000));
    let mut steps = 0;
    let done = stream.run(
        StreamCall::Finish,
        60,
        |_, rx, _| {
            steps += 1;
            assert!(steps < LONG, "it never ends");
            if steps % 50 != 0 {
                return Ok(None);
            }
            let some = steps as u32 / 50;
            Ok(says((seq, ack + some), TCP_ACK, 5_000, &[], rx))
        },
        budget,
    );
    assert_eq!(done, Err(StreamError::TimedOut));

    // One that says a byte in each step while the end is due, whether somebody still reads or not.
    // It hears of the end, after all that it has said by then. If nobody reads, the next byte is
    // refused and not acknowledged.
    for hears in [true, false] {
        let (mut stream, seq, ack) = open(5_000);
        if !hears {
            stream.hear_no_more();
        }
        let (mut steps, mut ends) = (0, Vec::new());
        let talks = |tx: Option<&[u8]>, rx: &mut [u8], _| {
            let hdr = tx.map(|frame| decode_tcp_eth_frame(frame).expect("a valid frame").2);
            let last = hdr.filter(|hdr| hdr.flags & (TCP_FIN | TCP_RST) != 0);
            ends.extend(last.map(|hdr| (hdr.flags & !TCP_ACK, hdr.ack == seq + steps)));
            steps += 1;
            assert!(steps < LONG as u32, "it never ends");
            Ok(says(
                (seq + steps - 1, ack),
                TCP_ACK | TCP_PSH,
                5_000,
                b"x",
                rx,
            ))
        };
        let done = stream.run(StreamCall::Finish, 1, talks, budget);
        let (error, all) = if hears {
            (StreamError::TimedOut, &[(TCP_FIN, true)][..])
        } else {
            (StreamError::Reset, &[(TCP_FIN, true), (TCP_RST, false)][..])
        };
        assert_eq!((done, &ends[..]), (Err(error), all), "{hears}");
    }

    // One that asks for a connection again and again, and does not take the answer, and one that
    // is asked and answers with something else.
    let hello = |rx: &mut [u8]| says((70, 0), TCP_SYN, 500, &[], rx);
    let caller = || {
        let budget = &mut AllocBudget::unlimited();
        let asks = |_: Option<&[u8]>, rx: &mut [u8], _| Ok(hello(rx));
        let came = tcp_listen(own, link.local_port, 9, 1, asks, budget);
        came.expect("the card works").expect("it asks")
    };
    for called in [true, false] {
        let mut stream = if called {
            caller()
        } else {
            TcpStream::new(link)
        };
        for turn in 1..=1_200u32 {
            let other = |_: Option<&[u8]>, rx: &mut [u8], _| {
                Ok(match called {
                    _ if !turn.is_multiple_of(10) => None,
                    true => hello(rx),
                    false => says((5, 5), TCP_ACK, 500, &[], rx),
                })
            };
            let done = stream.run(StreamCall::Connect, 1, other, budget);
            assert_eq!(done, Err(StreamError::TimedOut), "{called} {turn}");
            let found = (stream.quiet(), stream.opening());
            assert_eq!(found, (turn, true), "{called}");
        }
    }

    // Who is given up in the handshake gets a reset that it takes for one, if it has asked. One
    // that was asked is told nothing.
    let told = |stream: &mut TcpStream| {
        let mut frames = Vec::new();
        let hears = |tx: Option<&[u8]>, _: &mut [u8], _| {
            frames.extend(tx.map(|frame| decode_tcp_eth_frame(frame).expect("a valid frame").2));
            Ok(None)
        };
        let budget = &mut AllocBudget::unlimited();
        let done = stream.run(StreamCall::Reset, 1, hears, budget);
        (done, frames)
    };
    let never = StreamError::Net(NetError::InvalidTcpState);
    let mut stream = TcpStream::new(link);
    assert_eq!(told(&mut stream), (Err(never), Vec::new()));
    let silent = Err(StreamError::TimedOut);
    let nobody = |_: Option<&[u8]>, _: &mut [u8], _| Ok(None);
    assert_eq!(stream.run(StreamCall::Connect, 1, nobody, budget), silent);
    assert_eq!(told(&mut stream), (Ok(0), Vec::new()));
    assert!(stream.was_reset());
    let (mut stream, mut answer) = (caller(), None);
    let hears = |tx: Option<&[u8]>, _: &mut [u8], _| {
        answer = tx.map(|frame| decode_tcp_eth_frame(frame).expect("a valid frame").2);
        Ok(None)
    };
    assert_eq!(stream.run(StreamCall::Connect, 1, hears, budget), silent);
    let (done, frames) = told(&mut stream);
    let answer = answer.expect("it was answered");
    assert_eq!((done, frames.len()), (Ok(0), 1));
    let place = (answer.seq.wrapping_add(1), 71, TCP_RST | TCP_ACK);
    assert_eq!((frames[0].seq, frames[0].ack, frames[0].flags), place);
    assert!(stream.was_reset());

    // The card fails in one step of a write. The bytes from before are not said to be lost, so the
    // peer has each byte once after the rest is written.
    let all: Vec<u8> = (0..1_000).map(|at| (at % 251) as u8).collect();
    let mut kept = 0;
    for fails in 1..=20 {
        let (mut far, mut stream) = (FarEnd::new(link), TcpStream::new(link));
        let answers = |tx: Option<&[u8]>, rx: &mut [u8], wait| Ok(far.step(tx, rx, wait));
        assert_eq!(stream.run(StreamCall::Connect, 5, answers, budget), Ok(0));
        assert_eq!(far.ep.state, TcpState::Established);
        let (mut sent, mut steps) = (0, 0);
        for _ in 0..200 {
            let before = steps;
            let step = |tx: Option<&[u8]>, rx: &mut [u8], wait| {
                steps += 1;
                if steps == fails {
                    return Err(NetError::InvalidTcpState);
                }
                Ok(far.step(tx, rx, wait))
            };
            match stream.run(StreamCall::Send(&all[sent..]), 5, step, budget) {
                Ok(more) => {
                    sent += more;
                    kept += usize::from(more > 0 && before < fails && steps == fails);
                }
                Err(error) => assert!([never, StreamError::TimedOut].contains(&error)),
            }
        }
        assert!(steps > fails && !stream.unacknowledged(), "{fails}");
        assert!(far.ep.delivered_bytes() == &all[..], "{fails}");
    }
    // Eight segments go out, and any of the steps after the first of them can fail.
    assert!(kept >= 8, "{kept}");
}

/// Whoever asks for a connection gets one end of an ordinary stream
/// (`fos-zqnn7`). Nobody has an answer before the listener wants to give it.
#[test]
fn fos_zqnn7_two_streams_find_each_other_through_a_listener() {
    use fos_nucleus_region::net_proto::{
        ARP_LEN, ArpPacket, ETHERTYPE_ARP, EthHeader, L2LinkConfig, StreamCall, StreamError,
        TCP_ACK, TCP_RST, TCP_SYN, TcpHeader, TcpStream, decode_arp, decode_eth,
        decode_tcp_eth_frame, encode_arp, encode_eth, encode_tcp_eth_frame, tcp_listen,
    };
    use std::collections::VecDeque;
    let link = L2LinkConfig {
        local_mac: [2, 0, 0, 0, 0, 1],
        gateway_mac: [2, 0, 0, 0, 0, 2],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49_200,
        remote_port: 80,
        seed: 11,
    };
    let own = (link.gateway_mac, link.remote_ip);
    let pattern = |len: usize| -> Vec<u8> { (0..len).map(|i| (i * 31 + i / 251) as u8).collect() };
    /// One direction of a wire that loses one frame in `loses`.
    #[derive(Default)]
    struct Way {
        frames: VecDeque<Vec<u8>>,
        loses: u32,
        chance: u32,
    }
    impl Way {
        fn put(&mut self, frame: Option<&[u8]>) {
            let Some(frame) = frame else { return };
            self.chance = self.chance.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            if self.loses == 0 || !(self.chance >> 16).is_multiple_of(self.loses) {
                self.frames.push_back(frame.to_vec());
            }
        }
        fn take(&mut self, into: &mut [u8]) -> Option<usize> {
            let frame = self.frames.pop_front()?;
            into[..frame.len()].copy_from_slice(&frame);
            Some(frame.len())
        }
    }
    fn turn(
        stream: &mut TcpStream,
        (out, back): (&mut Way, &mut Way),
        call: StreamCall<'_>,
    ) -> Result<usize, StreamError> {
        let wire = |tx: Option<&[u8]>, rx: &mut [u8], _| {
            out.put(tx);
            Ok(back.take(rx))
        };
        stream.run(call, 1, wire, &mut AllocBudget::unlimited())
    }
    /// One turn of a program that has `rest` to send and then listens. Returns what went out.
    fn exchange(stream: &mut TcpStream, wire: (&mut Way, &mut Way), rest: &[u8]) -> usize {
        if !rest.is_empty() || stream.unacknowledged() {
            turn(stream, wire, StreamCall::Send(rest)).unwrap_or(0)
        } else {
            turn(stream, wire, StreamCall::Receive).unwrap_or(0)
        }
    }
    /// One turn of a program that has no more to say, and then listens.
    fn finish(stream: &mut TcpStream, wire: (&mut Way, &mut Way), over: &mut bool) {
        if *over {
            turn(stream, wire, StreamCall::Receive).unwrap_or(0);
        } else {
            *over = turn(stream, wire, StreamCall::Finish).is_ok();
        }
    }
    fn listen(
        own: ([u8; 6], [u8; 4]),
        (out, back): (&mut Way, &mut Way),
        patience: u32,
    ) -> Option<TcpStream> {
        let wire = |tx: Option<&[u8]>, rx: &mut [u8], _| {
            out.put(tx);
            Ok(back.take(rx))
        };
        tcp_listen(own, 80, 5, patience, wire, &mut AllocBudget::unlimited()).unwrap()
    }

    for loses in [0, 4, 7, 20] {
        let way = |chance| Way {
            loses,
            chance,
            ..Way::default()
        };
        let (mut up, mut down) = (way(1), way(2));
        let mut client = TcpStream::new(link);
        let mut server = None;
        let mut connected = false;
        for _ in 0..5_000 {
            if !connected {
                connected = turn(&mut client, (&mut up, &mut down), StreamCall::Connect).is_ok();
            }
            match &mut server {
                None => server = listen(own, (&mut down, &mut up), 1),
                Some(server) if server.opening() => {
                    let _ = turn(server, (&mut down, &mut up), StreamCall::Connect);
                }
                Some(_) if connected => break,
                // What the client says last completes it. If that is lost, it is asked for again.
                Some(_) => {}
            }
            if connected && server.as_ref().is_some_and(TcpStream::opening) {
                let _ = turn(&mut client, (&mut up, &mut down), StreamCall::Receive);
            }
        }
        let mut server = server.expect("somebody asked");
        assert!(
            connected && !server.opening() && !client.opening(),
            "{loses}"
        );
        let there = server.link();
        assert_eq!(
            (
                there.local_ip,
                there.local_port,
                there.remote_ip,
                there.remote_port
            ),
            (link.remote_ip, 80, link.local_ip, 49_200)
        );
        // Each end sends and hears the other out, in turns.
        let (question, answer) = (pattern(5_000), pattern(7_001));
        let (mut asked, mut told) = (0, 0);
        let (mut at_server, mut at_client) = (Vec::new(), Vec::new());
        for _ in 0..20_000 {
            if at_server.len() == question.len() && at_client.len() == answer.len() {
                break;
            }
            asked += exchange(&mut client, (&mut up, &mut down), &question[asked..]);
            at_client.extend_from_slice(client.ready());
            client.consume(usize::MAX);
            told += exchange(&mut server, (&mut down, &mut up), &answer[told..]);
            at_server.extend_from_slice(server.ready());
            server.consume(usize::MAX);
        }
        assert!(at_server == question && at_client == answer, "{loses}");
        // Each says that nothing follows, and hears the other say it.
        let mut over = [false; 2];
        for _ in 0..5_000 {
            if over == [true; 2] && client.at_end() && server.at_end() {
                break;
            }
            finish(&mut client, (&mut up, &mut down), &mut over[0]);
            finish(&mut server, (&mut down, &mut up), &mut over[1]);
        }
        assert_eq!(over, [true; 2], "{loses}");
        for stream in [&client, &server] {
            assert!(stream.ended() && !stream.was_reset() && stream.ready().is_empty());
        }
    }

    // Who hears no more still takes what comes until it has finished. What comes after that has
    // nobody to go to, and the peer hears so.
    let meet = || {
        let (mut up, mut down) = (Way::default(), Way::default());
        let mut client = TcpStream::new(link);
        let asked = turn(&mut client, (&mut up, &mut down), StreamCall::Connect);
        let mut server = listen(own, (&mut down, &mut up), 1).expect("a peer");
        let answered = turn(&mut server, (&mut down, &mut up), StreamCall::Connect);
        assert_eq!(
            (asked, answered),
            (Err(StreamError::TimedOut), Err(StreamError::TimedOut))
        );
        assert_eq!(
            turn(&mut client, (&mut up, &mut down), StreamCall::Connect),
            Ok(0)
        );
        assert_eq!(
            turn(&mut server, (&mut down, &mut up), StreamCall::Connect),
            Ok(0)
        );
        ((client, server), (up, down))
    };
    let ((mut client, mut server), (mut up, mut down)) = meet();
    client.hear_no_more();
    for (says, resets) in [(&b"one"[..], false), (b"two", true)] {
        for _ in 0..4 {
            exchange(&mut server, (&mut down, &mut up), says);
            exchange(&mut client, (&mut up, &mut down), &[]);
        }
        assert!(client.ready().starts_with(b"one") && !client.ready().ends_with(b"two"));
        assert_eq!((client.was_reset(), server.was_reset()), (resets, resets));
        if !resets {
            for _ in 0..4 {
                finish(&mut client, (&mut up, &mut down), &mut false);
                exchange(&mut server, (&mut down, &mut up), &[]);
            }
            assert!(server.at_end() && !server.was_reset() && !client.at_end());
        }
    }

    // A reset takes one frame and waits for nothing. The peer keeps what was sent before it, and
    // nothing leaves on either side after that.
    let ((mut client, mut server), (mut up, mut down)) = meet();
    let (mut told, mut asked) = (0, 0);
    for _ in 0..8 {
        told += exchange(&mut server, (&mut down, &mut up), &b"unread"[told..]);
        asked += exchange(&mut client, (&mut up, &mut down), &b"last"[asked..]);
    }
    assert_eq!(client.ready(), b"unread");
    let before = up.frames.len();
    let reset = turn(&mut client, (&mut up, &mut down), StreamCall::Reset);
    assert_eq!((reset, up.frames.len()), (Ok(0), before + 1));
    for _ in 0..4 {
        exchange(&mut server, (&mut down, &mut up), &[]);
    }
    assert_eq!(server.ready(), b"last");
    assert!(client.was_reset() && server.was_reset());
    for call in [StreamCall::Send(b"more"), StreamCall::Reset] {
        for stream in [&mut client, &mut server] {
            let (mut out, mut back) = (Way::default(), Way::default());
            let refused = turn(stream, (&mut out, &mut back), call);
            assert_eq!(refused, Err(StreamError::Reset));
            assert!(out.frames.is_empty());
        }
    }

    // Nobody asks: another port, another machine, an answer, a reset, or nothing at all.
    let asks = |port: u16, to: [u8; 4], flags: u8| {
        let hdr = TcpHeader {
            src_port: 5_000,
            dst_port: port,
            seq: 77,
            ack: 0,
            flags,
            window: 4_096,
        };
        let mut frame = vec![0; 200];
        let (from, mac) = (link.local_ip, link.local_mac);
        let n = encode_tcp_eth_frame(mac, own.0, from, to, 1, hdr, &[], &mut frame).unwrap();
        frame.truncate(n);
        frame
    };
    let (mut out, mut back) = (Way::default(), Way::default());
    for frame in [
        asks(81, own.1, TCP_SYN),
        asks(80, [10, 0, 2, 3], TCP_SYN),
        asks(80, own.1, TCP_SYN | TCP_ACK),
        asks(80, own.1, TCP_SYN | TCP_RST),
        asks(80, own.1, TCP_ACK),
    ] {
        back.put(Some(&frame));
    }
    assert!(listen(own, (&mut out, &mut back), 9).is_none());
    assert!(out.frames.is_empty() && back.frames.is_empty());
    // Whoever looks for the machine finds it while it listens, and is heard when it asks at once.
    let looks = ArpPacket {
        oper: 1,
        sha: link.local_mac,
        spa: link.local_ip,
        tha: [0; 6],
        tpa: own.1,
    };
    let (mut packet, mut frame) = ([0; ARP_LEN], [0; 64]);
    let n = encode_arp(looks, &mut packet).unwrap();
    let to_all = EthHeader {
        dst: [0xff; 6],
        src: link.local_mac,
        ethertype: ETHERTYPE_ARP,
    };
    let n = encode_eth(to_all, &packet[..n], &mut frame).unwrap();
    let who_has = frame[..n].to_vec();
    back.put(Some(&who_has));
    back.put(Some(&asks(80, own.1, TCP_SYN)));
    assert!(listen(own, (&mut out, &mut back), 1).is_some_and(|peer| peer.opening()));
    let told = out.frames.pop_front().expect("an answer");
    let (eth, packet) = decode_eth(&told).unwrap();
    let found = decode_arp(packet).unwrap();
    assert_eq!((eth.dst, eth.ethertype), (link.local_mac, ETHERTYPE_ARP));
    assert_eq!((found.oper, found.sha, found.spa), (2, own.0, own.1));
    assert_eq!((found.tha, found.tpa), (link.local_mac, link.local_ip));
    // Somebody does, and has no answer until the listener gives it.
    back.put(Some(&asks(80, own.1, TCP_SYN)));
    let mut server = listen(own, (&mut out, &mut back), 9).expect("a peer");
    assert!(out.frames.is_empty() && server.opening());
    let silent = turn(&mut server, (&mut out, &mut back), StreamCall::Connect);
    assert_eq!((silent, out.frames.len()), (Err(StreamError::TimedOut), 1));
    let (_, _, hello, _) = decode_tcp_eth_frame(&out.frames[0]).unwrap();
    assert_eq!((hello.flags, hello.ack), (TCP_SYN | TCP_ACK, 78));
    // The peer gives up.
    let mut reset = asks(80, own.1, TCP_RST);
    let (_, _, mut hdr, _) = decode_tcp_eth_frame(&reset).unwrap();
    hdr.seq = 78;
    let (from, mac) = (link.local_ip, link.local_mac);
    let n = encode_tcp_eth_frame(mac, own.0, from, own.1, 1, hdr, &[], &mut reset).unwrap();
    back.put(Some(&reset[..n]));
    let gone = turn(&mut server, (&mut out, &mut back), StreamCall::Connect);
    assert_eq!((gone, server.was_reset()), (Err(StreamError::Reset), true));

    // The end goes out in the one turn that asks for it, whatever comes meanwhile: a segment once
    // more, or somebody who looks for the machine.
    for looks in [false, true] {
        let ((mut client, mut server), (mut up, mut down)) = meet();
        let (mut told, mut comes) = (0, who_has.clone());
        for _ in 0..8 {
            told += exchange(&mut client, (&mut up, &mut down), &b"one"[told..]);
            let says = |frame: &&Vec<u8>| !decode_tcp_eth_frame(frame).unwrap().3.is_empty();
            if let Some(frame) = up.frames.iter().find(says).filter(|_| !looks) {
                comes = frame.clone();
            }
            exchange(&mut server, (&mut down, &mut up), &[]);
        }
        assert_eq!(server.ready(), b"one");
        up.frames.clear();
        up.put(Some(&comes));
        let _ = turn(&mut server, (&mut down, &mut up), StreamCall::Finish);
        exchange(&mut client, (&mut up, &mut down), &[]);
        assert!(client.at_end() && !client.was_reset(), "{looks}");
    }
}

#[test]
fn nuc08_fos_9qmnm_1_bad_entry_mid_batch_and_link_chains_never_wedge() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{
        CompletionRing, CqeError, CqeStatus, DelegatedCxSlot, OpId, PollingBinding, RegBufState,
        RingError, RingPageLayout, SQE_FLAG_EXPLICIT_CX, SQE_FLAG_LINK, Sqe, SqeOp,
    };

    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let lbl = LabelSet::new(1, 8, 0, 1);
    let mut ring = CompletionRing::try_new(layout, 16, 16, 1, 10, 1, 0, &mut alloc).unwrap();
    let (bslot, bgen) = ring.register_buffer(0x300, 4096, true, &mut alloc).unwrap();

    // 1. Mid-batch bad entries (missing right, stale buf gen, invalid slot) complete with exact
    // error CQEs while every valid neighbor before and after completes Ok.
    let _ = ring.user_publish_sqe(Sqe::nop(1, 0)).unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 2,
            flags: 0,
            op: SqeOp::ChannelSend {
                required_rights: Rights::WRITE,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(3, 0)).unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 4,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: bgen + 3,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(5, 0)).unwrap();

    let mut no_alloc = AllocBudget::fail_on(1);
    let out = ring
        .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut no_alloc)
        .unwrap();
    assert_eq!(out.admitted, 5);
    assert_eq!(no_alloc.allocations, 0);
    assert_eq!(ring.unread_cqes(), 5);
    assert_eq!(ring.peek_unread_cqe(0).unwrap().status, CqeStatus::Ok);
    assert_eq!(
        (
            ring.peek_unread_cqe(1).unwrap().status,
            ring.peek_unread_cqe(1).unwrap().error
        ),
        (CqeStatus::FaultDenied, Some(CqeError::RightsExceedBinding))
    );
    assert_eq!(ring.peek_unread_cqe(2).unwrap().status, CqeStatus::Ok);
    assert_eq!(
        (
            ring.peek_unread_cqe(3).unwrap().status,
            ring.peek_unread_cqe(3).unwrap().error
        ),
        (
            CqeStatus::InvalidOperand,
            Some(CqeError::StaleBufferGeneration)
        )
    );
    assert_eq!(ring.peek_unread_cqe(4).unwrap().status, CqeStatus::Ok);
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // 2. Async head linked to a bad middle entry linked to a valid tail, plus an independent valid chain.
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 10,
            flags: SQE_FLAG_LINK,
            op: SqeOp::WaitTimed {
                key: 1,
                deadline_ns: 1000,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 11,
            flags: SQE_FLAG_LINK,
            op: SqeOp::ChannelSend {
                required_rights: Rights::WRITE,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(12, 0)).unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(20, SQE_FLAG_LINK)).unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(21, 0)).unwrap();

    let out2 = ring
        .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut no_alloc)
        .unwrap();
    assert_eq!(out2.admitted, 5);
    // Independent chain (20, 21) already completed Ok while async head (10) is still live!
    assert_eq!(ring.unread_cqes(), 2);
    assert_eq!(ring.peek_unread_cqe(0).unwrap().user_data, 20);
    assert_eq!(ring.peek_unread_cqe(1).unwrap().user_data, 21);
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // Completing async head (OpId(5)) Ok triggers bad middle (OpId(6)) -> FaultDenied and tail (OpId(7)) -> LinkedExit!
    ring.complete_op(OpId(5), 0, CqeStatus::Ok, 1, &mut no_alloc)
        .unwrap();
    assert_eq!(ring.unread_cqes(), 3);
    assert_eq!(ring.peek_unread_cqe(0).unwrap().status, CqeStatus::Ok);
    assert_eq!(
        (
            ring.peek_unread_cqe(1).unwrap().status,
            ring.peek_unread_cqe(1).unwrap().error
        ),
        (CqeStatus::FaultDenied, Some(CqeError::RightsExceedBinding))
    );
    assert_eq!(
        (
            ring.peek_unread_cqe(2).unwrap().status,
            ring.peek_unread_cqe(2).unwrap().error
        ),
        (CqeStatus::Cancelled, Some(CqeError::LinkedExit))
    );
    assert!(!ring.op_dispatched(OpId(6)).unwrap());
    assert!(!ring.op_dispatched(OpId(7)).unwrap());
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // 3. Incomplete published LINK chain starts nothing and rejects every consumed entry.
    let _ = ring.user_publish_sqe(Sqe::nop(30, SQE_FLAG_LINK)).unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(31, SQE_FLAG_LINK)).unwrap();
    let out3 = ring
        .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut no_alloc)
        .unwrap();
    assert_eq!(out3.admitted, 2);
    for i in 0..2 {
        let c = ring.peek_unread_cqe(i).unwrap();
        assert_eq!(c.status, CqeStatus::InvalidOperand);
        assert_eq!(c.error, Some(CqeError::IncompleteLinkChain));
        assert!(!ring.op_dispatched(c.op_id.unwrap()).unwrap());
    }
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // 4. Ring-level damage/backpressure STILL returns Err from ring_enter / poller_consume.
    assert_eq!(
        ring.ring_enter(999, 1, 1, Rights::READ, lbl, 0, &mut no_alloc),
        Err(RingError::AddressSpaceIncarnationMismatch)
    );
    // Polling binding revoked -> whole-call error; revoked delegation slot -> per-entry CQE.
    let slot_ref = ring
        .register_delegated_slot(
            DelegatedCxSlot {
                channel_gen: 1,
                slot_gen: 1,
                region: 9,
                rights: Rights::READ,
                label: lbl,
                revoked: false,
            },
            &mut alloc,
        )
        .unwrap();
    ring.revoke_delegated_slot(slot_ref.slot_index).unwrap();
    ring.enable_kernel_polling(PollingBinding {
        binding_gen: 1,
        activation_gen: 1,
        region: 2,
        max_rights: Rights::READ,
        label_floor: lbl,
        private_pages_only: true,
        revoked: false,
    })
    .unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 40,
            flags: SQE_FLAG_EXPLICIT_CX,
            op: SqeOp::Nop,
            explicit_cx: Some(slot_ref),
        })
        .unwrap();
    let _ = ring.user_publish_sqe(Sqe::nop(41, 0)).unwrap();
    let pout = ring.poller_consume(0, &mut no_alloc).unwrap();
    assert_eq!(pout.admitted, 2);
    assert_eq!(
        ring.peek_unread_cqe(0).unwrap().error,
        Some(CqeError::RevokedDelegationSlot)
    );
    assert_eq!(ring.peek_unread_cqe(1).unwrap().status, CqeStatus::Ok);
    ring.revoke_polling_binding();
    assert_eq!(
        ring.poller_consume(0, &mut no_alloc),
        Err(RingError::PollingBindingRevoked)
    );
    assert_eq!(ring.buffer_slot(bslot).unwrap().state, RegBufState::Free);
    assert_eq!(no_alloc.allocations, 0);
    ring.verify_invariants(true).unwrap();
}

#[test]
fn nuc08_fos_9qmnm_1_ten_million_ops_constant_memory_and_oom_completion() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{CompletionRing, OpId, RingError, RingPageLayout, Sqe, SqeOp};

    const TOTAL_OPS: u64 = 10_000_000;
    const BATCH: u64 = 32;

    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let lbl = LabelSet::new(1, 8, 0, 1);
    let mut ring = CompletionRing::try_new(layout, 64, 64, 1, 10, 1, 0, &mut alloc).unwrap();
    let bytes_initial = ring.allocated_bytes();
    let op_cap_initial = ring.op_table_capacity();

    // Allocator fails on the VERY FIRST allocation request!
    let mut fail_alloc = AllocBudget::fail_on(1);

    // Pin one long-lived multishot op while 10,000,000 NOPs cycle around it.
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 0xDEAD_BEEF,
            flags: 0,
            op: SqeOp::TimerMultishot {
                interval_ns: 100,
                initial_credits: 1,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut fail_alloc)
        .unwrap();

    let mut done = 0u64;
    while done < TOTAL_OPS {
        let n = (TOTAL_OPS - done).min(BATCH);
        for k in 0..n {
            let _ = ring.user_publish_sqe(Sqe::nop(done + k, 0)).unwrap();
        }
        let out = ring
            .ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut fail_alloc)
            .unwrap();
        assert_eq!(out.admitted, n as usize);
        ring.user_index.cq_head.value = ring.header().cq_tail;
        assert_eq!(ring.reconcile_user_cq_head().unwrap(), n as u32);
        done += n;
    }

    // Saturate the remaining 63 CQ slots so the next NOP returns synchronous RING_FULL (never a CQE!),
    // then complete the pinned multishot into its reserved slot under failing allocator!
    assert_eq!(
        ring.emit_multishot_progress(OpId(0), 1, 42, &mut fail_alloc),
        Ok(1)
    );
    for i in 0..62u64 {
        let _ = ring.user_publish_sqe(Sqe::nop(i, 0)).unwrap();
    }
    assert_eq!(
        ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut fail_alloc)
            .unwrap()
            .admitted,
        62
    );
    assert_eq!(ring.free_cqe_slots(), 0);
    let _ = ring.user_publish_sqe(Sqe::nop(999_999, 0)).unwrap();
    assert_eq!(
        ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut fail_alloc),
        Err(RingError::RingFull)
    );
    // Terminal completion succeeds with 0 free ordinary slots AND failing allocator!
    assert_eq!(ring.close_and_drain(2, &mut fail_alloc), Ok(1));
    assert_eq!(ring.allocated_bytes(), bytes_initial);
    assert_eq!(ring.op_table_capacity(), op_cap_initial);
    assert_eq!(fail_alloc.allocations, 0);
    assert_eq!(ring.total_ops_admitted(), TOTAL_OPS + 1 + 62);
    assert_eq!(ring.total_terminal_cqes(), TOTAL_OPS + 1 + 62);
    assert_eq!(ring.total_progress_cqes(), 1);
    ring.verify_invariants(true).unwrap();
}

#[test]
fn nuc08_fos_9qmnm_1_pilot_defects_stale_op_gen_and_buf_gen_advance() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{
        CompletionRing, CqeError, CqeStatus, OpId, RegBufState, RingError, RingPageLayout, Sqe,
        SqeOp,
    };

    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let lbl = LabelSet::new(1, 8, 0, 1);
    let mut ring = CompletionRing::try_new(layout, 4, 4, 1, 10, 1, 0, &mut alloc).unwrap();

    // 1. Live multishot op rejects wrong/stale op_gen directly and via SqeOp::AddCredits!
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 1,
            flags: 0,
            op: SqeOp::TimerMultishot {
                interval_ns: 10,
                initial_credits: 2,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    let g0 = ring.op_generation(OpId(0)).unwrap();
    assert_eq!(
        ring.add_credits(OpId(0), g0 + 1, 5),
        Err(RingError::StaleOperation)
    );
    assert_eq!(
        ring.add_credits(OpId(0), 0, 5),
        Err(RingError::StaleOperation)
    );
    assert_eq!(ring.op_credits_remaining(OpId(0)), Ok(2));

    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 2,
            flags: 0,
            op: SqeOp::AddCredits {
                target_op_id: OpId(0),
                target_op_gen: g0 + 99,
                delta: 5,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    let cqe = ring.peek_unread_cqe(0).unwrap();
    assert_eq!(cqe.status, CqeStatus::InvalidOperand);
    assert_eq!(cqe.error, Some(CqeError::StaleOperation));
    assert_eq!(ring.op_credits_remaining(OpId(0)), Ok(2));

    // Retire OpId(0) and wrap slots so slot 0 is reused by a NEW live multishot op:
    // its generation MUST strictly increase, and g0 MUST be refused!
    ring.complete_op(OpId(0), 0, CqeStatus::Cancelled, 0, &mut alloc)
        .unwrap();
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();
    for u in [3u64, 4] {
        let _ = ring.user_publish_sqe(Sqe::nop(u, 0)).unwrap();
    }
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 5,
            flags: 0,
            op: SqeOp::TimerMultishot {
                interval_ns: 10,
                initial_credits: 1,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    let g_reused = ring.op_generation(OpId(4)).unwrap();
    assert!(g_reused > g0);
    assert_eq!(
        ring.add_credits(OpId(4), g0, 3),
        Err(RingError::StaleOperation)
    );
    assert_eq!(ring.add_credits(OpId(4), g_reused, 3), Ok(4));
    ring.complete_op(OpId(4), 0, CqeStatus::Cancelled, 0, &mut alloc)
        .unwrap();
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // 2. Buffer generation MUST strictly advance across deliver, return, and cancel release!
    let (bslot, g1) = ring.register_buffer(0x400, 4096, true, &mut alloc).unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 10,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: g1,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    let g2 = ring.deliver_buffer_to_reader(bslot).unwrap();
    assert!(g2 > g1);
    assert_eq!(
        ring.return_buffer_from_reader(bslot, g1),
        Err(RingError::StaleBufferGeneration)
    );
    ring.return_buffer_from_reader(bslot, g2).unwrap();
    let g3 = ring.buffer_slot(bslot).unwrap().generation;
    assert!(g3 > g2);
    assert_eq!(ring.buffer_slot(bslot).unwrap().state, RegBufState::Free);
    ring.complete_op(OpId(5), 0, CqeStatus::Ok, 4096, &mut alloc)
        .unwrap();
    ring.user_index.cq_head.value = ring.header().cq_tail;
    ring.reconcile_user_cq_head().unwrap();

    // Stale g1 and g2 MUST fail; current g3 succeeds; cancelling g3 advances to g4!
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 11,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: g2,
            },
            explicit_cx: None,
        })
        .unwrap();
    let _ = ring
        .user_publish_sqe(Sqe {
            user_data: 12,
            flags: 0,
            op: SqeOp::ReadRegisteredBuf {
                buf_slot: bslot,
                buf_gen: g3,
            },
            explicit_cx: None,
        })
        .unwrap();
    ring.ring_enter(10, 1, 1, Rights::READ, lbl, 0, &mut alloc)
        .unwrap();
    assert_eq!(
        ring.peek_unread_cqe(0).unwrap().error,
        Some(CqeError::StaleBufferGeneration)
    );
    assert_eq!(
        ring.buffer_slot(bslot).unwrap().state,
        RegBufState::InFlight(OpId(7))
    );
    ring.complete_op(OpId(7), 0, CqeStatus::Cancelled, 0, &mut alloc)
        .unwrap();
    let g4 = ring.buffer_slot(bslot).unwrap().generation;
    assert!(g4 > g3);
    ring.verify_invariants(true).unwrap();
}

#[test]
fn nuc08_fos_9qmnm_1_seeded_property_external_cqe_recorder_exactly_once() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{
        CompletionRing, Cqe, CqeError, CqeStatus, DelegatedCxSlot, OpId, RegBufState, RingError,
        RingPageLayout, SQE_FLAG_EXPLICIT_CX, SQE_FLAG_LINK, Sqe, SqeOp,
    };
    use std::collections::BTreeMap;

    // External recorder outside CompletionRing (proving zero in-ring history is needed!).
    struct ExternalRecorder {
        progress_seen: BTreeMap<usize, u32>,
        terminal_seen: BTreeMap<usize, Cqe>,
        total_recorded: u64,
    }
    impl ExternalRecorder {
        fn new() -> Self {
            Self {
                progress_seen: BTreeMap::new(),
                terminal_seen: BTreeMap::new(),
                total_recorded: 0,
            }
        }
        fn drain(&mut self, ring: &mut CompletionRing) {
            let unread = ring.unread_cqes();
            for i in 0..unread {
                let cqe = ring.peek_unread_cqe(i).expect("unread CQE");
                self.total_recorded += 1;
                let op_id = cqe.op_id.expect("every CQE has op_id").0;
                if cqe.is_progress() {
                    assert!(
                        !self.terminal_seen.contains_key(&op_id),
                        "progress CQE after terminal for op {op_id}"
                    );
                    let next = self.progress_seen.entry(op_id).or_insert(0);
                    *next += 1;
                    assert_eq!(
                        cqe.progress_seq, *next,
                        "out-of-order progress for op {op_id}"
                    );
                } else {
                    assert!(
                        self.terminal_seen.insert(op_id, cqe).is_none(),
                        "duplicate terminal CQE for op {op_id}"
                    );
                }
            }
            ring.user_index.cq_head.value = ring.header().cq_tail;
            assert_eq!(ring.reconcile_user_cq_head().unwrap(), unread as u32);
        }
    }

    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next_u64 = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };

    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let lbl = LabelSet::new(1, 8, 0, 1);
    let mut ring =
        CompletionRing::try_new(layout, 16, 16, 42, 10, 1, u32::MAX - 5, &mut alloc).unwrap();
    let (b0, _) = ring.register_buffer(0x500, 4096, true, &mut alloc).unwrap();
    let (b1, _) = ring.register_buffer(0x501, 4096, true, &mut alloc).unwrap();
    let live_slot = ring
        .register_delegated_slot(
            DelegatedCxSlot {
                channel_gen: 7,
                slot_gen: 1,
                region: 11,
                rights: Rights::READ,
                label: lbl,
                revoked: false,
            },
            &mut alloc,
        )
        .unwrap();
    let revoked_slot = ring
        .register_delegated_slot(
            DelegatedCxSlot {
                channel_gen: 7,
                slot_gen: 1,
                region: 12,
                rights: Rights::READ,
                label: lbl,
                revoked: false,
            },
            &mut alloc,
        )
        .unwrap();
    ring.revoke_delegated_slot(revoked_slot.slot_index).unwrap();

    let fixed_bytes = ring.allocated_bytes();
    let mut no_alloc = AllocBudget::fail_on(1);
    let mut rec = ExternalRecorder::new();
    let mut active_ops: Vec<OpId> = Vec::new();
    let mut active_multishots: Vec<(OpId, u64)> = Vec::new();
    let mut now_ns = 0u64;
    let mut next_ud = 1u64;
    let mut saw_ring_full = 0usize;
    let mut saw_entry_errors = 0usize;
    let mut saw_linked_exits = 0usize;

    for round in 0..400usize {
        // Publish 1..=5 SQEs forming random chains (occasionally leaving trailing LINK incomplete).
        let batch_len = ((next_u64() % 5) + 1) as usize;
        let mut published_seqs = Vec::new();
        for idx in 0..batch_len {
            if fos_nucleus_region::ring::ring_distance(
                ring.user_index.sq_tail.value,
                ring.header().sq_head,
            ) >= ring.header().sq_capacity
            {
                break;
            }
            let is_last = idx + 1 == batch_len;
            let link = if is_last {
                // 10% chance of intentionally incomplete trailing LINK chain.
                (next_u64() % 10) == 0
            } else {
                (next_u64() % 3) == 0
            };
            let mut flags = if link { SQE_FLAG_LINK } else { 0 };
            let mut explicit_cx = None;
            let kind = next_u64() % 10;
            let op = match kind {
                0 | 1 => SqeOp::Nop,
                2 => SqeOp::ChannelSend {
                    // Half valid (READ), half invalid (WRITE -> missing right).
                    required_rights: if (next_u64() & 1) == 0 {
                        Rights::READ
                    } else {
                        Rights::WRITE
                    },
                },
                3 => {
                    let b = if (next_u64() & 1) == 0 { b0 } else { b1 };
                    let cur_gen = ring.buffer_slot(b).unwrap().generation;
                    // Mix valid, stale gen, or out-of-range slot.
                    match next_u64() % 3 {
                        0 => SqeOp::ReadRegisteredBuf {
                            buf_slot: b,
                            buf_gen: cur_gen,
                        },
                        1 => SqeOp::ReadRegisteredBuf {
                            buf_slot: b,
                            buf_gen: cur_gen.wrapping_add(1),
                        },
                        _ => SqeOp::ReadRegisteredBuf {
                            buf_slot: 99,
                            buf_gen: 1,
                        },
                    }
                }
                4 => SqeOp::WaitTimed {
                    key: next_ud,
                    deadline_ns: now_ns + 5 + (next_u64() % 30),
                },
                5 => SqeOp::TimerMultishot {
                    interval_ns: 10,
                    initial_credits: ((next_u64() % 3) + 1) as u32,
                },
                6 => {
                    flags |= SQE_FLAG_EXPLICIT_CX;
                    explicit_cx = Some(if (next_u64() & 1) == 0 {
                        live_slot
                    } else {
                        revoked_slot
                    });
                    SqeOp::Nop
                }
                7 => {
                    if let Some(&(ms_id, ms_gen)) = active_multishots.last() {
                        SqeOp::AddCredits {
                            target_op_id: ms_id,
                            target_op_gen: if (next_u64() & 1) == 0 {
                                ms_gen
                            } else {
                                ms_gen + 1
                            },
                            delta: (next_u64() % 3) as u32,
                        }
                    } else {
                        SqeOp::Nop
                    }
                }
                8 => SqeOp::TimerOneShot {
                    deadline_ns: now_ns + (next_u64() % 20),
                },
                _ => SqeOp::CancelBySeq {
                    target_ring_gen: 42,
                    target_seq: ring.header().sq_head,
                },
            };
            let seq = ring
                .user_publish_sqe(Sqe {
                    user_data: next_ud,
                    flags,
                    op,
                    explicit_cx,
                })
                .unwrap();
            published_seqs.push(seq);
            next_ud += 1;
        }

        // Occasionally pre-cancel a published unconsumed SQE.
        if !published_seqs.is_empty() && (next_u64() % 5) == 0 {
            let pick = published_seqs[(next_u64() as usize) % published_seqs.len()];
            let _ = ring.cancel_position(42, pick, 0, &mut no_alloc);
        }

        let before_admitted = ring.total_ops_admitted() as usize;
        match ring.ring_enter(
            10,
            1,
            1,
            Rights::READ,
            lbl,
            (round % 4) as u32,
            &mut no_alloc,
        ) {
            Ok(out) => {
                let after_admitted = ring.total_ops_admitted() as usize;
                assert_eq!(after_admitted - before_admitted, out.admitted);
                for id_num in before_admitted..after_admitted {
                    let op_id = OpId(id_num);
                    if ring.op_generation(op_id).is_ok() {
                        active_ops.push(op_id);
                        if ring.op_credits_remaining(op_id).unwrap_or(0) > 0
                            && let Ok(g) = ring.op_generation(op_id)
                        {
                            active_multishots.push((op_id, g));
                        }
                    }
                }
            }
            Err(RingError::RingFull) => {
                saw_ring_full += 1;
            }
            Err(other) => {
                panic!("unexpected whole-call ring_enter error at round {round}: {other:?}")
            }
        }

        // Occasionally emit multishot progress or complete/deliver buffers or advance clock.
        if let Some(&(ms_id, _)) = active_multishots.first() {
            let _ = ring.emit_multishot_progress(ms_id, 1, round as u64, &mut no_alloc);
        }
        for b in [b0, b1] {
            match ring.buffer_slot(b).unwrap().state {
                RegBufState::InFlight(owner) if (next_u64() % 3) == 0 => {
                    let rg = ring.deliver_buffer_to_reader(b).unwrap();
                    ring.return_buffer_from_reader(b, rg).unwrap();
                    let _ = ring.complete_op(owner, 0, CqeStatus::Ok, 4096, &mut no_alloc);
                }
                _ => {}
            }
        }
        now_ns += 5;
        let _ = ring.advance_clock(now_ns, 0, &mut no_alloc).unwrap();
        while ring.reserved_terminal_cqes() >= 10 && !active_ops.is_empty() {
            let victim = active_ops.remove(0);
            let st = if (next_u64() & 1) == 0 {
                CqeStatus::Ok
            } else {
                CqeStatus::Cancelled
            };
            let _ = ring.complete_op(victim, 2, st, 0, &mut no_alloc);
        }
        if (round % 2) == 0 && !active_ops.is_empty() {
            let victim = active_ops.remove(0);
            let st = if (next_u64() & 1) == 0 {
                CqeStatus::Ok
            } else {
                CqeStatus::Cancelled
            };
            let _ = ring.complete_op(victim, 2, st, 0, &mut no_alloc);
        }

        // Drain CQEs periodically (sometimes leave unread CQEs to trigger RING_FULL!).
        if (next_u64() % 4) != 0 || ring.unread_cqes() >= 12 {
            let unread = ring.unread_cqes();
            for i in 0..unread {
                let c = ring.peek_unread_cqe(i).unwrap();
                if let Some(err) = c.error {
                    if err == CqeError::LinkedExit {
                        saw_linked_exits += 1;
                    } else {
                        saw_entry_errors += 1;
                    }
                }
            }
            rec.drain(&mut ring);
        }

        assert_eq!(ring.allocated_bytes(), fixed_bytes);
        assert_eq!(no_alloc.allocations, 0);
        ring.verify_invariants(false).unwrap();
        active_multishots.retain(|&(id, _)| !rec.terminal_seen.contains_key(&id.0));
    }

    // Drain any remaining unread CQEs, close ring, drain final terminal CQEs!
    rec.drain(&mut ring);
    let _ = ring.close_and_drain(0, &mut no_alloc).unwrap();
    rec.drain(&mut ring);
    ring.verify_invariants(true).unwrap();

    // Every single admitted op MUST have appeared in ExternalRecorder with EXACTLY ONE terminal CQE!
    let total_ops = ring.total_ops_admitted() as usize;
    assert!(
        total_ops > 500,
        "expected rich batch coverage, got {total_ops}"
    );
    assert_eq!(rec.terminal_seen.len(), total_ops);
    for id in 0..total_ops {
        assert!(
            rec.terminal_seen.contains_key(&id),
            "missing terminal CQE for admitted op {id}"
        );
    }
    assert!(
        saw_entry_errors > 20,
        "expected diverse per-entry errors, got {saw_entry_errors}"
    );
    assert!(
        saw_linked_exits > 5,
        "expected linked exit cascades, got {saw_linked_exits}"
    );
    assert!(
        saw_ring_full > 0,
        "expected RING_FULL pressure during property run"
    );
    assert_eq!(ring.allocated_bytes(), fixed_bytes);
    assert_eq!(no_alloc.allocations, 0);
}

/// What a sink lets out is on the audit log, like what it refuses (`fos-gmu0o.7`).
#[test]
fn an_allowed_sink_leaves_an_audit_record() {
    use fos_nucleus_region::labels::{
        CAT_PUBLIC, Clearance, InfoLabel, Integrity, LabelPolicyEngine, SinkPolicy, TAINT_NONE,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut eng = LabelPolicyEngine::new(1);
    let label = InfoLabel::new(CAT_PUBLIC, Integrity::Agent, TAINT_NONE);
    let clearance = Clearance {
        max_conf: CAT_PUBLIC,
        min_integrity: Integrity::Untrusted,
        allowed_taint: TAINT_NONE,
    };
    eng.add_node(7, label, clearance, &mut alloc).unwrap();
    let sink = SinkPolicy {
        sink_id: 9,
        max_conf: CAT_PUBLIC,
        min_integrity: Integrity::Agent,
        forbidden_taint: TAINT_NONE,
        allows_endorsement: false,
    };
    eng.add_sink(sink, &mut alloc).unwrap();
    let before = eng.audit_log().len();
    eng.evaluate_sink(7, 9, 42, None, &mut alloc).unwrap();
    assert_eq!(eng.sink_outputs_emitted(), 1);
    assert_eq!(eng.audit_log().len(), before + 1);
    let last = eng.audit_log()[before];
    assert_eq!(
        (last.node_id, last.sink_id, last.allowed, last.error),
        (7, 9, true, None)
    );
}

/// A path may pass through as many links as the limit says, and not one more (`fos-gmu0o.7`).
#[test]
fn a_path_follows_the_allowed_number_of_links_and_no_more() {
    use fos_nucleus_region::vfs::{MAX_SYMLINK_HOPS, NodeKind, VfsError, VfsRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    let root = vfs.mount_zone_root(1, 1, &mut alloc).unwrap();
    let file = vfs
        .create_entry(
            root,
            "link0",
            100,
            NodeKind::File,
            None,
            0,
            0,
            0o644,
            0,
            &mut alloc,
        )
        .unwrap();
    // link1 names the file, and each further link names the one before it.
    for n in 1..=MAX_SYMLINK_HOPS + 1 {
        let (name, target) = (format!("link{n}"), format!("link{}", n - 1));
        let (inode, link) = (100 + n as u64, NodeKind::Symlink);
        vfs.create_entry(
            root,
            &name,
            inode,
            link,
            Some(&target),
            0,
            0,
            0o777,
            0,
            &mut alloc,
        )
        .unwrap();
    }
    let dir = vfs
        .open_node(1, 1, root, Rights::READ, 0, None, &mut alloc)
        .unwrap();
    let longest = format!("link{MAX_SYMLINK_HOPS}");
    assert_eq!(vfs.resolve_beneath(dir, &longest), Ok(file));
    let too_long = format!("link{}", MAX_SYMLINK_HOPS + 1);
    assert_eq!(
        vfs.resolve_beneath(dir, &too_long),
        Err(VfsError::SymlinkLoop)
    );
}

/// A path that starts at an open directory may go up from there, and never out of its root. In a
/// directory that was removed there is nothing (`fos-wzf29`).
#[test]
fn a_path_goes_up_from_where_it_starts_and_never_out_of_its_root() {
    use fos_nucleus_region::vfs::{NodeKind, VfsError, VfsRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    let top = vfs.mount_zone_root(1, 1, &mut alloc).unwrap();
    let mut inode = 100;
    let mut make = |parent, name, kind, target: Option<&str>| {
        inode += 1;
        let made = vfs.create_entry(
            parent, name, inode, kind, target, 0, 0, 0o755, 0, &mut alloc,
        );
        made.unwrap()
    };
    make(top, "secret", NodeKind::File, None);
    let zone = make(top, "zone", NodeKind::Directory, None);
    let file = make(zone, "file", NodeKind::File, None);
    let dir = make(zone, "dir", NodeKind::Directory, None);
    let deep = make(dir, "deep", NodeKind::Directory, None);
    let link = make(dir, "link", NodeKind::Symlink, Some("../file"));
    let [root, from] = [zone, dir].map(|node| {
        let opened = vfs.open_node(1, 1, node, Rights::READ, 0, None, &mut alloc);
        opened.unwrap()
    });
    let resolve = |vfs: &mut VfsRuntime, start, path, follows| {
        let start = (start, u64::MAX);
        vfs.resolve_in(root, start, path, follows)
    };

    let above = Err(VfsError::EscapeAboveCapability);
    let (none, plain) = (Err(VfsError::NotFound), Err(VfsError::NotDirectory));
    for (start, path, want) in [
        (dir, "deep", Ok(deep)),
        (dir, "..", Ok(zone)),
        (dir, "../file", Ok(file)),
        (dir, "../dir/deep/..", Ok(dir)),
        (dir, "link", Ok(file)),
        (deep, "../../file", Ok(file)),
        (dir, "../none", none),
        (zone, "..", above),
        (dir, "../..", above),
        (dir, "../../secret", above),
        (deep, "../../../zone/file", above),
        (top, "secret", above),
        (file, "file", plain),
        (dir, "../file/.", plain),
        (dir, "../file/", plain),
        (dir, "../file/..", plain),
    ] {
        assert_eq!(resolve(&mut vfs, start, path, true), want, "{path}");
    }
    assert_eq!(resolve(&mut vfs, dir, "link", false), Ok(link));
    // One that is its own root lets nothing out.
    assert_eq!(vfs.resolve_beneath(from, ".."), above);

    vfs.unlink(dir, "deep").unwrap();
    for (path, want) in [
        (".", Ok(deep)),
        ("./", Ok(deep)),
        ("..", Ok(dir)),
        ("../link", Ok(file)),
        ("file", none),
        ("../../..", above),
    ] {
        assert_eq!(resolve(&mut vfs, deep, path, true), want, "{path}");
    }
    // It can still be opened from where it is held, until its number belongs to another one.
    let mut open = |vfs: &mut VfsRuntime| {
        let opened = vfs.open_node(1, 1, deep, Rights::READ, 0, None, &mut alloc);
        opened.map(|handle| (vfs.resolve_beneath(handle, "."), handle))
    };
    let (itself, handle) = open(&mut vfs).unwrap();
    assert_eq!(itself, Ok(deep));
    assert_eq!(vfs.resolve_beneath(handle, "file"), none);
    assert_eq!(vfs.resolve_beneath(handle, ".."), above);
    let budget = &mut AllocBudget::unlimited();
    let kind = NodeKind::Directory;
    let next = vfs.create_entry(
        dir,
        "deep",
        deep.inode_id,
        kind,
        None,
        0,
        0,
        0o755,
        0,
        budget,
    );
    assert_ne!(next.unwrap(), deep);
    let stale = VfsError::StaleHandle;
    assert_eq!(vfs.resolve_beneath(handle, "."), Err(stale));
    assert_eq!(open(&mut vfs).unwrap_err(), stale);
}

/// The path of a directory is made of the names that it and the ones above it have now
/// (`fos-66wle`).
#[test]
fn a_directory_has_the_path_that_leads_to_it_now() {
    use fos_nucleus_region::vfs::{NodeKind, VfsRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    let top = vfs.mount_zone_root(1, 1, &mut alloc).unwrap();
    let mut inode = 100;
    let mut make = |vfs: &mut VfsRuntime, parent, name| {
        inode += 1;
        let (kind, budget) = (NodeKind::Directory, &mut alloc);
        let made = vfs.create_entry(parent, name, inode, kind, None, 0, 0, 0o755, 0, budget);
        made.unwrap()
    };
    let zone = make(&mut vfs, top, "zone");
    let outer = make(&mut vfs, zone, "outer");
    let inner = make(&mut vfs, outer, "inner");
    let path = |vfs: &VfsRuntime, root, node, room: usize| {
        let mut into = [b'-'; 16];
        let len = vfs.path_beneath(root, node, &mut into[..room]);
        (len, String::from_utf8(into.to_vec()).unwrap())
    };
    let (none, blank) = (None, "----------------");
    for (root, node, want) in [
        (zone, zone, (Some(1), "/---------------")),
        (zone, outer, (Some(6), "/outer----------")),
        (zone, inner, (Some(12), "/outer/inner----")),
        (outer, inner, (Some(6), "/inner----------")),
        // It is not beneath that one.
        (inner, outer, (none, blank)),
    ] {
        assert_eq!(path(&vfs, root, node, 16), (want.0, want.1.into()));
    }
    // What fits is there, and how long all of it is.
    let (len, text) = path(&vfs, zone, inner, 11);
    assert_eq!((len, &text[11..]), (Some(12), "-----"));

    vfs.rename(zone, "outer", zone, "new").unwrap();
    assert_eq!(
        path(&vfs, zone, inner, 16),
        (Some(10), "/new/inner------".into())
    );
    vfs.unlink(outer, "inner").unwrap();
    assert_eq!(path(&vfs, zone, inner, 16), (none, blank.into()));
    // Another one with its name is not it.
    let again = make(&mut vfs, outer, "inner");
    assert_eq!(path(&vfs, zone, inner, 16), (none, blank.into()));
    assert_eq!(path(&vfs, zone, again, 16).0, Some(10));
}

/// Every change takes the moment that the runtime was told, for the times it moves and for no
/// others. What is refused moves none (`fos-k2d41`).
#[test]
fn fos_k2d41_each_change_moves_the_times_it_should() {
    use fos_nucleus_region::vfs::{
        FileTimes, Moment, NodeKey, NodeKind, PosixCred, VfsError, VfsRuntime,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut vfs = VfsRuntime::new();
    // Before 1970, so that a time that nobody set cannot be mistaken for one.
    let at = |nanos| Moment { seconds: -1, nanos };
    let times = |[read, modified, changed]: [u32; 3]| FileTimes {
        read: at(read),
        modified: at(modified),
        changed: at(changed),
    };
    let mut make = |vfs: &mut VfsRuntime, date, dir, name, kind, inode| {
        vfs.set_date(at(date));
        let made = vfs.create_entry(dir, name, inode, kind, None, 0, 0, 0o755, 0, &mut alloc);
        let node = vfs.node(made.unwrap()).unwrap();
        assert_eq!((node.times, node.born), (times([date; 3]), at(date)));
        node.key
    };
    vfs.set_date(at(1));
    let top = vfs.mount_zone_root(1, 1, &mut AllocBudget::unlimited());
    let top = top.unwrap();
    let from = make(&mut vfs, 2, top, "from", NodeKind::Directory, 101);
    let to = make(&mut vfs, 3, top, "to", NodeKind::Directory, 102);
    let file = make(&mut vfs, 4, from, "file", NodeKind::File, 103);
    let old = make(&mut vfs, 5, to, "old", NodeKind::File, 104);
    let both = Rights::READ.union(Rights::WRITE);
    let [open, read_only] = [both, Rights::READ].map(|rights| {
        let opened = vfs.open_node(1, 1, file, rights, 0, None, &mut alloc);
        opened.unwrap()
    });
    let nodes = [top, from, to, file, old];
    // What each of them says of its access, its modification and its last change by now.
    let mut want = [[1, 3, 3], [2, 4, 4], [3, 5, 5], [4; 3], [5; 3]];

    let mut date = 6;
    vfs.set_date(at(date));
    // `data` and `about` are the nodes whose data the last step changed, or something else about
    // them. The next step is a moment later.
    let mut moved = |vfs: &mut VfsRuntime, data: &[NodeKey], about: &[NodeKey]| {
        for (node, want) in nodes.iter().zip(&mut want) {
            if data.contains(node) {
                want[1] = date;
            }
            if data.contains(node) || about.contains(node) {
                want[2] = date;
            }
            let now = vfs.node(*node).unwrap().times;
            assert_eq!(now, times(*want), "{node:?} at {date}");
        }
        date += 1;
        vfs.set_date(at(date));
    };
    // The second time the bytes are the ones that are there.
    for _ in 0..2 {
        vfs.write_file(open, 0, b"ab").unwrap();
        moved(&mut vfs, &[file], &[]);
    }
    vfs.write_file(open, 0, b"").unwrap();
    vfs.write_file(read_only, 0, b"x").unwrap_err();
    vfs.read_file(open, 0, &mut [0]).unwrap();
    moved(&mut vfs, &[], &[]);
    // The second time it has that length.
    for _ in 0..2 {
        vfs.truncate_file(open, 1).unwrap();
        moved(&mut vfs, &[file], &[]);
    }
    vfs.set_mode(file, 0o600).unwrap();
    moved(&mut vfs, &[], &[file]);
    vfs.set_owner(file, PosixCred { uid: 7, gid: 7 }).unwrap();
    moved(&mut vfs, &[], &[file]);
    vfs.rename(from, "file", from, "file").unwrap();
    vfs.rename(from, "none", to, "old").unwrap_err();
    vfs.unlink(top, "from").unwrap_err();
    moved(&mut vfs, &[], &[]);
    vfs.rename(from, "file", to, "old").unwrap();
    moved(&mut vfs, &[from, to], &[file, old]);
    // One more name is news about the file as well, and so is one less (`fos-4l01l`).
    let elsewhere = NodeKey {
        mount_gen: file.mount_gen + 1,
        ..file
    };
    for (dir, name, node, why) in [
        (to, "old", file, VfsError::AlreadyExists),
        (to, "new", old, VfsError::NotFound),
        (file, "new", file, VfsError::NotDirectory),
        (top, "new", from, VfsError::InvalidNode),
        (top, "new", elsewhere, VfsError::StaleMountGeneration),
        (top, "to/new", file, VfsError::InvalidName),
        (top, "..", file, VfsError::InvalidName),
    ] {
        let refused = vfs.add_name(dir, name, node, &mut alloc);
        assert_eq!(refused, Err(why), "{name}");
    }
    moved(&mut vfs, &[], &[]);
    vfs.add_name(from, "second", file, &mut alloc).unwrap();
    moved(&mut vfs, &[from], &[file]);
    vfs.unlink(from, "second").unwrap();
    moved(&mut vfs, &[from], &[file]);
    vfs.unlink(to, "old").unwrap();
    moved(&mut vfs, &[to], &[file]);
    // It has no name any more, and is open still.
    vfs.write_file(open, 0, b"c").unwrap();
    moved(&mut vfs, &[file], &[]);

    // A time that is set is taken as it is, and the change itself has the moment it has.
    vfs.set_date(at(90));
    vfs.set_times(file, [Some(at(70)), Some(at(80))]).unwrap();
    assert_eq!(vfs.node(file).unwrap().times, times([70, 80, 90]));
    vfs.set_date(at(91));
    vfs.set_times(file, [None, Some(at(81))]).unwrap();
    assert_eq!(vfs.node(file).unwrap().times, times([70, 81, 91]));
    vfs.set_date(at(92));
    vfs.set_times(file, [Some(at(71)), None]).unwrap();
    assert_eq!(vfs.node(file).unwrap().times, times([71, 81, 92]));
}

/// A page that a device still holds when its file is cut short is fenced until the device lets
/// go of it (`fos-gmu0o.7`).
#[test]
fn a_pinned_page_is_fenced_when_its_file_is_truncated() {
    use fos_nucleus_region::page_cache::{FrameLifecycle, PageCacheRuntime, VmoKind};
    let mut alloc = AllocBudget::unlimited();
    let mut pc = PageCacheRuntime::try_new(8, 2, &mut alloc).unwrap();
    pc.register_zone(1, 8, 8, &mut alloc).unwrap();
    let mount_gen = pc.register_mount(1, 8, &mut alloc).unwrap();
    let kind = VmoKind::PagerBacked {
        mount_id: 1,
        mount_gen,
        inode_id: 90,
    };
    let vmo = pc.create_vmo(kind, 90, 2, 1, 1, true, &mut alloc).unwrap();
    let file = pc.open_handle(vmo, true, true, false, &mut alloc).unwrap();
    pc.write_via_handle(file, 1, 0, b"held", &mut alloc)
        .unwrap();
    let held = pc.pin_frame(vmo, 1).unwrap();
    assert_eq!(pc.pin_frame(vmo, 1), Ok(held));
    assert!(!pc.frame(held).unwrap().fenced);
    assert_eq!(pc.truncate_via_handle(file, 1), Ok(1));
    let frame = pc.frame(held).unwrap();
    assert!(frame.fenced);
    assert_eq!(frame.lifecycle, FrameLifecycle::QuarantinedPinned);
    pc.verify_invariants().unwrap();
    // It was held twice, so it is free again after the second release and not before.
    assert_eq!(pc.unpin_frame(held), Ok(false));
    assert_eq!(pc.unpin_frame(held), Ok(true));
    pc.verify_invariants().unwrap();
}

/// Each lease has a number of its own (`fos-gmu0o.7`).
#[test]
fn two_leases_never_share_a_number() {
    use fos_nucleus_region::mail_leases::{MailLeaseRuntime, MediationLevel};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MailLeaseRuntime::new(MediationLevel::CooperativeGate);
    rt.bind_path_alias(0xA, 1, &mut alloc).unwrap();
    rt.bind_path_alias(0xB, 2, &mut alloc).unwrap();
    let first = rt.acquire_lease(1, 1, 0xA, 0, 10, &mut alloc).unwrap();
    let second = rt.acquire_lease(1, 1, 0xB, 0, 10, &mut alloc).unwrap();
    assert_ne!(first.lease_id, second.lease_id);
    assert_ne!(first.fence_token, second.fence_token);
}

/// The end of one transfer releases that transfer's memory and not another's (`fos-gmu0o.7`).
#[test]
fn a_finished_transfer_releases_its_own_bytes() {
    use fos_nucleus_region::socket_obj::{SOCK_RIGHT_SEND, SocketAddr, SocketKind, SocketRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SocketRuntime::new();
    rt.register_region(1, &mut alloc).unwrap();
    let kind = SocketKind::StreamNativePeer {
        remote: SocketAddr {
            ip: [10, 0, 0, 5],
            port: 443,
        },
    };
    let socket = rt
        .create_socket(1, kind, SOCK_RIGHT_SEND, &[], &mut alloc)
        .unwrap();
    let _held = rt.begin_pinned_dma_send(socket, 100, &mut alloc).unwrap();
    let done = rt.begin_pinned_dma_send(socket, 7, &mut alloc).unwrap();
    rt.retire_dma_transfer(done).unwrap();
    let region = rt.region(1).unwrap();
    assert_eq!((region.pinned_dma_count, region.pinned_dma_bytes), (1, 100));
    assert_eq!(region.settled_tx_bytes, 7);
    rt.verify_invariants().unwrap();
}

/// The digest of an input around and beyond one chunk of 1024 bytes is the one that BLAKE3's
/// published test vectors give for it, in one piece and in many (`fos-gmu0o.7`).
#[test]
fn a_long_input_has_its_published_digest() {
    use fos_nucleus_region::bootfs::{Blake3Hasher, blake3_hash};
    let input: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    for (len, want) in [
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            1023,
            "10108970eeda3eb932baac1428c7a2163b0e924c9a9e25b35bba72b28f70bd11",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
        (
            2049,
            "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030",
        ),
        (
            3073,
            "7124b49501012f81cc7f11ca069ec9226cecb8a2c850cfe644e327d22d3e1cd3",
        ),
        (
            5000,
            "ee78d92070de3df1c57c37002abf0a6b1a6589acdeef4d8ffac7cf3d9e8f2836",
        ),
    ] {
        let hex = |digest: [u8; 32]| digest.map(|byte| format!("{byte:02x}")).concat();
        assert_eq!(hex(blake3_hash(&input[..len])), want, "{len}");
        for part in [1, 63, 700, 1024] {
            let mut hasher = Blake3Hasher::new();
            input[..len]
                .chunks(part)
                .for_each(|bytes| hasher.update(bytes));
            assert_eq!(hex(hasher.finalize()), want, "{len} in parts of {part}");
        }
    }
}

/// A poller that goes to sleep says that it wants to be called, or the next submission would
/// wait for nobody (`fos-gmu0o.7`).
#[test]
fn a_parked_poller_asks_to_be_called() {
    use fos_nucleus_region::cx::LabelSet;
    use fos_nucleus_region::ring::{CompletionRing, RingError, RingPageLayout, Sqe};
    let mut alloc = AllocBudget::unlimited();
    let layout = RingPageLayout {
        page_size: 4096,
        kernel_header_pfn: 0x10,
        cqe_ring_pfn: 0x11,
        user_index_pfn: 0x20,
        sqe_ring_pfn: 0x21,
    };
    let mut ring = CompletionRing::try_new(layout, 4, 4, 3, 1, 1, 0, &mut alloc).unwrap();
    assert!(!ring.header().need_enter);
    assert!(ring.poller_try_park());
    assert!(ring.header().need_enter);
    // With work waiting it stays awake and asks for nothing.
    ring.user_publish_sqe(Sqe::nop(1, 0)).unwrap();
    assert!(!ring.poller_try_park());
    assert!(!ring.header().need_enter);
    let label = LabelSet::new(1, 8, 0, 1);
    ring.ring_enter(1, 1, 1, Rights::READ, label, 0, &mut alloc)
        .unwrap();
    assert!(ring.poller_try_park());
    assert!(ring.header().need_enter);
    // The call it asked for answers the question.
    ring.user_publish_sqe(Sqe::nop(2, 0)).unwrap();
    ring.ring_enter(1, 1, 1, Rights::READ, label, 0, &mut alloc)
        .unwrap();
    assert!(!ring.header().need_enter);
    // A closed ring takes no more work, and nobody sleeps on it.
    ring.close_and_drain(0, &mut alloc).unwrap();
    ring.user_publish_sqe(Sqe::nop(3, 0)).unwrap();
    assert_eq!(
        ring.ring_enter(1, 1, 1, Rights::READ, label, 0, &mut alloc),
        Err(RingError::RingClosed)
    );
    assert_eq!(
        ring.poller_consume(0, &mut alloc),
        Err(RingError::RingClosed)
    );
    assert!(!ring.poller_try_park());
}

/// An effect under a standing grant uses up some of the cost that the grant allows
/// (`fos-gmu0o.7`).
#[test]
fn a_standing_grant_pays_for_each_effect() {
    use fos_nucleus_region::warden::{
        DecisionContext, EffectClass, EffectCommitment, EffectFamily, EffectIdentity,
        EffectProposal, ExecutionProvenance, IntentLog, MediationPosture, RepoRefScope,
        ResolvedTarget, RetryResolution, StandingGrant, WardenEngine, WardenError,
    };
    let mut alloc = AllocBudget::unlimited();
    let grant = StandingGrant {
        grant_id: 1,
        family: EffectFamily::RepoPublish,
        broker_id: 9,
        session_principal: 42,
        session_id: 1,
        zone_id: 1,
        repo_scope_filter: Some(RepoRefScope::Staging),
        max_conf: 0x0F,
        forbidden_taint: 0xFF,
        policy_epoch: 5,
        principal_generation: 2,
        requires_full_coverage: true,
        max_uses: 10,
        uses_remaining: 10,
        max_bytes: 1000,
        bytes_remaining: 1000,
        max_cost: 1000,
        cost_remaining: 1000,
        expires_ns: 10_000,
        revoked: false,
    };
    let effect = |key: u8| EffectProposal {
        identity: EffectIdentity {
            family: EffectFamily::RepoPublish,
            class: EffectClass::R2,
            session_principal: 42,
            session_id: 1,
            zone_id: 1,
            execution: ExecutionProvenance {
                principal_generation: 2,
                manifest_digest: [1; 32],
                execution_generation: 1,
                full_coverage: true,
            },
            target: ResolvedTarget::RepoRef {
                repo_id: 1,
                ref_scope: RepoRefScope::Staging,
                ref_name_hash: 1,
                expected_old_oid: 1,
                target_new_oid: 2,
            },
            commitment: EffectCommitment::FrozenEffect {
                payload_digest: [2; 32],
                payload_size: 5,
            },
            broker_id: 9,
            contract_version: 1,
        },
        context: DecisionContext {
            region_id: 1,
            trace_id: 1,
            effective_label_conf: 1,
            effective_label_taint: 0,
            qty_bytes: 5,
            qty_calls: 1,
            qty_cost: 5,
            operation_key: [key; 32],
            has_compensation: true,
            deadline_ns: 9_000,
            policy_epoch: 5,
            decision_snapshot_seq: 1,
        },
    };
    // Each allowance on its own is enough for one effect and not for two.
    for (uses, bytes, cost) in [(1, 1000, 1000), (10, 9, 1000), (10, 1000, 9)] {
        let mut eng = WardenEngine::new(5, 2, MediationPosture::HostedBrokeredEffects);
        eng.report_intent_log(IntentLog::Durable { epoch: 1, room: 8 })
            .unwrap();
        let grant = StandingGrant {
            max_uses: uses,
            uses_remaining: uses,
            max_bytes: bytes,
            bytes_remaining: bytes,
            max_cost: cost,
            cost_remaining: cost,
            ..grant
        };
        eng.register_standing_grant(grant, &mut alloc).unwrap();
        let first = eng.reserve_permit_and_intent(&effect(1), 100, &mut alloc);
        assert!(matches!(
            first,
            Ok(RetryResolution::FreshReservation { .. })
        ));
        assert_eq!(
            eng.reserve_permit_and_intent(&effect(2), 100, &mut alloc),
            Err(WardenError::GrantAllowanceExhausted),
            "{uses} {bytes} {cost}"
        );
    }
}

/// `fos-sqciw` (`FOS-INV-13`, §20.9): an R2 or R3 effect gets a permit only while its intent can
/// be made durable, and leaves only once it is. R0 and R1 go on in every state.
#[test]
fn fos_sqciw_an_effect_waits_for_an_intent_that_survives_a_restart() {
    use fos_nucleus_region::warden::{
        DecisionContext, DeclaredSinks, EffectClass, EffectCommitment, EffectFamily,
        EffectIdentity, EffectProposal, ExecutionProvenance, IndependentReceiver, IntentDurability,
        IntentLog, MAX_DECLARED_SINKS, MediationPosture, PermitState, ReceiptOutcome,
        ResolvedTarget, RetryResolution, StandingGrant, WardenEngine, WardenError,
    };
    const SINK: [u8; 16] = [10; 16];
    let target = |port| ResolvedTarget::NetEndpoint {
        pinned_addr: SINK,
        port,
        verified_host_hash: 1,
    };
    let effect = |key: u8, class| EffectProposal {
        identity: EffectIdentity {
            family: EffectFamily::NetEgress,
            class,
            session_principal: 1,
            session_id: 1,
            zone_id: 1,
            execution: ExecutionProvenance {
                principal_generation: 1,
                manifest_digest: [1; 32],
                execution_generation: 1,
                full_coverage: true,
            },
            target: target(7),
            commitment: EffectCommitment::FrozenEffect {
                payload_digest: [2; 32],
                payload_size: 5,
            },
            broker_id: 9,
            contract_version: 1,
        },
        context: DecisionContext {
            region_id: 1,
            trace_id: 1,
            effective_label_conf: 1,
            effective_label_taint: 0,
            qty_bytes: 5,
            qty_calls: 1,
            qty_cost: 1,
            operation_key: [key; 32],
            has_compensation: true,
            deadline_ns: 9_000,
            policy_epoch: 1,
            decision_snapshot_seq: 1,
        },
    };
    let mut memory = AllocBudget::unlimited();
    let mut engine = || {
        let mut eng = WardenEngine::new(1, 1, MediationPosture::NativeBrokeredEffects);
        let grant = StandingGrant {
            grant_id: 1,
            family: EffectFamily::NetEgress,
            broker_id: 9,
            session_principal: 1,
            session_id: 1,
            zone_id: 1,
            repo_scope_filter: None,
            max_conf: 1,
            forbidden_taint: 0,
            policy_epoch: 1,
            principal_generation: 1,
            requires_full_coverage: true,
            max_uses: 4,
            uses_remaining: 4,
            max_bytes: 100,
            bytes_remaining: 100,
            max_cost: 100,
            cost_remaining: 100,
            expires_ns: 10_000,
            revoked: false,
        };
        eng.register_standing_grant(grant, &mut memory).unwrap();
        eng
    };
    let mut memory = AllocBudget::unlimited();
    let durable = |epoch| IntentLog::Durable { epoch, room: 2 };

    // Without a place for a durable intent there is no decision, no permit and no debit.
    for (log, reason, posture) in [
        (
            IntentLog::Volatile,
            WardenError::AuditVolatile,
            "audit-volatile",
        ),
        (
            IntentLog::Unavailable { epoch: 1 },
            WardenError::WitnessUnavailable,
            "audit-unavailable",
        ),
        (
            IntentLog::Recovering { epoch: 1 },
            WardenError::WitnessRecovering,
            "audit-recovering",
        ),
        (
            IntentLog::Durable { epoch: 1, room: 0 },
            WardenError::WitnessReserveFull,
            "audit-durable",
        ),
    ] {
        let mut eng = engine();
        assert_eq!(eng.intent_log(), IntentLog::Volatile);
        eng.report_intent_log(log).unwrap();
        assert_eq!(eng.intent_log().posture(), posture);
        let before = eng.capture_snapshot(&mut memory).unwrap();
        let mut admin = effect(3, EffectClass::R1);
        admin.identity.family = EffectFamily::ControlAdmin;
        for refused in [
            effect(1, EffectClass::R2),
            effect(2, EffectClass::R3),
            admin,
        ] {
            assert_eq!(
                eng.reserve_permit_and_intent(&refused, 100, &mut memory),
                Err(reason),
                "{log:?}"
            );
        }
        let after = eng.capture_snapshot(&mut memory).unwrap();
        assert_eq!(after.snapshot_seq, before.snapshot_seq);
        assert_eq!(after.standing_grants.as_slice()[0].uses_remaining, 4);
        assert_eq!(eng.totals(), Default::default());
        // What is confined or can be undone leaves without an acknowledgement.
        for (key, class) in [(4, EffectClass::R0), (5, EffectClass::R1)] {
            let Ok(RetryResolution::FreshReservation { permit_id, .. }) =
                eng.reserve_permit_and_intent(&effect(key, class), 100, &mut memory)
            else {
                panic!("{log:?} refused {class:?}");
            };
            let kept = *eng.intents().last().unwrap();
            assert_eq!(kept.durability, IntentDurability::NotRequired);
            assert_eq!(
                eng.acknowledge_intent(kept.acknowledged_by(1)),
                Err(WardenError::InvalidIntent)
            );
            let ticket = eng
                .begin_dispatch(permit_id, 9, 100, 0, &mut memory)
                .unwrap();
            let receipt = eng
                .finish_dispatch(ticket, ReceiptOutcome::Confirmed)
                .unwrap();
            assert_eq!(receipt.outcome, ReceiptOutcome::Confirmed);
        }
    }

    // An older report is no news, and a service that is gone does not make the log volatile. It
    // recovers before it has said that it is durable, and in that start never again.
    let mut eng = engine();
    let recovering = |epoch| IntentLog::Recovering { epoch };
    let gone = IntentLog::Unavailable { epoch: 3 };
    for log in [recovering(3), gone, recovering(3), durable(3)] {
        eng.report_intent_log(log).unwrap();
    }
    for old in [durable(2), IntentLog::Volatile, recovering(3)] {
        assert_eq!(
            eng.report_intent_log(old),
            Err(WardenError::StaleWitnessEpoch)
        );
        assert_eq!(eng.intent_log(), durable(3));
    }

    // The permit is spent only behind the acknowledgement of the service that has the intent now.
    let reserve = |eng: &mut WardenEngine, key, memory: &mut AllocBudget| {
        let made = eng.reserve_permit_and_intent(&effect(key, EffectClass::R3), 100, memory);
        let Ok(RetryResolution::FreshReservation { permit_id, .. }) = made else {
            panic!("{made:?}");
        };
        (permit_id, *eng.intents().last().unwrap())
    };
    let (permit, intent) = reserve(&mut eng, 1, &mut memory);
    assert_eq!(intent.durability, IntentDurability::Awaited { epoch: 3 });
    let mut other = intent.acknowledged_by(3);
    other.dispatch_hash[0] ^= 1;
    let mut nobody = intent.acknowledged_by(3);
    nobody.intent_id += 1;
    for (ack, reason) in [
        (other, WardenError::AckMismatch),
        (nobody, WardenError::InvalidIntent),
        (intent.acknowledged_by(2), WardenError::StaleWitnessEpoch),
        (intent.acknowledged_by(4), WardenError::StaleWitnessEpoch),
    ] {
        assert_eq!(eng.acknowledge_intent(ack), Err(reason));
        let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
        assert_eq!(left, Err(WardenError::IntentNotDurable));
    }
    eng.acknowledge_intent(intent.acknowledged_by(3)).unwrap();
    eng.acknowledge_intent(intent.acknowledged_by(3)).unwrap();
    // The service can still go between its answer and the dispatch.
    eng.observe_audit_degraded(true);
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::AuditDegraded));
    eng.observe_audit_degraded(false);
    eng.report_intent_log(IntentLog::Unavailable { epoch: 3 })
        .unwrap();
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::WitnessUnavailable));
    // It is the same service again, with room for one: the intent holds.
    let last = IntentLog::Durable { epoch: 3, room: 1 };
    eng.report_intent_log(last).unwrap();
    // Without memory for the receipt nothing leaves, and the permit stays.
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut AllocBudget::fail_on(1));
    assert_eq!(left, Err(WardenError::OutOfMemory));
    assert!(eng.receipts().is_empty());
    assert_eq!(eng.permits()[0].state, PermitState::Live);
    let ticket = eng.begin_dispatch(permit, 9, 100, 0, &mut memory).unwrap();
    assert_eq!(ticket.observed().dispatch_hash, intent.dispatch_hash);
    let asked = effect(1, EffectClass::R3).identity;
    assert_eq!(ticket.observed().commitment, asked.commitment);
    // From here to the reply nobody can know more than this.
    assert_eq!(eng.receipts()[0].outcome, ReceiptOutcome::Unknown);
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::PermitAlreadySpent));
    let receipt = eng
        .finish_dispatch(ticket, ReceiptOutcome::Confirmed)
        .unwrap();
    assert_eq!(receipt, eng.receipts()[0]);

    // The one place that was left goes to the next intent, and the one after has none.
    let (permit, intent) = reserve(&mut eng, 2, &mut memory);
    assert_eq!(
        eng.reserve_permit_and_intent(&effect(3, EffectClass::R3), 100, &mut memory),
        Err(WardenError::WitnessReserveFull)
    );
    eng.acknowledge_intent(intent.acknowledged_by(3)).unwrap();
    // After a restart the service may have decided that this one never happened.
    eng.report_intent_log(IntentLog::Recovering { epoch: 4 })
        .unwrap();
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::WitnessRecovering));
    eng.report_intent_log(durable(4)).unwrap();
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::StaleWitnessEpoch));
    assert_eq!(
        eng.acknowledge_intent(intent.acknowledged_by(4)),
        Err(WardenError::StaleWitnessEpoch)
    );

    // Whoever could not spend a permit gives it up. Then it is no good, and nothing is kept of
    // it. One that has been spent cannot be given up.
    eng.abort_permit(permit).unwrap();
    let gone = Err(WardenError::PermitExpiredOrRevoked);
    assert_eq!(eng.abort_permit(permit), gone);
    let left = eng.begin_dispatch(permit, 9, 100, 0, &mut memory);
    assert_eq!(left, Err(WardenError::PermitExpiredOrRevoked));
    let spent = eng.permits()[0].permit_id;
    assert_eq!(
        eng.abort_permit(spent),
        Err(WardenError::PermitAlreadySpent)
    );
    eng.retire_settled(&mut IndependentReceiver::new());
    assert!(eng.intents().is_empty() && eng.permits().is_empty() && eng.decisions().is_empty());
    assert_eq!(eng.abort_permit(permit), Err(WardenError::InvalidPermit));
    assert_eq!((eng.totals().permits, eng.totals().receipts), (2, 1));

    // If somebody asked how it came out while the ticket was still held, that receipt is final.
    let mut eng = engine();
    let made = eng.reserve_permit_and_intent(&effect(1, EffectClass::R1), 100, &mut memory);
    let Ok(RetryResolution::FreshReservation {
        permit_id,
        intent_id,
    }) = made
    else {
        panic!("{made:?}");
    };
    let ticket = eng
        .begin_dispatch(permit_id, 9, 100, 200, &mut memory)
        .unwrap();
    let late = eng
        .resolve_unknown_receipt(intent_id, ReceiptOutcome::Confirmed, 150, &mut memory)
        .unwrap();
    assert_eq!(
        eng.finish_dispatch(ticket, ReceiptOutcome::ConfirmedNotExecuted),
        Err(WardenError::AtMostOneFinalReceipt)
    );
    let outcomes = eng.receipts().iter().map(|r| r.outcome);
    assert!(outcomes.eq([ReceiptOutcome::Unknown, late.outcome]));

    // §22.6: the policy names a place and the labels for it. All else that leaves is R3.
    let mut sinks = DeclaredSinks::new(1, 2, 10);
    assert_eq!(sinks.class(&target(7), 1), EffectClass::R3);
    sinks.declare(SINK, 7).unwrap();
    sinks.declare(SINK, 7).unwrap();
    assert_eq!(sinks.places(), [(SINK, 7)]);
    assert_eq!(sinks.class(&target(7), 1), EffectClass::R1);
    assert_eq!(sinks.class(&target(8), 1), EffectClass::R3);
    assert_eq!(sinks.class(&target(7), 2), EffectClass::R3);
    let file = ResolvedTarget::FsInode {
        mount_id: 1,
        inode_id: 1,
        inode_gen: 1,
        display_path_hash: 0,
    };
    assert_eq!(sinks.class(&file, 1), EffectClass::R3);
    // It pays for both or for none, and an empty purse changes no class.
    assert_eq!(sinks.take(1, 11), Err(WardenError::GrantAllowanceExhausted));
    assert_eq!(sinks.uses_left(), 2);
    sinks.take(2, 10).unwrap();
    assert_eq!(sinks.take(1, 0), Err(WardenError::GrantAllowanceExhausted));
    assert_eq!(sinks.take(0, 1), Err(WardenError::GrantAllowanceExhausted));
    assert_eq!(sinks.class(&target(7), 1), EffectClass::R1);
    assert_eq!(sinks.declare(SINK, 0), Err(WardenError::InvalidConfig));
    for port in 8..7 + MAX_DECLARED_SINKS as u16 {
        sinks.declare(SINK, port).unwrap();
    }
    assert_eq!(sinks.declare(SINK, 99), Err(WardenError::InvalidConfig));
    assert_eq!(sinks.class(&target(99), 1), EffectClass::R3);
}

/// A full log refuses an ordinary record and still takes one about containment (`fos-gmu0o.7`).
#[test]
fn a_full_log_refuses_an_ordinary_record() {
    use fos_nucleus_region::witness::{DurabilityClass, WitnessError, WitnessKind, WitnessStore};
    let mut alloc = AllocBudget::unlimited();
    let mut log = WitnessStore::new(42, 2, 1);
    let mut append = |kind| {
        log.append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Async,
            kind,
            b"x",
            false,
            &mut alloc,
        )
    };
    let first = append(WitnessKind::Ordinary).unwrap();
    assert_eq!(append(WitnessKind::Ordinary), Ok(first + 1));
    assert_eq!(
        append(WitnessKind::Ordinary),
        Err(WitnessError::RegionBudgetExhausted)
    );
    assert_eq!(append(WitnessKind::Containment), Ok(first + 2));
    assert_eq!(
        append(WitnessKind::Containment),
        Err(WitnessError::ReserveExhausted)
    );
}

/// A session that takes over has a number, a principal and a zone of its own, and so has the
/// next one (`fos-gmu0o.7`).
#[test]
fn a_session_that_takes_over_shares_no_number() {
    use fos_nucleus_region::sessiond::SessionRuntime;
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SessionRuntime::new();
    let first = rt.register_session(1, 0x99, 1, 1, 10, &mut alloc).unwrap();
    let second = rt
        .handoff_session(first.session_id, 10, &mut alloc)
        .unwrap();
    let third = rt.register_session(1, 0x98, 1, 1, 10, &mut alloc).unwrap();
    for (a, b) in [(first, second), (second, third), (first, third)] {
        assert_ne!(a.session_id, b.session_id);
        assert_ne!(a.principal_id, b.principal_id);
        assert_ne!(a.exec_zone_id, b.exec_zone_id);
    }
    rt.verify_invariants().unwrap();
}

/// Once the bus has changed, a device moves no data and interrupts nobody until it is admitted
/// again (`fos-gmu0o.7`).
#[test]
fn a_device_is_quiet_after_its_bus_changed() {
    use fos_nucleus_region::drv_framework::{DmaDir, DriverFramework, DrvError};
    let mut alloc = AllocBudget::unlimited();
    let mut fw = DriverFramework::new();
    fw.discover_function(1, 1, 1, 1, true, 3, &mut alloc)
        .unwrap();
    fw.admit_isolation_group(&[1], fw.topology_gen()).unwrap();
    fw.alloc_dma_slot(1, 1, 0x100, &mut alloc).unwrap();
    fw.cpu_write_slot(1, 1, *b"outgoing").unwrap();
    fw.sync_for_device(1, 1, DmaDir::ToDevice).unwrap();
    assert_eq!(fw.device_dma_transfer(1, 1, None), Ok(*b"outgoing"));
    fw.bind_irq(5, 1, &mut alloc).unwrap();
    fw.interrupt_arm(5, 0).unwrap();
    assert!(!fw.irq(5).unwrap().masked);
    // An interrupt masks its vector until the driver arms it again.
    assert_eq!(fw.deliver_irq_edge(5, false), Ok(1));
    assert!(fw.irq(5).unwrap().masked);
    fw.interrupt_arm(5, 1).unwrap();
    fw.on_topology_change();
    assert!(fw.irq(5).unwrap().masked);
    assert_eq!(
        fw.device_dma_transfer(1, 1, None),
        Err(DrvError::SlotOwnershipViolation)
    );
}

/// A process that starts a Linux program is a Linux process: it may install a filter, and the
/// filter sees each call first (`fos-gmu0o.7`).
#[test]
fn a_process_that_starts_a_linux_program_obeys_its_filter() {
    use fos_nucleus_region::gateway::{
        AbiOutcome, GatewayDispatcher, GatewayMapping, NATIVE_ABI_VERSION, Personality,
        ProcessSpace, TrapDisposition, TrapRequest,
    };
    let gateway = GatewayMapping {
        base_va: 0x0000_7FFF_F000_0000,
        mapping_id: 0x5EA1,
        sealed: true,
        pinned: true,
    };
    for personality in [Personality::Hybrid, Personality::Native] {
        let mut space = ProcessSpace::new(3, personality, Some(gateway)).unwrap();
        let before = space.as_generation;
        space.downgrade_to_linux_exec();
        assert_ne!(space.as_generation, before);
        assert_eq!(space.personality, Personality::Linux);
        assert_eq!(space.install_linux_sandbox(), AbiOutcome::Ok(0));
        let trap = TrapRequest {
            trap_pc: gateway.base_va,
            observed_mapping_id: gateway.mapping_id,
            observed_as_gen: space.as_generation,
            abi_version: NATIVE_ABI_VERSION,
            call_number: 0,
            handle: 0,
            arg_size_bytes: 16,
            unknown_tail_nonzero: false,
            reserved_flags: 0,
            call_deadline_expired: false,
            cx_deadline_expired: false,
            audit_degraded: false,
            ring_gen_operand: None,
        };
        assert_eq!(
            GatewayDispatcher::new().dispatch_trap(&mut space, &trap),
            TrapDisposition::RouteToGraft {
                raw_registers_preserved: true,
                seccomp_pre_lookup: true
            }
        );
    }
}

/// Memory that a display resource shows stays until the resource lets go of it (`fos-gmu0o.7`).
#[test]
fn memory_behind_a_display_resource_stays() {
    use fos_nucleus_region::virtqueue_guard::{
        GuardError, MsixWindow, VIRTIO_F_VERSION_1, VirtioDeviceClass, VirtqueueGuard,
    };
    let mut alloc = AllocBudget::unlimited();
    let msix = MsixWindow {
        table_pa: 0xFEB0_2000,
        table_len: 0x1000,
        pba_pa: 0xFEB0_3000,
        pba_len: 0x1000,
    };
    let class = VirtioDeviceClass::Gpu2d;
    let mut guard =
        VirtqueueGuard::negotiate(class, false, VIRTIO_F_VERSION_1, true, false, msix, 1).unwrap();
    guard
        .register_buffer(4, 0x200, 4096, Rights::READ, false, false, &mut alloc)
        .unwrap();
    guard
        .gpu_attach_backing(7, 0, 4, 0, 4096, 1, false, &mut alloc)
        .unwrap();
    guard.verify_invariants().unwrap();
    assert_eq!(
        guard.release_buffer(4, &mut alloc),
        Err(GuardError::BufferPinnedByLiveDescriptor)
    );
    guard.gpu_detach_backing(7, &mut alloc).unwrap();
    guard.release_buffer(4, &mut alloc).unwrap();
    guard.verify_invariants().unwrap();
}

/// A chain of callers grows to its limit, and one more is refused (`fos-gmu0o.7`).
#[test]
fn a_chain_of_callers_ends_at_its_limit() {
    use fos_nucleus_region::cx::{CxError, MAX_CHAIN_DEPTH, PrincipalChain, PrincipalRef};
    let caller = |n: usize| PrincipalRef {
        slot: n as u32,
        generation: 1,
        stable_id: n as u64,
    };
    let mut chain = PrincipalChain::from_root(caller(0));
    for n in 1..MAX_CHAIN_DEPTH {
        chain = chain.with_appended(caller(n)).unwrap();
        assert_eq!(
            (chain.root(), chain.leaf()),
            (Some(caller(0)), Some(caller(n)))
        );
    }
    let more = chain.with_appended(caller(MAX_CHAIN_DEPTH));
    assert_eq!(more, Err(CxError::DelegationDepthExceeded));
}

/// Every IP datagram that a stream sends carries its own identification, so
/// the fragments of two datagrams are never put back together as one: the
/// stream's frames do not set Don't Fragment (RFC 791) (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_each_frame_of_a_stream_has_its_own_ip_identification() {
    use fos_nucleus_region::net_proto::{L2LinkConfig, StreamCall, TcpStream};
    let link = L2LinkConfig {
        local_mac: [2, 0, 0, 0, 0, 1],
        gateway_mac: [2, 0, 0, 0, 0, 2],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49_300,
        remote_port: 80,
        seed: 5,
    };
    let mut far = FarEnd::new(link);
    let mut stream = TcpStream::new(link);
    let mut idents = Vec::new();
    for call in [
        StreamCall::Connect,
        StreamCall::Send(b"first"),
        StreamCall::Send(b"second"),
    ] {
        let done = stream.run(
            call,
            1_200,
            |tx, rx, wait| {
                if let Some(frame) = tx {
                    idents.push(u16::from_be_bytes([frame[18], frame[19]]));
                }
                Ok(far.step(tx, rx, wait))
            },
            &mut AllocBudget::unlimited(),
        );
        assert!(done.is_ok(), "{done:?}");
    }
    assert!(idents.len() >= 4, "{idents:?}");
    let distinct: std::collections::BTreeSet<_> = idents.iter().collect();
    assert_eq!(distinct.len(), idents.len(), "{idents:?}");
}

/// A pipe gives its bytes back in the order they went in, also once its ring wraps,
/// and a closed region takes no new pipe or file (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_memfs_pipe_keeps_byte_order_across_its_wrap_and_a_closed_region_takes_nothing() {
    use fos_nucleus_region::memfs_pipe::{MemfsError, MemfsRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = MemfsRuntime::new();
    rt.create_region(1, 64, &mut alloc).unwrap();
    let pipe = rt.create_pipe(1, 4, &mut alloc).unwrap();
    assert_eq!(rt.pipe_write(pipe, b"abc"), Ok(3));
    let mut two = [0u8; 2];
    assert_eq!(rt.pipe_read(pipe, &mut two), Ok(2));
    assert_eq!(&two, b"ab");
    // Three more bytes go past the end of the ring and on at its start.
    assert_eq!(rt.pipe_write(pipe, b"def"), Ok(3));
    assert_eq!(rt.pipe_write(pipe, b"g"), Err(MemfsError::PipeFull));
    let mut rest = [0u8; 8];
    assert_eq!(rt.pipe_read(pipe, &mut rest), Ok(4));
    assert_eq!(&rest[..4], b"cdef");
    assert_eq!(rt.pipe_read(pipe, &mut rest), Ok(0));
    rt.close_pipe_writer(pipe).unwrap();
    rt.close_pipe_reader(pipe).unwrap();
    rt.close_region(1).unwrap();
    assert_eq!(
        rt.create_anon_file(1, &mut alloc),
        Err(MemfsError::RegionClosed)
    );
    assert_eq!(
        rt.create_pipe(1, 4, &mut alloc),
        Err(MemfsError::RegionClosed)
    );
    rt.verify_invariants().unwrap();
}

/// A datagram's bytes are settled to its region, and once the region is closed no bytes
/// from the network reach its sockets (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_region_settles_what_it_sends_and_once_closed_receives_nothing() {
    use fos_nucleus_region::socket_obj::{
        PeerObserver, RegionNetLifecycle, SOCK_RIGHT_RECV, SOCK_RIGHT_SEND, SocketAddr,
        SocketError, SocketKind, SocketRuntime,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut srt = SocketRuntime::new();
    srt.register_region(1, &mut alloc).unwrap();
    let peer = SocketAddr {
        ip: [10, 0, 0, 9],
        port: 53,
    };
    let sid = srt
        .create_socket(
            1,
            SocketKind::Datagram,
            SOCK_RIGHT_SEND | SOCK_RIGHT_RECV,
            &[peer],
            &mut alloc,
        )
        .unwrap();
    let mut observer = PeerObserver::new();
    assert_eq!(
        srt.send_datagram_to(sid, peer, b"query", &mut observer, &mut alloc),
        Ok(5)
    );
    assert_eq!(observer.packets().len(), 1);
    assert_eq!(srt.region(1).unwrap().settled_tx_bytes, 5);
    assert_eq!(srt.close_region(1), Ok(RegionNetLifecycle::Closed));
    assert_eq!(
        srt.deliver_native_rx(sid, b"answer"),
        Err(SocketError::InvalidSocket)
    );
    srt.verify_invariants().unwrap();
}

/// Two listeners of one shard have two numbers, and each number finds its own port
/// (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_each_netd_listener_has_its_own_number() {
    use fos_nucleus_region::netd_shards::NetdCluster;
    let mut alloc = AllocBudget::unlimited();
    let mut netd = NetdCluster::try_new([7; 16], 2, 16, &mut alloc).unwrap();
    let generation = netd.shard(0).unwrap().control_gen;
    let tcp = netd
        .register_listener(0, generation, false, 80, &mut alloc)
        .unwrap();
    let udp = netd
        .register_listener(0, generation, true, 53, &mut alloc)
        .unwrap();
    assert_ne!(tcp, udp);
    let (tcp, udp) = (netd.listener(tcp).unwrap(), netd.listener(udp).unwrap());
    assert_eq!((tcp.port, tcp.is_udp), (80, false));
    assert_eq!((udp.port, udp.is_udp), (53, true));
    netd.verify_invariants().unwrap();
}

/// A caller cleared exactly to a prompt's label sees it in the replay, one cleared
/// higher too, and one below does not (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_replay_shows_a_prompt_to_a_caller_cleared_for_its_label() {
    use fos_nucleus_region::sessiond::{JournalEventKind, SessionRuntime};
    let mut alloc = AllocBudget::unlimited();
    let mut rt = SessionRuntime::new();
    let s = rt
        .register_session(1, 0x3333, 1, 1, 10, &mut alloc)
        .unwrap();
    let prompt = rt
        .store_labelled_prompt(2, b"LABELLED_PROMPT", &mut alloc)
        .unwrap();
    rt.append_journal_event(
        s.session_id,
        10,
        JournalEventKind::PromptRef,
        0,
        Some(prompt),
        true,
        &mut alloc,
    )
    .unwrap();
    for clearance in [2, 3] {
        let replay = rt
            .replay_session(s.session_id, clearance, &mut alloc)
            .unwrap();
        let view = replay.as_slice()[0];
        assert!(!view.prompt_withheld, "clearance {clearance}");
        assert_eq!(view.prompt_bytes_exposed, 15, "clearance {clearance}");
        assert!(view.prompt_digest.is_some(), "clearance {clearance}");
    }
    let replay = rt.replay_session(s.session_id, 1, &mut alloc).unwrap();
    let view = replay.as_slice()[0];
    assert!(view.prompt_withheld);
    assert_eq!(view.prompt_bytes_exposed, 0);
    assert_eq!(view.prompt_digest, None);
    rt.verify_invariants().unwrap();
}

/// `recv` on an open stream with nothing queued says EAGAIN; only the peer's FIN makes
/// it the end of the stream (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_recv_on_an_empty_open_stream_says_eagain_until_the_peer_ends_it() {
    use fos_nucleus_region::graft_sockets::{
        EAGAIN, GraftSockError, GraftStreamSocket, SockAddrIn,
    };
    let mut alloc = AllocBudget::unlimited();
    let mut s = GraftStreamSocket::new(7);
    s.connect(SockAddrIn::from_host([10, 0, 0, 1], 443))
        .unwrap();
    let mut out = [0u8; 8];
    assert_eq!(s.sys_recv(&mut out), Err(GraftSockError::Errno(EAGAIN)));
    s.peer_deliver_chunk(b"hi", &mut alloc).unwrap();
    assert_eq!(s.sys_recv(&mut out), Ok(2));
    assert_eq!(&out[..2], b"hi");
    assert_eq!(s.sys_recv(&mut out), Err(GraftSockError::Errno(EAGAIN)));
    s.peer_send_fin().unwrap();
    assert_eq!(s.sys_recv(&mut out), Ok(0));
    s.verify_invariants().unwrap();
}

/// Memory pressure takes the oldest clean pages first, also once the frames that it freed
/// hold new pages: a freed frame leaves the queue it was in, so that the new page in it
/// is queued behind the old ones (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_pressure_takes_the_oldest_pages_first_after_frames_are_reused() {
    use fos_nucleus_region::page_cache::{CacheError, PageCacheRuntime, VmoKind, WritebackOutcome};
    let mut alloc = AllocBudget::unlimited();
    let mut pc = PageCacheRuntime::try_new(4, 1, &mut alloc).unwrap();
    pc.register_zone(1, 4, 4, &mut alloc).unwrap();
    let kind = VmoKind::PagerBacked {
        mount_id: 1,
        mount_gen: pc.register_mount(1, 4, &mut alloc).unwrap(),
        inode_id: 10,
    };
    let file = pc.create_vmo(kind, 10, 8, 1, 1, false, &mut alloc).unwrap();
    let writer = pc
        .open_handle(file, true, false, false, &mut alloc)
        .unwrap();
    // A clean page, written once, which pressure may take.
    let put = |pc: &mut PageCacheRuntime, page: u64, alloc: &mut AllocBudget| {
        pc.write_via_handle(writer, page, 0, b"page", alloc)
            .unwrap();
        let write = pc.begin_writeback(file, page, alloc).unwrap();
        assert_eq!(
            pc.complete_writeback(write, true),
            Ok(WritebackOutcome::Cleaned)
        );
    };
    for page in 0..4 {
        put(&mut pc, page, &mut alloc);
    }
    let report = pc.reclaim_under_pressure_zero_alloc(2, &mut alloc).unwrap();
    assert_eq!(report.frames_reclaimed, 2);
    // Pages 4 and 5 take the frames of pages 0 and 1.
    for page in 4..6 {
        put(&mut pc, page, &mut alloc);
    }
    assert_eq!(pc.free_frame_count(), 0);
    let report = pc.reclaim_under_pressure_zero_alloc(2, &mut alloc).unwrap();
    assert_eq!(report.frames_reclaimed, 2);
    for (page, kept) in [
        (0, false),
        (1, false),
        (2, false),
        (3, false),
        (4, true),
        (5, true),
    ] {
        let read = pc
            .read_via_handle(writer, page)
            .map(|(_, bytes)| bytes[..4] == *b"page");
        let want = if kept {
            Ok(true)
        } else {
            Err(CacheError::PageNotPresent)
        };
        assert_eq!(read, want, "page {page}");
    }
    pc.verify_invariants().unwrap();
}

/// An L2 TCP request pays for its frame buffers, and for the first segment it queues,
/// before its first frame: when one of them cannot be paid for, it says so and nothing
/// was sent (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_tcp_l2_request_pays_for_its_buffers_before_the_first_frame() {
    use fos_nucleus_region::net_proto::{L2LinkConfig, NetError, tcp_l2_request_response};
    type Exchange<'a> = &'a dyn Fn(&mut AllocBudget, &mut bool) -> Result<(), NetError>;
    // The charges an exchange makes before it calls the transport. With the n-th of
    // them refused, it refuses and nothing has gone out.
    let paid_before_the_wire = |exchange: Exchange<'_>| {
        for n in 1..32 {
            let (mut budget, mut sent) = (AllocBudget::fail_on(n), false);
            let result = exchange(&mut budget, &mut sent);
            if sent {
                return n - 1;
            }
            assert_eq!(result, Err(NetError::OutOfMemory), "charge {n}");
        }
        panic!("no frame after 31 charges");
    };
    let cfg = L2LinkConfig {
        local_mac: [0x52, 0x54, 0x00, 0x12, 0x34, 0x56],
        gateway_mac: [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02],
        local_ip: [10, 0, 2, 15],
        remote_ip: [10, 0, 2, 2],
        local_port: 49152,
        remote_port: 8080,
        seed: 0xF050_0001,
    };
    // The wire: it notes that a frame came, or that one was asked for, and ends the exchange.
    fn wire(
        sent: &mut bool,
    ) -> impl FnMut(Option<&[u8]>, &mut [u8]) -> Result<Option<usize>, NetError> + '_ {
        move |_, _| {
            *sent = true;
            Err(NetError::BufferFull)
        }
    }
    // Two frame buffers and the queued SYN.
    let request = |budget: &mut AllocBudget, sent: &mut bool| {
        tcp_l2_request_response(cfg, b"GET", 1, 8, wire(sent), budget).map(drop)
    };
    assert_eq!(paid_before_the_wire(&request), 3);
}

/// A name that exists is no cached miss: seeding it, or a batch that makes it, takes
/// back the miss seen before (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_name_that_exists_is_no_longer_a_cached_miss() {
    use fos_nucleus_region::fs_proto::{FsProtoMount, MutationKind, StagingRef};
    let mut alloc = AllocBudget::unlimited();
    let mut m = FsProtoMount::try_new(7, 4, &mut alloc).unwrap();
    let cached =
        |m: &FsProtoMount, name: u64| m.negative_cache().iter().any(|miss| miss.name_hash == name);
    // A miss, then the mount is told that it had the name all along.
    assert_eq!(m.lookup_miss(0xA1, 0, &mut alloc), Ok(None));
    assert!(cached(&m, 0xA1));
    m.seed_namespace_entry(0xA1, 41, &mut alloc).unwrap();
    assert!(!cached(&m, 0xA1));
    m.verify_invariants().unwrap();
    assert_eq!(m.lookup_miss(0xA1, 0, &mut alloc), Ok(Some(41)));

    // A miss while a committed batch that makes the name waits for its shard.
    let slot_gen = m.reserve_slot(0, 900, 0).unwrap();
    let batch = MutationKind::MetaBatchAtomic {
        ops_count: 3,
        root_hash: 0xBA7C,
    };
    let version = m.namespace_version();
    let staged = StagingRef::freeze(7, 1, 0, slot_gen, 900, version, batch, 0x7777, 0, 0xC900);
    m.submit_prepared(staged).unwrap();
    let (lsn, _) = m.commit_cas(0, slot_gen, 900, 0x7777, &mut alloc).unwrap();
    assert_eq!(m.lookup_miss(0xBA7C, 0, &mut alloc), Ok(None));
    assert!(cached(&m, 0xBA7C));
    assert_eq!(m.deliver_shard_verdict(0, lsn, &mut alloc), Ok(lsn));
    assert!(!cached(&m, 0xBA7C));
    assert!(m.lookup_miss(0xBA7C, lsn, &mut alloc).unwrap().is_some());
    m.verify_invariants().unwrap();
}

/// A truncation is a change of its own: until a write-back after it settles, the node
/// is not durable, and that write-back makes it so (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_truncation_is_durable_only_after_its_own_write_back() {
    use fos_nucleus_region::fs_proto::FsProtoMount;
    let mut alloc = AllocBudget::unlimited();
    let mut m = FsProtoMount::try_new(7, 4, &mut alloc).unwrap();
    m.register_node(42, 1, &mut alloc).unwrap();
    let epochs = |m: &FsProtoMount| {
        let node = m.node_state(42).unwrap();
        (node.staged_epoch, node.durable_epoch, node.dirty)
    };
    assert_eq!(m.stage_file_write(42), Ok(1));
    let write = m.issue_write_ticket(42, 0, 4096, &mut alloc).unwrap();
    m.complete_write_ticket(write.ticket_id, None).unwrap();
    assert_eq!(epochs(&m), (1, 1, false));
    m.truncate_node(42).unwrap();
    assert_eq!(epochs(&m), (2, 1, true));
    let write = m.issue_write_ticket(42, 0, 0, &mut alloc).unwrap();
    m.complete_write_ticket(write.ticket_id, None).unwrap();
    assert_eq!(epochs(&m), (2, 2, false));
    m.verify_invariants().unwrap();
}

/// A region away in a guest settles nothing it reserved at home until it is back, and a
/// region that is closing enters no guest, not even an open one (`fos-gmu0o.7`).
#[test]
fn fos_gmu0o_7_a_region_settles_only_at_home_and_a_closing_one_enters_no_guest() {
    fn carve(rt: &mut RegionRuntime, alloc: &mut AllocBudget, grant: Budget) -> usize {
        match rt.step(RegionOp::CarveBudget(ROOT_REGION, grant), alloc) {
            Ok(RegionReply::Child(id)) => id,
            other => panic!("no child: {other:?}"),
        }
    }
    let mut alloc = AllocBudget::unlimited();
    // A child takes its traffic from the parent's, so the root holds one share for each.
    let grant = |cost, memory, shares: u64| Budget {
        cost,
        cpu: cost,
        traffic: Traffic {
            io_bytes: 100 * shares,
            io_ops: 5 * shares,
            network_bytes: 100 * shares,
            audit_bytes: 50 * shares,
        },
        memory_guarantee: memory,
        memory_limit: 8,
        priority_ceiling: 8,
        deadline: 100,
    };
    let mut rt = RegionRuntime::with_budget(grant(30, 8, 3), true, 4096, &mut alloc).unwrap();
    let [home, visited, closing] = [(); 3].map(|()| carve(&mut rt, &mut alloc, grant(8, 0, 1)));
    let ticket = match rt.step(RegionOp::Reserve(home, 1), &mut alloc) {
        Ok(RegionReply::Permit(ticket)) => ticket,
        other => panic!("no permit: {other:?}"),
    };
    let enter = |home, region| RegionOp::EnterGuest { home, region };
    let guest = match rt.step(enter(home, visited), &mut alloc) {
        Ok(RegionReply::Entered(guest)) => guest,
        other => panic!("no guest: {other:?}"),
    };
    for op in [RegionOp::Commit(ticket), RegionOp::Abort(ticket)] {
        assert_eq!(rt.step(op, &mut alloc), Err(RegionError::Busy), "{op:?}");
    }
    assert_eq!(
        rt.obligations()[ticket].decision,
        ObligationDecision::Reserved
    );
    rt.step(RegionOp::LeaveGuest(guest), &mut alloc).unwrap();
    rt.step(RegionOp::Commit(ticket), &mut alloc).unwrap();
    assert_eq!(
        rt.obligations()[ticket].decision,
        ObligationDecision::Committed
    );

    rt.step(RegionOp::Cancel(closing), &mut alloc).unwrap();
    assert_eq!(
        rt.step(enter(closing, visited), &mut alloc),
        Err(RegionError::Closing)
    );
    assert_eq!(rt.census().active_guests, 0);
    rt.verify_invariants().unwrap();
}
