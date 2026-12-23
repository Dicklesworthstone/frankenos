//! `FRM.16` (`fos-odegf`, `fos-3ujm`, `fos-c288`) unit & negative-control test suite.
//!
//! Exercises component stack-pivot interruption at every ownership change, retired-stack
//! return refusal, referenced-stack reuse refusal, allocation-free exactly-once hold
//! retirement, user-only unwinding through two user frames into a protected boundary,
//! corrupt-table refusal, double-panic abort, and privileged-unwind prohibition.

use fos_frame_api::unwind::{
    ComponentError, ComponentPivot, ComponentStackPool, DestructorResult, InstanceKey,
    InterruptDisposition, TransitionPhase, UNWIND_ENTRY_BYTES, UNWIND_HEADER_BYTES, UnwindEntry,
    UnwindError, UnwindFrameKind, UnwindOutcome, UserStackFrame, UserUnwindTable, UserUnwinder,
};

const fn key(id: u32, generation: u64) -> InstanceKey {
    InstanceKey { id, generation }
}

#[test]
fn fos_3ujm_retirement_fences_new_pins_and_preserves_failed_return() {
    let mut pool = ComponentStackPool::new();
    let mut pivot = ComponentPivot::new();
    let owner = key(1, 1);
    let stack = pool.acquire(owner).unwrap();
    pivot
        .begin_enter_component(&mut pool, owner, stack, 0x1000, 7, 0, false, 8192)
        .unwrap();
    pivot.finish_enter_component(&pool).unwrap();
    pool.mark_retired(stack).unwrap();
    assert_eq!(
        pivot.exit_component_clean(&mut pool),
        Err(ComponentError::RetiredStackCannotReturn)
    );
    assert_eq!(
        pivot.depth(),
        1,
        "failed exit lost the sole core continuation"
    );
    assert_eq!(pivot.phase(), TransitionPhase::InComponent);
    assert_eq!(
        pool.add_ref(stack),
        Err(ComponentError::RetiredStackCannotReturn)
    );
    assert_eq!(
        pool.reclaim(stack, |_| panic!("running stack scrubbed")),
        Err(ComponentError::StackStillReferenced { ref_count: 1 })
    );
    let InterruptDisposition::AbandonedImmediately(report) =
        pivot.inject_interrupt_or_fault(&mut pool).unwrap()
    else {
        panic!("failed return lost the recovery boundary");
    };
    assert_eq!(report.core_continuation, 0x1000);
    assert_eq!(report.saved_root, 7);
    assert_eq!(report.retired_stack, stack);
    assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
    assert_eq!(
        pool.reclaim(stack, |_| Err(ComponentError::ScrubFailed)),
        Err(ComponentError::ScrubFailed)
    );
    assert_eq!(pool.active_count(), 1);
    assert_eq!(
        pool.try_reuse_slot(stack.slot(), key(1, 2)),
        Err(ComponentError::StackStillReferenced { ref_count: 1 })
    );
    let mut bytes = [0xff_u8; 4096];
    pool.reclaim(stack, |_| {
        bytes.fill(0);
        Ok(())
    })
    .unwrap();
    assert_eq!(bytes, [0; 4096]);
    assert_eq!(
        pool.acquire(owner),
        Err(ComponentError::InstanceAlreadyFaulted)
    );
    let successor = pool.acquire(key(1, 2)).unwrap();
    assert_eq!(pool.acquire(owner), Err(ComponentError::StaleInstance));
    assert_eq!(successor.slot(), stack.slot());
    assert_eq!(successor.generation(), stack.generation() + 1);
}

#[test]
fn fos_3ujm_only_the_owner_can_activate_a_stack() {
    let mut pool = ComponentStackPool::new();
    let mut pivot = ComponentPivot::new();
    let owner = key(1, 1);
    let stack = pool.acquire(owner).unwrap();
    for wrong in [key(2, 1), key(1, 2)] {
        assert_eq!(
            pivot.begin_enter_component(&mut pool, wrong, stack, 0x1000, 7, 0, false, 8192),
            Err(ComponentError::WrongStackOwner),
            "foreign activation accepted"
        );
    }
    assert_eq!(pivot.depth(), 0);
    pivot
        .begin_enter_component(&mut pool, owner, stack, 0x1000, 7, 0, false, 8192)
        .unwrap();
    let mut sibling = ComponentPivot::new();
    assert_eq!(
        sibling.begin_enter_component(&mut pool, owner, stack, 0x2000, 7, 0, false, 8192),
        Err(ComponentError::StackAlreadyAttached)
    );
    let mut foreign = ComponentStackPool::new();
    let other_stack = foreign.acquire(owner).unwrap();
    let pin = pool.add_ref(stack).unwrap();
    let other_pin = foreign.add_ref(other_stack).unwrap();
    let pin = foreign.release_ref(pin).unwrap_err();
    foreign.release_ref(other_pin).unwrap();
    pool.release_ref(pin).unwrap();
    assert_eq!(
        pivot.finish_enter_component(&foreign),
        Err(ComponentError::RetiredStackCannotReturn)
    );
    pivot.finish_enter_component(&pool).unwrap();
    assert_eq!(
        pivot.begin_pivot_to_core(&pool, 4095),
        Err(ComponentError::InsufficientStackMargin)
    );
    pivot.begin_pivot_to_core(&pool, 4096).unwrap();
    pivot.enter_core_body(&pool).unwrap();
    assert_eq!(pivot.finish_core_call(&mut pool), Ok(None));
    pivot.resume_component(&pool).unwrap();
    assert_eq!(
        pivot.resume_component(&pool),
        Err(ComponentError::InvalidPhaseTransition)
    );
    let frame = pivot.exit_component_clean(&mut pool).unwrap();
    assert_eq!(frame.core_continuation, 0x1000);
    assert_eq!(frame.owner, owner);
    assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
}

#[test]
fn fos_3ujm_partial_holds_cannot_be_recorded_twice() {
    let mut pool = ComponentStackPool::new();
    let a = key(1, 1);
    let b = key(2, 1);
    let first = pool.acquire(a).unwrap();
    let second = pool.acquire(b).unwrap();
    pool.record_hold(a, 17).unwrap();
    pool.record_hold(b, 17).unwrap();
    assert_eq!(pool.record_hold(a, 17), Err(ComponentError::DuplicateHold));
    assert_eq!(
        pool.record_hold(key(1, 2), 17),
        Err(ComponentError::StaleInstance)
    );
    assert_eq!(
        pool.drain_retired_holds(a, |_| panic!("released a live resource")),
        Err(ComponentError::InstanceStillActive)
    );
    let sibling = pool
        .acquire(a)
        .expect("a refused drain cannot close an instance");
    pool.mark_retired(sibling).unwrap();
    pool.mark_retired(first).unwrap();
    assert_eq!(
        pool.reclaim(first, |_| panic!("scrub before draining holds")),
        Err(ComponentError::HoldsOutstanding)
    );
    let mut released = Vec::new();
    assert_eq!(pool.drain_retired_holds(a, |id| released.push(id)), Ok(1));
    assert!(!pool.is_faulted(a));
    assert_eq!(
        pool.acquire(a),
        Err(ComponentError::StaleInstance),
        "a clean drain let its own hold identity be reacquired"
    );
    pool.reclaim(first, |_| Ok(())).unwrap();
    assert_eq!(
        pool.try_reuse_slot(first.slot(), key(1, 2)),
        Err(ComponentError::InstanceStillActive)
    );
    pool.reclaim(sibling, |_| Ok(())).unwrap();
    assert_eq!(pool.acquire(a), Err(ComponentError::StaleInstance));
    assert_eq!(pool.drain_retired_holds(a, |id| released.push(id)), Ok(0));
    assert_eq!(released, [17]);
    let fresh = key(1, 2);
    let next = pool.try_reuse_slot(first.slot(), fresh).unwrap();
    pool.record_hold(fresh, 17).unwrap();
    assert_eq!(
        pool.drain_retired_holds(a, |_| panic!("stale drain touched the replacement")),
        Err(ComponentError::StaleInstance)
    );
    assert_eq!(pool.live_holds(fresh), 1);
    pool.verify_resumable(next).unwrap();
    assert_eq!(pool.live_holds(b), 1);
    pool.verify_resumable(second).unwrap();
}

#[test]
fn fos_3ujm_interrupt_stack_pivot_at_every_ownership_change() {
    // 1. Preconditions refuse held core lock, interrupt context, and tiny stack margin.
    let mut pool = ComponentStackPool::new();
    let mut pivot = ComponentPivot::new();
    let owner = key(1, 1);
    let s0 = pool.acquire(owner).expect("stack 0");
    assert_eq!(
        pivot.begin_enter_component(&mut pool, owner, s0, 0x1000, 1, 1, false, 8192),
        Err(ComponentError::CoreLockHeld)
    );
    assert_eq!(
        pivot.begin_enter_component(&mut pool, owner, s0, 0x1000, 1, 0, true, 8192),
        Err(ComponentError::InterruptContextForbidden)
    );
    assert_eq!(
        pivot.begin_enter_component(&mut pool, owner, s0, 0x1000, 1, 0, false, 1024),
        Err(ComponentError::InsufficientStackMargin)
    );
    assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
    assert_eq!(pivot.depth(), 0);

    // 2. Inject interruption at EVERY ownership-change phase and verify:
    //    - core_depth == 0 abandons immediately, fencing holds until rendezvous;
    //    - core_depth > 0 defers across the protected core call and abandons on exit;
    //    - retired stack CANNOT return or resume;
    //    - stack with ref_count > 0 CANNOT be reused until final reference releases.
    for target_phase in [
        TransitionPhase::EnteringComponent,
        TransitionPhase::InComponent,
        TransitionPhase::PivotingToCore,
        TransitionPhase::InCoreCall,
        TransitionPhase::ReturningToComponent,
    ] {
        let mut pool = ComponentStackPool::new();
        let mut pivot = ComponentPivot::new();
        let owner = key(42, 1);
        let next = key(99, 1);
        let stack = pool.acquire(owner).expect("acquire stack");
        // Sibling reference keeps the stack pinned across abandonment until rendezvous.
        let pin = pool.add_ref(stack).unwrap();
        pool.record_hold(owner, 1001).unwrap();
        pool.record_hold(owner, 1002).unwrap();

        pivot
            .begin_enter_component(&mut pool, owner, stack, 0xCAFE_0000, 7, 0, false, 8192)
            .unwrap();
        if target_phase != TransitionPhase::EnteringComponent {
            pivot.finish_enter_component(&pool).unwrap();
        }
        if matches!(
            target_phase,
            TransitionPhase::PivotingToCore
                | TransitionPhase::InCoreCall
                | TransitionPhase::ReturningToComponent
        ) {
            pivot.begin_pivot_to_core(&pool, 8192).unwrap();
        }
        if matches!(
            target_phase,
            TransitionPhase::InCoreCall | TransitionPhase::ReturningToComponent
        ) {
            pivot.enter_core_body(&pool).unwrap();
        }
        if target_phase == TransitionPhase::ReturningToComponent {
            assert_eq!(pivot.finish_core_call(&mut pool), Ok(None));
        }

        assert_eq!(pivot.phase(), target_phase);

        let report = match pivot.inject_interrupt_or_fault(&mut pool).expect("inject") {
            InterruptDisposition::AbandonedImmediately(r) => {
                assert_ne!(target_phase, TransitionPhase::InCoreCall);
                r
            }
            InterruptDisposition::DeferredAcrossProtectedCoreCall => {
                assert_eq!(target_phase, TransitionPhase::InCoreCall);
                // Holds stay intact while core_depth > 0; abandonment executes cleanly at exit.
                assert_eq!(pool.live_holds(owner), 2);
                pivot
                    .finish_core_call(&mut pool)
                    .expect("finish core call")
                    .expect("deferred abandonment must trigger before resuming component")
            }
        };

        assert_eq!(report.owner, owner);
        assert_eq!(report.abandoned_activations, 1);
        assert_eq!(report.quarantined_holds, 2);
        assert_eq!(report.core_continuation, 0xCAFE_0000);
        assert_eq!(report.saved_root, 7);
        assert_eq!(report.retired_stack, stack);
        assert_eq!(pool.live_holds(owner), 2);
        assert_eq!(
            pool.drain_retired_holds(owner, |_| panic!("release before sibling stop")),
            Err(ComponentError::StackStillReferenced { ref_count: 2 })
        );

        // Retired stack CANNOT return or be re-entered!
        assert_eq!(
            pool.verify_resumable(stack),
            Err(ComponentError::RetiredStackCannotReturn)
        );
        assert_eq!(
            pivot.begin_enter_component(&mut pool, next, stack, 0x2000, 1, 0, false, 8192),
            Err(ComponentError::RetiredStackCannotReturn)
        );

        // Referenced retired stack CANNOT be reused while ref_count > 0!
        assert_eq!(
            pool.try_reuse_slot(stack.slot(), next),
            Err(ComponentError::StackStillReferenced { ref_count: 2 })
        );
        pool.release_ref(pin).unwrap();
        assert_eq!(
            pool.try_reuse_slot(stack.slot(), next),
            Err(ComponentError::StackStillReferenced { ref_count: 1 })
        );
        let mut released = Vec::new();
        assert_eq!(
            pool.drain_retired_holds(owner, |id| released.push(id)),
            Ok(2)
        );
        assert_eq!(pool.live_holds(owner), 0);
        assert_eq!(
            pool.drain_retired_holds(owner, |id| released.push(id)),
            Ok(0)
        );
        assert_eq!(released, [1001, 1002]);
        let mut bytes = [0xaa_u8; 4096];
        pool.reclaim(stack, |handle| {
            assert_eq!(handle, stack);
            bytes.fill(0);
            Ok(())
        })
        .unwrap();
        assert_eq!(bytes, [0; 4096]);
        assert_eq!(pool.active_count(), 0);
        let reused = pool
            .try_reuse_slot(stack.slot(), next)
            .expect("reuse after zero refs");
        assert!(reused.generation() > stack.generation());
        // Old handle stays permanently invalid even after slot reuse.
        let live = pool.verify_resumable(reused);
        let stale = pool.verify_resumable(stack);
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            let generation = reused.generation();
            println!("row=g1-observation {run} active-{target_phase:?} {generation} 0 {live:?}");
            println!("row=g1-observation {run} stale-{target_phase:?} {generation} 1 {stale:?}");
        }
        assert_eq!(live, Ok(()));
        assert_eq!(stale, Err(ComponentError::RetiredStackCannotReturn));
    }
}

#[test]
fn fos_3ujm_nested_faults_preserve_other_owners_and_deferred_stops() {
    let a = key(9, 4);
    let b = key(8, 1);
    for fault_middle in [false, true] {
        let mut pool = ComponentStackPool::new();
        let mut pivot = ComponentPivot::new();
        let outer = pool.acquire(a).unwrap();
        let middle = pool.acquire(b).unwrap();
        let inner = pool.acquire(a).unwrap();
        pool.record_hold(a, 41).unwrap();
        pool.record_hold(b, 42).unwrap();
        for (owner, stack, pc) in [(a, outer, 0x1111), (b, middle, 0x2222)] {
            pivot
                .begin_enter_component(&mut pool, owner, stack, pc, pc << 32, 0, false, 8192)
                .unwrap();
            pivot.finish_enter_component(&pool).unwrap();
            pivot.begin_pivot_to_core(&pool, 8192).unwrap();
            pivot.enter_core_body(&pool).unwrap();
        }
        pivot
            .begin_enter_component(&mut pool, a, inner, 0x3333, 3, 0, false, 8192)
            .unwrap();
        assert_eq!(pivot.core_depth(), 0);
        let InterruptDisposition::AbandonedImmediately(report) =
            pivot.inject_interrupt_or_fault(&mut pool).unwrap()
        else {
            panic!("outer callback masked a nested fault");
        };
        assert_eq!(report.core_continuation, 0x3333);
        assert_eq!(report.abandoned_activations, 1);
        assert_eq!(pivot.depth(), 2);
        assert_eq!(pivot.core_depth(), 1);
        assert_eq!(pivot.phase(), TransitionPhase::InCoreCall);
        assert_eq!(
            pool.verify_resumable(outer),
            Err(ComponentError::RetiredStackCannotReturn)
        );
        assert_eq!(pool.verify_resumable(middle), Ok(()));
        assert_eq!(
            pool.drain_retired_holds(a, |_| panic!("outer is still attached")),
            Err(ComponentError::InstanceStillActive)
        );
        if fault_middle {
            let fresh = key(3, 1);
            let other = pool.acquire(fresh).unwrap();
            for _ in 0..2 {
                assert_eq!(
                    pivot.inject_interrupt_or_fault(&mut pool),
                    Ok(InterruptDisposition::DeferredAcrossProtectedCoreCall)
                );
            }
            assert_eq!(
                pivot.begin_enter_component(&mut pool, fresh, other, 0x4444, 4, 0, false, 8192),
                Err(ComponentError::StopPending)
            );
            assert_eq!(
                pool.record_hold(b, 43),
                Err(ComponentError::InstanceAlreadyFaulted)
            );
            let report = pivot.finish_core_call(&mut pool).unwrap().unwrap();
            assert_eq!(report.core_continuation, 0x2222);
            assert_eq!(report.owner, b);
            assert!(pool.is_faulted(b));
        } else {
            assert_eq!(pivot.finish_core_call(&mut pool), Ok(None));
            pivot.resume_component(&pool).unwrap();
            assert_eq!(pivot.exit_component_clean(&mut pool).unwrap().stack, middle);
            assert!(!pool.is_faulted(b));
        }
        assert!(pool.is_faulted(a));
        let report = pivot.finish_core_call(&mut pool).unwrap().unwrap();
        assert_eq!(report.owner, a);
        assert_eq!(report.core_continuation, 0x1111);
        assert_eq!(report.saved_root, 0x1111_0000_0000);
        assert_eq!(report.retired_stack, outer);
        assert_eq!(pivot.depth(), 0);
        assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
        assert_eq!(pool.drain_retired_holds(a, |id| assert_eq!(id, 41)), Ok(1));
        assert_eq!(pool.live_holds(b), 1);
        assert_eq!(pool.acquire(a), Err(ComponentError::InstanceAlreadyFaulted));
        assert_eq!(pool.is_faulted(b), fault_middle);
    }
}

#[test]
fn fos_c288_user_unwind_stops_at_protected_boundary_and_rejects_corrupt_tables() {
    let entries = [
        UnwindEntry {
            pc_start: 0x0010_0000,
            pc_end: 0x0010_0100,
            cfa_offset: 32,
            destructor_id: 101,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x0010_0100,
            pc_end: 0x0010_0200,
            cfa_offset: 48,
            destructor_id: 202,
            kind: UnwindFrameKind::User,
        },
        UnwindEntry {
            pc_start: 0x0010_0200,
            pc_end: 0x0010_0300,
            cfa_offset: 64,
            destructor_id: 999, // Must NEVER execute at ProtectedBoundary!
            kind: UnwindFrameKind::ProtectedBoundary,
        },
    ];
    let mut buf = [0u8; UNWIND_HEADER_BYTES + 3 * UNWIND_ENTRY_BYTES];
    let len = UserUnwindTable::encode(&entries, &mut buf).expect("encode");
    assert_eq!(len, buf.len());
    let table = UserUnwindTable::parse(&buf).expect("parse clean table");

    let frames = [
        UserStackFrame {
            pc: 0x0010_0120,
            sp: 0x7000_0000,
        },
        UserStackFrame {
            pc: 0x0010_0040,
            sp: 0x7000_0030,
        },
        UserStackFrame {
            pc: 0x0010_0210,
            sp: 0x7000_0050,
        },
    ];

    // 1. Privileged unwinding is unconditionally forbidden.
    let mut ran = [0u16; 4];
    let mut ran_n = 0usize;
    assert_eq!(
        UserUnwinder::unwind(&table, &frames, true, |id| {
            ran[ran_n] = id;
            ran_n += 1;
            DestructorResult::Completed
        }),
        Err(UnwindError::PrivilegedUnwindForbidden)
    );
    assert_eq!(ran_n, 0);

    // 2. Clean user unwind through two user frames stops at ProtectedBoundary with exact destructor count.
    let outcome = UserUnwinder::unwind(&table, &frames, false, |id| {
        ran[ran_n] = id;
        ran_n += 1;
        DestructorResult::Completed
    })
    .expect("clean unwind");
    assert_eq!(
        outcome,
        UnwindOutcome::StoppedAtProtectedBoundary {
            unwound_frames: 2,
            destructors_run: 2,
            boundary_pc: 0x0010_0210,
        }
    );
    assert_eq!(&ran[..ran_n], &[202, 101]);

    // 3. Double panic inside first destructor aborts immediately without running second destructor.
    let mut ran2 = [0u16; 4];
    let mut ran2_n = 0usize;
    let double = UserUnwinder::unwind(&table, &frames, false, |id| {
        ran2[ran2_n] = id;
        ran2_n += 1;
        DestructorResult::Panicked
    })
    .expect("double panic abort");
    assert_eq!(
        double,
        UnwindOutcome::AbortedDoublePanic {
            unwound_frames: 1,
            destructors_run: 1,
            panicking_destructor_id: 202,
        }
    );
    assert_eq!(&ran2[..ran2_n], &[202]);

    // 4. Cyclic/non-monotone stack chain rejected before running any destructor.
    let cyclic = [
        UserStackFrame {
            pc: 0x0010_0120,
            sp: 0x7000_0050,
        },
        UserStackFrame {
            pc: 0x0010_0040,
            sp: 0x7000_0050,
        },
    ];
    let mut ran3 = 0usize;
    assert_eq!(
        UserUnwinder::unwind(&table, &cyclic, false, |_| {
            ran3 += 1;
            DestructorResult::Completed
        }),
        Err(UnwindError::CyclicOrTooDeepChain)
    );
    assert_eq!(ran3, 0);

    // 5. Corrupt-table negative controls: bad magic, truncated bytes, overlapping PCs, bad kind, bad CFA.
    let mut bad_magic = buf;
    bad_magic[0] ^= 0xFF;
    assert_eq!(
        UserUnwindTable::parse(&bad_magic).err(),
        Some(UnwindError::CorruptTableMagic)
    );
    assert_eq!(
        UserUnwindTable::parse(&buf[..buf.len() - 1]).err(),
        Some(UnwindError::CorruptTableLength)
    );
    let mut bad_kind = buf;
    bad_kind[UNWIND_HEADER_BYTES + 22] = 9;
    assert_eq!(
        UserUnwindTable::parse(&bad_kind).err(),
        Some(UnwindError::CorruptFrameKind)
    );
    let mut bad_cfa = buf;
    bad_cfa[UNWIND_HEADER_BYTES + 16..UNWIND_HEADER_BYTES + 20]
        .copy_from_slice(&7u32.to_le_bytes());
    assert_eq!(
        UserUnwindTable::parse(&bad_cfa).err(),
        Some(UnwindError::CorruptCfaOffset)
    );
    let overlap_entries = [
        entries[0],
        UnwindEntry {
            pc_start: 0x0010_0080, // overlaps entry 0!
            pc_end: 0x0010_0200,
            cfa_offset: 48,
            destructor_id: 202,
            kind: UnwindFrameKind::User,
        },
    ];
    let mut overlap_buf = [0u8; UNWIND_HEADER_BYTES + 2 * UNWIND_ENTRY_BYTES];
    UserUnwindTable::encode(&overlap_entries, &mut overlap_buf).unwrap();
    assert_eq!(
        UserUnwindTable::parse(&overlap_buf).err(),
        Some(UnwindError::CorruptEntryOrderOrOverlap)
    );
}
