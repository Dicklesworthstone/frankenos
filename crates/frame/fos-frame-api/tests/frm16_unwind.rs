//! `FRM.16` (`fos-odegf`, `fos-3ujm`, `fos-c288`) unit & negative-control test suite.
//!
//! Exercises component stack-pivot interruption at every ownership change, retired-stack
//! return refusal, referenced-stack reuse refusal, allocation-free exactly-once hold
//! retirement, user-only unwinding through two user frames into a protected boundary,
//! corrupt-table refusal, double-panic abort, and privileged-unwind prohibition.

use fos_frame_api::unwind::{
    ComponentError, ComponentPivot, ComponentStackPool, CoreHoldLedger, DestructorResult,
    InterruptDisposition, TransitionPhase, UNWIND_ENTRY_BYTES, UNWIND_HEADER_BYTES, UnwindEntry,
    UnwindError, UnwindFrameKind, UnwindOutcome, UserStackFrame, UserUnwindTable, UserUnwinder,
};

#[test]
fn fos_3ujm_interrupt_stack_pivot_at_every_ownership_change() {
    // 1. Preconditions refuse held core lock, interrupt context, and tiny stack margin.
    let mut pool = ComponentStackPool::new();
    let mut pivot = ComponentPivot::new();
    let s0 = pool.acquire(1).expect("stack 0");
    assert_eq!(
        pivot.begin_enter_component(&pool, 1, 1, s0, 0x1000, 1, 1, false, 8192),
        Err(ComponentError::CoreLockHeld)
    );
    assert_eq!(
        pivot.begin_enter_component(&pool, 1, 1, s0, 0x1000, 1, 0, true, 8192),
        Err(ComponentError::InterruptContextForbidden)
    );
    assert_eq!(
        pivot.begin_enter_component(&pool, 1, 1, s0, 0x1000, 1, 0, false, 1024),
        Err(ComponentError::InsufficientStackMargin)
    );
    assert_eq!(pivot.phase(), TransitionPhase::CoreIdle);
    assert_eq!(pivot.depth(), 0);

    // 2. Inject interruption at EVERY ownership-change phase and verify:
    //    - core_depth == 0 abandons immediately, retiring holds exactly once;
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
        let mut holds = CoreHoldLedger::new();
        let mut pivot = ComponentPivot::new();
        let instance_id = 42;
        let stack = pool.acquire(instance_id).expect("acquire stack");
        // Sibling reference keeps the stack pinned across abandonment until rendezvous.
        assert_eq!(pool.add_ref(stack), Ok(2));
        holds.record_hold(instance_id, 1001).unwrap();
        holds.record_hold(instance_id, 1002).unwrap();

        pivot
            .begin_enter_component(&pool, instance_id, 1, stack, 0xCAFE_0000, 7, 0, false, 8192)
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
            pivot.begin_pivot_to_core(8192).unwrap();
        }
        if matches!(
            target_phase,
            TransitionPhase::InCoreCall | TransitionPhase::ReturningToComponent
        ) {
            pivot.enter_core_body().unwrap();
        }
        if target_phase == TransitionPhase::ReturningToComponent {
            assert_eq!(pivot.finish_core_call(&mut pool, &mut holds), Ok(None));
        }

        assert_eq!(pivot.phase(), target_phase);

        let report = match pivot
            .inject_interrupt_or_fault(&mut pool, &mut holds)
            .expect("inject")
        {
            InterruptDisposition::AbandonedImmediately(r) => {
                assert_ne!(target_phase, TransitionPhase::InCoreCall);
                r
            }
            InterruptDisposition::DeferredAcrossProtectedCoreCall => {
                assert_eq!(target_phase, TransitionPhase::InCoreCall);
                // Holds stay intact while core_depth > 0; abandonment executes cleanly at exit.
                assert_eq!(holds.live_holds(instance_id), 2);
                pivot
                    .finish_core_call(&mut pool, &mut holds)
                    .expect("finish core call")
                    .expect("deferred abandonment must trigger before resuming component")
            }
        };

        assert_eq!(report.instance_id, instance_id);
        assert_eq!(report.abandoned_activations, 1);
        assert_eq!(report.retired_holds, 2);
        assert_eq!(report.core_continuation, 0xCAFE_0000);
        assert_eq!(report.saved_root, 7);
        assert_eq!(report.retired_stack, stack);
        assert_eq!(holds.live_holds(instance_id), 0);
        assert_eq!(holds.total_retirements, 2);
        // Second retire must be a zero-op (no double release!).
        assert_eq!(holds.retire_instance_holds(instance_id), 0);
        assert_eq!(holds.total_retirements, 2);

        // Retired stack CANNOT return or be re-entered!
        assert_eq!(
            pool.verify_resumable(stack),
            Err(ComponentError::RetiredStackCannotReturn)
        );
        assert_eq!(
            pivot.begin_enter_component(&pool, 99, 1, stack, 0x2000, 1, 0, false, 8192),
            Err(ComponentError::RetiredStackCannotReturn)
        );

        // Referenced retired stack CANNOT be reused while ref_count > 0!
        assert_eq!(
            pool.try_reuse_slot(stack.slot, 99),
            Err(ComponentError::StackStillReferenced { ref_count: 2 })
        );
        assert_eq!(pool.release_ref(stack), Ok(false));
        assert_eq!(
            pool.try_reuse_slot(stack.slot, 99),
            Err(ComponentError::StackStillReferenced { ref_count: 1 })
        );
        // Releasing the final reference scrubs and returns the slot to Free.
        assert_eq!(pool.release_ref(stack), Ok(true));
        assert_eq!(pool.active_count(), 0);
        let reused = pool
            .try_reuse_slot(stack.slot, 99)
            .expect("reuse after zero refs");
        assert!(reused.generation > stack.generation);
        // Old handle stays permanently invalid even after slot reuse.
        assert_eq!(
            pool.verify_resumable(stack),
            Err(ComponentError::RetiredStackCannotReturn)
        );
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
