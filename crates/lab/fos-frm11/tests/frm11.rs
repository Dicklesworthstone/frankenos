//! `FRM.11` G0 focused unit controls (`fos-m69`, `fos-tdm`, `fos-g2vf3`).
//! Every test here also executes cleanly under `cargo miri test` with multi-seed weak-memory emulation!
#![forbid(unsafe_code)]

use fos_frm11::{
    BoundedRing, CoverageDisposition, MIRI_SURFACE_TABLE, crc32c_scalar,
    exercise_release_acquire_publication, expected_g0_kani_pin, internet_checksum_scalar,
    page_table_index, run_bounded_exhaustive_check, run_simd_selftest, verify_kani_pin,
};

#[test]
fn fos_m69_miri_surface_dispositions_and_release_acquire_publication() {
    let miri_count = MIRI_SURFACE_TABLE
        .iter()
        .filter(|r| r.disposition == CoverageDisposition::MiriExecutable)
        .count();
    let hw_count = MIRI_SURFACE_TABLE
        .iter()
        .filter(|r| r.disposition == CoverageDisposition::HardwareOnlyAlternateChecker)
        .count();
    assert!(miri_count >= 3 && hw_count >= 3);
    assert!(
        MIRI_SURFACE_TABLE
            .iter()
            .all(|r| !r.miri_substitutes_qualify_hardware && !r.alternate_checker.is_empty())
    );
    let val = exercise_release_acquire_publication(0xdead_beef_cafe_0001)
        .expect("Release/Acquire publication must pass under Miri");
    assert_eq!(val, 0xdead_beef_cafe_0001);
}

#[test]
fn fos_tdm_bounded_models_pass_clean_and_catch_weakened_guard_plus_pin_checks() {
    // 1. Clean bounded check passes with non-zero coverage across page tables, rings, and frame FSM.
    let clean = run_bounded_exhaustive_check(5, false);
    assert_eq!(clean.status, "passed");
    assert!(
        clean.transitions_checked > 0 && clean.pt_cases_checked > 0 && clean.ring_cases_checked > 0
    );
    assert!(clean.counterexample.is_none());

    // 2. Weakened-guard negative control (`fos-tdm`) MUST produce a counterexample!
    let weakened = run_bounded_exhaustive_check(5, true);
    assert_eq!(weakened.status, "failed");
    assert!(
        weakened
            .counterexample
            .as_deref()
            .is_some_and(|c| c.contains("Free --[Map]--> Mapped")),
        "expected Free -> Mapped counterexample, got {:?}",
        weakened.counterexample
    );

    // 3. Kani tool-pin verification rejects stale pin, weakened unwind bound, and vacuous receipts.
    let exp = expected_g0_kani_pin("deadbeef");
    assert_eq!(exp.unwind_bound, 6);
    assert!(verify_kani_pin(&exp, &exp, 2).valid);
    assert_eq!(verify_kani_pin(&exp, &exp, 0).code, "VacuousProof");
    let mut weak_unwind = exp.clone();
    weak_unwind.unwind_bound = exp.unwind_bound - 1;
    assert_eq!(
        verify_kani_pin(&exp, &weak_unwind, 2).code,
        "InsufficientUnwindBound"
    );
    let mut stale = exp.clone();
    stale.cbmc_solver = "cbmc-5.0-stale".to_string();
    assert_eq!(verify_kani_pin(&exp, &stale, 2).code, "StaleToolPin");
    // Vacuous depth=0 bounded check must fail closed even with weaken_guard=true.
    let zero_depth = run_bounded_exhaustive_check(0, true);
    assert_eq!(zero_depth.status, "failed");
    assert!(zero_depth.counterexample.is_some());

    // 4. Page-table and ring boundary sanity.
    assert_eq!(page_table_index(0x0000_0000_0020_1000, 4096, 0), Ok(1));
    assert_eq!(page_table_index(0x0000_0000_0020_1000, 4096, 1), Ok(1));
    assert!(BoundedRing::new(3).is_err());

    // 5. `fos-d38ur` (FRM.11 G1 readiness): ring generation change between validation and commit
    //    is caught by the sound guard, exposed by the weakened-guard negative control, allocator+
    //    translation retirement catches stale reuse, and Miri-excluded instructions are listed per ISA!
    let clean_ring = fos_frm11::run_g1_ring_generation_harness(false, false);
    assert_eq!(clean_ring.status, "passed");
    assert_eq!(clean_ring.slots_checked, 4);
    let mut double_commit = fos_frm11::GenerationGuardedRing::new(2).expect("cap=2");
    let tok = double_commit.acquire_and_validate(0, 7).expect("acquire");
    assert!(double_commit.commit(tok, true).is_ok());
    assert_eq!(double_commit.commit(tok, true), Err("SlotNotInUse"));
    let tok2 = double_commit.acquire_and_validate(0, 7).expect("reacquire");
    assert_ne!(tok2.validated_generation, tok.validated_generation);
    assert_eq!(
        double_commit.commit(tok, true),
        Err("StaleRingGenerationReuse")
    );
    assert!(double_commit.commit(tok2, true).is_ok());
    // Committed slot clears stale owner_tag, and illegal Retired->Allocated/Allocated->Free transitions are refused.
    assert_eq!(double_commit.slot_meta(0).unwrap().owner_tag, 0);
    assert!(!fos_frm11::independent_frame_safety_property(
        fos_frm11::FrameState::Retired,
        fos_frm11::FrameState::Allocated
    ));
    assert!(!fos_frm11::independent_frame_safety_property(
        fos_frm11::FrameState::Allocated,
        fos_frm11::FrameState::Free
    ));

    let race_caught = fos_frm11::run_g1_ring_generation_harness(true, false);
    assert_eq!(race_caught.status, "passed");
    assert!(race_caught.reuse_caught);
    assert_eq!(race_caught.code, "STALE_RING_GENERATION_CAUGHT");

    let race_bug = fos_frm11::run_g1_ring_generation_harness(true, true);
    assert_eq!(race_bug.status, "failed");
    assert!(!race_bug.reuse_caught);
    assert_eq!(race_bug.code, "RingGenerationReuseBug");
    assert!(race_bug.counterexample.is_some());

    assert_eq!(
        fos_frm11::run_g1_allocator_translation_harness(false).status,
        "passed"
    );
    let stale_tr = fos_frm11::run_g1_allocator_translation_harness(true);
    assert_eq!(stale_tr.status, "failed");
    assert_eq!(stale_tr.code, "StaleTranslationFrameReuse");

    let x86_excl = fos_frm11::MIRI_EXCLUDED_INSTRUCTIONS
        .iter()
        .filter(|r| r.isa == "x86_64")
        .count();
    let arm_excl = fos_frm11::MIRI_EXCLUDED_INSTRUCTIONS
        .iter()
        .filter(|r| r.isa == "aarch64")
        .count();
    assert!(x86_excl >= 3 && arm_excl >= 3);
}

#[test]
fn fos_g2vf3_simd_kat_and_injected_mismatch_fallback_to_scalar() {
    assert_eq!(crc32c_scalar(b"123456789"), 0xe306_9283);
    assert_eq!(
        internet_checksum_scalar(&[0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]),
        0x220d
    );
    #[cfg(not(miri))]
    {
        let big = vec![0xffu8; 131_076];
        assert_eq!(internet_checksum_scalar(&big), 0x0000);
    }

    for isa in ["x86_64", "aarch64"] {
        let ok = run_simd_selftest(isa, false, false).expect("clean selftest");
        assert_eq!(ok.executed_route, ok.cpu_supported_route);
        assert!(ok.kat_passed && ok.differential_passed && ok.fallback_evidence.is_none());

        let fallback =
            run_simd_selftest(isa, false, true).expect("mismatch must fall back cleanly");
        assert_ne!(fallback.cpu_supported_route, "scalar");
        assert_eq!(fallback.executed_route, "scalar");
        assert!(fallback.kat_passed && !fallback.differential_passed);
        assert!(
            fallback
                .fallback_evidence
                .as_deref()
                .is_some_and(|e| e.starts_with("SimdRouteFallback:"))
        );

        let killed = run_simd_selftest(isa, true, false).expect("kill switch must select scalar");
        assert_eq!(killed.executed_route, "scalar");
        assert!(!killed.differential_passed);
    }
    assert!(
        run_simd_selftest("riscv64", false, false).is_err(),
        "unsupported ISA must fail closed"
    );
}
