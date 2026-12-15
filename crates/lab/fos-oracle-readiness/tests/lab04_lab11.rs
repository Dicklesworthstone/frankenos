//! Focused unit controls for `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0
//! (`fos-3iml4`, `fos-vfw`, `fos-1iq`, `fos-lt0`, `fos-ofj`) against the real
//! `fos-reference::Model` and `fos-lab::oracle::check`.
#![forbid(unsafe_code)]

use fos_oracle_readiness::{
    CensusDrift, VALID_PAGE_SIZES, first_census_break, run_fos_1iq_double_refund,
    run_fos_lt0_controls, run_fos_lt0_rehome, run_fos_lt0_revoked_ancestor, run_fos_ofj_controls,
    run_fos_vfw_foreign_reference_survival, run_fos_vfw_omitted_retained_mapping,
    run_hand_worked_12_unit_trace,
};

#[test]
fn fos_t6oo6_hand_worked_12_unit_trace_passes_at_4k_and_16k_with_tombstone_check() {
    for page_size in VALID_PAGE_SIZES {
        let rep1 = run_hand_worked_12_unit_trace(page_size).expect("hand-worked trace must pass");
        let rep2 = run_hand_worked_12_unit_trace(page_size).expect("replay must pass");
        assert_eq!(rep1.page_size, page_size);
        assert_eq!(rep1.root_free, 10);
        assert_eq!(rep1.root_spent, 2);
        assert_eq!(rep1.root_escrow, 0);
        assert_eq!(rep1.child_live_resources, 0);
        assert!(rep1.child_tombstone_verified);
        assert_eq!(rep1.closed_tombstones, 1);
        assert_eq!(rep1.trace_sha256, rep2.trace_sha256);
    }
    assert!(run_hand_worked_12_unit_trace(8192).is_err());
}

#[test]
fn fos_vfw_live_census_and_foreign_reference_survival() {
    run_fos_vfw_foreign_reference_survival().expect("foreign ref must survive sender release");
    for page_size in VALID_PAGE_SIZES {
        let rep = run_fos_vfw_omitted_retained_mapping(page_size).expect("fos-vfw control");
        assert!(rep.detected, "omitted retained mapping must be caught");
        assert_eq!(rep.missing_owner, Some(2));
        assert_eq!(rep.observed_fault, "Budget");

        // The census is checked after every step of the foreign-reference trace.
        let clean = first_census_break(page_size, None).expect("clean walk");
        assert_eq!(
            clean, None,
            "page {page_size}: the clean trace broke the census"
        );
        let first = |at, region, delta| {
            first_census_break(page_size, Some(CensusDrift { at, region, delta }))
                .expect("walk")
                .unwrap_or_else(|| panic!("page {page_size}: drift at step {at} went unseen"))
        };
        // Unmatched retirement: releasing the sender's entry (step 6) retires a second,
        // nonexistent entry. The walk stops there, naming the sender's region.
        let retire = first(6, 1, -1);
        assert_eq!((retire.step, retire.owner), (6, 1), "{retire:?}");
        assert_eq!((retire.expected, retire.observed), (1, 0), "{retire:?}");
        assert!(retire.oracle_fault.is_some(), "oracle missed {retire:?}");
        // Untracked reference: the transfer (step 5) never reaches the receiver's census.
        let untracked = first(5, 2, -1);
        assert_eq!((untracked.step, untracked.owner), (5, 2), "{untracked:?}");
        assert!(
            untracked.oracle_fault.is_some(),
            "oracle missed {untracked:?}"
        );
        // At its first occurrence: a drift seeded at any step is reported at that step,
        // never earlier and never later.
        for at in 1..=7 {
            let hit = first(at, 1, 1);
            assert_eq!((hit.step, hit.owner), (at, 1), "{hit:?}");
        }
    }
}

#[test]
fn fos_1iq_budget_terms_and_double_refund_detection() {
    for page_size in VALID_PAGE_SIZES {
        let rep = run_fos_1iq_double_refund(page_size).expect("fos-1iq control");
        assert!(rep.detected, "double refund must be caught immediately");
        assert_eq!(rep.observed_fault, "Budget");
    }
}

#[test]
fn fos_lt0_attenuated_transferred_handle_and_obsolete_generation_controls() {
    for page_size in VALID_PAGE_SIZES {
        let (revived, stale_gen) = run_fos_lt0_controls(page_size).expect("fos-lt0 controls");
        assert!(revived.detected, "revived rights must trip Rights oracle");
        assert_eq!(revived.observed_fault, "Rights");
        assert_eq!(revived.failing_step, 5);
        assert!(
            stale_gen.detected,
            "obsolete generation after slot reuse must trip Authority oracle"
        );
        assert_eq!(stale_gen.observed_fault, "Authority");
        // Both vacant slots are filled before the stale read, at steps 7 and 8.
        assert_eq!(stale_gen.failing_step, 9);
        assert_eq!(
            stale_gen.trace_sha256,
            fos_oracle_readiness::sha256::sha256_hex(
                format!("fos-lt0|obsolete-gen|page={page_size}|step=9|fault=Authority").as_bytes()
            )
        );

        // Revoked-ancestor reuse: the moved child's first use after the ancestor's revoke
        // is refused; a forged success there and an un-revoke at the revoke are both caught
        // at that step.
        let (forged_read, unrevoked) =
            run_fos_lt0_revoked_ancestor(page_size).expect("fos-lt0 revoked-ancestor control");
        assert!(forged_read.detected, "{forged_read:?}");
        assert_eq!(forged_read.failing_step, 7);
        assert!(unrevoked.detected, "{unrevoked:?}");
        assert_eq!(unrevoked.failing_step, 6);

        // Valid rehome with unchanged holder and rights (`fos-3xbya`), plus seeded
        // missing-right, forged-holder, omitted-home, unfunded, and closing controls.
        let rehome_reports = run_fos_lt0_rehome(page_size).expect("fos-lt0 rehome controls");
        for (rep, expected_step, expected_fault) in rehome_reports
            .iter()
            .zip([9, 10, 10, 14, 16])
            .zip(["Authority", "Rights", "Ownership", "Budget", "Phase"])
            .map(|((r, s), f)| (r, s, f))
        {
            assert!(rep.detected, "{rep:?}");
            assert_eq!(rep.failing_step, expected_step, "{rep:?}");
            assert_eq!(rep.observed_fault, expected_fault, "{rep:?}");
        }
    }
}

#[test]
fn fos_ofj_quiescence_and_obligation_linearity_controls() {
    for page_size in VALID_PAGE_SIZES {
        let (past_close, dup_settle, active_guest) =
            run_fos_ofj_controls(page_size).expect("fos-ofj controls");
        assert!(
            past_close.detected,
            "obligation retained past Closed must be caught"
        );
        assert!(
            dup_settle.detected,
            "duplicate obligation settlement must trip Settlement oracle"
        );
        assert_eq!(dup_settle.observed_fault, "Settlement");
        assert!(
            active_guest.detected,
            "premature finalize with active guest must trip Quiescence oracle"
        );
        assert_eq!(active_guest.observed_fault, "Quiescence");
    }

    // `LAB.04 G1 readiness` (`fos-qpdoa`: `fos-xrf8`, `fos-1t1z`): verify all 15 frozen G1 cases
    // deterministically and prove every seeded defect stops at its exact first invalid transition!
    for &case_id in fos_oracle_readiness::g1::FROZEN_G1_CASE_IDS {
        let rep1 = fos_oracle_readiness::g1::run_g1_case(case_id).expect("G1 case runs");
        let rep2 = fos_oracle_readiness::g1::run_g1_case(case_id).expect("G1 replay runs");
        assert!(rep1.passed, "G1 case `{case_id}` failed: {rep1:?}");
        assert_eq!(rep1.trace_sha256, rep2.trace_sha256, "replay determinism");
        if rep1.expects_fault {
            assert!(
                rep1.failing_step.is_some() && rep1.observed_fault.is_some(),
                "seeded fault `{case_id}` must report failing_step and observed_fault"
            );
        } else {
            assert_eq!(rep1.failing_step, None);
            assert_eq!(rep1.observed_fault, None);
        }
    }
    assert!(fos_oracle_readiness::g1::run_g1_case("unknown-case").is_err());
}
