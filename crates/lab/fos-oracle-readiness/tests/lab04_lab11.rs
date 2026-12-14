//! Focused unit controls for `LAB.11` G0 (`fos-t6oo6`) and `LAB.04` G0
//! (`fos-3iml4`, `fos-vfw`, `fos-1iq`, `fos-lt0`, `fos-ofj`) against the real
//! `fos-reference::Model` and `fos-lab::oracle::check`.
#![forbid(unsafe_code)]

use fos_oracle_readiness::{
    VALID_PAGE_SIZES, run_fos_1iq_double_refund, run_fos_lt0_controls, run_fos_ofj_controls,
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
}
