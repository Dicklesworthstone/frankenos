//! FRM.04 G1 (`fos-gmu0o.8`): drive the real `fos-frame-mm::BootFrames`
//! allocator and `fos-frame-sync::IrqSpinLock` under `fos-lab` multi-CPU
//! schedules, complete symmetry-reduced 4-frame/2-CPU exploration, and all four
//! seeded allocator fault controls.
#![forbid(unsafe_code)]

use fos_fuzz::frm04::{
    DEFAULT_EXHAUSTIVE_DEPTH, DEFAULT_OPS_PER_SEED, DEFAULT_SEEDS, run_exhaustive_small_case,
    run_lab_multicpu_campaign, run_seeded_fault_controls,
};

#[test]
fn fos_gmu0o_8_exhaustive_small_case_4_frames_2_cpus_symmetry_reduced() {
    let report = run_exhaustive_small_case(DEFAULT_EXHAUSTIVE_DEPTH);
    assert!(
        report.passed(),
        "exhaustive small case failed: {report:?}"
    );
    // C(4 + 6 - 1, 4) = C(9, 4) = 126 distinct canonical states under frame S_4 symmetry.
    assert_eq!(report.distinct_states, 126);
    assert!(report.complete_closure);
    assert_eq!(report.drained_states_verified, 126);
    assert_eq!(report.leaks, 0);
    assert_eq!(report.double_frees, 0);
    assert_eq!(report.shared_frames, 0);
    assert_eq!(report.quarantine_reuses, 0);
    assert!(report.transitions_checked >= 1000);
    assert!(report.lock_acquires > 0);
}

#[test]
fn fos_gmu0o_8_lab_multicpu_seeded_campaign_with_ram_above_512m() {
    let report_2 = run_lab_multicpu_campaign(DEFAULT_SEEDS, DEFAULT_OPS_PER_SEED, 2);
    assert!(
        report_2.passed(),
        "2-CPU lab campaign failed: {report_2:?}"
    );
    assert!(report_2.total_ops >= 8192);
    assert!(report_2.high_ram_ops > 0);
    assert!(report_2.overflow_extent_ops > 0);
    assert!(report_2.double_frees_refused > 0);
    assert_eq!(report_2.shared_frames, 0);
    assert_eq!(report_2.quarantine_reuses, 0);
    assert_eq!(report_2.leaks, 0);
    assert!(report_2.lock_stats.acquires > 0);
    assert!(report_2.lock_stats.contended > 0);
    assert_eq!(report_2.lock_stats.irq_violations, 0);

    let report_4 = run_lab_multicpu_campaign(16, DEFAULT_OPS_PER_SEED, 4);
    assert!(
        report_4.passed(),
        "4-CPU lab campaign failed: {report_4:?}"
    );
    assert!(report_4.high_ram_ops > 0);
    assert_eq!(report_4.leaks, 0);
}

#[test]
fn fos_gmu0o_8_all_four_seeded_allocator_faults_are_caught() {
    let report = run_seeded_fault_controls();
    assert!(
        report.passed(),
        "seeded fault controls missed a defect: {report:?}"
    );
    let names: Vec<&str> = report.controls.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        vec![
            "frame_returned_twice",
            "missing_lock",
            "quarantined_frame_reused",
            "interrupt_while_lock_held",
        ]
    );
    for ctrl in &report.controls {
        assert!(ctrl.caught, "control {} missed: {}", ctrl.name, ctrl.diagnostic);
    }
}
