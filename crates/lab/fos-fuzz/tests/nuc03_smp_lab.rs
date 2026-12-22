//! `NUC.03` G1 (`fos-gmu0o.3.2`) `fos-lab` multi-CPU seeded campaign and fault controls.
#![forbid(unsafe_code)]

use fos_fuzz::nuc03_smp::{
    DEFAULT_SMP_CPU_COUNTS, DEFAULT_SMP_LAB_SEEDS, run_nuc03_smp_fault_controls,
    run_nuc03_smp_lab_campaign,
};

#[test]
fn fos_gmu0o_3_2_lab_seeded_multicpu_campaign_and_offline_topology() {
    let report = run_nuc03_smp_lab_campaign(DEFAULT_SMP_LAB_SEEDS, &DEFAULT_SMP_CPU_COUNTS);
    assert!(
        report.passed(),
        "NUC.03 SMP lab campaign failed: {report:?}"
    );
    assert_eq!(report.per_count.len(), DEFAULT_SMP_CPU_COUNTS.len());
    for entry in &report.per_count {
        assert!(entry.passed, "CPU count {} failed: {entry:?}", entry.cpus);
        assert_eq!(entry.unique_queue_locks, entry.cpus);
        assert_eq!(entry.seeds_run, DEFAULT_SMP_LAB_SEEDS);
        if entry.cpus >= 2 {
            assert!(
                entry.total_migrations > 0,
                "expected migrations on {} CPUs",
                entry.cpus
            );
        }
    }
    assert!(report.offline_topology_passed);
    assert!(report.deterministic_replay_passed);
}

#[test]
fn fos_gmu0o_3_2_lab_catches_all_three_seeded_smp_scheduler_faults() {
    let report = run_nuc03_smp_fault_controls();
    assert!(
        report.passed(),
        "NUC.03 SMP lab fault controls missed a defect: {report:?}"
    );
    let names: Vec<&str> = report.controls.iter().map(|c| c.name).collect();
    assert_eq!(
        names,
        vec!["dropped_wake", "double_queued", "unlocked_shared_counter"]
    );
    for ctrl in &report.controls {
        assert!(ctrl.caught, "control {} missed: {}", ctrl.name, ctrl.diagnostic);
    }
}
