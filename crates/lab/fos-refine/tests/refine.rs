//! Differential refinement and `LAB.04` kernel-oracle test suite for `NUC.01` + `NUC.02`.
#![forbid(unsafe_code)]

#[cfg(not(miri))]
use fos_refine::OBJECTS_V1_SEEDS;
use fos_refine::{
    run_funded_guests_grace_differential, run_hand_worked_and_seeded_faults,
    run_objects_v1_differential,
};

#[cfg(miri)]
const TEST_SEEDS: u64 = 4;
#[cfg(not(miri))]
const TEST_SEEDS: u64 = OBJECTS_V1_SEEDS;

#[test]
fn nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04() {
    run_hand_worked_and_seeded_faults().unwrap();
}

#[test]
fn nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04() {
    run_funded_guests_grace_differential().unwrap();
}

#[test]
fn nuc01_nuc02_objects_v1_differential_campaign_matches_reference_and_passes_lab04() {
    let stats = run_objects_v1_differential(TEST_SEEDS, 4096).unwrap();
    assert_eq!(stats.seeds, TEST_SEEDS);
    assert_eq!(stats.total_steps, TEST_SEEDS * 64);
    assert!(stats.commits > 0 && stats.aborts > 0);
    assert!(stats.home_first_revoked > 0 && stats.receiver_first_stale > 0);
}
