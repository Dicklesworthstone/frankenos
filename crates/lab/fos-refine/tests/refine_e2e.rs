//! Integrated E2E differential test for `fos-refine`.
#![forbid(unsafe_code)]

use fos_refine::{
    run_funded_guests_grace_differential, run_hand_worked_and_seeded_faults,
    run_objects_v1_differential,
};

#[cfg(miri)]
const E2E_SEEDS: u64 = 4;
#[cfg(not(miri))]
const E2E_SEEDS: u64 = 64;

#[test]
fn refine_e2e_harness_passes_controls() {
    run_hand_worked_and_seeded_faults().unwrap();
    run_funded_guests_grace_differential().unwrap();
    let stats = run_objects_v1_differential(E2E_SEEDS, 16384).unwrap();
    assert_eq!(stats.total_steps, E2E_SEEDS * 64);
}
