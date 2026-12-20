//! Differential refinement and `LAB.04` kernel-oracle test suite for `NUC.01` + `NUC.02`.
#![forbid(unsafe_code)]

#[cfg(not(miri))]
use fos_refine::OBJECTS_V1_SEEDS;
use fos_refine::{
    minimal_objects_v1_divergence, minimize, run_close_with_held_guest_differential,
    run_funded_guests_grace_differential, run_guest_transitions_differential,
    run_hand_worked_and_seeded_faults, run_objects_v1_differential,
};

#[cfg(miri)]
const TEST_SEEDS: u64 = 4;
#[cfg(not(miri))]
const TEST_SEEDS: u64 = OBJECTS_V1_SEEDS;

#[test]
fn nuc01_nuc02_hand_worked_two_granule_and_seeded_faults_agree_with_reference_and_lab04() {
    run_hand_worked_and_seeded_faults().unwrap();

    // RFN-1: fatal Nucleus errors must never alias to Refusal::Exhausted.
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::OutOfMemory)),
        Err(fos_nucleus_region::RegionError::OutOfMemory)
    );
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::InvalidPageSize)),
        Err(fos_nucleus_region::RegionError::InvalidPageSize)
    );
    assert_eq!(
        fos_refine::to_ref_result(Err(fos_nucleus_region::RegionError::LockOrderViolation)),
        Err(fos_nucleus_region::RegionError::LockOrderViolation)
    );

    // RFN-2: unmodeled NucRights bits must fail closed in try_project_state.
    let mut pair = fos_refine::DifferentialPair::new_cost(12, 4096).expect("pair");
    let mut unlim = fos_frame_sync::AllocBudget::unlimited();
    let mut ledger =
        fos_nucleus_object::SimpleRegionLedger::new_root(100, 0, 100, false, &mut unlim)
            .expect("ledger");
    let opts = fos_nucleus_object::CreateOptions {
        initial_rights: fos_nucleus_object::Rights::READ.union(fos_nucleus_object::Rights::MANAGE),
        ..fos_nucleus_object::CreateOptions::value_cell(1)
    };
    let _ = pair
        .nucleus
        .objects
        .create_object(&mut ledger, pair.nucleus.table_id, 0, opts, None, &mut unlim)
        .expect("create with extra right");
    assert!(
        fos_refine::try_project_state(&pair.nucleus).is_err(),
        "unmodeled NucRights bit must be rejected by try_project_state"
    );
}

#[test]
fn nuc01_nuc02_funded_guests_grace_and_leak_oracle_agree_with_reference_and_lab04() {
    run_funded_guests_grace_differential().unwrap();
}

#[test]
fn nuc01_nuc02_objects_v1_differential_campaign_matches_reference_and_passes_lab04() {
    let stats = run_objects_v1_differential(TEST_SEEDS, 4096).unwrap_or_else(|d| {
        panic!(
            "{d:?}\nminimal replay: {:?}",
            minimal_objects_v1_divergence(d.seed, 4096)
        )
    });
    assert_eq!(stats.seeds, TEST_SEEDS);
    assert_eq!(stats.total_steps, TEST_SEEDS * 64);
    assert!(stats.commits > 0 && stats.aborts > 0);
    assert!(stats.home_first_revoked > 0 && stats.receiver_first_stale > 0);
}

/// `fos-93u`: the shrinker keeps only what the failure needs, so removing any
/// one remaining element makes it pass; a passing input yields nothing, and
/// clean `objects-v1` seeds have no divergence to shrink.
#[test]
fn fos_93u_minimizer_returns_a_one_minimal_failing_input() {
    // Fails when a 3 is followed later by a 7: the 1-minimal input is [3, 7].
    let fails = |ops: &[u8]| {
        ops.iter()
            .position(|&x| x == 3)
            .is_some_and(|i| ops[i + 1..].contains(&7))
    };
    assert_eq!(minimize(&[1, 3, 5, 3, 9, 7, 2, 7], fails), Some(vec![3, 7]));
    assert_eq!(minimize(&[7, 3, 1], fails), None);
    for seed in 0..4 {
        assert!(minimal_objects_v1_divergence(seed, 4096).is_none());
    }
}

/// `fos-8s40`: the close path agrees with `fos-reference` at both granules, and the
/// replies are the ones the spec requires: cleanup read, write and revoke succeed in
/// Draining, admission stays fenced, the live ticket holds cleanup until the abort
/// during drain settles it once, and the guest alone then holds finalization.
#[test]
fn fos_8s40_close_with_held_guest_agrees_with_reference_at_both_granules() {
    let small = run_close_with_held_guest_differential(4096).unwrap();
    assert_eq!(
        small,
        run_close_with_held_guest_differential(16384).unwrap()
    );
    let reply = |prefix: &str| -> Vec<&str> {
        small
            .iter()
            .filter(|line| line.starts_with(prefix))
            .map(|line| line.split(" -> ").nth(1).unwrap())
            .collect()
    };
    assert_eq!(
        reply("Read("),
        [
            "Ok(Value(41))",
            "Ok(Value(42))",
            "Err(Revoked)",
            "Err(Stale)"
        ]
    );
    assert_eq!(reply("Write("), ["Ok(Done)"]);
    assert_eq!(reply("Revoke("), ["Ok(Done)"]);
    assert_eq!(reply("Carve("), ["Err(Closing)", "Err(Closing)"]);
    assert_eq!(reply("Commit("), ["Err(Closing)"]);
    assert_eq!(reply("Finalize("), ["Err(Busy)", "Err(Busy)", "Ok(Done)"]);
    assert_eq!(reply("FinishCleanup("), ["Err(Busy)", "Ok(Done)"]);
    assert_eq!(reply("LeaveGuest("), ["Ok(Done)"]);
    assert_eq!(reply("Abort("), ["Ok(Done)", "Err(Settled)"]);
    assert_eq!(reply("Close("), ["Ok(Done)"]);
}

/// `fos-we21`: guest transitions agree with `fos-reference` at both granules, the
/// oracle names each forged guest state, and the replies are the ones the spec
/// requires: no entry outside the current region's subtree, no home spend while away,
/// no new guest into a closing region, and every guest leaves innermost first, once.
#[test]
fn fos_we21_guest_transitions_agree_with_reference_and_forged_zeros_are_caught() {
    let small = run_guest_transitions_differential(4096).unwrap();
    assert_eq!(small, run_guest_transitions_differential(16384).unwrap());
    let replies: Vec<&str> = small
        .iter()
        .map(|line| line.split(" -> ").nth(1).unwrap())
        .collect();
    assert_eq!(
        replies[4..],
        [
            "Ok(Entered(GuestId(0)))",
            "Err(Denied)",
            "Ok(Entered(GuestId(1)))",
            "Ok(Entered(GuestId(2)))",
            "Err(Busy)",
            "Ok(Done)",
            "Err(Closing)",
            "Err(Closing)",
            "Ok(Done)",
            "Ok(Exited { leaked: 0 })",
            "Err(Busy)",
            "Err(Busy)",
            "Ok(Done)",
            "Err(Stale)",
            "Ok(Done)",
            "Err(Stale)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
            "Ok(Done)",
        ]
    );
}
