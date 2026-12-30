//! `NUC.02` G1 (`fos-twuo4`): regions that several CPUs use at the same time
//! (`docs/spec/nucleus-objects.md`, "Several processors").
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::panic::catch_unwind;

use fos_fuzz::nuc02_smp::{
    STAGES, WAITS, ended_by_force, guests_who_stay_alone, life_after_life, pairs, run,
    side_by_side, slices_of_one_step, worked_out_by_hand,
};

/// Miri looks at the memory accesses of a few runs. The histories need many.
const SEEDS: u64 = if cfg!(miri) { 2 } else { 512 };
const STEPS: usize = if cfg!(miri) { 25 } else { 80 };

const fn cpus(seed: u64) -> usize {
    2 + (seed % 3) as usize
}

#[test]
fn fos_twuo4_lab_cpus_that_share_regions_agree_with_the_reference() {
    let mut total: BTreeMap<&str, u64> = BTreeMap::new();
    for seed in 0..SEEDS {
        let ran = run(cpus(seed), seed, STEPS).unwrap();
        assert_eq!(ran.fault, None, "seed {seed}: {:?}", ran.tally);
        for (class, count) in ran.tally {
            *total.entry(class).or_default() += count;
        }
    }
    println!("Simulated: {SEEDS} seeds, {total:?}");
    if cfg!(miri) {
        return;
    }
    for class in [
        "open",
        "open with a handle",
        "cancel by a handle",
        "begin to cancel by a handle",
        "result by a handle",
        "promote",
        "give up",
        "join",
        "spend",
        "spend as a guest",
        "spend cleanup",
        "enter",
        "leave",
        "reserve",
        "settle",
        "queue a turn",
        "end a turn",
        "cancel",
        "begin to cancel",
        "go on with a cancel",
        "a walk that somebody else finished",
        "drain",
        "begin to drain",
        "expire",
        "finish",
        "exit",
        "finalize",
        "close",
        "look",
        "when to look next",
        "a child is told",
        "a stay ends by force",
        "cut a stay short",
        "a stay cut short on record",
        "a thread ended by force on record",
        "the time of a region is up",
        "a thread is called up",
        "a region closed by force at the end",
        "a leak",
        "a leak on record",
        "a close on record",
        "a name given up by the cleanup",
        "a thread is woken",
        "make a table",
        "create",
        "find",
        "write",
        "duplicate",
        "replace",
        "transfer",
        "duplicate to",
        "re-home",
        "derive",
        "ask a revoker",
        "register",
        "installed",
        "a device is done",
        "resume a device",
        "give back a use",
        "take what was revoked",
        "end a use",
        "a consumer claimed by the cleanup",
        "a cleanup that has to wait",
        "a region closed at the end",
        "everything counted again",
        "revoke",
        "release",
        "a handle released by the cleanup",
        "an object revoked by the cleanup",
        "an object given back by the cleanup",
        "NoSlot",
        "Revoked",
        "Stale",
        "TooDeep",
        "no memory",
        "wait for a lock",
    ] {
        assert!(total.contains_key(class), "no seed reached {class:?}");
    }
    let again = [(); 2].map(|()| run(cpus(5), 5, STEPS));
    assert_eq!(again[0], again[1], "one seed gave two histories");
}

/// With one CPU it is quiet after each call, and everything is counted again there.
#[test]
fn fos_twuo4_lab_the_books_add_up_after_each_call() {
    for seed in 0..SEEDS {
        let ran = run(1, seed, 4 * STEPS).unwrap();
        assert_eq!(ran.fault, None, "seed {seed}: {:?}", ran.tally);
        let counted = ran.tally.get("everything counted again").copied();
        assert!(counted.unwrap_or(0) as usize > STEPS, "seed {seed}");
    }
}

/// A second CPU makes a whole call wherever another call holds no lock.
#[test]
fn fos_twuo4_lab_a_call_fits_into_every_gap_of_another() {
    let share = if cfg!(miri) { 100_000 } else { 400 };
    let ran = pairs(0..STAGES, 0, share).unwrap();
    assert_eq!(ran.fault, None);
    assert!(ran.in_the_middle != 0, "{ran:?}");
    println!("Simulated: {ran:?}");
    if cfg!(miri) {
        return;
    }
    for class in [
        "a drain without any time",
        "a drain without any time is left to others",
        "a cutoff counts only for those below",
    ] {
        assert!(ran.tally.contains_key(class), "no pair reached {class:?}");
    }
}

/// A slice is shorter than the list of what is in use, and the cleanup gets on nevertheless.
#[test]
fn fos_twuo4_lab_short_slices_get_past_what_is_in_use() {
    assert_eq!(slices_of_one_step(), Ok(()));
}

/// Refusals, charges and calls that cross, each with the result that the rules give it.
#[test]
fn fos_twuo4_lab_what_can_be_worked_out_by_hand_comes_out_so() {
    assert_eq!(worked_out_by_hand(), Ok(()));
}

/// No thread and no guest leaves by itself, and yet every region closes, within the number of steps
/// that the specification gives.
#[test]
fn fos_24zq_lab_what_never_leaves_is_ended_within_the_bound() {
    assert_eq!(guests_who_stay_alone(), Ok(()));
    for (levels, threads, permits) in [(1, 1, 0), (1, 5, 2), (2, 1, 1), (6, 4, 3), (31, 2, 1)] {
        let steps = ended_by_force(levels, threads, permits).unwrap();
        println!(
            "Simulated: {levels} regions with {threads} threads each and {permits} permits per \
             thread end in {steps} steps"
        );
    }
}

/// Regions, objects, handles, cells and consumers use the places of those before them, also at an
/// object that stays, and the end of a region looks only at what it has.
#[test]
fn fos_nljx8_lab_life_after_life_leaves_nothing_behind() {
    let (rounds, others) = if cfg!(miri) { (5, 6) } else { (100_000, 40) };
    let alone = life_after_life(rounds, 0).unwrap();
    assert!(alone.0 != 0 && alone.1 != 0);
    let beside = life_after_life(rounds.min(20), others);
    assert_eq!(beside, Ok(alone), "with others beside it");
    let (allocations, locks) = alone;
    println!(
        "Simulated: {rounds} lives with {allocations} allocations each, {locks} locks at the end"
    );
}

/// No lock covers all regions: a CPU inside a step keeps nobody from the region beside it.
#[test]
fn fos_twuo4_lab_regions_side_by_side_share_no_lock() {
    let lives = side_by_side(false).unwrap();
    assert!(lives > 20, "CPU 0 took only {lives} steps");
    println!("Simulated: {lives} whole lives beside the steps of CPU 0");

    // In the same region the other CPU has to wait.
    let waits = catch_unwind(|| side_by_side(true)).unwrap_err();
    let waits = waits.downcast_ref::<String>().unwrap();
    assert!(waits.contains(WAITS), "{waits}");
}
