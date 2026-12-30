//! `NUC.05` G1 (`fos-i2be`, `fos-gmu0o.3.3`, `fos-ovzy`): address spaces that several CPUs change and fork
//! at the same time, and their areas (`docs/spec/vm.md`, lab scenarios 16 to 18).
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};

use fos_fuzz::each;
use fos_fuzz::nuc05::{
    AREA_PARTS, Campaign, END_PARTS, FORK_PARTS, LOAD_PARTS, PARTS, Slip, crowded_region,
    discards_across_borders, ends_in_steps, full_region, large_program, parts_of_mappings,
    refused_seals, rights_of_areas, run, small_core, still_space,
};
use fos_nucleus_vm::VmError;

/// Run a campaign without a mistake. The first broken rule stops it and names the seed. In one half of the
/// runs a flush drops no more than it has to, and in the other all of the space, as `Spaces` does.
fn sound(campaign: Campaign, seeds: u64) -> BTreeMap<&'static str, u64> {
    let mut total = BTreeMap::new();
    let runs = (0..seeds).flat_map(|seed| [(seed, false), (seed, true)]);
    let done = each(runs.clone(), |(seed, whole)| {
        run(campaign, seed, whole, Slip::None).unwrap()
    });
    for ((seed, whole), ran) in runs.zip(done) {
        assert_eq!(
            ran.fault, None,
            "{campaign:?} seed {seed} {whole}: {:?}",
            ran.tally
        );
        for (class, count) in ran.tally {
            *total.entry(class).or_default() += count;
        }
    }
    println!("Simulated {campaign:?}: {seeds} seeds, {total:?}");
    total
}

/// Run every case of a small campaign once for each step before which CPU 0 can stop.
fn every_stop(campaign: Campaign) -> BTreeMap<&'static str, u64> {
    let cases = campaign.cases().unwrap();
    let runs = (0..cases).flat_map(|case| [(case, false), (case, true)]);
    let done = each(runs, |(case, whole)| {
        let mut tally = BTreeMap::<_, u64>::new();
        for seed in (case..).step_by(cases as usize) {
            let ran = run(campaign, seed, whole, Slip::None).unwrap();
            if let Some(fault) = ran.fault {
                return Err(format!("seed {seed} {whole}: {fault}, {:?}", ran.tally));
            }
            let stopped = ran.tally.contains_key("stopped");
            for (class, count) in ran.tally {
                *tally.entry(class).or_default() += count;
            }
            if !stopped {
                break;
            }
        }
        Ok(tally)
    });
    let mut total = BTreeMap::new();
    for case in done {
        for (class, count) in case.unwrap_or_else(|fault| panic!("{campaign:?} {fault}")) {
            *total.entry(class).or_default() += count;
        }
    }
    println!("Simulated {campaign:?}: {cases} cases, {total:?}");
    total
}

/// The second of the numbers waits until the third has ended. The results keep their order all the same, and each
/// number has its turn once.
#[test]
fn fos_paeu2_lab_results_come_in_the_order_of_their_seeds() {
    let ended = AtomicBool::new(false);
    let done = each(0..100, |number| {
        while number == 1 && !ended.load(Ordering::Acquire) {
            std::thread::yield_now();
        }
        ended.fetch_or(number == 2, Ordering::Release);
        number
    });
    assert!(done.into_iter().eq(0..100));
    assert!(each(0..0, |number: u64| number).is_empty());
}

fn reached(total: &BTreeMap<&'static str, u64>, classes: &[&str]) {
    for class in classes {
        let seen = total.get(class).copied().unwrap_or(0);
        assert_ne!(seen, 0, "no seed reached {class:?}");
    }
}

#[test]
fn fos_i2be_lab_cpus_that_share_address_spaces_agree_with_the_reference() {
    let total = sound(Campaign::Mixed, 192);
    reached(
        &total,
        &[
            "access",
            "map",
            "unmap",
            "protect",
            "protect that splits",
            "protect that joins",
            "region closed",
            "space destroyed",
            "object destroyed",
            "busy",
            "too many root slots",
            "fault without a mapping",
            "fault without the right",
            "shootdown",
            "shootdown without a translation of its own",
            "walk that starts again",
            "wait for a lock",
            "fork",
            "page copied",
            "parked",
            "object of another space",
            "page of code",
            "load",
            "seal",
            "loaded program",
            "copy",
            "copy that ends early",
            "discard",
            "discard that waits",
            "discard that is refused",
        ],
    );
    let [first, again] = [(); 2].map(|()| run(Campaign::Mixed, 5, true, Slip::None));
    assert_eq!(first, again, "one seed gave two histories");
}

#[test]
fn fos_i2be_lab_refusals_for_lack_of_memory_change_nothing() {
    let total = sound(Campaign::Short, 192);
    reached(&total, &["no memory", "access", "map", "unmap", "busy"]);
    reached(&total, &["fork", "page copied", "discard"]);
}

/// Two CPUs take a page for the same place, and one of them goes back.
#[test]
fn fos_i2be_lab_racing_faults_commit_one_page() {
    let mut both = 0;
    for seed in 0..96 {
        let ran = run(Campaign::OnePage, seed, true, Slip::None).unwrap();
        assert_eq!(ran.fault, None, "seed {seed}: {:?}", ran.tally);
        let taken = ran.tally["page taken"];
        assert_eq!(taken, ran.tally["page given back"]);
        both += u64::from(taken > 1);
    }
    assert_ne!(both, 0, "no seed had two pages for one place");
}

/// Every pair of operations around one mapping, with one CPU stopped before each of its steps in turn.
/// Among them: the region that pays for a page ends while another CPU is just getting that page.
#[test]
fn fos_i2be_lab_any_two_operations_agree_with_the_reference() {
    let total = every_stop(Campaign::Pairs);
    let classes = ["access", "map", "unmap", "protect", "region closed"];
    reached(&total, &classes);
    reached(&total, &["space destroyed", "fault without a mapping"]);
    reached(&total, &["busy with a part"]);
    reached(&total, &["protect that splits", "protect that joins"]);
    reached(&total, &["slice", "busy with a program"]);
    reached(&total, &["space that another call has ended"]);
    reached(&total, &["space that begins elsewhere"]);
}

/// Every pair of operations in a space that has forked, or in the space and its child, with one CPU
/// stopped before each of its steps in turn: forks, writes that copy a page, and what takes the page
/// or the mapping away meanwhile. One of the stops lies between a fork and the moment when its space is let go,
/// and in some cases the other CPU stops there, so a call that began before the fork goes on.
#[test]
fn fos_gmu0o_3_3_lab_a_fork_has_the_contents_of_one_moment() {
    let total = every_stop(Campaign::Forks);
    let classes = ["fork", "page copied", "parked", "busy", "access", "map"];
    reached(&total, &classes);
    reached(&total, &["unmap", "protect", "space destroyed", "slice"]);
    reached(&total, &["discard", "discard that waits"]);
    reached(
        &total,
        &[
            "call on a space that stands still",
            "space that was closed before its fork",
            "fork of an empty space",
            "call from before a fork goes on",
        ],
    );
}

/// Nothing changes in a space from the moment it is held still until it is let go. The count is that of the
/// calls that had to wait: nine before the fork, nine after it, the end of a region, and three ends of a space.
#[test]
fn fos_gmu0o_3_12_lab_nothing_changes_in_a_space_that_stands_still() {
    let outcome = still_space().unwrap();
    assert_eq!(outcome.fault, None);
    let waits = outcome.tally.get("call on a space that stands still");
    assert_eq!(waits, Some(&22));
}

/// Every pair of operations around a program that is loaded, sealed and run, and copies between the kernel
/// and a space that has forked, with one CPU stopped before each of its steps in turn.
#[test]
fn fos_gmu0o_3_3_lab_a_program_is_what_was_loaded_and_nobody_changes_it() {
    let total = every_stop(Campaign::Loads);
    let loads = ["load", "seal", "loaded program", "map", "object destroyed"];
    reached(&total, &loads);
    let refused = ["load that is refused", "seal that is refused"];
    reached(&total, &refused);
    reached(&total, &["seal without all pages", "copy", "page copied"]);
    reached(&total, &["copy that waits", "copy that ends early", "fork"]);
}

/// Everything at once with areas in each other, through the keys of those that are there and of those that
/// are gone. In half of the seeds memory is short.
#[test]
fn fos_ovzy_lab_cpus_that_share_areas_agree_with_the_reference() {
    let total = sound(Campaign::Nested, 192);
    reached(&total, &["area", "area ended", "map", "unmap", "protect"]);
    reached(&total, &["discard", "fork", "busy", "no memory"]);
    let ends = ["region closed", "space destroyed", "too many root slots"];
    reached(&total, &ends);
}

/// Every pair of operations around an area that lies in another one, with one CPU stopped before each of its
/// steps in turn: calls through both, their ends, new ones in their place, and a fork that has both.
#[test]
fn fos_ovzy_lab_any_two_operations_on_areas_agree_with_the_reference() {
    let total = every_stop(Campaign::Areas);
    reached(&total, &["area", "area ended", "map", "unmap", "protect"]);
    reached(&total, &["discard", "fork", "page copied", "busy"]);
    reached(&total, &["region closed", "space destroyed"]);
    reached(&total, &["fault without a mapping", "access"]);
    reached(&total, &["call from before a fork goes on"]);
}

/// Every pair of ends in a space whose program and memory hang from one leaf table. One CPU stops before each of
/// its steps in turn, and the other one once with a table in hand that nothing leads to any more. Until that goes
/// back, its entries still name pages of objects that are mapped nowhere. Among them: a fork that finds no
/// place, and takes its child back while somebody looks in.
#[test]
fn fos_gmu0o_3_12_lab_any_two_ends_agree_with_the_reference() {
    let total = every_stop(Campaign::Ends);
    reached(&total, &["stopped with a table", "space destroyed"]);
    reached(&total, &["object destroyed", "region closed", "unmap"]);
    reached(&total, &["seal", "page that a table in hand names"]);
    reached(&total, &["space that another call has ended"]);
    reached(&total, &["object that another call ends"]);
    reached(&total, &["object with pages in another hand"]);
    reached(&total, &["fork without a place", "program without a space"]);
    reached(&total, &["busy with a program", "fork"]);
}

/// Each right that an area lacks refuses the calls that need it, and all in an area goes with it.
#[test]
fn fos_ovzy_lab_an_area_allows_what_its_rights_say() {
    let outcome = rights_of_areas().unwrap();
    assert_eq!(outcome.fault, None);
    assert_eq!(outcome.tally.get("too many areas"), Some(&1));
}

/// Calls in different root slots, with different objects, have no lock in common.
#[test]
fn fos_i2be_lab_separate_root_slots_share_no_lock() {
    let apart = sound(Campaign::Apart, 48);
    reached(&apart, &["map", "unmap", "protect", "shootdown"]);
    assert_eq!(apart.get("wait for a lock"), None);
    reached(&sound(Campaign::Together, 48), &["wait for a lock"]);
}

/// Each rule of the judge has to find, by its own words, the mistake that was planted for it. In
/// other seeds another rule can come first.
#[test]
fn fos_i2be_lab_judge_catches_each_planted_mistake() {
    // The parts of the two CPUs that show it, so none depends on a lucky seed.
    let planted = [
        (Campaign::Pairs, Slip::NoShootdown, [1, 10], "still reaches"),
        (
            Campaign::Pairs,
            Slip::IdleShootdown,
            [1, 1],
            "one still reaches",
        ),
        (
            Campaign::Pairs,
            Slip::Masked,
            [1, 10],
            "with interrupts masked",
        ),
        (
            Campaign::Pairs,
            Slip::EarlyTable,
            [1, 11],
            "through a table of the pool",
        ),
        (Campaign::Pairs, Slip::TwoSteps, [1, 0], "gave Ok"),
        (Campaign::Pairs, Slip::EarlyClose, [1, 6], "gave Ok"),
        (Campaign::Pairs, Slip::TwoPages, [7, 7], "gave Ok(3)"),
        (Campaign::Forks, Slip::OneSlice, [8, 2], "gave Ok"),
        (Campaign::Forks, Slip::ShortDiscard, [3, 13], "gave Ok"),
        (Campaign::Forks, Slip::NoShootdown, [13, 2], "has discarded"),
        (
            Campaign::Forks,
            Slip::NoShootdown,
            [3, 1],
            "which has two holders",
        ),
        (
            Campaign::Forks,
            Slip::NoShootdown,
            [0, 2],
            "holders left, and spaces",
        ),
        (Campaign::Forks, Slip::LostHolder, [8, 2], "still has it"),
        (
            Campaign::Forks,
            Slip::StaysWritable,
            [0, 2],
            "which has two holders",
        ),
        (Campaign::Forks, Slip::StaysReadable, [0, 2], "faults again"),
        (
            Campaign::Forks,
            Slip::EmptyCopy,
            [0, 2],
            "has value 0, reference",
        ),
        (Campaign::Loads, Slip::NoPublish, [0, 10], "has value"),
        (Campaign::Loads, Slip::KernelWrites, [0, 10], "can write it"),
        (Campaign::Loads, Slip::NoSealFlush, [0, 10], "can write it"),
        (
            Campaign::Loads,
            Slip::LateSealFlush,
            [0, 10],
            "can write it",
        ),
        (
            Campaign::Loads,
            Slip::StaysSealed,
            [1, 10],
            "for the kernel",
        ),
        (Campaign::Loads, Slip::OldInstructions, [1, 10], "has value"),
        (Campaign::Loads, Slip::LostHolder, [4, 5], "takes no bytes"),
        (Campaign::Loads, Slip::EmptyCopy, [4, 5], "reference"),
        (Campaign::Areas, Slip::WholeKey, [4, 0], "gave Err(Overlap)"),
        // The next area finds it there, or the last comparison does.
        (
            Campaign::Areas,
            Slip::OnlyEmpties,
            [3, 0],
            "gave Err(Overlap)",
        ),
        (Campaign::Areas, Slip::OnlyEmpties, [1, 0], "reference None"),
        (Campaign::Areas, Slip::EveryRight, [8, 0], "gave Ok(1)"),
        (Campaign::Areas, Slip::NoShootdown, [1, 0], "still reaches"),
        // CPU 1 has the table in hand when the memory is sealed, or when the object of the program ends.
        (Campaign::Ends, Slip::Unnamed, [2, 0], "gave Err(Rule)"),
        (Campaign::Ends, Slip::Unnamed, [4, 7], "gave Err(Rule)"),
        (Campaign::Ends, Slip::LateReclaim, [1, 0], "the records say"),
        (Campaign::Ends, Slip::LateReclaim, [3, 8], "the records say"),
        (
            Campaign::Ends,
            Slip::LosesPages,
            [3, 10],
            "ends without its",
        ),
    ];
    for (campaign, slip, [first, second], words) in planted {
        let parts = match campaign {
            Campaign::Forks => FORK_PARTS,
            Campaign::Loads => LOAD_PARTS,
            Campaign::Areas => AREA_PARTS,
            Campaign::Ends => END_PARTS,
            _ => PARTS,
        };
        // Only then are the records of Frame compared, and a late reclaim shows nowhere else.
        let whole = campaign == Campaign::Ends;
        let cases = campaign.cases().unwrap();
        let (mut stops, mut found) = (0, Vec::new());
        loop {
            let seed = first + second * parts + stops * cases;
            let ran = run(campaign, seed, whole, slip).unwrap();
            stops += 1;
            found.extend(ran.fault.filter(|fault| fault.contains(words)));
            if !ran.tally.contains_key("stopped") {
                break;
            }
        }
        let shown = found.first();
        let shown = shown.unwrap_or_else(|| panic!("nobody found {slip:?} in {stops} stops"));
        let count = found.len();
        println!("Simulated control {slip:?}: {count} of {stops} stops, {shown:.200}");
    }
}

/// Spaces and objects cannot use up the counts of a region. A call needs one while it has a page.
#[test]
fn fos_i2be_lab_a_region_full_of_objects_still_pays_for_a_page() {
    // It is home to the space too.
    assert_eq!(crowded_region(), Ok((8190, true)));
}

/// All spaces of a region share its mappings, and a mapping counts for the region that pays for it.
#[test]
fn fos_gmu0o_3_3_lab_spaces_share_the_mappings_of_their_region() {
    assert_eq!(full_region(), Ok((4096, [Err(VmError::Limit), Ok(())])));
}

/// The pages of a large object lie in more than one node, and each of them has to be there, to be sealed and to
/// come back.
#[test]
fn fos_gmu0o_3_3_lab_a_large_program_runs_as_a_whole() {
    let outcome = large_program().unwrap();
    assert_eq!(outcome.fault, None);
    reached(&outcome.tally, &["seal without all pages"]);
    assert_eq!(outcome.tally.get("loaded program"), Some(&515));
}

/// The end of a space takes one step for each of its four leaf tables and two more for its records, and that of
/// an object one for each of its three nodes. The machine has counted what each of them did.
#[test]
fn fos_gmu0o_3_12_lab_an_end_goes_in_small_steps() {
    let (steps, outcome) = ends_in_steps().unwrap();
    assert_eq!(outcome.fault, None);
    assert_eq!(steps, [6, 3]);
}

/// A discard goes on behind each border at which it has to stop, and nothing that has to refuse it gets lost.
#[test]
fn fos_gmu0o_3_3_lab_a_discard_goes_on_behind_every_border() {
    let outcome = discards_across_borders().unwrap();
    assert_eq!(outcome.fault, None);
    let refused = outcome.tally.get("discard that is refused");
    assert_eq!(refused, Some(&3));
}

/// Parts of one map are one mapping again when nothing tells them apart, and a refused split counts nothing.
#[test]
fn fos_gmu0o_3_3_lab_parts_of_a_mapping_come_together_again() {
    let outcome = parts_of_mappings().unwrap();
    assert_eq!(outcome.fault, None);
    reached(
        &outcome.tally,
        &["protect that splits", "protect that joins"],
    );
}

/// An object whose seal is refused has its contents, also if the machine has sealed one of its pages.
#[test]
fn fos_gmu0o_3_3_lab_a_refused_seal_keeps_the_contents() {
    let outcome = refused_seals().unwrap();
    assert_eq!(outcome.fault, None);
    let count = |class| outcome.tally.get(class).copied();
    assert_eq!(count("seal that is refused"), Some(3));
    assert_eq!(count("load that is refused"), Some(3));
    assert_eq!(count("page copied"), Some(1));
    assert_eq!(count("loaded program"), Some(2));
}

/// A refused call keeps no place and no count. An address beyond the last root slot is a fault like any other.
#[test]
fn fos_gmu0o_3_3_lab_what_a_small_core_refuses_leaves_nothing() {
    assert_eq!(small_core(), Ok(()));
}
