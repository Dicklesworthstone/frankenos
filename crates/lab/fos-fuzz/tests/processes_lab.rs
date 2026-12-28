//! `fos-gmu0o.3.3`, Simulated: loaded programs over the core of address spaces, by the code that the
//! guest runs (`docs/spec/vm.md`, case 19).

use std::collections::BTreeMap;

use fos_frame_api::trap::LOADED_SPARES;
use fos_fuzz::processes::{Outcome, Supply, crowd, filled, interrupted, line, run};
use fos_fuzz::programs::{Arch, Slip};
use fos_nucleus_vm::MAX_SPACE_MAPPINGS;

const ARCHS: [Arch; 2] = [Arch::X86, Arch::Arm];
const STEPS: usize = 400;

/// All seeds of a campaign end well. The answer is how often each thing happened.
fn campaign(
    name: &str,
    seeds: std::ops::Range<u64>,
    supply: impl Fn(u64) -> Supply,
) -> BTreeMap<&'static str, u64> {
    gather(name, seeds, |seed, arch| {
        run(seed, STEPS, arch, supply(seed), Slip::None)
    })
}

fn gather(
    name: &str,
    seeds: std::ops::Range<u64>,
    play: impl Fn(u64, Arch) -> Result<Outcome, String>,
) -> BTreeMap<&'static str, u64> {
    let mut all = BTreeMap::new();
    for arch in ARCHS {
        for seed in seeds.clone() {
            let outcome = play(seed, arch)
                .map_err(|fault| format!("{name}, seed {seed} on {arch:?}: {fault}"));
            for (what, count) in outcome.unwrap().tally {
                *all.entry(what).or_default() += count;
            }
        }
    }
    println!("Simulated {name}, {seeds:?} on both architectures: {all:?}");
    all
}

fn has(tally: &BTreeMap<&'static str, u64>, what: &[&str]) {
    for what in what {
        assert!(
            tally.get(what).is_some_and(|&count| count >= 5),
            "too little of {what}"
        );
    }
}

/// Everything that a kernel asks for and that programs do.
const ALL: [&str; 36] = [
    "started",
    "staged",
    "kept",
    "started again without a file",
    "fork",
    "vfork",
    "left alone",
    "no stack for a child",
    "thread",
    "no stack for a thread",
    "thread switched",
    "thread ended",
    "other threads ended",
    "calls counted",
    "swapped",
    "execve",
    "reaped",
    "discarded",
    "retired",
    "killed",
    "space ended",
    "nobody paid for a space",
    "plan given up",
    "remapped",
    "remap refused",
    "entry given up",
    "released",
    "read",
    "written",
    "no address to copy",
    "resumed elsewhere",
    "no address to go on",
    "set a base",
    "ended by its own fault",
    "turn over at a page fault",
    "interrupted",
];

#[test]
fn fos_gmu0o_3_3_lab_loaded_programs_have_the_bytes_and_rights_of_their_images() {
    let tally = campaign("programs", 0..64, |_| Supply::Ample);
    has(&tally, &ALL);
    let again = [(); 2].map(|()| run(3, STEPS, Arch::Arm, Supply::Ample, Slip::None).unwrap());
    assert_eq!(again[0], again[1], "one seed gave two histories");
}

/// A block that is full of code has no private pages, in a copy no more than in the program itself.
#[test]
fn fos_gmu0o_3_3_lab_code_can_fill_a_block() {
    let tally = gather("full blocks", 0..6, |seed, arch| filled(seed, 100, arch));
    has(&tally, &["fork", "execve", "remapped", "released"]);
}

/// Parts of a mapping come together again in a child too. If they did not, each program would leave two
/// more to the next one, and the last ones would find no room.
#[test]
fn fos_gmu0o_3_3_lab_a_long_line_of_children_is_never_refused() {
    let programs = MAX_SPACE_MAPPINGS / 2 + 2;
    let tally = gather("a line", 0..4, |seed, arch| line(seed, programs, arch));
    assert_eq!(tally["line of children"], 8);
}

/// A native program has no turns. It runs on after each interrupt, and no number of them ends it.
#[test]
fn fos_gmu0o_3_3_lab_no_number_of_interrupts_ends_a_program() {
    let tally = gather("interrupts", 0..1, |seed, arch| interrupted(seed, 40, arch));
    assert_eq!(tally["interrupted without end"], 2);
}

/// The loader has room for a child in each slot, also when it gets the memory for one only later.
#[test]
fn fos_gmu0o_3_3_lab_there_is_a_loaded_program_in_each_slot() {
    let mut refused = 0;
    for (arch, seed) in ARCHS
        .into_iter()
        .flat_map(|arch| (0..6).map(move |seed| (arch, seed)))
    {
        for supply in [Supply::Ample, Supply::Short] {
            let Outcome { tally, .. } = crowd(seed, 60, arch, supply)
                .unwrap_or_else(|fault| panic!("seed {seed} on {arch:?}, {supply:?}: {fault}"));
            assert_eq!(tally.get("a child in each slot"), Some(&1));
            refused += tally.get("denied for want of memory").unwrap_or(&0);
        }
    }
    println!("Simulated: 24 runs had a child in each slot, {refused} steps got no memory");
    assert!(refused >= 12);
}

/// One failed allocation refuses no child while a program is kept: that one goes, and the loader tries
/// again. The tables of the loader grow before some of these children.
#[test]
fn fos_gmu0o_3_3_lab_a_kept_program_goes_before_a_child_is_refused() {
    let mut room = 0;
    for (child, call) in (0..LOADED_SPARES).flat_map(|child| (0..4).map(move |call| (child, call)))
    {
        let arch = ARCHS[(child + call) % 2];
        let supply = Supply::AtChild(child, call);
        let Outcome { tally, .. } = crowd(child as u64, 0, arch, supply)
            .unwrap_or_else(|fault| panic!("{arch:?}, {supply:?}: {fault}"));
        assert_eq!(tally.get("a child in each slot"), Some(&1));
        room += tally.get("a kept program made room").unwrap_or(&0);
    }
    println!("Simulated: in {room} of 128 runs a kept program made room for a child");
    assert!(room >= 32);
}

/// A refusal changes nothing, and who gets no page ends alone.
#[test]
fn fos_gmu0o_3_3_lab_loaded_programs_bear_a_short_supply() {
    let short = campaign("short supply", 0..64, |_| Supply::Short);
    has(
        &short,
        &[
            "denied for want of memory",
            "ended for want of memory",
            "copy without memory",
            "execve refused",
        ],
    );
    let limit = campaign("a limit", 0..32, |seed| Supply::Limit(8 + 12 * (seed % 8)));
    has(
        &limit,
        &["denied for want of memory", "ended for want of memory"],
    );
}

/// Each allocation of a short run fails once.
#[test]
fn fos_gmu0o_3_3_lab_loaded_programs_bear_each_failed_allocation() {
    let mut runs = 0;
    for (seed, arch) in (0..8).zip(ARCHS.into_iter().cycle()) {
        let go = |supply| run(seed, 40, arch, supply, Slip::None);
        let calls = go(Supply::Ample).expect("without a failure").calls;
        for (call, allocation) in (0..calls).flat_map(|call| (1..=4).map(move |n| (call, n))) {
            let supply = Supply::Once(call, allocation);
            if let Err(fault) = go(supply) {
                panic!("seed {seed} on {arch:?}, {supply:?}: {fault}");
            }
            runs += 1;
        }
    }
    println!("Simulated: {runs} runs, each with one failed allocation");
    assert!(runs > 1_000);
}

/// A judge that sees none of these would not see them in the loader either.
#[test]
fn fos_gmu0o_3_3_lab_the_judge_of_loaded_programs_sees_mistakes_of_the_machine() {
    for (name, arch, slip) in [
        ("no flush", Arch::Arm, Slip::LeavesOutOne),
        ("refused access stays", Arch::Arm, Slip::KeepsRefused),
        ("kernel writes code", Arch::X86, Slip::KernelWrites),
        ("kernel keeps its own", Arch::Arm, Slip::KernelKeeps),
    ] {
        let fault = |seed| run(seed, STEPS, arch, Supply::Ample, slip).err();
        let found = (0..16).find_map(|seed| Some((seed, fault(seed)?)));
        let (seed, said) = found.unwrap_or_else(|| panic!("nobody saw {name}"));
        println!("Simulated control {name} on {arch:?}: seed {seed}, {said:.200}");
    }
    // An entry that the loader has not made is no fault of the program, and ends the boot.
    for arch in ARCHS {
        let fault = |seed| run(seed, STEPS, arch, Supply::Ample, Slip::SeesForeign).err();
        let said = (0..16).find_map(fault).expect("nobody left its image");
        assert!(
            said.contains("reason=loaded_foreign_page"),
            "{arch:?}: {said}"
        );
    }
}
