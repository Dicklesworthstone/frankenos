//! `fos-gmu0o.3.3`, Simulated: programs in address spaces of their own on virtual CPUs, by the code that
//! the guest runs (`docs/spec/smp.md`, "The boot's programs").

use std::collections::BTreeMap;

use fos_boot::programs::{Plan, Slip as Planned};
use fos_fuzz::each;
use fos_fuzz::programs::{Arch, ENOUGH, Outcome, Slip, run};

const ARCHS: [Arch; 2] = [Arch::X86, Arch::Arm];

fn all(cpus: usize) -> (usize, u128) {
    (cpus, (1 << cpus) - 1)
}

fn plan(seed: u64, rounds: u64, slip: Planned) -> Plan {
    Plan { rounds, seed, slip }
}

/// Every schedule has the same answers, on both architectures.
#[test]
fn fos_gmu0o_3_3_lab_the_boots_programs_do_their_work_on_every_cpu() {
    let mut digests = BTreeMap::new();
    let (mut turns, mut ended, mut together) = (0, 0, 0);
    let done = each(0..32, |seed| {
        let (cpus, arch) = (1 + (seed % 4) as usize, ARCHS[(seed / 4 % 2) as usize]);
        let plan = plan(1, 1, Planned::None);
        let got = run(seed, all(cpus), plan, arch, Slip::None).unwrap();
        (cpus, arch, got)
    });
    for (seed, (cpus, arch, got)) in done.into_iter().enumerate() {
        assert!(
            got.passed(),
            "seed {seed}, {cpus} CPUs of {arch:?}: {got:?}"
        );
        let report = got.report.unwrap();
        let known = *digests.entry(cpus).or_insert(report.digest);
        assert_eq!(known, report.digest, "seed {seed}, {cpus} CPUs of {arch:?}");
        turns += got.turns;
        ended += report.turns;
        together += report.together;
    }
    println!(
        "Simulated programs: 32 seeds, {turns} turns, {ended} turns of programs, {together} together"
    );
    let [first, again] =
        [(); 2].map(|()| run(5, all(3), plan(7, 1, Planned::None), Arch::X86, Slip::None).unwrap());
    assert_eq!(first, again, "one seed gave two histories");
}

/// How many answers the default plan has on so many CPUs, and what comes of them. FRM.02 and FRM.03
/// compare a guest's line with the same numbers (`PROGRAMS_ANSWERS` in `scripts/test_frm02_e2e.py`).
const ANSWERS: [(usize, u64, u64); 6] = [
    (1, 101, 0xf7e1_8b61_dcd6_87cd),
    (2, 158, 0xb616_73f1_dde0_59f3),
    (3, 215, 0x6387_a149_2531_217a),
    (4, 272, 0x8c43_768c_06ef_cc17),
    (8, 368, 0x7493_05df_f673_88b3),
    (12, 464, 0xbcbb_1b03_a5a0_4618),
];

#[test]
fn fos_gmu0o_3_3_lab_answers_are_those_that_the_guests_are_compared_with() {
    let guests = ARCHS.into_iter().cycle().zip(ANSWERS);
    let done = each(guests.clone(), |(arch, (cpus, ..))| {
        run(1, all(cpus), Plan::default(), arch, Slip::None).unwrap()
    });
    for ((arch, (cpus, steps, digest)), got) in guests.zip(done) {
        assert!(got.passed(), "{cpus} CPUs of {arch:?}: {got:?}");
        let report = got.report.unwrap();
        assert_eq!(
            (report.steps, report.digest),
            (steps, digest),
            "{cpus} CPUs"
        );
    }
}

/// One listed CPU never starts. The others do its share.
#[test]
fn fos_gmu0o_3_3_lab_programs_do_without_a_cpu_that_never_starts() {
    for (seed, online, arch) in [(0, 0b101, Arch::X86), (1, 0b011, Arch::Arm)] {
        let got = run(
            seed,
            (3, online),
            plan(3, 1, Planned::None),
            arch,
            Slip::None,
        );
        let got = got.unwrap();
        assert!(got.passed(), "seed {seed}, online {online:#b}: {got:?}");
    }
}

/// A thread that waits for a page asks for it again and again. How often says nothing about the page:
/// the CPU that copies it may stand still. The first guests on a crowded host gave up here.
#[test]
fn fos_gmu0o_3_3_lab_programs_wait_for_a_cpu_that_stands_still() {
    for arch in ARCHS {
        let waits = |seed: &u64| {
            let plan = plan(1, 1, Planned::None);
            let got = run(*seed, all(2), plan, arch, Slip::StandsStill).unwrap();
            assert!(got.passed(), "seed {seed} on {arch:?}: {got:?}");
            got.asked >= ENOUGH
        };
        let seed = (0..24).step_by(2).find(waits);
        let seed = seed.unwrap_or_else(|| panic!("nobody waited on {arch:?}"));
        println!("Simulated: on {arch:?}, seed {seed} asked {ENOUGH} times and got its page");
    }
}

/// Even seeds draw each turn, and odd ones give the CPUs priorities.
const BOTH: &[u64] = &[0, 1];
const DRAWN: &[u64] = &[0];
const PRIORITIES: &[u64] = &[1];

/// Each of these kinds of schedule finds the mistake, and with the same seed nothing is wrong
/// without it. The answer says which seeds these are.
fn find(name: &str, arch: Arch, (planned, slip): (Planned, Slip), kinds: &[u64]) -> String {
    let mut lines = String::new();
    for &first in kinds {
        let fault = |seed: u64| {
            let cpus = 2 + (seed / 2 % 3) as usize;
            let go = |planned, slip| -> Outcome {
                run(seed, all(cpus), plan(1, 1, planned), arch, slip).unwrap()
            };
            let got = go(planned, slip);
            if got.passed() {
                return None;
            }
            let clean = go(Planned::None, Slip::None);
            assert!(clean.passed(), "seed {seed}, no mistake: {clean:?}");
            Some(format!("{got:?}"))
        };
        // One schedule in five shows the rarest of them, so a dozen can all miss it.
        let mut seeds = (first..96).step_by(2);
        let found = seeds.find_map(|seed| Some((seed, fault(seed)?)));
        let (seed, said) = found.unwrap_or_else(|| panic!("nobody found {name} on {arch:?}"));
        lines += &format!("Simulated control {name} on {arch:?}: seed {seed}, {said:.300}\n");
    }
    lines
}

/// The mistakes that a guest can plant are found by its own report, or it stops.
#[test]
fn fos_gmu0o_3_3_lab_programs_catch_each_planted_mistake() {
    let planted = [
        ("no shootdown", Planned::Flush),
        ("shared page written", Planned::Write),
        ("entries stay", Planned::Clear),
        ("page without a copy", Planned::Copy),
        ("space of another family", Planned::Root),
    ];
    let controls = ARCHS
        .into_iter()
        .flat_map(|arch| planted.map(|one| (arch, one)));
    let found = each(controls, |(arch, (name, planned))| {
        find(name, arch, (planned, Slip::None), BOTH)
    });
    print!("{}", found.concat());
}

/// Mistakes of the machine below.
#[test]
fn fos_gmu0o_3_3_lab_programs_catch_each_mistake_of_the_machine() {
    let controls = [
        // On x86_64 a program loses its translations when it is interrupted. So the CPU that is left
        // out has to stand still in the middle of its program during the flush. With priorities it
        // hardly ever does: of 96 such schedules none showed it, and 21 of 96 drawn ones did.
        ("flush leaves one out", Arch::X86, Slip::LeavesOutOne, DRAWN),
        ("flush leaves one out", Arch::Arm, Slip::LeavesOutOne, BOTH),
        ("refused access stays", Arch::Arm, Slip::KeepsRefused, BOTH),
        // On x86_64 the flush before it waits for the same CPUs, so nothing would change there.
        // It shows when a program stands still during the whole close, and drawn turns are too
        // even for that.
        ("closed at once", Arch::Arm, Slip::ClosesAtOnce, PRIORITIES),
        ("sealed page written", Arch::X86, Slip::KernelWrites, BOTH),
        ("kernel keeps its own", Arch::Arm, Slip::KernelKeeps, BOTH),
    ];
    let found = each(controls.into_iter(), |(name, arch, slip, kinds)| {
        find(name, arch, (Planned::None, slip), kinds)
    });
    print!("{}", found.concat());
}
