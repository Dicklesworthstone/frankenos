//! `fos-gmu0o.3.2`, Simulated: the kernel's threads on virtual CPUs, by the code
//! that the guest runs (`docs/spec/smp.md`, "Lab scenarios").

use fos_boot::threads::{Plan, Slip, seats, topology};
use fos_frame_api::smp::CpuPlace;
use fos_fuzz::each;
use fos_fuzz::threads::{Kind, run};

fn plan(seed: u64, cpus: usize, slip: Slip) -> Plan {
    Plan {
        workers: 2 * cpus,
        rounds: 6,
        seed,
        slip,
    }
}

fn cpus(seed: u64) -> usize {
    2 + (seed % 3) as usize
}

fn all(cpus: usize) -> u128 {
    (1 << cpus) - 1
}

#[test]
fn fos_gmu0o_3_2_lab_threads_do_their_work_on_every_cpu() {
    let (mut moved, mut calls, mut turns, mut helped) = (0, 0, 0, 0);
    let done = each(0..112, |seed| {
        let cpus = cpus(seed);
        let kind = if seed < 96 { Kind::Strict } else { Kind::Guest };
        (
            cpus,
            run(seed, cpus, all(cpus), plan(seed, cpus, Slip::None), kind).unwrap(),
        )
    });
    for (seed, (cpus, got)) in done.into_iter().enumerate() {
        assert!(got.passed(), "seed {seed}, {cpus} CPUs: {got:?}");
        let report = got.report.unwrap();
        moved += report.moved;
        calls += report.calls;
        turns += got.turns;
        helped += report.helped;
    }
    println!(
        "Simulated threads: 112 seeds, {turns} turns, {moved} moves, {calls} calls compared, \
         {helped} slices of cleanup for another CPU"
    );
    let [first, again] =
        [(); 2].map(|()| run(5, 4, all(4), plan(5, 4, Slip::None), Kind::Strict).unwrap());
    assert_eq!(first, again, "one seed gave two histories");
}

/// One listed CPU never starts. The others do its share, and nothing is sent there.
#[test]
fn fos_gmu0o_3_2_lab_a_cpu_that_never_starts_gets_no_work() {
    for (seed, online) in [(0, 0b1011), (1, 0b0101), (2, 0b0001), (3, 0b0111)] {
        let got = run(seed, 4, online, plan(seed, 4, Slip::None), Kind::Strict).unwrap();
        assert!(got.passed(), "seed {seed}, online {online:#b}: {got:?}");
        assert_eq!(got.report.unwrap().cpus, online.count_ones() as usize);
    }
    // What a boot makes of the numbers that Frame gives: a gap stays one, the first twelve
    // take part, and a number that no listed processor has is refused.
    for (listed, online, want) in [
        (1, 0b1, Some((1, 0b1))),
        (4, 0b1011, Some((4, 0b1011))),
        (4, 0b0111, Some((4, 0b0111))),
        (4, 0b1_0001, None),
        (3, 0b1011, None),
        (13, 0b1_1111_1111_1101, Some((12, 0b1111_1111_1101))),
        (128, u128::MAX, Some((12, 0xFFF))),
        (127, u128::MAX, None),
    ] {
        assert_eq!(seats(listed, online), want, "{listed} listed, {online:#b}");
    }
}

/// What the loader reads reaches the scheduler: who shares a cluster, and who a node.
#[test]
fn fos_gmu0o_3_2_lab_the_scheduler_hears_where_each_cpu_sits() {
    let layout = |places: &[Option<(u32, u32)>]| -> Vec<(usize, usize)> {
        let place = |cpu: usize| {
            let (cluster, node) = places[cpu]?;
            Some(CpuPlace { cluster, node })
        };
        let all = topology(places.len(), place).unwrap();
        assert!(all.iter().enumerate().all(|(cpu, t)| t.cpu == cpu));
        all.iter().map(|t| (t.cache_domain, t.numa_node)).collect()
    };
    let at = |cluster, node| Some((cluster, node));
    // The names that the firmware uses do not matter, only who shares one.
    assert_eq!(
        layout(&[at(76, 1), at(236, 0), at(76, 1), at(236, 0)]),
        [(0, 0), (1, 1), (0, 0), (1, 1)]
    );
    // Two clusters in one node.
    assert_eq!(
        layout(&[at(0, 0), at(0, 0), at(1, 0), at(1, 0)]),
        [(0, 0), (0, 0), (2, 0), (2, 0)]
    );
    // A package with two nodes: the CPUs of the other node are not close.
    assert_eq!(
        layout(&[at(0, 0), at(0, 1), at(0, 0)]),
        [(0, 0), (1, 1), (0, 0)]
    );
    // One that nobody has placed: nothing is said about any of them.
    assert_eq!(layout(&[at(0, 0), at(1, 1), None]), [(0, 0); 3]);
    assert_eq!(layout(&[at(5, 3)]), [(0, 0)]);
}

#[test]
fn fos_gmu0o_3_11_lab_one_cpu_cleans_all_regions_itself() {
    for seed in 0..16 {
        let got = run(seed, 1, all(1), plan(seed, 1, Slip::None), Kind::Strict).unwrap();
        assert!(got.passed(), "seed {seed}: {got:?}");
        assert_eq!(got.report.unwrap().helped, 0, "seed {seed}");
    }
}

/// Each mistake shows in every run, and where it has to.
#[test]
fn fos_gmu0o_3_11_lab_each_mistake_of_a_cleanup_shows() {
    let go = |seed, slip| {
        let cpus = 1 + (seed % 4) as usize;
        run(seed, cpus, all(cpus), plan(seed, cpus, slip), Kind::Strict).unwrap()
    };
    each(0..16, |seed| {
        for slip in [Slip::Whole, Slip::Unpaid, Slip::Early, Slip::Named] {
            let got = go(seed, slip);
            let shows = got.report.as_ref().is_some_and(|report| match slip {
                Slip::Whole => report.late != 0,
                Slip::Unpaid => report.unpaid != 0,
                Slip::Early => report.dirty != 0,
                _ => report.left != 0,
            });
            assert!(shows && !got.passed(), "{slip:?}, seed {seed}: {got:?}");
        }
        let got = go(seed, Slip::Unhanded);
        let stands = got
            .fault
            .as_ref()
            .is_some_and(|fault| fault.contains("every CPU waits"));
        assert!(stands, "a lost close, seed {seed}: {got:?}");
    });
}

#[test]
fn fos_gmu0o_3_2_lab_threads_catch_each_planted_mistake() {
    let fault = |seed, slip, kind| {
        let cpus = cpus(seed);
        let got = run(seed, cpus, all(cpus), plan(seed, cpus, slip), kind).unwrap();
        (!got.passed()).then(|| format!("{got:?}"))
    };
    let find = |(name, slip, kind, words): (&str, Slip, Kind, &str)| {
        let mut lines = String::new();
        // Even seeds draw each turn, and odd ones give the CPUs priorities. Both have to find it.
        for first in [0, 1] {
            let mut seeds = (first..32).step_by(2);
            let found = seeds.find_map(|seed| Some((seed, fault(seed, slip, kind)?)));
            let (seed, said) = found.unwrap_or_else(|| panic!("nobody found {name}"));
            assert!(said.contains(words), "{name}, seed {seed}: {said}");
            lines += &format!("Simulated control {name}: seed {seed}, {said:.240}\n");
        }
        lines
    };
    let (strict, stuck) = (Kind::Strict, "every CPU waits");
    let planted = [
        ("lost interrupt", Slip::Interrupt, strict, stuck),
        ("deaf CPU", Slip::Deaf, strict, stuck),
        ("count without lock", Slip::Count, strict, "report: Some"),
        ("thread on two CPUs", Slip::Twice, strict, "Switch("),
        ("lost letter", Slip::Letter, strict, "another letter"),
        ("interrupts off", Slip::Mask, strict, "interrupts off"),
        ("call without a record", Slip::Record, strict, "back: 0,"),
        (
            "two on one stack",
            Slip::Twice,
            Kind::Unmarked,
            "which is in use",
        ),
    ];
    print!("{}", each(planted.into_iter(), find).concat());
    // A guest does all its work although one CPU is deaf, and only the report can tell. It has
    // to in every run: a late interrupt of the timer once passed for the call.
    let deaf = each(0..8, |seed| fault(seed, Slip::Deaf, Kind::Guest));
    for (seed, said) in deaf.into_iter().enumerate() {
        let said = said.unwrap_or_default();
        assert!(said.contains("least_reached: 0,"), "seed {seed}: {said}");
    }
}
