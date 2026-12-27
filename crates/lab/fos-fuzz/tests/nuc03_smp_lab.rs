//! `NUC.03` G1 `fos-lab` multi-CPU seeded campaigns and fault controls: the SMP scheduler of
//! the guest (`fos-gmu0o.3.2`) and the full per-CPU scheduler (`fos-8jmrg`).
#![forbid(unsafe_code)]

use fos_fuzz::each;
use fos_fuzz::nuc03::{
    Kind, Oracle, Outcome, Plant, Scene, Slip, Tally, churn, flood, hold, judge_answers, nap, race,
    roam,
};
use fos_fuzz::nuc03_smp::{
    DEFAULT_SMP_CPU_COUNTS, DEFAULT_SMP_LAB_SEEDS, run_nuc03_smp_fault_controls,
    run_nuc03_smp_lab_campaign,
};
use fos_nucleus_sched::GROUP_WAIT_NS;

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
        if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
            println!(
                "wake {run} cpus-{} {} {} {} {}",
                entry.cpus,
                entry.seeds_run,
                entry.unique_queue_locks,
                entry.total_dispatches,
                entry.total_migrations
            );
        }
    }
    assert!(report.offline_topology_passed);
    assert!(report.deterministic_replay_passed);
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!(
            "wake {run} replay {} {}",
            report.offline_topology_passed, report.deterministic_replay_passed
        );
    }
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
        assert!(
            ctrl.caught,
            "control {} missed: {}",
            ctrl.name, ctrl.diagnostic
        );
        if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
            println!("wake {run} {} {}", ctrl.name, ctrl.diagnostic);
        }
    }
}

/// The scheduler with one owner and the one that every CPU shares. Both follow the same rules.
const KINDS: [Kind; 2] = [Kind::Whole, Kind::Shared];

/// Run a campaign with every rule on. The first broken one stops it and names the seed.
fn sound(
    name: &str,
    seeds: u64,
    campaign: impl Fn(u64) -> Result<Outcome, String> + Sync,
) -> Tally {
    let mut total = Tally::default();
    for (seed, run) in each(0..seeds, campaign).into_iter().enumerate() {
        let run = run.unwrap_or_else(|error| panic!("{name} seed {seed}: {error}"));
        assert_eq!(run.first, None, "{name} seed {seed}: {:?}", run.tally);
        total.add(&run.tally);
        *total.counts.entry("completed seed").or_default() += 1;
    }
    println!("Simulated {name}: {seeds} seeds, {:?}", total.counts);
    total
}

#[test]
fn fos_8jmrg_lab_campaign_judges_order_starvation_and_budgets() {
    for kind in KINDS {
        let name = |campaign| format!("{campaign} of {kind:?}");
        let mut total = sound(&name("churn"), 96, |seed| {
            churn(kind, seed, Plant::None, None)
        });
        total.add(&sound(&name("flood"), 8, |seed| {
            flood(kind, seed, false, None)
        }));
        total.add(&sound(&name("nap"), 48, |seed| {
            nap(kind, seed, Plant::None, None)
        }));
        let own: &[&str] = match kind {
            Kind::Whole => &[
                "repeated wake before the first arrived",
                "theft of the only slot",
                "slot left to a thread that has to stay",
            ],
            Kind::Shared => &[
                "spawn refused by a full inbox",
                "request refused by a full inbox",
                "request for a thread that a CPU has",
                "request that a thief takes along",
                "new turn for the same thread",
            ],
        };
        let common = [
            "switch",
            "continue",
            "idle",
            "yield",
            "steal",
            "sweep",
            "theft beside a sweep",
            "streak break",
            "turn of a lock holder",
            "turn after a run of lock holders",
            "turn cut short",
            "turn that goes on",
            "turn that goes on on another CPU",
            "turn after sixteen others",
            "turn that ends below its level",
            "wake to the pinned CPU",
            "wake to an idle last CPU",
            "wake over lower work on the last CPU",
            "wake to an idle cache sibling",
            "wake to an idle CPU of the home node",
            "wake to a busy last CPU",
            "wake refused by a full inbox",
            "wake without a budget",
            "wake of a thread that is not asleep",
            "budget spent: throttle",
            "budget spent: cancel",
            "budget spent: fail",
            "refill of a throttled thread",
            "caller without time",
            "server without a reserve",
        ];
        for class in common.iter().chain(own) {
            let seen = total.counts.get(class).copied().unwrap_or(0);
            assert_ne!(seen, 0, "{kind:?}: no seed reached {class:?}");
        }
        let [first, again] = [(); 2].map(|()| churn(kind, 5, Plant::None, None));
        assert_eq!(first, again, "one seed gave two histories");
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            let seeds = total.counts["completed seed"];
            let reached = common
                .iter()
                .chain(own)
                .filter(|name| total.counts.get(**name).is_some_and(|n| *n > 0))
                .count();
            println!("row=g1-observation {run} lanes-{kind:?} {seeds} 0 {reached}");
        }
    }
}

/// DEC-33 with groups on different CPUs, cores of different speed and changing demand.
#[test]
fn fos_8jmrg_lab_groups_keep_their_weighted_share() {
    for kind in KINDS {
        let name = format!("hold of {kind:?}");
        let total = sound(&name, 24, |seed| hold(kind, seed, Plant::None, None));
        assert!(total.longest_window_ns > 1_500_000_000, "{total:?}");
        assert!(total.longest_split_ns > 1_500_000_000, "{total:?}");
        let overdue = total.counts.get("turn of an overdue group");
        assert!(overdue.is_some(), "{kind:?}: no group was overdue");
    }

    // Threads that may move do not need the turns of an overdue group. Others have them.
    let total = sound("roam", 24, |seed| {
        roam(Kind::Shared, seed, Plant::None, None)
    });
    for class in [
        "thread sent where its group runs",
        "thread sent where its group has none",
        "turn of an overdue group",
    ] {
        let seen = total.counts.get(class).copied().unwrap_or(0);
        assert_ne!(seen, 0, "no seed reached {class:?}");
    }
    assert!(total.longest_neglect_ns < GROUP_WAIT_NS, "{total:?}");
}

/// Hold order checking aside, just as in the demoted-cancellation campaign.
/// With one pinned cancellation waiter, the third bypass is the first late
/// turn. This checks the boundary independently of the campaign's seed.
fn check_cancel_bound(kind: Kind) {
    use fos_fuzz::nuc03::Judge;
    use fos_nucleus_sched::{
        BudgetMode, CpuTopology, DispatchAction, ExhaustionPolicy, LaneKind, ThreadSpec,
    };

    for (label, last) in [("served", 1), ("bypassed", 4)] {
        let mut judge = Judge::new(
            kind,
            &[CpuTopology::uniform(0, 0, 0)],
            4,
            Some(Oracle::Starvation),
        );
        judge.group(1, 100, None);
        let lane = |id| {
            if id == 1 {
                LaneKind::Cancel
            } else {
                LaneKind::Ready
            }
        };
        for id in 1..=4 {
            judge.spawned(&ThreadSpec {
                id,
                home_region: 1,
                group: 1,
                base_priority: 4,
                budget_ceiling: 7,
                lane: lane(id),
                deadline_ns: None,
                cancel_severity: 0,
                initial_cpu: 0,
                home_node: 0,
                pinned: true,
                budget: BudgetMode::Own {
                    remaining_ns: 1_000_000,
                    exhaustion: ExhaustionPolicy::Throttle,
                },
            });
        }
        let mut from = None;
        for to in [2, 3, last] {
            assert_eq!(judge.first, None, "early cancellation starvation");
            let action = DispatchAction::Switch {
                from,
                to,
                lane: lane(to),
                next_deadline_ns: None,
            };
            judge.turned(0, from.is_some(), &action);
            from = Some(to);
        }
        let turns = judge.tally.counts["switch"];
        let (step, detail) = match judge.first {
            Some(fault) => (fault.step, format!("{:?}-{}", fault.oracle, fault.cpu)),
            None => (0, String::from("clean")),
        };
        if let Ok(run) = std::env::var("FOS_G1_RUN") {
            println!("row=g1-observation {run} cancel-{kind:?}-{label} {turns} {step} {detail}");
        }
        assert_eq!(turns, 3);
        assert_eq!(step, if last == 1 { 0 } else { 3 });
    }
}

/// Each rule has to find, alone, the defect that was planted for it.
#[test]
fn fos_8jmrg_lab_judge_catches_each_planted_defect() {
    for kind in KINDS {
        check_cancel_bound(kind);
    }
    type Campaign = fn(Kind, u64, Plant, Option<Oracle>) -> Result<Outcome, String>;
    let starve: Campaign = |kind, seed, plant, only| flood(kind, seed, plant != Plant::None, only);
    let planted = [
        (Oracle::Order, Plant::Lane, churn as Campaign),
        (Oracle::Deadline, Plant::Deadline, churn),
        (Oracle::Starvation, Plant::Lane, starve),
        (Oracle::Starvation, Plant::Level, hold),
        (Oracle::Starvation, Plant::Urgent, nap),
        (Oracle::Share, Plant::Weight, hold),
        (Oracle::Share, Plant::Crowd, hold),
        (Oracle::Split, Plant::Split, hold),
        (Oracle::Donation, Plant::Gift, churn),
        (Oracle::Conservation, Plant::Grant, churn),
        (Oracle::Conservation, Plant::Charge, churn),
        (Oracle::Placement, Plant::Node, churn),
        (Oracle::State, Plant::Stop, churn),
        (Oracle::Placement, Plant::Pin, roam),
    ];
    for (kind, (oracle, plant, campaign)) in KINDS
        .into_iter()
        .flat_map(|kind| planted.map(|control| (kind, control)))
    {
        // Only `Scheduler` lets its caller charge a thread, and only `SchedCore` sends one.
        if matches!(
            (kind, plant),
            (Kind::Shared, Plant::Charge) | (Kind::Whole, Plant::Pin)
        ) {
            continue;
        }
        let run = |seed| campaign(kind, seed, plant, Some(oracle)).unwrap().first;
        let (seed, fault) = (0..8)
            .find_map(|seed| Some((seed, run(seed)?)))
            .unwrap_or_else(|| panic!("{kind:?}: {oracle:?} missed {plant:?}"));
        let without = campaign(kind, seed, Plant::None, Some(oracle)).unwrap();
        assert_eq!(without.first, None, "{kind:?}, seed {seed}: not the plant");
        println!("Simulated control {plant:?} in {kind:?}: seed {seed}, {fault:?}");
    }
}

/// Several virtual CPUs use one `SchedCore` at the same time.
#[test]
fn fos_8jmrg_lab_cpus_that_race_lose_nothing() {
    for (scene, seeds) in [(Scene::Mixed, 192), (Scene::Crowd, 24)] {
        let mut total = Tally::default();
        let runs = each(0..seeds, |seed| race(seed, scene, Slip::None));
        for (seed, run) in runs.into_iter().enumerate() {
            let run = run.unwrap_or_else(|error| panic!("{scene:?}, seed {seed}: {error}"));
            assert_eq!(run.fault, None, "{scene:?}, seed {seed}");
            total.add(&run.tally);
        }
        println!("Simulated race, {scene:?}: {seeds} seeds, {total:?}");
        let changes: &[&str] = if scene == Scene::Crowd {
            &[]
        } else {
            &[
                "wake before the block",
                "call that goes straight on",
                "call that waits for a dispatch",
                "slot left in two steps",
                "slot left after the next dispatch",
                "slot left a second time",
                "slot with a new thread",
                "refused by a full inbox",
                "budget spent",
                "no memory",
                "goes on without memory",
                "region refused",
                "region without a place",
                "region that takes its place along",
                "region cleaned by its own CPU",
                "region cleaned by another CPU",
                "region left half clean",
                "region left half clean while its CPU sleeps",
            ]
        };
        for class in [
            "switch",
            "thread that changes its CPU",
            "no free slot",
            "call that fits its thread",
            "call beside another one for its thread",
        ]
        .iter()
        .chain(changes)
        {
            let seen = total.counts.get(class).copied().unwrap_or(0);
            assert_ne!(seen, 0, "{scene:?}: no seed reached {class:?}");
        }
        let [first, again] = [(); 2].map(|()| race(5, scene, Slip::None));
        assert_eq!(first, again, "one seed gave two histories");
    }
}

/// The holder of a lock gets the slot of a weaker thread on another CPU, in whatever order the
/// CPUs take their steps. (`fos-dej1`)
#[test]
fn fos_dej1_lab_holders_of_locks_do_not_wait_for_weaker_threads() {
    let mut total = Tally::default();
    let runs = each(0..192, |seed| race(seed, Scene::Holders, Slip::None));
    for (seed, run) in runs.into_iter().enumerate() {
        let run = run.unwrap_or_else(|error| panic!("seed {seed}: {error}"));
        assert_eq!(run.fault, None, "seed {seed}");
        total.add(&run.tally);
    }
    println!("Simulated race, Holders: 192 seeds, {total:?}");
    // Beside a thread that is as strong it does wait. That has to come often, or nothing is judged.
    let waits = total.counts.get("lock holder waits for a slot").copied();
    assert!(waits.is_some_and(|waits| waits > 100), "{waits:?}");
}

/// Each rule of the observer has to find, by its own words, the mistake that was planted for it. In
/// other seeds another rule can come first. The rule for the calls about a thread also has to refuse
/// each kind of wrong answer in histories that are written by hand.
#[test]
fn fos_8jmrg_lab_race_catches_each_planted_mistake() {
    let mut refused = Vec::new();
    for (answer, right_fits, wrong_refused) in judge_answers() {
        assert!(right_fits, "{answer}: the right answer does not fit");
        assert!(wrong_refused, "{answer}: the wrong answer is not refused");
        refused.push(answer);
    }
    if let Ok(run) = std::env::var("FOS_NUC03_RUN") {
        println!("wake {run} answers-refused {}", refused.join(" "));
    }
    let planted = [
        (Scene::Mixed, Slip::Kick, "sleeps"),
        (Scene::Holders, Slip::Busy, "waits for the slot"),
        (Scene::Mixed, Slip::Switched, "has its registers"),
        (Scene::Mixed, Slip::Seen, "letters"),
        (Scene::Mixed, Slip::Slot, "run, cap"),
        (Scene::Mixed, Slip::Grant, "granted and run"),
        (Scene::Mixed, Slip::Mask, "locks at once"),
        (Scene::Mixed, Slip::Rest, "is not clean"),
        (Scene::Mixed, Slip::Help, "is not clean"),
        (Scene::Mixed, Slip::Unsaid, "left a second time"),
        (Scene::Mixed, Slip::Kept, "has generation"),
        (Scene::Mixed, Slip::Unheard, "does not fit"),
        (Scene::Mixed, Slip::Twice, "does not fit"),
        (Scene::Crowd, Slip::Clock, "waited"),
    ];
    for (scene, slip, words) in planted {
        let run = |seed| {
            let run = race(seed, scene, slip);
            run.unwrap_or_else(|error| panic!("{slip:?}, seed {seed}: {error}"))
                .fault
        };
        let found = (0..32)
            .find_map(|seed| Some((seed, run(seed).filter(|fault| fault.contains(words))?)))
            .unwrap_or_else(|| panic!("nobody found {slip:?}"));
        println!(
            "Simulated control {slip:?}: seed {}, {:.200}",
            found.0, found.1
        );
    }
}
