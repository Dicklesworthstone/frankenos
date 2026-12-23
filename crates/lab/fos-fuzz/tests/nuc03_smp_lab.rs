//! `NUC.03` G1 `fos-lab` multi-CPU seeded campaigns and fault controls: the SMP scheduler of
//! the guest (`fos-gmu0o.3.2`) and the full per-CPU scheduler (`fos-8jmrg`).
#![forbid(unsafe_code)]

use fos_fuzz::nuc03::{Oracle, Outcome, Plant, Tally, churn, flood, hold};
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
        assert!(
            ctrl.caught,
            "control {} missed: {}",
            ctrl.name, ctrl.diagnostic
        );
    }
}

/// Run a campaign with every rule on. The first broken one stops it and names the seed.
fn sound(name: &str, seeds: u64, campaign: impl Fn(u64) -> Result<Outcome, String>) -> Tally {
    let mut total = Tally::default();
    for seed in 0..seeds {
        let run = campaign(seed).unwrap();
        assert_eq!(run.first, None, "{name} seed {seed}: {:?}", run.tally);
        total.add(&run.tally);
    }
    println!("Simulated {name}: {seeds} seeds, {:?}", total.counts);
    total
}

#[test]
fn fos_8jmrg_lab_campaign_judges_order_starvation_and_budgets() {
    let mut total = sound("churn", 96, |seed| churn(seed, Plant::None, None));
    total.add(&sound("flood", 8, |seed| flood(seed, false, None)));
    for class in [
        "switch",
        "continue",
        "idle",
        "yield",
        "steal",
        "sweep",
        "streak break",
        "wake to the pinned CPU",
        "wake to an idle last CPU",
        "wake over lower work on the last CPU",
        "wake to an idle cache sibling",
        "wake to an idle CPU of the home node",
        "wake to a busy last CPU",
        "wake refused by a full inbox",
        "wake without a budget",
        "wake of a thread that is not asleep",
        "repeated wake before the first arrived",
        "budget spent: throttle",
        "budget spent: cancel",
        "budget spent: fail",
        "refill of a throttled thread",
    ] {
        let seen = total.counts.get(class).copied().unwrap_or(0);
        assert_ne!(seen, 0, "no seed reached {class:?}");
    }
    let [first, again] = [(); 2].map(|()| churn(5, Plant::None, None));
    assert_eq!(first, again, "one seed gave two histories");
}

/// DEC-33 with groups on different CPUs, cores of different speed and changing demand.
#[test]
fn fos_8jmrg_lab_groups_keep_their_weighted_share() {
    let total = sound("hold", 24, |seed| hold(seed, Plant::None, None));
    assert!(total.longest_window_ns > 1_500_000_000, "{total:?}");
}

/// Each rule has to find, alone, the defect that was planted for it.
#[test]
fn fos_8jmrg_lab_judge_catches_each_planted_defect() {
    type Campaign = fn(u64, Plant, Option<Oracle>) -> Result<Outcome, String>;
    let starve: Campaign = |seed, _, only| flood(seed, true, only);
    let planted = [
        (Oracle::Order, Plant::Lane, churn as Campaign),
        (Oracle::Deadline, Plant::Deadline, churn),
        (Oracle::Starvation, Plant::Lane, starve),
        (Oracle::Share, Plant::Weight, hold),
        (Oracle::Conservation, Plant::Grant, churn),
        (Oracle::Conservation, Plant::Charge, churn),
        (Oracle::Placement, Plant::Node, churn),
        (Oracle::State, Plant::Stop, churn),
    ];
    for (oracle, plant, campaign) in planted {
        let (seed, fault) = (0..8)
            .find_map(|seed| Some((seed, campaign(seed, plant, Some(oracle)).unwrap().first?)))
            .unwrap_or_else(|| panic!("{oracle:?} missed {plant:?}"));
        assert_eq!(fault.oracle, oracle);
        println!("Simulated control {plant:?}: seed {seed}, {fault:?}");
    }
}
