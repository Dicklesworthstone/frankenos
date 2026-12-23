//! `SEC.03` G1 (`fos-sqciw`): no R2 or R3 effect without an intent that survives a restart.
#![forbid(unsafe_code)]

use fos_fuzz::sec03::{Broker, HONEST, Plan, Recovery, run_campaign};

const WORLDS: u64 = 48;
const MOMENTS: u64 = 160;

#[test]
fn fos_sqciw_nothing_consequential_leaves_without_a_durable_intent() {
    let report = run_campaign(WORLDS, MOMENTS, HONEST);
    println!("{report:?}");
    assert_eq!(report.first_divergence, None);
    assert_eq!(report.worlds, WORLDS);
    for (what, count) in [
        ("private writes", report.private_writes),
        ("declared sends", report.declared_sends),
        ("consequential", report.consequential),
        ("arrived", report.arrived),
        ("lost on the way", report.lost_on_the_way),
        ("replies lost", report.replies_lost),
        ("late receipts", report.late_receipts),
        ("restarts", report.restarts),
    ] {
        assert!(count > 0, "no {what}: {report:?}");
    }
    // Every way in which the service can be missing has happened, each under its own name. Until
    // it reports for the first time the log is only memory.
    let seen: Vec<&str> = report.refusals.keys().map(String::as_str).collect();
    assert_eq!(
        seen,
        [
            "AuditDegraded",
            "AuditVolatile",
            "GrantAllowanceExhausted",
            "IntentNotDurable",
            "StaleWitnessEpoch",
            "WitnessRecovering",
            "WitnessReserveFull",
            "WitnessUnavailable",
        ]
    );
}

/// The guest until `STA.12`: the log is memory, and what is confined goes on.
#[test]
fn fos_sqciw_without_a_witness_service_only_confined_effects_leave() {
    let plan = Plan {
        service: false,
        ..HONEST
    };
    let report = run_campaign(WORLDS, MOMENTS, plan);
    println!("{report:?}");
    assert_eq!(report.first_divergence, None);
    let count = |reason: &str| report.refusals.get(reason).copied().unwrap_or(0);
    assert!(count("AuditVolatile") > 0 && report.arrived > 0);
    assert_eq!(
        count("AuditVolatile") + count("AuditDegraded"),
        report.consequential,
        "{report:?}"
    );
}

#[test]
fn fos_sqciw_each_planted_defect_is_caught() {
    let broker = |broker| Plan { broker, ..HONEST };
    let mut first = broker(Broker::ActsFirst);
    first.service = false;
    let ask_first = Plan {
        recovery: Recovery::AskFirst,
        ..HONEST
    };
    let missing = "with no intent on stable storage";
    for (plan, what) in [
        (first, "although the program was refused"),
        (broker(Broker::BelievesTheHandOver), missing),
        (broker(Broker::CallsItHarmless), missing),
        (
            broker(Broker::RenewsAnOldAnswer),
            "had written down that it never would",
        ),
        (ask_first, "had written down that it never would"),
        (broker(Broker::SendsAgain), "for the second time"),
        (
            broker(Broker::ClosesTheBook),
            "although the receipt says that it did not",
        ),
    ] {
        let found = run_campaign(4 * WORLDS, MOMENTS, plan).first_divergence;
        println!("{plan:?}: {found:?}");
        assert!(
            found.as_deref().is_some_and(|found| found.contains(what)),
            "{plan:?}: {found:?}"
        );
    }
}
