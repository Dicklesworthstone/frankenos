use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn verify_full_objects_corpus() {
    let summary = fos_lab::objects::campaign(None).unwrap();
    println!("{}", summary.value());
    assert!(summary.value().contains("seeds=16384 steps=1048576 "));
}

#[test]
fn replay_object_schedule_by_seed_in_a_fresh_process() {
    let run = |seed| {
        Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .args(["objects", seed])
            .output()
            .unwrap()
    };
    let first = run("18446744073709551615");
    assert!(first.status.success(), "{:?}", first.stderr);
    assert_eq!(first.stdout, run("18446744073709551615").stdout);
    let trace = String::from_utf8(first.stdout).unwrap();
    assert_eq!(trace.lines().filter(|l| l.starts_with("seed=")).count(), 64);
    assert!(trace.contains("step=64 "));
    assert!(!run("18446744073709551616").status.success());
}

#[test]
fn both_profiles_exercise_all_orders_and_replay_identically() {
    let a = fos_lab::campaign("unbound").unwrap();
    let b = fos_lab::campaign("unbound").unwrap();
    assert_eq!(a.value(), b.value());
    let mut sections = a.value().split("\npage=").skip(1);
    for size in ["4096 ", "16384 "] {
        let mut orders = Vec::new();
        for _ in 0..3 {
            let part = sections.next().unwrap();
            assert!(part.starts_with(size));
            let order = part
                .lines()
                .next()
                .unwrap()
                .split_once("schedule=")
                .unwrap()
                .1;
            orders.push(order);
            assert!(part.contains("Err(Exhausted)"));
            assert!(part.contains("Err(Denied)"));
            assert!(part.contains("Err(Stale)"));
            if order.starts_with("[Commit") {
                assert!(part.contains("end free=9 spent=3 child=Closed"));
            } else {
                assert!(part.contains("Err(Busy)"));
                assert!(part.contains("end free=10 spent=2 child=Closed"));
            }
        }
        orders.sort();
        assert_eq!(
            orders,
            [
                "[Cancel(1), Commit(0), Drain(1)]",
                "[Cancel(1), Drain(1), Commit(0)]",
                "[Commit(0), Cancel(1), Drain(1)]",
            ]
        );
    }
    assert!(sections.next().is_none());
    fos_lab::replay(a.value(), "unbound").unwrap();
}

#[test]
fn report_the_first_changed_line_and_reject_incomplete_evidence() {
    let a = fos_lab::campaign("unbound").unwrap();
    let trace = a.value();
    let damaged = trace.replacen("Exhausted", "Denied", 1);
    assert_eq!(
        fos_lab::replay(&damaged, "unbound"),
        Err("replay diverged at line 4".to_string())
    );
    assert!(fos_lab::replay(trace.trim_end(), "unbound").is_err());
    assert!(fos_lab::replay(&format!("{trace}extra\n"), "unbound").is_err());
    assert!(fos_lab::replay("spark-v1 Native tree=unbound\n", "unbound").is_err());
    let bound = "1234567890abcdef1234567890abcdef12345678";
    let labeled = trace.replacen("unbound", bound, 1);
    fos_lab::replay(&labeled, bound).unwrap();
    assert!(fos_lab::replay(&labeled, "unbound").is_err());
    assert!(fos_lab::replay(&trace.replacen("seed=0", "seed=1", 1), "unbound").is_err());
}

#[test]
fn pipe_real_driver_output_into_a_separate_replayer() {
    let run = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .env("FOS_SOURCE_TREE", "unbound")
        .output()
        .unwrap();
    assert!(run.status.success(), "{:?}", run.stderr);
    assert!(run.stdout.starts_with(b"spark-v1 Simulated"));
    let mut replay = Command::new(env!("CARGO_BIN_EXE_spark-replay"))
        .env("FOS_SOURCE_TREE", "unbound")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    replay.stdin.take().unwrap().write_all(&run.stdout).unwrap();
    let verified = replay.wait_with_output().unwrap();
    assert!(verified.status.success());
    assert_eq!(
        verified.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
}
