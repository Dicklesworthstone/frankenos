use std::io::Write;
use std::process::{Command, Stdio};

fn replay_process(args: &[&str], record: &[u8]) -> std::process::Output {
    replay_at("unbound", args, record)
}

fn replay_at(tree: &str, args: &[&str], record: &[u8]) -> std::process::Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_spark-replay"))
        .env("FOS_SOURCE_TREE", tree)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(record).unwrap();
    child.wait_with_output().unwrap()
}

fn nmi_replay_checks_the_frame_and_the_retiring_carrier() {
    let tree = "aabbccddaabbccddaabbccddaabbccddaabbccdd";
    let capture = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", tree)
            .arg("nmi")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = capture();
    assert_eq!(trace, capture());
    let lines: Vec<_> = trace.split_inclusive('\n').collect();
    assert_eq!(lines.len(), 10);
    assert_eq!(lines[0], format!("nmi-campaign-v1 Simulated tree={tree}\n"));
    assert_eq!(lines[9], "end reaped=8 rejected=4\n");
    for (rows, holds) in lines[1..9].as_chunks::<4>().0.iter().zip([3, 5]) {
        for (row, (mode, verdict)) in rows.iter().zip([
            ("normal", "returned"),
            ("terminal-nmi", "abandoned"),
            ("unwind-mutant", "rejected-return"),
            ("duplicate-hold-mutant", "rejected-holds"),
        ]) {
            assert!(row.starts_with(&format!("nmi-v1 mode={mode} holds={holds} ")));
            assert!(row.contains("armed=1 cpu=0 tick=1"));
            assert!(row.ends_with(&format!(" verdict={verdict}\n")));
        }
        assert!(rows[0].contains("interrupt=Irq(5) depth=1 saved_masked=false"));
        assert!(rows[1].contains("drops=0 core_resumes=1 component_returns=0"));
        assert!(rows[2].contains("drops=1 core_resumes=1 component_returns=1"));
        assert!(rows[3].contains(&format!("core_retired={holds} exact_holds=false")));
    }
    let ok = replay_at(tree, &["nmi"], trace.as_bytes());
    assert!(ok.status.success(), "{:?}", ok.stderr);
    assert_eq!(ok.stdout, b"Simulated campaign replayed byte for byte\n");
    let reject = |candidate: String, line: usize| {
        let output = replay_at(tree, &["nmi"], candidate.as_bytes());
        assert!(!output.status.success() && output.stdout.is_empty());
        let diagnostic = String::from_utf8(output.stderr).unwrap();
        assert!(
            diagnostic.contains(&format!("diverged at line {line}\"")),
            "{diagnostic}"
        );
    };
    for (before, after, first) in [
        (tree, "unbound", 1),
        ("mode=normal", "mode=terminal-nmi", 2),
        ("saved_masked=true", "saved_masked=false", 3),
        ("core_retired=3", "core_retired=0", 3),
        ("verdict=rejected-return", "verdict=abandoned", 4),
        ("exact_holds=false", "exact_holds=true", 5),
        ("holds=5", "holds=3", 6),
        ("rejected=4", "rejected=0", 10),
    ] {
        reject(trace.replacen(before, after, 1), first);
    }
    let mut copy = lines.clone();
    copy.swap(2, 3);
    reject(copy.concat(), 3);
    reject(trace.replacen(lines[2], "", 1), 3);
    reject(trace.replacen(lines[2], &lines[2].repeat(2), 1), 4);
    reject(lines[..9].concat(), 10);
    reject(format!("{trace}extra\n"), 11);
    assert!(!replay_at(tree, &["cpu"], trace.as_bytes()).status.success());
}

fn mmu_replay_binds_irq_order_frame_reuse_and_first_stale_access() {
    let tree = "0123456789abcdef0123456789abcdef01234567";
    let capture = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", tree)
            .arg("mmu")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = capture();
    assert_eq!(trace, capture());
    assert!(trace.starts_with(&format!(
        "mmu-v1 Simulated tree={tree} asid=3 page=6 frame=7 offset=3\n"
    )));
    assert!(trace.ends_with("end cases=4 turns=40\n"));
    let cases: Vec<_> = trace.split("\ncase=").skip(1).collect();
    assert_eq!(cases.len(), 4);
    for (block, (seed, order, last, mutant)) in cases.iter().zip([
        (0, "0101210002", 0, false),
        (0, "0101210002", 0, true),
        (2, "0101200102", 1, false),
        (2, "0101200102", 1, true),
    ]) {
        assert!(block.starts_with(&format!(
            "shootdown seed={seed} mutant={mutant} schedule={order}\n"
        )));
        assert_eq!(block.matches("\nstep=").count(), 10);
        assert!(block.contains("access=3 cpu=1 deferred=(false, [5])"));
        assert!(block.contains("access=4 cpu=2 park=Err(ParkedOnInvalidDescriptor"));
        assert!(block.contains("access=9 cpu=2 retry=(0, Ok(0), Err(PermissionFault"));
        assert_eq!(block.matches("stale-read=").count(), usize::from(mutant));
        assert_eq!(
            block.matches("stale-drain=").count(),
            usize::from(mutant && last == 1)
        );
        if mutant {
            assert!(block.contains(&format!(
                "access=6 cpu=0 unfenced=Ok(2)\naccess=7 cpu={last} stale-read=Err(StaleTranslationAccess"
            )));
            assert!(block.contains("frame: PhysFrame(7), cached_gen: 1, live_gen: 2"));
            assert!(block.contains("access=8 cpu=0 publish=Err(UnknownShootdown(1))"));
        } else {
            assert!(block.contains(&format!("ticket_id: 1, unacked_cores: [{last}]")));
            assert!(
                block
                    .contains("access=8 cpu=0 drained=(Some(91), 0)\naccess=8 cpu=0 publish=Ok(2)")
            );
        }
    }
    let replay = replay_at(tree, &["mmu"], trace.as_bytes());
    assert!(replay.status.success(), "{:?}", replay.stderr);
    assert_eq!(
        replay.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
    let lines: Vec<_> = trace.split_inclusive('\n').collect();
    let reject = |candidate: String, line: usize| {
        let output = replay_at(tree, &["mmu"], candidate.as_bytes());
        assert!(!output.status.success() && output.stdout.is_empty());
        let diagnostic = String::from_utf8(output.stderr).unwrap();
        assert!(
            diagnostic.contains(&format!("diverged at line {line}\""))
                || diagnostic.contains(&format!("diverged at line {line} decision ")),
            "{diagnostic}"
        );
    };
    for (before, after) in [
        (tree, "unbound"),
        ("seed=0", "seed=2"),
        ("0101210002", "0101200102"),
        ("deferred=(false", "deferred=(true"),
        ("unacked_cores: [0]", "unacked_cores: []"),
        ("cached_gen: 1", "cached_gen: 2"),
        ("stale-drain", "drain"),
        ("publish=Ok(2)", "publish=Ok(1)"),
    ] {
        let first = lines.iter().position(|s| s.contains(before)).unwrap();
        reject(trace.replacen(before, after, 1), first + 1);
    }
    let i = lines.iter().position(|s| s.contains("stale-read")).unwrap();
    let mut changed = lines.clone();
    changed.swap(i, i + 1);
    reject(changed.concat(), i + 1);
    let mut changed = lines.clone();
    changed.insert(i, lines[i]);
    reject(changed.concat(), i + 2);
    reject(trace.replacen(lines[i], "", 1), i + 1);
    reject(lines[..lines.len() - 1].concat(), lines.len());
    reject(format!("{trace}extra\n"), lines.len() + 1);
    assert!(!replay_at(tree, &["cpu"], trace.as_bytes()).status.success());
}

fn copy_replay_checks_access_history_and_the_minimal_witness() {
    let record = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", "unbound")
            .arg("copy")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = record();
    assert_eq!(trace, record());
    assert!(trace.starts_with("copy-v1 Simulated tree=unbound initial=4 limit=8 replacement=32\n"));
    assert!(trace.ends_with("end cases=8 turns=30 accesses=24\n"));
    let cases: Vec<_> = trace
        .lines()
        .filter(|line| line.starts_with("case="))
        .collect();
    assert_eq!(
        cases,
        [
            "case=DoubleFetch seed=0 writer=0 schedule=10",
            "case=DoubleFetch seed=3 writer=3 schedule=00010",
            "case=DoubleFetch seed=6 writer=2 schedule=00100",
            "case=DoubleFetch seed=10 writer=1 schedule=01000",
            "case=DoubleFetch seed=17 writer=4 schedule=00001",
            "case=Snapshot seed=0 writer=1 schedule=010",
            "case=Snapshot seed=1 writer=2 schedule=001",
            "case=Snapshot seed=3 writer=0 schedule=10",
        ]
    );
    assert_eq!(
        trace
            .matches("result=Err(LengthExceedsBound { observed_len: 32, max_len: 8 })")
            .count(),
        2
    );
    assert_eq!(trace.matches("result=Ok(4)").count(), 5);
    assert_eq!(trace.matches("result=Ok(32)").count(), 1);
    assert_eq!(trace.matches("double-fetch").count(), 1);
    assert!(trace.contains(
        "access=0 cpu=0 object=9 incarnation=1 start=0 len=4 Read Acquire\n\
         access=1 cpu=1 object=9 incarnation=1 start=0 len=1 Write Release\n\
         access=2 cpu=0 object=9 incarnation=1 start=0 len=4 Read Acquire\n\
         access=3 cpu=0 object=9 incarnation=1 start=4 len=32 Read Acquire\n\
         double-fetch steps=0,1,2 reproduced=true\nresult=Ok(32)\n"
    ));
    assert_eq!(trace.matches("len=12 Read Acquire").count(), 3);
    assert!(!trace.contains("good"));
    let replay = replay_process(&["copy"], trace.as_bytes());
    assert!(replay.status.success(), "{:?}", replay.stderr);
    assert_eq!(
        replay.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );

    let lines: Vec<_> = trace.split_inclusive('\n').collect();
    let reject = |candidate: String, first: usize| {
        assert_ne!(candidate, trace);
        let output = replay_process(&["copy"], candidate.as_bytes());
        assert!(!output.status.success() && output.stdout.is_empty());
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains(&format!("diverged at line {first}")),
            "{error}"
        );
    };
    for (before, after) in [
        ("tree=unbound", "tree=other"),
        ("seed=10", "seed=11"),
        ("schedule=01000", "schedule=00100"),
        ("object=9", "object=8"),
        ("incarnation=1", "incarnation=2"),
        ("len=32", "len=4"),
        ("Read Acquire", "Read Relaxed"),
        ("steps=0,1,2", "steps=0,2,1"),
        ("result=Ok(32)", "result=Ok(4)"),
    ] {
        let first = lines.iter().position(|s| s.contains(before)).unwrap() + 1;
        reject(trace.replacen(before, after, 1), first);
    }
    let i = lines
        .iter()
        .position(|s| s.starts_with("access=2 "))
        .unwrap();
    let mut dropped = lines.clone();
    dropped.remove(i);
    reject(dropped.concat(), i + 1);
    let mut duplicated = lines.clone();
    duplicated.insert(i, lines[i]);
    reject(duplicated.concat(), i + 2);
    let mut reordered = lines.clone();
    reordered.swap(i, i + 1);
    reject(reordered.concat(), i + 1);
    reject(lines[..lines.len() - 1].concat(), lines.len());
    reject(format!("{trace}\n"), lines.len() + 1);
}

fn unified_replay_binds_the_tied_wakes_and_the_actual_storage_result() {
    let record = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", "unbound")
            .arg("unified")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = record();
    assert_eq!(trace, record());
    let prefix = "unified-io-v2 Simulated tree=unbound\n\
                  case seed=0\n\
                  ticket=0 decision=Reserved protected=2 bytes=1 ops=1\n\
                  step=0 tick=0 eligible=1 ready=cpu:0 chosen=cpu:0 outcome=Cpu(Park)\n\
                  log tick=0 event=pending\n\
                  step=1 tick=50 eligible=3 ready=timer:1,io:0,wake:1 chosen=timer:1 outcome=TimerFired\n\
                  log tick=50 event=cancel\n\
                  step=2 tick=51 eligible=2 ready=io:0,wake:1 chosen=wake:1 outcome=TaskWoken\n\
                  log tick=51 event=task woke=true\n\
                  step=3 tick=52 eligible=2 ready=cpu:0,io:0 chosen=cpu:0 outcome=Cpu(Park)\n\
                  log tick=52 event=pending\n\
                  step=4 tick=53 eligible=1 ready=io:0 chosen=io:0 outcome=IoCompleted\n\
                  log tick=53 event=io woke=true\n\
                  step=5 tick=54 eligible=1 ready=cpu:0 chosen=cpu:0 outcome=Cpu(Exit)\n\
                  log tick=54 event=collected Err(Cancelled)\n";
    assert!(trace.starts_with(prefix));
    assert_eq!(trace.matches("log tick=").count(), 167);
    assert_eq!(trace.matches("result=Cancelled byte=65").count(), 17);
    assert_eq!(trace.matches("result=Written(1) byte=66").count(), 15);
    assert_eq!(trace.matches("outcome=Cpu(Park)\n").count(), 39);
    assert_eq!(
        trace
            .matches("decision=Retired protected=1 bytes=2 ops=2\nresult=Cancelled")
            .count(),
        17
    );
    assert_eq!(
        trace
            .matches("decision=Retired protected=1 bytes=3 ops=3\nresult=Written")
            .count(),
        15
    );
    assert_eq!(
        trace.matches("event=collected Err(Cancelled)\n").count(),
        17
    );
    assert_eq!(trace.matches("event=collected Ok(1)\n").count(), 15);
    assert!(trace.ends_with("end cases=32 turns=167 orders=6 cancelled=17 written=15 reparks=7\n"));
    let replay = replay_process(&["unified"], trace.as_bytes());
    assert!(
        replay.status.success(),
        "{}",
        String::from_utf8_lossy(&replay.stderr)
    );
    assert_eq!(
        replay.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
    assert!(!replay_process(&["cpu"], trace.as_bytes()).status.success());
    for (from, to) in [
        ("unified-io-v2", "unified-io-v1"),
        ("tree=unbound", "tree=other"),
        ("seed=0", "seed=1"),
        ("timer:1,io:0,wake:1", "timer:1,io:0,wake:2"),
        ("chosen=timer:1", "chosen=io:0"),
        ("ticket=0", "ticket=1"),
        ("Reserved protected=2", "Reserved protected=1"),
        ("Retired", "Leaked"),
        ("bytes=2 ops=2", "bytes=3 ops=3"),
        ("tick=53", "tick=52"),
        ("Cpu(Park)", "Cpu(Exit)"),
        ("log tick=0 event=pending\n", ""),
        ("log tick=50", "log tick=51"),
        ("event=cancel\n", "event=cancel\nlog tick=50 event=cancel\n"),
        ("task woke=true", "task woke=false"),
        ("collected Err(Cancelled)", "collected Ok(1)"),
        ("result=Cancelled", "result=Written(1)"),
        ("byte=66", "byte=65"),
        ("reparks=7\n", "reparks=7"),
        ("reparks=7\n", "reparks=7\nX"),
    ] {
        let changed = trace.replacen(from, to, 1);
        assert_ne!(changed, trace);
        let line = trace
            .split_inclusive('\n')
            .zip(changed.split_inclusive('\n'))
            .take_while(|(a, b)| a == b)
            .count()
            + 1;
        let rejected = replay_process(&["unified"], changed.as_bytes());
        assert!(
            !rejected.status.success() && rejected.stdout.is_empty(),
            "{from}"
        );
        let message = String::from_utf8(rejected.stderr).unwrap();
        assert!(
            message
                .split("line ")
                .nth(1)
                .and_then(|s| s.split(|c: char| !c.is_ascii_digit()).next())
                == Some(line.to_string().as_str()),
            "{from}: {message}"
        );
    }
    // A later invalid choice must not hide an earlier wrong seed, boundary or note.
    let bad_choice = trace.replacen("chosen=timer:1", "chosen=io:0", 1);
    for (from, to, line) in [
        ("seed=0", "seed=1", 2),
        ("Cpu(Park)", "Cpu(Exit)", 4),
        ("event=pending", "event=private-marker", 5),
    ] {
        let changed = bad_choice.replacen(from, to, 1);
        let rejected = replay_process(&["unified"], changed.as_bytes());
        assert!(!rejected.status.success() && rejected.stdout.is_empty());
        let message = String::from_utf8_lossy(&rejected.stderr);
        assert!(message.contains(&format!("line {line}")), "{message}");
        assert!(!message.contains("private-marker"));
    }
}

#[test]
fn cpu_corpus_replays_the_pinned_lost_wake_in_a_fresh_process() {
    let record = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", "unbound")
            .arg("cpu")
            .output()
            .unwrap();
        assert!(output.status.success(), "{:?}", output.stderr);
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = record();
    assert_eq!(trace, record());
    let first = "cpu-v1 Simulated tree=unbound\n\
                 case=lost-wake seed=0 schedule=010\n\
                 step=0 tick=0 ready=3 cpu=0 Yield\n\
                 step=1 tick=1 ready=3 cpu=1 Exit\n\
                 step=2 tick=2 ready=1 cpu=0 Exit\n\
                 end published=true waiter=lost-wake@2\n";
    assert!(trace.starts_with(first));
    assert!(
        trace[first.len()..].starts_with(
            &first[first.find("case=").unwrap()..]
                .replace("case=lost-wake", "case=recheck")
                .replace("lost-wake@2", "awake")
        )
    );
    assert!(trace.contains(
        "case=timers schedule=0110\n\
                            step=0 tick=0 ready=3 cpu=0 SleepUntil(90)\n\
                            step=1 tick=1 ready=2 cpu=1 SleepUntil(50)\n\
                            step=2 tick=50 ready=2 cpu=1 Exit\n\
                            step=3 tick=90 ready=1 cpu=0 Exit\n"
    ));
    assert_eq!(trace.matches("\nstep=").count(), 580);
    assert_eq!(trace.matches("\ncase=four ").count(), 16);
    assert_eq!(trace.matches("waiter=lost-wake@2").count(), 22);
    assert_eq!(trace.matches("waiter=awake").count(), 106);
    assert!(trace.ends_with("end cases=145 turns=580 lost=22\n"));
    let replay = replay_process(&["cpu"], trace.as_bytes());
    assert!(replay.status.success(), "{:?}", replay.stderr);
    println!(
        "row=cpu-v1 seed=0 schedule=010 lost-wake@2 recheck=awake cases=145 turns=580 lost=22"
    );
    for (mutated, location) in [
        (trace.replacen("tree=unbound", "tree=other", 1), "line 1"),
        (trace.replacen("seed=0", "seed=1", 1), "line 2"),
        (
            trace.replacen("schedule=010", "schedule=001", 1),
            "line 2 decision 1",
        ),
        (
            trace.replacen("tick=1 ready=3", "tick=1 ready=1", 1),
            "line 4",
        ),
        (trace.replacen("lost-wake@2", "awake", 1), "line 6"),
        (
            trace.replacen("SleepUntil(90)", "SleepUntil(91)", 1),
            "line 643",
        ),
        (trace.trim_end().to_owned(), "line 855"),
        (format!("{trace}\n"), "line 856"),
    ] {
        let result = replay_process(&["cpu"], mutated.as_bytes());
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        let observed = String::from_utf8(result.stderr).unwrap();
        println!(
            "row=cpu-v1 expected={location} observed={}",
            observed.trim()
        );
        assert_eq!(
            observed.trim(),
            format!("Error: \"cpu replay diverged at {location}\"")
        );
    }
}

#[test]
fn budget_deadlines_and_cleanup_replay_across_processes() {
    let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .env("FOS_SOURCE_TREE", "unbound")
        .arg("budgets")
        .output()
        .unwrap();
    assert!(output.status.success(), "{:?}", output.stderr);
    let trace = String::from_utf8(output.stdout).unwrap();
    assert!(trace.starts_with("budgets-v1 Simulated tree=unbound\n"));
    let mut cases = trace.split("\ncase=").skip(1);
    for (name, balance, decision) in [
        ("EarlyCommit", "r0=Open/12/9/0/0/3 cpu=6/5/1", "Committed"),
        ("Rollback", "r0=Open/12/10/0/0/2 cpu=6/5/1", "Aborted"),
        ("ExpiredDrain", "r0=Open/12/7/5/0/0 cpu=6/2/0", "Reserved"),
        ("GraceReturned", "r0=Open/12/10/0/0/2 cpu=6/4/2", "Aborted"),
        ("GraceExhausted", "r0=Open/12/7/5/0/0 cpu=6/2/0", "Reserved"),
        ("MemberExit", "r0=Open/12/10/0/0/2 cpu=6/4/2", "Aborted"),
        ("FundedClose", "r0=Open/12/10/0/0/2 cpu=9/4/4", "Aborted"),
        ("FundedExpiry", "r0=Open/12/7/5/0/0 cpu=9/2/0", "Reserved"),
    ] {
        let case = cases.next().unwrap();
        assert_eq!(case.lines().next(), Some(name));
        let funded = matches!(name, "FundedClose" | "FundedExpiry");
        if funded {
            assert!(case.contains("cpu=6/3/0 ceiling=4 deadline=70 grace=Some(2)"));
            assert!(case.contains("cpu=6/0/2 ceiling=4 deadline=70 grace=Some(1)"));
            assert!(case.contains("11 Reserve(1, 0) Err(Exhausted) now=69"));
        } else if matches!(name, "GraceReturned" | "GraceExhausted" | "MemberExit") {
            assert!(case.contains("cpu=4/2/0 ceiling=4 deadline=70 grace=Some(2)"));
            assert!(case.contains("cpu=4/1/2 ceiling=4 deadline=70 grace=Some(1)"));
        } else {
            assert!(case.contains("cpu=4/4/0 ceiling=4 deadline=70"));
        }
        assert_eq!(
            case.matches("Err(Exhausted)").count(),
            if funded { 3 } else { 2 }
        );
        assert!(case.contains("AdvanceTo(70) Ok(Done) now=70"));
        assert!(case.contains("cause=Some(Deadline)"));
        assert!(case.contains("DrainUntil(1, 72) Ok(Done) now=70"));
        assert!(case.contains("cleanup=PendingUntil(72)"));
        assert!(!case.contains("ExpireDrain("));
        if name == "EarlyCommit" {
            assert!(case.contains("Commit(0) Ok(Done) now=69"));
            assert!(case.contains("Commit(0) Err(Settled) now=70"));
        } else {
            assert!(case.contains("Commit(0) Err(Closing) now=70"));
        }
        let end = case.lines().last().unwrap();
        let cutoff = case
            .lines()
            .find(|line| line.contains("AdvanceTo(72)"))
            .unwrap();
        assert!(end.contains(balance), "{end}");
        assert!(end.contains(&format!("t0={decision}/1/1")), "{end}");
        assert!(end.contains("kind=SemaphorePermit holder=SoleMember(1)"));
        if funded {
            assert!(end.contains("protected=1 r1="));
        }
        if matches!(name, "ExpiredDrain" | "GraceExhausted" | "FundedExpiry") {
            assert!(cutoff.contains("cleanup=Expired expired=true"));
            assert!(case.contains("Abort(0) Err(Closing) now=72"));
            assert!(case.contains("Finalize(1) Err(ForcedFinalizationRequired) now=72"));
            if matches!(name, "GraceExhausted" | "FundedExpiry") {
                if funded {
                    assert!(end.contains(
                        "r1=Draining/5/2/0/1/2 cpu=6/1/3 ceiling=4 deadline=70 grace=Some(0)"
                    ));
                    assert!(end.contains("expired=true protected=2 t0=Reserved"));
                } else {
                    assert!(end.contains(
                        "r1=Draining/5/2/0/1/2 cpu=4/1/3 ceiling=4 deadline=70 grace=Some(0)"
                    ));
                }
                assert!(case.contains("Abort(0) Err(Closing) now=70"));
                assert!(case.contains("Finalize(1) Err(ForcedFinalizationRequired) now=70"));
            } else {
                assert!(end.contains("r1=Draining/5/2/0/1/2 cpu=4/3/1"));
            }
            assert!(end.contains("expired=true"));
        } else {
            if name == "FundedClose" {
                assert!(case.contains("17 Abort(0) Ok(Done) now=70"));
                assert!(case.contains("18 ExitMember(1) Ok(Exited { leaked: 0 }) now=70"));
                assert!(end.contains("r1=Closed/5/0/0/0/2 cpu=6/0/4"));
                assert!(end.contains("expired=false protected=0 t0=Aborted"));
            } else if name == "MemberExit" {
                assert!(case.contains("16 Abort(0) Ok(Done) now=70"));
                assert!(case.contains("17 ExitMember(1) Ok(Exited { leaked: 0 }) now=70"));
            } else {
                assert!(case.contains("FinishCleanup(1) Ok(Done) now=70"));
            }
            assert!(cutoff.contains("cleanup=Finished expired=false"));
            assert!(end.contains("r1=Closed/5/0/0/0/"));
        }
    }
    let guest = cases.next().unwrap();
    assert_eq!(guest.lines().next(), Some("GuestDrain"));
    for event in [
        "8 LeaveGuest(GuestId(0)) Err(Busy) now=69",
        "10 SpendGuestCpu(GuestId(1), 1) Err(Exhausted) now=69",
        "12 EnterGuest { home: 0, region: 2 } Err(Closing) now=70",
        "13 SpendGuestCpu(GuestId(1), 1) Err(Closing) now=70",
        "16 Finalize(2) Err(Busy) now=70",
        "18 LeaveGuest(GuestId(1)) Err(Stale) now=70",
        "21 Finalize(1) Err(Busy) now=70",
        "22 LeaveGuest(GuestId(0)) Ok(Done) now=70",
    ] {
        assert!(guest.contains(event), "{event}");
    }
    let end = guest.lines().last().unwrap();
    assert!(end.starts_with("26 SpendCpu(0, 1) Ok(Done) now=72 r0=Open/0/0/0/0/0 cpu=9/3/5"));
    assert!(end.contains("protected=1 r1=Closed/0/0/0/0/0 cpu=6/0/4"));
    assert!(end.contains("r2=Closed/0/0/0/0/0 cpu=3/0/2"));
    assert!(
        end.ends_with("guest0=home:0/region:1/active:false guest1=home:0/region:2/active:false")
    );
    for name in ["GuestReturned", "GuestExpired"] {
        let case = cases.next().unwrap();
        assert_eq!(case.lines().next(), Some(name));
        let finished = case.lines().nth(7).unwrap();
        assert!(finished.starts_with("7 FinishCleanup(1) Ok(Done) now=70"));
        assert!(finished.ends_with(
            "cleanup=GuestsUntil(72) expired=false protected=2 guest0=home:0/region:1/active:true"
        ));
        assert!(case.contains("8 Finalize(1) Err(Busy) now=70"));
        let end = case.lines().last().unwrap();
        assert!(end.ends_with("guest0=home:0/region:1/active:false"));
        if name == "GuestReturned" {
            assert!(case.contains("9 LeaveGuest(GuestId(0)) Ok(Done) now=70"));
            assert!(case.contains("10 AdvanceTo(72) Ok(Done) now=72"));
            assert!(end.starts_with("12 Close(1) Ok(Done) now=72 r0=Open/0/0/0/0/0 cpu=4/2/1"));
            assert!(end.contains("protected=1 r1=Closed/0/0/0/0/0 cpu=3/0/1"));
            assert!(end.contains("cleanup=Finished expired=false protected=0"));
        } else {
            assert!(case.contains("9 AdvanceTo(72) Ok(Done) now=72"));
            assert!(case.contains("10 LeaveGuest(GuestId(0)) Ok(Done) now=72"));
            assert!(end.starts_with("11 Finalize(1) Err(ForcedFinalizationRequired) now=72"));
            assert!(end.contains("protected=1 r1=Draining/0/0/0/0/0 cpu=3/1/0"));
            assert!(end.contains(
                "grace=Some(1) cause=Some(Deadline) cleanup=Expired expired=true protected=1"
            ));
        }
    }
    let pressure = cases.next().unwrap();
    let lines: Vec<_> = pressure.lines().collect();
    assert_eq!(lines[0], "MemoryPressure");
    assert_eq!(lines.len(), 24);
    assert!(lines[4].contains("Err(Exhausted) now=0"));
    assert!(lines[8].contains("mem0=4/5/0/0 mem1=2/5/2/3 mem2=2/4/2/2"));
    assert!(lines[9].contains("mem0=4/5/0/0 mem1=2/5/2/2 mem2=2/4/2/3"));
    assert!(lines[10].contains("Err(Exhausted) now=69"));
    assert!(lines[11].contains("Ok(Value(77)) now=69"));
    assert!(lines[13].contains("mem1=2/5/2/1 mem2=2/4/2/2"));
    assert!(lines[17].contains("mem0=4/5/2/0 mem1=2/5/0/0 mem2=2/4/2/2"));
    assert!(lines[18].contains("Err(Revoked) now=70"));
    assert!(lines[23].starts_with("23 Close(2) Ok(Done) now=72 r0=Open/0/0/0/0/0 cpu=12/7/4"));
    assert!(lines[23].contains("mem0=4/5/4/0 mem1=2/5/0/0 mem2=2/4/0/0"));
    let traffic = cases.next().unwrap();
    let steps: Vec<_> = traffic.lines().collect();
    assert_eq!(steps[0], "Traffic");
    assert_eq!(steps.len(), 21);
    assert!(steps[7].contains("Err(Busy) now=69"));
    assert!(steps[8].contains("traffic2=10,3,6,4/6,2,3,2/4,1,3,2"));
    assert!(steps[9].contains("Err(Exhausted) now=69"));
    assert_eq!(
        steps[8].split_once(" now=").unwrap().1,
        steps[9].split_once(" now=").unwrap().1
    );
    assert!(steps[10].contains("traffic2=10,3,6,4/0,0,0,0/10,3,6,4"));
    assert!(steps[12].contains("Err(Closing) now=70"));
    assert!(steps[16].contains("traffic1=16,6,12,8/3,2,4,3/13,4,8,5"));
    assert!(steps[20].contains("traffic0=20,8,14,10/7,4,6,5/13,4,8,5"));
    assert!(steps[20].contains("traffic1=16,6,12,8/0,0,0,0/13,4,8,5"));
    let steps: Vec<_> = cases.next().unwrap().lines().collect();
    assert_eq!(steps[0], "ServiceTraffic");
    assert_eq!(steps.len(), 24);
    assert!(steps[5].starts_with("service=write result=Ok(3) 5 ChargeGuest("));
    assert!(steps[6].starts_with("service=sync result=Ok(()) 6 ChargeGuest("));
    assert!(steps[6].contains("traffic1=5,3,3,0/2,1,3,0/3,2,0,0"));
    for (i, name) in [(7, "write"), (9, "sync"), (10, "send")] {
        assert!(steps[i].starts_with(&format!("service={name} result=Err(Exhausted) {i} ")));
        assert_eq!(
            steps[i - 1].split_once(" now=").unwrap().1,
            steps[i].split_once(" now=").unwrap().1
        );
    }
    assert!(steps[8].starts_with("service=write result=Ok(2) 8 "));
    assert!(steps[11].starts_with("service=send result=Ok(3) 11 "));
    assert!(steps[13].starts_with("service=send result=Err(Cancelled) 13 "));
    assert!(steps[13].contains("Err(Closing) now=70"));
    assert_eq!(steps[19], "event=crash");
    assert!(steps[20].starts_with("service=read result=Ok(3) 19 Charge(0, "));
    assert_eq!(steps[21], "read=[97, 98, 99, 204]");
    assert!(steps[22].starts_with("service=receive result=Ok(3) 20 Charge(0, "));
    assert!(steps[22].contains("traffic0=8,4,6,0/0,0,0,0/8,4,6,0"));
    assert!(steps[22].contains("traffic1=5,3,3,0/0,0,0,0/5,3,3,0"));
    assert_eq!(steps[23], "receive=[112, 107, 116, 204]");
    let steps: Vec<_> = cases.next().unwrap().lines().collect();
    assert_eq!(steps[0], "QueuedService");
    assert_eq!(steps.len(), 17);
    assert!(steps[6].starts_with("6 QueueService(Guest(GuestId(0))) Ok(Queued(0)) now=69"));
    for step in [6, 7] {
        assert!(steps[step].contains("cpu=3/0/0"));
        assert!(steps[step].contains("protected=3"));
        assert!(
            steps[step]
                .contains("t0=Reserved/1/0 kind=ServiceTurn holder=Scheduler(Guest(GuestId(0)))")
        );
    }
    assert!(steps[7].contains("AdvanceTo(70) Ok(Done) now=70"));
    assert!(
        steps[8].starts_with("service=write result=Err(Cancelled) 8 FinishService(0) Ok(Done)")
    );
    assert!(steps[8].contains("cpu=3/1/0"));
    assert!(steps[8].contains("protected=2"));
    assert!(steps[8].contains("t0=Retired/1/0"));
    assert!(steps[8].contains("traffic1=2,2,0,0/1,1,0,0/1,1,0,0"));
    assert!(steps[9].starts_with("9 FinishService(0) Err(Settled)"));
    assert!(steps[15].contains("cpu=4/2/1"));
    assert!(steps[15].contains("traffic0=3,3,0,0/1,1,0,0/2,2,0,0"));
    assert_eq!(steps[16], "read=[65]");
    assert!(cases.next().is_none());
    let verified = replay_process(&["budgets"], trace.as_bytes());
    assert!(verified.status.success(), "{:?}", verified.stderr);
    assert_eq!(
        verified.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
    assert!(!replay_process(&[], trace.as_bytes()).status.success());
    let damaged = trace.replacen("deadline=70", "deadline=71", 1);
    let refused = replay_process(&["budgets"], damaged.as_bytes());
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("budget replay diverged at line 5"));
}

#[test]
fn replay_rejects_reassigned_or_prematurely_refunded_scheduler_tickets() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let (prefix, case) = trace.value().split_once("case=QueuedService\n").unwrap();
    assert!(fos_lab::replay_budgets(prefix, "unbound").is_err());
    for (index, original, forged) in [
        (
            6,
            "holder=Scheduler(Guest(GuestId(0)))",
            "holder=SoleMember(1)",
        ),
        (7, "cpu=3/0/0", "cpu=3/1/0"),
        (8, "result=Err(Cancelled)", "result=Ok(1)"),
        (16, "read=[65]", "read=[66]"),
    ] {
        let row = case.lines().nth(index - 1).unwrap();
        assert!(row.contains(original));
        let mut bad = row.replacen(original, forged, 1);
        if index == 7 {
            assert!(bad.contains("protected=3"));
            bad = bad.replacen("protected=3", "protected=2", 1);
        }
        let record = format!(
            "{prefix}case=QueuedService\n{}",
            case.replacen(row, &bad, 1)
        );
        let line = prefix.lines().count() + 1 + index;
        let result = replay_process(&["budgets"], record.as_bytes());
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(&format!("budget replay diverged at line {line}"))
        );
    }
}

#[test]
fn replay_rejects_forged_service_results_and_recovered_bytes() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let record = trace.value();
    for (old, forged) in [
        (
            "service=sync result=Err(Exhausted)",
            "service=sync result=Ok(())",
        ),
        ("read=[97, 98, 99, 204]", "read=[88, 89, 99, 204]"),
        (
            "receive=[112, 107, 116, 204]",
            "receive=[112, 107, 116, 33]",
        ),
    ] {
        let line = record.lines().position(|row| row.contains(old)).unwrap() + 1;
        let changed = record.replacen(old, forged, 1);
        let result = replay_process(&["budgets"], changed.as_bytes());
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(&format!("budget replay diverged at line {line}"))
        );
    }
    let (prefix, _) = record.split_once("case=ServiceTraffic\n").unwrap();
    assert!(fos_lab::replay_budgets(prefix, "unbound").is_err());
}

#[test]
fn replay_rejects_a_balanced_traffic_charge_at_the_first_changed_step() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let record = trace.value();
    let old = "traffic2=10,3,6,4/6,2,3,2/4,1,3,2";
    let line = record.lines().position(|row| row.contains(old)).unwrap() + 1;
    assert!(
        record
            .lines()
            .nth(line - 1)
            .unwrap()
            .starts_with("8 ChargeGuest(")
    );
    let changed = record.replacen(old, "traffic2=10,3,6,4/6,2,4,1/4,1,2,3", 1);
    let result = replay_process(&["budgets"], changed.as_bytes());
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains(&format!("budget replay diverged at line {line}"))
    );
    let (prefix, _) = record.split_once("case=Traffic\n").unwrap();
    assert!(fos_lab::replay_budgets(prefix, "unbound").is_err());
}

#[test]
fn replay_rejects_a_balanced_memory_charge_on_the_wrong_owner() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let record = trace.value();
    let old = "mem1=2/5/2/2 mem2=2/4/2/3";
    let index = record.lines().position(|s| s.contains(old)).unwrap();
    assert!(
        record
            .lines()
            .nth(index)
            .unwrap()
            .starts_with("9 Transfer(")
    );
    let changed = record.replacen(old, "mem1=2/5/2/3 mem2=2/4/2/2", 1);
    let result = replay_process(&["budgets"], changed.as_bytes());
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains(&format!("budget replay diverged at line {}", index + 1))
    );
    let (prefix, _) = record.split_once("case=MemoryPressure\n").unwrap();
    assert!(fos_lab::replay_budgets(prefix, "unbound").is_err());
}

#[test]
fn replay_rejects_a_lost_or_shifted_guest_cutoff() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let record = trace.value();
    let cutoff = "cleanup=GuestsUntil(72)";
    let line = record.lines().position(|s| s.contains(cutoff)).unwrap() + 1;
    for replacement in ["cleanup=Finished", "cleanup=GuestsUntil(73)"] {
        let changed = record.replacen(cutoff, replacement, 1);
        let result = replay_process(&["budgets"], changed.as_bytes());
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(&format!("budget replay diverged at line {line}"))
        );
    }
}

#[test]
fn replay_rejects_early_guest_departure_and_changed_billing_region() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let record = trace.value();
    let (line, original) = record
        .lines()
        .enumerate()
        .find(|(_, s)| s.starts_with("16 Finalize(2) Err(Busy) now=70"))
        .unwrap();
    let frame = "guest1=home:0/region:2/active:true";
    assert!(original.contains(frame));
    for replacement in [
        "guest1=home:0/region:2/active:false",
        "guest1=home:0/region:1/active:true",
        "",
    ] {
        let changed = record.replacen(original, &original.replace(frame, replacement), 1);
        let result = replay_process(&["budgets"], changed.as_bytes());
        assert!(!result.status.success() && result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr)
                .contains(&format!("budget replay diverged at line {}", line + 1))
        );
    }
    let (prefix, _) = record.split_once("case=GuestDrain\n").unwrap();
    assert!(fos_lab::replay_budgets(prefix, "unbound").is_err());
}

#[test]
fn replay_rejects_a_balanced_teardown_refund_at_admission() {
    let record = fos_lab::budget_campaign("unbound").unwrap();
    let trace = record.value();
    let (index, line) = trace
        .lines()
        .enumerate()
        .find(|(_, line)| {
            line.contains("Reserve(1, 1) Ok") && line.contains("protected=3 t0=Reserved")
        })
        .unwrap();
    let forged = line
        .replace("cpu=6/0/1", "cpu=6/1/1")
        .replace("protected=3 t0=Reserved", "protected=2 t0=Reserved");
    assert!(forged.contains("cpu=6/1/1") && forged.contains("protected=2 t0=Reserved"));
    let changed = trace.replacen(line, &forged, 1);
    let result = replay_process(&["budgets"], changed.as_bytes());
    assert!(!result.status.success() && result.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains(&format!("budget replay diverged at line {}", index + 1))
    );
}

#[test]
fn abandoned_permit_stops_the_binary_at_exit_without_issuing_a_trace() {
    let tree = "1234567890abcdef1234567890abcdef12345678";
    let run = |label: &str| {
        Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", label)
            .args(["budgets", "--leak"])
            .output()
            .unwrap()
    };
    let first = run(tree);
    let second = run(tree);
    assert_eq!(first.status.code(), Some(1));
    assert_eq!(second.status, first.status);
    assert!(first.stdout.is_empty() && second.stdout.is_empty());
    assert_eq!(first.stderr, second.stderr);
    let diagnostic = std::str::from_utf8(&first.stderr).unwrap();
    assert!(diagnostic.contains(&format!(
        "budgets-v1 Simulated tree={tree} case=AbandonedPermit"
    )));
    assert!(diagnostic.contains("step: 16, op: ExitMember(1)"));
    assert!(diagnostic.contains("ObligationLeaked { ticket: 0, kind: SemaphorePermit, holder: SoleMember(1), region: 1, amount: 1 }"), "{diagnostic}");
    assert!(
        !replay_at(tree, &["budgets"], &first.stderr)
            .status
            .success()
    );
    let invalid = run("bogus");
    assert!(!invalid.status.success() && invalid.stdout.is_empty());
    assert!(String::from_utf8_lossy(&invalid.stderr).contains("expected a Git tree ID"));
}

#[test]
fn replay_detects_a_balanced_grace_swap_at_the_first_charge() {
    let trace = fos_lab::budget_campaign("unbound").unwrap();
    let trace = trace.value().as_str();
    let (index, charge) = trace
        .lines()
        .enumerate()
        .find(|(_, line)| line.contains("SpendCleanup(1, 1) Ok(Done) now=70"))
        .unwrap();
    let forged = charge
        .replace("cpu=4/1/2", "cpu=4/0/2")
        .replace("grace=Some(1)", "grace=Some(2)");
    assert!(forged.contains("cpu=4/0/2 ceiling=4 deadline=70 grace=Some(2)"));
    let record = trace.replacen(charge, &forged, 1);
    assert_ne!(record, trace);
    let output = replay_process(&["budgets"], record.as_bytes());
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(
        String::from_utf8_lossy(&output.stderr)
            .contains(&format!("budget replay diverged at line {}", index + 1))
    );
}

#[test]
fn replay_requires_the_selected_profile_and_exact_input() {
    let record = fos_lab::budget_campaign("unbound").unwrap();
    let trace = record.value();
    let other_tree = "1234567890abcdef1234567890abcdef12345678";
    assert!(fos_lab::replay_budgets(trace, other_tree).is_err());
    assert!(fos_lab::budget_campaign("invalid").is_err());
    assert!(fos_lab::replay_budgets(trace.trim_end(), "unbound").is_err());
    assert!(fos_lab::replay_budgets(&format!("{trace}extra\n"), "unbound").is_err());
    assert!(fos_lab::replay_budgets("spark-v1 Simulated tree=unbound\n", "unbound").is_err());
    for (marker, forged) in [
        ("tick: 69", "tick: 68"),
        ("cpu=4/3/1", "cpu=4/4/0"),
        ("cause=Some(Deadline)", "cause=Some(User)"),
        ("expired=true", "expired=false"),
        ("holder=SoleMember(1)", "holder=SoleMember(0)"),
        ("Exited { leaked: 0 }", "Exited { leaked: 1 }"),
    ] {
        let edited = trace.replacen(marker, forged, 1);
        assert_ne!(&edited, trace);
        assert!(fos_lab::replay_budgets(&edited, "unbound").is_err());
    }
    let large = replay_process(&["budgets"], &vec![b'x'; (1 << 20) + 1]);
    assert!(!large.status.success());
    assert!(String::from_utf8_lossy(&large.stderr).contains("trace exceeds 1 MiB"));
    assert!(!replay_process(&["unknown"], b"").status.success());
}

#[test]
fn verify_full_objects_corpus() {
    let summary = fos_lab::objects::campaign("unbound", None).unwrap();
    println!("{}", summary.value());
    assert!(summary.value().contains("seeds=16384 steps=1048576 "));
    assert!(
        summary
            .value()
            .starts_with("objects-v1 Simulated subject=fos-reference tree=unbound corpus\n")
    );
    assert!(fos_lab::objects::replay(summary.value(), "unbound", 42).is_err());
    let count = |name: &str| {
        summary
            .value()
            .split_whitespace()
            .find_map(|word| word.strip_prefix(name))
            .unwrap()
            .parse::<u64>()
            .unwrap()
    };
    for (left, right) in [
        ("committed=", "aborted="),
        ("home_first=", "receiver_first="),
    ] {
        assert!(count(left) > 0 && count(right) > 0);
        assert_eq!(count(left) + count(right), 16_384);
    }
}

#[test]
fn object_replay_binds_the_caller_tree_and_seed_across_processes() {
    let tree = "1234567890abcdef1234567890abcdef12345678";
    let run = |label, args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", label)
            .args(args)
            .output()
            .unwrap()
    };
    let args = ["objects", "42"];
    let trace = run(tree, &args);
    assert!(trace.status.success(), "{:?}", trace.stderr);
    let text = std::str::from_utf8(&trace.stdout).unwrap();
    assert!(text.starts_with(&format!(
        "objects-v1 Simulated subject=fos-reference tree={tree} seed=42\n"
    )));
    assert_eq!(text.lines().count(), 66);
    let verified = replay_at(tree, &args, &trace.stdout);
    assert!(verified.status.success(), "{:?}", verified.stderr);
    assert_eq!(
        verified.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
    for (label, selected) in [("unbound", args), (tree, ["objects", "43"])] {
        let result = replay_at(label, &selected, &trace.stdout);
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
        assert!(
            String::from_utf8_lossy(&result.stderr).contains("object replay diverged at line 1")
        );
    }
    for selected in [&args[..], &args[..1]] {
        let invalid = run("bogus", selected);
        assert!(!invalid.status.success());
        assert!(invalid.stdout.is_empty());
    }
    assert!(!replay_process(&["objects"], b"").status.success());
    assert!(
        !replay_process(&["objects", "18446744073709551616"], b"")
            .status
            .success()
    );
}

#[test]
fn object_replay_reports_the_first_changed_event_even_if_counts_match() {
    let trace = fos_lab::objects::campaign("unbound", Some(42)).unwrap();
    let other = fos_lab::objects::campaign("unbound", Some(43)).unwrap();
    let lines: Vec<_> = trace.value().split_inclusive('\n').collect();
    let reject = |record: &str, line: usize| {
        assert_eq!(
            fos_lab::objects::replay(record, "unbound", 42),
            Err(format!("object replay diverged at line {line}"))
        );
    };
    let mut dropped = lines.clone();
    dropped.remove(10);
    reject(&dropped.concat(), 11);
    let mut duplicated = lines.clone();
    duplicated.insert(11, lines[10]);
    reject(&duplicated.concat(), 12);
    let mut reordered = lines.clone();
    reordered.swap(10, 11);
    reject(&reordered.concat(), 11);
    let mut spliced = lines.clone();
    spliced[10] = other.value().split_inclusive('\n').nth(10).unwrap();
    reject(&spliced.concat(), 11);
    let forged = trace.value().replacen("Ok(Child(1))", "Err(Exhausted)", 1);
    reject(&forged, 2);
    let damaged = replay_process(&["objects", "42"], forged.as_bytes());
    assert!(!damaged.status.success());
    assert!(String::from_utf8_lossy(&damaged.stderr).contains("object replay diverged at line 2"));
    reject(&lines[..65].concat(), 66);
    reject(&trace.value().replace("steps=64 ", "steps=63 "), 66);
    reject(trace.value().trim_end(), 66);
    reject(&format!("{}extra\n", trace.value()), 67);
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
    assert_eq!(
        fos_lab::buffer_slots(4 << 10),
        [Some(0), None, None, None, Some(1), None, None, Some(2)]
    );
    assert_eq!(
        fos_lab::buffer_slots(16 << 10),
        [
            Some(0),
            Some(1),
            Some(2),
            None,
            Some(3),
            None,
            None,
            Some(4)
        ]
    );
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
            let slot = if size == "4096 " { "None" } else { "Some(1)" };
            assert!(part.contains(&format!(
                "register pfn=10 len=4097 writable=true slot={slot}\n"
            )));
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
    let wrong_granule = a.value().replacen(
        "len=4097 writable=true slot=Some(1)",
        "len=4097 writable=true slot=None",
        1,
    );
    assert!(fos_lab::replay(&wrong_granule, "unbound").is_err());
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
    let verified = replay_process(&[], &run.stdout);
    assert!(verified.status.success());
    assert_eq!(
        verified.stdout,
        b"Simulated campaign replayed byte for byte\n"
    );
    unified_replay_binds_the_tied_wakes_and_the_actual_storage_result();
    copy_replay_checks_access_history_and_the_minimal_witness();
    mmu_replay_binds_irq_order_frame_reuse_and_first_stale_access();
    nmi_replay_checks_the_frame_and_the_retiring_carrier();

    // `LAB.05` G1 (`fos-z8o`, `fos-4yc`, `fos-ngq`, `fos-abb`):
    // 1. Discover 3-step race & shrink 10,000-step padded schedule to exact 3 steps (< 100),
    //    even with an unrelated same-exit-code fault appended as a decoy!
    let witness = fos_lab::crashpack::discover_three_step_race_witness().unwrap();
    assert_eq!(witness, vec![0, 1, 0]);
    let mut padded = fos_lab::crashpack::build_padded_three_step_race(10_000);
    padded.push(fos_lab::crashpack::ScheduleEvent {
        actor: 1,
        kind: fos_lab::crashpack::EventKind::UnrelatedFault { code: 77 },
    });
    assert_eq!(padded.len(), 10_004);
    let shrunk = fos_lab::crashpack::shrink_schedule_preserving_transition(&padded).unwrap();
    assert_eq!(shrunk.original_len, 10_004);
    assert_eq!(shrunk.minimized_len, 3);
    assert_eq!(shrunk.transition, "DoubleFetchLengthOverflow");
    // Unredacted secret/canary is refused before writing crashpack!
    let secret_refusal = fos_lab::crashpack::write_crashpack(
        std::path::Path::new("/nonexistent/never-created"),
        &fos_lab::crashpack::CrashpackSpec {
            embedding: fos_lab::crashpack::CrashpackEmbedding::Simulated,
            build_id: "unbound",
            seed: 1,
            oracle_fired: "o",
            first_bad_transition: "t",
            config: "ok\n",
            schedule_text: "0:noop:1\n",
            fault_plan: "CANARY_MUST_BE_REFUSED\n",
            trace: "ok\n",
        },
    );
    assert_eq!(
        secret_refusal,
        Err(fos_lab::crashpack::CrashpackError::UnredactedSecret {
            file: "fault_plan.txt"
        })
    );

    // 2. Dual-ISA executable replay reduction (`fos-ngq`) + same-exit-code decoy rejection + SMP gap.
    for arch in ["x86_64", "aarch64"] {
        let cap = fos_lab::crashpack::seeded_boot_order_capture(arch, true);
        let red = fos_lab::crashpack::reduce_executable_replay(&cap).unwrap();
        assert!(red.reproduced_twice);
        assert!(red.checkpoint_reproduced);
        assert!(red.rejected_unrelated_same_exit_code);
        assert!(red.lab_regression_extracted);
        assert_eq!(red.replay_gap, None);
        assert!(red.minimized_len < red.original_len);
        assert_eq!(
            red.violated_transition,
            format!("BootOrderViolation:{arch}:ready_before_paging")
        );
    }
    let smp_cap = fos_lab::crashpack::unmodeled_smp_capture("aarch64");
    let smp_red = fos_lab::crashpack::reduce_executable_replay(&smp_cap).unwrap();
    assert!(!smp_red.lab_regression_extracted);
    assert!(smp_red.replay_gap.is_some());

    // 3. Integrated `fos-abb` E2E harness (`scripts/test_lab05_e2e.py`) joining fos-gbe/z8o/ngq/4yc!
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let g1 = Command::new("python3")
        .args(["-IB", "scripts/test_lab05_e2e.py", "--bin"])
        .arg(env!("CARGO_BIN_EXE_fos-lab"))
        .current_dir(&root)
        .output()
        .expect("launch LAB.05 E2E harness");
    let g1_out = String::from_utf8_lossy(&g1.stdout);
    let g1_err = String::from_utf8_lossy(&g1.stderr);
    assert!(
        g1.status.success(),
        "LAB.05 E2E harness failed (exit {:?}):\nstdout:\n{g1_out}\nstderr:\n{g1_err}",
        g1.status.code()
    );
    assert!(
        g1_out.contains("\"cases_total\": 13")
            && g1_out.contains("\"cases_passed\": 13")
            && g1_out.contains("\"cases_failed\": 0"),
        "LAB.05 E2E summary did not report 13/13 clean passes:\n{g1_out}"
    );
}

#[allow(clippy::too_many_arguments)]
fn write_test_qemu_bundle(
    dir: &std::path::Path,
    arch: &str,
    attempt: &str,
    raw_inputs: &[(fos_lab::qemu_capture::PermittedInputKind, String)],
    serial_cold: &str,
    serial_cold_repeat: &str,
    serial_ckpt: &str,
    checkpoint_stage: &str,
    checkpoint_icount: u64,
    replay_gap: &str,
    clearance: fos_lab::qemu_capture::ClearanceTier,
) -> fos_lab::qemu_capture::QemuCaptureManifest {
    use fos_lab::crashpack::sha256_hex;
    use fos_lab::qemu_capture::{
        CAPTURE_ORIGIN_QEMU_TCG, CAPTURE_SCHEMA_V2, EVIDENCE_CLASS_NATIVE_QEMU_TCG, ORACLE_V2,
        QemuCaptureManifest, SIGNING_LOCAL_CONTROLLED, compute_checkpoint_sha256,
        extract_boot_marker_lines, serialize_permitted_inputs,
    };

    std::fs::create_dir_all(dir).unwrap();
    let guest_bytes = format!("fake-efi-binary-{arch}-v1").into_bytes();
    let disk_bytes = format!("fake-esp-disk-{arch}-{}", raw_inputs.len()).into_bytes();
    let snap_bytes = format!("fake-qcow2-snap-{arch}-{checkpoint_icount}").into_bytes();
    let rr_bytes = format!("fake-rr-bin-{arch}-{}", raw_inputs.len()).into_bytes();
    let fw_sha = sha256_hex(format!("edk2-{arch}-pinned").as_bytes());
    let (inputs_text, _head) = serialize_permitted_inputs(arch, attempt, 77, raw_inputs).unwrap();
    let extracted = extract_boot_marker_lines(serial_cold);
    let markers_text = if extracted.is_empty() {
        String::new()
    } else {
        format!("{}\n", extracted.join("\n"))
    };
    let pre_count = match checkpoint_stage {
        "cold" => 0,
        "loader" => 1,
        "handoff" => 2,
        _ => 1,
    };
    let pre_prefix = extracted
        .iter()
        .take(pre_count)
        .cloned()
        .collect::<Vec<_>>()
        .join("\n");
    let snap_sha = sha256_hex(&snap_bytes);
    let ckpt_sha = compute_checkpoint_sha256(
        "ckpt_after_loader",
        checkpoint_icount,
        checkpoint_stage,
        &snap_sha,
        &pre_prefix,
    );
    std::fs::write(dir.join("guest.efi"), &guest_bytes).unwrap();
    std::fs::write(dir.join("initial_disk.raw"), &disk_bytes).unwrap();
    std::fs::write(dir.join("snapshot_disk.qcow2"), &snap_bytes).unwrap();
    std::fs::write(dir.join("replay.bin"), &rr_bytes).unwrap();
    std::fs::write(dir.join("inputs.txt"), &inputs_text).unwrap();
    std::fs::write(dir.join("markers.txt"), &markers_text).unwrap();
    std::fs::write(dir.join("serial_cold.txt"), serial_cold).unwrap();
    std::fs::write(dir.join("serial_cold_repeat.txt"), serial_cold_repeat).unwrap();
    std::fs::write(dir.join("serial_ckpt.txt"), serial_ckpt).unwrap();

    let manifest = QemuCaptureManifest {
        schema: CAPTURE_SCHEMA_V2,
        capture_origin: CAPTURE_ORIGIN_QEMU_TCG.to_string(),
        evidence_class: EVIDENCE_CLASS_NATIVE_QEMU_TCG.to_string(),
        arch: arch.to_string(),
        candidate_tree: "a29611158654b467a840563418e00c791852f4bd".to_string(),
        run_id: format!("lab05-unit-{arch}"),
        attempt_id: attempt.to_string(),
        emulator_bin: if arch == "x86_64" {
            "qemu-system-x86_64".to_string()
        } else {
            "qemu-system-aarch64".to_string()
        },
        emulator_version: "QEMU emulator version 11.1.3".to_string(),
        machine: if arch == "x86_64" {
            "q35".to_string()
        } else {
            "virt,gic-version=3".to_string()
        },
        cpu: if arch == "x86_64" {
            "qemu64,+smep,+smap,+x2apic,+rdrand".to_string()
        } else {
            "max".to_string()
        },
        icount_spec: "shift=auto,rr=record,rrsnapshot=init".to_string(),
        devices: "pflash-code-ro,virtio-blk-blkreplay,serial-stdio".to_string(),
        firmware_sha256: fw_sha,
        guest_binary_sha256: sha256_hex(&guest_bytes),
        guest_signing_authority: SIGNING_LOCAL_CONTROLLED.to_string(),
        initial_disk_sha256: sha256_hex(&disk_bytes),
        initial_vars_sha256: "none".to_string(),
        snapshot_disk_sha256: snap_sha,
        rr_log_sha256: sha256_hex(&rr_bytes),
        rr_log_bytes: rr_bytes.len() as u64,
        seed: 77,
        fault_policy: "lab_boot_order_v1".to_string(),
        unrecorded_inputs_allowed: false,
        clearance,
        retention_policy: "local_7d_no_egress".to_string(),
        checkpoint_tag: "ckpt_after_loader".to_string(),
        checkpoint_icount,
        checkpoint_stage: checkpoint_stage.to_string(),
        checkpoint_sha256: ckpt_sha,
        inputs_sha256: sha256_hex(inputs_text.as_bytes()),
        serial_cold_sha256: sha256_hex(serial_cold.as_bytes()),
        serial_cold_repeat_sha256: sha256_hex(serial_cold_repeat.as_bytes()),
        serial_ckpt_sha256: sha256_hex(serial_ckpt.as_bytes()),
        markers_sha256: sha256_hex(markers_text.as_bytes()),
        oracle_version: ORACLE_V2.to_string(),
        oracle_coverage_limit:
            "single-vcpu-tcg-icount;excludes-physical-smp-timing;no-hardware-signoff".to_string(),
        replay_gap: replay_gap.to_string(),
    };
    std::fs::write(
        dir.join("capture_manifest.txt"),
        manifest.to_canonical_text(),
    )
    .unwrap();
    manifest
}

#[test]
fn crashpack_never_grants_native_provenance_from_flags_or_generated_bytes() {
    use fos_lab::crashpack::{
        CrashpackEmbedding, CrashpackError, CrashpackSpec, replay_crashpack,
        verify_crashpack_before_exec, write_crashpack,
    };

    let tmp = std::env::temp_dir().join(format!("fos-lab05-native-refusal-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // Direct write_crashpack refuses CrashpackEmbedding::Native unconditionally.
    let err = write_crashpack(
        &tmp.join("forged"),
        &CrashpackSpec {
            embedding: CrashpackEmbedding::Native,
            build_id: "unbound",
            seed: 1,
            oracle_fired: "o",
            first_bad_transition: "t",
            config: "c\n",
            schedule_text: "0:noop:0\n",
            fault_plan: "f\n",
            trace: "dummy\n",
        },
    )
    .unwrap_err();
    assert_eq!(err, CrashpackError::UnverifiedNativeProvenance);

    // Typed negative fixture succeeds as SimulatedNegativeFixture (NOT Native) and refuses schedule replay.
    let neg_dir = tmp.join("neg_fixture");
    let m = write_crashpack(
        &neg_dir,
        &CrashpackSpec {
            embedding: CrashpackEmbedding::SimulatedNegativeFixture,
            build_id: "unbound",
            seed: 1,
            oracle_fired: "o",
            first_bad_transition: "t",
            config: "c\n",
            schedule_text: "0:noop:0\n",
            fault_plan: "f\n",
            trace: "fixture_kind=simulated_non_replayable_trace_ring\n",
        },
    )
    .unwrap();
    assert_eq!(m.embedding, CrashpackEmbedding::SimulatedNegativeFixture);
    assert!(!m.replayable);
    assert_eq!(
        replay_crashpack(&neg_dir).unwrap_err(),
        CrashpackError::NonReplayableFixture
    );

    // Manually forging embedding=Native in manifest.txt is refused BEFORE execution!
    let forged_manifest = std::fs::read_to_string(neg_dir.join("manifest.txt"))
        .unwrap()
        .replace("embedding=SimulatedNegativeFixture", "embedding=Native");
    std::fs::write(neg_dir.join("manifest.txt"), forged_manifest).unwrap();
    assert_eq!(
        verify_crashpack_before_exec(&neg_dir).unwrap_err(),
        CrashpackError::UnverifiedNativeProvenance
    );

    // Manifest newline injection and unredacted secrets in manifest fields are refused before write!
    assert!(matches!(
        write_crashpack(
            &tmp.join("injected"),
            &CrashpackSpec {
                embedding: CrashpackEmbedding::Simulated,
                build_id: "ok\nreplayable=false",
                seed: 1,
                oracle_fired: "o",
                first_bad_transition: "t",
                config: "c\n",
                schedule_text: "0:noop:0\n",
                fault_plan: "f\n",
                trace: "t\n",
            },
        ),
        Err(CrashpackError::MalformedManifest(_))
    ));
    assert_eq!(
        write_crashpack(
            &tmp.join("secret_manifest"),
            &CrashpackSpec {
                embedding: CrashpackEmbedding::Simulated,
                build_id: "CANARY_IN_BUILD_ID",
                seed: 1,
                oracle_fired: "o",
                first_bad_transition: "t",
                config: "c\n",
                schedule_text: "0:noop:0\n",
                fault_plan: "f\n",
                trace: "t\n",
            },
        ),
        Err(CrashpackError::UnredactedSecret {
            file: "manifest.txt"
        })
    );

    // Unknown manifest keys, malformed non-hex digests, and secrets in manifest.txt fail closed!
    let valid_dir = tmp.join("valid_manifest_checks");
    let valid_manifest = write_crashpack(
        &valid_dir,
        &CrashpackSpec {
            embedding: CrashpackEmbedding::Simulated,
            build_id: "unbound",
            seed: 2,
            oracle_fired: "o",
            first_bad_transition: "t",
            config: "c\n",
            schedule_text: "0:noop:0\n",
            fault_plan: "f\n",
            trace: "t\n",
        },
    )
    .unwrap();
    let base_text = valid_manifest.to_canonical_text();
    assert!(
        fos_lab::crashpack::CrashpackManifest::from_canonical_text(&format!(
            "{base_text}rogue_key=1\n"
        ))
        .is_err()
    );
    assert!(
        fos_lab::crashpack::CrashpackManifest::from_canonical_text(
            &base_text.replace(&valid_manifest.config_sha256, "not-a-64-char-hex-digest")
        )
        .is_err()
    );
    std::fs::write(
        valid_dir.join("manifest.txt"),
        base_text.replace("build_id=unbound", "build_id=SECRET_LEAK"),
    )
    .unwrap();
    assert_eq!(
        verify_crashpack_before_exec(&valid_dir).unwrap_err(),
        CrashpackError::UnredactedSecret {
            file: "manifest.txt"
        }
    );

    // LAB-5 (`H-02`): shrink_crashpack must reject a manifest whose oracle_fired disagrees
    // with replay even when first_bad_transition matches exactly (no dual-fault shadowing).
    let mismatch_in = tmp.join("oracle_mismatch_in");
    let mismatch_out = tmp.join("oracle_mismatch_out");
    let race_events = fos_lab::crashpack::build_padded_three_step_race(8);
    let race_sched = fos_lab::crashpack::serialize_schedule(&race_events);
    write_crashpack(
        &mismatch_in,
        &CrashpackSpec {
            embedding: CrashpackEmbedding::Simulated,
            build_id: "unbound",
            seed: 9,
            oracle_fired: "WrongOracleName",
            first_bad_transition: "DoubleFetchLengthOverflow",
            config: "c\n",
            schedule_text: &race_sched,
            fault_plan: "f\n",
            trace: "t\n",
        },
    )
    .unwrap();
    assert_eq!(
        fos_lab::crashpack::shrink_crashpack(&mismatch_in, &mismatch_out),
        Err(CrashpackError::ReplayMismatch {
            expected: "WrongOracleName".to_owned(),
            observed: "double_fetch_length_oracle_v1".to_owned(),
        })
    );

    // LAB-6: reduce_executable_replay must reject OOB/post-failure checkpoint_seq as
    // checkpoint_reproduced=false, and carry saw_loader/saw_paging across valid checkpoints.
    let mut oob_cap = fos_lab::crashpack::seeded_boot_order_capture("x86_64", false);
    oob_cap.checkpoint_seq = oob_cap.inputs.len() + 5;
    let oob_rep = fos_lab::crashpack::reduce_executable_replay(&oob_cap).unwrap();
    assert!(!oob_rep.checkpoint_reproduced);
    let mut after_bad_cap = fos_lab::crashpack::seeded_boot_order_capture("x86_64", false);
    after_bad_cap.checkpoint_seq = 6; // first bad is at index 5
    let after_bad_rep = fos_lab::crashpack::reduce_executable_replay(&after_bad_cap).unwrap();
    assert!(!after_bad_rep.checkpoint_reproduced);
    let mut carry_cap = fos_lab::crashpack::seeded_boot_order_capture("x86_64", false);
    carry_cap.inputs = vec![
        fos_lab::crashpack::ExecInputEvent::BootMarker {
            stage: "loader".to_string(),
        },
        fos_lab::crashpack::ExecInputEvent::BootMarker {
            stage: "paging".to_string(),
        },
        fos_lab::crashpack::ExecInputEvent::UnrelatedFault {
            code: "late_fault".to_string(),
        },
    ];
    carry_cap.checkpoint_seq = 1; // right after `loader`, before `paging`
    let carry_rep = fos_lab::crashpack::reduce_executable_replay(&carry_cap).unwrap();
    assert!(
        carry_rep.checkpoint_reproduced,
        "checkpoint after loader must preserve saw_loader so paging succeeds"
    );

    check_crashpack_fail_closed_hardening(&tmp);

    let _ = std::fs::remove_dir_all(&tmp);
}

fn check_crashpack_fail_closed_hardening(tmp: &std::path::Path) {
    use fos_lab::crashpack::{
        CrashpackEmbedding, CrashpackError, CrashpackManifest, CrashpackSpec,
        build_padded_three_step_race, reduce_executable_replay, replay_crashpack,
        seeded_boot_order_capture, serialize_schedule, shrink_crashpack,
        verify_crashpack_before_exec, write_crashpack,
    };

    // 1. Contradictory embedding/replayable manifests must fail closed as MalformedManifest,
    //    never misclassified as NativeNotReplayable.
    let sim_dir = tmp.join("sim_contradictory");
    let race_events = build_padded_three_step_race(8);
    let race_sched = serialize_schedule(&race_events);
    let sim_m = write_crashpack(
        &sim_dir,
        &CrashpackSpec {
            embedding: CrashpackEmbedding::Simulated,
            build_id: "unbound",
            seed: 5,
            oracle_fired: "double_fetch_length_oracle_v1",
            first_bad_transition: "DoubleFetchLengthOverflow",
            config: "non_secret_digests=ok\n",
            schedule_text: &race_sched,
            fault_plan: "f\n",
            trace: "t\n",
        },
    )
    .unwrap();
    let sim_false_txt = sim_m
        .to_canonical_text()
        .replace("replayable=true", "replayable=false");
    assert!(CrashpackManifest::from_canonical_text(&sim_false_txt).is_err());
    let neg_true_txt = sim_m
        .to_canonical_text()
        .replace("embedding=Simulated", "embedding=SimulatedNegativeFixture");
    assert!(CrashpackManifest::from_canonical_text(&neg_true_txt).is_err());
    let bad_sim_dir = tmp.join("sim_replayable_false");
    std::fs::create_dir_all(&bad_sim_dir).unwrap();
    for file in ["config.txt", "schedule.txt", "fault_plan.txt", "trace.txt"] {
        std::fs::copy(sim_dir.join(file), bad_sim_dir.join(file)).unwrap();
    }
    std::fs::write(bad_sim_dir.join("manifest.txt"), &sim_false_txt).unwrap();
    assert!(matches!(
        verify_crashpack_before_exec(&bad_sim_dir),
        Err(CrashpackError::MalformedManifest(_))
    ));
    assert!(matches!(
        replay_crashpack(&bad_sim_dir),
        Err(CrashpackError::MalformedManifest(_))
    ));

    // 2. shrink_crashpack must refuse in-place overwrite and preserve original provenance.
    assert!(matches!(
        shrink_crashpack(&sim_dir, &sim_dir),
        Err(CrashpackError::Io(_))
    ));
    let preserved = replay_crashpack(&sim_dir).unwrap();
    assert_eq!(preserved.schedule_len, race_events.len());

    // 3. Mixed-case Bearer tokens and PEM private keys must be refused before writing.
    assert_eq!(
        write_crashpack(
            &tmp.join("bearer_title"),
            &CrashpackSpec {
                embedding: CrashpackEmbedding::Simulated,
                build_id: "unbound",
                seed: 5,
                oracle_fired: "o",
                first_bad_transition: "t",
                config: "c\n",
                schedule_text: "0:noop:0\n",
                fault_plan: "Authorization: Bearer tok_live_123\n",
                trace: "t\n",
            },
        ),
        Err(CrashpackError::UnredactedSecret {
            file: "fault_plan.txt"
        })
    );
    assert_eq!(
        write_crashpack(
            &tmp.join("pem_secret"),
            &CrashpackSpec {
                embedding: CrashpackEmbedding::Simulated,
                build_id: "unbound",
                seed: 5,
                oracle_fired: "o",
                first_bad_transition: "t",
                config: "c\n",
                schedule_text: "0:noop:0\n",
                fault_plan: "f\n",
                trace: "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
            },
        ),
        Err(CrashpackError::UnredactedSecret { file: "trace.txt" })
    );

    // 4. Unsupported architecture must fail closed in both library and CLI (never exit 0!).
    let bad_arch_cap = seeded_boot_order_capture("riscv64", false);
    assert!(reduce_executable_replay(&bad_arch_cap).is_err());
    let cli_bad_arch = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .args(["reduce-exec-replay", "riscv64"])
        .output()
        .unwrap();
    assert_eq!(cli_bad_arch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_bad_arch.stdout).contains("\"INVALID_ARG\""));

    // 5. Regular file passed to directory-taking CLI command must exit 2 (unavailable IO_ERROR).
    let regular = tmp.join("not_a_directory.txt");
    std::fs::write(&regular, "plain file\n").unwrap();
    let cli_not_dir = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .args(["replay-crashpack", regular.to_str().unwrap()])
        .output()
        .unwrap();
    assert_eq!(cli_not_dir.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_not_dir.stdout).contains("\"IO_ERROR\""));

    // 6. Duplicate policy/padding flags and non-UTF-8 args on LAB.05 commands must fail closed
    //    with JSON INVALID_ARG exit 2 (never silently escalate --clearance!).
    let cli_dup_clearance = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .args([
            "verify-qemu-capture",
            tmp.to_str().unwrap(),
            "--clearance",
            "Public",
            "--clearance",
            "PrivateSecret",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_dup_clearance.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_dup_clearance.stdout).contains("duplicate --clearance"));

    let cli_dup_arch = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .args([
            "verify-qemu-capture",
            tmp.to_str().unwrap(),
            "--arch",
            "x86_64",
            "--arch",
            "aarch64",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_dup_arch.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_dup_arch.stdout).contains("duplicate --arch"));

    let cli_dup_padding = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
        .args([
            "crashpack-emit",
            tmp.to_str().unwrap(),
            "--padding",
            "1",
            "--padding",
            "2",
        ])
        .output()
        .unwrap();
    assert_eq!(cli_dup_padding.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_dup_padding.stdout).contains("duplicate --padding"));

    #[cfg(unix)]
    {
        use std::ffi::OsString;
        use std::os::unix::ffi::OsStringExt;

        let bad_utf8 = OsString::from_vec(vec![0xff, 0xfe]);
        let cli_bad_utf8 = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .arg("verify-qemu-capture")
            .arg(bad_utf8)
            .output()
            .unwrap();
        assert_eq!(cli_bad_utf8.status.code(), Some(2));
        assert!(String::from_utf8_lossy(&cli_bad_utf8.stdout).contains("\"INVALID_ARG\""));
    }
}

#[test]
fn qemu_capture_verifies_identity_restore_position_gaps_and_access_refusal() {
    use fos_lab::crashpack::sha256_hex;
    use fos_lab::qemu_capture::{
        CaptureVerifyPolicy, ClearanceTier, GuestBootVerdict, PermittedInputKind, QemuCaptureError,
        verify_qemu_capture_dir,
    };

    let tmp = std::env::temp_dir().join(format!("fos-lab05-qcap-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    for arch in ["x86_64", "aarch64"] {
        let attempt = format!("att-{arch}-order");
        let cold = format!(
            "UEFI firmware\nFOS_BOOT:loader arch={arch} attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok\nFOS_BOOT:ready arch={arch} attempt={attempt} fault=order_before_handoff ok\n"
        );
        let ckpt =
            format!("FOS_BOOT:ready arch={arch} attempt={attempt} fault=order_before_handoff ok\n");
        let inputs = vec![
            (PermittedInputKind::BootCfg, format!("attempt={attempt}")),
            (PermittedInputKind::WorkloadNop, "pad0".to_string()),
            (
                PermittedInputKind::WorkloadCheckpoint,
                "after_loader".to_string(),
            ),
            (
                PermittedInputKind::WorkloadOrderFault,
                "ready_before_handoff".to_string(),
            ),
            (
                PermittedInputKind::WorkloadDecoyRefusal,
                "decoy_same_exit".to_string(),
            ),
        ];

        let dir = tmp.join(format!("valid-{arch}"));
        let manifest = write_test_qemu_bundle(
            &dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );

        let policy = CaptureVerifyPolicy {
            caller_clearance: ClearanceTier::Operator,
            expected_arch: Some(arch.to_string()),
            expected_tree: Some(manifest.candidate_tree.clone()),
            expected_firmware_sha256: Some(manifest.firmware_sha256.clone()),
            expected_guest_binary_sha256: Some(manifest.guest_binary_sha256.clone()),
            ..CaptureVerifyPolicy::default()
        };
        let verified = verify_qemu_capture_dir(&dir, &policy).unwrap();
        assert!(verified.replay_reproduced_twice);
        assert!(verified.checkpoint_reproduced);
        assert_eq!(
            verified.cold_verdict.violated_transition(),
            Some(format!("StageOutOfOrder:{arch}:expected_handoff_got_ready").as_str())
        );
        assert!(matches!(
            verified.checkpoint_verdict,
            Some(GuestBootVerdict::Failed { .. })
        ));

        // 1. Access refusal: Public caller cannot read Operator capture!
        let mut low_pol = policy.clone();
        low_pol.caller_clearance = ClearanceTier::Public;
        assert_eq!(
            verify_qemu_capture_dir(&dir, &low_pol).unwrap_err(),
            QemuCaptureError::AccessRefused {
                required: ClearanceTier::Operator,
                caller: ClearanceTier::Public
            }
        );

        // 2. Stale guest binary refusal.
        let mut stale_pol = policy.clone();
        stale_pol.expected_guest_binary_sha256 = Some(sha256_hex(b"newer-guest-efi"));
        assert!(matches!(
            verify_qemu_capture_dir(&dir, &stale_pol).unwrap_err(),
            QemuCaptureError::StaleGuestBinary { .. }
        ));

        // 3. Wrong architecture refusal.
        let mut wrong_arch = policy.clone();
        wrong_arch.expected_arch = Some(
            if arch == "x86_64" {
                "aarch64"
            } else {
                "x86_64"
            }
            .into(),
        );
        assert!(matches!(
            verify_qemu_capture_dir(&dir, &wrong_arch).unwrap_err(),
            QemuCaptureError::ArchMismatch { .. }
        ));

        // 4. One modified disk byte refused before replay!
        let mut disk = std::fs::read(dir.join("initial_disk.raw")).unwrap();
        disk[0] ^= 0xff;
        std::fs::write(dir.join("initial_disk.raw"), &disk).unwrap();
        assert!(matches!(
            verify_qemu_capture_dir(&dir, &policy).unwrap_err(),
            QemuCaptureError::DigestMismatch {
                file: "initial_disk.raw",
                ..
            }
        ));
        disk[0] ^= 0xff;
        std::fs::write(dir.join("initial_disk.raw"), &disk).unwrap();

        // 5. Modified checkpoint snapshot refused!
        let mut snap = std::fs::read(dir.join("snapshot_disk.qcow2")).unwrap();
        snap[0] ^= 0x01;
        std::fs::write(dir.join("snapshot_disk.qcow2"), &snap).unwrap();
        assert!(matches!(
            verify_qemu_capture_dir(&dir, &policy).unwrap_err(),
            QemuCaptureError::DigestMismatch {
                file: "snapshot_disk.qcow2",
                ..
            }
        ));
        snap[0] ^= 0x01;
        std::fs::write(dir.join("snapshot_disk.qcow2"), &snap).unwrap();

        // 6. Generated-event substitution refused!
        let gen_dir = tmp.join(format!("gen-{arch}"));
        let mut gen_m = write_test_qemu_bundle(
            &gen_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        gen_m.capture_origin = "generated_fixture".to_string();
        std::fs::write(
            gen_dir.join("capture_manifest.txt"),
            gen_m.to_canonical_text(),
        )
        .unwrap();
        assert!(matches!(
            verify_qemu_capture_dir(&gen_dir, &policy).unwrap_err(),
            QemuCaptureError::GeneratedEventSubstitution { .. }
        ));

        // 7. Public validation key authorizing an external executable refused!
        let ext_dir = tmp.join(format!("ext-{arch}"));
        let mut ext_m = write_test_qemu_bundle(
            &ext_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        ext_m.guest_signing_authority = "public_fixture_key_external_exec".to_string();
        std::fs::write(
            ext_dir.join("capture_manifest.txt"),
            ext_m.to_canonical_text(),
        )
        .unwrap();
        assert!(matches!(
            verify_qemu_capture_dir(&ext_dir, &policy).unwrap_err(),
            QemuCaptureError::UnauthorizedExternalExecutable { .. }
        ));

        // 8. Input sequence gap refused even if manifest inputs_sha256 is updated!
        let gap_dir = tmp.join(format!("gap-{arch}"));
        let mut gap_m = write_test_qemu_bundle(
            &gap_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        let raw_in = std::fs::read_to_string(gap_dir.join("inputs.txt")).unwrap();
        let gapped: String = raw_in
            .lines()
            .filter(|l| !l.starts_with("seq=2|"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        std::fs::write(gap_dir.join("inputs.txt"), &gapped).unwrap();
        gap_m.inputs_sha256 = sha256_hex(gapped.as_bytes());
        std::fs::write(
            gap_dir.join("capture_manifest.txt"),
            gap_m.to_canonical_text(),
        )
        .unwrap();
        assert_eq!(
            verify_qemu_capture_dir(&gap_dir, &policy).unwrap_err(),
            QemuCaptureError::InputSequenceGap {
                missing_seq: 2,
                observed_seq: 3
            }
        );

        // 9. Restore position at/after divergence refused!
        let bad_pos_dir = tmp.join(format!("badpos-{arch}"));
        write_test_qemu_bundle(
            &bad_pos_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "handoff",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        assert!(matches!(
            verify_qemu_capture_dir(&bad_pos_dir, &policy).unwrap_err(),
            QemuCaptureError::InvalidRestorePosition { .. }
        ));

        // 10. Unredacted canary in serial log refused!
        let leak_dir = tmp.join(format!("leak-{arch}"));
        let leaky_cold = format!("{cold}CANARY_SECRET_LEAK\n");
        write_test_qemu_bundle(
            &leak_dir,
            arch,
            &attempt,
            &inputs,
            &leaky_cold,
            &leaky_cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        assert_eq!(
            verify_qemu_capture_dir(&leak_dir, &policy).unwrap_err(),
            QemuCaptureError::UnredactedSecret {
                file: "serial_cold.txt"
            }
        );

        // 11. Duplicate header keys in inputs.txt fail closed!
        let (good_inputs, good_head) =
            fos_lab::qemu_capture::serialize_permitted_inputs(arch, &attempt, 77, &inputs).unwrap();
        let dup_total = good_inputs.replacen("total=", "total=1 total=", 1);
        assert!(matches!(
            fos_lab::qemu_capture::parse_and_verify_permitted_inputs(
                &dup_total, arch, &attempt, 77
            ),
            Err(QemuCaptureError::MalformedInputLog(_))
        ));
        let dup_head = good_inputs.replacen(
            &format!("head_sha256={good_head}"),
            &format!("head_sha256={good_head} head_sha256={good_head}"),
            1,
        );
        assert!(matches!(
            fos_lab::qemu_capture::parse_and_verify_permitted_inputs(&dup_head, arch, &attempt, 77),
            Err(QemuCaptureError::MalformedInputLog(_))
        ));

        // 12. LAB-4: total=u64::MAX must fail closed with MalformedInputLog without overflow panic!
        let max_total_inputs = format!("total={} head_sha256={good_head}\n", u64::MAX);
        assert!(matches!(
            fos_lab::qemu_capture::parse_and_verify_permitted_inputs(
                &max_total_inputs,
                arch,
                &attempt,
                77
            ),
            Err(QemuCaptureError::MalformedInputLog(_))
        ));

        // 13. Tampered failing checkpoint marker metadata must fail closed with CheckpointDiverged!
        let ckpt_drift_dir = tmp.join(format!("ckpt-drift-{arch}"));
        let ckpt_mutated =
            format!("FOS_BOOT:ready arch={arch} attempt={attempt} fault=forged_metadata ok\n");
        write_test_qemu_bundle(
            &ckpt_drift_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt_mutated,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        assert!(matches!(
            verify_qemu_capture_dir(&ckpt_drift_dir, &policy).unwrap_err(),
            QemuCaptureError::CheckpointDiverged { .. }
        ));

        // 14. Empty cpu field fails closed, and cold checkpoint with nonzero icount fails closed
        //     while cold checkpoint with icount=0 passes under allow-pass policy.
        let empty_cpu_dir = tmp.join(format!("empty-cpu-{arch}"));
        let mut empty_cpu_m = write_test_qemu_bundle(
            &empty_cpu_dir,
            arch,
            &attempt,
            &inputs,
            &cold,
            &cold,
            &ckpt,
            "loader",
            912_345,
            "none",
            ClearanceTier::Operator,
        );
        empty_cpu_m.cpu.clear();
        std::fs::write(
            empty_cpu_dir.join("capture_manifest.txt"),
            empty_cpu_m.to_canonical_text(),
        )
        .unwrap();
        assert!(matches!(
            verify_qemu_capture_dir(&empty_cpu_dir, &policy).unwrap_err(),
            QemuCaptureError::MalformedManifest(_)
        ));

        let pass_cold = format!(
            "FOS_BOOT:loader arch={arch} attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok\n\
             FOS_BOOT:handoff arch={arch} attempt={attempt} granule=4096 ok\n\
             FOS_BOOT:mmu arch={arch} attempt={attempt} wx=enforced ok\n\
             FOS_BOOT:trap arch={arch} attempt={attempt} protected=4 ok\n\
             FOS_BOOT:timer arch={arch} attempt={attempt} irqs=1 ok\n\
             FOS_BOOT:ready arch={arch} attempt={attempt} status=brought_up ok\n"
        );
        let mut allow_pass_pol = policy.clone();
        allow_pass_pol.require_failing = false;
        let cold_ok_dir = tmp.join(format!("cold-ok-{arch}"));
        write_test_qemu_bundle(
            &cold_ok_dir,
            arch,
            &attempt,
            &inputs,
            &pass_cold,
            &pass_cold,
            &pass_cold,
            "cold",
            0,
            "none",
            ClearanceTier::Operator,
        );
        assert!(verify_qemu_capture_dir(&cold_ok_dir, &allow_pass_pol).is_ok());

        let cold_nz_dir = tmp.join(format!("cold-nz-{arch}"));
        write_test_qemu_bundle(
            &cold_nz_dir,
            arch,
            &attempt,
            &inputs,
            &pass_cold,
            &pass_cold,
            &pass_cold,
            "cold",
            42,
            "none",
            ClearanceTier::Operator,
        );
        assert!(matches!(
            verify_qemu_capture_dir(&cold_nz_dir, &allow_pass_pol).unwrap_err(),
            QemuCaptureError::InvalidRestorePosition { .. }
        ));

        // 15. Mixed-case Bearer token and PEM private key in serial_cold.txt fail closed!
        for (tag, leak_line) in [
            ("bearer", "Authorization: Bearer live_tok_99\n"),
            (
                "pem",
                "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
            ),
        ] {
            let sdir = tmp.join(format!("leak-{tag}-{arch}"));
            let bad_cold = format!("{cold}{leak_line}");
            write_test_qemu_bundle(
                &sdir,
                arch,
                &attempt,
                &inputs,
                &bad_cold,
                &bad_cold,
                &ckpt,
                "loader",
                912_345,
                "none",
                ClearanceTier::Operator,
            );
            assert_eq!(
                verify_qemu_capture_dir(&sdir, &policy).unwrap_err(),
                QemuCaptureError::UnredactedSecret {
                    file: "serial_cold.txt"
                }
            );
        }
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn qemu_minimization_rejects_same_exit_decoy_changed_oracle_and_preserves_smp_gap() {
    use fos_lab::qemu_capture::{
        CaptureVerifyPolicy, ClearanceTier, ORACLE_V2, ORACLE_V3_STRICT_GUARD, PermittedInputKind,
        QemuCaptureError, judge_guest_boot_markers, verify_qemu_minimization,
    };

    let tmp = std::env::temp_dir().join(format!("fos-lab05-qmin-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);

    for arch in ["x86_64", "aarch64"] {
        let attempt = format!("min-{arch}");
        let cold_order = format!(
            "FOS_BOOT:loader arch={arch} attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok\nFOS_BOOT:ready arch={arch} attempt={attempt} fault=order_before_handoff ok\n"
        );
        let ckpt_order =
            format!("FOS_BOOT:ready arch={arch} attempt={attempt} fault=order_before_handoff ok\n");
        let orig_inputs = vec![
            (PermittedInputKind::BootCfg, format!("attempt={attempt}")),
            (PermittedInputKind::WorkloadNop, "pad0".to_string()),
            (PermittedInputKind::WorkloadNop, "pad1".to_string()),
            (
                PermittedInputKind::WorkloadOrderFault,
                "ready_before_handoff".to_string(),
            ),
            (
                PermittedInputKind::WorkloadDecoyRefusal,
                "decoy_same_exit".to_string(),
            ),
        ];
        let min_inputs = vec![
            (PermittedInputKind::BootCfg, format!("attempt={attempt}")),
            (
                PermittedInputKind::WorkloadOrderFault,
                "ready_before_handoff".to_string(),
            ),
        ];

        let orig_dir = tmp.join(format!("orig-{arch}"));
        let min_dir = tmp.join(format!("min-{arch}"));
        write_test_qemu_bundle(
            &orig_dir,
            arch,
            &attempt,
            &orig_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            500_000,
            "none",
            ClearanceTier::Operator,
        );
        write_test_qemu_bundle(
            &min_dir,
            arch,
            &attempt,
            &min_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            420_000,
            "none",
            ClearanceTier::Operator,
        );

        let policy = CaptureVerifyPolicy::default();
        let report = verify_qemu_minimization(&orig_dir, &min_dir, &policy).unwrap();
        assert_eq!(report.original_input_count, 5);
        assert_eq!(report.minimized_input_count, 2);
        assert!(report.reproduced_twice);
        assert!(report.checkpoint_reproduced);
        assert!(report.simulated_regression_extracted);
        assert_eq!(report.replay_gap, None);
        assert_eq!(
            report.violated_transition,
            format!("StageOutOfOrder:{arch}:expected_handoff_got_ready")
        );

        // Same-exit-code decoy (BootStageFailed exit 1 instead of StageOutOfOrder exit 1) MUST be rejected!
        let decoy_dir = tmp.join(format!("decoy-{arch}"));
        let cold_decoy = format!(
            "FOS_BOOT:loader arch={arch} attempt={attempt} slot=0 trial=0 exit_boot_services=1 ok\nFOS_BOOT:handoff arch={arch} attempt={attempt} reason=decoy_same_exit fail\n"
        );
        let ckpt_decoy =
            format!("FOS_BOOT:handoff arch={arch} attempt={attempt} reason=decoy_same_exit fail\n");
        let decoy_inputs = vec![
            (PermittedInputKind::BootCfg, format!("attempt={attempt}")),
            (
                PermittedInputKind::WorkloadDecoyRefusal,
                "decoy_same_exit".to_string(),
            ),
        ];
        write_test_qemu_bundle(
            &decoy_dir,
            arch,
            &attempt,
            &decoy_inputs,
            &cold_decoy,
            &cold_decoy,
            &ckpt_decoy,
            "loader",
            410_000,
            "none",
            ClearanceTier::Operator,
        );
        assert!(matches!(
            verify_qemu_minimization(&orig_dir, &decoy_dir, &policy).unwrap_err(),
            QemuCaptureError::DivergenceMismatch { .. }
        ));

        // Changed oracle (v3 strict guard) rejects the old v2 defect capture and diverges on v2 stream!
        let mut v3_pol = policy.clone();
        v3_pol.expected_oracle_version = ORACLE_V3_STRICT_GUARD.to_string();
        assert!(matches!(
            verify_qemu_minimization(&orig_dir, &min_dir, &v3_pol).unwrap_err(),
            QemuCaptureError::OracleVersionMismatch { .. }
        ));
        let v2_verdict =
            judge_guest_boot_markers(&cold_order, arch, &attempt, ORACLE_V2, &[]).unwrap();
        let v3_verdict =
            judge_guest_boot_markers(&cold_order, arch, &attempt, ORACLE_V3_STRICT_GUARD, &[])
                .unwrap();
        assert_ne!(
            v2_verdict.violated_transition(),
            v3_verdict.violated_transition()
        );
        assert_eq!(
            v3_verdict.violated_transition(),
            Some(format!("StrictOrderGuardMissing:{arch}:loader_missing_order_guard").as_str())
        );

        // Changing cpu, devices, icount_spec, or fault_policy in the minimized bundle MUST be refused!
        for field in ["cpu", "devices", "icount_spec", "fault_policy"] {
            let drift_dir = tmp.join(format!("min-drift-{field}-{arch}"));
            let mut drift_m = write_test_qemu_bundle(
                &drift_dir,
                arch,
                &attempt,
                &min_inputs,
                &cold_order,
                &cold_order,
                &ckpt_order,
                "loader",
                420_000,
                "none",
                ClearanceTier::Operator,
            );
            match field {
                "cpu" => drift_m.cpu = "qemu64,-smep".to_string(),
                "devices" => drift_m.devices = "virtio-blk-blkreplay,serial-stdio".to_string(),
                "icount_spec" => {
                    drift_m.icount_spec = "shift=1,rr=record,rrsnapshot=init".to_string()
                }
                _ => drift_m.fault_policy = "altered_fault_policy_v2".to_string(),
            }
            std::fs::write(
                drift_dir.join("capture_manifest.txt"),
                drift_m.to_canonical_text(),
            )
            .unwrap();
            assert!(matches!(
                verify_qemu_minimization(&orig_dir, &drift_dir, &policy).unwrap_err(),
                QemuCaptureError::MalformedManifest(_)
            ));
        }

        // Wave 11 (W11-P3): downgrading clearance on minimized capture, all-zero tree/firmware,
        // non-canonical leading-zero integers, control-char input payloads, and unhashed
        // initial_vars.raw while initial_vars_sha256=none MUST all fail closed!
        let downgraded_dir = tmp.join(format!("min-downgrade-{arch}"));
        write_test_qemu_bundle(
            &downgraded_dir,
            arch,
            &attempt,
            &min_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            420_000,
            "none",
            ClearanceTier::Public,
        );
        assert!(matches!(
            verify_qemu_minimization(&orig_dir, &downgraded_dir, &policy).unwrap_err(),
            QemuCaptureError::AccessRefused { .. }
        ));
        let non_canon = std::fs::read_to_string(orig_dir.join("capture_manifest.txt"))
            .unwrap()
            .replace("seed=77\n", "seed=077\n");
        assert!(
            fos_lab::qemu_capture::QemuCaptureManifest::from_canonical_text(&non_canon).is_err()
        );
        assert!(
            fos_lab::qemu_capture::serialize_permitted_inputs(
                arch,
                &attempt,
                77,
                &[(PermittedInputKind::BootCfg, "bad\x07bell".to_string())]
            )
            .is_err()
        );
        let unhashed_vars_dir = tmp.join(format!("unhashed-vars-{arch}"));
        write_test_qemu_bundle(
            &unhashed_vars_dir,
            arch,
            &attempt,
            &min_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            420_000,
            "none",
            ClearanceTier::Operator,
        );
        std::fs::write(unhashed_vars_dir.join("initial_vars.raw"), b"rogue-vars").unwrap();
        assert!(matches!(
            fos_lab::qemu_capture::verify_qemu_capture_dir(&unhashed_vars_dir, &policy)
                .unwrap_err(),
            QemuCaptureError::MalformedManifest(_)
        ));

        // Unmodeled physical SMP gap on the minimized bundle while orig had replay_gap="none"
        // MUST be refused with UnmodeledGapCannotExtractSim!
        let min_smp_dir = tmp.join(format!("min-smp-{arch}"));
        write_test_qemu_bundle(
            &min_smp_dir,
            arch,
            &attempt,
            &min_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            420_000,
            "physical_smp_concurrency_unmodeled_in_single_vcpu_lab",
            ClearanceTier::Operator,
        );
        assert!(matches!(
            verify_qemu_minimization(&orig_dir, &min_smp_dir, &policy).unwrap_err(),
            QemuCaptureError::UnmodeledGapCannotExtractSim { .. }
        ));

        // Unknown extra keys in capture_manifest.txt MUST be rejected fail-closed!
        let orig_manifest_raw =
            std::fs::read_to_string(orig_dir.join("capture_manifest.txt")).unwrap();
        let with_unknown = format!("{orig_manifest_raw}unexpected_extra_field=evil\n");
        assert!(
            fos_lab::qemu_capture::QemuCaptureManifest::from_canonical_text(&with_unknown).is_err()
        );

        // Unmodeled physical SMP gap preserves original native capture without fabricating Simulated extraction!
        let smp_dir = tmp.join(format!("smp-{arch}"));
        write_test_qemu_bundle(
            &smp_dir,
            arch,
            &attempt,
            &orig_inputs,
            &cold_order,
            &cold_order,
            &ckpt_order,
            "loader",
            500_000,
            "physical_smp_concurrency_unmodeled_in_single_vcpu_lab",
            ClearanceTier::Operator,
        );
        let smp_rep = verify_qemu_minimization(&smp_dir, &min_dir, &policy).unwrap();
        assert!(!smp_rep.simulated_regression_extracted);
        assert_eq!(
            smp_rep.replay_gap.as_deref(),
            Some("physical_smp_concurrency_unmodeled_in_single_vcpu_lab")
        );
        assert_eq!(
            smp_rep.original_manifest_sha256,
            smp_rep.minimized_manifest_sha256
        );
    }

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn pct_replay_and_python_e2e_mirror_match_rust_choices_byte_for_byte() {
    let tree = "0123456789abcdef0123456789abcdef01234567";
    let capture = || {
        let output = Command::new(env!("CARGO_BIN_EXE_fos-lab"))
            .env("FOS_SOURCE_TREE", tree)
            .arg("pct")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "fos-lab pct failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(output.stderr.is_empty());
        String::from_utf8(output.stdout).unwrap()
    };
    let trace = capture();
    assert_eq!(trace, capture(), "fos-lab pct must be deterministic");
    assert!(trace.starts_with(&format!("pct-v1 Simulated tree={tree}\n")));
    assert!(trace.contains("campaign=holdback-2cpu-16 n=2 K=32 target_d=2 claimed_d=2"));
    assert!(trace.contains("campaign=depth2-4cpu-8 n=4 K=32 target_d=2 claimed_d=2"));
    assert!(trace.contains("holdback_uniform=0/256"));
    assert!(trace.contains("depth2_uniform=0/256"));

    // Clean replay through spark-replay pct.
    let ok = replay_at(tree, &["pct"], trace.as_bytes());
    assert!(ok.status.success(), "{:?}", ok.stderr);
    assert_eq!(ok.stdout, b"Simulated campaign replayed byte for byte\n");

    // Mutating the depth claim or appending a trailing line must fail closed at the exact line.
    let mutated = trace.replacen("claimed_d=2", "claimed_d=none", 1);
    let mut_line = trace
        .lines()
        .zip(mutated.lines())
        .position(|(a, b)| a != b)
        .unwrap()
        + 1;
    let bad = replay_at(tree, &["pct"], mutated.as_bytes());
    assert!(!bad.status.success() && bad.stdout.is_empty());
    let bad_err = String::from_utf8(bad.stderr).unwrap();
    assert!(
        bad_err.contains(&format!("diverged at line {mut_line}\"")),
        "unexpected diagnostic: {bad_err}"
    );
    let trailing = format!("{trace}extra\n");
    let extra_line = trace.lines().count() + 1;
    let bad_extra = replay_at(tree, &["pct"], trailing.as_bytes());
    assert!(!bad_extra.status.success() && bad_extra.stdout.is_empty());
    let extra_err = String::from_utf8(bad_extra.stderr).unwrap();
    assert!(
        extra_err.contains(&format!("diverged at line {extra_line}\"")),
        "unexpected trailing diagnostic: {extra_err}"
    );

    // Independent Python copy in scripts/test_lab02_e2e.py must reproduce every
    // single Rust Uniform and PCT choice and detection rate byte for byte.
    let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let py_script = repo_root.join("scripts/test_lab02_e2e.py");
    assert!(py_script.is_file(), "missing {}", py_script.display());
    let py_out = Command::new("python3")
        .args([
            "-IB",
            "-c",
            "import sys; sys.path.insert(0, sys.argv[1]); import test_lab02_e2e as m; sys.stdout.write('\\n'.join(m.pct_trace(sys.argv[2])) + '\\n')",
            repo_root.join("scripts").to_str().unwrap(),
            tree,
        ])
        .output()
        .expect("run Python pct_trace mirror");
    assert!(
        py_out.status.success(),
        "python3 pct_trace failed: {}",
        String::from_utf8_lossy(&py_out.stderr)
    );
    let py_trace = String::from_utf8(py_out.stdout).unwrap();
    assert_eq!(
        trace, py_trace,
        "Rust fos-lab pct diverged from Python PyChooser mirror in scripts/test_lab02_e2e.py"
    );

    // Missing executables in scripts/test_lab02_e2e.py must exit 2 (did-not-run, never pass).
    let target = if cfg!(target_os = "macos") {
        if cfg!(target_arch = "aarch64") {
            "aarch64-apple-darwin"
        } else {
            "x86_64-apple-darwin"
        }
    } else if cfg!(target_arch = "aarch64") {
        "aarch64-unknown-linux-gnu"
    } else {
        "x86_64-unknown-linux-gnu"
    };
    let missing = Command::new("python3")
        .args([
            "-IB",
            py_script.to_str().unwrap(),
            "--tree",
            tree,
            "--target",
            target,
        ])
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("run test_lab02_e2e.py with missing binaries");
    assert_eq!(
        missing.status.code(),
        Some(2),
        "missing binaries must exit 2 (did-not-run), got {:?}\nstdout:\n{}",
        missing.status.code(),
        String::from_utf8_lossy(&missing.stdout)
    );
    let missing_stdout = String::from_utf8_lossy(&missing.stdout);
    assert!(
        missing_stdout.contains("\"fos-gmu0o.18\"") && missing_stdout.contains("\"unrun\": 8"),
        "expected all 8 cases unrun when binaries are absent:\n{missing_stdout}"
    );
}
