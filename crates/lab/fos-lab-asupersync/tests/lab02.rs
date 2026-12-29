//! `LAB.02` at G1 (`fos-tdc8x`): asupersync's `LabRuntime` gets its turns from the lab's seeded scheduler. The tests of
//! `fos-v2lyy` check that against rules and a count of their own, and against the trace that asupersync keeps itself.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::env::consts::{ARCH, OS};
use std::future::{Future, pending, poll_fn};
use std::pin::pin;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Wake, Waker};
use std::thread;
use std::time::Duration;

use asupersync::cx::Cx;
use asupersync::runtime::reactor::{Event, Interest, Token};
use asupersync::time::sleep_until;
use asupersync::types::Time;
use fos_lab::cpu::Stop;
use fos_lab::cpu::scheduler::{
    Decision, EventKind, SchedulerHandle, SchedulerStop, UnifiedCpu, UnifiedRun, explore_unified,
};
use fos_lab_asupersync::{
    ADMISSIONS, DUE, LOCK, NOT_ADMITTED, Runtime, Tied, WokenBy, linked, replay_tied, tied,
};

const SEEDS: std::ops::Range<u64> = 0..64;

/// The numbers of the tasks in the order in which `tied` starts them.
const TASKS: [(u64, &str); 3] = [(1, "timer"), (2, "io"), (3, "wake")];

/// When the timer is due, on the runtime's clock.
const DEADLINE: u64 = DUE * 1_000_000;

fn run_of(seed: u64) -> Tied {
    let tied = tied(seed, WokenBy::Cpu).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
    assert_eq!(tied.faults, [""; 0], "seed {seed}");
    tied
}

/// The linked runtime, for each test that starts the program. If it is refused, `test` fails.
fn admitted(test: &str) -> String {
    linked(LOCK, ADMISSIONS).unwrap_or_else(|why| {
        print!("{}", unrun(test, &why));
        panic!("{test}: {why}")
    })
}

/// Cargo knows no test that did not run. While nobody has admitted an asupersync, `test` says so in a row that the gate
/// reads. Any other refusal is a failure and has no row.
fn unrun(test: &str, why: &str) -> String {
    if why == NOT_ADMITTED {
        format!("row=lab02-g1-unrun test={test} reason={why:?}\n")
    } else {
        String::new()
    }
}

/// Which task went on at which step, from the notes that the tasks write themselves.
fn went_on(run: &UnifiedRun) -> Vec<(usize, &'static str)> {
    let mut order = Vec::new();
    let mut fired = false;
    for decision in &run.decisions {
        fired |= decision.chosen == EventKind::RuntimeTimer(DEADLINE);
        for note in &decision.notes {
            let (name, now) = note.split_once(" at ").expect("a name and a time");
            let (number, name) = *TASKS
                .iter()
                .find(|(_, task)| *task == name)
                .unwrap_or_else(|| panic!("a note of nobody: {note}"));
            // Nobody sees that the time is up before the timer had its turn.
            let now: u64 = now.parse().expect("nanoseconds");
            assert_eq!(now >= DEADLINE, fired, "{note}");
            // The task went on in a turn of its own, and in no other one.
            assert_eq!(decision.chosen, EventKind::TaskWake(number), "{note}");
            assert!(decision.tick > DUE, "{note} in tick {}", decision.tick);
            order.push((decision.step, name));
        }
    }
    order
}

#[test]
fn fos_tdc8x_a_timer_an_io_event_and_a_wake_come_in_every_order() {
    let mut causes = BTreeSet::new();
    let mut orders = BTreeMap::new();
    for seed in SEEDS {
        let run = run_of(seed).run;
        let order = went_on(&run);
        assert_eq!(order.len(), 3, "seed {seed}: {order:?}");

        // What the scheduler chose at the tie, and that it had a choice.
        let tie = run
            .decisions
            .iter()
            .find(|decision| decision.tick == DUE)
            .expect("something is due then");
        let due: Vec<_> = tie.eligible.iter().map(ToString::to_string).collect();
        assert_eq!(due, ["cpu:0", "timer:50000000", "io:1"], "seed {seed}");
        let step_of = |wanted: &dyn Fn(EventKind) -> bool| {
            let found = run
                .decisions
                .iter()
                .find(|decision| decision.tick >= DUE && wanted(decision.chosen));
            found.expect("it had its turn").step
        };
        let mut cause = [
            (
                step_of(&|kind| kind == EventKind::RuntimeTimer(DEADLINE)),
                "timer",
            ),
            (step_of(&|kind| kind == EventKind::IoCompletion(1)), "io"),
            (step_of(&|kind| kind == EventKind::Cpu(0)), "wake"),
        ];
        // No task goes on before its own cause had its turn.
        for (step, name) in &order {
            let caused = cause.iter().find(|(_, cause)| cause == name);
            assert!(
                caused.expect("all three are there").0 < *step,
                "seed {seed}: {name}"
            );
        }
        cause.sort_unstable();
        causes.insert(cause.map(|(_, name)| name));
        orders
            .entry(order.iter().map(|(_, name)| *name).collect::<Vec<_>>())
            .or_insert(seed);
    }
    assert_eq!(causes.len(), 6, "orders of the causes: {causes:?}");
    assert_eq!(orders.len(), 6, "orders of the tasks: {orders:?}");
}

/// How the program ends with these arguments, and what it prints: the trace, or why there is none.
fn program(args: &[&str]) -> (Option<i32>, String, String) {
    let ended = Command::new(env!("CARGO_BIN_EXE_fos-lab-asupersync"))
        .args(args)
        .output()
        .expect("the program starts");
    let text = |bytes| String::from_utf8(bytes).expect("it prints text");
    (ended.status.code(), text(ended.stdout), text(ended.stderr))
}

#[test]
fn fos_tdc8x_a_fresh_process_replays_every_order() {
    let (mut causes, mut orders) = (BTreeSet::new(), BTreeSet::new());
    let mut first = Vec::new();
    for seed in SEEDS {
        let tied = run_of(seed);
        let order: Vec<_> = went_on(&tied.run)
            .into_iter()
            .map(|(_, name)| name)
            .collect();
        let due = tied.run.decisions.iter().filter(|turn| turn.tick >= DUE);
        let cause: Vec<_> = due
            .map(|turn| turn.chosen)
            .filter(|kind| !matches!(kind, EventKind::TaskWake(_)))
            .collect();
        if causes.insert(cause) | orders.insert(order) {
            first.push((seed, tied));
        }
    }
    // Every order of the three causes, and every order in which the three tasks go on.
    assert_eq!((causes.len(), orders.len()), (6, 6));
    let runtime = admitted("fos_tdc8x_a_fresh_process_replays_every_order");
    let mut traces = BTreeSet::new();
    for (seed, tied) in &first {
        let trace = tied.to_string();
        let printed = format!("fos-lab-asupersync {seed}\nhost={ARCH}-{OS} {runtime}\n{trace}");
        let turns = tied.run.decisions.iter();
        let turns: Vec<_> = turns
            .map(|turn| format!("{}@{}", turn.chosen, turn.tick))
            .collect();
        for attempt in 1..=2 {
            let (code, fresh, why) = program(&[&seed.to_string()]);
            let observed = fresh.splitn(3, '\n').nth(2).unwrap_or_default();
            // The gate keeps this row in its report, which names the commit and the run, and counts the rows.
            println!(
                "row=lab02-g1 embedding=Simulated target={ARCH}-{OS} {runtime} seed={seed} attempt={attempt} turns={} \
                 record={:?} checker=expected lines={}/{} first_difference={:?} \
                 replay=\"cargo run --manifest-path crates/lab/fos-lab-asupersync/Cargo.toml --locked -- {seed}\"",
                turns.join(","),
                tied.runtime.join(", "),
                observed.lines().count(),
                expected(*seed).lines().count(),
                first_difference(*seed, observed),
            );
            assert_eq!((code, why.as_str()), (Some(0), ""), "seed {seed}");
            assert_eq!(fresh, printed, "seed {seed}, attempt {attempt}");
        }
        // The first line has the seed.
        traces.insert(trace.split_once('\n').expect("a line").1.to_owned());
    }
    // The comparison can fail: no two of these traces are equal, also without their seeds.
    assert_eq!(traces.len(), first.len());
}

#[test]
fn fos_tdc8x_a_wake_from_a_foreign_thread_ends_the_run() {
    for seed in SEEDS {
        match tied(seed, WokenBy::ForeignThread) {
            Err(SchedulerStop::ForeignRunner { operation, holder }) => {
                assert_eq!(
                    (operation, holder),
                    ("schedule", Some(EventKind::Cpu(0))),
                    "seed {seed}"
                );
            }
            other => panic!("seed {seed}: the foreign wake was not refused: {other:?}"),
        }
    }
    // A process of its own ends with 1 then, and has no trace.
    admitted("fos_tdc8x_a_wake_from_a_foreign_thread_ends_the_run");
    let (code, printed, why) = program(&["4", "--foreign"]);
    println!(
        "row=lab02-g1-control name=foreign-wake seed=4 exit={code:?} refused={:?} \
         replay=\"cargo run --manifest-path crates/lab/fos-lab-asupersync/Cargo.toml --locked -- 4 --foreign\"",
        why.trim()
    );
    let refused = SchedulerStop::ForeignRunner {
        operation: "schedule",
        holder: Some(EventKind::Cpu(0)),
    };
    assert_eq!((code, printed.as_str()), (Some(1), ""));
    assert_eq!(why, format!("seed 4: {refused:?}\n"));
}

#[test]
fn fos_v2lyy_a_lost_wake_is_a_fault_of_the_run() {
    let lost =
        |seed| tied(seed, WokenBy::Nobody).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
    let faults = [
        "TaskLeak { count: 1 }",
        "task 3 did not come to its end",
        "the runtime still has work",
    ];
    for seed in SEEDS {
        let lost = lost(seed);
        assert_eq!(lost.faults, faults, "seed {seed}");
        let mut tasks: Vec<_> = went_on(&lost.run).iter().map(|(_, name)| *name).collect();
        tasks.sort_unstable();
        assert_eq!(tasks, ["io", "timer"], "seed {seed}");
        // The region of a task that waits for ever stays open.
        let closed = |line: &String| line.starts_with("region closed");
        assert!(!lost.runtime.iter().any(closed), "seed {seed}: {lost}");
    }
    // A process of its own prints the whole trace with the faults, and ends with 1.
    let runtime = admitted("fos_v2lyy_a_lost_wake_is_a_fault_of_the_run");
    let (code, printed, why) = program(&["4", "--lost"]);
    let seen: Vec<_> = printed
        .lines()
        .filter_map(|line| line.strip_prefix("fault "))
        .collect();
    println!(
        "row=lab02-g1-control name=lost-wake seed=4 exit={code:?} faults={:?} \
         replay=\"cargo run --manifest-path crates/lab/fos-lab-asupersync/Cargo.toml --locked -- 4 --lost\"",
        seen.join(", ")
    );
    assert_eq!(seen, faults);
    assert_eq!((code, why.as_str()), (Some(1), ""));
    let trace = lost(4);
    assert_eq!(
        printed,
        format!("fos-lab-asupersync 4 --lost\nhost={ARCH}-{OS} {runtime}\n{trace}")
    );
}

/// A run with the tasks that `starts` starts and with virtual CPUs. The region of the tasks stays open.
fn run_with(
    cpus: usize,
    seed: u64,
    starts: impl FnOnce(&SchedulerHandle, &Runtime) -> Result<(), SchedulerStop>,
    work: impl Fn(&mut UnifiedCpu) -> Result<(), SchedulerStop> + Sync,
) -> Result<Tied, SchedulerStop> {
    let runtime = Mutex::new(None);
    let run = explore_unified(
        cpus,
        seed,
        1_000,
        |turns| {
            let lab = Runtime::new(turns, seed);
            starts(turns, &lab)?;
            *runtime.lock().expect("nobody panicked with it") = Some(lab);
            Ok(())
        },
        work,
    )?;
    let lab = runtime.into_inner().expect("nobody panicked with it");
    let lab = lab.expect("the setup ran");
    Ok(Tied {
        run,
        faults: lab.faults()?,
        runtime: lab.record()?,
    })
}

/// A run with one task and with a virtual CPU that does nothing.
fn alone<F>(seed: u64, task: impl FnOnce(SchedulerHandle) -> F) -> Tied
where
    F: Future<Output = ()> + Send + 'static,
{
    let starts = |turns: &SchedulerHandle, lab: &Runtime| lab.spawn(task(turns.clone()));
    run_with(1, seed, starts, |_| Ok(())).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"))
}

#[test]
fn fos_tdc8x_a_task_that_a_task_starts_runs_too() {
    for seed in SEEDS {
        let Tied {
            run,
            runtime,
            faults,
        } = alone(seed, |turns| async move {
            let cx = Cx::current().expect("a task runs with its context");
            let mut child = cx
                .spawn(|_| async { 42_u32 })
                .expect("the runtime is there");
            let answer = child.join(&cx).await;
            turns
                .note(format!("child {answer:?}"))
                .expect("the task has the turn");
        });
        let notes: Vec<_> = run.decisions.iter().flat_map(|d| &d.notes).collect();
        assert_eq!(notes, ["child Ok(42)"], "seed {seed}");
        assert_eq!(faults, [""; 0], "seed {seed}");
        // asupersync recorded the end of both, in this order.
        let ended = runtime.iter().filter_map(|line| line.split_once(" at "));
        let ended: Vec<_> = ended.map(|(what, _)| what).collect();
        assert_eq!(
            ended,
            ["a task's task ended", "task 1 ended"],
            "seed {seed}"
        );
    }
}

#[test]
fn fos_v2lyy_the_seed_also_decides_which_started_task_runs_first() {
    let mut orders = BTreeSet::new();
    for seed in SEEDS {
        let Tied { run, faults, .. } = alone(seed, |turns| async move {
            let cx = Cx::current().expect("a task runs with its context");
            // Both are ready at the same time, and only the runtime can choose.
            let mut children = ["first", "second"].map(|name| {
                let turns = turns.clone();
                let says = move || turns.note(name).expect("a started task has a turn");
                cx.spawn(|_| async move { says() })
                    .expect("the runtime is there")
            });
            for child in &mut children {
                child.join(&cx).await.expect("nobody cancels it");
            }
        });
        assert_eq!(faults, [""; 0], "seed {seed}");
        let notes = run.decisions.into_iter().flat_map(|turn| turn.notes);
        orders.insert(notes.collect::<Vec<_>>());
    }
    assert_eq!(orders.len(), 2, "{orders:?}");
}

#[test]
fn fos_v2lyy_a_runtime_that_is_at_work_refuses_everything_else() {
    let busy = || SchedulerStop::from(Stop::Incomplete);
    let Tied { run, faults, .. } = run_with(
        1,
        0,
        |turns, lab| {
            let (turns, inside) = (turns.clone(), lab.clone());
            lab.spawn(async move {
                let refused = [
                    inside.spawn(async {}).err(),
                    inside.close().err(),
                    inside.record().err(),
                    inside.faults().err(),
                ];
                let all = refused.iter().all(|stop| *stop == Some(busy()));
                turns
                    .note(format!("all refused: {all}"))
                    .expect("the task has the turn");
            })?;
            // Nobody closes the region of a task that has not ended.
            assert_eq!(lab.close(), Err(busy()));
            Ok(())
        },
        |_| Ok(()),
    )
    .unwrap_or_else(|stop| panic!("{stop:?}"));
    let notes: Vec<_> = run.decisions.iter().flat_map(|turn| &turn.notes).collect();
    assert_eq!(notes, ["all refused: true"]);
    assert_eq!(faults, [""; 0]);
}

#[test]
fn fos_v2lyy_a_timer_between_two_ticks_fires_in_the_later_one() {
    let due = Time::from_nanos(DEADLINE + 1);
    for seed in SEEDS {
        let Tied { run, faults, .. } = alone(seed, |turns| async move {
            sleep_until(due).await;
            turns.note("awake").expect("the task has the turn");
        });
        assert_eq!(faults, [""; 0], "seed {seed}");
        let turns = run.decisions.iter();
        let fired: Vec<_> = turns
            .filter(|turn| turn.chosen == EventKind::RuntimeTimer(due.as_nanos()))
            .map(|turn| turn.tick)
            .collect();
        assert_eq!(fired, [DUE + 1], "seed {seed}");
    }
}

#[test]
fn fos_tdc8x_the_turn_of_a_cancelled_timer_fires_no_other_one() {
    let soon = Time::from_millis(DUE / 5);
    for seed in SEEDS {
        let Tied { run, faults, .. } = alone(seed, |turns| async move {
            let mut cancelled = Box::pin(sleep_until(soon));
            let mut polls = 0;
            // Between the two polls the timer gets its entry in the ready set. Then it goes, and the entry stays.
            poll_fn(|cx| {
                polls += 1;
                assert!(cancelled.as_mut().poll(cx).is_pending());
                if polls == 2 {
                    return Poll::Ready(());
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            })
            .await;
            drop(cancelled);
            sleep_until(Time::from_millis(DUE)).await;
            turns.note("awake").expect("the task has the turn");
        });
        assert_eq!(faults, [""; 0], "seed {seed}");
        let tick_of = |found: &dyn Fn(&Decision) -> bool| {
            let decision = run.decisions.iter().find(|decision| found(decision));
            decision
                .unwrap_or_else(|| panic!("seed {seed}: {run:?}"))
                .tick
        };
        let stale =
            tick_of(&|decision| decision.chosen == EventKind::RuntimeTimer(soon.as_nanos()));
        assert!(
            stale < DUE,
            "seed {seed}: the cancelled timer in tick {stale}"
        );
        let awake = tick_of(&|decision| decision.notes == ["awake"]);
        assert!(awake > DUE, "seed {seed}: awake in tick {awake}");
    }
}

#[test]
fn fos_tdc8x_a_task_that_never_ends_or_panics_is_a_fault() {
    let unended = "task 1 did not come to its end";
    // Asupersync's own invariants say so, then this crate's count, and then whether the runtime is idle.
    let waits = alone(0, |_| pending()).faults;
    let all = [
        "TaskLeak { count: 1 }",
        unended,
        "the runtime still has work",
    ];
    assert_eq!(waits, all);
    let panics = alone(0, |_| async { panic!("planted") }).faults;
    assert!(panics.iter().any(|fault| fault == unended), "{panics:?}");
    // The task ends, but its I/O source stays with the reactor.
    let leaks = alone(0, |_| async {
        let cx = Cx::current().expect("a task runs with its context");
        let io = cx
            .register_io(&std::io::stdin(), Interest::READABLE)
            .expect("the simulated reactor takes every source");
        std::mem::forget(io);
    });
    assert_eq!(leaks.faults, ["the runtime still has work"]);
    assert_eq!(alone(0, |_| async {}).faults, [""; 0]);
}

/// Seeds 4, 1 and 5, worked out from the rules without this program. Under seed 4 the timer, the I/O event and the CPU
/// have their turns in this order, and under seed 1 in the opposite one. Under both the CPU's task goes on first and the
/// timer's last. Seed 5 has the turns of seed 4, and then the tasks go on in the opposite order.
const TIMER_IO_CPU: &str = r#"unified-v3 Simulated seed=4 decisions=10
step=0 tick=0 eligible=4 ready=cpu:0,wake:1,wake:2,wake:3 chosen=wake:2 outcome=TaskWoken
step=1 tick=1 eligible=3 ready=cpu:0,wake:1,wake:3 chosen=wake:1 outcome=TaskWoken
step=2 tick=2 eligible=2 ready=cpu:0,wake:3 chosen=wake:3 outcome=TaskWoken
step=3 tick=3 eligible=1 ready=cpu:0 chosen=cpu:0 outcome=Cpu(SleepUntil(50))
step=4 tick=50 eligible=3 ready=cpu:0,timer:50000000,io:1 chosen=timer:50000000 outcome=TimerFired
step=5 tick=51 eligible=3 ready=cpu:0,io:1,wake:1 chosen=io:1 outcome=IoCompleted
step=6 tick=52 eligible=3 ready=cpu:0,wake:1,wake:2 chosen=cpu:0 outcome=Cpu(Exit)
step=7 tick=53 eligible=3 ready=wake:1,wake:2,wake:3 chosen=wake:3 outcome=TaskWoken
log tick=53 event="wake at 53000000"
step=8 tick=54 eligible=2 ready=wake:1,wake:2 chosen=wake:2 outcome=TaskWoken
log tick=54 event="io at 54000000"
step=9 tick=55 eligible=1 ready=wake:1 chosen=wake:1 outcome=TaskWoken
log tick=55 event="timer at 55000000"
end steps=10 final_tick=55
runtime io ready at 51000000
runtime task 3 ended at 53000000
runtime task 2 ended at 54000000
runtime timer fired at 55000000
runtime task 1 ended at 55000000
runtime region closed at 55000000
"#;
const CPU_IO_TIMER: &str = r#"unified-v3 Simulated seed=1 decisions=10
step=0 tick=0 eligible=4 ready=cpu:0,wake:1,wake:2,wake:3 chosen=wake:1 outcome=TaskWoken
step=1 tick=1 eligible=3 ready=cpu:0,wake:2,wake:3 chosen=wake:2 outcome=TaskWoken
step=2 tick=2 eligible=2 ready=cpu:0,wake:3 chosen=cpu:0 outcome=Cpu(SleepUntil(50))
step=3 tick=3 eligible=1 ready=wake:3 chosen=wake:3 outcome=TaskWoken
step=4 tick=50 eligible=3 ready=cpu:0,timer:50000000,io:1 chosen=cpu:0 outcome=Cpu(Exit)
step=5 tick=51 eligible=3 ready=timer:50000000,io:1,wake:3 chosen=wake:3 outcome=TaskWoken
log tick=51 event="wake at 49999999"
step=6 tick=52 eligible=2 ready=timer:50000000,io:1 chosen=io:1 outcome=IoCompleted
step=7 tick=53 eligible=2 ready=timer:50000000,wake:2 chosen=wake:2 outcome=TaskWoken
log tick=53 event="io at 49999999"
step=8 tick=54 eligible=1 ready=timer:50000000 chosen=timer:50000000 outcome=TimerFired
step=9 tick=55 eligible=1 ready=wake:1 chosen=wake:1 outcome=TaskWoken
log tick=55 event="timer at 55000000"
end steps=10 final_tick=55
runtime task 3 ended at 49999999
runtime io ready at 49999999
runtime task 2 ended at 49999999
runtime timer fired at 55000000
runtime task 1 ended at 55000000
runtime region closed at 55000000
"#;
const TIMER_IO_CPU_AND_THEIR_TASKS: &str = r#"unified-v3 Simulated seed=5 decisions=10
step=0 tick=0 eligible=4 ready=cpu:0,wake:1,wake:2,wake:3 chosen=wake:2 outcome=TaskWoken
step=1 tick=1 eligible=3 ready=cpu:0,wake:1,wake:3 chosen=wake:1 outcome=TaskWoken
step=2 tick=2 eligible=2 ready=cpu:0,wake:3 chosen=wake:3 outcome=TaskWoken
step=3 tick=3 eligible=1 ready=cpu:0 chosen=cpu:0 outcome=Cpu(SleepUntil(50))
step=4 tick=50 eligible=3 ready=cpu:0,timer:50000000,io:1 chosen=timer:50000000 outcome=TimerFired
step=5 tick=51 eligible=3 ready=cpu:0,io:1,wake:1 chosen=io:1 outcome=IoCompleted
step=6 tick=52 eligible=3 ready=cpu:0,wake:1,wake:2 chosen=cpu:0 outcome=Cpu(Exit)
step=7 tick=53 eligible=3 ready=wake:1,wake:2,wake:3 chosen=wake:1 outcome=TaskWoken
log tick=53 event="timer at 53000000"
step=8 tick=54 eligible=2 ready=wake:2,wake:3 chosen=wake:2 outcome=TaskWoken
log tick=54 event="io at 54000000"
step=9 tick=55 eligible=1 ready=wake:3 chosen=wake:3 outcome=TaskWoken
log tick=55 event="wake at 55000000"
end steps=10 final_tick=55
runtime io ready at 51000000
runtime timer fired at 53000000
runtime task 1 ended at 53000000
runtime task 2 ended at 54000000
runtime task 3 ended at 55000000
runtime region closed at 55000000
"#;

/// The text that `tied` has to give under this seed, from the rules alone. It calls neither the lab nor asupersync.
///
/// The CPU and the first polls of the three tasks are ready from tick 0 on, the CPU, the timer and the I/O event from `DUE`
/// on. Each of these three makes one task ready again. One entry has its turn per tick, and the seed picks it. The runtime
/// sees its I/O event in the turn of that event, and a timer that has run out when the task goes on that waited for it.
/// The region of the tasks closes after the last turn.
fn expected(seed: u64) -> String {
    const ENTRIES: [&str; 6] = [
        "cpu:0",
        "timer:50000000",
        "io:1",
        "wake:1",
        "wake:2",
        "wake:3",
    ];
    let mut state = seed;
    let mut pick = |among: usize| {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = (state ^ (state >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (x ^ (x >> 31)) as usize % among
    };
    let mut trace = format!("unified-v3 Simulated seed={seed} decisions=10\n");
    let mut runtime = String::new();
    let mut ready = BTreeSet::from([0, 3, 4, 5]);
    let mut fired = false;
    for step in 0..10 {
        let tick = if step < 4 { step } else { DUE + step - 4 };
        if step == 4 {
            assert!(ready.is_empty());
            ready = BTreeSet::from([0, 1, 2]);
        }
        let names: Vec<_> = ready.iter().map(|entry| ENTRIES[*entry]).collect();
        let chosen = *ready.iter().nth(pick(ready.len())).expect("one of them");
        let outcome = match chosen {
            0 if step < 4 => "Cpu(SleepUntil(50))",
            0 => "Cpu(Exit)",
            1 => "TimerFired",
            2 => "IoCompleted",
            _ => "TaskWoken",
        };
        trace += &format!(
            "step={step} tick={tick} eligible={} ready={} chosen={} outcome={outcome}\n",
            names.len(),
            names.join(","),
            ENTRIES[chosen]
        );
        ready.remove(&chosen);
        if step < 4 {
            continue;
        }
        fired |= chosen == 1;
        // Until the timer has fired, the runtime's clock waits one nanosecond before its deadline.
        let now = if fired { tick * 1_000_000 } else { 49_999_999 };
        if chosen == 2 {
            runtime += &format!("runtime io ready at {now}\n");
        }
        let name = match chosen {
            0..=2 => {
                ready.insert([5, 3, 4][chosen]);
                continue;
            }
            3 => "timer",
            4 => "io",
            _ => "wake",
        };
        trace += &format!("log tick={tick} event=\"{name} at {now}\"\n");
        if chosen == 3 {
            runtime += &format!("runtime timer fired at {now}\n");
        }
        runtime += &format!("runtime task {} ended at {now}\n", chosen - 2);
    }
    trace + "end steps=10 final_tick=55\n" + &runtime + "runtime region closed at 55000000\n"
}

/// The first line, counted from 1, in which `text` is not what the rules give under this seed.
fn first_difference(seed: u64, text: &str) -> Option<usize> {
    let rules = expected(seed);
    let same = rules.lines().zip(text.lines()).take_while(|(a, b)| a == b);
    (rules != text).then(|| same.count() + 1)
}

#[test]
fn fos_v2lyy_every_trace_is_the_one_that_the_rules_give() {
    let by_hand = [
        (4, TIMER_IO_CPU),
        (1, CPU_IO_TIMER),
        (5, TIMER_IO_CPU_AND_THEIR_TASKS),
    ];
    for (seed, trace) in by_hand {
        assert_eq!(expected(seed), trace, "the model itself under seed {seed}");
    }
    for seed in SEEDS {
        let text = run_of(seed).to_string();
        let line = first_difference(seed, &text);
        assert_eq!(line, None, "expected\n{}observed\n{text}", expected(seed));
    }
}

#[test]
fn fos_v2lyy_a_trace_of_something_else_does_not_pass() {
    fn nothing(_: u64, _: &SchedulerHandle) -> Result<(), SchedulerStop> {
        Ok(())
    }
    /// Claims what the clock of a runtime would show under seed 4, where the timer has the first of the three turns.
    fn claims(
        task: &'static str,
    ) -> impl FnOnce(u64, &SchedulerHandle) -> Result<(), SchedulerStop> {
        move |tick, turns| turns.note(format!("{task} at {}", tick * 1_000_000))
    }
    assert_eq!(first_difference(4, TIMER_IO_CPU), None);

    // The same seed and the same entries in the lab alone, with forged notes. Its trace is whole, but no runtime has
    // written a line.
    let lab_alone = explore_unified(
        1,
        4,
        1_000,
        |turns| {
            for task in 1..=3 {
                turns.schedule_task_wake(task, 0, nothing)?;
            }
            turns.schedule_timer(DEADLINE, DUE, |_, turns| {
                turns.schedule_task_wake(1, 0, claims("timer"))
            })?;
            turns.schedule_io(1, DUE, |_, turns| {
                turns.schedule_task_wake(2, 0, claims("io"))
            })
        },
        |cpu| {
            cpu.sleep_until(DUE)?;
            cpu.scheduler().schedule_task_wake(3, 0, claims("wake"))
        },
    )
    .expect("the lab alone runs too");
    let forged = lab_alone.format_trace();
    assert!(TIMER_IO_CPU.starts_with(&forged), "{forged}");

    // Another seed, whose causes have the same order. But for the seed in the first line, its first eight lines are equal.
    let other = expected(5);
    let renamed = other.replacen("seed=5", "seed=4", 1);
    // A choice that was not in the ready set.
    let gone = TIMER_IO_CPU.replacen(
        "chosen=wake:3 outcome=TaskWoken\nlog",
        "chosen=io:1 outcome=TaskWoken\nlog",
        1,
    );
    let (endless, _) = TIMER_IO_CPU.split_once("end ").expect("an end");
    let (all_but_one, _) = TIMER_IO_CPU
        .split_once("runtime region")
        .expect("a last line");
    let faulty = Tied {
        faults: vec!["planted".into()],
        ..run_of(4)
    };
    let controls = [
        ("lab-alone", forged, 16),
        ("another-seed", other, 1),
        ("another-seed-renamed", renamed, 9),
        ("choice-not-ready", gone, 9),
        ("no-end", endless.to_owned(), 15),
        ("last-line-missing", all_but_one.to_owned(), 21),
        (
            "region-closed-twice",
            format!("{TIMER_IO_CPU}runtime region closed at 55000000\n"),
            22,
        ),
        ("fault-afterwards", faulty.to_string(), 22),
        (
            "timer-too-early",
            TIMER_IO_CPU.replacen("fired at 55000000", "fired at 50000000", 1),
            19,
        ),
    ];
    for (name, text, line) in controls {
        let found = first_difference(4, &text);
        println!(
            "row=lab02-g1-control name={name} seed=4 lines={}/{} first_difference={found:?}",
            text.lines().count(),
            TIMER_IO_CPU.lines().count()
        );
        assert_eq!(found, Some(line), "{name}");
    }
}

#[test]
fn fos_v2lyy_a_replay_refuses_a_record_of_something_else() {
    for seed in SEEDS {
        let first = run_of(seed);
        assert_eq!(replay_tied(seed, &first.run), Ok(first), "seed {seed}");
    }

    // The step at which the runtime's replay under this seed is no longer the recorded run.
    let refused = |seed, record: &UnifiedRun| match replay_tied(seed, record) {
        Err(SchedulerStop::ReplayMismatch { step, .. }) => step,
        other => panic!("not refused: {other:?}"),
    };
    let real = run_of(4).run;
    let changed = |change: fn(&mut UnifiedRun)| {
        let mut record = real.clone();
        change(&mut record);
        record
    };
    // Another seed, and then the same record under the name of that seed, with which it shares seven decisions.
    assert_eq!(refused(5, &real), 0);
    assert_eq!(refused(5, &changed(|record| record.seed = 5)), 7);
    // The I/O event had its turn in step 5. It is not ready in step 7, also if the record says so.
    let gone = changed(|record| record.decisions[7].chosen = EventKind::IoCompletion(1));
    assert_eq!(refused(4, &gone), 7);
    let claimed = changed(|record| {
        record.decisions[7].chosen = EventKind::IoCompletion(1);
        record.decisions[7]
            .eligible
            .insert(0, EventKind::IoCompletion(1));
    });
    assert_eq!(refused(4, &claimed), 7);
    // A decision that is missing, one too many, and a task that saw another time.
    let short = changed(|record| drop(record.decisions.pop()));
    assert_eq!(refused(4, &short), 9);
    let long = changed(|record| record.decisions.push(record.decisions[9].clone()));
    assert_eq!(refused(4, &long), 10);
    let late = changed(|record| record.decisions[7].notes = vec!["wake at 54000000".into()]);
    assert_eq!(refused(4, &late), 7);
}

/// Tells one task that it may end.
#[derive(Clone, Default)]
struct Bell(Arc<Mutex<(bool, Option<Waker>)>>);

impl Bell {
    fn rings(&self) -> impl Future<Output = ()> + Send + use<> {
        let bell = self.clone();
        poll_fn(move |cx| {
            let mut bell = bell.0.lock().expect("nobody panicked with it");
            if bell.0 {
                return Poll::Ready(());
            }
            bell.1 = Some(cx.waker().clone());
            Poll::Pending
        })
    }

    /// The waker of the task, if it waits. After the last ring the task ends when it is polled.
    fn ring(&self, is_last: bool) -> Option<Waker> {
        let mut bell = self.0.lock().expect("nobody panicked with it");
        bell.0 |= is_last;
        bell.1.clone()
    }
}

#[test]
fn fos_v2lyy_a_foreign_wake_that_changes_nothing_is_refused_too() {
    // CPU 0 wakes the task, and before anything else has its turn, `again` may wake it a second time.
    fn woken(seed: u64, again: fn(Waker)) -> Result<Tied, SchedulerStop> {
        let bell = Bell::default();
        run_with(
            1,
            seed,
            |_, lab| lab.spawn(bell.rings()),
            |cpu| {
                cpu.sleep_until(DUE)?;
                let waker = bell.ring(true).expect("the task waits by now");
                waker.wake_by_ref();
                again(waker);
                Ok(())
            },
        )
    }
    for seed in SEEDS {
        let once = woken(seed, drop).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
        assert_eq!(once.faults, [""; 0], "seed {seed}");
        // The second wake makes no difference to the run, down to the last decision.
        assert_eq!(woken(seed, Waker::wake), Ok(once), "seed {seed}");
        // From a host thread that has not the turn it ends the run all the same.
        let foreign = woken(seed, |waker| {
            thread::spawn(|| waker.wake())
                .join()
                .expect("a wake does not panic");
        });
        let refused = SchedulerStop::ForeignRunner {
            operation: "schedule",
            holder: Some(EventKind::Cpu(0)),
        };
        assert_eq!(foreign, Err(refused), "seed {seed}");
    }
}

/// Wakes the task that waits for `bell` from a host thread that never has the turn.
fn ring_from_elsewhere(bell: &Bell) {
    let waker = bell.ring(true).expect("the task waits by now");
    thread::spawn(|| waker.wake())
        .join()
        .expect("a wake does not panic");
}

/// A waker that does something else first.
struct After<F>(F, Waker);

impl<F: Fn() + Send + Sync> Wake for After<F> {
    fn wake(self: Arc<Self>) {
        (self.0)();
        self.1.wake_by_ref();
    }
}

/// Sleeps, and does `fires` in the turn in which the timer runs out.
async fn sleep(until: Time, fires: impl Fn() + Clone + Send + Sync + 'static) {
    let mut sleep = pin!(sleep_until(until));
    poll_fn(|cx| {
        let waker = Waker::from(Arc::new(After(fires.clone(), cx.waker().clone())));
        sleep.as_mut().poll(&mut Context::from_waker(&waker))
    })
    .await;
}

#[test]
fn fos_v2lyy_a_foreign_wake_is_refused_in_every_turn() {
    type Starts = fn(&Runtime, Bell) -> Result<(), SchedulerStop>;
    let due = Time::from_millis(DUE);
    let turns: [(EventKind, Starts); 3] = [
        (EventKind::IoCompletion(1), |lab, bell| {
            lab.io(1, DUE, move |_| ring_from_elsewhere(&bell))
        }),
        (EventKind::RuntimeTimer(due.as_nanos()), |lab, bell| {
            lab.spawn(sleep(Time::from_millis(DUE), move || {
                ring_from_elsewhere(&bell);
            }))
        }),
        (EventKind::TaskWake(2), |lab, bell| {
            lab.spawn(async move {
                sleep_until(Time::from_millis(DUE)).await;
                ring_from_elsewhere(&bell);
            })
        }),
    ];
    for seed in SEEDS {
        for (turn, starts) in turns {
            let bell = Bell::default();
            let stopped = run_with(
                1,
                seed,
                |_, lab| {
                    lab.spawn(bell.rings())?;
                    starts(lab, bell.clone())
                },
                |_| Ok(()),
            );
            let refused = SchedulerStop::ForeignRunner {
                operation: "schedule",
                holder: Some(turn),
            };
            assert_eq!(stopped, Err(refused), "seed {seed}");
        }
    }
}

/// Counts who runs at the same time, and asks nobody for it.
#[derive(Default)]
struct Running {
    now: AtomicUsize,
    most: AtomicUsize,
    turns: AtomicUsize,
}

impl Running {
    fn turn<T>(&self, what: impl FnOnce() -> T) -> T {
        self.most
            .fetch_max(self.now.fetch_add(1, SeqCst) + 1, SeqCst);
        self.turns.fetch_add(1, SeqCst);
        thread::yield_now();
        let answer = what();
        self.now.fetch_sub(1, SeqCst);
        answer
    }
}

#[test]
fn fos_v2lyy_one_host_thread_runs_at_a_time() {
    let two = Running::default();
    two.turn(|| thread::scope(|scope| scope.spawn(|| two.turn(|| ())).join()).expect("no panic"));
    assert_eq!(two.most.load(SeqCst), 2, "the count sees a second one");

    let due = Time::from_millis(DUE);
    for seed in SEEDS {
        let running = Arc::new(Running::default());
        let bells: [Bell; 3] = Default::default();
        let Tied { run, faults, .. } = run_with(
            3,
            seed,
            |_, lab| {
                let event = Arc::clone(&running);
                lab.io(1, DUE, move |_| event.turn(|| ()))?;
                let (polls, fires) = (Arc::clone(&running), Arc::clone(&running));
                let mut sleep = Box::pin(sleep(due, move || fires.turn(|| ())));
                lab.spawn(poll_fn(move |cx| polls.turn(|| sleep.as_mut().poll(cx))))?;
                bells.iter().try_for_each(|bell| {
                    let (running, mut rings) = (Arc::clone(&running), Box::pin(bell.rings()));
                    lab.spawn(poll_fn(move |cx| running.turn(|| rings.as_mut().poll(cx))))
                })
            },
            |cpu| {
                for round in 0..4 {
                    if round > 0 {
                        cpu.yield_now()?;
                    }
                    running.turn(|| {
                        if let Some(waker) = bells[cpu.id()].ring(round == 3) {
                            waker.wake();
                        }
                    });
                }
                Ok(())
            },
        )
        .unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
        assert_eq!(faults, [""; 0], "seed {seed}");
        assert_eq!(running.most.load(SeqCst), 1, "seed {seed}");
        for kind in [
            EventKind::IoCompletion(1),
            EventKind::RuntimeTimer(due.as_nanos()),
        ] {
            let turns = run.decisions.iter().filter(|turn| turn.chosen == kind);
            assert_eq!(turns.count(), 1, "seed {seed}: {kind}");
        }
        // Each decision is one turn of a CPU, one poll, the I/O event or the timer. So none of these ran without a decision.
        assert_eq!(
            running.turns.load(SeqCst),
            run.decisions.len(),
            "seed {seed}"
        );
    }
}

#[test]
fn fos_v2lyy_a_runtime_that_is_not_admitted_does_not_run() {
    let fine = admitted("fos_v2lyy_a_runtime_that_is_not_admitted_does_not_run");
    let [version, checksum, commit] = fine
        .split(' ')
        .map(|word| word.split_once('=').expect("a key and a value").1)
        .collect::<Vec<_>>()[..]
    else {
        panic!("{fine}");
    };
    assert_eq!((checksum.len(), commit.len()), (64, 40), "{fine}");
    let other = |digest: &str| digest.replace(|digit: char| digit != '0', "0");

    let package = format!("name = \"asupersync\"\nversion = \"{version}\"\n");
    let index = "registry+https://github.com/rust-lang/crates.io-index";
    let crates_io = &format!("source = \"{index}\"\n");
    let whole = format!("{package}{crates_io}");
    let (_, kernel) = LOCK
        .split_once("\nname = \"franken-kernel\"\n")
        .expect("asupersync depends on it");
    let (kernel, _) = kernel.split_once(crates_io).expect("it has a source");
    let kernel = format!("name = \"franken-kernel\"\n{kernel}{crates_io}");
    let line = format!("\nasupersync_line = \"{version}\"\n");
    let admitted = format!("admitted_commit = \"{commit}\"");
    let (_, row) = ADMISSIONS
        .split_once("\nid = \"asupersync\"\n")
        .expect("its row");
    let without = |old: &str, new: &str| ADMISSIONS.replace(row, &row.replacen(old, new, 1));
    let refused = [
        (
            format!("{LOCK}\n[[package]]\nname = \"asupersync\"\nversion = \"0.6.2\"\n"),
            ADMISSIONS.to_owned(),
            "2 versions of asupersync are linked".to_owned(),
        ),
        (
            LOCK.replace(&whole, "name = \"another\"\n"),
            ADMISSIONS.to_owned(),
            "0 versions of asupersync are linked".to_owned(),
        ),
        (
            LOCK.replace(&whole, &package),
            ADMISSIONS.to_owned(),
            "asupersync comes from a path".to_owned(),
        ),
        (
            format!("{LOCK}\n[[package]]\nname = \"asupersync-more\"\nversion = \"0.7.0\"\n"),
            ADMISSIONS.to_owned(),
            "asupersync-more comes from a path".to_owned(),
        ),
        // What asupersync itself depends on, from a path.
        (
            LOCK.replace(&kernel, "name = \"franken-kernel\"\n"),
            ADMISSIONS.to_owned(),
            "franken-kernel comes from a path".to_owned(),
        ),
        // This repository has no such package, and one of its own does not come from elsewhere.
        (
            format!("{LOCK}\n[[package]]\nname = \"fos-other\"\nversion = \"0.1.0\"\n"),
            ADMISSIONS.to_owned(),
            "fos-other comes from a path".to_owned(),
        ),
        (
            LOCK.replace(
                "name = \"fos-seam\"\n",
                &format!("name = \"fos-seam\"\n{crates_io}"),
            ),
            ADMISSIONS.to_owned(),
            format!("fos-seam comes from {index}"),
        ),
        (
            LOCK.replace(checksum, &other(checksum)),
            ADMISSIONS.to_owned(),
            format!(
                "version {version}, checksum {} and commit {commit} do not belong together",
                other(checksum)
            ),
        ),
        (
            LOCK.to_owned(),
            ADMISSIONS.replace(commit, &other(commit)),
            format!(
                "version {version}, checksum {checksum} and commit {} do not belong together",
                other(commit)
            ),
        ),
        (
            LOCK.to_owned(),
            without(&admitted, "admitted_commit = \"\""),
            NOT_ADMITTED.to_owned(),
        ),
        (LOCK.to_owned(), String::new(), NOT_ADMITTED.to_owned()),
        (
            LOCK.to_owned(),
            without(&line, "\nasupersync_line = \"0.6.2\"\n"),
            format!("asupersync {version} is linked, and 0.6.2 is admitted"),
        ),
    ];
    let mut rows = Vec::new();
    for (lock, admissions, why) in refused {
        rows.push(unrun("a_test", &why));
        assert_eq!(linked(&lock, &admissions), Err(why));
    }
    // Only the two without an admission have not run. Each of the others is a failure.
    rows.retain(|row| !row.is_empty());
    let row = "row=lab02-g1-unrun test=a_test \
               reason=\"constellation.lock admits no commit of asupersync\"\n";
    assert_eq!(rows, [row; 2]);

    // The program asks the same before it starts. This is how it ends when the admission is missing.
    let file = concat!(env!("CARGO_TARGET_TMPDIR"), "/constellation.lock");
    let with = |admissions: &str| {
        std::fs::write(file, admissions).expect("a file for the program");
        program(&["4", file])
    };
    let why = format!("did not run: {NOT_ADMITTED}\n");
    let unrun = with(&without(&admitted, "admitted_commit = \"\""));
    assert_eq!(unrun, (Some(2), String::new(), why));
    let (code, printed, _) = with(ADMISSIONS);
    let same = program(&["4"]).1.replacen("4", &format!("4 {file}"), 1);
    assert_eq!((code, printed), (Some(0), same));
    // Without the file it does not ask another one.
    let nowhere = concat!(env!("CARGO_TARGET_TMPDIR"), "/no-such.lock");
    let (code, printed, why) = program(&["4", nowhere]);
    assert_eq!((code, printed.as_str()), (Some(2), ""));
    assert!(
        why.starts_with(&format!("did not run: {nowhere}: ")),
        "{why}"
    );
}

async fn read_once_token(named: Arc<Mutex<Option<Token>>>) {
    let mut registered = None;
    poll_fn(|cx| {
        if registered.is_some() {
            return Poll::Ready(());
        }
        let source = std::io::stdin();
        let runtime = Cx::current().expect("a task runs with its context");
        let io = runtime
            .register_io(&source, Interest::READABLE)
            .expect("the simulated reactor takes every source");
        assert!(io.update_waker(cx.waker().clone()));
        *named.lock().expect("no one panics with it") = Some(io.token());
        registered = Some(io);
        Poll::Pending
    })
    .await;
}

#[test]
fn delayed_reactor_event_delivers_without_task_leak() {
    let delivered = Arc::new(AtomicBool::new(false));
    let seen = Arc::clone(&delivered);
    let runtime = Mutex::new(None);
    let run = explore_unified(
        1,
        7,
        1_000,
        |turns| {
            let lab = Runtime::new(turns, 7);
            let token = Arc::new(Mutex::new(None));
            let ready = Arc::clone(&token);
            let seen_task = Arc::clone(&seen);
            lab.spawn(async move {
                read_once_token(token).await;
                seen_task.store(true, SeqCst);
            })?;
            lab.io(1, 50, move |reactor| {
                if let Some(tok) = ready.lock().ok().and_then(|t| *t) {
                    reactor.inject_event(tok, Event::readable(tok), Duration::from_millis(10));
                }
            })?;
            *runtime.lock().map_err(|_| Stop::Disconnected)? = Some(lab);
            Ok(())
        },
        |_cpu| Ok(()),
    )
    .expect("delayed reactor injection should run cleanly");
    assert!(!run.decisions.is_empty());
    assert!(delivered.load(SeqCst));
    let rt = runtime.into_inner().unwrap().unwrap();
    assert!(rt.faults().unwrap().is_empty());
    rt.close()
        .expect("first close succeeds on quiescent runtime");
    assert!(
        rt.close().is_err(),
        "second close on already-closed root must fail"
    );
    // Spawn after explore_unified must fail without leaking a task into faults().
    assert!(rt.spawn(async {}).is_err());
    assert!(rt.faults().unwrap().is_empty());
}

#[test]
fn cancelled_later_subms_timer_does_not_fire_earlier_live_timer() {
    for seed in 0..32u64 {
        let run = explore_unified(
            1,
            seed,
            1_000,
            |turns| {
                let lab = Runtime::new(turns, seed);
                let cancel_flag = Arc::new(AtomicBool::new(false));
                let cancel_ref = Arc::clone(&cancel_flag);
                lab.spawn(async move {
                    let mut sleep = Box::pin(sleep_until(Time::from_millis(50)));
                    poll_fn(|cx| {
                        if cancel_ref.load(SeqCst) {
                            return Poll::Ready(());
                        }
                        assert!(sleep.as_mut().poll(cx).is_pending());
                        cancel_ref.store(true, SeqCst);
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    })
                    .await;
                })?;
                let turns_inner = turns.clone();
                lab.spawn(async move {
                    sleep_until(Time::from_nanos(49_500_000)).await;
                    turns_inner.note("live-awake").expect("active turn");
                })?;
                Ok(())
            },
            |_cpu| Ok(()),
        )
        .expect("sub-ms timer scenario should complete");
        let live_timer_positions: Vec<usize> = run
            .decisions
            .iter()
            .enumerate()
            .filter_map(|(i, d)| (d.chosen == EventKind::RuntimeTimer(49_500_000)).then_some(i))
            .collect();
        assert_eq!(
            live_timer_positions.len(),
            1,
            "seed {seed}: live timer must fire exactly once"
        );
        let awake_pos = run
            .decisions
            .iter()
            .position(|d| d.notes.iter().any(|n| n == "live-awake"))
            .expect("live timer task must wake");
        assert!(
            awake_pos > live_timer_positions[0],
            "seed {seed}: cancelled 50ms timer woke 49.5ms live timer early (awake={awake_pos}, live_timer={})",
            live_timer_positions[0]
        );
    }
}
