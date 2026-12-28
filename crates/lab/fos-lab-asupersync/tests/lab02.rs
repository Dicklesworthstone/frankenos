//! `LAB.02` at G1 (`fos-tdc8x`): asupersync's `LabRuntime` takes every decision from the lab's seeded scheduler.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::future::{Future, pending, poll_fn};
use std::process::Command;
use std::sync::Mutex;
use std::task::Poll;

use asupersync::cx::Cx;
use asupersync::time::sleep_until;
use asupersync::types::Time;
use fos_lab::cpu::scheduler::{
    Decision, EventKind, SchedulerHandle, SchedulerStop, UnifiedRun, explore_unified,
};
use fos_lab_asupersync::{DUE, Runtime, WokenBy, tied};

const SEEDS: std::ops::Range<u64> = 0..64;

/// The numbers of the tasks in the order in which `tied` starts them.
const TASKS: [(u64, &str); 3] = [(1, "timer"), (2, "io"), (3, "wake")];

/// When the timer is due, on the runtime's clock.
const DEADLINE: u64 = DUE * 1_000_000;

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
        let run = tied(seed, WokenBy::Cpu).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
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

#[test]
fn fos_tdc8x_a_fresh_process_replays_every_order() {
    let mut first_of = BTreeMap::new();
    for seed in SEEDS {
        let run = tied(seed, WokenBy::Cpu).unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
        let order: Vec<_> = went_on(&run).into_iter().map(|(_, name)| name).collect();
        first_of.entry(order).or_insert((seed, run.format_trace()));
    }
    assert_eq!(first_of.len(), 6);
    let mut traces = BTreeSet::new();
    for (order, (seed, trace)) in first_of {
        let fresh = Command::new(env!("CARGO_BIN_EXE_fos-lab-asupersync"))
            .arg(seed.to_string())
            .output()
            .expect("the program starts");
        assert!(fresh.status.success(), "seed {seed}: {fresh:?}");
        assert_eq!(
            String::from_utf8_lossy(&fresh.stdout),
            trace,
            "seed {seed}, {order:?}"
        );
        // The first line has the seed.
        traces.insert(trace.split_once('\n').expect("a line").1.to_owned());
    }
    // The comparison can fail: no two of the six traces are equal, also without their seeds.
    assert_eq!(traces.len(), 6);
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
}

/// A run with one task and with a virtual CPU that does nothing. Also what is wrong with the runtime afterwards.
fn alone<F>(seed: u64, task: impl FnOnce(SchedulerHandle) -> F) -> (UnifiedRun, Vec<String>)
where
    F: Future<Output = ()> + Send + 'static,
{
    let runtime = Mutex::new(None);
    let run = explore_unified(
        1,
        seed,
        1_000,
        |turns| {
            let lab = Runtime::new(turns, seed);
            lab.spawn(task(turns.clone()))?;
            *runtime.lock().expect("nobody panicked with it") = Some(lab);
            Ok(())
        },
        |_| Ok(()),
    )
    .unwrap_or_else(|stop| panic!("seed {seed}: {stop:?}"));
    let lab = runtime.into_inner().expect("nobody panicked with it");
    let faults = lab.expect("the setup ran").faults();
    (run, faults.expect("no task has the runtime now"))
}

#[test]
fn fos_tdc8x_a_task_that_a_task_starts_runs_too() {
    for seed in SEEDS {
        let (run, faults) = alone(seed, |turns| async move {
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
    }
}

#[test]
fn fos_tdc8x_the_turn_of_a_cancelled_timer_fires_no_other_one() {
    let soon = Time::from_millis(DUE / 5);
    for seed in SEEDS {
        let (run, faults) = alone(seed, |turns| async move {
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
    let ends = |faults: &[String]| {
        faults
            .iter()
            .any(|fault| fault == "task 1 did not come to its end")
    };
    let (_, waits) = alone(0, |_| pending());
    assert!(ends(&waits), "{waits:?}");
    let (_, panics) = alone(0, |_| async { panic!("planted") });
    assert!(ends(&panics), "{panics:?}");
    let (_, good) = alone(0, |_| async {});
    assert_eq!(good, [""; 0]);
}
