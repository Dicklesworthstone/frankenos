//! asupersync's `LabRuntime` under the lab's one seeded scheduler (`LAB.02` at G1, plan §29.2, `fos-tdc8x`).
//!
//! `LabRuntime` simulates tasks, timers and I/O, and orders them with random numbers of its own. Here `fos-lab` decides
//! that order. The next timer, an I/O event and a task that may run are entries in the same ready set as the virtual
//! CPUs, and the seeded scheduler picks one per tick. Each entry polls at most one task. As long as no task starts
//! another one and none is cancelled, the runtime never has two ready tasks to choose from. Timers with one deadline
//! fire in one turn.
//!
//! Whoever wakes such a task has to hold the lab's turn. A wake from any other host thread is refused and ends the run
//! with [`SchedulerStop::ForeignRunner`].
//!
//! One tick is one millisecond of the runtime's clock. While a timer is due but its turn has not come, the clock waits
//! one nanosecond before its deadline: a task must not see that the time is up before the timer has fired.
//!
//! Two things pass the lab's scheduler by, because asupersync gives no hook for them: a task that another task starts
//! through its `Cx`, and a cancellation. The runtime queues both by itself. They get turns, but then the runtime picks
//! among the ready tasks. A started task that is woken has to wait until something else gets a turn, and a foreign wake
//! of it is not noticed.
//!
//! asupersync keeps a trace of its own, and [`Runtime::record`] reads it. So whether the runtime did what the lab decided
//! does not rest on the word of the lab alone.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::collections::BTreeSet;
use std::fmt;
use std::future::{Future, poll_fn};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Context, Poll, Wake, Waker};
use std::time::Duration;

use asupersync::cx::Cx;
use asupersync::lab::{LabConfig, LabRuntime};
use asupersync::record::region::RegionState;
use asupersync::runtime::reactor::{Event, Interest, LabReactor, Token};
use asupersync::trace::{TraceData, TraceEventKind};
use asupersync::types::{Budget, CancelReason, RegionId, TaskId, Time};
use fos_lab::cpu::Stop;
use fos_lab::cpu::scheduler::{
    SchedulerHandle, SchedulerStop, UnifiedCpu, UnifiedRun, explore_unified, replay_unified,
};

const NANOS_PER_TICK: u64 = 1_000_000;

/// The entry for work that the runtime has queued by itself: a task that a task started, or a cancellation.
const RUNTIME_TURN: u64 = 0;

/// A `LabRuntime` that does nothing by itself: each of its steps is a turn that `fos-lab` hands out.
///
/// The numbers of all task wakes and timers of a run are its own, so a run can have only one.
#[derive(Clone)]
pub struct Runtime(Arc<Shared>);

struct Shared {
    lab: Mutex<LabRuntime>,
    root: RegionId,
    turns: SchedulerHandle,
    next_task: AtomicU64,
    /// The tasks of [`Runtime::spawn`], by the names that the runtime gave them.
    started: Mutex<Vec<(TaskId, u64)>>,
    /// Those of them that have not come to their end.
    running: Mutex<BTreeSet<u64>>,
}

impl Runtime {
    /// Call it from the setup of a run, whose `turns` it is given.
    pub fn new(turns: &SchedulerHandle, seed: u64) -> Self {
        let mut lab = LabRuntime::new(LabConfig::new(seed));
        let root = lab.state.create_root_region(Budget::INFINITE);
        Self(Arc::new(Shared {
            lab: Mutex::new(lab),
            root,
            turns: turns.clone(),
            next_task: AtomicU64::new(RUNTIME_TURN + 1),
            started: Mutex::new(Vec::new()),
            running: Mutex::new(BTreeSet::new()),
        }))
    }

    /// Adds a task. Its first poll is an entry in the ready set like every later one.
    /// Refused from within a task, whose turn has the runtime already.
    pub fn spawn<F>(&self, future: F) -> Result<(), SchedulerStop>
    where
        F: Future<Output = ()> + Send + 'static,
    {
        let mut lab = self.0.lab.try_lock().map_err(|_| Stop::Incomplete)?;
        let number = self.0.next_task.fetch_add(1, Ordering::Relaxed);
        let queue = Arc::clone(&lab.scheduler);
        let task_slot: Arc<OnceLock<TaskId>> = Arc::new(OnceLock::new());
        let wake_slot = Arc::clone(&task_slot);
        self.0.may_run(number, move || {
            if let Some(&task) = wake_slot.get() {
                queue.lock().schedule(task, 0);
            }
        })?;
        let bound = Bound {
            shared: Arc::downgrade(&self.0),
            number,
            future: Box::pin(future),
        };
        // The handle could cancel the task from any thread, without a turn. It stays here, and dropping it cancels nothing.
        let (task, _handle) = lab
            .state
            .create_task(self.0.root, Budget::INFINITE, bound)
            .map_err(|_| Stop::SpawnFailed)?;
        if task_slot.set(task).is_err() {
            return Err(Stop::SpawnFailed.into());
        }
        drop(lab);
        self.0
            .started
            .lock()
            .map_err(|_| Stop::Disconnected)?
            .push((task, number));
        self.0
            .running
            .lock()
            .map_err(|_| Stop::Disconnected)?
            .insert(number);
        Ok(())
    }

    /// Lets something happen to the runtime's I/O at `tick`, for example `LabReactor::inject_event`.
    pub fn io(
        &self,
        id: u64,
        tick: u64,
        happens: impl FnOnce(&LabReactor) + Send + 'static,
    ) -> Result<(), SchedulerStop> {
        let shared = Arc::clone(&self.0);
        self.0.turns.schedule_io(id, tick, move |tick, _| {
            shared.turn(tick, |lab| {
                happens(lab.lab_reactor());
                // Hands the event to the tasks that wait for it. It polls none, unless the runtime has queued one itself.
                lab.step_for_test();
            })
        })
    }

    /// Closes the region of all tasks, so that asupersync says in its record that nothing is left in it. For after the run:
    /// refused from within a task, and while a task has not ended.
    pub fn close(&self) -> Result<(), SchedulerStop> {
        let mut lab = self.0.lab.try_lock().map_err(|_| Stop::Incomplete)?;
        let running_empty = self
            .0
            .running
            .lock()
            .map_err(|_| Stop::Disconnected)?
            .is_empty();
        if lab.state.live_task_count() > 0 || !lab.is_quiescent() || !running_empty {
            return Err(Stop::Incomplete.into());
        }
        if lab
            .state
            .region(self.0.root)
            .is_none_or(|region| region.state() != RegionState::Open)
        {
            return Err(Stop::Incomplete.into());
        }
        let over = CancelReason::user("the run is over");
        let closing = lab.state.cancel_request(self.0.root, &over, None);
        drop(lab);
        closing.into_parts().1.dispatch();
        Ok(())
    }

    /// What asupersync wrote into its own trace: each I/O event that it saw, each task and each region that ended, and each
    /// timer that ran out. That last line it writes when the sleeping task is polled again, and not in the timer's turn.
    /// The events are asupersync's own. The time is that of its clock, which follows the lab's ticks.
    /// The trace keeps the runtime's newest 4,096 events. Refused from within a task.
    pub fn record(&self) -> Result<Vec<String>, SchedulerStop> {
        let lab = self.0.lab.try_lock().map_err(|_| Stop::Incomplete)?;
        let started = self.0.started.lock().map_err(|_| Stop::Disconnected)?;
        let events = lab.trace().snapshot();
        let lines = events.iter().filter_map(|event| {
            let what = match (event.kind, &event.data) {
                (TraceEventKind::TimerFired, _) => "timer fired".to_owned(),
                (TraceEventKind::IoReady, _) => "io ready".to_owned(),
                (TraceEventKind::RegionCloseComplete, _) => "region closed".to_owned(),
                (TraceEventKind::Complete, TraceData::Task { task, .. }) => {
                    match started.iter().find(|(id, _)| id == task) {
                        Some((_, number)) => format!("task {number} ended"),
                        None => "a task's task ended".to_owned(),
                    }
                }
                _ => return None,
            };
            Some(format!("{what} at {}", event.time.as_nanos()))
        });
        Ok(lines.collect())
    }

    /// What is wrong with the runtime after a run: asupersync's own invariants, or a task of [`Runtime::spawn`] that never
    /// ended or panicked. A panic of a task that another one started only shows in that task's handle.
    /// Refused from within a task.
    pub fn faults(&self) -> Result<Vec<String>, SchedulerStop> {
        let mut lab = self.0.lab.try_lock().map_err(|_| Stop::Incomplete)?;
        let mut faults: Vec<_> = lab
            .check_invariants()
            .iter()
            .map(|fault| format!("{fault:?}"))
            .collect();
        let running = self.0.running.lock().map_err(|_| Stop::Disconnected)?;
        faults.extend(
            running
                .iter()
                .map(|task| format!("task {task} did not come to its end")),
        );
        if !lab.is_quiescent() {
            faults.push("the runtime still has work".into());
        }
        Ok(faults)
    }
}

impl Shared {
    /// Makes the poll of task `number` an entry in the ready set. While it is there, further wakes are the same entry.
    fn may_run(
        self: &Arc<Self>,
        number: u64,
        queue: impl FnOnce() + Send + 'static,
    ) -> Result<(), SchedulerStop> {
        let shared = Arc::clone(self);
        let entry = self.turns.schedule_task_wake(number, 0, move |tick, _| {
            shared.turn(tick, |lab| {
                queue();
                lab.step_for_test();
            })
        });
        match entry {
            Err(SchedulerStop::DuplicateEvent(_)) => Ok(()),
            entry => entry,
        }
    }

    /// One turn of the runtime. Afterwards its next timer or reactor deadline is an entry in the ready set.
    fn turn(
        self: &Arc<Self>,
        tick: u64,
        what: impl FnOnce(&mut LabRuntime),
    ) -> Result<(), SchedulerStop> {
        let mut lab = self.lab.lock().map_err(|_| Stop::Disconnected)?;
        let next_deadline = [
            lab.next_timer_deadline(),
            lab.lab_reactor().next_event_time(),
        ]
        .into_iter()
        .flatten()
        .min();
        let before_deadline =
            next_deadline.map_or(u64::MAX, |due| due.as_nanos().saturating_sub(1));
        let now = tick.saturating_mul(NANOS_PER_TICK).min(before_deadline);
        if now > lab.now().as_nanos() {
            lab.advance_time_to(Time::from_nanos(now));
        }
        what(&mut lab);
        let next_due = [
            lab.next_timer_deadline(),
            lab.lab_reactor().next_event_time(),
        ]
        .into_iter()
        .flatten()
        .min();
        let more = !lab.scheduler.lock().is_empty() || !lab.spawn_mailbox().is_empty();
        drop(lab);
        if let Some(due) = next_due {
            self.await_timer(due)?;
        }
        if more {
            // A closure here would have a type that contains that of `what`, and so on without an end.
            self.may_run(RUNTIME_TURN, nothing)?;
        }
        Ok(())
    }

    fn await_timer(self: &Arc<Self>, due: Time) -> Result<(), SchedulerStop> {
        let shared = Arc::clone(self);
        let tick = due.as_nanos().div_ceil(NANOS_PER_TICK);
        let entry = self
            .turns
            .schedule_timer(due.as_nanos(), tick, move |tick, _| {
                shared.turn(tick, |lab| {
                    // Only fire the exact deadline this turn represents; an earlier timer or
                    // reactor event has its own turn, and a cancelled timer must not fire another.
                    let timer_due = lab.next_timer_deadline() == Some(due);
                    let reactor_due = lab.lab_reactor().next_event_time() == Some(due);
                    if timer_due {
                        lab.advance_to_next_timer();
                    }
                    if reactor_due {
                        if due > lab.now() {
                            lab.advance_time_to(due);
                        }
                        lab.step_for_test();
                    }
                })
            });
        match entry {
            Err(SchedulerStop::DuplicateEvent(_)) => Ok(()),
            entry => entry,
        }
    }
}

fn nothing() {}

/// This crate's lock file and the suite's admissions, as they were when it was built.
pub const LOCK: &str = include_str!("../Cargo.lock");
pub const ADMISSIONS: &str = include_str!("../../../../constellation.lock");

/// The asupersync of this crate: version, checksum and commit. The published crate names the commit in its
/// `.cargo_vcs_info.json`, and Cargo holds what it fetches against the checksum.
const RELEASE: [&str; 3] = [
    "0.7.0",
    "dd9be531765145b804069bc42322f736ef5b03e73717f0ff139110126eca7bf2",
    "d6364ac476b51b5dea9abeb10d7897d96ac8fba3",
];

/// The packages of this repository. A lock file names them without a source.
const OWN: [&str; 4] = ["fos-lab", "fos-lab-asupersync", "fos-reference", "fos-seam"];
const CRATES_IO: &str = "registry+https://github.com/rust-lang/crates.io-index";

/// What [`linked`] says if it finds no admitted commit, also if it cannot read the line. No run counts then.
pub const NOT_ADMITTED: &str = "constellation.lock admits no commit of asupersync";

/// The asupersync that `lock` links, if it is the one that `admissions` admits. Otherwise why a run with it says nothing.
pub fn linked(lock: &str, admissions: &str) -> Result<String, String> {
    let packages: Vec<_> = lock.split("[[package]]").skip(1).collect();
    let ours: Vec<_> = packages
        .iter()
        .filter(|package| value(package, "name") == Some("asupersync"))
        .collect();
    let [ours] = ours[..] else {
        return Err(format!("{} versions of asupersync are linked", ours.len()));
    };
    for package in &packages {
        let name = value(package, "name").unwrap_or("?");
        let source = value(package, "source");
        if source != (!OWN.contains(&name)).then_some(CRATES_IO) {
            return Err(format!("{name} comes from {}", source.unwrap_or("a path")));
        }
    }
    let project = admissions
        .split("[[project]]")
        .find(|project| value(project, "id") == Some("asupersync"))
        .unwrap_or_default();
    let commit = value(project, "admitted_commit")
        .filter(|commit| !commit.is_empty())
        .ok_or(NOT_ADMITTED)?;
    let version = value(ours, "version").unwrap_or("?");
    let admitted = value(project, "asupersync_line").unwrap_or("none");
    if version != admitted {
        return Err(format!(
            "asupersync {version} is linked, and {admitted} is admitted"
        ));
    }
    let checksum = value(ours, "checksum").unwrap_or("?");
    if [version, checksum, commit] != RELEASE {
        return Err(format!(
            "version {version}, checksum {checksum} and commit {commit} do not belong together"
        ));
    }
    Ok(format!(
        "asupersync={version} checksum={checksum} admitted={commit}"
    ))
}

/// The value of the first line `key = "value"`.
fn value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines().find_map(|line| {
        line.strip_prefix(key)?
            .strip_prefix(" = \"")?
            .strip_suffix('"')
    })
}

/// A task's future, which sees [`TaskWaker`] in place of the runtime's waker.
struct Bound<F> {
    shared: Weak<Shared>,
    number: u64,
    future: Pin<Box<F>>,
}

impl<F: Future<Output = ()>> Future for Bound<F> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let waker = Waker::from(Arc::new(TaskWaker {
            shared: Weak::clone(&self.shared),
            number: self.number,
            runtime: cx.waker().clone(),
        }));
        let polled = self.future.as_mut().poll(&mut Context::from_waker(&waker));
        if polled.is_ready()
            && let Some(shared) = self.shared.upgrade()
            && let Ok(mut running) = shared.running.lock()
        {
            running.remove(&self.number);
        }
        polled
    }
}

/// Wakes a task by a turn of its own. The runtime's waker is called in that turn.
struct TaskWaker {
    shared: Weak<Shared>,
    number: u64,
    runtime: Waker,
}

impl Wake for TaskWaker {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        let runtime = self.runtime.clone();
        if let Some(shared) = self.shared.upgrade()
            && let Err(stop) = shared.may_run(self.number, move || runtime.wake())
        {
            // The probe of the run keeps the first refusal, and the run ends with it.
            debug_assert!(
                shared.turns.runner_probe().violation().is_some(),
                "{stop:?}"
            );
        }
    }
}

/// The tick at which everything in [`tied`] is due.
pub const DUE: u64 = 50;

/// Who wakes the task that waits for virtual CPU 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WokenBy {
    Cpu,
    /// A planted mistake: a host thread that CPU 0 starts, and that never has the turn.
    ForeignThread,
    /// A planted mistake: the wake is lost, and the task waits for ever.
    Nobody,
}

#[derive(Default)]
struct Slot {
    woken: bool,
    waker: Option<Waker>,
}

/// What a run of [`tied`] gives. Its text is the trace of the lab, then the lines of the runtime and then its faults.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tied {
    /// The decisions of the lab.
    pub run: UnifiedRun,
    /// What asupersync recorded meanwhile, see [`Runtime::record`].
    pub runtime: Vec<String>,
    /// What is wrong with the runtime afterwards, see [`Runtime::faults`]. Then its region stays open.
    pub faults: Vec<String>,
}

impl fmt::Display for Tied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.run.format_trace())?;
        for line in &self.runtime {
            writeln!(f, "runtime {line}")?;
        }
        for fault in &self.faults {
            writeln!(f, "fault {fault}")?;
        }
        Ok(())
    }
}

/// Three tasks. One waits for a timer, one for I/O and one for virtual CPU 0, all at tick [`DUE`].
/// The notes `timer`, `io` and `wake` of the run say in which order the three went on, and at what time of the runtime.
pub fn tied(seed: u64, by: WokenBy) -> Result<Tied, SchedulerStop> {
    tied_or_replayed(seed, by, None)
}

/// Runs [`tied`] again and holds every decision against `recorded`. The seed decides, and the record only says what to
/// expect: a record of another seed, or with a choice that was not ready, ends with [`SchedulerStop::ReplayMismatch`].
pub fn replay_tied(seed: u64, recorded: &UnifiedRun) -> Result<Tied, SchedulerStop> {
    tied_or_replayed(seed, WokenBy::Cpu, Some(recorded))
}

fn tied_or_replayed(
    seed: u64,
    by: WokenBy,
    recorded: Option<&UnifiedRun>,
) -> Result<Tied, SchedulerStop> {
    let slot = Arc::new(Mutex::new(Slot::default()));
    let runtime = Mutex::new(None);
    let setup = |turns: &SchedulerHandle| -> Result<(), SchedulerStop> {
        let lab = Runtime::new(turns, seed);
        let note = |turns: &SchedulerHandle, what: &'static str| {
            let turns = turns.clone();
            move || {
                let now = Cx::current().map_or(0, |cx| cx.now().as_nanos());
                // A refusal is kept by the probe, which ends the run.
                let kept = turns.note(format!("{what} at {now}"));
                debug_assert!(kept.is_ok(), "{kept:?}");
            }
        };

        let done = note(turns, "timer");
        lab.spawn(async move {
            asupersync::time::sleep_until(Time::from_millis(DUE)).await;
            done();
        })?;

        let (done, token) = (note(turns, "io"), Arc::new(Mutex::new(None)));
        let ready = Arc::clone(&token);
        lab.spawn(async move {
            read_once(token).await;
            done();
        })?;
        lab.io(1, DUE, move |reactor| {
            if let Some(token) = ready.lock().ok().and_then(|token| *token) {
                reactor.inject_event(token, Event::readable(token), Duration::ZERO);
            }
        })?;

        let (done, waits) = (note(turns, "wake"), Arc::clone(&slot));
        lab.spawn(async move {
            poll_fn(|cx| match waits.lock() {
                Ok(slot) if slot.woken => Poll::Ready(()),
                Ok(mut slot) => {
                    slot.waker = Some(cx.waker().clone());
                    Poll::Pending
                }
                Err(_) => Poll::Pending,
            })
            .await;
            done();
        })?;
        *runtime.lock().map_err(|_| Stop::Disconnected)? = Some(lab);
        Ok(())
    };
    let work = |cpu: &mut UnifiedCpu| -> Result<(), SchedulerStop> {
        cpu.sleep_until(DUE)?;
        let waker = {
            let mut slot = slot.lock().map_err(|_| Stop::Disconnected)?;
            slot.woken = true;
            slot.waker.take()
        };
        if let Some(waker) = waker {
            match by {
                WokenBy::Cpu => waker.wake(),
                WokenBy::ForeignThread => std::thread::spawn(move || waker.wake())
                    .join()
                    .map_err(|_| Stop::Disconnected)?,
                WokenBy::Nobody => drop(waker),
            }
        }
        Ok(())
    };
    let run = match recorded {
        None => explore_unified(1, seed, 1_000, setup, work)?,
        Some(recorded) => replay_unified(1, seed, recorded, setup, work)?,
    };
    let runtime = runtime.into_inner().map_err(|_| Stop::Disconnected)?;
    let runtime = runtime.ok_or(Stop::Disconnected)?;
    let faults = runtime.faults()?;
    if faults.is_empty() {
        runtime.close()?;
    }
    Ok(Tied {
        run,
        runtime: runtime.record()?,
        faults,
    })
}

/// Waits until the reactor has an event for a source of its own, whose token it writes to `named`.
async fn read_once(named: Arc<Mutex<Option<Token>>>) {
    let mut registered = None;
    poll_fn(|cx| {
        if registered.is_some() {
            return Poll::Ready(());
        }
        // The simulated reactor only counts tokens and never uses the descriptor.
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

#[cfg(test)]
mod audit_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;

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
                    read_once(token).await;
                    seen_task.store(true, Ordering::SeqCst);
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
        assert!(delivered.load(Ordering::SeqCst));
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
                        let mut sleep =
                            Box::pin(asupersync::time::sleep_until(Time::from_millis(50)));
                        poll_fn(|cx| {
                            if cancel_ref.load(Ordering::SeqCst) {
                                return Poll::Ready(());
                            }
                            assert!(sleep.as_mut().poll(cx).is_pending());
                            cancel_ref.store(true, Ordering::SeqCst);
                            cx.waker().wake_by_ref();
                            Poll::Pending
                        })
                        .await;
                    })?;
                    let turns_inner = turns.clone();
                    lab.spawn(async move {
                        asupersync::time::sleep_until(Time::from_nanos(49_500_000)).await;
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
                .filter_map(|(i, d)| {
                    (d.chosen == fos_lab::cpu::scheduler::EventKind::RuntimeTimer(49_500_000))
                        .then_some(i)
                })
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
}
