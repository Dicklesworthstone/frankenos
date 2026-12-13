//! Unified deterministic scheduler for LAB.02 (`fos-ule`).
//!
//! Places virtual CPU baton carriers, runtime timers, virtual I/O completions,
//! and runtime task wakeups on ONE seeded decision stream and ONE virtual clock
//! (`tick: u64`), enforcing a single active runnable carrier at every instant.
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, Weak};
use std::thread::{self, ThreadId};

use super::{Stop, draw};

/// Every schedulable participant competing on the unified virtual clock.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum EventKind {
    Cpu(usize),
    RuntimeTimer(u64),
    IoCompletion(u64),
    TaskWake(u64),
}

impl fmt::Display for EventKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cpu(id) => write!(f, "cpu:{id}"),
            Self::RuntimeTimer(id) => write!(f, "timer:{id}"),
            Self::IoCompletion(id) => write!(f, "io:{id}"),
            Self::TaskWake(id) => write!(f, "wake:{id}"),
        }
    }
}

/// Suspension or completion boundary returned by a virtual CPU carrier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierBoundary {
    Yield,
    SleepUntil(u64),
    Park,
    Exit,
}

/// Terminal outcome recorded for one scheduler decision step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EventOutcome {
    Cpu(CarrierBoundary),
    TimerFired,
    IoCompleted,
    TaskWoken,
}

/// One decision with the ordered set the seed was allowed to choose from.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Decision {
    pub step: usize,
    pub tick: u64,
    pub eligible: Vec<EventKind>,
    pub chosen: EventKind,
    pub outcome: EventOutcome,
}

/// Errors emitted by the unified seeded scheduler and its exact-trace replayer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SchedulerStop {
    Cpu(Stop),
    ConcurrentRunner {
        active: usize,
        participant: EventKind,
    },
    /// A host thread without the baton called the scheduler while `holder` ran.
    ForeignRunner {
        operation: &'static str,
        holder: Option<EventKind>,
    },
    DuplicateEvent(EventKind),
    Deadlock {
        parked_cpus: usize,
    },
    ReplayMismatch {
        step: usize,
        detail: String,
    },
}

impl From<Stop> for SchedulerStop {
    fn from(stop: Stop) -> Self {
        Self::Cpu(stop)
    }
}

/// The host thread holding the baton and the participant it runs, if any.
type Holder = Option<(ThreadId, Option<EventKind>)>;

/// Revoke access on every exit, including a callback error or unwind.
struct Baton<'a>(&'a Mutex<Holder>);

impl Drop for Baton<'_> {
    fn drop(&mut self) {
        if let Ok(mut holder) = self.0.lock() {
            *holder = None;
        }
    }
}

/// Shared single-runner detector. At most one carrier (vCPU or runtime callback)
/// may execute at any moment. The driver hands the baton to one host thread at
/// a time, and every scheduler operation from any other thread trips the probe,
/// whether or not that participant cooperates. The first violation is kept and
/// fails the run even if the intruder discards its own error.
#[derive(Clone, Default)]
pub struct RunnerProbe {
    active: Arc<AtomicUsize>,
    holder: Arc<Mutex<Holder>>,
    violation: Arc<Mutex<Option<SchedulerStop>>>,
}

pub struct RunnerGuard {
    probe: RunnerProbe,
}

impl Drop for RunnerGuard {
    fn drop(&mut self) {
        self.probe.active.fetch_sub(1, Ordering::AcqRel);
    }
}

impl RunnerProbe {
    /// Enter the single-runner critical section for `participant`.
    /// Fails closed if another host carrier is simultaneously active.
    pub fn enter(&self, participant: EventKind) -> Result<RunnerGuard, SchedulerStop> {
        let prev = self.active.fetch_add(1, Ordering::AcqRel);
        if prev != 0 {
            self.active.fetch_sub(1, Ordering::AcqRel);
            return Err(self.record(SchedulerStop::ConcurrentRunner {
                active: prev + 1,
                participant,
            }));
        }
        Ok(RunnerGuard {
            probe: self.clone(),
        })
    }

    /// The first violation seen in this run, if any.
    pub fn violation(&self) -> Option<SchedulerStop> {
        self.violation.lock().ok().and_then(|v| v.clone())
    }

    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::Acquire)
    }

    fn record(&self, stop: SchedulerStop) -> SchedulerStop {
        if let Ok(mut first) = self.violation.lock() {
            first.get_or_insert_with(|| stop.clone());
        }
        stop
    }

    fn hand_to(
        &self,
        thread: ThreadId,
        participant: Option<EventKind>,
    ) -> Result<Baton<'_>, SchedulerStop> {
        *self.holder.lock().map_err(|_| Stop::Disconnected)? = Some((thread, participant));
        Ok(Baton(&self.holder))
    }

    /// Admit a scheduler operation only from the thread holding the baton.
    fn admit(&self, operation: &'static str) -> Result<(), SchedulerStop> {
        let holder = *self.holder.lock().map_err(|_| Stop::Disconnected)?;
        match holder {
            Some((thread, _)) if thread == thread::current().id() => Ok(()),
            _ => Err(self.record(SchedulerStop::ForeignRunner {
                operation,
                holder: holder.and_then(|(_, participant)| participant),
            })),
        }
    }
}

type RuntimeAction = Box<dyn FnOnce(u64, &SchedulerHandle) -> Result<(), SchedulerStop> + Send>;

#[derive(Default)]
struct QueueState {
    pending: BTreeMap<EventKind, u64>,
    actions: BTreeMap<EventKind, RuntimeAction>,
    parked_cpus: BTreeSet<usize>,
    log: Vec<(u64, String)>,
}

/// Thread-safe handle exposed to vCPUs and runtime callbacks (timers, I/O, wakes)
/// to schedule follow-up events on the single shared virtual clock.
#[derive(Clone)]
pub struct SchedulerHandle {
    // Only the driver owns the queue. A pending action may capture a handle.
    state: Weak<Mutex<QueueState>>,
    probe: RunnerProbe,
}

impl SchedulerHandle {
    fn queue(&self, operation: &'static str) -> Result<Arc<Mutex<QueueState>>, SchedulerStop> {
        self.probe.admit(operation)?;
        self.state.upgrade().ok_or(Stop::Disconnected.into())
    }

    pub fn runner_probe(&self) -> RunnerProbe {
        self.probe.clone()
    }

    pub fn schedule_timer(
        &self,
        id: u64,
        due_tick: u64,
        action: impl FnOnce(u64, &Self) -> Result<(), SchedulerStop> + Send + 'static,
    ) -> Result<(), SchedulerStop> {
        self.schedule_event(EventKind::RuntimeTimer(id), due_tick, Box::new(action))
    }

    pub fn schedule_io(
        &self,
        id: u64,
        due_tick: u64,
        action: impl FnOnce(u64, &Self) -> Result<(), SchedulerStop> + Send + 'static,
    ) -> Result<(), SchedulerStop> {
        self.schedule_event(EventKind::IoCompletion(id), due_tick, Box::new(action))
    }

    pub fn schedule_task_wake(
        &self,
        id: u64,
        due_tick: u64,
        action: impl FnOnce(u64, &Self) -> Result<(), SchedulerStop> + Send + 'static,
    ) -> Result<(), SchedulerStop> {
        self.schedule_event(EventKind::TaskWake(id), due_tick, Box::new(action))
    }

    fn schedule_event(
        &self,
        kind: EventKind,
        due_tick: u64,
        action: RuntimeAction,
    ) -> Result<(), SchedulerStop> {
        let state = self.queue("schedule")?;
        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
        if q.pending.contains_key(&kind) {
            return Err(SchedulerStop::DuplicateEvent(kind));
        }
        q.pending.insert(kind, due_tick);
        q.actions.insert(kind, action);
        Ok(())
    }

    /// Wake a parked vCPU so it competes in the unified eligible set at `due_tick`.
    pub fn wake_cpu(&self, cpu_id: usize, due_tick: u64) -> Result<bool, SchedulerStop> {
        let state = self.queue("wake_cpu")?;
        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
        if q.parked_cpus.remove(&cpu_id) {
            q.pending.insert(EventKind::Cpu(cpu_id), due_tick);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Record an ordered observable event at the current virtual tick.
    pub fn note(&self, tick: u64, event: impl Into<String>) -> Result<(), SchedulerStop> {
        let state = self.queue("note")?;
        let message = event.into();
        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
        q.log.push((tick, message));
        Ok(())
    }
}

/// Carrier handle passed to each vCPU running under the unified scheduler.
pub struct UnifiedCpu {
    id: usize,
    tick: u64,
    resume: Receiver<u64>,
    park: SyncSender<Result<CarrierBoundary, SchedulerStop>>,
    handle: SchedulerHandle,
}

impl UnifiedCpu {
    pub fn id(&self) -> usize {
        self.id
    }

    pub fn tick(&self) -> u64 {
        self.tick
    }

    pub fn scheduler(&self) -> &SchedulerHandle {
        &self.handle
    }

    fn suspend(&mut self, why: CarrierBoundary) -> Result<(), SchedulerStop> {
        // A scoped thread can borrow &mut UnifiedCpu, but cannot inherit
        // the carrier's turn or publish a suspension on its behalf.
        self.handle.probe.admit("suspend")?;
        self.park.send(Ok(why)).map_err(|_| Stop::Disconnected)?;
        self.tick = self.resume.recv().map_err(|_| Stop::Disconnected)?;
        Ok(())
    }

    pub fn yield_now(&mut self) -> Result<(), SchedulerStop> {
        self.suspend(CarrierBoundary::Yield)
    }

    pub fn sleep_until(&mut self, due_tick: u64) -> Result<(), SchedulerStop> {
        self.suspend(CarrierBoundary::SleepUntil(due_tick))
    }

    /// Park until another event (e.g. an I/O completion or runtime wake) calls `wake_cpu`.
    pub fn park(&mut self) -> Result<(), SchedulerStop> {
        self.suspend(CarrierBoundary::Park)
    }
}

/// Complete deterministic output of a unified scheduler run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnifiedRun {
    pub decisions: Vec<Decision>,
    pub log: Vec<(u64, String)>,
}

impl UnifiedRun {
    pub fn final_tick(&self) -> Option<u64> {
        self.decisions.last().map(|d| d.tick)
    }

    pub fn format_trace(&self, seed: u64) -> String {
        let mut out = format!(
            "unified-v2 Simulated seed={seed} decisions={}\n",
            self.decisions.len()
        );
        for d in &self.decisions {
            let ready = d
                .eligible
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>();
            out.push_str(&format!(
                "step={} tick={} eligible={} ready={} chosen={} outcome={:?}\n",
                d.step,
                d.tick,
                ready.len(),
                ready.join(","),
                d.chosen,
                d.outcome
            ));
        }
        for (tick, msg) in &self.log {
            out.push_str(&format!("log tick={tick} event={msg}\n"));
        }
        out.push_str(&format!(
            "end steps={} final_tick={}\n",
            self.decisions.len(),
            self.final_tick().unwrap_or(0)
        ));
        out
    }
}

/// Explore one deterministic schedule under `seed`, unifying `cpu_count` vCPUs
/// with any timers, virtual I/O completions, and task wakeups scheduled by `setup`
/// or by participants during execution.
pub fn explore_unified(
    cpu_count: usize,
    mut seed: u64,
    max_steps: usize,
    setup: impl FnOnce(&SchedulerHandle) -> Result<(), SchedulerStop>,
    work: impl Fn(&mut UnifiedCpu) -> Result<(), SchedulerStop> + Sync,
) -> Result<UnifiedRun, SchedulerStop> {
    drive_unified(
        cpu_count,
        setup,
        |step, _tick, eligible| {
            if step >= max_steps {
                return Err(Stop::TurnLimit.into());
            }
            let choice = (draw(&mut seed) % eligible.len() as u64) as usize;
            Ok(eligible[choice])
        },
        None,
        work,
    )
}

/// Replay a previously recorded `expected` decision stream on the exact same
/// workload, failing at the first differing step, tick, eligible set, chosen
/// event, or outcome (including dropped, reordered, or foreign wake events).
pub fn replay_unified(
    cpu_count: usize,
    expected: &[Decision],
    setup: impl FnOnce(&SchedulerHandle) -> Result<(), SchedulerStop>,
    work: impl Fn(&mut UnifiedCpu) -> Result<(), SchedulerStop> + Sync,
) -> Result<UnifiedRun, SchedulerStop> {
    drive_unified(
        cpu_count,
        setup,
        |step, tick, eligible| {
            let Some(rec) = expected.get(step) else {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!("unexpected extra step at tick={tick} eligible={eligible:?}"),
                });
            };
            if rec.step != step {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!("recorded step={} != expected step={step}", rec.step),
                });
            }
            if rec.tick != tick {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!("tick mismatch: recorded={} observed={tick}", rec.tick),
                });
            }
            if rec.eligible != eligible {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!(
                        "eligible set mismatch: recorded={:?} observed={eligible:?}",
                        rec.eligible
                    ),
                });
            }
            if !eligible.contains(&rec.chosen) {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!("chosen event {} not eligible in {:?}", rec.chosen, eligible),
                });
            }
            Ok(rec.chosen)
        },
        Some(expected),
        work,
    )
}

fn drive_unified(
    cpu_count: usize,
    setup: impl FnOnce(&SchedulerHandle) -> Result<(), SchedulerStop>,
    mut choose: impl FnMut(usize, u64, &[EventKind]) -> Result<EventKind, SchedulerStop>,
    expected_replay: Option<&[Decision]>,
    work: impl Fn(&mut UnifiedCpu) -> Result<(), SchedulerStop> + Sync,
) -> Result<UnifiedRun, SchedulerStop> {
    if !(1..=256).contains(&cpu_count) {
        return Err(Stop::InvalidCpu.into());
    }

    let state = Arc::new(Mutex::new(QueueState::default()));
    let probe = RunnerProbe::default();
    let handle = SchedulerHandle {
        state: Arc::downgrade(&state),
        probe: probe.clone(),
    };

    {
        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
        for id in 0..cpu_count {
            q.pending.insert(EventKind::Cpu(id), 0);
        }
    }
    let driver = thread::current().id();
    {
        let _baton = probe.hand_to(driver, None)?;
        setup(&handle)?;
    }
    if let Some(stop) = probe.violation() {
        return Err(stop);
    }

    let decisions = thread::scope(|scope| {
        let mut workers = Vec::with_capacity(cpu_count);
        for id in 0..cpu_count {
            let (start, resume) = sync_channel(0);
            let (park, event) = sync_channel(0);
            let work = &work;
            let cpu_handle = handle.clone();
            let carrier = thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let Ok(tick) = resume.recv() else { return };
                    let mut cpu = UnifiedCpu {
                        id,
                        tick,
                        resume,
                        park,
                        handle: cpu_handle,
                    };
                    let result = work(&mut cpu).map(|()| CarrierBoundary::Exit);
                    let _ = cpu.park.send(result);
                })
                .map_err(|_| SchedulerStop::Cpu(Stop::SpawnFailed))?;
            workers.push((start, event, carrier.thread().id()));
        }

        let mut decisions = Vec::new();
        let mut next_tick = Some(0_u64);

        loop {
            let (earliest, eligible) = {
                let q = state.lock().map_err(|_| Stop::Disconnected)?;
                let Some(&earliest) = q.pending.values().min() else {
                    if !q.parked_cpus.is_empty() {
                        return Err(SchedulerStop::Deadlock {
                            parked_cpus: q.parked_cpus.len(),
                        });
                    }
                    break;
                };
                let tick = u64::max(next_tick.ok_or(Stop::ClockExhausted)?, earliest);
                let eligible: Vec<EventKind> = q
                    .pending
                    .iter()
                    .filter_map(|(&kind, &due)| (due <= tick).then_some(kind))
                    .collect();
                (tick, eligible)
            };
            let tick = earliest;
            let step = decisions.len();
            let chosen = choose(step, tick, &eligible)?;

            if !eligible.contains(&chosen) {
                return Err(Stop::Sleeping.into());
            }

            let outcome = match chosen {
                EventKind::Cpu(id) => {
                    {
                        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
                        q.pending.remove(&EventKind::Cpu(id));
                    }
                    let boundary = {
                        let _guard = probe.enter(chosen)?;
                        let (start, event, carrier) = &workers[id];
                        let _baton = probe.hand_to(*carrier, Some(chosen))?;
                        start.send(tick).map_err(|_| Stop::Disconnected)?;
                        let b = event.recv().map_err(|_| Stop::Disconnected)??;
                        if let Some(stop) = probe.violation() {
                            return Err(stop);
                        }
                        b
                    };
                    let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
                    match boundary {
                        CarrierBoundary::Yield => {
                            q.pending.insert(EventKind::Cpu(id), tick);
                        }
                        CarrierBoundary::SleepUntil(deadline) => {
                            q.pending.insert(EventKind::Cpu(id), deadline);
                        }
                        CarrierBoundary::Park => {
                            q.parked_cpus.insert(id);
                        }
                        CarrierBoundary::Exit => {}
                    }
                    EventOutcome::Cpu(boundary)
                }
                EventKind::RuntimeTimer(_)
                | EventKind::IoCompletion(_)
                | EventKind::TaskWake(_) => {
                    let action = {
                        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
                        q.pending.remove(&chosen);
                        q.actions.remove(&chosen).ok_or(Stop::Disconnected)?
                    };
                    let _guard = probe.enter(chosen)?;
                    let _baton = probe.hand_to(driver, Some(chosen))?;
                    action(tick, &handle)?;
                    if let Some(stop) = probe.violation() {
                        return Err(stop);
                    }
                    match chosen {
                        EventKind::RuntimeTimer(_) => EventOutcome::TimerFired,
                        EventKind::IoCompletion(_) => EventOutcome::IoCompleted,
                        EventKind::TaskWake(_) => EventOutcome::TaskWoken,
                        EventKind::Cpu(_) => unreachable!(),
                    }
                }
            };

            let decision = Decision {
                step,
                tick,
                eligible,
                chosen,
                outcome,
            };
            if let Some(exp_slice) = expected_replay
                && let Some(exp) = exp_slice.get(step)
                && exp != &decision
            {
                return Err(SchedulerStop::ReplayMismatch {
                    step,
                    detail: format!("decision mismatch: recorded={exp:?} observed={decision:?}"),
                });
            }
            decisions.push(decision);
            next_tick = tick.checked_add(1);
        }

        if let Some(exp_slice) = expected_replay
            && decisions.len() != exp_slice.len()
        {
            return Err(SchedulerStop::ReplayMismatch {
                step: decisions.len(),
                detail: format!(
                    "truncated replay: observed {} steps, expected {}",
                    decisions.len(),
                    exp_slice.len()
                ),
            });
        }

        Ok(decisions)
    })?;
    if let Some(stop) = probe.violation() {
        return Err(stop);
    }

    let log = state.lock().map_err(|_| Stop::Disconnected)?.log.clone();
    Ok(UnifiedRun { decisions, log })
}
