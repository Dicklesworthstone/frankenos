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

// A seam ticket can borrow its request, file and backend. Keep those callbacks
// on the driver stack, out of the Send queue shared with the CPU carriers.
type DriverAction<'a> = Box<dyn FnOnce(u64, &SchedulerHandle) -> Result<(), SchedulerStop> + 'a>;

struct IoTurn<'a> {
    id: u64,
    due_tick: u64,
    complete: DriverAction<'a>,
}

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

fn choice_prefix(step: usize, tick: u64, eligible: &[EventKind], chosen: EventKind) -> String {
    let ready = eligible.iter().map(ToString::to_string).collect::<Vec<_>>();
    format!(
        "step={step} tick={tick} eligible={} ready={} chosen={chosen} outcome=",
        ready.len(),
        ready.join(","),
    )
}

impl Decision {
    fn trace_line(&self) -> String {
        let prefix = choice_prefix(self.step, self.tick, &self.eligible, self.chosen);
        format!("{prefix}{:?}", self.outcome)
    }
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
            out.push_str(&d.trace_line());
            out.push('\n');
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
        [],
        setup,
        |history, _tick, eligible| {
            if history.len() >= max_steps {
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
        [],
        setup,
        |history, tick, eligible| {
            let step = history.len();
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

fn drive_unified<'a>(
    cpu_count: usize,
    io: impl IntoIterator<Item = IoTurn<'a>>,
    setup: impl FnOnce(&SchedulerHandle) -> Result<(), SchedulerStop>,
    mut choose: impl FnMut(&[Decision], u64, &[EventKind]) -> Result<EventKind, SchedulerStop>,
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

    let mut borrowed = BTreeMap::new();
    {
        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
        for id in 0..cpu_count {
            q.pending.insert(EventKind::Cpu(id), 0);
        }
        for turn in io {
            let kind = EventKind::IoCompletion(turn.id);
            if q.pending.insert(kind, turn.due_tick).is_some() {
                return Err(SchedulerStop::DuplicateEvent(kind));
            }
            borrowed.insert(kind, turn.complete);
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
            let chosen = choose(&decisions, tick, &eligible)?;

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
                    let action: DriverAction<'_> = {
                        let mut q = state.lock().map_err(|_| Stop::Disconnected)?;
                        q.pending.remove(&chosen);
                        match borrowed.remove(&chosen) {
                            Some(local) => local,
                            None => q.actions.remove(&chosen).ok_or(Stop::Disconnected)?,
                        }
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

/// Run the tied cancellation, storage and task-wake cases in fresh worlds.
pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    io_corpus(tree, None).map(crate::simulated)
}

/// Check each recorded choice against the seed before dispatching it.
pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    io_corpus(tree, Some(record)).map(drop)
}

const DUE: u64 = 50;

struct IoCase {
    order: Vec<EventKind>,
    cancelled: bool,
    reparked: bool,
}

// The root owes one teardown unit even when the driver owes nothing. A
// cancelled turn still needs a receipt, but must not spend the write budget.
fn check_ticket(
    trace: &mut super::CpuTrace<'_>,
    state: &fos_reference::State,
    decision: fos_reference::Decision,
    transfers: u64,
) -> Result<(), String> {
    use fos_reference::{Holder, ObligationKind, Payer, ROOT, Reservation};

    let expected = Reservation {
        owner: ROOT,
        holder: Holder::Scheduler(Payer::Member(ROOT)),
        kind: ObligationKind::ServiceTurn,
        amount: 0,
        decision,
    };
    let protected = if decision == fos_reference::Decision::Reserved {
        2
    } else {
        1
    };
    let account = &state.accounts[ROOT];
    if state.tickets != [expected]
        || account.cpu_protected != Some(protected)
        || account.cpu_free != 2 - protected
        || account.cpu_spent != 0
        || account.traffic_spent != crate::traffic(transfers, transfers, 0, 0)
        || account.traffic_free != crate::traffic(3 - transfers, 3 - transfers, 0, 0)
    {
        return Err(format!(
            "expected ticket 0 {decision:?}, {transfers} transfers, observed {state:?}"
        ));
    }
    trace.emit(format!(
        "ticket=0 decision={decision:?} protected={protected} bytes={} ops={}",
        account.traffic_spent.io_bytes, account.traffic_spent.io_ops
    ))
}

fn io_case(seed: u64, trace: &mut super::CpuTrace<'_>) -> Result<IoCase, String> {
    use crate::services::{File, LabTurn, Payer, Services};
    use fos_reference::{
        Budget,
        Decision::{Reserved, Retired},
        Model, ROOT,
    };
    use fos_seam::{Clock, Failure, Pending, Request, Storage, Submit};
    use std::cell::Cell;
    use std::sync::OnceLock;

    trace.emit(format!("case seed={seed}"))?;
    let file = File::default();
    let mut model = Model::with_funded_close(Budget {
        cpu: 2,
        traffic: crate::traffic(3, 3, 0, 0),
        ..Budget::cost(0)
    })
    .map_err(|reason| format!("unfunded root: {reason:?}"))?;
    let mut service = Services::metered(seed, &mut model, Payer::Member(ROOT));
    let request = Arc::new(Request::new(1));
    if service.write_at(&request, &file, 0, b"A").value() != &Ok(1) {
        return Err("initial write failed".into());
    }
    let called_at = Cell::new(None);
    let job = LabTurn.submit(&mut service, &request, |s, cx| {
        called_at.set(Some(*s.now().value()));
        s.write_at(cx, &file, 0, b"B")
    });
    let mut pending = job
        .try_complete()
        .err()
        .ok_or("write completed before dispatch")?;
    let id = pending.ticket_id().ok_or("missing service ticket")?;
    let io_id = u64::try_from(id).map_err(|_| "ticket outside event ID range")?;
    let queued = pending.pending_state().ok_or("missing queue state")?;
    check_ticket(trace, &queued, Reserved, 1)?;
    let completion = OnceLock::new();
    let slot = &completion;
    let io = IoTurn {
        id: io_id,
        due_tick: DUE,
        complete: Box::new(move |tick, h| {
            pending.advance_to(tick).map_err(|_| Stop::Incomplete)?;
            pending.run();
            let result = pending.try_complete().map_err(|_| Stop::Incomplete)?;
            slot.set(result).map_err(|_| Stop::Incomplete)?;
            let woke = h.wake_cpu(0, tick)?;
            h.note(tick, format!("io woke={woke}"))
        }),
    };

    let cancel = Arc::clone(&request);
    let mut rng = seed;
    let run = drive_unified(
        1,
        [io],
        |h| {
            h.schedule_timer(1, DUE, move |tick, h| {
                cancel.cancel();
                h.note(tick, "cancel")
            })?;
            h.schedule_task_wake(1, DUE, |tick, h| {
                let woke = h.wake_cpu(0, tick)?;
                h.note(tick, format!("task woke={woke}"))
            })
        },
        |history, tick, eligible| {
            // Finish checking the previous boundary before looking ahead at
            // the next choice. A second edit must not mask the first one.
            if let Some(previous) = history.last() {
                trace.emit(previous.trace_line()).map_err(|detail| {
                    SchedulerStop::ReplayMismatch {
                        step: previous.step,
                        detail,
                    }
                })?;
            }
            let step = history.len();
            if step >= 6 {
                return Err(Stop::TurnLimit.into());
            }
            let chosen = eligible[(draw(&mut rng) % eligible.len() as u64) as usize];
            if let Some(mut lines) = trace.input.clone() {
                let prefix = choice_prefix(step, tick, eligible, chosen);
                if !lines.next().is_some_and(|line| line.starts_with(&prefix)) {
                    return Err(SchedulerStop::ReplayMismatch {
                        step,
                        detail: format!("line {} decision {step}", trace.line + 1),
                    });
                }
            }
            Ok(chosen)
        },
        None,
        |cpu| {
            loop {
                if let Some(done) = slot.get() {
                    return cpu
                        .scheduler()
                        .note(cpu.tick(), format!("collected {:?}", done.value()));
                }
                cpu.scheduler().note(cpu.tick(), "pending")?;
                cpu.park()?;
            }
        },
    )
    .map_err(|e| format!("unified seed={seed}: {e:?}"))?;

    trace.emit(run.decisions.last().ok_or("no decisions")?.trace_line())?;
    for (tick, event) in &run.log {
        trace.emit(format!("log tick={tick} event={event}"))?;
    }
    // Derive the expected effect from dispatch order, independently of
    // the request flag (which is always cancelled by the end of the run).
    let order: Vec<_> = run
        .decisions
        .iter()
        .map(|d| d.chosen)
        .filter(|kind| !matches!(kind, EventKind::Cpu(_)))
        .collect();
    let parks = run
        .decisions
        .iter()
        .filter(|d| d.outcome == EventOutcome::Cpu(CarrierBoundary::Park))
        .count();
    let tied = [
        EventKind::RuntimeTimer(1),
        EventKind::IoCompletion(io_id),
        EventKind::TaskWake(1),
    ];
    if !run
        .decisions
        .get(1)
        .is_some_and(|d| d.tick == DUE && d.eligible == tied)
        || order.len() != tied.len()
        || !(1..=2).contains(&parks)
    {
        return Err(format!(
            "seed={seed} invalid timer/I/O/wake race: {:?}",
            run.decisions
        ));
    }
    let position = |kind| {
        run.decisions
            .iter()
            .find(|d| d.chosen == kind)
            .map(|d| d.tick)
            .ok_or_else(|| format!("seed={seed} missing {kind}"))
    };
    let io_tick = position(EventKind::IoCompletion(io_id))?;
    let cancelled = position(EventKind::RuntimeTimer(1))? < io_tick;
    position(EventKind::TaskWake(1))?;
    let result = completion.get().ok_or("missing completion")?.value();
    let clock = *service.now().value();
    let mut byte = [0];
    let read = service.read_at(&Request::new(1), &file, 0, &mut byte);
    drop(service);
    check_ticket(trace, model.state(), Retired, if cancelled { 2 } else { 3 })?;
    let (expected, contents) = if cancelled {
        (Err(Failure::Cancelled), b'A')
    } else {
        (Ok(1), b'B')
    };
    if clock != io_tick
        || result != &expected
        || called_at.get() != (!cancelled).then_some(io_tick)
        || read.value() != &Ok(1)
        || byte != [contents]
    {
        return Err(format!(
            "unified seed={seed} io_tick={io_tick} clock={clock} expected={expected:?}/{contents} observed={result:?}/{byte:?} callback={:?}",
            called_at.get()
        ));
    }
    let outcome = match result {
        Ok(n) => format!("Written({n})"),
        Err(reason) => format!("{reason:?}"),
    };
    trace.emit(format!("result={outcome} byte={}", byte[0]))?;
    trace.cases += 1;
    trace.turns += run.decisions.len();
    Ok(IoCase {
        order,
        cancelled,
        reparked: parks == 2,
    })
}

fn io_corpus(tree: &str, record: Option<&str>) -> Result<String, String> {
    crate::validate_tree(tree)?;
    let mut trace = super::CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!("unified-io-v1 Simulated tree={tree}"))?;
    let mut orders = BTreeSet::new();
    let mut cancelled = 0;
    let mut reparks = 0;
    for seed in 0..32 {
        let case = io_case(seed, &mut trace)?;
        orders.insert(case.order);
        cancelled += usize::from(case.cancelled);
        reparks += usize::from(case.reparked);
    }
    let written = trace.cases - cancelled;
    if orders.len() != 6 || cancelled == 0 || written == 0 || reparks == 0 {
        return Err("incomplete unified scheduling coverage".into());
    }
    trace.emit(format!(
        "end cases={} turns={} orders={} cancelled={cancelled} written={written} reparks={reparks}",
        trace.cases,
        trace.turns,
        orders.len()
    ))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!(
            "unified replay diverged at line {}",
            trace.line + 1
        ));
    }
    Ok(trace.output)
}
