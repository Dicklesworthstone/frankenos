//! Only the CPU selected by the script can run a model callback. Workers park
//! inside their current call stack. There is no host-time scheduling decision.
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;

pub mod abandon;
pub mod chooser;
pub mod dpor;
pub mod locking;
pub mod mmu;
pub mod scheduler;

pub use chooser::{
    Chooser, ChooserError, MAX_CLAIMED_DEPTH, PctCampaignReport, Priority, ScheduleMode,
    depth_probability_bound, estimate_k_from_trials, required_pct_runs, run_planted_depth2_probe,
    run_planted_holdback_probe,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    Yield,
    SpinYield,
    SleepUntil(u64),
    Exit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Turn {
    pub cpu: usize,
    pub tick: u64,
    pub boundary: Boundary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    InvalidCpu,
    AlreadyExited,
    Sleeping,
    Incomplete,
    Disconnected,
    SpawnFailed,
    NestingLimit,
    TurnLimit,
    ClockExhausted,
    InvalidScheduleMode,
    Lock(locking::Violation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupt {
    Irq(u8),
    Nmi,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IrqFrameRecord {
    pub depth: u8,
    pub request: Interrupt,
    pub interrupted: Option<Interrupt>,
    pub saved_masked: bool,
    pub held_guards: usize,
}

pub struct Cpu {
    id: usize,
    tick: u64,
    resume: Receiver<u64>,
    park: SyncSender<Result<Boundary, Stop>>,
    masked: bool,
    active: Option<Interrupt>,
    depth: u8,
    holds: Vec<locking::Hold>,
    deferred: Vec<u8>,
    irq_trace: Vec<IrqFrameRecord>,
}

impl Cpu {
    pub fn id(&self) -> usize {
        self.id
    }
    pub fn tick(&self) -> u64 {
        self.tick
    }

    fn suspend(&mut self, why: Boundary) -> Result<(), Stop> {
        self.park.send(Ok(why)).map_err(|_| Stop::Disconnected)?;
        self.tick = self.resume.recv().map_err(|_| Stop::Disconnected)?;
        Ok(())
    }

    pub fn yield_now(&mut self) -> Result<(), Stop> {
        self.suspend(Boundary::Yield)
    }

    /// Declared spin-wait suspension point (`fos-gmu0o.18`).
    /// Under PCT mode, lowers this CPU's priority below non-spinning peers so
    /// a held-back participant can make progress.
    pub fn spin_yield(&mut self) -> Result<(), Stop> {
        self.suspend(Boundary::SpinYield)
    }

    pub fn sleep_until(&mut self, tick: u64) -> Result<(), Stop> {
        self.check_wait(locking::Wait::Sleep)?;
        self.suspend(Boundary::SleepUntil(tick))
    }

    pub fn mask(&mut self, masked: bool) {
        self.masked = masked;
    }

    pub fn is_masked(&self) -> bool {
        self.irq_masked()
    }

    pub fn active_interrupt(&self) -> Option<Interrupt> {
        self.active
    }

    pub fn irq_trace(&self) -> &[IrqFrameRecord] {
        &self.irq_trace
    }

    pub fn deferred_irqs(&self) -> &[u8] {
        &self.deferred
    }

    /// A deferred request stays with its injector. No handler runs on a peer CPU.
    pub fn inject(
        &mut self,
        request: Interrupt,
        handler: impl FnOnce(&mut Self) -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        use Interrupt::*;
        let eligible = match (request, self.active) {
            (_, Some(Nmi)) => false,
            (Nmi, _) => true,
            (Irq(_), None) => !self.irq_masked(),
            (Irq(new), Some(Irq(current))) => !self.irq_masked() && new > current,
        };
        if !eligible {
            return Ok(false);
        }
        if self.depth == 8 {
            return Err(Stop::NestingLimit);
        }
        let saved = (self.active, self.masked);
        self.depth += 1;
        self.irq_trace.push(IrqFrameRecord {
            depth: self.depth,
            request,
            interrupted: self.active,
            saved_masked: self.is_masked(),
            held_guards: self.holds.len(),
        });
        self.active = Some(request);
        let result = handler(self).and_then(|()| self.check_return());
        (self.active, self.masked) = saved;
        self.depth -= 1;
        result.map(|()| true)
    }

    /// Post an interrupt at a yield or masked site: delivers synchronously if
    /// eligible right now, otherwise retains ordinary IRQs in the deferred queue
    /// for delivery once unmasking / priority drop makes them eligible (`fos-d1q`).
    pub fn post_irq(
        &mut self,
        request: Interrupt,
        handler: impl FnOnce(&mut Self) -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        if self.inject(request, handler)? {
            return Ok(true);
        }
        if let Interrupt::Irq(prio) = request {
            self.deferred.push(prio);
        }
        Ok(false)
    }

    /// Deliver all currently eligible deferred IRQs in highest-priority order
    /// synchronously on this vCPU stack (`fos-d1q`). Eligibility is `inject`'s
    /// own rule; if the highest deferred priority is not eligible, none is.
    pub fn drain_deferred(
        &mut self,
        mut handler: impl FnMut(&mut Self, u8) -> Result<(), Stop>,
    ) -> Result<usize, Stop> {
        let mut delivered = 0;
        while let Some(idx) = (0..self.deferred.len()).max_by_key(|&i| self.deferred[i]) {
            let prio = self.deferred[idx];
            if !self.inject(Interrupt::Irq(prio), |cpu| {
                // Consume only on entry. Even a nesting-limit refusal leaves
                // the queue intact, and a nested drain cannot redeliver it.
                cpu.deferred.remove(idx);
                handler(cpu, prio)
            })? {
                break;
            }
            delivered += 1;
        }
        Ok(delivered)
    }

    /// Interrupt-enabled yield site (`fos-d1q`): synchronously nests `pending`
    /// on the current vCPU if eligible (or defers it if masked), then yields.
    pub fn yield_with_irq(
        &mut self,
        pending: Option<Interrupt>,
        handler: impl FnOnce(&mut Self) -> Result<(), Stop>,
    ) -> Result<bool, Stop> {
        let ran = if let Some(irq) = pending {
            self.post_irq(irq, handler)?
        } else {
            false
        };
        self.yield_now()?;
        Ok(ran)
    }
}

/// Replay a finite cooperative schedule. The completion channel is private to
/// each worker so losing one worker cannot leave another sender keeping it alive.
pub fn run(
    count: usize,
    schedule: &[usize],
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<Vec<Turn>, Stop> {
    if schedule.iter().any(|&id| id >= count) {
        return Err(Stop::InvalidCpu);
    }
    let turns = drive(
        count,
        |i, _, _| schedule.get(i).copied().ok_or(Stop::Incomplete),
        work,
    )?;
    if turns.len() != schedule.len() {
        return Err(Stop::AlreadyExited);
    }
    Ok(turns)
}

/// Deterministic result of [`explore_with_mode`], carrying mode, seed,
/// participant count `n`, turns, and whether step count exceeded `K`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExploreRun {
    pub mode: ScheduleMode,
    pub seed: u64,
    pub participants: usize,
    pub turns: Vec<Turn>,
    pub exceeded_max_steps: bool,
}

impl ExploreRun {
    /// Redacted replay command naming both mode and seed.
    pub fn replay_cmd(&self) -> String {
        format!("fos-lab cpu {}", self.mode.replay_args(self.seed))
    }
}

/// Explore a bounded execution using the shared [`Chooser`] in `mode`.
pub fn explore_with_mode(
    count: usize,
    mode: ScheduleMode,
    seed: u64,
    max_turns: usize,
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<ExploreRun, Stop> {
    if !(1..=256).contains(&count) {
        return Err(Stop::InvalidCpu);
    }
    let mut chooser = Chooser::<usize>::new(mode, seed).map_err(|_| Stop::InvalidScheduleMode)?;
    chooser.register_all(0..count);
    let mut eligible = Vec::with_capacity(count);
    let turns = drive_with_state(
        count,
        &mut chooser,
        |ch, i, tick, ready| {
            if i >= max_turns {
                return Err(Stop::TurnLimit);
            }
            eligible.clear();
            for (id, due) in ready.iter().enumerate() {
                if due.is_some_and(|when| when <= tick) {
                    eligible.push(id);
                }
            }
            ch.choose(&eligible).ok_or(Stop::Sleeping)
        },
        |ch, id, boundary| {
            ch.finish_step(id, boundary == Boundary::SpinYield);
        },
        work,
    )?;
    Ok(ExploreRun {
        mode,
        seed,
        participants: chooser.participants_seen(),
        turns,
        exceeded_max_steps: chooser.exceeded_bound(),
    })
}

/// Explore a bounded execution in legacy [`ScheduleMode::Uniform`].
/// Every seed replays byte for byte through the shared [`Chooser`].
pub fn explore(
    count: usize,
    seed: u64,
    max_turns: usize,
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<Vec<Turn>, Stop> {
    explore_with_mode(count, ScheduleMode::Uniform, seed, max_turns, work).map(|run| run.turns)
}

fn drive(
    count: usize,
    mut choose: impl FnMut(usize, u64, &[Option<u64>]) -> Result<usize, Stop>,
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<Vec<Turn>, Stop> {
    let mut unit = ();
    drive_with_state(
        count,
        &mut unit,
        |(), step, tick, ready| choose(step, tick, ready),
        |(), _, _| {},
        work,
    )
}

fn drive_with_state<S>(
    count: usize,
    state: &mut S,
    mut choose: impl FnMut(&mut S, usize, u64, &[Option<u64>]) -> Result<usize, Stop>,
    mut on_turn: impl FnMut(&mut S, usize, Boundary),
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<Vec<Turn>, Stop> {
    if !(1..=256).contains(&count) {
        return Err(Stop::InvalidCpu);
    }
    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(count);
        for id in 0..count {
            let (start, resume) = sync_channel(0);
            let (park, event) = sync_channel(0);
            let work = &work;
            thread::Builder::new()
                .spawn_scoped(scope, move || {
                    let Ok(tick) = resume.recv() else { return };
                    let mut cpu = Cpu {
                        id,
                        tick,
                        resume,
                        park,
                        masked: false,
                        active: None,
                        depth: 0,
                        holds: Vec::new(),
                        deferred: Vec::new(),
                        irq_trace: Vec::new(),
                    };
                    let result = work(&mut cpu)
                        .and_then(|()| cpu.check_return())
                        .map(|()| Boundary::Exit);
                    // An invalid schedule drops the receiving end and releases every waiter.
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "invalid schedule already dropped the coordinator receiver; worker thread exits cleanly"
                    )]
                    let _ = cpu.park.send(result);
                })
                .map_err(|_| Stop::SpawnFailed)?;
            workers.push((start, event));
        }
        let mut ready = vec![Some(0); count];
        let mut trace = Vec::new();
        let mut next_tick = Some(0);
        while let Some(&earliest) = ready.iter().flatten().min() {
            let tick = u64::max(next_tick.ok_or(Stop::ClockExhausted)?, earliest);
            let id = choose(state, trace.len(), tick, &ready)?;
            let due = ready[id].ok_or(Stop::AlreadyExited)?;
            if due > tick {
                return Err(Stop::Sleeping);
            }
            let (start, event) = &workers[id];
            start.send(tick).map_err(|_| Stop::Disconnected)?;
            let boundary = event.recv().map_err(|_| Stop::Disconnected)??;
            trace.push(Turn {
                cpu: id,
                tick,
                boundary,
            });
            on_turn(state, id, boundary);
            ready[id] = match boundary {
                Boundary::Yield | Boundary::SpinYield => Some(tick),
                Boundary::SleepUntil(deadline) => Some(deadline),
                Boundary::Exit => None,
            };
            next_tick = tick.checked_add(1);
        }
        Ok(trace)
    })
}

// SplitMix64 for schedules only. Wrapping arithmetic is part of the generator.
pub(crate) fn draw(seed: &mut u64) -> u64 {
    *seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let mut z = *seed;
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^ (z >> 31)
}

/// Place the publisher's single turn among the two ordered waiter turns.
pub fn pair_schedule(mut seed: u64) -> [usize; 3] {
    let mut order = [0; 3];
    order[(draw(&mut seed) % 3) as usize] = 1;
    order
}

/// Fixed LAB.02 regression corpus. All schedules use at most four CPUs.
pub fn campaign(tree: &str) -> Result<fos_seam::Evidence<crate::Simulated, String>, String> {
    corpus(tree, None).map(crate::simulated)
}

pub fn replay(record: &str, tree: &str) -> Result<(), String> {
    corpus(tree, Some(record)).map(drop)
}

struct CpuTrace<'a> {
    input: Option<std::str::SplitInclusive<'a, char>>,
    output: String,
    line: usize,
    cases: usize,
    turns: usize,
}

impl CpuTrace<'_> {
    fn emit(&mut self, mut expected: String) -> Result<(), String> {
        self.line += 1;
        expected.push('\n');
        if let Some(input) = &mut self.input {
            if input.next() != Some(expected.as_str()) {
                return Err(format!("cpu replay diverged at line {}", self.line));
            }
        } else {
            self.output.push_str(&expected);
        }
        Ok(())
    }

    fn run(
        &mut self,
        case: &str,
        count: usize,
        order: &[usize],
        work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
    ) -> Result<Vec<Turn>, String> {
        let digits: String = order
            .iter()
            .map(|id| char::from(b'0' + *id as u8))
            .collect();
        let prefix = format!("case={case} schedule=");
        // Validate the entire recorded schedule against its seed before dispatch.
        let schedule = if let Some(input) = &mut self.input {
            self.line += 1;
            let choices = input
                .next()
                .and_then(|s| s.strip_prefix(&prefix))
                .and_then(|s| s.strip_suffix('\n'))
                .ok_or_else(|| format!("cpu replay diverged at line {}", self.line))?;
            if choices != digits {
                let step = choices
                    .bytes()
                    .zip(digits.bytes())
                    .take_while(|(a, b)| a == b)
                    .count();
                return Err(format!(
                    "cpu replay diverged at line {} decision {step}",
                    self.line
                ));
            }
            choices.bytes().map(|b| usize::from(b - b'0')).collect()
        } else {
            self.emit(prefix + &digits)?;
            order.to_vec()
        };
        let mut masks = Vec::new();
        let turns = drive(
            count,
            |step, tick, ready| {
                let mut mask = 0_u8;
                for (id, due) in ready.iter().enumerate() {
                    if due.is_some_and(|t| t <= tick) {
                        mask |= 1 << id;
                    }
                }
                masks.push(mask);
                schedule.get(step).copied().ok_or(Stop::Incomplete)
            },
            work,
        )
        .map_err(|err| format!("{case} turn {}: {err:?}", masks.len().saturating_sub(1)))?;
        if turns.len() != schedule.len() {
            return Err(format!("{case} exited after {} turns", turns.len()));
        }
        self.cases += 1;
        self.turns += turns.len();
        for (step, (turn, ready)) in turns.iter().zip(masks).enumerate() {
            let Turn {
                cpu,
                tick,
                boundary,
            } = turn;
            self.emit(format!(
                "step={step} tick={tick} ready={ready:x} cpu={cpu} {boundary:?}"
            ))?;
        }
        Ok(turns)
    }
}

fn corpus(tree: &str, record: Option<&str>) -> Result<String, String> {
    use std::sync::Mutex;

    #[derive(Default)]
    struct WaitQueue {
        ready: bool,
        parked_at: Option<u64>,
    }

    crate::validate_tree(tree)?;
    let mut trace = CpuTrace {
        input: record.map(|r| r.split_inclusive('\n')),
        output: String::new(),
        line: 0,
        cases: 0,
        turns: 0,
    };
    trace.emit(format!("cpu-v1 Simulated tree={tree}"))?;
    let mut losses = 0;
    for seed in 0..64 {
        let order = pair_schedule(seed);
        for broken in [true, false] {
            let queue = Mutex::new(WaitQueue::default());
            let label = if broken { "lost-wake" } else { "recheck" };
            trace.run(&format!("{label} seed={seed}"), 2, &order, |cpu| {
                let lock = || queue.lock().map_err(|_| Stop::Disconnected);
                if cpu.id() == 0 {
                    // Preserve the stale observation across the real stack
                    // suspension. Never carry the queue guard across it.
                    let observed = lock()?.ready;
                    cpu.yield_now()?;
                    let mut q = lock()?;
                    if !observed && (broken || !q.ready) {
                        q.parked_at = Some(cpu.tick());
                    }
                } else {
                    let mut q = lock()?;
                    q.ready = true;
                    q.parked_at = None;
                }
                Ok(())
            })?;
            let q = queue.into_inner().map_err(|_| "poisoned wait queue")?;
            let expected = (broken && order == [0, 1, 0]).then_some(2);
            if !q.ready || q.parked_at != expected {
                return Err(format!(
                    "{label} seed={seed} order={order:?} published={} expected={expected:?} parked={:?}",
                    q.ready, q.parked_at
                ));
            }
            let outcome = if let Some(at) = q.parked_at {
                losses += 1;
                format!("lost-wake@{at}")
            } else {
                "awake".to_owned()
            };
            trace.emit(format!("end published={} waiter={outcome}", q.ready))?;
        }
    }
    trace.run("timers", 2, &[0, 1, 1, 0], |cpu| {
        cpu.sleep_until([90, 50][cpu.id()])
    })?;
    for seed in 0..16 {
        let work = |cpu: &mut Cpu| {
            cpu.yield_now()?;
            cpu.sleep_until(50 + cpu.id() as u64)
        };
        let turns = explore(4, seed, 12, work).map_err(|e| format!("four seed={seed}: {e:?}"))?;
        let order: Vec<_> = turns.iter().map(|turn| turn.cpu).collect();
        let replayed = trace.run(&format!("four seed={seed}"), 4, &order, work)?;
        if let Some(step) = turns.iter().zip(replayed).position(|(a, b)| *a != b) {
            return Err(format!("four seed={seed} changed at step {step}"));
        }
    }
    if (trace.cases, trace.turns, losses) != (145, 580, 22) {
        return Err("incomplete CPU corpus or missing seeded failures".into());
    }
    trace.emit(format!(
        "end cases={} turns={} lost={losses}",
        trace.cases, trace.turns
    ))?;
    if trace.input.is_some_and(|mut lines| lines.next().is_some()) {
        return Err(format!("cpu replay diverged at line {}", trace.line + 1));
    }
    Ok(trace.output)
}
