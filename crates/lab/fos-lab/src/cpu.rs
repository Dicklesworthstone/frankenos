//! Only the CPU selected by the script can run a model callback. Workers park
//! inside their current call stack. There is no host-time scheduling decision.
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::thread;

pub mod locking;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boundary {
    Yield,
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
    Lock(locking::Violation),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Interrupt {
    Irq(u8),
    Nmi,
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

    pub fn sleep_until(&mut self, tick: u64) -> Result<(), Stop> {
        self.check_wait(locking::Wait::Sleep)?;
        self.suspend(Boundary::SleepUntil(tick))
    }

    pub fn mask(&mut self, masked: bool) {
        self.masked = masked;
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
        self.active = Some(request);
        let result = handler(self).and_then(|()| self.check_return());
        (self.active, self.masked) = saved;
        self.depth -= 1;
        result.map(|()| true)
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

/// Explore a bounded execution. The result is a replay script, including each
/// observed suspension reason. No time passes while picking the next CPU.
pub fn explore(
    count: usize,
    mut seed: u64,
    max_turns: usize,
    work: impl Fn(&mut Cpu) -> Result<(), Stop> + Sync,
) -> Result<Vec<Turn>, Stop> {
    drive(
        count,
        |i, tick, ready| {
            if i >= max_turns {
                return Err(Stop::TurnLimit);
            }
            let mut eligible = ready
                .iter()
                .enumerate()
                .filter_map(|(id, due)| due.is_some_and(|when| when <= tick).then_some(id));
            let n = eligible.clone().count();
            // drive advanced to at least the earliest pending deadline.
            let choice = (draw(&mut seed) % n as u64) as usize;
            eligible.nth(choice).ok_or(Stop::Sleeping)
        },
        work,
    )
}

fn drive(
    count: usize,
    mut choose: impl FnMut(usize, u64, &[Option<u64>]) -> Result<usize, Stop>,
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
                    };
                    let result = work(&mut cpu)
                        .and_then(|()| cpu.check_return())
                        .map(|()| Boundary::Exit);
                    // An invalid schedule drops the receiving end and releases every waiter.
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
            let id = choose(trace.len(), tick, &ready)?;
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
            ready[id] = match boundary {
                Boundary::Yield => Some(tick),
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
