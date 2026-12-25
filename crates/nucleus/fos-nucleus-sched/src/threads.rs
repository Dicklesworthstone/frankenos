//! What a CPU does with [`SchedCore`] (`fos-gmu0o.3.2`, `docs/spec/smp.md`,
//! "Kernel threads"). The kernel and the lab run this same code.
//!
//! A call decides and answers where the CPU goes. It does not go there itself:
//! after a switch the thread may be on another CPU, so nothing here goes on
//! behind one. The caller has interrupts masked from before the call until it
//! has switched, and calls [`KernelThreads::arrived`] on the new stack.
//!
//! A slice of cleanup runs in the idle thread of a CPU (`fos-gmu0o.3.11`). So the
//! CPU can be there although the scheduler has a thread on it.

use core::mem;

use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex, IrqSpinMutexGuard};
use fos_nucleus_collections::FallibleVec;

use crate::finalizers::{FinalizerRun, FinalizerTicket, FinalizerWork};
use crate::shared::{At, CpuPort, CpuSet, SchedCore};
use crate::timer::TimerError;
use crate::{
    CpuId, DEFAULT_TIMESLICE_NS, DispatchAction, SchedError, ThreadId, ThreadRecord, ThreadSpec,
    TickOutcome,
};

/// The lock of a CPU's own part has this id plus the number of the CPU.
pub const PORT_LOCK_BASE: u64 = 0x4E55_4330_3315_0000;

/// What the loop needs of the CPU that it runs on.
pub trait Machine {
    type Mask: IrqMask;

    /// This CPU, its interrupt mask and the lab's hook.
    fn at(&self) -> At<'_, Self::Mask>;
    fn now_ns(&self) -> u64;
    /// What a dispatch may allocate.
    fn budget(&self) -> AllocBudget;
    /// Make this CPU look. If it is the caller's own, it looks as soon as its
    /// interrupts are on.
    fn interrupt(&self, cpu: CpuId);
    /// Look at this time, or at once if it is over. This replaces the time
    /// before it, and `None` takes it away.
    fn look_at(&self, deadline_ns: Option<u64>);
    /// This is what a dispatch has decided.
    fn told(&self, outcome: &TickOutcome);
    /// A thread has ended. Nobody uses its stack or its number any more.
    fn gone(&self, thread: ThreadRecord);
}

/// Where the CPU goes after a call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use = "the scheduler counts on the CPU going there"]
pub enum Turn {
    /// It stays on the stack that it is on.
    Stay,
    Thread(ThreadId),
    /// To the thread in which this CPU waits for work and cleans.
    Idle,
}

/// Whether the scheduler has a CPU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Out,
    /// It leaves its boot stack for its idle thread.
    Coming,
    In,
    /// It goes back to its boot stack.
    Leaving,
}

/// What a CPU keeps between its calls.
struct Own {
    port: CpuPort,
    stage: Stage,
    /// The last call has sent it to another stack, and it has not arrived yet.
    on_its_way: bool,
    /// It is in its idle thread, or on its way there.
    idles: bool,
    /// The slice of cleanup that its idle thread runs.
    slice: Option<FinalizerRun>,
    /// It ended here, and the CPU has not left its stack yet.
    ended: Option<ThreadId>,
}

impl Own {
    /// Where the CPU has to be now: with its thread, unless it has none or cleans.
    fn turn(&mut self) -> Turn {
        let thread = self.port.current().filter(|_| self.slice.is_none());
        let turn = match thread.map(|thread| thread.id) {
            Some(thread) if self.idles || self.port.is_switching() => Turn::Thread(thread),
            None if !self.idles => Turn::Idle,
            _ => Turn::Stay,
        };
        self.on_its_way = turn != Turn::Stay;
        if self.on_its_way {
            self.idles = turn == Turn::Idle;
        }
        turn
    }

    /// These calls are for the thread that runs. In its idle thread the CPU has none, also if
    /// one waits for the end of a slice.
    fn is_in_a_thread(&self) -> Result<(), SchedError> {
        if self.idles {
            Err(SchedError::WrongState)
        } else {
            Ok(())
        }
    }
}

type OwnGuard<'a, M> = IrqSpinMutexGuard<'a, Option<Own>, M>;

/// The scheduler with the CPUs that take part.
pub struct KernelThreads {
    core: SchedCore,
    own: FallibleVec<IrqSpinMutex<Option<Own>>>,
}

impl KernelThreads {
    /// `core` has its groups. A CPU that is not in `online` never started, and
    /// nothing goes there.
    pub fn try_new(
        mut core: SchedCore,
        cpus: usize,
        online: CpuSet,
        now_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<Self, SchedError> {
        let mut own = FallibleVec::try_with_capacity(cpus, budget)?;
        for cpu in 0..cpus {
            let part = if online >> cpu & 1 != 0 {
                Some(Own {
                    port: core.open_port(cpu, now_ns, budget)?,
                    stage: Stage::Out,
                    on_its_way: false,
                    idles: false,
                    slice: None,
                    ended: None,
                })
            } else {
                None
            };
            own.try_push(IrqSpinMutex::new(PORT_LOCK_BASE + cpu as u64, part), budget)?;
        }
        Ok(Self { core, own })
    }

    pub fn core(&self) -> &SchedCore {
        &self.core
    }

    /// This CPU's own part. Nobody waits for it: to find it taken means that the
    /// CPU came in twice.
    fn own<'a, M: IrqMask>(&'a self, at: At<'a, M>) -> Result<OwnGuard<'a, M>, SchedError> {
        if !at.mask.is_masked() {
            return Err(SchedError::WrongState);
        }
        let own = self.own.get(at.cpu).ok_or(SchedError::InvalidCpu)?;
        own.try_lock(at.cpu, at.mask).ok_or(SchedError::WrongState)
    }

    // A CPU comes and goes.

    /// This CPU has started and is on its boot stack. It goes to its idle thread.
    pub fn come_in<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        let mut own = self.own(machine.at())?;
        match own.as_mut() {
            Some(own) if own.stage == Stage::Out => {
                own.stage = Stage::Coming;
                (own.on_its_way, own.idles) = (true, true);
            }
            _ => return Err(SchedError::WrongState),
        }
        Ok(Turn::Idle)
    }

    /// This CPU, in its idle thread, goes back to its boot stack. The caller
    /// sees to it that nothing is sent here any more.
    pub fn go_out<M: Machine>(&self, machine: &M) -> Result<(), SchedError> {
        let mut own = self.own(machine.at())?;
        match own.as_mut() {
            Some(own)
                if own.stage == Stage::In
                    && own.idles
                    && own.slice.is_none()
                    && own.port.current().is_none() =>
            {
                own.stage = Stage::Leaving;
                (own.on_its_way, own.idles) = (true, false);
            }
            _ => return Err(SchedError::WrongState),
        }
        drop(own);
        machine.look_at(None);
        Ok(())
    }

    /// The CPU is on the stack that the last call named, and the registers of
    /// the thread before lie on the old one.
    pub fn arrived<M: Machine>(&self, machine: &M) -> Result<(), SchedError> {
        let at = machine.at();
        let mut guard = self.own(at)?;
        let own = guard.as_mut().ok_or(SchedError::WrongState)?;
        if !mem::take(&mut own.on_its_way) {
            return Err(SchedError::WrongState);
        }
        match own.stage {
            Stage::Out => return Err(SchedError::WrongState),
            Stage::Coming => own.stage = Stage::In,
            Stage::Leaving => own.stage = Stage::Out,
            Stage::In => {
                // To a slice and back it keeps its thread.
                if own.port.is_switching() {
                    self.core.switched(&mut own.port, at)?;
                    if own.idles {
                        // Nobody calls it for a region of another CPU that has waited since
                        // before it became idle.
                        own.slice = self.core.next_finalizer(&mut own.port, at)?;
                    } else {
                        self.core.share_cleanup(&mut own.port, at)?;
                    }
                }
                let (kicks, ended) = (own.port.take_kicks(), own.ended.take());
                drop(guard);
                self.interrupt(machine, kicks);
                if let Some(thread) = ended {
                    machine.gone(self.core.reap(thread, at)?);
                }
            }
        }
        Ok(())
    }

    // The thread that runs, or the idle thread.

    /// An interrupt has come, the time is over, or the CPU has nothing to do. In the middle of a
    /// slice it only calls another CPU, because a dispatch follows each of them.
    pub fn look<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
            if own.slice.is_some() {
                self.core.pass_call_on(&mut own.port, budget, at)?;
                return Ok(None);
            }
            self.core.tick(&mut own.port, now, budget, at).map(Some)
        })
    }

    /// The slice of cleanup that this CPU has to run now. Its idle thread asks before it waits.
    /// It turns interrupts on, cleans, masks them again and calls [`Self::cleaned`].
    pub fn slice<M: Machine>(&self, machine: &M) -> Result<Option<FinalizerRun>, SchedError> {
        let own = self.own(machine.at())?;
        Ok(own.as_ref().and_then(|own| own.slice))
    }

    /// The slice is over. `done` means that the region is clean.
    pub fn cleaned<M: Machine>(&self, machine: &M, done: bool) -> Result<Turn, SchedError> {
        let mut owner = 0;
        let turn = self.act(machine, |own, now, budget, at| {
            let run = own.slice.take().ok_or(SchedError::WrongState)?;
            let ran = now.checked_sub(run.began_ns);
            let ran = ran.ok_or(TimerError::ClockRegression)?;
            owner = self.core.finalizer_ran(&mut own.port, run, ran, done, at)?;
            self.core.tick(&mut own.port, now, budget, at).map(Some)
        })?;
        self.interrupt(machine, owner);
        Ok(turn)
    }

    /// The running thread gives up the rest of its slice.
    pub fn give_way<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
            own.is_in_a_thread()?;
            let got = self.core.yield_current(&mut own.port, now, budget, at);
            got.map(Some)
        })
    }

    /// The running thread waits for a wake. `seen` is the count from
    /// [`Self::wakes_of`], read before it looked at what it waits for. If a wake
    /// came since, the thread goes on.
    pub fn sleep<M: Machine>(&self, machine: &M, seen: u64) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
            own.is_in_a_thread()?;
            match self.core.block(&mut own.port, now, seen, false, at) {
                Ok(_) => self.core.tick(&mut own.port, now, budget, at).map(Some),
                Err(SchedError::WakePending) => Ok(None),
                Err(error) => Err(error),
            }
        })
    }

    /// The running thread has ended. The answer is never [`Turn::Stay`].
    pub fn end<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        let turn = self.act(machine, |own, now, budget, at| {
            own.is_in_a_thread()?;
            own.ended = Some(self.core.exit(&mut own.port, now, at)?);
            self.core.tick(&mut own.port, now, budget, at).map(Some)
        })?;
        if turn == Turn::Stay {
            return Err(SchedError::WrongState);
        }
        Ok(turn)
    }

    /// Do this with the CPU's own part, then see to its timer and to the others.
    fn act<M: Machine>(
        &self,
        machine: &M,
        dispatch: impl FnOnce(
            &mut Own,
            u64,
            &mut AllocBudget,
            At<'_, M::Mask>,
        ) -> Result<Option<TickOutcome>, SchedError>,
    ) -> Result<Turn, SchedError> {
        let at = machine.at();
        let mut guard = self.own(at)?;
        let own = guard.as_mut().filter(|own| own.stage == Stage::In);
        let own = own.ok_or(SchedError::WrongState)?;
        let now = machine.now_ns();
        let outcome = match dispatch(own, now, &mut machine.budget(), at) {
            Ok(Some(outcome)) => Some(outcome),
            Ok(None) => {
                let kicks = own.port.take_kicks();
                drop(guard);
                self.interrupt(machine, kicks);
                return Ok(Turn::Stay);
            }
            // Whoever ran goes on, or the CPU waits on. Those who came in stay in
            // the inbox, so it has to look again.
            Err(SchedError::OutOfMemory) => None,
            Err(error) => return Err(error),
        };
        let mut deadline = match outcome.as_ref().map(|outcome| &outcome.action) {
            Some(
                DispatchAction::Continue {
                    next_deadline_ns, ..
                }
                | DispatchAction::Switch {
                    next_deadline_ns, ..
                }
                | DispatchAction::Idle {
                    next_deadline_ns, ..
                },
            ) => *next_deadline_ns,
            None => Some(now.saturating_add(DEFAULT_TIMESLICE_NS)),
        };
        // From its idle thread the CPU has left the stack of every other one.
        if own.idles && own.port.is_switching() {
            self.core.switched(&mut own.port, at)?;
        }
        if !own.port.is_switching() {
            own.slice = self.core.next_finalizer(&mut own.port, at)?;
            if own.slice.is_some() {
                deadline = None;
            } else if outcome.is_none() {
                // Cleanup gives memory back, so it does not wait that long.
                let cleanup = self.core.next_cleanup_ns(&own.port, at)?;
                deadline = deadline.into_iter().chain(cleanup).min();
            }
        }
        // Before a switch the others wait until this CPU has left the stack.
        let kicks = if own.port.is_switching() {
            0
        } else {
            own.port.take_kicks()
        };
        let turn = own.turn();
        drop(guard);
        machine.look_at(deadline);
        if let Some(outcome) = &outcome {
            machine.told(outcome);
        }
        self.interrupt(machine, kicks);
        Ok(turn)
    }

    fn interrupt<M: Machine>(&self, machine: &M, cpus: CpuSet) {
        for cpu in (0..self.own.len()).filter(|cpu| cpus >> cpu & 1 != 0) {
            machine.interrupt(cpu);
        }
    }

    // What any CPU may do for any thread, also in an interrupt. Interrupts are
    // masked, so that the caller stays on the CPU that it names.

    pub fn spawn<M: Machine>(&self, machine: &M, spec: &ThreadSpec) -> Result<(), SchedError> {
        self.ask(machine, |core, at| core.spawn(spec, at))
    }

    pub fn wake<M: Machine>(&self, machine: &M, thread: ThreadId) -> Result<(), SchedError> {
        self.ask(machine, |core, at| core.wake(thread, at))
    }

    pub fn refill<M: Machine>(
        &self,
        machine: &M,
        thread: ThreadId,
        grant_ns: u64,
    ) -> Result<(), SchedError> {
        self.ask(machine, |core, at| core.refill(thread, grant_ns, at))
    }

    /// Before a region opens: the place for its cleanup on the CPU `home`. A refusal changes
    /// nothing.
    pub fn reserve_cleanup<M: Machine>(
        &self,
        machine: &M,
        work: FinalizerWork,
        home: CpuId,
    ) -> Result<FinalizerTicket, SchedError> {
        let now = machine.now_ns();
        let at = self.here(machine)?;
        self.core.reserve_finalizer(work, home, now, at)
    }

    /// The region did not open, or it needs no cleanup.
    pub fn release_cleanup<M: Machine>(
        &self,
        machine: &M,
        ticket: FinalizerTicket,
    ) -> Result<(), SchedError> {
        self.core.release_finalizer(ticket, self.here(machine)?)
    }

    /// The region has closed. `priority` is the highest of those who wait for its end.
    pub fn start_cleanup<M: Machine>(
        &self,
        machine: &M,
        ticket: FinalizerTicket,
        priority: u8,
    ) -> Result<(), SchedError> {
        let now = machine.now_ns();
        let at = self.here(machine)?;
        let owner = self.core.close_finalizer(ticket, priority, now, at)?;
        self.interrupt(machine, owner);
        Ok(())
    }

    /// See [`Self::sleep`].
    pub fn wakes_of<M: Machine>(&self, machine: &M, thread: ThreadId) -> Result<u64, SchedError> {
        self.core.wakes_of(thread, self.here(machine)?)
    }

    fn here<'a, M: Machine>(&self, machine: &'a M) -> Result<At<'a, M::Mask>, SchedError> {
        let at = machine.at();
        if at.mask.is_masked() {
            Ok(at)
        } else {
            Err(SchedError::WrongState)
        }
    }

    fn ask<M: Machine>(
        &self,
        machine: &M,
        what: impl FnOnce(&SchedCore, At<'_, M::Mask>) -> Result<Option<CpuId>, SchedError>,
    ) -> Result<(), SchedError> {
        if let Some(cpu) = what(&self.core, self.here(machine)?)? {
            machine.interrupt(cpu);
        }
        Ok(())
    }
}
