//! What a CPU does with [`SchedCore`] (`fos-gmu0o.3.2`, `docs/spec/smp.md`,
//! "Kernel threads"). The kernel and the lab run this same code.
//!
//! A call decides and answers where the CPU goes. It does not go there itself:
//! after a switch the thread may be on another CPU, so nothing here goes on
//! behind one. The caller has interrupts masked from before the call until it
//! has switched, and calls [`KernelThreads::arrived`] on the new stack.

use fos_frame_sync::{AllocBudget, IrqMask, IrqSpinMutex, IrqSpinMutexGuard};
use fos_nucleus_collections::FallibleVec;

use crate::shared::{At, CpuPort, CpuSet, SchedCore};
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
    /// To the thread in which this CPU waits for work.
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
    /// It ended here, and the CPU has not left its stack yet.
    ended: Option<ThreadId>,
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
            Some(own) if own.stage == Stage::Out => own.stage = Stage::Coming,
            _ => return Err(SchedError::WrongState),
        }
        Ok(Turn::Idle)
    }

    /// This CPU, in its idle thread, goes back to its boot stack. The caller
    /// sees to it that nothing is sent here any more.
    pub fn go_out<M: Machine>(&self, machine: &M) -> Result<(), SchedError> {
        let mut own = self.own(machine.at())?;
        match own.as_mut() {
            Some(own) if own.stage == Stage::In && own.port.current().is_none() => {
                own.stage = Stage::Leaving;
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
        match own.stage {
            Stage::Out => return Err(SchedError::WrongState),
            Stage::Coming => own.stage = Stage::In,
            Stage::Leaving => own.stage = Stage::Out,
            Stage::In => {
                self.core.switched(&mut own.port, at)?;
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

    /// An interrupt has come, the time is over, or the CPU has nothing to do.
    pub fn look<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
            self.core.tick(&mut own.port, now, budget, at).map(Some)
        })
    }

    /// The running thread gives up the rest of its slice.
    pub fn give_way<M: Machine>(&self, machine: &M) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
            let got = self.core.yield_current(&mut own.port, now, budget, at);
            got.map(Some)
        })
    }

    /// The running thread waits for a wake. `seen` is the count from
    /// [`Self::wakes_of`], read before it looked at what it waits for. If a wake
    /// came since, the thread goes on.
    pub fn sleep<M: Machine>(&self, machine: &M, seen: u64) -> Result<Turn, SchedError> {
        self.act(machine, |own, now, budget, at| {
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
            Ok(Some(outcome)) => outcome,
            Ok(None) => return Ok(Turn::Stay),
            // Whoever ran goes on, or the CPU waits on. Those who came in stay in
            // the inbox, so it has to look again.
            Err(SchedError::OutOfMemory) => {
                let kicks = own.port.take_kicks();
                drop(guard);
                machine.look_at(Some(now.saturating_add(DEFAULT_TIMESLICE_NS)));
                self.interrupt(machine, kicks);
                return Ok(Turn::Stay);
            }
            Err(error) => return Err(error),
        };
        let (turn, deadline) = match outcome.action {
            DispatchAction::Continue {
                next_deadline_ns, ..
            } => (Turn::Stay, next_deadline_ns),
            DispatchAction::Switch {
                to,
                next_deadline_ns,
                ..
            } => (Turn::Thread(to), next_deadline_ns),
            DispatchAction::Idle {
                from,
                next_deadline_ns,
            } => {
                let turn = from.map_or(Turn::Stay, |_| Turn::Idle);
                (turn, next_deadline_ns)
            }
        };
        // Before a switch the others wait until this CPU has left the stack.
        let kicks = match turn {
            Turn::Stay => own.port.take_kicks(),
            Turn::Thread(_) | Turn::Idle => 0,
        };
        drop(guard);
        machine.look_at(deadline);
        machine.told(&outcome);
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

    /// See [`Self::sleep`].
    pub fn wakes_of<M: Machine>(&self, machine: &M, thread: ThreadId) -> Result<u64, SchedError> {
        let at = machine.at();
        if !at.mask.is_masked() {
            return Err(SchedError::WrongState);
        }
        self.core.wakes_of(thread, at)
    }

    fn ask<M: Machine>(
        &self,
        machine: &M,
        what: impl FnOnce(&SchedCore, At<'_, M::Mask>) -> Result<Option<CpuId>, SchedError>,
    ) -> Result<(), SchedError> {
        let at = machine.at();
        if !at.mask.is_masked() {
            return Err(SchedError::WrongState);
        }
        if let Some(cpu) = what(&self.core, at)? {
            machine.interrupt(cpu);
        }
        Ok(())
    }
}
