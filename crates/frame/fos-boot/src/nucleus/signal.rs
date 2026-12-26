//! Signals of loaded Linux programs (`fos-m9w0`). What the calls about them
//! answer and what a signal does to a process is `signal_calls`, which the lab
//! has too (`fos-guanf`). Here is what the guest supplies for that: its
//! processes, its clock and the registers that Frame keeps of a program.
//!
//! A process that waits makes its call again, and the signal ends the wait only
//! if the call still finds nothing.

use super::*;
use fos_frame_api::trap::LoadedContext;
use fos_nucleus_region::graft_tier0::signal_calls::{
    self, Addressee, Outcome, Peer, Registers, Signalled,
};
use linux_abi::common::errno::EINTR;

/// `task` as one that a signal can be sent to. `zone` is what all processes of
/// the instance share.
fn addressee<'a>(task: &'a mut LinuxTask, zone: &'a mut ZoneSignals) -> Addressee<'a> {
    Addressee {
        pid: task.pid,
        tid: task.settings.thread.tid(task.pid),
        most: task.settings.signals.soft,
        signals: &mut task.signals,
        zone,
    }
}

impl LinuxProcState {
    /// The process in the window, whom a signal can be sent to.
    pub(super) fn own_signals(&mut self) -> Addressee<'_> {
        addressee(&mut self.task, &mut self.signals)
    }

    /// The same for the process `pid`, if it has not ended.
    fn signals_of(&mut self, pid: u64) -> Option<Addressee<'_>> {
        let parked = self.parked.iter_mut().map(|parked| &mut parked.task);
        let mut all = core::iter::once(&mut self.task).chain(parked);
        let task = all.find(|task| task.pid == pid)?;
        Some(addressee(task, &mut self.signals))
    }

    /// Whether a signal that does something waits for `task`.
    pub(super) fn is_signalled(&self, task: &LinuxTask) -> bool {
        self.signals.acts(task.pid, &task.signals)
    }

    /// Tell `parent` that its child `pid` ended with `status`. Returns whether
    /// it may still wait for that child.
    pub(super) fn child_ended(&mut self, parent: u64, pid: u64, status: u32) -> bool {
        let parent = self.signals_of(parent);
        parent.is_some_and(|mut parent| parent.child_ended((pid, GUEST_ID), status))
    }

    /// When the next `SIGALRM` is due, whoever gets it.
    pub(super) fn next_alarm(&self) -> Option<u64> {
        let parked = self.parked.iter().map(|parked| &parked.task);
        let all = core::iter::once(&self.task).chain(parked);
        all.filter_map(|task| task.signals.next_alarm()).min()
    }

    /// Send every `SIGALRM` that is due now.
    pub(super) fn ring(&mut self) {
        let parked = self.parked.iter_mut().map(|parked| &mut parked.task);
        for task in core::iter::once(&mut self.task).chain(parked) {
            addressee(task, &mut self.signals).at_time(self.now);
        }
    }

    /// Send the process in the window the signals of its timers that go by its
    /// own time, if it has used that up. No time is read for one that has none.
    pub(super) fn ring_by_own_time(
        &mut self,
        enter: &mut LoadedEntry<'_>,
    ) -> Result<(), &'static str> {
        if self.task.signals.counts_time() {
            let used = self.sampled_usage(enter)?.own;
            self.own_signals().has_used(used);
        }
        Ok(())
    }

    /// The process in the window ends by `signal`, as by a fault at `pc`.
    fn ends_by(&mut self, signal: u64, pc: u64) -> LoadedStop {
        self.fatal = Some(signal);
        LoadedStop::Refused { pc, syndrome: 0 }
    }
}

impl Signalled for GuestCaller<'_, '_> {
    fn own(&mut self) -> Addressee<'_> {
        self.proc.own_signals()
    }

    fn addressee(&mut self, pid: u64) -> Option<Addressee<'_>> {
        self.proc.signals_of(pid)
    }

    fn task(&mut self, tid: u64) -> Option<Addressee<'_>> {
        let proc = &mut *self.proc;
        let running = core::iter::once(&mut proc.task);
        let parked = proc.parked.iter_mut().map(|p| &mut p.task);
        let mut all = running.chain(parked);
        if let Some(other) = proc
            .siblings
            .iter_mut()
            .find(|s| s.thread.tid(s.pid) == tid)
        {
            let owner = all.find(|task| task.pid == other.pid)?;
            return Some(Addressee {
                pid: other.pid,
                tid,
                most: owner.settings.signals.soft,
                signals: &mut other.signals,
                zone: &mut proc.signals,
            });
        }
        let task = all.find(|p| p.settings.thread.tid(p.pid) == tid)?;
        Some(addressee(task, &mut proc.signals))
    }

    fn uid(&self) -> u32 {
        GUEST_ID
    }

    fn group(&self) -> u64 {
        self.proc.first
    }

    fn peers(&self) -> impl Iterator<Item = Peer> {
        let group = self.proc.first;
        let parked = self.proc.parked.iter().map(|parked| parked.task.pid);
        let ended = self.proc.ended.iter().flatten().map(|ended| ended.pid);
        let all = core::iter::once(self.proc.task.pid)
            .chain(parked)
            .chain(ended);
        all.map(move |pid| Peer { pid, group })
    }

    fn now(&mut self) -> Result<u64, Self::Stop> {
        self.proc.read_clock(self.enter, 0)?;
        Ok(self.proc.now)
    }

    fn used(&mut self) -> Result<process_calls::CpuTime, Self::Stop> {
        Ok(self.proc.sampled_usage(self.enter)?.own)
    }

    fn stack_pointer(&mut self) -> Result<u64, Self::Stop> {
        let mut context = LoadedContext::ZERO;
        linux_move(self.enter, LoadedStep::Context(&mut context))?;
        Ok(context.sp)
    }

    fn restorer(&mut self) -> Option<u64> {
        self.proc.task.restorer
    }
}

/// The calls about signals that return at once, or `None` for any other.
#[inline(never)]
pub(super) fn linux_signal_call<I: LoadedIo>(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    services: Option<&mut I>,
    (call, args): (LinuxSyscall, [u64; 6]),
    budget: &mut AllocBudget,
) -> Result<Option<i64>, &'static str> {
    let caller = &mut GuestCaller { enter, proc };
    Ok(match signal_calls::answer(caller, call, args, budget)? {
        None => None,
        Some(Outcome::Return(ret)) => Some(ret),
        Some(Outcome::Stops) => {
            let gap = LinuxGap::StopSignal;
            Some(linux_gap(proc, services, gap, -LINUX_ENOSYS, "stop signal"))
        }
    })
}

/// `rt_sigsuspend` and `pause`: wait for a signal that does something. `stop`
/// is the call as Frame reported it, and `again` says whether it must give up,
/// if it was made before.
#[inline(never)]
pub(super) fn linux_sigsuspend(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    (call, args): (LinuxSyscall, [u64; 6]),
    (stop, again): (LoadedStop, Option<bool>),
) -> Result<LinuxTurn, &'static str> {
    if again.is_none()
        && let Some(errno) = signal_calls::suspend(&mut GuestCaller { enter, proc }, call, args)?
    {
        return Ok(LinuxTurn::Return(errno));
    }
    if again == Some(true) {
        // Nothing can send one any more.
        proc.own_signals().waited();
        return Ok(LinuxTurn::Return(-EINTR));
    }
    let wake = LinuxWake::Files(stop, LinuxWait::default());
    Ok(LinuxTurn::Wait(wake))
}

/// A signal ends the wait of the process in the window, whose call has found
/// nothing and would go on as `wake` says.
#[inline(never)]
pub(super) fn linux_interrupt(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    wake: &LinuxWake,
) -> Result<LoadedStop, &'static str> {
    const ERR: &str = "reason=loaded_process";
    let (stop, until) = match wake {
        LinuxWake::Files(stop, wait) => (stop, wait.until),
        LinuxWake::Child(stop, _) | LinuxWake::Lock(stop, _) => (stop, None),
        _ => return Err(ERR),
    };
    let &LoadedStop::LinuxSyscall { nr, args, .. } = stop else {
        return Err(ERR);
    };
    let call = decode_linux_syscall(proc.isa, nr).ok_or(ERR)?;
    // A partial write or WAITALL receive returns its count and never restarts.
    let moved = core::mem::take(&mut proc.task.moved);
    let left = until.unwrap_or(proc.now).saturating_sub(proc.now);
    let caller = &mut GuestCaller { enter, proc };
    let (ret, restarts) = signal_calls::broken_off(caller, (call, args), left, moved)?;
    linux_deliver(enter, proc, ret as u64, restarts)
}

/// Let the process in the window go on with `ret` from its call, after what its
/// signals make of it. A handler whose action says so gets the call made again
/// instead, if the call `restarts`.
#[inline(never)]
pub(super) fn linux_deliver(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    ret: u64,
    restarts: bool,
) -> Result<LoadedStop, &'static str> {
    if !proc.is_signalled(&proc.task) {
        return enter(LoadedStep::AfterLinuxSyscall(ret));
    }
    linux_go_on_at(enter, proc, |process, registers| {
        signal_calls::deliver(process, registers, ret, restarts)
    })
}

/// Let the signals of timers that have run out act before the call that the process in the
/// window is about to make. Returns its next stop if one does, and then the call is yet to
/// be made. No time is read for a process that has no timer.
#[inline(never)]
pub(super) fn linux_before_call(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
) -> Result<Option<LoadedStop>, &'static str> {
    if proc.task.signals.next_alarm().is_some() {
        proc.read_clock(enter, 0)?;
    }
    proc.ring_by_own_time(enter)?;
    if !proc.is_signalled(&proc.task) {
        return Ok(None);
    }
    let stop = linux_go_on_at(enter, proc, |process, registers| {
        signal_calls::before_call(process, registers)
    })?;
    Ok(Some(stop))
}

/// Let the process in the window go on where its time was up, after what its
/// signals make of it (`fos-3k4gv`).
#[inline(never)]
pub(super) fn linux_after_tick(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
) -> Result<LoadedStop, &'static str> {
    if !proc.is_signalled(&proc.task) {
        return enter(LoadedStep::AfterTick);
    }
    linux_go_on_at(enter, proc, |process, registers| {
        signal_calls::handle(process, registers, None)
    })
}

/// `rt_sigreturn`: go on where the frame says in which the stack pointer is.
#[inline(never)]
pub(super) fn linux_sigreturn(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
) -> Result<LoadedStop, &'static str> {
    linux_go_on_at(enter, proc, |process, registers| {
        signal_calls::sigreturn(process, registers)
    })
}

/// Let the process in the window go on with its registers as `change` leaves
/// them, or end by the signal that it returns.
fn linux_go_on_at(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    change: impl FnOnce(
        &mut GuestCaller<'_, '_>,
        &mut Registers<'_>,
    ) -> Result<Option<u64>, &'static str>,
) -> Result<LoadedStop, &'static str> {
    let mut context = LoadedContext::ZERO;
    linux_move(enter, LoadedStep::Context(&mut context))?;
    let LoadedContext {
        pc,
        sp,
        flags,
        regs,
        fp,
    } = &mut context;
    let mut registers = Registers {
        pc,
        sp,
        flags,
        regs,
        fp,
    };
    if let Some(signal) = change(&mut GuestCaller { enter, proc }, &mut registers)? {
        return Ok(proc.ends_by(signal, context.pc));
    }
    match enter(LoadedStep::ResumeAt(&context))? {
        LoadedStop::MemoryDenied => Ok(proc.ends_by(LINUX_SIGSEGV, context.pc)),
        stop => Ok(stop),
    }
}
