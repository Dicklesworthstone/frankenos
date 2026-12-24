//! Signals of loaded Linux programs (`fos-m9w0`): what each process does about
//! which, those that wait for it, and the frame that a handler starts with.
//!
//! A signal acts when its process goes on after a call, so it never finds a
//! program anywhere else. A process that waits makes its call again, and the
//! signal ends the wait only if the call still finds nothing. No process can
//! be stopped, and a fault ends its process whatever handler it has.

use super::*;
use fos_frame_api::trap::LoadedContext;
use linux_abi::common::{
    altstack::{STACK_FLAGS, STACK_SIZE, STACK_SP},
    errno::{EINTR, ESRCH},
    itimer::ITIMER_REAL,
    msg::MSG_NOSIGNAL,
    sa_flag::{
        SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND, SA_RESTART, SA_RESTORER, SA_SIGINFO,
    },
    si_code::{CLD_EXITED, CLD_KILLED, SI_KERNEL, SI_TKILL, SI_USER},
    sig_handler::{SIG_DFL, SIG_IGN},
    sigaction::{SIGACTION_FLAGS, SIGACTION_HANDLER, SIGACTION_MASK, SIGACTION_RESTORER},
    siginfo::{
        SIGINFO_CODE, SIGINFO_PID, SIGINFO_SIGNO, SIGINFO_SIZE, SIGINFO_STATUS, SIGINFO_UID,
    },
    sigmask::{SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK},
    signal::{
        SIGALRM, SIGCHLD, SIGCONT, SIGKILL, SIGPIPE, SIGSEGV, SIGSTOP, SIGTSTP, SIGTTIN, SIGTTOU,
        SIGURG, SIGWINCH,
    },
    ss_flag::{SS_DISABLE, SS_ONSTACK},
};

/// AArch64 `rt_sigreturn` trampoline (`fos-uspjr`): `movz x8, #<rt_sigreturn>; svc #0; brk #3`.
/// Derived directly from the registered `linux_abi::aarch64::lookup` table so no syscall number
/// is hand-coded (`§32.7`).
pub(super) fn arm_sigreturn_trampoline() -> Option<[u8; 12]> {
    let nr =
        (0u64..512).find(|&n| linux_abi::aarch64::lookup(n) == Some(LinuxSyscall::RtSigreturn))?;
    let imm = u32::try_from(nr).ok().filter(|&n| n <= 0xFFFF)?;
    let mov = (0xD280_0008u32 | (imm << 5)).to_le_bytes();
    let svc = 0xD400_0001u32.to_le_bytes();
    let brk = 0xD420_0060u32.to_le_bytes();
    Some([
        mov[0], mov[1], mov[2], mov[3], svc[0], svc[1], svc[2], svc[3], brk[0], brk[1], brk[2],
        brk[3],
    ])
}

/// The signals there are, from 1 up.
const SIGNALS: u64 = 64;

const fn bit(signal: u64) -> u64 {
    1 << (signal - 1)
}

/// No process can block, ignore or handle these.
const ALWAYS: u64 = bit(SIGKILL) | bit(SIGSTOP);
/// What `signal(7)` says is ignored by default, and what stops a process. All
/// others end it.
const IGNORED: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);
const STOPS: u64 = bit(SIGSTOP) | bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);

/// What a process does about one signal, as it told `rt_sigaction`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const ACTION_BYTES: usize = SIGACTION_MASK + 8;

fn word(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word.copy_from_slice(&bytes[at..at + 8]);
    u64::from_le_bytes(word)
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

impl Action {
    fn from_wire(wire: &[u8; ACTION_BYTES]) -> Self {
        Self {
            handler: word(wire, SIGACTION_HANDLER),
            flags: word(wire, SIGACTION_FLAGS),
            restorer: word(wire, SIGACTION_RESTORER),
            mask: word(wire, SIGACTION_MASK) & !ALWAYS,
        }
    }

    fn to_wire(self) -> [u8; ACTION_BYTES] {
        let mut wire = [0; ACTION_BYTES];
        put(&mut wire, SIGACTION_HANDLER, &self.handler.to_le_bytes());
        put(&mut wire, SIGACTION_FLAGS, &self.flags.to_le_bytes());
        put(&mut wire, SIGACTION_RESTORER, &self.restorer.to_le_bytes());
        put(&mut wire, SIGACTION_MASK, &self.mask.to_le_bytes());
        wire
    }
}

/// The actions that are not the default, of every process in the instance.
#[derive(Default)]
pub(super) struct Actions(Vec<(u64, u64, Action)>);

impl Actions {
    fn get(&self, pid: u64, signal: u64) -> Action {
        let own = self.0.iter().find(|own| (own.0, own.1) == (pid, signal));
        own.map_or_else(Action::default, |own| own.2)
    }

    /// Reserve room if `(pid, signal)` will require a new entry.
    fn reserve_entry(
        &mut self,
        pid: u64,
        signal: u64,
        action: Action,
        budget: &mut AllocBudget,
    ) -> bool {
        if self.0.iter().any(|own| (own.0, own.1) == (pid, signal)) || action == Action::default() {
            return true;
        }
        budget.charge().is_ok() && self.0.try_reserve(1).is_ok()
    }

    /// Commit `action` into already-reserved storage.
    fn set_reserved(&mut self, pid: u64, signal: u64, action: Action) {
        if let Some(own) = self
            .0
            .iter_mut()
            .find(|own| (own.0, own.1) == (pid, signal))
        {
            own.2 = action;
        } else if action != Action::default() {
            self.0.push((pid, signal, action));
        }
    }

    /// Whether there was room.
    #[cfg(test)]
    fn set(&mut self, pid: u64, signal: u64, action: Action, budget: &mut AllocBudget) -> bool {
        if !self.reserve_entry(pid, signal, action, budget) {
            return false;
        }
        self.set_reserved(pid, signal, action);
        true
    }

    /// Make room for a child of `pid`.
    pub(super) fn reserve(&mut self, pid: u64, budget: &mut AllocBudget) -> bool {
        let own = self.0.iter().filter(|own| own.0 == pid).count();
        own == 0 || budget.charge().is_ok() && self.0.try_reserve(own).is_ok()
    }

    /// Give `child` what `pid` has, in the room made for it.
    pub(super) fn fork(&mut self, pid: u64, child: u64) {
        for at in 0..self.0.len() {
            let (owner, signal, action) = self.0[at];
            if owner == pid {
                self.0.push((child, signal, action));
            }
        }
    }

    /// `pid` starts a program: it keeps ignoring what it ignored.
    pub(super) fn exec(&mut self, pid: u64) {
        self.0
            .retain(|own| own.0 != pid || own.2.handler == SIG_IGN);
    }

    pub(super) fn end(&mut self, pid: u64) {
        self.0.retain(|own| own.0 != pid);
    }

    /// The signals that `pid` ignores, and those it catches.
    pub(super) fn shown(&self, pid: u64) -> [u64; 2] {
        let mut sets = [0; 2];
        for (_, signal, action) in self.0.iter().filter(|own| own.0 == pid) {
            match action.handler {
                SIG_DFL => {}
                SIG_IGN => sets[0] |= bit(*signal),
                _ => sets[1] |= bit(*signal),
            }
        }
        sets
    }
}

/// What a handler may learn about a signal's origin.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Info {
    code: i32,
    pid: u64,
    status: u32,
}

/// The stack for the handlers that ask for another. It has no bytes if there
/// is none.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct OtherStack {
    sp: u64,
    size: u64,
}

const STACK_BYTES: usize = STACK_SIZE + 8;

impl OtherStack {
    fn holds(self, sp: u64) -> bool {
        sp.checked_sub(self.sp).is_some_and(|at| at < self.size)
    }

    /// As `sigaltstack` tells it to a program whose stack pointer is `sp`.
    fn to_wire(self, sp: u64) -> [u8; STACK_BYTES] {
        let flags = if self.size == 0 {
            SS_DISABLE
        } else if self.holds(sp) {
            SS_ONSTACK
        } else {
            0
        };
        let mut wire = [0; STACK_BYTES];
        put(&mut wire, STACK_SP, &self.sp.to_le_bytes());
        put(&mut wire, STACK_FLAGS, &flags.to_le_bytes());
        put(&mut wire, STACK_SIZE, &self.size.to_le_bytes());
        wire
    }

    fn from_wire(wire: &[u8], least: u64) -> Result<Self, i64> {
        let flags = word(wire, STACK_FLAGS) as u32;
        let stack = Self {
            sp: word(wire, STACK_SP),
            size: word(wire, STACK_SIZE),
        };
        match flags {
            SS_DISABLE => Ok(Self::default()),
            0 | SS_ONSTACK if stack.size < least => Err(-LINUX_ENOMEM),
            0 | SS_ONSTACK => Ok(stack),
            _ => Err(-LINUX_EINVAL),
        }
    }
}

/// The signals of one process.
#[derive(Clone, Copy, Default)]
pub(super) struct Signals {
    /// Those it blocks.
    mask: u64,
    /// Those it blocked before the `rt_sigsuspend` it is in.
    before: Option<u64>,
    pending: u64,
    /// The origin of some that wait. Nobody knows that of the others.
    infos: [Option<(u64, Info)>; 4],
    stack: OtherStack,
    /// When its `SIGALRM` is due, and how long after that the next one is.
    alarm: Option<(u64, u64)>,
}

impl Signals {
    /// Those of a child it forks: nothing waits for that yet.
    pub(super) fn fork(self) -> Self {
        Self {
            mask: self.mask,
            stack: self.stack,
            ..Self::default()
        }
    }

    pub(super) fn exec(&mut self) {
        self.stack = OtherStack::default();
    }

    /// The signals that wait, and those that are blocked.
    pub(super) fn shown(&self) -> [u64; 2] {
        [self.pending, self.mask]
    }

    fn add(&mut self, signal: u64, info: Info) {
        if self.pending & bit(signal) == 0
            && let Some(room) = self.infos.iter_mut().find(|info| info.is_none())
        {
            *room = Some((signal, info));
        }
        self.pending |= bit(signal);
    }

    /// The call returned for which the process blocked others, if it did.
    pub(super) fn waited(&mut self) {
        self.mask = self.before.take().unwrap_or(self.mask);
    }

    /// The signal no longer waits. Returns its origin.
    fn take(&mut self, signal: u64) -> Info {
        self.pending &= !bit(signal);
        let of = |info: &&mut Option<(u64, Info)>| info.is_some_and(|info| info.0 == signal);
        let info = self.infos.iter_mut().find(of).and_then(Option::take);
        info.map_or_else(Info::default, |info| info.1)
    }
}

impl LinuxProcState {
    fn task_of_mut(&mut self, pid: u64) -> Option<&mut LinuxTask> {
        let parked = self.parked.iter_mut().map(|parked| &mut parked.task);
        core::iter::once(&mut self.task)
            .chain(parked)
            .find(|task| task.pid == pid)
    }

    /// Whether `signal` does nothing to process `pid`.
    fn ignores(&self, pid: u64, signal: u64) -> bool {
        match self.actions.get(pid, signal).handler {
            SIG_IGN => true,
            SIG_DFL => IGNORED & bit(signal) != 0,
            _ => false,
        }
    }

    /// Send `signal` to process `pid`. One that does nothing is gone at once,
    /// unless the process blocks it: it may yet change its mind.
    fn send(&mut self, pid: u64, signal: u64, info: Info) {
        let ignores = self.ignores(pid, signal);
        if let Some(task) = self.task_of_mut(pid)
            && (!ignores || task.signals.mask & bit(signal) != 0)
        {
            task.signals.add(signal, info);
        }
    }

    /// Whether a signal that does something waits for `task`.
    pub(super) fn is_signalled(&self, task: &LinuxTask) -> bool {
        let open = task.signals.pending & !task.signals.mask;
        (1..=SIGNALS).any(|signal| open & bit(signal) != 0 && !self.ignores(task.pid, signal))
    }

    /// Discard any pending, unmasked signals whose current disposition ignores them.
    fn drain_ignored(&mut self) {
        let pid = self.task.pid;
        let open = self.task.signals.pending & !self.task.signals.mask;
        for signal in 1..=SIGNALS {
            if open & bit(signal) != 0 && self.ignores(pid, signal) {
                self.task.signals.take(signal);
            }
        }
    }

    /// The next signal that does something to the process in the window.
    fn next_signal(&mut self) -> Option<(u64, Info)> {
        loop {
            let signals = &mut self.task.signals;
            let open = signals.pending & !signals.mask;
            if open == 0 {
                return None;
            }
            let signal = u64::from(open.trailing_zeros()) + 1;
            let info = signals.take(signal);
            if !self.ignores(self.task.pid, signal) {
                return Some((signal, info));
            }
        }
    }

    /// A call of the process in the window wrote to what nobody reads.
    pub(super) fn broken_pipe(&mut self) {
        let pid = self.task.pid;
        let info = Info {
            code: SI_USER,
            pid,
            status: 0,
        };
        self.send(pid, SIGPIPE, info);
    }

    /// Tell `parent` that its child `pid` ended with `status`. Returns whether
    /// it may still wait for that child.
    pub(super) fn child_ended(&mut self, parent: u64, pid: u64, status: u32) -> bool {
        let action = self.actions.get(parent, SIGCHLD);
        let (code, status) = match status & 0x7F {
            0 => (CLD_EXITED, status >> 8),
            signal => (CLD_KILLED, signal),
        };
        self.send(parent, SIGCHLD, Info { code, pid, status });
        action.handler != SIG_IGN && action.flags & SA_NOCLDWAIT == 0
    }

    /// When the next `SIGALRM` is due, whoever gets it.
    pub(super) fn next_alarm(&self) -> Option<u64> {
        let parked = self.parked.iter().map(|parked| &parked.task);
        core::iter::once(&self.task)
            .chain(parked)
            .filter_map(|task| task.signals.alarm.map(|alarm| alarm.0))
            .min()
    }

    /// Send every `SIGALRM` that is due now.
    pub(super) fn ring(&mut self) {
        let now = self.now;
        while let Some(at) = self.next_alarm().filter(|&at| at <= now) {
            let parked = self.parked.iter_mut().map(|parked| &mut parked.task);
            let due = core::iter::once(&mut self.task)
                .chain(parked)
                .find(|task| task.signals.alarm.is_some_and(|alarm| alarm.0 == at));
            let Some(task) = due else { return };
            let every = task.signals.alarm.map_or(0, |alarm| alarm.1);
            // It waits once however often it was due. Disarm if the next deadline
            // would overflow `u64::MAX` so `ring()` never panics or loops forever.
            task.signals.alarm = (every != 0)
                .then(|| {
                    let missed = (now - at) / every;
                    missed
                        .checked_add(1)
                        .and_then(|steps| steps.checked_mul(every))
                        .and_then(|delta| at.checked_add(delta))
                        .map(|next| (next, every))
                })
                .flatten();
            let pid = task.pid;
            let info = Info {
                code: SI_KERNEL,
                ..Info::default()
            };
            self.send(pid, SIGALRM, info);
        }
    }
}

/// `kill`, and with one thread a process `tkill` and `tgkill`: `to` names the
/// processes as it does for `wait4`.
fn kill(proc: &mut LinuxProcState, to: i32, signal: u64, code: i32) -> i64 {
    if signal > SIGNALS {
        return -LINUX_EINVAL;
    }
    let own = proc.task.pid;
    let wanted = |pid: u64| proc.wanted(to, pid) && !(to == -1 && pid == own);
    let mut pids = [0; LOADED_SPARES + 1];
    let parked = proc.parked.iter().map(|parked| parked.task.pid);
    let live = core::iter::once(own)
        .chain(parked)
        .filter(|&pid| wanted(pid));
    let mut count = 0;
    for (room, pid) in pids.iter_mut().zip(live) {
        *room = pid;
        count += 1;
    }
    if count == 0 && !proc.ended.iter().flatten().any(|child| wanted(child.pid)) {
        return -ESRCH;
    }
    if signal == 0 {
        return 0;
    }
    let stops = |pid: &u64| proc.actions.get(*pid, signal).handler == SIG_DFL;
    if STOPS & bit(signal) != 0 && pids[..count].iter().any(stops) {
        return -LINUX_ENOSYS;
    }
    for &pid in &pids[..count] {
        let info = Info {
            code,
            pid: own,
            status: 0,
        };
        proc.send(pid, signal, info);
    }
    0
}

/// The calls about signals that return at once, or `None` for any other.
#[inline(never)]
pub(super) fn linux_signal_call(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    call: LinuxSyscall,
    args: &[u64; 6],
    budget: &mut AllocBudget,
) -> Result<Option<i64>, &'static str> {
    let signal = |arg: u64| u64::from(arg as u32);
    // A process is its only thread.
    let thread = |id: u64| match id as i32 {
        id @ 1.. => Some(id),
        _ => None,
    };
    let ret = match call {
        LinuxSyscall::Kill => kill(proc, args[0] as i32, signal(args[1]), SI_USER),
        LinuxSyscall::Tkill => match thread(args[0]) {
            Some(id) => kill(proc, id, signal(args[1]), SI_TKILL),
            None => -LINUX_EINVAL,
        },
        LinuxSyscall::Tgkill => match (thread(args[0]), thread(args[1])) {
            (Some(group), Some(id)) if group == id => kill(proc, id, signal(args[2]), SI_TKILL),
            (Some(_), Some(_)) => -ESRCH,
            _ => -LINUX_EINVAL,
        },
        LinuxSyscall::RtSigaction => rt_sigaction(
            enter,
            proc,
            signal(args[0]),
            (args[1], args[2], args[3]),
            budget,
        )?,
        LinuxSyscall::RtSigprocmask => {
            rt_sigprocmask(enter, proc, args[0], (args[1], args[2], args[3]))?
        }
        LinuxSyscall::RtSigpending => {
            if args[1] != 8 {
                -LINUX_EINVAL
            } else {
                let signals = proc.task.signals;
                let waiting = (signals.pending & signals.mask).to_le_bytes();
                let wrote = linux_write_user(enter, args[0], &waiting[..args[1] as usize])?;
                wrote.err().unwrap_or(0)
            }
        }
        LinuxSyscall::Sigaltstack => sigaltstack(enter, proc, args[0], args[1])?,
        LinuxSyscall::Setitimer => itimer(enter, proc, args[0], Some(args[1]), args[2])?,
        LinuxSyscall::Getitimer => itimer(enter, proc, args[0], None, args[1])?,
        LinuxSyscall::Alarm => {
            let left = alarm(enter, proc, Some((signal(args[0]) * NS, 0)))?.0;
            // In whole seconds, and never none if there is one.
            (left.div_ceil(NS)) as i64
        }
        _ => return Ok(None),
    };
    Ok(Some(ret))
}

const NS: u64 = 1_000_000_000;

fn rt_sigaction(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    signal: u64,
    (new_va, old_va, size): (u64, u64, u64),
    budget: &mut AllocBudget,
) -> Result<i64, &'static str> {
    if size != 8 || !(1..=SIGNALS).contains(&signal) || new_va != 0 && ALWAYS & bit(signal) != 0 {
        return Ok(-LINUX_EINVAL);
    }
    let pid = proc.task.pid;
    let old = proc.actions.get(pid, signal);
    let new_action = if new_va != 0 {
        let mut wire = [0; ACTION_BYTES];
        if let Err(errno) = linux_read_user(enter, new_va, &mut wire)? {
            return Ok(errno);
        }
        let action = Action::from_wire(&wire);
        if !proc.actions.reserve_entry(pid, signal, action, budget) {
            return Ok(-LINUX_ENOMEM);
        }
        Some(action)
    } else {
        None
    };
    if old_va != 0
        && let Err(errno) = linux_write_user(enter, old_va, &old.to_wire())?
    {
        return Ok(errno);
    }
    if let Some(action) = new_action {
        proc.actions.set_reserved(pid, signal, action);
        if proc.ignores(pid, signal) {
            proc.task.signals.take(signal);
        }
    }
    Ok(0)
}

fn rt_sigprocmask(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    how: u64,
    (new_va, old_va, size): (u64, u64, u64),
) -> Result<i64, &'static str> {
    if size != 8 {
        return Ok(-LINUX_EINVAL);
    }
    let old = proc.task.signals.mask;
    let next_mask = if new_va != 0 {
        let mut wire = [0; 8];
        if let Err(errno) = linux_read_user(enter, new_va, &mut wire)? {
            return Ok(errno);
        }
        let set = u64::from_le_bytes(wire);
        let mask = match how {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return Ok(-LINUX_EINVAL),
        };
        Some(mask & !ALWAYS)
    } else {
        None
    };
    if old_va != 0
        && let Err(errno) = linux_write_user(enter, old_va, &old.to_le_bytes())?
    {
        return Ok(errno);
    }
    if let Some(mask) = next_mask {
        proc.task.signals.mask = mask;
        proc.drain_ignored();
    }
    Ok(0)
}

/// The least bytes a stack for handlers may have.
fn least_stack(isa: TargetIsa) -> u64 {
    let least = match isa {
        TargetIsa::X86_64 => linux_abi::x86_64::altstack::MINSIGSTKSZ,
        TargetIsa::Aarch64 => linux_abi::aarch64::altstack::MINSIGSTKSZ,
    };
    least as u64
}

fn sigaltstack(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    new_va: u64,
    old_va: u64,
) -> Result<i64, &'static str> {
    let mut context = LoadedContext::ZERO;
    linux_move(enter, LoadedStep::Context(&mut context))?;
    let old = proc.task.signals.stack;
    let next_stack = if new_va != 0 {
        let mut wire = [0; STACK_BYTES];
        if let Err(errno) = linux_read_user(enter, new_va, &mut wire)? {
            return Ok(errno);
        }
        if old.holds(context.sp) {
            return Ok(-LINUX_EPERM);
        }
        match OtherStack::from_wire(&wire, least_stack(proc.isa)) {
            Ok(stack) => Some(stack),
            Err(errno) => return Ok(errno),
        }
    } else {
        None
    };
    if old_va != 0
        && let Err(errno) = linux_write_user(enter, old_va, &old.to_wire(context.sp))?
    {
        return Ok(errno);
    }
    if let Some(stack) = next_stack {
        proc.task.signals.stack = stack;
    }
    Ok(0)
}

/// Set the process's alarm to ring after the first of these times and then
/// after each of the second, or not at all if the first is zero. Returns both
/// as they were.
fn alarm(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    new: Option<(u64, u64)>,
) -> Result<(u64, u64), &'static str> {
    proc.read_clock(enter, 0)?;
    let now = proc.now;
    let alarm = &mut proc.task.signals.alarm;
    let old = alarm.map_or((0, 0), |(at, every)| (at.saturating_sub(now), every));
    if let Some((after, every)) = new {
        *alarm = (after != 0).then(|| (now.saturating_add(after), every));
    }
    Ok(old)
}

/// `setitimer` and `getitimer`, for the timer that goes by the clock. The ones
/// that go by a process's own time are not there.
fn itimer(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    which: u64,
    new_va: Option<u64>,
    old_va: u64,
) -> Result<i64, &'static str> {
    const US: u64 = 1000;
    if which != ITIMER_REAL {
        return Ok(if which < 3 {
            -LINUX_ENOSYS
        } else {
            -LINUX_EINVAL
        });
    }
    if new_va.is_none() && old_va == 0 {
        return Ok(-LINUX_EFAULT);
    }
    // Each is a time between and then a time until, in seconds and
    // microseconds. No new one turns it off.
    let mut wire = [0; 32];
    if let Some(va) = new_va.filter(|&va| va != 0)
        && let Err(errno) = linux_read_user(enter, va, &mut wire)?
    {
        return Ok(errno);
    }
    let time = |at: usize| {
        let (seconds, micros) = (word(&wire, at), word(&wire, at + 8));
        let whole = seconds.checked_mul(NS).filter(|_| micros < NS / US);
        whole.and_then(|whole| whole.checked_add(micros * US))
    };
    let (Some(every), Some(after)) = (time(0), time(16)) else {
        return Ok(-LINUX_EINVAL);
    };
    let (left, between) = alarm(enter, proc, None)?;
    if old_va != 0 {
        let mut wire = [0; 32];
        for (at, time) in [(0, between), (16, left)] {
            put(&mut wire, at, &(time / NS).to_le_bytes());
            put(&mut wire, at + 8, &(time % NS / US).to_le_bytes());
        }
        if let Err(errno) = linux_write_user(enter, old_va, &wire)? {
            return Ok(errno);
        }
    }
    if new_va.is_some() {
        let now = proc.now;
        proc.task.signals.alarm = (after != 0).then(|| (now.saturating_add(after), every));
    }
    Ok(0)
}

/// Whether a write that failed for want of a reader also signals.
pub(super) fn linux_write_signals(call: LinuxSyscall, args: &[u64; 6]) -> bool {
    match call {
        LinuxSyscall::Write | LinuxSyscall::Writev => true,
        LinuxSyscall::Sendto => args[3] & MSG_NOSIGNAL == 0,
        LinuxSyscall::Sendmsg => args[2] & MSG_NOSIGNAL == 0,
        _ => false,
    }
}

/// Block the signals at `va` instead, until the call returns.
fn block_meanwhile(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    va: u64,
    size: u64,
) -> Result<Result<(), i64>, &'static str> {
    if size != 8 {
        return Ok(Err(-LINUX_EINVAL));
    }
    let mut wire = [0; 8];
    if let Err(errno) = linux_read_user(enter, va, &mut wire)? {
        return Ok(Err(errno));
    }
    let signals = &mut proc.task.signals;
    signals.before = Some(signals.mask);
    signals.mask = u64::from_le_bytes(wire) & !ALWAYS;
    Ok(Ok(()))
}

/// How long a call may wait that names a time of its own, or without end if it
/// names none.
pub(super) fn linux_wait_time(
    enter: &mut LoadedEntry<'_>,
    va: u64,
) -> Result<Result<Option<u64>, i64>, &'static str> {
    if va == 0 {
        return Ok(Ok(None));
    }
    let mut wire = [0; 16];
    Ok(match linux_read_user(enter, va, &mut wire)? {
        Ok(()) => calls::from_timespec(&wire).map(Some).ok_or(-LINUX_EINVAL),
        Err(errno) => Err(errno),
    })
}

/// Block what a poll that takes a mask says, unless it did when the call was
/// first made. One that also names a time has to name a good one first.
pub(super) fn linux_wait_mask(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    call: LinuxSyscall,
    args: &[u64; 6],
) -> Result<Result<(), i64>, &'static str> {
    let (time_va, va, size) = match call {
        LinuxSyscall::Ppoll => (args[2], args[3], args[4]),
        LinuxSyscall::EpollPwait => (0, args[4], args[5]),
        LinuxSyscall::EpollPwait2 => (args[3], args[4], args[5]),
        // The mask and its size are at an address of their own.
        LinuxSyscall::Pselect6 if args[5] != 0 && proc.task.signals.before.is_none() => {
            let mut wire = [0; 16];
            if let Err(errno) = linux_read_user(enter, args[5], &mut wire)? {
                return Ok(Err(errno));
            }
            let (va, size) = wire.split_at(8);
            let word = |bytes: &[u8]| u64::from_le_bytes(bytes.try_into().unwrap_or_default());
            (args[4], word(va), word(size))
        }
        _ => return Ok(Ok(())),
    };
    if va == 0 || proc.task.signals.before.is_some() {
        return Ok(Ok(()));
    }
    if let Err(errno) = linux_wait_time(enter, time_va)? {
        return Ok(Err(errno));
    }
    block_meanwhile(enter, proc, va, size)
}

/// `rt_sigsuspend` with the `mask` at an address and of a size, and `pause`
/// with none: wait for a signal that does something. `call` is the call as
/// Frame reported it, and `again` says whether it must give up, if it was
/// made before.
#[inline(never)]
pub(super) fn linux_sigsuspend(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    mask: Option<(u64, u64)>,
    (call, again): (LoadedStop, Option<bool>),
) -> Result<LinuxTurn, &'static str> {
    if again.is_none()
        && let Some((va, size)) = mask
        && let Err(errno) = block_meanwhile(enter, proc, va, size)?
    {
        return Ok(LinuxTurn::Return(errno));
    }
    if again == Some(true) {
        // Nothing can send one any more.
        proc.task.signals.waited();
        return Ok(LinuxTurn::Return(-EINTR));
    }
    let wait = LinuxWait {
        files: [0; BOOT_MAX_FDS],
        room: None,
        eventfd_add: None,
        until: None,
    };
    Ok(LinuxTurn::Wait(LinuxWake::Files(call, wait)))
}

/// A signal ends the wait of the process in the window, whose call has found
/// nothing and would go on as `wake` says.
#[inline(never)]
pub(super) fn linux_interrupt(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    wake: &LinuxWake,
) -> Result<LoadedStop, &'static str> {
    let (call, until) = match wake {
        LinuxWake::Files(call, wait) => (call, wait.until),
        LinuxWake::Child(call, _) | LinuxWake::Lock(call, _) => (call, None),
        _ => return Err("reason=loaded_process"),
    };
    let &LoadedStop::LinuxSyscall { nr, args, .. } = call else {
        return Err("reason=loaded_process");
    };
    let call = decode_linux_syscall(proc.isa, nr);
    // A partial write or WAITALL receive returns its count and never restarts.
    let moved = core::mem::take(&mut proc.task.moved);
    let mut ret = if moved > 0 { moved as i64 } else { -EINTR };
    let left_va = match call {
        Some(LinuxSyscall::Nanosleep) => args[1],
        Some(LinuxSyscall::ClockNanosleep) if args[1] & LINUX_TIMER_ABSTIME == 0 => args[3],
        _ => 0,
    };
    if left_va != 0 {
        let left = until.unwrap_or(proc.now).saturating_sub(proc.now);
        if let Err(errno) = linux_write_user(enter, left_va, &calls::to_timespec(left))? {
            ret = errno;
        }
    }
    // As signal(7) lists them, these end whatever the handler's action says.
    let ends = matches!(
        call,
        Some(
            LinuxSyscall::Nanosleep
                | LinuxSyscall::ClockNanosleep
                | LinuxSyscall::Poll
                | LinuxSyscall::Ppoll
                | LinuxSyscall::Select
                | LinuxSyscall::Pselect6
                | LinuxSyscall::EpollWait
                | LinuxSyscall::EpollPwait
                | LinuxSyscall::EpollPwait2
                | LinuxSyscall::RtSigsuspend
                | LinuxSyscall::Pause
        )
    );
    linux_deliver(enter, proc, ret as u64, !ends && moved == 0)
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
    let mut context = LoadedContext::ZERO;
    linux_move(enter, LoadedStep::Context(&mut context))?;
    let places = Places::of(proc.isa);
    // The instruction that made the call is behind the program, and its
    // number or first argument is where the result goes.
    let again = restarts.then_some((context.pc.wrapping_sub(places.call), context.regs[0]));
    context.regs[0] = ret;
    handle(enter, proc, &mut context, again)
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
    let mut context = LoadedContext::ZERO;
    linux_move(enter, LoadedStep::Context(&mut context))?;
    handle(enter, proc, &mut context, None)
}

/// Start the handlers of the signals that wait for the process in the window,
/// on top of `context`, and resume it there. `again` is what that has to be for
/// a call to be made again.
fn handle(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
    context: &mut LoadedContext,
    mut again: Option<(u64, u64)>,
) -> Result<LoadedStop, &'static str> {
    let pid = proc.task.pid;
    while let Some((signal, info)) = proc.next_signal() {
        let action = proc.actions.get(pid, signal);
        if action.handler == SIG_DFL {
            if STOPS & bit(signal) != 0 {
                continue;
            }
            return Ok(proc.ends_by(signal, context.pc));
        }
        // What it returns to is settled by the first.
        if let Some((pc, value)) = again.take()
            && action.flags & SA_RESTART != 0
        {
            (context.pc, context.regs[0]) = (pc, value);
        }
        let signals = &mut proc.task.signals;
        // A handler runs with what the wait blocked, and then that is over.
        let before = signals.before.take().unwrap_or(signals.mask);
        let stack = signals.stack;
        let Some(frame) = Frame::build(
            proc.isa,
            context,
            (signal, info),
            &action,
            (before, stack),
            proc.task.restorer,
        ) else {
            return Ok(proc.ends_by(SIGSEGV, context.pc));
        };
        if linux_write_user(enter, frame.at, &frame.bytes[..frame.len])?.is_err() {
            return Ok(proc.ends_by(SIGSEGV, context.pc));
        }
        frame.enter(context);
        signals_after(&mut proc.task.signals, &action, signal);
        if action.flags & SA_RESETHAND != 0 {
            let kept = proc.actions.0.iter_mut();
            for own in kept.filter(|own| (own.0, own.1) == (pid, signal)) {
                own.2.handler = SIG_DFL;
            }
        }
    }
    match enter(LoadedStep::ResumeAt(context))? {
        LoadedStop::MemoryDenied => Ok(proc.ends_by(SIGSEGV, context.pc)),
        stop => Ok(stop),
    }
}

/// What a process blocks while it handles `signal`.
fn signals_after(signals: &mut Signals, action: &Action, signal: u64) {
    signals.mask |= action.mask;
    if action.flags & SA_NODEFER == 0 {
        signals.mask |= bit(signal);
    }
}

impl LinuxProcState {
    /// The process in the window ends by `signal`, as by a fault at `pc`.
    fn ends_by(&mut self, signal: u64, pc: u64) -> LoadedStop {
        self.fatal = Some(signal);
        LoadedStop::Refused { pc, syndrome: 0 }
    }
}

/// `rt_sigreturn`: go on where the frame says in which the stack pointer is.
#[inline(never)]
pub(super) fn linux_sigreturn(
    enter: &mut LoadedEntry<'_>,
    proc: &mut LinuxProcState,
) -> Result<LoadedStop, &'static str> {
    let mut context = LoadedContext::ZERO;
    linux_move(enter, LoadedStep::Context(&mut context))?;
    let sp = context.sp;
    let Some((mask, stack)) = Frame::read(enter, proc.isa, sp, &mut context)? else {
        return Ok(proc.ends_by(SIGSEGV, context.pc));
    };
    proc.task.signals.mask = mask & !ALWAYS;
    proc.drain_ignored();
    if let Ok(stack) = OtherStack::from_wire(&stack, least_stack(proc.isa)) {
        proc.task.signals.stack = stack;
    }
    handle(enter, proc, &mut context, None)
}

/// Where the frame has what on one ISA, in bytes from the stack pointer with
/// which a handler starts.
struct Places {
    info: usize,
    context: usize,
    stack: usize,
    mask: usize,
    /// The integer registers up to number 15, and on aarch64 the others follow.
    regs: [usize; 16],
    sp: usize,
    pc: usize,
    flags: usize,
    fp: usize,
    /// The bytes of an instruction that makes a call.
    call: u64,
}

macro_rules! places {
    ($isa:ident, $call:expr, $fourth:expr) => {{
        use linux_abi::$isa::signal_frame as frame;
        Places {
            info: frame::FRAME_INFO,
            context: frame::FRAME_CONTEXT,
            stack: frame::FRAME_STACK,
            mask: frame::FRAME_MASK,
            regs: [
                frame::FRAME_R0,
                frame::FRAME_R1,
                frame::FRAME_R2,
                frame::FRAME_R3,
                $fourth,
                frame::FRAME_R5,
                frame::FRAME_R6,
                frame::FRAME_R7,
                frame::FRAME_R8,
                frame::FRAME_R9,
                frame::FRAME_R10,
                frame::FRAME_R11,
                frame::FRAME_R12,
                frame::FRAME_R13,
                frame::FRAME_R14,
                frame::FRAME_R15,
            ],
            sp: frame::FRAME_SP,
            pc: frame::FRAME_PC,
            flags: frame::FRAME_FLAGS,
            fp: frame::FRAME_FP,
            call: $call,
        }
    }};
}

const X86: Places = places!(x86_64, 2, linux_abi::x86_64::signal_frame::FRAME_SP);
const ARM: Places = places!(aarch64, 4, linux_abi::aarch64::signal_frame::FRAME_R3 + 8);
const _: () = assert!(ARM.regs[15] == ARM.regs[0] + 15 * 8 && ARM.sp == ARM.regs[0] + 31 * 8);

/// The `FXSAVE64` image, which the x86_64 frame has the address of.
const FXSAVE: usize = 512;
/// The x86_64 frame, below the image, and what the ABI keeps for a function
/// below its stack pointer.
const X86_FRAME: usize = X86.info + SIGINFO_SIZE;
const RED_ZONE: u64 = 128;
/// The aarch64 frame up to its last record, which says nothing, and the pair
/// of registers above it through which a debugger finds the caller.
const ARM_FRAME: usize =
    ARM.fp + linux_abi::aarch64::signal_fp::FPSIMD_SIZE as usize + size_of::<[u64; 2]>();
const ARM_PAIR: usize = size_of::<[u64; 2]>();
/// The most bytes a frame takes on either.
const FRAME_MOST: usize = ARM_FRAME + ARM_PAIR;
const _: () = assert!(X86_FRAME + FXSAVE + 64 + 16 <= FRAME_MOST && ARM_FRAME.is_multiple_of(16));

impl Places {
    const fn of(isa: TargetIsa) -> &'static Self {
        match isa {
            TargetIsa::X86_64 => &X86,
            TargetIsa::Aarch64 => &ARM,
        }
    }

    /// Where register `number` is.
    const fn reg(&self, number: usize) -> usize {
        if number < 16 {
            self.regs[number]
        } else {
            self.regs[0] + 8 * number
        }
    }
}

/// One frame to write, and the registers its handler starts with.
struct Frame {
    at: u64,
    len: usize,
    bytes: [u8; FRAME_MOST],
    pc: u64,
    /// Each with its number.
    regs: [(usize, u64); 5],
}

impl Frame {
    /// `None` if there is no room below the stack pointer, the alternate stack
    /// cannot hold the frame, or no return path exists (`SA_RESTORER` absent on
    /// x86_64 or no kernel trampoline on aarch64, `fos-uspjr`).
    fn build(
        isa: TargetIsa,
        context: &LoadedContext,
        (signal, info): (u64, Info),
        action: &Action,
        (mask, stack): (u64, OtherStack),
        default_restorer: Option<u64>,
    ) -> Option<Self> {
        let arm = isa == TargetIsa::Aarch64;
        let restorer = if action.flags & SA_RESTORER != 0 {
            action.restorer
        } else if arm {
            default_restorer?
        } else {
            return None;
        };
        let places = Places::of(isa);
        let on_other =
            action.flags & SA_ONSTACK != 0 && stack.size != 0 && !stack.holds(context.sp);
        let top = if on_other {
            stack.sp.checked_add(stack.size)?
        } else if arm {
            context.sp
        } else {
            context.sp.checked_sub(RED_ZONE)?
        };
        let (at, len, fp) = if arm {
            let at = (top & !15).checked_sub(FRAME_MOST as u64)?;
            (at, FRAME_MOST, places.fp)
        } else {
            let image = top.checked_sub(FXSAVE as u64)? & !63;
            // As a call leaves it: the return address is at the stack pointer.
            let at = (image.checked_sub(X86_FRAME as u64)? & !15).checked_sub(8)?;
            let fp = (image - at) as usize;
            (at, fp + FXSAVE, fp)
        };
        if on_other && at < stack.sp {
            return None;
        }
        let mut bytes = [0; FRAME_MOST];
        let start = places.info;
        put(
            &mut bytes,
            start + SIGINFO_SIGNO,
            &(signal as u32).to_le_bytes(),
        );
        put(&mut bytes, start + SIGINFO_CODE, &info.code.to_le_bytes());
        if info.code != SI_KERNEL {
            let (pid, uid) = (info.pid as u32, GUEST_ID);
            put(&mut bytes, start + SIGINFO_PID, &pid.to_le_bytes());
            put(&mut bytes, start + SIGINFO_UID, &uid.to_le_bytes());
            put(
                &mut bytes,
                start + SIGINFO_STATUS,
                &info.status.to_le_bytes(),
            );
        }
        put(&mut bytes, places.stack, &stack.to_wire(context.sp));
        put(&mut bytes, places.mask, &mask.to_le_bytes());
        for (number, value) in context
            .regs
            .iter()
            .enumerate()
            .take(if arm { 31 } else { 16 })
        {
            put(&mut bytes, places.reg(number), &value.to_le_bytes());
        }
        put(&mut bytes, places.sp, &context.sp.to_le_bytes());
        put(&mut bytes, places.pc, &context.pc.to_le_bytes());
        put(&mut bytes, places.flags, &context.flags.to_le_bytes());
        let (info_at, context_at) = (at + places.info as u64, at + places.context as u64);
        let regs = if arm {
            use linux_abi::aarch64::signal_fp::*;
            put(&mut bytes, fp, &FPSIMD_MAGIC.to_le_bytes());
            put(&mut bytes, fp + 4, &FPSIMD_SIZE.to_le_bytes());
            put(&mut bytes, fp + FPSIMD_FPSR as usize, &context.fp[512..516]);
            put(&mut bytes, fp + FPSIMD_FPCR as usize, &context.fp[516..]);
            put(&mut bytes, fp + FPSIMD_VREGS as usize, &context.fp[..512]);
            let pair = ARM_FRAME;
            put(&mut bytes, pair, &context.regs[29].to_le_bytes());
            put(&mut bytes, pair + 8, &context.regs[30].to_le_bytes());
            let (first, second) = if action.flags & SA_SIGINFO != 0 {
                (info_at, context_at)
            } else {
                (context.regs[1], context.regs[2])
            };
            [
                (0, signal),
                (1, first),
                (2, second),
                (29, at + pair as u64),
                (30, restorer),
            ]
        } else {
            put(&mut bytes, 0, &restorer.to_le_bytes());
            put(&mut bytes, places.fp, &(at + fp as u64).to_le_bytes());
            put(&mut bytes, fp, &context.fp[..FXSAVE]);
            [(0, 0), (4, at), (7, signal), (6, info_at), (2, context_at)]
        };
        Some(Self {
            at,
            len,
            bytes,
            pc: action.handler,
            regs,
        })
    }

    /// Make `context` that with which the handler starts. It keeps every other
    /// register of the program, but no flag: a function expects the direction
    /// flag clear.
    fn enter(&self, context: &mut LoadedContext) {
        (context.pc, context.sp, context.flags) = (self.pc, self.at, 0);
        for (number, value) in self.regs {
            context.regs[number] = value;
        }
    }

    /// The registers of the frame under a stack pointer of `sp` at
    /// `rt_sigreturn`. Returns its mask and its other stack. `None` if it is no
    /// frame that a program can return to.
    fn read(
        enter: &mut LoadedEntry<'_>,
        isa: TargetIsa,
        sp: u64,
        context: &mut LoadedContext,
    ) -> Result<Option<(u64, [u8; STACK_BYTES])>, &'static str> {
        let arm = isa == TargetIsa::Aarch64;
        let places = Places::of(isa);
        let mut bytes = [0; FRAME_MOST];
        // The return to the restorer took the address off the stack.
        let (from, to) = if arm { (0, ARM_FRAME) } else { (8, X86_FRAME) };
        if linux_read_user(enter, sp, &mut bytes[from..to])?.is_err() {
            return Ok(None);
        }
        let count = if arm { 31 } else { 16 };
        for (number, reg) in context.regs[..count].iter_mut().enumerate() {
            *reg = word(&bytes, places.reg(number));
        }
        context.sp = word(&bytes, places.sp);
        context.pc = word(&bytes, places.pc);
        context.flags = word(&bytes, places.flags);
        if arm {
            use linux_abi::aarch64::signal_fp::*;
            let half = |at: usize| word(&bytes, at) as u32;
            if half(places.fp) != FPSIMD_MAGIC || half(places.fp + 4) != FPSIMD_SIZE {
                return Ok(None);
            }
            let at = |offset: u32| places.fp + offset as usize;
            let vregs = at(FPSIMD_VREGS);
            context.fp[..512].copy_from_slice(&bytes[vregs..vregs + 512]);
            put(&mut context.fp, 512, &half(at(FPSIMD_FPSR)).to_le_bytes());
            put(&mut context.fp, 516, &half(at(FPSIMD_FPCR)).to_le_bytes());
        } else {
            let image = word(&bytes, places.fp);
            if linux_read_user(enter, image, &mut context.fp[..FXSAVE])?.is_err() {
                return Ok(None);
            }
        }
        let mut stack = [0; STACK_BYTES];
        stack.copy_from_slice(&bytes[places.stack..places.stack + STACK_BYTES]);
        Ok(Some((word(&bytes, places.mask), stack)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::vec;

    const SP: u64 = 0x1_0000;

    fn context() -> LoadedContext {
        let mut context = LoadedContext {
            pc: 0x40_1000,
            sp: SP + 0x7000,
            flags: 0x246,
            ..LoadedContext::ZERO
        };
        for (number, reg) in context.regs.iter_mut().enumerate() {
            *reg = 0x5A00 + number as u64;
        }
        for (at, byte) in context.fp.iter_mut().enumerate() {
            *byte = at as u8;
        }
        context
    }

    const ACTION: Action = Action {
        handler: 0x40_2000,
        flags: SA_SIGINFO | SA_RESTORER,
        restorer: 0x40_3000,
        mask: 0,
    };
    const DEFAULT_RESTORER: u64 = 0x5E_E000;
    const CHILD: Info = Info {
        code: CLD_EXITED,
        pid: 7,
        status: 3,
    };

    /// A handler finds its arguments where the frames observed on Linux have
    /// them, and the return finds every register again.
    #[test]
    fn fos_m9w0_frame_gives_back_what_it_took() {
        assert_eq!(
            arm_sigreturn_trampoline(),
            Some([
                0x68, 0x11, 0x80, 0xD2, 0x01, 0x00, 0x00, 0xD4, 0x60, 0x00, 0x20, 0xD4
            ])
        );
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let arm = isa == TargetIsa::Aarch64;
            let old = context();
            let other = OtherStack {
                sp: SP + 0x1001,
                size: 0x2000,
            };
            for (flags, stack) in [
                (SA_SIGINFO | SA_RESTORER, OtherStack::default()),
                (SA_SIGINFO | SA_RESTORER, other),
                (SA_SIGINFO | SA_ONSTACK | SA_RESTORER, other),
                (SA_RESTORER, other),
            ] {
                let action = Action { flags, ..ACTION };
                let frame = Frame::build(
                    isa,
                    &old,
                    (SIGCHLD, CHILD),
                    &action,
                    (0xF0F0, stack),
                    arm.then_some(DEFAULT_RESTORER),
                )
                .unwrap();
                let mut new = old;
                frame.enter(&mut new);
                assert_eq!((new.pc, new.flags), (action.handler, 0));
                assert_eq!(new.sp % 16, if arm { 0 } else { 8 });
                let on_other = flags & SA_ONSTACK != 0;
                assert_eq!(other.holds(new.sp), on_other);
                let end = new.sp + frame.len as u64;
                let below = if on_other {
                    other.sp + other.size
                } else if arm {
                    old.sp
                } else {
                    old.sp - RED_ZONE
                };
                assert!(end <= below, "{end:x} {below:x}");
                // Signal, siginfo and context, then the way back.
                let args = if arm { [0, 1, 2] } else { [7, 6, 2] };
                let args = args.map(|number| new.regs[number]);
                assert_eq!(args[0], SIGCHLD);
                let ram_at = |va: u64| (va - new.sp) as usize;
                if flags & SA_SIGINFO != 0 {
                    let info = &frame.bytes[ram_at(args[1])..];
                    assert_eq!(info[..12], [17, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
                    assert_eq!(info[16..28], [7, 0, 0, 0, 0xE8, 3, 0, 0, 3, 0, 0, 0]);
                    assert_eq!(ram_at(args[2]), Places::of(isa).context);
                } else if arm {
                    assert_eq!(args[1..], old.regs[1..3]);
                }
                let back = if arm {
                    new.regs[30]
                } else {
                    word(&frame.bytes, 0)
                };
                assert_eq!(back, action.restorer);

                let mut ram = vec![0u8; 0x8000];
                put(
                    &mut ram,
                    (frame.at - SP) as usize,
                    &frame.bytes[..frame.len],
                );
                let mut enter = |step: LoadedStep<'_>| match step {
                    LoadedStep::ReadUser { va, dst } => {
                        let Some(from) = va.checked_sub(SP).map(|at| at as usize) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        let Some(src) = ram.get(from..from + dst.len()) else {
                            return Ok(LoadedStop::MemoryDenied);
                        };
                        dst.copy_from_slice(src);
                        Ok(LoadedStop::MemoryOk(dst.len()))
                    }
                    _ => Err("reason=loaded_order"),
                };
                let mut found = LoadedContext::ZERO;
                let sp = new.sp + if arm { 0 } else { 8 };
                let (mask, wire) = Frame::read(&mut enter, isa, sp, &mut found)
                    .unwrap()
                    .unwrap();
                assert_eq!(mask, 0xF0F0);
                assert_eq!(OtherStack::from_wire(&wire, 0), Ok(stack));
                let mut want = old;
                if !arm {
                    want.regs[4] = old.sp;
                    want.regs[16..].fill(0);
                    want.fp[FXSAVE..].fill(0);
                }
                assert_eq!(found, want);
                // Nothing there, and on aarch64 nothing that says it is one.
                let low = Frame::read(&mut enter, isa, 0, &mut found).unwrap();
                assert!(low.is_none());
                let blank = Frame::read(&mut enter, isa, SP, &mut found).unwrap();
                assert!(blank.is_none());
            }
            let mut low = old;
            low.sp = 64;
            let none = (0, OtherStack::default());
            assert!(
                Frame::build(
                    isa,
                    &low,
                    (SIGCHLD, CHILD),
                    &ACTION,
                    none,
                    arm.then_some(DEFAULT_RESTORER)
                )
                .is_none()
            );
            // `fos-uspjr`: without `SA_RESTORER`, aarch64 returns through the
            // kernel-supplied trampoline page (and fails closed without one),
            // while x86_64 refuses the frame even with a non-zero `restorer`.
            let no_restorer = Action {
                flags: 0,
                restorer: 0x40_3000,
                ..ACTION
            };
            if arm {
                let built = Frame::build(
                    isa,
                    &old,
                    (SIGCHLD, CHILD),
                    &no_restorer,
                    none,
                    Some(DEFAULT_RESTORER),
                )
                .unwrap();
                let mut entered = old;
                built.enter(&mut entered);
                assert_eq!(entered.regs[30], DEFAULT_RESTORER);
                assert!(
                    Frame::build(isa, &old, (SIGCHLD, CHILD), &no_restorer, none, None).is_none()
                );
            } else {
                assert!(
                    Frame::build(
                        isa,
                        &old,
                        (SIGCHLD, CHILD),
                        &no_restorer,
                        none,
                        Some(DEFAULT_RESTORER),
                    )
                    .is_none()
                );
            }
            // Undersized `SA_ONSTACK` altstack must fail closed instead of underflowing below `sp`.
            let tiny = OtherStack {
                sp: SP + 0x1000,
                size: 64,
            };
            let on_tiny = Action {
                flags: SA_ONSTACK | SA_RESTORER,
                ..ACTION
            };
            assert!(
                Frame::build(
                    isa,
                    &old,
                    (SIGCHLD, CHILD),
                    &on_tiny,
                    (0, tiny),
                    arm.then_some(DEFAULT_RESTORER),
                )
                .is_none()
            );
        }
    }

    /// A child has its parent's actions, a new program only what is ignored,
    /// and one process's end leaves the others theirs.
    #[test]
    fn fos_m9w0_actions_follow_their_process() {
        let budget = &mut AllocBudget::unlimited();
        let ignore = Action {
            handler: SIG_IGN,
            ..Action::default()
        };
        let mut actions = Actions::default();
        assert!(actions.set(4, SIGCHLD, ACTION, budget));
        assert!(actions.set(4, SIGPIPE, ignore, budget));
        assert!(actions.set(4, SIGALRM, Action::default(), budget));
        assert_eq!(actions.0.len(), 2);
        assert!(!actions.reserve(4, &mut AllocBudget::fail_on(1)));
        assert!(actions.reserve(4, budget));
        actions.fork(4, 5);
        actions.exec(5);
        assert_eq!(actions.get(5, SIGCHLD), Action::default());
        assert_eq!(actions.get(5, SIGPIPE), ignore);
        assert_eq!(actions.get(4, SIGCHLD), ACTION);
        actions.end(4);
        assert_eq!(actions.0, [(5, SIGPIPE, ignore)]);
        assert!(!actions.set(5, SIGCHLD, ACTION, &mut AllocBudget::fail_on(1)));
    }

    /// The fifth origin is forgotten, but not its signal, and a signal that
    /// waits already does not wait twice.
    #[test]
    fn fos_m9w0_signals_wait_once() {
        let mut signals = Signals::default();
        for signal in 1..=5 {
            for pid in [signal, 99] {
                let info = Info {
                    pid,
                    ..Info::default()
                };
                signals.add(signal, info);
            }
        }
        assert_eq!(signals.pending, 0b1_1111);
        for signal in 1..=5 {
            let pid = signals.take(signal).pid;
            assert_eq!(pid, if signal == 5 { 0 } else { signal });
        }
        assert_eq!(signals.pending, 0);
        assert!(signals.infos.iter().all(Option::is_none));
    }
}
