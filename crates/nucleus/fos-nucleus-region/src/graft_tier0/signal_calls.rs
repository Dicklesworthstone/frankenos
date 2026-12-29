//! The Linux calls about signals and interval timers, and what a signal does to
//! a process: whether it waits, whether it ends the process, and the frame that
//! a handler starts with. Answered once for every embedding (`fos-guanf`, plan
//! §14.2). The lab and the booted guest each supply a [`Signalled`].
//!
//! A signal acts when its process goes on after a call or after its time was up,
//! so it never finds a program anywhere else. No process can be stopped, and a
//! fault ends its process whatever handler it has.
//!
//! What these calls do at their edges was asked of a running Linux. The
//! questions and the answers are in `linux_calls.rs`.

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{CollectionError, FallibleVec};

use super::calls::{Program, from_sigset, to_sigset, to_timeval};
use super::linux_abi::{
    Syscall, aarch64,
    common::{
        altstack::{STACK_FLAGS, STACK_SIZE, STACK_SP},
        errno::{EAGAIN, EINTR, EINVAL, ENOMEM, EPERM, ESRCH},
        itimer::{ITIMER_PROF, ITIMER_REAL, ITIMER_VIRTUAL},
        layout::{itimerval, kernel_sigset, timeval},
        msg::MSG_NOSIGNAL,
        sa_flag::{
            SA_EXPOSE_TAGBITS, SA_NOCLDSTOP, SA_NOCLDWAIT, SA_NODEFER, SA_ONSTACK, SA_RESETHAND,
            SA_RESTART, SA_RESTORER, SA_SIGINFO,
        },
        si_code::{CLD_EXITED, CLD_KILLED, SI_KERNEL, SI_TKILL, SI_USER},
        sig_handler::{SIG_DFL, SIG_IGN},
        sigaction::{SIGACTION_FLAGS, SIGACTION_HANDLER, SIGACTION_MASK, SIGACTION_RESTORER},
        siginfo::{
            SIGINFO_CODE, SIGINFO_PID, SIGINFO_SIGNO, SIGINFO_SIZE, SIGINFO_STATUS, SIGINFO_UID,
        },
        sigmask::{SIG_BLOCK, SIG_SETMASK, SIG_UNBLOCK},
        signal::{
            SIGALRM, SIGBUS, SIGCHLD, SIGCONT, SIGFPE, SIGILL, SIGKILL, SIGPIPE, SIGPROF, SIGRTMIN,
            SIGSEGV, SIGSTOP, SIGSYS, SIGTRAP, SIGTSTP, SIGTTIN, SIGTTOU, SIGURG, SIGVTALRM,
            SIGWINCH,
        },
        ss_flag::{SS_AUTODISARM, SS_DISABLE, SS_ONSTACK},
        timer_flag::TIMER_ABSTIME,
    },
    x86_64,
};
use super::process_calls::{CpuTime, names};
use super::wait_calls::Clock;
use crate::elf_loader::TargetIsa;

/// The signals there are, from 1 up.
const SIGNALS: u64 = SET_BYTES * u8::BITS as u64;
/// The bytes of a set of signals, which every call but `rt_sigpending` has to name.
const SET_BYTES: u64 = kernel_sigset::STRIDE as u64;

const fn bit(signal: u64) -> u64 {
    1 << (signal - 1)
}

/// No process can block, ignore or handle these.
const ALWAYS: u64 = bit(SIGKILL) | bit(SIGSTOP);
/// What `signal(7)` says is ignored by default, and what stops a process. All
/// others end it.
const IGNORED: u64 = bit(SIGCHLD) | bit(SIGCONT) | bit(SIGURG) | bit(SIGWINCH);
const STOPS: u64 = bit(SIGSTOP) | OF_A_TERMINAL;
/// These stop no process in an orphaned group: they are discarded (POSIX.1-2017, XSH
/// 2.4.3). The one group of an instance is orphaned: its first process leads its only
/// session, and is a child of process 1, which is outside of that.
const OF_A_TERMINAL: u64 = bit(SIGTSTP) | bit(SIGTTIN) | bit(SIGTTOU);
/// What a faulty instruction sends. Of several that wait, these are taken first.
const FAULTS: u64 =
    bit(SIGILL) | bit(SIGTRAP) | bit(SIGBUS) | bit(SIGFPE) | bit(SIGSEGV) | bit(SIGSYS);

/// How many signals may wait for the processes of one user (`RLIMIT_SIGPENDING`).
/// POSIX asks for 32 at least.
pub const MOST_WAITING: u64 = 64;

fn word(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(core::array::from_fn(|i| bytes[at + i]))
}

fn put(bytes: &mut [u8], at: usize, value: &[u8]) {
    bytes[at..at + value.len()].copy_from_slice(value);
}

/// What a process does about one signal, as it told `rt_sigaction`.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Action {
    handler: u64,
    flags: u64,
    restorer: u64,
    mask: u64,
}

const ACTION_BYTES: usize = SIGACTION_MASK + kernel_sigset::STRIDE;

impl Action {
    /// The flags that mean something. A program sees by this which there are, as
    /// the others are gone when it asks for its action again.
    const FLAGS: u64 = SA_NOCLDSTOP
        | SA_NOCLDWAIT
        | SA_SIGINFO
        | SA_EXPOSE_TAGBITS
        | SA_RESTORER
        | SA_ONSTACK
        | SA_RESTART
        | SA_NODEFER
        | SA_RESETHAND;

    fn from_wire(wire: &[u8; ACTION_BYTES]) -> Self {
        Self {
            handler: word(wire, SIGACTION_HANDLER),
            flags: word(wire, SIGACTION_FLAGS) & Self::FLAGS,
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

/// What a handler may learn about where a signal came from. Nobody knows it of one
/// that came when too many waited: then all of it is zero.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Origin {
    code: i32,
    pid: u64,
    uid: u32,
    status: u32,
}

/// To whom a signal goes. A process is its only thread here, but what goes to the one
/// waits beside what goes to the other, and that of the thread is taken first.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum To {
    /// From `tkill`, or for what a call of its own did.
    Thread,
    Process,
}

/// A signal with its origin. A process key is a PID, a thread key a TID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Waiting {
    target: u64,
    to: To,
    signal: u64,
    origin: Origin,
}

/// What the processes of a zone share, who all have the same user: the actions
/// that are not the default, and the signals that wait with their origins, the
/// oldest first.
#[derive(Debug, Default)]
pub struct ZoneSignals {
    actions: FallibleVec<(u64, u64, Action)>,
    waiting: FallibleVec<Waiting>,
}

impl ZoneSignals {
    /// Those of a zone without a process.
    pub const fn new() -> Self {
        Self {
            actions: FallibleVec::new(),
            waiting: FallibleVec::new(),
        }
    }

    /// Make room for all signals that can wait for so many processes, before the last
    /// of them starts. Over the limit each that is no real-time signal still waits once
    /// for each process, and that of a broken pipe once more for its thread. `SIGCONT`
    /// takes no room of its own, as it never waits beside those that stop a process.
    pub fn make_room(
        &mut self,
        processes: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        let over = (SIGRTMIN - 1) as usize;
        let most = MOST_WAITING as usize + over * processes;
        let more = most.saturating_sub(self.waiting.len());
        self.waiting.try_reserve(more, budget)
    }

    fn action(&self, pid: u64, signal: u64) -> Action {
        let own = self.actions.as_slice().iter();
        let mut own = own.filter(|own| (own.0, own.1) == (pid, signal));
        own.next().map_or_else(Action::default, |own| own.2)
    }

    /// Set the action. The default takes no room.
    fn set_action(
        &mut self,
        pid: u64,
        signal: u64,
        action: Action,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        let own = self.actions.as_slice().iter();
        let at = own
            .enumerate()
            .find(|(_, own)| (own.0, own.1) == (pid, signal))
            .map(|(at, _)| at);
        match at.and_then(|at| self.actions.get_mut(at)) {
            Some(own) => own.2 = action,
            None if action == Action::default() => {}
            None => self.actions.try_push((pid, signal, action), budget)?,
        }
        Ok(())
    }

    /// Whether `signal` does nothing to the process `pid`.
    fn ignores(&self, pid: u64, signal: u64) -> bool {
        match self.action(pid, signal).handler {
            SIG_IGN => true,
            SIG_DFL => IGNORED & bit(signal) != 0,
            _ => false,
        }
    }

    /// The signals in `set` that the process `pid` goes on after as before: those that
    /// it ignores, and those of a terminal that it does not catch.
    fn without_effect(&self, pid: u64, set: u64) -> u64 {
        (1..=SIGNALS)
            .map(|signal| (signal, set & bit(signal)))
            .filter(|&(signal, bit)| {
                let action = self.action(pid, signal);
                bit != 0
                    && (self.ignores(pid, signal)
                        || OF_A_TERMINAL & bit != 0 && action.handler == SIG_DFL)
            })
            .fold(0, |without, (_, bit)| without | bit)
    }

    /// Whether a signal that does something waits for the process `pid`, whose
    /// signals these are.
    pub fn acts(&self, pid: u64, signals: &Signals) -> bool {
        let open = signals.waiting() & !signals.mask;
        open & !self.without_effect(pid, open) != 0
    }

    /// Give `child` the actions of `parent`, as the last of so many processes. If
    /// there is no room for it, nothing changes.
    pub fn fork(
        &mut self,
        parent: u64,
        child: u64,
        processes: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        self.make_room(processes, budget)?;
        let own = |own: &&(u64, u64, Action)| own.0 == parent;
        let count = self.actions.as_slice().iter().filter(own).count();
        self.actions.try_reserve(count, budget)?;
        for at in 0..self.actions.len() {
            if let Some(&(owner, signal, action)) = self.actions.get(at)
                && owner == parent
            {
                self.actions.try_push((child, signal, action), budget)?;
            }
        }
        Ok(())
    }

    /// The process `pid` starts another program: it keeps ignoring what it ignored.
    pub fn exec(&mut self, pid: u64) {
        let keeps = |own: &(u64, u64, Action)| own.0 != pid || own.2.handler == SIG_IGN;
        self.actions.retain(keeps);
        for at in 0..self.actions.len() {
            if let Some(own) = self.actions.get_mut(at)
                && own.0 == pid
            {
                own.2 = Action {
                    handler: SIG_IGN,
                    ..Action::default()
                };
            }
        }
    }

    /// A single task left the group. Do not discard process-directed signals
    /// even when the task that exited was the group leader.
    pub fn end_thread(&mut self, tid: u64) {
        self.waiting
            .retain(|of| of.to != To::Thread || of.target != tid);
    }

    /// The surviving task assumes the leader's ID on exec.
    pub fn lead(&mut self, tid: u64, pid: u64) {
        for at in 0..self.waiting.len() {
            if let Some(of) = self.waiting.get_mut(at)
                && of.to == To::Thread
                && of.target == tid
            {
                of.target = pid;
            }
        }
    }

    /// The process `pid` ended.
    pub fn end(&mut self, pid: u64) {
        self.actions.retain(|own| own.0 != pid);
        self.waiting.retain(|of| of.target != pid);
    }

    /// The signals that the process `pid` ignores, and those it catches.
    pub fn shown(&self, pid: u64) -> [u64; 2] {
        let mut sets = [0; 2];
        for (_, signal, action) in self.actions.as_slice().iter().filter(|own| own.0 == pid) {
            match action.handler {
                SIG_DFL => {}
                SIG_IGN => sets[0] |= bit(*signal),
                _ => sets[1] |= bit(*signal),
            }
        }
        sets
    }
}

/// The stack for the handlers that ask for another. It has no bytes if there
/// is none.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct OtherStack {
    sp: u64,
    size: u64,
    /// Whether there is none while a handler runs (`SS_AUTODISARM`).
    disarms: bool,
}

const STACK_BYTES: usize = STACK_SIZE + 8;

impl OtherStack {
    fn holds(self, sp: u64) -> bool {
        sp.checked_sub(self.sp).is_some_and(|at| at < self.size)
    }

    /// As a frame has it, which does not say whether the program was on it.
    fn to_wire(self) -> [u8; STACK_BYTES] {
        let flags = if self.size == 0 { SS_DISABLE } else { 0 };
        self.with_flags(flags)
    }

    /// As `sigaltstack` tells it to a program whose stack pointer is `sp`.
    fn shown_at(self, sp: u64) -> [u8; STACK_BYTES] {
        if self.holds(sp) {
            self.with_flags(SS_ONSTACK)
        } else {
            self.to_wire()
        }
    }

    fn with_flags(self, flags: u32) -> [u8; STACK_BYTES] {
        let flags = flags | if self.disarms { SS_AUTODISARM } else { 0 };
        let mut wire = [0; STACK_BYTES];
        put(&mut wire, STACK_SP, &self.sp.to_le_bytes());
        put(&mut wire, STACK_FLAGS, &flags.to_le_bytes());
        put(&mut wire, STACK_SIZE, &self.size.to_le_bytes());
        wire
    }

    /// The stack that a program names, where one has to have `least` bytes.
    fn from_wire(wire: &[u8], least: u64) -> Result<Self, i64> {
        let flags = word(wire, STACK_FLAGS) as u32;
        let stack = Self {
            sp: word(wire, STACK_SP),
            size: word(wire, STACK_SIZE),
            disarms: flags & SS_AUTODISARM != 0,
        };
        match flags & !SS_AUTODISARM {
            SS_DISABLE => Ok(Self {
                sp: 0,
                size: 0,
                ..stack
            }),
            0 | SS_ONSTACK if stack.size < least => Err(-ENOMEM),
            0 | SS_ONSTACK => Ok(stack),
            _ => Err(-EINVAL),
        }
    }
}

/// The least bytes a stack for handlers may have.
fn least_stack(isa: TargetIsa) -> u64 {
    let least = match isa {
        TargetIsa::X86_64 => x86_64::altstack::MINSIGSTKSZ,
        TargetIsa::Aarch64 => aarch64::altstack::MINSIGSTKSZ,
    };
    least as u64
}

/// An interval timer, in nanoseconds of the clock that it goes by.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Timer {
    /// When it rings next, if it does.
    at: Option<u64>,
    /// How long after that it rings again, or zero.
    every: u64,
}

impl Timer {
    /// Whether it has rung by `now`. It rings once however often it was due.
    fn rang(&mut self, now: u64) -> bool {
        let Some(at) = self.at.filter(|&at| at <= now) else {
            return false;
        };
        let missed = (now - at).checked_div(self.every);
        // It stops for good if its next time is after the end of all time.
        self.at = missed
            .and_then(|missed| missed.checked_add(1)?.checked_mul(self.every))
            .and_then(|later| at.checked_add(later));
        true
    }

    /// The time until it rings, and after that. `getitimer(2)` shows no time for one
    /// that does not ring, so one that does has a microsecond left at least.
    fn left(self, now: u64) -> (u64, u64) {
        let left = self.at.map(|at| at.saturating_sub(now).max(NS_PER_US));
        (left.unwrap_or(0), self.every)
    }
}

/// The signals of one process.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Signals {
    /// Those it blocks.
    mask: u64,
    /// Those it blocked before the call it is in, if that blocks others until it
    /// returns.
    before: Option<u64>,
    /// Those that wait for its thread and for itself ([`To`]), some of them more than
    /// once.
    pending: [u64; 2],
    stack: OtherStack,
    /// By the machine's clock.
    alarm: Timer,
    /// By its own time in the program, and by all its own time.
    program_time: Timer,
    own_time: Timer,
}

impl Signals {
    /// CLONE_VM siblings inherit the mask, with no alternate stack, saved
    /// mask or pending task signal. Timers and actions belong to the group.
    #[must_use]
    pub fn sibling(&self) -> Self {
        Self {
            mask: self.mask,
            ..Self::default()
        }
    }

    /// Only the private half of a parked task's state travels with it.
    pub fn switch(&mut self, next: &mut Self) {
        core::mem::swap(&mut self.mask, &mut next.mask);
        core::mem::swap(&mut self.before, &mut next.before);
        core::mem::swap(&mut self.stack, &mut next.stack);
        core::mem::swap(
            &mut self.pending[To::Thread as usize],
            &mut next.pending[To::Thread as usize],
        );
    }

    /// Those of a child it forks: nothing waits for that yet, and no timer runs.
    #[must_use]
    pub fn fork(self) -> Self {
        Self {
            mask: self.mask,
            stack: self.stack,
            ..Self::default()
        }
    }

    /// The process starts another program. What waits still waits, and its timers
    /// go on.
    pub fn exec(&mut self) {
        self.stack = OtherStack::default();
    }

    /// The signals that wait for its thread, those that wait for itself, and those that
    /// are blocked.
    pub const fn shown(&self) -> [u64; 3] {
        let [thread, process] = self.pending;
        [thread, process, self.mask]
    }

    const fn waiting(&self) -> u64 {
        let [thread, process] = self.pending;
        thread | process
    }

    /// When its timer on the machine's clock rings next.
    pub const fn next_alarm(&self) -> Option<u64> {
        self.alarm.at
    }

    /// Whether a timer runs that goes by its own time.
    pub const fn counts_time(&self) -> bool {
        self.program_time.at.is_some() || self.own_time.at.is_some()
    }

    fn timer(&mut self, of: Which) -> &mut Timer {
        match of {
            Which::Alarm => &mut self.alarm,
            Which::ProgramTime => &mut self.program_time,
            Which::OwnTime => &mut self.own_time,
        }
    }
}

/// A process that has not ended, whom a signal can be sent to.
pub struct Addressee<'a> {
    pub pid: u64,
    pub tid: u64,
    pub signals: &'a mut Signals,
    /// How many signals may wait for its user before one more is too many for it.
    pub most: u64,
    pub zone: &'a mut ZoneSignals,
}

impl Addressee<'_> {
    fn target(&self, to: To) -> u64 {
        match to {
            To::Thread => self.tid,
            To::Process => self.pid,
        }
    }

    /// Send it `signal`. One that does nothing is gone at once, unless the process
    /// blocks it: it may yet change its mind. Only `tkill` is told that too many
    /// wait, and only for a real-time signal. All others wait at least once, though
    /// maybe without an origin.
    fn send(&mut self, to: To, signal: u64, origin: Origin) -> Result<(), i64> {
        // Those that stop a process and the one that lets it go on push each other
        // out, also when the new one does nothing.
        if signal == SIGCONT {
            self.forget(STOPS);
        } else if STOPS & bit(signal) != 0 {
            self.forget(bit(SIGCONT));
        }
        let open = bit(signal) & !self.signals.mask;
        if self.zone.without_effect(self.pid, open) != 0 {
            return Ok(());
        }
        let queues = signal >= SIGRTMIN;
        if self.signals.pending[to as usize] & bit(signal) != 0 && !queues {
            return Ok(());
        }
        let by_tkill = origin.code == SI_TKILL;
        let over = self.zone.waiting.len() as u64 >= self.most;
        let waiting = Waiting {
            target: self.target(to),
            to,
            signal,
            origin,
        };
        let kept = if over && (queues || by_tkill) {
            false
        } else {
            // The room was made when its process began, so nothing is charged.
            let room = self.zone.waiting.len() < self.zone.waiting.capacity();
            let free = &mut AllocBudget::unlimited();
            room && self.zone.waiting.try_push(waiting, free).is_ok()
        };
        if !kept && queues && by_tkill {
            return Err(-EAGAIN);
        }
        self.signals.pending[to as usize] |= bit(signal);
        Ok(())
    }

    /// Send it a signal that nothing is told of if it cannot wait with its origin.
    fn tell(&mut self, to: To, signal: u64, origin: Origin) {
        let sent = self.send(to, signal, origin);
        debug_assert!(sent.is_ok(), "only tkill is refused");
    }

    /// None of the signals in `set` waits any more, whoever they were sent to.
    fn forget(&mut self, set: u64) {
        for pending in &mut self.signals.pending {
            *pending &= !set;
        }
        let keys = [self.tid, self.pid];
        let kept = |waiting: &Waiting| {
            waiting.target != keys[waiting.to as usize] || set & bit(waiting.signal) == 0
        };
        self.zone.waiting.retain(kept);
    }

    /// The oldest `signal` waits no longer. Returns its origin.
    fn take(&mut self, to: To, signal: u64) -> Origin {
        let target = self.target(to);
        let all = self.zone.waiting.as_slice().iter().enumerate();
        let mut own = all.filter(|(_, of)| (of.target, of.to, of.signal) == (target, to, signal));
        let first = own.next().map(|(at, waiting)| (at, waiting.origin));
        if own.next().is_none() {
            self.signals.pending[to as usize] &= !bit(signal);
        }
        let Some((at, origin)) = first else {
            return Origin::default();
        };
        let taken = self.zone.waiting.try_remove_range(at..at + 1);
        debug_assert!(taken.is_ok(), "it was there");
        origin
    }

    /// The next signal that does something to it.
    fn next(&mut self) -> Option<(u64, Origin)> {
        self.set_mask(self.signals.mask);
        // Nothing runs before the one that ends it for certain.
        let order = [bit(SIGKILL), u64::MAX].map(|of| [(of, To::Thread), (of, To::Process)]);
        for (of, to) in order.into_iter().flatten() {
            let open = self.signals.pending[to as usize] & !self.signals.mask & of;
            let first = if open & FAULTS != 0 {
                open & FAULTS
            } else {
                open
            };
            if first != 0 {
                let signal = u64::from(first.trailing_zeros()) + 1;
                return Some((signal, self.take(to, signal)));
            }
        }
        None
    }

    /// Block just the signals in `mask`. Those that waited for that and do nothing
    /// are gone.
    fn set_mask(&mut self, mask: u64) {
        self.signals.mask = mask & !ALWAYS;
        let open = self.signals.waiting() & !self.signals.mask;
        let nothing = self.zone.without_effect(self.pid, open);
        if nothing != 0 {
            self.forget(nothing);
        }
    }

    /// Block `signals` instead until the call returns that it is in. One that is made
    /// again does so once.
    pub fn block(&mut self, signals: u64) {
        self.signals.before.get_or_insert(self.signals.mask);
        self.set_mask(signals);
    }

    /// The call returned for which it blocked others, if it did.
    pub fn waited(&mut self) {
        if let Some(before) = self.signals.before.take() {
            self.set_mask(before);
        }
    }

    /// A call of its own wrote to what nobody reads. `uid` is its user.
    pub fn broken_pipe(&mut self, uid: u32) {
        let origin = Origin {
            code: SI_USER,
            pid: self.pid,
            uid,
            status: 0,
        };
        self.tell(To::Thread, SIGPIPE, origin);
    }

    /// Its child `pid` of the user `uid` ended with `status`. Returns whether it may
    /// still wait for that child. If it ignores the signal, that does not even wait
    /// for it while it is blocked, as any other would.
    pub fn child_ended(&mut self, (pid, uid): (u64, u32), status: u32) -> bool {
        let action = self.zone.action(self.pid, SIGCHLD);
        if action.handler == SIG_IGN {
            return false;
        }
        let (code, status) = match status & 0x7F {
            0 => (CLD_EXITED, status >> 8),
            signal => (CLD_KILLED, signal),
        };
        let origin = Origin {
            code,
            pid,
            uid,
            status,
        };
        self.tell(To::Process, SIGCHLD, origin);
        action.flags & SA_NOCLDWAIT == 0
    }

    /// The machine's clock shows `now`.
    pub fn at_time(&mut self, now: u64) {
        self.ring(Which::Alarm, now);
    }

    /// It has used so much time of its own by now.
    pub fn has_used(&mut self, used: CpuTime) {
        for which in [Which::ProgramTime, Which::OwnTime] {
            self.ring(which, which.of(used));
        }
    }

    fn ring(&mut self, which: Which, now: u64) {
        if self.signals.timer(which).rang(now) {
            let origin = Origin {
                code: SI_KERNEL,
                ..Origin::default()
            };
            self.tell(To::Process, which.signal(), origin);
        }
    }
}

/// A process of the zone, as `kill` sees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Peer {
    pub pid: u64,
    pub group: u64,
}

/// The process that runs, with its program in its memory, and the others of its
/// zone.
pub trait Signalled: Program {
    fn own(&mut self) -> Addressee<'_>;

    /// The process `pid`, if there is one that has not ended.
    fn addressee(&mut self, pid: u64) -> Option<Addressee<'_>>;

    /// A live task of this zone. Its PID need not be its TID.
    fn task(&mut self, tid: u64) -> Option<Addressee<'_>>;

    /// Its user, which is that of all the others.
    fn uid(&self) -> u32;

    /// Its process group.
    fn group(&self) -> u64;

    /// All processes of the zone, also those that ended and were not waited for.
    fn peers(&self) -> impl Iterator<Item = Peer>;

    /// The nanoseconds since the machine started. Every timer that is due by then
    /// has rung.
    fn now(&mut self) -> Result<u64, Self::Stop>;

    /// The time it has used up to now, without that of its children.
    fn used(&mut self) -> Result<CpuTime, Self::Stop>;

    /// Its stack pointer.
    fn stack_pointer(&mut self) -> Result<u64, Self::Stop>;

    /// Where a handler returns to whose action does not say it. Only aarch64 has
    /// such a place.
    fn restorer(&mut self) -> Option<u64>;
}

/// What comes of a call of this group.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Return(i64),
    /// It would stop a process, which nothing here can. No signal was sent.
    Stops,
}

/// `tkill` and `tgkill` select exactly one live task, including when
/// probing with signal zero. A process group ID is not a thread group ID.
fn tkill<S: Signalled>(process: &mut S, pid: Option<u64>, tid: u64, signal: u64) -> Outcome {
    let origin = Origin {
        code: SI_TKILL,
        pid: process.own().pid,
        uid: process.uid(),
        status: 0,
    };
    let Some(mut task) = process.task(tid) else {
        return Outcome::Return(-ESRCH);
    };
    if pid.is_some_and(|pid| pid != task.pid) {
        return Outcome::Return(-ESRCH);
    }
    let owner_pid = task.pid;
    let same_thread = task.tid == owner_pid;
    match signal {
        0 => Outcome::Return(0),
        SIGSTOP => Outcome::Stops,
        n if n > SIGNALS => Outcome::Return(-EINVAL),
        SIGKILL if !same_thread => {
            // `SIGKILL` is unblockable and kills the entire thread group: deliver
            // process-wide on the group owner so the live thread observes it
            // immediately and `execve` cannot erase it by retiring parked siblings.
            let Some(mut owner) = process.addressee(owner_pid) else {
                return Outcome::Return(-ESRCH);
            };
            Outcome::Return(owner.send(To::Process, SIGKILL, origin).err().unwrap_or(0))
        }
        _ => Outcome::Return(task.send(To::Thread, signal, origin).err().unwrap_or(0)),
    }
}

/// `kill`: `to` names the processes as it does for `wait4`.
fn kill<S: Signalled>(process: &mut S, to: i32, signal: u64) -> Outcome {
    let (own, uid, group) = (process.own().pid, process.uid(), process.group());
    let meant =
        |peer: &Peer| names(to, group, (peer.pid, peer.group)) && !(to == -1 && peer.pid == own);
    if !process.peers().any(|peer| meant(&peer)) {
        return Outcome::Return(-ESRCH);
    }
    if signal > SIGNALS {
        return Outcome::Return(-EINVAL);
    }
    if signal == 0 {
        return Outcome::Return(0);
    }
    // All or none of them.
    let count = process.peers().count();
    for sends in [false, true] {
        for at in 0..count {
            let peer = process.peers().nth(at).filter(meant);
            let Some(mut to) = peer.and_then(|peer| process.addressee(peer.pid)) else {
                continue;
            };
            if sends {
                let origin = Origin {
                    code: SI_USER,
                    pid: own,
                    uid,
                    status: 0,
                };
                // Only a single one is ever refused.
                if let Err(errno) = to.send(To::Process, signal, origin) {
                    return Outcome::Return(errno);
                }
            } else if signal == SIGSTOP {
                return Outcome::Stops;
            }
        }
    }
    Outcome::Return(0)
}

/// The calls about signals that return at once, or `None` for any other.
#[inline(never)]
pub fn answer<S: Signalled>(
    process: &mut S,
    call: Syscall,
    args: [u64; 6],
    budget: &mut AllocBudget,
) -> Result<Option<Outcome>, S::Stop> {
    let signal = |arg: u64| u64::from(arg as u32);
    // Both pid_t arguments are signed, strictly positive, 32-bit IDs.
    let thread = |id: u64| (id as i32 > 0).then_some(u64::from(id as u32));
    let value = match call {
        Syscall::Kill => {
            return Ok(Some(kill(process, args[0] as i32, signal(args[1]))));
        }
        Syscall::Tkill => match thread(args[0]) {
            Some(id) => return Ok(Some(tkill(process, None, id, signal(args[1])))),
            None => -EINVAL,
        },
        Syscall::Tgkill => match (thread(args[0]), thread(args[1])) {
            (Some(group), Some(id)) => {
                return Ok(Some(tkill(process, Some(group), id, signal(args[2]))));
            }
            _ => -EINVAL,
        },
        Syscall::RtSigaction => rt_sigaction(process, args, budget)?,
        Syscall::RtSigprocmask => rt_sigprocmask(process, args)?,
        Syscall::RtSigpending if args[1] > SET_BYTES => -EINVAL,
        // No bytes need no memory, and fewer than all are the first of them.
        Syscall::RtSigpending if args[1] == 0 => 0,
        Syscall::RtSigpending => {
            let signals = &process.own().signals;
            let waiting = to_sigset(signals.waiting() & signals.mask);
            told(process.write(args[0], &waiting[..args[1] as usize])?)
        }
        Syscall::Sigaltstack => sigaltstack(process, args[0], args[1])?,
        Syscall::Setitimer => itimer(process, args[0], Some(args[1]), args[2])?,
        Syscall::Getitimer => itimer(process, args[0], None, args[1])?,
        Syscall::Alarm => {
            let after = signal(args[0]) * NS;
            let (left, _) = set_timer(process, Which::Alarm, Some((after, 0)))?;
            // To the nearest second, and never none if there is any.
            let seconds = left.saturating_add(NS / 2) / NS;
            seconds.max(u64::from(left != 0)) as i64
        }
        _ => return Ok(None),
    };
    Ok(Some(Outcome::Return(value)))
}

/// What a call returns that is done once its last write is.
fn told(wrote: Result<(), i64>) -> i64 {
    wrote.err().unwrap_or(0)
}

/// The new action is read first and stays if the old one cannot be written.
fn rt_sigaction<S: Signalled>(
    process: &mut S,
    [signal, new_va, old_va, size, ..]: [u64; 6],
    budget: &mut AllocBudget,
) -> Result<i64, S::Stop> {
    if size != SET_BYTES {
        return Ok(-EINVAL);
    }
    let mut wire = [0; ACTION_BYTES];
    if new_va != 0
        && let Err(errno) = process.read(new_va, &mut wire)?
    {
        return Ok(errno);
    }
    let signal = u64::from(signal as u32);
    if !(1..=SIGNALS).contains(&signal) || new_va != 0 && ALWAYS & bit(signal) != 0 {
        return Ok(-EINVAL);
    }
    let mut own = process.own();
    let old = own.zone.action(own.pid, signal);
    if new_va != 0 {
        let new = Action::from_wire(&wire);
        if own.zone.set_action(own.pid, signal, new, budget).is_err() {
            return Ok(-ENOMEM);
        }
        if own.zone.ignores(own.pid, signal) {
            own.forget(bit(signal));
        }
    }
    if old_va == 0 {
        return Ok(0);
    }
    Ok(told(process.write(old_va, &old.to_wire())?))
}

/// The same for the signals that are blocked. How the new ones are meant matters only
/// if there are any.
fn rt_sigprocmask<S: Signalled>(
    process: &mut S,
    [how, new_va, old_va, size, ..]: [u64; 6],
) -> Result<i64, S::Stop> {
    if size != SET_BYTES {
        return Ok(-EINVAL);
    }
    let old = process.own().signals.mask;
    if new_va != 0 {
        let mut wire = [0; kernel_sigset::STRIDE];
        if let Err(errno) = process.read(new_va, &mut wire)? {
            return Ok(errno);
        }
        let set = from_sigset(&wire);
        let mask = match u64::from(how as u32) {
            SIG_BLOCK => old | set,
            SIG_UNBLOCK => old & !set,
            SIG_SETMASK => set,
            _ => return Ok(-EINVAL),
        };
        process.own().set_mask(mask);
    }
    if old_va == 0 {
        return Ok(0);
    }
    Ok(told(process.write(old_va, &to_sigset(old))?))
}

/// No program can change the stack that it is on.
fn sigaltstack<S: Signalled>(process: &mut S, new_va: u64, old_va: u64) -> Result<i64, S::Stop> {
    let (isa, sp) = (process.isa(), process.stack_pointer()?);
    let old = process.own().signals.stack;
    if new_va != 0 {
        let mut wire = [0; STACK_BYTES];
        if let Err(errno) = process.read(new_va, &mut wire)? {
            return Ok(errno);
        }
        if old.holds(sp) {
            return Ok(-EPERM);
        }
        match OtherStack::from_wire(&wire, least_stack(isa)) {
            Ok(stack) => process.own().signals.stack = stack,
            Err(errno) => return Ok(errno),
        }
    }
    if old_va == 0 {
        return Ok(0);
    }
    Ok(told(process.write(old_va, &old.shown_at(sp))?))
}

const NS: u64 = 1_000_000_000;
const NS_PER_US: u64 = 1_000;

/// One of the interval timers of a process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Which {
    Alarm,
    ProgramTime,
    OwnTime,
}

impl Which {
    /// The one that a program means by `number`, which is an `int`.
    fn named(number: u64) -> Option<Self> {
        match u64::from(number as u32) {
            ITIMER_REAL => Some(Self::Alarm),
            ITIMER_VIRTUAL => Some(Self::ProgramTime),
            ITIMER_PROF => Some(Self::OwnTime),
            _ => None,
        }
    }

    const fn signal(self) -> u64 {
        match self {
            Self::Alarm => SIGALRM,
            Self::ProgramTime => SIGVTALRM,
            Self::OwnTime => SIGPROF,
        }
    }

    /// What its clock shows for a process that has used so much time.
    const fn of(self, used: CpuTime) -> u64 {
        match self {
            Self::OwnTime => used.user_ns.saturating_add(used.system_ns),
            _ => used.user_ns,
        }
    }
}

/// Set the timer to ring after the first of these times and then after each of the
/// second, or not at all if the first is zero. Returns both as they were.
fn set_timer<S: Signalled>(
    process: &mut S,
    which: Which,
    new: Option<(u64, u64)>,
) -> Result<(u64, u64), S::Stop> {
    let now = if which == Which::Alarm {
        process.now()?
    } else {
        let used = process.used()?;
        process.own().has_used(used);
        which.of(used)
    };
    let own = process.own();
    let timer = own.signals.timer(which);
    let old = timer.left(now);
    if let Some((after, every)) = new {
        *timer = Timer {
            at: (after != 0).then(|| now.saturating_add(after)),
            // Only the one on the machine's clock forgets this when it is off.
            every: if after == 0 && which == Which::Alarm {
                0
            } else {
                every
            },
        };
    }
    Ok(old)
}

/// `setitimer` and `getitimer`. The new times are read first, and stay if the old
/// ones cannot be written. A program that names no new ones turns the timer off.
fn itimer<S: Signalled>(
    process: &mut S,
    which: u64,
    new_va: Option<u64>,
    old_va: u64,
) -> Result<i64, S::Stop> {
    // Each is a time between and then a time until, in seconds and microseconds.
    let mut wire = [0; itimerval::STRIDE];
    if let Some(va) = new_va.filter(|&va| va != 0)
        && let Err(errno) = process.read(va, &mut wire)?
    {
        return Ok(errno);
    }
    let time = |value: [u8; timeval::STRIDE]| {
        let seconds = i64::from_le_bytes(timeval::TV_SEC.read(&value));
        let micros = u64::from_le_bytes(timeval::TV_USEC.read(&value));
        let valid = seconds >= 0 && micros < NS / NS_PER_US;
        // No timer runs longer than an `i64` has nanoseconds.
        let all =
            i128::from(seconds) * i128::from(NS) + i128::from(micros * u64::from(valid)) * 1000;
        valid.then_some(all.min(i128::from(i64::MAX)) as u64)
    };
    let every = time(itimerval::IT_INTERVAL.read(&wire));
    let after = time(itimerval::IT_VALUE.read(&wire));
    let (Some(which), Some(every), Some(after)) = (Which::named(which), every, after) else {
        return Ok(-EINVAL);
    };
    let (left, between) = set_timer(process, which, new_va.map(|_| (after, every)))?;
    if new_va.is_some() && old_va == 0 {
        return Ok(0);
    }
    itimerval::IT_INTERVAL.write(&mut wire, to_timeval(between));
    itimerval::IT_VALUE.write(&mut wire, to_timeval(left));
    Ok(told(process.write(old_va, &wire)?))
}

/// What is at [`Signalled::restorer`] on aarch64 (`fos-uspjr`): `movz x8,
/// #<rt_sigreturn>; svc #0; brk #3`. The number is looked up, as no call number is
/// written by hand (plan §32.7).
pub fn arm_restorer() -> Option<[u8; 12]> {
    let number = (0..512).find(|&nr| aarch64::lookup(nr) == Some(Syscall::RtSigreturn))?;
    let code = [
        0xD280_0008 | (u32::try_from(number).ok()? << 5),
        0xD400_0001,
        0xD420_0060,
    ]
    .map(u32::to_le_bytes);
    code.as_flattened().first_chunk().copied()
}

/// Whether a `call` that failed for want of a reader also signals.
pub fn signals_broken_pipe(call: Syscall, args: [u64; 6]) -> bool {
    match call {
        Syscall::Write | Syscall::Writev => true,
        Syscall::Sendto => args[3] & MSG_NOSIGNAL == 0,
        Syscall::Sendmsg => args[2] & MSG_NOSIGNAL == 0,
        _ => false,
    }
}

/// `rt_sigsuspend` blocks the signals it names until it returns, and `pause` waits with
/// those that are blocked already. Returns the error, or `None` if the process now
/// waits for a signal that does something.
pub fn suspend<S: Signalled>(
    process: &mut S,
    call: Syscall,
    args: [u64; 6],
) -> Result<Option<i64>, S::Stop> {
    if call != Syscall::RtSigsuspend {
        return Ok(None);
    }
    if args[1] != SET_BYTES {
        return Ok(Some(-EINVAL));
    }
    let mut wire = [0; kernel_sigset::STRIDE];
    if let Err(errno) = process.read(args[0], &mut wire)? {
        return Ok(Some(errno));
    }
    process.own().block(from_sigset(&wire));
    Ok(None)
}

/// What a `call` returns whose wait a signal broke off, when it has moved `moved` bytes
/// and `left` nanoseconds of its time are left, and whether it is made again if the
/// handler's action says so.
#[inline(never)]
pub fn broken_off<P: Program>(
    program: &mut P,
    (call, args): (Syscall, [u64; 6]),
    left: u64,
    moved: usize,
) -> Result<(i64, bool), P::Stop> {
    if moved > 0 {
        return Ok((moved as i64, false));
    }
    let sleeps = matches!(call, Syscall::Nanosleep | Syscall::ClockNanosleep);
    let (left_va, clock) = match call {
        Syscall::Nanosleep => (args[1], Clock::Nanoseconds),
        Syscall::ClockNanosleep if args[1] & TIMER_ABSTIME == 0 => (args[3], Clock::Nanoseconds),
        Syscall::Ppoll => (args[2], Clock::Nanoseconds),
        Syscall::Pselect6 => (args[4], Clock::Nanoseconds),
        Syscall::Select => (args[4], Clock::Microseconds),
        _ => (0, Clock::Nanoseconds),
    };
    let mut value = -EINTR;
    // Only a sleep fails if its time cannot be written.
    if left_va != 0
        && let Err(errno) = program.write(left_va, &clock.write(left))?
        && sleeps
    {
        value = errno;
    }
    // As signal(7) lists them, these end whatever the handler's action says. A futex is
    // waited for again only without a time, which signal(7) does not say.
    let ends = sleeps
        || call == Syscall::Futex && args[3] != 0
        || matches!(
            call,
            Syscall::Poll
                | Syscall::Ppoll
                | Syscall::Select
                | Syscall::Pselect6
                | Syscall::EpollWait
                | Syscall::EpollPwait
                | Syscall::EpollPwait2
                | Syscall::RtSigsuspend
                | Syscall::Pause
        );
    Ok((value, !ends))
}

/// The bytes of the floating-point registers: 32 of 16 bytes and then FPSR and FPCR on
/// aarch64, or the `FXSAVE64` image on x86_64.
pub const FP_BYTES: usize = 520;

/// The registers of a program that does not run. On x86_64 the integer registers are in
/// the order of their numbers, and only `sp` counts for number 4.
pub struct Registers<'a> {
    pub pc: &'a mut u64,
    pub sp: &'a mut u64,
    pub flags: &'a mut u64,
    pub regs: &'a mut [u64; 31],
    pub fp: &'a mut [u8; FP_BYTES],
}

/// Start the handlers of the signals that wait for the process on top of `registers`,
/// which its program has after a call returned `value`. If the call `restarts` and the
/// first handler's action says so, it is made again after that instead. The registers
/// still have what the program made the call with. Returns the signal that ends the
/// process, if one does.
pub fn deliver<S: Signalled>(
    process: &mut S,
    registers: &mut Registers<'_>,
    value: u64,
    restarts: bool,
) -> Result<Option<u64>, S::Stop> {
    // The instruction that made the call is behind the program, and its number or its
    // first argument is where the result goes.
    let made = Places::of(process.isa()).call;
    let again = restarts.then(|| (registers.pc.wrapping_sub(made), registers.regs[0]));
    registers.regs[0] = value;
    handle(process, registers, again)
}

/// The same for a program that is about to make a call, which its registers stand behind
/// already. The handlers run first, and the call is made after them.
pub fn before_call<S: Signalled>(
    process: &mut S,
    registers: &mut Registers<'_>,
) -> Result<Option<u64>, S::Stop> {
    let made = Places::of(process.isa()).call;
    *registers.pc = registers.pc.wrapping_sub(made);
    handle(process, registers, None)
}

/// The same for a program that was not in a call. `again` is where it goes on and with
/// which first register if the first handler's action makes a call again.
#[inline(never)]
pub fn handle<S: Signalled>(
    process: &mut S,
    registers: &mut Registers<'_>,
    mut again: Option<(u64, u64)>,
) -> Result<Option<u64>, S::Stop> {
    let isa = process.isa();
    loop {
        let mut own = process.own();
        let Some((signal, origin)) = own.next() else {
            if own.signals.before.is_none() {
                return Ok(None);
            }
            // The wait is over, though no handler ran.
            own.waited();
            continue;
        };
        let action = own.zone.action(own.pid, signal);
        if action.handler == SIG_DFL {
            return Ok(Some(signal));
        }
        // What it returns to is settled by the first.
        if let Some((pc, value)) = again.take()
            && action.flags & SA_RESTART != 0
        {
            (*registers.pc, registers.regs[0]) = (pc, value);
        }
        // A handler runs with what the wait blocked, and then that is over.
        let before = own.signals.before.take().unwrap_or(own.signals.mask);
        let stack = own.signals.stack;
        let restorer = if action.flags & SA_RESTORER != 0 {
            Some(action.restorer)
        } else {
            process.restorer()
        };
        let frame = restorer.and_then(|restorer| {
            let blocks = (before, stack);
            Frame::build(isa, registers, (signal, origin), &action, blocks, restorer)
        });
        let Some(frame) = frame else {
            return Ok(Some(SIGSEGV));
        };
        if process.write(frame.at, &frame.bytes[..frame.len])?.is_err() {
            return Ok(Some(SIGSEGV));
        }
        frame.enter(isa, registers);
        let own = process.own();
        own.signals.mask |= action.mask;
        if action.flags & SA_NODEFER == 0 {
            own.signals.mask |= bit(signal);
        }
        if stack.disarms {
            own.signals.stack = OtherStack::default();
        }
        if action.flags & SA_RESETHAND != 0 {
            let at = own.zone.actions.as_slice().iter();
            let mut at = at
                .enumerate()
                .filter(|(_, of)| (of.0, of.1) == (own.pid, signal));
            let at = at.next().map(|(at, _)| at);
            if let Some(kept) = at.and_then(|at| own.zone.actions.get_mut(at)) {
                kept.2.handler = SIG_DFL;
            }
        }
    }
}

/// `rt_sigreturn`: go on where the frame says that the stack pointer is in, after what
/// the signals make of it that wait no longer. Returns the signal that ends the process,
/// if one does.
#[inline(never)]
pub fn sigreturn<S: Signalled>(
    process: &mut S,
    registers: &mut Registers<'_>,
) -> Result<Option<u64>, S::Stop> {
    let isa = process.isa();
    let handler_sp = *registers.sp;
    let Some((mask, stack)) = Frame::read(process, handler_sp, registers)? else {
        return Ok(Some(SIGSEGV));
    };
    let mut own = process.own();
    own.set_mask(mask);
    // The program may have written another stack into its frame. As with `sigaltstack`,
    // that is not taken while it is on the old one: on x86_64 with its handler, on
    // aarch64 with what it returns to.
    let sp = match isa {
        TargetIsa::X86_64 => handler_sp,
        TargetIsa::Aarch64 => *registers.sp,
    };
    if !own.signals.stack.holds(sp)
        && let Ok(stack) = OtherStack::from_wire(&stack, least_stack(isa))
    {
        own.signals.stack = stack;
    }
    handle(process, registers, None)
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
        use $isa::signal_frame as frame;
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

const X86: Places = places!(x86_64, 2, x86_64::signal_frame::FRAME_SP);
const ARM: Places = places!(aarch64, 4, aarch64::signal_frame::FRAME_R3 + 8);
const _: () = assert!(ARM.regs[15] == ARM.regs[0] + 15 * 8 && ARM.sp == ARM.regs[0] + 31 * 8);

/// The `FXSAVE64` image, which the x86_64 frame has the address of, and which starts with
/// the x87 control word (Intel SDM, volume 1, 10.5.1).
const FXSAVE: usize = 512;
const FXSAVE_ALIGN: u64 = 16;
const FXSAVE_MXCSR: usize = 24;
/// The control words that a program starts with (System V ABI for AMD64, 3.4.1).
const FCW_AT_START: u16 = 0x037F;
const MXCSR_AT_START: u32 = 0x1F80;
/// The x86_64 frame, below the image, and what the ABI keeps for a function
/// below its stack pointer.
const X86_FRAME: usize = X86.info + SIGINFO_SIZE;
const RED_ZONE: u64 = 128;
/// The aarch64 frame up to its last record, which says nothing, and the pair
/// of registers above it through which a debugger finds the caller.
const ARM_FRAME: usize = ARM.fp + aarch64::signal_fp::FPSIMD_SIZE as usize + size_of::<[u64; 2]>();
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
    /// `None` if there is no room below the stack pointer or on the other stack.
    /// `restorer` is where the handler returns to.
    fn build(
        isa: TargetIsa,
        registers: &Registers<'_>,
        (signal, origin): (u64, Origin),
        action: &Action,
        (mask, stack): (u64, OtherStack),
        restorer: u64,
    ) -> Option<Self> {
        let arm = isa == TargetIsa::Aarch64;
        let places = Places::of(isa);
        let sp = *registers.sp;
        let on_other = action.flags & SA_ONSTACK != 0 && stack.size != 0 && !stack.holds(sp);
        let top = if on_other {
            stack.sp.checked_add(stack.size)?
        } else if arm {
            sp
        } else {
            sp.checked_sub(RED_ZONE)?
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
        for (at, value) in [
            (SIGINFO_CODE, origin.code as u32),
            (SIGINFO_PID, origin.pid as u32),
            (SIGINFO_UID, origin.uid),
            (SIGINFO_STATUS, origin.status),
        ] {
            put(&mut bytes, start + at, &value.to_le_bytes());
        }
        put(&mut bytes, places.stack, &stack.to_wire());
        put(&mut bytes, places.mask, &mask.to_le_bytes());
        let count = if arm { 31 } else { 16 };
        for (number, value) in registers.regs[..count].iter().enumerate() {
            put(&mut bytes, places.reg(number), &value.to_le_bytes());
        }
        put(&mut bytes, places.sp, &sp.to_le_bytes());
        put(&mut bytes, places.pc, &registers.pc.to_le_bytes());
        put(&mut bytes, places.flags, &registers.flags.to_le_bytes());
        let (info_at, context_at) = (at + places.info as u64, at + places.context as u64);
        let regs = if arm {
            use aarch64::signal_fp::*;
            put(&mut bytes, fp, &FPSIMD_MAGIC.to_le_bytes());
            put(&mut bytes, fp + 4, &FPSIMD_SIZE.to_le_bytes());
            put(
                &mut bytes,
                fp + FPSIMD_FPSR as usize,
                &registers.fp[512..516],
            );
            put(&mut bytes, fp + FPSIMD_FPCR as usize, &registers.fp[516..]);
            put(&mut bytes, fp + FPSIMD_VREGS as usize, &registers.fp[..512]);
            let pair = ARM_FRAME;
            put(&mut bytes, pair, &registers.regs[29].to_le_bytes());
            put(&mut bytes, pair + 8, &registers.regs[30].to_le_bytes());
            let (first, second) = if action.flags & SA_SIGINFO != 0 {
                (info_at, context_at)
            } else {
                (registers.regs[1], registers.regs[2])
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
            put(&mut bytes, fp, &registers.fp[..FXSAVE]);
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

    /// Make `registers` those with which the handler starts. It keeps every other
    /// register of the program, but no flag (a function expects the direction
    /// flag clear) and starts with a clean floating-point/SIMD state whose
    /// interrupted values were already saved in the signal frame.
    fn enter(&self, isa: TargetIsa, registers: &mut Registers<'_>) {
        (*registers.pc, *registers.sp, *registers.flags) = (self.pc, self.at, 0);
        for (number, value) in self.regs {
            registers.regs[number] = value;
        }
        registers.fp.fill(0);
        if isa == TargetIsa::X86_64 {
            put(registers.fp, 0, &FCW_AT_START.to_le_bytes());
            put(registers.fp, FXSAVE_MXCSR, &MXCSR_AT_START.to_le_bytes());
        }
    }

    /// Read the registers of the frame under a stack pointer of `sp` at
    /// `rt_sigreturn`. Returns its mask and its other stack. `None` if it is no
    /// frame that a program can return to.
    fn read<P: Program>(
        program: &mut P,
        sp: u64,
        registers: &mut Registers<'_>,
    ) -> Result<Option<(u64, [u8; STACK_BYTES])>, P::Stop> {
        let isa = program.isa();
        let arm = isa == TargetIsa::Aarch64;
        let places = Places::of(isa);
        let mut bytes = [0; FRAME_MOST];
        // The return to the restorer took the address off the stack.
        let (from, to) = if arm { (0, ARM_FRAME) } else { (8, X86_FRAME) };
        if program.read(sp, &mut bytes[from..to])?.is_err() {
            return Ok(None);
        }
        let count = if arm { 31 } else { 16 };
        for (number, reg) in registers.regs[..count].iter_mut().enumerate() {
            *reg = word(&bytes, places.reg(number));
        }
        *registers.sp = word(&bytes, places.sp);
        *registers.pc = word(&bytes, places.pc);
        *registers.flags = word(&bytes, places.flags);
        if arm {
            use aarch64::signal_fp::*;
            let half = |at: usize| word(&bytes, at) as u32;
            if half(places.fp) != FPSIMD_MAGIC || half(places.fp + 4) != FPSIMD_SIZE {
                return Ok(None);
            }
            let at = |offset: u32| places.fp + offset as usize;
            let vregs = at(FPSIMD_VREGS);
            registers.fp[..512].copy_from_slice(&bytes[vregs..vregs + 512]);
            put(registers.fp, 512, &half(at(FPSIMD_FPSR)).to_le_bytes());
            put(registers.fp, 516, &half(at(FPSIMD_FPCR)).to_le_bytes());
        } else {
            // No address at all stands for the registers that a program starts with.
            let image = word(&bytes, places.fp);
            if image == 0 {
                registers.fp.fill(0);
                put(registers.fp, 0, &FCW_AT_START.to_le_bytes());
                put(registers.fp, FXSAVE_MXCSR, &MXCSR_AT_START.to_le_bytes());
            } else if !image.is_multiple_of(FXSAVE_ALIGN)
                || program.read(image, &mut registers.fp[..FXSAVE])?.is_err()
            {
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
    //! What a program cannot see by itself: which process has which action, what becomes of
    //! a signal at the limits, and every byte of a frame. What it does see is asked by the
    //! rows of `linux_calls.rs`.

    use super::*;
    use crate::graft_tier0::{
        GraftExecFault, linux_abi::common::errno::EFAULT, linux_calls::Calls,
    };
    use alloc::{vec, vec::Vec};
    use core::convert::Infallible;

    #[test]
    fn fos_guanf_the_lab_answers_on_signals_as_linux_does() {
        let mut all = Vec::new();
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for (name, calls) in Calls::of_signals(isa) {
                let wrong = calls.wrong_in_the_lab(isa);
                all.extend((!wrong.is_empty()).then_some((isa, name, wrong)));
            }
            let computing = Calls::computing(COMPUTED_US);
            let late = Calls::computing_before_a_call(isa, COMPUTED_US, COMPUTED_US as u64 * 750);
            let terminal = Calls::signals_of_a_terminal(isa, false);
            let others = [Calls::stopping(), terminal, Calls::waits_again(isa)];
            // While a program computes, the lab looks for signals only now and then. These end
            // at eight moments after their timer has run out, some of them between two looks.
            let between = (0..8).map(|after| 520 + 64 * after);
            let between = between.flat_map(|rounds| Calls::computing_before_a_call(isa, 1, rounds));
            let computing = computing.into_iter().chain(late).chain(between);
            for (name, calls) in computing.chain(others) {
                let wrong = calls.wrong_in_the_lab(isa);
                all.extend((!wrong.is_empty()).then_some((isa, name, wrong)));
            }
        }
        assert!(all.is_empty(), "{all:#?}");
    }

    /// How long a program in the lab computes, which takes a step for each nanosecond and
    /// two steps for a round.
    const COMPUTED_US: i64 = 20;

    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "asks a Linux kernel")]
    fn fos_guanf_this_linux_answers_on_signals_as_recorded() {
        #[cfg(target_os = "linux")]
        {
            let mut all = Vec::new();
            let isa = crate::graft_tier0::linux_calls::this_isa();
            // Linux counts such time in ticks, so this is longer than the few calls before it.
            let computing = Calls::computing(50_000);
            // Some tenths of a second for a timer of one tick at most.
            let late = Calls::computing_before_a_call(isa, 1_000, 1 << 29);
            let others = [
                Calls::signals_of_a_terminal(isa, true),
                Calls::waits_again(isa),
            ];
            let calls = Calls::of_signals(isa).into_iter().chain(computing);
            for (name, calls) in calls.chain(late).chain(others) {
                let wrong = calls.wrong_on_this_linux(name);
                all.extend((!wrong.is_empty()).then_some((name, wrong)));
            }
            assert!(all.is_empty(), "{all:#?}");
        }
    }

    /// Nothing in the lab can end such a wait, not even an alarm that rings again and again if
    /// the program ignores it.
    #[test]
    fn fos_guanf_the_lab_stops_a_program_that_waits_for_a_signal() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for fault in Calls::stopped_by_a_wait_for_a_signal(isa) {
                assert_eq!(fault, Some(GraftExecFault::WaitsForSignal), "{isa:?}");
            }
        }
    }

    #[test]
    fn fos_guanf_the_check_notices_each_wrong_answer_on_signals() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            for (_, calls) in Calls::of_signals(isa) {
                calls.assert_each_mistake_shows(0);
            }
        }
    }

    const BASE: u64 = 0x1_0000;
    const BYTES: usize = 0x8000;
    const RESTORER: u64 = 0x5E_E000;
    const OWN: u64 = 4;
    const CHILD: u64 = 7;
    const USER: u32 = 1000;

    /// Two processes of one group, of which the first runs, and its memory from [`BASE`] up.
    struct Machine {
        isa: TargetIsa,
        ram: Vec<u8>,
        zone: ZoneSignals,
        signals: [Signals; 2],
        most: u64,
        sp: u64,
        restorer: Option<u64>,
    }

    impl Machine {
        fn new(isa: TargetIsa) -> Self {
            let mut zone = ZoneSignals::new();
            zone.make_room(2, &mut AllocBudget::unlimited()).unwrap();
            Self {
                isa,
                ram: vec![0; BYTES],
                zone,
                signals: [Signals::default(); 2],
                most: MOST_WAITING,
                sp: 0,
                restorer: (isa == TargetIsa::Aarch64).then_some(RESTORER),
            }
        }

        fn place(&self, va: u64, len: usize) -> Option<core::ops::Range<usize>> {
            let from = usize::try_from(va.checked_sub(BASE)?).ok()?;
            Some(from..from.checked_add(len).filter(|&end| end <= BYTES)?)
        }

        fn acts_on(&mut self, signal: u64, action: Action) {
            let budget = &mut AllocBudget::unlimited();
            self.zone
                .set_action(OWN, signal, action, budget)
                .expect("there is room");
        }

        /// `kill` or `tkill` by the process `from`.
        fn sends(&mut self, signal: u64, code: i32, from: u64) -> Result<(), i64> {
            let origin = Origin {
                code,
                pid: from,
                uid: USER,
                status: 0,
            };
            let to = if code == SI_TKILL {
                To::Thread
            } else {
                To::Process
            };
            self.own().send(to, signal, origin)
        }
    }

    impl Program for Machine {
        type Stop = Infallible;

        fn isa(&self) -> TargetIsa {
            self.isa
        }

        fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(match self.place(va, into.len()) {
                Some(from) => {
                    into.copy_from_slice(&self.ram[from]);
                    Ok(())
                }
                None => Err(-EFAULT),
            })
        }

        fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
            Ok(match self.place(va, from.len()) {
                Some(to) => {
                    self.ram[to].copy_from_slice(from);
                    Ok(())
                }
                None => Err(-EFAULT),
            })
        }
    }

    impl Signalled for Machine {
        fn own(&mut self) -> Addressee<'_> {
            Addressee {
                pid: OWN,
                tid: OWN,
                signals: &mut self.signals[0],
                most: self.most,
                zone: &mut self.zone,
            }
        }

        fn task(&mut self, tid: u64) -> Option<Addressee<'_>> {
            self.addressee(tid)
        }

        fn addressee(&mut self, pid: u64) -> Option<Addressee<'_>> {
            let at = [OWN, CHILD].iter().position(|&own| own == pid)?;
            Some(Addressee {
                pid,
                tid: pid,
                signals: &mut self.signals[at],
                most: self.most,
                zone: &mut self.zone,
            })
        }

        fn uid(&self) -> u32 {
            USER
        }

        fn group(&self) -> u64 {
            OWN
        }

        fn peers(&self) -> impl Iterator<Item = Peer> {
            [OWN, CHILD].into_iter().map(|pid| Peer { pid, group: OWN })
        }

        fn now(&mut self) -> Result<u64, Infallible> {
            Ok(0)
        }

        fn used(&mut self) -> Result<CpuTime, Infallible> {
            Ok(CpuTime::default())
        }

        fn stack_pointer(&mut self) -> Result<u64, Infallible> {
            Ok(self.sp)
        }

        fn restorer(&mut self) -> Option<u64> {
            self.restorer
        }
    }

    #[derive(Clone, Debug, Eq, PartialEq)]
    struct Saved {
        pc: u64,
        sp: u64,
        flags: u64,
        regs: [u64; 31],
        fp: [u8; FP_BYTES],
    }

    impl Saved {
        /// No two registers are the same.
        fn of_a_program() -> Self {
            Self {
                pc: 0x40_1000,
                sp: BASE + 0x7000,
                flags: 0x246,
                regs: core::array::from_fn(|number| 0x5A00 + number as u64),
                fp: core::array::from_fn(|at| at as u8),
            }
        }

        fn blank(sp: u64) -> Self {
            Self {
                pc: 0,
                sp,
                flags: 0,
                regs: [0; 31],
                fp: [0; FP_BYTES],
            }
        }

        fn all(&mut self) -> Registers<'_> {
            Registers {
                pc: &mut self.pc,
                sp: &mut self.sp,
                flags: &mut self.flags,
                regs: &mut self.regs,
                fp: &mut self.fp,
            }
        }

        /// What is left of them after a frame. On x86_64 it has no more than 16, of which
        /// the fourth is the stack pointer.
        fn after_a_frame(mut self, isa: TargetIsa) -> Self {
            if isa == TargetIsa::X86_64 {
                self.regs[4] = self.sp;
                self.regs[16..].fill(0);
                self.fp[FXSAVE..].fill(0);
            }
            self
        }
    }

    /// Leave the handler that `inside` has just entered.
    fn leaves(machine: &mut Machine, inside: &Saved) -> (Option<u64>, Saved) {
        // The return to the restorer takes its address off the stack on x86_64.
        let taken = if machine.isa == TargetIsa::X86_64 {
            8
        } else {
            0
        };
        let mut left = Saved::blank(inside.sp + taken);
        let Ok(ends) = sigreturn(machine, &mut left.all());
        (ends, left)
    }

    const ACTION: Action = Action {
        handler: 0x40_2000,
        flags: SA_SIGINFO | SA_RESTORER,
        restorer: 0x40_3000,
        mask: bit(SIGPIPE),
    };

    /// A handler finds its arguments where the frames observed on Linux have
    /// them, and the return finds every register again.
    #[test]
    fn fos_m9w0_a_frame_gives_back_what_it_took() {
        assert_eq!(
            arm_restorer(),
            Some([
                0x68, 0x11, 0x80, 0xD2, 0x01, 0x00, 0x00, 0xD4, 0x60, 0x00, 0x20, 0xD4
            ])
        );
        let mask = bit(SIGALRM) | bit(SIGPROF);
        let other = OtherStack {
            sp: BASE + 0x1001,
            size: 0x2000,
            disarms: false,
        };
        let disarms = OtherStack {
            disarms: true,
            ..other
        };
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let arm = isa == TargetIsa::Aarch64;
            let old = Saved::of_a_program();
            for (flags, stack) in [
                (SA_SIGINFO | SA_RESTORER, OtherStack::default()),
                (SA_SIGINFO | SA_RESTORER, other),
                (SA_SIGINFO | SA_ONSTACK | SA_RESTORER, other),
                (SA_SIGINFO | SA_ONSTACK | SA_RESTORER, disarms),
                (SA_RESTORER, disarms),
                (SA_RESTORER | SA_NODEFER, other),
            ] {
                let mut machine = Machine::new(isa);
                let action = Action { flags, ..ACTION };
                machine.acts_on(SIGCHLD, action);
                (machine.signals[0].mask, machine.signals[0].stack) = (mask, stack);
                assert!(machine.own().child_ended((CHILD, USER), 3 << 8));
                let mut new = old.clone();
                assert_eq!(handle(&mut machine, &mut new.all(), None), Ok(None));

                assert_eq!((new.pc, new.flags), (action.handler, 0));
                assert_eq!(new.sp % 16, if arm { 0 } else { 8 });
                let on_other = flags & SA_ONSTACK != 0;
                assert_eq!(other.holds(new.sp), on_other);
                let below = if on_other {
                    other.sp + other.size
                } else if arm {
                    old.sp
                } else {
                    old.sp - RED_ZONE
                };
                let from = machine.place(new.sp, 0).unwrap().start;
                let written = machine.ram.iter().rposition(|&byte| byte != 0).unwrap();
                assert!(BASE + (written as u64) < below, "{written:x} {below:x}");
                // Itself, unless the action says otherwise, and what the action says.
                let own = if flags & SA_NODEFER == 0 {
                    bit(SIGCHLD)
                } else {
                    0
                };
                assert_eq!(machine.signals[0].mask, mask | ACTION.mask | own);
                assert_eq!(machine.signals[0].waiting(), 0);
                let now = if stack.disarms {
                    OtherStack::default()
                } else {
                    stack
                };
                assert_eq!(machine.signals[0].stack, now);

                // Signal, siginfo and context, then the way back.
                let args = if arm { [0, 1, 2] } else { [7, 6, 2] };
                let args = args.map(|number: usize| new.regs[number]);
                assert_eq!(args[0], SIGCHLD);
                if flags & SA_SIGINFO != 0 {
                    let info = &machine.ram[machine.place(args[1], 28).unwrap()];
                    assert_eq!(info[..12], [17, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0]);
                    assert_eq!(info[16..28], [7, 0, 0, 0, 0xE8, 3, 0, 0, 3, 0, 0, 0]);
                    assert_eq!(args[2] - new.sp, Places::of(isa).context as u64);
                } else if arm {
                    assert_eq!(args[1..], old.regs[1..3]);
                }
                let back = if arm {
                    new.regs[30]
                } else {
                    word(&machine.ram, from)
                };
                assert_eq!(back, action.restorer);

                let (ends, found) = leaves(&mut machine, &new);
                assert_eq!((ends, found), (None, old.clone().after_a_frame(isa)));
                assert_eq!(machine.signals[0].mask, mask);
                assert_eq!(machine.signals[0].stack, stack);
                // Nothing is there, or nothing that says it is a frame. On x86_64 none does.
                for sp in [0, BASE].into_iter().take(if arm { 2 } else { 1 }) {
                    let mut nothing = Saved::blank(sp);
                    let ends = sigreturn(&mut machine, &mut nothing.all());
                    assert_eq!(ends, Ok(Some(SIGSEGV)), "{isa:?} {sp:x}");
                }
            }
        }
    }

    /// Where an x86_64 frame says that the floating-point registers are: nowhere, which
    /// gives those that a program starts with, or in a place that is as good as any other
    /// of its memory if it is aligned.
    #[test]
    fn fos_guanf_a_frame_says_where_the_floating_point_registers_are() {
        let old = Saved::of_a_program();
        let mut fresh = [0; FP_BYTES];
        (fresh[0], fresh[1], fresh[24], fresh[25]) = (0x7F, 0x03, 0x80, 0x1F);
        let moved = BASE + 0x100;
        let mut elsewhere = [0; FP_BYTES];
        elsewhere[..FXSAVE].fill(0x3C);
        for (at, want) in [
            (0, Some(fresh)),
            (moved, Some(elsewhere)),
            (moved + 1, None),
            (moved + 8, None),
            (16, None),
        ] {
            let mut machine = Machine::new(TargetIsa::X86_64);
            machine.acts_on(SIGALRM, ACTION);
            assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
            let mut new = old.clone();
            assert_eq!(handle(&mut machine, &mut new.all(), None), Ok(None));
            assert_eq!(machine.write(moved, &[0x3C; FXSAVE + 8]), Ok(Ok(())));
            let says = new.sp + X86.fp as u64;
            assert_eq!(machine.write(says, &u64::to_le_bytes(at)), Ok(Ok(())));
            let (ends, left) = leaves(&mut machine, &new);
            if let Some(fp) = want {
                assert_eq!((ends, left.pc), (None, old.pc), "{at:x}");
                assert!(left.fp == fp, "{at:x}");
            } else {
                assert_eq!(ends, Some(SIGSEGV), "{at:x}");
            }
        }
    }

    /// Without room for its frame or a way back, a handler does not start and the process
    /// ends.
    #[test]
    fn fos_uspjr_a_handler_needs_room_and_a_way_back() {
        let tiny = OtherStack {
            sp: BASE + 0x1000,
            size: 64,
            disarms: false,
        };
        let (given, plain) = (Some(RESTORER), 0);
        for (isa, flags, restorer, stack, sp, goes) in [
            (TargetIsa::X86_64, plain, given, None, 0x7000, true),
            (TargetIsa::X86_64, plain, None, None, 0x7000, false),
            (TargetIsa::X86_64, SA_RESTORER, None, None, 0x7000, true),
            (TargetIsa::X86_64, SA_RESTORER, None, None, 64, false),
            (
                TargetIsa::X86_64,
                SA_RESTORER | SA_ONSTACK,
                None,
                Some(tiny),
                0x7000,
                false,
            ),
            (TargetIsa::Aarch64, plain, given, None, 0x7000, true),
            (TargetIsa::Aarch64, plain, None, None, 0x7000, false),
            (TargetIsa::Aarch64, SA_RESTORER, given, None, 0x7000, true),
            (TargetIsa::Aarch64, SA_RESTORER, given, None, 64, false),
            (
                TargetIsa::Aarch64,
                SA_RESTORER | SA_ONSTACK,
                given,
                Some(tiny),
                0x7000,
                false,
            ),
        ] {
            let mut machine = Machine::new(isa);
            machine.restorer = restorer;
            machine.acts_on(SIGALRM, Action { flags, ..ACTION });
            machine.signals[0].stack = stack.unwrap_or_default();
            assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
            let old = Saved {
                sp: BASE + sp,
                ..Saved::of_a_program()
            };
            let mut new = old.clone();
            let ends = handle(&mut machine, &mut new.all(), None);
            let case = (isa, flags, restorer, sp);
            assert_eq!(ends, Ok((!goes).then_some(SIGSEGV)), "{case:x?}");
            if goes {
                // The action's own place counts only if it says that there is one.
                let of_action = flags & SA_RESTORER != 0;
                let back = if of_action { ACTION.restorer } else { RESTORER };
                let from = machine.place(new.sp, 0).unwrap().start;
                let said = match isa {
                    TargetIsa::X86_64 => word(&machine.ram, from),
                    TargetIsa::Aarch64 => new.regs[30],
                };
                assert_eq!(said, back, "{case:x?}");
            } else {
                assert_eq!(new, old, "{case:x?}");
            }
        }
    }

    /// Several that wait start one on top of the other, and only what the first one's
    /// action says decides whether the call is made again.
    #[test]
    fn fos_guanf_handlers_run_on_top_of_each_other() {
        for (call, isa) in [(2, TargetIsa::X86_64), (4, TargetIsa::Aarch64)] {
            for (first, second) in [(SA_RESTART, 0), (0, SA_RESTART)] {
                let mut machine = Machine::new(isa);
                let action = |handler, flags| Action {
                    handler,
                    flags: SA_RESTORER | flags,
                    mask: 0,
                    ..ACTION
                };
                machine.acts_on(SIGPIPE, action(0x1000, first));
                machine.acts_on(SIGALRM, action(0x2000, second | SA_RESETHAND));
                for signal in [SIGALRM, SIGPIPE] {
                    assert_eq!(machine.sends(signal, SI_USER, CHILD), Ok(()));
                }
                let old = Saved::of_a_program();
                let mut new = old.clone();
                let value = -EINTR as u64;
                let ends = deliver(&mut machine, &mut new.all(), value, true);
                assert_eq!((ends, new.pc), (Ok(None), 0x2000));
                assert_eq!(machine.zone.action(OWN, SIGALRM).handler, SIG_DFL);
                assert_eq!(machine.zone.action(OWN, SIGPIPE).handler, 0x1000);
                let (ends, new) = leaves(&mut machine, &new);
                assert_eq!((ends, new.pc), (None, 0x1000));
                let (ends, new) = leaves(&mut machine, &new);
                let mut want = old.after_a_frame(isa);
                if first == 0 {
                    want.regs[0] = value;
                } else {
                    want.pc -= call;
                }
                assert_eq!((ends, new), (None, want));
                assert_eq!(machine.signals[0], Signals::default());
            }
        }
    }

    /// A signal that is due when a program makes a call acts first. The handler returns to the
    /// instruction that makes the call, with all that the program made it with.
    #[test]
    fn fos_guanf_a_due_signal_acts_before_the_call() {
        for (call, isa) in [(2, TargetIsa::X86_64), (4, TargetIsa::Aarch64)] {
            let old = Saved::of_a_program();
            for flags in [0, SA_RESTART] {
                let mut machine = Machine::new(isa);
                let flags = ACTION.flags | flags;
                machine.acts_on(SIGALRM, Action { flags, ..ACTION });
                assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
                let mut new = old.clone();
                assert_eq!(before_call(&mut machine, &mut new.all()), Ok(None));
                assert_eq!(new.pc, ACTION.handler);
                let mut want = old.clone().after_a_frame(isa);
                want.pc -= call;
                assert_eq!(leaves(&mut machine, &new), (None, want));
            }
            // One that ends the process does so before the call.
            let mut machine = Machine::new(isa);
            assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
            let ends = before_call(&mut machine, &mut old.clone().all());
            assert_eq!(ends, Ok(Some(SIGALRM)));
            // One that does nothing leaves the call to be made.
            assert_eq!(machine.sends(SIGCHLD, SI_USER, CHILD), Ok(()));
            let (mut new, mut want) = (old.clone(), old);
            want.pc -= call;
            assert_eq!(before_call(&mut machine, &mut new.all()), Ok(None));
            assert_eq!(new, want);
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
        let mut zone = ZoneSignals::new();
        for (signal, action) in [
            (SIGCHLD, ACTION),
            (SIGPIPE, Action { ..ignore }),
            (SIGALRM, Action::default()),
        ] {
            zone.set_action(OWN, signal, action, budget).unwrap();
        }
        assert_eq!(zone.shown(OWN), [bit(SIGPIPE), bit(SIGCHLD)]);
        assert_eq!(zone.actions.len(), 2);
        let none = &mut AllocBudget::fail_on(1);
        assert!(zone.fork(OWN, CHILD, 2, none).is_err());
        assert_eq!(zone.shown(CHILD), [0; 2]);
        zone.fork(OWN, CHILD, 2, budget).unwrap();
        assert_eq!(zone.shown(CHILD), zone.shown(OWN));
        zone.exec(CHILD);
        assert_eq!(zone.action(CHILD, SIGCHLD), Action::default());
        assert_eq!(zone.action(CHILD, SIGPIPE), ignore);
        assert_eq!(zone.action(OWN, SIGCHLD), ACTION);
        zone.end(OWN);
        assert_eq!(zone.actions.as_slice(), [(CHILD, SIGPIPE, ignore)]);
    }

    /// So it is with the processes of the lab. What waits for one and its timers are not
    /// its child's, and they stay with it when it starts a new program, which has no other
    /// stack.
    #[test]
    fn fos_guanf_a_child_and_a_new_program_start_with_their_own_signals() {
        use crate::graft_tier0::{GraftTier0Runtime, ProcessPersona};

        let budget = &mut AllocBudget::unlimited();
        let mut lab = GraftTier0Runtime::new();
        let isa = TargetIsa::Aarch64;
        let pid = lab
            .spawn_process(0, isa, ProcessPersona::PureLinux, 1, budget)
            .unwrap();
        let ignore = Action {
            handler: SIG_IGN,
            ..Action::default()
        };
        for (signal, action) in [(SIGALRM, ACTION), (SIGPIPE, ignore)] {
            lab.signals.set_action(pid, signal, action, budget).unwrap();
        }
        let mut own = lab.signals_of(pid).unwrap();
        *own.signals = Signals {
            mask: bit(SIGALRM) | bit(SIGPROF),
            stack: OtherStack {
                sp: BASE,
                size: 0x2000,
                disarms: false,
            },
            alarm: Timer {
                at: Some(5),
                every: 0,
            },
            program_time: Timer {
                at: Some(6),
                every: 1,
            },
            own_time: Timer {
                at: Some(7),
                every: 2,
            },
            ..Signals::default()
        };
        own.tell(To::Process, SIGALRM, Origin::default());
        own.tell(To::Thread, SIGPROF, Origin::default());
        let before = lab.process(pid).unwrap().signals;
        assert_eq!(before.pending, [bit(SIGPROF), bit(SIGALRM)]);

        let child = lab.sys_fork(pid, budget).unwrap();
        let of_child = Signals {
            mask: before.mask,
            stack: before.stack,
            ..Signals::default()
        };
        assert_eq!(lab.process(child).unwrap().signals, of_child);
        assert_eq!(lab.process(pid).unwrap().signals, before);
        assert_eq!(lab.signals.shown(child), [bit(SIGPIPE), bit(SIGALRM)]);

        lab.sys_exec(pid, 2).unwrap();
        let after = Signals {
            stack: OtherStack::default(),
            ..before
        };
        assert_eq!(lab.process(pid).unwrap().signals, after);
        assert_eq!(lab.signals.shown(pid), [bit(SIGPIPE), 0]);
        assert_eq!(lab.signals.shown(child), [bit(SIGPIPE), bit(SIGALRM)]);
    }

    /// A parent is told how its child ended, and may choose not to be, or not to wait for
    /// it.
    #[test]
    fn fos_guanf_a_parent_is_told_as_its_action_says() {
        let default = Action::default();
        let ignore = Action {
            handler: SIG_IGN,
            ..default
        };
        let leaves_none = |action: Action| Action {
            flags: action.flags | SA_NOCLDWAIT,
            ..action
        };
        for (action, told, is_waited_for) in [
            (default, true, true),
            (ACTION, true, true),
            (leaves_none(default), true, false),
            (leaves_none(ACTION), true, false),
            (ignore, false, false),
            (leaves_none(ignore), false, false),
        ] {
            for (ended, code, status) in [
                (3 << 8, CLD_EXITED, 3),
                (0, CLD_EXITED, 0),
                (SIGKILL as u32, CLD_KILLED, 9),
            ] {
                let mut machine = Machine::new(TargetIsa::X86_64);
                machine.signals[0].mask = u64::MAX;
                machine.acts_on(SIGCHLD, action);
                let waits = machine.own().child_ended((CHILD, USER), ended);
                assert_eq!(waits, is_waited_for, "{action:?}");
                let pending = if told { bit(SIGCHLD) } else { 0 };
                assert_eq!(machine.signals[0].shown()[..2], [0, pending], "{action:?}");
                if told {
                    let origin = Origin {
                        code,
                        pid: CHILD,
                        uid: USER,
                        status,
                    };
                    assert_eq!(machine.own().take(To::Process, SIGCHLD), origin);
                }
            }
        }
    }

    /// While a program is on its other stack, it cannot change it. Its frame says where the
    /// stack is and not that it is in use. What a handler writes there counts afterwards if
    /// the program was not on it: on x86_64 while the handler ran, on aarch64 where it goes
    /// back to.
    #[test]
    fn fos_guanf_the_stack_in_use_stays() {
        let used = OtherStack {
            sp: BASE + 0x1000,
            size: 0x4000,
            disarms: false,
        };
        let other = OtherStack {
            sp: BASE + 0x5000,
            size: 0x2000,
            disarms: false,
        };
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let new_va = BASE + 0x7800;
            for (sp, want, now) in [
                (used.sp, -EPERM, used),
                (used.sp + used.size - 1, -EPERM, used),
                (used.sp - 1, 0, other),
                (used.sp + used.size, 0, other),
            ] {
                let mut machine = Machine::new(isa);
                (machine.sp, machine.signals[0].stack) = (sp, used);
                assert_eq!(machine.write(new_va, &other.to_wire()), Ok(Ok(())));
                assert_eq!(sigaltstack(&mut machine, new_va, 0), Ok(want), "{sp:x}");
                assert_eq!(machine.signals[0].stack, now, "{sp:x}");
            }

            // Whether the program was on it before, and whether the handler is.
            for (was_on, is_on) in [(false, false), (false, true), (true, true)] {
                let mut machine = Machine::new(isa);
                machine.signals[0].stack = used;
                let flags = if is_on { SA_ONSTACK } else { 0 };
                let action = Action {
                    flags: ACTION.flags | flags,
                    ..ACTION
                };
                machine.acts_on(SIGALRM, action);
                assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
                let mut new = Saved::of_a_program();
                if was_on {
                    new.sp = used.sp + used.size - 16;
                }
                assert_eq!(handle(&mut machine, &mut new.all(), None), Ok(None));
                assert_eq!(used.holds(new.sp), is_on);
                let found = machine
                    .place(new.sp + Places::of(isa).stack as u64, STACK_BYTES)
                    .unwrap();
                assert_eq!(machine.ram[found.clone()], used.to_wire());
                machine.ram[found].copy_from_slice(&other.to_wire());
                assert_eq!(leaves(&mut machine, &new).0, None);
                let stays = match isa {
                    TargetIsa::X86_64 => is_on,
                    TargetIsa::Aarch64 => was_on,
                };
                let now = if stays { used } else { other };
                assert_eq!(machine.signals[0].stack, now, "{isa:?} {was_on} {is_on}");
            }
        }
    }

    /// One that is no real-time signal waits once and is known by the first that sent it.
    /// Of the others each waits, up to the limit. What goes to the thread waits beside what
    /// goes to the process.
    #[test]
    fn fos_m9w0_signals_wait_once() {
        const LATE: u64 = SIGRTMIN + 8;
        let mut machine = Machine::new(TargetIsa::X86_64);
        machine.signals[0].mask = u64::MAX;
        for (to, code) in [(To::Process, SI_USER), (To::Thread, SI_TKILL)] {
            for signal in [SIGALRM, LATE] {
                for from in [5, 6] {
                    assert_eq!(machine.sends(signal, code, from), Ok(()));
                }
            }
            assert_eq!(
                machine.signals[0].shown()[to as usize],
                machine.signals[0].waiting()
            );
        }
        for to in [To::Process, To::Thread] {
            assert_eq!(machine.own().take(to, SIGALRM).pid, 5);
            assert_eq!(machine.signals[0].pending[to as usize], bit(LATE));
            assert_eq!(machine.own().take(to, LATE).pid, 5);
            assert_eq!(machine.signals[0].pending[to as usize], bit(LATE));
            assert_eq!(machine.own().take(to, LATE).pid, 6);
            assert_eq!(machine.signals[0].pending[to as usize], 0);
        }

        machine.most = 1;
        assert_eq!(machine.sends(LATE, SI_TKILL, 5), Ok(()));
        // It is told so, and `kill` is not.
        assert_eq!(machine.sends(LATE, SI_TKILL, 6), Err(-EAGAIN));
        assert_eq!(machine.sends(LATE + 1, SI_USER, 6), Ok(()));
        assert_eq!(machine.sends(SIGALRM, SI_TKILL, 6), Ok(()));
        assert_eq!(machine.sends(SIGPIPE, SI_USER, 6), Ok(()));
        // A broken pipe is told to the thread, and always with its origin.
        machine.own().broken_pipe(USER);
        for (to, signal, origin) in [
            (To::Process, LATE + 1, (0, 0, 0)),
            (To::Thread, SIGALRM, (0, 0, 0)),
            (To::Process, SIGPIPE, (SI_USER, 6, USER)),
            (To::Thread, SIGPIPE, (SI_USER, OWN, USER)),
            (To::Thread, LATE, (SI_TKILL, 5, USER)),
        ] {
            assert_eq!(
                machine.signals[0].pending[to as usize] & bit(signal),
                bit(signal)
            );
            let taken = machine.own().take(to, signal);
            assert_eq!((taken.code, taken.pid, taken.uid), origin);
        }
        assert_eq!(machine.signals[0].waiting(), 0);
        assert_eq!(machine.zone.waiting.len(), 0);

        // One user has one limit, whichever of its processes the others wait for.
        let origin = Origin::default();
        let mut child = machine.addressee(CHILD).unwrap();
        assert_eq!(child.send(To::Thread, LATE, origin), Ok(()));
        assert_eq!(machine.sends(LATE, SI_TKILL, 5), Err(-EAGAIN));
    }

    /// Only a call that writes signals a broken pipe, and one for messages does not if it
    /// says so. The flag is in another place in each.
    #[test]
    fn fos_guanf_a_message_can_ask_for_no_signal() {
        for (call, at) in [(Syscall::Sendto, 3), (Syscall::Sendmsg, 2)] {
            for (flags, signals) in [(0, true), (MSG_NOSIGNAL, false), (!MSG_NOSIGNAL, true)] {
                let mut args = [!flags; 6];
                args[at] = flags;
                assert_eq!(signals_broken_pipe(call, args), signals, "{call:?}");
            }
        }
        for (call, signals) in [
            (Syscall::Write, true),
            (Syscall::Writev, true),
            (Syscall::Read, false),
        ] {
            assert_eq!(signals_broken_pipe(call, [MSG_NOSIGNAL; 6]), signals);
        }
    }

    /// There is room for each that has to wait with its origin, without one more
    /// allocation.
    #[test]
    fn fos_guanf_the_room_for_signals_is_made_before() {
        let mut machine = Machine::new(TargetIsa::Aarch64);
        let room = machine.zone.waiting.capacity();
        for signals in &mut machine.signals {
            signals.mask = u64::MAX;
        }
        for _ in 0..=MOST_WAITING {
            assert_eq!(machine.sends(SIGRTMIN, SI_USER, CHILD), Ok(()));
        }
        // SIGCONT and those that stop a process never wait together.
        let every = || (1..SIGRTMIN).filter(|&signal| signal != SIGCONT);
        for pid in [OWN, CHILD] {
            for signal in every() {
                let origin = Origin {
                    pid: signal,
                    ..Origin::default()
                };
                let mut to = machine.addressee(pid).unwrap();
                assert_eq!(to.send(To::Process, signal, origin), Ok(()));
            }
            machine.addressee(pid).unwrap().broken_pipe(USER);
        }
        let most = MOST_WAITING as usize + 2 * (every().count() + 1);
        assert_eq!(machine.zone.waiting.len(), most);
        assert_eq!(machine.zone.waiting.capacity(), room);
        for pid in [OWN, CHILD] {
            for signal in every() {
                let mut to = machine.addressee(pid).unwrap();
                assert_eq!(to.take(To::Process, signal).pid, signal);
            }
            let mut to = machine.addressee(pid).unwrap();
            assert_eq!(to.take(To::Thread, SIGPIPE).pid, pid);
        }
        // A process that ended leaves the room to the others.
        machine.zone.end(OWN);
        assert_eq!(machine.zone.waiting.len(), 0);
    }

    /// First what ends it for certain, then what a faulty instruction sends, then the
    /// lowest. One that does nothing is gone once the process does not block it.
    #[test]
    fn fos_guanf_signals_act_in_their_order() {
        let mut machine = Machine::new(TargetIsa::X86_64);
        machine.signals[0].mask = u64::MAX;
        let late = SIGRTMIN + 1;
        for signal in [
            late, SIGALRM, SIGCHLD, SIGSYS, SIGPIPE, SIGSEGV, SIGKILL, SIGTSTP,
        ] {
            assert_eq!(machine.sends(signal, SI_USER, CHILD), Ok(()));
        }
        assert_eq!(machine.signals[0].waiting() & bit(SIGCHLD), bit(SIGCHLD));
        machine.own().set_mask(0);
        let order: Vec<_> =
            core::iter::from_fn(|| machine.own().next().map(|(signal, _)| signal)).collect();
        assert_eq!(order, [SIGKILL, SIGSEGV, SIGSYS, SIGPIPE, SIGALRM, late]);
        assert_eq!(machine.signals[0].waiting(), 0);
        assert_eq!(machine.zone.waiting.len(), 0);

        // All that went to the thread is taken before what went to the process, but for the
        // one that ends it for certain.
        machine.signals[0].mask = u64::MAX;
        for (signal, code) in [
            (SIGPIPE, SI_USER),
            (SIGSEGV, SI_USER),
            (SIGKILL, SI_USER),
            (late, SI_TKILL),
            (SIGALRM, SI_TKILL),
            (SIGSYS, SI_TKILL),
        ] {
            assert_eq!(machine.sends(signal, code, CHILD), Ok(()));
        }
        machine.own().set_mask(0);
        let order: Vec<_> =
            core::iter::from_fn(|| machine.own().next().map(|(signal, _)| signal)).collect();
        assert_eq!(order, [SIGKILL, SIGSYS, SIGALRM, late, SIGSEGV, SIGPIPE]);

        // Those that stop a process and the one that lets it go on push each other out,
        // whether they do anything or not, and whoever each was sent to.
        machine.signals[0].mask = bit(SIGCONT) | STOPS;
        for (signal, code, waits) in [
            (SIGTTIN, SI_USER, bit(SIGTTIN)),
            (SIGTTOU, SI_TKILL, bit(SIGTTIN) | bit(SIGTTOU)),
            (SIGCONT, SI_USER, bit(SIGCONT)),
            (SIGCONT, SI_TKILL, bit(SIGCONT)),
            (SIGTSTP, SI_USER, bit(SIGTSTP)),
        ] {
            assert_eq!(machine.sends(signal, code, CHILD), Ok(()));
            assert_eq!(machine.signals[0].waiting(), waits);
        }
        machine.signals[0].mask = 0;
        assert_eq!(machine.sends(SIGCONT, SI_USER, CHILD), Ok(()));
        assert_eq!(machine.signals[0].waiting(), 0);
    }

    /// The mask of a wait counts until its handler runs or the wait is over.
    #[test]
    fn fos_guanf_a_wait_gives_its_mask_back() {
        let mask = bit(SIGALRM);
        for (signal, handled) in [(SIGALRM, true), (SIGCHLD, false)] {
            let mut machine = Machine::new(TargetIsa::X86_64);
            machine.signals[0].mask = mask;
            if handled {
                machine.acts_on(signal, ACTION);
            }
            machine.own().block(bit(SIGPIPE));
            // Made again, it does not forget what was blocked before it.
            machine.own().block(bit(SIGPIPE));
            assert_eq!(machine.signals[0].mask, bit(SIGPIPE));
            assert_eq!(machine.sends(signal, SI_USER, CHILD), Ok(()));
            let acts = machine.zone.acts(OWN, &machine.signals[0]);
            assert_eq!(acts, handled);
            let mut new = Saved::of_a_program();
            let ends = handle(&mut machine, &mut new.all(), None);
            assert_eq!(ends, Ok(None));
            if handled {
                let within = bit(SIGPIPE) | bit(SIGALRM);
                assert_eq!((new.pc, machine.signals[0].mask), (ACTION.handler, within));
                assert_eq!(leaves(&mut machine, &new).0, None);
            } else {
                assert_eq!(new, Saved::of_a_program());
            }
            assert_eq!(
                (machine.signals[0].mask, machine.signals[0].before),
                (mask, None)
            );
        }
    }

    /// A timer rings once however often it was due, and each sends a signal of its own.
    #[test]
    fn fos_guanf_timers_ring_by_their_own_clocks() {
        let mut timer = Timer {
            at: Some(10),
            every: 5,
        };
        assert!(!timer.rang(9));
        assert_eq!(timer.left(0), (NS_PER_US, 5));
        assert!(timer.rang(10));
        assert_eq!(timer.at, Some(15));
        assert!(timer.rang(26));
        assert_eq!(timer.at, Some(30));
        let mut once = Timer {
            at: Some(3 * NS),
            every: 0,
        };
        assert_eq!(once.left(NS), (2 * NS, 0));
        assert!(once.rang(3 * NS) && !once.rang(u64::MAX));
        assert_eq!(once.left(0), (0, 0));
        let mut last = Timer {
            at: Some(u64::MAX - 1),
            every: 2,
        };
        assert!(last.rang(u64::MAX));
        assert_eq!(last.at, None);

        let mut machine = Machine::new(TargetIsa::X86_64);
        machine.signals[0].mask = u64::MAX;
        let at = |at| Timer {
            at: Some(at),
            every: 0,
        };
        let signals = &mut machine.signals[0];
        assert!(!signals.counts_time());
        (signals.alarm, signals.program_time, signals.own_time) = (at(5), at(6), at(9));
        assert!(signals.counts_time());
        assert_eq!(signals.next_alarm(), Some(5));
        let used = |user_ns, system_ns| CpuTime { user_ns, system_ns };
        machine.own().at_time(4);
        machine.own().has_used(used(5, 3));
        assert_eq!(machine.signals[0].waiting(), 0);
        // Only the second counts what the kernel did for it.
        machine.own().has_used(used(5, 4));
        assert_eq!(machine.signals[0].waiting(), bit(SIGPROF));
        machine.own().has_used(used(6, 4));
        machine.own().at_time(5);
        let rang = bit(SIGPROF) | bit(SIGVTALRM) | bit(SIGALRM);
        assert_eq!(machine.signals[0].pending[To::Process as usize], rang);
        let origin = machine.own().take(To::Process, SIGALRM);
        assert_eq!((origin.code, origin.pid), (SI_KERNEL, 0));
        assert!(!machine.signals[0].counts_time());

        // The program names each by its number.
        for (number, early, late, signal) in [
            (ITIMER_VIRTUAL, (999, 9_000), (1_000, 0), SIGVTALRM),
            (ITIMER_PROF, (900, 99), (900, 100), SIGPROF),
        ] {
            let mut machine = Machine::new(TargetIsa::X86_64);
            machine.signals[0].mask = u64::MAX;
            let one_us = [0u64, 0, 0, 1].map(u64::to_le_bytes);
            assert_eq!(machine.write(BASE, one_us.as_flattened()), Ok(Ok(())));
            let args = [number, BASE, 0, 0, 0, 0];
            let budget = &mut AllocBudget::unlimited();
            let set = answer(&mut machine, Syscall::Setitimer, args, budget);
            assert_eq!(set, Ok(Some(Outcome::Return(0))));
            for ((user_ns, system_ns), rang) in [(early, 0), (late, bit(signal))] {
                machine.own().has_used(used(user_ns, system_ns));
                assert_eq!(machine.signals[0].waiting(), rang, "{number}");
            }
        }
    }

    #[test]
    fn audit_frame_enter_resets_fp_state_on_both_isas() {
        for isa in [TargetIsa::X86_64, TargetIsa::Aarch64] {
            let mut machine = Machine::new(isa);
            machine.acts_on(SIGALRM, ACTION);
            assert_eq!(machine.sends(SIGALRM, SI_USER, CHILD), Ok(()));
            let old = Saved::of_a_program();
            let mut new = old.clone();
            assert_eq!(handle(&mut machine, &mut new.all(), None), Ok(None));

            let mut expected_fp = [0u8; FP_BYTES];
            if isa == TargetIsa::X86_64 {
                put(&mut expected_fp, 0, &FCW_AT_START.to_le_bytes());
                put(
                    &mut expected_fp,
                    FXSAVE_MXCSR,
                    &MXCSR_AT_START.to_le_bytes(),
                );
            }
            assert_eq!(
                new.fp, expected_fp,
                "signal handler entry must start with clean FP/SIMD state on {isa:?}"
            );

            // sigreturn still restores the interrupted program's original FP state from the frame.
            let (ends, found) = leaves(&mut machine, &new);
            assert_eq!((ends, found), (None, old.after_a_frame(isa)));
        }
    }

    /// Whom `kill` reaches, and that a signal that would stop anybody is sent to nobody.
    #[test]
    fn fos_guanf_kill_reaches_all_it_names_or_none() {
        let mut machine = Machine::new(TargetIsa::X86_64);
        for signals in &mut machine.signals {
            signals.mask = u64::MAX;
        }
        let waits = |machine: &mut Machine| {
            let waits = [0, 1].map(|at| machine.signals[at].waiting() != 0);
            machine.zone.end(OWN);
            machine.zone.end(CHILD);
            for signals in &mut machine.signals {
                signals.pending = [0; 2];
            }
            waits
        };
        for (to, reached) in [
            (OWN as i32, [true, false]),
            (CHILD as i32, [false, true]),
            (0, [true, true]),
            (-(OWN as i32), [true, true]),
            // Everybody but itself.
            (-1, [false, true]),
        ] {
            // One of a terminal is sent as any other, as it would stop nobody here.
            for signal in [SIGALRM, SIGTSTP, SIGTTIN, SIGTTOU] {
                let sent = kill(&mut machine, to, signal);
                assert_eq!(sent, Outcome::Return(0), "{to} {signal}");
                assert_eq!(waits(&mut machine), reached, "{to} {signal}");
            }
            assert_eq!(kill(&mut machine, to, SIGSTOP), Outcome::Stops);
            assert_eq!(waits(&mut machine), [false; 2], "{to}");
        }
        for (to, signal, errno) in [
            (9, SIGALRM, ESRCH),
            (9, SIGNALS + 1, ESRCH),
            (-(CHILD as i32), 0, ESRCH),
            (OWN as i32, SIGNALS + 1, EINVAL),
        ] {
            let sent = kill(&mut machine, to, signal);
            assert_eq!(sent, Outcome::Return(-errno), "{to} {signal}");
        }
        assert_eq!(waits(&mut machine), [false; 2]);
    }

    #[test]
    fn tkill_and_tgkill_sigkill_to_sibling_reaches_thread_group_owner() {
        const SIBLING_TID: u64 = 99;
        struct SiblingMachine {
            inner: Machine,
            sibling: Signals,
        }
        impl Program for SiblingMachine {
            type Stop = Infallible;
            fn isa(&self) -> TargetIsa {
                self.inner.isa()
            }
            fn read(&mut self, va: u64, into: &mut [u8]) -> Result<Result<(), i64>, Infallible> {
                self.inner.read(va, into)
            }
            fn write(&mut self, va: u64, from: &[u8]) -> Result<Result<(), i64>, Infallible> {
                self.inner.write(va, from)
            }
        }
        impl Signalled for SiblingMachine {
            fn own(&mut self) -> Addressee<'_> {
                self.inner.own()
            }
            fn addressee(&mut self, pid: u64) -> Option<Addressee<'_>> {
                self.inner.addressee(pid)
            }
            fn task(&mut self, tid: u64) -> Option<Addressee<'_>> {
                if tid == SIBLING_TID {
                    return Some(Addressee {
                        pid: OWN,
                        tid: SIBLING_TID,
                        signals: &mut self.sibling,
                        most: self.inner.most,
                        zone: &mut self.inner.zone,
                    });
                }
                self.inner.task(tid)
            }
            fn uid(&self) -> u32 {
                self.inner.uid()
            }
            fn group(&self) -> u64 {
                self.inner.group()
            }
            fn peers(&self) -> impl Iterator<Item = Peer> {
                self.inner.peers()
            }
            fn now(&mut self) -> Result<u64, Infallible> {
                self.inner.now()
            }
            fn used(&mut self) -> Result<CpuTime, Infallible> {
                self.inner.used()
            }
            fn stack_pointer(&mut self) -> Result<u64, Infallible> {
                self.inner.stack_pointer()
            }
            fn restorer(&mut self) -> Option<u64> {
                self.inner.restorer()
            }
        }

        let mut m = SiblingMachine {
            inner: Machine::new(TargetIsa::X86_64),
            sibling: Signals::default(),
        };
        // Non-SIGKILL tkill to parked sibling stays thread-directed to the sibling.
        assert_eq!(
            tkill(&mut m, Some(OWN), SIBLING_TID, SIGALRM),
            Outcome::Return(0)
        );
        assert_eq!(m.inner.signals[0].waiting() & bit(SIGALRM), 0);
        assert_ne!(m.sibling.waiting() & bit(SIGALRM), 0);

        // Unblockable SIGKILL via tgkill/tkill to parked sibling must reach the group owner
        // immediately so the live thread cannot escape termination via execve.
        assert_eq!(
            tkill(&mut m, Some(OWN), SIBLING_TID, SIGKILL),
            Outcome::Return(0)
        );
        assert_ne!(m.inner.signals[0].waiting() & bit(SIGKILL), 0);
        assert!(m.inner.zone.acts(OWN, &m.inner.signals[0]));
    }
}
