//! `GFT.04 G2` (`fos-3iai1`: `fos-tzap`, `fos-jsup`, `fos-h73n`, `fos-1onx`, `fos-93a3`):
//! Linux-compatible signals, masks, writable `ucontext` delivery/sigreturn,
//! `SA_RESTART` vs `EINTR` without duplicating partial I/O progress, sessions,
//! process groups, foreground controlling-terminal routing, and PTY hangup (`plan §15`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec::Vec;

pub const SIGHUP: u8 = 1;
pub const SIGINT: u8 = 2;
pub const SIGQUIT: u8 = 3;
pub const SIGKILL: u8 = 9;
pub const SIGUSR1: u8 = 10;
pub const SIGUSR2: u8 = 12;
pub const SIGTERM: u8 = 15;
pub const SIGCONT: u8 = 18;
pub const SIGSTOP: u8 = 19;
pub const SIGTSTP: u8 = 20;

pub const SA_RESTART: u32 = 0x1000_0000;
pub const SA_NODEFER: u32 = 0x4000_0000;

pub const fn sig_bit(sig: u8) -> u64 {
    if sig == 0 || sig > 64 {
        0
    } else {
        1u64 << (sig - 1)
    }
}

const UNBLOCKABLE_MASK: u64 = sig_bit(SIGKILL) | sig_bit(SIGSTOP);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SigAction {
    pub handler_addr: u64,
    pub sa_mask: u64,
    pub sa_flags: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserSignalContext {
    pub pc: u64,
    pub arg0: u64,
    pub saved_sigmask: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcRunState {
    Running,
    Stopped(u8),
    Terminated(u8),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoInterruptOutcome {
    RestartSyscall,
    Eintr,
    ShortReturn(usize),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveredFrame {
    pub sig: u8,
    pub handler_addr: u64,
    pub active_mask_in_handler: u64,
    pub ucontext: UserSignalContext,
}

/// Signal & context state for a Linux-personality process (`fos-tzap`, `fos-h73n`).
#[derive(Clone, Debug)]
pub struct SignalProcess {
    pub pid: u64,
    pub pgid: u64,
    pub sid: u64,
    pub state: ProcRunState,
    pub blocked_mask: u64,
    pub pending_mask: u64,
    pub pc: u64,
    pub arg0: u64,
    handlers: BTreeMap<u8, SigAction>,
    pub delivered_log: Vec<u8>,
}

impl SignalProcess {
    pub fn new(pid: u64, pgid: u64, sid: u64, pc: u64) -> Self {
        Self {
            pid,
            pgid,
            sid,
            state: ProcRunState::Running,
            blocked_mask: 0,
            pending_mask: 0,
            pc,
            arg0: 0,
            handlers: BTreeMap::new(),
            delivered_log: Vec::new(),
        }
    }

    pub fn set_blocked_mask(&mut self, mask: u64) {
        self.blocked_mask = mask & !UNBLOCKABLE_MASK;
    }

    pub fn install_action(&mut self, sig: u8, action: SigAction) -> bool {
        if sig == SIGKILL || sig == SIGSTOP || sig == 0 || sig > 64 {
            return false;
        }
        self.handlers.insert(sig, action);
        true
    }

    pub fn queue_signal(&mut self, sig: u8) {
        if sig == 0 || sig > 64 || matches!(self.state, ProcRunState::Terminated(_)) {
            return;
        }
        if sig == SIGCONT {
            // POSIX: SIGCONT clears pending stop signals and resumes a stopped process!
            self.pending_mask &= !(sig_bit(SIGSTOP) | sig_bit(SIGTSTP));
            if matches!(self.state, ProcRunState::Stopped(_)) {
                self.state = ProcRunState::Running;
            }
            if !self.handlers.contains_key(&SIGCONT) {
                self.delivered_log.push(SIGCONT);
                return;
            }
        } else if sig == SIGSTOP || sig == SIGTSTP {
            // POSIX: queuing a stop signal discards any pending SIGCONT!
            self.pending_mask &= !sig_bit(SIGCONT);
        }
        self.pending_mask |= sig_bit(sig);
    }

    /// Dequeue the lowest-numbered pending UNBLOCKED signal, building a writable
    /// `UserSignalContext` and applying `sa_mask` (`fos-tzap`).
    pub fn deliver_next(&mut self) -> Option<DeliveredFrame> {
        if matches!(self.state, ProcRunState::Terminated(_)) {
            return None;
        }
        let deliverable = if matches!(self.state, ProcRunState::Stopped(_)) {
            // POSIX: a stopped process delivers ONLY SIGKILL until SIGCONT resumes it.
            self.pending_mask & sig_bit(SIGKILL)
        } else {
            self.pending_mask & !self.blocked_mask
        };
        if deliverable == 0 {
            return None;
        }
        let sig = if (deliverable & sig_bit(SIGKILL)) != 0 {
            // POSIX: SIGKILL terminates immediately ahead of lower-numbered catchable signals.
            SIGKILL
        } else {
            (deliverable.trailing_zeros() as u8) + 1
        };
        self.pending_mask &= !sig_bit(sig);

        if sig == SIGKILL {
            self.state = ProcRunState::Terminated(SIGKILL);
            self.delivered_log.push(SIGKILL);
            return None;
        }
        if sig == SIGSTOP || (sig == SIGTSTP && !self.handlers.contains_key(&SIGTSTP)) {
            self.state = ProcRunState::Stopped(sig);
            self.delivered_log.push(sig);
            return None;
        }
        if let Some(&act) = self.handlers.get(&sig) {
            let saved_ctx = UserSignalContext {
                pc: self.pc,
                arg0: self.arg0,
                saved_sigmask: self.blocked_mask,
            };
            let mut next_mask = self.blocked_mask | act.sa_mask;
            if (act.sa_flags & SA_NODEFER) == 0 {
                next_mask |= sig_bit(sig);
            }
            self.blocked_mask = next_mask & !UNBLOCKABLE_MASK;
            self.pc = act.handler_addr;
            self.delivered_log.push(sig);
            return Some(DeliveredFrame {
                sig,
                handler_addr: act.handler_addr,
                active_mask_in_handler: self.blocked_mask,
                ucontext: saved_ctx,
            });
        }
        // Default termination for unhandled SIGHUP/SIGINT/SIGTERM
        if matches!(sig, SIGHUP | SIGINT | SIGQUIT | SIGTERM) {
            self.state = ProcRunState::Terminated(sig);
        }
        // `SIGCONT` is already logged once on `queue_signal` when waking/continuing.
        if sig != SIGCONT {
            self.delivered_log.push(sig);
        }
        None
    }

    /// Restore execution state & signal mask from a handler-edited `UserSignalContext`
    /// (`fos-tzap`), stripping unblockable `SIGKILL`/`SIGSTOP` just like Linux `rt_sigreturn`.
    pub fn sigreturn(&mut self, edited_ctx: UserSignalContext) {
        self.pc = edited_ctx.pc;
        self.arg0 = edited_ctx.arg0;
        self.blocked_mask = edited_ctx.saved_sigmask & !UNBLOCKABLE_MASK;
    }

    /// Determine blocking I/O outcome when interrupted by `sig` (`fos-h73n`):
    /// - If `already_transferred > 0`: MUST return `ShortReturn(already_transferred)` without
    ///   restarting or duplicating partial progress (even when `SA_RESTART` is set!).
    /// - If `already_transferred == 0`: restarts if `SA_RESTART` is set, else returns `Eintr`.
    pub fn interrupt_blocking_io(&self, sig: u8, already_transferred: usize) -> IoInterruptOutcome {
        if already_transferred > 0 {
            return IoInterruptOutcome::ShortReturn(already_transferred);
        }
        let restart = self
            .handlers
            .get(&sig)
            .is_some_and(|act| (act.sa_flags & SA_RESTART) != 0);
        if restart {
            IoInterruptOutcome::RestartSyscall
        } else {
            IoInterruptOutcome::Eintr
        }
    }
}

/// Controlling-terminal session and job-control coordinator (`fos-jsup`, `fos-1onx`).
#[derive(Clone, Debug)]
pub struct ControllingSession {
    pub sid: u64,
    pub fg_pgid: u64,
    pub hung_up: bool,
    procs: BTreeMap<u64, SignalProcess>,
}

impl ControllingSession {
    pub fn new(sid: u64, initial_fg_pgid: u64) -> Self {
        Self {
            sid,
            fg_pgid: initial_fg_pgid,
            hung_up: false,
            procs: BTreeMap::new(),
        }
    }

    pub fn add_process(&mut self, proc_state: SignalProcess) {
        self.procs.insert(proc_state.pid, proc_state);
    }

    pub fn tcsetpgrp(&mut self, new_fg_pgid: u64) -> bool {
        if self.hung_up {
            return false;
        }
        self.fg_pgid = new_fg_pgid;
        true
    }

    /// Deliver a terminal-generated signal (`SIGINT`, `SIGTSTP`, `SIGQUIT`) STRICTLY to
    /// the foreground process group selected at the moment of the event (`fos-1onx`, `fos-jsup`).
    pub fn send_terminal_signal(&mut self, sig: u8) -> Vec<u64> {
        if self.hung_up {
            return Vec::new();
        }
        let mut recipients = Vec::new();
        let target_pgid = self.fg_pgid;
        for proc_state in self.procs.values_mut() {
            if proc_state.sid == self.sid
                && proc_state.pgid == target_pgid
                && !matches!(proc_state.state, ProcRunState::Terminated(_))
            {
                proc_state.queue_signal(sig);
                let _ = proc_state.deliver_next();
                recipients.push(proc_state.pid);
            }
        }
        recipients
    }

    /// Send explicit `SIGCONT` to a job process group (`fg` / `bg`, `fos-jsup`).
    pub fn resume_pgrp(&mut self, pgid: u64) -> Vec<u64> {
        let mut resumed = Vec::new();
        for proc_state in self.procs.values_mut() {
            if proc_state.sid == self.sid
                && proc_state.pgid == pgid
                && !matches!(proc_state.state, ProcRunState::Terminated(_))
            {
                proc_state.queue_signal(SIGCONT);
                let _ = proc_state.deliver_next();
                resumed.push(proc_state.pid);
            }
        }
        resumed
    }

    /// PTY master hangup (`fos-jsup`): marks terminal hung up and delivers `SIGHUP`
    /// (plus `SIGCONT` for any stopped process so it can observe `SIGHUP` per POSIX!)
    /// to every live member of the controlling session's foreground and stopped groups.
    pub fn pty_hangup(&mut self) -> BTreeSet<u64> {
        self.hung_up = true;
        let mut notified = BTreeSet::new();
        for proc_state in self.procs.values_mut() {
            if proc_state.sid != self.sid || matches!(proc_state.state, ProcRunState::Terminated(_))
            {
                continue;
            }
            let was_stopped = matches!(proc_state.state, ProcRunState::Stopped(_));
            if proc_state.pgid == self.fg_pgid || was_stopped {
                proc_state.queue_signal(SIGHUP);
                if was_stopped {
                    proc_state.queue_signal(SIGCONT);
                }
                while proc_state.deliver_next().is_some() {}
                notified.insert(proc_state.pid);
            }
        }
        notified
    }

    pub fn process(&self, pid: u64) -> Option<&SignalProcess> {
        self.procs.get(&pid)
    }

    pub fn process_mut(&mut self, pid: u64) -> Option<&mut SignalProcess> {
        self.procs.get_mut(&pid)
    }
}
