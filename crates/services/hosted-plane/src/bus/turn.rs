//! When a request runs, and what it does before (`fos-zckc7.4`).
//!
//! All requests share one log, so they take turns in the order they arrived. What
//! can take long does not happen in a turn, because every other client would wait
//! for it. Such a request says in its turn what it needs (`Work`), gives the turn
//! back, does the work, and takes another turn with the result (`Ready`). That turn
//! checks that the result still holds. Nobody sees anything of a request before
//! its last turn. If it ends earlier, it has done nothing.
//!
//! What was read of the files goes stale as soon as another turn changes one. So
//! the server keeps a list of what it changes (`Touched`), and the last turn reads
//! only those files again.

#[cfg(test)]
use super::thread;
use super::{
    Arc, AtomicBool, BTreeSet, Caller, Child, DispatchOutcome, Duration, GoOn, HostedServer,
    HostedState, Instant, Introduced, JsonValue, MediationPosture, Method, Mutex, Ordering,
    PathBuf, PoisonError, ProfileJail, RefCell, Request, SpentApproval, Touched, UnixStream, Way,
    WorkflowError, Write, durable, end_child, fs, needs_a_person, now_ms, parse_json, session,
};
use crate::reply;
use crate::workflow::{KnownFiles, Reading, WorkspaceCopy, branch_dirs, is_free_branch};
use std::collections::VecDeque;
use std::io;
use std::panic::{self, AssertUnwindSafe};
use std::sync::Condvar;
use std::sync::atomic::AtomicUsize;

/// How long a request may take that does not say so. Clients wait 30 seconds.
pub(super) const USUAL_LIMIT: Duration = Duration::from_secs(25);
/// One day.
const MOST_LIMIT_MS: u64 = 86_400_000;
/// A deadline, a client that is gone and a server that stops are noticed so soon.
pub(super) const LOOK_EVERY: Duration = Duration::from_millis(50);
/// The most connections that one server serves at a time across all sockets.
const MOST_CONNECTIONS: usize = 256;
/// Connection slots reserved exclusively for `oper.sock` so operators get in even
/// when clients saturate `nerve.sock` and `mcp.sock`.
const OPERATOR_RESERVE: usize = 16;
/// Client connection slots shared across `nerve.sock` and `mcp.sock`.
const CLIENT_CONNECTIONS: usize = MOST_CONNECTIONS - OPERATOR_RESERVE;

/// Why a request ended before its last turn, or could not complete because of a panic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ended {
    Deadline,
    ClientGone,
    Cancelled,
    Stopping,
    /// This request panicked inside its turn, so nobody can say what it wrote.
    Panicked,
    /// An earlier request panicked in its turn, so this server has to stop.
    Broken,
}

impl Ended {
    /// What the client hears. Nothing only if nobody is listening any more.
    pub(super) fn refusal(self) -> Option<WorkflowError> {
        let (code, why, details) = match self {
            Self::Deadline => (
                "DEADLINE_EXCEEDED",
                "the time of this request was over before it could be carried out. Nothing was done. Send it again, with more time in `deadline_ms` if it has much to do",
                JsonValue::Null,
            ),
            Self::Stopping => (
                "SERVER_STOPPING",
                "this server is stopping. Nothing was done. Send the request again when a server runs",
                JsonValue::Null,
            ),
            Self::Panicked => (
                "OUTCOME_UNKNOWN",
                "a handler panicked while carrying out this request; its outcome is unknown and this server is stopping. Check what became of the operation before sending it again",
                JsonValue::obj(vec![("cause", JsonValue::str_val("handler_panic"))]),
            ),
            Self::Broken => (
                "SERVER_STOPPING",
                "this server is stopping because an earlier request panicked. Nothing was done for this request. Start a new server and send it again",
                JsonValue::obj(vec![("cause", JsonValue::str_val("handler_panic"))]),
            ),
            Self::ClientGone | Self::Cancelled => return None,
        };
        Some(WorkflowError::new(code, why, details))
    }
}

/// How long the client of a request waits, by what the request says.
pub(super) fn limit_of(said: Option<&JsonValue>) -> Result<Duration, WorkflowError> {
    let Some(said) = said.filter(|said| **said != JsonValue::Null) else {
        return Ok(USUAL_LIMIT);
    };
    let ms = said.as_u64().filter(|ms| (1..=MOST_LIMIT_MS).contains(ms));
    ms.map(Duration::from_millis).ok_or_else(|| {
        let why = format!("a deadline is a whole number of milliseconds from 1 to {MOST_LIMIT_MS}");
        WorkflowError::new("INVALID_ARGUMENT", why, JsonValue::Null)
    })
}

/// Whether a read only took longer than its time limit.
pub(super) fn is_pause(e: &io::Error) -> bool {
    use io::ErrorKind::{Interrupted, TimedOut, WouldBlock};
    matches!(e.kind(), Interrupted | TimedOut | WouldBlock)
}

/// Whether nobody can read a reply on this connection any more. A client that only
/// has nothing more to say still reads.
pub(super) fn is_gone(mut stream: &UnixStream) -> bool {
    stream.write(&[]).is_err_and(|e| !is_pause(&e))
}

/// What can end a request before its last turn.
pub(super) struct Limits<'a> {
    until: Instant,
    clock: &'a dyn Fn() -> Instant,
    gone: &'a dyn Fn() -> bool,
    cancelled: &'a dyn Fn() -> bool,
    stop: &'a AtomicBool,
    broken: Option<&'a AtomicBool>,
}

impl<'a> Limits<'a> {
    pub(super) fn new(limit: Duration, gone: &'a dyn Fn() -> bool, stop: &'a AtomicBool) -> Self {
        Self {
            until: Instant::now() + limit,
            clock: &Instant::now,
            gone,
            cancelled: &|| false,
            stop,
            broken: None,
        }
    }

    pub(super) fn with_cancelled(mut self, cancelled: &'a dyn Fn() -> bool) -> Self {
        self.cancelled = cancelled;
        self
    }

    fn with_broken<'b>(&'b self, broken: &'b AtomicBool) -> Limits<'b> {
        Limits {
            until: self.until,
            clock: self.clock,
            gone: self.gone,
            cancelled: self.cancelled,
            stop: self.stop,
            broken: Some(broken),
        }
    }

    fn is_stopped_or_broken(&self) -> bool {
        self.broken.is_some_and(|b| b.load(Ordering::SeqCst)) || self.stop.load(Ordering::SeqCst)
    }

    fn check(&self) -> Result<(), Ended> {
        if self.broken.is_some_and(|b| b.load(Ordering::SeqCst)) {
            Err(Ended::Broken)
        } else if self.stop.load(Ordering::SeqCst) {
            Err(Ended::Stopping)
        } else if (self.clock)() >= self.until {
            Err(Ended::Deadline)
        } else if (self.gone)() {
            Err(Ended::ClientGone)
        } else if (self.cancelled)() {
            Err(Ended::Cancelled)
        } else {
            Ok(())
        }
    }
}

/// Turns in the order in which they were asked for.
#[derive(Debug, Default)]
struct Turns {
    line: Mutex<Line>,
    moved: Condvar,
}

/// The first number has its turn.
#[derive(Debug, Default)]
struct Line {
    next: u64,
    numbers: VecDeque<u64>,
}

/// A place in the line. It is given up when this goes away.
struct Turn<'a> {
    turns: &'a Turns,
    number: u64,
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let line = self.turns.line.lock();
        let mut line = line.unwrap_or_else(PoisonError::into_inner);
        line.numbers.retain(|number| *number != self.number);
        self.turns.moved.notify_all();
    }
}

impl Turns {
    /// Wait for a turn, but not longer than the request may.
    fn take(&self, limits: &Limits<'_>) -> Result<Turn<'_>, Ended> {
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        let number = line.next;
        line.next += 1;
        line.numbers.push_back(number);
        let turn = Turn {
            turns: self,
            number,
        };
        loop {
            let first = line.numbers.front() == Some(&number);
            // Without the lock on the line, which giving up the place needs.
            drop(line);
            limits.check()?;
            if first {
                return Ok(turn);
            }
            line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
            // The one before may have gone, or the server may have stopped or broken, in the meantime.
            if line.numbers.front() != Some(&number) && !limits.is_stopped_or_broken() {
                let waited = self.moved.wait_timeout(line, LOOK_EVERY);
                line = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }
    /// Wait for a follow-up turn after a request's last turn has already begun
    /// (for example, finishing `service.restart` after retiring the old worker).
    /// Only stops early if the server is broken, returning `Ended::Panicked` so the
    /// caller never reports `wrote=none`.
    fn take_final(&self, broken: &AtomicBool) -> Result<Turn<'_>, Ended> {
        let mut line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
        let number = line.next;
        line.next += 1;
        line.numbers.push_back(number);
        let turn = Turn {
            turns: self,
            number,
        };
        loop {
            let first = line.numbers.front() == Some(&number);
            drop(line);
            if broken.load(Ordering::SeqCst) {
                return Err(Ended::Panicked);
            }
            if first {
                return Ok(turn);
            }
            line = self.line.lock().unwrap_or_else(PoisonError::into_inner);
            if line.numbers.front() != Some(&number) && !broken.load(Ordering::SeqCst) {
                let waited = self.moved.wait_timeout(line, LOOK_EVERY);
                line = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }
}

/// Test-only deterministic two-sided rendezvous gate (no sleep-for-luck).
#[cfg(test)]
#[derive(Debug, Default)]
pub(super) struct Gate {
    state: Mutex<(bool, bool)>,
    changed: Condvar,
}

#[cfg(test)]
impl Gate {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn pause(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.0 = true;
        self.changed.notify_all();
        while !guard.1 {
            guard = self
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(super) fn wait_arrived(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while !guard.0 {
            guard = self
                .changed
                .wait(guard)
                .unwrap_or_else(PoisonError::into_inner);
        }
    }

    pub(super) fn release(&self) {
        let mut guard = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        guard.1 = true;
        self.changed.notify_all();
    }
}

/// The lines in which the requests of one server wait.
#[derive(Debug, Default)]
pub(super) struct Lines {
    turns: Turns,
    /// One copy of the workspace is made at a time, so that many requests cannot
    /// fill the disk together.
    copies: Turns,
    /// Set once any turn panics, so waiting and later requests fail closed immediately.
    broken: AtomicBool,
    /// Active client connections across `nerve.sock` and `mcp.sock`.
    client_connections: AtomicUsize,
    /// Active operator connections on `oper.sock` (reserved pool).
    operator_connections: AtomicUsize,
    /// Test-only gate pausing the next `Work::SpawnService` before spawning.
    #[cfg(test)]
    spawn_gate: Mutex<Option<Arc<Gate>>>,
    /// Test-only gate pausing `Work::RestartService` after durable `OpIntent` and before Turn 2.
    #[cfg(test)]
    restart_gate: Mutex<Option<Arc<Gate>>>,
    /// Test-only gate pausing `mcp::serve` after a `tools/call` finishes its turn and before sending the reply.
    #[cfg(test)]
    mcp_reply_gate: Mutex<Option<Arc<Gate>>>,
    /// Test-only switch dropping the `mcp.sock` connection right after a `tools/call` finishes its turn.
    #[cfg(test)]
    mcp_drop_next_reply: AtomicBool,
    /// Test-only peak unread bytes (`queued + buf`) held by an MCP `Inbox` while peeking.
    #[cfg(test)]
    mcp_max_inbox_bytes: AtomicUsize,
    /// Test-only counter of `Inbox::poll_cancel` polls while a request waits.
    #[cfg(test)]
    mcp_inbox_polls: AtomicUsize,
    /// Test-only gate pausing `mcp::fast_ping` right before checking `broken`/`stop`.
    #[cfg(test)]
    mcp_fast_ping_gate: Mutex<Option<Arc<Gate>>>,
}

/// RAII guard holding one connection slot on `Lines`.
pub(super) struct ConnectionGuard {
    lines: Arc<Lines>,
    operator: bool,
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let counter = if self.operator {
            &self.lines.operator_connections
        } else {
            &self.lines.client_connections
        };
        counter.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Lines {
    /// Try to reserve a connection slot immediately. Operator connections draw from
    /// their dedicated reserve so an operator still gets in when clients take every
    /// client slot.
    pub(super) fn try_acquire_connection(
        self: &Arc<Self>,
        operator: bool,
    ) -> Option<ConnectionGuard> {
        let (counter, limit) = if operator {
            (&self.operator_connections, OPERATOR_RESERVE)
        } else {
            (&self.client_connections, CLIENT_CONNECTIONS)
        };
        let mut cur = counter.load(Ordering::SeqCst);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange(cur, cur + 1, Ordering::SeqCst, Ordering::SeqCst) {
                Ok(_) => {
                    return Some(ConnectionGuard {
                        lines: Arc::clone(self),
                        operator,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    pub(super) fn is_broken(&self) -> bool {
        self.broken.load(Ordering::SeqCst)
    }

    pub(super) fn mark_broken(&self) {
        self.broken.store(true, Ordering::SeqCst);
        for turns in [&self.turns, &self.copies] {
            let line = turns.line.lock().unwrap_or_else(PoisonError::into_inner);
            turns.moved.notify_all();
            drop(line);
        }
    }

    #[cfg(test)]
    pub(super) fn turn_waiters(&self) -> usize {
        self.turns
            .line
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .numbers
            .len()
    }

    #[cfg(test)]
    pub(super) fn set_spawn_gate(&self, gate: Arc<Gate>) {
        *self
            .spawn_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    #[cfg(test)]
    fn take_spawn_gate(&self) -> Option<Arc<Gate>> {
        self.spawn_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(super) fn set_restart_gate(&self, gate: Arc<Gate>) {
        *self
            .restart_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    #[cfg(test)]
    fn take_restart_gate(&self) -> Option<Arc<Gate>> {
        self.restart_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(super) fn set_mcp_reply_gate(&self, gate: Arc<Gate>) {
        *self
            .mcp_reply_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    #[cfg(test)]
    pub(super) fn take_mcp_reply_gate(&self) -> Option<Arc<Gate>> {
        self.mcp_reply_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(super) fn arm_mcp_drop_next_reply(&self) {
        self.mcp_drop_next_reply.store(true, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn take_mcp_drop_next_reply(&self) -> bool {
        self.mcp_drop_next_reply.swap(false, Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn note_mcp_inbox_poll(&self, held_bytes: usize) {
        self.mcp_max_inbox_bytes
            .fetch_max(held_bytes, Ordering::SeqCst);
        self.mcp_inbox_polls.fetch_add(1, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(super) fn mcp_max_inbox_bytes(&self) -> usize {
        self.mcp_max_inbox_bytes.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    pub(super) fn set_mcp_fast_ping_gate(&self, gate: Arc<Gate>) {
        *self
            .mcp_fast_ping_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(gate);
    }

    #[cfg(test)]
    pub(super) fn take_mcp_fast_ping_gate(&self) -> Option<Arc<Gate>> {
        self.mcp_fast_ping_gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
    }

    #[cfg(test)]
    pub(super) fn mcp_inbox_polls(&self) -> usize {
        self.mcp_inbox_polls.load(Ordering::SeqCst)
    }
}

/// What has to happen before the turn that carries out a request.
pub(super) enum Work {
    /// Ask the system about these processes, and what is above the caller.
    Processes {
        wanted: BTreeSet<u32>,
        caller: Option<u32>,
    },
    /// Ask a worker how it is.
    Ping {
        sock: PathBuf,
        pid: u32,
        region: u64,
    },
    /// Start a supervised service worker and wait for its ready line and initial ping.
    SpawnService {
        jail: ProfileJail,
        worker_bin: Option<PathBuf>,
        limit: Duration,
        name: String,
        region_id: u64,
        generation: u32,
    },
    /// Spawn the replacement worker for a `service.restart` whose old worker was
    /// already retired and whose `OpIntent` is already durable in Witness.
    RestartService(Box<PendingRestart>),
    /// Copy the workspace for a new branch.
    Copy {
        profile: PathBuf,
        workspace: PathBuf,
        mark: u64,
        hold: Option<Arc<Mutex<()>>>,
    },
    /// Read all files in these directories.
    Read {
        roots: Vec<PathBuf>,
        mark: u64,
        hold: Option<Arc<Mutex<()>>>,
    },
    /// Test-only hook: panic inside `Work::run` outside `state.lock()`.
    Panic,
}

/// State carried from Phase 1 of `service.restart` (retire old worker) across
/// the off-lock spawn of the replacement worker into Phase 2 (commit/settle).
pub(super) struct PendingRestart {
    pub(super) jail: ProfileJail,
    pub(super) worker_bin: Option<PathBuf>,
    pub(super) worker_limit: Duration,
    pub(super) name: String,
    pub(super) started_by: String,
    pub(super) new_region: u64,
    pub(super) generation: u32,
    pub(super) restarts: u32,
    pub(super) new_token: String,
    pub(super) old_pid: Option<u32>,
    pub(super) old_region: u64,
    pub(super) retired_tok: Option<String>,
    pub(super) request_id: String,
    pub(super) posture: MediationPosture,
    pub(super) surface: String,
    pub(super) op_id: String,
    pub(super) caller: Caller,
    pub(super) before: u64,
    pub(super) lost: u64,
    pub(super) doubtful: u64,
    pub(super) spent: Option<SpentApproval>,
    pub(super) request: Option<Request>,
    pub(super) ends: [u64; 3],
}

/// Result of spawning the replacement worker for `service.restart`.
pub(super) struct Restarted {
    pub(super) pending: Box<PendingRestart>,
    pub(super) outcome: Result<SpawnedWorker, String>,
}

/// A worker started outside the state lock, owned until the commit turn adopts it.
/// Dropping it unadopted kills and reaps the child and removes its socket.
pub(super) struct SpawnedWorker {
    pub(super) child: Option<Child>,
    pub(super) pid: u32,
    pub(super) svc_sock: PathBuf,
    pub(super) token_digest: String,
}

impl Drop for SpawnedWorker {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            end_child(&mut child);
            durable::discard(&self.svc_sock);
        }
    }
}

/// The outcome of starting a service worker outside the state lock.
pub(super) struct Spawned {
    pub(super) name: String,
    pub(super) region_id: u64,
    pub(super) generation: u32,
    pub(super) token: String,
    pub(super) outcome: Result<SpawnedWorker, String>,
}

/// What a request found out before its turn.
#[derive(Default)]
pub(super) struct Ready {
    processes: session::Seen,
    pub(super) pong: Option<Pong>,
    pub(super) spawned: Option<Spawned>,
    pub(super) restarted: Option<Restarted>,
    pub(super) copy: Option<Result<WorkspaceCopy, WorkflowError>>,
    reading: Option<Reading>,
}

impl Ready {
    /// For a request of the process `pid`, which a person started at a terminal.
    #[cfg(test)]
    pub(super) fn of_a_person(pid: u32) -> Self {
        Self {
            processes: session::Seen::of_a_person(pid),
            ..Self::default()
        }
    }
}

/// What this turn knows about the files of the workspace and of the branches.
pub(super) fn known_files<'a>(
    touched: &'a RefCell<Touched>,
    ready: Option<&'a Ready>,
) -> KnownFiles<'a> {
    let reading = ready.and_then(|ready| ready.reading.as_ref());
    KnownFiles { touched, reading }
}

/// `check`, but only after nobody holds the store any more.
fn when_free<'a>(
    hold: Option<&'a Arc<Mutex<()>>>,
    check: GoOn<'a>,
) -> impl Fn() -> io::Result<()> + 'a {
    move || {
        if let Some(hold) = hold {
            drop(hold.lock());
        }
        check()
    }
}

/// What the worker in this region said. No other worker ever has its number.
pub(super) struct Pong {
    pub(super) region: u64,
    pub(super) said: Result<String, String>,
}

impl Work {
    fn run(self, lines: &Lines, limits: &Limits<'_>, ready: &mut Ready) -> Result<(), Ended> {
        let copies = &lines.copies;
        let check = || {
            let over = |_| io::Error::other("the request ended");
            limits.check().map_err(over)
        };
        match self {
            Self::Processes { wanted, caller } => {
                for pid in wanted {
                    limits.check()?;
                    if caller == Some(pid) {
                        ready.processes.learn_line(pid);
                    } else {
                        ready.processes.learn(pid);
                    }
                }
            }
            Self::Ping { sock, pid, region } => {
                let said = HostedState::ping_service_sock(&sock, pid, &check);
                ready.pong = Some(Pong { region, said });
            }
            Self::SpawnService {
                jail,
                worker_bin,
                limit,
                name,
                region_id,
                generation,
            } => {
                ready.spawned = None;
                #[cfg(test)]
                if let Some(gate) = lines.take_spawn_gate() {
                    gate.pause();
                }
                let token = HostedState::new_service_token(&name, region_id, generation);
                let outcome = HostedState::spawn_service_worker_at(
                    &jail,
                    worker_bin.as_deref(),
                    &name,
                    region_id,
                    generation,
                    &token,
                    limit,
                    &check,
                )
                .map(|(child, pid, svc_sock, token_digest)| SpawnedWorker {
                    child: Some(child),
                    pid,
                    svc_sock,
                    token_digest,
                });
                ready.spawned = Some(Spawned {
                    name,
                    region_id,
                    generation,
                    token,
                    outcome,
                });
            }
            Self::RestartService(pending) => {
                #[cfg(test)]
                if let Some(gate) = lines.take_restart_gate() {
                    gate.pause();
                }
                // Phase 1 already wrote OpIntent and retired the old worker; finish
                // spawning within `worker_limit` unless the server is stopping or broken.
                let stop_or_broken = || {
                    if limits.is_stopped_or_broken() {
                        Err(io::Error::other("server is stopping or broken"))
                    } else {
                        Ok(())
                    }
                };
                let outcome = HostedState::spawn_service_worker_at(
                    &pending.jail,
                    pending.worker_bin.as_deref(),
                    &pending.name,
                    pending.new_region,
                    pending.generation,
                    &pending.new_token,
                    pending.worker_limit,
                    &stop_or_broken,
                )
                .map(|(child, pid, svc_sock, token_digest)| SpawnedWorker {
                    child: Some(child),
                    pid,
                    svc_sock,
                    token_digest,
                });
                ready.restarted = Some(Restarted { pending, outcome });
                // Do NOT abort with `Ended::Deadline`/`Ended::Stopping` (`wrote=none`):
                // Phase 2 must run to commit or report `OUTCOME_UNKNOWN`.
                return Ok(());
            }
            Self::Copy {
                profile,
                workspace,
                mark,
                hold,
            } => {
                let _only = copies.take(limits)?;
                let go_on = when_free(hold.as_ref(), &check);
                let copy = WorkspaceCopy::make(&profile, &workspace, Some(mark), &go_on);
                ready.copy = Some(copy);
            }
            Self::Read { roots, mark, hold } => {
                let go_on = when_free(hold.as_ref(), &check);
                ready.reading = Some(Reading::make(roots, mark, &go_on));
            }
            Self::Panic => {
                #[cfg(test)]
                if let Some(gate) = lines.take_spawn_gate() {
                    gate.pause();
                }
                panic!("injected pre-turn work panic");
            }
        }
        // If it ended during the work, the result is only what was left of it.
        limits.check()
    }
}

/// Drops any unconsumed pre-turn work if a handler panics before finishing its turn.
struct ClearReady<'a>(&'a mut HostedState);

impl Drop for ClearReady<'_> {
    fn drop(&mut self) {
        self.0.ready = None;
    }
}

/// Carry out one request, in as many turns as it needs.
pub(super) fn attend(
    state: &Mutex<HostedState>,
    lines: &Lines,
    limits: &Limits<'_>,
    mut each: impl FnMut(&mut HostedState) -> Option<DispatchOutcome>,
) -> Result<Option<DispatchOutcome>, Ended> {
    let mut ready = Ready::default();
    let limits = limits.with_broken(&lines.broken);
    loop {
        let finalizing = ready.restarted.is_some();
        if lines.is_broken() || state.is_poisoned() {
            lines.mark_broken();
            return Err(if finalizing {
                Ended::Panicked
            } else {
                Ended::Broken
            });
        }
        let turn = if finalizing {
            lines.turns.take_final(&lines.broken)?
        } else {
            lines.turns.take(&limits)?
        };
        let next_ready = std::mem::take(&mut ready);
        let ran = panic::catch_unwind(AssertUnwindSafe(|| {
            let Ok(mut host) = state.lock() else {
                return Err(if finalizing {
                    Ended::Panicked
                } else {
                    Ended::Broken
                });
            };
            if lines.is_broken() {
                return Err(if finalizing {
                    Ended::Panicked
                } else {
                    Ended::Broken
                });
            }
            host.ready = Some(next_ready);
            let guard = ClearReady(&mut host);
            let outcome = each(guard.0);
            let next = guard.0.ready.take().unwrap_or_default();
            drop(guard);
            Ok((outcome, next))
        }));
        let outcome = match ran {
            Ok(Ok((outcome, next))) => {
                drop(turn);
                ready = next;
                outcome
            }
            Ok(Err(ended)) => {
                lines.mark_broken();
                drop(turn);
                return Err(ended);
            }
            Err(_) => {
                lines.mark_broken();
                drop(turn);
                return Err(Ended::Panicked);
            }
        };
        match outcome {
            Some(DispatchOutcome::Later(work)) => {
                match panic::catch_unwind(AssertUnwindSafe(|| work.run(lines, &limits, &mut ready)))
                {
                    Ok(Ok(())) => {}
                    Ok(Err(ended)) => return Err(ended),
                    Err(_) => {
                        lines.mark_broken();
                        return Err(Ended::Panicked);
                    }
                }
            }
            done => return Ok(done),
        }
    }
}

impl HostedServer {
    /// Whether a request panicked either while holding the server's state or
    /// during pre-turn work.
    pub fn is_broken(&self) -> bool {
        self.lines.is_broken() || self.state.is_poisoned()
    }

    /// Observe whether this server broke even after `shutdown(self)` consumes it,
    /// including a panic that occurs while open connections drain.
    pub fn broken_after_shutdown(&self) -> impl Fn() -> bool + 'static {
        let lines = Arc::clone(&self.lines);
        let state = Arc::clone(&self.state);
        move || lines.is_broken() || state.is_poisoned()
    }
}

impl HostedState {
    /// The refusal of a request that never had its last turn, or panicked inside one.
    pub(super) fn refused_early(surface: &str, req: &JsonValue, e: &WorkflowError) -> JsonValue {
        let text = |key| req.get(key).and_then(JsonValue::as_str);
        let id = text("request_id").filter(|id| !id.is_empty());
        let participating = req.get("tool_participating") == Some(&JsonValue::Bool(true));
        let method = text("method").and_then(Method::named);
        let mut reply = Self::err_envelope(
            id.unwrap_or("invalid"),
            MediationPosture::from_participating(participating),
            surface,
            e.code,
            &e.message,
            e.details.clone(),
        );
        if reply::class_in(&reply) == Some(reply::Class::UnknownOutcome) {
            let vault_only = method.is_some_and(|m| {
                let contract = m.contract();
                contract.name.starts_with("secret.") && !contract.repeats()
            });
            if vault_only {
                reply::name_vault_queries(&mut reply);
            } else if let Some(principal) = text("principal").filter(|p| !p.is_empty()) {
                let op_id = text("op_id")
                    .filter(|op| !op.is_empty())
                    .or(id)
                    .unwrap_or("invalid");
                let operation = reply::operation_ref(principal, op_id);
                reply::name_status_query(&mut reply, principal, &operation);
            }
        }
        Way::Out.reply(reply, method)
    }

    /// How this call learns about processes. A request from a socket has asked
    /// before its turn. The owner of this process asks now.
    pub(super) fn look(&self) -> impl Fn(u32) -> session::Found + '_ {
        let system = session::system();
        move |pid| match &self.ready {
            Some(ready) => ready.processes.look(pid),
            None => system(pid),
        }
    }

    /// What has to be done before this request can have its last turn. Nothing, if
    /// it has been done, or if the turn will refuse the request without it.
    pub(super) fn needs(
        &self,
        caller: &session::Caller,
        method: Method,
        op_id: &str,
        args: &JsonValue,
    ) -> Option<Work> {
        let ready = self.ready.as_ref()?;
        if self
            .faults
            .panic_next_work
            .as_ref()
            .is_some_and(|flag| flag.swap(false, Ordering::SeqCst))
        {
            return Some(Work::Panic);
        }
        if caller.operator && needs_a_person(method, args) {
            let nobody = self.sessions.nobody_asked(caller, now_ms(), &self.look());
            let wanted = ready.processes.missing();
            if !wanted.is_empty() {
                let caller = caller.peer.pid;
                return Some(Work::Processes { wanted, caller });
            }
            // The turn refuses it, so there is nothing to read for it.
            if nobody.is_some() {
                return None;
            }
        }
        // Of the previews, only this one reads files.
        let preview = args.get("dry_run") == Some(&JsonValue::Bool(true));
        if preview && method != Method::WorkspacePromote {
            return None;
        }
        Self::validate_posture_claim(args).ok()?;
        let args = self.arguments(method, args).ok()?;
        let text = |key| args.get(key).and_then(JsonValue::as_str);
        // For the first two, decide as the turn will, and see which processes that
        // looks for. What it decides without them does not count.
        match method {
            Method::SessionRegister => {
                let read_only = args.get("read_only") == Some(&JsonValue::Bool(true));
                let new = self.sessions.introduced(caller, read_only, now_ms());
                let new = new.ok()?;
                if matches!(new, Introduced::New { .. }) {
                    drop(session::record_of(&new, caller, &self.look()));
                }
            }
            Method::ApprovalVote => {
                let sessions = &self.sessions;
                // A repetition asks for a person before it looks at what the vote names.
                if self.operation(op_id).is_some() {
                    drop(sessions.nobody_asked(caller, now_ms(), &self.look()));
                }
                if let Some(challenge) = self.approvals.challenge(text("operation_id")?) {
                    let proposer = &challenge.proposer_id;
                    drop(sessions.dependence(proposer, caller, now_ms(), &self.look()));
                }
            }
            Method::ServicePing => {
                let service = self.services.get(text("name")?)?;
                let (pid, sock) = (service.pid?, service.svc_sock.clone()?);
                let region = service.region_id;
                let known = ready.pong.as_ref().map(|pong| pong.region);
                return (known != Some(region)).then_some(Work::Ping { sock, pid, region });
            }
            Method::WorkspaceFork => {
                let workspace = self.workspace_root.clone()?;
                let (seen, branch) = (self.workspace_now().ok()?, text("branch")?);
                let free = is_free_branch(&seen, branch);
                let begins = ready.copy.is_none() && free && self.operation(op_id).is_none();
                return begins.then(|| Work::Copy {
                    profile: self.jail.root().to_owned(),
                    workspace,
                    mark: self.touched.borrow().mark(),
                    hold: self.faults.hold_files.clone(),
                });
            }
            _ => {
                let roots = self.trees_of(method, &args);
                let touched = self.touched.borrow();
                let reading = ready.reading.as_ref();
                let begins = !roots.is_empty()
                    && !reading.is_some_and(|reading| reading.serves(&roots, &touched))
                    && self.operation(op_id).is_none();
                return begins.then(|| Work::Read {
                    roots,
                    mark: touched.mark(),
                    hold: self.faults.hold_files.clone(),
                });
            }
        }
        let wanted = ready.processes.missing();
        let caller = caller.peer.pid;
        (!wanted.is_empty()).then_some(Work::Processes { wanted, caller })
    }

    /// The directories of which this request reads every file.
    fn trees_of(&self, method: Method, args: &JsonValue) -> Vec<PathBuf> {
        let text = |key| args.get(key).and_then(JsonValue::as_str);
        let named = || Some(text("branch").map(str::to_owned).into_iter().collect());
        let (workspace, branches): (bool, Option<Vec<String>>) = match method {
            Method::WorkspaceSituation | Method::WorkspaceUndo => (true, Some(Vec::new())),
            Method::WorkspacePromote => (true, named()),
            Method::WorkspaceForkEdit => (false, named()),
            Method::WorkspaceCompare => {
                let given = Self::parse_opt_string_vec(args, "branches", true);
                // Without names it compares all of them.
                (true, given.ok().flatten().filter(|given| !given.is_empty()))
            }
            // Whoever asks for the approval of a promotion is told what it does.
            Method::ApprovalChallenge if text("effect_method") == Some("workspace.promote") => {
                let Some(Ok(asked)) = text("effect_args").map(parse_json) else {
                    return Vec::new();
                };
                return self.trees_of(Method::WorkspacePromote, &asked);
            }
            _ => return Vec::new(),
        };
        let root = self.workspace_root.as_ref().filter(|_| workspace);
        let root = root.and_then(|root| fs::canonicalize(root).ok());
        let seen = self.workspace_now().ok();
        let branches = seen.map(|seen| branch_dirs(&seen, &self.jail, branches.as_deref()));
        root.into_iter()
            .chain(branches.unwrap_or_default())
            .collect()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::bus::lease_tests::code;
    use crate::bus::{
        BTreeMap, BufRead, BufReader, FosUnixClient, HostedAtlas, HostedWitness, Path,
        WITNESS_FILE, WitnessKind, mcp, roundtrip_unix,
    };
    use crate::witness::settle_tests::profile;
    use crate::workflow::{
        WorkspaceJail, WorkspaceProfile, workspace_init, workspace_lease_release,
    };
    use std::os::unix::fs::MetadataExt;

    const HOUR: Duration = Duration::from_secs(3600);

    fn text(value: &str) -> JsonValue {
        JsonValue::str_val(value)
    }

    fn until(what: &str, done: impl Fn() -> bool) {
        let end = Instant::now() + Duration::from_secs(25);
        while !done() {
            assert!(Instant::now() < end, "waited in vain for {what}");
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The first who asked goes first. One who leaves holds nobody up.
    #[test]
    fn fos_zckc7_4_turns_go_in_order_and_are_given_up() {
        let (turns, order) = (Turns::default(), Mutex::new(Vec::new()));
        let length = || turns.line.lock().unwrap().numbers.len();
        let (stop, late) = (AtomicBool::new(false), AtomicBool::new(false));
        let stays = || false;
        thread::scope(|scope| {
            let first = turns.take(&Limits::new(HOUR, &stays, &stop)).unwrap();
            for nth in 1..=4 {
                let (turns, order, stop, late) = (&turns, &order, &stop, &late);
                scope.spawn(move || {
                    let after = Instant::now() + HOUR + HOUR;
                    let clock = || {
                        if nth == 2 && late.load(Ordering::SeqCst) {
                            after
                        } else {
                            Instant::now()
                        }
                    };
                    let limits = Limits {
                        clock: &clock,
                        ..Limits::new(HOUR, &stays, stop)
                    };
                    let turn = turns.take(&limits);
                    let ended = turn.as_ref().err().copied();
                    order.lock().unwrap().push((nth, ended));
                });
                until("a place in the line", || length() == nth + 1);
            }
            late.store(true, Ordering::SeqCst);
            until("the one who leaves", || !order.lock().unwrap().is_empty());
            assert_eq!(*order.lock().unwrap(), [(2, Some(Ended::Deadline))]);
            assert_eq!(length(), 4);
            drop(first);
        });
        let order = order.into_inner().unwrap();
        assert_eq!(order[1..], [(1, None), (3, None), (4, None)]);

        for (gone, stopped, ended) in [
            (true, false, Ended::ClientGone),
            (false, true, Ended::Stopping),
            (true, true, Ended::Stopping),
        ] {
            let (gone, stop) = (|| gone, AtomicBool::new(stopped));
            let turn = turns.take(&Limits::new(HOUR, &gone, &stop));
            assert_eq!(turn.err(), Some(ended));
            assert_eq!(length(), 0);
        }
    }

    #[test]
    fn fos_zckc7_4_only_a_client_that_cannot_read_is_gone() {
        let (server, client) = UnixStream::pair().unwrap();
        assert!(!is_gone(&server));
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(!is_gone(&server), "it still waits for the reply");
        drop(client);
        assert!(is_gone(&server));
    }

    /// A server on a workspace with three files. No copy of them gets any further
    /// while somebody holds `store`.
    struct Running {
        root: PathBuf,
        ws: PathBuf,
        server: HostedServer,
        store: Arc<Mutex<()>>,
    }

    impl Running {
        fn new(name: &str) -> Self {
            let (root, _) = profile(name);
            let ws = root.with_extension("ws");
            fs::create_dir(&ws).unwrap();
            let ws = fs::canonicalize(ws).unwrap();
            for name in ["a", "b", "c"] {
                fs::write(ws.join(name), name).unwrap();
            }
            workspace_init(&root, &ws, 1000, 2, 1).unwrap();
            let store = Arc::new(Mutex::new(()));
            let server = Self::serve(&root, &ws, &store);
            let new = Self {
                root,
                ws,
                server,
                store,
            };
            for who in ["ann", "bob"] {
                new.client().introduce(who).unwrap();
            }
            new
        }

        fn serve(root: &Path, ws: &Path, store: &Arc<Mutex<()>>) -> HostedServer {
            let jail = ProfileJail::open(root).unwrap();
            let server = HostedServer::start_with_workspace(jail, ws.to_owned()).unwrap();
            let mut state = server.state().lock().unwrap();
            state.faults.hold_files = Some(Arc::clone(store));
            drop(state);
            server
        }

        fn client(&self) -> FosUnixClient {
            FosUnixClient::new(self.server.nerve_socket().to_owned())
        }

        fn frame(
            &self,
            (who, op_id): (&str, &str),
            method: &str,
            args: Vec<(&str, JsonValue)>,
            deadline_ms: JsonValue,
        ) -> JsonValue {
            JsonValue::obj(vec![
                ("request_id", text("r")),
                ("surface", text("fos")),
                ("principal", text(who)),
                ("session", text(&self.client().secret_of(who).unwrap())),
                ("tool_participating", JsonValue::Bool(true)),
                ("op_id", text(op_id)),
                ("method", text(method)),
                ("args", JsonValue::obj(args)),
                ("deadline_ms", deadline_ms),
            ])
        }

        fn fork_frame(&self, who: &str, branch: &str, deadline_ms: JsonValue) -> JsonValue {
            let op_id = format!("{who}-{branch}");
            let args = vec![("branch", text(branch))];
            self.frame((who, &op_id), "workspace.fork", args, deadline_ms)
        }

        fn fork(&self, who: &str, branch: &str, deadline_ms: JsonValue) -> JsonValue {
            let frame = self.fork_frame(who, branch, deadline_ms);
            roundtrip_unix(self.server.nerve_socket(), &frame).unwrap()
        }

        /// The copies that are being made, and the forks that have begun.
        fn seen(&self) -> (usize, usize) {
            let state = self.server.state().lock().unwrap();
            (copies(&self.root), begun(&state))
        }

        fn remove(self) {
            let state = self.server.state().lock().unwrap();
            assert_eq!(state.touched.borrow().read_in_turn, 0);
            // What the log says is what the server showed.
            let shown = state.atlas.cut_digest();
            drop(state);
            assert!(self.server.shutdown().unwrap());
            let jail = ProfileJail::open(&self.root).unwrap();
            let log = HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
            let rebuilt = HostedAtlas::rebuild_from_records(&log).unwrap();
            assert_eq!(rebuilt.cut_digest(), shown);
            fs::remove_dir_all(&self.root).unwrap();
            fs::remove_dir_all(&self.ws).unwrap();
        }
    }

    fn copies(root: &Path) -> usize {
        let entries = fs::read_dir(root.join("forks")).into_iter().flatten();
        let names = entries.flatten().map(|entry| entry.file_name());
        let copies = names.filter(|name| name.to_string_lossy().starts_with(".copy-"));
        copies.count()
    }

    fn begun(state: &HostedState) -> usize {
        let records = state.witness.records().iter();
        let intents = records.filter(|rec| rec.kind == WitnessKind::OpIntent);
        let method = |payload: &JsonValue| payload.get("method").cloned();
        let forks = intents.filter(|rec| method(&rec.payload) == Some(text("workspace.fork")));
        forks.count()
    }

    fn files(dir: &Path) -> BTreeMap<PathBuf, String> {
        let mut found = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let (path, name) = (entry.path(), PathBuf::from(entry.file_name()));
            if path.is_dir() {
                let below = files(&path).into_iter();
                found.extend(below.map(|(rel, content)| (name.join(rel), content)));
            } else {
                found.insert(name, fs::read_to_string(path).unwrap());
            }
        }
        found
    }

    /// One agent makes a branch, and the store stands still. 32 others get all their
    /// answers in the meantime.
    #[test]
    fn fos_zckc7_4_nobody_waits_for_a_copy() {
        let plane = Running::new("t-copy");
        let store = Arc::clone(&plane.store);
        let still = store.lock().unwrap();
        thread::scope(|scope| {
            let plane = &plane;
            let fork = scope.spawn(move || plane.fork("ann", "new", JsonValue::Null));
            until("a copy", || copies(&plane.root) == 1);
            let others = (0..32).map(|nth| {
                scope.spawn(move || {
                    let (who, path) = (format!("agent-{nth}"), format!("p{nth}"));
                    for method in ["acquire", "list", "release"] {
                        let args = match method {
                            "list" => vec![],
                            _ => vec![("path", text(&path))],
                        };
                        let (op_id, args) = (format!("{who}-{method}"), JsonValue::obj(args));
                        let method = format!("workspace.lease.{method}");
                        let reply = plane.client().call(&who, true, &op_id, &method, args);
                        let reply = reply.unwrap();
                        assert_eq!(code(&reply), "ok", "{method}: {reply:?}");
                    }
                })
            });
            for other in others.collect::<Vec<_>>() {
                other.join().unwrap();
            }
            assert!(!fork.is_finished());
            assert_eq!(plane.seen(), (1, 0));
            drop(still);
            let reply = fork.join().unwrap();
            assert_eq!(code(&reply), "ok", "{reply:?}");
        });
        assert_eq!(plane.seen(), (0, 1));
        plane.remove();
    }

    /// A read-only session is refused before any work outside of a turn begins. If it
    /// were not, the copy would wait here until the time of the request is over.
    #[test]
    fn fos_j446s_a_read_only_session_starts_no_copy() {
        let plane = Running::new("j446s-copy");
        let store = Arc::clone(&plane.store);
        let still = store.lock().unwrap();
        let limit = JsonValue::obj(vec![("read_only", JsonValue::Bool(true))]);
        let own = plane
            .client()
            .call("eve", true, "in", "session.register", limit);
        assert_eq!(code(&own.unwrap()), "ok");
        let reply = plane.fork("eve", "new", JsonValue::Int(2000));
        assert_eq!(code(&reply), "PERMISSION_DENIED", "{reply:?}");
        assert_eq!(plane.seen(), (0, 0));
        drop(still);
        let reply = plane.fork("ann", "new", JsonValue::Null);
        assert_eq!(code(&reply), "ok", "{reply:?}");
        assert_eq!(plane.seen(), (0, 1));

        // A session that this one starts can only read too. The look before its turn has to
        // know that, or the log would not get the processes behind it.
        let secret = plane.client().secret_of("eve").unwrap();
        let limit = vec![("read_only", JsonValue::Bool(true))];
        let JsonValue::Object(mut frame) =
            plane.frame(("eve", "kid"), "session.register", limit, JsonValue::Null)
        else {
            panic!("a request has fields");
        };
        let own = crate::session::new_secret().unwrap();
        let who = [("principal", "kid"), ("session", own.as_str())];
        for (key, value) in who.into_iter().chain([("spawner", secret.as_str())]) {
            frame.insert(key.to_owned(), text(value));
        }
        let frame = JsonValue::Object(frame);
        let reply = roundtrip_unix(plane.server.nerve_socket(), &frame).unwrap();
        assert_eq!(code(&reply), "ok", "{reply:?}");
        let state = plane.server.state().lock().unwrap();
        for who in ["ann", "eve", "kid"] {
            let records = state.witness.records().iter();
            let mut made = records.filter(|rec| rec.kind == WitnessKind::SessionRegister);
            let made = made.find(|rec| rec.principal == who).unwrap();
            let peer = made.payload.get("peer").unwrap();
            let processes = peer.get("processes").and_then(JsonValue::as_array);
            assert!(
                processes.is_some_and(|all| !all.is_empty()),
                "{who}: {peer:?}"
            );
        }
        drop(state);
        plane.remove();
    }

    /// The workspace changes while its copy is being made. The branch has the files
    /// as they are in the turn of the fork, and its digest is theirs.
    #[test]
    fn fos_zckc7_4_a_branch_has_the_files_of_its_turn() {
        let plane = Running::new("t-turn");
        type Change = dyn Fn(&Path);
        let changes: [(&str, &Change); 4] = [
            ("changed", &|a| fs::write(a, "changed").unwrap()),
            ("a-directory", &|a| {
                fs::remove_file(a).unwrap();
                fs::create_dir(a).unwrap();
                fs::write(a.join("new"), "new").unwrap();
                fs::write(a.join("other"), "other").unwrap();
            }),
            ("a-file", &|a| {
                fs::remove_dir_all(a).unwrap();
                fs::write(a, "again").unwrap();
            }),
            ("gone", &|a| fs::remove_file(a).unwrap()),
        ];
        for (branch, change) in changes {
            let still = plane.store.lock().unwrap();
            let reply = thread::scope(|scope| {
                let fork = scope.spawn(|| plane.fork("ann", branch, JsonValue::Null));
                until("a copy", || copies(&plane.root) == 1);
                // By now it has read the first file, and the store stands still.
                thread::sleep(Duration::from_millis(50));
                change(&plane.ws.join("a"));
                drop(still);
                fork.join().unwrap()
            });
            assert_eq!(code(&reply), "ok", "{branch}: {reply:?}");
            let made = files(&plane.root.join("forks").join(branch));
            assert_eq!(made, files(&plane.ws), "{branch}");
            let now = WorkspaceJail::open(&plane.ws).unwrap();
            let (digest, count) = now.tree_digest().unwrap();
            let said = reply.get("data").and_then(|d| d.get("base_tree_digest"));
            assert_eq!(said, Some(&text(&digest)), "{branch}");
            assert_eq!(made.len(), count, "{branch}");
        }
        plane.remove();
    }

    /// The store stands still while a request reads all files. Others work on, and
    /// the answer has what they changed in the meantime.
    #[test]
    fn fos_zckc7_4_nobody_waits_for_a_reading() {
        let plane = Running::new("t-read");
        let call = |who: &str, op_id: &str, method: &str, args: Vec<(&str, JsonValue)>| {
            let args = JsonValue::obj(args);
            plane.client().call(who, true, op_id, method, args).unwrap()
        };
        let edit = |who: &str, op_id: &str, path: &str| {
            for (step, more) in [("lease.acquire", None), ("edit", Some(op_id))] {
                let mut args = vec![("path", text(path))];
                args.extend(more.map(|content| ("content", text(content))));
                let (id, method) = (format!("{op_id}-{step}"), format!("workspace.{step}"));
                let reply = call(who, &id, &method, args);
                assert_eq!(code(&reply), "ok", "{id}: {reply:?}");
            }
        };
        let fork = |branch: &str| {
            let reply = plane.fork("ann", branch, JsonValue::Null);
            assert_eq!(code(&reply), "ok", "{reply:?}");
        };
        let digest = |dir: PathBuf| {
            let now = WorkspaceJail::open(&dir).unwrap().tree_digest();
            text(&now.unwrap().0)
        };
        // Ann's request reads the files, then `bob` changes one, or nobody does.
        let read = |nth: usize, bob: bool, method: &str, args: Vec<(&str, JsonValue)>| {
            let idle = Arc::strong_count(&plane.store);
            let still = plane.store.lock().unwrap();
            let (call, edit, id) = (&call, &edit, format!("read-{nth}"));
            thread::scope(|scope| {
                let request = scope.spawn(move || call("ann", &id, method, args));
                // It has a hold on the store from its first turn on.
                until(method, || Arc::strong_count(&plane.store) > idle);
                if bob {
                    edit("bob", &format!("bob-{nth}"), &format!("new-{nth}/file"));
                }
                assert!(!request.is_finished(), "{method}");
                drop(still);
                request.join().unwrap()
            })
        };
        let of = |branch: &str| vec![("branch", text(branch))];
        let branch = |name: &str| plane.root.join("forks").join(name);
        let is = |reply: &JsonValue, key: &str, expected: &JsonValue| {
            assert_eq!(code(reply), "ok", "{key}: {reply:?}");
            let data = reply.get("data").unwrap();
            assert_eq!(data.get(key), Some(expected), "{reply:?}");
        };

        fork("one");
        edit("ann", "mine", "a");
        let reply = read(1, true, "workspace.situation", vec![]);
        is(&reply, "workspace_tree_digest", &digest(plane.ws.clone()));
        let reply = read(2, true, "workspace.compare", vec![]);
        is(&reply, "primary_tree_digest", &digest(plane.ws.clone()));
        let undo = vec![("agent", text("ann"))];
        let reply = read(3, true, "workspace.undo", undo);
        is(&reply, "workspace_tree_digest", &digest(plane.ws.clone()));
        assert_eq!(fs::read_to_string(plane.ws.join("a")).unwrap(), "a");
        let mut change = of("one");
        change.extend([("path", text("b")), ("content", text("changed"))]);
        let reply = read(4, true, "workspace.fork.edit", change);
        is(&reply, "branch_tree_digest", &digest(branch("one")));

        // The branch is up to date when the promotion begins, and not when it ends.
        for (nth, bob, name) in [(5, true, "two"), (6, false, "three")] {
            fork(name);
            let mut change = of(name);
            change.extend([("path", text("b")), ("content", text(name))]);
            let id = format!("change-{name}");
            let reply = call("ann", &id, "workspace.fork.edit", change);
            assert_eq!(code(&reply), "ok", "{reply:?}");
            let before = digest(plane.ws.clone());
            let reply = read(nth, bob, "workspace.promote", of(name));
            if bob {
                assert_eq!(code(&reply), "PROMOTE_BASE_CONFLICT", "{reply:?}");
                assert_eq!(fs::read_to_string(plane.ws.join("b")).unwrap(), "b");
            } else {
                is(&reply, "promoted_tree_digest", &digest(plane.ws.clone()));
                assert_eq!(digest(plane.ws.clone()), digest(branch(name)));
                assert_ne!(digest(plane.ws.clone()), before);
            }
        }

        // So much changed that nobody knows what. Then all files are read again.
        let idle = Arc::strong_count(&plane.store);
        let still = plane.store.lock().unwrap();
        let reply = thread::scope(|scope| {
            let request = scope.spawn(|| call("ann", "last", "workspace.situation", vec![]));
            until("a reading", || Arc::strong_count(&plane.store) > idle);
            let state = plane.server.state().lock().unwrap();
            for _ in 0..=Touched::KEPT {
                state.touched.borrow_mut().note(&plane.ws.join("a"));
            }
            drop(state);
            fs::write(plane.ws.join("a"), "from outside").unwrap();
            drop(still);
            request.join().unwrap()
        });
        is(&reply, "workspace_tree_digest", &digest(plane.ws.clone()));
        plane.remove();
    }

    /// Files and directories change, also into each other. What is read again is
    /// what is there.
    #[test]
    fn fos_zckc7_4_what_is_read_again_is_what_is_there() {
        let (root, _) = profile("t-again");
        let dir = WorkspaceJail::open(&root).unwrap();
        let touched = RefCell::new(Touched::default());
        let known = KnownFiles {
            touched: &touched,
            reading: None,
        };
        // On a Mac, some of these are the same file.
        let paths = [
            "a", "a/b", "a/b/c", "a/b-2", "ab", "d/e/f", "A", "A/B", "D/e",
        ];
        let mut dice = 88_172_645_463_325_252_u64;
        let mut roll = |below: usize| {
            for (left, by) in [(true, 13), (false, 7), (true, 17)] {
                dice ^= if left { dice << by } else { dice >> by };
            }
            (dice % below as u64) as usize
        };
        let (mut last, mut full) = (dir.tree_map().unwrap(), 0);
        for round in 0..400 {
            let mark = touched.borrow().mark();
            for _ in 0..=roll(3) {
                let path = dir.root().join(paths[roll(paths.len())]);
                touched.borrow_mut().note(&path);
                if path.is_dir() {
                    fs::remove_dir_all(&path).unwrap();
                } else if path.is_file() {
                    fs::remove_file(&path).unwrap();
                }
                if roll(3) > 0 {
                    let above = path.ancestors().skip(1).find(|above| above.is_file());
                    if let Some(file) = above {
                        touched.borrow_mut().note(file);
                        fs::remove_file(file).unwrap();
                    }
                    fs::create_dir_all(path.parent().unwrap()).unwrap();
                    fs::write(&path, format!("{round}")).unwrap();
                }
            }
            let now = dir.tree_map().unwrap();
            let read = known.follow(&dir, mark, &last).unwrap().unwrap();
            assert_eq!(read, now, "round {round}");
            full += usize::from(now.len() > 2);
            last = now;
        }
        assert!(full > 50, "{full}");

        // The list has an end, and the directory itself is not one of its files.
        let mark = touched.borrow().mark();
        assert!(known.follow(&dir, mark, &last).is_some());
        touched.borrow_mut().note(dir.root());
        assert!(known.follow(&dir, mark, &last).is_none());
        let mark = touched.borrow().mark();
        for forgotten in [false, true] {
            assert_eq!(known.follow(&dir, mark, &last).is_none(), forgotten);
            let reading = Reading::make(Vec::new(), mark, &|| Ok(()));
            assert_eq!(reading.serves(&[], &touched.borrow()), !forgotten);
            for _ in 0..=Touched::KEPT {
                touched.borrow_mut().note(&dir.root().join("a"));
            }
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Two agents want the same branch, and one agent sends a request twice.
    #[test]
    fn fos_zckc7_4_of_two_forks_one_wins() {
        let plane = Running::new("t-two");
        for (first, second, branch, expected) in [
            ("ann", "bob", "one", ["BRANCH_ALREADY_EXISTS", "ok"]),
            ("ann", "ann", "same", ["ok", "ok"]),
        ] {
            let before = plane.seen().1;
            let still = plane.store.lock().unwrap();
            let mut replies = thread::scope(|scope| {
                let forks = [first, second].map(|who| {
                    let plane = &plane;
                    scope.spawn(move || plane.fork(who, branch, JsonValue::Null))
                });
                until("a copy", || copies(&plane.root) == 1);
                drop(still);
                forks.map(|fork| fork.join().unwrap())
            });
            replies.sort_by_key(|reply| code(reply).to_owned());
            assert_eq!(replies.each_ref().map(code), expected, "{replies:?}");
            assert_eq!(plane.seen(), (0, before + 1), "{branch}");
        }
        // Two branches with two names. The copy for the second one waits for the first.
        let still = plane.store.lock().unwrap();
        thread::scope(|scope| {
            let forks = ["left", "right"].map(|branch| {
                let plane = &plane;
                scope.spawn(move || plane.fork("ann", branch, JsonValue::Null))
            });
            until("a copy", || copies(&plane.root) == 1);
            for _ in 0..30 {
                thread::sleep(Duration::from_millis(10));
                assert_eq!(copies(&plane.root), 1, "copies at the same time");
            }
            drop(still);
            for fork in forks {
                let reply = fork.join().unwrap();
                assert_eq!(code(&reply), "ok", "{reply:?}");
            }
        });
        plane.remove();
    }

    /// The deadline passes, the client goes away, or the server stops, all while the
    /// store stands still.
    #[test]
    fn fos_zckc7_4_a_request_that_ends_early_has_done_nothing() {
        let plane = Running::new("t-end");
        let store = Arc::clone(&plane.store);
        let still = store.lock().unwrap();
        let limit = Duration::from_millis(500);
        let reply = thread::scope(|scope| {
            let fork = scope.spawn(|| plane.fork("ann", "late", JsonValue::Int(500)));
            // On a slow host the time can be over before the copy begins.
            until("a copy", || fork.is_finished() || copies(&plane.root) == 1);
            thread::sleep(limit);
            drop(still);
            fork.join().unwrap()
        });
        let is_refused = |reply: &JsonValue, expected: &str, exit: u8| {
            assert_eq!(code(reply), expected, "{reply:?}");
            assert_eq!(reply::exit_code(reply), exit, "{reply:?}");
            let error = reply.get("error").unwrap();
            assert_eq!(error.get("wrote"), Some(&text("none")), "{reply:?}");
            assert_eq!(error.get("retryable"), Some(&JsonValue::Bool(true)));
        };
        is_refused(&reply, "DEADLINE_EXCEEDED", 8);
        assert_eq!(plane.seen(), (0, 0));

        let still = store.lock().unwrap();
        let mut client = UnixStream::connect(plane.server.nerve_socket()).unwrap();
        let frame = plane.fork_frame("ann", "left", JsonValue::Null);
        let line = format!("{}\n", frame.to_canonical_string());
        client.write_all(line.as_bytes()).unwrap();
        until("a copy", || copies(&plane.root) == 1);
        let before = plane.server.handled_requests();
        drop(client);
        drop(still);
        let handled = || plane.server.handled_requests();
        until("the end of the request", || handled() > before);
        assert_eq!(plane.seen(), (0, 0));

        let still = store.lock().unwrap();
        let frame = plane.fork_frame("ann", "stopped", JsonValue::Null);
        let Running {
            root, ws, server, ..
        } = plane;
        let (state, stop) = (Arc::clone(server.state()), Arc::clone(&server.stop));
        let sock = server.nerve_socket().to_owned();
        let reply = thread::scope(|scope| {
            let fork = scope.spawn(|| roundtrip_unix(&sock, &frame).unwrap());
            until("a copy", || copies(&root) == 1);
            let ending = scope.spawn(move || server.shutdown().unwrap());
            until("the stop", || stop.load(Ordering::SeqCst));
            thread::sleep(Duration::from_millis(100));
            assert!(!ending.is_finished(), "it left a request behind");
            drop(still);
            assert!(ending.join().unwrap());
            fork.join().unwrap()
        });
        is_refused(&reply, "SERVER_STOPPING", 7);
        assert_eq!((copies(&root), begun(&state.lock().unwrap())), (0, 0));
        drop(state);

        // A server that was killed leaves its copy. The next one removes it, and the
        // requests work under their old ids.
        fs::create_dir_all(root.join("forks/.copy-1-0/a")).unwrap();
        let server = Running::serve(&root, &ws, &store);
        let plane = Running {
            root,
            ws,
            server,
            store,
        };
        assert_eq!(plane.seen(), (0, 0));
        for branch in ["late", "left", "stopped"] {
            let reply = plane.fork("ann", branch, JsonValue::Null);
            assert_eq!(code(&reply), "ok", "{reply:?}");
        }
        assert_eq!(plane.seen(), (0, 3));
        plane.remove();
    }

    /// The deadline of a rebuild passes while another request has its turn. The saved
    /// view stays, no record says anything, and the same request works later
    /// (`fos-j446s`).
    #[test]
    fn fos_j446s_a_rebuild_that_ends_early_changes_nothing() {
        let plane = Running::new("t-view");
        let view = plane.root.join("atlas.view");
        let seen = || {
            let of = fs::metadata(&view).unwrap();
            let when = (of.ino(), of.ctime(), of.ctime_nsec());
            (fs::read(&view).unwrap(), when)
        };
        let before = seen();
        let ask = |deadline_ms| {
            let frame = plane.frame(("ann", "view"), "atlas.rebuild", vec![], deadline_ms);
            roundtrip_unix(plane.server.nerve_socket(), &frame).unwrap()
        };
        let busy = plane.server.state().lock().unwrap();
        let end = busy.witness.head_seq();
        let reply = thread::scope(|scope| {
            let first = {
                let args = vec![];
                let frame =
                    plane.frame(("bob", "b"), "workspace.lease.list", args, JsonValue::Null);
                scope.spawn(|| roundtrip_unix(plane.server.nerve_socket(), &{ frame }).unwrap())
            };
            // Whoever comes second waits for the turn, which ends with the deadline.
            thread::sleep(Duration::from_millis(200));
            let late = scope.spawn(|| ask(JsonValue::Int(300)));
            thread::sleep(Duration::from_millis(600));
            drop(busy);
            assert_eq!(code(&first.join().unwrap()), "ok");
            late.join().unwrap()
        });
        assert_eq!(code(&reply), "DEADLINE_EXCEEDED", "{reply:?}");
        let wrote = reply.get("error").and_then(|e| e.get("wrote"));
        assert_eq!(wrote, Some(&text("none")), "{reply:?}");
        assert_eq!(seen(), before);
        let state = plane.server.state().lock().unwrap();
        assert_eq!(state.witness.head_seq(), end);
        drop(state);
        let reply = ask(JsonValue::Null);
        assert_eq!(code(&reply), "ok", "{reply:?}");
        assert_ne!(seen(), before);
        plane.remove();
    }

    /// A rebuild that has begun comes to its end, also when the time of its request is over
    /// or its client goes away, and the same request then gets the receipt. Meanwhile
    /// nobody writes to the log, neither another client nor another process
    /// (`fos-j446s`).
    #[test]
    fn fos_j446s_a_rebuild_that_has_begun_comes_to_its_end() {
        let plane = Running::new("t-begun");
        let jail = ProfileJail::open(&plane.root).unwrap();
        let nerve = plane.server.nerve_socket();
        // The view in use gets a wrong entry, so only a new one from the log is right.
        let hold = || {
            let gates = [(); 2].map(|()| Arc::new(Gate::new()));
            let mut state = plane.server.state().lock().unwrap();
            let mut sessions = state.atlas.sessions.values_mut();
            let ann = sessions.find(|session| session.principal == "ann");
            ann.unwrap().alias = "wrong".to_owned();
            state.faults.rebuild_gates = gates.clone().map(Some);
            (gates, state.witness.head_seq())
        };
        let has_begun = |gate: &Gate| gate.state.lock().unwrap().0;
        let files =
            || ["atlas.view", WITNESS_FILE].map(|name| fs::read(plane.root.join(name)).unwrap());
        let frame =
            |op_id: &str, limit| plane.frame(("ann", op_id), "atlas.rebuild", vec![], limit);
        let ask = |op_id: &str, limit| roundtrip_unix(nerve, &frame(op_id, limit)).unwrap();
        let read_log = || HostedWitness::verify_and_read_all(&jail, WITNESS_FILE).unwrap();
        let told = |reply: &JsonValue| {
            let of = |key| reply.get("data").and_then(|data| data.get(key)).cloned();
            ["matched_live_cut", "cut_digest", "applied_seq"].map(of)
        };
        // The file is the view of all that was in the log. Right after that the log has this
        // request once, and whoever asks again hears what the first one was told: that the
        // view in use was wrong. Another rebuild would not say so.
        let is_done = |op_id: &str, end: u64, reply: Option<&JsonValue>| {
            let mut records = read_log();
            records.retain(|rec| rec.seq <= end);
            let view = HostedAtlas::rebuild_from_records(&records).unwrap();
            assert!(view.matches_saved_view(&jail, "atlas.view"), "{op_id}");
            let again = ask(op_id, JsonValue::Null);
            let data = again.get("data").unwrap_or(&JsonValue::Null);
            let is_replayed = data.get("replayed") == Some(&JsonValue::Bool(true));
            assert!(is_replayed, "{again:?}");
            assert_eq!(told(&again)[0], Some(JsonValue::Bool(false)), "{again:?}");
            if let Some(reply) = reply {
                assert_eq!(told(&again), told(reply), "{op_id}");
            }
            let records = read_log();
            let of = records.iter().filter(|rec| rec.op_id == op_id);
            assert_eq!(of.map(|rec| rec.seq).collect::<Vec<_>>(), [end + 1]);
        };

        // Its time is over. On a slow host that can be before it begins.
        let (([gate, saved], end), before, mut limit) = (hold(), files(), 250_i64);
        saved.release();
        let (op_id, meanwhile, reply) = loop {
            let op_id = format!("late-{limit}");
            let (meanwhile, reply) = thread::scope(|scope| {
                let late = scope.spawn(|| ask(&op_id, JsonValue::Int(limit)));
                until("the rebuild", || late.is_finished() || has_begun(&gate));
                let is_held = has_begun(&gate);
                thread::sleep(Duration::from_millis(limit.unsigned_abs()));
                let meanwhile = is_held.then(files);
                if is_held {
                    gate.release();
                }
                (meanwhile, late.join().unwrap())
            });
            if let Some(meanwhile) = meanwhile {
                break (op_id, meanwhile, reply);
            }
            assert_eq!(code(&reply), "DEADLINE_EXCEEDED", "{reply:?}");
            limit *= 2;
        };
        assert!(meanwhile == before, "a file changed before the end");
        assert_eq!(code(&reply), "ok", "{reply:?}");
        is_done(&op_id, end, Some(&reply));

        // Nobody waits for the reply, and there is time to notice that.
        let line = format!("{}\n", frame("left", JsonValue::Null).to_canonical_string());
        let ([gate, saved], end) = hold();
        saved.release();
        let handled = plane.server.handled_requests();
        let mut client = UnixStream::connect(nerve).unwrap();
        client.write_all(line.as_bytes()).unwrap();
        until("the rebuild", || has_begun(&gate));
        drop(client);
        thread::sleep(3 * LOOK_EVERY);
        gate.release();
        until("the end of the request", || {
            plane.server.handled_requests() > handled
        });
        is_done("left", end, None);

        // Others want to write, before the new view is saved and after that.
        let ((gates, end), before) = (hold(), files());
        let (meanwhile, replies) = thread::scope(|scope| {
            let first = scope.spawn(|| ask("first", JsonValue::Null));
            until("the rebuild", || has_begun(&gates[0]));
            let other = scope.spawn(|| {
                let (args, now) = (vec![("path", text("b"))], JsonValue::Null);
                let frame = plane.frame(("bob", "second"), "workspace.lease.acquire", args, now);
                roundtrip_unix(nerve, &frame).unwrap()
            });
            let meanwhile = gates.each_ref().map(|gate| {
                until("the rebuild", || has_begun(gate));
                let profile = WorkspaceProfile::offline(&plane.root);
                let refused = workspace_lease_release(profile, &plane.ws, "ann", "a");
                thread::sleep(Duration::from_millis(300));
                let seen = (refused.err(), other.is_finished(), files());
                gate.release();
                seen
            });
            (meanwhile, [first, other].map(|of| of.join().unwrap()))
        });
        for (nth, (refused, is_finished, [view, log])) in meanwhile.into_iter().enumerate() {
            let refused = refused.map(|error| error.code);
            assert_eq!(refused, Some("WORKSPACE_BUSY"), "gate {nth}");
            assert!(!is_finished && log == before[1], "gate {nth}: a record");
            assert_eq!(view == before[0], nth == 0, "gate {nth}: the file");
        }
        assert_eq!(replies.each_ref().map(code), ["ok"; 2], "{replies:?}");
        is_done("first", end, Some(&replies[0]));
        let records = read_log();
        let mut bob = records.iter().filter(|rec| rec.principal == "bob");
        assert!(bob.next_back().is_some_and(|rec| rec.seq > end + 1));
        plane.remove();
    }

    /// While one request has its turn, 40 more arrive.
    #[test]
    fn fos_zckc7_4_every_connection_gets_an_answer() {
        let plane = Running::new("t-many");
        let busy = plane.server.state().lock().unwrap();
        let mut clients = Vec::new();
        for nth in 0..40 {
            let (id, method) = (format!("list-{nth}"), "workspace.lease.list");
            let frame = plane.frame(("ann", &id), method, vec![], JsonValue::Null);
            let mut client = UnixStream::connect(plane.server.nerve_socket()).unwrap();
            // macOS refuses this once the server has answered and closed its end.
            let limit = Some(Duration::from_secs(25));
            client.set_read_timeout(limit).unwrap();
            let line = format!("{}\n", frame.to_canonical_string());
            client.write_all(line.as_bytes()).unwrap();
            clients.push(client);
        }
        drop(busy);
        for (nth, client) in clients.into_iter().enumerate() {
            let mut line = String::new();
            BufReader::new(client).read_line(&mut line).unwrap();
            let reply = parse_json(&line).unwrap_or_else(|e| panic!("{nth}: {e}: {line:?}"));
            assert_eq!(code(&reply), "ok", "{nth}: {reply:?}");
        }
        plane.remove();
    }

    #[test]
    fn fos_zckc7_4_a_deadline_is_a_number_of_milliseconds() {
        assert_eq!(limit_of(None).unwrap(), USUAL_LIMIT);
        let plane = Running::new("t-ms");
        let before = plane.seen();
        let secret = plane.client().secret_of("ann").unwrap();
        for (said, good) in [
            (JsonValue::Null, true),
            (JsonValue::Int(60_000), true),
            (JsonValue::Int(86_400_000), true),
            (JsonValue::Int(86_400_001), false),
            (JsonValue::Int(0), false),
            (JsonValue::Int(-1), false),
            (JsonValue::Bool(true), false),
        ] {
            assert_eq!(limit_of(Some(&said)).is_ok(), good, "{said:?}");
            let expected = if good { "ok" } else { "INVALID_ARGUMENT" };
            let method = "workspace.lease.list";
            let frame = plane.frame(("ann", "ms"), method, vec![], said.clone());
            let reply = roundtrip_unix(plane.server.nerve_socket(), &frame).unwrap();
            assert_eq!(code(&reply), expected, "{said:?}: {reply:?}");

            // The same in the two forms of MCP: a tool, and a request of the protocol.
            let limit = || JsonValue::obj(vec![("fos/deadline_ms", said.clone())]);
            let ask = |method: &str, params: Vec<(&str, JsonValue)>| {
                let request = JsonValue::obj(vec![
                    ("jsonrpc", text("2.0")),
                    ("id", JsonValue::Int(1)),
                    ("method", text(method)),
                    ("params", JsonValue::obj(params)),
                ]);
                let who = ("ann", secret.as_str(), true);
                mcp::request_as(plane.server.mcp_socket(), who, &request).unwrap()
            };
            let tool = ("name", text("fos_workspace_lease_list"));
            let reply = ask("tools/call", vec![tool, ("_meta", limit())]);
            let result = reply.get("result").and_then(|r| r.get("structuredContent"));
            assert_eq!(code(result.unwrap()), expected, "{said:?}: {reply:?}");
            let reply = ask("tools/list", vec![("_meta", limit())]);
            let refused = reply.get("error").and_then(|e| e.get("code")).cloned();
            let expected = (!good).then_some(JsonValue::Int(-32602));
            assert_eq!(refused, expected, "{said:?}: {reply:?}");
        }
        assert_eq!(plane.seen(), before);
        plane.remove();
    }

    /// A handler panic inside `attend` poisons the state, reports the panicking
    /// request as `OUTCOME_UNKNOWN` (never done), and wakes waiting and later
    /// clients with a typed `SERVER_STOPPING` refusal within a bound (`fos-zckc7.26`).
    #[test]
    fn fos_zckc7_26_handler_panic_reports_unknown_and_wakes_waiters() {
        let (root, _) = profile("t-panic-turn");
        let jail = ProfileJail::open(&root).unwrap();
        let state = Mutex::new(HostedState::open(jail).unwrap());
        let lines = Lines::default();
        let stop = AtomicBool::new(false);
        let stays = || false;
        let in_turn = AtomicBool::new(false);
        let ran_after_panic = AtomicBool::new(false);

        let (first, second, waited_elapsed) = thread::scope(|scope| {
            let (state, lines, stop, stays, in_turn, ran_after_panic) =
                (&state, &lines, &stop, &stays, &in_turn, &ran_after_panic);
            let first = scope.spawn(move || {
                let limits = Limits::new(HOUR, stays, stop);
                attend(state, lines, &limits, |host| {
                    // Simulate a handler that already recorded durable Witness intent
                    // before panicking mid-turn.
                    host.witness
                        .append(
                            "op-panic-1",
                            "ann",
                            WitnessKind::OpIntent,
                            JsonValue::obj(vec![("method", text("lease.acquire"))]),
                        )
                        .unwrap();
                    in_turn.store(true, Ordering::SeqCst);
                    until("second client queued", || {
                        lines.turns.line.lock().unwrap().numbers.len() >= 2
                    });
                    panic!("simulated handler panic");
                })
            });
            until("first in turn", || in_turn.load(Ordering::SeqCst));
            let started = Instant::now();
            let second = scope.spawn(move || {
                let limits = Limits::new(HOUR, stays, stop);
                attend(state, lines, &limits, |_| {
                    ran_after_panic.store(true, Ordering::SeqCst);
                    Some(DispatchOutcome::Reply(JsonValue::obj(vec![])))
                })
            });
            let first_res = first.join().unwrap();
            let second_res = second.join().unwrap();
            (first_res, second_res, started.elapsed())
        });

        assert!(state.is_poisoned(), "panic in turn must poison state");
        assert!(lines.is_broken(), "panic in turn must mark lines broken");
        assert!(
            !ran_after_panic.load(Ordering::SeqCst),
            "waiting client must never run on suspect post-panic state"
        );
        assert!(
            waited_elapsed < Duration::from_secs(2),
            "waiting client must wake quickly after panic, took {waited_elapsed:?}"
        );

        // Panicking request itself is reported as OUTCOME_UNKNOWN, never ok/done.
        let Err(first_ended) = first else {
            panic!("expected panicking turn to end with Err(Ended::Panicked)");
        };
        assert_eq!(first_ended, Ended::Panicked);
        let panic_err = first_ended.refusal().unwrap();
        assert_eq!(panic_err.code, "OUTCOME_UNKNOWN");
        let req1 = JsonValue::obj(vec![
            ("request_id", text("req-panic")),
            ("principal", text("ann")),
            ("op_id", text("op-panic-1")),
            ("method", text("lease.acquire")),
            ("tool_participating", JsonValue::Bool(true)),
        ]);
        let reply1 = HostedState::refused_early("fos", &req1, &panic_err);
        assert_eq!(reply1.get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(code(&reply1), "OUTCOME_UNKNOWN");
        assert_eq!(reply::exit_code(&reply1), 11);
        let err1 = reply1.get("error").unwrap();
        assert_eq!(err1.get("wrote"), Some(&text("unknown")));
        assert_eq!(err1.get("retryable"), Some(&JsonValue::Bool(false)));
        let fix1 = err1.get("fix").and_then(JsonValue::as_array).unwrap();
        assert_eq!(fix1.len(), 1);
        let cmd1 = fix1[0].get("command").and_then(JsonValue::as_str).unwrap();
        assert!(
            cmd1.starts_with("fos op status ann op_"),
            "unexpected fix command: {cmd1}"
        );

        // Non-repeating secret methods point to vault queries rather than `fos op status`.
        let secret_req = JsonValue::obj(vec![
            ("request_id", text("req-secret")),
            ("principal", text("ann")),
            ("op_id", text("op-secret-1")),
            ("method", text("secret.add")),
            ("tool_participating", JsonValue::Bool(true)),
        ]);
        let secret_reply = HostedState::refused_early("fos", &secret_req, &panic_err);
        assert_eq!(code(&secret_reply), "OUTCOME_UNKNOWN");
        let secret_fix = secret_reply
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonValue::as_array)
            .unwrap();
        assert!(
            secret_fix
                .iter()
                .any(|c| c.get("command") == Some(&text("fos secret list")))
        );

        // Waiting client gets typed SERVER_STOPPING with wrote=none.
        let Err(second_ended) = second else {
            panic!("expected waiting turn to end with Err(Ended::Broken)");
        };
        assert_eq!(second_ended, Ended::Broken);
        let broken_err = second_ended.refusal().unwrap();
        assert_eq!(broken_err.code, "SERVER_STOPPING");
        let req2 = JsonValue::obj(vec![
            ("request_id", text("req-wait")),
            ("principal", text("bob")),
            ("op_id", text("op-wait-1")),
            ("method", text("atlas.query")),
            ("tool_participating", JsonValue::Bool(true)),
        ]);
        let reply2 = HostedState::refused_early("fos", &req2, &broken_err);
        assert_eq!(reply2.get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(code(&reply2), "SERVER_STOPPING");
        assert_eq!(reply::exit_code(&reply2), 7);
        let err2 = reply2.get("error").unwrap();
        assert_eq!(err2.get("wrote"), Some(&text("none")));
        assert_eq!(err2.get("retryable"), Some(&JsonValue::Bool(true)));

        // A third request arriving after the panic also fails closed immediately.
        let third_start = Instant::now();
        let third_limits = Limits::new(HOUR, &stays, &stop);
        let third = attend(&state, &lines, &third_limits, |_| {
            ran_after_panic.store(true, Ordering::SeqCst);
            None
        });
        let Err(third_ended) = third else {
            panic!("expected post-panic turn to end with Err(Ended::Broken)");
        };
        assert_eq!(third_ended, Ended::Broken);
        assert!(third_start.elapsed() < Duration::from_secs(1));
        assert!(!ran_after_panic.load(Ordering::SeqCst));

        fs::remove_dir_all(&root).unwrap();
    }

    /// Once a panic poisons `HostedServer`'s state, both `nerve.sock` and `mcp.sock`
    /// answer the next client with a typed refusal within a bound instead of silently
    /// closing connections, and shutdown still cleans up sockets (`fos-zckc7.26`).
    #[test]
    fn fos_zckc7_26_poisoned_server_gives_typed_refusals_over_both_sockets() {
        let plane = Running::new("t-panic-sock");
        let secret = plane.client().secret_of("ann").unwrap();

        // Open an authenticated MCP session before the panic so we can send a
        // `tools/call` on it right after the panic.
        let mut mcp_stream = UnixStream::connect(plane.server.mcp_socket()).unwrap();
        mcp_stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        mcp_stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let init = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("id", JsonValue::Int(1)),
            ("method", text("initialize")),
            (
                "params",
                JsonValue::obj(vec![
                    ("protocolVersion", text("2024-11-05")),
                    ("capabilities", JsonValue::obj(vec![])),
                    (
                        "clientInfo",
                        JsonValue::obj(vec![("name", text("t")), ("version", text("1"))]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![(
                            "fos/session",
                            JsonValue::obj(vec![
                                ("principal", text("ann")),
                                ("secret", text(&secret)),
                                ("participating", JsonValue::Bool(true)),
                            ]),
                        )]),
                    ),
                ]),
            ),
        ]);
        let initialized = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("method", text("notifications/initialized")),
        ]);
        let ping = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("id", JsonValue::Int(2)),
            ("method", text("ping")),
        ]);
        writeln!(mcp_stream, "{}", init.to_canonical_string()).unwrap();
        let mut mcp_reader = BufReader::new(mcp_stream.try_clone().unwrap());
        let mut line = String::new();
        mcp_reader.read_line(&mut line).unwrap();
        assert!(parse_json(line.trim()).unwrap().get("result").is_some());
        writeln!(mcp_stream, "{}", initialized.to_canonical_string()).unwrap();
        writeln!(mcp_stream, "{}", ping.to_canonical_string()).unwrap();
        line.clear();
        mcp_reader.read_line(&mut line).unwrap();
        assert!(parse_json(line.trim()).unwrap().get("result").is_some());

        assert!(!plane.server.is_broken());
        // Poison the server's state mutex as an unhandled panic inside a turn would.
        let state = Arc::clone(plane.server.state());
        let panicked = thread::spawn(move || {
            let guard = state.lock().unwrap();
            panic!("poison server state at seq {}", guard.witness.head_seq());
        })
        .join();
        assert!(panicked.is_err());
        assert!(plane.server.is_broken());

        // Next Nerve client gets a typed SERVER_STOPPING refusal within a bound.
        let started = Instant::now();
        let frame = plane.frame(
            ("bob", "after-panic"),
            "atlas.query",
            vec![],
            JsonValue::Null,
        );
        let reply = roundtrip_unix(plane.server.nerve_socket(), &frame).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "next nerve client waited too long: {:?}",
            started.elapsed()
        );
        assert_eq!(reply.get("ok"), Some(&JsonValue::Bool(false)));
        assert_eq!(code(&reply), "SERVER_STOPPING", "{reply:?}");
        assert_eq!(reply::exit_code(&reply), 7);
        let err = reply.get("error").unwrap();
        assert_eq!(err.get("wrote"), Some(&text("none")));
        assert_eq!(err.get("retryable"), Some(&JsonValue::Bool(true)));

        // Next MCP `tools/call` on the existing session also gets a typed refusal.
        let mcp_started = Instant::now();
        let call = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("id", JsonValue::Int(3)),
            ("method", text("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", text("fos_atlas_query")),
                    ("arguments", JsonValue::obj(vec![])),
                ]),
            ),
        ]);
        writeln!(mcp_stream, "{}", call.to_canonical_string()).unwrap();
        line.clear();
        mcp_reader.read_line(&mut line).unwrap();
        assert!(
            mcp_started.elapsed() < Duration::from_secs(2),
            "next mcp client waited too long: {:?}",
            mcp_started.elapsed()
        );
        let mcp_reply = parse_json(line.trim()).unwrap();
        let env = mcp_reply
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap_or_else(|| panic!("expected typed MCP refusal, got {mcp_reply:?}"));
        assert_eq!(code(env), "SERVER_STOPPING", "{env:?}");
        assert_eq!(reply::exit_code(env), 7);
        assert_eq!(
            env.get("error").and_then(|e| e.get("wrote")),
            Some(&text("none"))
        );

        drop(mcp_reader);
        drop(mcp_stream);
        let Running {
            root, ws, server, ..
        } = plane;
        assert!(server.shutdown().unwrap(), "sockets must unlink cleanly");
        // A fresh server can open the profile again from Witness.
        let fresh =
            HostedServer::start_with_workspace(ProfileJail::open(&root).unwrap(), ws.clone())
                .unwrap();
        let mut client = FosUnixClient::new(fresh.nerve_socket().to_owned());
        let ok = client
            .call(
                "bob",
                true,
                "after-restart",
                "atlas.query",
                JsonValue::obj(vec![]),
            )
            .unwrap();
        assert_eq!(code(&ok), "ok", "{ok:?}");
        assert!(fresh.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }

    struct RemoveDir(PathBuf);
    impl Drop for RemoveDir {
        fn drop(&mut self) {
            drop(fs::remove_dir_all(&self.0));
        }
    }

    /// Write a program that a test will run. `cp` makes the file, so this process never has it open
    /// for writing. If it had, another test that starts a program at that moment would leave it open
    /// in its child for a while, and nobody could run it then ("Text file busy").
    pub(crate) fn write_program(path: &Path, text: &str) {
        use std::os::unix::fs::PermissionsExt;

        let written = path.with_extension("written");
        fs::write(&written, text).unwrap();
        fs::set_permissions(&written, fs::Permissions::from_mode(0o700)).unwrap();
        let copied = std::process::Command::new("cp")
            .arg(&written)
            .arg(path)
            .status();
        assert!(copied.unwrap().success());
    }

    pub(crate) fn write_gated_worker_script(gate_dir: &Path) -> PathBuf {
        let script = gate_dir.join("gated_worker.py");
        let body = format!(
            r#"#!/usr/bin/env python3
import json, os, socket, sys, threading, time

args = sys.argv[1:]
sock_path = args[args.index("--sock") + 1]
svc_name = args[args.index("--name") + 1]
region = int(args[args.index("--region") + 1])
gen = int(args[args.index("--gen") + 1])
gate_dir = {gate_dir:?}

def watch_stdin():
    try:
        sys.stdin.buffer.read()
    except Exception:
        pass
    os._exit(0)
threading.Thread(target=watch_stdin, daemon=True).start()

rec = {{"name": svc_name, "region": region, "gen": gen, "sock": sock_path, "pid": os.getpid()}}
rec_path = os.path.join(gate_dir, f"{{svc_name}}-g{{gen}}.json")
tmp_path = f"{{rec_path}}.{{os.getpid()}}.tmp"
with open(tmp_path, "w") as f:
    json.dump(rec, f)
os.replace(tmp_path, rec_path)
with open(os.path.join(gate_dir, f"spawn-{{os.getpid()}}.json"), "w") as f:
    json.dump(rec, f)

if os.path.exists(sock_path):
    os.unlink(sock_path)
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
os.chmod(sock_path, 0o600)
srv.listen(8)

ready = {{
    "ready": True,
    "service": svc_name,
    "pid": os.getpid(),
    "region": region,
    "gen": gen,
    "sock": sock_path,
}}
print(json.dumps(ready), flush=True)

hold_flag = os.path.join(gate_dir, f"{{svc_name}}.hold")
release_flag = os.path.join(gate_dir, f"{{svc_name}}.release")
at_ping_flag = os.path.join(gate_dir, f"{{svc_name}}.at_ping")

while True:
    conn, _ = srv.accept()
    with conn:
        data = b""
        while not data.endswith(b"\n"):
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            continue
        if os.path.exists(hold_flag):
            open(at_ping_flag, "w").close()
            while not os.path.exists(release_flag):
                time.sleep(0.005)
        reply = {{
            "ok": True,
            "service": svc_name,
            "pid": os.getpid(),
            "region": region,
            "gen": gen,
            "token_digest": "test-digest",
        }}
        conn.sendall((json.dumps(reply) + "\n").encode())
"#,
            gate_dir = gate_dir.to_string_lossy()
        );
        write_program(&script, &body);
        script
    }

    fn read_spawn_record(gate_dir: &Path, name: &str, generation: u32) -> (u64, String) {
        let path = gate_dir.join(format!("{name}-g{generation}.json"));
        let raw = fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path:?}: {e}"));
        let parsed = parse_json(raw.trim()).unwrap();
        let region = parsed.get("region").and_then(JsonValue::as_u64).unwrap();
        let sock = parsed
            .get("sock")
            .and_then(JsonValue::as_str)
            .unwrap()
            .to_owned();
        (region, sock)
    }

    fn assert_all_spawns_unique(gate_dir: &Path) {
        let mut regions = BTreeSet::new();
        let mut socks = BTreeSet::new();
        let mut count = 0usize;
        for entry in fs::read_dir(gate_dir).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if !name.starts_with("spawn-") || !name.ends_with(".json") {
                continue;
            }
            let raw = fs::read_to_string(entry.path()).unwrap();
            let parsed = parse_json(raw.trim()).unwrap();
            let region = parsed.get("region").and_then(JsonValue::as_u64).unwrap();
            let sock = parsed
                .get("sock")
                .and_then(JsonValue::as_str)
                .unwrap()
                .to_owned();
            assert!(
                regions.insert(region),
                "duplicate region {region} across spawns in {gate_dir:?}"
            );
            assert!(
                socks.insert(sock.clone()),
                "duplicate socket {sock} across spawns in {gate_dir:?}"
            );
            count += 1;
        }
        assert!(count >= 3, "expected at least 3 worker spawns, got {count}");
    }

    /// Holding A in its spawn while a second start B runs out of time must not
    /// let a concurrent `service.restart` C reuse A's region id or socket path
    /// (`fos-zckc7.26`).
    #[test]
    fn fos_zckc7_26_waiting_start_timeout_does_not_overlap_restart_region() {
        let plane = Running::new("t-reg-wait");
        let gate_dir = RemoveDir(plane.root.with_extension("gate"));
        fs::create_dir(&gate_dir.0).unwrap();
        let script = write_gated_worker_script(&gate_dir.0);
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(script);
            state.faults.service_worker_limit = Some(Duration::from_secs(10));
        }

        // Start service `c` first so `service.restart("c")` has a live worker to replace.
        let c_start = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-c-start"),
                "service.start",
                vec![("name", text("c"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&c_start), "ok", "{c_start:?}");

        // Hold A at its initial ping and hold B silent so B hits its short deadline.
        fs::write(gate_dir.0.join("a.hold"), b"").unwrap();
        fs::write(gate_dir.0.join("b.hold"), b"").unwrap();

        let (reply_a, reply_b, reply_c) = thread::scope(|scope| {
            let a_frame = plane.frame(
                ("ann", "op-a-start"),
                "service.start",
                vec![("name", text("a"))],
                JsonValue::Null,
            );
            let sock = plane.server.nerve_socket();
            let t_a = scope.spawn(move || roundtrip_unix(sock, &a_frame).unwrap());
            until("A held at ping", || gate_dir.0.join("a.at_ping").exists());

            // B times out while A is still spawning.
            let b_frame = plane.frame(
                ("bob", "op-b-start"),
                "service.start",
                vec![("name", text("b"))],
                JsonValue::Int(200),
            );
            let reply_b = roundtrip_unix(sock, &b_frame).unwrap();

            // C restarts while A is still held in its spawn.
            let c_frame = plane.frame(
                ("ann", "op-c-restart"),
                "service.restart",
                vec![("name", text("c"))],
                JsonValue::Null,
            );
            let reply_c = roundtrip_unix(sock, &c_frame).unwrap();

            // Release A's gate so A finishes cleanly.
            fs::write(gate_dir.0.join("a.release"), b"").unwrap();
            (t_a.join().unwrap(), reply_b, reply_c)
        });

        assert_eq!(code(&reply_b), "DEADLINE_EXCEEDED", "{reply_b:?}");
        assert_all_spawns_unique(&gate_dir.0);
        let (a_region, a_sock) = read_spawn_record(&gate_dir.0, "a", 1);
        let (c_region, c_sock) = read_spawn_record(&gate_dir.0, "c", 2);
        assert_ne!(
            a_region, c_region,
            "start(a) and restart(c) reused region {a_region} (a_sock={a_sock}, c_sock={c_sock})"
        );
        assert_ne!(
            a_sock, c_sock,
            "start(a) and restart(c) reused socket path {a_sock}"
        );
        assert_eq!(code(&reply_c), "ok", "{reply_c:?}");
        assert_eq!(code(&reply_a), "ok", "{reply_a:?}");

        let ping_a = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-ping-a"),
                "service.ping",
                vec![("name", text("a"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        let ping_c = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-ping-c"),
                "service.ping",
                vec![("name", text("c"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&ping_a), "ok", "{ping_a:?}");
        assert_eq!(code(&ping_c), "ok", "{ping_c:?}");
        plane.remove();
    }

    /// Pausing A between the floor check and claim (or before spawning) while C
    /// restarts must still give A and C distinct region ids and socket paths
    /// (`fos-zckc7.26`).
    #[test]
    fn fos_zckc7_26_start_and_restart_do_not_share_region_across_claim_gap() {
        let plane = Running::new("t-reg-gap");
        let gate_dir = RemoveDir(plane.root.with_extension("gate"));
        fs::create_dir(&gate_dir.0).unwrap();
        let script = write_gated_worker_script(&gate_dir.0);
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(script);
            state.faults.service_worker_limit = Some(Duration::from_secs(10));
        }

        let c_start = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-gap-c-start"),
                "service.start",
                vec![("name", text("c"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&c_start), "ok", "{c_start:?}");

        let gate = Arc::new(Gate::new());
        plane.server.lines.set_spawn_gate(Arc::clone(&gate));

        let (reply_a, reply_c) = thread::scope(|scope| {
            let a_frame = plane.frame(
                ("ann", "op-gap-a-start"),
                "service.start",
                vec![("name", text("a"))],
                JsonValue::Null,
            );
            let sock = plane.server.nerve_socket();
            let t_a = scope.spawn(move || roundtrip_unix(sock, &a_frame).unwrap());
            gate.wait_arrived();

            let c_frame = plane.frame(
                ("ann", "op-gap-c-restart"),
                "service.restart",
                vec![("name", text("c"))],
                JsonValue::Null,
            );
            let reply_c = roundtrip_unix(sock, &c_frame).unwrap();
            gate.release();
            (t_a.join().unwrap(), reply_c)
        });

        assert_all_spawns_unique(&gate_dir.0);
        let (a_region, a_sock) = read_spawn_record(&gate_dir.0, "a", 1);
        let (c_region, c_sock) = read_spawn_record(&gate_dir.0, "c", 2);
        assert_ne!(
            a_region, c_region,
            "start(a) and restart(c) reused region {a_region} (a_sock={a_sock}, c_sock={c_sock})"
        );
        assert_ne!(
            a_sock, c_sock,
            "start(a) and restart(c) reused socket path {a_sock}"
        );
        assert_eq!(code(&reply_c), "ok", "{reply_c:?}");
        assert_eq!(code(&reply_a), "ok", "{reply_a:?}");

        let ping_a = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-gap-ping-a"),
                "service.ping",
                vec![("name", text("a"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        let ping_c = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-gap-ping-c"),
                "service.ping",
                vec![("name", text("c"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&ping_a), "ok", "{ping_a:?}");
        assert_eq!(code(&ping_c), "ok", "{ping_c:?}");
        plane.remove();
    }

    /// A silent or slow worker in `service.start` must not block an unrelated
    /// `service.start` (`fos-zckc7.26` / L1-3).
    #[test]
    fn fos_zckc7_26_silent_start_does_not_block_unrelated_service_start() {
        let plane = Running::new("t-l1-3");
        let gate_dir = RemoveDir(plane.root.with_extension("gate"));
        fs::create_dir(&gate_dir.0).unwrap();
        let script = write_gated_worker_script(&gate_dir.0);
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(script);
            state.faults.service_worker_limit = Some(Duration::from_millis(1200));
        }

        // Hold `svc-slow` at its ping gate (never released) so it hits worker limit,
        // while `svc-fast` answers immediately.
        fs::write(gate_dir.0.join("svc-slow.hold"), b"").unwrap();
        let sock = plane.server.nerve_socket();
        let (slow_reply, fast_reply) = thread::scope(|scope| {
            let slow_frame = plane.frame(
                ("ann", "op-l13-slow"),
                "service.start",
                vec![("name", text("svc-slow"))],
                JsonValue::Int(5_000),
            );
            let t_slow = scope.spawn(move || roundtrip_unix(sock, &slow_frame).unwrap());
            until("svc-slow held at ping", || {
                gate_dir.0.join("svc-slow.at_ping").exists()
            });

            let fast_frame = plane.frame(
                ("bob", "op-l13-fast"),
                "service.start",
                vec![("name", text("svc-fast"))],
                JsonValue::Int(1_500),
            );
            let fast_reply = roundtrip_unix(sock, &fast_frame).unwrap();
            assert!(
                !t_slow.is_finished(),
                "svc-fast must finish while svc-slow is still waiting"
            );
            (t_slow.join().unwrap(), fast_reply)
        });

        assert_eq!(code(&fast_reply), "ok", "{fast_reply:?}");
        assert_eq!(code(&slow_reply), "SERVICE_SPAWN_ERROR", "{slow_reply:?}");
        let ping_fast = roundtrip_unix(
            sock,
            &plane.frame(
                ("bob", "op-l13-ping-fast"),
                "service.ping",
                vec![("name", text("svc-fast"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&ping_fast), "ok", "{ping_fast:?}");
        plane.remove();
    }

    /// MCP `service.restart` without an explicit `fos/op_id` must use one `op_id`
    /// across Turn 1, Turn 2, and `_meta["fos/op_id"]`, so `op.reconcile` (`fos op
    /// status`) finds the operation both on healthy restart and when the replacement
    /// fails (`fos-zckc7.26` / L1-4).
    #[test]
    fn fos_zckc7_26_mcp_service_restart_op_id_matches_op_status() {
        let plane = Running::new("t-l1-4-opid");
        let gate_dir = RemoveDir(plane.root.with_extension("gate"));
        fs::create_dir(&gate_dir.0).unwrap();
        let good_script = write_gated_worker_script(&gate_dir.0);
        let fail_script = gate_dir.0.join("fail_worker.sh");
        write_program(&fail_script, "#!/bin/sh\nexit 1\n");

        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(good_script);
            state.faults.service_worker_limit = Some(Duration::from_secs(10));
        }
        let started = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-l14-start"),
                "service.start",
                vec![("name", text("web"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&started), "ok", "{started:?}");

        let secret = plane.client().secret_of("ann").unwrap();
        let restart_req = |rpc_id: i64| {
            JsonValue::obj(vec![
                ("jsonrpc", text("2.0")),
                ("id", JsonValue::Int(rpc_id)),
                ("method", text("tools/call")),
                (
                    "params",
                    JsonValue::obj(vec![
                        ("name", text("fos_catalogue_invoke")),
                        (
                            "arguments",
                            JsonValue::obj(vec![
                                ("name", text("service.restart")),
                                ("arguments", JsonValue::obj(vec![("name", text("web"))])),
                            ]),
                        ),
                    ]),
                ),
            ])
        };

        // 1. Healthy replacement: `_meta["fos/op_id"]` must resolve via `op.reconcile` as Committed.
        let ok_reply = mcp::request_as(
            plane.server.mcp_socket(),
            ("ann", &secret, true),
            &restart_req(1),
        )
        .unwrap();
        let ok_env = ok_reply
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap();
        assert_eq!(code(ok_env), "ok", "{ok_reply:?}");
        let ok_op_id = ok_reply
            .get("result")
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("fos/op_id"))
            .and_then(JsonValue::as_str)
            .expect("healthy MCP restart must include _meta.fos/op_id")
            .to_owned();
        let ok_status = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-l14-check-ok"),
                "op.reconcile",
                vec![("op_id", text(&ok_op_id))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&ok_status), "ok", "{ok_status:?}");
        assert_eq!(
            ok_status
                .get("data")
                .and_then(|d| d.get("status"))
                .and_then(JsonValue::as_str),
            Some("Committed"),
            "op.reconcile for healthy MCP _meta fos/op_id `{ok_op_id}` missed record: {ok_status:?}"
        );

        // 2. Failing replacement: `_meta["fos/op_id"]` must resolve as UnresolvedAfterDurableIntent
        //    and `error.fix` must name the same operation reference.
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(fail_script);
        }
        let fail_reply = mcp::request_as(
            plane.server.mcp_socket(),
            ("ann", &secret, true),
            &restart_req(2),
        )
        .unwrap();
        let fail_env = fail_reply
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap();
        assert_eq!(code(fail_env), "OUTCOME_UNKNOWN", "{fail_reply:?}");
        let fail_op_id = fail_reply
            .get("result")
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("fos/op_id"))
            .and_then(JsonValue::as_str)
            .expect("failed MCP restart must include _meta.fos/op_id")
            .to_owned();
        let fail_status = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-l14-check-fail"),
                "op.reconcile",
                vec![("op_id", text(&fail_op_id))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&fail_status), "ok", "{fail_status:?}");
        assert_eq!(
            fail_status
                .get("data")
                .and_then(|d| d.get("status"))
                .and_then(JsonValue::as_str),
            Some("UnresolvedAfterDurableIntent"),
            "op.reconcile for failed MCP _meta fos/op_id `{fail_op_id}` missed record: {fail_status:?}"
        );
        let expected_cmd = format!(
            "fos op status ann {}",
            reply::operation_ref("ann", &fail_op_id)
        );
        let fix_cmd = fail_env
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonValue::as_str);
        assert_eq!(
            fix_cmd,
            Some(expected_cmd.as_str()),
            "error.fix must match _meta fos/op_id: {fail_reply:?}"
        );
        plane.remove();
    }

    /// When an MCP `tools/call` panics in its turn or pre-turn work, the returned
    /// `OUTCOME_UNKNOWN` reply must carry both `_meta["fos/op_id"]` and the
    /// `fos op status` recovery command in `error.fix` (`fos-zckc7.26` / L1-4).
    #[test]
    fn fos_zckc7_26_mcp_panic_preserves_op_id_and_recovery_fix() {
        // Case A: explicit `_meta["fos/op_id"]`, panic inside handler turn.
        let plane = Running::new("t-l1-4-panic-explicit");
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.panic_next_op = Some("mcp-boom-explicit".into());
        }
        let secret = plane.client().secret_of("ann").unwrap();
        let req_explicit = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("id", JsonValue::Int(1)),
            ("method", text("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", text("fos_catalogue_invoke")),
                    (
                        "arguments",
                        JsonValue::obj(vec![
                            ("name", text("lease.acquire")),
                            ("arguments", JsonValue::obj(vec![("path", text("a"))])),
                        ]),
                    ),
                    (
                        "_meta",
                        JsonValue::obj(vec![("fos/op_id", text("mcp-boom-explicit"))]),
                    ),
                ]),
            ),
        ]);
        let reply_a = mcp::request_as(
            plane.server.mcp_socket(),
            ("ann", &secret, true),
            &req_explicit,
        )
        .unwrap();
        let env_a = reply_a
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap();
        assert_eq!(code(env_a), "OUTCOME_UNKNOWN", "{reply_a:?}");
        assert_eq!(reply::exit_code(env_a), 11);
        assert_eq!(
            reply_a
                .get("result")
                .and_then(|r| r.get("_meta"))
                .and_then(|m| m.get("fos/op_id"))
                .and_then(JsonValue::as_str),
            Some("mcp-boom-explicit"),
            "MCP panic reply must preserve _meta.fos/op_id: {reply_a:?}"
        );
        let expected_a = format!(
            "fos op status ann {}",
            reply::operation_ref("ann", "mcp-boom-explicit")
        );
        let fix_a = env_a
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonValue::as_str);
        assert_eq!(
            fix_a,
            Some(expected_a.as_str()),
            "MCP panic reply must carry fos op status fix: {reply_a:?}"
        );
        let Running {
            root, ws, server, ..
        } = plane;
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&ws).unwrap();

        // Case B: auto-generated `op_id` (chosen once before Turn 1), panic inside Work::run.
        let plane = Running::new("t-l1-4-panic-auto");
        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.panic_next_work = Some(Arc::new(AtomicBool::new(true)));
        }
        let secret = plane.client().secret_of("ann").unwrap();
        let req_auto = JsonValue::obj(vec![
            ("jsonrpc", text("2.0")),
            ("id", JsonValue::Int(2)),
            ("method", text("tools/call")),
            (
                "params",
                JsonValue::obj(vec![
                    ("name", text("fos_atlas_query")),
                    ("arguments", JsonValue::obj(vec![])),
                ]),
            ),
        ]);
        let reply_b =
            mcp::request_as(plane.server.mcp_socket(), ("ann", &secret, true), &req_auto).unwrap();
        let env_b = reply_b
            .get("result")
            .and_then(|r| r.get("structuredContent"))
            .unwrap();
        assert_eq!(code(env_b), "OUTCOME_UNKNOWN", "{reply_b:?}");
        let auto_op_id = reply_b
            .get("result")
            .and_then(|r| r.get("_meta"))
            .and_then(|m| m.get("fos/op_id"))
            .and_then(JsonValue::as_str)
            .expect("auto-generated MCP op_id must appear in panic _meta");
        let expected_b = format!(
            "fos op status ann {}",
            reply::operation_ref("ann", auto_op_id)
        );
        let fix_b = env_b
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonValue::as_array)
            .and_then(|arr| arr.first())
            .and_then(|f| f.get("command"))
            .and_then(JsonValue::as_str);
        assert_eq!(
            fix_b,
            Some(expected_b.as_str()),
            "auto-generated MCP panic fix must match _meta fos/op_id: {reply_b:?}"
        );
        let Running {
            root, ws, server, ..
        } = plane;
        assert!(server.shutdown().unwrap());
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }

    /// A panic that occurs while open connections drain during `shutdown()` must
    /// still be observed afterwards by `broken_after_shutdown()` (`fos-zckc7.26`).
    #[test]
    fn fos_zckc7_26_broken_after_shutdown_sees_panic_during_drain() {
        let plane = Running::new("t-drain-panic");
        let Running {
            root, ws, server, ..
        } = plane;
        let stop = Arc::clone(&server.stop);
        let sock = server.nerve_socket().to_owned();
        let secret = FosUnixClient::new(sock.clone()).secret_of("ann").unwrap();
        let boom_frame = JsonValue::obj(vec![
            ("request_id", text("r-drain")),
            ("surface", text("fos")),
            ("principal", text("ann")),
            ("session", text(&secret)),
            ("tool_participating", JsonValue::Bool(true)),
            ("op_id", text("op-drain-boom")),
            ("method", text("atlas.query")),
            ("args", JsonValue::obj(vec![])),
        ]);
        let gate = Arc::new(Gate::new());
        server.lines.set_spawn_gate(Arc::clone(&gate));
        server.state().lock().unwrap().faults.panic_next_work =
            Some(Arc::new(AtomicBool::new(true)));
        let check_broken = server.broken_after_shutdown();
        assert!(!server.is_broken());
        assert!(!check_broken());

        let (reply, clean) = thread::scope(|scope| {
            let req = scope.spawn(move || roundtrip_unix(&sock, &boom_frame).unwrap());
            // Request is paused inside `Work::Panic` before panicking.
            gate.wait_arrived();
            assert!(!server.is_broken());
            let ending = scope.spawn(move || server.shutdown().unwrap());
            until("shutdown started", || stop.load(Ordering::SeqCst));
            assert!(!check_broken());
            // Release so the panic happens during shutdown drain.
            gate.release();
            (req.join().unwrap(), ending.join().unwrap())
        });

        assert!(clean, "sockets must unlink cleanly");
        assert!(
            check_broken(),
            "broken_after_shutdown must observe a panic that occurred during shutdown drain"
        );
        assert_eq!(code(&reply), "OUTCOME_UNKNOWN", "{reply:?}");
        fs::remove_dir_all(&root).unwrap();
        fs::remove_dir_all(&ws).unwrap();
    }

    /// Mail #59587 (3B): when a `nerve.sock` `service.restart` finishes its second
    /// turn after the caller's session ended in between, the restart still commits
    /// and updates the live service, but the reply omits the live `active_token`
    /// and reports it as an epistemic `Withheld` value with a reason.
    #[test]
    fn fos_59587_3b_nerve_restart_withholds_active_token_when_session_ends_between_turns() {
        use crate::agent_plane::EpistemicValue;

        let plane = Running::new("t-59587-3b-nerve");
        let gate_dir = RemoveDir(plane.root.with_extension("gate"));
        fs::create_dir(&gate_dir.0).unwrap();
        let good_script = write_gated_worker_script(&gate_dir.0);

        {
            let mut state = plane.server.state().lock().unwrap();
            state.faults.service_worker_bin = Some(good_script);
            state.faults.service_worker_limit = Some(Duration::from_secs(10));
        }
        let started = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("ann", "op-3b-start"),
                "service.start",
                vec![("name", text("web"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(code(&started), "ok", "{started:?}");

        let restart_gate = Arc::new(Gate::new());
        plane
            .server
            .lines
            .set_restart_gate(Arc::clone(&restart_gate));
        let restart_frame = plane.frame(
            ("ann", "op-3b-restart"),
            "service.restart",
            vec![("name", text("web"))],
            JsonValue::Null,
        );
        let end_frame = plane.frame(("ann", "op-3b-end"), "session.end", vec![], JsonValue::Null);
        let sock = plane.server.nerve_socket().to_owned();

        let (ended, reply) = thread::scope(|scope| {
            let req = scope.spawn(move || roundtrip_unix(&sock, &restart_frame).unwrap());
            restart_gate.wait_arrived();
            let ended = roundtrip_unix(plane.server.nerve_socket(), &end_frame).unwrap();
            restart_gate.release();
            (ended, req.join().unwrap())
        });
        assert_eq!(code(&ended), "ok", "{ended:?}");

        assert_eq!(code(&reply), "ok", "{reply:?}");
        let active_token = reply
            .get("data")
            .and_then(|d| d.get("active_token"))
            .expect("active_token");
        let parsed = EpistemicValue::from_json(active_token);
        assert!(
            matches!(&parsed, Some(EpistemicValue::Withheld { how }) if !how.is_empty()),
            "ended session must receive Withheld active_token with a reason: {active_token:?}"
        );
        let live_token = plane
            .server
            .state()
            .lock()
            .unwrap()
            .services
            .get("web")
            .and_then(|s| s.active_token.clone())
            .expect("live service must keep newly minted token");
        assert!(session::shows_secret(live_token.as_bytes()));
        assert!(
            !reply.to_canonical_string().contains(&live_token),
            "reply must not disclose newly minted token to ended session: {reply:?}"
        );

        let status = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("bob", "op-3b-status"),
                "service.status",
                vec![("name", text("web"))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(
            status
                .get("data")
                .and_then(|d| d.get("state"))
                .and_then(JsonValue::as_str),
            Some("ready"),
            "{status:?}"
        );
        let auth = roundtrip_unix(
            plane.server.nerve_socket(),
            &plane.frame(
                ("bob", "op-3b-auth"),
                "service.check-auth",
                vec![("name", text("web")), ("token", text(&live_token))],
                JsonValue::Null,
            ),
        )
        .unwrap();
        assert_eq!(
            auth.get("data").and_then(|d| d.get("authorized")),
            Some(&JsonValue::Bool(true)),
            "{auth:?}"
        );

        plane.remove();
    }
}
