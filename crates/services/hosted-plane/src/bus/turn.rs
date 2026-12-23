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

use super::{
    Arc, AtomicBool, BTreeSet, DispatchOutcome, Duration, GoOn, HostedState, Instant, Introduced,
    JsonValue, MediationPosture, Method, Mutex, Ordering, PathBuf, PoisonError, RefCell, Touched,
    UnixStream, Way, WorkflowError, Write, fs, now_ms, parse_json, session, thread,
};
use crate::workflow::{KnownFiles, Reading, WorkspaceCopy, branch_dirs, is_free_branch};
use std::collections::VecDeque;
use std::io;
use std::sync::Condvar;

/// How long a request may take that does not say so. Clients wait 30 seconds.
pub(super) const USUAL_LIMIT: Duration = Duration::from_secs(25);
/// One day.
const MOST_LIMIT_MS: u64 = 86_400_000;
/// A deadline, a client that is gone and a server that stops are noticed so soon.
pub(super) const LOOK_EVERY: Duration = Duration::from_millis(50);
/// The most connections that one socket serves at a time. Others wait.
const MOST_CONNECTIONS: usize = 256;

/// Why a request ended before its last turn.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ended {
    Deadline,
    ClientGone,
    Stopping,
    /// A request panicked in its turn, so nobody can say what the state is.
    Broken,
}

impl Ended {
    /// What the client hears. Nothing, if nobody listens or the server is broken.
    pub(super) fn refusal(self) -> Option<WorkflowError> {
        let (code, why) = match self {
            Self::Deadline => (
                "DEADLINE_EXCEEDED",
                "the time of this request was over before it could be carried out. Nothing was done. Send it again, with more time in `deadline_ms` if it has much to do",
            ),
            Self::Stopping => (
                "SERVER_STOPPING",
                "this server is stopping. Nothing was done. Send the request again when a server runs",
            ),
            Self::ClientGone | Self::Broken => return None,
        };
        Some(WorkflowError::new(code, why, JsonValue::Null))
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
    stop: &'a AtomicBool,
}

impl<'a> Limits<'a> {
    pub(super) fn new(limit: Duration, gone: &'a dyn Fn() -> bool, stop: &'a AtomicBool) -> Self {
        Self {
            until: Instant::now() + limit,
            clock: &Instant::now,
            gone,
            stop,
        }
    }

    fn check(&self) -> Result<(), Ended> {
        if self.stop.load(Ordering::SeqCst) {
            Err(Ended::Stopping)
        } else if (self.clock)() >= self.until {
            Err(Ended::Deadline)
        } else if (self.gone)() {
            Err(Ended::ClientGone)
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
            // The one before may have gone in the meantime.
            if line.numbers.front() != Some(&number) {
                let waited = self.moved.wait_timeout(line, LOOK_EVERY);
                line = waited.unwrap_or_else(PoisonError::into_inner).0;
            }
        }
    }
}

/// The lines in which the requests of one server wait.
#[derive(Debug, Default)]
pub(super) struct Lines {
    turns: Turns,
    /// One copy of the workspace is made at a time, so that many requests cannot
    /// fill the disk together.
    copies: Turns,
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
}

/// What a request found out before its turn.
#[derive(Default)]
pub(super) struct Ready {
    processes: session::Seen,
    pub(super) pong: Option<Pong>,
    pub(super) copy: Option<Result<WorkspaceCopy, WorkflowError>>,
    reading: Option<Reading>,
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
    fn run(self, copies: &Turns, limits: &Limits<'_>, ready: &mut Ready) -> Result<(), Ended> {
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
        }
        // If it ended during the work, the result is only what was left of it.
        limits.check()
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
    loop {
        let turn = lines.turns.take(limits)?;
        let mut host = state.lock().map_err(|_| Ended::Broken)?;
        host.ready = Some(ready);
        let outcome = each(&mut host);
        ready = host.ready.take().unwrap_or_default();
        drop(host);
        drop(turn);
        match outcome {
            Some(DispatchOutcome::Later(work)) => work.run(&lines.copies, limits, &mut ready)?,
            done => return Ok(done),
        }
    }
}

/// Wait until one more connection can be served.
pub(super) fn wait_for_room<T>(live: &mut Vec<T>, ended: impl Fn(&T) -> bool, stop: &AtomicBool) {
    live.retain(|worker| !ended(worker));
    while live.len() >= MOST_CONNECTIONS && !stop.load(Ordering::SeqCst) {
        thread::sleep(LOOK_EVERY);
        live.retain(|worker| !ended(worker));
    }
}

impl HostedState {
    /// The refusal of a request that never had its last turn.
    pub(super) fn refused_early(surface: &str, req: &JsonValue, e: &WorkflowError) -> JsonValue {
        let text = |key| req.get(key).and_then(JsonValue::as_str);
        let id = text("request_id").filter(|id| !id.is_empty());
        let participating = req.get("tool_participating") == Some(&JsonValue::Bool(true));
        let reply = Self::err_envelope(
            id.unwrap_or("invalid"),
            MediationPosture::from_participating(participating),
            surface,
            e.code,
            &e.message,
            e.details.clone(),
        );
        Way::Out.reply(reply, text("method").and_then(Method::named))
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
        // Of the previews, only this one reads files.
        let preview = args.get("dry_run") == Some(&JsonValue::Bool(true));
        if preview && method != Method::WorkspacePromote {
            return None;
        }
        let args = self.arguments(method, args).ok()?;
        let text = |key| args.get(key).and_then(JsonValue::as_str);
        // For the first three, decide as the turn will, and see which processes that
        // looks for. What it decides without them does not count.
        match method {
            Method::SessionRegister => {
                let new = self.sessions.introduced(caller, now_ms()).ok()?;
                if matches!(new, Introduced::New { .. }) {
                    drop(session::record_of(&new, caller, &self.look()));
                }
            }
            Method::SessionEnd if caller.operator && text("name").is_some() => {
                drop(self.sessions.nobody_asked(caller, now_ms(), &self.look()));
            }
            Method::ApprovalVote => {
                let challenge = self.approvals.challenge(text("operation_id")?)?;
                let proposer = &challenge.proposer_id;
                let sessions = &self.sessions;
                drop(sessions.dependence(proposer, caller, now_ms(), &self.look()));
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
mod tests {
    use super::*;
    use crate::bus::lease_tests::code;
    use crate::bus::{
        BTreeMap, BufRead, BufReader, FosUnixClient, HostedAtlas, HostedServer, HostedWitness,
        Path, ProfileJail, WITNESS_FILE, WitnessKind, mcp, reply, roundtrip_unix,
    };
    use crate::witness::settle_tests::profile;
    use crate::workflow::{WorkspaceJail, workspace_init};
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
}
