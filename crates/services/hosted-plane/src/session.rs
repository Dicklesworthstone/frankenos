//! Who a caller is (`fos-9is0m.1`).
//!
//! A client makes a random secret, keeps it, and introduces it once with
//! `session.register`. Every later request carries it. The server takes the name
//! of the caller, who started it and its channel from the session, never from the
//! arguments of a request. The log holds a digest of the secret, not the secret.
//!
//! Processes of one user can read each other's files and memory. So this stops
//! accidents and simple misuse, and not a determined attacker with the same user id.

use crate::json::JsonValue;
use crate::reply;
use crate::witness::{PlaneError, WitnessKind, WitnessRecord};
use crate::workflow::WorkflowError;
use depotd::blake3_hex;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::net::UnixStream;
use std::time::{Duration, Instant};

/// How long a session lasts. Its client introduces a new secret afterwards.
pub const LIFETIME_MS: u64 = 24 * 3_600_000;
/// Minimum expiry extension required before `session.renew` writes a Witness record.
pub const RENEW_MIN_ADVANCE_MS: u64 = 3_600_000;
/// A person approves something and is done. Nobody has to end a session that was
/// left over.
pub const OPERATOR_LIFETIME_MS: u64 = 10 * 60_000;
/// The longest time for which a request for approval stays open.
pub(crate) const MAX_APPROVAL_TTL_MS: u64 = 86_400_000;
/// How long the plane waits for the system to say what started a process.
const SYSTEM_LIMIT: Duration = Duration::from_secs(10);

/// What a record of `SessionEvent` says when a session ends.
const END: &str = "session.end";
/// What a record of `SessionEvent` says when a session renews.
const RENEW: &str = "session.renew";

const SECRET: &str = "fos-session-";
/// How the token of a service begins, which the plane gives to its worker.
const SERVICE: &str = "fos-service-";
const SECRET_DIGITS: usize = 64;

/// A secret for a new session.
pub fn new_secret() -> io::Result<String> {
    let mut random = [0_u8; SECRET_DIGITS / 2];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let digits: Vec<String> = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(format!("{SECRET}{}", digits.concat()))
}

/// A new token of a service, from 64 random digits.
pub(crate) fn service_token(digits: &str) -> String {
    format!("{SERVICE}{digits}")
}

/// A secret of a session in this form, or none.
fn well_formed(secret: &str) -> bool {
    let digits = secret.strip_prefix(SECRET).unwrap_or("");
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    digits.len() == SECRET_DIGITS && digits.bytes().all(hex)
}

/// Whether a secret of a session or the token of a service is somewhere in these bytes. Their
/// form is enough, so an earlier one is found too, and one of another profile. Capital letters
/// make it useless here, but whoever reads it can undo them, so they count as well.
pub(crate) fn shows_secret(bytes: &[u8]) -> bool {
    [SECRET, SERVICE].iter().any(|kind| {
        let mut parts = bytes.windows(kind.len() + SECRET_DIGITS);
        parts.any(|part| {
            let (name, digits) = part.split_at(kind.len());
            name.eq_ignore_ascii_case(kind.as_bytes()) && digits.iter().all(u8::is_ascii_hexdigit)
        })
    })
}

fn digest_of(secret: &str) -> String {
    blake3_hex(format!("fos-session-digest-v1\0{secret}").as_bytes())
}

/// The process at the other end of a connection, as the system reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Peer {
    pub pid: Option<u32>,
    pub uid: Option<u32>,
}

impl Peer {
    pub fn of(stream: &UnixStream) -> Self {
        let Ok(cred) = stream.peer_cred() else {
            return Self::default();
        };
        // 0 is a process that this one cannot see, for example outside a container.
        let pid = cred.pid.and_then(|pid| u32::try_from(pid).ok());
        Self {
            pid: pid.filter(|pid| *pid > 0),
            uid: Some(cred.uid),
        }
    }

    /// This process and those that started it, the nearest first.
    fn line(self, look: Look<'_>) -> io::Result<Vec<Process>> {
        let unknown = || io::Error::other("the system does not say which process it is");
        line_of(look, self.pid.ok_or_else(unknown)?)
    }
}

/// One process, with a name that no later process gets. A number is used again
/// after its process ends, so the name includes the start.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Process {
    name: String,
    /// The terminal that it belongs to. When a window is closed, a later one can
    /// get the same.
    terminal: Option<String>,
}

/// How to read the process with this number, and the number of the one above it.
/// Nothing, if there is none.
type Look<'a> = &'a dyn Fn(u32) -> Found;
pub(crate) type Found = io::Result<Option<(Process, u32)>>;

/// Ask the system, for so long at most.
pub(crate) fn system() -> impl Fn(u32) -> Found {
    let until = Instant::now() + SYSTEM_LIMIT;
    move |pid| process(pid, until)
}

/// What the system said about some processes. It can take long, so no turn waits
/// for it (`fos-zckc7.4`). A turn uses what is here and notes what is missing.
#[derive(Debug, Default)]
pub(crate) struct Seen {
    known: BTreeMap<u32, Result<Option<(Process, u32)>, String>>,
    missing: RefCell<BTreeSet<u32>>,
}

impl Seen {
    /// A command that a person gave: one process at a terminal, and nothing above it.
    #[cfg(test)]
    pub(crate) fn of_a_person(pid: u32) -> Self {
        let process = Process {
            name: format!("{pid}@1"),
            terminal: Some("tty".into()),
        };
        Self {
            known: BTreeMap::from([(pid, Ok(Some((process, 0))))]),
            ..Self::default()
        }
    }

    pub(crate) fn look(&self, pid: u32) -> Found {
        let Some(known) = self.known.get(&pid) else {
            self.missing.borrow_mut().insert(pid);
            return Err(io::Error::other("nobody asked about this process yet"));
        };
        known.clone().map_err(io::Error::other)
    }

    /// The processes that were looked for in vain since the last time.
    pub(crate) fn missing(&self) -> BTreeSet<u32> {
        self.missing.take()
    }

    /// Ask the system about this process.
    pub(crate) fn learn(&mut self, pid: u32) {
        let found = system()(pid).map_err(|e| e.to_string());
        self.known.insert(pid, found);
    }

    /// Ask it about the process of a caller and those above it.
    pub(crate) fn learn_line(&mut self, pid: u32) {
        let ask = system();
        let read = RefCell::new(BTreeMap::new());
        let line = line_of(
            &|pid| {
                let found = ask(pid)?;
                read.borrow_mut().insert(pid, Ok(found.clone()));
                Ok(found)
            },
            pid,
        );
        match line {
            Ok(_) => self.known.extend(read.into_inner()),
            Err(e) => {
                self.known.insert(pid, Err(e.to_string()));
            }
        }
    }
}

impl Process {
    fn to_json(&self) -> JsonValue {
        let terminal = self.terminal.as_ref();
        let terminal = terminal.map_or(JsonValue::Null, JsonValue::str_val);
        let name = JsonValue::str_val(&self.name);
        JsonValue::obj(vec![("name", name), ("terminal", terminal)])
    }

    fn from_json(value: &JsonValue) -> Option<Self> {
        let text = |key: &str| value.get(key)?.as_str().map(String::from);
        Some(Self {
            name: text("name")?,
            terminal: text("terminal"),
        })
    }

    /// Whether it still runs. If the system does not say, it may.
    fn runs(&self, look: Look<'_>) -> bool {
        let number = self.name.split_once('@').map_or("", |(number, _)| number);
        let Ok(now) = number.parse().map_or(Ok(None), look) else {
            return true;
        };
        now.is_some_and(|(now, _)| now.name == self.name)
    }
}

/// What the log keeps of a line: the process itself and those above it that run on
/// a terminal. A client often ends after one request, but the shell or the agent
/// that runs it goes on. What has no terminal, such as the program that draws the
/// windows, also starts processes for other people.
fn kept_of(line: Vec<Process>) -> Vec<Process> {
    let line = line.into_iter().enumerate();
    let kept = line.filter(|(at, process)| *at == 0 || process.terminal.is_some());
    kept.map(|(_, process)| process).collect()
}

/// Whether one of these is in the other line too, or still runs at a terminal of it.
fn meet(kept: &[Process], line: &[Process], look: Look<'_>) -> bool {
    kept.iter().any(|known| {
        let terminal = known.terminal.is_some();
        let same_terminal = terminal && line.iter().any(|now| now.terminal == known.terminal);
        line.iter().any(|now| now.name == known.name) || (same_terminal && known.runs(look))
    })
}

/// This process and those above it. They are read one after the other, because a
/// list of all processes takes long on a busy computer. In between, a process can
/// end and its number can go to another one. A process that names the same parent
/// later had it all the time, so two readings that agree are right.
fn line_of(look: Look<'_>, pid: u32) -> io::Result<Vec<Process>> {
    const READINGS: usize = 8;
    let mut before = None;
    for _ in 0..READINGS {
        match one_reading(look, pid)? {
            Some(line) if before.as_ref() == Some(&line) => return Ok(line),
            line => before = line,
        }
    }
    Err(io::Error::other(
        "a process above this one is hidden, or they keep changing",
    ))
}

/// Nothing if a process above was gone before it was read.
fn one_reading(look: Look<'_>, pid: u32) -> io::Result<Option<Vec<Process>>> {
    const MOST: usize = 256;
    let mut line: Vec<Process> = Vec::new();
    let mut next = pid;
    while next != 0 {
        let Some((process, parent)) = look(next)?.filter(|_| line.len() < MOST) else {
            if line.is_empty() {
                return Err(io::Error::other("this process has ended"));
            }
            return Ok(None);
        };
        next = parent;
        line.push(process);
    }
    Ok(Some(line))
}

/// The sender of one request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Caller {
    pub principal: String,
    /// The principals that started this session, the nearest first.
    pub spawners: Vec<String>,
    /// It came over the channel for people who approve.
    pub operator: bool,
    pub peer: Peer,
    /// The number of its session.
    pub session: Option<String>,
    /// That session can only read (`fos-j446s`).
    pub read_only: bool,
    /// The digest of a secret that this request introduces, and of the secret of
    /// the session that starts the new one.
    pub(crate) introduces: Option<(String, Option<String>)>,
}

impl Caller {
    /// Someone for whom the owner of this process speaks. No request over a socket
    /// gets this.
    pub fn local(principal: &str) -> Self {
        Self {
            principal: principal.to_owned(),
            operator: true,
            ..Self::default()
        }
    }

    /// Whether this is one of those. Everyone at a socket has a session, or asks for one.
    pub(crate) fn is_local(&self) -> bool {
        self.operator && self.session.is_none() && self.introduces.is_none()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Session {
    pub principal: String,
    pub spawner: Option<String>,
    pub operator: bool,
    /// It can only read, and so can every session that it starts.
    pub read_only: bool,
    pub issued_ms: Option<u64>,
    pub last_renewed_ms: Option<u64>,
    pub expires_ms: u64,
    /// What `kept_of` left of the process that introduced it and of those above, or
    /// nothing if the system did not say.
    pub processes: Vec<Process>,
    pub ended: bool,
    /// A later record in the Witness log proved a time at or after `expires_ms`,
    /// so setting the clock back cannot bring this session back to life.
    pub expired_for_good: bool,
}

impl Session {
    /// Earliest host clock time at which this session may count: its registration time,
    /// or its latest renewal time once renewed.
    fn earliest_valid_ms(&self) -> Option<u64> {
        match (self.issued_ms, self.last_renewed_ms) {
            (Some(issued), Some(renewed)) => Some(issued.max(renewed)),
            (issued, renewed) => issued.or(renewed),
        }
    }

    /// Whether something that it asked for can still be open.
    fn counts(&self, now_ms: u64) -> bool {
        self.expires_ms.saturating_add(MAX_APPROVAL_TTL_MS) > now_ms
    }

    /// Whether an agent introduced it: a program that runs at a terminal and does
    /// not start its commands there. The shell of a person does.
    fn by_an_agent(&self) -> bool {
        let Some((own, above)) = self.processes.split_first() else {
            return false;
        };
        above.iter().any(|process| process.terminal != own.terminal)
    }
}

/// Outcome of planning a `session.renew` for a live agent session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PreparedRenew {
    pub(crate) session_id: String,
    pub(crate) issued_at_ms: u64,
    pub(crate) expires_ms: u64,
    pub(crate) write_record: bool,
    pub(crate) limited_by_ancestor: bool,
    pub(crate) clock_behind_log: bool,
}

/// Payload for a `WitnessKind::SessionEvent` record of `session.renew`.
pub(crate) fn renew_record(plan: &PreparedRenew) -> JsonValue {
    JsonValue::obj(vec![
        ("event", JsonValue::str_val(RENEW)),
        ("session_id", JsonValue::str_val(&plan.session_id)),
        ("issued_at_ms", JsonValue::from(plan.issued_at_ms)),
        ("expires_ms", JsonValue::from(plan.expires_ms)),
    ])
}

/// Server-observed clock time proven by a Witness record, if the record carries
/// one explicitly. Never computed from a future expiry time.
pub(crate) fn proven_time_ms(rec: &WitnessRecord) -> Option<u64> {
    let field = |key: &str| rec.payload.get(key);
    let method = field("method").and_then(JsonValue::as_str);
    match (rec.kind, method) {
        (WitnessKind::SessionRegister, _)
            if field("secret_digest").and_then(JsonValue::as_str).is_some() =>
        {
            field("issued_at_ms").and_then(JsonValue::as_u64)
        }
        (WitnessKind::SessionEvent, _)
            if field("event").and_then(JsonValue::as_str) == Some(RENEW) =>
        {
            field("issued_at_ms").and_then(JsonValue::as_u64)
        }
        (WitnessKind::OpIntent, Some("approval.challenge")) => {
            field("issued_at_ms").and_then(JsonValue::as_u64)
        }
        (WitnessKind::OpCommit, Some("approval.vote")) => {
            field("cast_at_ms").and_then(JsonValue::as_u64)
        }
        _ => None,
    }
}

#[cfg(test)]
#[derive(Clone, Debug, Default)]
struct StepCounter(u64);

#[cfg(test)]
impl StepCounter {
    fn bump(&mut self) {
        self.0 = self.0.saturating_add(1);
    }

    fn get(&self) -> u64 {
        self.0
    }
}

#[cfg(test)]
impl PartialEq for StepCounter {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

#[cfg(test)]
impl Eq for StepCounter {}

/// All sessions with a secret, as the log gives them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sessions {
    by_id: BTreeMap<String, Session>,
    /// Earlier holders of a `session_id` that a legacy `main` log reused,
    /// kept under a private key so parent chains stay acyclic and lifetime /
    /// independence checks still see the real spawner.
    archived: BTreeMap<String, Session>,
    by_digest: BTreeMap<String, String>,
    digest_by_id: BTreeMap<String, String>,
    /// Unexpired sessions ordered by `(expires_ms, key)` so each session is
    /// retired at most once when proven expired (`O(N log N)`).
    unexpired_by_end: BTreeSet<(u64, String)>,
    /// Non-ended sessions indexed by `(principal, operator)` so superseding and
    /// `held_by` touch only that principal's bucket instead of scanning all sessions.
    unended_by_principal: BTreeMap<(String, bool), BTreeSet<String>>,
    /// Direct children of each session key (`spawner -> child keys`) so legacy
    /// `session_id` reuse updates only its children.
    children_of: BTreeMap<String, Vec<String>>,
    /// Latest server-observed timestamp proven by any Witness record applied so far.
    max_proven_ms: Option<u64>,
    applied_seq: u64,
    #[cfg(test)]
    replay_steps: StepCounter,
}

fn refuse(code: &'static str, message: &str) -> WorkflowError {
    WorkflowError::new(code, message, JsonValue::Null)
}

impl Sessions {
    pub fn from_records(records: &[WitnessRecord]) -> Result<Self, PlaneError> {
        let mut sessions = Self::default();
        for rec in records {
            sessions.apply(rec)?;
        }
        Ok(sessions)
    }

    pub fn applied_seq(&self) -> u64 {
        self.applied_seq
    }

    #[cfg(test)]
    pub(crate) fn replay_steps(&self) -> u64 {
        self.replay_steps.get()
    }

    fn lookup(&self, id: &str) -> Option<&Session> {
        self.by_id.get(id).or_else(|| self.archived.get(id))
    }

    fn lookup_mut(&mut self, id: &str) -> Option<&mut Session> {
        self.by_id.get_mut(id).or_else(|| self.archived.get_mut(id))
    }

    fn all_sessions(&self) -> impl Iterator<Item = (&str, &Session)> {
        self.by_id
            .iter()
            .chain(self.archived.iter())
            .map(|(id, s)| (id.as_str(), s))
    }

    fn remove_unended_index(&mut self, principal: &str, operator: bool, key: &str) {
        let bucket_key = (principal.to_owned(), operator);
        if let Some(set) = self.unended_by_principal.get_mut(&bucket_key) {
            set.remove(key);
            if set.is_empty() {
                self.unended_by_principal.remove(&bucket_key);
            }
        }
    }

    fn expire_through(&mut self, proven_ms: u64) {
        self.max_proven_ms = Some(
            self.max_proven_ms
                .map_or(proven_ms, |latest| latest.max(proven_ms)),
        );
        while let Some(&(expires_ms, _)) = self.unexpired_by_end.first() {
            if expires_ms > proven_ms {
                break;
            }
            let Some((_, key)) = self.unexpired_by_end.pop_first() else {
                break;
            };
            #[cfg(test)]
            self.replay_steps.bump();
            if let Some(session) = self.lookup_mut(&key) {
                session.expired_for_good = true;
            }
        }
    }

    pub fn apply(&mut self, rec: &WitnessRecord) -> Result<(), PlaneError> {
        if self.applied_seq > 0 && rec.seq <= self.applied_seq {
            return Err(PlaneError::ChainTampered(format!(
                "session record seq {} is not after applied_seq {}",
                rec.seq, self.applied_seq
            )));
        }
        #[cfg(test)]
        self.replay_steps.bump();
        let damaged = |what: &str| {
            PlaneError::ChainTampered(format!("the session at seq {} has no {what}", rec.seq))
        };
        let text = |key: &str| rec.payload.get(key).and_then(JsonValue::as_str);
        // A record without a digest only names an agent. Nobody can use it.
        if rec.kind == WitnessKind::SessionRegister {
            match rec.payload.get("secret_digest") {
                None | Some(JsonValue::Null) => {
                    if let Some(proven_ms) = proven_time_ms(rec) {
                        self.expire_through(proven_ms);
                    }
                }
                Some(JsonValue::Str(digest)) if !digest.is_empty() => {
                    let id = text("session_id").ok_or_else(|| damaged("number"))?;
                    if self.by_digest.contains_key(digest) {
                        return Err(PlaneError::ChainTampered(format!(
                            "duplicate session secret digest at seq {}",
                            rec.seq
                        )));
                    }
                    // Look up `spawner` before entering the new session: on older `main`
                    // servers `next_session_seq` could reuse the spawner's own `session_id`
                    // after a failed write and restart, in which case the parent is the
                    // earlier holder of `id` in `self.by_id`.
                    let mut spawner = match rec.payload.get("spawner") {
                        None | Some(JsonValue::Null) => None,
                        Some(JsonValue::Str(parent)) if !parent.is_empty() => Some(parent.clone()),
                        Some(_) => {
                            return Err(PlaneError::ChainTampered(format!(
                                "invalid `spawner` for session `{id}` at seq {}",
                                rec.seq
                            )));
                        }
                    };
                    // Absent in every record of a session with all rights, so that no digest
                    // of an older log or view changes.
                    let read_only = match rec.payload.get("read_only") {
                        None => false,
                        Some(JsonValue::Bool(true)) => true,
                        Some(_) => {
                            return Err(PlaneError::ChainTampered(format!(
                                "invalid `read_only` for session `{id}` at seq {}",
                                rec.seq
                            )));
                        }
                    };
                    if let Some(parent) = spawner.as_deref() {
                        let Some(started_by) = self.by_id.get(parent) else {
                            return Err(PlaneError::ChainTampered(format!(
                                "unknown or cyclic spawner `{parent}` for session `{id}` at seq {}",
                                rec.seq
                            )));
                        };
                        if started_by.read_only && !read_only {
                            return Err(PlaneError::ChainTampered(format!(
                                "session `{id}` at seq {} has more rights than `{parent}`, which started it",
                                rec.seq
                            )));
                        }
                    }
                    let operator = match rec.payload.get("channel") {
                        Some(JsonValue::Str(c)) if c == "operator" => true,
                        Some(JsonValue::Str(c)) if c == "agent" => false,
                        _ => {
                            return Err(PlaneError::ChainTampered(format!(
                                "invalid or missing `channel` for session `{id}` at seq {}",
                                rec.seq
                            )));
                        }
                    };
                    let mut expires_ms = rec
                        .payload
                        .get("expires_ms")
                        .and_then(JsonValue::as_u64)
                        .ok_or_else(|| damaged("end"))?;
                    // Only read `issued_at_ms` when the record states it; never compute it
                    // from `expires_ms` (which would use a parent's start for a clamped child).
                    let issued_ms = match rec.payload.get("issued_at_ms") {
                        None | Some(JsonValue::Null) => None,
                        Some(val) => {
                            let start = val.as_u64().ok_or_else(|| damaged("start"))?;
                            if start > expires_ms {
                                return Err(PlaneError::ChainTampered(format!(
                                    "session `{id}` starts after its end at seq {}",
                                    rec.seq
                                )));
                            }
                            Some(start)
                        }
                    };
                    if let Some(proven_ms) = issued_ms {
                        self.expire_through(proven_ms);
                    }
                    let peer = rec.payload.get("peer");
                    let processes = peer.and_then(|peer| peer.get("processes")?.as_array());
                    let processes = processes.into_iter().flatten();
                    // Older `main` servers sized `next_session_seq` from `atlas.sessions.len() + 1`,
                    // which could reuse a `session_id` after a failed write and restart. Archive the
                    // earlier holder under a private key, drop its secret so old credentials cannot
                    // hijack the new session, end its pre-existing children, and if the new session
                    // was spawned by the earlier holder, link it to that archived parent.
                    if let Some(old) = self.by_id.remove(id) {
                        let archived_key = format!("\0reused:{id}:{}", rec.seq);
                        if let Some(old_digest) = self.digest_by_id.remove(id) {
                            self.by_digest.remove(&old_digest);
                        }
                        if !old.expired_for_good {
                            self.unexpired_by_end
                                .remove(&(old.expires_ms, id.to_owned()));
                            self.unexpired_by_end
                                .insert((old.expires_ms, archived_key.clone()));
                        }
                        if !old.ended
                            && let Some(set) = self
                                .unended_by_principal
                                .get_mut(&(old.principal.clone(), old.operator))
                            && set.remove(id)
                        {
                            set.insert(archived_key.clone());
                        }
                        if let Some(ref old_parent) = old.spawner
                            && let Some(sibs) = self.children_of.get_mut(old_parent)
                        {
                            for sib in sibs {
                                if sib == id {
                                    *sib = archived_key.clone();
                                }
                            }
                        }
                        if let Some(children) = self.children_of.remove(id) {
                            for child_key in &children {
                                #[cfg(test)]
                                self.replay_steps.bump();
                                let end_info = if let Some(child) = self.lookup_mut(child_key) {
                                    child.spawner = Some(archived_key.clone());
                                    if !child.ended {
                                        child.ended = true;
                                        Some((child.principal.clone(), child.operator))
                                    } else {
                                        None
                                    }
                                } else {
                                    None
                                };
                                if let Some((p, op)) = end_info {
                                    self.remove_unended_index(&p, op, child_key);
                                }
                            }
                            self.children_of.insert(archived_key.clone(), children);
                        }
                        self.archived.insert(archived_key.clone(), old);
                        if spawner.as_deref() == Some(id) {
                            spawner = Some(archived_key);
                        }
                    }
                    let mut ancestor_expired = false;
                    if let Some(parent) = spawner.as_deref() {
                        for ancestor in self.line(parent) {
                            expires_ms = expires_ms.min(ancestor.expires_ms);
                            ancestor_expired |= ancestor.expired_for_good;
                        }
                    }
                    // A name has at most one live session per channel, so any earlier
                    // session of the same principal and channel is superseded for good.
                    if let Some(priors) = self
                        .unended_by_principal
                        .remove(&(rec.principal.clone(), operator))
                    {
                        for prior_key in priors {
                            #[cfg(test)]
                            self.replay_steps.bump();
                            if let Some(prior) = self.lookup_mut(&prior_key) {
                                prior.ended = true;
                            }
                        }
                    }
                    let session = Session {
                        principal: rec.principal.clone(),
                        spawner: spawner.clone(),
                        operator,
                        read_only,
                        issued_ms,
                        last_renewed_ms: None,
                        expires_ms,
                        processes: processes.filter_map(Process::from_json).collect(),
                        ended: false,
                        expired_for_good: ancestor_expired,
                    };
                    if !ancestor_expired {
                        self.unexpired_by_end.insert((expires_ms, id.to_owned()));
                    }
                    self.unended_by_principal
                        .entry((rec.principal.clone(), operator))
                        .or_default()
                        .insert(id.to_owned());
                    if let Some(parent) = spawner {
                        self.children_of
                            .entry(parent)
                            .or_default()
                            .push(id.to_owned());
                    }
                    self.by_digest.insert(digest.clone(), id.to_owned());
                    self.digest_by_id.insert(id.to_owned(), digest.clone());
                    self.by_id.insert(id.to_owned(), session);
                }
                Some(_) => {
                    return Err(PlaneError::ChainTampered(format!(
                        "invalid `secret_digest` in session record at seq {}",
                        rec.seq
                    )));
                }
            }
        } else if rec.kind == WitnessKind::SessionEvent && text("event") == Some(RENEW) {
            let id = text("session_id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| damaged("number"))?;
            let issued_ms = rec
                .payload
                .get("issued_at_ms")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| damaged("start"))?;
            let expires_ms = rec
                .payload
                .get("expires_ms")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| damaged("end"))?;
            let Some(session) = self.by_id.get(id) else {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of unknown session `{id}` at seq {}",
                    rec.seq
                )));
            };
            if session.operator {
                return Err(PlaneError::ChainTampered(format!(
                    "operator session `{id}` cannot be renewed at seq {}",
                    rec.seq
                )));
            }
            if session.principal != rec.principal {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` by wrong principal at seq {}",
                    rec.seq
                )));
            }
            if self.line(id).any(|s| s.ended) {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of ended session `{id}` at seq {}",
                    rec.seq
                )));
            }
            if self.max_proven_ms.is_some_and(|latest| issued_ms < latest) {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` predates proven log time at seq {}",
                    rec.seq
                )));
            }
            if self.line(id).any(|s| {
                s.expired_for_good
                    || s.expires_ms <= issued_ms
                    || s.earliest_valid_ms().is_some_and(|start| issued_ms < start)
            }) {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of expired or not-yet-issued session `{id}` at seq {}",
                    rec.seq
                )));
            }
            let old_expires_ms = session.expires_ms;
            if expires_ms < old_expires_ms {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` shortens expiry at seq {}",
                    rec.seq
                )));
            }
            if expires_ms.saturating_sub(old_expires_ms) < RENEW_MIN_ADVANCE_MS {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` advances expiry by less than one hour at seq {}",
                    rec.seq
                )));
            }
            if expires_ms > issued_ms.saturating_add(LIFETIME_MS) {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` exceeds maximum lifetime at seq {}",
                    rec.seq
                )));
            }
            if let Some(parent) = session.spawner.as_deref()
                && self
                    .line(parent)
                    .any(|ancestor| expires_ms > ancestor.expires_ms)
            {
                return Err(PlaneError::ChainTampered(format!(
                    "renewal of session `{id}` exceeds ancestor expiry at seq {}",
                    rec.seq
                )));
            }
            self.expire_through(issued_ms);
            self.unexpired_by_end
                .remove(&(old_expires_ms, id.to_owned()));
            if let Some(session) = self.by_id.get_mut(id) {
                session.expires_ms = expires_ms;
                session.last_renewed_ms = Some(issued_ms);
            }
            self.unexpired_by_end.insert((expires_ms, id.to_owned()));
        } else if let Some(proven_ms) = proven_time_ms(rec) {
            self.expire_through(proven_ms);
        }
        if rec.kind == WitnessKind::SessionEvent && text("event") == Some(END) {
            let id = text("session_id")
                .filter(|s| !s.is_empty())
                .ok_or_else(|| damaged("number"))?;
            if let Some(session) = self.by_id.get_mut(id)
                && !session.ended
            {
                session.ended = true;
                let (p, op) = (session.principal.clone(), session.operator);
                self.remove_unended_index(&p, op, id);
            }
        }
        self.applied_seq = rec.seq;
        Ok(())
    }

    /// This session and those that started it, the nearest first.
    fn line<'a>(&'a self, id: &'a str) -> impl Iterator<Item = &'a Session> {
        let mut next = self.lookup(id);
        std::iter::from_fn(move || {
            let session = next?;
            let spawner = session.spawner.as_deref();
            next = spawner.and_then(|id| self.lookup(id));
            Some(session)
        })
    }

    /// A session lasts no longer than the one that started it, never revives once
    /// a later log record proves time reached its end, and never counts on a clock
    /// set back to before it was issued or last renewed.
    pub(crate) fn alive(&self, id: &str, now_ms: u64) -> Result<(), WorkflowError> {
        self.not_ended_or_expired(id, now_ms)?;
        if self.clock_before_start(id, now_ms) {
            return Err(Self::clock_behind_refusal());
        }
        Ok(())
    }

    fn not_ended_or_expired(&self, id: &str, now_ms: u64) -> Result<(), WorkflowError> {
        if self.lookup(id).is_none() {
            return Err(refuse(
                "SESSION_UNKNOWN",
                "nobody introduced this session here. Do so with `session.register`",
            ));
        }
        if self.line(id).any(|session| session.ended) {
            return Err(refuse(
                "SESSION_ENDED",
                "this session has ended. Introduce a new secret with `session.register`",
            ));
        }
        if self
            .line(id)
            .any(|session| session.expired_for_good || session.expires_ms <= now_ms)
        {
            return Err(refuse(
                "SESSION_EXPIRED",
                "this session has expired. Introduce a new secret with `session.register`",
            ));
        }
        Ok(())
    }

    fn clock_before_start(&self, id: &str, now_ms: u64) -> bool {
        self.line(id).any(|session| {
            session
                .earliest_valid_ms()
                .is_some_and(|start| now_ms < start)
        })
    }

    pub(crate) fn clock_behind_refusal() -> WorkflowError {
        refuse(
            "SESSION_CLOCK_BEHIND",
            "the host clock stands before the start or last renewal of this session (or its ancestor). Wait for the clock to catch up, or end this session on `nerve.sock` or `oper.sock` with `session.end` (for an agent with a saved secret, `nervec fos --nerve nerve/plane.nerve session end --plane-socket <nerve.sock> --principal <name>`)",
        )
    }

    /// Whether `id` (or an ancestor in its line) has ended, is provably expired
    /// (`expired_for_good` or `expires_ms <= now_ms`), or is unknown.
    ///
    /// Unlike [`Self::alive`], a clock set back before `issued_ms` returns `None`:
    /// it makes the session unusable until the clock recovers, but is not proof of
    /// permanent expiry.
    pub(crate) fn terminal_slot_reason(&self, id: &str, now_ms: u64) -> Option<&'static str> {
        if self.lookup(id).is_none() {
            return Some("session_expired");
        }
        if self.line(id).any(|session| session.ended) {
            return Some("session_ended");
        }
        if self
            .line(id)
            .any(|session| session.expired_for_good || session.expires_ms <= now_ms)
        {
            return Some("session_expired");
        }
        None
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.by_id.get(id)
    }

    /// Whether an agent introduced this session, and not a person on `oper.sock`.
    pub(crate) fn of_an_agent(&self, id: &str) -> bool {
        self.lookup(id).is_some_and(|session| !session.operator)
    }

    /// Whether this session and every session that started it are still not over:
    /// not ended, not proven expired, and `now_ms < expires_ms`. Unlike `alive`,
    /// this does not require `now_ms >= earliest_valid_ms()`, so stepping the clock
    /// back before a session began (or was last renewed) neither frees its name nor
    /// hides it from `session.end`.
    fn not_over(&self, id: &str, now_ms: u64) -> bool {
        self.line(id).all(|session| {
            !session.ended && !session.expired_for_good && session.expires_ms > now_ms
        })
    }

    /// The session on this channel that holds this name (still not over).
    pub fn held_by(
        &self,
        principal: &str,
        operator: bool,
        now_ms: u64,
    ) -> Option<(&str, &Session)> {
        let keys = self
            .unended_by_principal
            .get(&(principal.to_owned(), operator))?;
        keys.iter().find_map(|id| {
            let session = self.by_id.get(id)?;
            self.not_over(id, now_ms).then_some((id.as_str(), session))
        })
    }

    /// Whether the first of these started the second, or both are the same.
    pub fn started(&self, first: &str, second: &str) -> bool {
        let mut line = std::iter::successors(Some(second), |id| {
            self.lookup(id).and_then(|s| s.spawner.as_deref())
        });
        line.any(|id| id == first)
    }

    /// Who sent a request with this secret.
    pub(crate) fn caller(
        &self,
        secret: Option<&str>,
        principal: &str,
        operator: bool,
        peer: Peer,
        now_ms: u64,
    ) -> Result<Caller, WorkflowError> {
        let (caller, clock_behind) =
            self.identify(secret, principal, operator, peer, now_ms, false)?;
        if clock_behind {
            return Err(Self::clock_behind_refusal());
        }
        Ok(caller)
    }

    /// Who sent a `session.end` request with this secret. Allows a session whose clock
    /// currently stands before its start or last renewal (`clock_behind = true`) so its
    /// owner can still end its own session without being locked out, while continuing to
    /// refuse ended, expired, unknown, or mismatched sessions.
    pub(crate) fn caller_for_end(
        &self,
        secret: Option<&str>,
        principal: &str,
        operator: bool,
        peer: Peer,
        now_ms: u64,
    ) -> Result<(Caller, bool), WorkflowError> {
        self.identify(secret, principal, operator, peer, now_ms, true)
    }

    fn identify(
        &self,
        secret: Option<&str>,
        principal: &str,
        operator: bool,
        peer: Peer,
        now_ms: u64,
        allow_clock_behind: bool,
    ) -> Result<(Caller, bool), WorkflowError> {
        let Some(secret) = secret else {
            return Err(refuse(
                "SESSION_REQUIRED",
                "every request carries the secret of its session in `session`. Introduce one with `session.register`",
            ));
        };
        let Some(id) = self.by_digest.get(&digest_of(secret)) else {
            return Err(refuse(
                "SESSION_UNKNOWN",
                "nobody introduced this secret here. Do so with `session.register`",
            ));
        };
        self.not_ended_or_expired(id, now_ms)?;
        let clock_behind = self.clock_before_start(id, now_ms);
        if clock_behind && !allow_clock_behind {
            return Err(Self::clock_behind_refusal());
        }
        let mut line = self.line(id);
        let own = line.next().filter(|own| own.principal == principal);
        let Some(own) = own.filter(|own| own.operator == operator) else {
            return Err(refuse(
                "SESSION_MISMATCH",
                "this session belongs to another principal or to another socket",
            ));
        };
        Ok((
            Caller {
                principal: own.principal.clone(),
                spawners: line.map(|session| session.principal.clone()).collect(),
                operator,
                peer,
                session: Some(id.clone()),
                read_only: own.read_only,
                introduces: None,
            },
            clock_behind,
        ))
    }

    /// Plan a `session.renew` for a live agent session. Clamps the proposed expiry
    /// to every ancestor's current expiry, and writes a Witness record only when
    /// the expiry advances by at least `RENEW_MIN_ADVANCE_MS` (one hour).
    pub(crate) fn plan_renew(
        &self,
        caller: &Caller,
        now_ms: u64,
    ) -> Result<PreparedRenew, WorkflowError> {
        if caller.operator {
            return Err(refuse(
                "WRONG_CHANNEL",
                "`session.renew` is accepted only on the agent sockets",
            ));
        }
        let Some(id) = caller.session.as_deref() else {
            return Err(refuse(
                "SESSION_REQUIRED",
                "every request carries the secret of its session in `session`. Introduce one with `session.register`",
            ));
        };
        self.alive(id, now_ms)?;
        let Some(session) = self.by_id.get(id) else {
            return Err(refuse(
                "SESSION_NOT_FOUND",
                "nobody of this name has a session",
            ));
        };
        if session.principal != caller.principal || session.operator {
            return Err(refuse(
                "SESSION_MISMATCH",
                "this session belongs to another principal or to another socket",
            ));
        }
        if self.max_proven_ms.is_some_and(|latest| now_ms < latest) {
            return Ok(PreparedRenew {
                session_id: id.to_owned(),
                issued_at_ms: now_ms,
                expires_ms: session.expires_ms,
                write_record: false,
                limited_by_ancestor: false,
                clock_behind_log: true,
            });
        }
        let wanted = now_ms.saturating_add(LIFETIME_MS);
        let mut clamped = wanted;
        let mut limited_by_ancestor = false;
        if let Some(parent) = session.spawner.as_deref() {
            for ancestor in self.line(parent) {
                if ancestor.expires_ms < clamped {
                    clamped = ancestor.expires_ms;
                    limited_by_ancestor = true;
                }
            }
        }
        let next_expires = clamped.max(session.expires_ms);
        let advance = next_expires.saturating_sub(session.expires_ms);
        let write_record = advance >= RENEW_MIN_ADVANCE_MS;
        let expires_ms = if write_record {
            next_expires
        } else {
            session.expires_ms
        };
        Ok(PreparedRenew {
            session_id: id.to_owned(),
            issued_at_ms: now_ms,
            expires_ms,
            write_record,
            limited_by_ancestor,
            clock_behind_log: false,
        })
    }

    /// The new session that a request introduces, or the one that an earlier try
    /// of the same client got. Its reply can have been lost. No try changes what a
    /// session may do.
    pub(crate) fn introduced<'a>(
        &'a self,
        caller: &'a Caller,
        read_only: bool,
        now_ms: u64,
    ) -> Result<Introduced<'a>, WorkflowError> {
        let Some((digest, spawner)) = &caller.introduces else {
            if read_only {
                return Err(refuse(
                    "INVALID_ARGUMENT",
                    "`read_only` limits a session, and a name without a secret has none",
                ));
            }
            return Ok(Introduced::NameOnly);
        };
        if let Some(id) = self.by_digest.get(digest) {
            self.alive(id, now_ms)?;
            let known = &self.by_id[id];
            if known.principal != caller.principal || known.operator != caller.operator {
                return Err(refuse(
                    "SESSION_MISMATCH",
                    "this session belongs to another principal or to another socket",
                ));
            }
            if known.read_only != read_only {
                let why = if known.read_only {
                    "this session is read-only until it ends. End it with `session.end`, then introduce one with all rights"
                } else {
                    "this session has all rights until it ends. End it with `session.end`, then introduce a read-only one"
                };
                return Err(refuse("SESSION_MISMATCH", why));
            }
            return Ok(Introduced::Known(id));
        }
        let lifetime = if caller.operator {
            OPERATOR_LIFETIME_MS
        } else {
            LIFETIME_MS
        };
        let mut expires_ms = now_ms.saturating_add(lifetime);
        let mut started_by = None;
        if let Some(digest) = spawner {
            let Some(id) = self.by_digest.get(digest) else {
                return Err(refuse(
                    "SESSION_UNKNOWN",
                    "nobody introduced the secret in `spawner`",
                ));
            };
            self.alive(id, now_ms)?;
            if self.by_id[id].read_only && !read_only {
                return Err(refuse(
                    "PERMISSION_DENIED",
                    "a read-only session starts only read-only sessions. Send `read_only: true`",
                ));
            }
            for session in self.line(id) {
                expires_ms = expires_ms.min(session.expires_ms);
            }
            started_by = Some(id.as_str());
        }
        if let Some((_, holder)) = self.held_by(&caller.principal, caller.operator, now_ms) {
            return Err(WorkflowError::new(
                "SESSION_NAME_TAKEN",
                "another session has this name. It ends with `session.end` or when it expires",
                JsonValue::obj(vec![(
                    "expires_ms",
                    JsonValue::Int(i64::try_from(holder.expires_ms).unwrap_or(i64::MAX)),
                )]),
            ));
        }
        Ok(Introduced::New {
            digest,
            started_by,
            read_only,
            issued_ms: now_ms,
            expires_ms,
        })
    }

    /// Why no person can have asked for this, if so. An agent starts its commands
    /// without a terminal, or opens another one for them. Whatever else runs at the
    /// terminal of an agent may belong to it.
    fn no_person(&self, line: &[Process], now_ms: u64, look: Look<'_>) -> Option<String> {
        let own = line.first().and_then(|process| process.terminal.as_ref());
        let Some(own) = own else {
            return Some("this command is not at a terminal, so nobody was asked".into());
        };
        let mut terminals = line.iter().filter_map(|process| process.terminal.as_ref());
        if terminals.any(|terminal| terminal != own) {
            return Some(
                "a program at another terminal opened the one of this command, so nobody was asked"
                    .into(),
            );
        }
        let mut agents = self
            .all_sessions()
            .map(|(_, session)| session)
            .filter(|session| !session.operator && session.counts(now_ms) && session.by_an_agent());
        let here = agents.find(|session| meet(&session.processes, line, look))?;
        let name = &here.principal;
        Some(format!(
            "the agent `{name}` works at this terminal. Do this at another terminal"
        ))
    }

    /// The same for a caller on the channel of the people, before it does something
    /// that only a person may do.
    pub(crate) fn nobody_asked(
        &self,
        caller: &Caller,
        now_ms: u64,
        look: Look<'_>,
    ) -> Option<String> {
        if caller.is_local() {
            return None;
        }
        match caller.peer.line(look) {
            Ok(line) => self.no_person(&line, now_ms, look),
            Err(e) => Some(format!("nobody can say what started this command: {e}")),
        }
    }

    /// Why this reviewer is not independent of the proposer, if so. A name proves
    /// nothing here: one process can introduce many.
    pub(crate) fn dependence(
        &self,
        proposer: &str,
        reviewer: &Caller,
        now_ms: u64,
        look: Look<'_>,
    ) -> Option<String> {
        let own: Vec<(&str, &Session)> = self
            .all_sessions()
            .filter(|(_, s)| s.principal == proposer)
            .collect();
        let started = own.iter().any(|(id, _)| {
            let session = reviewer.session.as_deref();
            session.is_some_and(|session| self.started(id, session))
        });
        if started {
            return Some("a session of the proposer started the reviewer's".into());
        }
        // Without a session, the owner of this process speaks for the reviewer.
        let introduced = self.by_id.get(reviewer.session.as_deref()?);
        let introduced = introduced.map_or(&[][..], |session| &session.processes);
        let own: Vec<&[Process]> = own
            .into_iter()
            .filter(|(_, session)| session.counts(now_ms))
            .map(|(_, s)| s.processes.as_slice())
            .collect();
        if own.iter().any(|processes| processes.is_empty()) {
            return Some("the system did not say which process the proposer is".into());
        }
        let line = match reviewer.peer.line(look) {
            Ok(line) if !introduced.is_empty() => line,
            Ok(_) => return Some("the system did not say who introduced the reviewer".into()),
            Err(e) => return Some(format!("nobody can say what started the reviewer: {e}")),
        };
        let same = |processes: &&[Process]| {
            meet(processes, &line, look) || meet(processes, introduced, look)
        };
        if own.iter().any(same) {
            return Some(
                "one process or one terminal started the proposer and the reviewer. Approve in another terminal"
                    .into(),
            );
        }
        // An agent without a terminal is known only by the command that introduced it,
        // so its next command would look like another party.
        self.no_person(&line, now_ms, look)
    }
}

pub(crate) enum Introduced<'a> {
    /// The owner of this process gives an agent a name. No secret, no session.
    NameOnly,
    Known(&'a str),
    New {
        digest: &'a str,
        started_by: Option<&'a str>,
        read_only: bool,
        issued_ms: u64,
        expires_ms: u64,
    },
}

/// The fields of the log about a new session.
pub(crate) fn record_of(
    new: &Introduced<'_>,
    caller: &Caller,
    look: Look<'_>,
) -> Vec<(&'static str, JsonValue)> {
    let line = matches!(new, Introduced::New { .. }).then(|| caller.peer.line(look));
    fields_of(new, caller, line.and_then(Result::ok).map(kept_of))
}

fn fields_of(
    new: &Introduced<'_>,
    caller: &Caller,
    kept: Option<Vec<Process>>,
) -> Vec<(&'static str, JsonValue)> {
    let Introduced::New {
        digest,
        started_by,
        read_only,
        issued_ms,
        expires_ms,
    } = new
    else {
        return Vec::new();
    };
    let channel = if caller.operator { "operator" } else { "agent" };
    let issued = i64::try_from(*issued_ms).unwrap_or(i64::MAX);
    let expires = i64::try_from(*expires_ms).unwrap_or(i64::MAX);
    let uid = caller.peer.uid;
    let processes = kept.map_or(JsonValue::Null, |processes| {
        JsonValue::Array(processes.iter().map(Process::to_json).collect())
    });
    let mut fields = vec![
        ("secret_digest", JsonValue::str_val(*digest)),
        (
            "spawner",
            started_by.map_or(JsonValue::Null, JsonValue::str_val),
        ),
        ("channel", JsonValue::str_val(channel)),
        ("issued_at_ms", JsonValue::Int(issued)),
        ("expires_ms", JsonValue::Int(expires)),
        (
            "peer",
            JsonValue::obj(vec![
                (
                    "uid",
                    uid.map_or(JsonValue::Null, |uid| JsonValue::Int(uid.into())),
                ),
                ("processes", processes),
            ]),
        ),
    ];
    if *read_only {
        fields.push(("read_only", JsonValue::Bool(true)));
    }
    fields
}

/// The sender of a request that introduces a secret.
pub(crate) fn newcomer(
    frame: &JsonValue,
    principal: &str,
    operator: bool,
    peer: Peer,
) -> Result<Caller, WorkflowError> {
    let secret = |key: &str| match frame.get(key) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(value) => match value.as_str().filter(|secret| well_formed(secret)) {
            Some(secret) => Ok(Some(digest_of(secret))),
            None => Err(refuse(
                "INVALID_ARGUMENT",
                "the secret of a session is `fos-session-` and 64 random digits of 0-9 and a-f",
            )),
        },
    };
    if principal.is_empty() || !reply::is_name(principal) {
        return Err(refuse("INVALID_ARGUMENT", "`principal` is not a name"));
    }
    if principal.starts_with("system/") {
        return Err(refuse(
            "INVALID_ARGUMENT",
            "`principal` prefix `system/` is reserved for internal plane records",
        ));
    }
    let Some(own) = secret("session")? else {
        return Err(refuse(
            "SESSION_REQUIRED",
            "`session.register` introduces the secret in `session`",
        ));
    };
    Ok(Caller {
        principal: principal.to_owned(),
        spawners: Vec::new(),
        operator,
        peer,
        session: None,
        read_only: false,
        introduces: Some((own, secret("spawner")?)),
    })
}

#[cfg(target_os = "linux")]
fn process(pid: u32, _until: Instant) -> Found {
    // Reading the file of a process that ends meanwhile gives ESRCH.
    const GONE: i32 = 3;
    let stat = match std::fs::read(format!("/proc/{pid}/stat")) {
        Ok(stat) => stat,
        Err(e) if e.kind() == io::ErrorKind::NotFound || e.raw_os_error() == Some(GONE) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    // The name of the program is in brackets and can hold anything.
    let stat = String::from_utf8_lossy(&stat);
    let rest = stat.rsplit_once(')').map_or("", |(_, rest)| rest);
    let fields: Vec<&str> = rest.split_ascii_whitespace().collect();
    // proc(5) counts them from 1, and the state after the brackets is the third.
    if let Some(&[_, parent, _, _, terminal]) = fields.first_chunk()
        && let (Ok(parent), Some(start)) = (parent.parse(), fields.get(19))
    {
        let process = Process {
            name: format!("{pid}@{start}"),
            terminal: (terminal != "0").then(|| terminal.to_owned()),
        };
        return Ok(Some((process, parent)));
    }
    Err(io::Error::other("this process has an unknown form"))
}

#[cfg(not(target_os = "linux"))]
fn process(pid: u32, until: Instant) -> Found {
    use std::process::Stdio;
    let mut asked = std::process::Command::new("/bin/ps")
        .args(["-o", "ppid=,tty=,lstart=", "-p", &pid.to_string()])
        // The environment of the plane can hold secrets of whoever started it.
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    // One line fits into a pipe, so `ps` never waits for a reader.
    while asked.try_wait()?.is_none() {
        if Instant::now() >= until {
            asked.kill()?;
            asked.wait()?;
            return Err(io::Error::other("the system took too long"));
        }
        std::thread::sleep(Duration::from_millis(1));
    }
    let shown = asked.wait_with_output()?;
    let said = String::from_utf8_lossy(&shown.stdout);
    let fields: Vec<&str> = said.split_ascii_whitespace().collect();
    if let Some((&[parent, terminal], start)) = fields.split_first_chunk()
        && let Ok(parent) = parent.parse()
    {
        let process = Process {
            name: format!("{pid}@{}", start.join("_")),
            terminal: (!terminal.starts_with('?')).then(|| terminal.to_owned()),
        };
        return Ok(Some((process, parent)));
    }
    // For a number without a process it ends with 1 and says nothing.
    if shown.status.code() == Some(1) && fields.is_empty() && shown.stderr.is_empty() {
        return Ok(None);
    }
    Err(io::Error::other("`ps` failed"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = 1_000_000;

    fn secret(n: u8) -> String {
        format!("{SECRET}{}", format!("{n:02x}").repeat(SECRET_DIGITS / 2))
    }

    /// The records that a server would write for these introductions.
    #[derive(Default)]
    struct Log {
        sessions: Sessions,
        records: Vec<WitnessRecord>,
        seq: u64,
    }

    impl Log {
        fn add(&mut self, principal: &str, kind: WitnessKind, payload: JsonValue) {
            self.seq += 1;
            let rec = WitnessRecord {
                seq: self.seq,
                prev_hash: String::new(),
                op_id: format!("o{}", self.seq),
                principal: principal.to_owned(),
                kind,
                payload,
                record_hash: String::new(),
            };
            self.sessions.apply(&rec).unwrap();
            self.records.push(rec);
        }

        fn introduce_at(
            &mut self,
            principal: &str,
            own: u8,
            spawner: Option<u8>,
            (operator, processes): (bool, &[Process]),
            at: u64,
        ) -> Result<String, &'static str> {
            self.begin(principal, own, spawner, (operator, processes), (at, false))
        }

        /// A session of an agent that can only read.
        fn reader(
            &mut self,
            principal: &str,
            own: u8,
            spawner: Option<u8>,
        ) -> Result<String, &'static str> {
            self.begin(principal, own, spawner, AGENT, (NOW, true))
        }

        fn begin(
            &mut self,
            principal: &str,
            own: u8,
            spawner: Option<u8>,
            (operator, processes): (bool, &[Process]),
            (at, read_only): (u64, bool),
        ) -> Result<String, &'static str> {
            let mut frame = vec![("session", JsonValue::str_val(secret(own)))];
            frame.extend(spawner.map(|n| ("spawner", JsonValue::str_val(secret(n)))));
            let caller = newcomer(&JsonValue::obj(frame), principal, operator, Peer::default());
            let caller = caller.map_err(|e| e.code)?;
            let new = self.sessions.introduced(&caller, read_only, at);
            let new = new.map_err(|e| e.code)?;
            if let Introduced::Known(id) = new {
                return Ok(id.to_owned());
            }
            let id = format!("sess_{}", self.seq + 1);
            let mut fields = fields_of(&new, &caller, Some(processes.to_vec()));
            fields.push(("session_id", JsonValue::str_val(&id)));
            self.add(
                principal,
                WitnessKind::SessionRegister,
                JsonValue::obj(fields),
            );
            Ok(id)
        }

        fn introduce(
            &mut self,
            principal: &str,
            own: u8,
            spawner: Option<u8>,
            (operator, processes): (bool, &[Process]),
        ) -> Result<String, &'static str> {
            self.introduce_at(principal, own, spawner, (operator, processes), NOW)
        }

        fn end(&mut self, id: &str) {
            let ended = vec![
                ("event", JsonValue::str_val(END)),
                ("session_id", JsonValue::str_val(id)),
            ];
            self.add("any", WitnessKind::SessionEvent, JsonValue::obj(ended));
        }

        fn who(&self, own: u8, principal: &str, operator: bool) -> Caller {
            self.at(own, principal, operator, None)
        }

        /// The same from the process with this number.
        fn at(&self, own: u8, principal: &str, operator: bool, pid: Option<u32>) -> Caller {
            let (secret, peer) = (secret(own), Peer { pid, uid: None });
            let caller = self
                .sessions
                .caller(Some(&secret), principal, operator, peer, NOW);
            caller.unwrap()
        }

        fn refused(&self, own: Option<&str>, principal: &str, operator: bool, at: u64) -> String {
            let caller = self
                .sessions
                .caller(own, principal, operator, Peer::default(), at);
            caller.map_or_else(|e| e.code.to_owned(), |_| "ok".to_owned())
        }
    }

    /// Nobody knows anything about its processes.
    const AGENT: (bool, &[Process]) = (false, &[]);

    /// The log holds the limit of a session, and a record that takes it away is damage
    /// (`fos-j446s`).
    #[test]
    fn fos_j446s_the_log_keeps_the_limit_of_a_session() {
        let limit = |log: &Log, id: &str| log.sessions.by_id[id].read_only;
        let mut log = Log::default();
        let full = log.introduce("ann", 1, None, AGENT).unwrap();
        let reader = log.reader("eve", 2, None).unwrap();
        // Whoever has all rights can start one with fewer, and only that way round.
        let below = log.reader("kid", 3, Some(1)).unwrap();
        let last = log.reader("last", 4, Some(2)).unwrap();
        assert_eq!(
            [&full, &reader, &below, &last].map(|id| limit(&log, id)),
            [false, true, true, true]
        );
        assert_eq!(
            log.introduce("more", 5, Some(2), AGENT),
            Err("PERMISSION_DENIED")
        );
        assert_eq!(
            log.introduce("eve", 2, None, AGENT),
            Err("SESSION_MISMATCH")
        );
        assert_eq!(log.reader("ann", 1, None), Err("SESSION_MISMATCH"));
        assert!(log.who(2, "eve", false).read_only && !log.who(1, "ann", false).read_only);

        // The same records give the same sessions.
        let mut again = Sessions::default();
        for rec in &log.records {
            again.apply(rec).unwrap();
        }
        for id in [&full, &reader, &below, &last] {
            assert_eq!(again.by_id[id].read_only, limit(&log, id), "{id}");
        }

        // A changed record is not taken in.
        let changed = |nth: usize, value: Option<JsonValue>| {
            let JsonValue::Object(mut fields) = log.records[nth].payload.clone() else {
                panic!("a record has fields");
            };
            fields.remove("read_only");
            fields.extend(value.map(|value| ("read_only".to_owned(), value)));
            WitnessRecord {
                payload: JsonValue::Object(fields),
                ..log.records[nth].clone()
            }
        };
        let take = |nth: usize, value: Option<JsonValue>| {
            let mut before = Sessions::default();
            for rec in &log.records[..nth] {
                before.apply(rec).unwrap();
            }
            let taken = before.apply(&changed(nth, value));
            taken.map_err(|error| error.to_string())
        };
        // Nobody has started the second session, and a session that only reads the last one.
        for nth in [1, 3] {
            assert_eq!(take(nth, Some(JsonValue::Bool(true))), Ok(()), "{nth}");
            for wrong in [
                JsonValue::Bool(false),
                JsonValue::Null,
                JsonValue::str_val("true"),
            ] {
                let shown = format!("record {nth}, {wrong:?}");
                let said = take(nth, Some(wrong)).unwrap_err();
                assert!(said.contains("invalid `read_only`"), "{shown}: {said}");
            }
        }
        let said = take(3, None).unwrap_err();
        assert!(said.contains("has more rights than"), "{said}");
    }

    #[test]
    fn fos_9is0m_1_only_a_live_session_of_that_name_is_a_caller() {
        let mut log = Log::default();
        log.introduce("ann", 1, None, AGENT).unwrap();
        let ann = secret(1);
        let cases = [
            (Some(&*ann), "ann", false, NOW, "ok"),
            (None, "ann", false, NOW, "SESSION_REQUIRED"),
            (Some("ann"), "ann", false, NOW, "SESSION_UNKNOWN"),
            (Some(&*secret(2)), "ann", false, NOW, "SESSION_UNKNOWN"),
            // A stolen secret does not give the thief's name a session, and it does
            // not open the channel for approvals.
            (Some(&*ann), "bob", false, NOW, "SESSION_MISMATCH"),
            (Some(&*ann), "ann", true, NOW, "SESSION_MISMATCH"),
            (Some(&*ann), "ann", false, NOW + LIFETIME_MS - 1, "ok"),
            (
                Some(&*ann),
                "ann",
                false,
                NOW + LIFETIME_MS,
                "SESSION_EXPIRED",
            ),
        ]
        .map(|(own, who, operator, at, expected)| {
            (own.map(str::to_owned), who, operator, at, expected)
        });
        for (own, who, operator, at, expected) in cases {
            let got = log.refused(own.as_deref(), who, operator, at);
            assert_eq!(got, expected, "{who} {operator} {at}");
        }
        log.end("sess_1");
        assert_eq!(log.refused(Some(&ann), "ann", false, NOW), "SESSION_ENDED");
        // A secret that was used up opens nothing again.
        assert_eq!(log.introduce("ann", 1, None, AGENT), Err("SESSION_ENDED"));
        log.introduce("ann", 3, None, AGENT).unwrap();
    }

    #[test]
    fn fos_9is0m_1_a_name_has_one_session_and_a_retry_gets_the_same() {
        let mut log = Log::default();
        let first = log.introduce("ann", 1, None, AGENT);
        assert_eq!(log.introduce("ann", 1, None, AGENT), first);
        assert_eq!(log.seq, 1);
        for (who, own, operator, expected) in [
            ("ann", 2, false, "SESSION_NAME_TAKEN"),
            ("bob", 1, false, "SESSION_MISMATCH"),
            ("ann", 1, true, "SESSION_MISMATCH"),
        ] {
            let got = log.introduce(who, own, None, (operator, AGENT.1));
            assert_eq!(got, Err(expected), "{who} {own} {operator}");
        }
        assert_eq!(
            log.introduce("cid", 3, Some(9), AGENT),
            Err("SESSION_UNKNOWN")
        );
        for bad in ["", "fos-session-", "fos-session-12", &secret(1)[1..]] {
            let frame = JsonValue::obj(vec![("session", JsonValue::str_val(bad))]);
            let caller = newcomer(&frame, "eve", false, Peer::default());
            assert_eq!(caller.unwrap_err().code, "INVALID_ARGUMENT", "{bad}");
        }
        assert_eq!(log.seq, 1);
    }

    #[test]
    fn fos_9is0m_1_a_session_ends_with_the_one_that_started_it() {
        let mut log = Log::default();
        let ann = log.introduce("ann", 1, None, AGENT).unwrap();
        let bob = log.introduce("bob", 2, Some(1), AGENT).unwrap();
        log.introduce("cid", 3, Some(2), AGENT).unwrap();
        let cid = log.who(3, "cid", false);
        assert_eq!(cid.spawners, ["bob", "ann"]);
        assert!(log.sessions.started(&ann, cid.session.as_deref().unwrap()));
        assert!(!log.sessions.started(cid.session.as_deref().unwrap(), &ann));
        log.end(&bob);
        assert_eq!(log.refused(Some(&secret(1)), "ann", false, NOW), "ok");
        for (own, who) in [(2, "bob"), (3, "cid")] {
            let got = log.refused(Some(&secret(own)), who, false, NOW);
            assert_eq!(got, "SESSION_ENDED", "{who}");
        }
    }

    /// Processes of one computer: agents that run commands in their windows, and a
    /// person in another window. The name of each says how it was started.
    fn computer() -> BTreeMap<u32, (Process, u32)> {
        let rows = [
            (1, 0, "init", ""),
            (10, 1, "windows", ""),
            (20, 10, "agent-shell", "t1"),
            (21, 20, "agent", "t1"),
            // An agent starts its commands without a terminal.
            (22, 21, "agent-command", ""),
            (23, 22, "fos-ask", ""),
            (24, 22, "fos-vote", ""),
            // Or at one that it opens for them, or it leaves one behind.
            (25, 21, "fos-opened", "t8"),
            (26, 1, "fos-left", "t1"),
            (30, 10, "person-shell", "t2"),
            (31, 30, "fos-person", "t2"),
            // A service that nobody watches runs its commands in the same way.
            (40, 1, "service", ""),
            (41, 40, "service-ask", ""),
            (42, 40, "service-vote", ""),
            (50, 10, "other-agent", "t3"),
            (51, 50, "other-command", ""),
            (52, 50, "other-opened", "t9"),
            (53, 1, "other-left", "t3"),
        ];
        let row = |(pid, parent, name, terminal): (u32, u32, &str, &str)| {
            let process = Process {
                name: format!("{pid}@{name}"),
                terminal: (!terminal.is_empty()).then(|| terminal.to_owned()),
            };
            (pid, (process, parent))
        };
        rows.map(row).into()
    }

    /// The names differ in every case. Only somebody at a terminal where no agent
    /// works, and whom the proposer did not start, is another party.
    #[test]
    fn fos_9is0m_1_a_reviewer_comes_from_somewhere_else() {
        let mut computer = computer();
        let mut log = Log::default();
        let look = |pid: u32| -> Found { Ok(computer.get(&pid).cloned()) };
        let kept = |pid: u32| kept_of(line_of(&look, pid).unwrap());
        let names: Vec<_> = kept(23).into_iter().map(|p| p.name).collect();
        assert_eq!(names, ["23@fos-ask", "21@agent", "20@agent-shell"]);
        for (own, who, spawner, operator, pid) in [
            (1, "ann", None, false, 23),
            (2, "same", None, true, 23),
            (3, "next", None, true, 24),
            (4, "spawned", Some(1), true, 31),
            (5, "bob", None, true, 31),
            // The person also asks for things at the same terminal.
            (6, "bob", None, false, 31),
            (7, "eve", None, false, 41),
            (8, "fay", None, true, 42),
            (9, "cat", None, false, 51),
        ] {
            let done = log.introduce(who, own, spawner, (operator, &kept(pid)));
            assert!(done.is_ok(), "{who}: {done:?}");
        }
        for (asked_by, own, who, pid, independent) in [
            ("ann", 2, "same", 23, false),
            // The proposer made this secret, whoever uses it.
            ("ann", 2, "same", 31, false),
            // The next command of the same agent.
            ("ann", 3, "next", 24, false),
            ("ann", 3, "next", 25, false),
            ("ann", 3, "next", 26, false),
            ("ann", 4, "spawned", 31, false),
            ("ann", 5, "bob", 31, true),
            // Somebody else's secret in the hands of the proposer.
            ("ann", 5, "bob", 24, false),
            ("ann", 5, "bob", 26, false),
            // A person in the window of the agent cannot be told from it.
            ("ann", 5, "bob", 20, false),
            // Another agent is no person either.
            ("ann", 5, "bob", 51, false),
            ("ann", 5, "bob", 52, false),
            ("ann", 5, "bob", 53, false),
            ("cat", 5, "bob", 31, true),
            // An agent without a terminal does not approve what its last command
            // asked for.
            ("eve", 8, "fay", 42, false),
            ("eve", 5, "bob", 31, true),
        ] {
            let reviewer = log.at(own, who, true, Some(pid));
            let sessions = &log.sessions;
            let why = sessions.dependence(asked_by, &reviewer, NOW, &look);
            assert_eq!(why.is_none(), independent, "{who} {pid}: {why:?}");
        }
        // Only the person can end the session of somebody else.
        for (pid, person) in [
            (31, true),
            (24, false),
            (25, false),
            (26, false),
            (53, false),
        ] {
            let caller = log.at(5, "bob", true, Some(pid));
            let why = log.sessions.nobody_asked(&caller, NOW, &look);
            assert_eq!(why.is_none(), person, "{pid}: {why:?}");
        }
        let owner = Caller::local("root");
        assert_eq!(log.sessions.nobody_asked(&owner, NOW, &look), None);

        // What the system does not say is no proof of another party.
        let silent = |_: u32| -> Found { Err(io::Error::other("silent")) };
        let bob = log.at(5, "bob", true, Some(31));
        let unknown = log.who(5, "bob", true);
        let looks: [Look<'_>; 2] = [&silent, &look];
        for (reviewer, look) in [&bob, &unknown].into_iter().zip(looks) {
            let sessions = &log.sessions;
            let why = sessions.dependence("ann", reviewer, NOW, look);
            assert!(why.is_some(), "{reviewer:?}");
            let why = sessions.nobody_asked(reviewer, NOW, look);
            assert!(why.is_some(), "{reviewer:?}");
        }
        log.introduce("cid", 10, None, AGENT).unwrap();
        log.introduce("dan", 11, None, (true, &[])).unwrap();
        let dan = log.at(11, "dan", true, Some(31));
        let why = |asked_by: &str, reviewer: &Caller, now_ms: u64| {
            let sessions = &log.sessions;
            sessions.dependence(asked_by, reviewer, now_ms, &look)
        };
        assert!(why("ann", &dan, NOW).is_some());
        // Until nothing that the unknown process asked for can be open.
        let last = NOW + LIFETIME_MS + MAX_APPROVAL_TTL_MS - 1;
        assert!(why("cid", &bob, last).is_some());
        assert_eq!(why("cid", &bob, last + 1), None);

        // The window of the agent is closed, and the next one gets its terminal.
        let new = log.at(5, "bob", true, Some(61));
        computer.retain(|pid, _| !(20..=26).contains(pid));
        for (pid, parent) in [(60, 10), (61, 60)] {
            let terminal = Some("t1".to_owned());
            let name = format!("{pid}@new");
            computer.insert(pid, (Process { name, terminal }, parent));
        }
        let look = |pid: u32| -> Found { Ok(computer.get(&pid).cloned()) };
        let sessions = &log.sessions;
        assert_eq!(sessions.dependence("ann", &new, NOW, &look), None);
        // The agent may still be there if the system does not say.
        let partly = |pid: u32| if pid == 21 { silent(pid) } else { look(pid) };
        let why = sessions.dependence("ann", &new, NOW, &partly);
        assert!(why.is_some());
    }

    /// Only the line itself is read, not every process of the computer.
    #[test]
    fn fos_9is0m_1_a_number_that_was_used_again_is_no_parent() {
        use std::cell::Cell;

        let of = |name: &str, parent: u32| -> Found {
            let (name, terminal) = (name.to_owned(), None);
            Ok(Some((Process { name, terminal }, parent)))
        };
        let reads = Cell::new(0);
        let names = |look: Look<'_>| {
            reads.set(0);
            let line = line_of(look, 30).ok()?;
            Some(line.into_iter().map(|p| p.name).collect::<Vec<_>>())
        };
        let count = || reads.replace(reads.get() + 1);
        let quiet = |pid: u32| {
            count();
            match pid {
                30 => of("client", 20),
                20 => of("shell", 1),
                1 => of("init", 0),
                _ => panic!("{pid} is not above the client"),
            }
        };
        assert_eq!(names(&quiet).unwrap(), ["client", "shell", "init"]);
        assert_eq!(reads.get(), 6, "each of the three twice");

        // The shell ends after the first read, and a stranger gets its number.
        let reused = |pid: u32| match (pid, count()) {
            (30, 0) => of("client", 20),
            (30, _) => of("client", 1),
            (20, _) => of("stranger", 1),
            _ => of("init", 0),
        };
        assert_eq!(names(&reused).unwrap(), ["client", "init"]);

        // The same, but the number stays free.
        let gone = |pid: u32| match (pid, count()) {
            (30, 0) => of("client", 20),
            (30, _) => of("client", 1),
            (20, _) => Ok(None),
            _ => of("init", 0),
        };
        assert_eq!(names(&gone).unwrap(), ["client", "init"]);

        // Without an answer nobody is taken for independent.
        let hidden = |pid: u32| match pid {
            30 => of("client", 20),
            _ => Ok(None),
        };
        assert_eq!(names(&hidden), None);
        let circle = |pid: u32| of("circle", 50 - pid);
        assert_eq!(names(&circle), None);
        assert_eq!(names(&|_| Ok(None)), None);
    }

    #[test]
    fn fos_9is0m_1_the_system_says_what_started_a_process() {
        // What it says is tested here, and not how fast it is on a busy computer.
        let system = || {
            let until = Instant::now() + 30 * SYSTEM_LIMIT;
            move |pid| process(pid, until)
        };
        let own = std::process::id();
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "sleep 600 & echo $!; wait"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut line = String::new();
        let out = child.stdout.take().unwrap();
        io::BufRead::read_line(&mut io::BufReader::new(out), &mut line).unwrap();
        let sleeper: u32 = line.trim().parse().unwrap();
        let peer = |pid| Peer {
            pid: Some(pid),
            uid: None,
        };
        let line = peer(sleeper).line(&system());
        let again = peer(sleeper).line(&system());
        let runs = line.as_ref().is_ok_and(|line| line[0].runs(&system()));
        let stopped = std::process::Command::new("kill")
            .arg(sleeper.to_string())
            .status();
        assert!(stopped.unwrap().success());
        // The shell ends only after it has collected the sleeper, so no trace is left.
        child.wait().unwrap();
        let line = line.unwrap();
        assert_eq!(line, again.unwrap());
        for (at, pid) in [sleeper, child.id(), own].into_iter().enumerate() {
            let (number, start) = line[at].name.split_once('@').unwrap();
            assert_eq!(number, pid.to_string());
            assert!(!start.is_empty(), "{line:?}");
        }
        assert!(runs && !line[0].runs(&system()));
        assert!(Peer::default().line(&system()).is_err());
        assert!(peer(sleeper).line(&system()).is_err());
    }

    #[test]
    fn fos_9is0m_1_a_secret_is_recognized_anywhere() {
        let secret = secret(0xa7);
        let around = format!("x = \"{secret}\";");
        assert!(shows_secret(around.as_bytes()));
        for text in ["", SECRET, &around[..60]] {
            assert!(!shows_secret(text.as_bytes()), "{text}");
        }
        for text in [around.replace('a', "A"), around.to_uppercase()] {
            assert!(shows_secret(text.as_bytes()), "{text}");
        }
        assert!(well_formed(&secret) && !well_formed(&secret.replace('a', "A")));
        // The token of a service is one as well, and no secret of a session.
        let token = service_token(&"0f".repeat(SECRET_DIGITS / 2));
        assert!(!well_formed(&token));
        assert!(shows_secret(format!("t={token}.").as_bytes()));
        for text in [
            &token[..70],
            &token.replace('f', "g"),
            &token.replace("service", "servant"),
        ] {
            assert!(!shows_secret(text.as_bytes()), "{text}");
        }
    }

    #[test]
    fn fos_9is0m_1_backward_clock_and_tampered_records_do_not_revive_sessions() {
        // 1. A clock step backwards must never revive an expired session, neither when
        //    its name was taken by a new session nor when another session proved time passed.
        let mut log = Log::default();
        let s1 = log.introduce_at("ann", 1, None, AGENT, NOW).unwrap();
        let after_exp = NOW + LIFETIME_MS + 1_000;
        let stepped_back = NOW + LIFETIME_MS - 1_000;

        // Before its own creation time, a session is refused as clock-behind (not expired).
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, NOW - 1),
            "SESSION_CLOCK_BEHIND"
        );

        // Once ann's name is taken by a new session after expiry, the superseded
        // session must never revive on a backward clock step.
        let mut log2 = Log::default();
        log2.introduce_at("ann", 1, None, AGENT, NOW).unwrap();
        log2.introduce_at("ann", 2, None, AGENT, after_exp).unwrap();
        assert_eq!(
            log2.refused(Some(&secret(1)), "ann", false, stepped_back),
            "SESSION_ENDED"
        );

        // 2. Duplicate secret_digest and unknown/cyclic spawner must be refused
        //    as ChainTampered during replay.
        let dup_digest = WitnessRecord {
            seq: log.seq + 1,
            prev_hash: String::new(),
            op_id: "dup-digest".into(),
            principal: "eve".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_dup_digest")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("channel", JsonValue::str_val("agent")),
                (
                    "expires_ms",
                    JsonValue::Int((after_exp + LIFETIME_MS) as i64),
                ),
            ]),
            record_hash: String::new(),
        };
        assert!(matches!(
            log.sessions.apply(&dup_digest),
            Err(PlaneError::ChainTampered(_))
        ));

        let self_cycle = WitnessRecord {
            seq: log.seq + 1,
            prev_hash: String::new(),
            op_id: "self-cycle".into(),
            principal: "eve".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_cycle")),
                ("spawner", JsonValue::str_val("sess_cycle")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(10)))),
                ("channel", JsonValue::str_val("agent")),
                (
                    "expires_ms",
                    JsonValue::Int((after_exp + LIFETIME_MS) as i64),
                ),
            ]),
            record_hash: String::new(),
        };
        assert!(matches!(
            log.sessions.apply(&self_cycle),
            Err(PlaneError::ChainTampered(_))
        ));

        // 3. Legacy duplicate session_id (possible before max-id counter fix) must
        //    still open safely while revoking the previous secret and ending its children.
        let child_id = log.introduce_at("kid", 11, Some(1), AGENT, NOW).unwrap();
        assert_eq!(log.refused(Some(&secret(11)), "kid", false, NOW), "ok");
        log.end(&s1);
        let legacy_dup_id = WitnessRecord {
            seq: log.seq + 1,
            prev_hash: String::new(),
            op_id: "legacy-dup-id".into(),
            principal: "carol".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val(&s1)),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(9)))),
                ("channel", JsonValue::str_val("agent")),
                (
                    "expires_ms",
                    JsonValue::Int((after_exp + LIFETIME_MS) as i64),
                ),
            ]),
            record_hash: String::new(),
        };
        log.sessions
            .apply(&legacy_dup_id)
            .expect("legacy duplicate session_id must open safely");
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, after_exp),
            "SESSION_UNKNOWN"
        );
        assert_eq!(
            log.refused(Some(&secret(1)), "carol", false, after_exp),
            "SESSION_UNKNOWN"
        );
        assert!(log.sessions.get(&child_id).is_some_and(|c| c.ended));
        assert_eq!(
            log.refused(Some(&secret(9)), "carol", false, after_exp),
            "ok"
        );
    }

    #[test]
    fn fos_9is0m_1_clock_jump_ahead_and_correction_does_not_lock_out_new_sessions() {
        let mut log = Log::default();
        let future = NOW + 30 * LIFETIME_MS;
        log.introduce_at("ann", 1, None, AGENT, future).unwrap();
        // Clock is corrected back to NOW: a brand-new session must still work.
        log.introduce_at("bob", 2, None, AGENT, NOW).unwrap();
        assert_eq!(log.refused(Some(&secret(2)), "bob", false, NOW), "ok");
    }

    #[test]
    fn fos_9is0m_1_later_log_time_ends_expired_session_across_backward_clock() {
        let mut log = Log::default();
        log.introduce_at("ann", 1, None, AGENT, NOW).unwrap();
        // Pin exact recorded timestamps on the Witness record and across reopen/replay.
        assert_eq!(
            log.records[0]
                .payload
                .get("issued_at_ms")
                .and_then(JsonValue::as_u64),
            Some(NOW)
        );
        assert_eq!(
            log.records[0]
                .payload
                .get("expires_ms")
                .and_then(JsonValue::as_u64),
            Some(NOW + LIFETIME_MS)
        );
        let replayed = Sessions::from_records(&log.records).unwrap();
        assert_eq!(
            replayed
                .caller(Some(&secret(1)), "ann", false, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_CLOCK_BEHIND"
        );
        assert!(
            replayed
                .caller(Some(&secret(1)), "ann", false, Peer::default(), NOW)
                .is_ok()
        );
        let after_exp = NOW + LIFETIME_MS + 1_000;
        let stepped_back = NOW + LIFETIME_MS - 1_000;

        // `ann`'s session is expired, and `bob` registers a session at `after_exp`,
        // proving in the log that time passed `ann`'s expiry.
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, after_exp),
            "SESSION_EXPIRED"
        );
        log.introduce_at("bob", 2, None, AGENT, after_exp).unwrap();

        // Setting the clock back by 2 seconds must not bring `ann`'s expired session back to life
        // (both live and after replaying from the log).
        let res = log.refused(Some(&secret(1)), "ann", false, stepped_back);
        assert_ne!(
            res, "ok",
            "clock set back by 2s revived ann's expired session after bob proved time passed expiry"
        );
        assert_eq!(res, "SESSION_EXPIRED");
        let replayed_after = Sessions::from_records(&log.records).unwrap();
        assert_eq!(
            replayed_after
                .caller(
                    Some(&secret(1)),
                    "ann",
                    false,
                    Peer::default(),
                    stepped_back
                )
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );

        // Brand-new sessions introduced after the clock returns must work at once.
        log.introduce_at("carol", 3, None, AGENT, stepped_back)
            .unwrap();
        assert_eq!(
            log.refused(Some(&secret(3)), "carol", false, stepped_back),
            "ok"
        );

        // A child session carries its own recorded start time (not computed from its clamped
        // parent expiry), so stepping the clock back before the child's start rejects the child.
        let child_start = stepped_back + LIFETIME_MS / 2;
        log.introduce_at("kid", 4, Some(3), AGENT, child_start)
            .unwrap();
        assert_eq!(
            log.refused(Some(&secret(4)), "kid", false, child_start - 1),
            "SESSION_CLOCK_BEHIND"
        );
        assert_eq!(
            log.refused(Some(&secret(3)), "carol", false, child_start - 1),
            "ok"
        );

        // An approval record proving time at or after a session's expiry also ends it for good.
        let carol_exp = stepped_back + LIFETIME_MS;
        log.add(
            "carol",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("approval.challenge")),
                ("issued_at_ms", JsonValue::Int(carol_exp as i64)),
            ]),
        );
        assert_eq!(
            log.refused(Some(&secret(3)), "carol", false, carol_exp - 1_000),
            "SESSION_EXPIRED"
        );
        assert_eq!(
            log.refused(Some(&secret(4)), "kid", false, carol_exp - 1_000),
            "SESSION_EXPIRED"
        );
    }

    #[test]
    fn fos_9is0m_1_legacy_reused_self_spawner_opens_without_cycle_or_longer_life() {
        // Legacy records written by `main`'s `handle_session_register` when `next_session_seq`
        // reused the spawner's own `session_id` after a failed write and restart.
        let alice_end = NOW + LIFETIME_MS;
        let r1 = WitnessRecord {
            seq: 1,
            prev_hash: String::new(),
            op_id: "op-alice".into(),
            principal: "alice".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_2")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("channel", JsonValue::str_val("agent")),
                ("expires_ms", JsonValue::Int(alice_end as i64)),
            ]),
            record_hash: String::new(),
        };
        let r2 = WitnessRecord {
            seq: 2,
            prev_hash: String::new(),
            op_id: "op-bob".into(),
            principal: "bob".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_2")),
                ("spawner", JsonValue::str_val("sess_2")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(2)))),
                ("channel", JsonValue::str_val("agent")),
                // Even if the child record claims a longer lifetime, it must not outlive alice.
                ("expires_ms", JsonValue::Int((NOW + 2 * LIFETIME_MS) as i64)),
            ]),
            record_hash: String::new(),
        };
        let mut sessions = Sessions::from_records(&[r1, r2])
            .expect("valid main log from next_session_seq reuse on spawner must open");

        // Legacy records without `issued_at_ms` must not fabricate a start time from `expires_ms`.
        let bob_sess = sessions.get("sess_2").expect("bob session");
        assert_eq!(bob_sess.issued_ms, None);
        assert_eq!(bob_sess.expires_ms, alice_end);

        // `bob` is spawned by `alice` (not by itself), `alice`'s displaced secret cannot
        // authenticate as either principal, and `bob` cannot outlive `alice`.
        let bob = sessions
            .caller(Some(&secret(2)), "bob", false, Peer::default(), NOW)
            .expect("bob live while alice live");
        assert_eq!(bob.spawners, vec!["alice"]);
        assert_eq!(
            sessions
                .caller(Some(&secret(1)), "alice", false, Peer::default(), NOW)
                .unwrap_err()
                .code,
            "SESSION_UNKNOWN"
        );
        assert_eq!(
            sessions
                .caller(Some(&secret(1)), "bob", false, Peer::default(), NOW)
                .unwrap_err()
                .code,
            "SESSION_UNKNOWN"
        );
        assert_eq!(
            sessions
                .caller(Some(&secret(2)), "bob", false, Peer::default(), alice_end)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );

        // `bob` cannot count as an independent reviewer of `alice`.
        let silent = |_: u32| -> Found { Err(io::Error::other("silent")) };
        let dep = sessions.dependence("alice", &bob, NOW, &silent);
        assert_eq!(
            dep.as_deref(),
            Some("a session of the proposer started the reviewer's")
        );

        // Superseding `alice` with a new session ends archived `alice` and therefore ends `bob`.
        let r3 = WitnessRecord {
            seq: 3,
            prev_hash: String::new(),
            op_id: "op-alice-new".into(),
            principal: "alice".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_3")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(3)))),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::Int((NOW + 1_000) as i64)),
                ("expires_ms", JsonValue::Int((alice_end + 1_000) as i64)),
            ]),
            record_hash: String::new(),
        };
        sessions.apply(&r3).expect("alice registers fresh session");
        assert_eq!(
            sessions
                .caller(Some(&secret(2)), "bob", false, Peer::default(), NOW + 1_000)
                .unwrap_err()
                .code,
            "SESSION_ENDED"
        );
    }

    #[test]
    fn fos_9is0m_1_main_clock_setback_child_session_opens_without_rights() {
        // Record fields written by `main` (no `issued_at_ms` on SessionRegister):
        // 1. alice registers sess_1 valid through 20_000.
        // 2. an approval challenge proves time reached 30_000 (past sess_1's end).
        // 3. clock goes back to 15_000 on `main`, and alice spawns child bob (`sess_2`).
        let r1 = WitnessRecord {
            seq: 1,
            prev_hash: String::new(),
            op_id: "op-alice".into(),
            principal: "alice".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("spawner", JsonValue::Null),
                ("channel", JsonValue::str_val("agent")),
                ("expires_ms", JsonValue::Int(20_000)),
                (
                    "peer",
                    JsonValue::obj(vec![
                        ("uid", JsonValue::Null),
                        ("processes", JsonValue::Array(vec![])),
                    ]),
                ),
                ("alias", JsonValue::str_val("alice")),
                ("zone_id", JsonValue::str_val("hosted_zone_1")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ]),
            record_hash: String::new(),
        };
        let r2 = WitnessRecord {
            seq: 2,
            prev_hash: String::new(),
            op_id: "op-ch".into(),
            principal: "carol".into(),
            kind: WitnessKind::OpIntent,
            payload: JsonValue::obj(vec![
                ("method", JsonValue::str_val("approval.challenge")),
                ("operation_id", JsonValue::str_val("op-2")),
                ("issued_at_ms", JsonValue::Int(30_000)),
                ("expires_at_ms", JsonValue::Int(90_000)),
            ]),
            record_hash: String::new(),
        };
        let r3 = WitnessRecord {
            seq: 3,
            prev_hash: String::new(),
            op_id: "op-bob".into(),
            principal: "bob".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_2")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(2)))),
                ("spawner", JsonValue::str_val("sess_1")),
                ("channel", JsonValue::str_val("agent")),
                ("expires_ms", JsonValue::Int(20_000)),
                (
                    "peer",
                    JsonValue::obj(vec![
                        ("uid", JsonValue::Null),
                        ("processes", JsonValue::Array(vec![])),
                    ]),
                ),
                ("alias", JsonValue::str_val("bob")),
                ("zone_id", JsonValue::str_val("hosted_zone_2")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ]),
            record_hash: String::new(),
        };
        let sessions = Sessions::from_records(&[r1, r2, r3])
            .expect("main clock-setback child session log must open");
        assert_eq!(
            sessions
                .caller(Some(&secret(1)), "alice", false, Peer::default(), 15_000)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );
        assert_eq!(
            sessions
                .caller(Some(&secret(2)), "bob", false, Peer::default(), 15_000)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );
        assert!(sessions.held_by("bob", false, 15_000).is_none());
    }

    #[test]
    fn fos_9is0m_1_replay_20000_sessions_and_20000_challenges_is_linear_in_steps() {
        const COUNT: u64 = 20_000;
        let mut sessions = Sessions::default();
        let mut seq = 0u64;
        for i in 0..COUNT {
            let t = 1_000 + i * 1_000;
            let principal = format!("agent-{}", i % 100);
            seq += 1;
            let srec = WitnessRecord {
                seq,
                prev_hash: String::new(),
                op_id: format!("op-s-{i}"),
                principal,
                kind: WitnessKind::SessionRegister,
                payload: JsonValue::obj(vec![
                    ("session_id", JsonValue::str_val(format!("sess_{i}"))),
                    ("secret_digest", JsonValue::str_val(format!("dig-{i}"))),
                    ("channel", JsonValue::str_val("agent")),
                    ("issued_at_ms", JsonValue::Int(t as i64)),
                    ("expires_ms", JsonValue::Int((t + 500) as i64)),
                ]),
                record_hash: String::new(),
            };
            sessions.apply(&srec).expect("apply session");

            seq += 1;
            let crec = WitnessRecord {
                seq,
                prev_hash: String::new(),
                op_id: format!("op-c-{i}"),
                principal: "alice".into(),
                kind: WitnessKind::OpIntent,
                payload: JsonValue::obj(vec![
                    ("method", JsonValue::str_val("approval.challenge")),
                    ("operation_id", JsonValue::str_val(format!("ch-{i}"))),
                    ("issued_at_ms", JsonValue::Int((t + 600) as i64)),
                    ("expires_at_ms", JsonValue::Int((t + 60_600) as i64)),
                ]),
                record_hash: String::new(),
            };
            sessions.apply(&crec).expect("apply challenge");
        }
        assert!(
            sessions
                .get("sess_0")
                .is_some_and(|s| s.expired_for_good && s.ended)
        );
        assert!(
            sessions
                .get("sess_19999")
                .is_some_and(|s| s.expired_for_good && !s.ended)
        );
        // 40,000 applies + 20,000 expiry pops + 19,900 superseding pops = 79,900 steps
        // (quadratic scan was ~8e8).
        assert!(
            sessions.replay_steps() <= 120_000,
            "replay step count must stay linear (got {})",
            sessions.replay_steps()
        );
    }

    /// Stranger audit Part 3 (Finding 6): wrong-type `spawner`, missing/invalid `channel`,
    /// wrong-type `secret_digest`, and backwards `rec.seq` must be refused with
    /// `ChainTampered`, never silently dropping `spawner` or accepting damaged session records.
    #[test]
    fn stranger_p3_damaged_spawner_channel_digest_and_backwards_seq_refused() {
        let mk_reg = |seq: u64, payload: JsonValue| WitnessRecord {
            seq,
            prev_hash: String::new(),
            op_id: format!("op-{seq}"),
            principal: "bob".into(),
            kind: WitnessKind::SessionRegister,
            payload,
            record_hash: String::new(),
        };

        // (a) Wrong-type `spawner` (Int instead of null/string) must be refused, not dropped to None.
        let bad_spawner = mk_reg(
            1,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("spawner", JsonValue::Int(123)),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::Int(NOW as i64)),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
        );
        assert!(
            matches!(
                Sessions::from_records(&[bad_spawner]),
                Err(PlaneError::ChainTampered(_))
            ),
            "non-string non-null `spawner` must fail closed instead of becoming a root session"
        );

        // (b) Missing or invalid `channel` must be refused, not silently defaulted to agent.
        for bad_chan in [
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("issued_at_ms", JsonValue::Int(NOW as i64)),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(1)))),
                ("channel", JsonValue::str_val("bogus")),
                ("issued_at_ms", JsonValue::Int(NOW as i64)),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
        ] {
            let rec = mk_reg(1, bad_chan);
            assert!(
                matches!(
                    Sessions::from_records(&[rec]),
                    Err(PlaneError::ChainTampered(_))
                ),
                "missing or unknown `channel` must fail closed"
            );
        }

        // (c) Non-string `secret_digest` must be refused, not silently ignored.
        let bad_digest = mk_reg(
            1,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_1")),
                ("secret_digest", JsonValue::Int(999)),
                ("channel", JsonValue::str_val("agent")),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
        );
        assert!(
            matches!(
                Sessions::from_records(&[bad_digest]),
                Err(PlaneError::ChainTampered(_))
            ),
            "non-string `secret_digest` must fail closed"
        );

        // (d) Backwards `rec.seq` must be refused instead of rewinding `applied_seq`.
        let r5 = mk_reg(
            5,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_5")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(5)))),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::Int(NOW as i64)),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
        );
        let r2 = mk_reg(
            2,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_2")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(2)))),
                ("channel", JsonValue::str_val("agent")),
                ("issued_at_ms", JsonValue::Int(NOW as i64)),
                ("expires_ms", JsonValue::Int((NOW + LIFETIME_MS) as i64)),
            ]),
        );
        assert!(
            matches!(
                Sessions::from_records(&[r5, r2]),
                Err(PlaneError::ChainTampered(_))
            ),
            "backwards Witness seq must be refused"
        );
    }

    /// `fos-s37n`: catches a `session.renew` implementation that (1) allows renewal
    /// after expiry or revives an expired session when the clock is set back after a
    /// later log record proved time passed, (2) renews a child past its ancestor or
    /// omits `limited_by_ancestor` / writes a no-op record when advancing by less than
    /// `RENEW_MIN_ADVANCE_MS`, (3) fails to let a child renew after its parent renews
    /// first, (4) accepts an operator session or another principal's session, or (5)
    /// fails to return `ChainTampered` on replay of a forged `session.renew` record
    /// (unknown, ended, expired, backdated after proven expiry, operator, wrong
    /// principal, before start, shortened end, end past `issued_at_ms + LIFETIME_MS`,
    /// end past an ancestor's end, or missing required fields).
    #[test]
    fn fos_s37n_session_renew_rules_and_forged_log_refusals() {
        let mk_renew = |seq: u64, principal: &str, payload: JsonValue| WitnessRecord {
            seq,
            prev_hash: String::new(),
            op_id: format!("op-ren-{seq}"),
            principal: principal.to_owned(),
            kind: WitnessKind::SessionEvent,
            payload,
            record_hash: String::new(),
        };

        let mut log = Log::default();
        let parent_id = log.introduce_at("ann", 1, None, AGENT, NOW).unwrap();
        let child_start = NOW + 30 * 60_000;
        let child_id = log
            .introduce_at("bob", 2, Some(1), AGENT, child_start)
            .unwrap();
        let op_id = log
            .introduce_at("op", 3, None, (true, AGENT.1), NOW)
            .unwrap();

        let ann = log
            .sessions
            .caller(Some(&secret(1)), "ann", false, Peer::default(), NOW)
            .unwrap();
        let bob = log
            .sessions
            .caller(Some(&secret(2)), "bob", false, Peer::default(), child_start)
            .unwrap();
        let op = log
            .sessions
            .caller(Some(&secret(3)), "op", true, Peer::default(), NOW)
            .unwrap();

        // 1. Anti-spam threshold: < 1h advances nothing; == 1h writes a record.
        let early = log
            .sessions
            .plan_renew(&ann, NOW + RENEW_MIN_ADVANCE_MS - 1)
            .unwrap();
        assert!(!early.write_record);
        assert!(!early.limited_by_ancestor);
        assert_eq!(early.expires_ms, NOW + LIFETIME_MS);

        let exact = log
            .sessions
            .plan_renew(&ann, NOW + RENEW_MIN_ADVANCE_MS)
            .unwrap();
        assert!(exact.write_record);
        assert!(!exact.limited_by_ancestor);
        assert_eq!(exact.expires_ms, NOW + RENEW_MIN_ADVANCE_MS + LIFETIME_MS);

        // 2. Child cannot renew beyond unrenewed parent: limited warning, no write.
        let t_2h = NOW + 2 * RENEW_MIN_ADVANCE_MS;
        let clamped = log.sessions.plan_renew(&bob, t_2h).unwrap();
        assert!(!clamped.write_record);
        assert!(clamped.limited_by_ancestor);
        assert_eq!(clamped.expires_ms, NOW + LIFETIME_MS);

        // Replay also refuses a forged child renewal exceeding the parent's current end.
        let child_over_parent = mk_renew(
            log.seq + 1,
            "bob",
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(RENEW)),
                ("session_id", JsonValue::str_val(&child_id)),
                ("issued_at_ms", JsonValue::from(t_2h)),
                ("expires_ms", JsonValue::from(NOW + LIFETIME_MS + 1)),
            ]),
        );
        assert!(
            matches!(
                log.sessions.clone().apply(&child_over_parent),
                Err(PlaneError::ChainTampered(_))
            ),
            "forged child renewal past ancestor expiry must fail closed"
        );

        // 3. Parent renews first, then child can renew (both partially clamped and unclamped).
        let parent_plan = log.sessions.plan_renew(&ann, t_2h).unwrap();
        assert!(parent_plan.write_record && !parent_plan.limited_by_ancestor);
        assert_eq!(parent_plan.expires_ms, t_2h + LIFETIME_MS);
        log.add("ann", WitnessKind::SessionEvent, renew_record(&parent_plan));
        assert_eq!(
            log.sessions.get(&parent_id).unwrap().expires_ms,
            t_2h + LIFETIME_MS
        );

        let child_partial = log
            .sessions
            .plan_renew(&bob, NOW + 3 * RENEW_MIN_ADVANCE_MS)
            .unwrap();
        assert!(child_partial.write_record && child_partial.limited_by_ancestor);
        assert_eq!(child_partial.expires_ms, t_2h + LIFETIME_MS);

        let child_plan = log.sessions.plan_renew(&bob, t_2h).unwrap();
        assert!(child_plan.write_record && !child_plan.limited_by_ancestor);
        assert_eq!(child_plan.expires_ms, t_2h + LIFETIME_MS);
        log.add("bob", WitnessKind::SessionEvent, renew_record(&child_plan));
        assert_eq!(Sessions::from_records(&log.records).unwrap(), log.sessions);

        // 4. Operator, missing session, and wrong principal refusals.
        assert_eq!(
            log.sessions.plan_renew(&op, t_2h).unwrap_err().code,
            "WRONG_CHANNEL"
        );
        let no_sess = Caller {
            operator: false,
            session: None,
            ..Caller::local("ann")
        };
        assert_eq!(
            log.sessions.plan_renew(&no_sess, t_2h).unwrap_err().code,
            "SESSION_REQUIRED"
        );
        let wrong_principal = Caller {
            principal: "eve".into(),
            spawners: vec![],
            operator: false,
            peer: Peer::default(),
            session: Some(parent_id.clone()),
            read_only: false,
            introduces: None,
        };
        assert_eq!(
            log.sessions
                .plan_renew(&wrong_principal, t_2h)
                .unwrap_err()
                .code,
            "SESSION_MISMATCH"
        );

        // 5. Forged `session.renew` records fail closed with `ChainTampered` on replay.
        let next_seq = log.seq + 1;
        let t_4h = NOW + 4 * RENEW_MIN_ADVANCE_MS;
        let old_end = t_2h + LIFETIME_MS;
        let forged_cases = [
            (
                "past_max_lifetime",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS + 1)),
                ]),
            ),
            (
                "shortens_expiry",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(old_end - 1)),
                ]),
            ),
            (
                "repeated_zero_advance",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_2h)),
                    ("expires_ms", JsonValue::from(old_end)),
                ]),
            ),
            (
                "zero_advance_later_ts",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(old_end)),
                ]),
            ),
            (
                "sub_hour_advance",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    (
                        "expires_ms",
                        JsonValue::from(old_end + RENEW_MIN_ADVANCE_MS - 1),
                    ),
                ]),
            ),
            (
                "unknown_session",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val("sess_999")),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
                ]),
            ),
            (
                "operator_session",
                "op",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&op_id)),
                    ("issued_at_ms", JsonValue::from(NOW + 60_000)),
                    ("expires_ms", JsonValue::from(NOW + LIFETIME_MS)),
                ]),
            ),
            (
                "wrong_principal",
                "eve",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
                ]),
            ),
            (
                "issued_before_start",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(NOW - 1)),
                    ("expires_ms", JsonValue::from(old_end)),
                ]),
            ),
            (
                "issued_at_expiry",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(old_end)),
                    ("expires_ms", JsonValue::from(old_end + LIFETIME_MS)),
                ]),
            ),
            (
                "missing_expires_ms",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                ]),
            ),
            (
                "missing_issued_at_ms",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&parent_id)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
                ]),
            ),
            (
                "missing_session_id",
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
                ]),
            ),
        ];
        for (label, principal, payload) in forged_cases {
            let bad = mk_renew(next_seq, principal, payload);
            assert!(
                matches!(
                    log.sessions.clone().apply(&bad),
                    Err(PlaneError::ChainTampered(_))
                ),
                "forged `{label}` must return ChainTampered"
            );
        }
        // Positive boundary control: exact 1-hour advance replays cleanly.
        let exact_hour_advance = mk_renew(
            next_seq,
            "ann",
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(RENEW)),
                ("session_id", JsonValue::str_val(&parent_id)),
                ("issued_at_ms", JsonValue::from(t_4h)),
                (
                    "expires_ms",
                    JsonValue::from(old_end + RENEW_MIN_ADVANCE_MS),
                ),
            ]),
        );
        let mut after_exact_hour = log.sessions.clone();
        after_exact_hour
            .apply(&exact_hour_advance)
            .expect("exact 1h advance must replay cleanly");
        assert_eq!(
            after_exact_hour.get(&parent_id).unwrap().expires_ms,
            old_end + RENEW_MIN_ADVANCE_MS
        );

        // Ended parent (and its child) reject replay of `session.renew`.
        let mut ended_sessions = log.sessions.clone();
        let end_rec = WitnessRecord {
            seq: log.seq + 1,
            prev_hash: String::new(),
            op_id: "op-end-ann".into(),
            principal: "ann".into(),
            kind: WitnessKind::SessionEvent,
            payload: JsonValue::obj(vec![
                ("event", JsonValue::str_val(END)),
                ("session_id", JsonValue::str_val(&parent_id)),
            ]),
            record_hash: String::new(),
        };
        ended_sessions.apply(&end_rec).unwrap();
        assert_eq!(
            ended_sessions.plan_renew(&ann, t_4h).unwrap_err().code,
            "SESSION_ENDED"
        );
        assert_eq!(
            ended_sessions.plan_renew(&bob, t_4h).unwrap_err().code,
            "SESSION_ENDED"
        );
        // Even with the clock set before start, an ended session stays `SESSION_ENDED`
        // for both `caller` and `caller_for_end`.
        assert_eq!(
            ended_sessions
                .caller(Some(&secret(1)), "ann", false, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_ENDED"
        );
        assert_eq!(
            ended_sessions
                .caller_for_end(Some(&secret(1)), "ann", false, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_ENDED"
        );
        for (who, sid) in [("ann", &parent_id), ("bob", &child_id)] {
            let bad = mk_renew(
                log.seq + 2,
                who,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(sid)),
                    ("issued_at_ms", JsonValue::from(t_4h)),
                    ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
                ]),
            );
            assert!(
                matches!(
                    ended_sessions.clone().apply(&bad),
                    Err(PlaneError::ChainTampered(_))
                ),
                "renewal of ended lineage `{who}` must fail closed"
            );
        }

        // 6. Expiry + clock set back: once a later record proves time reached `old_end`,
        //    both `plan_renew` and a backdated `session.renew` record stay refused.
        log.introduce_at("eve", 4, None, AGENT, old_end).unwrap();
        assert_eq!(
            log.sessions.plan_renew(&ann, t_4h).unwrap_err().code,
            "SESSION_EXPIRED"
        );
        assert_eq!(
            log.sessions.plan_renew(&bob, t_4h).unwrap_err().code,
            "SESSION_EXPIRED"
        );
        let backdated = mk_renew(
            log.seq + 1,
            "ann",
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(RENEW)),
                ("session_id", JsonValue::str_val(&parent_id)),
                ("issued_at_ms", JsonValue::from(t_4h)),
                ("expires_ms", JsonValue::from(t_4h + LIFETIME_MS)),
            ]),
        );
        assert!(
            matches!(
                log.sessions.clone().apply(&backdated),
                Err(PlaneError::ChainTampered(_))
            ),
            "backdated renewal after proven expiry must fail closed"
        );

        // 7. A valid `session.renew` itself proves its `issued_at_ms` and retires other
        //    already-expired sessions for good even if the clock is rolled back later.
        let mut clock_log = Log::default();
        clock_log.introduce_at("dan", 10, None, AGENT, NOW).unwrap();
        let hal_start = NOW + 12 * RENEW_MIN_ADVANCE_MS;
        clock_log
            .introduce_at("hal", 11, None, AGENT, hal_start)
            .unwrap();
        let dan = clock_log
            .sessions
            .caller(Some(&secret(10)), "dan", false, Peer::default(), NOW)
            .unwrap();
        let hal = clock_log
            .sessions
            .caller(Some(&secret(11)), "hal", false, Peer::default(), hal_start)
            .unwrap();
        let hal_renew = clock_log
            .sessions
            .plan_renew(&hal, NOW + LIFETIME_MS)
            .unwrap();
        assert!(hal_renew.write_record);
        clock_log.add("hal", WitnessKind::SessionEvent, renew_record(&hal_renew));
        assert_eq!(
            clock_log
                .sessions
                .plan_renew(&dan, NOW + 2 * RENEW_MIN_ADVANCE_MS)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );

        // 8. Updating `unexpired_by_end` on renewal: once a later record proves time
        //    reached the session's original 24h expiry, a renewed session must NOT be
        //    marked `expired_for_good` and must keep its name slot (catches deleting
        //    `unexpired_by_end.remove(&(old_expires_ms, id))`).
        let mut slot_log = Log::default();
        let slot_ann_id = slot_log.introduce_at("ann", 20, None, AGENT, NOW).unwrap();
        let slot_ann = slot_log
            .sessions
            .caller(Some(&secret(20)), "ann", false, Peer::default(), NOW)
            .unwrap();
        let slot_plan = slot_log.sessions.plan_renew(&slot_ann, t_2h).unwrap();
        assert!(slot_plan.write_record);
        slot_log.add("ann", WitnessKind::SessionEvent, renew_record(&slot_plan));
        // Prove time reached `NOW + LIFETIME_MS` (the old expiry, still < `t_2h + LIFETIME_MS`).
        slot_log
            .introduce_at("eve", 21, None, AGENT, NOW + LIFETIME_MS)
            .unwrap();
        let replayed_slot = Sessions::from_records(&slot_log.records).unwrap();
        for view in [&slot_log.sessions, &replayed_slot] {
            assert!(
                !view.get(&slot_ann_id).unwrap().expired_for_good,
                "renewed session must not expire on its superseded original end"
            );
            assert!(
                view.caller(
                    Some(&secret(20)),
                    "ann",
                    false,
                    Peer::default(),
                    NOW + LIFETIME_MS
                )
                .is_ok()
            );
            assert_eq!(
                view.held_by("ann", false, NOW + LIFETIME_MS)
                    .map(|(id, _)| id),
                Some(slot_ann_id.as_str())
            );
        }

        // 9. Monotonic proven-time floor & post-renewal time floor:
        //    (a) When the clock stands before the latest time proven in the log, live
        //        `plan_renew` returns `write_record: false`, `clock_behind_log: true` with
        //        the end unchanged, and a forged backdated renewal record fails replay.
        //    (b) Once renewed at time `T`, the session (and its children) are refused
        //        before `T`, matching a fresh session before its registration.
        let mut mono_log = Log::default();
        let mono_ann_id = mono_log.introduce_at("ann", 30, None, AGENT, NOW).unwrap();
        mono_log
            .introduce_at("bob", 31, Some(30), AGENT, NOW + 30 * 60_000)
            .unwrap();
        let t_high = NOW + 23 * RENEW_MIN_ADVANCE_MS;
        let t_back = NOW + 5 * RENEW_MIN_ADVANCE_MS;
        mono_log
            .introduce_at("eve", 32, None, AGENT, t_high)
            .unwrap();

        let mono_ann = mono_log
            .sessions
            .caller(Some(&secret(30)), "ann", false, Peer::default(), t_back)
            .unwrap();
        let behind = mono_log.sessions.plan_renew(&mono_ann, t_back).unwrap();
        assert!(!behind.write_record);
        assert!(behind.clock_behind_log);
        assert!(!behind.limited_by_ancestor);
        assert_eq!(behind.expires_ms, NOW + LIFETIME_MS);

        let forged_predates = mk_renew(
            mono_log.seq + 1,
            "ann",
            JsonValue::obj(vec![
                ("event", JsonValue::str_val(RENEW)),
                ("session_id", JsonValue::str_val(&mono_ann_id)),
                ("issued_at_ms", JsonValue::from(t_back)),
                ("expires_ms", JsonValue::from(t_back + LIFETIME_MS)),
            ]),
        );
        assert!(
            matches!(
                mono_log.sessions.clone().apply(&forged_predates),
                Err(PlaneError::ChainTampered(_))
            ),
            "renewal predating latest proven log time must fail closed on replay"
        );

        // Once the clock catches up to `t_high`, renewal succeeds and advances the floor to `t_high`.
        let caught_up = mono_log.sessions.plan_renew(&mono_ann, t_high).unwrap();
        assert!(caught_up.write_record);
        assert!(!caught_up.clock_behind_log);
        assert_eq!(caught_up.expires_ms, t_high + LIFETIME_MS);
        mono_log.add("ann", WitnessKind::SessionEvent, renew_record(&caught_up));

        let replayed_mono = Sessions::from_records(&mono_log.records).unwrap();
        for view in [&mono_log.sessions, &replayed_mono] {
            assert_eq!(
                view.get(&mono_ann_id).unwrap().last_renewed_ms,
                Some(t_high)
            );
            assert_eq!(
                view.caller(Some(&secret(30)), "ann", false, Peer::default(), t_high - 1)
                    .unwrap_err()
                    .code,
                "SESSION_CLOCK_BEHIND"
            );
            assert_eq!(
                view.caller(Some(&secret(31)), "bob", false, Peer::default(), t_high - 1)
                    .unwrap_err()
                    .code,
                "SESSION_CLOCK_BEHIND"
            );
            assert_eq!(
                view.plan_renew(&mono_ann, t_high - 1).unwrap_err().code,
                "SESSION_CLOCK_BEHIND"
            );
            let (end_caller, clock_behind) = view
                .caller_for_end(Some(&secret(30)), "ann", false, Peer::default(), t_high - 1)
                .expect("owner may authenticate session.end while clock is behind");
            assert!(clock_behind);
            assert_eq!(end_caller.session.as_deref(), Some(mono_ann_id.as_str()));
            assert!(
                view.caller(Some(&secret(30)), "ann", false, Peer::default(), t_high)
                    .is_ok()
            );
            assert!(
                view.caller(Some(&secret(31)), "bob", false, Peer::default(), t_high)
                    .is_ok()
            );
        }

        // 10. `approval.challenge` (`issued_at_ms`) and `approval.vote` (`cast_at_ms`)
        //     also advance `max_proven_ms`, blocking backdated renewals both live and on replay.
        for (kind, method_name, time_key) in [
            (WitnessKind::OpIntent, "approval.challenge", "issued_at_ms"),
            (WitnessKind::OpCommit, "approval.vote", "cast_at_ms"),
        ] {
            let mut ap_log = Log::default();
            let ap_ann_id = ap_log.introduce_at("ann", 35, None, AGENT, NOW).unwrap();
            let ap_ann = ap_log
                .sessions
                .caller(Some(&secret(35)), "ann", false, Peer::default(), NOW)
                .unwrap();
            ap_log.add(
                "eve",
                kind,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val(method_name)),
                    (time_key, JsonValue::from(t_high)),
                ]),
            );
            let behind = ap_log.sessions.plan_renew(&ap_ann, t_back).unwrap();
            assert!(!behind.write_record, "{method_name}");
            assert!(behind.clock_behind_log, "{method_name}");
            assert_eq!(behind.expires_ms, NOW + LIFETIME_MS, "{method_name}");
            let forged = mk_renew(
                ap_log.seq + 1,
                "ann",
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val(RENEW)),
                    ("session_id", JsonValue::str_val(&ap_ann_id)),
                    ("issued_at_ms", JsonValue::from(t_back)),
                    ("expires_ms", JsonValue::from(t_back + LIFETIME_MS)),
                ]),
            );
            assert!(
                matches!(
                    ap_log.sessions.clone().apply(&forged),
                    Err(PlaneError::ChainTampered(_))
                ),
                "renewal predating `{method_name}` proven time must fail closed"
            );
        }

        // 11. Legacy session registered without `issued_at_ms` (`issued_ms: None`) can be
        //     renewed cleanly; after renewal, `last_renewed_ms` becomes its time floor.
        let legacy_reg = WitnessRecord {
            seq: 1,
            prev_hash: String::new(),
            op_id: "op-legacy-reg".into(),
            principal: "legacy".into(),
            kind: WitnessKind::SessionRegister,
            payload: JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess_legacy")),
                ("secret_digest", JsonValue::str_val(digest_of(&secret(39)))),
                ("channel", JsonValue::str_val("agent")),
                ("expires_ms", JsonValue::from(NOW + LIFETIME_MS)),
            ]),
            record_hash: String::new(),
        };
        let mut legacy_sessions = Sessions::default();
        legacy_sessions.apply(&legacy_reg).unwrap();
        assert_eq!(legacy_sessions.get("sess_legacy").unwrap().issued_ms, None);
        let legacy_caller = legacy_sessions
            .caller(Some(&secret(39)), "legacy", false, Peer::default(), t_2h)
            .unwrap();
        let legacy_plan = legacy_sessions.plan_renew(&legacy_caller, t_2h).unwrap();
        assert!(legacy_plan.write_record);
        assert_eq!(legacy_plan.expires_ms, t_2h + LIFETIME_MS);
        let legacy_renew_rec = mk_renew(2, "legacy", renew_record(&legacy_plan));
        legacy_sessions.apply(&legacy_renew_rec).unwrap();
        let legacy_replayed = Sessions::from_records(&[legacy_reg, legacy_renew_rec]).unwrap();
        for view in [&legacy_sessions, &legacy_replayed] {
            assert_eq!(view.get("sess_legacy").unwrap().last_renewed_ms, Some(t_2h));
            assert_eq!(
                view.caller(
                    Some(&secret(39)),
                    "legacy",
                    false,
                    Peer::default(),
                    t_2h - 1
                )
                .unwrap_err()
                .code,
                "SESSION_CLOCK_BEHIND"
            );
            assert!(
                view.caller(Some(&secret(39)), "legacy", false, Peer::default(), t_2h)
                    .is_ok()
            );
        }
    }

    /// `fos-9is0m.1`: catches `held_by` asking `alive` so that stepping the clock back
    /// before a session's registration or renewal time lets another caller hijack its name
    /// (ending the session) or hides it from `session.end`, for root, child, and operator
    /// sessions, while `alive` refuses use with `SESSION_CLOCK_BEHIND` and `caller_for_end`
    /// still authenticates the owner.
    #[test]
    fn fos_9is0m_1_held_by_keeps_name_before_start_for_self_and_child() {
        let mut log = Log::default();
        let ann_id = log.introduce_at("ann", 1, None, AGENT, NOW).unwrap();
        let child_start = NOW + 30 * 60_000;
        let bob_id = log
            .introduce_at("bob", 2, Some(1), AGENT, child_start)
            .unwrap();

        // 1. Before ann began (`NOW - 1`): ann and child bob keep their names (strangers
        //    get `SESSION_NAME_TAKEN`), owners get `SESSION_CLOCK_BEHIND` on normal calls
        //    and same-secret `session.register`, and `caller_for_end` succeeds.
        assert_eq!(
            log.sessions
                .held_by("ann", false, NOW - 1)
                .map(|(id, _)| id),
            Some(ann_id.as_str())
        );
        assert_eq!(
            log.sessions
                .held_by("bob", false, NOW - 1)
                .map(|(id, _)| id),
            Some(bob_id.as_str())
        );
        assert_eq!(
            log.introduce_at("ann", 40, None, AGENT, NOW - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            log.introduce_at("bob", 41, None, AGENT, NOW - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            log.introduce_at("ann", 1, None, AGENT, NOW - 1),
            Err("SESSION_CLOCK_BEHIND")
        );
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, NOW - 1),
            "SESSION_CLOCK_BEHIND"
        );
        assert_eq!(
            log.refused(Some(&secret(2)), "bob", false, NOW - 1),
            "SESSION_CLOCK_BEHIND"
        );

        // 1b. Same rule on the operator channel (`operator = true`): short operator lifetime
        //     stays held when clock steps back before start, blocks strangers, refuses owner
        //     with `SESSION_CLOCK_BEHIND`, allows `caller_for_end`, and releases on expiry/end.
        let mut op_log = Log::default();
        let op_id = op_log
            .introduce_at("op", 3, None, (true, &[]), NOW)
            .unwrap();
        assert_eq!(
            op_log
                .sessions
                .held_by("op", true, NOW - 1)
                .map(|(id, _)| id),
            Some(op_id.as_str())
        );
        assert_eq!(
            op_log.introduce_at("op", 45, None, (true, &[]), NOW - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            op_log.introduce_at("op", 3, None, (true, &[]), NOW - 1),
            Err("SESSION_CLOCK_BEHIND")
        );
        assert_eq!(
            op_log.refused(Some(&secret(3)), "op", true, NOW - 1),
            "SESSION_CLOCK_BEHIND"
        );
        let (_, op_behind) = op_log
            .sessions
            .caller_for_end(Some(&secret(3)), "op", true, Peer::default(), NOW - 1)
            .expect("operator owner may authenticate own session.end while clock is behind");
        assert!(op_behind);
        assert!(
            op_log
                .sessions
                .held_by("op", true, NOW + OPERATOR_LIFETIME_MS)
                .is_none()
        );
        op_log.end(&op_id);
        assert!(op_log.sessions.held_by("op", true, NOW - 1).is_none());
        assert_eq!(
            op_log
                .sessions
                .caller_for_end(Some(&secret(3)), "op", true, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_ENDED"
        );

        // 2. Between ann's start and child bob's start (`child_start - 1`): bob's name is
        //    still held, while bob gets `SESSION_CLOCK_BEHIND` and ann works.
        assert_eq!(
            log.sessions
                .held_by("bob", false, child_start - 1)
                .map(|(id, _)| id),
            Some(bob_id.as_str())
        );
        assert_eq!(
            log.introduce_at("bob", 42, None, AGENT, child_start - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            log.introduce_at("bob", 2, None, AGENT, child_start - 1),
            Err("SESSION_CLOCK_BEHIND")
        );
        assert_eq!(
            log.refused(Some(&secret(2)), "bob", false, child_start - 1),
            "SESSION_CLOCK_BEHIND"
        );
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, child_start - 1),
            "ok"
        );

        // 3. After ann renews at `t_2h`, stepping back to `t_2h - 1` keeps both names held
        //    while `alive` refuses using ann (and child bob) with `SESSION_CLOCK_BEHIND`.
        let t_2h = NOW + 2 * RENEW_MIN_ADVANCE_MS;
        let ann_caller = log
            .sessions
            .caller(Some(&secret(1)), "ann", false, Peer::default(), t_2h)
            .unwrap();
        let ren_plan = log.sessions.plan_renew(&ann_caller, t_2h).unwrap();
        assert!(ren_plan.write_record);
        log.add("ann", WitnessKind::SessionEvent, renew_record(&ren_plan));

        assert_eq!(
            log.sessions
                .held_by("ann", false, t_2h - 1)
                .map(|(id, _)| id),
            Some(ann_id.as_str())
        );
        assert_eq!(
            log.sessions
                .held_by("bob", false, t_2h - 1)
                .map(|(id, _)| id),
            Some(bob_id.as_str())
        );
        assert_eq!(
            log.introduce_at("ann", 43, None, AGENT, t_2h - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            log.introduce_at("bob", 44, None, AGENT, t_2h - 1),
            Err("SESSION_NAME_TAKEN")
        );
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, t_2h - 1),
            "SESSION_CLOCK_BEHIND"
        );
        assert_eq!(
            log.refused(Some(&secret(2)), "bob", false, t_2h - 1),
            "SESSION_CLOCK_BEHIND"
        );

        // 4. Negative controls: once end is reached, ended, or proven expired, `held_by`
        //    releases the name for self and child, and `caller_for_end` refuses.
        assert!(
            log.sessions
                .held_by("bob", false, NOW + LIFETIME_MS)
                .is_none()
        );
        assert!(
            log.sessions
                .held_by("ann", false, t_2h + LIFETIME_MS)
                .is_none()
        );

        log.end(&ann_id);
        assert!(log.sessions.held_by("ann", false, NOW - 1).is_none());
        assert!(log.sessions.held_by("bob", false, NOW - 1).is_none());
        assert_eq!(
            log.sessions
                .caller_for_end(Some(&secret(1)), "ann", false, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_ENDED"
        );

        let mut exp_log = Log::default();
        exp_log.introduce_at("ann", 50, None, AGENT, NOW).unwrap();
        exp_log
            .introduce_at("bob", 51, Some(50), AGENT, child_start)
            .unwrap();
        exp_log
            .introduce_at("eve", 52, None, AGENT, NOW + LIFETIME_MS)
            .unwrap();
        assert!(exp_log.sessions.held_by("ann", false, NOW - 1).is_none());
        assert!(exp_log.sessions.held_by("bob", false, NOW - 1).is_none());
        assert_eq!(
            exp_log
                .sessions
                .caller_for_end(Some(&secret(50)), "ann", false, Peer::default(), NOW - 1)
                .unwrap_err()
                .code,
            "SESSION_EXPIRED"
        );
    }
}
