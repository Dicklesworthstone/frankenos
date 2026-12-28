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
/// A person approves something and is done. Nobody has to end a session that was
/// left over.
pub const OPERATOR_LIFETIME_MS: u64 = 10 * 60_000;
/// The longest time for which a request for approval stays open.
pub(crate) const MAX_APPROVAL_TTL_MS: u64 = 86_400_000;
/// How long the plane waits for the system to say what started a process.
const SYSTEM_LIMIT: Duration = Duration::from_secs(10);

/// What a record of `SessionEvent` says when a session ends.
const END: &str = "session.end";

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
    begins_with(SECRET, secret)
}

fn begins_with(kind: &str, secret: &str) -> bool {
    let digits = secret.strip_prefix(kind).unwrap_or("");
    let hex = |b: u8| b.is_ascii_digit() || (b'a'..=b'f').contains(&b);
    digits.len() == SECRET_DIGITS && digits.bytes().all(hex)
}

/// Whether a secret of a session or the token of a service is somewhere in these bytes. Their
/// form is enough, so an earlier one is found too, and one of another profile.
pub(crate) fn shows_secret(bytes: &[u8]) -> bool {
    [SECRET, SERVICE].iter().any(|kind| {
        let mut parts = bytes.windows(kind.len() + SECRET_DIGITS);
        parts.any(|part| std::str::from_utf8(part).is_ok_and(|text| begins_with(kind, text)))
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
    pub issued_ms: Option<u64>,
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
                    if let Some(parent) = spawner.as_deref()
                        && !self.by_id.contains_key(parent)
                    {
                        return Err(PlaneError::ChainTampered(format!(
                            "unknown or cyclic spawner `{parent}` for session `{id}` at seq {}",
                            rec.seq
                        )));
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
                        issued_ms,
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
        } else if let Some(proven_ms) = proven_time_ms(rec) {
            self.expire_through(proven_ms);
        }
        if rec.kind == WitnessKind::SessionEvent
            && text("event") == Some(END)
            && let Some(id) = text("session_id")
            && let Some(session) = self.by_id.get_mut(id)
            && !session.ended
        {
            session.ended = true;
            let (p, op) = (session.principal.clone(), session.operator);
            self.remove_unended_index(&p, op, id);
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
    /// set back to before it was issued.
    pub(crate) fn alive(&self, id: &str, now_ms: u64) -> Result<(), WorkflowError> {
        if self.line(id).any(|session| session.ended) {
            return Err(refuse(
                "SESSION_ENDED",
                "this session has ended. Introduce a new secret with `session.register`",
            ));
        }
        if self.line(id).any(|session| {
            session.expired_for_good
                || session.issued_ms.is_some_and(|start| now_ms < start)
                || session.expires_ms <= now_ms
        }) {
            return Err(refuse(
                "SESSION_EXPIRED",
                "this session has expired. Introduce a new secret with `session.register`",
            ));
        }
        Ok(())
    }

    pub fn get(&self, id: &str) -> Option<&Session> {
        self.by_id.get(id)
    }

    /// The session on this channel that has the name and can still be used.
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
            self.alive(id, now_ms).ok()?;
            Some((id.as_str(), session))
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
        self.alive(id, now_ms)?;
        let mut line = self.line(id);
        let own = line.next().filter(|own| own.principal == principal);
        let Some(own) = own.filter(|own| own.operator == operator) else {
            return Err(refuse(
                "SESSION_MISMATCH",
                "this session belongs to another principal or to another socket",
            ));
        };
        Ok(Caller {
            principal: own.principal.clone(),
            spawners: line.map(|session| session.principal.clone()).collect(),
            operator,
            peer,
            session: Some(id.clone()),
            introduces: None,
        })
    }

    /// The new session that a request introduces, or the one that an earlier try
    /// of the same client got. Its reply can have been lost.
    pub(crate) fn introduced<'a>(
        &'a self,
        caller: &'a Caller,
        now_ms: u64,
    ) -> Result<Introduced<'a>, WorkflowError> {
        let Some((digest, spawner)) = &caller.introduces else {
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
    vec![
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
    ]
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
            let mut frame = vec![("session", JsonValue::str_val(secret(own)))];
            frame.extend(spawner.map(|n| ("spawner", JsonValue::str_val(secret(n)))));
            let caller = newcomer(&JsonValue::obj(frame), principal, operator, Peer::default());
            let caller = caller.map_err(|e| e.code)?;
            let new = self.sessions.introduced(&caller, at).map_err(|e| e.code)?;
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
        for text in ["", SECRET, &around[..60], &around.replace('a', "A")] {
            assert!(!shows_secret(text.as_bytes()), "{text}");
        }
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

        // Before its own creation time, a session must not count.
        assert_eq!(
            log.refused(Some(&secret(1)), "ann", false, NOW - 1),
            "SESSION_EXPIRED"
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
            "SESSION_EXPIRED"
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
            "SESSION_EXPIRED"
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
}
