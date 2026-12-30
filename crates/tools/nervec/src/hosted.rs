//! Hosted `fos.lease@1` sample service and 3-surface transport (`ipc`, `mcp`, `cli`)
//! over real Unix-domain sockets (`fos-jdt`, Appendix D.1–D.4, D.10, FOS-INV-21).
//!
//! Every observation is typed `Hosted` and never claims native kernel enforcement.

use crate::codegen::duration_ms;
use crate::contract_kit::{class_exit, reply_exit};
use crate::json::{JsonValue, decode_strict_u64, parse_json};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

fn jobj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in pairs {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

#[derive(Clone, Debug)]
struct LeaseRecord {
    id: String,
    target: String,
    path: String,
    holder: String,
    token: u64,
    expires: String,
    reason: String,
    fenced: bool,
    handoff: String,
}

#[derive(Clone, Debug)]
struct IdemEntry {
    request_hash: String,
    response: JsonValue,
    lease_snapshot: Option<LeaseRecord>,
    key_expires_ms: Option<u64>,
    consumed_approval_id: Option<String>,
    effect_dispatch_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ApprovalState {
    Pending,
    Approved,
    Denied,
    Consumed,
    Expired,
}

impl ApprovalState {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "Pending",
            Self::Approved => "Approved",
            Self::Denied => "Denied",
            Self::Consumed => "Consumed",
            Self::Expired => "Expired",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s {
            "Pending" => Some(Self::Pending),
            "Approved" => Some(Self::Approved),
            "Denied" => Some(Self::Denied),
            "Consumed" => Some(Self::Consumed),
            "Expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
struct ApprovalRecord {
    challenge_id: String,
    principal: String,
    session: String,
    epoch: u64,
    interface_major: String,
    method: String,
    mode: String,
    idempotency_key: String,
    request_hash: String,
    created_ms: u64,
    expires_ms: u64,
    state: ApprovalState,
    approver: Option<String>,
    approval_token: Option<String>,
    consumed_by_key: Option<String>,
}

// Scoped per principal, session, authenticated epoch, interface major,
// method, mode and saved key. Dry runs never read or populate this table.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
struct OperationKey {
    principal: String,
    session: String,
    epoch: u64,
    interface_major: String,
    method: String,
    mode: String,
    key: String,
}

const DEFAULT_SESSION: &str = "ses_g1_01";
const DEFAULT_EPOCH: u64 = 1;
/// The one interface that this sample serves.
pub(crate) const INTERFACE_MAJOR: &str = "fos.lease@1";
const DEFAULT_CHALLENGE_TTL_MS: u64 = 60_000;

/// Constant-time byte equality for MACs, approval tokens, and shared secrets.
/// Checks length first, then accumulates XOR differences across the entire slice
/// without short-circuiting so response timing does not depend on byte position.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= std::hint::black_box(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

/// Compute the authenticated session MAC bound to `(principal, session, epoch)`.
/// Never include `secret` or the returned MAC in diagnostics or envelopes.
pub fn sign_session_mac(secret: &str, principal: &str, session: &str, epoch: u64) -> String {
    sha256_hex(format!("fos.session.v1\n{secret}\n{principal}\n{session}\n{epoch}").as_bytes())
}

#[derive(Clone)]
struct LeaseState {
    embedding: &'static str,
    session: String,
    valid_sessions: BTreeSet<String>,
    epoch: u64,
    session_secret: String,
    require_session_auth: bool,
    require_r2_approval: bool,
    now_ms: u64,
    deadlines: BTreeSet<(u64, String)>,
    next_id: u64,
    next_token: u64,
    next_req: u64,
    next_challenge: u64,
    effect_dispatches: u64,
    acquire_dispatches: u64,
    revoke_dispatches: u64,
    status_lookups: u64,
    total_requests: u64,
    store_path: Option<PathBuf>,
    counter_path: Option<PathBuf>,
    persist_seq: u64,
    leases: BTreeMap<String, LeaseRecord>,
    by_path: BTreeMap<String, String>,
    idempotency: BTreeMap<OperationKey, IdemEntry>,
    approvals: BTreeMap<String, ApprovalRecord>,
}

const DAY_MS: u64 = 86_400_000;
const END_MS: u64 = 253_402_300_800_000; // 10000-01-01 UTC, exclusive

fn month_lengths(year: u64) -> [u64; 12] {
    let leap = year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400));
    [
        31,
        28 + u64::from(leap),
        31,
        30,
        31,
        30,
        31,
        31,
        30,
        31,
        30,
        31,
    ]
}

// The Gregorian calendar repeats after 400 years (146097 days).
fn lease_timestamp(ms: u64) -> String {
    let days = ms / DAY_MS;
    let mut year = 1970 + 400 * (days / 146_097);
    let mut day = days % 146_097;
    loop {
        let length = month_lengths(year).iter().sum::<u64>();
        if day < length {
            break;
        }
        day -= length;
        year += 1;
    }
    let mut month = 1;
    for length in month_lengths(year) {
        if day < length {
            break;
        }
        day -= length;
        month += 1;
    }
    let s = ms / 1000;
    format!(
        "{year:04}-{month:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        day + 1,
        s / 3600 % 24,
        s / 60 % 60,
        s % 60,
        ms % 1000
    )
}

/// The sample emits UTC seconds or milliseconds, including in its read fixtures.
pub(crate) fn valid_lease_timestamp(s: &str) -> bool {
    if !s.is_ascii() || !matches!(s.len(), 20 | 24) || !s.ends_with('Z') {
        return false;
    }
    let digits = |v: &str| v.bytes().all(|b| b.is_ascii_digit());
    let num = |v: &str| {
        if digits(v) {
            v.parse::<u64>().unwrap_or(u64::MAX)
        } else {
            u64::MAX
        }
    };
    let year = num(&s[..4]);
    let month = num(&s[5..7]);
    s.as_bytes()[4] == b'-'
        && s.as_bytes()[7] == b'-'
        && s.as_bytes()[10] == b'T'
        && s.as_bytes()[13] == b':'
        && s.as_bytes()[16] == b':'
        && (1970..=9999).contains(&year)
        && (1..=12).contains(&month)
        && (1..=month_lengths(year)[month as usize - 1]).contains(&num(&s[8..10]))
        && num(&s[11..13]) < 24
        && num(&s[14..16]) < 60
        && num(&s[17..19]) < 60
        && (s.len() == 20 || (s.as_bytes()[19] == b'.' && digits(&s[20..23])))
}

impl LeaseRecord {
    fn fence(&mut self, next: &mut u64) {
        self.token = *next;
        *next += 1;
        self.fenced = true;
        self.handoff = "SyncPending".into();
    }
}

/// The sample has no resolver for dot segments, aliases or wildcard reservations.
pub(crate) fn valid_lease_path(path: &str) -> bool {
    !path.chars().any(char::is_control)
        && !path.contains(['*', '?', '[', ']'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

/// Auth/MAC-bound identifiers (`principal`, `session`, `idempotency_key`,
/// `approval_id`, `approval_token`) must be nonempty and free of control bytes
/// (especially `\n`, which separates fields in `fos.session.v1` / `fos.approval.v1`
/// MAC preimages).
fn valid_auth_token(value: &str) -> bool {
    !value.trim().is_empty() && !value.chars().any(char::is_control)
}

fn echo_request_id(req: &JsonValue, reply: &mut JsonValue) {
    if let Some(req_id) = req
        .get("request_id")
        .and_then(JsonValue::as_str)
        .filter(|s| valid_auth_token(s))
        && let JsonValue::Object(root) = reply
        && let Some(JsonValue::Object(meta)) = root.get_mut("meta")
    {
        meta.insert("request_id".to_string(), jstr(req_id));
    }
}

impl LeaseState {
    // Index only outstanding reservations. Exact names and proper ancestors
    // are point lookups. All descendants sort together under the slash prefix.
    fn overlapping_lease(&self, path: &str) -> Option<&LeaseRecord> {
        let id = self
            .by_path
            .get(path)
            .or_else(|| {
                path.match_indices('/')
                    .find_map(|(i, _)| self.by_path.get(&path[..i]))
            })
            .or_else(|| {
                let prefix = format!("{path}/");
                self.by_path
                    .range(prefix.clone()..)
                    .next()
                    .filter(|(name, _)| name.starts_with(&prefix))
                    .map(|(_, id)| id)
            })?;
        self.leases.get(id)
    }

    fn new() -> Self {
        Self::new_for("Hosted")
    }

    fn new_for(embedding: &'static str) -> Self {
        let mut valid_sessions = BTreeSet::new();
        valid_sessions.insert(DEFAULT_SESSION.to_string());
        Self {
            embedding,
            session: DEFAULT_SESSION.to_string(),
            valid_sessions,
            epoch: DEFAULT_EPOCH,
            session_secret: sha256_hex(format!("fos-g1-default-secret-{embedding}").as_bytes()),
            require_session_auth: false,
            require_r2_approval: false,
            now_ms: 0,
            deadlines: BTreeSet::new(),
            next_id: 1,
            // Start above 2^53 to exercise lossless wide-integer string transport (Appendix D).
            next_token: 9_007_199_254_740_993,
            next_req: 1,
            next_challenge: 1,
            effect_dispatches: 0,
            acquire_dispatches: 0,
            revoke_dispatches: 0,
            status_lookups: 0,
            total_requests: 0,
            store_path: None,
            counter_path: None,
            persist_seq: 0,
            leases: BTreeMap::new(),
            by_path: BTreeMap::new(),
            idempotency: BTreeMap::new(),
            approvals: BTreeMap::new(),
        }
    }

    fn sign_approval(&self, rec: &ApprovalRecord) -> String {
        sha256_hex(
            format!(
                "fos.approval.v1\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}",
                self.session_secret,
                rec.challenge_id,
                rec.principal,
                rec.session,
                rec.epoch,
                rec.method,
                rec.request_hash,
                rec.expires_ms
            )
            .as_bytes(),
        )
    }

    fn atomic_write_file(path: &Path, seq: &mut u64, bytes: &[u8]) -> Result<(), String> {
        *seq = seq.wrapping_add(1);
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create store parent {}: {e}", parent.display()))?;
        }
        let tmp = PathBuf::from(format!(
            "{}.tmp.{}.{}",
            path.display(),
            std::process::id(),
            *seq
        ));
        let write_res = (|| -> Result<(), String> {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)
                .map_err(|e| format!("failed to create temp file {}: {e}", tmp.display()))?;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)).map_err(|e| {
                format!(
                    "failed to set 0600 permissions on temp file {}: {e}",
                    tmp.display()
                )
            })?;
            file.write_all(bytes)
                .map_err(|e| format!("failed to write temp file {}: {e}", tmp.display()))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync temp file {}: {e}", tmp.display()))?;
            Ok(())
        })();
        let replaced = write_res.and_then(|()| {
            fs::rename(&tmp, path)
                .map_err(|e| format!("failed to atomically replace {}: {e}", path.display()))
        });
        if let Err(why) = replaced {
            return Err(match fs::remove_file(&tmp) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    format!("{why}; {} is left over: {e}", tmp.display())
                }
                _ => why,
            });
        }
        if let Some(parent) = path.parent() {
            let dir_path = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let dir = fs::File::open(dir_path).map_err(|e| {
                format!(
                    "failed to open parent directory {}: {e}",
                    dir_path.display()
                )
            })?;
            dir.sync_all().map_err(|e| {
                format!(
                    "failed to sync parent directory {}: {e}",
                    dir_path.display()
                )
            })?;
        }
        Ok(())
    }

    fn rollback_to(&mut self, mut snapshot: Self) {
        snapshot.next_req = self.next_req;
        snapshot.total_requests = self.total_requests;
        snapshot.persist_seq = self.persist_seq;
        *self = snapshot;
    }

    fn persist_or_rollback(
        &mut self,
        snapshot: Self,
        surface: &str,
        method: &str,
        principal: &str,
    ) -> Result<(), JsonValue> {
        if let Err(err) = self.persist_store() {
            self.rollback_to(snapshot);
            return Err(self.err_envelope(
                surface,
                method,
                principal,
                16,
                "internal",
                "PERSIST_STORE_FAILED",
                &format!("failed to persist durable lease store: {err}"),
                "none",
                false,
            ));
        }
        Ok(())
    }

    fn write_counter_file(&mut self) -> Result<(), String> {
        let Some(path) = self.counter_path.clone() else {
            return Ok(());
        };
        let doc = jobj(vec![
            (
                "effect_dispatches",
                JsonValue::Int(self.effect_dispatches as i64),
            ),
            (
                "acquire_dispatches",
                JsonValue::Int(self.acquire_dispatches as i64),
            ),
            (
                "revoke_dispatches",
                JsonValue::Int(self.revoke_dispatches as i64),
            ),
            ("embedding", jstr(self.embedding)),
            ("epoch", jstr(&self.epoch.to_string())),
        ]);
        let body = format!("{}\n", doc.to_canonical_string());
        Self::atomic_write_file(&path, &mut self.persist_seq, body.as_bytes())
    }

    fn lease_record_to_store_json(rec: &LeaseRecord) -> JsonValue {
        jobj(vec![
            ("id", jstr(&rec.id)),
            ("target", jstr(&rec.target)),
            ("path", jstr(&rec.path)),
            ("holder", jstr(&rec.holder)),
            ("token", jstr(&rec.token.to_string())),
            ("expires", jstr(&rec.expires)),
            ("reason", jstr(&rec.reason)),
            ("fenced", JsonValue::Bool(rec.fenced)),
            ("handoff", jstr(&rec.handoff)),
        ])
    }

    fn lease_record_from_store_json(val: &JsonValue) -> Result<LeaseRecord, String> {
        let s = |k: &str| {
            val.get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("store lease missing `{k}`"))
        };
        let token = decode_strict_u64(
            val.get("token").ok_or("store lease missing token")?,
            "token",
        )?;
        let fenced = val
            .get("fenced")
            .and_then(JsonValue::as_bool)
            .ok_or("store lease missing fenced")?;
        let id = s("id")?;
        let target = s("target")?;
        let path = s("path")?;
        let holder = s("holder")?;
        let expires = s("expires")?;
        let reason = s("reason")?;
        let handoff = s("handoff")?;
        if !valid_auth_token(&id) || !valid_auth_token(&target) || !valid_auth_token(&holder) {
            return Err("store lease contains invalid identifier or holder".into());
        }
        if !valid_lease_path(&path) {
            return Err(format!("store lease contains invalid path `{path}`"));
        }
        if !valid_lease_timestamp(&expires) {
            return Err(format!("store lease contains invalid expires `{expires}`"));
        }
        if !matches!(handoff.as_str(), "Ready" | "SyncPending" | "Failed")
            || (!fenced && handoff != "Ready")
        {
            return Err(format!(
                "store lease `{id}` has invalid handoff `{handoff}` for fenced={fenced}"
            ));
        }
        Ok(LeaseRecord {
            id,
            target,
            path,
            holder,
            token,
            expires,
            reason,
            fenced,
            handoff,
        })
    }

    fn persist_store(&mut self) -> Result<(), String> {
        let Some(path) = self.store_path.clone() else {
            return Ok(());
        };
        let leases_json: Vec<JsonValue> = self
            .leases
            .values()
            .map(Self::lease_record_to_store_json)
            .collect();
        let by_path_json: BTreeMap<String, JsonValue> = self
            .by_path
            .iter()
            .map(|(k, v)| (k.clone(), jstr(v)))
            .collect();
        let deadlines_json: Vec<JsonValue> = self
            .deadlines
            .iter()
            .map(|(due, id)| jobj(vec![("due_ms", jstr(&due.to_string())), ("id", jstr(id))]))
            .collect();
        let idem_json: Vec<JsonValue> = self
            .idempotency
            .iter()
            .map(|(k, v)| {
                jobj(vec![
                    ("principal", jstr(&k.principal)),
                    ("session", jstr(&k.session)),
                    ("epoch", jstr(&k.epoch.to_string())),
                    ("interface_major", jstr(&k.interface_major)),
                    ("method", jstr(&k.method)),
                    ("mode", jstr(&k.mode)),
                    ("key", jstr(&k.key)),
                    ("request_hash", jstr(&v.request_hash)),
                    ("response", v.response.clone()),
                    (
                        "lease_snapshot",
                        match &v.lease_snapshot {
                            Some(rec) => Self::lease_record_to_store_json(rec),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "key_expires_ms",
                        match v.key_expires_ms {
                            Some(exp) => jstr(&exp.to_string()),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "consumed_approval_id",
                        match &v.consumed_approval_id {
                            Some(id) => jstr(id),
                            None => JsonValue::Null,
                        },
                    ),
                    (
                        "effect_dispatch_seq",
                        jstr(&v.effect_dispatch_seq.to_string()),
                    ),
                ])
            })
            .collect();
        let approvals_json: Vec<JsonValue> = self
            .approvals
            .values()
            .map(|a| {
                jobj(vec![
                    ("challenge_id", jstr(&a.challenge_id)),
                    ("principal", jstr(&a.principal)),
                    ("session", jstr(&a.session)),
                    ("epoch", jstr(&a.epoch.to_string())),
                    ("interface_major", jstr(&a.interface_major)),
                    ("method", jstr(&a.method)),
                    ("mode", jstr(&a.mode)),
                    ("idempotency_key", jstr(&a.idempotency_key)),
                    ("request_hash", jstr(&a.request_hash)),
                    ("created_ms", jstr(&a.created_ms.to_string())),
                    ("expires_ms", jstr(&a.expires_ms.to_string())),
                    ("state", jstr(a.state.as_str())),
                    (
                        "approver",
                        a.approver.as_deref().map_or(JsonValue::Null, jstr),
                    ),
                    (
                        "approval_token",
                        a.approval_token.as_deref().map_or(JsonValue::Null, jstr),
                    ),
                    (
                        "consumed_by_key",
                        a.consumed_by_key.as_deref().map_or(JsonValue::Null, jstr),
                    ),
                ])
            })
            .collect();
        let state_doc = jobj(vec![
            ("embedding", jstr(self.embedding)),
            ("session", jstr(&self.session)),
            (
                "valid_sessions",
                JsonValue::Array(self.valid_sessions.iter().map(|s| jstr(s)).collect()),
            ),
            ("epoch", jstr(&self.epoch.to_string())),
            ("session_secret", jstr(&self.session_secret)),
            ("now_ms", jstr(&self.now_ms.to_string())),
            ("next_id", jstr(&self.next_id.to_string())),
            ("next_token", jstr(&self.next_token.to_string())),
            ("next_req", jstr(&self.next_req.to_string())),
            ("next_challenge", jstr(&self.next_challenge.to_string())),
            (
                "effect_dispatches",
                jstr(&self.effect_dispatches.to_string()),
            ),
            (
                "acquire_dispatches",
                jstr(&self.acquire_dispatches.to_string()),
            ),
            (
                "revoke_dispatches",
                jstr(&self.revoke_dispatches.to_string()),
            ),
            ("status_lookups", jstr(&self.status_lookups.to_string())),
            ("total_requests", jstr(&self.total_requests.to_string())),
            ("leases", JsonValue::Array(leases_json)),
            ("by_path", JsonValue::Object(by_path_json)),
            ("deadlines", JsonValue::Array(deadlines_json)),
            ("idempotency", JsonValue::Array(idem_json)),
            ("approvals", JsonValue::Array(approvals_json)),
        ]);
        let checksum = sha256_hex(state_doc.to_canonical_string().as_bytes());
        let wrapper = jobj(vec![
            ("version", JsonValue::Int(1)),
            ("checksum", jstr(&checksum)),
            ("state", state_doc),
        ]);
        let body = format!("{}\n", wrapper.to_canonical_string());
        Self::atomic_write_file(&path, &mut self.persist_seq, body.as_bytes())
    }

    fn load_store(&mut self, path: &Path) -> Result<(), String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read durable store {}: {e}", path.display()))?;
        let root = parse_json(raw.trim())
            .map_err(|e| format!("corrupt durable store JSON {}: {e}", path.display()))?;
        if root.get("version").and_then(JsonValue::as_i64) != Some(1) {
            return Err("unsupported durable store version".into());
        }
        let expected_sum = root
            .get("checksum")
            .and_then(JsonValue::as_str)
            .ok_or("durable store missing checksum")?;
        let state_doc = root.get("state").ok_or("durable store missing state")?;
        let actual_sum = sha256_hex(state_doc.to_canonical_string().as_bytes());
        if actual_sum != expected_sum {
            return Err("durable store checksum mismatch (refusing corrupt state)".into());
        }
        let get_u64 = |k: &str| -> Result<u64, String> {
            decode_strict_u64(
                state_doc
                    .get(k)
                    .ok_or_else(|| format!("store missing `{k}`"))?,
                k,
            )
        };
        let get_str = |k: &str| -> Result<String, String> {
            state_doc
                .get(k)
                .and_then(JsonValue::as_str)
                .map(str::to_string)
                .ok_or_else(|| format!("store missing `{k}`"))
        };
        if get_str("embedding")? != self.embedding {
            return Err("durable store embedding mismatch (refusing cross-mode load)".into());
        }
        self.session = get_str("session")?;
        if !valid_auth_token(&self.session) {
            return Err("durable store session is empty or contains control bytes".into());
        }
        self.valid_sessions.clear();
        if let Some(val) = state_doc.get("valid_sessions") {
            let arr = val
                .as_array()
                .ok_or("durable store valid_sessions must be an array")?;
            for item in arr {
                let s = item
                    .as_str()
                    .filter(|s| valid_auth_token(s))
                    .ok_or("durable store valid_sessions contains invalid session token")?;
                self.valid_sessions.insert(s.to_string());
            }
        }
        self.valid_sessions.insert(self.session.clone());
        self.epoch = get_u64("epoch")?;
        if self.epoch == 0 {
            return Err("durable store epoch must be >= 1".into());
        }
        self.session_secret = get_str("session_secret")?;
        if !valid_auth_token(&self.session_secret) {
            return Err("durable store session_secret is empty or contains control bytes".into());
        }
        self.now_ms = get_u64("now_ms")?;
        if self.now_ms >= END_MS {
            return Err("durable store clock exceeds representable lease horizon".into());
        }
        self.next_id = get_u64("next_id")?;
        self.next_token = get_u64("next_token")?;
        self.next_req = get_u64("next_req")?;
        self.next_challenge = get_u64("next_challenge")?;
        self.effect_dispatches = get_u64("effect_dispatches")?;
        self.acquire_dispatches = get_u64("acquire_dispatches")?;
        self.revoke_dispatches = get_u64("revoke_dispatches")?;
        self.status_lookups = get_u64("status_lookups")?;
        self.total_requests = get_u64("total_requests")?;

        self.leases.clear();
        for item in state_doc
            .get("leases")
            .and_then(JsonValue::as_array)
            .ok_or("store missing leases")?
        {
            let rec = Self::lease_record_from_store_json(item)?;
            if self.leases.insert(rec.id.clone(), rec).is_some() {
                return Err("durable store contains duplicate lease id".into());
            }
        }
        self.by_path.clear();
        for (k, v) in state_doc
            .get("by_path")
            .and_then(JsonValue::as_object)
            .ok_or("store missing by_path")?
        {
            let id = v.as_str().ok_or("store by_path value must be string")?;
            if !valid_lease_path(k) || !self.leases.contains_key(id) {
                return Err(format!(
                    "durable store by_path entry `{k}` references invalid path or unknown lease `{id}`"
                ));
            }
            self.by_path.insert(k.clone(), id.to_string());
        }
        self.deadlines.clear();
        for item in state_doc
            .get("deadlines")
            .and_then(JsonValue::as_array)
            .ok_or("store missing deadlines")?
        {
            let due = decode_strict_u64(
                item.get("due_ms").ok_or("deadline missing due_ms")?,
                "due_ms",
            )?;
            let id = item
                .get("id")
                .and_then(JsonValue::as_str)
                .ok_or("deadline missing id")?;
            if !self.leases.contains_key(id) {
                return Err(format!(
                    "durable store deadline references unknown lease `{id}`"
                ));
            }
            self.deadlines.insert((due, id.to_string()));
        }
        self.idempotency.clear();
        for item in state_doc
            .get("idempotency")
            .and_then(JsonValue::as_array)
            .ok_or("store missing idempotency")?
        {
            let s = |k: &str| {
                item.get(k)
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| format!("idem entry missing `{k}`"))
            };
            let key = OperationKey {
                principal: s("principal")?,
                session: s("session")?,
                epoch: decode_strict_u64(item.get("epoch").ok_or("idem missing epoch")?, "epoch")?,
                interface_major: s("interface_major")?,
                method: s("method")?,
                mode: s("mode")?,
                key: s("key")?,
            };
            if !valid_auth_token(&key.principal)
                || !valid_auth_token(&key.session)
                || !valid_auth_token(&key.key)
            {
                return Err("durable store idempotency entry contains invalid auth token".into());
            }
            let lease_snapshot = match item.get("lease_snapshot") {
                Some(JsonValue::Null) | None => None,
                Some(other) => Some(Self::lease_record_from_store_json(other)?),
            };
            let key_expires_ms = match item.get("key_expires_ms") {
                Some(JsonValue::Null) | None => None,
                Some(v) => Some(decode_strict_u64(v, "key_expires_ms")?),
            };
            let consumed_approval_id = item
                .get("consumed_approval_id")
                .and_then(JsonValue::as_str)
                .map(str::to_string);
            let effect_dispatch_seq = decode_strict_u64(
                item.get("effect_dispatch_seq")
                    .ok_or("idem missing effect_dispatch_seq")?,
                "effect_dispatch_seq",
            )?;
            let entry = IdemEntry {
                request_hash: s("request_hash")?,
                response: item.get("response").ok_or("idem missing response")?.clone(),
                lease_snapshot,
                key_expires_ms,
                consumed_approval_id,
                effect_dispatch_seq,
            };
            self.idempotency.insert(key, entry);
        }
        self.approvals.clear();
        for item in state_doc
            .get("approvals")
            .and_then(JsonValue::as_array)
            .ok_or("store missing approvals")?
        {
            let s = |k: &str| {
                item.get(k)
                    .and_then(JsonValue::as_str)
                    .map(str::to_string)
                    .ok_or_else(|| format!("approval missing `{k}`"))
            };
            let rec = ApprovalRecord {
                challenge_id: s("challenge_id")?,
                principal: s("principal")?,
                session: s("session")?,
                epoch: decode_strict_u64(
                    item.get("epoch").ok_or("approval missing epoch")?,
                    "epoch",
                )?,
                interface_major: s("interface_major")?,
                method: s("method")?,
                mode: s("mode")?,
                idempotency_key: s("idempotency_key")?,
                request_hash: s("request_hash")?,
                created_ms: decode_strict_u64(
                    item.get("created_ms")
                        .ok_or("approval missing created_ms")?,
                    "created_ms",
                )?,
                expires_ms: decode_strict_u64(
                    item.get("expires_ms")
                        .ok_or("approval missing expires_ms")?,
                    "expires_ms",
                )?,
                state: ApprovalState::parse(&s("state")?).ok_or("invalid approval state")?,
                approver: item
                    .get("approver")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                approval_token: item
                    .get("approval_token")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
                consumed_by_key: item
                    .get("consumed_by_key")
                    .and_then(JsonValue::as_str)
                    .map(str::to_string),
            };
            if !valid_auth_token(&rec.challenge_id)
                || !valid_auth_token(&rec.principal)
                || !valid_auth_token(&rec.session)
                || !valid_auth_token(&rec.idempotency_key)
                || rec.epoch == 0
                || rec.expires_ms < rec.created_ms
                || (rec.state == ApprovalState::Approved
                    && rec
                        .approval_token
                        .as_deref()
                        .is_none_or(|t| !valid_auth_token(t)))
            {
                return Err("durable store approval entry is malformed or invalid".into());
            }
            if self
                .approvals
                .insert(rec.challenge_id.clone(), rec)
                .is_some()
            {
                return Err("durable store contains duplicate approval challenge_id".into());
            }
        }
        Ok(())
    }

    fn compact_store(&mut self) -> Result<(usize, usize, usize, usize), String> {
        let snapshot = self.clone();
        let mut compacted_keys = 0usize;
        let mut to_remove = Vec::new();
        for (op_key, entry) in &self.idempotency {
            let expired_key = entry.key_expires_ms.is_some_and(|exp| self.now_ms >= exp);
            if !expired_key {
                continue;
            }
            // Never evict an entry whose lease is still active or has an unresolved
            // handoff fence (SyncPending or Failed).
            let lease_id = entry
                .response
                .get("id")
                .or_else(|| entry.response.get("lease"))
                .and_then(JsonValue::as_str);
            let pinned = lease_id.is_some_and(|id| {
                self.leases
                    .get(id)
                    .is_some_and(|rec| !rec.fenced || rec.handoff != "Ready")
            });
            if !pinned {
                to_remove.push(op_key.clone());
            }
        }
        for k in to_remove {
            self.idempotency.remove(&k);
            compacted_keys += 1;
        }
        // Expire stale pending/approved challenges past deadline; retain pending/approved unexpired ones.
        let mut expired_challenges = Vec::new();
        for (cid, approval) in &mut self.approvals {
            if matches!(
                approval.state,
                ApprovalState::Pending | ApprovalState::Approved
            ) && self.now_ms >= approval.expires_ms
            {
                approval.state = ApprovalState::Expired;
            }
            if matches!(
                approval.state,
                ApprovalState::Expired | ApprovalState::Denied
            ) && self.now_ms >= approval.expires_ms
            {
                expired_challenges.push(cid.clone());
            }
        }
        for cid in expired_challenges {
            self.approvals.remove(&cid);
        }
        let retained_fences = self
            .leases
            .values()
            .filter(|rec| rec.fenced && rec.handoff != "Ready")
            .count();
        if let Err(err) = self.persist_store() {
            self.rollback_to(snapshot);
            return Err(err);
        }
        Ok((
            compacted_keys,
            self.idempotency.len(),
            self.leases.len(),
            retained_fences,
        ))
    }

    fn advance_to_ms(&mut self, now: u64) -> Result<(), String> {
        if !(self.now_ms..END_MS).contains(&now) {
            return Err("invalid or regressing lease clock".into());
        }
        let snapshot = self.clone();
        self.now_ms = now;
        let mut changed = false;
        while let Some((due, id)) = self.deadlines.first()
            && *due <= now
        {
            let Some(rec) = self.leases.get_mut(id) else {
                self.rollback_to(snapshot);
                return Err("lease deadline has no record".to_string());
            };
            if !rec.fenced {
                rec.fence(&mut self.next_token);
                changed = true;
            }
            self.deadlines.pop_first();
        }
        for approval in self.approvals.values_mut() {
            if matches!(
                approval.state,
                ApprovalState::Pending | ApprovalState::Approved
            ) && now >= approval.expires_ms
            {
                approval.state = ApprovalState::Expired;
                changed = true;
            }
        }
        if changed && let Err(err) = self.persist_store() {
            self.rollback_to(snapshot);
            return Err(format!("failed to persist durable lease store: {err}"));
        }
        Ok(())
    }

    fn alloc_request_id(&mut self) -> String {
        let id = format!("req-{:06}", self.next_req);
        self.next_req += 1;
        id
    }

    fn epistemic_untrusted(value: &str, origin: &str, cleared: bool) -> JsonValue {
        if !cleared {
            return jobj(vec![
                ("state", jstr("Withheld")),
                (
                    "how",
                    jstr("requires lease(foreign_text) clearance or ownership"),
                ),
            ]);
        }
        jobj(vec![
            ("state", jstr("Known")),
            (
                "value",
                jobj(vec![
                    ("untrusted", jstr(value)),
                    ("origin", jstr(origin)),
                    ("label", jstr("foreign-text")),
                ]),
            ),
        ])
    }

    /// Per Appendix D.4, unselected foreign fields are omitted from the projection
    /// (distinct from `Absent`, which means the authoritative source says there is no value).
    /// Explicitly selected foreign fields without clearance return `Withheld`.
    fn lease_to_json(
        rec: &LeaseRecord,
        fields: &str,
        cleared: bool,
        hide_holder: bool,
    ) -> JsonValue {
        let holder = if hide_holder {
            jobj(vec![
                ("state", jstr("Withheld")),
                ("how", jstr("requires lease(audit) clearance")),
            ])
        } else {
            jobj(vec![("state", jstr("Known")), ("value", jstr(&rec.holder))])
        };
        let selected = |field| fields.split(',').any(|s| s.trim() == field);
        let mut fields = vec![
            ("id", jstr(&rec.id)),
            ("target", jstr(&rec.target)),
            ("holder", holder),
            ("token", jstr(&rec.token.to_string())),
            ("expires", jstr(&rec.expires)),
        ];
        if selected("path") {
            fields.push((
                "path",
                Self::epistemic_untrusted(&rec.path, &rec.holder, cleared),
            ));
        }
        if selected("reason") {
            fields.push((
                "reason",
                Self::epistemic_untrusted(&rec.reason, &rec.holder, cleared),
            ));
        }
        jobj(fields)
    }

    /// What a method would answer. That nothing was changed is said in `meta` (Appendix D.2),
    /// because `data` has the type that the contract declares.
    fn preview_envelope(
        &mut self,
        surface: &str,
        method: &str,
        principal: &str,
        data: JsonValue,
    ) -> JsonValue {
        let mut env = self.ok_envelope(surface, method, principal, data, false);
        if let JsonValue::Object(root) = &mut env
            && let Some(JsonValue::Object(meta)) = root.get_mut("meta")
        {
            meta.insert("dry_run".to_string(), JsonValue::Bool(true));
        }
        env
    }

    fn ok_envelope(
        &mut self,
        surface: &str,
        method: &str,
        principal: &str,
        data: JsonValue,
        replayed: bool,
    ) -> JsonValue {
        let req_id = self.alloc_request_id();
        let data_hash = sha256_hex(data.to_canonical_string().as_bytes());
        let anchor = if self.embedding == "Hosted" {
            "hosted-live-cut-1"
        } else {
            "lab-simulated-cut-1"
        };
        let mut meta = vec![
            ("schema", jstr(&format!("fos.lease.{method}.v1"))),
            ("request_id", jstr(&req_id)),
            ("anchor", jstr(anchor)),
            ("embedding", jstr(self.embedding)),
            ("surface", jstr(surface)),
            ("principal", jstr(principal)),
            ("data_hash", jstr(&data_hash)),
            ("replayed", JsonValue::Bool(replayed)),
        ];
        if matches!(method, "acquire" | "status")
            && let Some(id) = data.get("id").and_then(JsonValue::as_str)
        {
            let live = self.leases.get(id).is_some_and(|rec| {
                !rec.fenced
                    && rec.holder == principal
                    && data.get("token").and_then(JsonValue::as_str) == Some(&rec.token.to_string())
            });
            meta.push(("live_binding", JsonValue::Bool(live)));
        }
        jobj(vec![
            ("ok", JsonValue::Bool(true)),
            ("tool_version", jstr("nervec-hosted-sample/0.1.0")),
            ("data", data),
            ("meta", jobj(meta)),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    fn err_envelope(
        &mut self,
        surface: &str,
        method: &str,
        principal: &str,
        exit_code: i64,
        class: &str,
        code: &str,
        message: &str,
        wrote: &str,
        retryable: bool,
    ) -> JsonValue {
        // The reply names the class only, and that has to mean the code the caller had in mind.
        assert_eq!(
            class_exit(class).map(i64::from),
            Some(exit_code),
            "{code} has another class"
        );
        let req_id = self.alloc_request_id();
        let anchor = if self.embedding == "Hosted" {
            "hosted-live-cut-1"
        } else {
            "lab-simulated-cut-1"
        };
        let meta = jobj(vec![
            ("schema", jstr(&format!("fos.lease.{method}.v1"))),
            ("request_id", jstr(&req_id)),
            ("anchor", jstr(anchor)),
            ("embedding", jstr(self.embedding)),
            ("surface", jstr(surface)),
            ("principal", jstr(principal)),
        ]);
        let error = jobj(vec![
            ("code", jstr(code)),
            ("class", jstr(class)),
            ("message", jstr(message)),
            ("wrote", jstr(wrote)),
            ("retryable", JsonValue::Bool(retryable)),
            ("fix", JsonValue::Array(Vec::new())),
        ]);
        jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr("nervec-hosted-sample/0.1.0")),
            ("data", JsonValue::Null),
            ("meta", meta),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            ("error", error),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    fn err_envelope_with_meta(
        &mut self,
        surface: &str,
        method: &str,
        principal: &str,
        exit_code: i64,
        class: &str,
        code: &str,
        message: &str,
        wrote: &str,
        retryable: bool,
        extra_meta: Vec<(&str, JsonValue)>,
    ) -> JsonValue {
        let mut env = self.err_envelope(
            surface, method, principal, exit_code, class, code, message, wrote, retryable,
        );
        if let JsonValue::Object(root) = &mut env
            && let Some(JsonValue::Object(meta)) = root.get_mut("meta")
        {
            for (k, v) in extra_meta {
                meta.insert(k.to_string(), v);
            }
        }
        env
    }

    fn project_replay_data(
        entry: &IdemEntry,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        if let Some(snapshot) = &entry.lease_snapshot {
            let hide_holder =
                args.get("withhold_holder").and_then(JsonValue::as_bool) == Some(true);
            let explicit_clearance = args.get("clearance").and_then(JsonValue::as_bool);
            let cleared = match explicit_clearance {
                Some(c) => {
                    c && !hide_holder
                        && (grants.contains("lease(foreign_text)") || snapshot.holder == principal)
                }
                None => !hide_holder,
            };
            Self::lease_to_json(snapshot, "path,reason", cleared, hide_holder)
        } else {
            entry.response.clone()
        }
    }

    fn key_entry_expired(&self, entry: &IdemEntry) -> bool {
        let Some(exp) = entry.key_expires_ms else {
            return false;
        };
        if self.now_ms < exp {
            return false;
        }
        // Unresolved entries (active leases, SyncPending, Failed) stay pinned past key expiry.
        let lease_id = entry
            .response
            .get("id")
            .or_else(|| entry.response.get("lease"))
            .and_then(JsonValue::as_str);
        let pinned = lease_id.is_some_and(|id| {
            self.leases
                .get(id)
                .is_some_and(|rec| !rec.fenced || rec.handoff != "Ready")
        });
        !pinned
    }

    fn handle_request(&mut self, req: &JsonValue) -> JsonValue {
        let mut reply = self.handle_request_inner(req);
        echo_request_id(req, &mut reply);
        reply
    }

    fn handle_request_inner(&mut self, req: &JsonValue) -> JsonValue {
        self.total_requests += 1;
        let surface = req
            .get("surface")
            .and_then(JsonValue::as_str)
            .unwrap_or("ipc");
        let method = req.get("method").and_then(JsonValue::as_str).unwrap_or("");
        let principal = req
            .get("principal")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        let grants: BTreeSet<String> = req
            .get("grants")
            .and_then(JsonValue::as_array)
            .map(|arr| {
                arr.iter()
                    .filter_map(JsonValue::as_str)
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();
        let args = req
            .get("args")
            .and_then(JsonValue::as_object)
            .cloned()
            .unwrap_or_default();

        let allowed: &[&str] = match method {
            "acquire" => &[
                "dir",
                "rel_path",
                "ttl",
                "reason",
                "idempotency_key",
                "dry_run",
                "key_ttl",
                "withhold_holder",
                "clearance",
            ],
            "revoke" => &[
                "lease",
                "expected_token",
                "reason",
                "idempotency_key",
                "dry_run",
                "key_ttl",
                "approval_id",
                "approval_token",
                "challenge_ttl",
            ],
            "list" => &["holder", "fields", "clearance", "withhold_holder"],
            "show" => &["id", "fields", "clearance", "withhold_holder"],
            "check_write" => &["lease", "token"],
            "complete_sync" => &["lease", "failed"],
            "status" => &[
                "operation",
                "idempotency_key",
                "withhold_holder",
                "clearance",
            ],
            "approve_challenge" => &["challenge_id", "decision", "note"],
            "batch" => &["operations"],
            "compact" => &[],
            _ => &[],
        };
        let wire_proto_ok = match req.get("wire_protocol") {
            None => true,
            Some(v) => matches!(
                (surface, v.as_str()),
                ("ipc", Some("nerve-ipc-v1"))
                    | ("mcp", Some("mcp-jsonrpc-2.0"))
                    | ("cli", Some("fos-cli-v1"))
            ),
        };
        if !valid_sample_frame(req)
            || !wire_proto_ok
            || !valid_auth_token(principal)
            || !matches!(surface, "ipc" | "mcp" | "cli")
            || req.get("surface").is_some_and(|v| v.as_str().is_none())
            || req.get("args").is_some_and(|v| v.as_object().is_none())
            || req.get("grants").is_some_and(|v| {
                v.as_array()
                    .is_none_or(|a| a.iter().any(|g| g.as_str().is_none()))
            })
            || (method == "compact" && !args.is_empty())
            || (!allowed.is_empty() && args.keys().any(|k| !allowed.contains(&k.as_str())))
            || ["dry_run", "clearance", "withhold_holder"]
                .iter()
                .any(|k| args.get(*k).is_some_and(|v| v.as_bool().is_none()))
            || args
                .get("holder")
                .is_some_and(|v| v.as_str().is_none_or(|s| !valid_auth_token(s)))
            || args.get("fields").is_some_and(|v| {
                v.as_str().is_none_or(|s| {
                    !s.split(',').all(|f| {
                        matches!(
                            f,
                            "id" | "target" | "holder" | "token" | "expires" | "path" | "reason"
                        )
                    })
                })
            })
            || args
                .get("idempotency_key")
                .is_some_and(|v| v.as_str().is_none_or(|key| !valid_auth_token(key)))
            || [
                "ttl",
                "key_ttl",
                "challenge_ttl",
                "approval_id",
                "approval_token",
            ]
            .iter()
            .any(|k| {
                args.get(*k)
                    .is_some_and(|v| v.as_str().is_none_or(|s| !valid_auth_token(s)))
            })
            || args
                .get("dir")
                .is_some_and(|v| v.as_str() != Some("workspace"))
        {
            // The sample has exactly one bound directory. Never silently
            // substitute a different target, caller or execution mode.
            return self.err_envelope(
                surface,
                method,
                principal,
                2,
                "usage",
                "INVALID_REQUEST",
                "invalid lease scope or argument type",
                "none",
                false,
            );
        }

        // Check requested mode / embedding boundary (cannot upgrade Simulated -> Hosted/Native!).
        if let Some(mode_val) = req.get("mode") {
            let Some(mode_str) = mode_val.as_str() else {
                return self.err_envelope(
                    surface,
                    method,
                    principal,
                    2,
                    "usage",
                    "INVALID_REQUEST",
                    "mode must be a string",
                    "none",
                    false,
                );
            };
            if mode_str != self.embedding {
                return self.err_envelope(
                    surface,
                    method,
                    principal,
                    15,
                    "unsupported",
                    "UNAVAILABLE_EMBEDDING",
                    "requested mode does not match producing backend",
                    "none",
                    false,
                );
            }
        }

        // Resolve & authenticate session + epoch.
        let req_session = match req.get("session") {
            None => self.session.clone(),
            Some(v) => match v.as_str().filter(|s| valid_auth_token(s)) {
                Some(s) => s.to_string(),
                None => {
                    return self.err_envelope(
                        surface,
                        method,
                        principal,
                        2,
                        "usage",
                        "INVALID_REQUEST",
                        "session must be a nonempty string without control bytes",
                        "none",
                        false,
                    );
                }
            },
        };
        let req_epoch = match req.get("epoch") {
            None => self.epoch,
            Some(JsonValue::Int(n)) if *n >= 1 => *n as u64,
            Some(v) => match decode_strict_u64(v, "epoch") {
                Ok(e) if e >= 1 => e,
                _ => {
                    return self.err_envelope(
                        surface,
                        method,
                        principal,
                        2,
                        "usage",
                        "INVALID_REQUEST",
                        "epoch must be a positive canonical integer",
                        "none",
                        false,
                    );
                }
            },
        };
        let has_mac = req.get("session_mac").is_some();
        let outer_mac = req.get("session_mac").and_then(JsonValue::as_str);
        if self.require_session_auth
            || has_mac
            || !self.valid_sessions.contains(&req_session)
            || req_epoch != self.epoch
        {
            let mac_ok = if self.require_session_auth || has_mac {
                outer_mac.is_some_and(|mac| {
                    let expected =
                        sign_session_mac(&self.session_secret, principal, &req_session, req_epoch);
                    constant_time_eq(mac.as_bytes(), expected.as_bytes())
                })
            } else {
                true
            };
            if !self.valid_sessions.contains(&req_session) || req_epoch != self.epoch || !mac_ok {
                return self.err_envelope(
                    surface,
                    method,
                    principal,
                    5,
                    "denied",
                    "STALE_SESSION_OR_EPOCH",
                    "session or epoch authentication failed",
                    "none",
                    false,
                );
            }
        }

        // Pre-admission cancellation or pure-read deadline: guaranteed wrote=none!
        if req
            .get("cancel_before_dispatch")
            .and_then(JsonValue::as_bool)
            == Some(true)
        {
            return self.err_envelope(
                surface,
                method,
                principal,
                8,
                "deadline",
                "CANCELLED_BEFORE_ADMISSION",
                "operation cancelled before service admission",
                "none",
                true,
            );
        }
        if req.get("simulate_deadline").and_then(JsonValue::as_bool) == Some(true)
            && matches!(method, "list" | "show" | "status")
        {
            return self.err_envelope(
                surface,
                method,
                principal,
                8,
                "deadline",
                "READ_DEADLINE_EXCEEDED",
                "read-only query exceeded deadline without mutation",
                "none",
                true,
            );
        }

        let req_require_approval = req
            .get("require_approval")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let cancel_after_dispatch = req
            .get("cancel_after_dispatch")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let reply = match method {
            "status" => {
                self.handle_status(surface, principal, &req_session, req_epoch, &grants, &args)
            }
            "acquire" => {
                self.handle_acquire(surface, principal, &req_session, req_epoch, &grants, &args)
            }
            "list" => self.handle_list(surface, principal, &grants, &args),
            "show" => self.handle_show(surface, principal, &grants, &args),
            "revoke" => self.handle_revoke(
                surface,
                principal,
                &req_session,
                req_epoch,
                &grants,
                &args,
                req_require_approval,
            ),
            "approve_challenge" => {
                self.handle_approve_challenge(surface, principal, &grants, &args)
            }
            "batch" => self.handle_batch(
                surface,
                principal,
                &req_session,
                req_epoch,
                outer_mac,
                &grants,
                &args,
            ),
            "compact" => self.handle_compact(surface, principal, &grants),
            "complete_sync" => self.handle_complete_sync(surface, principal, &args),
            "check_write" => self.handle_check_write(surface, principal, &args),
            _ => self.err_envelope(
                surface,
                method,
                principal,
                2,
                "usage",
                "UNKNOWN_METHOD",
                "unknown method requested on fos.lease@1",
                "none",
                false,
            ),
        };
        // Unknown dispatch beats cancellation or deadline on live mutations.
        if cancel_after_dispatch
            && matches!(method, "acquire" | "revoke")
            && args.get("dry_run").and_then(JsonValue::as_bool) != Some(true)
            && reply.get("ok").and_then(JsonValue::as_bool) == Some(true)
        {
            return self.err_envelope(
                surface,
                method,
                principal,
                11,
                "unknown_outcome",
                "REPLY_LOST_UNKNOWN",
                "cancellation or deadline occurred after possible dispatch. Query status by saved key",
                "unknown",
                false,
            );
        }
        reply
    }

    // D.2 lookup is deliberately disjoint from the mutation handlers. A
    // missing entry cannot prove that an earlier attempt did not dispatch.
    fn handle_status(
        &mut self,
        surface: &str,
        principal: &str,
        session: &str,
        epoch: u64,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        self.status_lookups += 1;
        let operation = args.get("operation").and_then(JsonValue::as_str);
        let key = args.get("idempotency_key").and_then(JsonValue::as_str);
        let (method, grant) = match operation {
            Some("acquire") => ("acquire", "dir(lease)"),
            Some("revoke") => ("revoke", "lease(revoke)"),
            _ => {
                return self.err_envelope(
                    surface,
                    "status",
                    principal,
                    2,
                    "usage",
                    "INVALID_OPERATION",
                    "name the original lease operation",
                    "none",
                    false,
                );
            }
        };
        let extra_only_visibility = args.keys().all(|k| {
            matches!(
                k.as_str(),
                "operation" | "idempotency_key" | "withhold_holder" | "clearance"
            )
        });
        let Some(key) = key.filter(|k| !k.is_empty() && extra_only_visibility) else {
            return self.err_envelope(
                surface,
                "status",
                principal,
                2,
                "usage",
                "INVALID_STATUS_KEY",
                "supply only the operation and saved key",
                "none",
                false,
            );
        };
        if !grants.contains(grant) {
            return self.err_envelope(
                surface,
                "status",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "current grant does not permit lookup",
                "none",
                false,
            );
        }
        let scoped = OperationKey {
            principal: principal.into(),
            session: session.into(),
            epoch,
            interface_major: INTERFACE_MAJOR.into(),
            method: method.into(),
            mode: self.embedding.into(),
            key: key.into(),
        };
        let Some(entry) = self.idempotency.get(&scoped).cloned() else {
            return self.err_envelope(
                surface,
                "status",
                principal,
                7,
                "unavailable",
                "DISPOSITION_UNAVAILABLE",
                "no verified outcome at this cut. Do not resend the mutation",
                "none",
                false,
            );
        };
        if self.key_entry_expired(&entry) {
            return self.err_envelope(
                surface,
                "status",
                principal,
                7,
                "unavailable",
                "KEY_EXPIRED",
                "saved key retention window expired after lease handoff completed",
                "none",
                false,
            );
        }
        let projected = Self::project_replay_data(&entry, principal, grants, args);
        self.ok_envelope(surface, "status", principal, projected, true)
    }

    // Both live methods require a recovery key, including requests that
    // bypass the CLI. Check authority first. A preview has no live key.
    fn mutation_key(
        &mut self,
        surface: &str,
        method: &'static str,
        principal: &str,
        session: &str,
        epoch: u64,
        args: &BTreeMap<String, JsonValue>,
    ) -> Result<Option<OperationKey>, JsonValue> {
        if args.get("dry_run").and_then(JsonValue::as_bool) == Some(true) {
            return Ok(None);
        }
        let Some(key) = args.get("idempotency_key").and_then(JsonValue::as_str) else {
            return Err(self.err_envelope(
                surface,
                method,
                principal,
                2,
                "usage",
                "MISSING_KEY",
                "save an idempotency key before submitting a live lease operation",
                "none",
                false,
            ));
        };
        Ok(Some(OperationKey {
            principal: principal.into(),
            session: session.into(),
            epoch,
            interface_major: INTERFACE_MAJOR.into(),
            method: method.into(),
            mode: self.embedding.into(),
            key: key.into(),
        }))
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_acquire(
        &mut self,
        surface: &str,
        principal: &str,
        session: &str,
        epoch: u64,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        if !grants.contains("dir(lease)") {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "missing required dir(lease) capability grant",
                "none",
                false,
            );
        }
        let Some(rel_path) = args
            .get("rel_path")
            .and_then(JsonValue::as_str)
            .filter(|p| valid_lease_path(p))
        else {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "expected a literal relative workspace path without empty, dot or parent components",
                "none",
                false,
            );
        };
        let Some(reason) = args
            .get("reason")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "provide a nonempty reason",
                "none",
                false,
            );
        };
        let ttl = args.get("ttl").and_then(JsonValue::as_str).unwrap_or("30m");
        let Some(ttl_ms) = duration_ms(ttl) else {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "ttl must be a positive duration string like 30m",
                "none",
                false,
            );
        };
        let key_expires_ms = match args.get("key_ttl").and_then(JsonValue::as_str) {
            None => None,
            Some(kt) => match duration_ms(kt).and_then(|d| self.now_ms.checked_add(d)) {
                Some(exp) if exp < END_MS => Some(exp),
                _ => {
                    return self.err_envelope(
                        surface,
                        "acquire",
                        principal,
                        2,
                        "usage",
                        "INVALID_ARGUMENT",
                        "key_ttl must be a valid positive duration string",
                        "none",
                        false,
                    );
                }
            },
        };
        let key = match self.mutation_key(surface, "acquire", principal, session, epoch, args) {
            Ok(key) => key,
            Err(error) => return error,
        };

        let payload_digest = sha256_hex(
            jobj(vec![
                ("method", jstr("acquire")),
                ("interface_major", jstr(INTERFACE_MAJOR)),
                ("mode", jstr(self.embedding)),
                ("session", jstr(session)),
                ("epoch", jstr(&epoch.to_string())),
                ("principal", jstr(principal)),
                ("dir", jstr("workspace")),
                ("rel_path", jstr(rel_path)),
                ("ttl_ms", jstr(&ttl_ms.to_string())),
                ("reason", jstr(reason)),
                ("dry_run", JsonValue::Bool(key.is_none())),
            ])
            .to_canonical_string()
            .as_bytes(),
        );
        if let Some(existing) = key.as_ref().and_then(|k| self.idempotency.get(k)).cloned() {
            if self.key_entry_expired(&existing) {
                return self.err_envelope(
                    surface,
                    "acquire",
                    principal,
                    7,
                    "unavailable",
                    "KEY_EXPIRED",
                    "saved key retention window expired after lease handoff completed",
                    "none",
                    false,
                );
            }
            if existing.request_hash != payload_digest {
                return self.err_envelope(
                    surface,
                    "acquire",
                    principal,
                    4,
                    "conflict",
                    "IDEMPOTENCY_CONFLICT",
                    "idempotency key reused with a changed payload",
                    "none",
                    false,
                );
            }
            let projected = Self::project_replay_data(&existing, principal, grants, args);
            return self.ok_envelope(surface, "acquire", principal, projected, true);
        }

        let Some(deadline) = self.now_ms.checked_add(ttl_ms).filter(|t| *t < END_MS) else {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "ttl exceeds the representable lease deadline",
                "none",
                false,
            );
        };
        if let Some(rec) = self.overlapping_lease(rel_path) {
            if !rec.fenced {
                // What `LeaseHeld` declares. The path and the reason are the holder's own words.
                let hide_holder =
                    args.get("withhold_holder").and_then(JsonValue::as_bool) == Some(true);
                let shown = Self::lease_to_json(rec, "", false, hide_holder);
                let evidence = jobj(vec![
                    ("lease", jstr(&rec.id)),
                    (
                        "holder",
                        shown.get("holder").cloned().unwrap_or(JsonValue::Null),
                    ),
                    (
                        "expires",
                        jobj(vec![
                            ("state", jstr("Known")),
                            ("value", jstr(&rec.expires)),
                        ]),
                    ),
                ]);
                let mut refusal = self.err_envelope(
                    surface,
                    "acquire",
                    principal,
                    4,
                    "conflict",
                    "LEASE_HELD",
                    "exclusive lease is already held on target subtree",
                    "none",
                    false,
                );
                if let JsonValue::Object(reply) = &mut refusal
                    && let Some(JsonValue::Object(error)) = reply.get_mut("error")
                {
                    error.insert("evidence".into(), evidence);
                }
                return refusal;
            }
            // DEC-87 / Appendix D.10: a fenced lease whose handoff is SyncPending or Failed
            // must NOT grant a successor until handoff transitions to Ready.
            if rec.handoff == "SyncPending" {
                return self.err_envelope(
                    surface,
                    "acquire",
                    principal,
                    12,
                    "pending",
                    "HANDOFF_SYNC_PENDING",
                    "previous lease is fenced but post-fence sync is still pending; wait for Ready",
                    "none",
                    false,
                );
            }
            if rec.handoff != "Ready" {
                return self.err_envelope(
                    surface,
                    "acquire",
                    principal,
                    4,
                    "conflict",
                    "HANDOFF_FAILED",
                    "previous lease post-fence sync failed; successor grant is refused (DEC-87)",
                    "none",
                    false,
                );
            }
        }

        let Some(key) = key else {
            let preview = LeaseRecord {
                id: "lease-dry-run".to_string(),
                target: format!("obj-dir-{}", &sha256_hex(rel_path.as_bytes())[..8]),
                path: rel_path.to_string(),
                holder: principal.to_string(),
                token: self.next_token,
                expires: lease_timestamp(deadline),
                reason: reason.to_string(),
                fenced: false,
                handoff: "Ready".to_string(),
            };
            let data = Self::lease_to_json(&preview, "path,reason", true, false);
            return self.preview_envelope(surface, "acquire", principal, data);
        };

        let snapshot = self.clone();
        let lease_id = format!("lease-{:04}", self.next_id);
        self.next_id += 1;
        let token = self.next_token;
        self.next_token += 1;
        let rec = LeaseRecord {
            id: lease_id.clone(),
            target: format!("obj-dir-{}", &sha256_hex(rel_path.as_bytes())[..8]),
            path: rel_path.to_string(),
            holder: principal.to_string(),
            token,
            expires: lease_timestamp(deadline),
            reason: reason.to_string(),
            fenced: false,
            handoff: "Ready".to_string(),
        };
        let data = Self::lease_to_json(&rec, "path,reason", true, false);
        self.by_path.insert(rel_path.to_string(), lease_id.clone());
        self.deadlines.insert((deadline, lease_id.clone()));
        self.leases.insert(lease_id, rec.clone());
        self.effect_dispatches += 1;
        self.acquire_dispatches += 1;

        self.idempotency.insert(
            key,
            IdemEntry {
                request_hash: payload_digest,
                response: data.clone(),
                lease_snapshot: Some(rec),
                key_expires_ms,
                consumed_approval_id: None,
                effect_dispatch_seq: self.effect_dispatches,
            },
        );
        if let Err(err_reply) = self.persist_or_rollback(snapshot, surface, "acquire", principal) {
            return err_reply;
        }
        self.ok_envelope(surface, "acquire", principal, data, false)
    }

    fn handle_list(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        let holder_filter = args.get("holder").and_then(JsonValue::as_str);
        let fields = args
            .get("fields")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        let hide_holder = args.get("withhold_holder").and_then(JsonValue::as_bool) == Some(true);
        if hide_holder && holder_filter.is_some() {
            return self.err_envelope(
                surface,
                "list",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "holder filtering requires visibility",
                "none",
                false,
            );
        }
        let requested_clearance = args
            .get("clearance")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let has_foreign_grant = grants.contains("lease(foreign_text)");

        let mut items = Vec::new();
        for rec in self.leases.values() {
            if let Some(hf) = holder_filter
                && rec.holder != hf
            {
                continue;
            }
            let cleared = requested_clearance && (has_foreign_grant || rec.holder == principal);
            items.push(Self::lease_to_json(
                rec,
                fields,
                cleared && !hide_holder,
                hide_holder,
            ));
        }
        let data = jobj(vec![("items", JsonValue::Array(items))]);
        self.ok_envelope(surface, "list", principal, data, false)
    }

    fn handle_show(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        let Some(lease_id) = args.get("id").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "show",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing required argument id",
                "none",
                false,
            );
        };
        let fields = args
            .get("fields")
            .and_then(JsonValue::as_str)
            .unwrap_or_default();
        let hide_holder = args.get("withhold_holder").and_then(JsonValue::as_bool) == Some(true);
        let requested_clearance = args
            .get("clearance")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let has_foreign_grant = grants.contains("lease(foreign_text)");

        match self.leases.get(lease_id) {
            Some(rec) => {
                let cleared = requested_clearance && (has_foreign_grant || rec.holder == principal);
                let data = Self::lease_to_json(rec, fields, cleared && !hide_holder, hide_holder);
                self.ok_envelope(surface, "show", principal, data, false)
            }
            None => self.err_envelope(
                surface,
                "show",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "requested lease identifier was not found",
                "none",
                false,
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_revoke(
        &mut self,
        surface: &str,
        principal: &str,
        session: &str,
        epoch: u64,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
        req_require_approval: bool,
    ) -> JsonValue {
        if !grants.contains("lease(revoke)") {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "missing required lease(revoke) capability grant",
                "none",
                false,
            );
        }
        let Some(lease_id) = args.get("lease").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing required argument lease",
                "none",
                false,
            );
        };
        let Some(tok_val) = args.get("expected_token") else {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing required argument expected_token",
                "none",
                false,
            );
        };
        let expected_token = match decode_strict_u64(tok_val, "expected_token") {
            Ok(v) => v,
            Err(_) => {
                return self.err_envelope(
                    surface,
                    "revoke",
                    principal,
                    2,
                    "usage",
                    "INVALID_WIRE_TYPE",
                    "expected_token must be a quoted canonical u64 decimal string",
                    "none",
                    false,
                );
            }
        };
        let Some(reason) = args
            .get("reason")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.trim().is_empty())
        else {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "provide a nonempty reason",
                "none",
                false,
            );
        };
        let key_expires_ms = match args.get("key_ttl").and_then(JsonValue::as_str) {
            None => None,
            Some(kt) => match duration_ms(kt).and_then(|d| self.now_ms.checked_add(d)) {
                Some(exp) if exp < END_MS => Some(exp),
                _ => {
                    return self.err_envelope(
                        surface,
                        "revoke",
                        principal,
                        2,
                        "usage",
                        "INVALID_ARGUMENT",
                        "key_ttl must be a valid positive duration string",
                        "none",
                        false,
                    );
                }
            },
        };
        let challenge_ttl_ms = match args.get("challenge_ttl").and_then(JsonValue::as_str) {
            None => DEFAULT_CHALLENGE_TTL_MS,
            Some(ct) => match duration_ms(ct) {
                Some(d) => d,
                None => {
                    return self.err_envelope(
                        surface,
                        "revoke",
                        principal,
                        2,
                        "usage",
                        "INVALID_ARGUMENT",
                        "challenge_ttl must be a valid positive duration string",
                        "none",
                        false,
                    );
                }
            },
        };
        let key = match self.mutation_key(surface, "revoke", principal, session, epoch, args) {
            Ok(key) => key,
            Err(error) => return error,
        };

        let payload_digest = sha256_hex(
            jobj(vec![
                ("method", jstr("revoke")),
                ("interface_major", jstr(INTERFACE_MAJOR)),
                ("mode", jstr(self.embedding)),
                ("session", jstr(session)),
                ("epoch", jstr(&epoch.to_string())),
                ("principal", jstr(principal)),
                ("lease", jstr(lease_id)),
                ("expected_token", jstr(&expected_token.to_string())),
                ("reason", jstr(reason)),
                ("dry_run", JsonValue::Bool(key.is_none())),
            ])
            .to_canonical_string()
            .as_bytes(),
        );
        if let Some(existing) = key.as_ref().and_then(|k| self.idempotency.get(k)).cloned() {
            if self.key_entry_expired(&existing) {
                return self.err_envelope(
                    surface,
                    "revoke",
                    principal,
                    7,
                    "unavailable",
                    "KEY_EXPIRED",
                    "saved key retention window expired after lease handoff completed",
                    "none",
                    false,
                );
            }
            if existing.request_hash != payload_digest {
                return self.err_envelope(
                    surface,
                    "revoke",
                    principal,
                    4,
                    "conflict",
                    "IDEMPOTENCY_CONFLICT",
                    "idempotency key reused with a changed revoke payload",
                    "none",
                    false,
                );
            }
            return self.ok_envelope(surface, "revoke", principal, existing.response, true);
        }

        let approval_id = args.get("approval_id").and_then(JsonValue::as_str);
        let approval_token = args.get("approval_token").and_then(JsonValue::as_str);
        let approval_gated = self.require_r2_approval
            || req_require_approval
            || approval_id.is_some()
            || approval_token.is_some();

        // Validate approval BEFORE mutating lease state if live and approval-gated.
        let mut consumed_approval_id: Option<String> = None;
        if let Some(op_key) = &key
            && approval_gated
        {
            match (approval_id, approval_token) {
                (None, None) => {
                    // Check lease existence/fence before issuing a challenge.
                    match self.leases.get(lease_id) {
                        None => {
                            return self.err_envelope(
                                surface,
                                "revoke",
                                principal,
                                3,
                                "not_found",
                                "NOT_FOUND",
                                "lease identifier not found for revoke",
                                "none",
                                false,
                            );
                        }
                        Some(rec) if rec.fenced || rec.token != expected_token => {
                            return self.err_envelope(
                                surface,
                                "revoke",
                                principal,
                                4,
                                "conflict",
                                "STALE_FENCE",
                                "expected_token does not match current lease fence",
                                "none",
                                false,
                            );
                        }
                        Some(_) => {}
                    }
                    // Reuse an existing live Pending challenge for the same exact request if present.
                    if let Some(existing_ch) = self.approvals.values().find(|a| {
                        a.state == ApprovalState::Pending
                            && a.expires_ms > self.now_ms
                            && a.principal == principal
                            && a.session == session
                            && a.epoch == epoch
                            && a.method == "revoke"
                            && a.mode == self.embedding
                            && a.idempotency_key == op_key.key
                            && a.request_hash == payload_digest
                    }) {
                        let cid = existing_ch.challenge_id.clone();
                        let exp = existing_ch.expires_ms;
                        return self.err_envelope_with_meta(
                            surface,
                            "revoke",
                            principal,
                            91,
                            "challenge",
                            "APPROVAL_REQUIRED",
                            "R2 lease revoke requires explicit warden approval",
                            "none",
                            false,
                            vec![
                                ("challenge_id", jstr(&cid)),
                                ("challenge_expires_ms", jstr(&exp.to_string())),
                            ],
                        );
                    }
                    let snapshot = self.clone();
                    let cid = format!("chg-{:04}", self.next_challenge);
                    self.next_challenge += 1;
                    let expires_ms = self.now_ms.saturating_add(challenge_ttl_ms).min(END_MS - 1);
                    let rec = ApprovalRecord {
                        challenge_id: cid.clone(),
                        principal: principal.into(),
                        session: session.into(),
                        epoch,
                        interface_major: INTERFACE_MAJOR.into(),
                        method: "revoke".into(),
                        mode: self.embedding.into(),
                        idempotency_key: op_key.key.clone(),
                        request_hash: payload_digest.clone(),
                        created_ms: self.now_ms,
                        expires_ms,
                        state: ApprovalState::Pending,
                        approver: None,
                        approval_token: None,
                        consumed_by_key: None,
                    };
                    self.approvals.insert(cid.clone(), rec);
                    if let Err(err_reply) =
                        self.persist_or_rollback(snapshot, surface, "revoke", principal)
                    {
                        return err_reply;
                    }
                    return self.err_envelope_with_meta(
                        surface,
                        "revoke",
                        principal,
                        91,
                        "challenge",
                        "APPROVAL_REQUIRED",
                        "R2 lease revoke requires explicit warden approval",
                        "none",
                        false,
                        vec![
                            ("challenge_id", jstr(&cid)),
                            ("challenge_expires_ms", jstr(&expires_ms.to_string())),
                        ],
                    );
                }
                (Some(aid), Some(atok)) => {
                    let Some(mut approval) = self.approvals.get(aid).cloned() else {
                        return self.err_envelope(
                            surface,
                            "revoke",
                            principal,
                            5,
                            "denied",
                            "APPROVAL_INVALID",
                            "unknown approval challenge identifier",
                            "none",
                            false,
                        );
                    };
                    if approval.principal != principal
                        || approval.session != session
                        || approval.epoch != epoch
                        || approval.interface_major != INTERFACE_MAJOR
                        || approval.method != "revoke"
                        || approval.mode != self.embedding
                        || approval.request_hash != payload_digest
                    {
                        return self.err_envelope(
                            surface,
                            "revoke",
                            principal,
                            5,
                            "denied",
                            "APPROVAL_MISMATCH",
                            "approval does not match request target, payload, session, epoch or mode",
                            "none",
                            false,
                        );
                    }
                    if matches!(
                        approval.state,
                        ApprovalState::Pending | ApprovalState::Approved
                    ) && self.now_ms >= approval.expires_ms
                    {
                        let snapshot = self.clone();
                        approval.state = ApprovalState::Expired;
                        if let Some(slot) = self.approvals.get_mut(aid) {
                            slot.state = ApprovalState::Expired;
                        }
                        if let Err(err_reply) =
                            self.persist_or_rollback(snapshot, surface, "revoke", principal)
                        {
                            return err_reply;
                        }
                    }
                    match approval.state {
                        ApprovalState::Pending => {
                            let cid = approval.challenge_id.clone();
                            let exp = approval.expires_ms;
                            return self.err_envelope_with_meta(
                                surface,
                                "revoke",
                                principal,
                                91,
                                "challenge",
                                "APPROVAL_REQUIRED",
                                "approval challenge is still pending",
                                "none",
                                false,
                                vec![
                                    ("challenge_id", jstr(&cid)),
                                    ("challenge_expires_ms", jstr(&exp.to_string())),
                                ],
                            );
                        }
                        ApprovalState::Denied => {
                            return self.err_envelope(
                                surface,
                                "revoke",
                                principal,
                                5,
                                "denied",
                                "APPROVAL_DENIED",
                                "approval challenge was denied",
                                "none",
                                false,
                            );
                        }
                        ApprovalState::Expired => {
                            return self.err_envelope(
                                surface,
                                "revoke",
                                principal,
                                5,
                                "denied",
                                "APPROVAL_EXPIRED",
                                "approval challenge has expired",
                                "none",
                                false,
                            );
                        }
                        ApprovalState::Consumed => {
                            return self.err_envelope(
                                surface,
                                "revoke",
                                principal,
                                4,
                                "conflict",
                                "APPROVAL_ALREADY_CONSUMED",
                                "single-use approval was already consumed by an earlier continuation",
                                "none",
                                false,
                            );
                        }
                        ApprovalState::Approved => {
                            let token_ok =
                                approval.approval_token.as_deref().is_some_and(|expected| {
                                    constant_time_eq(expected.as_bytes(), atok.as_bytes())
                                });
                            if !token_ok {
                                return self.err_envelope(
                                    surface,
                                    "revoke",
                                    principal,
                                    5,
                                    "denied",
                                    "APPROVAL_INVALID",
                                    "invalid approval token",
                                    "none",
                                    false,
                                );
                            }
                            consumed_approval_id = Some(aid.to_string());
                        }
                    }
                }
                _ => {
                    return self.err_envelope(
                        surface,
                        "revoke",
                        principal,
                        2,
                        "usage",
                        "INVALID_ARGUMENT",
                        "supply both approval_id and approval_token together",
                        "none",
                        false,
                    );
                }
            }
        }

        let Some(rec) = self.leases.get(lease_id) else {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "lease identifier not found for revoke",
                "none",
                false,
            );
        };
        if rec.fenced || rec.token != expected_token {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                4,
                "conflict",
                "STALE_FENCE",
                "expected_token does not match current lease fence",
                "none",
                false,
            );
        }

        let Some(key) = key else {
            let preview = jobj(vec![
                ("lease", jstr(lease_id)),
                ("previous", jstr(&rec.token.to_string())),
                ("advanced", jstr(&self.next_token.to_string())),
                ("handoff", jstr("SyncPending")),
            ]);
            return self.preview_envelope(surface, "revoke", principal, preview);
        };

        let snapshot = self.clone();
        let Some(rec) = self.leases.get_mut(lease_id) else {
            return self.err_envelope(
                surface,
                "revoke",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "lease identifier not found for revoke",
                "none",
                false,
            );
        };
        let previous = rec.token;
        rec.fence(&mut self.next_token);
        let advanced = rec.token;
        self.effect_dispatches += 1;
        self.revoke_dispatches += 1;

        if let Some(aid) = &consumed_approval_id
            && let Some(approval) = self.approvals.get_mut(aid)
        {
            approval.state = ApprovalState::Consumed;
            approval.consumed_by_key = Some(key.key.clone());
        }

        let receipt = jobj(vec![
            ("lease", jstr(lease_id)),
            ("previous", jstr(&previous.to_string())),
            ("advanced", jstr(&advanced.to_string())),
            ("handoff", jstr("SyncPending")),
        ]);
        self.idempotency.insert(
            key,
            IdemEntry {
                request_hash: payload_digest,
                response: receipt.clone(),
                lease_snapshot: None,
                key_expires_ms,
                consumed_approval_id,
                effect_dispatch_seq: self.effect_dispatches,
            },
        );
        if let Err(err_reply) = self.persist_or_rollback(snapshot, surface, "revoke", principal) {
            return err_reply;
        }
        self.ok_envelope(surface, "revoke", principal, receipt, false)
    }

    fn handle_approve_challenge(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        if !grants.contains("warden(approve)") {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "missing required warden(approve) capability grant",
                "none",
                false,
            );
        }
        let Some(challenge_id) = args.get("challenge_id").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing challenge_id",
                "none",
                false,
            );
        };
        let Some(decision) = args
            .get("decision")
            .and_then(JsonValue::as_str)
            .filter(|d| matches!(*d, "approve" | "deny"))
        else {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "decision must be approve or deny",
                "none",
                false,
            );
        };
        let Some(rec) = self.approvals.get(challenge_id).cloned() else {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "challenge identifier not found",
                "none",
                false,
            );
        };
        if rec.principal == principal {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                5,
                "denied",
                "SELF_APPROVAL_FORBIDDEN",
                "requester cannot approve their own challenge",
                "none",
                false,
            );
        }
        if self.now_ms >= rec.expires_ms {
            let snapshot = self.clone();
            if let Some(a) = self.approvals.get_mut(challenge_id) {
                a.state = ApprovalState::Expired;
            }
            if let Err(err_reply) =
                self.persist_or_rollback(snapshot, surface, "approve_challenge", principal)
            {
                return err_reply;
            }
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                4,
                "conflict",
                "CHALLENGE_EXPIRED",
                "challenge expired before approval",
                "none",
                false,
            );
        }
        if rec.state != ApprovalState::Pending {
            return self.err_envelope(
                surface,
                "approve_challenge",
                principal,
                4,
                "conflict",
                "CHALLENGE_ALREADY_DECIDED",
                "challenge was already decided",
                "none",
                false,
            );
        }
        let snapshot = self.clone();
        let token = if decision == "approve" {
            Some(self.sign_approval(&rec))
        } else {
            None
        };
        if let Some(a) = self.approvals.get_mut(challenge_id) {
            a.state = if decision == "approve" {
                ApprovalState::Approved
            } else {
                ApprovalState::Denied
            };
            a.approver = Some(principal.into());
            a.approval_token = token.clone();
        }
        if let Err(err_reply) =
            self.persist_or_rollback(snapshot, surface, "approve_challenge", principal)
        {
            return err_reply;
        }
        let mut fields = vec![
            ("challenge_id", jstr(challenge_id)),
            ("decision", jstr(decision)),
            ("expires_ms", jstr(&rec.expires_ms.to_string())),
        ];
        if let Some(tok) = token {
            fields.push(("approval_token", jstr(&tok)));
        }
        self.ok_envelope(surface, "approve_challenge", principal, jobj(fields), false)
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_batch(
        &mut self,
        surface: &str,
        principal: &str,
        session: &str,
        epoch: u64,
        outer_mac: Option<&str>,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        let Some(ops) = args.get("operations").and_then(JsonValue::as_array) else {
            return self.err_envelope(
                surface,
                "batch",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "batch requires a non-empty operations array",
                "none",
                false,
            );
        };
        if ops.is_empty() {
            return self.err_envelope(
                surface,
                "batch",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "batch operations array must not be empty",
                "none",
                false,
            );
        }
        // Pre-validate batch item structure BEFORE executing any item so a malformed
        // trailing item never returns `wrote="none"` after earlier items mutated state.
        let mut parsed_ops = Vec::with_capacity(ops.len());
        for op in ops {
            let Some(op_map) = op.as_object().cloned() else {
                return self.err_envelope(
                    surface,
                    "batch",
                    principal,
                    2,
                    "usage",
                    "INVALID_ARGUMENT",
                    "each batch item must be a JSON object",
                    "none",
                    false,
                );
            };
            if op_map.get("method").and_then(JsonValue::as_str) == Some("batch") {
                return self.err_envelope(
                    surface,
                    "batch",
                    principal,
                    2,
                    "usage",
                    "INVALID_ARGUMENT",
                    "nested batches are forbidden",
                    "none",
                    false,
                );
            }
            parsed_ops.push(op_map);
        }
        let mut results = Vec::new();
        let mut succeeded = 0usize;
        let mut failed = 0usize;
        let mut any_wrote = false;
        let mut any_unknown = false;
        for mut op_map in parsed_ops {
            let sub_method = op_map
                .get("method")
                .and_then(JsonValue::as_str)
                .unwrap_or("batch")
                .to_string();
            let sub_dry = op_map
                .get("args")
                .and_then(|v| v.get("dry_run"))
                .and_then(JsonValue::as_bool)
                == Some(true);

            let sub_reply = 'dispatch: {
                if let Some(sub_surface) = op_map.get("surface") {
                    if sub_surface.as_str() != Some(surface) {
                        break 'dispatch self.err_envelope(
                            surface,
                            &sub_method,
                            principal,
                            5,
                            "denied",
                            "PERMISSION_DENIED",
                            "batch item cannot switch transport surface",
                            "none",
                            false,
                        );
                    }
                } else {
                    op_map.insert("surface".into(), jstr(surface));
                }

                let sub_principal = match op_map.get("principal") {
                    None => principal.to_string(),
                    Some(v) => match v.as_str().filter(|s| valid_auth_token(s)) {
                        Some(s) => s.to_string(),
                        None => {
                            break 'dispatch self.err_envelope(
                                surface,
                                &sub_method,
                                principal,
                                2,
                                "usage",
                                "INVALID_REQUEST",
                                "batch item principal must be a nonempty string without control bytes",
                                "none",
                                false,
                            );
                        }
                    },
                };
                let sub_session = match op_map.get("session") {
                    None => session.to_string(),
                    Some(v) => match v.as_str().filter(|s| valid_auth_token(s)) {
                        Some(s) => s.to_string(),
                        None => {
                            break 'dispatch self.err_envelope(
                                surface,
                                &sub_method,
                                &sub_principal,
                                2,
                                "usage",
                                "INVALID_REQUEST",
                                "batch item session must be a nonempty string without control bytes",
                                "none",
                                false,
                            );
                        }
                    },
                };
                let sub_epoch = match op_map.get("epoch") {
                    None => epoch,
                    Some(JsonValue::Int(n)) if *n >= 1 => *n as u64,
                    Some(v) => match decode_strict_u64(v, "epoch") {
                        Ok(e) if e >= 1 => e,
                        _ => {
                            break 'dispatch self.err_envelope(
                                surface,
                                &sub_method,
                                &sub_principal,
                                2,
                                "usage",
                                "INVALID_REQUEST",
                                "batch item epoch must be a positive canonical integer",
                                "none",
                                false,
                            );
                        }
                    },
                };

                let same_identity =
                    sub_principal == principal && sub_session == session && sub_epoch == epoch;
                let op_has_mac = op_map.contains_key("session_mac");

                if !same_identity {
                    // Never mint a session_mac with self.session_secret or copy the outer
                    // caller's credentials onto another principal, session, or epoch.
                    if !op_has_mac {
                        break 'dispatch self.err_envelope(
                            surface,
                            &sub_method,
                            &sub_principal,
                            5,
                            "denied",
                            "STALE_SESSION_OR_EPOCH",
                            "batch item with different principal, session, or epoch must supply its own valid session_mac",
                            "none",
                            false,
                        );
                    }
                    op_map
                        .entry("principal".into())
                        .or_insert_with(|| jstr(&sub_principal));
                    op_map
                        .entry("session".into())
                        .or_insert_with(|| jstr(&sub_session));
                    op_map
                        .entry("epoch".into())
                        .or_insert_with(|| jstr(&sub_epoch.to_string()));
                    // A cross-principal item cannot inherit the outer caller's grants.
                    op_map
                        .entry("grants".into())
                        .or_insert_with(|| JsonValue::Array(Vec::new()));
                } else {
                    op_map
                        .entry("principal".into())
                        .or_insert_with(|| jstr(principal));
                    op_map
                        .entry("session".into())
                        .or_insert_with(|| jstr(session));
                    op_map
                        .entry("epoch".into())
                        .or_insert_with(|| jstr(&epoch.to_string()));
                    // Forward the caller's already-verified outer MAC only for the same
                    // authenticated identity and only when the item did not supply one.
                    if !op_has_mac && let Some(mac) = outer_mac {
                        op_map.insert("session_mac".into(), jstr(mac));
                    }
                    if let Some(sub_grants_val) = op_map.get("grants") {
                        let Some(arr) = sub_grants_val.as_array() else {
                            break 'dispatch self.err_envelope(
                                surface,
                                &sub_method,
                                principal,
                                2,
                                "usage",
                                "INVALID_REQUEST",
                                "batch item grants must be a JSON array of strings",
                                "none",
                                false,
                            );
                        };
                        for g in arr {
                            let Some(gs) = g.as_str() else {
                                break 'dispatch self.err_envelope(
                                    surface,
                                    &sub_method,
                                    principal,
                                    2,
                                    "usage",
                                    "INVALID_REQUEST",
                                    "batch item grants must contain strings",
                                    "none",
                                    false,
                                );
                            };
                            if !grants.contains(gs) {
                                break 'dispatch self.err_envelope(
                                    surface,
                                    &sub_method,
                                    principal,
                                    5,
                                    "denied",
                                    "PERMISSION_DENIED",
                                    "batch item cannot escalate grants beyond outer caller",
                                    "none",
                                    false,
                                );
                            }
                        }
                    } else {
                        op_map.insert(
                            "grants".into(),
                            JsonValue::Array(grants.iter().map(|g| jstr(g)).collect()),
                        );
                    }
                }
                self.handle_request(&JsonValue::Object(op_map))
            };
            let ok = sub_reply.get("ok").and_then(JsonValue::as_bool) == Some(true);
            let exit = reply_exit(&sub_reply).unwrap_or(16);
            if ok {
                succeeded += 1;
                if matches!(
                    sub_method.as_str(),
                    "acquire" | "revoke" | "approve_challenge" | "complete_sync" | "compact"
                ) && !sub_dry
                {
                    any_wrote = true;
                }
            } else {
                failed += 1;
                if exit == 11 {
                    any_unknown = true;
                }
            }
            results.push(sub_reply);
        }
        if any_unknown {
            return self.err_envelope_with_meta(
                surface,
                "batch",
                principal,
                11,
                "unknown_outcome",
                "BATCH_UNKNOWN_OUTCOME",
                "one or more batch items ended with unknown dispatch outcome; reconcile by saved key",
                "unknown",
                false,
                vec![
                    ("batch_succeeded", JsonValue::Int(succeeded as i64)),
                    ("batch_failed", JsonValue::Int(failed as i64)),
                ],
            );
        }
        if failed > 0 && succeeded > 0 {
            let wrote = if any_wrote { "partial" } else { "none" };
            return self.err_envelope_with_meta(
                surface,
                "batch",
                principal,
                10,
                "partial",
                "PARTIAL_BATCH",
                "batch partially succeeded; inspect per-operation status before acting",
                wrote,
                false,
                vec![
                    ("batch_succeeded", JsonValue::Int(succeeded as i64)),
                    ("batch_failed", JsonValue::Int(failed as i64)),
                ],
            );
        }
        if failed > 0 {
            let all_denied = results.iter().all(|r| reply_exit(r) == Some(5));
            let all_internal = results.iter().all(|r| reply_exit(r) == Some(16));
            let (exit_code, class, code, msg) = if all_denied {
                (
                    5,
                    "denied",
                    "BATCH_DENIED",
                    "all operations in batch were denied without mutation",
                )
            } else if all_internal {
                (
                    16,
                    "internal",
                    "PERSIST_STORE_FAILED",
                    "all operations in batch failed due to internal persistence failure",
                )
            } else {
                (
                    4,
                    "conflict",
                    "BATCH_ALL_FAILED",
                    "all operations in batch were refused without mutation",
                )
            };
            return self.err_envelope_with_meta(
                surface,
                "batch",
                principal,
                exit_code,
                class,
                code,
                msg,
                "none",
                false,
                vec![
                    ("batch_succeeded", JsonValue::Int(0)),
                    ("batch_failed", JsonValue::Int(failed as i64)),
                ],
            );
        }
        self.ok_envelope(
            surface,
            "batch",
            principal,
            jobj(vec![
                ("succeeded", JsonValue::Int(succeeded as i64)),
                ("failed", JsonValue::Int(0)),
                ("results", JsonValue::Array(results)),
            ]),
            false,
        )
    }

    fn handle_compact(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
    ) -> JsonValue {
        if !grants.contains("lease(admin)") && !grants.contains("warden(compact)") {
            return self.err_envelope(
                surface,
                "compact",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "missing lease(admin) or warden(compact) grant",
                "none",
                false,
            );
        }
        let (compacted_keys, retained_keys, retained_leases, retained_fences) =
            match self.compact_store() {
                Ok(counts) => counts,
                Err(err) => {
                    return self.err_envelope(
                        surface,
                        "compact",
                        principal,
                        16,
                        "internal",
                        "PERSIST_STORE_FAILED",
                        &format!("failed to persist durable lease store: {err}"),
                        "none",
                        false,
                    );
                }
            };
        self.ok_envelope(
            surface,
            "compact",
            principal,
            jobj(vec![
                ("compacted_keys", JsonValue::Int(compacted_keys as i64)),
                ("retained_keys", JsonValue::Int(retained_keys as i64)),
                ("retained_leases", JsonValue::Int(retained_leases as i64)),
                ("retained_fences", JsonValue::Int(retained_fences as i64)),
            ]),
            false,
        )
    }

    fn handle_complete_sync(
        &mut self,
        surface: &str,
        principal: &str,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        if principal != "mount-daemon" || surface != "ipc" {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                5,
                "denied",
                "PERMISSION_DENIED",
                "only the mount participant can complete a lease handoff",
                "none",
                false,
            );
        }
        let Some(failed) = args
            .get("failed")
            .and_then(JsonValue::as_bool)
            .filter(|_| args.len() == 2)
        else {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "expected a boolean sync outcome",
                "none",
                false,
            );
        };
        let Some(lease_id) = args.get("lease").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing lease id",
                "none",
                false,
            );
        };
        let Some(rec) = self.leases.get(lease_id) else {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "lease id not found",
                "none",
                false,
            );
        };
        if !rec.fenced || rec.handoff != "SyncPending" {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                4,
                "conflict",
                "INVALID_HANDOFF_STATE",
                "complete_sync requires a fenced lease in SyncPending state",
                "none",
                false,
            );
        }
        let snapshot = self.clone();
        let outcome = if failed { "Failed" } else { "Ready" };
        let Some(rec) = self.leases.get_mut(lease_id) else {
            return self.err_envelope(
                surface,
                "complete_sync",
                principal,
                3,
                "not_found",
                "NOT_FOUND",
                "lease id not found",
                "none",
                false,
            );
        };
        rec.handoff = outcome.to_string();
        if outcome == "Ready" {
            self.by_path.remove(&rec.path);
        }
        if let Err(err_reply) =
            self.persist_or_rollback(snapshot, surface, "complete_sync", principal)
        {
            return err_reply;
        }
        let data = jobj(vec![("lease", jstr(lease_id)), ("handoff", jstr(outcome))]);
        self.ok_envelope(surface, "complete_sync", principal, data, false)
    }

    fn handle_check_write(
        &mut self,
        surface: &str,
        principal: &str,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        let Some(lease_id) = args.get("lease").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "check_write",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing lease id",
                "none",
                false,
            );
        };
        let Some(tok_val) = args.get("token") else {
            return self.err_envelope(
                surface,
                "check_write",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing token",
                "none",
                false,
            );
        };
        let Ok(tok) = decode_strict_u64(tok_val, "token") else {
            return self.err_envelope(
                surface,
                "check_write",
                principal,
                2,
                "usage",
                "INVALID_WIRE_TYPE",
                "token must be quoted u64 decimal string",
                "none",
                false,
            );
        };
        match self.leases.get(lease_id) {
            Some(rec) if !rec.fenced && rec.token == tok && rec.holder == principal => {
                let data = jobj(vec![("authorized", JsonValue::Bool(true))]);
                self.ok_envelope(surface, "check_write", principal, data, false)
            }
            _ => self.err_envelope(
                surface,
                "check_write",
                principal,
                4,
                "conflict",
                "STALE_FENCE",
                "stale or fenced token cannot authorize writes",
                "none",
                false,
            ),
        }
    }
}

fn send_hosted_rpc(sock_path: &Path, request: &JsonValue) -> Result<JsonValue, String> {
    let stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to hosted socket {}: {e}",
            sock_path.display()
        )
    })?;
    exchange_lease(stream, request)
}

pub(crate) fn exchange_lease(
    mut stream: UnixStream,
    request: &JsonValue,
) -> Result<JsonValue, String> {
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .map_err(|e| format!("socket timeout setup failed: {e}"))?;
    let line = format!("{}\n", request.to_canonical_string());
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("socket write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("socket flush failed: {e}"))?;
    let mut reader = BufReader::new(stream).take(1 << 20);
    let mut reply = String::new();
    reader
        .read_line(&mut reply)
        .map_err(|e| format!("socket read failed: {e}"))?;
    if !reply.ends_with('\n') {
        return Err("incomplete or oversized lease reply".into());
    }
    parse_json(reply.trim()).map_err(|e| format!("invalid reply JSON from hosted service: {e}"))
}

/// One request sent to the hosted service and the completion it returned, if any.
#[derive(Clone, Debug)]
pub struct Exchange {
    pub request: JsonValue,
    pub response: Option<JsonValue>,
}

/// Send `request` and record the exchange for the transcript comparison.
fn rpc(
    exchanges: &mut Vec<Exchange>,
    sock_path: &Path,
    request: &JsonValue,
) -> Result<JsonValue, String> {
    let response = send_hosted_rpc(sock_path, request)?;
    exchanges.push(Exchange {
        request: request.clone(),
        response: Some(response.clone()),
    });
    Ok(response)
}

/// Judge a hosted transcript on its own (`fos-jdt`).
///
/// Every surface must carry a nonzero denominator. Every invocation must have
/// exactly its own completion: the receipt must name the request's surface
/// and method, and the service's request ids must run without a gap, so a
/// dropped or swapped completion fails. Every receipt must be typed `Hosted`,
/// never `Simulated`. Returns the exchange count per surface.
pub fn compare_hosted_transcript(exchanges: &[Exchange]) -> Result<BTreeMap<String, i64>, String> {
    let mut counts: BTreeMap<String, i64> = ["ipc", "mcp", "cli"]
        .iter()
        .map(|s| (s.to_string(), 0))
        .collect();
    for exchange in exchanges {
        let Some(count) = exchange
            .request
            .get("surface")
            .and_then(JsonValue::as_str)
            .and_then(|surface| counts.get_mut(surface))
        else {
            return Err("request names no recognized surface".into());
        };
        *count += 1;
    }
    if let Some((surface, _)) = counts.iter().find(|(_, n)| **n == 0) {
        return Err(format!("surface {surface} has a zero test denominator"));
    }
    for (i, exchange) in exchanges.iter().enumerate() {
        let sent = |key: &str| exchange.request.get(key).and_then(JsonValue::as_str);
        let (Some(surface), Some(method)) = (sent("surface"), sent("method")) else {
            return Err(format!("exchange {i}: request names no surface or method"));
        };
        let Some(response) = &exchange.response else {
            return Err(format!(
                "exchange {i}: dropped completion for {surface} {method}"
            ));
        };
        let Some(meta) = response.get("meta") else {
            return Err(format!("exchange {i}: completion carries no receipt"));
        };
        let field = |key: &str| meta.get(key).and_then(JsonValue::as_str).unwrap_or("");
        if field("surface") != surface || field("schema") != format!("fos.lease.{method}.v1") {
            return Err(format!(
                "exchange {i}: swapped invocation: sent {surface} {method}, completion is {} {}",
                field("surface"),
                field("schema")
            ));
        }
        if field("embedding") != "Hosted" {
            return Err(format!(
                "exchange {i}: receipt typed {:?}, not Hosted",
                field("embedding")
            ));
        }
        if field("request_id") != format!("req-{:06}", i + 1) {
            return Err(format!(
                "exchange {i}: dropped completion between request ids"
            ));
        }
        if field("request_digest") != request_digest(&exchange.request)
            || sent("principal") != Some(field("principal"))
        {
            return Err(format!("exchange {i}: mismatched request binding"));
        }
        if crate::contract_kit::validate_agent_envelope(response, &[]).is_err() {
            return Err(format!("exchange {i}: invalid completion envelope"));
        }
        if let Some(data) = response.get("data") {
            if response.get("ok").and_then(JsonValue::as_bool) == Some(true) {
                if field("data_hash") != sha256_hex(data.to_canonical_string().as_bytes()) {
                    return Err(format!("exchange {i}: invalid completion digest"));
                }
            } else if data != &JsonValue::Null {
                return Err(format!("exchange {i}: unexpected refusal data"));
            }
        }
    }
    Ok(counts)
}

const ACCEPT_IDLE_MIN: Duration = Duration::from_micros(200);
const ACCEPT_IDLE_MAX: Duration = Duration::from_millis(10);
const STREAM_IO_TIMEOUT: Duration = Duration::from_secs(5);

fn bind_sample_listener(sock_path: &Path) -> Result<UnixListener, String> {
    if sock_path.exists() {
        return Err(format!(
            "refusing to bind over existing socket path {}",
            sock_path.display()
        ));
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("failed to bind UnixListener {}: {e}", sock_path.display()))?;
    if let Err(e) = fs::set_permissions(sock_path, fs::Permissions::from_mode(0o600)) {
        let left = fs::remove_file(sock_path)
            .map_or_else(|e| format!("; it is still there: {e}"), |()| String::new());
        return Err(format!(
            "failed to set 0600 permissions on socket {}: {e}{left}",
            sock_path.display()
        ));
    }
    if let Err(e) = listener.set_nonblocking(true) {
        let left = fs::remove_file(sock_path)
            .map_or_else(|e| format!("; it is still there: {e}"), |()| String::new());
        return Err(format!(
            "failed to set nonblocking on socket {}: {e}{left}",
            sock_path.display()
        ));
    }
    Ok(listener)
}

/// Accept the next peer until `stop` is raised, sleeping with bounded backoff
/// so an idle server does not spin a CPU. Restores blocking mode and read/write
/// timeouts on every accepted stream (macOS inherits `O_NONBLOCK` from the listener).
fn accept_sample_stream(
    listener: &UnixListener,
    stop: &AtomicBool,
    idle: &mut Duration,
    mut on_tick: impl FnMut(),
) -> Option<UnixStream> {
    loop {
        on_tick();
        if stop.load(Ordering::Acquire) {
            return None;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                *idle = ACCEPT_IDLE_MIN;
                if stop.load(Ordering::Acquire) {
                    return None;
                }
                if stream.set_nonblocking(false).is_err()
                    || stream.set_read_timeout(Some(STREAM_IO_TIMEOUT)).is_err()
                    || stream.set_write_timeout(Some(STREAM_IO_TIMEOUT)).is_err()
                {
                    continue;
                }
                return Some(stream);
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if stop.load(Ordering::Acquire) {
                    return None;
                }
                thread::sleep(*idle);
                *idle = (*idle * 2).min(ACCEPT_IDLE_MAX);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => {
                if stop.load(Ordering::Acquire) {
                    return None;
                }
                thread::sleep(ACCEPT_IDLE_MAX);
            }
        }
    }
}

fn reap_finished_workers(workers: &mut Vec<thread::JoinHandle<()>>) {
    let mut i = 0;
    while i < workers.len() {
        if workers[i].is_finished() {
            let w = workers.swap_remove(i);
            if w.join().is_err() {
                eprintln!("hosted sample: the worker of a connection panicked");
            }
        } else {
            i += 1;
        }
    }
}

pub struct ServerGuard {
    stopping: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        // Only the local lifetime owner sets the shutdown flag; the listener
        // polls non-blockingly, so shutdown never touches or connects to a
        // socket path that may have been unlinked or replaced by another owner.
        self.stopping.store(true, Ordering::Release);
        if let Some(h) = self.handle.take()
            && h.join().is_err()
        {
            eprintln!("hosted sample: the server panicked");
        }
    }
}

/// Run the integrated hosted `fos.lease@1` sample over a real Unix-domain socket
/// across IPC, MCP, and CLI surfaces (`fos-jdt`).
pub fn run_hosted_sample(sock_path: &Path) -> Result<JsonValue, String> {
    run_hosted_sample_transcript(sock_path).map(|(report, _)| report)
}

/// Keep one G1 store alive across independent clients. The counter observes
/// submitted live frames including duplicates, separately from effect count.
pub fn start_lease_sample(sock_path: &Path) -> Result<(ServerGuard, Arc<AtomicU64>), String> {
    start_sample(sock_path, false)
}

pub const SAMPLE_PRINCIPAL: &str = "agent/BlueStork";

/// The foreground fixture only exposes CLI operations for one caller.
/// The transcript harness separately models mount events and multiple peers.
pub fn start_cli_lease_sample(sock_path: &Path) -> Result<ServerGuard, String> {
    start_sample(sock_path, true).map(|(guard, _)| guard)
}

/// Configuration for launching a Hosted `fos.lease@1` Unix-domain socket service.
#[derive(Clone, Debug, Default)]
pub struct SampleServerConfig {
    pub cli_only: bool,
    pub store_path: Option<PathBuf>,
    pub counter_path: Option<PathBuf>,
    pub require_r2_approval: bool,
    pub require_session_auth: bool,
    pub session: Option<String>,
    pub extra_sessions: Vec<String>,
    pub epoch: Option<u64>,
    pub session_secret: Option<String>,
    pub clock_ms: Option<u64>,
    pub concurrent: bool,
}

/// Start a configured Hosted `fos.lease@1` service over a real Unix-domain socket
/// with optional durable store, external dispatch counter, signed approvals, and
/// authenticated sessions/epochs (`fos-j48qh` / `fos-g4bbx`).
pub fn start_lease_sample_configured(
    sock_path: &Path,
    config: SampleServerConfig,
) -> Result<(ServerGuard, Arc<AtomicU64>), String> {
    start_sample_with_config(sock_path, config)
}

// Never silently discard an outer dry_run or a misspelled control.
fn valid_sample_frame(req: &JsonValue) -> bool {
    req.as_object().is_some_and(|frame| {
        frame.keys().all(|k| {
            matches!(
                k.as_str(),
                "surface"
                    | "method"
                    | "principal"
                    | "args"
                    | "grants"
                    | "drop_reply"
                    | "drop_reply_on_commit"
                    | "wire_protocol"
                    | "session"
                    | "epoch"
                    | "session_mac"
                    | "mode"
                    | "require_approval"
                    | "simulate_deadline"
                    | "cancel_before_dispatch"
                    | "cancel_after_dispatch"
                    | "request_id"
                    | "op_id"
            )
        })
    }) && [
        "drop_reply",
        "drop_reply_on_commit",
        "require_approval",
        "simulate_deadline",
        "cancel_before_dispatch",
        "cancel_after_dispatch",
    ]
    .iter()
    .all(|k| req.get(k).is_none_or(|v| v.as_bool().is_some()))
        && ["wire_protocol", "session", "session_mac", "mode"]
            .iter()
            .all(|k| req.get(k).is_none_or(|v| v.as_str().is_some()))
        && ["request_id", "op_id"].iter().all(|k| {
            req.get(k)
                .is_none_or(|v| v.as_str().is_some_and(valid_auth_token))
        })
}

fn allowed_cli_request(req: &JsonValue) -> bool {
    if !valid_sample_frame(req)
        || req.get("principal").and_then(JsonValue::as_str) != Some(SAMPLE_PRINCIPAL)
        || req.get("surface").and_then(JsonValue::as_str) != Some("cli")
    {
        return false;
    }
    let Some(args) = req.get("args").and_then(JsonValue::as_object) else {
        return false;
    };
    let Some(grants) = req.get("grants").and_then(JsonValue::as_array) else {
        return false;
    };
    let only = |names: &[&str]| args.keys().all(|k| names.contains(&k.as_str()));
    let text = |name: &str| {
        args.get(name)
            .and_then(JsonValue::as_str)
            .is_some_and(valid_auth_token)
    };
    let dry_run = args.get("dry_run").and_then(JsonValue::as_bool) == Some(true);
    let key = text("idempotency_key");
    match req.get("method").and_then(JsonValue::as_str) {
        Some(method @ ("list" | "show")) => {
            grants.is_empty()
                && ["clearance", "withhold_holder"]
                    .iter()
                    .all(|k| args.get(*k).is_none_or(|v| v.as_bool().is_some()))
                && args.get("fields").is_none_or(|v| {
                    v.as_str().is_some_and(|s| {
                        s.split(',').all(|f| {
                            matches!(
                                f,
                                "id" | "target"
                                    | "holder"
                                    | "token"
                                    | "expires"
                                    | "path"
                                    | "reason"
                            )
                        })
                    })
                })
                && if method == "show" {
                    only(&["id", "fields", "clearance", "withhold_holder"]) && text("id")
                } else {
                    only(&["holder", "fields", "clearance", "withhold_holder"])
                        && (!args.contains_key("holder") || text("holder"))
                }
        }
        Some("status") => {
            grants == [jstr("dir(lease)")]
                && key
                && args.get("operation").and_then(JsonValue::as_str) == Some("acquire")
                && only(&[
                    "operation",
                    "idempotency_key",
                    "withhold_holder",
                    "clearance",
                ])
        }
        Some("acquire") => {
            grants == [jstr("dir(lease)")]
                && (dry_run || key)
                && only(&[
                    "dir",
                    "rel_path",
                    "reason",
                    "ttl",
                    "dry_run",
                    "idempotency_key",
                ])
                && args.get("dir").and_then(JsonValue::as_str) == Some("workspace")
                && text("reason")
                && args.get("dry_run").and_then(JsonValue::as_bool).is_some()
        }
        Some("revoke") => {
            grants == [jstr("lease(revoke)")]
                && dry_run
                && only(&["lease", "expected_token", "reason", "dry_run"])
                && text("reason")
        }
        _ => false,
    }
}

fn start_sample(sock_path: &Path, cli_only: bool) -> Result<(ServerGuard, Arc<AtomicU64>), String> {
    start_sample_with_config(
        sock_path,
        SampleServerConfig {
            cli_only,
            ..SampleServerConfig::default()
        },
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_one_connection(
    mut stream: UnixStream,
    state_lock: &Mutex<LeaseState>,
    delivered: &AtomicU64,
    opaque: &AtomicU64,
    observed: &AtomicU64,
    cli_only: bool,
    clock_anchor: Option<(Instant, Duration)>,
) {
    let mut line = String::new();
    let timeout = Some(STREAM_IO_TIMEOUT);
    if stream.set_nonblocking(false).is_err()
        || stream.set_read_timeout(timeout).is_err()
        || stream.set_write_timeout(timeout).is_err()
    {
        return;
    }
    let Ok(cloned) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::new(cloned).take(1 << 20);
    if reader.read_line(&mut line).is_err() || !line.ends_with('\n') || line.trim().is_empty() {
        return;
    }
    let trimmed = line.trim();
    let mut drop_reply = false;
    let reply = {
        let Ok(mut state) = state_lock.lock() else {
            return;
        };
        let dispatches_before = (
            state.effect_dispatches,
            state.acquire_dispatches,
            state.revoke_dispatches,
            state.epoch,
        );
        let mut reply = match parse_json(trimmed) {
            Ok(req) if cli_only && !allowed_cli_request(&req) => {
                let mut r = state.err_envelope(
                    "cli",
                    "unavailable",
                    SAMPLE_PRINCIPAL,
                    5,
                    "denied",
                    "PERMISSION_DENIED",
                    "outside the foreground sample session",
                    "none",
                    false,
                );
                echo_request_id(&req, &mut r);
                r
            }
            Ok(req) => {
                if let Some((start, epoch_base)) = clock_anchor {
                    let now = epoch_base
                        .checked_add(start.elapsed())
                        .and_then(|d| u64::try_from(d.as_millis()).ok());
                    if now.is_none_or(|t| state.advance_to_ms(t).is_err()) {
                        // No access or grant with an unverifiable clock.
                        return;
                    }
                }
                if matches!(
                    req.get("method").and_then(JsonValue::as_str),
                    Some("acquire" | "revoke")
                ) && req
                    .get("args")
                    .and_then(|v| v.get("dry_run"))
                    .and_then(JsonValue::as_bool)
                    != Some(true)
                {
                    observed.fetch_add(1, Ordering::SeqCst);
                }
                drop_reply = req
                    .get("drop_reply")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let drop_on_commit = req
                    .get("drop_reply_on_commit")
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false);
                let resp = dispatch_with_membrane(
                    &mut state,
                    &req,
                    trimmed.len() as u64,
                    delivered,
                    opaque,
                );
                if drop_on_commit
                    && resp.get("ok").and_then(JsonValue::as_bool) == Some(true)
                    && resp
                        .get("meta")
                        .and_then(|m| m.get("replayed"))
                        .and_then(JsonValue::as_bool)
                        == Some(false)
                {
                    drop_reply = true;
                }
                resp
            }
            Err(_) => state.err_envelope(
                "ipc",
                "unknown",
                "unknown",
                2,
                "usage",
                "MALFORMED_JSON",
                "malformed or duplicate-key JSON request",
                "none",
                false,
            ),
        };
        let dispatches_changed = (
            state.effect_dispatches,
            state.acquire_dispatches,
            state.revoke_dispatches,
            state.epoch,
        ) != dispatches_before;
        if dispatches_changed && let Err(e) = state.write_counter_file() {
            // The mutation is already committed in state and durable store; deliver
            // the committed reply with a warning rather than dropping the connection.
            eprintln!("hosted sample: {e}");
            if let JsonValue::Object(map) = &mut reply
                && let Some(JsonValue::Array(warnings)) = map.get_mut("warnings")
            {
                warnings.push(jobj(vec![
                    ("code", jstr("COUNTER_WRITE_FAILED")),
                    (
                        "message",
                        jstr("the change was committed, but updating the counter file failed"),
                    ),
                ]));
            }
        }
        reply
    };
    if drop_reply {
        // Simulate a mid-flight disconnect AFTER the server commits the effect:
        // close the stream without writing a reply so the client observes Unknown
        // and must reconnect with its idempotency key rather than guessing.
        return;
    }
    let out = format!("{}\n", reply.to_canonical_string());
    #[expect(
        clippy::let_underscore_must_use,
        reason = "a peer that is gone needs no answer, and it can ask for the outcome later"
    )]
    let _ = stream.write_all(out.as_bytes());
}

fn start_sample_with_config(
    sock_path: &Path,
    config: SampleServerConfig,
) -> Result<(ServerGuard, Arc<AtomicU64>), String> {
    // Transcript fixtures use the same fixed origin as their lab peer.
    // Only the foreground CLI fixture without explicit clock uses wall time.
    let clock_anchor = if config.cli_only && config.clock_ms.is_none() {
        let base = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid lease clock")?;
        Some((Instant::now(), base))
    } else {
        None
    };

    let mut initial_state = LeaseState::new();
    initial_state.require_r2_approval = config.require_r2_approval;
    initial_state.require_session_auth = config.require_session_auth;
    if let Some(secret) = config.session_secret.clone() {
        if !valid_auth_token(&secret) {
            return Err("session_secret must be nonempty without control bytes".into());
        }
        initial_state.session_secret = secret;
    }
    if let Some(sess) = config.session.clone() {
        if !valid_auth_token(&sess) {
            return Err("session must be nonempty without control bytes".into());
        }
        initial_state.session = sess.clone();
        initial_state.valid_sessions.insert(sess);
    }
    for extra in &config.extra_sessions {
        if !valid_auth_token(extra) {
            return Err("extra_sessions contains empty or control-byte token".into());
        }
        initial_state.valid_sessions.insert(extra.clone());
    }
    if let Some(ep) = config.epoch {
        if ep == 0 {
            return Err("epoch must be >= 1".into());
        }
        initial_state.epoch = ep;
    }
    initial_state.store_path = config.store_path.clone();
    initial_state.counter_path = config.counter_path.clone();

    if let Some(store) = &config.store_path {
        if store.exists() {
            initial_state.load_store(store)?;
            if let Some(secret) = config.session_secret.as_deref()
                && !constant_time_eq(initial_state.session_secret.as_bytes(), secret.as_bytes())
            {
                return Err("configured session_secret disagrees with durable store".into());
            }
            if let Some(ep) = config.epoch {
                if ep < initial_state.epoch {
                    return Err("refusing epoch rollback below durable store epoch".into());
                }
                initial_state.epoch = ep;
            }
            if let Some(sess) = &config.session {
                initial_state.valid_sessions.insert(sess.clone());
            }
            for extra in &config.extra_sessions {
                initial_state.valid_sessions.insert(extra.clone());
            }
        }
        if let Some(clock) = config.clock_ms {
            initial_state
                .advance_to_ms(clock)
                .map_err(|e| format!("store clock advance failed: {e}"))?;
        }
        initial_state.persist_store()?;
    } else if let Some(clock) = config.clock_ms {
        initial_state
            .advance_to_ms(clock)
            .map_err(|e| format!("clock advance failed: {e}"))?;
    }
    initial_state.write_counter_file()?;

    let listener = bind_sample_listener(sock_path)?;

    let submissions = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&submissions);
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&stopping);
    let state_lock = Arc::new(Mutex::new(initial_state));
    let cli_only = config.cli_only;
    let concurrent = config.concurrent;

    let server = thread::spawn(move || {
        let delivered = Arc::new(AtomicU64::new(0));
        let opaque = Arc::new(AtomicU64::new(0));
        let mut workers: Vec<thread::JoinHandle<()>> = Vec::new();
        let mut idle = ACCEPT_IDLE_MIN;
        while let Some(stream) = accept_sample_stream(&listener, &stop, &mut idle, || {
            reap_finished_workers(&mut workers);
        }) {
            if concurrent {
                let st = Arc::clone(&state_lock);
                let del = Arc::clone(&delivered);
                let opq = Arc::clone(&opaque);
                let obs = Arc::clone(&observed);
                workers.push(thread::spawn(move || {
                    serve_one_connection(stream, &st, &del, &opq, &obs, cli_only, clock_anchor);
                }));
            } else {
                serve_one_connection(
                    stream,
                    &state_lock,
                    &delivered,
                    &opaque,
                    &observed,
                    cli_only,
                    clock_anchor,
                );
            }
        }
        for w in workers {
            if w.join().is_err() {
                eprintln!("hosted sample: the worker of a connection panicked");
            }
        }
    });
    Ok((
        ServerGuard {
            stopping,
            handle: Some(server),
        },
        submissions,
    ))
}

/// [`run_hosted_sample`], also returning every exchange. The transcript has
/// already passed [`compare_hosted_transcript`].
pub fn run_hosted_sample_transcript(
    sock_path: &Path,
) -> Result<(JsonValue, Vec<Exchange>), String> {
    let mut exchanges = Vec::new();
    let (_server_guard, _) = start_lease_sample(sock_path)?;

    let mut report = BTreeMap::new();
    let surfaces = ["ipc", "mcp", "cli"];

    // 1. Missing grant refusal must be identical across IPC, MCP, and CLI.
    let mut missing_grant_hashes = BTreeMap::new();
    for surface in surfaces {
        let req = jobj(vec![
            ("surface", jstr(surface)),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-unprivileged")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/net")),
                    ("reason", jstr("FOS-123")),
                ]),
            ),
        ]);
        let resp = rpc(&mut exchanges, sock_path, &req)?;
        if resp.get("ok") != Some(&JsonValue::Bool(false))
            || reply_exit(&resp) != Some(5)
            || resp
                .get("error")
                .and_then(|e| e.get("class"))
                .and_then(JsonValue::as_str)
                != Some("denied")
        {
            return Err(format!(
                "missing-grant refusal mismatch on {surface}: {resp:?}"
            ));
        }
        let err_canon = resp
            .get("error")
            .map(JsonValue::to_canonical_string)
            .unwrap_or_default();
        missing_grant_hashes.insert(surface.to_string(), jstr(&sha256_hex(err_canon.as_bytes())));
    }
    let unique_err_hashes: BTreeSet<&str> = missing_grant_hashes
        .values()
        .filter_map(JsonValue::as_str)
        .collect();
    if unique_err_hashes.len() != 1 {
        return Err("missing-grant typed refusal diverged across IPC/MCP/CLI".to_string());
    }

    // 2. Acquire with idempotency key over IPC, then replay same key over MCP & CLI -> identical canonical data!
    let mut acquire_data_hashes = BTreeMap::new();
    let mut acquired_lease_id = String::new();
    let mut acquired_token = String::new();
    for surface in surfaces {
        let req = jobj(vec![
            ("surface", jstr(surface)),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-alpha")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/net")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("HOSTILE_FOREIGN_TEXT_CANARY")),
                    ("idempotency_key", jstr("acq-key-001")),
                ]),
            ),
        ]);
        let resp = rpc(&mut exchanges, sock_path, &req)?;
        if resp.get("ok") != Some(&JsonValue::Bool(true)) {
            return Err(format!("acquire failed on {surface}: {resp:?}"));
        }
        let data = resp.get("data").ok_or("missing data")?;
        if acquired_lease_id.is_empty() {
            acquired_lease_id = data
                .get("id")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
            acquired_token = data
                .get("token")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_string();
        }
        let dhash = resp
            .get("meta")
            .and_then(|m| m.get("data_hash"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        acquire_data_hashes.insert(surface.to_string(), jstr(dhash));
    }
    let unique_acq_hashes: BTreeSet<&str> = acquire_data_hashes
        .values()
        .filter_map(JsonValue::as_str)
        .collect();
    if unique_acq_hashes.len() != 1 {
        return Err("canonical acquire data diverged across IPC/MCP/CLI".to_string());
    }

    // 3. List across IPC, MCP, CLI: identical canonical data AND foreign text omitted by default (FOS-INV-38).
    let mut list_hashes = BTreeMap::new();
    for surface in surfaces {
        let req = jobj(vec![
            ("surface", jstr(surface)),
            ("method", jstr("list")),
            ("principal", jstr("agent-beta")),
            ("grants", JsonValue::Array(Vec::new())),
            ("args", jobj(vec![])),
        ]);
        let resp = rpc(&mut exchanges, sock_path, &req)?;
        let raw = resp.to_canonical_string();
        if raw.contains("HOSTILE_FOREIGN_TEXT_CANARY") {
            return Err(format!(
                "FOS-INV-38 leak: foreign text appeared in default list on {surface}"
            ));
        }
        // Appendix D.4: omitted projection fields must be omitted, never misrepresented as Absent.
        let first_item = resp
            .get("data")
            .and_then(|d| d.get("items"))
            .and_then(JsonValue::as_array)
            .and_then(|a| a.first());
        if first_item.and_then(|item| item.get("reason")).is_some()
            || first_item.and_then(|item| item.get("path")).is_some()
        {
            return Err(format!(
                "Appendix D.4 violation: unselected foreign fields should be omitted on {surface}"
            ));
        }
        let dhash = resp
            .get("meta")
            .and_then(|m| m.get("data_hash"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        list_hashes.insert(surface.to_string(), jstr(dhash));
    }
    let unique_list_hashes: BTreeSet<&str> =
        list_hashes.values().filter_map(JsonValue::as_str).collect();
    if unique_list_hashes.len() != 1 {
        return Err("canonical list data diverged across IPC/MCP/CLI".to_string());
    }

    // 4. Show across all three surfaces.
    let mut show_hashes = BTreeMap::new();
    for surface in surfaces {
        let req = jobj(vec![
            ("surface", jstr(surface)),
            ("method", jstr("show")),
            ("principal", jstr("agent-beta")),
            ("grants", JsonValue::Array(Vec::new())),
            ("args", jobj(vec![("id", jstr(&acquired_lease_id))])),
        ]);
        let resp = rpc(&mut exchanges, sock_path, &req)?;
        let dhash = resp
            .get("meta")
            .and_then(|m| m.get("data_hash"))
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        show_hashes.insert(surface.to_string(), jstr(dhash));
    }
    if show_hashes
        .values()
        .filter_map(JsonValue::as_str)
        .collect::<BTreeSet<_>>()
        .len()
        != 1
    {
        return Err("canonical show data diverged across IPC/MCP/CLI".to_string());
    }

    // 4b. Show requesting foreign fields WITHOUT grant -> Withheld EVEN when passing clearance=true
    //     (prevents ambient clearance escalation), while authorized grant observes Known + labeled foreign text.
    let show_withheld = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("show")),
            ("principal", jstr("agent-beta")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("id", jstr(&acquired_lease_id)),
                    ("fields", jstr("path,reason")),
                    ("clearance", JsonValue::Bool(true)),
                ]),
            ),
        ]),
    )?;
    if show_withheld
        .to_canonical_string()
        .contains("HOSTILE_FOREIGN_TEXT_CANARY")
        || show_withheld
            .get("data")
            .and_then(|d| d.get("reason"))
            .and_then(|r| r.get("state"))
            .and_then(JsonValue::as_str)
            != Some("Withheld")
    {
        return Err(format!(
            "Appendix D.4 / C12 violation: narrower-grant observer bypassed Withheld: {show_withheld:?}"
        ));
    }
    let show_authorized = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("show")),
            ("principal", jstr("agent-auditor")),
            (
                "grants",
                JsonValue::Array(vec![jstr("lease(foreign_text)")]),
            ),
            (
                "args",
                jobj(vec![
                    ("id", jstr(&acquired_lease_id)),
                    ("fields", jstr("path,reason")),
                    ("clearance", JsonValue::Bool(true)),
                ]),
            ),
        ]),
    )?;
    if show_authorized
        .get("data")
        .and_then(|d| d.get("reason"))
        .and_then(|r| r.get("state"))
        .and_then(JsonValue::as_str)
        != Some("Known")
        || show_authorized
            .get("data")
            .and_then(|d| d.get("reason"))
            .and_then(|r| r.get("value"))
            .and_then(|v| v.get("untrusted"))
            .and_then(JsonValue::as_str)
            != Some("HOSTILE_FOREIGN_TEXT_CANARY")
    {
        return Err(format!(
            "authorized foreign_text grant did not observe Known labeled value: {show_authorized:?}"
        ));
    }

    // 5a. Revoke with dry_run=true previews fence without mutating or fencing the live token!
    let revoke_dry = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("revoke")),
            ("principal", jstr("agent-admin")),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&acquired_lease_id)),
                    ("expected_token", jstr(&acquired_token)),
                    ("reason", jstr("dry-run-check")),
                    ("dry_run", JsonValue::Bool(true)),
                ]),
            ),
        ]),
    )?;
    if revoke_dry.get("ok") != Some(&JsonValue::Bool(true))
        || revoke_dry
            .get("meta")
            .and_then(|m| m.get("dry_run"))
            .and_then(JsonValue::as_bool)
            != Some(true)
    {
        return Err(format!("revoke dry_run preview failed: {revoke_dry:?}"));
    }

    // 5b. Revoke (DEC-87): advances fence once -> SyncPending; retry same key returns SAME advanced fence;
    //     old token immediately fails check_write with StaleFence; successor acquire is REFUSED during
    //     SyncPending (exit 12); complete_sync transitions to Ready; then successor acquire succeeds!
    let revoke_req = jobj(vec![
        ("surface", jstr("cli")),
        ("method", jstr("revoke")),
        ("principal", jstr("agent-admin")),
        ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
        (
            "args",
            jobj(vec![
                ("lease", jstr(&acquired_lease_id)),
                ("expected_token", jstr(&acquired_token)),
                ("reason", jstr("fence-test")),
                ("idempotency_key", jstr("rev-key-001")),
            ]),
        ),
    ]);
    let rev1 = rpc(&mut exchanges, sock_path, &revoke_req)?;
    let rev2 = rpc(&mut exchanges, sock_path, &revoke_req)?;
    if rev1.get("data") != rev2.get("data") {
        return Err("idempotent revoke retry changed RevokeReceipt".to_string());
    }
    let handoff = rev1
        .get("data")
        .and_then(|d| d.get("handoff"))
        .and_then(JsonValue::as_str);
    if handoff != Some("SyncPending") {
        return Err(format!("expected SyncPending on revoke, got {handoff:?}"));
    }

    let premature_reacquire = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("mcp")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-successor")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/net")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("too-early-before-ready")),
                    ("idempotency_key", jstr("before-handoff")),
                ]),
            ),
        ]),
    )?;
    if premature_reacquire.get("ok") != Some(&JsonValue::Bool(false))
        || reply_exit(&premature_reacquire) != Some(12)
        || premature_reacquire
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            != Some("HANDOFF_SYNC_PENDING")
    {
        return Err(format!(
            "DEC-87 violation: acquire during SyncPending was not refused with HANDOFF_SYNC_PENDING: {premature_reacquire:?}"
        ));
    }

    let write_old = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("check_write")),
            ("principal", jstr("agent-alpha")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&acquired_lease_id)),
                    ("token", jstr(&acquired_token)),
                ]),
            ),
        ]),
    )?;
    if write_old.get("ok") != Some(&JsonValue::Bool(false))
        || write_old
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            != Some("STALE_FENCE")
    {
        return Err(format!(
            "old token was not fenced after revoke: {write_old:?}"
        ));
    }

    let sync_done = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("complete_sync")),
            ("principal", jstr("mount-daemon")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&acquired_lease_id)),
                    ("failed", JsonValue::Bool(false)),
                ]),
            ),
        ]),
    )?;
    if sync_done
        .get("data")
        .and_then(|d| d.get("handoff"))
        .and_then(JsonValue::as_str)
        != Some("Ready")
    {
        return Err("complete_sync did not transition to Ready".to_string());
    }

    // Reacquire succeeds cleanly ONLY after handoff is Ready.
    let reacquire = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("mcp")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-successor")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/net")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("successor-work")),
                    ("idempotency_key", jstr("after-handoff")),
                ]),
            ),
        ]),
    )?;
    if reacquire.get("ok") != Some(&JsonValue::Bool(true)) {
        return Err(format!("reacquire failed after revoke: {reacquire:?}"));
    }

    // 6. Failed-sync DEC-87 check: revoke successor -> complete_sync(failed=true) -> new acquire MUST fail!
    let succ_id = reacquire
        .get("data")
        .and_then(|d| d.get("id"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let succ_tok = reacquire
        .get("data")
        .and_then(|d| d.get("token"))
        .and_then(JsonValue::as_str)
        .unwrap_or("")
        .to_string();
    let rev_succ = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("revoke")),
            ("principal", jstr("agent-admin")),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&succ_id)),
                    ("expected_token", jstr(&succ_tok)),
                    ("reason", jstr("fail-sync-test")),
                    ("idempotency_key", jstr("revoke-successor")),
                ]),
            ),
        ]),
    )?;
    if rev_succ.get("ok") != Some(&JsonValue::Bool(true)) {
        return Err(format!("revoke successor failed: {rev_succ:?}"));
    }
    let sync_fail = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("complete_sync")),
            ("principal", jstr("mount-daemon")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("lease", jstr(&succ_id)),
                    ("failed", JsonValue::Bool(true)),
                ]),
            ),
        ]),
    )?;
    if sync_fail
        .get("data")
        .and_then(|d| d.get("handoff"))
        .and_then(JsonValue::as_str)
        != Some("Failed")
    {
        return Err(format!("expected Failed handoff outcome: {sync_fail:?}"));
    }
    let after_failed_sync = rpc(
        &mut exchanges,
        sock_path,
        &jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-third")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/net")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("must-fail-after-failed-sync")),
                    ("idempotency_key", jstr("after-failed-sync")),
                ]),
            ),
        ]),
    )?;
    if after_failed_sync.get("ok") != Some(&JsonValue::Bool(false))
        || after_failed_sync
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            != Some("HANDOFF_FAILED")
    {
        return Err(format!(
            "DEC-87 violation: failed sync still granted a successor: {after_failed_sync:?}"
        ));
    }

    report.insert("embedding".to_string(), jstr("Hosted"));
    report.insert("interface".to_string(), jstr("fos.lease@1"));
    report.insert(
        "surfaces_verified".to_string(),
        JsonValue::Array(vec![jstr("ipc"), jstr("mcp"), jstr("cli")]),
    );
    report.insert(
        "missing_grant_hashes".to_string(),
        JsonValue::Object(missing_grant_hashes),
    );
    report.insert(
        "acquire_data_hashes".to_string(),
        JsonValue::Object(acquire_data_hashes),
    );
    report.insert(
        "list_data_hashes".to_string(),
        JsonValue::Object(list_hashes),
    );
    report.insert(
        "show_data_hashes".to_string(),
        JsonValue::Object(show_hashes),
    );
    report.insert("first_lease_id".to_string(), jstr(&acquired_lease_id));
    report.insert("first_token".to_string(), jstr(&acquired_token));
    report.insert(
        "revoke_receipt".to_string(),
        rev1.get("data").cloned().unwrap_or(JsonValue::Null),
    );
    report.insert("old_token_fenced".to_string(), JsonValue::Bool(true));
    report.insert(
        "sync_pending_blocked_successor".to_string(),
        JsonValue::Bool(true),
    );
    report.insert(
        "failed_sync_blocked_successor".to_string(),
        JsonValue::Bool(true),
    );
    report.insert("reacquire_ok".to_string(), JsonValue::Bool(true));
    let denominators = compare_hosted_transcript(&exchanges)?;

    // 7. Interrupted-reply reconnect check (`fos-a6k` / `fos-e3vio`):
    //    Commit a fresh lease acquire whose reply is dropped in transit (EOF -> Unknown outcome),
    //    verify the client observes an Unknown/disconnected error rather than guessing, then
    //    reconnect on a fresh Unix socket with the SAME idempotency key and recover the exact
    //    committed lease (`meta.replayed == true`), while a mutated payload with the same key
    //    fails closed with `IDEMPOTENCY_CONFLICT` without leaking foreign text!
    let dropped_req = jobj(vec![
        ("surface", jstr("ipc")),
        ("method", jstr("acquire")),
        ("principal", jstr("agent-reconnect")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        ("drop_reply", JsonValue::Bool(true)),
        (
            "args",
            jobj(vec![
                ("rel_path", jstr("src/reconnect")),
                ("ttl", jstr("15m")),
                ("reason", jstr("RECONNECT_HIDDEN_CANARY")),
                ("idempotency_key", jstr("reconnect-key-001")),
            ]),
        ),
    ]);
    if send_hosted_rpc(sock_path, &dropped_req).is_ok() {
        return Err("dropped-reply probe unexpectedly returned a completion".to_string());
    }
    let reconnect_req = jobj(vec![
        ("surface", jstr("mcp")),
        ("method", jstr("status")),
        ("principal", jstr("agent-reconnect")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        (
            "args",
            jobj(vec![
                ("operation", jstr("acquire")),
                ("idempotency_key", jstr("reconnect-key-001")),
            ]),
        ),
    ]);
    let recovered = send_hosted_rpc(sock_path, &reconnect_req)?;
    if recovered.get("ok") != Some(&JsonValue::Bool(true))
        || recovered
            .get("meta")
            .and_then(|m| m.get("replayed"))
            .and_then(JsonValue::as_bool)
            != Some(true)
    {
        return Err(format!(
            "reconnect retry did not recover committed idempotent result: {recovered:?}"
        ));
    }
    let conflict_req = jobj(vec![
        ("surface", jstr("cli")),
        ("method", jstr("acquire")),
        ("principal", jstr("agent-reconnect")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        (
            "args",
            jobj(vec![
                ("rel_path", jstr("src/reconnect")),
                ("ttl", jstr("20m")),
                ("reason", jstr("RECONNECT_HIDDEN_CANARY")),
                ("idempotency_key", jstr("reconnect-key-001")),
            ]),
        ),
    ]);
    let conflict = send_hosted_rpc(sock_path, &conflict_req)?;
    let conflict_raw = conflict.to_canonical_string();
    if conflict.get("ok") != Some(&JsonValue::Bool(false))
        || conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            != Some("IDEMPOTENCY_CONFLICT")
        || conflict_raw.contains("RECONNECT_HIDDEN_CANARY")
    {
        return Err(format!(
            "conflicting reconnect retry failed contract or leaked hidden text: {conflict:?}"
        ));
    }

    report.insert("narrower_grant_withheld".to_string(), JsonValue::Bool(true));
    report.insert(
        "unknown_preserved_across_reconnect".to_string(),
        JsonValue::Bool(true),
    );
    report.insert(
        "surface_denominators".to_string(),
        JsonValue::Object(
            denominators
                .into_iter()
                .map(|(surface, n)| (surface, JsonValue::Int(n)))
                .collect(),
        ),
    );
    Ok((JsonValue::Object(report), exchanges))
}

/// Detect any forbidden opaque/untyped byte-stream channel request BEFORE service dispatch
/// (`fos-hao`, §23.2, FOS-INV-38).
fn is_opaque_channel_request(req: &JsonValue) -> bool {
    let opaque_kind = req
        .get("channel_kind")
        .and_then(JsonValue::as_str)
        .is_some_and(|k| k.eq_ignore_ascii_case("opaque"));
    let has_opaque_root = req.get("opaque_bytes").is_some() || req.get("raw_stream").is_some();
    let has_opaque_arg = req
        .get("args")
        .and_then(JsonValue::as_object)
        .is_some_and(|args| {
            args.contains_key("opaque_bytes")
                || args.contains_key("raw_stream")
                || args.contains_key("opaque_channel")
        });
    opaque_kind || has_opaque_root || has_opaque_arg
}

fn dispatch_with_membrane(
    state: &mut LeaseState,
    req: &JsonValue,
    raw_len: u64,
    delivered_bytes: &AtomicU64,
    opaque_delivered_bytes: &AtomicU64,
) -> JsonValue {
    let surface = req
        .get("surface")
        .and_then(JsonValue::as_str)
        .unwrap_or("ipc");
    let method = req
        .get("method")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let principal = req
        .get("principal")
        .and_then(JsonValue::as_str)
        .unwrap_or("agent-1");
    if is_opaque_channel_request(req) {
        // Refuse BEFORE delivering a single byte to the service handler!
        // Never echo any payload bytes from the rejected channel.
        let _ = opaque_delivered_bytes.load(Ordering::SeqCst);
        let mut reply = state.err_envelope(
            surface,
            method,
            principal,
            2,
            "usage",
            "OPAQUE_CHANNEL_FORBIDDEN",
            "untyped opaque byte channels are forbidden on Nerve transports",
            "none",
            false,
        );
        echo_request_id(req, &mut reply);
        return reply;
    }
    delivered_bytes.fetch_add(raw_len, Ordering::SeqCst);
    let mut reply = state.handle_request(req);
    if let JsonValue::Object(root) = &mut reply
        && let Some(JsonValue::Object(meta)) = root.get_mut("meta")
    {
        meta.insert("request_digest".into(), jstr(&request_digest(req)));
    }
    reply
}

pub fn request_digest(req: &JsonValue) -> String {
    sha256_hex(format!("fos.lease@1\n{}", req.to_canonical_string()).as_bytes())
}

/// Deterministic fault injection modes for the in-process Nerve lab transport (§23.2, `fos-hao`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LabFault {
    None,
    Drop,
    Duplicate,
    PeerCrashMidCall,
    CancelAtAwait,
}

/// In-process deterministic Nerve lab transport (`embedding = "Simulated"`, `fos-hao`).
pub struct LabTransport {
    state: LeaseState,
    delivered_bytes: AtomicU64,
    opaque_delivered_bytes: AtomicU64,
    next_fault: LabFault,
}

impl Default for LabTransport {
    fn default() -> Self {
        Self::new()
    }
}

impl LabTransport {
    pub fn new() -> Self {
        Self::with_embedding("Simulated")
    }

    pub fn with_approvals() -> Self {
        let mut lab = Self::new();
        lab.state.require_r2_approval = true;
        lab
    }

    pub fn with_session_auth(session: &str, epoch: u64, secret: &str) -> Self {
        let mut lab = Self::new();
        lab.state.session = session.to_string();
        lab.state.valid_sessions.clear();
        lab.state.valid_sessions.insert(session.to_string());
        lab.state.epoch = epoch;
        lab.state.session_secret = secret.to_string();
        lab.state.require_session_auth = true;
        lab
    }

    pub fn enable_approvals(&mut self) {
        self.state.require_r2_approval = true;
    }

    pub fn add_valid_session(&mut self, session: &str) {
        self.state.valid_sessions.insert(session.to_string());
    }

    pub fn advance_epoch(&mut self, next_epoch: u64) -> Result<(), String> {
        if next_epoch <= self.state.epoch {
            return Err("epoch must strictly increase".into());
        }
        let snapshot = self.state.clone();
        self.state.epoch = next_epoch;
        if let Err(err) = self.state.persist_store() {
            self.state.rollback_to(snapshot);
            return Err(format!("failed to persist durable lease store: {err}"));
        }
        Ok(())
    }

    pub fn session_secret(&self) -> &str {
        &self.state.session_secret
    }

    pub fn set_store_path(&mut self, path: Option<PathBuf>) {
        self.state.store_path = path;
    }

    pub fn compact(&mut self) -> Result<(usize, usize, usize, usize), String> {
        self.state.compact_store()
    }

    pub fn effect_dispatches(&self) -> u64 {
        self.state.effect_dispatches
    }

    pub fn acquire_dispatches(&self) -> u64 {
        self.state.acquire_dispatches
    }

    pub fn revoke_dispatches(&self) -> u64 {
        self.state.revoke_dispatches
    }

    pub fn status_lookups(&self) -> u64 {
        self.state.status_lookups
    }

    pub fn save_store(&mut self, path: &Path) -> Result<(), String> {
        self.state.store_path = Some(path.to_path_buf());
        self.state.persist_store()
    }

    pub fn load_from_store(path: &Path) -> Result<Self, String> {
        let mut lab = Self::new();
        lab.state.store_path = Some(path.to_path_buf());
        lab.state.load_store(path)?;
        Ok(lab)
    }

    /// Fixed read-only rows for the explicit G1 renderer and pagination controls.
    pub(crate) fn sample_leases() -> Self {
        let mut lab = Self::new();
        for (id, target, holder, token, expires, path, reason) in [
            (
                "ls_7f3a",
                "obj_16",
                "agent/BlueLake",
                41,
                "2027-03-02T10:30:00Z",
                "crates/net/src/lib.rs",
                "FOS-101 socket refactor",
            ),
            (
                "ls_7f41",
                "obj_24",
                "agent/RedFern",
                12,
                "2027-03-02T10:05:00Z",
                "crates/frame/src/mm.rs",
                "FOS-102 page allocator",
            ),
            (
                "ls_7f55",
                "obj_31",
                "agent/AmberRidge",
                9_007_199_254_740_993,
                "2027-03-02T11:00:00Z",
                "crates/tools/fos/src/main.rs",
                "FOS-103 CLI wide-int check",
            ),
        ] {
            lab.state.leases.insert(
                id.into(),
                LeaseRecord {
                    id: id.into(),
                    target: target.into(),
                    holder: holder.into(),
                    token,
                    expires: expires.into(),
                    path: path.into(),
                    reason: reason.into(),
                    fenced: false,
                    handoff: "Ready".into(),
                },
            );
        }
        lab
    }

    fn with_embedding(embedding: &'static str) -> Self {
        Self {
            state: LeaseState::new_for(embedding),
            delivered_bytes: AtomicU64::new(0),
            opaque_delivered_bytes: AtomicU64::new(0),
            next_fault: LabFault::None,
        }
    }

    pub fn inject_fault(&mut self, fault: LabFault) {
        self.next_fault = fault;
    }

    /// Advance the trusted virtual clock. Transport clients cannot set time.
    pub fn advance_to_ms(&mut self, now: u64) -> Result<(), String> {
        self.state.advance_to_ms(now)
    }

    /// Restart the simulated service with its authoritative lease and
    /// idempotency store intact. Faults and counters belong to the old
    /// connection. This does not model losing the store itself.
    pub fn restart(self) -> Self {
        Self {
            state: self.state,
            ..Self::new()
        }
    }

    pub fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes.load(Ordering::SeqCst)
    }

    pub fn opaque_delivered_bytes(&self) -> u64 {
        self.opaque_delivered_bytes.load(Ordering::SeqCst)
    }

    pub fn call(&mut self, req: &JsonValue) -> Result<JsonValue, String> {
        let raw_len = req.to_canonical_string().len() as u64;
        let fault = std::mem::replace(&mut self.next_fault, LabFault::None);
        match fault {
            LabFault::None => Ok(dispatch_with_membrane(
                &mut self.state,
                req,
                raw_len,
                &self.delivered_bytes,
                &self.opaque_delivered_bytes,
            )),
            LabFault::Drop => Err("lab_transport: request dropped before delivery".to_string()),
            LabFault::CancelAtAwait => {
                Err("lab_transport: call cancelled at await point before dispatch".to_string())
            }
            LabFault::PeerCrashMidCall => {
                // Service commits then drops reply (unknown outcome requiring idempotent reconnect).
                let _ = dispatch_with_membrane(
                    &mut self.state,
                    req,
                    raw_len,
                    &self.delivered_bytes,
                    &self.opaque_delivered_bytes,
                );
                Err("lab_transport: peer crashed mid-call after dispatch".to_string())
            }
            LabFault::Duplicate => {
                let first = dispatch_with_membrane(
                    &mut self.state,
                    req,
                    raw_len,
                    &self.delivered_bytes,
                    &self.opaque_delivered_bytes,
                );
                let second = dispatch_with_membrane(
                    &mut self.state,
                    req,
                    raw_len,
                    &self.delivered_bytes,
                    &self.opaque_delivered_bytes,
                );
                // Return second (replayed) response if both share the same data hash.
                let h1 = first
                    .get("meta")
                    .and_then(|m| m.get("data_hash"))
                    .and_then(JsonValue::as_str);
                let h2 = second
                    .get("meta")
                    .and_then(|m| m.get("data_hash"))
                    .and_then(JsonValue::as_str);
                if h1.is_some() && h1 != h2 {
                    return Err("lab_transport: duplicate delivery diverged".to_string());
                }
                Ok(second)
            }
        }
    }
}

/// Cross-transport contract parity report comparing real Lab (`Simulated`) and real Hosted
/// (`Hosted` Unix-domain socket) Nerve transports (`fos-hao`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransportParityReport {
    pub vectors_compared: usize,
    pub lab_embedding: String,
    pub hosted_embedding: String,
    pub lab_delivered_bytes: u64,
    pub hosted_delivered_bytes: u64,
    pub lab_opaque_delivered_bytes: u64,
    pub hosted_opaque_delivered_bytes: u64,
    pub opaque_refusal_code: String,
    pub lab_faults_verified: usize,
    pub first_divergence: Option<String>,
}

/// Compare two responses from Lab (`Simulated`) and Hosted (`Hosted`) transports for semantic
/// contract parity while requiring strict embedding tag separation (`fos-hao`).
pub fn check_vector_pair_parity(
    step: usize,
    lab_resp: &JsonValue,
    hosted_resp: &JsonValue,
    canary: &str,
) -> Result<(), String> {
    let lab_raw = lab_resp.to_canonical_string();
    let hosted_raw = hosted_resp.to_canonical_string();
    if lab_raw.contains(canary) || hosted_raw.contains(canary) {
        return Err(format!("step {step}: hidden opaque canary leaked in reply"));
    }
    let lab_emb = lab_resp
        .get("meta")
        .and_then(|m| m.get("embedding"))
        .and_then(JsonValue::as_str);
    let hosted_emb = hosted_resp
        .get("meta")
        .and_then(|m| m.get("embedding"))
        .and_then(JsonValue::as_str);
    if lab_emb != Some("Simulated") || hosted_emb != Some("Hosted") {
        return Err(format!("step {step}: embedding tag mismatch"));
    }
    for response in [lab_resp, hosted_resp] {
        if crate::contract_kit::validate_agent_envelope(response, &[]).is_err() {
            return Err(format!("step {step}: invalid contract envelope"));
        }
    }
    for field in [
        "schema",
        "surface",
        "principal",
        "request_digest",
        "data_hash",
        "replayed",
        "live_binding",
        "dry_run",
    ] {
        if lab_resp.get("meta").and_then(|m| m.get(field))
            != hosted_resp.get("meta").and_then(|m| m.get(field))
        {
            return Err(format!("step {step}: receipt field {field} diverged"));
        }
    }
    if lab_resp.get("ok") != hosted_resp.get("ok")
        || reply_exit(lab_resp) != reply_exit(hosted_resp)
    {
        return Err(format!("step {step}: ok/exit code diverged"));
    }
    if lab_resp.get("data") != hosted_resp.get("data") {
        return Err(format!("step {step}: canonical data diverged"));
    }
    if lab_resp.get("error") != hosted_resp.get("error") {
        return Err(format!("step {step}: error envelope diverged"));
    }
    Ok(())
}

/// Feed identical contract vectors AND the exact same rejected opaque channel to BOTH real
/// Lab (in-process deterministic queue) and real Hosted (Unix-domain socket) transports (`fos-hao`).
pub fn compare_lab_and_hosted_vectors(sock_path: &Path) -> Result<TransportParityReport, String> {
    let listener = bind_sample_listener(sock_path)?;
    let hosted_delivered = Arc::new(AtomicU64::new(0));
    let hosted_opaque_delivered = Arc::new(AtomicU64::new(0));
    let srv_delivered = Arc::clone(&hosted_delivered);
    let srv_opaque = Arc::clone(&hosted_opaque_delivered);
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&stopping);

    let server = thread::spawn(move || {
        let mut state = LeaseState::new_for("Hosted");
        let mut idle = ACCEPT_IDLE_MIN;
        while let Some(mut stream) = accept_sample_stream(&listener, &stop, &mut idle, || {}) {
            let mut line = String::new();
            let Ok(cloned) = stream.try_clone() else {
                continue;
            };
            let mut reader = BufReader::new(cloned).take(1 << 20);
            if reader.read_line(&mut line).is_err()
                || !line.ends_with('\n')
                || line.trim().is_empty()
            {
                continue;
            }
            let trimmed = line.trim();
            let raw_len = trimmed.len() as u64;
            let reply = match parse_json(trimmed) {
                Ok(req) => {
                    dispatch_with_membrane(&mut state, &req, raw_len, &srv_delivered, &srv_opaque)
                }
                Err(_) => state.err_envelope(
                    "ipc",
                    "unknown",
                    "unknown",
                    2,
                    "usage",
                    "MALFORMED_JSON",
                    "malformed or duplicate-key JSON request",
                    "none",
                    false,
                ),
            };
            let out = format!("{}\n", reply.to_canonical_string());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the other end of the comparison reports the answer that is missing"
            )]
            let _ = stream.write_all(out.as_bytes());
        }
    });
    let _guard = ServerGuard {
        stopping,
        handle: Some(server),
    };

    let mut lab = LabTransport::new();
    let opaque_canary = "OPAQUE_CHANNEL_SECRET_BYTES_9911";
    let vectors = [
        // 1. Missing grant refusal
        jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-unpriv")),
            ("grants", JsonValue::Array(Vec::new())),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/io")),
                    ("reason", jstr("no-grant")),
                ]),
            ),
        ]),
        // 2. Rejected opaque channel on IPC
        jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-alpha")),
            ("channel_kind", jstr("Opaque")),
            ("opaque_bytes", jstr(opaque_canary)),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            ("args", jobj(vec![("opaque_channel", jstr(opaque_canary))])),
        ]),
        // 3. Valid typed acquire with idempotency key
        jobj(vec![
            ("surface", jstr("mcp")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-alpha")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/io")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("typed-acquire")),
                    ("idempotency_key", jstr("parity-key-1")),
                ]),
            ),
        ]),
        // 4. Idempotent replay across CLI surface
        jobj(vec![
            ("surface", jstr("cli")),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-alpha")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr("src/io")),
                    ("ttl", jstr("30m")),
                    ("reason", jstr("typed-acquire")),
                    ("idempotency_key", jstr("parity-key-1")),
                ]),
            ),
        ]),
        // 5. Rejected opaque channel on MCP after live state exists
        jobj(vec![
            ("surface", jstr("mcp")),
            ("method", jstr("list")),
            ("principal", jstr("agent-beta")),
            ("raw_stream", jstr(opaque_canary)),
            ("grants", JsonValue::Array(Vec::new())),
            ("args", jobj(vec![])),
        ]),
        // 6. Default typed list (foreign fields omitted)
        jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("list")),
            ("principal", jstr("agent-beta")),
            ("grants", JsonValue::Array(Vec::new())),
            ("args", jobj(vec![])),
        ]),
    ];

    let mut opaque_refusal_code = String::new();
    for (idx, req) in vectors.iter().enumerate() {
        let lab_before_bytes = lab.delivered_bytes();
        let hosted_before_bytes = hosted_delivered.load(Ordering::SeqCst);

        let lab_resp = lab.call(req)?;
        let hosted_resp = send_hosted_rpc(sock_path, req)?;
        check_vector_pair_parity(idx + 1, &lab_resp, &hosted_resp, opaque_canary)?;

        if is_opaque_channel_request(req) {
            let code = lab_resp
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            if code != "OPAQUE_CHANNEL_FORBIDDEN" {
                return Err(format!(
                    "step {}: expected OPAQUE_CHANNEL_FORBIDDEN, got {code:?}",
                    idx + 1
                ));
            }
            // Verify ZERO bytes were delivered to either service handler for the rejected channel!
            if lab.delivered_bytes() != lab_before_bytes
                || hosted_delivered.load(Ordering::SeqCst) != hosted_before_bytes
            {
                return Err(format!(
                    "step {}: opaque channel delivered bytes despite refusal",
                    idx + 1
                ));
            }
            opaque_refusal_code = code.to_string();
        }
    }

    // Exercise lab-transport fault plans (Drop, CancelAtAwait, PeerCrashMidCall + idempotent retry, Duplicate).
    let mut lab_faults_verified = 0usize;
    let fault_req = jobj(vec![
        ("surface", jstr("ipc")),
        ("method", jstr("acquire")),
        ("principal", jstr("agent-fault")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        (
            "args",
            jobj(vec![
                ("rel_path", jstr("src/fault")),
                ("ttl", jstr("10m")),
                ("reason", jstr("lab-fault-test")),
                ("idempotency_key", jstr("fault-key-1")),
            ]),
        ),
    ]);
    lab.inject_fault(LabFault::Drop);
    if lab.call(&fault_req).is_ok() {
        return Err("LabFault::Drop unexpectedly succeeded".to_string());
    }
    lab_faults_verified += 1;

    lab.inject_fault(LabFault::CancelAtAwait);
    if lab.call(&fault_req).is_ok() {
        return Err("LabFault::CancelAtAwait unexpectedly succeeded".to_string());
    }
    lab_faults_verified += 1;

    lab.inject_fault(LabFault::PeerCrashMidCall);
    if lab.call(&fault_req).is_ok() {
        return Err("LabFault::PeerCrashMidCall unexpectedly returned reply".to_string());
    }
    let recovered = lab.call(&fault_req)?;
    if recovered
        .get("meta")
        .and_then(|m| m.get("replayed"))
        .and_then(JsonValue::as_bool)
        != Some(true)
    {
        return Err("LabFault::PeerCrashMidCall retry did not observe replayed=true".to_string());
    }
    lab_faults_verified += 1;

    lab.inject_fault(LabFault::Duplicate);
    let dup = lab.call(&fault_req)?;
    if dup.get("ok") != Some(&JsonValue::Bool(true)) {
        return Err("LabFault::Duplicate failed idempotent delivery".to_string());
    }
    lab_faults_verified += 1;

    let report = TransportParityReport {
        vectors_compared: vectors.len(),
        lab_embedding: "Simulated".to_string(),
        hosted_embedding: "Hosted".to_string(),
        lab_delivered_bytes: lab.delivered_bytes(),
        hosted_delivered_bytes: hosted_delivered.load(Ordering::SeqCst),
        lab_opaque_delivered_bytes: lab.opaque_delivered_bytes(),
        hosted_opaque_delivered_bytes: hosted_opaque_delivered.load(Ordering::SeqCst),
        opaque_refusal_code,
        lab_faults_verified,
        first_divergence: None,
    };
    if report.lab_opaque_delivered_bytes != 0 || report.hosted_opaque_delivered_bytes != 0 {
        return Err("opaque channel recorded nonzero delivered bytes".to_string());
    }
    Ok(report)
}
