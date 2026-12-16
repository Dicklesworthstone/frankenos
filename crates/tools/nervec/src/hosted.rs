//! Hosted `fos.lease@1` sample service and 3-surface transport (`ipc`, `mcp`, `cli`)
//! over real Unix-domain sockets (`fos-jdt`, Appendix D.1–D.4, D.10, FOS-INV-21).
//!
//! Every observation is typed `Hosted` and never claims native kernel enforcement.

use crate::codegen::duration_ms;
use crate::json::{JsonValue, decode_strict_u64, parse_json};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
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
}

// One LeaseState per G1 session, epoch and fos.lease@1 instance. Dry runs
// never read or populate this live table. Fields must not alias on separators.
#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct OperationKey(String, &'static str, String);

struct LeaseState {
    embedding: &'static str,
    now_ms: u64,
    deadlines: BTreeSet<(u64, String)>,
    next_id: u64,
    next_token: u64,
    next_req: u64,
    leases: BTreeMap<String, LeaseRecord>,
    by_path: BTreeMap<String, String>,
    idempotency: BTreeMap<OperationKey, IdemEntry>,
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
        Self {
            embedding,
            now_ms: 0,
            deadlines: BTreeSet::new(),
            next_id: 1,
            // Start above 2^53 to exercise lossless wide-integer string transport (Appendix D).
            next_token: 9_007_199_254_740_993,
            next_req: 1,
            leases: BTreeMap::new(),
            by_path: BTreeMap::new(),
            idempotency: BTreeMap::new(),
        }
    }

    fn advance_to_ms(&mut self, now: u64) -> Result<(), &'static str> {
        if !(self.now_ms..END_MS).contains(&now) {
            return Err("invalid or regressing lease clock");
        }
        self.now_ms = now;
        while let Some((due, id)) = self.deadlines.first()
            && *due <= now
        {
            let rec = self
                .leases
                .get_mut(id)
                .ok_or("lease deadline has no record")?;
            if !rec.fenced {
                rec.fence(&mut self.next_token);
            }
            self.deadlines.pop_first();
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
            ("exit_code", JsonValue::Int(0)),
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
            ("exit_code", JsonValue::Int(exit_code)),
            ("tool_version", jstr("nervec-hosted-sample/0.1.0")),
            ("data", JsonValue::Null),
            ("meta", meta),
            ("warnings", JsonValue::Array(Vec::new())),
            ("commands", JsonValue::Array(Vec::new())),
            ("error", error),
        ])
    }

    fn handle_request(&mut self, req: &JsonValue) -> JsonValue {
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
            ],
            "revoke" => &[
                "lease",
                "expected_token",
                "reason",
                "idempotency_key",
                "dry_run",
            ],
            "list" => &["holder", "fields", "clearance", "withhold_holder"],
            "show" => &["id", "fields", "clearance", "withhold_holder"],
            "check_write" => &["lease", "token"],
            "complete_sync" => &["lease", "failed"],
            "status" => &["operation", "idempotency_key"],
            _ => &[],
        };
        if !valid_sample_frame(req)
            || principal.trim().is_empty()
            || !matches!(surface, "ipc" | "mcp" | "cli")
            || req.get("surface").is_some_and(|v| v.as_str().is_none())
            || req.get("args").is_some_and(|v| v.as_object().is_none())
            || req.get("grants").is_some_and(|v| {
                v.as_array()
                    .is_none_or(|a| a.iter().any(|g| g.as_str().is_none()))
            })
            || (!allowed.is_empty() && args.keys().any(|k| !allowed.contains(&k.as_str())))
            || ["dry_run", "clearance", "withhold_holder"]
                .iter()
                .any(|k| args.get(*k).is_some_and(|v| v.as_bool().is_none()))
            || args
                .get("holder")
                .is_some_and(|v| v.as_str().is_none_or(|s| s.trim().is_empty()))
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
                .is_some_and(|v| v.as_str().is_none_or(|key| key.trim().is_empty()))
            || args.get("ttl").is_some_and(|v| v.as_str().is_none())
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
        match method {
            "status" => self.handle_status(surface, principal, &grants, &args),
            "acquire" => self.handle_acquire(surface, principal, &grants, &args),
            "list" => self.handle_list(surface, principal, &grants, &args),
            "show" => self.handle_show(surface, principal, &grants, &args),
            "revoke" => self.handle_revoke(surface, principal, &grants, &args),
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
        }
    }

    // D.2 lookup is deliberately disjoint from the mutation handlers. A
    // missing entry cannot prove that an earlier attempt did not dispatch.
    fn handle_status(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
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
        let Some(key) = key.filter(|k| !k.is_empty() && args.len() == 2) else {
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
        let scoped = OperationKey(principal.into(), method, key.into());
        let Some(entry) = self.idempotency.get(&scoped) else {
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
        self.ok_envelope(surface, "status", principal, entry.response.clone(), true)
    }

    // Both live methods require a recovery key, including requests that
    // bypass the CLI. Check authority first. A preview has no live key.
    fn mutation_key(
        &mut self,
        surface: &str,
        method: &'static str,
        principal: &str,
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
        Ok(Some(OperationKey(principal.into(), method, key.into())))
    }

    fn handle_acquire(
        &mut self,
        surface: &str,
        principal: &str,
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
        let key = match self.mutation_key(surface, "acquire", principal, args) {
            Ok(key) => key,
            Err(error) => return error,
        };

        let payload_digest = sha256_hex(
            jobj(vec![
                ("method", jstr("acquire")),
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
            return self.ok_envelope(surface, "acquire", principal, existing.response, true);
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
                return self.err_envelope(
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
            return self.ok_envelope(surface, "acquire", principal, data, false);
        };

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
        self.leases.insert(lease_id, rec);

        self.idempotency.insert(
            key,
            IdemEntry {
                request_hash: payload_digest,
                response: data.clone(),
            },
        );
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

    fn handle_revoke(
        &mut self,
        surface: &str,
        principal: &str,
        grants: &BTreeSet<String>,
        args: &BTreeMap<String, JsonValue>,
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
        let key = match self.mutation_key(surface, "revoke", principal, args) {
            Ok(key) => key,
            Err(error) => return error,
        };

        let payload_digest = sha256_hex(
            jobj(vec![
                ("method", jstr("revoke")),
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
                ("dry_run", JsonValue::Bool(true)),
            ]);
            return self.ok_envelope(surface, "revoke", principal, preview, false);
        };

        let previous = rec.token;
        rec.fence(&mut self.next_token);
        let advanced = rec.token;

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
            },
        );
        self.ok_envelope(surface, "revoke", principal, receipt, false)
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
        let outcome = if failed { "Failed" } else { "Ready" };
        rec.handoff = outcome.to_string();
        if outcome == "Ready" {
            self.by_path.remove(&rec.path);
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

pub struct ServerGuard {
    sock_path: PathBuf,
    stopping: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        // Waking the listener conveys no authority to stop a service. Only
        // the local lifetime owner can set the shutdown bit.
        self.stopping.store(true, Ordering::Release);
        let _ = UnixStream::connect(&self.sock_path);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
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

// Never silently discard an outer dry_run or a misspelled control.
fn valid_sample_frame(req: &JsonValue) -> bool {
    req.as_object().is_some_and(|frame| {
        frame.keys().all(|k| {
            matches!(
                k.as_str(),
                "surface" | "method" | "principal" | "args" | "grants" | "drop_reply"
            )
        })
    }) && req.get("drop_reply").is_none_or(|v| v.as_bool().is_some())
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
            .is_some_and(|s| !s.trim().is_empty())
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
                && args.len() == 2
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
    // Transcript fixtures use the same fixed origin as their lab peer.
    // Only the foreground service measures elapsed time on this host.
    let start = Instant::now();
    let epoch = if cli_only {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "invalid lease clock")?
    } else {
        Duration::ZERO
    };
    if sock_path.exists() {
        return Err(format!(
            "refusing to bind over existing socket path {}",
            sock_path.display()
        ));
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("failed to bind UnixListener {}: {e}", sock_path.display()))?;

    let submissions = Arc::new(AtomicU64::new(0));
    let observed = Arc::clone(&submissions);
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&stopping);
    let server = thread::spawn(move || {
        let mut state = LeaseState::new();
        let delivered = AtomicU64::new(0);
        let opaque = AtomicU64::new(0);
        for conn in listener.incoming() {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let Ok(cloned) = stream.try_clone() else {
                continue;
            };
            let timeout = Some(Duration::from_secs(5));
            if cloned.set_read_timeout(timeout).is_err()
                || stream.set_write_timeout(timeout).is_err()
            {
                continue;
            }
            let mut reader = BufReader::new(cloned).take(1 << 20);
            if reader.read_line(&mut line).is_err()
                || !line.ends_with('\n')
                || line.trim().is_empty()
            {
                continue;
            }
            let trimmed = line.trim();
            let mut drop_reply = false;
            let reply = match parse_json(trimmed) {
                Ok(req) if cli_only && !allowed_cli_request(&req) => state.err_envelope(
                    "cli",
                    "unavailable",
                    SAMPLE_PRINCIPAL,
                    5,
                    "denied",
                    "PERMISSION_DENIED",
                    "outside the foreground sample session",
                    "none",
                    false,
                ),
                Ok(req) => {
                    if cli_only {
                        let now = epoch
                            .checked_add(start.elapsed())
                            .and_then(|d| u64::try_from(d.as_millis()).ok());
                        if now.is_none_or(|t| state.advance_to_ms(t).is_err()) {
                            // No access or grant with an unverifiable clock.
                            continue;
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
                    dispatch_with_membrane(
                        &mut state,
                        &req,
                        trimmed.len() as u64,
                        &delivered,
                        &opaque,
                    )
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
            if drop_reply {
                // Simulate a mid-flight disconnect AFTER the server commits the effect:
                // close the stream without writing a reply so the client observes Unknown
                // and must reconnect with its idempotency key rather than guessing.
                continue;
            }
            let out = format!("{}\n", reply.to_canonical_string());
            let _ = stream.write_all(out.as_bytes());
        }
    });
    Ok((
        ServerGuard {
            sock_path: sock_path.to_path_buf(),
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
            || resp.get("exit_code") != Some(&JsonValue::Int(5))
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
            .get("data")
            .and_then(|d| d.get("dry_run"))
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
        || premature_reacquire.get("exit_code") != Some(&JsonValue::Int(12))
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
        return state.err_envelope(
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

pub(crate) fn request_digest(req: &JsonValue) -> String {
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
    pub fn advance_to_ms(&mut self, now: u64) -> Result<(), &'static str> {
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
    ] {
        if lab_resp.get("meta").and_then(|m| m.get(field))
            != hosted_resp.get("meta").and_then(|m| m.get(field))
        {
            return Err(format!("step {step}: receipt field {field} diverged"));
        }
    }
    if lab_resp.get("ok") != hosted_resp.get("ok")
        || lab_resp.get("exit_code") != hosted_resp.get("exit_code")
    {
        return Err(format!("step {step}: ok/exit_code diverged"));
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
    if sock_path.exists() {
        return Err(format!(
            "refusing to bind over existing socket path {}",
            sock_path.display()
        ));
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("failed to bind UnixListener {}: {e}", sock_path.display()))?;
    let hosted_delivered = Arc::new(AtomicU64::new(0));
    let hosted_opaque_delivered = Arc::new(AtomicU64::new(0));
    let srv_delivered = Arc::clone(&hosted_delivered);
    let srv_opaque = Arc::clone(&hosted_opaque_delivered);
    let stopping = Arc::new(AtomicBool::new(false));
    let stop = Arc::clone(&stopping);

    let server = thread::spawn(move || {
        let mut state = LeaseState::new_for("Hosted");
        for conn in listener.incoming() {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let Ok(cloned) = stream.try_clone() else {
                continue;
            };
            let timeout = Some(Duration::from_secs(5));
            if cloned.set_read_timeout(timeout).is_err()
                || stream.set_write_timeout(timeout).is_err()
            {
                continue;
            }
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
            let _ = stream.write_all(out.as_bytes());
        }
    });
    let _guard = ServerGuard {
        sock_path: sock_path.to_path_buf(),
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
