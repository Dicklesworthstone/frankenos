//! Hosted `fos.lease@1` sample service and 3-surface transport (`ipc`, `mcp`, `cli`)
//! over real Unix-domain sockets (`fos-jdt`, Appendix D.1–D.4, D.10, FOS-INV-21).
//!
//! Every observation is typed `Hosted` and never claims native kernel enforcement.

use crate::json::{JsonValue, decode_strict_u64, parse_json};
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::thread;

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

struct LeaseState {
    next_id: u64,
    next_token: u64,
    next_req: u64,
    leases: BTreeMap<String, LeaseRecord>,
    by_path: BTreeMap<String, String>,
    idempotency: BTreeMap<String, IdemEntry>,
}

impl LeaseState {
    fn new() -> Self {
        Self {
            next_id: 1,
            // Start above 2^53 to exercise lossless wide-integer string transport (Appendix D).
            next_token: 9_007_199_254_740_993,
            next_req: 1,
            leases: BTreeMap::new(),
            by_path: BTreeMap::new(),
            idempotency: BTreeMap::new(),
        }
    }

    fn alloc_request_id(&mut self) -> String {
        let id = format!("req-{:06}", self.next_req);
        self.next_req += 1;
        id
    }

    fn epistemic_untrusted(value: &str, origin: &str, include: bool, cleared: bool) -> JsonValue {
        if !include {
            return jobj(vec![("state", jstr("Absent"))]);
        }
        if !cleared {
            return jobj(vec![
                ("state", jstr("Withheld")),
                ("how", jstr("fos lease show --clearance explicit")),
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

    fn lease_to_json(rec: &LeaseRecord, include_foreign: bool, cleared: bool) -> JsonValue {
        jobj(vec![
            ("id", jstr(&rec.id)),
            ("target", jstr(&rec.target)),
            (
                "path",
                Self::epistemic_untrusted(&rec.path, &rec.holder, include_foreign, cleared),
            ),
            (
                "holder",
                jobj(vec![("state", jstr("Known")), ("value", jstr(&rec.holder))]),
            ),
            ("token", jstr(&rec.token.to_string())),
            ("expires", jstr(&rec.expires)),
            (
                "reason",
                Self::epistemic_untrusted(&rec.reason, &rec.holder, include_foreign, cleared),
            ),
        ])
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
        let meta = jobj(vec![
            ("schema", jstr(&format!("fos.lease.{method}.v1"))),
            ("request_id", jstr(&req_id)),
            ("anchor", jstr("hosted-live-cut-1")),
            ("embedding", jstr("Hosted")),
            ("surface", jstr(surface)),
            ("principal", jstr(principal)),
            ("data_hash", jstr(&data_hash)),
            ("replayed", JsonValue::Bool(replayed)),
        ]);
        jobj(vec![
            ("ok", JsonValue::Bool(true)),
            ("exit_code", JsonValue::Int(0)),
            ("tool_version", jstr("nervec-hosted-sample/0.1.0")),
            ("data", data),
            ("meta", meta),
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
        let meta = jobj(vec![
            ("schema", jstr(&format!("fos.lease.{method}.v1"))),
            ("request_id", jstr(&req_id)),
            ("anchor", jstr("hosted-live-cut-1")),
            ("embedding", jstr("Hosted")),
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
            .unwrap_or("agent-1");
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

        match method {
            "acquire" => self.handle_acquire(surface, principal, &grants, &args),
            "list" => self.handle_list(surface, principal, &args),
            "show" => self.handle_show(surface, principal, &args),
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
        let Some(rel_path) = args.get("rel_path").and_then(JsonValue::as_str) else {
            return self.err_envelope(
                surface,
                "acquire",
                principal,
                2,
                "usage",
                "INVALID_ARGUMENT",
                "missing required argument rel_path",
                "none",
                false,
            );
        };
        let reason = args
            .get("reason")
            .and_then(JsonValue::as_str)
            .unwrap_or("unspecified");
        let ttl = args.get("ttl").and_then(JsonValue::as_str).unwrap_or("30m");
        let dry_run = args
            .get("dry_run")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);
        let ikey = args.get("idempotency_key").and_then(JsonValue::as_str);

        let payload_digest = sha256_hex(
            format!("acquire|{principal}|{rel_path}|{ttl}|{reason}|{dry_run}").as_bytes(),
        );
        if let Some(k) = ikey {
            let scoped = format!("{principal}|acquire|{k}");
            if let Some(existing) = self.idempotency.get(&scoped).cloned() {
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
        }

        if let Some(existing_id) = self.by_path.get(rel_path)
            && let Some(rec) = self.leases.get(existing_id)
            && !rec.fenced
        {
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

        if dry_run {
            let preview = LeaseRecord {
                id: "lease-dry-run".to_string(),
                target: format!(
                    "obj-dir-{}",
                    sha256_hex(rel_path.as_bytes())[..8].to_string()
                ),
                path: rel_path.to_string(),
                holder: principal.to_string(),
                token: self.next_token,
                expires: "2026-12-31T00:00:00Z".to_string(),
                reason: reason.to_string(),
                fenced: false,
                handoff: "Ready".to_string(),
            };
            let data = Self::lease_to_json(&preview, true, true);
            return self.ok_envelope(surface, "acquire", principal, data, false);
        }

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
            expires: "2026-12-31T00:00:00Z".to_string(),
            reason: reason.to_string(),
            fenced: false,
            handoff: "Ready".to_string(),
        };
        let data = Self::lease_to_json(&rec, true, true);
        self.by_path.insert(rel_path.to_string(), lease_id.clone());
        self.leases.insert(lease_id, rec);

        if let Some(k) = ikey {
            let scoped = format!("{principal}|acquire|{k}");
            self.idempotency.insert(
                scoped,
                IdemEntry {
                    request_hash: payload_digest,
                    response: data.clone(),
                },
            );
        }
        self.ok_envelope(surface, "acquire", principal, data, false)
    }

    fn handle_list(
        &mut self,
        surface: &str,
        principal: &str,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
        let holder_filter = args.get("holder").and_then(JsonValue::as_str);
        let include_foreign = args
            .get("fields")
            .and_then(JsonValue::as_str)
            .is_some_and(|f| f.contains("path") || f.contains("reason"));
        let cleared = args
            .get("clearance")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        let mut items = Vec::new();
        for rec in self.leases.values() {
            if let Some(hf) = holder_filter
                && rec.holder != hf
            {
                continue;
            }
            items.push(Self::lease_to_json(rec, include_foreign, cleared));
        }
        let data = jobj(vec![("items", JsonValue::Array(items))]);
        self.ok_envelope(surface, "list", principal, data, false)
    }

    fn handle_show(
        &mut self,
        surface: &str,
        principal: &str,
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
        let include_foreign = args
            .get("fields")
            .and_then(JsonValue::as_str)
            .is_some_and(|f| f.contains("path") || f.contains("reason"));
        let cleared = args
            .get("clearance")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false);

        match self.leases.get(lease_id) {
            Some(rec) => {
                let data = Self::lease_to_json(rec, include_foreign, cleared);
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
        let reason = args
            .get("reason")
            .and_then(JsonValue::as_str)
            .unwrap_or("admin-revoke");
        let ikey = args.get("idempotency_key").and_then(JsonValue::as_str);

        let payload_digest = sha256_hex(
            format!("revoke|{principal}|{lease_id}|{expected_token}|{reason}").as_bytes(),
        );
        if let Some(k) = ikey {
            let scoped = format!("{principal}|revoke|{k}");
            if let Some(existing) = self.idempotency.get(&scoped).cloned() {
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
        if rec.token != expected_token {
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

        let previous = rec.token;
        let advanced = self.next_token;
        self.next_token += 1;
        rec.token = advanced;
        rec.fenced = true;
        rec.handoff = "SyncPending".to_string();

        let receipt = jobj(vec![
            ("lease", jstr(lease_id)),
            ("previous", jstr(&previous.to_string())),
            ("advanced", jstr(&advanced.to_string())),
            ("handoff", jstr("SyncPending")),
        ]);
        if let Some(k) = ikey {
            let scoped = format!("{principal}|revoke|{k}");
            self.idempotency.insert(
                scoped,
                IdemEntry {
                    request_hash: payload_digest,
                    response: receipt.clone(),
                },
            );
        }
        self.ok_envelope(surface, "revoke", principal, receipt, false)
    }

    fn handle_complete_sync(
        &mut self,
        surface: &str,
        principal: &str,
        args: &BTreeMap<String, JsonValue>,
    ) -> JsonValue {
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
        rec.handoff = "Ready".to_string();
        let data = jobj(vec![("lease", jstr(lease_id)), ("handoff", jstr("Ready"))]);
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
            Some(rec) if !rec.fenced && rec.token == tok => {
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
    let mut stream = UnixStream::connect(sock_path).map_err(|e| {
        format!(
            "failed to connect to hosted socket {}: {e}",
            sock_path.display()
        )
    })?;
    let line = format!("{}\n", request.to_canonical_string());
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("socket write failed: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("socket flush failed: {e}"))?;
    let mut reader = BufReader::new(stream);
    let mut reply = String::new();
    reader
        .read_line(&mut reply)
        .map_err(|e| format!("socket read failed: {e}"))?;
    parse_json(reply.trim()).map_err(|e| format!("invalid reply JSON from hosted service: {e}"))
}

/// Run the integrated hosted `fos.lease@1` sample over a real Unix-domain socket
/// across IPC, MCP, and CLI surfaces (`fos-jdt`).
pub fn run_hosted_sample(sock_path: &Path) -> Result<JsonValue, String> {
    if sock_path.exists() {
        return Err(format!(
            "refusing to bind over existing socket path {}",
            sock_path.display()
        ));
    }
    let listener = UnixListener::bind(sock_path)
        .map_err(|e| format!("failed to bind UnixListener {}: {e}", sock_path.display()))?;

    let server = thread::spawn(move || {
        let mut state = LeaseState::new();
        for conn in listener.incoming() {
            let Ok(mut stream) = conn else {
                break;
            };
            let mut line = String::new();
            let mut reader = BufReader::new(stream.try_clone().expect("clone unix stream"));
            if reader.read_line(&mut line).is_err() || line.trim().is_empty() {
                continue;
            }
            let trimmed = line.trim();
            if trimmed == "SHUTDOWN" {
                let _ = stream.write_all(b"{\"ok\":true}\n");
                break;
            }
            let reply = match parse_json(trimmed) {
                Ok(req) => state.handle_request(&req),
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
        let resp = send_hosted_rpc(sock_path, &req)?;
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
        let resp = send_hosted_rpc(sock_path, &req)?;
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
        let resp = send_hosted_rpc(sock_path, &req)?;
        let raw = resp.to_canonical_string();
        if raw.contains("HOSTILE_FOREIGN_TEXT_CANARY") {
            return Err(format!(
                "FOS-INV-38 leak: foreign text appeared in default list on {surface}"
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
        let resp = send_hosted_rpc(sock_path, &req)?;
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

    // 5. Revoke (DEC-87): advances fence once -> SyncPending; retry same key returns SAME advanced fence;
    //    old token immediately fails check_write with StaleFence; complete_sync transitions to Ready!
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
    let rev1 = send_hosted_rpc(sock_path, &revoke_req)?;
    let rev2 = send_hosted_rpc(sock_path, &revoke_req)?;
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

    let write_old = send_hosted_rpc(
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

    let sync_done = send_hosted_rpc(
        sock_path,
        &jobj(vec![
            ("surface", jstr("ipc")),
            ("method", jstr("complete_sync")),
            ("principal", jstr("mount-daemon")),
            ("grants", JsonValue::Array(Vec::new())),
            ("args", jobj(vec![("lease", jstr(&acquired_lease_id))])),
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

    // Reacquire succeeds cleanly after revoke.
    let reacquire = send_hosted_rpc(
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
                ]),
            ),
        ]),
    )?;
    if reacquire.get("ok") != Some(&JsonValue::Bool(true)) {
        return Err(format!("reacquire failed after revoke: {reacquire:?}"));
    }

    // Graceful shutdown over socket.
    if let Ok(mut stream) = UnixStream::connect(sock_path) {
        let _ = stream.write_all(b"SHUTDOWN\n");
    }
    let _ = server.join();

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
    report.insert("reacquire_ok".to_string(), JsonValue::Bool(true));
    Ok(JsonValue::Object(report))
}
