//! `AGT.03 G1` (`fos-zwqbc`: `fos-ncc`, `fos-oiu`, `fos-63h`, `fos-0tl`, `fos-a42`):
//! Generated Nerve-backed `fos` CLI runtime, capability-scoped discovery, strict
//! intent correction, independent TOON/JSON/human rendering, D.3 foreign-text
//! wrapping, uncounted truncation with cursors, causal `--min-anchor` reads,
//! dry-run/idempotency routing, and output-stream verifier (`§23.4`, `§D.1–D.9`).
#![forbid(unsafe_code)]

use crate::ast::{EffectClass, InterfaceDef, MethodDef, ServiceDef, TypeExpr};
use crate::codegen::{
    MAX_SCALAR_ABS, WireTypeCatalog, cli_commands, has_replay_wrapper, is_non_empty_clean_str,
    is_valid_duration_str, is_valid_nerve_name, is_valid_scalar_int, record_declares_field,
    validate_replay_fields, validate_wire_type_value,
};
use crate::contract_kit::{
    EpistemicValue, advises_resend_value, class_exit, exit_class, is_warning, reply_exit,
    unknown_field, valid_disposition, validate_agent_envelope,
};
use crate::hosted::{
    LabFault, LabTransport, SAMPLE_PRINCIPAL, exchange_lease, request_digest, start_lease_sample,
    valid_lease_path, valid_lease_timestamp,
};
use crate::json::{JsonValue, parse_canonical_u64_str, parse_json};
use crate::parser::{BUILTIN_TYPES, parse_and_validate};
use crate::plane_session::{
    Deadline, Next, PlaneSession, SESSION_LIMIT_NOT_KEPT_CODE, SESSION_STORE_REFUSED_CODE,
    check_unix_socket_path, connect_agent_socket, refuse_operator_socket, session_store_refused,
    shell_word, socket_path_too_long, unique,
};
use crate::secret_input;
use crate::sha256::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::Ordering;
use std::time::Duration;

pub const FOS_TOOL_VERSION: &str = "fos 1.0.0";

/// Complete §23.4 v1.0 top-level noun catalog (47 canonical nouns).
pub const V1_TOP_LEVEL_NOUNS: &[&str] = &[
    "zone",
    "graft",
    "image",
    "session",
    "agent",
    "swarm",
    "mux",
    "pane",
    "mission",
    "mail",
    "lease",
    "slot",
    "workspace",
    "budget",
    "approve",
    "warden",
    "audit",
    "secret",
    "mediation",
    "attest",
    "situation",
    "verify",
    "atlas",
    "witness",
    "depot",
    "update",
    "config",
    "net",
    "device",
    "run",
    "git",
    "pool",
    "debug",
    "console",
    "wait",
    "explain",
    "trace",
    "metrics",
    "crash",
    "transfer",
    "memory",
    "skill",
    "connector",
    "mcp",
    "doctor",
    "capabilities",
    "robot-docs",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputFormat {
    Toon,
    Json,
    Human,
}

impl OutputFormat {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "toon" => Ok(Self::Toon),
            "json" => Ok(Self::Json),
            "human" => Ok(Self::Human),
            _ => Err("unsupported format (expected toon|json|human)".into()),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Toon => "toon",
            Self::Json => "json",
            Self::Human => "human",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommandSpec {
    pub path: Vec<String>,
    pub flags: Vec<String>,
    pub interface: String,
    pub method: String,
    pub summary: String,
    pub effect: String,
    pub requires: String,
    pub idempotency: String,
    pub dry_run: bool,
    pub paged: bool,
    pub local_r0_discovery: bool,
    pub visible: bool,
    pub held: bool,
    pub tier: String,
    pub errors: Vec<String>,
}

impl CommandSpec {
    pub fn cli_form(&self) -> String {
        format!("fos {}", self.path.join(" "))
    }

    pub fn key(&self) -> String {
        self.path.join(" ")
    }
}

#[derive(Clone, Debug)]
pub struct LeaseItem {
    pub id: String,
    pub target: String,
    pub holder: String,
    pub token: u64,
    pub expires: String,
    pub path: String,
    pub reason: String,
}

pub struct FosRuntime {
    embedding: &'static str,
    lab: LabTransport,
    dynamic_iface: Option<InterfaceDef>,
    next_plane_req: u64,
    pub principal: String,
    pub session: String,
    pub zone: String,
    pub policy_epoch: String,
    pub narrow_clearance: bool,
    pub projection_gen: u64,
    pub projection_seq: u64,
    /// The cut that the peer named in its last reply.
    peer_anchor: Option<JsonValue>,
    commands: Vec<CommandSpec>,
    pub leases: Vec<LeaseItem>,
    pub mutations: usize,
}

#[derive(Clone, Debug)]
pub struct FosReply {
    pub exit_code: u8,
    pub envelope: JsonValue,
    pub rendered: String,
    pub format: OutputFormat,
    pub dispatched: bool,
    pub mutations: usize,
}

#[derive(Default)]
struct LeaseRead {
    id: Option<String>,
    holder: Option<String>,
    sample: bool,
    limit: Option<usize>,
    cursor: Option<String>,
    uncounted: bool,
    fields: BTreeSet<String>,
    min_anchor: Option<String>,
    catch_up_to: Option<u64>,
    socket: Option<String>,
    session: Option<String>,
    epoch: Option<u64>,
    session_mac: Option<String>,
}

#[derive(Clone, Default)]
struct AuthOverlay<'a> {
    session: Option<&'a str>,
    epoch: Option<u64>,
    session_mac: Option<&'a str>,
}

impl AuthOverlay<'_> {
    fn attach(&self, pairs: &mut Vec<(&str, JsonValue)>) {
        if let Some(s) = self.session {
            pairs.push(("session", jstr(s)));
        }
        if let Some(ep) = self.epoch {
            pairs.push(("epoch", jstr(&ep.to_string())));
        }
        if let Some(mac) = self.session_mac {
            pairs.push(("session_mac", jstr(mac)));
        }
    }
}

fn valid_identifier(value: &str) -> bool {
    value
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

/// Whether the refusal of a held lease says what `LeaseHeld` declares, and nothing else.
fn names_the_holder(error: &JsonValue) -> bool {
    let Some(evidence) = error.get("evidence") else {
        return false;
    };
    let known = |field| {
        let value = evidence.get(field)?;
        let sound = value.as_object()?.len() == 2 && value.get("state")?.as_str()? == "Known";
        value.get("value")?.as_str().filter(|_| sound)
    };
    let withheld = jobj(vec![
        ("state", jstr("Withheld")),
        ("how", jstr("requires lease(audit) clearance")),
    ]);
    evidence.as_object().is_some_and(|fields| fields.len() == 3)
        && evidence
            .get("lease")
            .and_then(JsonValue::as_str)
            .is_some_and(valid_identifier)
        && (evidence.get("holder") == Some(&withheld)
            || known("holder")
                .is_some_and(|who| !who.is_empty() && !who.chars().any(char::is_control)))
        && known("expires").is_some_and(valid_lease_timestamp)
}

impl LeaseRead {
    // Validate the returned selection independently of the peer's data hash.
    // In particular an unselected reason or a hidden payload on Withheld must
    // never reach any renderer, even through an otherwise well-formed row.
    fn checked_id<'a>(
        &self,
        row: &'a JsonValue,
        narrow: bool,
        principal: &str,
        preview: bool,
    ) -> Option<&'a str> {
        let id = row.get("id")?.as_str()?;
        let target = row.get("target")?.as_str()?;
        let expires = row.get("expires")?.as_str()?;
        if !valid_identifier(id)
            || !valid_identifier(target)
            || (id == "lease-dry-run") != preview
            || self.id.as_deref().is_some_and(|expected| id != expected)
            || !valid_lease_timestamp(expires)
        {
            return None;
        }
        crate::json::decode_strict_u64(row.get("token")?, "token").ok()?;
        let holder = row.get("holder")?;
        let withholds = |v: &JsonValue, how: &str| {
            v.get("state").and_then(JsonValue::as_str) == Some("Withheld")
                && v.as_object().is_some_and(|m| m.len() == 2)
                && v.get("how").and_then(JsonValue::as_str) == Some(how)
        };
        let owner = if narrow {
            if !withholds(holder, "requires lease(audit) clearance") {
                return None;
            }
            None
        } else {
            let value = holder.get("value")?.as_str()?;
            if holder.as_object()?.len() != 2
                || holder.get("state")?.as_str()? != "Known"
                || value.is_empty()
                || value.chars().any(char::is_control)
                || self
                    .holder
                    .as_deref()
                    .is_some_and(|expected| value != expected)
            {
                return None;
            }
            Some(value)
        };
        let mut count = 5;
        for field in ["path", "reason"] {
            if !self.fields.contains(field) {
                continue;
            }
            count += 1;
            let value = row.get(field)?;
            if withholds(value, "requires lease(foreign_text) clearance or ownership") {
                continue;
            }
            let inner = value.get("value")?;
            if narrow
                || (!self.sample && owner != Some(principal))
                || value.as_object()?.len() != 2
                || value.get("state")?.as_str()? != "Known"
                || inner.as_object()?.len() != 3
                || inner.get("label")?.as_str()? != "foreign-text"
                || inner.get("origin")?.as_str()? != owner?
                || inner.get("untrusted")?.as_str().is_none()
            {
                return None;
            }
        }
        (row.as_object()?.len() == count).then_some(id)
    }
}

fn jobj(entries: Vec<(&str, JsonValue)>) -> JsonValue {
    let mut map = BTreeMap::new();
    for (k, v) in entries {
        map.insert(k.to_string(), v);
    }
    JsonValue::Object(map)
}

fn jstr(s: &str) -> JsonValue {
    JsonValue::Str(s.to_string())
}

/// D.3 foreign-text isolation wrapper: never interpolates raw untrusted bytes into system text.
pub fn wrap_foreign_text(origin: &str, raw: &str) -> JsonValue {
    jobj(vec![
        ("label", jstr("foreign-text")),
        ("origin", jstr(origin)),
        ("untrusted", jstr(raw)),
    ])
}

fn unknown_anchor(reason: &str) -> JsonValue {
    jobj(vec![("state", jstr("Unknown")), ("reason", jstr(reason))])
}

/// Accept a valid string cut or an Appendix D.4 `Unknown` anchor from a peer;
/// never invent a cut when the peer omitted or mangled `meta.anchor`.
fn peer_anchor_from_meta(meta: Option<&JsonValue>) -> JsonValue {
    if let Some(anchor) = meta.and_then(|m| m.get("anchor")) {
        match anchor {
            JsonValue::Str(cut) if valid_identifier(cut) => return jstr(cut),
            other => {
                if matches!(
                    EpistemicValue::from_json(other),
                    Ok(EpistemicValue::Unknown { ref reason })
                        if !reason.trim().is_empty() && !reason.chars().any(char::is_control)
                ) {
                    return other.clone();
                }
            }
        }
    }
    unknown_anchor("peer_anchor_missing")
}

/// Parse signed causal anchor `a_<gen>_<seq>`.
/// Wrapper options must never separate one of these flags from its value.
pub fn option_takes_value(flag: &str) -> bool {
    matches!(
        flag,
        "--path"
            | "--rel-path"
            | "--holder"
            | "--id"
            | "--lease"
            | "--dir"
            | "--ttl"
            | "--key-ttl"
            | "--challenge-ttl"
            | "--reason"
            | "--cursor"
            | "--fields"
            | "--min-anchor"
            | "--catch-up-to"
            | "--expected-token"
            | "--idempotency-key"
            | "--operation"
            | "--approval-id"
            | "--approval-token-file"
            | "--session"
            | "--epoch"
            | "--session-mac-file"
            | "--socket"
            | "--plane-socket"
            | "--principal"
            | "--deadline"
            | "--embedding"
            | "--limit"
            | "--format"
            | "--meta"
    )
}

pub fn parse_anchor(raw: &str) -> Result<(u64, u64), String> {
    let body = raw
        .strip_prefix("a_")
        .ok_or("malformed anchor (expected a_<gen>_<seq>)")?;
    let (g_s, s_s) = body
        .split_once('_')
        .ok_or("malformed anchor (expected a_<gen>_<seq>)")?;
    let generation =
        crate::json::parse_canonical_u64_str(g_s).map_err(|_| "invalid anchor generation")?;
    let seq = crate::json::parse_canonical_u64_str(s_s).map_err(|_| "invalid anchor sequence")?;
    if generation == 0 {
        return Err("anchor generation must be >= 1".to_string());
    }
    Ok((generation, seq))
}

pub fn format_anchor(generation: u64, seq: u64) -> String {
    format!("a_{generation}_{seq}")
}

/// Exact Levenshtein edit distance for §23.4 intent correction.
pub fn edit_distance(a: &str, b: &str) -> usize {
    let av: Vec<char> = a.chars().collect();
    let bv: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=bv.len()).collect();
    let mut curr = vec![0usize; bv.len() + 1];
    for (i, &ac) in av.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &bc) in bv.iter().enumerate() {
            let cost = usize::from(ac != bc);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        prev.copy_from_slice(&curr);
    }
    prev[bv.len()]
}

/// Build the Nerve-generated command catalog from `nerve/lease.nerve` plus G1 bootstrap methods.
fn build_command_tree(
    lease_iface: &InterfaceDef,
    hold_lease_revoke: bool,
) -> Result<Vec<CommandSpec>, String> {
    // Compare the caller's selected IDL with the compiled service contract,
    // including optional inputs, defaults, grant clauses and wire widths.
    let compiled = parse_and_validate(include_str!("../../../../nerve/lease.nerve"))
        .map_err(|e| format!("{e:?}"))?;
    let generated = cli_commands(lease_iface);
    if generated != cli_commands(&compiled)
        || !crate::check::check_evolution(&compiled, lease_iface).is_empty()
        || !crate::check::check_evolution(lease_iface, &compiled).is_empty()
        || lease_iface.services.len() != 1
        || lease_iface.services[0].name != "Lease"
        || lease_iface.name != "fos.lease"
        || lease_iface.major != 1
        || generated.len() != 4
    {
        return Err("no compatible fos.lease@1 transport binding".into());
    }
    // 1. Public local R0 discovery commands (eligible for §23.4 edit-distance-1 typo correction),
    //    2. Default read binding for `fos situation` (G1 audit-volatile posture),
    //    3. Nested 3-level command path from §23.4 (`fos memory proof show`).
    let mut out = vec![
        CommandSpec {
            path: vec!["capabilities".to_string()],
            flags: vec![],
            interface: "fos.discovery@1".to_string(),
            method: "capabilities".to_string(),
            summary: "List reachable Nerve methods, effects, and held grants".to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
        CommandSpec {
            path: vec!["robot-docs".to_string(), "guide".to_string()],
            flags: vec![],
            interface: "fos.discovery@1".to_string(),
            method: "robot_docs_guide".to_string(),
            summary: "Token-bounded machine orientation generated from reachable interfaces"
                .to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
        CommandSpec {
            path: vec!["situation".to_string()],
            flags: vec!["--min-anchor".into()],
            interface: "fos.situation@1".to_string(),
            method: "show".to_string(),
            summary: "Show G1 bootstrap situation health slice and audit posture".to_string(),
            effect: "R0".to_string(),
            requires: "session(read)".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: false,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec!["ProjectionLag".to_string()],
        },
        CommandSpec {
            path: vec![
                "memory".to_string(),
                "proof".to_string(),
                "show".to_string(),
            ],
            flags: vec![],
            interface: "fos.memory@1".to_string(),
            method: "proof_show".to_string(),
            summary: "Inspect proof metadata for a memory recall record".to_string(),
            effect: "R0".to_string(),
            requires: "memory(read)".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: false,
            visible: true,
            held: true,
            tier: "extended".to_string(),
            errors: vec!["NotFound".to_string()],
        },
    ];
    // 4. Every method generated directly from parsed `fos.lease@1` Nerve AST.
    // Descriptions in a caller-supplied file are not trusted robot instructions.
    for svc in &compiled.services {
        for (m, binding) in svc.methods.iter().zip(&generated) {
            if !matches!(m.name.as_str(), "acquire" | "list" | "show" | "revoke") {
                return Err("lease method has no runtime producer".into());
            }
            let mut flags = binding
                .get("flags")
                .and_then(JsonValue::as_array)
                .ok_or("missing generated flags")?
                .iter()
                .map(|f| {
                    f.get("flag")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                        .ok_or("missing generated option")
                })
                .collect::<Result<Vec<_>, _>>()?;
            flags.push("--socket".into());
            flags.push("--stale-authority".into());
            flags.push("--session".into());
            flags.push("--epoch".into());
            flags.push("--session-mac-file".into());
            let extra: &[&str] = match m.name.as_str() {
                "list" => &[
                    "--limit",
                    "--cursor",
                    "--uncounted",
                    "--min-anchor",
                    "--catch-up-to",
                    "--sample-leases",
                ],
                "show" => &["--sample-leases"],
                "acquire" => &[
                    "--simulate-lost-reply",
                    "--drop-reply-on-commit",
                    "--key-ttl",
                ],
                "revoke" => &[
                    "--request-approval",
                    "--approval-id",
                    "--approval-token-file",
                    "--challenge-ttl",
                    "--key-ttl",
                    "--simulate-lost-reply",
                    "--drop-reply-on-commit",
                ],
                _ => &[],
            };
            flags.extend(extra.iter().map(|s| s.to_string()));
            let held = if m.name == "revoke" {
                hold_lease_revoke
            } else {
                true
            };
            let req = if m.requires.is_empty() {
                "none".to_string()
            } else {
                m.requires
                    .iter()
                    .map(|r| format!("{}:{}({})", r.param, r.kind, r.right))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let doc_line = m
                .doc
                .first()
                .cloned()
                .unwrap_or_else(|| format!("Nerve method {}.{}", lease_iface.name, m.name));
            out.push(CommandSpec {
                path: binding
                    .get("command")
                    .and_then(JsonValue::as_str)
                    .and_then(|s| s.strip_prefix("fos "))
                    .ok_or("missing command")?
                    .split_whitespace()
                    .map(str::to_owned)
                    .collect(),
                flags,
                interface: format!("{}@{}", lease_iface.name, lease_iface.major),
                method: m.name.clone(),
                summary: doc_line,
                effect: m.effect.map_or("R0", |e| e.as_str()).to_string(),
                requires: req,
                idempotency: if m.idempotency_key {
                    "key".to_string()
                } else {
                    "natural".to_string()
                },
                dry_run: m.dry_run,
                paged: matches!(m.ret, TypeExpr::Page(_)),
                local_r0_discovery: false,
                visible: true,
                held,
                tier: m.tier.clone().unwrap_or_else(|| "core".to_string()),
                errors: m.errors.clone(),
            });
        }
    }
    // The D.2 read-only recovery path inherits the original method's authority.
    if let Some(acquire) = out
        .iter()
        .find(|c| c.key() == "lease acquire" && c.idempotency == "key")
    {
        out.push(CommandSpec {
            path: vec!["lease".into(), "status".into()],
            flags: vec![
                "--idempotency-key".into(),
                "--operation".into(),
                "--socket".into(),
                "--stale-authority".into(),
                "--session".into(),
                "--epoch".into(),
                "--session-mac-file".into(),
            ],
            method: "status".into(),
            summary: "Look up the original acquire by saved key without dispatch".into(),
            effect: "R0".into(),
            idempotency: "natural".into(),
            dry_run: false,
            errors: vec!["DispositionUnavailable".into(), "PermissionDenied".into()],
            ..acquire.clone()
        });
    }
    let mut seen = BTreeSet::new();
    if out.iter().any(|c| !seen.insert(c.key())) {
        return Err("duplicate command path".into());
    }
    Ok(out)
}

/// Build a 100% AST-driven command tree for `fos.workspace@3` or any dynamically loaded
/// non-`fos.lease` Nerve interface (`fos-rgwtt`, `fos-qrl56`), without hardcoding methods.
fn build_dynamic_command_tree(
    iface: &InterfaceDef,
    narrow_clearance: bool,
) -> Result<Vec<CommandSpec>, String> {
    if iface.services.is_empty() {
        return Err("Nerve interface declares no services".into());
    }
    let generated = cli_commands(iface);
    let iface_tag = format!("{}@{}", iface.name, iface.major);
    let mut out = vec![
        CommandSpec {
            path: vec!["capabilities".to_string()],
            flags: vec![],
            interface: "fos.discovery@1".to_string(),
            method: "capabilities".to_string(),
            summary: "List reachable Nerve methods, effects, and held grants".to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
        CommandSpec {
            path: vec!["robot-docs".to_string(), "guide".to_string()],
            flags: vec![],
            interface: "fos.discovery@1".to_string(),
            method: "robot_docs_guide".to_string(),
            summary: "Token-bounded machine orientation generated from reachable interfaces"
                .to_string(),
            effect: "R0".to_string(),
            requires: "none".to_string(),
            idempotency: "natural".to_string(),
            dry_run: false,
            paged: false,
            local_r0_discovery: true,
            visible: true,
            held: true,
            tier: "core".to_string(),
            errors: vec![],
        },
    ];

    let mut gen_iter = generated.iter();
    for svc in &iface.services {
        let svc_kebab = svc.name.to_ascii_lowercase().replace('_', "-");
        for m in &svc.methods {
            let binding = gen_iter
                .next()
                .ok_or("generated CLI descriptor count mismatch")?;
            let eff = m
                .effect
                .ok_or_else(|| format!("method {} missing effect class", m.name))?;
            let mut flags = binding
                .get("flags")
                .and_then(JsonValue::as_array)
                .ok_or("missing generated flags")?
                .iter()
                .map(|f| {
                    f.get("flag")
                        .and_then(JsonValue::as_str)
                        .map(str::to_owned)
                        .ok_or("missing generated option")
                })
                .collect::<Result<Vec<_>, _>>()?;
            for extra in [
                "--socket",
                "--plane-socket",
                "--deadline",
                "--principal",
                "--stale-authority",
                "--session",
                "--epoch",
                "--session-mac-file",
            ] {
                if !flags.iter().any(|f| f == extra) {
                    flags.push(extra.to_string());
                }
            }
            let held = !(narrow_clearance && matches!(eff, EffectClass::R2 | EffectClass::R3));
            let visible = held;
            let req = if m.requires.is_empty() {
                "none".to_string()
            } else {
                m.requires
                    .iter()
                    .map(|r| format!("{}:{}({})", r.param, r.kind, r.right))
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let summary = m
                .doc
                .first()
                .map(|line| line.trim().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("Invoke {iface_tag} {}.{}", svc.name, m.name));
            let method_kebab = m.name.replace('_', "-");
            out.push(CommandSpec {
                path: vec![svc_kebab.clone(), method_kebab],
                flags,
                interface: iface_tag.clone(),
                method: m.name.clone(),
                summary,
                effect: eff.as_str().to_string(),
                requires: req,
                idempotency: if m.idempotency_key {
                    "key".to_string()
                } else {
                    "natural".to_string()
                },
                dry_run: m.dry_run,
                paged: matches!(m.ret, TypeExpr::Page(_)),
                local_r0_discovery: false,
                visible,
                held,
                tier: m.tier.clone().unwrap_or_else(|| "core".to_string()),
                errors: m.errors.clone(),
            });
        }
    }
    let mut seen = BTreeSet::new();
    if out.iter().any(|c| !seen.insert(c.key())) {
        return Err("duplicate command path".into());
    }
    Ok(out)
}

fn is_bool_type(ty: &TypeExpr) -> bool {
    match ty {
        TypeExpr::Named(n) => n == "bool",
        TypeExpr::Option(inner) => is_bool_type(inner),
        _ => false,
    }
}

/// A list of these is given as `a,b,c`, any other as JSON.
fn is_plain_text(ty: &TypeExpr) -> bool {
    matches!(ty, TypeExpr::Named(n) if BUILTIN_TYPES.contains(&n.as_str())
        && !matches!(n.as_str(), "Scalar" | "WitnessPayload"))
}

fn is_dir_handle_type(ty: &TypeExpr) -> bool {
    match ty {
        TypeExpr::Named(n) => n == "DirHandle",
        TypeExpr::Option(inner) => is_dir_handle_type(inner),
        _ => false,
    }
}

/// Types that the command line parses as JSON rather than plain text.
fn cli_takes_json(catalog: &WireTypeCatalog, ty: &TypeExpr) -> bool {
    match ty {
        TypeExpr::Option(inner) => cli_takes_json(catalog, inner),
        TypeExpr::Map(_) | TypeExpr::Untrusted(_) | TypeExpr::Epistemic(_) | TypeExpr::Page(_) => {
            true
        }
        TypeExpr::List(inner) => !is_plain_text(inner),
        TypeExpr::Named(n) => {
            matches!(n.as_str(), "Scalar" | "WitnessPayload")
                || catalog.records.contains_key(n.as_str())
        }
    }
}

fn decode_typed_cli_arg(
    catalog: &WireTypeCatalog,
    ty: &TypeExpr,
    raw: &str,
) -> Result<JsonValue, String> {
    match ty {
        TypeExpr::Option(inner) => {
            if raw == "null" && cli_takes_json(catalog, inner) {
                Ok(JsonValue::Null)
            } else {
                decode_typed_cli_arg(catalog, inner, raw)
            }
        }
        TypeExpr::Untrusted(_) | TypeExpr::Epistemic(_) => {
            let parsed = parse_json(raw).map_err(|e| format!("expected JSON object: {e}"))?;
            validate_wire_type_value("value", ty, false, &parsed, catalog)?;
            Ok(parsed)
        }
        TypeExpr::Named(n) => match n.as_str() {
            "bool" => match raw {
                "true" => Ok(JsonValue::Bool(true)),
                "false" => Ok(JsonValue::Bool(false)),
                _ => Err("expected boolean true or false".into()),
            },
            "u64" => {
                // As text: a peer may read a number as binary64 (plan, Appendix D).
                parse_canonical_u64_str(raw)
                    .map(|v| jstr(&v.to_string()))
                    .map_err(|_| "expected canonical unsigned integer".to_string())
            }
            "u32" => {
                let v = parse_canonical_u64_str(raw)
                    .map_err(|_| "expected canonical u32 integer".to_string())?;
                if v > u64::from(u32::MAX) {
                    return Err("integer exceeds u32 range".into());
                }
                Ok(JsonValue::Int(v as i64))
            }
            "u16" => {
                let v = parse_canonical_u64_str(raw)
                    .map_err(|_| "expected canonical u16 integer".to_string())?;
                if v > u64::from(u16::MAX) {
                    return Err("integer exceeds u16 range".into());
                }
                Ok(JsonValue::Int(v as i64))
            }
            "u8" => {
                let v = parse_canonical_u64_str(raw)
                    .map_err(|_| "expected canonical u8 integer".to_string())?;
                if v > u64::from(u8::MAX) {
                    return Err("integer exceeds u8 range".into());
                }
                Ok(JsonValue::Int(v as i64))
            }
            "u128" => {
                if raw.is_empty()
                    || !raw.bytes().all(|b| b.is_ascii_digit())
                    || (raw.len() > 1 && raw.starts_with('0'))
                {
                    return Err("expected canonical unsigned u128 integer".into());
                }
                let v = raw
                    .parse::<u128>()
                    .map_err(|_| "integer exceeds u128 range".to_string())?;
                Ok(jstr(&v.to_string()))
            }
            "i64" | "i32" | "i128" => {
                if raw.starts_with('+')
                    || (raw.starts_with('0') && raw.len() > 1)
                    || raw.starts_with("-0")
                {
                    return Err("non-canonical signed integer".into());
                }
                if n == "i128" {
                    let v = raw
                        .parse::<i128>()
                        .map_err(|_| "expected canonical signed i128 integer".to_string())?;
                    return Ok(jstr(&v.to_string()));
                }
                let v = raw
                    .parse::<i64>()
                    .map_err(|_| "expected canonical signed integer".to_string())?;
                if n == "i32" {
                    if i32::try_from(v).is_err() {
                        return Err("integer exceeds i32 range".into());
                    }
                    Ok(JsonValue::Int(v))
                } else {
                    // As text: a peer may read a number as binary64 (plan, Appendix D).
                    Ok(jstr(&v.to_string()))
                }
            }
            "Duration" => {
                if !is_valid_duration_str(raw) {
                    return Err("invalid duration literal".into());
                }
                Ok(jstr(raw))
            }
            "Text" => Ok(jstr(raw)),
            "SecretText" => {
                if raw.is_empty() {
                    Err("secret must not be empty".into())
                } else {
                    Ok(jstr(raw))
                }
            }
            "Name" | "Hash" | "PrincipalRef" | "LeaseId" | "FieldSet" => {
                if !is_valid_nerve_name(raw) {
                    return Err(format!(
                        "expected non-empty {n} of 1..=256 visible ASCII chars without spaces"
                    ));
                }
                Ok(jstr(raw))
            }
            "RelPath" | "DirHandle" => {
                if raw.is_empty() {
                    return Err(format!("expected non-empty {n}"));
                }
                Ok(jstr(raw))
            }
            "Scalar" => match parse_json(raw) {
                Ok(val @ (JsonValue::Bool(_) | JsonValue::Str(_))) => Ok(val),
                Ok(val @ JsonValue::Int(n)) if is_valid_scalar_int(n) => Ok(val),
                Ok(JsonValue::Int(_)) => Err(format!(
                    "expected Scalar integer in -{MAX_SCALAR_ABS}..={MAX_SCALAR_ABS}"
                )),
                _ => Err("expected JSON boolean, integer, or string scalar".into()),
            },
            "WitnessPayload" => match parse_json(raw) {
                Ok(val @ JsonValue::Object(_)) => Ok(val),
                _ => Err("expected a JSON object".into()),
            },
            "Timestamp" | "ObjectAlias" | "LeaseAdminHandle" => {
                if !is_non_empty_clean_str(raw) {
                    return Err(format!("expected non-empty {n} without control characters"));
                }
                Ok(jstr(raw))
            }
            other => {
                if let Some(variants) = catalog.enums.get(other) {
                    if variants.iter().any(|v| v == raw) {
                        Ok(jstr(raw))
                    } else {
                        Err(format!(
                            "expected one of [{}] for enum `{other}`",
                            variants.join(", ")
                        ))
                    }
                } else if catalog.records.contains_key(other) {
                    let parsed =
                        parse_json(raw).map_err(|e| format!("expected JSON object: {e}"))?;
                    validate_wire_type_value("value", ty, false, &parsed, catalog)?;
                    Ok(parsed)
                } else if other.ends_with("Handle")
                    || other.ends_with("Id")
                    || other.ends_with("Alias")
                    || other.ends_with("Ref")
                {
                    if !is_non_empty_clean_str(raw) {
                        return Err(format!(
                            "expected non-empty {other} without control characters"
                        ));
                    }
                    Ok(jstr(raw))
                } else {
                    Err(format!("unrecognized parameter type `{other}`"))
                }
            }
        },
        TypeExpr::List(inner) if is_plain_text(inner) => {
            if raw.is_empty() {
                return Ok(JsonValue::Array(Vec::new()));
            }
            if raw.starts_with('[') {
                let parsed = parse_json(raw).map_err(|e| format!("expected a JSON array: {e}"))?;
                validate_wire_type_value("value", ty, false, &parsed, catalog)?;
                return Ok(parsed);
            }
            let items = raw
                .split(',')
                .map(|item| decode_typed_cli_arg(catalog, inner, item))
                .collect::<Result<Vec<_>, _>>()?;
            Ok(JsonValue::Array(items))
        }
        TypeExpr::List(_) => {
            let parsed = parse_json(raw).map_err(|e| format!("expected a JSON array: {e}"))?;
            validate_wire_type_value("value", ty, false, &parsed, catalog)?;
            Ok(parsed)
        }
        TypeExpr::Map(_) => {
            let parsed = parse_json(raw).map_err(|e| format!("expected a JSON object: {e}"))?;
            validate_wire_type_value("value", ty, false, &parsed, catalog)?;
            Ok(parsed)
        }
        TypeExpr::Page(_) => {
            let parsed = parse_json(raw).map_err(|e| format!("expected a JSON page: {e}"))?;
            validate_wire_type_value("value", ty, false, &parsed, catalog)?;
            Ok(parsed)
        }
    }
}

impl FosReply {
    /// With what the peer's refusal says beyond its message (D.3): the holder of a lease,
    /// for example. The peer marks in it what other principals wrote.
    fn with_details(mut self, peer: Option<&JsonValue>) -> Self {
        let evidence = peer.and_then(|e| e.get("evidence"));
        let wait = peer.and_then(|e| e.get("retry_after_ms"));
        if let JsonValue::Object(reply) = &mut self.envelope
            && let Some(JsonValue::Object(error)) = reply.get_mut("error")
        {
            if let Some(evidence @ JsonValue::Object(_)) = evidence {
                error.insert("evidence".into(), evidence.clone());
            }
            if let Some(wait @ JsonValue::Str(ms)) = wait
                && parse_canonical_u64_str(ms).is_ok()
                && error.get("retryable") == Some(&JsonValue::Bool(true))
            {
                error.insert("retry_after_ms".into(), wait.clone());
            }
        }
        self.rendered = render_envelope(&self.envelope, self.format);
        self
    }

    /// The warnings of a peer, before those of this program.
    fn with_warnings(mut self, peer: Vec<JsonValue>) -> Self {
        if let JsonValue::Object(reply) = &mut self.envelope
            && let Some(JsonValue::Array(own)) = reply.get_mut("warnings")
        {
            own.splice(0..0, peer);
        }
        self.rendered = render_envelope(&self.envelope, self.format);
        self
    }
}

/// A condition that did not prevent success (Appendix D.1).
fn warning(code: &str, message: &str, field: Option<&str>) -> JsonValue {
    let mut fields = vec![("code", jstr(code)), ("message", jstr(message))];
    fields.extend(field.map(|field| ("field", jstr(field))));
    jobj(fields)
}

/// The spelling that somebody used was read as this command.
fn intent_corrected(alias: &str, command: &str) -> JsonValue {
    let message = format!("`{alias}` was read as `{command}`");
    warning("INTENT_CORRECTED", &message, Some("command"))
}

/// What a peer warns of (`fos-zckc7.25`). The caller hears of a warning without a
/// code, but not its text: it could be anything.
fn warnings_of(reply: &JsonValue) -> Vec<JsonValue> {
    let sent = reply.get("warnings");
    let all = sent.and_then(JsonValue::as_array).unwrap_or_default();
    let mut good: Vec<JsonValue> = all.iter().filter(|w| is_warning(w)).cloned().collect();
    let list = matches!(sent, None | Some(JsonValue::Array(_)));
    if !list || good.len() < all.len() {
        let message = "the peer sent a warning that is not a record of a code and a message";
        good.push(warning("PEER_WARNING_UNREADABLE", message, None));
    }
    good
}

const MAX_DYNAMIC_REPLY_BYTES: u64 = 1_048_576;

/// Tell the plane whose secret this is, and whether the session can only read.
fn introduce(
    sock: &Path,
    expected_target: Option<&Path>,
    principal: &str,
    secret: &str,
    read_only: bool,
    deadline: Deadline,
    sent: &mut bool,
) -> io::Result<JsonValue> {
    let id = format!("nervec-fos-session-{:016x}", unique());
    let limit = read_only.then_some(("read_only", JsonValue::Bool(true)));
    let frame = jobj(vec![
        ("request_id", jstr(&id)),
        ("surface", jstr("fos")),
        ("principal", jstr(principal)),
        ("tool_participating", JsonValue::Bool(true)),
        ("op_id", jstr(&id)),
        ("method", jstr("session.register")),
        ("session", jstr(secret)),
        ("args", jobj(limit.into_iter().collect())),
    ]);
    let mut stream = connect_agent_socket(sock, expected_target)?;
    stream.set_read_timeout(Some(deadline.patience()))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    *sent = true;
    stream.write_all(format!("{}\n", frame.to_canonical_string()).as_bytes())?;
    let mut line = String::new();
    let n = BufReader::new(stream.take(MAX_DYNAMIC_REPLY_BYTES + 1)).read_line(&mut line)?;
    if n == 0 || (n as u64) > MAX_DYNAMIC_REPLY_BYTES || !line.ends_with('\n') {
        return Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "incomplete or oversized session reply",
        ));
    }
    let reply = parse_json(line.trim()).map_err(|_| io::Error::other("the reply is not JSON"))?;
    let answers = reply
        .get("meta")
        .and_then(|m| m.get("request_id")?.as_str());
    if answers != Some(id.as_str()) {
        return Err(io::Error::other(
            "session reply request_id did not match transmitted request",
        ));
    }
    Ok(reply)
}

/// The command that registers the caller's own session, or finds it registered.
fn register_command(principal: &str, sock: &str, read_only: bool) -> String {
    format!(
        "fos session register{} --principal {} --plane-socket {}",
        if read_only { " --read-only" } else { "" },
        shell_word(principal.into()),
        shell_word(sock.into()),
    )
}

/// The command that asks whether the caller's own session is open.
fn session_query(principal: &str, sock: &str) -> String {
    let name = shell_word(principal.into());
    format!(
        "fos agent show --name {name} --principal {name} --plane-socket {}",
        shell_word(sock.into()),
    )
}

/// The command that asks what became of a change of this service whose reply was
/// lost. The caller has the values; the command only names them.
fn status_query(service: &ServiceDef, method: &str) -> String {
    let short = method.strip_suffix("_run").unwrap_or(method);
    let of_method = [format!("{method}_status"), format!("{short}_status")];
    let general = ["status", "atlas"].map(String::from);
    let mut names = of_method.into_iter().chain(general);
    let question = names.find_map(|name| {
        service
            .methods
            .iter()
            .find(|m| m.name == name && m.effect == Some(EffectClass::R0))
    });
    let Some(question) = question else {
        return "fos capabilities".into();
    };
    let kebab = |name: &str| name.to_ascii_lowercase().replace('_', "-");
    let mut command = format!("fos {} {}", kebab(&service.name), kebab(&question.name));
    for p in &question.params {
        if p.ty.is_optional() || p.default_value.is_some() || is_dir_handle_type(&p.ty) {
            continue;
        }
        let value = match p.name.as_str() {
            "idempotency_key" => "saved-key".into(),
            name => kebab(name),
        };
        command.push_str(&format!(" --{} <{value}>", kebab(&p.name)));
    }
    command
}

impl FosRuntime {
    /// Construct a `FosRuntime` from ANY valid `.nerve` interface file:
    /// - `fos.lease@1` keeps its exact strict G1 bootstrap binding contract (`fos-rgwtt`);
    /// - `fos.workspace@3` and any other `.nerve` interface use the 100% AST-driven dynamic
    ///   command tree and Unix-socket dispatcher (`fos-rgwtt`, `fos-qrl56`).
    pub fn from_nerve(nerve_src: &str, narrow_clearance: bool) -> Result<Self, String> {
        Self::from_lease_nerve(nerve_src, narrow_clearance, false)
    }

    pub fn from_lease_nerve(
        lease_src: &str,
        narrow_clearance: bool,
        include_secret_admin: bool,
    ) -> Result<Self, String> {
        let iface = parse_and_validate(lease_src).map_err(|e| format!("{e:?}"))?;
        if include_secret_admin {
            return Err("no administrative service in the lease binding".into());
        }
        let (commands, dynamic_iface) = if iface.name == "fos.lease" {
            (build_command_tree(&iface, !narrow_clearance)?, None)
        } else {
            (
                build_dynamic_command_tree(&iface, narrow_clearance)?,
                Some(iface),
            )
        };
        Ok(Self {
            embedding: "Simulated",
            lab: LabTransport::new(),
            dynamic_iface,
            next_plane_req: 1,
            principal: SAMPLE_PRINCIPAL.to_string(),
            session: "ses_g1_01".to_string(),
            zone: "zone_dev_01".to_string(),
            policy_epoch: "pe_2026_12_14".to_string(),
            narrow_clearance,
            projection_gen: 1,
            projection_seq: 10,
            peer_anchor: None,
            commands,
            leases: vec![],
            mutations: 0,
        })
    }

    pub fn execute(&mut self, args: &[String], foreign_stdin: Option<&str>) -> FosReply {
        // Only an actual transport exchange can upgrade this operation's origin.
        self.embedding = "Simulated";
        self.peer_anchor = None;
        // Parse standard flags without ever reading a TTY/prompt in robot mode.
        // Even an early usage error must respect a trailing --format json.
        let mut format = args
            .windows(2)
            .find(|pair| pair[0] == "--format")
            .and_then(|pair| OutputFormat::parse(&pair[1]).ok())
            .unwrap_or(OutputFormat::Toon);
        // These two took the secret itself.
        for word in args {
            let option = word.split('=').next().unwrap_or_default();
            if matches!(option, "--session-mac" | "--approval-token") {
                return self.secret_in_command(&secret_input::not_an_option(option), format, false);
            }
        }
        if self.dynamic_iface.is_some() {
            return self.execute_dynamic(args, foreign_stdin);
        }
        let mut requested_embedding = None;
        let mut meta_full = false;
        let mut dry_run = false;
        let mut uncounted = false;
        let mut limit: Option<usize> = None;
        let mut cursor: Option<String> = None;
        let mut fields: Option<BTreeSet<String>> = None;
        let mut min_anchor: Option<String> = None;
        let mut catch_up_to: Option<u64> = None;
        let mut idempotency_key: Option<String> = None;
        let mut rel_path: Option<String> = None;
        let mut reason_arg: Option<String> = None;
        let mut expected_token: Option<u64> = None;
        let mut stale_authority = false;
        let mut simulate_lost_reply = false;
        let mut drop_reply_on_commit = false;
        let mut request_approval = false;
        let mut operation_arg: Option<String> = None;
        let mut approval_id: Option<String> = None;
        let mut approval_token: Option<String> = None;
        let mut session_arg: Option<String> = None;
        let mut epoch_arg: Option<u64> = None;
        let mut session_mac: Option<String> = None;
        let mut key_ttl: Option<String> = None;
        let mut challenge_ttl: Option<String> = None;
        let mut socket_path: Option<String> = None;
        let mut lease_id = None;
        let mut holder = None;
        let mut sample = false;
        let mut ttl = "30m";
        let mut dir = "workspace";
        let mut positional: Vec<String> = Vec::new();
        let mut unknown_flags: Vec<String> = Vec::new();
        let mut forbidden_flag: Option<String> = None;
        let mut options = BTreeSet::new();

        let mut i = 0usize;
        while i < args.len() {
            let a = if args[i] == "--path" {
                "--rel-path"
            } else {
                args[i].as_str()
            };
            // A missing argument must never swallow --dry-run or another
            // control flag and turn a preview into a live submission.
            if (a.starts_with("--") && !options.insert(a))
                || (option_takes_value(a)
                    && args
                        .get(i + 1)
                        .is_none_or(|v| v.trim().is_empty() || v.starts_with("--")))
            {
                return self.err_reply(
                    2,
                    "INVALID_OPTION",
                    "usage",
                    "expected one value for each option",
                    "cli.flags",
                    "none",
                    false,
                    "fos capabilities",
                    format,
                    meta_full,
                );
            }
            match a {
                "--force" | "--yes" => {
                    forbidden_flag = Some(a.to_owned());
                }
                "--format" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        return self.err_reply(
                            2,
                            "USAGE_ERROR",
                            "usage",
                            "missing value after --format",
                            "cli.flags",
                            "none",
                            false,
                            "Pass --format toon, --format json, or --format human",
                            format,
                            meta_full,
                        );
                    };
                    match OutputFormat::parse(v) {
                        Ok(f) => format = f,
                        Err(msg) => {
                            return self.err_reply(
                                2,
                                "USAGE_ERROR",
                                "usage",
                                &msg,
                                "cli.flags",
                                "none",
                                false,
                                "Use --format toon|json|human",
                                format,
                                meta_full,
                            );
                        }
                    }
                }
                "--meta" => {
                    i += 1;
                    match args.get(i).map(String::as_str) {
                        Some("full") => meta_full = true,
                        Some("compact") => meta_full = false,
                        _ => {
                            return self.err_reply(
                                2,
                                "USAGE_ERROR",
                                "usage",
                                "invalid --meta value (expected compact|full)",
                                "cli.flags",
                                "none",
                                false,
                                "Pass --meta compact or --meta full",
                                format,
                                meta_full,
                            );
                        }
                    }
                }
                "--dry-run" => dry_run = true,
                "--uncounted" => uncounted = true,
                "--sample-leases" => sample = true,
                "--stale-authority" => stale_authority = true,
                "--simulate-lost-reply" => simulate_lost_reply = true,
                "--drop-reply-on-commit" => drop_reply_on_commit = true,
                "--request-approval" => request_approval = true,
                "--limit" => {
                    i += 1;
                    let Some(v) = args
                        .get(i)
                        .and_then(|s| crate::json::parse_canonical_u64_str(s).ok())
                        .and_then(|v| usize::try_from(v).ok())
                    else {
                        return self.err_reply(
                            2,
                            "USAGE_ERROR",
                            "usage",
                            "invalid integer for --limit",
                            "cli.flags",
                            "none",
                            false,
                            "Pass a positive integer to --limit",
                            format,
                            meta_full,
                        );
                    };
                    limit = Some(v);
                }
                "--cursor" => {
                    i += 1;
                    cursor = args.get(i).cloned();
                }
                "--fields" => {
                    i += 1;
                    if let Some(v) = args.get(i) {
                        fields = Some(v.split(',').map(|s| s.trim().to_string()).collect());
                    }
                }
                "--min-anchor" => {
                    i += 1;
                    min_anchor = args.get(i).cloned();
                }
                "--catch-up-to" => {
                    i += 1;
                    catch_up_to = args
                        .get(i)
                        .and_then(|s| crate::json::parse_canonical_u64_str(s).ok());
                    if catch_up_to.is_none() {
                        return self.invalid_options(format, meta_full);
                    }
                }
                "--idempotency-key" => {
                    i += 1;
                    let Some(v) = args.get(i).filter(|v| !v.is_empty()) else {
                        return self.invalid_options(format, meta_full);
                    };
                    idempotency_key = Some(v.clone());
                }
                "--id" | "--lease" => {
                    i += 1;
                    lease_id = args.get(i).cloned();
                }
                "--dir" => {
                    i += 1;
                    dir = &args[i];
                }
                "--ttl" => {
                    i += 1;
                    ttl = &args[i];
                }
                "--key-ttl" => {
                    i += 1;
                    key_ttl = args.get(i).cloned();
                }
                "--challenge-ttl" => {
                    i += 1;
                    challenge_ttl = args.get(i).cloned();
                }
                "--operation" => {
                    i += 1;
                    operation_arg = args.get(i).cloned();
                }
                "--approval-id" => {
                    i += 1;
                    approval_id = args.get(i).cloned();
                }
                "--approval-token-file" => {
                    i += 1;
                    approval_token = match self.secret_of(a, args.get(i), format, meta_full) {
                        Ok(secret) => Some(secret),
                        Err(refused) => return *refused,
                    };
                }
                "--session" => {
                    i += 1;
                    session_arg = args.get(i).cloned();
                }
                "--epoch" => {
                    i += 1;
                    let Ok(ep) = crate::json::parse_canonical_u64_str(&args[i]) else {
                        return self.invalid_options(format, meta_full);
                    };
                    if ep == 0 {
                        return self.invalid_options(format, meta_full);
                    }
                    epoch_arg = Some(ep);
                }
                "--session-mac-file" => {
                    i += 1;
                    session_mac = match self.secret_of(a, args.get(i), format, meta_full) {
                        Ok(secret) => Some(secret),
                        Err(refused) => return *refused,
                    };
                }
                "--holder" => {
                    i += 1;
                    holder = args.get(i).cloned();
                }
                "--rel-path" => {
                    i += 1;
                    rel_path = args.get(i).cloned();
                }
                "--reason" => {
                    i += 1;
                    reason_arg = args.get(i).cloned();
                }
                "--expected-token" => {
                    i += 1;
                    let Ok(token) =
                        crate::json::decode_strict_u64(&jstr(&args[i]), "expected_token")
                    else {
                        return self.err_reply(
                            2,
                            "INVALID_TOKEN",
                            "usage",
                            "expected a canonical decimal fencing token",
                            "cli.flags",
                            "none",
                            false,
                            "fos lease list",
                            format,
                            meta_full,
                        );
                    };
                    expected_token = Some(token);
                }
                "--socket" => {
                    i += 1;
                    socket_path = args.get(i).cloned();
                }
                "--embedding" => {
                    i += 1;
                    requested_embedding = args.get(i).map(String::as_str);
                }
                flag if flag.starts_with("--") => {
                    unknown_flags.push(flag.to_string());
                }
                pos => positional.push(pos.to_string()),
            }
            i += 1;
        }

        // D.5: Never allow `--force` or `--yes` (authority never comes from a CLI flag).
        if let Some(flag) = forbidden_flag {
            return self.err_reply(
                2,
                "FORBIDDEN_FLAG",
                "usage",
                &format!(
                    "flag `{flag}` does not exist in fos; authority comes from capabilities or approvals"
                ),
                "cli.flags",
                "none",
                false,
                "Inspect held rights with `fos capabilities` instead",
                format,
                meta_full,
            );
        }

        // §23.4: Unknown write selector / flag MUST fail with usage error, zero dispatch, and zero hidden suggestions!
        if !unknown_flags.is_empty() {
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                "unrecognized option. Selectors and write flags are never auto-corrected",
                "cli.flags",
                "none",
                false,
                "Run `fos robot-docs guide` to inspect allowed flags",
                format,
                meta_full,
            );
        }

        if positional.is_empty() {
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                "missing command noun",
                "cli.dispatch",
                "none",
                false,
                "Run `fos capabilities` or `fos robot-docs guide`",
                format,
                meta_full,
            );
        }

        // Bind positional selectors before looking up the exact generated path.
        if positional.len() == 3 && positional[0] == "lease" {
            let slot = match positional[1].as_str() {
                "show" | "revoke" => Some(&mut lease_id),
                "acquire" => Some(&mut rel_path),
                _ => None,
            };
            if let Some(slot) = slot {
                if slot.is_some() || positional[2].trim().is_empty() {
                    return self.invalid_options(format, meta_full);
                }
                *slot = positional.pop();
            }
        }
        let common = |flag: &&str| matches!(*flag, "--format" | "--meta" | "--embedding");
        if let Some(raw) = foreign_stdin {
            if positional == ["lease", "inspect-foreign"]
                && options.iter().all(common)
                && requested_embedding.is_none_or(|name| name == "Simulated")
            {
                return self.handle_inspect_foreign(format, meta_full, raw);
            }
            return self.invalid_options(format, meta_full);
        }
        // Only registered spellings of visible, local discovery operations.
        let mut warnings: Vec<JsonValue> = Vec::new();
        if positional.len() == 1 && options.iter().all(common) {
            let alias = positional[0].as_str();
            let target = match alias {
                "capabilitie" => Some("capabilities"),
                "robot-docs" | "robot-doc" => Some("robot-docs guide"),
                _ => None,
            };
            if let Some(c) = self.commands.iter().find(|c| {
                c.visible
                    && c.effect == "R0"
                    && c.local_r0_discovery
                    && target.is_some_and(|t| t == c.key())
            }) {
                if alias != "robot-docs" {
                    warnings.push(intent_corrected(alias, &c.key()));
                }
                positional.clone_from(&c.path);
            }
        }

        let cmd_key = positional.join(" ");
        let spec = self
            .commands
            .iter()
            .find(|c| c.visible && c.path == positional);
        let lease_rpc = spec.is_some_and(|c| c.interface == "fos.lease@1");
        if let Some(c) = spec
            && options
                .iter()
                .any(|f| !common(f) && !c.flags.iter().any(|v| v == *f))
        {
            return self.invalid_options(format, meta_full);
        }
        if sample && socket_path.is_some()
            || catch_up_to.is_some() && !sample && socket_path.is_none()
            || fields.as_ref().is_some_and(|fs| {
                fs.iter().any(|field| {
                    !matches!(
                        field.as_str(),
                        "id" | "target" | "holder" | "token" | "expires" | "path" | "reason"
                    )
                })
            })
            || limit == Some(0)
            || dir != "workspace"
            || rel_path
                .as_deref()
                .is_some_and(|path| !valid_lease_path(path))
            || !is_valid_duration_str(ttl)
            || key_ttl
                .as_deref()
                .is_some_and(|d| !is_valid_duration_str(d))
            || challenge_ttl
                .as_deref()
                .is_some_and(|d| !is_valid_duration_str(d))
            || operation_arg
                .as_deref()
                .is_some_and(|op| !matches!(op, "acquire" | "revoke"))
            || lease_id.as_deref().is_some_and(|id| !valid_identifier(id))
        {
            return self.invalid_options(format, meta_full);
        }
        let selected = if lease_rpc && socket_path.is_some() {
            "Hosted"
        } else {
            "Simulated"
        };
        if spec.is_some() && requested_embedding.is_some_and(|name| name != selected) {
            return self.err_reply(
                15,
                "UNAVAILABLE_EMBEDDING",
                "unsupported",
                "requested backend is unavailable for this operation",
                "cli.dispatch",
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        if lease_rpc && stale_authority {
            return self.err_reply(
                5,
                "STALE_AUTHORITY",
                "denied",
                "current grant does not permit this lease operation",
                "lease",
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        let binding = spec.map(|c| (c.interface.as_str(), c.method.as_str()));
        match binding {
            Some(("fos.discovery@1", "capabilities")) => {
                self.handle_capabilities(format, meta_full, warnings)
            }
            Some(("fos.discovery@1", "robot_docs_guide")) => {
                self.handle_robot_docs(format, meta_full, warnings)
            }
            Some(("fos.situation@1", "show")) => {
                self.handle_situation(format, meta_full, min_anchor, catch_up_to)
            }
            Some(("fos.memory@1", "proof_show")) => {
                self.handle_memory_proof_show(format, meta_full)
            }
            Some(("fos.lease@1", "list" | "show")) => {
                if (cmd_key == "lease show") != lease_id.is_some() {
                    return self.invalid_options(format, meta_full);
                }
                self.handle_lease_read(
                    format,
                    meta_full,
                    LeaseRead {
                        id: lease_id,
                        holder,
                        fields: fields.unwrap_or_default(),
                        sample,
                        limit,
                        cursor,
                        uncounted,
                        min_anchor,
                        catch_up_to,
                        socket: socket_path,
                        session: session_arg,
                        epoch: epoch_arg,
                        session_mac,
                    },
                )
            }
            Some(("fos.lease@1", "acquire")) if rel_path.is_none() || reason_arg.is_none() => {
                self.invalid_options(format, meta_full)
            }
            Some(("fos.lease@1", "acquire" | "status")) => self.handle_lease_acquire(
                cmd_key == "lease status",
                operation_arg.as_deref().unwrap_or("acquire"),
                format,
                meta_full,
                dry_run,
                rel_path.as_deref().unwrap_or_default(),
                reason_arg.as_deref().unwrap_or_default(),
                idempotency_key.as_deref(),
                ttl,
                key_ttl.as_deref(),
                simulate_lost_reply,
                drop_reply_on_commit,
                socket_path.as_deref(),
                AuthOverlay {
                    session: session_arg.as_deref(),
                    epoch: epoch_arg,
                    session_mac: session_mac.as_deref(),
                },
            ),
            Some(("fos.lease@1", "revoke")) => match (lease_id, expected_token, reason_arg) {
                (Some(id), Some(token), Some(reason)) => self.handle_lease_revoke(
                    format,
                    meta_full,
                    dry_run,
                    (&id, token, &reason),
                    idempotency_key.as_deref(),
                    request_approval,
                    approval_id.as_deref(),
                    approval_token.as_deref(),
                    key_ttl.as_deref(),
                    challenge_ttl.as_deref(),
                    simulate_lost_reply,
                    drop_reply_on_commit,
                    socket_path.as_deref(),
                    AuthOverlay {
                        session: session_arg.as_deref(),
                        epoch: epoch_arg,
                        session_mac: session_mac.as_deref(),
                    },
                ),
                _ => self.invalid_options(format, meta_full),
            },
            _ => {
                // CRITICAL §23.4 negative control (`fos-ncc`):
                // NEVER disclose invisible commands or suggest hidden commands!
                let safe_visible: Vec<String> = self
                    .commands
                    .iter()
                    .filter(|c| c.visible && edit_distance(&cmd_key, &c.key()) <= 2)
                    .map(CommandSpec::cli_form)
                    .collect();
                let fix = if safe_visible.is_empty() {
                    "Run `fos capabilities` to list reachable commands".to_string()
                } else {
                    format!("Did you mean one of: `{}`", safe_visible.join("`, `"))
                };
                self.err_reply(
                    2,
                    "USAGE_ERROR",
                    "usage",
                    "unknown or unreachable command; nothing was dispatched",
                    "cli.dispatch",
                    "none",
                    false,
                    &fix,
                    format,
                    meta_full,
                )
            }
        }
    }

    /// The refusal of a command with a secret among its words. It does not repeat it.
    fn secret_in_command(&self, how: &str, format: OutputFormat, meta_full: bool) -> FosReply {
        self.err_reply(
            2,
            "SECRET_IN_COMMAND",
            "usage",
            how,
            "cli.flags",
            "none",
            false,
            "Change the secret if others use this computer",
            format,
            meta_full,
        )
    }

    /// The secret in the file that an option names.
    fn secret_of(
        &self,
        option: &str,
        path: Option<&String>,
        format: OutputFormat,
        meta_full: bool,
    ) -> Result<String, Box<FosReply>> {
        let nowhere = || Err(io::Error::other("no file is named"));
        let read = path.map_or_else(nowhere, |path| secret_input::from_file(path));
        read.map_err(|why| {
            Box::new(self.err_reply(
                2,
                "INVALID_ARGUMENT",
                "usage",
                &format!("no secret in the file of `{option}`: {why}"),
                "cli.flags",
                "none",
                false,
                "Name a file with the secret as its one line",
                format,
                meta_full,
            ))
        })
    }

    fn invalid_options(&self, format: OutputFormat, meta_full: bool) -> FosReply {
        self.err_reply(
            2,
            "INVALID_OPTION",
            "usage",
            "missing, conflicting or unsupported command arguments",
            "cli.flags",
            "none",
            false,
            "fos robot-docs guide",
            format,
            meta_full,
        )
    }

    fn execute_dynamic(&mut self, args: &[String], foreign_stdin: Option<&str>) -> FosReply {
        self.embedding = "Simulated";
        let mut format = args
            .windows(2)
            .find(|pair| pair[0] == "--format")
            .and_then(|pair| OutputFormat::parse(&pair[1]).ok())
            .unwrap_or(OutputFormat::Toon);
        let mut meta_full = false;
        let mut requested_embedding: Option<String> = None;

        if foreign_stdin.is_some() {
            return self.invalid_options(format, meta_full);
        }

        // Pass 1: locate leading non-flag command path and global format/meta flags without
        // guessing parameter arity before matching the AST MethodDef.
        let mut positional: Vec<String> = Vec::new();
        let mut i = 0usize;
        while i < args.len() {
            let tok = args[i].as_str();
            if tok.starts_with("--") {
                if matches!(
                    tok,
                    "--format"
                        | "--meta"
                        | "--embedding"
                        | "--socket"
                        | "--plane-socket"
                        | "--deadline"
                        | "--principal"
                        | "--idempotency-key"
                        | "--session"
                        | "--epoch"
                        | "--session-mac-file"
                ) {
                    i += 2;
                    continue;
                }
                // Once we reach command-specific flags after positional tokens, stop collecting
                // positional command words so flag values never pollute command lookup.
                if !positional.is_empty() {
                    break;
                }
                i += 1;
            } else {
                positional.push(tok.to_string());
                i += 1;
            }
        }

        if positional.is_empty() {
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                "missing command noun",
                "cli.dispatch",
                "none",
                false,
                "Run `fos capabilities` or `fos robot-docs guide`",
                format,
                meta_full,
            );
        }

        // Local R0 discovery typo correction (strictly limited to visible R0 local discovery).
        let mut warnings: Vec<JsonValue> = Vec::new();
        if positional.len() == 1 {
            let alias = positional[0].as_str();
            let target = match alias {
                "capabilitie" => Some("capabilities"),
                "robot-docs" | "robot-doc" => Some("robot-docs guide"),
                _ => None,
            };
            if let Some(c) = self.commands.iter().find(|c| {
                c.visible
                    && c.effect == "R0"
                    && c.local_r0_discovery
                    && target.is_some_and(|t| t == c.key())
            }) {
                if alias != "robot-docs" {
                    warnings.push(intent_corrected(alias, &c.key()));
                }
                positional.clone_from(&c.path);
            }
        }

        let cmd_key = positional.join(" ");
        let Some(spec) = self
            .commands
            .iter()
            .find(|c| c.visible && c.path == positional)
            .cloned()
        else {
            let safe_visible: Vec<String> = self
                .commands
                .iter()
                .filter(|c| c.visible && edit_distance(&cmd_key, &c.key()) <= 2)
                .map(CommandSpec::cli_form)
                .collect();
            let fix = if safe_visible.is_empty() {
                "Run `fos capabilities` to list reachable commands".to_string()
            } else {
                format!("Did you mean one of: `{}`", safe_visible.join("`, `"))
            };
            return self.err_reply(
                2,
                "USAGE_ERROR",
                "usage",
                "unknown or unreachable command; nothing was dispatched",
                "cli.dispatch",
                "none",
                false,
                &fix,
                format,
                meta_full,
            );
        };

        // Pass 2: schema-driven option parsing using the matched CommandSpec + AST MethodDef.
        let Some(iface) = self.dynamic_iface.clone() else {
            return self.invalid_options(format, meta_full);
        };
        let matched_ast: Option<(&ServiceDef, &MethodDef)> = if spec.local_r0_discovery {
            None
        } else {
            let svc_kebab = spec.path.first().map(String::as_str).unwrap_or("");
            iface.services.iter().find_map(|s| {
                if s.name.to_ascii_lowercase().replace('_', "-") == svc_kebab {
                    s.methods
                        .iter()
                        .find(|m| m.name == spec.method)
                        .map(|m| (s, m))
                } else {
                    None
                }
            })
        };

        let mut seen_opts = BTreeSet::new();
        let mut socket_path: Option<String> = None;
        let mut principal_override: Option<String> = None;
        let mut stale_authority = false;
        let mut dry_run = false;
        let mut idempotency_key: Option<String> = None;
        let mut session_arg: Option<String> = None;
        let mut epoch_arg: Option<u64> = None;
        let mut session_mac: Option<String> = None;
        let mut deadline = Deadline::default();
        let mut raw_params: BTreeMap<String, String> = BTreeMap::new();

        let declares =
            |name: &str| matched_ast.is_some_and(|(_, m)| m.params.iter().any(|p| p.name == name));

        let mut pos_matched = 0usize;
        let mut j = 0usize;
        while j < args.len() {
            let tok = args[j].as_str();
            if !tok.starts_with("--") {
                if pos_matched < positional.len()
                    && (tok == positional[pos_matched]
                        || (pos_matched == 0
                            && matches!(tok, "capabilitie" | "robot-docs" | "robot-doc")))
                {
                    pos_matched += 1;
                    j += 1;
                    continue;
                }
                return self.invalid_options(format, meta_full);
            }
            if matches!(tok, "--force" | "--yes") {
                return self.err_reply(
                    2,
                    "FORBIDDEN_FLAG",
                    "usage",
                    &format!(
                        "flag `{tok}` is forbidden; destructive actions require explicit approval"
                    ),
                    "cli.flags",
                    "none",
                    false,
                    "Use --dry-run to preview effects or supply an explicit warden approval",
                    format,
                    meta_full,
                );
            }
            let norm_flag = if tok == "--plane-socket" {
                "--socket"
            } else {
                tok
            };
            if !seen_opts.insert(norm_flag.to_string()) {
                return self.invalid_options(format, meta_full);
            }
            match norm_flag {
                "--format" => {
                    j += 1;
                    let Some(v) = args.get(j).filter(|v| !v.starts_with("--")) else {
                        return self.invalid_options(format, meta_full);
                    };
                    match OutputFormat::parse(v) {
                        Ok(f) => format = f,
                        Err(_) => return self.invalid_options(format, meta_full),
                    }
                }
                "--meta" => {
                    j += 1;
                    match args.get(j).map(String::as_str) {
                        Some("full") => meta_full = true,
                        Some("compact") => meta_full = false,
                        _ => return self.invalid_options(format, meta_full),
                    }
                }
                "--embedding" => {
                    j += 1;
                    match args.get(j).map(String::as_str) {
                        Some("Simulated" | "Hosted" | "Native") => {
                            requested_embedding = args.get(j).cloned();
                        }
                        _ => return self.invalid_options(format, meta_full),
                    }
                }
                "--socket" => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    let Some(v) = args
                        .get(j)
                        .filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                    else {
                        return self.invalid_options(format, meta_full);
                    };
                    socket_path = Some(v.clone());
                }
                "--principal" => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    let Some(v) = args
                        .get(j)
                        .filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                    else {
                        return self.invalid_options(format, meta_full);
                    };
                    principal_override = Some(v.clone());
                }
                "--deadline" if !declares("deadline") => {
                    j += 1;
                    let Some(said) = args.get(j).and_then(|v| Deadline::parse(v)) else {
                        return self.err_reply(
                            2,
                            "INVALID_ARGUMENT",
                            "usage",
                            &format!("--deadline takes {}", Deadline::FORM),
                            "cli.flags",
                            "none",
                            false,
                            "Pass --deadline 30s",
                            format,
                            meta_full,
                        );
                    };
                    deadline = said;
                }
                "--stale-authority" => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    stale_authority = true;
                }
                "--dry-run" => {
                    if !spec.dry_run {
                        return self.invalid_options(format, meta_full);
                    }
                    dry_run = true;
                }
                "--idempotency-key" => {
                    if spec.idempotency != "key" && !declares("idempotency_key") {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    let Some(v) = args
                        .get(j)
                        .filter(|v| !v.is_empty() && !v.starts_with("--"))
                    else {
                        return self.invalid_options(format, meta_full);
                    };
                    idempotency_key = Some(v.clone());
                }
                "--session" => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    let Some(v) = args
                        .get(j)
                        .filter(|v| !v.trim().is_empty() && !v.starts_with("--"))
                    else {
                        return self.invalid_options(format, meta_full);
                    };
                    session_arg = Some(v.clone());
                }
                // Of the session, unless the method has an epoch of its own.
                "--epoch" if !declares("epoch") => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    let Some(v) = args
                        .get(j)
                        .and_then(|s| parse_canonical_u64_str(s).ok())
                        .filter(|&e| e >= 1)
                    else {
                        return self.invalid_options(format, meta_full);
                    };
                    epoch_arg = Some(v);
                }
                "--session-mac-file" => {
                    if spec.local_r0_discovery {
                        return self.invalid_options(format, meta_full);
                    }
                    j += 1;
                    session_mac = match self.secret_of(tok, args.get(j), format, meta_full) {
                        Ok(secret) => Some(secret),
                        Err(refused) => return *refused,
                    };
                }
                other => {
                    let Some((_, m)) = matched_ast else {
                        return self.invalid_options(format, meta_full);
                    };
                    // `--name=value` is no option. Its value can be a secret, so nobody repeats it.
                    let (name, joined) = match other.split_once('=') {
                        Some((name, _)) => (name, "=..."),
                        None => (other, ""),
                    };
                    let param_name = name.trim_start_matches("--").replace('-', "_");
                    let mut params = m.params.iter();
                    let Some(pdef) = params
                        .find(|p| p.name == param_name && (joined.is_empty() || p.ty.is_secret()))
                    else {
                        return self.err_reply(
                            2,
                            "USAGE_ERROR",
                            "usage",
                            &format!(
                                "unrecognized option `{name}{joined}` for `{}`. Selectors and write flags are never auto-corrected",
                                spec.cli_form()
                            ),
                            "cli.flags",
                            "none",
                            false,
                            "Run `fos robot-docs guide` to inspect allowed flags",
                            format,
                            meta_full,
                        );
                    };
                    if pdef.ty.is_secret() {
                        // The option says that there is one. Whatever follows is not repeated.
                        let global = [
                            "--format",
                            "--meta",
                            "--embedding",
                            "--dry-run",
                            "--idempotency-key",
                            "--socket",
                            "--plane-socket",
                            "--deadline",
                            "--principal",
                            "--stale-authority",
                            "--session",
                            "--epoch",
                            "--session-mac-file",
                        ];
                        let next = args.get(j + 1).map(String::as_str);
                        let option = |word: &str| {
                            global.contains(&word) || spec.flags.iter().any(|f| f == word)
                        };
                        if !joined.is_empty() || next.is_some_and(|word| !option(word)) {
                            let command = format!("{} {name}", spec.cli_form());
                            return self.secret_in_command(
                                &secret_input::not_a_word(&command),
                                format,
                                meta_full,
                            );
                        }
                        raw_params.insert(param_name, String::new());
                    } else if is_bool_type(&pdef.ty) {
                        if let Some(next_val) = args
                            .get(j + 1)
                            .filter(|v| matches!(v.as_str(), "true" | "false"))
                        {
                            j += 1;
                            raw_params.insert(param_name, next_val.clone());
                        } else {
                            raw_params.insert(param_name, "true".to_string());
                        }
                    } else {
                        j += 1;
                        let Some(val) = args.get(j).filter(|v| !v.starts_with("--")) else {
                            return self.invalid_options(format, meta_full);
                        };
                        raw_params.insert(param_name, val.clone());
                    }
                }
            }
            j += 1;
        }

        // Local R0 discovery commands
        if spec.interface == "fos.discovery@1" {
            if requested_embedding
                .as_deref()
                .is_some_and(|e| e != "Simulated")
            {
                return self.err_reply(
                    15,
                    "UNAVAILABLE_EMBEDDING",
                    "unsupported",
                    "requested backend is unavailable for local R0 discovery",
                    "cli.dispatch",
                    "none",
                    false,
                    "fos capabilities",
                    format,
                    meta_full,
                );
            }
            return match spec.method.as_str() {
                "capabilities" => self.handle_capabilities(format, meta_full, warnings),
                "robot_docs_guide" => self.handle_robot_docs(format, meta_full, warnings),
                _ => self.invalid_options(format, meta_full),
            };
        }

        let Some((svc_def, method_def)) = matched_ast else {
            return self.invalid_options(format, meta_full);
        };

        // Validate every declared parameter strictly against the Nerve AST schema!
        let catalog = WireTypeCatalog::from_interface(&iface);
        let mut wire_args: Vec<(&str, JsonValue)> = Vec::new();
        for p in &method_def.params {
            if p.name == "idempotency_key" {
                if let Some(ref k) = idempotency_key {
                    wire_args.push(("idempotency_key", jstr(k)));
                    continue;
                } else if !p.ty.is_optional() && p.default_value.is_none() {
                    return self.err_reply(
                        2,
                        "MISSING_REQUIRED_PARAM",
                        "usage",
                        "missing required --idempotency-key",
                        "cli.flags",
                        "none",
                        false,
                        "Supply --idempotency-key <key>",
                        format,
                        meta_full,
                    );
                }
                continue;
            }
            if is_dir_handle_type(&p.ty) {
                if let Some(raw) = raw_params.get(&p.name) {
                    if raw.is_empty() {
                        return self.err_reply(
                            2,
                            "INVALID_ARGUMENT",
                            "usage",
                            &format!(
                                "invalid value for --{}: expected non-empty handle",
                                p.name.replace('_', "-")
                            ),
                            "cli.flags",
                            "none",
                            false,
                            "Run `fos robot-docs guide` to inspect parameter types",
                            format,
                            meta_full,
                        );
                    }
                    wire_args.push((p.name.as_str(), jstr(raw)));
                }
                continue;
            }
            if p.ty.is_secret() {
                if p.ty.is_optional() && !raw_params.contains_key(&p.name) {
                    continue;
                }
                match secret_input::from_stdin() {
                    Ok(secret) => wire_args.push((p.name.as_str(), jstr(&secret))),
                    Err(why) => {
                        return self.err_reply(
                            2,
                            "INVALID_ARGUMENT",
                            "usage",
                            &format!("no `{}`: {why}", p.name),
                            "cli.stdin",
                            "none",
                            false,
                            &format!("{} < file", spec.cli_form()),
                            format,
                            meta_full,
                        );
                    }
                }
                continue;
            }
            if let Some(raw) = raw_params.get(&p.name) {
                match decode_typed_cli_arg(&catalog, &p.ty, raw) {
                    Ok(val) => wire_args.push((p.name.as_str(), val)),
                    Err(msg) => {
                        return self.err_reply(
                            2,
                            "INVALID_ARGUMENT",
                            "usage",
                            &format!("invalid value for --{}: {msg}", p.name.replace('_', "-")),
                            "cli.flags",
                            "none",
                            false,
                            "Run `fos robot-docs guide` to inspect parameter types",
                            format,
                            meta_full,
                        );
                    }
                }
            } else if !p.ty.is_optional() && p.default_value.is_none() {
                return self.err_reply(
                    2,
                    "MISSING_REQUIRED_PARAM",
                    "usage",
                    &format!("missing required option --{}", p.name.replace('_', "-")),
                    "cli.flags",
                    "none",
                    false,
                    "Run `fos robot-docs guide` to inspect required flags",
                    format,
                    meta_full,
                );
            }
        }
        if let Some(ref k) = idempotency_key
            && !wire_args.iter().any(|(name, _)| *name == "idempotency_key")
        {
            wire_args.push(("idempotency_key", jstr(k)));
        }
        if dry_run {
            wire_args.push(("dry_run", JsonValue::Bool(true)));
        }

        if stale_authority {
            return self.err_reply(
                5,
                "STALE_AUTHORITY",
                "denied",
                "current grant does not permit this operation",
                &spec.interface,
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }

        let Some(sock) = socket_path else {
            return self.err_reply(
                15,
                "UNAVAILABLE_EMBEDDING",
                "unsupported",
                "dynamic Nerve method requires --socket or --plane-socket; refusing synthetic local execution",
                &spec.interface,
                "none",
                false,
                "Pass --plane-socket <nerve.sock> or --socket <path.sock>",
                format,
                meta_full,
            );
        };
        if let Err(err) = check_unix_socket_path(Path::new(&sock)) {
            return self.err_reply(
                2,
                "SOCKET_PATH_TOO_LONG",
                "usage",
                &err.to_string(),
                &spec.interface,
                "none",
                false,
                "fos robot-docs guide",
                format,
                meta_full,
            );
        }
        if requested_embedding
            .as_deref()
            .is_some_and(|e| e != "Hosted")
        {
            return self.err_reply(
                15,
                "UNAVAILABLE_EMBEDDING",
                "unsupported",
                "requested backend is unavailable for this Unix-socket transport",
                &spec.interface,
                "none",
                false,
                "Use --embedding Hosted or omit --embedding",
                format,
                meta_full,
            );
        }

        let eff_principal = principal_override.unwrap_or_else(|| self.principal.clone());
        let eff_principal = eff_principal.as_str();
        let wire_method = method_def.wire_name(&svc_def.name);
        let sock_path = Path::new(&sock);
        let session_setup = match &session_arg {
            Some(_) => refuse_operator_socket(sock_path).map(|resolved| (None, resolved)),
            None => PlaneSession::of(sock_path, eff_principal).map(|own| {
                let resolved = own.socket().map(Path::to_path_buf);
                (Some(own), resolved)
            }),
        };
        let (mut own_session, resolved_sock) = match session_setup {
            Ok(pair) => pair,
            Err(e) => {
                if let Some(too_long) = socket_path_too_long(&e) {
                    return self.err_reply(
                        2,
                        "SOCKET_PATH_TOO_LONG",
                        "usage",
                        &too_long.to_string(),
                        &spec.interface,
                        "none",
                        false,
                        "fos robot-docs guide",
                        format,
                        meta_full,
                    );
                }
                if let Some(refused) = session_store_refused(&e) {
                    return self.err_reply_with_command(
                        5,
                        SESSION_STORE_REFUSED_CODE,
                        "denied",
                        &refused.message,
                        &spec.interface,
                        "none",
                        false,
                        &refused.fix,
                        format,
                        meta_full,
                    );
                }
                return self.err_reply(
                    7,
                    "TRANSPORT_UNAVAILABLE",
                    "unavailable",
                    &format!("failed to connect to {sock}: {e}"),
                    &spec.interface,
                    "none",
                    true,
                    "Ensure the target Nerve Unix socket daemon is running",
                    format,
                    meta_full,
                );
            }
        };
        if wire_method == "session.register"
            && let Some(own) = &mut own_session
        {
            let limit = ("read_only", JsonValue::Bool(true));
            own.register_as(wire_args.contains(&limit));
        }
        let connect_sock = resolved_sock.as_deref().unwrap_or(sock_path);
        if let Err(err) = check_unix_socket_path(connect_sock) {
            return self.err_reply(
                2,
                "SOCKET_PATH_TOO_LONG",
                "usage",
                &err.to_string(),
                &spec.interface,
                "none",
                false,
                "fos robot-docs guide",
                format,
                meta_full,
            );
        }

        let is_live_mutation = spec.effect != "R0" && !dry_run;
        let ask = status_query(svc_def, &method_def.name);
        let parsed = loop {
            let req_id = format!("nervec-fos-req-{}", self.next_plane_req);
            self.next_plane_req = self.next_plane_req.saturating_add(1);
            // A command that is sent again with its key is the same operation (fos-zckc7.18).
            let op_id = match &idempotency_key {
                Some(key) if !key.is_empty() => {
                    let own = format!("fos-operation-v1\n{eff_principal}\n{wire_method}\n{key}");
                    format!("nervec-fos-op-{}", &sha256_hex(own.as_bytes())[..32])
                }
                _ => format!("nervec-fos-op-{:016x}", unique()),
            };
            let own_secret = own_session.as_ref().and_then(PlaneSession::secret);

            let mut req_fields = vec![
                ("request_id", jstr(&req_id)),
                ("surface", jstr("fos")),
                ("interface", jstr(&spec.interface)),
                ("principal", jstr(eff_principal)),
                ("tool_participating", JsonValue::Bool(true)),
                ("op_id", jstr(&op_id)),
                ("method", jstr(&wire_method)),
                ("deadline_ms", JsonValue::Int(deadline.ms().into())),
                ("args", jobj(wire_args.clone())),
            ];
            if let Some(s) = session_arg.as_deref().or(own_secret) {
                req_fields.push(("session", jstr(s)));
            }
            if let Some(ep) = epoch_arg {
                req_fields.push(("epoch", jstr(&ep.to_string())));
            }
            if let Some(ref mac) = session_mac {
                req_fields.push(("session_mac", jstr(mac)));
            }
            let req_json = jobj(req_fields);
            let mut wire_line = req_json.to_canonical_string();
            wire_line.push('\n');

            // Without a time limit a peer that never answers would hold this command for ever.
            let connected =
                connect_agent_socket(connect_sock, resolved_sock.as_deref()).and_then(|s| {
                    s.set_read_timeout(Some(deadline.patience()))?;
                    s.set_write_timeout(Some(Duration::from_secs(5)))?;
                    Ok(s)
                });
            let mut stream = match connected {
                Ok(s) => s,
                Err(e) => {
                    if let Some(too_long) = socket_path_too_long(&e) {
                        return self.err_reply(
                            2,
                            "SOCKET_PATH_TOO_LONG",
                            "usage",
                            &too_long.to_string(),
                            &spec.interface,
                            "none",
                            false,
                            "fos robot-docs guide",
                            format,
                            meta_full,
                        );
                    }
                    return self.err_reply(
                        7,
                        "TRANSPORT_UNAVAILABLE",
                        "unavailable",
                        &format!("failed to connect to {sock}: {e}"),
                        &spec.interface,
                        "none",
                        true,
                        "Ensure the target Nerve Unix socket daemon is running",
                        format,
                        meta_full,
                    );
                }
            };
            if let Err(e) = stream
                .write_all(wire_line.as_bytes())
                .and_then(|()| stream.flush())
            {
                if is_live_mutation {
                    return self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        &format!(
                            "write interrupted while transmitting live mutation ({e}); reconcile by saved key"
                        ),
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                }
                return self.err_reply(
                    7,
                    "TRANSPORT_WRITE_FAILED",
                    "unavailable",
                    &format!("failed to send request frame: {e}"),
                    &spec.interface,
                    "none",
                    true,
                    "Retry once the Unix socket peer is healthy",
                    format,
                    meta_full,
                );
            }

            let mut reader = BufReader::new(stream);
            let mut reply_line = String::new();
            let read_res = reader
                .by_ref()
                .take(MAX_DYNAMIC_REPLY_BYTES + 1)
                .read_line(&mut reply_line);
            if !matches!(
                read_res,
                Ok(n) if n > 0 && (n as u64) <= MAX_DYNAMIC_REPLY_BYTES && reply_line.ends_with('\n')
            ) {
                if is_live_mutation {
                    return self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        "peer closed or timed out after request dispatch; reconcile by saved key",
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                }
                return self.err_reply(
                    7,
                    "TRANSPORT_INTERRUPTED",
                    "unavailable",
                    "peer closed Unix socket before sending reply",
                    &spec.interface,
                    "none",
                    true,
                    "Retry the read-only query",
                    format,
                    meta_full,
                );
            }
            let Ok(parsed) = parse_json(reply_line.trim()) else {
                self.peer_anchor = Some(unknown_anchor("peer_reply_malformed"));
                if is_live_mutation {
                    return self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        "peer returned malformed or duplicate-key JSON reply after mutation dispatch",
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                }
                return self.err_reply(
                    16,
                    "MALFORMED_PEER_REPLY",
                    "internal",
                    "peer returned malformed or duplicate-key JSON reply",
                    &spec.interface,
                    "none",
                    false,
                    "Inspect peer diagnostics before retrying",
                    format,
                    meta_full,
                );
            };
            let answers = parsed
                .get("meta")
                .and_then(|m| m.get("request_id")?.as_str());
            if answers != Some(req_id.as_str()) {
                self.peer_anchor = Some(unknown_anchor("peer_reply_unverified"));
                if is_live_mutation {
                    return self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        "peer reply request_id did not match transmitted mutation request",
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                }
                return self.err_reply(
                    16,
                    "MISMATCHED_REQUEST_ID",
                    "internal",
                    "peer reply request_id did not match transmitted request",
                    &spec.interface,
                    "none",
                    false,
                    "Inspect transport framing before retrying",
                    format,
                    meta_full,
                );
            }

            // Such a refusal comes before the plane looks at the request.
            let refusal = if parsed.get("ok") == Some(&JsonValue::Bool(false)) {
                parsed.get("error").and_then(|e| e.get("code")?.as_str())
            } else {
                None
            };
            let mut sent = false;
            let introduced = match own_session.as_mut().map(|own| (own.after(refusal), own)) {
                Some((Ok(Next::Introduce), own)) => introduce(
                    connect_sock,
                    resolved_sock.as_deref(),
                    eff_principal,
                    own.secret().unwrap_or_default(),
                    own.read_only(),
                    deadline,
                    &mut sent,
                )
                .map(Some),
                Some((Err(e), _)) => Err(e),
                Some((Ok(Next::Answer), _)) | None => Ok(None),
            };
            match introduced {
                Ok(Some(reply)) if reply.get("ok") == Some(&JsonValue::Bool(true)) => continue,
                Ok(Some(refused)) => break refused,
                Ok(None) => break parsed,
                Err(e) => {
                    if let Some(refused) = session_store_refused(&e) {
                        return self.err_reply_with_command(
                            5,
                            SESSION_STORE_REFUSED_CODE,
                            "denied",
                            &refused.message,
                            &spec.interface,
                            "none",
                            false,
                            &refused.fix,
                            format,
                            meta_full,
                        );
                    }
                    if sent {
                        return self.err_reply(
                            11,
                            "OUTCOME_UNKNOWN",
                            "unknown_outcome",
                            &format!(
                                "no answer from {sock} to `session.register`: {e}. The plane may have opened the session. The command itself was not sent. Ask whether the session is open before you give it again"
                            ),
                            &spec.interface,
                            "unknown",
                            false,
                            &session_query(eff_principal, &sock),
                            format,
                            meta_full,
                        );
                    }
                    return self.err_reply(
                        7,
                        "TRANSPORT_INTERRUPTED",
                        "unavailable",
                        &format!("no session with {sock}: {e}"),
                        &spec.interface,
                        "none",
                        true,
                        "Run the same command again",
                        format,
                        meta_full,
                    );
                }
            }
        };

        self.embedding = "Hosted";
        let peer_anchor = peer_anchor_from_meta(parsed.get("meta"));
        self.peer_anchor = Some(peer_anchor.clone());
        let mut ok = parsed.get("ok").and_then(JsonValue::as_bool);
        // The plane has registered the session, whatever becomes of the file.
        if wire_method == "session.register"
            && ok == Some(true)
            && let Some(Err(unkept)) = own_session.as_mut().map(PlaneSession::registered)
        {
            let limited = wire_args.contains(&("read_only", JsonValue::Bool(true)));
            let again = register_command(eff_principal, &sock, limited);
            let message = format!("{}. The same command repairs it", unkept.message);
            let fix = unkept.fix.iter().chain([&again]);
            return self.err_reply_inner(
                10,
                SESSION_LIMIT_NOT_KEPT_CODE,
                "partial",
                &message,
                &spec.interface,
                "partial",
                false,
                fix.map(|command| self.repair(command)).collect(),
                format,
                meta_full,
            );
        }
        let warned = warnings_of(&parsed);
        let schema = method_def.schema_name(&svc_def.name, iface.major);
        // The class of a refusal decides the exit code. A reply without one says
        // nothing that can be relied on.
        let err_obj = parsed.get("error");
        let refused = err_obj
            .and_then(|e| e.get("class")?.as_str())
            .and_then(|class| Some((class_exit(class)?, class)));
        if ok == Some(false) && refused.is_none() {
            ok = None;
        }
        match ok {
            Some(true) => {
                let raw_data = parsed.get("data").cloned().unwrap_or(JsonValue::Null);
                // A peer that ignores the field makes the change and says ok.
                if dry_run && raw_data.get("dry_run") != Some(&JsonValue::Bool(true)) {
                    let unsure = self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        "the peer accepted a dry run without saying that it was one, so it may have made the change",
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                    return unsure.with_warnings(warned);
                }
                let catalog = WireTypeCatalog::from_interface(&iface);
                let reply_error: Option<String> = if dry_run {
                    if catalog.records.contains_key("PreviewReport")
                        && !record_declares_field(&method_def.ret, "dry_run", &catalog)
                    {
                        match validate_wire_type_value(
                            "data",
                            &TypeExpr::Named("PreviewReport".to_string()),
                            false,
                            &raw_data,
                            &catalog,
                        ) {
                            Err(why) => {
                                Some(format!("peer preview reply violated PreviewReport: {why}"))
                            }
                            Ok(()) => {
                                let got_method = raw_data
                                    .get("effect")
                                    .and_then(|e| e.get("method"))
                                    .and_then(JsonValue::as_str);
                                if got_method != Some(wire_method.as_str()) {
                                    Some(format!(
                                        "peer preview reply effect.method {got_method:?} did not match `{wire_method}`"
                                    ))
                                } else {
                                    None
                                }
                            }
                        }
                    } else {
                        validate_wire_type_value(
                            "data",
                            &method_def.ret,
                            false,
                            &raw_data,
                            &catalog,
                        )
                        .err()
                        .map(|why| format!("peer self-preview reply violated return type: {why}"))
                    }
                } else if has_replay_wrapper(&raw_data, &method_def.ret, &catalog) {
                    if !method_def.idempotency_key {
                        Some("non-keyed method returned replay wrapper fields".to_string())
                    } else {
                        let map = raw_data.as_object().expect("replay wrapper is object");
                        if let Err(why) = validate_replay_fields(map, &catalog) {
                            Some(format!("peer replay reply violated ReplayFields: {why}"))
                        } else if map.get("execution_count").and_then(JsonValue::as_str)
                            == Some("0")
                        {
                            Some(
                                "peer replay reply violated ReplayFields: execution_count must be >= 1"
                                    .to_string(),
                            )
                        } else if let Some(receipt) = map.get("receipt") {
                            let replay_names: BTreeSet<&str> = catalog
                                .records
                                .get("ReplayFields")
                                .map(|fs| fs.iter().map(|f| f.name.as_str()).collect())
                                .unwrap_or_default();
                            let ret_fields: BTreeSet<&str> = match &method_def.ret {
                                TypeExpr::Named(name) => catalog
                                    .records
                                    .get(name.as_str())
                                    .map(|fs| fs.iter().map(|f| f.name.as_str()).collect())
                                    .unwrap_or_default(),
                                _ => BTreeSet::new(),
                            };
                            let stripped: BTreeMap<String, JsonValue> = map
                                .iter()
                                .filter(|(k, _)| {
                                    !replay_names.contains(k.as_str())
                                        || ret_fields.contains(k.as_str())
                                })
                                .map(|(k, v)| (k.clone(), v.clone()))
                                .collect();
                            validate_wire_type_value(
                                "data.receipt",
                                &method_def.ret,
                                false,
                                receipt,
                                &catalog,
                            )
                            .and_then(|()| {
                                validate_wire_type_value(
                                    "data",
                                    &method_def.ret,
                                    false,
                                    &JsonValue::Object(stripped),
                                    &catalog,
                                )
                            })
                            .err()
                            .map(|why| format!("peer replay reply violated return type: {why}"))
                        } else {
                            Some("peer replay reply missing `receipt`".to_string())
                        }
                    }
                } else {
                    validate_wire_type_value("data", &method_def.ret, false, &raw_data, &catalog)
                        .err()
                        .map(|why| format!("peer reply violated declared schema: {why}"))
                };
                if let Some(why) = reply_error {
                    if is_live_mutation {
                        return self
                            .err_reply(
                                11,
                                "OUTCOME_UNKNOWN",
                                "unknown_outcome",
                                &format!("{why} after mutation dispatch"),
                                &spec.interface,
                                "unknown",
                                false,
                                &ask,
                                format,
                                meta_full,
                            )
                            .with_warnings(warned);
                    }
                    return self
                        .err_reply(
                            16,
                            "MALFORMED_PEER_REPLY",
                            "internal",
                            &why,
                            &spec.interface,
                            "none",
                            false,
                            "Inspect peer diagnostics before retrying",
                            format,
                            meta_full,
                        )
                        .with_warnings(warned);
                }
                let data = match raw_data {
                    JsonValue::Object(_) | JsonValue::Null => raw_data,
                    other => jobj(vec![("value", other)]),
                };
                if is_live_mutation {
                    self.mutations += 1;
                }
                self.ok_reply(
                    &schema,
                    peer_anchor,
                    data,
                    None,
                    Some(true),
                    warnings,
                    vec![],
                    format,
                    meta_full,
                    true,
                )
                .with_warnings(warned)
            }
            Some(false) => {
                let err_code = err_obj
                    .and_then(|e| e.get("code"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("PEER_ERROR");
                let err_msg = err_obj
                    .and_then(|e| e.get("message"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("peer refused operation");
                let (mut exit_code, mut class) = refused.unwrap_or((16, "internal"));
                let raw_wrote = err_obj
                    .and_then(|e| e.get("wrote"))
                    .and_then(JsonValue::as_str)
                    .filter(|w| matches!(*w, "none" | "partial" | "complete" | "unknown"));
                if raw_wrote == Some("unknown") && exit_code != 11 {
                    exit_code = 11;
                    class = "unknown_outcome";
                }
                let wrote = if exit_code == 11 {
                    "unknown"
                } else if matches!(exit_code, 2..=5 | 15) {
                    "none"
                } else {
                    raw_wrote.unwrap_or("none")
                };
                let retryable = err_obj
                    .and_then(|e| e.get("retryable"))
                    .and_then(JsonValue::as_bool)
                    .unwrap_or(false)
                    && wrote == "none"
                    && !matches!(exit_code, 5 | 11 | 12 | 14 | 16 | 91..=95);
                let fix = if exit_code == 11 {
                    ask.as_str()
                } else {
                    "fos capabilities"
                };
                self.err_reply(
                    exit_code,
                    err_code,
                    class,
                    err_msg,
                    &spec.interface,
                    wrote,
                    retryable,
                    fix,
                    format,
                    meta_full,
                )
                .with_details(err_obj)
                .with_warnings(warned)
            }
            None => {
                if is_live_mutation {
                    return self.err_reply(
                        11,
                        "OUTCOME_UNKNOWN",
                        "unknown_outcome",
                        "peer reply has no valid disposition after mutation dispatch",
                        &spec.interface,
                        "unknown",
                        false,
                        &ask,
                        format,
                        meta_full,
                    );
                }
                self.err_reply(
                    16,
                    "MALFORMED_PEER_REPLY",
                    "internal",
                    "peer reply has no valid disposition",
                    &spec.interface,
                    "none",
                    false,
                    "Inspect peer diagnostics before retrying",
                    format,
                    meta_full,
                )
            }
        }
    }

    fn build_meta(
        &self,
        schema: &str,
        anchor: JsonValue,
        page: Option<JsonValue>,
        causal_covered: Option<bool>,
        meta_full: bool,
        data: &JsonValue,
    ) -> JsonValue {
        let mediation_key = self
            .dynamic_iface
            .as_ref()
            .and_then(|i| i.services.first())
            .map(|s| s.name.to_ascii_lowercase())
            .unwrap_or_else(|| "leases".to_string());
        let mut entries = vec![
            ("schema", jstr(schema)),
            ("request_id", jstr("rq_g1_01")),
            ("anchor", anchor),
            ("embedding", jstr(self.embedding)),
            (
                "mediation",
                jobj(vec![(
                    mediation_key.as_str(),
                    jstr(if self.embedding == "Hosted" {
                        "COOPERATIVE_GATE"
                    } else {
                        "BROKERED_EFFECTS"
                    }),
                )]),
            ),
        ];
        if let Some(p) = page {
            entries.push(("page", p));
        }
        if let Some(cc) = causal_covered {
            entries.push(("causal_covered", JsonValue::Bool(cc)));
        }
        if meta_full {
            entries.push(("principal", jstr(&self.principal)));
            entries.push(("session", jstr(&self.session)));
            entries.push(("zone", jstr(&self.zone)));
            entries.push(("policy_epoch", jstr(&self.policy_epoch)));
            entries.push(("trace_id", jstr("tr_g1_0001")));
            entries.push((
                "data_sha256",
                jstr(&sha256_hex(data.to_canonical_string().as_bytes())),
            ));
        }
        jobj(entries)
    }

    #[allow(clippy::too_many_arguments)]
    fn ok_reply(
        &self,
        schema: &str,
        anchor: JsonValue,
        data: JsonValue,
        page: Option<JsonValue>,
        causal_covered: Option<bool>,
        warnings: Vec<JsonValue>,
        commands: Vec<JsonValue>,
        format: OutputFormat,
        meta_full: bool,
        dispatched: bool,
    ) -> FosReply {
        let meta = self.build_meta(schema, anchor, page, causal_covered, meta_full, &data);
        let env = jobj(vec![
            ("ok", JsonValue::Bool(true)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", data),
            ("meta", meta),
            ("warnings", JsonValue::Array(warnings)),
            ("commands", JsonValue::Array(commands)),
        ]);
        let rendered = render_envelope(&env, format);
        FosReply {
            exit_code: 0,
            envelope: env,
            rendered,
            format,
            dispatched,
            mutations: self.mutations,
        }
    }

    /// One command of `fix`, with the effect that its method has.
    fn repair(&self, command: &str) -> JsonValue {
        // `fos workspace edit-status` is not `fos workspace edit`.
        let named = |spec: &&CommandSpec| {
            let rest = command.strip_prefix(&spec.cli_form());
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
        };
        let known = self.commands.iter().filter(named);
        let spec = known.max_by_key(|spec| spec.path.len());
        let effect = spec.map_or("R0", |spec| spec.effect.as_str());
        jobj(vec![
            ("command", jstr(command)),
            ("rationale", jstr("Resolve this refusal")),
            ("effect", jstr(effect)),
            ("destructive", JsonValue::Bool(effect == "R3")),
        ])
    }

    #[allow(clippy::too_many_arguments)]
    fn err_reply(
        &self,
        exit_code: u8,
        code: &str,
        class: &str,
        what: &str,
        where_: &str,
        wrote: &str,
        retryable: bool,
        fix: &str,
        format: OutputFormat,
        meta_full: bool,
    ) -> FosReply {
        // `fix` holds commands. Advice that says more belongs in the message.
        let (message, commands) = if fix.starts_with("fos ") {
            (what.to_string(), vec![fix])
        } else {
            let quoted = fix.split('`').skip(1).step_by(2);
            let commands: Vec<&str> = quoted.filter(|c| c.starts_with("fos ")).collect();
            (format!("{what}. {fix}"), commands)
        };
        let commands = match (commands.is_empty(), exit_code) {
            (false, _) => commands,
            (true, 2) => vec!["fos robot-docs guide"],
            (true, _) => vec!["fos capabilities"],
        };
        let commands = commands.into_iter().map(|c| self.repair(c)).collect();
        self.err_reply_inner(
            exit_code, code, class, &message, where_, wrote, retryable, commands, format, meta_full,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn err_reply_with_command(
        &self,
        exit_code: u8,
        code: &str,
        class: &str,
        message: &str,
        where_: &str,
        wrote: &str,
        retryable: bool,
        command: &str,
        format: OutputFormat,
        meta_full: bool,
    ) -> FosReply {
        let commands = vec![self.repair(command)];
        self.err_reply_inner(
            exit_code, code, class, message, where_, wrote, retryable, commands, format, meta_full,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn err_reply_inner(
        &self,
        exit_code: u8,
        code: &str,
        class: &str,
        message: &str,
        where_: &str,
        wrote: &str,
        retryable: bool,
        commands: Vec<JsonValue>,
        format: OutputFormat,
        meta_full: bool,
    ) -> FosReply {
        let data = JsonValue::Null;
        let anchor = self
            .peer_anchor
            .clone()
            .unwrap_or_else(|| jstr(&format_anchor(self.projection_gen, self.projection_seq)));
        let meta = self.build_meta("fos.error.v1", anchor, None, None, meta_full, &data);
        let err_obj = jobj(vec![
            ("code", jstr(code)),
            ("class", jstr(class)),
            ("message", jstr(message)),
            ("where", jstr(where_)),
            ("wrote", jstr(wrote)),
            ("retryable", JsonValue::Bool(retryable)),
            ("fix", JsonValue::Array(commands)),
        ]);
        let env = jobj(vec![
            ("ok", JsonValue::Bool(false)),
            ("tool_version", jstr(FOS_TOOL_VERSION)),
            ("data", data),
            ("meta", meta),
            ("warnings", JsonValue::Array(vec![])),
            (
                "commands",
                JsonValue::Array(vec![jobj(vec![
                    ("command", jstr("fos capabilities")),
                    ("rationale", jstr("Inspect reachable methods")),
                    ("effect", jstr("R0")),
                    ("destructive", JsonValue::Bool(false)),
                ])]),
            ),
            ("error", err_obj),
        ]);
        let rendered = render_envelope(&env, format);
        FosReply {
            exit_code,
            envelope: env,
            rendered,
            format,
            dispatched: false,
            mutations: self.mutations,
        }
    }

    fn check_causal_cut(
        &self,
        min_anchor: Option<&str>,
        catch_up_to: Option<u64>,
        format: OutputFormat,
        meta_full: bool,
    ) -> Result<(String, bool), FosReply> {
        let effective_seq = catch_up_to
            .unwrap_or(self.projection_seq)
            .max(self.projection_seq);
        let observed = format_anchor(self.projection_gen, effective_seq);
        let Some(req_raw) = min_anchor else {
            return Ok((observed, true));
        };
        let (req_gen, req_seq) = match parse_anchor(req_raw) {
            Ok(v) => v,
            Err(msg) => {
                return Err(self.err_reply(
                    2,
                    "INVALID_ANCHOR",
                    "usage",
                    &msg,
                    "cli.min_anchor",
                    "none",
                    false,
                    "Provide --min-anchor a_<gen>_<seq>",
                    format,
                    meta_full,
                ));
            }
        };
        if req_gen != self.projection_gen {
            return Err(self.err_reply(
                4,
                "INCOMPARABLE_ANCHOR",
                "conflict",
                &format!(
                    "requested lineage gen={req_gen} is incomparable with projection gen={}",
                    self.projection_gen
                ),
                "cli.causal_read",
                "none",
                false,
                "Re-read current anchor from authoritative owner before retrying",
                format,
                meta_full,
            ));
        }
        if req_seq > effective_seq {
            let lag = req_seq - effective_seq;
            let anchor = format_anchor(self.projection_gen, effective_seq);
            let data = jobj(vec![
                ("observed_anchor", jstr(&anchor)),
                ("required_min_anchor", jstr(req_raw)),
                ("lag_steps", jstr(&lag.to_string())),
                ("causal_covered", JsonValue::Bool(false)),
            ]);
            let meta = self.build_meta(
                "fos.causal.lag.v1",
                jstr(&anchor),
                None,
                Some(false),
                meta_full,
                &data,
            );
            let err_obj = jobj(vec![
                ("code", jstr("PROJECTION_LAG")),
                ("class", jstr("unavailable")),
                (
                    "message",
                    jstr(&format!(
                        "projection cut {anchor} lags behind required --min-anchor {req_raw} by {lag} steps. Retry once it has caught up"
                    )),
                ),
                ("where", jstr("cli.causal_read")),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(true)),
                ("fix", JsonValue::Array(vec![self.repair("fos situation")])),
            ]);
            let env = jobj(vec![
                ("ok", JsonValue::Bool(false)),
                ("tool_version", jstr(FOS_TOOL_VERSION)),
                ("data", data),
                ("meta", meta),
                ("warnings", JsonValue::Array(vec![])),
                ("commands", JsonValue::Array(vec![])),
                ("error", err_obj),
            ]);
            let rendered = render_envelope(&env, format);
            return Err(FosReply {
                exit_code: 7,
                envelope: env,
                rendered,
                format,
                dispatched: false,
                mutations: self.mutations,
            });
        }
        Ok((observed, true))
    }

    fn handle_capabilities(
        &self,
        format: OutputFormat,
        meta_full: bool,
        warnings: Vec<JsonValue>,
    ) -> FosReply {
        // D.6: Omit unreachable commands completely; reachable-but-unheld show `held: false`.
        let entries: Vec<JsonValue> = self
            .commands
            .iter()
            .filter(|c| c.visible)
            .map(|c| {
                jobj(vec![
                    ("interface", jstr(&c.interface)),
                    ("method", jstr(&c.method)),
                    ("summary", jstr(&c.summary)),
                    ("effect", jstr(&c.effect)),
                    ("requires", jstr(&c.requires)),
                    ("held", JsonValue::Bool(c.held)),
                    ("idempotency", jstr(&c.idempotency)),
                    ("dry_run", JsonValue::Bool(c.dry_run)),
                    ("paged", JsonValue::Bool(c.paged)),
                    ("cli", jstr(&c.cli_form())),
                    (
                        "flags",
                        JsonValue::Array(c.flags.iter().map(|s| jstr(s)).collect()),
                    ),
                    ("preview_only", JsonValue::Bool(c.effect == "R2")),
                    ("tier", jstr(&c.tier)),
                ])
            })
            .collect();
        let data = jobj(vec![
            ("contract", jstr("appendix-d.v1")),
            (
                "formats",
                JsonValue::Array(vec![jstr("toon"), jstr("json"), jstr("human")]),
            ),
            (
                "noun_catalog_count",
                JsonValue::Int(V1_TOP_LEVEL_NOUNS.len() as i64),
            ),
            ("principal", jstr(&self.principal)),
            ("session", jstr(&self.session)),
            ("zone", jstr(&self.zone)),
            ("policy_epoch", jstr(&self.policy_epoch)),
            ("noun_catalog_scope", jstr("v1-roadmap")),
            ("reachable_count", JsonValue::Int(entries.len() as i64)),
            ("methods", JsonValue::Array(entries)),
        ]);
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        self.ok_reply(
            "fos.capabilities.v1",
            jstr(&anchor),
            data,
            None,
            None,
            warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_robot_docs(
        &self,
        format: OutputFormat,
        meta_full: bool,
        warnings: Vec<JsonValue>,
    ) -> FosReply {
        let visible_clis: Vec<JsonValue> = self
            .commands
            .iter()
            .filter(|c| c.visible)
            .map(|c| jstr(&c.cli_form()))
            .collect();
        let data = jobj(vec![
            ("guide_version", jstr("1.0")),
            ("default_robot_format", jstr("toon")),
            ("reads_tty_in_robot_mode", JsonValue::Bool(false)),
            (
                "secrets",
                jstr("on standard input, never as a word; an option for one takes no value"),
            ),
            ("visible_commands", JsonValue::Array(visible_clis)),
            (
                "command_flags",
                JsonValue::Object(
                    self.commands
                        .iter()
                        .filter(|c| c.visible)
                        .map(|c| {
                            (
                                c.cli_form(),
                                JsonValue::Array(c.flags.iter().map(|s| jstr(s)).collect()),
                            )
                        })
                        .collect(),
                ),
            ),
            (
                "shorthands",
                jobj(vec![("fos robot-docs", jstr("fos robot-docs guide"))]),
            ),
            (
                "preview_only",
                JsonValue::Array(
                    self.commands
                        .iter()
                        .filter(|c| c.visible && c.effect == "R2")
                        .map(|c| jstr(&c.cli_form()))
                        .collect(),
                ),
            ),
            (
                "standard_flags",
                JsonValue::Array(vec![
                    jstr("--format"),
                    jstr("--fields"),
                    jstr("--limit"),
                    jstr("--cursor"),
                    jstr("--min-anchor"),
                    jstr("--meta"),
                    jstr("--dry-run"),
                    jstr("--idempotency-key"),
                ]),
            ),
        ]);
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        self.ok_reply(
            "fos.robot_docs.guide.v1",
            jstr(&anchor),
            data,
            None,
            None,
            warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_situation(
        &self,
        format: OutputFormat,
        meta_full: bool,
        min_anchor: Option<String>,
        catch_up_to: Option<u64>,
    ) -> FosReply {
        let (anchor, covered) =
            match self.check_causal_cut(min_anchor.as_deref(), catch_up_to, format, meta_full) {
                Ok(v) => v,
                Err(r) => return r,
            };
        // Plan §23.4 / §14.7 G1 audit-volatile posture until native witnessd lands at G2.
        let data = jobj(vec![
            ("principal", jstr(&self.principal)),
            ("session", jstr(&self.session)),
            ("zone", jstr(&self.zone)),
            ("audit_posture", jstr("audit-volatile")),
            (
                "durable_anchor",
                jobj(vec![
                    ("state", jstr("Unknown")),
                    ("reason", jstr("native_witness_due_at_g2")),
                ]),
            ),
        ]);
        self.ok_reply(
            "fos.situation.show.v1",
            jstr(&anchor),
            data,
            None,
            Some(covered),
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    fn handle_memory_proof_show(&self, format: OutputFormat, meta_full: bool) -> FosReply {
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("command_binding", jstr("fos.memory.proof_show")),
            ("nested_depth", JsonValue::Int(3)),
            (
                "proof_state",
                jobj(vec![
                    ("state", jstr("Unknown")),
                    (
                        "reason",
                        jstr("memory proof service unavailable in the G1 sample"),
                    ),
                ]),
            ),
        ]);
        self.ok_reply(
            "fos.memory.proof.show.v1",
            jstr(&anchor),
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    // Only pure reads and service previews use this path. A lost mutation
    // completion has a different disposition and is handled by acquire/status.
    #[allow(clippy::too_many_arguments)]
    fn query_lease(
        &mut self,
        method: &str,
        args: JsonValue,
        socket: Option<&str>,
        sample: bool,
        auth: &AuthOverlay<'_>,
        format: OutputFormat,
        meta_full: bool,
    ) -> Result<(JsonValue, String, Vec<JsonValue>), FosReply> {
        let grants = match method {
            "revoke" => vec![jstr("lease(revoke)")],
            _ if sample && !self.narrow_clearance => vec![jstr("lease(foreign_text)")],
            _ => vec![],
        };
        let dry_run = args.get("dry_run") == Some(&JsonValue::Bool(true));
        let mut req_fields = vec![
            ("surface", jstr("cli")),
            ("method", jstr(method)),
            ("principal", jstr(&self.principal)),
            ("grants", JsonValue::Array(grants)),
            ("args", args),
        ];
        auth.attach(&mut req_fields);
        let request = jobj(req_fields);
        let reply = if let Some(path) = socket {
            if let Err(err) = check_unix_socket_path(Path::new(path)) {
                return Err(self.err_reply(
                    2,
                    "SOCKET_PATH_TOO_LONG",
                    "usage",
                    &err.to_string(),
                    method,
                    "none",
                    false,
                    "fos robot-docs guide",
                    format,
                    meta_full,
                ));
            }
            let stream = match connect_agent_socket(Path::new(path), None) {
                Ok(stream) => stream,
                Err(e) => {
                    if let Some(too_long) = socket_path_too_long(&e) {
                        return Err(self.err_reply(
                            2,
                            "SOCKET_PATH_TOO_LONG",
                            "usage",
                            &too_long.to_string(),
                            method,
                            "none",
                            false,
                            "fos robot-docs guide",
                            format,
                            meta_full,
                        ));
                    }
                    return Err(self.err_reply(
                        7,
                        "HOSTED_TRANSPORT_ERROR",
                        "unavailable",
                        &format!("could not connect to the selected lease service: {e}"),
                        method,
                        "none",
                        true,
                        "fos capabilities",
                        format,
                        meta_full,
                    ));
                }
            };
            self.embedding = "Hosted";
            exchange_lease(stream, &request)
        } else if sample {
            LabTransport::sample_leases().call(&request)
        } else {
            self.lab.call(&request)
        };
        let lost = || self.unverified_read(method, format, meta_full);
        let reply = reply.map_err(|_| lost())?;
        let meta = reply.get("meta").ok_or_else(lost)?;
        let text = |k| meta.get(k).and_then(JsonValue::as_str);
        let schema = format!("fos.lease.{method}.v1");
        let anchor = if socket.is_some() {
            "hosted-live-cut-1"
        } else {
            "lab-simulated-cut-1"
        };
        if validate_agent_envelope(&reply, &[]).is_err()
            || text("schema") != Some(&schema)
            || text("request_digest") != Some(&request_digest(&request))
            || text("surface") != Some("cli")
            || text("principal") != Some(&self.principal)
            || text("embedding") != Some(self.embedding)
            || text("anchor") != Some(anchor)
            || !text("request_id").is_some_and(valid_identifier)
        {
            return Err(lost());
        }
        self.peer_anchor = Some(peer_anchor_from_meta(Some(meta)));
        // From here on a refusal names the anchor of the peer.
        let lost = || self.unverified_read(method, format, meta_full);
        let peer_warnings = warnings_of(&reply);
        if let Some(error) = reply.get("error") {
            let (code, name, message) = match (
                reply_exit(&reply),
                error.get("code").and_then(JsonValue::as_str),
            ) {
                (Some(3), Some("NOT_FOUND")) if method != "list" => {
                    (3, "NOT_FOUND", "lease not found")
                }
                (Some(4), Some("STALE_FENCE")) if method == "revoke" => {
                    (4, "STALE_FENCE", "lease fence has changed")
                }
                (Some(5), Some("PERMISSION_DENIED")) => {
                    (5, "PERMISSION_DENIED", "lease operation denied")
                }
                (Some(5), Some("STALE_SESSION_OR_EPOCH")) => (
                    5,
                    "STALE_SESSION_OR_EPOCH",
                    "session or epoch authentication failed",
                ),
                _ => return Err(lost()),
            };
            if reply.get("data") != Some(&JsonValue::Null)
                || error.get("retryable").and_then(JsonValue::as_bool) != Some(false)
                || error.get("wrote").and_then(JsonValue::as_str) != Some("none")
            {
                return Err(lost());
            }
            let mut refusal = self
                .err_reply(
                    code,
                    name,
                    exit_class(i64::from(code)).ok_or_else(lost)?,
                    message,
                    method,
                    "none",
                    false,
                    "fos capabilities",
                    format,
                    meta_full,
                )
                .with_warnings(peer_warnings);
            refusal.dispatched = true;
            return Err(refusal);
        }
        let data = reply.get("data").ok_or_else(lost)?;
        let digest = sha256_hex(data.to_canonical_string().as_bytes());
        if text("data_hash") != Some(&digest)
            || meta.get("replayed").and_then(JsonValue::as_bool) != Some(false)
            || (meta.get("dry_run") == Some(&JsonValue::Bool(true))) != dry_run
        {
            return Err(lost());
        }
        Ok((data.clone(), digest, peer_warnings))
    }

    fn unverified_read(&self, method: &str, format: OutputFormat, meta_full: bool) -> FosReply {
        let mut reply = self.err_reply(
            7,
            "REPLY_UNAVAILABLE",
            "unavailable",
            "could not verify the read-only reply",
            method,
            "none",
            true,
            "fos capabilities",
            format,
            meta_full,
        );
        reply.dispatched = true;
        reply
    }

    fn handle_lease_read(
        &mut self,
        format: OutputFormat,
        meta_full: bool,
        query: LeaseRead,
    ) -> FosReply {
        let method = if query.id.is_some() { "show" } else { "list" };
        if self.narrow_clearance && query.holder.is_some() {
            return self.err_reply(
                5,
                "PERMISSION_DENIED",
                "denied",
                "cannot filter by a withheld holder",
                method,
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        let (anchor, covered) = if query.socket.is_some() {
            if query.min_anchor.is_some() || query.catch_up_to.is_some() {
                return self.err_reply(
                    15,
                    "UNAVAILABLE_PROJECTION",
                    "unsupported",
                    "the hosted sample cannot prove a causal cut",
                    method,
                    "none",
                    false,
                    "fos capabilities",
                    format,
                    meta_full,
                );
            }
            ("hosted-live-cut-1".to_string(), None)
        } else {
            match self.check_causal_cut(
                query.min_anchor.as_deref(),
                query.catch_up_to,
                format,
                meta_full,
            ) {
                Ok((stamp, covered)) => (stamp, Some(covered)),
                Err(err) => return err,
            }
        };
        let mut args = vec![];
        if let Some(id) = &query.id {
            args.push(("id", jstr(id)));
        }
        if let Some(holder) = &query.holder {
            args.push(("holder", jstr(holder)));
        }
        if !query.fields.is_empty() {
            args.push((
                "fields",
                jstr(&query.fields.iter().cloned().collect::<Vec<_>>().join(",")),
            ));
            args.push(("clearance", JsonValue::Bool(!self.narrow_clearance)));
        }
        if self.narrow_clearance {
            args.push(("withhold_holder", JsonValue::Bool(true)));
        }
        let args = jobj(args);
        let auth = AuthOverlay {
            session: query.session.as_deref(),
            epoch: query.epoch,
            session_mac: query.session_mac.as_deref(),
        };
        let (data, digest, peer_warnings) = match self.query_lease(
            method,
            args.clone(),
            query.socket.as_deref(),
            query.sample,
            &auth,
            format,
            meta_full,
        ) {
            Ok(response) => response,
            Err(err) => return err,
        };
        let checked_id = |row| query.checked_id(row, self.narrow_clearance, &self.principal, false);
        if query.id.is_some() {
            if checked_id(&data).is_none() {
                return self.unverified_read(method, format, meta_full);
            }
            return self.ok_reply(
                "fos.lease.show.v1",
                jstr(&anchor),
                data,
                None,
                covered,
                peer_warnings,
                vec![],
                format,
                meta_full,
                true,
            );
        }
        let Some(items) = data.get("items").and_then(JsonValue::as_array) else {
            return self.unverified_read(method, format, meta_full);
        };
        let mut seen = BTreeSet::new();
        if data.as_object().is_none_or(|obj| obj.len() != 1)
            || items
                .iter()
                .any(|row| checked_id(row).is_none_or(|id| !seen.insert(id)))
        {
            return self.unverified_read(method, format, meta_full);
        }

        // A continuation re-reads the authoritative list. Reject changes in
        // scope or visible data instead of skipping a row in a new snapshot.
        let scope = JsonValue::Array(vec![
            jstr(&self.principal),
            jstr(&self.session),
            jstr(&self.policy_epoch),
            jstr(&anchor),
            jstr(query.socket.as_deref().unwrap_or("")),
            JsonValue::Bool(query.sample),
            JsonValue::Bool(query.uncounted),
            args,
            jstr(&digest),
        ]);
        let prefix = format!(
            "cur_{}_",
            sha256_hex(scope.to_canonical_string().as_bytes())
        );
        let start = match query.cursor.as_deref() {
            None => 0,
            Some(c) => match c
                .strip_prefix(&prefix)
                .and_then(|v| crate::json::parse_canonical_u64_str(v).ok())
                .and_then(|n| usize::try_from(n).ok())
            {
                Some(n) if n > 0 && n < items.len() => n,
                _ => {
                    return self.err_reply(
                        2,
                        "INVALID_CURSOR",
                        "usage",
                        "stale or invalid continuation",
                        "lease.list",
                        "none",
                        false,
                        "fos robot-docs guide",
                        format,
                        meta_full,
                    );
                }
            },
        };
        let end = start
            .saturating_add(query.limit.unwrap_or(items.len()))
            .min(items.len());
        let truncated = end < items.len();
        let total = if query.uncounted {
            jobj(vec![
                ("state", jstr("Unknown")),
                ("reason", jstr("uncounted_listing")),
            ])
        } else {
            JsonValue::Int(items.len() as i64)
        };
        let page = jobj(vec![
            ("returned", JsonValue::Int((end - start) as i64)),
            ("total", total),
            ("truncated", JsonValue::Bool(truncated)),
            (
                "cursor",
                if truncated {
                    jstr(&format!("{prefix}{end}"))
                } else {
                    JsonValue::Null
                },
            ),
        ]);
        let mut commands = Vec::new();
        if query.sample
            && let Some(first) = items.get(start).and_then(checked_id)
        {
            let narrow = if self.narrow_clearance {
                " --narrow-clearance"
            } else {
                ""
            };
            commands.push(jobj(vec![
                (
                    "command",
                    jstr(&format!("fos lease show {first} --sample-leases{narrow}")),
                ),
                ("rationale", jstr("Inspect one sample lease")),
                ("effect", jstr("R0")),
                ("destructive", JsonValue::Bool(false)),
            ]));
        }
        self.ok_reply(
            "fos.lease.list.v1",
            jstr(&anchor),
            jobj(vec![(
                "leases",
                JsonValue::Array(items[start..end].to_vec()),
            )]),
            Some(page),
            covered,
            peer_warnings,
            commands,
            format,
            meta_full,
            true,
        )
    }

    fn handle_inspect_foreign(
        &self,
        format: OutputFormat,
        meta_full: bool,
        foreign_raw: &str,
    ) -> FosReply {
        let anchor = format_anchor(self.projection_gen, self.projection_seq);
        let data = jobj(vec![
            ("foreign", wrap_foreign_text("stdin.external", foreign_raw)),
            ("byte_len", JsonValue::Int(foreign_raw.len() as i64)),
        ]);
        self.ok_reply(
            "fos.lease.inspect_foreign.v1",
            jstr(&anchor),
            data,
            None,
            None,
            vec![],
            vec![],
            format,
            meta_full,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_lease_acquire(
        &mut self,
        status: bool,
        status_op: &str,
        format: OutputFormat,
        meta_full: bool,
        dry_run: bool,
        rel_path: &str,
        reason: &str,
        idempotency_key: Option<&str>,
        ttl: &str,
        key_ttl: Option<&str>,
        simulate_lost_reply: bool,
        drop_reply_on_commit: bool,
        socket_path: Option<&str>,
        auth: AuthOverlay<'_>,
    ) -> FosReply {
        let method = if status { "status" } else { "acquire" };
        let schema = format!("fos.lease.{method}.v1");
        if !dry_run && idempotency_key.is_none() {
            return self.err_reply(
                2,
                "MISSING_KEY",
                "usage",
                "save an idempotency key before submitting a live lease operation",
                method,
                "none",
                false,
                "fos robot-docs guide",
                format,
                meta_full,
            );
        }
        if status && status_op == "revoke" && self.narrow_clearance {
            return self.err_reply(
                5,
                "PERMISSION_DENIED",
                "denied",
                "caller lacks lease(revoke) authority for status lookup",
                method,
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        let mut args = if status {
            let mut a = vec![("operation", jstr(status_op))];
            if self.narrow_clearance {
                a.push(("withhold_holder", JsonValue::Bool(true)));
                a.push(("clearance", JsonValue::Bool(false)));
            }
            a
        } else {
            let mut a = vec![
                ("rel_path", jstr(rel_path)),
                ("dir", jstr("workspace")),
                ("ttl", jstr(ttl)),
                ("reason", jstr(reason)),
                ("dry_run", JsonValue::Bool(dry_run)),
            ];
            if let Some(kt) = key_ttl {
                a.push(("key_ttl", jstr(kt)));
            }
            a
        };
        if let Some(key) = idempotency_key {
            args.push(("idempotency_key", jstr(key)));
        }
        let grant = if status && status_op == "revoke" {
            "lease(revoke)"
        } else {
            "dir(lease)"
        };
        let mut req_fields = vec![
            ("method", jstr(method)),
            ("surface", jstr("cli")),
            ("principal", jstr(&self.principal)),
            ("grants", JsonValue::Array(vec![jstr(grant)])),
            ("args", jobj(args)),
            ("drop_reply", JsonValue::Bool(simulate_lost_reply)),
        ];
        if drop_reply_on_commit {
            req_fields.push(("drop_reply_on_commit", JsonValue::Bool(true)));
        }
        auth.attach(&mut req_fields);
        let request = jobj(req_fields);
        let reply = if let Some(socket) = socket_path {
            if let Err(err) = check_unix_socket_path(Path::new(socket)) {
                return self.err_reply(
                    2,
                    "SOCKET_PATH_TOO_LONG",
                    "usage",
                    &err.to_string(),
                    method,
                    "none",
                    false,
                    "fos robot-docs guide",
                    format,
                    meta_full,
                );
            }
            let stream = match connect_agent_socket(Path::new(socket), None) {
                Ok(stream) => stream,
                Err(e) => {
                    if let Some(too_long) = socket_path_too_long(&e) {
                        return self.err_reply(
                            2,
                            "SOCKET_PATH_TOO_LONG",
                            "usage",
                            &too_long.to_string(),
                            method,
                            "none",
                            false,
                            "fos robot-docs guide",
                            format,
                            meta_full,
                        );
                    }
                    return self.err_reply(
                        7,
                        "HOSTED_TRANSPORT_ERROR",
                        "unavailable",
                        &format!("could not connect before sending the request: {e}"),
                        method,
                        "none",
                        true,
                        "fos capabilities",
                        format,
                        meta_full,
                    );
                }
            };
            self.embedding = "Hosted";
            exchange_lease(stream, &request)
        } else {
            if simulate_lost_reply {
                self.lab.inject_fault(LabFault::PeerCrashMidCall);
            }
            self.lab.call(&request)
        };

        // A malformed, foreign or truncated completion is still a lost reply.
        // Never infer the outcome from client-local bookkeeping.
        let lost = |rt: &Self| {
            let mut response = if status || dry_run {
                rt.err_reply(
                    7,
                    "REPLY_UNAVAILABLE",
                    "unavailable",
                    "could not verify the read-only reply",
                    method,
                    "none",
                    true,
                    "fos capabilities",
                    format,
                    meta_full,
                )
            } else {
                rt.err_reply(11, "REPLY_LOST_UNKNOWN", "unknown_outcome",
                    "dispatch may have occurred. Do not resend. Query with the saved key on the original service",
                    method, "unknown", false, "fos lease status --idempotency-key <saved-key>", format, meta_full)
            };
            response.dispatched = true;
            response
        };
        let Ok(reply) = reply else { return lost(self) };
        let Some(meta) = reply.get("meta") else {
            return lost(self);
        };
        let field = |key| meta.get(key).and_then(JsonValue::as_str);
        if validate_agent_envelope(&reply, &[]).is_err()
            || field("embedding") != Some(self.embedding)
            || field("request_digest") != Some(&request_digest(&request))
            || field("principal") != Some(&self.principal)
            || field("schema") != Some(&schema)
            || field("surface") != Some("cli")
            || !field("request_id").is_some_and(valid_identifier)
            || field("anchor")
                != Some(if socket_path.is_some() {
                    "hosted-live-cut-1"
                } else {
                    "lab-simulated-cut-1"
                })
        {
            return lost(self);
        }
        let peer_anchor = peer_anchor_from_meta(Some(meta));
        self.peer_anchor = Some(peer_anchor.clone());
        let peer_warnings = warnings_of(&reply);
        if let Some(error) = reply.get("error") {
            let Some(code) = reply_exit(&reply) else {
                return lost(self);
            };
            // No peer-controlled text (including a reflected key) becomes
            // a CLI diagnostic. Only accept refusals the binding defines.
            if reply.get("data") != Some(&JsonValue::Null)
                || error.get("wrote").and_then(JsonValue::as_str) != Some("none")
                || error.get("retryable").and_then(JsonValue::as_bool) != Some(false)
                || (status && matches!(code, 4 | 12))
            {
                return lost(self);
            }
            let (name, message) = match (code, error.get("code").and_then(JsonValue::as_str)) {
                (2, Some("INVALID_ARGUMENT" | "INVALID_REQUEST" | "INVALID_STATUS_KEY")) => {
                    ("INVALID_ARGUMENT", "invalid lease request")
                }
                (4, Some("LEASE_HELD")) => ("LEASE_HELD", "lease already held"),
                (4, Some("HANDOFF_FAILED")) => ("HANDOFF_FAILED", "previous handoff failed"),
                (4, Some("IDEMPOTENCY_CONFLICT")) => (
                    "IDEMPOTENCY_CONFLICT",
                    "saved key is bound to a different request",
                ),
                (5, Some("PERMISSION_DENIED")) => (
                    "PERMISSION_DENIED",
                    "current grant does not permit this operation",
                ),
                (5, Some("STALE_SESSION_OR_EPOCH")) => (
                    "STALE_SESSION_OR_EPOCH",
                    "session or epoch authentication failed",
                ),
                (7, Some("DISPOSITION_UNAVAILABLE")) if status => (
                    "DISPOSITION_UNAVAILABLE",
                    "no verified disposition. Do not resend the mutation",
                ),
                (7, Some("KEY_EXPIRED")) => (
                    "KEY_EXPIRED",
                    "saved key retention window expired after lease handoff completed",
                ),
                (12, Some("HANDOFF_SYNC_PENDING")) => (
                    "HANDOFF_SYNC_PENDING",
                    "previous lease handoff still pending",
                ),
                _ => return lost(self),
            };
            let held = name == "LEASE_HELD";
            if held && !names_the_holder(error) {
                return lost(self);
            }
            let mut result = self
                .err_reply(
                    code,
                    name,
                    error
                        .get("class")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("internal"),
                    message,
                    method,
                    error
                        .get("wrote")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("none"),
                    error
                        .get("retryable")
                        .and_then(JsonValue::as_bool)
                        .unwrap_or(false),
                    "fos capabilities",
                    format,
                    meta_full,
                )
                .with_warnings(peer_warnings);
            if held {
                result = result.with_details(Some(error));
            }
            result.dispatched = true;
            return result;
        }
        let Some(data) = reply.get("data") else {
            return lost(self);
        };
        let digest = sha256_hex(data.to_canonical_string().as_bytes());
        let Some(replayed) = meta.get("replayed").and_then(JsonValue::as_bool) else {
            return lost(self);
        };
        if field("data_hash") != Some(&digest) || (status && !replayed) {
            return lost(self);
        }
        // Status lookup for a revoke returns RevokeReceipt (no live_binding field).
        if status && status_op == "revoke" {
            let text = |key| data.get(key).and_then(JsonValue::as_str);
            let (Some(lease), Some(prev), Some(adv), Some(handoff)) = (
                text("lease"),
                text("previous"),
                text("advanced"),
                text("handoff"),
            ) else {
                return lost(self);
            };
            let (Ok(p_u64), Ok(a_u64)) = (
                crate::json::decode_strict_u64(&jstr(prev), "previous"),
                crate::json::decode_strict_u64(&jstr(adv), "advanced"),
            ) else {
                return lost(self);
            };
            if !valid_identifier(lease)
                || a_u64 <= p_u64
                || !matches!(handoff, "SyncPending" | "Ready" | "Failed")
            {
                return lost(self);
            }
            let result = jobj(vec![
                ("lease", jstr(lease)),
                ("previous", jstr(prev)),
                ("advanced", jstr(adv)),
                ("handoff", jstr(handoff)),
                ("replayed", JsonValue::Bool(replayed)),
            ]);
            return self.ok_reply(
                &schema,
                peer_anchor,
                result,
                None,
                None,
                peer_warnings,
                vec![],
                format,
                meta_full,
                true,
            );
        }

        let Some(live) = meta.get("live_binding").and_then(JsonValue::as_bool) else {
            return lost(self);
        };
        // A service that acted on a dry run does not say that it changed nothing.
        if (meta.get("dry_run") == Some(&JsonValue::Bool(true))) != dry_run
            || (dry_run && live)
            || (!dry_run && !replayed && !live)
        {
            return lost(self);
        }
        let selection = LeaseRead {
            fields: BTreeSet::from(["path".into(), "reason".into()]),
            ..LeaseRead::default()
        };
        let narrow_replay = status && self.narrow_clearance;
        let Some(id) = selection.checked_id(data, narrow_replay, &self.principal, dry_run) else {
            return lost(self);
        };
        let Some(token) = data.get("token").and_then(JsonValue::as_str) else {
            return lost(self);
        };
        let Ok(tok) = crate::json::decode_strict_u64(&jstr(token), "token") else {
            return lost(self);
        };
        let text = |key| data.get(key).and_then(JsonValue::as_str);
        let Some(expires) = text("expires") else {
            return lost(self);
        };
        if narrow_replay {
            let result = jobj(vec![
                ("id", jstr(id)),
                ("token", jstr(token)),
                ("replayed", JsonValue::Bool(replayed)),
                ("live_binding", JsonValue::Bool(live)),
                ("expires", jstr(expires)),
                (
                    "holder",
                    data.get("holder").cloned().unwrap_or(JsonValue::Null),
                ),
                ("path", data.get("path").cloned().unwrap_or(JsonValue::Null)),
                (
                    "reason",
                    data.get("reason").cloned().unwrap_or(JsonValue::Null),
                ),
            ]);
            return self.ok_reply(
                &schema,
                peer_anchor,
                result,
                None,
                None,
                peer_warnings,
                vec![],
                format,
                meta_full,
                true,
            );
        }
        let foreign = |key| data.get(key)?.get("value")?.get("untrusted")?.as_str();
        let (Some(target), Some(path), Some(saved_reason)) =
            (text("target"), foreign("path"), foreign("reason"))
        else {
            return lost(self);
        };
        if data
            .get("holder")
            .and_then(|h| h.get("value"))
            .and_then(JsonValue::as_str)
            != Some(&self.principal)
            || (!status && (path != rel_path || saved_reason != reason))
            || !valid_lease_path(path)
            || (dry_run && replayed)
        {
            return lost(self);
        }
        let result = if dry_run {
            jobj(vec![
                ("dry_run", JsonValue::Bool(true)),
                ("effect_class", jstr("R1")),
                ("planned_path", wrap_foreign_text(&self.principal, rel_path)),
                (
                    "warden_decision",
                    jobj(vec![
                        ("state", jstr("Unknown")),
                        ("reason", jstr("no_warden_in_sample")),
                    ]),
                ),
                ("mutations", JsonValue::Int(0)),
            ])
        } else {
            if live && socket_path.is_none() && !self.leases.iter().any(|lease| lease.id == id) {
                // A lost reply can make status the first time this local
                // projection sees the lease. Never invent the original path
                // from a status command or mix Hosted data into this view.
                self.leases.push(LeaseItem {
                    id: id.to_string(),
                    token: tok,
                    holder: self.principal.clone(),
                    target: target.to_string(),
                    expires: expires.to_string(),
                    path: path.to_string(),
                    reason: saved_reason.to_string(),
                });
                self.mutations += 1;
                self.projection_seq += 1;
            }
            jobj(vec![
                ("id", jstr(id)),
                ("token", jstr(token)),
                ("replayed", JsonValue::Bool(replayed)),
                ("live_binding", JsonValue::Bool(live)),
                ("expires", jstr(expires)),
            ])
        };
        self.ok_reply(
            if dry_run {
                "fos.lease.acquire.dry_run.v1"
            } else {
                &schema
            },
            peer_anchor,
            result,
            None,
            None,
            peer_warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_lease_revoke(
        &mut self,
        format: OutputFormat,
        meta_full: bool,
        dry_run: bool,
        target: (&str, u64, &str),
        idempotency_key: Option<&str>,
        request_approval: bool,
        approval_id: Option<&str>,
        approval_token: Option<&str>,
        key_ttl: Option<&str>,
        challenge_ttl: Option<&str>,
        simulate_lost_reply: bool,
        drop_reply_on_commit: bool,
        socket: Option<&str>,
        auth: AuthOverlay<'_>,
    ) -> FosReply {
        let (id, token, reason) = target;
        if self.narrow_clearance {
            return self.err_reply(
                5,
                "PERMISSION_DENIED",
                "denied",
                "caller lacks lease(revoke) authority",
                "lease.revoke",
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        if !dry_run && !request_approval && approval_id.is_none() && approval_token.is_none() {
            return self.err_reply(
                15,
                "APPROVAL_UNAVAILABLE",
                "unsupported",
                "live revoke requires the approval service",
                "lease.revoke",
                "none",
                false,
                "fos capabilities",
                format,
                meta_full,
            );
        }
        if dry_run {
            let args = jobj(vec![
                ("lease", jstr(id)),
                ("expected_token", jstr(&token.to_string())),
                ("reason", jstr(reason)),
                ("dry_run", JsonValue::Bool(true)),
            ]);
            let (mut data, _, peer_warnings) =
                match self.query_lease("revoke", args, socket, false, &auth, format, meta_full) {
                    Ok(response) => response,
                    Err(err) => return err,
                };
            let text = |k| data.get(k).and_then(JsonValue::as_str);
            if data.as_object().is_none_or(|obj| obj.len() != 4)
                || text("lease") != Some(id)
                || text("previous") != Some(&token.to_string())
                || text("handoff") != Some("SyncPending")
                || text("advanced")
                    .and_then(|s| crate::json::parse_canonical_u64_str(s).ok())
                    .is_none_or(|a| a <= token)
            {
                return self.unverified_read("revoke", format, meta_full);
            }
            if let JsonValue::Object(plan) = &mut data {
                plan.insert("dry_run".to_string(), JsonValue::Bool(true));
            }
            let anchor = if socket.is_some() {
                "hosted-live-cut-1".into()
            } else {
                format_anchor(self.projection_gen, self.projection_seq)
            };
            return self.ok_reply(
                "fos.lease.revoke.dry_run.v1",
                jstr(&anchor),
                data,
                None,
                None,
                peer_warnings,
                vec![],
                format,
                meta_full,
                true,
            );
        }

        // Live approval-gated R2 revoke path (challenge -> approve -> continuation).
        let Some(key) = idempotency_key else {
            return self.err_reply(
                2,
                "MISSING_KEY",
                "usage",
                "save an idempotency key before submitting a live lease revoke",
                "lease.revoke",
                "none",
                false,
                "fos robot-docs guide",
                format,
                meta_full,
            );
        };
        let mut args_pairs = vec![
            ("lease", jstr(id)),
            ("expected_token", jstr(&token.to_string())),
            ("reason", jstr(reason)),
            ("idempotency_key", jstr(key)),
            ("dry_run", JsonValue::Bool(false)),
        ];
        if let Some(aid) = approval_id {
            args_pairs.push(("approval_id", jstr(aid)));
        }
        if let Some(atok) = approval_token {
            args_pairs.push(("approval_token", jstr(atok)));
        }
        if let Some(kt) = key_ttl {
            args_pairs.push(("key_ttl", jstr(kt)));
        }
        if let Some(ct) = challenge_ttl {
            args_pairs.push(("challenge_ttl", jstr(ct)));
        }
        let mut req_fields = vec![
            ("surface", jstr("cli")),
            ("wire_protocol", jstr("fos-cli-v1")),
            ("method", jstr("revoke")),
            ("principal", jstr(&self.principal)),
            ("grants", JsonValue::Array(vec![jstr("lease(revoke)")])),
            ("args", jobj(args_pairs)),
            ("require_approval", JsonValue::Bool(true)),
        ];
        if simulate_lost_reply {
            req_fields.push(("drop_reply", JsonValue::Bool(true)));
        }
        if drop_reply_on_commit {
            req_fields.push(("drop_reply_on_commit", JsonValue::Bool(true)));
        }
        auth.attach(&mut req_fields);
        let request = jobj(req_fields);
        let reply = if let Some(sock) = socket {
            if let Err(err) = check_unix_socket_path(Path::new(sock)) {
                return self.err_reply(
                    2,
                    "SOCKET_PATH_TOO_LONG",
                    "usage",
                    &err.to_string(),
                    "lease.revoke",
                    "none",
                    false,
                    "fos robot-docs guide",
                    format,
                    meta_full,
                );
            }
            let stream = match connect_agent_socket(Path::new(sock), None) {
                Ok(stream) => stream,
                Err(e) => {
                    if let Some(too_long) = socket_path_too_long(&e) {
                        return self.err_reply(
                            2,
                            "SOCKET_PATH_TOO_LONG",
                            "usage",
                            &too_long.to_string(),
                            "lease.revoke",
                            "none",
                            false,
                            "fos robot-docs guide",
                            format,
                            meta_full,
                        );
                    }
                    return self.err_reply(
                        7,
                        "HOSTED_TRANSPORT_ERROR",
                        "unavailable",
                        &format!("could not connect before sending the revoke request: {e}"),
                        "lease.revoke",
                        "none",
                        true,
                        "fos capabilities",
                        format,
                        meta_full,
                    );
                }
            };
            self.embedding = "Hosted";
            exchange_lease(stream, &request)
        } else {
            if simulate_lost_reply {
                self.lab.inject_fault(LabFault::PeerCrashMidCall);
            }
            self.lab.call(&request)
        };
        let lost = |rt: &Self| {
            let mut response = rt.err_reply(
                11,
                "REPLY_LOST_UNKNOWN",
                "unknown_outcome",
                "revoke dispatch may have occurred. Do not resend. Query status by saved key",
                "lease.revoke",
                "unknown",
                false,
                "fos lease status --operation revoke --idempotency-key <saved-key>",
                format,
                meta_full,
            );
            response.dispatched = true;
            response
        };
        let Ok(reply) = reply else { return lost(self) };
        let Some(meta) = reply.get("meta") else {
            return lost(self);
        };
        let field = |k| meta.get(k).and_then(JsonValue::as_str);
        if validate_agent_envelope(&reply, &[]).is_err()
            || field("embedding") != Some(self.embedding)
            || field("request_digest") != Some(&request_digest(&request))
            || field("principal") != Some(&self.principal)
            || field("schema") != Some("fos.lease.revoke.v1")
            || field("surface") != Some("cli")
            || !field("request_id").is_some_and(valid_identifier)
        {
            return lost(self);
        }
        let peer_anchor = peer_anchor_from_meta(Some(meta));
        self.peer_anchor = Some(peer_anchor.clone());
        let peer_warnings = warnings_of(&reply);
        if let Some(error) = reply.get("error") {
            let Some(code) = reply_exit(&reply) else {
                return lost(self);
            };
            if reply.get("data") != Some(&JsonValue::Null)
                || error.get("wrote").and_then(JsonValue::as_str) != Some("none")
                || error.get("retryable").and_then(JsonValue::as_bool) != Some(false)
            {
                return lost(self);
            }
            let (name, message) = match (code, error.get("code").and_then(JsonValue::as_str)) {
                (2, Some("INVALID_ARGUMENT" | "INVALID_REQUEST" | "MISSING_KEY")) => {
                    ("INVALID_ARGUMENT", "invalid revoke request")
                }
                (3, Some("NOT_FOUND")) => ("NOT_FOUND", "lease not found"),
                (4, Some("STALE_FENCE")) => ("STALE_FENCE", "lease fence has changed"),
                (4, Some("IDEMPOTENCY_CONFLICT")) => (
                    "IDEMPOTENCY_CONFLICT",
                    "saved key is bound to a different revoke request",
                ),
                (4, Some("APPROVAL_ALREADY_CONSUMED")) => (
                    "APPROVAL_ALREADY_CONSUMED",
                    "approval was already consumed by an earlier continuation",
                ),
                (5, Some("PERMISSION_DENIED")) => ("PERMISSION_DENIED", "lease revoke denied"),
                (5, Some("STALE_SESSION_OR_EPOCH")) => (
                    "STALE_SESSION_OR_EPOCH",
                    "session or epoch authentication failed",
                ),
                (5, Some("APPROVAL_DENIED")) => {
                    ("APPROVAL_DENIED", "approval challenge was denied")
                }
                (5, Some("APPROVAL_EXPIRED")) => {
                    ("APPROVAL_EXPIRED", "approval challenge has expired")
                }
                (5, Some("APPROVAL_MISMATCH")) => (
                    "APPROVAL_MISMATCH",
                    "approval does not match request target, payload, session or mode",
                ),
                (5, Some("APPROVAL_INVALID")) => ("APPROVAL_INVALID", "invalid approval token"),
                (7, Some("KEY_EXPIRED")) => ("KEY_EXPIRED", "saved key retention window expired"),
                (91, Some("APPROVAL_REQUIRED")) => (
                    "APPROVAL_REQUIRED",
                    "R2 lease revoke requires explicit warden approval",
                ),
                _ => return lost(self),
            };
            let mut result = self
                .err_reply(
                    code,
                    name,
                    error
                        .get("class")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("internal"),
                    message,
                    "lease.revoke",
                    "none",
                    false,
                    if code == 91 {
                        "Approve challenge via warden and retry continuation with --approval-id and --approval-token-file"
                    } else {
                        "fos capabilities"
                    },
                    format,
                    meta_full,
                )
                .with_warnings(peer_warnings);
            // Attach non-secret challenge metadata on real exit 91 challenge.
            if code == 91
                && let JsonValue::Object(ref mut root) = result.envelope
                && let Some(JsonValue::Object(rmeta)) = root.get_mut("meta")
            {
                if let Some(cid) = field("challenge_id") {
                    rmeta.insert("challenge_id".into(), jstr(cid));
                }
                if let Some(exp) = field("challenge_expires_ms") {
                    rmeta.insert("challenge_expires_ms".into(), jstr(exp));
                }
                result.rendered = render_envelope(&result.envelope, format);
            }
            result.dispatched = true;
            return result;
        }
        let Some(data) = reply.get("data") else {
            return lost(self);
        };
        let digest = sha256_hex(data.to_canonical_string().as_bytes());
        let Some(replayed) = meta.get("replayed").and_then(JsonValue::as_bool) else {
            return lost(self);
        };
        let text = |k| data.get(k).and_then(JsonValue::as_str);
        if field("data_hash") != Some(&digest)
            || text("lease") != Some(id)
            || text("previous") != Some(&token.to_string())
            || text("handoff") != Some("SyncPending")
            || text("advanced")
                .and_then(|s| crate::json::parse_canonical_u64_str(s).ok())
                .is_none_or(|a| a <= token)
        {
            return lost(self);
        }
        let result = jobj(vec![
            ("lease", jstr(id)),
            ("previous", jstr(&token.to_string())),
            ("advanced", jstr(text("advanced").unwrap_or_default())),
            ("handoff", jstr("SyncPending")),
            ("replayed", JsonValue::Bool(replayed)),
        ]);
        self.ok_reply(
            "fos.lease.revoke.v1",
            peer_anchor,
            result,
            None,
            None,
            peer_warnings,
            vec![],
            format,
            meta_full,
            true,
        )
    }
}

// ---------------------------------------------------------------------------
// Independent Renderers: TOON, JSON, Human (three projections of ONE value)
// ---------------------------------------------------------------------------

/// Characters that move the cursor, hide text, or alter visual reading order in a terminal.
fn hides_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
        || matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        )
        || c >= '\u{e0000}'
}

/// Escape control, bidi, and invisible characters for human-readable terminal output.
fn visible_terminal_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if hides_terminal_char(c) {
            out.push_str(&c.escape_unicode().to_string());
        } else {
            out.push(c);
        }
    }
    out
}

/// Escape control, C1, bidi, and invisible characters inside already-serialized JSON string
/// literals as RFC 8259 `\uXXXX` (and UTF-16 surrogate pairs for non-BMP scalars) so JSON
/// and quoted TOON scalars round-trip identically without emitting raw terminal controls.
fn escape_json_controls(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut in_str = false;
    let mut escaped = false;
    for c in json.chars() {
        if in_str {
            if escaped {
                escaped = false;
                if hides_terminal_char(c) {
                    let mut buf = [0u16; 2];
                    for unit in c.encode_utf16(&mut buf) {
                        out.push_str(&format!("\\u{unit:04x}"));
                    }
                } else {
                    out.push(c);
                }
            } else if c == '\\' {
                escaped = true;
                out.push(c);
            } else if c == '"' {
                in_str = false;
                out.push(c);
            } else if hides_terminal_char(c) {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            } else {
                out.push(c);
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if hides_terminal_char(c) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

fn toon_scalar(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "null".to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Str(s) => {
            let needs_quote = s.is_empty()
                || s.trim() != s
                || s.chars().any(hides_terminal_char)
                || matches!(s.as_str(), "true" | "false" | "null")
                || s.starts_with('-')
                || s.contains([':', ',', '"', '\\', '[', ']', '{', '}'])
                || s.parse::<f64>().is_ok();
            if needs_quote {
                escape_json_controls(&JsonValue::Str(s.clone()).to_canonical_string())
            } else {
                s.clone()
            }
        }
        other => escape_json_controls(&other.to_canonical_string()),
    }
}

fn render_toon_obj(map: &BTreeMap<String, JsonValue>, indent: usize, out: &mut String) {
    let pad = " ".repeat(indent);
    for (k, v) in map {
        let key_out = if k.chars().any(hides_terminal_char) {
            escape_json_controls(&JsonValue::Str(k.clone()).to_canonical_string())
        } else {
            k.clone()
        };
        match v {
            JsonValue::Object(sub) => {
                out.push_str(&format!("{pad}{key_out}:\n"));
                render_toon_obj(sub, indent + 2, out);
            }
            JsonValue::Array(items) => {
                let has_nested_foreign = items
                    .iter()
                    .any(|it| it.get("path").is_some() || it.get("reason").is_some());
                // Two columns hold a value or its absence. Every other state has
                // a field that the table would drop (D.4).
                let fits_two_columns = |it: &JsonValue| {
                    let holder = it.get("holder");
                    match holder.and_then(|h| h.get("state")?.as_str()) {
                        Some("Known") => holder.is_some_and(|h| {
                            !matches!(
                                h.get("value"),
                                None | Some(JsonValue::Object(_) | JsonValue::Array(_))
                            )
                        }),
                        state => state == Some("Absent"),
                    }
                };
                if indent == 2
                    && k == "leases"
                    && !items.is_empty()
                    && !has_nested_foreign
                    && items
                        .iter()
                        .all(|it| it.get("id").is_some() && fits_two_columns(it))
                {
                    out.push_str(&format!(
                        "{pad}leases[{}]{{id,target,holder_state,holder_value,token,expires}}:\n",
                        items.len()
                    ));
                    for item in items {
                        let id = item
                            .get("id")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let target = item
                            .get("target")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let h_state = item
                            .get("holder")
                            .and_then(|h| h.get("state"))
                            .map_or_else(|| "Unknown".to_string(), toon_scalar);
                        let h_val = if h_state == "Known" {
                            item.get("holder")
                                .and_then(|h| h.get("value"))
                                .map_or_else(|| "null".to_string(), toon_scalar)
                        } else {
                            "null".to_string()
                        };
                        let tok = item
                            .get("token")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let exp = item
                            .get("expires")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        out.push_str(&format!(
                            "{pad}  {id},{target},{h_state},{h_val},{tok},{exp}\n"
                        ));
                    }
                } else if !items.is_empty()
                    && ((indent == 0 && k == "commands") || (indent == 2 && k == "fix"))
                {
                    out.push_str(&format!(
                        "{pad}{k}[{}]{{command,rationale,effect,destructive}}:\n",
                        items.len()
                    ));
                    for item in items {
                        let c = item
                            .get("command")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let r = item
                            .get("rationale")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let e = item
                            .get("effect")
                            .map_or_else(|| "null".to_string(), toon_scalar);
                        let d = item
                            .get("destructive")
                            .map_or_else(|| "false".to_string(), toon_scalar);
                        out.push_str(&format!("{pad}  {c},{r},{e},{d}\n"));
                    }
                } else if indent == 0 && k == "warnings" && !items.is_empty() {
                    let count = items.len();
                    out.push_str(&format!("warnings[{count}]{{code,message,field}}:\n"));
                    for item in items {
                        let cell = |key| item.get(key).map_or("null".to_string(), toon_scalar);
                        let (code, message) = (cell("code"), cell("message"));
                        out.push_str(&format!("  {code},{message},{}\n", cell("field")));
                    }
                } else if items.is_empty() {
                    out.push_str(&format!("{pad}{key_out}[0]:\n"));
                } else {
                    out.push_str(&format!("{pad}{key_out}[{}]:\n", items.len()));
                    for item in items {
                        out.push_str(&format!("{pad}  - {}\n", toon_scalar(item)));
                    }
                }
            }
            scalar => {
                out.push_str(&format!("{pad}{key_out}: {}\n", toon_scalar(scalar)));
            }
        }
    }
}

/// The fields of a reply, in the order of Appendix D.1.
const FIELDS: [&str; 7] = [
    "ok",
    "tool_version",
    "data",
    "meta",
    "warnings",
    "commands",
    "error",
];

pub fn render_envelope(env: &JsonValue, format: OutputFormat) -> String {
    let fields = FIELDS
        .iter()
        .filter_map(|&name| Some((name, env.get(name)?)));
    match format {
        OutputFormat::Json => {
            let fields = fields.map(|(name, v)| {
                format!(
                    "\"{name}\":{}",
                    escape_json_controls(&v.to_canonical_string())
                )
            });
            format!("{{{}}}", fields.collect::<Vec<_>>().join(","))
        }
        OutputFormat::Toon => {
            let mut out = String::new();
            for (name, v) in fields {
                let single = BTreeMap::from([(name.to_string(), v.clone())]);
                render_toon_obj(&single, 0, &mut out);
            }
            out
        }
        OutputFormat::Human => {
            let mut out = String::new();
            let ok = env.get("ok").and_then(JsonValue::as_bool).unwrap_or(false);
            let schema = visible_terminal_text(
                env.get("meta")
                    .and_then(|m| m.get("schema"))
                    .and_then(JsonValue::as_str)
                    .unwrap_or("unknown"),
            );
            out.push_str(&format!(
                "STATUS: {} ({schema})\n",
                if ok { "OK" } else { "ERROR" }
            ));
            if let Some(leases) = env
                .get("data")
                .and_then(|d| d.get("leases"))
                .and_then(JsonValue::as_array)
            {
                out.push_str("ID       | TARGET | HOLDER          | TOKEN | EXPIRES\n");
                for row in leases {
                    let id = visible_terminal_text(
                        row.get("id").and_then(JsonValue::as_str).unwrap_or("-"),
                    );
                    let target = visible_terminal_text(
                        row.get("target").and_then(JsonValue::as_str).unwrap_or("-"),
                    );
                    let h = visible_terminal_text(
                        row.get("holder")
                            .and_then(|h| {
                                if h.get("state").and_then(JsonValue::as_str) == Some("Known") {
                                    h.get("value").and_then(JsonValue::as_str)
                                } else {
                                    h.get("state").and_then(JsonValue::as_str)
                                }
                            })
                            .unwrap_or("Unknown"),
                    );
                    let tok = visible_terminal_text(
                        row.get("token").and_then(JsonValue::as_str).unwrap_or("-"),
                    );
                    let exp = visible_terminal_text(
                        row.get("expires")
                            .and_then(JsonValue::as_str)
                            .unwrap_or("-"),
                    );
                    out.push_str(&format!(
                        "{id:<8} | {target:<6} | {h:<15} | {tok:<5} | {exp}\n"
                    ));
                    for name in ["path", "reason"] {
                        if let Some(value) = row.get(name) {
                            out.push_str(&format!(
                                "  {name} = {}\n",
                                escape_json_controls(&value.to_canonical_string())
                            ));
                        }
                    }
                }
            } else if let Some(err) = env.get("error") {
                let code = visible_terminal_text(
                    err.get("code")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("ERROR"),
                );
                let msg = visible_terminal_text(
                    err.get("message").and_then(JsonValue::as_str).unwrap_or(""),
                );
                out.push_str(&format!("ERROR {code}: {msg}\n"));
                for command in repair_commands(err).unwrap_or_default() {
                    out.push_str(&format!("FIX: {}\n", visible_terminal_text(command)));
                }
            } else if let Some(data) = env.get("data") {
                out.push_str(&format!(
                    "{}\n",
                    escape_json_controls(&data.to_canonical_string())
                ));
            }
            let warnings = env.get("warnings").and_then(JsonValue::as_array);
            for warning in warnings.unwrap_or_default() {
                // As a scalar of TOON a text has no control characters.
                let cell = |key| warning.get(key).map_or(String::new(), toon_scalar);
                out.push_str(&format!("WARNING {}: {}\n", cell("code"), cell("message")));
            }
            out
        }
    }
}

/// Independent output verifier for `AGT.03` negative controls:
/// rejects forged/double envelopes, raw stream interleaving, ANSI codes in robot mode,
/// and child statuses incorrectly used as Appendix D.2 outcomes.
pub fn verify_cli_stream(format: OutputFormat, exit_code: u8, stdout: &str) -> Result<(), String> {
    verify_cli_stream_with_options(format, exit_code, stdout, None, None)
}

/// The commands of `error.fix`, or nothing when it is not a list of them.
fn repair_commands(error: &JsonValue) -> Option<Vec<&str>> {
    let fix = error.get("fix")?.as_array()?.iter();
    fix.map(|c| c.get("command")?.as_str().filter(|c| !c.trim().is_empty()))
        .collect()
}

/// Parse a 4-column TOON command row (`command,rationale,effect,destructive`) into
/// the same JSON object shape checked by `advises_resend_value`.
fn parse_toon_command_row(row: &str) -> Option<JsonValue> {
    let mut fields = Vec::with_capacity(4);
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;
    for ch in row.chars() {
        if in_quotes {
            cur.push(ch);
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_quotes = false;
            }
        } else if ch == '"' && cur.is_empty() {
            in_quotes = true;
            cur.push(ch);
        } else if ch == ',' && fields.len() < 3 {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    fields.push(cur);
    if fields.len() != 4 {
        return None;
    }
    let decode = |raw: &str| -> JsonValue {
        if raw.starts_with('"') {
            parse_json(raw).unwrap_or_else(|_| jstr(raw))
        } else {
            jstr(raw)
        }
    };
    let destructive = match fields[3].as_str() {
        "true" => JsonValue::Bool(true),
        "false" => JsonValue::Bool(false),
        _ => return None,
    };
    Some(jobj(vec![
        ("command", decode(&fields[0])),
        ("rationale", decode(&fields[1])),
        ("effect", decode(&fields[2])),
        ("destructive", destructive),
    ]))
}

/// Independent output verifier with optional embedding provenance and replay checks (`fos-g4bbx`).
pub fn verify_cli_stream_with_options(
    format: OutputFormat,
    exit_code: u8,
    stdout: &str,
    expected_embedding: Option<&str>,
    expect_replayed: Option<bool>,
) -> Result<(), String> {
    let code = i64::from(exit_code);
    if exit_class(code).is_none() {
        return Err(format!(
            "FOREIGN_EXIT_CODE: exit code {exit_code} is outside Appendix D.2"
        ));
    }
    if matches!(format, OutputFormat::Json | OutputFormat::Toon)
        && stdout.chars().any(|c| c != '\n' && hides_terminal_char(c))
    {
        return Err(
            "ANSI_DECORATION_IN_ROBOT_MODE: control or invisible character found in robot stdout"
                .to_string(),
        );
    }
    match format {
        OutputFormat::Json => {
            let trimmed = stdout.trim();
            // Reject raw stream interleaving or two concatenated JSON envelopes!
            let parsed =
                parse_json(trimmed).map_err(|e| format!("FORGED_OR_INTERLEAVED_STDOUT: {e:?}"))?;
            let Some(ok) = parsed.get("ok").and_then(JsonValue::as_bool) else {
                return Err("MISSING_OK_FIELD: JSON envelope lacks boolean ok".to_string());
            };
            if parsed.get("tool_version").and_then(JsonValue::as_str) != Some(FOS_TOOL_VERSION)
                || parsed.get("data").is_none()
                || parsed
                    .get("meta")
                    .and_then(|m| m.get("schema"))
                    .and_then(JsonValue::as_str)
                    .is_none_or(|s| !valid_identifier(s))
                || ["warnings", "commands"]
                    .iter()
                    .any(|k| parsed.get(k).and_then(JsonValue::as_array).is_none())
            {
                return Err("INVALID_ENVELOPE: incomplete CLI envelope".into());
            }
            let warnings = parsed.get("warnings").and_then(JsonValue::as_array);
            if !warnings.unwrap_or_default().iter().all(is_warning) {
                return Err("INVALID_ENVELOPE: a warning without a code and a message".into());
            }
            if parsed.as_object().and_then(unknown_field).is_some() {
                return Err("INVALID_ENVELOPE: a field that Appendix D.1 does not know".into());
            }
            if ok && parsed.get("error").is_some() {
                return Err("INVALID_ENVELOPE: ok=true must not carry error".to_string());
            }
            if !ok && parsed.get("error").is_none() {
                return Err("INVALID_ENVELOPE: ok=false must carry error".to_string());
            }
            if ok != (code == 0) {
                return Err("FOREIGN_EXIT_CODE: envelope and process exit disagree".into());
            }
            if let Some(expected_emb) = expected_embedding {
                let observed_emb = parsed
                    .get("meta")
                    .and_then(|m| m.get("embedding"))
                    .and_then(JsonValue::as_str);
                if observed_emb != Some(expected_emb) {
                    return Err(format!(
                        "EMBEDDING_PROVENANCE_MISMATCH: expected {expected_emb:?}, observed {observed_emb:?}"
                    ));
                }
            }
            if expect_replayed == Some(true) {
                let data_replayed = parsed
                    .get("data")
                    .and_then(|d| d.get("replayed"))
                    .and_then(JsonValue::as_bool);
                let meta_replayed = parsed
                    .get("meta")
                    .and_then(|m| m.get("replayed"))
                    .and_then(JsonValue::as_bool);
                if data_replayed != Some(true) && meta_replayed != Some(true) {
                    return Err(
                        "HIDDEN_REPLAY_DEFECT: replay response omitted or cleared replayed=true"
                            .into(),
                    );
                }
            }
            if let Some(error) = parsed.get("error") {
                if ["code", "message"].iter().any(|key| {
                    error
                        .get(key)
                        .and_then(JsonValue::as_str)
                        .is_none_or(|s| s.trim().is_empty())
                }) || !valid_disposition(
                    code,
                    error.get("class").and_then(JsonValue::as_str).unwrap_or(""),
                    error.get("wrote").and_then(JsonValue::as_str).unwrap_or(""),
                    error.get("retryable").and_then(JsonValue::as_bool),
                ) {
                    return Err("INVALID_DISPOSITION: error conflicts with Appendix D.2".into());
                }
                if repair_commands(error).is_none() {
                    return Err("INVALID_ENVELOPE: `fix` is not a list of commands".into());
                }
                if code == 11
                    && [
                        error.get("fix"),
                        error.get("safe_alternative"),
                        parsed.get("commands"),
                    ]
                    .into_iter()
                    .any(advises_resend_value)
                {
                    return Err(
                        "RESEND_ADVICE_FORBIDDEN: unknown outcome (exit 11) must advise status/probe, never resend"
                            .into(),
                    );
                }
                if code == 6 {
                    let err_code = error
                        .get("code")
                        .and_then(JsonValue::as_str)
                        .unwrap_or("")
                        .to_ascii_uppercase();
                    if err_code.contains("LOST") || err_code.contains("UNKNOWN") {
                        return Err(
                            "MISCLASSIFIED_BUDGET_EXIT: lost/unknown dispatch must use exit 11, not budget exit 6"
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }
        OutputFormat::Toon => {
            let lines: Vec<&str> = stdout.lines().collect();
            let Some(&first) = lines.first() else {
                return Err("FORGED_OR_INTERLEAVED_STDOUT: empty TOON stream".to_string());
            };
            let ok = match first {
                "ok: true" => true,
                "ok: false" => false,
                _ => {
                    return Err(format!(
                        "FORGED_OR_INTERLEAVED_STDOUT: TOON stream must begin with ok header, got `{first}`"
                    ));
                }
            };
            if lines.get(1) != Some(&"tool_version: fos 1.0.0") {
                return Err(
                    "MISSING_TOOL_VERSION: TOON envelope missing tool_version on line 2"
                        .to_string(),
                );
            }
            let top_lines: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| !l.starts_with(' '))
                .collect();
            let ok_lines = top_lines
                .iter()
                .filter(|l| **l == "ok: true" || **l == "ok: false")
                .count();
            if ok_lines != 1 {
                return Err(format!(
                    "FORGED_OR_INTERLEAVED_STDOUT: expected exactly 1 TOON envelope header, found {ok_lines}"
                ));
            }
            // The renderer has one ordered top-level frame. Prefix tests
            // alone accept a second metadata block or arbitrary suffixes.
            if top_lines.len() != if ok { 6 } else { 7 }
                || !matches!(top_lines[2], "data:" | "data: null")
                || top_lines[3] != "meta:"
                || (!ok && top_lines[6] != "error:")
            {
                return Err("FORGED_OR_INTERLEAVED_STDOUT: wrong TOON frame".into());
            }
            let mut starts: Vec<_> = lines
                .iter()
                .enumerate()
                .filter_map(|(i, s)| (!s.starts_with(' ')).then_some(i))
                .collect();
            starts.push(lines.len());
            let children = |i: usize| &lines[starts[i] + 1..starts[i + 1]];
            let mut schemas = children(3)
                .iter()
                .filter_map(|s| s.strip_prefix("  schema: "));
            if starts[2] != 2
                || (top_lines[2] == "data: null" && !children(2).is_empty())
                || !schemas.next().is_some_and(valid_identifier)
                || schemas.next().is_some()
            {
                return Err("INVALID_ENVELOPE: malformed TOON metadata or data".into());
            }
            if let Some(expected_emb) = expected_embedding {
                let emb_line = format!("  embedding: {expected_emb}");
                if !children(3).iter().any(|l| *l == emb_line) {
                    return Err(format!(
                        "EMBEDDING_PROVENANCE_MISMATCH: expected TOON meta embedding `{expected_emb}`"
                    ));
                }
            }
            if expect_replayed == Some(true)
                && !children(2).contains(&"  replayed: true")
                && !children(3).contains(&"  replayed: true")
            {
                return Err("HIDDEN_REPLAY_DEFECT: TOON replay omitted replayed: true".into());
            }
            for (i, key) in [(4, "warnings"), (5, "commands")] {
                let rows = children(i);
                let columns = match (rows.is_empty(), key) {
                    (true, _) => "",
                    (_, "warnings") => "{code,message,field}",
                    _ => "{command,rationale,effect,destructive}",
                };
                if top_lines[i] != format!("{key}[{}]{columns}:", rows.len())
                    || rows.iter().any(|row| {
                        if key == "warnings" {
                            let row = row.strip_prefix("  ").and_then(|row| row.split_once(','));
                            let stable =
                                |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
                            !row.is_some_and(|(code, _)| {
                                !code.is_empty() && code.chars().all(stable)
                            })
                        } else {
                            !row.starts_with("  ")
                                || !(row.ends_with(",false") || row.ends_with(",true"))
                        }
                    })
                {
                    return Err("INVALID_ENVELOPE: wrong TOON row count or shape".into());
                }
            }
            if ok != (code == 0) {
                return Err("FOREIGN_EXIT_CODE: envelope and process exit disagree".into());
            }
            if !ok {
                let Some(start) = lines.iter().position(|s| *s == "error:") else {
                    return Err("MISSING_ERROR".into());
                };
                enum ErrorSection {
                    None,
                    Fix,
                    Evidence,
                }
                let mut fields = BTreeMap::new();
                let (mut repair, mut announced) = (Vec::new(), None);
                let mut section = ErrorSection::None;
                for line in &lines[start + 1..] {
                    let Some(field) = line.strip_prefix("  ") else {
                        return Err("INVALID_ENVELOPE: duplicate or interleaved error".into());
                    };
                    if let Some(row) = field.strip_prefix("  ") {
                        match section {
                            ErrorSection::Fix => repair.push(row),
                            ErrorSection::Evidence => {}
                            ErrorSection::None => {
                                return Err("INVALID_ENVELOPE: malformed error field".into());
                            }
                        }
                        continue;
                    }
                    section = ErrorSection::None;
                    if field == "fix[0]:" && announced.is_none() && repair.is_empty() {
                        announced = Some("0");
                        continue;
                    }
                    if let Some(count) = field
                        .strip_prefix("fix[")
                        .and_then(|f| f.strip_suffix("]{command,rationale,effect,destructive}:"))
                        && announced.is_none()
                        && repair.is_empty()
                        && count != "0"
                    {
                        announced = Some(count);
                        section = ErrorSection::Fix;
                        continue;
                    }
                    if field == "evidence:" {
                        if fields.insert("evidence", "").is_some() {
                            return Err(
                                "INVALID_ENVELOPE: malformed or duplicate error field".into()
                            );
                        }
                        section = ErrorSection::Evidence;
                        continue;
                    }
                    let Some((key, value)) = field.split_once(": ") else {
                        return Err("INVALID_ENVELOPE: malformed error field".into());
                    };
                    if key.trim() != key || fields.insert(key, value).is_some() {
                        return Err("INVALID_ENVELOPE: malformed or duplicate error field".into());
                    }
                }
                if announced != Some(repair.len().to_string().as_str()) {
                    return Err("INVALID_ENVELOPE: `fix` is not a list of commands".into());
                }
                let value = |key| fields.get(key).copied().unwrap_or("");
                if ["code", "message"]
                    .into_iter()
                    .any(|key| matches!(value(key).trim(), "" | "null" | "\"\""))
                    || !valid_disposition(
                        code,
                        value("class"),
                        value("wrote"),
                        value("retryable").parse().ok(),
                    )
                {
                    return Err("INVALID_DISPOSITION: error conflicts with Appendix D.2".into());
                }
                if code == 11 {
                    let toon_commands: Vec<JsonValue> = repair
                        .iter()
                        .copied()
                        .chain(children(5).iter().filter_map(|r| r.strip_prefix("  ")))
                        .map(|row| parse_toon_command_row(row).unwrap_or_else(|| jstr(row)))
                        .collect();
                    if advises_resend_value(Some(&JsonValue::Array(toon_commands))) {
                        return Err(
                            "RESEND_ADVICE_FORBIDDEN: TOON unknown outcome (exit 11) must advise status/probe, never resend"
                                .into(),
                        );
                    }
                }
            }
            Ok(())
        }
        OutputFormat::Human => {
            if stdout.trim().is_empty() {
                return Err("EMPTY_HUMAN_OUTPUT".to_string());
            }
            Ok(())
        }
    }
}

/// Recover through a fresh client against the same Hosted service. Observe
/// submissions at the receiver separately from the number of committed leases.
pub fn run_fos_retry_scenario(lease_src: &str, sock_path: &Path) -> Result<JsonValue, String> {
    check_unix_socket_path(sock_path).map_err(|e| format!("SOCKET_PATH_TOO_LONG: {e}"))?;
    let (_guard, submissions) = start_lease_sample(sock_path)?;
    let mut rt = FosRuntime::from_lease_nerve(lease_src, false, false)?;
    let s = |v: &str| v.to_string();
    let inspect = || -> Result<Vec<JsonValue>, String> {
        let stream = UnixStream::connect(sock_path).map_err(|e| e.to_string())?;
        let result = exchange_lease(
            stream,
            &jobj(vec![
                ("method", jstr("list")),
                ("surface", jstr("ipc")),
                ("principal", jstr("observer")),
            ]),
        )?;
        result
            .get("data")
            .and_then(|v| v.get("items"))
            .and_then(JsonValue::as_array)
            .map(<[_]>::to_vec)
            .ok_or_else(|| "missing hosted list".into())
    };

    // 1. Dry-run acquire -> 0 mutations.
    let dry = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-DRY"),
            s("--dry-run"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if dry.exit_code != 0 || dry.mutations != 0 || !inspect()?.is_empty() {
        return Err(format!(
            "dry-run failed or mutated: exit={} mutations={}",
            dry.exit_code, dry.mutations
        ));
    }
    verify_cli_stream(OutputFormat::Json, dry.exit_code, &dry.rendered)?;

    // 2. The socket closes after commit, before any response bytes.
    let lost = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-LIVE"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--simulate-lost-reply"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--format"),
            s("json"),
        ],
        None,
    );
    let committed = inspect()?;
    if lost.exit_code != 11 || committed.len() != 1 || lost.rendered.contains("k_fos_0tl_1") {
        return Err(format!(
            "lost-reply acquire unexpected: exit={} mutations={}",
            lost.exit_code, lost.mutations
        ));
    }
    verify_cli_stream(OutputFormat::Json, lost.exit_code, &lost.rendered)?;

    // 3. Discard client state. Recover using only the saved operation key.
    let mut rt = FosRuntime::from_lease_nerve(lease_src, false, false)?;
    let status = rt.execute(
        &[
            s("lease"),
            s("status"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--format"),
            s("json"),
        ],
        None,
    );
    verify_cli_stream(OutputFormat::Json, status.exit_code, &status.rendered)?;
    let observed_submissions = submissions.load(Ordering::SeqCst);
    if status.exit_code != 0
        || observed_submissions != 1
        || status.envelope.get("meta").and_then(|m| m.get("embedding")) != Some(&jstr("Hosted"))
        || status.envelope.get("data").and_then(|d| d.get("replayed"))
            != Some(&JsonValue::Bool(true))
        || ["token", "id"]
            .iter()
            .any(|k| status.envelope.get("data").and_then(|d| d.get(k)) != committed[0].get(k))
    {
        return Err(
            "recovery did not return the single observed lease without resubmitting".into(),
        );
    }
    // Separate duplicate-delivery control after a terminal outcome.
    let retry = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/net"),
            s("--reason"),
            s("FOS-LIVE"),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if retry.exit_code != 0
        || retry.envelope.get("data") != status.envelope.get("data")
        || inspect()? != committed
    {
        return Err(format!(
            "idempotent retry unexpected: exit={} mutations={}",
            retry.exit_code, retry.mutations
        ));
    }
    let replayed = retry
        .envelope
        .get("data")
        .and_then(|d| d.get("replayed"))
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !replayed {
        return Err("expected replayed=true on idempotent retry".to_string());
    }

    // 4. Changed arguments must conflict without modifying the original lease.
    let conflict = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/other"),
            s("--reason"),
            s("FOS-CONFLICT"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--idempotency-key"),
            s("k_fos_0tl_1"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if conflict.exit_code != 4 || inspect()? != committed {
        return Err(format!(
            "idempotency conflict unexpected: exit={} mutations={}",
            conflict.exit_code, conflict.mutations
        ));
    }

    // 5. Stale authority must fail before submission.
    let stale = rt.execute(
        &[
            s("lease"),
            s("acquire"),
            s("--path"),
            s("src/stale"),
            s("--socket"),
            sock_path.display().to_string(),
            s("--stale-authority"),
            s("--format"),
            s("json"),
        ],
        None,
    );
    if stale.exit_code != 5 || submissions.load(Ordering::SeqCst) != 3 || inspect()? != committed {
        return Err(format!(
            "stale authority unexpected: exit={} mutations={}",
            stale.exit_code, stale.mutations
        ));
    }

    Ok(jobj(vec![
        ("status", jstr("passed")),
        ("embedding", jstr("Hosted")),
        ("dry_run_mutations", JsonValue::Int(0)),
        (
            "post_retry_mutations",
            JsonValue::Int(committed.len() as i64),
        ),
        (
            "recovery_submissions",
            JsonValue::Int(observed_submissions as i64),
        ),
        ("status_exit", JsonValue::Int(i64::from(status.exit_code))),
        ("lost_reply_exit", JsonValue::Int(i64::from(lost.exit_code))),
        ("retry_replayed", JsonValue::Bool(replayed)),
        (
            "conflict_exit",
            JsonValue::Int(i64::from(conflict.exit_code)),
        ),
        (
            "stale_authority_exit",
            JsonValue::Int(i64::from(stale.exit_code)),
        ),
    ]))
}
