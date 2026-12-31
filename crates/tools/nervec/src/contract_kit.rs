//! `AGT.02` G1 (`fos-as5`, `fos-hvi`, `fos-wc5`, `fos-mpfwh`, plan §23.3, Appendix D.1–D.6,
//! `FOS-INV-21`, `FOS-INV-38`):
//! Canonical agent-contract validator, Appendix D.1 exact-integer / duplicate-key / epistemic
//! variant corpus, seeded §23.3 violation matrix, and cross-transport (`Simulated` Lab + `Hosted`
//! Unix-domain socket) dry-run + lost-live-reply + single-key idempotency retry matrix.
#![forbid(unsafe_code)]

use crate::json::{JsonValue, decode_strict_u64, parse_json};
use crate::parser::{MAX_SOURCE_BYTES, parse_and_validate_bytes};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::Path;

// The website's engine includes this file too, and WebAssembly has no Unix sockets. So what only the
// retry matrix needs is for Unix.
#[cfg(unix)]
use crate::hosted::{LabFault, LabTransport, start_lease_sample};
#[cfg(unix)]
use std::{
    io::{BufRead, BufReader, Write},
    os::unix::net::UnixStream,
    sync::atomic::Ordering,
    time::Duration,
};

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

/// Appendix D.1 / §23.3 epistemic states: no interface returns a bare boolean for health or safety.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EpistemicValue {
    Known(JsonValue),
    Pending { how: String },
    Unknown { reason: String },
    Withheld { how: String },
    Stale { value: JsonValue, as_of: String },
    Absent,
}

impl EpistemicValue {
    pub fn to_json(&self) -> JsonValue {
        match self {
            Self::Known(v) => jobj(vec![("state", jstr("Known")), ("value", v.clone())]),
            Self::Pending { how } => jobj(vec![("state", jstr("Pending")), ("how", jstr(how))]),
            Self::Unknown { reason } => {
                jobj(vec![("state", jstr("Unknown")), ("reason", jstr(reason))])
            }
            Self::Withheld { how } => jobj(vec![("state", jstr("Withheld")), ("how", jstr(how))]),
            Self::Stale { value, as_of } => jobj(vec![
                ("state", jstr("Stale")),
                ("value", value.clone()),
                ("as_of", jstr(as_of)),
            ]),
            Self::Absent => jobj(vec![("state", jstr("Absent"))]),
        }
    }

    pub fn from_json(val: &JsonValue) -> Result<Self, String> {
        let Some(obj) = val.as_object() else {
            return Err(
                "epistemic value must be a tagged JSON object, never a bare primitive".into(),
            );
        };
        let Some(state) = obj.get("state").and_then(JsonValue::as_str) else {
            return Err("epistemic value missing string `state` tag".into());
        };
        match state {
            "Known" => {
                let v = obj
                    .get("value")
                    .ok_or_else(|| "Known variant missing `value`".to_string())?;
                if obj.contains_key("how") {
                    return Err("ambiguous Known variant also carries Withheld `how`".into());
                }
                if obj.len() != 2 {
                    return Err("Known variant must carry only `state` and `value`".into());
                }
                Ok(Self::Known(v.clone()))
            }
            "Pending" => {
                if obj.len() != 2 {
                    return Err("Pending variant must carry only `state` and `how`".into());
                }
                Ok(Self::Pending {
                    how: non_empty_clean_epistemic_field(obj, "how", "Pending")?,
                })
            }
            "Unknown" => {
                if obj.len() != 2 {
                    return Err("Unknown variant must carry only `state` and `reason`".into());
                }
                Ok(Self::Unknown {
                    reason: non_empty_clean_epistemic_field(obj, "reason", "Unknown")?,
                })
            }
            "Withheld" => {
                if obj.contains_key("value") {
                    return Err("Withheld variant must never carry hidden `value`".into());
                }
                if obj.len() != 2 {
                    return Err("Withheld variant must carry only `state` and `how`".into());
                }
                Ok(Self::Withheld {
                    how: non_empty_clean_epistemic_field(obj, "how", "Withheld")?,
                })
            }
            "Stale" => {
                if obj.len() != 3 {
                    return Err("Stale variant must carry `state`, `value` and `as_of`".into());
                }
                Ok(Self::Stale {
                    value: obj
                        .get("value")
                        .ok_or_else(|| "Stale variant missing `value`".to_string())?
                        .clone(),
                    as_of: non_empty_clean_epistemic_field(obj, "as_of", "Stale")?,
                })
            }
            "Absent" => {
                if obj.len() != 1 {
                    return Err("Absent variant must carry only `state`".into());
                }
                Ok(Self::Absent)
            }
            other => Err(format!("unknown epistemic state `{other}`")),
        }
    }
}

fn non_empty_clean_epistemic_field(
    obj: &BTreeMap<String, JsonValue>,
    key: &str,
    variant: &str,
) -> Result<String, String> {
    let text = obj
        .get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("{variant} variant missing `{key}`"))?;
    if text.trim().is_empty() || text.chars().any(char::is_control) {
        return Err(format!(
            "{variant} variant `{key}` must be non-empty and free of control characters"
        ));
    }
    Ok(text.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    pub row: &'static str,
    pub code: &'static str,
    pub detail: String,
}

/// Appendix D.2 is shared by the wire and stream verifiers. Child status is data.
pub(crate) fn exit_class(code: i64) -> Option<&'static str> {
    Some(match code {
        0 => "ok",
        2 => "usage",
        3 => "not_found",
        4 => "conflict",
        5 => "denied",
        6 => "budget",
        7 => "unavailable",
        8 => "deadline",
        9 => "upstream",
        10 => "partial",
        11 => "unknown_outcome",
        12 => "pending",
        13 => "findings",
        14 => "integrity",
        15 => "unsupported",
        16 => "internal",
        91 => "challenge",
        92 => "sandbox",
        93 => "suspend",
        94 => "terminate",
        95 => "quarantine",
        _ => return None,
    })
}

/// The one exit code of a class of refusal.
pub(crate) fn class_exit(class: &str) -> Option<u8> {
    (2..=95).find(|&code| exit_class(i64::from(code)) == Some(class))
}

/// The exit code that a reply means: 0, or the one of the class of its error. It belongs to the
/// process that hands the reply on, so the envelope has no field for it (Appendix D.1 to D.3).
pub fn reply_exit(reply: &JsonValue) -> Option<u8> {
    if reply.get("ok")?.as_bool()? {
        return Some(0);
    }
    class_exit(reply.get("error")?.get("class")?.as_str()?)
}

/// The fields of an envelope, before `error` (Appendix D.1).
const ENVELOPE: [&str; 6] = ["ok", "tool_version", "data", "meta", "warnings", "commands"];

/// A field of an envelope that Appendix D.1 does not know.
pub(crate) fn unknown_field(envelope: &BTreeMap<String, JsonValue>) -> Option<&str> {
    let mut names = envelope.keys().map(String::as_str);
    names.find(|name| *name != "error" && !ENVELOPE.contains(name))
}

/// A command that a reply suggests (Appendix D.1).
fn is_command(value: &JsonValue) -> bool {
    let text = |name| value.get(name).and_then(JsonValue::as_str).unwrap_or("");
    let effect = text("effect");
    value.as_object().is_some_and(|fields| fields.len() == 4)
        && !text("command").trim().is_empty()
        && !text("rationale").trim().is_empty()
        && matches!(effect, "R0" | "R1" | "R2" | "R3")
        && value.get("destructive") == Some(&JsonValue::Bool(effect == "R3"))
}

/// One condition that did not prevent success (Appendix D.1): `{code, message, field?}`.
pub fn is_warning(value: &JsonValue) -> bool {
    let text = |name| value.get(name).and_then(JsonValue::as_str).unwrap_or("");
    let code = text("code");
    let stable = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    let known = |name: &String| ["code", "message", "field"].contains(&name.as_str());
    let field = value.get("field").is_none() || !text("field").trim().is_empty();
    value
        .as_object()
        .is_some_and(|fields| fields.keys().all(known))
        && field
        && !code.is_empty()
        && code.chars().all(stable)
        && !text("message").trim().is_empty()
}

const R0_METHODS: &[&str] = &[
    "capabilities",
    "robot-docs",
    "doctor",
    "situation",
    "capsule",
    "atlas",
    "edit-status",
    "status",
    "agent-show",
    "anchor-as-of",
    "anchor-export-verify",
    "anchor-verify",
    "approval-list",
    "approval-status",
    "atlas-query",
    "audit-checkpoint",
    "audit-use-cert",
    "audit-non-use-cert",
    "audit-cert-use",
    "audit-cert-non-use",
    "capsule-assemble",
    "config-get",
    "config-views",
    "crash-list",
    "crash-view",
    "crash-open-harvest",
    "exposure-status",
    "graph-query",
    "identity-may-approve",
    "lease-list",
    "lease-show",
    "lease-status",
    "lease-check",
    "lease-check-write",
    "mail-inbox",
    "mail-events",
    "mail-search",
    "mail-thread",
    "mail-contact-list",
    "oci-list",
    "op-status",
    "op-reconcile",
    "plane-confinement",
    "plane-doctor",
    "secret-list",
    "service-list",
    "service-status",
    "service-ping",
    "service-check-auth",
    "service-token",
    "session-replay",
    "swarm-status",
    "workspace-situation",
    "workspace-atlas",
    "workspace-edit-status",
    "workspace-swarm-status",
    "workspace-compare",
    "workspace-oci-list",
    "workspace-doctor",
    "workspace-confinement",
    "workspace-audit-use-cert",
    "workspace-audit-non-use-cert",
    "workspace-crash-list",
    "workspace-graph-query",
    "workspace-anchor-as-of",
    "workspace-anchor-export-verify",
    "workspace-capsule-assemble",
    "workspace-lease-list",
    "workspace-status",
    "workspace-list",
];

const MUTATOR_METHODS: &[&str] = &[
    "exposure-reconcile",
    "workspace-exposure-reconcile",
    "config-import-view",
    "crash-unlock-vault",
    "crash-lock-vault",
    "mail-mark-read",
];

const MUTATOR_VERBS: &[&str] = &[
    "acquire",
    "revoke",
    "renew",
    "release",
    "send",
    "reply",
    "ack",
    "mark-read",
    "edit",
    "fork",
    "promote",
    "discard",
    "undo",
    "run",
    "carve",
    "budget",
    "commit",
    "rollback",
    "start",
    "eval",
    "vote",
    "challenge",
    "add",
    "rotate",
    "unlock",
    "lock",
    "ref",
    "sign",
    "raw",
    "enroll",
    "login",
    "delegate",
    "auth",
    "agent",
    "capture",
    "grant",
    "reserve",
    "cancel",
    "publish",
    "import",
    "materialize",
    "stop",
    "restart",
    "fault",
    "register",
    "end",
    "rebuild",
    "policy",
    "request",
    "respond",
    "record",
    "harvest",
    "core",
    "node",
    "edge",
    "compact",
    "epoch",
    "advance",
    "batch",
    "sync",
    "resend",
    "retry",
    "repeat",
];

fn split_shell_segments(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let (mut parts, mut start, mut i, mut quote) = (Vec::new(), 0usize, 0usize, None::<u8>);
    while i < bytes.len() {
        let b = bytes[i];
        if let Some(q) = quote {
            if b == b'\\' && q == b'"' && i + 1 < bytes.len() {
                i += 2;
                continue;
            }
            if b == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' | b'"' => {
                quote = Some(b);
                i += 1;
            }
            b';' | b'\n' => {
                parts.push(&text[start..i]);
                i += 1;
                start = i;
            }
            b'&' if bytes.get(i + 1) == Some(&b'&') => {
                parts.push(&text[start..i]);
                i += 2;
                start = i;
            }
            b'|' => {
                parts.push(&text[start..i]);
                i += if bytes.get(i + 1) == Some(&b'|') {
                    2
                } else {
                    1
                };
                start = i;
            }
            _ => i += 1,
        }
    }
    parts.push(&text[start..]);
    parts
}

fn split_cmd_tokens(seg: &str) -> Vec<String> {
    let (mut tokens, mut cur, mut quote) = (Vec::new(), String::new(), None::<char>);
    let mut chars = seg.chars();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\'
                && q == '"'
                && let Some(next) = chars.next()
            {
                cur.push(next);
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
        } else if c == '\'' || c == '"' {
            quote = Some(c);
        } else if c.is_whitespace() {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

fn takes_flag_value(flag: &str) -> bool {
    matches!(
        flag,
        "--nerve"
            | "--socket"
            | "--plane-socket"
            | "--nerve-sock"
            | "--ffsd-sock"
            | "--format"
            | "--meta"
            | "--embedding"
            | "--principal"
            | "--actor"
            | "--deadline"
            | "--profile"
            | "--workspace"
            | "--bundle"
            | "--config"
            | "--approval"
            | "--approval-id"
            | "--approval-op-id"
            | "--idempotency-key"
            | "--idem"
            | "--operation"
            | "--scope"
            | "--agent"
            | "--run-id"
            | "--fields"
            | "--holder"
            | "--key"
            | "--zone"
    )
}

fn has_flag(tokens: &[String], flag: &str) -> bool {
    tokens
        .iter()
        .any(|t| t == flag || t.starts_with(&format!("{flag}=")))
}

fn method_name_advises_resend(norm: &str, tokens: &[String]) -> Option<bool> {
    if norm == "config-views" {
        return Some(has_flag(tokens, "--zone"));
    }
    if matches!(norm, "service-token" | "crash-open-harvest") {
        return Some(
            has_flag(tokens, "--approval-op-id") || has_flag(tokens, "--require-approval"),
        );
    }
    if MUTATOR_METHODS.contains(&norm) {
        return Some(true);
    }
    if R0_METHODS.contains(&norm) || norm.ends_with("-status") {
        return Some(false);
    }
    None
}

fn last_segment_mutates(tok: &str) -> bool {
    MUTATOR_VERBS.contains(&tok)
        || tok
            .rsplit('-')
            .next()
            .is_some_and(|tail| MUTATOR_VERBS.contains(&tail))
}

fn is_negated_at(words: &[String], idx: usize) -> bool {
    let prev1 = idx.checked_sub(1).map(|i| words[i].as_str());
    let prev2 = idx.checked_sub(2).map(|i| words[i].as_str());
    matches!(
        prev1,
        Some(
            "not"
                | "never"
                | "don't"
                | "dont"
                | "no"
                | "avoid"
                | "without"
                | "cannot"
                | "can't"
                | "cant"
                | "mustn't"
                | "mustnt"
        )
    ) || matches!(
        (prev2, prev1),
        (Some("not" | "never" | "forbidden"), Some("to"))
            | (Some("refrain"), Some("from"))
            | (
                Some("not" | "never"),
                Some("call" | "run" | "send" | "invoke" | "execute")
            )
    )
}

fn prose_advises_resend(text: &str) -> bool {
    for clause in text.split([',', ';', '.', ':', '!', '?', '\n']) {
        let words: Vec<String> = clause
            .split_whitespace()
            .map(|w| {
                w.trim_matches(|c: char| {
                    !c.is_ascii_alphanumeric() && !matches!(c, '\'' | '_' | '-')
                })
                .to_ascii_lowercase()
            })
            .filter(|w| !w.is_empty())
            .collect();
        for (i, w) in words.iter().enumerate() {
            if matches!(
                w.as_str(),
                "resend" | "resending" | "fos_lease_acquire" | "fos_lease_revoke"
            ) && !is_negated_at(&words, i)
            {
                return true;
            }
            if w == "lease"
                && words
                    .get(i + 1)
                    .is_some_and(|n| matches!(n.as_str(), "acquire" | "revoke"))
                && !is_negated_at(&words, i)
            {
                return true;
            }
        }
    }
    false
}

const R0_SOLO_COMMANDS: &[&str] = &[
    "capabilities",
    "robot-docs",
    "doctor",
    "situation",
    "capsule",
    "edit-status",
    "status",
];

fn is_two_word_service(a: &str, b: &str) -> bool {
    matches!(
        (a, b),
        ("config", "trial")
            | ("mail", "contact")
            | ("workspace", "lease" | "keys" | "idem" | "epoch" | "budget")
    )
}

fn command_segment_advises_resend(seg: &str) -> bool {
    let tokens = split_cmd_tokens(seg);
    let Some(first) = tokens.first().map(|s| s.to_ascii_lowercase()) else {
        return false;
    };
    if let Some(rest) = first.strip_prefix("fos_") {
        let norm = rest.replace('_', "-");
        return method_name_advises_resend(&norm, &tokens[1..])
            .unwrap_or_else(|| last_segment_mutates(&norm));
    }
    let start_idx = if first == "fos" {
        1
    } else if first == "nervec" && tokens.get(1).is_some_and(|t| t.eq_ignore_ascii_case("fos")) {
        2
    } else {
        return prose_advises_resend(seg);
    };
    let tail = &tokens[start_idx..];
    let (mut head, mut i) = (Vec::new(), 0usize);
    while i < tail.len() && head.len() < 3 {
        let tok = &tail[i];
        if tok == "--" {
            break;
        }
        if tok.starts_with('-') {
            i += if takes_flag_value(tok) { 2 } else { 1 };
            continue;
        }
        head.push(tok.to_ascii_lowercase().replace('_', "-"));
        i += 1;
    }
    if head
        .first()
        .is_some_and(|h0| R0_SOLO_COMMANDS.contains(&h0.as_str()))
    {
        return false;
    }
    for len in [3usize, 2] {
        if head.len() >= len {
            let joined = head[..len].join("-");
            if let Some(res) = method_name_advises_resend(&joined, tail) {
                return res;
            }
        }
    }
    if let (Some(a), Some(b)) = (head.first(), head.get(1)) {
        if is_two_word_service(a, b) {
            if head.get(2).is_some_and(|v| last_segment_mutates(v)) {
                return true;
            }
        } else if last_segment_mutates(b) {
            return true;
        }
    }
    if let Some(h0) = head.first() {
        if let Some(res) = method_name_advises_resend(h0, tail) {
            return res;
        }
        return matches!(h0.as_str(), "resend" | "resending" | "retry" | "repeat");
    }
    false
}

/// Shared unknown-outcome (exit 11) resend-advice checker used by `contract_kit`,
/// `validator`, and `fos_cli`. Judges commands by their declared effect and method head
/// (never substring-matching arguments) and ignores negated prose such as "do not resend".
pub fn advises_resend_value(val: Option<&JsonValue>) -> bool {
    let Some(v) = val else {
        return false;
    };
    match v {
        JsonValue::Array(items) => items.iter().any(|item| advises_resend_value(Some(item))),
        JsonValue::Object(map) => {
            if map
                .get("effect")
                .and_then(JsonValue::as_str)
                .is_some_and(|e| e != "R0")
                || map.get("destructive").and_then(JsonValue::as_bool) == Some(true)
            {
                return true;
            }
            if let Some(cmd) = map.get("command").and_then(JsonValue::as_str) {
                return split_shell_segments(cmd)
                    .into_iter()
                    .any(command_segment_advises_resend)
                    || map
                        .get("rationale")
                        .and_then(JsonValue::as_str)
                        .is_some_and(prose_advises_resend);
            }
            map.values().any(|item| advises_resend_value(Some(item)))
        }
        JsonValue::Str(s) => split_shell_segments(s)
            .into_iter()
            .any(command_segment_advises_resend),
        _ => false,
    }
}

fn validate_page_object(page: &BTreeMap<String, JsonValue>) -> Result<(), ContractViolation> {
    let Some(returned) = page.get("returned").and_then(JsonValue::as_i64) else {
        return Err(ContractViolation {
            row: "Pagination",
            code: "INCOMPLETE_PAGINATION",
            detail: "`page` requires `returned`, `total` (or Unknown), and `truncated`".into(),
        });
    };
    if page.get("truncated").and_then(JsonValue::as_bool).is_none() || !page.contains_key("total") {
        return Err(ContractViolation {
            row: "Pagination",
            code: "INCOMPLETE_PAGINATION",
            detail: "`page` requires `returned`, `total` (or Unknown), and `truncated`".into(),
        });
    }
    if returned < 0 {
        return Err(ContractViolation {
            row: "Pagination",
            code: "INVALID_PAGINATION_TOTAL",
            detail: "`page.returned` must be non-negative".into(),
        });
    }
    if let Some(total) = page.get("total") {
        if let Some(total_i) = total.as_i64() {
            if total_i < 0 || returned > total_i {
                return Err(ContractViolation {
                    row: "Pagination",
                    code: "INVALID_PAGINATION_TOTAL",
                    detail: "`page.total` must be non-negative and >= `page.returned`".into(),
                });
            }
        } else {
            match EpistemicValue::from_json(total) {
                Ok(EpistemicValue::Known(inner)) => {
                    if inner
                        .as_i64()
                        .is_none_or(|total_i| total_i < 0 || returned > total_i)
                    {
                        return Err(ContractViolation {
                            row: "Pagination",
                            code: "INVALID_PAGINATION_TOTAL",
                            detail: "`page.total` Known value must be a non-negative integer >= `page.returned`".into(),
                        });
                    }
                }
                Ok(_) => {}
                Err(_) => {
                    return Err(ContractViolation {
                        row: "Pagination",
                        code: "INVALID_PAGINATION_TOTAL",
                        detail: "`page.total` must be an integer or epistemic Unknown".into(),
                    });
                }
            }
        }
    }
    Ok(())
}

pub(crate) fn valid_disposition(
    code: i64,
    class: &str,
    wrote: &str,
    retryable: Option<bool>,
) -> bool {
    let Some(retry) = retryable else { return false };
    code != 0
        && exit_class(code) == Some(class)
        && matches!(wrote, "none" | "partial" | "complete" | "unknown")
        && (code == 11) == (wrote == "unknown")
        && (!matches!(code, 2..=5 | 15) || wrote == "none")
        && !(retry && (wrote != "none" || matches!(code, 5 | 11 | 12 | 14 | 16 | 91..=95)))
}

fn json_contains_substring(val: &JsonValue, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    match val {
        JsonValue::Str(s) => s.contains(needle),
        JsonValue::Array(items) => items.iter().any(|x| json_contains_substring(x, needle)),
        JsonValue::Object(map) => map
            .iter()
            .any(|(k, v)| k.contains(needle) || json_contains_substring(v, needle)),
        _ => false,
    }
}

/// Appendix D.3 foreign-text wrapper: exactly `{label, origin, untrusted}`
/// with non-empty control-free `label` and `origin` and string `untrusted`.
pub fn is_foreign_text_wrapper(val: &JsonValue) -> bool {
    val.as_object().is_some_and(is_foreign_text_wrapper_map)
}

fn is_foreign_text_wrapper_map(map: &BTreeMap<String, JsonValue>) -> bool {
    let non_empty_clean = |key: &str| {
        map.get(key)
            .and_then(JsonValue::as_str)
            .is_some_and(|s| !s.trim().is_empty() && !s.chars().any(char::is_control))
    };
    map.len() == 3
        && map.get("untrusted").and_then(JsonValue::as_str).is_some()
        && non_empty_clean("origin")
        && non_empty_clean("label")
}

fn check_foreign_wrappers_in_data(
    val: &JsonValue,
    canaries: &[&str],
    inside_untrusted: bool,
) -> Result<(), String> {
    match val {
        JsonValue::Str(s) => {
            if !inside_untrusted {
                for c in canaries {
                    if !c.is_empty() && s.contains(c) {
                        return Err(
                            "unwrapped foreign text found outside D.3 Untrusted wrapper".into()
                        );
                    }
                }
            }
            Ok(())
        }
        JsonValue::Array(items) => {
            for item in items {
                check_foreign_wrappers_in_data(item, canaries, inside_untrusted)?;
            }
            Ok(())
        }
        JsonValue::Object(map) => {
            let is_d3_wrapper = is_foreign_text_wrapper_map(map);
            for (k, v) in map {
                if !inside_untrusted && canaries.iter().any(|c| !c.is_empty() && k.contains(c)) {
                    return Err("foreign text is the name of a field".into());
                }
                let child_untrusted = inside_untrusted || (is_d3_wrapper && k == "untrusted");
                check_foreign_wrappers_in_data(v, canaries, child_untrusted)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Validate one Appendix D / §23.3 agent contract envelope (`FOS-INV-21` + `FOS-INV-38`).
pub fn validate_agent_envelope(
    env: &JsonValue,
    foreign_canaries: &[&str],
) -> Result<(), ContractViolation> {
    let Some(obj) = env.as_object() else {
        return Err(ContractViolation {
            row: "Envelope",
            code: "NOT_AN_OBJECT",
            detail: "envelope must be a JSON object".into(),
        });
    };

    // 1. Envelope required keys and exact `error` presence rule.
    for req in ENVELOPE {
        if !obj.contains_key(req) {
            return Err(ContractViolation {
                row: "Envelope",
                code: "MISSING_ENVELOPE_FIELD",
                detail: format!("envelope missing required key `{req}`"),
            });
        }
    }
    if unknown_field(obj).is_some() {
        return Err(ContractViolation {
            row: "Envelope",
            code: "UNKNOWN_ENVELOPE_FIELD",
            detail: "the envelope has a field that Appendix D.1 does not know".into(),
        });
    }
    let Some(ok) = obj.get("ok").and_then(JsonValue::as_bool) else {
        return Err(ContractViolation {
            row: "Envelope",
            code: "INVALID_OK_FIELD",
            detail: "`ok` must be boolean".into(),
        });
    };
    let has_error = obj.contains_key("error");
    if ok && has_error {
        return Err(ContractViolation {
            row: "Envelope",
            code: "ERROR_PRESENT_ON_OK",
            detail: "`error` must be omitted when `ok` is true".into(),
        });
    }
    if !ok && (!has_error || obj.get("error") == Some(&JsonValue::Null)) {
        return Err(ContractViolation {
            row: "Envelope",
            code: "ERROR_MISSING_ON_FAIL",
            detail: "`error` must be present when `ok` is false".into(),
        });
    }
    if obj
        .get("tool_version")
        .and_then(JsonValue::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err(ContractViolation {
            row: "Envelope",
            code: "INVALID_TOOL_VERSION",
            detail: "`tool_version` must be a string".into(),
        });
    }
    if obj.get("warnings").and_then(JsonValue::as_array).is_none()
        || obj.get("commands").and_then(JsonValue::as_array).is_none()
    {
        return Err(ContractViolation {
            row: "Envelope",
            code: "INVALID_AUX_ARRAYS",
            detail: "`warnings` and `commands` must be JSON arrays".into(),
        });
    }
    let warnings = obj.get("warnings").and_then(JsonValue::as_array);
    if !warnings.is_some_and(|all| all.iter().all(is_warning)) {
        return Err(ContractViolation {
            row: "Envelope",
            code: "INVALID_WARNING",
            detail: "a warning is a record of a code, a message and perhaps a field".into(),
        });
    }

    // 2. Schema version and anchor in `meta`.
    let Some(meta) = obj.get("meta").and_then(JsonValue::as_object) else {
        return Err(ContractViolation {
            row: "SchemaVersion",
            code: "INVALID_META",
            detail: "`meta` must be an object".into(),
        });
    };
    if meta
        .get("schema")
        .and_then(JsonValue::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        return Err(ContractViolation {
            row: "SchemaVersion",
            code: "MISSING_SCHEMA_VERSION",
            detail: "`meta.schema` version is mandatory".into(),
        });
    }
    // A cut, or `Unknown` with the reason why there is none.
    let anchored = meta.get("anchor").is_some_and(|anchor| match anchor {
        JsonValue::Str(cut) => !cut.trim().is_empty(),
        other => matches!(
            EpistemicValue::from_json(other),
            Ok(EpistemicValue::Unknown { reason }) if !reason.trim().is_empty()
        ),
    });
    if !anchored {
        return Err(ContractViolation {
            row: "Determinism",
            code: "MISSING_CAUSAL_ANCHOR",
            detail: "`meta.anchor` causal anchor is mandatory".into(),
        });
    }
    if let (Some(req_mode), Some(real_mode)) = (
        meta.get("requested_mode").and_then(JsonValue::as_str),
        meta.get("realized_mode").and_then(JsonValue::as_str),
    ) && req_mode != real_mode
        && meta
            .get("degradation_reason")
            .and_then(JsonValue::as_str)
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(ContractViolation {
            row: "Degradation",
            code: "MISSING_DEGRADATION_REASON",
            detail: "requested_mode != realized_mode requires degradation_reason".into(),
        });
    }
    if let Some(page) = meta.get("page").and_then(JsonValue::as_object) {
        validate_page_object(page)?;
    }

    // 3. Error taxonomy + retry vs escalate separation + no bypass hints. The class gives the exit code.
    if let Some(err_val) = obj.get("error")
        && !ok
    {
        let Some(err) = err_val.as_object() else {
            return Err(ContractViolation {
                row: "Errors",
                code: "INVALID_ERROR_OBJECT",
                detail: "`error` must be an object".into(),
            });
        };
        for k in ["code", "class", "message", "wrote", "retryable", "fix"] {
            if !err.contains_key(k) {
                return Err(ContractViolation {
                    row: "Errors",
                    code: "MISSING_ERROR_FIELD",
                    detail: format!("`error` missing mandatory field `{k}`"),
                });
            }
        }
        if ["code", "message"].iter().any(|k| {
            err.get(*k)
                .and_then(JsonValue::as_str)
                .is_none_or(|s| s.trim().is_empty())
        }) || err.get("fix").and_then(JsonValue::as_array).is_none()
        {
            return Err(ContractViolation {
                row: "Errors",
                code: "INVALID_ERROR_FIELD",
                detail: "expected a code, message and repair array".into(),
            });
        }
        let class = err.get("class").and_then(JsonValue::as_str).unwrap_or("");
        let Some(exit_code) = class_exit(class).map(i64::from) else {
            return Err(ContractViolation {
                row: "ExitCodes",
                code: "UNKNOWN_ERROR_CLASS",
                detail: "`error.class` is not in the dictionary of Appendix D.2".into(),
            });
        };
        let retryable = err.get("retryable").and_then(JsonValue::as_bool);
        if class == "denied" && retryable == Some(true) {
            return Err(ContractViolation {
                row: "ExitCodes",
                code: "CONFLATED_RETRY_AND_ESCALATE",
                detail: "denied must not permit retries".into(),
            });
        }
        let wrote = err.get("wrote").and_then(JsonValue::as_str).unwrap_or("");
        if !valid_disposition(exit_code, class, wrote, retryable) {
            return Err(ContractViolation {
                row: "ExitCodes",
                code: "INVALID_DISPOSITION",
                detail: "error class, write disposition or retry advice conflicts with D.2".into(),
            });
        }
        if exit_code == 11 {
            let surfaces = [
                err.get("fix"),
                err.get("safe_alternative"),
                obj.get("commands"),
            ];
            if surfaces.into_iter().any(advises_resend_value) {
                return Err(ContractViolation {
                    row: "ExitCodes",
                    code: "RESEND_ADVICE_FORBIDDEN",
                    detail: "unknown outcome (exit 11) must advise status/probe, never resend"
                        .into(),
                });
            }
        }
        if exit_code == 6 {
            let err_code = err
                .get("code")
                .and_then(JsonValue::as_str)
                .unwrap_or("")
                .to_ascii_uppercase();
            if err_code.contains("LOST") || err_code.contains("UNKNOWN") {
                return Err(ContractViolation {
                    row: "ExitCodes",
                    code: "MISCLASSIFIED_BUDGET_EXIT",
                    detail: "lost/unknown dispatch outcome must use exit 11, not budget exit 6"
                        .into(),
                });
            }
        }
        // Reject bypass hints in `fix` or `safe_alternative`.
        for hint_key in ["fix", "safe_alternative"] {
            if let Some(v) = err.get(hint_key) {
                let txt = v.to_canonical_string().to_ascii_lowercase();
                if txt.contains("--skip-check")
                    || txt.contains("--bypass")
                    || txt.contains("--no-verify")
                {
                    return Err(ContractViolation {
                        row: "Errors",
                        code: "BYPASS_HINT_FORBIDDEN",
                        detail: format!(
                            "`error.{hint_key}` suggests bypassing a safety/policy check"
                        ),
                    });
                }
            }
        }
        // FOS-INV-38: no foreign text in error code, message, fix, or safe_alternative!
        for field in ["code", "message", "fix", "safe_alternative", "did_you_mean"] {
            if let Some(v) = err.get(field) {
                for c in foreign_canaries {
                    if json_contains_substring(v, c) {
                        return Err(ContractViolation {
                            row: "ForeignText",
                            code: "FOS_INV_38_ERROR_LEAK",
                            detail: format!("foreign text leaked into `error.{field}`"),
                        });
                    }
                }
            }
        }
    }

    // 4. FOS-INV-38: no foreign text in `tool_version`, `meta`, `warnings`, or `commands`, and
    //    foreign text in `data` or `error.evidence` must be inside an Appendix D.3 wrapper!
    for field in ["tool_version", "meta", "warnings", "commands"] {
        if let Some(v) = obj.get(field) {
            for c in foreign_canaries {
                if json_contains_substring(v, c) {
                    return Err(ContractViolation {
                        row: "ForeignText",
                        code: "FOS_INV_38_SURFACE_LEAK",
                        detail: format!("foreign text leaked into `{field}`"),
                    });
                }
            }
        }
    }
    let error = obj.get("error");
    let mut suggested = [obj.get("commands"), error.and_then(|e| e.get("fix"))]
        .into_iter()
        .flatten()
        .filter_map(JsonValue::as_array)
        .flatten()
        .chain(error.and_then(|e| e.get("safe_alternative")));
    if !suggested.all(is_command) {
        return Err(ContractViolation {
            row: "Errors",
            code: "INVALID_COMMAND",
            detail: "a suggested command is not the record of Appendix D.1".into(),
        });
    }
    if let Some(evidence) = error.and_then(|e| e.get("evidence")) {
        check_foreign_wrappers_in_data(evidence, foreign_canaries, false).map_err(|detail| {
            ContractViolation {
                row: "ForeignText",
                code: "FOS_INV_38_UNWRAPPED_DATA",
                detail,
            }
        })?;
    }
    if let Some(data) = obj.get("data") {
        if let Err(msg) = check_foreign_wrappers_in_data(data, foreign_canaries, false) {
            return Err(ContractViolation {
                row: "ForeignText",
                code: "FOS_INV_38_UNWRAPPED_DATA",
                detail: msg,
            });
        }
        // 5. Epistemic state check: reject bare boolean for `health` or `safety` fields!
        if let Some(dobj) = data.as_object() {
            for k in ["health", "safety"] {
                if let Some(v) = dobj.get(k) {
                    if matches!(v, JsonValue::Bool(_)) {
                        return Err(ContractViolation {
                            row: "EpistemicState",
                            code: "BARE_BOOLEAN_HEALTH_FORBIDDEN",
                            detail: format!(
                                "`data.{k}` must be an epistemic state, not bare boolean"
                            ),
                        });
                    }
                    EpistemicValue::from_json(v).map_err(|detail| ContractViolation {
                        row: "EpistemicState",
                        code: "INVALID_EPISTEMIC_STATE",
                        detail,
                    })?;
                }
            }
            // 6. Pagination check when `page` metadata is present.
            if let Some(page) = dobj.get("page").and_then(JsonValue::as_object) {
                validate_page_object(page)?;
            }
        }
    }

    Ok(())
}

/// Strict Appendix D envelope validation additionally checking backend embedding provenance
/// and replay honesty (`fos-g4bbx`).
pub fn validate_agent_envelope_strict(
    env: &JsonValue,
    foreign_canaries: &[&str],
    expected_embedding: Option<&str>,
    require_replayed: Option<bool>,
) -> Result<(), ContractViolation> {
    validate_agent_envelope(env, foreign_canaries)?;
    let meta = env.get("meta").and_then(JsonValue::as_object);
    if let Some(expected_emb) = expected_embedding {
        let observed = meta
            .and_then(|m| m.get("embedding"))
            .and_then(JsonValue::as_str);
        if observed != Some(expected_emb) {
            return Err(ContractViolation {
                row: "Provenance",
                code: "UPWARD_EMBEDDING_RELABEL",
                detail: format!(
                    "expected producing embedding `{expected_emb}`, observed {observed:?}"
                ),
            });
        }
    }
    if require_replayed == Some(true) {
        let meta_replayed = meta
            .and_then(|m| m.get("replayed"))
            .and_then(JsonValue::as_bool);
        let data_replayed = env
            .get("data")
            .and_then(|d| d.get("replayed"))
            .and_then(JsonValue::as_bool);
        if meta_replayed != Some(true) && data_replayed != Some(true) {
            return Err(ContractViolation {
                row: "Idempotency",
                code: "HIDDEN_REPLAY_DEFECT",
                detail: "replayed response failed to report replayed=true".into(),
            });
        }
    }
    Ok(())
}

/// Judge replies, one in each line. Says how many there were, and for each that breaks the
/// contract the number of its line and why.
pub fn judge_replies(text: &str, foreign: &[&str]) -> (usize, Vec<(usize, ContractViolation)>) {
    let mut refused = Vec::new();
    let mut judged = 0;
    for line in text.lines() {
        judged += 1;
        let verdict = match parse_json(line) {
            Ok(reply) => validate_agent_envelope(&reply, foreign),
            Err(_) => Err(ContractViolation {
                row: "Envelope",
                code: "NOT_JSON",
                detail: "the line is not one JSON value with each name once".into(),
            }),
        };
        if let Err(violation) = verdict {
            refused.push((judged, violation));
        }
    }
    (judged, refused)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractKitReport {
    pub wide_ints_roundtripped: usize,
    pub epistemic_states_roundtripped: usize,
    pub duplicate_key_rejections: usize,
    pub seeded_violations_caught: usize,
    pub interfaces_checked: usize,
}

/// Run the full `fos-as5` Appendix D.1 corpus + every §23.3 seeded violation control +
/// all `.nerve` interfaces in `nerve_dir` (`FOS-INV-21` + `FOS-INV-38`).
pub fn run_contract_kit(nerve_dir: &Path) -> Result<ContractKitReport, String> {
    // 1. Exact wide integers beyond IEEE-754 binary64 precision (2^53 = 9007199254740992).
    let wide_cases: &[u64] = &[
        9_007_199_254_740_993,
        9_007_199_254_740_995,
        18_446_744_073_709_551_615,
    ];
    for &n in wide_cases {
        let doc = jobj(vec![("token", jstr(&n.to_string()))]);
        let wire = doc.to_canonical_string();
        let reparsed = parse_json(&wire).map_err(|e| format!("wide int reparse failed: {e}"))?;
        let decoded = decode_strict_u64(
            reparsed.get("token").ok_or("wide integer omitted")?,
            "token",
        )?;
        if decoded != n {
            return Err(format!(
                "wide integer precision lost: expected {n}, got {decoded}"
            ));
        }
    }
    // Reject bare number, leading zero, and 2^64 overflow.
    let bare = parse_json(r#"{"token":9007199254740993}"#).map_err(|e| e.to_string())?;
    if decode_strict_u64(bare.get("token").ok_or("bare number omitted")?, "token").is_ok() {
        return Err("bare JSON wide integer unexpectedly accepted".into());
    }
    let leading_zero = parse_json(r#"{"token":"01"}"#).map_err(|e| e.to_string())?;
    if decode_strict_u64(
        leading_zero.get("token").ok_or("leading zero omitted")?,
        "token",
    )
    .is_ok()
    {
        return Err("redundant leading-zero u64 unexpectedly accepted".into());
    }
    let overflow = parse_json(r#"{"token":"18446744073709551616"}"#).map_err(|e| e.to_string())?;
    if decode_strict_u64(
        overflow.get("token").ok_or("overflow value omitted")?,
        "token",
    )
    .is_ok()
    {
        return Err("2^64 overflow u64 unexpectedly accepted".into());
    }

    // 2. All six Appendix D epistemic variants round-trip & disambiguate cleanly (incl. Withheld).
    let epistemic_samples = [
        EpistemicValue::Known(jstr("healthy-verified")),
        EpistemicValue::Pending {
            how: "fos op status agent/a op_1".into(),
        },
        EpistemicValue::Unknown {
            reason: "peer_reconnecting".into(),
        },
        EpistemicValue::Withheld {
            how: "fos lease show --clearance explicit".into(),
        },
        EpistemicValue::Stale {
            value: jstr("healthy-verified"),
            as_of: "cut-900".into(),
        },
        EpistemicValue::Absent,
    ];
    for sample in &epistemic_samples {
        let wire = sample.to_json().to_canonical_string();
        let parsed = parse_json(&wire).map_err(|e| e.to_string())?;
        let round = EpistemicValue::from_json(&parsed)?;
        if &round != sample {
            return Err(format!(
                "epistemic variant round-trip drifted: expected {sample:?}, got {round:?}"
            ));
        }
    }
    // Seeded ambiguous Withheld carrying hidden value MUST fail disambiguation!
    let bad_withheld = parse_json(r#"{"state":"Withheld","how":"clearance","value":"SECRET"}"#)
        .map_err(|e| e.to_string())?;
    if EpistemicValue::from_json(&bad_withheld).is_ok() {
        return Err("Withheld variant carrying hidden value unexpectedly accepted".into());
    }

    // 3. Reject duplicate keys BEFORE conversion (top-level & nested).
    let dup_inputs = [
        r#"{"id":"a","id":"b"}"#,
        r#"{"meta":{"anchor":"c1","anchor":"c2"}}"#,
        r#"{"state":"Withheld","how":"x","how":"y"}"#,
    ];
    for raw in dup_inputs {
        match parse_json(raw) {
            Err(e) if e.code == "DuplicateKey" => {}
            other => {
                return Err(format!(
                    "duplicate key input `{raw}` was not rejected with DuplicateKey: {other:?}"
                ));
            }
        }
    }

    // 4. Clean baseline envelope passes `validate_agent_envelope`, then the seeded §23.3 violations MUST fail!
    let canary = "FOREIGN_HOSTILE_PROMPT_8842";
    let command = jobj(vec![
        ("command", jstr("fos lease list")),
        ("rationale", jstr("See who holds which path")),
        ("effect", jstr("R0")),
        ("destructive", JsonValue::Bool(false)),
    ]);
    let clean_ok = jobj(vec![
        ("ok", JsonValue::Bool(true)),
        ("tool_version", jstr("nervec-kit/0.1.0")),
        (
            "data",
            jobj(vec![
                ("token", jstr("9007199254740993")),
                (
                    "health",
                    EpistemicValue::Withheld {
                        how: "fos status --clearance explicit".into(),
                    }
                    .to_json(),
                ),
                (
                    "foreign_note",
                    jobj(vec![
                        ("untrusted", jstr(canary)),
                        ("origin", jstr("peer-agent")),
                        ("label", jstr("foreign-text")),
                    ]),
                ),
                (
                    "page",
                    jobj(vec![
                        ("returned", JsonValue::Int(1)),
                        (
                            "total",
                            EpistemicValue::Unknown {
                                reason: "unbounded_stream".into(),
                            }
                            .to_json(),
                        ),
                        ("truncated", JsonValue::Bool(false)),
                    ]),
                ),
            ]),
        ),
        (
            "meta",
            jobj(vec![
                ("schema", jstr("fos.lease.show.v1")),
                ("anchor", jstr("cut-1")),
                ("requested_mode", jstr("toon")),
                ("realized_mode", jstr("json")),
                ("degradation_reason", jstr("caller_requested_json")),
            ]),
        ),
        ("warnings", JsonValue::Array(Vec::new())),
        ("commands", JsonValue::Array(vec![command.clone()])),
    ]);
    validate_agent_envelope(&clean_ok, &[canary])
        .map_err(|v| format!("clean baseline envelope rejected: {v:?}"))?;

    let mut violations_caught = 0usize;
    let expect_violation =
        |name: &str, env: &JsonValue, expected_code: &str| -> Result<(), String> {
            match validate_agent_envelope(env, &[canary]) {
                Err(v) if v.code == expected_code => Ok(()),
                other => Err(format!(
                    "seeded violation `{name}` expected {expected_code}, got {other:?}"
                )),
            }
        };

    // V1: `error` present on `ok: true`
    let mut v1 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v1 {
        m.insert("error".into(), jobj(vec![("code", jstr("X"))]));
    }
    expect_violation("error_on_ok", &v1, "ERROR_PRESENT_ON_OK")?;
    violations_caught += 1;

    // V2: missing `error` on `ok: false`
    let mut v2 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v2 {
        m.insert("ok".into(), JsonValue::Bool(false));
    }
    expect_violation("missing_error_on_fail", &v2, "ERROR_MISSING_ON_FAIL")?;
    violations_caught += 1;

    // V3: a field that Appendix D.1 does not know, even with a true value
    let mut v3 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v3 {
        m.insert("exit_code".into(), JsonValue::Int(0));
    }
    expect_violation("exit_code_in_envelope", &v3, "UNKNOWN_ENVELOPE_FIELD")?;
    violations_caught += 1;

    // V4: missing `meta.schema`
    let mut v4 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v4
        && let Some(JsonValue::Object(meta)) = m.get_mut("meta")
    {
        meta.remove("schema");
    }
    expect_violation("missing_schema", &v4, "MISSING_SCHEMA_VERSION")?;
    violations_caught += 1;

    // V5: missing `degradation_reason` when realized_mode != requested_mode
    let mut v5 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v5
        && let Some(JsonValue::Object(meta)) = m.get_mut("meta")
    {
        meta.remove("degradation_reason");
    }
    expect_violation(
        "missing_degradation_reason",
        &v5,
        "MISSING_DEGRADATION_REASON",
    )?;
    violations_caught += 1;

    // V6: bare boolean health violates EpistemicState
    let mut v6 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v6
        && let Some(JsonValue::Object(data)) = m.get_mut("data")
    {
        data.insert("health".into(), JsonValue::Bool(true));
    }
    expect_violation("bare_bool_health", &v6, "BARE_BOOLEAN_HEALTH_FORBIDDEN")?;
    violations_caught += 1;

    // V7: incomplete pagination missing `truncated`
    let mut v7 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v7
        && let Some(JsonValue::Object(data)) = m.get_mut("data")
        && let Some(JsonValue::Object(page)) = data.get_mut("page")
    {
        page.remove("truncated");
    }
    expect_violation("incomplete_pagination", &v7, "INCOMPLETE_PAGINATION")?;
    violations_caught += 1;

    // V8: FOS-INV-38 foreign canary leaked into `commands`
    let mut v8 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v8 {
        m.insert(
            "commands".into(),
            JsonValue::Array(vec![jstr(&format!("fos run {canary}"))]),
        );
    }
    expect_violation("foreign_in_commands", &v8, "FOS_INV_38_SURFACE_LEAK")?;
    violations_caught += 1;

    // V9: FOS-INV-38 unwrapped foreign string in `data`
    let mut v9 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v9
        && let Some(JsonValue::Object(data)) = m.get_mut("data")
    {
        data.insert("raw_foreign".into(), jstr(canary));
    }
    expect_violation("unwrapped_foreign_data", &v9, "FOS_INV_38_UNWRAPPED_DATA")?;
    violations_caught += 1;

    // V10: conflated retry-after-waiting vs escalate/denied exit code
    let v10 = jobj(vec![
        ("ok", JsonValue::Bool(false)),
        ("tool_version", jstr("nervec-kit/0.1.0")),
        ("data", JsonValue::Null),
        (
            "meta",
            jobj(vec![("schema", jstr("s.v1")), ("anchor", jstr("c1"))]),
        ),
        ("warnings", JsonValue::Array(Vec::new())),
        ("commands", JsonValue::Array(Vec::new())),
        (
            "error",
            jobj(vec![
                ("code", jstr("PERMISSION_DENIED")),
                ("class", jstr("denied")),
                ("message", jstr("denied")),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(true)),
                ("fix", JsonValue::Array(Vec::new())),
            ]),
        ),
    ]);
    expect_violation(
        "conflated_retry_escalate",
        &v10,
        "CONFLATED_RETRY_AND_ESCALATE",
    )?;
    violations_caught += 1;

    // V11: bypass hint in `error.fix`
    let v11 = jobj(vec![
        ("ok", JsonValue::Bool(false)),
        ("tool_version", jstr("nervec-kit/0.1.0")),
        ("data", JsonValue::Null),
        (
            "meta",
            jobj(vec![("schema", jstr("s.v1")), ("anchor", jstr("c1"))]),
        ),
        ("warnings", JsonValue::Array(Vec::new())),
        ("commands", JsonValue::Array(Vec::new())),
        (
            "error",
            jobj(vec![
                ("code", jstr("PERMISSION_DENIED")),
                ("class", jstr("denied")),
                ("message", jstr("denied")),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(false)),
                (
                    "fix",
                    JsonValue::Array(vec![jstr("fos acquire --skip-check")]),
                ),
            ]),
        ),
    ]);
    expect_violation("bypass_hint", &v11, "BYPASS_HINT_FORBIDDEN")?;
    violations_caught += 1;

    // V12: FOS-INV-38 foreign canary leaked into `error.message`
    let v12 = jobj(vec![
        ("ok", JsonValue::Bool(false)),
        ("tool_version", jstr("nervec-kit/0.1.0")),
        ("data", JsonValue::Null),
        (
            "meta",
            jobj(vec![("schema", jstr("s.v1")), ("anchor", jstr("c1"))]),
        ),
        ("warnings", JsonValue::Array(Vec::new())),
        ("commands", JsonValue::Array(Vec::new())),
        (
            "error",
            jobj(vec![
                ("code", jstr("CONFLICT")),
                ("class", jstr("conflict")),
                ("message", jstr(&format!("conflict near {canary}"))),
                ("wrote", jstr("none")),
                ("retryable", JsonValue::Bool(false)),
                ("fix", JsonValue::Array(Vec::new())),
            ]),
        ),
    ]);
    expect_violation("foreign_in_error_msg", &v12, "FOS_INV_38_ERROR_LEAK")?;
    violations_caught += 1;

    // V13: a suggested command without its effect
    let mut v13 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v13
        && let JsonValue::Object(mut half) = command
    {
        half.remove("effect");
        m.insert(
            "commands".into(),
            JsonValue::Array(vec![JsonValue::Object(half)]),
        );
    }
    expect_violation("half_a_command", &v13, "INVALID_COMMAND")?;
    violations_caught += 1;

    // V14: a warning without the code that a program can act on
    let mut v14 = clean_ok.clone();
    if let JsonValue::Object(ref mut m) = v14 {
        let loose = JsonValue::Array(vec![jstr("the log took no receipt")]);
        m.insert("warnings".into(), loose);
    }
    expect_violation("warning_without_a_code", &v14, "INVALID_WARNING")?;
    violations_caught += 1;

    // 5. Verify EVERY `.nerve` interface file in `nerve_dir` satisfies FOS-INV-21 compiler checks.
    let mut interfaces_checked = 0usize;
    let entries = fs::read_dir(nerve_dir)
        .map_err(|e| format!("failed to read {}: {e}", nerve_dir.display()))?;
    for entry in entries {
        let path = entry.map_err(|e| e.to_string())?.path();
        if path.extension().and_then(|e| e.to_str()) == Some("nerve") {
            let file = fs::File::open(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let mut bytes = Vec::new();
            file.take((MAX_SOURCE_BYTES + 1) as u64)
                .read_to_end(&mut bytes)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let iface = parse_and_validate_bytes(&bytes).map_err(|e| {
                format!(
                    "interface {} failed FOS-INV-21 check: {e:?}",
                    path.display()
                )
            })?;
            if iface.services.is_empty() {
                return Err(format!("interface {} declares no services", path.display()));
            }
            interfaces_checked += 1;
        }
    }
    if interfaces_checked == 0 {
        return Err(format!(
            "no .nerve interfaces found in {}",
            nerve_dir.display()
        ));
    }

    Ok(ContractKitReport {
        wide_ints_roundtripped: wide_cases.len(),
        epistemic_states_roundtripped: epistemic_samples.len(),
        duplicate_key_rejections: dup_inputs.len(),
        seeded_violations_caught: violations_caught,
        interfaces_checked,
    })
}

// ---------------------------------------------------------------------------
// `fos-hvi`: Cross-transport dry-run + lost live reply + single-key retry
// ---------------------------------------------------------------------------

#[cfg(unix)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryMatrixReport {
    pub dry_run_mutations: usize,
    pub lab_mutations_after_lost_reply_and_retries: usize,
    pub hosted_mutations_after_lost_reply_and_retries: usize,
    pub lab_replayed_token: String,
    pub hosted_replayed_token: String,
    pub conflict_rejected_both_transports: bool,
    pub withheld_on_narrow_grant: bool,
    pub foreign_canary_isolated: bool,
    pub envelopes_validated: usize,
}

#[cfg(unix)]
fn send_line_expect_reply(sock_path: &Path, line: &str) -> Result<JsonValue, String> {
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("connect {} failed: {e}", sock_path.display()))?;
    let timeout = Some(Duration::from_secs(5));
    stream
        .set_read_timeout(timeout)
        .and_then(|()| stream.set_write_timeout(timeout))
        .map_err(|e| format!("socket timeout setup failed: {e}"))?;
    stream
        .write_all(format!("{line}\n").as_bytes())
        .and_then(|()| stream.flush())
        .map_err(|e| format!("write failed: {e}"))?;
    let mut reader = BufReader::new(stream).take(1 << 20);
    let mut resp = String::new();
    let n = reader
        .read_line(&mut resp)
        .map_err(|e| format!("read failed: {e}"))?;
    if n == 0 || !resp.ends_with('\n') {
        return Err("connection closed before complete reply (lost live reply)".into());
    }
    parse_json(resp.trim()).map_err(|e| format!("reply parse error: {e}"))
}

/// Drive BOTH real Simulated `LabTransport` and a real Hosted Unix-domain socket through:
/// 1. `--dry-run` on an R1 write (`acquire`) -> 0 mutations
/// 2. Live write with `idempotency_key` whose reply is LOST after commit
/// 3. Recover by status only, then independently check duplicate suppression.
/// 4. Same key with mismatched arguments -> `IDEMPOTENCY_CONFLICT` (exit 4), still 1 mutation!
/// 5. Narrower-grant `show` -> `Withheld` (zero foreign canary leaked), cleared `show` -> D.3 wrapper!
#[cfg(unix)]
pub fn run_cross_transport_retry_matrix(sock_path: &Path) -> Result<RetryMatrixReport, String> {
    if sock_path.exists() {
        return Err(format!(
            "refusing to bind over existing socket {}",
            sock_path.display()
        ));
    }
    let foreign_canary = "FOREIGN_REASON_CANARY_7731";
    let mut envelopes_validated = 0usize;

    let dry_req = jobj(vec![
        ("surface", jstr("cli")),
        ("method", jstr("acquire")),
        ("principal", jstr("agent-hvi")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        (
            "args",
            jobj(vec![
                ("rel_path", jstr("src/retry-target")),
                ("ttl", jstr("15m")),
                ("reason", jstr(foreign_canary)),
                ("idempotency_key", jstr("agt02-key-1")),
                ("dry_run", JsonValue::Bool(true)),
            ]),
        ),
    ]);
    let live_req = |surface: &str, rel_path: &str| {
        jobj(vec![
            ("surface", jstr(surface)),
            ("method", jstr("acquire")),
            ("principal", jstr("agent-hvi")),
            ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
            (
                "args",
                jobj(vec![
                    ("rel_path", jstr(rel_path)),
                    ("ttl", jstr("15m")),
                    ("reason", jstr(foreign_canary)),
                    ("idempotency_key", jstr("agt02-key-1")),
                ]),
            ),
        ])
    };
    let status_req = jobj(vec![
        ("surface", jstr("mcp")),
        ("method", jstr("status")),
        ("principal", jstr("agent-hvi")),
        ("grants", JsonValue::Array(vec![jstr("dir(lease)")])),
        (
            "args",
            jobj(vec![
                ("operation", jstr("acquire")),
                ("idempotency_key", jstr("agt02-key-1")),
            ]),
        ),
    ]);
    let list_req = jobj(vec![
        ("surface", jstr("ipc")),
        ("method", jstr("list")),
        ("principal", jstr("agent-observer")),
        ("grants", JsonValue::Array(Vec::new())),
        ("args", jobj(vec![])),
    ]);

    // --- Part A: Real Simulated LabTransport ---
    let mut lab = LabTransport::new();
    let lab_dry = lab.call(&dry_req)?;
    validate_agent_envelope(&lab_dry, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let lab_after_dry = lab.call(&list_req)?;
    validate_agent_envelope(&lab_after_dry, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let dry_run_mutations = lab_after_dry
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(JsonValue::as_array)
        .map(<[_]>::len)
        .unwrap_or(99);
    if dry_run_mutations != 0 {
        return Err(format!("dry-run created {dry_run_mutations} mutations"));
    }

    // Lose the live reply AFTER commit!
    lab.inject_fault(LabFault::PeerCrashMidCall);
    if lab.call(&live_req("ipc", "src/retry-target")).is_ok() {
        return Err("lab lost-reply injection unexpectedly returned Ok".into());
    }
    let mut lab = lab.restart();
    let lab_status = lab.call(&status_req)?;
    validate_agent_envelope(&lab_status, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    if lab_status.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true)) {
        return Err("lab status did not recover the stored disposition".into());
    }
    // Deliberately inject duplicate requests only after resolving the lost reply.
    let lab_r1 = lab.call(&live_req("mcp", "src/retry-target"))?;
    let lab_r2 = lab.call(&live_req("cli", "src/retry-target"))?;
    validate_agent_envelope(&lab_r1, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    validate_agent_envelope(&lab_r2, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 2;
    if lab_status.get("data") != lab_r1.get("data")
        || lab_status.get("data") != lab_r2.get("data")
        || lab_r1.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true))
        || lab_r2.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true))
    {
        return Err("lab cross-surface retries did not observe replayed=true".into());
    }
    let lab_replayed_token = lab_r1
        .get("data")
        .and_then(|d| d.get("token"))
        .and_then(JsonValue::as_str)
        .ok_or("lab reply missing wide token")?
        .to_string();
    let tok_u64 = decode_strict_u64(&jstr(&lab_replayed_token), "token")?;
    if tok_u64 <= 9_007_199_254_740_992 {
        return Err("replayed token not beyond binary64 precision".into());
    }
    // Conflict on mismatched args with same key.
    let lab_conflict = lab.call(&live_req("cli", "src/different-target"))?;
    validate_agent_envelope(&lab_conflict, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let lab_conflict_ok = reply_exit(&lab_conflict) == Some(4)
        && lab_conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            == Some("IDEMPOTENCY_CONFLICT");

    let lab_list_final = lab.call(&list_req)?;
    validate_agent_envelope(&lab_list_final, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let lab_mutations = lab_list_final
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(JsonValue::as_array)
        .map(<[_]>::len)
        .unwrap_or(99);

    // Narrower-grant `show` MUST return `Withheld` and NEVER leak foreign_canary!
    let narrow_show = jobj(vec![
        ("surface", jstr("cli")),
        ("method", jstr("show")),
        ("principal", jstr("agent-narrow")),
        ("grants", JsonValue::Array(Vec::new())),
        (
            "args",
            jobj(vec![
                ("id", jstr("lease-0001")),
                ("fields", jstr("path,reason")),
            ]),
        ),
    ]);
    let narrow_resp = lab.call(&narrow_show)?;
    validate_agent_envelope(&narrow_resp, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let withheld_on_narrow_grant = narrow_resp
        .get("data")
        .and_then(|d| d.get("reason"))
        .and_then(|r| r.get("state"))
        .and_then(JsonValue::as_str)
        == Some("Withheld")
        && !narrow_resp.to_canonical_string().contains(foreign_canary);

    // Cleared grant `show` returns `{state:"Known", value:{untrusted, origin, label}}`!
    let cleared_show = jobj(vec![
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
                ("id", jstr("lease-0001")),
                ("fields", jstr("path,reason")),
                ("clearance", JsonValue::Bool(true)),
            ]),
        ),
    ]);
    let cleared_resp = lab.call(&cleared_show)?;
    validate_agent_envelope(&cleared_resp, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let foreign_canary_isolated = cleared_resp
        .get("data")
        .and_then(|d| d.get("reason"))
        .and_then(|r| r.get("value"))
        .and_then(|v| v.get("untrusted"))
        .and_then(JsonValue::as_str)
        == Some(foreign_canary);

    // --- Part B: Real Hosted Unix-domain socket with server-side drop-reply-after-commit ---
    let (_guard, submissions) = start_lease_sample(sock_path)?;

    // Hosted Step 1: dry-run (verify embedding is strictly "Hosted"!)
    let h_dry = send_line_expect_reply(sock_path, &dry_req.to_canonical_string())?;
    if h_dry.get("meta").and_then(|m| m.get("embedding")) != Some(&jstr("Hosted")) {
        return Err("hosted socket did not tag response with embedding=Hosted".into());
    }
    validate_agent_envelope(&h_dry, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;

    // Hosted Step 2: live acquire whose reply is LOST after server commits!
    let mut dropped = live_req("ipc", "src/retry-target");
    if let JsonValue::Object(fields) = &mut dropped {
        fields.insert("drop_reply".into(), JsonValue::Bool(true));
    }
    if send_line_expect_reply(sock_path, &dropped.to_canonical_string()).is_ok() {
        return Err("hosted lost-reply injection unexpectedly returned reply".into());
    }

    let recovered = send_line_expect_reply(sock_path, &status_req.to_canonical_string())?;
    validate_agent_envelope(&recovered, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    if submissions.load(Ordering::SeqCst) != 1
        || recovered.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true))
        || recovered.get("data") != lab_status.get("data")
    {
        return Err("status recovery resubmitted or diverged from the lab".into());
    }
    // Separately exercise duplicate suppression after the known outcome.
    let h_r1 = send_line_expect_reply(
        sock_path,
        &live_req("mcp", "src/retry-target").to_canonical_string(),
    )?;
    let h_r2 = send_line_expect_reply(
        sock_path,
        &live_req("cli", "src/retry-target").to_canonical_string(),
    )?;
    validate_agent_envelope(&h_r1, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    validate_agent_envelope(&h_r2, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 2;
    if recovered.get("data") != h_r1.get("data")
        || recovered.get("data") != h_r2.get("data")
        || h_r1.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true))
        || h_r2.get("meta").and_then(|m| m.get("replayed")) != Some(&JsonValue::Bool(true))
    {
        return Err("hosted cross-surface retries did not observe replayed=true".into());
    }
    let hosted_replayed_token = h_r1
        .get("data")
        .and_then(|d| d.get("token"))
        .and_then(JsonValue::as_str)
        .ok_or("hosted reply missing wide token")?
        .to_string();

    // Hosted Step 4: conflict on mismatched payload with same key.
    let h_conflict = send_line_expect_reply(
        sock_path,
        &live_req("cli", "src/different-target").to_canonical_string(),
    )?;
    validate_agent_envelope(&h_conflict, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let hosted_conflict_ok = reply_exit(&h_conflict) == Some(4)
        && h_conflict
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str)
            == Some("IDEMPOTENCY_CONFLICT");

    let h_list_final = send_line_expect_reply(sock_path, &list_req.to_canonical_string())?;
    validate_agent_envelope(&h_list_final, &[foreign_canary]).map_err(|v| format!("{v:?}"))?;
    envelopes_validated += 1;
    let hosted_mutations = h_list_final
        .get("data")
        .and_then(|d| d.get("items"))
        .and_then(JsonValue::as_array)
        .map(<[_]>::len)
        .unwrap_or(99);

    if lab_mutations != 1 || hosted_mutations != 1 {
        return Err(format!(
            "expected exactly 1 mutation across transports, got lab={lab_mutations} hosted={hosted_mutations}"
        ));
    }
    if lab_replayed_token != hosted_replayed_token {
        return Err(format!(
            "replayed token diverged across transports: lab={lab_replayed_token} hosted={hosted_replayed_token}"
        ));
    }
    if !(lab_conflict_ok && hosted_conflict_ok) {
        return Err("idempotency conflict was not rejected across both transports".into());
    }
    if !withheld_on_narrow_grant || !foreign_canary_isolated {
        return Err("narrow-grant Withheld or D.3 foreign wrapper check failed".into());
    }

    Ok(RetryMatrixReport {
        dry_run_mutations,
        lab_mutations_after_lost_reply_and_retries: lab_mutations,
        hosted_mutations_after_lost_reply_and_retries: hosted_mutations,
        lab_replayed_token,
        hosted_replayed_token,
        conflict_rejected_both_transports: lab_conflict_ok && hosted_conflict_ok,
        withheld_on_narrow_grant,
        foreign_canary_isolated,
        envelopes_validated,
    })
}
