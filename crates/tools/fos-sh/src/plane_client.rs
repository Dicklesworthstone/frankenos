//! Standalone `std`-only Unix-domain-socket Nerve client for `fos-sh` (`RUN.01` + `HST.02`).
//!
//! Speaks the exact line-delimited JSON Nerve envelope protocol served by `hosted-plane`
//! on `nerve.sock`, without linking any service crate (plan §32.1).
//! Enforces strict `request_id` correlation (`fos-m58s`), bounded frame caps (64 KiB request,
//! 1 MiB reply), and fail-closed error reporting (Doctrine C8, C10).
#![forbid(unsafe_code)]

use nervec::plane_session::{
    Deadline, Next, OPERATOR_SOCK, PlaneSession, SessionStoreRefused, SocketPathTooLong,
    check_unix_socket_path, connect_agent_socket, session_store_refused, socket_path_too_long,
    unique,
};
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

pub const MAX_FRAME_BYTES: usize = 65_536;
pub const MAX_REPLY_FRAME_BYTES: usize = 1_048_576;
const MAX_JSON_DEPTH: usize = 64;

#[derive(Clone, Debug, PartialEq)]
pub enum JsonVal {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(Vec<(String, JsonVal)>),
}

impl JsonVal {
    pub fn obj(fields: Vec<(&str, JsonVal)>) -> Self {
        Self::Obj(
            fields
                .into_iter()
                .map(|(k, v)| (k.to_string(), v))
                .collect(),
        )
    }

    pub fn s(val: &str) -> Self {
        Self::Str(val.to_string())
    }

    pub fn get(&self, key: &str) -> Option<&JsonVal> {
        let Self::Obj(fields) = self else {
            return None;
        };
        fields.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// A `u64` argument. A number of JSON is exact only up to 2^53 for many readers,
    /// so the contract sends these as decimal text (plan, Appendix D).
    pub fn wide(n: u64) -> Self {
        Self::Str(n.to_string())
    }

    /// A number in a reply, narrow or wide.
    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(text) => {
                let n: i64 = text.parse().ok()?;
                (n >= 0 && n.to_string() == *text).then_some(n)
            }
            _ => None,
        }
    }

    /// A non-negative `u64` in a reply, narrow or wide (including values above `i64::MAX`).
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::Int(n) => u64::try_from(*n).ok(),
            Self::Str(text) => {
                let n: u64 = text.parse().ok()?;
                (n.to_string() == *text).then_some(n)
            }
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[JsonVal]> {
        match self {
            Self::Arr(a) => Some(a.as_slice()),
            _ => None,
        }
    }

    pub fn to_json_string(&self) -> String {
        let mut out = String::new();
        self.write_json(&mut out);
        out
    }

    fn write_json(&self, out: &mut String) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Int(n) => out.push_str(&n.to_string()),
            Self::Str(s) => write_escaped_str(s, out),
            Self::Arr(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    item.write_json(out);
                }
                out.push(']');
            }
            Self::Obj(fields) => {
                out.push('{');
                for (i, (k, v)) in fields.iter().enumerate() {
                    if i > 0 {
                        out.push(',');
                    }
                    write_escaped_str(k, out);
                    out.push(':');
                    v.write_json(out);
                }
                out.push('}');
            }
        }
    }
}

fn write_escaped_str(s: &str, out: &mut String) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            bytes: input.as_bytes(),
            pos: 0,
            depth: 0,
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_val(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        if self.depth >= MAX_JSON_DEPTH {
            return Err("json nesting depth exceeded".into());
        }
        let Some(ch) = self.peek() else {
            return Err("unexpected end of json".into());
        };
        match ch {
            b'{' => self.parse_obj(),
            b'[' => self.parse_arr(),
            b'"' => self.parse_str().map(JsonVal::Str),
            b't' => self.expect_lit(b"true", JsonVal::Bool(true)),
            b'f' => self.expect_lit(b"false", JsonVal::Bool(false)),
            b'n' => self.expect_lit(b"null", JsonVal::Null),
            b'-' | b'0'..=b'9' => self.parse_num(),
            other => Err(format!("unexpected json byte 0x{other:02x}")),
        }
    }

    fn expect_lit(&mut self, lit: &[u8], val: JsonVal) -> Result<JsonVal, String> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("invalid json literal".into())
        }
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        match self.peek() {
            Some(b'0') => {
                self.pos += 1;
                if matches!(self.peek(), Some(b'0'..=b'9')) {
                    return Err("leading zero in json number".into());
                }
            }
            Some(b'1'..=b'9') => {
                while let Some(b'0'..=b'9') = self.peek() {
                    self.pos += 1;
                }
            }
            _ => return Err("invalid json number".into()),
        }
        if self.pos == digits_start {
            return Err("invalid json number".into());
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("trailing decimal point in json number".into());
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("missing exponent digits in json number".into());
            }
        }
        let raw = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in json number".to_string())?;
        if is_float {
            Ok(JsonVal::Str(raw.to_string()))
        } else {
            raw.parse::<i64>()
                .map(JsonVal::Int)
                .map_err(|_| format!("invalid integer `{raw}`"))
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let hex = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "truncated \\u escape".to_string())?;
        let s = std::str::from_utf8(hex).map_err(|_| "invalid \\u escape".to_string())?;
        if !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hex in \\u escape".to_string());
        }
        let code =
            u32::from_str_radix(s, 16).map_err(|_| "invalid hex in \\u escape".to_string())?;
        self.pos += 4;
        Ok(code)
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err("expected '\"'".into());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b == b'\\' {
                self.pos += 1;
                let Some(&esc) = self.bytes.get(self.pos) else {
                    return Err("truncated string escape".into());
                };
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{0008}'),
                    b'f' => out.push('\u{000c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let code = self.parse_hex4()?;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                return Err("unpaired UTF-16 high surrogate".into());
                            }
                            self.pos += 2;
                            let low = self.parse_hex4()?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err("invalid UTF-16 low surrogate".into());
                            }
                            let combined = 0x10000 + (((code - 0xD800) << 10) | (low - 0xDC00));
                            let ch = char::from_u32(combined)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err("unpaired UTF-16 low surrogate".into());
                        } else {
                            let ch = char::from_u32(code)
                                .ok_or_else(|| "invalid unicode scalar".to_string())?;
                            out.push(ch);
                        }
                    }
                    _ => return Err("unknown json string escape".into()),
                }
            } else if b < 0x20 {
                return Err(format!("unescaped control byte 0x{b:02x} in json string"));
            } else {
                // Consume the full contiguous unescaped run in O(run_len) rather than
                // rescanning the tail of a multi-MiB reply on every byte (prevents O(N^2) hang).
                let start = self.pos;
                while self.pos < self.bytes.len() {
                    let nb = self.bytes[self.pos];
                    if nb == b'"' || nb == b'\\' || nb < 0x20 {
                        break;
                    }
                    self.pos += 1;
                }
                let seg = std::str::from_utf8(&self.bytes[start..self.pos])
                    .map_err(|_| "invalid utf8 in json string".to_string())?;
                out.push_str(seg);
            }
        }
        Err("unterminated json string".into())
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_val()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Arr(items));
                }
                _ => return Err("expected ',' or ']' in array".into()),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1;
        self.depth += 1;
        let mut fields = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(JsonVal::Obj(fields));
        }
        let mut seen = std::collections::BTreeSet::new();
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            if !seen.insert(k.clone()) {
                return Err("duplicate JSON field".into());
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("expected ':' in object".into());
            }
            self.pos += 1;
            let v = self.parse_val()?;
            fields.push((k, v));
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(JsonVal::Obj(fields));
                }
                _ => return Err("expected ',' or '}' in object".into()),
            }
        }
    }
}

pub fn parse_json(input: &str) -> Result<JsonVal, String> {
    let mut p = Parser::new(input);
    let val = p.parse_val()?;
    p.skip_ws();
    if p.pos != p.bytes.len() {
        return Err("trailing characters after json value".into());
    }
    Ok(val)
}

#[derive(Clone, Debug, PartialEq)]
pub struct PlaneReply {
    pub raw_envelope: String,
    pub request_id: String,
    pub posture: String,
    pub data: JsonVal,
}

impl PlaneReply {
    /// Returns the mediation posture reported by the plane in `meta.posture`
    /// (or `meta.mediation_posture`), or `None` when omitted by the reply.
    pub fn observed_posture(&self) -> Option<&str> {
        (!self.posture.is_empty()).then_some(self.posture.as_str())
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum PlaneError {
    NotConnected,
    RequestTooLarge {
        encoded_bytes: usize,
        limit: usize,
    },
    SocketPathTooLong(SocketPathTooLong),
    SessionStoreRefused(SessionStoreRefused),
    BeforeDispatch(String),
    BeforeDispatchDeadline(String),
    BeforeDispatchIntegrity {
        code: &'static str,
        detail: String,
    },
    /// `session.register` was dispatched and lost its reply (timeout, transport cut,
    /// or broken reply): the requested operation itself was never sent, though the
    /// plane may have opened a session that remains open.
    SessionIntroUncertain {
        principal: String,
        detail: String,
    },
    Transport(String),
    DeadlineExceeded(String),
    MismatchedRequestId {
        expected: String,
        observed: String,
    },
    /// Complete JSON reply with matching `request_id` whose envelope or receipt violates
    /// the interface contract of `workspace.swarm.status` or `workspace.edit.status`.
    ProtocolViolation(String),
    MalformedReply(String),
    Remote {
        code: String,
        class: String,
        message: String,
        raw_envelope: String,
    },
}

impl PlaneError {
    /// True when the plane may have got the request and gave no valid answer.
    pub fn after_dispatch(&self) -> bool {
        matches!(
            self,
            Self::Transport(_)
                | Self::DeadlineExceeded(_)
                | Self::MismatchedRequestId { .. }
                | Self::ProtocolViolation(_)
                | Self::MalformedReply(_)
        )
    }
}

/// The classes of plan Appendix D.2 and their exit codes. `fos` never exits
/// with 1: shells and foreign tools use it.
const CLASSES: [(&str, i32); 20] = [
    ("usage", 2),
    ("not_found", 3),
    ("conflict", 4),
    ("denied", 5),
    ("budget", 6),
    ("unavailable", 7),
    ("deadline", 8),
    ("upstream", 9),
    ("partial", 10),
    ("unknown_outcome", 11),
    ("pending", 12),
    ("findings", 13),
    ("integrity", 14),
    ("unsupported", 15),
    ("internal", 16),
    ("challenge", 91),
    ("sandbox", 92),
    ("suspend", 93),
    ("terminate", 94),
    ("quarantine", 95),
];

/// What `fos` exits with after a refusal of this class.
pub fn exit_for_class(class: &str) -> i32 {
    let known = CLASSES.iter().find(|(name, _)| *name == class);
    known.map_or(16, |(_, exit)| *exit)
}

/// The methods that change nothing. After any other one a lost reply leaves
/// open what happened.
const READS: [&str; 34] = [
    "anchor.as-of",
    "anchor.export-verify",
    "anchor.verify",
    "approval.list",
    "approval.status",
    "atlas.query",
    "audit.cert.non-use",
    "audit.cert.use",
    "audit.checkpoint",
    "capsule.assemble",
    "config.get",
    "crash.list",
    "crash.view",
    "exposure.status",
    "graph.query",
    "identity.may-approve",
    "mail.events",
    "mail.inbox",
    "oci.list",
    "op.reconcile",
    "plane.confinement",
    "plane.doctor",
    "secret.list",
    "service.check-auth",
    "service.list",
    "service.ping",
    "service.status",
    "session.replay",
    "workspace.atlas",
    "workspace.compare",
    "workspace.edit.status",
    "workspace.lease.list",
    "workspace.situation",
    "workspace.swarm.status",
];

pub fn only_reads(method: &str) -> bool {
    READS.contains(&method)
}

/// Non-secret routing identifiers extracted from a request's arguments so
/// recovery queries can name the right object without ever cloning secrets.
#[derive(Debug, Default, Clone)]
pub struct RecoveryContext {
    pub zone: Option<String>,
    pub approval_op_id: Option<String>,
    pub key_id: Option<String>,
    pub graph_root: Option<String>,
    pub graph_scope: Option<String>,
    /// The request that this vote answers.
    pub voted_on: Option<String>,
    pub approved: bool,
    pub dry_run: bool,
}

impl RecoveryContext {
    pub fn from_call(method: &str, args: &JsonVal) -> Self {
        let field = |name: &str| {
            args.get(name)
                .and_then(JsonVal::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
        };
        let key_id = match method {
            "identity.enroll" => field("approval_key_id"),
            "identity.delegate" => field("new_key_id"),
            "identity.revoke" => field("key_id"),
            _ => None,
        };
        let graph_root = match method {
            "graph.add-node" => field("id"),
            "graph.add-edge" => field("from"),
            _ => None,
        };
        Self {
            zone: field("zone"),
            approval_op_id: field("approval_op_id"),
            key_id,
            graph_root,
            graph_scope: field("scope"),
            voted_on: field("operation_id").filter(|_| method == "approval.vote"),
            approved: method == "approval.vote"
                && args.get("approved") != Some(&JsonVal::Bool(false)),
            dry_run: args.get("dry_run") == Some(&JsonVal::Bool(true)),
        }
    }
}

/// Whether this specific call (taking non-secret context like `--zone` or
/// `--require-approval` into account) cannot change server state.
pub fn only_reads_call(method: &str, ctx: &RecoveryContext) -> bool {
    if ctx.dry_run {
        return true;
    }
    if only_reads(method) {
        return ctx.approval_op_id.is_none();
    }
    match method {
        // `config.views` only writes files when `zone` is supplied.
        "config.views" => ctx.zone.is_none(),
        // Always refused by the plane (`PLANE_NEVER`); cannot change state.
        "config.import-view" | "identity.password-login" | "secret.export-raw" => true,
        // Read-like R1 methods (`&self` / read active token) that only mutate state
        // when they consume an `approval_op_id`.
        "crash.open-harvest" | "service.token" => ctx.approval_op_id.is_none(),
        _ => false,
    }
}

/// A read-only command that can tell what became of a lost reply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCommand {
    pub command: String,
    pub rationale: String,
}

/// What `fos` knows about settling a mutating call whose reply was lost.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecoveryPlan {
    /// One or more read-only commands that tell whether the change happened.
    Queries(Vec<RecoveryCommand>),
    /// No read-only query exists that can tell whether the change happened.
    NoQuery(&'static str),
}

fn is_plain_word(word: &str) -> bool {
    let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b);
    !word.is_empty() && !word.starts_with('-') && word.bytes().all(allowed)
}

fn recovery_cmd(command: impl Into<String>, rationale: impl Into<String>) -> RecoveryCommand {
    RecoveryCommand {
        command: command.into(),
        rationale: rationale.into(),
    }
}

/// Read-only recovery queries after a lost `session.register` reply, always naming an
/// existing read-only `fos` command even if `principal` is not a plain identifier word.
pub fn session_intro_recovery_fixes(principal: &str) -> Vec<RecoveryCommand> {
    match recovery_plan(
        principal,
        "session.register",
        &RecoveryContext::default(),
        "",
    ) {
        RecoveryPlan::Queries(cmds) if !cmds.is_empty() => cmds,
        _ => vec![recovery_cmd(
            "fos doctor --json",
            "Inspect plane status before repeating. Do not send the call again before",
        )],
    }
}

const IDENTITY_LOG_NOTE: &str =
    "While `logs.not_writable` names identity-witness.log, nobody can tell yet";

fn identity_key_plan(ctx: &RecoveryContext, answers: &str) -> RecoveryPlan {
    match ctx.key_id.as_deref().filter(|k| is_plain_word(k)) {
        Some(key) => RecoveryPlan::Queries(vec![
            recovery_cmd("fos doctor --json", IDENTITY_LOG_NOTE),
            recovery_cmd(
                format!("fos identity may-approve {key} --json"),
                format!("After that, {answers}. Do not send the call again before"),
            ),
        ]),
        None => RecoveryPlan::Queries(vec![recovery_cmd(
            "fos doctor --json",
            format!(
                "{IDENTITY_LOG_NOTE}. After that, ask `fos identity may-approve` about the key of this call: {answers}"
            ),
        )]),
    }
}

/// The read-only queries that can settle a mutating call whose reply was lost,
/// or an explicit explanation when no query can tell (`fos-ykkdu`). Never
/// repeats caller secrets or unsafe shell words.
pub fn recovery_plan(
    principal: &str,
    method: &str,
    ctx: &RecoveryContext,
    op_id: &str,
) -> RecoveryPlan {
    let op_status = || -> Option<RecoveryCommand> {
        (is_plain_word(principal) && is_plain_word(op_id)).then(|| {
            recovery_cmd(
                format!("fos op status {principal} {op_id} --json"),
                "Ask what became of this operation. Do not send it again",
            )
        })
    };
    let approval_status = || -> Option<RecoveryCommand> {
        ctx.approval_op_id
            .as_deref()
            .filter(|id| is_plain_word(id))
            .map(|id| {
                recovery_cmd(
                    format!("fos approval status {id} --json"),
                    "Ask whether the approval for this call was consumed. Do not send the call again before",
                )
            })
    };

    match method {
        // Operations recorded by caller `op_id` in Witness / Atlas (`op.reconcile`).
        "anchor.capture" | "approval.challenge" | "atlas.rebuild" | "audit.record"
        | "config.commit" | "config.rollback" | "config.trial.eval" | "config.views"
        | "depot.publish" | "exposure.cancel" | "exposure.grant" | "exposure.reconcile"
        | "exposure.reserve" | "lease.acquire" | "oci.import" | "oci.materialize"
        | "secret.revoke" | "service.fault" | "service.restart" | "service.start"
        | "service.stop" => RecoveryPlan::Queries(op_status().into_iter().collect()),

        // Keyed idempotent mail mutations: `op.reconcile` settles the call, and repeating
        // with its own key is also safe (never tell the caller "Do not send it again").
        "mail.ack" | "mail.mark_read" | "mail.reply" | "mail.send" => RecoveryPlan::Queries(
            (is_plain_word(principal) && is_plain_word(op_id))
                .then(|| {
                    recovery_cmd(
                        format!("fos op status {principal} {op_id} --json"),
                        "Ask what became of this operation, or repeat it with the key that it had",
                    )
                })
                .into_iter()
                .collect(),
        ),

        // The record of a vote is for operators only, so `op.reconcile` would tell the voter
        // that nothing happened. `approval.status` reports `admitted_count`, `consumed`, and
        // expiry (not reviewer identities), and does not record denials; a denied id can also
        // be re-issued with a fresh nonce.
        "approval.vote" if ctx.approved => RecoveryPlan::Queries(
            ctx.voted_on
                .as_deref()
                .filter(|id| is_plain_word(id))
                .map(|id| {
                    recovery_cmd(
                        format!("fos approval status {id} --json"),
                        "Check `admitted_count`, `consumed`, and whether the request expired (`admitted_count` drops to 0 after expiry even if the vote or consumption was recorded). Do not vote again before",
                    )
                })
                .into_iter()
                .collect(),
        ),
        "approval.vote" => match ctx.voted_on.as_deref().filter(|id| is_plain_word(id)) {
            Some(id) => RecoveryPlan::Queries(vec![recovery_cmd(
                format!("fos approval status {id} --json"),
                "No query shows whether a denial was recorded. Read this first before voting again, because the request may have been asked again under the same id, and a vote then counts for the new one",
            )]),
            None => RecoveryPlan::NoQuery(
                "no query shows whether a denial was recorded. Read `fos approval status` first before voting again, because the request may have been asked again under the same id, and a vote then counts for the new one",
            ),
        },

        // Keyed identity session binding: identity-witness.log + Witness receipt (`op.reconcile`).
        "identity.bind-agent" => match op_status() {
            Some(status) => RecoveryPlan::Queries(vec![
                recovery_cmd("fos doctor --json", IDENTITY_LOG_NOTE),
                status,
            ]),
            None => RecoveryPlan::Queries(Vec::new()),
        },

        // Unkeyed identity key mutations: only identity-witness.log records them (`name_key_queries`).
        "identity.enroll" => identity_key_plan(
            ctx,
            "`ok` means that the enrollment is in place, and UNKNOWN_KEY that nothing was enrolled",
        ),
        "identity.delegate" => identity_key_plan(
            ctx,
            "SELF_APPROVAL_FORBIDDEN means that the agent has this key, and UNKNOWN_KEY that it does not",
        ),
        "identity.revoke" => identity_key_plan(
            ctx,
            "KEY_REVOKED_AUTHORITATIVELY means that the key has ended, and `ok` or SELF_APPROVAL_FORBIDDEN that it still works",
        ),

        // Unkeyed identity session creation: no query lists or discloses the new session id.
        "identity.auth" => RecoveryPlan::NoQuery(
            "no query can tell whether identity.auth started a session or what its session id is; ask for a new session instead of assuming nothing happened",
        ),

        // Unkeyed vault mutations observable through `fos secret list` (`name_vault_queries`).
        "secret.unlock" | "secret.add" | "secret.rotate" => RecoveryPlan::Queries(vec![
            recovery_cmd(
                "fos doctor --json",
                "While `logs.not_writable` names secrets-witness.log, nobody can tell yet",
            ),
            recovery_cmd(
                "fos secret list --json",
                "After that, see which credentials and versions the vault holds. Do not send the call again before",
            ),
        ]),

        // `secret.list` does not list credential refs; approval consumption can settle it when approved.
        "secret.issue-ref" => match approval_status() {
            Some(status) => RecoveryPlan::Queries(vec![status]),
            None => RecoveryPlan::NoQuery(
                "no query lists issued credential references in the vault; check the plane before issuing another ref",
            ),
        },

        // Each call consumes a use in memory and keeps no signature in the log.
        "secret.sign" => RecoveryPlan::NoQuery(
            "no query can tell whether secret.sign ran or spent a use of the reference, and the log keeps no signature",
        ),

        // `config.trial.start` records under `trial_op_id(trial_id)`, not caller's `op_id`.
        "config.trial.start" => RecoveryPlan::Queries(vec![recovery_cmd(
            "fos config get --json",
            "See the current configuration revision and whether a trial is active. Do not send the call again before",
        )]),

        // Crash state mutations not indexed by caller `op_id` in `atlas.operations`.
        "crash.seal-core" => RecoveryPlan::Queries(vec![recovery_cmd(
            "fos crash list --json",
            "See whether a sealed crash partition is waiting for harvest. Do not send the call again before",
        )]),
        "crash.harvest" => RecoveryPlan::Queries(vec![recovery_cmd(
            "fos crash list --json",
            "See which crashes have been harvested and whether a partition is still pending. Do not send the call again before",
        )]),
        "crash.unlock-vault" => RecoveryPlan::Queries(vec![recovery_cmd(
            "fos crash list --json",
            "See whether the crash vault is unlocked. Do not send the call again before",
        )]),

        // Knowledge graph mutations (in-memory graph, not indexed in `atlas.operations`).
        "graph.add-node" => {
            let queries = match (
                ctx.graph_root.as_deref().filter(|s| is_plain_word(s)),
                ctx.graph_scope.as_deref().filter(|s| is_plain_word(s)),
            ) {
                (Some(id), Some(scope)) => vec![recovery_cmd(
                    format!("fos graph query {id} --scope {scope} --json"),
                    format!(
                        "See whether node `{id}` is in the graph under scope `{scope}`. Do not send the call again before"
                    ),
                )],
                _ => Vec::new(),
            };
            RecoveryPlan::Queries(queries)
        }
        "graph.add-edge" => {
            let queries = match (
                ctx.graph_root.as_deref().filter(|s| is_plain_word(s)),
                ctx.graph_scope.as_deref().filter(|s| is_plain_word(s)),
            ) {
                (Some(from), Some(scope)) => vec![recovery_cmd(
                    format!("fos graph query {from} --scope {scope} --json"),
                    format!(
                        "See whether the edge from `{from}` is in the graph under scope `{scope}`. Do not send the call again before"
                    ),
                )],
                _ => Vec::new(),
            };
            RecoveryPlan::Queries(queries)
        }

        // Session events are recorded in Witness (`SessionEvent`/`SessionRegister`), not `atlas.operations`.
        "session.end" | "session.register" => {
            let queries = is_plain_word(principal)
                .then(|| {
                    recovery_cmd(
                        format!("fos atlas query --agent {principal} --json"),
                        "See the session records for this principal in Witness/Atlas. Do not send the call again before",
                    )
                })
                .into_iter()
                .collect();
            RecoveryPlan::Queries(queries)
        }

        // Workspace mutations: edit/swarm have dedicated status queries; the rest record in Witness/Atlas.
        "workspace.edit" => {
            let queries = is_plain_word(principal)
                .then(|| {
                    recovery_cmd(
                        format!("fos edit-status {principal} --idem <saved-key> --json"),
                        "Ask what became of the edit using the saved idempotency key. Do not send it again",
                    )
                })
                .into_iter()
                .collect();
            RecoveryPlan::Queries(queries)
        }
        "workspace.swarm.run" => {
            let queries = is_plain_word(principal)
                .then(|| {
                    recovery_cmd(
                        format!("fos swarm status --run-id <run-id> --actor {principal} --json"),
                        "Ask what became of the swarm run using its run id. Do not send it again",
                    )
                })
                .into_iter()
                .collect();
            RecoveryPlan::Queries(queries)
        }
        "workspace.budget.carve"
        | "workspace.discard"
        | "workspace.epoch.advance"
        | "workspace.fork"
        | "workspace.fork.edit"
        | "workspace.idem.compact"
        | "workspace.lease.acquire"
        | "workspace.lease.release"
        | "workspace.lease.renew"
        | "workspace.promote"
        | "workspace.undo" => {
            let queries = is_plain_word(principal)
                .then(|| {
                    recovery_cmd(
                        format!("fos atlas query --agent {principal} --json"),
                        "Ask what the workspace log recorded for this principal. Do not send the call again before",
                    )
                })
                .into_iter()
                .collect();
            RecoveryPlan::Queries(queries)
        }

        // Sensitive reads that mutate state only by consuming an approval.
        "crash.open-harvest" | "service.token" => match approval_status() {
            Some(status) => RecoveryPlan::Queries(vec![status]),
            None => RecoveryPlan::NoQuery(
                "no query can tell whether this call ran, and without an approval it changes no server state",
            ),
        },
        _ if ctx.approval_op_id.is_some() => match approval_status() {
            Some(status) => RecoveryPlan::Queries(vec![status]),
            None => RecoveryPlan::Queries(Vec::new()),
        },

        // Never fall back silently to `fos op status` for an unknown method.
        _ => RecoveryPlan::NoQuery(
            "no query is known to settle this method; inspect plane state before repeating it",
        ),
    }
}

/// The primary settling command for a change whose reply was lost. The caller
/// has the key and the run id; the command does not repeat them. A principal
/// goes into it only when it needs no quoting.
pub fn recovery_query(principal: &str, method: &str, op_id: &str) -> Option<String> {
    match recovery_plan(principal, method, &RecoveryContext::default(), op_id) {
        RecoveryPlan::Queries(cmds) => cmds.into_iter().last().map(|c| c.command),
        RecoveryPlan::NoQuery(_) => None,
    }
}

/// The commands that get an approval for a request that was refused without one. `None` when the reply's words
/// cannot stand in a command line: each command is one line, and what is quoted in it is one argument.
pub fn how_to_ask(raw_envelope: &str, principal: &str, op_id: &str) -> Option<String> {
    let reply = parse_json(raw_envelope).ok()?;
    let effect = reply.get("error")?.get("evidence")?;
    let method = effect.get("effect_method")?.as_str()?;
    let args = effect.get("effect_args")?.as_str()?;
    let hides = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
            || matches!(
                c,
                '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            )
            || c >= '\u{e0000}'
    };
    let one_line = |text: &str| !text.chars().any(hides);
    if !(is_plain_word(method)
        && is_plain_word(op_id)
        && !principal.is_empty()
        && one_line(args)
        && one_line(principal))
    {
        return None;
    }
    let quoted = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
    let (args, who) = (quoted(args), quoted(principal));
    Some(format!(
        "\n1. ask: fos approval challenge ask-{op_id} {method} {args} 'how to undo it' {op_id} --actor {who} --ttl 600000\
         \n2. a person, at another terminal: fos approval vote ask-{op_id} --reviewer <name>\
         \n3. the same command again, with --require-approval ask-{op_id}"
    ))
}

/// The next-step commands in `error.fix`, each as `(command, rationale)`.
pub fn fixes_in(raw_envelope: &str) -> Vec<(String, String)> {
    let reply = parse_json(raw_envelope).ok();
    let Some(JsonVal::Arr(fixes)) = reply
        .as_ref()
        .and_then(|r| r.get("error"))
        .and_then(|e| e.get("fix"))
    else {
        return Vec::new();
    };
    fixes
        .iter()
        .filter_map(|item| {
            let cmd = item.get("command").and_then(JsonVal::as_str)?.trim();
            if cmd.is_empty() {
                return None;
            }
            let why = item
                .get("rationale")
                .and_then(JsonVal::as_str)
                .map(str::trim)
                .unwrap_or("");
            Some((cmd.to_string(), why.to_string()))
        })
        .collect()
}

/// What the plane warns of, a line each. A change can be done and have no receipt.
pub fn warnings_in(raw_envelope: &str) -> Vec<String> {
    let reply = parse_json(raw_envelope).ok();
    let Some(JsonVal::Arr(warnings)) = reply.as_ref().and_then(|r| r.get("warnings")) else {
        return Vec::new();
    };
    let line = |warning: &JsonVal| {
        let text = |name| warning.get(name).and_then(JsonVal::as_str);
        match (text("code"), text("message")) {
            (Some(code), Some(message)) => format!("warning: {code}: {message}"),
            _ => "warning: the plane sent one without a code and a message".to_string(),
        }
    };
    warnings.iter().map(line).collect()
}

/// A refusal that the shell itself gives, in the envelope of Appendix D.1.
pub fn refusal(
    code: &str,
    class: &str,
    message: &str,
    wrote: &str,
    retryable: bool,
    fix: Option<&str>,
) -> String {
    let fixes: Vec<RecoveryCommand> = fix
        .map(|command| recovery_cmd(command, "Ask what became of the change"))
        .into_iter()
        .collect();
    refusal_with_fixes(code, class, message, wrote, retryable, &fixes)
}

/// A refusal that the shell itself gives, with zero or more structured `error.fix` commands.
pub fn refusal_with_fixes(
    code: &str,
    class: &str,
    message: &str,
    wrote: &str,
    retryable: bool,
    fixes: &[RecoveryCommand],
) -> String {
    let fix: Vec<JsonVal> = fixes
        .iter()
        .map(|item| {
            JsonVal::obj(vec![
                ("command", JsonVal::s(&item.command)),
                ("rationale", JsonVal::s(&item.rationale)),
                ("effect", JsonVal::s("R0")),
                ("destructive", JsonVal::Bool(false)),
            ])
        })
        .collect();
    let unknown = JsonVal::obj(vec![
        ("state", JsonVal::s("Unknown")),
        ("reason", JsonVal::s("no reply of the plane")),
    ]);
    let meta = JsonVal::obj(vec![
        ("schema", JsonVal::s("fos.error.v1")),
        ("source", JsonVal::s("fos-sh")),
        ("anchor", unknown),
    ]);
    let error = JsonVal::obj(vec![
        ("code", JsonVal::s(code)),
        ("class", JsonVal::s(class)),
        ("message", JsonVal::s(message)),
        ("wrote", JsonVal::s(wrote)),
        ("retryable", JsonVal::Bool(retryable)),
        ("fix", JsonVal::Arr(fix)),
    ]);
    JsonVal::obj(vec![
        ("ok", JsonVal::Bool(false)),
        (
            "tool_version",
            JsonVal::s(concat!("fos-sh/", env!("CARGO_PKG_VERSION"))),
        ),
        ("data", JsonVal::Null),
        ("meta", meta),
        ("warnings", JsonVal::Arr(Vec::new())),
        ("commands", JsonVal::Arr(Vec::new())),
        ("error", error),
    ])
    .to_json_string()
}

impl fmt::Display for PlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotConnected => {
                f.write_str("connect via `fos-sh --nerve-sock <path>` or FOS_NERVE_SOCK")
            }
            Self::RequestTooLarge {
                encoded_bytes,
                limit,
            } => {
                let excess = encoded_bytes.saturating_sub(*limit);
                write!(
                    f,
                    "encoded request is {encoded_bytes} bytes ({excess} bytes over the {limit}-byte frame limit); nothing was sent"
                )
            }
            Self::SocketPathTooLong(err) => fmt::Display::fmt(err, f),
            Self::SessionStoreRefused(err) => fmt::Display::fmt(err, f),
            Self::BeforeDispatch(msg)
            | Self::BeforeDispatchDeadline(msg)
            | Self::BeforeDispatchIntegrity { detail: msg, .. }
            | Self::SessionIntroUncertain { detail: msg, .. }
            | Self::Transport(msg)
            | Self::DeadlineExceeded(msg) => f.write_str(msg),
            // What the peer sent instead is its text, not ours.
            Self::MismatchedRequestId { expected, .. } => {
                write!(f, "MISMATCHED_REQUEST_ID: expected `{expected}`")
            }
            Self::ProtocolViolation(msg) | Self::MalformedReply(msg) => {
                write!(f, "MALFORMED_REPLY: {msg}")
            }
            Self::Remote { code, message, .. } => write!(f, "{code}: {message}"),
        }
    }
}

// Request IDs are transport-local. A receipt must also describe this actor,
// run, exact request and the full bounded output set, including on cold reads.
fn valid_swarm_receipt(data: &JsonVal, request: &JsonVal, actor: &str, status: bool) -> bool {
    let Some(args) = request.get("args") else {
        return false;
    };
    let Some(id) = args.get("run_id").and_then(JsonVal::as_str) else {
        return false;
    };
    let number = |field| data.get(field).and_then(JsonVal::as_i64);
    let flag = |field| data.get(field).and_then(JsonVal::as_bool);
    let (Some(agents @ 2..=12), Some(budget @ 4..), Some(undo), Some(replayed)) = (
        number("agent_count"),
        number("per_agent_budget"),
        flag("undone"),
        flag("replayed"),
    ) else {
        return false;
    };
    let (Some(first), Some(second), Some(before), Some(head)) = (
        number("fence_token_1"),
        number("fence_token_2"),
        number("before_witness_seq"),
        number("witness_head_seq"),
    ) else {
        return false;
    };
    let Some(files) = data.get("files_written").and_then(JsonVal::as_array) else {
        return false;
    };
    let Some(intent) = before.checked_add(1) else {
        return false;
    };
    let bound = if status {
        replayed
    } else {
        args.get("agents") == Some(&JsonVal::Int(agents))
            && args.get("per_agent_budget").and_then(JsonVal::as_i64) == Some(budget)
            && args.get("undo") == Some(&JsonVal::Bool(undo))
    };
    let min_steps = 5 * agents + 9 + if undo { 2 * (agents + 2) } else { 0 };
    let Some(min_head) = intent.checked_add(1 + min_steps) else {
        return false;
    };
    let exact_keys = matches!(data, JsonVal::Obj(fields) if fields.len() == 13);
    let valid_op_id = data
        .get("op_id")
        .and_then(JsonVal::as_str)
        .and_then(|op| op.strip_prefix(&format!("op-swarm-{id}-")))
        .is_some_and(|suffix| {
            suffix == intent.to_string()
                || suffix.strip_prefix('h').is_some_and(|hex| {
                    hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
        });
    bound
        && exact_keys
        && data.get("swarm_run_id").and_then(JsonVal::as_str) == Some(id)
        && data.get("actor").and_then(JsonVal::as_str) == Some(actor)
        && valid_op_id
        && before >= 2
        && head >= min_head
        && first > 0
        && second > first
        && flag("lease_conflict_verified") == Some(true)
        && files.len() == agents as usize + 1
        && files[0] == JsonVal::s(&format!("swarm/{id}/shared.txt"))
        && (1..=agents)
            .all(|i| files[i as usize] == JsonVal::s(&format!("swarm/{id}/agent-{i}.txt")))
}

fn normalize_rel_path(rel: &str) -> Option<String> {
    if rel.is_empty() || rel.contains('\0') || rel.contains('\\') {
        return None;
    }
    let mut parts = Vec::new();
    for comp in Path::new(rel).components() {
        match comp {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_str()?),
            _ => return None,
        }
    }
    if parts.is_empty() {
        return None;
    }
    Some(parts.join("/"))
}

fn valid_edit_receipt(data: &JsonVal, request: &JsonVal, actor: &str, status: bool) -> bool {
    let Some(args) = request.get("args") else {
        return false;
    };
    if !status && args.get("dry_run") == Some(&JsonVal::Bool(true)) {
        let Some(req_path) = args
            .get("path")
            .and_then(JsonVal::as_str)
            .and_then(normalize_rel_path)
        else {
            return false;
        };
        let req_cost = args.get("cost").and_then(JsonVal::as_i64).unwrap_or(1);
        let Some(effect) = data.get("effect") else {
            return false;
        };
        let Some(details) = effect.get("details") else {
            return false;
        };
        let path = details.get("path").and_then(|v| {
            if v.get("state").and_then(JsonVal::as_str) != Some("Known") {
                return None;
            }
            let u = v.get("value")?;
            let origin_ok = u
                .get("origin")
                .and_then(JsonVal::as_str)
                .is_some_and(|s| !s.is_empty());
            let label_ok = u
                .get("label")
                .and_then(JsonVal::as_str)
                .is_some_and(|s| !s.is_empty());
            if !origin_ok || !label_ok {
                return None;
            }
            u.get("untrusted").and_then(JsonVal::as_str)
        });
        let would_spend_ok = details
            .get("would_spend")
            .is_none_or(|w| w.as_i64() == Some(req_cost));
        let (
            Some(dry_run),
            Some(needs_approval),
            Some(eff_method),
            Some(eff_target),
            Some(agent),
            Some(path),
            Some(seq),
            Some(cost),
            Some(charged),
            Some(avail),
        ) = (
            data.get("dry_run").and_then(JsonVal::as_bool),
            data.get("needs_approval").and_then(JsonVal::as_bool),
            effect.get("method").and_then(JsonVal::as_str),
            effect.get("target").and_then(JsonVal::as_str),
            details.get("agent").and_then(JsonVal::as_str),
            path,
            details.get("witness_seq").and_then(JsonVal::as_i64),
            details.get("cost").and_then(JsonVal::as_i64),
            details.get("charged").and_then(JsonVal::as_i64),
            details
                .get("budget_available_after")
                .and_then(JsonVal::as_i64),
        )
        else {
            return false;
        };
        return dry_run
            && !needs_approval
            && eff_method == "workspace.edit"
            && eff_target == req_path
            && agent == actor
            && path == req_path
            && seq >= 0
            && cost == req_cost
            && would_spend_ok
            && cost >= 0
            && charged == 0
            && avail >= 0;
    }
    let (
        Some(op_id),
        Some(agent),
        Some(path),
        Some(seq),
        Some(cost),
        Some(charged),
        Some(avail),
        Some(replayed),
    ) = (
        data.get("op_id").and_then(JsonVal::as_str),
        data.get("agent").and_then(JsonVal::as_str),
        data.get("path").and_then(JsonVal::as_str),
        data.get("witness_seq").and_then(JsonVal::as_i64),
        data.get("cost").and_then(JsonVal::as_i64),
        data.get("charged").and_then(JsonVal::as_i64),
        data.get("budget_available_after").and_then(JsonVal::as_i64),
        data.get("replayed").and_then(JsonVal::as_bool),
    )
    else {
        return false;
    };
    let bound = if status {
        replayed && !path.is_empty()
    } else {
        let Some(req_path) = args
            .get("path")
            .and_then(JsonVal::as_str)
            .and_then(normalize_rel_path)
        else {
            return false;
        };
        let req_cost = args.get("cost").and_then(JsonVal::as_i64).unwrap_or(1);
        path == req_path && cost == req_cost
    };
    bound
        && !op_id.is_empty()
        && agent == actor
        && seq >= 3
        && cost >= 0
        && avail >= 0
        && charged == if replayed { 0 } else { cost }
}

/// Strict `request_id`-correlating Unix socket client for `hosted-plane` `nerve.sock`.
#[derive(Clone, Debug)]
pub struct PlaneClient {
    sock_path: PathBuf,
    client_tag: u64,
    next_req: Arc<AtomicU64>,
    next_op: Arc<AtomicU64>,
    last_op: String,
    heard: bool,
    lost_reply: bool,
    /// Of a person who approves something. An agent's is in a file.
    own_session: Option<PlaneSession>,
    /// For the requests from now on.
    pub deadline: Deadline,
}

impl PlaneClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            client_tag: unique(),
            next_req: Arc::new(AtomicU64::new(1)),
            next_op: Arc::new(AtomicU64::new(1)),
            last_op: String::new(),
            heard: false,
            lost_reply: false,
            own_session: None,
            deadline: Deadline::default(),
        }
    }

    /// For a person at a terminal, at the socket beside this one.
    pub fn for_a_person(&self) -> io::Result<Self> {
        let mut client = Self::new(self.sock_path.with_file_name(OPERATOR_SOCK));
        client.deadline = self.deadline;
        client.own_session = Some(PlaneSession::unsaved()?);
        Ok(client)
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// The name of the operation that was asked for last. Empty if that request was never sent.
    pub fn last_op_id(&self) -> &str {
        &self.last_op
    }

    /// Whether the plane may have opened a session for this client.
    pub fn was_heard(&self) -> bool {
        self.heard
    }

    /// Whether the most recent call lost its reply (timeout or broken transport).
    pub fn had_lost_reply(&self) -> bool {
        self.lost_reply
    }

    /// End an unsaved person session if the plane may have heard its introduction, without
    /// ever sending `session.register` to open a new session just to close it.
    pub fn end_person_session(&mut self, principal: &str) {
        if !self.heard {
            return;
        }
        let secret = self.own_session.as_ref().and_then(PlaneSession::secret);
        let op_seq = self.next_op.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let op_id = format!("fos-sh-op-{pid}-{}-{op_seq}", self.client_tag);
        // The session of a person is written nowhere, so no file names another socket.
        drop(self.exchange(
            None,
            principal,
            secret,
            &op_id,
            "session.end",
            JsonVal::obj(vec![]),
        ));
    }

    /// The secret of a session of `principal` that the server knows, for a program
    /// that speaks to the server itself.
    pub fn secret_for(&mut self, principal: &str) -> Result<String, PlaneError> {
        let (_, secret) = self.call_with_secret(principal, "service.list", JsonVal::obj(vec![]))?;
        secret.ok_or_else(|| PlaneError::BeforeDispatch("the session was not kept".into()))
    }

    pub fn call(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<PlaneReply, PlaneError> {
        self.call_with_secret(principal, method, args)
            .map(|(reply, _)| reply)
    }

    fn call_with_secret(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<(PlaneReply, Option<String>), PlaneError> {
        check_unix_socket_path(&self.sock_path).map_err(PlaneError::SocketPathTooLong)?;
        let op_seq = self.next_op.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let op_id = format!("fos-sh-op-{pid}-{}-{op_seq}", self.client_tag);
        self.last_op.clear();

        // The name of a caller is also the name of the file with their secret. One that fits in
        // no request is no fault of that file.
        let next_seq = self.next_req.load(Ordering::Relaxed);
        let (_, _, bare_wire) =
            self.encode_request(next_seq, principal, None, &op_id, method, args.clone());
        if bare_wire.len() > MAX_FRAME_BYTES {
            return Err(PlaneError::RequestTooLarge {
                encoded_bytes: bare_wire.len(),
                limit: MAX_FRAME_BYTES,
            });
        }
        let unsent = |what: &str, e: &dyn fmt::Display| {
            PlaneError::BeforeDispatch(format!("{what} {}: {e}", self.sock_path.display()))
        };
        let map_session_err = |what: &str, e: io::Error| {
            if let Some(too_long) = socket_path_too_long(&e) {
                PlaneError::SocketPathTooLong(too_long.clone())
            } else if let Some(refused) = session_store_refused(&e) {
                PlaneError::SessionStoreRefused(refused.clone())
            } else {
                unsent(what, &e)
            }
        };
        let mut session = match &self.own_session {
            Some(own) => own.clone(),
            None => PlaneSession::of(&self.sock_path, principal)
                .map_err(|e| map_session_err("connect", e))?,
        };
        if method == "session.register" {
            session.register_as(args.get("read_only") == Some(&JsonVal::Bool(true)));
        }
        if session.secret().is_none() {
            // A caller without a saved session will resend with a 76-byte session secret
            // (`fos-session-` + 64 hex chars) after `session.register`; refuse before opening
            // any socket or registering a session if that authenticated frame will not fit.
            const SESSION_SECRET_PLACEHOLDER: &str =
                "fos-session-0000000000000000000000000000000000000000000000000000000000000000";
            let projected_seq = self.next_req.load(Ordering::Relaxed).saturating_add(2);
            let (_, _, projected_wire) = self.encode_request(
                projected_seq,
                principal,
                Some(SESSION_SECRET_PLACEHOLDER),
                &op_id,
                method,
                args.clone(),
            );
            if projected_wire.len() > MAX_FRAME_BYTES {
                return Err(PlaneError::RequestTooLarge {
                    encoded_bytes: projected_wire.len(),
                    limit: MAX_FRAME_BYTES,
                });
            }
        }
        let resolved_target = session.socket().map(Path::to_path_buf);
        let target_sock = resolved_target
            .clone()
            .unwrap_or_else(|| self.sock_path.clone());
        check_unix_socket_path(&target_sock).map_err(PlaneError::SocketPathTooLong)?;
        self.last_op.clone_from(&op_id);
        self.lost_reply = false;
        loop {
            let secret = session.secret();
            let reply = self.exchange(
                resolved_target.as_deref(),
                principal,
                secret,
                &op_id,
                method,
                args.clone(),
            );
            let code = match &reply {
                Err(PlaneError::RequestTooLarge { .. }) => {
                    // Nothing was sent, so there is no operation of this name.
                    self.last_op.clear();
                    None
                }
                Err(PlaneError::Remote { code, .. }) => Some(code.as_str()),
                _ => None,
            };
            let next = match session.after(code) {
                Ok(next) => next,
                Err(e) => {
                    self.last_op.clear();
                    return Err(map_session_err("a session with", e));
                }
            };
            if next == Next::Answer {
                let session_absent = matches!(
                    code,
                    Some(
                        "SESSION_UNKNOWN"
                            | "SESSION_REQUIRED"
                            | "SESSION_EXPIRED"
                            | "SESSION_ENDED"
                    )
                );
                let kept_secret = session.secret().map(str::to_string);
                if !session_absent {
                    match reply {
                        Ok(rep) => {
                            self.heard = true;
                            if method == "session.register" {
                                let kept = session.registered();
                                kept.map_err(|e| map_session_err("a session with", e))?;
                            }
                            return Ok((rep, kept_secret));
                        }
                        Err(err @ PlaneError::Remote { .. }) => {
                            self.heard = true;
                            return Err(err);
                        }
                        Err(err) if err.after_dispatch() => {
                            self.lost_reply = true;
                            if self.own_session.is_none() {
                                self.heard = true;
                                return Err(err);
                            }
                            if !self.heard {
                                // This unsaved session has never been introduced with
                                // `session.register`, so the plane cannot have accepted
                                // the request or opened a session for it.
                                self.last_op.clear();
                                return Err(match err {
                                    PlaneError::DeadlineExceeded(detail) => {
                                        PlaneError::BeforeDispatchDeadline(format!(
                                            "a session with {}: {detail}; nothing was changed",
                                            self.sock_path.display()
                                        ))
                                    }
                                    PlaneError::Transport(detail) => {
                                        PlaneError::BeforeDispatch(format!(
                                            "a session with {}: {detail}; nothing was changed",
                                            self.sock_path.display()
                                        ))
                                    }
                                    PlaneError::MismatchedRequestId { expected, .. } => {
                                        PlaneError::BeforeDispatchIntegrity {
                                            code: "MISMATCHED_REQUEST_ID",
                                            detail: format!(
                                                "a session with {}: expected request_id `{expected}`; nothing was changed",
                                                self.sock_path.display()
                                            ),
                                        }
                                    }
                                    PlaneError::ProtocolViolation(msg)
                                    | PlaneError::MalformedReply(msg) => {
                                        PlaneError::BeforeDispatchIntegrity {
                                            code: "MALFORMED_REPLY",
                                            detail: format!(
                                                "a session with {}: {msg}; nothing was changed",
                                                self.sock_path.display()
                                            ),
                                        }
                                    }
                                    other => unsent("a session with", &other),
                                });
                            }
                            return Err(err);
                        }
                        Err(err) => return Err(err),
                    }
                }
                return reply.map(|rep| (rep, kept_secret));
            }
            let own_op = format!("fos-sh-session-{:016x}", unique());
            let limit = session
                .read_only()
                .then_some(("read_only", JsonVal::Bool(true)));
            let reg_args = JsonVal::obj(limit.into_iter().collect());
            let secret = session.secret();
            let known = self.exchange(
                resolved_target.as_deref(),
                principal,
                secret,
                &own_op,
                "session.register",
                reg_args,
            );
            match known {
                Ok(_) => {
                    self.heard = true;
                }
                Err(refused @ PlaneError::Remote { .. }) => {
                    self.last_op.clear();
                    return Err(refused);
                }
                Err(
                    err @ (PlaneError::RequestTooLarge { .. } | PlaneError::SocketPathTooLong(_)),
                ) => {
                    self.last_op.clear();
                    return Err(err);
                }
                // Only the introduction was sent, not the request itself, though the plane
                // may have opened a session that remains open.
                Err(lost) if lost.after_dispatch() => {
                    self.heard = true;
                    self.lost_reply = true;
                    self.last_op.clear();
                    let (cause_code, detail) = match lost {
                        PlaneError::DeadlineExceeded(detail) => ("DEADLINE_EXCEEDED", detail),
                        PlaneError::Transport(detail) => ("TRANSPORT_INTERRUPTED", detail),
                        PlaneError::MismatchedRequestId { expected, .. } => (
                            "MISMATCHED_REQUEST_ID",
                            format!("expected request_id `{expected}`"),
                        ),
                        PlaneError::ProtocolViolation(msg) | PlaneError::MalformedReply(msg) => {
                            ("MALFORMED_REPLY", msg)
                        }
                        other => ("TRANSPORT_INTERRUPTED", other.to_string()),
                    };
                    return Err(PlaneError::SessionIntroUncertain {
                        principal: principal.to_string(),
                        detail: format!(
                            "{cause_code}: a session with {}: {detail}; the request was not sent, though a session may remain open",
                            self.sock_path.display()
                        ),
                    });
                }
                Err(lost) => {
                    self.last_op.clear();
                    return Err(PlaneError::BeforeDispatch(format!(
                        "a session with {}: {lost}; nothing was changed",
                        self.sock_path.display()
                    )));
                }
            }
        }
    }

    fn encode_request(
        &self,
        req_seq: u64,
        principal: &str,
        secret: Option<&str>,
        op_id: &str,
        method: &str,
        args: JsonVal,
    ) -> (String, JsonVal, String) {
        let pid = std::process::id();
        let req_id = format!("fos-sh-req-{pid}-{}-{req_seq}", self.client_tag);
        let mut req = vec![
            ("request_id", JsonVal::s(&req_id)),
            ("surface", JsonVal::s("fos")),
            ("principal", JsonVal::s(principal)),
            ("tool_participating", JsonVal::Bool(true)),
            ("op_id", JsonVal::s(op_id)),
            ("method", JsonVal::s(method)),
            ("deadline_ms", JsonVal::Int(self.deadline.ms().into())),
            ("args", args),
        ];
        req.extend(secret.map(|secret| ("session", JsonVal::s(secret))));
        let req = JsonVal::obj(req);
        let mut wire = req.to_json_string();
        wire.push('\n');
        (req_id, req, wire)
    }

    /// Send one request and read its reply. `target` is the socket that the session file
    /// names, if it names one.
    fn exchange(
        &self,
        target: Option<&Path>,
        principal: &str,
        secret: Option<&str>,
        op_id: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<PlaneReply, PlaneError> {
        let sock = target.unwrap_or(&self.sock_path);
        check_unix_socket_path(sock).map_err(PlaneError::SocketPathTooLong)?;
        let req_seq = self.next_req.fetch_add(1, Ordering::Relaxed);
        let (req_id, req, wire) =
            self.encode_request(req_seq, principal, secret, op_id, method, args);
        if wire.len() > MAX_FRAME_BYTES {
            return Err(PlaneError::RequestTooLarge {
                encoded_bytes: wire.len(),
                limit: MAX_FRAME_BYTES,
            });
        }

        let mut stream = if self.own_session.is_some() {
            UnixStream::connect(sock).map_err(|e| {
                PlaneError::BeforeDispatch(format!("connect {}: {e}", sock.display()))
            })?
        } else {
            connect_agent_socket(sock, target).map_err(|e| {
                if let Some(too_long) = socket_path_too_long(&e) {
                    PlaneError::SocketPathTooLong(too_long.clone())
                } else {
                    PlaneError::BeforeDispatch(format!("connect {}: {e}", sock.display()))
                }
            })?
        };
        stream
            .set_read_timeout(Some(self.deadline.patience()))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .map_err(|e| PlaneError::BeforeDispatch(format!("no time limit: {e}")))?;

        stream
            .write_all(wire.as_bytes())
            .map_err(|e| PlaneError::Transport(format!("write failed: {e}")))?;
        stream
            .flush()
            .map_err(|e| PlaneError::Transport(format!("flush failed: {e}")))?;

        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        let n = reader
            .by_ref()
            .take((MAX_REPLY_FRAME_BYTES + 1) as u64)
            .read_line(&mut line)
            .map_err(|e| match e.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
                    PlaneError::DeadlineExceeded(format!(
                        "deadline exceeded waiting for reply after {}ms: {e}",
                        self.deadline.ms()
                    ))
                }
                _ => PlaneError::Transport(format!("read failed: {e}")),
            })?;
        if n > MAX_REPLY_FRAME_BYTES {
            return Err(PlaneError::Transport(
                "nerve.sock reply exceeded MAX_REPLY_FRAME_BYTES".into(),
            ));
        }
        if n == 0 || !line.ends_with('\n') {
            return Err(PlaneError::Transport(
                "peer closed nerve.sock before sending complete reply".into(),
            ));
        }
        let trimmed = line.trim().to_string();
        let parsed = parse_json(&trimmed).map_err(PlaneError::MalformedReply)?;

        let observed = parsed
            .get("meta")
            .and_then(|m| m.get("request_id"))
            .and_then(JsonVal::as_str)
            .unwrap_or("<missing>")
            .to_string();
        if observed != req_id {
            return Err(PlaneError::MismatchedRequestId {
                expected: req_id,
                observed,
            });
        }

        let status_contract = matches!(method, "workspace.swarm.status" | "workspace.edit.status");
        let contract_err = |msg: String| {
            if status_contract {
                PlaneError::ProtocolViolation(msg)
            } else {
                PlaneError::MalformedReply(msg)
            }
        };

        let posture = match parsed
            .get("meta")
            .and_then(|m| m.get("posture").or_else(|| m.get("mediation_posture")))
        {
            None | Some(JsonVal::Null) => String::new(),
            Some(JsonVal::Str(s)) if !s.is_empty() => s.clone(),
            Some(_) => {
                return Err(contract_err(
                    "reply `meta.posture` must be a non-empty string".into(),
                ));
            }
        };

        let ok = parsed.get("ok").and_then(JsonVal::as_bool);
        let swarm = matches!(method, "workspace.swarm.run" | "workspace.swarm.status");
        let edit_op = matches!(method, "workspace.edit" | "workspace.edit.status");
        if swarm || edit_op {
            let metadata = |key| parsed.get("meta").and_then(|m| m.get(key));
            if !line.ends_with('\n')
                || metadata("embedding").and_then(JsonVal::as_str) != Some("Hosted")
                || metadata("adapter").and_then(JsonVal::as_str) != Some("unix-domain-socket")
                || metadata("surface").and_then(JsonVal::as_str) != Some("fos")
                || metadata("kernel_fencing").and_then(JsonVal::as_bool) != Some(false)
                || metadata("posture").and_then(JsonVal::as_str) != Some("COOPERATIVE_GATE")
                || (ok == Some(true) && parsed.get("error").is_some())
                || (ok == Some(false)
                    && (parsed
                        .get("data")
                        .is_some_and(|data| *data != JsonVal::Null)
                        || parsed
                            .get("error")
                            .and_then(|e| e.get("message"))
                            .and_then(JsonVal::as_str)
                            .is_none()))
            {
                let msg = if swarm {
                    "invalid swarm envelope"
                } else {
                    "invalid edit envelope"
                };
                return Err(contract_err(msg.into()));
            }
        }
        if ok.is_none() {
            return Err(contract_err("missing result disposition".into()));
        }
        if ok == Some(false) {
            let error = |field| {
                let value = parsed.get("error").and_then(|e| e.get(field));
                let text = value.and_then(JsonVal::as_str).map(String::from);
                text.ok_or_else(|| contract_err(format!("missing error {field}")))
            };
            let (code, class) = (error("code")?, error("class")?);
            if CLASSES.iter().all(|(name, _)| *name != class) {
                return Err(contract_err(format!("unknown error class `{class}`")));
            }
            let message = parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(JsonVal::as_str)
                .unwrap_or("hosted plane refused operation")
                .to_string();
            return Err(PlaneError::Remote {
                code,
                class,
                message,
                raw_envelope: trimmed,
            });
        }

        let data = parsed
            .get("data")
            .cloned()
            .ok_or_else(|| contract_err("missing data payload".into()))?;
        if swarm && !valid_swarm_receipt(&data, &req, principal, method == "workspace.swarm.status")
        {
            return Err(contract_err("inconsistent swarm receipt".into()));
        }
        if edit_op && !valid_edit_receipt(&data, &req, principal, method == "workspace.edit.status")
        {
            return Err(contract_err("inconsistent edit receipt".into()));
        }
        Ok(PlaneReply {
            raw_envelope: trimmed,
            request_id: observed,
            posture,
            data,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::os::unix::net::UnixListener;
    use std::thread;

    /// What a `fos` command does when the plane answers its request with `reply`.
    /// `{}` stands for the id of the request, and `{args}` for its arguments as a
    /// text, and `{deadline}` for its deadline. None closes the connection.
    fn answered(command: &str, reply: Option<&str>) -> (i32, String, String) {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let dir = PathBuf::from(format!("/tmp/fos-sh-exit-{}-{n}", std::process::id()));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("nerve.sock")).unwrap();
        let mut shell = crate::exec::ShellState::new();
        shell.set_nerve_socket(dir.join("nerve.sock"));
        let reply = reply.map(String::from);
        let plane = thread::spawn(move || {
            let (mut conn, _) = listener.accept().unwrap();
            let mut line = String::new();
            let mut request = BufReader::new(conn.try_clone().unwrap());
            request.read_line(&mut line).unwrap();
            let request = parse_json(line.trim()).unwrap();
            let id = request.get("request_id").and_then(JsonVal::as_str).unwrap();
            let args = request.get("args").unwrap().to_json_string();
            let args = JsonVal::s(&args).to_json_string();
            let deadline = request.get("deadline_ms").unwrap().to_json_string();
            if let Some(reply) = reply {
                let reply = reply.replace("{deadline}", &deadline);
                let reply = reply.replace("{}", id).replace("\"{args}\"", &args);
                let line = format!("{reply}\n");
                conn.write_all(line.as_bytes()).unwrap();
            }
        });
        let done = shell.eval_script(command).unwrap();
        plane.join().unwrap();
        std::fs::remove_file(dir.join("nerve.sock")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
        (done.exit_code, done.stdout, done.stderr)
    }

    #[test]
    fn fos_zckc7_5_the_class_of_a_refusal_is_the_exit_code() {
        let refused = |class: &str| {
            let error = format!(r#""error":{{"code":"ANY","class":"{class}","message":"no"}}"#);
            format!(r#"{{"ok":false,"data":null,"meta":{{"request_id":"{{}}"}},{error}}}"#)
        };
        for (class, exit) in CLASSES {
            let (code, out, err) = answered("fos service list", Some(&refused(class)));
            assert_eq!((code, out.as_str(), err.as_str()), (exit, "", "ANY: no\n"));
        }
        let (code, out, _) = answered("fos service list --json", Some(&refused("denied")));
        let shown = parse_json(out.trim()).unwrap();
        let class = shown.get("error").and_then(|e| e.get("class")).cloned();
        assert_eq!((code, class), (5, Some(JsonVal::s("denied"))));
        // A class that is not in the dictionary, and a refusal without one, break the
        // Appendix D.2 contract: exit 14 (`integrity`) on reads, exit 11 (`OUTCOME_UNKNOWN`)
        // on mutating commands.
        let (code, _, err) = answered("fos service list", Some(&refused("new")));
        assert_eq!(code, 14, "{err}");
        let (code, ..) = answered("fos service stop example", Some(&refused("new")));
        assert_eq!(code, 11);
        let bare = r#"{"ok":false,"meta":{"request_id":"{}"},"error":{"code":"ANY"}}"#;
        assert_eq!(answered("fos service list", Some(bare)).0, 14);
    }

    /// The arguments that the plane gets from this command.
    fn sent(command: &str) -> JsonVal {
        let echo = r#"{"ok":false,"meta":{"request_id":"{}"},"error":{"code":"ANY","class":"denied","message":"{args}"}}"#;
        let (code, out, err) = answered(command, Some(echo));
        assert_eq!((code, out.as_str()), (5, ""), "{command}: {err}");
        let args = err.strip_prefix("ANY: ").unwrap().trim();
        parse_json(args).unwrap()
    }

    #[test]
    fn fos_zckc7_6_a_refusal_says_how_to_get_an_approval() {
        let refused = r#"{"ok":false,"meta":{"request_id":"{}"},"error":{"code":"APPROVAL_REQUIRED","class":"challenge","message":"no","evidence":{"effect_method":"service.stop","effect_args":"{\"name\":\"it's; $(b)\"}"}}}"#;
        let (code, out, err) = answered("fos service stop svc", Some(refused));
        assert_eq!((code, out.as_str()), (91, ""));
        let lines: Vec<_> = err.lines().collect();
        let [first, ask, vote, again] = lines[..] else {
            panic!("{err}")
        };
        assert_eq!(first, "APPROVAL_REQUIRED: no");
        let name = again.rsplit(' ').next().unwrap();
        assert!(name.starts_with("ask-fos-sh-op-"), "{again}");
        assert!(vote.ends_with(&format!("fos approval vote {name} --reviewer <name>")));
        // The command to ask with is one request, whatever the arguments hold.
        let asked = sent(ask.strip_prefix("1. ask: ").unwrap());
        let text = |key: &str| asked.get(key).and_then(JsonVal::as_str);
        assert_eq!(text("operation_id"), Some(name));
        assert_eq!(text("effect_method"), Some("service.stop"));
        assert_eq!(text("effect_args"), Some(r#"{"name":"it's; $(b)"}"#));
    }

    #[test]
    fn fos_zckc7_6_no_advice_from_words_that_are_no_command_line() {
        let refusal = |method: &str, args: &str| {
            let evidence = JsonVal::obj(vec![
                ("effect_method", JsonVal::s(method)),
                ("effect_args", JsonVal::s(args)),
            ]);
            let error = JsonVal::obj(vec![("evidence", evidence)]);
            let mut reply = String::new();
            JsonVal::obj(vec![("error", error)]).write_json(&mut reply);
            reply
        };
        let good = refusal("service.stop", r#"{"name":"web"}"#);
        assert!(how_to_ask(&good, "ann", "op-1").is_some());
        for (reply, who, op_id) in [
            (refusal("service.stop; touch x", "{}"), "ann", "op-1"),
            (refusal("$(touch x)", "{}"), "ann", "op-1"),
            (refusal("--full", "{}"), "ann", "op-1"),
            (refusal("", "{}"), "ann", "op-1"),
            (refusal("service.stop", "{}\n2. touch x"), "ann", "op-1"),
            (good.clone(), "ann\ntouch x", "op-1"),
            (good.clone(), "ann", "op-1; touch x"),
        ] {
            assert_eq!(
                how_to_ask(&reply, who, op_id),
                None,
                "{reply} {who} {op_id}"
            );
        }
    }

    #[test]
    fn fos_zckc7_6_every_command_can_name_an_approval() {
        for command in [
            "fos promote b",
            "fos undo",
            "fos config rollback 0",
            "fos secret revoke s",
        ] {
            let named = |args: &JsonVal| args.get("approval_op_id").cloned();
            assert_eq!(named(&sent(command)), None, "{command}");
            let args = sent(&format!("{command} --require-approval ap"));
            assert_eq!(named(&args), Some(JsonVal::s("ap")), "{command}");
        }
        let run = |command: &str| {
            let done = crate::exec::ShellState::new().eval_script(command).unwrap();
            (done.exit_code, done.stderr)
        };
        let (code, err) = run("fos undo --require-approval");
        assert_eq!(code, 2, "{err}");
        // This one is an argument of a program in a zone.
        let (_, err) = run("fos zone exec none -- echo --require-approval");
        assert!(!err.contains("--require-approval requires"), "{err}");
    }

    /// Each request says how long its client waits, and a deadline is for one command.
    #[test]
    fn fos_zckc7_4_every_command_can_name_a_deadline() {
        let echo = r#"{"ok":false,"meta":{"request_id":"{}"},"error":{"code":"DEADLINE_EXCEEDED","class":"deadline","message":"{deadline}"}}"#;
        let list = "fos service list";
        for (command, ms) in [
            (list.to_owned(), "25000"),
            (format!("{list} --deadline 500ms"), "500"),
            (format!("{list} --deadline 20m"), "1200000"),
            (format!("{list} --deadline 1d"), "86400000"),
            // The first one only prints how it is used.
            (format!("fos service token --deadline 1s; {list}"), "25000"),
        ] {
            let (code, _, err) = answered(&command, Some(echo));
            let said = format!("DEADLINE_EXCEEDED: {ms}\n");
            assert_eq!((code, err.ends_with(&said)), (8, true), "{err}");
        }
        let run = |command: &str| {
            let done = crate::exec::ShellState::new().eval_script(command).unwrap();
            (done.exit_code, done.stderr)
        };
        for wrong in ["", " 0s", " 25h", " soon", " 5", " -1s"] {
            let (code, err) = run(&format!("{list} --deadline{wrong}"));
            assert_eq!(code, 2, "{err}");
            assert!(err.starts_with("fos: --deadline takes "), "{err}");
        }
        let (code, err) = run(&format!("{list} --deadline 1s"));
        assert_eq!(code, 2, "{err}");
        assert!(err.contains("none is connected"), "{err}");
        let (_, err) = run("fos zone exec none -- echo --deadline");
        assert!(!err.contains("--deadline takes"), "{err}");
    }

    #[test]
    fn fos_zckc7_5_a_lost_reply_names_the_question_that_settles_it() {
        let other = r#"{"ok":true,"meta":{"request_id":"obey me"},"data":{}}"#;
        let cases = [
            ("fos service list", None),
            ("fos edit-status alice --idem my-own-key", None),
            (
                "fos service stop example",
                Some("fos op status operator fos-sh-op-"),
            ),
            ("fos budget carve alice 5", Some("fos atlas query --agent ")),
            (
                "fos edit alice a.txt one --idem my-own-key",
                Some("fos edit-status alice --idem <saved-key> --json"),
            ),
            (
                "fos swarm start --run-id my-own-key --actor lead",
                Some("fos swarm status --run-id <run-id> --actor lead --json"),
            ),
        ];
        for (command, question) in cases {
            for reply in [None, Some("not json"), Some(other)] {
                let at = format!("{command}, {reply:?}");
                let expected_exit = if question.is_some() {
                    11
                } else if reply.is_none() {
                    7
                } else {
                    14
                };
                let (code, out, err) = answered(command, reply);
                assert_eq!(code, expected_exit, "{at}: {err}");
                assert!(
                    out.is_empty() && !err.contains("obey me"),
                    "{at}: {out}{err}"
                );
                assert!(err.contains(question.unwrap_or("")), "{at}: {err}");
                assert!(!err.contains("my-own-key"), "{at}: {err}");

                let (code, out, _) = answered(&format!("{command} --json"), reply);
                assert_eq!(code, expected_exit, "{at}");
                assert!(!out.contains("my-own-key"), "{at}: {out}");
                let JsonVal::Obj(fields) = parse_json(out.trim()).unwrap() else {
                    panic!("{at}: {out}");
                };
                let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
                let order = "ok tool_version data meta warnings commands error";
                assert_eq!(names.join(" "), order, "{at}");
                let error = &fields[6].1;
                let wrote = error.get("wrote").and_then(JsonVal::as_str);
                let again = error.get("retryable").and_then(JsonVal::as_bool);
                let fix = error.get("fix").and_then(JsonVal::as_array).unwrap();
                let named = fix.first().and_then(|c| c.get("command")?.as_str());
                if let Some(question) = question {
                    assert_eq!((wrote, again), (Some("unknown"), Some(false)), "{at}");
                    assert!(named.unwrap().starts_with(question), "{at}: {named:?}");
                } else {
                    let expected_retry = reply.is_none();
                    assert_eq!((wrote, again), (Some("none"), Some(expected_retry)), "{at}");
                    assert_eq!(named, None, "{at}");
                }
            }
        }
        // A name that would need quotes goes into no command.
        for hostile in ["a b", "a;b", "$(a)", "-a", ""] {
            assert_eq!(recovery_query(hostile, "service.stop", "op"), None);
        }
    }

    #[test]
    fn fos_zckc7_25_a_warning_of_the_plane_is_a_line() {
        let said = |warnings: &str| warnings_in(&format!(r#"{{"ok":true,"warnings":{warnings}}}"#));
        let unreadable = "warning: the plane sent one without a code and a message";
        assert_eq!(
            said(r#"[{"code":"A","message":"one"},"two",{"message":"three"}]"#),
            ["warning: A: one", unreadable, unreadable]
        );
        for none in ["[]", "null", "{}"] {
            assert!(said(none).is_empty(), "{none}");
        }
    }

    #[test]
    fn plane_client_enforces_request_id_correlation_and_error_envelopes() {
        // An exported build's TMPDIR can be longer than sockaddr_un.sun_path.
        // Create an exclusive private directory even on a shared worker.
        let dir = Path::new("/tmp").join(format!(
            "fos-sh-plane-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock = dir.join("nerve.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        let srv = thread::spawn(move || {
            let mut seen_req_ids = std::collections::BTreeSet::new();
            let mut seen_op_ids = std::collections::BTreeSet::new();
            for idx in 0..11 {
                let (mut conn, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(conn.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req = parse_json(line.trim()).unwrap();
                let req_id = req.get("request_id").and_then(JsonVal::as_str).unwrap();
                let op_id = req.get("op_id").and_then(JsonVal::as_str).unwrap();
                assert!(
                    seen_req_ids.insert(req_id.to_string()),
                    "duplicate request_id `{req_id}` across PlaneClient clones/calls"
                );
                assert!(
                    seen_op_ids.insert(op_id.to_string()),
                    "duplicate op_id `{op_id}` across PlaneClient clones/calls"
                );
                let full_meta = format!(
                    "{{\"request_id\":\"{req_id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}}"
                );
                let resp = match idx {
                    0 | 9 | 10 => format!(
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{\"witness_head_seq\":\"7\"}}}}\n"
                    ),
                    1 => "{\"ok\":true,\"meta\":{\"request_id\":\"WRONG-ID\",\"posture\":\"COOPERATIVE_GATE\"},\"data\":{}}\n".to_string(),
                    2 => format!(
                        "{{\"ok\":false,\"meta\":{full_meta},\"error\":{{\"code\":\"LEASE_CONFLICT\",\"class\":\"conflict\",\"message\":\"held by alice\"}}}}\n"
                    ),
                    // Missing Hosted metadata fields on edit error must be rejected.
                    3 => format!(
                        "{{\"ok\":false,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"error\":{{\"code\":\"LEASE_CONFLICT\",\"class\":\"conflict\",\"message\":\"held by alice\"}}}}\n"
                    ),
                    // Wrong principal in edit receipt must be rejected.
                    4 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"mallory\",\"path\":\"src/app.rs\",\"witness_seq\":\"5\",\"cost\":\"2\",\"charged\":\"2\",\"budget_available_after\":\"88\",\"replayed\":false}}}}\n"
                    ),
                    // Wrong cost in edit receipt must be rejected.
                    5 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"alice\",\"path\":\"src/app.rs\",\"witness_seq\":\"5\",\"cost\":\"3\",\"charged\":\"3\",\"budget_available_after\":\"87\",\"replayed\":false}}}}\n"
                    ),
                    // Matching normalized path + full metadata succeeds.
                    6 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"alice\",\"path\":\"src/app.rs\",\"witness_seq\":\"5\",\"cost\":\"2\",\"charged\":\"2\",\"budget_available_after\":\"88\",\"replayed\":false}}}}\n"
                    ),
                    // Missing `data` payload on ok=true MUST fail closed as MalformedReply!
                    7 => format!(
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}}}}\n"
                    ),
                    // Truncated reply missing trailing newline MUST fail closed as Transport error!
                    _ => format!(
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{\"witness_head_seq\":\"7\"}}}}"
                    ),
                };
                conn.write_all(resp.as_bytes()).unwrap();
            }
        });

        let mut client = PlaneClient::new(sock.clone());
        let ok = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap();
        assert_eq!(ok.posture, "COOPERATIVE_GATE");
        assert_eq!(
            ok.data.get("witness_head_seq").and_then(JsonVal::as_i64),
            Some(7)
        );

        let mismatch = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap_err();
        assert!(matches!(
            mismatch,
            PlaneError::MismatchedRequestId { ref observed, .. } if observed == "WRONG-ID"
        ));

        let remote_err = client
            .call("bob", "workspace.edit", JsonVal::obj(vec![]))
            .unwrap_err();
        assert!(matches!(
            remote_err,
            PlaneError::Remote { ref code, ref class, .. }
                if code == "LEASE_CONFLICT" && class == "conflict"
        ));

        let edit_args = || {
            JsonVal::obj(vec![
                ("path", JsonVal::s("./src/app.rs")),
                ("content", JsonVal::s("B")),
                ("cost", JsonVal::wide(2)),
            ])
        };
        assert!(matches!(
            client.call("bob", "workspace.edit", edit_args()),
            Err(PlaneError::MalformedReply(_))
        ));
        assert!(matches!(
            client.call("alice", "workspace.edit", edit_args()),
            Err(PlaneError::MalformedReply(_))
        ));
        assert!(matches!(
            client.call("alice", "workspace.edit", edit_args()),
            Err(PlaneError::MalformedReply(_))
        ));
        let edit_ok = client.call("alice", "workspace.edit", edit_args()).unwrap();
        assert_eq!(
            edit_ok.data.get("op_id").and_then(JsonVal::as_str),
            Some("op-1")
        );
        let missing_data = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap_err();
        assert!(matches!(missing_data, PlaneError::MalformedReply(_)));
        let trunc = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap_err();
        assert!(matches!(trunc, PlaneError::Transport(_)));

        // Cloned PlaneClient (e.g. inside `$(...)` subshells) MUST share monotonic
        // `request_id` and `op_id` counters so sibling/parent calls never collide!
        let mut cloned = client.clone();
        let r1 = cloned
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap();
        let r2 = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .unwrap();
        assert_ne!(r1.request_id, r2.request_id);

        srv.join().unwrap();
    }

    #[test]
    fn fos_ykkdu_1_refusal_shows_error_fix_with_reasons_and_visible_filter() {
        // 1. Ordinary refusal with multiple error.fix commands, including control
        //    characters and a bidi override that must be filtered through `visible()`.
        let refused = concat!(
            r#"{"ok":false,"data":null,"meta":{"request_id":"{}"},"warnings":[],"#,
            r#""error":{"code":"OUTCOME_UNKNOWN","class":"unknown_outcome","#,
            r#""message":"uncertain\u001b[31m reply","wrote":"unknown","retryable":false,"#,
            r#""fix":["#,
            r#"{"command":"fos doctor --json","rationale":"While logs.not_writable names secrets-witness.log, nobody can tell yet","effect":"R0","destructive":false},"#,
            r#"{"command":"fos secret list\u001b[31m --json","rationale":"See\u202e credentials\u0007","effect":"R0","destructive":false}"#,
            r#"]}}"#
        );
        let (code_txt, out_txt, err_txt) = answered("fos service list", Some(refused));
        let (code_js, out_js, err_js) = answered("fos service list --json", Some(refused));
        assert_eq!((code_txt, code_js), (11, 11));
        assert!(out_txt.is_empty(), "text stdout must be empty: {out_txt}");
        assert!(err_js.is_empty(), "json stderr must be empty: {err_js}");

        let env = parse_json(out_js.trim()).expect("parse --json refusal");
        let json_fixes = env
            .get("error")
            .and_then(|e| e.get("fix"))
            .and_then(JsonVal::as_array)
            .expect("error.fix array");
        let json_cmds: Vec<String> = json_fixes
            .iter()
            .filter_map(|f| f.get("command").and_then(JsonVal::as_str))
            .map(str::to_string)
            .collect();
        let text_cmds: Vec<String> = err_txt
            .lines()
            .filter_map(|line| line.strip_prefix("try: "))
            .map(str::to_string)
            .collect();

        // Filter expected commands the same way `visible()` does (control + bidi escaped).
        let expect_cmds: Vec<String> = json_cmds
            .iter()
            .map(|c| {
                c.chars()
                    .map(|ch| {
                        if ch.is_control() || ch == '\u{202e}' {
                            ch.escape_unicode().to_string()
                        } else {
                            ch.to_string()
                        }
                    })
                    .collect()
            })
            .collect();
        assert_eq!(
            text_cmds, expect_cmds,
            "commands shown to person must equal --json error.fix commands (after visible filter)\nstderr:\n{err_txt}"
        );
        assert!(
            err_txt.contains("While logs.not_writable names secrets-witness.log"),
            "first rationale missing:\n{err_txt}"
        );
        assert!(
            err_txt.contains(r"See\u{202e} credentials\u{7}"),
            "second rationale must be visible()-filtered:\n{err_txt}"
        );
        assert!(
            !err_txt.contains('\x1b') && !err_txt.contains('\x07') && !err_txt.contains('\u{202e}'),
            "raw control/bidi characters leaked into stderr:\n{err_txt:?}"
        );
        assert!(
            err_txt.contains(r"uncertain\u{1b}[31m reply"),
            "error message itself must pass through visible():\n{err_txt}"
        );

        // 2. APPROVAL_REQUIRED with effect evidence: show the 3 steps of `how_to_ask`
        //    and do NOT also show the server's own `fos approval challenge --help`.
        let approval_with_evidence = concat!(
            r#"{"ok":false,"data":null,"meta":{"request_id":"{}"},"warnings":[],"#,
            r#""error":{"code":"APPROVAL_REQUIRED","class":"challenge","message":"needs approval","#,
            r#""evidence":{"effect_method":"service.stop","effect_args":"{\"name\":\"web\"}"},"#,
            r#""fix":[{"command":"fos approval challenge --help","rationale":"Ask a person to approve this request","effect":"R0","destructive":false}]}}"#
        );
        let (code_ap, out_ap, err_ap) =
            answered("fos service stop web", Some(approval_with_evidence));
        assert_eq!((code_ap, out_ap.as_str()), (91, ""));
        assert!(
            err_ap.contains("1. ask: fos approval challenge ")
                && err_ap.contains("2. a person, at another terminal:")
                && err_ap.contains("3. the same command again, with --require-approval"),
            "how_to_ask steps missing:\n{err_ap}"
        );
        assert!(
            !err_ap.contains("fos approval challenge --help")
                && !err_ap.contains("Ask a person to approve this request"),
            "server error.fix must not duplicate how_to_ask:\n{err_ap}"
        );

        // 3. APPROVAL_REQUIRED without effect evidence: fall back to server's error.fix.
        let approval_no_evidence = concat!(
            r#"{"ok":false,"data":null,"meta":{"request_id":"{}"},"warnings":[],"#,
            r#""error":{"code":"APPROVAL_REQUIRED","class":"challenge","message":"needs approval","#,
            r#""fix":[{"command":"fos approval challenge --help","rationale":"Ask a person to approve this request","effect":"R0","destructive":false}]}}"#
        );
        let (code_noev, _, err_noev) = answered("fos service stop web", Some(approval_no_evidence));
        assert_eq!(code_noev, 91);
        assert!(
            err_noev.contains("try: fos approval challenge --help")
                && err_noev.contains("Ask a person to approve this request"),
            "without how_to_ask evidence, server error.fix must be shown:\n{err_noev}"
        );
    }

    #[test]
    fn fos_59528_plane_client_refuses_socket_path_one_byte_over_limit() {
        let limit = nervec::plane_session::UNIX_SOCKET_PATH_MAX_BYTES;
        let over = PathBuf::from(format!("/{}", "p".repeat(limit)));
        let mut client = PlaneClient::new(over.clone());
        let err = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .expect_err("oversized socket path must fail closed");
        match &err {
            PlaneError::SocketPathTooLong(too_long) => {
                assert_eq!(too_long.path, over.to_string_lossy());
                assert_eq!(too_long.len, limit + 1);
                assert_eq!(too_long.limit, limit);
            }
            other => panic!("expected SocketPathTooLong, got {other:?}"),
        }
        assert!(!err.after_dispatch());
        let mut shell = crate::exec::ShellState::new();
        shell.set_nerve_socket(over);
        let plain = shell.eval_script("fos situation").unwrap();
        assert_eq!(plain.exit_code, 2, "stderr={}", plain.stderr);
        assert!(
            plain.stderr.contains("SOCKET_PATH_TOO_LONG"),
            "{}",
            plain.stderr
        );
        assert!(
            !plain.stderr.contains("PLANE_UNAVAILABLE"),
            "{}",
            plain.stderr
        );
        let json = shell.eval_script("fos situation --json").unwrap();
        assert_eq!(json.exit_code, 2, "stdout={}", json.stdout);
        let parsed = parse_json(json.stdout.trim()).unwrap();
        let error = parsed.get("error").unwrap();
        assert_eq!(
            error.get("code").and_then(JsonVal::as_str),
            Some("SOCKET_PATH_TOO_LONG")
        );
        assert_eq!(error.get("class").and_then(JsonVal::as_str), Some("usage"));
    }

    #[test]
    fn fos_ykkdu_advice_after_a_lost_vote_and_wide_cursors() {
        // Wide u64 cursors above i64::MAX must decode cleanly, while negative / non-canonical fail.
        let over_i64 = (i64::MAX as u64) + 1;
        assert_eq!(JsonVal::wide(over_i64).as_u64(), Some(over_i64));
        assert_eq!(JsonVal::wide(u64::MAX).as_u64(), Some(u64::MAX));
        assert_eq!(JsonVal::Int(0).as_u64(), Some(0));
        assert_eq!(JsonVal::Int(-1).as_u64(), None);
        assert_eq!(JsonVal::s("01").as_u64(), None);
        assert_eq!(JsonVal::s("-1").as_u64(), None);
        assert_eq!(JsonVal::s("18446744073709551616").as_u64(), None);

        // 1. Explicit denial with plain operation_id: no query shows a denial; advise reading
        //    `fos approval status ID --json` first, because the id may have been re-issued and a
        //    vote then counts for the new one. Never call re-voting "safe".
        let deny_args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s("op-deny-1")),
            ("approved", JsonVal::Bool(false)),
        ]);
        let deny_ctx = RecoveryContext::from_call("approval.vote", &deny_args);
        assert!(!deny_ctx.approved);
        match recovery_plan("bob", "approval.vote", &deny_ctx, "op-x") {
            RecoveryPlan::Queries(cmds) => {
                assert_eq!(cmds.len(), 1);
                assert_eq!(cmds[0].command, "fos approval status op-deny-1 --json");
                let r = cmds[0].rationale.to_ascii_lowercase();
                assert!(
                    r.contains("no query")
                        && r.contains("same id")
                        && r.contains("counts for the new one"),
                    "denial rationale missing required advice: {}",
                    cmds[0].rationale
                );
                assert!(
                    !r.contains("safe"),
                    "denial rationale must not say safe: {}",
                    cmds[0].rationale
                );
            }
            other => panic!("expected Queries for denial with plain id, got {other:?}"),
        }

        // 2. Denial without a plain operation_id falls back to NoQuery without "safe".
        let unsafe_deny = JsonVal::obj(vec![
            ("operation_id", JsonVal::s("bad id; rm")),
            ("approved", JsonVal::Bool(false)),
        ]);
        let unsafe_ctx = RecoveryContext::from_call("approval.vote", &unsafe_deny);
        match recovery_plan("bob", "approval.vote", &unsafe_ctx, "op-x") {
            RecoveryPlan::NoQuery(why) => {
                let lower = why.to_ascii_lowercase();
                assert!(
                    lower.contains("no query")
                        && lower.contains("fos approval status")
                        && lower.contains("same id")
                        && !lower.contains("safe"),
                    "unsafe-id denial NoQuery unexpected: {why}"
                );
            }
            other => panic!("expected NoQuery for denial without plain id, got {other:?}"),
        }

        // 3. Explicit approval names `admitted_count`, `consumed`, and expiry.
        let approve_args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s("op-ok-1")),
            ("approved", JsonVal::Bool(true)),
        ]);
        let approve_ctx = RecoveryContext::from_call("approval.vote", &approve_args);
        assert!(approve_ctx.approved);
        match recovery_plan("bob", "approval.vote", &approve_ctx, "op-x") {
            RecoveryPlan::Queries(cmds) => {
                assert_eq!(cmds.len(), 1);
                assert_eq!(cmds[0].command, "fos approval status op-ok-1 --json");
                assert!(
                    cmds[0].rationale.contains("admitted_count")
                        && cmds[0].rationale.contains("consumed")
                        && cmds[0].rationale.contains("expir"),
                    "approval rationale missing required fields: {}",
                    cmds[0].rationale
                );
            }
            other => panic!("expected Queries for approval, got {other:?}"),
        }

        // 4. Omitted `approved` counts as an approval, matching hosted-plane.
        let omitted_args = JsonVal::obj(vec![("operation_id", JsonVal::s("op-default-1"))]);
        let omitted_ctx = RecoveryContext::from_call("approval.vote", &omitted_args);
        assert!(
            omitted_ctx.approved,
            "missing `approved` must default to true as on the server"
        );
        match recovery_plan("bob", "approval.vote", &omitted_ctx, "op-x") {
            RecoveryPlan::Queries(cmds) => {
                assert_eq!(cmds.len(), 1);
                assert_eq!(cmds[0].command, "fos approval status op-default-1 --json");
                assert!(
                    cmds[0].rationale.contains("admitted_count")
                        && cmds[0].rationale.contains("consumed")
                        && cmds[0].rationale.contains("expir"),
                    "default-approved rationale unexpected: {}",
                    cmds[0].rationale
                );
            }
            other => panic!("expected approval Queries when `approved` omitted, got {other:?}"),
        }
    }

    /// Without splitting keyed mail methods in `recovery_plan`, lost-reply output contradicts
    /// its own `--idem` retry command with "Do not send it again"; without pre-checking the
    /// authenticated frame size when no session is saved, a caller opens the socket and registers
    /// a session before failing on the oversized resend.
    #[test]
    fn mail_recovery_plan_matches_idem_and_refuses_oversized_unsaved_session_frame() {
        // 1. Keyed mail methods never say "Do not send it again" beside `fos op status`.
        for method in ["mail.send", "mail.reply", "mail.ack", "mail.mark_read"] {
            match recovery_plan("ann", method, &RecoveryContext::default(), "op-1") {
                RecoveryPlan::Queries(cmds) => {
                    assert_eq!(cmds.len(), 1, "{method}");
                    assert_eq!(cmds[0].command, "fos op status ann op-1 --json");
                    assert!(
                        !cmds[0].rationale.contains("Do not send it again")
                            && cmds[0].rationale.contains("with the key that it had"),
                        "{method}: contradictory rationale: {}",
                        cmds[0].rationale
                    );
                }
                other => panic!("{method}: expected Queries, got {other:?}"),
            }
        }

        // 2. Caller without a saved session: a frame that fits WITHOUT `"session"` (<= 65,536)
        //    but exceeds 65,536 once the 76-byte session secret is added MUST fail closed with
        //    RequestTooLarge BEFORE connecting or running `session.register` (0 accepts).
        let dir = Path::new("/tmp").join(format!(
            "fos-unsaved-frame-{}-{}",
            std::process::id(),
            unique()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock = dir.join("nerve.sock");
        let listener = UnixListener::bind(&sock).unwrap();
        let accepts = Arc::new(AtomicU64::new(0));
        let accepts_bg = Arc::clone(&accepts);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            for conn in listener.incoming() {
                if stop_bg.load(Ordering::Acquire) {
                    break;
                }
                let Ok(mut stream) = conn else { break };
                accepts_bg.fetch_add(1, Ordering::SeqCst);
                let mut line = String::new();
                drop(BufReader::new(stream.try_clone().unwrap()).read_line(&mut line));
                drop(stream.write_all(
                    b"{\"ok\":false,\"meta\":{\"request_id\":\"x\"},\"error\":{\"code\":\"SESSION_REQUIRED\",\"class\":\"denied\",\"message\":\"need session\"}}\n",
                ));
            }
        });

        let mut client = PlaneClient::new(sock.clone());
        let empty_args = JsonVal::obj(vec![
            ("recipient", JsonVal::s("bob")),
            ("idempotency_key", JsonVal::s("k-fit")),
            ("subject", JsonVal::s("s")),
            ("body", JsonVal::s("")),
        ]);
        let op_sample = format!("fos-sh-op-{}-{}-1", std::process::id(), client.client_tag);
        let (_, _, base_wire) = client.encode_request(
            1,
            "fresh-unsaved-agent",
            None,
            &op_sample,
            "mail.send",
            empty_args,
        );
        // Pick body length so unauthenticated wire is `MAX_FRAME_BYTES - 20` (<= 65,536),
        // while authenticated wire (+89 bytes for `"session"`) is `MAX_FRAME_BYTES + 69` (> 65,536).
        let body_len = MAX_FRAME_BYTES - base_wire.len() - 20;
        let args = JsonVal::obj(vec![
            ("recipient", JsonVal::s("bob")),
            ("idempotency_key", JsonVal::s("k-fit")),
            ("subject", JsonVal::s("s")),
            ("body", JsonVal::s(&"a".repeat(body_len))),
        ]);
        let (_, _, unauth_wire) = client.encode_request(
            1,
            "fresh-unsaved-agent",
            None,
            &op_sample,
            "mail.send",
            args.clone(),
        );
        assert!(
            unauth_wire.len() <= MAX_FRAME_BYTES && unauth_wire.len() + 89 > MAX_FRAME_BYTES,
            "test setup out of [65448, 65536] window: unauth_len={}",
            unauth_wire.len()
        );
        let err = client
            .call("fresh-unsaved-agent", "mail.send", args)
            .expect_err("unsaved-session caller must refuse before connecting");
        assert!(
            matches!(
                err,
                PlaneError::RequestTooLarge { encoded_bytes, limit }
                    if encoded_bytes > MAX_FRAME_BYTES && limit == MAX_FRAME_BYTES
            ),
            "expected RequestTooLarge, got {err:?}"
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "must NOT connect or register a session before refusing oversized frame"
        );
        assert_eq!(client.last_op_id(), "");
        assert!(!client.was_heard());

        stop.store(true, Ordering::Release);
        drop(UnixStream::connect(&sock));
        srv.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }

    #[test]
    fn valid_swarm_receipt_accepts_hex_and_legacy_decimal_op_ids() {
        let req = JsonVal::obj(vec![(
            "args",
            JsonVal::obj(vec![
                ("run_id", JsonVal::s("r1")),
                ("agents", JsonVal::Int(2)),
                ("per_agent_budget", JsonVal::Int(5)),
                ("undo", JsonVal::Bool(false)),
            ]),
        )]);
        let mk = |op_id: &str| {
            JsonVal::obj(vec![
                ("swarm_run_id", JsonVal::s("r1")),
                ("actor", JsonVal::s("bob")),
                ("op_id", JsonVal::s(op_id)),
                ("agent_count", JsonVal::Int(2)),
                ("per_agent_budget", JsonVal::Int(5)),
                ("undone", JsonVal::Bool(false)),
                ("replayed", JsonVal::Bool(false)),
                ("fence_token_1", JsonVal::Int(1)),
                ("fence_token_2", JsonVal::Int(2)),
                ("before_witness_seq", JsonVal::Int(2)),
                ("witness_head_seq", JsonVal::Int(25)),
                ("lease_conflict_verified", JsonVal::Bool(true)),
                (
                    "files_written",
                    JsonVal::Arr(vec![
                        JsonVal::s("swarm/r1/shared.txt"),
                        JsonVal::s("swarm/r1/agent-1.txt"),
                        JsonVal::s("swarm/r1/agent-2.txt"),
                    ]),
                ),
            ])
        };
        assert!(valid_swarm_receipt(
            &mk("op-swarm-r1-h0123456789abcdef0123456789abcdef"),
            &req,
            "bob",
            false
        ));
        assert!(valid_swarm_receipt(
            &mk("op-swarm-r1-3"),
            &req,
            "bob",
            false
        ));
        assert!(!valid_swarm_receipt(
            &mk("op-swarm-r1-4"),
            &req,
            "bob",
            false
        ));
        assert!(!valid_swarm_receipt(
            &mk("op-swarm-r1-h0123456789abcdef"),
            &req,
            "bob",
            false
        ));
        assert!(!valid_swarm_receipt(
            &mk("op-swarm-r1-h0123456789abcdef0123456789abcde"),
            &req,
            "bob",
            false
        ));
        assert!(!valid_swarm_receipt(
            &mk("op-swarm-r1-h0123456789ABCDEF0123456789abcdef"),
            &req,
            "bob",
            false
        ));
        assert!(!valid_swarm_receipt(
            &mk("op-swarm-r2-h0123456789abcdef0123456789abcdef"),
            &req,
            "bob",
            false
        ));
    }

    /// Complete correlated replies on `workspace.swarm.status` and
    /// `workspace.edit.status` that violate the interface return `PlaneError::ProtocolViolation`
    /// (exit 14, not retryable), including missing `error.code`, unknown `error.class`, and
    /// inconsistent swarm/edit receipts, while cut lines stay `Transport` (exit 7), invalid JSON
    /// and other methods' contract breaks stay `MalformedReply` (exit 14 on reads, exit 11 on
    /// mutating commands).
    #[test]
    fn status_contract_violations_return_typed_protocol_violation_variant() {
        let dir = Path::new("/tmp").join(format!(
            "fos-sh-protocol-{}-{}",
            std::process::id(),
            unique()
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let sock = dir.join("nerve.sock");
        let listener = UnixListener::bind(&sock).unwrap();

        fn full_meta(req_id: &str) -> String {
            format!(
                "{{\"request_id\":\"{req_id}\",\"embedding\":\"Hosted\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}}"
            )
        }
        let replies: [fn(&str) -> String; 16] = [
            // 0: empty posture string on swarm.status
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"posture\":\"\"}},\"data\":{{}}}}\n"
                )
            },
            // 1: numeric posture on edit.status
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"posture\":123}},\"data\":{{}}}}\n"
                )
            },
            // 2: missing `ok` on swarm.status
            |id| format!("{{\"meta\":{},\"data\":{{}}}}\n", full_meta(id)),
            // 3: missing `data` on edit.status
            |id| format!("{{\"ok\":true,\"meta\":{}}}\n", full_meta(id)),
            // 4: missing `error.class` on swarm.status
            |id| {
                format!(
                    "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"message\":\"m\"}}}}\n",
                    full_meta(id)
                )
            },
            // 5: bad envelope (`embedding: Simulated`) on edit.status
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"embedding\":\"Simulated\",\"adapter\":\"unix-domain-socket\",\"surface\":\"fos\",\"kernel_fencing\":false,\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{}}}}\n"
                )
            },
            // 6: missing `error.code` on swarm.status
            |id| {
                format!(
                    "{{\"ok\":false,\"meta\":{},\"error\":{{\"class\":\"denied\",\"message\":\"m\"}}}}\n",
                    full_meta(id)
                )
            },
            // 7: unknown `error.class` on swarm.status
            |id| {
                format!(
                    "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}\n",
                    full_meta(id)
                )
            },
            // 8: unknown `error.class` on edit.status
            |id| {
                format!(
                    "{{\"ok\":false,\"meta\":{},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}\n",
                    full_meta(id)
                )
            },
            // 9: inconsistent swarm receipt on swarm.status
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{},\"data\":{{\"run_id\":\"wrong\",\"principal\":\"alice\",\"replayed\":false}}}}\n",
                    full_meta(id)
                )
            },
            // 10: inconsistent edit receipt on edit.status
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"bob\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":98,\"replayed\":false}}}}\n",
                    full_meta(id)
                )
            },
            // 11: invalid JSON on swarm.status -> MalformedReply (not ProtocolViolation)
            |_| "not json\n".to_string(),
            // 12: cut line (no newline) on edit.status -> Transport
            |id| format!("{{\"ok\":true,\"meta\":{},\"data\":{{}}}}", full_meta(id)),
            // 13: missing `data` on workspace.situation -> MalformedReply
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{{\"request_id\":\"{id}\",\"posture\":\"COOPERATIVE_GATE\"}}}}\n"
                )
            },
            // 14: unknown `error.class` on workspace.situation -> MalformedReply
            |id| {
                format!(
                    "{{\"ok\":false,\"meta\":{{\"request_id\":\"{id}\"}},\"error\":{{\"code\":\"ANY\",\"class\":\"bogus\",\"message\":\"m\"}}}}\n"
                )
            },
            // 15: inconsistent edit receipt on mutating `workspace.edit` -> MalformedReply (not ProtocolViolation)
            |id| {
                format!(
                    "{{\"ok\":true,\"meta\":{},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"bob\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":98,\"replayed\":false}}}}\n",
                    full_meta(id)
                )
            },
        ];

        let srv = thread::spawn(move || {
            for build in replies {
                let (mut conn, _) = listener.accept().unwrap();
                let mut line = String::new();
                BufReader::new(conn.try_clone().unwrap())
                    .read_line(&mut line)
                    .unwrap();
                let req = parse_json(line.trim()).unwrap();
                let req_id = req.get("request_id").and_then(JsonVal::as_str).unwrap();
                let wire = build(req_id);
                conn.write_all(wire.as_bytes()).unwrap();
            }
        });

        let mut client = PlaneClient::new(sock.clone());
        let swarm_args = || JsonVal::obj(vec![("run_id", JsonVal::s("r1"))]);
        let edit_args = || JsonVal::obj(vec![("idempotency_key", JsonVal::s("k1"))]);

        for (idx, method) in [
            "workspace.swarm.status",
            "workspace.edit.status",
            "workspace.swarm.status",
            "workspace.edit.status",
            "workspace.swarm.status",
            "workspace.edit.status",
            "workspace.swarm.status",
            "workspace.swarm.status",
            "workspace.edit.status",
            "workspace.swarm.status",
            "workspace.edit.status",
        ]
        .into_iter()
        .enumerate()
        {
            let args = if method == "workspace.swarm.status" {
                swarm_args()
            } else {
                edit_args()
            };
            let err = client
                .call("alice", method, args)
                .expect_err("contract violation must fail");
            assert!(
                matches!(err, PlaneError::ProtocolViolation(_)),
                "case {idx} ({method}): expected ProtocolViolation, got {err:?}"
            );
        }

        let bad_json = client
            .call("alice", "workspace.swarm.status", swarm_args())
            .expect_err("non-json must fail");
        assert!(
            matches!(bad_json, PlaneError::MalformedReply(_)),
            "non-json must stay MalformedReply, got {bad_json:?}"
        );
        let cut = client
            .call("alice", "workspace.edit.status", edit_args())
            .expect_err("cut line must fail");
        assert!(
            matches!(cut, PlaneError::Transport(_)),
            "cut line must stay Transport, got {cut:?}"
        );
        let other = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .expect_err("missing data on other command must fail");
        assert!(
            matches!(other, PlaneError::MalformedReply(_)),
            "other command must stay MalformedReply, got {other:?}"
        );
        let bad_class_other = client
            .call("operator", "workspace.situation", JsonVal::obj(vec![]))
            .expect_err("unknown error.class on other command must fail");
        assert!(
            matches!(bad_class_other, PlaneError::MalformedReply(_)),
            "unknown error.class on other command must return MalformedReply, got {bad_class_other:?}"
        );
        let mut_edit_bad = client
            .call(
                "alice",
                "workspace.edit",
                JsonVal::obj(vec![
                    ("path", JsonVal::s("src/app.rs")),
                    ("content", JsonVal::s("x")),
                    ("cost", JsonVal::wide(2)),
                ]),
            )
            .expect_err("inconsistent receipt on mutating workspace.edit must fail");
        assert!(
            matches!(mut_edit_bad, PlaneError::MalformedReply(_)),
            "mutating workspace.edit must stay MalformedReply, got {mut_edit_bad:?}"
        );

        srv.join().unwrap();
        drop(std::fs::remove_dir_all(&dir));
    }
}
