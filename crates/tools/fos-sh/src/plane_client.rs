//! Standalone `std`-only Unix-domain-socket Nerve client for `fos-sh` (`RUN.01` + `HST.02`).
//!
//! Speaks the exact line-delimited JSON Nerve envelope protocol served by `hosted-plane`
//! on `nerve.sock`, without linking any service crate (plan §32.1).
//! Enforces strict `request_id` correlation (`fos-m58s`), bounded frame caps (64 KiB request,
//! 1 MiB reply), and fail-closed error reporting (Doctrine C8, C10).
#![forbid(unsafe_code)]

use nervec::plane_session::{Deadline, Next, OPERATOR_SOCK, PlaneSession, unique};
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

#[derive(Clone, Debug, PartialEq)]
pub enum PlaneError {
    NotConnected,
    RequestTooLarge,
    BeforeDispatch(String),
    Transport(String),
    MismatchedRequestId {
        expected: String,
        observed: String,
    },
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
            Self::Transport(_) | Self::MismatchedRequestId { .. } | Self::MalformedReply(_)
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
const READS: [&str; 28] = [
    "anchor.as-of",
    "anchor.verify",
    "approval.list",
    "approval.status",
    "audit.cert.non-use",
    "audit.cert.use",
    "capsule.assemble",
    "config.get",
    "config.views",
    "crash.list",
    "crash.view",
    "exposure.status",
    "graph.query",
    "oci.list",
    "op.reconcile",
    "plane.confinement",
    "plane.doctor",
    "secret.list",
    "service.check-auth",
    "service.list",
    "service.ping",
    "service.status",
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

/// The command that asks what became of a change whose reply was lost. The
/// caller has the key and the run id; the command does not repeat them. A
/// principal goes into it only when it needs no quoting.
pub fn recovery_query(principal: &str, method: &str, op_id: &str) -> Option<String> {
    let plain = |name: &&str| {
        let allowed = |b: u8| b.is_ascii_alphanumeric() || b"._:@/-".contains(&b);
        !name.is_empty() && !name.starts_with('-') && name.bytes().all(allowed)
    };
    let principal = Some(principal).filter(plain)?;
    Some(match method {
        "workspace.edit" => format!("fos edit-status {principal} --idem <saved-key> --json"),
        "workspace.swarm.run" => {
            format!("fos swarm status --run-id <run-id> --actor {principal} --json")
        }
        // The other changes of a workspace have names of their own in the log.
        _ if method.starts_with("workspace.") => {
            format!("fos atlas query --agent {principal} --json")
        }
        _ => format!("fos op status {principal} {op_id} --json"),
    })
}

/// The commands that get an approval for a request that was refused without one.
pub fn how_to_ask(raw_envelope: &str, principal: &str, op_id: &str) -> Option<String> {
    let reply = parse_json(raw_envelope).ok()?;
    let effect = reply.get("error")?.get("evidence")?;
    let method = effect.get("effect_method")?.as_str()?;
    let args = effect.get("effect_args")?.as_str()?;
    let quoted = |text: &str| format!("'{}'", text.replace('\'', r"'\''"));
    let (args, who) = (quoted(args), quoted(principal));
    Some(format!(
        "\n1. ask: fos approval challenge ask-{op_id} {method} {args} 'how to undo it' {op_id} --actor {who} --ttl 600000\
         \n2. a person, at another terminal: fos approval vote ask-{op_id} --reviewer <name>\
         \n3. the same command again, with --require-approval ask-{op_id}"
    ))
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
    let fix = fix.map(|command| {
        JsonVal::obj(vec![
            ("command", JsonVal::s(command)),
            ("rationale", JsonVal::s("Ask what became of the change")),
            ("effect", JsonVal::s("R0")),
            ("destructive", JsonVal::Bool(false)),
        ])
    });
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
        ("fix", JsonVal::Arr(fix.into_iter().collect())),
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
            Self::RequestTooLarge => write!(f, "a request holds at most {MAX_FRAME_BYTES} bytes"),
            Self::BeforeDispatch(msg) | Self::Transport(msg) => f.write_str(msg),
            // What the peer sent instead is its text, not ours.
            Self::MismatchedRequestId { expected, .. } => {
                write!(f, "MISMATCHED_REQUEST_ID: expected `{expected}`")
            }
            Self::MalformedReply(msg) => write!(f, "MALFORMED_REPLY: {msg}"),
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
    bound
        && exact_keys
        && data.get("swarm_run_id").and_then(JsonVal::as_str) == Some(id)
        && data.get("actor").and_then(JsonVal::as_str) == Some(actor)
        && data.get("op_id") == Some(&JsonVal::s(&format!("op-swarm-{id}-{intent}")))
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
            own_session: None,
            deadline: Deadline::default(),
        }
    }

    /// For a person at a terminal, at the socket beside this one.
    pub fn for_a_person(&self) -> io::Result<Self> {
        let mut client = Self::new(self.sock_path.with_file_name(OPERATOR_SOCK));
        client.own_session = Some(PlaneSession::unsaved()?);
        Ok(client)
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    /// The name of the operation that was asked for last.
    pub fn last_op_id(&self) -> &str {
        &self.last_op
    }

    /// The secret of a session of `principal` that the server knows, for a program
    /// that speaks to the server itself.
    pub fn secret_for(&mut self, principal: &str) -> Result<String, PlaneError> {
        self.call(principal, "service.list", JsonVal::obj(vec![]))?;
        let session = PlaneSession::of(&self.sock_path, principal);
        let session = session.map_err(|e| PlaneError::BeforeDispatch(e.to_string()))?;
        let secret = session.secret().map(str::to_string);
        secret.ok_or_else(|| PlaneError::BeforeDispatch("the session was not kept".into()))
    }

    pub fn call(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<PlaneReply, PlaneError> {
        let op_seq = self.next_op.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let op_id = format!("fos-sh-op-{pid}-{}-{op_seq}", self.client_tag);
        self.last_op.clone_from(&op_id);

        let unsent = |what: &str, e: &dyn fmt::Display| {
            PlaneError::BeforeDispatch(format!("{what} {}: {e}", self.sock_path.display()))
        };
        let mut session = match &self.own_session {
            Some(own) => own.clone(),
            None => {
                PlaneSession::of(&self.sock_path, principal).map_err(|e| unsent("connect", &e))?
            }
        };
        loop {
            let secret = session.secret();
            let reply = self.exchange(principal, secret, &op_id, method, args.clone());
            let code = match &reply {
                Err(PlaneError::Remote { code, .. }) => Some(code.as_str()),
                _ => None,
            };
            let next = session.after(code);
            if next.map_err(|e| unsent("a session with", &e))? == Next::Answer {
                return reply;
            }
            let own_op = format!("fos-sh-session-{:016x}", unique());
            let (secret, args) = (session.secret(), JsonVal::obj(vec![]));
            let known = self.exchange(principal, secret, &own_op, "session.register", args);
            match known {
                Ok(_) => {}
                Err(refused @ PlaneError::Remote { .. }) => return Err(refused),
                // Only the introduction was sent, not the request.
                Err(lost) => return Err(unsent("a session with", &lost)),
            }
        }
    }

    fn exchange(
        &self,
        principal: &str,
        secret: Option<&str>,
        op_id: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<PlaneReply, PlaneError> {
        let req_seq = self.next_req.fetch_add(1, Ordering::Relaxed);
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

        let mut stream = UnixStream::connect(&self.sock_path).map_err(|e| {
            PlaneError::BeforeDispatch(format!("connect {}: {e}", self.sock_path.display()))
        })?;
        stream
            .set_read_timeout(Some(self.deadline.patience()))
            .and_then(|()| stream.set_write_timeout(Some(Duration::from_secs(30))))
            .map_err(|e| PlaneError::BeforeDispatch(format!("no time limit: {e}")))?;

        let mut wire = req.to_json_string();
        wire.push('\n');
        if wire.len() > MAX_FRAME_BYTES {
            return Err(PlaneError::RequestTooLarge);
        }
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
            .map_err(|e| PlaneError::Transport(format!("read failed: {e}")))?;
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

        let posture = parsed
            .get("meta")
            .and_then(|m| m.get("posture").or_else(|| m.get("mediation_posture")))
            .and_then(JsonVal::as_str)
            .unwrap_or("UNKNOWN")
            .to_string();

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
                return Err(PlaneError::MalformedReply(msg.into()));
            }
        }
        if ok.is_none() {
            return Err(PlaneError::MalformedReply(
                "missing result disposition".into(),
            ));
        }
        if ok == Some(false) {
            let error = |field| {
                let value = parsed.get("error").and_then(|e| e.get(field));
                let text = value.and_then(JsonVal::as_str).map(String::from);
                text.ok_or_else(|| PlaneError::MalformedReply(format!("missing error {field}")))
            };
            let (code, class) = (error("code")?, error("class")?);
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
            .ok_or_else(|| PlaneError::MalformedReply("missing data payload".into()))?;
        if swarm && !valid_swarm_receipt(&data, &req, principal, method == "workspace.swarm.status")
        {
            return Err(PlaneError::MalformedReply(
                "inconsistent swarm receipt".into(),
            ));
        }
        if edit_op && !valid_edit_receipt(&data, &req, principal, method == "workspace.edit.status")
        {
            return Err(PlaneError::MalformedReply(
                "inconsistent edit receipt".into(),
            ));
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
        // A class that is not in the dictionary, and a refusal without one.
        let (code, ..) = answered("fos service list", Some(&refused("new")));
        assert_eq!(code, 16);
        let bare = r#"{"ok":false,"meta":{"request_id":"{}"},"error":{"code":"ANY"}}"#;
        assert_eq!(answered("fos service list", Some(bare)).0, 7);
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
                let (code, out, err) = answered(command, reply);
                assert_eq!(code, if question.is_some() { 11 } else { 7 }, "{at}: {err}");
                assert!(
                    out.is_empty() && !err.contains("obey me"),
                    "{at}: {out}{err}"
                );
                assert!(err.contains(question.unwrap_or("")), "{at}: {err}");
                assert!(!err.contains("my-own-key"), "{at}: {err}");

                let (code, out, _) = answered(&format!("{command} --json"), reply);
                assert_eq!(code, if question.is_some() { 11 } else { 7 }, "{at}");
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
                    assert_eq!((wrote, again), (Some("none"), Some(true)), "{at}");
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
}
