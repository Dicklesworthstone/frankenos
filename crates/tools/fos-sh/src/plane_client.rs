//! Standalone `std`-only Unix-domain-socket Nerve client for `fos-sh` (`RUN.01` + `HST.02`).
//!
//! Speaks the exact line-delimited JSON Nerve envelope protocol served by `hosted-plane`
//! on `nerve.sock`, without linking any service crate (plan §32.1).
//! Enforces strict `request_id` correlation (`fos-m58s`), bounded frame caps (64 KiB request,
//! 1 MiB reply), and fail-closed error reporting (Doctrine C8, C10).
#![forbid(unsafe_code)]

use std::fmt;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static NEXT_PLANE_CLIENT_ID: AtomicU64 = AtomicU64::new(1);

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

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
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
    BeforeDispatch(String),
    Transport(String),
    MismatchedRequestId {
        expected: String,
        observed: String,
    },
    MalformedReply(String),
    Remote {
        code: String,
        message: String,
        raw_envelope: String,
    },
}

impl fmt::Display for PlaneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::BeforeDispatch(msg) | Self::Transport(msg) => {
                write!(f, "TRANSPORT_INTERRUPTED: {msg}")
            }
            Self::MismatchedRequestId { expected, observed } => write!(
                f,
                "MISMATCHED_REQUEST_ID: expected `{expected}`, observed `{observed}`"
            ),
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
            && args.get("per_agent_budget") == Some(&JsonVal::Int(budget))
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
}

impl PlaneClient {
    pub fn new(sock_path: PathBuf) -> Self {
        Self {
            sock_path,
            client_tag: NEXT_PLANE_CLIENT_ID.fetch_add(1, Ordering::Relaxed),
            next_req: Arc::new(AtomicU64::new(1)),
            next_op: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn sock_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn call(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
    ) -> Result<PlaneReply, PlaneError> {
        let req_seq = self.next_req.fetch_add(1, Ordering::Relaxed);
        let op_seq = self.next_op.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let req_id = format!("fos-sh-req-{pid}-{}-{req_seq}", self.client_tag);
        let op_id = format!("fos-sh-op-{pid}-{}-{op_seq}", self.client_tag);

        let req = JsonVal::obj(vec![
            ("request_id", JsonVal::s(&req_id)),
            ("surface", JsonVal::s("fos")),
            ("principal", JsonVal::s(principal)),
            ("tool_participating", JsonVal::Bool(true)),
            ("op_id", JsonVal::s(&op_id)),
            ("method", JsonVal::s(method)),
            ("args", args),
        ]);

        let mut stream = UnixStream::connect(&self.sock_path).map_err(|e| {
            PlaneError::BeforeDispatch(format!("connect {}: {e}", self.sock_path.display()))
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

        let mut wire = req.to_json_string();
        wire.push('\n');
        if wire.len() > MAX_FRAME_BYTES {
            return Err(PlaneError::BeforeDispatch(
                "nerve.sock request exceeded MAX_FRAME_BYTES".into(),
            ));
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
                    && (parsed.get("data").is_some()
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
            let code = parsed
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_str)
                .ok_or_else(|| PlaneError::MalformedReply("missing error code".into()))?
                .to_string();
            let message = parsed
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(JsonVal::as_str)
                .unwrap_or("hosted plane refused operation")
                .to_string();
            return Err(PlaneError::Remote {
                code,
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
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{\"witness_head_seq\":7}}}}\n"
                    ),
                    1 => "{\"ok\":true,\"meta\":{\"request_id\":\"WRONG-ID\",\"posture\":\"COOPERATIVE_GATE\"},\"data\":{}}\n".to_string(),
                    2 => format!(
                        "{{\"ok\":false,\"meta\":{full_meta},\"error\":{{\"code\":\"LEASE_CONFLICT\",\"message\":\"held by alice\"}}}}\n"
                    ),
                    // Missing Hosted metadata fields on edit error must be rejected.
                    3 => format!(
                        "{{\"ok\":false,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"error\":{{\"code\":\"LEASE_CONFLICT\",\"message\":\"held by alice\"}}}}\n"
                    ),
                    // Wrong principal in edit receipt must be rejected.
                    4 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"mallory\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":88,\"replayed\":false}}}}\n"
                    ),
                    // Wrong cost in edit receipt must be rejected.
                    5 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"alice\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":3,\"charged\":3,\"budget_available_after\":87,\"replayed\":false}}}}\n"
                    ),
                    // Matching normalized path + full metadata succeeds.
                    6 => format!(
                        "{{\"ok\":true,\"meta\":{full_meta},\"data\":{{\"op_id\":\"op-1\",\"agent\":\"alice\",\"path\":\"src/app.rs\",\"witness_seq\":5,\"cost\":2,\"charged\":2,\"budget_available_after\":88,\"replayed\":false}}}}\n"
                    ),
                    // Missing `data` payload on ok=true MUST fail closed as MalformedReply!
                    7 => format!(
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}}}}\n"
                    ),
                    // Truncated reply missing trailing newline MUST fail closed as Transport error!
                    _ => format!(
                        "{{\"ok\":true,\"meta\":{{\"request_id\":\"{req_id}\",\"posture\":\"COOPERATIVE_GATE\"}},\"data\":{{\"witness_head_seq\":7}}}}"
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
            PlaneError::Remote { ref code, .. } if code == "LEASE_CONFLICT"
        ));

        let edit_args = || {
            JsonVal::obj(vec![
                ("path", JsonVal::s("./src/app.rs")),
                ("content", JsonVal::s("B")),
                ("cost", JsonVal::Int(2)),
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
