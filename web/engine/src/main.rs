//! The website's engine. One JSON request on stdin, one JSON response on stdout.
//!
//! Nothing here reimplements FrankenOS. `kernel` and `campaign` drive the kernel's own region and
//! object code beside the independent reference model, `oracle` hands the checker a damaged state,
//! `warden` and `labels` run the policy engines the kernel links, `witness` hashes records the way
//! the guest's log does, and `nerve` is the interface compiler.
#![forbid(unsafe_code)]

// nervec's library also holds its Unix socket servers, which have no WebAssembly build. These are
// the compiler's own files, included one by one.
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/ast.rs"]
mod ast;
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/codegen.rs"]
mod codegen;
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/contract_kit.rs"]
mod contract_kit;
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/json.rs"]
mod json;
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/parser.rs"]
mod parser;
#[allow(dead_code)]
#[path = "../../../crates/tools/nervec/src/sha256.rs"]
mod sha256;

mod kernel;
mod policy;

use json::{JsonValue, parse_json};
use std::io::{Read, Write};

pub type Reply = Result<Vec<(&'static str, JsonValue)>, String>;

pub fn s(v: impl Into<String>) -> JsonValue {
    JsonValue::Str(v.into())
}

pub fn n(v: u64) -> JsonValue {
    JsonValue::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

pub fn obj(pairs: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(pairs.into_iter().map(|(k, v)| (k.to_owned(), v)).collect())
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// A variant's name without its fields.
pub fn name(v: &impl std::fmt::Debug) -> String {
    let full = format!("{v:?}");
    full.split([' ', '(', '{']).next().unwrap_or("").to_owned()
}

pub fn num(req: &JsonValue, key: &str) -> Result<u64, String> {
    req.get(key)
        .and_then(JsonValue::as_i64)
        .and_then(|v| u64::try_from(v).ok())
        .ok_or_else(|| format!("missing number {key}"))
}

pub fn text<'a>(req: &'a JsonValue, key: &str) -> Result<&'a str, String> {
    req.get(key)
        .and_then(JsonValue::as_str)
        .ok_or_else(|| format!("missing text {key}"))
}

pub fn list<'a>(req: &'a JsonValue, key: &str) -> Result<&'a [JsonValue], String> {
    req.get(key)
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("missing list {key}"))
}

/// Compiles an interface definition and returns the files `nervec generate` would write.
fn nerve(req: &JsonValue) -> Reply {
    let source = text(req, "source")?;
    match parser::parse_and_validate(source) {
        Ok(iface) => {
            let bundle = codegen::generate_bundle(&iface, source);
            let files = bundle
                .files
                .into_iter()
                .map(|(k, v)| (k, JsonValue::Str(v)));
            Ok(vec![
                ("files", JsonValue::Object(files.collect())),
                ("source", s(bundle.source_sha256)),
            ])
        }
        Err(found) => Ok(vec![(
            "diagnostics",
            JsonValue::Array(found.iter().map(|d| s(d.to_string())).collect()),
        )]),
    }
}

fn answer(input: &str) -> Reply {
    let req = parse_json(input).map_err(|e| e.to_string())?;
    match text(&req, "op")? {
        "kernel" => kernel::script(&req),
        "campaign" => kernel::campaign(&req),
        "oracle" => kernel::defects(),
        "warden" => policy::warden(&req),
        "labels" => policy::labels(&req),
        "witness" => policy::witness(&req),
        "nerve" => nerve(&req),
        other => Err(format!("unknown op {other}")),
    }
}

fn main() {
    let mut input = String::new();
    let reply = match std::io::stdin().read_to_string(&mut input) {
        Ok(_) => answer(&input),
        Err(e) => Err(e.to_string()),
    };
    let body = match reply {
        Ok(mut pairs) => {
            pairs.push(("ok", JsonValue::Bool(true)));
            obj(pairs)
        }
        Err(error) => obj(vec![("ok", JsonValue::Bool(false)), ("error", s(error))]),
    };
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(body.to_canonical_string().as_bytes());
}
