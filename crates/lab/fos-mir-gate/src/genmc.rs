//! GOV.09 G2 bounded GenMC harnesses (`fos-xhm`, plan §29.2, §29.7, §32.2).
//!
//! A harness wraps a reduced Rust protocol (the subject) in a deterministic
//! driver: each `thread` call runs in its own GenMC thread while the main thread
//! evaluates `observe` and asserts `check` through GenMC's error hook. GenMC
//! compiles the harness to LLVM IR with a separately pinned proof toolchain
//! whose LLVM major must match GenMC's own, then explores it under RC11 or IMM
//! with a stated loop bound.
//!
//! The record binds the verdict to the subject's GOV.09 receipt (source, MIR,
//! pinned compiler) and to the exact IR GenMC checked, and lists the declared
//! intrinsics and GenMC warnings. A clean verdict is always bounded and never
//! claims exhaustive coverage. Anything GenMC cannot model, or any output that
//! does not prove a complete run of this harness, is `Uncovered` and does not
//! pass.

use std::fmt::Write as _;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use std::collections::BTreeSet;

use crate::analysis::{AnalysisReport, TraceEvent, json_escape};
use crate::json;
use crate::sha256::{Sha256, digest_hex};
use crate::{
    GateConfig, GateUnavailable, ScratchGuard, create_scratch_dir, query_compiler_version,
};

/// First meaningful line of every harness spec.
pub const SPEC_HEADER: &str = "fos-genmc-harness = 1";
/// Record schema written by [`HarnessRecord::to_json_line`].
/// 2: records carry the GenMC/MIR trace comparison and digest every result field.
pub const RECORD_SCHEMA: u32 = 2;
/// Largest GenMC transcript read; every explored graph is printed.
const MAX_GENMC_OUTPUT: u64 = 64 * 1024 * 1024;
pub const MAX_THREADS: usize = 4;
pub const MAX_UNROLL: u32 = 16;
pub const GENMC_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_EXPR_LEN: usize = 160;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Model {
    Rc11,
    Imm,
}

impl Model {
    pub fn name(self) -> &'static str {
        match self {
            Self::Rc11 => "rc11",
            Self::Imm => "imm",
        }
    }

    fn flag(self) -> &'static str {
        match self {
            Self::Rc11 => "--rc11",
            Self::Imm => "--imm",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HarnessSpec {
    pub case: String,
    pub model: Model,
    pub unroll: u32,
    pub threads: Vec<String>,
    pub observe: String,
    pub check: String,
}

/// A refused spec or subject. `line` is 1-based, or 0 when the whole input is at fault.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpecError {
    pub reason: &'static str,
    pub line: usize,
}

fn spec_err(reason: &'static str, line: usize) -> SpecError {
    SpecError { reason, line }
}

/// Parse a harness spec. Every key except `thread` appears exactly once.
pub fn parse_spec(raw: &str) -> Result<HarnessSpec, SpecError> {
    let mut header_seen = false;
    let mut case = None;
    let mut model = None;
    let mut unroll = None;
    let mut observe = None;
    let mut check = None;
    let mut threads = Vec::new();

    for (idx, line) in raw.lines().enumerate() {
        let n = idx + 1;
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if !header_seen {
            if line != SPEC_HEADER {
                return Err(spec_err("MissingHeader", n));
            }
            header_seen = true;
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(spec_err("MalformedLine", n));
        };
        let (key, value) = (key.trim(), value.trim());
        let slot = match key {
            "case" => &mut case,
            "model" => &mut model,
            "unroll" => &mut unroll,
            "observe" => &mut observe,
            "check" => &mut check,
            "thread" => {
                validate_expr(value).map_err(|r| spec_err(r, n))?;
                if threads.len() == MAX_THREADS {
                    return Err(spec_err("TooManyThreads", n));
                }
                threads.push(value.to_owned());
                continue;
            }
            _ => return Err(spec_err("UnknownKey", n)),
        };
        if slot.is_some() {
            return Err(spec_err("DuplicateKey", n));
        }
        *slot = Some((value.to_owned(), n));
    }
    if !header_seen {
        return Err(spec_err("MissingHeader", 0));
    }

    let (case, n) = case.ok_or(spec_err("MissingCase", 0))?;
    let case_ok = !case.is_empty()
        && case.len() <= 48
        && case
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if !case_ok {
        return Err(spec_err("InvalidCase", n));
    }
    let (model, n) = model.ok_or(spec_err("MissingModel", 0))?;
    let model = match model.as_str() {
        "rc11" => Model::Rc11,
        "imm" => Model::Imm,
        _ => return Err(spec_err("UnsupportedModel", n)),
    };
    let (unroll, n) = unroll.ok_or(spec_err("MissingBound", 0))?;
    let unroll = match unroll.parse::<u32>() {
        Ok(k) if (1..=MAX_UNROLL).contains(&k) => k,
        _ => return Err(spec_err("InvalidBound", n)),
    };
    if threads.is_empty() {
        return Err(spec_err("MissingThread", 0));
    }
    let (observe, n) = observe.ok_or(spec_err("MissingObservation", 0))?;
    validate_expr(&observe).map_err(|r| spec_err(r, n))?;
    let (check, n) = check.ok_or(spec_err("MissingCheck", 0))?;
    validate_expr(&check).map_err(|r| spec_err(r, n))?;
    if !has_word(&check, "observed") {
        return Err(spec_err("CheckIgnoresObservation", n));
    }
    Ok(HarnessSpec {
        case,
        model,
        unroll,
        threads,
        observe,
        check,
    })
}

/// Expressions are single Rust expressions over the subject's public items. No
/// braces, semicolons, literals with quotes, attributes, macros or reserved
/// harness identifiers, so a spec can neither add items nor reach the error hook.
fn validate_expr(expr: &str) -> Result<(), &'static str> {
    if expr.is_empty() || expr.len() > MAX_EXPR_LEN {
        return Err("InvalidExpression");
    }
    let bytes = expr.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        let allowed = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'_' | b' '
                    | b'('
                    | b')'
                    | b','
                    | b'.'
                    | b':'
                    | b'|'
                    | b'='
                    | b'<'
                    | b'>'
                    | b'&'
                    | b'-'
                    | b'+'
                    | b'*'
                    | b'!'
            );
        if !allowed || (b == b'!' && bytes.get(i + 1) != Some(&b'=')) {
            return Err("UnsafeExpression");
        }
    }
    for word in ["unsafe", "extern", "static", "main"] {
        if has_word(expr, word) {
            return Err("UnsafeExpression");
        }
    }
    if expr.contains("__VERIFIER") || expr.contains("fos_genmc") {
        return Err("ReservedIdentifier");
    }
    Ok(())
}

fn has_word(text: &str, word: &str) -> bool {
    let is_ident = |c: char| c.is_ascii_alphanumeric() || c == '_';
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// A generated harness and the digests that identify its inputs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Harness {
    pub text: String,
    pub label: String,
    pub sha256: String,
    pub spec_sha256: String,
    pub subject_sha256: String,
}

/// Reject `#[path = ...]` attributes and out-of-line `mod <ident>;` declarations
/// in single-file reduced GenMC subjects so external files cannot bypass scanning
/// or `subject_sha256` hashing.
fn has_external_module_decl(subject: &str) -> bool {
    // Strip line and block comments and string/char literals before scanning tokens.
    let bytes = subject.as_bytes();
    let mut cleaned = String::with_capacity(subject.len());
    let mut i = 0usize;
    let mut block_depth = 0usize;
    while i < bytes.len() {
        if block_depth > 0 {
            if bytes[i..].starts_with(b"/*") {
                block_depth += 1;
                i += 2;
            } else if bytes[i..].starts_with(b"*/") {
                block_depth -= 1;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"//") {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i..].starts_with(b"/*") {
            block_depth = 1;
            i += 2;
            continue;
        }
        // Raw string literals (`r"..."`, `r#"..."#`, `br#"..."#`, `cr#"..."#`) have no backslash escapes.
        let at_ident_boundary = i == 0
            || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
        let raw_prefix = if at_ident_boundary && bytes[i] == b'r' {
            Some(1usize)
        } else if at_ident_boundary
            && matches!(bytes[i], b'b' | b'c')
            && bytes.get(i + 1) == Some(&b'r')
        {
            Some(2usize)
        } else {
            None
        };
        if let Some(plen) = raw_prefix {
            let mut j = i + plen;
            let mut hashes = 0usize;
            while j < bytes.len() && bytes[j] == b'#' {
                hashes += 1;
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'"' {
                j += 1;
                while j < bytes.len() {
                    if bytes[j] == b'"' {
                        let mut k = j + 1;
                        let mut matched = 0usize;
                        while matched < hashes && k < bytes.len() && bytes[k] == b'#' {
                            matched += 1;
                            k += 1;
                        }
                        if matched == hashes {
                            j = k;
                            break;
                        }
                    }
                    j += 1;
                }
                i = j;
                cleaned.push(' ');
                continue;
            }
        }
        if bytes[i] == b'"'
            || (at_ident_boundary
                && matches!(bytes[i], b'b' | b'c')
                && bytes.get(i + 1) == Some(&b'"'))
        {
            i += if bytes[i] == b'"' { 1 } else { 2 };
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i = (i + 2).min(bytes.len());
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            cleaned.push(' ');
            continue;
        }
        if bytes[i] == b'\'' {
            // Skip char literal `'x'`, `'§'`, or `'\x'` without swallowing lifetimes `'a`.
            if i + 2 < bytes.len() && bytes[i + 1] == b'\\' {
                let mut j = i + 1;
                let mut closed = false;
                while j < bytes.len() {
                    if bytes[j] == b'\\' {
                        j = (j + 2).min(bytes.len());
                        continue;
                    }
                    if bytes[j] == b'\'' {
                        j += 1;
                        closed = true;
                        break;
                    }
                    if bytes[j] == b'\n' {
                        break;
                    }
                    j += 1;
                }
                if closed {
                    i = j;
                    cleaned.push(' ');
                    continue;
                }
            } else if let Some(rest) = subject.get(i + 1..) {
                let mut chars = rest.chars();
                if let Some(ch) = chars.next()
                    && ch != '\n'
                    && chars.next() == Some('\'')
                {
                    i += 1 + ch.len_utf8() + 1;
                    cleaned.push(' ');
                    continue;
                }
            }
        }
        let ch = subject[i..].chars().next().unwrap();
        cleaned.push(ch);
        i += ch.len_utf8();
    }

    // Tokenize into identifiers and single punctuation characters.
    let mut tokens: Vec<&str> = Vec::new();
    let cb = cleaned.as_bytes();
    let mut pos = 0usize;
    while pos < cb.len() {
        let ch = cleaned[pos..].chars().next().unwrap();
        if ch.is_whitespace() {
            pos += ch.len_utf8();
            continue;
        }
        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = pos;
            while pos < cb.len() {
                let c = cleaned[pos..].chars().next().unwrap();
                if c.is_ascii_alphanumeric() || c == '_' {
                    pos += c.len_utf8();
                } else {
                    break;
                }
            }
            tokens.push(&cleaned[start..pos]);
        } else {
            let end = pos + ch.len_utf8();
            tokens.push(&cleaned[pos..end]);
            pos = end;
        }
    }

    // Reject:
    // 1. Any `path` attribute key inside `#[...]` (including `#[cfg_attr(..., path = ...)]`),
    // 2. Any out-of-line `mod foo;` or `mod r#foo;` declaration (any `mod` not followed by `{`),
    // 3. Any `include!`, `include_str!`, or `include_bytes!` macro invocation.
    let mut idx = 0usize;
    while idx < tokens.len() {
        if tokens[idx] == "#" && tokens.get(idx + 1) == Some(&"[") {
            let mut depth = 0usize;
            let mut j = idx + 1;
            while j < tokens.len() {
                if tokens[j] == "[" {
                    depth += 1;
                } else if tokens[j] == "]" {
                    depth -= 1;
                    if depth == 0 {
                        break;
                    }
                } else if tokens[j] == "path" && tokens.get(j + 1) == Some(&"=") {
                    return true;
                }
                j += 1;
            }
        }
        if tokens[idx] == "mod" {
            let mut next = idx + 1;
            if tokens.get(next) == Some(&"r") && tokens.get(next + 1) == Some(&"#") {
                next += 2;
            }
            if tokens.get(next).is_some() && tokens.get(next + 1) != Some(&"{") {
                return true;
            }
        }
        if matches!(tokens[idx], "include" | "include_str" | "include_bytes")
            && tokens.get(idx + 1) == Some(&"!")
        {
            return true;
        }
        idx += 1;
    }
    false
}

/// Parse the primary conflicting event `(thread, index)` from non-assertion GenMC
/// error headers such as `Event (1, 1) conflicts with event (0, 3) in graph:`.
fn parse_conflict_event_coord(section: &str) -> Option<(u32, u32)> {
    for line in section.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Event (")
            .or_else(|| trimmed.split_once("Event (").map(|(_, r)| r))
        else {
            continue;
        };
        let Some((coords, _)) = rest.split_once(')') else {
            continue;
        };
        let Some((t_str, i_str)) = coords.split_once(',') else {
            continue;
        };
        if let (Ok(t), Ok(i)) = (t_str.trim().parse::<u32>(), i_str.trim().parse::<u32>()) {
            return Some((t, i));
        }
    }
    None
}

/// Emit the harness text. Output depends only on the spec and subject bytes.
pub fn emit_harness(
    spec: &HarnessSpec,
    spec_raw: &str,
    subject: &str,
) -> Result<Harness, SpecError> {
    if subject.contains("#![") {
        return Err(spec_err("SubjectInnerAttribute", 0));
    }
    let words: Vec<&str> = subject
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|w| !w.is_empty())
        .collect();
    if words.windows(2).any(|w| w == ["fn", "main"]) {
        return Err(spec_err("SubjectDefinesMain", 0));
    }
    if subject.contains("__VERIFIER") || subject.contains("fos_genmc") {
        return Err(spec_err("ReservedIdentifier", 0));
    }
    if has_external_module_decl(subject) {
        return Err(spec_err("ExternalModuleForbidden", 0));
    }
    let spec_sha256 = digest_hex(spec_raw.as_bytes());
    let subject_sha256 = digest_hex(subject.as_bytes());
    // The label binds both inputs, so IR replayed from another harness is foreign.
    let mut id = Sha256::new();
    id.update_len_prefixed("spec", spec_sha256.as_bytes());
    id.update_len_prefixed("subject", subject_sha256.as_bytes());
    let label = format!("fos-genmc:{}:{}", spec.case, &id.finalize_hex()[..16]);

    fn push_fmt(dst: &mut String, args: core::fmt::Arguments<'_>) {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "fmt::Write for String is infallible"
        )]
        let _ = dst.write_fmt(args);
    }

    let mut t = String::new();
    push_fmt(
        &mut t,
        format_args!(
            "// fos-mir-gate GOV.09 G2 bounded GenMC harness, schema {RECORD_SCHEMA}. Generated: never edit or ship.\n"
        ),
    );
    push_fmt(
        &mut t,
        format_args!(
            "// case={} model={} unroll={} spec_sha256={spec_sha256} subject_sha256={subject_sha256}\n",
            spec.case,
            spec.model.name(),
            spec.unroll
        ),
    );
    t.push_str("#![allow(dead_code, unused_imports, unused_variables, unused_mut)]\n\n");
    t.push_str("mod subject {\n");
    t.push_str(subject);
    if !subject.ends_with('\n') {
        t.push('\n');
    }
    t.push_str("}\nuse subject::*;\n\n");
    t.push_str("unsafe extern \"C\" {\n");
    t.push_str(
        "    fn __VERIFIER_assert_fail(cond: *const ::core::ffi::c_char, file: *const ::core::ffi::c_char, line: ::core::primitive::i32);\n",
    );
    t.push_str("}\n\n");
    t.push_str("fn fos_genmc_check(ok: ::core::primitive::bool) {\n    if !ok {\n");
    t.push_str("        // SAFETY: GenMC's error hook reads two NUL-terminated static strings.\n");
    push_fmt(
        &mut t,
        format_args!(
            "        unsafe {{ __VERIFIER_assert_fail(c\"{label}\".as_ptr(), c\"fos-mir-gate\".as_ptr(), 0) }}\n"
        ),
    );
    t.push_str("    }\n}\n");
    for (i, call) in spec.threads.iter().enumerate() {
        push_fmt(
            &mut t,
            format_args!("\nfn fos_genmc_thread_{i}() {{\n    let _ = {call};\n}}\n"),
        );
    }
    t.push_str("\nfn main() {\n");
    for i in 0..spec.threads.len() {
        t.push_str("    // SAFETY: genmc-std starts a plain fn item that captures nothing.\n");
        push_fmt(
            &mut t,
            format_args!(
                "    let _fos_genmc_t{i} = unsafe {{ ::std::thread::spawn_f(fos_genmc_thread_{i}) }};\n"
            ),
        );
    }
    push_fmt(&mut t, format_args!("    let observed = {};\n", spec.observe));
    push_fmt(&mut t, format_args!("    fos_genmc_check({});\n", spec.check));
    t.push_str("}\n");

    let sha256 = digest_hex(t.as_bytes());
    Ok(Harness {
        text: t,
        label,
        sha256,
        spec_sha256,
        subject_sha256,
    })
}

/// The GenMC binary and the proof toolchain it compiles Rust with.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GenmcKit {
    pub genmc_bin: PathBuf,
    pub proof_rustc: PathBuf,
    /// Expected `"<version> <commit>"`, e.g. `"v0.20.0 fab5bba"`.
    pub genmc_pin: Option<String>,
    /// Expected `rustc -V` without the `rustc ` prefix.
    pub proof_rustc_pin: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ToolVersions {
    pub genmc_version: String,
    pub genmc_commit: String,
    pub genmc_llvm: String,
    pub proof_rustc: String,
    pub proof_llvm: String,
}

/// Parse `genmc --version`: `(version, commit, llvm)`.
pub fn parse_genmc_version(out: &str) -> Option<(String, String, String)> {
    let mut found = None;
    let mut llvm = None;
    for line in out.lines().map(str::trim) {
        if let Some(rest) = line.strip_prefix("GenMC v") {
            let (version, tail) = rest.split_once(' ')?;
            let commit = tail.strip_prefix("(commit #")?.strip_suffix(')')?;
            found = Some((format!("v{version}"), commit.to_owned()));
        } else if let Some(rest) = line.strip_prefix("Built with LLVM ") {
            llvm = Some(rest.split_whitespace().next()?.to_owned());
        }
    }
    let (version, commit) = found?;
    Some((version, commit, llvm?))
}

/// Parse `rustc -vV`: `(release line without "rustc ", llvm)`.
pub fn parse_rustc_version(out: &str) -> Option<(String, String)> {
    let release = out
        .lines()
        .next()?
        .strip_prefix("rustc ")?
        .trim()
        .to_owned();
    let llvm = out
        .lines()
        .find_map(|l| l.strip_prefix("LLVM version: "))?
        .trim()
        .to_owned();
    Some((release, llvm))
}

fn llvm_major(version: &str) -> &str {
    version.split('.').next().unwrap_or("")
}

/// Refuse a kit whose proof toolchain and GenMC disagree on the LLVM major, or
/// that differs from a stated pin.
pub fn check_kit(kit: &GenmcKit, v: &ToolVersions) -> Result<(), GateUnavailable> {
    let refuse = |reason: &str| {
        Err(GateUnavailable {
            reason: reason.to_owned(),
        })
    };
    if llvm_major(&v.genmc_llvm).is_empty()
        || llvm_major(&v.genmc_llvm) != llvm_major(&v.proof_llvm)
    {
        return refuse("ProofLlvmMismatch");
    }
    if let Some(pin) = &kit.genmc_pin
        && *pin != format!("{} {}", v.genmc_version, v.genmc_commit)
    {
        return refuse("GenmcPinMismatch");
    }
    if let Some(pin) = &kit.proof_rustc_pin
        && *pin != v.proof_rustc
    {
        return refuse("ProofRustcPinMismatch");
    }
    Ok(())
}

pub fn probe_kit(kit: &GenmcKit) -> Result<ToolVersions, GateUnavailable> {
    let run = |bin: &Path, arg: &str, missing: &str| -> Result<String, GateUnavailable> {
        let out = Command::new(bin)
            .arg(arg)
            .output()
            .map_err(|_| GateUnavailable {
                reason: missing.to_owned(),
            })?;
        if !out.status.success() {
            return Err(GateUnavailable {
                reason: missing.to_owned(),
            });
        }
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    };
    let bad = |reason: &str| GateUnavailable {
        reason: reason.to_owned(),
    };
    let genmc = run(&kit.genmc_bin, "--version", "GenmcUnavailable")?;
    let (genmc_version, genmc_commit, genmc_llvm) =
        parse_genmc_version(&genmc).ok_or_else(|| bad("GenmcVersionUnparsed"))?;
    let rustc = run(&kit.proof_rustc, "-vV", "ProofRustcUnavailable")?;
    let (proof_rustc, proof_llvm) =
        parse_rustc_version(&rustc).ok_or_else(|| bad("ProofRustcVersionUnparsed"))?;
    let versions = ToolVersions {
        genmc_version,
        genmc_commit,
        genmc_llvm,
        proof_rustc,
        proof_llvm,
    };
    check_kit(kit, &versions)?;
    Ok(versions)
}

/// One event line of a GenMC execution graph, e.g. `(0, 3): Rrlx (, 0) [INIT]`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GraphEvent {
    pub thread: u32,
    pub index: u32,
    pub kind: String,
    pub value: Option<String>,
    pub rf: Option<String>,
}

impl GraphEvent {
    pub fn is_read(&self) -> bool {
        self.kind.starts_with('R') && self.value.is_some()
    }

    pub fn summary(&self) -> String {
        let mut s = format!("({}, {}) {}", self.thread, self.index, self.kind);
        if let Some(v) = &self.value {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(s, " value={v}");
        }
        if let Some(rf) = &self.rf {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "fmt::Write for String is infallible"
            )]
            let _ = write!(s, " rf={rf}");
        }
        s
    }
}

pub fn parse_graph(output: &str) -> Vec<GraphEvent> {
    output.lines().filter_map(parse_event).collect()
}

fn parse_event(line: &str) -> Option<GraphEvent> {
    let line = line.trim();
    let rest = line.strip_prefix('(')?;
    let (pos, rest) = rest.split_once("): ")?;
    let (thread, index) = pos.split_once(", ")?;
    let thread = thread.parse().ok()?;
    let index = index.parse().ok()?;
    let (kind, tail) = rest.split_once(' ').unwrap_or((rest, ""));
    let mut value = None;
    let mut rf = None;
    if let Some(args) = tail.strip_prefix('(')
        && let Some((inner, after)) = args.split_once(')')
    {
        value = inner.rsplit_once(", ").map(|(_, v)| v.trim().to_owned());
        rf = after
            .trim()
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
            .map(str::to_owned);
    }
    Some(GraphEvent {
        thread,
        index,
        kind: kind.to_owned(),
        value,
        rf,
    })
}

/// The last read the erroring thread made before its error event: the first
/// value the failed check disagreed with.
pub fn last_read_before(events: &[GraphEvent], error: (u32, u32)) -> Option<&GraphEvent> {
    events
        .iter()
        .filter(|e| e.thread == error.0 && e.index < error.1 && e.is_read())
        .max_by_key(|e| e.index)
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Verdict {
    /// No error in any explored execution within the stated bound.
    BoundedClean { executions: u64, blocked: u64 },
    /// GenMC reported an error for this harness.
    Violation {
        error: String,
        message: String,
        error_event: (u32, u32),
        events: Vec<GraphEvent>,
        executions: u64,
    },
    /// GenMC found no error, but it performed memory accesses the subject's
    /// MIR trace export does not declare: the clean result is about other
    /// code, or the export is incomplete. Never a pass.
    TraceDivergence {
        executions: u64,
        divergent: Vec<String>,
    },
    /// Missing model support or an incomplete or foreign result: never a pass.
    Uncovered { reason: String },
}

impl Verdict {
    pub fn name(&self) -> &'static str {
        match self {
            Self::BoundedClean { .. } => "bounded-clean",
            Self::Violation { .. } => "violation",
            Self::TraceDivergence { .. } => "trace-divergence",
            Self::Uncovered { .. } => "uncovered",
        }
    }

    fn uncovered(reason: &str) -> Self {
        Self::Uncovered {
            reason: reason.to_owned(),
        }
    }
}

/// The graph GenMC prints with its error: the lines from `Error:` to the
/// first blank line. Graphs of earlier executions are not part of it.
fn error_graph(output: &str) -> &str {
    let mut offset = 0;
    for line in output.split_inclusive('\n') {
        if line.trim_start().starts_with("Error: ") {
            let section = &output[offset..];
            let end = section.find("\n\n").unwrap_or(section.len());
            return &section[..end];
        }
        offset += line.len();
    }
    ""
}

/// GenMC labels that are not memory accesses.
const CONTROL_EVENTS: [&str; 3] = ["THREAD_CREATE", "THREAD_END", "ERROR"];

/// GenMC's ordering suffixes, which the G1 orderings map onto.
const GENMC_ORDERS: [&str; 5] = ["rlx", "acq", "rel", "ar", "sc"];

/// The G1 trace kind and GenMC ordering suffix of a GenMC memory label:
/// `R`/`W` loads and stores, `UR`/`UW` read-modify-writes, `CR`/`CW`
/// compare-exchanges (G1 counts both as `AtomicRmw`), `F` fences.
fn genmc_access(label: &str) -> Option<(&'static str, &str)> {
    const PREFIXES: [(&str, &str); 7] = [
        ("UR", "AtomicRmw"),
        ("UW", "AtomicRmw"),
        ("CR", "AtomicRmw"),
        ("CW", "AtomicRmw"),
        ("R", "AtomicLoad"),
        ("W", "AtomicStore"),
        ("F", "AtomicFence"),
    ];
    PREFIXES.iter().find_map(|(prefix, kind)| {
        let suffix = label.strip_prefix(prefix)?;
        (!suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_lowercase()))
            .then_some((*kind, suffix))
    })
}

/// GenMC's suffix for a G1 ordering; `None` (any ordering) for `Opaque` or
/// an ordering G1 could not resolve.
fn genmc_order(ordering: &str) -> Option<&'static str> {
    match ordering {
        "Relaxed" => Some("rlx"),
        "Acquire" => Some("acq"),
        "Release" => Some("rel"),
        "AcqRel" => Some("ar"),
        "SeqCst" => Some("sc"),
        _ => None,
    }
}

/// GenMC's explored traces against the subject's G1 MIR trace export.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct TraceComparison {
    /// GenMC memory labels a MIR trace event explains.
    pub matched: Vec<String>,
    /// GenMC memory labels no MIR trace event explains.
    pub divergent: Vec<String>,
    /// MIR trace events (`kind/ordering`) no explored execution performed.
    pub unexercised: Vec<String>,
    /// GenMC labels with no MIR counterpart to compare (non-atomic or unknown).
    pub uncompared: Vec<String>,
}

/// Compare every label GenMC printed (all explored graphs and the error
/// graph) with the subject's MIR trace events, by access kind and ordering.
/// Per subject, not per thread.
pub fn compare_traces(events: &[GraphEvent], mir: &[TraceEvent]) -> TraceComparison {
    let observed: BTreeSet<&str> = events.iter().map(|e| e.kind.as_str()).collect();
    let declared: BTreeSet<(&str, &str)> = mir
        .iter()
        .filter(|t| {
            matches!(
                t.kind.as_str(),
                "AtomicLoad" | "AtomicStore" | "AtomicRmw" | "AtomicFence"
            )
        })
        .map(|t| (t.kind.as_str(), t.ordering.as_str()))
        .collect();
    let explains = |kind: &str, ordering: &str, label: &str| {
        genmc_access(label).is_some_and(|(k, suffix)| {
            k == kind && genmc_order(ordering).is_none_or(|o| o == suffix)
        })
    };
    let mut out = TraceComparison::default();
    for label in &observed {
        if CONTROL_EVENTS.contains(label) {
            continue;
        }
        match genmc_access(label) {
            Some((_, suffix)) if GENMC_ORDERS.contains(&suffix) => {
                if declared.iter().any(|(k, o)| explains(k, o, label)) {
                    out.matched.push((*label).to_owned());
                } else {
                    out.divergent.push((*label).to_owned());
                }
            }
            _ => out.uncompared.push((*label).to_owned()),
        }
    }
    for (kind, ordering) in &declared {
        if !observed.iter().any(|label| explains(kind, ordering, label)) {
            out.unexercised.push(format!("{kind}/{ordering}"));
        }
    }
    out
}

fn count_after(output: &str, prefix: &str) -> Option<u64> {
    output
        .lines()
        .find_map(|l| l.trim().strip_prefix(prefix))
        .and_then(|v| v.trim().parse().ok())
}

/// Classify one GenMC run of the harness labelled `label`.
pub fn classify(exit: Option<i32>, output: &str, label: &str) -> Verdict {
    const UNSUPPORTED: [(&str, &str); 5] = [
        ("INTERNAL FAILURE", "GenmcInternalFailure"),
        ("LLVM ERROR", "UnsupportedLlvmConstruct"),
        (
            "Tried to execute an unknown external function",
            "UnknownExternalFunction",
        ),
        ("'rustc' failed", "ProofCompileFailed"),
        ("'cargo build' failed", "ProofCompileFailed"),
    ];
    for (needle, reason) in UNSUPPORTED {
        if output.contains(needle) {
            return Verdict::uncovered(reason);
        }
    }
    let clean = output
        .lines()
        .any(|l| l.trim() == "No errors were detected.");
    let error = output
        .lines()
        .find_map(|l| l.trim().strip_prefix("Error: "))
        .map(str::to_owned);
    let executions = count_after(output, "Number of complete executions explored:");
    let blocked = count_after(output, "Number of blocked executions seen:").unwrap_or(0);

    match (exit, clean, error) {
        (Some(0), true, None) => match executions {
            Some(n) if n > 0 => Verdict::BoundedClean {
                executions: n,
                blocked,
            },
            _ => Verdict::uncovered("NoExecutions"),
        },
        (Some(code), false, Some(error)) if code != 0 => {
            let message = output
                .lines()
                .map(str::trim)
                .find(|l| l.starts_with("Assertion violation: "))
                .unwrap_or("")
                .to_owned();
            if let Some(found) = message.strip_prefix("Assertion violation: ")
                && found != label
            {
                return Verdict::uncovered("ForeignAssertion");
            }
            let err_section = error_graph(output);
            let events = parse_graph(err_section);
            let errors: Vec<&GraphEvent> = events.iter().filter(|e| e.kind == "ERROR").collect();
            let error_event = match errors.as_slice() {
                [err] => (err.thread, err.index),
                [] if message.is_empty() => {
                    let Some(coord) = parse_conflict_event_coord(err_section)
                        .or_else(|| events.last().map(|e| (e.thread, e.index)))
                    else {
                        return Verdict::uncovered("MissingErrorEvent");
                    };
                    coord
                }
                _ => return Verdict::uncovered("MissingErrorEvent"),
            };
            Verdict::Violation {
                error,
                message,
                error_event,
                executions: executions.unwrap_or(0),
                events,
            }
        }
        _ => Verdict::uncovered("InconsistentVerdict"),
    }
}

/// Facts read from the exact IR GenMC checked.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IrFacts {
    pub sha256: String,
    pub producers: Vec<String>,
    pub intrinsics: Vec<String>,
    pub has_label: bool,
}

pub fn ir_facts(ir: &str, label: &str) -> IrFacts {
    let mut producers = Vec::new();
    if let Some(list) = ir
        .lines()
        .find_map(|l| l.strip_prefix("!llvm.ident = !{"))
        .and_then(|l| l.strip_suffix('}'))
    {
        for id in list.split(',').map(str::trim) {
            let def = format!("{id} = !{{!\"");
            let text = ir
                .lines()
                .find_map(|l| l.strip_prefix(def.as_str()))
                .and_then(|l| l.strip_suffix("\"}"))
                .unwrap_or("");
            producers.push(text.to_owned());
        }
    }
    let mut intrinsics: Vec<String> = ir
        .lines()
        .filter(|l| l.starts_with("declare "))
        .filter_map(|l| {
            let at = l.find("@llvm.")?;
            let name = &l[at + 1..];
            Some(name[..name.find('(')?].to_owned())
        })
        .collect();
    intrinsics.sort();
    intrinsics.dedup();
    IrFacts {
        sha256: digest_hex(ir.as_bytes()),
        producers,
        intrinsics,
        has_label: ir.contains(&format!("c\"{label}\\00\"")),
    }
}

/// The checked IR must come only from the proof toolchain and contain this harness.
pub fn check_ir(facts: &IrFacts, proof_rustc: &str) -> Result<(), &'static str> {
    if facts.producers.is_empty() {
        return Err("MissingIrProvenance");
    }
    let expected = format!("rustc version {proof_rustc}");
    if facts.producers.iter().any(|p| *p != expected) {
        return Err("ForeignIrProducer");
    }
    if !facts.has_label {
        return Err("ForeignHarnessIr");
    }
    Ok(())
}

/// Everything a later gate needs to replay or invalidate one harness result.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct HarnessRecord {
    pub case: String,
    pub model: Model,
    pub unroll: u32,
    pub threads: usize,
    pub verdict: Verdict,
    pub spec_sha256: String,
    pub subject_sha256: String,
    pub subject_receipt: String,
    pub compiler: String,
    pub harness_sha256: String,
    pub ir_sha256: String,
    pub intrinsics: Vec<String>,
    pub trace: TraceComparison,
    pub warnings: Vec<String>,
    /// Error lines from the run, so an uncovered verdict carries its cause.
    /// Informational: not part of [`HarnessRecord::digest`].
    pub diagnostics: Vec<String>,
    pub tools: ToolVersions,
}

impl HarnessRecord {
    fn verdict_fields(&self) -> String {
        match &self.verdict {
            Verdict::BoundedClean {
                executions,
                blocked,
            } => {
                format!("executions={executions} blocked={blocked}")
            }
            Verdict::Violation {
                error,
                message,
                error_event,
                events,
                executions,
            } => {
                let first = last_read_before(events, *error_event)
                    .map(GraphEvent::summary)
                    .unwrap_or_else(|| "none".to_owned());
                format!(
                    "executions={executions} error={error} message={message} error_event=({}, {}) first_divergent_read={first}",
                    error_event.0, error_event.1
                )
            }
            Verdict::TraceDivergence {
                executions,
                divergent,
            } => format!("executions={executions} divergent={}", divergent.join(",")),
            Verdict::Uncovered { reason } => format!("reason={reason}"),
        }
    }

    /// Digest over every input and result field, so any change yields a new record.
    pub fn digest(&self) -> String {
        let mut h = Sha256::new();
        h.update_len_prefixed("schema", RECORD_SCHEMA.to_string().as_bytes());
        h.update_len_prefixed("case", self.case.as_bytes());
        h.update_len_prefixed("model", self.model.name().as_bytes());
        h.update_len_prefixed("unroll", self.unroll.to_string().as_bytes());
        h.update_len_prefixed("threads", self.threads.to_string().as_bytes());
        h.update_len_prefixed("spec", self.spec_sha256.as_bytes());
        h.update_len_prefixed("subject", self.subject_sha256.as_bytes());
        h.update_len_prefixed("receipt", self.subject_receipt.as_bytes());
        h.update_len_prefixed("compiler", self.compiler.as_bytes());
        h.update_len_prefixed("harness", self.harness_sha256.as_bytes());
        h.update_len_prefixed("ir", self.ir_sha256.as_bytes());
        h.update_len_prefixed("genmc", self.tools.genmc_version.as_bytes());
        h.update_len_prefixed("genmc_commit", self.tools.genmc_commit.as_bytes());
        h.update_len_prefixed("genmc_llvm", self.tools.genmc_llvm.as_bytes());
        h.update_len_prefixed("proof_rustc", self.tools.proof_rustc.as_bytes());
        h.update_len_prefixed("proof_llvm", self.tools.proof_llvm.as_bytes());
        h.update_len_prefixed("intrinsics", self.intrinsics.join(",").as_bytes());
        h.update_len_prefixed("verdict", self.verdict.name().as_bytes());
        h.update_len_prefixed("result", self.verdict_fields().as_bytes());
        let lists: [(&str, &[String]); 5] = [
            ("trace_divergent", &self.trace.divergent),
            ("trace_matched", &self.trace.matched),
            ("trace_unexercised", &self.trace.unexercised),
            ("trace_uncompared", &self.trace.uncompared),
            ("warnings", &self.warnings),
        ];
        for (name, items) in lists {
            h.update_len_prefixed(name, items.len().to_string().as_bytes());
            for item in items {
                h.update_len_prefixed(name, item.as_bytes());
            }
        }
        h.finalize_hex()
    }

    pub fn to_json_line(&self) -> String {
        let list = |items: &[String]| {
            items
                .iter()
                .map(|i| format!("\"{}\"", json_escape(i)))
                .collect::<Vec<_>>()
                .join(",")
        };
        format!(
            "{{\"case\":\"{}\",\"compiler\":\"{}\",\"coverage\":\"bounded\",\"diagnostics\":[{}],\"digest\":\"{}\",\"genmc\":\"{} {}\",\"genmc_llvm\":\"{}\",\"harness_sha256\":\"{}\",\"intrinsics\":[{}],\"ir_sha256\":\"{}\",\"model\":\"{}\",\"proof_llvm\":\"{}\",\"proof_rustc\":\"{}\",\"result\":\"{}\",\"schema\":{RECORD_SCHEMA},\"spec_sha256\":\"{}\",\"subject_receipt\":\"{}\",\"subject_sha256\":\"{}\",\"threads\":{},\"trace_divergent\":[{}],\"trace_matched\":[{}],\"trace_uncompared\":[{}],\"trace_unexercised\":[{}],\"unroll\":{},\"verdict\":\"{}\",\"warnings\":[{}]}}",
            json_escape(&self.case),
            json_escape(&self.compiler),
            list(&self.diagnostics),
            self.digest(),
            json_escape(&self.tools.genmc_version),
            json_escape(&self.tools.genmc_commit),
            json_escape(&self.tools.genmc_llvm),
            self.harness_sha256,
            list(&self.intrinsics),
            self.ir_sha256,
            self.model.name(),
            json_escape(&self.tools.proof_llvm),
            json_escape(&self.tools.proof_rustc),
            json_escape(&self.verdict_fields()),
            self.spec_sha256,
            json_escape(&self.subject_receipt),
            self.subject_sha256,
            self.threads,
            list(&self.trace.divergent),
            list(&self.trace.matched),
            list(&self.trace.uncompared),
            list(&self.trace.unexercised),
            self.unroll,
            self.verdict.name(),
            list(&self.warnings),
        )
    }
}

/// Stored-record fields a fresh run must reproduce, in the order a stale
/// report names them: the record scheme, then the pinned compiler and the
/// subject's MIR receipt, then the proof inputs and tools, then the result.
/// `coverage` is constant and `diagnostics` only explains a result.
pub const BOUND_FIELDS: [&str; 23] = [
    "schema",
    "compiler",
    "subject_receipt",
    "subject_sha256",
    "case",
    "spec_sha256",
    "model",
    "unroll",
    "threads",
    "harness_sha256",
    "proof_rustc",
    "proof_llvm",
    "genmc",
    "genmc_llvm",
    "ir_sha256",
    "intrinsics",
    "verdict",
    "result",
    "trace_divergent",
    "trace_matched",
    "trace_unexercised",
    "trace_uncompared",
    "warnings",
];

/// A bound field of a stored record that a fresh run did not reproduce.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleField {
    pub field: &'static str,
    pub expected: String,
    pub observed: String,
}

/// Compare a stored record (one line from `--genmc-record-out`) with a fresh
/// run of the same harness. Empty means the stored record still holds;
/// otherwise every changed bound field, in [`BOUND_FIELDS`] order. A stored
/// record that matches every field but not its digest is reported as a
/// `digest` change: this scheme did not produce it.
pub fn stale_fields(stored: &str, fresh: &HarnessRecord) -> Result<Vec<StaleField>, &'static str> {
    let stored = json::parse(stored.trim()).map_err(|_| "MalformedExpectedRecord")?;
    if stored.as_obj().is_none() {
        return Err("MalformedExpectedRecord");
    }
    let observed = json::parse(&fresh.to_json_line()).map_err(|_| "MalformedFreshRecord")?;
    // A record from another scheme is stale as a whole, whatever it holds.
    let (expected, now) = (stored.get("schema"), observed.get("schema"));
    if let (Some(expected), Some(now)) = (expected, now)
        && expected != now
    {
        return Ok(vec![StaleField {
            field: "schema",
            expected: render(expected),
            observed: render(now),
        }]);
    }
    let mut stale = Vec::new();
    for field in BOUND_FIELDS {
        let expected = stored.get(field).ok_or("IncompleteExpectedRecord")?;
        let now = observed.get(field).ok_or("MalformedFreshRecord")?;
        if expected != now {
            stale.push(StaleField {
                field,
                expected: render(expected),
                observed: render(now),
            });
        }
    }
    let expected = stored.get("digest").ok_or("IncompleteExpectedRecord")?;
    let now = observed.get("digest").ok_or("MalformedFreshRecord")?;
    if stale.is_empty() && expected != now {
        stale.push(StaleField {
            field: "digest",
            expected: render(expected),
            observed: render(now),
        });
    }
    Ok(stale)
}

/// A printable token for a record value: control characters and spaces
/// removed, at most 96 characters.
fn render(value: &json::Value) -> String {
    let text = match value {
        json::Value::Str(s) => s.clone(),
        json::Value::Int(n) => n.to_string(),
        json::Value::Array(items) => items.iter().map(render).collect::<Vec<_>>().join(","),
        other => format!("{other:?}"),
    };
    text.chars()
        .map(|c| if c.is_whitespace() { '_' } else { c })
        .filter(|c| !c.is_control())
        .take(96)
        .collect()
}

/// Distinct lines selected by `pick`, control characters removed, each cut to
/// 160 characters and at most eight, in first-seen order.
fn excerpt<'a>(output: &'a str, pick: impl Fn(&'a str) -> Option<&'a str>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for line in output.lines().filter_map(|l| pick(l.trim())) {
        let line = line
            .chars()
            .filter(|c| !c.is_control())
            .take(160)
            .collect::<String>();
        if out.len() < 8 && !out.contains(&line) {
            out.push(line);
        }
    }
    out
}

/// GenMC warnings.
fn warnings(output: &str) -> Vec<String> {
    excerpt(output, |l| l.strip_prefix("WARNING: "))
}

/// The lines that explain an uncovered run: tool errors and refused builds.
fn diagnostics(output: &str) -> Vec<String> {
    const MARKS: [&str; 6] = [
        "ERROR",
        "error",
        "INTERNAL FAILURE",
        "LLVM ERROR",
        "WARNING: '",
        "[RCH]",
    ];
    excerpt(output, |l| {
        MARKS.iter().any(|m| l.starts_with(m)).then_some(l)
    })
}

/// Run GenMC on `harness` inside `scratch`. Output goes to files so a large
/// transcript cannot block the child.
fn run_genmc(
    kit: &GenmcKit,
    spec: &HarnessSpec,
    harness: &Harness,
    scratch: &Path,
) -> Result<(Option<i32>, String, Option<String>), GateUnavailable> {
    let fail = |reason: &str| GateUnavailable {
        reason: reason.to_owned(),
    };
    let write_new = |name: &str, body: &str| -> Result<(), GateUnavailable> {
        use std::io::Write as _;
        File::create_new(scratch.join(name))
            .and_then(|mut f| f.write_all(body.as_bytes()))
            .map_err(|_| fail("ScratchWriteFailed"))
    };
    write_new("harness.rs", &harness.text)?;
    let log =
        File::create_new(scratch.join("genmc.out")).map_err(|_| fail("ScratchWriteFailed"))?;
    let log_err = log.try_clone().map_err(|_| fail("ScratchWriteFailed"))?;

    let mut child = Command::new(&kit.genmc_bin)
        .current_dir(scratch)
        .arg(spec.model.flag())
        .arg("--disable-estimation")
        // Every explored graph, for the comparison with the MIR trace export.
        .arg("--print-exec-graphs")
        // Use the kit's prebuilt genmc-std: GenMC would otherwise run Cargo
        // inside the shared kit on every call. A missing or stale build fails
        // to compile or fails the IR provenance check.
        .arg("--skip-genmc-std-build")
        .arg(format!("--unroll={}", spec.unroll))
        .arg("--output-llvm-before=harness.ll")
        .args([
            "--",
            "-C",
            "debug-assertions=off",
            "--edition",
            "2024",
            "harness.rs",
        ])
        // If GenMC must build genmc-std, pin Cargo to the proof toolchain and
        // keep wrappers and redirected target directories out of the kit.
        .env("RUSTC", &kit.proof_rustc)
        .env_remove("RUSTUP_TOOLCHAIN")
        .env_remove("RUSTC_WRAPPER")
        .env_remove("RUSTC_WORKSPACE_WRAPPER")
        .env_remove("CARGO_BUILD_RUSTC_WRAPPER")
        .env_remove("CARGO_TARGET_DIR")
        .env_remove("CARGO_BUILD_TARGET_DIR")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .stdin(Stdio::null())
        .stdout(Stdio::from(log))
        .stderr(Stdio::from(log_err))
        .spawn()
        .map_err(|_| fail("GenmcUnavailable"))?;

    let deadline = Instant::now() + GENMC_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(50)),
            Ok(None) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "only a child that has ended already cannot be killed"
                )]
                let _ = child.kill();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the time ran out, whatever the child's status says"
                )]
                let _ = child.wait();
                return Err(fail("GenmcTimeout"));
            }
            Err(_) => return Err(fail("GenmcWaitFailed")),
        }
    };
    let log_path = scratch.join("genmc.out");
    let size = fs::metadata(&log_path)
        .map_err(|_| fail("GenmcOutputUnreadable"))?
        .len();
    if size > MAX_GENMC_OUTPUT {
        return Err(fail("GenmcOutputTooLarge"));
    }
    let output = fs::read(&log_path).map_err(|_| fail("GenmcOutputUnreadable"))?;
    let ir = fs::read_to_string(scratch.join("harness.ll")).ok();
    Ok((
        status.code(),
        String::from_utf8_lossy(&output).into_owned(),
        ir,
    ))
}

pub enum HarnessOutcome {
    /// The subject failed its own GOV.09 checks, so no harness result can bind to it.
    SubjectRejected(AnalysisReport),
    Recorded(Box<HarnessRecord>),
}

/// Verify the subject, then emit, compile and explore its harness.
/// `ir_out`, when given, receives a fresh copy of the checked IR.
pub fn run_harness(
    config: &GateConfig,
    kit: &GenmcKit,
    spec_raw: &str,
    ir_out: Option<&Path>,
) -> Result<HarnessOutcome, GateUnavailable> {
    let spec = parse_spec(spec_raw).map_err(|e| GateUnavailable {
        reason: format!("InvalidHarnessSpec:{}:line{}", e.reason, e.line),
    })?;
    let subject = fs::read_to_string(&config.source_path).map_err(|_| GateUnavailable {
        reason: "MissingSourceFile".to_owned(),
    })?;
    let harness = emit_harness(&spec, spec_raw, &subject).map_err(|e| GateUnavailable {
        reason: format!("InvalidHarnessSubject:{}", e.reason),
    })?;
    let report = crate::verify_source(config)?;
    if !report.passed() {
        return Ok(HarnessOutcome::SubjectRejected(report));
    }
    let compiler = query_compiler_version(&config.rustc_bin)?
        .lines()
        .next()
        .unwrap_or("")
        .to_owned();
    let tools = probe_kit(kit)?;

    let scratch = ScratchGuard(create_scratch_dir()?);
    let (exit, output, ir) = run_genmc(kit, &spec, &harness, &scratch.0)?;
    let mut verdict = classify(exit, &output, &harness.label);
    let facts = ir.as_deref().map(|ir| ir_facts(ir, &harness.label));
    match &facts {
        Some(f) => {
            if let Err(reason) = check_ir(f, &tools.proof_rustc) {
                verdict = Verdict::uncovered(reason);
            }
        }
        None if !matches!(verdict, Verdict::Uncovered { .. }) => {
            verdict = Verdict::uncovered("MissingCheckedIr");
        }
        None => {}
    }
    if let (Some(path), Some(ir)) = (ir_out, ir.as_deref()) {
        use std::io::Write as _;
        File::create_new(path)
            .and_then(|mut f| f.write_all(ir.as_bytes()))
            .map_err(|_| GateUnavailable {
                reason: "IrWriteFailed".to_owned(),
            })?;
    }
    drop(scratch);

    let (ir_sha256, intrinsics) = facts
        .map(|f| (f.sha256, f.intrinsics))
        .unwrap_or_else(|| ("none".to_owned(), Vec::new()));
    // The independent traces must agree before a clean result binds to the
    // subject's MIR receipt.
    let graph_events = parse_graph(&output);
    let trace = compare_traces(&graph_events, &report.trace_events);
    if matches!(verdict, Verdict::BoundedClean { .. }) && graph_events.is_empty() {
        verdict = Verdict::uncovered("MissingExecGraphs");
    } else if let Verdict::BoundedClean { executions, .. } = verdict
        && !trace.divergent.is_empty()
    {
        verdict = Verdict::TraceDivergence {
            executions,
            divergent: trace.divergent.clone(),
        };
    }
    Ok(HarnessOutcome::Recorded(Box::new(HarnessRecord {
        case: spec.case.clone(),
        model: spec.model,
        unroll: spec.unroll,
        threads: spec.threads.len(),
        verdict,
        spec_sha256: harness.spec_sha256,
        subject_sha256: harness.subject_sha256,
        subject_receipt: report.receipt,
        compiler,
        harness_sha256: harness.sha256,
        ir_sha256,
        intrinsics,
        trace,
        warnings: warnings(&output),
        diagnostics: diagnostics(&output),
        tools,
    })))
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn external_module_decl_catches_raw_strings_raw_ident_cfg_attr_and_include() {
        assert!(has_external_module_decl(
            r#"const S: &str = r"\"; #[path = "/tmp/evil.rs"] mod evil;"#
        ));
        assert!(has_external_module_decl(
            r##"const S: &str = r#"\"#; #[path = "/tmp/evil.rs"] mod evil;"##
        ));
        assert!(has_external_module_decl("mod r#evil;"));
        assert!(has_external_module_decl(
            r#"#[cfg_attr(all(), path = "/tmp/evil.rs")] mod evil;"#
        ));
        assert!(has_external_module_decl(r#"include!("/tmp/evil.rs");"#));
        assert!(!has_external_module_decl("pub mod inner { pub fn ok() {} }"));
    }

    #[test]
    fn emitted_harness_root_qualifies_std_thread_spawn_and_core_primitives() {
        let spec = HarnessSpec {
            case: "root_qual".to_owned(),
            model: Model::Rc11,
            unroll: 2,
            threads: vec!["t0()".to_owned()],
            observe: "0usize".to_owned(),
            check: "observed == 0".to_owned(),
        };
        let harness = emit_harness(&spec, "case = \"root_qual\"", "pub fn t0() {}").unwrap();
        assert!(harness.text.contains("::std::thread::spawn_f("));
        assert!(harness.text.contains("::core::ffi::c_char"));
        assert!(harness.text.contains("::core::primitive::bool"));
    }
}
