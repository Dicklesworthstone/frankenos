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

use crate::analysis::{AnalysisReport, json_escape};
use crate::sha256::{Sha256, digest_hex};
use crate::{GateConfig, GateUnavailable, ScratchGuard, create_scratch_dir, query_compiler_version};

/// First meaningful line of every harness spec.
pub const SPEC_HEADER: &str = "fos-genmc-harness = 1";
/// Record schema written by [`HarnessRecord::to_json_line`].
pub const RECORD_SCHEMA: u32 = 1;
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

/// Emit the harness text. Output depends only on the spec and subject bytes.
pub fn emit_harness(spec: &HarnessSpec, spec_raw: &str, subject: &str) -> Result<Harness, SpecError> {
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
    let spec_sha256 = digest_hex(spec_raw.as_bytes());
    let subject_sha256 = digest_hex(subject.as_bytes());
    // The label binds both inputs, so IR replayed from another harness is foreign.
    let mut id = Sha256::new();
    id.update_len_prefixed("spec", spec_sha256.as_bytes());
    id.update_len_prefixed("subject", subject_sha256.as_bytes());
    let label = format!("fos-genmc:{}:{}", spec.case, &id.finalize_hex()[..16]);

    let mut t = String::new();
    let _ = writeln!(
        t,
        "// fos-mir-gate GOV.09 G2 bounded GenMC harness, schema {RECORD_SCHEMA}. Generated: never edit or ship."
    );
    let _ = writeln!(
        t,
        "// case={} model={} unroll={} spec_sha256={spec_sha256} subject_sha256={subject_sha256}",
        spec.case,
        spec.model.name(),
        spec.unroll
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
        "    fn __VERIFIER_assert_fail(cond: *const core::ffi::c_char, file: *const core::ffi::c_char, line: i32);\n",
    );
    t.push_str("}\n\n");
    t.push_str("fn fos_genmc_check(ok: bool) {\n    if !ok {\n");
    t.push_str("        // SAFETY: GenMC's error hook reads two NUL-terminated static strings.\n");
    let _ = writeln!(
        t,
        "        unsafe {{ __VERIFIER_assert_fail(c\"{label}\".as_ptr(), c\"fos-mir-gate\".as_ptr(), 0) }}"
    );
    t.push_str("    }\n}\n");
    for (i, call) in spec.threads.iter().enumerate() {
        let _ = write!(t, "\nfn fos_genmc_thread_{i}() {{\n    let _ = {call};\n}}\n");
    }
    t.push_str("\nfn main() {\n");
    for i in 0..spec.threads.len() {
        t.push_str("    // SAFETY: genmc-std starts a plain fn item that captures nothing.\n");
        let _ = writeln!(
            t,
            "    let _fos_genmc_t{i} = unsafe {{ std::thread::spawn_f(fos_genmc_thread_{i}) }};"
        );
    }
    let _ = writeln!(t, "    let observed = {};", spec.observe);
    let _ = writeln!(t, "    fos_genmc_check({});", spec.check);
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
    let release = out.lines().next()?.strip_prefix("rustc ")?.trim().to_owned();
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
    if llvm_major(&v.genmc_llvm).is_empty() || llvm_major(&v.genmc_llvm) != llvm_major(&v.proof_llvm) {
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
        let out = Command::new(bin).arg(arg).output().map_err(|_| GateUnavailable {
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
            let _ = write!(s, " value={v}");
        }
        if let Some(rf) = &self.rf {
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
    /// Missing model support or an incomplete or foreign result: never a pass.
    Uncovered { reason: String },
}

impl Verdict {
    pub fn name(&self) -> &'static str {
        match self {
            Self::BoundedClean { .. } => "bounded-clean",
            Self::Violation { .. } => "violation",
            Self::Uncovered { .. } => "uncovered",
        }
    }

    fn uncovered(reason: &str) -> Self {
        Self::Uncovered {
            reason: reason.to_owned(),
        }
    }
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
        ("Tried to execute an unknown external function", "UnknownExternalFunction"),
        ("'rustc' failed", "ProofCompileFailed"),
        ("'cargo build' failed", "ProofCompileFailed"),
    ];
    for (needle, reason) in UNSUPPORTED {
        if output.contains(needle) {
            return Verdict::uncovered(reason);
        }
    }
    let clean = output.lines().any(|l| l.trim() == "No errors were detected.");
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
            let events = parse_graph(output);
            let errors: Vec<&GraphEvent> = events.iter().filter(|e| e.kind == "ERROR").collect();
            let [err] = errors.as_slice() else {
                return Verdict::uncovered("MissingErrorEvent");
            };
            Verdict::Violation {
                error,
                message,
                error_event: (err.thread, err.index),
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
    pub warnings: Vec<String>,
    pub tools: ToolVersions,
}

impl HarnessRecord {
    fn verdict_fields(&self) -> String {
        match &self.verdict {
            Verdict::BoundedClean { executions, blocked } => {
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
            "{{\"case\":\"{}\",\"compiler\":\"{}\",\"coverage\":\"bounded\",\"digest\":\"{}\",\"genmc\":\"{} {}\",\"genmc_llvm\":\"{}\",\"harness_sha256\":\"{}\",\"intrinsics\":[{}],\"ir_sha256\":\"{}\",\"model\":\"{}\",\"proof_llvm\":\"{}\",\"proof_rustc\":\"{}\",\"result\":\"{}\",\"schema\":{RECORD_SCHEMA},\"spec_sha256\":\"{}\",\"subject_receipt\":\"{}\",\"subject_sha256\":\"{}\",\"threads\":{},\"unroll\":{},\"verdict\":\"{}\",\"warnings\":[{}]}}",
            json_escape(&self.case),
            json_escape(&self.compiler),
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
            self.unroll,
            self.verdict.name(),
            list(&self.warnings),
        )
    }
}

/// GenMC warnings, deduplicated in first-seen order.
fn warnings(output: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for w in output.lines().filter_map(|l| l.trim().strip_prefix("WARNING: ")) {
        let w = w.chars().filter(|c| !c.is_control()).take(160).collect::<String>();
        if !out.contains(&w) {
            out.push(w);
        }
    }
    out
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
    let log = File::create_new(scratch.join("genmc.out")).map_err(|_| fail("ScratchWriteFailed"))?;
    let log_err = log.try_clone().map_err(|_| fail("ScratchWriteFailed"))?;

    let mut child = Command::new(&kit.genmc_bin)
        .current_dir(scratch)
        .arg(spec.model.flag())
        .arg("--disable-estimation")
        .arg(format!("--unroll={}", spec.unroll))
        .arg("--output-llvm-before=harness.ll")
        .args(["--", "-C", "debug-assertions=off", "--edition", "2024", "harness.rs"])
        // genmc-std is built by Cargo: pin it to the proof toolchain and keep
        // wrappers and redirected target directories out of the kit.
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
                let _ = child.kill();
                let _ = child.wait();
                return Err(fail("GenmcTimeout"));
            }
            Err(_) => return Err(fail("GenmcWaitFailed")),
        }
    };
    let output = fs::read(scratch.join("genmc.out")).map_err(|_| fail("GenmcOutputUnreadable"))?;
    let ir = fs::read_to_string(scratch.join("harness.ll")).ok();
    Ok((status.code(), String::from_utf8_lossy(&output).into_owned(), ir))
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
        warnings: warnings(&output),
        tools,
    })))
}
