//! Focused controls for GOV.09 G2 bounded GenMC harnesses (`fos-xhm`) that need
//! no GenMC installation: spec refusal, deterministic emission, verdict
//! classification, kit pins, checked-IR provenance and record binding. The
//! live GenMC lane is `tests/gov09_g2_genmc.rs`.
#![forbid(unsafe_code)]

use fos_mir_gate::analysis::TraceEvent;
use fos_mir_gate::genmc::{
    BOUND_FIELDS, GenmcKit, HarnessRecord, IrFacts, Model, ToolVersions, TraceComparison, Verdict,
    check_ir, check_kit, classify, compare_traces, emit_harness, ir_facts, last_read_before,
    parse_genmc_version, parse_graph, parse_rustc_version, parse_spec, stale_fields,
};
use fos_mir_gate::json;
use fos_mir_gate::ledger::AccessKind;
use std::path::PathBuf;

const SPEC: &str = "\
# Missing-release publication test (fos-xhm).
fos-genmc-harness = 1
case = publication-release
model = rc11
unroll = 2
thread = publish(42)
observe = try_consume()
check = observed == u64::MAX || observed == 42
";

const SUBJECT: &str = "\
use std::sync::atomic::{AtomicU64, Ordering};

pub static SLOT: AtomicU64 = AtomicU64::new(0);
pub static READY: AtomicU64 = AtomicU64::new(0);

pub fn publish(value: u64) {
    SLOT.store(value, Ordering::Relaxed);
    READY.store(1, Ordering::Release);
}
";

// Excerpts of real GenMC v0.20.0 (LLVM 21.1.8) transcripts from the fos-xhm
// probes on 2026-12-13, with the Cargo build noise before the banner removed.
// The violation's label is substituted per test.
const CLEAN_RUN: &str = "\
GenMC v0.20.0 (LLVM 21.1.8)
Copyright (C) 2024 MPI-SWS. All rights reserved.
*** Compilation complete.
WARNING: Cannot promote non-constant-length mem intrinsic! Skipping...
*** Transformation complete.
*** Verification complete.
No errors were detected.
Number of complete executions explored: 2
Total wall-clock time: 1.29s
";

const VIOLATION_RUN: &str = "\
GenMC v0.20.0 (LLVM 21.1.8)
Copyright (C) 2024 MPI-SWS. All rights reserved.
*** Compilation complete.
WARNING: Cannot promote non-constant-length mem intrinsic! Skipping...
*** Transformation complete.
Error: Safety violation!
Event (0, 4) in graph:
<-1, 0>:
\t(0, 1): THREAD_CREATE [thread 1] genmc.rs:21
\t(0, 2): Racq (, 1) [(1, 2)]
\t(0, 3): Rrlx (, 0) [INIT]
\t(0, 4): ERROR
<0, 1> _ZN9genmc_std6thread14thread_start_f17hf5a4b3dd1778425bE:
\t(1, 1): Wrlx (, 42)
\t(1, 2): Wrlx (, 1)
\t(1, 3): THREAD_END

Assertion violation: LABEL
*** Verification unsuccesful.
Number of complete executions explored: 1
Total wall-clock time: 0.32s
";

const JOIN_RUN: &str = "\
GenMC v0.20.0 (LLVM 21.1.8)
*** Compilation complete.
*** Transformation complete.
LLVM ERROR: ERROR: Constant unimplemented for type: { ptr, ptr }
";

const PANIC_RUN: &str = "\
GenMC v0.20.0 (LLVM 21.1.8)
*** Transformation complete.
ERROR: Tried to execute an unknown external function: _ZN4core9panicking5panic17h30f5ec71e3af4326E
";

const MEMCPY_RUN: &str = "\
*** Compilation complete.
WARNING: Memory intrinsic found! Attempting to promote it...
INTERNAL FAILURE: Internal check failed: typeSizeDst >= len
";

const GENMC_VERSION: &str = "\
GenMC (https://plv.mpi-sws.org/genmc):
  GenMC v0.20.0 (commit #fab5bba)
  Built with LLVM 21.1.8 (Release)
";

const PROOF_RUSTC: &str = "\
rustc 1.93.0 (254b59607 2026-01-19)
binary: rustc
commit-hash: 254b59607
host: aarch64-apple-darwin
release: 1.93.0
LLVM version: 21.1.8
";

const PINNED_NIGHTLY: &str = "\
rustc 1.100.0-nightly (0123456 2026-08-30)
binary: rustc
release: 1.100.0-nightly
LLVM version: 23.1.0
";

fn label() -> String {
    emit_harness(&parse_spec(SPEC).expect("spec"), SPEC, SUBJECT)
        .expect("harness")
        .label
}

#[test]
fn spec_accepts_bounded_publication_and_refuses_unbounded_unmodelled_or_injected_specs() {
    let spec = parse_spec(SPEC).expect("valid spec");
    assert_eq!(spec.case, "publication-release");
    assert_eq!(spec.model, Model::Rc11);
    assert_eq!(spec.unroll, 2);
    assert_eq!(spec.threads, vec!["publish(42)".to_owned()]);

    let refused = |edit: &dyn Fn(&str) -> String| parse_spec(&edit(SPEC)).map(|_| ()).unwrap_err();
    // Boundary: the bound is required and limited to 1..=16.
    assert_eq!(
        refused(&|s| s.replace("unroll = 2\n", "")).reason,
        "MissingBound"
    );
    assert_eq!(
        refused(&|s| s.replace("unroll = 2", "unroll = 0")).reason,
        "InvalidBound"
    );
    assert_eq!(
        refused(&|s| s.replace("unroll = 2", "unroll = 17")).reason,
        "InvalidBound"
    );
    assert!(parse_spec(&SPEC.replace("unroll = 2", "unroll = 16")).is_ok());
    // A model outside RC11/IMM is unsupported, not silently approximated.
    assert_eq!(
        refused(&|s| s.replace("rc11", "tso")).reason,
        "UnsupportedModel"
    );
    assert_eq!(
        parse_spec(&SPEC.replace("rc11", "imm")).unwrap().model,
        Model::Imm
    );
    // Expressions cannot add items, blocks, macros or reach the error hook.
    for bad in [
        "publish(42); evil()",
        "{ publish(42) }",
        "unsafe_call() == unsafe",
        "panic!(1)",
        "__VERIFIER_assume(true)",
        "fos_genmc_check(true)",
        "\"text\"",
    ] {
        let e = refused(&|s| s.replace("publish(42)", bad));
        assert!(
            matches!(e.reason, "UnsafeExpression" | "ReservedIdentifier"),
            "{bad}: {e:?}"
        );
    }
    // A check that ignores the observation is a tautology.
    assert_eq!(
        refused(&|s| s.replace("observed == u64::MAX || observed == 42", "1 == 1")).reason,
        "CheckIgnoresObservation"
    );
    assert_eq!(
        refused(&|s| s.replacen("fos-genmc-harness = 1", "x = 1", 1)).reason,
        "MissingHeader"
    );
    assert_eq!(
        refused(&|s| format!("{s}case = again\n")).reason,
        "DuplicateKey"
    );
    assert_eq!(refused(&|s| format!("{s}seed = 7\n")).reason, "UnknownKey");
    assert_eq!(
        refused(&|s| s.replace("publication-release", "Bad_Case")).reason,
        "InvalidCase"
    );
    let five = format!(
        "{SPEC}thread = publish(1)\nthread = publish(2)\nthread = publish(3)\nthread = publish(4)\n"
    );
    assert_eq!(parse_spec(&five).unwrap_err().reason, "TooManyThreads");
}

#[test]
fn harness_is_deterministic_and_binds_subject_spec_and_error_label() {
    let spec = parse_spec(SPEC).unwrap();
    let a = emit_harness(&spec, SPEC, SUBJECT).unwrap();
    let b = emit_harness(&spec, SPEC, SUBJECT).unwrap();
    assert_eq!(a, b, "emission must be deterministic");
    assert!(a.text.contains(SUBJECT), "subject is embedded verbatim");
    assert!(a.label.starts_with("fos-genmc:publication-release:"));
    assert!(a.text.contains(&format!("c\"{}\"", a.label)));
    assert!(a.text.contains("std::thread::spawn_f(fos_genmc_thread_0)"));
    assert!(a.text.contains("let _ = publish(42);"));
    assert!(a.text.contains("let observed = try_consume();"));
    assert!(
        a.text
            .contains("fos_genmc_check(observed == u64::MAX || observed == 42);")
    );

    // Any byte of the subject or spec changes the harness identity.
    let mutant = SUBJECT.replace("Ordering::Release", "Ordering::Relaxed");
    let m = emit_harness(&spec, SPEC, &mutant).unwrap();
    assert_ne!(m.subject_sha256, a.subject_sha256);
    assert_ne!(m.sha256, a.sha256);
    assert_ne!(m.label, a.label, "the error label binds the subject too");
    let spec2 = SPEC.replace("unroll = 2", "unroll = 3");
    let c = emit_harness(&parse_spec(&spec2).unwrap(), &spec2, SUBJECT).unwrap();
    assert_ne!(c.spec_sha256, a.spec_sha256);
    assert_ne!(c.label, a.label);

    // Subjects that would collide with the driver are refused.
    let refuse = |subject: &str| emit_harness(&spec, SPEC, subject).unwrap_err().reason;
    assert_eq!(
        refuse(&format!("{SUBJECT}fn main() {{}}\n")),
        "SubjectDefinesMain"
    );
    assert_eq!(
        refuse(&format!("#![no_std]\n{SUBJECT}")),
        "SubjectInnerAttribute"
    );
    assert_eq!(
        refuse(&format!("{SUBJECT}fn x() {{ fos_genmc_check(true) }}\n")),
        "ReservedIdentifier"
    );
    assert!(emit_harness(&spec, SPEC, &format!("{SUBJECT}pub fn main_loop() {{}}\n")).is_ok());
}

#[test]
fn classifier_requires_complete_matching_genmc_results() {
    let label = label();
    let violation = VIOLATION_RUN.replace("LABEL", &label);

    assert_eq!(
        classify(Some(0), CLEAN_RUN, &label),
        Verdict::BoundedClean {
            executions: 2,
            blocked: 0
        }
    );
    let Verdict::Violation {
        error,
        message,
        error_event,
        events,
        executions,
    } = classify(Some(42), &violation, &label)
    else {
        panic!("real missing-release transcript must be a violation");
    };
    assert_eq!(error, "Safety violation!");
    assert_eq!(message, format!("Assertion violation: {label}"));
    assert_eq!(error_event, (0, 4));
    assert_eq!(executions, 1);
    assert_eq!(
        events.len(),
        7,
        "four main-thread events and three writer events"
    );
    // The stale read: the acquire read saw the flag from the writer, the
    // following data read still saw the initial value.
    let stale = last_read_before(&events, error_event).expect("first divergent read");
    assert_eq!(
        (stale.thread, stale.index, stale.kind.as_str()),
        (0, 3, "Rrlx")
    );
    assert_eq!(
        (stale.value.as_deref(), stale.rf.as_deref()),
        (Some("0"), Some("INIT"))
    );
    let flag = events
        .iter()
        .find(|e| (e.thread, e.index) == (0, 2))
        .unwrap();
    assert_eq!(
        (flag.kind.as_str(), flag.value.as_deref()),
        ("Racq", Some("1"))
    );
    assert_eq!(flag.rf.as_deref(), Some("(1, 2)"));
    let publication = events
        .iter()
        .find(|e| (e.thread, e.index) == (1, 2))
        .unwrap();
    assert_eq!(
        publication.kind, "Wrlx",
        "the publication store carries no release"
    );

    let uncovered = |exit: Option<i32>, out: &str| match classify(exit, out, &label) {
        Verdict::Uncovered { reason } => reason,
        other => panic!("expected uncovered, got {other:?}"),
    };
    // Forged or incomplete results never pass.
    assert_eq!(
        uncovered(Some(0), &CLEAN_RUN.replace("explored: 2", "explored: 0")),
        "NoExecutions"
    );
    assert_eq!(
        uncovered(
            Some(0),
            &CLEAN_RUN.replace("Number of complete executions explored: 2\n", "")
        ),
        "NoExecutions"
    );
    assert_eq!(
        uncovered(Some(0), "No errors were detected.\n"),
        "NoExecutions"
    );
    assert_eq!(uncovered(Some(1), CLEAN_RUN), "InconsistentVerdict");
    assert_eq!(uncovered(None, CLEAN_RUN), "InconsistentVerdict");
    assert_eq!(uncovered(Some(0), &violation), "InconsistentVerdict");
    assert_eq!(uncovered(Some(0), ""), "InconsistentVerdict");
    assert_eq!(
        uncovered(
            Some(42),
            &VIOLATION_RUN.replace("LABEL", "fos-genmc:other:0000000000000000")
        ),
        "ForeignAssertion"
    );
    assert_eq!(
        uncovered(Some(42), &violation.replace("\t(0, 4): ERROR\n", "")),
        "MissingErrorEvent"
    );
    // Missing model support is uncovered.
    assert_eq!(uncovered(Some(134), JOIN_RUN), "UnsupportedLlvmConstruct");
    assert_eq!(uncovered(Some(17), PANIC_RUN), "UnknownExternalFunction");
    assert_eq!(uncovered(Some(134), MEMCPY_RUN), "GenmcInternalFailure");
    assert_eq!(
        uncovered(Some(5), "WARNING: 'rustc' failed\n"),
        "ProofCompileFailed"
    );
}

fn kit() -> GenmcKit {
    GenmcKit {
        genmc_bin: PathBuf::from("genmc"),
        proof_rustc: PathBuf::from("rustc"),
        genmc_pin: Some("v0.20.0 fab5bba".to_owned()),
        proof_rustc_pin: Some("1.93.0 (254b59607 2026-01-19)".to_owned()),
    }
}

fn versions(rustc: &str) -> ToolVersions {
    let (genmc_version, genmc_commit, genmc_llvm) = parse_genmc_version(GENMC_VERSION).unwrap();
    let (proof_rustc, proof_llvm) = parse_rustc_version(rustc).unwrap();
    ToolVersions {
        genmc_version,
        genmc_commit,
        genmc_llvm,
        proof_rustc,
        proof_llvm,
    }
}

#[test]
fn kit_refuses_llvm_major_mismatch_and_pin_drift() {
    let v = versions(PROOF_RUSTC);
    assert_eq!(
        (v.genmc_version.as_str(), v.genmc_commit.as_str()),
        ("v0.20.0", "fab5bba")
    );
    assert_eq!(
        (v.genmc_llvm.as_str(), v.proof_llvm.as_str()),
        ("21.1.8", "21.1.8")
    );
    assert_eq!(v.proof_rustc, "1.93.0 (254b59607 2026-01-19)");
    check_kit(&kit(), &v).expect("matching kit");

    // The workspace nightly uses LLVM 23, which GenMC cannot read.
    let nightly = versions(PINNED_NIGHTLY);
    let unpinned = GenmcKit {
        proof_rustc_pin: None,
        ..kit()
    };
    assert_eq!(
        check_kit(&unpinned, &nightly).unwrap_err().reason,
        "ProofLlvmMismatch"
    );
    let drifted = GenmcKit {
        genmc_pin: Some("v0.19.0 0000000".to_owned()),
        ..kit()
    };
    assert_eq!(
        check_kit(&drifted, &v).unwrap_err().reason,
        "GenmcPinMismatch"
    );
    let other_proof = PROOF_RUSTC.replace("1.93.0 (254b59607", "1.93.1 (01f6ddf75");
    assert_eq!(
        check_kit(&kit(), &versions(&other_proof))
            .unwrap_err()
            .reason,
        "ProofRustcPinMismatch"
    );
    assert!(parse_genmc_version("GenMC v0.20.0\n").is_none());
    assert!(parse_rustc_version("rustc 1.93.0\n").is_none());
}

const IR: &str = "\
source_filename = \"harness\"
@alloc_1 = private unnamed_addr constant [9 x i8] c\"LABEL\\00\", align 1
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
declare i64 @llvm.ctpop.i64(i64)
declare void @llvm.memset.p0.i64(ptr, i8, i64, i1)
!llvm.ident = !{!4, !4}
!4 = !{!\"rustc version 1.93.0 (254b59607 2026-01-19)\"}
";

#[test]
fn checked_ir_must_come_from_proof_rustc_and_contain_this_harness() {
    let proof = "1.93.0 (254b59607 2026-01-19)";
    let ir = IR.replace("LABEL", &label());
    let facts = ir_facts(&ir, &label());
    assert_eq!(facts.producers.len(), 2);
    assert_eq!(facts.intrinsics, ["llvm.ctpop.i64", "llvm.memset.p0.i64"]);
    assert!(facts.has_label);
    check_ir(&facts, proof).expect("own IR");

    let foreign = ir.replace("!llvm.ident = !{!4, !4}", "!llvm.ident = !{!4, !5}")
        + "!5 = !{!\"clang version 21.1.8\"}\n";
    assert_eq!(
        check_ir(&ir_facts(&foreign, &label()), proof),
        Err("ForeignIrProducer")
    );
    assert_eq!(
        check_ir(&facts, "1.100.0-nightly (0123456 2026-08-30)"),
        Err("ForeignIrProducer")
    );
    let other_harness = IR.replace("LABEL", "fos-genmc:other:0000000000000000");
    assert_eq!(
        check_ir(&ir_facts(&other_harness, &label()), proof),
        Err("ForeignHarnessIr")
    );
    let no_ident = IR.replace("!llvm.ident", "!other.ident");
    assert_eq!(
        check_ir(&ir_facts(&no_ident, &label()), proof),
        Err("MissingIrProvenance")
    );
    let empty = IrFacts {
        sha256: String::new(),
        producers: Vec::new(),
        intrinsics: Vec::new(),
        has_label: true,
    };
    assert_eq!(check_ir(&empty, proof), Err("MissingIrProvenance"));
}

/// One single-field change to a record.
type RecordEdit = Box<dyn Fn(&mut HarnessRecord)>;

fn sample_record() -> HarnessRecord {
    HarnessRecord {
        case: "publication-release".to_owned(),
        model: Model::Rc11,
        unroll: 2,
        threads: 1,
        verdict: Verdict::BoundedClean {
            executions: 2,
            blocked: 0,
        },
        spec_sha256: "a".repeat(64),
        subject_sha256: "b".repeat(64),
        subject_receipt: "c".repeat(64),
        compiler: "rustc 1.100.0-nightly (0123456 2026-08-30)".to_owned(),
        harness_sha256: "d".repeat(64),
        ir_sha256: "e".repeat(64),
        intrinsics: vec!["llvm.ctpop.i64".to_owned()],
        trace: TraceComparison {
            matched: ["Racq", "Rrlx", "Wrel", "Wrlx"].map(str::to_owned).to_vec(),
            ..TraceComparison::default()
        },
        warnings: vec!["Cannot promote non-constant-length mem intrinsic! Skipping...".to_owned()],
        diagnostics: Vec::new(),
        tools: versions(PROOF_RUSTC),
    }
}

#[test]
fn record_digest_changes_with_every_bound_input() {
    let base = sample_record();
    let digest = base.digest();
    let edits: Vec<RecordEdit> = vec![
        Box::new(|r| r.subject_receipt = "f".repeat(64)),
        Box::new(|r| r.compiler = "rustc 1.100.0-nightly (1111111 2026-09-30)".to_owned()),
        Box::new(|r| r.subject_sha256 = "f".repeat(64)),
        Box::new(|r| r.ir_sha256 = "f".repeat(64)),
        Box::new(|r| r.harness_sha256 = "f".repeat(64)),
        Box::new(|r| r.tools.proof_rustc = "1.93.1 (01f6ddf75 2026-02-11)".to_owned()),
        Box::new(|r| r.tools.genmc_commit = "0000000".to_owned()),
        Box::new(|r| r.unroll = 3),
        Box::new(|r| r.model = Model::Imm),
        Box::new(|r| r.intrinsics.clear()),
        Box::new(|r| {
            r.verdict = Verdict::BoundedClean {
                executions: 1,
                blocked: 0,
            }
        }),
        Box::new(|r| {
            r.verdict = Verdict::Uncovered {
                reason: "NoExecutions".to_owned(),
            }
        }),
        Box::new(|r| {
            r.verdict = Verdict::TraceDivergence {
                executions: 2,
                divergent: vec!["Wrel".to_owned()],
            }
        }),
        Box::new(|r| r.trace.divergent.push("Wsc".to_owned())),
        Box::new(|r| {
            r.trace.matched.pop();
        }),
        Box::new(|r| r.trace.unexercised.push("AtomicFence/SeqCst".to_owned())),
        Box::new(|r| r.trace.uncompared.push("Rna".to_owned())),
        Box::new(|r| r.warnings.clear()),
        // A list item moved across a boundary is a different record.
        Box::new(|r| {
            let last = r.trace.matched.pop().expect("matched");
            r.trace.unexercised.push(last);
        }),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut changed = base.clone();
        edit(&mut changed);
        assert_ne!(
            changed.digest(),
            digest,
            "edit {i} must change the record digest"
        );
    }
    assert_eq!(base.clone().digest(), digest);
    let mut explained = base.clone();
    explained.diagnostics = vec!["ERROR: example".to_owned()];
    assert_eq!(
        explained.digest(),
        digest,
        "diagnostics explain a result; they do not identify it"
    );

    let line = base.to_json_line();
    let parsed = json::parse(&line).expect("record is JSON");
    assert_eq!(
        parsed.get("coverage").and_then(|v| v.as_str()),
        Some("bounded")
    );
    assert_eq!(
        parsed.get("verdict").and_then(|v| v.as_str()),
        Some("bounded-clean")
    );
    assert_eq!(
        parsed.get("digest").and_then(|v| v.as_str()),
        Some(digest.as_str())
    );
    assert_eq!(parsed.get("unroll").and_then(|v| v.as_u64()), Some(2));
    assert_eq!(
        parsed
            .get("intrinsics")
            .and_then(|v| v.as_arr())
            .map(<[_]>::len),
        Some(1)
    );
}

/// fos-k1w: a stored GenMC record holds only while a fresh run reproduces
/// every bound field; a changed compiler or subject MIR invalidates it first.
#[test]
fn stored_record_goes_stale_when_mir_compiler_or_proof_inputs_change() {
    let base = sample_record();
    let stored = base.to_json_line();
    assert_eq!(stale_fields(&stored, &base), Ok(Vec::new()));

    // Every emitted field is either bound or deliberately informational.
    let parsed = json::parse(&stored).expect("record is JSON");
    let mut emitted: Vec<&str> = parsed
        .as_obj()
        .expect("object")
        .keys()
        .map(String::as_str)
        .filter(|k| !matches!(*k, "coverage" | "diagnostics" | "digest"))
        .collect();
    let mut bound = BOUND_FIELDS.to_vec();
    emitted.sort_unstable();
    bound.sort_unstable();
    assert_eq!(emitted, bound, "a record field is neither bound nor exempt");

    let cases: Vec<(RecordEdit, &[&str])> = vec![
        (
            Box::new(|r| r.compiler = "rustc 1.100.0-nightly (1111111 2026-09-30)".to_owned()),
            &["compiler"],
        ),
        (
            Box::new(|r| r.subject_receipt = "f".repeat(64)),
            &["subject_receipt"],
        ),
        (
            Box::new(|r| {
                r.compiler = "rustc 1.100.0-nightly (1111111 2026-09-30)".to_owned();
                r.subject_receipt = "f".repeat(64);
            }),
            &["compiler", "subject_receipt"],
        ),
        (
            Box::new(|r| r.subject_sha256 = "f".repeat(64)),
            &["subject_sha256"],
        ),
        (
            Box::new(|r| r.spec_sha256 = "f".repeat(64)),
            &["spec_sha256"],
        ),
        (Box::new(|r| r.unroll = 3), &["unroll"]),
        (Box::new(|r| r.model = Model::Imm), &["model"]),
        (
            Box::new(|r| r.harness_sha256 = "f".repeat(64)),
            &["harness_sha256"],
        ),
        (
            Box::new(|r| r.tools.proof_rustc = "1.93.1 (01f6ddf75 2026-02-11)".to_owned()),
            &["proof_rustc"],
        ),
        (
            Box::new(|r| r.tools.genmc_commit = "0000000".to_owned()),
            &["genmc"],
        ),
        (Box::new(|r| r.ir_sha256 = "f".repeat(64)), &["ir_sha256"]),
        (Box::new(|r| r.intrinsics.clear()), &["intrinsics"]),
        (
            Box::new(|r| {
                r.verdict = Verdict::BoundedClean {
                    executions: 1,
                    blocked: 0,
                }
            }),
            &["result"],
        ),
        (
            Box::new(|r| {
                r.verdict = Verdict::Uncovered {
                    reason: "NoExecutions".to_owned(),
                }
            }),
            &["verdict", "result"],
        ),
        (Box::new(|r| r.warnings.clear()), &["warnings"]),
        (
            Box::new(|r| r.trace.divergent.push("Wsc".to_owned())),
            &["trace_divergent"],
        ),
        (
            Box::new(|r| r.trace.unexercised.push("AtomicFence/SeqCst".to_owned())),
            &["trace_unexercised"],
        ),
        (
            Box::new(|r| r.trace.uncompared.push("Rna".to_owned())),
            &["trace_uncompared"],
        ),
        (
            Box::new(|r| r.diagnostics = vec!["ERROR: x".to_owned()]),
            &[],
        ),
    ];
    for (i, (edit, want)) in cases.iter().enumerate() {
        let mut fresh = base.clone();
        edit(&mut fresh);
        let got = stale_fields(&stored, &fresh).expect("comparable");
        let names: Vec<&str> = got.iter().map(|s| s.field).collect();
        assert_eq!(&names, want, "case {i}");
    }

    // The report carries the first stored and fresh values.
    let mut recompiled = base.clone();
    recompiled.compiler = "rustc 1.100.0-nightly (1111111 2026-09-30)".to_owned();
    let first = &stale_fields(&stored, &recompiled).expect("comparable")[0];
    assert_eq!(first.expected, "rustc_1.100.0-nightly_(0123456_2026-08-30)");
    assert_eq!(first.observed, "rustc_1.100.0-nightly_(1111111_2026-09-30)");

    // A record from an earlier scheme is stale as a whole, even though it
    // lacks fields this scheme added.
    let older = stored.replace("\"schema\":2,", "\"schema\":1,").replace(
        ",\"trace_matched\":[\"Racq\",\"Rrlx\",\"Wrel\",\"Wrlx\"]",
        "",
    );
    assert!(older.contains("\"schema\":1,") && !older.contains("trace_matched"));
    let got = stale_fields(&older, &base).expect("comparable");
    assert_eq!(got.iter().map(|s| s.field).collect::<Vec<_>>(), ["schema"]);

    // A stored record whose fields match but whose digest does not was not
    // produced by this scheme.
    let forged = stored.replace(&base.digest(), &"0".repeat(64));
    let got = stale_fields(&forged, &base).expect("comparable");
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].field, "digest");

    // Unreadable or incomplete stored records never compare as current.
    assert_eq!(
        stale_fields("not json", &base),
        Err("MalformedExpectedRecord")
    );
    assert_eq!(stale_fields("[]", &base), Err("MalformedExpectedRecord"));
    let incomplete = stored.replace("\"compiler\":", "\"compiler_was\":");
    assert_eq!(
        stale_fields(&incomplete, &base),
        Err("IncompleteExpectedRecord")
    );
    let dup_key = stored.replacen(
        "\"verdict\":\"bounded-clean\"",
        "\"verdict\":\"violation\",\"verdict\":\"bounded-clean\"",
        1,
    );
    assert_eq!(
        stale_fields(&dup_key, &base),
        Err("MalformedExpectedRecord")
    );
    assert!(json::parse(r#"{"k":"\u+041"}"#).is_err());

    // Stored values are untrusted: rendered without whitespace or control
    // characters and bounded.
    let hostile = stored.replace(
        &format!("\"compiler\":\"{}\"", base.compiler),
        &format!("\"compiler\":\"a b\\nstatus=passed{}\"", "x".repeat(200)),
    );
    let got = stale_fields(&hostile, &base).expect("comparable");
    assert_eq!(got[0].field, "compiler");
    assert!(got[0].expected.starts_with("a_b_status=passed"));
    assert!(!got[0].expected.contains(char::is_whitespace));
    assert_eq!(got[0].expected.chars().count(), 96);
}

/// fos-k1w: the stale-record check is never skipped silently. Without a
/// harness, or without a readable stored record, the CLI reports that it did
/// not run (exit 2) before touching GenMC.
#[test]
fn cli_refuses_a_stored_record_it_cannot_check() {
    let base = std::env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("fos-genmc-cli-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let subject = dir.join("subject.rs");
    std::fs::write(&subject, SUBJECT).expect("subject");
    let spec = dir.join("harness.spec");
    std::fs::write(&spec, SPEC).expect("spec");
    let oversized = dir.join("oversized.json");
    std::fs::write(&oversized, "x".repeat(64 * 1024 + 1)).expect("oversized");
    let missing = dir.join("missing.json");

    let run = |with_spec: bool, stored: &std::path::Path| {
        let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_fos-mir-gate"));
        cmd.arg("--source").arg(&subject);
        if with_spec {
            cmd.arg("--genmc-spec").arg(&spec).args([
                "--genmc",
                "/nonexistent/genmc",
                "--proof-rustc",
                "/nonexistent/rustc",
            ]);
        }
        let out = cmd
            .arg("--genmc-expected-record")
            .arg(stored)
            .output()
            .expect("run fos-mir-gate");
        (
            out.status.code(),
            String::from_utf8_lossy(&out.stderr).into_owned(),
        )
    };
    for (with_spec, stored, reason) in [
        (false, &missing, "reason=ExpectedRecordWithoutSpec"),
        (true, &missing, "reason=MissingExpectedRecord"),
        (true, &oversized, "reason=OversizedExpectedRecord"),
    ] {
        let (code, err) = run(with_spec, stored);
        assert_eq!(code, Some(2), "{err}");
        assert!(err.contains(reason), "{err}");
    }
    let dup_source = std::process::Command::new(env!("CARGO_BIN_EXE_fos-mir-gate"))
        .arg("--source")
        .arg(&subject)
        .arg("--source")
        .arg(&subject)
        .output()
        .expect("run fos-mir-gate duplicate --source");
    assert_eq!(dup_source.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&dup_source.stderr).contains("reason=DuplicateArgument"),
        "{}",
        String::from_utf8_lossy(&dup_source.stderr)
    );
    let stray_pin = std::process::Command::new(env!("CARGO_BIN_EXE_fos-mir-gate"))
        .arg("--source")
        .arg(&subject)
        .args(["--genmc-pin", "v0.20.0 fab5bba"])
        .output()
        .expect("run fos-mir-gate stray --genmc-pin");
    assert_eq!(stray_pin.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&stray_pin.stderr).contains("reason=GenmcOptionWithoutSpec"),
        "{}",
        String::from_utf8_lossy(&stray_pin.stderr)
    );
    let _ = std::fs::remove_dir_all(&dir);
}

// Every explored graph of the control under `--print-exec-graphs` (GenMC
// v0.20.0, 2026-12-13 probe).
const CONTROL_GRAPHS: &str = "\
<-1, 0>:
\t(0, 1): THREAD_CREATE [thread 1]
\t(0, 2): Racq (, 0) [INIT]
\t(0, 3): THREAD_END
<0, 1> _ZN9genmc_std6thread14thread_start_f17h9209b79412191719E:
\t(1, 1): Wrlx (, 42)
\t(1, 2): Wrel (, 1)
\t(1, 3): THREAD_END
<-1, 0>:
\t(0, 1): THREAD_CREATE [thread 1]
\t(0, 2): Racq (, 1) [(1, 2)]
\t(0, 3): Rrlx (, 42) [(1, 1)]
\t(0, 4): THREAD_END
<0, 1> _ZN9genmc_std6thread14thread_start_f17h9209b79412191719E:
\t(1, 1): Wrlx (, 42)
\t(1, 2): Wrel (, 1)
\t(1, 3): THREAD_END
";

// One explored graph of an RMW, compare-exchange and fence probe:
// fetch_add(AcqRel), swap(Release), fence(SeqCst), compare_exchange(SeqCst,
// SeqCst) that succeeds, compare_exchange(Acquire, Acquire) that fails,
// fence(Release), store(SeqCst) in thread 1; fence(Acquire),
// fetch_sub(Relaxed), fence(AcqRel), load(SeqCst) in the main thread.
const KINDS_GRAPH: &str = "\
<-1, 0>:
\t(0, 1): THREAD_CREATE [thread 1]
\t(0, 2): Facq
\t(0, 3): URrlx (, 0) [INIT]
\t(0, 4): UWrlx (, 18446744073709551615)
\t(0, 5): Far
\t(0, 6): Rsc (, 7) [(1, 10)]
\t(0, 7): THREAD_END
<0, 1> _ZN9genmc_std6thread14thread_start_f17h9209b79412191719E:
\t(1, 1): URar (, 0) [INIT]
\t(1, 2): UWar (, 1)
\t(1, 3): URrel (, 18446744073709551615) [(0, 4)]
\t(1, 4): UWrel (, 5)
\t(1, 5): Fsc
\t(1, 6): CRsc (, 1) [(1, 2)]
\t(1, 7): CWsc (, 2)
\t(1, 8): CRacq (, 2) [(1, 7)]
\t(1, 9): Frel
\t(1, 10): Wsc (, 7)
\t(1, 11): THREAD_END
Coherence:
: [ (1, 2): UWar (G#(0, 696), 1) (1, 7): CWsc (G#(0, 696), 2) (1, 10): Wsc (G#(0, 696), 7) ]
";

fn mir(events: &[(&str, &str)]) -> Vec<TraceEvent> {
    events
        .iter()
        .enumerate()
        .map(|(seq, (kind, ordering))| TraceEvent {
            seq,
            func: "subject_fn".to_owned(),
            bb: 0,
            span: "subject.rs:1:1".to_owned(),
            kind: (*kind).to_owned(),
            ordering: (*ordering).to_owned(),
            access: AccessKind::Read,
            region: "static".to_owned(),
            conservative: false,
        })
        .collect()
}

fn strings(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// fos-rkwpa.2: GenMC's explored traces must agree with the subject's MIR
/// trace export by access kind and ordering.
#[test]
fn genmc_traces_must_agree_with_the_mir_trace_export() {
    let control_mir = mir(&[
        ("AtomicStore", "Relaxed"),
        ("AtomicStore", "Release"),
        ("AtomicLoad", "Acquire"),
        ("AtomicLoad", "Relaxed"),
    ]);
    let control = compare_traces(&parse_graph(CONTROL_GRAPHS), &control_mir);
    assert_eq!(
        control,
        TraceComparison {
            matched: strings(&["Racq", "Rrlx", "Wrel", "Wrlx"]),
            ..TraceComparison::default()
        }
    );

    // Seeded: the MIR publishes with Relaxed while GenMC checked a Release
    // publication (cfg-split code): the clean run is about other code.
    let relaxed_mir = mir(&[
        ("AtomicStore", "Relaxed"),
        ("AtomicLoad", "Acquire"),
        ("AtomicLoad", "Relaxed"),
    ]);
    let split = compare_traces(&parse_graph(CONTROL_GRAPHS), &relaxed_mir);
    assert_eq!(split.divergent, strings(&["Wrel"]));
    assert_eq!(split.matched, strings(&["Racq", "Rrlx", "Wrlx"]));

    // An ordering G1 could not resolve explains any ordering of its kind, and
    // a declared access no explored execution performed is unexercised.
    let opaque_mir = mir(&[
        ("AtomicStore", "Opaque"),
        ("AtomicLoad", "Acquire"),
        ("AtomicLoad", "Relaxed"),
        ("AtomicFence", "SeqCst"),
        ("AtomicRmw", "AcqRel"),
        ("UnsafeCellGet", "None"),
    ]);
    let opaque = compare_traces(&parse_graph(CONTROL_GRAPHS), &opaque_mir);
    assert!(opaque.divergent.is_empty(), "{opaque:?}");
    assert_eq!(
        opaque.unexercised,
        strings(&["AtomicFence/SeqCst", "AtomicRmw/AcqRel"])
    );

    // Read-modify-writes, compare-exchanges and fences map one to one.
    let kinds_mir = mir(&[
        ("AtomicRmw", "AcqRel"),
        ("AtomicRmw", "Release"),
        ("AtomicFence", "SeqCst"),
        ("AtomicRmw", "SeqCst"),
        ("AtomicRmw", "Acquire"),
        ("AtomicFence", "Release"),
        ("AtomicStore", "SeqCst"),
        ("AtomicFence", "Acquire"),
        ("AtomicRmw", "Relaxed"),
        ("AtomicFence", "AcqRel"),
        ("AtomicLoad", "SeqCst"),
    ]);
    let kinds = compare_traces(&parse_graph(KINDS_GRAPH), &kinds_mir);
    assert!(kinds.divergent.is_empty(), "{kinds:?}");
    assert!(kinds.unexercised.is_empty(), "{kinds:?}");
    assert!(kinds.uncompared.is_empty(), "{kinds:?}");
    assert_eq!(kinds.matched.len(), 15);
    // Drop the acquire compare-exchange from the MIR: its failed read diverges.
    let missing_cas = compare_traces(
        &parse_graph(KINDS_GRAPH),
        &kinds_mir
            .iter()
            .filter(|t| !(t.kind == "AtomicRmw" && t.ordering == "Acquire"))
            .cloned()
            .collect::<Vec<_>>(),
    );
    assert_eq!(missing_cas.divergent, strings(&["CRacq"]));

    // Non-atomic and unknown labels are recorded, never silently matched.
    let odd = parse_graph("\t(0, 1): Rna (, 0) [INIT]\n\t(0, 2): MALLOC\n\t(0, 3): THREAD_END\n");
    let odd = compare_traces(&odd, &control_mir);
    assert_eq!(odd.uncompared, strings(&["MALLOC", "Rna"]));
    assert!(odd.matched.is_empty() && odd.divergent.is_empty());

    // With every graph printed, the violation still reads only its own graph.
    let with_graphs = VIOLATION_RUN.replace("LABEL", &label()).replace(
        "Error: Safety violation!",
        &format!("{CONTROL_GRAPHS}Error: Safety violation!"),
    );
    let Verdict::Violation {
        error_event,
        events,
        ..
    } = classify(Some(42), &with_graphs, &label())
    else {
        panic!("violation expected");
    };
    assert_eq!(error_event, (0, 4));
    assert_eq!(events.len(), 7);
    wave2_g2_rejects_external_modules_and_classifies_non_assertion_data_race();
}

fn wave2_g2_rejects_external_modules_and_classifies_non_assertion_data_race() {
    let spec = parse_spec(SPEC).expect("spec parses");

    // Negative controls: `#[path = ...]` and out-of-line `mod foo;` must be refused.
    let with_path_attr = format!("{SUBJECT}\n#[path = \"/tmp/extra.rs\"]\nmod extra;\n");
    assert_eq!(
        emit_harness(&spec, SPEC, &with_path_attr)
            .unwrap_err()
            .reason,
        "ExternalModuleForbidden"
    );
    let with_out_of_line_mod = format!("{SUBJECT}\nmod external_file;\n");
    assert_eq!(
        emit_harness(&spec, SPEC, &with_out_of_line_mod)
            .unwrap_err()
            .reason,
        "ExternalModuleForbidden"
    );

    // Positive control: inline `mod inner { ... }` remains permitted.
    let with_inline_mod = format!("{SUBJECT}\nmod inner {{ pub fn helper() -> u64 {{ 1 }} }}\n");
    assert!(emit_harness(&spec, SPEC, &with_inline_mod).is_ok());

    // Non-assertion GenMC violation (data race without an `ERROR` event line) must
    // classify as `Verdict::Violation`, NOT `Verdict::Uncovered("MissingErrorEvent")`.
    let race_out = "\
GenMC v0.20.0 (LLVM 21.1.8)
Error: Non-atomic race!
Event (1, 1) conflicts with event (0, 3) in graph:
<-1, 0> main:
\t(0, 1): THREAD_CREATE [1]
\t(0, 2): Wna (, 1)
\t(0, 3): Wna (, 2)
<0, 1> thread_1:
\t(1, 1): Rna (, 1) [(0, 2)]

Number of complete executions explored: 1
";
    match classify(
        Some(42),
        race_out,
        "fos-genmc:publication-release:0123456789abcdef",
    ) {
        Verdict::Violation {
            error,
            message,
            error_event,
            events,
            executions,
        } => {
            assert_eq!(error, "Non-atomic race!");
            assert!(message.is_empty());
            assert_eq!(error_event, (1, 1));
            assert_eq!(executions, 1);
            assert_eq!(events.len(), 4);
        }
        other => panic!("expected Verdict::Violation on data race, got {other:?}"),
    }
}
