//! Live GOV.09 G2 GenMC lane (`fos-xhm`): the parent scenario's executable
//! regression. Ignored by default because it needs a local GenMC kit:
//!
//! - `FOS_GENMC`: GenMC binary (v0.20.0 built with LLVM 21 and `ENABLE_RUST`,
//!   with `genmc-std` prebuilt by the proof `rustc`; see `CONTRACT.md`)
//! - `FOS_PROOF_RUSTC`: proof `rustc` on the same LLVM major (1.93.0 / LLVM 21.1.8)
//! - `FOS_PINNED_RUSTC`: the workspace's pinned nightly `rustc` for GOV.09 checks
//! - `FOS_OTHER_RUSTC`: a different nightly `rustc`, the seeded compiler change
//!   that must invalidate a stored record (`fos-k1w`)
//! - optional `FOS_GENMC_PIN` / `FOS_PROOF_RUSTC_PIN`
//!
//! Replay: `cargo test --test gov09_g2_genmc -- --ignored --exact
//! genmc_lane_finds_missing_release_and_never_passes_unsupported_or_forged_runs`
//! with those variables set. All cases run in one test because every GenMC run
//! links its harness bitcode inside the shared kit, so runs must not overlap.
#![forbid(unsafe_code)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use fos_mir_gate::GateConfig;
use fos_mir_gate::analysis::Rule;
use fos_mir_gate::genmc::{
    GenmcKit, HarnessOutcome, HarnessRecord, StaleField, TraceComparison, Verdict,
    last_read_before, run_harness, stale_fields,
};
use fos_mir_gate::sha256::digest_hex;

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

const CONTROL: &str = "\
use std::sync::atomic::{AtomicU64, Ordering};

pub static SLOT: AtomicU64 = AtomicU64::new(0);
pub static READY: AtomicU64 = AtomicU64::new(0);

pub fn publish(value: u64) {
    SLOT.store(value, Ordering::Relaxed);
    READY.store(1, Ordering::Release);
}

pub fn try_consume() -> u64 {
    if READY.load(Ordering::Acquire) == 1 {
        SLOT.load(Ordering::Relaxed)
    } else {
        u64::MAX
    }
}
";

fn env_path(name: &str) -> PathBuf {
    std::env::var_os(name)
        .map(PathBuf::from)
        .unwrap_or_else(|| panic!("{name} is required for the live GenMC lane"))
}

fn scratch() -> PathBuf {
    let base = std::env::var_os("BIG_SCRATCH")
        .map(PathBuf::from)
        .filter(|p| p.is_dir())
        .unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("fos-genmc-lane-{}", std::process::id()));
    fs::create_dir(&dir).expect("fresh lane directory");
    dir
}

fn write(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, body).expect("write fixture");
    path
}

fn config(source: PathBuf) -> GateConfig {
    GateConfig {
        source_path: source,
        package: "fos-genmc-subject".to_owned(),
        target_name: "subject".to_owned(),
        rustc_bin: env_path("FOS_PINNED_RUSTC").to_string_lossy().into_owned(),
        ..GateConfig::default()
    }
}

fn record(case: &str, outcome: HarnessOutcome) -> HarnessRecord {
    match outcome {
        HarnessOutcome::Recorded(r) => {
            println!(
                "fos-genmc-case case={case} verdict={} record={}",
                r.verdict.name(),
                r.to_json_line()
            );
            *r
        }
        HarnessOutcome::SubjectRejected(report) => {
            panic!("{case}: subject rejected: {:?}", report.findings)
        }
    }
}

fn uncovered_reason(r: &HarnessRecord) -> &str {
    match &r.verdict {
        Verdict::Uncovered { reason } => reason,
        other => panic!("{}: expected uncovered, got {other:?}", r.case),
    }
}

/// A stand-in GenMC that reports the requested version and a clean run, then
/// optionally plants previously checked IR where GenMC would write its own.
fn forged_genmc(dir: &Path, name: &str, plant: Option<&Path>) -> PathBuf {
    let plant = plant.map_or(String::new(), |p| {
        format!("cp '{}' harness.ll\n", p.display())
    });
    let script = format!(
        "#!/bin/sh\nif [ \"$1\" = --version ]; then\n  printf 'GenMC (https://plv.mpi-sws.org/genmc):\\n  GenMC v0.20.0 (commit #fab5bba)\\n  Built with LLVM 21.1.8 (Release)\\n'\n  exit 0\nfi\n{plant}printf 'No errors were detected.\\nNumber of complete executions explored: 2\\n'\nexit 0\n"
    );
    let path = write(dir, name, &script);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).expect("chmod stub");
    path
}

#[test]
#[ignore = "live GenMC lane: needs FOS_GENMC, FOS_PROOF_RUSTC, FOS_PINNED_RUSTC and FOS_OTHER_RUSTC"]
fn genmc_lane_finds_missing_release_and_never_passes_unsupported_or_forged_runs() {
    let dir = scratch();
    let kit = GenmcKit {
        genmc_bin: env_path("FOS_GENMC"),
        proof_rustc: env_path("FOS_PROOF_RUSTC"),
        genmc_pin: std::env::var("FOS_GENMC_PIN").ok(),
        proof_rustc_pin: std::env::var("FOS_PROOF_RUSTC_PIN").ok(),
    };
    let control_src = write(&dir, "control.rs", CONTROL);
    let mutant_src = write(
        &dir,
        "mutant.rs",
        &CONTROL.replace(
            "READY.store(1, Ordering::Release)",
            "READY.store(1, Ordering::Relaxed)",
        ),
    );

    // 1. Control. Hand count under RC11: the acquire read sees 0 (one
    // execution) or the release store (the data read is then forced to 42),
    // so exactly two complete executions and no error.
    let control_ir = dir.join("control.ll");
    let control = record(
        "control",
        run_harness(&config(control_src.clone()), &kit, SPEC, Some(&control_ir))
            .expect("control ran"),
    );
    assert_eq!(
        control.verdict,
        Verdict::BoundedClean {
            executions: 2,
            blocked: 0
        }
    );
    assert_eq!((control.unroll, control.threads), (2, 1));
    let checked = fs::read_to_string(&control_ir).expect("checked IR copy");
    assert_eq!(control.ir_sha256, digest_hex(checked.as_bytes()));
    assert!(checked.contains(&format!("rustc version {}", control.tools.proof_rustc)));
    assert_eq!(
        control.tools.genmc_llvm.split('.').next(),
        control.tools.proof_llvm.split('.').next()
    );
    // Both independent traces agree: every GenMC access is a MIR trace event
    // and every MIR atomic ran within the bound.
    assert_eq!(
        control.trace,
        TraceComparison {
            matched: ["Racq", "Rrlx", "Wrel", "Wrlx"].map(str::to_owned).to_vec(),
            ..TraceComparison::default()
        }
    );

    // 2. Seeded missing release: GenMC must find the stale read within the bound.
    let mutant = record(
        "missing-release",
        run_harness(&config(mutant_src.clone()), &kit, SPEC, None).expect("mutant ran"),
    );
    let Verdict::Violation {
        message,
        error_event,
        events,
        ..
    } = &mutant.verdict
    else {
        panic!("missing release went undetected: {:?}", mutant.verdict);
    };
    assert!(message.starts_with("Assertion violation: fos-genmc:publication-release:"));
    assert_eq!((mutant.unroll, mutant.threads), (2, 1));
    let stale = last_read_before(events, *error_event).expect("first divergent read");
    assert_eq!(stale.thread, error_event.0);
    assert_eq!(
        (stale.value.as_deref(), stale.rf.as_deref()),
        (Some("0"), Some("INIT"))
    );
    let flag = events
        .iter()
        .find(|e| e.thread == error_event.0 && e.kind == "Racq" && e.index < stale.index)
        .expect("acquire read of the flag");
    assert_eq!(flag.value.as_deref(), Some("1"));
    let publication = events
        .iter()
        .find(|e| {
            e.thread != error_event.0 && e.kind.starts_with('W') && e.value.as_deref() == Some("1")
        })
        .expect("flag store");
    assert_eq!(
        publication.kind, "Wrlx",
        "the observed flag store carries no release"
    );
    assert_eq!(
        flag.rf.as_deref(),
        Some(format!("({}, {})", publication.thread, publication.index).as_str())
    );
    assert_ne!(mutant.subject_receipt, control.subject_receipt);
    assert_ne!(mutant.digest(), control.digest());
    assert!(mutant.trace.divergent.is_empty(), "{:?}", mutant.trace);

    // 3. Missing model support is uncovered, never a pass: GenMC cannot model
    // the precompiled `core` parser the subject calls.
    let parsed = write(
        &dir,
        "parsed.rs",
        &CONTROL.replace(
            "pub fn try_consume",
            "pub fn publish_parsed() {\n    publish(\"42\".parse::<u64>().unwrap_or(0));\n}\n\npub fn try_consume",
        ),
    );
    let unsupported_spec = SPEC.replace("thread = publish(42)", "thread = publish_parsed()");
    let unsupported = record(
        "unsupported",
        run_harness(&config(parsed), &kit, &unsupported_spec, None).expect("unsupported ran"),
    );
    // Which internal stage refuses is GenMC's detail (v0.20.0 stops in a
    // transformation check); the result must name a model-support refusal and
    // keep its cause, never a compile failure, a missing IR or a pass.
    let reason = uncovered_reason(&unsupported);
    assert!(
        matches!(
            reason,
            "GenmcInternalFailure" | "UnsupportedLlvmConstruct" | "UnknownExternalFunction"
        ),
        "{reason}"
    );
    assert!(
        !unsupported.diagnostics.is_empty(),
        "uncovered without a cause"
    );

    // 4. A subject that fails GOV.09 binds no harness result.
    let escaping = write(
        &dir,
        "escaping.rs",
        &CONTROL.replace(
            "pub fn try_consume",
            "pub fn publish_async() {\n    let _ = std::thread::spawn(|| publish(42));\n}\n\npub fn try_consume",
        ),
    );
    match run_harness(&config(escaping), &kit, SPEC, None).expect("escaping ran") {
        HarnessOutcome::SubjectRejected(report) => {
            assert!(
                report
                    .findings
                    .iter()
                    .any(|f| f.rule == Rule::HostedApiEscape)
            );
        }
        HarnessOutcome::Recorded(r) => panic!("escaping subject produced {:?}", r.verdict),
    }

    // 5. The workspace nightly cannot serve as the proof toolchain (LLVM major).
    let nightly_kit = GenmcKit {
        proof_rustc: env_path("FOS_PINNED_RUSTC"),
        proof_rustc_pin: None,
        ..kit.clone()
    };
    let err = run_harness(&config(control_src.clone()), &nightly_kit, SPEC, None)
        .err()
        .expect("mismatched proof toolchain refused");
    assert_eq!(err.reason, "ProofLlvmMismatch");

    // 6. A forged GenMC that claims success for the mutant by planting the
    // control's checked IR is caught by the harness label.
    let replay_kit = GenmcKit {
        genmc_bin: forged_genmc(&dir, "replay-genmc", Some(&control_ir)),
        genmc_pin: None,
        ..kit.clone()
    };
    let replayed = record(
        "forged-replay",
        run_harness(&config(mutant_src.clone()), &replay_kit, SPEC, None).expect("forged ran"),
    );
    assert_eq!(uncovered_reason(&replayed), "ForeignHarnessIr");

    // 7. A forged success line without any checked IR is not a result.
    let bare_kit = GenmcKit {
        genmc_bin: forged_genmc(&dir, "bare-genmc", None),
        genmc_pin: None,
        ..kit.clone()
    };
    let bare = record(
        "forged-bare",
        run_harness(&config(mutant_src), &bare_kit, SPEC, None).expect("forged ran"),
    );
    assert_eq!(uncovered_reason(&bare), "MissingCheckedIr");

    // fos-k1w: the control's record is the stored result the next three
    // cases check against.
    let stored = control.to_json_line();

    // 8. An unchanged rerun reproduces every bound field.
    let rerun = record(
        "rerun",
        run_harness(&config(control_src.clone()), &kit, SPEC, None).expect("rerun ran"),
    );
    assert_eq!(stale_fields(&stored, &rerun), Ok(Vec::new()));

    // 9. Changed subject MIR with the same verdict: the stored record is stale
    // through the subject receipt, not through the result.
    let grown_src = write(
        &dir,
        "grown.rs",
        &format!("{CONTROL}\npub fn generation() -> u64 {{\n    2\n}}\n"),
    );
    let grown = record(
        "mir-change",
        run_harness(&config(grown_src), &kit, SPEC, None).expect("grown ran"),
    );
    assert_eq!(grown.verdict, control.verdict);
    let stale = names(&stale_fields(&stored, &grown).expect("comparable"));
    assert_eq!(stale.first(), Some(&"subject_receipt"), "{stale:?}");
    assert!(stale.contains(&"subject_sha256"), "{stale:?}");
    assert!(
        !stale
            .iter()
            .any(|f| matches!(*f, "compiler" | "verdict" | "result")),
        "{stale:?}"
    );

    // 10. A different compiler on the same source: same harness, IR and
    // verdict, yet the stored record is stale through the compiler and the
    // receipt it produced.
    let recompiled = record(
        "compiler-change",
        run_harness(
            &GateConfig {
                rustc_bin: env_path("FOS_OTHER_RUSTC").to_string_lossy().into_owned(),
                ..config(control_src)
            },
            &kit,
            SPEC,
            None,
        )
        .expect("recompiled ran"),
    );
    assert_ne!(recompiled.compiler, control.compiler);
    assert_eq!(
        (&recompiled.ir_sha256, &recompiled.verdict),
        (&control.ir_sha256, &control.verdict)
    );
    let stale = names(&stale_fields(&stored, &recompiled).expect("comparable"));
    assert_eq!(stale, ["compiler", "subject_receipt"]);

    // 11. fos-rkwpa.2: cfg-split code. GOV.09 compiles with rustc's default
    // debug assertions and sees a Relaxed publication; the harness is built
    // without them and GenMC checks a Release one, which is clean. The clean
    // result is about other code than the MIR receipt binds: never a pass.
    let split_src = write(
        &dir,
        "split.rs",
        &CONTROL.replace(
            "pub fn publish(value: u64) {\n    SLOT.store(value, Ordering::Relaxed);\n    READY.store(1, Ordering::Release);\n}\n",
            "#[cfg(debug_assertions)]\npub fn publish(value: u64) {\n    SLOT.store(value, Ordering::Relaxed);\n    READY.store(1, Ordering::Relaxed);\n}\n\n#[cfg(not(debug_assertions))]\npub fn publish(value: u64) {\n    SLOT.store(value, Ordering::Relaxed);\n    READY.store(1, Ordering::Release);\n}\n",
        ),
    );
    assert!(
        fs::read_to_string(&split_src)
            .expect("split")
            .contains("cfg(debug_assertions)")
    );
    let split = record(
        "cfg-split",
        run_harness(&config(split_src), &kit, SPEC, None).expect("split ran"),
    );
    assert_eq!(
        split.verdict,
        Verdict::TraceDivergence {
            executions: 2,
            divergent: vec!["Wrel".to_owned()],
        }
    );
    assert_eq!(split.trace.divergent, ["Wrel"]);
    println!("fos-genmc-lane cases=11 passed=11 dir={}", dir.display());
}

fn names(stale: &[StaleField]) -> Vec<&'static str> {
    stale.iter().map(|s| s.field).collect()
}
