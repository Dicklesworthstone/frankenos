//! GOV.09 CLI verifier (`fos-mir-gate`).
//! Exit 0 = passed, Exit 1 = policy defect or stale receipt, Exit 2 = unavailable/did-not-run.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fos_mir_gate::genmc::{
    GenmcKit, HarnessOutcome, Verdict, last_read_before, run_harness, stale_fields,
};
use fos_mir_gate::sha256::Sha256;
use fos_mir_gate::{GateConfig, verify_source};

/// Every source file this binary is compiled from, in path order. A caller
/// compares `--source-digest` against the tree it judges, so a binary built
/// from other bytes is never taken for this tree's verifier (fos-goupx).
const BUILD_SOURCES: [(&str, &[u8]); 10] = [
    ("Cargo.lock", include_bytes!("../Cargo.lock")),
    ("Cargo.toml", include_bytes!("../Cargo.toml")),
    ("src/analysis.rs", include_bytes!("analysis.rs")),
    ("src/genmc.rs", include_bytes!("genmc.rs")),
    ("src/json.rs", include_bytes!("json.rs")),
    ("src/ledger.rs", include_bytes!("ledger.rs")),
    ("src/lib.rs", include_bytes!("lib.rs")),
    ("src/main.rs", include_bytes!("main.rs")),
    ("src/mir.rs", include_bytes!("mir.rs")),
    ("src/sha256.rs", include_bytes!("sha256.rs")),
];

/// `source_sha256=<digest> files=<paths>`, each file length-prefixed by path.
fn source_digest_line() -> String {
    let mut hash = Sha256::new();
    for (path, bytes) in BUILD_SOURCES {
        hash.update_len_prefixed(path, bytes);
    }
    let files: Vec<&str> = BUILD_SOURCES.iter().map(|(path, _)| *path).collect();
    format!(
        "fos-mir-gate source_sha256={} files={}",
        hash.finalize_hex(),
        files.join(",")
    )
}

fn write_new(path: &Path, body: &str) -> io::Result<()> {
    File::create_new(path)?.write_all(body.as_bytes())
}

/// Largest stored record `--genmc-expected-record` reads.
const MAX_STORED_RECORD: u64 = 64 * 1024;

fn read_stored_record(path: &Path) -> Result<String, &'static str> {
    let file = File::open(path).map_err(|_| "MissingExpectedRecord")?;
    let mut text = String::new();
    file.take(MAX_STORED_RECORD + 1)
        .read_to_string(&mut text)
        .map_err(|_| "MalformedExpectedRecord")?;
    if text.len() as u64 > MAX_STORED_RECORD {
        return Err("OversizedExpectedRecord");
    }
    Ok(text)
}

/// G2 harness mode: exit 0 bounded-clean, 1 violation, trace divergence,
/// rejected subject or stale stored record, 2 uncovered.
fn run_genmc_mode(
    config: &GateConfig,
    kit: &GenmcKit,
    spec_path: &Path,
    record_out: Option<&Path>,
    ir_out: Option<&Path>,
    expected_record: Option<&Path>,
) -> ExitCode {
    let stored = match expected_record.map(read_stored_record).transpose() {
        Ok(stored) => stored,
        Err(reason) => {
            eprintln!("fos-mir-gate status=unavailable reason={reason}");
            return ExitCode::from(2);
        }
    };
    let Ok(spec_raw) = std::fs::read_to_string(spec_path) else {
        eprintln!("fos-mir-gate status=unavailable reason=MissingHarnessSpec");
        return ExitCode::from(2);
    };
    let record = match run_harness(config, kit, &spec_raw, ir_out) {
        Ok(HarnessOutcome::Recorded(record)) => record,
        Ok(HarnessOutcome::SubjectRejected(report)) => {
            for finding in &report.findings {
                eprintln!("{finding}");
            }
            return ExitCode::from(1);
        }
        Err(err) => {
            eprintln!("fos-mir-gate status=unavailable reason={}", err.reason);
            return ExitCode::from(2);
        }
    };
    let mut record_write_failed = false;
    if let Some(path) = record_out
        && write_new(path, &format!("{}\n", record.to_json_line())).is_err()
    {
        eprintln!("fos-mir-gate status=unavailable reason=RecordWriteFailed");
        record_write_failed = true;
    }
    let digest = record.digest();
    // A run that did not cover the harness says nothing about a stored record.
    if let (Some(stored), false) = (&stored, matches!(record.verdict, Verdict::Uncovered { .. })) {
        match stale_fields(stored, &record) {
            Err(reason) => {
                eprintln!("fos-mir-gate status=unavailable reason={reason}");
                return ExitCode::from(2);
            }
            Ok(stale) if !stale.is_empty() => {
                let first = &stale[0];
                let fields = stale.iter().map(|s| s.field).collect::<Vec<_>>();
                eprintln!(
                    "fos-mir-gate status=failed rule=STALE_GENMC_RECORD case={} field={} expected={} observed={} stale={} record={digest}",
                    record.case,
                    first.field,
                    first.expected,
                    first.observed,
                    fields.join(",")
                );
                return ExitCode::from(1);
            }
            Ok(_) => {}
        }
    }
    match &record.verdict {
        Verdict::BoundedClean {
            executions,
            blocked,
        } => {
            if record_write_failed {
                return ExitCode::from(2);
            }
            println!(
                "fos-mir-gate status=passed mode=genmc case={} model={} unroll={} executions={executions} blocked={blocked} coverage=bounded record={digest}",
                record.case,
                record.model.name(),
                record.unroll
            );
            ExitCode::SUCCESS
        }
        Verdict::Violation {
            error,
            error_event,
            events,
            ..
        } => {
            let first = last_read_before(events, *error_event)
                .map(|e| e.summary().replace(' ', "_"))
                .unwrap_or_else(|| "none".to_owned());
            eprintln!(
                "fos-mir-gate status=failed rule=GENMC_VIOLATION case={} model={} unroll={} error={} event=({},{}) first_divergent_read={first} record={digest}",
                record.case,
                record.model.name(),
                record.unroll,
                error.replace(' ', "_"),
                error_event.0,
                error_event.1
            );
            ExitCode::from(1)
        }
        Verdict::TraceDivergence {
            executions,
            divergent,
        } => {
            eprintln!(
                "fos-mir-gate status=failed rule=TRACE_DIVERGENCE case={} executions={executions} divergent={} record={digest}",
                record.case,
                divergent.join(",")
            );
            ExitCode::from(1)
        }
        Verdict::Uncovered { reason } => {
            eprintln!(
                "fos-mir-gate status=unavailable reason={reason} case={} coverage=uncovered record={digest}",
                record.case
            );
            ExitCode::from(2)
        }
    }
}

fn run() -> ExitCode {
    // Only on its own: combined with other flags it is an invalid argument.
    let mut argv = env::args_os().skip(1);
    if let (Some(only), None) = (argv.next(), argv.next())
        && only == "--source-digest"
    {
        println!("{}", source_digest_line());
        return ExitCode::SUCCESS;
    }
    let mut args = env::args_os().skip(1);
    let mut config = GateConfig::default();
    let mut source_set = false;
    let mut receipt_out: Option<PathBuf> = None;
    let mut conflicts_out: Option<PathBuf> = None;
    let mut trace_out: Option<PathBuf> = None;
    let mut genmc_spec: Option<PathBuf> = None;
    let mut genmc_record_out: Option<PathBuf> = None;
    let mut genmc_ir_out: Option<PathBuf> = None;
    let mut genmc_expected_record: Option<PathBuf> = None;
    let mut kit = GenmcKit {
        genmc_bin: PathBuf::from("genmc"),
        proof_rustc: PathBuf::new(),
        genmc_pin: None,
        proof_rustc_pin: None,
    };
    let mut seen_flags: BTreeSet<String> = BTreeSet::new();
    let mut genmc_bin_set = false;

    while let Some(arg) = args.next() {
        let Some(flag) = arg.to_str() else {
            eprintln!("fos-mir-gate status=unavailable reason=InvalidArguments");
            return ExitCode::from(2);
        };
        if flag != "--irq-entry" && !seen_flags.insert(flag.to_owned()) {
            eprintln!("fos-mir-gate status=unavailable reason=DuplicateArgument");
            return ExitCode::from(2);
        }
        let mut next_str = || -> Result<String, ExitCode> {
            args.next()
                .and_then(|v| v.into_string().ok())
                .ok_or_else(|| {
                    eprintln!("fos-mir-gate status=unavailable reason=MissingArgValue");
                    ExitCode::from(2)
                })
        };
        match flag {
            "--source" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.source_path = PathBuf::from(v);
                source_set = true;
            }
            "--package" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.package = v;
            }
            "--target-kind" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.target_kind = v;
            }
            "--target-name" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.target_name = v;
            }
            "--edition" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.edition = v;
            }
            "--rustc" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.rustc_bin = v;
            }
            "--unsafe-crates" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.unsafe_crates_path = Some(PathBuf::from(v));
            }
            "--unsafe-ledger" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.unsafe_ledger_path = Some(PathBuf::from(v));
            }
            "--summaries-tsv" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.summaries_tsv_path = Some(PathBuf::from(v));
            }
            "--expected-annotations" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.expected_annotations_path = Some(PathBuf::from(v));
            }
            "--export-conflicts" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                conflicts_out = Some(PathBuf::from(v));
            }
            "--export-trace" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                trace_out = Some(PathBuf::from(v));
            }
            "--irq-entry" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.irq_entries.push(v);
            }
            "--compiler-tag" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.compiler_tag = v;
            }
            "--deps-digest" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.deps_digest = v;
            }
            "--proof-digest" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.proof_digest = v;
            }
            "--expected-receipt" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                config.expected_receipt = Some(v);
            }
            "--receipt-out" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                receipt_out = Some(PathBuf::from(v));
            }
            "--genmc-spec" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                genmc_spec = Some(PathBuf::from(v));
            }
            "--genmc" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                kit.genmc_bin = PathBuf::from(v);
                genmc_bin_set = true;
            }
            "--proof-rustc" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                kit.proof_rustc = PathBuf::from(v);
            }
            "--genmc-pin" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                kit.genmc_pin = Some(v);
            }
            "--proof-rustc-pin" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                kit.proof_rustc_pin = Some(v);
            }
            "--genmc-record-out" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                genmc_record_out = Some(PathBuf::from(v));
            }
            "--genmc-ir-out" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                genmc_ir_out = Some(PathBuf::from(v));
            }
            "--genmc-expected-record" => {
                let Ok(v) = next_str() else {
                    return ExitCode::from(2);
                };
                genmc_expected_record = Some(PathBuf::from(v));
            }
            _ => {
                eprintln!("fos-mir-gate status=unavailable reason=InvalidArguments");
                return ExitCode::from(2);
            }
        }
    }

    if !source_set {
        eprintln!("fos-mir-gate status=unavailable reason=MissingSourceArg");
        return ExitCode::from(2);
    }

    if let Some(spec) = genmc_spec {
        if kit.proof_rustc.as_os_str().is_empty() {
            eprintln!("fos-mir-gate status=unavailable reason=MissingProofRustc");
            return ExitCode::from(2);
        }
        return run_genmc_mode(
            &config,
            &kit,
            &spec,
            genmc_record_out.as_deref(),
            genmc_ir_out.as_deref(),
            genmc_expected_record.as_deref(),
        );
    }
    if genmc_expected_record.is_some() {
        // Without a harness there is no record to check; never a G0 pass.
        eprintln!("fos-mir-gate status=unavailable reason=ExpectedRecordWithoutSpec");
        return ExitCode::from(2);
    }
    if genmc_bin_set
        || !kit.proof_rustc.as_os_str().is_empty()
        || kit.genmc_pin.is_some()
        || kit.proof_rustc_pin.is_some()
        || genmc_record_out.is_some()
        || genmc_ir_out.is_some()
    {
        eprintln!("fos-mir-gate status=unavailable reason=GenmcOptionWithoutSpec");
        return ExitCode::from(2);
    }

    match verify_source(&config) {
        Ok(report) => {
            let write_error = if report.passed() {
                ExitCode::from(2)
            } else {
                for finding in &report.findings {
                    eprintln!("{finding}");
                }
                ExitCode::from(1)
            };
            if let Some(ref path) = conflicts_out {
                let mut body = String::new();
                for c in &report.conflict_ranges {
                    body.push_str(&c.to_json_line());
                    body.push('\n');
                }
                if write_new(path, &body).is_err() {
                    eprintln!("fos-mir-gate status=unavailable reason=ConflictWriteFailed");
                    return write_error;
                }
            }
            if let Some(ref path) = trace_out {
                let mut body = String::new();
                for ev in &report.trace_events {
                    body.push_str(&ev.to_json_line());
                    body.push('\n');
                }
                if write_new(path, &body).is_err() {
                    eprintln!("fos-mir-gate status=unavailable reason=TraceWriteFailed");
                    return write_error;
                }
            }
            if let Some(ref out_path) = receipt_out
                && report.passed()
                && write_new(out_path, &format!("{}\n", report.receipt)).is_err()
            {
                eprintln!("fos-mir-gate status=unavailable reason=ReceiptWriteFailed");
                return ExitCode::from(2);
            }
            if report.passed() {
                println!("{}", report.summary_line());
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(err) => {
            eprintln!("fos-mir-gate status=unavailable reason={}", err.reason);
            ExitCode::from(2)
        }
    }
}

fn main() -> ExitCode {
    run()
}
