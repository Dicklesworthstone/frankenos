//! GOV.09 CLI verifier (`fos-mir-gate`).
//! Exit 0 = passed, Exit 1 = policy defect or stale receipt, Exit 2 = unavailable/did-not-run.
#![forbid(unsafe_code)]

use std::env;
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use fos_mir_gate::genmc::{GenmcKit, HarnessOutcome, Verdict, last_read_before, run_harness};
use fos_mir_gate::{GateConfig, verify_source};

fn write_new(path: &Path, body: &str) -> io::Result<()> {
    File::create_new(path)?.write_all(body.as_bytes())
}

/// G2 harness mode: exit 0 bounded-clean, 1 violation or rejected subject, 2 uncovered.
fn run_genmc_mode(
    config: &GateConfig,
    kit: &GenmcKit,
    spec_path: &Path,
    record_out: Option<&Path>,
    ir_out: Option<&Path>,
) -> ExitCode {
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
    if let Some(path) = record_out
        && write_new(path, &format!("{}\n", record.to_json_line())).is_err()
    {
        eprintln!("fos-mir-gate status=unavailable reason=RecordWriteFailed");
        return ExitCode::from(2);
    }
    let digest = record.digest();
    match &record.verdict {
        Verdict::BoundedClean { executions, blocked } => {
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
    let mut args = env::args_os().skip(1);
    let mut config = GateConfig::default();
    let mut source_set = false;
    let mut receipt_out: Option<PathBuf> = None;
    let mut conflicts_out: Option<PathBuf> = None;
    let mut trace_out: Option<PathBuf> = None;
    let mut genmc_spec: Option<PathBuf> = None;
    let mut genmc_record_out: Option<PathBuf> = None;
    let mut genmc_ir_out: Option<PathBuf> = None;
    let mut kit = GenmcKit {
        genmc_bin: PathBuf::from("genmc"),
        proof_rustc: PathBuf::new(),
        genmc_pin: None,
        proof_rustc_pin: None,
    };

    while let Some(arg) = args.next() {
        let Some(flag) = arg.to_str() else {
            eprintln!("fos-mir-gate status=unavailable reason=InvalidArguments");
            return ExitCode::from(2);
        };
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
        );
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
