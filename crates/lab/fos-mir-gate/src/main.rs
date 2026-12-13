//! GOV.09 CLI verifier (`fos-mir-gate`).
//! Exit 0 = passed, Exit 1 = policy defect or stale receipt, Exit 2 = unavailable/did-not-run.
#![forbid(unsafe_code)]

use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use fos_mir_gate::{GateConfig, verify_source};

fn run() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let mut config = GateConfig::default();
    let mut source_set = false;
    let mut receipt_out: Option<PathBuf> = None;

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

    match verify_source(&config) {
        Ok(report) => {
            if let Some(ref out_path) = receipt_out
                && report.passed()
                && fs::write(out_path, format!("{}\n", report.receipt)).is_err()
            {
                eprintln!("fos-mir-gate status=unavailable reason=ReceiptWriteFailed");
                return ExitCode::from(2);
            }
            if report.passed() {
                println!("{}", report.summary_line());
                ExitCode::SUCCESS
            } else {
                for finding in &report.findings {
                    eprintln!("{finding}");
                }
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
