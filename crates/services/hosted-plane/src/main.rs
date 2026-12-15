//! `hosted-plane` CLI entrypoint (`HST.02` G1).
#![forbid(unsafe_code)]

use hosted_plane::confinement::run_hst03_integrated;
use hosted_plane::migration::run_hst04_integrated;
use hosted_plane::{run_hst02_integrated, run_hst02_negative_control};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: hosted-plane <hst02|hst03|hst04|negative-control> --profile <dir> ...");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "hst02" | "hst03" | "hst04" => {
            let mut profile: Option<PathBuf> = None;
            let mut run_id = String::from("manual-run");
            let mut attempt: u64 = 1;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--run" => {
                        i += 1;
                        if let Some(v) = rest.get(i) {
                            run_id = v.clone();
                        }
                    }
                    "--attempt" => {
                        i += 1;
                        if let Some(v) = rest.get(i).and_then(|s| s.parse::<u64>().ok()) {
                            attempt = v;
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            let Some(dir) = profile else {
                eprintln!("missing --profile <dir>");
                return ExitCode::from(2);
            };
            let res = match cmd.as_str() {
                "hst02" => run_hst02_integrated(&dir, &run_id, attempt),
                "hst03" => run_hst03_integrated(&dir, &run_id, attempt),
                _ => run_hst04_integrated(&dir, &run_id, attempt),
            };
            match res {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    if report.get("all_passed").and_then(|v| v.as_bool()) == Some(true) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("{cmd} failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "negative-control" => {
            let mut profile: Option<PathBuf> = None;
            let mut fault: Option<String> = None;
            let mut i = 0;
            while i < rest.len() {
                match rest[i].as_str() {
                    "--profile" => {
                        i += 1;
                        profile = rest.get(i).map(PathBuf::from);
                    }
                    "--fault" => {
                        i += 1;
                        fault = rest.get(i).cloned();
                    }
                    _ => {}
                }
                i += 1;
            }
            let (Some(dir), Some(f)) = (profile, fault) else {
                eprintln!("usage: hosted-plane negative-control --profile <dir> --fault <name>");
                return ExitCode::from(2);
            };
            match run_hst02_negative_control(&dir, &f) {
                Ok(report) => {
                    println!("{}", report.to_canonical_string());
                    if report.get("detected").and_then(|v| v.as_bool()) == Some(true) {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("negative-control failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
