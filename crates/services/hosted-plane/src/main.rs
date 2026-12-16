//! `hosted-plane` CLI entrypoint (`HST.02`–`HST.04` G1; `STA.10`–`STA.11` & `AGT.08`–`AGT.09` G2).
#![forbid(unsafe_code)]

use hosted_plane::agent_plane::run_agt08_agt09_integrated;
use hosted_plane::anchors::run_sta10_sta11_integrated;
use hosted_plane::approvals::run_sec06_integrated;
use hosted_plane::audit::run_sec11_integrated;
use hosted_plane::config::run_sta07_integrated;
use hosted_plane::confinement::run_hst03_integrated;
use hosted_plane::crash::run_rel06_integrated;
use hosted_plane::doctor::run_rel05_integrated;
use hosted_plane::graph::run_sta09_integrated;
use hosted_plane::identity::run_sec08_integrated;
use hosted_plane::migration::run_hst04_integrated;
use hosted_plane::secrets::run_sec05_integrated;
use hosted_plane::{run_hst02_integrated, run_hst02_negative_control};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: hosted-plane <hst02|hst03|hst04|sta07|sta10-sta11|agt08-agt09|sec05|sec06|rel05|sec08|rel06|sec11|sta09|negative-control> --profile <dir> ...");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "hst02" | "hst03" | "hst04" | "sta07" | "sta10-sta11" | "agt08-agt09" | "sec05"
        | "sec06" | "rel05" | "sec08" | "rel06" | "sec11" | "sta09" => {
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
                "hst04" => run_hst04_integrated(&dir, &run_id, attempt),
                "sta07" => run_sta07_integrated(&dir, &run_id, attempt),
                "sta10-sta11" => run_sta10_sta11_integrated(&dir, &run_id, attempt),
                "sec05" => run_sec05_integrated(&dir, &run_id, attempt),
                "sec06" => run_sec06_integrated(&dir, &run_id, attempt),
                "rel05" => run_rel05_integrated(&dir, &run_id, attempt),
                "sec08" => run_sec08_integrated(&dir, &run_id, attempt),
                "rel06" => run_rel06_integrated(&dir, &run_id, attempt),
                "sec11" => run_sec11_integrated(&dir, &run_id, attempt),
                "sta09" => run_sta09_integrated(&dir, &run_id, attempt),
                _ => run_agt08_agt09_integrated(&dir, &run_id, attempt),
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
