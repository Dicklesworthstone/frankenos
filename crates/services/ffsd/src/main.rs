//! `ffsd` CLI entrypoint (`STO.05`, `STO.10` G1; `STO.14`, `STO.08` G2).
#![forbid(unsafe_code)]

use ffsd::change_notify::run_sto07_integrated;
use ffsd::formats::run_sto15_integrated;
use ffsd::workspace::run_agt07_integrated;
use ffsd::{
    run_sto05_integrated, run_sto08_integrated, run_sto10_integrated, run_sto14_integrated,
};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn run_json_cmd(label: &str, res: Result<String, ffsd::device::FfsdError>) -> ExitCode {
    match res {
        Ok(json) => {
            println!("{json}");
            if json.contains("\"all_passed\":true") {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            eprintln!("{label} failed: {e}");
            ExitCode::from(1)
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: ffsd <sto05 --image <path>|sto07|sto10|sto14|sto08|sto15|agt07>");
        return ExitCode::from(2);
    };
    match cmd.as_str() {
        "sto05" => {
            let mut img: Option<PathBuf> = None;
            let mut i = 0;
            while i < rest.len() {
                if rest[i] == "--image" {
                    i += 1;
                    img = rest.get(i).map(PathBuf::from);
                }
                i += 1;
            }
            let Some(path) = img else {
                eprintln!("missing --image <path>");
                return ExitCode::from(2);
            };
            run_json_cmd("sto05", run_sto05_integrated(&path))
        }
        "sto07" => run_json_cmd("sto07", run_sto07_integrated()),
        "sto10" => run_json_cmd("sto10", run_sto10_integrated()),
        "sto14" => run_json_cmd("sto14", run_sto14_integrated()),
        "sto08" => run_json_cmd("sto08", run_sto08_integrated()),
        "sto15" => run_json_cmd("sto15", run_sto15_integrated()),
        "agt07" => run_json_cmd("agt07", run_agt07_integrated()),
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
