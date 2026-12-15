//! `ffsd` CLI entrypoint (`STO.05` & `STO.10` G1).
#![forbid(unsafe_code)]

use ffsd::{run_sto05_integrated, run_sto10_integrated};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: ffsd <sto05 --image <path>|sto10>");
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
            match run_sto05_integrated(&path) {
                Ok(json) => {
                    println!("{json}");
                    if json.contains("\"all_passed\":true") {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::from(1)
                    }
                }
                Err(e) => {
                    eprintln!("sto05 failed: {e}");
                    ExitCode::from(1)
                }
            }
        }
        "sto10" => match run_sto10_integrated() {
            Ok(json) => {
                println!("{json}");
                if json.contains("\"all_passed\":true") {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                }
            }
            Err(e) => {
                eprintln!("sto10 failed: {e}");
                ExitCode::from(1)
            }
        },
        other => {
            eprintln!("unknown subcommand `{other}`");
            ExitCode::from(2)
        }
    }
}
