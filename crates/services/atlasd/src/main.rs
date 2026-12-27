//! `atlasd query` answers one `SELECT` over the log of a hosted profile. `atlasd sta02 RUN` is one
//! run of the engine's qualification. Both print JSON.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use std::io::Read as _;
use std::process::ExitCode;

use atlasd::{qualify, query, verify};
use hosted_plane::reply;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((command, rest)) if command == "query" => {
            let answer = query::command(rest);
            println!("{}", reply::to_wire(&answer));
            ExitCode::from(reply::exit_code(&answer))
        }
        Some((command, rest)) if command == "verify" => {
            let answer = verify::command(rest);
            println!("{}", reply::to_wire(&answer));
            ExitCode::from(reply::exit_code(&answer))
        }
        Some((command, [run])) if command == "sta02" => sta02(run),
        _ => {
            let runs = "settings|project|interrupt|readers|writers|crash";
            eprintln!("usage: {}", query::USAGE);
            eprintln!("       {}", verify::USAGE);
            eprintln!("       atlasd sta02 {runs} < input.json");
            ExitCode::from(2)
        }
    }
}

fn sta02(run: &str) -> ExitCode {
    let mut input = String::new();
    if let Err(error) = std::io::stdin().read_to_string(&mut input) {
        eprintln!("atlasd: {error}");
        return ExitCode::from(2);
    }
    match qualify::run(run, &input) {
        Ok(report) => {
            println!("{}", report.to_canonical_string());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("atlasd: {error}");
            ExitCode::FAILURE
        }
    }
}
