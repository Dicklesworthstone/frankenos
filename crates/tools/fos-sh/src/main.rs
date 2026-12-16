//! `fos-sh` binary entrypoint (`RUN.01 G3`, `plan §26.4`).
#![forbid(unsafe_code)]

use fos_sh::exec::ShellState;
use fos_sh::run_run01_self_test;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.is_empty() {
        eprintln!("usage: fos-sh -c <script> | fos-sh --run01-self-test [--nerve-dir <dir>]");
        return ExitCode::from(2);
    }
    if args[0] == "-c" {
        let Some(script) = args.get(1) else {
            eprintln!("fos-sh: -c requires a script argument");
            return ExitCode::from(2);
        };
        let mut sh = ShellState::new();
        match sh.eval_script(script) {
            Ok(res) => {
                print!("{}", res.stdout);
                eprint!("{}", res.stderr);
                let code = u8::try_from(res.exit_code.clamp(0, 255)).unwrap_or(1);
                ExitCode::from(code)
            }
            Err(e) => {
                eprintln!("fos-sh: syntax error: {e}");
                ExitCode::from(2)
            }
        }
    } else if args[0] == "--run01-self-test" {
        let mut nerve_dir: Option<PathBuf> = None;
        let mut i = 1;
        while i < args.len() {
            if args[i] == "--nerve-dir" {
                i += 1;
                nerve_dir = args.get(i).map(PathBuf::from);
            }
            i += 1;
        }
        let canary = env::var("FOS_RUN01_CANARY")
            .unwrap_or_else(|_| "RUN01_DEFAULT_CANARY_DO_NOT_LEAK".to_string());
        let report = run_run01_self_test(nerve_dir.as_deref(), &canary);
        println!("{report}");
        if report.contains("\"all_passed\":true") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        }
    } else {
        eprintln!("fos-sh: unknown argument `{}`", args[0]);
        ExitCode::from(2)
    }
}
