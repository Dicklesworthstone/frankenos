//! `fos-sh` binary entrypoint (`RUN.01 G3`, `plan §26.4`):
//! supports `-c <script>`, interactive REPL (`fos-sh [--root-image <path>] [--init-root] [--prompt]`),
//! and `--run01-self-test [--nerve-dir <dir>]`.
#![forbid(unsafe_code)]

use fos_sh::completion::LineEditor;
use fos_sh::exec::ShellState;
use fos_sh::run_run01_self_test;
use std::env;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

fn run_repl(sh: &mut ShellState, show_prompt: bool) -> ExitCode {
    let stdin = io::stdin();
    let mut stdout = io::stdout();
    let mut stderr = io::stderr();
    let mut history: Vec<String> = Vec::new();
    let mut last_code = 0i32;

    if show_prompt {
        let _ = writeln!(stdout, "FrankenOS");
        let _ = stdout.flush();
    }

    let mut lines = stdin.lock().lines();
    loop {
        if show_prompt {
            let _ = write!(stdout, "FrankenOS:{}$ ", sh.cwd());
            let _ = stdout.flush();
        }
        let Some(line_res) = lines.next() else {
            break;
        };
        let Ok(raw_line) = line_res else {
            let _ = writeln!(stderr, "fos-sh: failed reading input");
            return ExitCode::from(1);
        };
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut editor = LineEditor::new(trimmed);
        history.push(editor.commit_history(&[]));

        match sh.eval_script(trimmed) {
            Ok(res) => {
                let _ = write!(stdout, "{}", res.stdout);
                let _ = write!(stderr, "{}", res.stderr);
                let _ = stdout.flush();
                let _ = stderr.flush();
                last_code = res.exit_code;
                if let Some(code) = sh.exit_requested {
                    let c = u8::try_from(code.clamp(0, 255)).unwrap_or(1);
                    return ExitCode::from(c);
                }
            }
            Err(e) => {
                let _ = writeln!(stderr, "fos-sh: syntax error: {e}");
                let _ = stderr.flush();
                last_code = 2;
            }
        }
    }
    let _ = history.len();
    let code = u8::try_from(last_code.clamp(0, 255)).unwrap_or(1);
    ExitCode::from(code)
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    let mut root_image: Option<PathBuf> = None;
    let mut init_root = false;
    let mut force_prompt = false;
    let mut script_arg: Option<String> = None;
    let mut self_test = false;
    let mut nerve_dir: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--root-image" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --root-image requires a path");
                    return ExitCode::from(2);
                };
                root_image = Some(PathBuf::from(p));
            }
            "--init-root" => {
                init_root = true;
            }
            "--prompt" => {
                force_prompt = true;
            }
            "-c" => {
                i += 1;
                let Some(s) = args.get(i) else {
                    eprintln!("fos-sh: -c requires a script argument");
                    return ExitCode::from(2);
                };
                script_arg = Some(s.clone());
            }
            "--run01-self-test" => {
                self_test = true;
            }
            "--nerve-dir" => {
                i += 1;
                nerve_dir = args.get(i).map(PathBuf::from);
            }
            "--help" | "-h" => {
                println!(
                    "usage: fos-sh [--root-image <path>] [--init-root] [--prompt] [-c <script>] | fos-sh --run01-self-test [--nerve-dir <dir>]"
                );
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("fos-sh: unknown argument `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if self_test {
        let canary = env::var("FOS_RUN01_CANARY")
            .unwrap_or_else(|_| "RUN01_DEFAULT_CANARY_DO_NOT_LEAK".to_string());
        let report = run_run01_self_test(nerve_dir.as_deref(), &canary);
        println!("{report}");
        return if report.contains("\"all_passed\":true") {
            ExitCode::SUCCESS
        } else {
            ExitCode::from(1)
        };
    }

    let mut sh = match root_image {
        Some(path) => {
            let res = if init_root {
                ShellState::init_or_open_ext4_root(path)
            } else {
                ShellState::with_ext4_root(path)
            };
            match res {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("fos-sh: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        None => ShellState::new(),
    };

    if let Some(script) = script_arg {
        match sh.eval_script(&script) {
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
    } else {
        let interactive = force_prompt || io::stdin().is_terminal();
        run_repl(&mut sh, interactive)
    }
}
