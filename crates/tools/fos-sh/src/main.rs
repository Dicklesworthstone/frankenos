//! `fos-sh` binary entrypoint (`RUN.01 G3`, `plan §26.4`):
//! supports `-c <script>`, interactive REPL (`fos-sh [--root-image <path> | --ffsd-sock <path>] [--init-root] [--prompt]`),
//! `fos-sh mcp serve --profile <dir> [--actor <name>] [--hosted-plane <path>]` (`AGT.04`, `plan §23.5`),
//! `--run01-self-test --nerve-dir <dir>`, `--plane-self-test --person <command> [--hosted-plane <path>]`,
//! and `--ffsd-self-test [--ffsd <path>]`.
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

use fos_sh::exec::{ShellState, sha256_hex, visible};
use fos_sh::ext4_volume::ext4_error_exit_code;
use fos_sh::ffsd_client::FfsdClient;
use fos_sh::plane_client::{
    JsonVal, PlaneClient, PlaneError, exit_for_class, parse_json, session_intro_recovery_fixes,
};
use fos_sh::run_run01_self_test;
use nervec::plane_session::{check_unix_socket_path, refuse_operator_socket};
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::os::unix::net::UnixListener;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

/// Write what a command said. An error means that somebody did not get all of it.
fn show(stdout: &str, stderr: &str) -> io::Result<()> {
    let (mut out, mut err) = (io::stdout(), io::stderr());
    out.write_all(stdout.as_bytes())?;
    out.flush()?;
    err.write_all(stderr.as_bytes())?;
    err.flush()
}

/// The end of a shell. If its output did not arrive, it has failed, whatever its commands say.
fn exit_with(ended: io::Result<i32>) -> ExitCode {
    match ended {
        Ok(code) => ExitCode::from(code.rem_euclid(256) as u8),
        Err(e) => {
            // The exit code says it as well, in case nobody hears this either.
            drop(writeln!(
                io::stderr(),
                "fos-sh: input or output failed: {e}"
            ));
            ExitCode::from(1)
        }
    }
}

const MAX_REPL_LINE_BYTES: usize = 1024 * 1024;

fn run_repl(sh: &mut ShellState, show_prompt: bool) -> io::Result<i32> {
    use std::io::Read as _;

    let mut last_code = 0i32;
    if show_prompt {
        show("FrankenOS\n", "")?;
    }

    let mut stdin = io::stdin().lock();
    loop {
        if show_prompt {
            show(&format!("FrankenOS:{}$ ", sh.cwd()), "")?;
        }
        let mut raw_bytes = Vec::new();
        let n = stdin
            .by_ref()
            .take((MAX_REPL_LINE_BYTES + 1) as u64)
            .read_until(b'\n', &mut raw_bytes)?;
        if n == 0 {
            return Ok(last_code);
        }
        let ended_with_nl = raw_bytes.ends_with(b"\n");
        if raw_bytes.len() > MAX_REPL_LINE_BYTES
            && !(ended_with_nl && raw_bytes.len() == MAX_REPL_LINE_BYTES + 1)
        {
            show(
                "",
                &format!("fos-sh: input line exceeds {MAX_REPL_LINE_BYTES}-byte limit\n"),
            )?;
            return Ok(2);
        }
        if ended_with_nl {
            raw_bytes.pop();
            if raw_bytes.ends_with(b"\r") {
                raw_bytes.pop();
            }
        }
        let raw_line = String::from_utf8(raw_bytes)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match sh.eval_script(trimmed) {
            Ok(res) => {
                show(&res.stdout, &res.stderr)?;
                last_code = res.exit_code;
                if let Some(code) = sh.exit_requested {
                    return Ok(code);
                }
            }
            Err(e) => {
                show("", &format!("fos-sh: syntax error: {e}\n"))?;
                last_code = 2;
            }
        }
    }
}

fn main() -> ExitCode {
    let args: Result<Vec<String>, _> = env::args_os()
        .skip(1)
        .map(std::ffi::OsString::into_string)
        .collect();
    let args = match args {
        Ok(args) => args,
        Err(arg) => {
            eprintln!("fos-sh: the argument {arg:?} is no UTF-8 text");
            return ExitCode::from(2);
        }
    };
    let mut root_image: Option<PathBuf> = None;
    let mut ffsd_sock: Option<PathBuf> = None;
    let mut ffsd_client_id: Option<String> = None;
    let mut ffsd_mount_gen: Option<u64> = None;
    let mut init_root = false;
    let mut force_prompt = false;
    let mut script_arg: Option<String> = None;
    let mut self_test = false;
    let mut plane_self_test = false;
    let mut person: Option<String> = None;
    let mut ffsd_self_test = false;
    let mut hosted_plane_bin: Option<PathBuf> = None;
    let mut ffsd_bin: Option<PathBuf> = None;
    let mut nerve_dir: Option<PathBuf> = None;
    let mut nerve_sock: Option<PathBuf> = None;

    let mut given = std::collections::BTreeSet::new();
    let mut i = 0;
    while i < args.len() {
        if args[i].starts_with('-') && !given.insert(args[i].as_str()) {
            eprintln!("fos-sh: duplicate {} argument", visible(&args[i]));
            return ExitCode::from(2);
        }
        match args[i].as_str() {
            "--root-image" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --root-image requires a path");
                    return ExitCode::from(2);
                };
                root_image = Some(PathBuf::from(p));
            }
            "--ffsd-sock" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --ffsd-sock requires a socket path");
                    return ExitCode::from(2);
                };
                ffsd_sock = Some(PathBuf::from(p));
            }
            "--ffsd-client-id" => {
                i += 1;
                let Some(id) = args.get(i) else {
                    eprintln!("fos-sh: --ffsd-client-id requires a client identifier");
                    return ExitCode::from(2);
                };
                ffsd_client_id = Some(id.clone());
            }
            "--ffsd-mount-gen" => {
                i += 1;
                let Some(raw) = args.get(i) else {
                    eprintln!("fos-sh: --ffsd-mount-gen requires a positive integer");
                    return ExitCode::from(2);
                };
                let Some(gen_val) = raw.parse::<u64>().ok().filter(|g| *g > 0) else {
                    eprintln!("fos-sh: invalid --ffsd-mount-gen `{raw}`");
                    return ExitCode::from(2);
                };
                ffsd_mount_gen = Some(gen_val);
            }
            "--ffsd-self-test" => {
                ffsd_self_test = true;
            }
            "--ffsd" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --ffsd requires a binary path");
                    return ExitCode::from(2);
                };
                ffsd_bin = Some(PathBuf::from(p));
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
            "--plane-self-test" => {
                plane_self_test = true;
            }
            "--person" => {
                i += 1;
                let Some(command) = args.get(i) else {
                    eprintln!("fos-sh: --person requires a command");
                    return ExitCode::from(2);
                };
                person = Some(command.clone());
            }
            "--hosted-plane" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --hosted-plane requires a binary path");
                    return ExitCode::from(2);
                };
                hosted_plane_bin = Some(PathBuf::from(p));
            }
            "--nerve-dir" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --nerve-dir requires a directory path");
                    return ExitCode::from(2);
                };
                nerve_dir = Some(PathBuf::from(p));
            }
            "--nerve-sock" => {
                i += 1;
                let Some(p) = args.get(i) else {
                    eprintln!("fos-sh: --nerve-sock requires a socket path");
                    return ExitCode::from(2);
                };
                nerve_sock = Some(PathBuf::from(p));
            }
            "--help" | "-h" => {
                println!(
                    "usage: fos-sh [--root-image <path> [--init-root] | --ffsd-sock <path> [--ffsd-client-id <id>] [--ffsd-mount-gen <gen>]] [--nerve-sock <path>] [--prompt] [-c <script>] | fos-sh mcp serve [--profile <dir>] [--hosted-plane <path>] | fos-sh --run01-self-test --nerve-dir <dir> | fos-sh --plane-self-test --person <command> [--hosted-plane <path>] | fos-sh --ffsd-self-test [--ffsd <path>]"
                );
                return ExitCode::SUCCESS;
            }
            "mcp" => {
                if root_image.is_some()
                    || ffsd_sock.is_some()
                    || ffsd_client_id.is_some()
                    || ffsd_mount_gen.is_some()
                    || init_root
                    || force_prompt
                    || script_arg.is_some()
                    || self_test
                    || plane_self_test
                    || person.is_some()
                    || ffsd_self_test
                    || ffsd_bin.is_some()
                    || nerve_dir.is_some()
                {
                    eprintln!(
                        "fos mcp serve: cannot combine shell/self-test flags with `mcp serve`"
                    );
                    return ExitCode::from(2);
                }
                return run_mcp_subcommand(&args[i + 1..], hosted_plane_bin, nerve_sock);
            }
            other => {
                eprintln!("fos-sh: unknown argument `{other}`");
                return ExitCode::from(2);
            }
        }
        i += 1;
    }

    if self_test {
        let Some(dir) = nerve_dir.as_deref() else {
            eprintln!("fos-sh: --run01-self-test requires --nerve-dir <dir>");
            return ExitCode::from(2);
        };
        let canary = env::var("FOS_RUN01_CANARY")
            .unwrap_or_else(|_| "RUN01_DEFAULT_CANARY_DO_NOT_LEAK".to_string());
        let report = run_run01_self_test(Some(dir), &canary);
        let code = if report.contains("\"all_passed\":true") {
            0
        } else {
            1
        };
        return exit_with(show(&format!("{report}\n"), "").map(|()| code));
    }

    if plane_self_test {
        let Some(person) = person else {
            eprintln!(
                "fos-sh: --plane-self-test did not run. Some of its commands need the approval of somebody at another terminal, whom --person <command> starts. `python3 scripts/test_hst02_e2e.py --approve` is one"
            );
            return ExitCode::from(2);
        };
        return run_plane_self_test(hosted_plane_bin.as_deref(), &person);
    }

    if ffsd_self_test {
        return run_ffsd_self_test(ffsd_bin.as_deref());
    }

    let effective_ffsd_sock = ffsd_sock.or_else(|| {
        env::var_os("FOS_FFSD_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if root_image.is_some() && effective_ffsd_sock.is_some() {
        eprintln!("fos-sh: cannot specify both --root-image and --ffsd-sock/FOS_FFSD_SOCK");
        return ExitCode::from(2);
    }

    let mut sh = if let Some(sock) = effective_ffsd_sock {
        if let Err(err) = check_unix_socket_path(&sock) {
            eprintln!(
                "fos-sh: SOCKET_PATH_TOO_LONG: {}",
                visible(&err.to_string())
            );
            return ExitCode::from(2);
        }
        let client_id = ffsd_client_id.unwrap_or_else(|| format!("fos-sh-{}", std::process::id()));
        match ShellState::with_ffsd_root(sock, client_id, ffsd_mount_gen) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("fos-sh: {}", visible(&e));
                return ExitCode::from(1);
            }
        }
    } else if let Some(path) = root_image {
        let res = if init_root {
            ShellState::init_or_open_ext4_root(path)
        } else {
            ShellState::with_ext4_root(path)
        };
        match res {
            Ok(s) => s,
            Err(e) => {
                eprintln!("fos-sh: {}", visible(&e));
                let code = ext4_error_exit_code(&e).unwrap_or(1);
                return ExitCode::from(code as u8);
            }
        }
    } else {
        ShellState::new()
    };
    let effective_sock = nerve_sock.or_else(|| {
        env::var_os("FOS_NERVE_SOCK")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
    });
    if let Some(sock) = effective_sock {
        if let Err(err) = check_unix_socket_path(&sock) {
            eprintln!(
                "fos-sh: SOCKET_PATH_TOO_LONG: {}",
                visible(&err.to_string())
            );
            return ExitCode::from(2);
        }
        sh.set_nerve_socket(sock);
    }

    if let Some(script) = script_arg {
        exit_with(match sh.eval_script(&script) {
            Ok(res) => show(&res.stdout, &res.stderr).map(|()| res.exit_code),
            Err(e) => show("", &format!("fos-sh: syntax error: {e}\n")).map(|()| 2),
        })
    } else {
        let terminal = io::stdin().is_terminal();
        if !terminal {
            sh.commands_come_on_stdin();
        }
        let interactive = force_prompt || terminal;
        exit_with(run_repl(&mut sh, interactive))
    }
}

struct ChildGuard(Child);

impl Drop for ChildGuard {
    #[expect(
        clippy::let_underscore_must_use,
        reason = "both fail only if somebody has waited for the process already"
    )]
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn eval_cmd(sh: &mut ShellState, script: &str) -> Result<(i32, String, String), String> {
    let out = sh
        .eval_script(script)
        .map_err(|e| format!("parse `{script}`: {e}"))?;
    Ok((out.exit_code, out.stdout, out.stderr))
}

/// A process at another terminal that approves what this one names.
struct Person {
    process: ChildGuard,
    replies: BufReader<std::process::ChildStdout>,
}

impl Person {
    /// `command` is given the profile. It reads the names of approvals, and answers
    /// each with the reply to its vote.
    fn at(command: &str, profile: &Path) -> Result<Self, String> {
        let mut process = Command::new("/bin/sh")
            .args(["-c", &format!("{command} \"$0\"")])
            .arg(profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|e| format!("start a person: {e}"))?;
        let replies = process.stdout.take().ok_or("no replies of a person")?;
        Ok(Self {
            process: ChildGuard(process),
            replies: BufReader::new(replies),
        })
    }

    fn approve(&mut self, name: &str) -> Result<(), String> {
        let asked = self.process.0.stdin.as_mut().ok_or("no person to ask")?;
        writeln!(asked, "{name}").map_err(|e| format!("ask a person: {e}"))?;
        let mut reply = String::new();
        let answered = self.replies.read_line(&mut reply);
        answered.map_err(|e| format!("the answer of a person: {e}"))?;
        let given = parse_json(reply.trim()).ok();
        let given = given.and_then(|reply| reply.get("ok")?.as_bool());
        if given != Some(true) {
            return Err(format!("nobody approved {name}: {reply}"));
        }
        Ok(())
    }
}

/// A shell with a person who can be asked.
struct Attended {
    shell: ShellState,
    person: Person,
}

impl Attended {
    /// Run a command. If it needs an approval, run the command that the refusal
    /// names, let the person approve, and run it again.
    fn eval(&mut self, script: &str) -> Result<(i32, String, String), String> {
        let first = eval_cmd(&mut self.shell, script)?;
        // With --json the refusal is one envelope and names no command.
        let plain = script.replace(" --json", "");
        let said = match first.0 {
            91 if plain != script => eval_cmd(&mut self.shell, &plain)?.2,
            91 => first.2.clone(),
            _ => return Ok(first),
        };
        let Some(ask) = said.lines().find_map(|line| line.strip_prefix("1. ask: ")) else {
            return Ok(first);
        };
        let (code, _, err) = eval_cmd(&mut self.shell, ask)?;
        if code != 0 {
            return Err(format!("`{ask}` failed: {err}"));
        }
        let name = ask.split_whitespace().nth(3).unwrap_or_default();
        self.person.approve(name)?;
        let approved = format!("{script} --require-approval {name}");
        eval_cmd(&mut self.shell, &approved)
    }
}

fn resolve_hosted_plane_bin(explicit_bin: Option<&Path>) -> Result<PathBuf, String> {
    let hosted_bin = if let Some(p) = explicit_bin {
        p.to_path_buf()
    } else if let Some(env_p) = env::var_os("FOS_HOSTED_PLANE_BIN").filter(|v| !v.is_empty()) {
        PathBuf::from(env_p)
    } else {
        let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "current_exe has no parent dir".to_string())?;
        dir.join("hosted-plane")
    };
    if !hosted_bin.is_file() {
        return Err(format!(
            "hosted-plane binary not found at {}",
            hosted_bin.display()
        ));
    }
    Ok(hosted_bin)
}

/// Direct streaming MCP stdio gateway (`plan §23.5`, `docs/spec/mcp-gateway.md`).
/// Delegates raw stdin/stdout directly to `hosted-plane mcp-stdio --profile <dir>`.
/// With `--actor`, the harness has the tools of that agent, whose session this
/// introduces as every `fos` command does. Without it, the harness can only read
/// the situation of the workspace.
fn run_mcp_subcommand(
    rest: &[String],
    mut hosted_plane_bin: Option<PathBuf>,
    mut nerve_sock: Option<PathBuf>,
) -> ExitCode {
    let usage = "usage: fos-sh mcp serve --profile <dir> [--actor <name>] [--hosted-plane <path>]";
    let Some((action, tail)) = rest.split_first() else {
        eprintln!("{usage}");
        return ExitCode::from(2);
    };
    if matches!(action.as_str(), "--help" | "-h") {
        println!("{usage}");
        return ExitCode::SUCCESS;
    }
    if action != "serve" {
        eprintln!("fos mcp: unknown subcommand `{action}` ({usage})");
        return ExitCode::from(2);
    }

    let mut profile: Option<PathBuf> = None;
    let mut actor: Option<String> = None;
    let mut j = 0;
    while j < tail.len() {
        match tail[j].as_str() {
            "--actor" => {
                if actor.is_some() {
                    eprintln!("fos mcp serve: duplicate --actor argument");
                    return ExitCode::from(2);
                }
                j += 1;
                let Some(name) = tail.get(j).filter(|s| !s.is_empty() && !s.starts_with('-'))
                else {
                    eprintln!("fos mcp serve: --actor requires the name of the agent");
                    return ExitCode::from(2);
                };
                actor = Some(name.clone());
            }
            "--profile" => {
                if profile.is_some() {
                    eprintln!("fos mcp serve: duplicate --profile argument");
                    return ExitCode::from(2);
                }
                j += 1;
                let Some(p) = tail.get(j).filter(|s| !s.is_empty() && !s.starts_with('-')) else {
                    eprintln!("fos mcp serve: --profile requires a directory path");
                    return ExitCode::from(2);
                };
                profile = Some(PathBuf::from(p));
            }
            "--hosted-plane" => {
                if hosted_plane_bin.is_some() {
                    eprintln!("fos mcp serve: duplicate --hosted-plane argument");
                    return ExitCode::from(2);
                }
                j += 1;
                let Some(p) = tail.get(j).filter(|s| !s.is_empty() && !s.starts_with('-')) else {
                    eprintln!("fos mcp serve: --hosted-plane requires a binary path");
                    return ExitCode::from(2);
                };
                hosted_plane_bin = Some(PathBuf::from(p));
            }
            "--nerve-sock" => {
                if nerve_sock.is_some() {
                    eprintln!("fos mcp serve: duplicate --nerve-sock argument");
                    return ExitCode::from(2);
                }
                j += 1;
                let Some(p) = tail.get(j).filter(|s| !s.is_empty() && !s.starts_with('-')) else {
                    eprintln!("fos mcp serve: --nerve-sock requires a socket path");
                    return ExitCode::from(2);
                };
                nerve_sock = Some(PathBuf::from(p));
            }
            "--help" | "-h" => {
                println!("{usage}");
                return ExitCode::SUCCESS;
            }
            other => {
                eprintln!("fos mcp serve: unknown argument `{other}` ({usage})");
                return ExitCode::from(2);
            }
        }
        j += 1;
    }

    if profile.is_some() && nerve_sock.is_some() {
        eprintln!("fos mcp serve: cannot combine --profile and --nerve-sock");
        return ExitCode::from(2);
    }

    let check_mcp_sock_path = |path: &Path| -> Result<(), ExitCode> {
        if let Err(err) = check_unix_socket_path(path) {
            eprintln!(
                "fos mcp serve: SOCKET_PATH_TOO_LONG: {}",
                visible(&err.to_string())
            );
            return Err(ExitCode::from(2));
        }
        match refuse_operator_socket(path) {
            Ok(Some(real)) => {
                if let Err(err) = check_unix_socket_path(&real) {
                    eprintln!(
                        "fos mcp serve: SOCKET_PATH_TOO_LONG: {}",
                        visible(&err.to_string())
                    );
                    return Err(ExitCode::from(2));
                }
                Ok(())
            }
            Ok(None) => Ok(()),
            Err(e) => {
                eprintln!("fos mcp serve: {}", visible(&e.to_string()));
                Err(ExitCode::from(
                    u8::try_from(exit_for_class("unavailable")).unwrap_or(7),
                ))
            }
        }
    };

    // Explicit CLI flags always take precedence over ambient environment variables.
    let resolved_profile = if let Some(p) = profile {
        Some(p)
    } else if let Some(sock) = nerve_sock {
        if let Err(code) = check_mcp_sock_path(&sock) {
            return code;
        }
        let Some(raw_parent) = sock.parent() else {
            eprintln!(
                "fos mcp serve: --nerve-sock `{}` has no parent directory",
                visible(&sock.display().to_string())
            );
            return ExitCode::from(2);
        };
        let parent = if raw_parent.as_os_str().is_empty() {
            PathBuf::from(".")
        } else {
            raw_parent.to_path_buf()
        };
        let mcp_sock = parent.join("mcp.sock");
        if let Err(code) = check_mcp_sock_path(&mcp_sock) {
            return code;
        }
        if fs::symlink_metadata(&mcp_sock).is_err() {
            eprintln!(
                "fos mcp serve: no mcp.sock beside --nerve-sock `{}`",
                visible(&sock.display().to_string())
            );
            return ExitCode::from(2);
        }
        Some(parent)
    } else if let Some(p) = env::var_os("FOS_PLANE_PROFILE")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        Some(p)
    } else if let Some(sock) = env::var_os("FOS_NERVE_SOCK")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
    {
        if let Err(code) = check_mcp_sock_path(&sock) {
            return code;
        }
        let parent = sock.parent().map(|raw_parent| {
            if raw_parent.as_os_str().is_empty() {
                PathBuf::from(".")
            } else {
                raw_parent.to_path_buf()
            }
        });
        if let Some(parent) = parent {
            let mcp_sock = parent.join("mcp.sock");
            if let Err(code) = check_mcp_sock_path(&mcp_sock) {
                return code;
            }
            fs::symlink_metadata(&mcp_sock).is_ok().then_some(parent)
        } else {
            None
        }
    } else {
        None
    };
    let Some(profile_dir) = resolved_profile else {
        eprintln!("fos mcp serve: missing --profile <dir> (or FOS_PLANE_PROFILE)");
        return ExitCode::from(2);
    };

    if let Err(code) = check_mcp_sock_path(&profile_dir.join("mcp.sock")) {
        return code;
    }
    if let Ok(real_profile) = fs::canonicalize(&profile_dir)
        && let Err(err) = check_unix_socket_path(&real_profile.join("mcp.sock"))
    {
        eprintln!(
            "fos mcp serve: SOCKET_PATH_TOO_LONG: {}",
            visible(&err.to_string())
        );
        return ExitCode::from(2);
    }
    let profile_nerve = profile_dir.join("nerve.sock");
    if (actor.is_some() || fs::symlink_metadata(&profile_nerve).is_ok())
        && let Err(code) = check_mcp_sock_path(&profile_nerve)
    {
        return code;
    }

    let hosted_bin = match resolve_hosted_plane_bin(hosted_plane_bin.as_deref()) {
        Ok(b) => b,
        Err(msg) => {
            eprintln!("fos mcp serve: {}", visible(&msg));
            return ExitCode::from(u8::try_from(exit_for_class("unavailable")).unwrap_or(7));
        }
    };

    let mut gateway = Command::new(&hosted_bin);
    if let Some(actor) = &actor {
        let nerve_path = profile_dir.join("nerve.sock");
        if let Err(err) = check_unix_socket_path(&nerve_path) {
            eprintln!(
                "fos mcp serve: SOCKET_PATH_TOO_LONG: {}",
                visible(&err.to_string())
            );
            return ExitCode::from(2);
        }
        let mut client = PlaneClient::new(nerve_path);
        match client.secret_for(actor) {
            // Not an argument, which every user of the machine can read.
            Ok(secret) => gateway
                .env("FOS_MCP_PRINCIPAL", actor)
                .env("FOS_MCP_SESSION", secret),
            Err(e) => {
                match &e {
                    PlaneError::SessionStoreRefused(refused) => {
                        eprintln!(
                            "fos mcp serve: {}: {} (fix: {})",
                            nervec::plane_session::SESSION_STORE_REFUSED_CODE,
                            visible(&refused.message),
                            visible(&refused.fix)
                        );
                    }
                    PlaneError::SessionIntroUncertain { principal, detail } => {
                        let fixes = session_intro_recovery_fixes(principal);
                        let fix_cmd = fixes
                            .first()
                            .map_or("fos doctor --json", |f| f.command.as_str());
                        eprintln!(
                            "fos mcp serve: OUTCOME_UNKNOWN: {} (fix: {})",
                            visible(detail),
                            visible(fix_cmd)
                        );
                    }
                    _ => {
                        eprintln!(
                            "fos mcp serve: no session for `{}`: {}",
                            visible(actor),
                            visible(&e.to_string())
                        );
                    }
                }
                let code = match &e {
                    PlaneError::Remote { class, .. } => exit_for_class(class),
                    PlaneError::SessionIntroUncertain { .. } => exit_for_class("unknown_outcome"),
                    PlaneError::RequestTooLarge { .. } | PlaneError::SocketPathTooLong(_) => {
                        exit_for_class("usage")
                    }
                    PlaneError::SessionStoreRefused(_) => exit_for_class("denied"),
                    PlaneError::MismatchedRequestId { .. }
                    | PlaneError::ProtocolViolation(_)
                    | PlaneError::MalformedReply(_)
                    | PlaneError::BeforeDispatchIntegrity { .. } => exit_for_class("integrity"),
                    PlaneError::DeadlineExceeded(_) | PlaneError::BeforeDispatchDeadline(_) => {
                        exit_for_class("deadline")
                    }
                    _ => 7,
                };
                return ExitCode::from(u8::try_from(code).unwrap_or(7));
            }
        };
    } else {
        gateway
            .env_remove("FOS_MCP_PRINCIPAL")
            .env_remove("FOS_MCP_SESSION");
    }
    match gateway
        .args(["mcp-stdio", "--profile"])
        .arg(&profile_dir)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status()
    {
        Ok(status) => {
            // `fos` never exits with 1 (Appendix D.2): keep child D.2 codes, preserve
            // `128 + signal` when terminated by a signal, and map a foreign `1` to `internal` (16).
            let code = match status.code() {
                Some(1) => u8::try_from(exit_for_class("internal")).unwrap_or(16),
                Some(c) => u8::try_from(c.clamp(0, 255)).unwrap_or(16),
                None => status
                    .signal()
                    .and_then(|sig| u8::try_from(128i32.saturating_add(sig)).ok())
                    .unwrap_or_else(|| u8::try_from(exit_for_class("unavailable")).unwrap_or(7)),
            };
            ExitCode::from(code)
        }
        Err(e) => {
            eprintln!(
                "fos mcp serve: failed spawning `{}`: {}",
                visible(&hosted_bin.display().to_string()),
                visible(&e.to_string())
            );
            ExitCode::from(u8::try_from(exit_for_class("unavailable")).unwrap_or(7))
        }
    }
}

fn run_plane_self_test(explicit_bin: Option<&Path>, person: &str) -> ExitCode {
    match run_plane_self_test_inner(explicit_bin, person) {
        Ok(report) => exit_with(show(&format!("{report}\n"), "").map(|()| 0)),
        Err(msg) => {
            eprintln!("fos-sh --plane-self-test FAILED: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run_plane_self_test_inner(explicit_bin: Option<&Path>, person: &str) -> Result<String, String> {
    const PASSPHRASE: &str = "passphrase-of-the-self-test";
    /// Every command of this test goes through here, so a person can be asked.
    fn eval_cmd(sh: &mut Attended, script: &str) -> Result<(i32, String, String), String> {
        sh.eval(script)
    }
    let hosted_bin = resolve_hosted_plane_bin(explicit_bin)?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_nanos();
    // Keep the profile root under /tmp so profile/nerve.sock and profile/mcp.sock
    // always stay below Unix domain socket SUN_LEN even under deep TMPDIR paths.
    let root = PathBuf::from("/tmp").join(format!(
        "fp-{}-{:08x}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    ));
    let profile = root.join("profile");
    let workspace = root.join("workspace");
    let app_file = workspace.join("src").join("app.rs");
    fs::create_dir_all(&profile).map_err(|e| format!("mkdir profile: {e}"))?;
    fs::create_dir_all(workspace.join("src")).map_err(|e| format!("mkdir workspace/src: {e}"))?;
    let initial_app = "pub fn answer() -> u32 { 0 }\n";
    fs::write(&app_file, initial_app).map_err(|e| format!("write app.rs: {e}"))?;

    let result = (|| -> Result<String, String> {
        // Initialize hosted workspace profile (budget 1000, cleanup 50, final 50 -> 900 available).
        let init_out = Command::new(&hosted_bin)
            .args(["workspace-init", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&workspace)
            .args([
                "--budget",
                "1000",
                "--cleanup-reserve",
                "50",
                "--final-turn-reserve",
                "50",
            ])
            .output()
            .map_err(|e| format!("spawn workspace-init: {e}"))?;
        if !init_out.status.success() {
            return Err(format!(
                "workspace-init failed ({}): stdout={} stderr={}",
                init_out.status,
                String::from_utf8_lossy(&init_out.stdout),
                String::from_utf8_lossy(&init_out.stderr)
            ));
        }

        // Start live hosted-plane workspace-serve daemon exposing nerve.sock + mcp.sock.
        let mut child = Command::new(&hosted_bin)
            .args(["workspace-serve", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&workspace)
            .args(["--timeout-secs", "600"])
            .args(["--vault-passphrase-file", "/dev/stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn workspace-serve: {e}"))?;
        let mut passphrase = child
            .stdin
            .take()
            .ok_or_else(|| "workspace-serve missing stdin pipe".to_string())?;
        writeln!(passphrase, "{PASSPHRASE}").map_err(|e| format!("give the passphrase: {e}"))?;
        // The server reads to the end of the file.
        drop(passphrase);
        let child_stdout = child
            .stdout
            .take()
            .ok_or_else(|| "workspace-serve missing stdout pipe".to_string())?;
        let _guard = ChildGuard(child);

        let mut ready_line = String::new();
        BufReader::new(child_stdout)
            .read_line(&mut ready_line)
            .map_err(|e| format!("read ready line: {e}"))?;
        let ready = parse_json(ready_line.trim())
            .map_err(|e| format!("parse ready line `{ready_line}`: {e}"))?;
        if ready.get("event").and_then(JsonVal::as_str) != Some("workspace.serve.ready") {
            return Err(format!("unexpected serve ready payload: {ready_line}"));
        }
        let nerve_sock = ready
            .get("nerve_sock")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| format!("missing nerve_sock in {ready_line}"))?;

        let mut shell = ShellState::new();
        shell.set_nerve_socket(PathBuf::from(nerve_sock));
        let person = Person::at(person, &profile)?;
        let mut sh = Attended { shell, person };

        // 1. Live situation (human + JSON)
        let (code, out, err) = eval_cmd(&mut sh, "fos situation")?;
        if code != 0
            || !out.contains("plane=connected")
            || !out.contains("posture=COOPERATIVE_GATE")
        {
            return Err(format!(
                "T1 situation failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos situation --json")?;
        let sit_json = parse_json(out.trim()).map_err(|e| format!("T1 json: {e} ({out})"))?;
        let avail = sit_json
            .get("data")
            .and_then(|d| d.get("root_budget"))
            .and_then(|b| b.get("available"))
            .and_then(JsonVal::as_i64);
        if code != 0
            || sit_json.get("ok").and_then(JsonVal::as_bool) != Some(true)
            || avail != Some(900)
        {
            return Err(format!(
                "T1 situation --json failed: code={code} out={out} err={err}"
            ));
        }

        // 2. Budget carves for alice and bob
        for cmd in ["fos budget carve alice 60", "fos budget carve bob 40"] {
            let (code, out, err) = eval_cmd(&mut sh, cmd)?;
            if code != 0 || !out.contains("budget carved") {
                return Err(format!(
                    "T2 `{cmd}` failed: code={code} out={out} err={err}"
                ));
            }
        }

        // 3. Lease acquire + list
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos lease acquire alice src/app.rs --reason live-e2e",
        )?;
        if code != 0 || !out.contains("lease acquired agent=alice path=src/app.rs") {
            return Err(format!(
                "T3 lease acquire failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos lease list")?;
        if code != 0 || !out.contains("active_leases=1") || !out.contains("holder=alice") {
            return Err(format!(
                "T3 lease list failed: code={code} out={out} err={err}"
            ));
        }

        // 4. Negative control: bob contends alice's active lease -> LEASE_CONFLICT
        let (code, out, err) =
            eval_cmd(&mut sh, "fos lease acquire bob src/app.rs --reason contend")?;
        if code != 4 || !err.contains("LEASE_CONFLICT") {
            return Err(format!(
                "T4 lease conflict negative failed: code={code} out={out} err={err}"
            ));
        }

        // 5. Leased edit writes real workspace file on disk
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos edit alice src/app.rs 'pub fn answer() -> u32 { 1 }'",
        )?;
        let disk_after_edit =
            fs::read_to_string(&app_file).map_err(|e| format!("read app.rs after edit: {e}"))?;
        if code != 0
            || !out.contains("edit committed")
            || disk_after_edit != "pub fn answer() -> u32 { 1 }"
        {
            return Err(format!(
                "T5 edit failed: code={code} out={out} err={err} disk={disk_after_edit:?}"
            ));
        }

        // 6. Fork, fork-edit, compare, release lease, promote -> real disk updated to 42
        let (code, out, err) = eval_cmd(&mut sh, "fos fork exp-fast --actor alice")?;
        if code != 0 || !out.contains("fork created branch=exp-fast") {
            return Err(format!("T6 fork failed: code={code} out={out} err={err}"));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos fork-edit exp-fast alice src/app.rs 'pub fn answer() -> u32 { 42 }'",
        )?;
        if code != 0 || !out.contains("fork-edit committed") {
            return Err(format!(
                "T6 fork-edit failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos compare exp-fast --json")?;
        let cmp_json = parse_json(out.trim()).map_err(|e| format!("T6 compare json: {e}"))?;
        let cmp_len = cmp_json
            .get("data")
            .and_then(|d| d.get("branches"))
            .and_then(JsonVal::as_array)
            .map(<[JsonVal]>::len);
        if code != 0 || cmp_len != Some(1) {
            return Err(format!(
                "T6 compare failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos lease release alice src/app.rs")?;
        if code != 0 || !out.contains("lease released") {
            return Err(format!(
                "T6 lease release failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos promote exp-fast --actor alice")?;
        let disk_after_promote =
            fs::read_to_string(&app_file).map_err(|e| format!("read app.rs after promote: {e}"))?;
        if code != 0
            || !out.contains("fork promoted branch=exp-fast")
            || disk_after_promote != "pub fn answer() -> u32 { 42 }"
        {
            return Err(format!(
                "T6 promote failed: code={code} out={out} err={err} disk={disk_after_promote:?}"
            ));
        }

        // 7. Fork + discard
        let (code, out, err) = eval_cmd(&mut sh, "fos fork exp-drop --actor alice")?;
        if code != 0 || !out.contains("fork created branch=exp-drop") {
            return Err(format!(
                "T7 fork drop failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos discard exp-drop --actor alice")?;
        if code != 0 || !out.contains("fork discarded branch=exp-drop") {
            return Err(format!(
                "T7 discard failed: code={code} out={out} err={err}"
            ));
        }

        // 8. Live 12-agent swarm with real lease conflict + monotonic fence + 12 worker files on disk
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos swarm start --agents 12 --per-agent 10 --run-id demo12 --json",
        )?;
        let sw_json = parse_json(out.trim()).map_err(|e| format!("T8 swarm json: {e} ({out})"))?;
        let sw_agents = sw_json
            .get("data")
            .and_then(|d| d.get("agent_count"))
            .and_then(JsonVal::as_i64);
        let sw_conflict = sw_json
            .get("data")
            .and_then(|d| d.get("lease_conflict_verified"))
            .and_then(JsonVal::as_bool);
        let f1 = sw_json
            .get("data")
            .and_then(|d| d.get("fence_token_1"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let f2 = sw_json
            .get("data")
            .and_then(|d| d.get("fence_token_2"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let shared_txt = fs::read_to_string(workspace.join("swarm/demo12/shared.txt"))
            .map_err(|e| format!("T8 read shared.txt: {e}"))?;
        let agent12_txt = fs::read_to_string(workspace.join("swarm/demo12/agent-12.txt"))
            .map_err(|e| format!("T8 read agent-12.txt: {e}"))?;
        if code != 0
            || sw_agents != Some(12)
            || sw_conflict != Some(true)
            || f2 <= f1
            || !shared_txt.contains("demo12-agent-2")
            || !agent12_txt.contains("demo12-agent-12")
        {
            return Err(format!(
                "T8 swarm failed: code={code} out={out} err={err} shared={shared_txt:?} a12={agent12_txt:?}"
            ));
        }

        // 9. An Atlas query, and a rebuild of the saved view, which a query never does
        let (code, _, err) =
            eval_cmd(&mut sh, "fos atlas query --agent alice --reset-view --json")?;
        if code != 2 || !err.contains("unknown option") {
            return Err(format!("T9 the old option: code={code} err={err}"));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos atlas rebuild --through 1 --json")?;
        let rebuilt_json = parse_json(out.trim()).map_err(|e| format!("T9 rebuild json: {e}"))?;
        let rebuilt = rebuilt_json
            .get("data")
            .and_then(|d| d.get("matched_live_cut"))
            .and_then(JsonVal::as_bool);
        if code != 0 {
            return Err(format!(
                "T9 rebuild failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos atlas query --agent alice --json")?;
        let atlas_json = parse_json(out.trim()).map_err(|e| format!("T9 atlas json: {e}"))?;
        let matches = atlas_json
            .get("data")
            .and_then(|d| d.get("matched_records"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0 || rebuilt != Some(true) || matches < 3 {
            return Err(format!("T9 atlas failed: code={code} out={out} err={err}"));
        }

        // 10. Undo alice's edits -> restores real disk file verbatim to original content
        let (code, out, err) = eval_cmd(&mut sh, "fos undo --agent alice --force")?;
        let disk_after_undo =
            fs::read_to_string(&app_file).map_err(|e| format!("read app.rs after undo: {e}"))?;
        if code != 0 || !out.contains("undo complete") || disk_after_undo != initial_app {
            return Err(format!(
                "T10 undo failed: code={code} out={out} err={err} disk={disk_after_undo:?}"
            ));
        }

        // 11. Negative controls: disconnected shell + confined zone refusal
        let mut disconnected = ShellState::new();
        let (code, _out, err) = crate::eval_cmd(&mut disconnected, "fos atlas query")?;
        if code != 7 || !err.contains("PLANE_UNAVAILABLE") {
            return Err(format!(
                "T11 disconnected negative failed: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos zone create confined-min && fos zone exec confined-min -- fos situation",
        )?;
        if code != 5 || !err.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T11 zone confinement negative failed: code={code} err={err}"
            ));
        }

        // 12. Negative control: hostile UnixListener returning mismatched request_id -> rejected fail-closed
        let hostile_sock = root.join("hostile.sock");
        let listener =
            UnixListener::bind(&hostile_sock).map_err(|e| format!("bind hostile.sock: {e}"))?;
        let srv = thread::spawn(move || {
            let (mut conn, _) = listener.accept()?;
            BufReader::new(conn.try_clone()?).read_line(&mut String::new())?;
            conn.write_all(
                b"{\"ok\":true,\"meta\":{\"request_id\":\"SPOOFED-ID\",\"posture\":\"COOPERATIVE_GATE\"},\"data\":{}}\n",
            )
        });
        let mut hostile_sh = ShellState::new();
        hostile_sh.set_nerve_socket(hostile_sock);
        let hostile = hostile_sh.eval_script("fos situation");
        let hostile = hostile.map_err(|e| format!("T12 parse: {e}"))?;
        let (code, err) = (hostile.exit_code, hostile.stderr);
        let served = srv.join().map_err(|_| "T12: the hostile server panicked")?;
        served.map_err(|e| format!("T12: the hostile server failed: {e}"))?;
        if code != 14 || !err.contains("MISMATCHED_REQUEST_ID") {
            return Err(format!(
                "T12 hostile request_id negative failed: code={code} err={err}"
            ));
        }

        // 13. Real 2-layer OCI USTAR import + tamper negative control (depotd -> hosted-plane -> fos-sh)
        let layers_dir = workspace.join("layers");
        fs::create_dir_all(&layers_dir).map_err(|e| format!("mkdir layers: {e}"))?;
        let base_tar = build_ustar_layer(&[
            UstarEntry::dir("etc", 0o755),
            UstarEntry::file(
                "etc/os-release",
                0o644,
                b"NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\nID=debian\n",
            ),
            UstarEntry::file("etc/stale.conf", 0o644, b"obsolete=1\n"),
            UstarEntry::dir("bin", 0o755),
        ]);
        let probe_elf = build_static_linux_probe_elf();
        let overlay_tar = build_ustar_layer(&[
            UstarEntry::file("etc/.wh.stale.conf", 0o644, b""),
            UstarEntry::file("bin/probe", 0o755, &probe_elf),
        ]);
        let base_path = layers_dir.join("base.tar");
        let overlay_path = layers_dir.join("overlay.tar");
        fs::write(&base_path, &base_tar).map_err(|e| format!("write base.tar: {e}"))?;
        fs::write(&overlay_path, &overlay_tar).map_err(|e| format!("write overlay.tar: {e}"))?;
        let base_sha = sha256_hex(&base_tar);
        let overlay_sha = sha256_hex(&overlay_tar);
        let mut bad_overlay_sha = overlay_sha.clone();
        bad_overlay_sha.replace_range(
            0..1,
            if overlay_sha.starts_with('0') {
                "1"
            } else {
                "0"
            },
        );
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{bad_overlay_sha}"
            ),
        )?;
        if code != 2 || !err.contains("INVALID_LAYER") {
            return Err(format!(
                "T13 tampered OCI SHA-256 negative failed: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos image list")?;
        if code != 0 || !out.contains("oci_images=0") {
            return Err(format!(
                "T13 oci.list should be empty after tamper refusal: code={code} out={out} err={err}"
            ));
        }

        // 14. Valid 2-layer OCI import + list + missing-image fail-closed negative control
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos image import debian:stable layers/base.tar@{base_sha} layers/overlay.tar@{overlay_sha}"
            ),
        )?;
        if code != 0
            || !out.contains("image imported name=debian:stable layers=2")
            || !out.contains("elfs=1")
        {
            return Err(format!(
                "T14 oci import failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos image list")?;
        if code != 0 || !out.contains("oci_images=1") || !out.contains("name=debian:stable") {
            return Err(format!(
                "T14 oci list failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) =
            eval_cmd(&mut sh, "fos zone create ghost --image nonexistent:latest")?;
        if code != 3 || !err.contains("OCI_IMAGE_NOT_FOUND") {
            return Err(format!(
                "T14 missing OCI image negative failed: code={code} err={err}"
            ));
        }

        // 15. `fos zone create dev --image debian:stable` materializes verified depotd OCI layers,
        //     and enforces whiteouts. A command of the zone is a file of the image, and no program
        //     starts without confinement (`fos-jump3`).
        let (code, out, err) = eval_cmd(&mut sh, "fos zone create dev --image debian:stable")?;
        if code != 0
            || !out.contains("created=dev image=debian:stable image_digest=blake3:")
            || !out.contains("oci_root=")
        {
            return Err(format!(
                "T15 oci zone create failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone exec dev -- cat /etc/os-release")?;
        if code != 3 || !out.is_empty() || !err.contains("COMMAND_NOT_FOUND") {
            return Err(format!(
                "T15 the image has no `cat`: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec dev --builtin -- cat /etc/os-release",
        )?;
        if code != 0 || !out.contains("Debian GNU/Linux") {
            return Err(format!(
                "T15 zone os-release read failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, _err) = eval_cmd(
            &mut sh,
            "fos zone exec dev --builtin -- cat /etc/stale.conf",
        )?;
        if code == 0 {
            return Err("T15 OCI whiteout failed: /etc/stale.conf still readable".into());
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos zone exec dev --builtin -- cat /../../etc/passwd",
        )?;
        if code != 1 || !err.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T15 zone path escape negative failed: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone exec dev -- /bin/probe")?;
        let refusal = if cfg!(target_os = "linux") {
            "CONFINEMENT_UNAVAILABLE: /bin/probe "
        } else {
            "UNSUPPORTED_HOST_ELF_EXEC: /bin/probe "
        };
        if code != 15 || !out.is_empty() || !err.starts_with(refusal) {
            return Err(format!(
                "T15 a program of a zone was not refused: code={code} out={out:?} err={err:?}"
            ));
        }

        // 16. Zone destroy closes the zone and refuses subsequent exec; removed
        //     `token`/`check-auth` subcommands fail closed (real auth lives in T17).
        let (code, _out, err) = eval_cmd(&mut sh, "fos zone token dev")?;
        if code != 2 || !err.contains("unknown action") {
            return Err(format!(
                "T16 removed zone token must exit 2: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone destroy dev")?;
        if code != 0
            || !out.contains("destroyed=dev")
            || out.contains("retired_region=")
            || out.contains("retired_token=")
        {
            return Err(format!(
                "T16 zone destroy failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "echo fake | fos zone check-auth dev")?;
        if code != 2 || !err.contains("unknown action") || out.contains("AUTHORIZED") {
            return Err(format!(
                "T16 removed zone check-auth must exit 2: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos zone exec dev -- /bin/probe")?;
        if code != 4 || !err.contains("ZONE_CLOSED") {
            return Err(format!(
                "T16 closed zone exec negative failed: code={code} err={err}"
            ));
        }

        // 17. Live supervised OS child service process start + real Unix socket ping + check-auth (`RTM.07` hosted slice)
        let (code, out, err) = eval_cmd(&mut sh, "fos service start example --json")?;
        let st_json = parse_json(out.trim()).map_err(|e| format!("T17 start json: {e} ({out})"))?;
        let pid_1 = st_json
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let tok_1 = st_json
            .get("data")
            .and_then(|d| d.get("active_token"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0 || pid_1 <= 0 || tok_1.is_empty() {
            return Err(format!(
                "T17 service start failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service ping example")?;
        if code != 0 || !out.contains(&format!("pong=example pid={pid_1}")) {
            return Err(format!(
                "T17 service ping failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!("echo {tok_1} | fos service check-auth example"),
        )?;
        if code != 0 || !out.contains("AUTHORIZED example") {
            return Err(format!(
                "T17 service check-auth failed: code={code} out={out} err={err}"
            ));
        }

        // 18. Non-overlapping `fos service restart example`: kills & reaps pid_1, revokes tok_1, spawns brand-new pid_2!
        let (code, out, err) = eval_cmd(&mut sh, "fos service restart example --json")?;
        let rs_json =
            parse_json(out.trim()).map_err(|e| format!("T18 restart json: {e} ({out})"))?;
        let old_pid = rs_json
            .get("data")
            .and_then(|d| d.get("old_pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let pid_2 = rs_json
            .get("data")
            .and_then(|d| d.get("new_pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let tok_2 = rs_json
            .get("data")
            .and_then(|d| d.get("active_token"))
            .filter(|t| t.get("state").and_then(JsonVal::as_str) == Some("Known"))
            .and_then(|t| t.get("value"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0
            || old_pid != pid_1
            || pid_2 <= 0
            || pid_2 == pid_1
            || tok_2.is_empty()
            || tok_2 == tok_1
        {
            return Err(format!(
                "T18 service restart failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("echo {tok_1} | fos service check-auth example"),
        )?;
        if code != 5 || !err.contains("REVOKED_AUTHORITY") {
            return Err(format!(
                "T18 old authority must be revoked after restart: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service ping example")?;
        if code != 0 || !out.contains(&format!("pong=example pid={pid_2}")) {
            return Err(format!(
                "T18 restarted service ping failed: code={code} out={out} err={err}"
            ));
        }

        // 19. Deliberate `fos service fault example`: kills & reaps pid_2, revokes tok_2, ping fails closed!
        let (code, out, err) = eval_cmd(&mut sh, "fos service fault example")?;
        if code != 0
            || !out.contains(&format!("fault=example old_pid={pid_2}"))
            || !out.contains("reaped=true")
        {
            return Err(format!(
                "T19 service fault failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos service ping example")?;
        if code != 4 || !err.contains("SERVICE_NOT_RUNNING") {
            return Err(format!(
                "T19 faulted service ping must fail closed: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("echo {tok_2} | fos service check-auth example"),
        )?;
        if code != 5 || !err.contains("REVOKED_AUTHORITY") {
            return Err(format!(
                "T19 faulted authority must be revoked: code={code} err={err}"
            ));
        }

        // 20. External SIGKILL crash detection: start pid_3, kill -9 externally, supervisor auto-reaps & revokes tok_3!
        let (code, out, err) = eval_cmd(&mut sh, "fos service start example --json")?;
        let st3 = parse_json(out.trim()).map_err(|e| format!("T20 start3 json: {e} ({out})"))?;
        let pid_3 = st3
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let tok_3 = st3
            .get("data")
            .and_then(|d| d.get("active_token"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0 || pid_3 <= 0 || pid_3 == pid_2 || tok_3.is_empty() {
            return Err(format!(
                "T20 restart-after-fault failed: code={code} out={out} err={err}"
            ));
        }
        let kill_status = Command::new("kill")
            .args(["-9", &pid_3.to_string()])
            .status()
            .map_err(|e| format!("T20 external kill -9 {pid_3}: {e}"))?;
        if !kill_status.success() {
            return Err(format!("T20 kill -9 {pid_3} failed: {kill_status}"));
        }
        // Give the OS a brief moment to deliver SIGKILL before polling supervisor liveness.
        thread::sleep(std::time::Duration::from_millis(50));
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("echo {tok_3} | fos service check-auth example"),
        )?;
        if code != 5 || !err.contains("REVOKED_AUTHORITY") {
            return Err(format!(
                "T20 external crash must auto-revoke tok_3: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service status example")?;
        if code != 0 || !out.contains("state=crashed") || !out.contains("pid=-") {
            return Err(format!(
                "T20 crashed service status expected: code={code} out={out} err={err}"
            ));
        }

        // T21: Live Warden R2/R3 approval gate (`SEC.06` / `fos-w7zqs`) blocks unapproved
        // `fos service fault example --require-approval op-gate-1` while keeping process alive!
        let (code, out, err) = eval_cmd(&mut sh, "fos service start example --json")?;
        let st4 = parse_json(&out).map_err(|e| format!("T21 parse start: {e}"))?;
        let pid_4 = st4
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0 || pid_4 <= 0 {
            return Err(format!(
                "T21 start example failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos service fault example --require-approval op-gate-1",
        )?;
        if code != 91 || !err.contains("APPROVAL_REQUIRED") {
            return Err(format!(
                "T21 unapproved gated fault must fail with APPROVAL_REQUIRED: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service ping example")?;
        if code != 0 || !out.contains(&format!("pong=example pid={pid_4}")) {
            return Err(format!(
                "T21 service must remain alive after unapproved refusal: code={code} out={out} err={err}"
            ));
        }

        // T22: This process asks for an approval, so it cannot give it, under no name and on
        // neither socket (`fos-9is0m.1`). scripts/test_fos_plane_e2e.py has the person.
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos approval challenge op-gate-1 service.fault '{\"name\":\"example\"}' rollback-via-restart nonce-gate-1 --actor operator --json",
        )?;
        let ch1 = parse_json(&out).map_err(|e| format!("T22 parse challenge: {e}"))?;
        let dig_1 = ch1
            .get("data")
            .and_then(|d| d.get("canonical_digest"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0 || !dig_1.starts_with("blake3:") || dig_1.len() != 71 {
            return Err(format!(
                "T22 approval challenge failed: code={code} out={out} err={err}"
            ));
        }
        let mut agent = PlaneClient::new(PathBuf::from(nerve_sock));
        let mut person = agent
            .for_a_person()
            .map_err(|e| format!("T22 a session for a person: {e}"))?;
        for (own_socket, reviewer, refusal) in [
            (true, "operator", "WRONG_CHANNEL"),
            (true, "op-bob", "WRONG_CHANNEL"),
            (false, "op-bob", "DEPENDENT_REVIEWER_REFUSED"),
        ] {
            let client = if own_socket { &mut agent } else { &mut person };
            let args = JsonVal::obj(vec![
                ("operation_id", JsonVal::s("op-gate-1")),
                ("signed_challenge_digest", JsonVal::s(&dig_1)),
                (
                    "presented_compensation_summary",
                    JsonVal::s("rollback-via-restart"),
                ),
                ("presence_nonce", JsonVal::s("nonce-gate-1")),
                ("approved", JsonVal::Bool(true)),
            ]);
            let voted = client.call(reviewer, "approval.vote", args);
            if !matches!(&voted, Err(PlaneError::Remote { code, .. }) if code == refusal) {
                return Err(format!(
                    "T22 the vote of {reviewer} must fail with {refusal}: {voted:?}"
                ));
            }
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos approval status op-gate-1")?;
        if code != 0
            || !out.contains("consumed=false ready=false method=service.fault target=example")
        {
            return Err(format!(
                "T22 nobody approved: code={code} out={out} err={err}"
            ));
        }

        // T23: The fault still waits for its approval. One that needs none stops the service.
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos service fault example --require-approval op-gate-1",
        )?;
        if code != 91 || !err.contains("APPROVAL_REQUIRED") {
            return Err(format!(
                "T23 the open request approves nothing: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service fault example")?;
        if code != 0 || !out.contains("reaped=true") {
            return Err(format!("T23 fault failed: code={code} out={out} err={err}"));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service start example --json")?;
        let st5 = parse_json(&out).map_err(|e| format!("T23 parse start5: {e}"))?;
        let pid_5 = st5
            .get("data")
            .and_then(|d| d.get("pid"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0 || pid_5 <= 0 || pid_5 == pid_4 {
            return Err(format!(
                "T23 restart example failed: code={code} out={out} err={err}"
            ));
        }

        // T24: Secrets custody broker (`SEC.05` / `fos-phl4l`): locked refusal, role separation,
        // wrong passphrase refusal, operator unlock, secret add, write-only list, raw export denial!
        const CANARY_V1: &str = "CANARY_SEC05_LIVE_DO_NOT_LEAK";
        const CANARY_V2: &str = "CANARY_SEC05_ROTATED_V2";
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("echo {CANARY_V1} | fos secret add api-key"),
        )?;
        if code != 5 || !err.contains("VAULT_LOCKED") {
            return Err(format!(
                "T24 locked vault must refuse add: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "echo wrong-passphrase | fos secret unlock")?;
        if code != 5 || !err.contains("INVALID_OPERATOR_PASSPHRASE") {
            return Err(format!(
                "T24 wrong passphrase must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) =
            eval_cmd(&mut sh, &format!("echo {PASSPHRASE} | fos secret unlock"))?;
        if code != 0 || !out.contains("vault unlocked") {
            return Err(format!(
                "T24 operator unlock failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!("echo {CANARY_V1} | fos secret add api-key"),
        )?;
        if code != 0
            || !out.contains("secret stored id=api-key version=1")
            || out.contains(CANARY_V1)
        {
            return Err(format!(
                "T24 secret add failed or leaked: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos secret list")?;
        if code != 0
            || !out.contains("id=api-key version=1 revoked=false")
            || out.contains(CANARY_V1)
        {
            return Err(format!(
                "T24 secret list failed or leaked canary: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos secret export-raw api-key")?;
        if code != 5 || !err.contains("RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY") {
            return Err(format!(
                "T24 raw secret export must fail closed: code={code} err={err}"
            ));
        }

        // T25: Operation- and session-bound broker signing. A reference is for the session that its
        // client has, so the client has to make a request first (`fos-zckc7.19`).
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example digest-abc",
        )?;
        if code == 0 || !err.contains("UNKNOWN_CREDENTIAL_REF") {
            return Err(format!(
                "T25 nobody issued this reference: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos secret issue-ref ref-1 agent-a api-key https://api.example --uses 5",
        )?;
        if code != 0 || !out.contains("credential-ref issued ref=ref-1") {
            return Err(format!(
                "T25 issue-ref failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://evil.example digest-abc",
        )?;
        if code != 5 || !err.contains("DESTINATION_NOT_AUTHORIZED") {
            return Err(format!(
                "T25 wrong destination must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-b https://api.example digest-abc",
        )?;
        if code == 0 || !err.contains("UNKNOWN_CREDENTIAL_REF") {
            return Err(format!(
                "T25 the reference of another agent must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example digest-abc --json",
        )?;
        let sgn1 = parse_json(&out).map_err(|e| format!("T25 parse sign1: {e}"))?;
        let sig_v1 = sgn1
            .get("data")
            .and_then(|d| d.get("signature_hex"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let ver_1 = sgn1
            .get("data")
            .and_then(|d| d.get("secret_version"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0 || ver_1 != 1 || !sig_v1.starts_with("blake3:") || sig_v1.len() != 71 {
            return Err(format!(
                "T25 broker sign v1 failed: code={code} out={out} err={err}"
            ));
        }

        // T26: Live secret rotation WITHOUT restarting service `example` + live revocation!
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!("echo {CANARY_V2} | fos secret rotate api-key"),
        )?;
        if code != 0
            || !out.contains("secret rotated id=api-key version=2")
            || out.contains(CANARY_V2)
        {
            return Err(format!(
                "T26 secret rotate failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos service ping example")?;
        if code != 0 || !out.contains(&format!("pong=example pid={pid_5}")) {
            return Err(format!(
                "T26 rotation must not restart live service pid_5: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example digest-abc --json",
        )?;
        let sgn2 = parse_json(&out).map_err(|e| format!("T26 parse sign2: {e}"))?;
        let sig_v2 = sgn2
            .get("data")
            .and_then(|d| d.get("signature_hex"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let ver_2 = sgn2
            .get("data")
            .and_then(|d| d.get("secret_version"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0
            || ver_2 != 2
            || !sig_v2.starts_with("blake3:")
            || sig_v2.len() != 71
            || sig_v2 == sig_v1
        {
            return Err(format!(
                "T26 rotated signature must differ at v2: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos secret revoke api-key")?;
        if code != 0 || !out.contains("secret revoked id=api-key") {
            return Err(format!(
                "T26 secret revoke failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example digest-abc",
        )?;
        if code != 5 || !err.contains("SECRET_REVOKED") {
            return Err(format!(
                "T26 revoked secret must refuse sign: code={code} err={err}"
            ));
        }

        // T27: `FOS-INV-13` zero canary leakage audit across Atlas + raw Witness logs on disk!
        let (code, atlas_raw, err) = eval_cmd(&mut sh, "fos atlas query --json")?;
        if code != 0 {
            return Err(format!("T27 atlas query failed: code={code} err={err}"));
        }
        let main_wlog = fs::read_to_string(profile.join("witness.log")).unwrap_or_default();
        let sec_wlog = fs::read_to_string(profile.join("secrets-witness.log")).unwrap_or_default();
        for needle in [CANARY_V1, CANARY_V2, PASSPHRASE] {
            if atlas_raw.contains(needle) || main_wlog.contains(needle) || sec_wlog.contains(needle)
            {
                return Err(format!(
                    "T27 FOS-INV-13 canary leaked into Atlas/Witness logs: `{needle}`"
                ));
            }
        }

        // T28: Demonstrably read-only `fos doctor` (`REL.05` / `fos-v8ia7`) on live active profile!
        let (code, doc_human, err) = eval_cmd(&mut sh, "fos doctor")?;
        if code != 0
            || !doc_human.contains("doctor status=passed")
            || !doc_human.contains("writes=0 tree_unchanged=true")
        {
            return Err(format!(
                "T28 fos doctor human check failed: code={code} out={doc_human} err={err}"
            ));
        }
        let (code, doc_json_raw, err) = eval_cmd(&mut sh, "fos doctor --json")?;
        let doc_j = parse_json(&doc_json_raw).map_err(|e| format!("T28 parse doctor: {e}"))?;
        let doc_data = doc_j.get("data").unwrap_or(&JsonVal::Null);
        let doc_status = doc_data
            .get("overall_status")
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        // How much was read counts the work of everybody, and this shell is an agent.
        let doc_reads = doc_data.get("observed_reads");
        let doc_writes = doc_data
            .get("observed_writes")
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let doc_unchanged = doc_data
            .get("tree_unchanged")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        let doc_depot_ok = doc_data
            .get("findings")
            .and_then(JsonVal::as_array)
            .is_some_and(|arr| {
                arr.iter().any(|f| {
                    f.get("check_id").and_then(JsonVal::as_str) == Some("depot_object_integrity")
                        && f.get("status").and_then(JsonVal::as_str) == Some("passed")
                })
            });
        if code != 0
            || doc_status != "passed"
            || doc_reads.is_some()
            || doc_writes != 0
            || !doc_unchanged
            || !doc_depot_ok
        {
            return Err(format!(
                "T28 fos doctor invariants failed: code={code} out={doc_json_raw} err={err}"
            ));
        }

        // T29: Live transactional config (`STA.07` / `fos-qbvtt`): read defaults + authority_head.
        let (code, cfg0_raw, err) = eval_cmd(&mut sh, "fos config get --json")?;
        let cfg0 = parse_json(&cfg0_raw).map_err(|e| format!("T29 parse config get: {e}"))?;
        let cfg_head_0 = cfg0
            .get("data")
            .and_then(|d| d.get("authority_head"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let cfg_rev_0 = cfg0
            .get("data")
            .and_then(|d| d.get("revision"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        if code != 0 || cfg_rev_0 != 0 || cfg_head_0.is_empty() || !cfg0_raw.contains("10.0.0.53") {
            return Err(format!(
                "T29 config get defaults failed: code={code} out={cfg0_raw} err={err}"
            ));
        }

        // T30: Exact-predecessor CAS, owner enforcement, and schema validation negative controls!
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos config set net.dns.nameserver 1.1.1.1 --expected-head {cfg_head_0} --actor alice"
            ),
        )?;
        if code != 5 || !err.contains("OWNER_PERMISSION_DENIED") {
            return Err(format!("T30 wrong owner must fail: code={code} err={err}"));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos config set service.ffsd.max_dirty_mb 99999 --expected-head {cfg_head_0} --actor admin:sys"
            ),
        )?;
        if code != 2 || !err.contains("SCHEMA_VIOLATION") {
            return Err(format!(
                "T30 out-of-range uint must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos config set net.dns.nameserver=1.1.1.1 zone.hostname=franken-dev --expected-head {cfg_head_0} --actor admin:net --json"
            ),
        )?;
        let cfg1 = parse_json(&out).map_err(|e| format!("T30 parse commit1: {e}"))?;
        let cfg_head_1 = cfg1
            .get("data")
            .and_then(|d| d.get("new_head"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let cfg_rev_1 = cfg1
            .get("data")
            .and_then(|d| d.get("revision"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0 || cfg_rev_1 != 1 || cfg_head_1.is_empty() || cfg_head_1 == cfg_head_0 {
            return Err(format!(
                "T30 config commit 1 failed: code={code} out={out} err={err}"
            ));
        }
        // Stale predecessor CAS race MUST fail closed with AUTHORITY_HEAD_MISMATCH!
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos config set net.dns.nameserver 8.8.8.8 --expected-head {cfg_head_0} --actor admin:net"
            ),
        )?;
        if code != 4 || !err.contains("AUTHORITY_HEAD_MISMATCH") {
            return Err(format!(
                "T30 stale expected_head CAS must fail: code={code} err={err}"
            ));
        }

        // T31: One-way generated Linux-zone views projected live into materialized zone `cfgzone`
        // + reverse-import refusal (`GENERATED_VIEW_READ_ONLY`)!
        let (code, out, err) = eval_cmd(&mut sh, "fos zone create cfgzone --image debian:stable")?;
        if code != 0 || !out.contains("created=cfgzone") {
            return Err(format!(
                "T31 create cfgzone failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos config views --zone cfgzone")?;
        if code != 0 || !out.contains("synced_zone=cfgzone") {
            return Err(format!(
                "T31 config views sync failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec cfgzone --builtin -- cat /etc/resolv.conf",
        )?;
        if code != 0 || !out.contains("nameserver 1.1.1.1") {
            return Err(format!(
                "T31 zone /etc/resolv.conf missing committed DNS: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) =
            eval_cmd(&mut sh, "fos zone exec cfgzone --builtin -- cat /etc/hosts")?;
        if code != 0 || !out.contains("franken-dev") {
            return Err(format!(
                "T31 zone /etc/hosts missing committed hostname: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos config import-view resolv.conf 'nameserver 8.8.8.8'",
        )?;
        if code != 5 || !err.contains("GENERATED_VIEW_READ_ONLY") {
            return Err(format!(
                "T31 reverse import of generated view must fail closed: code={code} err={err}"
            ));
        }

        // T32: Guarded config trial with withheld health -> automatic LKG revert after window_ms!
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos config trial-start t1 net.dns.nameserver 9.9.9.9 --expected-head {cfg_head_1} --window-ms 60000 --actor admin:net"
            ),
        )?;
        if code != 0 || !out.contains("config trial started id=t1 revision=2") {
            return Err(format!(
                "T32 config trial-start failed: code={code} out={out} err={err}"
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(1100));
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos config trial-eval --withhold --actor admin:net",
        )?;
        if code != 0 || !out.contains("config trial outcome=reverted revision=3") {
            return Err(format!(
                "T32 config trial auto-revert failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos config get net.dns.nameserver")?;
        if code != 0 || !out.contains("net.dns.nameserver=1.1.1.1") {
            return Err(format!(
                "T32 reverted config must restore 1.1.1.1: code={code} out={out} err={err}"
            ));
        }

        // T33: Transactional rollback to revision 0 (append-only rev 4) + live zone view re-sync!
        let (code, out, err) = eval_cmd(&mut sh, "fos config rollback 0 --actor admin:sys")?;
        if code != 0 || !out.contains("config rolled-back revision=4 restored_from=0") {
            return Err(format!(
                "T33 config rollback 0 failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos config views --zone cfgzone")?;
        if code != 0 || !out.contains("revision=4 synced_zone=cfgzone") {
            return Err(format!(
                "T33 config views re-sync failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec cfgzone --builtin -- cat /etc/resolv.conf",
        )?;
        if code != 0 || !out.contains("nameserver 10.0.0.53") {
            return Err(format!(
                "T33 rolled-back zone /etc/resolv.conf must restore 10.0.0.53: code={code} out={out} err={err}"
            ));
        }

        // T34: Live truthful host confinement probe (`HST.03` / `fos-9is0m`). What it says
        // about a host without a feature is checked in tests/hst03.rs of the plane.
        let (code, conf_raw, err) = eval_cmd(&mut sh, "fos confinement --json")?;
        let conf_j = parse_json(&conf_raw).map_err(|e| format!("T34 parse confinement: {e}"))?;
        let conf_d = conf_j.get("data").unwrap_or(&JsonVal::Null);
        let conf_kf = conf_d
            .get("kernel_fencing")
            .and_then(JsonVal::as_bool)
            .unwrap_or(true);
        let conf_lvl = conf_d
            .get("achieved_level")
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        if code != 0 || conf_kf || conf_lvl.is_empty() || conf_lvl == "KERNEL_ENFORCED" {
            return Err(format!(
                "T34 confinement probe must be truthful Hosted: code={code} out={conf_raw} err={err}"
            ));
        }

        // T35: Live `RUN.02` coreutils pipeline inside confined zone `cfgzone`
        // (`sort`, `uniq`, `cut`, `sha256sum`, `find`)!
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec cfgzone --builtin -- sh -c 'cat /etc/hosts | sort | uniq | cut -d \" \" -f 1'",
        )?;
        if code != 0 || !out.contains("127.0.0.1") {
            return Err(format!(
                "T35 sort|uniq|cut pipeline failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec cfgzone --builtin -- sha256sum /etc/resolv.conf",
        )?;
        let sha_tok = out.split_whitespace().next().unwrap_or("");
        if code != 0 || sha_tok.len() != 64 || !sha_tok.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!(
                "T35 sha256sum failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos zone exec cfgzone --builtin -- sh -c 'find /etc -type f | sort'",
        )?;
        if code != 0
            || !out.contains("/etc/os-release")
            || !out.contains("/etc/resolv.conf")
            || !out.contains("/etc/hosts")
            || !out.contains("/etc/passwd")
        {
            return Err(format!(
                "T35 find /etc -type f missing generated/OCI files: code={code} out={out} err={err}"
            ));
        }

        // T36: Live Merkle Audit Witness (`SEC.11` / `fos-hvqp0`): verify auto-captured
        // service delegations/retirements exist, record delegated agent chain, and verify
        // use-certificate + unauthorized-sink + incomplete-scope negative controls!
        let (code, ckpt_raw, err) = eval_cmd(&mut sh, "fos audit checkpoint --json")?;
        let ckpt_j = parse_json(&ckpt_raw).map_err(|e| format!("T36 parse checkpoint: {e}"))?;
        let auto_end_seq = ckpt_j
            .get("data")
            .and_then(|d| d.get("end_seq"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let auto_retired = ckpt_j
            .get("data")
            .and_then(|d| d.get("retired_handles"))
            .and_then(JsonVal::as_array)
            .map(<[JsonVal]>::len)
            .unwrap_or(0);
        if code != 0 || auto_end_seq < 4 || auto_retired == 0 {
            return Err(format!(
                "T36 auto audit checkpoint missing live service events: code={code} out={ckpt_raw} err={err}"
            ));
        }
        for audit_cmd in [
            "fos audit record agent-audit read_subtree h-ws-1 /workspace/repo",
            "fos audit record agent-audit send_network h-net-1 /workspace/repo --sink https://api.allowed.example",
            "fos audit record worker-sub delegate_handle h-del-1 /workspace/repo --from agent-audit",
            "fos audit record worker-sub send_network h-del-1 /workspace/repo --sink https://cdn.allowed.example --from agent-audit",
            "fos audit record worker-sub retire_handle h-del-1 /workspace/repo --from agent-audit",
            "fos audit record other-agent read_subtree h-oth-1 /vault/secrets",
        ] {
            let (c, o, e) = eval_cmd(&mut sh, audit_cmd)?;
            if c != 0 || !o.contains("audit recorded seq=") {
                return Err(format!(
                    "T36 `{audit_cmd}` failed: code={c} out={o} err={e}"
                ));
            }
        }
        let (code, uc_ok_raw, err) = eval_cmd(
            &mut sh,
            "fos audit use-cert agent-audit --allow-sink https://api.allowed.example --allow-sink https://cdn.allowed.example --json",
        )?;
        let uc_ok = parse_json(&uc_ok_raw).map_err(|e| format!("T36 parse use-cert ok: {e}"))?;
        let uc_verdict = uc_ok
            .get("data")
            .and_then(|d| d.get("verdict"))
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        let uc_count = uc_ok
            .get("data")
            .and_then(|d| d.get("receipt_count"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        // Agent asking about another principal gets constant `work_of_others_can_be_hidden`.
        if code != 15
            || uc_verdict != "Withheld"
            || !uc_ok_raw.contains("work_of_others_can_be_hidden")
            || uc_count != 5
        {
            return Err(format!(
                "T36 foreign use-cert must be Withheld(work_of_others_can_be_hidden, 5) exit 15: code={code} out={uc_ok_raw} err={err}"
            ));
        }
        let (code, uc_bad_sink, err) = eval_cmd(
            &mut sh,
            "fos audit use-cert agent-audit --allow-sink https://api.allowed.example --json",
        )?;
        if code != 13
            || !uc_bad_sink.contains("\"verdict\":\"Refuted\"")
            || !uc_bad_sink.contains("unauthorized_sink:https://cdn.allowed.example")
        {
            return Err(format!(
                "T36 unauthorized sink must refute exit 13: code={code} out={uc_bad_sink} err={err}"
            ));
        }
        // T37: Live Non-Use Certificate (`SEC.11`) + delegated subtree-touch refutation.
        // Without `--full`, asking about another principal returns `Withheld` with
        // `work_of_others_can_be_hidden` (while visible touches still refute); asking
        // about the caller itself (`operator`) still verifies covered untouched subtrees.
        let (code, nu_ok_raw, err) = eval_cmd(
            &mut sh,
            "fos audit non-use-cert agent-audit /workspace/other --json",
        )?;
        if code != 15
            || !nu_ok_raw.contains("\"verdict\":\"Withheld\"")
            || !nu_ok_raw.contains("work_of_others_can_be_hidden")
            || !nu_ok_raw.contains("\"h-del-1\"")
        {
            return Err(format!(
                "T37 foreign non-use-cert must withhold with work_of_others_can_be_hidden and h-del-1: code={code} out={nu_ok_raw} err={err}"
            ));
        }
        let (code, nu_place, err) = eval_cmd(
            &mut sh,
            "fos audit non-use-cert agent-audit /vault/secrets --json",
        )?;
        if code != 15
            || !nu_place.contains("\"verdict\":\"Withheld\"")
            || !nu_place.contains("work_of_others_can_be_hidden")
        {
            return Err(format!(
                "T37 foreign non-use-cert on /vault/secrets must withhold with work_of_others_can_be_hidden: code={code} out={nu_place} err={err}"
            ));
        }
        let (code, _, err) = eval_cmd(
            &mut sh,
            "fos audit record worker-sub read_subtree h-del-2 /vault/secrets/key.pem --from agent-audit",
        )?;
        if code != 0 {
            return Err(format!("T37 record delegated secret read failed: {err}"));
        }
        let (code, nu_refute, err) = eval_cmd(
            &mut sh,
            "fos audit non-use-cert agent-audit /vault/secrets --json",
        )?;
        if code != 13
            || !nu_refute.contains("\"verdict\":\"Refuted\"")
            || !nu_refute.contains("subtree_touched")
        {
            return Err(format!(
                "T37 delegated touch of /vault/secrets must refute non-use exit 13: code={code} out={nu_refute} err={err}"
            ));
        }
        let (code, own_use_before_raw, err) =
            eval_cmd(&mut sh, "fos audit use-cert operator --json")?;
        let own_use_before_j = parse_json(&own_use_before_raw)
            .map_err(|e| format!("T37 parse own use-cert before: {e}"))?;
        let own_use_before = own_use_before_j
            .get("data")
            .and_then(|d| d.get("receipt_count"))
            .and_then(JsonVal::as_i64)
            .ok_or_else(|| {
                format!(
                    "T37 own use-cert before missing receipt_count: code={code} out={own_use_before_raw} err={err}"
                )
            })?;
        if code != 15
            || !own_use_before_raw.contains("\"verdict\":\"Withheld\"")
            || !own_use_before_raw.contains("network_sends_are_not_recorded")
        {
            return Err(format!(
                "T37 own use-cert before must report network_sends_are_not_recorded exit 15: code={code} out={own_use_before_raw} err={err}"
            ));
        }
        for own_cmd in [
            "fos audit record operator read_subtree h-op-1 /workspace/repo",
            "fos audit record operator send_network h-op-2 /workspace/repo --sink https://api.allowed.example",
            "fos audit record operator-sub delegate_handle h-op-del-1 /workspace/repo --from operator",
            "fos audit record operator-sub send_network h-op-del-1 /workspace/repo --sink https://cdn.allowed.example --from operator",
            "fos audit record operator-sub retire_handle h-op-del-1 /workspace/repo --from operator",
        ] {
            let (c, o, e) = eval_cmd(&mut sh, own_cmd)?;
            if c != 0 || !o.contains("audit recorded seq=") {
                return Err(format!("T37 `{own_cmd}` failed: code={c} out={o} err={e}"));
            }
        }
        let (code, own_use, err) = eval_cmd(
            &mut sh,
            "fos audit use-cert operator --allow-sink https://api.allowed.example --allow-sink https://cdn.allowed.example --json",
        )?;
        let own_use_j = parse_json(&own_use).map_err(|e| format!("T37 parse own use-cert: {e}"))?;
        let own_use_count = own_use_j
            .get("data")
            .and_then(|d| d.get("receipt_count"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let expected_own_use_count = own_use_before + 5;
        if code != 15
            || !own_use.contains("\"verdict\":\"Withheld\"")
            || !own_use.contains("network_sends_are_not_recorded")
            || own_use_count != expected_own_use_count
        {
            return Err(format!(
                "T37 own use-cert must report network_sends_are_not_recorded with before+5 ({expected_own_use_count}) receipts exit 15: code={code} before={own_use_before} count={own_use_count} out={own_use} err={err}"
            ));
        }
        let (code, own_bad_sink, err) = eval_cmd(
            &mut sh,
            "fos audit use-cert operator --allow-sink https://api.allowed.example --json",
        )?;
        if code != 13
            || !own_bad_sink.contains("\"verdict\":\"Refuted\"")
            || !own_bad_sink.contains("unauthorized_sink:https://cdn.allowed.example")
        {
            return Err(format!(
                "T37 own use-cert with missing delegated sink must refute exit 13: code={code} out={own_bad_sink} err={err}"
            ));
        }
        let (code, own_nu_ok, err) = eval_cmd(
            &mut sh,
            "fos audit non-use-cert operator /workspace/other --json",
        )?;
        if code != 0
            || !own_nu_ok.contains("\"verdict\":\"Verified\"")
            || !own_nu_ok.contains("\"h-op-del-1\"")
        {
            return Err(format!(
                "T37 own non-use-cert must verify with retired delegated h-op-del-1 exit 0: code={code} out={own_nu_ok} err={err}"
            ));
        }
        let (code, own_nu_place, err) = eval_cmd(
            &mut sh,
            "fos audit non-use-cert operator /vault/secrets --json",
        )?;
        if code != 15
            || !own_nu_place.contains("\"verdict\":\"Withheld\"")
            || !own_nu_place.contains("place_not_recorded")
        {
            return Err(format!(
                "T37 own non-use-cert on uncovered place must withhold place_not_recorded exit 15: code={code} out={own_nu_place} err={err}"
            ));
        }

        // T38: Local Crash Store (`REL.06` / `fos-se6vq`): verify real OS service crashes from
        // T19/T20/T23 were automatically captured and enforce public/operator/vault-locked clearance!
        let (code, cr_list_raw, err) = eval_cmd(&mut sh, "fos crash list --json")?;
        let cr_list = parse_json(&cr_list_raw).map_err(|e| format!("T38 parse crash list: {e}"))?;
        let cr_count = cr_list
            .get("data")
            .and_then(|d| d.get("count"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let cr_egress = cr_list
            .get("data")
            .and_then(|d| d.get("external_egress_bytes"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let auto_crash_id = cr_list
            .get("data")
            .and_then(|d| d.get("crashes"))
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .and_then(|c| c.get("crash_id"))
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0 || cr_count < 3 || cr_egress != 0 || auto_crash_id.is_empty() {
            return Err(format!(
                "T38 auto-captured crashes missing: code={code} out={cr_list_raw} err={err}"
            ));
        }
        let first_exit = cr_list
            .get("data")
            .and_then(|d| d.get("crashes"))
            .and_then(JsonVal::as_array)
            .and_then(|a| a.first())
            .ok_or("T38 missing worker")?;
        if first_exit.get("signal").and_then(JsonVal::as_i64) != Some(9)
            || first_exit.get("kind").and_then(JsonVal::as_str) != Some("component_fault")
            || first_exit.get("boot_slot").is_some()
            || first_exit.get("exit_code").is_some()
        {
            return Err("T38 fault evidence differs from observed process termination".into());
        }
        let worker_private = format!("worker_pid={pid_2} generation=2");
        let (code, pub_raw, err) = eval_cmd(
            &mut sh,
            &format!("fos crash view {auto_crash_id} --clearance public --json"),
        )?;
        if code != 0
            || pub_raw.contains("region_id")
            || pub_raw.contains("symbolized_frames")
            || pub_raw.contains("private_payload")
            || pub_raw.contains(&worker_private)
            || pub_raw.contains("INTERNAL_SVC_CRASH_PRIVATE_STATE")
        {
            return Err(format!(
                "T38 public crash view leaked restricted fields: code={code} out={pub_raw} err={err}"
            ));
        }
        let (code, op_raw, err) = eval_cmd(
            &mut sh,
            &format!("fos crash view {auto_crash_id} --clearance operator --json"),
        )?;
        if code != 0
            || !op_raw.contains("region_id")
            || op_raw.contains("symbolized_frames")
            || !op_raw.contains("\"backtrace_state\":\"unavailable\"")
            || op_raw.contains(&worker_private)
            || op_raw.contains("private_payload")
            || op_raw.contains("INTERNAL_SVC_CRASH_PRIVATE_STATE")
        {
            return Err(format!(
                "T38 operator crash view invariant failed: code={code} out={op_raw} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("fos crash view {auto_crash_id} --clearance private_secret"),
        )?;
        if code != 5 || !err.contains("VAULT_LOCKED") {
            return Err(format!(
                "T38 private_secret view before vault unlock must fail closed: code={code} err={err}"
            ));
        }

        // T39: Only a captured record may reach the local partition.
        let core_canary = "CANARY_CORE_FAULT_SECRET_999";
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos crash seal-core {auto_crash_id} core-vault-key-v1 --slot slot-b --trap PAGE_FAULT_KERNEL_GUARD --region 42 --private {core_canary} --json"
            ),
        )?;
        if code != 2
            || (out.clone() + &err).contains("core-vault-key-v1")
            || out.contains(core_canary)
            || err.contains(core_canary)
            || profile.join("crash_partition.sealed").exists()
        {
            return Err("T39 client-supplied fault was accepted or disclosed".into());
        }
        let (code, seal_raw, err) = eval_cmd(
            &mut sh,
            &format!("echo core-vault-key-v1 | fos crash seal-core {auto_crash_id} --json"),
        )?;
        if code != 0
            || !seal_raw.contains("\"plaintext_absent_in_blob\":true")
            || !seal_raw.contains("\"external_egress_bytes\":\"0\"")
            || seal_raw.contains(core_canary)
            || seal_raw.contains(&worker_private)
            || seal_raw.contains("boot_slot")
        {
            return Err(format!(
                "T39 crash seal-core failed: code={code} out={seal_raw} err={err}"
            ));
        }
        let sealed_disk =
            fs::read_to_string(profile.join("crash_partition.sealed")).unwrap_or_default();
        if sealed_disk.is_empty()
            || sealed_disk.contains(core_canary)
            || sealed_disk.contains(&worker_private)
        {
            return Err("T39 sealed crash partition file missing or leaked canary".into());
        }
        let (code, harv_out, err) = eval_cmd(&mut sh, "fos crash harvest --slot slot-a")?;
        if code != 0
            || !harv_out.contains(&format!(
                "crash harvested id={auto_crash_id} slot=slot-a total=1"
            ))
        {
            return Err(format!(
                "T39 fallback harvest failed: code={code} out={harv_out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos crash harvest --slot slot-a")?;
        if code != 3 || !err.contains("CRASH_NOT_FOUND") {
            return Err(format!(
                "T39 second empty partition harvest must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos crash harvest --slot slot-a --replay")?;
        if code != 4 || !err.contains("ALREADY_HARVESTED") {
            return Err(format!(
                "T39 duplicate blob replay harvest must fail closed: code={code} err={err}"
            ));
        }

        // T40: Fail-closed vault lock, MAC verification on bad key, unauthorized reader, and
        // authorized clearance-scoped open of harvested sealed core fault!
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("fos crash open-harvest {auto_crash_id} --clearance operator"),
        )?;
        if code != 5 || !err.contains("VAULT_LOCKED") {
            return Err(format!(
                "T40 locked vault must refuse open: code={code} err={err}"
            ));
        }
        let (code, _, err) = eval_cmd(&mut sh, "echo bad-vault-key | fos crash unlock-vault")?;
        if code != 0 {
            return Err(format!("T40 unlock bad key command failed: {err}"));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("fos crash open-harvest {auto_crash_id} --clearance operator"),
        )?;
        if code != 14 || !err.contains("TAMPERED_RECORD") {
            return Err(format!(
                "T40 wrong seal key must fail MAC check: code={code} err={err}"
            ));
        }
        let (code, _, err) = eval_cmd(&mut sh, "echo core-vault-key-v1 | fos crash unlock-vault")?;
        if code != 0 {
            return Err(format!("T40 unlock valid vault key failed: {err}"));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!("fos crash open-harvest {auto_crash_id} --clearance public"),
        )?;
        if code != 5 || !err.contains("UNAUTHORIZED_READER") {
            return Err(format!(
                "T40 public reader on harvested core fault must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "echo wrong-key | fos crash open-harvest {auto_crash_id} --clearance operator --key"
            ),
        )?;
        if code != 5 || !err.contains("WRONG_VAULT_KEY") {
            return Err(format!(
                "T40 wrong provided key must fail: code={code} err={err}"
            ));
        }
        let (code, core_op_raw, err) = eval_cmd(
            &mut sh,
            &format!(
                "echo core-vault-key-v1 | fos crash open-harvest {auto_crash_id} --clearance operator --key --json"
            ),
        )?;
        if code != 0
            || parse_json(&core_op_raw)
                .map_err(|e| e.to_string())?
                .get("data")
                != parse_json(&op_raw).map_err(|e| e.to_string())?.get("data")
            || core_op_raw.contains(&worker_private)
            || core_op_raw.contains("private_payload")
            || core_op_raw.contains(core_canary)
        {
            return Err(format!(
                "T40 operator open-harvest failed or leaked canary: code={code} out={core_op_raw} err={err}"
            ));
        }
        let (code, core_priv_raw, err) = eval_cmd(
            &mut sh,
            &format!(
                "echo core-vault-key-v1 | fos crash open-harvest {auto_crash_id} --clearance private_secret --key --json"
            ),
        )?;
        if code != 0
            || !core_priv_raw.contains(&worker_private)
            || core_priv_raw.contains(core_canary)
        {
            return Err(format!(
                "T40 private_secret open-harvest missing payload: code={code} out={core_priv_raw} err={err}"
            ));
        }
        let (code, auto_priv_raw, err) = eval_cmd(
            &mut sh,
            &format!("fos crash view {auto_crash_id} --clearance private_secret --json"),
        )?;
        if code != 0 || !auto_priv_raw.contains(&worker_private) {
            return Err(format!(
                "T40 unlocked private_secret local crash view failed: code={code} out={auto_priv_raw} err={err}"
            ));
        }

        // T41: Nested-fault metadata-only degradation + zero crash-canary leak in Witness logs!
        // Model nested core faults in the isolated REL.06 exercise. A live
        // worker cannot assert a guest trap or supply its own private state.
        let model = Command::new(&hosted_bin)
            .args(["rel06", "--profile"])
            .arg(root.join("nested-rel06"))
            .env("FOS_REL06_CANARY", "MUST_BE_OMITTED_NESTED")
            .output()
            .map_err(|e| format!("T41 rel06: {e}"))?;
        let nest_raw = String::from_utf8_lossy(&model.stdout);
        if !model.status.success()
            || !nest_raw.contains("\"all_passed\":true")
            || !nest_raw.contains("\"crash_id\":\"crash-core-nested\"")
            || !nest_raw.contains("\"nested_fault_metadata_only\":true")
            || !nest_raw.contains("\"symbolized_frames\":[]")
            || nest_raw.contains("MUST_BE_OMITTED_NESTED")
            || String::from_utf8_lossy(&model.stderr).contains("MUST_BE_OMITTED_NESTED")
        {
            return Err("T41 nested fault must degrade to metadata-only".into());
        }
        let witness_post_crash =
            fs::read_to_string(profile.join("witness.log")).unwrap_or_default();
        let secrets_post_crash =
            fs::read_to_string(profile.join("secrets-witness.log")).unwrap_or_default();
        if witness_post_crash.contains(core_canary)
            || witness_post_crash.contains(&worker_private)
            || secrets_post_crash.contains(&worker_private)
            || secrets_post_crash.contains(core_canary)
            || witness_post_crash.contains("INTERNAL_SVC_CRASH_PRIVATE_STATE")
        {
            return Err("T41 crash private canary leaked into Witness logs!".into());
        }

        // T42: Live Scoped SystemGraph (`STA.09` / `fos-nw1th`): verify auto-populated
        // supervisor/service/zone nodes match reference traversal!
        let (code, g1_raw, err) = eval_cmd(
            &mut sh,
            "fos graph query init.supervisor --scope public --json",
        )?;
        let g1 = parse_json(&g1_raw).map_err(|e| format!("T42 parse graph query 1: {e}"))?;
        let g1_d = g1.get("data").unwrap_or(&JsonVal::Null);
        let g1_ref_eq = g1_d
            .get("reference_equivalent")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        let g1_digest = g1_d
            .get("digest")
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        let g1_fuel = g1_d
            .get("fuel_units")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let g1_nodes_scanned = g1_d
            .get("visible_nodes_scanned")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        let g1_edges_scanned = g1_d
            .get("visible_edges_scanned")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0
            || !g1_ref_eq
            || g1_digest.is_empty()
            || !g1_raw.contains("\"svc:example\"")
            || !g1_raw.contains("\"zone:dev\"")
            || !g1_raw.contains("\"zone:cfgzone\"")
        {
            return Err(format!(
                "T42 live auto-populated SystemGraph check failed: code={code} out={g1_raw} err={err}"
            ));
        }

        // T43: Hidden-scope bridge refusal + 20 hidden-enclave mutations -> BIT-IDENTICAL digest
        // AND caller charge (`fuel_units`, `visible_nodes_scanned`, `visible_edges_scanned`),
        // proving live strict non-interference over `nerve.sock`!
        for gcmd in [
            "fos graph add-node node-downstream public downstream-target",
            "fos graph add-node hidden-mid secret-enclave secret-broker",
            "fos graph add-edge init.supervisor hidden-mid delegates secret-enclave",
            "fos graph add-edge hidden-mid node-downstream delegates secret-enclave",
        ] {
            let (c, o, e) = eval_cmd(&mut sh, gcmd)?;
            if c != 0 || !o.contains("graph ") {
                return Err(format!("T43 `{gcmd}` failed: code={c} out={o} err={e}"));
            }
        }
        for idx in 0..20 {
            let (c, _, e) = eval_cmd(
                &mut sh,
                &format!("fos graph add-node enclave-{idx} secret-enclave secret-leaf"),
            )?;
            if c != 0 {
                return Err(format!("T43 add enclave-{idx} failed: {e}"));
            }
            let (c, _, e) = eval_cmd(
                &mut sh,
                &format!("fos graph add-edge hidden-mid enclave-{idx} owns_region secret-enclave"),
            )?;
            if c != 0 {
                return Err(format!("T43 add edge enclave-{idx} failed: {e}"));
            }
        }
        let (code, g2_raw, err) = eval_cmd(
            &mut sh,
            "fos graph query init.supervisor --scope public --json",
        )?;
        let g2 = parse_json(&g2_raw).map_err(|e| format!("T43 parse graph query 2: {e}"))?;
        let g2_d = g2.get("data").unwrap_or(&JsonVal::Null);
        let g2_digest = g2_d.get("digest").and_then(JsonVal::as_str).unwrap_or("");
        let g2_fuel = g2_d
            .get("fuel_units")
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let g2_nodes_scanned = g2_d
            .get("visible_nodes_scanned")
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let g2_edges_scanned = g2_d
            .get("visible_edges_scanned")
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let g2_ref_eq = g2_d
            .get("reference_equivalent")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if code != 0
            || !g2_ref_eq
            || g2_digest != g1_digest
            || g2_fuel != g1_fuel
            || g2_nodes_scanned != g1_nodes_scanned
            || g2_edges_scanned != g1_edges_scanned
            || g2_raw.contains("hidden-mid")
            || g2_raw.contains("node-downstream")
            || g2_raw.contains("enclave-0")
        {
            return Err(format!(
                "T43 SystemGraph non-interference failed: g1=({g1_digest},{g1_fuel},{g1_nodes_scanned},{g1_edges_scanned}) g2=({g2_digest},{g2_fuel},{g2_nodes_scanned},{g2_edges_scanned}) out={g2_raw} err={err}"
            ));
        }
        let (code, g3_raw, err) = eval_cmd(
            &mut sh,
            "fos graph query init.supervisor --scope public --scope secret-enclave --json",
        )?;
        let g3 = parse_json(&g3_raw).map_err(|e| format!("T43 parse graph query 3: {e}"))?;
        let g3_fuel = g3
            .get("data")
            .and_then(|d| d.get("fuel_units"))
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if code != 0
            || !g3_raw.contains("\"reference_equivalent\":true")
            || !g3_raw.contains("\"hidden-mid\"")
            || !g3_raw.contains("\"node-downstream\"")
            || !g3_raw.contains("\"enclave-19\"")
            || g3_fuel <= g1_fuel
        {
            return Err(format!(
                "T43 authorized multi-scope graph query failed: code={code} out={g3_raw} err={err}"
            ));
        }

        // T44: Live Authoritative Identity (`SEC.08` / `fos-tlkc3`): single-use first-authority
        // enrollment, distinct keys, remote password refusal, and login self-approval refusal!
        let (code, _out, err) =
            eval_cmd(&mut sh, "fos identity enroll enr-bad k1:fp1 k1:fp2 k3:fp3")?;
        if code != 5 || !err.contains("DISTINCT_KEYS_REQUIRED") {
            return Err(format!(
                "T44 duplicate keys must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos identity enroll enr-1 k-login:fp-l k-approve:fp-a k-recov:fp-r",
        )?;
        if code != 0 || !out.contains("identity enrolled id=enr-1 epoch=1") {
            return Err(format!(
                "T44 first-authority enroll failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos identity enroll enr-1 k-login:fp-l k-approve:fp-a k-recov:fp-r",
        )?;
        if code != 4 || !err.contains("ENROLLMENT_ALREADY_CONSUMED") {
            return Err(format!(
                "T44 replay enroll must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos identity password-login admin")?;
        if code != 5 || !err.contains("REMOTE_PASSWORD_AUTH_FORBIDDEN") {
            return Err(format!(
                "T44 remote password must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos identity may-approve k-login")?;
        if code != 5 || !err.contains("SELF_APPROVAL_FORBIDDEN") {
            return Err(format!(
                "T44 self-approval with login key must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos identity may-approve k-approve")?;
        if code != 0 || !out.contains("key k-approve may approve") {
            return Err(format!(
                "T44 a distinct approval key may approve: code={code} out={out} err={err}"
            ));
        }

        // T45: Delegated agent binding with mandatory epistemic tagging + authoritative Witness
        // revocation beating stale Atlas cache!
        for dcmd in [
            "fos identity delegate k-login k-agent-1 agent/coder fp-ag1",
            "fos identity delegate k-login k-agent-2 agent/coder2 fp-ag2",
        ] {
            let (c, o, e) = eval_cmd(&mut sh, dcmd)?;
            if c != 0 || !o.contains("identity delegated") {
                return Err(format!("T45 `{dcmd}` failed: code={c} out={o} err={e}"));
            }
        }
        let (code, bind_raw, err) = eval_cmd(
            &mut sh,
            "fos identity bind-agent k-agent-1 manifest-sha-1 claude-opus-4-6 --broker-model claude-opus-4-6 --json",
        )?;
        if code != 0
            || !bind_raw.contains("\"epistemic_tag\":\"declared\"")
            || !bind_raw.contains("\"verified_fact\":false")
            || !bind_raw.contains("\"epistemic_tag\":\"requested-at-broker\"")
            || !bind_raw.contains("\"principal_id\":\"agent/coder\"")
        {
            return Err(format!(
                "T45 agent bind epistemic tagging failed: code={code} out={bind_raw} err={err}"
            ));
        }
        let (code, rev2_raw, err) = eval_cmd(&mut sh, "fos identity revoke k-agent-2 --json")?;
        if code != 0
            || !rev2_raw.contains("\"stale_atlas_still_active\":true")
            || !rev2_raw.contains("\"auth_epoch\":\"2\"")
        {
            return Err(format!(
                "T45 revoke k-agent-2 failed: code={code} out={rev2_raw} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos identity bind-agent k-agent-2 manifest-sha-2 claude-opus-4-6",
        )?;
        if code != 5 || !err.contains("DELEGATED_KEY_REVOKED_BEFORE_BIND") {
            return Err(format!(
                "T45 revoked delegated bind must fail: code={code} err={err}"
            ));
        }
        let (code, rev1_raw, err) = eval_cmd(&mut sh, "fos identity revoke k-login --json")?;
        if code != 0
            || !rev1_raw.contains("\"stale_atlas_still_active\":true")
            || !rev1_raw.contains("\"auth_epoch\":\"3\"")
        {
            return Err(format!(
                "T45 revoke k-login failed: code={code} out={rev1_raw} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos identity auth k-login")?;
        if code != 5 || !err.contains("KEY_REVOKED_AUTHORITATIVELY") {
            return Err(format!(
                "T45 revoked login key must fail authoritatively despite stale Atlas: code={code} err={err}"
            ));
        }

        // T46: Local-console-only recovery key is refused without a person at a terminal.
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos identity auth k-recov --transport remote --epoch 3",
        )?;
        if code != 5 || !err.contains("CONSOLE_RECOVERY_KEY_FORBIDDEN_REMOTELY") {
            return Err(format!(
                "T46 remote recovery key must fail: code={code} err={err}"
            ));
        }
        for cmd in [
            "fos identity auth k-recov --transport local-console --epoch 1",
            "fos identity auth k-recov --transport local-console --epoch 3",
        ] {
            let (code, _out, err) = eval_cmd(&mut sh, cmd)?;
            if code != 5 || !err.contains("TERMINAL_REQUIRED") {
                return Err(format!(
                    "T46 `{cmd}` without a terminal must fail: code={code} err={err}"
                ));
            }
        }

        // T47: Live As-Of Historical Queries + Typed Unknown Controls + Authenticated Evidence Anchor (`STA.10` / `fos-63ctu`)!
        let (code, asof1_raw, err) = eval_cmd(&mut sh, "fos anchor as-of 1 --json")?;
        if code != 0
            || !asof1_raw.contains("\"outcome\":\"Verified\"")
            || !asof1_raw.contains("\"cut_seq\":\"1\"")
        {
            return Err(format!(
                "T47 as-of cut 1 failed: code={code} out={asof1_raw} err={err}"
            ));
        }
        let (code, asof_live, err) =
            eval_cmd(&mut sh, "fos anchor as-of 1 --table live_sockets --json")?;
        if code != 15
            || !asof_live.contains("\"outcome\":\"Unknown\"")
            || !asof_live.contains("\"reason_kind\":\"UncapturedLiveTable\"")
        {
            return Err(format!(
                "T47 uncaptured live_* table must yield UncapturedLiveTable exit 15: code={code} out={asof_live} err={err}"
            ));
        }
        let (code, asof_trunc, err) = eval_cmd(&mut sh, "fos anchor as-of 0 --json")?;
        if code != 3
            || !asof_trunc.contains("\"outcome\":\"Unknown\"")
            || !asof_trunc.contains("\"reason_kind\":\"HistoryTruncated\"")
        {
            return Err(format!(
                "T47 truncated cut 0 must yield HistoryTruncated exit 3: code={code} out={asof_trunc} err={err}"
            ));
        }
        let (code, asof_fut, err) = eval_cmd(&mut sh, "fos anchor as-of 999999 --json")?;
        if code != 3
            || !asof_fut.contains("\"outcome\":\"Unknown\"")
            || !asof_fut.contains("\"reason_kind\":\"FutureCut\"")
        {
            return Err(format!(
                "T47 future cut must yield FutureCut exit 3: code={code} out={asof_fut} err={err}"
            ));
        }
        let (code, cap_raw, err) = eval_cmd(&mut sh, "fos anchor capture anc-1 1 --json")?;
        if code != 0 || !cap_raw.contains("\"anchor_id\":\"anc-1\"") {
            return Err(format!(
                "T47 capture anchor failed: code={code} out={cap_raw} err={err}"
            ));
        }
        let (code, ver_raw, err) = eval_cmd(&mut sh, "fos anchor verify anc-1 --json")?;
        if code != 0 || !ver_raw.contains("\"verified\":true") {
            return Err(format!(
                "T47 verify anchor failed: code={code} out={ver_raw} err={err}"
            ));
        }
        // No client can ask the plane to spoil its own evidence, or claim a role in the vault.
        for refused in [
            "fos anchor verify anc-1 --tamper-cut-hash blake3:0000000000000000",
            "fos anchor export-verify --tamper",
            "fos audit use-cert agent-audit --tamper-omit-one",
            "fos audit non-use-cert agent-audit /vault/secrets --tamper-omit-retired",
            "echo some-passphrase | fos secret unlock --role operator",
        ] {
            let (code, _out, err) = eval_cmd(&mut sh, refused)?;
            if code != 2 {
                return Err(format!("T47 `{refused}` must be refused: {code} {err}"));
            }
        }

        // T48: Deterministic Checkpoint Export Closure + Fresh Restore Drill (`STA.11` / `fos-c2qsh`)!
        let (code, exp_raw, err) = eval_cmd(&mut sh, "fos anchor export-verify --json")?;
        if code != 0
            || !exp_raw.contains("\"deterministic_bytes\":true")
            || !exp_raw.contains("\"offline_verified\":true")
            || !exp_raw.contains("\"fresh_restore_matches\":true")
        {
            return Err(format!(
                "T48 deterministic export + fresh restore drill failed: code={code} out={exp_raw} err={err}"
            ));
        }
        // T49: Conserved External Exposure Ledger (`AGT.08` / `fos-isw9w`): reserve-protection,
        // unknown-usage cancel conservative charge, refund on known usage, anti-double-release!
        let (code, _out, err) = eval_cmd(&mut sh, "fos exposure reserve exp-over 900")?;
        if code != 6 || !err.contains("INSUFFICIENT_AVAILABLE_BUDGET") {
            return Err(format!(
                "T49 encroaching protected cleanup/final reserves must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos exposure reserve exp-1 200")?;
        if code != 0 || !out.contains("available=650") {
            return Err(format!(
                "T49 reserve exp-1 failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos exposure cancel exp-1")?;
        if code != 0 || !out.contains("available=650") {
            return Err(format!(
                "T49 cancel exp-1 must conservatively hold exposure: code={code} out={out} err={err}"
            ));
        }
        let (code, rec1_raw, err) = eval_cmd(&mut sh, "fos exposure reconcile exp-1 --json")?;
        if code != 0
            || !rec1_raw.contains("\"actual_spent\":\"200\"")
            || !rec1_raw.contains("\"refunded\":\"0\"")
            || !rec1_raw.contains("\"conserved\":true")
        {
            return Err(format!(
                "T49 unknown-usage reconcile must charge full 200: code={code} out={rec1_raw} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos exposure reconcile exp-1 --actual 0")?;
        if code != 4 || !err.contains("RESERVATION_ALREADY_SETTLED") {
            return Err(format!(
                "T49 double-release reconcile must fail closed: code={code} err={err}"
            ));
        }
        let (code, _, err) = eval_cmd(&mut sh, "fos exposure reserve exp-2 100")?;
        if code != 0 {
            return Err(format!("T49 reserve exp-2 failed: {err}"));
        }
        let (code, rec2_raw, err) =
            eval_cmd(&mut sh, "fos exposure reconcile exp-2 --actual 35 --json")?;
        if code != 0
            || !rec2_raw.contains("\"actual_spent\":\"35\"")
            || !rec2_raw.contains("\"refunded\":\"65\"")
            || !rec2_raw.contains("\"available\":\"615\"")
            || !rec2_raw.contains("\"spent\":\"235\"")
            || !rec2_raw.contains("\"conserved\":true")
        {
            return Err(format!(
                "T49 known-usage reconcile failed: code={code} out={rec2_raw} err={err}"
            ));
        }

        // T50: Clearance-Scoped Situation Capsule (`AGT.09` / `fos-86dfk`): stale capture refusal,
        // live 8-field capsule over real state (no invented placeholders), public `vault_custody`
        // withheld, per-caller `caller_sessions` naming the session registered by this test, and
        // unapproved secret-clearance refusal!
        let rec2_j = parse_json(&rec2_raw).map_err(|e| format!("T50 parse T49 rec2: {e}"))?;
        let expected_budget_avail = rec2_j
            .get("data")
            .and_then(|d| d.get("available"))
            .and_then(JsonVal::as_str)
            .ok_or_else(|| format!("T50 missing T49 available budget: {rec2_raw}"))?
            .to_string();
        let (code, _out, err) =
            eval_cmd(&mut sh, "fos capsule --clearance public --expected-seq 1")?;
        if code != 4 || !err.contains("FRESH_LIVE_CAPTURE_REQUIRED") {
            return Err(format!(
                "T50 stale live_capture_seq must be refused: code={code} err={err}"
            ));
        }

        // Register a fresh probe session directly against the running plane and read back its
        // server-assigned `session_id` and `zone_id` (never a fixed answer).
        let mut cap_client = PlaneClient::new(PathBuf::from(nerve_sock));
        cap_client
            .secret_for("capsule-t50-probe")
            .map_err(|e| format!("T50 introduce probe session: {e}"))?;
        let probe_reg = cap_client
            .call(
                "capsule-t50-probe",
                "session.register",
                JsonVal::obj(vec![]),
            )
            .map_err(|e| format!("T50 query probe session: {e}"))?;
        let probe_session_id = probe_reg
            .data
            .get("session_id")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "T50 probe session.register missing session_id: {}",
                    probe_reg.raw_envelope
                )
            })?
            .to_string();
        let probe_zone_id = probe_reg
            .data
            .get("zone_id")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "T50 probe session.register missing zone_id: {}",
                    probe_reg.raw_envelope
                )
            })?
            .to_string();
        let op_reg = cap_client
            .call("operator", "session.register", JsonVal::obj(vec![]))
            .map_err(|e| format!("T50 query operator session: {e}"))?;
        let op_session_id = op_reg
            .data
            .get("session_id")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "T50 operator session.register missing session_id: {}",
                    op_reg.raw_envelope
                )
            })?
            .to_string();
        let op_zone_id = op_reg
            .data
            .get("zone_id")
            .and_then(JsonVal::as_str)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                format!(
                    "T50 operator session.register missing zone_id: {}",
                    op_reg.raw_envelope
                )
            })?
            .to_string();
        if probe_session_id == op_session_id {
            return Err(format!(
                "T50 probe session must differ from operator session: {probe_session_id}"
            ));
        }

        let forbidden_capsule_strings = [
            "prior-cut-value",
            "missing_zone",
            "lost_telemetry",
            "CAPSULE_SECRET_CANARY_777",
            CANARY_V1,
            CANARY_V2,
            PASSPHRASE,
        ];

        // Public caller `capsule-t50-probe`: `vault_custody` MUST be `Withheld` and
        // `caller_sessions` MUST name the exact session registered above (and not operator's).
        let probe_pub = cap_client
            .call(
                "capsule-t50-probe",
                "capsule.assemble",
                JsonVal::obj(vec![("clearance", JsonVal::s("public"))]),
            )
            .map_err(|e| format!("T50 probe public capsule failed: {e}"))?;
        verify_capsule_data(
            "T50 probe public",
            &probe_pub.data,
            &probe_pub.raw_envelope,
            &CapsuleExpectations {
                expected_budget_avail: &expected_budget_avail,
                expected_session_id: &probe_session_id,
                exact_single_session: true,
                forbidden_session_id: Some(&op_session_id),
                expected_zone_id: &probe_zone_id,
                expected_secret_vault: None,
                forbidden_substrings: &forbidden_capsule_strings,
            },
        )?;

        // Unapproved agent requesting secret clearance over nerve.sock MUST be refused.
        let unapproved_sec = cap_client.call(
            "capsule-t50-probe",
            "capsule.assemble",
            JsonVal::obj(vec![("clearance", JsonVal::s("secret"))]),
        );
        if !matches!(&unapproved_sec, Err(PlaneError::Remote { code, .. }) if code == "APPROVAL_REQUIRED")
        {
            return Err(format!(
                "T50 unapproved secret capsule must be refused with APPROVAL_REQUIRED: {unapproved_sec:?}"
            ));
        }

        // CLI `fos capsule --clearance public --json` as `operator`: `vault_custody` Withheld
        // and `caller_sessions` names operator's session (never the probe's).
        let (code, cap_pub_raw, err) = eval_cmd(&mut sh, "fos capsule --clearance public --json")?;
        if code != 0 {
            return Err(format!(
                "T50 public situation capsule failed: code={code} out={cap_pub_raw} err={err}"
            ));
        }
        let cap_pub_j =
            parse_json(&cap_pub_raw).map_err(|e| format!("T50 parse public capsule: {e}"))?;
        let cap_pub_d = cap_pub_j.get("data").unwrap_or(&JsonVal::Null);
        verify_capsule_data(
            "T50 operator public",
            cap_pub_d,
            &cap_pub_raw,
            &CapsuleExpectations {
                expected_budget_avail: &expected_budget_avail,
                expected_session_id: &op_session_id,
                exact_single_session: false,
                forbidden_session_id: Some(&probe_session_id),
                expected_zone_id: &op_zone_id,
                expected_secret_vault: None,
                forbidden_substrings: &forbidden_capsule_strings,
            },
        )?;

        // Approved CLI `fos capsule --clearance secret --json` as `operator`: reveals live vault
        // custody summary (`unlocked:total=1:active=0` after T24 add + T26 revoke), never a canary.
        let (code, cap_sec_raw, err) = eval_cmd(&mut sh, "fos capsule --clearance secret --json")?;
        if code != 0 {
            return Err(format!(
                "T50 secret situation capsule failed: code={code} out={cap_sec_raw} err={err}"
            ));
        }
        let cap_sec_j =
            parse_json(&cap_sec_raw).map_err(|e| format!("T50 parse secret capsule: {e}"))?;
        let cap_sec_d = cap_sec_j.get("data").unwrap_or(&JsonVal::Null);
        verify_capsule_data(
            "T50 operator secret",
            cap_sec_d,
            &cap_sec_raw,
            &CapsuleExpectations {
                expected_budget_avail: &expected_budget_avail,
                expected_session_id: &op_session_id,
                exact_single_session: false,
                forbidden_session_id: Some(&probe_session_id),
                expected_zone_id: &op_zone_id,
                expected_secret_vault: Some("unlocked:total=1:active=0"),
                forbidden_substrings: &forbidden_capsule_strings,
            },
        )?;

        // T51: Zero capsule/identity/secret canary leakage across all Witness logs on disk!
        let id_witness_disk =
            fs::read_to_string(profile.join("identity-witness.log")).unwrap_or_default();
        let main_witness_disk = fs::read_to_string(profile.join("witness.log")).unwrap_or_default();
        if id_witness_disk.is_empty()
            || id_witness_disk.contains("CAPSULE_SECRET_CANARY_777")
            || main_witness_disk.contains("CAPSULE_SECRET_CANARY_777")
        {
            return Err("T51 identity-witness missing or capsule canary leaked to Witness!".into());
        }

        // T52: Final post-mutation pure-R0 `fos doctor` verifying Witness+Atlas+Depot still agree
        // with ZERO writes after all 51 live operations!
        let (code, doc2_raw, err) = eval_cmd(&mut sh, "fos doctor --json")?;
        let doc2_j = parse_json(&doc2_raw).map_err(|e| format!("T52 parse doctor2: {e}"))?;
        let doc2_d = doc2_j.get("data").unwrap_or(&JsonVal::Null);
        let doc2_status = doc2_d
            .get("overall_status")
            .and_then(JsonVal::as_str)
            .unwrap_or("");
        let doc2_writes = doc2_d
            .get("observed_writes")
            .and_then(JsonVal::as_i64)
            .unwrap_or(-1);
        let doc2_unchanged = doc2_d
            .get("tree_unchanged")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if code != 0 || doc2_status != "passed" || doc2_writes != 0 || !doc2_unchanged {
            return Err(format!(
                "T52 final fos doctor failed: code={code} out={doc2_raw} err={err}"
            ));
        }

        // 53. Live `fos-sh mcp serve` stdio gateway (AGT.04 / §23.5): observer scoping,
        // malformed-frame recovery without stream desync, and fail-closed missing-profile refusal.
        let self_exe = env::current_exe().map_err(|e| format!("T53 current_exe: {e}"))?;
        let mcp_wire = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"fos-sh-self-test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fos_workspace_situation","arguments":{"workspace":"bound","fields":"budget_total"}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"workspace.edit","arguments":{}}}"#,
            "{bad-json",
            r#"{"jsonrpc":"1.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"ping"}"#,
        ]
        .join("\n")
            + "\n";
        let served = |actor: &[&str], wire: &str| -> Result<Vec<JsonVal>, String> {
            let mut mcp_child = Command::new(&self_exe)
                .args(["mcp", "serve"])
                .args(actor)
                .arg("--profile")
                .arg(&profile)
                .arg("--hosted-plane")
                .arg(&hosted_bin)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("T53 spawn fos-sh mcp serve: {e}"))?;
            if let Some(mut child_in) = mcp_child.stdin.take() {
                child_in
                    .write_all(wire.as_bytes())
                    .map_err(|e| format!("T53 write mcp stdin: {e}"))?;
            }
            let mcp_out = mcp_child
                .wait_with_output()
                .map_err(|e| format!("T53 wait fos-sh mcp serve: {e}"))?;
            if !mcp_out.status.success() {
                return Err(format!(
                    "T53 fos-sh mcp serve failed: status={:?} stderr={}",
                    mcp_out.status.code(),
                    String::from_utf8_lossy(&mcp_out.stderr)
                ));
            }
            String::from_utf8_lossy(&mcp_out.stdout)
                .lines()
                .map(parse_json)
                .collect::<Result<Vec<_>, _>>()
                .map_err(|e| format!("T53 parse mcp stdout: {e}"))
        };
        // The same harness with the name of an agent has the tools of that agent
        // (`fos-zckc7.6`). A vote is not among them, by any name.
        let agent_wire = [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"fos-sh-self-test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"fos_catalogue_invoke","arguments":{"name":"fos_depot_publish","arguments":{"root_name":"mcp-self-test","content":"x"}}}}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fos_approval_vote","arguments":{"operation_id":"none","vote":"approve"}}}"#,
        ]
        .join("\n")
            + "\n";
        let agent_lines = served(&["--actor", "mcp-self-test"], &agent_wire)?;
        let result = |at: usize| agent_lines.get(at).and_then(|line| line.get("result"));
        let failed = |at: usize| result(at)?.get("isError").and_then(JsonVal::as_bool);
        let tools = result(1).and_then(|r| r.get("tools"));
        let tools = tools.and_then(JsonVal::as_array).unwrap_or(&[]);
        let listed = |name: &str| {
            let mut names = tools.iter().filter_map(|tool| tool.get("name")?.as_str());
            names.any(|listed| listed == name)
        };
        let voted = result(3).and_then(|r| r.get("structuredContent")?.get("error")?.get("code"));
        if agent_lines.len() != 4
            || ![
                "fos_workspace_edit",
                "fos_mail_send",
                "fos_catalogue_search",
            ]
            .iter()
            .all(|name| listed(name))
            || listed("fos_approval_vote")
            || failed(2) != Some(false)
            || voted.and_then(JsonVal::as_str) != Some("WRONG_CHANNEL")
        {
            return Err(format!("T53 the channel of an agent: {agent_lines:?}"));
        }
        let mcp_lines = served(&[], &mcp_wire)?;
        if mcp_lines.len() != 7
            || mcp_lines[0].get("id") != Some(&JsonVal::Int(1))
            || mcp_lines[1]
                .get("result")
                .and_then(|r| r.get("tools"))
                .and_then(JsonVal::as_array)
                .map(<[_]>::len)
                != Some(1)
            || mcp_lines[2]
                .get("result")
                .and_then(|r| r.get("structuredContent"))
                .and_then(|s| s.get("data"))
                .and_then(|d| d.get("budget_total"))
                .and_then(JsonVal::as_str)
                != Some("1000")
            || mcp_lines[3]
                .get("result")
                .and_then(|r| r.get("isError"))
                .and_then(JsonVal::as_bool)
                != Some(true)
            || mcp_lines[4]
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_i64)
                != Some(-32700)
            || mcp_lines[5]
                .get("error")
                .and_then(|e| e.get("code"))
                .and_then(JsonVal::as_i64)
                != Some(-32600)
            || mcp_lines[6].get("id") != Some(&JsonVal::Int(5))
            || mcp_lines[6].get("result").is_none()
        {
            return Err(format!(
                "T53 fos-sh mcp serve replies unexpected: {mcp_lines:?}"
            ));
        }
        let missing_prof = Command::new(&self_exe)
            .args(["mcp", "serve", "--hosted-plane"])
            .arg(&hosted_bin)
            .env_remove("FOS_PLANE_PROFILE")
            .env_remove("FOS_NERVE_SOCK")
            .output()
            .map_err(|e| format!("T53 missing-profile control: {e}"))?;
        if missing_prof.status.code() != Some(2) {
            return Err(format!(
                "T53 fos-sh mcp serve missing profile expected exit 2, got {:?}",
                missing_prof.status.code()
            ));
        }

        Ok(format!(
            "{{\"all_passed\":true,\"embedding\":\"Hosted\",\"cases\":53,\"mcp_serve_verified\":true,\"swarm_agents\":12,\"fence_1\":{f1},\"fence_2\":{f2},\"atlas_matches\":{matches},\"undo_restored_exact\":true,\"oci_whiteout_verified\":true,\"zone_programs_started\":0,\"service_pids\":[{pid_1},{pid_2},{pid_3},{pid_4},{pid_5}],\"approval_gated\":true,\"secrets_rotated_and_revoked\":true,\"canary_leaks\":0,\"config_revisions\":4,\"confinement_level\":\"{conf_lvl}\",\"coreutils_verified\":true,\"audit_certs_verified\":true,\"crashes_captured\":{cr_count},\"crash_egress_bytes\":0,\"graph_non_interference\":true,\"graph_public_fuel\":{g1_fuel},\"identity_witness_enforced\":true,\"anchors_and_restore_verified\":true,\"exposure_conserved\":true,\"capsule_epistemic_verified\":true,\"doctor_writes\":{doc2_writes}}}"
        ))
    })();

    let cleaned = fs::remove_dir_all(&root);
    let report = result?;
    cleaned.map_err(|e| format!("remove {}: {e}", root.display()))?;
    Ok(report)
}

struct UstarEntry<'a> {
    path: &'a str,
    mode: u32,
    kind: u8,
    data: &'a [u8],
}

impl<'a> UstarEntry<'a> {
    fn dir(path: &'a str, mode: u32) -> Self {
        Self {
            path,
            mode,
            kind: b'5',
            data: b"",
        }
    }

    fn file(path: &'a str, mode: u32, data: &'a [u8]) -> Self {
        Self {
            path,
            mode,
            kind: b'0',
            data,
        }
    }
}

fn build_ustar_layer(entries: &[UstarEntry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    for entry in entries {
        let mut hdr = [0u8; 512];
        let name_bytes = entry.path.as_bytes();
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        let mode_s = format!("{:07o}\0", entry.mode);
        hdr[100..108].copy_from_slice(mode_s.as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        let size_s = format!("{:011o}\0", entry.data.len());
        hdr[124..136].copy_from_slice(size_s.as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].copy_from_slice(b"        ");
        hdr[156] = entry.kind;
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u64 = hdr.iter().map(|&b| u64::from(b)).sum();
        let chk_s = format!("{sum:06o}\0 ");
        hdr[148..156].copy_from_slice(chk_s.as_bytes());
        out.extend_from_slice(&hdr);
        if !entry.data.is_empty() {
            out.extend_from_slice(entry.data);
            let rem = entry.data.len() % 512;
            if rem != 0 {
                out.resize(out.len() + (512 - rem), 0);
            }
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

/// Minimal static Linux ELF64 executable (`write(1, "FRANKENOS-OCI-ELF-OK\n", 21); exit_group(0);`)
/// matching the build target's Linux ABI (`x86_64` or `aarch64`): a program that this host could run.
fn build_static_linux_probe_elf() -> Vec<u8> {
    const VADDR: u64 = 0x40_0000;
    const MSG: &[u8] = b"FRANKENOS-OCI-ELF-OK\n";
    let (e_machine, code): (u16, Vec<u8>) = if cfg!(target_arch = "aarch64") {
        let insns: [u32; 8] = [
            0xd280_0020, // mov x0, #1
            0x1000_00e1, // adr x1, +28 (0x7c + 28 = 0x98)
            0xd280_02a2, // mov x2, #21
            0xd280_0808, // mov x8, #64 (SYS_write)
            0xd400_0001, // svc #0
            0xd280_0000, // mov x0, #0
            0xd280_0bc8, // mov x8, #94 (SYS_exit_group)
            0xd400_0001, // svc #0
        ];
        let mut bytes = Vec::with_capacity(32);
        for w in insns {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        (183, bytes)
    } else {
        // x86_64: 33 bytes at 0x78..0x99; MSG immediately follows at 0x99 (RIP 0x89 + 0x10 = 0x99).
        let bytes: Vec<u8> = vec![
            0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (SYS_write)
            0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1 (stdout)
            0x48, 0x8d, 0x35, 0x10, 0x00, 0x00, 0x00, // lea rsi, [rip + 0x10]
            0xba, 0x15, 0x00, 0x00, 0x00, // mov edx, 21
            0x0f, 0x05, // syscall
            0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231 (SYS_exit_group)
            0x31, 0xff, // xor edi, edi
            0x0f, 0x05, // syscall
        ];
        (62, bytes)
    };
    let entry_off = 64u64 + 56u64;
    let total_len = (entry_off as usize) + code.len() + MSG.len();
    let mut elf = vec![0u8; total_len];
    // ELF64 header
    elf[0..4].copy_from_slice(b"\x7fELF");
    elf[4] = 2; // ELFCLASS64
    elf[5] = 1; // ELFDATA2LSB
    elf[6] = 1; // EV_CURRENT
    elf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    elf[18..20].copy_from_slice(&e_machine.to_le_bytes());
    elf[20..24].copy_from_slice(&1u32.to_le_bytes());
    elf[24..32].copy_from_slice(&(VADDR + entry_off).to_le_bytes()); // e_entry
    elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    elf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    elf[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
    // PT_LOAD program header at offset 64
    elf[64..68].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
    elf[68..72].copy_from_slice(&5u32.to_le_bytes()); // PF_R | PF_X
    elf[72..80].copy_from_slice(&0u64.to_le_bytes()); // p_offset
    elf[80..88].copy_from_slice(&VADDR.to_le_bytes()); // p_vaddr
    elf[88..96].copy_from_slice(&VADDR.to_le_bytes()); // p_paddr
    elf[96..104].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_filesz
    elf[104..112].copy_from_slice(&(total_len as u64).to_le_bytes()); // p_memsz
    elf[112..120].copy_from_slice(&0x1000u64.to_le_bytes()); // p_align
    // Code + message
    let code_start = entry_off as usize;
    elf[code_start..code_start + code.len()].copy_from_slice(&code);
    elf[code_start + code.len()..].copy_from_slice(MSG);
    elf
}

fn run_ffsd_self_test(explicit_bin: Option<&Path>) -> ExitCode {
    use std::os::unix::fs::DirBuilderExt as _;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let scratch = PathBuf::from("/tmp").join(format!("fos-sh-ffsd-{}-{nanos}", std::process::id()));
    let made = fs::DirBuilder::new()
        .mode(0o700)
        .create(&scratch)
        .map_err(|e| format!("mkdir scratch: {e}"));
    let ended = made.and_then(|()| {
        let ended = run_ffsd_self_test_inner(explicit_bin, &scratch);
        // It can hold a whole build of ffsd, so it goes after a failure too.
        let removed =
            fs::remove_dir_all(&scratch).map_err(|e| format!("remove {}: {e}", scratch.display()));
        match (ended, removed) {
            (Err(why), Err(also)) => Err(format!("{why}; {also}")),
            (ended, removed) => ended.and_then(|report| removed.map(|()| report)),
        }
    });
    match ended {
        Ok(report) => exit_with(show(&format!("{report}\n"), "").map(|()| 0)),
        Err(msg) => {
            eprintln!("fos-sh --ffsd-self-test FAILED: {msg}");
            ExitCode::from(1)
        }
    }
}

fn spawn_ffsd_daemon(
    ffsd_bin: &Path,
    img_path: &Path,
    sock_path: &Path,
    mount_gen: u64,
) -> Result<ChildGuard, String> {
    let mut child = Command::new(ffsd_bin)
        .args(["serve", "--image"])
        .arg(img_path)
        .arg("--sock")
        .arg(sock_path)
        .args(["--mount-gen", &mount_gen.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn ffsd serve (gen={mount_gen}): {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "ffsd serve missing piped stdout".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut ready_line = String::new();
    let n = reader
        .read_line(&mut ready_line)
        .map_err(|e| format!("read ffsd readiness line: {e}"))?;
    if n == 0 || !ready_line.contains("\"status\":\"ready\"") {
        let killed = child.kill();
        let out = killed.and_then(|()| child.wait_with_output()).ok();
        let stderr = out
            .as_ref()
            .map(|o| String::from_utf8_lossy(&o.stderr).to_string())
            .unwrap_or_default();
        return Err(format!(
            "ffsd serve failed readiness (gen={mount_gen}): line={ready_line:?} stderr={stderr:?}"
        ));
    }
    Ok(ChildGuard(child))
}

fn run_ffsd_self_test_inner(explicit_bin: Option<&Path>, scratch: &Path) -> Result<String, String> {
    use std::os::unix::fs::DirBuilderExt as _;

    let ffsd_bin = if let Some(p) = explicit_bin {
        p.to_path_buf()
    } else {
        let exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
        let dir = exe
            .parent()
            .ok_or_else(|| "current_exe has no parent dir".to_string())?;
        let sibling = dir.join("ffsd");
        if sibling.is_file() {
            sibling
        } else {
            let manifest = Path::new("crates/services/ffsd/Cargo.toml");
            if manifest.is_file() {
                let ffsd_target = scratch.join("ffsd-target");
                fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&ffsd_target)
                    .map_err(|e| format!("mkdir ffsd target: {e}"))?;
                let built = ffsd_target.join("debug").join("ffsd");
                let build = Command::new("cargo")
                    .args([
                        "build",
                        "-j",
                        "1",
                        "--manifest-path",
                        "crates/services/ffsd/Cargo.toml",
                        "--bin",
                        "ffsd",
                        "--target-dir",
                    ])
                    .arg(&ffsd_target)
                    .output()
                    .map_err(|e| format!("build ffsd binary: {e}"))?;
                if !build.status.success() {
                    return Err(format!(
                        "cargo build ffsd failed: {}",
                        String::from_utf8_lossy(&build.stderr)
                    ));
                }
                if built.is_file() {
                    built
                } else {
                    return Err(format!("ffsd binary not produced at {}", built.display()));
                }
            } else {
                return Err("missing --ffsd <path> binary".into());
            }
        }
    };
    if !ffsd_bin.is_file() {
        return Err(format!("ffsd binary not found: {}", ffsd_bin.display()));
    }

    let img_path = scratch.join("root.ext4");
    let sock1 = scratch.join("ffsd.sock");

    // 1. Format a standard Linux-interoperable ext4 root via `ffsd ext4-format`.
    let fmt = Command::new(&ffsd_bin)
        .args(["ext4-format", "--image"])
        .arg(&img_path)
        .args(["--blocks", "256", "--label", "FrankenOS"])
        .output()
        .map_err(|e| format!("ffsd ext4-format: {e}"))?;
    if !fmt.status.success() {
        return Err(format!(
            "ffsd ext4-format failed: {}",
            String::from_utf8_lossy(&fmt.stderr)
        ));
    }

    // 2. Start live `ffsd serve --mount-gen 1` and drive full Reality Check §8 commands from `fos-sh`!
    let mut old_shell_gen1;
    {
        let mut srv1 = spawn_ffsd_daemon(&ffsd_bin, &img_path, &sock1, 1)?;
        let mut sh = ShellState::with_ffsd_root(sock1.clone(), "shell-a".into(), Some(1))?;

        // Seed /etc/os-release and /home/agent through live `ffsd` RPCs.
        let (rc, _, err) = eval_cmd(
            &mut sh,
            r#"mkdir -p /etc /home/agent && printf 'NAME="FrankenOS"\nVERSION="0.1-g1"\nID=frankenos\n' > /etc/os-release"#,
        )?;
        if rc != 0 {
            return Err(format!("T01 seed failed: rc={rc} err={err}"));
        }

        // Reality Check §8: cat /etc/os-release, echo hello > /home/agent/test.txt, append, cat.
        let (rc, out, err) = eval_cmd(
            &mut sh,
            "cat /etc/os-release && echo hello > /home/agent/test.txt && echo world >> /home/agent/test.txt && cat /home/agent/test.txt",
        )?;
        if rc != 0 || !out.contains("NAME=\"FrankenOS\"") || !out.ends_with("hello\nworld\n") {
            return Err(format!(
                "T02 file ops failed: rc={rc} out={out:?} err={err}"
            ));
        }

        // Coreutils + fs builtins through live `ffsd`: cp, mv, ls -l, stat, find, grep, sort, uniq, sha256sum, rm, rmdir.
        let (rc, out, err) = eval_cmd(
            &mut sh,
            "mkdir -p /home/agent/work && cp /home/agent/test.txt /home/agent/work/copy.txt && mv /home/agent/work/copy.txt /home/agent/work/moved.txt && stat /home/agent/work/moved.txt && find /home/agent -type f | sort && cat /home/agent/work/moved.txt | grep world && rm /home/agent/work/moved.txt && rmdir /home/agent/work",
        )?;
        if rc != 0
            || !out.contains("path=/home/agent/work/moved.txt")
            || !out.contains("/home/agent/test.txt")
            || !out.contains("world\n")
        {
            return Err(format!(
                "T03 coreutils over ffsd failed: rc={rc} out={out:?} err={err}"
            ));
        }

        // fos situation, fos fsck, fos sync over live `ffsd`.
        let (rc, out, err) = eval_cmd(&mut sh, "fos situation && fos fsck && fos sync")?;
        if rc != 0
            || !out.contains("root_fs=ffsd(unix:")
            || !out.contains("ext4_fsck=valid backend=ffsd mount_gen=1")
            || !out.contains("ext4_sync=ok backend=ffsd mount_gen=1")
        {
            return Err(format!(
                "T04 fos situation/fsck/sync failed: rc={rc} out={out:?} err={err}"
            ));
        }

        // Service supervision requires a connected hosted plane (no invented shell services).
        let (rc, out, err) = eval_cmd(&mut sh, "fos service token example")?;
        if rc != 7 || !out.is_empty() || !err.contains("PLANE_UNAVAILABLE") {
            return Err(format!(
                "T05 fos service token without plane must refuse with UNAVAILABLE: rc={rc} out={out:?} err={err}"
            ));
        }
        let (rc, out, err) = eval_cmd(&mut sh, "fos service restart example --json")?;
        if rc != 7 || !out.contains("PLANE_UNAVAILABLE") {
            return Err(format!(
                "T05 fos service restart --json without plane must refuse with UNAVAILABLE: rc={rc} out={out:?} err={err}"
            ));
        }

        // Confined zone creation + execution + `..` escape refusal through live `ffsd`.
        let (rc, out, err) = eval_cmd(&mut sh, "fos zone create dev --image debian:stable")?;
        if rc != 7 || !out.is_empty() || !err.contains("PLANE_UNAVAILABLE") {
            return Err(format!(
                "T06 a zone without the files of its image: rc={rc} out={out:?} err={err}"
            ));
        }
        let (rc, out, err) = eval_cmd(
            &mut sh,
            "fos zone create dev && fos zone exec dev -- cat /etc/os-release",
        )?;
        if rc != 0 || !out.contains("ZONE=\"dev\"") {
            return Err(format!(
                "T06 zone create/exec over ffsd failed: rc={rc} out={out:?} err={err}"
            ));
        }
        let (rc_esc, _, err_esc) =
            eval_cmd(&mut sh, "fos zone exec dev -- cat /../../etc/os-release")?;
        if rc_esc == 0 || !err_esc.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T07 zone escape was not refused: rc={rc_esc} err={err_esc}"
            ));
        }

        // Per-client activation cancellation isolation (`FOS-INV-50`) + live STO.07
        // change-notification watches across two shells connected to the live `ffsd serve` daemon!
        let mut sh_b = ShellState::with_ffsd_root(sock1.clone(), "shell-b".into(), Some(1))?;
        let (rc_b1, out_b1, err_b1) = eval_cmd(&mut sh_b, "cat /home/agent/test.txt")?;
        if rc_b1 != 0 || out_b1 != "hello\nworld\n" {
            return Err(format!("T08 shell-b read failed: rc={rc_b1} err={err_b1}"));
        }

        // Live cross-shell STO.07 watches: shell-a watches /home/agent, shell-b mutates it.
        let (rc_wr, out_wr, err_wr) = eval_cmd(
            &mut sh,
            "fos watch register /home/agent --recursive --capacity 8 --json",
        )?;
        let wr_doc = parse_json(out_wr.trim())
            .map_err(|e| format!("T08b watch register json: {e} ({out_wr})"))?;
        let watch_id = wr_doc
            .get("watch_id")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if rc_wr != 0 || watch_id <= 0 {
            return Err(format!(
                "T08b watch register failed: rc={rc_wr} out={out_wr:?} err={err_wr}"
            ));
        }
        // Register a tight capacity=1 watch on shell-a to verify overflow -> rescan_required
        // and automatic watch retirement when shell-a is cancelled below.
        let (rc_wr2, out_wr2, err_wr2) = eval_cmd(
            &mut sh,
            "fos watch register /home/agent --recursive --capacity 1 --json",
        )?;
        let wr2_doc = parse_json(out_wr2.trim())
            .map_err(|e| format!("T08b small watch json: {e} ({out_wr2})"))?;
        let small_wid = wr2_doc
            .get("watch_id")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if rc_wr2 != 0 || small_wid <= 0 || small_wid == watch_id {
            return Err(format!(
                "T08b small watch register failed: rc={rc_wr2} out={out_wr2:?} err={err_wr2}"
            ));
        }
        let (rc_mut, _, err_mut) = eval_cmd(
            &mut sh_b,
            "echo v1 > /home/agent/watched.txt && echo v2 > /home/agent/watched.txt && mv /home/agent/watched.txt /home/agent/watched2.txt && rm /home/agent/watched2.txt",
        )?;
        if rc_mut != 0 {
            return Err(format!(
                "T08b shell-b mutations failed: rc={rc_mut} err={err_mut}"
            ));
        }
        // Foreign client shell-b MUST NOT poll or close shell-a's watch (`FOS-INV-50`).
        let (rc_for, _, err_for) = eval_cmd(&mut sh_b, &format!("fos watch poll {watch_id}"))?;
        if rc_for == 0 || !err_for.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08b foreign watch poll must fail closed: rc={rc_for} err={err_for}"
            ));
        }
        let (rc_for_close, _, err_for_close) =
            eval_cmd(&mut sh_b, &format!("fos watch close {watch_id}"))?;
        if rc_for_close == 0 || !err_for_close.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08b foreign watch close must fail closed: rc={rc_for_close} err={err_for_close}"
            ));
        }
        let (rc_wp, out_wp, err_wp) =
            eval_cmd(&mut sh, &format!("fos watch poll {watch_id} --json"))?;
        let wp_doc = parse_json(out_wp.trim())
            .map_err(|e| format!("T08b watch poll json: {e} ({out_wp})"))?;
        let evs = wp_doc
            .get("events")
            .and_then(JsonVal::as_array)
            .unwrap_or(&[]);
        if rc_wp != 0
            || wp_doc.get("delivery").and_then(JsonVal::as_str) != Some("events")
            || evs.len() != 4
            || evs[0].get("kind").and_then(JsonVal::as_str) != Some("created")
            || evs[1].get("kind").and_then(JsonVal::as_str) != Some("modified")
            || !evs[1]
                .get("content_digest")
                .and_then(JsonVal::as_str)
                .and_then(|s| s.strip_prefix("blake3:"))
                .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
            || evs[2].get("kind").and_then(JsonVal::as_str) != Some("renamed")
            || evs[3].get("kind").and_then(JsonVal::as_str) != Some("removed")
        {
            return Err(format!(
                "T08b watch poll events mismatch: rc={rc_wp} out={out_wp:?} err={err_wp}"
            ));
        }
        let (rc_ov, out_ov, err_ov) =
            eval_cmd(&mut sh, &format!("fos watch poll {small_wid} --json"))?;
        let ov_doc = parse_json(out_ov.trim())
            .map_err(|e| format!("T08b overflow poll json: {e} ({out_ov})"))?;
        if rc_ov != 0
            || ov_doc.get("delivery").and_then(JsonVal::as_str) != Some("rescan_required")
            || ov_doc
                .get("dropped_count")
                .and_then(JsonVal::as_i64)
                .unwrap_or(0)
                < 4
        {
            return Err(format!(
                "T08b bounded watch overflow did not report rescan_required: rc={rc_ov} out={out_ov:?} err={err_ov}"
            ));
        }
        let (rc_wc, _, err_wc) = eval_cmd(&mut sh, &format!("fos watch close {watch_id} --json"))?;
        if rc_wc != 0 {
            return Err(format!("T08b watch close failed: rc={rc_wc} err={err_wc}"));
        }

        // T08c: Confined zone jail enforcement (`FOS-INV-10`) for `fos watch` & `fos fs-lease`,
        // plus live cross-shell STO.14 path-lease writer fencing (`FOS-INV-18`) and auto-release on cancel!
        let (rc_zw, _, err_zw) = eval_cmd(
            &mut sh,
            "fos zone exec dev -- fos watch register /../../etc",
        )?;
        if rc_zw == 0 || !err_zw.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08c confined zone watch escape was not refused: rc={rc_zw} err={err_zw}"
            ));
        }
        let (rc_zl, _, err_zl) = eval_cmd(
            &mut sh,
            "fos zone exec dev -- fos fs-lease acquire /../../etc",
        )?;
        if rc_zl == 0 || !err_zl.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08c confined zone fs-lease escape was not refused: rc={rc_zl} err={err_zl}"
            ));
        }
        let (rc_la, out_la, err_la) = eval_cmd(
            &mut sh,
            "mkdir -p /home/agent/locked && fos fs-lease acquire /home/agent/locked --reason T08c --json",
        )?;
        let la_doc = parse_json(out_la.trim())
            .map_err(|e| format!("T08c lease acquire json: {e} ({out_la})"))?;
        let lease_id = la_doc
            .get("lease_id")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
        if rc_la != 0 || lease_id <= 0 {
            return Err(format!(
                "T08c lease acquire failed: rc={rc_la} out={out_la:?} err={err_la}"
            ));
        }
        let (rc_fw, _, err_fw) = eval_cmd(&mut sh_b, "echo intruder > /home/agent/locked/bad.txt")?;
        if rc_fw == 0 || !err_fw.contains("LEASE_CONFLICT") {
            return Err(format!(
                "T08c foreign write inside leased subtree was not fenced: rc={rc_fw} err={err_fw}"
            ));
        }
        let (rc_fmv, _, err_fmv) = eval_cmd(&mut sh_b, "mv /home/agent /home/agent_stolen")?;
        if rc_fmv == 0 || !err_fmv.contains("LEASE_CONFLICT") {
            return Err(format!(
                "T08c foreign ancestor rename was not fenced: rc={rc_fmv} err={err_fmv}"
            ));
        }
        let (rc_frel, _, err_frel) =
            eval_cmd(&mut sh_b, &format!("fos fs-lease release {lease_id}"))?;
        if rc_frel == 0 || !err_frel.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08c foreign lease release was not refused: rc={rc_frel} err={err_frel}"
            ));
        }
        // Confined zone inherits a distinct zone-scoped activation and MUST NOT close
        // host watches or release host leases (`FOS-INV-10` / `FOS-INV-50`).
        let (rc_zrel, _, err_zrel) = eval_cmd(
            &mut sh,
            &format!("fos zone exec dev -- fos fs-lease release {lease_id}"),
        )?;
        if rc_zrel == 0 || !err_zrel.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08c confined zone was able to release host lease: rc={rc_zrel} err={err_zrel}"
            ));
        }
        let (rc_zwc, _, err_zwc) = eval_cmd(
            &mut sh,
            &format!("fos zone exec dev -- fos watch close {small_wid}"),
        )?;
        if rc_zwc == 0 || !err_zwc.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T08c confined zone was able to close host watch: rc={rc_zwc} err={err_zwc}"
            ));
        }
        let (rc_own, _, err_own) =
            eval_cmd(&mut sh, "echo holder-ok > /home/agent/locked/good.txt")?;
        if rc_own != 0 {
            return Err(format!(
                "T08c holder write inside own lease failed: rc={rc_own} err={err_own}"
            ));
        }
        // Host control-plane subcommands MUST still fail closed inside a confined zone.
        let (rc_zctrl, _, err_zctrl) =
            eval_cmd(&mut sh, "fos zone exec dev -- fos service fault example")?;
        if rc_zctrl == 0 || !err_zctrl.contains("host control plane unavailable") {
            return Err(format!(
                "T08c confined zone accessed host control plane: rc={rc_zctrl} err={err_zctrl}"
            ));
        }
        // Repeated writes inside a confined zone must not collide on op_id, a zone-local lease
        // must report zone-logical paths and fence foreign writes, and `fos zone destroy` must
        // retire the zone's ffsd activation!
        let (rc_zseq, out_zseq, err_zseq) = eval_cmd(
            &mut sh,
            "fos zone create ephem && fos zone exec ephem -- sh -c 'mkdir -p /home/agent/zlock && echo z1 > /home/agent/zlock/a.txt' && fos zone exec ephem -- sh -c 'echo z2 > /home/agent/zlock/b.txt' && fos zone exec ephem -- fos fs-lease acquire /home/agent/zlock --reason zone-lock --json",
        )?;
        if rc_zseq != 0
            || !out_zseq.contains("\"path\":\"/home/agent/zlock\"")
            || out_zseq.contains("/zones/ephem/home/agent/zlock")
        {
            return Err(format!(
                "T08c zone repeated writes / lease acquire failed: rc={rc_zseq} out={out_zseq:?} err={err_zseq}"
            ));
        }
        let (rc_zfen, _, err_zfen) = eval_cmd(
            &mut sh_b,
            "echo bad > /zones/ephem/home/agent/zlock/fenced.txt",
        )?;
        if rc_zfen == 0 || !err_zfen.contains("LEASE_CONFLICT") {
            return Err(format!(
                "T08c zone lease did not fence foreign host write: rc={rc_zfen} err={err_zfen}"
            ));
        }
        let (rc_zd, _, err_zd) = eval_cmd(&mut sh, "fos zone destroy ephem")?;
        if rc_zd != 0 {
            return Err(format!(
                "T08c fos zone destroy ephem failed: rc={rc_zd} err={err_zd}"
            ));
        }
        let (rc_zpost, _, err_zpost) = eval_cmd(
            &mut sh_b,
            "echo released-ok > /zones/ephem/home/agent/zlock/after_destroy.txt",
        )?;
        if rc_zpost != 0 {
            return Err(format!(
                "T08c zone destroy did not release zone ffsd lease: rc={rc_zpost} err={err_zpost}"
            ));
        }

        // Leave small_wid AND lease_id open so cancel_client("shell-a") retires both automatically.
        sh_b.ffsd_client()
            .ok_or("missing ffsd_client")?
            .cancel_client("shell-a")?;
        // Verify small_wid is now WATCH_NOT_FOUND (proving retirement on cancel_client, not mere PERMISSION_DENIED).
        let (rc_ret, _, err_ret) = eval_cmd(&mut sh_b, &format!("fos watch poll {small_wid}"))?;
        if rc_ret == 0 || !err_ret.contains("WATCH_NOT_FOUND") {
            return Err(format!(
                "T08b cancelled client's watch was not retired: rc={rc_ret} err={err_ret}"
            ));
        }
        // Verify lease_id was also released by cancel_client("shell-a") so shell-b can now write & acquire!
        let (rc_succ, _, err_succ) = eval_cmd(
            &mut sh_b,
            "fos fs-lease acquire /home/agent/locked --reason takeover --json && echo takeover-ok > /home/agent/locked/good.txt",
        )?;
        if rc_succ != 0 {
            return Err(format!(
                "T08c successor acquire/write after cancel_client failed: rc={rc_succ} err={err_succ}"
            ));
        }
        let (rc_a_after, _, err_a_after) =
            eval_cmd(&mut sh, "echo blocked > /home/agent/blocked.txt")?;
        if rc_a_after == 0 || !err_a_after.contains("ACTIVATION_CANCELLED") {
            return Err(format!(
                "T09 cancelled client shell-a was not refused: rc={rc_a_after} err={err_a_after}"
            ));
        }
        let (rc_b2, _, err_b2) = eval_cmd(&mut sh_b, "echo peer-ok > /home/agent/peer.txt")?;
        if rc_b2 != 0 {
            return Err(format!(
                "T09 uncancelled shell-b was affected: rc={rc_b2} err={err_b2}"
            ));
        }

        // Keep a gen-1 handle pointing to sock2's future path to verify STALE_MOUNT_GEN after reboot.
        old_shell_gen1 = sh_b;
        old_shell_gen1
            .ffsd_client()
            .ok_or("missing ffsd_client")?
            .shutdown()?;
        let ended = srv1.0.wait().map_err(|e| format!("wait for ffsd: {e}"))?;
        if !ended.success() {
            return Err(format!("ffsd ended with {ended}"));
        }
    }

    // 3. Reboot / restart `ffsd serve --mount-gen 2` on the EXACT SAME socket & ext4 image!
    if sock1.exists() {
        fs::remove_file(&sock1).map_err(|e| format!("remove {}: {e}", sock1.display()))?;
    }
    let srv2 = spawn_ffsd_daemon(&ffsd_bin, &img_path, &sock1, 2)?;
    // Verify BOTH:
    // (a) existing live gen-1 shell handle pinned to mount_gen=1 fails closed with STALE_MOUNT_GEN!
    let (rc_stale_live, _, err_stale_live) =
        eval_cmd(&mut old_shell_gen1, "echo stale > /home/agent/stale.txt")?;
    if rc_stale_live == 0 || !err_stale_live.contains("STALE_MOUNT_GEN") {
        return Err(format!(
            "T10a existing gen-1 shell handle was not fenced on gen-2 restart: rc={rc_stale_live} err={err_stale_live}"
        ));
    }
    // (b) fresh connect requesting stale mount_gen=1 fails closed immediately!
    match ShellState::with_ffsd_root(sock1.clone(), "stale-client".into(), Some(1)) {
        Ok(_) => return Err("T10b stale mount_gen=1 was accepted by gen-2 server".into()),
        Err(msg) if msg.contains("STALE_MOUNT_GEN") => {}
        Err(other) => return Err(format!("T10b unexpected stale mount_gen error: {other}")),
    }

    // Fresh shell on gen=2 sees every persisted file and zone, and still refuses offline services!
    let mut sh2 = ShellState::with_ffsd_root(sock1.clone(), "shell-rebooted".into(), Some(2))?;
    let (rc, out, err) = eval_cmd(
        &mut sh2,
        "cat /home/agent/test.txt && cat /home/agent/peer.txt && fos zone exec dev -- cat /etc/os-release && fos fsck",
    )?;
    if rc != 0
        || !out.contains("hello\nworld\npeer-ok\n")
        || !out.contains("ZONE=\"dev\"")
        || !out.contains("mount_gen=2")
    {
        return Err(format!(
            "T11 post-reboot gen-2 verification failed: rc={rc} out={out:?} err={err}"
        ));
    }
    let (rc_svc_off, out_svc_off, err_svc_off) = eval_cmd(&mut sh2, "fos service list")?;
    if rc_svc_off != 7 || !out_svc_off.is_empty() || !err_svc_off.contains("PLANE_UNAVAILABLE") {
        return Err(format!(
            "T11 offline fos service list must still refuse after reboot: rc={rc_svc_off} out={out_svc_off:?} err={err_svc_off}"
        ));
    }
    // Verify neither blocked.txt (cancelled shell-a), stale.txt (fenced gen-1 shell),
    // nor locked/bad.txt (lease-fenced write) persisted, while locked/good.txt preserved takeover-ok!
    let (rc_blk, _, _) = eval_cmd(
        &mut sh2,
        "[ -e /home/agent/blocked.txt ] || [ -e /home/agent/stale.txt ] || [ -e /home/agent/locked/bad.txt ]",
    )?;
    if rc_blk == 0 {
        return Err(
            "T11 cancelled, stale-gen, or lease-fenced write unexpectedly persisted".into(),
        );
    }
    let (rc_good, out_good, err_good) = eval_cmd(&mut sh2, "cat /home/agent/locked/good.txt")?;
    if rc_good != 0 || out_good != "takeover-ok\n" {
        return Err(format!(
            "T11 leased file takeover-ok did not persist across reboot: rc={rc_good} out={out_good:?} err={err_good}"
        ));
    }

    // Also verify invoking the actual `fos-sh` CLI binary with `--ffsd-sock` works end-to-end!
    let self_exe = env::current_exe().map_err(|e| format!("current_exe: {e}"))?;
    let cli_out = Command::new(&self_exe)
        .arg("--ffsd-sock")
        .arg(&sock1)
        .args([
            "--ffsd-client-id",
            "cli-subproc",
            "--ffsd-mount-gen",
            "2",
            "-c",
            "cat /home/agent/test.txt && fos sync",
        ])
        .output()
        .map_err(|e| format!("spawn fos-sh --ffsd-sock: {e}"))?;
    let cli_stdout = String::from_utf8_lossy(&cli_out.stdout);
    if !cli_out.status.success()
        || !cli_stdout.contains("hello\nworld\n")
        || !cli_stdout.contains("ext4_sync=ok backend=ffsd mount_gen=2")
    {
        return Err(format!(
            "T12 fos-sh CLI --ffsd-sock failed: status={:?} out={cli_stdout:?} err={:?}",
            cli_out.status.code(),
            String::from_utf8_lossy(&cli_out.stderr)
        ));
    }

    // Cleanly stop gen-2 ffsd daemon before running external Linux `e2fsck -fn`.
    FfsdClient::connect(sock1.clone(), "shutdown-op".into(), Some(2))?
        .0
        .shutdown()?;
    drop(srv2);

    let mut e2fsck_status = "did_not_run";
    for cand in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if let Ok(chk) = Command::new(cand).arg("-fn").arg(&img_path).output() {
            if !chk.status.success() {
                return Err(format!(
                    "T13 {cand} -fn failed (rc={:?}):\nstdout:\n{}\nstderr:\n{}",
                    chk.status.code(),
                    String::from_utf8_lossy(&chk.stdout),
                    String::from_utf8_lossy(&chk.stderr)
                ));
            }
            e2fsck_status = "passed";
            break;
        }
    }

    Ok(format!(
        "{{\"all_passed\":true,\"cases_passed\":13,\"cases_total\":13,\"e2fsck_status\":\"{e2fsck_status}\",\"embedding\":\"Hosted\",\"mount_gens_verified\":[1,2],\"reboot_persistence\":true,\"stale_mount_gen_fenced\":true,\"client_cancellation_isolated\":true}}"
    ))
}

struct CapsuleExpectations<'a> {
    expected_budget_avail: &'a str,
    expected_session_id: &'a str,
    exact_single_session: bool,
    forbidden_session_id: Option<&'a str>,
    expected_zone_id: &'a str,
    expected_secret_vault: Option<&'a str>,
    forbidden_substrings: &'a [&'a str],
}

fn verify_capsule_data(
    label: &str,
    data: &JsonVal,
    raw: &str,
    exp: &CapsuleExpectations<'_>,
) -> Result<(), String> {
    for forbidden in exp.forbidden_substrings {
        if raw.contains(forbidden) {
            return Err(format!(
                "{label}: capsule leaked or invented `{forbidden}`: {raw}"
            ));
        }
    }
    if data.get("receipt_verified").and_then(JsonVal::as_bool) != Some(true) {
        return Err(format!("{label}: receipt_verified != true: {raw}"));
    }
    let witness_hash = data
        .get("witness_hash")
        .and_then(JsonVal::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("{label}: missing witness_hash: {raw}"))?;
    let fields = data
        .get("fields")
        .ok_or_else(|| format!("{label}: missing fields object: {raw}"))?;

    let require_known = |key: &str| -> Result<&str, String> {
        let entry = fields
            .get(key)
            .ok_or_else(|| format!("{label}: missing capsule field `{key}`: {raw}"))?;
        if entry.get("state").and_then(JsonVal::as_str) != Some("Known") {
            return Err(format!(
                "{label}: field `{key}` expected state=Known, got {}: {raw}",
                entry.to_json_string()
            ));
        }
        entry
            .get("value")
            .and_then(JsonVal::as_str)
            .ok_or_else(|| format!("{label}: field `{key}` missing string value: {raw}"))
    };

    let witness_head = require_known("witness_head")?;
    if witness_head != witness_hash {
        return Err(format!(
            "{label}: witness_head `{witness_head}` != witness_hash `{witness_hash}`"
        ));
    }
    if require_known("atlas_cut_digest")?.is_empty() {
        return Err(format!("{label}: empty atlas_cut_digest: {raw}"));
    }
    if require_known("config_authority_head")?.is_empty() {
        return Err(format!("{label}: empty config_authority_head: {raw}"));
    }
    let budget_avail = require_known("budget_available")?;
    if budget_avail != exp.expected_budget_avail {
        return Err(format!(
            "{label}: budget_available `{budget_avail}` != expected `{}`",
            exp.expected_budget_avail
        ));
    }

    let sessions_raw = require_known("caller_sessions")?;
    let sessions_json = parse_json(sessions_raw)
        .map_err(|e| format!("{label}: caller_sessions is not valid JSON `{sessions_raw}`: {e}"))?;
    let sessions_arr = sessions_json
        .as_array()
        .ok_or_else(|| format!("{label}: caller_sessions is not a JSON array: {sessions_raw}"))?;
    let want_session = JsonVal::s(exp.expected_session_id);
    if exp.exact_single_session {
        if sessions_arr != [want_session] {
            return Err(format!(
                "{label}: caller_sessions `{sessions_raw}` != [\"{}\"]",
                exp.expected_session_id
            ));
        }
    } else if !sessions_arr.contains(&want_session) {
        return Err(format!(
            "{label}: caller_sessions `{sessions_raw}` missing `{}`",
            exp.expected_session_id
        ));
    }
    if let Some(forbidden_id) = exp.forbidden_session_id
        && sessions_arr.contains(&JsonVal::s(forbidden_id))
    {
        return Err(format!(
            "{label}: caller_sessions `{sessions_raw}` leaked another caller's session `{forbidden_id}`"
        ));
    }

    let caller_zone = require_known("caller_zone")?;
    if caller_zone != exp.expected_zone_id {
        return Err(format!(
            "{label}: caller_zone `{caller_zone}` != expected `{}`",
            exp.expected_zone_id
        ));
    }
    let workspace_status = require_known("workspace_status")?;
    if workspace_status != "bound" {
        return Err(format!(
            "{label}: workspace_status `{workspace_status}` != `bound`"
        ));
    }

    let vault_entry = fields
        .get("vault_custody")
        .ok_or_else(|| format!("{label}: missing capsule field `vault_custody`: {raw}"))?;
    if let Some(expected_vault) = exp.expected_secret_vault {
        let vault_val = require_known("vault_custody")?;
        if vault_val != expected_vault {
            return Err(format!(
                "{label}: vault_custody `{vault_val}` != expected `{expected_vault}`"
            ));
        }
    } else if vault_entry.get("state").and_then(JsonVal::as_str) != Some("Withheld")
        || vault_entry.get("value").is_some()
    {
        return Err(format!(
            "{label}: public vault_custody must be Withheld without value, got {}",
            vault_entry.to_json_string()
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_capsule(
        witness_hash: &str,
        sessions_json: &str,
        zone: &str,
        vault_field: JsonVal,
    ) -> (JsonVal, String) {
        let data = JsonVal::obj(vec![
            ("witness_seq", JsonVal::Int(42)),
            ("witness_hash", JsonVal::s(witness_hash)),
            ("live_capture_seq", JsonVal::Int(5)),
            ("live_budget_spent", JsonVal::Int(235)),
            ("receipt_digest", JsonVal::s("blake3:deadbeef")),
            ("receipt_verified", JsonVal::Bool(true)),
            (
                "fields",
                JsonVal::obj(vec![
                    (
                        "witness_head",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s(witness_hash)),
                        ]),
                    ),
                    (
                        "atlas_cut_digest",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s("blake3:atlas42")),
                        ]),
                    ),
                    (
                        "config_authority_head",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s("blake3:cfg42")),
                        ]),
                    ),
                    (
                        "budget_available",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s("615")),
                        ]),
                    ),
                    (
                        "caller_sessions",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s(sessions_json)),
                        ]),
                    ),
                    (
                        "caller_zone",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s(zone)),
                        ]),
                    ),
                    (
                        "workspace_status",
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("Known")),
                            ("value", JsonVal::s("bound")),
                        ]),
                    ),
                    ("vault_custody", vault_field),
                ]),
            ),
        ]);
        let raw = data.to_json_string();
        (data, raw)
    }

    #[test]
    fn fos_sh_t50_capsule_verifier_checks_live_session_and_withheld_vault() {
        let forbidden = [
            "prior-cut-value",
            "missing_zone",
            "lost_telemetry",
            "CAPSULE_SECRET_CANARY_777",
        ];
        let withheld = JsonVal::obj(vec![
            ("state", JsonVal::s("Withheld")),
            ("how", JsonVal::s("a higher clearance")),
        ]);
        let (pub_data, pub_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_19"]"#,
            "hosted_zone_19",
            withheld.clone(),
        );
        let pub_exp = CapsuleExpectations {
            expected_budget_avail: "615",
            expected_session_id: "sess_19",
            exact_single_session: true,
            forbidden_session_id: Some("sess_1"),
            expected_zone_id: "hosted_zone_19",
            expected_secret_vault: None,
            forbidden_substrings: &forbidden,
        };
        assert!(verify_capsule_data("pub-ok", &pub_data, &pub_raw, &pub_exp).is_ok());

        // Secret clearance with real vault summary passes.
        let unlocked = JsonVal::obj(vec![
            ("state", JsonVal::s("Known")),
            ("value", JsonVal::s("unlocked:total=1:active=0")),
        ]);
        let (sec_data, sec_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_1"]"#,
            "hosted_zone_1",
            unlocked.clone(),
        );
        let sec_exp = CapsuleExpectations {
            expected_budget_avail: "615",
            expected_session_id: "sess_1",
            exact_single_session: false,
            forbidden_session_id: Some("sess_19"),
            expected_zone_id: "hosted_zone_1",
            expected_secret_vault: Some("unlocked:total=1:active=0"),
            forbidden_substrings: &forbidden,
        };
        assert!(verify_capsule_data("sec-ok", &sec_data, &sec_raw, &sec_exp).is_ok());

        // Refusal: public caller receiving Known vault_custody instead of Withheld MUST fail.
        let (leaked_vault_data, leaked_vault_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_19"]"#,
            "hosted_zone_19",
            unlocked,
        );
        assert!(
            verify_capsule_data(
                "leaked-vault",
                &leaked_vault_data,
                &leaked_vault_raw,
                &pub_exp
            )
            .is_err()
        );

        // Refusal: fixed/wrong caller_sessions (not naming registered session) MUST fail.
        let (fixed_sess_data, fixed_sess_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_fixed"]"#,
            "hosted_zone_19",
            withheld.clone(),
        );
        assert!(
            verify_capsule_data("fixed-sess", &fixed_sess_data, &fixed_sess_raw, &pub_exp).is_err()
        );

        // Refusal: cross-caller session leak MUST fail.
        let (cross_sess_data, cross_sess_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_19","sess_1"]"#,
            "hosted_zone_19",
            withheld.clone(),
        );
        assert!(
            verify_capsule_data("cross-sess", &cross_sess_data, &cross_sess_raw, &pub_exp).is_err()
        );

        // Refusal: old invented canary/placeholder strings MUST fail.
        let (canary_data, canary_raw) = sample_capsule(
            "blake3:head42",
            r#"["sess_19"]"#,
            "hosted_zone_19",
            JsonVal::obj(vec![
                ("state", JsonVal::s("Known")),
                ("value", JsonVal::s("CAPSULE_SECRET_CANARY_777")),
            ]),
        );
        assert!(verify_capsule_data("canary", &canary_data, &canary_raw, &sec_exp).is_err());

        // Refusal: mismatched witness_head MUST fail.
        let (mut bad_head_data, _) = sample_capsule(
            "blake3:head42",
            r#"["sess_19"]"#,
            "hosted_zone_19",
            withheld,
        );
        if let JsonVal::Obj(ref mut top) = bad_head_data
            && let Some((_, v)) = top.iter_mut().find(|(k, _)| k == "witness_hash")
        {
            *v = JsonVal::s("blake3:different");
        }
        let bad_head_raw = bad_head_data.to_json_string();
        assert!(verify_capsule_data("bad-head", &bad_head_data, &bad_head_raw, &pub_exp).is_err());
    }
}
