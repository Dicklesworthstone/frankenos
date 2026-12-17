//! `fos-sh` binary entrypoint (`RUN.01 G3`, `plan §26.4`):
//! supports `-c <script>`, interactive REPL (`fos-sh [--root-image <path>] [--init-root] [--prompt]`),
//! `--run01-self-test [--nerve-dir <dir>]`, and `--plane-self-test [--hosted-plane <path>]`.
#![forbid(unsafe_code)]

use fos_sh::completion::LineEditor;
use fos_sh::exec::{ShellState, sha256_hex};
use fos_sh::plane_client::{JsonVal, parse_json};
use fos_sh::run_run01_self_test;
use std::env;
use std::fs;
use std::io::{self, BufRead, BufReader, IsTerminal, Write};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitCode, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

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
    let mut plane_self_test = false;
    let mut hosted_plane_bin: Option<PathBuf> = None;
    let mut nerve_dir: Option<PathBuf> = None;
    let mut nerve_sock: Option<PathBuf> = None;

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
            "--plane-self-test" => {
                plane_self_test = true;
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
                nerve_dir = args.get(i).map(PathBuf::from);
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
                    "usage: fos-sh [--root-image <path>] [--init-root] [--nerve-sock <path>] [--prompt] [-c <script>] | fos-sh --run01-self-test [--nerve-dir <dir>] | fos-sh --plane-self-test [--hosted-plane <path>]"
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

    if plane_self_test {
        return run_plane_self_test(hosted_plane_bin.as_deref());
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
    let effective_sock = nerve_sock.or_else(|| env::var_os("FOS_NERVE_SOCK").map(PathBuf::from));
    if let Some(sock) = effective_sock {
        sh.set_nerve_socket(sock);
    }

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

struct ChildGuard(Child);

impl Drop for ChildGuard {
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

fn run_plane_self_test(explicit_bin: Option<&Path>) -> ExitCode {
    match run_plane_self_test_inner(explicit_bin) {
        Ok(report) => {
            println!("{report}");
            ExitCode::SUCCESS
        }
        Err(msg) => {
            eprintln!("fos-sh --plane-self-test FAILED: {msg}");
            ExitCode::from(1)
        }
    }
}

fn run_plane_self_test_inner(explicit_bin: Option<&Path>) -> Result<String, String> {
    let hosted_bin = if let Some(p) = explicit_bin {
        p.to_path_buf()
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

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|e| format!("clock: {e}"))?
        .as_nanos();
    let root = env::temp_dir().join(format!(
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
            .args(["--timeout-secs", "30"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| format!("spawn workspace-serve: {e}"))?;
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

        let mut sh = ShellState::new();
        sh.set_nerve_socket(PathBuf::from(nerve_sock));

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
        if code != 1 || !err.contains("LEASE_CONFLICT") {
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

        // 9. Atlas rebuild-from-empty-view query
        let (code, out, err) =
            eval_cmd(&mut sh, "fos atlas query --agent alice --reset-view --json")?;
        let atlas_json = parse_json(out.trim()).map_err(|e| format!("T9 atlas json: {e}"))?;
        let rebuilt = atlas_json
            .get("data")
            .and_then(|d| d.get("rebuilt_from_empty_view"))
            .and_then(JsonVal::as_bool);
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
        let (code, _out, err) = eval_cmd(&mut disconnected, "fos atlas query")?;
        if code != 1 || !err.contains("PLANE_UNAVAILABLE") {
            return Err(format!(
                "T11 disconnected negative failed: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos zone create confined-min && fos zone exec confined-min -- fos situation",
        )?;
        if code != 1 || !err.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T11 zone confinement negative failed: code={code} err={err}"
            ));
        }

        // 12. Negative control: hostile UnixListener returning mismatched request_id -> rejected fail-closed
        let hostile_sock = root.join("hostile.sock");
        let listener =
            UnixListener::bind(&hostile_sock).map_err(|e| format!("bind hostile.sock: {e}"))?;
        let srv = thread::spawn(move || {
            if let Ok((mut conn, _)) = listener.accept() {
                let mut req = String::new();
                if let Ok(cloned) = conn.try_clone() {
                    let _ = BufReader::new(cloned).read_line(&mut req);
                }
                let _ = conn.write_all(
                    b"{\"ok\":true,\"meta\":{\"request_id\":\"SPOOFED-ID\",\"posture\":\"COOPERATIVE_GATE\"},\"data\":{}}\n",
                );
            }
        });
        let mut hostile_sh = ShellState::new();
        hostile_sh.set_nerve_socket(hostile_sock);
        let (code, _out, err) = eval_cmd(&mut hostile_sh, "fos situation")?;
        let _ = srv.join();
        if code != 1 || !err.contains("MISMATCHED_REQUEST_ID") {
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
        if code != 1 || !err.contains("INVALID_LAYER") {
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
        if code != 1 || !err.contains("OCI_IMAGE_NOT_FOUND") {
            return Err(format!(
                "T14 missing OCI image negative failed: code={code} err={err}"
            ));
        }

        // 15. `fos zone create dev --image debian:stable` materializes verified depotd OCI layers,
        //     enforces whiteouts & confinement, and executes the REAL static Linux ELF `/bin/probe`!
        let (code, out, err) = eval_cmd(&mut sh, "fos zone create dev --image debian:stable")?;
        if code != 0
            || !out.contains("created=dev image=debian:stable")
            || !out.contains("oci_root=")
        {
            return Err(format!(
                "T15 oci zone create failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone exec dev -- cat /etc/os-release")?;
        if code != 0 || !out.contains("Debian GNU/Linux") {
            return Err(format!(
                "T15 zone os-release read failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, _err) = eval_cmd(&mut sh, "fos zone exec dev -- cat /etc/stale.conf")?;
        if code == 0 {
            return Err("T15 OCI whiteout failed: /etc/stale.conf still readable".into());
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos zone exec dev -- cat /../../etc/passwd")?;
        if code != 1 || !err.contains("PERMISSION_DENIED") {
            return Err(format!(
                "T15 zone path escape negative failed: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone exec dev -- /bin/probe")?;
        let elf_executed = if cfg!(target_os = "linux") {
            if code != 0 || out != "FRANKENOS-OCI-ELF-OK\n" {
                return Err(format!(
                    "T15 real OCI ELF execution failed: code={code} out={out:?} err={err:?}"
                ));
            }
            true
        } else {
            if code != 126 || !err.contains("UNSUPPORTED_HOST_ELF_EXEC") {
                return Err(format!(
                    "T15 non-Linux ELF refusal failed: code={code} out={out:?} err={err:?}"
                ));
            }
            false
        };
        let (code, _out, err) =
            eval_cmd(&mut sh, "fos zone exec dev -- /bin/probe /../../etc/passwd")?;
        if cfg!(target_os = "linux") && (code != 1 || !err.contains("PERMISSION_DENIED")) {
            return Err(format!(
                "T15 ELF arg path escape negative failed: code={code} err={err}"
            ));
        }

        // 16. Zone destroy revokes authority token and refuses subsequent exec
        let (code, tok_out, err) = eval_cmd(&mut sh, "fos zone token dev")?;
        let old_tok = tok_out.trim().to_string();
        if code != 0 || old_tok.is_empty() {
            return Err(format!("T16 zone token failed: code={code} err={err}"));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos zone destroy dev")?;
        if code != 0 || !out.contains("destroyed=dev") {
            return Err(format!(
                "T16 zone destroy failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, &format!("fos zone check-auth dev {old_tok}"))?;
        if code != 1 || !out.contains("REVOKED_AUTHORITY") {
            return Err(format!(
                "T16 revoked authority check failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos zone exec dev -- /bin/probe")?;
        if code != 1 || !err.contains("ZONE_CLOSED") {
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
        let (code, out, err) =
            eval_cmd(&mut sh, &format!("fos service check-auth example {tok_1}"))?;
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
            .and_then(JsonVal::as_str)
            .unwrap_or("")
            .to_string();
        if code != 0 || old_pid != pid_1 || pid_2 <= 0 || pid_2 == pid_1 || tok_2 == tok_1 {
            return Err(format!(
                "T18 service restart failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) =
            eval_cmd(&mut sh, &format!("fos service check-auth example {tok_1}"))?;
        if code != 1 || !err.contains("REVOKED_AUTHORITY") {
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
        if code != 1 || !err.contains("SERVICE_NOT_RUNNING") {
            return Err(format!(
                "T19 faulted service ping must fail closed: code={code} err={err}"
            ));
        }
        let (code, _out, err) =
            eval_cmd(&mut sh, &format!("fos service check-auth example {tok_2}"))?;
        if code != 1 || !err.contains("REVOKED_AUTHORITY") {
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
        let (code, _out, err) =
            eval_cmd(&mut sh, &format!("fos service check-auth example {tok_3}"))?;
        if code != 1 || !err.contains("REVOKED_AUTHORITY") {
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
        if code != 1 || !err.contains("APPROVAL_REQUIRED") {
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

        // T22: Canonical approval challenge + negative controls (self-vote, proposer-controlled
        // reviewer, mutated compensation summary, presence replay) + independent approval!
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos approval challenge op-gate-1 eff-fault-example svc:example rollback-via-restart nonce-gate-1 --actor alice --json",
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
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos approval vote op-gate-1 {dig_1} rollback-via-restart nonce-gate-1 --reviewer alice"
            ),
        )?;
        if code != 1 || !err.contains("DEPENDENT_REVIEWER_REFUSED") {
            return Err(format!(
                "T22 self-vote must fail with DEPENDENT_REVIEWER_REFUSED: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos approval vote op-gate-1 {dig_1} rollback-via-restart nonce-gate-1 --reviewer helper --controller alice"
            ),
        )?;
        if code != 1 || !err.contains("DEPENDENT_REVIEWER_REFUSED") {
            return Err(format!(
                "T22 proposer-controlled reviewer must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos approval vote op-gate-1 {dig_1} no-rollback-mutated nonce-gate-1 --reviewer op-bob"
            ),
        )?;
        if code != 1 || !err.contains("CHALLENGE_SUMMARY_MISMATCH") {
            return Err(format!(
                "T22 mutated compensation summary must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos approval vote op-gate-1 {dig_1} rollback-via-restart nonce-gate-1 --reviewer op-bob --spawner init.supervisor"
            ),
        )?;
        if code != 0 || !out.contains("admitted=1 ready=true") {
            return Err(format!(
                "T22 independent reviewer vote failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            &format!(
                "fos approval vote op-gate-1 {dig_1} rollback-via-restart nonce-gate-1 --reviewer op-carol --spawner init.supervisor"
            ),
        )?;
        if code != 1 || !err.contains("STALE_PRESENCE_REPLAY") {
            return Err(format!(
                "T22 replayed presence nonce must fail: code={code} err={err}"
            ));
        }

        // T23: Approved fault succeeds and consumes `op-gate-1`; re-use on restarted service fails!
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos service fault example --require-approval op-gate-1",
        )?;
        if code != 0 || !out.contains("reaped=true") {
            return Err(format!(
                "T23 approved gated fault failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos approval status op-gate-1")?;
        if code != 0 || !out.contains("consumed=true ready=false") {
            return Err(format!(
                "T23 approval must be marked consumed: code={code} out={out} err={err}"
            ));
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
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos service fault example --require-approval op-gate-1",
        )?;
        if code != 1 || !err.contains("APPROVAL_ALREADY_CONSUMED") {
            return Err(format!(
                "T23 consumed approval replay must fail: code={code} err={err}"
            ));
        }

        // T24: Secrets custody broker (`SEC.05` / `fos-phl4l`): locked refusal, role separation,
        // wrong passphrase refusal, operator unlock, secret add, write-only list, raw export denial!
        const CANARY_V1: &str = "CANARY_SEC05_LIVE_DO_NOT_LEAK";
        const CANARY_V2: &str = "CANARY_SEC05_ROTATED_V2";
        let (code, _out, err) = eval_cmd(&mut sh, &format!("fos secret add api-key {CANARY_V1}"))?;
        if code != 1 || !err.contains("VAULT_LOCKED") {
            return Err(format!(
                "T24 locked vault must refuse add: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(&mut sh, "fos secret unlock wrong-passphrase")?;
        if code != 1 || !err.contains("INVALID_OPERATOR_PASSPHRASE") {
            return Err(format!(
                "T24 wrong passphrase must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret unlock frankenos-operator-unlock --role broker",
        )?;
        if code != 1 || !err.contains("OPERATOR_ROLE_REQUIRED") {
            return Err(format!(
                "T24 broker role unlock must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, "fos secret unlock frankenos-operator-unlock")?;
        if code != 0 || !out.contains("vault unlocked") {
            return Err(format!(
                "T24 operator unlock failed: code={code} out={out} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(&mut sh, &format!("fos secret add api-key {CANARY_V1}"))?;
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
        if code != 1 || !err.contains("RAW_BYTES_FORBIDDEN_OUTSIDE_CUSTODY") {
            return Err(format!(
                "T24 raw secret export must fail closed: code={code} err={err}"
            ));
        }

        // T25: Operation- and session-bound broker signing + wrong destination/session refusal!
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos secret issue-ref ref-1 agent-a api-key https://api.example sess-1 --uses 5",
        )?;
        if code != 0 || !out.contains("credential-ref issued ref=ref-1") {
            return Err(format!(
                "T25 issue-ref failed: code={code} out={out} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://evil.example sess-1 digest-abc",
        )?;
        if code != 1 || !err.contains("DESTINATION_NOT_AUTHORIZED") {
            return Err(format!(
                "T25 wrong destination must fail: code={code} err={err}"
            ));
        }
        let (code, _out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example sess-wrong digest-abc",
        )?;
        if code != 1 || !err.contains("SESSION_BINDING_MISMATCH") {
            return Err(format!(
                "T25 wrong session must fail: code={code} err={err}"
            ));
        }
        let (code, out, err) = eval_cmd(
            &mut sh,
            "fos secret sign ref-1 agent-a https://api.example sess-1 digest-abc --json",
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
        let (code, out, err) =
            eval_cmd(&mut sh, &format!("fos secret rotate api-key {CANARY_V2}"))?;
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
            "fos secret sign ref-1 agent-a https://api.example sess-1 digest-abc --json",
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
            "fos secret sign ref-1 agent-a https://api.example sess-1 digest-abc",
        )?;
        if code != 1 || !err.contains("SECRET_REVOKED") {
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
        for needle in [CANARY_V1, CANARY_V2, "frankenos-operator-unlock"] {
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
        let doc_reads = doc_data
            .get("observed_reads")
            .and_then(JsonVal::as_i64)
            .unwrap_or(0);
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
                        && f.get("detail")
                            .and_then(JsonVal::as_str)
                            .is_some_and(|d| !d.contains("verified 0 depot objects"))
                })
            });
        if code != 0
            || doc_status != "passed"
            || doc_reads == 0
            || doc_writes != 0
            || !doc_unchanged
            || !doc_depot_ok
        {
            return Err(format!(
                "T28 fos doctor invariants failed: code={code} out={doc_json_raw} err={err}"
            ));
        }

        Ok(format!(
            "{{\"all_passed\":true,\"embedding\":\"Hosted\",\"cases\":28,\"swarm_agents\":12,\"fence_1\":{f1},\"fence_2\":{f2},\"atlas_matches\":{matches},\"undo_restored_exact\":true,\"oci_whiteout_verified\":true,\"oci_elf_executed\":{elf_executed},\"service_pids\":[{pid_1},{pid_2},{pid_3},{pid_4},{pid_5}],\"approval_gated\":true,\"secrets_rotated_and_revoked\":true,\"canary_leaks\":0,\"doctor_reads\":{doc_reads},\"doctor_writes\":{doc_writes}}}"
        ))
    })();

    let _ = fs::remove_dir_all(&root);
    result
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
/// matching the build target's Linux ABI (`x86_64` or `aarch64`) for real OCI-to-zone execution.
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
