//! Integration walk of all MCP protocol versions through a real `hosted-plane`
//! and `fos-sh mcp serve` subprocess (`fos-du69l.1`, acceptance criterion 4).
#![forbid(unsafe_code)]

use fos_sh::plane_client::{JsonVal, parse_json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const VERSION_KEY: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPABILITIES_KEY: &str = "io.modelcontextprotocol/clientCapabilities";
const SERVER_INFO_KEY: &str = "io.modelcontextprotocol/serverInfo";
const OP_ID_KEY: &str = "fos/op_id";
const MODERN: &str = "2026-07-28";
const NEWEST_INIT: &str = "2025-11-25";
const SITUATION_TOOL: &str = "fos_workspace_situation";
const EDIT_TOOL: &str = "fos_workspace_edit";
const IO_TIMEOUT: Duration = Duration::from_secs(15);

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);

fn repo_root() -> PathBuf {
    std::env::var("FOS_REPO_ROOT")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(Path::parent)
                .and_then(Path::parent)
                .expect("did-not-run: could not determine repo root from CARGO_MANIFEST_DIR")
                .to_path_buf()
        })
}

/// Locate the Cargo-built `fos-sh` and `hosted-plane` binaries (mirroring
/// `fos_x1v6_python_e2e_harness_passes`). Missing prerequisites panic with
/// `did-not-run:` so the test never passes silently when a program is absent.
fn find_programs() -> (PathBuf, PathBuf) {
    let fos_sh_bin = std::env::var("FOS_TEST_BIN")
        .ok()
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fos-sh")));
    assert!(
        fos_sh_bin.is_file(),
        "did-not-run: fos-sh binary not found at {}",
        fos_sh_bin.display()
    );

    if let Some(explicit) = std::env::var_os("FOS_HOSTED_PLANE_BIN").filter(|v| !v.is_empty()) {
        let p = PathBuf::from(explicit);
        assert!(
            p.is_file(),
            "did-not-run: FOS_HOSTED_PLANE_BIN not found at {}",
            p.display()
        );
        return (fos_sh_bin, p);
    }

    let root = repo_root();
    let manifest = root.join("crates/services/hosted-plane/Cargo.toml");
    if manifest.is_file() {
        let target_dir = std::env::var_os("CARGO_TARGET_DIR")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| root.join("crates/services/hosted-plane/target"));
        let hosted_bin = target_dir.join("debug/hosted-plane");
        let build = Command::new("cargo")
            .args(["build", "--manifest-path"])
            .arg(&manifest)
            .args(["--bin", "hosted-plane", "--locked", "--offline", "-j", "1"])
            .env("CARGO_TARGET_DIR", &target_dir)
            .current_dir(&root)
            .output()
            .unwrap_or_else(|e| panic!("did-not-run: failed to invoke cargo build: {e}"));
        assert!(
            build.status.success(),
            "did-not-run: cargo build hosted-plane failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&build.stdout),
            String::from_utf8_lossy(&build.stderr)
        );
        assert!(
            hosted_bin.is_file(),
            "did-not-run: hosted-plane binary missing after build at {}",
            hosted_bin.display()
        );
        return (fos_sh_bin, hosted_bin);
    }

    if let Some(sibling) = fos_sh_bin.parent().map(|d| d.join("hosted-plane"))
        && sibling.is_file()
    {
        return (fos_sh_bin, sibling);
    }

    panic!(
        "did-not-run: hosted-plane manifest missing at {} and FOS_HOSTED_PLANE_BIN unset",
        manifest.display()
    );
}

fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = format!(
        "fmv-{tag}-{}-{seq}-{:06x}",
        std::process::id(),
        (nanos & 0xff_ffff) as u32
    );
    // Prefer `std::env::temp_dir()` so tests stay inside the caller's TMPDIR;
    // fall back to `/tmp` only when the longest socket path (`p/operator.sock`)
    // would exceed Unix `SUN_LEN` (107 bytes on Linux, 103 on macOS).
    let max_socket_bytes: usize = if cfg!(target_os = "macos") { 103 } else { 107 };
    let candidate = std::env::temp_dir().join(&leaf);
    if candidate
        .join("p/operator.sock")
        .as_os_str()
        .as_encoded_bytes()
        .len()
        <= max_socket_bytes
    {
        candidate
    } else {
        PathBuf::from("/tmp").join(leaf)
    }
}

fn spawn_stderr_drain<R: Read + Send + 'static>(
    mut reader: R,
) -> (Arc<Mutex<String>>, JoinHandle<()>) {
    let buf = Arc::new(Mutex::new(String::new()));
    let buf_c = Arc::clone(&buf);
    let handle = thread::spawn(move || {
        let mut raw = Vec::new();
        drop(reader.read_to_end(&mut raw));
        let text = String::from_utf8_lossy(&raw);
        if let Ok(mut guard) = buf_c.lock() {
            guard.push_str(&text);
        }
    });
    (buf, handle)
}

fn spawn_line_reader<R: Read + Send + 'static>(
    reader: R,
) -> (
    mpsc::Receiver<Result<Option<String>, String>>,
    JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut br = BufReader::new(reader);
        loop {
            let mut line = String::new();
            match br.read_line(&mut line) {
                Ok(0) => {
                    drop(tx.send(Ok(None)));
                    break;
                }
                Ok(_) => {
                    // Keep draining to EOF even if the receiver was dropped (e.g.
                    // after reading `workspace.serve.ready`) so the child never hits SIGPIPE.
                    drop(tx.send(Ok(Some(line))));
                }
                Err(e) => {
                    drop(tx.send(Err(e.to_string())));
                    break;
                }
            }
        }
    });
    (rx, handle)
}

struct LivePlane {
    root: PathBuf,
    profile: PathBuf,
    workspace: PathBuf,
    sessions: PathBuf,
    fos_sh_bin: PathBuf,
    hosted_bin: PathBuf,
    child: Child,
    stdout_drain: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_drain: Option<JoinHandle<()>>,
}

impl LivePlane {
    fn start(tag: &str, fos_sh_bin: PathBuf, hosted_bin: PathBuf) -> Self {
        let root = temp_root(tag);
        let profile = root.join("p");
        let workspace = root.join("w");
        let sessions = root.join("s");
        fs::create_dir_all(&profile).expect("mkdir profile");
        fs::create_dir_all(&workspace).expect("mkdir workspace");
        fs::create_dir_all(&sessions).expect("mkdir sessions");
        fs::write(workspace.join("a.txt"), "initial\n").expect("write a.txt");

        let init = Command::new(&hosted_bin)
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
            .env_remove("FOS_VAULT_PASSPHRASE")
            .output()
            .expect("spawn hosted-plane workspace-init");
        assert!(
            init.status.success(),
            "workspace-init failed ({}):\nstdout:\n{}\nstderr:\n{}",
            init.status,
            String::from_utf8_lossy(&init.stdout),
            String::from_utf8_lossy(&init.stderr)
        );

        let mut child = Command::new(&hosted_bin)
            .args(["workspace-serve", "--profile"])
            .arg(&profile)
            .arg("--workspace")
            .arg(&workspace)
            .args(["--timeout-secs", "120"])
            .env_remove("FOS_VAULT_PASSPHRASE")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn hosted-plane workspace-serve");

        let child_stdout = child.stdout.take().expect("workspace-serve stdout");
        let child_stderr = child.stderr.take().expect("workspace-serve stderr");
        let (rx, stdout_handle) = spawn_line_reader(child_stdout);
        let (stderr_buf, stderr_handle) = spawn_stderr_drain(child_stderr);

        let plane = Self {
            root,
            profile,
            workspace,
            sessions,
            fos_sh_bin,
            hosted_bin,
            child,
            stdout_drain: Some(stdout_handle),
            stderr_buf,
            stderr_drain: Some(stderr_handle),
        };

        let ready_line = match rx.recv_timeout(IO_TIMEOUT) {
            Ok(Ok(Some(line))) => line,
            other => panic!(
                "workspace-serve did not emit ready line: {other:?}\nplane stderr:\n{}",
                plane.stderr_snapshot()
            ),
        };
        let ready = parse_json(ready_line.trim())
            .unwrap_or_else(|e| panic!("invalid workspace-serve ready JSON `{ready_line}`: {e}"));
        assert_eq!(
            ready.get("event").and_then(JsonVal::as_str),
            Some("workspace.serve.ready"),
            "unexpected ready payload: {ready_line}"
        );
        // Drop receiver; stdout reader exits cleanly on next write or process exit.
        drop(rx);
        plane
    }

    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn spawn_mcp_serve(&self, actor: Option<&str>) -> McpServeChild {
        let mut cmd = Command::new(&self.fos_sh_bin);
        cmd.args(["mcp", "serve", "--profile"])
            .arg(&self.profile)
            .arg("--hosted-plane")
            .arg(&self.hosted_bin);
        if let Some(name) = actor {
            cmd.args(["--actor", name]);
        }
        cmd.env("FOS_SESSION_DIR", &self.sessions)
            .env_remove("FOS_PLANE_PROFILE")
            .env_remove("FOS_NERVE_SOCK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let mut child = cmd.spawn().expect("spawn fos-sh mcp serve");
        let stdin = child.stdin.take().expect("fos-sh mcp serve stdin");
        let stdout = child.stdout.take().expect("fos-sh mcp serve stdout");
        let stderr = child.stderr.take().expect("fos-sh mcp serve stderr");
        let (rx, stdout_handle) = spawn_line_reader(stdout);
        let (stderr_buf, stderr_handle) = spawn_stderr_drain(stderr);
        McpServeChild {
            child,
            stdin: Some(stdin),
            rx,
            stdout_handle: Some(stdout_handle),
            stderr_buf,
            stderr_handle: Some(stderr_handle),
            reaped: false,
        }
    }
}

impl Drop for LivePlane {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
        if let Some(h) = self.stdout_drain.take() {
            drop(h.join());
        }
        if let Some(h) = self.stderr_drain.take() {
            drop(h.join());
        }
        drop(fs::remove_dir_all(&self.root));
    }
}

struct McpServeChild {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<Result<Option<String>, String>>,
    stdout_handle: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_handle: Option<JoinHandle<()>>,
    reaped: bool,
}

impl McpServeChild {
    fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    fn send_json(&mut self, msg: &JsonVal) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        let wire = format!("{}\n", msg.to_json_string());
        stdin
            .write_all(wire.as_bytes())
            .unwrap_or_else(|e| panic!("write to fos-sh mcp serve failed: {e}"));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("flush to fos-sh mcp serve failed: {e}"));
    }

    fn recv_json(&mut self, label: &str) -> JsonVal {
        match self.rx.recv_timeout(IO_TIMEOUT) {
            Ok(Ok(Some(line))) => parse_json(line.trim_end()).unwrap_or_else(|e| {
                panic!(
                    "{label}: invalid JSON reply `{line}`: {e}\nstderr:\n{}",
                    self.stderr_snapshot()
                )
            }),
            Ok(Ok(None)) => panic!(
                "{label}: unexpected EOF from fos-sh mcp serve\nstderr:\n{}",
                self.stderr_snapshot()
            ),
            Ok(Err(e)) => panic!(
                "{label}: stdout read error: {e}\nstderr:\n{}",
                self.stderr_snapshot()
            ),
            Err(e) => panic!(
                "{label}: timed out waiting for reply ({e})\nstderr:\n{}",
                self.stderr_snapshot()
            ),
        }
    }

    fn rpc(&mut self, msg: &JsonVal, label: &str) -> JsonVal {
        self.send_json(msg);
        self.recv_json(label)
    }

    /// Close stdin so `hosted-plane mcp-stdio` sees EOF and exits cleanly,
    /// wait for `fos-sh mcp serve` to exit 0, and join reader threads.
    fn close_and_expect_exit_0(mut self, label: &str) {
        drop(self.stdin.take());
        let deadline = Instant::now() + Duration::from_secs(10);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(status)) => break status,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(10)),
                Ok(None) => {
                    drop(self.child.kill());
                    drop(self.child.wait());
                    self.reaped = true;
                    panic!(
                        "{label}: fos-sh mcp serve did not exit after stdin EOF\nstderr:\n{}",
                        self.stderr_snapshot()
                    );
                }
                Err(e) => {
                    drop(self.child.kill());
                    drop(self.child.wait());
                    self.reaped = true;
                    panic!("{label}: try_wait failed: {e}");
                }
            }
        };
        self.reaped = true;
        if let Some(h) = self.stdout_handle.take() {
            drop(h.join());
        }
        if let Some(h) = self.stderr_handle.take() {
            drop(h.join());
        }
        assert!(
            status.success(),
            "{label}: fos-sh mcp serve exited with {status}\nstderr:\n{}",
            self.stderr_snapshot()
        );
    }
}

impl Drop for McpServeChild {
    fn drop(&mut self) {
        drop(self.stdin.take());
        if !self.reaped {
            // Give `hosted-plane mcp-stdio` a short grace window to exit on EOF so
            // it is never reparented even when a test assertion panics.
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut exited = false;
            while Instant::now() < deadline {
                if matches!(self.child.try_wait(), Ok(Some(_))) {
                    exited = true;
                    break;
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !exited {
                drop(self.child.kill());
                drop(self.child.wait());
            }
            self.reaped = true;
        }
        if let Some(h) = self.stdout_handle.take() {
            drop(h.join());
        }
        if let Some(h) = self.stderr_handle.take() {
            drop(h.join());
        }
    }
}

fn error_code(reply: &JsonVal) -> Option<i64> {
    reply.get("error")?.get("code")?.as_i64()
}

fn init_request(
    id: i64,
    protocol_version: Option<JsonVal>,
    extra_meta: Option<JsonVal>,
) -> JsonVal {
    let mut params = vec![
        ("capabilities", JsonVal::obj(vec![])),
        (
            "clientInfo",
            JsonVal::obj(vec![
                ("name", JsonVal::s("fos-sh-mcp-versions-test")),
                ("version", JsonVal::s("0.1.0")),
            ]),
        ),
    ];
    if let Some(ver) = protocol_version {
        params.push(("protocolVersion", ver));
    }
    if let Some(meta) = extra_meta {
        params.push(("_meta", meta));
    }
    JsonVal::obj(vec![
        ("jsonrpc", JsonVal::s("2.0")),
        ("id", JsonVal::Int(id)),
        ("method", JsonVal::s("initialize")),
        ("params", JsonVal::obj(params)),
    ])
}

fn initialized_notification() -> JsonVal {
    JsonVal::obj(vec![
        ("jsonrpc", JsonVal::s("2.0")),
        ("method", JsonVal::s("notifications/initialized")),
    ])
}

fn modern_meta(version: Option<JsonVal>, with_caps: bool) -> JsonVal {
    let mut fields = Vec::new();
    if let Some(ver) = version {
        fields.push((VERSION_KEY, ver));
    }
    if with_caps {
        fields.push((CLIENT_CAPABILITIES_KEY, JsonVal::obj(vec![])));
    }
    JsonVal::obj(fields)
}

fn request_with_optional_meta(
    id: i64,
    method: &str,
    mut params: Vec<(&str, JsonVal)>,
    meta: Option<JsonVal>,
) -> JsonVal {
    if let Some(m) = meta {
        params.push(("_meta", m));
    }
    let mut fields = vec![
        ("jsonrpc", JsonVal::s("2.0")),
        ("id", JsonVal::Int(id)),
        ("method", JsonVal::s(method)),
    ];
    if !params.is_empty() {
        fields.push(("params", JsonVal::obj(params)));
    }
    JsonVal::obj(fields)
}

fn read_call_request(id: i64, actor: Option<&str>, meta: Option<JsonVal>) -> JsonVal {
    let arguments = if actor.is_some() {
        JsonVal::obj(vec![])
    } else {
        JsonVal::obj(vec![
            ("workspace", JsonVal::s("bound")),
            ("fields", JsonVal::s("budget_total")),
        ])
    };
    request_with_optional_meta(
        id,
        "tools/call",
        vec![
            ("name", JsonVal::s(SITUATION_TOOL)),
            ("arguments", arguments),
        ],
        meta,
    )
}

fn refusal_call_request(id: i64, meta: Option<JsonVal>) -> JsonVal {
    request_with_optional_meta(
        id,
        "tools/call",
        vec![
            ("name", JsonVal::s(EDIT_TOOL)),
            (
                "arguments",
                JsonVal::obj(vec![
                    ("path", JsonVal::s("a.txt")),
                    ("content", JsonVal::s("should-not-write\n")),
                ]),
            ),
        ],
        meta,
    )
}

fn unknown_tool_call_request(id: i64, meta: Option<JsonVal>) -> JsonVal {
    request_with_optional_meta(
        id,
        "tools/call",
        vec![
            ("name", JsonVal::s("fos_no_such_tool")),
            ("arguments", JsonVal::obj(vec![])),
        ],
        meta,
    )
}

fn assert_modern_result_envelope(reply: &JsonVal, expected_id: i64, label: &str) {
    assert_eq!(
        reply.get("id"),
        Some(&JsonVal::Int(expected_id)),
        "{label}: wrong id in {reply:?}"
    );
    assert!(
        reply.get("error").is_none(),
        "{label}: unexpected error in {reply:?}"
    );
    let res = reply
        .get("result")
        .unwrap_or_else(|| panic!("{label}: missing result in {reply:?}"));
    assert_eq!(
        res.get("resultType").and_then(JsonVal::as_str),
        Some("complete"),
        "{label}: missing resultType=complete in {reply:?}"
    );
    let info = res
        .get("_meta")
        .and_then(|m| m.get(SERVER_INFO_KEY))
        .unwrap_or_else(|| panic!("{label}: missing {SERVER_INFO_KEY} in {reply:?}"));
    assert_eq!(
        info.get("name").and_then(JsonVal::as_str),
        Some("hosted-plane"),
        "{label}: unexpected serverInfo.name in {reply:?}"
    );
    assert!(
        info.get("version")
            .and_then(JsonVal::as_str)
            .is_some_and(|v| !v.is_empty()),
        "{label}: missing serverInfo.version in {reply:?}"
    );
}

fn assert_tools_list_ok(
    reply: &JsonVal,
    expected_id: i64,
    actor: Option<&str>,
    modern: bool,
    label: &str,
) {
    assert_eq!(
        reply.get("id"),
        Some(&JsonVal::Int(expected_id)),
        "{label}: wrong id in {reply:?}"
    );
    let res = reply
        .get("result")
        .unwrap_or_else(|| panic!("{label}: missing result in {reply:?}"));
    if modern {
        assert_modern_result_envelope(reply, expected_id, label);
        assert_eq!(
            res.get("ttlMs").and_then(JsonVal::as_i64),
            Some(0),
            "{label}"
        );
        assert_eq!(
            res.get("cacheScope").and_then(JsonVal::as_str),
            Some("private"),
            "{label}"
        );
    } else {
        assert!(
            res.get("resultType").is_none(),
            "{label}: legacy tools/list must not carry resultType: {reply:?}"
        );
    }
    let tools = res
        .get("tools")
        .and_then(JsonVal::as_array)
        .unwrap_or_else(|| panic!("{label}: missing tools array in {reply:?}"));
    let names: Vec<&str> = tools
        .iter()
        .map(|t| {
            assert!(
                matches!(t.get("inputSchema"), Some(JsonVal::Obj(_))),
                "{label}: tool missing inputSchema object: {t:?}"
            );
            t.get("name")
                .and_then(JsonVal::as_str)
                .unwrap_or_else(|| panic!("{label}: tool missing name: {t:?}"))
        })
        .collect();
    if actor.is_some() {
        assert!(
            names.len() > 2,
            "{label}: session tools/list too small: {names:?}"
        );
        assert!(
            names.contains(&SITUATION_TOOL)
                && names.contains(&"fos_catalogue_search")
                && names.contains(&"fos_catalogue_invoke"),
            "{label}: session tools/list missing core/catalogue tools: {names:?}"
        );
    } else {
        assert_eq!(
            names,
            vec![SITUATION_TOOL],
            "{label}: observer must see only {SITUATION_TOOL}"
        );
    }
}

fn assert_read_call_ok(
    reply: &JsonVal,
    expected_id: i64,
    actor: Option<&str>,
    modern: bool,
    label: &str,
) {
    assert_eq!(
        reply.get("id"),
        Some(&JsonVal::Int(expected_id)),
        "{label}: wrong id in {reply:?}"
    );
    let res = reply
        .get("result")
        .unwrap_or_else(|| panic!("{label}: missing result in {reply:?}"));
    if modern {
        assert_modern_result_envelope(reply, expected_id, label);
    }
    assert_eq!(
        res.get("isError").and_then(JsonVal::as_bool),
        Some(false),
        "{label}: read call must succeed: {reply:?}"
    );
    let structured = res
        .get("structuredContent")
        .unwrap_or_else(|| panic!("{label}: missing structuredContent: {reply:?}"));
    assert_eq!(
        structured.get("ok").and_then(JsonVal::as_bool),
        Some(true),
        "{label}: structuredContent.ok must be true: {reply:?}"
    );
    let text_block = res
        .get("content")
        .and_then(JsonVal::as_array)
        .and_then(|arr| arr.first())
        .and_then(|blk| blk.get("text"))
        .and_then(JsonVal::as_str)
        .unwrap_or_else(|| panic!("{label}: missing content[0].text: {reply:?}"));
    let parsed_text = parse_json(text_block)
        .unwrap_or_else(|e| panic!("{label}: content[0].text not valid JSON: {e}"));
    assert_eq!(
        &parsed_text, structured,
        "{label}: content[0].text diverged from structuredContent"
    );
    if actor.is_some() {
        assert!(
            res.get("_meta")
                .and_then(|m| m.get(OP_ID_KEY))
                .and_then(JsonVal::as_str)
                .is_some_and(|v| !v.is_empty()),
            "{label}: authenticated read call must include {OP_ID_KEY} in _meta: {reply:?}"
        );
    } else {
        assert_eq!(
            structured
                .get("data")
                .and_then(|d| d.get("budget_total"))
                .and_then(JsonVal::as_str),
            Some("1000"),
            "{label}: observer situation budget_total mismatch: {reply:?}"
        );
    }
}

fn assert_refusal_is_error(
    reply: &JsonVal,
    expected_id: i64,
    actor: Option<&str>,
    modern: bool,
    label: &str,
) {
    assert_eq!(
        reply.get("id"),
        Some(&JsonVal::Int(expected_id)),
        "{label}: wrong id in {reply:?}"
    );
    let res = reply.get("result").unwrap_or_else(|| {
        panic!("{label}: refusal must be a tool result, not protocol error: {reply:?}")
    });
    if modern {
        assert_modern_result_envelope(reply, expected_id, label);
    }
    assert_eq!(
        res.get("isError").and_then(JsonVal::as_bool),
        Some(true),
        "{label}: refusal must set isError=true: {reply:?}"
    );
    let structured = res
        .get("structuredContent")
        .unwrap_or_else(|| panic!("{label}: missing structuredContent: {reply:?}"));
    assert_eq!(
        structured.get("ok").and_then(JsonVal::as_bool),
        Some(false),
        "{label}: refusal structuredContent.ok must be false: {reply:?}"
    );
    let code = structured
        .get("error")
        .and_then(|e| e.get("code"))
        .and_then(JsonVal::as_str)
        .unwrap_or_else(|| panic!("{label}: missing structuredContent.error.code: {reply:?}"));
    if actor.is_none() {
        assert_eq!(
            code, "PERMISSION_DENIED",
            "{label}: observer mutator refusal must be PERMISSION_DENIED: {reply:?}"
        );
    } else {
        assert!(
            !code.is_empty(),
            "{label}: session refusal error.code must be non-empty: {reply:?}"
        );
    }
    let text_block = res
        .get("content")
        .and_then(JsonVal::as_array)
        .and_then(|arr| arr.first())
        .and_then(|blk| blk.get("text"))
        .and_then(JsonVal::as_str)
        .unwrap_or_else(|| panic!("{label}: missing content[0].text: {reply:?}"));
    let parsed_text = parse_json(text_block)
        .unwrap_or_else(|e| panic!("{label}: content[0].text not valid JSON: {e}"));
    assert_eq!(
        &parsed_text, structured,
        "{label}: refusal content[0].text diverged from structuredContent"
    );
}

fn assert_unsupported_version_32022(
    reply: &JsonVal,
    expected_id: i64,
    expected_requested: &str,
    label: &str,
) {
    assert_eq!(
        reply.get("id"),
        Some(&JsonVal::Int(expected_id)),
        "{label}: wrong id in {reply:?}"
    );
    assert_eq!(
        error_code(reply),
        Some(-32022),
        "{label}: expected -32022 UnsupportedProtocolVersionError, got {reply:?}"
    );
    let data = reply
        .get("error")
        .and_then(|e| e.get("data"))
        .unwrap_or_else(|| panic!("{label}: missing error.data in {reply:?}"));
    assert_eq!(
        data.get("requested").and_then(JsonVal::as_str),
        Some(expected_requested),
        "{label}: wrong error.data.requested in {reply:?}"
    );
    assert_eq!(
        data.get("supported"),
        Some(&JsonVal::Arr(vec![JsonVal::s(MODERN)])),
        "{label}: wrong error.data.supported in {reply:?}"
    );
}

#[test]
fn fos_du69l_1_mcp_serve_walks_all_protocol_versions() {
    let (fos_sh_bin, hosted_bin) = find_programs();
    let plane = LivePlane::start("walk", fos_sh_bin, hosted_bin);

    for actor in [None, Some("ann")] {
        let mode = actor.unwrap_or("observer");

        // 1. Handshake (`initialize`) table covering every version in the bead's table:
        //    2024-11-05, 2025-06-18, 2025-11-25, 2025-03-26, 2026-07-28 (via initialize),
        //    and 1900-01-01 (via initialize).
        let init_table = [
            ("2024-11-05", "2024-11-05"),
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("2025-03-26", NEWEST_INIT),
            (MODERN, NEWEST_INIT),
            ("1900-01-01", NEWEST_INIT),
        ];

        for (offered, expected) in init_table {
            let tag = format!("{mode}/init({offered})");
            let mut serve = plane.spawn_mcp_serve(actor);

            let init_rep = serve.rpc(
                &init_request(1, Some(JsonVal::s(offered)), None),
                &format!("{tag} initialize"),
            );
            assert_eq!(
                init_rep.get("id"),
                Some(&JsonVal::Int(1)),
                "{tag}: wrong initialize id: {init_rep:?}"
            );
            assert!(
                init_rep.get("error").is_none(),
                "{tag}: initialize must succeed with negotiated version `{expected}`: {init_rep:?}"
            );
            let res = init_rep
                .get("result")
                .unwrap_or_else(|| panic!("{tag}: missing initialize result: {init_rep:?}"));
            assert_eq!(
                res.get("protocolVersion").and_then(JsonVal::as_str),
                Some(expected),
                "{tag}: wrong negotiated protocolVersion: {init_rep:?}"
            );
            assert!(
                res.get("resultType").is_none(),
                "{tag}: handshake initialize must not carry resultType: {init_rep:?}"
            );
            let caps = res
                .get("capabilities")
                .unwrap_or_else(|| panic!("{tag}: missing capabilities: {init_rep:?}"));
            assert!(
                matches!(caps.get("tools"), Some(JsonVal::Obj(_)))
                    && matches!(caps.get("resources"), Some(JsonVal::Obj(_))),
                "{tag}: expected tools and resources capabilities: {init_rep:?}"
            );
            let srv = res
                .get("serverInfo")
                .unwrap_or_else(|| panic!("{tag}: missing serverInfo: {init_rep:?}"));
            assert_eq!(
                srv.get("name").and_then(JsonVal::as_str),
                Some("hosted-plane"),
                "{tag}: wrong serverInfo.name: {init_rep:?}"
            );
            assert!(
                srv.get("version")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|v| !v.is_empty()),
                "{tag}: missing serverInfo.version: {init_rep:?}"
            );

            // Divergence 5 (#59619): legacy `ping` is answered between `initialize`
            // and `notifications/initialized`.
            let init_pong = serve.rpc(
                &request_with_optional_meta(90, "ping", vec![], None),
                &format!("{tag} ping during Initializing"),
            );
            assert_eq!(
                init_pong.get("result"),
                Some(&JsonVal::obj(vec![])),
                "{tag}: ping before notifications/initialized must return empty object: {init_pong:?}"
            );

            serve.send_json(&initialized_notification());

            let list_rep = serve.rpc(
                &request_with_optional_meta(2, "tools/list", vec![], None),
                &format!("{tag} tools/list"),
            );
            assert_tools_list_ok(&list_rep, 2, actor, false, &format!("{tag} tools/list"));

            let read_rep = serve.rpc(
                &read_call_request(3, actor, None),
                &format!("{tag} read tools/call"),
            );
            assert_read_call_ok(
                &read_rep,
                3,
                actor,
                false,
                &format!("{tag} read tools/call"),
            );

            let deny_rep = serve.rpc(
                &refusal_call_request(4, None),
                &format!("{tag} refusal tools/call"),
            );
            assert_refusal_is_error(
                &deny_rep,
                4,
                actor,
                false,
                &format!("{tag} refusal tools/call"),
            );

            // Divergence 1 (#59619): non-existent tool name returns protocol error -32602.
            let unknown_rep = serve.rpc(
                &unknown_tool_call_request(41, None),
                &format!("{tag} unknown tools/call"),
            );
            assert_eq!(
                error_code(&unknown_rep),
                Some(-32602),
                "{tag}: unknown tool must return -32602: {unknown_rep:?}"
            );

            // Frames of the other (2026-07-28) dialect must be refused after `initialize`.
            let mixed_list = serve.rpc(
                &request_with_optional_meta(
                    5,
                    "tools/list",
                    vec![],
                    Some(modern_meta(Some(JsonVal::s(MODERN)), true)),
                ),
                &format!("{tag} mixed tools/list"),
            );
            assert_eq!(
                error_code(&mixed_list),
                Some(-32600),
                "{tag}: 2026-07-28 metadata on tools/list must be refused with -32600: {mixed_list:?}"
            );
            let mixed_disc = serve.rpc(
                &request_with_optional_meta(
                    6,
                    "server/discover",
                    vec![],
                    Some(modern_meta(Some(JsonVal::s(MODERN)), true)),
                ),
                &format!("{tag} mixed server/discover"),
            );
            assert_eq!(
                error_code(&mixed_disc),
                Some(-32600),
                "{tag}: server/discover after initialize must be refused with -32600: {mixed_disc:?}"
            );

            serve.close_and_expect_exit_0(&tag);
        }

        // 2. 2026-07-28 modern dialect via `server/discover`.
        {
            let tag = format!("{mode}/modern-discover(2026-07-28)");
            let mut serve = plane.spawn_mcp_serve(actor);
            let meta = modern_meta(Some(JsonVal::s(MODERN)), true);

            let disc_rep = serve.rpc(
                &request_with_optional_meta(1, "server/discover", vec![], Some(meta.clone())),
                &format!("{tag} server/discover"),
            );
            assert_modern_result_envelope(&disc_rep, 1, &format!("{tag} server/discover"));
            let dres = disc_rep.get("result").expect("discover result");
            assert_eq!(
                dres.get("supportedVersions"),
                Some(&JsonVal::Arr(vec![JsonVal::s(MODERN)])),
                "{tag}: unexpected supportedVersions: {disc_rep:?}"
            );
            assert_eq!(
                dres.get("ttlMs").and_then(JsonVal::as_i64),
                Some(0),
                "{tag}"
            );
            assert_eq!(
                dres.get("cacheScope").and_then(JsonVal::as_str),
                Some("private"),
                "{tag}"
            );
            let dcaps = dres.get("capabilities").expect("discover capabilities");
            assert!(
                matches!(dcaps.get("tools"), Some(JsonVal::Obj(_)))
                    && matches!(dcaps.get("resources"), Some(JsonVal::Obj(_))),
                "{tag}: discover missing tools/resources capabilities: {disc_rep:?}"
            );

            let list_rep = serve.rpc(
                &request_with_optional_meta(2, "tools/list", vec![], Some(meta.clone())),
                &format!("{tag} tools/list"),
            );
            assert_tools_list_ok(&list_rep, 2, actor, true, &format!("{tag} tools/list"));

            let read_rep = serve.rpc(
                &read_call_request(3, actor, Some(meta.clone())),
                &format!("{tag} read tools/call"),
            );
            assert_read_call_ok(&read_rep, 3, actor, true, &format!("{tag} read tools/call"));

            let deny_rep = serve.rpc(
                &refusal_call_request(4, Some(meta.clone())),
                &format!("{tag} refusal tools/call"),
            );
            assert_refusal_is_error(
                &deny_rep,
                4,
                actor,
                true,
                &format!("{tag} refusal tools/call"),
            );

            let unknown_rep = serve.rpc(
                &unknown_tool_call_request(41, Some(meta.clone())),
                &format!("{tag} unknown tools/call"),
            );
            assert_eq!(
                error_code(&unknown_rep),
                Some(-32602),
                "{tag}: unknown tool must return -32602: {unknown_rep:?}"
            );

            // Uninitialized legacy traffic without `initialize` stays refused (-32600),
            // and removed 2026-07-28 methods (`ping`, `initialize` with modern `_meta`)
            // return -32601.
            let legacy_list = serve.rpc(
                &request_with_optional_meta(5, "tools/list", vec![], None),
                &format!("{tag} legacy tools/list"),
            );
            assert_eq!(
                error_code(&legacy_list),
                Some(-32600),
                "{tag}: legacy tools/list without initialize must stay -32600: {legacy_list:?}"
            );
            let removed_ping = serve.rpc(
                &request_with_optional_meta(6, "ping", vec![], Some(meta.clone())),
                &format!("{tag} 2026 ping"),
            );
            assert_eq!(
                error_code(&removed_ping),
                Some(-32601),
                "{tag}: removed 2026-07-28 ping must return -32601: {removed_ping:?}"
            );
            let removed_init = serve.rpc(
                &init_request(7, Some(JsonVal::s(MODERN)), Some(meta.clone())),
                &format!("{tag} 2026 initialize"),
            );
            assert_eq!(
                error_code(&removed_init),
                Some(-32601),
                "{tag}: removed 2026-07-28 initialize must return -32601: {removed_init:?}"
            );

            // Mail #59619 / #59643: `server/discover` is a stateless 2026-07-28 request
            // leaving nothing on the connection, so a later legacy `initialize` opens an
            // older session, after which `2026-07-28` metadata is refused (-32600).
            let legacy_init = serve.rpc(
                &init_request(8, Some(JsonVal::s(NEWEST_INIT)), None),
                &format!("{tag} legacy initialize after server/discover"),
            );
            assert_eq!(
                legacy_init
                    .get("result")
                    .and_then(|r| r.get("protocolVersion"))
                    .and_then(JsonVal::as_str),
                Some(NEWEST_INIT),
                "{tag}: legacy initialize after server/discover must open a legacy session: {legacy_init:?}"
            );
            serve.send_json(&initialized_notification());
            let after_init_list = serve.rpc(
                &request_with_optional_meta(9, "tools/list", vec![], None),
                &format!("{tag} legacy tools/list after initialize"),
            );
            assert_tools_list_ok(
                &after_init_list,
                9,
                actor,
                false,
                &format!("{tag} legacy tools/list after initialize"),
            );
            let mixed_after_init = serve.rpc(
                &request_with_optional_meta(10, "tools/list", vec![], Some(meta)),
                &format!("{tag} 2026 tools/list after initialize"),
            );
            assert_eq!(
                error_code(&mixed_after_init),
                Some(-32600),
                "{tag}: 2026-07-28 tools/list after initialize must be refused (-32600): {mixed_after_init:?}"
            );

            serve.close_and_expect_exit_0(&tag);
        }

        // 3. 2026-07-28 stateless without `server/discover`.
        {
            let tag = format!("{mode}/modern-stateless(2026-07-28)");
            let mut serve = plane.spawn_mcp_serve(actor);
            let meta = modern_meta(Some(JsonVal::s(MODERN)), true);

            let list_rep = serve.rpc(
                &request_with_optional_meta(1, "tools/list", vec![], Some(meta.clone())),
                &format!("{tag} first-line tools/list"),
            );
            assert_tools_list_ok(
                &list_rep,
                1,
                actor,
                true,
                &format!("{tag} first-line tools/list"),
            );

            let read_rep = serve.rpc(
                &read_call_request(2, actor, Some(meta.clone())),
                &format!("{tag} read tools/call"),
            );
            assert_read_call_ok(&read_rep, 2, actor, true, &format!("{tag} read tools/call"));

            let deny_rep = serve.rpc(
                &refusal_call_request(3, Some(meta.clone())),
                &format!("{tag} refusal tools/call"),
            );
            assert_refusal_is_error(
                &deny_rep,
                3,
                actor,
                true,
                &format!("{tag} refusal tools/call"),
            );

            let unknown_rep = serve.rpc(
                &unknown_tool_call_request(31, Some(meta.clone())),
                &format!("{tag} unknown tools/call"),
            );
            assert_eq!(
                error_code(&unknown_rep),
                Some(-32602),
                "{tag}: unknown tool must return -32602: {unknown_rep:?}"
            );

            let legacy_list = serve.rpc(
                &request_with_optional_meta(4, "tools/list", vec![], None),
                &format!("{tag} legacy tools/list"),
            );
            assert_eq!(
                error_code(&legacy_list),
                Some(-32600),
                "{tag}: legacy tools/list without _meta must return -32600: {legacy_list:?}"
            );
            let removed_ping = serve.rpc(
                &request_with_optional_meta(5, "ping", vec![], Some(meta)),
                &format!("{tag} 2026 ping"),
            );
            assert_eq!(
                error_code(&removed_ping),
                Some(-32601),
                "{tag}: removed 2026-07-28 ping must return -32601: {removed_ping:?}"
            );

            serve.close_and_expect_exit_0(&tag);
        }

        // 4. `1900-01-01` in modern `_meta` returns -32022 with `supported` and `requested`
        //    and never opens a session.
        {
            let tag = format!("{mode}/modern-meta(1900-01-01)");
            let mut serve = plane.spawn_mcp_serve(actor);
            let old_meta = modern_meta(Some(JsonVal::s("1900-01-01")), true);

            let disc = serve.rpc(
                &request_with_optional_meta(1, "server/discover", vec![], Some(old_meta.clone())),
                &format!("{tag} server/discover"),
            );
            assert_unsupported_version_32022(&disc, 1, "1900-01-01", &format!("{tag} discover"));

            let list = serve.rpc(
                &request_with_optional_meta(2, "tools/list", vec![], Some(old_meta.clone())),
                &format!("{tag} tools/list"),
            );
            assert_unsupported_version_32022(&list, 2, "1900-01-01", &format!("{tag} tools/list"));

            let read = serve.rpc(
                &read_call_request(3, actor, Some(old_meta.clone())),
                &format!("{tag} read tools/call"),
            );
            assert_unsupported_version_32022(&read, 3, "1900-01-01", &format!("{tag} read"));

            let deny = serve.rpc(
                &refusal_call_request(4, Some(old_meta)),
                &format!("{tag} refusal tools/call"),
            );
            assert_unsupported_version_32022(&deny, 4, "1900-01-01", &format!("{tag} refusal"));

            let uninit_legacy = serve.rpc(
                &request_with_optional_meta(5, "tools/list", vec![], None),
                &format!("{tag} uninitialized legacy tools/list"),
            );
            assert_eq!(
                error_code(&uninit_legacy),
                Some(-32600),
                "{tag}: uninitialized legacy frame must stay -32600: {uninit_legacy:?}"
            );

            serve.close_and_expect_exit_0(&tag);
        }

        // 5. Missing protocolVersion ("no version") and numeric protocolVersion ("a number as version"):
        //    `initialize` returns -32602; subsequent uninitialized traffic stays refused (-32600);
        //    modern `_meta` with missing/numeric version returns -32602; removed 2026-07-28
        //    `initialize` returns -32601; unknown modern version returns -32022.
        let invalid_cases: [(&str, Option<JsonVal>, Option<JsonVal>); 2] = [
            ("no-version", None, None),
            (
                "number-version",
                Some(JsonVal::Int(20251125)),
                Some(JsonVal::Int(20260728)),
            ),
        ];
        for (case_name, init_ver, meta_ver) in invalid_cases {
            let tag = format!("{mode}/{case_name}");
            let mut serve = plane.spawn_mcp_serve(actor);

            let init_rep = serve.rpc(
                &init_request(1, init_ver, None),
                &format!("{tag} initialize"),
            );
            assert_eq!(
                init_rep.get("id"),
                Some(&JsonVal::Int(1)),
                "{tag}: wrong id: {init_rep:?}"
            );
            assert!(
                init_rep.get("result").is_none(),
                "{tag}: invalid version must not succeed: {init_rep:?}"
            );
            assert_eq!(
                error_code(&init_rep),
                Some(-32602),
                "{tag}: initialize must return -32602: {init_rep:?}"
            );

            let list_rep = serve.rpc(
                &request_with_optional_meta(2, "tools/list", vec![], None),
                &format!("{tag} tools/list after failed init"),
            );
            assert_eq!(
                error_code(&list_rep),
                Some(-32600),
                "{tag}: tools/list after failed init must be -32600: {list_rep:?}"
            );

            let read_rep = serve.rpc(
                &read_call_request(3, actor, None),
                &format!("{tag} read tools/call after failed init"),
            );
            assert_eq!(
                error_code(&read_rep),
                Some(-32600),
                "{tag}: read call after failed init must be -32600: {read_rep:?}"
            );

            let deny_rep = serve.rpc(
                &refusal_call_request(4, None),
                &format!("{tag} mutator tools/call after failed init"),
            );
            assert_eq!(
                error_code(&deny_rep),
                Some(-32600),
                "{tag}: mutator call after failed init must be -32600: {deny_rep:?}"
            );

            // Other dialect with the same missing / numeric version in `_meta` also returns -32602.
            let bad_discover = serve.rpc(
                &request_with_optional_meta(
                    5,
                    "server/discover",
                    vec![],
                    Some(modern_meta(meta_ver, true)),
                ),
                &format!("{tag} modern discover with invalid version"),
            );
            assert_eq!(
                error_code(&bad_discover),
                Some(-32602),
                "{tag}: server/discover with {case_name} in _meta must return -32602: {bad_discover:?}"
            );

            let bad_modern_ver = serve.rpc(
                &request_with_optional_meta(
                    6,
                    "tools/list",
                    vec![],
                    Some(modern_meta(Some(JsonVal::s("1900-01-01")), true)),
                ),
                &format!("{tag} modern unknown version"),
            );
            assert_unsupported_version_32022(
                &bad_modern_ver,
                6,
                "1900-01-01",
                &format!("{tag} modern 1900-01-01"),
            );

            let modern_init = serve.rpc(
                &init_request(
                    7,
                    Some(JsonVal::s(MODERN)),
                    Some(modern_meta(Some(JsonVal::s(MODERN)), true)),
                ),
                &format!("{tag} modern initialize"),
            );
            assert_eq!(
                error_code(&modern_init),
                Some(-32601),
                "{tag}: 2026-07-28 initialize must return -32601: {modern_init:?}"
            );

            serve.close_and_expect_exit_0(&tag);
        }
    }

    assert_eq!(
        fs::read_to_string(plane.workspace.join("a.txt")).expect("read a.txt"),
        "initial\n",
        "refused fos_workspace_edit calls must never modify workspace files"
    );
}

/// Mail #59619 / #59643: a `2026-07-28` request stands alone and leaves nothing
/// on the connection, so `initialize` (`2025-11-25`) after a stateless `2026-07-28`
/// `tools/list` succeeds and opens a legacy session on BOTH the direct `mcp.sock`
/// and `fos-sh mcp serve` (observer and `--actor`). Once `initialize` opens that
/// session, `ping` works before `notifications/initialized` and the reverse
/// direction (`2026-07-28` metadata after `initialize`) stays refused with `-32600`.
#[test]
fn fos_du69l_1_mcp_serve_and_socket_allow_initialize_after_2026_07_28() {
    let (fos_sh_bin, hosted_bin) = find_programs();
    let plane = LivePlane::start("era-order", fos_sh_bin, hosted_bin);
    let meta = modern_meta(Some(JsonVal::s(MODERN)), true);

    // 1. Direct `mcp.sock`: stateless 2026-07-28 `tools/list`, then legacy `initialize`.
    {
        let sock = plane.profile.join("mcp.sock");
        let stream = UnixStream::connect(&sock)
            .unwrap_or_else(|e| panic!("connect {}: {e}", sock.display()));
        stream
            .set_read_timeout(Some(IO_TIMEOUT))
            .expect("set read timeout");
        stream
            .set_write_timeout(Some(IO_TIMEOUT))
            .expect("set write timeout");
        let mut peer = BufReader::new(stream);
        let sock_send = |peer: &mut BufReader<UnixStream>, msg: &JsonVal| {
            let wire = format!("{}\n", msg.to_json_string());
            peer.get_mut().write_all(wire.as_bytes()).expect("write");
            peer.get_mut().flush().expect("flush");
        };
        let sock_rpc = |peer: &mut BufReader<UnixStream>, msg: &JsonVal, label: &str| -> JsonVal {
            sock_send(peer, msg);
            let mut line = String::new();
            let n = peer
                .read_line(&mut line)
                .unwrap_or_else(|e| panic!("{label}: read failed: {e}"));
            assert!(n > 0, "{label}: unexpected EOF on mcp.sock");
            parse_json(line.trim_end())
                .unwrap_or_else(|e| panic!("{label}: invalid JSON `{line}`: {e}"))
        };

        let list_rep = sock_rpc(
            &mut peer,
            &request_with_optional_meta(1, "tools/list", vec![], Some(meta.clone())),
            "socket stateless 2026-07-28 tools/list",
        );
        assert_tools_list_ok(
            &list_rep,
            1,
            None,
            true,
            "socket stateless 2026-07-28 tools/list",
        );

        let late_init = sock_rpc(
            &mut peer,
            &init_request(2, Some(JsonVal::s(NEWEST_INIT)), None),
            "socket legacy initialize after stateless 2026-07-28",
        );
        assert_eq!(
            late_init
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonVal::as_str),
            Some(NEWEST_INIT),
            "direct socket must allow legacy initialize after stateless 2026-07-28: {late_init:?}"
        );

        let init_pong = sock_rpc(
            &mut peer,
            &request_with_optional_meta(3, "ping", vec![], None),
            "socket ping during Initializing",
        );
        assert_eq!(
            init_pong.get("result"),
            Some(&JsonVal::obj(vec![])),
            "direct socket ping before notifications/initialized: {init_pong:?}"
        );

        sock_send(&mut peer, &initialized_notification());

        let legacy_list = sock_rpc(
            &mut peer,
            &request_with_optional_meta(4, "tools/list", vec![], None),
            "socket legacy tools/list",
        );
        assert_tools_list_ok(&legacy_list, 4, None, false, "socket legacy tools/list");

        let mixed_list = sock_rpc(
            &mut peer,
            &request_with_optional_meta(5, "tools/list", vec![], Some(meta.clone())),
            "socket 2026-07-28 tools/list after initialize",
        );
        assert_eq!(
            error_code(&mixed_list),
            Some(-32600),
            "direct socket must refuse 2026-07-28 after initialize: {mixed_list:?}"
        );
    }

    // 2. Through `fos-sh mcp serve` (observer and `--actor ann`).
    for actor in [None, Some("ann")] {
        let mode = actor.unwrap_or("observer");
        let mut serve = plane.spawn_mcp_serve(actor);

        let list_rep = serve.rpc(
            &request_with_optional_meta(1, "tools/list", vec![], Some(meta.clone())),
            &format!("{mode} stateless 2026-07-28 tools/list"),
        );
        assert_tools_list_ok(
            &list_rep,
            1,
            actor,
            true,
            &format!("{mode} stateless 2026-07-28 tools/list"),
        );

        let late_init = serve.rpc(
            &init_request(2, Some(JsonVal::s(NEWEST_INIT)), None),
            &format!("{mode} legacy initialize after stateless 2026-07-28"),
        );
        assert_eq!(
            late_init
                .get("result")
                .and_then(|r| r.get("protocolVersion"))
                .and_then(JsonVal::as_str),
            Some(NEWEST_INIT),
            "{mode}: fos-sh mcp serve must allow legacy initialize after stateless 2026-07-28: {late_init:?}"
        );

        let init_pong = serve.rpc(
            &request_with_optional_meta(3, "ping", vec![], None),
            &format!("{mode} ping during Initializing"),
        );
        assert_eq!(
            init_pong.get("result"),
            Some(&JsonVal::obj(vec![])),
            "{mode}: ping before notifications/initialized: {init_pong:?}"
        );

        serve.send_json(&initialized_notification());

        let legacy_list = serve.rpc(
            &request_with_optional_meta(4, "tools/list", vec![], None),
            &format!("{mode} legacy tools/list"),
        );
        assert_tools_list_ok(
            &legacy_list,
            4,
            actor,
            false,
            &format!("{mode} legacy tools/list"),
        );

        let mixed_list = serve.rpc(
            &request_with_optional_meta(5, "tools/list", vec![], Some(meta.clone())),
            &format!("{mode} 2026-07-28 tools/list after initialize"),
        );
        assert_eq!(
            error_code(&mixed_list),
            Some(-32600),
            "{mode}: 2026-07-28 tools/list after initialize must be refused (-32600): {mixed_list:?}"
        );

        let mixed_disc = serve.rpc(
            &request_with_optional_meta(6, "server/discover", vec![], Some(meta.clone())),
            &format!("{mode} server/discover after initialize"),
        );
        assert_eq!(
            error_code(&mixed_disc),
            Some(-32600),
            "{mode}: server/discover after initialize must be refused (-32600): {mixed_disc:?}"
        );

        serve.close_and_expect_exit_0(&format!("era-order-{mode}"));
    }
}
