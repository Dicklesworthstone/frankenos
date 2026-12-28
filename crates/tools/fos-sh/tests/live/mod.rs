//! Shared live `hosted-plane` + `fos-sh` integration harness (`tests/live/mod.rs`).
//!
//! Used by `tests/mail_live.rs` (`fos-lvb12.1`) and designed to be shared with
//! `tests/mcp_versions.rs` (`fos-du69l.1`) so both integration suites drive the same
//! `LivePlane` and `McpServeChild` lifecycle without duplicating subprocess plumbing.
#![forbid(unsafe_code)]
#![allow(dead_code)]

use fos_sh::plane_client::{JsonVal, parse_json};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Maximum Unix-domain socket path length (`SUN_LEN` minus NUL): 103 on macOS, 107 on Linux.
const MAX_UNIX_SOCK_BYTES: usize = if cfg!(target_os = "macos") { 103 } else { 107 };

pub fn repo_root() -> PathBuf {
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
pub fn find_programs() -> (PathBuf, PathBuf) {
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

/// Prefer `std::env::temp_dir()`, falling back to `/tmp` only when the longest
/// socket path under the profile would exceed Unix `SUN_LEN` (103 macOS / 107 Linux).
pub fn temp_root(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let leaf = format!(
        "fl-{tag}-{}-{seq}-{:06x}",
        std::process::id(),
        (nanos & 0xff_ffff) as u32
    );
    let preferred = std::env::temp_dir().join(&leaf);
    // Longest socket created under `root` is `p/operator.sock` (plus staging `p/.s/s`).
    if preferred.join("p/operator.sock").as_os_str().len() <= MAX_UNIX_SOCK_BYTES {
        preferred
    } else {
        PathBuf::from("/tmp").join(&leaf)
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

fn spawn_workspace_serve(
    hosted_bin: &Path,
    profile: &Path,
    workspace: &Path,
) -> (Child, JoinHandle<()>, Arc<Mutex<String>>, JoinHandle<()>) {
    let mut child = Command::new(hosted_bin)
        .args(["workspace-serve", "--profile"])
        .arg(profile)
        .arg("--workspace")
        .arg(workspace)
        .args(["--timeout-secs", "120"])
        .env_remove("FOS_VAULT_PASSPHRASE")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn hosted-plane workspace-serve");

    struct StartupGuard {
        child: Option<Child>,
        stdout_handle: Option<JoinHandle<()>>,
        stderr_handle: Option<JoinHandle<()>>,
    }

    impl Drop for StartupGuard {
        fn drop(&mut self) {
            if let Some(mut child) = self.child.take() {
                drop(child.kill());
                drop(child.wait());
            }
            if let Some(h) = self.stdout_handle.take() {
                drop(h.join());
            }
            if let Some(h) = self.stderr_handle.take() {
                drop(h.join());
            }
        }
    }

    let child_stdout = child.stdout.take().expect("workspace-serve stdout");
    let child_stderr = child.stderr.take().expect("workspace-serve stderr");
    let (rx, stdout_handle) = spawn_line_reader(child_stdout);
    let (stderr_buf, stderr_handle) = spawn_stderr_drain(child_stderr);
    let mut guard = StartupGuard {
        child: Some(child),
        stdout_handle: Some(stdout_handle),
        stderr_handle: Some(stderr_handle),
    };

    let ready_line = match rx.recv_timeout(IO_TIMEOUT) {
        Ok(Ok(Some(line))) => line,
        other => {
            drop(guard);
            let stderr_text = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
            panic!(
                "workspace-serve did not emit ready line: {other:?}\nplane stderr:\n{stderr_text}"
            );
        }
    };
    let ready = match parse_json(ready_line.trim()) {
        Ok(ready) => ready,
        Err(e) => {
            drop(guard);
            let stderr_text = stderr_buf.lock().map(|g| g.clone()).unwrap_or_default();
            panic!(
                "invalid workspace-serve ready JSON `{ready_line}`: {e}\nplane stderr:\n{stderr_text}"
            );
        }
    };
    assert_eq!(
        ready.get("event").and_then(JsonVal::as_str),
        Some("workspace.serve.ready"),
        "unexpected ready payload: {ready_line}"
    );
    drop(rx);
    let child = guard.child.take().expect("child present");
    let stdout_handle = guard.stdout_handle.take().expect("stdout handle present");
    let stderr_handle = guard.stderr_handle.take().expect("stderr handle present");
    (child, stdout_handle, stderr_buf, stderr_handle)
}

pub struct LivePlane {
    pub root: PathBuf,
    pub profile: PathBuf,
    pub workspace: PathBuf,
    pub sessions: PathBuf,
    pub fos_sh_bin: PathBuf,
    pub hosted_bin: PathBuf,
    child: Option<Child>,
    stdout_drain: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_drain: Option<JoinHandle<()>>,
}

impl LivePlane {
    pub fn start(tag: &str, fos_sh_bin: PathBuf, hosted_bin: PathBuf) -> Self {
        struct DirGuard(Option<PathBuf>);
        impl Drop for DirGuard {
            fn drop(&mut self) {
                if let Some(dir) = self.0.take() {
                    drop(fs::remove_dir_all(dir));
                }
            }
        }

        let root = temp_root(tag);
        let mut root_guard = DirGuard(Some(root.clone()));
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

        let (child, stdout_drain, stderr_buf, stderr_drain) =
            spawn_workspace_serve(&hosted_bin, &profile, &workspace);

        let root = root_guard.0.take().expect("root dir guard");
        Self {
            root,
            profile,
            workspace,
            sessions,
            fos_sh_bin,
            hosted_bin,
            child: Some(child),
            stdout_drain: Some(stdout_drain),
            stderr_buf,
            stderr_drain: Some(stderr_drain),
        }
    }

    pub fn nerve_sock(&self) -> PathBuf {
        self.profile.join("nerve.sock")
    }

    pub fn mcp_sock(&self) -> PathBuf {
        self.profile.join("mcp.sock")
    }

    pub fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    /// Stop the running `workspace-serve` child process and wait for it to exit so
    /// `server.lock` is released before restarting on the same profile.
    pub fn stop(&mut self) {
        if let Some(mut child) = self.child.take() {
            drop(child.kill());
            drop(child.wait());
        }
        if let Some(h) = self.stdout_drain.take() {
            drop(h.join());
        }
        if let Some(h) = self.stderr_drain.take() {
            drop(h.join());
        }
    }

    /// Stop the running `workspace-serve` process (if still running) and start a fresh
    /// instance on the exact same profile and workspace.
    pub fn restart(&mut self) {
        self.stop();
        let (child, stdout_drain, stderr_buf, stderr_drain) =
            spawn_workspace_serve(&self.hosted_bin, &self.profile, &self.workspace);
        self.child = Some(child);
        self.stdout_drain = Some(stdout_drain);
        self.stderr_buf = stderr_buf;
        self.stderr_drain = Some(stderr_drain);
    }

    pub fn spawn_mcp_serve(&self, actor: Option<&str>) -> McpServeChild {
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

    /// Run a `fos-sh -c <script>` invocation against this live plane's `nerve.sock`.
    pub fn run_fos(&self, script: &str) -> Output {
        self.run_fos_on_sock(&self.nerve_sock(), &self.sessions, script)
    }

    /// Run a `fos-sh -c <script>` invocation against a specified socket and session dir.
    pub fn run_fos_on_sock(&self, sock: &Path, sessions_dir: &Path, script: &str) -> Output {
        Command::new(&self.fos_sh_bin)
            .arg("--nerve-sock")
            .arg(sock)
            .args(["-c", script])
            .env("FOS_SESSION_DIR", sessions_dir)
            .env_remove("FOS_PLANE_PROFILE")
            .env_remove("FOS_NERVE_SOCK")
            .stdin(Stdio::null())
            .output()
            .unwrap_or_else(|e| panic!("spawn fos-sh for `{script}`: {e}"))
    }

    /// Run a `fos-sh -c <script>` invocation feeding `stdin_bytes` on process standard input.
    pub fn run_fos_with_stdin(&self, script: &str, stdin_bytes: &[u8]) -> Output {
        let mut child = Command::new(&self.fos_sh_bin)
            .arg("--nerve-sock")
            .arg(self.nerve_sock())
            .args(["-c", script])
            .env("FOS_SESSION_DIR", &self.sessions)
            .env_remove("FOS_PLANE_PROFILE")
            .env_remove("FOS_NERVE_SOCK")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn fos-sh with stdin for `{script}`: {e}"));
        if let Some(mut stdin) = child.stdin.take() {
            stdin
                .write_all(stdin_bytes)
                .expect("write stdin bytes to fos-sh");
        }
        child
            .wait_with_output()
            .unwrap_or_else(|e| panic!("wait fos-sh with stdin for `{script}`: {e}"))
    }
}

impl Drop for LivePlane {
    fn drop(&mut self) {
        self.stop();
        drop(fs::remove_dir_all(&self.root));
    }
}

pub struct McpServeChild {
    child: Child,
    stdin: Option<ChildStdin>,
    rx: mpsc::Receiver<Result<Option<String>, String>>,
    stdout_handle: Option<JoinHandle<()>>,
    stderr_buf: Arc<Mutex<String>>,
    stderr_handle: Option<JoinHandle<()>>,
    reaped: bool,
}

impl McpServeChild {
    pub fn stderr_snapshot(&self) -> String {
        self.stderr_buf
            .lock()
            .map(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn send_json(&mut self, msg: &JsonVal) {
        let stdin = self.stdin.as_mut().expect("stdin already closed");
        let wire = format!("{}\n", msg.to_json_string());
        stdin
            .write_all(wire.as_bytes())
            .unwrap_or_else(|e| panic!("write to fos-sh mcp serve failed: {e}"));
        stdin
            .flush()
            .unwrap_or_else(|e| panic!("flush to fos-sh mcp serve failed: {e}"));
    }

    pub fn recv_json(&mut self, label: &str) -> JsonVal {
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

    pub fn rpc(&mut self, msg: &JsonVal, label: &str) -> JsonVal {
        self.send_json(msg);
        self.recv_json(label)
    }

    /// Close stdin so `hosted-plane mcp-stdio` sees EOF and exits cleanly,
    /// wait for `fos-sh mcp serve` to exit 0, and join reader threads.
    pub fn close_and_expect_exit_0(mut self, label: &str) {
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
