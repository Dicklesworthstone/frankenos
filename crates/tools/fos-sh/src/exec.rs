//! POSIX shell evaluator & region-bound pipeline executor (`RUN.01 G3`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::ext4_volume::{DEFAULT_VOLUME_BLOCKS, EntryKind, Ext4Volume};
use crate::ffsd_client::{Ext4Backend, FfsdClient, FfsdWatchDelivery};
use crate::job_region::{JobBudget, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec};
use crate::parser::{AndOrOp, Command, CondExpr, RedirectKind, Word, WordPart, parse_script};
use crate::plane_client::{
    JsonVal, PlaneClient, PlaneError, PlaneReply, exit_for_class, how_to_ask, only_reads,
    recovery_query, refusal, warnings_in,
};
use nervec::plane_session::Deadline;
use nervec::secret_input;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;

const SERVICES_STATE_PATH: &str = "/var/lib/fos/services.state";
const ZONES_STATE_PATH: &str = "/var/lib/fos/zones.state";
const MAX_CALL_DEPTH: usize = 64;

/// The image that has no programs. The commands of a zone made from it are those of `fos`.
const FIXTURE: &str = "frankenos:minimal";
/// Where an image has a command that is named without a path.
const PROGRAM_DIRS: [&str; 6] = [
    "/usr/local/sbin",
    "/usr/local/bin",
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
];
/// The machine of the ELF programs that this host runs. Only Linux runs any.
const HOST_MACHINE: Option<u16> = if !cfg!(target_os = "linux") {
    None
} else if cfg!(target_arch = "x86_64") {
    Some(62)
} else if cfg!(target_arch = "aarch64") {
    Some(183)
} else {
    None
};

fn prefix_utf8(s: &str, max_bytes: usize) -> &str {
    &s[..s.floor_char_boundary(s.len().min(max_bytes))]
}

/// The terminal of whoever runs this command, also when its output goes elsewhere.
struct Terminal {
    input: BufReader<File>,
    output: File,
}

impl Terminal {
    fn open() -> io::Result<Self> {
        let output = OpenOptions::new().read(true).write(true).open("/dev/tty")?;
        let input = BufReader::new(output.try_clone()?);
        Ok(Self { input, output })
    }

    fn ask(&mut self, shown: &[(&str, JsonVal)], question: &str) -> io::Result<String> {
        for (what, value) in shown {
            writeln!(self.output, "{what}: {}", visible(&value.to_json_string()))?;
        }
        write!(self.output, "{question}")?;
        self.output.flush()?;
        let mut line = String::new();
        self.input.read_line(&mut line)?;
        Ok(line.trim().to_owned())
    }

    /// A secret that somebody types. The terminal shows none of it.
    fn secret(mut self, name: &str) -> io::Result<String> {
        let quiet = Quiet::new(self.output.try_clone()?)?;
        write!(self.output, "{name} (not shown): ")?;
        let line = self.keys_until_enter();
        drop(quiet);
        writeln!(self.output)?;
        secret_input::one_line(line?)
    }

    fn keys_until_enter(&mut self) -> io::Result<Vec<u8>> {
        let mut line = Vec::new();
        let mut key = [0];
        while line.len() <= secret_input::MOST_BYTES {
            self.input.read_exact(&mut key)?;
            match key[0] {
                b'\n' | b'\r' => break,
                // Ctrl-C, Ctrl-D and Ctrl-\.
                0x03 | 0x04 | 0x1c => {
                    return Err(io::Error::new(io::ErrorKind::Interrupted, "interrupted"));
                }
                // Backspace takes a whole character, and Ctrl-U takes them all.
                0x08 | 0x7f => while line.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {},
                0x15 => line.clear(),
                byte => line.push(byte),
            }
        }
        Ok(line)
    }
}

/// A terminal that shows no key and passes each one on, so Ctrl-C does not end this
/// process here. Another process puts the old state back when its input ends. That
/// happens on every way out, also when a signal kills this process.
struct Quiet {
    back: std::process::Child,
}

impl Quiet {
    fn new(terminal: File) -> io::Result<Self> {
        let before = stty(&terminal, &["-g"])?;
        // No signal to the group of this process reaches a group of its own. From there
        // it may change the terminal only if it ignores TTOU.
        let back = std::process::Command::new("/bin/sh")
            .args(["-c", "trap '' TTOU; cat; stty \"$0\" <&2", before.trim()])
            .process_group(0)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(terminal.try_clone()?)
            .spawn()?;
        let quiet = Self { back };
        let keys = ["-echo", "-icanon", "-isig", "min", "1", "time", "0"];
        stty(&terminal, &keys)?;
        Ok(quiet)
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        // `wait` closes its input first.
        if !self.back.wait().is_ok_and(|status| status.success()) {
            eprintln!("fos-sh: the terminal is not as it was, try `stty sane`");
        }
    }
}

fn stty(terminal: &File, settings: &[&str]) -> io::Result<String> {
    let mut command = std::process::Command::new("stty");
    command.args(settings).stdin(terminal.try_clone()?);
    let done = command.output()?;
    if !done.status.success() {
        let why = "the terminal cannot hide what you type, so give the secret on standard input";
        return Err(io::Error::other(why));
    }
    Ok(String::from_utf8_lossy(&done.stdout).into_owned())
}

/// The refusal of a command that has a secret among its words. It does not repeat it.
fn secret_as_word(command: &str, stderr: &mut String) -> i32 {
    stderr.push_str(&format!("{}\n", secret_input::not_a_word(command)));
    2
}

/// Others wrote some of what a person decides about. Nothing in it moves the cursor,
/// hides a part or changes the order.
fn visible(json: &str) -> String {
    let hides = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}')
            || c >= '\u{e0000}'
    };
    let shown = json.chars().map(|c| match hides(c) {
        true => c.escape_unicode().to_string(),
        false => c.to_string(),
    });
    shown.collect()
}

fn validate_zone_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 32
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(format!("invalid zone name `{name}`"));
    }
    Ok(())
}

fn is_digest(text: &str) -> bool {
    let hex = text.strip_prefix("blake3:").unwrap_or("");
    hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Why a file of a zone is not started. `host` is the machine whose ELF programs this
/// host runs. Nothing here confines a Linux program yet (`fos-jin4`), so there is
/// always a reason.
fn why_not_started(file: &[u8], host: Option<u16>) -> (&'static str, String) {
    if !file.starts_with(b"#!") {
        let whole = file.len() >= 64 && file.starts_with(b"\x7fELF\x02\x01");
        let kind = whole.then(|| u16::from_le_bytes([file[16], file[17]]));
        if !matches!(kind, Some(2 | 3)) {
            let what = "it is neither a script nor a 64-bit ELF program";
            return ("NOT_A_PROGRAM", what.into());
        }
        let machine = u16::from_le_bytes([file[18], file[19]]);
        if host != Some(machine) {
            let runs = host.map_or("no ELF programs".into(), |host| format!("machine {host}"));
            let what = format!("it is for ELF machine {machine}, and this host runs {runs}");
            return ("UNSUPPORTED_HOST_ELF_EXEC", what);
        }
    }
    let what = "it needs a confined file system, system calls and network, and this shell can confine nothing";
    ("CONFINEMENT_UNAVAILABLE", what.into())
}

fn is_ext4_not_found(err: &str) -> bool {
    let mut body = err.strip_prefix("FS_ERROR: ").unwrap_or(err);
    if let Some(inner) = body
        .strip_prefix("Io(\"")
        .and_then(|s| s.strip_suffix("\")"))
    {
        body = inner;
    }
    body.starts_with("no such file:")
        || body.starts_with("no such directory:")
        || body.starts_with("path not found:")
        || (body.starts_with("entry `") && body.ends_with("` not found"))
        || err.starts_with("NOT_FOUND:")
}

#[derive(Clone, PartialEq, Eq)]
enum RedirFileTarget {
    Ext4(String),
    Host(PathBuf),
}

#[derive(Clone)]
enum RedirDest {
    ParentOut,
    ParentErr,
    DevNull,
    File {
        target: RedirFileTarget,
        append: bool,
    },
}

fn validate_zone_host_root(raw: &str) -> Result<(), String> {
    if raw.is_empty()
        || raw == "-"
        || raw.bytes().any(|b| b < 0x20 || b == 0x7f)
        || !raw.starts_with('/')
    {
        return Err(format!("invalid zone host_root `{raw}`"));
    }
    let path = Path::new(raw);
    let mut normal_components = 0usize;
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(_) => normal_components += 1,
            Component::ParentDir | Component::CurDir | Component::Prefix(_) => {
                return Err(format!("non-canonical zone host_root `{raw}`"));
            }
        }
    }
    if normal_components == 0 {
        return Err("zone host_root must not be filesystem root `/`".into());
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRecord {
    pub name: String,
    pub image: String,
    pub root_path: String,
    pub rights: String,
    pub state: String,
    pub region_id: u64,
    pub generation: u32,
    pub exec_count: u32,
    pub last_exec_mode: String,
    pub active_token: Option<String>,
    pub host_root: Option<String>,
    /// What the hosted plane made the files from. The fixture has none.
    pub image_digest: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRegistryState {
    pub next_region_id: u64,
    pub zones: BTreeMap<String, ZoneRecord>,
    pub revoked_tokens: Vec<String>,
}

impl ZoneRegistryState {
    pub fn empty() -> Self {
        Self {
            next_region_id: 100,
            zones: BTreeMap::new(),
            revoked_tokens: Vec::new(),
        }
    }

    fn encode(&self) -> Result<String, String> {
        let mut out = format!("ZSTATE\t{}\n", self.next_region_id);
        for rec in self.zones.values() {
            let tok = rec.active_token.as_deref().unwrap_or("-");
            let hr = rec.host_root.as_deref().unwrap_or("-");
            let digest = rec.image_digest.as_deref().unwrap_or("-");
            for (field, val) in [
                ("name", rec.name.as_str()),
                ("image", rec.image.as_str()),
                ("root_path", rec.root_path.as_str()),
                ("rights", rec.rights.as_str()),
                ("state", rec.state.as_str()),
                ("last_exec_mode", rec.last_exec_mode.as_str()),
                ("active_token", tok),
                ("host_root", hr),
                ("image_digest", digest),
            ] {
                if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(format!("zones.state `{field}` contains control character"));
                }
            }
            out.push_str(&format!(
                "ZONE\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{tok}\t{hr}\t{digest}\n",
                rec.name,
                rec.image,
                rec.root_path,
                rec.rights,
                rec.state,
                rec.region_id,
                rec.generation,
                rec.exec_count,
                rec.last_exec_mode,
            ));
        }
        for rev in &self.revoked_tokens {
            if rev.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err("zones.state revoked token contains control character".into());
            }
            out.push_str(&format!("ZREVOKED\t{rev}\n"));
        }
        Ok(out)
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut next_region_id = 100u64;
        let mut zones = BTreeMap::new();
        let mut revoked_tokens = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("ZSTATE") if parts.len() == 2 => {
                    next_region_id = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "bad ZSTATE next_region_id".to_string())?;
                }
                Some("ZONE") if (11..=13).contains(&parts.len()) => {
                    let name = parts[1];
                    validate_zone_name(name)?;
                    let image = parts[2];
                    if image.is_empty() || image.bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err(format!("invalid ZONE image `{image}`"));
                    }
                    let expected_root = format!("/zones/{name}");
                    if parts[3] != expected_root {
                        return Err(format!(
                            "invalid ZONE root_path `{}` for zone `{name}` (expected `{expected_root}`)",
                            parts[3]
                        ));
                    }
                    if !matches!(parts[4], "rw" | "ro") {
                        return Err(format!("invalid ZONE rights `{}`", parts[4]));
                    }
                    if !matches!(parts[5], "open" | "closed") {
                        return Err(format!("invalid ZONE state `{}`", parts[5]));
                    }
                    if parts[9].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZONE last_exec_mode".into());
                    }
                    let region_id = parts[6]
                        .parse::<u64>()
                        .map_err(|_| "bad ZONE region_id".to_string())?;
                    let generation = parts[7]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE generation".to_string())?;
                    let exec_count = parts[8]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE exec_count".to_string())?;
                    let active_token = if parts[10] == "-" {
                        None
                    } else {
                        if parts[10].bytes().any(|b| b < 0x20 || b == 0x7f) {
                            return Err("invalid ZONE active_token".into());
                        }
                        Some(parts[10].to_string())
                    };
                    let host_root = parts
                        .get(11)
                        .copied()
                        .filter(|s| *s != "-" && !s.is_empty())
                        .map(str::to_string);
                    if let Some(ref hr) = host_root {
                        validate_zone_host_root(hr)?;
                    }
                    let image_digest = parts.get(12).copied().filter(|s| *s != "-");
                    if let Some(digest) = image_digest.filter(|digest| !is_digest(digest)) {
                        return Err(format!("invalid ZONE image_digest `{digest}`"));
                    }
                    zones.insert(
                        name.to_string(),
                        ZoneRecord {
                            name: name.to_string(),
                            image: image.to_string(),
                            root_path: expected_root,
                            rights: parts[4].to_string(),
                            state: parts[5].to_string(),
                            region_id,
                            generation,
                            exec_count,
                            last_exec_mode: parts[9].to_string(),
                            active_token,
                            host_root,
                            image_digest: image_digest.map(str::to_string),
                        },
                    );
                }
                Some("ZREVOKED") if parts.len() == 2 => {
                    if parts[1].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZREVOKED token".into());
                    }
                    revoked_tokens.push(parts[1].to_string());
                }
                Some("") | None => {}
                _ => return Err(format!("corrupt zones.state line `{line}`")),
            }
        }
        Ok(Self {
            next_region_id,
            zones,
            revoked_tokens,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRecord {
    pub name: String,
    pub state: String,
    pub region_id: u64,
    pub generation: u32,
    pub restarts: u32,
    pub active_token: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceSupervisionState {
    pub next_region_id: u64,
    pub services: BTreeMap<String, ServiceRecord>,
    pub revoked_tokens: Vec<String>,
}

impl ServiceSupervisionState {
    pub fn default_bootstrap() -> Self {
        let mut services = BTreeMap::new();
        for (idx, name) in ["ffsd", "witnessd", "example"].iter().enumerate() {
            let rid = (idx as u64) + 1;
            services.insert(
                (*name).to_string(),
                ServiceRecord {
                    name: (*name).to_string(),
                    state: "ready".into(),
                    region_id: rid,
                    generation: 1,
                    restarts: 0,
                    active_token: Some(format!("svc:{name}:r{rid}:g1:live")),
                },
            );
        }
        Self {
            next_region_id: 4,
            services,
            revoked_tokens: Vec::new(),
        }
    }

    fn encode(&self) -> String {
        let mut out = format!("STATE\t{}\n", self.next_region_id);
        for rec in self.services.values() {
            let tok = rec.active_token.as_deref().unwrap_or("-");
            out.push_str(&format!(
                "SVC\t{}\t{}\t{}\t{}\t{}\t{tok}\n",
                rec.name, rec.state, rec.region_id, rec.generation, rec.restarts
            ));
        }
        for rev in &self.revoked_tokens {
            out.push_str(&format!("REVOKED\t{rev}\n"));
        }
        out
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut next_region_id = 1u64;
        let mut services = BTreeMap::new();
        let mut revoked_tokens = Vec::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                Some("STATE") if parts.len() == 2 => {
                    next_region_id = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "bad STATE next_region_id".to_string())?;
                }
                Some("SVC") if parts.len() == 7 => {
                    let region_id = parts[3]
                        .parse::<u64>()
                        .map_err(|_| "bad SVC region_id".to_string())?;
                    let generation = parts[4]
                        .parse::<u32>()
                        .map_err(|_| "bad SVC generation".to_string())?;
                    let restarts = parts[5]
                        .parse::<u32>()
                        .map_err(|_| "bad SVC restarts".to_string())?;
                    let active_token = if parts[6] == "-" {
                        None
                    } else {
                        Some(parts[6].to_string())
                    };
                    services.insert(
                        parts[1].to_string(),
                        ServiceRecord {
                            name: parts[1].to_string(),
                            state: parts[2].to_string(),
                            region_id,
                            generation,
                            restarts,
                            active_token,
                        },
                    );
                }
                Some("REVOKED") if parts.len() == 2 => {
                    revoked_tokens.push(parts[1].to_string());
                }
                Some("") | None => {}
                _ => return Err(format!("corrupt services.state line `{line}`")),
            }
        }
        Ok(Self {
            next_region_id,
            services,
            revoked_tokens,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub job_regions_closed: usize,
    pub last_region_quiescent: bool,
}

/// The line, word and byte counts used by both shell implementations.
pub fn text_counts(text: &str) -> (usize, usize, usize) {
    (
        text.bytes().filter(|&b| b == b'\n').count(),
        text.split_whitespace().count(),
        text.len(),
    )
}

#[derive(Debug, Clone)]
pub struct ShellState {
    vars: BTreeMap<String, String>,
    local_scopes: Vec<BTreeMap<String, Option<String>>>,
    functions: BTreeMap<String, Command>,
    positional: Vec<String>,
    pub last_status: i32,
    pub pipefail: bool,
    pub errexit: bool,
    pub exit_requested: Option<i32>,
    pub return_requested: Option<i32>,
    call_depth: usize,
    next_region_id: u64,
    pub job_regions_closed: usize,
    pub last_region_quiescent: bool,
    ext4_root_path: Option<PathBuf>,
    ffsd_client: Option<FfsdClient>,
    cwd: String,
    zone_jail_root: Option<String>,
    zone_host_root: Option<PathBuf>,
    zone_read_only: bool,
    services: ServiceSupervisionState,
    zones: ZoneRegistryState,
    plane_client: Option<PlaneClient>,
    /// The approval that the running `fos` command names.
    approval: Option<String>,
    /// Whether a pipe or `<` gives the running command its input.
    piped: bool,
    /// What it gave to the running `fos` command.
    given: Option<String>,
    commands_on_stdin: bool,
}

impl Default for ShellState {
    fn default() -> Self {
        Self::new()
    }
}

impl ShellState {
    pub fn new() -> Self {
        let mut vars = BTreeMap::new();
        vars.insert("IFS".into(), " \t\n".into());
        vars.insert("HOME".into(), "/home/agent".into());
        vars.insert("PWD".into(), "/".into());
        Self {
            vars,
            local_scopes: Vec::new(),
            functions: BTreeMap::new(),
            positional: Vec::new(),
            last_status: 0,
            pipefail: false,
            errexit: false,
            exit_requested: None,
            return_requested: None,
            call_depth: 0,
            next_region_id: 1,
            job_regions_closed: 0,
            last_region_quiescent: true,
            ext4_root_path: None,
            ffsd_client: None,
            cwd: "/".to_string(),
            zone_jail_root: None,
            zone_host_root: None,
            zone_read_only: false,
            services: ServiceSupervisionState::default_bootstrap(),
            zones: ZoneRegistryState::empty(),
            plane_client: None,
            approval: None,
            piped: false,
            given: None,
            commands_on_stdin: false,
        }
    }

    /// Connect this shell session to a live hosted service plane Unix socket (`nerve.sock`).
    pub fn set_nerve_socket(&mut self, sock_path: PathBuf) {
        self.plane_client = Some(PlaneClient::new(sock_path));
    }

    /// The standard input of this process has the commands, so no command can read it.
    pub fn commands_come_on_stdin(&mut self) {
        self.commands_on_stdin = true;
    }

    /// The secret that a `fos` command needs: from its pipe or `<`, or else from whoever
    /// runs this shell.
    fn secret(&mut self, command: &str, name: &str, stderr: &mut String) -> Result<String, i32> {
        let secret = match self.given.take() {
            Some(text) => secret_input::one_line(text.into_bytes()),
            None if io::stdin().is_terminal() => {
                Terminal::open().and_then(|terminal| terminal.secret(name))
            }
            None if self.commands_on_stdin => Err(io::Error::other(
                "the commands come on standard input, so use a pipe or `<`",
            )),
            None => secret_input::from_stdin(),
        };
        secret.map_err(|why| {
            stderr.push_str(&format!("{command}: no {name}: {why}\n"));
            match why.kind() {
                io::ErrorKind::Interrupted => SIGINT_EXIT_CODE,
                _ => 2,
            }
        })
    }

    /// Mount an existing standard `ffsd` ext4 root disk image onto this shell session.
    pub fn with_ext4_root(path: PathBuf) -> Result<Self, String> {
        let mut sh = Self::new();
        sh.mount_ext4_root(path)?;
        Ok(sh)
    }

    /// Open an existing standard ext4 root image or format & bootstrap a fresh FrankenOS root
    /// (`/etc/os-release`, `/home/agent`, `/var/lib/fos/services.state`) if the file does not exist.
    pub fn init_or_open_ext4_root(path: PathBuf) -> Result<Self, String> {
        if !path.is_file() {
            let mut vol = Ext4Volume::create_file(&path, DEFAULT_VOLUME_BLOCKS, "FrankenOS")
                .map_err(|e| format!("format ext4 root {}: {e}", path.display()))?;
            vol.mkdir_p("/etc")
                .map_err(|e| format!("mkdir /etc: {e}"))?;
            vol.mkdir_p("/home/agent")
                .map_err(|e| format!("mkdir /home/agent: {e}"))?;
            vol.mkdir_p("/var/lib/fos")
                .map_err(|e| format!("mkdir /var/lib/fos: {e}"))?;
            vol.write_file(
                "/etc/os-release",
                b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\nID=frankenos\n",
            )
            .map_err(|e| format!("write /etc/os-release: {e}"))?;
            let svc = ServiceSupervisionState::default_bootstrap();
            vol.write_file(SERVICES_STATE_PATH, svc.encode().as_bytes())
                .map_err(|e| format!("write {SERVICES_STATE_PATH}: {e}"))?;
        }
        Self::with_ext4_root(path)
    }

    pub fn mount_ext4_root(&mut self, path: PathBuf) -> Result<(), String> {
        let vol = Ext4Volume::open_file(&path)
            .map_err(|e| format!("mount ext4 root {}: {e}", path.display()))?;
        match vol.read_file(SERVICES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: non-utf8: {e}"))?;
                self.services = ServiceSupervisionState::decode(text)
                    .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {}
            Err(e) => return Err(format!("read {SERVICES_STATE_PATH}: {e}")),
        }
        match vol.read_file(ZONES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
                self.zones = ZoneRegistryState::decode(text)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {}
            Err(e) => return Err(format!("read {ZONES_STATE_PATH}: {e}")),
        }
        self.ext4_root_path = Some(path);
        self.ffsd_client = None;
        self.cwd = "/".to_string();
        self.set_var("PWD", "/".to_string());
        Ok(())
    }

    /// Connect this shell session to a live process-isolated `ffsd serve` ext4 daemon over
    /// a Unix domain socket (`STO.05` + `RUN.01`, plan §18.6). Pins `mount_gen` for the session.
    pub fn with_ffsd_root(
        sock_path: PathBuf,
        client_id: String,
        expected_mount_gen: Option<u64>,
    ) -> Result<Self, String> {
        let mut sh = Self::new();
        sh.mount_ffsd_root(sock_path, client_id, expected_mount_gen)?;
        Ok(sh)
    }

    pub fn mount_ffsd_root(
        &mut self,
        sock_path: PathBuf,
        client_id: String,
        expected_mount_gen: Option<u64>,
    ) -> Result<(), String> {
        let (client, _) = FfsdClient::connect(sock_path, client_id, expected_mount_gen)?;
        match client.read_file(SERVICES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: non-utf8: {e}"))?;
                self.services = ServiceSupervisionState::decode(text)
                    .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {}
            Err(e) => return Err(format!("read {SERVICES_STATE_PATH}: {e}")),
        }
        match client.read_file(ZONES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
                self.zones = ZoneRegistryState::decode(text)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {}
            Err(e) => return Err(format!("read {ZONES_STATE_PATH}: {e}")),
        }
        self.ffsd_client = Some(client);
        self.ext4_root_path = None;
        self.cwd = "/".to_string();
        self.set_var("PWD", "/".to_string());
        Ok(())
    }

    pub fn ffsd_client(&self) -> Option<&FfsdClient> {
        self.ffsd_client.as_ref()
    }

    pub fn has_ext4_root(&self) -> bool {
        self.ffsd_client.is_some() || self.ext4_root_path.is_some()
    }

    pub fn ext4_root_path(&self) -> Option<&Path> {
        self.ext4_root_path.as_deref()
    }

    pub fn cwd(&self) -> &str {
        &self.cwd
    }

    fn check_zone_writable(&self) -> Result<(), String> {
        if self.zone_read_only {
            return Err("EACCES: read-only zone".to_string());
        }
        Ok(())
    }

    /// Resolve a logical path strictly within `self.cwd`, refusing any `..` escape above a
    /// confined zone jail (`FOS-INV-10` / Doctrine C12). Returns `(logical_path, physical_ext4_path)`.
    fn resolve_logical_and_physical(&self, raw: &str) -> Result<(String, String), String> {
        let combined = if raw.starts_with('/') {
            raw.to_string()
        } else if self.cwd == "/" {
            format!("/{raw}")
        } else {
            format!("{}/{raw}", self.cwd)
        };
        let mut parts: Vec<&str> = Vec::new();
        for seg in combined.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." {
                if parts.is_empty() {
                    if let Some(ref jail) = self.zone_jail_root {
                        return Err(format!(
                            "PERMISSION_DENIED: zone escape above {jail} refused"
                        ));
                    }
                    if let Some(ref host_root) = self.zone_host_root {
                        return Err(format!(
                            "PERMISSION_DENIED: zone escape above {} refused",
                            host_root.display()
                        ));
                    }
                } else {
                    parts.pop();
                }
            } else {
                parts.push(seg);
            }
        }
        let logical = if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        };
        let physical = match self.zone_jail_root.as_deref() {
            Some(jail) => {
                if logical == "/" {
                    jail.to_string()
                } else {
                    format!("{jail}{logical}")
                }
            }
            None => logical.clone(),
        };
        Ok((logical, physical))
    }

    fn resolve_ext4_path_checked(&self, raw: &str) -> Result<String, String> {
        self.resolve_logical_and_physical(raw).map(|(_, phys)| phys)
    }

    /// Resolve a path strictly inside `self.zone_host_root`, refusing `..` escapes,
    /// symlinked ancestors/targets pointing outside the materialized zone directory,
    /// and dangling symlinks (`FOS-INV-10` / C12 / C8).
    fn resolve_host_zone_path(&self, raw: &str) -> Result<PathBuf, String> {
        let root = self
            .zone_host_root
            .as_deref()
            .ok_or_else(|| "no host zone root mounted".to_string())?;
        let canon_root = fs::canonicalize(root)
            .map_err(|e| format!("zone host root `{}` unavailable: {e}", root.display()))?;
        let (logical, _) = self.resolve_logical_and_physical(raw)?;
        let rel = logical.trim_start_matches('/');
        if rel.is_empty() {
            return Ok(canon_root);
        }
        let mut cur = canon_root.clone();
        let mut components = rel.split('/').filter(|s| !s.is_empty()).peekable();
        while let Some(seg) = components.next() {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let is_symlink = meta.file_type().is_symlink();
                    match fs::canonicalize(&cur) {
                        Ok(canon) => {
                            if !canon.starts_with(&canon_root) {
                                return Err(format!(
                                    "PERMISSION_DENIED: symlink escape outside zone `{}` refused",
                                    root.display()
                                ));
                            }
                            if is_symlink {
                                cur = canon;
                            }
                        }
                        Err(_) if is_symlink => {
                            return Err(format!(
                                "PERMISSION_DENIED: dangling symlink escape risk inside zone `{}` refused",
                                root.display()
                            ));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    // Remaining components do not yet exist and contain no `..`
                    // (already normalized by `resolve_logical_and_physical`), so
                    // appending them under the verified `canon_root` prefix stays confined.
                    for rest in components {
                        cur.push(rest);
                    }
                    break;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        Ok(cur)
    }

    /// Resolve a link/directory entry inside `self.zone_host_root` without
    /// following a final symlink component (for `rm`, `rmdir`, and `mv`). Every
    /// parent component is still canonicalized and checked against `canon_root`,
    /// and modifying `/` itself is refused when `allow_root` is false.
    fn resolve_host_zone_entry_path(&self, raw: &str, allow_root: bool) -> Result<PathBuf, String> {
        let root = self
            .zone_host_root
            .as_deref()
            .ok_or_else(|| "no host zone root mounted".to_string())?;
        let canon_root = fs::canonicalize(root)
            .map_err(|e| format!("zone host root `{}` unavailable: {e}", root.display()))?;
        let (logical, _) = self.resolve_logical_and_physical(raw)?;
        let segs: Vec<&str> = logical
            .trim_start_matches('/')
            .split('/')
            .filter(|s| !s.is_empty())
            .collect();
        let Some((leaf, parents)) = segs.split_last() else {
            if allow_root {
                return Ok(canon_root);
            }
            return Err("PERMISSION_DENIED: refusing to modify zone root `/`".to_string());
        };
        let mut cur = canon_root.clone();
        let mut iter = parents.iter().copied();
        while let Some(seg) = iter.next() {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) => {
                    let is_symlink = meta.file_type().is_symlink();
                    match fs::canonicalize(&cur) {
                        Ok(canon) => {
                            if !canon.starts_with(&canon_root) {
                                return Err(format!(
                                    "PERMISSION_DENIED: symlink escape outside zone `{}` refused",
                                    root.display()
                                ));
                            }
                            if is_symlink {
                                cur = canon;
                            }
                        }
                        Err(_) if is_symlink => {
                            return Err(format!(
                                "PERMISSION_DENIED: dangling symlink escape risk inside zone `{}` refused",
                                root.display()
                            ));
                        }
                        Err(e) => return Err(e.to_string()),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    for rest in iter {
                        cur.push(rest);
                    }
                    break;
                }
                Err(e) => return Err(e.to_string()),
            }
        }
        cur.push(leaf);
        Ok(cur)
    }

    fn open_ext4(&self) -> Result<Ext4Backend, String> {
        if let Some(client) = &self.ffsd_client {
            return Ok(Ext4Backend::FfsdSocket(client.clone()));
        }
        let path = self
            .ext4_root_path
            .as_deref()
            .ok_or_else(|| "no ext4 root mounted".to_string())?;
        Ext4Volume::open_file(path)
            .map(Ext4Backend::ImageFile)
            .map_err(|e| e.to_string())
    }

    fn check_host_fs_allowed(&self) -> Result<(), String> {
        if self.zone_jail_root.is_some() {
            return Err("PERMISSION_DENIED: confined zone has no mounted zone root".into());
        }
        Ok(())
    }

    fn fs_read_bytes(&self, target: &str) -> Result<Vec<u8>, String> {
        if self.has_ext4_root() {
            let p = self.resolve_ext4_path_checked(target)?;
            let vol = self.open_ext4()?;
            vol.read_file(&p)
        } else if self.zone_host_root.is_some() {
            let p = self.resolve_host_zone_path(target)?;
            fs::read(&p).map_err(|e| e.to_string())
        } else {
            self.check_host_fs_allowed()?;
            fs::read(target).map_err(|e| e.to_string())
        }
    }

    fn fs_read_string(&self, target: &str) -> Result<String, String> {
        let bytes = self.fs_read_bytes(target)?;
        Ok(String::from_utf8_lossy(&bytes).to_string())
    }

    fn fs_write_bytes(&self, target: &str, data: &[u8]) -> Result<(), String> {
        self.check_zone_writable()?;
        if self.has_ext4_root() {
            let p = self.resolve_ext4_path_checked(target)?;
            let mut vol = self.open_ext4()?;
            vol.write_file(&p, data)?;
            Ok(())
        } else if self.zone_host_root.is_some() {
            let p = self.resolve_host_zone_path(target)?;
            fs::write(&p, data).map_err(|e| e.to_string())
        } else {
            self.check_host_fs_allowed()?;
            fs::write(target, data).map_err(|e| e.to_string())
        }
    }

    fn validate_redir_target(&self, raw: &str, append: bool) -> Result<RedirDest, String> {
        if raw == "/dev/null" {
            return Ok(RedirDest::DevNull);
        }
        self.check_zone_writable()?;
        if self.has_ext4_root() {
            let p = self.resolve_ext4_path_checked(raw)?;
            if p == "/" {
                return Err("cannot redirect to directory `/`".into());
            }
            let vol = self.open_ext4()?;
            if let Some((parent, _)) = p.rsplit_once('/') {
                let parent_dir = if parent.is_empty() { "/" } else { parent };
                let pst = vol.stat(parent_dir)?;
                if pst.kind != EntryKind::Directory {
                    return Err(format!("`{parent_dir}` is not a directory"));
                }
            }
            if let Ok(st) = vol.stat(&p)
                && st.kind == EntryKind::Directory
            {
                return Err(format!("`{p}` is a directory"));
            }
            Ok(RedirDest::File {
                target: RedirFileTarget::Ext4(p),
                append,
            })
        } else if self.zone_host_root.is_some() {
            let p = self.resolve_host_zone_path(raw)?;
            if p.is_dir() {
                return Err(format!("`{raw}` is a directory"));
            }
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                return Err(format!("parent directory for `{raw}` does not exist"));
            }
            Ok(RedirDest::File {
                target: RedirFileTarget::Host(p),
                append,
            })
        } else {
            self.check_host_fs_allowed()?;
            let p = if Path::new(raw).is_absolute() {
                PathBuf::from(raw)
            } else {
                std::env::current_dir()
                    .map(|d| d.join(raw))
                    .unwrap_or_else(|_| PathBuf::from(raw))
            };
            if p.is_dir() {
                return Err(format!("`{raw}` is a directory"));
            }
            if let Some(parent) = p.parent()
                && !parent.as_os_str().is_empty()
                && !parent.is_dir()
            {
                return Err(format!("parent directory for `{raw}` does not exist"));
            }
            Ok(RedirDest::File {
                target: RedirFileTarget::Host(p),
                append,
            })
        }
    }

    fn commit_redir_file(
        &self,
        target: &RedirFileTarget,
        append: bool,
        data: &[u8],
    ) -> Result<(), String> {
        match target {
            RedirFileTarget::Ext4(p) => {
                let mut vol = self.open_ext4()?;
                if append {
                    vol.append_file(p, data)?;
                } else {
                    vol.write_file(p, data)?;
                }
                Ok(())
            }
            RedirFileTarget::Host(p) => {
                if append {
                    OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(p)
                        .and_then(|mut f| f.write_all(data))
                        .map_err(|e| e.to_string())
                } else {
                    fs::write(p, data).map_err(|e| e.to_string())
                }
            }
        }
    }

    fn flush_superseded_redir(&self, prev: &RedirDest, other: &RedirDest) -> Result<(), String> {
        if let RedirDest::File { target, append } = prev {
            let still_held = matches!(other, RedirDest::File { target: ot, .. } if ot == target);
            if !still_held {
                self.commit_redir_file(target, *append, b"")?;
            }
        }
        Ok(())
    }

    fn write_redir_dest(
        &self,
        dest: &RedirDest,
        data: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<(), String> {
        match dest {
            RedirDest::ParentOut => {
                stdout.push_str(data);
                Ok(())
            }
            RedirDest::ParentErr => {
                stderr.push_str(data);
                Ok(())
            }
            RedirDest::DevNull => Ok(()),
            RedirDest::File { target, append } => {
                self.commit_redir_file(target, *append, data.as_bytes())
            }
        }
    }

    fn reload_services_if_mounted(&mut self) -> Result<(), String> {
        if self.has_ext4_root() {
            let vol = self.open_ext4()?;
            match vol.read_file(SERVICES_STATE_PATH) {
                Ok(raw) => {
                    let text = std::str::from_utf8(&raw)
                        .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: non-utf8: {e}"))?;
                    self.services = ServiceSupervisionState::decode(text)
                        .map_err(|e| format!("corrupt {SERVICES_STATE_PATH}: {e}"))?;
                }
                Err(e) if is_ext4_not_found(&e) => {}
                Err(e) => return Err(format!("read {SERVICES_STATE_PATH}: {e}")),
            }
            match vol.read_file(ZONES_STATE_PATH) {
                Ok(raw) => {
                    let text = std::str::from_utf8(&raw)
                        .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
                    self.zones = ZoneRegistryState::decode(text)
                        .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))?;
                }
                Err(e) if is_ext4_not_found(&e) => {}
                Err(e) => return Err(format!("read {ZONES_STATE_PATH}: {e}")),
            }
        }
        Ok(())
    }

    fn persist_services_if_mounted(&self) -> Result<(), String> {
        if self.has_ext4_root() {
            let mut vol = self.open_ext4()?;
            vol.mkdir_p("/var/lib/fos")?;
            vol.write_file(SERVICES_STATE_PATH, self.services.encode().as_bytes())?;
        }
        Ok(())
    }

    fn persist_zones_if_mounted(&self) -> Result<(), String> {
        if self.has_ext4_root() {
            let encoded = self.zones.encode()?;
            let mut vol = self.open_ext4()?;
            vol.mkdir_p("/var/lib/fos")?;
            vol.write_file(ZONES_STATE_PATH, encoded.as_bytes())?;
        }
        Ok(())
    }

    pub fn set_var(&mut self, name: &str, value: String) {
        self.vars.insert(name.to_string(), value);
    }

    pub fn set_local(&mut self, name: &str, value: Option<String>) {
        if let Some(scope) = self.local_scopes.last_mut() {
            scope
                .entry(name.to_string())
                .or_insert_with(|| self.vars.get(name).cloned());
        }
        if let Some(v) = value {
            self.vars.insert(name.to_string(), v);
        }
    }

    pub fn get_var(&self, name: &str) -> String {
        self.vars.get(name).cloned().unwrap_or_default()
    }

    pub fn eval_script(&mut self, script: &str) -> Result<ExecResult, String> {
        let ast = parse_script(script).map_err(|e| e.to_string())?;
        let mut stdout = String::new();
        let mut stderr = String::new();
        let code = self.eval_command(&ast, "", &mut stdout, &mut stderr);
        self.return_requested = None;
        self.last_status = code;
        Ok(ExecResult {
            exit_code: code,
            stdout,
            stderr,
            job_regions_closed: self.job_regions_closed,
            last_region_quiescent: self.last_region_quiescent,
        })
    }

    fn eval_command(
        &mut self,
        cmd: &Command,
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if let Some(code) = self.exit_requested {
            return code;
        }
        if let Some(code) = self.return_requested {
            return code;
        }
        match cmd {
            Command::List(items) => {
                let mut status = 0;
                for item in items {
                    status = self.eval_command(&item.cmd, stdin, stdout, stderr);
                    self.last_status = status;
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    if self.errexit && status != 0 {
                        break;
                    }
                }
                status
            }
            Command::AndOr { first, rest } => {
                let mut status = self.eval_command(first, stdin, stdout, stderr);
                self.last_status = status;
                for (op, rhs) in rest {
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    let should_run = match op {
                        AndOrOp::And => status == 0,
                        AndOrOp::Or => status != 0,
                    };
                    if should_run {
                        status = self.eval_command(rhs, stdin, stdout, stderr);
                        self.last_status = status;
                    }
                }
                status
            }
            Command::Pipeline { negated, stages } => {
                let region_id = self.next_region_id;
                self.next_region_id += 1;
                let mut region = JobRegion::new(
                    region_id,
                    JobBudget {
                        max_stages: stages.len().max(1) + 4,
                        max_pipes: stages.len() + 4,
                        max_memory_bytes: 64 * 1024 * 1024,
                        cancel_cleanup_steps: 64,
                    },
                );
                let plan: Vec<StageSpec> = (0..stages.len())
                    .map(|i| StageSpec {
                        name: format!("stage-{i}"),
                        memory_bytes: 64 * 1024,
                        reversibility: ReversibilityClass::R0Read,
                        warden_approved: true,
                        blocked_reader: false,
                        dry_run: false,
                    })
                    .collect();
                if let Err(e) = region.start_pipeline(&plan) {
                    stderr.push_str(&format!("fos-sh: pipeline admission failed: {e}\n"));
                    self.job_regions_closed += 1;
                    self.last_region_quiescent = region.assert_quiescent().is_ok();
                    return 126;
                }

                let mut cur_in = stdin.to_string();
                let mut codes = Vec::with_capacity(stages.len());
                let mut interrupted = false;
                for (idx, stage) in stages.iter().enumerate() {
                    let is_last = idx + 1 == stages.len();
                    let mut stage_out = String::new();
                    let piped = self.piped;
                    self.piped |= idx > 0;
                    let code = if is_last {
                        self.eval_command(stage, &cur_in, stdout, stderr)
                    } else {
                        self.eval_command(stage, &cur_in, &mut stage_out, stderr)
                    };
                    self.piped = piped;
                    if code == SIGINT_EXIT_CODE {
                        interrupted = true;
                    }
                    codes.push(code);
                    cur_in = stage_out;
                }
                let outcome = region.finish_pipeline(interrupted, &codes, self.pipefail);
                self.job_regions_closed += 1;
                self.last_region_quiescent = outcome.quiescent;
                let mut status = outcome.exit_code;
                if *negated {
                    status = if status == 0 { 1 } else { 0 };
                }
                self.last_status = status;
                status
            }
            Command::If {
                branches,
                else_branch,
            } => {
                let prev_errexit = self.errexit;
                for (cond, body) in branches {
                    self.errexit = false;
                    let c = self.eval_command(cond, stdin, stdout, stderr);
                    self.errexit = prev_errexit;
                    if let Some(code) = self.exit_requested.or(self.return_requested) {
                        return code;
                    }
                    if c == 0 {
                        let st = self.eval_command(body, stdin, stdout, stderr);
                        self.last_status = st;
                        return st;
                    }
                }
                if let Some(el) = else_branch {
                    let st = self.eval_command(el, stdin, stdout, stderr);
                    self.last_status = st;
                    st
                } else {
                    self.last_status = 0;
                    0
                }
            }
            Command::For { var, items, body } => {
                let mut expanded = Vec::new();
                for w in items {
                    expanded.extend(self.expand_word_to_fields(w, stderr));
                }
                let mut status = 0;
                for val in expanded {
                    self.set_var(var, val);
                    status = self.eval_command(body, stdin, stdout, stderr);
                    self.last_status = status;
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    if self.errexit && status != 0 {
                        break;
                    }
                }
                status
            }
            Command::While { cond, body } => {
                let mut status = 0;
                let mut guard = 0usize;
                let prev_errexit = self.errexit;
                while guard < 10_000 {
                    guard += 1;
                    self.errexit = false;
                    let c = self.eval_command(cond, stdin, stdout, stderr);
                    self.errexit = prev_errexit;
                    if let Some(code) = self.exit_requested.or(self.return_requested) {
                        return code;
                    }
                    if c != 0 {
                        break;
                    }
                    status = self.eval_command(body, stdin, stdout, stderr);
                    self.last_status = status;
                    if self.exit_requested.is_some() || self.return_requested.is_some() {
                        break;
                    }
                    if self.errexit && status != 0 {
                        break;
                    }
                }
                status
            }
            Command::FuncDef { name, body } => {
                self.functions.insert(name.clone(), (**body).clone());
                self.last_status = 0;
                0
            }
            Command::DoubleBracket(expr) => {
                let status = if self.eval_cond_ast(expr, stderr) {
                    0
                } else {
                    1
                };
                self.last_status = status;
                status
            }
            Command::Simple {
                assignments,
                argv,
                redirects,
            } => {
                let mut expanded_argv = Vec::new();
                for w in argv {
                    expanded_argv.extend(self.expand_word_to_fields(w, stderr));
                }
                if expanded_argv.is_empty() {
                    self.last_status = 0;
                    for asgn in assignments {
                        let val = self.expand_word_single(&asgn.value, stderr);
                        self.set_var(&asgn.name, val);
                    }
                    for r in redirects {
                        let target = self.expand_word_single(&r.target, stderr);
                        let res = match r.kind {
                            RedirectKind::StdinRead => self.fs_read_string(&target).map(|_| ()),
                            RedirectKind::StdoutTrunc | RedirectKind::StderrTrunc => self
                                .validate_redir_target(&target, false)
                                .and_then(|d| match d {
                                    RedirDest::File { target: t, append } => {
                                        self.commit_redir_file(&t, append, b"")
                                    }
                                    _ => Ok(()),
                                }),
                            RedirectKind::StdoutAppend | RedirectKind::StderrAppend => self
                                .validate_redir_target(&target, true)
                                .and_then(|d| match d {
                                    RedirDest::File { target: t, append } => {
                                        self.commit_redir_file(&t, append, b"")
                                    }
                                    _ => Ok(()),
                                }),
                            RedirectKind::StderrToStdout => Ok(()),
                        };
                        if let Err(e) = res {
                            stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                            self.last_status = 1;
                            return 1;
                        }
                    }
                    return self.last_status;
                }

                // Scoped temp env assignments for this command
                let mut saved_vars = Vec::new();
                for asgn in assignments {
                    let val = self.expand_word_single(&asgn.value, stderr);
                    let prev = self.vars.insert(asgn.name.clone(), val);
                    saved_vars.push((asgn.name.clone(), prev));
                }

                let mut local_in = stdin.to_string();
                let mut local_out = String::new();
                let mut local_err = String::new();
                let mut fd1 = RedirDest::ParentOut;
                let mut fd2 = RedirDest::ParentErr;

                for r in redirects {
                    let target = self.expand_word_single(&r.target, stderr);
                    match r.kind {
                        RedirectKind::StdinRead => match self.fs_read_string(&target) {
                            Ok(s) => local_in = s,
                            Err(e) => {
                                stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                                restore_vars(&mut self.vars, saved_vars);
                                self.last_status = 1;
                                return 1;
                            }
                        },
                        RedirectKind::StdoutTrunc | RedirectKind::StdoutAppend => {
                            let append = matches!(r.kind, RedirectKind::StdoutAppend);
                            let res = self
                                .flush_superseded_redir(&fd1, &fd2)
                                .and_then(|()| self.validate_redir_target(&target, append));
                            match res {
                                Ok(dest) => fd1 = dest,
                                Err(e) => {
                                    stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                                    restore_vars(&mut self.vars, saved_vars);
                                    self.last_status = 1;
                                    return 1;
                                }
                            }
                        }
                        RedirectKind::StderrToStdout => {
                            if let Err(e) = self.flush_superseded_redir(&fd2, &fd1) {
                                stderr.push_str(&format!("fos-sh: redirect failed: {e}\n"));
                                restore_vars(&mut self.vars, saved_vars);
                                self.last_status = 1;
                                return 1;
                            }
                            fd2 = fd1.clone();
                        }
                        RedirectKind::StderrTrunc | RedirectKind::StderrAppend => {
                            let append = matches!(r.kind, RedirectKind::StderrAppend);
                            let res = self
                                .flush_superseded_redir(&fd2, &fd1)
                                .and_then(|()| self.validate_redir_target(&target, append));
                            match res {
                                Ok(dest) => fd2 = dest,
                                Err(e) => {
                                    stderr.push_str(&format!("fos-sh: {target}: {e}\n"));
                                    restore_vars(&mut self.vars, saved_vars);
                                    self.last_status = 1;
                                    return 1;
                                }
                            }
                        }
                    }
                }

                let cmd_name = expanded_argv[0].as_str();
                let args = &expanded_argv[1..];
                let piped = self.piped;
                let mut kinds = redirects.iter().map(|r| &r.kind);
                self.piped |= kinds.any(|kind| matches!(kind, RedirectKind::StdinRead));
                let mut status = self.dispatch_command(
                    cmd_name,
                    args,
                    &local_in,
                    &mut local_out,
                    &mut local_err,
                );
                self.piped = piped;

                restore_vars(&mut self.vars, saved_vars);

                if let (
                    RedirDest::File {
                        target: t1,
                        append: a1,
                    },
                    RedirDest::File { target: t2, .. },
                ) = (&fd1, &fd2)
                    && t1 == t2
                {
                    local_out.push_str(&local_err);
                    if let Err(e) = self.commit_redir_file(t1, *a1, local_out.as_bytes()) {
                        stderr.push_str(&format!("fos-sh: redirect write failed: {e}\n"));
                        status = 1;
                    }
                } else {
                    if let Err(e) = self.write_redir_dest(&fd1, &local_out, stdout, stderr) {
                        stderr.push_str(&format!("fos-sh: redirect write failed: {e}\n"));
                        status = 1;
                    }
                    if let Err(e) = self.write_redir_dest(&fd2, &local_err, stdout, stderr) {
                        stderr.push_str(&format!("fos-sh: redirect write failed: {e}\n"));
                        status = 1;
                    }
                }
                self.last_status = status;
                status
            }
        }
    }

    fn dispatch_command(
        &mut self,
        cmd_name: &str,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if let Some(body) = self.functions.get(cmd_name).cloned() {
            if self.call_depth >= MAX_CALL_DEPTH {
                stderr.push_str(&format!(
                    "fos-sh: {cmd_name}: maximum call depth ({MAX_CALL_DEPTH}) exceeded\n"
                ));
                self.last_status = 1;
                return 1;
            }
            self.call_depth += 1;
            let prev_pos = std::mem::replace(&mut self.positional, args.to_vec());
            self.local_scopes.push(BTreeMap::new());
            let mut status = self.eval_command(&body, stdin, stdout, stderr);
            if let Some(ret) = self.return_requested.take() {
                status = ret;
            }
            if let Some(scope) = self.local_scopes.pop() {
                for (k, prev) in scope {
                    match prev {
                        Some(v) => {
                            self.vars.insert(k, v);
                        }
                        None => {
                            self.vars.remove(&k);
                        }
                    }
                }
            }
            self.positional = prev_pos;
            self.call_depth -= 1;
            return status;
        }

        match cmd_name {
            "true" | ":" => 0,
            "false" => 1,
            "echo" => {
                let mut no_nl = false;
                let mut start = 0;
                if args.first().map(String::as_str) == Some("-n") {
                    no_nl = true;
                    start = 1;
                }
                stdout.push_str(&args[start..].join(" "));
                if !no_nl {
                    stdout.push('\n');
                }
                0
            }
            "printf" => builtin_printf(args, stdout, stderr),
            "export" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.set_var(k, v.to_string());
                    }
                }
                0
            }
            "local" => {
                for a in args {
                    if let Some((k, v)) = a.split_once('=') {
                        self.set_local(k, Some(v.to_string()));
                    } else {
                        self.set_local(a, None);
                    }
                }
                0
            }
            "set" => {
                let mut i = 0;
                while i < args.len() {
                    match args[i].as_str() {
                        "-e" => self.errexit = true,
                        "+e" => self.errexit = false,
                        "-o" if args.get(i + 1).map(String::as_str) == Some("pipefail") => {
                            self.pipefail = true;
                            i += 1;
                        }
                        "+o" if args.get(i + 1).map(String::as_str) == Some("pipefail") => {
                            self.pipefail = false;
                            i += 1;
                        }
                        _ => {}
                    }
                    i += 1;
                }
                0
            }
            "exit" => {
                let code = match args.first() {
                    Some(raw) => match raw.parse::<i32>() {
                        Ok(n) => n.rem_euclid(256),
                        Err(_) => {
                            stderr.push_str(&format!(
                                "fos-sh: exit: {raw}: numeric argument required\n"
                            ));
                            2
                        }
                    },
                    None => self.last_status.rem_euclid(256),
                };
                self.exit_requested = Some(code);
                code
            }
            "return" => {
                if self.call_depth == 0 {
                    stderr.push_str("fos-sh: return: can only 'return' from a function\n");
                    return 2;
                }
                let code = match args.first() {
                    Some(raw) => match raw.parse::<i32>() {
                        Ok(n) => n.rem_euclid(256),
                        Err(_) => {
                            stderr.push_str(&format!(
                                "fos-sh: return: {raw}: numeric argument required\n"
                            ));
                            2
                        }
                    },
                    None => self.last_status.rem_euclid(256),
                };
                self.return_requested = Some(code);
                code
            }
            "test" | "[" => {
                let slice = if cmd_name == "[" {
                    if args.last().map(String::as_str) != Some("]") {
                        stderr.push_str("fos-sh: [: missing ']'\n");
                        return 2;
                    }
                    &args[..args.len() - 1]
                } else {
                    args
                };
                self.eval_posix_test(slice, stderr)
            }
            "pwd" => {
                if self.has_ext4_root()
                    || self.zone_host_root.is_some()
                    || self.zone_jail_root.is_some()
                {
                    stdout.push_str(&self.cwd);
                    stdout.push('\n');
                    0
                } else {
                    match std::env::current_dir() {
                        Ok(p) => {
                            stdout.push_str(&p.display().to_string());
                            stdout.push('\n');
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("pwd: {e}\n"));
                            1
                        }
                    }
                }
            }
            "cd" => self.builtin_cd(args, stderr),
            "ls" => self.builtin_ls(args, stdout, stderr),
            "mkdir" => self.builtin_mkdir(args, stderr),
            "rm" => self.builtin_rm(args, stderr),
            "rmdir" => self.builtin_rmdir(args, stderr),
            "touch" => self.builtin_touch(args, stderr),
            "cp" => self.builtin_cp(args, stderr),
            "mv" => self.builtin_mv(args, stderr),
            "head" => self.builtin_head_tail(args, stdin, stdout, stderr, true),
            "tail" => self.builtin_head_tail(args, stdin, stdout, stderr, false),
            "stat" => self.builtin_stat(args, stdout, stderr),
            "fos" => {
                self.given = self.piped.then(|| stdin.to_owned());
                self.builtin_fos(args, stdout, stderr)
            }
            "cat" => {
                if args.is_empty() {
                    stdout.push_str(stdin);
                    0
                } else {
                    for p in args {
                        match self.fs_read_string(p) {
                            Ok(s) => stdout.push_str(&s),
                            Err(e) => {
                                stderr.push_str(&format!("cat: {p}: {e}\n"));
                                return 1;
                            }
                        }
                    }
                    0
                }
            }
            "wc" => self.builtin_wc(args, stdin, stdout, stderr),
            "tr" => builtin_tr(args, stdin, stdout),
            "grep" => self.builtin_grep(args, stdin, stdout, stderr),
            "sort" => self.builtin_sort(args, stdin, stdout, stderr),
            "uniq" => self.builtin_uniq(args, stdin, stdout, stderr),
            "cut" => self.builtin_cut(args, stdin, stdout, stderr),
            "sha256sum" => self.builtin_sha256sum(args, stdin, stdout, stderr),
            "find" => self.builtin_find(args, stdout, stderr),
            "disown" => {
                stderr.push_str(
                    "fos-sh: disown is forbidden (§26.4); use `fos run --persist` instead\n",
                );
                2
            }
            _ => {
                stderr.push_str(&format!("fos-sh: {cmd_name}: command not found\n"));
                127
            }
        }
    }

    pub fn expand_word_single(&mut self, word: &Word, stderr: &mut String) -> String {
        let mut out = String::new();
        for part in &word.parts {
            match part {
                WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
                WordPart::DoubleQuoted(inner) => {
                    for ip in inner {
                        self.expand_part_into(ip, &mut out, stderr);
                    }
                }
                other => self.expand_part_into(other, &mut out, stderr),
            }
        }
        out
    }

    /// Expand a shell word into 0, 1, or N fields preserving exact POSIX quote & IFS rules:
    /// - Quoted parts (`'...'`, `"..."`) NEVER split on IFS and keep empty words (`""`).
    /// - Unquoted `$VAR` and `$(...)` split on IFS whitespace characters.
    pub fn expand_word_to_fields(&mut self, word: &Word, stderr: &mut String) -> Vec<String> {
        let ifs = self.get_var("IFS");
        let ifs_chars: Vec<char> = if ifs.is_empty() {
            Vec::new()
        } else {
            ifs.chars().collect()
        };

        let mut fields: Vec<String> = Vec::new();
        let mut current = String::new();
        let mut has_token = false;

        for part in &word.parts {
            match part {
                WordPart::Literal(s) => {
                    current.push_str(s);
                    has_token = true;
                }
                WordPart::SingleQuoted(s) => {
                    current.push_str(s);
                    has_token = true;
                }
                WordPart::DoubleQuoted(inner) => {
                    has_token = true;
                    for ip in inner {
                        self.expand_part_into(ip, &mut current, stderr);
                    }
                }
                WordPart::Var(_) | WordPart::SpecialVar(_) | WordPart::CmdSubst(_) => {
                    let mut val = String::new();
                    self.expand_part_into(part, &mut val, stderr);
                    if ifs_chars.is_empty() {
                        if !val.is_empty() {
                            current.push_str(&val);
                            has_token = true;
                        }
                    } else {
                        for ch in val.chars() {
                            if ifs_chars.contains(&ch) {
                                if has_token {
                                    fields.push(std::mem::take(&mut current));
                                    has_token = false;
                                }
                            } else {
                                current.push(ch);
                                has_token = true;
                            }
                        }
                    }
                }
            }
        }
        if has_token {
            fields.push(current);
        }
        fields
    }

    fn expand_part_into(&mut self, part: &WordPart, out: &mut String, stderr: &mut String) {
        match part {
            WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
            WordPart::DoubleQuoted(inner) => {
                for ip in inner {
                    self.expand_part_into(ip, out, stderr);
                }
            }
            WordPart::Var(name) => out.push_str(&self.get_var(name)),
            WordPart::SpecialVar(ch) => match ch {
                '?' => out.push_str(&self.last_status.to_string()),
                '#' => out.push_str(&self.positional.len().to_string()),
                '@' | '*' => out.push_str(&self.positional.join(" ")),
                '1'..='9' => {
                    let idx = (*ch as usize) - ('1' as usize);
                    if let Some(v) = self.positional.get(idx) {
                        out.push_str(v);
                    }
                }
                _ => {}
            },
            WordPart::CmdSubst(script) => {
                if self.call_depth >= MAX_CALL_DEPTH {
                    stderr.push_str(&format!(
                        "fos-sh: maximum call depth ({MAX_CALL_DEPTH}) exceeded\n"
                    ));
                    self.last_status = 1;
                    return;
                }
                // Command substitution runs in an isolated subshell state so side effects
                // don't mutate the parent shell's variables, and strips trailing '\n' per POSIX.
                let mut sub = self.clone();
                sub.call_depth = self.call_depth + 1;
                sub.job_regions_closed = 0;
                sub.exit_requested = None;
                sub.return_requested = None;
                match sub.eval_script(script) {
                    Ok(res) => {
                        stderr.push_str(&res.stderr);
                        self.last_status = res.exit_code;
                        self.job_regions_closed = self
                            .job_regions_closed
                            .saturating_add(res.job_regions_closed);
                        out.push_str(res.stdout.trim_end_matches('\n'));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos-sh: substitution parse error: {e}\n"));
                        self.last_status = 2;
                    }
                }
            }
        }
    }

    fn eval_cond_unary(&self, op: &str, arg: &str) -> Option<bool> {
        match op {
            "-n" => Some(!arg.is_empty()),
            "-z" => Some(arg.is_empty()),
            "-e" | "-f" | "-d" | "-s" => {
                let matched = if self.has_ext4_root() {
                    let Ok(resolved) = self.resolve_ext4_path_checked(arg) else {
                        return Some(false);
                    };
                    match self
                        .open_ext4()
                        .and_then(|v| v.stat(&resolved).map_err(|e| e.to_string()))
                    {
                        Ok(st) => match op {
                            "-e" => true,
                            "-f" => st.kind == EntryKind::File,
                            "-d" => st.kind == EntryKind::Directory,
                            "-s" => st.size > 0,
                            _ => false,
                        },
                        Err(_) => false,
                    }
                } else if self.zone_host_root.is_some() {
                    let Ok(resolved) = self.resolve_host_zone_path(arg) else {
                        return Some(false);
                    };
                    match fs::metadata(&resolved) {
                        Ok(m) => match op {
                            "-e" => true,
                            "-f" => m.is_file(),
                            "-d" => m.is_dir(),
                            "-s" => m.len() > 0,
                            _ => false,
                        },
                        Err(_) => false,
                    }
                } else if self.zone_jail_root.is_some() {
                    false
                } else {
                    match fs::metadata(arg) {
                        Ok(m) => match op {
                            "-e" => true,
                            "-f" => m.is_file(),
                            "-d" => m.is_dir(),
                            "-s" => m.len() > 0,
                            _ => false,
                        },
                        Err(_) => false,
                    }
                };
                Some(matched)
            }
            _ => None,
        }
    }

    fn eval_cond_binary(a: &str, op: &str, b: &str) -> Option<bool> {
        match op {
            "=" | "==" => Some(a == b),
            "!=" => Some(a != b),
            "-eq" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x == y)),
            "-ne" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x != y)),
            "-lt" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x < y)),
            "-le" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x <= y)),
            "-gt" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x > y)),
            "-ge" => Some(parse_int_pair(a, b).is_some_and(|(x, y)| x >= y)),
            _ => None,
        }
    }

    fn eval_cond_ast(&mut self, expr: &CondExpr, stderr: &mut String) -> bool {
        self.eval_cond_ast_depth(expr, stderr, 0)
    }

    fn eval_cond_ast_depth(&mut self, expr: &CondExpr, stderr: &mut String, depth: usize) -> bool {
        if depth > MAX_CALL_DEPTH {
            stderr.push_str("fos-sh: [[: conditional nesting depth exceeded\n");
            return false;
        }
        match expr {
            CondExpr::Or(lhs, rhs) => {
                self.eval_cond_ast_depth(lhs, stderr, depth + 1)
                    || self.eval_cond_ast_depth(rhs, stderr, depth + 1)
            }
            CondExpr::And(lhs, rhs) => {
                self.eval_cond_ast_depth(lhs, stderr, depth + 1)
                    && self.eval_cond_ast_depth(rhs, stderr, depth + 1)
            }
            CondExpr::Not(inner) => !self.eval_cond_ast_depth(inner, stderr, depth + 1),
            CondExpr::Unary { op, arg } => {
                let val = self.expand_word_single(arg, stderr);
                self.eval_cond_unary(op, &val).unwrap_or(false)
            }
            CondExpr::Binary { lhs, op, rhs } => {
                let a = self.expand_word_single(lhs, stderr);
                let b = self.expand_word_single(rhs, stderr);
                Self::eval_cond_binary(&a, op, &b).unwrap_or(false)
            }
            CondExpr::NonEmpty(word) => !self.expand_word_single(word, stderr).is_empty(),
        }
    }

    /// Evaluate POSIX `test`/`[` arguments using standard 0/1/2/3/4-arg precedence:
    /// no splitting on `"&&"`/`"||"`, binary 3-arg operators win before leading `"!"`,
    /// and repeated leading `"!"` is peeled iteratively with a strict bound.
    fn eval_posix_test(&self, mut args: &[String], stderr: &mut String) -> i32 {
        let mut invert = false;
        let mut negations = 0usize;
        loop {
            match args {
                [] => return if invert { 0 } else { 1 },
                [a] => {
                    let res = !a.is_empty();
                    return if res ^ invert { 0 } else { 1 };
                }
                [op, a] => {
                    if op == "!" {
                        let res = a.is_empty();
                        return if res ^ invert { 0 } else { 1 };
                    }
                    if let Some(res) = self.eval_cond_unary(op, a) {
                        return if res ^ invert { 0 } else { 1 };
                    }
                    stderr.push_str(&format!("fos-sh: test: unknown unary operator `{op}`\n"));
                    return 2;
                }
                [a, op, b] => {
                    if let Some(res) = Self::eval_cond_binary(a, op, b) {
                        return if res ^ invert { 0 } else { 1 };
                    }
                    if a == "!" {
                        invert = !invert;
                        negations += 1;
                        if negations > MAX_CALL_DEPTH {
                            stderr.push_str("fos-sh: test: negation depth exceeded\n");
                            return 2;
                        }
                        args = &args[1..];
                        continue;
                    }
                    stderr.push_str(&format!("fos-sh: test: unknown binary operator `{op}`\n"));
                    return 2;
                }
                [first, ..] if first == "!" => {
                    invert = !invert;
                    negations += 1;
                    if negations > MAX_CALL_DEPTH {
                        stderr.push_str("fos-sh: test: negation depth exceeded\n");
                        return 2;
                    }
                    args = &args[1..];
                }
                _ => {
                    stderr.push_str("fos-sh: test: too many arguments\n");
                    return 2;
                }
            }
        }
    }

    fn builtin_cd(&mut self, args: &[String], stderr: &mut String) -> i32 {
        let target = args.first().cloned().unwrap_or_else(|| {
            let h = self.get_var("HOME");
            if h.is_empty() { "/".to_string() } else { h }
        });
        if self.has_ext4_root() {
            let (logical, resolved) = match self.resolve_logical_and_physical(&target) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    return 1;
                }
            };
            match self
                .open_ext4()
                .and_then(|v| v.stat(&resolved).map_err(|e| e.to_string()))
            {
                Ok(st) if st.kind == EntryKind::Directory => {
                    self.cwd = logical.clone();
                    self.set_var("PWD", logical);
                    0
                }
                Ok(_) => {
                    stderr.push_str(&format!("cd: {target}: not a directory\n"));
                    1
                }
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    1
                }
            }
        } else if self.zone_host_root.is_some() {
            let (logical, _) = match self.resolve_logical_and_physical(&target) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    return 1;
                }
            };
            let phys = match self.resolve_host_zone_path(&target) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("cd: {target}: {e}\n"));
                    return 1;
                }
            };
            if phys.is_dir() {
                self.cwd = logical.clone();
                self.set_var("PWD", logical);
                0
            } else {
                stderr.push_str(&format!("cd: {target}: not a directory\n"));
                1
            }
        } else if let Err(e) = self.check_host_fs_allowed() {
            stderr.push_str(&format!("cd: {target}: {e}\n"));
            1
        } else if let Err(e) = std::env::set_current_dir(&target) {
            stderr.push_str(&format!("cd: {target}: {e}\n"));
            1
        } else {
            if let Ok(p) = std::env::current_dir() {
                self.set_var("PWD", p.display().to_string());
            }
            0
        }
    }

    fn builtin_ls(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        let long = args.iter().any(|a| a == "-l" || a == "-la" || a == "-al");
        let targets: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        let paths = if targets.is_empty() {
            vec!["."]
        } else {
            targets
        };
        for p in paths {
            if self.has_ext4_root() {
                let resolved = match self.resolve_ext4_path_checked(p) {
                    Ok(r) => r,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                let vol = match self.open_ext4() {
                    Ok(v) => v,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                let st = match vol.stat(&resolved) {
                    Ok(s) => s,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                };
                if st.kind == EntryKind::File {
                    if long {
                        stdout.push_str(&format!("- {:>6} {}\n", st.size, p));
                    } else {
                        stdout.push_str(&format!("{p}\n"));
                    }
                    continue;
                }
                match vol.list_dir(&resolved) {
                    Ok(entries) => {
                        for e in entries {
                            if long {
                                let child_path = if resolved == "/" {
                                    format!("/{}", e.name)
                                } else {
                                    format!("{resolved}/{}", e.name)
                                };
                                let cst = vol.stat(&child_path).ok();
                                let kind_ch = if e.kind == EntryKind::Directory {
                                    'd'
                                } else {
                                    '-'
                                };
                                let sz = cst.map(|s| s.size).unwrap_or(0);
                                stdout.push_str(&format!("{kind_ch} {:>6} {}\n", sz, e.name));
                            } else {
                                stdout.push_str(&format!("{}\n", e.name));
                            }
                        }
                    }
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                }
            } else {
                let target_path = if self.zone_host_root.is_some() {
                    match self.resolve_host_zone_path(p) {
                        Ok(hp) => hp,
                        Err(e) => {
                            stderr.push_str(&format!("ls: {p}: {e}\n"));
                            return 1;
                        }
                    }
                } else {
                    if let Err(e) = self.check_host_fs_allowed() {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                    PathBuf::from(p)
                };
                match fs::metadata(&target_path) {
                    Ok(m) if m.is_file() => {
                        if long {
                            stdout.push_str(&format!("- {:>6} {p}\n", m.len()));
                        } else {
                            stdout.push_str(&format!("{p}\n"));
                        }
                    }
                    Ok(_) => match fs::read_dir(&target_path) {
                        Ok(rd) => {
                            let mut entries: Vec<(String, bool, u64)> = rd
                                .filter_map(Result::ok)
                                .map(|e| {
                                    let name = e.file_name().to_string_lossy().to_string();
                                    let meta = if self.zone_host_root.is_some() {
                                        let sym = fs::symlink_metadata(e.path()).ok();
                                        if sym.as_ref().is_some_and(|m| m.file_type().is_symlink())
                                        {
                                            let child_rel = if p == "." || p.is_empty() {
                                                name.clone()
                                            } else if p == "/" {
                                                format!("/{name}")
                                            } else {
                                                format!("{}/{name}", p.trim_end_matches('/'))
                                            };
                                            self.resolve_host_zone_path(&child_rel)
                                                .ok()
                                                .and_then(|hp| fs::metadata(hp).ok())
                                                .or(sym)
                                        } else {
                                            sym
                                        }
                                    } else {
                                        e.metadata().ok()
                                    };
                                    let is_dir = meta.as_ref().is_some_and(|m| m.is_dir());
                                    let len = meta.as_ref().map_or(0, |m| m.len());
                                    (name, is_dir, len)
                                })
                                .collect();
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            for (name, is_dir, len) in entries {
                                if long {
                                    let kind_ch = if is_dir { 'd' } else { '-' };
                                    stdout.push_str(&format!("{kind_ch} {:>6} {name}\n", len));
                                } else {
                                    stdout.push_str(&format!("{name}\n"));
                                }
                            }
                        }
                        Err(e) => {
                            stderr.push_str(&format!("ls: {p}: {e}\n"));
                            return 1;
                        }
                    },
                    Err(e) => {
                        stderr.push_str(&format!("ls: {p}: {e}\n"));
                        return 1;
                    }
                }
            }
        }
        0
    }

    fn builtin_mkdir(&self, args: &[String], stderr: &mut String) -> i32 {
        let parents = args.iter().any(|a| a == "-p");
        let dirs: Vec<&str> = args
            .iter()
            .filter(|a| !a.starts_with('-'))
            .map(String::as_str)
            .collect();
        if dirs.is_empty() {
            stderr.push_str("mkdir: missing operand\n");
            return 1;
        }
        for d in dirs {
            let res = self.check_zone_writable().and_then(|()| {
                if self.has_ext4_root() {
                    let resolved = self.resolve_ext4_path_checked(d)?;
                    self.open_ext4().and_then(|mut vol| {
                        let r = if parents {
                            vol.mkdir_p(&resolved)
                        } else {
                            vol.mkdir(&resolved)
                        };
                        r.map(|_| ())
                    })
                } else if self.zone_host_root.is_some() {
                    let hp = self.resolve_host_zone_path(d)?;
                    if parents {
                        fs::create_dir_all(&hp).map_err(|e| e.to_string())
                    } else {
                        fs::create_dir(&hp).map_err(|e| e.to_string())
                    }
                } else {
                    self.check_host_fs_allowed()?;
                    if parents {
                        fs::create_dir_all(d).map_err(|e| e.to_string())
                    } else {
                        fs::create_dir(d).map_err(|e| e.to_string())
                    }
                }
            });
            if let Err(e) = res {
                stderr.push_str(&format!("mkdir: {d}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_rm(&self, args: &[String], stderr: &mut String) -> i32 {
        let mut force = false;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'f' => force = true,
                        other => {
                            stderr.push_str(&format!("rm: unsupported option `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                files.push(a.as_str());
            }
        }
        if files.is_empty() {
            if force {
                return 0;
            }
            stderr.push_str("rm: missing operand\n");
            return 1;
        }
        for f in files {
            if let Err(e) = self.check_zone_writable() {
                stderr.push_str(&format!("rm: {f}: {e}\n"));
                return 1;
            }
            let res: Result<(), (bool, String)> = if self.has_ext4_root() {
                let (logical, resolved) = match self.resolve_logical_and_physical(f) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("rm: {f}: {e}\n"));
                        return 1;
                    }
                };
                if self.zone_jail_root.is_some() && logical == "/" {
                    stderr.push_str(&format!(
                        "rm: {f}: PERMISSION_DENIED: refusing to modify zone root `/`\n"
                    ));
                    return 1;
                }
                self.open_ext4()
                    .and_then(|mut vol| vol.unlink(&resolved))
                    .map_err(|e| (is_ext4_not_found(&e), e))
            } else if self.zone_host_root.is_some() {
                let hp = match self.resolve_host_zone_entry_path(f, false) {
                    Ok(p) => p,
                    Err(e) => {
                        stderr.push_str(&format!("rm: {f}: {e}\n"));
                        return 1;
                    }
                };
                fs::remove_file(&hp)
                    .map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, e.to_string()))
            } else {
                if let Err(e) = self.check_host_fs_allowed() {
                    stderr.push_str(&format!("rm: {f}: {e}\n"));
                    return 1;
                }
                fs::remove_file(f)
                    .map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, e.to_string()))
            };
            if let Err((is_missing, e)) = res
                && !(force && is_missing)
            {
                stderr.push_str(&format!("rm: {f}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_rmdir(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("rmdir: missing operand\n");
            return 1;
        }
        for d in args {
            let res = self.check_zone_writable().and_then(|()| {
                if self.has_ext4_root() {
                    let (logical, resolved) = self.resolve_logical_and_physical(d)?;
                    if self.zone_jail_root.is_some() && logical == "/" {
                        return Err("PERMISSION_DENIED: refusing to modify zone root `/`".into());
                    }
                    self.open_ext4().and_then(|mut vol| vol.rmdir(&resolved))
                } else if self.zone_host_root.is_some() {
                    let hp = self.resolve_host_zone_entry_path(d, false)?;
                    fs::remove_dir(&hp).map_err(|e| e.to_string())
                } else {
                    self.check_host_fs_allowed()?;
                    fs::remove_dir(d).map_err(|e| e.to_string())
                }
            });
            if let Err(e) = res {
                stderr.push_str(&format!("rmdir: {d}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_touch(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("touch: missing operand\n");
            return 1;
        }
        for f in args {
            if let Err(e) = self.check_zone_writable() {
                stderr.push_str(&format!("touch: {f}: {e}\n"));
                return 1;
            }
            let res = if self.has_ext4_root() {
                self.resolve_ext4_path_checked(f).and_then(|p| {
                    let mut vol = self.open_ext4()?;
                    match vol.stat(&p) {
                        Ok(_) => Ok(()),
                        Err(e) if e.contains("not found") || e.contains("NOT_FOUND") => {
                            vol.write_file(&p, b"").map(|_| ())
                        }
                        Err(e) => Err(e),
                    }
                })
            } else if self.zone_host_root.is_some() {
                self.resolve_host_zone_path(f)
                    .and_then(|p| match fs::symlink_metadata(&p) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            fs::write(&p, b"").map_err(|w| w.to_string())
                        }
                        Err(e) => Err(e.to_string()),
                    })
            } else {
                self.check_host_fs_allowed()
                    .and_then(|()| match fs::metadata(f) {
                        Ok(_) => Ok(()),
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            fs::write(f, b"").map_err(|w| w.to_string())
                        }
                        Err(e) => Err(e.to_string()),
                    })
            };
            if let Err(e) = res {
                stderr.push_str(&format!("touch: {f}: {e}\n"));
                return 1;
            }
        }
        0
    }

    fn builtin_cp(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.len() != 2 {
            stderr.push_str("usage: cp <src> <dst>\n");
            return 1;
        }
        let data = match self.fs_read_bytes(&args[0]) {
            Ok(b) => b,
            Err(e) => {
                stderr.push_str(&format!("cp: {}: {e}\n", args[0]));
                return 1;
            }
        };
        let mut dst = args[1].clone();
        if self.has_ext4_root() {
            let (src_log, _) = match self.resolve_logical_and_physical(&args[0]) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {e}\n", args[0]));
                    return 1;
                }
            };
            let (dst_log, dst_phys) = match self.resolve_logical_and_physical(&dst) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {dst}: {e}\n"));
                    return 1;
                }
            };
            if let Ok(vol) = self.open_ext4()
                && vol
                    .stat(&dst_phys)
                    .is_ok_and(|s| s.kind == EntryKind::Directory)
                && let Some(base) = src_log.rsplit('/').next()
            {
                dst = if dst_log == "/" {
                    format!("/{base}")
                } else {
                    format!("{dst_log}/{base}")
                };
            }
        } else if self.zone_host_root.is_some() {
            let (src_log, _) = match self.resolve_logical_and_physical(&args[0]) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {e}\n", args[0]));
                    return 1;
                }
            };
            let (dst_log, _) = match self.resolve_logical_and_physical(&dst) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {dst}: {e}\n"));
                    return 1;
                }
            };
            let dst_host = match self.resolve_host_zone_path(&dst) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("cp: {dst}: {e}\n"));
                    return 1;
                }
            };
            if dst_host.is_dir()
                && let Some(base) = src_log.rsplit('/').next().filter(|s| !s.is_empty())
            {
                dst = if dst_log == "/" {
                    format!("/{base}")
                } else {
                    format!("{dst_log}/{base}")
                };
            }
        } else if let Err(e) = self.check_host_fs_allowed() {
            stderr.push_str(&format!("cp: {dst}: {e}\n"));
            return 1;
        } else if Path::new(&dst).is_dir()
            && let Some(base) = Path::new(&args[0]).file_name()
        {
            dst = Path::new(&dst).join(base).display().to_string();
        }
        if let Err(e) = self.fs_write_bytes(&dst, &data) {
            stderr.push_str(&format!("cp: {dst}: {e}\n"));
            return 1;
        }
        0
    }

    fn builtin_mv(&self, args: &[String], stderr: &mut String) -> i32 {
        if args.len() != 2 {
            stderr.push_str("usage: mv <src> <dst>\n");
            return 1;
        }
        let res = self.check_zone_writable().and_then(|()| {
            if self.has_ext4_root() {
                let (src_log, src) = self.resolve_logical_and_physical(&args[0])?;
                let (dst_log, mut dst) = self.resolve_logical_and_physical(&args[1])?;
                if self.zone_jail_root.is_some() && src_log == "/" {
                    return Err("PERMISSION_DENIED: refusing to modify zone root `/`".into());
                }
                self.open_ext4().and_then(|mut vol| {
                    let dst_is_dir = vol.stat(&dst).is_ok_and(|s| s.kind == EntryKind::Directory);
                    if dst_is_dir
                        && let Some(base) = src.rsplit('/').next().filter(|s| !s.is_empty())
                    {
                        dst = if dst == "/" {
                            format!("/{base}")
                        } else {
                            format!("{dst}/{base}")
                        };
                    } else if self.zone_jail_root.is_some() && dst_log == "/" {
                        return Err("PERMISSION_DENIED: refusing to modify zone root `/`".into());
                    }
                    vol.rename(&src, &dst).map_err(|e| e.to_string())
                })
            } else if self.zone_host_root.is_some() {
                let (src_log, _) = self.resolve_logical_and_physical(&args[0])?;
                let (dst_log, _) = self.resolve_logical_and_physical(&args[1])?;
                let src = self.resolve_host_zone_entry_path(&args[0], false)?;
                let dst = match self.resolve_host_zone_path(&args[1]) {
                    Ok(existing_dir) if existing_dir.is_dir() => {
                        if let Some(base) = src_log.rsplit('/').next().filter(|s| !s.is_empty()) {
                            let nested = if dst_log == "/" {
                                format!("/{base}")
                            } else {
                                format!("{dst_log}/{base}")
                            };
                            self.resolve_host_zone_entry_path(&nested, false)?
                        } else {
                            self.resolve_host_zone_entry_path(&args[1], false)?
                        }
                    }
                    Err(e) if e.contains("PERMISSION_DENIED") => return Err(e),
                    _ => self.resolve_host_zone_entry_path(&args[1], false)?,
                };
                fs::rename(&src, &dst).map_err(|e| e.to_string())
            } else {
                self.check_host_fs_allowed()?;
                let dst = if Path::new(&args[1]).is_dir()
                    && let Some(base) = Path::new(&args[0]).file_name()
                {
                    Path::new(&args[1]).join(base)
                } else {
                    PathBuf::from(&args[1])
                };
                fs::rename(&args[0], &dst).map_err(|e| e.to_string())
            }
        });
        if let Err(e) = res {
            stderr.push_str(&format!("mv: {e}\n"));
            return 1;
        }
        0
    }

    fn builtin_head_tail(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
        is_head: bool,
    ) -> i32 {
        let cmd = if is_head { "head" } else { "tail" };
        let mut count = 10usize;
        let mut from_start: Option<usize> = None;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            if !end_of_opts && args[i] == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            let raw_opt = if !end_of_opts && args[i] == "-n" {
                i += 1;
                args.get(i).map(String::as_str)
            } else if !end_of_opts && let Some(rest) = args[i].strip_prefix("-n") {
                Some(rest)
            } else if !end_of_opts && args[i].starts_with('-') && args[i] != "-" {
                stderr.push_str(&format!("{cmd}: unsupported option `{}`\n", args[i]));
                return 2;
            } else {
                files.push(args[i].as_str());
                i += 1;
                continue;
            };
            let Some(v) = raw_opt else {
                stderr.push_str("head/tail: invalid -n count\n");
                return 2;
            };
            if !is_head && let Some(plus) = v.strip_prefix('+') {
                let Ok(k) = plus.parse::<usize>() else {
                    stderr.push_str("head/tail: invalid -n count\n");
                    return 2;
                };
                from_start = Some(k.saturating_sub(1));
            } else {
                let Ok(n) = v.parse::<usize>() else {
                    stderr.push_str("head/tail: invalid -n count\n");
                    return 2;
                };
                count = n;
                from_start = None;
            }
            i += 1;
        }
        let text = match self.collect_text_inputs(&files, stdin, cmd, stderr) {
            Ok(s) => s,
            Err(c) => return c,
        };
        let lines: Vec<&str> = text.lines().collect();
        let selected: &[&str] = if is_head {
            &lines[..count.min(lines.len())]
        } else if let Some(skip) = from_start {
            &lines[skip.min(lines.len())..]
        } else {
            let start = lines.len().saturating_sub(count);
            &lines[start..]
        };
        for l in selected {
            stdout.push_str(l);
            stdout.push('\n');
        }
        0
    }

    fn builtin_stat(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        if args.is_empty() {
            stderr.push_str("stat: missing operand\n");
            return 1;
        }
        for p in args {
            if self.has_ext4_root() {
                let (logical, resolved) = match self.resolve_logical_and_physical(p) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                };
                match self
                    .open_ext4()
                    .and_then(|v| v.stat(&resolved).map_err(|e| e.to_string()))
                {
                    Ok(st) => {
                        let kind = match st.kind {
                            EntryKind::Directory => "dir",
                            EntryKind::File => "file",
                        };
                        stdout.push_str(&format!(
                            "path={logical} ino={} kind={kind} size={} links={} blocks_512={} extents={}\n",
                            st.ino, st.size, st.links, st.blocks_512, st.extent_count
                        ));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                }
            } else {
                let target_path = if self.zone_host_root.is_some() {
                    match self.resolve_host_zone_path(p) {
                        Ok(hp) => hp,
                        Err(e) => {
                            stderr.push_str(&format!("stat: {p}: {e}\n"));
                            return 1;
                        }
                    }
                } else {
                    if let Err(e) = self.check_host_fs_allowed() {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                    PathBuf::from(p)
                };
                match fs::metadata(&target_path) {
                    Ok(m) => {
                        let kind = if m.is_dir() { "dir" } else { "file" };
                        stdout.push_str(&format!("path={p} kind={kind} size={}\n", m.len()));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("stat: {p}: {e}\n"));
                        return 1;
                    }
                }
            }
        }
        0
    }

    fn builtin_fos(&mut self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        if self.zone_jail_root.is_some() || self.zone_host_root.is_some() {
            // Confined zones may use jail-scoped filesystem watches and subtree path leases
            // under their own zone-scoped `ffsd` activation (`FOS-INV-10`, `FOS-INV-18`,
            // `FOS-INV-50`), while every host control-plane subcommand stays fail-closed.
            return match args.first().map(String::as_str) {
                Some("watch") => self.builtin_fos_watch(&args[1..], stdout, stderr),
                Some("fs-lease") => self.builtin_fos_fs_lease(&args[1..], stdout, stderr),
                _ => {
                    stderr.push_str(
                        "PERMISSION_DENIED: host control plane unavailable inside confined zone\n",
                    );
                    DENIED
                }
            };
        }
        if let Err(e) = self.reload_services_if_mounted() {
            stderr.push_str(&format!("fos: state reload failed: {e}\n"));
            return INTERNAL;
        }
        let mut args = args.to_vec();
        self.approval = None;
        // What follows `--` belongs to a program in a zone.
        let mut ours = args.iter().take_while(|arg| *arg != "--");
        if let Some(at) = ours.position(|arg| arg == "--require-approval") {
            args.remove(at);
            if at == args.len() {
                stderr.push_str("fos: --require-approval requires the name of an approval\n");
                return 2;
            }
            self.approval = Some(args.remove(at));
        }
        let mut deadline = None;
        let mut ours = args.iter().take_while(|arg| *arg != "--");
        if let Some(at) = ours.position(|arg| arg == "--deadline") {
            deadline = args.get(at + 1).and_then(|said| Deadline::parse(said));
            if deadline.is_none() {
                stderr.push_str(&format!("fos: --deadline takes {}\n", Deadline::FORM));
                return 2;
            }
            args.drain(at..at + 2);
        }
        if let Some(client) = &mut self.plane_client {
            client.deadline = deadline.unwrap_or_default();
        } else if deadline.is_some() {
            stderr.push_str("fos: --deadline is for requests to a plane, and none is connected\n");
            return 2;
        }
        let Some((sub, rest)) = args.split_first() else {
            stderr.push_str(
                "usage: fos <situation|doctor|confinement|config|fsck|sync|service|zone|watch|fs-lease|mcp|image|approval|secret|op|atlas|budget|lease|edit|edit-status|undo|swarm|fork|fork-edit|compare|promote|discard> ...\n",
            );
            return 2;
        };
        match sub.as_str() {
            "situation" => {
                let want_json = rest.iter().any(|a| a == "--json");
                if want_json {
                    return match self.call_hosted_plane(
                        "operator",
                        "workspace.situation",
                        JsonVal::obj(vec![]),
                        true,
                        stdout,
                        stderr,
                    ) {
                        Ok(_) => 0,
                        Err(code) => code,
                    };
                }
                let ready = self
                    .services
                    .services
                    .values()
                    .filter(|s| s.state == "ready")
                    .count();
                let total = self.services.services.len();
                let zones_open = self
                    .zones
                    .zones
                    .values()
                    .filter(|z| z.state == "open")
                    .count();
                let zones_total = self.zones.zones.len();
                stdout.push_str("embedding=Hosted\n");
                if let Some(client) = &self.ffsd_client {
                    match client.fsck_validate() {
                        Ok((rep, durable_seq)) => stdout.push_str(&format!(
                            "root_fs=ffsd(unix:{},gen={},client={}) fsck=valid label={} durable_seq={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}\n",
                            client.sock_path().display(),
                            client.mount_gen(),
                            client.client_id(),
                            rep.volume_name,
                            durable_seq,
                            rep.free_blocks,
                            rep.block_count,
                            rep.free_inodes,
                            rep.inode_count,
                            rep.reachable_files,
                            rep.reachable_dirs
                        )),
                        Err(e) => stdout.push_str(&format!(
                            "root_fs=ffsd(unix:{},gen={},client={}) fsck=ERROR({e})\n",
                            client.sock_path().display(),
                            client.mount_gen(),
                            client.client_id()
                        )),
                    }
                } else if let Some(p) = self.ext4_root_path.as_deref() {
                    match Ext4Volume::open_file(p).and_then(|v| v.fsck_validate()) {
                        Ok(rep) => stdout.push_str(&format!(
                            "root_fs=ext4({}) fsck=valid label={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}\n",
                            p.display(),
                            rep.volume_name,
                            rep.free_blocks,
                            rep.block_count,
                            rep.free_inodes,
                            rep.inode_count,
                            rep.reachable_files,
                            rep.reachable_dirs
                        )),
                        Err(e) => stdout.push_str(&format!(
                            "root_fs=ext4({}) fsck=ERROR({e})\n",
                            p.display()
                        )),
                    }
                } else {
                    stdout.push_str("root_fs=host\n");
                }
                stdout.push_str(&format!(
                    "services_ready={ready}/{total} zones_open={zones_open}/{zones_total} job_regions_closed={} last_region_quiescent={} revoked_tokens={}\n",
                    self.job_regions_closed,
                    self.last_region_quiescent,
                    self.services.revoked_tokens.len() + self.zones.revoked_tokens.len()
                ));
                if self.plane_client.is_some() {
                    match self.call_hosted_plane(
                        "operator",
                        "workspace.situation",
                        JsonVal::obj(vec![]),
                        false,
                        stdout,
                        stderr,
                    ) {
                        Ok(rep) => {
                            let seq = rep
                                .data
                                .get("witness_head_seq")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let leases = rep
                                .data
                                .get("active_leases")
                                .and_then(JsonVal::as_array)
                                .map(<[JsonVal]>::len)
                                .unwrap_or(0);
                            let forks = rep
                                .data
                                .get("branches")
                                .and_then(JsonVal::as_array)
                                .map(<[JsonVal]>::len)
                                .unwrap_or(0);
                            let avail = rep
                                .data
                                .get("root_budget")
                                .and_then(|b| b.get("available"))
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let total_b = rep
                                .data
                                .get("root_budget")
                                .and_then(|b| b.get("total_grant"))
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let cut = rep
                                .data
                                .get("atlas_cut_digest")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            let cut_short = prefix_utf8(cut, 16);
                            stdout.push_str(&format!(
                                "plane=connected posture={} witness_head_seq={seq} active_leases={leases} active_forks={forks} budget={avail}/{total_b} atlas_cut={cut_short}\n",
                                rep.posture
                            ));
                            0
                        }
                        Err(code) => code,
                    }
                } else {
                    0
                }
            }
            "fsck" => {
                if let Some(client) = &self.ffsd_client {
                    match client.fsck_validate() {
                        Ok((rep, durable_seq)) => {
                            stdout.push_str(&format!(
                                "ext4_fsck=valid backend=ffsd mount_gen={} durable_seq={} label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                client.mount_gen(),
                                durable_seq,
                                rep.volume_name,
                                rep.block_count,
                                rep.free_blocks,
                                rep.inode_count,
                                rep.free_inodes,
                                rep.reachable_files,
                                rep.reachable_dirs
                            ));
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("fos fsck: failed: {e}\n"));
                            ffsd_exit(&e)
                        }
                    }
                } else if let Some(p) = self.ext4_root_path.as_deref() {
                    match Ext4Volume::open_file(p).and_then(|v| v.fsck_validate()) {
                        Ok(rep) => {
                            stdout.push_str(&format!(
                                "ext4_fsck=valid label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                rep.volume_name,
                                rep.block_count,
                                rep.free_blocks,
                                rep.inode_count,
                                rep.free_inodes,
                                rep.reachable_files,
                                rep.reachable_dirs
                            ));
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("fos fsck: failed: {e}\n"));
                            INTEGRITY
                        }
                    }
                } else {
                    stderr.push_str("fos fsck: no --root-image or --ffsd-sock ext4 mounted\n");
                    UNAVAILABLE
                }
            }
            "sync" => {
                if let Some(client) = &self.ffsd_client {
                    match client.sync() {
                        Ok(info) => {
                            stdout.push_str(&format!(
                                "ext4_sync=ok backend=ffsd mount_gen={} durable_seq={} valid={} free_blocks={} free_inodes={} files={} dirs={}\n",
                                info.mount_gen,
                                info.durable_seq,
                                info.valid,
                                info.free_blocks,
                                info.free_inodes,
                                info.files,
                                info.dirs
                            ));
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("fos sync: failed: {e}\n"));
                            ffsd_exit(&e)
                        }
                    }
                } else if let Some(p) = self.ext4_root_path.as_deref() {
                    match Ext4Volume::open_file(p).and_then(|v| v.fsck_validate()) {
                        Ok(rep) => {
                            stdout.push_str(&format!(
                                "ext4_sync=ok backend=image valid={} free_blocks={} free_inodes={} files={} dirs={}\n",
                                rep.valid,
                                rep.free_blocks,
                                rep.free_inodes,
                                rep.reachable_files,
                                rep.reachable_dirs
                            ));
                            0
                        }
                        Err(e) => {
                            stderr.push_str(&format!("fos sync: failed: {e}\n"));
                            INTEGRITY
                        }
                    }
                } else {
                    stderr.push_str("fos sync: no --root-image or --ffsd-sock ext4 mounted\n");
                    UNAVAILABLE
                }
            }
            "service" => {
                if self.plane_client.is_some() {
                    return self.builtin_fos_service_plane(rest, stdout, stderr);
                }
                let Some((action, sargs)) = rest.split_first() else {
                    stderr.push_str(
                        "usage: fos service <list|status|token|start|stop|fault|restart|check-auth> [args...]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => {
                        for rec in self.services.services.values() {
                            let tok = rec.active_token.as_deref().unwrap_or("-");
                            stdout.push_str(&format!(
                                "{} state={} region={} gen={} restarts={} token={tok}\n",
                                rec.name, rec.state, rec.region_id, rec.generation, rec.restarts
                            ));
                        }
                        0
                    }
                    "status" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service status <name>\n");
                            return 2;
                        };
                        let Some(rec) = self.services.services.get(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return NOT_FOUND;
                        };
                        let tok = rec.active_token.as_deref().unwrap_or("-");
                        stdout.push_str(&format!(
                            "service={} state={} region={} gen={} restarts={} token={tok} revoked_total={}\n",
                            rec.name,
                            rec.state,
                            rec.region_id,
                            rec.generation,
                            rec.restarts,
                            self.services.revoked_tokens.len()
                        ));
                        0
                    }
                    "token" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service token <name>\n");
                            return 2;
                        };
                        match self
                            .services
                            .services
                            .get(name)
                            .and_then(|r| r.active_token.as_deref())
                        {
                            Some(tok) => {
                                stdout.push_str(tok);
                                stdout.push('\n');
                                0
                            }
                            None => {
                                stderr.push_str(&format!(
                                    "fos service token: `{name}` has no active authority token\n"
                                ));
                                NOT_FOUND
                            }
                        }
                    }
                    "fault" | "stop" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str(&format!("usage: fos service {action} <name>\n"));
                            return 2;
                        };
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return NOT_FOUND;
                        };
                        let old_region = rec.region_id;
                        let retired = rec.active_token.take();
                        rec.state = if action == "fault" {
                            "closed".into()
                        } else {
                            "stopped".into()
                        };
                        rec.region_id = 0;
                        if let Some(ref tok) = retired
                            && !self.services.revoked_tokens.contains(tok)
                        {
                            self.services.revoked_tokens.push(tok.clone());
                        }
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr
                                .push_str(&format!("fos service {action}: persist failed: {e}\n"));
                            return INTERNAL;
                        }
                        stdout.push_str(&format!(
                            "{action}={name} retired_region={old_region} retired_token={}\n",
                            retired.as_deref().unwrap_or("-")
                        ));
                        0
                    }
                    "start" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service start <name>\n");
                            return 2;
                        };
                        let next_region = self.services.next_region_id;
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return NOT_FOUND;
                        };
                        if rec.state == "ready" {
                            stderr
                                .push_str(&format!("fos service start: `{name}` already ready\n"));
                            return CONFLICT;
                        }
                        self.services.next_region_id += 1;
                        rec.generation = rec.generation.saturating_add(1);
                        rec.region_id = next_region;
                        rec.state = "ready".into();
                        let new_tok = format!("svc:{name}:r{next_region}:g{}:live", rec.generation);
                        rec.active_token = Some(new_tok.clone());
                        let generation = rec.generation;
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr.push_str(&format!("fos service start: persist failed: {e}\n"));
                            return INTERNAL;
                        }
                        stdout.push_str(&format!(
                            "started={name} region={next_region} gen={generation} active_token={new_tok}\n"
                        ));
                        0
                    }
                    "restart" => {
                        let Some(name) = sargs.first() else {
                            stderr.push_str("usage: fos service restart <name>\n");
                            return 2;
                        };
                        let next_region = self.services.next_region_id;
                        let Some(rec) = self.services.services.get_mut(name) else {
                            stderr.push_str(&format!("fos service: unknown service `{name}`\n"));
                            return NOT_FOUND;
                        };
                        // Non-overlapping restart (`FOS-INV-04`): retire predecessor region and
                        // permanently revoke its authority token BEFORE launching replacement!
                        let old_region = rec.region_id;
                        let retired = rec.active_token.take();
                        self.services.next_region_id += 1;
                        rec.generation = rec.generation.saturating_add(1);
                        rec.restarts = rec.restarts.saturating_add(1);
                        rec.region_id = next_region;
                        rec.state = "ready".into();
                        let new_tok = format!("svc:{name}:r{next_region}:g{}:live", rec.generation);
                        rec.active_token = Some(new_tok.clone());
                        let generation = rec.generation;
                        if let Some(ref tok) = retired
                            && !self.services.revoked_tokens.contains(tok)
                        {
                            self.services.revoked_tokens.push(tok.clone());
                        }
                        if let Err(e) = self.persist_services_if_mounted() {
                            stderr.push_str(&format!("fos service restart: persist failed: {e}\n"));
                            return INTERNAL;
                        }
                        stdout.push_str(&format!(
                            "restarted={name} old_region={old_region} new_region={next_region} gen={generation} retired_token={} active_token={new_tok}\n",
                            retired.as_deref().unwrap_or("-")
                        ));
                        0
                    }
                    "check-auth" => {
                        let Some((name, more)) = sargs.split_first() else {
                            stderr.push_str("usage: fos service check-auth <name>\n");
                            return 2;
                        };
                        if !more.is_empty() {
                            return secret_as_word("fos service check-auth <name>", stderr);
                        }
                        let token = match self.secret("fos service check-auth", "token", stderr) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        if self.services.revoked_tokens.contains(&token) {
                            stdout.push_str(&format!("REVOKED_AUTHORITY {name}\n"));
                            return DENIED;
                        }
                        match self.services.services.get(name) {
                            Some(rec)
                                if rec.state == "ready"
                                    && rec.active_token.as_deref() == Some(token.as_str()) =>
                            {
                                stdout.push_str(&format!("AUTHORIZED {name}\n"));
                                0
                            }
                            _ => {
                                stdout.push_str(&format!("DENIED {name}\n"));
                                DENIED
                            }
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos service: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "zone" => self.builtin_fos_zone(rest, stdout, stderr),
            "watch" => self.builtin_fos_watch(rest, stdout, stderr),
            "fs-lease" => self.builtin_fos_fs_lease(rest, stdout, stderr),
            "mcp" => {
                if rest.first().map(String::as_str) == Some("serve") {
                    stderr.push_str(
                        "fos mcp serve: requires raw stdio transport; run `fos-sh mcp serve --profile <dir> --actor <name>`\n",
                    );
                } else {
                    stderr.push_str("usage: fos mcp serve --profile <dir>\n");
                }
                2
            }
            "doctor" | "confinement" | "config" | "audit" | "crash" | "graph" | "identity"
            | "anchor" | "exposure" | "capsule" | "approval" | "secret" | "session" | "image"
            | "atlas" | "op" | "budget" | "lease" | "edit" | "edit-status" | "undo" | "swarm"
            | "fork" | "fork-edit" | "compare" | "promote" | "discard" => {
                self.builtin_fos_plane(sub.as_str(), rest, stdout, stderr)
            }
            other => {
                stderr.push_str(&format!("fos: unknown subcommand `{other}`\n"));
                2
            }
        }
    }

    fn map_physical_to_zone_logical(&self, physical: &str) -> Result<String, String> {
        let Some(ref jail) = self.zone_jail_root else {
            return Ok(physical.to_owned());
        };
        if physical == jail {
            return Ok("/".to_owned());
        }
        if let Some(rest) = physical.strip_prefix(jail.as_str())
            && rest.starts_with('/')
        {
            return Ok(rest.to_owned());
        }
        Err(format!(
            "PERMISSION_DENIED: path `{physical}` lies outside zone jail `{jail}`"
        ))
    }

    fn builtin_fos_watch(&self, rest: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        let usage = "usage: fos watch <register <path> [--recursive] [--capacity <N>] | poll <watch_id> [--max <N>] | close <watch_id>> [--json]\n";
        let Some((action, tail)) = rest.split_first() else {
            stderr.push_str(usage);
            return 2;
        };
        let Some(client) = &self.ffsd_client else {
            stderr.push_str("fos watch: requires live --ffsd-sock backend\n");
            return UNAVAILABLE;
        };
        match action.as_str() {
            "register" => {
                let mut path: Option<String> = None;
                let mut recursive = false;
                let mut capacity: Option<u64> = None;
                let mut want_json = false;
                let mut i = 0;
                while i < tail.len() {
                    match tail[i].as_str() {
                        "--recursive" | "-r" => {
                            if recursive {
                                stderr.push_str("fos watch register: duplicate --recursive\n");
                                return 2;
                            }
                            recursive = true;
                        }
                        "--capacity" => {
                            if capacity.is_some() {
                                stderr.push_str("fos watch register: duplicate --capacity\n");
                                return 2;
                            }
                            i += 1;
                            let Some(val) = tail
                                .get(i)
                                .and_then(|s| s.parse::<u64>().ok())
                                .filter(|v| *v > 0)
                            else {
                                stderr.push_str(
                                    "fos watch register: --capacity requires a positive integer\n",
                                );
                                return 2;
                            };
                            capacity = Some(val);
                        }
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos watch register: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr.push_str(&format!(
                                "fos watch register: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        other => {
                            if path.is_some() {
                                stderr.push_str(&format!(
                                    "fos watch register: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            path = Some(other.to_owned());
                        }
                    }
                    i += 1;
                }
                let Some(raw_path) = path else {
                    stderr.push_str(
                        "usage: fos watch register <path> [--recursive] [--capacity <N>] [--json]\n",
                    );
                    return 2;
                };
                // Enforce confined zone jail (`FOS-INV-10` / Doctrine C12) and resolve against cwd.
                let (logical, physical) = match self.resolve_logical_and_physical(&raw_path) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("fos watch register: {e}\n"));
                        return ffsd_exit(&e);
                    }
                };
                match client.watch_register(&physical, recursive, capacity) {
                    Ok(reg) => {
                        let display_path = if self.zone_jail_root.is_some() {
                            logical
                        } else {
                            reg.path
                        };
                        if want_json {
                            let payload = JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("watch_register")),
                                ("mount_gen", JsonVal::Int(reg.mount_gen as i64)),
                                ("durable_seq", JsonVal::Int(reg.durable_seq as i64)),
                                ("watch_id", JsonVal::Int(reg.watch_id as i64)),
                                ("path", JsonVal::s(&display_path)),
                                ("recursive", JsonVal::Bool(reg.recursive)),
                                ("capacity", JsonVal::Int(reg.capacity as i64)),
                                ("head_seq", JsonVal::Int(reg.head_seq as i64)),
                            ]);
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            stdout.push_str(&format!(
                                "watch_id={} path={} recursive={} capacity={} head_seq={} mount_gen={}\n",
                                reg.watch_id,
                                display_path,
                                reg.recursive,
                                reg.capacity,
                                reg.head_seq,
                                reg.mount_gen
                            ));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch register: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            "poll" => {
                let mut watch_id: Option<u64> = None;
                let mut max_events: Option<u64> = None;
                let mut want_json = false;
                let mut i = 0;
                while i < tail.len() {
                    match tail[i].as_str() {
                        "--max" | "--max-events" => {
                            if max_events.is_some() {
                                stderr.push_str("fos watch poll: duplicate --max\n");
                                return 2;
                            }
                            i += 1;
                            let Some(val) = tail
                                .get(i)
                                .and_then(|s| s.parse::<u64>().ok())
                                .filter(|v| *v > 0)
                            else {
                                stderr.push_str(
                                    "fos watch poll: --max requires a positive integer\n",
                                );
                                return 2;
                            };
                            max_events = Some(val);
                        }
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos watch poll: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr.push_str(&format!("fos watch poll: unknown option `{other}`\n"));
                            return 2;
                        }
                        other => {
                            if watch_id.is_some() {
                                stderr.push_str(&format!(
                                    "fos watch poll: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            let Some(wid) = other.parse::<u64>().ok().filter(|v| *v > 0) else {
                                stderr.push_str(&format!(
                                    "fos watch poll: invalid watch_id `{other}`\n"
                                ));
                                return 2;
                            };
                            watch_id = Some(wid);
                        }
                    }
                    i += 1;
                }
                let Some(wid) = watch_id else {
                    stderr.push_str("usage: fos watch poll <watch_id> [--max <N>] [--json]\n");
                    return 2;
                };
                match client.watch_poll(wid, max_events) {
                    Ok(mut poll) => {
                        if self.zone_jail_root.is_some()
                            && let FfsdWatchDelivery::Events { ref mut events, .. } = poll.delivery
                        {
                            for ev in events.iter_mut() {
                                if let Some(ref mut p) = ev.path {
                                    match self.map_physical_to_zone_logical(p) {
                                        Ok(mapped) => *p = mapped,
                                        Err(e) => {
                                            stderr.push_str(&format!("fos watch poll: {e}\n"));
                                            return INTERNAL;
                                        }
                                    }
                                }
                                if let Some(ref mut op) = ev.old_path {
                                    match self.map_physical_to_zone_logical(op) {
                                        Ok(mapped) => *op = mapped,
                                        Err(e) => {
                                            stderr.push_str(&format!("fos watch poll: {e}\n"));
                                            return INTERNAL;
                                        }
                                    }
                                }
                                if let Some(ref mut np) = ev.new_path {
                                    match self.map_physical_to_zone_logical(np) {
                                        Ok(mapped) => *np = mapped,
                                        Err(e) => {
                                            stderr.push_str(&format!("fos watch poll: {e}\n"));
                                            return INTERNAL;
                                        }
                                    }
                                }
                            }
                        }
                        if want_json {
                            let payload = match poll.delivery {
                                FfsdWatchDelivery::RescanRequired {
                                    from_seq,
                                    current_head_seq,
                                    dropped_count,
                                } => JsonVal::obj(vec![
                                    ("ok", JsonVal::Bool(true)),
                                    ("op", JsonVal::s("watch_poll")),
                                    ("mount_gen", JsonVal::Int(poll.mount_gen as i64)),
                                    ("durable_seq", JsonVal::Int(poll.durable_seq as i64)),
                                    ("watch_id", JsonVal::Int(poll.watch_id as i64)),
                                    ("delivery", JsonVal::s("rescan_required")),
                                    ("from_seq", JsonVal::Int(from_seq as i64)),
                                    ("current_head_seq", JsonVal::Int(current_head_seq as i64)),
                                    ("dropped_count", JsonVal::Int(dropped_count as i64)),
                                    ("events", JsonVal::Arr(vec![])),
                                ]),
                                FfsdWatchDelivery::Events {
                                    head_seq,
                                    remaining,
                                    events,
                                } => {
                                    let evs = events
                                        .into_iter()
                                        .map(|ev| {
                                            let mut fields = vec![
                                                ("seq", JsonVal::Int(ev.seq as i64)),
                                                ("mount_gen", JsonVal::Int(ev.mount_gen as i64)),
                                                ("inode", JsonVal::Int(ev.inode as i64)),
                                                ("kind", JsonVal::s(&ev.kind)),
                                            ];
                                            if let Some(p) = &ev.path {
                                                fields.push(("path", JsonVal::s(p)));
                                            }
                                            if let Some(op) = &ev.old_path {
                                                fields.push(("old_path", JsonVal::s(op)));
                                            }
                                            if let Some(np) = &ev.new_path {
                                                fields.push(("new_path", JsonVal::s(np)));
                                            }
                                            if let Some(d) = &ev.content_digest {
                                                fields.push(("content_digest", JsonVal::s(d)));
                                            }
                                            JsonVal::obj(fields)
                                        })
                                        .collect();
                                    JsonVal::obj(vec![
                                        ("ok", JsonVal::Bool(true)),
                                        ("op", JsonVal::s("watch_poll")),
                                        ("mount_gen", JsonVal::Int(poll.mount_gen as i64)),
                                        ("durable_seq", JsonVal::Int(poll.durable_seq as i64)),
                                        ("watch_id", JsonVal::Int(poll.watch_id as i64)),
                                        ("delivery", JsonVal::s("events")),
                                        ("head_seq", JsonVal::Int(head_seq as i64)),
                                        ("remaining", JsonVal::Int(remaining as i64)),
                                        ("events", JsonVal::Arr(evs)),
                                    ])
                                }
                            };
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            match poll.delivery {
                                FfsdWatchDelivery::RescanRequired {
                                    from_seq,
                                    current_head_seq,
                                    dropped_count,
                                } => {
                                    stdout.push_str(&format!(
                                        "watch_id={} delivery=rescan_required from_seq={} head_seq={} dropped={}\n",
                                        poll.watch_id, from_seq, current_head_seq, dropped_count
                                    ));
                                }
                                FfsdWatchDelivery::Events {
                                    head_seq,
                                    remaining,
                                    events,
                                } => {
                                    stdout.push_str(&format!(
                                        "watch_id={} delivery=events count={} remaining={} head_seq={}\n",
                                        poll.watch_id,
                                        events.len(),
                                        remaining,
                                        head_seq
                                    ));
                                    for ev in events {
                                        if let (Some(old_p), Some(new_p)) =
                                            (&ev.old_path, &ev.new_path)
                                        {
                                            stdout.push_str(&format!(
                                                "seq={} kind={} old={} new={}\n",
                                                ev.seq, ev.kind, old_p, new_p
                                            ));
                                        } else if let Some(d) = &ev.content_digest {
                                            stdout.push_str(&format!(
                                                "seq={} kind={} path={} digest={}\n",
                                                ev.seq,
                                                ev.kind,
                                                ev.path.as_deref().unwrap_or(""),
                                                d
                                            ));
                                        } else {
                                            stdout.push_str(&format!(
                                                "seq={} kind={} path={}\n",
                                                ev.seq,
                                                ev.kind,
                                                ev.path.as_deref().unwrap_or("")
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch poll: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            "close" => {
                let mut watch_id: Option<u64> = None;
                let mut want_json = false;
                for tok in tail {
                    match tok.as_str() {
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos watch close: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr
                                .push_str(&format!("fos watch close: unknown option `{other}`\n"));
                            return 2;
                        }
                        other => {
                            if watch_id.is_some() {
                                stderr.push_str(&format!(
                                    "fos watch close: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            let Some(wid) = other.parse::<u64>().ok().filter(|v| *v > 0) else {
                                stderr.push_str(&format!(
                                    "fos watch close: invalid watch_id `{other}`\n"
                                ));
                                return 2;
                            };
                            watch_id = Some(wid);
                        }
                    }
                }
                let Some(wid) = watch_id else {
                    stderr.push_str("usage: fos watch close <watch_id> [--json]\n");
                    return 2;
                };
                match client.watch_close(wid) {
                    Ok(()) => {
                        if want_json {
                            let payload = JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("watch_close")),
                                ("watch_id", JsonVal::Int(wid as i64)),
                                ("closed", JsonVal::Bool(true)),
                            ]);
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            stdout.push_str(&format!("watch_id={wid} closed=true\n"));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch close: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            other => {
                stderr.push_str(&format!("fos watch: unknown action `{other}`\n{usage}"));
                2
            }
        }
    }

    fn builtin_fos_fs_lease(
        &self,
        rest: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let usage = "usage: fos fs-lease <acquire <path> [--reason <text>] | release <lease_id> | list [path]> [--json]\n";
        let Some((action, tail)) = rest.split_first() else {
            stderr.push_str(usage);
            return 2;
        };
        let Some(client) = &self.ffsd_client else {
            stderr.push_str("fos fs-lease: requires live --ffsd-sock backend\n");
            return UNAVAILABLE;
        };
        match action.as_str() {
            "acquire" => {
                let mut path: Option<String> = None;
                let mut reason: Option<String> = None;
                let mut want_json = false;
                let mut i = 0;
                while i < tail.len() {
                    match tail[i].as_str() {
                        "--reason" => {
                            if reason.is_some() {
                                stderr.push_str("fos fs-lease acquire: duplicate --reason\n");
                                return 2;
                            }
                            i += 1;
                            let Some(r) = tail.get(i) else {
                                stderr.push_str("fos fs-lease acquire: --reason requires text\n");
                                return 2;
                            };
                            reason = Some(r.clone());
                        }
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos fs-lease acquire: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr.push_str(&format!(
                                "fos fs-lease acquire: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        other => {
                            if path.is_some() {
                                stderr.push_str(&format!(
                                    "fos fs-lease acquire: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            path = Some(other.to_owned());
                        }
                    }
                    i += 1;
                }
                let Some(raw_path) = path else {
                    stderr.push_str(
                        "usage: fos fs-lease acquire <path> [--reason <text>] [--json]\n",
                    );
                    return 2;
                };
                if let Err(e) = self.check_zone_writable() {
                    stderr.push_str(&format!("fos fs-lease acquire: {e}\n"));
                    return ffsd_exit(&e);
                }
                let (logical, physical) = match self.resolve_logical_and_physical(&raw_path) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease acquire: {e}\n"));
                        return ffsd_exit(&e);
                    }
                };
                match client.lease_acquire(&physical, reason.as_deref()) {
                    Ok(lease) => {
                        let display_path = if self.zone_jail_root.is_some() {
                            logical
                        } else {
                            lease.path
                        };
                        if want_json {
                            let payload = JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("lease_acquire")),
                                ("mount_gen", JsonVal::Int(lease.mount_gen as i64)),
                                ("durable_seq", JsonVal::Int(lease.durable_seq as i64)),
                                ("lease_id", JsonVal::Int(lease.lease_id as i64)),
                                ("token", JsonVal::s(&lease.token)),
                                ("holder", JsonVal::s(&lease.holder)),
                                ("path", JsonVal::s(&display_path)),
                                ("reason", JsonVal::s(&lease.reason)),
                            ]);
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            stdout.push_str(&format!(
                                "lease_id={} token={} holder={} path={} mount_gen={}\n",
                                lease.lease_id,
                                lease.token,
                                lease.holder,
                                display_path,
                                lease.mount_gen
                            ));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease acquire: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            "release" => {
                let mut lease_id: Option<u64> = None;
                let mut want_json = false;
                for tok in tail {
                    match tok.as_str() {
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos fs-lease release: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr.push_str(&format!(
                                "fos fs-lease release: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        other => {
                            if lease_id.is_some() {
                                stderr.push_str(&format!(
                                    "fos fs-lease release: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            let Some(lid) = other.parse::<u64>().ok().filter(|v| *v > 0) else {
                                stderr.push_str(&format!(
                                    "fos fs-lease release: invalid lease_id `{other}`\n"
                                ));
                                return 2;
                            };
                            lease_id = Some(lid);
                        }
                    }
                }
                let Some(lid) = lease_id else {
                    stderr.push_str("usage: fos fs-lease release <lease_id> [--json]\n");
                    return 2;
                };
                match client.lease_release(lid) {
                    Ok(()) => {
                        if want_json {
                            let payload = JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("lease_release")),
                                ("lease_id", JsonVal::Int(lid as i64)),
                                ("released", JsonVal::Bool(true)),
                            ]);
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            stdout.push_str(&format!("lease_id={lid} released=true\n"));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease release: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            "list" => {
                let mut path: Option<String> = None;
                let mut want_json = false;
                for tok in tail {
                    match tok.as_str() {
                        "--json" => {
                            if want_json {
                                stderr.push_str("fos fs-lease list: duplicate --json\n");
                                return 2;
                            }
                            want_json = true;
                        }
                        other if other.starts_with('-') => {
                            stderr.push_str(&format!(
                                "fos fs-lease list: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        other => {
                            if path.is_some() {
                                stderr.push_str(&format!(
                                    "fos fs-lease list: unexpected argument `{other}`\n"
                                ));
                                return 2;
                            }
                            path = Some(other.to_owned());
                        }
                    }
                }
                let filter_phys = if let Some(raw) = path {
                    match self.resolve_logical_and_physical(&raw) {
                        Ok((_, phys)) => Some(phys),
                        Err(e) => {
                            stderr.push_str(&format!("fos fs-lease list: {e}\n"));
                            return ffsd_exit(&e);
                        }
                    }
                } else {
                    self.zone_jail_root.clone()
                };
                match client.lease_list(filter_phys.as_deref()) {
                    Ok(leases) => {
                        let mut scoped = Vec::with_capacity(leases.len());
                        for mut l in leases {
                            if self.zone_jail_root.is_some() {
                                if let Ok(mapped) = self.map_physical_to_zone_logical(&l.path) {
                                    l.path = mapped;
                                    scoped.push(l);
                                }
                            } else {
                                scoped.push(l);
                            }
                        }
                        if want_json {
                            let items = scoped
                                .iter()
                                .map(|l| {
                                    JsonVal::obj(vec![
                                        ("lease_id", JsonVal::Int(l.lease_id as i64)),
                                        ("token", JsonVal::s(&l.token)),
                                        ("holder", JsonVal::s(&l.holder)),
                                        ("path", JsonVal::s(&l.path)),
                                        ("reason", JsonVal::s(&l.reason)),
                                    ])
                                })
                                .collect();
                            let payload = JsonVal::obj(vec![
                                ("ok", JsonVal::Bool(true)),
                                ("op", JsonVal::s("lease_list")),
                                ("leases", JsonVal::Arr(items)),
                            ]);
                            stdout.push_str(&payload.to_json_string());
                            stdout.push('\n');
                        } else {
                            stdout.push_str(&format!("leases={}\n", scoped.len()));
                            for l in scoped {
                                stdout.push_str(&format!(
                                    "lease_id={} token={} holder={} path={}\n",
                                    l.lease_id, l.token, l.holder, l.path
                                ));
                            }
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease list: {e}\n"));
                        ffsd_exit(&e)
                    }
                }
            }
            other => {
                stderr.push_str(&format!("fos fs-lease: unknown action `{other}`\n{usage}"));
                2
            }
        }
    }

    fn builtin_fos_service_plane(
        &mut self,
        rest: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut want_json = false;
        let mut filtered: Vec<String> = Vec::with_capacity(rest.len());
        for tok in rest {
            if tok == "--json" {
                want_json = true;
            } else {
                filtered.push(tok.clone());
            }
        }
        let Some((action, sargs)) = filtered.split_first() else {
            stderr.push_str(
                "usage: fos service <list|status|token|start|stop|fault|restart|ping|check-auth> [args...] [--json]\n",
            );
            return 2;
        };
        match action.as_str() {
            "list" => match self.call_hosted_plane(
                "operator",
                "service.list",
                JsonVal::obj(vec![]),
                want_json,
                stdout,
                stderr,
            ) {
                Ok(rep) => {
                    if !want_json {
                        let list = rep
                            .data
                            .get("services")
                            .and_then(JsonVal::as_array)
                            .unwrap_or(&[]);
                        for svc in list {
                            let name = svc.get("name").and_then(JsonVal::as_str).unwrap_or("-");
                            let state = svc.get("state").and_then(JsonVal::as_str).unwrap_or("-");
                            let rid = svc.get("region_id").and_then(JsonVal::as_i64).unwrap_or(0);
                            let generation =
                                svc.get("generation").and_then(JsonVal::as_i64).unwrap_or(0);
                            let restarts =
                                svc.get("restarts").and_then(JsonVal::as_i64).unwrap_or(0);
                            let pid = svc
                                .get("pid")
                                .and_then(JsonVal::as_i64)
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            stdout.push_str(&format!(
                                "{name} state={state} pid={pid} region={rid} gen={generation} restarts={restarts}\n"
                            ));
                        }
                    }
                    0
                }
                Err(c) => c,
            },
            "status" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service status <name> [--json]\n");
                    return 2;
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.status",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let state = rep
                                .data
                                .get("state")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            let rid = rep
                                .data
                                .get("region_id")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let generation = rep
                                .data
                                .get("generation")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let restarts = rep
                                .data
                                .get("restarts")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let pid = rep
                                .data
                                .get("pid")
                                .and_then(JsonVal::as_i64)
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            let rev = rep
                                .data
                                .get("revoked_total")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            stdout.push_str(&format!(
                                "service={name} state={state} pid={pid} region={rid} gen={generation} restarts={restarts} revoked_total={rev}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "token" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str(
                        "usage: fos service token <name> [--require-approval <op_id>] [--json]\n",
                    );
                    return 2;
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.token",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json
                            && let Some(tok) = rep.data.get("token").and_then(JsonVal::as_str)
                        {
                            stdout.push_str(tok);
                            stdout.push('\n');
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "start" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service start <name> [--json]\n");
                    return 2;
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.start",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let pid = rep.data.get("pid").and_then(JsonVal::as_i64).unwrap_or(0);
                            let rid = rep
                                .data
                                .get("region_id")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let generation = rep
                                .data
                                .get("generation")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let tok = rep
                                .data
                                .get("active_token")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            stdout.push_str(&format!(
                                "started={name} pid={pid} region={rid} gen={generation} active_token={tok}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "stop" | "fault" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str(&format!(
                        "usage: fos service {action} <name> [--require-approval <op_id>] [--json]\n"
                    ));
                    return 2;
                };
                if let Some(other) = sargs.get(1) {
                    stderr.push_str(&format!("fos service {action}: unknown option `{other}`\n"));
                    return 2;
                }
                let method = if action == "fault" {
                    "service.fault"
                } else {
                    "service.stop"
                };
                let fields = vec![("name", JsonVal::s(name))];
                match self.call_hosted_plane(
                    "operator",
                    method,
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let old_pid = rep
                                .data
                                .get("old_pid")
                                .and_then(JsonVal::as_i64)
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            let rid = rep
                                .data
                                .get("retired_region")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let tok = rep
                                .data
                                .get("retired_token")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            stdout.push_str(&format!(
                                "{action}={name} old_pid={old_pid} reaped=true retired_region={rid} retired_token={tok}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "restart" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service restart <name> [--json]\n");
                    return 2;
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.restart",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let old_pid = rep
                                .data
                                .get("old_pid")
                                .and_then(JsonVal::as_i64)
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            let new_pid = rep
                                .data
                                .get("new_pid")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let old_r = rep
                                .data
                                .get("old_region")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let new_r = rep
                                .data
                                .get("new_region")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let generation = rep
                                .data
                                .get("generation")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let ret_tok = rep
                                .data
                                .get("retired_token")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            let act_tok = rep
                                .data
                                .get("active_token")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            stdout.push_str(&format!(
                                "restarted={name} old_pid={old_pid} new_pid={new_pid} old_region={old_r} new_region={new_r} gen={generation} retired_token={ret_tok} active_token={act_tok}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "ping" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service ping <name> [--json]\n");
                    return 2;
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.ping",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let pid = rep.data.get("pid").and_then(JsonVal::as_i64).unwrap_or(0);
                            let rid = rep
                                .data
                                .get("region_id")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let generation = rep
                                .data
                                .get("generation")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            stdout.push_str(&format!(
                                "pong={name} pid={pid} region={rid} gen={generation}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "check-auth" => {
                let Some((name, more)) = sargs.split_first() else {
                    stderr.push_str("usage: fos service check-auth <name> [--json]\n");
                    return 2;
                };
                if !more.is_empty() {
                    return secret_as_word("fos service check-auth <name>", stderr);
                }
                let token = match self.secret("fos service check-auth", "token", stderr) {
                    Ok(secret) => secret,
                    Err(code) => return code,
                };
                match self.call_hosted_plane(
                    "operator",
                    "service.check-auth",
                    JsonVal::obj(vec![
                        ("name", JsonVal::s(name)),
                        ("token", JsonVal::s(&token)),
                    ]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let pid = rep.data.get("pid").and_then(JsonVal::as_i64).unwrap_or(0);
                            stdout.push_str(&format!("AUTHORIZED {name} pid={pid}\n"));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            other => {
                stderr.push_str(&format!("fos service: unknown action `{other}`\n"));
                2
            }
        }
    }

    fn call_hosted_plane(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
        emit_raw_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<PlaneReply, i32> {
        let mut args = args;
        if let (Some(approval), JsonVal::Obj(fields)) = (&self.approval, &mut args) {
            fields.push(("approval_op_id".to_string(), JsonVal::s(approval)));
        }
        let (reply, op_id) = match self.plane_client.as_mut() {
            Some(client) => {
                let reply = client.call(principal, method, args);
                (reply, client.last_op_id().to_string())
            }
            None => (Err(PlaneError::NotConnected), String::new()),
        };
        let error = match reply {
            Ok(rep) => {
                if emit_raw_json {
                    stdout.push_str(&rep.raw_envelope);
                    stdout.push('\n');
                } else {
                    for warning in warnings_in(&rep.raw_envelope) {
                        stderr.push_str(&format!("{}\n", visible(&warning)));
                    }
                }
                return Ok(rep);
            }
            Err(error) => error,
        };
        let (class, line, envelope) = match error {
            PlaneError::Remote {
                code,
                class,
                message,
                raw_envelope,
            } => {
                let mut line = format!("{code}: {message}");
                if let Some(steps) = how_to_ask(&raw_envelope, principal, &op_id) {
                    line.push_str(&steps);
                }
                for warning in warnings_in(&raw_envelope) {
                    line.push_str(&format!("\n{}", visible(&warning)));
                }
                (class, line, raw_envelope)
            }
            // The plane may have done it. Only a question can tell.
            lost if lost.after_dispatch() && !only_reads(method) => {
                let query = recovery_query(principal, method, &op_id);
                let message = format!(
                    "no valid reply ({lost}). The change may have happened. Do not repeat it"
                );
                let mut line = format!("OUTCOME_UNKNOWN: {message}");
                if let Some(query) = &query {
                    line.push_str(&format!("\nask what became of it: {query}"));
                }
                let class = "unknown_outcome";
                let fix = query.as_deref();
                let envelope = refusal("OUTCOME_UNKNOWN", class, &message, "unknown", false, fix);
                (class.into(), line, envelope)
            }
            other => {
                let (code, class, again) = match other {
                    PlaneError::NotConnected => ("PLANE_UNAVAILABLE", "unavailable", false),
                    PlaneError::RequestTooLarge => ("REQUEST_TOO_LARGE", "usage", false),
                    _ => ("TRANSPORT_INTERRUPTED", "unavailable", true),
                };
                let message = other.to_string();
                let envelope = refusal(code, class, &message, "none", again, None);
                (class.into(), format!("{code}: {message}"), envelope)
            }
        };
        if emit_raw_json {
            stdout.push_str(&envelope);
            stdout.push('\n');
        } else {
            stderr.push_str(&line);
            stderr.push('\n');
        }
        Err(exit_for_class(&class))
    }

    /// Do something for the person at this terminal, on the socket for people. An
    /// agent that runs a command has no terminal to answer at. The session of the
    /// person ends with the command, whatever they answer. Otherwise their name
    /// would stay taken for their next command.
    fn at_a_terminal(
        &mut self,
        name: &str,
        stderr: &mut String,
        work: impl FnOnce(&mut Self, &mut Terminal) -> i32,
    ) -> i32 {
        let Some(agent) = self.plane_client.as_ref() else {
            stderr.push_str(&format!(
                "PLANE_UNAVAILABLE: {}\n",
                PlaneError::NotConnected
            ));
            return exit_for_class("unavailable");
        };
        let opened = Terminal::open().and_then(|t| Ok((t, agent.for_a_person()?)));
        let (mut terminal, person) = match opened {
            Ok(both) => both,
            Err(e) => {
                stderr.push_str(&format!(
                    "TERMINAL_REQUIRED: a person does this at a terminal, and there is none: {e}\n"
                ));
                return exit_for_class("denied");
            }
        };
        let agent = self.plane_client.replace(person);
        let code = work(self, &mut terminal);
        let person = std::mem::replace(&mut self.plane_client, agent);
        if let Some(mut person) = person.filter(|person| !person.last_op_id().is_empty()) {
            // If this gets lost, the session ends by itself.
            drop(person.call(name, "session.end", JsonVal::obj(vec![])));
        }
        code
    }

    /// Show the whole request and take the word of the person for it.
    fn vote(
        &mut self,
        terminal: &mut Terminal,
        op_id: &str,
        reviewer: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let args = JsonVal::obj(vec![("operation_id", JsonVal::s(op_id))]);
        let mut quiet = String::new();
        let asked =
            self.call_hosted_plane(reviewer, "approval.status", args, false, &mut quiet, stderr);
        let request = match asked {
            Ok(reply) => reply.data,
            Err(code) => return code,
        };
        // Others wrote some of the texts, and the vote has to repeat them.
        let text = |key| {
            let field = request.get(key)?;
            let own = field.get("value").and_then(|v| v.get("untrusted"));
            own.unwrap_or(field).as_str().map(String::from)
        };
        let (Some(digest), Some(undo), Some(nonce)) = (
            text("canonical_digest"),
            text("compensation_summary"),
            text("presence_nonce"),
        ) else {
            stderr.push_str(&format!("NOT_FOUND: nobody asked for `{op_id}`\n"));
            return exit_for_class("not_found");
        };
        let shown = [
            ("operation", JsonVal::s(op_id)),
            (
                "asked by",
                request.get("proposer_id").cloned().unwrap_or(JsonVal::Null),
            ),
            (
                "effect",
                request.get("effect").cloned().unwrap_or(JsonVal::Null),
            ),
            ("to undo it", JsonVal::s(&undo)),
        ];
        let answer = terminal.ask(
            &shown,
            "Write `approve` or `deny`. Anything else leaves it open: ",
        );
        let approved = match answer.as_deref() {
            Ok("approve") => true,
            Ok("deny") => false,
            Ok(_) => {
                stderr.push_str(&format!("NOT_DECIDED: `{op_id}` stays open\n"));
                return exit_for_class("denied");
            }
            Err(e) => {
                stderr.push_str(&format!("TERMINAL_REQUIRED: no answer: {e}\n"));
                return exit_for_class("denied");
            }
        };
        let args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s(op_id)),
            ("signed_challenge_digest", JsonVal::s(&digest)),
            ("presented_compensation_summary", JsonVal::s(&undo)),
            ("presence_nonce", JsonVal::s(&nonce)),
            ("approved", JsonVal::Bool(approved)),
        ]);
        let voted =
            self.call_hosted_plane(reviewer, "approval.vote", args, want_json, stdout, stderr);
        let reply = match voted {
            Ok(reply) => reply.data,
            Err(code) => return code,
        };
        if !want_json {
            let count = reply.get("admitted_count").and_then(JsonVal::as_i64);
            let ready = reply.get("ready_for_execution").and_then(JsonVal::as_bool);
            stdout.push_str(&format!(
                "vote op_id={op_id} reviewer={reviewer} approved={approved} admitted={} ready={}\n",
                count.unwrap_or(0),
                ready.unwrap_or(false)
            ));
        }
        0
    }

    fn builtin_fos_plane(
        &mut self,
        sub: &str,
        rest: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut want_json = false;
        let mut filtered: Vec<String> = Vec::with_capacity(rest.len());
        for tok in rest {
            if tok == "--json" {
                want_json = true;
            } else {
                filtered.push(tok.clone());
            }
        }
        match sub {
            "image" => {
                let Some((action, iargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos image <import <name> <layer[@sha256]>...|list> [--domain <d>] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => {
                        let mut fields: Vec<(&str, JsonVal)> = Vec::new();
                        let mut i = 0;
                        while i < iargs.len() {
                            if iargs[i] == "--domain" {
                                i += 1;
                                let Some(d) = iargs.get(i) else {
                                    stderr.push_str("fos image list: --domain requires a value\n");
                                    return 2;
                                };
                                fields.push(("domain", JsonVal::s(d)));
                            } else {
                                stderr.push_str(&format!(
                                    "fos image list: unknown option `{}`\n",
                                    iargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "oci.list",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let imgs = rep
                                        .data
                                        .get("images")
                                        .and_then(JsonVal::as_array)
                                        .unwrap_or(&[]);
                                    stdout.push_str(&format!("oci_images={}\n", imgs.len()));
                                    for img in imgs {
                                        let name = img
                                            .get("image")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        let lc = img
                                            .get("layer_count")
                                            .and_then(JsonVal::as_i64)
                                            .unwrap_or(0);
                                        let generation = img
                                            .get("generation")
                                            .and_then(JsonVal::as_i64)
                                            .unwrap_or(0);
                                        let dig = img
                                            .get("digest")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        let short = prefix_utf8(dig, 16);
                                        stdout.push_str(&format!(
                                            "image name={name} layers={lc} gen={generation} digest={short}\n"
                                        ));
                                    }
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "import" => {
                        let Some((name, rem)) = iargs.split_first() else {
                            stderr.push_str(
                                "usage: fos image import <name> <layer[@sha256]>... [--domain <d>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut domain: Option<String> = None;
                        let mut layer_specs: Vec<String> = Vec::new();
                        let mut i = 0;
                        while i < rem.len() {
                            if rem[i] == "--domain" {
                                i += 1;
                                let Some(d) = rem.get(i) else {
                                    stderr
                                        .push_str("fos image import: --domain requires a value\n");
                                    return 2;
                                };
                                domain = Some(d.clone());
                            } else {
                                layer_specs.push(rem[i].clone());
                            }
                            i += 1;
                        }
                        if layer_specs.is_empty() {
                            stderr.push_str("fos image import: at least one layer is required\n");
                            return 2;
                        }
                        let mut layers_json: Vec<JsonVal> = Vec::with_capacity(layer_specs.len());
                        for spec in &layer_specs {
                            let (path_str, sha_str) = if let Some((p, h)) = spec.rsplit_once('@') {
                                (p.to_string(), h.to_string())
                            } else {
                                let bytes = match fs::read(spec) {
                                    Ok(b) => b,
                                    Err(e) => {
                                        stderr.push_str(&format!(
                                            "fos image import: read `{spec}`: {e}\n"
                                        ));
                                        return NOT_FOUND;
                                    }
                                };
                                (spec.clone(), sha256_hex(&bytes))
                            };
                            layers_json.push(JsonVal::obj(vec![
                                ("path", JsonVal::s(&path_str)),
                                ("sha256", JsonVal::s(&sha_str)),
                            ]));
                        }
                        let mut fields = vec![
                            ("image", JsonVal::s(name)),
                            ("layers", JsonVal::Arr(layers_json)),
                        ];
                        if let Some(ref d) = domain {
                            fields.push(("domain", JsonVal::s(d)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "oci.import",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let lc = rep
                                        .data
                                        .get("layer_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let ec = rep
                                        .data
                                        .get("entry_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let fc = rep
                                        .data
                                        .get("file_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let dc = rep
                                        .data
                                        .get("dir_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let elfs = rep
                                        .data
                                        .get("elf_entries")
                                        .and_then(JsonVal::as_array)
                                        .map(<[JsonVal]>::len)
                                        .unwrap_or(0);
                                    let dig = rep
                                        .data
                                        .get("digest")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let short = prefix_utf8(dig, 16);
                                    stdout.push_str(&format!(
                                        "image imported name={name} layers={lc} entries={ec} files={fc} dirs={dc} elfs={elfs} digest={short}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos image: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "op" => {
                let [action, principal, name] = filtered.as_slice() else {
                    stderr.push_str("usage: fos op status <principal> <op_id> [--json]\n");
                    return 2;
                };
                if action != "status" {
                    stderr.push_str(&format!("fos op: unknown action `{action}`\n"));
                    return 2;
                }
                match self.call_hosted_plane(
                    principal,
                    "op.reconcile",
                    JsonVal::obj(vec![("op_id", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let text = |key| rep.data.get(key).and_then(JsonVal::as_str);
                            stdout.push_str(&format!(
                                "op={name} status={} method={}\n",
                                text("status").unwrap_or("-"),
                                text("method").unwrap_or("-"),
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "atlas" if filtered.first().map(String::as_str) == Some("rebuild") => {
                let mut fields: Vec<(&str, JsonVal)> = Vec::new();
                let mut options = filtered[1..].iter();
                while let Some(option) = options.next() {
                    let value = match option.as_str() {
                        "--dry-run" => Some(("dry_run", JsonVal::Bool(true))),
                        "--through" => options
                            .next()
                            .and_then(|seq| seq.parse().ok())
                            .map(|seq| ("through_seq", JsonVal::wide(seq))),
                        _ => None,
                    };
                    let Some(field) = value else {
                        stderr.push_str(
                            "usage: fos atlas rebuild [--through <record>] [--dry-run] [--json]\n",
                        );
                        return 2;
                    };
                    fields.push(field);
                }
                match self.call_hosted_plane(
                    "operator",
                    "atlas.rebuild",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let told = |name: &str| {
                                let value = rep.data.get(name);
                                value.and_then(JsonVal::as_i64).map(|seq| seq.to_string())
                            };
                            let is = |name: &str| rep.data.get(name) == Some(&JsonVal::Bool(true));
                            stdout.push_str(&format!(
                                "atlas {} seq={} replaced={} matched={}\n",
                                if is("dry_run") {
                                    "would be rebuilt"
                                } else {
                                    "rebuilt"
                                },
                                told("applied_seq").as_deref().unwrap_or("-"),
                                told("replaced_seq").as_deref().unwrap_or("-"),
                                is("matched_live_cut"),
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "atlas" => {
                const QUERY: &str =
                    "usage: fos atlas [query] [--kind <k>] [--agent <a>] [--path <p>] [--json]\n";
                let mut i = if filtered.first().map(String::as_str) == Some("query") {
                    1
                } else {
                    0
                };
                let mut fields: Vec<(&str, JsonVal)> = Vec::new();
                while i < filtered.len() {
                    match filtered[i].as_str() {
                        "--kind" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str(QUERY);
                                return 2;
                            };
                            fields.push(("kind", JsonVal::s(v)));
                        }
                        "--agent" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str(QUERY);
                                return 2;
                            };
                            fields.push(("agent", JsonVal::s(v)));
                        }
                        "--path" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str(QUERY);
                                return 2;
                            };
                            fields.push(("path", JsonVal::s(v)));
                        }
                        other => {
                            stderr.push_str(&format!("fos atlas: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    "operator",
                    "workspace.atlas",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let count = rep
                                .data
                                .get("matched_records")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let cut = rep
                                .data
                                .get("atlas")
                                .and_then(|a| a.get("cut_digest"))
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            let cut_short = prefix_utf8(cut, 16);
                            stdout.push_str(&format!(
                                "atlas matches={count} cut={cut_short} posture={}\n",
                                rep.posture
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "budget" => {
                if filtered.first().map(String::as_str) != Some("carve") || filtered.len() < 3 {
                    stderr.push_str(
                        "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--json]\n",
                    );
                    return 2;
                }
                let agent = &filtered[1];
                let Ok(amount) = filtered[2].parse::<u64>() else {
                    stderr.push_str("fos budget carve: amount must be an integer\n");
                    return 2;
                };
                let mut cleanup = 2u64;
                let mut final_turn = 1u64;
                let mut i = 3;
                while i < filtered.len() {
                    match filtered[i].as_str() {
                        "--cleanup" => {
                            i += 1;
                            let Some(Ok(v)) = filtered.get(i).map(|s| s.parse::<u64>()) else {
                                stderr.push_str("fos budget carve: invalid --cleanup\n");
                                return 2;
                            };
                            cleanup = v;
                        }
                        "--final" => {
                            i += 1;
                            let Some(Ok(v)) = filtered.get(i).map(|s| s.parse::<u64>()) else {
                                stderr.push_str("fos budget carve: invalid --final\n");
                                return 2;
                            };
                            final_turn = v;
                        }
                        other => {
                            stderr
                                .push_str(&format!("fos budget carve: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    "operator",
                    "workspace.budget.carve",
                    JsonVal::obj(vec![
                        ("agent", JsonVal::s(agent)),
                        ("amount", JsonVal::wide(amount)),
                        ("cleanup_reserve", JsonVal::wide(cleanup)),
                        ("final_turn_reserve", JsonVal::wide(final_turn)),
                    ]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(_) => {
                        if !want_json {
                            stdout.push_str(&format!(
                                "budget carved agent={agent} amount={amount} cleanup={cleanup} final={final_turn}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "lease" => {
                let Some((action, largs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos lease <acquire <agent> <path> [--reason <r>]|release <agent> <path>|list> [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => match self.call_hosted_plane(
                        "operator",
                        "workspace.lease.list",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(rep) => {
                            if !want_json {
                                let leases = rep
                                    .data
                                    .get("leases")
                                    .and_then(JsonVal::as_array)
                                    .unwrap_or(&[]);
                                stdout.push_str(&format!("active_leases={}\n", leases.len()));
                                for l in leases {
                                    // The holder chose the path. It must not write to
                                    // the terminal of the one who lists it.
                                    let path = l.get("path").and_then(|p| p.get("value"));
                                    let path = path.and_then(|p| p.get("untrusted"));
                                    let p = path.and_then(JsonVal::as_str).unwrap_or("-");
                                    let p = p.escape_debug();
                                    let h =
                                        l.get("holder").and_then(JsonVal::as_str).unwrap_or("-");
                                    let tok =
                                        l.get("fence_token").and_then(JsonVal::as_i64).unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "lease path={p} holder={h} fence={tok}\n"
                                    ));
                                }
                            }
                            0
                        }
                        Err(c) => c,
                    },
                    "acquire" => {
                        if largs.len() < 2 {
                            stderr.push_str(
                                "usage: fos lease acquire <agent> <path> [--reason <r>] [--json]\n",
                            );
                            return 2;
                        }
                        let agent = &largs[0];
                        let path = &largs[1];
                        let mut reason = String::from("fos-sh");
                        let mut i = 2;
                        while i < largs.len() {
                            if largs[i] == "--reason" {
                                i += 1;
                                let Some(r) = largs.get(i) else {
                                    stderr
                                        .push_str("fos lease acquire: --reason requires a value\n");
                                    return 2;
                                };
                                reason = r.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos lease acquire: unknown option `{}`\n",
                                    largs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            agent,
                            "workspace.lease.acquire",
                            JsonVal::obj(vec![
                                ("path", JsonVal::s(path)),
                                ("reason", JsonVal::s(&reason)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let fence = rep
                                        .data
                                        .get("fence_token")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "lease acquired agent={agent} path={path} fence={fence}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "release" => {
                        if largs.len() != 2 {
                            stderr.push_str("usage: fos lease release <agent> <path> [--json]\n");
                            return 2;
                        }
                        let agent = &largs[0];
                        let path = &largs[1];
                        match self.call_hosted_plane(
                            agent,
                            "workspace.lease.release",
                            JsonVal::obj(vec![("path", JsonVal::s(path))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!(
                                        "lease released agent={agent} path={path}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos lease: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "edit-status" => {
                let Some((agent, key, json_out)) = edit_status_request(rest) else {
                    let usage = "usage: fos edit-status <agent> --idem <key> [--json]";
                    emit_invalid_plane_arg(
                        usage,
                        rest.iter().any(|t| t == "--json"),
                        stdout,
                        stderr,
                    );
                    return 2;
                };
                match self.call_hosted_plane(
                    agent,
                    "workspace.edit.status",
                    JsonVal::obj(vec![("idempotency_key", JsonVal::s(key))]),
                    json_out,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !json_out {
                            let op = rep
                                .data
                                .get("op_id")
                                .and_then(JsonVal::as_str)
                                .unwrap_or_default();
                            let seq = rep
                                .data
                                .get("witness_seq")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or_default();
                            stdout.push_str(&format!(
                                "edit replayed op_id={op} charged=0 witness_seq={seq}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "edit" => {
                let Some(req) = edit_request(rest) else {
                    let usage = "usage: fos edit <agent> <path> <content> [--cost <n>] [--idem <key>] [--json]";
                    let err_json = if rest.len() >= 3 {
                        rest[3..].iter().any(|t| t == "--json")
                    } else {
                        rest.iter().any(|t| t == "--json")
                    };
                    emit_invalid_plane_arg(usage, err_json, stdout, stderr);
                    return 2;
                };
                let mut fields = vec![
                    ("path", JsonVal::s(req.path)),
                    ("content", JsonVal::s(req.content)),
                    ("cost", JsonVal::wide(req.cost)),
                ];
                if let Some(k) = req.idem {
                    fields.push(("idempotency_key", JsonVal::s(k)));
                }
                match self.call_hosted_plane(
                    req.agent,
                    "workspace.edit",
                    JsonVal::obj(fields),
                    req.json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !req.json {
                            let seq = rep
                                .data
                                .get("witness_seq")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let disposition = if rep.data.get("replayed").and_then(JsonVal::as_bool)
                                == Some(true)
                            {
                                "replayed"
                            } else {
                                "committed"
                            };
                            let op = rep
                                .data
                                .get("op_id")
                                .and_then(JsonVal::as_str)
                                .unwrap_or_default();
                            let charged = rep
                                .data
                                .get("charged")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or_default();
                            stdout.push_str(&format!(
                                "edit {disposition} agent={} path={} op_id={op} charged={charged} witness_seq={seq}\n",
                                req.agent, req.path
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "undo" => {
                let mut actor = String::from("operator");
                let mut fields: Vec<(&str, JsonVal)> = Vec::new();
                let mut i = 0;
                while i < filtered.len() {
                    match filtered[i].as_str() {
                        "--actor" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str("fos undo: --actor requires a name\n");
                                return 2;
                            };
                            actor = v.clone();
                        }
                        "--agent" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str("fos undo: --agent requires a name\n");
                                return 2;
                            };
                            fields.push(("agent", JsonVal::s(v)));
                        }
                        "--to-seq" => {
                            i += 1;
                            let Some(Ok(v)) = filtered.get(i).map(|s| s.parse::<u64>()) else {
                                stderr.push_str("fos undo: invalid --to-seq\n");
                                return 2;
                            };
                            fields.push(("to_seq", JsonVal::wide(v)));
                        }
                        "--force" => {
                            fields.push(("force", JsonVal::Bool(true)));
                        }
                        other => {
                            stderr.push_str(&format!("fos undo: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    &actor,
                    "workspace.undo",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let reverted = rep
                                .data
                                .get("undone_count")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let overridden = match rep.data.get("overridden_leases") {
                                Some(JsonVal::Arr(leases)) => leases.len(),
                                _ => 0,
                            };
                            stdout.push_str(&format!(
                                "undo complete reverted={reverted} overridden_leases={overridden}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "swarm" => {
                let Some((actor, run_id, method, request, json_out)) = swarm_request(rest) else {
                    let usage = "Use each option once and save the run ID for recovery. The minimum per-agent budget is 4.\n\
                                 fos swarm start --run-id <tag> [--agents <2..=12>] [--per-agent <n>] [--actor <name>] [--undo] [--json]\n\
                                 fos swarm status --run-id <tag> [--actor <name>] [--json]";
                    emit_invalid_plane_arg(
                        usage,
                        rest.iter().any(|t| t == "--json"),
                        stdout,
                        stderr,
                    );
                    return 2;
                };
                match self.call_hosted_plane(actor, method, request, json_out, stdout, stderr) {
                    Ok(rep) => {
                        if !json_out {
                            let files = rep
                                .data
                                .get("files_written")
                                .and_then(JsonVal::as_array)
                                .map(<[JsonVal]>::len)
                                .unwrap_or(0);
                            let conflict = rep
                                .data
                                .get("lease_conflict_verified")
                                .and_then(JsonVal::as_bool)
                                .unwrap_or(false);
                            stdout.push_str(&format!(
                                "swarm completed run_id={run_id} agents={} files_written={files} lease_conflict_verified={conflict} undone={} replayed={}\n",
                                rep.data.get("agent_count").and_then(JsonVal::as_i64).unwrap_or_default(),
                                rep.data.get("undone").and_then(JsonVal::as_bool).unwrap_or_default(),
                                rep.data.get("replayed").and_then(JsonVal::as_bool).unwrap_or_default(),
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "fork" => {
                let Some(branch) = filtered.first() else {
                    stderr.push_str("usage: fos fork <branch> [--actor <name>] [--json]\n");
                    return 2;
                };
                let mut actor = String::from("operator");
                let mut i = 1;
                while i < filtered.len() {
                    if filtered[i] == "--actor" {
                        i += 1;
                        let Some(v) = filtered.get(i) else {
                            stderr.push_str("fos fork: --actor requires a name\n");
                            return 2;
                        };
                        actor = v.clone();
                    } else {
                        stderr.push_str(&format!("fos fork: unknown option `{}`\n", filtered[i]));
                        return 2;
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    &actor,
                    "workspace.fork",
                    JsonVal::obj(vec![("branch", JsonVal::s(branch))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(_) => {
                        if !want_json {
                            stdout.push_str(&format!("fork created branch={branch}\n"));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "fork-edit" => {
                if filtered.len() < 4 {
                    stderr.push_str(
                        "usage: fos fork-edit <branch> <agent> <path> <content> [--cost <n>] [--json]\n",
                    );
                    return 2;
                }
                let branch = &filtered[0];
                let agent = &filtered[1];
                let path = &filtered[2];
                let content = &filtered[3];
                let mut cost = 1u64;
                let mut i = 4;
                while i < filtered.len() {
                    if filtered[i] == "--cost" {
                        i += 1;
                        let Some(Ok(v)) = filtered.get(i).map(|s| s.parse::<u64>()) else {
                            stderr.push_str("fos fork-edit: invalid --cost\n");
                            return 2;
                        };
                        cost = v;
                    } else {
                        stderr.push_str(&format!(
                            "fos fork-edit: unknown option `{}`\n",
                            filtered[i]
                        ));
                        return 2;
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    agent,
                    "workspace.fork.edit",
                    JsonVal::obj(vec![
                        ("branch", JsonVal::s(branch)),
                        ("path", JsonVal::s(path)),
                        ("content", JsonVal::s(content)),
                        ("cost", JsonVal::wide(cost)),
                    ]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(_) => {
                        if !want_json {
                            stdout.push_str(&format!(
                                "fork-edit committed branch={branch} agent={agent} path={path}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "compare" => {
                let args = if filtered.is_empty() {
                    JsonVal::obj(vec![])
                } else {
                    JsonVal::obj(vec![(
                        "branches",
                        JsonVal::Arr(filtered.iter().map(|b| JsonVal::s(b)).collect()),
                    )])
                };
                match self.call_hosted_plane(
                    "operator",
                    "workspace.compare",
                    args,
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let count = rep
                                .data
                                .get("branches")
                                .and_then(JsonVal::as_array)
                                .map(<[JsonVal]>::len)
                                .unwrap_or(0);
                            stdout.push_str(&format!("compare branches={count}\n"));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "promote" => {
                let Some(branch) = filtered.first() else {
                    stderr.push_str(
                        "usage: fos promote <branch> [--actor <name>] [--force] [--require-approval <op_id>] [--json]\n",
                    );
                    return 2;
                };
                let mut actor = String::from("operator");
                let mut force = false;
                let mut i = 1;
                while i < filtered.len() {
                    match filtered[i].as_str() {
                        "--actor" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str("fos promote: --actor requires a name\n");
                                return 2;
                            };
                            actor = v.clone();
                        }
                        "--force" => force = true,
                        other => {
                            stderr.push_str(&format!("fos promote: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                let fields = vec![
                    ("branch", JsonVal::s(branch)),
                    ("force", JsonVal::Bool(force)),
                ];
                match self.call_hosted_plane(
                    &actor,
                    "workspace.promote",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(_) => {
                        if !want_json {
                            stdout.push_str(&format!("fork promoted branch={branch}\n"));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "doctor" => {
                if !filtered.is_empty() {
                    stderr.push_str("usage: fos doctor [--json]\n");
                    return 2;
                }
                match self.call_hosted_plane(
                    "operator",
                    "plane.doctor",
                    JsonVal::obj(vec![]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let status = rep
                                .data
                                .get("overall_status")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("unknown");
                            let reads = rep
                                .data
                                .get("observed_reads")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let writes = rep
                                .data
                                .get("observed_writes")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let unchanged = rep
                                .data
                                .get("tree_unchanged")
                                .and_then(JsonVal::as_bool)
                                .unwrap_or(false);
                            let findings = rep
                                .data
                                .get("findings")
                                .and_then(JsonVal::as_array)
                                .map(<[JsonVal]>::len)
                                .unwrap_or(0);
                            stdout.push_str(&format!(
                                "doctor status={status} reads={reads} writes={writes} tree_unchanged={unchanged} findings={findings}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "approval" => {
                let Some((action, aargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos approval <challenge|vote|status> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "challenge" => {
                        if aargs.len() < 5 {
                            stderr.push_str(
                                "usage: fos approval challenge <op_id> <method> <args> <compensation> <nonce> [--actor <proposer>] [--ttl <ms>] [--json]\n<args> are the arguments of the request to approve, as a JSON object: workspace.promote '{\"branch\":\"b1\"}'\n",
                            );
                            return 2;
                        }
                        let op_id = &aargs[0];
                        let effect_method = &aargs[1];
                        let effect_args = &aargs[2];
                        let compensation = &aargs[3];
                        let nonce = &aargs[4];
                        let mut actor = String::from("operator");
                        let mut ttl_ms: u64 = 60_000;
                        let mut i = 5;
                        while i < aargs.len() {
                            match aargs[i].as_str() {
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = aargs.get(i) else {
                                        stderr.push_str(
                                            "fos approval challenge: --actor requires a value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                "--ttl" => {
                                    i += 1;
                                    let Some(v) = aargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str(
                                            "fos approval challenge: --ttl requires an integer\n",
                                        );
                                        return 2;
                                    };
                                    ttl_ms = v;
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos approval challenge: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "approval.challenge",
                            JsonVal::obj(vec![
                                ("operation_id", JsonVal::s(op_id)),
                                ("effect_method", JsonVal::s(effect_method)),
                                ("effect_args", JsonVal::s(effect_args)),
                                ("compensation_summary", JsonVal::s(compensation)),
                                ("presence_nonce", JsonVal::s(nonce)),
                                ("ttl_ms", JsonVal::wide(ttl_ms)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let dig = rep
                                        .data
                                        .get("canonical_digest")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "challenge op_id={op_id} proposer={actor} digest={dig}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "vote" => {
                        let [op_id, flag, reviewer] = aargs else {
                            stderr.push_str(
                                "usage: fos approval vote <op_id> --reviewer <name> [--json]\nIt shows the request at your terminal and asks whether you approve\n",
                            );
                            return 2;
                        };
                        if flag != "--reviewer" {
                            stderr
                                .push_str(&format!("fos approval vote: unknown option `{flag}`\n"));
                            return 2;
                        }
                        let mut refused = String::new();
                        let code = self.at_a_terminal(reviewer, &mut refused, |sh, terminal| {
                            sh.vote(terminal, op_id, reviewer, want_json, stdout, stderr)
                        });
                        stderr.push_str(&refused);
                        code
                    }
                    "list" => {
                        if !aargs.is_empty() {
                            stderr.push_str("usage: fos approval list [--json]\n");
                            return 2;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "approval.list",
                            JsonVal::obj(vec![]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let num = |k: &str| {
                                        rep.data
                                            .get(k)
                                            .and_then(|v| {
                                                v.as_i64()
                                                    .or_else(|| v.as_str()?.parse::<i64>().ok())
                                            })
                                            .unwrap_or(0)
                                    };
                                    let waiting = num("waiting_for_decision");
                                    let ready = num("ready_to_use");
                                    let total = num("total");
                                    let others = num("others_count");
                                    let truncated = rep
                                        .data
                                        .get("truncated")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    stdout.push_str(&format!(
                                        "approvals waiting={waiting} ready={ready} total={total} others={others} truncated={truncated}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "status" => {
                        let Some(op_id) = aargs.first() else {
                            stderr.push_str("usage: fos approval status <op_id> [--json]\n");
                            return 2;
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "approval.status",
                            JsonVal::obj(vec![("operation_id", JsonVal::s(op_id))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let count = rep
                                        .data
                                        .get("admitted_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let consumed = rep
                                        .data
                                        .get("consumed")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    let ready = rep
                                        .data
                                        .get("ready_for_execution")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    let effect = |key| {
                                        let effect = rep.data.get("effect")?;
                                        effect.get(key).and_then(JsonVal::as_str)
                                    };
                                    let method = effect("method").unwrap_or("-");
                                    let target = effect("target").unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "approval op_id={op_id} admitted={count} consumed={consumed} ready={ready} method={method} target={target}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos approval: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "session" => {
                let [action, name] = filtered.as_slice() else {
                    stderr.push_str("usage: fos session end <name>\n");
                    return 2;
                };
                if action != "end" {
                    stderr.push_str(&format!("fos session: unknown action `{action}`\n"));
                    return 2;
                }
                let mut refused = String::new();
                let code = self.at_a_terminal("operator", &mut refused, |sh, terminal| {
                    let shown = [("the session of", JsonVal::s(name))];
                    let answer = terminal.ask(&shown, "Write `end` to end it: ");
                    if !answer.is_ok_and(|answer| answer == "end") {
                        stderr.push_str(&format!("NOT_DECIDED: `{name}` keeps its session\n"));
                        return exit_for_class("denied");
                    }
                    let args = JsonVal::obj(vec![("name", JsonVal::s(name))]);
                    let ended = sh.call_hosted_plane(
                        "operator",
                        "session.end",
                        args,
                        want_json,
                        stdout,
                        stderr,
                    );
                    if ended.is_ok() && !want_json {
                        stdout.push_str(&format!("ended session of={name}\n"));
                    }
                    ended.err().unwrap_or(0)
                });
                stderr.push_str(&refused);
                code
            }
            "secret" => {
                let Some((action, sargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos secret <unlock|add|list|issue-ref|sign|rotate|revoke|export-raw> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "unlock" => {
                        let mut actor = String::from("operator");
                        let mut i = 0;
                        while i < sargs.len() {
                            match sargs[i].as_str() {
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = sargs.get(i) else {
                                        stderr.push_str(
                                            "fos secret unlock: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                word if !word.starts_with("--") => {
                                    return secret_as_word("fos secret unlock", stderr);
                                }
                                _ => {
                                    stderr.push_str(
                                        "fos secret unlock: invalid option (usage: fos secret unlock [--actor <op>] [--json])\n",
                                    );
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let passphrase =
                            match self.secret("fos secret unlock", "passphrase", stderr) {
                                Ok(secret) => secret,
                                Err(code) => return code,
                            };
                        let fields = vec![("passphrase", JsonVal::s(&passphrase))];
                        match self.call_hosted_plane(
                            &actor,
                            "secret.unlock",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!(
                                        "vault unlocked operator={actor} seal=verified\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "add" => {
                        let Some(secret_id) = sargs.first() else {
                            stderr.push_str(
                                "usage: fos secret add <secret_id> [--actor <op>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actor = String::from("operator");
                        let mut i = 1;
                        while i < sargs.len() {
                            if sargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = sargs.get(i) else {
                                    stderr.push_str("fos secret add: --actor requires value\n");
                                    return 2;
                                };
                                actor = v.clone();
                            } else if !sargs[i].starts_with("--") {
                                return secret_as_word("fos secret add <secret_id>", stderr);
                            } else {
                                stderr.push_str(
                                    "fos secret add: invalid option (usage: fos secret add <secret_id> [--actor <op>] [--json])\n",
                                );
                                return 2;
                            }
                            i += 1;
                        }
                        let value = match self.secret("fos secret add", "value", stderr) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        match self.call_hosted_plane(
                            &actor,
                            "secret.add",
                            JsonVal::obj(vec![
                                ("secret_id", JsonVal::s(secret_id)),
                                ("value", JsonVal::s(&value)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ver = rep
                                        .data
                                        .get("version")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "secret stored id={secret_id} version={ver}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "list" => {
                        let mut actor = String::from("operator");
                        let mut i = 0;
                        while i < sargs.len() {
                            if sargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = sargs.get(i) else {
                                    stderr.push_str("fos secret list: --actor requires value\n");
                                    return 2;
                                };
                                actor = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos secret list: unknown option `{}`\n",
                                    sargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "secret.list",
                            JsonVal::obj(vec![]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let list = rep
                                        .data
                                        .get("secrets")
                                        .and_then(JsonVal::as_array)
                                        .unwrap_or(&[]);
                                    stdout.push_str(&format!("secrets={}\n", list.len()));
                                    for item in list {
                                        let id = item
                                            .get("secret_id")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        let ver = item
                                            .get("version")
                                            .and_then(JsonVal::as_i64)
                                            .unwrap_or(0);
                                        let rev = item
                                            .get("revoked")
                                            .and_then(JsonVal::as_bool)
                                            .unwrap_or(false);
                                        let fp = item
                                            .get("fingerprint_prefix")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        stdout.push_str(&format!(
                                            "secret id={id} version={ver} revoked={rev} fp={fp}\n"
                                        ));
                                    }
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "issue-ref" => {
                        if sargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos secret issue-ref <ref_id> <client_id> <secret_id> <destination> [--uses <n>] [--actor <op>] [--json]\n",
                            );
                            return 2;
                        }
                        let ref_id = &sargs[0];
                        let client_id = &sargs[1];
                        let secret_id = &sargs[2];
                        let destination = &sargs[3];
                        let mut uses: u64 = 8;
                        let mut actor = String::from("operator");
                        let mut i = 4;
                        while i < sargs.len() {
                            match sargs[i].as_str() {
                                "--uses" => {
                                    i += 1;
                                    let Some(v) = sargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str(
                                            "fos secret issue-ref: --uses requires an integer\n",
                                        );
                                        return 2;
                                    };
                                    uses = v;
                                }
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = sargs.get(i) else {
                                        stderr.push_str(
                                            "fos secret issue-ref: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos secret issue-ref: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "secret.issue-ref",
                            JsonVal::obj(vec![
                                ("ref_id", JsonVal::s(ref_id)),
                                ("client_id", JsonVal::s(client_id)),
                                ("secret_id", JsonVal::s(secret_id)),
                                ("allowed_destination", JsonVal::s(destination)),
                                ("remaining_uses", JsonVal::wide(uses)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!(
                                        "credential-ref issued ref={ref_id} client={client_id} secret={secret_id} uses={uses}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "sign" => {
                        let [ref_id, client_id, destination, payload_digest] = sargs else {
                            stderr.push_str(
                                "usage: fos secret sign <ref_id> <client_id> <destination> <payload_digest> [--json]\n",
                            );
                            return 2;
                        };
                        match self.call_hosted_plane(
                            client_id,
                            "secret.sign",
                            JsonVal::obj(vec![
                                ("ref_id", JsonVal::s(ref_id)),
                                ("destination", JsonVal::s(destination)),
                                ("payload_digest", JsonVal::s(payload_digest)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ver = rep
                                        .data
                                        .get("secret_version")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let sig = rep
                                        .data
                                        .get("signature_hex")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "signed ref={ref_id} version={ver} sig={sig}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "rotate" => {
                        let Some(secret_id) = sargs.first() else {
                            stderr.push_str(
                                "usage: fos secret rotate <secret_id> [--expected-version <n>] [--actor <op>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actor = String::from("operator");
                        let mut version = None;
                        let mut i = 1;
                        while i < sargs.len() {
                            if sargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = sargs.get(i) else {
                                    stderr.push_str("fos secret rotate: --actor requires value\n");
                                    return 2;
                                };
                                actor = v.clone();
                            } else if sargs[i] == "--expected-version" {
                                i += 1;
                                version = sargs.get(i).and_then(|v| v.parse::<u64>().ok());
                                if version.is_none_or(|n| n < 1) {
                                    stderr.push_str(
                                        "fos secret rotate: --expected-version requires a number\n",
                                    );
                                    return 2;
                                }
                            } else if !sargs[i].starts_with("--") {
                                return secret_as_word("fos secret rotate <secret_id>", stderr);
                            } else {
                                stderr.push_str(
                                    "fos secret rotate: invalid option (usage: fos secret rotate <secret_id> [--expected-version <n>] [--actor <op>] [--json])\n",
                                );
                                return 2;
                            }
                            i += 1;
                        }
                        let value = match self.secret("fos secret rotate", "new value", stderr) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        // Whoever types this means the version that is there now.
                        if version.is_none() {
                            // The approval is for the rotation alone.
                            let approval = self.approval.take();
                            let mut listing = String::new();
                            let listed = self.call_hosted_plane(
                                &actor,
                                "secret.list",
                                JsonVal::obj(vec![]),
                                want_json,
                                &mut listing,
                                stderr,
                            );
                            self.approval = approval;
                            let listed = match listed {
                                Ok(rep) => rep.data,
                                Err(c) => {
                                    stdout.push_str(&listing);
                                    return c;
                                }
                            };
                            let rows = listed.get("secrets").and_then(JsonVal::as_array);
                            let named = |row: &&JsonVal| {
                                row.get("secret_id").and_then(JsonVal::as_str)
                                    == Some(secret_id.as_str())
                            };
                            let row = rows.unwrap_or(&[]).iter().find(named);
                            version = row
                                .and_then(|row| row.get("version"))
                                .and_then(JsonVal::as_i64)
                                .and_then(|n| u64::try_from(n).ok());
                        }
                        let version = JsonVal::wide(version.unwrap_or(0));
                        match self.call_hosted_plane(
                            &actor,
                            "secret.rotate",
                            JsonVal::obj(vec![
                                ("secret_id", JsonVal::s(secret_id)),
                                ("value", JsonVal::s(&value)),
                                ("expected_version", version),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ver = rep
                                        .data
                                        .get("version")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "secret rotated id={secret_id} version={ver}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "revoke" => {
                        let Some(secret_id) = sargs.first() else {
                            stderr.push_str(
                                "usage: fos secret revoke <secret_id> [--actor <op>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actor = String::from("operator");
                        let mut i = 1;
                        while i < sargs.len() {
                            if sargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = sargs.get(i) else {
                                    stderr.push_str("fos secret revoke: --actor requires value\n");
                                    return 2;
                                };
                                actor = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos secret revoke: unknown option `{}`\n",
                                    sargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "secret.revoke",
                            JsonVal::obj(vec![("secret_id", JsonVal::s(secret_id))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!("secret revoked id={secret_id}\n"));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "export-raw" => {
                        let Some(secret_id) = sargs.first() else {
                            stderr.push_str(
                                "usage: fos secret export-raw <secret_id> [--actor <client>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actor = String::from("agent-client");
                        let mut i = 1;
                        while i < sargs.len() {
                            if sargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = sargs.get(i) else {
                                    stderr.push_str(
                                        "fos secret export-raw: --actor requires value\n",
                                    );
                                    return 2;
                                };
                                actor = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos secret export-raw: unknown option `{}`\n",
                                    sargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "secret.export-raw",
                            JsonVal::obj(vec![("secret_id", JsonVal::s(secret_id))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => 0,
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos secret: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "confinement" => {
                if let Some(unknown) = filtered.first() {
                    stderr.push_str(&format!("fos confinement: unknown option `{unknown}`\n"));
                    return 2;
                }
                match self.call_hosted_plane(
                    "operator",
                    "plane.confinement",
                    JsonVal::obj(vec![]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let os = rep.data.get("os").and_then(JsonVal::as_str).unwrap_or("-");
                            let lvl = rep
                                .data
                                .get("achieved_level")
                                .and_then(JsonVal::as_str)
                                .unwrap_or("-");
                            let kf = rep
                                .data
                                .get("kernel_fencing")
                                .and_then(JsonVal::as_bool)
                                .unwrap_or(false);
                            stdout.push_str(&format!(
                                "confinement os={os} level={lvl} kernel_fencing={kf}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "config" => {
                let Some((action, cargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos config <get|set|rollback|trial-start|trial-eval|views|import-view> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "get" => {
                        let fields = if let Some(key) = cargs.first() {
                            vec![("key", JsonVal::s(key))]
                        } else {
                            vec![]
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "config.get",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let rev = rep
                                        .data
                                        .get("revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let head = rep
                                        .data
                                        .get("authority_head")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout
                                        .push_str(&format!("config revision={rev} head={head}\n"));
                                    if let Some(entries) =
                                        rep.data.get("entries").and_then(JsonVal::as_array)
                                    {
                                        for e in entries {
                                            let k = e
                                                .get("key")
                                                .and_then(JsonVal::as_str)
                                                .unwrap_or("-");
                                            let owner = e
                                                .get("owner")
                                                .and_then(JsonVal::as_str)
                                                .unwrap_or("-");
                                            let v_str = match e.get("value") {
                                                Some(JsonVal::Str(s)) => s.clone(),
                                                Some(JsonVal::Int(n)) => n.to_string(),
                                                Some(JsonVal::Bool(b)) => b.to_string(),
                                                _ => "-".to_string(),
                                            };
                                            stdout
                                                .push_str(&format!("{k}={v_str} owner={owner}\n"));
                                        }
                                    }
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "set" => {
                        let mut expected_head: Option<String> = None;
                        let mut actor = String::from("operator");
                        let mut pairs: Vec<(String, String)> = Vec::new();
                        let mut pos: Vec<String> = Vec::new();
                        let mut i = 0;
                        while i < cargs.len() {
                            match cargs[i].as_str() {
                                "--expected-head" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str(
                                            "fos config set: --expected-head requires a value\n",
                                        );
                                        return 2;
                                    };
                                    expected_head = Some(v.clone());
                                }
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str("fos config set: --actor requires value\n");
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other if other.starts_with('-') => {
                                    stderr.push_str(&format!(
                                        "fos config set: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                                tok => {
                                    if let Some((k, v)) = tok.split_once('=') {
                                        pairs.push((k.to_string(), v.to_string()));
                                    } else {
                                        pos.push(tok.to_string());
                                    }
                                }
                            }
                            i += 1;
                        }
                        if pos.len() == 2 && pairs.is_empty() {
                            pairs.push((pos[0].clone(), pos[1].clone()));
                        } else if !pos.is_empty() {
                            stderr.push_str(
                                "usage: fos config set <key=val>... | <key> <val> --expected-head <head> [--actor <p>] [--require-approval <op>] [--json]\n",
                            );
                            return 2;
                        }
                        let Some(exp_head) = expected_head else {
                            stderr.push_str("fos config set: --expected-head is required\n");
                            return 2;
                        };
                        if pairs.is_empty() {
                            stderr.push_str("fos config set: at least one key/value required\n");
                            return 2;
                        }
                        let changes_obj = JsonVal::Obj(
                            pairs
                                .into_iter()
                                .map(|(k, v)| (k, JsonVal::Str(v)))
                                .collect(),
                        );
                        let fields = vec![
                            ("expected_head", JsonVal::s(&exp_head)),
                            ("coerce_strings", JsonVal::Bool(true)),
                            ("changes", changes_obj),
                        ];
                        match self.call_hosted_plane(
                            &actor,
                            "config.commit",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let rev = rep
                                        .data
                                        .get("revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let head = rep
                                        .data
                                        .get("new_head")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "config committed revision={rev} head={head}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "rollback" => {
                        let Some(rev_s) = cargs.first() else {
                            stderr.push_str(
                                "usage: fos config rollback <revision> [--actor <p>] [--require-approval <op>] [--json]\n",
                            );
                            return 2;
                        };
                        let Ok(target_rev) = rev_s.parse::<u64>() else {
                            stderr.push_str("fos config rollback: revision must be an integer\n");
                            return 2;
                        };
                        let mut actor = String::from("admin:sys");
                        let mut i = 1;
                        while i < cargs.len() {
                            match cargs[i].as_str() {
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str(
                                            "fos config rollback: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos config rollback: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let fields = vec![("target_revision", JsonVal::wide(target_rev))];
                        match self.call_hosted_plane(
                            &actor,
                            "config.rollback",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let rev = rep
                                        .data
                                        .get("revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let head = rep
                                        .data
                                        .get("new_head")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "config rolled-back revision={rev} restored_from={target_rev} head={head}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "trial-start" => {
                        if cargs.len() < 3 {
                            stderr.push_str(
                                "usage: fos config trial-start <trial_id> <key> <val> --expected-head <head> [--deadline-tick <tick>] [--actor <p>] [--json]\n",
                            );
                            return 2;
                        }
                        let trial_id = &cargs[0];
                        let key = &cargs[1];
                        let val = &cargs[2];
                        let mut expected_head: Option<String> = None;
                        let mut deadline: u64 = 100;
                        let mut actor = String::from("operator");
                        let mut i = 3;
                        while i < cargs.len() {
                            match cargs[i].as_str() {
                                "--expected-head" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str("fos config trial-start: --expected-head requires value\n");
                                        return 2;
                                    };
                                    expected_head = Some(v.clone());
                                }
                                "--deadline-tick" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str(
                                            "fos config trial-start: --deadline-tick requires integer\n",
                                        );
                                        return 2;
                                    };
                                    deadline = v;
                                }
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str(
                                            "fos config trial-start: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos config trial-start: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let Some(exp_head) = expected_head else {
                            stderr
                                .push_str("fos config trial-start: --expected-head is required\n");
                            return 2;
                        };
                        let changes_obj =
                            JsonVal::Obj(vec![(key.clone(), JsonVal::Str(val.clone()))]);
                        match self.call_hosted_plane(
                            &actor,
                            "config.trial.start",
                            JsonVal::obj(vec![
                                ("trial_id", JsonVal::s(trial_id)),
                                ("expected_head", JsonVal::s(&exp_head)),
                                ("deadline_tick", JsonVal::wide(deadline)),
                                ("coerce_strings", JsonVal::Bool(true)),
                                ("changes", changes_obj),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let rev = rep
                                        .data
                                        .get("trial_revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "config trial started id={trial_id} revision={rev} deadline={deadline}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "trial-eval" => {
                        let Some(tick_s) = cargs.first() else {
                            stderr.push_str(
                                "usage: fos config trial-eval <now_tick> [--confirm|--withhold] [--actor <p>] [--json]\n",
                            );
                            return 2;
                        };
                        let Ok(now_tick) = tick_s.parse::<u64>() else {
                            stderr.push_str("fos config trial-eval: now_tick must be integer\n");
                            return 2;
                        };
                        let mut health = false;
                        let mut actor = String::from("operator");
                        let mut i = 1;
                        while i < cargs.len() {
                            match cargs[i].as_str() {
                                "--confirm" => health = true,
                                "--withhold" => health = false,
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i) else {
                                        stderr.push_str(
                                            "fos config trial-eval: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos config trial-eval: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "config.trial.eval",
                            JsonVal::obj(vec![
                                ("now_tick", JsonVal::wide(now_tick)),
                                ("health_credited", JsonVal::Bool(health)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let outc = rep
                                        .data
                                        .get("outcome")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let rev = rep
                                        .data
                                        .get("revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "config trial outcome={outc} revision={rev}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "views" => {
                        let mut zone: Option<String> = None;
                        let mut i = 0;
                        while i < cargs.len() {
                            if cargs[i] == "--zone" {
                                i += 1;
                                let Some(v) = cargs.get(i) else {
                                    stderr.push_str("fos config views: --zone requires a name\n");
                                    return 2;
                                };
                                zone = Some(v.clone());
                            } else {
                                stderr.push_str(&format!(
                                    "fos config views: unknown option `{}`\n",
                                    cargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        let fields = if let Some(ref z) = zone {
                            vec![("zone", JsonVal::s(z))]
                        } else {
                            vec![]
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "config.views",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let rev = rep
                                        .data
                                        .get("revision")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let dig = rep
                                        .data
                                        .get("views_digest")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let z = rep
                                        .data
                                        .get("synced_zone")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "config views revision={rev} synced_zone={z} digest={dig}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "import-view" => {
                        if cargs.len() < 2 {
                            stderr.push_str(
                                "usage: fos config import-view <view_name> <contents> [--json]\n",
                            );
                            return 2;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "config.import-view",
                            JsonVal::obj(vec![
                                ("view", JsonVal::s(&cargs[0])),
                                ("contents", JsonVal::s(&cargs[1])),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => 0,
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos config: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "audit" => {
                let Some((action, aargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos audit <record|checkpoint|use-cert|non-use-cert> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "record" => {
                        if aargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos audit record <principal> <kind> <handle> <subtree> [--from <parent>] [--sink <url>] [--json]\n",
                            );
                            return 2;
                        }
                        let target_p = &aargs[0];
                        let kind = &aargs[1];
                        let handle = &aargs[2];
                        let subtree = &aargs[3];
                        let mut from: Option<String> = None;
                        let mut sink: Option<String> = None;
                        let mut i = 4;
                        while i < aargs.len() {
                            match aargs[i].as_str() {
                                "--from" => {
                                    i += 1;
                                    let Some(v) = aargs.get(i) else {
                                        stderr
                                            .push_str("fos audit record: --from requires value\n");
                                        return 2;
                                    };
                                    from = Some(v.clone());
                                }
                                "--sink" => {
                                    i += 1;
                                    let Some(v) = aargs.get(i) else {
                                        stderr
                                            .push_str("fos audit record: --sink requires value\n");
                                        return 2;
                                    };
                                    sink = Some(v.clone());
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos audit record: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("kind", JsonVal::s(kind)),
                            ("handle_id", JsonVal::s(handle)),
                            ("subtree", JsonVal::s(subtree)),
                        ];
                        if let Some(ref p) = from {
                            fields.push(("delegated_from", JsonVal::s(p)));
                        }
                        if let Some(ref s) = sink {
                            fields.push(("sink", JsonVal::s(s)));
                        }
                        match self.call_hosted_plane(
                            target_p,
                            "audit.record",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let seq =
                                        rep.data.get("seq").and_then(JsonVal::as_i64).unwrap_or(0);
                                    let root = rep
                                        .data
                                        .get("merkle_root")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let short = prefix_utf8(root, 16);
                                    stdout.push_str(&format!(
                                        "audit recorded seq={seq} principal={target_p} kind={kind} merkle={short}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "checkpoint" => match self.call_hosted_plane(
                        "operator",
                        "audit.checkpoint",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(rep) => {
                            if !want_json {
                                let s0 = rep
                                    .data
                                    .get("start_seq")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                let s1 = rep
                                    .data
                                    .get("end_seq")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                let root = rep
                                    .data
                                    .get("merkle_root")
                                    .and_then(JsonVal::as_str)
                                    .unwrap_or("-");
                                let ret = rep
                                    .data
                                    .get("retired_handles")
                                    .and_then(JsonVal::as_array)
                                    .map(<[JsonVal]>::len)
                                    .unwrap_or(0);
                                let short = prefix_utf8(root, 16);
                                stdout.push_str(&format!(
                                    "audit checkpoint seq={s0}..{s1} merkle={short} retired={ret}\n"
                                ));
                            }
                            0
                        }
                        Err(c) => c,
                    },
                    "use-cert" => {
                        let Some(root_p) = aargs.first() else {
                            stderr.push_str(
                                "usage: fos audit use-cert <root_principal> [--allow-sink <url>]... [--json]\n",
                            );
                            return 2;
                        };
                        let mut sinks: Vec<JsonVal> = Vec::new();
                        let mut i = 1;
                        while i < aargs.len() {
                            match aargs[i].as_str() {
                                "--allow-sink" => {
                                    i += 1;
                                    let Some(v) = aargs.get(i) else {
                                        stderr.push_str(
                                            "fos audit use-cert: --allow-sink requires value\n",
                                        );
                                        return 2;
                                    };
                                    sinks.push(JsonVal::s(v));
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos audit use-cert: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "audit.cert.use",
                            JsonVal::obj(vec![
                                ("root_principal", JsonVal::s(root_p)),
                                ("allowed_sinks", JsonVal::Arr(sinks)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let v = rep
                                        .data
                                        .get("verdict")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let cnt = rep
                                        .data
                                        .get("receipt_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let reason = rep
                                        .data
                                        .get("reason")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "audit use-cert principal={root_p} verdict={v} receipts={cnt} reason={reason} covers=reported-sends\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "non-use-cert" => {
                        if aargs.len() < 2 {
                            stderr.push_str(
                                "usage: fos audit non-use-cert <root_principal> <protected_subtree> [--json]\n",
                            );
                            return 2;
                        }
                        let root_p = &aargs[0];
                        let subtree = &aargs[1];
                        if let Some(other) = aargs.get(2) {
                            stderr.push_str(&format!(
                                "fos audit non-use-cert: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        let fields = vec![
                            ("root_principal", JsonVal::s(root_p)),
                            ("protected_subtree", JsonVal::s(subtree)),
                        ];
                        match self.call_hosted_plane(
                            "operator",
                            "audit.cert.non-use",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let v = rep
                                        .data
                                        .get("verdict")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let cnt = rep
                                        .data
                                        .get("receipt_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let reason = rep
                                        .data
                                        .get("reason")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "audit non-use-cert principal={root_p} subtree={subtree} verdict={v} receipts={cnt} reason={reason} covers=changes-through-this-server\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos audit: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "crash" => {
                let Some((action, crargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos crash <list|show|view|seal-core|harvest|unlock-vault|lock-vault|open-harvest> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => match self.call_hosted_plane(
                        "operator",
                        "crash.list",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(rep) => {
                            if !want_json {
                                let cnt =
                                    rep.data.get("count").and_then(JsonVal::as_i64).unwrap_or(0);
                                let harv = rep
                                    .data
                                    .get("harvested_count")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                let unlocked = rep
                                    .data
                                    .get("vault_unlocked")
                                    .and_then(JsonVal::as_bool)
                                    .unwrap_or(false);
                                let egress = rep
                                    .data
                                    .get("external_egress_bytes")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                stdout.push_str(&format!(
                                    "crashes count={cnt} harvested={harv} vault_unlocked={unlocked} egress={egress}\n"
                                ));
                                if let Some(arr) =
                                    rep.data.get("crashes").and_then(JsonVal::as_array)
                                {
                                    for c in arr {
                                        let id = c
                                            .get("crash_id")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        let kind =
                                            c.get("kind").and_then(JsonVal::as_str).unwrap_or("-");
                                        let comp = c
                                            .get("component")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        let trap = c
                                            .get("trap_or_signal")
                                            .and_then(JsonVal::as_str)
                                            .unwrap_or("-");
                                        stdout.push_str(&format!(
                                            "{id} kind={kind} component={comp} trap={trap}\n"
                                        ));
                                    }
                                }
                            }
                            0
                        }
                        Err(c) => c,
                    },
                    "view" | "show" => {
                        let Some(crash_id) = crargs.first() else {
                            stderr.push_str(
                                "usage: fos crash view <crash_id> [--clearance <public|operator|private_secret>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut clearance = String::from("public");
                        let mut i = 1;
                        while i < crargs.len() {
                            if crargs[i] == "--clearance" {
                                i += 1;
                                let Some(v) = crargs.get(i) else {
                                    stderr.push_str("fos crash view: --clearance requires value\n");
                                    return 2;
                                };
                                clearance = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos crash view: unknown option `{}`\n",
                                    crargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "crash.view",
                            JsonVal::obj(vec![
                                ("crash_id", JsonVal::s(crash_id)),
                                ("clearance", JsonVal::s(&clearance)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let comp = rep
                                        .data
                                        .get("component")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let trap = rep
                                        .data
                                        .get("trap_or_signal")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let rid = rep
                                        .data
                                        .get("region_id")
                                        .and_then(JsonVal::as_i64)
                                        .map_or_else(|| "-".to_string(), |v| v.to_string());
                                    let fcnt = match rep.data.get("backtrace_state") {
                                        Some(JsonVal::Str(state)) => state.clone(),
                                        _ => rep
                                            .data
                                            .get("symbolized_frames")
                                            .and_then(JsonVal::as_array)
                                            .map_or_else(
                                                || "-".to_string(),
                                                |a| a.len().to_string(),
                                            ),
                                    };
                                    stdout.push_str(&format!(
                                        "crash {crash_id} clearance={clearance} component={comp} trap={trap} region={rid} frames={fcnt}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "seal-core" => {
                        let Some((crash_id, more)) = crargs.split_first() else {
                            stderr.push_str(
                                "usage: fos crash seal-core <crash_id> [--json]. Choose a captured ID from fos crash list.\n",
                            );
                            return 2;
                        };
                        if !more.is_empty() {
                            return secret_as_word("fos crash seal-core <crash_id>", stderr);
                        }
                        let vault_key =
                            match self.secret("fos crash seal-core", "vault key", stderr) {
                                Ok(secret) => secret,
                                Err(code) => return code,
                            };
                        match self.call_hosted_plane(
                            "operator",
                            "crash.seal-core",
                            JsonVal::obj(vec![
                                ("crash_id", JsonVal::s(crash_id)),
                                ("vault_key", JsonVal::s(&vault_key)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let bytes = rep
                                        .data
                                        .get("ciphertext_bytes")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let absent = rep
                                        .data
                                        .get("plaintext_absent_in_blob")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    let egress = rep
                                        .data
                                        .get("external_egress_bytes")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "crash sealed id={crash_id} bytes={bytes} plaintext_absent={absent} egress={egress}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "harvest" => {
                        let mut slot = String::from("slot-a");
                        let mut replay = false;
                        let mut i = 0;
                        while i < crargs.len() {
                            match crargs[i].as_str() {
                                "--slot" => {
                                    i += 1;
                                    let Some(v) = crargs.get(i) else {
                                        stderr
                                            .push_str("fos crash harvest: --slot requires value\n");
                                        return 2;
                                    };
                                    slot = v.clone();
                                }
                                "--replay" => replay = true,
                                other => {
                                    stderr.push_str(&format!(
                                        "fos crash harvest: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "crash.harvest",
                            JsonVal::obj(vec![
                                ("active_slot", JsonVal::s(&slot)),
                                ("replay_last", JsonVal::Bool(replay)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let id = rep
                                        .data
                                        .get("crash_id")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let total = rep
                                        .data
                                        .get("harvested_count")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let egress = rep
                                        .data
                                        .get("external_egress_bytes")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "crash harvested id={id} slot={slot} total={total} egress={egress}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "unlock-vault" => {
                        if !crargs.is_empty() {
                            return secret_as_word("fos crash unlock-vault", stderr);
                        }
                        let key = match self.secret("fos crash unlock-vault", "vault key", stderr) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "crash.unlock-vault",
                            JsonVal::obj(vec![("vault_key", JsonVal::s(&key))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str("crash vault unlocked=true egress=0\n");
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "lock-vault" => match self.call_hosted_plane(
                        "operator",
                        "crash.unlock-vault",
                        JsonVal::obj(vec![("lock", JsonVal::Bool(true))]),
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(_) => {
                            if !want_json {
                                stdout.push_str("crash vault unlocked=false egress=0\n");
                            }
                            0
                        }
                        Err(c) => c,
                    },
                    "open-harvest" => {
                        let Some(crash_id) = crargs.first() else {
                            stderr.push_str(
                                "usage: fos crash open-harvest <crash_id> [--clearance <public|operator|private_secret>] [--key] [--json]\n",
                            );
                            return 2;
                        };
                        let mut clearance = String::from("operator");
                        let mut with_key = false;
                        let mut i = 1;
                        while i < crargs.len() {
                            match crargs[i].as_str() {
                                "--clearance" => {
                                    i += 1;
                                    let Some(v) = crargs.get(i) else {
                                        stderr.push_str(
                                            "fos crash open-harvest: --clearance requires value\n",
                                        );
                                        return 2;
                                    };
                                    clearance = v.clone();
                                }
                                // The vault key then comes as every other secret does.
                                "--key" => with_key = true,
                                word if !word.starts_with("--") => {
                                    return secret_as_word(
                                        "fos crash open-harvest <crash_id> --key",
                                        stderr,
                                    );
                                }
                                _ => {
                                    stderr.push_str(
                                        "fos crash open-harvest: invalid option (usage: fos crash open-harvest <crash_id> [--clearance <public|operator|private_secret>] [--key] [--json])\n",
                                    );
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("crash_id", JsonVal::s(crash_id)),
                            ("clearance", JsonVal::s(&clearance)),
                        ];
                        if with_key {
                            let key =
                                match self.secret("fos crash open-harvest", "vault key", stderr) {
                                    Ok(secret) => secret,
                                    Err(code) => return code,
                                };
                            fields.push(("key", JsonVal::s(&key)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "crash.open-harvest",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let comp = rep
                                        .data
                                        .get("component")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let trap = rep
                                        .data
                                        .get("trap_or_signal")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let rid = rep
                                        .data
                                        .get("region_id")
                                        .and_then(JsonVal::as_i64)
                                        .map_or_else(|| "-".to_string(), |v| v.to_string());
                                    stdout.push_str(&format!(
                                        "crash opened id={crash_id} clearance={clearance} component={comp} trap={trap} region={rid}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos crash: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "graph" => {
                let Some((action, gargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos graph <add-node|add-edge|query> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "add-node" => {
                        if gargs.len() < 2 {
                            stderr.push_str(
                                "usage: fos graph add-node <id> <scope> [label] [--json]\n",
                            );
                            return 2;
                        }
                        let id = &gargs[0];
                        let scope = &gargs[1];
                        let label = gargs.get(2).map(String::as_str).unwrap_or("");
                        match self.call_hosted_plane(
                            "operator",
                            "graph.add-node",
                            JsonVal::obj(vec![
                                ("id", JsonVal::s(id)),
                                ("scope", JsonVal::s(scope)),
                                ("label", JsonVal::s(label)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let cut = rep
                                        .data
                                        .get("cut_generation")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "graph node added id={id} scope={scope} cut={cut}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "add-edge" => {
                        if gargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos graph add-edge <from> <to> <kind> <scope> [--json]\n",
                            );
                            return 2;
                        }
                        let from = &gargs[0];
                        let to = &gargs[1];
                        let kind = &gargs[2];
                        let scope = &gargs[3];
                        match self.call_hosted_plane(
                            "operator",
                            "graph.add-edge",
                            JsonVal::obj(vec![
                                ("from", JsonVal::s(from)),
                                ("to", JsonVal::s(to)),
                                ("kind", JsonVal::s(kind)),
                                ("scope", JsonVal::s(scope)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let cut = rep
                                        .data
                                        .get("cut_generation")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "graph edge added {from}->{to} kind={kind} scope={scope} cut={cut}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "query" => {
                        let Some(root) = gargs.first() else {
                            stderr.push_str(
                                "usage: fos graph query <root> --scope <s1> [--scope <s2>...] [--json]\n",
                            );
                            return 2;
                        };
                        let mut scopes: Vec<JsonVal> = Vec::new();
                        let mut i = 1;
                        while i < gargs.len() {
                            if gargs[i] == "--scope" {
                                i += 1;
                                let Some(v) = gargs.get(i) else {
                                    stderr.push_str("fos graph query: --scope requires value\n");
                                    return 2;
                                };
                                scopes.push(JsonVal::s(v));
                            } else {
                                stderr.push_str(&format!(
                                    "fos graph query: unknown option `{}`\n",
                                    gargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        if scopes.is_empty() {
                            stderr.push_str(
                                "fos graph query: at least one --scope <name> is required\n",
                            );
                            return 2;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "graph.query",
                            JsonVal::obj(vec![
                                ("root", JsonVal::s(root)),
                                ("scopes", JsonVal::Arr(scopes)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ncnt = rep
                                        .data
                                        .get("reachable_nodes")
                                        .and_then(JsonVal::as_array)
                                        .map(<[JsonVal]>::len)
                                        .unwrap_or(0);
                                    let ecnt = rep
                                        .data
                                        .get("reachable_edges")
                                        .and_then(JsonVal::as_array)
                                        .map(<[JsonVal]>::len)
                                        .unwrap_or(0);
                                    let fuel = rep
                                        .data
                                        .get("fuel_units")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let req = rep
                                        .data
                                        .get("reference_equivalent")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    let dig = rep
                                        .data
                                        .get("digest")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let short = prefix_utf8(dig, 16);
                                    stdout.push_str(&format!(
                                        "graph query root={root} nodes={ncnt} edges={ecnt} fuel={fuel} ref_eq={req} digest={short}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos graph: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "identity" => {
                let Some((action, idargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos identity <enroll|password-login|may-approve|delegate|revoke|auth|bind-agent> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "enroll" => {
                        if idargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos identity enroll <enroll_id> <login_id:fp> <approval_id:fp> <recovery_id:fp> [--host <h>] [--challenge <c>] [--json]\n",
                            );
                            return 2;
                        }
                        let enroll_id = &idargs[0];
                        let Some((l_id, l_fp)) = idargs[1].split_once(':') else {
                            stderr.push_str("fos identity enroll: expected login_id:fp\n");
                            return 2;
                        };
                        let Some((a_id, a_fp)) = idargs[2].split_once(':') else {
                            stderr.push_str("fos identity enroll: expected approval_id:fp\n");
                            return 2;
                        };
                        let Some((r_id, r_fp)) = idargs[3].split_once(':') else {
                            stderr.push_str("fos identity enroll: expected recovery_id:fp\n");
                            return 2;
                        };
                        let mut host: Option<String> = None;
                        let mut chal: Option<String> = None;
                        let mut i = 4;
                        while i < idargs.len() {
                            match idargs[i].as_str() {
                                "--host" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i) else {
                                        stderr.push_str(
                                            "fos identity enroll: --host requires value\n",
                                        );
                                        return 2;
                                    };
                                    host = Some(v.clone());
                                }
                                "--challenge" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i) else {
                                        stderr.push_str(
                                            "fos identity enroll: --challenge requires value\n",
                                        );
                                        return 2;
                                    };
                                    chal = Some(v.clone());
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos identity enroll: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("enrollment_id", JsonVal::s(enroll_id)),
                            ("login_key_id", JsonVal::s(l_id)),
                            ("login_fp", JsonVal::s(l_fp)),
                            ("approval_key_id", JsonVal::s(a_id)),
                            ("approval_fp", JsonVal::s(a_fp)),
                            ("recovery_key_id", JsonVal::s(r_id)),
                            ("recovery_fp", JsonVal::s(r_fp)),
                        ];
                        if let Some(ref h) = host {
                            fields.push(("host_id", JsonVal::s(h)));
                        }
                        if let Some(ref c) = chal {
                            fields.push(("host_challenge", JsonVal::s(c)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "identity.enroll",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ep = rep
                                        .data
                                        .get("auth_epoch")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "identity enrolled id={enroll_id} epoch={ep}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "password-login" => {
                        let user = match idargs {
                            [] => "admin",
                            [user] => user.as_str(),
                            _ => {
                                return secret_as_word(
                                    "fos identity password-login <user>",
                                    stderr,
                                );
                            }
                        };
                        match self.call_hosted_plane(
                            user,
                            "identity.password-login",
                            JsonVal::obj(vec![("username", JsonVal::s(user))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => 0,
                            Err(c) => c,
                        }
                    }
                    "may-approve" => {
                        let Some(kid) = idargs.first() else {
                            stderr.push_str("usage: fos identity may-approve <key_id> [--json]\n");
                            return 2;
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "identity.may-approve",
                            JsonVal::obj(vec![("key_id", JsonVal::s(kid))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!("key {kid} may approve\n"));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "delegate" => {
                        if idargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos identity delegate <delegator_key> <new_key> <agent_principal> <pubkey_fp> [--json]\n",
                            );
                            return 2;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "identity.delegate",
                            JsonVal::obj(vec![
                                ("delegator_key_id", JsonVal::s(&idargs[0])),
                                ("new_key_id", JsonVal::s(&idargs[1])),
                                ("agent_principal", JsonVal::s(&idargs[2])),
                                ("pubkey_fp", JsonVal::s(&idargs[3])),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(_) => {
                                if !want_json {
                                    stdout.push_str(&format!(
                                        "identity delegated key={} agent={}\n",
                                        idargs[1], idargs[2]
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "revoke" => {
                        let Some(kid) = idargs.first() else {
                            stderr.push_str(
                                "usage: fos identity revoke <key_id> [--actor <p>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actor = String::from("human/admin");
                        let mut i = 1;
                        while i < idargs.len() {
                            if idargs[i] == "--actor" {
                                i += 1;
                                let Some(v) = idargs.get(i) else {
                                    stderr
                                        .push_str("fos identity revoke: --actor requires value\n");
                                    return 2;
                                };
                                actor = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos identity revoke: unknown option `{}`\n",
                                    idargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            &actor,
                            "identity.revoke",
                            JsonVal::obj(vec![("key_id", JsonVal::s(kid))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let ep = rep
                                        .data
                                        .get("auth_epoch")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "identity revoked key={kid} epoch={ep}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "auth" => {
                        let Some(kid) = idargs.first() else {
                            stderr.push_str(
                                "usage: fos identity auth <key_id> [--transport <remote|local-console>] [--epoch <n>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut transport = String::from("remote");
                        let mut epoch: Option<u64> = None;
                        let mut i = 1;
                        while i < idargs.len() {
                            match idargs[i].as_str() {
                                "--transport" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i) else {
                                        stderr.push_str(
                                            "fos identity auth: --transport requires value\n",
                                        );
                                        return 2;
                                    };
                                    transport = v.clone();
                                }
                                "--epoch" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str(
                                            "fos identity auth: --epoch requires integer\n",
                                        );
                                        return 2;
                                    };
                                    epoch = Some(v);
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos identity auth: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("key_id", JsonVal::s(kid)),
                            ("transport", JsonVal::s(&transport)),
                        ];
                        if let Some(ep) = epoch {
                            fields.push(("epoch", JsonVal::wide(ep)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "identity.auth",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let sid = rep
                                        .data
                                        .get("session_id")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let ep = rep
                                        .data
                                        .get("auth_epoch")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "identity authenticated session={sid} key={kid} epoch={ep}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "bind-agent" => {
                        if idargs.len() < 3 {
                            stderr.push_str(
                                "usage: fos identity bind-agent <delegated_key> <manifest_digest> <declared_model> [--broker-model <m>] [--local-sha256 <h>] [--json]\n",
                            );
                            return 2;
                        }
                        let kid = &idargs[0];
                        let manifest = &idargs[1];
                        let declared = &idargs[2];
                        let mut broker: Option<String> = None;
                        let mut local_sha: Option<String> = None;
                        let mut i = 3;
                        while i < idargs.len() {
                            match idargs[i].as_str() {
                                "--broker-model" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i) else {
                                        stderr.push_str("fos identity bind-agent: --broker-model requires value\n");
                                        return 2;
                                    };
                                    broker = Some(v.clone());
                                }
                                "--local-sha256" => {
                                    i += 1;
                                    let Some(v) = idargs.get(i) else {
                                        stderr.push_str("fos identity bind-agent: --local-sha256 requires value\n");
                                        return 2;
                                    };
                                    local_sha = Some(v.clone());
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos identity bind-agent: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("delegated_key_id", JsonVal::s(kid)),
                            ("manifest_digest", JsonVal::s(manifest)),
                            ("declared_model", JsonVal::s(declared)),
                        ];
                        if let Some(ref b) = broker {
                            fields.push(("broker_model", JsonVal::s(b)));
                        }
                        if let Some(ref h) = local_sha {
                            fields.push(("local_sha256", JsonVal::s(h)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "identity.bind-agent",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let sid = rep
                                        .data
                                        .get("session_id")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "agent session bound session={sid} key={kid} declared_model={declared}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos identity: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "anchor" => {
                let Some((action, anargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos anchor <as-of|capture|verify|export-verify> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "as-of" => {
                        let Some(cut_s) = anargs.first() else {
                            stderr.push_str(
                                "usage: fos anchor as-of <cut_seq> [--table <t>] [--json]\n",
                            );
                            return 2;
                        };
                        let Ok(cut_seq) = cut_s.parse::<u64>() else {
                            stderr.push_str("fos anchor as-of: cut_seq must be integer\n");
                            return 2;
                        };
                        let mut table = String::from("atlas");
                        let mut i = 1;
                        while i < anargs.len() {
                            if anargs[i] == "--table" {
                                i += 1;
                                let Some(v) = anargs.get(i) else {
                                    stderr.push_str("fos anchor as-of: --table requires value\n");
                                    return 2;
                                };
                                table = v.clone();
                            } else {
                                stderr.push_str(&format!(
                                    "fos anchor as-of: unknown option `{}`\n",
                                    anargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "anchor.as-of",
                            JsonVal::obj(vec![
                                ("cut_seq", JsonVal::wide(cut_seq)),
                                ("table", JsonVal::s(&table)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let outc = rep
                                        .data
                                        .get("outcome")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let rkind = rep
                                        .data
                                        .get("reason_kind")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    stdout.push_str(&format!(
                                        "anchor as-of cut={cut_seq} table={table} outcome={outc} reason={rkind}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "capture" => {
                        let Some(aid) = anargs.first() else {
                            stderr.push_str(
                                "usage: fos anchor capture <anchor_id> [cut_seq] [--table <t>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut cut_seq: Option<u64> = None;
                        let mut table = String::from("atlas");
                        let mut i = 1;
                        while i < anargs.len() {
                            if anargs[i] == "--table" {
                                i += 1;
                                let Some(v) = anargs.get(i) else {
                                    stderr.push_str("fos anchor capture: --table requires value\n");
                                    return 2;
                                };
                                table = v.clone();
                            } else if let Ok(v) = anargs[i].parse::<u64>() {
                                cut_seq = Some(v);
                            } else {
                                stderr.push_str(&format!(
                                    "fos anchor capture: unknown arg `{}`\n",
                                    anargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        let mut fields = vec![
                            ("anchor_id", JsonVal::s(aid)),
                            ("table", JsonVal::s(&table)),
                        ];
                        if let Some(c) = cut_seq {
                            fields.push(("cut_seq", JsonVal::wide(c)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "anchor.capture",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let c = rep
                                        .data
                                        .get("cut_seq")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let dig = rep
                                        .data
                                        .get("anchor_digest")
                                        .and_then(JsonVal::as_str)
                                        .unwrap_or("-");
                                    let short = prefix_utf8(dig, 16);
                                    stdout.push_str(&format!(
                                        "anchor captured id={aid} cut={c} digest={short}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "verify" => {
                        let Some(aid) = anargs.first() else {
                            stderr.push_str("usage: fos anchor verify <anchor_id> [--json]\n");
                            return 2;
                        };
                        if let Some(other) = anargs.get(1) {
                            stderr.push_str(&format!(
                                "fos anchor verify: unknown option `{other}`\n"
                            ));
                            return 2;
                        }
                        let fields = vec![("anchor_id", JsonVal::s(aid))];
                        match self.call_hosted_plane(
                            "operator",
                            "anchor.verify",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let v = rep
                                        .data
                                        .get("verified")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    stdout.push_str(&format!("anchor verified id={aid} ok={v}\n"));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "export-verify" => {
                        let mut prefix_seq: Option<u64> = None;
                        let mut granted: u64 = 500;
                        let mut i = 0;
                        while i < anargs.len() {
                            match anargs[i].as_str() {
                                "--granted" => {
                                    i += 1;
                                    let Some(v) = anargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str("fos anchor export-verify: --granted requires integer\n");
                                        return 2;
                                    };
                                    granted = v;
                                }
                                other => {
                                    if let Ok(v) = other.parse::<u64>() {
                                        prefix_seq = Some(v);
                                    } else {
                                        stderr.push_str(&format!(
                                            "fos anchor export-verify: unknown arg `{other}`\n"
                                        ));
                                        return 2;
                                    }
                                }
                            }
                            i += 1;
                        }
                        let mut fields = vec![("granted_units", JsonVal::wide(granted))];
                        if let Some(p) = prefix_seq {
                            fields.push(("prefix_seq", JsonVal::wide(p)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "anchor.export-verify",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let p = rep
                                        .data
                                        .get("prefix_seq")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let det = rep
                                        .data
                                        .get("deterministic_bytes")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    let rest_ok = rep
                                        .data
                                        .get("fresh_restore_matches")
                                        .and_then(JsonVal::as_bool)
                                        .unwrap_or(false);
                                    stdout.push_str(&format!(
                                        "export verified prefix_seq={p} deterministic={det} restore_matches={rest_ok}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos anchor: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "exposure" => {
                let Some((action, eargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos exposure <status|reserve|cancel|reconcile> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "status" => match self.call_hosted_plane(
                        "operator",
                        "exposure.status",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(rep) => {
                            if !want_json {
                                let avail = rep
                                    .data
                                    .get("available")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                let spent =
                                    rep.data.get("spent").and_then(JsonVal::as_i64).unwrap_or(0);
                                let uns = rep
                                    .data
                                    .get("unsettled_exposure_total")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                let cons = rep
                                    .data
                                    .get("conserved")
                                    .and_then(JsonVal::as_bool)
                                    .unwrap_or(false);
                                let seq = rep
                                    .data
                                    .get("live_capture_seq")
                                    .and_then(JsonVal::as_i64)
                                    .unwrap_or(0);
                                stdout.push_str(&format!(
                                    "exposure available={avail} spent={spent} unsettled={uns} conserved={cons} capture_seq={seq}\n"
                                ));
                            }
                            0
                        }
                        Err(c) => c,
                    },
                    "reserve" => {
                        if eargs.len() < 2 {
                            stderr.push_str(
                                "usage: fos exposure reserve <res_id> <max_exposure> [--json]\n",
                            );
                            return 2;
                        }
                        let Ok(max_exp) = eargs[1].parse::<u64>() else {
                            stderr.push_str("fos exposure reserve: max_exposure must be integer\n");
                            return 2;
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "exposure.reserve",
                            JsonVal::obj(vec![
                                ("res_id", JsonVal::s(&eargs[0])),
                                ("max_exposure", JsonVal::wide(max_exp)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let avail = rep
                                        .data
                                        .get("available")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "exposure reserved id={} max={max_exp} available={avail}\n",
                                        eargs[0]
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "cancel" => {
                        let Some(rid) = eargs.first() else {
                            stderr.push_str("usage: fos exposure cancel <res_id> [--json]\n");
                            return 2;
                        };
                        match self.call_hosted_plane(
                            "operator",
                            "exposure.cancel",
                            JsonVal::obj(vec![("res_id", JsonVal::s(rid))]),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let avail = rep
                                        .data
                                        .get("available")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "exposure cancelled id={rid} available={avail}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    "reconcile" => {
                        let Some(rid) = eargs.first() else {
                            stderr.push_str(
                                "usage: fos exposure reconcile <res_id> [--actual <n>] [--json]\n",
                            );
                            return 2;
                        };
                        let mut actual: Option<u64> = None;
                        let mut i = 1;
                        while i < eargs.len() {
                            if eargs[i] == "--actual" {
                                i += 1;
                                let Some(v) = eargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                else {
                                    stderr.push_str(
                                        "fos exposure reconcile: --actual requires integer\n",
                                    );
                                    return 2;
                                };
                                actual = Some(v);
                            } else {
                                stderr.push_str(&format!(
                                    "fos exposure reconcile: unknown option `{}`\n",
                                    eargs[i]
                                ));
                                return 2;
                            }
                            i += 1;
                        }
                        let mut fields = vec![("res_id", JsonVal::s(rid))];
                        if let Some(a) = actual {
                            fields.push(("actual_usage", JsonVal::wide(a)));
                        }
                        match self.call_hosted_plane(
                            "operator",
                            "exposure.reconcile",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(rep) => {
                                if !want_json {
                                    let sp = rep
                                        .data
                                        .get("actual_spent")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let rf = rep
                                        .data
                                        .get("refunded")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    let avail = rep
                                        .data
                                        .get("available")
                                        .and_then(JsonVal::as_i64)
                                        .unwrap_or(0);
                                    stdout.push_str(&format!(
                                        "exposure reconciled id={rid} spent={sp} refunded={rf} available={avail}\n"
                                    ));
                                }
                                0
                            }
                            Err(c) => c,
                        }
                    }
                    other => {
                        stderr.push_str(&format!("fos exposure: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "capsule" => {
                let mut clearance = String::from("public");
                let mut expected_seq: Option<u64> = None;
                let mut i = 0;
                while i < filtered.len() {
                    match filtered[i].as_str() {
                        "--clearance" => {
                            i += 1;
                            let Some(v) = filtered.get(i) else {
                                stderr.push_str("fos capsule: --clearance requires value\n");
                                return 2;
                            };
                            clearance = v.clone();
                        }
                        "--expected-seq" => {
                            i += 1;
                            let Some(v) = filtered.get(i).and_then(|s| s.parse::<u64>().ok())
                            else {
                                stderr.push_str("fos capsule: --expected-seq requires integer\n");
                                return 2;
                            };
                            expected_seq = Some(v);
                        }
                        other => {
                            stderr.push_str(&format!("fos capsule: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                let mut fields = vec![("clearance", JsonVal::s(&clearance))];
                if let Some(s) = expected_seq {
                    fields.push(("expected_capture_seq", JsonVal::wide(s)));
                }
                match self.call_hosted_plane(
                    "operator",
                    "capsule.assemble",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => {
                        if !want_json {
                            let wseq = rep
                                .data
                                .get("witness_seq")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let cseq = rep
                                .data
                                .get("live_capture_seq")
                                .and_then(JsonVal::as_i64)
                                .unwrap_or(0);
                            let ver = rep
                                .data
                                .get("receipt_verified")
                                .and_then(JsonVal::as_bool)
                                .unwrap_or(false);
                            stdout.push_str(&format!(
                                "capsule assembled clearance={clearance} witness_seq={wseq} capture_seq={cseq} verified={ver}\n"
                            ));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            "discard" => {
                let Some(branch) = filtered.first() else {
                    stderr.push_str("usage: fos discard <branch> [--actor <name>] [--json]\n");
                    return 2;
                };
                let mut actor = String::from("operator");
                let mut i = 1;
                while i < filtered.len() {
                    if filtered[i] == "--actor" {
                        i += 1;
                        let Some(v) = filtered.get(i) else {
                            stderr.push_str("fos discard: --actor requires a name\n");
                            return 2;
                        };
                        actor = v.clone();
                    } else {
                        stderr
                            .push_str(&format!("fos discard: unknown option `{}`\n", filtered[i]));
                        return 2;
                    }
                    i += 1;
                }
                match self.call_hosted_plane(
                    &actor,
                    "workspace.discard",
                    JsonVal::obj(vec![("branch", JsonVal::s(branch))]),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(_) => {
                        if !want_json {
                            stdout.push_str(&format!("fork discarded branch={branch}\n"));
                        }
                        0
                    }
                    Err(c) => c,
                }
            }
            _ => unreachable!(),
        }
    }

    fn builtin_fos_zone(
        &mut self,
        rest: &[String],
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let Some((action, zargs)) = rest.split_first() else {
            stderr.push_str(
                "usage: fos zone <create|list|status|token|install-elf|exec|destroy|check-auth> [args...]\n",
            );
            return 2;
        };
        match action.as_str() {
            "create" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str(
                        "usage: fos zone create <name> [--image <ref>] [--ro] [--overwrite]\n",
                    );
                    return 2;
                };
                if name.is_empty()
                    || name.len() > 32
                    || !name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
                {
                    stderr.push_str(&format!("fos zone create: invalid zone name `{name}`\n"));
                    return 2;
                }
                let mut image = String::from(FIXTURE);
                let mut overwrite = false;
                let mut rights = String::from("rw");
                let mut i = 1;
                while i < zargs.len() {
                    match zargs[i].as_str() {
                        "--image" => {
                            i += 1;
                            let Some(v) = zargs.get(i) else {
                                stderr.push_str("fos zone create: --image requires a value\n");
                                return 2;
                            };
                            if v.is_empty() || v.bytes().any(|b| b < 0x20 || b == 0x7f) {
                                stderr.push_str(&format!(
                                    "fos zone create: invalid image ref `{v}`\n"
                                ));
                                return 2;
                            }
                            image = v.clone();
                        }
                        "--ro" => rights = String::from("ro"),
                        "--overwrite" => overwrite = true,
                        other => {
                            stderr
                                .push_str(&format!("fos zone create: unknown option `{other}`\n"));
                            return 2;
                        }
                    }
                    i += 1;
                }
                if self
                    .zones
                    .zones
                    .get(name)
                    .is_some_and(|z| z.state == "open")
                {
                    stderr.push_str(&format!("ZONE_EXISTS: zone `{name}` is already open\n"));
                    return CONFLICT;
                }
                // Only the plane has images. A zone without its files would not be what
                // its name says (`fos-jump3`).
                if image != FIXTURE && self.plane_client.is_none() {
                    stderr.push_str(&format!(
                        "PLANE_UNAVAILABLE: image `{image}` comes from a hosted plane, and none is connected. No zone was created. Connect one with --nerve-sock, or leave out --image for `{FIXTURE}`\n"
                    ));
                    return UNAVAILABLE;
                }
                let prev_gen = self.zones.zones.get(name).map_or(0, |z| z.generation);
                let generation = prev_gen.saturating_add(1);
                let rid = self.zones.next_region_id;
                let root_path = format!("/zones/{name}");
                let token = format!("zone:{name}:r{rid}:g{generation}:live");
                let mut host_root: Option<String> = None;
                let mut oci_root_reported: Option<String> = None;
                let mut image_digest = None;
                if self.has_ext4_root()
                    && let Err(e) = self.zone_place_is_free(&root_path, overwrite)
                {
                    stderr.push_str(&format!("{e}\n"));
                    return if e.starts_with("ZONE_DIR_EXISTS") {
                        CONFLICT
                    } else {
                        INTERNAL
                    };
                }

                // The plane makes the files of a published image, and refuses one that is
                // absent or invalid (Doctrine C8).
                if image != FIXTURE {
                    let rep = match self.call_hosted_plane(
                        "operator",
                        "oci.materialize",
                        JsonVal::obj(vec![
                            ("image", JsonVal::s(&image)),
                            ("zone", JsonVal::s(name)),
                            ("overwrite", JsonVal::Bool(overwrite)),
                        ]),
                        false,
                        stdout,
                        stderr,
                    ) {
                        Ok(r) => r,
                        Err(code) => return code,
                    };
                    let Some(zroot) = rep.data.get("zone_root").and_then(JsonVal::as_str) else {
                        stderr.push_str("fos zone create: oci.materialize missing zone_root\n");
                        return INTERNAL;
                    };
                    if let Err(e) = validate_zone_host_root(zroot) {
                        stderr.push_str(&format!(
                            "fos zone create: oci.materialize returned invalid zone_root: {e}\n"
                        ));
                        return INTERNAL;
                    }
                    let digest = rep.data.get("tree_digest").and_then(JsonVal::as_str);
                    let Some(digest) = digest.filter(|digest| is_digest(digest)) else {
                        stderr.push_str("fos zone create: oci.materialize named no tree_digest\n");
                        return INTERNAL;
                    };
                    image_digest = Some(digest.to_string());
                    oci_root_reported = Some(zroot.to_string());
                    if self.has_ext4_root() {
                        let from = Path::new(zroot);
                        let copied = self.fill_ext4_zone(&root_path, |vol, stage| {
                            import_host_dir_into_ext4(from, vol, stage)
                        });
                        if let Err(e) = copied {
                            stderr.push_str(&format!(
                                "fos zone create: no zone was created, because the volume did not take the files of `{image}`: {e}\nThe plane still has its copy in {zroot}. The next try needs --overwrite\n"
                            ));
                            return INTERNAL;
                        }
                        // Once imported into the ext4 root, the ext4 subtree is authoritative;
                        // do NOT retain a live host_root fallback.
                        host_root = None;
                    } else {
                        host_root = Some(zroot.to_string());
                    }
                } else if self.has_ext4_root() {
                    let seed_res = self.fill_ext4_zone(&root_path, |vol, stage| {
                        for sub in ["etc", "home/agent", "bin", "tmp"] {
                            vol.mkdir_p(&format!("{stage}/{sub}"))?;
                        }
                        let os_rel = format!(
                            "NAME=\"FrankenOS Zone\"\nZONE=\"{name}\"\nIMAGE=\"{image}\"\nRIGHTS=\"{rights}\"\n"
                        );
                        vol.write_file(&format!("{stage}/etc/os-release"), os_rel.as_bytes())?;
                        Ok(())
                    });
                    if let Err(e) = seed_res {
                        stderr.push_str(&format!("fos zone create: ext4 seed failed: {e}\n"));
                        return INTERNAL;
                    }
                }
                let before = self.zones.clone();
                self.zones.next_region_id += 1;
                self.zones.zones.insert(
                    name.clone(),
                    ZoneRecord {
                        name: name.clone(),
                        image: image.clone(),
                        root_path: root_path.clone(),
                        rights: rights.clone(),
                        state: "open".into(),
                        region_id: rid,
                        generation,
                        exec_count: 0,
                        last_exec_mode: "none".into(),
                        active_token: Some(token.clone()),
                        host_root: host_root.clone(),
                        image_digest: image_digest.clone(),
                    },
                );
                if let Err(e) = self.persist_zones_if_mounted() {
                    self.zones = before;
                    stderr.push_str(&format!("fos zone create: persist failed: {e}\n"));
                    return INTERNAL;
                }
                if let (Some(hr), Some(digest)) = (&oci_root_reported, &image_digest) {
                    stdout.push_str(&format!(
                        "created={name} image={image} image_digest={digest} root={root_path} oci_root={hr} rights={rights} region={rid} gen={generation} token={token}\n"
                    ));
                } else {
                    stdout.push_str(&format!(
                        "created={name} image={image} root={root_path} rights={rights} region={rid} gen={generation} token={token}\n"
                    ));
                }
                0
            }
            "list" => {
                for rec in self.zones.zones.values() {
                    let tok = rec.active_token.as_deref().unwrap_or("-");
                    stdout.push_str(&format!(
                        "{} state={} image={} image_digest={} root={} rights={} region={} gen={} execs={} last_exec_mode={} token={tok}\n",
                        rec.name,
                        rec.state,
                        rec.image,
                        rec.image_digest.as_deref().unwrap_or("-"),
                        rec.root_path,
                        rec.rights,
                        rec.region_id,
                        rec.generation,
                        rec.exec_count,
                        rec.last_exec_mode
                    ));
                }
                0
            }
            "status" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone status <name>\n");
                    return 2;
                };
                let Some(rec) = self.zones.zones.get(name) else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return NOT_FOUND;
                };
                let tok = rec.active_token.as_deref().unwrap_or("-");
                stdout.push_str(&format!(
                    "zone={} state={} image={} image_digest={} root={} rights={} region={} gen={} execs={} last_exec_mode={} token={tok}\n",
                    rec.name,
                    rec.state,
                    rec.image,
                    rec.image_digest.as_deref().unwrap_or("-"),
                    rec.root_path,
                    rec.rights,
                    rec.region_id,
                    rec.generation,
                    rec.exec_count,
                    rec.last_exec_mode
                ));
                0
            }
            "token" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone token <name>\n");
                    return 2;
                };
                match self
                    .zones
                    .zones
                    .get(name)
                    .and_then(|z| z.active_token.as_deref())
                {
                    Some(tok) => {
                        stdout.push_str(tok);
                        stdout.push('\n');
                        0
                    }
                    None => {
                        stderr.push_str(&format!("fos zone token: `{name}` has no active token\n"));
                        NOT_FOUND
                    }
                }
            }
            "check-auth" => {
                let Some((name, more)) = zargs.split_first() else {
                    stderr.push_str("usage: fos zone check-auth <name>\n");
                    return 2;
                };
                if !more.is_empty() {
                    return secret_as_word("fos zone check-auth <name>", stderr);
                }
                let token = match self.secret("fos zone check-auth", "token", stderr) {
                    Ok(secret) => secret,
                    Err(code) => return code,
                };
                if self.zones.revoked_tokens.contains(&token) {
                    stdout.push_str(&format!("REVOKED_AUTHORITY {name}\n"));
                    return DENIED;
                }
                match self.zones.zones.get(name) {
                    Some(rec)
                        if rec.state == "open"
                            && rec.active_token.as_deref() == Some(token.as_str()) =>
                    {
                        stdout.push_str(&format!("AUTHORIZED {name}\n"));
                        0
                    }
                    _ => {
                        stdout.push_str(&format!("DENIED {name}\n"));
                        DENIED
                    }
                }
            }
            "install-elf" => {
                if zargs.len() < 3 {
                    stderr.push_str(
                        "usage: fos zone install-elf <name> <zone_dst_path> <host_src_path>\n",
                    );
                    return 2;
                }
                let name = &zargs[0];
                let zone_dst = &zargs[1];
                let host_src = &zargs[2];
                let Some(rec) = self.zones.zones.get(name).cloned() else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return NOT_FOUND;
                };
                if rec.state != "open" {
                    stderr.push_str(&format!("ZONE_CLOSED: `{name}`\n"));
                    return CONFLICT;
                }
                let bytes = match fs::read(host_src) {
                    Ok(b) => b,
                    Err(e) => {
                        stderr.push_str(&format!("fos zone install-elf: read {host_src}: {e}\n"));
                        return NOT_FOUND;
                    }
                };
                if bytes.len() < 64 || &bytes[0..4] != b"\x7fELF" {
                    stderr.push_str("fos zone install-elf: source is not an ELF binary\n");
                    return 2;
                }
                let mut child = self.make_confined_zone_shell(&rec);
                child.zone_read_only = false; // host operator installation
                let phys_dst = match child.resolve_ext4_path_checked(zone_dst) {
                    Ok(p) => p,
                    Err(e) => {
                        stderr.push_str(&format!("fos zone install-elf: {e}\n"));
                        return DENIED;
                    }
                };
                if self.has_ext4_root() {
                    let res = self.open_ext4().and_then(|mut vol| {
                        if let Some((parent, _)) = phys_dst.rsplit_once('/')
                            && !parent.is_empty()
                        {
                            vol.mkdir_p(parent)?;
                        }
                        vol.write_file(&phys_dst, &bytes)
                    });
                    if let Err(e) = res {
                        stderr.push_str(&format!("fos zone install-elf: ext4 write failed: {e}\n"));
                        return INTERNAL;
                    }
                } else if rec.host_root.is_some() {
                    let res = child.resolve_host_zone_path(zone_dst).and_then(|hp| {
                        if let Some(parent) = hp.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        fs::write(&hp, &bytes).map_err(|e| e.to_string())
                    });
                    if let Err(e) = res {
                        stderr.push_str(&format!(
                            "fos zone install-elf: host zone write failed: {e}\n"
                        ));
                        return INTERNAL;
                    }
                } else {
                    stderr
                        .push_str("fos zone install-elf: zone has no mounted ext4 or host root\n");
                    return UNAVAILABLE;
                }
                stdout.push_str(&format!(
                    "installed_elf={name} path={zone_dst} bytes={}\n",
                    bytes.len()
                ));
                0
            }
            "exec" => {
                let Some(name) = zargs.first() else {
                    stderr
                        .push_str("usage: fos zone exec <name> [--builtin] [--] <cmd> [args...]\n");
                    return 2;
                };
                let mut cmd_slice = &zargs[1..];
                let builtin = cmd_slice.first().map(String::as_str) == Some("--builtin");
                if builtin {
                    cmd_slice = &cmd_slice[1..];
                }
                if cmd_slice.first().map(String::as_str) == Some("--") {
                    cmd_slice = &cmd_slice[1..];
                }
                if cmd_slice.is_empty() {
                    stderr.push_str("fos zone exec: missing command\n");
                    return 2;
                }
                let Some(rec) = self.zones.zones.get(name).cloned() else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return NOT_FOUND;
                };
                if rec.state != "open" {
                    stderr.push_str(&format!("ZONE_CLOSED: zone `{name}` is retired\n"));
                    return CONFLICT;
                }
                let cmd = &cmd_slice[0];
                let cmd_args = &cmd_slice[1..];
                let mut child = self.make_confined_zone_shell(&rec);
                if !builtin && let Err(code) = self.zone_command(&child, &rec, cmd, stderr) {
                    return code;
                }
                // A command of `fos`, which works on the files of the zone.
                let (eff_cmd, eff_args): (&str, &[String]) =
                    if matches!(cmd.as_str(), "/bin/busybox" | "busybox") {
                        let Some((applet, rest_a)) = cmd_args.split_first() else {
                            stderr.push_str("busybox: missing applet\n");
                            return 2;
                        };
                        (applet.as_str(), rest_a)
                    } else {
                        (cmd.as_str(), cmd_args)
                    };
                let status = if eff_cmd == "sh"
                    && eff_args.first().map(String::as_str) == Some("-c")
                    && eff_args.len() >= 2
                {
                    match child.eval_script(&eff_args[1]) {
                        Ok(res) => {
                            stdout.push_str(&res.stdout);
                            stderr.push_str(&res.stderr);
                            self.job_regions_closed += res.job_regions_closed;
                            res.exit_code
                        }
                        Err(e) => {
                            stderr.push_str(&format!("zone sh: parse error: {e}\n"));
                            2
                        }
                    }
                } else {
                    child.dispatch_command(eff_cmd, eff_args, "", stdout, stderr)
                };

                if let Some(zm) = self.zones.zones.get_mut(name) {
                    zm.exec_count = zm.exec_count.saturating_add(1);
                    zm.last_exec_mode = "confined_builtin".into();
                }
                if let Err(e) = self.persist_zones_if_mounted() {
                    stderr.push_str(&format!("fos zone exec: persist failed: {e}\n"));
                    // What the command itself says about a failure comes first.
                    return if status == 0 { INTERNAL } else { status };
                }
                status
            }
            "destroy" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone destroy <name>\n");
                    return 2;
                };
                let (old_region, old_gen) = {
                    let Some(rec) = self.zones.zones.get(name) else {
                        stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                        return NOT_FOUND;
                    };
                    (rec.region_id, rec.generation)
                };
                if old_region > 0
                    && let Some(ref client) = self.ffsd_client
                {
                    let zone_cid = format!(
                        "{}:zone:{name}:r{old_region}:g{old_gen}",
                        client.client_id()
                    );
                    if let Err(e) = client.cancel_client(&zone_cid) {
                        stderr.push_str(&format!(
                            "fos zone destroy: ffsd cancel_client failed: {e}\n"
                        ));
                        return ffsd_exit(&e);
                    }
                }
                let Some(rec) = self.zones.zones.get_mut(name) else {
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{name}`\n"));
                    return NOT_FOUND;
                };
                let retired = rec.active_token.take();
                rec.state = "closed".into();
                rec.region_id = 0;
                if let Some(ref tok) = retired
                    && !self.zones.revoked_tokens.contains(tok)
                {
                    self.zones.revoked_tokens.push(tok.clone());
                }
                if let Err(e) = self.persist_zones_if_mounted() {
                    stderr.push_str(&format!("fos zone destroy: persist failed: {e}\n"));
                    return INTERNAL;
                }
                stdout.push_str(&format!(
                    "destroyed={name} retired_region={old_region} retired_token={}\n",
                    retired.as_deref().unwrap_or("-")
                ));
                0
            }
            other => {
                stderr.push_str(&format!("fos zone: unknown action `{other}`\n"));
                2
            }
        }
    }

    fn make_confined_zone_shell(&self, rec: &ZoneRecord) -> Self {
        let mut child = Self::new();
        child.ext4_root_path = self.ext4_root_path.clone();
        child.ffsd_client = self.ffsd_client.as_ref().map(|c| {
            c.with_scoped_client_id(&format!(
                "zone:{}:r{}:g{}",
                rec.name, rec.region_id, rec.generation
            ))
        });
        child.zone_jail_root = Some(rec.root_path.clone());
        child.zone_host_root = if self.has_ext4_root() {
            None
        } else {
            rec.host_root.as_ref().map(PathBuf::from)
        };
        child.zone_read_only = rec.rights == "ro";
        child.cwd = "/".to_string();
        child.set_var("PWD", "/".to_string());
        child.set_var("HOME", "/home/agent".to_string());
        child.set_var("FOS_ZONE", rec.name.clone());
        child
    }

    /// Whether `fos` itself may do `cmd` in a zone. In a zone from an image, a command
    /// is a program of that image and nothing else has its name. The fixture has no
    /// programs, only what somebody installed. A program is not started
    /// ([`why_not_started`]), so the caller hears why.
    fn zone_command(
        &self,
        zone: &Self,
        rec: &ZoneRecord,
        cmd: &str,
        stderr: &mut String,
    ) -> Result<(), i32> {
        let (name, image) = (&rec.name, &rec.image);
        let fixture = image == FIXTURE;
        let own = "`fos zone exec <name> --builtin -- <cmd>` runs a command of fos on the files of the zone";
        if !fixture && rec.image_digest.is_none() {
            stderr.push_str(&format!(
                "IMAGE_NOT_VERIFIED: nothing says that the files of zone `{name}` came from `{image}`. Destroy it and create it again. {own}\n"
            ));
            return Err(INTEGRITY);
        }
        let paths = if cmd.contains('/') {
            vec![cmd.to_string()]
        } else if fixture {
            Vec::new()
        } else {
            PROGRAM_DIRS.map(|dir| format!("{dir}/{cmd}")).to_vec()
        };
        for path in &paths {
            let file = match self.zone_file(zone, path) {
                Ok(Some(file)) => file,
                Ok(None) => continue,
                Err(e) => {
                    stderr.push_str(&format!("fos zone exec: `{path}`: {e}\n"));
                    let refused = e.contains("PERMISSION_DENIED");
                    return Err(if refused { DENIED } else { INTERNAL });
                }
            };
            let (code, why) = why_not_started(&file, HOST_MACHINE);
            let digest = rec.image_digest.as_deref().unwrap_or("no digest");
            stderr.push_str(&format!(
                "{code}: {path} (sha256 {}) in zone `{name}` of `{image}` ({digest}) was not started: {why}. {own}\n",
                sha256_hex(&file)
            ));
            return Err(UNSUPPORTED);
        }
        if fixture {
            return Ok(());
        }
        stderr.push_str(&format!(
            "COMMAND_NOT_FOUND: `{image}` has no {}. {own}\n",
            paths.join(", no ")
        ));
        Err(NOT_FOUND)
    }

    /// The bytes of a file in a zone. Nothing if there is no file with that name.
    fn zone_file(&self, zone: &Self, path: &str) -> Result<Option<Vec<u8>>, String> {
        if self.has_ext4_root() {
            let physical = zone.resolve_ext4_path_checked(path)?;
            let vol = self.open_ext4()?;
            return match vol.stat(&physical) {
                Ok(of) if of.kind == EntryKind::File => vol.read_file(&physical).map(Some),
                Ok(_) => Ok(None),
                Err(e) if is_ext4_not_found(&e) => Ok(None),
                Err(e) => Err(e),
            };
        }
        if zone.zone_host_root.is_none() {
            return Ok(None);
        }
        let path = zone.resolve_host_zone_path(path)?;
        match fs::metadata(&path) {
            Ok(of) if of.is_file() => fs::read(&path).map(Some).map_err(|e| e.to_string()),
            Ok(_) => Ok(None),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                Ok(None)
            }
            Err(e) => Err(e.to_string()),
        }
    }

    /// A zone gets a tree of its own. What an earlier zone of that name left goes only
    /// with `--overwrite`.
    fn zone_place_is_free(&self, root: &str, overwrite: bool) -> Result<(), String> {
        match self.open_ext4()?.list_dir(root) {
            Ok(entries)
                if !overwrite && entries.iter().any(|e| e.name != "." && e.name != "..") =>
            {
                Err(format!(
                    "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                ))
            }
            Err(e) if !is_ext4_not_found(&e) => Err(e),
            _ => Ok(()),
        }
    }

    /// Give a zone its first files: all of them or none. They get their place when all
    /// are written, and only then does what was there go.
    fn fill_ext4_zone(
        &self,
        root: &str,
        fill: impl FnOnce(&mut Ext4Backend, &str) -> Result<(), String>,
    ) -> Result<(), String> {
        let (zones, name) = root.rsplit_once('/').ok_or("a zone has a place")?;
        let (stage, old) = (
            format!("{zones}/.new.{name}"),
            format!("{zones}/.old.{name}"),
        );
        let mut vol = self.open_ext4()?;
        remove_ext4_tree(&mut vol, &stage, 0)?;
        remove_ext4_tree(&mut vol, &old, 0)?;
        vol.mkdir_p(&stage)?;
        let absent = |e: &str| is_ext4_not_found(e) || e.contains("not found");
        let placed = fill(&mut vol, &stage).and_then(|()| {
            match vol.rename(root, &old) {
                Err(e) if !absent(&e) => return Err(e),
                _ => {}
            }
            vol.rename(&stage, root)
        });
        let Err(mut why) = placed else {
            return remove_ext4_tree(&mut vol, &old, 0);
        };
        // The next zone of that name would remove what was here before.
        if let Err(e) = vol.rename(&old, root)
            && !absent(&e)
        {
            why.push_str(&format!("; the files from before are in {old}: {e}"));
        }
        if let Err(e) = remove_ext4_tree(&mut vol, &stage, 0) {
            why.push_str(&format!("; {stage} is left over: {e}"));
        }
        Err(why)
    }
}

/// Remove a directory of the volume and everything in it. It may be absent.
fn remove_ext4_tree(vol: &mut Ext4Backend, dir: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_CALL_DEPTH {
        return Err("ext4 directory nesting depth exceeded".into());
    }
    let entries = match vol.list_dir(dir) {
        Ok(entries) => entries,
        Err(e) if is_ext4_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let path = format!("{dir}/{}", entry.name);
        match entry.kind {
            _ if entry.name == "." || entry.name == ".." => {}
            EntryKind::Directory => remove_ext4_tree(vol, &path, depth + 1)?,
            EntryKind::File => vol.unlink(&path)?,
        }
    }
    vol.rmdir(dir)
}

fn restore_vars(vars: &mut BTreeMap<String, String>, saved: Vec<(String, Option<String>)>) {
    // Restore in reverse assignment order so repeated prefix assignments (`X=1 X=2 cmd`)
    // unwind cleanly back to the original pre-command binding of `X`!
    for (k, prev) in saved.into_iter().rev() {
        match prev {
            Some(v) => {
                vars.insert(k, v);
            }
            None => {
                vars.remove(&k);
            }
        }
    }
}

// Exit codes of plan Appendix D.2. `fos` itself never exits with 1.
const NOT_FOUND: i32 = 3;
const CONFLICT: i32 = 4;
const DENIED: i32 = 5;
const UNAVAILABLE: i32 = 7;
const INTEGRITY: i32 = 14;
const UNSUPPORTED: i32 = 15;
const INTERNAL: i32 = 16;

/// The exit code for a refusal of the file service or of a path, which starts
/// with its code.
pub(crate) fn ffsd_exit(refusal: &str) -> i32 {
    match refusal.split(':').next().unwrap_or_default() {
        "OUTCOME_UNKNOWN" => 11,
        "BAD_REQUEST" | "FRAME_TOO_LARGE" => 2,
        "LEASE_NOT_FOUND" | "WATCH_NOT_FOUND" => NOT_FOUND,
        "IDEMPOTENCY_CONFLICT" | "LEASE_CONFLICT" | "STALE_MOUNT_GEN" => CONFLICT,
        "EACCES" | "PERMISSION_DENIED" => DENIED,
        "LEASE_LIMIT_EXCEEDED" | "WATCH_LIMIT_EXCEEDED" => 6,
        "FS_ERROR" | "IO_ERROR" => 9,
        "TRACE_UNAVAILABLE" | "UNKNOWN_OP" => 15,
        _ => UNAVAILABLE,
    }
}

fn emit_invalid_plane_arg(usage: &str, want_json: bool, stdout: &mut String, stderr: &mut String) {
    if want_json {
        stdout.push_str(&refusal(
            "INVALID_ARGUMENT",
            "usage",
            usage,
            "none",
            false,
            None,
        ));
        stdout.push('\n');
    } else {
        stderr.push_str(usage);
        stderr.push('\n');
    }
}

fn valid_principal_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=64).contains(&bytes.len())
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn valid_run_id_tag(s: &str) -> bool {
    let bytes = s.as_bytes();
    (1..=32).contains(&bytes.len())
        && (bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_')
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

fn parse_nonneg_decimal(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn edit_status_request(args: &[String]) -> Option<(&str, &str, bool)> {
    let mut tokens = args.iter().map(String::as_str);
    let agent = tokens.next()?;
    if !valid_principal_tag(agent) {
        return None;
    }
    let mut idem: Option<&str> = None;
    let mut json = false;
    while let Some(flag) = tokens.next() {
        match flag {
            "--idem" if idem.is_none() => {
                let k = tokens.next()?;
                if k.is_empty() || k.starts_with("--") {
                    return None;
                }
                idem = Some(k);
            }
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    Some((agent, idem?, json))
}

struct EditRequest<'a> {
    agent: &'a str,
    path: &'a str,
    content: &'a str,
    cost: u64,
    idem: Option<&'a str>,
    json: bool,
}

fn edit_request(args: &[String]) -> Option<EditRequest<'_>> {
    if args.len() < 3 {
        return None;
    }
    let agent = args[0].as_str();
    let path = args[1].as_str();
    let content = args[2].as_str();
    if !valid_principal_tag(agent) || path.is_empty() || path.starts_with("--") {
        return None;
    }
    let mut cost: Option<u64> = None;
    let mut idem: Option<&str> = None;
    let mut json = false;
    let mut tokens = args[3..].iter().map(String::as_str);
    while let Some(flag) = tokens.next() {
        match flag {
            "--cost" if cost.is_none() => {
                cost = Some(parse_nonneg_decimal(tokens.next()?)?);
            }
            "--idem" if idem.is_none() => {
                let k = tokens.next()?;
                if k.is_empty() || k.starts_with("--") {
                    return None;
                }
                idem = Some(k);
            }
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    Some(EditRequest {
        agent,
        path,
        content,
        cost: cost.unwrap_or(1),
        idem,
        json,
    })
}

// Run identity survives a lost response. Never invent a shared key or let
// another option (especially --undo or --json) become the value of a missing argument.
fn swarm_request(args: &[String]) -> Option<(&str, &str, &'static str, JsonVal, bool)> {
    let mut tokens = args.iter().map(String::as_str);
    let start = match tokens.next()? {
        "start" => true,
        "status" => false,
        _ => return None,
    };
    let (mut actor, mut id, mut agents, mut budget) = (None, None, None, None);
    let (mut undo, mut json) = (false, false);
    while let Some(flag) = tokens.next() {
        match flag {
            "--run-id" if id.is_none() => id = Some(tokens.next()?),
            "--actor" if actor.is_none() => actor = Some(tokens.next()?),
            "--agents" if start && agents.is_none() => {
                agents = Some(i64::try_from(parse_nonneg_decimal(tokens.next()?)?).ok()?);
            }
            "--per-agent" if start && budget.is_none() => {
                budget = Some(parse_nonneg_decimal(tokens.next()?)?);
            }
            "--undo" if start && !undo => undo = true,
            "--json" if !json => json = true,
            _ => return None,
        }
    }
    let actor = actor.unwrap_or("operator");
    let id = id?;
    if !valid_principal_tag(actor) || !valid_run_id_tag(id) {
        return None;
    }
    let mut fields = vec![("run_id", JsonVal::s(id))];
    let method = if start {
        let agents = agents.unwrap_or(4);
        let budget = budget.unwrap_or(10);
        if !(2..=12).contains(&agents) || budget < 4 {
            return None;
        }
        fields.extend([
            ("agents", JsonVal::Int(agents)),
            ("per_agent_budget", JsonVal::wide(budget)),
            ("undo", JsonVal::Bool(undo)),
        ]);
        "workspace.swarm.run"
    } else {
        "workspace.swarm.status"
    };
    Some((actor, id, method, JsonVal::obj(fields), json))
}

fn parse_int_pair(a: &str, b: &str) -> Option<(i64, i64)> {
    Some((a.trim().parse::<i64>().ok()?, b.trim().parse::<i64>().ok()?))
}

fn builtin_printf(args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
    let Some((fmt_str, rest)) = args.split_first() else {
        stderr.push_str("printf: missing format string\n");
        return 1;
    };
    let mut arg_idx = 0usize;
    loop {
        let start_idx = arg_idx;
        let bytes = fmt_str.as_bytes();
        let mut i = 0usize;
        while i < bytes.len() {
            if bytes[i] == b'\\' && i + 1 < bytes.len() {
                let next_ch = fmt_str[i + 1..].chars().next().unwrap_or('\0');
                match next_ch {
                    'n' => stdout.push('\n'),
                    't' => stdout.push('\t'),
                    'r' => stdout.push('\r'),
                    '\\' => stdout.push('\\'),
                    other => {
                        stdout.push('\\');
                        stdout.push(other);
                    }
                }
                i += 1 + next_ch.len_utf8();
            } else if bytes[i] == b'%' && i + 1 < bytes.len() {
                let next_ch = fmt_str[i + 1..].chars().next().unwrap_or('\0');
                match next_ch {
                    '%' => stdout.push('%'),
                    's' => {
                        if let Some(a) = rest.get(arg_idx) {
                            stdout.push_str(a);
                        }
                        arg_idx += 1;
                    }
                    'd' => {
                        let n = rest
                            .get(arg_idx)
                            .and_then(|s| s.parse::<i64>().ok())
                            .unwrap_or(0);
                        stdout.push_str(&n.to_string());
                        arg_idx += 1;
                    }
                    other => {
                        stdout.push('%');
                        stdout.push(other);
                    }
                }
                i += 1 + next_ch.len_utf8();
            } else {
                let ch = fmt_str[i..].chars().next().unwrap_or('\0');
                stdout.push(ch);
                i += ch.len_utf8();
            }
        }
        if arg_idx >= rest.len() || arg_idx == start_idx {
            break;
        }
    }
    0
}

fn builtin_tr(args: &[String], stdin: &str, stdout: &mut String) -> i32 {
    if args.len() >= 2 && args[0] == "a-z" && args[1] == "A-Z" {
        stdout.push_str(&stdin.to_ascii_uppercase());
        return 0;
    }
    if args.len() >= 2 && args[0] == "A-Z" && args[1] == "a-z" {
        stdout.push_str(&stdin.to_ascii_lowercase());
        return 0;
    }
    if args.len() >= 2 {
        let from: Vec<char> = args[0].chars().collect();
        let to: Vec<char> = args[1].chars().collect();
        for ch in stdin.chars() {
            if let Some(pos) = from.iter().position(|&c| c == ch) {
                let rep = to.get(pos).or_else(|| to.last()).copied().unwrap_or(ch);
                stdout.push(rep);
            } else {
                stdout.push(ch);
            }
        }
        return 0;
    }
    stdout.push_str(stdin);
    0
}

fn parse_leading_i64(s: &str) -> i64 {
    let trimmed = s.trim_start();
    let end = trimmed
        .char_indices()
        .take_while(|&(idx, c)| c.is_ascii_digit() || (idx == 0 && (c == '-' || c == '+')))
        .map(|(idx, c)| idx + c.len_utf8())
        .last()
        .unwrap_or(0);
    trimmed[..end].parse::<i64>().unwrap_or(0)
}

fn parse_cut_field_ranges(spec: &str) -> Result<Vec<(usize, Option<usize>)>, String> {
    let mut out = Vec::new();
    for raw_piece in spec.split(',') {
        let piece = raw_piece.trim();
        if piece.is_empty() {
            return Err(format!("invalid field `{raw_piece}`"));
        }
        if let Some((a, b)) = piece.split_once('-') {
            let start = if a.is_empty() {
                1
            } else {
                a.parse::<usize>()
                    .map_err(|_| format!("invalid field `{piece}`"))?
            };
            let end = if b.is_empty() {
                None
            } else {
                Some(
                    b.parse::<usize>()
                        .map_err(|_| format!("invalid field `{piece}`"))?,
                )
            };
            if start == 0 || end.is_some_and(|e| e < start) || (a.is_empty() && b.is_empty()) {
                return Err(format!("invalid field range `{piece}`"));
            }
            out.push((start, end));
        } else {
            let idx = piece
                .parse::<usize>()
                .map_err(|_| format!("invalid field `{piece}`"))?;
            if idx == 0 {
                return Err("fields are 1-based".to_string());
            }
            out.push((idx, Some(idx)));
        }
    }
    Ok(out)
}

fn match_name_glob(pat: &str, text: &str) -> bool {
    let p: Vec<char> = pat.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

impl ShellState {
    fn collect_text_inputs(
        &self,
        files: &[&str],
        stdin: &str,
        cmd: &str,
        stderr: &mut String,
    ) -> Result<String, i32> {
        if files.is_empty() {
            return Ok(stdin.to_string());
        }
        let mut combined = String::new();
        let mut stdin_used = false;
        for f in files {
            if *f == "-" {
                if !stdin_used {
                    combined.push_str(stdin);
                    stdin_used = true;
                }
                continue;
            }
            match self.fs_read_string(f) {
                Ok(s) => combined.push_str(&s),
                Err(e) => {
                    stderr.push_str(&format!("{cmd}: {f}: {e}\n"));
                    return Err(1);
                }
            }
        }
        Ok(combined)
    }

    fn builtin_wc(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut fl = false;
        let mut fw = false;
        let mut fc = false;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'l' => fl = true,
                        'w' => fw = true,
                        'c' => fc = true,
                        other => {
                            stderr.push_str(&format!("wc: unsupported flag `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                files.push(a.as_str());
            }
        }
        let format_row = |l: usize, w: usize, b: usize, label: Option<&str>| -> String {
            let all = !fl && !fw && !fc;
            let mut cols = Vec::new();
            if fl || all {
                cols.push(l.to_string());
            }
            if fw || all {
                cols.push(w.to_string());
            }
            if fc || all {
                cols.push(b.to_string());
            }
            let mut row = cols.join(" ");
            if let Some(name) = label {
                row.push(' ');
                row.push_str(name);
            }
            row.push('\n');
            row
        };
        if files.len() <= 1 {
            let text = match self.collect_text_inputs(&files, stdin, "wc", stderr) {
                Ok(t) => t,
                Err(c) => return c,
            };
            let (lines, words, bytes) = text_counts(&text);
            let label = files.first().copied();
            stdout.push_str(&format_row(lines, words, bytes, label));
            return 0;
        }
        let (mut total_l, mut total_w, mut total_b) = (0usize, 0usize, 0usize);
        let mut stdin_used = false;
        for f in &files {
            let text = if *f == "-" {
                if stdin_used {
                    String::new()
                } else {
                    stdin_used = true;
                    stdin.to_string()
                }
            } else {
                match self.fs_read_string(f) {
                    Ok(s) => s,
                    Err(e) => {
                        stderr.push_str(&format!("wc: {f}: {e}\n"));
                        return 1;
                    }
                }
            };
            let (lines, words, bytes) = text_counts(&text);
            total_l = total_l.saturating_add(lines);
            total_w = total_w.saturating_add(words);
            total_b = total_b.saturating_add(bytes);
            stdout.push_str(&format_row(lines, words, bytes, Some(f)));
        }
        stdout.push_str(&format_row(total_l, total_w, total_b, Some("total")));
        0
    }

    fn builtin_grep(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut invert = false;
        let mut line_no = false;
        let mut count_only = false;
        let mut end_of_opts = false;
        let mut pos: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'v' => invert = true,
                        'n' => line_no = true,
                        'c' => count_only = true,
                        other => {
                            stderr.push_str(&format!("grep: unsupported flag `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                pos.push(a.as_str());
            }
        }
        let Some((&pat, files)) = pos.split_first() else {
            stderr.push_str("grep: missing pattern\n");
            return 2;
        };
        let mut any_matched = false;
        if files.len() <= 1 {
            let text = match self.collect_text_inputs(files, stdin, "grep", stderr) {
                Ok(t) => t,
                Err(_) => return 2,
            };
            let mut matches = 0usize;
            for (idx, line) in text.lines().enumerate() {
                if line.contains(pat) != invert {
                    matches += 1;
                    any_matched = true;
                    if !count_only {
                        if line_no {
                            stdout.push_str(&format!("{}:{line}\n", idx + 1));
                        } else {
                            stdout.push_str(line);
                            stdout.push('\n');
                        }
                    }
                }
            }
            if count_only {
                stdout.push_str(&format!("{matches}\n"));
            }
        } else {
            let mut stdin_used = false;
            for f in files {
                let text = if *f == "-" {
                    if stdin_used {
                        String::new()
                    } else {
                        stdin_used = true;
                        stdin.to_string()
                    }
                } else {
                    match self.fs_read_string(f) {
                        Ok(s) => s,
                        Err(e) => {
                            stderr.push_str(&format!("grep: {f}: {e}\n"));
                            return 2;
                        }
                    }
                };
                let mut matches = 0usize;
                for (idx, line) in text.lines().enumerate() {
                    if line.contains(pat) != invert {
                        matches += 1;
                        any_matched = true;
                        if !count_only {
                            if line_no {
                                stdout.push_str(&format!("{f}:{}:{line}\n", idx + 1));
                            } else {
                                stdout.push_str(&format!("{f}:{line}\n"));
                            }
                        }
                    }
                }
                if count_only {
                    stdout.push_str(&format!("{f}:{matches}\n"));
                }
            }
        }
        if any_matched { 0 } else { 1 }
    }

    fn builtin_sort(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut reverse = false;
        let mut unique = false;
        let mut numeric = false;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'r' => reverse = true,
                        'u' => unique = true,
                        'n' => numeric = true,
                        other => {
                            stderr.push_str(&format!("sort: unsupported flag `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                files.push(a.as_str());
            }
        }
        let text = match self.collect_text_inputs(&files, stdin, "sort", stderr) {
            Ok(t) => t,
            Err(c) => return c,
        };
        let mut lines: Vec<&str> = text.lines().collect();
        if numeric {
            lines.sort_by(|a, b| {
                let na = parse_leading_i64(a);
                let nb = parse_leading_i64(b);
                na.cmp(&nb).then_with(|| a.cmp(b))
            });
        } else {
            lines.sort();
        }
        if reverse {
            lines.reverse();
        }
        if unique {
            lines.dedup();
        }
        for line in lines {
            stdout.push_str(line);
            stdout.push('\n');
        }
        0
    }

    fn builtin_uniq(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut count = false;
        let mut dup_only = false;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'c' => count = true,
                        'd' => dup_only = true,
                        other => {
                            stderr.push_str(&format!("uniq: unsupported flag `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                files.push(a.as_str());
            }
        }
        let text = match self.collect_text_inputs(&files, stdin, "uniq", stderr) {
            Ok(t) => t,
            Err(c) => return c,
        };
        let mut runs: Vec<(&str, usize)> = Vec::new();
        for line in text.lines() {
            if let Some(last) = runs.last_mut()
                && last.0 == line
            {
                last.1 += 1;
                continue;
            }
            runs.push((line, 1));
        }
        for (line, n) in runs {
            if dup_only && n < 2 {
                continue;
            }
            if count {
                stdout.push_str(&format!("{n:>7} {line}\n"));
            } else {
                stdout.push_str(line);
                stdout.push('\n');
            }
        }
        0
    }

    fn builtin_cut(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut delim = '\t';
        let mut fields_spec: Option<String> = None;
        let mut end_of_opts = false;
        let mut files: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < args.len() {
            if !end_of_opts && args[i] == "--" {
                end_of_opts = true;
                i += 1;
                continue;
            }
            if !end_of_opts && args[i] == "-d" {
                i += 1;
                let Some(v) = args.get(i) else {
                    stderr.push_str("cut: -d requires a delimiter\n");
                    return 2;
                };
                let mut chars = v.chars();
                let (Some(d), None) = (chars.next(), chars.next()) else {
                    stderr.push_str("cut: -d delimiter must be a single character\n");
                    return 2;
                };
                delim = d;
            } else if !end_of_opts && args[i] == "-f" {
                i += 1;
                let Some(v) = args.get(i) else {
                    stderr.push_str("cut: -f requires a field list\n");
                    return 2;
                };
                fields_spec = Some(v.clone());
            } else if !end_of_opts && let Some(rest) = args[i].strip_prefix("-d") {
                let mut chars = rest.chars();
                let (Some(d), None) = (chars.next(), chars.next()) else {
                    stderr.push_str("cut: -d delimiter must be a single character\n");
                    return 2;
                };
                delim = d;
            } else if !end_of_opts && let Some(rest) = args[i].strip_prefix("-f") {
                fields_spec = Some(rest.to_string());
            } else if !end_of_opts && args[i].starts_with('-') && args[i] != "-" {
                stderr.push_str(&format!("cut: unsupported flag `{}`\n", args[i]));
                return 2;
            } else {
                files.push(args[i].as_str());
            }
            i += 1;
        }
        let Some(spec) = fields_spec else {
            stderr.push_str("cut: -f is required\n");
            return 2;
        };
        let ranges = match parse_cut_field_ranges(&spec) {
            Ok(r) => r,
            Err(e) => {
                stderr.push_str(&format!("cut: {e}\n"));
                return 2;
            }
        };
        let text = match self.collect_text_inputs(&files, stdin, "cut", stderr) {
            Ok(t) => t,
            Err(c) => return c,
        };
        let delim_str = delim.to_string();
        for line in text.lines() {
            if !line.contains(delim) {
                stdout.push_str(line);
                stdout.push('\n');
                continue;
            }
            let picked: Vec<&str> = line
                .split(delim)
                .enumerate()
                .filter_map(|(zero_idx, part)| {
                    let field_no = zero_idx + 1;
                    let included = ranges
                        .iter()
                        .any(|&(lo, hi)| field_no >= lo && hi.is_none_or(|h| field_no <= h));
                    included.then_some(part)
                })
                .collect();
            stdout.push_str(&picked.join(&delim_str));
            stdout.push('\n');
        }
        0
    }

    fn builtin_sha256sum(
        &self,
        args: &[String],
        stdin: &str,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if args.is_empty() {
            let dig = sha256_hex(stdin.as_bytes());
            stdout.push_str(&format!("{dig}  -\n"));
            return 0;
        }
        for path in args {
            match self.fs_read_bytes(path) {
                Ok(bytes) => {
                    let dig = sha256_hex(&bytes);
                    stdout.push_str(&format!("{dig}  {path}\n"));
                }
                Err(e) => {
                    stderr.push_str(&format!("sha256sum: {path}: {e}\n"));
                    return 1;
                }
            }
        }
        0
    }

    fn builtin_find(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        let mut root_arg = String::from(".");
        let mut name_filter: Option<String> = None;
        let mut type_filter: Option<char> = None;
        let mut i = 0;
        if let Some(first) = args.first()
            && !first.starts_with('-')
        {
            root_arg = first.clone();
            i = 1;
        }
        while i < args.len() {
            match args[i].as_str() {
                "-name" => {
                    i += 1;
                    let Some(v) = args.get(i) else {
                        stderr.push_str("find: -name requires a pattern\n");
                        return 2;
                    };
                    name_filter = Some(v.clone());
                }
                "-type" => {
                    i += 1;
                    let Some(v) = args.get(i).map(String::as_str) else {
                        stderr.push_str("find: -type requires f, d, or l\n");
                        return 2;
                    };
                    match v {
                        "f" => type_filter = Some('f'),
                        "d" => type_filter = Some('d'),
                        "l" => type_filter = Some('l'),
                        other => {
                            stderr.push_str(&format!(
                                "find: invalid -type `{other}` (expected f, d, or l)\n"
                            ));
                            return 2;
                        }
                    }
                }
                other => {
                    stderr.push_str(&format!("find: unsupported option `{other}`\n"));
                    return 2;
                }
            }
            i += 1;
        }

        let matches_filters = |display_path: &str, kind_ch: char| -> bool {
            if let Some(tf) = type_filter
                && tf != kind_ch
            {
                return false;
            }
            if let Some(ref pat) = name_filter {
                let base = display_path.rsplit('/').next().unwrap_or(display_path);
                if !match_name_glob(pat, base) {
                    return false;
                }
            }
            true
        };

        if self.has_ext4_root() {
            let resolved = match self.resolve_ext4_path_checked(&root_arg) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("find: {root_arg}: {e}\n"));
                    return 1;
                }
            };
            let vol = match self.open_ext4() {
                Ok(v) => v,
                Err(e) => {
                    stderr.push_str(&format!("find: {e}\n"));
                    return 1;
                }
            };
            let mut stack = vec![(resolved, root_arg.clone())];
            let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
            let mut results: Vec<(String, char)> = Vec::new();
            while let Some((phys, disp)) = stack.pop() {
                let Ok(st) = vol.stat(&phys) else {
                    stderr.push_str(&format!("find: {disp}: not found\n"));
                    return 1;
                };
                let is_dir = st.kind == EntryKind::Directory;
                if is_dir && !visited_dirs.insert(st.ino) {
                    stderr.push_str(&format!(
                        "find: {disp}: directory cycle detected at inode {}\n",
                        st.ino
                    ));
                    return 1;
                }
                results.push((disp.clone(), if is_dir { 'd' } else { 'f' }));
                if is_dir {
                    let mut ents = match vol.list_dir(&phys) {
                        Ok(ents) => ents,
                        Err(e) => {
                            stderr.push_str(&format!("find: {disp}: {e}\n"));
                            return 1;
                        }
                    };
                    ents.sort_by(|a, b| b.name.cmp(&a.name));
                    for ent in ents {
                        if ent.name == "." || ent.name == ".." {
                            continue;
                        }
                        if ent.name.is_empty() || ent.name.contains('/') || ent.name.contains('\0')
                        {
                            stderr.push_str(&format!(
                                "find: {disp}: refusing invalid directory entry name `{}`\n",
                                ent.name
                            ));
                            return 1;
                        }
                        let next_phys = if phys == "/" {
                            format!("/{}", ent.name)
                        } else {
                            format!("{phys}/{}", ent.name)
                        };
                        let next_disp = if disp == "/" {
                            format!("/{}", ent.name)
                        } else {
                            format!("{disp}/{}", ent.name)
                        };
                        stack.push((next_phys, next_disp));
                    }
                }
            }
            for (disp, kind_ch) in results {
                if matches_filters(&disp, kind_ch) {
                    stdout.push_str(&disp);
                    stdout.push('\n');
                }
            }
            return 0;
        }

        let start_host = if self.zone_host_root.is_some() {
            match self.resolve_host_zone_path(&root_arg) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("find: {root_arg}: {e}\n"));
                    return 1;
                }
            }
        } else {
            if let Err(e) = self.check_host_fs_allowed() {
                stderr.push_str(&format!("find: {root_arg}: {e}\n"));
                return 1;
            }
            PathBuf::from(&root_arg)
        };
        if fs::symlink_metadata(&start_host).is_err() {
            stderr.push_str(&format!("find: {root_arg}: No such file or directory\n"));
            return 1;
        }
        let mut stack = vec![(start_host, root_arg.clone())];
        while let Some((hp, disp)) = stack.pop() {
            let Ok(meta) = fs::symlink_metadata(&hp) else {
                continue;
            };
            let ft = meta.file_type();
            let kind_ch = if ft.is_symlink() {
                'l'
            } else if ft.is_dir() {
                'd'
            } else {
                'f'
            };
            if matches_filters(&disp, kind_ch) {
                stdout.push_str(&disp);
                stdout.push('\n');
            }
            if ft.is_dir()
                && let Ok(rd) = fs::read_dir(&hp)
            {
                let mut children: Vec<(String, PathBuf)> = rd
                    .filter_map(Result::ok)
                    .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
                    .collect();
                children.sort_by(|a, b| b.0.cmp(&a.0));
                for (name, path) in children {
                    let next_disp = if disp == "/" {
                        format!("/{name}")
                    } else {
                        format!("{disp}/{name}")
                    };
                    stack.push((path, next_disp));
                }
            }
        }
        0
    }
}

fn import_host_dir_into_ext4(
    src_dir: &Path,
    vol: &mut Ext4Backend,
    dst_root: &str,
) -> Result<(), String> {
    vol.mkdir_p(dst_root)?;
    let entries = fs::read_dir(src_dir).map_err(|e| e.to_string())?;
    let entries: Result<Vec<PathBuf>, _> = entries.map(|e| e.map(|e| e.path())).collect();
    let mut entries = entries.map_err(|e| e.to_string())?;
    entries.sort();
    for path in entries {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return Err(format!("the name {} is not text", path.display()));
        };
        let dst = if dst_root == "/" {
            format!("/{name}")
        } else {
            format!("{dst_root}/{name}")
        };
        let meta = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if meta.is_dir() {
            import_host_dir_into_ext4(&path, vol, &dst)?;
        } else if meta.is_file() {
            let bytes = fs::read(&path).map_err(|e| e.to_string())?;
            vol.write_file(&dst, &bytes)?;
        } else {
            let what = "is a link or a device, and the volume holds only files and directories";
            return Err(format!("{} {what}", path.display()));
        }
    }
    Ok(())
}

/// Pure-Rust `#![forbid(unsafe_code)]` FIPS 180-4 SHA-256 hex digest helper for
/// digest-pinned OCI layer imports (`fos image import`).
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut buf = data.to_vec();
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in buf.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        let vals = [a, b, c, d, e, f, g, hh];
        for (slot, delta) in h.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(delta);
        }
    }
    h.map(|word| format!("{word:08x}")).concat()
}

#[cfg(test)]
mod zone_confinement_tests {
    use super::*;

    fn zone_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("fos-sh-jump3-{name}-{}", std::process::id()));
        if dir.exists() {
            fs::remove_dir_all(&dir).unwrap();
        }
        fs::create_dir_all(dir.join("bin")).unwrap();
        fs::create_dir_all(dir.join("etc")).unwrap();
        fs::write(dir.join("etc/os-release"), b"NAME=image\n").unwrap();
        dir
    }

    /// The first 64 bytes of a program for this machine. Nobody starts it.
    fn elf(machine: u16) -> Vec<u8> {
        let mut file = vec![0u8; 64];
        file[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        file[16] = 2;
        file[18..20].copy_from_slice(&machine.to_le_bytes());
        file
    }

    fn record(image: &str, digest: Option<&str>, files: &Path) -> ZoneRecord {
        ZoneRecord {
            name: "dev".into(),
            image: image.into(),
            root_path: "/zones/dev".into(),
            rights: "rw".into(),
            state: "open".into(),
            region_id: 1,
            generation: 1,
            exec_count: 0,
            last_exec_mode: "none".into(),
            active_token: None,
            host_root: Some(files.display().to_string()),
            image_digest: digest.map(str::to_string),
        }
    }

    fn told(sh: &mut ShellState, script: &str) -> (i32, String, String) {
        let done = sh.eval_script(script).unwrap();
        (done.exit_code, done.stdout, done.stderr)
    }

    #[test]
    fn fos_jump3_no_program_of_a_zone_is_started() {
        let reason = |file: &[u8], host| why_not_started(file, host).0;
        for host in [62, 183] {
            assert_eq!(reason(&elf(host), Some(host)), "CONFINEMENT_UNAVAILABLE");
            let other = elf(if host == 62 { 183 } else { 62 });
            for runs in [Some(host), None] {
                assert_eq!(reason(&other, runs), "UNSUPPORTED_HOST_ELF_EXEC");
            }
        }
        assert_eq!(reason(b"#!/bin/sh\n", None), "CONFINEMENT_UNAVAILABLE");
        for file in [&elf(62)[..63], b"", b"echo hello\n"] {
            assert_eq!(reason(file, Some(62)), "NOT_A_PROGRAM");
        }
        // 32 bits, the other order of bytes, and a file for the linker.
        for (at, byte) in [(4, 1), (5, 2), (16, 1)] {
            let mut file = elf(62);
            file[at] = byte;
            assert_eq!(reason(&file, Some(62)), "NOT_A_PROGRAM", "byte {at}");
        }
    }

    #[test]
    fn fos_jump3_a_command_of_a_zone_is_a_file_of_its_image() {
        let dir = zone_dir("command");
        let digest = format!("blake3:{}", "5a".repeat(32));
        let mut sh = ShellState::new();
        let image = record("debian:stable", Some(&digest), &dir);
        sh.zones.zones.insert("dev".into(), image);
        fs::write(dir.join("bin/ls"), b"#!/bin/sh\n").unwrap();
        fs::write(dir.join("bin/tool"), elf(1)).unwrap();
        let files = || {
            let entries = fs::read_dir(dir.join("bin")).unwrap();
            let read = |path: PathBuf| (path.clone(), fs::read(path).unwrap());
            let files = entries.map(|entry| read(entry.unwrap().path()));
            files.collect::<BTreeMap<_, _>>()
        };
        let before = files();
        for (cmd, code, says) in [
            // `fos` has commands with these names. The image has other ones, or none.
            ("ls /etc", UNSUPPORTED, "CONFINEMENT_UNAVAILABLE: /bin/ls "),
            (
                "/bin/ls /etc",
                UNSUPPORTED,
                "CONFINEMENT_UNAVAILABLE: /bin/ls ",
            ),
            ("cat /etc/os-release", NOT_FOUND, "COMMAND_NOT_FOUND: "),
            ("/bin/cat /etc/os-release", NOT_FOUND, "COMMAND_NOT_FOUND: "),
            (
                "/bin/busybox cat /etc/os-release",
                NOT_FOUND,
                "COMMAND_NOT_FOUND: ",
            ),
            ("sh -c 'mkdir /made'", NOT_FOUND, "COMMAND_NOT_FOUND: "),
            ("tool", UNSUPPORTED, "UNSUPPORTED_HOST_ELF_EXEC: /bin/tool "),
            (
                "/etc/os-release",
                UNSUPPORTED,
                "NOT_A_PROGRAM: /etc/os-release ",
            ),
            ("/etc", NOT_FOUND, "COMMAND_NOT_FOUND: "),
        ] {
            let (status, out, err) = told(&mut sh, &format!("fos zone exec dev -- {cmd}"));
            assert_eq!((status, out.as_str()), (code, ""), "{cmd}: {err}");
            assert!(
                err.starts_with(says) && err.contains("--builtin"),
                "{cmd}: {err}"
            );
        }
        assert!(files() == before && !dir.join("made").exists());
        assert_eq!(sh.zones.zones["dev"].exec_count, 0);

        // The refusal names the file as it is now, and what the image was.
        for file in [elf(2), elf(3)] {
            fs::write(dir.join("bin/tool"), &file).unwrap();
            let (_, _, err) = told(&mut sh, "fos zone exec dev -- /bin/tool");
            assert!(
                err.contains(&sha256_hex(&file)) && err.contains(&digest),
                "{err}"
            );
        }

        // A command of `fos` runs if somebody asks for one.
        let cat = "fos zone exec dev --builtin -- cat /etc/os-release";
        assert_eq!(told(&mut sh, cat), (0, "NAME=image\n".into(), "".into()));
        assert_eq!(
            told(
                &mut sh,
                "fos zone exec dev --builtin -- sh -c 'mkdir /made'"
            )
            .0,
            0
        );
        assert!(dir.join("made").exists());
        assert_eq!(sh.zones.zones["dev"].exec_count, 2);

        // The table of zones cannot be saved in a volume without a free block. That is no
        // success, and what the command itself says about its failure stays.
        let full = dir.join("full.img");
        let mut vol = Ext4Volume::create_file(&full, 32, "full").unwrap();
        let mut filled = 0;
        while vol.write_file(&format!("/{filled}"), b"x").is_ok() {
            filled += 1;
        }
        assert!(filled > 0);
        sh.ext4_root_path = Some(full);
        for (cmd, code) in [("true", INTERNAL), ("false", 1)] {
            let (status, _, err) = told(&mut sh, &format!("fos zone exec dev --builtin -- {cmd}"));
            assert_eq!(status, code, "{cmd}: {err}");
            assert!(err.contains("fos zone exec: persist failed: "), "{err}");
        }
        sh.ext4_root_path = None;

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink("/bin/sh", dir.join("bin/out")).unwrap();
            let (status, _, err) = told(&mut sh, "fos zone exec dev -- /bin/out");
            assert_eq!(status, DENIED, "{err}");
        }

        // A zone of an older state file: nobody knows where its files came from.
        let old = record("debian:stable", None, &dir);
        sh.zones.zones.insert("dev".into(), old);
        let (status, _, err) = told(&mut sh, "fos zone exec dev -- ls /etc");
        assert_eq!(status, INTEGRITY, "{err}");
        assert!(err.starts_with("IMAGE_NOT_VERIFIED: "), "{err}");
        assert_eq!(told(&mut sh, cat).0, 0);

        // The fixture has the commands of `fos`, and what somebody has installed.
        sh.zones
            .zones
            .insert("dev".into(), record(FIXTURE, None, &dir));
        for cmd in ["cat /etc/os-release", "/bin/busybox cat /etc/os-release"] {
            let (status, out, err) = told(&mut sh, &format!("fos zone exec dev -- {cmd}"));
            assert_eq!((status, out.as_str()), (0, "NAME=image\n"), "{cmd}: {err}");
        }
        assert_eq!(told(&mut sh, "fos zone exec dev -- /bin/ls").0, UNSUPPORTED);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fos_jump3_an_image_needs_the_plane() {
        let dir = zone_dir("create");
        let volume = dir.join("root.ext4");
        let mut mounted = ShellState::init_or_open_ext4_root(volume.clone()).unwrap();
        let before = fs::read(&volume).unwrap();
        for sh in [&mut ShellState::new(), &mut mounted] {
            let (status, out, err) = told(sh, "fos zone create dev --image debian:stable");
            assert_eq!((status, out.as_str()), (UNAVAILABLE, ""), "{err}");
            assert!(
                err.starts_with("PLANE_UNAVAILABLE: ") && err.contains(FIXTURE),
                "{err}"
            );
            assert!(sh.zones == ZoneRegistryState::empty());
        }
        assert!(fs::read(&volume).unwrap() == before);

        // The fixture needs none. A new zone has nothing of the one before it.
        let sh = &mut mounted;
        let (status, out, err) = told(
            sh,
            "fos zone create dev --image frankenos:minimal && fos zone exec dev -- mkdir /home/agent/old && fos zone destroy dev",
        );
        assert_eq!(status, 0, "{out}{err}");
        let (status, _, err) = told(sh, "fos zone create dev");
        assert_eq!(status, CONFLICT, "{err}");
        assert!(err.starts_with("ZONE_DIR_EXISTS: "), "{err}");
        assert_eq!(told(sh, "ls /zones/dev/home/agent/old").0, 0);
        let (status, _, err) = told(sh, "fos zone create dev --overwrite");
        assert_eq!(status, 0, "{err}");
        assert_ne!(told(sh, "ls /zones/dev/home/agent/old").0, 0);
        assert_eq!(told(sh, "fos zone exec dev -- cat /etc/os-release").0, 0);
        let names = |sh: &ShellState| -> Vec<String> {
            let entries = sh.open_ext4().unwrap().list_dir("/zones").unwrap();
            let names = entries.into_iter().map(|entry| entry.name);
            names.filter(|name| name != "." && name != "..").collect()
        };
        assert_eq!(names(sh), ["dev"]);

        // All files of an image or none. The volume knows no links.
        let files = dir.join("files");
        fs::create_dir_all(files.join("bin")).unwrap();
        fs::write(files.join("bin/a"), b"new").unwrap();
        #[cfg(unix)]
        {
            let link = files.join("bin/link");
            std::os::unix::fs::symlink("a", &link).unwrap();
            for (root, left) in [("/zones/dev", true), ("/zones/two", false)] {
                let filled = sh.fill_ext4_zone(root, |vol, stage| {
                    import_host_dir_into_ext4(&files, vol, stage)
                });
                assert!(filled.unwrap_err().contains("is a link"));
                let found = told(sh, &format!("cat {root}/etc/os-release")).0 == 0;
                assert_eq!(found, left, "{root}");
                assert_eq!(names(sh), ["dev"]);
            }
            fs::remove_file(link).unwrap();
        }
        let from =
            |vol: &mut Ext4Backend, stage: &str| import_host_dir_into_ext4(&files, vol, stage);
        sh.fill_ext4_zone("/zones/dev", from).unwrap();
        assert_eq!(told(sh, "cat /zones/dev/bin/a").1, "new");
        assert_ne!(told(sh, "cat /zones/dev/etc/os-release").0, 0);
        assert_eq!(names(sh), ["dev"]);
        sh.open_ext4().unwrap().fsck_validate().unwrap();
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn fos_jump3_a_zone_record_keeps_the_digest_of_its_image() {
        let digest = format!("blake3:{}", "0f".repeat(32));
        let files = Path::new("/srv/zones/dev");
        for of in [Some(digest.as_str()), None] {
            let mut state = ZoneRegistryState::empty();
            state
                .zones
                .insert("dev".into(), record("debian:stable", of, files));
            let text = state.encode().unwrap();
            assert!(ZoneRegistryState::decode(&text).unwrap() == state);
            // What a shell wrote before it kept a digest.
            state.zones.get_mut("dev").unwrap().image_digest = None;
            let old = text.trim_end().rsplit_once('\t').unwrap().0;
            assert!(ZoneRegistryState::decode(old).unwrap() == state);
        }
        let mut state = ZoneRegistryState::empty();
        for bad in [
            "blake3:0f",
            "0f",
            "",
            &digest.to_uppercase(),
            &format!("{digest}0"),
        ] {
            state
                .zones
                .insert("dev".into(), record("debian:stable", Some(bad), files));
            assert!(
                ZoneRegistryState::decode(&state.encode().unwrap()).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn host_zone_blocks_dangling_and_parent_symlink_escapes_and_confines_cp_and_zones_state() {
        let base = std::env::temp_dir().join(format!(
            "fos-sh-zone-confine-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let zone_dir = base.join("zone");
        let outside_dir = base.join("outside");
        let sub_dir = zone_dir.join("sub");
        fs::create_dir_all(&sub_dir).expect("create zone sub");
        fs::create_dir_all(&outside_dir).expect("create outside");
        fs::write(zone_dir.join("src.txt"), b"hello-zone").expect("write src");

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(&outside_dir, zone_dir.join("dir_link")).expect("symlink outside dir");
            symlink(
                outside_dir.join("created_via_dangling.txt"),
                zone_dir.join("dangling"),
            )
            .expect("symlink dangling outside");
            symlink(&sub_dir, zone_dir.join("good_link")).expect("symlink inside sub");
        }

        let mut sh = ShellState::new();
        sh.zone_jail_root = Some("/zones/test".to_string());
        sh.zone_host_root = Some(zone_dir.clone());

        #[cfg(unix)]
        {
            // 1. Writing a brand-new file through a symlinked parent dir escaping the zone fails closed.
            let res = sh
                .eval_script("echo pwn > /dir_link/new_escape.txt")
                .expect("eval dir_link write");
            assert_ne!(res.exit_code, 0);
            assert!(
                res.stderr.contains("PERMISSION_DENIED"),
                "expected PERMISSION_DENIED, got: {}",
                res.stderr
            );
            assert!(!outside_dir.join("new_escape.txt").exists());

            // 2. Creating a directory through an escaping symlinked parent fails closed.
            let mk = sh
                .eval_script("mkdir /dir_link/escaped_dir")
                .expect("eval mkdir escape");
            assert_ne!(mk.exit_code, 0);
            assert!(!outside_dir.join("escaped_dir").exists());

            // 3. Writing or touching a dangling symlink pointing outside fails closed.
            let dang = sh
                .eval_script("echo pwn > /dangling")
                .expect("eval dangling write");
            assert_ne!(dang.exit_code, 0);
            assert!(
                dang.stderr.contains("PERMISSION_DENIED"),
                "expected PERMISSION_DENIED on dangling symlink, got: {}",
                dang.stderr
            );
            assert!(!outside_dir.join("created_via_dangling.txt").exists());

            // 4. Legitimate symlink staying inside the zone continues to work.
            let ok = sh
                .eval_script("echo inside-ok > /good_link/inside.txt")
                .expect("eval in-zone symlink write");
            assert_eq!(ok.exit_code, 0, "stderr={}", ok.stderr);
            assert_eq!(
                fs::read(sub_dir.join("inside.txt")).expect("read inside.txt"),
                b"inside-ok\n"
            );
        }

        // 5. `cp /src.txt /sub` resolves `/sub` inside the host zone rather than probing host `/sub`.
        let cp = sh.eval_script("cp /src.txt /sub").expect("eval cp");
        assert_eq!(cp.exit_code, 0, "stderr={}", cp.stderr);
        assert_eq!(
            fs::read(sub_dir.join("src.txt")).expect("read copied file"),
            b"hello-zone"
        );

        // 6. Relative `..` escape attempts fail closed.
        assert!(sh.resolve_host_zone_path("../outside").is_err());

        // 6b. `test`/`[`/`[[` file predicates, `pwd`, `mv` into directory, `rm -f`, and `touch`
        //     all stay strictly confined to `zone_host_root` and enforce read-only refusals.
        let outside_secret = outside_dir.join("host_secret.txt");
        fs::write(&outside_secret, b"secret").expect("write outside secret");
        let cond_host = sh
            .eval_script(&format!("test -f '{}'", outside_secret.display()))
            .expect("eval cond host path");
        assert_ne!(
            cond_host.exit_code, 0,
            "test -f must not probe raw host paths outside zone_host_root"
        );
        #[cfg(unix)]
        {
            let cond_link = sh
                .eval_script("test -e /dir_link/host_secret.txt")
                .expect("eval cond link escape");
            assert_ne!(cond_link.exit_code, 0);
            let rm_esc = sh
                .eval_script("rm -f /dir_link/host_secret.txt")
                .expect("eval rm -f link escape");
            assert_ne!(rm_esc.exit_code, 0);
            assert!(rm_esc.stderr.contains("PERMISSION_DENIED"));
            assert!(outside_secret.exists());
        }
        let cond_in = sh
            .eval_script("test -f /src.txt && test -d /sub && ! test -e /no-such-file")
            .expect("eval cond in zone");
        assert_eq!(cond_in.exit_code, 0);
        let pwd_in = sh.eval_script("cd /sub && pwd").expect("eval cd && pwd");
        assert_eq!(pwd_in.exit_code, 0);
        assert_eq!(pwd_in.stdout, "/sub\n");
        sh.eval_script("cd /").expect("cd back to /");

        let mv_dir = sh
            .eval_script("mv /src.txt /sub")
            .expect("eval mv into dir");
        assert_eq!(mv_dir.exit_code, 0, "stderr={}", mv_dir.stderr);
        assert!(!zone_dir.join("src.txt").exists());
        assert_eq!(
            fs::read(sub_dir.join("src.txt")).expect("read moved file"),
            b"hello-zone"
        );
        #[cfg(unix)]
        {
            // Moving into an escaping directory symlink MUST return PERMISSION_DENIED
            // without overwriting the symlink or escaping into `outside_dir`!
            let mv_esc = sh
                .eval_script("mv /sub/src.txt /dir_link/")
                .expect("eval mv into escaping symlink");
            assert_ne!(mv_esc.exit_code, 0);
            assert!(
                mv_esc.stderr.contains("PERMISSION_DENIED"),
                "expected PERMISSION_DENIED on escaping mv target, got: {}",
                mv_esc.stderr
            );
            assert!(sub_dir.join("src.txt").exists());
            assert!(!outside_dir.join("src.txt").exists());
            assert!(
                fs::symlink_metadata(zone_dir.join("dir_link"))
                    .expect("dir_link preserved")
                    .file_type()
                    .is_symlink()
            );
        }
        // Host-root-only confinement (even without `zone_jail_root`) MUST still refuse host `fos`!
        let mut host_only = ShellState::new();
        host_only.zone_host_root = Some(zone_dir.clone());
        let fos_denied = host_only
            .eval_script("fos situation")
            .expect("eval fos in host-root-only zone");
        assert_ne!(fos_denied.exit_code, 0);
        assert!(fos_denied.stderr.contains("PERMISSION_DENIED"));
        let rm_missing = sh
            .eval_script("rm -f /no-such-file")
            .expect("rm -f missing");
        assert_eq!(rm_missing.exit_code, 0);

        // Read-only zone refuses `touch` on existing file AND `rm -f` on existing file!
        sh.zone_read_only = true;
        let ro_touch = sh
            .eval_script("touch /sub/src.txt")
            .expect("ro touch existing");
        assert_ne!(ro_touch.exit_code, 0);
        assert!(ro_touch.stderr.contains("EACCES"));
        let ro_rmf = sh
            .eval_script("rm -f /sub/src.txt")
            .expect("ro rm -f existing");
        assert_ne!(ro_rmf.exit_code, 0);
        assert!(ro_rmf.stderr.contains("EACCES"));
        assert!(sub_dir.join("src.txt").exists());
        sh.zone_read_only = false;

        // 7. `fos zone create` rejects control chars / TSV injection in `--image`, and
        //    `ZoneRegistryState::encode` fails closed if any record contains control bytes.
        let mut host_sh = ShellState::new();
        let inj = host_sh
            .eval_script("fos zone create bad --image 'alpine\tinjected'")
            .expect("eval zone create injection");
        assert_eq!(inj.exit_code, 2, "expected exit 2 on tab in --image");
        let missing_img = host_sh
            .eval_script("fos zone create bad2 --image")
            .expect("eval missing --image arg");
        assert_eq!(missing_img.exit_code, 2);
        let unknown_flag = host_sh
            .eval_script("fos zone create bad3 --bogus-flag")
            .expect("eval unknown zone create flag");
        assert_eq!(unknown_flag.exit_code, 2);

        // 8. Host-zone `rm`/`rmdir`/`mv` refuse modifying zone root `/`, operate on
        //    symlinks themselves (without deleting or moving the symlink target), and
        //    built-ins `grep`/`wc`/`find`/`sort`/`cut`/`tail` handle file args, globs,
        //    ranges, and strict option validation.
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let keep_target = sub_dir.join("keep_me.txt");
            fs::write(&keep_target, b"10 alpha\n2 beta\n100 gamma\n").expect("write keep_me");
            symlink(&keep_target, zone_dir.join("link_to_keep")).expect("symlink keep_me");

            let mv_link = sh
                .eval_script("mv /link_to_keep /renamed_link")
                .expect("mv symlink");
            assert_eq!(mv_link.exit_code, 0, "stderr={}", mv_link.stderr);
            assert!(
                keep_target.exists(),
                "mv on symlink must move the link itself, not its target"
            );
            assert!(
                fs::symlink_metadata(zone_dir.join("renamed_link"))
                    .is_ok_and(|m| m.file_type().is_symlink())
            );

            let rm_link = sh.eval_script("rm /renamed_link").expect("rm symlink");
            assert_eq!(rm_link.exit_code, 0, "stderr={}", rm_link.stderr);
            assert!(
                keep_target.exists(),
                "rm on symlink must unlink the link itself, never its target"
            );

            let rm_root = sh.eval_script("rm /").expect("rm zone root");
            assert_ne!(rm_root.exit_code, 0);
            assert!(rm_root.stderr.contains("PERMISSION_DENIED"));
            let rmdir_root = sh.eval_script("rmdir /").expect("rmdir zone root");
            assert_ne!(rmdir_root.exit_code, 0);
            assert!(rmdir_root.stderr.contains("PERMISSION_DENIED"));
            assert!(zone_dir.exists());

            let grep_file = sh
                .eval_script("grep -n beta /sub/keep_me.txt")
                .expect("grep file in zone");
            assert_eq!(grep_file.exit_code, 0, "stderr={}", grep_file.stderr);
            assert_eq!(grep_file.stdout, "2:2 beta\n");

            let wc_file = sh
                .eval_script("wc -l /sub/keep_me.txt")
                .expect("wc file in zone");
            assert_eq!(wc_file.exit_code, 0, "stderr={}", wc_file.stderr);
            assert_eq!(wc_file.stdout, "3 /sub/keep_me.txt\n");

            let sort_num = sh
                .eval_script("sort -nr /sub/keep_me.txt")
                .expect("sort -nr");
            assert_eq!(sort_num.exit_code, 0, "stderr={}", sort_num.stderr);
            assert_eq!(sort_num.stdout, "100 gamma\n10 alpha\n2 beta\n");

            let find_glob = sh
                .eval_script("find /sub -type f -name '*keep*'")
                .expect("find *keep*");
            assert_eq!(find_glob.exit_code, 0, "stderr={}", find_glob.stderr);
            assert_eq!(find_glob.stdout, "/sub/keep_me.txt\n");

            let find_bad_type = sh.eval_script("find /sub -type z").expect("find bad -type");
            assert_eq!(find_bad_type.exit_code, 2);

            let cut_range = sh
                .eval_script("printf 'a:b:c:d\\nno-delim\\n' | cut -d : -f 2-3")
                .expect("cut range");
            assert_eq!(cut_range.exit_code, 0, "stderr={}", cut_range.stderr);
            assert_eq!(cut_range.stdout, "b:c\nno-delim\n");

            let cut_empty_d = sh
                .eval_script("printf 'abc\\n' | cut -d '' -f 1")
                .expect("cut empty delim");
            assert_eq!(cut_empty_d.exit_code, 2);

            let tail_override = sh
                .eval_script("tail -n +1 -n 1 /sub/keep_me.txt")
                .expect("tail -n +1 -n 1");
            assert_eq!(
                tail_override.exit_code, 0,
                "stderr={}",
                tail_override.stderr
            );
            assert_eq!(tail_override.stdout, "100 gamma\n");
        }

        let mut bad_state = ZoneRegistryState::empty();
        bad_state.zones.insert(
            "z".to_string(),
            ZoneRecord {
                name: "z".to_string(),
                image: "alpine\nZONE\tpwn".to_string(),
                root_path: "/zones/z".to_string(),
                rights: "rw".to_string(),
                state: "open".to_string(),
                region_id: 100,
                generation: 1,
                exec_count: 0,
                last_exec_mode: "none".to_string(),
                active_token: None,
                host_root: None,
                image_digest: None,
            },
        );
        assert!(bad_state.encode().is_err());

        // 9. Bounded recursion depth on self-recursive functions and command substitutions,
        //    plus `exit`/`return` propagation out of `if`/`while` condition lists and host-root
        //    `..` confinement when only `zone_host_root` is configured.
        let mut rec_sh = ShellState::new();
        let rec_fn = rec_sh
            .eval_script("f() { f; }; f")
            .expect("recursive function must fail closed without stack overflow");
        assert_eq!(rec_fn.exit_code, 1);
        assert!(rec_fn.stderr.contains("maximum call depth"));

        let mut subst_sh = ShellState::new();
        let rec_subst = subst_sh
            .eval_script("g() { echo $(g); }; g")
            .expect("recursive command substitution must fail closed without stack overflow");
        assert!(rec_subst.stderr.contains("maximum call depth"));

        let mut if_exit_sh = ShellState::new();
        let if_exit = if_exit_sh
            .eval_script("if exit 7; then echo nope; fi; echo after")
            .expect("exit inside if condition");
        assert_eq!(if_exit.exit_code, 7);
        assert_eq!(if_exit.stdout, "");

        let mut while_exit_sh = ShellState::new();
        let while_exit = while_exit_sh
            .eval_script("while exit 9; do echo nope; done; echo after")
            .expect("exit inside while condition");
        assert_eq!(while_exit.exit_code, 9);
        assert_eq!(while_exit.stdout, "");

        let mut fn_ret_sh = ShellState::new();
        let fn_ret = fn_ret_sh
            .eval_script("h() { if return 5; then echo nope; fi; echo after; }; h; echo $?")
            .expect("return inside if condition");
        assert_eq!(fn_ret.exit_code, 0);
        assert_eq!(fn_ret.stdout, "5\n");

        let mut host_only_sh = ShellState::new();
        host_only_sh.zone_host_root = Some(zone_dir.clone());
        let host_esc = host_only_sh
            .eval_script("cat /../outside.txt")
            .expect("host_root-only escape check");
        assert_ne!(host_esc.exit_code, 0);
        assert!(host_esc.stderr.contains("PERMISSION_DENIED"));

        // 10. Batch N30 (SH1/SH2/SH6):
        //  (a) Confined `zone_jail_root` with neither ext4 nor `zone_host_root` MUST fail closed
        //      with `PERMISSION_DENIED` on every host FS builtin/helper (never falling through to
        //      ambient `std::fs` or `std::env::set_current_dir`).
        let mut unmounted_zone = ShellState::new();
        unmounted_zone.zone_jail_root = Some("/zones/unmounted".to_string());
        unmounted_zone.cwd = "/".to_string();
        let pwd_z = unmounted_zone.eval_script("pwd").expect("pwd in unmounted");
        assert_eq!(pwd_z.exit_code, 0);
        assert_eq!(pwd_z.stdout, "/\n");
        let cond_z = unmounted_zone
            .eval_script(&format!("test -f '{}'", outside_secret.display()))
            .expect("test -f in unmounted");
        assert_ne!(cond_z.exit_code, 0);
        for cmd in [
            format!("cat '{}'", outside_secret.display()),
            format!("echo pwn > '{}'", outside_dir.join("u1.txt").display()),
            format!("echo pwn >> '{}'", outside_dir.join("u2.txt").display()),
            format!("cd '{}'", outside_dir.display()),
            format!("ls '{}'", outside_dir.display()),
            format!("mkdir '{}'", outside_dir.join("udir").display()),
            format!("rm '{}'", outside_secret.display()),
            format!("rm -f '{}'", outside_secret.display()),
            format!("rmdir '{}'", outside_dir.display()),
            format!("touch '{}'", outside_dir.join("utouch").display()),
            format!(
                "cp '{}' '{}'",
                outside_secret.display(),
                outside_dir.join("ucp").display()
            ),
            format!(
                "mv '{}' '{}'",
                outside_secret.display(),
                outside_dir.join("umv").display()
            ),
            format!("stat '{}'", outside_secret.display()),
            format!("find '{}'", outside_dir.display()),
        ] {
            let r = unmounted_zone
                .eval_script(&cmd)
                .expect("eval unmounted cmd");
            assert_ne!(r.exit_code, 0, "cmd `{cmd}` must fail closed");
            assert!(
                r.stderr.contains("PERMISSION_DENIED"),
                "cmd `{cmd}` expected PERMISSION_DENIED, got: {}",
                r.stderr
            );
        }
        assert!(outside_secret.exists());
        assert!(!outside_dir.join("u1.txt").exists());
        assert!(!outside_dir.join("utouch").exists());

        //  (b) `ZoneRegistryState::decode` rejects `/`, non-canonical `host_root`,
        //      traversal zone names, mismatched `root_path`, and invalid `rights`, and
        //      ext4-backed `make_confined_zone_shell` clears `zone_host_root` (no host ELF fallback).
        let bad_root_state =
            "ZSTATE\t10\nZONE\tdev\talpine\t/zones/dev\trw\topen\t1\t1\t0\tnone\t-\t/\n";
        assert!(ZoneRegistryState::decode(bad_root_state).is_err());
        let bad_dotdot_state =
            "ZSTATE\t10\nZONE\tdev\talpine\t/zones/dev\trw\topen\t1\t1\t0\tnone\t-\t/tmp/../etc\n";
        assert!(ZoneRegistryState::decode(bad_dotdot_state).is_err());
        let bad_zone_name = "ZSTATE\t10\nZONE\t../escape\talpine\t/zones/../escape\trw\topen\t1\t1\t0\tnone\t-\t-\n";
        assert!(ZoneRegistryState::decode(bad_zone_name).is_err());
        let bad_root_path = "ZSTATE\t10\nZONE\tdev\talpine\t/\trw\topen\t1\t1\t0\tnone\t-\t-\n";
        assert!(ZoneRegistryState::decode(bad_root_path).is_err());
        let bad_rights =
            "ZSTATE\t10\nZONE\tdev\talpine\t/zones/dev\tadmin\topen\t1\t1\t0\tnone\t-\t-\n";
        assert!(ZoneRegistryState::decode(bad_rights).is_err());

        //  (b2) `rm -f` on a directory MUST NOT silently exit 0 (only NotFound is suppressed).
        let rm_dir_f = sh.eval_script("rm -f /sub").expect("rm -f dir");
        assert_ne!(rm_dir_f.exit_code, 0, "rm -f on directory must fail closed");

        //  (b3) Secret/crash CLI errors never echo unknown option tokens back to stderr.
        let secret_err = host_sh
            .eval_script("fos secret unlock p1 --bogus-secret-canary")
            .expect("secret unlock bad opt");
        assert_eq!(secret_err.exit_code, 2);
        assert!(
            !secret_err.stderr.contains("bogus-secret-canary"),
            "unknown option leaked into stderr: {}",
            secret_err.stderr
        );
        let crash_extra = host_sh
            .eval_script("fos crash unlock-vault k1 extra-token-canary")
            .expect("crash unlock extra arg");
        assert_eq!(crash_extra.exit_code, 2);
        assert!(!crash_extra.stderr.contains("extra-token-canary"));
        let mut ext4_host_sh = ShellState::new();
        ext4_host_sh.ext4_root_path = Some(base.join("dummy.ext4"));
        let rec_with_hr = ZoneRecord {
            name: "dev".into(),
            image: "alpine".into(),
            root_path: "/zones/dev".into(),
            rights: "rw".into(),
            state: "open".into(),
            region_id: 1,
            generation: 1,
            exec_count: 0,
            last_exec_mode: "none".into(),
            active_token: None,
            host_root: Some(zone_dir.display().to_string()),
            image_digest: None,
        };
        let ext4_child = ext4_host_sh.make_confined_zone_shell(&rec_with_hr);
        assert!(
            ext4_child.zone_host_root.is_none(),
            "ext4-backed zone must never carry a fallback zone_host_root"
        );

        //  (c) UTF-8-safe prefix helper never panics on multi-byte inputs.
        assert_eq!(prefix_utf8("éééééééééé", 16), "éééééééé");
        assert_eq!(prefix_utf8("aééééééééé", 16), "aééééééé");

        fs::remove_dir_all(&base).unwrap();
    }
}
