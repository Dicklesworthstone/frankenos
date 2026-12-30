//! POSIX shell evaluator & region-bound pipeline executor (`RUN.01 G3`, `plan §26.4`).
#![forbid(unsafe_code)]

use crate::completion::{
    DryRunSupport, FosLookup, FosOptKind, fos_parent_usage, lookup_fos_command, shell_quote_arg,
};
use crate::ext4_volume::{
    CreateFileError, DEFAULT_VOLUME_BLOCKS, EXT4_FT_BLKDEV, EXT4_FT_CHRDEV, EXT4_FT_FIFO,
    EXT4_FT_SOCK, EXT4_FT_SYMLINK, EntryKind, Ext4ImageSession, Ext4Volume, ext4_error_exit_code,
};
use crate::ffsd_client::{Ext4Backend, FfsdClient, FfsdWatchDelivery};
use crate::job_region::{JobBudget, JobRegion, ReversibilityClass, SIGINT_EXIT_CODE, StageSpec};
use crate::parser::{AndOrOp, Command, CondExpr, RedirectKind, Word, WordPart, parse_script};
use crate::plane_client::{
    JsonVal, MAX_FRAME_BYTES, PlaneClient, PlaneError, PlaneReply, RecoveryContext, RecoveryPlan,
    exit_for_class, fixes_in, how_to_ask, only_reads_call, parse_json, recovery_plan, refusal,
    refusal_with_fixes, session_intro_recovery_fixes, warnings_in,
};
use nervec::plane_session::Deadline;
use nervec::secret_input;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, FileTimes, OpenOptions};
use std::io::{self, BufRead, BufReader, IsTerminal, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt as _;
use std::os::unix::process::CommandExt as _;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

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

/// Moves the cursor, hides a part of a text or changes its order.
fn hides_terminal_char(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{feff}')
        || matches!(
            c,
            '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
        )
        || c >= '\u{e0000}'
}

/// Others wrote some of what a person decides about. Nothing in it moves the cursor,
/// hides a part or changes the order.
pub fn visible(json: &str) -> String {
    let shown = json.chars().map(|c| match hides_terminal_char(c) {
        true => c.escape_unicode().to_string(),
        false => c.to_string(),
    });
    shown.collect()
}

/// Escape any remaining terminal control or invisible/bidi characters inside already-serialized
/// JSON string literals using standard RFC 8259 `\uXXXX` (and UTF-16 surrogate pairs for
/// non-BMP scalars), so `--json` carries zero terminal control characters while decoding back
/// to the exact JSON value (escaped once). Control whitespace outside string literals is
/// normalized to ASCII space so valid JSON stays valid JSON.
fn escape_json_controls(json: &str) -> String {
    let mut out = String::with_capacity(json.len());
    let mut in_str = false;
    let mut escaped = false;
    for c in json.chars() {
        if in_str {
            if escaped {
                escaped = false;
                if hides_terminal_char(c) {
                    let mut buf = [0u16; 2];
                    for unit in c.encode_utf16(&mut buf) {
                        out.push_str(&format!("\\u{unit:04x}"));
                    }
                } else {
                    out.push(c);
                }
            } else if c == '\\' {
                escaped = true;
                out.push(c);
            } else if c == '"' {
                in_str = false;
                out.push(c);
            } else if hides_terminal_char(c) {
                let mut buf = [0u16; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            } else {
                out.push(c);
            }
        } else if c == '"' {
            in_str = true;
            out.push(c);
        } else if hides_terminal_char(c) {
            out.push(' ');
        } else {
            out.push(c);
        }
    }
    out
}

/// Central emitter for every `--json` line written to `stdout`. Escapes terminal control,
/// bidi, and invisible characters inside JSON string values as RFC 8259 `\uXXXX` sequences so
/// every command keeps its exact parsed JSON value while emitting no raw terminal controls.
fn emit_json_line(stdout: &mut String, json: &str) {
    stdout.push_str(&escape_json_controls(json));
    stdout.push('\n');
}

const SITUATION_FOREIGN_MAX_BYTES: usize = 160;
const SITUATION_REASON_MAX_BYTES: usize = 256;
const SITUATION_ERR_MAX_BYTES: usize = 512;
const SITUATION_TRUNCATED_MARK: &str = "...[truncated]";

/// Render text for `fos situation` text output: escape terminal control / bidi characters,
/// optionally escape `\` and `"` for quoted attributes (`reason="..."`, `next="..."`), and cut
/// at `max_bytes` of rendered text with a visible mark without splitting a scalar or escape.
fn situation_render_str(text: &str, max_bytes: usize, quoted: bool) -> String {
    let mut out = String::with_capacity(text.len().min(max_bytes));
    let mut piece = String::new();
    let mut truncated = false;
    for c in text.chars() {
        piece.clear();
        if hides_terminal_char(c) {
            piece.extend(c.escape_unicode());
        } else if quoted && c == '\\' {
            piece.push_str(r"\\");
        } else if quoted && c == '"' {
            piece.push_str(r#"\""#);
        } else {
            piece.push(c);
        }
        if out.len() + piece.len() > max_bytes {
            truncated = true;
            break;
        }
        out.push_str(&piece);
    }
    if truncated {
        out.push_str(SITUATION_TRUNCATED_MARK);
    }
    out
}

/// The same data with each text and each name fit for a terminal.
fn all_visible(data: &JsonVal) -> JsonVal {
    match data {
        JsonVal::Str(text) => JsonVal::s(&visible(text)),
        JsonVal::Arr(items) => JsonVal::Arr(items.iter().map(all_visible).collect()),
        JsonVal::Obj(fields) => {
            let fields = fields.iter();
            JsonVal::Obj(fields.map(|(k, v)| (visible(k), all_visible(v))).collect())
        }
        other => other.clone(),
    }
}

fn append_fixes(line: &mut String, fixes: &[(String, String)]) {
    for (command, rationale) in fixes {
        let command = visible(command);
        let rationale = visible(rationale);
        line.push_str(&format!("\ntry: {command}"));
        if !rationale.is_empty() {
            line.push_str(&format!("\n  {rationale}"));
        }
    }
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

/// Whether a volume says that a path names nothing. `ffsd` has a code for it, so its texts are never
/// read. The shell's own image volume has only the texts below.
fn is_ext4_not_found(err: &str) -> bool {
    err.starts_with("NOT_FOUND: ")
        || err.starts_with("no such file: ")
        || err.starts_with("no such directory: ")
        || err.starts_with("path not found: ")
        || err.starts_with("source not found: ")
        || (err.starts_with("entry `") && err.ends_with("` not found"))
}

#[derive(Clone, PartialEq, Eq)]
enum RedirFileTarget {
    Ext4(String),
    HostZone(String),
    Host(PathBuf),
}

#[cfg(unix)]
fn open_no_follow_nonblock_flags() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0004 | 0x0100 // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        0x0800 | 0x20000 // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0x0800 | 0x8000 // O_NONBLOCK | O_NOFOLLOW
    }
    #[cfg(not(any(
        target_os = "macos",
        all(target_os = "linux", target_arch = "x86_64"),
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    {
        0
    }
}

#[cfg(target_os = "macos")]
const ERRNO_ELOOP: Option<i32> = Some(62);
#[cfg(target_os = "linux")]
const ERRNO_ELOOP: Option<i32> = Some(40);
#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
const ERRNO_ELOOP: Option<i32> = None;

fn write_host_zone_file(path: &Path, append: bool, data: &[u8]) -> Result<(), String> {
    let mut opts = OpenOptions::new();
    opts.write(true).create(true);
    if append {
        opts.append(true);
    }
    #[cfg(unix)]
    opts.custom_flags(open_no_follow_nonblock_flags());
    let mut file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if let Some(eloop) = ERRNO_ELOOP
            && e.raw_os_error() == Some(eloop)
        {
            return format!(
                "PERMISSION_DENIED: refusing to follow symlink at `{}`",
                path.display()
            );
        }
        e.to_string()
    })?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "PERMISSION_DENIED: refusing to write non-regular file `{}`",
            path.display()
        ));
    }
    if !append {
        file.set_len(0).map_err(|e| e.to_string())?;
    }
    file.write_all(data).map_err(|e| e.to_string())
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
    pub exec_count: u32,
    pub last_exec_mode: String,
    pub host_root: Option<String>,
    /// What the hosted plane made the files from. The fixture has none.
    pub image_digest: Option<String>,
    /// Incremented each time a closed zone name is recreated so its `ffsd` scoped activation
    /// never collides with a previously cancelled activation on the same mount generation.
    pub incarnation: u64,
}

fn zone_ffsd_scope(name: &str, incarnation: u64) -> String {
    if incarnation == 0 {
        format!("zone:{name}")
    } else {
        format!("zone:{name}:g{incarnation}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneRegistryState {
    pub zones: BTreeMap<String, ZoneRecord>,
}

impl ZoneRegistryState {
    pub fn empty() -> Self {
        Self {
            zones: BTreeMap::new(),
        }
    }

    fn encode(&self) -> Result<String, String> {
        let mut out = String::new();
        for rec in self.zones.values() {
            let hr = rec.host_root.as_deref().unwrap_or("-");
            let digest = rec.image_digest.as_deref().unwrap_or("-");
            for (field, val) in [
                ("name", rec.name.as_str()),
                ("image", rec.image.as_str()),
                ("root_path", rec.root_path.as_str()),
                ("rights", rec.rights.as_str()),
                ("state", rec.state.as_str()),
                ("last_exec_mode", rec.last_exec_mode.as_str()),
                ("host_root", hr),
                ("image_digest", digest),
            ] {
                if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
                    return Err(format!("zones.state `{field}` contains control character"));
                }
            }
            if rec.incarnation == 0 {
                out.push_str(&format!(
                    "ZONE2\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{hr}\t{digest}\n",
                    rec.name,
                    rec.image,
                    rec.root_path,
                    rec.rights,
                    rec.state,
                    rec.exec_count,
                    rec.last_exec_mode,
                ));
            } else {
                out.push_str(&format!(
                    "ZONE2\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{hr}\t{digest}\t{}\n",
                    rec.name,
                    rec.image,
                    rec.root_path,
                    rec.rights,
                    rec.state,
                    rec.exec_count,
                    rec.last_exec_mode,
                    rec.incarnation,
                ));
            }
        }
        Ok(out)
    }

    fn decode(text: &str) -> Result<Self, String> {
        let mut zones = BTreeMap::new();
        for line in text.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            match parts.first().copied() {
                // Legacy header / revoked-token rows from pre-v2 images: validate syntax,
                // ignore on read, and omit on the next write.
                Some("ZSTATE") if parts.len() == 2 => {
                    let _ = parts[1]
                        .parse::<u64>()
                        .map_err(|_| "bad ZSTATE next_region_id".to_string())?;
                }
                Some("ZREVOKED") if parts.len() == 2 => {
                    if parts[1].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZREVOKED token".into());
                    }
                }
                Some("ZONE2") if (9..=11).contains(&parts.len()) => {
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
                    let exec_count = parts[6]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE exec_count".to_string())?;
                    if parts[7].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZONE last_exec_mode".into());
                    }
                    let host_root = parts
                        .get(8)
                        .copied()
                        .filter(|s| *s != "-" && !s.is_empty())
                        .map(str::to_string);
                    if let Some(ref hr) = host_root {
                        validate_zone_host_root(hr)?;
                    }
                    let image_digest = parts.get(9).copied().filter(|s| *s != "-");
                    if let Some(digest) = image_digest.filter(|digest| !is_digest(digest)) {
                        return Err(format!("invalid ZONE image_digest `{digest}`"));
                    }
                    let incarnation = match parts.get(10).copied() {
                        None => 0,
                        Some(raw) => raw
                            .parse::<u64>()
                            .map_err(|_| format!("bad ZONE incarnation `{raw}`"))?,
                    };
                    zones.insert(
                        name.to_string(),
                        ZoneRecord {
                            name: name.to_string(),
                            image: image.to_string(),
                            root_path: expected_root,
                            rights: parts[4].to_string(),
                            state: parts[5].to_string(),
                            exec_count,
                            last_exec_mode: parts[7].to_string(),
                            host_root,
                            image_digest: image_digest.map(str::to_string),
                            incarnation,
                        },
                    );
                }
                // Legacy v1 ZONE rows carry removed region_id, generation, and active_token
                // columns. Keep opening existing images while dropping those columns on rewrite.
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
                    let _ = parts[6]
                        .parse::<u64>()
                        .map_err(|_| "bad ZONE region_id".to_string())?;
                    let _ = parts[7]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE generation".to_string())?;
                    let exec_count = parts[8]
                        .parse::<u32>()
                        .map_err(|_| "bad ZONE exec_count".to_string())?;
                    if parts[9].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZONE last_exec_mode".into());
                    }
                    if parts[10] != "-" && parts[10].bytes().any(|b| b < 0x20 || b == 0x7f) {
                        return Err("invalid ZONE active_token".into());
                    }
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
                            exec_count,
                            last_exec_mode: parts[9].to_string(),
                            host_root,
                            image_digest: image_digest.map(str::to_string),
                            incarnation: 0,
                        },
                    );
                }
                Some("") | None => {}
                _ => return Err(format!("corrupt zones.state line `{line}`")),
            }
        }
        Ok(Self { zones })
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
    pub nounset: bool,
    pub exit_requested: Option<i32>,
    pub return_requested: Option<i32>,
    call_depth: usize,
    next_region_id: u64,
    pub job_regions_closed: usize,
    pub last_region_quiescent: bool,
    ext4_root_path: Option<PathBuf>,
    ext4_root_session: Option<Arc<Ext4ImageSession>>,
    ffsd_client: Option<FfsdClient>,
    cwd: String,
    zone_jail_root: Option<String>,
    zone_host_root: Option<PathBuf>,
    zone_read_only: bool,
    host_zones_dir: Option<PathBuf>,
    zones: ZoneRegistryState,
    plane_client: Option<PlaneClient>,
    /// The approval that the running `fos` command names.
    approval: Option<String>,
    /// Dry-run preview mode for the running `fos` command, validated from `FOS_COMMANDS`.
    dry_run: Option<DryRunSupport>,
    /// Exact retry command (with `--idem <key>`) for a keyed `fos mail` write if its reply is lost.
    mail_retry_cmd: Option<String>,
    /// Whether a pipe or `<` gives the running command its input.
    piped: bool,
    /// What it gave to the running `fos` command.
    given: Option<String>,
    /// Optional override for `io::stdin().is_terminal()` (used in deterministic tests).
    stdin_is_terminal: Option<bool>,
    /// Whether a pipe, output redirection, or `$(...)` captures the running command's stdout.
    stdout_captured: bool,
    /// Optional override for `io::stdout().is_terminal()` (used in deterministic tests).
    stdout_is_terminal: Option<bool>,
    commands_on_stdin: bool,
    /// The removal of a leftover `.old.NAME` fails before the zones are swapped, or after it.
    #[cfg(test)]
    host_zone_preclean_fail: bool,
    #[cfg(test)]
    host_zone_cleanup_fail: bool,
}

impl Default for ShellState {
    fn default() -> Self {
        Self::new()
    }
}

fn ext4_entry_kind_char(kind: EntryKind) -> char {
    match kind {
        EntryKind::Directory => 'd',
        EntryKind::File => '-',
        EntryKind::Special(EXT4_FT_CHRDEV) => 'c',
        EntryKind::Special(EXT4_FT_BLKDEV) => 'b',
        EntryKind::Special(EXT4_FT_FIFO) => 'p',
        EntryKind::Special(EXT4_FT_SOCK) => 's',
        EntryKind::Special(EXT4_FT_SYMLINK) => 'l',
        EntryKind::Special(_) => '?',
    }
}

fn ext4_special_kind_label(ft: u8) -> &'static str {
    match ft {
        EXT4_FT_CHRDEV => "chr",
        EXT4_FT_BLKDEV => "blk",
        EXT4_FT_FIFO => "fifo",
        EXT4_FT_SOCK => "sock",
        EXT4_FT_SYMLINK => "symlink",
        _ => "unknown",
    }
}

/// What a test does at a bootstrap step (`0` after `create_new`, `1` after `/etc`, `2` after
/// `/home/agent`, `3` after `/var/lib/fos`, `4` after `/etc/os-release`).
#[cfg(test)]
type BootstrapStepHook<'a> =
    &'a mut dyn FnMut(usize, &Arc<Ext4ImageSession>, &mut Ext4Volume) -> Result<(), String>;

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
            nounset: false,
            exit_requested: None,
            return_requested: None,
            call_depth: 0,
            next_region_id: 1,
            job_regions_closed: 0,
            last_region_quiescent: true,
            ext4_root_path: None,
            ext4_root_session: None,
            ffsd_client: None,
            cwd: "/".to_string(),
            zone_jail_root: None,
            zone_host_root: None,
            zone_read_only: false,
            host_zones_dir: None,
            zones: ZoneRegistryState::empty(),
            plane_client: None,
            approval: None,
            dry_run: None,
            mail_retry_cmd: None,
            piped: false,
            given: None,
            stdin_is_terminal: None,
            stdout_captured: false,
            stdout_is_terminal: None,
            commands_on_stdin: false,
            #[cfg(test)]
            host_zone_preclean_fail: false,
            #[cfg(test)]
            host_zone_cleanup_fail: false,
        }
    }

    /// Connect this shell session to a live hosted service plane Unix socket (`nerve.sock`).
    pub fn set_nerve_socket(&mut self, sock_path: PathBuf) {
        self.plane_client = Some(PlaneClient::new(sock_path));
    }

    /// Override terminal detection for standard input (used by tests to exercise terminal refusals).
    pub fn set_stdin_is_terminal(&mut self, tty: bool) {
        self.stdin_is_terminal = Some(tty);
    }

    /// Override terminal detection for standard output (used by tests to exercise `ls` escaping).
    pub fn set_stdout_is_terminal(&mut self, tty: bool) {
        self.stdout_is_terminal = Some(tty);
    }

    /// True only when standard output of the running command goes directly to a terminal
    /// (not a pipeline stage, file redirection, or `$(...)` command substitution).
    fn stdout_goes_to_terminal(&self) -> bool {
        !self.stdout_captured
            && self
                .stdout_is_terminal
                .unwrap_or_else(|| io::stdout().is_terminal())
    }

    /// The standard input of this process has the commands, so no command can read it.
    pub fn commands_come_on_stdin(&mut self) {
        self.commands_on_stdin = true;
    }

    /// The secret that a `fos` command needs: from its pipe or `<`, or else from whoever
    /// runs this shell.
    fn secret(
        &mut self,
        command: &str,
        name: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<String, i32> {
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
            let msg = format!("{command}: no {name}: {why}");
            let exit = match why.kind() {
                io::ErrorKind::Interrupted => SIGINT_EXIT_CODE,
                _ => 2,
            };
            if want_json {
                let code = if exit == SIGINT_EXIT_CODE {
                    "INTERRUPTED"
                } else {
                    "MISSING_SECRET"
                };
                emit_json_line(stdout, &refusal(code, "usage", &msg, "none", false, None));
            } else {
                stderr.push_str(&format!("{}\n", visible(&msg)));
            }
            exit
        })
    }

    /// Mount an existing standard `ffsd` ext4 root disk image onto this shell session.
    pub fn with_ext4_root(path: PathBuf) -> Result<Self, String> {
        let mut sh = Self::new();
        sh.mount_ext4_root(path)?;
        Ok(sh)
    }

    /// Open an existing standard ext4 root image or format & bootstrap a fresh FrankenOS root
    /// (`/etc/os-release`, `/home/agent`, `/var/lib/fos`) if the file does not exist.
    pub fn init_or_open_ext4_root(path: PathBuf) -> Result<Self, String> {
        Self::init_or_open_ext4_root_impl(
            path,
            #[cfg(test)]
            None,
        )
    }

    fn bootstrap_ext4_root(
        vol: &mut Ext4Volume,
        #[cfg(test)] session: &Arc<Ext4ImageSession>,
        #[cfg(test)] mut step_hook: Option<BootstrapStepHook<'_>>,
    ) -> Result<(), String> {
        #[cfg(test)]
        if let Some(hook) = step_hook.as_mut() {
            (*hook)(0, session, vol)?;
        }
        vol.mkdir_p("/etc")
            .map_err(|e| format!("{e} (mkdir /etc)"))?;
        #[cfg(test)]
        if let Some(hook) = step_hook.as_mut() {
            (*hook)(1, session, vol)?;
        }
        vol.mkdir_p("/home/agent")
            .map_err(|e| format!("{e} (mkdir /home/agent)"))?;
        #[cfg(test)]
        if let Some(hook) = step_hook.as_mut() {
            (*hook)(2, session, vol)?;
        }
        vol.mkdir_p("/var/lib/fos")
            .map_err(|e| format!("{e} (mkdir /var/lib/fos)"))?;
        #[cfg(test)]
        if let Some(hook) = step_hook.as_mut() {
            (*hook)(3, session, vol)?;
        }
        match vol.stat("/etc/os-release") {
            Ok(_) => {}
            Err(e) if is_ext4_not_found(&e) => {
                vol.write_file(
                    "/etc/os-release",
                    b"NAME=\"FrankenOS\"\nVERSION=\"0.1-g1\"\nID=frankenos\n",
                )
                .map_err(|e| format!("{e} (write /etc/os-release)"))?;
            }
            Err(e) => return Err(format!("{e} (stat /etc/os-release)")),
        }
        #[cfg(test)]
        if let Some(hook) = step_hook.as_mut() {
            (*hook)(4, session, vol)?;
        }
        Ok(())
    }

    fn init_or_open_ext4_root_impl(
        path: PathBuf,
        #[cfg(test)] step_hook: Option<BootstrapStepHook<'_>>,
    ) -> Result<Self, String> {
        match Ext4ImageSession::create_new(&path, DEFAULT_VOLUME_BLOCKS, "FrankenOS") {
            Ok((session, mut vol)) => {
                let setup = (|| -> Result<Self, String> {
                    Self::bootstrap_ext4_root(
                        &mut vol,
                        #[cfg(test)]
                        &session,
                        #[cfg(test)]
                        step_hook,
                    )?;
                    let mut sh = Self::new();
                    sh.finish_mount_ext4(path, Arc::clone(&session), vol)?;
                    Ok(sh)
                })();
                match setup {
                    Ok(sh) => Ok(sh),
                    Err(e) => {
                        session.mark_failed();
                        Err(e)
                    }
                }
            }
            Err(CreateFileError::AlreadyExists(_)) => {
                let (session, mut vol) = Ext4ImageSession::open(&path).map_err(|e| {
                    if ext4_error_exit_code(&e).is_some() {
                        e
                    } else {
                        format!("mount ext4 root {}: {e}", path.display())
                    }
                })?;
                if vol.is_marked_clean() {
                    let mut sh = Self::new();
                    sh.finish_mount_ext4(path, session, vol)?;
                    Ok(sh)
                } else {
                    let setup = (|| -> Result<Self, String> {
                        Self::bootstrap_ext4_root(
                            &mut vol,
                            #[cfg(test)]
                            &session,
                            #[cfg(test)]
                            step_hook,
                        )?;
                        let mut sh = Self::new();
                        sh.finish_mount_ext4(path, Arc::clone(&session), vol)?;
                        // Even if all bootstrap entries already existed (zero writes), clean close
                        // must restore `EXT4_VALID_FS` after verified recovery.
                        session.mark_needs_clean_close();
                        Ok(sh)
                    })();
                    match setup {
                        Ok(sh) => Ok(sh),
                        Err(e) => {
                            session.mark_failed();
                            Err(e)
                        }
                    }
                }
            }
            Err(CreateFileError::Other(e)) => {
                if ext4_error_exit_code(&e).is_some() {
                    Err(e)
                } else {
                    Err(format!("format ext4 root {}: {e}", path.display()))
                }
            }
        }
    }

    fn finish_mount_ext4(
        &mut self,
        path: PathBuf,
        session: Arc<Ext4ImageSession>,
        vol: Ext4Volume,
    ) -> Result<(), String> {
        match vol.read_file(ZONES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
                self.zones = ZoneRegistryState::decode(text)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {
                self.zones = ZoneRegistryState::empty();
            }
            Err(e) => return Err(format!("read {ZONES_STATE_PATH}: {e}")),
        }
        drop(vol);
        session.set_path(path.clone());
        self.ext4_root_session = Some(session);
        self.ext4_root_path = Some(path);
        self.ffsd_client = None;
        self.cwd = "/".to_string();
        self.set_var("PWD", "/".to_string());
        Ok(())
    }

    pub fn mount_ext4_root(&mut self, path: PathBuf) -> Result<(), String> {
        if let Some(existing) = self.ext4_root_session.clone() {
            let reopened = existing.reopen_if_same_file(&path).map_err(|e| {
                if ext4_error_exit_code(&e).is_some() {
                    e
                } else {
                    format!("mount ext4 root {}: {e}", path.display())
                }
            })?;
            if let Some(vol) = reopened {
                return self.finish_mount_ext4(path, existing, vol);
            }
        }
        let (session, vol) = Ext4ImageSession::open(&path).map_err(|e| {
            if ext4_error_exit_code(&e).is_some() {
                e
            } else {
                format!("mount ext4 root {}: {e}", path.display())
            }
        })?;
        self.finish_mount_ext4(path, session, vol)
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
        match client.read_file(ZONES_STATE_PATH) {
            Ok(raw) => {
                let text = std::str::from_utf8(&raw)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
                self.zones = ZoneRegistryState::decode(text)
                    .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))?;
            }
            Err(e) if is_ext4_not_found(&e) => {
                self.zones = ZoneRegistryState::empty();
            }
            Err(e) => return Err(format!("read {ZONES_STATE_PATH}: {e}")),
        }
        self.ffsd_client = Some(client);
        self.ext4_root_session = None;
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

    fn open_ext4_image(&self) -> Result<Ext4Volume, String> {
        if let Some(session) = &self.ext4_root_session {
            return Ext4Volume::open_with_session(Arc::clone(session));
        }
        let path = self
            .ext4_root_path
            .as_deref()
            .ok_or_else(|| "no ext4 root mounted".to_string())?;
        Ext4Volume::open_file(path)
    }

    fn open_ext4(&self) -> Result<Ext4Backend, String> {
        if let Some(client) = &self.ffsd_client {
            return Ok(Ext4Backend::FfsdSocket(client.clone()));
        }
        self.open_ext4_image().map(Ext4Backend::ImageFile)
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
            write_host_zone_file(&p, false, data)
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
            let (logical, _) = self.resolve_logical_and_physical(raw)?;
            let p = self.resolve_host_zone_path(&logical)?;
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
                target: RedirFileTarget::HostZone(logical),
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
            RedirFileTarget::HostZone(logical) => {
                let p = self.resolve_host_zone_path(logical)?;
                if p.is_dir() {
                    return Err(format!("`{logical}` is a directory"));
                }
                write_host_zone_file(&p, append, data)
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

    fn reload_zones_if_mounted(&mut self) -> Result<(), String> {
        if self.has_ext4_root() {
            let vol = self.open_ext4()?;
            self.zones = read_zones_state_from_vol(&vol)?;
        }
        Ok(())
    }

    fn acquire_zones_state_lease_if_ffsd(&self) -> Result<Option<FfsdZonesLeaseGuard>, String> {
        let Some(client) = self.ffsd_client.as_ref() else {
            return Ok(None);
        };
        for attempt in 0..25 {
            match client.lease_acquire(ZONES_STATE_PATH, Some("fos-zone-table")) {
                Ok(lease) => {
                    return Ok(Some(FfsdZonesLeaseGuard {
                        client: client.clone(),
                        lease_id: lease.lease_id,
                    }));
                }
                Err(e) if e.starts_with("LEASE_CONFLICT:") && attempt < 24 => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                Err(e) => return Err(e),
            }
        }
        Err("LEASE_CONFLICT: timed out waiting for zones.state lease".into())
    }

    fn ext4_zone_err_exit(&self, err: &str) -> i32 {
        if let Some(code) = ext4_error_exit_code(err) {
            return code;
        }
        if self.ffsd_client.is_some()
            && matches!(
                err.split(':').next().unwrap_or_default().trim(),
                "OUTCOME_UNKNOWN"
                    | "BAD_REQUEST"
                    | "FRAME_TOO_LARGE"
                    | "SOCKET_PATH_TOO_LONG"
                    | "NOT_FOUND"
                    | "LEASE_NOT_FOUND"
                    | "WATCH_NOT_FOUND"
                    | "IDEMPOTENCY_CONFLICT"
                    | "IMAGE_BUSY"
                    | "LEASE_CONFLICT"
                    | "STALE_MOUNT_GEN"
                    | "EACCES"
                    | "PERMISSION_DENIED"
                    | "LEASE_LIMIT_EXCEEDED"
                    | "WATCH_LIMIT_EXCEEDED"
                    | "IO_TIMEOUT"
                    | "FS_ERROR"
                    | "IO_ERROR"
                    | "IMAGE_UNCLEAN"
                    | "PROTOCOL_ERROR"
                    | "PROTOCOL_MISMATCH"
                    | "TRACE_UNAVAILABLE"
                    | "UNKNOWN_OP"
                    | "ACTIVATION_CANCELLED"
            )
        {
            return ffsd_exit(err);
        }
        INTERNAL
    }

    /// The exit code of a read that failed, for a command that has written nothing yet. Even an
    /// `OUTCOME_UNKNOWN` of a stopped `ffsd` is no unknown change then.
    fn ext4_read_err_exit(&self, err: &str) -> i32 {
        match self.ext4_zone_err_exit(err) {
            UNKNOWN_OUTCOME => INTERNAL,
            code => code,
        }
    }

    /// The exit code of a `fos zone create` that broke off. If one of its steps or the step back
    /// has an unknown outcome, so has the command.
    fn ext4_zone_fill_exit(&self, err: &Ext4ZoneFillError) -> i32 {
        let (why, step_back) = match err {
            Ext4ZoneFillError::BeforeWrite(why) => return self.ext4_read_err_exit(why),
            Ext4ZoneFillError::RemovingEmptyUncertain { why, .. }
            | Ext4ZoneFillError::MovingOldUncertain { why, .. } => (why, None),
            Ext4ZoneFillError::PlacingNewFailed {
                why,
                disk_unknown: true,
                stranded,
                ..
            } => (why, stranded.as_ref().map(|zone| &zone.restore_err)),
            Ext4ZoneFillError::PersistFailed {
                why, rollback_err, ..
            } => (why, Some(rollback_err)),
            _ => return INTERNAL,
        };
        match step_back.map(|e| self.ext4_zone_err_exit(e)) {
            Some(UNKNOWN_OUTCOME) => UNKNOWN_OUTCOME,
            _ => self.ext4_zone_err_exit(why),
        }
    }

    fn update_zones_on_ext4(
        &mut self,
        mutate: impl FnOnce(&mut ZoneRegistryState) -> Result<(), (i32, String)>,
    ) -> Result<(), (i32, String)> {
        let _lease = self
            .acquire_zones_state_lease_if_ffsd()
            .map_err(|e| (self.ext4_read_err_exit(&e), format!("persist failed: {e}")))?;
        let mut vol = self
            .open_ext4()
            .map_err(|e| (self.ext4_read_err_exit(&e), format!("persist failed: {e}")))?;
        let mut fresh = read_zones_state_from_vol(&vol)
            .map_err(|e| (self.ext4_read_err_exit(&e), format!("persist failed: {e}")))?;
        mutate(&mut fresh)?;
        let encoded = fresh
            .encode()
            .map_err(|e| (INTERNAL, format!("persist failed: {e}")))?;
        vol.mkdir_p("/var/lib/fos")
            .and_then(|_| vol.write_file(ZONES_STATE_PATH, encoded.as_bytes()))
            .map_err(|e| (self.ext4_zone_err_exit(&e), format!("persist failed: {e}")))?;
        self.zones = fresh;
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
        if command_has_background(&ast) {
            stderr.push_str("fos-sh: background execution ('&') is not supported\n");
            self.return_requested = None;
            self.last_status = 2;
            return Ok(ExecResult {
                exit_code: 2,
                stdout,
                stderr,
                job_regions_closed: self.job_regions_closed,
                last_region_quiescent: self.last_region_quiescent,
            });
        }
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
                    if item.background {
                        stderr.push_str("fos-sh: background execution ('&') is not supported\n");
                        self.last_status = 2;
                        return 2;
                    }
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
                    let prev_stdout_captured = self.stdout_captured;
                    self.piped |= idx > 0;
                    self.stdout_captured |= !is_last;
                    let code = if is_last {
                        self.eval_command(stage, &cur_in, stdout, stderr)
                    } else {
                        self.eval_command(stage, &cur_in, &mut stage_out, stderr)
                    };
                    self.piped = piped;
                    self.stdout_captured = prev_stdout_captured;
                    if code == SIGINT_EXIT_CODE {
                        interrupted = true;
                    }
                    codes.push(code);
                    cur_in = stage_out;
                    if self.exit_requested.is_some() {
                        break;
                    }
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
                    if let Some(code) = self.exit_requested {
                        self.last_status = code;
                        return code;
                    }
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
                const MAX_WHILE_ITERATIONS: usize = 10_000;
                let mut status = 0;
                let mut iterations = 0usize;
                let prev_errexit = self.errexit;
                loop {
                    self.errexit = false;
                    let c = self.eval_command(cond, stdin, stdout, stderr);
                    self.errexit = prev_errexit;
                    if let Some(code) = self.exit_requested.or(self.return_requested) {
                        return code;
                    }
                    if c != 0 {
                        break;
                    }
                    if iterations >= MAX_WHILE_ITERATIONS {
                        stderr.push_str("fos-sh: while: loop iteration limit (10000) exceeded\n");
                        self.last_status = 1;
                        return 1;
                    }
                    iterations += 1;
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
                let matched = self.eval_cond_ast(expr, stderr);
                if let Some(code) = self.exit_requested {
                    self.last_status = code;
                    return code;
                }
                let status = if matched { 0 } else { 1 };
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
                    if let Some(code) = self.exit_requested {
                        self.last_status = code;
                        return code;
                    }
                }
                if expanded_argv.is_empty() {
                    self.last_status = 0;
                    for asgn in assignments {
                        let val = self.expand_word_single(&asgn.value, stderr);
                        if let Some(code) = self.exit_requested {
                            self.last_status = code;
                            return code;
                        }
                        self.set_var(&asgn.name, val);
                    }
                    for r in redirects {
                        let target = self.expand_word_single(&r.target, stderr);
                        if let Some(code) = self.exit_requested {
                            self.last_status = code;
                            return code;
                        }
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
                            stderr.push_str(&format!("fos-sh: {target}: {}\n", visible(&e)));
                            let code = file_error_exit(&e);
                            self.last_status = code;
                            return code;
                        }
                    }
                    return self.last_status;
                }

                // Scoped temp env assignments for this command
                let mut saved_vars = Vec::new();
                for asgn in assignments {
                    let val = self.expand_word_single(&asgn.value, stderr);
                    if let Some(code) = self.exit_requested {
                        restore_vars(&mut self.vars, saved_vars);
                        self.last_status = code;
                        return code;
                    }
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
                    if let Some(code) = self.exit_requested {
                        restore_vars(&mut self.vars, saved_vars);
                        self.last_status = code;
                        return code;
                    }
                    match r.kind {
                        RedirectKind::StdinRead => match self.fs_read_string(&target) {
                            Ok(s) => local_in = s,
                            Err(e) => {
                                stderr.push_str(&format!("fos-sh: {target}: {}\n", visible(&e)));
                                restore_vars(&mut self.vars, saved_vars);
                                let code = file_error_exit(&e);
                                self.last_status = code;
                                return code;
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
                                    stderr
                                        .push_str(&format!("fos-sh: {target}: {}\n", visible(&e)));
                                    restore_vars(&mut self.vars, saved_vars);
                                    let code = file_error_exit(&e);
                                    self.last_status = code;
                                    return code;
                                }
                            }
                        }
                        RedirectKind::StderrToStdout => {
                            if let Err(e) = self.flush_superseded_redir(&fd2, &fd1) {
                                stderr.push_str(&format!(
                                    "fos-sh: redirect failed: {}\n",
                                    visible(&e)
                                ));
                                restore_vars(&mut self.vars, saved_vars);
                                let code = file_error_exit(&e);
                                self.last_status = code;
                                return code;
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
                                    stderr
                                        .push_str(&format!("fos-sh: {target}: {}\n", visible(&e)));
                                    restore_vars(&mut self.vars, saved_vars);
                                    let code = file_error_exit(&e);
                                    self.last_status = code;
                                    return code;
                                }
                            }
                        }
                    }
                }

                let cmd_name = expanded_argv[0].as_str();
                let args = &expanded_argv[1..];
                let piped = self.piped;
                let prev_stdout_captured = self.stdout_captured;
                let mut kinds = redirects.iter().map(|r| &r.kind);
                self.piped |= kinds.any(|kind| matches!(kind, RedirectKind::StdinRead));
                self.stdout_captured |= !matches!(fd1, RedirDest::ParentOut);
                let mut status = self.dispatch_command(
                    cmd_name,
                    args,
                    &local_in,
                    &mut local_out,
                    &mut local_err,
                );
                self.piped = piped;
                self.stdout_captured = prev_stdout_captured;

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
                        stderr.push_str(&local_err);
                        stderr
                            .push_str(&format!("fos-sh: redirect write failed: {}\n", visible(&e)));
                        status = lost_output_exit(status, &e);
                    }
                } else {
                    if let Err(e) = self.write_redir_dest(&fd1, &local_out, stdout, stderr) {
                        stderr
                            .push_str(&format!("fos-sh: redirect write failed: {}\n", visible(&e)));
                        status = lost_output_exit(status, &e);
                    }
                    if let Err(e) = self.write_redir_dest(&fd2, &local_err, stdout, stderr) {
                        stderr.push_str(&local_err);
                        stderr
                            .push_str(&format!("fos-sh: redirect write failed: {}\n", visible(&e)));
                        status = lost_output_exit(status, &e);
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
                let mut new_errexit = self.errexit;
                let mut new_pipefail = self.pipefail;
                let mut new_nounset = self.nounset;
                let mut i = 0;
                while i < args.len() {
                    let arg = args[i].as_str();
                    let Some((enable, prefix, rest)) = arg
                        .strip_prefix('-')
                        .map(|r| (true, '-', r))
                        .or_else(|| arg.strip_prefix('+').map(|r| (false, '+', r)))
                    else {
                        stderr.push_str(&format!("fos-sh: set: unknown option `{arg}`\n"));
                        return 2;
                    };
                    if rest.is_empty() {
                        stderr.push_str(&format!("fos-sh: set: unknown option `{arg}`\n"));
                        return 2;
                    }
                    for (idx, ch) in rest.char_indices() {
                        match ch {
                            'e' => new_errexit = enable,
                            'u' => new_nounset = enable,
                            'o' => {
                                let after = &rest[idx + ch.len_utf8()..];
                                let opt = if !after.is_empty() {
                                    after
                                } else {
                                    i += 1;
                                    match args.get(i).map(String::as_str) {
                                        Some(v) => v,
                                        None => {
                                            stderr.push_str(&format!(
                                                "fos-sh: set: {prefix}o requires an option name\n"
                                            ));
                                            return 2;
                                        }
                                    }
                                };
                                match opt {
                                    "pipefail" => new_pipefail = enable,
                                    "errexit" => new_errexit = enable,
                                    "nounset" => new_nounset = enable,
                                    other => {
                                        stderr.push_str(&format!(
                                            "fos-sh: set: unknown {prefix}o option `{other}`\n"
                                        ));
                                        return 2;
                                    }
                                }
                                break;
                            }
                            other => {
                                stderr.push_str(&format!(
                                    "fos-sh: set: unknown option `{prefix}{other}`\n"
                                ));
                                return 2;
                            }
                        }
                    }
                    i += 1;
                }
                self.errexit = new_errexit;
                self.pipefail = new_pipefail;
                self.nounset = new_nounset;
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
                            stderr.push_str(&format!("pwd: {}\n", visible(&e.to_string())));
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
                                stderr.push_str(&format!("cat: {}: {}\n", visible(p), visible(&e)));
                                return file_error_exit(&e);
                            }
                        }
                    }
                    0
                }
            }
            "wc" => self.builtin_wc(args, stdin, stdout, stderr),
            "tr" => builtin_tr(args, stdin, stdout, stderr),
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
            if self.exit_requested.is_some() {
                break;
            }
            match part {
                WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
                WordPart::DoubleQuoted(inner) => {
                    for ip in inner {
                        self.expand_part_into(ip, &mut out, stderr);
                        if self.exit_requested.is_some() {
                            break;
                        }
                    }
                }
                other => self.expand_part_into(other, &mut out, stderr),
            }
        }
        out
    }

    /// Expand a shell word into 0, 1, or N fields preserving exact POSIX quote & IFS rules:
    /// - Quoted parts (`'...'`, `"..."`) NEVER split on IFS and keep empty words (`""`).
    /// - Unquoted `$VAR`, `$(...)`, and unquoted parts of `${var:-default}` split on IFS
    ///   whitespace characters while quoted parts inside `${var:-default}` stay intact.
    pub fn expand_word_to_fields(&mut self, word: &Word, stderr: &mut String) -> Vec<String> {
        struct SplitState<'a> {
            ifs_chars: &'a [char],
            fields: Vec<String>,
            current: String,
            has_token: bool,
        }

        impl SplitState<'_> {
            fn push_split(&mut self, val: &str) {
                if self.ifs_chars.is_empty() {
                    if !val.is_empty() {
                        self.current.push_str(val);
                        self.has_token = true;
                    }
                    return;
                }
                for ch in val.chars() {
                    if self.ifs_chars.contains(&ch) {
                        if self.has_token {
                            self.fields.push(std::mem::take(&mut self.current));
                            self.has_token = false;
                        }
                    } else {
                        self.current.push(ch);
                        self.has_token = true;
                    }
                }
            }

            fn expand_parts(
                &mut self,
                sh: &mut ShellState,
                parts: &[WordPart],
                split_literals: bool,
                stderr: &mut String,
            ) {
                for part in parts {
                    if sh.exit_requested.is_some() {
                        break;
                    }
                    match part {
                        WordPart::Literal(s) => {
                            if split_literals {
                                self.push_split(s);
                            } else {
                                self.current.push_str(s);
                                self.has_token = true;
                            }
                        }
                        WordPart::SingleQuoted(s) => {
                            self.current.push_str(s);
                            self.has_token = true;
                        }
                        WordPart::DoubleQuoted(inner) => {
                            self.has_token = true;
                            for ip in inner {
                                sh.expand_part_into(ip, &mut self.current, stderr);
                                if sh.exit_requested.is_some() {
                                    break;
                                }
                            }
                        }
                        WordPart::ParamDefault {
                            name,
                            colon,
                            default,
                        } => {
                            let existing = sh.lookup_param(name);
                            let use_existing = match &existing {
                                Some(v) if *colon => !v.is_empty(),
                                Some(_) => true,
                                None => false,
                            };
                            if use_existing {
                                if let Some(v) = existing {
                                    self.push_split(&v);
                                }
                            } else {
                                self.expand_parts(sh, default, true, stderr);
                            }
                        }
                        WordPart::Var(_) | WordPart::SpecialVar(_) | WordPart::CmdSubst(_) => {
                            let mut val = String::new();
                            sh.expand_part_into(part, &mut val, stderr);
                            if sh.exit_requested.is_some() {
                                break;
                            }
                            self.push_split(&val);
                        }
                    }
                }
            }
        }

        let ifs = self.get_var("IFS");
        let ifs_chars: Vec<char> = if ifs.is_empty() {
            Vec::new()
        } else {
            ifs.chars().collect()
        };
        let mut state = SplitState {
            ifs_chars: &ifs_chars,
            fields: Vec::new(),
            current: String::new(),
            has_token: false,
        };
        state.expand_parts(self, &word.parts, false, stderr);
        if state.has_token {
            state.fields.push(state.current);
        }
        state.fields
    }

    fn lookup_param(&self, name: &str) -> Option<String> {
        match name {
            "?" => Some(self.last_status.to_string()),
            "#" => Some(self.positional.len().to_string()),
            "@" | "*" => Some(self.positional.join(" ")),
            "0" | "$" => Some(String::new()),
            s if s.len() == 1 && matches!(s.as_bytes()[0], b'1'..=b'9') => {
                let idx = (s.as_bytes()[0] - b'1') as usize;
                self.positional.get(idx).cloned()
            }
            _ => self.vars.get(name).cloned(),
        }
    }

    fn nounset_error(&mut self, name: &str, stderr: &mut String) {
        stderr.push_str(&format!("fos-sh: {name}: parameter not set\n"));
        self.last_status = 2;
        self.exit_requested = Some(2);
    }

    fn expand_part_into(&mut self, part: &WordPart, out: &mut String, stderr: &mut String) {
        if self.exit_requested.is_some() {
            return;
        }
        match part {
            WordPart::Literal(s) | WordPart::SingleQuoted(s) => out.push_str(s),
            WordPart::DoubleQuoted(inner) => {
                for ip in inner {
                    self.expand_part_into(ip, out, stderr);
                    if self.exit_requested.is_some() {
                        return;
                    }
                }
            }
            WordPart::Var(name) => {
                if let Some(v) = self.vars.get(name) {
                    out.push_str(v);
                } else if self.nounset {
                    self.nounset_error(name, stderr);
                }
            }
            WordPart::SpecialVar(ch) => match ch {
                '?' => out.push_str(&self.last_status.to_string()),
                '#' => out.push_str(&self.positional.len().to_string()),
                '@' | '*' => out.push_str(&self.positional.join(" ")),
                '1'..='9' => {
                    let idx = (*ch as usize) - ('1' as usize);
                    if let Some(v) = self.positional.get(idx) {
                        out.push_str(v);
                    } else if self.nounset {
                        let name = ch.to_string();
                        self.nounset_error(&name, stderr);
                    }
                }
                _ => {}
            },
            WordPart::ParamDefault {
                name,
                colon,
                default,
            } => {
                let existing = self.lookup_param(name);
                let use_existing = match &existing {
                    Some(v) if *colon => !v.is_empty(),
                    Some(_) => true,
                    None => false,
                };
                if use_existing {
                    if let Some(v) = existing {
                        out.push_str(&v);
                    }
                } else {
                    for dp in default {
                        self.expand_part_into(dp, out, stderr);
                        if self.exit_requested.is_some() {
                            return;
                        }
                    }
                }
            }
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
                sub.stdout_captured = true;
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
        if self.exit_requested.is_some() {
            return false;
        }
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
                    stderr.push_str(&format!("cd: {}: {}\n", visible(&target), visible(&e)));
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
                    stderr.push_str(&format!("cd: {}: not a directory\n", visible(&target)));
                    1
                }
                Err(e) => {
                    stderr.push_str(&format!("cd: {}: {}\n", visible(&target), visible(&e)));
                    file_error_exit(&e)
                }
            }
        } else if self.zone_host_root.is_some() {
            let (logical, _) = match self.resolve_logical_and_physical(&target) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cd: {}: {}\n", visible(&target), visible(&e)));
                    return 1;
                }
            };
            let phys = match self.resolve_host_zone_path(&target) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("cd: {}: {}\n", visible(&target), visible(&e)));
                    return 1;
                }
            };
            if phys.is_dir() {
                self.cwd = logical.clone();
                self.set_var("PWD", logical);
                0
            } else {
                stderr.push_str(&format!("cd: {}: not a directory\n", visible(&target)));
                1
            }
        } else if let Err(e) = self.check_host_fs_allowed() {
            stderr.push_str(&format!("cd: {}: {}\n", visible(&target), visible(&e)));
            1
        } else if let Err(e) = std::env::set_current_dir(&target) {
            stderr.push_str(&format!(
                "cd: {}: {}\n",
                visible(&target),
                visible(&e.to_string())
            ));
            1
        } else {
            if let Ok(p) = std::env::current_dir() {
                self.set_var("PWD", p.display().to_string());
            }
            0
        }
    }

    fn builtin_ls(&self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        let mut long = false;
        let mut end_of_opts = false;
        let mut targets: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                for ch in a[1..].chars() {
                    match ch {
                        'l' => long = true,
                        'a' | '1' => {}
                        other => {
                            stderr.push_str(&format!("ls: unknown option `-{other}`\n"));
                            return 2;
                        }
                    }
                }
            } else {
                targets.push(a.as_str());
            }
        }
        let paths = if targets.is_empty() {
            vec!["."]
        } else {
            targets
        };
        let to_tty = self.stdout_goes_to_terminal();
        let display_name = |name: &str| {
            if to_tty {
                visible(name)
            } else {
                name.to_string()
            }
        };
        let mut status = 0;
        for p in paths {
            if self.has_ext4_root() {
                let resolved = match self.resolve_ext4_path_checked(p) {
                    Ok(r) => r,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                        status = 1;
                        continue;
                    }
                };
                let vol = match self.open_ext4() {
                    Ok(v) => v,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                        status = file_error_exit(&e);
                        continue;
                    }
                };
                let st = match vol.stat(&resolved) {
                    Ok(s) => s,
                    Err(e) => {
                        stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                        status = file_error_exit(&e);
                        continue;
                    }
                };
                if st.kind != EntryKind::Directory {
                    if long {
                        let kind_ch = ext4_entry_kind_char(st.kind);
                        stdout.push_str(&format!("{kind_ch} {:>6} {}\n", st.size, display_name(p)));
                    } else {
                        stdout.push_str(&format!("{}\n", display_name(p)));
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
                                let cst = match vol.stat(&child_path) {
                                    Ok(s) => s,
                                    Err(err) => {
                                        stderr.push_str(&format!(
                                            "ls: {}: {}\n",
                                            visible(&child_path),
                                            visible(&err)
                                        ));
                                        status = 1;
                                        continue;
                                    }
                                };
                                let kind_ch = ext4_entry_kind_char(e.kind);
                                stdout.push_str(&format!(
                                    "{kind_ch} {:>6} {}\n",
                                    cst.size,
                                    display_name(&e.name)
                                ));
                            } else {
                                stdout.push_str(&format!("{}\n", display_name(&e.name)));
                            }
                        }
                    }
                    Err(e) => {
                        stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                        status = 1;
                    }
                }
            } else {
                let target_path = if self.zone_host_root.is_some() {
                    match self.resolve_host_zone_path(p) {
                        Ok(hp) => hp,
                        Err(e) => {
                            stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                            status = 1;
                            continue;
                        }
                    }
                } else {
                    if let Err(e) = self.check_host_fs_allowed() {
                        stderr.push_str(&format!("ls: {}: {}\n", visible(p), visible(&e)));
                        status = 1;
                        continue;
                    }
                    PathBuf::from(p)
                };
                match fs::metadata(&target_path) {
                    Ok(m) if m.is_file() => {
                        if long {
                            stdout.push_str(&format!("- {:>6} {}\n", m.len(), display_name(p)));
                        } else {
                            stdout.push_str(&format!("{}\n", display_name(p)));
                        }
                    }
                    Ok(_) => match fs::read_dir(&target_path) {
                        Ok(rd) => {
                            let mut entries: Vec<(String, bool, u64)> = Vec::new();
                            for entry_res in rd {
                                let e = match entry_res {
                                    Ok(e) => e,
                                    Err(err) => {
                                        stderr.push_str(&format!(
                                            "ls: {}: {}\n",
                                            visible(p),
                                            visible(&err.to_string())
                                        ));
                                        status = 1;
                                        continue;
                                    }
                                };
                                let name = e.file_name().to_string_lossy().to_string();
                                if !long {
                                    entries.push((name, false, 0));
                                    continue;
                                }
                                let meta = if self.zone_host_root.is_some() {
                                    let sym = match fs::symlink_metadata(e.path()) {
                                        Ok(m) => m,
                                        Err(err) => {
                                            stderr.push_str(&format!(
                                                "ls: {}: {}\n",
                                                visible(&name),
                                                visible(&err.to_string())
                                            ));
                                            status = 1;
                                            continue;
                                        }
                                    };
                                    if sym.file_type().is_symlink() {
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
                                            .unwrap_or(sym)
                                    } else {
                                        sym
                                    }
                                } else {
                                    match e.metadata() {
                                        Ok(m) => m,
                                        Err(err) => {
                                            stderr.push_str(&format!(
                                                "ls: {}: {}\n",
                                                visible(&name),
                                                visible(&err.to_string())
                                            ));
                                            status = 1;
                                            continue;
                                        }
                                    }
                                };
                                entries.push((name, meta.is_dir(), meta.len()));
                            }
                            entries.sort_by(|a, b| a.0.cmp(&b.0));
                            for (name, is_dir, len) in entries {
                                if long {
                                    let kind_ch = if is_dir { 'd' } else { '-' };
                                    stdout.push_str(&format!(
                                        "{kind_ch} {:>6} {}\n",
                                        len,
                                        display_name(&name)
                                    ));
                                } else {
                                    stdout.push_str(&format!("{}\n", display_name(&name)));
                                }
                            }
                        }
                        Err(e) => {
                            stderr.push_str(&format!(
                                "ls: {}: {}\n",
                                visible(p),
                                visible(&e.to_string())
                            ));
                            status = 1;
                        }
                    },
                    Err(e) => {
                        stderr.push_str(&format!(
                            "ls: {}: {}\n",
                            visible(p),
                            visible(&e.to_string())
                        ));
                        status = 1;
                    }
                }
            }
        }
        status
    }

    fn builtin_mkdir(&self, args: &[String], stderr: &mut String) -> i32 {
        let mut parents = false;
        let mut end_of_opts = false;
        let mut dirs: Vec<&str> = Vec::new();
        for a in args {
            if !end_of_opts && a == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && a == "-p" {
                parents = true;
            } else if !end_of_opts && a.starts_with('-') && a.len() > 1 {
                stderr.push_str(&format!("mkdir: unknown option `{a}`\n"));
                return 2;
            } else {
                dirs.push(a.as_str());
            }
        }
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
                stderr.push_str(&format!("mkdir: {}: {}\n", visible(d), visible(&e)));
                return file_error_exit(&e);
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
                stderr.push_str(&format!("rm: {}: {}\n", visible(f), visible(&e)));
                return 1;
            }
            let res: Result<(), (bool, String)> = if self.has_ext4_root() {
                let (logical, resolved) = match self.resolve_logical_and_physical(f) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("rm: {}: {}\n", visible(f), visible(&e)));
                        return 1;
                    }
                };
                if self.zone_jail_root.is_some() && logical == "/" {
                    stderr.push_str(&format!(
                        "rm: {}: PERMISSION_DENIED: refusing to modify zone root `/`\n",
                        visible(f)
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
                        stderr.push_str(&format!("rm: {}: {}\n", visible(f), visible(&e)));
                        return 1;
                    }
                };
                fs::remove_file(&hp)
                    .map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, e.to_string()))
            } else {
                if let Err(e) = self.check_host_fs_allowed() {
                    stderr.push_str(&format!("rm: {}: {}\n", visible(f), visible(&e)));
                    return 1;
                }
                fs::remove_file(f)
                    .map_err(|e| (e.kind() == std::io::ErrorKind::NotFound, e.to_string()))
            };
            if let Err((is_missing, e)) = res
                && !(force && is_missing)
            {
                stderr.push_str(&format!("rm: {}: {}\n", visible(f), visible(&e)));
                return file_error_exit(&e);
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
                stderr.push_str(&format!("rmdir: {}: {}\n", visible(d), visible(&e)));
                return file_error_exit(&e);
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
                stderr.push_str(&format!("touch: {}: {}\n", visible(f), visible(&e)));
                return 1;
            }
            if let Some(client) = &self.ffsd_client {
                let p = match self.resolve_ext4_path_checked(f) {
                    Ok(p) => p,
                    Err(e) => {
                        stderr.push_str(&format!("touch: {}: {}\n", visible(f), visible(&e)));
                        return 1;
                    }
                };
                match client.stat(&p) {
                    Ok(_) => {
                        stderr.push_str(&format!(
                            "touch: {}: UNSUPPORTED: ffsd does not support updating file timestamps\n",
                            visible(f)
                        ));
                        return UNSUPPORTED;
                    }
                    Err(e) if is_ext4_not_found(&e) => {
                        // Another client can create the file after this question. A write would
                        // empty it, and nothing appended leaves its bytes as they are.
                        if let Err(w) = client.append_file(&p, b"") {
                            stderr.push_str(&format!("touch: {}: {}\n", visible(f), visible(&w)));
                            return file_error_exit(&w);
                        }
                    }
                    Err(e) => {
                        stderr.push_str(&format!("touch: {}: {}\n", visible(f), visible(&e)));
                        return file_error_exit(&e);
                    }
                }
                continue;
            }
            let res = if self.ext4_root_path.is_some() {
                self.resolve_ext4_path_checked(f).and_then(|p| {
                    let mut vol = self.open_ext4_image()?;
                    match vol.stat(&p) {
                        Ok(_) => {
                            let now = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map_err(|e| format!("system clock error: {e}"))?;
                            let ts = u32::try_from(now.as_secs()).unwrap_or(u32::MAX);
                            vol.set_mtime(&p, ts)
                        }
                        Err(e) if is_ext4_not_found(&e) => vol.write_file(&p, b"").map(|_| ()),
                        Err(e) => Err(e),
                    }
                })
            } else if self.zone_host_root.is_some() {
                self.resolve_host_zone_path(f)
                    .and_then(|p| touch_host_path(&p))
            } else {
                self.check_host_fs_allowed()
                    .and_then(|()| touch_host_path(Path::new(f)))
            };
            if let Err(e) = res {
                stderr.push_str(&format!("touch: {}: {}\n", visible(f), visible(&e)));
                return file_error_exit(&e);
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
                stderr.push_str(&format!("cp: {}: {}\n", visible(&args[0]), visible(&e)));
                return file_error_exit(&e);
            }
        };
        let mut dst = args[1].clone();
        if self.has_ext4_root() {
            let (src_log, _) = match self.resolve_logical_and_physical(&args[0]) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {}\n", visible(&args[0]), visible(&e)));
                    return 1;
                }
            };
            let (dst_log, dst_phys) = match self.resolve_logical_and_physical(&dst) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {}\n", visible(&dst), visible(&e)));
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
                    stderr.push_str(&format!("cp: {}: {}\n", visible(&args[0]), visible(&e)));
                    return 1;
                }
            };
            let (dst_log, _) = match self.resolve_logical_and_physical(&dst) {
                Ok(pair) => pair,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {}\n", visible(&dst), visible(&e)));
                    return 1;
                }
            };
            let dst_host = match self.resolve_host_zone_path(&dst) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("cp: {}: {}\n", visible(&dst), visible(&e)));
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
            stderr.push_str(&format!("cp: {}: {}\n", visible(&dst), visible(&e)));
            return 1;
        } else if Path::new(&dst).is_dir()
            && let Some(base) = Path::new(&args[0]).file_name()
        {
            dst = Path::new(&dst).join(base).display().to_string();
        }
        if let Err(e) = self.fs_write_bytes(&dst, &data) {
            stderr.push_str(&format!("cp: {}: {}\n", visible(&dst), visible(&e)));
            return file_error_exit(&e);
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
                if fs::symlink_metadata(&src).is_ok_and(|m| m.file_type().is_symlink()) {
                    self.resolve_host_zone_path(&args[0])?;
                }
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
            stderr.push_str(&format!("mv: {}\n", visible(&e)));
            return file_error_exit(&e);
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
        let to_tty = self.stdout_goes_to_terminal();
        let display_name = |name: &str| {
            if to_tty {
                visible(name)
            } else {
                name.to_string()
            }
        };
        for p in args {
            if self.has_ext4_root() {
                let (logical, resolved) = match self.resolve_logical_and_physical(p) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("stat: {}: {}\n", visible(p), visible(&e)));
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
                            EntryKind::Special(ft) => ext4_special_kind_label(ft),
                        };
                        stdout.push_str(&format!(
                            "path={} ino={} kind={kind} size={} links={} blocks_512={} extents={}\n",
                            display_name(&logical),
                            st.ino,
                            st.size,
                            st.links,
                            st.blocks_512,
                            st.extent_count
                        ));
                    }
                    Err(e) => {
                        stderr.push_str(&format!("stat: {}: {}\n", visible(p), visible(&e)));
                        return file_error_exit(&e);
                    }
                }
            } else {
                let target_path = if self.zone_host_root.is_some() {
                    match self.resolve_host_zone_path(p) {
                        Ok(hp) => hp,
                        Err(e) => {
                            stderr.push_str(&format!("stat: {}: {}\n", visible(p), visible(&e)));
                            return 1;
                        }
                    }
                } else {
                    if let Err(e) = self.check_host_fs_allowed() {
                        stderr.push_str(&format!("stat: {}: {}\n", visible(p), visible(&e)));
                        return 1;
                    }
                    PathBuf::from(p)
                };
                match fs::metadata(&target_path) {
                    Ok(m) => {
                        let kind = if m.is_dir() { "dir" } else { "file" };
                        stdout.push_str(&format!(
                            "path={} kind={kind} size={}\n",
                            display_name(p),
                            m.len()
                        ));
                    }
                    Err(e) => {
                        stderr.push_str(&format!(
                            "stat: {}: {}\n",
                            visible(p),
                            visible(&e.to_string())
                        ));
                        return 1;
                    }
                }
            }
        }
        0
    }

    fn builtin_fos(&mut self, args: &[String], stdout: &mut String, stderr: &mut String) -> i32 {
        self.approval = None;
        self.dry_run = None;
        self.mail_retry_cmd = None;
        if let Some(client) = &mut self.plane_client {
            client.deadline = Deadline::default();
        }
        if self.zone_jail_root.is_some() || self.zone_host_root.is_some() {
            // Confined zones may use jail-scoped filesystem watches and subtree path leases
            // under their own zone-scoped `ffsd` activation (`FOS-INV-10`, `FOS-INV-18`,
            // `FOS-INV-50`), while every host control-plane subcommand stays fail-closed.
            return match args.first().map(String::as_str) {
                Some("watch") => match validate_fos_command(args, false, stdout, stderr) {
                    Ok(v) => self.builtin_fos_watch(&v.args[1..], v.want_json, stdout, stderr),
                    Err(code) => code,
                },
                Some("fs-lease") => match validate_fos_command(args, false, stdout, stderr) {
                    Ok(v) => self.builtin_fos_fs_lease(&v.args[1..], v.want_json, stdout, stderr),
                    Err(code) => code,
                },
                _ => {
                    stderr.push_str(
                        "PERMISSION_DENIED: host control plane unavailable inside confined zone\n",
                    );
                    DENIED
                }
            };
        }
        let validated =
            match validate_fos_command(args, self.plane_client.is_some(), stdout, stderr) {
                Ok(v) => v,
                Err(code) => return code,
            };
        self.approval = validated.approval;
        self.dry_run = validated.dry_run;
        if let (Some(client), Some(deadline)) = (&mut self.plane_client, validated.deadline) {
            client.deadline = deadline;
        }
        let want_json = validated.want_json;
        let Some((sub, rest)) = validated.args.split_first() else {
            stderr.push_str(fos_parent_usage(""));
            stderr.push('\n');
            return 2;
        };
        if !matches!(sub.as_str(), "fsck" | "sync")
            && let Err(e) = self.reload_zones_if_mounted()
        {
            let msg = format!("fos: state reload failed: {e}");
            // It only reads, so even an `OUTCOME_UNKNOWN` of a stopped `ffsd` is no unknown change.
            let (exit, code, class) = match ext4_error_exit_code(&e) {
                Some(INTEGRITY) => (INTEGRITY, "IMAGE_UNCLEAN", "integrity"),
                Some(CONFLICT) => (CONFLICT, "IMAGE_BUSY", "conflict"),
                _ => (INTERNAL, "STATE_RELOAD_FAILED", "internal"),
            };
            if want_json {
                emit_json_line(stdout, &refusal(code, class, &msg, "none", false, None));
            } else {
                stderr.push_str(&format!("{}\n", visible(&msg)));
            }
            return exit;
        }
        match sub.as_str() {
            "situation" => self.builtin_fos_situation(rest, want_json, stdout, stderr),
            "fsck" => {
                if let Some(client) = &self.ffsd_client {
                    match client.fsck_validate() {
                        Ok((rep, durable_seq)) => {
                            let label = visible(&rep.volume_name);
                            if !rep.valid {
                                stderr.push_str(&format!(
                                    "ext4_fsck=failed backend=ffsd mount_gen={} durable_seq={} label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                    client.mount_gen(),
                                    durable_seq,
                                    label,
                                    rep.block_count,
                                    rep.free_blocks,
                                    rep.inode_count,
                                    rep.free_inodes,
                                    rep.reachable_files,
                                    rep.reachable_dirs
                                ));
                                return FINDINGS;
                            }
                            stdout.push_str(&format!(
                                "ext4_fsck=valid backend=ffsd mount_gen={} durable_seq={} label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                client.mount_gen(),
                                durable_seq,
                                label,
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
                            stderr.push_str(&format!("fos fsck: failed: {}\n", visible(&e)));
                            ffsd_exit(&e)
                        }
                    }
                } else if self.ext4_root_path.is_some() {
                    match self.open_ext4_image().and_then(|v| v.fsck_validate()) {
                        Ok(rep) => {
                            let label = visible(&rep.volume_name);
                            if !rep.valid {
                                stderr.push_str(&format!(
                                    "ext4_fsck=failed label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                    label,
                                    rep.block_count,
                                    rep.free_blocks,
                                    rep.inode_count,
                                    rep.free_inodes,
                                    rep.reachable_files,
                                    rep.reachable_dirs
                                ));
                                return FINDINGS;
                            }
                            stdout.push_str(&format!(
                                "ext4_fsck=valid label={} blocks={} free_blocks={} inodes={} free_inodes={} files={} dirs={}\n",
                                label,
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
                            stderr.push_str(&format!("fos fsck: failed: {}\n", visible(&e)));
                            ext4_error_exit_code(&e).unwrap_or(INTEGRITY)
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
                            if !info.valid {
                                stderr.push_str(&format!(
                                    "ext4_sync=failed backend=ffsd mount_gen={} durable_seq={} check_ok=false free_blocks={} free_inodes={} files={} dirs={}\n",
                                    info.mount_gen,
                                    info.durable_seq,
                                    info.free_blocks,
                                    info.free_inodes,
                                    info.files,
                                    info.dirs
                                ));
                                return FINDINGS;
                            }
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
                            stderr.push_str(&format!("fos sync: failed: {}\n", visible(&e)));
                            ffsd_exit(&e)
                        }
                    }
                } else if self.ext4_root_path.is_some() {
                    let vol_res = if let Some(session) = &self.ext4_root_session {
                        session.sync_and_read_volume()
                    } else if let Some(p) = self.ext4_root_path.as_deref() {
                        Ext4ImageSession::open(p).and_then(|(s, _)| s.sync_and_read_volume())
                    } else {
                        Err("no ext4 root mounted".to_string())
                    };
                    match vol_res.and_then(|v| v.fsck_validate()) {
                        Ok(rep) => {
                            if !rep.valid {
                                stderr.push_str(&format!(
                                    "ext4_sync=failed backend=image check_ok=false free_blocks={} free_inodes={} files={} dirs={}\n",
                                    rep.free_blocks,
                                    rep.free_inodes,
                                    rep.reachable_files,
                                    rep.reachable_dirs
                                ));
                                return FINDINGS;
                            }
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
                            stderr.push_str(&format!("fos sync: failed: {}\n", visible(&e)));
                            ext4_error_exit_code(&e).unwrap_or(INTEGRITY)
                        }
                    }
                } else {
                    stderr.push_str("fos sync: no --root-image or --ffsd-sock ext4 mounted\n");
                    UNAVAILABLE
                }
            }
            "service" => {
                if self.plane_client.is_some() {
                    return self.builtin_fos_service_plane(rest, want_json, stdout, stderr);
                }
                Self::refuse_service_without_plane(want_json, stdout, stderr)
            }
            "zone" => self.builtin_fos_zone(rest, stdout, stderr),
            "watch" => self.builtin_fos_watch(rest, want_json, stdout, stderr),
            "fs-lease" => self.builtin_fos_fs_lease(rest, want_json, stdout, stderr),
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
            | "anchor" | "exposure" | "capsule" | "mail" | "approval" | "secret" | "session"
            | "image" | "atlas" | "op" | "budget" | "lease" | "edit" | "edit-status" | "undo"
            | "swarm" | "fork" | "fork-edit" | "compare" | "promote" | "discard" => {
                self.builtin_fos_plane(sub.as_str(), rest, want_json, stdout, stderr)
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

    fn builtin_fos_watch(
        &self,
        rest: &[String],
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let usage = "usage: fos watch <register <path> [--recursive] [--capacity <N>] | poll <watch_id> [--max <N>] | close <watch_id>> [--json]\n";
        let Some((action, tail)) = rest.split_first() else {
            stderr.push_str(usage);
            return 2;
        };
        let Some(client) = &self.ffsd_client else {
            return emit_shell_refusal(
                "FFSD_UNAVAILABLE",
                "unavailable",
                "fos watch: requires live --ffsd-sock backend",
                want_json,
                stdout,
                stderr,
            );
        };
        match action.as_str() {
            "register" => {
                let Some(raw_path) = tail.first() else {
                    stderr.push_str(
                        "usage: fos watch register <path> [--recursive] [--capacity <N>] [--json]\n",
                    );
                    return 2;
                };
                let mut recursive = false;
                let mut capacity: Option<u64> = None;
                let mut i = 1;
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
                        other => {
                            stderr.push_str(&format!(
                                "fos watch register: unexpected argument `{other}`\n"
                            ));
                            return 2;
                        }
                    }
                    i += 1;
                }
                // Enforce confined zone jail (`FOS-INV-10` / Doctrine C12) and resolve against cwd.
                let (logical, physical) = match self.resolve_logical_and_physical(raw_path) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("fos watch register: {}\n", visible(&e)));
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
                            emit_json_line(stdout, &payload.to_json_string());
                        } else {
                            stdout.push_str(&format!(
                                "watch_id={} path={} recursive={} capacity={} head_seq={} mount_gen={}\n",
                                reg.watch_id,
                                visible(&display_path),
                                reg.recursive,
                                reg.capacity,
                                reg.head_seq,
                                reg.mount_gen
                            ));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch register: {}\n", visible(&e)));
                        ffsd_exit(&e)
                    }
                }
            }
            "poll" => {
                let Some(wid_raw) = tail.first() else {
                    stderr.push_str("usage: fos watch poll <watch_id> [--max <N>] [--json]\n");
                    return 2;
                };
                let Some(wid) = wid_raw.parse::<u64>().ok().filter(|v| *v > 0) else {
                    stderr.push_str(&format!("fos watch poll: invalid watch_id `{wid_raw}`\n"));
                    return 2;
                };
                let mut max_events: Option<u64> = None;
                let mut i = 1;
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
                        other => {
                            stderr.push_str(&format!(
                                "fos watch poll: unexpected argument `{other}`\n"
                            ));
                            return 2;
                        }
                    }
                    i += 1;
                }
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
                                            stderr.push_str(&format!(
                                                "fos watch poll: {}\n",
                                                visible(&e)
                                            ));
                                            return INTERNAL;
                                        }
                                    }
                                }
                                if let Some(ref mut op) = ev.old_path {
                                    match self.map_physical_to_zone_logical(op) {
                                        Ok(mapped) => *op = mapped,
                                        Err(e) => {
                                            stderr.push_str(&format!(
                                                "fos watch poll: {}\n",
                                                visible(&e)
                                            ));
                                            return INTERNAL;
                                        }
                                    }
                                }
                                if let Some(ref mut np) = ev.new_path {
                                    match self.map_physical_to_zone_logical(np) {
                                        Ok(mapped) => *np = mapped,
                                        Err(e) => {
                                            stderr.push_str(&format!(
                                                "fos watch poll: {}\n",
                                                visible(&e)
                                            ));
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
                            emit_json_line(stdout, &payload.to_json_string());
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
                                                ev.seq,
                                                visible(&ev.kind),
                                                visible(old_p),
                                                visible(new_p)
                                            ));
                                        } else if let Some(d) = &ev.content_digest {
                                            stdout.push_str(&format!(
                                                "seq={} kind={} path={} digest={}\n",
                                                ev.seq,
                                                visible(&ev.kind),
                                                visible(ev.path.as_deref().unwrap_or("")),
                                                visible(d)
                                            ));
                                        } else {
                                            stdout.push_str(&format!(
                                                "seq={} kind={} path={}\n",
                                                ev.seq,
                                                visible(&ev.kind),
                                                visible(ev.path.as_deref().unwrap_or(""))
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch poll: {}\n", visible(&e)));
                        ffsd_exit(&e)
                    }
                }
            }
            "close" => {
                let mut watch_id: Option<u64> = None;
                for tok in tail {
                    let other = tok.as_str();
                    if watch_id.is_some() {
                        stderr
                            .push_str(&format!("fos watch close: unexpected argument `{other}`\n"));
                        return 2;
                    }
                    let Some(wid) = other.parse::<u64>().ok().filter(|v| *v > 0) else {
                        stderr.push_str(&format!("fos watch close: invalid watch_id `{other}`\n"));
                        return 2;
                    };
                    watch_id = Some(wid);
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
                            emit_json_line(stdout, &payload.to_json_string());
                        } else {
                            stdout.push_str(&format!("watch_id={wid} closed=true\n"));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos watch close: {}\n", visible(&e)));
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
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let usage = "usage: fos fs-lease <acquire <path> [--reason <text>] | release <lease_id> | list [path]> [--json]\n";
        let Some((action, tail)) = rest.split_first() else {
            stderr.push_str(usage);
            return 2;
        };
        let Some(client) = &self.ffsd_client else {
            return emit_shell_refusal(
                "FFSD_UNAVAILABLE",
                "unavailable",
                "fos fs-lease: requires live --ffsd-sock backend",
                want_json,
                stdout,
                stderr,
            );
        };
        match action.as_str() {
            "acquire" => {
                let Some(raw_path) = tail.first() else {
                    stderr.push_str(
                        "usage: fos fs-lease acquire <path> [--reason <text>] [--json]\n",
                    );
                    return 2;
                };
                let mut reason: Option<String> = None;
                let mut i = 1;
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
                        other => {
                            stderr.push_str(&format!(
                                "fos fs-lease acquire: unexpected argument `{other}`\n"
                            ));
                            return 2;
                        }
                    }
                    i += 1;
                }
                if let Err(e) = self.check_zone_writable() {
                    stderr.push_str(&format!("fos fs-lease acquire: {}\n", visible(&e)));
                    return ffsd_exit(&e);
                }
                let (logical, physical) = match self.resolve_logical_and_physical(raw_path) {
                    Ok(pair) => pair,
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease acquire: {}\n", visible(&e)));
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
                            emit_json_line(stdout, &payload.to_json_string());
                        } else {
                            stdout.push_str(&format!(
                                "lease_id={} token={} holder={} path={} mount_gen={}\n",
                                lease.lease_id,
                                visible(&lease.token),
                                visible(&lease.holder),
                                visible(&display_path),
                                lease.mount_gen
                            ));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease acquire: {}\n", visible(&e)));
                        ffsd_exit(&e)
                    }
                }
            }
            "release" => {
                let mut lease_id: Option<u64> = None;
                for tok in tail {
                    let other = tok.as_str();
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
                            emit_json_line(stdout, &payload.to_json_string());
                        } else {
                            stdout.push_str(&format!("lease_id={lid} released=true\n"));
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease release: {}\n", visible(&e)));
                        ffsd_exit(&e)
                    }
                }
            }
            "list" => {
                let mut path: Option<String> = None;
                for tok in tail {
                    if path.is_some() {
                        stderr
                            .push_str(&format!("fos fs-lease list: unexpected argument `{tok}`\n"));
                        return 2;
                    }
                    path = Some(tok.to_owned());
                }
                let filter_phys = if let Some(raw) = path {
                    match self.resolve_logical_and_physical(&raw) {
                        Ok((_, phys)) => Some(phys),
                        Err(e) => {
                            stderr.push_str(&format!("fos fs-lease list: {}\n", visible(&e)));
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
                            emit_json_line(stdout, &payload.to_json_string());
                        } else {
                            stdout.push_str(&format!("leases={}\n", scoped.len()));
                            for l in scoped {
                                stdout.push_str(&format!(
                                    "lease_id={} token={} holder={} path={}\n",
                                    l.lease_id,
                                    visible(&l.token),
                                    visible(&l.holder),
                                    visible(&l.path)
                                ));
                            }
                        }
                        0
                    }
                    Err(e) => {
                        stderr.push_str(&format!("fos fs-lease list: {}\n", visible(&e)));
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

    fn refuse_service_without_plane(
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let next = "fos-sh --nerve-sock <profile>/nerve.sock -c 'fos service list'";
        let msg = format!(
            "no hosted plane connected; the shell supervises no local services (connect one: {next})"
        );
        if want_json {
            emit_json_line(
                stdout,
                &refusal(
                    "PLANE_UNAVAILABLE",
                    "unavailable",
                    &msg,
                    "none",
                    false,
                    Some(next),
                ),
            );
        } else {
            stderr.push_str(&format!("PLANE_UNAVAILABLE: {msg}\nnext: {next}\n"));
        }
        UNAVAILABLE
    }

    fn builtin_fos_situation(
        &mut self,
        rest: &[String],
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let mut clearance = String::from("public");
        let mut i = 0;
        while i < rest.len() {
            match rest[i].as_str() {
                "--clearance" => {
                    i += 1;
                    let Some(c) = rest.get(i) else {
                        stderr.push_str(
                            "usage: fos situation [--clearance <public|internal|secret>] [--json]\n",
                        );
                        return 2;
                    };
                    if !matches!(c.as_str(), "public" | "internal" | "secret") {
                        stderr.push_str(&format!(
                            "fos situation: invalid clearance `{}` (public|internal|secret)\n",
                            visible(c)
                        ));
                        return 2;
                    }
                    clearance = c.clone();
                }
                other => {
                    stderr.push_str(&format!(
                        "fos situation: unknown option `{}`\n",
                        visible(other)
                    ));
                    return 2;
                }
            }
            i += 1;
        }

        // Gather shell's own local state once, clearly separated from plane state.
        // The shell owns no services; only its root volume, zones, and job-region counters.
        let zones_open = self
            .zones
            .zones
            .values()
            .filter(|z| z.state == "open")
            .count();
        let zones_total = self.zones.zones.len();
        let (root_fs_backend, root_fs_line, fsck_state) = if let Some(client) = &self.ffsd_client {
            match client.fsck_validate() {
                Ok((rep, durable_seq)) if rep.valid => (
                    "ffsd",
                    format!(
                        "root_fs=ffsd(unix:{},gen={},client={}) fsck=valid label={} durable_seq={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}",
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
                    ),
                    "valid",
                ),
                Ok((rep, durable_seq)) => (
                    "ffsd",
                    format!(
                        "root_fs=ffsd(unix:{},gen={},client={}) fsck=failed label={} durable_seq={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}",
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
                    ),
                    "failed",
                ),
                Err(e) => (
                    "ffsd",
                    format!(
                        "root_fs=ffsd(unix:{},gen={},client={}) fsck=ERROR({e})",
                        client.sock_path().display(),
                        client.mount_gen(),
                        client.client_id()
                    ),
                    "error",
                ),
            }
        } else if let Some(p) = self.ext4_root_path.as_deref() {
            match self.open_ext4_image().and_then(|v| v.fsck_validate()) {
                Ok(rep) if rep.valid => (
                    "ext4",
                    format!(
                        "root_fs=ext4({}) fsck=valid label={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}",
                        p.display(),
                        rep.volume_name,
                        rep.free_blocks,
                        rep.block_count,
                        rep.free_inodes,
                        rep.inode_count,
                        rep.reachable_files,
                        rep.reachable_dirs
                    ),
                    "valid",
                ),
                Ok(rep) => (
                    "ext4",
                    format!(
                        "root_fs=ext4({}) fsck=failed label={} free_blocks={}/{} free_inodes={}/{} files={} dirs={}",
                        p.display(),
                        rep.volume_name,
                        rep.free_blocks,
                        rep.block_count,
                        rep.free_inodes,
                        rep.inode_count,
                        rep.reachable_files,
                        rep.reachable_dirs
                    ),
                    "failed",
                ),
                Err(e) => (
                    "ext4",
                    format!("root_fs=ext4({}) fsck=ERROR({e})", p.display()),
                    "error",
                ),
            }
        } else {
            ("host", "root_fs=host".to_string(), "not_applicable")
        };

        let shell_local = JsonVal::obj(vec![
            ("scope", JsonVal::s("shell_local")),
            ("state", JsonVal::s("known")),
            ("root_fs_backend", JsonVal::s(root_fs_backend)),
            ("root_fs", JsonVal::s(&root_fs_line)),
            ("fsck", JsonVal::s(fsck_state)),
            ("zones_open", JsonVal::Int(zones_open as i64)),
            ("zones_total", JsonVal::Int(zones_total as i64)),
            (
                "job_regions_closed",
                JsonVal::Int(self.job_regions_closed as i64),
            ),
            (
                "last_region_quiescent",
                JsonVal::Bool(self.last_region_quiescent),
            ),
        ]);

        let is_integrity_err = |err: &PlaneError| {
            matches!(
                err,
                PlaneError::MismatchedRequestId { .. }
                    | PlaneError::ProtocolViolation(_)
                    | PlaneError::MalformedReply(_)
                    | PlaneError::BeforeDispatchIntegrity { .. }
                    | PlaneError::SessionIntroUncertain { .. }
                    | PlaneError::SessionStoreRefused(_)
                    | PlaneError::RequestTooLarge { .. }
                    | PlaneError::SocketPathTooLong(_)
            )
        };
        let emit_integrity_err = emit_situation_integrity_err;

        let svc_res = match self.plane_client.as_mut() {
            Some(client) => client.call("operator", "service.list", JsonVal::obj(vec![])),
            None => Err(PlaneError::NotConnected),
        };

        if let Err(ref err) = svc_res
            && is_integrity_err(err)
        {
            return emit_integrity_err(svc_res.unwrap_err(), want_json, stdout, stderr);
        }
        if let Err(err @ (PlaneError::NotConnected | PlaneError::BeforeDispatch(_))) = &svc_res {
            let (reason, next_cmd) = match err {
                PlaneError::NotConnected => (
                    "no hosted plane connected (set --nerve-sock or FOS_NERVE_SOCK)".to_string(),
                    "fos-sh --nerve-sock <profile>/nerve.sock -c 'fos situation'".to_string(),
                ),
                other => (
                    format!("hosted plane unreachable: {other}"),
                    "hosted-plane workspace-serve --profile <dir> --workspace <dir>".to_string(),
                ),
            };
            let unknown_leaf = |reason: &str, next: &str| {
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(reason)),
                    ("next_command", JsonVal::s(next)),
                ])
            };
            let data = JsonVal::obj(vec![
                ("embedding", JsonVal::s("Hosted")),
                (
                    "plane",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("connected", JsonVal::Bool(false)),
                        ("posture", JsonVal::Null),
                        ("reason", JsonVal::s(&reason)),
                        ("next_command", JsonVal::s(&next_cmd)),
                    ]),
                ),
                (
                    "running",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&reason)),
                        ("next_command", JsonVal::s(&next_cmd)),
                        ("services_ready", JsonVal::Null),
                        ("services_total", JsonVal::Null),
                        ("services", JsonVal::Null),
                        ("workspace", unknown_leaf(&reason, &next_cmd)),
                    ]),
                ),
                (
                    "degraded",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&reason)),
                        ("next_command", JsonVal::s(&next_cmd)),
                        ("count", JsonVal::Null),
                        ("services", JsonVal::Null),
                        ("crashes", unknown_leaf(&reason, &next_cmd)),
                        ("doctor", unknown_leaf(&reason, &next_cmd)),
                    ]),
                ),
                (
                    "caller_may_do",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&reason)),
                        ("next_command", JsonVal::s(&next_cmd)),
                        ("posture", unknown_leaf(&reason, &next_cmd)),
                        ("budget", unknown_leaf(&reason, &next_cmd)),
                        ("leases", unknown_leaf(&reason, &next_cmd)),
                        ("capabilities", unknown_leaf(&reason, &next_cmd)),
                        ("capsule", unknown_leaf(&reason, &next_cmd)),
                    ]),
                ),
                (
                    "waiting_approvals",
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&reason)),
                        ("next_command", JsonVal::s(&next_cmd)),
                        ("count", JsonVal::Null),
                        ("items", JsonVal::Null),
                    ]),
                ),
                ("shell_local", shell_local),
            ]);
            if want_json {
                let env = JsonVal::obj(vec![
                    ("ok", JsonVal::Bool(true)),
                    ("tool_version", JsonVal::s("0.1.0")),
                    ("data", data),
                    (
                        "meta",
                        JsonVal::obj(vec![
                            ("embedding", JsonVal::s("Hosted")),
                            ("posture", JsonVal::s("UNKNOWN")),
                            ("plane_state", JsonVal::s("unknown")),
                        ]),
                    ),
                    ("warnings", JsonVal::Arr(Vec::new())),
                    ("commands", JsonVal::Arr(vec![JsonVal::s(&next_cmd)])),
                ]);
                emit_json_line(stdout, &env.to_json_string());
            } else {
                Self::render_situation_text(&data, stdout);
            }
            return 0;
        }

        // Plane answered or dropped mid-reply: ask every remaining read-only method too.
        let plane_call =
            |this: &mut Self, method: &str, args: JsonVal| -> Result<PlaneReply, PlaneError> {
                this.plane_client
                    .as_mut()
                    .ok_or(PlaneError::NotConnected)?
                    .call("operator", method, args)
            };

        let ws_res = plane_call(self, "workspace.situation", JsonVal::obj(vec![]));
        if let Err(ref e) = ws_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(ws_res.unwrap_err(), want_json, stdout, stderr);
        }
        let crash_res = plane_call(self, "crash.list", JsonVal::obj(vec![]));
        if let Err(ref e) = crash_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(crash_res.unwrap_err(), want_json, stdout, stderr);
        }
        let doc_res = plane_call(self, "plane.doctor", JsonVal::obj(vec![]));
        if let Err(ref e) = doc_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(doc_res.unwrap_err(), want_json, stdout, stderr);
        }
        let conf_res = plane_call(self, "plane.confinement", JsonVal::obj(vec![]));
        if let Err(ref e) = conf_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(conf_res.unwrap_err(), want_json, stdout, stderr);
        }
        let exp_res = plane_call(self, "exposure.status", JsonVal::obj(vec![]));
        if let Err(ref e) = exp_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(exp_res.unwrap_err(), want_json, stdout, stderr);
        }
        let mut cap_fields = vec![("clearance", JsonVal::s(&clearance))];
        if let Some(ap) = self.approval.as_deref() {
            cap_fields.push(("approval_op_id", JsonVal::s(ap)));
        }
        let cap_res = plane_call(self, "capsule.assemble", JsonVal::obj(cap_fields));
        if let Err(ref e) = cap_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(cap_res.unwrap_err(), want_json, stdout, stderr);
        }
        let list_res = plane_call(self, "approval.list", JsonVal::obj(vec![]));
        if let Err(ref e) = list_res
            && is_integrity_err(e)
        {
            return emit_integrity_err(list_res.unwrap_err(), want_json, stdout, stderr);
        }

        // Preserve base envelope fields (`tool_version`, `meta`, `warnings`, `commands`) from
        // `workspace.situation`, otherwise the first answered plane reply.
        let answered_rep = ws_res
            .as_ref()
            .ok()
            .or(svc_res.as_ref().ok())
            .or(crash_res.as_ref().ok())
            .or(doc_res.as_ref().ok())
            .or(conf_res.as_ref().ok())
            .or(exp_res.as_ref().ok())
            .or(cap_res.as_ref().ok())
            .or(list_res.as_ref().ok());
        let has_answered = answered_rep.is_some();
        let base_env = answered_rep.and_then(|r| parse_json(&r.raw_envelope).ok());
        let observed_posture: Option<String> = [
            &ws_res, &svc_res, &crash_res, &doc_res, &conf_res, &exp_res, &cap_res, &list_res,
        ]
        .into_iter()
        .filter_map(|r| r.as_ref().ok())
        .find_map(PlaneReply::observed_posture)
        .map(str::to_owned);
        let env_field = |key: &str, fallback: JsonVal| -> JsonVal {
            base_env
                .as_ref()
                .and_then(|e| e.get(key))
                .cloned()
                .unwrap_or(fallback)
        };
        let mut partial_reasons: Vec<String> = Vec::new();

        // 1. Running services + bound workspace summary.
        let svc_parsed: Result<(usize, usize, Vec<JsonVal>, Vec<JsonVal>), String> = match &svc_res
        {
            Ok(svc_rep) => (|| -> Result<(usize, usize, Vec<JsonVal>, Vec<JsonVal>), String> {
                let arr = req_arr(&svc_rep.data, "services")?;
                let mut ready = 0usize;
                let mut degraded = Vec::new();
                for s in arr {
                    let _name = req_str(s, "name")?;
                    let st = req_str(s, "state")?;
                    let alive = req_bool(s, "alive")?;
                    let _pid = opt_i64(s, "pid")?;
                    if st == "ready" && alive {
                        ready += 1;
                    } else if st != "stopped" || alive {
                        degraded.push(s.clone());
                    }
                }
                Ok((ready, arr.len(), arr.to_vec(), degraded))
            })()
            .map_err(|field: String| format!("service.list missing or invalid field `{field}`")),
            Err(err) => Err(situation_err_reason(err)),
        };

        let (ws_summary, ws_budget_res, ws_leases_res) = match &ws_res {
            Ok(ws) => {
                let seq_r = req_i64(&ws.data, "witness_head_seq");
                let cut_r = req_str(&ws.data, "atlas_cut_digest").map(str::to_string);
                let leases_n_r = req_arr(&ws.data, "active_leases").map(|a| a.len() as i64);
                let forks_r = req_arr(&ws.data, "branches").map(|a| a.len() as i64);
                let agents_r = req_i64(&ws.data, "registered_agents");
                let summary = match (seq_r, cut_r, leases_n_r, forks_r, agents_r) {
                    (Ok(seq), Ok(cut), Ok(leases), Ok(forks), Ok(agents)) => JsonVal::obj(vec![
                        ("state", JsonVal::s("known")),
                        ("witness_head_seq", JsonVal::Int(seq)),
                        ("atlas_cut_digest", JsonVal::s(&cut)),
                        ("active_leases", JsonVal::Int(leases)),
                        ("active_forks", JsonVal::Int(forks)),
                        ("registered_agents", JsonVal::Int(agents)),
                    ]),
                    (s_r, c_r, l_r, f_r, a_r) => {
                        let mut missing = Vec::new();
                        if let Err(ref f) = s_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = c_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = l_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = f_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = a_r {
                            missing.push(f.as_str());
                        }
                        let why = format!(
                            "workspace.situation missing or invalid field `{}`",
                            missing.join(", ")
                        );
                        partial_reasons.push(why.clone());
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("unknown")),
                            ("reason", JsonVal::s(&why)),
                            (
                                "witness_head_seq",
                                s_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            (
                                "atlas_cut_digest",
                                c_r.ok().map_or(JsonVal::Null, JsonVal::Str),
                            ),
                            (
                                "active_leases",
                                l_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            ("active_forks", f_r.ok().map_or(JsonVal::Null, JsonVal::Int)),
                            (
                                "registered_agents",
                                a_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                        ])
                    }
                };
                let leases_r = req_arr(&ws.data, "active_leases")
                    .map(|a| a.len() as i64)
                    .map_err(|f| format!("workspace.situation missing or invalid field `{f}`"));
                struct WsBudget {
                    avail: Option<i64>,
                    total: Option<i64>,
                    err: Option<String>,
                }
                let budget_r = match ws.data.get("root_budget") {
                    Some(rb @ JsonVal::Obj(_)) => {
                        let avail = req_i64(rb, "available");
                        let total = req_i64(rb, "total_grant");
                        match (avail, total) {
                            (Ok(a), Ok(t)) => WsBudget {
                                avail: Some(a),
                                total: Some(t),
                                err: None,
                            },
                            (a_r, t_r) => {
                                let mut missing = Vec::new();
                                if a_r.is_err() {
                                    missing.push("root_budget.available");
                                }
                                if t_r.is_err() {
                                    missing.push("root_budget.total_grant");
                                }
                                WsBudget {
                                    avail: a_r.ok(),
                                    total: t_r.ok(),
                                    err: Some(format!(
                                        "workspace.situation missing or invalid field `{}`",
                                        missing.join(", ")
                                    )),
                                }
                            }
                        }
                    }
                    _ => WsBudget {
                        avail: None,
                        total: None,
                        err: Some(
                            "workspace.situation missing or invalid field `root_budget`".into(),
                        ),
                    },
                };
                (
                    summary,
                    Some((budget_r.avail, budget_r.total, budget_r.err)),
                    leases_r,
                )
            }
            Err(e) => {
                let why = situation_err_reason(e);
                partial_reasons.push(format!("workspace.situation: {why}"));
                (
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&why)),
                        ("witness_head_seq", JsonVal::Null),
                        ("atlas_cut_digest", JsonVal::Null),
                        ("active_leases", JsonVal::Null),
                        ("active_forks", JsonVal::Null),
                        ("registered_agents", JsonVal::Null),
                    ]),
                    None,
                    Err(format!("workspace.situation: {why}")),
                )
            }
        };

        let (running_obj, svc_degraded_res) = match svc_parsed {
            Ok((services_ready, services_total, svc_list, degraded_services)) => (
                JsonVal::obj(vec![
                    ("state", JsonVal::s("known")),
                    ("services_ready", JsonVal::Int(services_ready as i64)),
                    ("services_total", JsonVal::Int(services_total as i64)),
                    ("services", JsonVal::Arr(svc_list)),
                    ("workspace", ws_summary),
                ]),
                Ok(degraded_services),
            ),
            Err(why) => {
                let prefixed = if why.starts_with("service.list") {
                    why.clone()
                } else {
                    format!("service.list: {why}")
                };
                partial_reasons.push(prefixed.clone());
                (
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&why)),
                        ("services_ready", JsonVal::Null),
                        ("services_total", JsonVal::Null),
                        ("services", JsonVal::Null),
                        ("workspace", ws_summary),
                    ]),
                    Err(prefixed),
                )
            }
        };

        // 2. Degraded: non-ready services + local crashes + failed/did-not-run doctor checks.
        let (crashes_obj, crash_count_res): (JsonVal, Result<i64, String>) = match &crash_res {
            Ok(cr) => {
                let count_r = req_i64(&cr.data, "count");
                let harv_r = req_i64(&cr.data, "harvested_count");
                let items_r = req_arr(&cr.data, "crashes").map(<[JsonVal]>::to_vec);
                match (count_r, harv_r, items_r) {
                    (Ok(count), Ok(harvested), Ok(items)) => (
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("known")),
                            ("count", JsonVal::Int(count)),
                            ("harvested_count", JsonVal::Int(harvested)),
                            ("items", JsonVal::Arr(items)),
                        ]),
                        Ok(count),
                    ),
                    (c_r, h_r, i_r) => {
                        let mut missing = Vec::new();
                        if c_r.is_err() {
                            missing.push("count");
                        }
                        if h_r.is_err() {
                            missing.push("harvested_count");
                        }
                        if i_r.is_err() {
                            missing.push("crashes");
                        }
                        let why = format!(
                            "crash.list missing or invalid field `{}`",
                            missing.join(", ")
                        );
                        partial_reasons.push(why.clone());
                        (
                            JsonVal::obj(vec![
                                ("state", JsonVal::s("unknown")),
                                ("reason", JsonVal::s(&why)),
                                ("count", c_r.ok().map_or(JsonVal::Null, JsonVal::Int)),
                                (
                                    "harvested_count",
                                    h_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                                ),
                                ("items", i_r.ok().map_or(JsonVal::Null, JsonVal::Arr)),
                            ]),
                            Err(why),
                        )
                    }
                }
            }
            Err(e) => {
                let why = situation_err_reason(e);
                let prefixed = format!("crash.list: {why}");
                partial_reasons.push(prefixed.clone());
                (
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&why)),
                        ("count", JsonVal::Null),
                        ("harvested_count", JsonVal::Null),
                        ("items", JsonVal::Null),
                    ]),
                    Err(prefixed),
                )
            }
        };

        // What `fos doctor` would say: the verdict that is not "passed", and its exit code.
        let mut doctor_verdict: Option<(String, i32)> = None;
        let mut doctor_any_passed = false;
        let mut doctor_unknown_status: Option<String> = None;
        let (doctor_obj, doc_issues_res): (JsonVal, Result<i64, String>) = match &doc_res {
            Ok(doc) => {
                let overall_r = req_str(&doc.data, "overall_status").map(str::to_string);
                if let Ok(ref ov) = overall_r
                    && !matches!(ov.as_str(), "passed" | "failed" | "did-not-run")
                {
                    doctor_unknown_status = Some(format!(
                        "plane.doctor returned unknown overall_status `{ov}`"
                    ));
                }
                let ready_r = req_i64(&doc.data, "services_ready");
                let total_r = req_i64(&doc.data, "services_total");
                let issues_r: Result<Vec<JsonVal>, String> = (|| {
                    doctor_logs(&doc.data, false)?;
                    let findings = req_arr(&doc.data, "findings")?;
                    let mut issues = Vec::new();
                    for f in findings {
                        let _cid = req_str(f, "check_id")?;
                        let st = req_str(f, "status")?;
                        if !matches!(st, "passed" | "failed" | "did-not-run") {
                            if doctor_unknown_status.is_none() {
                                doctor_unknown_status = Some(format!(
                                    "plane.doctor returned unknown finding status `{st}`"
                                ));
                            }
                            return Err("status".to_string());
                        }
                        let _inv = req_str(f, "invariant")?;
                        let sev = req_str(f, "severity")?;
                        let _repair = opt_str(f, "repair_action")?;
                        let _detail = req_str(f, "detail")?;
                        if f.get("missing_prerequisites").is_some() {
                            for item in req_arr(f, "missing_prerequisites")? {
                                if item.as_str().is_none() {
                                    return Err("missing_prerequisites".to_string());
                                }
                            }
                        }
                        if st == "passed" {
                            doctor_any_passed = true;
                        } else if st != "did-not-run" || sev != "info" {
                            issues.push(f.clone());
                        }
                    }
                    Ok(issues)
                })();
                if let Some(ref why) = doctor_unknown_status {
                    (
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("unknown")),
                            ("reason", JsonVal::s(why)),
                            ("overall_status", JsonVal::Null),
                            (
                                "services_ready",
                                ready_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            (
                                "services_total",
                                total_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            ("issues_count", JsonVal::Null),
                            ("issues", JsonVal::Null),
                        ]),
                        Err(why.clone()),
                    )
                } else {
                    match (overall_r, ready_r, total_r, issues_r) {
                        (Ok(overall), Ok(doc_ready), Ok(doc_total), Ok(issues)) => {
                            let exit = doctor_exit(&overall, doctor_any_passed);
                            doctor_verdict = (exit != 0).then(|| (overall.clone(), exit));
                            let n_issues = issues.len() as i64;
                            (
                                JsonVal::obj(vec![
                                    ("state", JsonVal::s("known")),
                                    ("overall_status", JsonVal::s(&overall)),
                                    ("services_ready", JsonVal::Int(doc_ready)),
                                    ("services_total", JsonVal::Int(doc_total)),
                                    ("issues_count", JsonVal::Int(n_issues)),
                                    ("issues", JsonVal::Arr(issues)),
                                ]),
                                Ok(n_issues),
                            )
                        }
                        (o_r, r_r, t_r, i_r) => {
                            let mut missing = Vec::new();
                            if let Err(ref f) = o_r {
                                missing.push(f.as_str());
                            }
                            if let Err(ref f) = r_r {
                                missing.push(f.as_str());
                            }
                            if let Err(ref f) = t_r {
                                missing.push(f.as_str());
                            }
                            if let Err(ref f) = i_r {
                                missing.push(f.as_str());
                            }
                            let why = format!(
                                "plane.doctor missing or invalid field `{}`",
                                missing.join(", ")
                            );
                            partial_reasons.push(why.clone());
                            (
                                JsonVal::obj(vec![
                                    ("state", JsonVal::s("unknown")),
                                    ("reason", JsonVal::s(&why)),
                                    (
                                        "overall_status",
                                        o_r.ok().map_or(JsonVal::Null, JsonVal::Str),
                                    ),
                                    (
                                        "services_ready",
                                        r_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                                    ),
                                    (
                                        "services_total",
                                        t_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                                    ),
                                    ("issues_count", JsonVal::Null),
                                    ("issues", i_r.ok().map_or(JsonVal::Null, JsonVal::Arr)),
                                ]),
                                Err(why),
                            )
                        }
                    }
                }
            }
            Err(e) => {
                let why = situation_err_reason(e);
                let prefixed = format!("plane.doctor: {why}");
                partial_reasons.push(prefixed.clone());
                (
                    JsonVal::obj(vec![
                        ("state", JsonVal::s("unknown")),
                        ("reason", JsonVal::s(&why)),
                        ("overall_status", JsonVal::Null),
                        ("services_ready", JsonVal::Null),
                        ("services_total", JsonVal::Null),
                        ("issues_count", JsonVal::Null),
                        ("issues", JsonVal::Null),
                    ]),
                    Err(prefixed),
                )
            }
        };

        let (degraded_state, degraded_reason, degraded_count_val, degraded_svcs_val) =
            match (svc_degraded_res, crash_count_res, doc_issues_res) {
                (Ok(dsvcs), Ok(c), Ok(d)) => (
                    "known",
                    None,
                    JsonVal::Int(dsvcs.len() as i64 + c + d),
                    JsonVal::Arr(dsvcs),
                ),
                (s_r, c_r, d_r) => {
                    let mut reasons = Vec::new();
                    if let Err(ref w) = s_r {
                        reasons.push(w.as_str());
                    }
                    if let Err(ref w) = c_r {
                        reasons.push(w.as_str());
                    }
                    if let Err(ref w) = d_r {
                        reasons.push(w.as_str());
                    }
                    (
                        "unknown",
                        Some(reasons.join("; ")),
                        JsonVal::Null,
                        s_r.ok().map_or(JsonVal::Null, JsonVal::Arr),
                    )
                }
            };
        let mut degraded_fields = vec![
            ("state", JsonVal::s(degraded_state)),
            ("count", degraded_count_val),
            ("services", degraded_svcs_val),
            ("crashes", crashes_obj),
            ("doctor", doctor_obj),
        ];
        if let Some(why) = degraded_reason {
            degraded_fields.push(("reason", JsonVal::s(&why)));
        }
        let degraded_obj = JsonVal::obj(degraded_fields);

        // 3. What the caller may do: posture, session participation mode, budget, leases, and
        //    clearance capsule are known only when every source and field they read succeeds;
        //    full rights/grant listing has no plane method.
        let posture_obj = match &conf_res {
            Ok(c) => {
                let os_r = req_str(&c.data, "os").map(str::to_string);
                let lvl_r = req_str(&c.data, "achieved_level").map(str::to_string);
                let brk_r = req_bool(&c.data, "broker_active");
                let kf_r = req_bool(&c.data, "kernel_fencing");
                match (os_r, lvl_r, brk_r, kf_r) {
                    (Ok(os), Ok(achieved), Ok(broker_active), Ok(kf)) => {
                        let (session_mode, participating) = match achieved.as_str() {
                            "BROKERED_EFFECTS" | "COOPERATIVE_GATE" | "KERNEL_ENFORCED" => {
                                ("participates", true)
                            }
                            "OBSERVE_ONLY" => ("observes_only", false),
                            _ if broker_active => ("participates", true),
                            _ => ("unknown", false),
                        };
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("known")),
                            ("os", JsonVal::s(&os)),
                            ("achieved_level", JsonVal::s(&achieved)),
                            ("session_mode", JsonVal::s(session_mode)),
                            ("participating", JsonVal::Bool(participating)),
                            ("kernel_fencing", JsonVal::Bool(kf)),
                        ])
                    }
                    (o_r, l_r, b_r, k_r) => {
                        let mut missing = Vec::new();
                        if o_r.is_err() {
                            missing.push("os");
                        }
                        if l_r.is_err() {
                            missing.push("achieved_level");
                        }
                        if b_r.is_err() {
                            missing.push("broker_active");
                        }
                        if k_r.is_err() {
                            missing.push("kernel_fencing");
                        }
                        let why = format!(
                            "plane.confinement missing or invalid field `{}`",
                            missing.join(", ")
                        );
                        partial_reasons.push(why.clone());
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("unknown")),
                            ("reason", JsonVal::s(&why)),
                            ("os", o_r.ok().map_or(JsonVal::Null, JsonVal::Str)),
                            (
                                "achieved_level",
                                l_r.ok().map_or(JsonVal::Null, JsonVal::Str),
                            ),
                            ("session_mode", JsonVal::Null),
                            ("participating", JsonVal::Null),
                            (
                                "kernel_fencing",
                                k_r.ok().map_or(JsonVal::Null, JsonVal::Bool),
                            ),
                        ])
                    }
                }
            }
            Err(e) => {
                let why = situation_err_reason(e);
                partial_reasons.push(format!("plane.confinement: {why}"));
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(&why)),
                    ("os", JsonVal::Null),
                    ("achieved_level", JsonVal::Null),
                    ("session_mode", JsonVal::Null),
                    ("participating", JsonVal::Null),
                    ("kernel_fencing", JsonVal::Null),
                ])
            }
        };

        let mut budget_errors: Vec<String> = Vec::new();
        let (ws_avail_val, ws_total_val, ws_budget_ok) = match ws_budget_res {
            Some((a, t, None)) => (
                a.map_or(JsonVal::Null, JsonVal::Int),
                t.map_or(JsonVal::Null, JsonVal::Int),
                true,
            ),
            Some((a, t, Some(why))) => {
                budget_errors.push(why);
                (
                    a.map_or(JsonVal::Null, JsonVal::Int),
                    t.map_or(JsonVal::Null, JsonVal::Int),
                    false,
                )
            }
            None => {
                if let Err(e) = &ws_res {
                    budget_errors.push(format!("workspace.situation: {}", situation_err_reason(e)));
                }
                (JsonVal::Null, JsonVal::Null, false)
            }
        };
        let (exp_avail_val, exp_spent_val, exp_uns_val, exp_budget_ok) = match &exp_res {
            Ok(exp) => {
                let a_r = req_i64(&exp.data, "available");
                let s_r = req_i64(&exp.data, "spent");
                let u_r = req_i64(&exp.data, "unsettled_exposure_total");
                let mut missing = Vec::new();
                if a_r.is_err() {
                    missing.push("available");
                }
                if s_r.is_err() {
                    missing.push("spent");
                }
                if u_r.is_err() {
                    missing.push("unsettled_exposure_total");
                }
                if !missing.is_empty() {
                    budget_errors.push(format!(
                        "exposure.status missing or invalid field `{}`",
                        missing.join(", ")
                    ));
                }
                (
                    a_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                    s_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                    u_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                    missing.is_empty(),
                )
            }
            Err(e) => {
                budget_errors.push(format!("exposure.status: {}", situation_err_reason(e)));
                (JsonVal::Null, JsonVal::Null, JsonVal::Null, false)
            }
        };
        let budget_known = budget_errors.is_empty() && ws_budget_ok && exp_budget_ok;
        let mut budget_fields = vec![
            (
                "state",
                JsonVal::s(if budget_known { "known" } else { "unknown" }),
            ),
            ("workspace_available", ws_avail_val),
            ("workspace_total", ws_total_val),
            ("exposure_available", exp_avail_val),
            ("exposure_spent", exp_spent_val),
            ("unsettled_exposure", exp_uns_val),
        ];
        if !budget_known {
            let why = if !budget_errors.is_empty() {
                budget_errors.join("; ")
            } else {
                "workspace and exposure budgets unavailable".to_string()
            };
            partial_reasons.push(why.clone());
            budget_fields.push(("reason", JsonVal::s(&why)));
        }
        let budget_obj = JsonVal::obj(budget_fields);

        let leases_obj = match ws_leases_res {
            Ok(n) => JsonVal::obj(vec![
                ("state", JsonVal::s("known")),
                ("active_count", JsonVal::Int(n)),
            ]),
            Err(why) => {
                partial_reasons.push(why.clone());
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(&why)),
                    ("active_count", JsonVal::Null),
                ])
            }
        };

        let mut capsule_receipt_failed = false;
        let capsule_obj = match &cap_res {
            Ok(cap) => {
                let wseq_r = req_i64(&cap.data, "witness_seq");
                let ver_r = req_bool(&cap.data, "receipt_verified");
                let fields_r: Result<Vec<(String, JsonVal)>, String> =
                    (|| match cap.data.get("fields") {
                        Some(JsonVal::Obj(entries)) => {
                            let mut norm_fields = Vec::with_capacity(entries.len());
                            for (k, v) in entries {
                                let raw_state =
                                    req_str(v, "state").map_err(|_| format!("fields.{k}.state"))?;
                                let norm = match raw_state {
                                    "Known" | "known" => "known",
                                    "Stale" | "stale" => "stale",
                                    "Withheld" | "withheld" => "withheld",
                                    "Absent" | "absent" => "absent",
                                    _ => "unknown",
                                };
                                let mut entry = vec![("state", JsonVal::s(norm))];
                                if norm == "withheld" {
                                    if let Some(r) = v.get("reason").and_then(JsonVal::as_str) {
                                        entry.push(("reason", JsonVal::s(r)));
                                    }
                                } else if let Some(val) = v.get("value") {
                                    entry.push(("value", val.clone()));
                                }
                                if norm == "stale"
                                    && let Some(cut) =
                                        v.get("observed_cut").and_then(JsonVal::as_i64)
                                {
                                    entry.push(("observed_cut", JsonVal::Int(cut)));
                                }
                                norm_fields.push((k.clone(), JsonVal::obj(entry)));
                            }
                            Ok(norm_fields)
                        }
                        _ => Err("fields".to_string()),
                    })();
                match (wseq_r, ver_r, fields_r) {
                    (Ok(wseq), Ok(verified), Ok(norm_fields)) => {
                        let mut cap_fields = vec![
                            ("state", JsonVal::s("known")),
                            ("clearance", JsonVal::s(&clearance)),
                            ("witness_seq", JsonVal::Int(wseq)),
                            ("receipt_verified", JsonVal::Bool(verified)),
                            ("fields", JsonVal::Obj(norm_fields)),
                        ];
                        if !verified {
                            capsule_receipt_failed = true;
                            cap_fields.push((
                                "reason",
                                JsonVal::s("capsule receipt verification failed"),
                            ));
                        }
                        JsonVal::obj(cap_fields)
                    }
                    (w_r, v_r, f_r) => {
                        let mut missing = Vec::new();
                        if let Err(ref f) = w_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = v_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = f_r {
                            missing.push(f.as_str());
                        }
                        let why = format!(
                            "capsule.assemble missing or invalid field `{}`",
                            missing.join(", ")
                        );
                        partial_reasons.push(why.clone());
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("unknown")),
                            ("clearance", JsonVal::s(&clearance)),
                            ("reason", JsonVal::s(&why)),
                            ("witness_seq", w_r.ok().map_or(JsonVal::Null, JsonVal::Int)),
                            (
                                "receipt_verified",
                                v_r.ok().map_or(JsonVal::Null, JsonVal::Bool),
                            ),
                            ("fields", f_r.ok().map_or(JsonVal::Null, JsonVal::Obj)),
                        ])
                    }
                }
            }
            Err(e) => {
                let why = situation_err_reason(e);
                partial_reasons.push(format!("capsule.assemble: {why}"));
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("clearance", JsonVal::s(&clearance)),
                    ("reason", JsonVal::s(&why)),
                    ("witness_seq", JsonVal::Null),
                    ("receipt_verified", JsonVal::Null),
                    ("fields", JsonVal::Null),
                ])
            }
        };

        const CAP_GAP_REASON: &str = "hosted-plane has no capability/grant listing method";
        let caller_may_do_obj = JsonVal::obj(vec![
            ("state", JsonVal::s("unknown")),
            (
                "reason",
                JsonVal::s(
                    "hosted-plane has no capability/grant listing method; posture, budgets, leases, and clearance capsule are reported separately",
                ),
            ),
            ("posture", posture_obj),
            ("budget", budget_obj),
            ("leases", leases_obj),
            (
                "capabilities",
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(CAP_GAP_REASON)),
                ]),
            ),
            ("capsule", capsule_obj),
        ]);

        // 4. Waiting approvals: ask `approval.list` directly (`waiting_for_decision` only;
        //    never derive count from list length, and never invent 0/false on missing fields).
        let waiting_approvals_obj = match list_res {
            Ok(list_rep) => {
                let waiting_r = req_i64(&list_rep.data, "waiting_for_decision");
                let ready_r = req_i64(&list_rep.data, "ready_to_use");
                let others_r = req_i64(&list_rep.data, "others_count");
                let trunc_r = req_bool(&list_rep.data, "truncated");
                let raw_arr = list_rep
                    .data
                    .get("entries")
                    .or_else(|| list_rep.data.get("approvals"))
                    .or_else(|| list_rep.data.get("items"))
                    .and_then(JsonVal::as_array)
                    .ok_or_else(|| "entries".to_string());
                let items_r: Result<Vec<JsonVal>, String> = raw_arr.and_then(|entries| {
                    let mut out = Vec::new();
                    for e in entries {
                        let ready_exec = validate_approval_list_entry(e)?;
                        if !ready_exec {
                            out.push(e.clone());
                        }
                    }
                    Ok(out)
                });
                match (waiting_r, ready_r, others_r, trunc_r, items_r) {
                    (Ok(count), Ok(ready_count), Ok(others), Ok(truncated), Ok(waiting_items)) => {
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("known")),
                            ("source", JsonVal::s("approval.list")),
                            ("count", JsonVal::Int(count)),
                            ("waiting_for_decision", JsonVal::Int(count)),
                            ("ready_to_use", JsonVal::Int(ready_count)),
                            ("others_count", JsonVal::Int(others)),
                            ("truncated", JsonVal::Bool(truncated)),
                            ("items", JsonVal::Arr(waiting_items)),
                        ])
                    }
                    (w_r, r_r, n_r, t_r, i_r) => {
                        let mut missing = Vec::new();
                        if let Err(ref f) = w_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = r_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = n_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = t_r {
                            missing.push(f.as_str());
                        }
                        if let Err(ref f) = i_r {
                            missing.push(f.as_str());
                        }
                        let why = format!(
                            "approval.list missing or invalid field `{}`",
                            missing.join(", ")
                        );
                        partial_reasons.push(why.clone());
                        JsonVal::obj(vec![
                            ("state", JsonVal::s("unknown")),
                            ("source", JsonVal::s("approval.list")),
                            ("reason", JsonVal::s(&why)),
                            (
                                "count",
                                w_r.as_ref()
                                    .ok()
                                    .copied()
                                    .map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            (
                                "waiting_for_decision",
                                w_r.ok().map_or(JsonVal::Null, JsonVal::Int),
                            ),
                            ("ready_to_use", r_r.ok().map_or(JsonVal::Null, JsonVal::Int)),
                            ("others_count", n_r.ok().map_or(JsonVal::Null, JsonVal::Int)),
                            ("truncated", t_r.ok().map_or(JsonVal::Null, JsonVal::Bool)),
                            ("items", i_r.ok().map_or(JsonVal::Null, JsonVal::Arr)),
                        ])
                    }
                }
            }
            Err(PlaneError::Remote { code, .. }) if code == "UNKNOWN_METHOD" => {
                let why = "UNKNOWN_METHOD: hosted-plane has no approval.list method";
                partial_reasons.push(why.to_string());
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(why)),
                    ("count", JsonVal::Null),
                    ("waiting_for_decision", JsonVal::Null),
                    ("ready_to_use", JsonVal::Null),
                    ("others_count", JsonVal::Null),
                    ("truncated", JsonVal::Null),
                    ("items", JsonVal::Null),
                ])
            }
            Err(e) => {
                let why = situation_err_reason(&e);
                partial_reasons.push(format!("approval.list: {why}"));
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("reason", JsonVal::s(&why)),
                    ("count", JsonVal::Null),
                    ("waiting_for_decision", JsonVal::Null),
                    ("ready_to_use", JsonVal::Null),
                    ("others_count", JsonVal::Null),
                    ("truncated", JsonVal::Null),
                    ("items", JsonVal::Null),
                ])
            }
        };

        // Merge raw workspace.situation fields first for backward compatibility, then attach the
        // unified WF-4 sections and shell_local so both JSON and text read one reply.
        let mut data_fields: Vec<(String, JsonVal)> = Vec::new();
        if let Ok(ws) = ws_res
            && let JsonVal::Obj(ws_entries) = ws.data
        {
            data_fields.extend(ws_entries);
        }
        let plane_obj = if has_answered {
            if let Some(ref posture) = observed_posture {
                JsonVal::obj(vec![
                    ("state", JsonVal::s("known")),
                    ("connected", JsonVal::Bool(true)),
                    ("posture", JsonVal::s(posture)),
                ])
            } else {
                let why = "plane reply missing meta.posture".to_string();
                partial_reasons.push(why.clone());
                JsonVal::obj(vec![
                    ("state", JsonVal::s("unknown")),
                    ("connected", JsonVal::Bool(true)),
                    ("posture", JsonVal::Null),
                    ("reason", JsonVal::s(&why)),
                ])
            }
        } else {
            let reason = svc_res
                .as_ref()
                .err()
                .map(situation_err_reason)
                .unwrap_or_else(|| "hosted plane refused situation queries".to_string());
            JsonVal::obj(vec![
                ("state", JsonVal::s("unknown")),
                ("connected", JsonVal::Bool(true)),
                ("posture", JsonVal::Null),
                ("reason", JsonVal::s(&reason)),
            ])
        };
        for (k, v) in [
            ("embedding", JsonVal::s("Hosted")),
            ("plane", plane_obj),
            ("running", running_obj),
            ("degraded", degraded_obj),
            ("caller_may_do", caller_may_do_obj),
            ("waiting_approvals", waiting_approvals_obj),
            ("shell_local", shell_local),
        ] {
            if let Some(slot) = data_fields.iter_mut().find(|(ek, _)| ek == k) {
                slot.1 = v;
            } else {
                data_fields.push((k.to_string(), v));
            }
        }
        let data = JsonVal::Obj(data_fields);

        if !partial_reasons.is_empty() && capsule_receipt_failed {
            partial_reasons.push("capsule.assemble: receipt verification failed".to_string());
        }
        if let Some((verdict, _)) = &doctor_verdict
            && !partial_reasons.is_empty()
        {
            partial_reasons.push(format!("plane.doctor: overall_status={verdict}"));
        }
        let partial_msg = (!partial_reasons.is_empty()).then(|| {
            format!(
                "one or more situation sources were refused or incomplete: {}",
                partial_reasons.join("; ")
            )
        });
        let (err_code, err_class, err_msg, exit_code) = if let Some(ref msg) = doctor_unknown_status
        {
            (
                Some("MALFORMED_REPLY"),
                Some("integrity"),
                Some(msg.as_str()),
                INTEGRITY,
            )
        } else if let Some(ref msg) = partial_msg {
            (
                Some("PARTIAL_SITUATION"),
                Some("partial"),
                Some(msg.as_str()),
                PARTIAL,
            )
        } else if capsule_receipt_failed {
            (
                Some("CAPSULE_RECEIPT_FAILED"),
                Some("findings"),
                Some("capsule receipt verification failed"),
                FINDINGS,
            )
        } else {
            // Every source answered, so the reply is whole. As with `fos doctor`, a verdict
            // changes only the exit code.
            let exit_code = doctor_verdict.as_ref().map_or(0, |(_, exit)| *exit);
            (None, None, None, exit_code)
        };
        if want_json {
            let mut env_fields = vec![
                ("ok", JsonVal::Bool(err_code.is_none())),
                (
                    "tool_version",
                    env_field("tool_version", JsonVal::s("0.1.0")),
                ),
                ("data", data),
                (
                    "meta",
                    env_field(
                        "meta",
                        JsonVal::obj(vec![
                            ("embedding", JsonVal::s("Hosted")),
                            (
                                "posture",
                                observed_posture
                                    .as_deref()
                                    .map_or(JsonVal::Null, JsonVal::s),
                            ),
                        ]),
                    ),
                ),
                ("warnings", env_field("warnings", JsonVal::Arr(Vec::new()))),
                ("commands", env_field("commands", JsonVal::Arr(Vec::new()))),
            ];
            if let (Some(code), Some(class), Some(msg)) = (err_code, err_class, err_msg) {
                env_fields.push((
                    "error",
                    JsonVal::obj(vec![
                        ("code", JsonVal::s(code)),
                        ("class", JsonVal::s(class)),
                        ("message", JsonVal::s(msg)),
                        ("wrote", JsonVal::s("none")),
                        ("retryable", JsonVal::Bool(false)),
                    ]),
                ));
            }
            emit_json_line(stdout, &JsonVal::obj(env_fields).to_json_string());
        } else {
            Self::render_situation_text(&data, stdout);
            if let (Some(code), Some(msg)) = (err_code, err_msg) {
                let shown = situation_render_str(msg, SITUATION_ERR_MAX_BYTES, false);
                stderr.push_str(&format!("{code}: {shown}\n"));
            } else if let Some((verdict, _)) = &doctor_verdict {
                stderr.push_str(&format!(
                    "plane.doctor: overall_status={}. See `fos doctor`\n",
                    visible(verdict)
                ));
            }
        }
        exit_code
    }

    fn render_situation_text(data: &JsonVal, stdout: &mut String) {
        fn fmt_i64(v: Option<&JsonVal>) -> String {
            v.and_then(JsonVal::as_i64)
                .map_or_else(|| "unknown".to_string(), |n| n.to_string())
        }
        fn raw_str(v: Option<&JsonVal>) -> &str {
            v.and_then(JsonVal::as_str).unwrap_or("unknown")
        }
        fn foreign_str(s: &str) -> String {
            situation_render_str(s, SITUATION_FOREIGN_MAX_BYTES, false)
        }
        fn foreign(v: Option<&JsonVal>) -> String {
            foreign_str(raw_str(v))
        }
        fn quoted_reason(v: Option<&JsonVal>, default: &str) -> String {
            situation_render_str(
                v.and_then(JsonVal::as_str).unwrap_or(default),
                SITUATION_REASON_MAX_BYTES,
                true,
            )
        }
        fn quoted_next(v: Option<&JsonVal>) -> String {
            situation_render_str(
                v.and_then(JsonVal::as_str).unwrap_or(""),
                SITUATION_REASON_MAX_BYTES,
                true,
            )
        }
        fn fmt_bool(v: Option<&JsonVal>) -> &str {
            match v.and_then(JsonVal::as_bool) {
                Some(true) => "true",
                Some(false) => "false",
                None => "unknown",
            }
        }

        let plane = data.get("plane").unwrap_or(&JsonVal::Null);
        let plane_state = raw_str(plane.get("state"));
        let connected = plane
            .get("connected")
            .and_then(JsonVal::as_bool)
            .unwrap_or(false);
        if connected && plane_state == "known" {
            let posture = foreign(plane.get("posture"));
            let ws = data
                .get("running")
                .and_then(|r| r.get("workspace"))
                .unwrap_or(&JsonVal::Null);
            // One missing field makes the state unknown. The others are still shown.
            let ws_known = ws.get("state").and_then(JsonVal::as_str) == Some("known");
            let ws_unknown = if ws_known {
                ""
            } else {
                " workspace_state=unknown"
            };
            let seq = fmt_i64(ws.get("witness_head_seq"));
            let leases = fmt_i64(ws.get("active_leases"));
            let forks = fmt_i64(ws.get("active_forks"));
            let budget_node = data
                .get("caller_may_do")
                .and_then(|c| c.get("budget"))
                .unwrap_or(&JsonVal::Null);
            let budget_str = match (
                budget_node
                    .get("workspace_available")
                    .and_then(JsonVal::as_i64),
                budget_node.get("workspace_total").and_then(JsonVal::as_i64),
            ) {
                (Some(a), Some(t)) => format!("{a}/{t}"),
                _ => "unknown".to_string(),
            };
            let cut = foreign(ws.get("atlas_cut_digest"));
            stdout.push_str(&format!(
                "embedding=Hosted plane=connected plane_state=known posture={posture}{ws_unknown} witness_head_seq={seq} active_leases={leases} active_forks={forks} budget={budget_str} atlas_cut={cut}\n"
            ));
        } else {
            let reason = quoted_reason(plane.get("reason"), "hosted plane status unknown");
            let next = quoted_next(plane.get("next_command"));
            stdout.push_str(&format!(
                "embedding=Hosted plane=unknown plane_state=unknown reason=\"{reason}\" next=\"{next}\"\n"
            ));
        }

        // 1. running
        let running = data.get("running").unwrap_or(&JsonVal::Null);
        let run_state_raw = raw_str(running.get("state"));
        let run_state = foreign_str(run_state_raw);
        if run_state_raw == "known" {
            let r = fmt_i64(running.get("services_ready"));
            let t = fmt_i64(running.get("services_total"));
            let svcs: Vec<String> = running
                .get("services")
                .and_then(JsonVal::as_array)
                .unwrap_or(&[])
                .iter()
                .map(|s| {
                    let n = foreign(s.get("name"));
                    let st = foreign(s.get("state"));
                    let pid = s
                        .get("pid")
                        .and_then(JsonVal::as_i64)
                        .map_or_else(|| "-".to_string(), |p| p.to_string());
                    format!("{n}:{st}(pid={pid})")
                })
                .collect();
            let ws_st = foreign(running.get("workspace").and_then(|w| w.get("state")));
            stdout.push_str(&format!(
                "running state=known services_ready={r}/{t} services=[{}] workspace_state={ws_st}\n",
                svcs.join(",")
            ));
        } else {
            let reason = quoted_reason(running.get("reason"), "unknown");
            let next = quoted_next(running.get("next_command"));
            stdout.push_str(&format!(
                "running state={run_state} reason=\"{reason}\" next=\"{next}\"\n"
            ));
        }

        // 2. degraded (always render every answered sub-part even when another sub-part failed)
        let degraded = data.get("degraded").unwrap_or(&JsonVal::Null);
        let deg_state_raw = raw_str(degraded.get("state"));
        let deg_state = foreign_str(deg_state_raw);
        let dsvcs_str = match degraded.get("services").and_then(JsonVal::as_array) {
            Some(arr) => {
                let list: Vec<String> = arr
                    .iter()
                    .map(|s| {
                        let n = foreign(s.get("name"));
                        let st = foreign(s.get("state"));
                        format!("{n}:{st}")
                    })
                    .collect();
                format!("[{}]", list.join(","))
            }
            None => "unknown".to_string(),
        };
        let crashes_node = degraded.get("crashes").unwrap_or(&JsonVal::Null);
        let crashes_known = raw_str(crashes_node.get("state")) == "known";
        let crashes = fmt_i64(crashes_node.get("count"));
        let doctor_node = degraded.get("doctor").unwrap_or(&JsonVal::Null);
        let doctor_known = raw_str(doctor_node.get("state")) == "known";
        let doc_st = foreign(doctor_node.get("overall_status"));
        let doc_issues_str = match doctor_node.get("issues").and_then(JsonVal::as_array) {
            Some(arr) => {
                let list: Vec<String> = arr
                    .iter()
                    .map(|f| {
                        let cid = foreign(f.get("check_id"));
                        let fst = foreign(f.get("status"));
                        let inv = foreign(f.get("invariant"));
                        format!("{cid}:{fst}({inv})")
                    })
                    .collect();
                format!("[{}]", list.join(","))
            }
            None => "unknown".to_string(),
        };
        if deg_state_raw == "known" {
            let count = fmt_i64(degraded.get("count"));
            stdout.push_str(&format!(
                "degraded state=known count={count} degraded_services={dsvcs_str} crashes={crashes} doctor={doc_st} doctor_issues={doc_issues_str}\n"
            ));
        } else {
            let reason = quoted_reason(degraded.get("reason"), "unknown");
            let next = quoted_next(degraded.get("next_command"));
            let any_sub_answered = degraded
                .get("services")
                .and_then(JsonVal::as_array)
                .is_some()
                || crashes_known
                || doctor_known;
            if any_sub_answered {
                stdout.push_str(&format!(
                    "degraded state={deg_state} reason=\"{reason}\" degraded_services={dsvcs_str} crashes={crashes} doctor={doc_st} doctor_issues={doc_issues_str}\n"
                ));
            } else {
                stdout.push_str(&format!(
                    "degraded state={deg_state} reason=\"{reason}\" next=\"{next}\"\n"
                ));
            }
        }

        // 3. caller_may_do
        let caller = data.get("caller_may_do").unwrap_or(&JsonVal::Null);
        let caller_state = foreign(caller.get("state"));
        let caller_reason = quoted_reason(caller.get("reason"), "unknown");
        if connected && plane_state == "known" {
            let p_node = caller.get("posture").unwrap_or(&JsonVal::Null);
            let p_st_raw = raw_str(p_node.get("state"));
            let p_st = foreign_str(p_st_raw);
            let p_lvl = if p_st_raw == "known" {
                foreign(p_node.get("achieved_level"))
            } else {
                "unknown".to_string()
            };
            let s_mode = if p_st_raw == "known" {
                foreign(p_node.get("session_mode"))
            } else {
                "unknown".to_string()
            };
            let b_node = caller.get("budget").unwrap_or(&JsonVal::Null);
            let b_st_raw = raw_str(b_node.get("state"));
            let b_st = foreign_str(b_st_raw);
            let mut b_detail = String::new();
            if b_st_raw != "known" {
                if let (Some(a), Some(t)) = (
                    b_node.get("workspace_available").and_then(JsonVal::as_i64),
                    b_node.get("workspace_total").and_then(JsonVal::as_i64),
                ) {
                    b_detail.push_str(&format!(" workspace_budget={a}/{t}"));
                }
                if let Some(ea) = b_node.get("exposure_available").and_then(JsonVal::as_i64) {
                    b_detail.push_str(&format!(" exposure_available={ea}"));
                }
                if let Some(es) = b_node.get("exposure_spent").and_then(JsonVal::as_i64) {
                    b_detail.push_str(&format!(" exposure_spent={es}"));
                }
                if let Some(eu) = b_node.get("unsettled_exposure").and_then(JsonVal::as_i64) {
                    b_detail.push_str(&format!(" unsettled_exposure={eu}"));
                }
            }
            let cap_st = foreign(caller.get("capabilities").and_then(|c| c.get("state")));
            let caps_node = caller.get("capsule").unwrap_or(&JsonVal::Null);
            let caps_st_raw = raw_str(caps_node.get("state"));
            let caps_st = foreign_str(caps_st_raw);
            let caps_ver = fmt_bool(caps_node.get("receipt_verified"));
            let mut cfields = Vec::new();
            if caps_st_raw == "known"
                && let Some(JsonVal::Obj(entries)) = caps_node.get("fields")
            {
                for (k, v) in entries {
                    let fk = foreign_str(k);
                    let fst = foreign(v.get("state"));
                    cfields.push(format!("{fk}:{fst}"));
                }
            }
            stdout.push_str(&format!(
                "caller_may_do state={caller_state} reason=\"{caller_reason}\" posture_state={p_st} posture={p_lvl} session_mode={s_mode} budget_state={b_st}{b_detail} capabilities_state={cap_st} capsule_state={caps_st} receipt_verified={caps_ver} capsule_fields=[{}]\n",
                cfields.join(",")
            ));
        } else {
            let next = quoted_next(caller.get("next_command"));
            stdout.push_str(&format!(
                "caller_may_do state={caller_state} reason=\"{caller_reason}\" next=\"{next}\"\n"
            ));
        }

        // 4. waiting_approvals
        let waiting = data.get("waiting_approvals").unwrap_or(&JsonVal::Null);
        let wait_state_raw = raw_str(waiting.get("state"));
        let wait_state = foreign_str(wait_state_raw);
        if wait_state_raw == "known" {
            let count = fmt_i64(waiting.get("count"));
            let items: Vec<String> = waiting
                .get("items")
                .and_then(JsonVal::as_array)
                .unwrap_or(&[])
                .iter()
                .map(|a| {
                    let oid = foreign(a.get("operation_id"));
                    let method = match a.get("method").or_else(|| a.get("effect_method")) {
                        Some(JsonVal::Str(s)) => foreign_str(s),
                        Some(JsonVal::Null) => "none".to_string(),
                        _ => "unknown".to_string(),
                    };
                    let target = a
                        .get("target")
                        .or_else(|| a.get("effect_identity"))
                        .and_then(JsonVal::as_str)
                        .map_or_else(|| "unknown".to_string(), foreign_str);
                    let prop = foreign(a.get("proposer_id"));
                    let adm = fmt_i64(a.get("admitted_count"));
                    format!("{oid}({method}:{target} proposer={prop} admitted={adm})")
                })
                .collect();
            let ready_to_use = fmt_i64(waiting.get("ready_to_use"));
            let others = fmt_i64(waiting.get("others_count"));
            let truncated = fmt_bool(waiting.get("truncated"));
            stdout.push_str(&format!(
                "waiting_approvals state=known count={count} ready_to_use={ready_to_use} others={others} truncated={truncated} items=[{}]\n",
                items.join(",")
            ));
        } else {
            let reason = quoted_reason(waiting.get("reason"), "unknown");
            let next = quoted_next(waiting.get("next_command"));
            stdout.push_str(&format!(
                "waiting_approvals state={wait_state} reason=\"{reason}\" next=\"{next}\"\n"
            ));
        }

        // 5. shell_local (explicitly marked as the shell's own state; no invented services)
        let local = data.get("shell_local").unwrap_or(&JsonVal::Null);
        let root_fs = visible(raw_str(local.get("root_fs")));
        let zo = fmt_i64(local.get("zones_open"));
        let zt = fmt_i64(local.get("zones_total"));
        let jrc = fmt_i64(local.get("job_regions_closed"));
        let lrq = fmt_bool(local.get("last_region_quiescent"));
        stdout.push_str(&format!("shell_local state=known {root_fs}\n"));
        stdout.push_str(&format!(
            "shell_local state=known zones_open={zo}/{zt} job_regions_closed={jrc} last_region_quiescent={lrq}\n"
        ));
    }

    fn builtin_fos_service_plane(
        &mut self,
        rest: &[String],
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let Some((action, sargs)) = rest.split_first() else {
            stderr.push_str(
                "usage: fos service <list|status|token|start|stop|fault|restart|ping|check-auth> [args...] [--json]\n",
            );
            return 2;
        };
        match action.as_str() {
            "list" => self.call_hosted_plane_checked(
                "fos service list",
                "operator",
                "service.list",
                JsonVal::obj(vec![]),
                want_json,
                stdout,
                stderr,
                |rep| {
                    let list = req_arr(&rep.data, "services")?;
                    let mut out = String::new();
                    for svc in list {
                        let name = req_str(svc, "name")?;
                        let state = req_str(svc, "state")?;
                        let rid = req_i64(svc, "region_id")?;
                        let generation = req_i64(svc, "generation")?;
                        let restarts = req_i64(svc, "restarts")?;
                        let pid = opt_i64(svc, "pid")?
                            .map_or_else(|| "-".to_string(), |p| p.to_string());
                        out.push_str(&format!(
                            "{} state={} pid={pid} region={rid} gen={generation} restarts={restarts}\n",
                            visible(name),
                            visible(state)
                        ));
                    }
                    Ok(out)
                },
            ),
            "status" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service status <name> [--json]\n");
                    return 2;
                };
                self.call_hosted_plane_checked(
                    "fos service status",
                    "operator",
                    "service.status",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let state = req_str(&rep.data, "state")?;
                        let rid = req_i64(&rep.data, "region_id")?;
                        let generation = req_i64(&rep.data, "generation")?;
                        let restarts = req_i64(&rep.data, "restarts")?;
                        let pid = opt_i64(&rep.data, "pid")?
                            .map_or_else(|| "-".to_string(), |p| p.to_string());
                        let rev = req_i64(&rep.data, "revoked_total")?;
                        Ok(format!(
                            "service={} state={} pid={pid} region={rid} gen={generation} restarts={restarts} revoked_total={rev}\n",
                            visible(name),
                            visible(state)
                        ))
                    },
                )
            }
            "token" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str(
                        "usage: fos service token <name> [--require-approval <op_id>] [--json]\n",
                    );
                    return 2;
                };
                self.call_hosted_plane_checked(
                    "fos service token",
                    "operator",
                    "service.token",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let tok = req_str(&rep.data, "token")?;
                        Ok(format!("{}\n", visible(tok)))
                    },
                )
            }
            "start" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service start <name> [--json]\n");
                    return 2;
                };
                self.call_hosted_plane_outcome(
                    "fos service start",
                    "operator",
                    "service.start",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let parsed: Result<(bool, String), String> = (|| {
                            let state = req_str(&rep.data, "state")?;
                            let ping_ok = req_bool(&rep.data, "ping_ok")?;
                            let pid = req_i64(&rep.data, "pid")?;
                            let rid = req_i64(&rep.data, "region_id")?;
                            let generation = req_i64(&rep.data, "generation")?;
                            let tok = opt_str(&rep.data, "active_token")?.unwrap_or("-");
                            let healthy = ping_ok && state == "ready";
                            let text = if healthy {
                                format!(
                                    "started={} pid={pid} region={rid} gen={generation} active_token={}\n",
                                    visible(name),
                                    visible(tok)
                                )
                            } else {
                                format!(
                                    "started={} state={} ping_ok={ping_ok} pid={pid} region={rid} gen={generation} active_token={}\n",
                                    visible(name),
                                    visible(state),
                                    visible(tok)
                                )
                            };
                            Ok((healthy, text))
                        })();
                        match parsed {
                            Ok((true, text)) => CheckedOutcome::Ok(text),
                            Ok((false, text)) => CheckedOutcome::WithExit {
                                code: FINDINGS,
                                text,
                            },
                            Err(field) => CheckedOutcome::Malformed(field),
                        }
                    },
                )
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
                let cmd_label = format!("fos service {action}");
                self.call_hosted_plane_outcome(
                    &cmd_label,
                    "operator",
                    method,
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let parsed: Result<(bool, String), String> = (|| {
                            let reaped = req_bool(&rep.data, "reaped")?;
                            let old_pid = opt_i64(&rep.data, "old_pid")?
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            let rid = req_i64(&rep.data, "retired_region")?;
                            let tok = opt_str(&rep.data, "retired_token")?.unwrap_or("-");
                            Ok((
                                reaped,
                                format!(
                                    "{action}={} old_pid={old_pid} reaped={reaped} retired_region={rid} retired_token={}\n",
                                    visible(name),
                                    visible(tok)
                                ),
                            ))
                        })();
                        match parsed {
                            Ok((true, text)) => CheckedOutcome::Ok(text),
                            Ok((false, text)) => CheckedOutcome::WithExit {
                                code: FINDINGS,
                                text,
                            },
                            Err(field) => CheckedOutcome::Malformed(field),
                        }
                    },
                )
            }
            "restart" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service restart <name> [--json]\n");
                    return 2;
                };
                self.call_hosted_plane_outcome(
                    "fos service restart",
                    "operator",
                    "service.restart",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let parsed: Result<(bool, String), String> = (|| {
                            let reaped_old = req_bool(&rep.data, "reaped_old")?;
                            let ping_ok = req_bool(&rep.data, "ping_ok")?;
                            let old_pid = opt_i64(&rep.data, "old_pid")?
                                .map_or_else(|| "-".to_string(), |p| p.to_string());
                            let new_pid = req_i64(&rep.data, "new_pid")?;
                            let old_r = req_i64(&rep.data, "old_region")?;
                            let new_r = req_i64(&rep.data, "new_region")?;
                            let generation = req_i64(&rep.data, "generation")?;
                            let ret_tok = opt_str(&rep.data, "retired_token")?.unwrap_or("-");
                            // The plane keeps it back if the caller's session ended meanwhile.
                            let act_tok = match rep.data.get("active_token") {
                                None | Some(JsonVal::Null) => "-",
                                Some(token @ JsonVal::Obj(fields))
                                    if fields.len() == 2
                                        && req_str(token, "state") == Ok("Known") =>
                                {
                                    req_str(token, "value")
                                        .map_err(|_| "active_token".to_string())?
                                }
                                Some(token @ JsonVal::Obj(fields))
                                    if fields.len() == 2
                                        && req_str(token, "state") == Ok("Withheld")
                                        && req_str(token, "how").is_ok() =>
                                {
                                    "withheld"
                                }
                                Some(_) => return Err("active_token".to_string()),
                            };
                            let healthy = reaped_old && ping_ok;
                            let text = if healthy {
                                format!(
                                    "restarted={} old_pid={old_pid} new_pid={new_pid} old_region={old_r} new_region={new_r} gen={generation} retired_token={} active_token={}\n",
                                    visible(name),
                                    visible(ret_tok),
                                    visible(act_tok)
                                )
                            } else {
                                format!(
                                    "restarted={} reaped_old={reaped_old} ping_ok={ping_ok} old_pid={old_pid} new_pid={new_pid} old_region={old_r} new_region={new_r} gen={generation} retired_token={} active_token={}\n",
                                    visible(name),
                                    visible(ret_tok),
                                    visible(act_tok)
                                )
                            };
                            Ok((healthy, text))
                        })();
                        match parsed {
                            Ok((true, text)) => CheckedOutcome::Ok(text),
                            Ok((false, text)) => CheckedOutcome::WithExit {
                                code: FINDINGS,
                                text,
                            },
                            Err(field) => CheckedOutcome::Malformed(field),
                        }
                    },
                )
            }
            "ping" => {
                let Some(name) = sargs.first() else {
                    stderr.push_str("usage: fos service ping <name> [--json]\n");
                    return 2;
                };
                self.call_hosted_plane_outcome(
                    "fos service ping",
                    "operator",
                    "service.ping",
                    JsonVal::obj(vec![("name", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let parsed: Result<(bool, String), String> = (|| {
                            let pid = req_i64(&rep.data, "pid")?;
                            let rid = req_i64(&rep.data, "region_id")?;
                            let generation = req_i64(&rep.data, "generation")?;
                            let pong = req_bool(&rep.data, "pong")?;
                            let text = if pong {
                                format!(
                                    "pong={} pid={pid} region={rid} gen={generation}\n",
                                    visible(name)
                                )
                            } else {
                                format!(
                                    "pong={} ok=false pid={pid} region={rid} gen={generation}\n",
                                    visible(name)
                                )
                            };
                            Ok((pong, text))
                        })();
                        match parsed {
                            Ok((true, text)) => CheckedOutcome::Ok(text),
                            Ok((false, text)) => CheckedOutcome::WithExit {
                                code: FINDINGS,
                                text,
                            },
                            Err(field) => CheckedOutcome::Malformed(field),
                        }
                    },
                )
            }
            "check-auth" => {
                let Some((name, more)) = sargs.split_first() else {
                    stderr.push_str("usage: fos service check-auth <name> [--json]\n");
                    return 2;
                };
                if !more.is_empty() {
                    return secret_as_word("fos service check-auth <name>", stderr);
                }
                let token = match self.secret(
                    "fos service check-auth",
                    "token",
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(secret) => secret,
                    Err(code) => return code,
                };
                self.call_hosted_plane_checked(
                    "fos service check-auth",
                    "operator",
                    "service.check-auth",
                    JsonVal::obj(vec![
                        ("name", JsonVal::s(name)),
                        ("token", JsonVal::s(&token)),
                    ]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let auth = req_bool(&rep.data, "authorized")?;
                        let _rid = req_i64(&rep.data, "region_id")?;
                        let pid = opt_i64(&rep.data, "pid")?
                            .map_or_else(|| "-".to_string(), |p| p.to_string());
                        if !auth {
                            return Err("authorized".to_string());
                        }
                        Ok(format!("AUTHORIZED {} pid={pid}\n", visible(name)))
                    },
                )
            }
            other => {
                stderr.push_str(&format!("fos service: unknown action `{other}`\n"));
                2
            }
        }
    }

    fn call_hosted_plane_defer(
        &mut self,
        principal: &str,
        method: &str,
        args: JsonVal,
        emit_err_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<PlaneReply, i32> {
        let mut args = args;
        if let (Some(approval), JsonVal::Obj(fields)) = (&self.approval, &mut args)
            && !fields.iter().any(|(k, _)| k == "approval_op_id")
        {
            fields.push(("approval_op_id".to_string(), JsonVal::s(approval)));
        }
        if self.dry_run.is_some()
            && let JsonVal::Obj(fields) = &mut args
            && !fields.iter().any(|(k, _)| k == "dry_run")
        {
            fields.push(("dry_run".to_string(), JsonVal::Bool(true)));
        }
        let recovery_ctx = RecoveryContext::from_call(method, &args);
        let (reply, op_id) = match self.plane_client.as_mut() {
            Some(client) => {
                let reply = client.call(principal, method, args);
                (reply, client.last_op_id().to_string())
            }
            None => (Err(PlaneError::NotConnected), String::new()),
        };
        let error = match reply {
            Ok(rep) => return Ok(rep),
            Err(error) => error,
        };
        let (class, line, envelope) = match error {
            PlaneError::Remote {
                code,
                class,
                message,
                raw_envelope,
            } => {
                let mut line = format!("{}: {}", visible(&code), visible(&message));
                if let Some(steps) = how_to_ask(&raw_envelope, principal, &op_id) {
                    for step in steps.split('\n').skip(1) {
                        line.push('\n');
                        line.push_str(&visible(step));
                    }
                } else {
                    append_fixes(&mut line, &fixes_in(&raw_envelope));
                }
                for warning in warnings_in(&raw_envelope) {
                    line.push_str(&format!("\n{}", visible(&warning)));
                }
                (class, line, raw_envelope)
            }
            // The plane may have done it. Only a question can tell.
            lost if lost.after_dispatch() && !only_reads_call(method, &recovery_ctx) => {
                let plan = recovery_plan(principal, method, &recovery_ctx, &op_id);
                let (message, fixes) = match plan {
                    RecoveryPlan::Queries(fixes) => {
                        let message = if let Some(retry_note) = self.mail_retry_cmd.as_deref() {
                            format!(
                                "no valid reply ({lost}). The change may have happened. {retry_note}"
                            )
                        } else {
                            format!(
                                "no valid reply ({lost}). The change may have happened. Do not repeat it"
                            )
                        };
                        (message, fixes)
                    }
                    RecoveryPlan::NoQuery(why) => (
                        format!("no valid reply ({lost}). The change may have happened, and {why}"),
                        Vec::new(),
                    ),
                };
                let class = "unknown_outcome";
                let envelope = refusal_with_fixes(
                    "OUTCOME_UNKNOWN",
                    class,
                    &message,
                    "unknown",
                    false,
                    &fixes,
                );
                let mut line = format!("OUTCOME_UNKNOWN: {}", visible(&message));
                append_fixes(&mut line, &fixes_in(&envelope));
                (class.into(), line, envelope)
            }
            PlaneError::SessionStoreRefused(refused) => {
                let code = nervec::plane_session::SESSION_STORE_REFUSED_CODE;
                let fixes = [crate::plane_client::RecoveryCommand {
                    command: refused.fix.clone(),
                    rationale: "Fix local session store permissions or path".to_string(),
                }];
                let envelope =
                    refusal_with_fixes(code, "denied", &refused.message, "none", false, &fixes);
                let mut line = format!("{code}: {}", visible(&refused.message));
                append_fixes(&mut line, &fixes_in(&envelope));
                ("denied".into(), line, envelope)
            }
            PlaneError::SessionIntroUncertain { principal, detail } => {
                let fixes = session_intro_recovery_fixes(&principal);
                let envelope = refusal_with_fixes(
                    "OUTCOME_UNKNOWN",
                    "unknown_outcome",
                    &detail,
                    "unknown",
                    false,
                    &fixes,
                );
                let mut line = format!("OUTCOME_UNKNOWN: {}", visible(&detail));
                append_fixes(&mut line, &fixes_in(&envelope));
                ("unknown_outcome".into(), line, envelope)
            }
            other => {
                let (code, class, again, wrote) = match &other {
                    PlaneError::NotConnected => ("PLANE_UNAVAILABLE", "unavailable", false, "none"),
                    PlaneError::RequestTooLarge { .. } => {
                        ("REQUEST_TOO_LARGE", "usage", false, "none")
                    }
                    PlaneError::SocketPathTooLong(_) => {
                        ("SOCKET_PATH_TOO_LONG", "usage", false, "none")
                    }
                    PlaneError::MismatchedRequestId { .. } => {
                        ("MISMATCHED_REQUEST_ID", "integrity", false, "none")
                    }
                    PlaneError::ProtocolViolation(_) | PlaneError::MalformedReply(_) => {
                        ("MALFORMED_REPLY", "integrity", false, "none")
                    }
                    PlaneError::BeforeDispatchIntegrity { code, .. } => {
                        (*code, "integrity", false, "none")
                    }
                    PlaneError::DeadlineExceeded(_) | PlaneError::BeforeDispatchDeadline(_) => {
                        ("DEADLINE_EXCEEDED", "deadline", true, "none")
                    }
                    _ => ("TRANSPORT_INTERRUPTED", "unavailable", true, "none"),
                };
                let message = other.to_string();
                let envelope = refusal(code, class, &message, wrote, again, None);
                let line = format!("{code}: {}", visible(&message));
                (class.into(), line, envelope)
            }
        };
        if emit_err_json {
            emit_json_line(stdout, &envelope);
        } else {
            stderr.push_str(&line);
            stderr.push('\n');
        }
        Err(exit_for_class(&class))
    }

    #[allow(clippy::too_many_arguments)]
    fn call_hosted_plane_outcome(
        &mut self,
        cmd: &str,
        principal: &str,
        method: &str,
        args: JsonVal,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
        evaluate: impl FnOnce(&PlaneReply) -> CheckedOutcome,
    ) -> i32 {
        let dry_run_mode = self.dry_run;
        let mut recovery_ctx = RecoveryContext::from_call(method, &args);
        if self.approval.is_some() && recovery_ctx.approval_op_id.is_none() {
            recovery_ctx.approval_op_id = self.approval.clone();
        }
        if dry_run_mode.is_some() {
            recovery_ctx.dry_run = true;
        }
        let call_may_write = !only_reads_call(method, &recovery_ctx);
        let rep = match self
            .call_hosted_plane_defer(principal, method, args, want_json, stdout, stderr)
        {
            Ok(rep) => rep,
            Err(code) => return code,
        };
        let op_id = self
            .plane_client
            .as_ref()
            .map(|c| c.last_op_id().to_string())
            .unwrap_or_default();
        if let Some(mode) = dry_run_mode {
            if req_bool(&rep.data, "dry_run") != Ok(true) {
                return emit_malformed_reply(
                    cmd,
                    "missing or invalid field `dry_run`",
                    "none",
                    want_json,
                    stdout,
                    stderr,
                );
            }
            if mode == DryRunSupport::EffectPreview {
                let preview_text: Result<String, String> = (|| {
                    let needs = req_bool(&rep.data, "needs_approval")?;
                    let eff = rep
                        .data
                        .get("effect")
                        .filter(|v| matches!(v, JsonVal::Obj(_)))
                        .ok_or_else(|| "effect".to_string())?;
                    let eff_method =
                        req_str(eff, "method").map_err(|_| "effect.method".to_string())?;
                    let eff_target =
                        req_str(eff, "target").map_err(|_| "effect.target".to_string())?;
                    let (eff_method, eff_target) = (visible(eff_method), visible(eff_target));
                    Ok(format!(
                        "dry-run {cmd} method={eff_method} target={eff_target} needs_approval={needs}\n"
                    ))
                })();
                let text = match preview_text {
                    Ok(text) => text,
                    Err(field) => {
                        return emit_malformed_reply(
                            cmd,
                            &format!("missing or invalid field `{field}`"),
                            "none",
                            want_json,
                            stdout,
                            stderr,
                        );
                    }
                };
                if want_json {
                    emit_json_line(stdout, &rep.raw_envelope);
                } else {
                    for warning in warnings_in(&rep.raw_envelope) {
                        stderr.push_str(&format!("{}\n", visible(&warning)));
                    }
                    stdout.push_str(&text);
                }
                return 0;
            }
        }
        let (code, text) = match evaluate(&rep) {
            CheckedOutcome::Ok(text) => (0, text),
            CheckedOutcome::WithExit { code, text } => (code, text),
            CheckedOutcome::Malformed(field) => {
                let detail = format!("missing or invalid field `{field}`");
                if call_may_write {
                    return self.emit_uncertain_reply(
                        cmd,
                        principal,
                        method,
                        &recovery_ctx,
                        &op_id,
                        &detail,
                        want_json,
                        stdout,
                        stderr,
                    );
                }
                return emit_malformed_reply(cmd, &detail, "none", want_json, stdout, stderr);
            }
            CheckedOutcome::Refused {
                code,
                class,
                message,
            } => return emit_shell_refusal(code, class, &message, want_json, stdout, stderr),
        };
        if want_json {
            emit_json_line(stdout, &rep.raw_envelope);
        } else {
            for warning in warnings_in(&rep.raw_envelope) {
                stderr.push_str(&format!("{}\n", visible(&warning)));
            }
            stdout.push_str(&text);
        }
        code
    }

    #[allow(clippy::too_many_arguments)]
    fn emit_uncertain_reply(
        &self,
        cmd: &str,
        principal: &str,
        method: &str,
        recovery_ctx: &RecoveryContext,
        op_id: &str,
        detail: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let reason = format!("{cmd}: plane reply {detail}");
        let plan = recovery_plan(principal, method, recovery_ctx, op_id);
        let (message, fixes) = match plan {
            RecoveryPlan::Queries(fixes) => {
                let message = if let Some(retry_note) = self.mail_retry_cmd.as_deref() {
                    format!("no valid reply ({reason}). The change may have happened. {retry_note}")
                } else {
                    format!(
                        "no valid reply ({reason}). The change may have happened. Do not repeat it"
                    )
                };
                (message, fixes)
            }
            RecoveryPlan::NoQuery(why) => (
                format!("no valid reply ({reason}). The change may have happened, and {why}"),
                Vec::new(),
            ),
        };
        let envelope = refusal_with_fixes(
            "OUTCOME_UNKNOWN",
            "unknown_outcome",
            &message,
            "unknown",
            false,
            &fixes,
        );
        if want_json {
            emit_json_line(stdout, &envelope);
        } else {
            let mut line = format!("OUTCOME_UNKNOWN: {}", visible(&message));
            append_fixes(&mut line, &fixes_in(&envelope));
            stderr.push_str(&line);
            stderr.push('\n');
        }
        exit_for_class("unknown_outcome")
    }

    #[allow(clippy::too_many_arguments)]
    fn call_hosted_plane_checked(
        &mut self,
        cmd: &str,
        principal: &str,
        method: &str,
        args: JsonVal,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
        format_text: impl FnOnce(&PlaneReply) -> Result<String, String>,
    ) -> i32 {
        self.call_hosted_plane_outcome(
            cmd,
            principal,
            method,
            args,
            want_json,
            stdout,
            stderr,
            |rep| match format_text(rep) {
                Ok(text) => CheckedOutcome::Ok(text),
                Err(field) => CheckedOutcome::Malformed(field),
            },
        )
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
        let rep =
            self.call_hosted_plane_defer(principal, method, args, emit_raw_json, stdout, stderr)?;
        if emit_raw_json {
            emit_json_line(stdout, &rep.raw_envelope);
        } else {
            for warning in warnings_in(&rep.raw_envelope) {
                stderr.push_str(&format!("{}\n", visible(&warning)));
            }
        }
        Ok(rep)
    }

    /// Run `work` on `oper.sock` under a fresh unsaved session for `name`, and
    /// immediately end that session if the plane may have heard from it.
    fn with_person_session<T>(
        &mut self,
        name: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
        work: impl FnOnce(&mut Self, &mut String, &mut String) -> T,
    ) -> Result<T, i32> {
        let Some(agent) = self.plane_client.as_ref() else {
            return Err(emit_shell_refusal(
                "PLANE_UNAVAILABLE",
                "unavailable",
                &PlaneError::NotConnected.to_string(),
                want_json,
                stdout,
                stderr,
            ));
        };
        let person = match agent.for_a_person() {
            Ok(person) => person,
            Err(e) => {
                return Err(emit_shell_refusal(
                    "TERMINAL_REQUIRED",
                    "denied",
                    &format!("a person does this at a terminal, and there is none: {e}"),
                    want_json,
                    stdout,
                    stderr,
                ));
            }
        };
        let agent = self.plane_client.replace(person);
        let result = work(self, stdout, stderr);
        let person = std::mem::replace(&mut self.plane_client, agent);
        if let Some(mut person) = person.filter(PlaneClient::was_heard) {
            // A name that stays taken blocks the person's next command. When the plane
            // answered, give cleanup the default deadline so a short question deadline
            // does not strand the session; after a lost answer, keep the caller's deadline
            // (plus the client's usual patience) instead of stalling for 30 seconds.
            if !person.had_lost_reply() {
                person.deadline = Deadline::default();
            }
            person.end_person_session(name);
        }
        Ok(result)
    }

    /// Do something for the person at this terminal, on the socket for people. An
    /// agent that runs a command has no terminal to answer at. The session of the
    /// person ends with the command, whatever they answer. Otherwise their name
    /// would stay taken for their next command.
    fn at_a_terminal(
        &mut self,
        name: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
        work: impl FnOnce(&mut Self, &mut Terminal, &mut String, &mut String) -> i32,
    ) -> i32 {
        if self.plane_client.is_none() {
            return emit_shell_refusal(
                "PLANE_UNAVAILABLE",
                "unavailable",
                &PlaneError::NotConnected.to_string(),
                want_json,
                stdout,
                stderr,
            );
        }
        let mut terminal = match Terminal::open() {
            Ok(terminal) => terminal,
            Err(e) => {
                return emit_shell_refusal(
                    "TERMINAL_REQUIRED",
                    "denied",
                    &format!("a person does this at a terminal, and there is none: {e}"),
                    want_json,
                    stdout,
                    stderr,
                );
            }
        };
        match self.with_person_session(name, want_json, stdout, stderr, |sh, out, err| {
            work(sh, &mut terminal, out, err)
        }) {
            Ok(code) | Err(code) => code,
        }
    }

    /// Show the whole request and take the word of the person for it.
    ///
    /// No operator session stays open while waiting in `Terminal::ask`: the status
    /// session ends before the question is shown, and a fresh session opens only if
    /// the person answers `approve` or `deny`. The vote still repeats the exact
    /// `(canonical_digest, compensation_summary, presence_nonce)` that was shown, so
    /// a request changed during the question is refused by the plane.
    fn vote(
        &mut self,
        op_id: &str,
        reviewer: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        if self.plane_client.is_none() {
            return emit_shell_refusal(
                "PLANE_UNAVAILABLE",
                "unavailable",
                &PlaneError::NotConnected.to_string(),
                want_json,
                stdout,
                stderr,
            );
        }
        let mut terminal = match Terminal::open() {
            Ok(terminal) => terminal,
            Err(e) => {
                return emit_shell_refusal(
                    "TERMINAL_REQUIRED",
                    "denied",
                    &format!("a person does this at a terminal, and there is none: {e}"),
                    want_json,
                    stdout,
                    stderr,
                );
            }
        };
        let asked =
            match self.with_person_session(reviewer, want_json, stdout, stderr, |sh, out, err| {
                let args = JsonVal::obj(vec![("operation_id", JsonVal::s(op_id))]);
                sh.call_hosted_plane_defer(reviewer, "approval.status", args, want_json, out, err)
            }) {
                Ok(asked) => asked,
                Err(code) => return code,
            };
        let request = match asked {
            Ok(reply) => reply.data,
            Err(code) => return code,
        };
        if let Err(field) = whole_request(&request, op_id, false) {
            return emit_malformed_reply(
                "fos approval vote",
                &format!("missing or invalid field `{field}`"),
                "none",
                want_json,
                stdout,
                stderr,
            );
        }
        // Others wrote some of the texts, and the vote has to repeat them.
        let (Some(digest), Some(undo), Some(nonce)) = (
            text_of(&request, "canonical_digest"),
            text_of(&request, "compensation_summary"),
            text_of(&request, "presence_nonce"),
        ) else {
            return emit_shell_refusal(
                "NOT_FOUND",
                "not_found",
                &format!("nobody asked for `{op_id}`"),
                want_json,
                stdout,
                stderr,
            );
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
                return emit_shell_refusal(
                    "NOT_DECIDED",
                    "denied",
                    &format!("`{op_id}` stays open"),
                    want_json,
                    stdout,
                    stderr,
                );
            }
            Err(e) => {
                return emit_shell_refusal(
                    "TERMINAL_REQUIRED",
                    "denied",
                    &format!("no answer: {e}"),
                    want_json,
                    stdout,
                    stderr,
                );
            }
        };
        let args = JsonVal::obj(vec![
            ("operation_id", JsonVal::s(op_id)),
            ("signed_challenge_digest", JsonVal::s(&digest)),
            ("presented_compensation_summary", JsonVal::s(&undo)),
            ("presence_nonce", JsonVal::s(&nonce)),
            ("approved", JsonVal::Bool(approved)),
        ]);
        match self.with_person_session(reviewer, want_json, stdout, stderr, |sh, out, err| {
            sh.call_hosted_plane_checked(
                "fos approval vote",
                reviewer,
                "approval.vote",
                args,
                want_json,
                out,
                err,
                |rep| {
                    let count = req_i64(&rep.data, "admitted_count")?;
                    let ready = req_bool(&rep.data, "ready_for_execution")?;
                    Ok(format!(
                        "vote op_id={} reviewer={} approved={approved} admitted={count} ready={ready}\n",
                        visible(op_id),
                        visible(reviewer)
                    ))
                },
            )
        }) {
            Ok(code) | Err(code) => code,
        }
    }

    fn builtin_fos_plane(
        &mut self,
        sub: &str,
        rest: &[String],
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let filtered = rest;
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
                        self.call_hosted_plane_checked(
                            "fos image list",
                            "operator",
                            "oci.list",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let imgs = req_arr(&rep.data, "images")?;
                                let mut out = format!("oci_images={}\n", imgs.len());
                                for img in imgs {
                                    let name = req_str(img, "image")?;
                                    let lc = req_i64(img, "layer_count")?;
                                    let generation = req_i64(img, "generation")?;
                                    let dig = req_str(img, "digest")?;
                                    let short = prefix_utf8(dig, 16);
                                    out.push_str(&format!(
                                        "image name={} layers={lc} gen={generation} digest={}\n",
                                        visible(name),
                                        visible(short)
                                    ));
                                }
                                Ok(out)
                            },
                        )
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
                                        return emit_shell_refusal(
                                            "NOT_FOUND",
                                            "not_found",
                                            &format!("fos image import: read `{spec}`: {e}"),
                                            want_json,
                                            stdout,
                                            stderr,
                                        );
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
                        self.call_hosted_plane_checked(
                            "fos image import",
                            "operator",
                            "oci.import",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let lc = req_i64(&rep.data, "layer_count")?;
                                let ec = req_i64(&rep.data, "entry_count")?;
                                let fc = req_i64(&rep.data, "file_count")?;
                                let dc = req_i64(&rep.data, "dir_count")?;
                                let elfs = req_arr(&rep.data, "elf_entries")?.len();
                                let dig = req_str(&rep.data, "digest")?;
                                let short = prefix_utf8(dig, 16);
                                Ok(format!(
                                    "image imported name={} layers={lc} entries={ec} files={fc} dirs={dc} elfs={elfs} digest={}\n",
                                    visible(name),
                                    visible(short)
                                ))
                            },
                        )
                    }
                    other => {
                        stderr.push_str(&format!("fos image: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "op" => {
                let [action, principal, name] = filtered else {
                    stderr.push_str("usage: fos op status <principal> <op_id> [--json]\n");
                    return 2;
                };
                if action != "status" {
                    stderr.push_str(&format!("fos op: unknown action `{action}`\n"));
                    return 2;
                }
                self.call_hosted_plane_checked(
                    "fos op status",
                    principal,
                    "op.reconcile",
                    JsonVal::obj(vec![("op_id", JsonVal::s(name))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let status = req_str(&rep.data, "status")?;
                        let method = opt_str(&rep.data, "method")?.unwrap_or("-");
                        Ok(format!(
                            "op={} status={} method={}\n",
                            visible(name),
                            visible(status),
                            visible(method)
                        ))
                    },
                )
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
                let is_dry_run = self.dry_run.is_some();
                self.call_hosted_plane_outcome(
                    "fos atlas rebuild",
                    "operator",
                    "atlas.rebuild",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let parsed: Result<(bool, String), String> = (|| {
                            let applied = req_i64(&rep.data, "applied_seq")?;
                            let replaced = opt_i64(&rep.data, "replaced_seq")?
                                .map_or_else(|| "-".to_string(), |n| n.to_string());
                            let matched = req_bool(&rep.data, "matched_live_cut")?;
                            let dry_run = opt_bool(&rep.data, "dry_run")?.unwrap_or(false);
                            if !is_dry_run && dry_run {
                                return Err("dry_run".to_string());
                            }
                            let mut text = format!(
                                "atlas {} seq={applied} replaced={replaced} matched={matched}\n",
                                if dry_run {
                                    "would be rebuilt"
                                } else {
                                    "rebuilt"
                                },
                            );
                            if !matched {
                                text.push_str(if dry_run {
                                    "the view in use differs from the log. Nothing was replaced: run it without --dry-run\n"
                                } else {
                                    "the view in use differed from the log and was replaced\n"
                                });
                            }
                            Ok((matched, text))
                        })();
                        match parsed {
                            Ok((true, text)) => CheckedOutcome::Ok(text),
                            Ok((false, text)) => CheckedOutcome::WithExit {
                                code: FINDINGS,
                                text,
                            },
                            Err(field) => CheckedOutcome::Malformed(field),
                        }
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos atlas",
                    "operator",
                    "workspace.atlas",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let count = req_i64(&rep.data, "matched_records")?;
                        let atlas = rep
                            .data
                            .get("atlas")
                            .ok_or_else(|| "atlas.cut_digest".to_string())?;
                        let cut = req_str(atlas, "cut_digest")
                            .map_err(|_| "atlas.cut_digest".to_string())?;
                        let Some(posture) = rep.observed_posture() else {
                            return Err("meta.posture".to_string());
                        };
                        let cut_short = prefix_utf8(cut, 16);
                        Ok(format!(
                            "atlas matches={count} cut={} posture={}\n",
                            visible(cut_short),
                            visible(posture)
                        ))
                    },
                )
            }
            "budget" => {
                if filtered.first().map(String::as_str) != Some("carve") || filtered.len() < 3 {
                    stderr.push_str(
                        "usage: fos budget carve <agent> <amount> [--cleanup <n>] [--final <n>] [--require-approval <op_id>] [--dry-run] [--json]\n",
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
                self.call_hosted_plane_checked(
                    "fos budget carve",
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
                    |rep| {
                        let confirmed_agent = req_str(&rep.data, "agent")?;
                        let child_budget = rep
                            .data
                            .get("child_budget")
                            .filter(|v| matches!(v, JsonVal::Obj(_)))
                            .ok_or_else(|| "child_budget".to_string())?;
                        let confirmed_amount = req_i64(child_budget, "total_grant")
                            .map_err(|_| "child_budget.total_grant".to_string())?;
                        let confirmed_cleanup = req_i64(child_budget, "cleanup_reserve")
                            .map_err(|_| "child_budget.cleanup_reserve".to_string())?;
                        let confirmed_final = req_i64(child_budget, "final_turn_reserve")
                            .map_err(|_| "child_budget.final_turn_reserve".to_string())?;
                        let _avail = req_i64(&rep.data, "root_available_after")?;
                        let _seq = req_i64(&rep.data, "witness_seq")?;
                        Ok(format!(
                            "budget carved agent={} amount={confirmed_amount} cleanup={confirmed_cleanup} final={confirmed_final}\n",
                            visible(confirmed_agent)
                        ))
                    },
                )
            }
            "lease" => {
                let Some((action, largs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos lease <acquire <agent> <path> [--reason <r>]|release <agent> <path>|list> [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "list" => self.call_hosted_plane_checked(
                        "fos lease list",
                        "operator",
                        "workspace.lease.list",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            let leases = req_arr(&rep.data, "leases")?;
                            let mut out = format!("active_leases={}\n", leases.len());
                            for l in leases {
                                // The holder chose the path. It must not write to
                                // the terminal of the one who lists it.
                                let path_str =
                                    text_of(l, "path").ok_or_else(|| "path".to_string())?;
                                let p = visible(&path_str);
                                let h = visible(req_str(l, "holder")?);
                                let tok = req_i64(l, "fence_token")?;
                                out.push_str(&format!("lease path={p} holder={h} fence={tok}\n"));
                            }
                            Ok(out)
                        },
                    ),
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
                        self.call_hosted_plane_checked(
                            "fos lease acquire",
                            agent,
                            "workspace.lease.acquire",
                            JsonVal::obj(vec![
                                ("path", JsonVal::s(path)),
                                ("reason", JsonVal::s(&reason)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let fence = req_i64(&rep.data, "fence_token")?;
                                Ok(format!(
                                    "lease acquired agent={} path={} fence={fence}\n",
                                    visible(agent),
                                    visible(path)
                                ))
                            },
                        )
                    }
                    "release" => {
                        if largs.len() != 2 {
                            stderr.push_str("usage: fos lease release <agent> <path> [--json]\n");
                            return 2;
                        }
                        let agent = &largs[0];
                        let path = &largs[1];
                        self.call_hosted_plane_checked(
                            "fos lease release",
                            agent,
                            "workspace.lease.release",
                            JsonVal::obj(vec![("path", JsonVal::s(path))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                if !req_bool(&rep.data, "released")? {
                                    return Err("released".to_string());
                                }
                                let _seq = req_i64(&rep.data, "witness_seq")?;
                                Ok(format!(
                                    "lease released agent={} path={}\n",
                                    visible(agent),
                                    visible(path)
                                ))
                            },
                        )
                    }
                    other => {
                        stderr.push_str(&format!("fos lease: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "edit-status" => {
                let Some((agent, key, req_json)) = edit_status_request(rest) else {
                    let usage = "usage: fos edit-status <agent> --idem <key> [--json]";
                    emit_invalid_plane_arg(usage, want_json, stdout, stderr);
                    return 2;
                };
                self.call_hosted_plane_checked(
                    "fos edit-status",
                    agent,
                    "workspace.edit.status",
                    JsonVal::obj(vec![("idempotency_key", JsonVal::s(key))]),
                    want_json || req_json,
                    stdout,
                    stderr,
                    |rep| {
                        let op = req_str(&rep.data, "op_id")?;
                        let seq = req_i64(&rep.data, "witness_seq")?;
                        let charged = req_i64(&rep.data, "charged")?;
                        Ok(format!(
                            "edit replayed op_id={} charged={charged} witness_seq={seq}\n",
                            visible(op)
                        ))
                    },
                )
            }
            "edit" => {
                let Some(req) = edit_request(rest) else {
                    let usage = "usage: fos edit <agent> <path> <content> [--cost <n>] [--idem <key>] [--json]";
                    emit_invalid_plane_arg(usage, want_json, stdout, stderr);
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
                let is_dry_run = self.dry_run.is_some();
                self.call_hosted_plane_checked(
                    "fos edit",
                    req.agent,
                    "workspace.edit",
                    JsonVal::obj(fields),
                    want_json || req.json,
                    stdout,
                    stderr,
                    |rep| {
                        if is_dry_run {
                            let eff = rep
                                .data
                                .get("effect")
                                .filter(|v| matches!(v, JsonVal::Obj(_)))
                                .ok_or_else(|| "effect".to_string())?;
                            if req_str(eff, "method").ok() != Some("workspace.edit") {
                                return Err("effect.method".to_string());
                            }
                            let details = eff
                                .get("details")
                                .filter(|v| matches!(v, JsonVal::Obj(_)))
                                .ok_or_else(|| "effect.details".to_string())?;
                            let seq = req_i64(details, "witness_seq")?;
                            let would_spend = match opt_i64(details, "would_spend")? {
                                Some(n) => n,
                                None => req_i64(details, "cost")?,
                            };
                            let charged = req_i64(details, "charged")?;
                            if charged != 0 {
                                return Err("charged".to_string());
                            }
                            let avail = req_i64(details, "budget_available_after")?;
                            return Ok(format!(
                                "edit would commit agent={} path={} would_spend={would_spend} charged={charged} budget_available_after={avail} witness_seq={seq}\n",
                                visible(req.agent),
                                visible(req.path)
                            ));
                        }
                        let seq = req_i64(&rep.data, "witness_seq")?;
                        let disposition = if req_bool(&rep.data, "replayed")? {
                            "replayed"
                        } else {
                            "committed"
                        };
                        let op = req_str(&rep.data, "op_id")?;
                        let charged = req_i64(&rep.data, "charged")?;
                        Ok(format!(
                            "edit {disposition} agent={} path={} op_id={} charged={charged} witness_seq={seq}\n",
                            visible(req.agent),
                            visible(req.path),
                            visible(op)
                        ))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos undo",
                    &actor,
                    "workspace.undo",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let reverted = req_i64(&rep.data, "undone_count")?;
                        let overridden = req_arr(&rep.data, "overridden_leases")?.len();
                        Ok(format!(
                            "undo complete reverted={reverted} overridden_leases={overridden}\n"
                        ))
                    },
                )
            }
            "swarm" => {
                let Some((actor, run_id, method, request, req_json)) = swarm_request(rest) else {
                    let usage = "Use each option once and save the run ID for recovery. The minimum per-agent budget is 4.\n\
                                 fos swarm start --run-id <tag> [--agents <2..=12>] [--per-agent <n>] [--actor <name>] [--undo] [--json]\n\
                                 fos swarm status --run-id <tag> [--actor <name>] [--json]";
                    emit_invalid_plane_arg(usage, want_json, stdout, stderr);
                    return 2;
                };
                self.call_hosted_plane_checked(
                    "fos swarm",
                    actor,
                    method,
                    request,
                    want_json || req_json,
                    stdout,
                    stderr,
                    |rep| {
                        let files = req_arr(&rep.data, "files_written")?.len();
                        let conflict = req_bool(&rep.data, "lease_conflict_verified")?;
                        let agents = req_i64(&rep.data, "agent_count")?;
                        let undone = req_bool(&rep.data, "undone")?;
                        let replayed = req_bool(&rep.data, "replayed")?;
                        Ok(format!(
                            "swarm completed run_id={} agents={agents} files_written={files} lease_conflict_verified={conflict} undone={undone} replayed={replayed}\n",
                            visible(run_id)
                        ))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos fork",
                    &actor,
                    "workspace.fork",
                    JsonVal::obj(vec![("branch", JsonVal::s(branch))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let b = req_str(&rep.data, "branch")?;
                        let _st = req_str(&rep.data, "status")?;
                        let _seq = req_i64(&rep.data, "witness_seq")?;
                        Ok(format!("fork created branch={}\n", visible(b)))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos fork-edit",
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
                    |rep| {
                        let b = req_str(&rep.data, "branch")?;
                        let ag = req_str(&rep.data, "agent")?;
                        let p = req_str(&rep.data, "path")?;
                        let _seq = req_i64(&rep.data, "witness_seq")?;
                        Ok(format!(
                            "fork-edit committed branch={} agent={} path={}\n",
                            visible(b),
                            visible(ag),
                            visible(p)
                        ))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos compare",
                    "operator",
                    "workspace.compare",
                    args,
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let count = req_arr(&rep.data, "branches")?.len();
                        Ok(format!("compare branches={count}\n"))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos promote",
                    &actor,
                    "workspace.promote",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let b = req_str(&rep.data, "branch")?;
                        let _st = req_str(&rep.data, "status")?;
                        let _seq = req_i64(&rep.data, "witness_seq")?;
                        Ok(format!("fork promoted branch={}\n", visible(b)))
                    },
                )
            }
            "doctor" => {
                let full = match filtered {
                    [] => false,
                    [only] if only == "--full" => true,
                    _ => {
                        stderr.push_str("usage: fos doctor [--full] [--json]\n");
                        return 2;
                    }
                };
                let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                    sh.call_hosted_plane_outcome(
                        "fos doctor",
                        "operator",
                        "plane.doctor",
                        JsonVal::obj(vec![]),
                        want_json,
                        out,
                        err,
                        |rep| match doctor_text(rep, full) {
                            Ok((0, text)) => CheckedOutcome::Ok(text),
                            Ok((code, text)) => CheckedOutcome::WithExit { code, text },
                            Err(field) => CheckedOutcome::Malformed(field),
                        },
                    )
                };
                if !full {
                    return ask(self, stdout, stderr);
                }
                // Its numbers and names count the work of everybody, so only a person gets them.
                self.at_a_terminal("operator", want_json, stdout, stderr, |sh, _, out, err| {
                    ask(sh, out, err)
                })
            }
            "approval" => {
                let Some((action, aargs)) = filtered.split_first() else {
                    stderr.push_str(
                        "usage: fos approval <challenge|vote|list|status> [args...] [--json]\n",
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
                        self.call_hosted_plane_checked(
                            "fos approval challenge",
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
                            |rep| {
                                let dig = visible(req_str(&rep.data, "canonical_digest")?);
                                Ok(format!(
                                    "challenge op_id={} proposer={} digest={dig}\n",
                                    visible(op_id),
                                    visible(&actor)
                                ))
                            },
                        )
                    }
                    "vote" => {
                        let [op_id, flag, reviewer] = aargs else {
                            return emit_fos_usage_error(
                                "usage: fos approval vote <op_id> --reviewer <name> [--json]\nIt shows the request at your terminal and asks whether you approve",
                                None,
                                want_json,
                                stdout,
                                stderr,
                            );
                        };
                        if flag != "--reviewer" {
                            return emit_fos_usage_error(
                                &format!("fos approval vote: unknown option `{flag}`"),
                                Some("usage: fos approval vote <op_id> --reviewer <name> [--json]"),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                        self.vote(op_id, reviewer, want_json, stdout, stderr)
                    }
                    "list" => {
                        let full = match aargs {
                            [] => false,
                            [only] if only == "--full" => true,
                            _ => {
                                stderr.push_str("usage: fos approval list [--full] [--json]\n");
                                return 2;
                            }
                        };
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_checked(
                                "fos approval list",
                                "operator",
                                "approval.list",
                                JsonVal::obj(vec![]),
                                want_json,
                                out,
                                err,
                                |rep| approvals_text(&rep.data, full),
                            )
                        };
                        if !full {
                            return ask(self, stdout, stderr);
                        }
                        // The requests of everybody are for a person, who can vote on them.
                        self.at_a_terminal(
                            "operator",
                            want_json,
                            stdout,
                            stderr,
                            |sh, _, out, err| ask(sh, out, err),
                        )
                    }
                    "status" => {
                        let (op_id, full) = match aargs {
                            [op_id] => (op_id, false),
                            [op_id, only] if only == "--full" => (op_id, true),
                            _ => {
                                stderr.push_str(
                                    "usage: fos approval status <op_id> [--full] [--json]\n",
                                );
                                return 2;
                            }
                        };
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_checked(
                                "fos approval status",
                                "operator",
                                "approval.status",
                                JsonVal::obj(vec![("operation_id", JsonVal::s(op_id))]),
                                want_json,
                                out,
                                err,
                                |rep| approval_text(rep, op_id, full),
                            )
                        };
                        if !full {
                            return ask(self, stdout, stderr);
                        }
                        self.at_a_terminal(
                            "operator",
                            want_json,
                            stdout,
                            stderr,
                            |sh, _, out, err| ask(sh, out, err),
                        )
                    }
                    other => {
                        stderr.push_str(&format!("fos approval: unknown action `{other}`\n"));
                        2
                    }
                }
            }
            "session" => {
                let [action, name] = filtered else {
                    return emit_fos_usage_error(
                        "usage: fos session end <name> [--json]",
                        None,
                        want_json,
                        stdout,
                        stderr,
                    );
                };
                if action != "end" {
                    return emit_fos_usage_error(
                        &format!("fos session: unknown action `{action}`"),
                        Some("usage: fos session end <name> [--json]"),
                        want_json,
                        stdout,
                        stderr,
                    );
                }
                self.at_a_terminal(
                    "operator",
                    want_json,
                    stdout,
                    stderr,
                    |sh, terminal, out, err| {
                        let shown = [("the session of", JsonVal::s(name))];
                        let answer = terminal.ask(&shown, "Write `end` to end it: ");
                        if !answer.is_ok_and(|answer| answer == "end") {
                            return emit_shell_refusal(
                                "NOT_DECIDED",
                                "denied",
                                &format!("`{name}` keeps its session"),
                                want_json,
                                out,
                                err,
                            );
                        }
                        let args = JsonVal::obj(vec![("name", JsonVal::s(name))]);
                        sh.call_hosted_plane_checked(
                            "fos session end",
                            "operator",
                            "session.end",
                            args,
                            want_json,
                            out,
                            err,
                            |rep| {
                                let _sid = req_str(&rep.data, "session_id")?;
                                let _seq = req_i64(&rep.data, "witness_seq")?;
                                Ok(format!("ended session of={}\n", visible(name)))
                            },
                        )
                    },
                )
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
                        let passphrase = match self.secret(
                            "fos secret unlock",
                            "passphrase",
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        let fields = vec![("passphrase", JsonVal::s(&passphrase))];
                        self.call_hosted_plane_checked(
                            "fos secret unlock",
                            &actor,
                            "secret.unlock",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                if !req_bool(&rep.data, "unlocked")? {
                                    return Err("unlocked".to_string());
                                }
                                let op = req_str(&rep.data, "operator_id")?;
                                let seal = req_str(&rep.data, "seal_status")?;
                                Ok(format!(
                                    "vault unlocked operator={} seal={}\n",
                                    visible(op),
                                    visible(seal)
                                ))
                            },
                        )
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
                        let value =
                            match self.secret("fos secret add", "value", want_json, stdout, stderr)
                            {
                                Ok(secret) => secret,
                                Err(code) => return code,
                            };
                        self.call_hosted_plane_checked(
                            "fos secret add",
                            &actor,
                            "secret.add",
                            JsonVal::obj(vec![
                                ("secret_id", JsonVal::s(secret_id)),
                                ("value", JsonVal::s(&value)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let ver = req_i64(&rep.data, "version")?;
                                Ok(format!(
                                    "secret stored id={} version={ver}\n",
                                    visible(secret_id)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos secret list",
                            &actor,
                            "secret.list",
                            JsonVal::obj(vec![]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let list = req_arr(&rep.data, "secrets")?;
                                let mut out = format!("secrets={}\n", list.len());
                                for item in list {
                                    let id = req_str(item, "secret_id")?;
                                    let ver = req_i64(item, "version")?;
                                    let rev = req_bool(item, "revoked")?;
                                    let fp = req_str(item, "fingerprint_prefix")?;
                                    out.push_str(&format!(
                                        "secret id={} version={ver} revoked={rev} fp={}\n",
                                        visible(id),
                                        visible(fp)
                                    ));
                                }
                                Ok(out)
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos secret issue-ref",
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
                            |rep| {
                                let confirmed_ref = req_str(&rep.data, "ref_id")?;
                                let rem = req_i64(&rep.data, "remaining_uses")?;
                                Ok(format!(
                                    "credential-ref issued ref={} client={} secret={} uses={rem}\n",
                                    visible(confirmed_ref),
                                    visible(client_id),
                                    visible(secret_id)
                                ))
                            },
                        )
                    }
                    "sign" => {
                        let [ref_id, client_id, destination, payload_digest] = sargs else {
                            stderr.push_str(
                                "usage: fos secret sign <ref_id> <client_id> <destination> <payload_digest> [--json]\n",
                            );
                            return 2;
                        };
                        self.call_hosted_plane_checked(
                            "fos secret sign",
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
                            |rep| {
                                let ver = req_i64(&rep.data, "secret_version")?;
                                let sig = req_str(&rep.data, "signature_hex")?;
                                Ok(format!(
                                    "signed ref={} version={ver} sig={}\n",
                                    visible(ref_id),
                                    visible(sig)
                                ))
                            },
                        )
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
                        let value = match self.secret(
                            "fos secret rotate",
                            "new value",
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        // Whoever types this means the version that is there now.
                        if version.is_none() {
                            // The approval and dry-run apply to the rotation alone, not the lookup.
                            let approval = self.approval.take();
                            let dry_run = self.dry_run.take();
                            let listed = self.call_hosted_plane_defer(
                                &actor,
                                "secret.list",
                                JsonVal::obj(vec![]),
                                want_json,
                                stdout,
                                stderr,
                            );
                            self.approval = approval;
                            self.dry_run = dry_run;
                            let listed = match listed {
                                Ok(rep) => rep.data,
                                Err(c) => return c,
                            };
                            let rows = match req_arr(&listed, "secrets") {
                                Ok(rows) => rows,
                                Err(f) => {
                                    return emit_malformed_reply(
                                        "fos secret rotate",
                                        &format!("secret.list missing or invalid field `{f}`"),
                                        "none",
                                        want_json,
                                        stdout,
                                        stderr,
                                    );
                                }
                            };
                            let mut matched_version: Option<u64> = None;
                            for row in rows {
                                let row_id = match req_str(row, "secret_id") {
                                    Ok(id) => id,
                                    Err(f) => {
                                        return emit_malformed_reply(
                                            "fos secret rotate",
                                            &format!("secret.list missing or invalid field `{f}`"),
                                            "none",
                                            want_json,
                                            stdout,
                                            stderr,
                                        );
                                    }
                                };
                                let Some(row_ver) = req_i64(row, "version")
                                    .ok()
                                    .and_then(|n| u64::try_from(n).ok())
                                else {
                                    return emit_malformed_reply(
                                        "fos secret rotate",
                                        "secret.list missing or invalid field `version`",
                                        "none",
                                        want_json,
                                        stdout,
                                        stderr,
                                    );
                                };
                                if row_id == secret_id.as_str() {
                                    matched_version = Some(row_ver);
                                }
                            }
                            version = matched_version;
                        }
                        let version = JsonVal::wide(version.unwrap_or(0));
                        self.call_hosted_plane_checked(
                            "fos secret rotate",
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
                            |rep| {
                                let ver = req_i64(&rep.data, "version")?;
                                if !req_bool(&rep.data, "rotated")? {
                                    return Err("rotated".to_string());
                                }
                                Ok(format!(
                                    "secret rotated id={} version={ver}\n",
                                    visible(secret_id)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos secret revoke",
                            &actor,
                            "secret.revoke",
                            JsonVal::obj(vec![("secret_id", JsonVal::s(secret_id))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let id = req_str(&rep.data, "secret_id")?;
                                if !req_bool(&rep.data, "revoked")? {
                                    return Err("revoked".to_string());
                                }
                                Ok(format!("secret revoked id={}\n", visible(id)))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos secret export-raw",
                            &actor,
                            "secret.export-raw",
                            JsonVal::obj(vec![("secret_id", JsonVal::s(secret_id))]),
                            want_json,
                            stdout,
                            stderr,
                            |_| Err("unexpected ok:true on always-refused secret.export-raw".into()),
                        )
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
                self.call_hosted_plane_checked(
                    "fos confinement",
                    "operator",
                    "plane.confinement",
                    JsonVal::obj(vec![]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let os = req_str(&rep.data, "os")?;
                        let lvl = req_str(&rep.data, "achieved_level")?;
                        let kf = req_bool(&rep.data, "kernel_fencing")?;
                        Ok(format!(
                            "confinement os={} level={} kernel_fencing={kf}\n",
                            visible(os),
                            visible(lvl)
                        ))
                    },
                )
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
                        self.call_hosted_plane_checked(
                            "fos config get",
                            "operator",
                            "config.get",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let rev = req_i64(&rep.data, "revision")?;
                                let head = req_str(&rep.data, "authority_head")?;
                                let entries = req_arr(&rep.data, "entries")?;
                                let mut out =
                                    format!("config revision={rev} head={}\n", visible(head));
                                for e in entries {
                                    let k = req_str(e, "key")?;
                                    let owner = req_str(e, "owner")?;
                                    let v_str = match e.get("value") {
                                        Some(JsonVal::Str(s)) => s.clone(),
                                        Some(JsonVal::Int(n)) => n.to_string(),
                                        Some(JsonVal::Bool(b)) => b.to_string(),
                                        Some(JsonVal::Null) => "-".to_string(),
                                        _ => return Err("value".to_string()),
                                    };
                                    out.push_str(&format!(
                                        "{}={} owner={}\n",
                                        visible(k),
                                        visible(&v_str),
                                        visible(owner)
                                    ));
                                }
                                Ok(out)
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos config set",
                            &actor,
                            "config.commit",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let rev = req_i64(&rep.data, "revision")?;
                                let head = req_str(&rep.data, "new_head")?;
                                Ok(format!(
                                    "config committed revision={rev} head={}\n",
                                    visible(head)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos config rollback",
                            &actor,
                            "config.rollback",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let rev = req_i64(&rep.data, "revision")?;
                                let restored_from = req_i64(&rep.data, "restored_from")?;
                                let head = req_str(&rep.data, "new_head")?;
                                Ok(format!(
                                    "config rolled-back revision={rev} restored_from={restored_from} head={}\n",
                                    visible(head)
                                ))
                            },
                        )
                    }
                    "trial-start" => {
                        if cargs.len() < 3 {
                            stderr.push_str(
                                "usage: fos config trial-start <trial_id> <key> <val> --expected-head <head> [--window-ms <ms>] [--actor <p>] [--json]\n",
                            );
                            return 2;
                        }
                        let trial_id = &cargs[0];
                        let key = &cargs[1];
                        let val = &cargs[2];
                        let mut expected_head: Option<String> = None;
                        let mut window_ms: u64 = 60_000;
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
                                "--window-ms" => {
                                    i += 1;
                                    let Some(v) = cargs.get(i).and_then(|s| s.parse::<u64>().ok())
                                    else {
                                        stderr.push_str(
                                            "fos config trial-start: --window-ms requires integer\n",
                                        );
                                        return 2;
                                    };
                                    window_ms = v;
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
                        self.call_hosted_plane_checked(
                            "fos config trial-start",
                            &actor,
                            "config.trial.start",
                            JsonVal::obj(vec![
                                ("trial_id", JsonVal::s(trial_id)),
                                ("expected_head", JsonVal::s(&exp_head)),
                                ("window_ms", JsonVal::wide(window_ms)),
                                ("coerce_strings", JsonVal::Bool(true)),
                                ("changes", changes_obj),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let rev = req_i64(&rep.data, "trial_revision")?;
                                let deadline_ms = req_i64(&rep.data, "deadline_ms")?;
                                Ok(format!(
                                    "config trial started id={} revision={rev} deadline_ms={deadline_ms}\n",
                                    visible(trial_id)
                                ))
                            },
                        )
                    }
                    "trial-eval" => {
                        let mut saw_confirm = false;
                        let mut saw_withhold = false;
                        let mut actor = String::from("operator");
                        let mut i = 0;
                        while i < cargs.len() {
                            match cargs[i].as_str() {
                                "--confirm" => saw_confirm = true,
                                "--withhold" => saw_withhold = true,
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
                                        "fos config trial-eval: unknown option `{other}` (usage: fos config trial-eval [--confirm|--withhold] [--actor <p>] [--json])\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        if saw_confirm && saw_withhold {
                            return emit_fos_usage_error(
                                "fos config trial-eval: cannot specify both `--confirm` and `--withhold`",
                                Some(
                                    "usage: fos config trial-eval [--confirm|--withhold] [--actor <p>] [--require-approval <op>] [--dry-run] [--json]",
                                ),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                        let health = saw_confirm;
                        self.call_hosted_plane_checked(
                            "fos config trial-eval",
                            &actor,
                            "config.trial.eval",
                            JsonVal::obj(vec![("health_credited", JsonVal::Bool(health))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let outc = req_str(&rep.data, "outcome")?;
                                if !matches!(outc, "pending" | "confirmed" | "reverted") {
                                    return Err("outcome".to_string());
                                }
                                let rev = req_i64(&rep.data, "revision")?;
                                Ok(format!("config trial outcome={outc} revision={rev}\n"))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos config views",
                            "operator",
                            "config.views",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let rev = req_i64(&rep.data, "revision")?;
                                let dig = req_str(&rep.data, "views_digest")?;
                                let z = if zone.is_some() {
                                    req_str(&rep.data, "synced_zone")?
                                } else {
                                    opt_str(&rep.data, "synced_zone")?.unwrap_or("-")
                                };
                                Ok(format!(
                                    "config views revision={rev} synced_zone={} digest={}\n",
                                    visible(z),
                                    visible(dig)
                                ))
                            },
                        )
                    }
                    "import-view" => {
                        if cargs.len() < 2 {
                            stderr.push_str(
                                "usage: fos config import-view <view_name> <contents> [--json]\n",
                            );
                            return 2;
                        }
                        self.call_hosted_plane_checked(
                            "fos config import-view",
                            "operator",
                            "config.import-view",
                            JsonVal::obj(vec![
                                ("view", JsonVal::s(&cargs[0])),
                                ("contents", JsonVal::s(&cargs[1])),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |_| {
                                Err("unexpected ok:true on always-refused config.import-view"
                                    .into())
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos audit record",
                            target_p,
                            "audit.record",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let seq = req_i64(&rep.data, "seq")?;
                                let root = req_str(&rep.data, "merkle_root")?;
                                let short = prefix_utf8(root, 16);
                                Ok(format!(
                                    "audit recorded seq={seq} principal={} kind={} merkle={}\n",
                                    visible(target_p),
                                    visible(kind),
                                    visible(short)
                                ))
                            },
                        )
                    }
                    "checkpoint" => {
                        let full = match aargs {
                            [] => false,
                            [only] if only == "--full" => true,
                            _ => {
                                stderr.push_str("usage: fos audit checkpoint [--full] [--json]\n");
                                return 2;
                            }
                        };
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_checked(
                                "fos audit checkpoint",
                                "operator",
                                "audit.checkpoint",
                                JsonVal::obj(vec![]),
                                want_json,
                                out,
                                err,
                                |rep| {
                                    let s0 = req_i64(&rep.data, "start_seq")?;
                                    let s1 = req_i64(&rep.data, "end_seq")?;
                                    let root = req_str(&rep.data, "merkle_root")?;
                                    let ret = req_arr(&rep.data, "retired_handles")?.len();
                                    let short = prefix_utf8(root, 16);
                                    Ok(format!(
                                        "audit checkpoint seq={s0}..{s1} merkle={} retired={ret}\n",
                                        visible(short)
                                    ))
                                },
                            )
                        };
                        if !full {
                            return ask(self, stdout, stderr);
                        }
                        self.at_a_terminal(
                            "operator",
                            want_json,
                            stdout,
                            stderr,
                            |sh, _, out, err| ask(sh, out, err),
                        )
                    }
                    "use-cert" => {
                        let Some(root_p) = aargs.first() else {
                            stderr.push_str(
                                "usage: fos audit use-cert <root_principal> [--allow-sink <url>]... [--full] [--json]\n",
                            );
                            return 2;
                        };
                        let mut sinks: Vec<JsonVal> = Vec::new();
                        let mut full = false;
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
                                "--full" if !full => {
                                    full = true;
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
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_outcome(
                                "fos audit use-cert",
                                "operator",
                                "audit.cert.use",
                                JsonVal::obj(vec![
                                    ("root_principal", JsonVal::s(root_p)),
                                    ("allowed_sinks", JsonVal::Arr(sinks)),
                                ]),
                                want_json,
                                out,
                                err,
                                |rep| {
                                    let parsed: Result<(i32, String), String> = (|| {
                                        let v = req_str(&rep.data, "verdict")?;
                                        let exit_code = match v {
                                            "Verified" => 0,
                                            "Refuted" => FINDINGS,
                                            "Withheld" => UNSUPPORTED,
                                            _ => return Err("verdict".to_string()),
                                        };
                                        let cnt = req_i64(&rep.data, "receipt_count")?;
                                        let reason = match rep.data.get("reason") {
                                            Some(JsonVal::Str(s)) => s.as_str(),
                                            Some(JsonVal::Null) if v == "Verified" => "-",
                                            _ => return Err("reason".to_string()),
                                        };
                                        let covers = format_audit_covers(&rep.data)?;
                                        let mut text = format!(
                                            "audit use-cert principal={} verdict={v} receipts={cnt} reason={} covers={covers}\n",
                                            visible(root_p),
                                            visible(reason)
                                        );
                                        if !full
                                            && v == "Withheld"
                                            && reason == "work_of_others_can_be_hidden"
                                        {
                                            text.push_str(
                                                "A person at a terminal can run this with --full to check another principal.\n",
                                            );
                                        }
                                        Ok((exit_code, text))
                                    })();
                                    match parsed {
                                        Ok((0, text)) => CheckedOutcome::Ok(text),
                                        Ok((code, text)) => CheckedOutcome::WithExit { code, text },
                                        Err(field) => CheckedOutcome::Malformed(field),
                                    }
                                },
                            )
                        };
                        if !full {
                            return ask(self, stdout, stderr);
                        }
                        self.at_a_terminal(
                            "operator",
                            want_json,
                            stdout,
                            stderr,
                            |sh, _, out, err| ask(sh, out, err),
                        )
                    }
                    "non-use-cert" => {
                        let (root_p, subtree, full) = match aargs {
                            [root_p, subtree] => (root_p, subtree, false),
                            [root_p, subtree, only] if only == "--full" => (root_p, subtree, true),
                            _ => {
                                stderr.push_str(
                                    "usage: fos audit non-use-cert <root_principal> <protected_subtree> [--full] [--json]\n",
                                );
                                return 2;
                            }
                        };
                        let fields = vec![
                            ("root_principal", JsonVal::s(root_p)),
                            ("protected_subtree", JsonVal::s(subtree)),
                        ];
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_outcome(
                                "fos audit non-use-cert",
                                "operator",
                                "audit.cert.non-use",
                                JsonVal::obj(fields),
                                want_json,
                                out,
                                err,
                                |rep| {
                                    let parsed: Result<(i32, String), String> = (|| {
                                        let v = req_str(&rep.data, "verdict")?;
                                        let exit_code = match v {
                                            "Verified" => 0,
                                            "Refuted" => FINDINGS,
                                            "Withheld" => UNSUPPORTED,
                                            _ => return Err("verdict".to_string()),
                                        };
                                        let cnt = req_i64(&rep.data, "receipt_count")?;
                                        let reason = match rep.data.get("reason") {
                                            Some(JsonVal::Str(s)) => s.as_str(),
                                            Some(JsonVal::Null) if v == "Verified" => "-",
                                            _ => return Err("reason".to_string()),
                                        };
                                        let covers = format_audit_covers(&rep.data)?;
                                        let mut text = format!(
                                            "audit non-use-cert principal={} subtree={} verdict={v} receipts={cnt} reason={} covers={covers}\n",
                                            visible(root_p),
                                            visible(subtree),
                                            visible(reason)
                                        );
                                        if !full
                                            && v == "Withheld"
                                            && reason == "work_of_others_can_be_hidden"
                                        {
                                            text.push_str(
                                                "A person at a terminal can run this with --full to check another principal.\n",
                                            );
                                        }
                                        Ok((exit_code, text))
                                    })();
                                    match parsed {
                                        Ok((0, text)) => CheckedOutcome::Ok(text),
                                        Ok((code, text)) => CheckedOutcome::WithExit { code, text },
                                        Err(field) => CheckedOutcome::Malformed(field),
                                    }
                                },
                            )
                        };
                        if !full {
                            return ask(self, stdout, stderr);
                        }
                        self.at_a_terminal(
                            "operator",
                            want_json,
                            stdout,
                            stderr,
                            |sh, _, out, err| ask(sh, out, err),
                        )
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
                    "list" => self.call_hosted_plane_checked(
                        "fos crash list",
                        "operator",
                        "crash.list",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            let cnt = req_i64(&rep.data, "count")?;
                            let harv = req_i64(&rep.data, "harvested_count")?;
                            let unlocked = req_bool(&rep.data, "vault_unlocked")?;
                            let egress = req_i64(&rep.data, "external_egress_bytes")?;
                            let arr = req_arr(&rep.data, "crashes")?;
                            let mut out = format!(
                                "crashes count={cnt} harvested={harv} vault_unlocked={unlocked} egress={egress}\n"
                            );
                            for c in arr {
                                let id = req_str(c, "crash_id")?;
                                let kind = req_str(c, "kind")?;
                                let comp = req_str(c, "component")?;
                                let trap = req_str(c, "trap_or_signal")?;
                                out.push_str(&format!(
                                    "{} kind={} component={} trap={}\n",
                                    visible(id),
                                    visible(kind),
                                    visible(comp),
                                    visible(trap)
                                ));
                            }
                            Ok(out)
                        },
                    ),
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
                        self.call_hosted_plane_checked(
                            "fos crash view",
                            "operator",
                            "crash.view",
                            JsonVal::obj(vec![
                                ("crash_id", JsonVal::s(crash_id)),
                                ("clearance", JsonVal::s(&clearance)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let comp = req_str(&rep.data, "component")?;
                                let trap = req_str(&rep.data, "trap_or_signal")?;
                                let rid = opt_i64(&rep.data, "region_id")?
                                    .map_or_else(|| "-".to_string(), |v| v.to_string());
                                let fcnt = match rep.data.get("backtrace_state") {
                                    Some(JsonVal::Str(state)) => state.clone(),
                                    None => match rep.data.get("symbolized_frames") {
                                        Some(JsonVal::Arr(a)) => a.len().to_string(),
                                        None if rep
                                            .data
                                            .get("boot_slot")
                                            .and_then(JsonVal::as_str)
                                            .is_some() =>
                                        {
                                            "-".to_string()
                                        }
                                        Some(_) => return Err("symbolized_frames".to_string()),
                                        None => return Err("backtrace_state".to_string()),
                                    },
                                    Some(_) => return Err("backtrace_state".to_string()),
                                };
                                Ok(format!(
                                    "crash {} clearance={} component={} trap={} region={rid} frames={}\n",
                                    visible(crash_id),
                                    visible(&clearance),
                                    visible(comp),
                                    visible(trap),
                                    visible(&fcnt)
                                ))
                            },
                        )
                    }
                    "seal-core" => {
                        let Some((crash_id, more)) = crargs.split_first() else {
                            stderr.push_str(
                                "usage: fos crash seal-core <crash_id> [--require-approval <op_id>] [--dry-run] [--json]. Choose a captured ID from fos crash list.\n",
                            );
                            return 2;
                        };
                        if !more.is_empty() {
                            return secret_as_word("fos crash seal-core <crash_id>", stderr);
                        }
                        let vault_key = match self.secret(
                            "fos crash seal-core",
                            "vault key",
                            want_json,
                            stdout,
                            stderr,
                        ) {
                                Ok(secret) => secret,
                                Err(code) => return code,
                            };
                        self.call_hosted_plane_outcome(
                            "fos crash seal-core",
                            "operator",
                            "crash.seal-core",
                            JsonVal::obj(vec![
                                ("crash_id", JsonVal::s(crash_id)),
                                ("vault_key", JsonVal::s(&vault_key)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let parsed: Result<(bool, String), String> = (|| {
                                    let bytes = req_i64(&rep.data, "ciphertext_bytes")?;
                                    let absent = req_bool(&rep.data, "plaintext_absent_in_blob")?;
                                    let egress = req_i64(&rep.data, "external_egress_bytes")?;
                                    Ok((
                                        absent,
                                        format!(
                                            "crash sealed id={} bytes={bytes} plaintext_absent={absent} egress={egress}\n",
                                            visible(crash_id)
                                        ),
                                    ))
                                })();
                                match parsed {
                                    Ok((true, text)) => CheckedOutcome::Ok(text),
                                    Ok((false, text)) => CheckedOutcome::WithExit {
                                        code: INTEGRITY,
                                        text,
                                    },
                                    Err(field) => CheckedOutcome::Malformed(field),
                                }
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos crash harvest",
                            "operator",
                            "crash.harvest",
                            JsonVal::obj(vec![
                                ("active_slot", JsonVal::s(&slot)),
                                ("replay_last", JsonVal::Bool(replay)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let id = req_str(&rep.data, "crash_id")?;
                                let active_slot = req_str(&rep.data, "active_slot")?;
                                let total = req_i64(&rep.data, "harvested_count")?;
                                let egress = req_i64(&rep.data, "external_egress_bytes")?;
                                Ok(format!(
                                    "crash harvested id={} slot={} total={total} egress={egress}\n",
                                    visible(id),
                                    visible(active_slot)
                                ))
                            },
                        )
                    }
                    "unlock-vault" => {
                        if !crargs.is_empty() {
                            return secret_as_word("fos crash unlock-vault", stderr);
                        }
                        let key = match self.secret(
                            "fos crash unlock-vault",
                            "vault key",
                            want_json,
                            stdout,
                            stderr,
                        ) {
                            Ok(secret) => secret,
                            Err(code) => return code,
                        };
                        self.call_hosted_plane_checked(
                            "fos crash unlock-vault",
                            "operator",
                            "crash.unlock-vault",
                            JsonVal::obj(vec![("vault_key", JsonVal::s(&key))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                if !req_bool(&rep.data, "vault_unlocked")? {
                                    return Err("vault_unlocked".to_string());
                                }
                                let egress = req_i64(&rep.data, "external_egress_bytes")?;
                                Ok(format!("crash vault unlocked=true egress={egress}\n"))
                            },
                        )
                    }
                    "lock-vault" => self.call_hosted_plane_checked(
                        "fos crash lock-vault",
                        "operator",
                        "crash.unlock-vault",
                        JsonVal::obj(vec![("lock", JsonVal::Bool(true))]),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            if req_bool(&rep.data, "vault_unlocked")? {
                                return Err("vault_unlocked".to_string());
                            }
                            let egress = req_i64(&rep.data, "external_egress_bytes")?;
                            Ok(format!("crash vault unlocked=false egress={egress}\n"))
                        },
                    ),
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
                            let key = match self.secret(
                                "fos crash open-harvest",
                                "vault key",
                                want_json,
                                stdout,
                                stderr,
                            ) {
                                    Ok(secret) => secret,
                                    Err(code) => return code,
                                };
                            fields.push(("key", JsonVal::s(&key)));
                        }
                        self.call_hosted_plane_checked(
                            "fos crash open-harvest",
                            "operator",
                            "crash.open-harvest",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let comp = req_str(&rep.data, "component")?;
                                let trap = req_str(&rep.data, "trap_or_signal")?;
                                let rid = opt_i64(&rep.data, "region_id")?
                                    .map_or_else(|| "-".to_string(), |v| v.to_string());
                                Ok(format!(
                                    "crash opened id={} clearance={} component={} trap={} region={rid}\n",
                                    visible(crash_id),
                                    visible(&clearance),
                                    visible(comp),
                                    visible(trap)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos graph add-node",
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
                            |rep| {
                                let cut = req_i64(&rep.data, "cut_generation")?;
                                Ok(format!(
                                    "graph node added id={} scope={} cut={cut}\n",
                                    visible(id),
                                    visible(scope)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos graph add-edge",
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
                            |rep| {
                                let cut = req_i64(&rep.data, "cut_generation")?;
                                Ok(format!(
                                    "graph edge added {}->{} kind={} scope={} cut={cut}\n",
                                    visible(from),
                                    visible(to),
                                    visible(kind),
                                    visible(scope)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_outcome(
                            "fos graph query",
                            "operator",
                            "graph.query",
                            JsonVal::obj(vec![
                                ("root", JsonVal::s(root)),
                                ("scopes", JsonVal::Arr(scopes)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let parsed: Result<(bool, String), String> = (|| {
                                    let ncnt = req_arr(&rep.data, "reachable_nodes")?.len();
                                    let ecnt = req_arr(&rep.data, "reachable_edges")?.len();
                                    let fuel = req_i64(&rep.data, "fuel_units")?;
                                    let req = req_bool(&rep.data, "reference_equivalent")?;
                                    let dig = req_str(&rep.data, "digest")?;
                                    let short = prefix_utf8(dig, 16);
                                    Ok((
                                        req,
                                        format!(
                                            "graph query root={} nodes={ncnt} edges={ecnt} fuel={fuel} ref_eq={req} digest={}\n",
                                            visible(root),
                                            visible(short)
                                        ),
                                    ))
                                })();
                                match parsed {
                                    Ok((true, text)) => CheckedOutcome::Ok(text),
                                    Ok((false, text)) => CheckedOutcome::WithExit {
                                        code: INTEGRITY,
                                        text,
                                    },
                                    Err(field) => CheckedOutcome::Malformed(field),
                                }
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos identity enroll",
                            "operator",
                            "identity.enroll",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let ep = req_i64(&rep.data, "auth_epoch")?;
                                Ok(format!(
                                    "identity enrolled id={} epoch={ep}\n",
                                    visible(enroll_id)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos identity password-login",
                            user,
                            "identity.password-login",
                            JsonVal::obj(vec![("username", JsonVal::s(user))]),
                            want_json,
                            stdout,
                            stderr,
                            |_| {
                                Err(
                                    "unexpected ok:true on always-refused identity.password-login"
                                        .into(),
                                )
                            },
                        )
                    }
                    "may-approve" => {
                        let Some(kid) = idargs.first() else {
                            stderr.push_str("usage: fos identity may-approve <key_id> [--json]\n");
                            return 2;
                        };
                        self.call_hosted_plane_checked(
                            "fos identity may-approve",
                            "operator",
                            "identity.may-approve",
                            JsonVal::obj(vec![("key_id", JsonVal::s(kid))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let permitted = req_bool(&rep.data, "approval_permitted")?;
                                if !permitted {
                                    return Err("approval_permitted".to_string());
                                }
                                Ok(format!("key {} may approve\n", visible(kid)))
                            },
                        )
                    }
                    "delegate" => {
                        if idargs.len() < 4 {
                            stderr.push_str(
                                "usage: fos identity delegate <delegator_key> <new_key> <agent_principal> <pubkey_fp> [--json]\n",
                            );
                            return 2;
                        }
                        self.call_hosted_plane_checked(
                            "fos identity delegate",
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
                            |rep| {
                                let key = req_str(&rep.data, "key_id")?;
                                let ag = req_str(&rep.data, "agent_principal")?;
                                let _ep = req_i64(&rep.data, "auth_epoch")?;
                                Ok(format!(
                                    "identity delegated key={} agent={}\n",
                                    visible(key),
                                    visible(ag)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos identity revoke",
                            &actor,
                            "identity.revoke",
                            JsonVal::obj(vec![("key_id", JsonVal::s(kid))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                if !req_bool(&rep.data, "revoked")? {
                                    return Err("revoked".to_string());
                                }
                                let ep = req_i64(&rep.data, "auth_epoch")?;
                                Ok(format!(
                                    "identity revoked key={} epoch={ep}\n",
                                    visible(kid)
                                ))
                            },
                        )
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
                        let ask = |sh: &mut Self, out: &mut String, err: &mut String| {
                            sh.call_hosted_plane_checked(
                                "fos identity auth",
                                "operator",
                                "identity.auth",
                                JsonVal::obj(fields),
                                want_json,
                                out,
                                err,
                                |rep| {
                                    let sid = req_str(&rep.data, "session_id")?;
                                    let ep = req_i64(&rep.data, "auth_epoch")?;
                                    Ok(format!(
                                        "identity authenticated session={} key={} epoch={ep}\n",
                                        visible(sid),
                                        visible(kid)
                                    ))
                                },
                            )
                        };
                        if transport == "local-console" {
                            self.at_a_terminal(
                                "operator",
                                want_json,
                                stdout,
                                stderr,
                                |sh, _, out, err| ask(sh, out, err),
                            )
                        } else {
                            ask(self, stdout, stderr)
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
                        self.call_hosted_plane_checked(
                            "fos identity bind-agent",
                            "operator",
                            "identity.bind-agent",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let sid = req_str(&rep.data, "session_id")?;
                                Ok(format!(
                                    "agent session bound session={} key={} declared_model={}\n",
                                    visible(sid),
                                    visible(kid),
                                    visible(declared)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_outcome(
                            "fos anchor as-of",
                            "operator",
                            "anchor.as-of",
                            JsonVal::obj(vec![
                                ("cut_seq", JsonVal::wide(cut_seq)),
                                ("table", JsonVal::s(&table)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let outc = match req_str(&rep.data, "outcome") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                match outc {
                                    "Verified" => {
                                        let parsed: Result<String, String> = (|| {
                                            let rep_cut = req_i64(&rep.data, "cut_seq")?;
                                            let rep_table = req_str(&rep.data, "table")?;
                                            let cut_hash = req_str(&rep.data, "cut_hash")?;
                                            let result_hash = req_str(&rep.data, "result_hash")?;
                                            Ok(format!(
                                                "anchor as-of cut={rep_cut} table={} outcome=Verified cut_hash={} result_hash={}\n",
                                                visible(rep_table),
                                                visible(prefix_utf8(cut_hash, 16)),
                                                visible(prefix_utf8(result_hash, 16)),
                                            ))
                                        })();
                                        match parsed {
                                            Ok(text) => CheckedOutcome::Ok(text),
                                            Err(field) => CheckedOutcome::Malformed(field),
                                        }
                                    }
                                    "Unknown" => {
                                        let rkind = match req_str(&rep.data, "reason_kind") {
                                            Ok(v) => v,
                                            Err(f) => return CheckedOutcome::Malformed(f),
                                        };
                                        let exit_code = match rkind {
                                            "UncapturedLiveTable" => UNSUPPORTED,
                                            "HistoryTruncated" | "FutureCut" => NOT_FOUND,
                                            "LogEndUnsettled" => UNAVAILABLE,
                                            _ => {
                                                return CheckedOutcome::Malformed(
                                                    "reason_kind".to_string(),
                                                );
                                            }
                                        };
                                        let detail = match opt_str(&rep.data, "detail") {
                                            Ok(d) => d,
                                            Err(f) => return CheckedOutcome::Malformed(f),
                                        };
                                        let safe_table = visible(&table);
                                        let text = match detail {
                                            Some(d) => format!(
                                                "anchor as-of cut={cut_seq} table={safe_table} outcome=Unknown reason_kind={rkind} detail={}\n",
                                                visible(d)
                                            ),
                                            None => format!(
                                                "anchor as-of cut={cut_seq} table={safe_table} outcome=Unknown reason_kind={rkind}\n"
                                            ),
                                        };
                                        CheckedOutcome::WithExit {
                                            code: exit_code,
                                            text,
                                        }
                                    }
                                    _ => CheckedOutcome::Malformed("outcome".to_string()),
                                }
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos anchor capture",
                            "operator",
                            "anchor.capture",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let c = req_i64(&rep.data, "cut_seq")?;
                                let dig = req_str(&rep.data, "anchor_digest")?;
                                let short = prefix_utf8(dig, 16);
                                Ok(format!(
                                    "anchor captured id={} cut={c} digest={}\n",
                                    visible(aid),
                                    visible(short)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_outcome(
                            "fos anchor verify",
                            "operator",
                            "anchor.verify",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let v = match req_bool(&rep.data, "verified") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                let outcome = match opt_str(&rep.data, "outcome") {
                                    Ok(o) => o,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                let detail = match opt_str(&rep.data, "detail") {
                                    Ok(d) => d,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                match outcome {
                                    Some("Unknown") => {
                                        if v {
                                            return CheckedOutcome::Malformed(
                                                "verified".to_string(),
                                            );
                                        }
                                        let safe_aid = visible(aid);
                                        let text = match detail {
                                            Some(d) => format!(
                                                "anchor verify id={safe_aid} outcome=Unknown detail={}\n",
                                                visible(d)
                                            ),
                                            None => format!(
                                                "anchor verify id={safe_aid} outcome=Unknown\n"
                                            ),
                                        };
                                        return CheckedOutcome::WithExit {
                                            code: UNAVAILABLE,
                                            text,
                                        };
                                    }
                                    None | Some("Verified") => {}
                                    Some(_) => {
                                        return CheckedOutcome::Malformed("outcome".to_string());
                                    }
                                }
                                if !v {
                                    let message = match detail {
                                        Some(d) => format!(
                                            "fos anchor verify: anchor `{aid}` verification failed detail={d}"
                                        ),
                                        None => format!(
                                            "fos anchor verify: anchor `{aid}` verification failed"
                                        ),
                                    };
                                    return CheckedOutcome::Refused {
                                        code: "ANCHOR_VERIFY_FAILED",
                                        class: "integrity",
                                        message,
                                    };
                                }
                                CheckedOutcome::Ok(format!(
                                    "anchor verified id={} ok=true\n",
                                    visible(aid)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_outcome(
                            "fos anchor export-verify",
                            "operator",
                            "anchor.export-verify",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let p = match req_i64(&rep.data, "prefix_seq") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                let det = match req_bool(&rep.data, "deterministic_bytes") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                let offline = match req_bool(&rep.data, "offline_verified") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                let rest_ok = match req_bool(&rep.data, "fresh_restore_matches") {
                                    Ok(v) => v,
                                    Err(f) => return CheckedOutcome::Malformed(f),
                                };
                                if !det || !offline || !rest_ok {
                                    return CheckedOutcome::Refused {
                                        code: "EXPORT_VERIFY_FAILED",
                                        class: "integrity",
                                        message: format!(
                                            "fos anchor export-verify: verification failed (prefix_seq={p} deterministic_bytes={det} offline_verified={offline} fresh_restore_matches={rest_ok})"
                                        ),
                                    };
                                }
                                CheckedOutcome::Ok(format!(
                                    "export verified prefix_seq={p} deterministic={det} restore_matches={rest_ok}\n"
                                ))
                            },
                        )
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
                        "usage: fos exposure <status|grant|reserve|cancel|reconcile> [args...] [--json]\n",
                    );
                    return 2;
                };
                match action.as_str() {
                    "status" => self.call_hosted_plane_outcome(
                        "fos exposure status",
                        "operator",
                        "exposure.status",
                        JsonVal::obj(vec![]),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            let parsed: Result<(bool, String), String> = (|| {
                                let avail = req_i64(&rep.data, "available")?;
                                let spent = req_i64(&rep.data, "spent")?;
                                let uns = req_i64(&rep.data, "unsettled_exposure_total")?;
                                let cons = req_bool(&rep.data, "conserved")?;
                                let seq = req_i64(&rep.data, "live_capture_seq")?;
                                Ok((
                                    cons,
                                    format!(
                                        "exposure available={avail} spent={spent} unsettled={uns} conserved={cons} capture_seq={seq}\n"
                                    ),
                                ))
                            })();
                            match parsed {
                                Ok((true, text)) => CheckedOutcome::Ok(text),
                                Ok((false, text)) => CheckedOutcome::WithExit {
                                    code: INTEGRITY,
                                    text,
                                },
                                Err(field) => CheckedOutcome::Malformed(field),
                            }
                        },
                    ),
                    "grant" => {
                        let Some(amt_s) = eargs.first() else {
                            stderr.push_str(
                                "usage: fos exposure grant <amount> [--actor <p>] [--require-approval <op_id>] [--dry-run] [--json]\n",
                            );
                            return 2;
                        };
                        let Ok(amount) = amt_s.parse::<u64>() else {
                            stderr.push_str("fos exposure grant: amount must be integer\n");
                            return 2;
                        };
                        let mut actor = String::from("operator");
                        let mut i = 1;
                        while i < eargs.len() {
                            match eargs[i].as_str() {
                                "--actor" => {
                                    i += 1;
                                    let Some(v) = eargs.get(i).filter(|s| !s.is_empty()) else {
                                        stderr.push_str(
                                            "fos exposure grant: --actor requires value\n",
                                        );
                                        return 2;
                                    };
                                    actor = v.clone();
                                }
                                other => {
                                    stderr.push_str(&format!(
                                        "fos exposure grant: unknown option `{other}`\n"
                                    ));
                                    return 2;
                                }
                            }
                            i += 1;
                        }
                        let fields = vec![("amount", JsonVal::wide(amount))];
                        self.call_hosted_plane_outcome(
                            "fos exposure grant",
                            &actor,
                            "exposure.grant",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let parsed: Result<(bool, String), String> = (|| {
                                    let granted = req_i64(&rep.data, "amount")?;
                                    let total = req_i64(&rep.data, "total_grant")?;
                                    let avail = req_i64(&rep.data, "available")?;
                                    let cons = req_bool(&rep.data, "conserved")?;
                                    let seq = req_i64(&rep.data, "live_capture_seq")?;
                                    Ok((
                                        cons,
                                        format!(
                                            "exposure granted amount={granted} total_grant={total} available={avail} conserved={cons} capture_seq={seq}\n"
                                        ),
                                    ))
                                })();
                                match parsed {
                                    Ok((true, text)) => CheckedOutcome::Ok(text),
                                    Ok((false, text)) => CheckedOutcome::WithExit {
                                        code: INTEGRITY,
                                        text,
                                    },
                                    Err(field) => CheckedOutcome::Malformed(field),
                                }
                            },
                        )
                    }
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
                        self.call_hosted_plane_checked(
                            "fos exposure reserve",
                            "operator",
                            "exposure.reserve",
                            JsonVal::obj(vec![
                                ("res_id", JsonVal::s(&eargs[0])),
                                ("max_exposure", JsonVal::wide(max_exp)),
                            ]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let avail = req_i64(&rep.data, "available")?;
                                Ok(format!(
                                    "exposure reserved id={} max={max_exp} available={avail}\n",
                                    visible(&eargs[0])
                                ))
                            },
                        )
                    }
                    "cancel" => {
                        let Some(rid) = eargs.first() else {
                            stderr.push_str("usage: fos exposure cancel <res_id> [--json]\n");
                            return 2;
                        };
                        self.call_hosted_plane_checked(
                            "fos exposure cancel",
                            "operator",
                            "exposure.cancel",
                            JsonVal::obj(vec![("res_id", JsonVal::s(rid))]),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let avail = req_i64(&rep.data, "available")?;
                                Ok(format!(
                                    "exposure cancelled id={} available={avail}\n",
                                    visible(rid)
                                ))
                            },
                        )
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
                        self.call_hosted_plane_checked(
                            "fos exposure reconcile",
                            "operator",
                            "exposure.reconcile",
                            JsonVal::obj(fields),
                            want_json,
                            stdout,
                            stderr,
                            |rep| {
                                let sp = req_i64(&rep.data, "actual_spent")?;
                                let rf = req_i64(&rep.data, "refunded")?;
                                let avail = req_i64(&rep.data, "available")?;
                                Ok(format!(
                                    "exposure reconciled id={} spent={sp} refunded={rf} available={avail}\n",
                                    visible(rid)
                                ))
                            },
                        )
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
                self.call_hosted_plane_outcome(
                    "fos capsule",
                    "operator",
                    "capsule.assemble",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let wseq = match req_i64(&rep.data, "witness_seq") {
                            Ok(v) => v,
                            Err(f) => return CheckedOutcome::Malformed(f),
                        };
                        let cseq = match req_i64(&rep.data, "live_capture_seq") {
                            Ok(v) => v,
                            Err(f) => return CheckedOutcome::Malformed(f),
                        };
                        let ver = match req_bool(&rep.data, "receipt_verified") {
                            Ok(v) => v,
                            Err(f) => return CheckedOutcome::Malformed(f),
                        };
                        if !ver {
                            return CheckedOutcome::Refused {
                                code: "CAPSULE_RECEIPT_FAILED",
                                class: "findings",
                                message: format!(
                                    "fos capsule: receipt verification failed (clearance={clearance} witness_seq={wseq} capture_seq={cseq})"
                                ),
                            };
                        }
                        CheckedOutcome::Ok(format!(
                            "capsule assembled clearance={} witness_seq={wseq} capture_seq={cseq} verified=true\n",
                            visible(&clearance)
                        ))
                    },
                )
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
                self.call_hosted_plane_checked(
                    "fos discard",
                    &actor,
                    "workspace.discard",
                    JsonVal::obj(vec![("branch", JsonVal::s(branch))]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let b = req_str(&rep.data, "branch")?;
                        let _st = req_str(&rep.data, "status")?;
                        let _seq = req_i64(&rep.data, "witness_seq")?;
                        Ok(format!("fork discarded branch={}\n", visible(b)))
                    },
                )
            }
            "mail" => self.builtin_fos_mail(filtered, want_json, stdout, stderr),
            _ => unreachable!(),
        }
    }

    fn read_mail_body_from_stdin(
        &mut self,
        command: &str,
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> Result<String, i32> {
        const MAX_STDIN_MAIL_BYTES: u64 = 1024 * 1024;
        if let Some(text) = self.given.take() {
            return Ok(text);
        }
        let is_tty = self
            .stdin_is_terminal
            .unwrap_or_else(|| io::stdin().is_terminal());
        if is_tty {
            return Err(emit_fos_usage_error(
                &format!(
                    "{command}: no --body given and standard input is a terminal; pass --body <text> or pipe the body"
                ),
                None,
                want_json,
                stdout,
                stderr,
            ));
        }
        if self.commands_on_stdin {
            return Err(emit_fos_usage_error(
                &format!(
                    "{command}: no --body given and commands come on standard input; pass --body <text> or pipe/redirect the body"
                ),
                None,
                want_json,
                stdout,
                stderr,
            ));
        }
        let mut buf = Vec::new();
        match io::stdin()
            .take(MAX_STDIN_MAIL_BYTES.saturating_add(1))
            .read_to_end(&mut buf)
        {
            Ok(_) => {
                if buf.len() as u64 > MAX_STDIN_MAIL_BYTES {
                    let excess = buf.len().saturating_sub(MAX_FRAME_BYTES);
                    return Err(emit_shell_refusal(
                        "REQUEST_TOO_LARGE",
                        "usage",
                        &format!(
                            "{command}: stdin body exceeds the {MAX_FRAME_BYTES}-byte frame limit by at least {excess} bytes; nothing was sent"
                        ),
                        want_json,
                        stdout,
                        stderr,
                    ));
                }
                String::from_utf8(buf).map_err(|_| {
                    emit_fos_usage_error(
                        &format!("{command}: standard input body is not valid UTF-8"),
                        None,
                        want_json,
                        stdout,
                        stderr,
                    )
                })
            }
            Err(e) => Err(emit_fos_usage_error(
                &format!("{command}: failed reading body from standard input: {e}"),
                None,
                want_json,
                stdout,
                stderr,
            )),
        }
    }

    fn builtin_fos_mail(
        &mut self,
        filtered: &[String],
        want_json: bool,
        stdout: &mut String,
        stderr: &mut String,
    ) -> i32 {
        let Some((action, margs)) = filtered.split_first() else {
            return emit_fos_usage_error(fos_parent_usage("mail"), None, want_json, stdout, stderr);
        };
        match action.as_str() {
            "send" => {
                let usage = "usage: fos mail send <recipient> <subject> [--body <text>] [--idem <key>] [--actor <name>] [--json]";
                if margs.len() < 2 {
                    return emit_fos_usage_error(usage, None, want_json, stdout, stderr);
                }
                let recipient = &margs[0];
                let subject = &margs[1];
                if recipient.is_empty() {
                    return emit_fos_usage_error(
                        "fos mail send: recipient cannot be empty",
                        Some(usage),
                        want_json,
                        stdout,
                        stderr,
                    );
                }
                let mut body_opt: Option<String> = None;
                let mut idem_opt: Option<String> = None;
                let mut actor = String::from("operator");
                let mut explicit_actor = false;
                let mut i = 2;
                while i < margs.len() {
                    match margs[i].as_str() {
                        "--body" => {
                            i += 1;
                            let Some(v) = margs.get(i) else {
                                return emit_fos_usage_error(
                                    "fos mail send: --body requires a value",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            body_opt = Some(v.clone());
                        }
                        "--idem" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail send: --idem requires a non-empty key",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            idem_opt = Some(v.clone());
                        }
                        "--actor" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail send: --actor requires a non-empty name",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            actor = v.clone();
                            explicit_actor = true;
                        }
                        other => {
                            return emit_fos_usage_error(
                                &format!("fos mail send: unknown option `{other}`"),
                                Some(usage),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    }
                    i += 1;
                }
                let body_from_stdin = body_opt.is_none();
                let body = match body_opt {
                    Some(b) => b,
                    None => match self.read_mail_body_from_stdin(
                        "fos mail send",
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(b) => b,
                        Err(code) => return code,
                    },
                };
                let idem = idem_opt.unwrap_or_else(new_mail_idem_key);
                let retry = build_mail_retry_note(&MailRetry {
                    head: "fos mail send",
                    positionals: &[recipient.as_str(), subject.as_str()],
                    extra_opts: &[],
                    body: Some((body.as_str(), body_from_stdin)),
                    idem: idem.as_str(),
                    actor: explicit_actor.then_some(actor.as_str()),
                    want_json,
                });
                self.mail_retry_cmd = Some(retry);
                self.call_hosted_plane_checked(
                    "fos mail send",
                    &actor,
                    "mail.send",
                    JsonVal::obj(vec![
                        ("recipient", JsonVal::s(recipient)),
                        ("idempotency_key", JsonVal::s(&idem)),
                        ("subject", JsonVal::s(subject)),
                        ("body", JsonVal::s(&body)),
                    ]),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let mid = req_str(&rep.data, "message_id")?;
                        let sender = req_str(&rep.data, "sender")?;
                        let recip = req_str(&rep.data, "recipient")?;
                        let key = req_str(&rep.data, "idempotency_key")?;
                        let digest = req_str(&rep.data, "body_digest")?;
                        let delivered = req_nonneg(&rep.data, "delivered_count")?;
                        let replayed = req_bool(&rep.data, "replayed")?;
                        let acked = req_bool(&rep.data, "acked")?;
                        if delivered < 1 {
                            return Err("delivered_count".to_string());
                        }
                        if sender != actor.as_str() {
                            return Err("sender".to_string());
                        }
                        if recip != recipient.as_str() {
                            return Err("recipient".to_string());
                        }
                        if key != idem.as_str() {
                            return Err("idempotency_key".to_string());
                        }
                        let short = prefix_utf8(digest, 16);
                        Ok(format!(
                            "mail sent id={} from={} to={} key={} delivered={delivered} replayed={replayed} acked={acked} digest={}\n",
                            visible(mid),
                            visible(sender),
                            visible(recip),
                            visible(key),
                            visible(short),
                        ))
                    },
                )
            }
            "inbox" => {
                let usage = "usage: fos mail inbox [--after <n>] [--limit <n>] [--no-bodies] [--actor <name>] [--json]";
                let mut after_cursor: Option<u64> = None;
                let mut limit: Option<u32> = None;
                let mut include_bodies = true;
                let mut actor = String::from("operator");
                let mut explicit_actor = false;
                let mut i = 0;
                while i < margs.len() {
                    match margs[i].as_str() {
                        "--after" => {
                            i += 1;
                            let Some(v) = margs.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                                return emit_fos_usage_error(
                                    "fos mail inbox: --after requires a non-negative integer",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            after_cursor = Some(v);
                        }
                        "--limit" => {
                            i += 1;
                            let Some(v) = margs
                                .get(i)
                                .and_then(|s| s.parse::<u32>().ok())
                                .filter(|&n| n > 0)
                            else {
                                return emit_fos_usage_error(
                                    "fos mail inbox: --limit requires a positive integer",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            limit = Some(v);
                        }
                        "--no-bodies" => include_bodies = false,
                        "--actor" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail inbox: --actor requires a non-empty name",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            actor = v.clone();
                            explicit_actor = true;
                        }
                        other => {
                            return emit_fos_usage_error(
                                &format!("fos mail inbox: unknown option `{other}`"),
                                Some(usage),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    }
                    i += 1;
                }
                let mut fields = vec![("include_bodies", JsonVal::Bool(include_bodies))];
                if let Some(a) = after_cursor {
                    fields.push(("after_cursor", JsonVal::wide(a)));
                }
                if let Some(l) = limit {
                    fields.push(("limit", JsonVal::Int(i64::from(l))));
                }
                let rep = match self.call_hosted_plane_defer(
                    &actor,
                    "mail.inbox",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => rep,
                    Err(code) => return code,
                };
                let requested_after = after_cursor.unwrap_or(0);
                // The text, the next command, and why subjects and bodies are unknown.
                type Letters = (String, Option<String>, Vec<String>, Vec<String>);
                let parsed: Result<Letters, String> = (|| {
                    let msgs = req_arr(&rep.data, "messages")?;
                    let count = req_nonneg(&rep.data, "count")?;
                    let pending = req_nonneg(&rep.data, "pending_count")?;
                    let acked_cursor = req_nonneg(&rep.data, "acked_cursor")?;
                    let latest_cursor = req_nonneg(&rep.data, "latest_cursor")?;
                    let next_cursor = req_nonneg(&rep.data, "next_cursor")?;
                    let truncated = req_bool(&rep.data, "truncated")?;
                    if count != msgs.len() as u64 {
                        return Err("count".to_string());
                    }
                    if truncated {
                        if msgs.is_empty() {
                            return Err("messages".to_string());
                        }
                        if next_cursor <= requested_after {
                            return Err("next_cursor".to_string());
                        }
                    }
                    let mut out = format!(
                        "mail inbox count={count} pending={pending} acked_cursor={acked_cursor} latest_cursor={latest_cursor} next_cursor={next_cursor} truncated={truncated} (subjects and bodies are untrusted foreign text)\n"
                    );
                    let mut unknown_subject_reasons: Vec<String> = Vec::new();
                    let mut unknown_body_reasons: Vec<String> = Vec::new();
                    for row in msgs {
                        let mid = req_str(row, "message_id")?;
                        let seq = req_nonneg(row, "event_seq")?;
                        let sender = req_str(row, "sender")?;
                        let recip = req_str(row, "recipient")?;
                        let subject_state =
                            parse_epistemic_text(row.get("subject"), "messages.subject")?;
                        let _digest = req_str(row, "body_digest")?;
                        let reply_to = opt_str(row, "reply_to")?;
                        let read = req_bool(row, "read")?;
                        let acked = req_bool(row, "acked")?;
                        let body_state = if include_bodies {
                            Some(parse_epistemic_text(row.get("body"), "messages.body")?)
                        } else if let Some(bval) = row.get("body")
                            && !matches!(bval, JsonVal::Null)
                        {
                            Some(parse_epistemic_text(Some(bval), "messages.body")?)
                        } else {
                            None
                        };
                        let reply_part = reply_to
                            .map(|r| format!(" reply_to={}", visible(r)))
                            .unwrap_or_default();
                        match subject_state {
                            EpistemicText::Known(subj) => {
                                out.push_str(&format!(
                                        "message seq={seq} id={} from={} to={} read={read} acked={acked}{reply_part} subject(untrusted)=\"{}\"\n",
                                        visible(mid),
                                        visible(sender),
                                        visible(recip),
                                        visible_quoted_attr(&subj),
                                    ));
                            }
                            EpistemicText::Unknown(reason) => {
                                out.push_str(&format!(
                                        "message seq={seq} id={} from={} to={} read={read} acked={acked}{reply_part} subject=unknown reason=\"{}\"\n",
                                        visible(mid),
                                        visible(sender),
                                        visible(recip),
                                        visible_quoted_attr(&reason),
                                    ));
                                unknown_subject_reasons.push(format!("{mid}: {reason}"));
                            }
                        }
                        match body_state {
                            Some(EpistemicText::Known(body_text)) => {
                                out.push_str("  body(untrusted):\n");
                                for line in body_text.split('\n') {
                                    out.push_str("  | ");
                                    out.push_str(&visible(line));
                                    out.push('\n');
                                }
                            }
                            Some(EpistemicText::Unknown(reason)) => {
                                out.push_str(&format!(
                                    "  body=unknown reason=\"{}\"\n",
                                    visible_quoted_attr(&reason)
                                ));
                                unknown_body_reasons.push(format!("{mid}: {reason}"));
                            }
                            None => {}
                        }
                    }
                    let next_cmd = if truncated {
                        if explicit_actor && !visible_unchanged(&actor) {
                            out.push_str(&format!(
                                "next: repeat the same call with --after {next_cursor}\n"
                            ));
                            None
                        } else {
                            let mut cmd = format!("fos mail inbox --after {next_cursor}");
                            if let Some(l) = limit {
                                cmd.push_str(&format!(" --limit {l}"));
                            }
                            if !include_bodies {
                                cmd.push_str(" --no-bodies");
                            }
                            if explicit_actor {
                                cmd.push_str(&option_with_value("--actor", &actor));
                            }
                            out.push_str(&format!("next: {cmd}\n"));
                            Some(cmd)
                        }
                    } else {
                        None
                    };
                    Ok((out, next_cmd, unknown_subject_reasons, unknown_body_reasons))
                })();
                let (rendered, next_cmd, unknown_subject_reasons, unknown_body_reasons) =
                    match parsed {
                        Ok(quad) => quad,
                        Err(field) => {
                            return emit_malformed_reply(
                                "fos mail inbox",
                                &format!("missing or invalid field `{field}`"),
                                "none",
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    };
                if let Some((code, msg)) =
                    unknown_mail_partial_error(&unknown_subject_reasons, &unknown_body_reasons)
                {
                    return emit_mail_unknown_partial(
                        code,
                        &msg,
                        &rendered,
                        next_cmd.as_deref(),
                        rep,
                        want_json,
                        stdout,
                        stderr,
                    );
                }
                if want_json {
                    if let Some(ref cmd) = next_cmd {
                        emit_json_line(stdout, &attach_json_next_command(&rep.raw_envelope, cmd));
                    } else {
                        emit_json_line(stdout, &rep.raw_envelope);
                    }
                } else {
                    for warning in warnings_in(&rep.raw_envelope) {
                        stderr.push_str(&format!("{}\n", visible(&warning)));
                    }
                    stdout.push_str(&rendered);
                }
                0
            }
            "events" => {
                let usage =
                    "usage: fos mail events [--after <n>] [--limit <n>] [--actor <name>] [--json]";
                let mut after_cursor: Option<u64> = None;
                let mut limit: Option<u32> = None;
                let mut actor = String::from("operator");
                let mut explicit_actor = false;
                let mut i = 0;
                while i < margs.len() {
                    match margs[i].as_str() {
                        "--after" => {
                            i += 1;
                            let Some(v) = margs.get(i).and_then(|s| s.parse::<u64>().ok()) else {
                                return emit_fos_usage_error(
                                    "fos mail events: --after requires a non-negative integer",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            after_cursor = Some(v);
                        }
                        "--limit" => {
                            i += 1;
                            let Some(v) = margs
                                .get(i)
                                .and_then(|s| s.parse::<u32>().ok())
                                .filter(|&n| n > 0)
                            else {
                                return emit_fos_usage_error(
                                    "fos mail events: --limit requires a positive integer",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            limit = Some(v);
                        }
                        "--actor" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail events: --actor requires a non-empty name",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            actor = v.clone();
                            explicit_actor = true;
                        }
                        other => {
                            return emit_fos_usage_error(
                                &format!("fos mail events: unknown option `{other}`"),
                                Some(usage),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    }
                    i += 1;
                }
                let mut fields: Vec<(&str, JsonVal)> = Vec::new();
                if let Some(a) = after_cursor {
                    fields.push(("after_cursor", JsonVal::wide(a)));
                }
                if let Some(l) = limit {
                    fields.push(("limit", JsonVal::Int(i64::from(l))));
                }
                let rep = match self.call_hosted_plane_defer(
                    &actor,
                    "mail.events",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                ) {
                    Ok(rep) => rep,
                    Err(code) => return code,
                };
                let requested_after = after_cursor.unwrap_or(0);
                let parsed: Result<(String, Option<String>, Vec<String>), String> = (|| {
                    let events = req_arr(&rep.data, "events")?;
                    let count = req_nonneg(&rep.data, "count")?;
                    let acked_cursor = req_nonneg(&rep.data, "acked_cursor")?;
                    let latest_cursor = req_nonneg(&rep.data, "latest_cursor")?;
                    let next_cursor = req_nonneg(&rep.data, "next_cursor")?;
                    let truncated = req_bool(&rep.data, "truncated")?;
                    if count != events.len() as u64 {
                        return Err("count".to_string());
                    }
                    if truncated {
                        if events.is_empty() {
                            return Err("events".to_string());
                        }
                        if next_cursor <= requested_after {
                            return Err("next_cursor".to_string());
                        }
                    }
                    let mut out = format!(
                        "mail events count={count} acked_cursor={acked_cursor} latest_cursor={latest_cursor} next_cursor={next_cursor} truncated={truncated} (subjects are untrusted foreign text)\n"
                    );
                    let mut unknown_subject_reasons: Vec<String> = Vec::new();
                    for row in events {
                        let seq = req_nonneg(row, "event_seq")?;
                        let kind = req_str(row, "kind")?;
                        let mid = req_str(row, "message_id")?;
                        let sender = req_str(row, "sender")?;
                        let subject_state =
                            parse_epistemic_text(row.get("subject"), "events.subject")?;
                        let _digest = req_str(row, "body_digest")?;
                        let reply_to = opt_str(row, "reply_to")?;
                        let read = req_bool(row, "read")?;
                        let acked = req_bool(row, "acked")?;
                        let reply_part = reply_to
                            .map(|r| format!(" reply_to={}", visible(r)))
                            .unwrap_or_default();
                        match subject_state {
                            EpistemicText::Known(subj) => {
                                out.push_str(&format!(
                                    "event seq={seq} kind={} id={} from={} read={read} acked={acked}{reply_part} subject(untrusted)=\"{}\"\n",
                                    visible(kind),
                                    visible(mid),
                                    visible(sender),
                                    visible_quoted_attr(&subj),
                                ));
                            }
                            EpistemicText::Unknown(reason) => {
                                out.push_str(&format!(
                                    "event seq={seq} kind={} id={} from={} read={read} acked={acked}{reply_part} subject=unknown reason=\"{}\"\n",
                                    visible(kind),
                                    visible(mid),
                                    visible(sender),
                                    visible_quoted_attr(&reason),
                                ));
                                unknown_subject_reasons.push(format!("{mid}: {reason}"));
                            }
                        }
                    }
                    let next_cmd = if truncated {
                        if explicit_actor && !visible_unchanged(&actor) {
                            out.push_str(&format!(
                                "next: repeat the same call with --after {next_cursor}\n"
                            ));
                            None
                        } else {
                            let mut cmd = format!("fos mail events --after {next_cursor}");
                            if let Some(l) = limit {
                                cmd.push_str(&format!(" --limit {l}"));
                            }
                            if explicit_actor {
                                cmd.push_str(&option_with_value("--actor", &actor));
                            }
                            out.push_str(&format!("next: {cmd}\n"));
                            Some(cmd)
                        }
                    } else {
                        None
                    };
                    Ok((out, next_cmd, unknown_subject_reasons))
                })(
                );
                let (rendered, next_cmd, unknown_subject_reasons) = match parsed {
                    Ok(triple) => triple,
                    Err(field) => {
                        return emit_malformed_reply(
                            "fos mail events",
                            &format!("missing or invalid field `{field}`"),
                            "none",
                            want_json,
                            stdout,
                            stderr,
                        );
                    }
                };
                if let Some((code, msg)) = unknown_mail_partial_error(&unknown_subject_reasons, &[])
                {
                    return emit_mail_unknown_partial(
                        code,
                        &msg,
                        &rendered,
                        next_cmd.as_deref(),
                        rep,
                        want_json,
                        stdout,
                        stderr,
                    );
                }
                if want_json {
                    if let Some(ref cmd) = next_cmd {
                        emit_json_line(stdout, &attach_json_next_command(&rep.raw_envelope, cmd));
                    } else {
                        emit_json_line(stdout, &rep.raw_envelope);
                    }
                } else {
                    for warning in warnings_in(&rep.raw_envelope) {
                        stderr.push_str(&format!("{}\n", visible(&warning)));
                    }
                    stdout.push_str(&rendered);
                }
                0
            }
            "reply" => {
                let usage = "usage: fos mail reply <message_id> [--subject <text>] [--body <text>] [--idem <key>] [--actor <name>] [--json]";
                let Some(message_id) = margs.first().filter(|s| !s.is_empty()) else {
                    return emit_fos_usage_error(usage, None, want_json, stdout, stderr);
                };
                let mut subject_opt: Option<String> = None;
                let mut body_opt: Option<String> = None;
                let mut idem_opt: Option<String> = None;
                let mut actor = String::from("operator");
                let mut explicit_actor = false;
                let mut i = 1;
                while i < margs.len() {
                    match margs[i].as_str() {
                        "--subject" => {
                            i += 1;
                            let Some(v) = margs.get(i) else {
                                return emit_fos_usage_error(
                                    "fos mail reply: --subject requires a value",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            subject_opt = Some(v.clone());
                        }
                        "--body" => {
                            i += 1;
                            let Some(v) = margs.get(i) else {
                                return emit_fos_usage_error(
                                    "fos mail reply: --body requires a value",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            body_opt = Some(v.clone());
                        }
                        "--idem" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail reply: --idem requires a non-empty key",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            idem_opt = Some(v.clone());
                        }
                        "--actor" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    "fos mail reply: --actor requires a non-empty name",
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            actor = v.clone();
                            explicit_actor = true;
                        }
                        other => {
                            return emit_fos_usage_error(
                                &format!("fos mail reply: unknown option `{other}`"),
                                Some(usage),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    }
                    i += 1;
                }
                let body_from_stdin = body_opt.is_none();
                let body = match body_opt {
                    Some(b) => b,
                    None => match self.read_mail_body_from_stdin(
                        "fos mail reply",
                        want_json,
                        stdout,
                        stderr,
                    ) {
                        Ok(b) => b,
                        Err(code) => return code,
                    },
                };
                let idem = idem_opt.unwrap_or_else(new_mail_idem_key);
                let mut extra_opts: Vec<(&str, &str)> = Vec::new();
                if let Some(ref s) = subject_opt {
                    extra_opts.push(("--subject", s.as_str()));
                }
                let retry = build_mail_retry_note(&MailRetry {
                    head: "fos mail reply",
                    positionals: &[message_id.as_str()],
                    extra_opts: &extra_opts,
                    body: Some((body.as_str(), body_from_stdin)),
                    idem: idem.as_str(),
                    actor: explicit_actor.then_some(actor.as_str()),
                    want_json,
                });
                self.mail_retry_cmd = Some(retry);
                let mut fields = vec![
                    ("message_id", JsonVal::s(message_id)),
                    ("body", JsonVal::s(&body)),
                    ("idempotency_key", JsonVal::s(&idem)),
                ];
                if let Some(ref subj) = subject_opt {
                    fields.push(("subject", JsonVal::s(subj)));
                }
                self.call_hosted_plane_checked(
                    "fos mail reply",
                    &actor,
                    "mail.reply",
                    JsonVal::obj(fields),
                    want_json,
                    stdout,
                    stderr,
                    |rep| {
                        let mid = req_str(&rep.data, "message_id")?;
                        let reply_to = req_str(&rep.data, "reply_to")?;
                        let sender = req_str(&rep.data, "sender")?;
                        let recip = req_str(&rep.data, "recipient")?;
                        let key = req_str(&rep.data, "idempotency_key")?;
                        let digest = req_str(&rep.data, "body_digest")?;
                        let delivered = req_nonneg(&rep.data, "delivered_count")?;
                        let replayed = req_bool(&rep.data, "replayed")?;
                        let acked = req_bool(&rep.data, "acked")?;
                        if delivered < 1 {
                            return Err("delivered_count".to_string());
                        }
                        if reply_to != message_id.as_str() {
                            return Err("reply_to".to_string());
                        }
                        if sender != actor.as_str() {
                            return Err("sender".to_string());
                        }
                        if key != idem.as_str() {
                            return Err("idempotency_key".to_string());
                        }
                        let short = prefix_utf8(digest, 16);
                        Ok(format!(
                            "mail replied id={} reply_to={} from={} to={} key={} delivered={delivered} replayed={replayed} acked={acked} digest={}\n",
                            visible(mid),
                            visible(reply_to),
                            visible(sender),
                            visible(recip),
                            visible(key),
                            visible(short),
                        ))
                    },
                )
            }
            "ack" | "mark-read" => {
                let is_ack = action == "ack";
                let cmd_label = if is_ack {
                    "fos mail ack"
                } else {
                    "fos mail mark-read"
                };
                let usage = if is_ack {
                    "usage: fos mail ack <message_id> [--idem <key>] [--actor <name>] [--json]"
                } else {
                    "usage: fos mail mark-read <message_id> [--idem <key>] [--actor <name>] [--json]"
                };
                let Some(message_id) = margs.first().filter(|s| !s.is_empty()) else {
                    return emit_fos_usage_error(usage, None, want_json, stdout, stderr);
                };
                let mut idem_opt: Option<String> = None;
                let mut actor = String::from("operator");
                let mut explicit_actor = false;
                let mut i = 1;
                while i < margs.len() {
                    match margs[i].as_str() {
                        "--idem" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    &format!("{cmd_label}: --idem requires a non-empty key"),
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            idem_opt = Some(v.clone());
                        }
                        "--actor" => {
                            i += 1;
                            let Some(v) = margs.get(i).filter(|s| !s.is_empty()) else {
                                return emit_fos_usage_error(
                                    &format!("{cmd_label}: --actor requires a non-empty name"),
                                    Some(usage),
                                    want_json,
                                    stdout,
                                    stderr,
                                );
                            };
                            actor = v.clone();
                            explicit_actor = true;
                        }
                        other => {
                            return emit_fos_usage_error(
                                &format!("{cmd_label}: unknown option `{other}`"),
                                Some(usage),
                                want_json,
                                stdout,
                                stderr,
                            );
                        }
                    }
                    i += 1;
                }
                let idem = idem_opt.unwrap_or_else(new_mail_idem_key);
                let retry = build_mail_retry_note(&MailRetry {
                    head: cmd_label,
                    positionals: &[message_id.as_str()],
                    extra_opts: &[],
                    body: None,
                    idem: idem.as_str(),
                    actor: explicit_actor.then_some(actor.as_str()),
                    want_json,
                });
                self.mail_retry_cmd = Some(retry);
                let fields = vec![
                    ("message_id", JsonVal::s(message_id)),
                    ("idempotency_key", JsonVal::s(&idem)),
                ];
                if is_ack {
                    self.call_hosted_plane_checked(
                        cmd_label,
                        &actor,
                        "mail.ack",
                        JsonVal::obj(fields),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            let mid = req_str(&rep.data, "message_id")?;
                            if mid != message_id.as_str() {
                                return Err("message_id".to_string());
                            }
                            let seq = req_nonneg(&rep.data, "event_seq")?;
                            let cursor = req_nonneg(&rep.data, "acked_cursor")?;
                            let already = req_bool(&rep.data, "already_acked")?;
                            Ok(format!(
                                "mail acked id={} event_seq={seq} acked_cursor={cursor} already_acked={already}\n",
                                visible(mid),
                            ))
                        },
                    )
                } else {
                    self.call_hosted_plane_checked(
                        cmd_label,
                        &actor,
                        "mail.mark_read",
                        JsonVal::obj(fields),
                        want_json,
                        stdout,
                        stderr,
                        |rep| {
                            let mid = req_str(&rep.data, "message_id")?;
                            if mid != message_id.as_str() {
                                return Err("message_id".to_string());
                            }
                            let seq = req_nonneg(&rep.data, "event_seq")?;
                            let read = req_bool(&rep.data, "read")?;
                            if !read {
                                return Err("read".to_string());
                            }
                            let already = req_bool(&rep.data, "already_read")?;
                            let cursor = req_nonneg(&rep.data, "acked_cursor")?;
                            Ok(format!(
                                "mail read id={} event_seq={seq} read={read} already_read={already} acked_cursor={cursor}\n",
                                visible(mid),
                            ))
                        },
                    )
                }
            }
            other => emit_fos_usage_error(
                &format!("fos mail: unknown action `{other}`"),
                Some(fos_parent_usage("mail")),
                want_json,
                stdout,
                stderr,
            ),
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
                "usage: fos zone <create|list|status|install-elf|exec|destroy> [args...]\n",
            );
            return 2;
        };
        const ZONE_CONFINEMENT: &str =
            "confinement=builtin-jail spec=docs/spec/hosted-confinement.md";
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
                        "PLANE_UNAVAILABLE: image `{}` comes from a hosted plane, and none is connected. No zone was created. Connect one with --nerve-sock, or leave out --image for `{FIXTURE}`\n",
                        visible(&image)
                    ));
                    return UNAVAILABLE;
                }
                let root_path = format!("/zones/{name}");
                let mut host_root: Option<String> = None;
                let mut oci_root_reported: Option<String> = None;
                let mut image_digest = None;
                if self.has_ext4_root()
                    && let Err(e) = self.zone_place_is_free(&root_path, overwrite)
                {
                    if e.starts_with("ZONE_DIR_EXISTS") {
                        stderr.push_str(&format!("{}\n", visible(&e)));
                        return CONFLICT;
                    }
                    stderr.push_str(&format!(
                        "fos zone create: no zone was created: {}\n",
                        visible(&e)
                    ));
                    return INTERNAL;
                }

                // The plane makes the files of a published image, and refuses one that is
                // absent or invalid (Doctrine C8).
                let mut next_zones_to_commit: Option<ZoneRegistryState> = None;
                if image != FIXTURE {
                    let mat_args = JsonVal::obj(vec![
                        ("image", JsonVal::s(&image)),
                        ("zone", JsonVal::s(name)),
                        ("overwrite", JsonVal::Bool(overwrite)),
                    ]);
                    let mat_ctx = RecoveryContext::from_call("oci.materialize", &mat_args);
                    let rep = match self.call_hosted_plane(
                        "operator",
                        "oci.materialize",
                        mat_args,
                        false,
                        stdout,
                        stderr,
                    ) {
                        Ok(r) => r,
                        Err(code) => return code,
                    };
                    let mat_op_id = self
                        .plane_client
                        .as_ref()
                        .map(|c| c.last_op_id().to_string())
                        .unwrap_or_default();
                    let Some(zroot) = rep.data.get("zone_root").and_then(JsonVal::as_str) else {
                        return self.emit_uncertain_reply(
                            "fos zone create",
                            "operator",
                            "oci.materialize",
                            &mat_ctx,
                            &mat_op_id,
                            "oci.materialize missing or invalid field `zone_root`",
                            false,
                            stdout,
                            stderr,
                        );
                    };
                    if let Err(e) = validate_zone_host_root(zroot) {
                        return self.emit_uncertain_reply(
                            "fos zone create",
                            "operator",
                            "oci.materialize",
                            &mat_ctx,
                            &mat_op_id,
                            &format!("oci.materialize returned invalid `zone_root`: {e}"),
                            false,
                            stdout,
                            stderr,
                        );
                    }
                    let digest = rep.data.get("tree_digest").and_then(JsonVal::as_str);
                    let Some(digest) = digest.filter(|digest| is_digest(digest)) else {
                        return self.emit_uncertain_reply(
                            "fos zone create",
                            "operator",
                            "oci.materialize",
                            &mat_ctx,
                            &mat_op_id,
                            "oci.materialize missing or invalid field `tree_digest`",
                            false,
                            stdout,
                            stderr,
                        );
                    };
                    image_digest = Some(digest.to_string());
                    oci_root_reported = Some(zroot.to_string());
                    if self.has_ext4_root() {
                        // Once imported into the ext4 root, the ext4 subtree is authoritative;
                        // do NOT retain a live host_root fallback.
                        let new_rec = ZoneRecord {
                            name: name.clone(),
                            image: image.clone(),
                            root_path: root_path.clone(),
                            rights: rights.clone(),
                            state: "open".into(),
                            exec_count: 0,
                            last_exec_mode: "none".into(),
                            host_root: None,
                            image_digest: image_digest.clone(),
                            incarnation: 0,
                        };
                        let mut committed_zones: Option<ZoneRegistryState> = None;
                        let from = Path::new(zroot);
                        let copied = self.fill_ext4_zone_inner(
                            &root_path,
                            overwrite,
                            ZoneStateCommit::Insert(Box::new(new_rec)),
                            &mut committed_zones,
                            |vol, stage| import_host_dir_into_ext4(from, vol, stage),
                        );
                        match copied {
                            Ok(()) => next_zones_to_commit = committed_zones,
                            Err(ref err @ Ext4ZoneFillError::ZoneExists(_)) => {
                                stderr.push_str(&format_ext4_zone_fill_error(
                                    name,
                                    Some((image.as_str(), zroot)),
                                    err,
                                ));
                                return CONFLICT;
                            }
                            Err(
                                ref err @ Ext4ZoneFillError::AfterSwapCleanup {
                                    zones_persisted: true,
                                    ..
                                },
                            ) => {
                                if let Some(next_zones) = committed_zones {
                                    self.zones = next_zones;
                                }
                                stderr.push_str(&format_ext4_zone_fill_error(
                                    name,
                                    Some((image.as_str(), zroot)),
                                    err,
                                ));
                                return INTERNAL;
                            }
                            Err(e) => {
                                let code = self.ext4_zone_fill_exit(&e);
                                stderr.push_str(&format_ext4_zone_fill_error(
                                    name,
                                    Some((image.as_str(), zroot)),
                                    &e,
                                ));
                                return code;
                            }
                        }
                    } else {
                        host_root = Some(zroot.to_string());
                    }
                } else if self.has_ext4_root() {
                    let new_rec = ZoneRecord {
                        name: name.clone(),
                        image: image.clone(),
                        root_path: root_path.clone(),
                        rights: rights.clone(),
                        state: "open".into(),
                        exec_count: 0,
                        last_exec_mode: "none".into(),
                        host_root: None,
                        image_digest: None,
                        incarnation: 0,
                    };
                    let mut committed_zones: Option<ZoneRegistryState> = None;
                    let seed_res = self.fill_ext4_zone_inner(
                        &root_path,
                        overwrite,
                        ZoneStateCommit::Insert(Box::new(new_rec)),
                        &mut committed_zones,
                        |vol, stage| {
                            for sub in ["etc", "home/agent", "bin", "tmp"] {
                                vol.mkdir_p(&format!("{stage}/{sub}"))?;
                            }
                            let os_rel = format!(
                                "NAME=\"FrankenOS Zone\"\nZONE=\"{name}\"\nIMAGE=\"{image}\"\nRIGHTS=\"{rights}\"\n"
                            );
                            vol.write_file(&format!("{stage}/etc/os-release"), os_rel.as_bytes())?;
                            Ok(())
                        },
                    );
                    match seed_res {
                        Ok(()) => next_zones_to_commit = committed_zones,
                        Err(ref err @ Ext4ZoneFillError::ZoneExists(_)) => {
                            stderr.push_str(&format_ext4_zone_fill_error(name, None, err));
                            return CONFLICT;
                        }
                        Err(
                            ref err @ Ext4ZoneFillError::AfterSwapCleanup {
                                zones_persisted: true,
                                ..
                            },
                        ) => {
                            if let Some(next_zones) = committed_zones {
                                self.zones = next_zones;
                            }
                            stderr.push_str(&format_ext4_zone_fill_error(name, None, err));
                            return INTERNAL;
                        }
                        Err(e) => {
                            let code = self.ext4_zone_fill_exit(&e);
                            stderr.push_str(&format_ext4_zone_fill_error(name, None, &e));
                            return code;
                        }
                    }
                } else {
                    match self.fill_host_fixture_zone(name, &image, &rights, overwrite) {
                        Ok(dir) => host_root = Some(dir),
                        Err(HostZoneFillError::ZoneExists(msg)) => {
                            stderr.push_str(&format!("{msg}\n"));
                            return CONFLICT;
                        }
                        Err(
                            HostZoneFillError::BeforeSwap(msg)
                            | HostZoneFillError::PlacingNewFailed(msg),
                        ) => {
                            stderr.push_str(&format!("{msg}\n"));
                            return INTERNAL;
                        }
                        Err(HostZoneFillError::AfterSwapCleanup {
                            host_root: dir,
                            old,
                            why,
                        }) => {
                            let next_incarnation = self
                                .zones
                                .zones
                                .get(name)
                                .map_or(0, |z| z.incarnation.saturating_add(1));
                            self.zones.zones.insert(
                                name.clone(),
                                ZoneRecord {
                                    name: name.clone(),
                                    image: image.clone(),
                                    root_path: root_path.clone(),
                                    rights: rights.clone(),
                                    state: "open".into(),
                                    exec_count: 0,
                                    last_exec_mode: "none".into(),
                                    host_root: Some(dir.clone()),
                                    image_digest: None,
                                    incarnation: next_incarnation,
                                },
                            );
                            stderr.push_str(&format!(
                                "fos zone create: zone `{}` is now the new one at {}, and the zone table was updated, but removing the previous tree failed: {}; what is left lies in {}\n",
                                visible(name),
                                visible(&dir),
                                visible(&why),
                                visible(&old)
                            ));
                            return INTERNAL;
                        }
                    }
                }
                if let Some(next_zones) = next_zones_to_commit {
                    self.zones = next_zones;
                } else {
                    let next_incarnation = self
                        .zones
                        .zones
                        .get(name)
                        .map_or(0, |z| z.incarnation.saturating_add(1));
                    self.zones.zones.insert(
                        name.clone(),
                        ZoneRecord {
                            name: name.clone(),
                            image: image.clone(),
                            root_path: root_path.clone(),
                            rights: rights.clone(),
                            state: "open".into(),
                            exec_count: 0,
                            last_exec_mode: "none".into(),
                            host_root: host_root.clone(),
                            image_digest: image_digest.clone(),
                            incarnation: next_incarnation,
                        },
                    );
                }
                if let (Some(hr), Some(digest)) = (&oci_root_reported, &image_digest) {
                    stdout.push_str(&format!(
                        "created={} image={} image_digest={} root={} oci_root={} rights={} {ZONE_CONFINEMENT}\n",
                        visible(name),
                        visible(&image),
                        visible(digest),
                        visible(&root_path),
                        visible(hr),
                        visible(&rights)
                    ));
                } else if let Some(hr) = &host_root {
                    stdout.push_str(&format!(
                        "created={} image={} root={} host_root={} lasts=this-shell rights={} {ZONE_CONFINEMENT}\n",
                        visible(name),
                        visible(&image),
                        visible(&root_path),
                        visible(hr),
                        visible(&rights)
                    ));
                } else {
                    stdout.push_str(&format!(
                        "created={} image={} root={} rights={} {ZONE_CONFINEMENT}\n",
                        visible(name),
                        visible(&image),
                        visible(&root_path),
                        visible(&rights)
                    ));
                }
                0
            }
            "list" => {
                for rec in self.zones.zones.values() {
                    stdout.push_str(&format!(
                        "{} state={} image={} image_digest={} root={} rights={} execs={} last_exec_mode={} {ZONE_CONFINEMENT}\n",
                        visible(&rec.name),
                        visible(&rec.state),
                        visible(&rec.image),
                        visible(rec.image_digest.as_deref().unwrap_or("-")),
                        visible(&rec.root_path),
                        visible(&rec.rights),
                        rec.exec_count,
                        visible(&rec.last_exec_mode)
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
                    stderr.push_str(&format!("ZONE_NOT_FOUND: `{}`\n", visible(name)));
                    return NOT_FOUND;
                };
                if let Some(hr) = rec.host_root.as_deref() {
                    stdout.push_str(&format!(
                        "zone={} state={} image={} image_digest={} root={} host_root={} rights={} execs={} last_exec_mode={} {ZONE_CONFINEMENT}\n",
                        visible(&rec.name),
                        visible(&rec.state),
                        visible(&rec.image),
                        visible(rec.image_digest.as_deref().unwrap_or("-")),
                        visible(&rec.root_path),
                        visible(hr),
                        visible(&rec.rights),
                        rec.exec_count,
                        visible(&rec.last_exec_mode)
                    ));
                } else {
                    stdout.push_str(&format!(
                        "zone={} state={} image={} image_digest={} root={} rights={} execs={} last_exec_mode={} {ZONE_CONFINEMENT}\n",
                        visible(&rec.name),
                        visible(&rec.state),
                        visible(&rec.image),
                        visible(rec.image_digest.as_deref().unwrap_or("-")),
                        visible(&rec.root_path),
                        visible(&rec.rights),
                        rec.exec_count,
                        visible(&rec.last_exec_mode)
                    ));
                }
                0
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
                        stderr.push_str(&format!(
                            "fos zone install-elf: read {}: {}\n",
                            visible(host_src),
                            visible(&e.to_string())
                        ));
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
                        stderr.push_str(&format!("fos zone install-elf: {}\n", visible(&e)));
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
                        stderr.push_str(&format!(
                            "fos zone install-elf: ext4 write failed: {}\n",
                            visible(&e)
                        ));
                        return self.ext4_zone_err_exit(&e);
                    }
                } else if rec.host_root.is_some() {
                    let res = child.resolve_host_zone_path(zone_dst).and_then(|hp| {
                        if let Some(parent) = hp.parent() {
                            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        write_host_zone_file(&hp, false, &bytes)
                    });
                    if let Err(e) = res {
                        stderr.push_str(&format!(
                            "fos zone install-elf: host zone write failed: {}\n",
                            visible(&e)
                        ));
                        return INTERNAL;
                    }
                } else {
                    stderr
                        .push_str("fos zone install-elf: zone has no mounted ext4 or host root\n");
                    return UNAVAILABLE;
                }
                stdout.push_str(&format!(
                    "installed_elf={} path={} bytes={}\n",
                    visible(name),
                    visible(zone_dst),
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

                if self.has_ext4_root() {
                    if let Err((code, msg)) = self.update_zones_on_ext4(|zones| {
                        if let Some(zm) = zones.zones.get_mut(name) {
                            zm.exec_count = zm.exec_count.saturating_add(1);
                            zm.last_exec_mode = "confined_builtin".into();
                        }
                        Ok(())
                    }) {
                        let count = if code == UNKNOWN_OUTCOME {
                            "it is not known whether its count in the zone table was written"
                        } else if status == 0 {
                            "only its count in the zone table was not written"
                        } else {
                            "its count in the zone table was not written"
                        };
                        let but = if status == 0 { "but" } else { "and" };
                        stderr.push_str(&format!(
                            "fos zone exec: command ran and exited {status}, {but} {count}: {}\n",
                            visible(&msg)
                        ));
                        return if status == 0 { INTERNAL } else { status };
                    }
                } else if let Some(zm) = self.zones.zones.get_mut(name) {
                    zm.exec_count = zm.exec_count.saturating_add(1);
                    zm.last_exec_mode = "confined_builtin".into();
                }
                status
            }
            "destroy" => {
                let Some(name) = zargs.first() else {
                    stderr.push_str("usage: fos zone destroy <name>\n");
                    return 2;
                };
                if self.has_ext4_root() {
                    let ffsd_client = self.ffsd_client.clone();
                    if let Err((code, msg)) = self.update_zones_on_ext4(|zones| {
                        let Some(rec) = zones.zones.get_mut(name) else {
                            return Err((
                                NOT_FOUND,
                                format!("ZONE_NOT_FOUND: `{}`", visible(name)),
                            ));
                        };
                        if rec.state == "open"
                            && let Some(ref client) = ffsd_client
                        {
                            let zone_cid = format!(
                                "{}:{}",
                                client.client_id(),
                                zone_ffsd_scope(name, rec.incarnation)
                            );
                            if let Err(e) = client.cancel_client(&zone_cid) {
                                return Err((
                                    ffsd_exit(&e),
                                    format!(
                                        "fos zone destroy: ffsd cancel_client failed: {}",
                                        visible(&e)
                                    ),
                                ));
                            }
                        }
                        rec.state = "closed".into();
                        Ok(())
                    }) {
                        if msg.starts_with("ZONE_NOT_FOUND:")
                            || msg.starts_with("fos zone destroy:")
                        {
                            stderr.push_str(&format!("{msg}\n"));
                        } else {
                            stderr.push_str(&format!("fos zone destroy: {}\n", visible(&msg)));
                        }
                        return code;
                    }
                } else {
                    let Some(rec) = self.zones.zones.get_mut(name) else {
                        stderr.push_str(&format!("ZONE_NOT_FOUND: `{}`\n", visible(name)));
                        return NOT_FOUND;
                    };
                    rec.state = "closed".into();
                }
                stdout.push_str(&format!("destroyed={}\n", visible(name)));
                0
            }
            other => {
                stderr.push_str(&format!("fos zone: unknown action `{other}`\n"));
                2
            }
        }
    }

    fn ensure_host_zones_dir(&mut self) -> Result<PathBuf, String> {
        static HOST_ZONE_BASE_SEQ: std::sync::atomic::AtomicU64 =
            std::sync::atomic::AtomicU64::new(1);
        if let Some(ref dir) = self.host_zones_dir {
            fs::create_dir_all(dir)
                .map_err(|e| format!("fos zone create: create host zones base: {e}"))?;
            return Ok(dir.clone());
        }
        let tmp = fs::canonicalize(std::env::temp_dir()).unwrap_or_else(|_| std::env::temp_dir());
        let seq = HOST_ZONE_BASE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let base = tmp.join(format!("fos-sh-zones-{}-{seq}-{nanos}", std::process::id()));
        fs::create_dir_all(&base)
            .map_err(|e| format!("fos zone create: create host zones base: {e}"))?;
        let canonical = fs::canonicalize(&base).unwrap_or(base);
        self.host_zones_dir = Some(canonical.clone());
        Ok(canonical)
    }

    fn fill_host_fixture_zone(
        &mut self,
        name: &str,
        image: &str,
        rights: &str,
        overwrite: bool,
    ) -> Result<String, HostZoneFillError> {
        let base = self.ensure_host_zones_dir().map_err(|e| {
            HostZoneFillError::BeforeSwap(format!(
                "fos zone create: no zone was created; {}",
                visible(&e)
            ))
        })?;
        let target = base.join(name);
        let target_disp = visible(&target.display().to_string());
        if fs::symlink_metadata(&target).is_ok() && !overwrite {
            return Err(HostZoneFillError::ZoneExists(format!(
                "ZONE_DIR_EXISTS: {target_disp} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
            )));
        }
        let target_str = target.to_str().ok_or_else(|| {
            HostZoneFillError::BeforeSwap(
                "fos zone create: no zone was created; non-utf8 host zone directory".into(),
            )
        })?;
        if let Err(e) = validate_zone_host_root(target_str) {
            return Err(HostZoneFillError::BeforeSwap(format!(
                "fos zone create: no zone was created; {}",
                visible(&e)
            )));
        }
        let remove_if_present = |p: &Path| -> Result<(), String> {
            match fs::symlink_metadata(p) {
                Ok(meta) if meta.is_dir() => fs::remove_dir_all(p),
                Ok(_) => fs::remove_file(p),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e),
            }
            .map_err(|e| format!("remove `{}`: {e}", p.display()))
        };
        let stage = base.join(format!(".new.{name}"));
        let old = base.join(format!(".old.{name}"));
        let stage_disp = visible(&stage.display().to_string());
        let old_disp = visible(&old.display().to_string());
        if let Err(e) = remove_if_present(&stage) {
            return Err(HostZoneFillError::BeforeSwap(format!(
                "fos zone create: no zone was created; clearing leftover {stage_disp} failed: {}; {target_disp} was not changed, though {stage_disp} may be partially removed",
                visible(&e)
            )));
        }
        if overwrite {
            #[cfg(test)]
            let cleared = if self.host_zone_preclean_fail {
                Err(format!("remove `{}`: injected failure", old.display()))
            } else {
                remove_if_present(&old)
            };
            #[cfg(not(test))]
            let cleared = remove_if_present(&old);
            if let Err(e) = cleared {
                return Err(HostZoneFillError::BeforeSwap(format!(
                    "fos zone create: no zone was created; clearing leftover {old_disp} failed: {}; {target_disp} was not changed, though {old_disp} may be partially removed",
                    visible(&e)
                )));
            }
        }
        let stage_res: Result<(), String> = (|| {
            for sub in ["etc", "home/agent", "bin", "tmp"] {
                fs::create_dir_all(stage.join(sub))
                    .map_err(|e| format!("host seed mkdir `{sub}`: {e}"))?;
            }
            let os_rel = format!(
                "NAME=\"FrankenOS Zone\"\nZONE=\"{name}\"\nIMAGE=\"{image}\"\nRIGHTS=\"{rights}\"\n"
            );
            fs::write(stage.join("etc/os-release"), os_rel.as_bytes())
                .map_err(|e| format!("host seed os-release: {e}"))?;
            Ok(())
        })();
        if let Err(e) = stage_res {
            let mut msg = format!(
                "fos zone create: no zone was created; staging host zone failed: {}; {target_disp} was not changed",
                visible(&e)
            );
            if let Err(ce) = remove_if_present(&stage) {
                msg.push_str(&format!(
                    "; {stage_disp} may be left over: {}",
                    visible(&ce)
                ));
            }
            return Err(HostZoneFillError::BeforeSwap(msg));
        }
        if !overwrite && fs::symlink_metadata(&target).is_ok() {
            let mut msg = format!(
                "ZONE_DIR_EXISTS: {target_disp} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
            );
            if let Err(ce) = remove_if_present(&stage) {
                msg.push_str(&format!(
                    "; {stage_disp} may be left over: {}",
                    visible(&ce)
                ));
            }
            return Err(HostZoneFillError::ZoneExists(msg));
        }
        let had_target = overwrite && fs::symlink_metadata(&target).is_ok();
        if had_target && let Err(e) = fs::rename(&target, &old) {
            let mut msg = format!(
                "fos zone create: no zone was created; moving existing {target_disp} to {old_disp} failed: {}; {target_disp} was not changed",
                visible(&e.to_string())
            );
            if let Err(ce) = remove_if_present(&stage) {
                msg.push_str(&format!(
                    "; {stage_disp} may be left over: {}",
                    visible(&ce)
                ));
            }
            return Err(HostZoneFillError::BeforeSwap(msg));
        }
        if let Err(e) = fs::rename(&stage, &target) {
            if !had_target && !overwrite && fs::symlink_metadata(&target).is_ok() {
                let mut msg = format!(
                    "ZONE_DIR_EXISTS: {target_disp} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                );
                if let Err(ce) = remove_if_present(&stage) {
                    msg.push_str(&format!(
                        "; {stage_disp} may be left over: {}",
                        visible(&ce)
                    ));
                }
                return Err(HostZoneFillError::ZoneExists(msg));
            }
            if had_target {
                match fs::rename(&old, &target) {
                    Ok(()) => {
                        let mut msg = format!(
                            "fos zone create: no zone was created; placing {target_disp} failed: {}; {target_disp} was restored from {old_disp}",
                            visible(&e.to_string())
                        );
                        if let Err(ce) = remove_if_present(&stage) {
                            msg.push_str(&format!(
                                "; {stage_disp} may be left over: {}",
                                visible(&ce)
                            ));
                        }
                        return Err(HostZoneFillError::BeforeSwap(msg));
                    }
                    Err(re) => {
                        let mut msg = format!(
                            "fos zone create: placing {target_disp} failed: {}; {target_disp} is now absent and restoring from {old_disp} failed: {}; the previous files lie in {old_disp}",
                            visible(&e.to_string()),
                            visible(&re.to_string())
                        );
                        if let Err(ce) = remove_if_present(&stage) {
                            msg.push_str(&format!(
                                "; {stage_disp} may be left over: {}",
                                visible(&ce)
                            ));
                        }
                        msg.push_str("; the zone table was not updated");
                        return Err(HostZoneFillError::PlacingNewFailed(msg));
                    }
                }
            }
            let mut msg = format!(
                "fos zone create: no zone was created; placing {target_disp} failed: {}",
                visible(&e.to_string())
            );
            if let Err(ce) = remove_if_present(&stage) {
                msg.push_str(&format!(
                    "; {stage_disp} may be left over: {}",
                    visible(&ce)
                ));
            }
            return Err(HostZoneFillError::BeforeSwap(msg));
        }
        let canonical = fs::canonicalize(&target).unwrap_or_else(|_| target.clone());
        let host_root = match canonical
            .to_str()
            .ok_or_else(|| "non-utf8 host zone directory".to_string())
            .and_then(|s| validate_zone_host_root(s).map(|()| s.to_string()))
        {
            Ok(s) => s,
            Err(e) => {
                // Roll back while `old` is still intact so disk and zone table stay aligned.
                match fs::rename(&target, &stage) {
                    Ok(()) => {
                        if had_target && let Err(re) = fs::rename(&old, &target) {
                            let mut msg = format!(
                                "fos zone create: invalid host zone path ({}); moved new files back to {stage_disp}, but {target_disp} is absent and restoring from {old_disp} failed: {}; the previous files lie in {old_disp}; the zone table was not updated",
                                visible(&e),
                                visible(&re.to_string())
                            );
                            if let Err(ce) = remove_if_present(&stage) {
                                msg.push_str(&format!(
                                    "; {stage_disp} may be left over: {}",
                                    visible(&ce)
                                ));
                            }
                            return Err(HostZoneFillError::PlacingNewFailed(msg));
                        }
                        let mut msg = format!(
                            "fos zone create: no zone was created; invalid host zone path ({})",
                            visible(&e)
                        );
                        if let Err(ce) = remove_if_present(&stage) {
                            msg.push_str(&format!(
                                "; {stage_disp} may be left over: {}",
                                visible(&ce)
                            ));
                        }
                        return Err(HostZoneFillError::BeforeSwap(msg));
                    }
                    Err(re) => {
                        let mut msg = format!(
                            "fos zone create: new files are already at {target_disp}, but host zone path validation failed ({}) and rollback failed: {}",
                            visible(&e),
                            visible(&re.to_string())
                        );
                        if had_target {
                            msg.push_str(&format!("; the previous files lie in {old_disp}"));
                        }
                        msg.push_str("; the zone table was not updated");
                        return Err(HostZoneFillError::PlacingNewFailed(msg));
                    }
                }
            }
        };
        if had_target {
            #[cfg(test)]
            let old_res = if self.host_zone_cleanup_fail {
                Err(format!(
                    "remove `{}`: injected cleanup failure",
                    old.display()
                ))
            } else {
                remove_if_present(&old)
            };
            #[cfg(not(test))]
            let old_res = remove_if_present(&old);
            if let Err(why) = old_res {
                return Err(HostZoneFillError::AfterSwapCleanup {
                    host_root,
                    old: old.display().to_string(),
                    why,
                });
            }
        }
        Ok(host_root)
    }

    fn make_confined_zone_shell(&self, rec: &ZoneRecord) -> Self {
        let mut child = Self::new();
        child.ext4_root_path = self.ext4_root_path.clone();
        child.ext4_root_session = self.ext4_root_session.clone();
        child.ffsd_client = self
            .ffsd_client
            .as_ref()
            .map(|c| c.with_scoped_client_id(&zone_ffsd_scope(&rec.name, rec.incarnation)));
        child.zone_jail_root = Some(rec.root_path.clone());
        child.zone_host_root = if self.has_ext4_root() {
            None
        } else {
            rec.host_root.as_ref().map(PathBuf::from)
        };
        child.zone_read_only = rec.rights == "ro";
        child.stdout_captured = self.stdout_captured;
        child.stdout_is_terminal = self.stdout_is_terminal;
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
                "IMAGE_NOT_VERIFIED: nothing says that the files of zone `{}` came from `{}`. Destroy it and create it again. {own}\n",
                visible(name),
                visible(image)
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
                    stderr.push_str(&format!(
                        "fos zone exec: `{}`: {}\n",
                        visible(path),
                        visible(&e)
                    ));
                    let refused = e.contains("PERMISSION_DENIED");
                    return Err(if refused { DENIED } else { INTERNAL });
                }
            };
            let (code, why) = why_not_started(&file, HOST_MACHINE);
            let digest = rec.image_digest.as_deref().unwrap_or("no digest");
            stderr.push_str(&format!(
                "{code}: {} (sha256 {}) in zone `{}` of `{}` ({}) was not started: {why}. {own}\n",
                visible(path),
                sha256_hex(&file),
                visible(name),
                visible(image),
                visible(digest)
            ));
            return Err(UNSUPPORTED);
        }
        if fixture {
            return Ok(());
        }
        let visible_paths: Vec<String> = paths.iter().map(String::as_str).map(visible).collect();
        stderr.push_str(&format!(
            "COMMAND_NOT_FOUND: `{}` has no {}. {own}\n",
            visible(image),
            visible_paths.join(", no ")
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
    /// with `--overwrite`, and anything that cannot be removed is found before any write.
    fn zone_place_is_free(&self, root: &str, overwrite: bool) -> Result<(), String> {
        let vol = self.open_ext4()?;
        match vol.stat(root) {
            Ok(st) if !overwrite => {
                let occupied = st.kind != EntryKind::Directory
                    || vol
                        .list_dir(root)?
                        .iter()
                        .any(|e| e.name != "." && e.name != "..");
                if occupied {
                    return Err(format!(
                        "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                    ));
                }
            }
            Err(e) if !is_ext4_not_found(&e) => return Err(e),
            _ => {}
        }
        let (zones, name) = root.rsplit_once('/').ok_or("a zone has a place")?;
        let (stage, old) = (
            format!("{zones}/.new.{name}"),
            format!("{zones}/.old.{name}"),
        );
        check_removable_ext4_tree(&vol, root, 0)?;
        check_removable_ext4_tree(&vol, &stage, 0)?;
        check_removable_ext4_tree(&vol, &old, 0)?;
        Ok(())
    }

    /// Give a zone its first files: all of them or none. They get their place when all
    /// are written, and only then does what was there go.
    #[cfg(test)]
    fn fill_ext4_zone(
        &self,
        root: &str,
        fill: impl FnOnce(&mut Ext4Backend, &str) -> Result<(), String>,
    ) -> Result<(), Ext4ZoneFillError> {
        let mut ignored = None;
        self.fill_ext4_zone_inner(root, true, ZoneStateCommit::None, &mut ignored, fill)
    }

    #[cfg(test)]
    fn fill_ext4_zone_with_state(
        &self,
        root: &str,
        zones_state: Option<&[u8]>,
        fill: impl FnOnce(&mut Ext4Backend, &str) -> Result<(), String>,
    ) -> Result<(), Ext4ZoneFillError> {
        let commit =
            zones_state.map_or(ZoneStateCommit::None, |b| ZoneStateCommit::Raw(b.to_vec()));
        let mut ignored = None;
        self.fill_ext4_zone_inner(root, true, commit, &mut ignored, fill)
    }

    fn fill_ext4_zone_inner(
        &self,
        root: &str,
        overwrite: bool,
        state_commit: ZoneStateCommit,
        committed_zones_out: &mut Option<ZoneRegistryState>,
        fill: impl FnOnce(&mut Ext4Backend, &str) -> Result<(), String>,
    ) -> Result<(), Ext4ZoneFillError> {
        let (zones, name) = root
            .rsplit_once('/')
            .ok_or_else(|| Ext4ZoneFillError::BeforeWrite("a zone has a place".into()))?;
        let (stage, old) = (
            format!("{zones}/.new.{name}"),
            format!("{zones}/.old.{name}"),
        );
        let zone_dir_exists = || {
            Ext4ZoneFillError::ZoneExists(format!(
                "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
            ))
        };
        let _lease_guard = self
            .acquire_zones_state_lease_if_ffsd()
            .map_err(Ext4ZoneFillError::BeforeWrite)?;
        let mut vol = self.open_ext4().map_err(Ext4ZoneFillError::BeforeWrite)?;
        let state_bytes: Option<(Option<ZoneRegistryState>, Vec<u8>)> = match state_commit {
            #[cfg(test)]
            ZoneStateCommit::None => None,
            #[cfg(test)]
            ZoneStateCommit::Raw(bytes) => Some((None, bytes)),
            ZoneStateCommit::Insert(mut rec) => {
                let mut fresh =
                    read_zones_state_from_vol(&vol).map_err(Ext4ZoneFillError::BeforeWrite)?;
                if let Some(prev) = fresh.zones.get(&rec.name) {
                    if prev.state == "open" {
                        return Err(Ext4ZoneFillError::ZoneExists(format!(
                            "ZONE_EXISTS: zone `{}` is already open",
                            rec.name
                        )));
                    }
                    rec.incarnation = prev.incarnation.saturating_add(1);
                }
                fresh.zones.insert(rec.name.clone(), *rec);
                let encoded = fresh.encode().map_err(|e| {
                    Ext4ZoneFillError::BeforeWrite(format!("invalid zone record: {e}"))
                })?;
                Some((Some(fresh), encoded.into_bytes()))
            }
        };
        if overwrite {
            check_removable_ext4_tree(&vol, root, 0).map_err(Ext4ZoneFillError::BeforeWrite)?;
            check_removable_ext4_tree(&vol, &old, 0).map_err(Ext4ZoneFillError::BeforeWrite)?;
        } else {
            match vol.stat(root) {
                Ok(st) => {
                    let occupied = st.kind != EntryKind::Directory
                        || vol
                            .list_dir(root)
                            .map_err(Ext4ZoneFillError::BeforeWrite)?
                            .iter()
                            .any(|e| e.name != "." && e.name != "..");
                    if occupied {
                        return Err(zone_dir_exists());
                    }
                }
                Err(e) if is_ext4_not_found(&e) => {}
                Err(e) => return Err(Ext4ZoneFillError::BeforeWrite(e)),
            }
        }
        check_removable_ext4_tree(&vol, &stage, 0).map_err(Ext4ZoneFillError::BeforeWrite)?;

        if let Err(why) = remove_ext4_tree(&mut vol, &stage, 0) {
            return Err(Ext4ZoneFillError::PreCleanLeftover {
                root: root.to_string(),
                leftover: stage,
                why,
            });
        }
        if overwrite && let Err(why) = remove_ext4_tree(&mut vol, &old, 0) {
            return Err(Ext4ZoneFillError::PreCleanLeftover {
                root: root.to_string(),
                leftover: old,
                why,
            });
        }

        if let Err(why) = vol.mkdir_p(&stage).and_then(|_| fill(&mut vol, &stage)) {
            let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
            return Err(Ext4ZoneFillError::BeforeSwap {
                root: root.to_string(),
                stage,
                why,
                stage_left,
            });
        }

        let mut removed_empty = false;
        let had_old = if overwrite {
            match vol.rename(root, &old) {
                Ok(()) => true,
                Err(e) if is_ext4_not_found(&e) => false,
                Err(why) => {
                    // Only when the volume is still healthy and confirms `root` is intact and
                    // `old` is absent do we know nothing moved.
                    let confirmed_unmoved = vol.stat(root).is_ok()
                        && vol.stat(&old).err().is_some_and(|e| is_ext4_not_found(&e));
                    if confirmed_unmoved {
                        let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                        return Err(Ext4ZoneFillError::BeforeSwap {
                            root: root.to_string(),
                            stage,
                            why,
                            stage_left,
                        });
                    }
                    return Err(Ext4ZoneFillError::MovingOldUncertain {
                        root: root.to_string(),
                        old,
                        stage,
                        why,
                    });
                }
            }
        } else {
            match vol.stat(root) {
                Ok(st) => {
                    if st.kind != EntryKind::Directory {
                        let mut msg = format!(
                            "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                        );
                        if let Err(ce) = remove_ext4_tree(&mut vol, &stage, 0) {
                            msg.push_str(&format!("; {stage} may be left over: {ce}"));
                        }
                        return Err(Ext4ZoneFillError::ZoneExists(msg));
                    }
                    if let Err(why) = vol.rmdir(root)
                        && !is_ext4_not_found(&why)
                    {
                        match vol.stat(root) {
                            Ok(_) => {
                                let mut msg = format!(
                                    "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                                );
                                if let Err(ce) = remove_ext4_tree(&mut vol, &stage, 0) {
                                    msg.push_str(&format!("; {stage} may be left over: {ce}"));
                                }
                                return Err(Ext4ZoneFillError::ZoneExists(msg));
                            }
                            // It is gone, and only the answer was lost.
                            Err(e) if is_ext4_not_found(&e) => {}
                            Err(_) => {
                                return Err(Ext4ZoneFillError::RemovingEmptyUncertain {
                                    root: root.to_string(),
                                    stage,
                                    why,
                                });
                            }
                        }
                    }
                    removed_empty = true;
                    false
                }
                Err(e) if is_ext4_not_found(&e) => false,
                Err(why) => {
                    let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                    return Err(Ext4ZoneFillError::BeforeSwap {
                        root: root.to_string(),
                        stage,
                        why,
                        stage_left,
                    });
                }
            }
        };

        if let Err(why) = vol.rename(&stage, root)
            && !(is_ffsd_uncertain_write_err(&why) && has_moved(&vol, &stage, root))
        {
            if had_old {
                match vol.rename(&old, root) {
                    Ok(()) => {
                        let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                        return Err(Ext4ZoneFillError::BeforeSwap {
                            root: root.to_string(),
                            stage,
                            why,
                            stage_left,
                        });
                    }
                    Err(restore_err) => {
                        // If the session is still healthy and confirms `root` is absent, we know
                        // the new files stayed in `stage`; otherwise (e.g. Phase-2 sync failure)
                        // disk state at `root` cannot be known.
                        let confirmed_absent =
                            vol.stat(root).err().is_some_and(|e| is_ext4_not_found(&e));
                        let stage_err = if confirmed_absent {
                            remove_ext4_tree(&mut vol, &stage, 0).err()
                        } else {
                            None
                        };
                        return Err(Ext4ZoneFillError::PlacingNewFailed {
                            root: root.to_string(),
                            stage,
                            why,
                            disk_unknown: !confirmed_absent,
                            stranded: Some(Box::new(StrandedZone {
                                old,
                                restore_err,
                                stage_err,
                            })),
                        });
                    }
                }
            }
            if !overwrite && vol.stat(&stage).is_ok() && vol.stat(root).is_ok() {
                let mut msg = format!(
                    "ZONE_DIR_EXISTS: {root} has the files of an earlier zone. No zone was created. Name another, or replace them with --overwrite"
                );
                if let Err(ce) = remove_ext4_tree(&mut vol, &stage, 0) {
                    msg.push_str(&format!("; {stage} may be left over: {ce}"));
                }
                return Err(Ext4ZoneFillError::ZoneExists(msg));
            }
            let confirmed_absent = vol.stat(root).err().is_some_and(|e| is_ext4_not_found(&e));
            if confirmed_absent {
                let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                return Err(zone_taken_back(root, stage, why, stage_left, removed_empty));
            }
            return Err(Ext4ZoneFillError::PlacingNewFailed {
                root: root.to_string(),
                stage,
                why,
                disk_unknown: true,
                stranded: None,
            });
        }

        // Persist `zones.state` on the same healthy handle BEFORE removing `old`, so the zone
        // table and `/zones/<name>` never contradict each other while the image is healthy.
        let mut zones_persisted = false;
        if let Some((fresh_zones, encoded)) = state_bytes {
            if let Err(why) = vol
                .mkdir_p("/var/lib/fos")
                .and_then(|_| vol.write_file(ZONES_STATE_PATH, &encoded))
            {
                if matches!(vol, Ext4Backend::FfsdSocket(_)) && is_ffsd_uncertain_write_err(&why) {
                    return Err(Ext4ZoneFillError::PersistFailed {
                        root: root.to_string(),
                        old: had_old.then_some(old),
                        stage,
                        why,
                        moved_new_back_to_stage: false,
                        rollback_err:
                            "skipped rollback because on-disk zones.state outcome is unknown".into(),
                    });
                }
                match vol.rename(root, &stage) {
                    Ok(()) => {
                        if had_old {
                            match vol.rename(&old, root) {
                                Ok(()) => {
                                    let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                                    return Err(Ext4ZoneFillError::BeforeSwap {
                                        root: root.to_string(),
                                        stage,
                                        why: format!(
                                            "save {ZONES_STATE_PATH} failed ({why}); restored previous zone"
                                        ),
                                        stage_left,
                                    });
                                }
                                Err(rollback_err) => {
                                    return Err(Ext4ZoneFillError::PersistFailed {
                                        root: root.to_string(),
                                        old: Some(old),
                                        stage,
                                        why,
                                        moved_new_back_to_stage: true,
                                        rollback_err,
                                    });
                                }
                            }
                        }
                        let stage_left = remove_ext4_tree(&mut vol, &stage, 0).err();
                        let why = format!(
                            "save {ZONES_STATE_PATH} failed ({why}); removed new zone files"
                        );
                        return Err(zone_taken_back(root, stage, why, stage_left, removed_empty));
                    }
                    Err(rollback_err) => {
                        return Err(Ext4ZoneFillError::PersistFailed {
                            root: root.to_string(),
                            old: had_old.then_some(old),
                            stage,
                            why,
                            moved_new_back_to_stage: false,
                            rollback_err,
                        });
                    }
                }
            }
            if let Some(zones) = fresh_zones {
                *committed_zones_out = Some(zones);
            }
            zones_persisted = true;
        }

        if had_old && let Err(why) = remove_ext4_tree(&mut vol, &old, 0) {
            return Err(Ext4ZoneFillError::AfterSwapCleanup {
                old,
                why,
                zones_persisted,
            });
        }
        Ok(())
    }
}

struct FfsdZonesLeaseGuard {
    client: FfsdClient,
    lease_id: u64,
}

impl Drop for FfsdZonesLeaseGuard {
    fn drop(&mut self) {
        drop(self.client.lease_release(self.lease_id));
    }
}

enum ZoneStateCommit {
    #[cfg(test)]
    None,
    #[cfg(test)]
    Raw(Vec<u8>),
    Insert(Box<ZoneRecord>),
}

fn read_zones_state_from_vol(vol: &Ext4Backend) -> Result<ZoneRegistryState, String> {
    match vol.read_file(ZONES_STATE_PATH) {
        Ok(raw) => {
            let text = std::str::from_utf8(&raw)
                .map_err(|e| format!("corrupt {ZONES_STATE_PATH}: non-utf8: {e}"))?;
            ZoneRegistryState::decode(text).map_err(|e| format!("corrupt {ZONES_STATE_PATH}: {e}"))
        }
        Err(e) if is_ext4_not_found(&e) => Ok(ZoneRegistryState::empty()),
        Err(e) => Err(
            if ext4_error_exit_code(&e).is_some() || matches!(vol, Ext4Backend::FfsdSocket(_)) {
                e
            } else {
                format!("read {ZONES_STATE_PATH}: {e}")
            },
        ),
    }
}

/// The new files are gone again and nothing stands at `root`. That was so before too, unless an
/// empty directory had to make room for them.
fn zone_taken_back(
    root: &str,
    stage: String,
    why: String,
    stage_left: Option<String>,
    removed_empty: bool,
) -> Ext4ZoneFillError {
    let root = root.to_string();
    if !removed_empty {
        return Ext4ZoneFillError::BeforeSwap {
            root,
            stage,
            why,
            stage_left,
        };
    }
    let why = match stage_left {
        Some(e) => format!("{why}; {stage} may be left over: {e}"),
        None => why,
    };
    Ext4ZoneFillError::PlacingNewFailed {
        root,
        stage,
        why,
        disk_unknown: false,
        stranded: None,
    }
}

/// True if `from` stands at `to` now, so a rename without an answer did its work.
fn has_moved(vol: &Ext4Backend, from: &str, to: &str) -> bool {
    vol.stat(to).is_ok() && vol.stat(from).err().is_some_and(|e| is_ext4_not_found(&e))
}

fn is_ffsd_uncertain_write_err(why: &str) -> bool {
    matches!(
        why.split(':').next().unwrap_or_default().trim(),
        "OUTCOME_UNKNOWN" | "PROTOCOL_MISMATCH" | "STALE_MOUNT_GEN" | "ACTIVATION_CANCELLED"
    )
}

enum HostZoneFillError {
    ZoneExists(String),
    BeforeSwap(String),
    PlacingNewFailed(String),
    AfterSwapCleanup {
        host_root: String,
        old: String,
        why: String,
    },
}

/// The previous files of a zone that could not go back to their place.
#[derive(Debug, PartialEq, Eq)]
struct StrandedZone {
    old: String,
    restore_err: String,
    stage_err: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
enum Ext4ZoneFillError {
    /// Refused because an existing open zone or occupied zone directory must not be replaced
    /// without `--overwrite`.
    ZoneExists(String),
    /// Refused before any byte was written (`open_ext4`, pre-scan, or invalid root path).
    BeforeWrite(String),
    /// Failed while removing a pre-existing `.new.<name>` or `.old.<name>` leftover.
    PreCleanLeftover {
        root: String,
        leftover: String,
        why: String,
    },
    /// Failed during staging (`mkdir_p`/`fill`), or rename/persist failed and the previous tree
    /// was confirmed intact or restored.
    BeforeSwap {
        root: String,
        stage: String,
        why: String,
        stage_left: Option<String>,
    },
    /// Removing the empty directory at `root` failed, and the volume cannot say whether it is gone.
    RemovingEmptyUncertain {
        root: String,
        stage: String,
        why: String,
    },
    /// `rename(root, &old)` failed and the volume session can no longer confirm disk state.
    MovingOldUncertain {
        root: String,
        old: String,
        stage: String,
        why: String,
    },
    /// `rename(&stage, root)` failed and the previous tree could not be restored at `root`.
    PlacingNewFailed {
        root: String,
        stage: String,
        why: String,
        disk_unknown: bool,
        stranded: Option<Box<StrandedZone>>,
    },
    /// New files reached `root`, then writing `/var/lib/fos/zones.state` failed and rolling back
    /// `root` did not restore the previous tree.
    PersistFailed {
        root: String,
        old: Option<String>,
        stage: String,
        why: String,
        moved_new_back_to_stage: bool,
        rollback_err: String,
    },
    /// New files are at `root` (and `zones.state` is saved when `zones_persisted` is true),
    /// and removing `old` failed afterwards.
    AfterSwapCleanup {
        old: String,
        why: String,
        zones_persisted: bool,
    },
}

impl std::fmt::Display for Ext4ZoneFillError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZoneExists(why) | Self::BeforeWrite(why) => f.write_str(why),
            Self::PreCleanLeftover { leftover, why, .. } => {
                write!(f, "clearing leftover {leftover} failed: {why}")
            }
            Self::BeforeSwap {
                stage,
                why,
                stage_left,
                ..
            } => {
                f.write_str(why)?;
                if let Some(clean_err) = stage_left {
                    write!(f, "; {stage} may be left over: {clean_err}")?;
                }
                Ok(())
            }
            Self::RemovingEmptyUncertain { root, stage, why } => write!(
                f,
                "removing the empty {root} failed: {why}; it may be gone; {stage} remains staged"
            ),
            Self::MovingOldUncertain {
                root,
                old,
                stage,
                why,
            } => write!(
                f,
                "moving {root} to {old} failed: {why}; disk state is unknown; {stage} remains staged"
            ),
            Self::PlacingNewFailed {
                root,
                stage,
                why,
                disk_unknown,
                stranded,
            } => {
                write!(f, "placing {root} failed: {why}")?;
                if *disk_unknown {
                    write!(f, "; disk state is unknown ({root} or {stage})")?;
                }
                if let Some(zone) = stranded {
                    write!(f, "; previous files in {}", zone.old)?;
                }
                Ok(())
            }
            Self::PersistFailed {
                root,
                old,
                why,
                rollback_err,
                ..
            } => {
                write!(
                    f,
                    "saving {ZONES_STATE_PATH} after placing {root} failed: {why} (rollback: {rollback_err})"
                )?;
                if let Some(old_path) = old {
                    write!(f, "; previous files in {old_path}")?;
                }
                Ok(())
            }
            Self::AfterSwapCleanup { old, why, .. } => {
                write!(f, "{why}; what is left lies in {old}")
            }
        }
    }
}

/// Where the previous files of a zone are after moving them back from `old` to `root` failed.
fn previous_files_place(old: &str, root: &str, unknown: bool) -> String {
    if unknown {
        format!(
            "may lie in {} or be back at {}",
            visible(old),
            visible(root)
        )
    } else {
        format!("lie in {}", visible(old))
    }
}

fn format_ext4_zone_fill_error(
    name: &str,
    from_image: Option<(&str, &str)>,
    err: &Ext4ZoneFillError,
) -> String {
    let tail = from_image.map_or_else(String::new, |(_, zroot)| {
        format!(
            "\nThe plane still has its copy in {}. The next try needs --overwrite",
            visible(zroot)
        )
    });
    let from_label = from_image.map_or_else(String::new, |(image, _)| {
        format!(" from `{}`", visible(image))
    });
    match err {
        Ext4ZoneFillError::ZoneExists(e) => format!("{}{tail}\n", visible(e)),
        Ext4ZoneFillError::BeforeWrite(e) => match from_image {
            Some((image, _)) => format!(
                "fos zone create: no zone was created, because the volume did not take the files of `{}`: {}{tail}\n",
                visible(image),
                visible(e)
            ),
            None => format!(
                "fos zone create: no zone was created; ext4 seed failed: {}\n",
                visible(e)
            ),
        },
        Ext4ZoneFillError::PreCleanLeftover {
            root,
            leftover,
            why,
        } => format!(
            "fos zone create: no zone was created; clearing leftover {} failed: {}; {} and {ZONES_STATE_PATH} were not changed, though {} may be partially removed{tail}\n",
            visible(leftover),
            visible(why),
            visible(root),
            visible(leftover)
        ),
        Ext4ZoneFillError::BeforeSwap {
            root,
            stage,
            why,
            stage_left,
        } => {
            let mut msg = match from_image {
                Some((image, _)) => format!(
                    "fos zone create: no zone was created, because the volume did not take the files of `{}`: {}; {} and {ZONES_STATE_PATH} match their previous state",
                    visible(image),
                    visible(why),
                    visible(root)
                ),
                None => format!(
                    "fos zone create: no zone was created; ext4 seed failed: {}; {} and {ZONES_STATE_PATH} match their previous state",
                    visible(why),
                    visible(root)
                ),
            };
            if let Some(clean_err) = stage_left {
                msg.push_str(&format!(
                    "; {} may be left over: {}",
                    visible(stage),
                    visible(clean_err)
                ));
            }
            format!("{msg}{tail}\n")
        }
        Ext4ZoneFillError::RemovingEmptyUncertain { root, stage, why } => format!(
            "fos zone create: no zone was created; removing the empty {} failed: {}; it may be gone, {} remains staged and {ZONES_STATE_PATH} was not changed{tail}\n",
            visible(root),
            visible(why),
            visible(stage)
        ),
        Ext4ZoneFillError::MovingOldUncertain {
            root,
            old,
            stage,
            why,
        } => format!(
            "fos zone create: moving existing {} to {} failed: {}; disk state is unknown ({} may still hold the previous zone or may have moved to {}, leaving {} absent); {} remains staged and {ZONES_STATE_PATH} was not changed{tail}\n",
            visible(root),
            visible(old),
            visible(why),
            visible(root),
            visible(old),
            visible(root),
            visible(stage)
        ),
        Ext4ZoneFillError::PlacingNewFailed {
            root,
            stage,
            why,
            disk_unknown,
            stranded,
        } => {
            let mut msg = if *disk_unknown {
                format!(
                    "fos zone create: placing new zone{from_label} at {} failed: {}; disk state is unknown ({} may already hold the new files or may be absent with {} left over)",
                    visible(root),
                    visible(why),
                    visible(root),
                    visible(stage)
                )
            } else {
                format!(
                    "fos zone create: placing new zone{from_label} at {} failed: {}; {} is now absent",
                    visible(root),
                    visible(why),
                    visible(root)
                )
            };
            if let Some(zone) = stranded {
                // If nothing stands at `root`, they did not get there.
                let unknown = *disk_unknown && is_ffsd_uncertain_write_err(&zone.restore_err);
                msg.push_str(&format!(
                    "; the previous files {} (restore failed: {})",
                    previous_files_place(&zone.old, root, unknown),
                    visible(&zone.restore_err)
                ));
                if let Some(se) = &zone.stage_err {
                    msg.push_str(&format!(
                        "; {} may be left over: {}",
                        visible(stage),
                        visible(se)
                    ));
                }
            }
            msg.push_str(&format!("; {ZONES_STATE_PATH} was not updated{tail}\n"));
            msg
        }
        Ext4ZoneFillError::PersistFailed {
            root,
            old,
            stage,
            why,
            moved_new_back_to_stage,
            rollback_err,
        } => {
            let mut msg = if *moved_new_back_to_stage {
                format!(
                    "fos zone create: saving {ZONES_STATE_PATH} failed: {}; moved new files{from_label} back to {} but restoring {} failed: {}; disk state at {} may be absent or restored, and on-disk {ZONES_STATE_PATH} may be unchanged or updated while the in-memory zone table was not updated",
                    visible(why),
                    visible(stage),
                    visible(root),
                    visible(rollback_err),
                    visible(root)
                )
            } else {
                let place = if is_ffsd_uncertain_write_err(rollback_err) {
                    format!("may be at {} or back in {}", visible(root), visible(stage))
                } else {
                    format!("are already at {}", visible(root))
                };
                format!(
                    "fos zone create: new files{from_label} {place}, but saving {ZONES_STATE_PATH} failed: {} (rollback failed: {}); on-disk {ZONES_STATE_PATH} may be unchanged or updated and the in-memory zone table was not updated",
                    visible(why),
                    visible(rollback_err)
                )
            };
            if let Some(old_path) = old {
                // The step back reaches them only after the new files have left their place.
                let place = if *moved_new_back_to_stage {
                    previous_files_place(old_path, root, is_ffsd_uncertain_write_err(rollback_err))
                } else {
                    format!("lie in {}", visible(old_path))
                };
                msg.push_str(&format!("; the previous files {place}"));
            }
            format!("{msg}{tail}\n")
        }
        Ext4ZoneFillError::AfterSwapCleanup {
            old,
            why,
            zones_persisted,
        } => {
            if *zones_persisted {
                format!(
                    "fos zone create: zone `{}` is now the new one{from_label} and its zone record was saved, but removing the previous tree failed: {}; what is left lies in {}\n",
                    visible(name),
                    visible(why),
                    visible(old)
                )
            } else {
                format!(
                    "fos zone create: files for zone `{}` are now the new ones{from_label}, though {ZONES_STATE_PATH} was not updated, and removing the previous tree failed: {}; what is left lies in {}\n",
                    visible(name),
                    visible(why),
                    visible(old)
                )
            }
        }
    }
}

/// Check that a directory tree (if present) contains only removable regular files
/// and directories without writing any byte to the volume.
fn check_removable_ext4_tree(vol: &Ext4Backend, dir: &str, depth: usize) -> Result<(), String> {
    if depth > MAX_CALL_DEPTH {
        return Err("ext4 directory nesting depth exceeded".into());
    }
    let st = match vol.stat(dir) {
        Ok(st) => st,
        Err(e) if is_ext4_not_found(&e) => return Ok(()),
        Err(e) => return Err(e),
    };
    match st.kind {
        EntryKind::Directory => {}
        EntryKind::File => return Err(format!("cannot remove non-directory `{dir}`")),
        EntryKind::Special(_) => {
            return Err(format!("cannot remove unsupported entry type `{dir}`"));
        }
    }
    for entry in vol.list_dir(dir)? {
        if entry.name == "." || entry.name == ".." {
            continue;
        }
        let path = format!("{dir}/{}", entry.name);
        match entry.kind {
            EntryKind::Directory => check_removable_ext4_tree(vol, &path, depth + 1)?,
            EntryKind::File => {}
            EntryKind::Special(_) => {
                return Err(format!("cannot remove unsupported entry type `{path}`"));
            }
        }
    }
    Ok(())
}

/// Remove a directory of the volume and everything in it. It may be absent.
fn remove_ext4_tree(vol: &mut Ext4Backend, dir: &str, depth: usize) -> Result<(), String> {
    if depth == 0 {
        check_removable_ext4_tree(vol, dir, 0)?;
    }
    remove_ext4_tree_unchecked(vol, dir, depth)
}

fn remove_ext4_tree_unchecked(
    vol: &mut Ext4Backend,
    dir: &str,
    depth: usize,
) -> Result<(), String> {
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
            EntryKind::Directory => remove_ext4_tree_unchecked(vol, &path, depth + 1)?,
            EntryKind::File => vol.unlink(&path)?,
            EntryKind::Special(_) => {
                return Err(format!("cannot remove unsupported entry type `{path}`"));
            }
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
const DEADLINE: i32 = 8;
const PARTIAL: i32 = 10;
const UNKNOWN_OUTCOME: i32 = 11;
const FINDINGS: i32 = 13;
const INTEGRITY: i32 = 14;
const UNSUPPORTED: i32 = 15;
const INTERNAL: i32 = 16;
const TERMINATE: i32 = 94;

/// The exit code and the text for a report of `plane.doctor`. A `full` one, for a person
/// at a terminal, also has what counts the work of everybody.
fn doctor_text(rep: &PlaneReply, full: bool) -> Result<(i32, String), String> {
    let data = &all_visible(&rep.data);
    let status = req_str(data, "overall_status")?;
    if !matches!(status, "passed" | "failed" | "did-not-run") {
        return Err("overall_status".to_string());
    }
    let services_ready = req_i64(data, "services_ready")?;
    let services_total = req_i64(data, "services_total")?;
    let reads = match opt_i64(data, "observed_reads")? {
        Some(reads) => reads.to_string(),
        None if full => return Err("observed_reads".to_string()),
        None => "withheld".to_string(),
    };
    if full {
        for key in ["pre_tree_digest", "post_tree_digest"] {
            // `null` says that there is no profile folder to digest. A missing field is a hole.
            if !matches!(data.get(key), Some(JsonVal::Null)) {
                req_str(data, key)?;
            }
        }
    }
    let writes = req_i64(data, "observed_writes")?;
    let unchanged = req_bool(data, "tree_unchanged")?;
    let findings = req_arr(data, "findings")?;
    type Issue<'a> = (
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        &'a str,
        Vec<&'a str>,
    );
    let mut issues: Vec<Issue<'_>> = Vec::new();
    let mut any_passed = false;
    for f in findings {
        let cid = req_str(f, "check_id")?;
        let fst = req_str(f, "status")?;
        if !matches!(fst, "passed" | "failed" | "did-not-run") {
            return Err("status".to_string());
        }
        let inv = req_str(f, "invariant")?;
        let sev = req_str(f, "severity")?;
        let repair = opt_str(f, "repair_action")?.unwrap_or("-");
        let detail = req_str(f, "detail")?;
        let raw_missing = match f.get("missing_prerequisites") {
            None if !full => &[],
            _ => req_arr(f, "missing_prerequisites")?,
        };
        let mut missing = Vec::with_capacity(raw_missing.len());
        for item in raw_missing {
            let s = item
                .as_str()
                .ok_or_else(|| "missing_prerequisites".to_string())?;
            missing.push(s);
        }
        if fst == "passed" {
            any_passed = true;
        } else if fst != "did-not-run" || sev != "info" {
            issues.push((cid, fst, inv, sev, repair, detail, missing));
        }
    }
    let mut out = format!(
        "doctor status={status} services_ready={services_ready}/{services_total} reads={reads} writes={writes} tree_unchanged={unchanged} checks={} issues={}\n",
        findings.len(),
        issues.len()
    );
    for (cid, fst, inv, sev, repair, detail, missing) in issues {
        if missing.is_empty() {
            out.push_str(&format!(
                "finding check={cid} status={fst} invariant={inv} severity={sev} repair={repair} detail={detail}\n"
            ));
        } else {
            out.push_str(&format!(
                "finding check={cid} status={fst} invariant={inv} severity={sev} repair={repair} missing=[{}] detail={detail}\n",
                missing.join(",")
            ));
        }
    }
    out.push_str(&doctor_logs(data, full)?);
    Ok((doctor_exit(status, any_passed), out))
}

/// The logs of the plane that need somebody: which takes no change now, which could not keep
/// a refusal, and from which a torn last line was cut. An agent gets no numbers.
fn doctor_logs(report: &JsonVal, full: bool) -> Result<String, String> {
    let logs = report
        .get("logs")
        .filter(|logs| matches!(logs, JsonVal::Obj(_)))
        .ok_or_else(|| "logs".to_string())?;
    let mut out = String::new();
    for row in req_arr(logs, "not_writable")? {
        let store = visible(req_str(row, "store")?);
        let reason = visible(req_str(row, "reason")?);
        out.push_str(&format!("log={store} writable=false reason={reason}\n"));
    }
    for row in req_arr(logs, "lost_refusals")? {
        let store = visible(req_str(row, "store")?);
        let lost = match row.get("by_method") {
            Some(JsonVal::Obj(by_method)) if !by_method.is_empty() => {
                let mut counts = Vec::with_capacity(by_method.len());
                for (method, n) in by_method {
                    let n = n.as_u64().ok_or_else(|| "by_method".to_string())?;
                    counts.push(format!("{}:{n}", visible(method)));
                }
                format!("[{}]", counts.join(","))
            }
            None | Some(JsonVal::Null) if !full => "true".to_string(),
            _ => return Err("by_method".to_string()),
        };
        out.push_str(&format!("log={store} lost_refusals={lost}\n"));
    }
    for row in req_arr(logs, "cut_lines")? {
        let log = visible(req_str(row, "log")?);
        let copied = req_bool(row, "copied")?;
        out.push_str(&format!("log={log} cut_line=true copied={copied}"));
        if full {
            let (offset, bytes) = (req_u64(row, "offset")?, req_u64(row, "bytes")?);
            let digest = visible(req_str(row, "blake3")?);
            out.push_str(&format!(" offset={offset} bytes={bytes} blake3={digest}"));
        }
        out.push('\n');
    }
    Ok(out)
}

/// The exit code of a verdict of `plane.doctor`. Checks that did not run are a partial answer
/// only if another one passed. With none, there is no answer.
fn doctor_exit(overall: &str, any_passed: bool) -> i32 {
    match overall {
        "passed" => 0,
        "failed" => FINDINGS,
        _ if any_passed => PARTIAL,
        _ => UNAVAILABLE,
    }
}

enum CheckedOutcome {
    Ok(String),
    WithExit {
        code: i32,
        text: String,
    },
    Malformed(String),
    Refused {
        code: &'static str,
        class: &'static str,
        message: String,
    },
}

fn emit_shell_refusal(
    code: &str,
    class: &str,
    message: &str,
    want_json: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> i32 {
    if want_json {
        emit_json_line(stdout, &refusal(code, class, message, "none", false, None));
    } else {
        stderr.push_str(&format!("{code}: {}\n", visible(message)));
    }
    exit_for_class(class)
}

/// The exit code for a refusal of the file service or of a path, which starts
/// with its code.
///
/// `IO_TIMEOUT` maps to D.2 `deadline` (8). `ACTIVATION_CANCELLED` means `ffsd`
/// permanently cancelled the caller's activation and all child scopes, retiring
/// its watches and leases (`FOS-INV-50`), which maps to D.2 `terminate` (94).
pub(crate) fn ffsd_exit(refusal: &str) -> i32 {
    match refusal.split(':').next().unwrap_or_default() {
        "OUTCOME_UNKNOWN" => 11,
        "BAD_REQUEST" | "FRAME_TOO_LARGE" | "SOCKET_PATH_TOO_LONG" => 2,
        "NOT_FOUND" | "LEASE_NOT_FOUND" | "WATCH_NOT_FOUND" => NOT_FOUND,
        "IDEMPOTENCY_CONFLICT" | "IMAGE_BUSY" | "LEASE_CONFLICT" | "STALE_MOUNT_GEN" => CONFLICT,
        "EACCES" | "PERMISSION_DENIED" => DENIED,
        "LEASE_LIMIT_EXCEEDED" | "WATCH_LIMIT_EXCEEDED" => 6,
        "IO_TIMEOUT" => DEADLINE,
        "FS_ERROR" | "IO_ERROR" => 9,
        "IMAGE_UNCLEAN" | "PROTOCOL_ERROR" | "PROTOCOL_MISMATCH" => INTEGRITY,
        "TRACE_UNAVAILABLE" | "UNKNOWN_OP" => 15,
        "ACTIVATION_CANCELLED" => TERMINATE,
        _ => UNAVAILABLE,
    }
}

/// The exit code of a file command or a redirection that failed. It is 1, as in any shell, except
/// where a script has to tell the reason from a plain failure: the change may have happened, somebody
/// else has the lease or the image, the time was over, or the activation has ended.
fn file_error_exit(err: &str) -> i32 {
    match err.split(':').next().unwrap_or_default() {
        "OUTCOME_UNKNOWN" | "LEASE_CONFLICT" | "IO_TIMEOUT" | "ACTIVATION_CANCELLED" => {
            ffsd_exit(err)
        }
        _ => ext4_error_exit_code(err).unwrap_or(1),
    }
}

/// The exit code of `grep` for a file that it cannot read. There 1 says that no line matched.
fn grep_exit(code: i32) -> i32 {
    if code == 1 { 2 } else { code }
}

/// The exit code of a command whose redirected output could not be written. That failure takes the
/// place of its own code, except that nobody may take an unknown outcome for a known one.
fn lost_output_exit(status: i32, err: &str) -> i32 {
    if status == UNKNOWN_OUTCOME {
        status
    } else {
        file_error_exit(err)
    }
}

fn word_parts_have_background(parts: &[WordPart]) -> bool {
    parts.iter().any(|part| match part {
        WordPart::DoubleQuoted(inner) => word_parts_have_background(inner),
        WordPart::ParamDefault { default, .. } => word_parts_have_background(default),
        WordPart::CmdSubst(script) => {
            parse_script(script).is_ok_and(|ast| command_has_background(&ast))
        }
        WordPart::Literal(_)
        | WordPart::SingleQuoted(_)
        | WordPart::Var(_)
        | WordPart::SpecialVar(_) => false,
    })
}

fn word_has_background(word: &Word) -> bool {
    word_parts_have_background(&word.parts)
}

fn cond_expr_has_background(expr: &CondExpr) -> bool {
    match expr {
        CondExpr::Or(lhs, rhs) | CondExpr::And(lhs, rhs) => {
            cond_expr_has_background(lhs) || cond_expr_has_background(rhs)
        }
        CondExpr::Not(inner) => cond_expr_has_background(inner),
        CondExpr::Unary { arg, .. } | CondExpr::NonEmpty(arg) => word_has_background(arg),
        CondExpr::Binary { lhs, rhs, .. } => word_has_background(lhs) || word_has_background(rhs),
    }
}

fn command_has_background(cmd: &Command) -> bool {
    match cmd {
        Command::List(items) => items
            .iter()
            .any(|item| item.background || command_has_background(&item.cmd)),
        Command::Pipeline { stages, .. } => stages.iter().any(command_has_background),
        Command::AndOr { first, rest } => {
            command_has_background(first) || rest.iter().any(|(_, rhs)| command_has_background(rhs))
        }
        Command::If {
            branches,
            else_branch,
        } => {
            branches
                .iter()
                .any(|(cond, body)| command_has_background(cond) || command_has_background(body))
                || else_branch.as_deref().is_some_and(command_has_background)
        }
        Command::For { items, body, .. } => {
            items.iter().any(word_has_background) || command_has_background(body)
        }
        Command::While { cond, body } => {
            command_has_background(cond) || command_has_background(body)
        }
        Command::FuncDef { body, .. } => command_has_background(body),
        Command::DoubleBracket(expr) => cond_expr_has_background(expr),
        Command::Simple {
            assignments,
            argv,
            redirects,
        } => {
            assignments.iter().any(|a| word_has_background(&a.value))
                || argv.iter().any(word_has_background)
                || redirects.iter().any(|r| word_has_background(&r.target))
        }
    }
}

fn touch_host_path(path: &Path) -> Result<(), String> {
    let now = SystemTime::now();
    let times = FileTimes::new().set_accessed(now).set_modified(now);
    match fs::set_times(path, times) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            match OpenOptions::new().create_new(true).write(true).open(path) {
                Ok(_) => Ok(()),
                Err(w) if w.kind() == io::ErrorKind::AlreadyExists => {
                    fs::set_times(path, times).map_err(|s| s.to_string())
                }
                Err(w) => Err(w.to_string()),
            }
        }
        Err(e) => Err(e.to_string()),
    }
}

fn format_audit_covers(data: &JsonVal) -> Result<String, String> {
    let covers = data
        .get("covers")
        .filter(|v| matches!(v, JsonVal::Obj(_)))
        .ok_or_else(|| "covers".to_string())?;
    let reads = req_bool(covers, "reads").map_err(|_| "covers.reads".to_string())?;
    let sends =
        req_bool(covers, "network_sends").map_err(|_| "covers.network_sends".to_string())?;
    let past = req_bool(covers, "changes_past_this_server")
        .map_err(|_| "covers.changes_past_this_server".to_string())?;
    let raw_under = req_arr(covers, "changes_through_this_server_under")
        .map_err(|_| "covers.changes_through_this_server_under".to_string())?;
    let mut under = Vec::with_capacity(raw_under.len());
    for item in raw_under {
        let s = item
            .as_str()
            .ok_or_else(|| "covers.changes_through_this_server_under".to_string())?;
        under.push(visible(s));
    }
    Ok(format!(
        "reads={reads},network_sends={sends},changes_past_this_server={past},under=[{}]",
        under.join(",")
    ))
}

struct ValidatedFos {
    args: Vec<String>,
    want_json: bool,
    approval: Option<String>,
    deadline: Option<Deadline>,
    dry_run: Option<DryRunSupport>,
}

fn emit_fos_usage_error(
    msg: &str,
    usage: Option<&str>,
    want_json: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> i32 {
    let full = match usage {
        Some(u) => format!("{msg}\n{u}"),
        None => msg.to_string(),
    };
    if want_json {
        emit_json_line(
            stdout,
            &refusal("INVALID_ARGUMENT", "usage", &full, "none", false, None),
        );
    }
    stderr.push_str(&full);
    stderr.push('\n');
    2
}

fn looks_like_negative_number(tok: &str) -> bool {
    tok.len() >= 2 && tok.starts_with('-') && tok.as_bytes()[1..].iter().all(u8::is_ascii_digit)
}

/// `--json`, but neither `---` nor `-- a note`. After an option that takes a value, such a word is
/// a forgotten value and not the value: `--idem --dry-run` must not make a real change under the
/// key `--dry-run`. The form `--idem=--dry-run` takes any text.
fn looks_like_an_option(tok: &str) -> bool {
    tok.strip_prefix("--").is_some_and(|name| {
        name.starts_with(|c: char| c.is_ascii_lowercase())
            && name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}

/// An option and its value as `validate_fos_command` takes them, with a space in front.
fn option_with_value(name: &str, value: &str) -> String {
    let between = if looks_like_an_option(value) {
        '='
    } else {
        ' '
    };
    format!(" {name}{between}{}", shell_quote_arg(value))
}

/// Central option and argument validator driven directly by `completion::FOS_COMMANDS`.
/// Every `fos` invocation passes through this single gate before sending any request
/// or mutating any local state.
fn validate_fos_command(
    args: &[String],
    plane_connected: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> Result<ValidatedFos, i32> {
    if args.is_empty() {
        stderr.push_str(fos_parent_usage(""));
        stderr.push('\n');
        return Err(2);
    }
    let arg_refs: Vec<&str> = args.iter().map(String::as_str).collect();
    let (spec, consumed) = match lookup_fos_command(&arg_refs) {
        FosLookup::Found { spec, consumed } => (spec, consumed),
        FosLookup::MissingAction { usage, .. } => {
            let want_json = args.iter().any(|t| t == "--json");
            return Err(emit_fos_usage_error(usage, None, want_json, stdout, stderr));
        }
        FosLookup::UnknownAction { sub, usage } => {
            let bad = args.get(1).map(String::as_str).unwrap_or("");
            let want_json = args.iter().any(|t| t == "--json");
            let msg = if bad.starts_with('-') {
                if matches!(sub, "secret" | "crash") {
                    format!("fos {sub}: unknown option")
                } else {
                    let shown = bad.split_once('=').map_or(bad, |(opt, _)| opt);
                    format!("fos {sub}: unknown option `{shown}`")
                }
            } else {
                format!("fos {sub}: unknown action `{bad}`")
            };
            return Err(emit_fos_usage_error(
                &msg,
                Some(usage),
                want_json,
                stdout,
                stderr,
            ));
        }
        FosLookup::UnknownSubcommand => {
            let bad = args[0].as_str();
            let want_json = args.iter().any(|t| t == "--json");
            let msg = if bad.starts_with('-') {
                let shown = bad.split_once('=').map_or(bad, |(opt, _)| opt);
                format!("fos: unknown option `{shown}`")
            } else {
                format!("fos: unknown subcommand `{bad}`")
            };
            return Err(emit_fos_usage_error(
                &msg,
                Some(fos_parent_usage("")),
                want_json,
                stdout,
                stderr,
            ));
        }
    };

    let tail = &args[consumed..];
    let cmd_name = spec.display_name();
    let want_json_for_err = if spec.supports_json {
        let mut found = false;
        let mut j = 0;
        let mut pre_pos = 0usize;
        while j < tail.len() {
            let t = tail[j].as_str();
            if t == "--" {
                break;
            }
            if spec.raw_content_pos == Some(pre_pos) && !t.starts_with("--") {
                pre_pos += 1;
                j += 1;
                continue;
            }
            if t == "--json" {
                found = true;
                break;
            }
            let takes_value = matches!(t, "--require-approval" | "--deadline")
                || spec
                    .options
                    .iter()
                    .any(|o| o.name == t && matches!(o.kind, FosOptKind::Value));
            if takes_value {
                let has_one = tail.get(j + 1).is_some_and(|v| !looks_like_an_option(v));
                j += if has_one { 2 } else { 1 };
                continue;
            }
            if !t.starts_with('-') {
                pre_pos += 1;
                if spec.pass_through_after_dashdash && pre_pos == 2 {
                    break;
                }
            }
            j += 1;
        }
        found
    } else {
        false
    };

    let mut remaining: Vec<String> = Vec::with_capacity(args.len());
    remaining.extend(args[..consumed].iter().cloned());
    let mut positionals: Vec<String> = Vec::new();
    let mut opt_tokens: Vec<String> = Vec::new();
    let mut end_of_opts = false;
    let mut passthrough_tail: Option<(bool, Vec<String>)> = None;

    let mut seen_opts = vec![false; spec.options.len()];
    let mut seen_json = false;
    let mut seen_dry_run = false;
    let mut approval: Option<String> = None;
    let mut deadline: Option<Deadline> = None;
    let mut pos_count: usize = 0;

    let check_opt_conflict = |opt_idx: usize, seen_opts: &[bool]| -> Option<&'static str> {
        let opt = &spec.options[opt_idx];
        if opt.exclusive_group != 0 {
            spec.options
                .iter()
                .enumerate()
                .find(|(idx, o)| o.exclusive_group == opt.exclusive_group && seen_opts[*idx])
                .map(|(_, o)| o.name)
        } else if seen_opts[opt_idx] && !opt.repeatable {
            Some(opt.name)
        } else {
            None
        }
    };

    let mut i = 0;
    while i < tail.len() {
        let tok = tail[i].as_str();
        if spec.pass_through_after_dashdash && tok == "--" {
            let after = tail[i + 1..].to_vec();
            pos_count = pos_count.saturating_add(after.len());
            passthrough_tail = Some((true, after));
            break;
        }
        if !spec.pass_through_after_dashdash && !end_of_opts && tok == "--" {
            end_of_opts = true;
            i += 1;
            continue;
        }
        if end_of_opts {
            if let Some(guard_label) = spec.secret_positional_guard
                && spec.pos.max.is_some_and(|max| pos_count >= max)
            {
                let msg = secret_input::not_a_word(guard_label);
                return Err(emit_fos_usage_error(
                    &msg,
                    None,
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            if let Some(max) = spec.pos.max
                && pos_count >= max
            {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: unexpected argument `{tok}`"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            // The command gets its words and its options in one list. With a fixed number of words it knows
            // where they end. Otherwise it would read this word as the option.
            let fixed = spec.pos.max == Some(spec.pos.min);
            if !fixed && spec.options.iter().any(|o| o.name == tok) {
                return Err(emit_fos_usage_error(
                    &format!(
                        "{cmd_name}: `{tok}` is an option of this command and cannot be its argument"
                    ),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            pos_count += 1;
            positionals.push(tail[i].clone());
            i += 1;
            continue;
        }
        if spec.raw_content_pos == Some(pos_count) && !tok.starts_with("--") {
            pos_count += 1;
            positionals.push(tail[i].clone());
            i += 1;
            continue;
        }
        if tok.starts_with("--")
            && let Some((opt_name, opt_val)) = tok.split_once('=')
        {
            if matches!(opt_name, "--json" | "--dry-run") {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: option `{opt_name}` does not take a value"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            if opt_name == "--require-approval" {
                if !spec.supports_approval {
                    return Err(emit_fos_usage_error(
                        &format!("{cmd_name}: option `--require-approval` is not supported"),
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                if approval.is_some() {
                    return Err(emit_fos_usage_error(
                        &format!("{cmd_name}: duplicate option `--require-approval`"),
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                if opt_val.is_empty() || opt_val.starts_with("--") {
                    return Err(emit_fos_usage_error(
                        "fos: --require-approval requires the name of an approval",
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                approval = Some(opt_val.to_string());
                i += 1;
                continue;
            }
            if opt_name == "--deadline" {
                if !spec.uses_plane {
                    return Err(emit_fos_usage_error(
                        &format!("{cmd_name}: option `--deadline` is not supported"),
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                if deadline.is_some() {
                    return Err(emit_fos_usage_error(
                        &format!("{cmd_name}: duplicate option `--deadline`"),
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                let Some(d) = Deadline::parse(opt_val) else {
                    return Err(emit_fos_usage_error(
                        &format!("fos: --deadline takes {}", Deadline::FORM),
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                };
                if !plane_connected {
                    return Err(emit_fos_usage_error(
                        "fos: --deadline is for requests to a plane, and none is connected",
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                deadline = Some(d);
                i += 1;
                continue;
            }
            if let Some(opt_idx) = spec.options.iter().position(|o| o.name == opt_name) {
                let opt = &spec.options[opt_idx];
                if let Some(prev) = check_opt_conflict(opt_idx, &seen_opts) {
                    let msg = if prev == opt_name {
                        format!("{cmd_name}: duplicate option `{opt_name}`")
                    } else {
                        format!("{cmd_name}: conflicting options `{prev}` and `{opt_name}`")
                    };
                    return Err(emit_fos_usage_error(
                        &msg,
                        Some(spec.usage),
                        want_json_for_err,
                        stdout,
                        stderr,
                    ));
                }
                match opt.kind {
                    FosOptKind::Flag => {
                        return Err(emit_fos_usage_error(
                            &format!("{cmd_name}: option `{opt_name}` does not take a value"),
                            Some(spec.usage),
                            want_json_for_err,
                            stdout,
                            stderr,
                        ));
                    }
                    FosOptKind::Value => {
                        if opt_val.is_empty() {
                            return Err(emit_fos_usage_error(
                                &format!("{cmd_name}: option `{opt_name}` requires a value"),
                                Some(spec.usage),
                                want_json_for_err,
                                stdout,
                                stderr,
                            ));
                        }
                        seen_opts[opt_idx] = true;
                        opt_tokens.push(opt_name.to_string());
                        opt_tokens.push(opt_val.to_string());
                        i += 1;
                        continue;
                    }
                }
            }
        }
        if tok == "--json" {
            if !spec.supports_json {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: option `--json` is not supported"),
                    Some(spec.usage),
                    false,
                    stdout,
                    stderr,
                ));
            }
            if seen_json {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: duplicate option `--json`"),
                    Some(spec.usage),
                    true,
                    stdout,
                    stderr,
                ));
            }
            seen_json = true;
            i += 1;
            continue;
        }
        if tok == "--dry-run" {
            if !spec.supports_dry_run() {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: option `--dry-run` is not supported"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            if seen_dry_run {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: duplicate option `--dry-run`"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            seen_dry_run = true;
            i += 1;
            continue;
        }
        if tok == "--require-approval" {
            if !spec.supports_approval {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: option `--require-approval` is not supported"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            if approval.is_some() {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: duplicate option `--require-approval`"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            let Some(val) = tail
                .get(i + 1)
                .filter(|v| !v.is_empty() && !v.starts_with("--"))
            else {
                return Err(emit_fos_usage_error(
                    "fos: --require-approval requires the name of an approval",
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            };
            approval = Some(val.clone());
            i += 2;
            continue;
        }
        if tok == "--deadline" {
            if !spec.uses_plane {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: option `--deadline` is not supported"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            if deadline.is_some() {
                return Err(emit_fos_usage_error(
                    &format!("{cmd_name}: duplicate option `--deadline`"),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            let parsed = tail.get(i + 1).and_then(|said| Deadline::parse(said));
            let Some(d) = parsed else {
                return Err(emit_fos_usage_error(
                    &format!("fos: --deadline takes {}", Deadline::FORM),
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            };
            if !plane_connected {
                return Err(emit_fos_usage_error(
                    "fos: --deadline is for requests to a plane, and none is connected",
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            deadline = Some(d);
            i += 2;
            continue;
        }
        if let Some(opt_idx) = spec.options.iter().position(|o| o.name == tok) {
            let opt = &spec.options[opt_idx];
            if let Some(prev) = check_opt_conflict(opt_idx, &seen_opts) {
                let msg = if prev == tok {
                    format!("{cmd_name}: duplicate option `{tok}`")
                } else {
                    format!("{cmd_name}: conflicting options `{prev}` and `{tok}`")
                };
                return Err(emit_fos_usage_error(
                    &msg,
                    Some(spec.usage),
                    want_json_for_err,
                    stdout,
                    stderr,
                ));
            }
            seen_opts[opt_idx] = true;
            opt_tokens.push(tail[i].clone());
            match opt.kind {
                FosOptKind::Flag => {
                    i += 1;
                }
                FosOptKind::Value => {
                    let Some(val) = tail.get(i + 1) else {
                        return Err(emit_fos_usage_error(
                            &format!("{cmd_name}: option `{tok}` requires a value"),
                            Some(spec.usage),
                            want_json_for_err,
                            stdout,
                            stderr,
                        ));
                    };
                    if looks_like_an_option(val) {
                        return Err(emit_fos_usage_error(
                            &format!(
                                "{cmd_name}: option `{tok}` requires a value, and `{val}` looks like an option. If it is the value, write `{tok}={val}`"
                            ),
                            Some(spec.usage),
                            want_json_for_err,
                            stdout,
                            stderr,
                        ));
                    }
                    opt_tokens.push(val.clone());
                    i += 2;
                }
            }
            continue;
        }
        if let Some(guard_label) = spec.secret_positional_guard
            && !tok.starts_with("--")
            && spec.pos.max.is_some_and(|max| pos_count >= max)
        {
            let msg = secret_input::not_a_word(guard_label);
            return Err(emit_fos_usage_error(
                &msg,
                None,
                want_json_for_err,
                stdout,
                stderr,
            ));
        }
        let is_numeric_pos = pos_count < 8
            && (spec.numeric_pos_mask & (1u8 << pos_count)) != 0
            && looks_like_negative_number(tok);
        if tok.starts_with('-') && !is_numeric_pos {
            let msg = if spec.secret_positional_guard.is_some() {
                format!("{cmd_name}: unknown option")
            } else {
                let shown = tok.split_once('=').map_or(tok, |(opt, _)| opt);
                format!("{cmd_name}: unknown option `{shown}`")
            };
            return Err(emit_fos_usage_error(
                &msg,
                Some(spec.usage),
                want_json_for_err,
                stdout,
                stderr,
            ));
        }
        if let Some(max) = spec.pos.max
            && pos_count >= max
        {
            return Err(emit_fos_usage_error(
                &format!("{cmd_name}: unexpected argument `{tok}`"),
                Some(spec.usage),
                want_json_for_err,
                stdout,
                stderr,
            ));
        }
        pos_count += 1;
        positionals.push(tail[i].clone());
        if spec.pass_through_after_dashdash && pos_count == 2 {
            passthrough_tail = Some((false, tail[i + 1..].to_vec()));
            break;
        }
        i += 1;
    }
    if pos_count < spec.pos.min {
        return Err(emit_fos_usage_error(
            spec.usage,
            None,
            want_json_for_err,
            stdout,
            stderr,
        ));
    }
    if spec.sub == "zone"
        && spec.action == Some("create")
        && deadline.is_some()
        && !opt_tokens.iter().any(|t| t == "--image")
    {
        return Err(emit_fos_usage_error(
            "fos zone create: option `--deadline` requires `--image` (no plane request is made for the local fixture)",
            Some(spec.usage),
            want_json_for_err,
            stdout,
            stderr,
        ));
    }
    if spec.pass_through_after_dashdash {
        if let Some((saw_dd, after)) = passthrough_tail {
            if let Some((zone_name, extra_pos)) = positionals.split_first() {
                remaining.push(zone_name.clone());
                remaining.extend(opt_tokens);
                if saw_dd {
                    remaining.push("--".to_string());
                }
                remaining.extend(extra_pos.iter().cloned());
                remaining.extend(after);
            } else if let Some((zone_name, rest_after)) = after.split_first() {
                remaining.push(zone_name.clone());
                remaining.extend(opt_tokens);
                if saw_dd {
                    remaining.push("--".to_string());
                }
                remaining.extend(rest_after.iter().cloned());
            } else {
                remaining.extend(opt_tokens);
            }
        } else {
            remaining.extend(positionals);
            remaining.extend(opt_tokens);
        }
    } else {
        remaining.extend(positionals);
        remaining.extend(opt_tokens);
    }
    Ok(ValidatedFos {
        args: remaining,
        want_json: seen_json,
        approval,
        deadline,
        dry_run: seen_dry_run.then_some(spec.dry_run),
    })
}

fn emit_invalid_plane_arg(usage: &str, want_json: bool, stdout: &mut String, stderr: &mut String) {
    if want_json {
        emit_json_line(
            stdout,
            &refusal("INVALID_ARGUMENT", "usage", usage, "none", false, None),
        );
    } else {
        stderr.push_str(usage);
        stderr.push('\n');
    }
}

fn req_str<'a>(obj: &'a JsonVal, key: &str) -> Result<&'a str, String> {
    obj.get(key)
        .and_then(JsonVal::as_str)
        .ok_or_else(|| key.to_string())
}

fn req_i64(obj: &JsonVal, key: &str) -> Result<i64, String> {
    obj.get(key)
        .and_then(JsonVal::as_i64)
        .filter(|&n| n >= 0)
        .ok_or_else(|| key.to_string())
}

fn req_nonneg(obj: &JsonVal, key: &str) -> Result<u64, String> {
    obj.get(key)
        .and_then(JsonVal::as_u64)
        .ok_or_else(|| key.to_string())
}

enum EpistemicText {
    Known(String),
    Unknown(String),
}

fn parse_epistemic_text(val: Option<&JsonVal>, field: &str) -> Result<EpistemicText, String> {
    let Some(obj @ JsonVal::Obj(_)) = val else {
        return Err(field.to_string());
    };
    let state = obj
        .get("state")
        .and_then(JsonVal::as_str)
        .ok_or_else(|| format!("{field}.state"))?;
    match state {
        "Known" => {
            let Some(inner @ JsonVal::Obj(_)) = obj.get("value") else {
                return Err(format!("{field}.value"));
            };
            let text = inner
                .get("untrusted")
                .and_then(JsonVal::as_str)
                .ok_or_else(|| format!("{field}.value.untrusted"))?;
            let _origin = opt_str(inner, "origin").map_err(|_| format!("{field}.value.origin"))?;
            let _label = opt_str(inner, "label").map_err(|_| format!("{field}.value.label"))?;
            Ok(EpistemicText::Known(text.to_string()))
        }
        "Unknown" => {
            let reason = obj
                .get("reason")
                .and_then(JsonVal::as_str)
                .filter(|r| !r.is_empty())
                .ok_or_else(|| format!("{field}.reason"))?;
            Ok(EpistemicText::Unknown(reason.to_string()))
        }
        _ => Err(format!("{field}.state")),
    }
}

fn unknown_mail_partial_error(
    subject_reasons: &[String],
    body_reasons: &[String],
) -> Option<(&'static str, String)> {
    match (subject_reasons.is_empty(), body_reasons.is_empty()) {
        (true, true) => None,
        (true, false) => Some((
            "MAIL_BODY_UNKNOWN",
            format!(
                "one or more message bodies are unknown: {}",
                body_reasons.join("; ")
            ),
        )),
        (false, true) => Some((
            "MAIL_SUBJECT_UNKNOWN",
            format!(
                "one or more message subjects are unknown: {}",
                subject_reasons.join("; ")
            ),
        )),
        (false, false) => Some((
            "MAIL_SUBJECT_UNKNOWN",
            format!(
                "one or more message subjects and bodies are unknown: subjects=[{}]; bodies=[{}]",
                subject_reasons.join("; "),
                body_reasons.join("; ")
            ),
        )),
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_mail_unknown_partial(
    code: &str,
    msg: &str,
    rendered: &str,
    next_cmd: Option<&str>,
    rep: PlaneReply,
    want_json: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> i32 {
    if want_json {
        let base_env = parse_json(&rep.raw_envelope).ok();
        let env_field = |key: &str, fallback: JsonVal| -> JsonVal {
            base_env
                .as_ref()
                .and_then(|e| e.get(key))
                .cloned()
                .unwrap_or(fallback)
        };
        let mut cmds_val = env_field("commands", JsonVal::Arr(Vec::new()));
        if let Some(cmd) = next_cmd {
            if let JsonVal::Arr(ref mut arr) = cmds_val {
                arr.push(JsonVal::s(cmd));
            } else {
                cmds_val = JsonVal::Arr(vec![JsonVal::s(cmd)]);
            }
        }
        let env = JsonVal::obj(vec![
            ("ok", JsonVal::Bool(false)),
            (
                "tool_version",
                env_field("tool_version", JsonVal::s("0.1.0")),
            ),
            ("data", rep.data),
            (
                "meta",
                env_field(
                    "meta",
                    JsonVal::obj(vec![
                        ("embedding", JsonVal::s("Hosted")),
                        ("posture", JsonVal::s(&rep.posture)),
                    ]),
                ),
            ),
            ("warnings", env_field("warnings", JsonVal::Arr(Vec::new()))),
            ("commands", cmds_val),
            (
                "error",
                JsonVal::obj(vec![
                    ("code", JsonVal::s(code)),
                    ("class", JsonVal::s("partial")),
                    ("message", JsonVal::s(msg)),
                    ("wrote", JsonVal::s("none")),
                    ("retryable", JsonVal::Bool(false)),
                ]),
            ),
        ]);
        emit_json_line(stdout, &env.to_json_string());
    } else {
        for warning in warnings_in(&rep.raw_envelope) {
            stderr.push_str(&format!("{}\n", visible(&warning)));
        }
        stdout.push_str(rendered);
        stderr.push_str(&format!("{code}: {}\n", visible(msg)));
    }
    PARTIAL
}

fn new_mail_idem_key() -> String {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    format!(
        "mail-{}-{:x}-{n}",
        std::process::id(),
        (nanos & 0xffff_ffff) as u32
    )
}

fn visible_unchanged(text: &str) -> bool {
    visible(text) == text
}

fn visible_quoted_attr(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '\\' => escaped.push_str(r"\\"),
            '"' => escaped.push_str(r#"\""#),
            c => escaped.push(c),
        }
    }
    visible(&escaped)
}

struct MailRetry<'a> {
    head: &'a str,
    positionals: &'a [&'a str],
    extra_opts: &'a [(&'a str, &'a str)],
    body: Option<(&'a str, bool)>,
    idem: &'a str,
    actor: Option<&'a str>,
    want_json: bool,
}

fn build_mail_retry_note(spec: &MailRetry<'_>) -> String {
    if !visible_unchanged(spec.idem) {
        // Another spelling is another key, and the letter would go out a second time.
        return "Repeat exactly the call that you made, with its own key. The key has characters \
                that cannot be shown here."
            .to_string();
    }
    let meta_clean = spec.positionals.iter().all(|p| visible_unchanged(p))
        && spec.extra_opts.iter().all(|(_, v)| visible_unchanged(v))
        && spec.actor.is_none_or(visible_unchanged);
    if !meta_clean {
        return format!(
            "Repeat the same call with --idem {}",
            shell_quote_arg(spec.idem)
        );
    }
    let mut opts: Vec<(&str, &str)> = spec.extra_opts.to_vec();
    let mut need_stdin = false;
    if let Some((body_text, from_stdin)) = spec.body {
        if !from_stdin && visible_unchanged(body_text) {
            opts.push(("--body", body_text));
        } else {
            need_stdin = true;
        }
    }
    opts.push(("--idem", spec.idem));
    let cmd = format_mail_retry_cmd(
        spec.head,
        spec.positionals,
        &opts,
        spec.actor,
        spec.want_json,
    );
    if need_stdin {
        format!("Feed the same body on standard input. Repeat with the same key: {cmd}")
    } else {
        format!("Repeat with the same key: {cmd}")
    }
}

fn format_mail_retry_cmd(
    head: &str,
    positionals: &[&str],
    opts: &[(&str, &str)],
    actor: Option<&str>,
    want_json: bool,
) -> String {
    let needs_dd = positionals.iter().any(|p| p.starts_with('-'));
    let mut out = String::from(head);
    if !needs_dd {
        for p in positionals {
            out.push(' ');
            out.push_str(&shell_quote_arg(p));
        }
    }
    for (flag, val) in opts {
        out.push_str(&option_with_value(flag, val));
    }
    if let Some(a) = actor {
        out.push_str(&option_with_value("--actor", a));
    }
    if want_json {
        out.push_str(" --json");
    }
    if needs_dd {
        out.push_str(" --");
        for p in positionals {
            out.push(' ');
            out.push_str(&shell_quote_arg(p));
        }
    }
    out
}

fn attach_json_next_command(raw_envelope: &str, next_cmd: &str) -> String {
    if let Ok(JsonVal::Obj(mut fields)) = parse_json(raw_envelope) {
        if let Some((_, cmds)) = fields.iter_mut().find(|(k, _)| k == "commands") {
            if let JsonVal::Arr(arr) = cmds {
                arr.push(JsonVal::s(next_cmd));
            } else {
                *cmds = JsonVal::Arr(vec![JsonVal::s(next_cmd)]);
            }
        } else {
            fields.push((
                "commands".to_string(),
                JsonVal::Arr(vec![JsonVal::s(next_cmd)]),
            ));
        }
        JsonVal::Obj(fields).to_json_string()
    } else {
        raw_envelope.to_string()
    }
}

fn req_bool(obj: &JsonVal, key: &str) -> Result<bool, String> {
    obj.get(key)
        .and_then(JsonVal::as_bool)
        .ok_or_else(|| key.to_string())
}

fn req_arr<'a>(obj: &'a JsonVal, key: &str) -> Result<&'a [JsonVal], String> {
    obj.get(key)
        .and_then(JsonVal::as_array)
        .ok_or_else(|| key.to_string())
}

fn opt_i64(obj: &JsonVal, key: &str) -> Result<Option<i64>, String> {
    match obj.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .filter(|&n| n >= 0)
            .map(Some)
            .ok_or_else(|| key.to_string()),
    }
}

fn opt_str<'a>(obj: &'a JsonVal, key: &str) -> Result<Option<&'a str>, String> {
    match obj.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => v.as_str().map(Some).ok_or_else(|| key.to_string()),
    }
}

/// A number that can need all 64 bits. The plane writes such a one as a text.
fn req_u64(obj: &JsonVal, key: &str) -> Result<u64, String> {
    let number = obj.get(key).and_then(JsonVal::as_u64);
    number.ok_or_else(|| key.to_string())
}

fn opt_bool(obj: &JsonVal, key: &str) -> Result<Option<bool>, String> {
    match obj.get(key) {
        None | Some(JsonVal::Null) => Ok(None),
        Some(v) => v.as_bool().map(Some).ok_or_else(|| key.to_string()),
    }
}

fn validate_approval_list_entry(e: &JsonVal) -> Result<bool, String> {
    let _oid = req_str(e, "operation_id")?;
    let _prop = req_str(e, "proposer_id")?;
    let _adm = req_i64(e, "admitted_count")?;
    let ready_exec = req_bool(e, "ready_for_execution")?;
    let _identity = req_str(e, "effect_identity")?;
    let _ends = req_u64(e, "expires_at_ms")?;
    match e.get("effect_method") {
        Some(JsonVal::Str(_) | JsonVal::Null) => {}
        _ => return Err("effect_method".to_string()),
    }
    Ok(ready_exec)
}

/// The requests that wait for an approval or have one. A `full` list, for a person at a
/// terminal, has those of everybody, so none of them is only counted.
fn approvals_text(list: &JsonVal, full: bool) -> Result<String, String> {
    let waiting = req_i64(list, "waiting_for_decision")?;
    let ready = req_i64(list, "ready_to_use")?;
    let total = req_i64(list, "total")?;
    let others = req_i64(list, "others_count")?;
    if full && others != 0 {
        return Err("others_count".to_string());
    }
    let truncated = req_bool(list, "truncated")?;
    let mut text = format!(
        "approvals waiting={waiting} ready={ready} total={total} others={others} truncated={truncated}\n"
    );
    for entry in req_arr(list, "entries")? {
        text.push_str(&approval_line(entry)?);
    }
    Ok(text)
}

/// One request of `approval.list`. Others chose the names in it.
fn approval_line(e: &JsonVal) -> Result<String, String> {
    let ready = validate_approval_list_entry(e)?;
    let op_id = visible(req_str(e, "operation_id")?);
    let asker = visible(req_str(e, "proposer_id")?);
    let count = req_i64(e, "admitted_count")?;
    let method = visible(opt_str(e, "effect_method")?.unwrap_or("none"));
    let identity = visible(req_str(e, "effect_identity")?);
    Ok(format!(
        "request op_id={op_id} asked_by={asker} admitted={count} ready={ready} method={method} effect={identity}\n"
    ))
}

struct SpentSummary {
    op_id: String,
    principal: String,
    method: String,
    target: String,
    outcome: String,
}

fn validate_effect(effect: &JsonVal) -> Result<(&str, &str), String> {
    let method = req_str(effect, "method").map_err(|_| "effect.method".to_string())?;
    let target = req_str(effect, "target").map_err(|_| "effect.target".to_string())?;
    if !matches!(effect.get("details"), Some(JsonVal::Obj(_))) {
        return Err("effect.details".to_string());
    }
    Ok((method, target))
}

fn validate_spent(spent: &JsonVal) -> Result<SpentSummary, String> {
    if !matches!(spent, JsonVal::Obj(_)) {
        return Err("spent".to_string());
    }
    let field = |key: &str| {
        let value = req_str(spent, key).map(visible);
        value.map_err(|_| format!("spent.{key}"))
    };
    let op_id = field("op_id")?;
    let principal = field("principal")?;
    let method = field("method")?;
    let target = field("target")?;
    let _seq = req_u64(spent, "witness_seq").map_err(|_| "spent.witness_seq".to_string())?;
    let raw_outcome = req_str(spent, "outcome").map_err(|_| "spent.outcome".to_string())?;
    if !matches!(raw_outcome, "COMMITTED" | "UNKNOWN") {
        return Err("spent.outcome".to_string());
    }
    Ok(SpentSummary {
        op_id,
        principal,
        method,
        target,
        outcome: visible(raw_outcome),
    })
}

/// How far a request is, and what it would do if the plane says so. A `full` one, for a person
/// at a terminal, also has what a vote shows: who asked, the whole effect and how to undo it.
fn approval_text(rep: &PlaneReply, op_id: &str, full: bool) -> Result<String, String> {
    if req_str(&rep.data, "operation_id")? != op_id {
        return Err("operation_id".to_string());
    }
    let count = req_i64(&rep.data, "admitted_count")?;
    let consumed = req_bool(&rep.data, "consumed")?;
    let ready = req_bool(&rep.data, "ready_for_execution")?;
    // Somebody else asked for it. The plane says so in a warning, and names neither them nor
    // the effect.
    let shortened = warnings_in(&rep.raw_envelope)
        .iter()
        .any(|w| w.starts_with("warning: REQUEST_OF_ANOTHER: "));
    if full {
        whole_request(&rep.data, op_id, shortened)?;
    }
    let spent = rep.data.get("spent");
    let used = spent.is_some_and(|spent| *spent != JsonVal::Null);
    if used != consumed && !shortened {
        return Err("spent".to_string());
    }
    let effect = match rep.data.get("effect") {
        Some(JsonVal::Null) => None,
        None if shortened && !full => None,
        Some(effect @ JsonVal::Obj(_)) => Some(effect),
        _ => return Err("effect".to_string()),
    };
    let (method, target) = match effect {
        None => ("-", "-"),
        Some(effect) => validate_effect(effect)?,
    };
    let (method, target) = (visible(method), visible(target));
    let mut text = format!(
        "approval op_id={} admitted={count} consumed={consumed} ready={ready} method={method} target={target}\n",
        visible(op_id)
    );
    if let Some(asker) = opt_str(&rep.data, "proposer_id")?.filter(|_| full) {
        let undo = text_of(&rep.data, "compensation_summary")
            .ok_or_else(|| "compensation_summary".to_string())?;
        // A request in an old log can be without its effect.
        let effect = effect.map_or_else(|| "-".to_string(), JsonVal::to_json_string);
        text.push_str(&format!(
            "asked_by={}\neffect={}\nto_undo_it={}\n",
            visible(asker),
            visible(&effect),
            visible(&undo)
        ));
    }
    match spent {
        None | Some(JsonVal::Null) => {}
        Some(spent) => {
            let s = validate_spent(spent)?;
            text.push_str(&format!(
                "used_by op_id={} principal={} method={} target={} outcome={}\n",
                s.op_id, s.principal, s.method, s.target, s.outcome
            ));
        }
    }
    Ok(text)
}

/// Whether a person got the whole request, or the plain answer that nobody asked under this
/// name. Otherwise the field that is missing or does not fit.
fn whole_request(data: &JsonVal, op_id: &str, shortened: bool) -> Result<(), String> {
    if req_str(data, "operation_id")? != op_id {
        return Err("operation_id".to_string());
    }
    // The plane keeps the rest from whoever gets this warning.
    if shortened {
        return Err("effect".to_string());
    }
    let asked = match data.get("proposer_id") {
        Some(JsonVal::Null) => false,
        _ => !req_str(data, "proposer_id")?.is_empty(),
    };
    let there = |key: &str, fits: bool| {
        let null = matches!(data.get(key), Some(JsonVal::Null));
        let ok = if asked { fits } else { null };
        ok.then_some(()).ok_or_else(|| key.to_string())
    };
    there("effect_identity", req_str(data, "effect_identity").is_ok())?;
    there(
        "canonical_digest",
        req_str(data, "canonical_digest").is_ok(),
    )?;
    there("presence_nonce", req_str(data, "presence_nonce").is_ok())?;
    there("expires_at_ms", req_u64(data, "expires_at_ms").is_ok())?;
    let undo = text_of(data, "compensation_summary");
    there("compensation_summary", undo.is_some())?;
    let effect = data.get("effect");
    there(
        "effect",
        matches!(effect, Some(JsonVal::Null | JsonVal::Obj(_))),
    )?;
    if asked && let Some(eff @ JsonVal::Obj(_)) = effect {
        validate_effect(eff)?;
    }
    if !asked {
        for key in ["consumed", "ready_for_execution"] {
            if req_bool(data, key)? {
                return Err(key.to_string());
            }
        }
        if req_i64(data, "admitted_count")? != 0 {
            return Err("admitted_count".to_string());
        }
    } else {
        let _ = req_i64(data, "admitted_count")?;
    }
    let used = req_bool(data, "consumed")?;
    match data.get("spent") {
        Some(spent @ JsonVal::Obj(_)) if used => {
            validate_spent(spent)?;
            Ok(())
        }
        Some(JsonVal::Null) if !used => Ok(()),
        _ => Err("spent".to_string()),
    }
}

/// A text of a reply. The plane marks those that somebody else wrote; an epistemic
/// object counts only when its `state` is `Known`.
fn text_of(data: &JsonVal, key: &str) -> Option<String> {
    match data.get(key)? {
        JsonVal::Str(text) => Some(text.clone()),
        field @ JsonVal::Obj(_) => {
            if field.get("state").and_then(JsonVal::as_str) != Some("Known") {
                return None;
            }
            field
                .get("value")
                .and_then(|v| v.get("untrusted"))
                .and_then(JsonVal::as_str)
                .map(String::from)
        }
        _ => None,
    }
}

fn situation_err_reason(err: &PlaneError) -> String {
    match err {
        PlaneError::Remote { code, message, .. } => format!("{code}: {message}"),
        PlaneError::Transport(detail) => format!("TRANSPORT_INTERRUPTED: {detail}"),
        PlaneError::DeadlineExceeded(detail) | PlaneError::BeforeDispatchDeadline(detail) => {
            format!("DEADLINE_EXCEEDED: {detail}")
        }
        PlaneError::BeforeDispatchIntegrity { code, detail } => {
            format!("{code}: {detail}")
        }
        PlaneError::SessionIntroUncertain { detail, .. } => detail.clone(),
        other => other.to_string(),
    }
}

fn emit_situation_integrity_err(
    err: PlaneError,
    want_json: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> i32 {
    match err {
        PlaneError::SessionStoreRefused(refused) => {
            let code = nervec::plane_session::SESSION_STORE_REFUSED_CODE;
            let fixes = [crate::plane_client::RecoveryCommand {
                command: refused.fix.clone(),
                rationale: "Fix local session store permissions or path".to_string(),
            }];
            let envelope =
                refusal_with_fixes(code, "denied", &refused.message, "none", false, &fixes);
            if want_json {
                emit_json_line(stdout, &envelope);
            } else {
                let shown = situation_render_str(&refused.message, SITUATION_ERR_MAX_BYTES, false);
                let mut line = format!("{code}: {shown}");
                append_fixes(&mut line, &fixes_in(&envelope));
                stderr.push_str(&line);
                stderr.push('\n');
            }
            exit_for_class("denied")
        }
        PlaneError::SessionIntroUncertain { principal, detail } => {
            let fixes = session_intro_recovery_fixes(&principal);
            let envelope = refusal_with_fixes(
                "OUTCOME_UNKNOWN",
                "unknown_outcome",
                &detail,
                "unknown",
                false,
                &fixes,
            );
            if want_json {
                emit_json_line(stdout, &envelope);
            } else {
                let shown = situation_render_str(&detail, SITUATION_ERR_MAX_BYTES, false);
                let mut line = format!("OUTCOME_UNKNOWN: {shown}");
                append_fixes(&mut line, &fixes_in(&envelope));
                stderr.push_str(&line);
                stderr.push('\n');
            }
            exit_for_class("unknown_outcome")
        }
        other => {
            let (code, class, wrote, msg) = match &other {
                PlaneError::MismatchedRequestId { .. } => (
                    "MISMATCHED_REQUEST_ID",
                    "integrity",
                    "none",
                    other.to_string(),
                ),
                PlaneError::ProtocolViolation(_) | PlaneError::MalformedReply(_) => {
                    ("MALFORMED_REPLY", "integrity", "none", other.to_string())
                }
                PlaneError::BeforeDispatchIntegrity { code, .. } => {
                    (*code, "integrity", "none", other.to_string())
                }
                PlaneError::RequestTooLarge { .. } => {
                    ("REQUEST_TOO_LARGE", "usage", "none", other.to_string())
                }
                PlaneError::SocketPathTooLong(_) => {
                    ("SOCKET_PATH_TOO_LONG", "usage", "none", other.to_string())
                }
                _ => (
                    "PLANE_UNAVAILABLE",
                    "unavailable",
                    "none",
                    other.to_string(),
                ),
            };
            if want_json {
                emit_json_line(stdout, &refusal(code, class, &msg, wrote, false, None));
            } else {
                let shown = situation_render_str(&msg, SITUATION_ERR_MAX_BYTES, false);
                stderr.push_str(&format!("{code}: {shown}\n"));
            }
            exit_for_class(class)
        }
    }
}

fn emit_malformed_reply(
    cmd: &str,
    detail: &str,
    wrote: &str,
    want_json: bool,
    stdout: &mut String,
    stderr: &mut String,
) -> i32 {
    let msg = format!("{cmd}: plane reply {detail}");
    if wrote != "none" {
        let full =
            format!("no valid reply ({msg}). The change may have happened. Do not repeat it");
        if want_json {
            emit_json_line(
                stdout,
                &refusal(
                    "OUTCOME_UNKNOWN",
                    "unknown_outcome",
                    &full,
                    wrote,
                    false,
                    None,
                ),
            );
        } else {
            stderr.push_str(&format!("OUTCOME_UNKNOWN: {}\n", visible(&full)));
        }
        return exit_for_class("unknown_outcome");
    }
    if want_json {
        emit_json_line(
            stdout,
            &refusal("MALFORMED_REPLY", "integrity", &msg, wrote, false, None),
        );
    } else {
        stderr.push_str(&format!("MALFORMED_REPLY: {}\n", visible(&msg)));
    }
    INTEGRITY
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
                if k.is_empty() {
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
    if !valid_principal_tag(agent) || path.is_empty() {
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
                if k.is_empty() {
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
                        let n = match rest.get(arg_idx) {
                            None => 0,
                            Some(raw) => match raw.trim().parse::<i64>() {
                                Ok(v) => v,
                                Err(_) => {
                                    stderr.push_str(&format!("printf: {raw}: invalid number\n"));
                                    return 1;
                                }
                            },
                        };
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

fn expand_tr_chars(spec: &str) -> Result<Vec<char>, String> {
    const MAX_TR_SET: usize = 4_096;
    let chars: Vec<char> = spec.chars().collect();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < chars.len() {
        if i + 2 < chars.len() && chars[i + 1] == '-' {
            if chars[i] > chars[i + 2] {
                return Err(format!(
                    "tr: range endpoints `{}-{}` are in reverse order",
                    chars[i],
                    chars[i + 2]
                ));
            }
            for c in chars[i]..=chars[i + 2] {
                if out.len() >= MAX_TR_SET {
                    return Err(format!("tr: character set exceeds {MAX_TR_SET} chars"));
                }
                out.push(c);
            }
            i += 3;
        } else {
            if out.len() >= MAX_TR_SET {
                return Err(format!("tr: character set exceeds {MAX_TR_SET} chars"));
            }
            out.push(chars[i]);
            i += 1;
        }
    }
    Ok(out)
}

fn builtin_tr(args: &[String], stdin: &str, stdout: &mut String, stderr: &mut String) -> i32 {
    let mut delete = false;
    let mut end_of_opts = false;
    let mut sets: Vec<&str> = Vec::new();
    for a in args {
        if !end_of_opts && a == "--" {
            end_of_opts = true;
            continue;
        }
        if !end_of_opts && a == "-d" {
            delete = true;
        } else if !end_of_opts && a.starts_with('-') && a.len() > 1 {
            stderr.push_str(&format!("tr: unknown option `{a}`\n"));
            return 2;
        } else {
            sets.push(a.as_str());
        }
    }
    if delete {
        if sets.len() != 1 {
            stderr.push_str("tr: -d requires exactly one SET1 operand\n");
            return 2;
        }
        let del = match expand_tr_chars(sets[0]) {
            Ok(v) => v,
            Err(e) => {
                stderr.push_str(&format!("{e}\n"));
                return 2;
            }
        };
        for ch in stdin.chars() {
            if !del.contains(&ch) {
                stdout.push(ch);
            }
        }
        return 0;
    }
    if sets.len() != 2 {
        stderr.push_str("tr: requires SET1 SET2 or -d SET1\n");
        return 2;
    }
    let from = match expand_tr_chars(sets[0]) {
        Ok(v) => v,
        Err(e) => {
            stderr.push_str(&format!("{e}\n"));
            return 2;
        }
    };
    let to = match expand_tr_chars(sets[1]) {
        Ok(v) => v,
        Err(e) => {
            stderr.push_str(&format!("{e}\n"));
            return 2;
        }
    };
    if to.is_empty() {
        stderr.push_str("tr: SET2 cannot be empty\n");
        return 2;
    }
    for ch in stdin.chars() {
        if let Some(pos) = from.iter().rposition(|&c| c == ch) {
            let rep = to.get(pos).or_else(|| to.last()).copied().unwrap_or(ch);
            stdout.push(rep);
        } else {
            stdout.push(ch);
        }
    }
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
                    stderr.push_str(&format!("{cmd}: {}: {}\n", visible(f), visible(&e)));
                    return Err(file_error_exit(&e));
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
        let to_tty = self.stdout_goes_to_terminal();
        let display_name = |name: &str| {
            if to_tty {
                visible(name)
            } else {
                name.to_string()
            }
        };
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
                row.push_str(&display_name(name));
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
                        stderr.push_str(&format!("wc: {}: {}\n", visible(f), visible(&e)));
                        return file_error_exit(&e);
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
                Err(code) => return grep_exit(code),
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
            let to_tty = self.stdout_goes_to_terminal();
            let display_name = |name: &str| {
                if to_tty {
                    visible(name)
                } else {
                    name.to_string()
                }
            };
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
                            stderr.push_str(&format!("grep: {}: {}\n", visible(f), visible(&e)));
                            return grep_exit(file_error_exit(&e));
                        }
                    }
                };
                let shown_f = display_name(f);
                let mut matches = 0usize;
                for (idx, line) in text.lines().enumerate() {
                    if line.contains(pat) != invert {
                        matches += 1;
                        any_matched = true;
                        if !count_only {
                            if line_no {
                                stdout.push_str(&format!("{shown_f}:{}:{line}\n", idx + 1));
                            } else {
                                stdout.push_str(&format!("{shown_f}:{line}\n"));
                            }
                        }
                    }
                }
                if count_only {
                    stdout.push_str(&format!("{shown_f}:{matches}\n"));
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
        let to_tty = self.stdout_goes_to_terminal();
        let display_name = |name: &str| {
            if to_tty {
                visible(name)
            } else {
                name.to_string()
            }
        };
        for path in args {
            match self.fs_read_bytes(path) {
                Ok(bytes) => {
                    let dig = sha256_hex(&bytes);
                    stdout.push_str(&format!("{dig}  {}\n", display_name(path)));
                }
                Err(e) => {
                    stderr.push_str(&format!("sha256sum: {}: {}\n", visible(path), visible(&e)));
                    return file_error_exit(&e);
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

        let to_tty = self.stdout_goes_to_terminal();
        let display_name = |name: &str| {
            if to_tty {
                visible(name)
            } else {
                name.to_string()
            }
        };

        if self.has_ext4_root() {
            let resolved = match self.resolve_ext4_path_checked(&root_arg) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("find: {}: {}\n", visible(&root_arg), visible(&e)));
                    return 1;
                }
            };
            let vol = match self.open_ext4() {
                Ok(v) => v,
                Err(e) => {
                    stderr.push_str(&format!("find: {}\n", visible(&e)));
                    return file_error_exit(&e);
                }
            };
            let mut stack = vec![(resolved, root_arg.clone())];
            let mut visited_dirs: BTreeSet<u32> = BTreeSet::new();
            let mut results: Vec<(String, char)> = Vec::new();
            while let Some((phys, disp)) = stack.pop() {
                let st = match vol.stat(&phys) {
                    Ok(s) => s,
                    Err(e) => {
                        if is_ext4_not_found(&e) {
                            stderr.push_str(&format!("find: {}: not found\n", visible(&disp)));
                            return 1;
                        }
                        stderr.push_str(&format!("find: {}: {}\n", visible(&disp), visible(&e)));
                        return file_error_exit(&e);
                    }
                };
                let is_dir = st.kind == EntryKind::Directory;
                if is_dir && !visited_dirs.insert(st.ino) {
                    stderr.push_str(&format!(
                        "find: {}: directory cycle detected at inode {}\n",
                        visible(&disp),
                        st.ino
                    ));
                    return 1;
                }
                results.push((disp.clone(), if is_dir { 'd' } else { 'f' }));
                if is_dir {
                    let mut ents = match vol.list_dir(&phys) {
                        Ok(ents) => ents,
                        Err(e) => {
                            stderr.push_str(&format!(
                                "find: {}: {}\n",
                                visible(&disp),
                                visible(&e)
                            ));
                            return file_error_exit(&e);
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
                                "find: {}: refusing invalid directory entry name `{}`\n",
                                visible(&disp),
                                visible(&ent.name)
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
                    stdout.push_str(&display_name(&disp));
                    stdout.push('\n');
                }
            }
            return 0;
        }

        let start_host = if self.zone_host_root.is_some() {
            match self.resolve_host_zone_path(&root_arg) {
                Ok(p) => p,
                Err(e) => {
                    stderr.push_str(&format!("find: {}: {}\n", visible(&root_arg), visible(&e)));
                    return 1;
                }
            }
        } else {
            if let Err(e) = self.check_host_fs_allowed() {
                stderr.push_str(&format!("find: {}: {}\n", visible(&root_arg), visible(&e)));
                return 1;
            }
            PathBuf::from(&root_arg)
        };
        if fs::symlink_metadata(&start_host).is_err() {
            stderr.push_str(&format!(
                "find: {}: No such file or directory\n",
                visible(&root_arg)
            ));
            return 1;
        }
        let mut status = 0;
        let mut stack = vec![(start_host, root_arg.clone())];
        while let Some((hp, disp)) = stack.pop() {
            let meta = match fs::symlink_metadata(&hp) {
                Ok(m) => m,
                Err(e) => {
                    stderr.push_str(&format!(
                        "find: {}: {}\n",
                        visible(&disp),
                        visible(&e.to_string())
                    ));
                    status = 1;
                    continue;
                }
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
                stdout.push_str(&display_name(&disp));
                stdout.push('\n');
            }
            if ft.is_dir() {
                match fs::read_dir(&hp) {
                    Ok(rd) => {
                        let mut children: Vec<(String, PathBuf)> = Vec::new();
                        for entry_res in rd {
                            match entry_res {
                                Ok(e) => {
                                    children.push((
                                        e.file_name().to_string_lossy().to_string(),
                                        e.path(),
                                    ));
                                }
                                Err(e) => {
                                    stderr.push_str(&format!(
                                        "find: {}: {}\n",
                                        visible(&disp),
                                        visible(&e.to_string())
                                    ));
                                    status = 1;
                                }
                            }
                        }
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
                    Err(e) => {
                        stderr.push_str(&format!(
                            "find: {}: {}\n",
                            visible(&disp),
                            visible(&e.to_string())
                        ));
                        status = 1;
                    }
                }
            }
        }
        status
    }
}

fn read_host_regular_file_no_follow(path: &Path) -> Result<Vec<u8>, String> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    opts.custom_flags(open_no_follow_nonblock_flags());
    let mut file = opts.open(path).map_err(|e| {
        #[cfg(unix)]
        if let Some(eloop) = ERRNO_ELOOP
            && e.raw_os_error() == Some(eloop)
        {
            return format!(
                "{} is a link or a device, and the volume holds only files and directories",
                path.display()
            );
        }
        e.to_string()
    })?;
    let meta = file.metadata().map_err(|e| e.to_string())?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{} is a link or a device, and the volume holds only files and directories",
            path.display()
        ));
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|e| e.to_string())?;
    Ok(bytes)
}

fn import_host_dir_into_ext4(
    src_dir: &Path,
    vol: &mut Ext4Backend,
    dst_root: &str,
) -> Result<(), String> {
    let dir_meta = fs::symlink_metadata(src_dir).map_err(|e| e.to_string())?;
    if !dir_meta.file_type().is_dir() {
        let what = "is a link or a device, and the volume holds only files and directories";
        return Err(format!("{} {what}", src_dir.display()));
    }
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
        if meta.file_type().is_dir() {
            import_host_dir_into_ext4(&path, vol, &dst)?;
        } else if meta.file_type().is_file() {
            let bytes = read_host_regular_file_no_follow(&path)?;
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
mod whole_report_tests {
    use super::*;

    /// Without a terminal nobody gets these answers from a plane, so the texts are read here.
    fn reply(data: &str) -> PlaneReply {
        PlaneReply {
            raw_envelope: r#"{"ok":true,"warnings":[]}"#.to_string(),
            request_id: "r".to_string(),
            posture: "COOPERATIVE_GATE".to_string(),
            data: parse_json(data).expect("json"),
        }
    }

    /// The same reply with another value for this field, or without the field.
    fn but(of: &str, key: &str, value: Option<&str>) -> PlaneReply {
        let mut torn = reply(of);
        let JsonVal::Obj(fields) = &mut torn.data else {
            panic!("not an object");
        };
        let at = fields.iter().position(|(name, _)| name == key);
        let at = at.unwrap_or_else(|| panic!("no {key}"));
        match value {
            Some(value) => fields[at].1 = parse_json(value).expect("json"),
            None => drop(fields.remove(at)),
        }
        torn
    }

    #[test]
    fn fos_59941_a_person_reads_each_finding_in_the_logs() {
        let whole = r#"{"logs":{
            "not_writable":[{"store":"witness.log","reason":"disk\nfull"}],
            "lost_refusals":[{"store":"secrets-witness.log","by_method":{"secret.add":"2","secret.sign":1}}],
            "cut_lines":[{"event":"log.cut","log":"witness.log","offset":"18446744073709551615","bytes":7,
                "blake3":"blake3:ab","copied":true}]}}"#;
        let whole = parse_json(whole).expect("json");
        assert_eq!(
            doctor_logs(&whole, true).as_deref(),
            Ok("log=witness.log writable=false reason=disk\\u{a}full\n\
                log=secrets-witness.log lost_refusals=[secret.add:2,secret.sign:1]\n\
                log=witness.log cut_line=true copied=true offset=18446744073709551615 bytes=7 blake3=blake3:ab\n")
        );
        // An agent gets which log it is. A person gets a refusal for a report with holes.
        let short = r#"{"logs":{"not_writable":[],"lost_refusals":[{"store":"a.log"}],
            "cut_lines":[{"event":"log.cut","log":"b.log","copied":false}]}}"#;
        let short = parse_json(short).expect("json");
        assert_eq!(
            doctor_logs(&short, false).as_deref(),
            Ok("log=a.log lost_refusals=true\nlog=b.log cut_line=true copied=false\n")
        );
        assert_eq!(doctor_logs(&short, true), Err("by_method".to_string()));
        // Refusals of no method are a hole for both.
        let none = r#"{"logs":{"not_writable":[],"lost_refusals":[{"store":"a.log","by_method":{}}],
            "cut_lines":[]}}"#;
        for full in [false, true] {
            let none = parse_json(none).expect("json");
            assert_eq!(doctor_logs(&none, full), Err("by_method".to_string()));
        }
        // Each number of a cut line by itself.
        for (key, rest) in [
            ("offset", r#""bytes":7,"blake3":"blake3:ab""#),
            ("bytes", r#""offset":"9","blake3":"blake3:ab""#),
            ("blake3", r#""offset":"9","bytes":7"#),
        ] {
            let torn = format!(
                r#"{{"logs":{{"not_writable":[],"lost_refusals":[],
                    "cut_lines":[{{"event":"log.cut","log":"b.log","copied":true,{rest}}}]}}}}"#
            );
            let torn = parse_json(&torn).expect("json");
            assert_eq!(doctor_logs(&torn, true), Err(key.to_string()));
            assert_eq!(
                doctor_logs(&torn, false).as_deref(),
                Ok("log=b.log cut_line=true copied=true\n")
            );
        }
        for (torn, field) in [
            (r#"{}"#, "logs"),
            (r#"{"logs":null}"#, "logs"),
            (
                r#"{"logs":{"lost_refusals":[],"cut_lines":[]}}"#,
                "not_writable",
            ),
            (
                r#"{"logs":{"not_writable":[],"cut_lines":[]}}"#,
                "lost_refusals",
            ),
            (
                r#"{"logs":{"not_writable":[],"lost_refusals":[]}}"#,
                "cut_lines",
            ),
        ] {
            let torn = parse_json(torn).expect("json");
            assert_eq!(doctor_logs(&torn, false), Err(field.to_string()));
        }
    }

    #[test]
    fn fos_60361_a_person_reads_the_whole_report_of_the_doctor() {
        let whole = r#"{"overall_status":"did-not-run","services_ready":1,"services_total":2,
            "observed_reads":3,"observed_writes":0,"tree_unchanged":true,
            "pre_tree_digest":"blake3:aa","post_tree_digest":"blake3:aa",
            "findings":[{"check_id":"c\u001b[2K1","status":"did-not-run","invariant":"i\u202e1","severity":"in\u009bfo",
                "repair_action":"re\npair","detail":"no\u001b[2K\nroot","missing_prerequisites":["ro\u202eot"]}],
            "logs":{"not_writable":[],"lost_refusals":[],"cut_lines":[]}}"#;
        let finding_line = "finding check=c\\u{1b}[2K1 status=did-not-run invariant=i\\u{202e}1 \
                            severity=in\\u{9b}fo repair=re\\u{a}pair missing=[ro\\u{202e}ot] \
                            detail=no\\u{1b}[2K\\u{a}root\n";
        let said = format!(
            "doctor status=did-not-run services_ready=1/2 reads=3 writes=0 tree_unchanged=true \
             checks=1 issues=1\n{finding_line}"
        );
        assert_eq!(doctor_text(&reply(whole), true), Ok((UNAVAILABLE, said)));
        // An agent gets a report without these. In that of a person each of them is a hole.
        let bare = r#"[{"check_id":"c1","status":"passed","invariant":"i1","severity":"info",
            "repair_action":null,"detail":"in order"}]"#;
        for (key, value, field) in [
            ("observed_reads", None, "observed_reads"),
            ("pre_tree_digest", None, "pre_tree_digest"),
            ("post_tree_digest", None, "post_tree_digest"),
            ("findings", Some(bare), "missing_prerequisites"),
        ] {
            let torn = but(whole, key, value);
            assert_eq!(doctor_text(&torn, true), Err(field.to_string()));
            let (_, short) = doctor_text(&torn, false).expect("the report of an agent");
            // It says so itself if the plane kept the number.
            let kept = short.contains(" reads=withheld writes=0 ");
            assert_eq!(kept, key == "observed_reads", "{short}");
            if key != "findings" {
                assert!(
                    short.contains(finding_line)
                        && !short.contains('\x1b')
                        && !short.contains('\u{202e}')
                        && !short.contains('\u{9b}'),
                    "{key}: {short:?}"
                );
            }
        }
        for key in ["pre_tree_digest", "post_tree_digest"] {
            let no_profile = but(whole, key, Some("null"));
            assert_eq!(
                doctor_text(&no_profile, true),
                doctor_text(&reply(whole), true),
                "{key}"
            );
            let number = but(whole, key, Some("7"));
            assert_eq!(doctor_text(&number, true), Err(key.to_string()));
        }
        for full in [false, true] {
            let torn = but(whole, "logs", None);
            assert_eq!(doctor_text(&torn, full), Err("logs".to_string()));
        }
        for key in [
            "services_ready",
            "services_total",
            "observed_reads",
            "observed_writes",
        ] {
            let neg = but(whole, key, Some("-1"));
            assert_eq!(doctor_text(&neg, true), Err(key.to_string()));
            assert_eq!(doctor_text(&neg, false), Err(key.to_string()));
        }
    }

    #[test]
    fn fos_zckc7_5_doctor_logs_escapes_controls_in_all_filled_lists() {
        let hostile = r#"{"overall_status":"failed","services_ready":1,"services_total":2,
            "observed_reads":3,"observed_writes":0,"tree_unchanged":true,
            "pre_tree_digest":"blake3:aa","post_tree_digest":"blake3:aa",
            "findings":[],
            "logs":{
                "not_writable":[{"store":"wit\u001b[2Kness.log","reason":"di\u009bsk\u202e\nfull"}],
                "lost_refusals":[{"store":"sec\u202e.log","by_method":{"sec\u001b[2K.add":2,"sec\u009b.sign":"1"}}],
                "cut_lines":[{"event":"log.cut","log":"cut\u001b[2K.log","offset":9,"bytes":7,
                    "blake3":"blake3:\u202eab\u009b","copied":true}]}}"#;
        let expected_full_logs = "log=wit\\u{1b}[2Kness.log writable=false reason=di\\u{9b}sk\\u{202e}\\u{a}full\n\
             log=sec\\u{202e}.log lost_refusals=[sec\\u{1b}[2K.add:2,sec\\u{9b}.sign:1]\n\
             log=cut\\u{1b}[2K.log cut_line=true copied=true offset=9 bytes=7 blake3=blake3:\\u{202e}ab\\u{9b}\n";
        let expected_short_logs = "log=wit\\u{1b}[2Kness.log writable=false reason=di\\u{9b}sk\\u{202e}\\u{a}full\n\
             log=sec\\u{202e}.log lost_refusals=[sec\\u{1b}[2K.add:2,sec\\u{9b}.sign:1]\n\
             log=cut\\u{1b}[2K.log cut_line=true copied=true\n";

        let parsed = parse_json(hostile).expect("hostile logs json");
        assert_eq!(
            doctor_logs(&parsed, true).as_deref(),
            Ok(expected_full_logs)
        );
        assert_eq!(
            doctor_logs(&parsed, false).as_deref(),
            Ok(expected_short_logs)
        );
        for (full, expected_suffix) in [(true, expected_full_logs), (false, expected_short_logs)] {
            let (exit, rendered) = doctor_text(&reply(hostile), full).expect("doctor_text");
            assert_eq!(exit, FINDINGS);
            assert!(
                rendered.ends_with(expected_suffix),
                "full={full}: {rendered:?}"
            );
            assert!(
                !rendered.contains('\x1b')
                    && !rendered.contains('\u{9b}')
                    && !rendered.contains('\u{202e}'),
                "full={full}: raw control leaked: {rendered:?}"
            );
        }

        // Agent-redacted shape (`by_method: null` and omitted) with hostile `store`, plus
        // multiple `cut_lines` rows; full mode must still reject missing/null `by_method`.
        let redacted = r#"{"logs":{
            "not_writable":[],
            "lost_refusals":[
                {"store":"sec\u001b[2K.log","by_method":null},
                {"store":"id\u202e.log"}
            ],
            "cut_lines":[
                {"event":"log.cut","log":"a\u001b[2K.log","offset":1,"bytes":2,"blake3":"blake3:\u009b1","copied":true},
                {"event":"log.cut","log":"b\u202e.log","offset":3,"bytes":4,"blake3":"blake3:\u001b2","copied":false}
            ]}}"#;
        let parsed_redacted = parse_json(redacted).expect("redacted logs json");
        assert_eq!(
            doctor_logs(&parsed_redacted, false).as_deref(),
            Ok("log=sec\\u{1b}[2K.log lost_refusals=true\n\
                log=id\\u{202e}.log lost_refusals=true\n\
                log=a\\u{1b}[2K.log cut_line=true copied=true\n\
                log=b\\u{202e}.log cut_line=true copied=false\n")
        );
        assert_eq!(
            doctor_logs(&parsed_redacted, true),
            Err("by_method".to_string())
        );

        // Full doctor rejects both `null` and omitted `observed_reads`, while non-full prints
        // `reads=withheld`.
        let null_reads = r#"{"overall_status":"passed","services_ready":1,"services_total":1,
            "observed_reads":null,"observed_writes":0,"tree_unchanged":true,
            "pre_tree_digest":"blake3:aa","post_tree_digest":"blake3:aa",
            "findings":[],"logs":{"not_writable":[],"lost_refusals":[],"cut_lines":[]}}"#;
        assert_eq!(
            doctor_text(&reply(null_reads), true),
            Err("observed_reads".to_string())
        );
        assert_eq!(
            doctor_text(&but(null_reads, "observed_reads", None), true),
            Err("observed_reads".to_string())
        );
        assert!(
            doctor_text(&reply(null_reads), false)
                .expect("non-full null observed_reads")
                .1
                .contains("reads=withheld writes=0")
        );

        // Positive control: clean filled lists stay readable and unchanged.
        let clean = r#"{"logs":{
            "not_writable":[{"store":"witness.log","reason":"full"}],
            "lost_refusals":[{"store":"secrets.log","by_method":{"secret.add":1}}],
            "cut_lines":[{"event":"log.cut","log":"witness.log","offset":4,"bytes":2,
                "blake3":"blake3:cd","copied":false}]}}"#;
        let clean = parse_json(clean).expect("clean logs json");
        assert_eq!(
            doctor_logs(&clean, true).as_deref(),
            Ok("log=witness.log writable=false reason=full\n\
                log=secrets.log lost_refusals=[secret.add:1]\n\
                log=witness.log cut_line=true copied=false offset=4 bytes=2 blake3=blake3:cd\n")
        );
    }

    #[test]
    fn fos_60361_a_person_reads_the_requests_of_everybody() {
        let list = r#"{"waiting_for_decision":1,"ready_to_use":0,"total":1,"others_count":0,"truncated":false,
            "entries":[{"operation_id":"op\u001b[2K","proposer_id":"an\u202en","admitted_count":0,
                "ready_for_execution":false,"effect_method":"service.fault","effect_identity":"blake3:\n1",
                "expires_at_ms":"1790000000000"}]}"#;
        let said = "approvals waiting=1 ready=0 total=1 others=0 truncated=false\n\
                    request op_id=op\\u{1b}[2K asked_by=an\\u{202e}n admitted=0 ready=false \
                    method=service.fault effect=blake3:\\u{a}1\n";
        for full in [false, true] {
            let read = approvals_text(&reply(list).data, full);
            assert_eq!(read.as_deref(), Ok(said));
        }
        // A list that only counts some requests is not the one of a person.
        let short = but(list, "others_count", Some("2")).data;
        assert_eq!(
            approvals_text(&short, true),
            Err("others_count".to_string())
        );
        let counted = approvals_text(&short, false).expect("the list of an agent");
        assert!(counted.contains(" others=2 "), "{counted:?}");
        for key in [
            "waiting_for_decision",
            "ready_to_use",
            "total",
            "others_count",
        ] {
            let neg = but(list, key, Some("-1")).data;
            for full in [false, true] {
                assert_eq!(approvals_text(&neg, full), Err(key.to_string()));
            }
        }
        let entry = r#"{"operation_id":"o","proposer_id":"ann","admitted_count":0,"ready_for_execution":true,
            "effect_method":null,"effect_identity":"blake3:1","expires_at_ms":1}"#;
        assert!(approval_line(&reply(entry).data).is_ok());
        assert_eq!(
            approval_line(&but(entry, "admitted_count", Some("-1")).data),
            Err("admitted_count".to_string())
        );
        for key in [
            "operation_id",
            "proposer_id",
            "admitted_count",
            "ready_for_execution",
            "effect_method",
            "effect_identity",
            "expires_at_ms",
        ] {
            let torn = but(entry, key, None).data;
            assert_eq!(approval_line(&torn), Err(key.to_string()));
        }
    }

    #[test]
    fn fos_59941_a_person_reads_the_whole_request() {
        let asked = r#"{"operation_id":"op-1","admitted_count":0,"consumed":false,"ready_for_execution":false,"proposer_id":"ann",
            "effect":{"method":"service.fault","target":"exa\u001b[2Kmple","details":{"name":"example"}},
            "compensation_summary":{"state":"Known","value":{"untrusted":"start\u202e it","origin":"ann"}},
            "effect_identity":"blake3:1","canonical_digest":"blake3:2","presence_nonce":"n",
            "expires_at_ms":"1790000000000","spent":null}"#;
        let line = "approval op_id=op-1 admitted=0 consumed=false ready=false \
                    method=service.fault target=exa\\u{1b}[2Kmple\n";
        assert_eq!(
            approval_text(&reply(asked), "op-1", false).as_deref(),
            Ok(line)
        );
        let whole = approval_text(&reply(asked), "op-1", true).expect("the whole request");
        assert!(
            whole.starts_with(&format!("{line}asked_by=ann\neffect={{")),
            "{whole:?}"
        );
        assert!(
            whole.contains(r#""details":{"name":"example"}"#),
            "{whole:?}"
        );
        assert!(
            whole.ends_with("\nto_undo_it=start\\u{202e} it\n"),
            "{whole:?}"
        );
        // Mismatched or missing `operation_id`, missing/non-object `effect.details`, negative
        // `admitted_count`, and non-`Known` `text_of` epistemic wrappers are refused.
        for full in [false, true] {
            assert_eq!(
                approval_text(&reply(asked), "other-op", full),
                Err("operation_id".to_string())
            );
            assert_eq!(
                approval_text(&but(asked, "operation_id", None), "op-1", full),
                Err("operation_id".to_string())
            );
            assert_eq!(
                approval_text(&but(asked, "admitted_count", Some("-1")), "op-1", full),
                Err("admitted_count".to_string())
            );
            for bad_eff in [
                r#"{"method":"service.fault","target":"example"}"#,
                r#"{"method":"service.fault","target":"example","details":null}"#,
                r#"{"method":"service.fault","target":"example","details":"not-an-obj"}"#,
            ] {
                assert_eq!(
                    approval_text(&but(asked, "effect", Some(bad_eff)), "op-1", full),
                    Err("effect.details".to_string())
                );
            }
        }
        for bad_undo in [
            r#"{"state":"Unknown","value":{"untrusted":"spoof","origin":"ann"}}"#,
            r#"{"state":"Withheld","value":{"untrusted":"spoof","origin":"ann"}}"#,
            r#"{"state":"Stale","value":{"untrusted":"spoof","origin":"ann"}}"#,
            r#"{"value":{"untrusted":"spoof","origin":"ann"}}"#,
        ] {
            let torn = but(asked, "compensation_summary", Some(bad_undo));
            assert_eq!(
                approval_text(&torn, "op-1", true),
                Err("compensation_summary".to_string())
            );
            assert_eq!(
                whole_request(&torn.data, "op-1", false),
                Err("compensation_summary".to_string())
            );
        }
        // What the plane keeps from an agent is a hole in the answer to a person, and so is a
        // field that says nothing although somebody asked.
        for key in [
            "proposer_id",
            "effect",
            "compensation_summary",
            "effect_identity",
            "canonical_digest",
            "presence_nonce",
            "expires_at_ms",
            "spent",
        ] {
            let torn = approval_text(&but(asked, key, None), "op-1", true);
            assert_eq!(torn, Err(key.to_string()));
            let torn = approval_text(&but(asked, key, Some("null")), "op-1", true);
            match key {
                // Then nobody asked, and the rest has to say so too.
                "proposer_id" => assert_eq!(torn, Err("effect_identity".to_string())),
                // A request in an old log, or one that nobody used.
                "effect" | "spent" => assert!(torn.is_ok(), "{key}: {torn:?}"),
                _ => assert_eq!(torn, Err(key.to_string())),
            }
        }
        // The plane says that it left something out.
        let mut short = reply(asked);
        short.raw_envelope =
            r#"{"ok":true,"warnings":[{"code":"REQUEST_OF_ANOTHER","message":"m"}]}"#.to_string();
        assert_eq!(
            approval_text(&short, "op-1", true),
            Err("effect".to_string())
        );

        // What used it. Nothing used it, or it says what.
        let spent = r#"{"op_id":"op\n2","principal":"an\u202en","method":"svc\u001b[2K","target":"t\u009b1","witness_seq":7,"outcome":"COMMITTED"}"#;
        let used = asked
            .replace(r#""consumed":false"#, r#""consumed":true"#)
            .replace(r#""spent":null"#, &format!(r#""spent":{spent}"#));
        for outcome in ["COMMITTED", "UNKNOWN"] {
            let used_o = used.replace("COMMITTED", outcome);
            for full in [false, true] {
                let read = approval_text(&reply(&used_o), "op-1", full).expect("a used request");
                let by = format!(
                    "used_by op_id=op\\u{{a}}2 principal=an\\u{{202e}}n method=svc\\u{{1b}}[2K target=t\\u{{9b}}1 outcome={outcome}\n"
                );
                assert!(read.ends_with(&by), "{read:?}");
            }
        }
        // Another outcome is no answer, so its control characters reach nobody.
        let strange = used.replace("COMMITTED", r"CO\rMMITTED");
        for full in [false, true] {
            assert_eq!(
                approval_text(&reply(&strange), "op-1", full),
                Err("spent.outcome".to_string())
            );
        }
        for (key, value) in [("spent", "null"), ("consumed", "false")] {
            let torn = but(&used, key, Some(value));
            for full in [false, true] {
                assert_eq!(approval_text(&torn, "op-1", full), Err("spent".to_string()));
            }
        }
        // Of the request of somebody else an agent learns that it was used, and not by whom or
        // for what.
        let theirs = but(&used, "spent", None).data.to_json_string();
        let mut theirs = but(&theirs, "effect", None);
        theirs.raw_envelope.clone_from(&short.raw_envelope);
        assert!(approval_text(&theirs, "op-1", false).is_ok());
        for key in [
            "op_id",
            "principal",
            "method",
            "target",
            "witness_seq",
            "outcome",
        ] {
            let torn = but(spent, key, None).data.to_json_string();
            let torn = but(&used, "spent", Some(&torn));
            for full in [false, true] {
                assert_eq!(
                    approval_text(&torn, "op-1", full),
                    Err(format!("spent.{key}"))
                );
            }
        }
        let neg_seq = but(spent, "witness_seq", Some("-1")).data.to_json_string();
        let neg_seq = but(&used, "spent", Some(&neg_seq));
        let bad_outcome = but(spent, "outcome", Some(r#""MAYBE""#))
            .data
            .to_json_string();
        let bad_outcome = but(&used, "spent", Some(&bad_outcome));
        for full in [false, true] {
            assert_eq!(
                approval_text(&neg_seq, "op-1", full),
                Err("spent.witness_seq".to_string())
            );
            assert_eq!(
                approval_text(&bad_outcome, "op-1", full),
                Err("spent.outcome".to_string())
            );
        }

        // Nobody asked for it, and then nothing can say more.
        let none = r#"{"operation_id":"op-2","admitted_count":0,"consumed":false,"ready_for_execution":false,"proposer_id":null,"effect":null,
            "compensation_summary":null,"effect_identity":null,"canonical_digest":null,"presence_nonce":null,
            "expires_at_ms":null,"spent":null}"#;
        assert_eq!(
            approval_text(&reply(none), "op-2", true).as_deref(),
            Ok("approval op_id=op-2 admitted=0 consumed=false ready=false method=- target=-\n")
        );
        for (key, value) in [
            ("admitted_count", "1"),
            ("consumed", "true"),
            ("ready_for_execution", "true"),
            ("effect", r#"{"method":"m","target":"t","details":{}}"#),
            ("compensation_summary", r#""undo""#),
            ("effect_identity", r#""blake3:1""#),
            ("canonical_digest", r#""blake3:2""#),
            ("presence_nonce", r#""n""#),
            ("expires_at_ms", "1"),
            ("spent", spent),
        ] {
            let torn = approval_text(&but(none, key, Some(value)), "op-2", true);
            assert_eq!(torn, Err(key.to_string()));
        }
    }
}

#[cfg(test)]
mod advised_command_tests {
    use super::*;

    #[test]
    fn fos_lvb12_1_the_shell_takes_the_command_it_advises() {
        for (to, body, who) in [
            ("bob", "hello", "ann"),
            ("bob", "--hello", "--ann"),
            ("--bob", "--body", "ann"),
            ("bob", "--a b", "-ann"),
        ] {
            let opts = [("--body", body), ("--idem", "--key-1")];
            let advised =
                format_mail_retry_cmd("fos mail send", &[to, "s"], &opts, Some(who), true);
            // Nothing is connected here, so a command that is right gets as far as the missing plane.
            let done = ShellState::new().eval_script(&advised).unwrap();
            let said = format!("{}{}", done.stdout, done.stderr);
            assert_eq!(done.exit_code, 7, "{advised}: {said}");
        }
    }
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
            exec_count: 0,
            last_exec_mode: "none".into(),
            host_root: Some(files.display().to_string()),
            image_digest: digest.map(str::to_string),
            incarnation: 0,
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
        // success, and what the command itself says about its failure stays. The table fills its
        // block to the last byte, so the first run in the zone makes it too long for it.
        let full = dir.join("full.img");
        let mut vol = Ext4Volume::create_file(&full, 32, "full").unwrap();
        let mut zone = record("debian:stable", Some(&digest), &dir);
        let mut table = ZoneRegistryState::empty();
        table.zones.insert("dev".into(), zone.clone());
        let room = 4096 - table.encode().unwrap().len();
        zone.image.push_str(&"x".repeat(room));
        table.zones.insert("dev".into(), zone);
        let table = table.encode().unwrap();
        assert_eq!(table.len(), 4096);
        vol.mkdir_p("/var/lib/fos").unwrap();
        vol.write_file(ZONES_STATE_PATH, table.as_bytes()).unwrap();
        let mut filled = 0;
        while vol.write_file(&format!("/{filled}"), b"x").is_ok() {
            filled += 1;
        }
        assert!(filled > 0);
        drop(vol);
        sh.ext4_root_path = Some(full);
        for (cmd, code, said) in [
            ("true", INTERNAL, "exited 0, but only its count"),
            ("false", 1, "exited 1, and its count"),
        ] {
            let (status, _, err) = told(&mut sh, &format!("fos zone exec dev --builtin -- {cmd}"));
            assert_eq!(status, code, "{cmd}: {err}");
            let said = format!(
                "fos zone exec: command ran and {said} in the zone table was not written: persist failed: "
            );
            assert!(err.contains(&said), "{err}");
        }
        let kept = Ext4Volume::open_file(sh.ext4_root_path.as_ref().unwrap()).unwrap();
        assert_eq!(kept.read_file(ZONES_STATE_PATH).unwrap(), table.as_bytes());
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
                assert!(filled.unwrap_err().to_string().contains("is a link"));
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
                exec_count: 0,
                last_exec_mode: "none".to_string(),
                host_root: None,
                image_digest: None,
                incarnation: 0,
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

        //  (b3) Secret/crash CLI errors never echo unknown option tokens or `=VALUE` secrets.
        for bad_cmd in [
            "fos secret unlock --bogus-secret-canary",
            "fos secret unlock --passphrase=bogus-secret-canary",
            "fos secret unlock p1 --bogus-secret-canary",
            "fos config set --token=bogus-secret-canary",
        ] {
            let secret_err = host_sh.eval_script(bad_cmd).expect("secret/opt bad opt");
            assert_eq!(secret_err.exit_code, 2, "{bad_cmd}: {}", secret_err.stderr);
            assert!(
                !secret_err.stderr.contains("bogus-secret-canary"),
                "unknown option or value leaked into stderr for `{bad_cmd}`: {}",
                secret_err.stderr
            );
        }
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
            exec_count: 0,
            last_exec_mode: "none".into(),
            host_root: Some(zone_dir.display().to_string()),
            image_digest: None,
            incarnation: 0,
        };
        let ext4_child = ext4_host_sh.make_confined_zone_shell(&rec_with_hr);
        assert!(
            ext4_child.zone_host_root.is_none(),
            "ext4-backed zone must never carry a fallback zone_host_root"
        );

        //  (c) UTF-8-safe prefix helper never panics on multi-byte inputs.
        assert_eq!(prefix_utf8("éééééééééé", 16), "éééééééé");
        assert_eq!(prefix_utf8("aééééééééé", 16), "aééééééé");

        //  (d) `emit_situation_integrity_err` maps `RequestTooLarge` to `usage` (exit 2)
        //      and never echoes peer `observed` request_id text.
        let (mut out_big, mut err_big) = (String::new(), String::new());
        let rc_big = emit_situation_integrity_err(
            PlaneError::RequestTooLarge {
                encoded_bytes: 70_000,
                limit: MAX_FRAME_BYTES,
            },
            true,
            &mut out_big,
            &mut err_big,
        );
        assert_eq!(rc_big, 2);
        assert!(out_big.contains("\"code\":\"REQUEST_TOO_LARGE\""));
        assert!(out_big.contains("\"class\":\"usage\""));
        let (mut out_mm, mut err_mm) = (String::new(), String::new());
        let rc_mm = emit_situation_integrity_err(
            PlaneError::MismatchedRequestId {
                expected: "req-1".into(),
                observed: "BAD\x1b[2JPEER".into(),
            },
            false,
            &mut out_mm,
            &mut err_mm,
        );
        assert_eq!(rc_mm, INTEGRITY);
        assert!(err_mm.contains("MISMATCHED_REQUEST_ID"));
        assert!(!err_mm.contains("PEER") && !err_mm.contains('\x1b'));

        //  (e) `emit_situation_integrity_err` maps `MalformedReply`/`ProtocolViolation` to
        //      `integrity` (exit 14), escapes once in text stderr, and keeps raw JSON in `--json`.
        let raw_bad = "bad\x1b[31m\r\u{202e}msg";
        let (mut out_mal_j, mut err_mal_j) = (String::new(), String::new());
        let rc_mal_j = emit_situation_integrity_err(
            PlaneError::MalformedReply(raw_bad.into()),
            true,
            &mut out_mal_j,
            &mut err_mal_j,
        );
        assert_eq!(rc_mal_j, INTEGRITY);
        assert!(err_mal_j.is_empty());
        let parsed_mal = parse_json(out_mal_j.trim()).expect("parse malformed json");
        assert_eq!(
            parsed_mal
                .get("error")
                .and_then(|e| e.get("class"))
                .and_then(JsonVal::as_str),
            Some("integrity")
        );
        assert_eq!(
            parsed_mal
                .get("error")
                .and_then(|e| e.get("message"))
                .and_then(JsonVal::as_str),
            Some("MALFORMED_REPLY: bad\x1b[31m\r\u{202e}msg"),
            "emit_situation_integrity_err --json must not double-escape"
        );
        let (mut out_mal_t, mut err_mal_t) = (String::new(), String::new());
        let rc_mal_t = emit_situation_integrity_err(
            PlaneError::ProtocolViolation(raw_bad.into()),
            false,
            &mut out_mal_t,
            &mut err_mal_t,
        );
        assert_eq!(rc_mal_t, INTEGRITY);
        assert!(out_mal_t.is_empty());
        assert!(
            err_mal_t.contains(r"bad\u{1b}[31m\u{d}\u{202e}msg")
                && !err_mal_t.contains('\x1b')
                && !err_mal_t.contains('\r')
                && !err_mal_t.contains('\u{202e}'),
            "err_mal_t={err_mal_t:?}"
        );

        fs::remove_dir_all(&base).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn host_zone_touch_refuses_escaping_and_dangling_symlinks() {
        use std::os::unix::fs::symlink;
        use std::time::Duration;

        let base = std::env::temp_dir().join(format!(
            "fos-sh-zone-touch-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let zone_dir = base.join("zone");
        let outside_dir = base.join("outside");
        let sub_dir = zone_dir.join("sub");
        fs::create_dir_all(&sub_dir).expect("create zone sub");
        fs::create_dir_all(&outside_dir).expect("create outside");

        let old_time = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let old_times = FileTimes::new()
            .set_accessed(old_time)
            .set_modified(old_time);

        let outside_secret = outside_dir.join("secret.txt");
        fs::write(&outside_secret, b"outside-secret").expect("write outside secret");
        fs::set_times(&outside_secret, old_times).expect("set old outside times");

        let inside_file = sub_dir.join("inside.txt");
        fs::write(&inside_file, b"inside-keep").expect("write inside file");
        fs::set_times(&inside_file, old_times).expect("set old inside times");

        symlink(&outside_dir, zone_dir.join("dir_link")).expect("symlink outside dir");
        symlink(&outside_secret, zone_dir.join("file_link")).expect("symlink outside file");
        symlink(
            outside_dir.join("never_created.txt"),
            zone_dir.join("dangling"),
        )
        .expect("symlink dangling outside");
        symlink(&sub_dir, zone_dir.join("good_link")).expect("symlink inside sub");

        let mut sh = ShellState::new();
        sh.zone_jail_root = Some("/zones/touch-test".to_string());
        sh.zone_host_root = Some(zone_dir.clone());

        for cmd in [
            "touch /dir_link/secret.txt",
            "touch /dir_link/new_escape.txt",
            "touch /file_link",
            "touch /dangling",
        ] {
            let res = sh.eval_script(cmd).expect("eval refused touch");
            assert_eq!(res.exit_code, 1, "`{cmd}` must fail: err={:?}", res.stderr);
            assert!(
                res.stderr.contains("PERMISSION_DENIED"),
                "`{cmd}` must report PERMISSION_DENIED, got: {:?}",
                res.stderr
            );
        }

        // Outside files must neither be created nor have their timestamps touched.
        assert!(!outside_dir.join("new_escape.txt").exists());
        assert!(!outside_dir.join("never_created.txt").exists());
        let secret_meta = fs::metadata(&outside_secret).expect("outside secret meta");
        assert_eq!(
            secret_meta
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_700_000_000
        );
        assert_eq!(
            secret_meta
                .accessed()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
            1_700_000_000
        );

        // In-zone symlink continues to work and advances both atime and mtime without truncating.
        let ok = sh
            .eval_script("touch /good_link/inside.txt")
            .expect("eval in-zone touch");
        assert_eq!(ok.exit_code, 0, "stderr={:?}", ok.stderr);
        let in_meta = fs::metadata(&inside_file).expect("inside meta");
        assert!(
            in_meta
                .modified()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                > 1_750_000_000
        );
        assert!(
            in_meta
                .accessed()
                .unwrap()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs()
                > 1_750_000_000
        );
        assert_eq!(fs::read(&inside_file).unwrap(), b"inside-keep");

        fs::remove_dir_all(&base).unwrap();
    }

    /// A write to the image that breaks off before the metadata has changed nothing. Later the
    /// change may be there, and the exit code says so, also when the message about it cannot be
    /// written to the file that it was sent to.
    #[test]
    fn a_broken_write_to_the_image_says_whether_the_change_may_be_there() {
        let base = std::env::temp_dir().join(format!("fos-sh-broken-{}", std::process::id()));
        fs::create_dir_all(&base).expect("base");
        // Which write fails: the first block, or the last `sync_all`, when the metadata is there.
        for (name, script, first_block, exit, seed_left) in [
            ("data", "echo x > /new.txt", true, 1, true),
            ("gone", "rm /seed.txt", false, UNKNOWN_OUTCOME, false),
            (
                "out",
                "rm /seed.txt > /out.txt",
                false,
                UNKNOWN_OUTCOME,
                false,
            ),
            (
                "lost",
                "rm /seed.txt 2> /err.txt",
                false,
                UNKNOWN_OUTCOME,
                false,
            ),
            (
                "both",
                "rm /seed.txt > /all.txt 2>&1",
                false,
                UNKNOWN_OUTCOME,
                false,
            ),
        ] {
            let img = base.join(format!("{name}.ext4"));
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "broken").expect("create ext4");
                vol.write_file("/seed.txt", b"seed\n").expect("seed");
            }
            let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount ext4");
            let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
            if first_block {
                session.set_fail_after_blocks(Some(0));
            } else {
                session.set_fail_on_block_sync(true);
            }
            let res = sh.eval_script(script).expect("eval");
            assert_eq!(res.exit_code, exit, "{name}: {:?}", res.stderr);
            let unknown = exit == UNKNOWN_OUTCOME;
            assert_eq!(
                res.stderr.contains("OUTCOME_UNKNOWN: "),
                unknown,
                "{name}: {:?}",
                res.stderr
            );
            drop((session, sh));
            let after = Ext4Volume::open_file_read_only(&img).expect("reopen");
            assert_eq!(after.stat("/seed.txt").is_ok(), seed_left, "{name}");
            assert!(after.stat("/new.txt").is_err(), "{name}");
        }

        // The same in a zone, where a program is installed or its runs are counted.
        let elf = base.join("tool");
        fs::write(&elf, [b"\x7fELF".as_slice(), &[0; 60]].concat()).expect("elf");
        let install = format!("fos zone install-elf dev /bin/tool {}", elf.display());
        let not_known = "it is not known whether its count in the zone table was written";
        for (name, script, exit, says) in [
            ("elf", install.as_str(), UNKNOWN_OUTCOME, "OUTCOME_UNKNOWN"),
            ("count", "fos zone exec dev -- true", INTERNAL, not_known),
            ("count-false", "fos zone exec dev -- false", 1, not_known),
        ] {
            let img = base.join(format!("{name}.ext4"));
            drop(Ext4Volume::create_file(&img, 64, "broken").expect("create ext4"));
            let mut sh = ShellState::with_ext4_root(img).expect("mount ext4");
            let made = sh.eval_script("fos zone create dev").expect("create");
            assert_eq!(made.exit_code, 0, "{:?}", made.stderr);
            let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
            session.set_fail_on_block_sync(true);
            let res = sh.eval_script(script).expect("eval");
            assert_eq!(res.exit_code, exit, "{name}: {:?}", res.stderr);
            assert!(res.stderr.contains(says), "{name}: {:?}", res.stderr);
        }

        // And while `--init-root` fills a new image.
        let mut broken = |step: usize, session: &Arc<Ext4ImageSession>, _: &mut Ext4Volume| {
            session.set_fail_on_block_sync(step == 1);
            Ok(())
        };
        let img = base.join("init.ext4");
        let err =
            ShellState::init_or_open_ext4_root_impl(img, Some(&mut broken)).expect_err("init");
        assert!(err.contains("mkdir /home/agent"), "{err}");
        assert_eq!(ext4_error_exit_code(&err), Some(UNKNOWN_OUTCOME), "{err}");
        drop(fs::remove_dir_all(&base));
    }

    /// In one shell session, after command 1 fails mid-write,
    /// command 2 (`touch`, `cat`, `fos sync`, `fos fsck`) must all refuse with `IMAGE_UNCLEAN`
    /// (exit 14) stating an earlier write broke off, never healing `write_failed`; clean shell
    /// drop must leave `EXT4_VALID_FS` cleared so the next open checks the torn image.
    #[test]
    fn failed_mid_write_in_shell_ends_session_for_second_command_and_sync() {
        use crate::ext4_volume::{EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS};

        let img =
            std::env::temp_dir().join(format!("fos-sh-two-commands-{}.ext4", std::process::id()));
        drop(fs::remove_file(&img));
        {
            let mut vol = Ext4Volume::create_file(&img, 64, "find1").expect("create ext4");
            vol.write_file("/seed.txt", b"seed\n").expect("seed");
        }

        let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount ext4");
        sh.ext4_root_session
            .as_ref()
            .expect("mounted ext4 session")
            .set_fail_after_blocks(Some(2));

        // Command 1: fails mid-write after Phase 1 data block + Phase 2 block 0 (superblock
        // counters) hit disk.
        let cmd1 = sh.eval_script("echo half > /half.txt").expect("eval cmd1");
        assert_eq!(cmd1.exit_code, UNKNOWN_OUTCOME, "cmd1 broke off mid-write");
        assert!(
            cmd1.stderr.contains("injected I/O error"),
            "cmd1 stderr={:?}",
            cmd1.stderr
        );

        // Clear the fault hook: if the session allowed a second command, `touch` would succeed
        // and reset `write_failed = false`, letting `Drop` mark the torn image clean.
        sh.ext4_root_session
            .as_ref()
            .expect("mounted ext4 session")
            .set_fail_after_blocks(None);

        // Command 2 (write), read, `fos sync`, `fos fsck`, and `fos zone list` (via
        // `reload_zones_if_mounted`) must all refuse with exit 14.
        for script in [
            "touch /seed.txt",
            "cat /seed.txt",
            "head /seed.txt",
            "wc /seed.txt",
            "wc /seed.txt /seed.txt",
            "grep seed /seed.txt",
            "grep seed /seed.txt /seed.txt",
            "fos sync",
            "fos fsck",
            "fos zone list",
        ] {
            let res = sh.eval_script(script).expect("eval post-failure command");
            assert_eq!(
                res.exit_code, 14,
                "`{script}` after broken write must exit 14: out={:?} err={:?}",
                res.stdout, res.stderr
            );
            assert!(
                res.stdout.is_empty(),
                "`{script}` must print no success output: {:?}",
                res.stdout
            );
            assert!(
                res.stderr.contains("IMAGE_UNCLEAN")
                    && res.stderr.contains("earlier write broke off"),
                "`{script}` stderr must report IMAGE_UNCLEAN + earlier write broke off: {:?}",
                res.stderr
            );
        }

        // F3b: with `--json`, `reload_zones_if_mounted` refusals emit ONE JSON error envelope
        // on `stdout` and keep `stderr` empty.
        for script in ["fos situation --json", "fos service list --json"] {
            let res = sh.eval_script(script).expect("eval post-failure json");
            assert_eq!(
                res.exit_code, 14,
                "`{script}` must exit 14: out={:?} err={:?}",
                res.stdout, res.stderr
            );
            assert!(
                res.stderr.is_empty(),
                "`{script}` must keep stderr empty: {:?}",
                res.stderr
            );
            let env = parse_json(res.stdout.trim()).expect("parse reload refusal json");
            assert_eq!(env.get("ok"), Some(&JsonVal::Bool(false)), "{script}");
            let err = env.get("error").expect("error obj");
            assert_eq!(
                err.get("code").and_then(JsonVal::as_str),
                Some("IMAGE_UNCLEAN"),
                "{script}"
            );
            assert_eq!(
                err.get("class").and_then(JsonVal::as_str),
                Some("integrity"),
                "{script}"
            );
            assert_eq!(
                err.get("wrote").and_then(JsonVal::as_str),
                Some("none"),
                "{script}"
            );
            assert_eq!(
                err.get("retryable").and_then(JsonVal::as_bool),
                Some(false),
                "{script}"
            );
            assert!(
                err.get("message")
                    .and_then(JsonVal::as_str)
                    .is_some_and(|m| m.contains("earlier write broke off")),
                "{script}: {env:?}"
            );
        }

        // Clean shell exit must keep `EXT4_VALID_FS` cleared on disk.
        drop(sh);
        let raw = fs::read(&img).expect("read torn image");
        let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
        let s_state = u16::from_le_bytes([raw[off], raw[off + 1]]);
        assert_eq!(
            s_state & EXT4_VALID_FS,
            0,
            "clean shell drop after failed write must leave EXT4_VALID_FS cleared"
        );

        // Next open checks the torn image and refuses `IMAGE_UNCLEAN`.
        let reopen = Ext4Volume::open_file(&img)
            .err()
            .expect("reopening torn image must refuse IMAGE_UNCLEAN");
        assert!(
            reopen.starts_with("IMAGE_UNCLEAN:")
                && reopen.contains("superblock and BGDT free counters disagree"),
            "unexpected reopen error: {reopen:?}"
        );

        drop(fs::remove_file(&img));
    }

    /// Same-file remount reuses the exact held `Arc` session
    /// (zero unlock-then-relock gap), and a failed remount (e.g. corrupt `zones.state`) must NOT
    /// overwrite the held session's stored path.
    #[cfg(unix)]
    #[test]
    fn mount_ext4_root_keeps_session_arc_and_preserves_path_on_failed_remount() {
        let base = std::env::temp_dir().join(format!("fos-sh-remount-{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        fs::create_dir_all(&base).expect("mkdir");
        let img = base.join("main.ext4");
        let other = base.join("other.ext4");
        drop(Ext4Volume::create_file(&img, 64, "main").expect("create main"));
        drop(Ext4Volume::create_file(&other, 64, "other").expect("create other"));

        let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount main");
        let orig = Arc::clone(sh.ext4_root_session.as_ref().expect("held session"));

        // Same-file remount via dotted spelling keeps the exact same `Arc<Ext4ImageSession>`.
        let dotted = base.join(".").join("main.ext4");
        sh.mount_ext4_root(dotted.clone()).expect("remount dotted");
        assert!(
            Arc::ptr_eq(&orig, sh.ext4_root_session.as_ref().expect("session")),
            "same-file remount must reuse the exact held session Arc without dropping lock"
        );

        // Plant corrupt `/var/lib/fos/zones.state` on disk via the held session, then attempt
        // remount via symlink `alias -> main.ext4`: `finish_mount_ext4` fails on corrupt zones.
        {
            let mut v = Ext4Volume::open_with_session(Arc::clone(&orig)).expect("open held");
            v.mkdir_p("/var/lib/fos").expect("mkdir");
            v.write_file(ZONES_STATE_PATH, b"not valid zones state")
                .expect("write corrupt zones");
        }
        let alias = base.join("alias.ext4");
        std::os::unix::fs::symlink(&img, &alias).expect("symlink alias -> main");
        let err = sh
            .mount_ext4_root(alias.clone())
            .expect_err("remount with corrupt zones.state must fail");
        assert!(err.contains("corrupt /var/lib/fos/zones.state"), "{err:?}");

        // Now point `alias -> other.ext4`: if the failed remount had overwritten the session's
        // stored path with `alias`, the held session would now fail with "was replaced on disk".
        let tmp_alias = base.join("alias_tmp.ext4");
        std::os::unix::fs::symlink(&other, &tmp_alias).expect("symlink tmp -> other");
        fs::rename(&tmp_alias, &alias).expect("swap alias -> other");
        assert_eq!(sh.ext4_root_path.as_deref(), Some(dotted.as_path()));
        let after = sh
            .eval_script("echo still-ok > /after_failed_remount.txt")
            .expect("write after failed remount");
        assert_eq!(
            after.exit_code, 0,
            "held session path was poisoned by failed remount: err={:?}",
            after.stderr
        );

        drop(orig);
        drop(sh);
        drop(fs::remove_dir_all(&base));
    }

    /// If `init_or_open_ext4_root` aborts at ANY step of bootstrap or in `finish_mount_ext4`,
    /// the half-bootstrapped image keeps `EXT4_VALID_FS` cleared on disk; `--root-image` never
    /// adds missing files, a later `--init-root` on an unclean image creates only what was
    /// missing without overwriting anything, and a clean image is opened as it is whatever it
    /// lacks.
    #[test]
    fn init_or_open_ext4_root_aborted_bootstrap_leaves_valid_fs_cleared() {
        use crate::ext4_volume::{EXT4_SB_OFFSET, EXT4_SB_STATE_OFFSET, EXT4_VALID_FS};

        let read_s_state = |p: &Path| -> u16 {
            let raw = fs::read(p).expect("read image");
            let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
            u16::from_le_bytes([raw[off], raw[off + 1]])
        };

        let base = std::env::temp_dir().join(format!("fos-sh-init-root-{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        fs::create_dir_all(&base).expect("mkdir");

        // Case 1: abort at EVERY bootstrap step (0=after create_new, 1=after /etc,
        //         2=after /home/agent, 3=after /var/lib/fos, 4=after /etc/os-release).
        for abort_step in 0usize..=4 {
            let img = base.join(format!("abort_step_{abort_step}.ext4"));
            let mut fail_at_step = |step: usize,
                                    _s: &Arc<Ext4ImageSession>,
                                    _v: &mut Ext4Volume|
             -> Result<(), String> {
                if step == abort_step {
                    Err(format!("simulated bootstrap abort at step {step}"))
                } else {
                    Ok(())
                }
            };
            let err = ShellState::init_or_open_ext4_root_impl(img.clone(), Some(&mut fail_at_step))
                .expect_err("aborted init must return Err");
            assert!(
                err.contains(&format!("abort at step {abort_step}")),
                "step={abort_step}: {err:?}"
            );
            assert_eq!(
                read_s_state(&img) & EXT4_VALID_FS,
                0,
                "step={abort_step}: half-bootstrapped image must NOT have EXT4_VALID_FS set on drop"
            );

            // `--root-image` (`with_ext4_root`) never adds anything to an unclean image.
            {
                let mut plain = ShellState::with_ext4_root(img.clone()).expect("open plain");
                let check_os = plain
                    .eval_script("cat /etc/os-release")
                    .expect("cat os-release");
                if abort_step < 4 {
                    assert_ne!(
                        check_os.exit_code, 0,
                        "step={abort_step}: --root-image must not create /etc/os-release"
                    );
                } else {
                    assert_eq!(check_os.exit_code, 0);
                }
            }

            // Re-running `--init-root` (`init_or_open_ext4_root`) on the unclean image finishes
            // every missing bootstrap item.
            {
                let mut recovered = ShellState::init_or_open_ext4_root(img.clone())
                    .expect("init_or_open recovers aborted bootstrap");
                let os_rel = recovered
                    .eval_script("cat /etc/os-release")
                    .expect("cat recovered os-release");
                assert_eq!(
                    os_rel.exit_code, 0,
                    "step={abort_step}: recovered image must have /etc/os-release: {:?}",
                    os_rel.stderr
                );
                assert!(os_rel.stdout.contains("ID=frankenos"));
                for dir in ["/etc", "/home/agent", "/var/lib/fos"] {
                    let st = recovered
                        .eval_script(&format!("test -d {dir}"))
                        .expect("check dir");
                    assert_eq!(st.exit_code, 0, "step={abort_step}: missing {dir}");
                }
            }
            if abort_step < 4 {
                assert_ne!(
                    read_s_state(&img) & EXT4_VALID_FS,
                    0,
                    "step={abort_step}: clean close after completing bootstrap must set EXT4_VALID_FS"
                );
            }
        }

        // Case 2: bootstrap files succeed, then `finish_mount_ext4` fails on corrupt `zones.state`.
        let img2 = base.join("abort_corrupt_zones.ext4");
        let mut plant_corrupt_zones =
            |step: usize, _s: &Arc<Ext4ImageSession>, v: &mut Ext4Volume| -> Result<(), String> {
                if step == 0 {
                    v.mkdir_p("/var/lib/fos")?;
                    v.write_file(ZONES_STATE_PATH, b"bad zones")?;
                }
                Ok(())
            };
        let err2 =
            ShellState::init_or_open_ext4_root_impl(img2.clone(), Some(&mut plant_corrupt_zones))
                .expect_err("corrupt zones during init must fail");
        assert!(
            err2.contains("corrupt /var/lib/fos/zones.state"),
            "{err2:?}"
        );
        assert_eq!(
            read_s_state(&img2) & EXT4_VALID_FS,
            0,
            "image failing finish_mount_ext4 must NOT have EXT4_VALID_FS set on drop"
        );

        // Case 3: unclean existing image with custom `/etc/os-release` and missing dirs ->
        //         `--init-root` creates missing dirs and overwrites NOTHING.
        let img3 = base.join("unclean_custom.ext4");
        {
            let mut vol = Ext4Volume::create_file(&img3, 64, "custom").expect("create img3");
            vol.mkdir("/etc").expect("mkdir /etc");
            vol.write_file("/etc/os-release", b"NAME=\"Custom\"\n")
                .expect("write custom os-release");
        }
        {
            let mut raw = fs::read(&img3).expect("read img3");
            let off = EXT4_SB_OFFSET + EXT4_SB_STATE_OFFSET;
            raw[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
            fs::write(&img3, &raw).expect("mark img3 unclean");
        }
        {
            let mut sh =
                ShellState::init_or_open_ext4_root(img3.clone()).expect("init_or_open unclean");
            let cat = sh.eval_script("cat /etc/os-release").expect("cat custom");
            assert_eq!(cat.exit_code, 0);
            assert_eq!(
                cat.stdout, "NAME=\"Custom\"\n",
                "--init-root must never overwrite an existing /etc/os-release"
            );
            for dir in ["/home/agent", "/var/lib/fos"] {
                let st = sh
                    .eval_script(&format!("test -d {dir}"))
                    .expect("check dir");
                assert_eq!(st.exit_code, 0, "missing {dir}");
            }
        }

        // Case 4: clean existing image (`EXT4_VALID_FS == 1`) lacking all bootstrap paths ->
        //         `--init-root` opens it as it is and adds/changes ZERO bytes.
        let img4 = base.join("clean_bare.ext4");
        drop(Ext4Volume::create_file(&img4, 64, "bare").expect("create bare"));
        assert_ne!(read_s_state(&img4) & EXT4_VALID_FS, 0);
        let bare_before = fs::read(&img4).expect("snapshot bare");
        {
            let mut sh = ShellState::init_or_open_ext4_root(img4.clone()).expect("open clean bare");
            let cat = sh.eval_script("cat /etc/os-release").expect("cat bare");
            assert_ne!(
                cat.exit_code, 0,
                "clean image must be opened as-is without adding /etc/os-release"
            );
            let td = sh.eval_script("test -d /home/agent").expect("check home");
            assert_ne!(
                td.exit_code, 0,
                "clean image must be opened as-is without adding /home/agent"
            );
        }
        assert_eq!(
            fs::read(&img4).expect("read bare after drop"),
            bare_before,
            "opening a clean image with --init-root without writes must change zero bytes"
        );

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn zone_overwrite_refuses_special_entry_before_any_write_and_reports_after_swap_cleanup() {
        use crate::ext4_volume::{
            BLOCK_SIZE, EXT4_INODE_SIZE, EXT4_S_IFSOCK, INODE_TABLE_START_BLOCK,
        };

        let patch_empty_file_to_socket = |img: &Path, dir_path: &str, name: &str| {
            let mut raw = fs::read(img).expect("read image");
            let vol = Ext4Volume::open_bytes(&raw).expect("open_bytes");
            let dir_ino = vol.stat(dir_path).expect("stat dir").ino;
            let file_ino = vol
                .stat(&format!("{dir_path}/{name}"))
                .expect("stat entry")
                .ino;
            let inode_off = |ino: u32| -> usize {
                (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE
                    + ((ino as usize) - 1) * EXT4_INODE_SIZE
            };
            let dir_off = inode_off(dir_ino);
            let eh_entries = usize::from(u16::from_le_bytes([
                raw[dir_off + 0x2A],
                raw[dir_off + 0x2B],
            ]));
            let mut patched_dir = false;
            for idx in 0..eh_entries {
                let ext_off = dir_off + 0x28 + 12 + idx * 12;
                let len = u32::from(u16::from_le_bytes([raw[ext_off + 4], raw[ext_off + 5]]));
                let phys_start = u32::from_le_bytes([
                    raw[ext_off + 8],
                    raw[ext_off + 9],
                    raw[ext_off + 10],
                    raw[ext_off + 11],
                ]);
                for blk in phys_start..phys_start + len {
                    let base = (blk as usize) * BLOCK_SIZE;
                    let mut off = 0usize;
                    while off < BLOCK_SIZE {
                        let e_ino = u32::from_le_bytes([
                            raw[base + off],
                            raw[base + off + 1],
                            raw[base + off + 2],
                            raw[base + off + 3],
                        ]);
                        let rec_len = usize::from(u16::from_le_bytes([
                            raw[base + off + 4],
                            raw[base + off + 5],
                        ]));
                        let nlen = usize::from(raw[base + off + 6]);
                        if e_ino == file_ino
                            && &raw[base + off + 8..base + off + 8 + nlen] == name.as_bytes()
                        {
                            raw[base + off + 7] = EXT4_FT_SOCK;
                            patched_dir = true;
                            break;
                        }
                        off += rec_len;
                    }
                    if patched_dir {
                        break;
                    }
                }
                if patched_dir {
                    break;
                }
            }
            assert!(patched_dir, "missing dir entry `{name}` in `{dir_path}`");

            let file_off = inode_off(file_ino);
            raw[file_off..file_off + 2].copy_from_slice(&(EXT4_S_IFSOCK | 0o755).to_le_bytes());
            raw[file_off + 0x04..file_off + 0x08].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x1C..file_off + 0x20].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x20..file_off + 0x24].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x28..file_off + 0x28 + 60].fill(0);
            fs::write(img, &raw).expect("write socket image");
            let ro = Ext4Volume::open_file_read_only(img).expect("reopen socket image");
            assert!(
                ro.fsck_validate().expect("fsck socket image").valid,
                "patched socket image must be valid ext4"
            );
        };

        let base = std::env::temp_dir().join(format!(
            "fos-sh-zone-overwrite-prescan-{}",
            std::process::id()
        ));
        drop(fs::remove_dir_all(&base));
        fs::create_dir_all(&base).expect("mkdir");

        // Case 1: old zone has files, a subdirectory, and a socket between them in name order.
        let img1 = base.join("mid_sock.ext4");
        {
            let mut vol = Ext4Volume::create_file(&img1, 64, "zmid").expect("create img1");
            vol.mkdir_p("/zones/dev/b_dir").expect("mkdir b_dir");
            vol.write_file("/zones/dev/aaa.txt", b"keep-a")
                .expect("write aaa");
            vol.write_file("/zones/dev/b_dir/keep.txt", b"keep-dir")
                .expect("write keep");
            vol.write_file("/zones/dev/m_sock", b"")
                .expect("write sock");
            vol.write_file("/zones/dev/zzz.txt", b"keep-z")
                .expect("write zzz");
        }
        patch_empty_file_to_socket(&img1, "/zones/dev", "m_sock");
        let before1 = fs::read(&img1).expect("snapshot img1");
        {
            let mut sh = ShellState::with_ext4_root(img1.clone()).expect("mount img1");
            let res = sh
                .eval_script("fos zone create dev --overwrite")
                .expect("eval create");
            assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
            assert!(
                res.stderr.contains("/zones/dev/m_sock"),
                "must name socket entry: {:?}",
                res.stderr
            );
            assert!(
                res.stderr.contains("no zone was created"),
                "must report no zone created before swap: {:?}",
                res.stderr
            );
        }
        assert_eq!(
            fs::read(&img1).expect("after img1"),
            before1,
            "refusing mid-zone socket must leave every byte of the image unchanged"
        );

        // Case 2: socket deep inside a subdirectory of the old zone.
        let img2 = base.join("deep_sock.ext4");
        {
            let mut vol = Ext4Volume::create_file(&img2, 64, "zdeep").expect("create img2");
            vol.mkdir_p("/zones/dev/b_dir/nested")
                .expect("mkdir nested");
            vol.write_file("/zones/dev/aaa.txt", b"keep-a")
                .expect("write aaa");
            vol.write_file("/zones/dev/b_dir/nested/a_before.txt", b"before")
                .expect("write before");
            vol.write_file("/zones/dev/b_dir/nested/deep_sock", b"")
                .expect("write deep_sock");
            vol.write_file("/zones/dev/b_dir/nested/z_after.txt", b"after")
                .expect("write after");
            vol.write_file("/zones/dev/zzz.txt", b"keep-z")
                .expect("write zzz");
        }
        patch_empty_file_to_socket(&img2, "/zones/dev/b_dir/nested", "deep_sock");
        let before2 = fs::read(&img2).expect("snapshot img2");
        {
            let mut sh = ShellState::with_ext4_root(img2.clone()).expect("mount img2");
            let res = sh
                .eval_script("fos zone create dev --overwrite")
                .expect("eval create deep");
            assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
            assert!(
                res.stderr.contains("/zones/dev/b_dir/nested/deep_sock"),
                "must name deep socket entry: {:?}",
                res.stderr
            );
            assert!(
                res.stderr.contains("no zone was created"),
                "{:?}",
                res.stderr
            );
        }
        assert_eq!(
            fs::read(&img2).expect("after img2"),
            before2,
            "refusing nested socket must leave every byte of the image unchanged"
        );

        // Case 3: leftover `.old.NAME` containing a socket (and leftover `.new.NAME`).
        for (tag, leftover) in [("old", "/zones/.old.dev"), ("new", "/zones/.new.dev")] {
            let img3 = base.join(format!("leftover_{tag}.ext4"));
            {
                let mut vol = Ext4Volume::create_file(&img3, 64, "zleft").expect("create img3");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/aaa.txt", b"keep-dev")
                    .expect("write dev");
                vol.mkdir_p(leftover).expect("mkdir leftover");
                vol.write_file(&format!("{leftover}/aaa.txt"), b"keep-left")
                    .expect("write left aaa");
                vol.write_file(&format!("{leftover}/left_sock"), b"")
                    .expect("write left_sock");
                vol.write_file(&format!("{leftover}/zzz.txt"), b"keep-left-z")
                    .expect("write left zzz");
            }
            patch_empty_file_to_socket(&img3, leftover, "left_sock");
            let before3 = fs::read(&img3).expect("snapshot img3");
            {
                let mut sh = ShellState::with_ext4_root(img3.clone()).expect("mount img3");
                let res = sh
                    .eval_script("fos zone create dev --overwrite")
                    .expect("eval create leftover");
                assert_eq!(res.exit_code, INTERNAL, "{tag}: stderr={:?}", res.stderr);
                assert!(
                    res.stderr.contains(&format!("{leftover}/left_sock")),
                    "{tag}: must name leftover socket: {:?}",
                    res.stderr
                );
                assert!(
                    res.stderr.contains("no zone was created"),
                    "{tag}: {:?}",
                    res.stderr
                );
            }
            assert_eq!(
                fs::read(&img3).expect("after img3"),
                before3,
                "{tag}: refusing leftover socket must leave every byte of the image unchanged"
            );
        }

        // Case 4: removing `.old.NAME` fails AFTER the new zone already replaced `root`.
        let img4 = base.join("after_swap.ext4");
        {
            let mut vol = Ext4Volume::create_file(&img4, 64, "zafter").expect("create img4");
            vol.mkdir_p("/zones/dev").expect("mkdir dev");
            vol.write_file("/zones/dev/old.txt", b"old-payload")
                .expect("write old");
        }
        {
            let sh = ShellState::with_ext4_root(img4.clone()).expect("mount img4");
            let session = Arc::clone(sh.ext4_root_session.as_ref().expect("held session"));
            let err = sh
                .fill_ext4_zone("/zones/dev", |vol, stage| {
                    vol.write_file(&format!("{stage}/fresh.txt"), b"new-payload")?;
                    // Both renames write 3 metadata blocks; unlinking old.txt writes 7 blocks.
                    session.set_fail_after_blocks(Some(4));
                    Ok(())
                })
                .expect_err("after-swap cleanup failure must return AfterSwap");
            match &err {
                Ext4ZoneFillError::AfterSwapCleanup {
                    old,
                    why,
                    zones_persisted: false,
                } => {
                    assert_eq!(old, "/zones/.old.dev");
                    assert!(why.contains("injected I/O error"), "{why:?}");
                }
                other => panic!("expected AfterSwapCleanup, got {other:?}"),
            }
            let persisted_after = Ext4ZoneFillError::AfterSwapCleanup {
                old: "/zones/.old.dev".into(),
                why: "injected I/O error".into(),
                zones_persisted: true,
            };
            for caller in [Some(("demo:v1", "/srv/zones/dev")), None] {
                let msg = format_ext4_zone_fill_error("dev", caller, &persisted_after);
                assert!(
                    !msg.contains("no zone was created"),
                    "after-swap message must not claim no zone was created: {msg:?}"
                );
                assert!(
                    msg.contains("is now the new one")
                        && msg.contains("zone record was saved")
                        && msg.contains("/zones/.old.dev"),
                    "after-swap message must state new zone is in place, record saved, and name .old.dev: {msg:?}"
                );
            }
            let pre_err = Ext4ZoneFillError::BeforeWrite("disk full".into());
            for caller in [Some(("demo:v1", "/srv/zones/dev")), None] {
                let msg = format_ext4_zone_fill_error("dev", caller, &pre_err);
                assert!(
                    msg.contains("no zone was created"),
                    "before-write message must state no zone was created: {msg:?}"
                );
            }
        }

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn zone_overwrite_disk_truth_and_registry_sync_across_every_failure_step() {
        use crate::ext4_volume::{
            BLOCK_SIZE, EXT4_INODE_SIZE, EXT4_S_IFSOCK, INODE_TABLE_START_BLOCK,
        };
        use std::io::{BufRead as _, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        let patch_empty_file_to_socket = |img: &Path, dir_path: &str, name: &str| {
            let mut raw = fs::read(img).expect("read image");
            let vol = Ext4Volume::open_bytes(&raw).expect("open_bytes");
            let dir_ino = vol.stat(dir_path).expect("stat dir").ino;
            let file_ino = vol
                .stat(&format!("{dir_path}/{name}"))
                .expect("stat entry")
                .ino;
            let inode_off = |ino: u32| -> usize {
                (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE
                    + ((ino as usize) - 1) * EXT4_INODE_SIZE
            };
            let dir_off = inode_off(dir_ino);
            let eh_entries = usize::from(u16::from_le_bytes([
                raw[dir_off + 0x2A],
                raw[dir_off + 0x2B],
            ]));
            let mut patched_dir = false;
            for idx in 0..eh_entries {
                let ext_off = dir_off + 0x28 + 12 + idx * 12;
                let len = u32::from(u16::from_le_bytes([raw[ext_off + 4], raw[ext_off + 5]]));
                let phys_start = u32::from_le_bytes([
                    raw[ext_off + 8],
                    raw[ext_off + 9],
                    raw[ext_off + 10],
                    raw[ext_off + 11],
                ]);
                for blk in phys_start..phys_start + len {
                    let b_off = (blk as usize) * BLOCK_SIZE;
                    let mut off = 0usize;
                    while off < BLOCK_SIZE {
                        let e_ino = u32::from_le_bytes([
                            raw[b_off + off],
                            raw[b_off + off + 1],
                            raw[b_off + off + 2],
                            raw[b_off + off + 3],
                        ]);
                        let rec_len = usize::from(u16::from_le_bytes([
                            raw[b_off + off + 4],
                            raw[b_off + off + 5],
                        ]));
                        let nlen = usize::from(raw[b_off + off + 6]);
                        if e_ino == file_ino
                            && &raw[b_off + off + 8..b_off + off + 8 + nlen] == name.as_bytes()
                        {
                            raw[b_off + off + 7] = EXT4_FT_SOCK;
                            patched_dir = true;
                            break;
                        }
                        off += rec_len;
                    }
                    if patched_dir {
                        break;
                    }
                }
                if patched_dir {
                    break;
                }
            }
            assert!(patched_dir, "missing dir entry `{name}` in `{dir_path}`");

            let file_off = inode_off(file_ino);
            raw[file_off..file_off + 2].copy_from_slice(&(EXT4_S_IFSOCK | 0o755).to_le_bytes());
            raw[file_off + 0x04..file_off + 0x08].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x1C..file_off + 0x20].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x20..file_off + 0x24].copy_from_slice(&0u32.to_le_bytes());
            raw[file_off + 0x28..file_off + 0x28 + 60].fill(0);
            fs::write(img, &raw).expect("write socket image");
        };

        let base =
            std::env::temp_dir().join(format!("fos-sh-zone-disk-truth-{}", std::process::id()));
        drop(fs::remove_dir_all(&base));
        fs::create_dir_all(&base).expect("mkdir");

        // A. `--image` pre-scan refuses BEFORE calling `oci.materialize` and writes 0 bytes.
        {
            let img = base.join("prescan_img.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zpreimg").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/m_sock", b"")
                    .expect("write sock");
            }
            patch_empty_file_to_socket(&img, "/zones/dev", "m_sock");
            let before = fs::read(&img).expect("snapshot");

            let sock_path = base.join("nerve.sock");
            let listener = UnixListener::bind(&sock_path).expect("bind sock");
            let stop = Arc::new(AtomicBool::new(false));
            let plane_calls = Arc::new(AtomicUsize::new(0));
            let stop_bg = Arc::clone(&stop);
            let calls_bg = Arc::clone(&plane_calls);
            let srv = std::thread::spawn(move || {
                for conn in listener.incoming() {
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    let Ok(mut stream) = conn else { break };
                    let mut line = String::new();
                    let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        continue;
                    }
                    if stop_bg.load(Ordering::Acquire) {
                        break;
                    }
                    calls_bg.fetch_add(1, Ordering::AcqRel);
                    drop(stream.write_all(b"{\"ok\":false}\n"));
                    drop(stream.flush());
                }
            });

            {
                let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                sh.set_nerve_socket(sock_path.clone());
                let res = sh
                    .eval_script("fos zone create dev --image demo:v1 --overwrite")
                    .expect("eval --image prescan");
                assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
                assert!(
                    res.stderr.contains("no zone was created")
                        && res.stderr.contains("/zones/dev/m_sock"),
                    "stderr={:?}",
                    res.stderr
                );
            }
            stop.store(true, Ordering::Release);
            drop(std::os::unix::net::UnixStream::connect(&sock_path));
            srv.join().expect("join srv");
            assert_eq!(
                plane_calls.load(Ordering::Acquire),
                0,
                "pre-scan must refuse before calling oci.materialize"
            );
            assert_eq!(fs::read(&img).expect("after"), before);
        }

        // B. Pre-clean leftover failure: names leftover, keeps `/zones/dev` and `zones.state`.
        {
            let img = base.join("preclean.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zprecl").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/old.txt", b"keep-old")
                    .expect("write old");
                vol.mkdir_p("/zones/.old.dev").expect("mkdir old");
                vol.write_file("/zones/.old.dev/big.txt", &[b'o'; BLOCK_SIZE * 3])
                    .expect("write big leftover");
            }
            {
                let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                // Unlinking 3-block leftover writes 6 meta + 3 freed = 9 blocks.
                session.set_fail_after_blocks(Some(8));
                let res = sh
                    .eval_script("fos zone create dev --overwrite")
                    .expect("eval preclean");
                assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
                assert!(
                    res.stderr.contains("no zone was created")
                        && res
                            .stderr
                            .contains("clearing leftover /zones/.old.dev failed")
                        && res
                            .stderr
                            .contains("/zones/dev and /var/lib/fos/zones.state were not changed")
                        && !res.stderr.contains("the files from before are in"),
                    "stderr={:?}",
                    res.stderr
                );
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen preclean");
            assert_eq!(ro.read_file("/zones/dev/old.txt").unwrap(), b"keep-old");
        }

        // C. Staging failure before swap: NEVER claims the old files moved to `.old.dev`.
        {
            let img = base.join("stage_fail.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zstage").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/old.txt", b"intact-old")
                    .expect("write old");
            }
            {
                let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                session.set_fail_after_blocks(Some(0));
                let res = sh
                    .eval_script("fos zone create dev --overwrite")
                    .expect("eval stage fail");
                assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
                assert!(
                    res.stderr.contains("no zone was created")
                        && res.stderr.contains(
                            "/zones/dev and /var/lib/fos/zones.state match their previous state"
                        )
                        && !res.stderr.contains("/zones/.old.dev"),
                    "staging failure must never mention .old.dev: {:?}",
                    res.stderr
                );
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen stage_fail");
            assert_eq!(ro.read_file("/zones/dev/old.txt").unwrap(), b"intact-old");
            assert!(ro.stat("/zones/.old.dev").is_err());
        }

        // D. `rename(root, old)` Phase-2 `sync_all` failure: says disk state is unknown.
        {
            let img = base.join("move_old_sync.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zmov").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/old.txt", b"old-d")
                    .expect("write old");
            }
            let mut next = ZoneRegistryState::empty();
            next.zones.insert(
                "dev".into(),
                ZoneRecord {
                    name: "dev".into(),
                    image: FIXTURE.into(),
                    root_path: "/zones/dev".into(),
                    rights: "rw".into(),
                    state: "open".into(),
                    exec_count: 0,
                    last_exec_mode: "none".into(),
                    host_root: None,
                    image_digest: None,
                    incarnation: 0,
                },
            );
            let encoded = next.encode().expect("encode");
            {
                let sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                let err = sh
                    .fill_ext4_zone_with_state(
                        "/zones/dev",
                        Some(encoded.as_bytes()),
                        |vol, stage| {
                            vol.write_file(&format!("{stage}/new.txt"), b"new-d")?;
                            session.set_fail_on_block_sync(true);
                            Ok(())
                        },
                    )
                    .expect_err("rename(root, old) sync failure must fail");
                assert!(
                    matches!(err, Ext4ZoneFillError::MovingOldUncertain { .. }),
                    "expected MovingOldUncertain, got {err:?}"
                );
                assert_eq!(sh.ext4_zone_fill_exit(&err), UNKNOWN_OUTCOME, "{err}");
                let msg = format_ext4_zone_fill_error(
                    "dev",
                    Some(("demo:v1", "/tmp/\u{9b}31m\u{202e}zroot")),
                    &err,
                );
                assert!(
                    !msg.contains("no zone was created")
                        && msg.contains("disk state is unknown")
                        && msg.contains("/zones/.old.dev")
                        && msg.contains("/zones/.new.dev remains staged")
                        && !msg.contains('\u{9b}')
                        && !msg.contains('\u{202e}')
                        && msg.contains(r"\u{9b}31m\u{202e}zroot"),
                    "unexpected MovingOldUncertain msg: {msg:?}"
                );
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen move_old");
            assert!(ro.stat("/zones/dev").is_err());
            assert_eq!(ro.read_file("/zones/.old.dev/old.txt").unwrap(), b"old-d");
        }

        // D2. Without `--overwrite`, removing the empty `/zones/dev` breaks off: it may be gone.
        {
            let img = base.join("remove_empty_sync.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zempty").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
            }
            {
                let sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                let err = sh
                    .fill_ext4_zone_inner(
                        "/zones/dev",
                        false,
                        ZoneStateCommit::Raw(Vec::new()),
                        &mut None,
                        |vol, stage| {
                            vol.write_file(&format!("{stage}/new.txt"), b"new-d2")?;
                            session.set_fail_on_block_sync(true);
                            Ok(())
                        },
                    )
                    .expect_err("rmdir sync failure must fail");
                assert!(
                    matches!(err, Ext4ZoneFillError::RemovingEmptyUncertain { .. }),
                    "expected RemovingEmptyUncertain, got {err:?}"
                );
                assert_eq!(sh.ext4_zone_fill_exit(&err), UNKNOWN_OUTCOME, "{err}");
                let msg = format_ext4_zone_fill_error("dev", None, &err);
                assert!(
                    msg.contains("no zone was created")
                        && msg.contains("it may be gone")
                        && !msg.contains("previous state"),
                    "unexpected RemovingEmptyUncertain msg: {msg:?}"
                );
                // A step back that breaks off after a plain refusal leaves the disk unknown too.
                let step_back = |rollback_err: &str| Ext4ZoneFillError::PersistFailed {
                    root: "/zones/dev".into(),
                    old: None,
                    stage: "/zones/.new.dev".into(),
                    why: "no space left".into(),
                    moved_new_back_to_stage: false,
                    rollback_err: rollback_err.into(),
                };
                let cut = "OUTCOME_UNKNOWN: the change may be on the image: cut";
                let not_restored =
                    |restore_err: &str, disk_unknown| Ext4ZoneFillError::PlacingNewFailed {
                        root: "/zones/dev".into(),
                        stage: "/zones/.new.dev".into(),
                        why: "no space left".into(),
                        disk_unknown,
                        stranded: Some(Box::new(StrandedZone {
                            old: "/zones/.old.dev".into(),
                            restore_err: restore_err.into(),
                            stage_err: None,
                        })),
                    };
                for (err, exit, says) in [
                    (
                        step_back(cut),
                        UNKNOWN_OUTCOME,
                        "new files may be at /zones/dev or back in /zones/.new.dev",
                    ),
                    (
                        step_back("refused"),
                        INTERNAL,
                        "new files are already at /zones/dev",
                    ),
                    (
                        not_restored(cut, true),
                        UNKNOWN_OUTCOME,
                        "the previous files may lie in /zones/.old.dev or be back at /zones/dev",
                    ),
                    (
                        not_restored("refused", true),
                        INTERNAL,
                        "the previous files lie in /zones/.old.dev",
                    ),
                    (
                        not_restored(cut, false),
                        INTERNAL,
                        "the previous files lie in /zones/.old.dev",
                    ),
                ] {
                    assert_eq!(sh.ext4_zone_fill_exit(&err), exit, "{err:?}");
                    let msg = format_ext4_zone_fill_error("dev", None, &err);
                    assert!(msg.contains(says), "{msg:?}");
                }
                // Before the first write nothing can be unknown.
                for (why, exit) in [(cut, INTERNAL), ("IMAGE_UNCLEAN: cut", INTEGRITY)] {
                    let err = Ext4ZoneFillError::BeforeWrite(why.into());
                    assert_eq!(sh.ext4_zone_fill_exit(&err), exit, "{err:?}");
                }
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen remove_empty");
            assert!(ro.stat("/zones/dev").is_err());
            assert_eq!(ro.read_file("/zones/.new.dev/new.txt").unwrap(), b"new-d2");
        }

        // E. `rename(stage, root)` Phase-2 `sync_all` failure: disk already has new files,
        //    so error says disk state is unknown and NEVER says "no zone was created".
        {
            let img = base.join("place_new_sync.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zplc").expect("create");
                vol.mkdir_p("/zones").expect("mkdir zones");
            }
            {
                let sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                let err = sh
                    .fill_ext4_zone_with_state("/zones/dev", Some(b""), |vol, stage| {
                        vol.write_file(&format!("{stage}/new.txt"), b"new-e")?;
                        session.set_fail_on_block_sync(true);
                        Ok(())
                    })
                    .expect_err("rename(stage, root) sync failure must fail");
                assert!(
                    matches!(
                        err,
                        Ext4ZoneFillError::PlacingNewFailed {
                            disk_unknown: true,
                            ..
                        }
                    ),
                    "expected PlacingNewFailed(disk_unknown=true), got {err:?}"
                );
                assert_eq!(sh.ext4_zone_fill_exit(&err), UNKNOWN_OUTCOME, "{err}");
                let msg = format_ext4_zone_fill_error("dev", None, &err);
                assert!(
                    !msg.contains("no zone was created")
                        && msg.contains("disk state is unknown")
                        && msg.contains("may already hold the new files"),
                    "unexpected PlacingNewFailed msg: {msg:?}"
                );
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen place_new");
            assert_eq!(ro.read_file("/zones/dev/new.txt").unwrap(), b"new-e");
        }

        // F1. `zones.state` write I/O failure after swap -> `PersistFailed` tells disk truth.
        {
            let img = base.join("persist_io.ext4");
            {
                let mut vol = Ext4Volume::create_file(&img, 64, "zperio").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/old.txt", b"old-f1")
                    .expect("write old");
                vol.mkdir_p("/var/lib/fos").expect("mkdir var");
                vol.write_file(
                    ZONES_STATE_PATH,
                    b"ZONE2\tdev\tfixture\t/zones/dev\trw\tclosed\t0\tnone\t-\t-\n",
                )
                .expect("seed state");
            }
            {
                let sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                let err = sh
                    .fill_ext4_zone_with_state(
                        "/zones/dev",
                        Some(b"ZONE2\tdev\tfixture\t/zones/dev\trw\topen\t0\tnone\t-\t-\n"),
                        |vol, stage| {
                            vol.write_file(&format!("{stage}/new.txt"), b"new-f1")?;
                            // Both renames write 3 blocks; overwriting zones.state writes 6 blocks.
                            session.set_fail_after_blocks(Some(4));
                            Ok(())
                        },
                    )
                    .expect_err("persist I/O failure must fail");
                assert!(
                    matches!(
                        err,
                        Ext4ZoneFillError::PersistFailed {
                            moved_new_back_to_stage: false,
                            ..
                        }
                    ),
                    "expected PersistFailed, got {err:?}"
                );
                let msg = format_ext4_zone_fill_error("dev", None, &err);
                assert!(
                    !msg.contains("no zone was created")
                        && msg.contains("new files are already at /zones/dev")
                        && msg.contains(
                            "on-disk /var/lib/fos/zones.state may be unchanged or updated"
                        )
                        && msg.contains("/zones/.old.dev"),
                    "unexpected PersistFailed msg: {msg:?}"
                );
            }
        }

        // F2. Healthy-image ENOSPC when writing `zones.state` rolls back `/zones/dev` so disk
        //     and `zones.state` stay completely consistent.
        {
            let img = base.join("persist_enospc.ext4");
            let old_state = "ZONE2\tdev\tfixture\t/zones/dev\trw\tclosed\t0\tnone\t-\t-\n";
            {
                let mut vol = Ext4Volume::create_file(&img, 32, "znoen").expect("create");
                vol.mkdir_p("/zones/dev").expect("mkdir dev");
                vol.write_file("/zones/dev/old.txt", b"old-f2")
                    .expect("write old");
                vol.mkdir_p("/var/lib/fos").expect("mkdir var");
                vol.write_file(ZONES_STATE_PATH, old_state.as_bytes())
                    .expect("write old state");
                vol.mkdir_p("/zones/empty").expect("mkdir empty");
                let free = vol.fsck_validate().expect("fsck").free_blocks as usize;
                assert!(free >= 2, "need at least 2 free blocks, got {free}");
                // Leave exactly 1 free block: enough for `mkdir("/zones/.new.dev")`, zero left
                // for allocating the replacement block of `zones.state`.
                let filler = vec![b'f'; (free - 1) * BLOCK_SIZE];
                vol.write_file("/filler.bin", &filler).expect("fill disk");
                assert_eq!(vol.fsck_validate().expect("fsck after fill").free_blocks, 1);
            }
            {
                let sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                let err = sh
                    .fill_ext4_zone_with_state(
                        "/zones/dev",
                        Some(b"ZONE2\tdev\tfixture\t/zones/dev\trw\topen\t0\tnone\t-\t-\n"),
                        |vol, stage| {
                            vol.write_file(&format!("{stage}/empty"), b"")?;
                            Ok(())
                        },
                    )
                    .expect_err("ENOSPC on zones.state must fail and roll back");
                assert!(
                    matches!(
                        err,
                        Ext4ZoneFillError::BeforeSwap {
                            stage_left: None,
                            ..
                        }
                    ),
                    "expected clean BeforeSwap rollback on ENOSPC, got {err:?}"
                );
                let msg = format_ext4_zone_fill_error("dev", None, &err);
                assert!(
                    msg.contains("no zone was created") && msg.contains("restored previous zone"),
                    "unexpected ENOSPC rollback msg: {msg:?}"
                );
                let vol = sh.open_ext4().expect("session stays healthy");
                assert_eq!(vol.read_file("/zones/dev/old.txt").unwrap(), b"old-f2");
                assert_eq!(
                    vol.read_file(ZONES_STATE_PATH).unwrap(),
                    old_state.as_bytes()
                );
                assert!(vol.fsck_validate().expect("fsck healthy rollback").valid);
                drop(vol);

                // The empty `/zones/empty` made room for the new files and is gone after the step
                // back. Its block is free then, so the zone table has to need two.
                let err = sh
                    .fill_ext4_zone_inner(
                        "/zones/empty",
                        false,
                        ZoneStateCommit::Raw(vec![b'#'; BLOCK_SIZE * 2]),
                        &mut None,
                        |vol, stage| {
                            vol.write_file(&format!("{stage}/empty"), b"")?;
                            Ok(())
                        },
                    )
                    .expect_err("no space for the zone table");
                let msg = format_ext4_zone_fill_error("empty", None, &err);
                assert!(
                    msg.contains("/zones/empty is now absent") && !msg.contains("previous state"),
                    "{msg:?}"
                );
                assert_eq!(sh.ext4_zone_fill_exit(&err), INTERNAL);
                let vol = sh.open_ext4().expect("session stays healthy");
                assert!(vol.stat("/zones/empty").is_err());
                assert!(vol.stat("/zones/.new.empty").is_err());
                assert_eq!(
                    vol.read_file(ZONES_STATE_PATH).unwrap(),
                    old_state.as_bytes()
                );
            }
        }

        // G. End-to-end `fos zone create dev --overwrite` where `.old.dev` cleanup fails AFTER
        //    swap + persisting `zones.state`: `self.zones`, on-disk `zones.state`, and `/zones/dev`
        //    all agree that `dev` is now the new open zone.
        {
            let img = base.join("e2e_after_swap.ext4");
            drop(Ext4Volume::create_file(&img, 64, "ze2e").expect("create"));
            {
                let mut sh = ShellState::with_ext4_root(img.clone()).expect("mount");
                assert_eq!(
                    sh.eval_script("fos zone create dev")
                        .expect("create")
                        .exit_code,
                    0
                );
                // Put a 3-block file in `/zones/dev` so unlinking `.old.dev/old.txt` writes
                // 6 meta + 3 freed = 9 blocks while every step through `zones.state` writes <= 7.
                sh.open_ext4()
                    .unwrap()
                    .write_file("/zones/dev/old.txt", &[b'x'; BLOCK_SIZE * 3])
                    .expect("write 3-block old.txt");
                assert_eq!(
                    sh.eval_script("fos zone destroy dev")
                        .expect("destroy")
                        .exit_code,
                    0
                );
                assert_eq!(sh.zones.zones["dev"].state, "closed");

                let session = Arc::clone(sh.ext4_root_session.as_ref().expect("session"));
                session.set_fail_after_blocks(Some(8));
                let res = sh
                    .eval_script("fos zone create dev --overwrite")
                    .expect("eval overwrite");
                assert_eq!(res.exit_code, INTERNAL, "stderr={:?}", res.stderr);
                assert!(
                    !res.stderr.contains("no zone was created")
                        && res.stderr.contains("zone `dev` is now the new one")
                        && res.stderr.contains("zone record was saved")
                        && res.stderr.contains("/zones/.old.dev"),
                    "stderr={:?}",
                    res.stderr
                );
                assert_eq!(
                    sh.zones.zones["dev"].state, "open",
                    "in-memory zone table must match disk after saved AfterSwapCleanup"
                );
            }
            let ro = Ext4Volume::open_file_read_only(&img).expect("reopen e2e");
            assert!(ro.fsck_validate().expect("fsck e2e").valid);
            assert!(
                String::from_utf8(ro.read_file("/zones/dev/etc/os-release").unwrap())
                    .unwrap()
                    .contains("ZONE=\"dev\"")
            );
            assert!(ro.stat("/zones/dev/old.txt").is_err());
            assert!(ro.stat("/zones/.old.dev").is_ok());
            let disk_zones = ZoneRegistryState::decode(
                &String::from_utf8(ro.read_file(ZONES_STATE_PATH).unwrap()).unwrap(),
            )
            .expect("decode disk zones.state");
            assert_eq!(
                disk_zones.zones["dev"].state, "open",
                "on-disk zones.state must agree with /zones/dev"
            );
        }

        // H. Host fixture overwrite: pre-clean failure keeps old zone untouched, and
        //    after-swap cleanup failure keeps `self.zones` aligned with the new host directory.
        {
            let mut hsh = ShellState::new();
            let c1 = hsh
                .eval_script("fos zone create hdev")
                .expect("create host zone");
            assert_eq!(c1.exit_code, 0, "stderr={:?}", c1.stderr);
            let hroot = PathBuf::from(
                hsh.zones.zones["hdev"]
                    .host_root
                    .as_deref()
                    .expect("host_root"),
            );
            let hbase = hroot.parent().expect("parent").to_path_buf();
            fs::write(hroot.join("old_marker.txt"), b"from-old").expect("write marker");
            assert_eq!(
                hsh.eval_script("fos zone destroy hdev")
                    .expect("destroy host zone")
                    .exit_code,
                0
            );
            assert_eq!(hsh.zones.zones["hdev"].state, "closed");

            // H1: what is left over at `.old.hdev` cannot be removed.
            let leftover = hbase.join(".old.hdev");
            fs::write(&leftover, b"not-a-dir").expect("write leftover file");
            hsh.host_zone_preclean_fail = true;
            let pre = hsh
                .eval_script("fos zone create hdev --overwrite")
                .expect("eval host preclean fail");
            hsh.host_zone_preclean_fail = false;
            assert_eq!(pre.exit_code, INTERNAL, "stderr={:?}", pre.stderr);
            assert!(
                pre.stderr.contains("no zone was created")
                    && pre.stderr.contains("clearing leftover")
                    && pre.stderr.contains("was not changed"),
                "stderr={:?}",
                pre.stderr
            );
            assert_eq!(hsh.zones.zones["hdev"].state, "closed");
            assert_eq!(fs::read(hroot.join("old_marker.txt")).unwrap(), b"from-old");
            assert_eq!(fs::read(&leftover).unwrap(), b"not-a-dir");

            // H2: after-swap cleanup failure updates `self.zones` to match the new host directory.
            // A leftover that is a plain file is cleared first, and the old zone takes its place.
            hsh.host_zone_cleanup_fail = true;
            let after = hsh
                .eval_script("fos zone create hdev --overwrite")
                .expect("eval host after-swap cleanup fail");
            hsh.host_zone_cleanup_fail = false;
            assert_eq!(after.exit_code, INTERNAL, "stderr={:?}", after.stderr);
            assert!(
                !after.stderr.contains("no zone was created")
                    && after.stderr.contains("zone `hdev` is now the new one")
                    && after.stderr.contains("zone table was updated")
                    && after.stderr.contains(".old.hdev"),
                "stderr={:?}",
                after.stderr
            );
            assert_eq!(hsh.zones.zones["hdev"].state, "open");
            assert!(!hroot.join("old_marker.txt").exists());
            assert!(hbase.join(".old.hdev/old_marker.txt").is_file());
            let st = hsh
                .eval_script("fos zone status hdev")
                .expect("host zone status");
            assert_eq!(st.exit_code, 0, "stderr={:?}", st.stderr);
            assert!(st.stdout.contains("state=open"), "stdout={:?}", st.stdout);
            drop(fs::remove_dir_all(&hbase));
        }

        drop(fs::remove_dir_all(&base));
    }

    #[test]
    fn whole_request_rejects_mismatched_op_id_and_escape_json_controls_preserves_values() {
        // `whole_request` rejects a reply whose `operation_id` disagrees with the requested one.
        let mismatched = parse_json(
            r#"{"operation_id":"op2","proposer_id":"alice","effect":null,
                "compensation_summary":{"state":"Known","value":{"untrusted":"undo","origin":"alice"}},
                "effect_identity":"fos-effect-v1:1","canonical_digest":"d1",
                "presence_nonce":"n1","expires_at_ms":"4000000000000",
                "admitted_count":0,"consumed":false,"spent":null}"#,
        )
        .expect("parse mismatched");
        assert_eq!(
            whole_request(&mismatched, "op1", false),
            Err("operation_id".to_string())
        );
        assert_eq!(whole_request(&mismatched, "op2", false), Ok(()));

        // Central JSON control escaper escapes C0, C1, bidi, and non-BMP tag scalars inside JSON
        // strings without double-escaping existing `\u001b`, and normalizes literal control
        // whitespace outside strings so parsed JSON stays identical.
        let raw_val = "a\x1b[31m\u{9b}2K\u{202e}b\u{e0001}\"q\"\\s";
        let pretty = format!(
            "{{\n\t\"v\": {},\t\"k\": \"ok\"\n}}",
            JsonVal::s(raw_val).to_json_string()
        );
        let escaped = escape_json_controls(&pretty);
        assert!(
            !escaped.chars().any(hides_terminal_char),
            "escaped JSON must contain zero terminal control/bidi chars: {escaped:?}"
        );
        assert!(
            escaped.contains(r"\u001b")
                && escaped.contains(r"\u009b")
                && escaped.contains(r"\u202e")
                && escaped.contains(r"\udb40\udc01")
                && !escaped.contains(r"\\u001b"),
            "unexpected JSON escapes: {escaped:?}"
        );
        let parsed = parse_json(&escaped).expect("escaped JSON must parse cleanly");
        assert_eq!(
            parsed.get("v").and_then(JsonVal::as_str),
            Some(raw_val),
            "parsed JSON value must match original byte-for-byte"
        );
    }
}
