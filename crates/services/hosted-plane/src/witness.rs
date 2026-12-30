//! Isolated profile jail and durable append-only BLAKE3 hash-chained Witness log
//! for `HST.02` G1 (`fos-b327`, `fos-go0s`, `FOS-INV-15`, `FOS-INV-16`).

use crate::durable::{self, Failure};
use crate::json::{JsonValue, parse_json};
use depotd::{blake3, blake3_hex};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Maximum byte length of a Unix-domain socket pathname (excluding the trailing NUL).
///
/// Source: published `unix(7)` manual page (`sockaddr_un.sun_path` is 108 bytes including
/// the terminating NUL on Linux, leaving 107 path bytes) and BSD/macOS `unix(4)`
/// (`sockaddr_un.sun_path` is 104 bytes including the terminating NUL, leaving 103 path bytes).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 107;
#[cfg(not(any(target_os = "linux", target_os = "android")))]
pub const UNIX_SOCKET_PATH_MAX_BYTES: usize = 103;

/// Longest fixed Unix-domain socket name placed directly in a hosted profile directory
/// (`broker.sock` is 11 bytes, longer than `nerve.sock` (10), `oper.sock` (9), `mcp.sock` (8),
/// and the `.s/s` / `.s/b` staging paths (4)). Budgeting 11 bytes at profile open guarantees
/// any opened profile can later attach `EgressBroker` (`broker.sock`); dynamic per-service
/// worker sockets (`s{region_id}.sock`) exceed 11 bytes once `region_id >= 100_000` and are
/// checked individually with [`check_unix_socket_path`] before spawn.
pub const PROFILE_LONGEST_SOCKET_NAME: &str = "broker.sock";

static NEXT_SHORT_TEST_DIR: AtomicU64 = AtomicU64::new(1);

const TWO_WRITERS: &str =
    "Two writers may have appended at the same time. The log is kept as it is";

pub const GENESIS_HASH: &str =
    "blake3:0000000000000000000000000000000000000000000000000000000000000000";

const DOMAIN_MMR_LEAF: &[u8] = b"fos.witness.mmr.leaf.v1\0";
const DOMAIN_MMR_NODE: &[u8] = b"fos.witness.mmr.node.v1\0";
const DOMAIN_MMR_PEAKBAG: &[u8] = b"fos.witness.mmr.peakbag.v1\0";
const DOMAIN_MMR_FRONTIER: &[u8] = b"fos.witness.mmr.frontier.v1\0";
const DOMAIN_MMR_ROOT: &[u8] = b"fos.witness.mmr.root.v1\0";
const DOMAIN_HOSTED_COMMIT: &[u8] = b"fos.witness.hosted.commit.v1\0";
const DOMAIN_PUBLICATION: &[u8] = b"fos.witness.hosted.publication.v2\0";
const HOSTED_COMMIT_MAGIC: [u8; 8] = *b"FOSWCMT1";

pub const MMR_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_HOSTED_STREAM_ID: u64 = 1;
pub const HOSTED_COMMIT_SLOT_BYTES: usize = 172;
pub const HOSTED_COMMIT_SLOT_MAX_BYTES: usize = 512;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PlaneError {
    LivePathForbidden(String),
    ChainTampered(String),
    InvalidInput(String),
    UnsupportedPostureClaim(String),
    MismatchedRequestId {
        expected: String,
        observed: String,
    },
    LeaseConflict {
        path: String,
        holder: String,
        lease_id: String,
        fence_token: u64,
    },
    TransportInterrupted(String),
    /// Another process holds the profile's stores. Nothing was done.
    ProfileBusy(String),
    /// Another server serves this profile.
    ServerRunning(String),
    /// A log cannot take a record now. Nothing was done.
    ChangesRefused(String),
    /// The operation id belongs to another principal or method. Nothing was done.
    OperationTaken(String),
    /// The record may or may not be in the log. The next request settles it.
    OutcomeUnknown(String),
    /// The change is in the log, but the saved view does not show it yet.
    RecordedOnly {
        seq: u64,
        reason: String,
    },
    /// A Unix-domain socket path exceeds the operating system's `sockaddr_un.sun_path` limit.
    SocketPathTooLong {
        path: String,
        len: usize,
        limit: usize,
    },
    Depot(String),
    Io(String),
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::SocketPathTooLong { path, len, limit } => write!(
                f,
                "Unix socket path `{path}` is {len} bytes, exceeding this system's {limit}-byte limit (sockaddr_un.sun_path); choose a shorter --profile directory or socket path"
            ),
            other => write!(f, "{other:?}"),
        }
    }
}

impl std::error::Error for PlaneError {}

fn is_forbidden_live_path(path: &Path) -> bool {
    const LIVE_PREFIXES: &[&str] = &[
        "/var/run",
        "/private/var/run",
        "/var/db",
        "/private/var/db",
        "/run",
        "/etc",
        "/private/etc",
        "/dev",
        "/private/dev",
        "/boot",
        "/proc",
        "/sys",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/root",
        "/usr",
        "/System",
        "/Library",
    ];
    for prefix in LIVE_PREFIXES {
        if path.starts_with(prefix) {
            return true;
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.is_empty()
    {
        let home_path = PathBuf::from(home);
        let canon_home = fs::canonicalize(&home_path).ok();
        for sub in [".local", ".config", ".cache", ".frankenos"] {
            if path.starts_with(home_path.join(sub)) {
                return true;
            }
            if let Some(ref ch) = canon_home
                && path.starts_with(ch.join(sub))
            {
                return true;
            }
        }
    }
    false
}

/// Strip trailing `/` and `.` (`CurDir`) components so POSIX `lstat`/`symlink_metadata`
/// inspects the link itself rather than following or failing with `ENOTDIR` on a trailing slash.
fn normalize_lexical_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        if !matches!(comp, Component::CurDir) {
            out.push(comp.as_os_str());
        }
    }
    if out.as_os_str().is_empty() && !path.as_os_str().is_empty() {
        out.push(".");
    }
    out
}

/// Resolve the deepest existing ancestor of `path` via `fs::canonicalize` and re-attach
/// the non-existent suffix so ancestor symlinks pointing at forbidden live host paths
/// are detected BEFORE any directory creation or `chmod` occurs.
fn pre_resolve_for_jail_check(path: &Path) -> Result<PathBuf, PlaneError> {
    let abs = if path.is_absolute() {
        normalize_lexical_path(path)
    } else {
        normalize_lexical_path(
            &std::env::current_dir()
                .map_err(|e| PlaneError::Io(e.to_string()))?
                .join(path),
        )
    };
    let mut existing = abs.as_path();
    let mut tail: Vec<std::ffi::OsString> = Vec::new();
    while !existing.exists() {
        if let Ok(meta) = fs::symlink_metadata(existing)
            && meta.file_type().is_symlink()
        {
            return Err(PlaneError::LivePathForbidden(format!(
                "dangling symlink in profile root: {}",
                existing.display()
            )));
        }
        let Some(name) = existing.file_name() else {
            break;
        };
        tail.push(name.to_os_string());
        let Some(parent) = existing.parent() else {
            break;
        };
        existing = parent;
    }
    let mut resolved = fs::canonicalize(existing).map_err(|e| PlaneError::Io(e.to_string()))?;
    for seg in tail.into_iter().rev() {
        resolved.push(seg);
    }
    Ok(resolved)
}

/// Check that a single Unix-domain socket path fits within this operating system's
/// `sockaddr_un.sun_path` limit before any bind, connect, or filesystem side effect.
pub fn check_unix_socket_path(path: &Path) -> Result<(), PlaneError> {
    let len = path.as_os_str().as_bytes().len();
    if len > UNIX_SOCKET_PATH_MAX_BYTES {
        return Err(PlaneError::SocketPathTooLong {
            path: path.display().to_string(),
            len,
            limit: UNIX_SOCKET_PATH_MAX_BYTES,
        });
    }
    Ok(())
}

/// Check before any filesystem effect that a hosted profile's longest Unix-domain
/// socket path (`<canonical profile_root>/broker.sock`) fits within this operating
/// system's `sockaddr_un.sun_path` limit.
pub fn check_profile_socket_paths(profile_root: &Path) -> Result<(), PlaneError> {
    ProfileJail::validate_root_path(profile_root)?;
    let resolved = pre_resolve_for_jail_check(profile_root)?;
    check_unix_socket_path(&resolved.join(PROFILE_LONGEST_SOCKET_NAME))
}

/// Choose a short unique directory path whose hosted sockets fit comfortably below
/// [`UNIX_SOCKET_PATH_MAX_BYTES`], regardless of how long `TMPDIR` or `tag` is.
pub fn short_test_dir(tag: &str) -> PathBuf {
    short_test_dir_in(&std::env::temp_dir(), tag)
}

/// Pure variant of [`short_test_dir`] parameterized by the candidate temp root for testing.
pub fn short_test_dir_in(env_tmp: &Path, tag: &str) -> PathBuf {
    let seq = NEXT_SHORT_TEST_DIR.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let short_tag: String = tag
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(10)
        .collect();
    let short_tag = short_tag.trim_matches('-');
    let leaf = if short_tag.is_empty() {
        format!("f-{pid}-{seq}")
    } else {
        format!("f-{pid}-{seq}-{short_tag}")
    };
    // Keep >= 24 bytes of headroom beyond `PROFILE_LONGEST_SOCKET_NAME` so tests
    // that append sibling/child names (`.ws`, `/profile`, `/sub`) never hit `sun_path`.
    const TEST_SUBPATH_HEADROOM: usize = 24;
    let env_candidate = env_tmp.join(&leaf);
    let fits_in_env = pre_resolve_for_jail_check(&env_candidate).is_ok_and(|resolved| {
        if is_forbidden_live_path(&resolved) {
            return false;
        }
        let longest_len = resolved
            .join(PROFILE_LONGEST_SOCKET_NAME)
            .as_os_str()
            .as_bytes()
            .len();
        longest_len.saturating_add(TEST_SUBPATH_HEADROOM) <= UNIX_SOCKET_PATH_MAX_BYTES
    });
    if fits_in_env {
        env_candidate
    } else {
        PathBuf::from("/tmp").join(leaf)
    }
}

/// Strictly confines every hosted Witness, Depot, Atlas, and Unix-socket path
/// to a private isolated `profile_root` directory (`fos-b327`).
#[derive(Clone, Debug)]
pub struct ProfileJail {
    root: PathBuf,
}

impl ProfileJail {
    pub fn open(root: &Path) -> Result<Self, PlaneError> {
        Self::open_profile(root, true)
    }

    /// Status queries must not create a profile or change its permissions.
    pub(crate) fn open_existing(root: &Path) -> Result<Self, PlaneError> {
        Self::open_profile(root, false)
    }

    /// Validate `root` against the live-host jail before distinguishing a
    /// legitimately absent scratch profile (`Ok(None)`) from a forbidden path.
    pub(crate) fn open_existing_optional(root: &Path) -> Result<Option<Self>, PlaneError> {
        Self::validate_root_path(root)?;
        let norm = normalize_lexical_path(root);
        match fs::symlink_metadata(&norm) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(PlaneError::Io(e.to_string())),
            Ok(_) => Self::open_profile(&norm, false).map(Some),
        }
    }

    pub(crate) fn validate_root_path(root: &Path) -> Result<(), PlaneError> {
        if root.as_os_str().is_empty() || root.to_string_lossy().contains('\0') {
            return Err(PlaneError::LivePathForbidden(
                "empty or nul profile root".into(),
            ));
        }
        for comp in root.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(PlaneError::LivePathForbidden(format!(
                    "parent traversal in profile root: {}",
                    root.display()
                )));
            }
        }
        if is_forbidden_live_path(root) {
            return Err(PlaneError::LivePathForbidden(format!(
                "refused live host path: {}",
                root.display()
            )));
        }
        let pre_resolved = pre_resolve_for_jail_check(root)?;
        if is_forbidden_live_path(&pre_resolved) {
            return Err(PlaneError::LivePathForbidden(format!(
                "symlinked live host path refused before creation: {}",
                pre_resolved.display()
            )));
        }
        Ok(())
    }

    fn open_profile(root: &Path, initialize: bool) -> Result<Self, PlaneError> {
        Self::validate_root_path(root)?;
        if initialize {
            durable::create_dirs(root)?;
            fs::set_permissions(root, fs::Permissions::from_mode(0o700))
                .map_err(|e| PlaneError::Io(e.to_string()))?;
        } else {
            let meta = fs::metadata(root).map_err(|e| PlaneError::Io(e.to_string()))?;
            if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
                return Err(PlaneError::LivePathForbidden(
                    "expected a private profile directory".into(),
                ));
            }
        }
        let canonical = fs::canonicalize(root).map_err(|e| PlaneError::Io(e.to_string()))?;
        if is_forbidden_live_path(&canonical) {
            return Err(PlaneError::LivePathForbidden(format!(
                "canonicalized live host path refused: {}",
                canonical.display()
            )));
        }
        Ok(Self { root: canonical })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolve a relative subpath inside `profile_root`, rejecting traversal,
    /// absolute paths, and symlink escapes (`fos-b327`).
    pub fn resolve_rel(&self, rel: &str) -> Result<PathBuf, PlaneError> {
        if rel.is_empty() || rel.contains('\0') {
            return Err(PlaneError::LivePathForbidden("empty or nul subpath".into()));
        }
        let p = Path::new(rel);
        if p.is_absolute() {
            return Err(PlaneError::LivePathForbidden(format!(
                "absolute subpath refused: {rel}"
            )));
        }
        let mut cur = self.root.clone();
        for comp in p.components() {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&cur)
                        && meta.file_type().is_symlink()
                    {
                        let target = fs::canonicalize(&cur).map_err(|_| {
                            PlaneError::LivePathForbidden(format!(
                                "dangling symlink refused: {}",
                                cur.display()
                            ))
                        })?;
                        if !target.starts_with(&self.root) {
                            return Err(PlaneError::LivePathForbidden(format!(
                                "symlink escape refused: {} -> {}",
                                cur.display(),
                                target.display()
                            )));
                        }
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(PlaneError::LivePathForbidden(format!(
                        "jail escape component refused: {rel}"
                    )));
                }
            }
        }
        if !cur.starts_with(&self.root) || is_forbidden_live_path(&cur) {
            return Err(PlaneError::LivePathForbidden(format!(
                "resolved path outside profile jail: {}",
                cur.display()
            )));
        }
        Ok(cur)
    }

    /// Validate that an arbitrary candidate path stays strictly inside `profile_root`
    /// and never opens any live service location (`fos-b327` negative control).
    pub fn validate_candidate_path(&self, candidate: &Path) -> Result<PathBuf, PlaneError> {
        if candidate.as_os_str().is_empty() || candidate.to_string_lossy().contains('\0') {
            return Err(PlaneError::LivePathForbidden(
                "empty or nul candidate path".into(),
            ));
        }
        if is_forbidden_live_path(candidate) {
            return Err(PlaneError::LivePathForbidden(format!(
                "live host path refused: {}",
                candidate.display()
            )));
        }
        for comp in candidate.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(PlaneError::LivePathForbidden(format!(
                    "parent traversal refused: {}",
                    candidate.display()
                )));
            }
        }
        if candidate.is_relative() {
            let s = candidate
                .to_str()
                .ok_or_else(|| PlaneError::LivePathForbidden("non-utf8 relative path".into()))?;
            return self.resolve_rel(s);
        }
        let norm = normalize_lexical_path(candidate);
        let is_symlink =
            fs::symlink_metadata(&norm).is_ok_and(|meta| meta.file_type().is_symlink());
        let canonical = if is_symlink || norm.exists() {
            fs::canonicalize(&norm).map_err(|_| {
                PlaneError::LivePathForbidden(format!(
                    "dangling or unresolvable path refused: {}",
                    candidate.display()
                ))
            })?
        } else {
            let parent = norm
                .parent()
                .ok_or_else(|| PlaneError::LivePathForbidden("candidate has no parent".into()))?;
            let name = norm.file_name().ok_or_else(|| {
                PlaneError::LivePathForbidden("candidate has no file name".into())
            })?;
            let canon_parent = fs::canonicalize(parent).map_err(|_| {
                PlaneError::LivePathForbidden(format!(
                    "unresolvable parent outside jail: {}",
                    parent.display()
                ))
            })?;
            let joined = canon_parent.join(name);
            match fs::symlink_metadata(&joined) {
                Ok(meta) if meta.file_type().is_symlink() => {
                    fs::canonicalize(&joined).map_err(|_| {
                        PlaneError::LivePathForbidden(format!(
                            "dangling symlink refused: {}",
                            joined.display()
                        ))
                    })?
                }
                Ok(_) => fs::canonicalize(&joined).map_err(|_| {
                    PlaneError::LivePathForbidden(format!(
                        "unresolvable path refused: {}",
                        joined.display()
                    ))
                })?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => joined,
                Err(e) => return Err(PlaneError::Io(e.to_string())),
            }
        };
        if !canonical.starts_with(&self.root) || is_forbidden_live_path(&canonical) {
            return Err(PlaneError::LivePathForbidden(format!(
                "path escapes isolated profile root: {}",
                canonical.display()
            )));
        }
        Ok(canonical)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WitnessKind {
    SessionRegister,
    DepotPublish,
    LeaseAcquire,
    LeaseConflict,
    MailIntent,
    MailDeliver,
    MailAck,
    OpIntent,
    OpCommit,
    SessionEvent,
}

impl WitnessKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SessionRegister => "SessionRegister",
            Self::DepotPublish => "DepotPublish",
            Self::LeaseAcquire => "LeaseAcquire",
            Self::LeaseConflict => "LeaseConflict",
            Self::MailIntent => "MailIntent",
            Self::MailDeliver => "MailDeliver",
            Self::MailAck => "MailAck",
            Self::OpIntent => "OpIntent",
            Self::OpCommit => "OpCommit",
            Self::SessionEvent => "SessionEvent",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "SessionRegister" => Some(Self::SessionRegister),
            "DepotPublish" => Some(Self::DepotPublish),
            "LeaseAcquire" => Some(Self::LeaseAcquire),
            "LeaseConflict" => Some(Self::LeaseConflict),
            "MailIntent" => Some(Self::MailIntent),
            "MailDeliver" => Some(Self::MailDeliver),
            "MailAck" => Some(Self::MailAck),
            "OpIntent" => Some(Self::OpIntent),
            "OpCommit" => Some(Self::OpCommit),
            "SessionEvent" => Some(Self::SessionEvent),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WitnessRecord {
    pub seq: u64,
    pub prev_hash: String,
    pub op_id: String,
    pub principal: String,
    pub kind: WitnessKind,
    pub payload: JsonValue,
    pub record_hash: String,
}

impl WitnessRecord {
    pub(crate) fn compute_hash(
        seq: u64,
        prev_hash: &str,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: &JsonValue,
    ) -> String {
        let canonical_payload = payload.to_canonical_string();
        let preimage = format!(
            "FOS-WITNESS-V1\0{seq}\0{prev_hash}\0{op_id}\0{principal}\0{}\0{canonical_payload}",
            kind.as_str()
        );
        #[cfg(test)]
        settle_tests::record_hashed_bytes(preimage.len() as u64);
        blake3_hex(preimage.as_bytes())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("seq", JsonValue::from(self.seq)),
            ("prev_hash", JsonValue::str_val(&self.prev_hash)),
            ("op_id", JsonValue::str_val(&self.op_id)),
            ("principal", JsonValue::str_val(&self.principal)),
            ("kind", JsonValue::str_val(self.kind.as_str())),
            ("payload", self.payload.clone()),
            ("record_hash", JsonValue::str_val(&self.record_hash)),
        ])
    }

    pub fn from_json(v: &JsonValue) -> Result<Self, PlaneError> {
        let Some(obj) = v.as_object() else {
            return Err(PlaneError::ChainTampered(
                "witness record must be a json object".into(),
            ));
        };
        if obj.len() != 7 {
            return Err(PlaneError::ChainTampered(format!(
                "unexpected witness record field count: {}",
                obj.len()
            )));
        }
        let seq = v
            .get("seq")
            .and_then(JsonValue::as_u64)
            .filter(|&n| n >= 1)
            .ok_or_else(|| PlaneError::ChainTampered("missing/invalid seq".into()))?;
        let prev_hash = v
            .get("prev_hash")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::ChainTampered("missing prev_hash".into()))?
            .to_string();
        let op_id = v
            .get("op_id")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::ChainTampered("missing op_id".into()))?
            .to_string();
        let principal = v
            .get("principal")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::ChainTampered("missing principal".into()))?
            .to_string();
        if prev_hash.is_empty()
            || op_id.is_empty()
            || principal.is_empty()
            || op_id.contains('\0')
            || principal.contains('\0')
            || prev_hash.contains('\0')
        {
            return Err(PlaneError::ChainTampered(
                "invalid empty or NUL-containing op_id/principal".into(),
            ));
        }
        let kind_str = v
            .get("kind")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::ChainTampered("missing kind".into()))?;
        let kind = WitnessKind::parse(kind_str)
            .ok_or_else(|| PlaneError::ChainTampered(format!("unknown kind `{kind_str}`")))?;
        let payload = v
            .get("payload")
            .cloned()
            .ok_or_else(|| PlaneError::ChainTampered("missing payload".into()))?;
        let record_hash = v
            .get("record_hash")
            .and_then(JsonValue::as_str)
            .ok_or_else(|| PlaneError::ChainTampered("missing record_hash".into()))?
            .to_string();
        let expected_hash = Self::compute_hash(seq, &prev_hash, &op_id, &principal, kind, &payload);
        if expected_hash != record_hash {
            return Err(PlaneError::ChainTampered(format!(
                "record hash mismatch at seq {seq}: expected {expected_hash}, got {record_hash}"
            )));
        }
        Ok(Self {
            seq,
            prev_hash,
            op_id,
            principal,
            kind,
            payload,
            record_hash,
        })
    }
}

/// One ordered MMR peak `(height, hash)` (`§20.1`, `fos-gmu0o.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedMmrPeak {
    pub height: u8,
    pub hash: [u8; 32],
}

/// Authenticated MMR frontier persisted before each covering commitment slot (`§20.1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedMmrFrontier {
    pub schema_version: u32,
    pub stream_id: u64,
    pub leaf_count: u64,
    pub peaks: Vec<HostedMmrPeak>,
    pub frontier_hash: [u8; 32],
    pub mmr_root: [u8; 32],
}

/// Fixed-size (172 <= 512 bytes) alternating dual-slot commitment record (`§20.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostedCommitSlot {
    pub schema_version: u32,
    pub stream_id: u64,
    pub slot_gen: u64,
    pub committed_seq: u64,
    pub leaf_count: u64,
    pub chain_hash: [u8; 32],
    pub frontier_hash: [u8; 32],
    pub mmr_root: [u8; 32],
    pub digest: [u8; 32],
}

/// Measured Hosted Sync append cost with both durability barriers (`PL-effect`, `fos-gmu0o.5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedWitnessBenchReport {
    pub samples: u64,
    pub batch_size: u64,
    pub flush_interval_ms: u64,
    pub durability_barriers: u64,
    pub elapsed_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub throughput_ops_s: u64,
    pub leaf_count: u64,
    pub slot_bytes: usize,
    pub mmr_root: String,
    pub frontier_hash: String,
    pub embedding: &'static str,
    pub linux_ratio_claimed: bool,
}

impl HostedWitnessBenchReport {
    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("ok", JsonValue::Bool(true)),
            ("embedding", JsonValue::str_val(self.embedding)),
            (
                "linux_ratio_claimed",
                JsonValue::Bool(self.linux_ratio_claimed),
            ),
            ("samples", JsonValue::from(self.samples)),
            ("batch_size", JsonValue::from(self.batch_size)),
            ("flush_interval_ms", JsonValue::from(self.flush_interval_ms)),
            (
                "durability_barriers",
                JsonValue::from(self.durability_barriers),
            ),
            ("elapsed_us", JsonValue::from(self.elapsed_us)),
            ("p50_us", JsonValue::from(self.p50_us)),
            ("p95_us", JsonValue::from(self.p95_us)),
            ("p99_us", JsonValue::from(self.p99_us)),
            ("max_us", JsonValue::from(self.max_us)),
            ("throughput_ops_s", JsonValue::from(self.throughput_ops_s)),
            ("leaf_count", JsonValue::from(self.leaf_count)),
            ("slot_bytes", JsonValue::from(self.slot_bytes as u64)),
            ("mmr_root", JsonValue::str_val(&self.mmr_root)),
            ("frontier_hash", JsonValue::str_val(&self.frontier_hash)),
            ("os", JsonValue::str_val(std::env::consts::OS)),
            ("arch", JsonValue::str_val(std::env::consts::ARCH)),
        ])
    }
}

pub fn format_blake3_hex(raw: &[u8; 32]) -> String {
    let mut out = String::with_capacity(7 + 64);
    out.push_str("blake3:");
    for b in raw {
        use std::fmt::Write as _;
        #[expect(clippy::let_underscore_must_use, reason = "a String takes every text")]
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn parse_blake3_hex(s: &str) -> Result<[u8; 32], PlaneError> {
    let Some(hex) = s.strip_prefix("blake3:") else {
        return Err(PlaneError::ChainTampered(format!(
            "missing blake3 prefix in digest `{s}`"
        )));
    };
    if hex.len() != 64 {
        return Err(PlaneError::ChainTampered(format!(
            "invalid blake3 hex length: {}",
            hex.len()
        )));
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for (idx, dst) in out.iter_mut().enumerate() {
        let hi = decode_lower_hex(bytes[idx * 2])?;
        let lo = decode_lower_hex(bytes[idx * 2 + 1])?;
        *dst = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_lower_hex(b: u8) -> Result<u8, PlaneError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        _ => Err(PlaneError::ChainTampered(
            "non-canonical blake3 hex byte".into(),
        )),
    }
}

fn mmr_hash_leaf(stream_id: u64, leaf_index: u64, record_hash: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_MMR_LEAF.len() + 8 + 1 + 8 + 32);
    buf.extend_from_slice(DOMAIN_MMR_LEAF);
    buf.extend_from_slice(&stream_id.to_le_bytes());
    buf.push(0u8);
    buf.extend_from_slice(&leaf_index.to_le_bytes());
    buf.extend_from_slice(record_hash);
    blake3::hash(&buf)
}

fn mmr_hash_node(stream_id: u64, height: u8, left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_MMR_NODE.len() + 8 + 1 + 32 + 32);
    buf.extend_from_slice(DOMAIN_MMR_NODE);
    buf.extend_from_slice(&stream_id.to_le_bytes());
    buf.push(height);
    buf.extend_from_slice(left);
    buf.extend_from_slice(right);
    blake3::hash(&buf)
}

fn mmr_hash_peak_bag_step(
    stream_id: u64,
    leaf_count: u64,
    peak_idx: u64,
    height: u8,
    left_peak: &[u8; 32],
    right_acc: &[u8; 32],
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(DOMAIN_MMR_PEAKBAG.len() + 8 + 8 + 8 + 1 + 32 + 32);
    buf.extend_from_slice(DOMAIN_MMR_PEAKBAG);
    buf.extend_from_slice(&stream_id.to_le_bytes());
    buf.extend_from_slice(&leaf_count.to_le_bytes());
    buf.extend_from_slice(&peak_idx.to_le_bytes());
    buf.push(height);
    buf.extend_from_slice(left_peak);
    buf.extend_from_slice(right_acc);
    blake3::hash(&buf)
}

fn compute_frontier_and_root(
    stream_id: u64,
    leaf_count: u64,
    peaks: &[HostedMmrPeak],
) -> Result<([u8; 32], [u8; 32]), PlaneError> {
    let mut expected_heights = Vec::new();
    for bit in (0u8..64u8).rev() {
        if (leaf_count & (1u64 << bit)) != 0 {
            expected_heights.push(bit);
        }
    }
    if peaks.len() != expected_heights.len() {
        return Err(PlaneError::ChainTampered(format!(
            "MMR peak count mismatch for leaf_count={leaf_count}: expected {}, got {}",
            expected_heights.len(),
            peaks.len()
        )));
    }
    for (pk, &h) in peaks.iter().zip(expected_heights.iter()) {
        if pk.height != h {
            return Err(PlaneError::ChainTampered(format!(
                "MMR peak height mismatch: expected {h}, got {}",
                pk.height
            )));
        }
    }

    let mut fbuf = Vec::with_capacity(DOMAIN_MMR_FRONTIER.len() + 24 + peaks.len() * 33);
    fbuf.extend_from_slice(DOMAIN_MMR_FRONTIER);
    fbuf.extend_from_slice(&stream_id.to_le_bytes());
    fbuf.extend_from_slice(&leaf_count.to_le_bytes());
    fbuf.extend_from_slice(&(peaks.len() as u64).to_le_bytes());
    for pk in peaks {
        fbuf.push(pk.height);
        fbuf.extend_from_slice(&pk.hash);
    }
    let frontier_hash = blake3::hash(&fbuf);

    let bagged = if let Some(last) = peaks.last() {
        let mut acc = last.hash;
        let mut idx = peaks.len().saturating_sub(1);
        while idx > 0 {
            idx -= 1;
            let pk = peaks[idx];
            acc = mmr_hash_peak_bag_step(
                stream_id, leaf_count, idx as u64, pk.height, &pk.hash, &acc,
            );
        }
        acc
    } else {
        [0u8; 32]
    };

    let mut rbuf = Vec::with_capacity(DOMAIN_MMR_ROOT.len() + 16 + 64);
    rbuf.extend_from_slice(DOMAIN_MMR_ROOT);
    rbuf.extend_from_slice(&stream_id.to_le_bytes());
    rbuf.extend_from_slice(&leaf_count.to_le_bytes());
    rbuf.extend_from_slice(&bagged);
    rbuf.extend_from_slice(&frontier_hash);
    let mmr_root = blake3::hash(&rbuf);
    Ok((frontier_hash, mmr_root))
}

/// Independently compute the canonical hosted BLAKE3 MMR frontier and root over `record_hashes`.
/// Matches `fos_nucleus_region::witness::MmrEngine` bit-for-bit on identical `(stream_id, hashes)`.
pub fn compute_hosted_mmr_frontier(
    stream_id: u64,
    record_hashes: &[[u8; 32]],
) -> Result<HostedMmrFrontier, PlaneError> {
    let mut peaks: Vec<HostedMmrPeak> = Vec::with_capacity(64);
    for (idx, rec_hash) in record_hashes.iter().enumerate() {
        let mut cur = HostedMmrPeak {
            height: 0,
            hash: mmr_hash_leaf(stream_id, idx as u64, rec_hash),
        };
        while let Some(top) = peaks.last().copied() {
            if top.height != cur.height {
                break;
            }
            peaks.pop();
            let next_h = cur
                .height
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("MMR height overflow".into()))?;
            cur = HostedMmrPeak {
                height: next_h,
                hash: mmr_hash_node(stream_id, next_h, &top.hash, &cur.hash),
            };
        }
        peaks.push(cur);
    }
    let leaf_count = record_hashes.len() as u64;
    let (frontier_hash, mmr_root) = compute_frontier_and_root(stream_id, leaf_count, &peaks)?;
    Ok(HostedMmrFrontier {
        schema_version: MMR_SCHEMA_VERSION,
        stream_id,
        leaf_count,
        peaks,
        frontier_hash,
        mmr_root,
    })
}

fn advance_hosted_mmr_frontier(
    frontier: &HostedMmrFrontier,
    extra_hashes: &[[u8; 32]],
) -> Result<HostedMmrFrontier, PlaneError> {
    let mut peaks = frontier.peaks.clone();
    let mut count = frontier.leaf_count;
    for rec_hash in extra_hashes {
        let mut cur = HostedMmrPeak {
            height: 0,
            hash: mmr_hash_leaf(frontier.stream_id, count, rec_hash),
        };
        while let Some(top) = peaks.last().copied() {
            if top.height != cur.height {
                break;
            }
            peaks.pop();
            let next_h = cur
                .height
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("MMR height overflow".into()))?;
            cur = HostedMmrPeak {
                height: next_h,
                hash: mmr_hash_node(frontier.stream_id, next_h, &top.hash, &cur.hash),
            };
        }
        peaks.push(cur);
        count = count
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("MMR leaf count overflow".into()))?;
    }
    let (frontier_hash, mmr_root) = compute_frontier_and_root(frontier.stream_id, count, &peaks)?;
    Ok(HostedMmrFrontier {
        schema_version: MMR_SCHEMA_VERSION,
        stream_id: frontier.stream_id,
        leaf_count: count,
        peaks,
        frontier_hash,
        mmr_root,
    })
}

impl HostedMmrFrontier {
    pub fn empty(stream_id: u64) -> Self {
        let (frontier_hash, mmr_root) =
            compute_frontier_and_root(stream_id, 0, &[]).unwrap_or(([0u8; 32], [0u8; 32]));
        Self {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id,
            leaf_count: 0,
            peaks: Vec::new(),
            frontier_hash,
            mmr_root,
        }
    }

    fn to_json(&self) -> JsonValue {
        let peaks_json: Vec<JsonValue> = self
            .peaks
            .iter()
            .map(|pk| {
                JsonValue::obj(vec![
                    ("height", JsonValue::Int(i64::from(pk.height))),
                    ("hash", JsonValue::str_val(format_blake3_hex(&pk.hash))),
                ])
            })
            .collect();
        JsonValue::obj(vec![
            ("schema", JsonValue::Int(i64::from(self.schema_version))),
            ("stream_id", JsonValue::from(self.stream_id)),
            ("leaf_count", JsonValue::from(self.leaf_count)),
            ("peaks", JsonValue::Array(peaks_json)),
            (
                "frontier_hash",
                JsonValue::str_val(format_blake3_hex(&self.frontier_hash)),
            ),
            (
                "mmr_root",
                JsonValue::str_val(format_blake3_hex(&self.mmr_root)),
            ),
        ])
    }

    fn persisted(&self, publication: Option<[u8; 32]>) -> JsonValue {
        let Some(digest) = publication else {
            return self.to_json();
        };
        JsonValue::obj(vec![
            ("schema", JsonValue::Int(2)),
            ("frontier", self.to_json()),
            (
                "publication",
                JsonValue::str_val(format_blake3_hex(&digest)),
            ),
        ])
    }

    fn from_bytes(raw: &[u8]) -> Result<(Self, Option<[u8; 32]>), PlaneError> {
        let text = std::str::from_utf8(raw)
            .map_err(|_| PlaneError::ChainTampered("non-utf8 MMR frontier sidecar".into()))?;
        let body = text
            .strip_suffix('\n')
            .ok_or_else(|| PlaneError::ChainTampered("truncated MMR frontier sidecar".into()))?;
        let envelope = parse_json(body)
            .map_err(|e| PlaneError::ChainTampered(format!("corrupt MMR frontier json: {e}")))?;
        let (val, publication) = if envelope.get("schema").and_then(JsonValue::as_u64) == Some(2) {
            let inner = envelope.get("frontier").ok_or_else(|| {
                PlaneError::ChainTampered("missing MMR publication frontier".into())
            })?;
            let link = envelope
                .get("publication")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| {
                    PlaneError::ChainTampered("missing MMR publication digest".into())
                })?;
            (inner, Some(parse_blake3_hex(link)?))
        } else {
            (&envelope, None)
        };
        let Some(obj) = val.as_object() else {
            return Err(PlaneError::ChainTampered(
                "MMR frontier must be a json object".into(),
            ));
        };
        if obj.len() != 6 {
            return Err(PlaneError::ChainTampered(
                "unexpected MMR frontier field count".into(),
            ));
        }
        let schema_u64 = val
            .get("schema")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| PlaneError::ChainTampered("missing MMR frontier schema".into()))?;
        if schema_u64 != u64::from(MMR_SCHEMA_VERSION) {
            return Err(PlaneError::ChainTampered(format!(
                "unsupported MMR frontier schema {schema_u64}"
            )));
        }
        let stream_id = val
            .get("stream_id")
            .and_then(JsonValue::as_u64)
            .filter(|&s| s >= 1)
            .ok_or_else(|| {
                PlaneError::ChainTampered("missing/invalid MMR frontier stream_id".into())
            })?;
        let leaf_count = val
            .get("leaf_count")
            .and_then(JsonValue::as_u64)
            .ok_or_else(|| PlaneError::ChainTampered("missing MMR frontier leaf_count".into()))?;
        let peaks_arr = val
            .get("peaks")
            .and_then(JsonValue::as_array)
            .ok_or_else(|| PlaneError::ChainTampered("missing MMR frontier peaks".into()))?;
        let mut peaks = Vec::with_capacity(peaks_arr.len());
        for entry in peaks_arr {
            let Some(pobj) = entry.as_object() else {
                return Err(PlaneError::ChainTampered("invalid MMR peak entry".into()));
            };
            if pobj.len() != 2 {
                return Err(PlaneError::ChainTampered(
                    "unexpected MMR peak field count".into(),
                ));
            }
            let h_u64 = entry
                .get("height")
                .and_then(JsonValue::as_u64)
                .ok_or_else(|| PlaneError::ChainTampered("missing MMR peak height".into()))?;
            let height = u8::try_from(h_u64)
                .map_err(|_| PlaneError::ChainTampered("invalid MMR peak height".into()))?;
            let h_str = entry
                .get("hash")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| PlaneError::ChainTampered("missing MMR peak hash".into()))?;
            peaks.push(HostedMmrPeak {
                height,
                hash: parse_blake3_hex(h_str)?,
            });
        }
        let frontier_hash = parse_blake3_hex(
            val.get("frontier_hash")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| PlaneError::ChainTampered("missing frontier_hash".into()))?,
        )?;
        let mmr_root = parse_blake3_hex(
            val.get("mmr_root")
                .and_then(JsonValue::as_str)
                .ok_or_else(|| PlaneError::ChainTampered("missing mmr_root".into()))?,
        )?;
        let (recomputed_fh, recomputed_root) =
            compute_frontier_and_root(stream_id, leaf_count, &peaks)?;
        if recomputed_fh != frontier_hash || recomputed_root != mmr_root {
            return Err(PlaneError::ChainTampered(
                "MMR frontier self-check hash mismatch".into(),
            ));
        }
        let parsed = Self {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id,
            leaf_count,
            peaks,
            frontier_hash,
            mmr_root,
        };
        if body != parsed.persisted(publication).to_canonical_string() {
            return Err(PlaneError::ChainTampered(
                "non-canonical MMR frontier encoding".into(),
            ));
        }
        Ok((parsed, publication))
    }
}

impl HostedCommitSlot {
    // The end marker binds exactly one submitted group to its predecessor.
    // The proposed slot always uses S + 1, even if a torn write needs S + 2.
    fn publication(&self, proposed: &Self) -> [u8; 32] {
        let mut bytes = Vec::with_capacity(DOMAIN_PUBLICATION.len() + 64);
        bytes.extend_from_slice(DOMAIN_PUBLICATION);
        bytes.extend_from_slice(&self.digest);
        bytes.extend_from_slice(&proposed.digest);
        blake3::hash(&bytes)
    }

    fn verify_prefix(&self, stream_id: u64, hashes: &[[u8; 32]]) -> Result<(), PlaneError> {
        if self.stream_id != stream_id
            || self.leaf_count > hashes.len() as u64
            || (self.slot_gen == 0) != (self.leaf_count == 0)
        {
            return Err(PlaneError::ChainTampered(
                "invalid stream or length in MMR commitment slot".into(),
            ));
        }
        let prefix = &hashes[..self.leaf_count as usize];
        let frontier = compute_hosted_mmr_frontier(stream_id, prefix)?;
        if self.chain_hash != prefix.last().copied().unwrap_or_default()
            || self.frontier_hash != frontier.frontier_hash
            || self.mmr_root != frontier.mmr_root
        {
            return Err(PlaneError::ChainTampered(
                "committed MMR slot disagrees with recomputed witness prefix".into(),
            ));
        }
        Ok(())
    }

    fn persist(&self, path: &Path) -> Result<(), PlaneError> {
        let encoded = self.encode();
        let (mut file, _) = open_witness_regular(path, OpenOptions::new().write(true)).map_err(
            |err| match err {
                crate::workflow::RegularReadError::Io(e) => PlaneError::from(Failure::Unsettled(e)),
                other => map_witness_open_err(path, other),
            },
        )?;
        file.set_len(0).map_err(Failure::Unsettled)?;
        write_line(&mut file, &encoded).map_err(Failure::Unsettled)?;
        sync_file(&file).map_err(Failure::Unsettled)?;
        let readback = read_witness_regular(path, false).map_err(|err| match err {
            PlaneError::Io(msg) => PlaneError::OutcomeUnknown(msg),
            other => other,
        })?;
        if readback != encoded {
            return Err(PlaneError::OutcomeUnknown(
                "commitment slot readback did not match publication".into(),
            ));
        }
        Ok(())
    }

    fn compute_digest(&self) -> [u8; 32] {
        let mut buf = Vec::with_capacity(DOMAIN_HOSTED_COMMIT.len() + 132);
        buf.extend_from_slice(DOMAIN_HOSTED_COMMIT);
        buf.extend_from_slice(&self.schema_version.to_le_bytes());
        buf.extend_from_slice(&self.stream_id.to_le_bytes());
        buf.extend_from_slice(&self.slot_gen.to_le_bytes());
        buf.extend_from_slice(&self.committed_seq.to_le_bytes());
        buf.extend_from_slice(&self.leaf_count.to_le_bytes());
        buf.extend_from_slice(&self.chain_hash);
        buf.extend_from_slice(&self.frontier_hash);
        buf.extend_from_slice(&self.mmr_root);
        blake3::hash(&buf)
    }

    fn new(
        stream_id: u64,
        slot_gen: u64,
        committed_seq: u64,
        chain_hash: [u8; 32],
        frontier: &HostedMmrFrontier,
    ) -> Self {
        let mut slot = Self {
            schema_version: MMR_SCHEMA_VERSION,
            stream_id,
            slot_gen,
            committed_seq,
            leaf_count: frontier.leaf_count,
            chain_hash,
            frontier_hash: frontier.frontier_hash,
            mmr_root: frontier.mmr_root,
            digest: [0u8; 32],
        };
        slot.digest = slot.compute_digest();
        slot
    }

    fn encode(&self) -> [u8; HOSTED_COMMIT_SLOT_BYTES] {
        let mut out = [0u8; HOSTED_COMMIT_SLOT_BYTES];
        out[0..8].copy_from_slice(&HOSTED_COMMIT_MAGIC);
        out[8..12].copy_from_slice(&self.schema_version.to_le_bytes());
        out[12..20].copy_from_slice(&self.stream_id.to_le_bytes());
        out[20..28].copy_from_slice(&self.slot_gen.to_le_bytes());
        out[28..36].copy_from_slice(&self.committed_seq.to_le_bytes());
        out[36..44].copy_from_slice(&self.leaf_count.to_le_bytes());
        out[44..76].copy_from_slice(&self.chain_hash);
        out[76..108].copy_from_slice(&self.frontier_hash);
        out[108..140].copy_from_slice(&self.mmr_root);
        out[140..172].copy_from_slice(&self.digest);
        out
    }

    fn decode(raw: &[u8]) -> Result<Self, PlaneError> {
        if raw.len() != HOSTED_COMMIT_SLOT_BYTES {
            return Err(PlaneError::ChainTampered(format!(
                "invalid commit slot byte length: {}",
                raw.len()
            )));
        }
        if raw[0..8] != HOSTED_COMMIT_MAGIC {
            return Err(PlaneError::ChainTampered("bad commit slot magic".into()));
        }
        let schema_version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if schema_version != MMR_SCHEMA_VERSION {
            return Err(PlaneError::ChainTampered(format!(
                "unsupported commit slot schema {schema_version}"
            )));
        }
        let read_u64 = |off: usize| -> u64 {
            u64::from_le_bytes([
                raw[off],
                raw[off + 1],
                raw[off + 2],
                raw[off + 3],
                raw[off + 4],
                raw[off + 5],
                raw[off + 6],
                raw[off + 7],
            ])
        };
        let stream_id = read_u64(12);
        let slot_gen = read_u64(20);
        let committed_seq = read_u64(28);
        let leaf_count = read_u64(36);
        let mut chain_hash = [0u8; 32];
        let mut frontier_hash = [0u8; 32];
        let mut mmr_root = [0u8; 32];
        let mut digest = [0u8; 32];
        chain_hash.copy_from_slice(&raw[44..76]);
        frontier_hash.copy_from_slice(&raw[76..108]);
        mmr_root.copy_from_slice(&raw[108..140]);
        digest.copy_from_slice(&raw[140..172]);
        let slot = Self {
            schema_version,
            stream_id,
            slot_gen,
            committed_seq,
            leaf_count,
            chain_hash,
            frontier_hash,
            mmr_root,
            digest,
        };
        if slot.compute_digest() != digest {
            return Err(PlaneError::ChainTampered(
                "commit slot digest mismatch".into(),
            ));
        }
        if committed_seq != leaf_count {
            return Err(PlaneError::ChainTampered(
                "commit slot committed_seq != leaf_count".into(),
            ));
        }
        Ok(slot)
    }
}

fn sidecar_path(log_path: &Path, suffix: &str) -> PathBuf {
    let mut os = OsString::from(log_path.as_os_str());
    os.push(suffix);
    PathBuf::from(os)
}

/// The steps at which a disk fails. Unit tests make one of them fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DiskStep {
    Write,
    Sync,
    Cut,
    SyncDir,
    Rename,
    View,
}

#[cfg(not(test))]
pub(crate) fn disk(_: DiskStep) -> io::Result<()> {
    Ok(())
}

/// The wall clock, in milliseconds since 1970. A test can set it.
pub(crate) fn now_ms() -> u64 {
    #[cfg(test)]
    if let Some(now) = settle_tests::CLOCK.get() {
        return now;
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

#[cfg(test)]
pub(crate) use settle_tests::disk;

fn write_line(file: &mut File, line: &[u8]) -> io::Result<()> {
    // A full disk takes the first part of a line.
    disk(DiskStep::Write).or_else(|e| file.write_all(&line[..line.len() / 2]).and(Err(e)))?;
    #[cfg(test)]
    settle_tests::record_written_bytes(line.len() as u64);
    file.write_all(line)
}

fn sync_file(file: &File) -> io::Result<()> {
    disk(DiskStep::Sync)?;
    file.sync_all()
}

/// Remove what follows `end`, so that it was never recorded.
fn cut_back(file: &File, end: u64) -> io::Result<()> {
    disk(DiskStep::Cut)?;
    file.set_len(end)?;
    sync_file(file)
}

/// Make the end of a log certain (`fos-zckc7.8`): `last_line` ends at `end`, and
/// nothing follows. That line is written again, because after a failed sync the
/// next one can succeed without the lost data.
fn settle_end(log_path: &Path, end: u64, last_line: &[u8]) -> io::Result<()> {
    let (file, meta) = open_witness_regular(
        log_path,
        OpenOptions::new()
            .write(true)
            .create(end == 0)
            .truncate(false)
            .mode(0o600),
    )
    .map_err(|err| match err {
        crate::workflow::RegularReadError::NotRegular(e)
        | crate::workflow::RegularReadError::Io(e) => e,
    })?;
    let len = meta.len();
    if len < end {
        return Err(io::Error::other(
            "the file is shorter than its last whole line",
        ));
    }
    if len > end {
        cut_back(&file, end)?;
    }
    disk(DiskStep::Write)?;
    file.write_all_at(last_line, end - last_line.len() as u64)?;
    sync_file(&file)?;
    if end == 0 {
        durable::sync_dir_of(log_path)?;
    }
    Ok(())
}

fn inspect_witness_regular_path(jail: &ProfileJail, path: &Path) -> Result<bool, PlaneError> {
    let rel = path.strip_prefix(jail.root()).map_err(|_| {
        PlaneError::LivePathForbidden(format!(
            "witness path outside profile jail: {}",
            path.display()
        ))
    })?;
    let mut cur = jail.root().to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                cur.push(seg);
                match fs::symlink_metadata(&cur) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(PlaneError::LivePathForbidden(format!(
                            "witness symlink refused: {}",
                            cur.display()
                        )));
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
                    Err(e) => return Err(PlaneError::Io(e.to_string())),
                }
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(PlaneError::LivePathForbidden(format!(
                    "witness jail escape component refused: {}",
                    path.display()
                )));
            }
        }
    }
    match fs::symlink_metadata(&cur) {
        Ok(meta) if meta.file_type().is_symlink() => Err(PlaneError::LivePathForbidden(format!(
            "witness symlink refused: {}",
            cur.display()
        ))),
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(PlaneError::InvalidInput(format!(
            "witness path is not a regular file: {}",
            cur.display()
        ))),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(PlaneError::Io(e.to_string())),
    }
}

#[cfg(target_os = "macos")]
const WITNESS_OPEN_FLAGS: i32 = 0x0004 | 0x0100; // O_NONBLOCK | O_NOFOLLOW
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const WITNESS_OPEN_FLAGS: i32 = 0x0800 | 0x20000; // O_NONBLOCK | O_NOFOLLOW
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const WITNESS_OPEN_FLAGS: i32 = 0x0800 | 0x8000; // O_NONBLOCK | O_NOFOLLOW

/// Open a Witness log or sidecar for a change, without following a symbolic link at the final
/// component and without blocking on a FIFO, then verify on the open descriptor
/// that it is a regular file.
pub(crate) fn open_witness_regular(
    path: &Path,
    options: &mut OpenOptions,
) -> Result<(File, fs::Metadata), crate::workflow::RegularReadError> {
    let file = options
        .custom_flags(WITNESS_OPEN_FLAGS)
        .open(path)
        .map_err(|e| {
            if crate::workflow::is_symlink_error(&e)
                || e.kind() == io::ErrorKind::IsADirectory
                || e.kind() == io::ErrorKind::Unsupported
                || e.raw_os_error() == Some(6)
            {
                crate::workflow::RegularReadError::NotRegular(e)
            } else {
                crate::workflow::RegularReadError::Io(e)
            }
        })?;
    let meta = file
        .metadata()
        .map_err(crate::workflow::RegularReadError::Io)?;
    if !meta.is_file() {
        let kind = if meta.is_dir() {
            io::ErrorKind::IsADirectory
        } else {
            io::ErrorKind::Other
        };
        return Err(crate::workflow::RegularReadError::NotRegular(
            io::Error::new(kind, "not a regular file"),
        ));
    }
    Ok((file, meta))
}

pub(crate) fn map_witness_open_err(
    path: &Path,
    err: crate::workflow::RegularReadError,
) -> PlaneError {
    match err {
        crate::workflow::RegularReadError::NotRegular(e)
            if crate::workflow::is_symlink_error(&e) =>
        {
            PlaneError::LivePathForbidden(format!("witness symlink refused: {}", path.display()))
        }
        crate::workflow::RegularReadError::NotRegular(e) => PlaneError::InvalidInput(format!(
            "witness path is not a regular file ({}): {e}",
            path.display()
        )),
        crate::workflow::RegularReadError::Io(e) => PlaneError::Io(e.to_string()),
    }
}

fn read_witness_regular(path: &Path, missing_ok: bool) -> Result<Vec<u8>, PlaneError> {
    let (mut file, _) = match crate::workflow::open_regular_file(path) {
        Ok(pair) => pair,
        Err(crate::workflow::RegularReadError::Io(e))
            if missing_ok && e.kind() == io::ErrorKind::NotFound =>
        {
            return Ok(Vec::new());
        }
        Err(err) => return Err(map_witness_open_err(path, err)),
    };
    let mut raw = Vec::new();
    file.read_to_end(&mut raw)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    Ok(raw)
}

fn read_log(log_path: &Path) -> Result<Vec<u8>, PlaneError> {
    read_witness_regular(log_path, true)
}

/// Where the first record of an operation keeps the digest of its request. A few
/// logs have a `request_digest` that was made in another way (`3bde97ac`).
const REQUEST_DIGEST: &str = "request_digest_v1";
/// Some requests consist of operations with names of their own. The first one says
/// which request it belongs to (`fos-3uuir`).
const REQUEST: &str = "of_request";
/// The event that keeps the answer to a request whose own records do not have it
/// (`fos-3uuir`).
pub(crate) const REQUEST_DONE: &str = "request.done";

/// A request that is being served, and the digest of all that it asks for.
#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub(crate) op_id: String,
    pub(crate) principal: String,
    pub(crate) method: String,
    pub(crate) digest: String,
}

/// The request that this record names, if it is the first of one.
pub(crate) fn request_in(rec: &WitnessRecord) -> Option<Request> {
    let request = rec.payload.get(REQUEST)?;
    let text = |key| request.get(key)?.as_str().map(str::to_owned);
    Some(Request {
        op_id: text("op_id")?,
        principal: text("principal")?,
        method: text("method")?,
        digest: text("digest")?,
    })
}

pub(crate) fn is_request_done(kind: WitnessKind, payload: &JsonValue) -> bool {
    let event = payload.get("event").and_then(JsonValue::as_str);
    kind == WitnessKind::SessionEvent && event == Some(REQUEST_DONE)
}

fn is_operation(kind: WitnessKind) -> bool {
    matches!(kind, WitnessKind::OpIntent | WitnessKind::OpCommit)
}

pub(crate) fn session_op_method(kind: WitnessKind, payload: &JsonValue) -> Option<&'static str> {
    if kind != WitnessKind::SessionEvent {
        return None;
    }
    match payload.get("event").and_then(JsonValue::as_str) {
        Some("session.end") => Some("session.end"),
        Some("session.renew") => Some("session.renew"),
        _ => None,
    }
}

fn operations_of(records: &[WitnessRecord]) -> BTreeMap<String, usize> {
    let mut places = BTreeMap::new();
    for (place, rec) in records.iter().enumerate() {
        if is_operation(rec.kind) {
            places.entry(rec.op_id.clone()).or_insert(place);
        }
    }
    places
}

fn session_ops_of(records: &[WitnessRecord]) -> BTreeMap<String, usize> {
    let mut places = BTreeMap::new();
    for (place, rec) in records.iter().enumerate() {
        if session_op_method(rec.kind, &rec.payload).is_some() {
            places.entry(rec.op_id.clone()).or_insert(place);
        }
    }
    places
}

fn requests_of(records: &[WitnessRecord]) -> BTreeMap<String, usize> {
    let mut places = BTreeMap::new();
    for (place, rec) in records.iter().enumerate() {
        if let Some(request) = request_in(rec) {
            places.entry(request.op_id).or_insert(place);
        }
    }
    places
}

/// Everything up to the last newline. A writer that died in the middle of a
/// line had not told anybody that the line is recorded.
fn whole_lines(raw: &[u8]) -> &[u8] {
    &raw[..raw.iter().rposition(|b| *b == b'\n').map_or(0, |at| at + 1)]
}

fn last_line(whole: &[u8]) -> &[u8] {
    let body = whole.strip_suffix(b"\n").unwrap_or(whole);
    &whole[body
        .iter()
        .rposition(|b| *b == b'\n')
        .map_or(0, |at| at + 1)..]
}

/// An unfinished last line that was cut from a log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CutLine {
    /// The log's name in the profile.
    pub log: String,
    pub offset: u64,
    pub bytes: u64,
    pub blake3: String,
    /// The bytes are in the file `<log>.cut`.
    pub copied: bool,
    /// The cut is in the Witness log.
    pub recorded: bool,
}

impl CutLine {
    /// Copy the line, if the disk takes it. The cut does not depend on that.
    fn copy(jail: &ProfileJail, log: &str, offset: usize, line: &[u8]) -> Self {
        let blake3 = blake3_hex(line);
        let hex: String = line.iter().map(|b| format!("{b:02x}")).collect();
        let entry = JsonValue::obj(vec![
            ("offset", JsonValue::from(offset as u64)),
            ("blake3", JsonValue::str_val(&blake3)),
            ("hex", JsonValue::str_val(&hex)),
        ]);
        // The newline in front keeps a copy apart from an earlier, torn one.
        let entry = format!("\n{}\n", entry.to_canonical_string());
        let copy = |side: PathBuf| -> io::Result<()> {
            let (mut file, _) = open_witness_regular(
                &side,
                OpenOptions::new().create(true).append(true).mode(0o600),
            )
            .map_err(|err| match err {
                crate::workflow::RegularReadError::NotRegular(e)
                | crate::workflow::RegularReadError::Io(e) => e,
            })?;
            write_line(&mut file, entry.as_bytes())?;
            sync_file(&file)?;
            durable::sync_dir_of(&side)
        };
        let side = jail.resolve_rel(&format!("{log}.cut"));
        Self {
            log: log.to_string(),
            offset: offset as u64,
            bytes: line.len() as u64,
            blake3,
            copied: side.is_ok_and(|side| copy(side).is_ok()),
            recorded: false,
        }
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val("log.cut")),
            ("log", JsonValue::str_val(&self.log)),
            ("offset", JsonValue::from(self.offset)),
            ("bytes", JsonValue::from(self.bytes)),
            ("blake3", JsonValue::str_val(&self.blake3)),
            ("copied", JsonValue::Bool(self.copied)),
        ])
    }

    /// The operation id of the record about this cut.
    pub(crate) fn op_id(&self) -> String {
        format!("log.cut:{}:{}:{}", self.log, self.offset, self.blake3)
    }
}

/// A cut whose sync failed is found again, or it took effect all the same. So
/// each one is kept, and kept once.
pub(crate) fn keep_cut(cuts: &mut Vec<CutLine>, cut: CutLine) {
    if cuts.iter().all(|known| known.op_id() != cut.op_id()) {
        cuts.push(cut);
    }
}

/// Settle a journal of another store, which checks the lines itself. The caller
/// holds the profile lock.
pub(crate) fn settle_journal(
    jail: &ProfileJail,
    log: &str,
    cuts: &mut Vec<CutLine>,
) -> Result<(), PlaneError> {
    let path = jail.resolve_rel(log)?;
    let raw = read_log(&path)?;
    if raw.is_empty() {
        return Ok(());
    }
    let whole = whole_lines(&raw);
    if whole.len() < raw.len() {
        keep_cut(
            cuts,
            CutLine::copy(jail, log, whole.len(), &raw[whole.len()..]),
        );
    }
    settle_end(&path, whole.len() as u64, last_line(whole))
        .map_err(|e| PlaneError::Io(format!("{log}: {e}")))
}

/// Recorded recovery event during hosted Witness reopen (`fos-gmu0o.5`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HostedRecoveryEvent {
    pub kind: String,
    pub at_seq: u64,
    pub detail: String,
}

impl HostedRecoveryEvent {
    fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("event", JsonValue::str_val(&self.kind)),
            ("at_seq", JsonValue::from(self.at_seq)),
            ("detail", JsonValue::str_val(&self.detail)),
        ])
    }
}

/// Whether `suffix` is a server-generated hex tag (`h<32 lowercase hex>`, `#59907`).
pub(crate) fn is_server_hex_suffix(suffix: &str) -> bool {
    suffix.strip_prefix('h').is_some_and(|hex| {
        hex.len() == 32 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

/// Random server-made operation name (`#59907`, `FOS-INV-32`) carrying 16 OS
/// random bytes (`h<32 lowercase hex>`) with no counter or log scan.
/// Refuses before any write if the OS random source fails.
pub(crate) fn next_server_op_id(prefix: &str) -> Result<String, PlaneError> {
    #[cfg(test)]
    if let Some(bytes) = settle_tests::planned_op_id() {
        return next_server_op_id_with(prefix, || Ok(bytes));
    }
    next_server_op_id_with(prefix, crate::secrets::os_random::<16>)
}

pub(crate) fn next_server_op_id_with<F>(prefix: &str, rand_bytes: F) -> Result<String, PlaneError>
where
    F: FnOnce() -> Result<[u8; 16], &'static str>,
{
    let bytes = rand_bytes().map_err(|e| {
        PlaneError::ChangesRefused(format!(
            "cannot allocate server operation id `{prefix}`: {e}"
        ))
    })?;
    Ok(format!("{prefix}h{}", crate::secrets::hex_bytes(&bytes)))
}

/// Append-only, hash-chained on-disk Witness log strictly confined to `ProfileJail`,
/// supporting both legacy pre-MMR logs and `STA.01` G1 BLAKE3 MMR dual-slot commitments.
#[derive(Clone, Debug)]
pub struct HostedWitness {
    log_path: PathBuf,
    head_seq: u64,
    head_hash: String,
    records: Vec<WitnessRecord>,
    // Where in `records` each operation begins.
    operations: BTreeMap<String, usize>,
    // And each recorded `session.end` / `session.renew` event.
    session_ops: BTreeMap<String, usize>,
    // And each request whose operations have names of their own.
    requests: BTreeMap<String, usize>,
    serving: Option<Request>,
    // Bytes that `records` occupy in the log.
    log_bytes: u64,
    // Why the end of the log is not certain. Until it is, no record is added.
    unsettled: Option<String>,
    cut: Option<CutLine>,
    stream_id: u64,
    mmr_enabled: bool,
    mmr_frontier: Option<HostedMmrFrontier>,
    commit_slot_gen: u64,
    // S + 2 repairs the other physical slot. Generation parity no longer
    // identifies which copy subsequent publication must preserve.
    commit_slot_index: usize,
    recovery_events: Vec<HostedRecoveryEvent>,
    recovered_torn_tail_bytes: u64,
    lost: BTreeMap<String, u64>,
    doubtful_refusals: u64,
}

#[derive(Clone, Copy)]
enum WitnessAccess {
    Inspect,
    Append(Option<u64>),
}

/// Raw bytes of a Witness log's `.mmr.*` sidecar files for side-effect-free verification.
#[derive(Clone, Copy, Default)]
pub(crate) struct MmrSidecarBytes<'a> {
    pub frontier: Option<&'a [u8]>,
    pub slot0: Option<&'a [u8]>,
    pub slot1: Option<&'a [u8]>,
    pub has_recovery: bool,
}

impl MmrSidecarBytes<'_> {
    fn any_present(&self) -> bool {
        self.frontier.is_some() || self.slot0.is_some() || self.slot1.is_some() || self.has_recovery
    }
}

/// Verified MMR sidecar state produced by [`verify_witness_bytes`].
pub(crate) struct VerifiedMmrState {
    pub frontier: HostedMmrFrontier,
    pub best: HostedCommitSlot,
    pub peer: Option<HostedCommitSlot>,
    pub current_slot: usize,
    pub pending: bool,
    pub next_gen: u64,
}

/// Verified Witness log records, head, byte boundaries, and optional MMR state.
pub(crate) struct VerifiedWitnessLog {
    pub records: Vec<WitnessRecord>,
    pub head_seq: u64,
    pub head_hash: String,
    pub log_bytes: u64,
    pub torn_tail_bytes: u64,
    pub mmr: Option<VerifiedMmrState>,
}

/// Verify a Witness log and any `.mmr.*` sidecars from raw bytes without filesystem I/O.
pub(crate) fn verify_witness_bytes(
    raw: &[u8],
    sidecars: MmrSidecarBytes<'_>,
    requested_stream: Option<u64>,
) -> Result<VerifiedWitnessLog, PlaneError> {
    if !sidecars.any_present() {
        let whole = whole_lines(raw);
        let records = HostedWitness::verify_lines(whole)?;
        let (head_seq, head_hash) = match records.last() {
            Some(last) => (last.seq, last.record_hash.clone()),
            None => (0, GENESIS_HASH.to_string()),
        };
        return Ok(VerifiedWitnessLog {
            records,
            head_seq,
            head_hash,
            log_bytes: whole.len() as u64,
            torn_tail_bytes: (raw.len() - whole.len()) as u64,
            mmr: None,
        });
    }

    // MMR sidecars exist: BOTH alternating commitment slots AND the frontier sidecar MUST exist.
    // Removing one whole slot file or the frontier sidecar is detected fail-closed (`fos-gmu0o.5`).
    let Some(frontier_raw) = sidecars.frontier else {
        return Err(PlaneError::ChainTampered(
            "missing MMR frontier sidecar while commit slot exists".into(),
        ));
    };
    let (Some(slot0_raw), Some(slot1_raw)) = (sidecars.slot0, sidecars.slot1) else {
        return Err(PlaneError::ChainTampered(
            "missing alternating MMR commitment slot".into(),
        ));
    };

    let (disk_frontier, publication) = HostedMmrFrontier::from_bytes(frontier_raw)?;
    if let Some(req_sid) = requested_stream
        && disk_frontier.stream_id != req_sid
    {
        return Err(PlaneError::ChainTampered(format!(
            "MMR frontier stream_id mismatch: expected {req_sid}, got {}",
            disk_frontier.stream_id
        )));
    }

    // Decode both alternating commitment slots.
    let mut decoded_slots: [Option<HostedCommitSlot>; 2] = [None, None];
    for (idx, slot_raw) in [slot0_raw, slot1_raw].iter().enumerate() {
        if let Ok(slot) = HostedCommitSlot::decode(slot_raw) {
            decoded_slots[idx] = Some(slot);
        }
    }
    // Prefer slot zero only for the two equal generation-zero copies.
    let current_slot =
        usize::from(decoded_slots[1].map(|s| s.slot_gen) > decoded_slots[0].map(|s| s.slot_gen));
    let best = decoded_slots[current_slot].ok_or_else(|| {
        PlaneError::ChainTampered("no intact MMR commitment slot available".into())
    })?;
    let peer = decoded_slots[1 - current_slot];
    if let Some(previous) = peer
        && !(best.slot_gen == 0 && previous == best)
        && (!matches!(best.slot_gen.checked_sub(previous.slot_gen), Some(1 | 2))
            || previous.leaf_count >= best.leaf_count)
    {
        return Err(PlaneError::ChainTampered(
            "conflicting MMR commitment slot lineage".into(),
        ));
    }

    // Do not truncate any bytes until both slots and the boundary of the
    // last submitted group are known. A malformed whole line is damage.
    let whole = whole_lines(raw);
    let mut records = HostedWitness::verify_lines(whole)?;
    let covered = disk_frontier.leaf_count;
    if covered < best.leaf_count || covered > records.len() as u64 {
        return Err(PlaneError::ChainTampered(
            "MMR frontier outside the available committed history".into(),
        ));
    }
    let pending = covered > best.leaf_count;
    if peer.is_none() && !pending {
        return Err(PlaneError::ChainTampered(
            "damaged peer MMR commitment slot without eligible successor group".into(),
        ));
    }
    let end = if covered == records.len() as u64 {
        whole.len()
    } else {
        whole
            .split_inclusive(|b| *b == b'\n')
            .take(covered as usize)
            .map(<[u8]>::len)
            .sum()
    };
    if pending && end != raw.len() {
        return Err(PlaneError::ChainTampered(
            "additional data follows an unsettled MMR publication".into(),
        ));
    }
    records.truncate(covered as usize);
    let log_bytes = end as u64;
    let torn_tail_bytes = (raw.len() - end) as u64;
    let (head_seq, head_hash) = match records.last() {
        Some(last) => (last.seq, last.record_hash.clone()),
        None => (0, GENESIS_HASH.to_string()),
    };

    // Recompute count, frontier, and MMR root from scratch BEFORE trusting recovered sidecars.
    let mut rec_hashes = Vec::with_capacity(records.len());
    for rec in &records {
        rec_hashes.push(parse_blake3_hex(&rec.record_hash)?);
    }
    let recomputed_full = compute_hosted_mmr_frontier(disk_frontier.stream_id, &rec_hashes)?;
    if disk_frontier != recomputed_full {
        return Err(PlaneError::ChainTampered(
            "recovered MMR frontier disagrees with recomputed witness records".into(),
        ));
    }
    for slot in decoded_slots.iter().flatten() {
        slot.verify_prefix(disk_frontier.stream_id, &rec_hashes)?;
    }
    let last_hash = rec_hashes.last().copied().unwrap_or_default();
    if pending || publication.is_some() {
        let prior = if pending {
            best
        } else {
            peer.ok_or_else(|| PlaneError::ChainTampered("missing MMR predecessor".into()))?
        };
        let proposed = HostedCommitSlot::new(
            prior.stream_id,
            prior
                .slot_gen
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("slot generation overflow".into()))?,
            head_seq,
            last_hash,
            &recomputed_full,
        );
        if head_seq <= prior.committed_seq || publication != Some(prior.publication(&proposed)) {
            return Err(PlaneError::ChainTampered(
                "no unique MMR publication linked to the preceding slot".into(),
            ));
        }
    }

    let next_gen = if pending {
        let step = if peer.is_none() { 2 } else { 1 };
        best.slot_gen
            .checked_add(step)
            .ok_or_else(|| PlaneError::ChainTampered("slot generation overflow".into()))?
    } else {
        best.slot_gen
    };

    Ok(VerifiedWitnessLog {
        records,
        head_seq,
        head_hash,
        log_bytes,
        torn_tail_bytes,
        mmr: Some(VerifiedMmrState {
            frontier: recomputed_full,
            best,
            peer,
            current_slot,
            pending,
            next_gen,
        }),
    })
}

impl HostedWitness {
    /// Open a log to add records. The caller holds the profile lock. This cuts
    /// off an unfinished last line. If the disk refuses that, or anything else
    /// that makes the end certain, the log can be read and `append` refuses.
    pub fn open(jail: &ProfileJail, filename: &str) -> Result<Self, PlaneError> {
        Self::open_internal(jail, filename, WitnessAccess::Append(None))
    }

    /// Open a Hosted Witness log with `STA.01` G1 BLAKE3 MMR commitments enabled for new streams.
    /// Existing legacy pre-MMR logs (non-empty `.jsonl` with no `.mmr.*` sidecars) open honestly
    /// with `has_mmr_root() == false` and `mmr_root() == None` without fabricating a historical root.
    pub fn open_with_mmr(
        jail: &ProfileJail,
        filename: &str,
        stream_id: u64,
    ) -> Result<Self, PlaneError> {
        if stream_id == 0 || stream_id > i64::MAX as u64 {
            return Err(PlaneError::InvalidInput(
                "witness stream_id must be in 1..=i64::MAX".into(),
            ));
        }
        Self::open_internal(jail, filename, WitnessAccess::Append(Some(stream_id)))
    }

    fn open_internal(
        jail: &ProfileJail,
        filename: &str,
        access: WitnessAccess,
    ) -> Result<Self, PlaneError> {
        let (writable, requested_stream) = match access {
            WitnessAccess::Inspect => (false, None),
            WitnessAccess::Append(stream) => (true, stream),
        };
        let log_path = jail.resolve_rel(filename)?;
        let raw_frontier = sidecar_path(&log_path, ".mmr.frontier");
        let raw_slot0 = sidecar_path(&log_path, ".mmr.commit.0");
        let raw_slot1 = sidecar_path(&log_path, ".mmr.commit.1");
        let raw_recovery = sidecar_path(&log_path, ".mmr.recovery");

        // Refuse symlinks (including in-profile links) and non-regular files on
        // the log and all four `.mmr.*` sidecars without reading `.mmr.recovery`.
        let has_log = inspect_witness_regular_path(jail, &log_path)?;
        let has_frontier = inspect_witness_regular_path(jail, &raw_frontier)?;
        let has_slot0 = inspect_witness_regular_path(jail, &raw_slot0)?;
        let has_slot1 = inspect_witness_regular_path(jail, &raw_slot1)?;
        let has_recovery = inspect_witness_regular_path(jail, &raw_recovery)?;

        let frontier_path = jail.validate_candidate_path(&raw_frontier)?;
        let slot0_path = jail.validate_candidate_path(&raw_slot0)?;
        let slot1_path = jail.validate_candidate_path(&raw_slot1)?;
        let recovery_path = jail.validate_candidate_path(&raw_recovery)?;
        let any_sidecar = has_frontier || has_slot0 || has_slot1 || has_recovery;

        if !any_sidecar {
            // Damage is refused before anything is written.
            let raw = read_log(&log_path)?;
            let verified =
                verify_witness_bytes(&raw, MmrSidecarBytes::default(), requested_stream)?;
            let records = verified.records;
            let head_seq = verified.head_seq;
            let head_hash = verified.head_hash;
            let whole_len = verified.log_bytes as usize;
            // A new empty stream with MMR requested enables MMR cleanly. A legacy pre-MMR
            // log (or an ordinary `open` on an empty log) gets no fabricated root.
            let new_stream = requested_stream.filter(|_| records.is_empty());
            let mut log = Self {
                log_path,
                head_seq,
                head_hash,
                operations: operations_of(&records),
                session_ops: session_ops_of(&records),
                requests: requests_of(&records),
                serving: None,
                records,
                log_bytes: verified.log_bytes,
                unsettled: Some("not settled yet".into()),
                cut: (writable && verified.torn_tail_bytes > 0)
                    .then(|| CutLine::copy(jail, filename, whole_len, &raw[whole_len..])),
                stream_id: requested_stream.unwrap_or(DEFAULT_HOSTED_STREAM_ID),
                mmr_enabled: new_stream.is_some(),
                mmr_frontier: new_stream.map(HostedMmrFrontier::empty),
                commit_slot_gen: 0,
                commit_slot_index: 0,
                recovery_events: Vec::new(),
                recovered_torn_tail_bytes: 0,
                lost: BTreeMap::new(),
                doubtful_refusals: 0,
            };
            if !writable {
                return Ok(log);
            }
            log.settle_lines();
            if let Some(frontier) = &log.mmr_frontier {
                log.require_settled()?;
                // Both empty copies precede the first group. If the first
                // append stops at either barrier, it is never a legacy log.
                let genesis = HostedCommitSlot::new(frontier.stream_id, 0, 0, [0; 32], frontier);
                let encoded = genesis.encode();
                let line = format!("{}\n", frontier.to_json().to_canonical_string());
                for (path, bytes) in [
                    (&frontier_path, line.as_bytes()),
                    (&slot0_path, encoded.as_slice()),
                    (&slot1_path, encoded.as_slice()),
                ] {
                    let (mut file, _) = open_witness_regular(
                        path,
                        OpenOptions::new().create_new(true).write(true).mode(0o600),
                    )
                    .map_err(|err| match err {
                        crate::workflow::RegularReadError::Io(e) => {
                            PlaneError::from(Failure::Unsettled(e))
                        }
                        other => map_witness_open_err(path, other),
                    })?;
                    write_line(&mut file, bytes).map_err(Failure::Unsettled)?;
                    sync_file(&file).map_err(Failure::Unsettled)?;
                }
                durable::sync_dir_of(&slot1_path).map_err(Failure::Unsettled)?;
            }
            return Ok(log);
        }

        // If initial genesis MMR sidecar creation crashed partway through on an empty
        // 0-byte log with no recovery log, recover cleanly on writable `open_with_mmr`
        // provided no existing sidecar claims committed records or a different stream_id.
        if writable && let Some(req_sid) = requested_stream {
            let raw_empty = !has_log || read_log(&log_path)?.is_empty();
            let all_three = has_frontier && has_slot0 && has_slot1;
            if raw_empty && !has_recovery {
                let frontier_ok = if has_frontier {
                    let bytes = read_witness_regular(&frontier_path, false)?;
                    if bytes.is_empty() {
                        !has_slot0 && !has_slot1
                    } else {
                        match HostedMmrFrontier::from_bytes(&bytes) {
                            Ok((f, None)) => f.leaf_count == 0 && f.stream_id == req_sid,
                            Ok(_) => false,
                            Err(_) => !has_slot0 && !has_slot1,
                        }
                    }
                } else {
                    true
                };
                let slot_ok = |path: &Path,
                               exists: bool,
                               allow_incomplete: bool|
                 -> Result<bool, PlaneError> {
                    if !exists {
                        return Ok(true);
                    }
                    let bytes = read_witness_regular(path, false)?;
                    match HostedCommitSlot::decode(&bytes) {
                        Ok(slot) => Ok(slot.slot_gen == 0
                            && slot.leaf_count == 0
                            && slot.stream_id == req_sid),
                        Err(_) => Ok(allow_incomplete),
                    }
                };
                let slot0_ok = slot_ok(&slot0_path, has_slot0, !has_slot1)?;
                let slot1_ok = slot_ok(&slot1_path, has_slot1, true)?;
                let slot1_torn = has_slot1
                    && HostedCommitSlot::decode(&read_witness_regular(&slot1_path, false)?)
                        .is_err();
                if (!all_three || slot1_torn) && frontier_ok && slot0_ok && slot1_ok {
                    let frontier = HostedMmrFrontier::empty(req_sid);
                    let genesis = HostedCommitSlot::new(req_sid, 0, 0, [0; 32], &frontier);
                    let encoded = genesis.encode();
                    let line = format!("{}\n", frontier.to_json().to_canonical_string());
                    for (path, bytes) in [
                        (&frontier_path, line.as_bytes()),
                        (&slot0_path, encoded.as_slice()),
                        (&slot1_path, encoded.as_slice()),
                    ] {
                        durable::replace(path, bytes, Some(0o600))
                            .map_err(|e| PlaneError::OutcomeUnknown(e.to_string()))?;
                    }
                    let mut log = Self {
                        log_path,
                        head_seq: 0,
                        head_hash: GENESIS_HASH.to_string(),
                        operations: BTreeMap::new(),
                        session_ops: BTreeMap::new(),
                        requests: BTreeMap::new(),
                        serving: None,
                        records: Vec::new(),
                        log_bytes: 0,
                        unsettled: Some("not settled yet".into()),
                        cut: None,
                        stream_id: req_sid,
                        mmr_enabled: true,
                        mmr_frontier: Some(frontier),
                        commit_slot_gen: 0,
                        commit_slot_index: 0,
                        recovery_events: Vec::new(),
                        recovered_torn_tail_bytes: 0,
                        lost: BTreeMap::new(),
                        doubtful_refusals: 0,
                    };
                    log.settle_lines();
                    log.require_settled()?;
                    return Ok(log);
                }
            }
        }

        let (frontier_raw, slot0_raw, slot1_raw, raw) = if has_frontier && has_slot0 && has_slot1 {
            (
                Some(read_witness_regular(&frontier_path, false)?),
                Some(read_witness_regular(&slot0_path, false)?),
                Some(read_witness_regular(&slot1_path, false)?),
                read_log(&log_path)?,
            )
        } else {
            (
                has_frontier.then(Vec::new),
                has_slot0.then(Vec::new),
                has_slot1.then(Vec::new),
                Vec::new(),
            )
        };
        let verified = verify_witness_bytes(
            &raw,
            MmrSidecarBytes {
                frontier: frontier_raw.as_deref(),
                slot0: slot0_raw.as_deref(),
                slot1: slot1_raw.as_deref(),
                has_recovery,
            },
            requested_stream,
        )?;
        let mmr = verified
            .mmr
            .ok_or_else(|| PlaneError::ChainTampered("missing MMR verification state".into()))?;
        let slot_paths = [&slot0_path, &slot1_path];
        let records = verified.records;
        let head_seq = verified.head_seq;
        let head_hash = verified.head_hash;
        let log_bytes = verified.log_bytes;
        let end = log_bytes as usize;
        let torn_tail_bytes = verified.torn_tail_bytes;
        let recomputed_full = mmr.frontier;
        let best = mmr.best;
        let peer = mmr.peer;
        let mut current_slot = mmr.current_slot;
        let pending = mmr.pending;
        let last_hash = records
            .last()
            .map(|r| parse_blake3_hex(&r.record_hash))
            .transpose()?
            .unwrap_or_default();

        let mut recovery_events = Vec::new();
        let mut highest_gen = best.slot_gen;
        let mut cut = None;
        if pending {
            if !writable {
                return Err(PlaneError::OutcomeUnknown(
                    "the Witness writer must settle a pending MMR publication".into(),
                ));
            }
            // A submitted group must survive a second cut during recovery.
            // Reflush it and its proof before replacing the other slot.
            let kind = if peer.is_none() {
                "torn_slot_repaired"
            } else {
                "commit_rolled_forward"
            };
            highest_gen = mmr.next_gen;
            for path in [&log_path, &frontier_path] {
                let (file, _) = open_witness_regular(path, OpenOptions::new().write(true))
                    .map_err(|err| match err {
                        crate::workflow::RegularReadError::Io(e) => {
                            PlaneError::from(Failure::Unsettled(e))
                        }
                        other => map_witness_open_err(path, other),
                    })?;
                sync_file(&file).map_err(Failure::Unsettled)?;
            }
            durable::sync_dir_of(&frontier_path).map_err(Failure::Unsettled)?;
            current_slot = 1 - current_slot;
            let recovered = HostedCommitSlot::new(
                best.stream_id,
                highest_gen,
                head_seq,
                last_hash,
                &recomputed_full,
            );
            recovered.persist(slot_paths[current_slot])?;
            let ev = HostedRecoveryEvent {
                kind: kind.into(),
                at_seq: head_seq,
                detail: format!("slot={current_slot} repaired_gen={highest_gen}"),
            };
            Self::append_recovery_event(&recovery_path, &ev)?;
            recovery_events.push(ev);
        } else if writable {
            if torn_tail_bytes > 0 {
                let evidence = CutLine::copy(jail, filename, end, &raw[end..]);
                if !evidence.copied {
                    return Err(PlaneError::Io(
                        "cannot preserve unfinished MMR group".into(),
                    ));
                }
                settle_end(&log_path, log_bytes, last_line(&raw[..end]))
                    .map_err(Failure::Unsettled)?;
                let ev = HostedRecoveryEvent {
                    kind: String::from("torn_tail_discarded"),
                    at_seq: head_seq,
                    detail: format!(
                        "discarded_bytes={torn_tail_bytes} digest={}",
                        evidence.blake3
                    ),
                };
                Self::append_recovery_event(&recovery_path, &ev)?;
                recovery_events.push(ev);
                cut = Some(evidence);
            } else {
                // Even when no torn tail remains (e.g. a prior reopen failed between
                // `cut_back` and rewriting `last_line`), rewrite and re-sync the last
                // committed line so its block is certain before any new write.
                settle_end(&log_path, log_bytes, last_line(&raw[..end]))
                    .map_err(Failure::Unsettled)?;
            }
            // Re-persist and re-sync the active commit slot atomically so a prior failed
            // `HostedCommitSlot::persist` Sync (whose bytes remained in page cache) is
            // durable on disk before any subsequent append writes to the peer slot.
            durable::replace(slot_paths[current_slot], &best.encode(), Some(0o600))
                .map_err(|e| PlaneError::OutcomeUnknown(e.to_string()))?;
        }

        Ok(Self {
            log_path,
            head_seq,
            head_hash,
            operations: operations_of(&records),
            session_ops: session_ops_of(&records),
            requests: requests_of(&records),
            serving: None,
            records,
            log_bytes,
            unsettled: None,
            cut,
            stream_id: recomputed_full.stream_id,
            mmr_enabled: true,
            mmr_frontier: Some(recomputed_full),
            commit_slot_gen: highest_gen,
            commit_slot_index: current_slot,
            recovery_events,
            recovered_torn_tail_bytes: torn_tail_bytes,
            lost: BTreeMap::new(),
            doubtful_refusals: 0,
        })
    }

    fn append_recovery_event(
        recovery_path: &Path,
        event: &HostedRecoveryEvent,
    ) -> Result<(), PlaneError> {
        let mut line = event.to_json().to_canonical_string();
        line.push('\n');
        let created = match fs::symlink_metadata(recovery_path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(PlaneError::LivePathForbidden(format!(
                    "witness symlink refused: {}",
                    recovery_path.display()
                )));
            }
            Ok(meta) if meta.file_type().is_file() => false,
            Ok(_) => {
                return Err(PlaneError::InvalidInput(format!(
                    "witness path is not a regular file: {}",
                    recovery_path.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => true,
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        };
        {
            let (mut file, _) = open_witness_regular(
                recovery_path,
                OpenOptions::new().create(true).append(true).mode(0o600),
            )
            .map_err(|err| map_witness_open_err(recovery_path, err))?;
            file.write_all(line.as_bytes())
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        if created {
            durable::sync_dir_of(recovery_path).map_err(Failure::Unsettled)?;
        }
        Ok(())
    }

    /// Read the verified cut without settling, repairing or trimming the log.
    /// A complete line alone does not prove publication on an MMR stream.
    pub fn verify_and_read_all(
        jail: &ProfileJail,
        filename: &str,
    ) -> Result<Vec<WitnessRecord>, PlaneError> {
        Ok(Self::open_internal(jail, filename, WitnessAccess::Inspect)?.records)
    }

    /// Try again to make the end of the log certain. What this instance does
    /// not know goes away, so nobody else may have relied on it.
    pub(crate) fn settle(&mut self) {
        // Reopening is the only way to judge a pending MMR publication.
        if !self.mmr_enabled {
            self.settle_lines();
        }
    }

    fn settle_lines(&mut self) {
        if self.unsettled.is_none() {
            return;
        }
        let mut last = String::new();
        if let Some(rec) = self.records.last() {
            last = rec.to_json().to_canonical_string();
            last.push('\n');
        }
        self.unsettled = settle_end(&self.log_path, self.log_bytes, last.as_bytes())
            .err()
            .map(|e| e.to_string());
    }

    /// Record that something was refused. The refusal stands without its record, so
    /// a failure is counted here, and the next record gives the numbers
    /// (`fos-zckc7.7`).
    pub(crate) fn append_refusal(
        &mut self,
        op_id: &str,
        principal: &str,
        payload: JsonValue,
    ) -> bool {
        let method = payload.get("method").and_then(JsonValue::as_str);
        let method = method.unwrap_or("unnamed").to_owned();
        // A refusal does nothing, so the request can still begin.
        let serving = self.serving.take();
        let taken = self.append(op_id, principal, WitnessKind::OpCommit, payload);
        self.serving = serving;
        if let Err(e) = &taken {
            *self.lost.entry(method).or_default() += 1;
            // The error is about this line. A gap that fails is `ChangesRefused`.
            self.doubtful_refusals += u64::from(matches!(e, PlaneError::OutcomeUnknown(_)));
        }
        taken.is_ok()
    }

    /// How many refusals this log could not take, by method.
    pub(crate) fn lost(&self) -> &BTreeMap<String, u64> {
        &self.lost
    }

    /// How many of all refusals so far had a line that nobody could cut off at once.
    pub(crate) fn doubtful_refusals(&self) -> u64 {
        self.doubtful_refusals
    }

    /// Say in the log which refusals are missing from it. Until it takes that,
    /// it takes nothing else.
    pub(crate) fn admit_lost(&mut self) -> Result<(), PlaneError> {
        if self.lost.is_empty() {
            return Ok(());
        }
        let op_id = next_server_op_id("op-log-gap-").map_err(|e| {
            PlaneError::ChangesRefused(format!(
                "refusals are missing from {}, and it cannot say so yet: {e}",
                self.log_path.display()
            ))
        })?;
        let lost = std::mem::take(&mut self.lost);
        let counts = lost.iter().map(|(method, count)| {
            let count = i64::try_from(*count).unwrap_or(i64::MAX);
            (method.clone(), JsonValue::Int(count))
        });
        let payload = JsonValue::obj(vec![
            ("method", JsonValue::str_val("log.gap")),
            ("lost_refusals", JsonValue::Object(counts.collect())),
        ]);
        // This belongs to the server, and not to the request that comes next.
        let serving = self.serving.take();
        let admitted = self.append(&op_id, "hosted-plane", WitnessKind::OpCommit, payload);
        self.serving = serving;
        admitted.map(drop).map_err(|e| {
            self.lost = lost;
            PlaneError::ChangesRefused(format!(
                "refusals are missing from {}, and it cannot say so yet: {e}",
                self.log_path.display()
            ))
        })
    }

    /// Why `append` refuses, if it does.
    pub(crate) fn unsettled(&self) -> Option<&str> {
        self.unsettled.as_deref()
    }

    pub(crate) fn require_settled(&self) -> Result<(), PlaneError> {
        self.unsettled.as_ref().map_or(Ok(()), |reason| {
            Err(PlaneError::ChangesRefused(format!(
                "the end of {} is not certain: {reason}",
                self.log_path.display()
            )))
        })
    }

    /// The unfinished line that `open` cut off. It is handed over once.
    pub(crate) fn take_cut(&mut self) -> Option<CutLine> {
        self.cut.take()
    }

    /// Whether the log has to be opened again, because another writer appended
    /// since this instance last read or wrote, or because its end is uncertain.
    /// A shorter log or a different last record is damage. Damage further back
    /// is found by the next full read. The caller keeps other writers out.
    pub(crate) fn must_reload(&self) -> Result<bool, PlaneError> {
        let opened = match crate::workflow::open_regular_file(&self.log_path) {
            Ok(pair) => Some(pair),
            Err(crate::workflow::RegularReadError::Io(e))
                if e.kind() == io::ErrorKind::NotFound =>
            {
                None
            }
            Err(err) => return Err(map_witness_open_err(&self.log_path, err)),
        };
        let len = opened.as_ref().map_or(0, |(_, meta)| meta.len());
        if len < self.log_bytes {
            return Err(PlaneError::ChainTampered(format!(
                "witness log lost records: {len} bytes, {} known",
                self.log_bytes
            )));
        }
        if let Some(last) = self.records.last() {
            let mut known = last.to_json().to_canonical_string();
            known.push('\n');
            let mut found = vec![0; known.len()];
            let (file, _) = opened.ok_or_else(|| {
                PlaneError::ChainTampered(format!(
                    "witness log lost records: 0 bytes, {} known",
                    self.log_bytes
                ))
            })?;
            file.read_exact_at(&mut found, self.log_bytes - known.len() as u64)
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            if found != known.as_bytes() {
                return Err(PlaneError::ChainTampered(format!(
                    "witness record {} changed after it was read",
                    last.seq
                )));
            }
        }
        Ok(self.unsettled.is_some() || len > self.log_bytes)
    }

    /// The records of an unbroken chain of whole lines.
    fn verify_lines(whole: &[u8]) -> Result<Vec<WitnessRecord>, PlaneError> {
        let text = std::str::from_utf8(whole)
            .map_err(|e| PlaneError::ChainTampered(format!("non-utf8 witness log: {e}")))?;
        let Some(body) = text.strip_suffix('\n') else {
            return Ok(Vec::new());
        };
        #[cfg(test)]
        settle_tests::WHOLE_READS.set(settle_tests::WHOLE_READS.get() + 1);
        let mut records = Vec::new();
        let mut expected_seq = 1u64;
        let mut expected_prev = GENESIS_HASH.to_string();
        for (line_idx, line) in body.split('\n').enumerate() {
            if line.trim().is_empty() {
                return Err(PlaneError::ChainTampered(format!(
                    "blank line at witness line {}",
                    line_idx + 1
                )));
            }
            if line.contains('\r') {
                return Err(PlaneError::ChainTampered(format!(
                    "non-canonical CR byte at witness line {}",
                    line_idx + 1
                )));
            }
            let val = parse_json(line).map_err(|e| {
                PlaneError::ChainTampered(format!("corrupt json at line {}: {e}", line_idx + 1))
            })?;
            let rec = WitnessRecord::from_json(&val)?;
            if line != rec.to_json().to_canonical_string() {
                return Err(PlaneError::ChainTampered(format!(
                    "non-canonical witness line {}",
                    line_idx + 1
                )));
            }
            if rec.seq != expected_seq {
                return Err(PlaneError::ChainTampered(format!(
                    "sequence gap at line {}: expected {}, got {}. {TWO_WRITERS}",
                    line_idx + 1,
                    expected_seq,
                    rec.seq
                )));
            }
            if rec.prev_hash != expected_prev {
                return Err(PlaneError::ChainTampered(format!(
                    "broken prev_hash chain at seq {}: expected {}, got {}. {TWO_WRITERS}",
                    rec.seq, expected_prev, rec.prev_hash
                )));
            }
            expected_prev = rec.record_hash.clone();
            expected_seq = expected_seq
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("sequence overflow".into()))?;
            records.push(rec);
        }
        Ok(records)
    }

    /// Until this gets `None`, the first operation that begins says which request it
    /// belongs to (`fos-zckc7.18`, `fos-3uuir`).
    pub(crate) fn serve(&mut self, request: Option<Request>) {
        self.serving = request;
    }

    /// The digest of the request with this name. Older logs have none.
    pub(crate) fn request_of(&self, op_id: &str) -> Option<String> {
        if let Some((request, _)) = self.begun(op_id) {
            return Some(request.digest);
        }
        let first = &self.records[*self.operations.get(op_id)?];
        let digest = first.payload.get(REQUEST_DIGEST)?.as_str()?;
        Some(digest.to_owned())
    }

    /// The names of the requests whose operations have names of their own.
    pub(crate) fn requests(&self) -> impl Iterator<Item = &String> {
        self.requests.keys()
    }

    /// A recorded `session.end` or `session.renew` event with this operation id.
    pub(crate) fn session_op(&self, op_id: &str) -> Option<&WitnessRecord> {
        let place = *self.session_ops.get(op_id)?;
        self.records.get(place)
    }

    /// All operation ids belonging to recorded `session.end` or `session.renew` events.
    pub(crate) fn session_op_ids(&self) -> impl Iterator<Item = &String> {
        self.session_ops.keys()
    }

    /// A request whose operations have names of their own, and where it begins.
    pub(crate) fn begun(&self, op_id: &str) -> Option<(Request, u64)> {
        let first = &self.records[*self.requests.get(op_id)?];
        Some((request_in(first)?, first.seq))
    }

    fn with_request(&self, op_id: &str, kind: WitnessKind, mut payload: JsonValue) -> JsonValue {
        // The end of an operation from before belongs to another request.
        let begins = is_operation(kind) && !self.operations.contains_key(op_id);
        let done = is_request_done(kind, &payload);
        let serving = self.serving.as_ref().filter(|_| begins || done);
        let new = |request: &&Request| {
            let known = [&self.operations, &self.requests];
            known.iter().all(|map| !map.contains_key(&request.op_id))
        };
        if let Some(request) = serving.filter(new)
            && let JsonValue::Object(fields) = &mut payload
        {
            let digest = JsonValue::str_val(&request.digest);
            if begins && request.op_id == op_id {
                fields.insert(REQUEST_DIGEST.into(), digest);
            } else {
                let named = vec![
                    ("op_id", JsonValue::str_val(&request.op_id)),
                    ("principal", JsonValue::str_val(&request.principal)),
                    ("method", JsonValue::str_val(&request.method)),
                    ("digest", digest),
                ];
                fields.insert(REQUEST.into(), JsonValue::obj(named));
            }
        }
        payload
    }

    pub fn append(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> Result<WitnessRecord, PlaneError> {
        if self.mmr_enabled {
            let payload = self.with_request(op_id, kind, payload);
            return self
                .append_sync_with_mmr(op_id, principal, kind, payload)
                .map(|(rec, _)| rec);
        }
        self.append_after(op_id, principal, kind, payload, |_| Ok(()))
    }

    /// `append`, for a record that something else has to be ready for
    /// (`fos-phl4l.2`). `ready` sees the record as it is going to be, before any of
    /// it is written. If `ready` fails, nothing is recorded.
    pub(crate) fn append_after(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
        ready: impl FnOnce(&WitnessRecord) -> Result<(), PlaneError>,
    ) -> Result<WitnessRecord, PlaneError> {
        if self.mmr_enabled {
            return Err(PlaneError::InvalidInput(
                "a log with MMR commitments cannot show a record before it is written".into(),
            ));
        }
        let payload = self.with_request(op_id, kind, payload);
        if op_id.is_empty()
            || principal.is_empty()
            || op_id.contains('\0')
            || principal.contains('\0')
        {
            return Err(PlaneError::InvalidInput(
                "op_id and principal must be non-empty and NUL-free".into(),
            ));
        }
        self.require_settled()?;
        self.require_own_operation(op_id, principal, kind, &payload)?;
        self.admit_lost()?;
        let seq = self
            .head_seq
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("seq overflow".into()))?;
        let prev_hash = self.head_hash.clone();
        let record_hash =
            WitnessRecord::compute_hash(seq, &prev_hash, op_id, principal, kind, &payload);
        let rec = WitnessRecord {
            seq,
            prev_hash,
            op_id: op_id.to_string(),
            principal: principal.to_string(),
            kind,
            payload,
            record_hash,
        };
        let mut line = rec.to_json().to_canonical_string();
        line.push('\n');
        let not_recorded = |e: io::Error| PlaneError::Io(format!("not recorded: {e}"));
        let mut file = self.open_for_append()?;
        ready(&rec)?;
        if let Err(e) = write_line(&mut file, line.as_bytes()) {
            // No sync has failed yet, so cutting back the torn write and syncing suffices.
            return Err(match cut_back(&file, self.log_bytes) {
                Ok(()) => not_recorded(e),
                Err(cut) => {
                    let reason = format!("{e}. Cutting the line off failed too: {cut}");
                    self.unsettled = Some(reason.clone());
                    PlaneError::OutcomeUnknown(reason)
                }
            });
        }
        if let Err(e) = sync_file(&file) {
            // A failed sync can clear the dirty bit on a block shared with the previous
            // committed line; cut back and rewrite + re-sync `last_line` via `settle_end`.
            drop(file);
            let mut last = String::new();
            if let Some(prev) = self.records.last() {
                last = prev.to_json().to_canonical_string();
                last.push('\n');
            }
            return Err(
                match settle_end(&self.log_path, self.log_bytes, last.as_bytes()) {
                    Ok(()) => not_recorded(e),
                    Err(cut) => {
                        let reason =
                            format!("{e}. Settling the end after sync failure failed too: {cut}");
                        self.unsettled = Some(reason.clone());
                        PlaneError::OutcomeUnknown(reason)
                    }
                },
            );
        }
        self.head_seq = seq;
        self.head_hash = rec.record_hash.clone();
        self.log_bytes += line.len() as u64;
        self.keep(rec.clone());
        Ok(rec)
    }

    fn open_for_append(&self) -> Result<File, PlaneError> {
        let not_recorded = |e: io::Error| PlaneError::Io(format!("not recorded: {e}"));
        let (file, meta) = open_witness_regular(&self.log_path, OpenOptions::new().append(true))
            .map_err(|err| match err {
                crate::workflow::RegularReadError::Io(e) => not_recorded(e),
                other => map_witness_open_err(&self.log_path, other),
            })?;
        let len = meta.len();
        if len != self.log_bytes {
            return Err(PlaneError::ChainTampered(format!(
                "not recorded: the log has {len} bytes, {} known. {TWO_WRITERS}",
                self.log_bytes
            )));
        }
        Ok(file)
    }

    /// Append a group of records with one write and one `sync_all`.
    /// A power cut mid-write leaves a valid prefix of whole lines that `open`
    /// settles cleanly; an in-process write/sync error truncates back to `log_bytes`.
    pub(crate) fn append_batch(
        &mut self,
        entries: &[(String, String, WitnessKind, JsonValue)],
    ) -> Result<Vec<WitnessRecord>, PlaneError> {
        if entries.is_empty() {
            return Ok(Vec::new());
        }
        if self.mmr_enabled {
            return self
                .append_batch_sync_with_mmr(entries)
                .map(|(recs, _)| recs);
        }
        self.require_settled()?;
        let mut prepared = Vec::with_capacity(entries.len());
        let mut owners = BTreeMap::new();
        for (op_id, principal, kind, payload) in entries {
            if op_id.is_empty()
                || principal.is_empty()
                || op_id.contains('\0')
                || principal.contains('\0')
            {
                return Err(PlaneError::InvalidInput(
                    "op_id and principal must be non-empty and NUL-free".into(),
                ));
            }
            let payload = self.with_request(op_id, *kind, payload.clone());
            self.require_own_operation(op_id, principal, *kind, &payload)?;
            let sess_method = session_op_method(*kind, &payload);
            if is_operation(*kind) || is_request_done(*kind, &payload) || sess_method.is_some() {
                let owner = (
                    principal.as_str(),
                    sess_method
                        .or_else(|| payload.get("method").and_then(JsonValue::as_str))
                        .map(str::to_owned),
                    sess_method.is_some(),
                );
                if owners
                    .insert(op_id.as_str(), owner.clone())
                    .is_some_and(|prior| prior != owner || sess_method.is_some())
                {
                    return Err(PlaneError::OperationTaken(
                        "conflicting operation owners in witness batch".into(),
                    ));
                }
            }
            prepared.push((op_id, principal, *kind, payload));
        }
        self.admit_lost()?;

        let mut next_seq = self.head_seq;
        let mut prev_hash = self.head_hash.clone();
        let mut new_records = Vec::with_capacity(prepared.len());
        let mut wire_bytes = String::new();
        for (op_id, principal, kind, payload) in prepared {
            next_seq = next_seq
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("seq overflow".into()))?;
            let record_hash =
                WitnessRecord::compute_hash(next_seq, &prev_hash, op_id, principal, kind, &payload);
            let rec = WitnessRecord {
                seq: next_seq,
                prev_hash: prev_hash.clone(),
                op_id: op_id.clone(),
                principal: principal.clone(),
                kind,
                payload,
                record_hash: record_hash.clone(),
            };
            wire_bytes.push_str(&rec.to_json().to_canonical_string());
            wire_bytes.push('\n');
            prev_hash = record_hash;
            new_records.push(rec);
        }

        let not_recorded = |e: io::Error| PlaneError::Io(format!("not recorded: {e}"));
        let mut file = self.open_for_append()?;
        if let Err(e) = write_line(&mut file, wire_bytes.as_bytes()) {
            return Err(match cut_back(&file, self.log_bytes) {
                Ok(()) => not_recorded(e),
                Err(cut) => {
                    let reason = format!("{e}. Cutting the line off failed too: {cut}");
                    self.unsettled = Some(reason.clone());
                    PlaneError::OutcomeUnknown(reason)
                }
            });
        }
        if let Err(e) = sync_file(&file) {
            drop(file);
            let mut last = String::new();
            if let Some(prev) = self.records.last() {
                last = prev.to_json().to_canonical_string();
                last.push('\n');
            }
            return Err(
                match settle_end(&self.log_path, self.log_bytes, last.as_bytes()) {
                    Ok(()) => not_recorded(e),
                    Err(cut) => {
                        let reason =
                            format!("{e}. Settling the end after sync failure failed too: {cut}");
                        self.unsettled = Some(reason.clone());
                        PlaneError::OutcomeUnknown(reason)
                    }
                },
            );
        }
        self.head_seq = next_seq;
        self.head_hash = prev_hash;
        self.log_bytes += wire_bytes.len() as u64;
        for rec in &new_records {
            self.keep(rec.clone());
        }
        Ok(new_records)
    }

    fn keep(&mut self, rec: WitnessRecord) {
        let place = self.records.len();
        if is_operation(rec.kind) {
            self.operations.entry(rec.op_id.clone()).or_insert(place);
        }
        if session_op_method(rec.kind, &rec.payload).is_some() {
            self.session_ops.entry(rec.op_id.clone()).or_insert(place);
        }
        if let Some(request) = request_in(&rec) {
            self.requests.entry(request.op_id).or_insert(place);
        }
        self.records.push(rec);
    }

    /// An operation has one principal and one method. A log that says otherwise
    /// can never be opened again, because the view refuses it. So such a record
    /// is refused before it is written, for every writer (`fos-zckc7.16`).
    fn require_own_operation(
        &self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: &JsonValue,
    ) -> Result<(), PlaneError> {
        let sess_method = session_op_method(kind, payload);
        if !is_operation(kind) && !is_request_done(kind, payload) && sess_method.is_none() {
            return Ok(());
        }
        let method = sess_method.or_else(|| payload.get("method").and_then(JsonValue::as_str));
        let first = self.operations.get(op_id).map(|at| &self.records[*at]);
        let other = first.is_some_and(|first| {
            let known = first.payload.get("method").and_then(JsonValue::as_str);
            first.principal != principal || known != method
        });
        // The name of a request is taken as well, once one of its operations began.
        let request = self.begun(op_id);
        let another = request.is_some_and(|(request, _)| {
            request.principal != principal || Some(request.method.as_str()) != method
        });
        // A recorded `session.end` or `session.renew` is a single-record operation, so no
        // later operation or session event may reuse its `op_id`.
        let taken_by_session = self.session_ops.contains_key(op_id);
        if other || another || taken_by_session {
            return Err(PlaneError::OperationTaken(format!(
                "op_id `{op_id}` already bound to a different principal or method"
            )));
        }
        Ok(())
    }

    /// Append one Sync record with `STA.01` G1 BLAKE3 MMR two-barrier durability:
    /// Barrier 1 persists record(s) + authenticated `.mmr.frontier`;
    /// Barrier 2 persists the alternating <= 512-byte `.mmr.commit.{0,1}` slot.
    pub fn append_sync_with_mmr(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> Result<(WitnessRecord, HostedCommitSlot), PlaneError> {
        let (mut recs, slot) = self.append_batch_sync_with_mmr(&[(
            op_id.to_string(),
            principal.to_string(),
            kind,
            payload,
        )])?;
        let rec = recs
            .pop()
            .ok_or_else(|| PlaneError::Io("empty single-record batch result".into()))?;
        Ok((rec, slot))
    }

    /// Append a Sync batch with `STA.01` G1 two-barrier durability (records + frontier -> slot).
    pub fn append_batch_sync_with_mmr(
        &mut self,
        entries: &[(String, String, WitnessKind, JsonValue)],
    ) -> Result<(Vec<WitnessRecord>, HostedCommitSlot), PlaneError> {
        if !self.mmr_enabled {
            return Err(PlaneError::InvalidInput(
                "MMR commitments are not enabled on this legacy witness log".into(),
            ));
        }
        self.require_settled()?;
        if entries.is_empty() {
            return Err(PlaneError::InvalidInput(
                "append_batch_sync_with_mmr requires at least one record".into(),
            ));
        }
        let mut owners = BTreeMap::new();
        for (op_id, principal, kind, payload) in entries {
            if op_id.is_empty()
                || principal.is_empty()
                || op_id.contains('\0')
                || principal.contains('\0')
            {
                return Err(PlaneError::InvalidInput(
                    "op_id and principal must be non-empty and NUL-free".into(),
                ));
            }
            self.require_own_operation(op_id, principal, *kind, payload)?;
            let sess_method = session_op_method(*kind, payload);
            if is_operation(*kind) || is_request_done(*kind, payload) || sess_method.is_some() {
                let owner = (
                    principal,
                    sess_method.or_else(|| payload.get("method").and_then(JsonValue::as_str)),
                    sess_method.is_some(),
                );
                if owners
                    .insert(op_id, owner)
                    .is_some_and(|prior| prior != owner || sess_method.is_some())
                {
                    return Err(PlaneError::OperationTaken(
                        "conflicting operation owners in witness batch".into(),
                    ));
                }
            }
        }
        self.admit_lost()?;
        let Some(cur_frontier) = self.mmr_frontier.as_ref() else {
            return Err(PlaneError::ChainTampered(
                "MMR frontier missing on MMR-enabled witness".into(),
            ));
        };

        let mut next_seq = self.head_seq;
        let mut prev_hash = self.head_hash.clone();
        let mut new_records = Vec::with_capacity(entries.len());
        let mut new_hashes = Vec::with_capacity(entries.len());
        let mut wire_bytes = String::new();
        for (op_id, principal, kind, payload) in entries {
            next_seq = next_seq
                .checked_add(1)
                .ok_or_else(|| PlaneError::ChainTampered("seq overflow".into()))?;
            let record_hash =
                WitnessRecord::compute_hash(next_seq, &prev_hash, op_id, principal, *kind, payload);
            let raw_hash = parse_blake3_hex(&record_hash)?;
            let rec = WitnessRecord {
                seq: next_seq,
                prev_hash: prev_hash.clone(),
                op_id: op_id.clone(),
                principal: principal.clone(),
                kind: *kind,
                payload: payload.clone(),
                record_hash: record_hash.clone(),
            };
            wire_bytes.push_str(&rec.to_json().to_canonical_string());
            wire_bytes.push('\n');
            prev_hash = record_hash;
            new_hashes.push(raw_hash);
            new_records.push(rec);
        }

        let next_frontier = advance_hosted_mmr_frontier(cur_frontier, &new_hashes)?;
        let last_hash = *new_hashes
            .last()
            .ok_or_else(|| PlaneError::InvalidInput("empty batch".into()))?;
        let next_gen = self
            .commit_slot_gen
            .checked_add(1)
            .ok_or_else(|| PlaneError::ChainTampered("commit slot generation overflow".into()))?;
        let slot = HostedCommitSlot::new(
            self.stream_id,
            next_gen,
            next_seq,
            last_hash,
            &next_frontier,
        );

        let previous = HostedCommitSlot::new(
            self.stream_id,
            self.commit_slot_gen,
            self.head_seq,
            parse_blake3_hex(&self.head_hash)?,
            cur_frontier,
        );
        let mut frontier_line = next_frontier
            .persisted(Some(previous.publication(&slot)))
            .to_canonical_string();
        frontier_line.push('\n');
        let slot_idx = 1 - self.commit_slot_index;
        let (mut file, meta) =
            open_witness_regular(&self.log_path, OpenOptions::new().append(true))
                .map_err(|err| map_witness_open_err(&self.log_path, err))?;
        let len = meta.len();
        let prior = read_witness_regular(&self.commit_slot_path(self.commit_slot_index), false)?;
        if len != self.log_bytes || prior != previous.encode() {
            return Err(PlaneError::ChainTampered(
                "stale MMR writer or damaged predecessor".into(),
            ));
        }

        // Once any write starts, a failure fences this writer. Even a failed
        // frontier rename can leave whole lines on disk. Only reopen decides.
        self.unsettled = Some("reopen to settle the MMR publication".into());
        write_line(&mut file, wire_bytes.as_bytes()).map_err(Failure::Unsettled)?;
        sync_file(&file).map_err(Failure::Unsettled)?;
        durable::replace(&self.frontier_path(), frontier_line.as_bytes(), Some(0o600))
            .map_err(|e| PlaneError::OutcomeUnknown(format!("MMR frontier publication: {e}")))?;
        slot.persist(&self.commit_slot_path(slot_idx))?;

        self.head_seq = next_seq;
        self.head_hash = prev_hash;
        self.log_bytes += wire_bytes.len() as u64;
        for rec in &new_records {
            self.keep(rec.clone());
        }
        self.mmr_frontier = Some(next_frontier);
        self.commit_slot_gen = next_gen;
        self.commit_slot_index = slot_idx;
        self.unsettled = None;
        Ok((new_records, slot))
    }

    pub fn head_seq(&self) -> u64 {
        self.head_seq
    }

    pub fn head_hash(&self) -> &str {
        &self.head_hash
    }

    pub fn records(&self) -> &[WitnessRecord] {
        &self.records
    }

    #[cfg(test)]
    pub(crate) fn tamper_record_prev_hash_for_test(&mut self, seq: u64) {
        if let Some(rec) = self.records.iter_mut().find(|r| r.seq == seq) {
            rec.prev_hash =
                "blake3:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
                    .to_string();
        }
    }

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }

    pub fn has_mmr_root(&self) -> bool {
        self.mmr_enabled && self.mmr_frontier.is_some()
    }

    pub fn mmr_root(&self) -> Option<[u8; 32]> {
        if !self.mmr_enabled {
            return None;
        }
        self.mmr_frontier.as_ref().map(|f| f.mmr_root)
    }

    pub fn mmr_root_hex(&self) -> Option<String> {
        self.mmr_root().map(|r| format_blake3_hex(&r))
    }

    pub fn mmr_frontier(&self) -> Option<&HostedMmrFrontier> {
        if !self.mmr_enabled {
            return None;
        }
        self.mmr_frontier.as_ref()
    }

    pub fn commit_slot_gen(&self) -> u64 {
        self.commit_slot_gen
    }

    pub fn frontier_path(&self) -> PathBuf {
        sidecar_path(&self.log_path, ".mmr.frontier")
    }

    pub fn commit_slot_path(&self, slot_idx: usize) -> PathBuf {
        let suffix = if slot_idx.is_multiple_of(2) {
            ".mmr.commit.0"
        } else {
            ".mmr.commit.1"
        };
        sidecar_path(&self.log_path, suffix)
    }

    pub fn recovery_log_path(&self) -> PathBuf {
        sidecar_path(&self.log_path, ".mmr.recovery")
    }

    pub fn recovery_events(&self) -> &[HostedRecoveryEvent] {
        &self.recovery_events
    }

    pub fn recovered_torn_tail_bytes(&self) -> u64 {
        self.recovered_torn_tail_bytes
    }
}

fn percentile_us(sorted: &[u64], num: usize, den: usize) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let idx = sorted
        .len()
        .saturating_mul(num)
        .saturating_add(den.saturating_sub(1))
        / den;
    let clamped = idx.saturating_sub(1).min(sorted.len() - 1);
    sorted[clamped]
}

/// Measure Hosted Sync append latency & throughput with both durability barriers (`PL-effect`).
/// Never claims a Native or Linux comparison ratio (`embedding = "Hosted"`, `linux_ratio_claimed = false`).
pub fn bench_hosted_witness_sync(
    jail: &ProfileJail,
    filename: &str,
    stream_id: u64,
    samples: usize,
    batch_size: usize,
) -> Result<HostedWitnessBenchReport, PlaneError> {
    if samples == 0 || batch_size == 0 {
        return Err(PlaneError::InvalidInput(
            "witness-bench requires samples >= 1 and batch_size >= 1".into(),
        ));
    }
    let mut witness = HostedWitness::open_with_mmr(jail, filename, stream_id)?;
    let mut latencies_us = Vec::with_capacity(samples);
    let total_start = Instant::now();
    for sample_idx in 0..samples {
        let mut batch = Vec::with_capacity(batch_size);
        for item_idx in 0..batch_size {
            let op_id = format!("pl-effect-s{sample_idx}-i{item_idx}");
            let payload = JsonValue::obj(vec![
                ("bench", JsonValue::str_val("PL-effect")),
                ("sample", JsonValue::from(sample_idx as u64)),
                ("item", JsonValue::from(item_idx as u64)),
            ]);
            batch.push((
                op_id,
                String::from("bench:hosted-pl-effect"),
                WitnessKind::OpCommit,
                payload,
            ));
        }
        let t0 = Instant::now();
        let _ = witness.append_batch_sync_with_mmr(&batch)?;
        let dt_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        latencies_us.push(dt_us);
    }
    let elapsed_us = u64::try_from(total_start.elapsed().as_micros())
        .unwrap_or(u64::MAX)
        .max(1);

    // Reopen to verify full MMR recomputation agrees with the persisted frontier and commit slot.
    let reopened = HostedWitness::open_with_mmr(jail, filename, stream_id)?;
    let Some(frontier) = reopened.mmr_frontier() else {
        return Err(PlaneError::ChainTampered(
            "reopened benchmark witness missing MMR frontier".into(),
        ));
    };
    if frontier.leaf_count != witness.head_seq() {
        return Err(PlaneError::ChainTampered(
            "reopened benchmark witness leaf count mismatch".into(),
        ));
    }

    latencies_us.sort_unstable();
    let total_records = (samples as u64).saturating_mul(batch_size as u64);
    let throughput_ops_s = ((u128::from(total_records) * 1_000_000u128) / u128::from(elapsed_us))
        .max(1)
        .min(u128::from(u64::MAX)) as u64;

    Ok(HostedWitnessBenchReport {
        samples: samples as u64,
        batch_size: batch_size as u64,
        flush_interval_ms: 0,
        durability_barriers: 2,
        elapsed_us,
        p50_us: percentile_us(&latencies_us, 50, 100),
        p95_us: percentile_us(&latencies_us, 95, 100),
        p99_us: percentile_us(&latencies_us, 99, 100),
        max_us: latencies_us.last().copied().unwrap_or(0),
        throughput_ops_s,
        leaf_count: frontier.leaf_count,
        slot_bytes: HOSTED_COMMIT_SLOT_BYTES,
        mmr_root: format_blake3_hex(&frontier.mmr_root),
        frontier_hash: format_blake3_hex(&frontier.frontier_hash),
        embedding: "Hosted",
        linux_ratio_claimed: false,
    })
}

#[cfg(test)]
pub(crate) mod settle_tests {
    use super::*;
    use std::cell::{Cell, RefCell};

    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
    pub(crate) struct WorkCounts {
        pub(crate) encoded_bytes: u64,
        pub(crate) hashed_bytes: u64,
        pub(crate) written_bytes: u64,
        pub(crate) workspace_replays: u64,
    }

    impl WorkCounts {
        pub(crate) fn delta(self, earlier: Self) -> Self {
            Self {
                encoded_bytes: self.encoded_bytes.saturating_sub(earlier.encoded_bytes),
                hashed_bytes: self.hashed_bytes.saturating_sub(earlier.hashed_bytes),
                written_bytes: self.written_bytes.saturating_sub(earlier.written_bytes),
                workspace_replays: self
                    .workspace_replays
                    .saturating_sub(earlier.workspace_replays),
            }
        }
    }

    type Watch = Box<dyn FnMut(DiskStep)>;

    thread_local! {
        static PLAN: RefCell<Vec<DiskStep>> = const { RefCell::new(Vec::new()) };
        static PASSES: Cell<usize> = const { Cell::new(0) };
        static WATCH: RefCell<Option<Watch>> = const { RefCell::new(None) };
        /// How often this thread checked all lines of a log that has any.
        pub(crate) static WHOLE_READS: Cell<u64> = const { Cell::new(0) };
        /// What `now_ms` answers in this thread, in place of the real time.
        pub(crate) static CLOCK: Cell<Option<u64>> = const { Cell::new(None) };
        /// The number in the next server-made operation name, in place of random bytes.
        static OP_IDS: Cell<Option<u128>> = const { Cell::new(None) };
        /// Work counters for `fos-zckc7.13` (exact encoded, hashed, written bytes
        /// and replayed workspace records on this thread).
        static ENCODED_BYTES: Cell<u64> = const { Cell::new(0) };
        static HASHED_BYTES: Cell<u64> = const { Cell::new(0) };
        static WRITTEN_BYTES: Cell<u64> = const { Cell::new(0) };
        static WORKSPACE_REPLAYS: Cell<u64> = const { Cell::new(0) };
    }

    pub(crate) fn record_encoded_bytes(n: u64) {
        ENCODED_BYTES.with(|c| c.set(c.get().saturating_add(n)));
    }

    pub(crate) fn record_hashed_bytes(n: u64) {
        HASHED_BYTES.with(|c| c.set(c.get().saturating_add(n)));
    }

    pub(crate) fn record_written_bytes(n: u64) {
        WRITTEN_BYTES.with(|c| c.set(c.get().saturating_add(n)));
    }

    pub(crate) fn record_workspace_replay() {
        WORKSPACE_REPLAYS.with(|c| c.set(c.get().saturating_add(1)));
    }

    pub(crate) fn work_counts() -> WorkCounts {
        WorkCounts {
            encoded_bytes: ENCODED_BYTES.get(),
            hashed_bytes: HASHED_BYTES.get(),
            written_bytes: WRITTEN_BYTES.get(),
            workspace_replays: WORKSPACE_REPLAYS.get(),
        }
    }

    /// From here on this thread's server-made operation names count up from one. Two
    /// worlds that a test compares get the same names that way.
    pub(crate) fn plan_op_ids() {
        OP_IDS.set(Some(1));
    }

    /// From here on they are random again.
    pub(crate) fn random_op_ids() {
        OP_IDS.set(None);
    }

    pub(super) fn planned_op_id() -> Option<[u8; 16]> {
        let next = OP_IDS.get()?;
        OP_IDS.set(Some(next + 1));
        Some(next.to_be_bytes())
    }

    /// Each planned step fails once, in this order.
    pub(crate) fn fail(plan: &[DiskStep]) {
        fail_after(0, plan);
    }

    /// The same, after the first planned step went well so many times.
    pub(crate) fn fail_after(passes: usize, plan: &[DiskStep]) {
        PASSES.set(passes);
        PLAN.set(plan.to_vec());
    }

    /// Whether all planned steps have failed.
    pub(crate) fn all_failed() -> bool {
        PLAN.with_borrow(Vec::is_empty)
    }

    /// `seen` gets each step of `work` before the step happens. So it can look at what
    /// a stop at that moment leaves on the disk.
    pub(crate) fn watch(seen: impl FnMut(DiskStep) + 'static, work: impl FnOnce()) {
        WATCH.set(Some(Box::new(seen)));
        work();
        WATCH.set(None);
    }

    pub(crate) fn disk(step: DiskStep) -> io::Result<()> {
        WATCH.with_borrow_mut(|watch| {
            if let Some(seen) = watch {
                seen(step);
            }
        });
        PLAN.with_borrow_mut(|plan| {
            if plan.first() != Some(&step) {
                return Ok(());
            }
            if let Some(left) = PASSES.get().checked_sub(1) {
                PASSES.set(left);
                return Ok(());
            }
            plan.remove(0);
            Err(io::Error::other(format!("injected: {step:?}")))
        })
    }

    pub(crate) fn profile(name: &str) -> (PathBuf, ProfileJail) {
        let root = short_test_dir(name);
        fs::create_dir(&root).unwrap();
        let jail = ProfileJail::open(&root).unwrap();
        (root, jail)
    }

    pub(crate) fn add(log: &mut HostedWitness, op_id: &str) -> Result<u64, PlaneError> {
        let note = JsonValue::obj(vec![
            ("event", JsonValue::str_val("situation.read")),
            ("note", JsonValue::str_val("žluťoučký kůň")),
        ]);
        log.append(op_id, "a", WitnessKind::SessionEvent, note)
            .map(|rec| rec.seq)
    }

    #[test]
    fn fos_im684_mmr_failed_publication_fences_the_writer_until_reopen() {
        use DiskStep::{Rename, Sync, SyncDir, Write};
        let (_root, jail) = profile("mmr-steps");
        // The first barrier submits the group at the frontier rename. A torn
        // slot needs a repair, a missed slot write an ordinary roll-forward.
        let cases = [
            (Write, 0, 0, 0),
            (Sync, 0, 0, 0),
            (Write, 1, 0, 0),
            (Sync, 1, 0, 0),
            (Rename, 0, 0, 0),
            (SyncDir, 0, 1, 1),
            (Write, 2, 1, 2),
            (Sync, 2, 1, 1),
        ];
        for base in [0, 1, 2] {
            for (index, (step, passes, added, generations)) in cases.into_iter().enumerate() {
                let name = format!("steps-{base}-{index}.log");
                let open = || HostedWitness::open_with_mmr(&jail, &name, 77).unwrap();
                let mut log = open();
                for n in 1..=base {
                    assert_eq!(add(&mut log, &format!("base-{n}")).unwrap(), n);
                }
                let accepted = log.records().to_vec();
                fail_after(passes, &[step]);
                assert!(matches!(
                    add(&mut log, "interrupted"),
                    Err(PlaneError::OutcomeUnknown(_))
                ));
                assert!(
                    all_failed(),
                    "{step:?} occurrence {passes} was never reached"
                );
                let bytes = fs::read(log.log_path()).unwrap();
                log.settle();
                assert!(matches!(
                    add(&mut log, "too early"),
                    Err(PlaneError::ChangesRefused(_))
                ));
                assert_eq!(fs::read(log.log_path()).unwrap(), bytes);
                let mut recovered = open();
                assert_eq!(recovered.head_seq(), base + added, "{step:?} {passes}");
                assert_eq!(recovered.commit_slot_gen(), base + generations);
                assert!(recovered.records().starts_with(&accepted));
                if added == 1 {
                    assert_eq!(recovered.records().last().unwrap().op_id, "interrupted");
                } else {
                    assert!(recovered.take_cut().unwrap().copied);
                }
                assert_eq!(add(&mut recovered, "next").unwrap(), base + added + 1);
                let again = open();
                assert_eq!(again.records(), recovered.records());
                assert_eq!(again.mmr_root(), recovered.mmr_root());
                assert!(again.recovery_events().is_empty());
            }
        }
    }

    /// Every step of creating a log, of an append, and of the repair after it
    /// fails once. An error means "not recorded", or the next opening decides.
    /// The numbers have no gap, and a restart accepts the log.
    #[test]
    fn fos_zckc7_8_a_log_goes_on_after_each_step_fails() {
        use DiskStep::{Cut, Sync, SyncDir, Write};
        let (root, jail) = profile("steps");
        let open = || HostedWitness::open(&jail, "w.log").unwrap();
        for step in [Write, Sync, SyncDir] {
            fail(&[step]);
            let mut log = open();
            assert!(log.unsettled().unwrap().contains("injected"), "{step:?}");
            assert!(matches!(
                add(&mut log, "early"),
                Err(PlaneError::ChangesRefused(_))
            ));
        }
        let mut log = open();
        let mut count = 0;
        // The steps that fail, whether that leaves the outcome open, and
        // whether the record is in the log in the end.
        let cases: [(&[DiskStep], bool, bool); 6] = [
            (&[Write], false, false),
            (&[Sync], false, false),
            (&[Write, Cut], true, false),
            (&[Write, Sync], true, false),
            (&[Sync, Sync], true, false),
            (&[Sync, Cut], true, true),
        ];
        for (plan, open_outcome, recorded) in cases {
            count += 1;
            assert_eq!(add(&mut log, "good").unwrap(), count);
            fail(plan);
            let error = add(&mut log, "failing").unwrap_err();
            if open_outcome {
                assert!(matches!(error, PlaneError::OutcomeUnknown(_)), "{plan:?}");
                assert!(matches!(
                    add(&mut log, "too early"),
                    Err(PlaneError::ChangesRefused(_))
                ));
                assert!(log.must_reload().unwrap());
                log = open();
            } else {
                assert!(matches!(error, PlaneError::Io(_)), "{plan:?}: {error}");
                assert!(!log.must_reload().unwrap());
            }
            count += u64::from(recorded);
            assert_eq!(log.unsettled(), None);
            assert_eq!(log.head_seq(), count, "{plan:?}");
        }
        // Cutting off an unfinished line fails, or only the copy of the line.
        let cases: [(&[DiskStep], bool, bool); 5] = [
            (&[Write], false, true),
            (&[Sync], false, true),
            (&[Cut], true, false),
            (&[Write, Write], false, false),
            (&[Sync, Sync], false, false),
        ];
        for (plan, copied, settled) in cases {
            let torn = &"{\"torn\":\"ž".as_bytes()[..10];
            assert!(std::str::from_utf8(torn).is_err());
            let mut file = OpenOptions::new()
                .append(true)
                .open(log.log_path())
                .unwrap();
            file.write_all(torn).unwrap();
            assert!(log.must_reload().unwrap());
            fail(plan);
            log = open();
            let cut = log.take_cut().unwrap();
            assert_eq!((cut.bytes, cut.blake3), (10, blake3_hex(torn)));
            assert_eq!(cut.copied, copied, "{plan:?}");
            assert_eq!(log.unsettled().is_none(), settled, "{plan:?}");
            assert_eq!(log.head_seq(), count);
            log.settle();
            count += 1;
            assert_eq!(add(&mut log, "after").unwrap(), count);
        }
        assert_eq!(open().records(), log.records());
        let read = HostedWitness::verify_and_read_all(&jail, "w.log").unwrap();
        assert_eq!(read, log.records());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Part C.1: catches `append_after` only calling `cut_back` after a failed `sync_file`
    /// without rewriting and re-syncing the previous committed `last_line` (which can share
    /// a block with the failed append whose dirty page bit was cleared by the failed fsync).
    #[test]
    fn part_c_append_after_failed_sync_rewrites_and_syncs_previous_last_line() {
        use DiskStep::{Cut, Sync, Write};
        use std::sync::{Arc, Mutex};

        let (root, jail) = profile("partc-sync-rewrite");
        let open = || HostedWitness::open(&jail, "partc.log").unwrap();
        let mut log = open();
        assert_eq!(add(&mut log, "first").unwrap(), 1);

        // 1. After a failed `Sync`, recovery must cut back AND rewrite + re-sync `last_line`.
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        let mut res = None;
        watch(
            move |step| seen_c.lock().unwrap().push(step),
            || {
                fail(&[Sync]);
                res = Some(add(&mut log, "second"));
                fail(&[]);
            },
        );
        assert!(matches!(res.unwrap(), Err(PlaneError::Io(_))));
        assert!(all_failed());
        let steps = seen.lock().unwrap().clone();
        assert_eq!(
            steps,
            vec![Write, Sync, Cut, Sync, Write, Sync],
            "failed sync in append_after must rewrite and re-sync the previous last_line"
        );
        assert_eq!(log.unsettled(), None);
        assert_eq!(log.head_seq(), 1);

        // 2. If rewriting `last_line` fails after a failed `Sync`, `append_after` must fence
        //    the writer with `OutcomeUnknown` until settled.
        fail(&[Sync, Write]);
        let err = add(&mut log, "third").unwrap_err();
        let hit_both = all_failed();
        fail(&[]);
        assert!(
            hit_both,
            "failed sync recovery must invoke DiskStep::Write for last_line"
        );
        assert!(
            matches!(err, PlaneError::OutcomeUnknown(_)),
            "failed last_line rewrite after failed sync must return OutcomeUnknown, got {err:?}"
        );
        assert!(log.unsettled().is_some());
        assert!(matches!(
            add(&mut log, "blocked"),
            Err(PlaneError::ChangesRefused(_))
        ));
        log.settle();
        assert_eq!(log.unsettled(), None);

        // 3. A write-only failure (full disk, no failed fsync) cuts back without writing again.
        fail(&[Write; 8]);
        let full_err = add(&mut log, "full-disk").unwrap_err();
        fail(&[]);
        assert!(matches!(full_err, PlaneError::Io(_)), "got {full_err:?}");
        assert_eq!(log.unsettled(), None);

        assert_eq!(add(&mut log, "fourth").unwrap(), 2);
        assert_eq!(open().records(), log.records());
        fs::remove_dir_all(&root).unwrap();
    }

    /// #58875 follow-up: catches the MMR reopen torn-tail branch only calling `cut_back`
    /// without rewriting and re-syncing the previous committed line after a process died
    /// on a failed fsync (including when a first reopen crashes between cut and rewrite).
    #[test]
    fn part_c_58875_mmr_torn_tail_reopen_rewrites_and_syncs_last_line() {
        use DiskStep::{Cut, Sync, Write};
        use std::sync::{Arc, Mutex};

        let (root, jail) = profile("mmr-sync-rewrite");
        let open = || HostedWitness::open_with_mmr(&jail, "mmr.log", 77);
        let mut log = open().unwrap();
        assert_eq!(add(&mut log, "base-1").unwrap(), 1);

        // (a) Fail sync during MMR append and drop writer: reopen must Cut -> Sync -> Write -> Sync.
        fail(&[Sync]);
        assert!(matches!(
            add(&mut log, "uncommitted-1"),
            Err(PlaneError::OutcomeUnknown(_))
        ));
        assert!(all_failed());
        fail(&[]);
        drop(log);

        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        let mut recovered = None;
        watch(
            move |step| seen_c.lock().unwrap().push(step),
            || {
                recovered = Some(open().unwrap());
            },
        );
        let mut recovered = recovered.unwrap();
        let steps = seen.lock().unwrap().clone();
        let cut_pos = steps
            .iter()
            .position(|s| *s == Cut)
            .expect("MMR torn-tail reopen must cut the torn tail");
        assert!(
            steps[cut_pos..].starts_with(&[Cut, Sync, Write, Sync]),
            "MMR torn-tail reopen must Cut -> Sync -> Write -> Sync last line, got {:?}",
            &steps[cut_pos..]
        );
        assert_eq!(recovered.head_seq(), 1);

        // (b) Fail sync again; if first reopen fails on the last-line rewrite AFTER cutting,
        //     first reopen returns OutcomeUnknown and the NEXT reopen (now torn_tail_bytes == 0)
        //     must STILL rewrite and sync the last committed line.
        fail(&[Sync]);
        assert!(matches!(
            add(&mut recovered, "uncommitted-2"),
            Err(PlaneError::OutcomeUnknown(_))
        ));
        assert!(all_failed());
        fail(&[]);
        drop(recovered);

        fail_after(1, &[Write]);
        let err = open().unwrap_err();
        let hit_rewrite = all_failed();
        fail(&[]);
        assert!(
            hit_rewrite,
            "MMR torn-tail reopen must invoke DiskStep::Write to rewrite the last committed line"
        );
        assert!(
            matches!(err, PlaneError::OutcomeUnknown(_)),
            "failed last-line rewrite on MMR reopen must return OutcomeUnknown, got {err:?}"
        );

        let seen2 = Arc::new(Mutex::new(Vec::new()));
        let seen2_c = Arc::clone(&seen2);
        let mut recovered2 = None;
        watch(
            move |step| seen2_c.lock().unwrap().push(step),
            || {
                recovered2 = Some(open().unwrap());
            },
        );
        let mut recovered2 = recovered2.unwrap();
        let steps2 = seen2.lock().unwrap().clone();
        assert_eq!(
            steps2,
            vec![
                Write,
                Sync,
                Write,
                Sync,
                DiskStep::Rename,
                DiskStep::SyncDir
            ],
            "reopen after crash between cut and rewrite must re-sync last line and active commit slot, got {steps2:?}"
        );
        assert_eq!(recovered2.head_seq(), 1);
        assert_eq!(add(&mut recovered2, "after").unwrap(), 2);
        assert_eq!(open().unwrap().records(), recovered2.records());
        fs::remove_dir_all(&root).unwrap();
    }

    /// Mail 58993: catches `u64 as i64` / `usize as i64` wrapping wide values (`> i64::MAX`)
    /// negative in `witness.rs` JSON encoders (`WitnessRecord`, `HostedMmrFrontier`,
    /// `HostedRecoveryEvent`, `CutLine`, `HostedWitnessBenchReport`).
    #[test]
    fn part_58993_wide_u64_fields_never_wrap_negative() {
        let wide = (i64::MAX as u64) + 1;

        // 1. WitnessRecord::to_json + from_json round-trip
        let payload = JsonValue::obj(vec![("method", JsonValue::str_val("workspace.edit"))]);
        let rec_hash = WitnessRecord::compute_hash(
            wide,
            "0",
            "op-wide-58993",
            "agent/a",
            WitnessKind::OpCommit,
            &payload,
        );
        let rec = WitnessRecord {
            seq: wide,
            prev_hash: "0".into(),
            op_id: "op-wide-58993".into(),
            principal: "agent/a".into(),
            kind: WitnessKind::OpCommit,
            payload,
            record_hash: rec_hash,
        };
        let rec_json = rec.to_json();
        assert_eq!(
            rec_json.get("seq").and_then(JsonValue::as_u64),
            Some(wide),
            "WitnessRecord seq must not wrap negative: {rec_json:?}"
        );
        let parsed_rec = WitnessRecord::from_json(&rec_json).unwrap();
        assert_eq!(parsed_rec.seq, wide);

        // 2. HostedMmrFrontier::to_json + from_bytes round-trip (stream_id & leaf_count)
        let frontier_empty = HostedMmrFrontier::empty(wide);
        let frontier_raw = format!("{}\n", frontier_empty.to_json().to_canonical_string());
        let (parsed_frontier, pub_digest) =
            HostedMmrFrontier::from_bytes(frontier_raw.as_bytes()).unwrap();
        assert_eq!(parsed_frontier.stream_id, wide);
        assert_eq!(pub_digest, None);

        let mut frontier_wide_leaf = frontier_empty;
        frontier_wide_leaf.leaf_count = wide + 5;
        let frontier_json = frontier_wide_leaf.to_json();
        assert_eq!(
            frontier_json.get("stream_id").and_then(JsonValue::as_u64),
            Some(wide)
        );
        assert_eq!(
            frontier_json.get("leaf_count").and_then(JsonValue::as_u64),
            Some(wide + 5)
        );

        // 3. HostedRecoveryEvent::to_json
        let ev = HostedRecoveryEvent {
            kind: "torn_tail_cut".into(),
            at_seq: wide,
            detail: "wide".into(),
        };
        assert_eq!(
            ev.to_json().get("at_seq").and_then(JsonValue::as_u64),
            Some(wide)
        );

        // 4. CutLine::to_json and CutLine::copy sidecar JSON
        let cut = CutLine {
            log: "witness.log".into(),
            offset: wide,
            bytes: wide + 7,
            blake3: "blake3:00".into(),
            copied: true,
            recorded: false,
        };
        let cut_json = cut.to_json();
        assert_eq!(
            cut_json.get("offset").and_then(JsonValue::as_u64),
            Some(wide)
        );
        assert_eq!(
            cut_json.get("bytes").and_then(JsonValue::as_u64),
            Some(wide + 7)
        );

        if let Ok(wide_usize) = usize::try_from(wide) {
            let root = short_test_dir("w58993");
            if root.exists() {
                fs::remove_dir_all(&root).unwrap();
            }
            let jail = ProfileJail::open(&root).unwrap();
            let copied = CutLine::copy(&jail, "witness.log", wide_usize, b"torn");
            assert!(copied.copied);
            let side_raw =
                fs::read_to_string(jail.resolve_rel("witness.log.cut").unwrap()).unwrap();
            let last_line = side_raw
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap();
            let parsed_cut = parse_json(last_line).unwrap();
            assert_eq!(
                parsed_cut.get("offset").and_then(JsonValue::as_u64),
                Some(wide),
                "CutLine::copy sidecar offset must not wrap negative: {parsed_cut:?}"
            );
            fs::remove_dir_all(&root).unwrap();
        }

        // 5. HostedWitnessBenchReport::to_json
        let wide_slot = usize::try_from(wide + 11).unwrap_or(172);
        let bench = HostedWitnessBenchReport {
            samples: wide,
            batch_size: wide + 1,
            flush_interval_ms: wide + 2,
            durability_barriers: wide + 3,
            elapsed_us: wide + 4,
            p50_us: wide + 5,
            p95_us: wide + 6,
            p99_us: wide + 7,
            max_us: wide + 8,
            throughput_ops_s: wide + 9,
            leaf_count: wide + 10,
            slot_bytes: wide_slot,
            mmr_root: "blake3:00".into(),
            frontier_hash: "blake3:00".into(),
            embedding: "Hosted",
            linux_ratio_claimed: false,
        };
        let bench_json = bench.to_json();
        for (field, expected) in [
            ("samples", wide),
            ("batch_size", wide + 1),
            ("flush_interval_ms", wide + 2),
            ("durability_barriers", wide + 3),
            ("elapsed_us", wide + 4),
            ("p50_us", wide + 5),
            ("p95_us", wide + 6),
            ("p99_us", wide + 7),
            ("max_us", wide + 8),
            ("throughput_ops_s", wide + 9),
            ("leaf_count", wide + 10),
            ("slot_bytes", wide_slot as u64),
        ] {
            assert_eq!(
                bench_json.get(field).and_then(JsonValue::as_u64),
                Some(expected),
                "HostedWitnessBenchReport::{field} must not wrap negative"
            );
        }
    }

    /// Stranger audit Part 2 (Finding 9): after a failed `HostedCommitSlot::persist` Sync
    /// (which may clear the dirty bit on `slot1`, leaving old `gen=0` on disk after a power cut),
    /// reopening `open_with_mmr` must rewrite and re-sync the active commit slot so a
    /// subsequent append tearing `slot0` cannot brick the log with `ChainTampered`.
    #[test]
    fn stranger_p2_mmr_failed_slot_sync_reopen_must_resync_active_slot() {
        use DiskStep::{Sync, Write};
        use std::sync::{Arc, Mutex};

        let (root, jail) = profile("stranger-p2-slotsync");
        let open = || HostedWitness::open_with_mmr(&jail, "mmr.log", 77);
        let mut log = open().unwrap();
        let slot1_path = log.commit_slot_path(1);
        let slot1_genesis = fs::read(&slot1_path).unwrap();

        // Fail the 3rd Sync in append_batch_sync_with_mmr (Sync #1 = log, Sync #2 = frontier,
        // Sync #3 = slot1.persist). Write succeeds in page cache, Sync fails -> OutcomeUnknown.
        fail_after(2, &[Sync]);
        let err = add(&mut log, "first-unflushed-slot").unwrap_err();
        let hit = all_failed();
        fail(&[]);
        assert!(hit, "expected to hit Sync #3 in HostedCommitSlot::persist");
        assert!(matches!(err, PlaneError::OutcomeUnknown(_)), "got {err:?}");
        drop(log);

        // Reopen must rewrite + re-sync BOTH log tail AND active commit slot (at least 2 Syncs).
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_c = Arc::clone(&seen);
        let mut reopened = None;
        watch(
            move |step| seen_c.lock().unwrap().push(step),
            || {
                reopened = Some(open().unwrap());
            },
        );
        let mut reopened = reopened.unwrap();
        let steps = seen.lock().unwrap().clone();
        let sync_count = steps.iter().filter(|s| **s == Sync).count();
        if sync_count < 2 {
            // Reopen never re-synced slot1! Next append sees gen=1 in page cache and writes
            // to slot0 (tearing slot0 on power cut), while the power cut loses the unflushed
            // slot1 page (reverting slot1 to genesis bytes on disk).
            fail_after(2, &[Write]);
            drop(add(&mut reopened, "second-tears-slot0"));
            fail(&[]);
            drop(reopened);
            fs::write(&slot1_path, &slot1_genesis).unwrap();
            let after_cut = open();
            fs::remove_dir_all(&root).unwrap();
            panic!(
                "reopen after failed slot Sync only did {steps:?} (never re-synced slot1); losing unflushed slot1 + tearing slot0 bricked log: {after_cut:?}"
            );
        }
        fs::remove_dir_all(&root).unwrap();
    }

    /// Stranger audit Part 2 (Finding 10): a crash/write failure while `open_with_mmr` is
    /// creating initial genesis sidecars (`.mmr.frontier`, `.mmr.commit.0`, `.mmr.commit.1`)
    /// on a brand-new empty log must not permanently brick subsequent opens with `ChainTampered`.
    #[test]
    fn stranger_p2_mmr_genesis_init_crash_must_not_brick_empty_log() {
        use DiskStep::Write;

        let (root, jail) = profile("stranger-p2-genesis-crash");
        // Write #0 = settle_end(mmr.log), Write #1 = .mmr.frontier, Write #2 = .mmr.commit.0.
        // Fail during Write #2 so .mmr.frontier exists and .mmr.commit.1 was never created.
        fail_after(2, &[Write]);
        let err = HostedWitness::open_with_mmr(&jail, "mmr.log", 77).unwrap_err();
        let hit = all_failed();
        fail(&[]);
        assert!(hit, "expected failure while writing .mmr.commit.0");
        assert!(matches!(err, PlaneError::OutcomeUnknown(_)), "got {err:?}");

        let reopen = HostedWitness::open_with_mmr(&jail, "mmr.log", 77);
        fs::remove_dir_all(&root).unwrap();
        assert!(
            reopen.is_ok(),
            "crash during genesis MMR sidecar creation permanently bricked empty log: {reopen:?}"
        );
    }

    /// Every open of `witness.log` and its sidecars — both at startup (including
    /// nested ancestor symlinks, plain logs, and MMR logs with missing sidecars)
    /// and after startup (`must_reload`, `open_for_append`, `settle_end`, `CutLine::copy`,
    /// MMR append/predecessor/peer persist, `append_recovery_event`, and importer
    /// `witness_has_torn_tail`) — refuses symlinks and returns without waiting on a FIFO.
    #[test]
    fn fos_sta01_post_open_witness_and_sidecar_opens_refuse_symlinks_and_fifos() {
        use std::os::unix::fs::symlink;
        use std::process::Command;
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        fn mkfifo(path: &Path) {
            let status = Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("spawn mkfifo");
            assert!(status.success(), "mkfifo failed for {}", path.display());
        }

        fn run_bounded<T: Send + 'static>(
            label: &str,
            f: impl FnOnce() -> T + Send + 'static,
        ) -> T {
            let (tx, rx) = mpsc::channel();
            let handle = thread::spawn(move || {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "receiver may already have timed out if the call blocked"
                )]
                let _ = tx.send(f());
            });
            let out = rx
                .recv_timeout(Duration::from_secs(30))
                .unwrap_or_else(|_| panic!("{label} blocked on FIFO"));
            handle.join().expect("bounded helper thread panicked");
            out
        }

        // 1. Post-open `must_reload`, `open_for_append`, `settle_end`, and `CutLine::copy`.
        {
            let (root, jail) = profile("post-open-plain");
            let mut log = HostedWitness::open(&jail, "witness.log").unwrap();
            add(&mut log, "plain-1").unwrap();
            let log_path = root.join("witness.log");
            let real_copy = root.join("real-witness.log");
            let orig_bytes = fs::read(&log_path).unwrap();
            fs::rename(&log_path, &real_copy).unwrap();
            symlink("real-witness.log", &log_path).unwrap();

            assert!(
                matches!(log.must_reload(), Err(PlaneError::LivePathForbidden(_))),
                "must_reload must refuse post-open symlink"
            );
            assert!(
                matches!(
                    add(&mut log, "plain-sym"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "open_for_append must refuse post-open symlink"
            );
            assert_eq!(
                fs::read(&real_copy).unwrap(),
                orig_bytes,
                "symlink target must remain untouched"
            );

            let settle_err = settle_end(&log_path, orig_bytes.len() as u64, &orig_bytes)
                .expect_err("settle_end must refuse symlink");
            assert!(
                crate::workflow::is_symlink_error(&settle_err),
                "expected symlink error from settle_end, got {settle_err:?}"
            );
            assert_eq!(fs::read(real_copy).unwrap(), orig_bytes);

            let cut_target = root.join("real-cut");
            fs::write(&cut_target, b"keep").unwrap();
            symlink("real-cut", root.join("witness.log.cut")).unwrap();
            let cut = CutLine::copy(&jail, "witness.log", 0, b"partial");
            assert!(!cut.copied, "CutLine::copy must refuse symlink sidecar");
            assert_eq!(fs::read(cut_target).unwrap(), b"keep");

            // Swap `witness.log` to a FIFO: none of `must_reload`, `append`, or `settle_end` may block.
            fs::remove_file(&log_path).unwrap();
            mkfifo(&log_path);
            let fifo_settle = log_path;
            let settle_fifo_res = run_bounded("settle_end on FIFO", move || {
                settle_end(&fifo_settle, 0, b"")
            });
            assert!(settle_fifo_res.is_err(), "settle_end must refuse FIFO");

            let log = run_bounded("must_reload and append on FIFO", move || {
                assert!(
                    matches!(log.must_reload(), Err(PlaneError::InvalidInput(_))),
                    "must_reload must refuse FIFO without blocking"
                );
                assert!(
                    matches!(
                        add(&mut log, "plain-fifo"),
                        Err(PlaneError::InvalidInput(_))
                    ),
                    "open_for_append must refuse FIFO without blocking"
                );
                log
            });
            drop(log);
            fs::remove_dir_all(root).unwrap();
        }

        // 2. Post-open MMR append (log, predecessor slot, target peer slot in `persist`)
        //    and `append_recovery_event` on symlinks and FIFOs.
        {
            let (root, jail) = profile("post-open-mmr");
            let mut mmr = HostedWitness::open_with_mmr(&jail, "mmr.log", 11).unwrap();
            let (_, sample_slot) = mmr
                .append_sync_with_mmr(
                    "mmr-1",
                    "a",
                    WitnessKind::SessionEvent,
                    JsonValue::obj(vec![("event", JsonValue::str_val("situation.read"))]),
                )
                .unwrap();

            // (a) Post-open symlink on `mmr.log`.
            let mmr_path = root.join("mmr.log");
            let real_mmr = root.join("real-mmr.log");
            let orig_mmr = fs::read(&mmr_path).unwrap();
            fs::rename(&mmr_path, &real_mmr).unwrap();
            symlink("real-mmr.log", &mmr_path).unwrap();
            assert!(
                matches!(
                    add(&mut mmr, "mmr-sym-log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "MMR append must refuse post-open symlink on log"
            );
            assert_eq!(fs::read(&real_mmr).unwrap(), orig_mmr);
            fs::remove_file(&mmr_path).unwrap();
            fs::rename(real_mmr, mmr_path).unwrap();

            // (b) Post-open symlink on predecessor commit slot (commit.1).
            let prev_slot_path = mmr.commit_slot_path(1);
            let real_prev = root.join("real-slot-1");
            let orig_prev = fs::read(&prev_slot_path).unwrap();
            fs::rename(&prev_slot_path, &real_prev).unwrap();
            symlink("real-slot-1", &prev_slot_path).unwrap();
            assert!(
                matches!(
                    add(&mut mmr, "mmr-sym-prev-slot"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "MMR append must refuse post-open symlink on predecessor slot"
            );
            assert_eq!(fs::read(&real_prev).unwrap(), orig_prev);
            fs::remove_file(&prev_slot_path).unwrap();
            fs::rename(real_prev, prev_slot_path).unwrap();

            // (c) Post-open symlink and FIFO on target peer commit slot (`persist`).
            let peer_slot_path = mmr.commit_slot_path(0);
            let real_peer = root.join("real-slot-0");
            let orig_peer = fs::read(&peer_slot_path).unwrap();
            fs::rename(&peer_slot_path, &real_peer).unwrap();
            symlink("real-slot-0", &peer_slot_path).unwrap();
            assert!(
                matches!(
                    add(&mut mmr, "mmr-sym-peer-slot"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "HostedCommitSlot::persist must refuse post-open symlink on peer slot"
            );
            assert_eq!(
                fs::read(real_peer).unwrap(),
                orig_peer,
                "peer symlink target must remain untouched"
            );
            fs::remove_file(&peer_slot_path).unwrap();
            mkfifo(&peer_slot_path);
            let fifo_peer = peer_slot_path;
            let persist_fifo = run_bounded("HostedCommitSlot::persist on FIFO", move || {
                sample_slot.persist(&fifo_peer)
            });
            assert!(
                matches!(persist_fifo, Err(PlaneError::InvalidInput(_))),
                "HostedCommitSlot::persist must refuse FIFO without blocking: {persist_fifo:?}"
            );

            // (d) `append_recovery_event` refuses symlink and FIFO without blocking.
            let rec_path = root.join("mmr.log.mmr.recovery");
            let rec_target = root.join("real-recovery");
            fs::write(&rec_target, b"keep-rec").unwrap();
            symlink("real-recovery", &rec_path).unwrap();
            let ev = HostedRecoveryEvent {
                kind: "torn_tail_discarded".into(),
                at_seq: 1,
                detail: "test".into(),
            };
            assert!(
                matches!(
                    HostedWitness::append_recovery_event(&rec_path, &ev),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "append_recovery_event must refuse symlink"
            );
            assert_eq!(fs::read(rec_target).unwrap(), b"keep-rec");
            fs::remove_file(&rec_path).unwrap();
            mkfifo(&rec_path);
            let rec_fifo = rec_path;
            let rec_fifo_res = run_bounded("append_recovery_event on FIFO", move || {
                HostedWitness::append_recovery_event(&rec_fifo, &ev)
            });
            assert!(
                matches!(rec_fifo_res, Err(PlaneError::InvalidInput(_))),
                "append_recovery_event must refuse FIFO without blocking: {rec_fifo_res:?}"
            );

            fs::remove_dir_all(root).unwrap();
        }

        // 3. Importer `witness_has_torn_tail`: missing, clean, torn, in-profile symlink, and FIFO.
        {
            let (root, jail) = profile("torn-tail-helper");
            assert!(!crate::migration::witness_has_torn_tail(&jail).unwrap());
            let log_path = root.join("witness.log");
            fs::write(&log_path, b"{\"seq\":1}\n").unwrap();
            assert!(!crate::migration::witness_has_torn_tail(&jail).unwrap());
            fs::write(&log_path, b"{\"seq\":1}").unwrap();
            assert!(crate::migration::witness_has_torn_tail(&jail).unwrap());

            fs::rename(&log_path, root.join("real-torn.log")).unwrap();
            symlink("real-torn.log", &log_path).unwrap();
            assert!(
                matches!(
                    crate::migration::witness_has_torn_tail(&jail),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "witness_has_torn_tail must refuse in-profile symlink"
            );

            fs::remove_file(&log_path).unwrap();
            mkfifo(&log_path);
            let root_fifo = root.clone();
            let fifo_res = run_bounded("witness_has_torn_tail on FIFO", move || {
                let jail_fifo = ProfileJail::open(&root_fifo).unwrap();
                crate::migration::witness_has_torn_tail(&jail_fifo)
            });
            assert!(
                matches!(fifo_res, Err(PlaneError::InvalidInput(_))),
                "witness_has_torn_tail must refuse FIFO without blocking: {fifo_res:?}"
            );
            fs::remove_dir_all(root).unwrap();
        }

        // 4. Nested ancestor symlink (`sub/witness.log`), plain log symlink, and MMR
        //    `witness.log` symlink when a sidecar is missing.
        {
            let (root, jail) = profile("ancestor-and-missing-sidecar");
            let real_dir = root.join("real-sub");
            fs::create_dir(&real_dir).unwrap();
            fs::write(real_dir.join("witness.log"), b"").unwrap();
            symlink("real-sub", root.join("sub")).unwrap();
            assert!(
                matches!(
                    HostedWitness::open(&jail, "sub/witness.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "open must refuse symlinked ancestor component"
            );
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "sub/witness.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "verify_and_read_all must refuse symlinked ancestor component"
            );

            // Plain non-MMR log symlink.
            let plain_real = root.join("real-plain.log");
            fs::write(plain_real, b"").unwrap();
            symlink("real-plain.log", root.join("plain.log")).unwrap();
            assert!(
                matches!(
                    HostedWitness::open(&jail, "plain.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "open must refuse plain log symlink"
            );
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "plain.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "verify_and_read_all must refuse plain log symlink"
            );

            // MMR `witness.log` symlink with one sidecar missing must still fail as
            // `LivePathForbidden` (proving `inspect_witness_regular_path` runs before
            // the missing-sidecar shortcut).
            let mut mmr = HostedWitness::open_with_mmr(&jail, "mmr2.log", 22).unwrap();
            add(&mut mmr, "mmr2-1").unwrap();
            drop(mmr);
            let mmr2_path = root.join("mmr2.log");
            fs::rename(&mmr2_path, root.join("real-mmr2.log")).unwrap();
            symlink("real-mmr2.log", mmr2_path).unwrap();
            fs::remove_file(root.join("mmr2.log.mmr.commit.1")).unwrap();
            assert!(
                matches!(
                    HostedWitness::open(&jail, "mmr2.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "MMR log symlink with missing sidecar must still return LivePathForbidden"
            );
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "mmr2.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "verify_and_read_all on MMR log symlink with missing sidecar must return LivePathForbidden"
            );

            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn fos_59528_short_test_dir_ignores_long_tmpdir_and_tag() {
        let long_tmp = PathBuf::from(format!("/tmp/{}", "a".repeat(120)));
        let long_tag = "fos_vcejd_planted_mistakes_turn_table_red_extra_long_tag_name";
        let chosen = short_test_dir_in(&long_tmp, long_tag);
        assert!(
            chosen.starts_with("/tmp"),
            "long TMPDIR must fall back to /tmp: {}",
            chosen.display()
        );
        assert!(
            !chosen.starts_with(&long_tmp),
            "must not place socket dir inside oversized TMPDIR: {}",
            chosen.display()
        );
        check_profile_socket_paths(&chosen).expect("chosen short test dir must fit sun_path");

        let forbidden_tmp = PathBuf::from("/var/run/fos-forbidden-tmpdir");
        let chosen_non_live = short_test_dir_in(&forbidden_tmp, "ok");
        assert!(
            chosen_non_live.starts_with("/tmp"),
            "forbidden TMPDIR must fall back to /tmp: {}",
            chosen_non_live.display()
        );
        check_profile_socket_paths(&chosen_non_live).expect("fallback dir must fit sun_path");
    }

    #[test]
    fn fos_59528_check_profile_socket_paths_exact_and_one_over() {
        let base = short_test_dir("bnd");
        fs::create_dir_all(&base).unwrap();
        let canon_base = fs::canonicalize(&base).unwrap();
        let suffix_len = 1 + PROFILE_LONGEST_SOCKET_NAME.len();
        let prefix_len = canon_base.as_os_str().as_bytes().len() + 1;
        assert!(
            UNIX_SOCKET_PATH_MAX_BYTES > prefix_len + suffix_len,
            "base dir {} too long for boundary test",
            canon_base.display()
        );
        let exact_leaf_len = UNIX_SOCKET_PATH_MAX_BYTES - prefix_len - suffix_len;
        let exact_dir = canon_base.join("e".repeat(exact_leaf_len));
        let over_dir = canon_base.join("o".repeat(exact_leaf_len + 1));

        assert_eq!(
            exact_dir
                .join(PROFILE_LONGEST_SOCKET_NAME)
                .as_os_str()
                .as_bytes()
                .len(),
            UNIX_SOCKET_PATH_MAX_BYTES
        );
        assert_eq!(
            over_dir
                .join(PROFILE_LONGEST_SOCKET_NAME)
                .as_os_str()
                .as_bytes()
                .len(),
            UNIX_SOCKET_PATH_MAX_BYTES + 1
        );

        check_profile_socket_paths(&exact_dir).expect("exact-fit profile must be accepted");
        let err = check_profile_socket_paths(&over_dir)
            .expect_err("profile 1 byte over limit must be refused");
        match &err {
            PlaneError::SocketPathTooLong { path, len, limit } => {
                assert!(path.ends_with(PROFILE_LONGEST_SOCKET_NAME), "{path}");
                assert_eq!(*len, UNIX_SOCKET_PATH_MAX_BYTES + 1);
                assert_eq!(*limit, UNIX_SOCKET_PATH_MAX_BYTES);
            }
            other => panic!("expected SocketPathTooLong, got {other:?}"),
        }
        let msg = err.to_string();
        assert!(msg.contains(PROFILE_LONGEST_SOCKET_NAME), "{msg}");
        assert!(
            msg.contains(&(UNIX_SOCKET_PATH_MAX_BYTES + 1).to_string()),
            "{msg}"
        );
        assert!(
            msg.contains(&UNIX_SOCKET_PATH_MAX_BYTES.to_string()),
            "{msg}"
        );
        assert!(msg.contains("shorter"), "{msg}");
        assert!(!exact_dir.exists(), "check must not create exact_dir");
        assert!(!over_dir.exists(), "check must not create over_dir");
        // Dynamic per-service worker sockets (`s{region_id}.sock`) still fit through region
        // 99_999 (11 bytes == `broker.sock`) and are rejected individually from 100_000 onward.
        check_unix_socket_path(&exact_dir.join("s99999.sock"))
            .expect("s99999.sock fits exact broker.sock profile");
        assert!(matches!(
            check_unix_socket_path(&exact_dir.join("s100000.sock")),
            Err(PlaneError::SocketPathTooLong { len, limit, .. })
                if len == UNIX_SOCKET_PATH_MAX_BYTES + 1 && limit == UNIX_SOCKET_PATH_MAX_BYTES
        ));
        fs::remove_dir_all(&base).unwrap();
    }

    /// Mail #59907: server-made operation names carry 16 OS random bytes (`h<32 lowercase hex>`),
    /// never scan the log or hash an ordinal, reject 16-hex suffixes, and refuse cleanly when
    /// the OS random source fails.
    #[test]
    fn fos_59907_server_op_ids_are_random_32hex_unique_and_not_ordinal_hashes() {
        let prefix = "op-edit-";
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..200 {
            let name = next_server_op_id(prefix).expect("os_random server op_id");
            let suffix = name
                .strip_prefix(prefix)
                .expect("server op_id keeps its prefix");
            assert!(
                is_server_hex_suffix(suffix),
                "expected h<32 lowercase hex>, got `{name}`"
            );
            assert!(
                seen.insert(name.clone()),
                "duplicate random server op_id `{name}` in 200 draws"
            );
        }
        assert_eq!(seen.len(), 200);

        for n in 0u64..=1000 {
            for input in [
                format!("FOS-SERVER-OP-V1\0{prefix}\0{n}"),
                format!("{prefix}\0{n}"),
                format!("{prefix}{n}"),
            ] {
                let digest = blake3_hex(input.as_bytes());
                let hex = digest.strip_prefix("blake3:").unwrap_or(&digest);
                for len in [16usize, 32] {
                    let guessed = format!("{prefix}h{}", &hex[..len]);
                    assert!(
                        !seen.contains(&guessed),
                        "random op_id matched ordinal hash `{guessed}` for n={n}"
                    );
                }
            }
        }

        assert!(is_server_hex_suffix("h0123456789abcdef0123456789abcdef"));
        for bad in [
            "h0123456789abcdef",
            "h0123456789abcdef0123456789abcde",
            "h0123456789abcdef0123456789abcdef0",
            "h0123456789ABCDEF0123456789abcdef",
            "h0123456789abcdef0123456789abcdeg",
            "0123456789abcdef0123456789abcdef",
        ] {
            assert!(
                !is_server_hex_suffix(bad),
                "`{bad}` must not pass is_server_hex_suffix"
            );
        }

        let err = next_server_op_id_with(prefix, || Err("no_randomness")).unwrap_err();
        assert!(
            matches!(&err, PlaneError::ChangesRefused(msg) if msg.contains("no_randomness")),
            "expected ChangesRefused on RNG failure, got {err:?}"
        );
    }

    #[test]
    fn fos_s37n_session_op_ids_are_single_use_while_legacy_duplicates_remain_readable() {
        let (root, jail) = profile("sess-op-id");
        let renew_payload = |sid: &str, exp: u64| {
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("session.renew")),
                ("session_id", JsonValue::str_val(sid)),
                ("issued_at_ms", JsonValue::from(10_000_u64)),
                ("expires_ms", JsonValue::from(exp)),
            ])
        };
        let end_payload = |sid: &str| {
            JsonValue::obj(vec![
                ("event", JsonValue::str_val("session.end")),
                ("session_id", JsonValue::str_val(sid)),
            ])
        };
        let lease_intent = JsonValue::obj(vec![
            ("method", JsonValue::str_val("lease.acquire")),
            ("path", JsonValue::str_val("src/a")),
        ]);

        let mut log = HostedWitness::open(&jail, "w.log").unwrap();
        let r1 = log
            .append(
                "op-ren-1",
                "ann",
                WitnessKind::SessionEvent,
                renew_payload("sess_1", 90_000),
            )
            .unwrap();
        let e1 = log
            .append(
                "op-end-1",
                "ann",
                WitnessKind::SessionEvent,
                end_payload("sess_2"),
            )
            .unwrap();
        log.append(
            "op-lease-1",
            "ann",
            WitnessKind::OpIntent,
            lease_intent.clone(),
        )
        .unwrap();
        assert_eq!(log.session_op("op-ren-1").map(|r| r.seq), Some(r1.seq));
        assert_eq!(log.session_op("op-end-1").map(|r| r.seq), Some(e1.seq));
        assert!(log.session_op("op-lease-1").is_none());

        let before = log.head_seq();
        // Reusing a recorded `session.renew` or `session.end` op_id for any principal or
        // method (including repeating it in the log) fails closed with OperationTaken.
        for (op_id, who, kind, payload) in [
            (
                "op-ren-1",
                "bob",
                WitnessKind::SessionEvent,
                renew_payload("sess_3", 95_000),
            ),
            (
                "op-ren-1",
                "ann",
                WitnessKind::SessionEvent,
                renew_payload("sess_1", 95_000),
            ),
            (
                "op-ren-1",
                "ann",
                WitnessKind::SessionEvent,
                end_payload("sess_1"),
            ),
            (
                "op-ren-1",
                "ann",
                WitnessKind::OpIntent,
                lease_intent.clone(),
            ),
            (
                "op-end-1",
                "bob",
                WitnessKind::SessionEvent,
                end_payload("sess_3"),
            ),
            (
                "op-end-1",
                "ann",
                WitnessKind::OpIntent,
                lease_intent.clone(),
            ),
            (
                "op-lease-1",
                "ann",
                WitnessKind::SessionEvent,
                renew_payload("sess_1", 95_000),
            ),
            (
                "op-lease-1",
                "ann",
                WitnessKind::SessionEvent,
                end_payload("sess_1"),
            ),
        ] {
            assert!(
                matches!(
                    log.append(op_id, who, kind, payload),
                    Err(PlaneError::OperationTaken(_))
                ),
                "reuse of `{op_id}` by `{who}` ({kind:?}) must fail with OperationTaken"
            );
        }
        assert_eq!(log.head_seq(), before);

        // Same-batch reuse is refused on both plain and MMR-enabled logs.
        let mut mmr_log = HostedWitness::open_with_mmr(&jail, "mmr.log", 91).unwrap();
        for target in [&mut log, &mut mmr_log] {
            let head = target.head_seq();
            assert!(matches!(
                target.append_batch(&[
                    (
                        "op-batch-1".into(),
                        "ann".into(),
                        WitnessKind::SessionEvent,
                        renew_payload("sess_1", 95_000),
                    ),
                    (
                        "op-batch-1".into(),
                        "ann".into(),
                        WitnessKind::SessionEvent,
                        renew_payload("sess_1", 99_000),
                    ),
                ]),
                Err(PlaneError::OperationTaken(_))
            ));
            assert!(matches!(
                target.append_batch(&[
                    (
                        "op-batch-2".into(),
                        "ann".into(),
                        WitnessKind::SessionEvent,
                        end_payload("sess_1"),
                    ),
                    (
                        "op-batch-2".into(),
                        "ann".into(),
                        WitnessKind::OpIntent,
                        lease_intent.clone(),
                    ),
                ]),
                Err(PlaneError::OperationTaken(_))
            ));
            assert_eq!(target.head_seq(), head);
        }

        // Legacy logs that already contain a duplicated `session.renew`/`session.end` op_id
        // remain readable on open, while new appends reusing that op_id are still refused.
        let legacy_path = jail.resolve_rel("legacy-dup.log").unwrap();
        let mut prev = GENESIS_HASH.to_string();
        let mut raw = String::new();
        for (idx, (op_id, who, kind, payload)) in [
            (
                "op-dup",
                "ann",
                WitnessKind::SessionEvent,
                renew_payload("sess_1", 90_000),
            ),
            (
                "op-dup",
                "bob",
                WitnessKind::SessionEvent,
                renew_payload("sess_2", 91_000),
            ),
            (
                "op-dup-end",
                "ann",
                WitnessKind::SessionEvent,
                end_payload("sess_1"),
            ),
            (
                "op-dup-end",
                "bob",
                WitnessKind::OpIntent,
                lease_intent.clone(),
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let seq = (idx + 1) as u64;
            let hash = WitnessRecord::compute_hash(seq, &prev, op_id, who, kind, &payload);
            let rec = WitnessRecord {
                seq,
                prev_hash: prev,
                op_id: op_id.into(),
                principal: who.into(),
                kind,
                payload,
                record_hash: hash.clone(),
            };
            raw.push_str(&rec.to_json().to_canonical_string());
            raw.push('\n');
            prev = hash;
        }
        fs::write(&legacy_path, raw).unwrap();

        let mut legacy = HostedWitness::open(&jail, "legacy-dup.log")
            .expect("legacy log with duplicate session op_ids must remain readable");
        assert_eq!(legacy.records().len(), 4);
        assert_eq!(legacy.session_op("op-dup").map(|r| r.seq), Some(1));
        assert_eq!(legacy.session_op("op-dup-end").map(|r| r.seq), Some(3));
        assert!(matches!(
            legacy.append("op-dup", "carol", WitnessKind::OpIntent, lease_intent),
            Err(PlaneError::OperationTaken(_))
        ));

        fs::remove_dir_all(&root).unwrap();
    }
}
