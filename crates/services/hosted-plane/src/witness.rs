//! Isolated profile jail and durable append-only BLAKE3 hash-chained Witness log
//! for `HST.02` G1 (`fos-b327`, `fos-go0s`, `FOS-INV-15`, `FOS-INV-16`).

use crate::json::{JsonValue, parse_json};
use depotd::blake3_hex;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

pub const GENESIS_HASH: &str =
    "blake3:0000000000000000000000000000000000000000000000000000000000000000";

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
    Depot(String),
    Io(String),
}

impl std::fmt::Display for PlaneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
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

    fn validate_root_path(root: &Path) -> Result<(), PlaneError> {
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
            fs::create_dir_all(root).map_err(|e| PlaneError::Io(e.to_string()))?;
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
    fn compute_hash(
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
        blake3_hex(preimage.as_bytes())
    }

    pub fn to_json(&self) -> JsonValue {
        JsonValue::obj(vec![
            ("seq", JsonValue::Int(self.seq as i64)),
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

/// Append-only, hash-chained on-disk Witness log strictly confined to `ProfileJail`.
#[derive(Clone, Debug)]
pub struct HostedWitness {
    log_path: PathBuf,
    head_seq: u64,
    head_hash: String,
    records: Vec<WitnessRecord>,
}

impl HostedWitness {
    pub fn open(jail: &ProfileJail, filename: &str) -> Result<Self, PlaneError> {
        let log_path = jail.resolve_rel(filename)?;
        let records = Self::verify_path(&log_path)?;
        let (head_seq, head_hash) = match records.last() {
            Some(last) => (last.seq, last.record_hash.clone()),
            None => (0, GENESIS_HASH.to_string()),
        };
        Ok(Self {
            log_path,
            head_seq,
            head_hash,
            records,
        })
    }

    pub fn verify_and_read_all(
        jail: &ProfileJail,
        filename: &str,
    ) -> Result<Vec<WitnessRecord>, PlaneError> {
        let log_path = jail.resolve_rel(filename)?;
        Self::verify_path(&log_path)
    }

    fn verify_path(log_path: &Path) -> Result<Vec<WitnessRecord>, PlaneError> {
        let raw = match fs::read_to_string(log_path) {
            Ok(s) => s,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        };
        if raw.is_empty() {
            return Ok(Vec::new());
        }
        let Some(body) = raw.strip_suffix('\n') else {
            return Err(PlaneError::ChainTampered(
                "unterminated trailing witness record".into(),
            ));
        };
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
                    "sequence gap at line {}: expected {}, got {}",
                    line_idx + 1,
                    expected_seq,
                    rec.seq
                )));
            }
            if rec.prev_hash != expected_prev {
                return Err(PlaneError::ChainTampered(format!(
                    "broken prev_hash chain at seq {}: expected {}, got {}",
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

    pub fn append(
        &mut self,
        op_id: &str,
        principal: &str,
        kind: WitnessKind,
        payload: JsonValue,
    ) -> Result<WitnessRecord, PlaneError> {
        if op_id.is_empty()
            || principal.is_empty()
            || op_id.contains('\0')
            || principal.contains('\0')
        {
            return Err(PlaneError::InvalidInput(
                "op_id and principal must be non-empty and NUL-free".into(),
            ));
        }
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
        let created = !self.log_path.exists();
        {
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .mode(0o600)
                .open(&self.log_path)
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            file.write_all(line.as_bytes())
                .map_err(|e| PlaneError::Io(e.to_string()))?;
            file.sync_all().map_err(|e| PlaneError::Io(e.to_string()))?;
        }
        if created
            && let Some(parent) = self.log_path.parent()
            && let Ok(dir) = File::open(parent)
        {
            let _ = dir.sync_all();
        }
        self.head_seq = seq;
        self.head_hash = rec.record_hash.clone();
        self.records.push(rec.clone());
        Ok(rec)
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

    pub fn log_path(&self) -> &Path {
        &self.log_path
    }
}
