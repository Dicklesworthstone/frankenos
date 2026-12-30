//! `REL.05 G2` (`fos-v8ia7`: `fos-bmkt`, `fos-3yqs`, `fos-znsu`):
//! `fos doctor` demonstrably read-only diagnostic engine with registered
//! three-state checks (`Passed | Failed | DidNotRun`), seeded-fault + missing-
//! repair-prerequisite diagnosis, and an instrumented zero-write observer that
//! fails immediately on any attempted write (`§31.4`, `FOS-INV-14/15/19/22/23`).

#![forbid(unsafe_code)]

use crate::atlas::HostedAtlas;
use crate::bus::Replay;
use crate::crash::{CRASH_PARTITION_FILE, CRASH_STORE_FILE, verify_crash_store_bytes};
use crate::identity::{HOSTED_IDENTITY_HOST_ID, IdentityReplay};
use crate::json::{JsonValue, parse_json};
use crate::secrets::{
    CUSTODY_FILE, CustodyDiskVerdict, CustodyEntryKind, CustodyReader, PENDING_FILE,
    inspect_custody_files,
};
use crate::witness::{
    HostedWitness, MmrSidecarBytes, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    verify_witness_bytes,
};
use crate::workflow::{RegularReadError, read_regular_file};
use depotd::{VerifiedDepotJournals, blake3_hex};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

const VAULT_WITNESS_FILE: &str = "secrets-witness.log";
const IDENTITY_WITNESS_FILE: &str = "identity-witness.log";
const DEPOT_PIN_WAL_FILE: &str = "depot/pin_wal.log";
const DEPOT_ROOTS_FILE: &str = "depot/roots.log";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckStatus {
    Passed,
    Failed,
    DidNotRun,
}

impl CheckStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::DidNotRun => "did-not-run",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckFinding {
    pub check_id: String,
    pub invariant: String,
    pub status: CheckStatus,
    pub severity: String,
    pub detail: String,
    pub repair_action: Option<String>,
    pub missing_prerequisites: Vec<String>,
}

/// Instrumented read-only filesystem observer (`fos-3yqs`): tracks every read
/// and fails closed on ANY attempted write — even if written bytes equal prior
/// bytes so the final directory digest would still match!
pub struct ReadOnlyObserver {
    root: PathBuf,
    reads_performed: u64,
    writes_attempted: u64,
}

fn is_perm_denied(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::PermissionDenied
}

/// Whether `name` matches `depotd`'s atomic staging pattern `<64-hex>.tmp.<pid>.<seq>`
/// under `fan`, left behind only if a writer crashed mid-write.
fn is_depot_temp_file(fan: &str, name: &str) -> bool {
    let Some((hex, rest)) = name.split_once(".tmp.") else {
        return false;
    };
    if hex.len() != 64
        || !hex.starts_with(fan)
        || !hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return false;
    }
    let Some((pid, seq)) = rest.split_once('.') else {
        return false;
    };
    !pid.is_empty()
        && !seq.is_empty()
        && pid.bytes().all(|b| b.is_ascii_digit())
        && seq.bytes().all(|b| b.is_ascii_digit())
}

enum DirReadResult {
    Missing,
    NotDir,
    Entries {
        files: Vec<String>,
        subdirs: Vec<String>,
        symlinks: Vec<String>,
        other: Vec<String>,
    },
    PermissionDenied,
}

impl ReadOnlyObserver {
    pub fn new(root: &Path) -> Self {
        Self {
            root: root.to_path_buf(),
            reads_performed: 0,
            writes_attempted: 0,
        }
    }

    pub fn reads_performed(&self) -> u64 {
        self.reads_performed
    }

    pub fn writes_attempted(&self) -> u64 {
        self.writes_attempted
    }

    fn safe_join(&self, rel: &str) -> Result<PathBuf, PlaneError> {
        let p = Path::new(rel);
        if p.is_absolute() || rel.contains('\0') {
            return Err(PlaneError::InvalidInput(format!(
                "absolute or nul relative path refused: {rel}"
            )));
        }
        let mut out = self.root.clone();
        for comp in p.components() {
            match comp {
                Component::Normal(seg) => {
                    out.push(seg);
                    if let Ok(meta) = fs::symlink_metadata(&out)
                        && meta.file_type().is_symlink()
                    {
                        return Err(PlaneError::InvalidInput(format!(
                            "symlink traversal refused during readonly diagnosis: {rel}"
                        )));
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                    return Err(PlaneError::InvalidInput(format!(
                        "parent traversal refused during readonly diagnosis: {rel}"
                    )));
                }
            }
        }
        Ok(out)
    }

    pub(crate) fn read_regular(&mut self, rel: &str) -> Result<Vec<u8>, RegularReadError> {
        let path = self
            .safe_join(rel)
            .map_err(|e| RegularReadError::NotRegular(std::io::Error::other(e.to_string())))?;
        let bytes = read_regular_file(&path)?;
        self.reads_performed = self.reads_performed.saturating_add(1);
        Ok(bytes)
    }

    fn record_reads(&mut self, count: u64) {
        self.reads_performed = self.reads_performed.saturating_add(count);
    }

    pub fn read_bytes(&mut self, rel: &str) -> Result<Vec<u8>, PlaneError> {
        match self.read_regular(rel) {
            Ok(bytes) => Ok(bytes),
            Err(RegularReadError::NotRegular(e)) => {
                Err(PlaneError::InvalidInput(format!("read {rel}: {e}")))
            }
            Err(RegularReadError::Io(e)) => Err(PlaneError::Io(format!("read {rel}: {e}"))),
        }
    }

    pub fn exists(&mut self, rel: &str) -> bool {
        self.safe_join(rel)
            .ok()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some()
    }

    pub fn is_symlink(&mut self, rel: &str) -> bool {
        let p = Path::new(rel);
        if p.is_absolute() || rel.contains('\0') {
            return false;
        }
        let mut cur = self.root.clone();
        for comp in p.components() {
            match comp {
                Component::Normal(seg) => {
                    cur.push(seg);
                    if fs::symlink_metadata(&cur).is_ok_and(|m| m.file_type().is_symlink()) {
                        return true;
                    }
                }
                Component::CurDir => {}
                Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
            }
        }
        false
    }

    pub fn list_dir_files(&mut self, rel: &str) -> Result<Vec<String>, PlaneError> {
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let read_dir = fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))?;
        self.reads_performed = self.reads_performed.saturating_add(1);
        let mut names = Vec::new();
        for ent in read_dir {
            let ent = ent.map_err(|e| PlaneError::Io(e.to_string()))?;
            let path = ent.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_file())
                && let Some(name) = ent.file_name().to_str()
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn list_dir_subdirs(&mut self, rel: &str) -> Result<Vec<String>, PlaneError> {
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let read_dir = fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))?;
        self.reads_performed = self.reads_performed.saturating_add(1);
        let mut names = Vec::new();
        for ent in read_dir {
            let ent = ent.map_err(|e| PlaneError::Io(e.to_string()))?;
            let path = ent.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.is_dir())
                && let Some(name) = ent.file_name().to_str()
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    pub fn list_dir_symlinks(&mut self, rel: &str) -> Result<Vec<String>, PlaneError> {
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let read_dir = fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))?;
        self.reads_performed = self.reads_performed.saturating_add(1);
        let mut names = Vec::new();
        for ent in read_dir {
            let ent = ent.map_err(|e| PlaneError::Io(e.to_string()))?;
            let path = ent.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
                && let Some(name) = ent.file_name().to_str()
            {
                names.push(name.to_string());
            }
        }
        names.sort();
        Ok(names)
    }

    fn inspect_dir(&mut self, rel: &str) -> Result<DirReadResult, PlaneError> {
        let dir = self.safe_join(rel)?;
        let meta = match fs::symlink_metadata(&dir) {
            Ok(m) => m,
            Err(e) if is_perm_denied(&e) => return Ok(DirReadResult::PermissionDenied),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(DirReadResult::Missing);
            }
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        };
        if !meta.is_dir() {
            return Ok(DirReadResult::NotDir);
        }
        let read_dir = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) if is_perm_denied(&e) => return Ok(DirReadResult::PermissionDenied),
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        };
        self.reads_performed = self.reads_performed.saturating_add(1);
        let mut files = Vec::new();
        let mut subdirs = Vec::new();
        let mut symlinks = Vec::new();
        let mut other = Vec::new();
        for ent in read_dir {
            let ent = match ent {
                Ok(e) => e,
                Err(e) if is_perm_denied(&e) => return Ok(DirReadResult::PermissionDenied),
                Err(e) => return Err(PlaneError::Io(e.to_string())),
            };
            let path = ent.path();
            let raw_name = ent.file_name();
            let Some(name) = raw_name.to_str().map(str::to_owned) else {
                other.push(format!("<non-utf8:{}>", raw_name.to_string_lossy()));
                continue;
            };
            match fs::symlink_metadata(&path) {
                Ok(m) => {
                    if m.file_type().is_symlink() {
                        symlinks.push(name);
                    } else if m.is_dir() {
                        subdirs.push(name);
                    } else if m.is_file() {
                        files.push(name);
                    } else {
                        other.push(name);
                    }
                }
                Err(e) if is_perm_denied(&e) => return Ok(DirReadResult::PermissionDenied),
                Err(e) => other.push(format!("{name} (stat error: {e})")),
            }
        }
        files.sort();
        subdirs.sort();
        symlinks.sort();
        other.sort();
        Ok(DirReadResult::Entries {
            files,
            subdirs,
            symlinks,
            other,
        })
    }

    /// Deliberately traps any write attempted through the storage layer during
    /// diagnosis (`fos-3yqs` negative control).
    pub fn attempt_write_forbidden(&mut self, rel: &str, _bytes: &[u8]) -> Result<(), PlaneError> {
        self.writes_attempted = self.writes_attempted.saturating_add(1);
        Err(PlaneError::InvalidInput(format!(
            "WriteForbiddenDuringReadOnlyDiagnosis:{rel}"
        )))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    pub ino: u64,
    pub size: u64,
    pub mtime: i64,
    pub mtime_nsec: i64,
    pub ctime: i64,
    pub ctime_nsec: i64,
}

impl EntryMeta {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        Self {
            ino: meta.ino(),
            size: meta.size(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeDigestSnapshot {
    pub files: BTreeMap<String, (usize, String)>,
    pub entries: BTreeMap<String, EntryMeta>,
    pub combined_digest: String,
}

pub fn snapshot_tree(root: &Path) -> Result<TreeDigestSnapshot, PlaneError> {
    let mut reads = 0u64;
    snapshot_tree_counted(root, &mut reads)
}

fn snapshot_tree_counted(root: &Path, reads: &mut u64) -> Result<TreeDigestSnapshot, PlaneError> {
    let mut files = BTreeMap::new();
    let mut entries = BTreeMap::new();
    if let Ok(root_meta) = fs::symlink_metadata(root) {
        entries.insert(".".to_string(), EntryMeta::from_metadata(&root_meta));
    }
    fn walk(
        base: &Path,
        dir: &Path,
        files_out: &mut BTreeMap<String, (usize, String)>,
        entries_out: &mut BTreeMap<String, EntryMeta>,
        reads: &mut u64,
    ) -> Result<(), PlaneError> {
        if !dir.is_dir() {
            return Ok(());
        }
        let read_dir = match fs::read_dir(dir) {
            Ok(rd) => {
                *reads = reads.saturating_add(1);
                rd
            }
            Err(e) if is_perm_denied(&e) => {
                let rel = dir
                    .strip_prefix(base)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| ".".to_string());
                files_out.insert(
                    if rel.is_empty() { ".".to_string() } else { rel },
                    (0, "unreadable:permission_denied".to_string()),
                );
                return Ok(());
            }
            Err(e) => return Err(PlaneError::Io(e.to_string())),
        };
        let mut entries = Vec::new();
        for ent in read_dir {
            match ent {
                Ok(e) => entries.push(e),
                Err(e) if is_perm_denied(&e) => {
                    let rel = dir
                        .strip_prefix(base)
                        .map(|p| p.to_string_lossy().replace('\\', "/"))
                        .unwrap_or_else(|_| ".".to_string());
                    files_out.insert(
                        if rel.is_empty() { ".".to_string() } else { rel },
                        (0, "unreadable:permission_denied".to_string()),
                    );
                    return Ok(());
                }
                Err(e) => return Err(PlaneError::Io(e.to_string())),
            }
        }
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let rel = p
                .strip_prefix(base)
                .map_err(|e| PlaneError::InvalidInput(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            let meta = match fs::symlink_metadata(&p) {
                Ok(m) => m,
                Err(e) if is_perm_denied(&e) => {
                    files_out.insert(rel, (0, "unreadable:permission_denied".to_string()));
                    continue;
                }
                Err(e) => return Err(PlaneError::Io(e.to_string())),
            };
            entries_out.insert(rel.clone(), EntryMeta::from_metadata(&meta));
            if meta.file_type().is_symlink() {
                match fs::read_link(&p) {
                    Ok(target) => {
                        *reads = reads.saturating_add(1);
                        let target_s = target.to_string_lossy();
                        let digest = blake3_hex(format!("symlink:{target_s}").as_bytes());
                        files_out.insert(rel, (target_s.len(), digest));
                    }
                    Err(e) if is_perm_denied(&e) => {
                        files_out.insert(rel, (0, "unreadable:permission_denied".to_string()));
                    }
                    Err(e) => return Err(PlaneError::Io(e.to_string())),
                }
            } else if meta.is_dir() {
                walk(base, &p, files_out, entries_out, reads)?;
            } else if meta.is_file() {
                match read_regular_file(&p) {
                    Ok(bytes) => {
                        *reads = reads.saturating_add(1);
                        let digest = blake3_hex(&bytes);
                        files_out.insert(rel, (bytes.len(), digest));
                    }
                    Err(RegularReadError::NotRegular(_)) => {}
                    Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                        files_out.insert(rel, (0, "unreadable:permission_denied".to_string()));
                    }
                    Err(RegularReadError::Io(e)) => return Err(PlaneError::Io(e.to_string())),
                }
            }
        }
        Ok(())
    }
    walk(root, root, &mut files, &mut entries, reads)?;
    let mut flat = String::new();
    for (k, (len, dig)) in &files {
        flat.push_str(k);
        flat.push(':');
        flat.push_str(&len.to_string());
        flat.push(':');
        flat.push_str(dig);
        flat.push('\n');
    }
    let combined_digest = blake3_hex(flat.as_bytes());
    Ok(TreeDigestSnapshot {
        files,
        entries,
        combined_digest,
    })
}

fn count_tree_mutations(pre: &TreeDigestSnapshot, post: &TreeDigestSnapshot) -> u64 {
    let mut changed: BTreeSet<&str> = BTreeSet::new();
    for (k, v) in &pre.files {
        if post.files.get(k) != Some(v) {
            changed.insert(k.as_str());
        }
    }
    for k in post.files.keys() {
        if !pre.files.contains_key(k) {
            changed.insert(k.as_str());
        }
    }
    for (k, v) in &pre.entries {
        if post.entries.get(k) != Some(v) {
            changed.insert(k.as_str());
        }
    }
    for k in post.entries.keys() {
        if !pre.entries.contains_key(k) {
            changed.insert(k.as_str());
        }
    }
    changed.len() as u64
}

/// Single Depot-root visibility rule shared by `plane.doctor`, `oci.list`,
/// and `oci.materialize`: operators see every root, while non-operator callers
/// never see roots owned by `system/archive-importer`.
pub(crate) fn depot_root_visible(owner: &str, operator: bool) -> bool {
    operator || owner != crate::migration::ARCHIVE_IMPORTER_PRINCIPAL
}

const PENDING_MMR_DETAIL_PREFIX: &str = "pending MMR publication in ";
const SETTLE_PENDING_MMR_REPAIR: &str = "open_profile_with_server_to_settle_mmr_publication";

fn is_pending_mmr_detail(detail: &str) -> bool {
    detail.starts_with(PENDING_MMR_DETAIL_PREFIX)
}

/// Active published Depot root whose object is missing from disk (`fos-bmkt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct MissingDepotRoot {
    pub domain: String,
    pub root_name: String,
    pub owner: String,
    pub digest: String,
}

/// Published Depot root recorded in `witness.log` but missing or cut back in `depot/roots.log` (`fos-bmkt`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UncoveredDepotRoot {
    pub domain: String,
    pub root_name: String,
    pub owner: String,
    pub generation: u64,
}

#[derive(Clone, Debug)]
pub struct DoctorReport {
    pub overall_status: CheckStatus,
    pub observed_reads: u64,
    pub observed_writes: u64,
    pub pre_tree_digest: Option<String>,
    pub post_tree_digest: Option<String>,
    pub tree_unchanged: bool,
    pub findings: Vec<CheckFinding>,
    pub(crate) missing_depot_roots: Vec<MissingDepotRoot>,
    pub(crate) uncovered_depot_roots: Vec<UncoveredDepotRoot>,
    pub(crate) depot_hard_failure: bool,
    pub(crate) depot_unreadable: bool,
    pub(crate) depot_visible_verified_objects: usize,
    pub(crate) depot_visible_verified_roots: usize,
    pub(crate) depot_verified_journals: Option<VerifiedDepotJournals>,
    pub(crate) vault_verified: Option<(usize, String)>,
    pub(crate) identity_verified: Option<(usize, String)>,
}

/// Run strictly read-only `fos doctor` diagnosis across Witness chain, full
/// plane replay and Atlas agreement, vault custody, identity authority, Depot
/// journals and published objects, and repair prerequisites (`fos-bmkt`, `fos-3yqs`).
/// If `inject_forbidden_write` is true, exercises the negative control proving
/// even a same-bytes write trips the observer.
pub fn diagnose_profile_readonly(
    profile_root: &Path,
    inject_forbidden_write: bool,
) -> Result<DoctorReport, PlaneError> {
    diagnose_profile_readonly_with_hook(profile_root, inject_forbidden_write, |_| {})
}

/// Compute the overall doctor verdict from per-check findings.
/// Any `Failed` check fails the report. Any non-informational `DidNotRun` check
/// (or a report where no check passed) yields `DidNotRun`. Informational
/// (`severity == "info"`) `DidNotRun` skips for absent optional stores or zero
/// running services do not downgrade a healthy profile.
pub(crate) fn compute_overall_status(findings: &[CheckFinding]) -> CheckStatus {
    if findings.iter().any(|f| f.status == CheckStatus::Failed) {
        CheckStatus::Failed
    } else if findings
        .iter()
        .any(|f| f.status == CheckStatus::DidNotRun && f.severity != "info")
        || !findings.iter().any(|f| f.status == CheckStatus::Passed)
    {
        CheckStatus::DidNotRun
    } else {
        CheckStatus::Passed
    }
}

enum RawOptionalFile {
    Missing,
    Unreadable { rel: String, err: String },
    Corrupt(String),
    Bytes(Vec<u8>),
}

fn read_optional_file(
    obs: &mut ReadOnlyObserver,
    rel: &str,
) -> Result<RawOptionalFile, PlaneError> {
    if obs.is_symlink(rel) {
        return Ok(RawOptionalFile::Corrupt(format!("{rel} symlink refused")));
    }
    if !obs.exists(rel) {
        return Ok(RawOptionalFile::Missing);
    }
    match obs.read_regular(rel) {
        Ok(raw) => Ok(RawOptionalFile::Bytes(raw)),
        Err(RegularReadError::NotRegular(e)) => Ok(RawOptionalFile::Corrupt(format!(
            "{rel} is not a regular file: {e}"
        ))),
        Err(RegularReadError::Io(e)) if is_perm_denied(&e) => Ok(RawOptionalFile::Unreadable {
            rel: rel.to_string(),
            err: e.to_string(),
        }),
        Err(RegularReadError::Io(e)) => Err(PlaneError::Io(format!("read {rel}: {e}"))),
    }
}

enum OptionalRegularPresence {
    Missing,
    PresentRegular,
    NotRegular(String),
    PermissionDenied { rel: String, err: String },
}

fn inspect_optional_regular_presence(
    obs: &mut ReadOnlyObserver,
    rel: &str,
) -> Result<OptionalRegularPresence, PlaneError> {
    if obs.is_symlink(rel) {
        return Ok(OptionalRegularPresence::NotRegular(format!(
            "{rel} symlink refused"
        )));
    }
    let path = obs.safe_join(rel)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) if meta.file_type().is_file() => Ok(OptionalRegularPresence::PresentRegular),
        Ok(_) => Ok(OptionalRegularPresence::NotRegular(format!(
            "{rel} is not a regular file"
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(OptionalRegularPresence::Missing),
        Err(e) if is_perm_denied(&e) => Ok(OptionalRegularPresence::PermissionDenied {
            rel: rel.to_string(),
            err: e.to_string(),
        }),
        Err(e) => Err(PlaneError::Io(format!("stat {rel}: {e}"))),
    }
}

enum WitnessLogRead {
    Missing,
    Symlink,
    NotRegular(String),
    PermissionDenied {
        rel: String,
        err: String,
    },
    ChainError(String),
    Verified {
        records: Vec<WitnessRecord>,
        head: String,
    },
}

fn read_witness_log(obs: &mut ReadOnlyObserver, rel: &str) -> Result<WitnessLogRead, PlaneError> {
    let raw_opt = if obs.is_symlink(rel) {
        return Ok(WitnessLogRead::Symlink);
    } else if !obs.exists(rel) {
        None
    } else {
        match obs.read_regular(rel) {
            Ok(raw) => Some(raw),
            Err(RegularReadError::NotRegular(e)) => {
                return Ok(WitnessLogRead::NotRegular(e.to_string()));
            }
            Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                return Ok(WitnessLogRead::PermissionDenied {
                    rel: rel.to_string(),
                    err: e.to_string(),
                });
            }
            Err(RegularReadError::Io(e)) => {
                return Err(PlaneError::Io(format!("read {rel}: {e}")));
            }
        }
    };

    let frontier_rel = format!("{rel}.mmr.frontier");
    let slot0_rel = format!("{rel}.mmr.commit.0");
    let slot1_rel = format!("{rel}.mmr.commit.1");
    let recovery_rel = format!("{rel}.mmr.recovery");

    let frontier_raw = read_optional_file(obs, &frontier_rel)?;
    let slot0_raw = read_optional_file(obs, &slot0_rel)?;
    let slot1_raw = read_optional_file(obs, &slot1_rel)?;
    // `.mmr.recovery` existence alone signals MMR mode; neither witness nor doctor
    // reads its content just to test presence, while both refuse non-regular entries.
    let recovery_state = inspect_optional_regular_presence(obs, &recovery_rel)?;

    for sidecar in [&frontier_raw, &slot0_raw, &slot1_raw] {
        if let RawOptionalFile::Corrupt(err) = sidecar {
            return Ok(WitnessLogRead::ChainError(err.clone()));
        }
    }
    if let OptionalRegularPresence::NotRegular(err) = &recovery_state {
        return Ok(WitnessLogRead::ChainError(err.clone()));
    }
    for sidecar in [&frontier_raw, &slot0_raw, &slot1_raw] {
        if let RawOptionalFile::Unreadable { rel: bad_rel, err } = sidecar {
            return Ok(WitnessLogRead::PermissionDenied {
                rel: bad_rel.clone(),
                err: err.clone(),
            });
        }
    }
    if let OptionalRegularPresence::PermissionDenied { rel: bad_rel, err } = &recovery_state {
        return Ok(WitnessLogRead::PermissionDenied {
            rel: bad_rel.clone(),
            err: err.clone(),
        });
    }

    let frontier = match &frontier_raw {
        RawOptionalFile::Bytes(b) => Some(b.as_slice()),
        _ => None,
    };
    let slot0 = match &slot0_raw {
        RawOptionalFile::Bytes(b) => Some(b.as_slice()),
        _ => None,
    };
    let slot1 = match &slot1_raw {
        RawOptionalFile::Bytes(b) => Some(b.as_slice()),
        _ => None,
    };
    let has_recovery = matches!(recovery_state, OptionalRegularPresence::PresentRegular);

    if raw_opt.is_none()
        && frontier.is_none()
        && slot0.is_none()
        && slot1.is_none()
        && !has_recovery
    {
        return Ok(WitnessLogRead::Missing);
    }

    let sidecars = MmrSidecarBytes {
        frontier,
        slot0,
        slot1,
        has_recovery,
    };
    let raw_slice = raw_opt.as_deref().unwrap_or(&[]);
    match verify_witness_bytes(raw_slice, sidecars, None) {
        Err(PlaneError::ChainTampered(msg)) if msg.starts_with("non-utf8 witness log") => Ok(
            WitnessLogRead::ChainError(format!("{rel} contains invalid UTF-8 bytes ({msg})")),
        ),
        Err(err) => Ok(WitnessLogRead::ChainError(format!("{rel}: {err}"))),
        Ok(verified) => {
            if let Some(mmr) = &verified.mmr
                && mmr.pending
            {
                let kind = if mmr.peer.is_none() {
                    "torn newest commit slot awaits writer repair"
                } else {
                    "interrupted commit publication awaits writer roll-forward"
                };
                return Ok(WitnessLogRead::ChainError(format!(
                    "{PENDING_MMR_DETAIL_PREFIX}{rel} ({kind})"
                )));
            }
            if verified.torn_tail_bytes > 0 {
                if raw_slice.ends_with(b"\n") {
                    return Ok(WitnessLogRead::ChainError(format!(
                        "uncommitted trailing witness record in {rel}"
                    )));
                }
                return Ok(WitnessLogRead::ChainError(format!(
                    "unterminated trailing witness record in {rel}"
                )));
            }
            Ok(WitnessLogRead::Verified {
                records: verified.records,
                head: verified.head_hash,
            })
        }
    }
}

impl CustodyReader for ReadOnlyObserver {
    fn stat_entry(&mut self, rel: &'static str) -> Result<CustodyEntryKind, std::io::Error> {
        let path = self.root.join(rel);
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.file_type().is_symlink() => Ok(CustodyEntryKind::Symlink),
            Ok(meta) if meta.file_type().is_file() => Ok(CustodyEntryKind::Regular),
            Ok(_) => Ok(CustodyEntryKind::Other),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(CustodyEntryKind::Missing),
            Err(e) => Err(e),
        }
    }

    fn read_regular(&mut self, rel: &'static str) -> Result<Vec<u8>, RegularReadError> {
        ReadOnlyObserver::read_regular(self, rel)
    }
}

fn check_vault_custody(
    obs: &mut ReadOnlyObserver,
) -> Result<(CheckFinding, Option<(usize, String)>), PlaneError> {
    let finding = |status: CheckStatus,
                   severity: &str,
                   detail: String,
                   repair: Option<&str>,
                   missing: Vec<String>| CheckFinding {
        check_id: "vault_custody_integrity".into(),
        invariant: "FOS-INV-23".into(),
        status,
        severity: severity.into(),
        detail,
        repair_action: repair.map(str::to_owned),
        missing_prerequisites: missing,
    };

    match read_witness_log(obs, VAULT_WITNESS_FILE)? {
        WitnessLogRead::Symlink => Ok((
            finding(
                CheckStatus::Failed,
                "critical",
                format!("{VAULT_WITNESS_FILE} symlink refused"),
                Some("restore_vault_from_verified_backup"),
                Vec::new(),
            ),
            None,
        )),
        WitnessLogRead::NotRegular(e) => Ok((
            finding(
                CheckStatus::Failed,
                "critical",
                format!("{VAULT_WITNESS_FILE} is not a regular file: {e}"),
                Some("restore_vault_from_verified_backup"),
                Vec::new(),
            ),
            None,
        )),
        WitnessLogRead::PermissionDenied { rel: bad_rel, err } => Ok((
            finding(
                CheckStatus::DidNotRun,
                "warning",
                format!("cannot read {bad_rel}: {err}"),
                None,
                vec![format!("read_permission:{bad_rel}")],
            ),
            None,
        )),
        WitnessLogRead::ChainError(err) => Ok((
            finding(
                CheckStatus::Failed,
                "critical",
                err,
                Some("restore_vault_from_verified_backup"),
                Vec::new(),
            ),
            None,
        )),
        WitnessLogRead::Missing => match inspect_custody_files(&[], obs) {
            CustodyDiskVerdict::InOrder {
                sealed: None,
                orphan_pending: false,
            } => Ok((
                finding(
                    CheckStatus::DidNotRun,
                    "info",
                    format!("{VAULT_WITNESS_FILE} absent; vault not initialized"),
                    None,
                    vec![VAULT_WITNESS_FILE.into()],
                ),
                None,
            )),
            CustodyDiskVerdict::InOrder {
                sealed: None,
                orphan_pending: true,
            } => Ok((
                finding(
                    CheckStatus::DidNotRun,
                    "info",
                    format!(
                        "{VAULT_WITNESS_FILE} absent; vault not initialized (the next unlock removes the unreferenced {PENDING_FILE})"
                    ),
                    None,
                    vec![VAULT_WITNESS_FILE.into()],
                ),
                None,
            )),
            CustodyDiskVerdict::InOrder {
                sealed: Some(_), ..
            }
            | CustodyDiskVerdict::PendingUnlock { .. } => Ok((
                finding(
                    CheckStatus::Failed,
                    "critical",
                    format!("{VAULT_WITNESS_FILE} missing while {CUSTODY_FILE} is present"),
                    Some("restore_vault_from_verified_backup"),
                    vec![VAULT_WITNESS_FILE.into()],
                ),
                None,
            )),
            CustodyDiskVerdict::Failed { detail, .. } => {
                if detail.starts_with(PENDING_FILE) {
                    Ok((
                        finding(
                            CheckStatus::Failed,
                            "critical",
                            detail,
                            Some("restore_vault_custody"),
                            Vec::new(),
                        ),
                        None,
                    ))
                } else {
                    Ok((
                        finding(
                            CheckStatus::Failed,
                            "critical",
                            format!(
                                "{VAULT_WITNESS_FILE} missing while {CUSTODY_FILE} is present ({detail})"
                            ),
                            Some("restore_vault_from_verified_backup"),
                            vec![VAULT_WITNESS_FILE.into()],
                        ),
                        None,
                    ))
                }
            }
            CustodyDiskVerdict::CouldNotCheck {
                rel: bad_rel,
                permission_denied: true,
                err,
            } => Ok((
                finding(
                    CheckStatus::DidNotRun,
                    "warning",
                    format!("cannot read {bad_rel}: {err}"),
                    None,
                    vec![format!("read_permission:{bad_rel}")],
                ),
                None,
            )),
            CustodyDiskVerdict::CouldNotCheck {
                rel: bad_rel,
                permission_denied: false,
                err,
            } => Err(PlaneError::Io(format!("read {bad_rel}: {err}"))),
        },
        WitnessLogRead::Verified { records, head } => match inspect_custody_files(&records, obs) {
            CustodyDiskVerdict::InOrder {
                sealed: None,
                orphan_pending,
            } => {
                let detail = match (records.is_empty(), orphan_pending) {
                    (true, false) => format!(
                        "{VAULT_WITNESS_FILE} is empty (0 records; genesis state, no sealed credentials)"
                    ),
                    (false, false) => format!(
                        "verified {} chained records in {VAULT_WITNESS_FILE} (no sealed credentials recorded)",
                        records.len()
                    ),
                    (true, true) => format!(
                        "{VAULT_WITNESS_FILE} is empty (0 records; genesis state, the next unlock removes the unreferenced {PENDING_FILE})"
                    ),
                    (false, true) => format!(
                        "verified {} chained records in {VAULT_WITNESS_FILE} (no sealed credentials recorded; the next unlock removes the unreferenced {PENDING_FILE})",
                        records.len()
                    ),
                };
                Ok((
                    finding(CheckStatus::Passed, "info", detail, None, Vec::new()),
                    Some((records.len(), head)),
                ))
            }
            CustodyDiskVerdict::InOrder {
                sealed: Some(sealed),
                orphan_pending,
            } => {
                let pending_note = if orphan_pending {
                    format!("; the next unlock removes the unreferenced {PENDING_FILE}")
                } else {
                    String::new()
                };
                Ok((
                    finding(
                        CheckStatus::Passed,
                        "info",
                        format!(
                            "verified {} chained records in {VAULT_WITNESS_FILE} and sealed custody envelope at seq {} ({} ciphertext bytes; encrypted payload not decrypted without passphrase{pending_note})",
                            records.len(),
                            sealed.witness_seq(),
                            sealed.ciphertext_len(),
                        ),
                        None,
                        Vec::new(),
                    ),
                    Some((records.len(), head)),
                ))
            }
            CustodyDiskVerdict::PendingUnlock { sealed } => Ok((
                finding(
                    CheckStatus::Failed,
                    "critical",
                    format!(
                        "verified {} chained records in {VAULT_WITNESS_FILE} and pending sealed custody envelope at seq {} ({} ciphertext bytes; rename to {CUSTODY_FILE} awaits unlock; encrypted payload not decrypted without passphrase)",
                        records.len(),
                        sealed.witness_seq(),
                        sealed.ciphertext_len(),
                    ),
                    Some("unlock_vault_to_finish_custody"),
                    Vec::new(),
                ),
                Some((records.len(), head)),
            )),
            CustodyDiskVerdict::Failed {
                detail,
                missing_file,
                ..
            } => Ok((
                finding(
                    CheckStatus::Failed,
                    "critical",
                    detail,
                    Some("restore_vault_custody"),
                    missing_file.into_iter().map(str::to_owned).collect(),
                ),
                None,
            )),
            CustodyDiskVerdict::CouldNotCheck {
                rel: bad_rel,
                permission_denied: true,
                err,
            } => Ok((
                finding(
                    CheckStatus::DidNotRun,
                    "warning",
                    format!("cannot read {bad_rel}: {err}"),
                    None,
                    vec![format!("read_permission:{bad_rel}")],
                ),
                None,
            )),
            CustodyDiskVerdict::CouldNotCheck {
                rel: bad_rel,
                permission_denied: false,
                err,
            } => Err(PlaneError::Io(format!("read {bad_rel}: {err}"))),
        },
    }
}

fn check_identity_authority(
    obs: &mut ReadOnlyObserver,
) -> Result<(CheckFinding, Option<(usize, String)>), PlaneError> {
    let finding = |status: CheckStatus,
                   severity: &str,
                   detail: String,
                   repair: Option<&str>,
                   missing: Vec<String>| CheckFinding {
        check_id: "identity_authority_integrity".into(),
        invariant: "FOS-INV-19".into(),
        status,
        severity: severity.into(),
        detail,
        repair_action: repair.map(str::to_owned),
        missing_prerequisites: missing,
    };

    match read_witness_log(obs, IDENTITY_WITNESS_FILE)? {
        WitnessLogRead::Symlink => Ok((
            finding(
                CheckStatus::Failed,
                "critical",
                format!("{IDENTITY_WITNESS_FILE} symlink refused"),
                Some("restore_identity_witness_from_backup"),
                Vec::new(),
            ),
            None,
        )),
        WitnessLogRead::NotRegular(e) => Ok((
            finding(
                CheckStatus::Failed,
                "critical",
                format!("{IDENTITY_WITNESS_FILE} is not a regular file: {e}"),
                Some("restore_identity_witness_from_backup"),
                Vec::new(),
            ),
            None,
        )),
        WitnessLogRead::PermissionDenied { rel: bad_rel, err } => Ok((
            finding(
                CheckStatus::DidNotRun,
                "warning",
                format!("cannot read {bad_rel}: {err}"),
                None,
                vec![format!("read_permission:{bad_rel}")],
            ),
            None,
        )),
        WitnessLogRead::ChainError(err) => {
            let repair = if is_pending_mmr_detail(&err) {
                SETTLE_PENDING_MMR_REPAIR
            } else {
                "restore_identity_witness_from_backup"
            };
            Ok((
                finding(
                    CheckStatus::Failed,
                    "critical",
                    err,
                    Some(repair),
                    Vec::new(),
                ),
                None,
            ))
        }
        WitnessLogRead::Missing => Ok((
            finding(
                CheckStatus::DidNotRun,
                "info",
                format!("{IDENTITY_WITNESS_FILE} absent; identity authority not initialized"),
                None,
                vec![IDENTITY_WITNESS_FILE.into()],
            ),
            None,
        )),
        WitnessLogRead::Verified { records, head } => {
            match IdentityReplay::from_records(HOSTED_IDENTITY_HOST_ID, &records) {
                Err(err) => Ok((
                    finding(
                        CheckStatus::Failed,
                        "critical",
                        format!("{IDENTITY_WITNESS_FILE} replay failed: {err}"),
                        Some("reconcile_identity_authority"),
                        Vec::new(),
                    ),
                    None,
                )),
                Ok(summary) => {
                    let detail = if records.is_empty() {
                        format!("{IDENTITY_WITNESS_FILE} is empty (0 records; genesis state)")
                    } else {
                        format!(
                            "verified {} chained records in {IDENTITY_WITNESS_FILE} ({} keys, {} sessions, epoch {})",
                            records.len(),
                            summary.key_count(),
                            summary.session_count(),
                            summary.auth_epoch()
                        )
                    };
                    Ok((
                        finding(CheckStatus::Passed, "info", detail, None, Vec::new()),
                        Some((records.len(), head)),
                    ))
                }
            }
        }
    }
}

fn check_crash_store(obs: &mut ReadOnlyObserver) -> Result<CheckFinding, PlaneError> {
    let finding = |status: CheckStatus,
                   severity: &str,
                   detail: String,
                   repair: Option<&str>,
                   missing: Vec<String>| CheckFinding {
        check_id: "crash_store_integrity".into(),
        invariant: "REL.05".into(),
        status,
        severity: severity.into(),
        detail,
        repair_action: repair.map(str::to_owned),
        missing_prerequisites: missing,
    };

    let store_raw = read_optional_file(obs, CRASH_STORE_FILE)?;
    let part_raw = read_optional_file(obs, CRASH_PARTITION_FILE)?;

    let mut corrupt_errors = Vec::new();
    let mut unreadable_prereqs = Vec::new();
    let store_bytes = match &store_raw {
        RawOptionalFile::Missing => None,
        RawOptionalFile::Bytes(b) => Some(b.as_slice()),
        RawOptionalFile::Corrupt(err) => {
            corrupt_errors.push(err.clone());
            None
        }
        RawOptionalFile::Unreadable { rel, .. } => {
            unreadable_prereqs.push(format!("read_permission:{rel}"));
            None
        }
    };
    let part_bytes = match &part_raw {
        RawOptionalFile::Missing => None,
        RawOptionalFile::Bytes(b) => Some(b.as_slice()),
        RawOptionalFile::Corrupt(err) => {
            corrupt_errors.push(err.clone());
            None
        }
        RawOptionalFile::Unreadable { rel, .. } => {
            unreadable_prereqs.push(format!("read_permission:{rel}"));
            None
        }
    };

    let verified = if store_bytes.is_some() || part_bytes.is_some() {
        match verify_crash_store_bytes(store_bytes, part_bytes) {
            Ok(summary) => Some(summary),
            Err(err) => {
                corrupt_errors.push(format!("crash store integrity failed: {err}"));
                None
            }
        }
    } else {
        None
    };

    if !corrupt_errors.is_empty() {
        return Ok(finding(
            CheckStatus::Failed,
            "critical",
            corrupt_errors.join("; "),
            Some("reconcile_crash_store"),
            unreadable_prereqs,
        ));
    }
    if !unreadable_prereqs.is_empty() {
        return Ok(finding(
            CheckStatus::DidNotRun,
            "warning",
            format!(
                "cannot read crash store file(s): {}",
                unreadable_prereqs.join(", ")
            ),
            None,
            unreadable_prereqs,
        ));
    }
    let detail = match verified {
        None => "no crash store files present (0 records; genesis state)".to_string(),
        Some(summary) => {
            let mut notes = Vec::new();
            if summary.has_pending_partition {
                notes.push("1 pending partition");
            }
            if summary.legacy_unopenable_partition {
                notes.push("unopenable earlier-version partition");
            }
            if summary.leftover_harvested_partition {
                notes.push("leftover already-harvested partition pending cleanup");
            }
            if notes.is_empty() {
                format!(
                    "verified crash store ({} local records, {} harvested)",
                    summary.records, summary.harvested
                )
            } else {
                format!(
                    "verified crash store ({} local records, {} harvested; {})",
                    summary.records,
                    summary.harvested,
                    notes.join(", ")
                )
            }
        }
    };
    Ok(finding(
        CheckStatus::Passed,
        "info",
        detail,
        None,
        Vec::new(),
    ))
}

fn check_depot_journals(
    obs: &mut ReadOnlyObserver,
    journal_errors: &mut Vec<String>,
    unreadable_depot: &mut Vec<String>,
) -> Result<(Option<VerifiedDepotJournals>, bool), PlaneError> {
    let pin_raw = read_optional_file(obs, DEPOT_PIN_WAL_FILE)?;
    let roots_raw = read_optional_file(obs, DEPOT_ROOTS_FILE)?;
    let mut roots_log_unread = false;

    let pin_arg: Option<&[u8]> = match &pin_raw {
        RawOptionalFile::Bytes(raw) => Some(raw.as_slice()),
        RawOptionalFile::Missing => Some(&[]),
        RawOptionalFile::Unreadable { rel, .. } => {
            unreadable_depot.push(format!("read_permission:{rel}"));
            None
        }
        RawOptionalFile::Corrupt(err) => {
            journal_errors.push(err.clone());
            None
        }
    };
    let roots_arg: Option<&[u8]> = match &roots_raw {
        RawOptionalFile::Bytes(raw) => Some(raw.as_slice()),
        RawOptionalFile::Missing => Some(&[]),
        RawOptionalFile::Unreadable { rel, .. } => {
            roots_log_unread = true;
            unreadable_depot.push(format!("read_permission:{rel}"));
            None
        }
        RawOptionalFile::Corrupt(err) => {
            roots_log_unread = true;
            journal_errors.push(err.clone());
            None
        }
    };

    match VerifiedDepotJournals::replay_bytes(pin_arg, roots_arg) {
        Ok(verified) => Ok((Some(verified), roots_log_unread)),
        Err(err) => {
            roots_log_unread = true;
            journal_errors.push(format!("{DEPOT_PIN_WAL_FILE}/{DEPOT_ROOTS_FILE}: {err}"));
            Ok((None, roots_log_unread))
        }
    }
}

fn diagnose_profile_readonly_with_hook<F: FnOnce(&Path)>(
    profile_root: &Path,
    inject_forbidden_write: bool,
    during_scan: F,
) -> Result<DoctorReport, PlaneError> {
    // Enforce the exact same profile-root jail policy as `ProfileJail::open`:
    // refuse forbidden live host paths, `..`, NUL, dangling symlinks, or symlinks
    // pointing to forbidden live host paths, while allowing symlinks to valid
    // non-forbidden profile directories.
    ProfileJail::validate_root_path(profile_root)?;
    if !profile_root.is_dir() {
        return Ok(DoctorReport {
            overall_status: CheckStatus::DidNotRun,
            observed_reads: 0,
            observed_writes: 0,
            pre_tree_digest: None,
            post_tree_digest: None,
            tree_unchanged: true,
            findings: vec![CheckFinding {
                check_id: "profile_root_present".into(),
                invariant: "REL.05".into(),
                status: CheckStatus::DidNotRun,
                severity: "error".into(),
                detail: "profile root directory missing".into(),
                repair_action: None,
                missing_prerequisites: vec!["profile_root".into()],
            }],
            missing_depot_roots: Vec::new(),
            uncovered_depot_roots: Vec::new(),
            depot_hard_failure: false,
            depot_unreadable: false,
            depot_visible_verified_objects: 0,
            depot_visible_verified_roots: 0,
            depot_verified_journals: None,
            vault_verified: None,
            identity_verified: None,
        });
    }

    let mut snapshot_reads = 0u64;
    let pre = snapshot_tree_counted(profile_root, &mut snapshot_reads)?;
    let mut obs = ReadOnlyObserver::new(profile_root);
    let mut findings: Vec<CheckFinding> = Vec::new();
    during_scan(profile_root);

    if inject_forbidden_write {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "the observer counts the attempt, and the verdict reads that number"
        )]
        let _ = obs.attempt_write_forbidden("witness.log", b"noop");
    }

    // Check 1: Witness chain integrity (FOS-INV-14) — full BLAKE3 chain check.
    let mut witness_ok = false;
    let mut witness_head = String::new();
    let mut witness_count = 0usize;
    let mut verified_records: Vec<WitnessRecord> = Vec::new();
    let witness_file = "witness.log";
    match read_witness_log(&mut obs, witness_file)? {
        WitnessLogRead::Symlink => {
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Failed,
                severity: "critical".into(),
                detail: "witness log symlink refused".into(),
                repair_action: Some("restore_witness_from_verified_backup".into()),
                missing_prerequisites: if obs.exists("repair/witness_backup.anchor") {
                    Vec::new()
                } else {
                    vec!["repair/witness_backup.anchor".into()]
                },
            });
        }
        WitnessLogRead::Missing => {
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Failed,
                severity: "critical".into(),
                detail: "witness log missing".into(),
                repair_action: Some("restore_witness_from_verified_backup".into()),
                missing_prerequisites: if obs.exists("repair/witness_backup.anchor") {
                    Vec::new()
                } else {
                    vec!["repair/witness_backup.anchor".into()]
                },
            });
        }
        WitnessLogRead::NotRegular(e) => {
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Failed,
                severity: "critical".into(),
                detail: format!("witness log is not a regular file: {e}"),
                repair_action: Some("restore_witness_from_verified_backup".into()),
                missing_prerequisites: if obs.exists("repair/witness_backup.anchor") {
                    Vec::new()
                } else {
                    vec!["repair/witness_backup.anchor".into()]
                },
            });
        }
        WitnessLogRead::PermissionDenied { rel: bad_rel, err } => {
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::DidNotRun,
                severity: "warning".into(),
                detail: format!("cannot read {bad_rel}: {err}"),
                repair_action: None,
                missing_prerequisites: vec![format!("read_permission:{bad_rel}")],
            });
        }
        WitnessLogRead::ChainError(err) => {
            let (repair_action, missing) = if is_pending_mmr_detail(&err) {
                (SETTLE_PENDING_MMR_REPAIR, Vec::new())
            } else {
                let mut missing = Vec::new();
                if !obs.exists("repair/witness_backup.anchor") {
                    missing.push("repair/witness_backup.anchor".into());
                }
                ("reconcile_witness_chain_from_anchor", missing)
            };
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Failed,
                severity: "critical".into(),
                detail: err,
                repair_action: Some(repair_action.into()),
                missing_prerequisites: missing,
            });
        }
        WitnessLogRead::Verified { records, head } => {
            witness_ok = true;
            witness_head = head;
            witness_count = records.len();
            verified_records = records;
            let detail = if witness_count == 0 {
                "witness log is empty (0 records; genesis state)".to_string()
            } else {
                format!("verified {witness_count} chained records")
            };
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail,
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        }
    }

    // Check 2: Full plane replay & Atlas-to-Witness agreement (FOS-INV-15) — derived state never patched.
    // Replays ALL five views (`Replay::from_records`) over the entire log so a log that
    // `HostedState::open` refuses can never pass, and compares `atlas/projection.json` as a whole.
    let mut replayed_atlas: Option<HostedAtlas> = None;
    if !witness_ok {
        findings.push(CheckFinding {
            check_id: "atlas_witness_agreement".into(),
            invariant: "FOS-INV-15".into(),
            status: CheckStatus::DidNotRun,
            severity: "warning".into(),
            detail: "skipped because witness chain failed verification".into(),
            repair_action: None,
            missing_prerequisites: vec!["valid_witness_chain".into()],
        });
    } else {
        let mut atlas_failures: Vec<String> = Vec::new();
        let mut atlas_critical = false;
        let mut replay_failed = false;
        let mut atlas_unreadable: Vec<String> = Vec::new();
        let mut atlas_ok_notes: Vec<String> = Vec::new();

        match Replay::from_records(&verified_records) {
            Ok(replay) => {
                replayed_atlas = Some(replay.atlas);
            }
            Err(e) => {
                atlas_critical = true;
                replay_failed = true;
                atlas_failures.push(format!("plane replay rebuild from witness failed: {e}"));
            }
        }

        let proj_sym = obs.is_symlink("atlas/projection.json");
        let view_sym = obs.is_symlink("atlas.view");
        let has_proj = proj_sym || obs.exists("atlas/projection.json");
        let has_view = view_sym || obs.exists("atlas.view");
        if !has_proj && !has_view {
            atlas_failures.push("atlas projection missing".into());
        } else {
            if has_proj {
                if proj_sym {
                    atlas_critical = true;
                    atlas_failures.push("atlas projection symlink refused".into());
                } else {
                    match obs.read_regular("atlas/projection.json") {
                        Err(RegularReadError::NotRegular(e)) => {
                            atlas_critical = true;
                            atlas_failures
                                .push(format!("atlas/projection.json is not a regular file: {e}"));
                        }
                        Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                            atlas_unreadable.push("read_permission:atlas/projection.json".into());
                        }
                        Err(RegularReadError::Io(e)) => {
                            return Err(PlaneError::Io(format!("read atlas/projection.json: {e}")));
                        }
                        Ok(raw) => {
                            let parsed = std::str::from_utf8(&raw)
                                .ok()
                                .and_then(|text| parse_json(text).ok());
                            if let Some(atlas) = replayed_atlas.as_ref() {
                                let expected_proj = JsonValue::obj(vec![
                                    ("witness_head", JsonValue::str_val(&witness_head)),
                                    ("record_count", JsonValue::from(witness_count as u64)),
                                    ("applied_seq", JsonValue::from(atlas.applied_seq)),
                                    ("cut_digest", JsonValue::str_val(atlas.cut_digest())),
                                ]);
                                if parsed.as_ref() == Some(&expected_proj) {
                                    atlas_ok_notes.push(
                                        "atlas projection and cut_digest match witness head".into(),
                                    );
                                } else {
                                    let proj_count = parsed
                                        .as_ref()
                                        .and_then(|v| v.get("record_count"))
                                        .and_then(JsonValue::as_u64);
                                    let shown = proj_count
                                        .map_or_else(|| "invalid".to_string(), |n| n.to_string());
                                    atlas_failures.push(format!(
                                        "atlas stale/divergent (proj_count={shown}, witness_count={witness_count})"
                                    ));
                                }
                            }
                        }
                    }
                }
            }

            if has_view {
                if view_sym {
                    atlas_critical = true;
                    atlas_failures.push("atlas.view symlink refused".into());
                } else {
                    match obs.read_regular("atlas.view") {
                        Err(RegularReadError::NotRegular(e)) => {
                            atlas_critical = true;
                            atlas_failures.push(format!("atlas.view is not a regular file: {e}"));
                        }
                        Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                            atlas_unreadable.push("read_permission:atlas.view".into());
                        }
                        Err(RegularReadError::Io(e)) => {
                            return Err(PlaneError::Io(format!("read atlas.view: {e}")));
                        }
                        Ok(raw) => {
                            let parsed = std::str::from_utf8(&raw)
                                .ok()
                                .and_then(|text| parse_json(text).ok());
                            let view_seq = parsed
                                .as_ref()
                                .and_then(|v| v.get("applied_seq"))
                                .and_then(JsonValue::as_i64)
                                .unwrap_or(-1);
                            // A server writes the view when it starts and stops, so it can be
                            // behind the log. It has to be exactly what the log gave at that record.
                            let seen = usize::try_from(view_seq)
                                .ok()
                                .and_then(|s| verified_records.get(..s));
                            match seen {
                                None => {
                                    atlas_failures.push(format!(
                                        "live atlas.view stale/divergent (applied_seq={view_seq}, witness_count={witness_count})"
                                    ));
                                }
                                Some(prefix) => {
                                    let rebuilt_view = if prefix.len() == verified_records.len()
                                        && let Some(atlas) = replayed_atlas.as_ref()
                                    {
                                        Ok(atlas.to_query_json())
                                    } else {
                                        HostedAtlas::rebuild_from_records(prefix)
                                            .map(|a| a.to_query_json())
                                    };
                                    match rebuilt_view {
                                        Err(e) => {
                                            if !replay_failed {
                                                atlas_failures.push(format!(
                                                    "atlas.view: atlas rebuild from witness failed: {e}"
                                                ));
                                            }
                                        }
                                        Ok(expected_json) => {
                                            let exact_match =
                                                parsed.as_ref() == Some(&expected_json);
                                            let behind = i64::try_from(witness_count)
                                                .unwrap_or(i64::MAX)
                                                - view_seq;
                                            if exact_match && behind > 0 {
                                                atlas_ok_notes.push(format!(
                                                    "atlas.view matches the log up to record {view_seq}. {behind} newer records are not in it yet"
                                                ));
                                            } else if exact_match {
                                                atlas_ok_notes.push(
                                                    "live atlas.view and cut_digest match witness head"
                                                        .into(),
                                                );
                                            } else {
                                                atlas_failures.push(format!(
                                                    "live atlas.view stale/divergent (applied_seq={view_seq}, witness_count={witness_count})"
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        if !atlas_failures.is_empty() {
            let repair = if replay_failed {
                "reconcile_witness_chain_from_anchor"
            } else {
                "rebuild_atlas_from_witness"
            };
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Failed,
                severity: if atlas_critical {
                    "critical".into()
                } else {
                    "warning".into()
                },
                detail: atlas_failures.join("; "),
                repair_action: Some(repair.into()),
                missing_prerequisites: atlas_unreadable,
            });
        } else if !atlas_unreadable.is_empty() {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::DidNotRun,
                severity: "warning".into(),
                detail: format!("cannot read atlas file(s): {}", atlas_unreadable.join(", ")),
                repair_action: None,
                missing_prerequisites: atlas_unreadable,
            });
        } else {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: atlas_ok_notes.join("; "),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        }
    }

    // Check 3: Vault witness chain and sealed custody envelope (FOS-INV-23).
    let (mut vault_finding, vault_verified) = check_vault_custody(&mut obs)?;
    if vault_finding.status == CheckStatus::Failed && is_pending_mmr_detail(&vault_finding.detail) {
        vault_finding.repair_action = Some(SETTLE_PENDING_MMR_REPAIR.into());
        vault_finding.missing_prerequisites.clear();
    }
    findings.push(vault_finding);

    // Check 4: Identity authority witness chain and replay (FOS-INV-19).
    let (identity_finding, identity_verified) = check_identity_authority(&mut obs)?;
    findings.push(identity_finding);

    // Check 5: Local crash store and sealed crash partition integrity (REL.05 / REL.06).
    findings.push(check_crash_store(&mut obs)?);

    // Check 6: Depot journals, published roots, and content-addressed object integrity (FOS-INV-22).
    let mut verified_obj_count = 0usize;
    let mut verified_domain_objects: BTreeSet<(String, String)> = BTreeSet::new();
    let mut corrupt_objects: Vec<String> = Vec::new();
    let mut depot_journal_errors: Vec<String> = Vec::new();
    let mut unreadable_depot: Vec<String> = Vec::new();
    let mut unreadable_paths: BTreeSet<String> = BTreeSet::new();
    let mut verified_journals: Option<VerifiedDepotJournals> = None;
    let mut roots_log_unread = false;
    let depot_sym = obs.is_symlink("depot");
    let has_depot = depot_sym || obs.exists("depot");
    if depot_sym {
        corrupt_objects.push("depot".into());
    } else if has_depot {
        match obs.inspect_dir("depot")? {
            DirReadResult::Missing => {}
            DirReadResult::NotDir => {
                corrupt_objects.push("depot".into());
            }
            DirReadResult::PermissionDenied => {
                roots_log_unread = true;
                unreadable_paths.insert("depot".into());
                unreadable_depot.push("read_permission:depot".into());
            }
            DirReadResult::Entries { .. } => {
                (verified_journals, roots_log_unread) = check_depot_journals(
                    &mut obs,
                    &mut depot_journal_errors,
                    &mut unreadable_depot,
                )?;
                if obs.is_symlink("depot/objects") {
                    corrupt_objects.push("depot/objects".into());
                } else {
                    match obs.inspect_dir("depot/objects")? {
                        DirReadResult::Missing => {}
                        DirReadResult::NotDir => {
                            corrupt_objects.push("depot/objects".into());
                        }
                        DirReadResult::PermissionDenied => {
                            unreadable_paths.insert("depot/objects".into());
                            unreadable_depot.push("read_permission:depot/objects".into());
                        }
                        DirReadResult::Entries {
                            files,
                            subdirs,
                            symlinks,
                            other,
                        } => {
                            for sym in symlinks {
                                corrupt_objects.push(sym);
                            }
                            for item in other {
                                corrupt_objects.push(item);
                            }
                            for sub in subdirs {
                                corrupt_objects.push(sub);
                            }
                            for fname in &files {
                                let rel = format!("depot/objects/{fname}");
                                match obs.read_regular(&rel) {
                                    Ok(bytes) => {
                                        let actual = blake3_hex(&bytes);
                                        verified_obj_count += 1;
                                        if actual != *fname {
                                            corrupt_objects.push(fname.clone());
                                        }
                                    }
                                    Err(RegularReadError::NotRegular(_)) => {
                                        corrupt_objects.push(fname.clone());
                                    }
                                    Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                                        unreadable_paths.insert(rel.clone());
                                        unreadable_depot.push(format!("read_permission:{rel}"));
                                    }
                                    Err(RegularReadError::Io(e)) => {
                                        return Err(PlaneError::Io(format!("read {rel}: {e}")));
                                    }
                                }
                            }
                        }
                    }
                }
                // Also verify real `depotd::Depot::open_hosted` domain fan-out objects:
                // `depot/domains/<domain>/objects/<2-char-fan>/<blake3_hex>`.
                if obs.is_symlink("depot/domains") {
                    corrupt_objects.push("depot/domains".into());
                } else {
                    match obs.inspect_dir("depot/domains")? {
                        DirReadResult::Missing => {}
                        DirReadResult::NotDir => {
                            corrupt_objects.push("depot/domains".into());
                        }
                        DirReadResult::PermissionDenied => {
                            unreadable_paths.insert("depot/domains".into());
                            unreadable_depot.push("read_permission:depot/domains".into());
                        }
                        DirReadResult::Entries {
                            files: dom_files,
                            subdirs,
                            symlinks,
                            other: dom_other,
                        } => {
                            for sym in symlinks {
                                corrupt_objects.push(format!("domains/{sym}"));
                            }
                            for item in dom_other {
                                corrupt_objects.push(format!("domains/{item}"));
                            }
                            for stray in dom_files {
                                corrupt_objects.push(format!("domains/{stray}"));
                            }
                            for domain in subdirs {
                                let obj_root = format!("depot/domains/{domain}/objects");
                                if obs.is_symlink(&obj_root) {
                                    corrupt_objects.push(format!("{domain}/objects"));
                                    continue;
                                }
                                match obs.inspect_dir(&obj_root)? {
                                    DirReadResult::Missing => {}
                                    DirReadResult::NotDir => {
                                        corrupt_objects.push(format!("{domain}/objects"));
                                    }
                                    DirReadResult::PermissionDenied => {
                                        unreadable_paths.insert(obj_root.clone());
                                        unreadable_depot
                                            .push(format!("read_permission:{obj_root}"));
                                    }
                                    DirReadResult::Entries {
                                        files: root_files,
                                        subdirs: fan_dirs,
                                        symlinks: root_syms,
                                        other: root_other,
                                    } => {
                                        for sym in root_syms {
                                            corrupt_objects.push(format!("{domain}/{sym}"));
                                        }
                                        for item in root_other {
                                            corrupt_objects.push(format!("{domain}/{item}"));
                                        }
                                        for stray in root_files {
                                            corrupt_objects.push(format!("{domain}/{stray}"));
                                        }
                                        for fan in fan_dirs {
                                            let fan_dir = format!("{obj_root}/{fan}");
                                            if obs.is_symlink(&fan_dir) {
                                                corrupt_objects.push(format!("{domain}/{fan}"));
                                                continue;
                                            }
                                            match obs.inspect_dir(&fan_dir)? {
                                                DirReadResult::Missing => {}
                                                DirReadResult::NotDir => {
                                                    corrupt_objects.push(format!("{domain}/{fan}"));
                                                }
                                                DirReadResult::PermissionDenied => {
                                                    unreadable_paths.insert(fan_dir.clone());
                                                    unreadable_depot
                                                        .push(format!("read_permission:{fan_dir}"));
                                                }
                                                DirReadResult::Entries {
                                                    files: fan_files,
                                                    subdirs: fan_subdirs,
                                                    symlinks: fan_syms,
                                                    other: fan_other,
                                                } => {
                                                    for sym in fan_syms {
                                                        corrupt_objects
                                                            .push(format!("{domain}/{sym}"));
                                                    }
                                                    for item in fan_other {
                                                        corrupt_objects
                                                            .push(format!("{domain}/{item}"));
                                                    }
                                                    for sub in fan_subdirs {
                                                        corrupt_objects
                                                            .push(format!("{domain}/{fan}/{sub}"));
                                                    }
                                                    if fan.len() != 2
                                                        || !fan.bytes().all(|b| {
                                                            b.is_ascii_digit()
                                                                || (b'a'..=b'f').contains(&b)
                                                        })
                                                    {
                                                        corrupt_objects
                                                            .push(format!("{domain}/{fan}"));
                                                        continue;
                                                    }
                                                    for fname in fan_files {
                                                        if is_depot_temp_file(&fan, &fname) {
                                                            continue;
                                                        }
                                                        let rel = format!("{fan_dir}/{fname}");
                                                        match obs.read_regular(&rel) {
                                                            Ok(bytes) => {
                                                                let actual = blake3_hex(&bytes);
                                                                let actual_hex = actual
                                                                    .strip_prefix("blake3:")
                                                                    .unwrap_or(&actual);
                                                                verified_obj_count += 1;
                                                                if actual_hex != fname
                                                                    || !actual_hex.starts_with(&fan)
                                                                {
                                                                    corrupt_objects.push(format!(
                                                                        "{domain}/{fname}"
                                                                    ));
                                                                } else {
                                                                    verified_domain_objects.insert(
                                                                        (domain.clone(), actual),
                                                                    );
                                                                }
                                                            }
                                                            Err(RegularReadError::NotRegular(
                                                                _,
                                                            )) => {
                                                                corrupt_objects.push(format!(
                                                                    "{domain}/{fname}"
                                                                ));
                                                            }
                                                            Err(RegularReadError::Io(e))
                                                                if is_perm_denied(&e) =>
                                                            {
                                                                unreadable_paths
                                                                    .insert(rel.clone());
                                                                unreadable_depot.push(format!(
                                                                    "read_permission:{rel}"
                                                                ));
                                                            }
                                                            Err(RegularReadError::Io(e)) => {
                                                                return Err(PlaneError::Io(
                                                                    format!("read {rel}: {e}"),
                                                                ));
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Verify that every active published (non-withdrawn) root has its object(s) on disk,
    // and that every published root recorded in `witness.log` has a matching `ADD_ROOT`
    // frame in `depot/roots.log`.
    // When `depot/roots.log` could not be read, withdrawals cannot be determined from the
    // plane log alone; what the unread file would decide is reported as `DidNotRun`.
    struct RequiredRoot<'a> {
        domain: &'a str,
        root_name: &'a str,
        owner: &'a str,
        closure: Vec<String>,
    }
    let mut required_roots: Vec<RequiredRoot<'_>> = Vec::new();
    let mut visible_verified_roots: BTreeSet<(String, String)> = BTreeSet::new();
    let mut visible_verified_objects: BTreeSet<(String, String)> = BTreeSet::new();
    if let Some(journals) = verified_journals.as_ref() {
        for root in journals.active_roots() {
            if depot_root_visible(&root.owner, false) {
                visible_verified_roots.insert((root.domain.clone(), root.root_name.clone()));
            }
            required_roots.push(RequiredRoot {
                domain: root.domain.as_str(),
                root_name: root.root_name.as_str(),
                owner: root.owner.as_str(),
                closure: journals.transitive_closure(root),
            });
        }
    }
    let mut uncovered_depot_roots: Vec<UncoveredDepotRoot> = Vec::new();
    if !roots_log_unread
        && depot_journal_errors.is_empty()
        && !depot_sym
        && !corrupt_objects.iter().any(|c| c == "depot")
        && let Some(atlas) = replayed_atlas.as_ref()
    {
        for (key, root) in &atlas.depot_roots {
            let covered = verified_journals.as_ref().is_some_and(|j| {
                j.covers_published_root(&key.0, &key.1, &root.digest, root.generation)
            });
            if !covered {
                uncovered_depot_roots.push(UncoveredDepotRoot {
                    domain: key.0.clone(),
                    root_name: key.1.clone(),
                    owner: root.owner.clone(),
                    generation: root.generation,
                });
            } else if depot_root_visible(&root.owner, false) {
                visible_verified_roots.insert(key.clone());
            }
        }
    }
    let mut missing_depot_roots: Vec<MissingDepotRoot> = Vec::new();
    for RequiredRoot {
        domain,
        root_name,
        owner,
        closure,
    } in required_roots
    {
        for digest in closure {
            if verified_domain_objects.contains(&(domain.to_string(), digest.clone())) {
                if depot_root_visible(owner, false) {
                    visible_verified_objects.insert((domain.to_string(), digest));
                }
                continue;
            }
            let hex = digest.strip_prefix("blake3:").unwrap_or(digest.as_str());
            let fan = if hex.len() >= 2 { &hex[..2] } else { "" };
            let obj_key = format!("{domain}/{hex}");
            let obj_dir = format!("depot/domains/{domain}/objects");
            let fan_dir = format!("{obj_dir}/{fan}");
            let obj_rel = format!("{fan_dir}/{hex}");
            let already_corrupt = depot_sym
                || corrupt_objects.iter().any(|c| {
                    c == "depot"
                        || c == "depot/domains"
                        || c == &format!("{domain}/objects")
                        || c == &format!("{domain}/{fan}")
                        || c == &obj_key
                });
            let path_unreadable = unreadable_paths.contains("depot")
                || unreadable_paths.contains("depot/domains")
                || unreadable_paths.contains(&obj_dir)
                || (!fan.is_empty() && unreadable_paths.contains(&fan_dir))
                || (!fan.is_empty() && unreadable_paths.contains(&obj_rel));
            if !already_corrupt && !path_unreadable {
                missing_depot_roots.push(MissingDepotRoot {
                    domain: domain.to_string(),
                    root_name: root_name.to_string(),
                    owner: owner.to_string(),
                    digest,
                });
            }
        }
    }

    let frames_verified = verified_journals
        .as_ref()
        .map_or(0, VerifiedDepotJournals::frames_verified);
    let depot_hard_failure = !corrupt_objects.is_empty() || !depot_journal_errors.is_empty();
    let depot_unreadable = !unreadable_depot.is_empty();
    if depot_hard_failure || !missing_depot_roots.is_empty() || !uncovered_depot_roots.is_empty() {
        let mut missing_prereqs = Vec::new();
        let mut seen_prereqs: BTreeSet<String> = BTreeSet::new();
        for bad in &corrupt_objects {
            let replica = format!("repair/depot_replica/{bad}");
            if !obs.exists(&replica) && seen_prereqs.insert(replica.clone()) {
                missing_prereqs.push(replica);
            }
        }
        for missing_root in &missing_depot_roots {
            let hex = missing_root
                .digest
                .strip_prefix("blake3:")
                .unwrap_or(&missing_root.digest);
            let replica = format!("repair/depot_replica/{}/{hex}", missing_root.domain);
            if !obs.exists(&replica) && seen_prereqs.insert(replica.clone()) {
                missing_prereqs.push(replica);
            }
        }
        missing_prereqs.extend(unreadable_depot);
        let mut detail_parts = Vec::new();
        if !corrupt_objects.is_empty() {
            detail_parts.push(format!(
                "corrupt depot objects: {}",
                corrupt_objects.join(",")
            ));
        }
        if !depot_journal_errors.is_empty() {
            detail_parts.push(format!(
                "corrupt depot journals: {}",
                depot_journal_errors.join("; ")
            ));
        }
        if !uncovered_depot_roots.is_empty() {
            let uncovered_desc: Vec<String> = uncovered_depot_roots
                .iter()
                .map(|u| format!("{}/{} (gen {})", u.domain, u.root_name, u.generation))
                .collect();
            detail_parts.push(format!(
                "published depot roots missing or cut back in {DEPOT_ROOTS_FILE}: {}",
                uncovered_desc.join(", ")
            ));
        }
        if !missing_depot_roots.is_empty() {
            let missing_desc: Vec<String> = missing_depot_roots
                .iter()
                .map(|m| format!("{}/{} ({})", m.domain, m.root_name, m.digest))
                .collect();
            detail_parts.push(format!(
                "missing published depot objects: {}",
                missing_desc.join(", ")
            ));
        }
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-22".into(),
            status: CheckStatus::Failed,
            severity: "critical".into(),
            detail: detail_parts.join("; "),
            repair_action: Some("refetch_depot_objects_from_verified_replica".into()),
            missing_prerequisites: missing_prereqs,
        });
    } else if depot_unreadable {
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-22".into(),
            status: CheckStatus::DidNotRun,
            severity: "warning".into(),
            detail: format!(
                "unreadable depot entries ({}); verified {verified_obj_count} readable depot objects",
                unreadable_depot.join(", ")
            ),
            repair_action: None,
            missing_prerequisites: unreadable_depot,
        });
    } else if verified_obj_count == 0 && frames_verified == 0 {
        let (detail, prereq) = if !has_depot {
            ("depot directory absent; 0 objects checked", "depot")
        } else {
            (
                "no depot objects present; 0 objects checked",
                "depot_objects",
            )
        };
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-22".into(),
            status: CheckStatus::DidNotRun,
            severity: "info".into(),
            detail: detail.into(),
            repair_action: None,
            missing_prerequisites: vec![prereq.into()],
        });
    } else {
        let detail = if frames_verified > 0 {
            format!(
                "verified {verified_obj_count} depot objects and {frames_verified} journal frames"
            )
        } else {
            format!("verified {verified_obj_count} depot objects")
        };
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-22".into(),
            status: CheckStatus::Passed,
            severity: "info".into(),
            detail,
            repair_action: None,
            missing_prerequisites: Vec::new(),
        });
    }

    // Check 6: Zero-write self-check (`fos-3yqs`): combines observer write traps with
    // pre/post profile tree content + inode/ctime/mtime metadata diffs so real disk
    // mutations raise `observed_writes` even without `inject_forbidden_write`.
    let post = snapshot_tree_counted(profile_root, &mut snapshot_reads)?;
    obs.record_reads(snapshot_reads);
    let tree_mutations = count_tree_mutations(&pre, &post);
    let observed_writes = obs.writes_attempted().saturating_add(tree_mutations);
    let tree_unchanged = pre.files == post.files && tree_mutations == 0;
    let zero_writes_ok = observed_writes == 0 && tree_unchanged;
    findings.push(CheckFinding {
        check_id: "readonly_zero_writes".into(),
        invariant: "REL.05".into(),
        status: if zero_writes_ok {
            CheckStatus::Passed
        } else {
            CheckStatus::Failed
        },
        severity: if zero_writes_ok {
            "info".into()
        } else {
            "critical".into()
        },
        detail: format!(
            "reads={} writes={} trapped_writes={} tree_mutations={} tree_unchanged={tree_unchanged}; checked observer write traps and pre/post profile tree content+inode/ctime/mtime metadata; kernel syscall write interception and writes outside profile_root are not checked",
            obs.reads_performed(),
            observed_writes,
            obs.writes_attempted(),
            tree_mutations,
        ),
        repair_action: None,
        missing_prerequisites: Vec::new(),
    });

    let overall_status = compute_overall_status(&findings);

    Ok(DoctorReport {
        overall_status,
        observed_reads: obs.reads_performed(),
        observed_writes,
        pre_tree_digest: Some(pre.combined_digest),
        post_tree_digest: Some(post.combined_digest),
        tree_unchanged,
        findings,
        missing_depot_roots,
        uncovered_depot_roots,
        depot_hard_failure,
        depot_unreadable,
        depot_visible_verified_objects: visible_verified_objects.len(),
        depot_visible_verified_roots: visible_verified_roots.len(),
        depot_verified_journals: verified_journals,
        vault_verified,
        identity_verified,
    })
}

fn seed_healthy_profile(dir: &Path) -> Result<(String, String), PlaneError> {
    let jail = ProfileJail::open(dir)?;
    let mut witness = HostedWitness::open(&jail, "witness.log")?;
    let rec1 = witness.append(
        "op-genesis-1",
        "system/init",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("profile.init")),
            ("key", JsonValue::str_val("host.mode")),
            ("value", JsonValue::str_val("strict")),
        ]),
    )?;
    let rec2 = witness.append(
        "op-genesis-2",
        "system/init",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("lease.acquire")),
            ("path", JsonValue::str_val("src/")),
        ]),
    )?;
    let records = HostedWitness::verify_and_read_all(&jail, "witness.log")?;
    let atlas = HostedAtlas::rebuild_from_records(&records)?;
    let atlas_dir = dir.join("atlas");
    fs::create_dir_all(&atlas_dir).map_err(|e| PlaneError::Io(e.to_string()))?;
    let proj = JsonValue::obj(vec![
        ("witness_head", JsonValue::str_val(&rec2.record_hash)),
        ("record_count", JsonValue::from(records.len() as u64)),
        ("applied_seq", JsonValue::from(atlas.applied_seq)),
        ("cut_digest", JsonValue::str_val(atlas.cut_digest())),
    ]);
    fs::write(
        atlas_dir.join("projection.json"),
        proj.to_canonical_string(),
    )
    .map_err(|e| PlaneError::Io(e.to_string()))?;

    let obj_bytes = b"FRANKENOS-DEPOT-OBJECT-PAYLOAD-V1";
    let obj_digest = blake3_hex(obj_bytes);
    let obj_dir = dir.join("depot/objects");
    fs::create_dir_all(&obj_dir).map_err(|e| PlaneError::Io(e.to_string()))?;
    fs::write(obj_dir.join(&obj_digest), obj_bytes).map_err(|e| PlaneError::Io(e.to_string()))?;

    let rep_dir = dir.join("repair/depot_replica");
    fs::create_dir_all(&rep_dir).map_err(|e| PlaneError::Io(e.to_string()))?;
    fs::write(rep_dir.join(&obj_digest), obj_bytes).map_err(|e| PlaneError::Io(e.to_string()))?;
    fs::write(dir.join("repair/witness_backup.anchor"), &rec1.record_hash)
        .map_err(|e| PlaneError::Io(e.to_string()))?;
    Ok((obj_digest, rec2.record_hash))
}

/// Run integrated `REL.05 G2` suite (`fos-3yqs`, `fos-bmkt`, `fos-znsu`).
pub fn run_rel05_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let healthy_dir = profile_root.join("healthy");
    let damaged_dir = profile_root.join("damaged_missing_prereq");
    let _ = seed_healthy_profile(&healthy_dir)?;
    let (obj_digest, _) = seed_healthy_profile(&damaged_dir)?;

    // 1. Healthy diagnosis: Passed, 0 writes, bit-identical pre/post tree (`fos-3yqs`)!
    let rep_healthy = diagnose_profile_readonly(&healthy_dir, false)?;
    let healthy_ok = rep_healthy.overall_status == CheckStatus::Passed
        && rep_healthy.observed_writes == 0
        && rep_healthy.observed_reads > 0
        && rep_healthy.tree_unchanged;

    // 2. Seeded write negative control: ANY write attempt (even no-op) fails `readonly_zero_writes` (`fos-3yqs`)!
    let rep_write_trap = diagnose_profile_readonly(&healthy_dir, true)?;
    let write_trap_caught = rep_write_trap.overall_status == CheckStatus::Failed
        && rep_write_trap.observed_writes == 1
        && rep_write_trap
            .findings
            .iter()
            .any(|f| f.check_id == "readonly_zero_writes" && f.status == CheckStatus::Failed);

    // 3. `fos-bmkt`: Present damaged fixture (corrupt Depot object + stale Atlas)
    //    AND remove the repair prerequisite replica -> diagnose BOTH conditions
    //    AND leave the damaged image completely unchanged (0 writes, identical digest)!
    fs::write(
        damaged_dir.join(format!("depot/objects/{obj_digest}")),
        b"CORRUPTED-DEPOT-BYTES",
    )
    .map_err(|e| PlaneError::Io(e.to_string()))?;
    fs::write(
        damaged_dir.join("atlas/projection.json"),
        "{\"record_count\":0,\"witness_head\":\"stale\"}",
    )
    .map_err(|e| PlaneError::Io(e.to_string()))?;
    fs::remove_file(damaged_dir.join(format!("repair/depot_replica/{obj_digest}")))
        .map_err(|e| PlaneError::Io(e.to_string()))?;

    let rep_damaged = diagnose_profile_readonly(&damaged_dir, false)?;
    let depot_finding = rep_damaged
        .findings
        .iter()
        .find(|f| f.check_id == "depot_object_integrity");
    let atlas_finding = rep_damaged
        .findings
        .iter()
        .find(|f| f.check_id == "atlas_witness_agreement");
    let missing_prereq_reported = depot_finding.is_some_and(|f| {
        f.status == CheckStatus::Failed
            && f.missing_prerequisites
                .iter()
                .any(|p| p.contains(&obj_digest))
    });
    let atlas_drift_reported = atlas_finding.is_some_and(|f| f.status == CheckStatus::Failed);
    let fos_bmkt_ok = rep_damaged.overall_status == CheckStatus::Failed
        && missing_prereq_reported
        && atlas_drift_reported
        && rep_damaged.observed_writes == 0
        && rep_damaged.tree_unchanged;

    // 4. Missing profile root returns `DidNotRun`, never falsely green!
    let rep_missing = diagnose_profile_readonly(&profile_root.join("does-not-exist"), false)?;
    let missing_did_not_run = rep_missing.overall_status == CheckStatus::DidNotRun;

    let fos_3yqs_ok = healthy_ok
        && write_trap_caught
        && rep_damaged.observed_writes == 0
        && rep_damaged.tree_unchanged;
    let all_passed = fos_3yqs_ok && fos_bmkt_ok && missing_did_not_run;

    Ok(JsonValue::obj(vec![
        ("suite", JsonValue::str_val("rel05")),
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::from(attempt)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("qualifies_g3_fix", JsonValue::Bool(false)),
        ("fos_3yqs", JsonValue::Bool(fos_3yqs_ok)),
        ("fos_bmkt", JsonValue::Bool(fos_bmkt_ok)),
        (
            "missing_profile_did_not_run",
            JsonValue::Bool(missing_did_not_run),
        ),
        ("healthy_reads", JsonValue::from(rep_healthy.observed_reads)),
        (
            "healthy_writes",
            JsonValue::from(rep_healthy.observed_writes),
        ),
        (
            "damaged_writes",
            JsonValue::from(rep_damaged.observed_writes),
        ),
        (
            "damaged_tree_digest",
            rep_damaged
                .post_tree_digest
                .as_deref()
                .map_or(JsonValue::Null, JsonValue::str_val),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_DOCTOR_DIR: AtomicU64 = AtomicU64::new(1);

    struct TempProfile(PathBuf);
    impl TempProfile {
        fn new(tag: &str) -> Self {
            let n = NEXT_DOCTOR_DIR.fetch_add(1, Ordering::SeqCst);
            let dir = PathBuf::from(format!("/tmp/fos-doc-u-{}-{n}-{tag}", std::process::id()));
            if dir.exists() {
                fs::remove_dir_all(&dir).expect("clean prior dir");
            }
            fs::create_dir_all(&dir).expect("mkdir");
            Self(dir)
        }
    }
    impl Drop for TempProfile {
        fn drop(&mut self) {
            #[expect(clippy::let_underscore_must_use, reason = "best-effort temp cleanup")]
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    /// Catches the old `observed_writes: obs.writes_attempted()` implementation where
    /// `observed_writes` stayed 0 unless `inject_forbidden_write` was true.
    #[test]
    fn fos_rel05_observed_writes_rises_on_real_tree_write_without_negative_control() {
        let dir = TempProfile::new("real-write");
        let _ = seed_healthy_profile(&dir.0).expect("seed");

        let report = diagnose_profile_readonly_with_hook(&dir.0, false, |root| {
            fs::write(root.join("stray_mutation.txt"), b"unexpected").expect("write stray");
        })
        .expect("diagnose");
        assert!(
            report.observed_writes >= 1,
            "real profile write must raise observed_writes without inject_forbidden_write"
        );
        assert!(!report.tree_unchanged);
        assert_eq!(report.overall_status, CheckStatus::Failed);
        let ro = report
            .findings
            .iter()
            .find(|f| f.check_id == "readonly_zero_writes")
            .expect("readonly_zero_writes finding");
        assert_eq!(ro.status, CheckStatus::Failed);
        assert!(ro.detail.contains("not checked"));
    }

    /// Catches content-only pre/post hashing missing an atomic same-bytes replacement.
    #[test]
    fn fos_rel05_observed_writes_rises_on_same_bytes_atomic_replace() {
        let dir = TempProfile::new("same-bytes");
        let _ = seed_healthy_profile(&dir.0).expect("seed");

        let report = diagnose_profile_readonly_with_hook(&dir.0, false, |root| {
            let log = root.join("witness.log");
            let tmp = root.join("witness.log.replace");
            let bytes = fs::read(&log).expect("read witness");
            fs::write(&tmp, &bytes).expect("write same bytes");
            fs::rename(&tmp, &log).expect("replace witness atomically");
        })
        .expect("diagnose");
        assert!(
            report.pre_tree_digest.is_some(),
            "existing profile must record pre_tree_digest"
        );
        assert_eq!(
            report.pre_tree_digest, report.post_tree_digest,
            "same-bytes replacement preserves content digest"
        );
        assert!(
            report.observed_writes >= 1,
            "inode/ctime change on same-bytes replace must raise observed_writes"
        );
        assert!(!report.tree_unchanged);
        assert_eq!(report.overall_status, CheckStatus::Failed);
    }

    /// Refusal: missing profile root returns DidNotRun with null tree digests rather than empty strings.
    #[test]
    fn fos_rel05_missing_profile_root_returns_did_not_run() {
        let dir = TempProfile::new("missing");
        let rep = diagnose_profile_readonly(&dir.0.join("absent"), false).expect("diagnose");
        assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
        assert_eq!(rep.observed_writes, 0);
        assert_eq!(rep.pre_tree_digest, None);
        assert_eq!(rep.post_tree_digest, None);
    }

    /// #58882 D2: a FIFO at `witness.log`, `atlas/projection.json`, or `atlas.view`
    /// must not hang `diagnose_profile_readonly`, and a directory at any of those paths
    /// must fail that specific check cleanly rather than aborting with `Err(PlaneError::Io)`.
    #[test]
    fn part_58882_d2_fifo_and_dir_never_hang_or_abort_doctor() {
        use std::process::Command;
        use std::sync::mpsc;
        use std::thread;
        use std::time::Duration;

        fn mkfifo(path: &Path) {
            let status = Command::new("mkfifo")
                .arg(path)
                .status()
                .expect("run mkfifo");
            assert!(status.success(), "mkfifo failed for {}", path.display());
        }

        fn run_bounded(
            dir: &Path,
            fifo_to_unblock: Option<&Path>,
        ) -> Result<DoctorReport, PlaneError> {
            let root = dir.to_path_buf();
            let (tx, rx) = mpsc::channel();
            let handle = thread::spawn(move || {
                let res = diagnose_profile_readonly(&root, false);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "receiver may have timed out"
                )]
                let _ = tx.send(res);
            });
            match rx.recv_timeout(Duration::from_secs(2)) {
                Ok(res) => {
                    handle.join().expect("doctor thread panicked");
                    res
                }
                Err(_) => {
                    if let Some(fifo) = fifo_to_unblock {
                        // Unblock a hung O_RDONLY FIFO open so the worker thread exits cleanly.
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort FIFO unblock"
                        )]
                        let _ = fs::OpenOptions::new().write(true).open(fifo);
                    }
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "cleaning up timed-out thread"
                    )]
                    let _ = handle.join();
                    panic!(
                        "diagnose_profile_readonly hung on FIFO in {}",
                        dir.display()
                    );
                }
            }
        }

        // 1. FIFO at witness.log -> Check 1 Failed without hanging; Check 2 DidNotRun; Check 3/4 present.
        let dir1 = TempProfile::new("d2-witness-fifo");
        let _ = seed_healthy_profile(&dir1.0).expect("seed");
        let wpath = dir1.0.join("witness.log");
        fs::remove_file(&wpath).unwrap();
        mkfifo(&wpath);
        let rep = run_bounded(&dir1.0, Some(&wpath)).expect("witness FIFO must return Ok(report)");
        assert_eq!(rep.overall_status, CheckStatus::Failed);
        assert_eq!(
            rep.findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed
        );
        assert_eq!(
            rep.findings
                .iter()
                .find(|f| f.check_id == "atlas_witness_agreement")
                .unwrap()
                .status,
            CheckStatus::DidNotRun
        );

        // 2. Directory at witness.log -> Ok(report) with Check 1 Failed (not Err(PlaneError::Io)).
        let dir2 = TempProfile::new("d2-witness-dir");
        let _ = seed_healthy_profile(&dir2.0).expect("seed");
        let wdir = dir2.0.join("witness.log");
        fs::remove_file(&wdir).unwrap();
        fs::create_dir(&wdir).unwrap();
        let rep = run_bounded(&dir2.0, None).expect("witness dir must return Ok(report)");
        assert_eq!(rep.overall_status, CheckStatus::Failed);
        assert_eq!(
            rep.findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed
        );

        // 3. FIFO and directory at atlas/projection.json -> Check 1 Passed, Check 2 Failed.
        for is_fifo in [true, false] {
            let dir = TempProfile::new(if is_fifo {
                "d2-proj-fifo"
            } else {
                "d2-proj-dir"
            });
            let _ = seed_healthy_profile(&dir.0).expect("seed");
            let p = dir.0.join("atlas/projection.json");
            fs::remove_file(&p).unwrap();
            if is_fifo {
                mkfifo(&p);
            } else {
                fs::create_dir(&p).unwrap();
            }
            let rep = run_bounded(&dir.0, is_fifo.then_some(p.as_path()))
                .expect("atlas/projection.json non-regular must return Ok(report)");
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "witness_chain_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "atlas_witness_agreement")
                    .unwrap()
                    .status,
                CheckStatus::Failed
            );
        }

        // 4. FIFO and directory at atlas.view (with projection.json absent) -> Check 1 Passed, Check 2 Failed.
        for is_fifo in [true, false] {
            let dir = TempProfile::new(if is_fifo {
                "d2-view-fifo"
            } else {
                "d2-view-dir"
            });
            let _ = seed_healthy_profile(&dir.0).expect("seed");
            fs::remove_file(dir.0.join("atlas/projection.json")).unwrap();
            let p = dir.0.join("atlas.view");
            if is_fifo {
                mkfifo(&p);
            } else {
                fs::create_dir(&p).unwrap();
            }
            let rep = run_bounded(&dir.0, is_fifo.then_some(p.as_path()))
                .expect("atlas.view non-regular must return Ok(report)");
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "witness_chain_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "atlas_witness_agreement")
                    .unwrap()
                    .status,
                CheckStatus::Failed
            );
        }
    }

    /// #58882 D3: unreadable files (`chmod 000` / `EACCES`) on `witness.log`,
    /// `atlas/projection.json`, or a depot object must produce `Ok(DoctorReport)` with
    /// the affected check marked `DidNotRun` (naming the missing read permission) while
    /// unaffected checks still run, rather than aborting with `Err(PlaneError::Io)`.
    #[test]
    fn part_58882_d3_unreadable_entries_yield_did_not_run_not_abort() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        // 1. Unreadable witness.log -> Check 1 DidNotRun, Check 2 DidNotRun, Check 3 Passed.
        let dir1 = TempProfile::new("d3-witness-eacces");
        let _ = seed_healthy_profile(&dir1.0).expect("seed");
        let wpath = dir1.0.join("witness.log");
        let _guard1 = RestoreMode(wpath.clone(), 0o600);
        fs::set_permissions(&wpath, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        // Skip only if running as root where mode 000 stays readable.
        if fs::read(&wpath).is_err() {
            let rep = diagnose_profile_readonly(&dir1.0, false)
                .expect("unreadable witness.log must not abort diagnose_profile_readonly");
            assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
            let w_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_eq!(w_finding.status, CheckStatus::DidNotRun);
            assert!(
                !w_finding.missing_prerequisites.is_empty(),
                "unreadable witness.log must report missing prerequisite: {w_finding:?}"
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
        }

        // 2. Unreadable atlas/projection.json -> Check 1 Passed, Check 2 DidNotRun, Check 3 Passed.
        let dir2 = TempProfile::new("d3-atlas-eacces");
        let _ = seed_healthy_profile(&dir2.0).expect("seed");
        let apath = dir2.0.join("atlas/projection.json");
        let _guard2 = RestoreMode(apath.clone(), 0o600);
        fs::set_permissions(&apath, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        if fs::read(&apath).is_err() {
            let rep = diagnose_profile_readonly(&dir2.0, false)
                .expect("unreadable atlas/projection.json must not abort");
            assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "witness_chain_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "atlas_witness_agreement")
                    .unwrap()
                    .status,
                CheckStatus::DidNotRun
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
        }

        // 3. Unreadable depot object -> Check 1 & 2 Passed, Check 3 DidNotRun.
        let dir3 = TempProfile::new("d3-depot-eacces");
        let (obj_digest, _) = seed_healthy_profile(&dir3.0).expect("seed");
        let opath = dir3.0.join(format!("depot/objects/{obj_digest}"));
        let _guard3 = RestoreMode(opath.clone(), 0o600);
        fs::set_permissions(&opath, fs::Permissions::from_mode(0o000)).expect("chmod 000");
        if fs::read(&opath).is_err() {
            let rep = diagnose_profile_readonly(&dir3.0, false)
                .expect("unreadable depot object must not abort");
            assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "witness_chain_integrity")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
            assert_eq!(
                rep.findings
                    .iter()
                    .find(|f| f.check_id == "atlas_witness_agreement")
                    .unwrap()
                    .status,
                CheckStatus::Passed
            );
            let depot_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap();
            assert_eq!(depot_finding.status, CheckStatus::DidNotRun);
            assert!(!depot_finding.missing_prerequisites.is_empty());
        }
    }

    /// #58882 D4: when both `atlas/projection.json` and `atlas.view` exist, Check 2
    /// must validate BOTH and fail if `atlas.view` is corrupt or divergent even while
    /// `atlas/projection.json` matches the witness log.
    #[test]
    fn part_58882_d4_corrupt_atlas_view_caught_even_when_projection_json_valid() {
        let dir = TempProfile::new("d4-both-atlas");
        let _ = seed_healthy_profile(&dir.0).expect("seed");
        // Plant corrupt atlas.view alongside valid atlas/projection.json.
        fs::write(dir.0.join("atlas.view"), b"{corrupt json").expect("write corrupt atlas.view");

        let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
        assert_eq!(rep.overall_status, CheckStatus::Failed);
        let atlas = rep
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .unwrap();
        assert_eq!(
            atlas.status,
            CheckStatus::Failed,
            "corrupt atlas.view must fail Check 2 even when projection.json is valid: {atlas:?}"
        );
        assert!(
            atlas.detail.contains("atlas.view"),
            "detail should name atlas.view: {atlas:?}"
        );

        // Replace with valid atlas.view matching the witness -> Check 2 now passes.
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let rebuilt = HostedAtlas::rebuild_from_records(&records).unwrap();
        fs::write(
            dir.0.join("atlas.view"),
            rebuilt.to_query_json().to_canonical_string(),
        )
        .expect("write valid atlas.view");
        let rep_ok = diagnose_profile_readonly(&dir.0, false).expect("diagnose valid both");
        assert_eq!(
            rep_ok
                .findings
                .iter()
                .find(|f| f.check_id == "atlas_witness_agreement")
                .unwrap()
                .status,
            CheckStatus::Passed
        );
    }

    /// #58882 D5: Check 2 must surface the real `HostedAtlas::rebuild_from_records` error
    /// instead of swallowing it behind `proj_count=N, witness_count=N`, and Check 1 must
    /// note a 0-byte `witness.log` explicitly as empty/genesis rather than "verified 0 chained records".
    #[test]
    fn part_58882_d5_surfaces_atlas_rebuild_error_and_marks_empty_witness_explicitly() {
        // (a) Valid hash-chained witness.log whose payload fails HostedAtlas::rebuild_from_records.
        let dir1 = TempProfile::new("d5-rebuild-err");
        let jail1 = ProfileJail::open(&dir1.0).expect("jail");
        let mut witness = HostedWitness::open(&jail1, "witness.log").expect("open witness");
        let rec = witness
            .append(
                "op-bad-lease",
                "alice",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![
                    ("event", JsonValue::str_val("lease.renew")),
                    ("path", JsonValue::str_val("src/")),
                    ("lease_id", JsonValue::str_val("lease-1")),
                    ("fence_token", JsonValue::Int(1)),
                ]),
            )
            .expect("append valid-chain but replay-invalid lease.renew");
        fs::create_dir_all(dir1.0.join("atlas")).unwrap();
        let proj = JsonValue::obj(vec![
            ("witness_head", JsonValue::str_val(&rec.record_hash)),
            ("record_count", JsonValue::Int(1)),
            ("applied_seq", JsonValue::Int(1)),
            ("cut_digest", JsonValue::str_val("blake3:dummy")),
        ]);
        fs::write(
            dir1.0.join("atlas/projection.json"),
            proj.to_canonical_string(),
        )
        .unwrap();

        let rep1 = diagnose_profile_readonly(&dir1.0, false).expect("diagnose");
        let atlas1 = rep1
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .unwrap();
        assert_eq!(atlas1.status, CheckStatus::Failed);
        assert!(
            atlas1.detail.contains("rebuild") && atlas1.detail.contains("not held"),
            "Check 2 must surface the real rebuild_from_records error, got: {:?}",
            atlas1.detail
        );

        // (b) 0-byte witness.log with matching empty atlas.view explicitly notes empty/genesis state.
        let dir2 = TempProfile::new("d5-empty-witness");
        fs::write(dir2.0.join("witness.log"), b"").unwrap();
        let empty_atlas = HostedAtlas::rebuild_from_records(&[]).unwrap();
        fs::write(
            dir2.0.join("atlas.view"),
            empty_atlas.to_query_json().to_canonical_string(),
        )
        .unwrap();
        let rep2 = diagnose_profile_readonly(&dir2.0, false).expect("diagnose empty");
        let w2 = rep2
            .findings
            .iter()
            .find(|f| f.check_id == "witness_chain_integrity")
            .unwrap();
        assert_eq!(w2.status, CheckStatus::Passed);
        assert!(
            w2.detail.contains("empty") && !w2.detail.contains("verified 0 chained"),
            "0-byte witness.log must explicitly note empty/genesis state, got: {:?}",
            w2.detail
        );
    }

    /// #58882 D6: `diagnose_profile_readonly` and `ProfileJail` must agree on symlinked
    /// `profile_root` paths: allow a symlink pointing to a valid private profile directory
    /// (just like `ProfileJail::open_existing`), and refuse a symlink pointing to a
    /// forbidden live host path (e.g. `/etc`) with `LivePathForbidden` instead of walking it.
    #[test]
    fn part_58882_d6_profile_root_symlink_matches_plane_policy() {
        use std::os::unix::fs::symlink;

        let dir = TempProfile::new("d6-real");
        let _ = seed_healthy_profile(&dir.0).expect("seed");
        let holder = TempProfile::new("d6-links");

        // (a) Symlink to valid private profile directory: plane allows it -> doctor allows it.
        let good_link = holder.0.join("good-profile-link");
        symlink(&dir.0, &good_link).expect("symlink valid profile");
        assert!(
            ProfileJail::open_existing(&good_link).is_ok(),
            "plane allows symlink to valid private profile dir"
        );
        let rep = diagnose_profile_readonly(&good_link, false)
            .expect("doctor must also allow symlink to valid private profile dir");
        assert_eq!(rep.overall_status, CheckStatus::Passed);

        // (b) Symlink to forbidden live host path (`/etc`): plane refuses -> doctor must refuse.
        let bad_link = holder.0.join("bad-etc-link");
        symlink("/etc", &bad_link).expect("symlink /etc");
        assert!(
            matches!(
                ProfileJail::open_existing(&bad_link),
                Err(PlaneError::LivePathForbidden(_))
            ),
            "plane refuses symlink to /etc"
        );
        let bad_res = diagnose_profile_readonly(&bad_link, false);
        assert!(
            matches!(bad_res, Err(PlaneError::LivePathForbidden(_))),
            "doctor must refuse symlink to forbidden live path with LivePathForbidden, got {bad_res:?}"
        );
    }

    /// #58882 D1: when `depot/` is absent (no objects checked), `depot_object_integrity`
    /// must say `DidNotRun` rather than `Passed` ("verified 0"), while the profile as a
    /// whole remains `Passed` (healthy); and unexpected entries inside `depot/` (FIFOs,
    /// stray subdirs/files outside 2-char fan dirs, or corrupt `*.tmp`) must fail Check 3.
    #[test]
    fn part_58882_d1_missing_depot_is_did_not_run_yet_profile_healthy_and_stray_entries_fail() {
        use std::process::Command;

        // (a) Healthy profile without `depot/`: Check 3 = DidNotRun, overall = Passed.
        let dir1 = TempProfile::new("d1-no-depot");
        let _ = seed_healthy_profile(&dir1.0).expect("seed");
        fs::remove_dir_all(dir1.0.join("depot")).expect("remove depot/");
        let rep1 = diagnose_profile_readonly(&dir1.0, false).expect("diagnose no depot");
        let depot1 = rep1
            .findings
            .iter()
            .find(|f| f.check_id == "depot_object_integrity")
            .unwrap();
        assert_eq!(
            depot1.status,
            CheckStatus::DidNotRun,
            "missing depot/ checked 0 objects and must report DidNotRun: {depot1:?}"
        );
        assert!(
            depot1.missing_prerequisites.iter().any(|p| p == "depot"),
            "missing depot/ should list `depot` prerequisite: {depot1:?}"
        );
        assert_eq!(
            rep1.overall_status,
            CheckStatus::Passed,
            "a healthy profile without depot/ must remain Passed overall: {:?}",
            rep1.findings
        );

        // (b) Stray FIFO inside depot/objects -> Check 3 Failed (not silently skipped or hanging).
        let dir2 = TempProfile::new("d1-fifo-depot");
        let _ = seed_healthy_profile(&dir2.0).expect("seed");
        let fifo = dir2.0.join("depot/objects/stray-fifo");
        assert!(
            Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        let rep2 = diagnose_profile_readonly(&dir2.0, false).expect("diagnose fifo depot");
        assert_eq!(
            rep2.findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed,
            "stray FIFO inside depot/objects must fail Check 3"
        );

        // (c) Stray subdir inside depot/objects -> Check 3 Failed.
        let dir3 = TempProfile::new("d1-subdir-depot");
        let _ = seed_healthy_profile(&dir3.0).expect("seed");
        fs::create_dir(dir3.0.join("depot/objects/unexpected-dir")).unwrap();
        let rep3 = diagnose_profile_readonly(&dir3.0, false).expect("diagnose subdir depot");
        assert_eq!(
            rep3.findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed,
            "unexpected subdir inside depot/objects must fail Check 3"
        );

        // (d) Stray file directly in depot/domains/d/objects/ (outside 2-char fan dir)
        //     and corrupt *.tmp file inside a 2-char fan dir -> both fail Check 3.
        let dir4 = TempProfile::new("d1-stray-domain");
        let _ = seed_healthy_profile(&dir4.0).expect("seed");
        let dom_objs = dir4.0.join("depot/domains/hosted_mvp/objects");
        fs::create_dir_all(&dom_objs).unwrap();
        fs::write(dom_objs.join("stray-root-file"), b"corrupt").unwrap();
        let rep4 = diagnose_profile_readonly(&dir4.0, false).expect("diagnose stray domain file");
        assert_eq!(
            rep4.findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed,
            "stray file directly under depot/domains/<d>/objects must fail Check 3"
        );

        let dir5 = TempProfile::new("d1-tmp-domain");
        let _ = seed_healthy_profile(&dir5.0).expect("seed");
        let fan = dir5.0.join("depot/domains/hosted_mvp/objects/ab");
        fs::create_dir_all(&fan).unwrap();
        fs::write(fan.join("corrupt.tmp"), b"garbage").unwrap();
        let rep5 = diagnose_profile_readonly(&dir5.0, false).expect("diagnose corrupt .tmp");
        assert_eq!(
            rep5.findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap()
                .status,
            CheckStatus::Failed,
            "corrupt *.tmp inside fan dir must fail Check 3"
        );
    }

    /// #58974: a real `depotd` crash-leftover temp file (`<64-hex>.tmp.<pid>.<seq>`)
    /// inside a domain fan dir must not be reported as a damaged object, and wide
    /// `u64` (`> i64::MAX`) attempt values in `run_rel05_integrated` must not wrap negative.
    #[test]
    fn part_58974_depotd_crash_temp_file_not_reported_as_corrupt_and_wide_attempt_not_negative() {
        let dir = TempProfile::new("58974-depot-tmp");
        let _ = seed_healthy_profile(&dir.0).expect("seed");
        let fan = dir.0.join("depot/domains/hosted_mvp/objects/ab");
        fs::create_dir_all(&fan).unwrap();
        let hex64 = format!("ab{}", "0".repeat(62));
        fs::write(
            fan.join(format!("{hex64}.tmp.4242.7")),
            b"partial-crash-tmp",
        )
        .unwrap();

        let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
        let depot = rep
            .findings
            .iter()
            .find(|f| f.check_id == "depot_object_integrity")
            .unwrap();
        assert_eq!(
            depot.status,
            CheckStatus::Passed,
            "depotd crash temp file `<hex>.tmp.<pid>.<seq>` must not be flagged as corrupt: {depot:?}"
        );
        assert_eq!(rep.overall_status, CheckStatus::Passed);

        let wide = (i64::MAX as u64) + 1;
        let run_dir = TempProfile::new("58974-wide");
        let report = run_rel05_integrated(&run_dir.0, "wide", wide).expect("run_rel05");
        assert_eq!(
            report.get("attempt").and_then(JsonValue::as_u64),
            Some(wide),
            "run_rel05_integrated must not wrap wide attempt negative: {report:?}"
        );
    }

    /// Stranger audit Part 1 (Finding 3): `inspect_dir` must not silently skip non-UTF-8
    /// stray/corrupt files in `depot/`, and Check 2 must catch a tampered `applied_seq`
    /// in `atlas/projection.json`.
    #[test]
    fn stranger_p1_non_utf8_depot_entry_and_tampered_projection_applied_seq_must_fail() {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;

        // (a) Non-UTF-8 stray file inside depot/objects must fail Check 3 (on filesystems
        //     supporting non-UTF-8 names, such as Linux ext4/tmpfs).
        let dir1 = TempProfile::new("stranger-p1-nonutf8");
        let _ = seed_healthy_profile(&dir1.0).expect("seed");
        let bad_path = dir1
            .0
            .join("depot/objects")
            .join(OsStr::from_bytes(b"corrupt\xffobj"));
        if fs::write(&bad_path, b"corrupt-non-utf8").is_ok() {
            let rep = diagnose_profile_readonly(&dir1.0, false).expect("diagnose");
            let depot = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .unwrap();
            assert_eq!(
                depot.status,
                CheckStatus::Failed,
                "non-UTF-8 file in depot/objects must fail depot_object_integrity, not pass: {depot:?}"
            );
            assert_eq!(rep.overall_status, CheckStatus::Failed);
        }

        // (b) Tampered `applied_seq` in `atlas/projection.json` must fail Check 2.
        let dir2 = TempProfile::new("stranger-p1-proj-seq");
        let _ = seed_healthy_profile(&dir2.0).expect("seed");
        let proj_path = dir2.0.join("atlas/projection.json");
        let mut proj = parse_json(&fs::read_to_string(&proj_path).unwrap()).unwrap();
        if let JsonValue::Object(ref mut map) = proj {
            map.insert("applied_seq".into(), JsonValue::Int(999_999));
        }
        fs::write(&proj_path, proj.to_canonical_string()).unwrap();
        let rep2 = diagnose_profile_readonly(&dir2.0, false).expect("diagnose");
        let atlas2 = rep2
            .findings
            .iter()
            .find(|f| f.check_id == "atlas_witness_agreement")
            .unwrap();
        assert_eq!(
            atlas2.status,
            CheckStatus::Failed,
            "tampered applied_seq in atlas/projection.json must fail Check 2: {atlas2:?}"
        );
    }

    /// Table test for full plane replay (`Replay::from_records`) over the entire log
    /// and whole-object `atlas/projection.json` comparison (`fos-bmkt`, `fos-3yqs`).
    /// Catches doctor checking only `HostedAtlas` up to `atlas.view`'s `applied_seq`
    /// or comparing only four selected fields of `atlas/projection.json`.
    #[test]
    fn fos_bmkt_doctor_replay_and_projection_whole_table() {
        use crate::bus::HostedState;

        enum ReplayDamage {
            AtlasAfterView,
            ApprovalAfterView,
            SessionAfterView,
            ConfigAfterView,
            RecordedAfterView,
            ProjectionExtraKey,
        }

        let cases = [
            ("atlas_after_view", ReplayDamage::AtlasAfterView, true),
            ("approval_after_view", ReplayDamage::ApprovalAfterView, true),
            ("session_after_view", ReplayDamage::SessionAfterView, true),
            ("config_after_view", ReplayDamage::ConfigAfterView, true),
            ("recorded_after_view", ReplayDamage::RecordedAfterView, true),
            (
                "projection_extra_key",
                ReplayDamage::ProjectionExtraKey,
                false,
            ),
        ];

        for (tag, damage, open_must_fail) in cases {
            let dir = TempProfile::new(tag);
            let _ = seed_healthy_profile(&dir.0).expect("seed");
            let jail = ProfileJail::open(&dir.0).expect("jail");
            let base_records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let base_atlas = HostedAtlas::rebuild_from_records(&base_records).unwrap();
            fs::write(
                dir.0.join("atlas.view"),
                base_atlas.to_query_json().to_canonical_string(),
            )
            .unwrap();

            // Every row starts from a profile that passes.
            let baseline = diagnose_profile_readonly(&dir.0, false).expect("baseline diagnose");
            assert_eq!(
                baseline.overall_status,
                CheckStatus::Passed,
                "{tag}: baseline must pass: {:?}",
                baseline.findings
            );

            match damage {
                ReplayDamage::ProjectionExtraKey => {
                    let proj_path = dir.0.join("atlas/projection.json");
                    let mut doc = parse_json(&fs::read_to_string(&proj_path).unwrap()).unwrap();
                    if let JsonValue::Object(ref mut fields) = doc {
                        fields.insert("forged".into(), JsonValue::Bool(true));
                    }
                    fs::write(&proj_path, doc.to_canonical_string()).unwrap();
                }
                _ => {
                    // Remove `atlas/projection.json` so only the earlier `atlas.view` prefix
                    // remains, forcing diagnosis to catch invalid records past `atlas.view`.
                    fs::remove_file(dir.0.join("atlas/projection.json")).unwrap();
                    let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
                    match damage {
                        ReplayDamage::AtlasAfterView => {
                            w.append(
                                "op-bad-atlas",
                                "alice",
                                WitnessKind::SessionEvent,
                                JsonValue::obj(vec![
                                    ("event", JsonValue::str_val("lease.renew")),
                                    ("path", JsonValue::str_val("src/")),
                                    ("lease_id", JsonValue::str_val("lease-missing")),
                                    ("fence_token", JsonValue::Int(1)),
                                ]),
                            )
                            .unwrap();
                        }
                        ReplayDamage::ApprovalAfterView => {
                            w.append(
                                "op-bad-approval",
                                "alice",
                                WitnessKind::OpIntent,
                                JsonValue::obj(vec![
                                    ("method", JsonValue::str_val("approval.challenge")),
                                    ("effect_identity", JsonValue::str_val("eff-1")),
                                ]),
                            )
                            .unwrap();
                        }
                        ReplayDamage::SessionAfterView => {
                            w.append(
                                "op-bad-session",
                                "alice",
                                WitnessKind::SessionRegister,
                                JsonValue::obj(vec![
                                    ("session_id", JsonValue::str_val("sess-bad")),
                                    ("alias", JsonValue::str_val("alice")),
                                    ("zone_id", JsonValue::str_val("z1")),
                                    ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
                                    ("secret_digest", JsonValue::str_val("blake3:aa")),
                                ]),
                            )
                            .unwrap();
                        }
                        ReplayDamage::ConfigAfterView => {
                            w.append(
                                "op-bad-config",
                                "alice",
                                WitnessKind::OpCommit,
                                JsonValue::obj(vec![(
                                    "method",
                                    JsonValue::str_val("config.commit"),
                                )]),
                            )
                            .unwrap();
                        }
                        ReplayDamage::RecordedAfterView => {
                            w.append(
                                "op-bad-recorded",
                                "alice",
                                WitnessKind::OpCommit,
                                JsonValue::obj(vec![(
                                    "method",
                                    JsonValue::str_val("exposure.reserve"),
                                )]),
                            )
                            .unwrap();
                        }
                        ReplayDamage::ProjectionExtraKey => unreachable!(),
                    }
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("damaged diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            assert_eq!(
                rep.overall_status,
                CheckStatus::Failed,
                "{tag}: damaged profile must fail: {:?}",
                rep.findings
            );
            let atlas_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "atlas_witness_agreement")
                .expect("atlas_witness_agreement finding");
            assert_eq!(
                atlas_finding.status,
                CheckStatus::Failed,
                "{tag}: atlas_witness_agreement must fail: {atlas_finding:?}"
            );
            if open_must_fail {
                assert!(
                    HostedState::open(jail).is_err(),
                    "{tag}: HostedState::open must also refuse this log"
                );
            }
        }
    }

    /// Table test for vault witness + sealed custody, identity authority witness,
    /// and Depot journals (`fos-bmkt`, `fos-3yqs`).
    /// Catches doctor ignoring vault, identity, or Depot journal stores and reporting
    /// `Passed` over stores that nobody read.
    #[test]
    fn fos_bmkt_doctor_other_stores_offline_table() {
        use crate::identity::{FirstAuthorityManifest, IdentityAuthority};
        use crate::secrets::{ObservedBootProfile, SecretsVault, SimulatedSealPolicy, VaultRole};
        use depotd::{Depot, ObjectKind};

        fn seed_full_profile(dir: &Path) -> PathBuf {
            let jail = ProfileJail::open(dir).expect("jail");
            let mut witness = HostedWitness::open(&jail, "witness.log").expect("witness");
            witness
                .append(
                    "op-seed-1",
                    "system/init",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![("method", JsonValue::str_val("profile.init"))]),
                )
                .expect("append witness");
            let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
            fs::write(
                dir.join("atlas.view"),
                atlas.to_query_json().to_canonical_string(),
            )
            .unwrap();

            // Vault with a real sealed secret (`secrets-witness.log` + `secrets-custody.sealed`).
            let vault_w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).expect("vault witness");
            let seal_policy = SimulatedSealPolicy {
                expected_release_profile: "frankenos-hosted-v1".into(),
                min_rollback_floor: 1,
                host_config_digest: blake3_hex(b"frankenos-hosted-config-v1"),
            };
            let boot_profile = ObservedBootProfile {
                release_profile: seal_policy.expected_release_profile.clone(),
                rollback_counter: 1,
                host_config_digest: seal_policy.host_config_digest.clone(),
                release_signed: true,
            };
            let mut vault = SecretsVault::open(
                vault_w,
                Some("offline-doctor-vault-passphrase"),
                seal_policy,
                boot_profile,
            );
            let op_role = VaultRole::OperatorUnlock {
                operator_id: "operator/alice".into(),
            };
            vault
                .unlock_vault(&op_role, "offline-doctor-vault-passphrase")
                .expect("unlock vault");
            vault
                .add_secret(&op_role, "api-key", b"super-secret-value".to_vec())
                .expect("add secret");

            // Identity authority with real enrollment (`identity-witness.log`).
            let id_w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).expect("id witness");
            let mut id_auth =
                IdentityAuthority::open(HOSTED_IDENTITY_HOST_ID, "host-chal-v1", id_w);
            id_auth
                .enroll_first_authority(&FirstAuthorityManifest {
                    enrollment_id: "enr-doc-1".into(),
                    host_id: HOSTED_IDENTITY_HOST_ID.into(),
                    host_challenge: "host-chal-v1".into(),
                    measured_image_digest: blake3_hex(b"img-v1"),
                    login_key_id: "k-login".into(),
                    login_pubkey_fp: "fp-login".into(),
                    approval_key_id: "k-approve".into(),
                    approval_pubkey_fp: "fp-approve".into(),
                    recovery_key_id: "k-recover".into(),
                    recovery_pubkey_fp: "fp-recover".into(),
                })
                .expect("enroll identity");

            // Real Depot with published root + journals (`pin_wal.log`, `roots.log`).
            let mut depot = Depot::open_hosted(&dir.join("depot")).expect("open depot");
            let put = depot
                .put(
                    "hosted_mvp",
                    ObjectKind::Blob,
                    b"depot-journal-test-payload",
                    &[],
                    "tx-doc-1",
                    "alice",
                )
                .expect("depot put");
            let published = depot
                .publish_root("doc-root", &put.pub_id, &put.digest, put.generation, false)
                .expect("publish root");
            let hex = published.digest.strip_prefix("blake3:").unwrap();
            dir.join("depot/domains/hosted_mvp/objects")
                .join(&hex[..2])
                .join(hex)
        }

        enum StoreDamage {
            TamperVaultWitness,
            DeleteSealedCustody,
            CorruptSealedCustody,
            TamperIdentityWitness,
            InvalidIdentityReplay,
            CorruptPinWal,
            CorruptRootsLog,
        }

        let cases = [
            (
                "vault_log_tamper",
                StoreDamage::TamperVaultWitness,
                "vault_custody_integrity",
            ),
            (
                "vault_sealed_missing",
                StoreDamage::DeleteSealedCustody,
                "vault_custody_integrity",
            ),
            (
                "vault_sealed_corrupt",
                StoreDamage::CorruptSealedCustody,
                "vault_custody_integrity",
            ),
            (
                "id_log_tamper",
                StoreDamage::TamperIdentityWitness,
                "identity_authority_integrity",
            ),
            (
                "id_replay_invalid",
                StoreDamage::InvalidIdentityReplay,
                "identity_authority_integrity",
            ),
            (
                "depot_pin_wal",
                StoreDamage::CorruptPinWal,
                "depot_object_integrity",
            ),
            (
                "depot_roots_log",
                StoreDamage::CorruptRootsLog,
                "depot_object_integrity",
            ),
        ];

        for (tag, damage, expected_check) in cases {
            let dir = TempProfile::new(tag);
            let _obj_path = seed_full_profile(&dir.0);

            // Every row starts from a passing profile.
            let base = diagnose_profile_readonly(&dir.0, false).expect("baseline");
            assert_eq!(
                base.overall_status,
                CheckStatus::Passed,
                "{tag}: baseline must pass: {:?}",
                base.findings
            );
            let vault_base = base
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");
            assert_eq!(vault_base.status, CheckStatus::Passed);
            assert!(
                vault_base
                    .detail
                    .contains("not decrypted without passphrase"),
                "vault finding must disclose that encrypted payload was not decrypted: {vault_base:?}"
            );
            let depot_base = base
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .expect("depot finding");
            assert_eq!(depot_base.invariant, "FOS-INV-22");
            assert_eq!(depot_base.status, CheckStatus::Passed);

            match damage {
                StoreDamage::TamperVaultWitness => {
                    let p = dir.0.join(VAULT_WITNESS_FILE);
                    let mut raw = fs::read(&p).unwrap();
                    raw[10] ^= 0x01;
                    fs::write(&p, raw).unwrap();
                }
                StoreDamage::DeleteSealedCustody => {
                    fs::remove_file(dir.0.join(CUSTODY_FILE)).unwrap();
                }
                StoreDamage::CorruptSealedCustody => {
                    fs::write(dir.0.join(CUSTODY_FILE), b"{\"schema\":1}").unwrap();
                }
                StoreDamage::TamperIdentityWitness => {
                    let p = dir.0.join(IDENTITY_WITNESS_FILE);
                    let mut raw = fs::read(&p).unwrap();
                    raw[10] ^= 0x01;
                    fs::write(&p, raw).unwrap();
                }
                StoreDamage::InvalidIdentityReplay => {
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut id_w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    id_w.append(
                        "sec08-99",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("identity.revoke_key")),
                            ("key_id", JsonValue::str_val("no-such-key")),
                            ("epoch", JsonValue::Int(2)),
                        ]),
                    )
                    .unwrap();
                }
                StoreDamage::CorruptPinWal => {
                    let p = dir.0.join(DEPOT_PIN_WAL_FILE);
                    let mut raw = fs::read(&p).unwrap();
                    raw[0] = if raw[0] == b'a' { b'b' } else { b'a' };
                    fs::write(&p, raw).unwrap();
                }
                StoreDamage::CorruptRootsLog => {
                    let p = dir.0.join(DEPOT_ROOTS_FILE);
                    let mut raw = fs::read(&p).unwrap();
                    raw[0] = if raw[0] == b'a' { b'b' } else { b'a' };
                    fs::write(&p, raw).unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("damaged diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            assert_eq!(
                rep.overall_status,
                CheckStatus::Failed,
                "{tag}: expected overall Failed: {:?}",
                rep.findings
            );
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == expected_check)
                .unwrap_or_else(|| panic!("{tag}: missing finding `{expected_check}`"));
            assert_eq!(
                finding.status,
                CheckStatus::Failed,
                "{tag}: `{expected_check}` must be Failed: {finding:?}"
            );
            if matches!(damage, StoreDamage::DeleteSealedCustody) {
                assert!(
                    finding
                        .missing_prerequisites
                        .iter()
                        .any(|p| p == CUSTODY_FILE),
                    "missing sealed custody file must appear in missing_prerequisites: {finding:?}"
                );
            }
        }
    }

    /// Table test for active published Depot roots vs withdrawn roots (`fos-bmkt`, `fos-3yqs`).
    /// Catches doctor passing when one published root's object is deleted while another
    /// object remains on disk, or failing on a root that was legitimately withdrawn.
    #[test]
    fn fos_bmkt_doctor_published_roots_offline_table() {
        use depotd::{Depot, ObjectKind};

        enum RootCase {
            MissingActiveObject,
            WithdrawnRootRemoved,
            CorruptActiveObject,
        }

        let cases = [
            (
                "missing_active_root",
                RootCase::MissingActiveObject,
                CheckStatus::Failed,
            ),
            (
                "withdrawn_root_ok",
                RootCase::WithdrawnRootRemoved,
                CheckStatus::Passed,
            ),
            (
                "corrupt_active_root",
                RootCase::CorruptActiveObject,
                CheckStatus::Failed,
            ),
        ];

        for (tag, case, expected_status) in cases {
            let dir = TempProfile::new(tag);
            let jail = ProfileJail::open(&dir.0).expect("jail");
            let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
            let mut depot = Depot::open_hosted(&dir.0.join("depot")).unwrap();

            let mut paths = Vec::new();
            for (idx, (root_name, body)) in [
                ("keep-root", b"keep-bytes".as_slice()),
                ("victim-root", b"victim-bytes".as_slice()),
            ]
            .into_iter()
            .enumerate()
            {
                let put = depot
                    .put(
                        "hosted_mvp",
                        ObjectKind::Blob,
                        body,
                        &[],
                        &format!("tx-{idx}"),
                        "alice",
                    )
                    .unwrap();
                let published = depot
                    .publish_root(root_name, &put.pub_id, &put.digest, put.generation, false)
                    .unwrap();
                w.append(
                    &format!("op-pub-{idx}"),
                    "alice",
                    WitnessKind::DepotPublish,
                    JsonValue::obj(vec![
                        ("domain", JsonValue::str_val(&published.domain)),
                        ("root_name", JsonValue::str_val(&published.root_name)),
                        ("digest", JsonValue::str_val(&published.digest)),
                        ("generation", JsonValue::from(published.generation)),
                    ]),
                )
                .unwrap();
                let hex = published
                    .digest
                    .strip_prefix("blake3:")
                    .unwrap()
                    .to_string();
                paths.push((
                    hex.clone(),
                    dir.0
                        .join("depot/domains/hosted_mvp/objects")
                        .join(&hex[..2])
                        .join(&hex),
                ));
            }
            let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
            fs::write(
                dir.0.join("atlas.view"),
                atlas.to_query_json().to_canonical_string(),
            )
            .unwrap();

            let baseline = diagnose_profile_readonly(&dir.0, false).unwrap();
            assert_eq!(
                baseline.overall_status,
                CheckStatus::Passed,
                "{tag}: baseline must pass: {:?}",
                baseline.findings
            );

            let (victim_hex, victim_path) = &paths[1];
            match case {
                RootCase::MissingActiveObject => {
                    fs::remove_file(victim_path).unwrap();
                }
                RootCase::WithdrawnRootRemoved => {
                    depot.remove_root("hosted_mvp", "victim-root").unwrap();
                    fs::remove_file(victim_path).unwrap();
                }
                RootCase::CorruptActiveObject => {
                    fs::write(victim_path, b"TAMPERED-OBJECT-BYTES").unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).unwrap();
            assert_eq!(rep.observed_writes, 0, "{tag}");
            assert!(rep.tree_unchanged, "{tag}");
            assert_eq!(
                rep.overall_status, expected_status,
                "{tag}: unexpected overall status: {:?}",
                rep.findings
            );
            let depot_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .expect("depot finding");
            assert_eq!(
                depot_finding.status, expected_status,
                "{tag}: {depot_finding:?}"
            );
            if matches!(case, RootCase::MissingActiveObject) {
                assert!(
                    depot_finding
                        .missing_prerequisites
                        .iter()
                        .any(|p| p.contains(victim_hex.as_str())),
                    "missing active root object must list replica prerequisite: {depot_finding:?}"
                );
            }
        }
    }

    /// Verifies `ReadOnlyObserver` stops counting existence/symlink probes as reads
    /// while `diagnose_profile_readonly` includes `snapshot_tree` reads (`fos-3yqs`).
    #[test]
    fn fos_3yqs_observed_reads_counts_snapshots_not_existence_probes() {
        let dir = TempProfile::new("obs-reads");
        let _ = seed_healthy_profile(&dir.0).expect("seed");

        let mut obs = ReadOnlyObserver::new(&dir.0);
        assert!(obs.exists("witness.log"));
        assert!(!obs.exists("does-not-exist.log"));
        assert!(!obs.is_symlink("witness.log"));
        assert_eq!(
            obs.reads_performed(),
            0,
            "exists/is_symlink probes must not increment reads_performed"
        );
        obs.read_bytes("witness.log").expect("read witness");
        assert_eq!(obs.reads_performed(), 1);

        let mut snap_reads = 0u64;
        snapshot_tree_counted(&dir.0, &mut snap_reads).expect("snapshot");
        assert!(snap_reads > 0, "snapshot_tree must count its reads");

        let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
        assert!(
            rep.observed_reads >= snap_reads * 2,
            "observed_reads ({}) must include both pre and post tree snapshots ({snap_reads} each)",
            rep.observed_reads
        );
    }

    fn seed_minimal_plane(dir: &Path) {
        let jail = ProfileJail::open(dir).expect("jail");
        let mut witness = HostedWitness::open(&jail, "witness.log").expect("witness");
        witness
            .append(
                "op-min-1",
                "system/init",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![("method", JsonValue::str_val("profile.init"))]),
            )
            .expect("append witness");
        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        fs::write(
            dir.join("atlas.view"),
            atlas.to_query_json().to_canonical_string(),
        )
        .unwrap();
    }

    /// Store-vs-doctor parity for the secrets vault (`fos-bmkt`, `fos-3yqs`).
    /// Reuses healthy, pending-unlock, and damaged vault witness/envelope fixtures and
    /// requires `SecretsVault::open`, `SecretsVault::unlock_vault`, and
    /// `diagnose_profile_readonly` to follow the same byte-level rule on every row.
    #[test]
    fn fos_bmkt_doctor_vault_store_parity() {
        use crate::secrets::{ObservedBootProfile, SecretsVault, SimulatedSealPolicy, VaultRole};
        use std::os::unix::fs::{PermissionsExt, symlink};

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let pass = "vault-parity-test-passphrase";
        let op = VaultRole::OperatorUnlock {
            operator_id: "op".into(),
        };
        let policy = || SimulatedSealPolicy {
            expected_release_profile: "p1".into(),
            min_rollback_floor: 1,
            host_config_digest: "cfg1".into(),
        };
        let boot = || ObservedBootProfile {
            release_profile: "p1".into(),
            rollback_counter: 1,
            host_config_digest: "cfg1".into(),
            release_signed: true,
        };
        let seed_sealed = |dir: &Path| {
            seed_minimal_plane(dir);
            let jail = ProfileJail::open(dir).unwrap();
            let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
            let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
            v.unlock_vault(&op, pass).unwrap();
            v.add_secret(&op, "sec1", b"VAULT_PARITY_SECRET_V1".to_vec())
                .unwrap();
        };

        #[derive(Clone, Copy, PartialEq, Eq)]
        enum Expected {
            InOrder,
            PendingUnlock,
            Failed,
        }

        enum VaultCase {
            HealthyEmpty,
            HealthySealedRotateAndR3,
            HealthySealedWithOrphanPending,
            HealthySealedWithZeroModePending,
            PendingWithStaleMain,
            PendingWithMissingMain,
            ValidSealedWithSymlinkPending,
            ValidSealedWithDirPending,
            StaleMainWithSymlinkPending,
            MalformedCustodyBind,
            PostRevokeRotate,
            NullSummaryCustodyBind,
            NonCanonicalVersionPlus,
            UnsupportedSchema,
            ExtraTopLevelField,
            NonCanonicalWhitespace,
            UppercaseHexSalt,
            StaleSealedNoPending,
            StaleSealedDamagedPending,
            ForeignSealed,
            MissingSealed,
            MissingSealedDamagedPending,
            DamagedSealedWithFittingPending,
        }

        let cases = [
            ("healthy_empty", VaultCase::HealthyEmpty, Expected::InOrder),
            (
                "healthy_sealed_rotate_r3",
                VaultCase::HealthySealedRotateAndR3,
                Expected::InOrder,
            ),
            (
                "healthy_sealed_orphan_pending",
                VaultCase::HealthySealedWithOrphanPending,
                Expected::InOrder,
            ),
            (
                "healthy_sealed_zero_mode_pending",
                VaultCase::HealthySealedWithZeroModePending,
                Expected::InOrder,
            ),
            (
                "pending_stale_main",
                VaultCase::PendingWithStaleMain,
                Expected::PendingUnlock,
            ),
            (
                "pending_missing_main",
                VaultCase::PendingWithMissingMain,
                Expected::PendingUnlock,
            ),
            (
                "valid_sealed_symlink_pending",
                VaultCase::ValidSealedWithSymlinkPending,
                Expected::Failed,
            ),
            (
                "valid_sealed_dir_pending",
                VaultCase::ValidSealedWithDirPending,
                Expected::Failed,
            ),
            (
                "stale_main_symlink_pending",
                VaultCase::StaleMainWithSymlinkPending,
                Expected::Failed,
            ),
            (
                "malformed_custody_bind",
                VaultCase::MalformedCustodyBind,
                Expected::Failed,
            ),
            (
                "post_revoke_rotate",
                VaultCase::PostRevokeRotate,
                Expected::Failed,
            ),
            (
                "null_summary_bind",
                VaultCase::NullSummaryCustodyBind,
                Expected::Failed,
            ),
            (
                "non_canonical_version_plus",
                VaultCase::NonCanonicalVersionPlus,
                Expected::Failed,
            ),
            (
                "unsupported_schema",
                VaultCase::UnsupportedSchema,
                Expected::Failed,
            ),
            (
                "extra_field_sealed",
                VaultCase::ExtraTopLevelField,
                Expected::Failed,
            ),
            (
                "whitespace_sealed",
                VaultCase::NonCanonicalWhitespace,
                Expected::Failed,
            ),
            (
                "uppercase_hex_salt",
                VaultCase::UppercaseHexSalt,
                Expected::Failed,
            ),
            (
                "stale_sealed_no_pending",
                VaultCase::StaleSealedNoPending,
                Expected::Failed,
            ),
            (
                "stale_sealed_damaged_pending",
                VaultCase::StaleSealedDamagedPending,
                Expected::Failed,
            ),
            ("foreign_sealed", VaultCase::ForeignSealed, Expected::Failed),
            ("missing_sealed", VaultCase::MissingSealed, Expected::Failed),
            (
                "missing_sealed_damaged_pending",
                VaultCase::MissingSealedDamagedPending,
                Expected::Failed,
            ),
            (
                "damaged_sealed_fitting_pending",
                VaultCase::DamagedSealedWithFittingPending,
                Expected::Failed,
            ),
        ];

        for (tag, case, expected) in cases {
            let dir = TempProfile::new(&format!("vpar-{tag}"));
            let mut mode_guard: Option<RestoreMode> = None;
            match case {
                VaultCase::HealthyEmpty => {
                    seed_minimal_plane(&dir.0);
                    fs::write(dir.0.join(VAULT_WITNESS_FILE), b"").unwrap();
                }
                VaultCase::HealthySealedRotateAndR3 => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
                    v.unlock_vault(&op, pass).unwrap();
                    v.add_secret(&op, "sec1", b"SECRET_V1".to_vec()).unwrap();
                    v.rotate_secret(&op, "sec1", b"SECRET_V2".to_vec(), 1)
                        .unwrap();
                    v.explicit_r3_declassify_to_zone(&op, "sec1", "zone-declass")
                        .unwrap();
                }
                VaultCase::HealthySealedWithOrphanPending => {
                    seed_sealed(&dir.0);
                    fs::write(dir.0.join(PENDING_FILE), b"abandoned-regular-file").unwrap();
                }
                VaultCase::HealthySealedWithZeroModePending => {
                    seed_sealed(&dir.0);
                    let pend = dir.0.join(PENDING_FILE);
                    fs::write(&pend, b"unreadable-orphan-regular").unwrap();
                    fs::set_permissions(&pend, fs::Permissions::from_mode(0o000)).unwrap();
                    if fs::read(&pend).is_ok() {
                        eprintln!(
                            "SKIP: unreadable pending permission check is not strict because process can read mode 000 files"
                        );
                    }
                    mode_guard = Some(RestoreMode(pend, 0o600));
                }
                VaultCase::PendingWithStaleMain => {
                    seed_sealed(&dir.0);
                    let v1_bytes = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
                    v.unlock_vault(&op, pass).unwrap();
                    v.rotate_secret(&op, "sec1", b"VAULT_PARITY_SECRET_V2".to_vec(), 1)
                        .unwrap();
                    drop(v);
                    let v2_bytes = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    fs::write(dir.0.join(CUSTODY_FILE), v1_bytes).unwrap();
                    fs::write(dir.0.join(PENDING_FILE), v2_bytes).unwrap();
                }
                VaultCase::PendingWithMissingMain => {
                    seed_sealed(&dir.0);
                    let sealed = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    fs::remove_file(dir.0.join(CUSTODY_FILE)).unwrap();
                    fs::write(dir.0.join(PENDING_FILE), sealed).unwrap();
                }
                VaultCase::ValidSealedWithSymlinkPending => {
                    seed_sealed(&dir.0);
                    symlink(dir.0.join(CUSTODY_FILE), dir.0.join(PENDING_FILE)).unwrap();
                }
                VaultCase::ValidSealedWithDirPending => {
                    seed_sealed(&dir.0);
                    fs::create_dir(dir.0.join(PENDING_FILE)).unwrap();
                }
                VaultCase::StaleMainWithSymlinkPending => {
                    seed_sealed(&dir.0);
                    let v1_bytes = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
                    v.unlock_vault(&op, pass).unwrap();
                    v.rotate_secret(&op, "sec1", b"VAULT_PARITY_SECRET_V2".to_vec(), 1)
                        .unwrap();
                    drop(v);
                    let v2_target = dir.0.join("v2.copy");
                    fs::copy(dir.0.join(CUSTODY_FILE), &v2_target).unwrap();
                    fs::write(dir.0.join(CUSTODY_FILE), v1_bytes).unwrap();
                    symlink(&v2_target, dir.0.join(PENDING_FILE)).unwrap();
                }
                VaultCase::MalformedCustodyBind => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    w.append(
                        "sec05-1",
                        "op",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("actor", JsonValue::str_val("op")),
                            ("method", JsonValue::str_val("secret.custody_bind")),
                            ("summary", JsonValue::str_val("malformed-no-salt-prefix")),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        "sec05-2",
                        "op",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("actor", JsonValue::str_val("op")),
                            ("method", JsonValue::str_val("secret.custody_bind")),
                            (
                                "summary",
                                JsonValue::str_val(format!("salt:blake3:{}", "a".repeat(64))),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                VaultCase::PostRevokeRotate => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    for (op_id, method, summary) in [
                        ("sec05-1", "secret.add", "added:k1:v1"),
                        ("sec05-2", "secret.revoke", "revoked:k1"),
                        ("sec05-3", "secret.rotate", "rotated:k1:v2"),
                    ] {
                        w.append(
                            op_id,
                            "op",
                            WitnessKind::OpCommit,
                            JsonValue::obj(vec![
                                ("actor", JsonValue::str_val("op")),
                                ("method", JsonValue::str_val(method)),
                                ("summary", JsonValue::str_val(summary)),
                            ]),
                        )
                        .unwrap();
                    }
                }
                VaultCase::NullSummaryCustodyBind => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    w.append(
                        "sec05-1",
                        "op",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("actor", JsonValue::str_val("op")),
                            ("method", JsonValue::str_val("secret.custody_bind")),
                            ("summary", JsonValue::Null),
                        ]),
                    )
                    .unwrap();
                }
                VaultCase::NonCanonicalVersionPlus => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    w.append(
                        "sec05-1",
                        "op",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("actor", JsonValue::str_val("op")),
                            ("method", JsonValue::str_val("secret.add")),
                            ("summary", JsonValue::str_val("added:k1:v+1")),
                        ]),
                    )
                    .unwrap();
                }
                VaultCase::UnsupportedSchema => {
                    seed_sealed(&dir.0);
                    let p = dir.0.join(CUSTODY_FILE);
                    let mut doc = parse_json(&fs::read_to_string(&p).unwrap()).unwrap();
                    if let JsonValue::Object(ref mut m) = doc {
                        m.insert("schema".into(), JsonValue::Int(2));
                    }
                    fs::write(&p, doc.to_canonical_string()).unwrap();
                }
                VaultCase::ExtraTopLevelField => {
                    seed_sealed(&dir.0);
                    let p = dir.0.join(CUSTODY_FILE);
                    let mut doc = parse_json(&fs::read_to_string(&p).unwrap()).unwrap();
                    if let JsonValue::Object(ref mut m) = doc {
                        m.insert("extra".into(), JsonValue::str_val("injected"));
                    }
                    fs::write(&p, doc.to_canonical_string()).unwrap();
                }
                VaultCase::NonCanonicalWhitespace => {
                    seed_sealed(&dir.0);
                    let p = dir.0.join(CUSTODY_FILE);
                    let orig = fs::read_to_string(&p).unwrap();
                    fs::write(&p, format!(" {orig}\n")).unwrap();
                }
                VaultCase::UppercaseHexSalt => {
                    seed_sealed(&dir.0);
                    let p = dir.0.join(CUSTODY_FILE);
                    let mut doc = parse_json(&fs::read_to_string(&p).unwrap()).unwrap();
                    if let JsonValue::Object(ref mut m) = doc
                        && let Some(JsonValue::Str(s)) = m.get_mut("salt")
                    {
                        *s = s.to_ascii_uppercase();
                    }
                    fs::write(&p, doc.to_canonical_string()).unwrap();
                }
                VaultCase::StaleSealedNoPending => {
                    seed_sealed(&dir.0);
                    let v1_bytes = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
                    v.unlock_vault(&op, pass).unwrap();
                    v.rotate_secret(&op, "sec1", b"VAULT_PARITY_SECRET_V2".to_vec(), 1)
                        .unwrap();
                    drop(v);
                    fs::write(dir.0.join(CUSTODY_FILE), v1_bytes).unwrap();
                }
                VaultCase::StaleSealedDamagedPending => {
                    seed_sealed(&dir.0);
                    let v1_bytes = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
                    let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
                    v.unlock_vault(&op, pass).unwrap();
                    v.rotate_secret(&op, "sec1", b"VAULT_PARITY_SECRET_V2".to_vec(), 1)
                        .unwrap();
                    drop(v);
                    fs::write(dir.0.join(CUSTODY_FILE), v1_bytes).unwrap();
                    fs::write(dir.0.join(PENDING_FILE), b"{damaged").unwrap();
                }
                VaultCase::ForeignSealed => {
                    seed_sealed(&dir.0);
                    let other = TempProfile::new("vpar-foreign-src");
                    seed_sealed(&other.0);
                    let foreign = fs::read(other.0.join(CUSTODY_FILE)).unwrap();
                    fs::write(dir.0.join(CUSTODY_FILE), foreign).unwrap();
                }
                VaultCase::MissingSealed => {
                    seed_sealed(&dir.0);
                    fs::remove_file(dir.0.join(CUSTODY_FILE)).unwrap();
                }
                VaultCase::MissingSealedDamagedPending => {
                    seed_sealed(&dir.0);
                    fs::remove_file(dir.0.join(CUSTODY_FILE)).unwrap();
                    fs::write(dir.0.join(PENDING_FILE), b"{damaged").unwrap();
                }
                VaultCase::DamagedSealedWithFittingPending => {
                    seed_sealed(&dir.0);
                    let fitting = fs::read(dir.0.join(CUSTODY_FILE)).unwrap();
                    fs::write(dir.0.join(CUSTODY_FILE), b"{truncated").unwrap();
                    fs::write(dir.0.join(PENDING_FILE), fitting).unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");

            let jail = ProfileJail::open(&dir.0).unwrap();
            let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
            let mut vault = SecretsVault::open(w, Some(pass), policy(), boot());
            let open_settled = vault.custody_unsettled().is_none();

            match expected {
                Expected::InOrder => {
                    assert_eq!(
                        finding.status,
                        CheckStatus::Passed,
                        "{tag}: expected doctor Passed: {finding:?}"
                    );
                    assert_eq!(
                        rep.overall_status,
                        CheckStatus::Passed,
                        "{tag}: expected overall Passed"
                    );
                    assert!(
                        open_settled,
                        "{tag}: expected vault settled on open, got {:?}",
                        vault.custody_unsettled()
                    );
                    vault.unlock_vault(&op, pass).expect("in-order unlock");
                    assert!(
                        vault.custody_unsettled().is_none(),
                        "{tag}: expected vault settled after unlock"
                    );
                    assert!(
                        !dir.0.join(PENDING_FILE).exists(),
                        "{tag}: unlock must remove unneeded pending file"
                    );
                }
                Expected::PendingUnlock => {
                    assert_eq!(
                        finding.status,
                        CheckStatus::Failed,
                        "{tag}: pending custody awaiting unlock must not be Passed: {finding:?}"
                    );
                    assert_eq!(
                        finding.repair_action.as_deref(),
                        Some("unlock_vault_to_finish_custody"),
                        "{tag}: {finding:?}"
                    );
                    assert!(
                        !open_settled,
                        "{tag}: expected vault unsettled on open until unlock"
                    );
                    vault.unlock_vault(&op, pass).expect("pending unlock");
                    assert!(
                        vault.custody_unsettled().is_none(),
                        "{tag}: expected vault settled after unlock finished rename"
                    );
                    assert!(
                        !dir.0.join(PENDING_FILE).exists(),
                        "{tag}: unlock must move pending into sealed"
                    );
                    let after_rep = diagnose_profile_readonly(&dir.0, false).expect("after");
                    let after_finding = after_rep
                        .findings
                        .iter()
                        .find(|f| f.check_id == "vault_custody_integrity")
                        .expect("after vault finding");
                    assert_eq!(
                        after_finding.status,
                        CheckStatus::Passed,
                        "{tag}: doctor must pass after unlock settles pending: {after_finding:?}"
                    );
                }
                Expected::Failed => {
                    assert_eq!(
                        finding.status,
                        CheckStatus::Failed,
                        "{tag}: expected doctor Failed: {finding:?}"
                    );
                    assert_eq!(
                        finding.repair_action.as_deref(),
                        Some("restore_vault_custody"),
                        "{tag}: {finding:?}"
                    );
                    assert!(
                        !open_settled,
                        "{tag}: expected vault unsettled from the start on open"
                    );
                    assert!(
                        vault.unlock_vault(&op, pass).is_err(),
                        "{tag}: unlock must refuse failed custody state"
                    );
                    assert!(
                        vault.custody_unsettled().is_some(),
                        "{tag}: vault must remain unsettled after failed unlock"
                    );
                }
            }
            drop(mode_guard);
        }

        // Unreadable files that must be read (`0o000`) yield DidNotRun (warning) in doctor
        // and refuse unlock, while a symlink `PENDING_FILE` still fails even beside a `0o000`
        // `CUSTODY_FILE`.
        let dir_sealed_perm = TempProfile::new("vpar-sealed-eacces");
        seed_sealed(&dir_sealed_perm.0);
        let sealed_path = dir_sealed_perm.0.join(CUSTODY_FILE);
        let _sealed_guard = RestoreMode(sealed_path.clone(), 0o600);
        fs::set_permissions(&sealed_path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&sealed_path).is_err() {
            let rep = diagnose_profile_readonly(&dir_sealed_perm.0, false).unwrap();
            let vf = rep
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");
            assert_eq!(vf.status, CheckStatus::DidNotRun, "{vf:?}");
            assert_eq!(vf.severity, "warning", "{vf:?}");
            assert!(
                vf.missing_prerequisites
                    .iter()
                    .any(|p| p == "read_permission:secrets-custody.sealed"),
                "{vf:?}"
            );
            let jail = ProfileJail::open(&dir_sealed_perm.0).unwrap();
            let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
            let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
            assert!(v.custody_unsettled().is_some());
            assert!(v.unlock_vault(&op, pass).is_err());

            // Non-regular `PENDING_FILE` fails even when `CUSTODY_FILE` cannot be read.
            symlink(&sealed_path, dir_sealed_perm.0.join(PENDING_FILE)).unwrap();
            let rep_sym = diagnose_profile_readonly(&dir_sealed_perm.0, false).unwrap();
            let vf_sym = rep_sym
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");
            assert_eq!(vf_sym.status, CheckStatus::Failed, "{vf_sym:?}");

            // Unreadable `PENDING_FILE` when `CUSTODY_FILE` is missing behind recorded custody
            // must yield DidNotRun (warning) because `PENDING_FILE` must be read to verify it.
            let dir_pend_perm = TempProfile::new("vpar-pend-needed-eacces");
            seed_sealed(&dir_pend_perm.0);
            let saved = fs::read(dir_pend_perm.0.join(CUSTODY_FILE)).unwrap();
            fs::remove_file(dir_pend_perm.0.join(CUSTODY_FILE)).unwrap();
            let pend_path = dir_pend_perm.0.join(PENDING_FILE);
            fs::write(&pend_path, saved).unwrap();
            let _pend_guard = RestoreMode(pend_path.clone(), 0o600);
            fs::set_permissions(&pend_path, fs::Permissions::from_mode(0o000)).unwrap();
            let rep_p = diagnose_profile_readonly(&dir_pend_perm.0, false).unwrap();
            let vf_p = rep_p
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");
            assert_eq!(vf_p.status, CheckStatus::DidNotRun, "{vf_p:?}");
            assert_eq!(vf_p.severity, "warning", "{vf_p:?}");
            assert!(
                vf_p.missing_prerequisites
                    .iter()
                    .any(|p| p == "read_permission:secrets-custody.pending"),
                "{vf_p:?}"
            );
            let pj = ProfileJail::open(&dir_pend_perm.0).unwrap();
            let pw = HostedWitness::open(&pj, VAULT_WITNESS_FILE).unwrap();
            let mut pv = SecretsVault::open(pw, Some(pass), policy(), boot());
            assert!(pv.custody_unsettled().is_some());
            assert!(pv.unlock_vault(&op, pass).is_err());
        } else {
            eprintln!(
                "skipping 0o000 vault permission assertions: process can read mode-000 files"
            );
        }
    }

    /// Store-vs-doctor parity for the identity authority (`fos-bmkt`, `fos-3yqs`).
    /// Reuses healthy and damaged logs from `identity.rs` tests and requires
    /// `IdentityAuthority::try_open` and `diagnose_profile_readonly` to agree on every
    /// entry. Catches doctor carrying a divergent copy of identity replay rules.
    #[test]
    fn fos_bmkt_doctor_identity_store_parity() {
        use crate::identity::IdentityAuthority;

        let seed_enroll = |w: &mut HostedWitness, host_id: &str, epoch: JsonValue| {
            w.append(
                "sec08-1",
                "system/init",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    (
                        "method",
                        JsonValue::str_val("identity.enroll_first_authority"),
                    ),
                    ("epoch", epoch),
                    ("enrollment_id", JsonValue::str_val("enr-1")),
                    ("host_id", JsonValue::str_val(host_id)),
                    ("login_key_id", JsonValue::str_val("k-login")),
                    ("login_pubkey_fp", JsonValue::str_val("fp-login")),
                    ("approval_key_id", JsonValue::str_val("k-appr")),
                    ("approval_pubkey_fp", JsonValue::str_val("fp-appr")),
                    ("recovery_key_id", JsonValue::str_val("k-rec")),
                    ("recovery_pubkey_fp", JsonValue::str_val("fp-rec")),
                ]),
            )
            .unwrap();
        };

        enum IdCase {
            HealthyEmpty,
            HealthyRefusalForgedEpoch,
            HealthyLegacyPaddedNames,
            HealthyDelegatedAndRevoked,
            NegativeEnrollEpoch,
            CorruptRevokeEpoch,
            NonStringBrokerField,
            DuplicateSessionId,
            OpIntentDelegatedKey,
            WrongPrincipalDelegator,
            ConsoleRecoveryDelegator,
            ForgedDelegatorChain,
            ForgedCascadedKeys,
            CrossHostEnroll,
        }

        let cases = [
            ("healthy_empty", IdCase::HealthyEmpty, true),
            (
                "healthy_refusal_epoch",
                IdCase::HealthyRefusalForgedEpoch,
                true,
            ),
            (
                "healthy_legacy_padded",
                IdCase::HealthyLegacyPaddedNames,
                true,
            ),
            (
                "healthy_delegated_revoked",
                IdCase::HealthyDelegatedAndRevoked,
                true,
            ),
            ("negative_enroll_epoch", IdCase::NegativeEnrollEpoch, false),
            ("corrupt_revoke_epoch", IdCase::CorruptRevokeEpoch, false),
            ("non_string_broker", IdCase::NonStringBrokerField, false),
            ("duplicate_session_id", IdCase::DuplicateSessionId, false),
            ("op_intent_delegate", IdCase::OpIntentDelegatedKey, false),
            (
                "wrong_principal_delegate",
                IdCase::WrongPrincipalDelegator,
                false,
            ),
            (
                "console_recovery_delegate",
                IdCase::ConsoleRecoveryDelegator,
                false,
            ),
            (
                "forged_delegator_chain",
                IdCase::ForgedDelegatorChain,
                false,
            ),
            ("forged_cascaded_keys", IdCase::ForgedCascadedKeys, false),
            ("cross_host_enroll", IdCase::CrossHostEnroll, false),
        ];

        for (tag, case, expected_ok) in cases {
            let dir = TempProfile::new(&format!("idpar-{tag}"));
            seed_minimal_plane(&dir.0);
            let jail = ProfileJail::open(&dir.0).unwrap();
            match case {
                IdCase::HealthyEmpty => {
                    fs::write(dir.0.join(IDENTITY_WITNESS_FILE), b"").unwrap();
                }
                IdCase::HealthyRefusalForgedEpoch => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "eve",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("identity.login_denied")),
                            ("epoch", JsonValue::Int(999)),
                            (
                                "detail",
                                JsonValue::str_val("remote_password_auth_forbidden"),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::HealthyLegacyPaddedNames => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("key_id", JsonValue::str_val("key one ")),
                            ("principal_id", JsonValue::str_val("agent one ")),
                            ("pubkey_fp", JsonValue::str_val("fp one ")),
                            ("delegator_key_id", JsonValue::str_val("k-login")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent one "),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        "sec08-3",
                        "agent one ",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.bind_delegated_session"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("session_id", JsonValue::str_val("asess-legacy1")),
                            ("key_id", JsonValue::str_val("key one ")),
                            ("principal_id", JsonValue::str_val("agent one ")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent one "),
                                ]),
                            ),
                            ("manifest_digest", JsonValue::str_val(" sha256:old ")),
                            ("declared_model", JsonValue::str_val(" model-old ")),
                            ("requested_at_broker", JsonValue::str_val(" broker-old ")),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::HealthyDelegatedAndRevoked => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-login")),
                            ("key_id", JsonValue::str_val("k-ag")),
                            ("principal_id", JsonValue::str_val("agent/1")),
                            ("pubkey_fp", JsonValue::str_val("fp-ag")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/1"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        "sec08-3",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("identity.revoke_key")),
                            ("epoch", JsonValue::Int(2)),
                            ("key_id", JsonValue::str_val("k-login")),
                            (
                                "cascaded_keys",
                                JsonValue::Array(vec![JsonValue::str_val("k-ag")]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::NegativeEnrollEpoch => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(-5));
                }
                IdCase::CorruptRevokeEpoch => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("identity.revoke_key")),
                            ("epoch", JsonValue::str_val("corrupt")),
                            ("key_id", JsonValue::str_val("k-login")),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::NonStringBrokerField => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-appr")),
                            ("key_id", JsonValue::str_val("k-ag")),
                            ("principal_id", JsonValue::str_val("agent/1")),
                            ("pubkey_fp", JsonValue::str_val("fp-ag")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/1"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                    w.append(
                        "sec08-3",
                        "agent/1",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.bind_delegated_session"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("session_id", JsonValue::str_val("asess-1")),
                            ("key_id", JsonValue::str_val("k-ag")),
                            ("principal_id", JsonValue::str_val("agent/1")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/1"),
                                ]),
                            ),
                            ("manifest_digest", JsonValue::str_val("sha256:m1")),
                            ("declared_model", JsonValue::str_val("m1")),
                            ("requested_at_broker", JsonValue::Int(123)),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::DuplicateSessionId => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    for (op, key, princ) in [
                        ("sec08-2", "k-login", "human/admin"),
                        ("sec08-3", "k-rec", "human/recovery-console"),
                    ] {
                        w.append(
                            op,
                            princ,
                            WitnessKind::OpCommit,
                            JsonValue::obj(vec![
                                ("method", JsonValue::str_val("identity.authenticate")),
                                ("epoch", JsonValue::Int(1)),
                                ("session_id", JsonValue::str_val("sess-same")),
                                ("key_id", JsonValue::str_val(key)),
                                ("principal_id", JsonValue::str_val(princ)),
                                ("kind", JsonValue::str_val("human")),
                                (
                                    "delegator_chain",
                                    JsonValue::Array(vec![JsonValue::str_val(princ)]),
                                ),
                            ]),
                        )
                        .unwrap();
                    }
                }
                IdCase::OpIntentDelegatedKey => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpIntent,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-login")),
                            ("key_id", JsonValue::str_val("k-intent-only")),
                            ("principal_id", JsonValue::str_val("agent/rogue")),
                            ("pubkey_fp", JsonValue::str_val("fp-rogue")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/rogue"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::WrongPrincipalDelegator => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "eve",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-login")),
                            ("key_id", JsonValue::str_val("k-hijack")),
                            ("principal_id", JsonValue::str_val("agent/hijack")),
                            ("pubkey_fp", JsonValue::str_val("fp-hijack")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/hijack"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::ConsoleRecoveryDelegator => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/recovery-console",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-rec")),
                            ("key_id", JsonValue::str_val("k-rec-ag")),
                            ("principal_id", JsonValue::str_val("agent/from-rec")),
                            ("pubkey_fp", JsonValue::str_val("fp-rec-ag")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/recovery-console"),
                                    JsonValue::str_val("agent/from-rec"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::ForgedDelegatorChain => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            (
                                "method",
                                JsonValue::str_val("identity.register_delegated_key"),
                            ),
                            ("epoch", JsonValue::Int(1)),
                            ("delegator_key_id", JsonValue::str_val("k-login")),
                            ("key_id", JsonValue::str_val("k-forged-ch")),
                            ("principal_id", JsonValue::str_val("agent/forged")),
                            ("pubkey_fp", JsonValue::str_val("fp-forged-ch")),
                            (
                                "delegator_chain",
                                JsonValue::Array(vec![
                                    JsonValue::str_val("human/admin"),
                                    JsonValue::str_val("agent/other"),
                                ]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::ForgedCascadedKeys => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, HOSTED_IDENTITY_HOST_ID, JsonValue::Int(1));
                    w.append(
                        "sec08-2",
                        "human/admin",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("identity.revoke_key")),
                            ("epoch", JsonValue::Int(2)),
                            ("key_id", JsonValue::str_val("k-login")),
                            (
                                "cascaded_keys",
                                JsonValue::Array(vec![JsonValue::str_val("k-appr")]),
                            ),
                        ]),
                    )
                    .unwrap();
                }
                IdCase::CrossHostEnroll => {
                    let mut w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
                    seed_enroll(&mut w, "other-host", JsonValue::Int(1));
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "identity_authority_integrity")
                .expect("identity finding");
            let doctor_ok = finding.status == CheckStatus::Passed;

            let w = HostedWitness::open(&jail, IDENTITY_WITNESS_FILE).unwrap();
            let expected_verified =
                expected_ok.then(|| (w.records().len(), w.head_hash().to_string()));
            let store_ok = IdentityAuthority::try_open(HOSTED_IDENTITY_HOST_ID, "ch1", w).is_ok();

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict: {finding:?}"
            );
            assert_eq!(
                rep.identity_verified, expected_verified,
                "{tag}: unexpected identity_verified summary"
            );
            assert_eq!(
                store_ok, expected_ok,
                "{tag}: unexpected store verdict (store_ok={store_ok})"
            );
            assert_eq!(
                doctor_ok, store_ok,
                "{tag}: doctor and IdentityAuthority disagreed ({finding:?})"
            );
        }
    }

    /// Store-vs-doctor parity for Depot journals (`fos-bmkt`, `fos-3yqs`).
    /// Reuses healthy profiles and the full damaged-journal matrix from `depotd`'s
    /// recovery tests (including `COLLECTOR_GEN` overflow at `u64::MAX`, CRLF, torn
    /// frames, self-cycles, conflicting metadata, stale `gc_epoch`, and mismatched
    /// `ADD_ROOT`) and requires `Depot::open_hosted` and `diagnose_profile_readonly` to
    /// agree on every entry. Catches doctor carrying a divergent copy of Depot replay.
    #[test]
    fn fos_bmkt_doctor_depot_store_parity() {
        use depotd::{Depot, ObjectKind};
        use std::io::Write;

        let digest = blake3_hex(b"live");
        let wrong_owner = format!("ADD_ROOT\tdom-a\tother\t{digest}\t1\tbob\t{digest}");
        let wrong_closure =
            format!("ADD_ROOT\tdom-a\tother\t{digest}\t1\talice\t{digest},{digest}");
        let self_cycle_put =
            format!("PUT\tpub_2\ttx2\talice\tdom-a\t{digest}\tManifest\t2\t3\t{digest}");
        let conflicting_kind_put =
            format!("PUT\tpub_2\ttx2\talice\tdom-a\t{digest}\tManifest\t2\t3\t");
        let stale_gc_epoch_put = format!(
            "PUT\tpub_2\ttx2\talice\tdom-a\t{}\tBlob\t1\t2\t",
            blake3_hex(b"second-stale-epoch")
        );

        enum DepotCase<'a> {
            HealthyPublishedRoot,
            HealthyWithdrawnRoot,
            HealthyManifestClosure,
            CrlfPinWal,
            AppendFrame(&'a str, &'a str, &'a str),
        }

        let cases = [
            ("healthy_published", DepotCase::HealthyPublishedRoot, true),
            ("healthy_withdrawn", DepotCase::HealthyWithdrawnRoot, true),
            ("healthy_closure", DepotCase::HealthyManifestClosure, true),
            ("crlf_pin_wal", DepotCase::CrlfPinWal, false),
            (
                "dangling_transfer_pub1",
                DepotCase::AppendFrame("pin_wal.log", "TRANSFER\tpub_1", "\n"),
                false,
            ),
            (
                "unknown_transfer_pub2",
                DepotCase::AppendFrame("pin_wal.log", "TRANSFER\tpub_2", "\n"),
                false,
            ),
            (
                "extra_abort_field",
                DepotCase::AppendFrame("pin_wal.log", "ABORT\tpub_1\textra", "\n"),
                false,
            ),
            (
                "torn_abort_frame",
                DepotCase::AppendFrame("pin_wal.log", "ABORT\tpub_1", ""),
                false,
            ),
            (
                "bad_collector_gen",
                DepotCase::AppendFrame("pin_wal.log", "COLLECTOR_GEN\tbad", "\n"),
                false,
            ),
            (
                "overflow_collector_gen",
                DepotCase::AppendFrame("pin_wal.log", "COLLECTOR_GEN\t18446744073709551615", "\n"),
                false,
            ),
            (
                "self_cycle_put",
                DepotCase::AppendFrame("pin_wal.log", self_cycle_put.as_str(), "\n"),
                false,
            ),
            (
                "conflicting_kind_put",
                DepotCase::AppendFrame("pin_wal.log", conflicting_kind_put.as_str(), "\n"),
                false,
            ),
            (
                "stale_gc_epoch_put",
                DepotCase::AppendFrame("pin_wal.log", stale_gc_epoch_put.as_str(), "\n"),
                false,
            ),
            (
                "unknown_roots_record",
                DepotCase::AppendFrame("roots.log", "UNKNOWN", "\n"),
                false,
            ),
            (
                "truncated_add_root",
                DepotCase::AppendFrame("roots.log", "ADD_ROOT\tdom-a\tname", "\n"),
                false,
            ),
            (
                "wrong_owner_add_root",
                DepotCase::AppendFrame("roots.log", wrong_owner.as_str(), "\n"),
                false,
            ),
            (
                "wrong_closure_add_root",
                DepotCase::AppendFrame("roots.log", wrong_closure.as_str(), "\n"),
                false,
            ),
        ];

        for (tag, case, expected_ok) in cases {
            let dir = TempProfile::new(&format!("dpar-{tag}"));
            seed_minimal_plane(&dir.0);
            let depot_dir = dir.0.join("depot");
            match case {
                DepotCase::HealthyPublishedRoot => {
                    let mut d = Depot::open_hosted(&depot_dir).unwrap();
                    let put = d
                        .put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
                        .unwrap();
                    d.publish_root("r1", &put.pub_id, &put.digest, put.generation, false)
                        .unwrap();
                }
                DepotCase::HealthyWithdrawnRoot => {
                    let mut d = Depot::open_hosted(&depot_dir).unwrap();
                    let put = d
                        .put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
                        .unwrap();
                    let pub_root = d
                        .publish_root("r1", &put.pub_id, &put.digest, put.generation, false)
                        .unwrap();
                    d.remove_root("dom-a", "r1").unwrap();
                    let hex = pub_root.digest.strip_prefix("blake3:").unwrap();
                    fs::remove_file(
                        depot_dir
                            .join("domains/dom-a/objects")
                            .join(&hex[..2])
                            .join(hex),
                    )
                    .unwrap();
                }
                DepotCase::HealthyManifestClosure => {
                    let mut d = Depot::open_hosted(&depot_dir).unwrap();
                    let child = d
                        .put("dom-a", ObjectKind::Blob, b"child", &[], "tx1", "alice")
                        .unwrap();
                    let parent = d
                        .put(
                            "dom-a",
                            ObjectKind::Manifest,
                            b"manifest",
                            std::slice::from_ref(&child.digest),
                            "tx2",
                            "alice",
                        )
                        .unwrap();
                    d.publish_root(
                        "m1",
                        &parent.pub_id,
                        &parent.digest,
                        parent.generation,
                        false,
                    )
                    .unwrap();
                }
                DepotCase::CrlfPinWal => {
                    let mut d = Depot::open_hosted(&depot_dir).unwrap();
                    d.put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
                        .unwrap();
                    drop(d);
                    let wal_path = depot_dir.join("pin_wal.log");
                    let orig = fs::read_to_string(&wal_path).unwrap();
                    fs::write(&wal_path, orig.replace('\n', "\r\n")).unwrap();
                }
                DepotCase::AppendFrame(file, body, terminator) => {
                    let mut d = Depot::open_hosted(&depot_dir).unwrap();
                    d.put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
                        .unwrap();
                    drop(d);
                    let mut log = fs::OpenOptions::new()
                        .create(true)
                        .append(true)
                        .open(depot_dir.join(file))
                        .unwrap();
                    write!(log, "{}|{body}{terminator}", blake3_hex(body.as_bytes())).unwrap();
                    log.sync_all().unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .expect("depot finding");
            let doctor_ok = finding.status == CheckStatus::Passed;

            let store_ok = Depot::open_hosted(&depot_dir).is_ok();

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict: {finding:?}"
            );
            assert_eq!(
                store_ok, expected_ok,
                "{tag}: unexpected store verdict (store_ok={store_ok})"
            );
            assert_eq!(
                doctor_ok, store_ok,
                "{tag}: doctor and Depot::open_hosted disagreed ({finding:?})"
            );
            if tag == "overflow_collector_gen" {
                assert!(
                    Depot::read_hosted(&depot_dir).is_err(),
                    "Depot::read_hosted must refuse COLLECTOR_GEN at u64::MAX"
                );
                let jail = ProfileJail::open(&dir.0).unwrap();
                assert!(
                    crate::bus::HostedState::open(jail).is_err(),
                    "HostedState::open must refuse COLLECTOR_GEN at u64::MAX"
                );
            }
        }

        // Deleting a transitive child blob of a published manifest closure must fail
        // `depot_object_integrity` and report the missing transitive digest.
        {
            let dir = TempProfile::new("dpar-missing-transitive");
            seed_minimal_plane(&dir.0);
            let depot_dir = dir.0.join("depot");
            let mut d = Depot::open_hosted(&depot_dir).unwrap();
            let grandchild = d
                .put(
                    "dom-a",
                    ObjectKind::Blob,
                    b"grandchild",
                    &[],
                    "tx1",
                    "alice",
                )
                .unwrap();
            let child = d
                .put(
                    "dom-a",
                    ObjectKind::Manifest,
                    b"child-manifest",
                    std::slice::from_ref(&grandchild.digest),
                    "tx2",
                    "alice",
                )
                .unwrap();
            let parent = d
                .put(
                    "dom-a",
                    ObjectKind::Manifest,
                    b"parent-manifest",
                    std::slice::from_ref(&child.digest),
                    "tx3",
                    "alice",
                )
                .unwrap();
            d.publish_root(
                "m-deep",
                &parent.pub_id,
                &parent.digest,
                parent.generation,
                false,
            )
            .unwrap();
            drop(d);

            let baseline = diagnose_profile_readonly(&dir.0, false).unwrap();
            assert_eq!(baseline.overall_status, CheckStatus::Passed);

            let g_hex = grandchild.digest.strip_prefix("blake3:").unwrap();
            fs::remove_file(
                depot_dir
                    .join("domains/dom-a/objects")
                    .join(&g_hex[..2])
                    .join(g_hex),
            )
            .unwrap();
            let rep = diagnose_profile_readonly(&dir.0, false).unwrap();
            assert_eq!(rep.observed_writes, 0);
            assert!(rep.tree_unchanged);
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .expect("depot finding");
            assert_eq!(
                finding.status,
                CheckStatus::Failed,
                "missing transitive child blob must fail depot check: {finding:?}"
            );
            assert!(
                rep.missing_depot_roots
                    .iter()
                    .any(|m| m.digest == grandchild.digest),
                "missing_depot_roots must name missing transitive child: {:?}",
                rep.missing_depot_roots
            );
        }

        // Without `pin_wal.log` (unreadable `pin_wal.log`, `wal == None`), `roots.log`
        // replay must still refuse an invalid owner token, generation 0, and a root
        // closure that contains itself, while accepting a well-formed `ADD_ROOT`.
        {
            use std::os::unix::fs::PermissionsExt;

            struct RestoreMode(PathBuf, u32);
            impl Drop for RestoreMode {
                fn drop(&mut self) {
                    #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                    let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
                }
            }

            let frame_bytes =
                |body: &str| format!("{}|{body}\n", blake3_hex(body.as_bytes())).into_bytes();
            let valid_root = format!("ADD_ROOT\tdom-a\tok\t{digest}\t1\talice\t{digest}");
            let bad_owner_root =
                format!("ADD_ROOT\tdom-a\tbad-own\t{digest}\t1\tbad,owner\t{digest}");
            let gen_zero_root = format!("ADD_ROOT\tdom-a\tgen0\t{digest}\t0\talice\t{digest}");
            let self_cycle_root =
                format!("ADD_ROOT\tdom-a\tcyc\t{digest}\t1\talice\t{digest},{digest}");

            assert!(
                VerifiedDepotJournals::replay_bytes(None, Some(&frame_bytes(&valid_root))).is_ok()
            );
            for (label, body) in [
                ("invalid_owner_without_wal", bad_owner_root.as_str()),
                ("generation_zero_without_wal", gen_zero_root.as_str()),
                ("self_cycle_without_wal", self_cycle_root.as_str()),
            ] {
                assert!(
                    VerifiedDepotJournals::replay_bytes(None, Some(&frame_bytes(body))).is_err(),
                    "{label}: replay_bytes(None, ...) must reject invalid ADD_ROOT"
                );
            }

            let dir = TempProfile::new("dpar-wal-eacces");
            seed_minimal_plane(&dir.0);
            let depot_dir = dir.0.join("depot");
            let mut d = Depot::open_hosted(&depot_dir).unwrap();
            let put = d
                .put("dom-a", ObjectKind::Blob, b"live", &[], "tx", "alice")
                .unwrap();
            d.publish_root("ok", &put.pub_id, &put.digest, put.generation, false)
                .unwrap();
            drop(d);
            let wal_path = depot_dir.join("pin_wal.log");
            let roots_path = depot_dir.join("roots.log");
            let _guard = RestoreMode(wal_path.clone(), 0o600);
            fs::set_permissions(&wal_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&wal_path).is_err() {
                let rep_ok = diagnose_profile_readonly(&dir.0, false).unwrap();
                let ok_finding = rep_ok
                    .findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .expect("depot finding");
                assert_eq!(ok_finding.status, CheckStatus::DidNotRun, "{ok_finding:?}");
                assert_eq!(ok_finding.severity, "warning", "{ok_finding:?}");

                for (label, body) in [
                    ("invalid_owner_wal_eacces", bad_owner_root.as_str()),
                    ("generation_zero_wal_eacces", gen_zero_root.as_str()),
                    ("self_cycle_wal_eacces", self_cycle_root.as_str()),
                ] {
                    fs::write(&roots_path, frame_bytes(body)).unwrap();
                    let rep_bad = diagnose_profile_readonly(&dir.0, false).unwrap();
                    let bad_finding = rep_bad
                        .findings
                        .iter()
                        .find(|f| f.check_id == "depot_object_integrity")
                        .expect("depot finding");
                    assert_eq!(
                        bad_finding.status,
                        CheckStatus::Failed,
                        "{label}: invalid roots.log must fail even when pin_wal.log is unreadable: {bad_finding:?}"
                    );
                    assert_eq!(rep_bad.overall_status, CheckStatus::Failed);
                }
            } else {
                eprintln!(
                    "SKIP: unreadable depot/pin_wal.log permission check skipped because process can read mode 000 files (running as root)"
                );
            }
        }
    }

    /// Unreadable `depot/roots.log` must yield `DidNotRun` (`warning`), never `Failed`
    /// from falling back to `atlas.depot_roots` when a root recorded in `witness.log`
    /// was withdrawn and its object removed (`fos-bmkt`, `fos-3yqs`). Still reports
    /// `Failed` if a readable on-disk object is corrupt.
    #[test]
    fn fos_bmkt_doctor_unreadable_roots_log_yields_did_not_run() {
        use depotd::{Depot, ObjectKind};
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let dir = TempProfile::new("roots-eacces");
        let jail = ProfileJail::open(&dir.0).expect("jail");
        let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
        let mut depot = Depot::open_hosted(&dir.0.join("depot")).unwrap();

        let mut obj_paths = Vec::new();
        for (idx, (root_name, body)) in [
            ("keep-root", b"keep-payload".as_slice()),
            ("withdrawn-root", b"withdrawn-payload".as_slice()),
        ]
        .into_iter()
        .enumerate()
        {
            let put = depot
                .put(
                    "hosted_mvp",
                    ObjectKind::Blob,
                    body,
                    &[],
                    &format!("tx-{idx}"),
                    "alice",
                )
                .unwrap();
            let published = depot
                .publish_root(root_name, &put.pub_id, &put.digest, put.generation, false)
                .unwrap();
            w.append(
                &format!("op-pub-{idx}"),
                "alice",
                WitnessKind::DepotPublish,
                JsonValue::obj(vec![
                    ("domain", JsonValue::str_val(&published.domain)),
                    ("root_name", JsonValue::str_val(&published.root_name)),
                    ("digest", JsonValue::str_val(&published.digest)),
                    ("generation", JsonValue::from(published.generation)),
                ]),
            )
            .unwrap();
            let hex = published.digest.strip_prefix("blake3:").unwrap();
            obj_paths.push(
                dir.0
                    .join("depot/domains/hosted_mvp/objects")
                    .join(&hex[..2])
                    .join(hex),
            );
        }
        depot.remove_root("hosted_mvp", "withdrawn-root").unwrap();
        fs::remove_file(&obj_paths[1]).unwrap();
        drop(depot);

        let records = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
        let atlas = HostedAtlas::rebuild_from_records(&records).unwrap();
        fs::write(
            dir.0.join("atlas.view"),
            atlas.to_query_json().to_canonical_string(),
        )
        .unwrap();

        let baseline = diagnose_profile_readonly(&dir.0, false).unwrap();
        assert_eq!(
            baseline.overall_status,
            CheckStatus::Passed,
            "withdrawn root with readable roots.log must pass: {:?}",
            baseline.findings
        );

        let roots_path = dir.0.join(DEPOT_ROOTS_FILE);
        let pin_wal_path = dir.0.join(DEPOT_PIN_WAL_FILE);
        let orig_pin_wal = fs::read(&pin_wal_path).unwrap();
        let orig_obj0 = fs::read(&obj_paths[0]).unwrap();
        {
            let _guard = RestoreMode(roots_path.clone(), 0o644);
            fs::set_permissions(&roots_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&roots_path).is_err() {
                let rep = diagnose_profile_readonly(&dir.0, false).unwrap();
                assert_eq!(rep.observed_writes, 0);
                assert!(rep.tree_unchanged);
                let depot_finding = rep
                    .findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .expect("depot finding");
                assert_eq!(
                    depot_finding.status,
                    CheckStatus::DidNotRun,
                    "unreadable roots.log must yield DidNotRun, not Failed from withdrawn root fallback: {depot_finding:?}"
                );
                assert_eq!(depot_finding.severity, "warning");
                assert!(
                    depot_finding
                        .missing_prerequisites
                        .iter()
                        .any(|p| p == "read_permission:depot/roots.log"),
                    "missing prerequisite must name unreadable roots.log: {depot_finding:?}"
                );
                assert!(
                    rep.missing_depot_roots.is_empty(),
                    "must not fabricate missing_depot_roots when roots.log is unreadable"
                );
                assert_eq!(rep.overall_status, CheckStatus::DidNotRun);

                // Corrupt `depot/pin_wal.log` while `roots.log` is unreadable must still fail closed.
                fs::write(&pin_wal_path, b"CORRUPT-PIN-WAL-FRAME\n").unwrap();
                let rep_bad_wal = diagnose_profile_readonly(&dir.0, false).unwrap();
                let bad_wal_finding = rep_bad_wal
                    .findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .expect("depot finding");
                assert_eq!(
                    bad_wal_finding.status,
                    CheckStatus::Failed,
                    "corrupt pin_wal.log must still fail even with unreadable roots.log: {bad_wal_finding:?}"
                );
                assert_eq!(rep_bad_wal.overall_status, CheckStatus::Failed);
                fs::write(&pin_wal_path, &orig_pin_wal).unwrap();

                // Real corruption on a readable on-disk object still fails closed.
                fs::write(&obj_paths[0], b"TAMPERED-KEEP-BYTES").unwrap();
                let rep_corrupt = diagnose_profile_readonly(&dir.0, false).unwrap();
                let corrupt_finding = rep_corrupt
                    .findings
                    .iter()
                    .find(|f| f.check_id == "depot_object_integrity")
                    .expect("depot finding");
                assert_eq!(
                    corrupt_finding.status,
                    CheckStatus::Failed,
                    "corrupt on-disk object must still fail even with unreadable roots.log: {corrupt_finding:?}"
                );
                assert_eq!(rep_corrupt.overall_status, CheckStatus::Failed);
                fs::write(&obj_paths[0], &orig_obj0).unwrap();
            } else {
                eprintln!(
                    "SKIP: unreadable depot/roots.log permission check skipped because process can read mode 000 files (running as root)"
                );
            }
        }

        // With only `roots.log` absent, `pin_wal.log` still holds the hand-over of both roots.
        // The two journals contradict each other: that fails, and no list of roots follows.
        fs::remove_file(&roots_path).unwrap();
        let rep_unpaired = diagnose_profile_readonly(&dir.0, false).unwrap();
        let unpaired_finding = rep_unpaired
            .findings
            .iter()
            .find(|f| f.check_id == "depot_object_integrity")
            .expect("depot finding");
        assert_eq!(
            unpaired_finding.status,
            CheckStatus::Failed,
            "absent roots.log beside a WAL with hand-overs must fail: {unpaired_finding:?}"
        );
        assert!(
            rep_unpaired.uncovered_depot_roots.is_empty(),
            "contradicting journals name no roots: {:?}",
            rep_unpaired.uncovered_depot_roots
        );

        // With both journals absent (readable absence), a root recorded in `witness.log`
        // without a covering frame in `roots.log` must fail closed.
        fs::remove_file(&pin_wal_path).unwrap();
        let rep_uncovered = diagnose_profile_readonly(&dir.0, false).unwrap();
        let uncov_finding = rep_uncovered
            .findings
            .iter()
            .find(|f| f.check_id == "depot_object_integrity")
            .expect("depot finding");
        assert_eq!(
            uncov_finding.status,
            CheckStatus::Failed,
            "absent journals leaving witness-recorded root uncovered must fail: {uncov_finding:?}"
        );
        let kept = &atlas.depot_roots[&("hosted_mvp".to_owned(), "keep-root".to_owned())];
        assert_eq!(kept.owner, "alice");
        assert!(
            rep_uncovered.uncovered_depot_roots.iter().any(|u| {
                u.domain == "hosted_mvp"
                    && u.root_name == "keep-root"
                    && u.owner == "alice"
                    && u.generation == kept.generation
            }),
            "uncovered_depot_roots must name keep-root and its owner: {:?}",
            rep_uncovered.uncovered_depot_roots
        );
        assert_eq!(rep_uncovered.overall_status, CheckStatus::Failed);
    }

    /// Store-vs-doctor parity for `.mmr.*` sidecars across all three Witness logs
    /// (`witness.log`, `secrets-witness.log`, `identity-witness.log`) (`fos-bmkt`,
    /// `fos-3yqs`, `fos-gmu0o.5`). Exercises damaged sidecars (truncated/tampered
    /// frontier, corrupt peer slot, corrupt both slots, removed slot/frontier,
    /// recovery-only sidecar, deleted base log leaving sidecars behind, directory
    /// sidecars, interrupted first start with only `.mmr.frontier`), pending
    /// publications (`torn_slot_repaired` and `commit_rolled_forward` reported as
    /// failed offline until a writer settles them), MMR unterminated/uncommitted
    /// tails matching plain-log reporting, in-profile symlinks across all five files,
    /// unreadable `.mmr.recovery` presence-only parity, and unreadable sidecar `DidNotRun`.
    #[test]
    fn fos_bmkt_doctor_mmr_sidecars_parity() {
        use crate::bus::HostedState;
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        fn seed_mmr_profile(dir: &Path) -> Vec<u8> {
            let jail = ProfileJail::open(dir).expect("jail");
            let mut main_w = HostedWitness::open_with_mmr(&jail, "witness.log", 1).unwrap();
            let mut slot1_after_2 = Vec::new();
            for i in 1..=3u64 {
                main_w
                    .append_sync_with_mmr(
                        &format!("op-mmr-{i}"),
                        "system/init",
                        WitnessKind::OpCommit,
                        JsonValue::obj(vec![
                            ("method", JsonValue::str_val("profile.init")),
                            ("step", JsonValue::from(i)),
                        ]),
                    )
                    .unwrap();
                if i == 2 {
                    slot1_after_2 = fs::read(dir.join("witness.log.mmr.commit.1")).unwrap();
                }
            }
            let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
            fs::write(
                dir.join("atlas.view"),
                atlas.to_query_json().to_canonical_string(),
            )
            .unwrap();

            let mut vault_w = HostedWitness::open_with_mmr(&jail, VAULT_WITNESS_FILE, 2).unwrap();
            vault_w
                .append_sync_with_mmr(
                    "sec05-1",
                    "op",
                    WitnessKind::OpCommit,
                    JsonValue::obj(vec![
                        ("actor", JsonValue::str_val("op")),
                        ("method", JsonValue::str_val("secret.unlock")),
                        ("summary", JsonValue::str_val("vault_unlocked")),
                    ]),
                )
                .unwrap();

            let mut id_w = HostedWitness::open_with_mmr(&jail, IDENTITY_WITNESS_FILE, 3).unwrap();
            id_w.append_sync_with_mmr(
                "sec08-1",
                "eve",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("identity.login_denied")),
                    (
                        "detail",
                        JsonValue::str_val("remote_password_auth_forbidden"),
                    ),
                ]),
            )
            .unwrap();
            slot1_after_2
        }

        enum MmrCase {
            HealthyAllThree,
            TruncatedMainFrontier,
            TamperedMainFrontier,
            CorruptMainPeerSlot0,
            CorruptBothMainSlots,
            MissingLastMainRecord,
            RemovedMainSlot1,
            RemovedMainFrontier,
            OnlyMainRecoverySidecar,
            InterruptedFirstStartOnlyFrontier,
            DeletedMainBaseLogWithSidecars,
            DeletedVaultBaseLogWithSidecars,
            DeletedIdentityBaseLogWithSidecars,
            DirectoryMainFrontier,
            DirectoryMainRecovery,
            TamperedVaultFrontier,
            RemovedIdentitySlot0,
        }

        let cases = [
            (
                "healthy_all_three",
                MmrCase::HealthyAllThree,
                "witness_chain_integrity",
                true,
            ),
            (
                "truncated_main_frontier",
                MmrCase::TruncatedMainFrontier,
                "witness_chain_integrity",
                false,
            ),
            (
                "tampered_main_frontier",
                MmrCase::TamperedMainFrontier,
                "witness_chain_integrity",
                false,
            ),
            (
                "corrupt_main_peer_slot0",
                MmrCase::CorruptMainPeerSlot0,
                "witness_chain_integrity",
                false,
            ),
            (
                "corrupt_both_main_slots",
                MmrCase::CorruptBothMainSlots,
                "witness_chain_integrity",
                false,
            ),
            (
                "missing_last_main_record",
                MmrCase::MissingLastMainRecord,
                "witness_chain_integrity",
                false,
            ),
            (
                "removed_main_slot1",
                MmrCase::RemovedMainSlot1,
                "witness_chain_integrity",
                false,
            ),
            (
                "removed_main_frontier",
                MmrCase::RemovedMainFrontier,
                "witness_chain_integrity",
                false,
            ),
            (
                "only_main_recovery",
                MmrCase::OnlyMainRecoverySidecar,
                "witness_chain_integrity",
                false,
            ),
            (
                "interrupted_first_start_only_frontier",
                MmrCase::InterruptedFirstStartOnlyFrontier,
                "witness_chain_integrity",
                false,
            ),
            (
                "deleted_main_base_log_with_sidecars",
                MmrCase::DeletedMainBaseLogWithSidecars,
                "witness_chain_integrity",
                false,
            ),
            (
                "deleted_vault_base_log_with_sidecars",
                MmrCase::DeletedVaultBaseLogWithSidecars,
                "vault_custody_integrity",
                false,
            ),
            (
                "deleted_identity_base_log_with_sidecars",
                MmrCase::DeletedIdentityBaseLogWithSidecars,
                "identity_authority_integrity",
                false,
            ),
            (
                "directory_main_frontier",
                MmrCase::DirectoryMainFrontier,
                "witness_chain_integrity",
                false,
            ),
            (
                "directory_main_recovery",
                MmrCase::DirectoryMainRecovery,
                "witness_chain_integrity",
                false,
            ),
            (
                "tampered_vault_frontier",
                MmrCase::TamperedVaultFrontier,
                "vault_custody_integrity",
                false,
            ),
            (
                "removed_identity_slot0",
                MmrCase::RemovedIdentitySlot0,
                "identity_authority_integrity",
                false,
            ),
        ];

        for (tag, case, expected_check, expected_ok) in cases {
            let dir = TempProfile::new(&format!("mmrpar-{tag}"));
            if matches!(case, MmrCase::InterruptedFirstStartOnlyFrontier) {
                let jail = ProfileJail::open(&dir.0).expect("jail");
                let w = HostedWitness::open_with_mmr(&jail, "witness.log", 1).unwrap();
                drop(w);
                fs::remove_file(dir.0.join("witness.log.mmr.commit.0")).unwrap();
                fs::remove_file(dir.0.join("witness.log.mmr.commit.1")).unwrap();
                let empty_atlas = HostedAtlas::rebuild_from_records(&[]).unwrap();
                fs::write(
                    dir.0.join("atlas.view"),
                    empty_atlas.to_query_json().to_canonical_string(),
                )
                .unwrap();
            } else {
                let _ = seed_mmr_profile(&dir.0);
            }
            match case {
                MmrCase::HealthyAllThree | MmrCase::InterruptedFirstStartOnlyFrontier => {}
                MmrCase::TruncatedMainFrontier => {
                    let p = dir.0.join("witness.log.mmr.frontier");
                    let raw = fs::read(&p).unwrap();
                    fs::write(&p, &raw[..raw.len() / 2]).unwrap();
                }
                MmrCase::TamperedMainFrontier => {
                    let p = dir.0.join("witness.log.mmr.frontier");
                    let mut raw = fs::read(&p).unwrap();
                    if let Some(pos) = raw.windows(7).position(|w| w == b"blake3:") {
                        let idx = pos + 7;
                        raw[idx] = if raw[idx] == b'0' { b'1' } else { b'0' };
                    }
                    fs::write(&p, raw).unwrap();
                }
                MmrCase::CorruptMainPeerSlot0 => {
                    let p = dir.0.join("witness.log.mmr.commit.0");
                    let mut raw = fs::read(&p).unwrap();
                    raw[100] ^= 0xFF;
                    fs::write(&p, raw).unwrap();
                }
                MmrCase::CorruptBothMainSlots => {
                    for s in ["witness.log.mmr.commit.0", "witness.log.mmr.commit.1"] {
                        let p = dir.0.join(s);
                        let mut raw = fs::read(&p).unwrap();
                        raw[100] ^= 0xFF;
                        fs::write(&p, raw).unwrap();
                    }
                }
                MmrCase::MissingLastMainRecord => {
                    let p = dir.0.join("witness.log");
                    let orig = fs::read_to_string(&p).unwrap();
                    let cut: String = orig.lines().take(2).map(|l| format!("{l}\n")).collect();
                    fs::write(&p, cut).unwrap();
                }
                MmrCase::RemovedMainSlot1 => {
                    fs::remove_file(dir.0.join("witness.log.mmr.commit.1")).unwrap();
                }
                MmrCase::RemovedMainFrontier => {
                    fs::remove_file(dir.0.join("witness.log.mmr.frontier")).unwrap();
                }
                MmrCase::OnlyMainRecoverySidecar => {
                    for s in [
                        "witness.log.mmr.frontier",
                        "witness.log.mmr.commit.0",
                        "witness.log.mmr.commit.1",
                    ] {
                        fs::remove_file(dir.0.join(s)).unwrap();
                    }
                    fs::write(
                        dir.0.join("witness.log.mmr.recovery"),
                        "{\"at_seq\":1,\"detail\":\"ok\",\"event\":\"torn_tail_discarded\"}\n",
                    )
                    .unwrap();
                }
                MmrCase::DeletedMainBaseLogWithSidecars => {
                    fs::remove_file(dir.0.join("witness.log")).unwrap();
                }
                MmrCase::DeletedVaultBaseLogWithSidecars => {
                    fs::remove_file(dir.0.join(VAULT_WITNESS_FILE)).unwrap();
                }
                MmrCase::DeletedIdentityBaseLogWithSidecars => {
                    fs::remove_file(dir.0.join(IDENTITY_WITNESS_FILE)).unwrap();
                }
                MmrCase::DirectoryMainFrontier => {
                    let p = dir.0.join("witness.log.mmr.frontier");
                    fs::remove_file(&p).unwrap();
                    fs::create_dir(&p).unwrap();
                }
                MmrCase::DirectoryMainRecovery => {
                    fs::create_dir(dir.0.join("witness.log.mmr.recovery")).unwrap();
                }
                MmrCase::TamperedVaultFrontier => {
                    let p = dir.0.join(format!("{VAULT_WITNESS_FILE}.mmr.frontier"));
                    let mut raw = fs::read(&p).unwrap();
                    raw[0] ^= 0x01;
                    fs::write(&p, raw).unwrap();
                }
                MmrCase::RemovedIdentitySlot0 => {
                    fs::remove_file(dir.0.join(format!("{IDENTITY_WITNESS_FILE}.mmr.commit.0")))
                        .unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == expected_check)
                .unwrap_or_else(|| panic!("{tag}: missing `{expected_check}`"));
            let doctor_ok =
                finding.status == CheckStatus::Passed && rep.overall_status == CheckStatus::Passed;
            if !expected_ok {
                assert_eq!(
                    finding.status,
                    CheckStatus::Failed,
                    "{tag}: failing MMR case must report Failed (never DidNotRun/Passed): {finding:?}"
                );
            }

            let jail = ProfileJail::open(&dir.0).unwrap();
            if matches!(case, MmrCase::InterruptedFirstStartOnlyFrontier) {
                assert!(
                    matches!(
                        HostedWitness::verify_and_read_all(&jail, "witness.log"),
                        Err(PlaneError::ChainTampered(_))
                    ),
                    "interrupted first start with only frontier must fail verify_and_read_all"
                );
            }
            let plane_ok = HostedState::open(jail).is_ok();

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict ({finding:?}, overall={:?})",
                rep.overall_status
            );
            assert_eq!(
                plane_ok, expected_ok,
                "{tag}: unexpected HostedState::open verdict (plane_ok={plane_ok})"
            );
            assert_eq!(
                doctor_ok, plane_ok,
                "{tag}: doctor and HostedState::open disagreed ({finding:?})"
            );
        }

        // Interrupted MMR publications (`torn_slot_repaired` and `commit_rolled_forward`)
        // must be reported by doctor and NEVER as `Passed` until a writable open settles them.
        for kind in ["torn_newest_slot1", "pending_commit_roll_forward"] {
            let dir = TempProfile::new(&format!("mmrpar-{kind}"));
            let slot1_after_2 = seed_mmr_profile(&dir.0);
            let slot1_path = dir.0.join("witness.log.mmr.commit.1");
            if kind == "torn_newest_slot1" {
                let mut raw = fs::read(&slot1_path).unwrap();
                raw[100] ^= 0xFF;
                fs::write(&slot1_path, raw).unwrap();
            } else {
                fs::write(&slot1_path, &slot1_after_2).unwrap();
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose pending");
            assert_eq!(rep.observed_writes, 0, "{kind}: zero writes required");
            assert!(rep.tree_unchanged, "{kind}: tree must remain unchanged");
            let w_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_ne!(
                w_finding.status,
                CheckStatus::Passed,
                "{kind}: interrupted publication must never report Passed: {w_finding:?}"
            );
            assert_eq!(
                w_finding.status,
                CheckStatus::Failed,
                "{kind}: {w_finding:?}"
            );
            assert!(
                w_finding.detail.contains("pending MMR publication"),
                "{kind}: detail must report pending MMR publication: {w_finding:?}"
            );
            let expected_sub = if kind == "torn_newest_slot1" {
                "torn newest commit slot awaits writer repair"
            } else {
                "interrupted commit publication awaits writer roll-forward"
            };
            assert!(
                w_finding.detail.contains(expected_sub),
                "{kind}: detail must name `{expected_sub}`: {w_finding:?}"
            );
            assert_eq!(
                w_finding.repair_action.as_deref(),
                Some(SETTLE_PENDING_MMR_REPAIR),
                "{kind}: pending MMR publication must direct opening the profile with the server: {w_finding:?}"
            );
            assert!(
                w_finding.missing_prerequisites.is_empty(),
                "{kind}: pending MMR publication must not invent missing prerequisites: {w_finding:?}"
            );
            assert_eq!(rep.overall_status, CheckStatus::Failed, "{kind}");

            let jail = ProfileJail::open(&dir.0).unwrap();
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "witness.log"),
                    Err(PlaneError::OutcomeUnknown(_))
                ),
                "{kind}: read-only verify_and_read_all must return OutcomeUnknown"
            );
            let settled = HostedState::open(jail);
            assert!(
                settled.is_ok(),
                "{kind}: next writable HostedState::open must complete publication: {:?}",
                settled.as_ref().err()
            );
            drop(settled);
            let rep_after = diagnose_profile_readonly(&dir.0, false).expect("diagnose settled");
            assert_eq!(
                rep_after.overall_status,
                CheckStatus::Passed,
                "{kind}: settled profile must pass doctor: {:?}",
                rep_after.findings
            );
        }

        // Pending MMR publication on `secrets-witness.log` and `identity-witness.log` also
        // reports the server-open settle repair action with no backup prerequisite.
        for (log_file, check_id) in [
            (VAULT_WITNESS_FILE, "vault_custody_integrity"),
            (IDENTITY_WITNESS_FILE, "identity_authority_integrity"),
        ] {
            let dir = TempProfile::new(&format!("mmrpar-pend-{}", log_file.replace('.', "_")));
            let _ = seed_mmr_profile(&dir.0);
            let slot1_path = dir.0.join(format!("{log_file}.mmr.commit.1"));
            let mut raw = fs::read(&slot1_path).unwrap();
            raw[100] ^= 0xFF;
            fs::write(slot1_path, raw).unwrap();

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose pending sub-log");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == check_id)
                .expect("sub-log finding");
            assert_eq!(
                finding.status,
                CheckStatus::Failed,
                "{log_file}: {finding:?}"
            );
            assert!(
                finding.detail.contains("pending MMR publication")
                    && finding
                        .detail
                        .contains("torn newest commit slot awaits writer repair"),
                "{log_file}: {finding:?}"
            );
            assert_eq!(
                finding.repair_action.as_deref(),
                Some(SETTLE_PENDING_MMR_REPAIR),
                "{log_file}: {finding:?}"
            );
            assert!(
                finding.missing_prerequisites.is_empty(),
                "{log_file}: {finding:?}"
            );
            let jail = ProfileJail::open(&dir.0).unwrap();
            assert!(
                HostedState::open(jail).is_ok(),
                "{log_file}: server open must settle pending MMR publication"
            );
            let rep_after = diagnose_profile_readonly(&dir.0, false).unwrap();
            assert_eq!(rep_after.overall_status, CheckStatus::Passed, "{log_file}");
        }

        // Unterminated trailing record on an MMR log must fail with the exact same words
        // and status as on a plain log; uncommitted complete trailing line must also fail.
        {
            let plain_dir = TempProfile::new("mmrpar-plain-torn");
            seed_minimal_plane(&plain_dir.0);
            let mmr_dir = TempProfile::new("mmrpar-mmr-torn");
            let _ = seed_mmr_profile(&mmr_dir.0);

            for d in [&plain_dir.0, &mmr_dir.0] {
                let mut f = fs::OpenOptions::new()
                    .append(true)
                    .open(d.join("witness.log"))
                    .unwrap();
                f.write_all(b"{\"seq\":99,\"partial").unwrap();
                f.sync_all().unwrap();
            }
            let plain_rep = diagnose_profile_readonly(&plain_dir.0, false).unwrap();
            let mmr_rep = diagnose_profile_readonly(&mmr_dir.0, false).unwrap();
            let plain_w = plain_rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap();
            let mmr_w = mmr_rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap();
            assert_eq!(mmr_w.status, CheckStatus::Failed, "{mmr_w:?}");
            assert_eq!(mmr_w.status, plain_w.status);
            assert_eq!(mmr_w.severity, plain_w.severity);
            assert_eq!(mmr_w.detail, plain_w.detail);
            assert_eq!(
                mmr_w.detail,
                "unterminated trailing witness record in witness.log"
            );

            // Non-UTF-8 trailing bytes on an MMR log also fail with the same message.
            let non_utf8_dir = TempProfile::new("mmrpar-mmr-nonutf8-tail");
            let _ = seed_mmr_profile(&non_utf8_dir.0);
            let mut f = fs::OpenOptions::new()
                .append(true)
                .open(non_utf8_dir.0.join("witness.log"))
                .unwrap();
            f.write_all(&[0xff, 0xfe]).unwrap();
            f.sync_all().unwrap();
            let non_utf8_rep = diagnose_profile_readonly(&non_utf8_dir.0, false).unwrap();
            let non_utf8_w = non_utf8_rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap();
            assert_eq!(non_utf8_w.status, CheckStatus::Failed, "{non_utf8_w:?}");
            assert_eq!(
                non_utf8_w.detail,
                "unterminated trailing witness record in witness.log"
            );

            // Complete uncommitted trailing line beyond the MMR frontier also fails.
            let uncomm_dir = TempProfile::new("mmrpar-mmr-uncommitted");
            let _ = seed_mmr_profile(&uncomm_dir.0);
            let saved_frontier = fs::read(uncomm_dir.0.join("witness.log.mmr.frontier")).unwrap();
            let saved_slot0 = fs::read(uncomm_dir.0.join("witness.log.mmr.commit.0")).unwrap();
            let saved_slot1 = fs::read(uncomm_dir.0.join("witness.log.mmr.commit.1")).unwrap();
            let jail = ProfileJail::open(&uncomm_dir.0).unwrap();
            let mut w = HostedWitness::open_with_mmr(&jail, "witness.log", 1).unwrap();
            w.append_sync_with_mmr(
                "op-mmr-4",
                "system/init",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("profile.init")),
                    ("step", JsonValue::from(4u64)),
                ]),
            )
            .unwrap();
            drop(w);
            fs::write(
                uncomm_dir.0.join("witness.log.mmr.frontier"),
                saved_frontier,
            )
            .unwrap();
            fs::write(uncomm_dir.0.join("witness.log.mmr.commit.0"), saved_slot0).unwrap();
            fs::write(uncomm_dir.0.join("witness.log.mmr.commit.1"), saved_slot1).unwrap();
            let uncomm_rep = diagnose_profile_readonly(&uncomm_dir.0, false).unwrap();
            let uncomm_w = uncomm_rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .unwrap();
            assert_eq!(uncomm_w.status, CheckStatus::Failed, "{uncomm_w:?}");
            assert!(
                uncomm_w
                    .detail
                    .contains("uncommitted trailing witness record"),
                "{uncomm_w:?}"
            );
        }

        // Uniform link rule: an in-profile symlink on `witness.log` or any of the four
        // `.mmr.*` sidecars is refused by doctor, `HostedState::open`, and `verify_and_read_all`.
        for rel in [
            "witness.log",
            "witness.log.mmr.frontier",
            "witness.log.mmr.commit.0",
            "witness.log.mmr.commit.1",
            "witness.log.mmr.recovery",
        ] {
            let dir = TempProfile::new(&format!("mmrpar-sym-{}", rel.replace('.', "_")));
            let _ = seed_mmr_profile(&dir.0);
            let p = dir.0.join(rel);
            if rel == "witness.log.mmr.recovery" {
                fs::write(&p, b"").unwrap();
            }
            let real_name = format!("real-{rel}");
            fs::rename(&p, dir.0.join(&real_name)).unwrap();
            std::os::unix::fs::symlink(&real_name, &p).unwrap();

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose symlink");
            assert_eq!(rep.observed_writes, 0, "{rel}: zero writes required");
            assert!(rep.tree_unchanged, "{rel}: tree must remain unchanged");
            let w_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_eq!(
                w_finding.status,
                CheckStatus::Failed,
                "{rel}: {w_finding:?}"
            );
            assert!(
                w_finding.detail.contains("symlink"),
                "{rel}: detail must name symlink refusal: {w_finding:?}"
            );
            assert_eq!(rep.overall_status, CheckStatus::Failed, "{rel}");

            let jail = ProfileJail::open(&dir.0).unwrap();
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "witness.log"),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "{rel}: verify_and_read_all must refuse in-profile symlink"
            );
            assert!(
                matches!(
                    HostedState::open(jail),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "{rel}: HostedState::open must refuse in-profile symlink"
            );
        }

        // Non-regular directories on `witness.log`, `.mmr.commit.0`, and `.mmr.commit.1` must
        // fail in both doctor and `HostedWitness`/`HostedState::open`, and symlinks on
        // vault/identity MMR sidecars must be refused uniformly too.
        for rel in [
            "witness.log",
            "witness.log.mmr.commit.0",
            "witness.log.mmr.commit.1",
        ] {
            let dir = TempProfile::new(&format!("mmrpar-dir-{}", rel.replace('.', "_")));
            let _ = seed_mmr_profile(&dir.0);
            let p = dir.0.join(rel);
            fs::remove_file(&p).unwrap();
            fs::create_dir(p).unwrap();

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose non-regular dir");
            let w_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_eq!(
                w_finding.status,
                CheckStatus::Failed,
                "{rel}: {w_finding:?}"
            );
            assert!(
                w_finding.detail.contains("not a regular file"),
                "{rel}: {w_finding:?}"
            );
            let jail = ProfileJail::open(&dir.0).unwrap();
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, "witness.log"),
                    Err(PlaneError::InvalidInput(_))
                ),
                "{rel}: verify_and_read_all must refuse directory"
            );
            assert!(
                matches!(HostedState::open(jail), Err(PlaneError::InvalidInput(_))),
                "{rel}: HostedState::open must refuse directory"
            );
        }

        for (log_file, sidecar, check_id) in [
            (
                VAULT_WITNESS_FILE,
                "secrets-witness.log.mmr.frontier",
                "vault_custody_integrity",
            ),
            (
                IDENTITY_WITNESS_FILE,
                "identity-witness.log.mmr.commit.0",
                "identity_authority_integrity",
            ),
        ] {
            let dir = TempProfile::new(&format!("mmrpar-subsym-{}", sidecar.replace('.', "_")));
            let _ = seed_mmr_profile(&dir.0);
            let p = dir.0.join(sidecar);
            let real_name = format!("real-{sidecar}");
            fs::rename(&p, dir.0.join(&real_name)).unwrap();
            std::os::unix::fs::symlink(real_name, p).unwrap();

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose sub-log symlink");
            let f = rep
                .findings
                .iter()
                .find(|f| f.check_id == check_id)
                .expect("sub-log finding");
            assert_eq!(f.status, CheckStatus::Failed, "{sidecar}: {f:?}");
            assert!(f.detail.contains("symlink"), "{sidecar}: {f:?}");
            let jail = ProfileJail::open(&dir.0).unwrap();
            assert!(
                matches!(
                    HostedWitness::verify_and_read_all(&jail, log_file),
                    Err(PlaneError::LivePathForbidden(_))
                ),
                "{sidecar}: verify_and_read_all must refuse in-profile symlink"
            );
        }

        // Neither `witness.rs` nor `doctor.rs` reads `.mmr.recovery`'s content just to test
        // presence: a regular mode-000 `.mmr.recovery` passes on a healthy MMR profile and
        // still fails closed when orphaned without the other sidecars.
        {
            let dir_rec = TempProfile::new("mmrpar-rec-000");
            let _ = seed_mmr_profile(&dir_rec.0);
            let rec_path = dir_rec.0.join("witness.log.mmr.recovery");
            fs::write(
                &rec_path,
                "{\"at_seq\":1,\"detail\":\"ok\",\"event\":\"torn_tail_discarded\"}\n",
            )
            .unwrap();
            let _guard = RestoreMode(rec_path.clone(), 0o600);
            fs::set_permissions(&rec_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&rec_path).is_ok() {
                eprintln!(
                    "SKIP: unreadable witness.log.mmr.recovery permission check is not strict because process can read mode 000 files (running as root)"
                );
            }
            let rep = diagnose_profile_readonly(&dir_rec.0, false).unwrap();
            assert_eq!(
                rep.overall_status,
                CheckStatus::Passed,
                "healthy MMR profile with mode-000 regular .mmr.recovery must pass: {:?}",
                rep.findings
            );
            let jail = ProfileJail::open(&dir_rec.0).unwrap();
            assert!(
                HostedState::open(jail).is_ok(),
                "HostedState::open must accept healthy MMR profile with mode-000 regular .mmr.recovery"
            );

            // Removing the three main sidecars leaves only the mode-000 regular `.mmr.recovery`:
            // both doctor and plane must detect its presence and refuse it.
            for s in [
                "witness.log.mmr.frontier",
                "witness.log.mmr.commit.0",
                "witness.log.mmr.commit.1",
            ] {
                fs::remove_file(dir_rec.0.join(s)).unwrap();
            }
            let rep_orphan = diagnose_profile_readonly(&dir_rec.0, false).unwrap();
            let w_orphan = rep_orphan
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_eq!(w_orphan.status, CheckStatus::Failed, "{w_orphan:?}");
            let jail2 = ProfileJail::open(&dir_rec.0).unwrap();
            assert!(HostedState::open(jail2).is_err());
        }

        // Unreadable MMR sidecar must yield DidNotRun (warning), never Passed or Failed.
        let dir_perm = TempProfile::new("mmrpar-eacces");
        let _ = seed_mmr_profile(&dir_perm.0);
        let frontier_path = dir_perm.0.join("witness.log.mmr.frontier");
        let _guard = RestoreMode(frontier_path.clone(), 0o600);
        fs::set_permissions(&frontier_path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&frontier_path).is_err() {
            let rep = diagnose_profile_readonly(&dir_perm.0, false).unwrap();
            let w_finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "witness_chain_integrity")
                .expect("witness finding");
            assert_eq!(w_finding.status, CheckStatus::DidNotRun, "{w_finding:?}");
            assert_eq!(w_finding.severity, "warning", "{w_finding:?}");
            assert!(
                w_finding
                    .missing_prerequisites
                    .iter()
                    .any(|p| p == "read_permission:witness.log.mmr.frontier"),
                "{w_finding:?}"
            );
            assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
        } else {
            eprintln!(
                "SKIP: unreadable witness.log.mmr.frontier permission check skipped because process can read mode 000 files (running as root)"
            );
        }
    }

    /// Store-vs-doctor parity for the local crash store (`crash_store.json` and
    /// `crash_partition.sealed`) (`fos-bmkt`, `fos-3yqs`, `fos-644h7`). Reuses healthy
    /// controls (empty store, durable local + pending partition, legacy raw-hex
    /// partition) and damaged fixtures (half-cut store, tampered store byte, corrupt
    /// partition, symlink) and requires `HostedState::open` (`crash.list`),
    /// `LocalCrashStore::open`, and `diagnose_profile_readonly` to agree on every entry.
    #[test]
    fn fos_bmkt_doctor_crash_store_parity() {
        use crate::bus::HostedState;
        use crate::crash::{
            BootSlot, CrashKind, CrashOrigin, CrashRecord, LocalCrashStore, SealedCrashBlob,
        };
        use crate::session::Caller;
        use std::os::unix::fs::PermissionsExt;

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let make_rec = |id: &str| {
            CrashRecord::capture(
                id,
                CrashKind::ComponentFault,
                "service.alpha",
                CrashOrigin::Boot(BootSlot::SlotA),
                "SIGSEGV",
                11,
                vec![],
                1,
                "crash-secret-canary",
                false,
            )
        };
        let seed_crash_files = |dir: &Path| {
            seed_minimal_plane(dir);
            let jail = ProfileJail::open(dir).unwrap();
            let mut store = LocalCrashStore::open(&jail).unwrap();
            store
                .store_local_crash_durable(make_rec("crash-doc-0001"))
                .unwrap();
            let blob = SealedCrashBlob::seal(&make_rec("crash-core-0002"), 0, "vault-key", "s1");
            store.write_partition_blob_durable(blob).unwrap();
        };

        enum CrashCase {
            HealthyEmpty,
            HealthyStoreAndPartition,
            HealthyLegacyMainPartition,
            HealthyLeftoverHarvestedPartition,
            CutCrashStoreHalf,
            TamperedCrashStoreByte,
            CorruptCrashPartition,
            SymlinkCrashStore,
            SymlinkCrashPartition,
            DirectoryCrashPartition,
        }

        let cases = [
            ("healthy_empty", CrashCase::HealthyEmpty, true),
            (
                "healthy_store_and_partition",
                CrashCase::HealthyStoreAndPartition,
                true,
            ),
            (
                "healthy_legacy_partition",
                CrashCase::HealthyLegacyMainPartition,
                true,
            ),
            (
                "healthy_leftover_harvested_partition",
                CrashCase::HealthyLeftoverHarvestedPartition,
                true,
            ),
            ("cut_crash_store_half", CrashCase::CutCrashStoreHalf, false),
            (
                "tampered_crash_store_byte",
                CrashCase::TamperedCrashStoreByte,
                false,
            ),
            (
                "corrupt_crash_partition",
                CrashCase::CorruptCrashPartition,
                false,
            ),
            ("symlink_crash_store", CrashCase::SymlinkCrashStore, false),
            (
                "symlink_crash_partition",
                CrashCase::SymlinkCrashPartition,
                false,
            ),
            (
                "directory_crash_partition",
                CrashCase::DirectoryCrashPartition,
                false,
            ),
        ];

        for (tag, case, expected_ok) in cases {
            let dir = TempProfile::new(&format!("crpar-{tag}"));
            match case {
                CrashCase::HealthyEmpty => {
                    seed_minimal_plane(&dir.0);
                }
                CrashCase::HealthyStoreAndPartition => {
                    seed_crash_files(&dir.0);
                }
                CrashCase::HealthyLegacyMainPartition => {
                    seed_minimal_plane(&dir.0);
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut store = LocalCrashStore::open(&jail).unwrap();
                    store
                        .store_local_crash_durable(make_rec("crash-doc-0001"))
                        .unwrap();
                    let blob =
                        SealedCrashBlob::seal(&make_rec("crash-legacy-0001"), 0, "legacy-k", "s");
                    fs::write(
                        dir.0.join(CRASH_PARTITION_FILE),
                        blob.ciphertext_hex.as_bytes(),
                    )
                    .unwrap();
                }
                CrashCase::HealthyLeftoverHarvestedPartition => {
                    seed_crash_files(&dir.0);
                    let part_path = dir.0.join(CRASH_PARTITION_FILE);
                    let saved_part = fs::read(&part_path).unwrap();
                    let jail = ProfileJail::open(&dir.0).unwrap();
                    let mut store = LocalCrashStore::open(&jail).unwrap();
                    let harvested_id = store.harvest_on_fallback_boot(BootSlot::SlotB).unwrap();
                    assert_eq!(harvested_id, "crash-core-0002");
                    drop(store);
                    fs::write(&part_path, saved_part).unwrap();
                }
                CrashCase::CutCrashStoreHalf => {
                    seed_crash_files(&dir.0);
                    let p = dir.0.join(CRASH_STORE_FILE);
                    let raw = fs::read(&p).unwrap();
                    fs::write(&p, &raw[..raw.len() / 2]).unwrap();
                }
                CrashCase::TamperedCrashStoreByte => {
                    seed_crash_files(&dir.0);
                    let p = dir.0.join(CRASH_STORE_FILE);
                    let mut raw = fs::read(&p).unwrap();
                    let mid = raw.len() / 2;
                    raw[mid] ^= 0x01;
                    fs::write(&p, raw).unwrap();
                }
                CrashCase::CorruptCrashPartition => {
                    seed_crash_files(&dir.0);
                    fs::write(dir.0.join(CRASH_PARTITION_FILE), b"not-a-valid-partition").unwrap();
                }
                CrashCase::SymlinkCrashStore => {
                    seed_minimal_plane(&dir.0);
                    std::os::unix::fs::symlink("/etc/hosts", dir.0.join(CRASH_STORE_FILE)).unwrap();
                }
                CrashCase::SymlinkCrashPartition => {
                    seed_crash_files(&dir.0);
                    let part_path = dir.0.join(CRASH_PARTITION_FILE);
                    fs::rename(&part_path, dir.0.join("decoy-partition.sealed")).unwrap();
                    std::os::unix::fs::symlink("decoy-partition.sealed", &part_path).unwrap();
                }
                CrashCase::DirectoryCrashPartition => {
                    seed_minimal_plane(&dir.0);
                    fs::create_dir(dir.0.join(CRASH_PARTITION_FILE)).unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "crash_store_integrity")
                .expect("crash_store_integrity finding");
            if matches!(case, CrashCase::HealthyLeftoverHarvestedPartition) {
                assert!(
                    finding
                        .detail
                        .contains("leftover already-harvested partition"),
                    "doctor must note leftover harvested partition: {finding:?}"
                );
            }
            let doctor_ok =
                finding.status == CheckStatus::Passed && rep.overall_status == CheckStatus::Passed;

            let jail = ProfileJail::open(&dir.0).unwrap();
            let store_ok = LocalCrashStore::open(&jail).is_ok();
            let mut state = HostedState::open(jail).unwrap();
            let reply = state.dispatch_method_for_test(
                &Caller::local("op"),
                "op-crash-par",
                "crash.list",
                &JsonValue::obj(vec![]),
            );
            let plane_ok =
                reply.get("ok") == Some(&JsonValue::Bool(true)) && reply.get("error").is_none();

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict ({finding:?}, overall={:?})",
                rep.overall_status
            );
            assert_eq!(
                store_ok, expected_ok,
                "{tag}: unexpected LocalCrashStore::open verdict (store_ok={store_ok})"
            );
            assert_eq!(
                plane_ok, expected_ok,
                "{tag}: unexpected plane crash.list verdict ({reply:?})"
            );
            assert_eq!(doctor_ok, plane_ok, "{tag}: doctor and plane disagreed");
        }

        // Unreadable `crash_store.json` or `crash_partition.sealed` must yield DidNotRun
        // (warning), while a combined corrupt + unreadable pair must still report Failed.
        for (tag, file, expected_prereq) in [
            (
                "store",
                CRASH_STORE_FILE,
                "read_permission:crash_store.json",
            ),
            (
                "partition",
                CRASH_PARTITION_FILE,
                "read_permission:crash_partition.sealed",
            ),
        ] {
            let dir_perm = TempProfile::new(&format!("crpar-eacces-{tag}"));
            seed_crash_files(&dir_perm.0);
            let target_path = dir_perm.0.join(file);
            let _guard = RestoreMode(target_path.clone(), 0o600);
            fs::set_permissions(&target_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&target_path).is_err() {
                let rep = diagnose_profile_readonly(&dir_perm.0, false).unwrap();
                let c_finding = rep
                    .findings
                    .iter()
                    .find(|f| f.check_id == "crash_store_integrity")
                    .expect("crash finding");
                assert_eq!(
                    c_finding.status,
                    CheckStatus::DidNotRun,
                    "{tag}: {c_finding:?}"
                );
                assert_eq!(c_finding.severity, "warning", "{tag}: {c_finding:?}");
                assert!(
                    c_finding
                        .missing_prerequisites
                        .iter()
                        .any(|p| p == expected_prereq),
                    "{tag}: {c_finding:?}"
                );
                assert_eq!(rep.overall_status, CheckStatus::DidNotRun, "{tag}");

                // Corrupt the readable peer while this file stays unreadable: corruption wins.
                let peer = if file == CRASH_STORE_FILE {
                    dir_perm.0.join(CRASH_PARTITION_FILE)
                } else {
                    dir_perm.0.join(CRASH_STORE_FILE)
                };
                fs::write(&peer, b"corrupt-crash-peer").unwrap();
                let rep_mixed = diagnose_profile_readonly(&dir_perm.0, false).unwrap();
                let mixed_finding = rep_mixed
                    .findings
                    .iter()
                    .find(|f| f.check_id == "crash_store_integrity")
                    .expect("crash finding");
                assert_eq!(
                    mixed_finding.status,
                    CheckStatus::Failed,
                    "{tag}: corrupt peer must override unreadable file: {mixed_finding:?}"
                );
                assert!(
                    mixed_finding
                        .missing_prerequisites
                        .iter()
                        .any(|p| p == expected_prereq),
                    "{tag}: corrupt peer must preserve unreadable file prerequisite `{expected_prereq}`: {mixed_finding:?}"
                );
                assert_eq!(rep_mixed.overall_status, CheckStatus::Failed, "{tag}");
            } else {
                eprintln!(
                    "SKIP: unreadable {file} permission check skipped because process can read mode 000 files (running as root)"
                );
            }
        }
    }

    /// Detects deleted or truncated Depot journals (`depot/pin_wal.log` and
    /// `depot/roots.log`) even when every blob remains on disk and `witness.log` still
    /// names the published roots (`fos-bmkt`, `fos-3yqs`). Requires the plane's opened
    /// Depot roots and `diagnose_profile_readonly` to agree across healthy and damaged
    /// profiles.
    #[test]
    fn fos_bmkt_doctor_depot_journals_deleted_or_cut_back_parity() {
        use crate::bus::HostedState;
        use depotd::{Depot, ObjectKind};

        struct Snapshots {
            after_r1_gen1: (Vec<u8>, Vec<u8>),
            after_r2_gen1: (Vec<u8>, Vec<u8>),
            r2_blob: PathBuf,
        }

        fn seed_two_roots(dir: &Path) -> Snapshots {
            let jail = ProfileJail::open(dir).unwrap();
            let mut w = HostedWitness::open(&jail, "witness.log").unwrap();
            let depot_dir = dir.join("depot");
            let mut depot = Depot::open_hosted(&depot_dir).unwrap();

            let publish_one = |depot: &mut Depot,
                               w: &mut HostedWitness,
                               op_id: &str,
                               root_name: &str,
                               body: &[u8]|
             -> PathBuf {
                let put = depot
                    .put("hosted_mvp", ObjectKind::Blob, body, &[], op_id, "alice")
                    .unwrap();
                let published = depot
                    .publish_root(root_name, &put.pub_id, &put.digest, put.generation, false)
                    .unwrap();
                w.append(
                    op_id,
                    "alice",
                    WitnessKind::DepotPublish,
                    JsonValue::obj(vec![
                        ("domain", JsonValue::str_val(&published.domain)),
                        ("root_name", JsonValue::str_val(&published.root_name)),
                        ("digest", JsonValue::str_val(&published.digest)),
                        ("generation", JsonValue::from(published.generation)),
                    ]),
                )
                .unwrap();
                let hex = published.digest.strip_prefix("blake3:").unwrap();
                depot_dir
                    .join("domains/hosted_mvp/objects")
                    .join(&hex[..2])
                    .join(hex)
            };

            publish_one(&mut depot, &mut w, "op-r1-1", "root-1", b"root-1-v1");
            let after_r1_gen1 = (
                fs::read(dir.join(DEPOT_PIN_WAL_FILE)).unwrap(),
                fs::read(dir.join(DEPOT_ROOTS_FILE)).unwrap(),
            );
            let r2_blob = publish_one(&mut depot, &mut w, "op-r2-1", "root-2", b"root-2-v1");
            let after_r2_gen1 = (
                fs::read(dir.join(DEPOT_PIN_WAL_FILE)).unwrap(),
                fs::read(dir.join(DEPOT_ROOTS_FILE)).unwrap(),
            );
            // Update `root-1` with the same content (dedup hit -> generation 2).
            publish_one(&mut depot, &mut w, "op-r1-2", "root-1", b"root-1-v1");
            drop(depot);

            let recs = HostedWitness::verify_and_read_all(&jail, "witness.log").unwrap();
            let atlas = HostedAtlas::rebuild_from_records(&recs).unwrap();
            fs::write(
                dir.join("atlas.view"),
                atlas.to_query_json().to_canonical_string(),
            )
            .unwrap();
            Snapshots {
                after_r1_gen1,
                after_r2_gen1,
                r2_blob,
            }
        }

        enum JournalCutCase {
            HealthyHead,
            HealthyWithdrawnRoot2,
            HealthyRootAheadDifferentContent,
            BothJournalsDeletedBlobsKept,
            BothJournalsCutBackDroppingRoot2,
            BothJournalsCutBackOlderGen,
            BothJournalsDifferentDigestSameGen,
            DepotDirDeleted,
        }

        let cases = [
            ("healthy_head", JournalCutCase::HealthyHead, true),
            (
                "healthy_withdrawn_r2",
                JournalCutCase::HealthyWithdrawnRoot2,
                true,
            ),
            (
                "healthy_root_ahead_diff_content",
                JournalCutCase::HealthyRootAheadDifferentContent,
                true,
            ),
            (
                "both_journals_deleted",
                JournalCutCase::BothJournalsDeletedBlobsKept,
                false,
            ),
            (
                "cut_back_dropping_r2",
                JournalCutCase::BothJournalsCutBackDroppingRoot2,
                false,
            ),
            (
                "cut_back_older_gen",
                JournalCutCase::BothJournalsCutBackOlderGen,
                false,
            ),
            (
                "different_digest_same_gen",
                JournalCutCase::BothJournalsDifferentDigestSameGen,
                false,
            ),
            ("depot_dir_deleted", JournalCutCase::DepotDirDeleted, false),
        ];

        for (tag, case, expected_ok) in cases {
            let dir = TempProfile::new(&format!("djcut-{tag}"));
            let snaps = seed_two_roots(&dir.0);
            let mut withdrawn_r2 = false;
            let mut ahead_r1: Option<(String, u64)> = None;
            match case {
                JournalCutCase::HealthyHead => {}
                JournalCutCase::HealthyWithdrawnRoot2 => {
                    let mut depot = Depot::open_hosted(&dir.0.join("depot")).unwrap();
                    depot.remove_root("hosted_mvp", "root-2").unwrap();
                    fs::remove_file(&snaps.r2_blob).unwrap();
                    withdrawn_r2 = true;
                }
                JournalCutCase::HealthyRootAheadDifferentContent => {
                    // Crash after `depot.publish_root` wrote a new content digest (gen 1)
                    // and before `witness.log` recorded `DepotPublish`.
                    let mut depot = Depot::open_hosted(&dir.0.join("depot")).unwrap();
                    let put = depot
                        .put(
                            "hosted_mvp",
                            ObjectKind::Blob,
                            b"root-1-v2-ahead",
                            &[],
                            "op-r1-ahead",
                            "alice",
                        )
                        .unwrap();
                    let published = depot
                        .publish_root("root-1", &put.pub_id, &put.digest, put.generation, false)
                        .unwrap();
                    ahead_r1 = Some((published.digest, published.generation));
                }
                JournalCutCase::BothJournalsDeletedBlobsKept => {
                    fs::remove_file(dir.0.join(DEPOT_PIN_WAL_FILE)).unwrap();
                    fs::remove_file(dir.0.join(DEPOT_ROOTS_FILE)).unwrap();
                }
                JournalCutCase::BothJournalsCutBackDroppingRoot2 => {
                    fs::write(dir.0.join(DEPOT_PIN_WAL_FILE), &snaps.after_r1_gen1.0).unwrap();
                    fs::write(dir.0.join(DEPOT_ROOTS_FILE), &snaps.after_r1_gen1.1).unwrap();
                }
                JournalCutCase::BothJournalsCutBackOlderGen => {
                    fs::write(dir.0.join(DEPOT_PIN_WAL_FILE), &snaps.after_r2_gen1.0).unwrap();
                    fs::write(dir.0.join(DEPOT_ROOTS_FILE), &snaps.after_r2_gen1.1).unwrap();
                }
                JournalCutCase::BothJournalsDifferentDigestSameGen => {
                    // Replace Depot with a valid journal where `root-2` has the exact same
                    // `(domain, root_name, generation=1)` as `witness.log` but a different digest.
                    let alt = TempProfile::new("djcut-alt-digest");
                    let mut alt_depot = Depot::open_hosted(&alt.0.join("depot")).unwrap();
                    for (op, name, body) in [
                        ("op-r1-1", "root-1", b"root-1-v1".as_slice()),
                        ("op-r2-1", "root-2", b"root-2-different-digest".as_slice()),
                        ("op-r1-2", "root-1", b"root-1-v1".as_slice()),
                    ] {
                        let put = alt_depot
                            .put("hosted_mvp", ObjectKind::Blob, body, &[], op, "alice")
                            .unwrap();
                        alt_depot
                            .publish_root(name, &put.pub_id, &put.digest, put.generation, false)
                            .unwrap();
                    }
                    drop(alt_depot);
                    fs::remove_dir_all(dir.0.join("depot")).unwrap();
                    fs::rename(alt.0.join("depot"), dir.0.join("depot")).unwrap();
                }
                JournalCutCase::DepotDirDeleted => {
                    fs::remove_dir_all(dir.0.join("depot")).unwrap();
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "depot_object_integrity")
                .expect("depot finding");
            let doctor_ok =
                finding.status == CheckStatus::Passed && rep.overall_status == CheckStatus::Passed;

            // Compare with what the opened plane + Depot actually hold.
            let jail = ProfileJail::open(&dir.0).unwrap();
            let state = HostedState::open(jail).unwrap();
            let opened_depot = Depot::open_hosted(&dir.0.join("depot")).unwrap();
            let live_roots = opened_depot.list_roots("hosted_mvp");
            let plane_roots_ok = state.atlas.depot_roots.iter().all(|((_, name), expected)| {
                if withdrawn_r2 && name == "root-2" {
                    return true;
                }
                if name == "root-1"
                    && let Some((ahead_digest, ahead_gen)) = ahead_r1.as_ref()
                {
                    return live_roots.iter().any(|r| {
                        r.root_name == *name
                            && r.digest == *ahead_digest
                            && r.generation == *ahead_gen
                    });
                }
                live_roots.iter().any(|r| {
                    r.root_name == *name
                        && r.digest == expected.digest
                        && r.generation == expected.generation
                })
            });

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict ({finding:?}, overall={:?})",
                rep.overall_status
            );
            assert_eq!(
                plane_roots_ok, expected_ok,
                "{tag}: unexpected plane depot root coverage (live_roots={live_roots:?})"
            );
            assert_eq!(
                doctor_ok, plane_roots_ok,
                "{tag}: doctor and plane disagreed ({finding:?})"
            );
        }
    }

    /// Matches the unified byte-level custody rule when nothing is recorded in
    /// `secrets-witness.log` (`fos-bmkt`, `fos-3yqs`, `fos-phl4l.2`): an absent or
    /// regular `secrets-custody.pending` (regardless of permissions) is in order for
    /// both doctor and `SecretsVault` (and removed by the next unlock), while a
    /// non-regular `secrets-custody.pending` or orphaned `secrets-custody.sealed` fails
    /// on both, including when `secrets-witness.log` is absent.
    #[test]
    fn fos_bmkt_doctor_vault_pending_with_nothing_recorded_parity() {
        use crate::secrets::{
            CachedWitnessCustody, ObservedBootProfile, SecretsVault, SimulatedSealPolicy, VaultRole,
        };
        use crate::witness::DiskStep;
        use crate::witness::settle_tests::{all_failed, fail, fail_after};
        use std::os::unix::fs::{PermissionsExt, symlink};

        struct RestoreMode(PathBuf, u32);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort chmod restore")]
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(self.1));
            }
        }

        let pass = "pending-parity-passphrase";
        let op = VaultRole::OperatorUnlock {
            operator_id: "op".into(),
        };
        let policy = || SimulatedSealPolicy {
            expected_release_profile: "p1".into(),
            min_rollback_floor: 1,
            host_config_digest: "cfg1".into(),
        };
        let boot = || ObservedBootProfile {
            release_profile: "p1".into(),
            rollback_counter: 1,
            host_config_digest: "cfg1".into(),
            release_signed: true,
        };

        enum PendingCase {
            HealthyUnlockedNoPending,
            HealthyPreAppendPendingNothingRecorded,
            HealthyZeroModePendingNothingRecorded,
            SymlinkPendingNothingRecorded,
            DirPendingNothingRecorded,
            DamagedSealedPresentNothingRecorded,
            ZeroModeSealedPresentNothingRecorded,
        }

        let cases = [
            (
                "healthy_no_pending",
                PendingCase::HealthyUnlockedNoPending,
                true,
            ),
            (
                "healthy_pre_append_pending",
                PendingCase::HealthyPreAppendPendingNothingRecorded,
                true,
            ),
            (
                "healthy_zero_mode_pending",
                PendingCase::HealthyZeroModePendingNothingRecorded,
                true,
            ),
            (
                "symlink_pending_nothing_recorded",
                PendingCase::SymlinkPendingNothingRecorded,
                false,
            ),
            (
                "dir_pending_nothing_recorded",
                PendingCase::DirPendingNothingRecorded,
                false,
            ),
            (
                "damaged_sealed_nothing_recorded",
                PendingCase::DamagedSealedPresentNothingRecorded,
                false,
            ),
            (
                "zero_mode_sealed_nothing_recorded",
                PendingCase::ZeroModeSealedPresentNothingRecorded,
                false,
            ),
        ];

        for (tag, case, expected_ok) in cases {
            let dir = TempProfile::new(&format!("vpend-{tag}"));
            seed_minimal_plane(&dir.0);
            let jail = ProfileJail::open(&dir.0).unwrap();
            let w = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
            let mut v = SecretsVault::open(w, Some(pass), policy(), boot());
            v.unlock_vault(&op, pass).unwrap();
            let mut mode_guard: Option<RestoreMode> = None;

            match case {
                PendingCase::HealthyUnlockedNoPending => {
                    drop(v);
                }
                PendingCase::HealthyPreAppendPendingNothingRecorded => {
                    // Fail Write #1 (the `secret.custody_bind` append) right after Write #0
                    // created `secrets-custody.pending`.
                    fail_after(1, &[DiskStep::Write]);
                    let res = v.add_secret(&op, "k1", b"SECRET_PRE_APPEND".to_vec());
                    let hit = all_failed();
                    fail(&[]);
                    assert!(hit, "{tag}: expected Write failure on custody_bind");
                    assert!(res.is_err(), "{tag}: add_secret must fail on Write fault");
                    drop(v);
                    assert!(
                        dir.0.join(PENDING_FILE).exists(),
                        "{tag}: pre-append stop must leave {PENDING_FILE}"
                    );
                    assert!(
                        !dir.0.join(CUSTODY_FILE).exists(),
                        "{tag}: {CUSTODY_FILE} must remain absent"
                    );
                    let recs =
                        HostedWitness::verify_and_read_all(&jail, VAULT_WITNESS_FILE).unwrap();
                    assert!(
                        CachedWitnessCustody::from_records(&recs)
                            .unwrap()
                            .is_empty(),
                        "{tag}: nothing must be recorded in {VAULT_WITNESS_FILE}"
                    );
                }
                PendingCase::HealthyZeroModePendingNothingRecorded => {
                    drop(v);
                    let pend_path = dir.0.join(PENDING_FILE);
                    fs::write(&pend_path, b"{}").unwrap();
                    fs::set_permissions(&pend_path, fs::Permissions::from_mode(0o000)).unwrap();
                    if fs::read(&pend_path).is_ok() {
                        eprintln!(
                            "SKIP: unreadable pending permission check is not strict because process can read mode 000 files"
                        );
                    }
                    mode_guard = Some(RestoreMode(pend_path, 0o600));
                }
                PendingCase::SymlinkPendingNothingRecorded => {
                    drop(v);
                    symlink(dir.0.join(VAULT_WITNESS_FILE), dir.0.join(PENDING_FILE)).unwrap();
                }
                PendingCase::DirPendingNothingRecorded => {
                    drop(v);
                    fs::create_dir(dir.0.join(PENDING_FILE)).unwrap();
                }
                PendingCase::DamagedSealedPresentNothingRecorded => {
                    // Plant a real sealed file under `CUSTODY_FILE` while nothing is recorded.
                    let other = TempProfile::new("vpend-other");
                    let oj = ProfileJail::open(&other.0).unwrap();
                    let ow = HostedWitness::open(&oj, VAULT_WITNESS_FILE).unwrap();
                    let mut ov = SecretsVault::open(ow, Some(pass), policy(), boot());
                    ov.unlock_vault(&op, pass).unwrap();
                    ov.add_secret(&op, "k1", b"OTHER_SECRET".to_vec()).unwrap();
                    drop(ov);
                    let foreign_sealed = fs::read(other.0.join(CUSTODY_FILE)).unwrap();
                    drop(v);
                    fs::write(dir.0.join(CUSTODY_FILE), foreign_sealed).unwrap();
                }
                PendingCase::ZeroModeSealedPresentNothingRecorded => {
                    drop(v);
                    let sealed_path = dir.0.join(CUSTODY_FILE);
                    fs::write(&sealed_path, b"orphan-unreadable").unwrap();
                    fs::set_permissions(&sealed_path, fs::Permissions::from_mode(0o000)).unwrap();
                    if fs::read(&sealed_path).is_ok() {
                        eprintln!(
                            "SKIP: mode-000 orphan sealed check is not strict because process can read mode 000 files"
                        );
                    }
                    mode_guard = Some(RestoreMode(sealed_path, 0o600));
                }
            }

            let rep = diagnose_profile_readonly(&dir.0, false).expect("diagnose");
            assert_eq!(rep.observed_writes, 0, "{tag}: zero writes required");
            assert!(rep.tree_unchanged, "{tag}: tree must remain unchanged");
            let finding = rep
                .findings
                .iter()
                .find(|f| f.check_id == "vault_custody_integrity")
                .expect("vault finding");
            let doctor_ok =
                finding.status == CheckStatus::Passed && rep.overall_status == CheckStatus::Passed;
            if !expected_ok {
                assert_eq!(
                    finding.status,
                    CheckStatus::Failed,
                    "{tag}: failed nothing-recorded case must report Failed (not DidNotRun): {finding:?}"
                );
                assert_eq!(rep.overall_status, CheckStatus::Failed, "{tag}");
            }

            let w2 = HostedWitness::open(&jail, VAULT_WITNESS_FILE).unwrap();
            let mut v2 = SecretsVault::open(w2, Some(pass), policy(), boot());
            let open_settled = v2.custody_unsettled().is_none();
            let store_ok = v2.unlock_vault(&op, pass).is_ok();

            assert_eq!(
                doctor_ok, expected_ok,
                "{tag}: unexpected doctor verdict ({finding:?}, overall={:?})",
                rep.overall_status
            );
            assert_eq!(
                open_settled,
                expected_ok,
                "{tag}: unexpected SecretsVault open verdict ({:?})",
                v2.custody_unsettled()
            );
            assert_eq!(
                store_ok, expected_ok,
                "{tag}: unexpected SecretsVault unlock verdict (store_ok={store_ok})"
            );
            assert_eq!(
                doctor_ok, store_ok,
                "{tag}: doctor and SecretsVault disagreed ({finding:?})"
            );
            if expected_ok {
                assert!(
                    !dir.0.join(PENDING_FILE).exists(),
                    "{tag}: unlock must remove unneeded {PENDING_FILE}"
                );
            }
            drop(mode_guard);
        }

        // When `secrets-witness.log` is absent: a mode-000 regular `secrets-custody.pending`
        // stays uninitialized (`DidNotRun` / `info`, overall `Passed`), whereas a symlink or
        // directory `secrets-custody.pending` or an orphaned `secrets-custody.sealed` fails.
        let dir_absent = TempProfile::new("vpend-absent-log");
        seed_minimal_plane(&dir_absent.0);
        assert!(!dir_absent.0.join(VAULT_WITNESS_FILE).exists());
        let pend_path = dir_absent.0.join(PENDING_FILE);
        fs::write(&pend_path, b"unneeded").unwrap();
        let _guard = RestoreMode(pend_path.clone(), 0o600);
        fs::set_permissions(&pend_path, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&pend_path).is_ok() {
            eprintln!(
                "SKIP: unreadable pending permission check is not strict because process can read mode 000 files"
            );
        }
        let rep = diagnose_profile_readonly(&dir_absent.0, false).unwrap();
        let vf = rep
            .findings
            .iter()
            .find(|f| f.check_id == "vault_custody_integrity")
            .expect("vault finding");
        assert_eq!(vf.status, CheckStatus::DidNotRun, "{vf:?}");
        assert_eq!(vf.severity, "info", "{vf:?}");
        assert_eq!(rep.overall_status, CheckStatus::Passed);
        drop(_guard);
        fs::remove_file(&pend_path).unwrap();

        fs::create_dir(&pend_path).unwrap();
        let rep_dir = diagnose_profile_readonly(&dir_absent.0, false).unwrap();
        let vf_dir = rep_dir
            .findings
            .iter()
            .find(|f| f.check_id == "vault_custody_integrity")
            .expect("vault finding");
        assert_eq!(vf_dir.status, CheckStatus::Failed, "{vf_dir:?}");
        assert_eq!(rep_dir.overall_status, CheckStatus::Failed);
        fs::remove_dir(&pend_path).unwrap();

        symlink(dir_absent.0.join("witness.log"), &pend_path).unwrap();
        let rep_sym = diagnose_profile_readonly(&dir_absent.0, false).unwrap();
        let vf_sym = rep_sym
            .findings
            .iter()
            .find(|f| f.check_id == "vault_custody_integrity")
            .expect("vault finding");
        assert_eq!(vf_sym.status, CheckStatus::Failed, "{vf_sym:?}");
        assert_eq!(rep_sym.overall_status, CheckStatus::Failed);
        fs::remove_file(&pend_path).unwrap();

        let orphan_sealed = dir_absent.0.join(CUSTODY_FILE);
        fs::write(&orphan_sealed, b"orphan-sealed").unwrap();
        let rep_orphan = diagnose_profile_readonly(&dir_absent.0, false).unwrap();
        let vf_orphan = rep_orphan
            .findings
            .iter()
            .find(|f| f.check_id == "vault_custody_integrity")
            .expect("vault finding");
        assert_eq!(vf_orphan.status, CheckStatus::Failed, "{vf_orphan:?}");
        assert_eq!(rep_orphan.overall_status, CheckStatus::Failed);

        // Mode-000 orphaned `secrets-custody.sealed` with absent log must still fail
        // directly (not DidNotRun) in both offline doctor and `SecretsVault`.
        let _sealed_guard = RestoreMode(orphan_sealed.clone(), 0o600);
        fs::set_permissions(&orphan_sealed, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&orphan_sealed).is_ok() {
            eprintln!(
                "SKIP: mode-000 orphan sealed check is not strict because process can read mode 000 files"
            );
        }
        let rep_orphan_perm = diagnose_profile_readonly(&dir_absent.0, false).unwrap();
        let vf_orphan_perm = rep_orphan_perm
            .findings
            .iter()
            .find(|f| f.check_id == "vault_custody_integrity")
            .expect("vault finding");
        assert_eq!(
            vf_orphan_perm.status,
            CheckStatus::Failed,
            "{vf_orphan_perm:?}"
        );
        assert_eq!(vf_orphan_perm.severity, "critical", "{vf_orphan_perm:?}");
        assert_eq!(rep_orphan_perm.overall_status, CheckStatus::Failed);
        let jail_absent = ProfileJail::open(&dir_absent.0).unwrap();
        let w_absent = HostedWitness::open(&jail_absent, VAULT_WITNESS_FILE).unwrap();
        let mut v_absent = SecretsVault::open(w_absent, Some(pass), policy(), boot());
        assert!(v_absent.custody_unsettled().is_some());
        assert!(v_absent.unlock_vault(&op, pass).is_err());
        drop(_sealed_guard);
    }
}
