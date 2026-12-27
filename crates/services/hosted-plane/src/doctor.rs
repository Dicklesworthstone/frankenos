//! `REL.05 G2` (`fos-v8ia7`: `fos-bmkt`, `fos-3yqs`, `fos-znsu`):
//! `fos doctor` demonstrably read-only diagnostic engine with registered
//! three-state checks (`Passed | Failed | DidNotRun`), seeded-fault + missing-
//! repair-prerequisite diagnosis, and an instrumented zero-write observer that
//! fails immediately on any attempted write (`§31.4`, `FOS-INV-14/15/17`).

#![forbid(unsafe_code)]

use crate::atlas::HostedAtlas;
use crate::json::{JsonValue, parse_json};
use crate::witness::{
    GENESIS_HASH, HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
};
use crate::workflow::{RegularReadError, read_regular_file};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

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
        self.reads_performed = self.reads_performed.saturating_add(1);
        let path = self
            .safe_join(rel)
            .map_err(|e| RegularReadError::NotRegular(std::io::Error::other(e.to_string())))?;
        read_regular_file(&path)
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
        self.reads_performed = self.reads_performed.saturating_add(1);
        self.safe_join(rel)
            .ok()
            .and_then(|p| fs::symlink_metadata(p).ok())
            .is_some()
    }

    pub fn is_symlink(&mut self, rel: &str) -> bool {
        self.reads_performed = self.reads_performed.saturating_add(1);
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
        self.reads_performed = self.reads_performed.saturating_add(1);
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for ent in fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))? {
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
        self.reads_performed = self.reads_performed.saturating_add(1);
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for ent in fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))? {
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
        self.reads_performed = self.reads_performed.saturating_add(1);
        let dir = self.safe_join(rel)?;
        if !fs::symlink_metadata(&dir).is_ok_and(|m| m.is_dir()) {
            return Ok(Vec::new());
        }
        let mut names = Vec::new();
        for ent in fs::read_dir(&dir).map_err(|e| PlaneError::Io(e.to_string()))? {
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
        self.reads_performed = self.reads_performed.saturating_add(1);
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
    ) -> Result<(), PlaneError> {
        if !dir.is_dir() {
            return Ok(());
        }
        let read_dir = match fs::read_dir(dir) {
            Ok(rd) => rd,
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
                walk(base, &p, files_out, entries_out)?;
            } else if meta.is_file() {
                match read_regular_file(&p) {
                    Ok(bytes) => {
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
    walk(root, root, &mut files, &mut entries)?;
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

#[derive(Clone, Debug)]
pub struct DoctorReport {
    pub overall_status: CheckStatus,
    pub observed_reads: u64,
    pub observed_writes: u64,
    pub pre_tree_digest: String,
    pub post_tree_digest: String,
    pub tree_unchanged: bool,
    pub findings: Vec<CheckFinding>,
}

/// Run strictly read-only `fos doctor` diagnosis across Witness chain, Atlas
/// projection agreement, Depot content integrity, and repair prerequisites
/// (`fos-bmkt`, `fos-3yqs`). If `inject_forbidden_write` is true, exercises the
/// negative control proving even a same-bytes write trips the observer!
pub fn diagnose_profile_readonly(
    profile_root: &Path,
    inject_forbidden_write: bool,
) -> Result<DoctorReport, PlaneError> {
    diagnose_profile_readonly_with_hook(profile_root, inject_forbidden_write, |_| {})
}

/// Compute the overall doctor verdict from per-check findings.
/// Any `Failed` check fails the report. Any `DidNotRun` check yields `DidNotRun`,
/// except an informational `depot_object_integrity` skip when a fresh profile has no
/// `depot/` or no depot objects yet (so a new profile stays healthy overall).
pub(crate) fn compute_overall_status(findings: &[CheckFinding]) -> CheckStatus {
    if findings.iter().any(|f| f.status == CheckStatus::Failed) {
        CheckStatus::Failed
    } else if findings.iter().any(|f| {
        f.status == CheckStatus::DidNotRun
            && !(f.check_id == "depot_object_integrity" && f.severity == "info")
    }) {
        CheckStatus::DidNotRun
    } else {
        CheckStatus::Passed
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
            pre_tree_digest: String::new(),
            post_tree_digest: String::new(),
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
        });
    }

    let pre = snapshot_tree(profile_root)?;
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

    // Check 1: Witness chain integrity (FOS-INV-14) — full BLAKE3 chain check!
    let mut witness_ok = false;
    let mut witness_head = String::new();
    let mut witness_count = 0usize;
    let mut verified_records: Vec<WitnessRecord> = Vec::new();
    let witness_file = "witness.log";
    if obs.is_symlink(witness_file) {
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
    } else if !obs.exists(witness_file) {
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
    } else {
        let raw = match obs.read_regular(witness_file) {
            Ok(raw) => Some(raw),
            Err(RegularReadError::NotRegular(e)) => {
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
                None
            }
            Err(RegularReadError::Io(e)) if is_perm_denied(&e) => {
                findings.push(CheckFinding {
                    check_id: "witness_chain_integrity".into(),
                    invariant: "FOS-INV-14".into(),
                    status: CheckStatus::DidNotRun,
                    severity: "warning".into(),
                    detail: format!("cannot read {witness_file}: {e}"),
                    repair_action: None,
                    missing_prerequisites: vec![format!("read_permission:{witness_file}")],
                });
                None
            }
            Err(RegularReadError::Io(e)) => {
                return Err(PlaneError::Io(format!("read {witness_file}: {e}")));
            }
        };
        if let Some(raw) = raw {
            let mut prev_hash = GENESIS_HASH.to_string();
            let mut seq_expected = 1u64;
            let mut chain_err: Option<String> = None;
            match std::str::from_utf8(&raw) {
                Err(_) => {
                    chain_err = Some("witness log contains invalid UTF-8 bytes".into());
                }
                Ok(text) if !text.is_empty() && !text.ends_with('\n') => {
                    chain_err = Some("unterminated trailing witness record".into());
                }
                Ok("") => {}
                Ok(text) => {
                    for (idx, line) in text[..text.len() - 1].split('\n').enumerate() {
                        if line.contains('\r') {
                            chain_err = Some(format!(
                                "carriage return refused at witness line {}",
                                idx + 1
                            ));
                            break;
                        }
                        if line.trim().is_empty() {
                            chain_err = Some(format!("blank line at witness line {}", idx + 1));
                            break;
                        }
                        let Ok(doc) = parse_json(line) else {
                            chain_err = Some(format!("malformed json at line {}", idx + 1));
                            break;
                        };
                        if doc.to_canonical_string() != line {
                            chain_err = Some(format!(
                                "non-canonical witness json line at line {}",
                                idx + 1
                            ));
                            break;
                        }
                        let rec = match WitnessRecord::from_json(&doc) {
                            Ok(r) => r,
                            Err(e) => {
                                chain_err = Some(format!(
                                    "invalid witness record at line {}: {e}",
                                    idx + 1
                                ));
                                break;
                            }
                        };
                        if rec.seq != seq_expected || rec.prev_hash != prev_hash {
                            chain_err = Some(format!(
                                "hash/sequence discontinuity at line {} (expected seq={seq_expected})",
                                idx + 1
                            ));
                            break;
                        }
                        prev_hash = rec.record_hash.clone();
                        verified_records.push(rec);
                        let Some(next_seq) = seq_expected.checked_add(1) else {
                            chain_err = Some("witness sequence overflow".into());
                            break;
                        };
                        seq_expected = next_seq;
                        witness_count += 1;
                    }
                }
            }
            if let Some(err) = chain_err {
                let mut missing = Vec::new();
                if !obs.exists("repair/witness_backup.anchor") {
                    missing.push("repair/witness_backup.anchor".into());
                }
                findings.push(CheckFinding {
                    check_id: "witness_chain_integrity".into(),
                    invariant: "FOS-INV-14".into(),
                    status: CheckStatus::Failed,
                    severity: "critical".into(),
                    detail: err,
                    repair_action: Some("reconcile_witness_chain_from_anchor".into()),
                    missing_prerequisites: missing,
                });
            } else {
                witness_ok = true;
                witness_head = prev_hash;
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
    }

    // Check 2: Atlas-to-Witness agreement (FOS-INV-15) — derived state never patched!
    // When both `atlas/projection.json` and `atlas.view` exist, validate BOTH.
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
        let proj_sym = obs.is_symlink("atlas/projection.json");
        let view_sym = obs.is_symlink("atlas.view");
        let has_proj = proj_sym || obs.exists("atlas/projection.json");
        let has_view = view_sym || obs.exists("atlas.view");
        if !has_proj && !has_view {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Failed,
                severity: "warning".into(),
                detail: "atlas projection missing".into(),
                repair_action: Some("rebuild_atlas_from_witness".into()),
                missing_prerequisites: Vec::new(),
            });
        } else {
            let mut atlas_failures: Vec<String> = Vec::new();
            let mut atlas_critical = false;
            let mut atlas_unreadable: Vec<String> = Vec::new();
            let mut atlas_ok_notes: Vec<String> = Vec::new();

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
                            let proj_head = parsed
                                .as_ref()
                                .and_then(|v| v.get("witness_head"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let proj_count = parsed
                                .as_ref()
                                .and_then(|v| v.get("record_count"))
                                .and_then(JsonValue::as_u64);
                            let proj_applied = parsed
                                .as_ref()
                                .and_then(|v| v.get("applied_seq"))
                                .and_then(JsonValue::as_u64);
                            let proj_cut = parsed
                                .as_ref()
                                .and_then(|v| v.get("cut_digest"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            match HostedAtlas::rebuild_from_records(&verified_records) {
                                Err(e) => {
                                    atlas_failures.push(format!(
                                        "atlas/projection.json: atlas rebuild from witness failed: {e}"
                                    ));
                                }
                                Ok(atlas) => {
                                    let rebuilt_cut = atlas.cut_digest();
                                    if proj_head == witness_head
                                        && proj_count == Some(witness_count as u64)
                                        && proj_applied == Some(atlas.applied_seq)
                                        && !rebuilt_cut.is_empty()
                                        && proj_cut == rebuilt_cut
                                    {
                                        atlas_ok_notes.push(
                                            "atlas projection and cut_digest match witness head"
                                                .into(),
                                        );
                                    } else {
                                        let shown = proj_count.map_or_else(
                                            || "invalid".to_string(),
                                            |n| n.to_string(),
                                        );
                                        atlas_failures.push(format!(
                                            "atlas stale/divergent (proj_count={shown}, witness_count={witness_count})"
                                        ));
                                    }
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
                                .and_then(|v| v.as_i64())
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
                                Some(prefix) => match HostedAtlas::rebuild_from_records(prefix) {
                                    Err(e) => {
                                        atlas_failures.push(format!(
                                            "atlas.view: atlas rebuild from witness failed: {e}"
                                        ));
                                    }
                                    Ok(atlas) => {
                                        let exact_match =
                                            parsed.as_ref() == Some(&atlas.to_query_json());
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
                                },
                            }
                        }
                    }
                }
            }

            if !atlas_failures.is_empty() {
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
                    repair_action: Some("rebuild_atlas_from_witness".into()),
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
    }

    // Check 3: Depot content-addressed object integrity + replica repair prerequisite (FOS-INV-17)
    let mut verified_obj_count = 0usize;
    let mut corrupt_objects: Vec<String> = Vec::new();
    let mut unreadable_depot: Vec<String> = Vec::new();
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
                unreadable_depot.push("read_permission:depot".into());
            }
            DirReadResult::Entries { .. } => {
                if obs.is_symlink("depot/objects") {
                    corrupt_objects.push("depot/objects".into());
                } else {
                    match obs.inspect_dir("depot/objects")? {
                        DirReadResult::Missing => {}
                        DirReadResult::NotDir => {
                            corrupt_objects.push("depot/objects".into());
                        }
                        DirReadResult::PermissionDenied => {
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
    if !corrupt_objects.is_empty() {
        let mut missing_prereqs = Vec::new();
        for bad in &corrupt_objects {
            if !obs.exists(&format!("repair/depot_replica/{bad}")) {
                missing_prereqs.push(format!("repair/depot_replica/{bad}"));
            }
        }
        missing_prereqs.extend(unreadable_depot);
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::Failed,
            severity: "critical".into(),
            detail: format!("corrupt depot objects: {}", corrupt_objects.join(",")),
            repair_action: Some("refetch_depot_objects_from_verified_replica".into()),
            missing_prerequisites: missing_prereqs,
        });
    } else if !unreadable_depot.is_empty() {
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::DidNotRun,
            severity: "warning".into(),
            detail: format!(
                "unreadable depot entries ({}); verified {verified_obj_count} readable depot objects",
                unreadable_depot.join(", ")
            ),
            repair_action: None,
            missing_prerequisites: unreadable_depot,
        });
    } else if verified_obj_count == 0 {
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
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::DidNotRun,
            severity: "info".into(),
            detail: detail.into(),
            repair_action: None,
            missing_prerequisites: vec![prereq.into()],
        });
    } else {
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::Passed,
            severity: "info".into(),
            detail: format!("verified {verified_obj_count} depot objects"),
            repair_action: None,
            missing_prerequisites: Vec::new(),
        });
    }

    // Check 4: Zero-write self-check (`fos-3yqs`): combines observer write traps with
    // pre/post profile tree content + inode/ctime/mtime metadata diffs so real disk
    // mutations raise `observed_writes` even without `inject_forbidden_write`.
    let post = snapshot_tree(profile_root)?;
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
        pre_tree_digest: pre.combined_digest,
        post_tree_digest: post.combined_digest,
        tree_unchanged,
        findings,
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
            ("method", JsonValue::str_val("config.commit")),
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
            JsonValue::str_val(&rep_damaged.post_tree_digest),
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

    /// Refusal: missing profile root returns DidNotRun rather than falsely passing.
    #[test]
    fn fos_rel05_missing_profile_root_returns_did_not_run() {
        let dir = TempProfile::new("missing");
        let rep = diagnose_profile_readonly(&dir.0.join("absent"), false).expect("diagnose");
        assert_eq!(rep.overall_status, CheckStatus::DidNotRun);
        assert_eq!(rep.observed_writes, 0);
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
}
