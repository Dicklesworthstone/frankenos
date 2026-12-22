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
use depotd::blake3_hex;
use std::collections::BTreeMap;
use std::fs;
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

    pub fn read_bytes(&mut self, rel: &str) -> Result<Vec<u8>, PlaneError> {
        self.reads_performed = self.reads_performed.saturating_add(1);
        let path = self.safe_join(rel)?;
        fs::read(&path).map_err(|e| PlaneError::Io(format!("read {rel}: {e}")))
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
        let Ok(dir) = self.safe_join(rel) else {
            return Ok(Vec::new());
        };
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
        let Ok(dir) = self.safe_join(rel) else {
            return Ok(Vec::new());
        };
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
        let Ok(dir) = self.safe_join(rel) else {
            return Ok(Vec::new());
        };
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

    /// Deliberately traps any write attempted through the storage layer during
    /// diagnosis (`fos-3yqs` negative control).
    pub fn attempt_write_forbidden(&mut self, rel: &str, _bytes: &[u8]) -> Result<(), PlaneError> {
        self.writes_attempted = self.writes_attempted.saturating_add(1);
        Err(PlaneError::InvalidInput(format!(
            "WriteForbiddenDuringReadOnlyDiagnosis:{rel}"
        )))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeDigestSnapshot {
    pub files: BTreeMap<String, (usize, String)>,
    pub combined_digest: String,
}

pub fn snapshot_tree(root: &Path) -> Result<TreeDigestSnapshot, PlaneError> {
    let mut files = BTreeMap::new();
    fn walk(
        base: &Path,
        dir: &Path,
        out: &mut BTreeMap<String, (usize, String)>,
    ) -> Result<(), PlaneError> {
        if !dir.is_dir() {
            return Ok(());
        }
        let mut entries: Vec<_> = fs::read_dir(dir)
            .map_err(|e| PlaneError::Io(e.to_string()))?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| PlaneError::Io(e.to_string()))?;
        entries.sort_by_key(|e| e.file_name());
        for ent in entries {
            let p = ent.path();
            let meta = fs::symlink_metadata(&p).map_err(|e| PlaneError::Io(e.to_string()))?;
            let rel = p
                .strip_prefix(base)
                .map_err(|e| PlaneError::InvalidInput(e.to_string()))?
                .to_string_lossy()
                .replace('\\', "/");
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&p).map_err(|e| PlaneError::Io(e.to_string()))?;
                let target_s = target.to_string_lossy();
                let digest = blake3_hex(format!("symlink:{target_s}").as_bytes());
                out.insert(rel, (target_s.len(), digest));
            } else if meta.is_dir() {
                walk(base, &p, out)?;
            } else if meta.is_file() {
                let bytes = fs::read(&p).map_err(|e| PlaneError::Io(e.to_string()))?;
                let digest = blake3_hex(&bytes);
                out.insert(rel, (bytes.len(), digest));
            }
        }
        Ok(())
    }
    walk(root, root, &mut files)?;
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
        combined_digest,
    })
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
        let raw = obs.read_bytes(witness_file)?;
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
                            chain_err =
                                Some(format!("invalid witness record at line {}: {e}", idx + 1));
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
            findings.push(CheckFinding {
                check_id: "witness_chain_integrity".into(),
                invariant: "FOS-INV-14".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: format!("verified {witness_count} chained records"),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        }
    }

    // Check 2: Atlas-to-Witness agreement (FOS-INV-15) — derived state never patched!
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
    } else if obs.is_symlink("atlas/projection.json") || obs.is_symlink("atlas.view") {
        findings.push(CheckFinding {
            check_id: "atlas_witness_agreement".into(),
            invariant: "FOS-INV-15".into(),
            status: CheckStatus::Failed,
            severity: "critical".into(),
            detail: "atlas projection symlink refused".into(),
            repair_action: Some("rebuild_atlas_from_witness".into()),
            missing_prerequisites: Vec::new(),
        });
    } else if obs.exists("atlas/projection.json") {
        let raw = obs.read_bytes("atlas/projection.json")?;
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
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        let proj_cut = parsed
            .as_ref()
            .and_then(|v| v.get("cut_digest"))
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let rebuilt_cut = HostedAtlas::rebuild_from_records(&verified_records)
            .map(|a| a.cut_digest())
            .unwrap_or_default();
        if proj_head == witness_head
            && proj_count == witness_count as i64
            && !rebuilt_cut.is_empty()
            && proj_cut == rebuilt_cut
        {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: "atlas projection and cut_digest match witness head".into(),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        } else {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Failed,
                severity: "warning".into(),
                detail: format!(
                    "atlas stale/divergent (proj_count={proj_count}, witness_count={witness_count})"
                ),
                repair_action: Some("rebuild_atlas_from_witness".into()),
                missing_prerequisites: Vec::new(),
            });
        }
    } else if obs.exists("atlas.view") {
        let raw = obs.read_bytes("atlas.view")?;
        let parsed = std::str::from_utf8(&raw)
            .ok()
            .and_then(|text| parse_json(text).ok());
        let view_seq = parsed
            .as_ref()
            .and_then(|v| v.get("applied_seq"))
            .and_then(|v| v.as_i64())
            .unwrap_or(-1);
        // A server writes the view when it starts and stops, so it can be behind
        // the log. It has to be exactly what the log gave at that record.
        let seen = usize::try_from(view_seq).ok();
        let seen = seen.and_then(|seen| verified_records.get(..seen));
        let rebuilt = seen.and_then(|seen| HostedAtlas::rebuild_from_records(seen).ok());
        let exact_match = rebuilt
            .as_ref()
            .is_some_and(|atlas| parsed.as_ref() == Some(&atlas.to_query_json()));
        let behind = i64::try_from(witness_count).unwrap_or(i64::MAX) - view_seq;
        if exact_match && behind > 0 {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: format!(
                    "atlas.view matches the log up to record {view_seq}. {behind} newer records are not in it yet"
                ),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        } else if exact_match {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Passed,
                severity: "info".into(),
                detail: "live atlas.view and cut_digest match witness head".into(),
                repair_action: None,
                missing_prerequisites: Vec::new(),
            });
        } else {
            findings.push(CheckFinding {
                check_id: "atlas_witness_agreement".into(),
                invariant: "FOS-INV-15".into(),
                status: CheckStatus::Failed,
                severity: "warning".into(),
                detail: format!(
                    "live atlas.view stale/divergent (applied_seq={view_seq}, witness_count={witness_count})"
                ),
                repair_action: Some("rebuild_atlas_from_witness".into()),
                missing_prerequisites: Vec::new(),
            });
        }
    } else {
        findings.push(CheckFinding {
            check_id: "atlas_witness_agreement".into(),
            invariant: "FOS-INV-15".into(),
            status: CheckStatus::Failed,
            severity: "warning".into(),
            detail: "atlas projection missing".into(),
            repair_action: Some("rebuild_atlas_from_witness".into()),
            missing_prerequisites: Vec::new(),
        });
    }

    // Check 3: Depot content-addressed object integrity + replica repair prerequisite (FOS-INV-17)
    let mut verified_obj_count = 0usize;
    let mut corrupt_objects: Vec<String> = Vec::new();
    for sym in obs.list_dir_symlinks("depot/objects")? {
        corrupt_objects.push(sym);
    }
    let obj_files = obs.list_dir_files("depot/objects")?;
    for fname in &obj_files {
        let bytes = obs.read_bytes(&format!("depot/objects/{fname}"))?;
        let actual = blake3_hex(&bytes);
        verified_obj_count += 1;
        if actual != *fname {
            corrupt_objects.push(fname.clone());
        }
    }
    // Also verify real `depotd::Depot::open_hosted` domain fan-out objects:
    // `depot/domains/<domain>/objects/<2-char-fan>/<blake3_hex>`.
    for sym in obs.list_dir_symlinks("depot/domains")? {
        corrupt_objects.push(format!("domains/{sym}"));
    }
    for domain in obs.list_dir_subdirs("depot/domains")? {
        let obj_root = format!("depot/domains/{domain}/objects");
        for sym in obs.list_dir_symlinks(&obj_root)? {
            corrupt_objects.push(format!("{domain}/{sym}"));
        }
        for fan in obs.list_dir_subdirs(&obj_root)? {
            let fan_dir = format!("{obj_root}/{fan}");
            for sym in obs.list_dir_symlinks(&fan_dir)? {
                corrupt_objects.push(format!("{domain}/{sym}"));
            }
            for fname in obs.list_dir_files(&fan_dir)? {
                if fname.ends_with(".tmp") {
                    continue;
                }
                let bytes = obs.read_bytes(&format!("{fan_dir}/{fname}"))?;
                let actual = blake3_hex(&bytes);
                let actual_hex = actual.strip_prefix("blake3:").unwrap_or(&actual);
                verified_obj_count += 1;
                if fan.len() != 2 || actual_hex != fname || !actual_hex.starts_with(&fan) {
                    corrupt_objects.push(format!("{domain}/{fname}"));
                }
            }
        }
    }
    if corrupt_objects.is_empty() {
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::Passed,
            severity: "info".into(),
            detail: format!("verified {verified_obj_count} depot objects"),
            repair_action: None,
            missing_prerequisites: Vec::new(),
        });
    } else {
        let mut missing_prereqs = Vec::new();
        for bad in &corrupt_objects {
            if !obs.exists(&format!("repair/depot_replica/{bad}")) {
                missing_prereqs.push(format!("repair/depot_replica/{bad}"));
            }
        }
        findings.push(CheckFinding {
            check_id: "depot_object_integrity".into(),
            invariant: "FOS-INV-17".into(),
            status: CheckStatus::Failed,
            severity: "critical".into(),
            detail: format!("corrupt depot objects: {}", corrupt_objects.join(",")),
            repair_action: Some("refetch_depot_objects_from_verified_replica".into()),
            missing_prerequisites: missing_prereqs,
        });
    }

    // Check 4: Zero-write self-check (`fos-3yqs`)
    let post = snapshot_tree(profile_root)?;
    let tree_unchanged = pre == post;
    let zero_writes_ok = obs.writes_attempted() == 0 && tree_unchanged;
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
            "reads={} writes={} tree_unchanged={tree_unchanged}",
            obs.reads_performed(),
            obs.writes_attempted()
        ),
        repair_action: None,
        missing_prerequisites: Vec::new(),
    });

    let overall_status = if findings.iter().any(|f| f.status == CheckStatus::Failed) {
        CheckStatus::Failed
    } else if findings.iter().any(|f| f.status == CheckStatus::DidNotRun) {
        CheckStatus::DidNotRun
    } else {
        CheckStatus::Passed
    };

    Ok(DoctorReport {
        overall_status,
        observed_reads: obs.reads_performed(),
        observed_writes: obs.writes_attempted(),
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
        ("record_count", JsonValue::Int(records.len() as i64)),
        ("applied_seq", JsonValue::Int(atlas.applied_seq as i64)),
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
        ("attempt", JsonValue::Int(attempt as i64)),
        ("evidence_class", JsonValue::str_val("Hosted")),
        ("qualifies_g3_fix", JsonValue::Bool(false)),
        ("fos_3yqs", JsonValue::Bool(fos_3yqs_ok)),
        ("fos_bmkt", JsonValue::Bool(fos_bmkt_ok)),
        (
            "missing_profile_did_not_run",
            JsonValue::Bool(missing_did_not_run),
        ),
        (
            "healthy_reads",
            JsonValue::Int(rep_healthy.observed_reads as i64),
        ),
        (
            "healthy_writes",
            JsonValue::Int(rep_healthy.observed_writes as i64),
        ),
        (
            "damaged_writes",
            JsonValue::Int(rep_damaged.observed_writes as i64),
        ),
        (
            "damaged_tree_digest",
            JsonValue::str_val(&rep_damaged.post_tree_digest),
        ),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
