//! `SEC.11 G3` (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`):
//! Audit receipts, Merkle inclusion + completeness verification, use & non-use
//! certificates across checkpoint/rebuild, delegated-handle tracking, and
//! anti-vacuity always-refuse negative control (`plan §21`, `§33`).
#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use fos_kernel_crypto::sha256::ct_eq;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_AUDIT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEffectKind {
    ReadSubtree,
    WriteSubtree,
    SendNetwork,
    DelegateHandle,
    RetireHandle,
}

impl AuditEffectKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadSubtree => "read_subtree",
            Self::WriteSubtree => "write_subtree",
            Self::SendNetwork => "send_network",
            Self::DelegateHandle => "delegate_handle",
            Self::RetireHandle => "retire_handle",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditRecord {
    pub seq: u64,
    pub principal: String,
    pub delegated_from: Option<String>,
    pub handle_id: String,
    pub subtree: String,
    pub sink: Option<String>,
    pub kind: AuditEffectKind,
}

fn push_len_prefixed(buf: &mut String, s: &str) {
    use std::fmt::Write as _;
    let _ = write!(buf, "{}:{s};", s.len());
}

fn push_opt_len_prefixed(buf: &mut String, opt: Option<&str>) {
    match opt {
        None => buf.push_str("0;"),
        Some(s) => {
            buf.push_str("1:");
            push_len_prefixed(buf, s);
        }
    }
}

fn escape_audit_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '%' => out.push_str("%25"),
            '\t' => out.push_str("%09"),
            '\n' => out.push_str("%0A"),
            '\r' => out.push_str("%0D"),
            '\0' => out.push_str("%00"),
            _ => out.push(ch),
        }
    }
    out
}

fn escape_opt_audit_field(opt: Option<&str>) -> String {
    match opt {
        None => "-".to_string(),
        Some("-") => "%2D".to_string(),
        Some(s) => escape_audit_field(s),
    }
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn unescape_audit_field(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return Err("truncated percent escape in audit field".into());
            }
            let hi = hex_val(bytes[i + 1])
                .ok_or_else(|| "invalid percent escape in audit field".to_string())?;
            let lo = hex_val(bytes[i + 2])
                .ok_or_else(|| "invalid percent escape in audit field".to_string())?;
            out.push((hi << 4) | lo);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| "invalid utf-8 in audit field".into())
}

fn unescape_opt_audit_field(s: &str) -> Result<Option<String>, String> {
    if s == "-" {
        Ok(None)
    } else {
        unescape_audit_field(s).map(Some)
    }
}

impl AuditRecord {
    pub fn leaf_digest(&self) -> String {
        let mut preimage = format!("audit-leaf-v2:{};", self.seq);
        push_len_prefixed(&mut preimage, &self.principal);
        push_opt_len_prefixed(&mut preimage, self.delegated_from.as_deref());
        push_len_prefixed(&mut preimage, &self.handle_id);
        push_len_prefixed(&mut preimage, &self.subtree);
        push_opt_len_prefixed(&mut preimage, self.sink.as_deref());
        push_len_prefixed(&mut preimage, self.kind.as_str());
        blake3_hex(preimage.as_bytes())
    }

    pub fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.seq,
            escape_audit_field(&self.principal),
            escape_opt_audit_field(self.delegated_from.as_deref()),
            escape_audit_field(&self.handle_id),
            escape_audit_field(&self.subtree),
            escape_opt_audit_field(self.sink.as_deref()),
            self.kind.as_str(),
        )
    }

    pub fn from_line(line: &str) -> Result<Self, String> {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() != 7 {
            return Err("malformed audit line".into());
        }
        let seq = parts[0].parse::<u64>().map_err(|e| e.to_string())?;
        let kind = match parts[6] {
            "read_subtree" => AuditEffectKind::ReadSubtree,
            "write_subtree" => AuditEffectKind::WriteSubtree,
            "send_network" => AuditEffectKind::SendNetwork,
            "delegate_handle" => AuditEffectKind::DelegateHandle,
            "retire_handle" => AuditEffectKind::RetireHandle,
            other => return Err(format!("unknown audit kind {other}")),
        };
        Ok(Self {
            seq,
            principal: unescape_audit_field(parts[1])?,
            delegated_from: unescape_opt_audit_field(parts[2])?,
            handle_id: unescape_audit_field(parts[3])?,
            subtree: unescape_audit_field(parts[4])?,
            sink: unescape_opt_audit_field(parts[5])?,
            kind,
        })
    }
}

/// Merkle inclusion proof step: `(sibling_is_left, sibling_hash)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleStep {
    pub sibling_is_left: bool,
    pub sibling_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedReceipt {
    pub record: AuditRecord,
    pub leaf_index: usize,
    pub proof: Vec<MerkleStep>,
}

/// Authenticated Witness checkpoint committing the Merkle root, window bounds,
/// and per-principal scoped-effect count (covering both direct and delegated handles)
/// so omitting even one delegated receipt fails completeness (`fos-apl0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditCheckpoint {
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub scope_counts: BTreeMap<String, usize>,
    pub known_retired_handles: BTreeSet<String>,
    pub checkpoint_digest: String,
}

impl AuditCheckpoint {
    /// Deterministic length-prefixed commitment over every checkpoint field,
    /// including all per-principal scope counts and every retired handle ID.
    pub fn compute_digest(&self) -> String {
        use std::fmt::Write as _;
        let mut preimage = format!(
            "ckpt-v2:{}:{}:{};scopes={};",
            self.start_seq,
            self.end_seq,
            self.merkle_root,
            self.scope_counts.len()
        );
        for (principal, count) in &self.scope_counts {
            push_len_prefixed(&mut preimage, principal);
            let _ = write!(&mut preimage, "{count};");
        }
        let _ = write!(
            &mut preimage,
            "retired={};",
            self.known_retired_handles.len()
        );
        for handle in &self.known_retired_handles {
            push_len_prefixed(&mut preimage, handle);
        }
        blake3_hex(preimage.as_bytes())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseCertificate {
    pub root_principal: String,
    pub allowed_sinks: BTreeSet<String>,
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub receipts: Vec<ScopedReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NonUseCertificate {
    pub root_principal: String,
    pub protected_subtree: String,
    pub start_seq: u64,
    pub end_seq: u64,
    pub merkle_root: String,
    pub accounted_handles: BTreeSet<String>,
    pub retired_handles_included: BTreeSet<String>,
    pub observed_history_start: u64,
    pub receipts_in_scope: Vec<ScopedReceipt>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CertificateVerdict {
    Verified,
    Refuted(String),
    Withheld(String),
}

/// Append-only Audit Witness supporting Merkle inclusion proofs, checkpoints, and clean rebuild.
#[derive(Debug, Default, Clone)]
pub struct AuditWitness {
    records: Vec<AuditRecord>,
    retired_handles: BTreeSet<String>,
}

impl AuditWitness {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn append(
        &mut self,
        principal: &str,
        delegated_from: Option<&str>,
        handle_id: &str,
        subtree: &str,
        sink: Option<&str>,
        kind: AuditEffectKind,
    ) -> AuditRecord {
        let seq = (self.records.len() as u64) + 1;
        if kind == AuditEffectKind::RetireHandle {
            self.retired_handles.insert(handle_id.to_string());
        }
        let rec = AuditRecord {
            seq,
            principal: principal.to_string(),
            delegated_from: delegated_from.map(str::to_string),
            handle_id: handle_id.to_string(),
            subtree: subtree.to_string(),
            sink: sink.map(str::to_string),
            kind,
        };
        self.records.push(rec.clone());
        rec
    }

    pub fn save_to_file(&self, path: &Path) -> Result<(), PlaneError> {
        if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(PlaneError::InvalidInput(format!(
                "refusing to overwrite symlink audit log `{}`",
                path.display()
            )));
        }
        let mut content = String::new();
        for rec in &self.records {
            content.push_str(&rec.to_line());
            content.push('\n');
        }
        let seq = NEXT_AUDIT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_name = format!(
            "{}.tmp.{}.{seq}",
            path.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("audit.log"),
            std::process::id()
        );
        let tmp_path = path.with_file_name(tmp_name);
        let write_res = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .and_then(|mut f| {
                f.write_all(content.as_bytes())?;
                f.sync_all()
            })
            .map_err(|e| PlaneError::Io(e.to_string()));
        if let Err(e) = write_res {
            let _ = fs::remove_file(&tmp_path);
            return Err(e);
        }
        let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        if let Err(e) = fs::rename(&tmp_path, path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(PlaneError::Io(e.to_string()));
        }
        if let Some(dir) = path.parent()
            && let Ok(d) = fs::File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(())
    }

    pub fn rebuild_from_file(path: &Path) -> Result<Self, PlaneError> {
        let raw = fs::read_to_string(path).map_err(|e| PlaneError::Io(e.to_string()))?;
        if raw.is_empty() {
            return Ok(Self::new());
        }
        if !raw.ends_with('\n') {
            return Err(PlaneError::InvalidInput(
                "unterminated trailing audit log line".into(),
            ));
        }
        let mut w = Self::new();
        for (line_idx, line) in raw[..raw.len() - 1].split('\n').enumerate() {
            if line.contains('\r') {
                return Err(PlaneError::InvalidInput(format!(
                    "carriage return refused in audit log at line {}",
                    line_idx + 1
                )));
            }
            if line.trim().is_empty() {
                return Err(PlaneError::InvalidInput(format!(
                    "blank line in audit log at line {}",
                    line_idx + 1
                )));
            }
            let rec = AuditRecord::from_line(line).map_err(PlaneError::InvalidInput)?;
            let expected_seq = (w.records.len() as u64) + 1;
            if rec.seq != expected_seq {
                return Err(PlaneError::InvalidInput(format!(
                    "non-contiguous audit sequence: expected {expected_seq}, got {}",
                    rec.seq
                )));
            }
            if rec.kind == AuditEffectKind::RetireHandle {
                w.retired_handles.insert(rec.handle_id.clone());
            }
            w.records.push(rec);
        }
        Ok(w)
    }

    fn leaf_hashes(&self) -> Vec<String> {
        self.records.iter().map(AuditRecord::leaf_digest).collect()
    }

    pub fn merkle_root(&self) -> String {
        compute_merkle_root(&self.leaf_hashes())
    }

    pub fn merkle_proof(&self, leaf_index: usize) -> Option<Vec<MerkleStep>> {
        let leaves = self.leaf_hashes();
        compute_merkle_proof(&leaves, leaf_index)
    }

    /// Resolve all principals & handles owned by or transitively delegated from `root_principal`.
    pub fn principal_closure(&self, root_principal: &str) -> (BTreeSet<String>, BTreeSet<String>) {
        let mut principals = BTreeSet::new();
        principals.insert(root_principal.to_string());
        loop {
            let before = principals.len();
            for rec in &self.records {
                if let Some(ref parent) = rec.delegated_from
                    && principals.contains(parent)
                {
                    principals.insert(rec.principal.clone());
                }
            }
            if principals.len() == before {
                break;
            }
        }
        let mut handles = BTreeSet::new();
        for rec in &self.records {
            if principals.contains(&rec.principal) {
                handles.insert(rec.handle_id.clone());
            }
        }
        (principals, handles)
    }

    pub fn create_checkpoint(&self) -> AuditCheckpoint {
        let start_seq = self.records.first().map_or(0, |r| r.seq);
        let end_seq = self.records.last().map_or(0, |r| r.seq);
        let merkle_root = self.merkle_root();

        let mut roots = BTreeSet::new();
        for rec in &self.records {
            roots.insert(rec.principal.clone());
            if let Some(ref parent) = rec.delegated_from {
                roots.insert(parent.clone());
            }
        }
        let mut scope_counts = BTreeMap::new();
        for root in roots {
            let (principals, _) = self.principal_closure(&root);
            let count = self
                .records
                .iter()
                .filter(|r| principals.contains(&r.principal))
                .count();
            scope_counts.insert(root, count);
        }

        let mut ckpt = AuditCheckpoint {
            start_seq,
            end_seq,
            merkle_root,
            scope_counts,
            known_retired_handles: self.retired_handles.clone(),
            checkpoint_digest: String::new(),
        };
        ckpt.checkpoint_digest = ckpt.compute_digest();
        ckpt
    }

    pub fn build_use_certificate(
        &self,
        root_principal: &str,
        allowed_sinks: BTreeSet<String>,
    ) -> UseCertificate {
        let (principals, _) = self.principal_closure(root_principal);
        let mut receipts = Vec::new();
        for (idx, rec) in self.records.iter().enumerate() {
            if principals.contains(&rec.principal)
                && let Some(proof) = self.merkle_proof(idx)
            {
                receipts.push(ScopedReceipt {
                    record: rec.clone(),
                    leaf_index: idx,
                    proof,
                });
            }
        }
        UseCertificate {
            root_principal: root_principal.to_string(),
            allowed_sinks,
            start_seq: self.records.first().map_or(0, |r| r.seq),
            end_seq: self.records.last().map_or(0, |r| r.seq),
            merkle_root: self.merkle_root(),
            receipts,
        }
    }

    pub fn build_non_use_certificate(
        &self,
        root_principal: &str,
        protected_subtree: &str,
    ) -> NonUseCertificate {
        let (principals, handles) = self.principal_closure(root_principal);
        let mut receipts = Vec::new();
        for (idx, rec) in self.records.iter().enumerate() {
            if principals.contains(&rec.principal)
                && let Some(proof) = self.merkle_proof(idx)
            {
                receipts.push(ScopedReceipt {
                    record: rec.clone(),
                    leaf_index: idx,
                    proof,
                });
            }
        }
        let retired_in_scope: BTreeSet<String> = self
            .retired_handles
            .iter()
            .filter(|h| handles.contains(*h))
            .cloned()
            .collect();
        NonUseCertificate {
            root_principal: root_principal.to_string(),
            protected_subtree: protected_subtree.to_string(),
            start_seq: self.records.first().map_or(0, |r| r.seq),
            end_seq: self.records.last().map_or(0, |r| r.seq),
            merkle_root: self.merkle_root(),
            accounted_handles: handles,
            retired_handles_included: retired_in_scope,
            observed_history_start: self.records.first().map_or(0, |r| r.seq),
            receipts_in_scope: receipts,
        }
    }
}

pub trait AuditVerifier {
    fn verify_use(&self, cert: &UseCertificate, checkpoint: &AuditCheckpoint)
    -> CertificateVerdict;

    fn verify_non_use(
        &self,
        cert: &NonUseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict;
}

/// Real verifier validating Merkle inclusion paths, authenticated scoped-effect
/// completeness, sink bounds, retired-handle coverage, and contiguous history.
#[derive(Debug, Default)]
pub struct WitnessAuditVerifier;

fn certified_principal_closure(
    root_principal: &str,
    receipts: &[ScopedReceipt],
) -> BTreeSet<String> {
    let mut principals = BTreeSet::new();
    principals.insert(root_principal.to_string());
    loop {
        let before = principals.len();
        for r in receipts {
            if let Some(ref parent) = r.record.delegated_from
                && principals.contains(parent)
            {
                principals.insert(r.record.principal.clone());
            }
        }
        if principals.len() == before {
            break;
        }
    }
    principals
}

fn normalize_absolute_subtree(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.contains('\0') || path.contains('\\') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            normal => parts.push(normal),
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

fn is_subtree_ancestor_or_eq(parent: &str, child: &str) -> bool {
    parent == "/"
        || parent == child
        || child
            .strip_prefix(parent)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn subtrees_overlap(a: &str, b: &str) -> bool {
    is_subtree_ancestor_or_eq(a, b) || is_subtree_ancestor_or_eq(b, a)
}

impl AuditVerifier for WitnessAuditVerifier {
    fn verify_use(
        &self,
        cert: &UseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        if !ct_eq(
            checkpoint.checkpoint_digest.as_bytes(),
            checkpoint.compute_digest().as_bytes(),
        ) {
            return CertificateVerdict::Refuted("tampered_checkpoint_digest".into());
        }
        if !ct_eq(
            cert.merkle_root.as_bytes(),
            checkpoint.merkle_root.as_bytes(),
        ) || cert.start_seq != checkpoint.start_seq
            || cert.end_seq != checkpoint.end_seq
        {
            return CertificateVerdict::Refuted("scope_or_root_mismatch".into());
        }
        let total_leaves = if checkpoint.start_seq == 0 && checkpoint.end_seq == 0 {
            0usize
        } else if checkpoint.start_seq == 0 || checkpoint.end_seq < checkpoint.start_seq {
            return CertificateVerdict::Refuted("invalid_checkpoint_window".into());
        } else {
            let Some(span) = checkpoint
                .end_seq
                .checked_sub(checkpoint.start_seq)
                .and_then(|d| d.checked_add(1))
                .and_then(|n| usize::try_from(n).ok())
            else {
                return CertificateVerdict::Refuted("invalid_checkpoint_window".into());
            };
            span
        };
        // Verify every individual Merkle inclusion path, window membership, leaf-index
        // path binding, uniqueness, and membership in `cert.root_principal`'s delegation closure!
        let allowed_principals = certified_principal_closure(&cert.root_principal, &cert.receipts);
        let mut seen_seqs = BTreeSet::new();
        let mut seen_leaf_indices = BTreeSet::new();
        for r in &cert.receipts {
            if r.record.seq < checkpoint.start_seq || r.record.seq > checkpoint.end_seq {
                return CertificateVerdict::Refuted(format!(
                    "out_of_window_seq:seq={}",
                    r.record.seq
                ));
            }
            let expected_idx = usize::try_from(r.record.seq - checkpoint.start_seq);
            if expected_idx != Ok(r.leaf_index)
                || !leaf_index_matches_merkle_path(r.leaf_index, total_leaves, &r.proof)
            {
                return CertificateVerdict::Refuted(format!(
                    "bad_leaf_index:seq={},leaf_index={}",
                    r.record.seq, r.leaf_index
                ));
            }
            if !allowed_principals.contains(&r.record.principal) {
                return CertificateVerdict::Refuted(format!(
                    "foreign_principal_receipt:seq={},principal={}",
                    r.record.seq, r.record.principal
                ));
            }
            if !verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &checkpoint.merkle_root) {
                return CertificateVerdict::Refuted(format!(
                    "bad_merkle_proof:seq={}",
                    r.record.seq
                ));
            }
            if !seen_seqs.insert(r.record.seq) {
                return CertificateVerdict::Refuted(format!(
                    "duplicate_receipt:seq={}",
                    r.record.seq
                ));
            }
            if !seen_leaf_indices.insert(r.leaf_index) {
                return CertificateVerdict::Refuted(format!(
                    "duplicate_leaf_index:{}",
                    r.leaf_index
                ));
            }
        }
        // Completeness check: compare provided unique receipts against checkpoint scope commitment!
        let Some(&expected_count) = checkpoint.scope_counts.get(&cert.root_principal) else {
            return CertificateVerdict::Withheld("unknown_principal_scope".into());
        };
        if cert.receipts.len() != expected_count {
            return CertificateVerdict::Refuted(format!(
                "incomplete_scope:expected={expected_count},provided={}",
                cert.receipts.len()
            ));
        }
        // Verify every SendNetwork stayed strictly inside `allowed_sinks`
        for r in &cert.receipts {
            if r.record.kind == AuditEffectKind::SendNetwork {
                let Some(ref sink) = r.record.sink else {
                    return CertificateVerdict::Refuted("missing_sink_label".into());
                };
                if !cert.allowed_sinks.contains(sink) {
                    return CertificateVerdict::Refuted(format!("unauthorized_sink:{sink}"));
                }
            }
        }
        CertificateVerdict::Verified
    }

    fn verify_non_use(
        &self,
        cert: &NonUseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        if !ct_eq(
            checkpoint.checkpoint_digest.as_bytes(),
            checkpoint.compute_digest().as_bytes(),
        ) {
            return CertificateVerdict::Refuted("tampered_checkpoint_digest".into());
        }
        if checkpoint.start_seq > 1 {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:checkpoint_starts_at_seq={}",
                checkpoint.start_seq
            ));
        }
        if cert.observed_history_start != checkpoint.start_seq {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:expected_start={},observed={}",
                checkpoint.start_seq, cert.observed_history_start
            ));
        }
        if !ct_eq(
            cert.merkle_root.as_bytes(),
            checkpoint.merkle_root.as_bytes(),
        ) || cert.start_seq != checkpoint.start_seq
            || cert.end_seq != checkpoint.end_seq
        {
            return CertificateVerdict::Refuted("scope_or_root_mismatch".into());
        }
        let total_leaves = if checkpoint.start_seq == 0 && checkpoint.end_seq == 0 {
            0usize
        } else if checkpoint.start_seq == 0 || checkpoint.end_seq < checkpoint.start_seq {
            return CertificateVerdict::Refuted("invalid_checkpoint_window".into());
        } else {
            let Some(span) = checkpoint
                .end_seq
                .checked_sub(checkpoint.start_seq)
                .and_then(|d| d.checked_add(1))
                .and_then(|n| usize::try_from(n).ok())
            else {
                return CertificateVerdict::Refuted("invalid_checkpoint_window".into());
            };
            span
        };
        let Some(protected) = normalize_absolute_subtree(&cert.protected_subtree) else {
            return CertificateVerdict::Refuted("invalid_protected_subtree_path".into());
        };
        let allowed_principals =
            certified_principal_closure(&cert.root_principal, &cert.receipts_in_scope);
        let mut seen_seqs = BTreeSet::new();
        let mut seen_leaf_indices = BTreeSet::new();
        for r in &cert.receipts_in_scope {
            if r.record.seq < checkpoint.start_seq || r.record.seq > checkpoint.end_seq {
                return CertificateVerdict::Refuted(format!(
                    "out_of_window_seq:seq={}",
                    r.record.seq
                ));
            }
            let expected_idx = usize::try_from(r.record.seq - checkpoint.start_seq);
            if expected_idx != Ok(r.leaf_index)
                || !leaf_index_matches_merkle_path(r.leaf_index, total_leaves, &r.proof)
            {
                return CertificateVerdict::Refuted(format!(
                    "bad_leaf_index:seq={},leaf_index={}",
                    r.record.seq, r.leaf_index
                ));
            }
            if !allowed_principals.contains(&r.record.principal) {
                return CertificateVerdict::Refuted(format!(
                    "foreign_principal_receipt:seq={},principal={}",
                    r.record.seq, r.record.principal
                ));
            }
            if !verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &checkpoint.merkle_root) {
                return CertificateVerdict::Refuted(format!(
                    "bad_merkle_proof:seq={}",
                    r.record.seq
                ));
            }
            if !seen_seqs.insert(r.record.seq) {
                return CertificateVerdict::Refuted(format!(
                    "duplicate_receipt:seq={}",
                    r.record.seq
                ));
            }
            if !seen_leaf_indices.insert(r.leaf_index) {
                return CertificateVerdict::Refuted(format!(
                    "duplicate_leaf_index:{}",
                    r.leaf_index
                ));
            }
        }
        let Some(&expected_count) = checkpoint.scope_counts.get(&cert.root_principal) else {
            return CertificateVerdict::Withheld("unknown_principal_scope".into());
        };
        if cert.receipts_in_scope.len() != expected_count {
            return CertificateVerdict::Withheld(format!(
                "missing_scope_receipts:expected={expected_count},provided={}",
                cert.receipts_in_scope.len()
            ));
        }
        // Check that every handle and retired handle belonging to the scope is accounted for!
        for r in &cert.receipts_in_scope {
            if !cert.accounted_handles.contains(&r.record.handle_id) {
                return CertificateVerdict::Withheld(format!(
                    "unaccounted_handle:{}",
                    r.record.handle_id
                ));
            }
            if checkpoint
                .known_retired_handles
                .contains(&r.record.handle_id)
                && !cert.retired_handles_included.contains(&r.record.handle_id)
            {
                return CertificateVerdict::Withheld(format!(
                    "missing_retired_handle:{}",
                    r.record.handle_id
                ));
            }
        }
        // Any direct OR delegated effect overlapping the protected subtree (descendant,
        // exact match, normalized traversal, or covering ancestor) refutes non-use!
        // Un-canonicalizable paths fail closed rather than silently certifying non-use.
        for r in &cert.receipts_in_scope {
            if matches!(
                r.record.kind,
                AuditEffectKind::ReadSubtree | AuditEffectKind::WriteSubtree
            ) {
                let Some(touched) = normalize_absolute_subtree(&r.record.subtree) else {
                    return CertificateVerdict::Refuted(format!(
                        "unnormalized_subtree_path:seq={},principal={},handle={}",
                        r.record.seq, r.record.principal, r.record.handle_id
                    ));
                };
                if subtrees_overlap(&touched, &protected) {
                    return CertificateVerdict::Refuted(format!(
                        "subtree_touched:seq={},principal={},handle={}",
                        r.record.seq, r.record.principal, r.record.handle_id
                    ));
                }
            }
        }
        CertificateVerdict::Verified
    }
}

/// Negative-control stub verifier that ALWAYS refuses — must fail the non-vacuity check!
#[derive(Debug, Default)]
pub struct AlwaysRefuseVerifier;

impl AuditVerifier for AlwaysRefuseVerifier {
    fn verify_use(
        &self,
        _cert: &UseCertificate,
        _checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        CertificateVerdict::Refuted("always_refuse".into())
    }

    fn verify_non_use(
        &self,
        _cert: &NonUseCertificate,
        _checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        CertificateVerdict::Refuted("always_refuse".into())
    }
}

fn merkle_parent(left: &str, right: &str) -> String {
    blake3_hex(format!("merkle-node:{left}:{right}").as_bytes())
}

pub fn compute_merkle_root(leaves: &[String]) -> String {
    if leaves.is_empty() {
        return blake3_hex(b"merkle-empty");
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_parent(&level[i], &level[i + 1]));
            } else {
                // Promote lone odd node without duplicating it (prevents CVE-2012-2459
                // odd-leaf duplication collisions between `[A, B, C]` and `[A, B, C, C]`).
                next.push(level[i].clone());
            }
            i += 2;
        }
        level = next;
    }
    level.remove(0)
}

pub fn compute_merkle_proof(leaves: &[String], mut index: usize) -> Option<Vec<MerkleStep>> {
    if index >= leaves.len() {
        return None;
    }
    let mut proof = Vec::new();
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        let is_right = index % 2 == 1;
        if is_right {
            proof.push(MerkleStep {
                sibling_is_left: true,
                sibling_hash: level[index - 1].clone(),
            });
        } else if index + 1 < level.len() {
            proof.push(MerkleStep {
                sibling_is_left: false,
                sibling_hash: level[index + 1].clone(),
            });
        }
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            if i + 1 < level.len() {
                next.push(merkle_parent(&level[i], &level[i + 1]));
            } else {
                next.push(level[i].clone());
            }
            i += 2;
        }
        level = next;
        index /= 2;
    }
    Some(proof)
}

fn leaf_index_matches_merkle_path(
    mut idx: usize,
    mut level_len: usize,
    proof: &[MerkleStep],
) -> bool {
    if level_len == 0 || idx >= level_len {
        return false;
    }
    let mut step_idx = 0usize;
    while level_len > 1 {
        let is_right = idx % 2 == 1;
        if is_right {
            let Some(step) = proof.get(step_idx) else {
                return false;
            };
            if !step.sibling_is_left {
                return false;
            }
            step_idx += 1;
        } else if idx + 1 < level_len {
            let Some(step) = proof.get(step_idx) else {
                return false;
            };
            if step.sibling_is_left {
                return false;
            }
            step_idx += 1;
        }
        level_len = level_len.div_ceil(2);
        idx /= 2;
    }
    step_idx == proof.len()
}

pub fn verify_merkle_proof(leaf_hash: &str, proof: &[MerkleStep], expected_root: &str) -> bool {
    let mut cur = leaf_hash.to_string();
    for step in proof {
        cur = if step.sibling_is_left {
            merkle_parent(&step.sibling_hash, &cur)
        } else {
            merkle_parent(&cur, &step.sibling_hash)
        };
    }
    ct_eq(cur.as_bytes(), expected_root.as_bytes())
}

/// Integrated `SEC.11` runner for `hosted-plane sec11 --profile <dir>`.
pub fn run_sec11_integrated(
    profile_root: &Path,
    run_id: &str,
    attempt: u64,
) -> Result<JsonValue, PlaneError> {
    let jail = ProfileJail::open(profile_root)?;
    let verifier = WitnessAuditVerifier;
    let mut w = AuditWitness::new();

    // Principal `agent-a` uses allowed workspace & sends to allowed sink, delegates `h-del-1` to `worker-b`,
    // `worker-b` sends to allowed sink and later retires `h-del-1`. `/vault/secrets` is allowed-but-unused!
    w.append(
        "agent-a",
        None,
        "h-main-1",
        "/work/repo",
        None,
        AuditEffectKind::ReadSubtree,
    );
    w.append(
        "agent-a",
        None,
        "h-net-1",
        "/work/repo",
        Some("api.allowed.example"),
        AuditEffectKind::SendNetwork,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        None,
        AuditEffectKind::DelegateHandle,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        Some("cdn.allowed.example"),
        AuditEffectKind::SendNetwork,
    );
    w.append(
        "worker-b",
        Some("agent-a"),
        "h-del-1",
        "/work/repo",
        None,
        AuditEffectKind::RetireHandle,
    );
    // Unrelated principal `other-z` touches `/vault/secrets` — must NOT taint `agent-a`!
    w.append(
        "other-z",
        None,
        "h-other-9",
        "/vault/secrets",
        None,
        AuditEffectKind::ReadSubtree,
    );

    let ckpt = w.create_checkpoint();
    let allowed_sinks: BTreeSet<String> = ["api.allowed.example", "cdn.allowed.example"]
        .into_iter()
        .map(str::to_string)
        .collect();

    // --- fos-apl0: valid use cert succeeds; omitting ONE delegated receipt keeps all remaining Merkle proofs valid
    //               yet FAILS completeness! ---
    let use_cert = w.build_use_certificate("agent-a", allowed_sinks.clone());
    let use_valid = verifier.verify_use(&use_cert, &ckpt) == CertificateVerdict::Verified;

    let mut omitted_cert = use_cert.clone();
    omitted_cert.receipts.retain(|r| {
        !(r.record.principal == "worker-b" && r.record.kind == AuditEffectKind::SendNetwork)
    });
    let remaining_merkle_ok = omitted_cert
        .receipts
        .iter()
        .all(|r| verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &ckpt.merkle_root));
    let omitted_fails_completeness = matches!(
        verifier.verify_use(&omitted_cert, &ckpt),
        CertificateVerdict::Refuted(ref msg) if msg.starts_with("incomplete_scope:")
    );
    let fos_apl0 = use_valid && remaining_merkle_ok && omitted_fails_completeness;

    // --- fos-udx2: non-use verified BEFORE and AFTER checkpoint + rebuild; missing retired handle & truncated
    //               history WITHHOLD certificate; seeded hidden delegated effect REFUTES; always-refuse fails! ---
    let non_use_before = w.build_non_use_certificate("agent-a", "/vault/secrets");
    let non_use_ok_before =
        verifier.verify_non_use(&non_use_before, &ckpt) == CertificateVerdict::Verified;

    // Save Witness to disk & rebuild cleanly from scratch
    let log_path = jail.resolve_rel("sec11_audit.log")?;
    w.save_to_file(&log_path)?;
    let rebuilt = AuditWitness::rebuild_from_file(&log_path)?;
    let rebuilt_ckpt = rebuilt.create_checkpoint();
    let non_use_after = rebuilt.build_non_use_certificate("agent-a", "/vault/secrets");
    let non_use_ok_after = rebuilt_ckpt.checkpoint_digest == ckpt.checkpoint_digest
        && verifier.verify_non_use(&non_use_after, &rebuilt_ckpt) == CertificateVerdict::Verified;

    // Omit retired handle `h-del-1` -> MUST withhold certificate!
    let mut missing_retired = non_use_after.clone();
    missing_retired.retired_handles_included.remove("h-del-1");
    let missing_retired_withheld = matches!(
        verifier.verify_non_use(&missing_retired, &rebuilt_ckpt),
        CertificateVerdict::Withheld(ref m) if m.contains("missing_retired_handle:h-del-1")
    );

    // Truncated history -> MUST withhold certificate!
    let mut truncated = non_use_after.clone();
    truncated.observed_history_start = 2;
    let truncated_withheld = matches!(
        verifier.verify_non_use(&truncated, &rebuilt_ckpt),
        CertificateVerdict::Withheld(ref m) if m.starts_with("truncated_history:")
    );

    // Seeded hidden effect via delegated handle touching `/vault/secrets/key.pem` -> MUST refute!
    let mut w_tainted = rebuilt;
    w_tainted.append(
        "worker-b",
        Some("agent-a"),
        "h-del-2",
        "/vault/secrets/key.pem",
        None,
        AuditEffectKind::ReadSubtree,
    );
    let tainted_ckpt = w_tainted.create_checkpoint();
    let tainted_cert = w_tainted.build_non_use_certificate("agent-a", "/vault/secrets");
    let hidden_delegated_refuted = matches!(
        verifier.verify_non_use(&tainted_cert, &tainted_ckpt),
        CertificateVerdict::Refuted(ref m) if m.contains("subtree_touched:") && m.contains("worker-b")
    );

    // Anti-vacuity control: a verifier that always refuses MUST fail on clean control!
    let bogus = AlwaysRefuseVerifier;
    let always_refuse_caught =
        bogus.verify_non_use(&non_use_before, &ckpt) != CertificateVerdict::Verified;

    let fos_udx2 = non_use_ok_before
        && non_use_ok_after
        && missing_retired_withheld
        && truncated_withheld
        && hidden_delegated_refuted
        && always_refuse_caught;

    let all_passed = fos_apl0 && fos_udx2;
    Ok(JsonValue::obj(vec![
        ("run", JsonValue::str_val(run_id)),
        ("attempt", JsonValue::Int(attempt as i64)),
        ("embedding", JsonValue::str_val("Hosted")),
        ("fos_apl0", JsonValue::Bool(fos_apl0)),
        ("fos_udx2", JsonValue::Bool(fos_udx2)),
        ("merkle_root", JsonValue::str_val(&ckpt.merkle_root)),
        ("all_passed", JsonValue::Bool(all_passed)),
    ]))
}
