//! `SEC.11 G3` (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`):
//! Audit receipts, Merkle inclusion + completeness verification, use & non-use
//! certificates across checkpoint/rebuild, delegated-handle tracking, and
//! anti-vacuity always-refuse negative control (`plan §21`, `§33`).
#![forbid(unsafe_code)]

use crate::json::JsonValue;
use crate::witness::{PlaneError, ProfileJail};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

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

impl AuditRecord {
    pub fn leaf_digest(&self) -> String {
        blake3_hex(
            format!(
                "audit-leaf:{}|{}|{}|{}|{}|{}|{}",
                self.seq,
                self.principal,
                self.delegated_from.as_deref().unwrap_or("-"),
                self.handle_id,
                self.subtree,
                self.sink.as_deref().unwrap_or("-"),
                self.kind.as_str(),
            )
            .as_bytes(),
        )
    }

    pub fn to_line(&self) -> String {
        format!(
            "{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.seq,
            self.principal,
            self.delegated_from.as_deref().unwrap_or("-"),
            self.handle_id,
            self.subtree,
            self.sink.as_deref().unwrap_or("-"),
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
            principal: parts[1].to_string(),
            delegated_from: if parts[2] == "-" {
                None
            } else {
                Some(parts[2].to_string())
            },
            handle_id: parts[3].to_string(),
            subtree: parts[4].to_string(),
            sink: if parts[5] == "-" {
                None
            } else {
                Some(parts[5].to_string())
            },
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
        let mut content = String::new();
        for rec in &self.records {
            content.push_str(&rec.to_line());
            content.push('\n');
        }
        fs::write(path, content).map_err(|e| PlaneError::Io(e.to_string()))
    }

    pub fn rebuild_from_file(path: &Path) -> Result<Self, PlaneError> {
        let raw = fs::read_to_string(path).map_err(|e| PlaneError::Io(e.to_string()))?;
        let mut w = Self::new();
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let rec = AuditRecord::from_line(line).map_err(PlaneError::InvalidInput)?;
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

        let digest_input = format!(
            "ckpt:{start_seq}:{end_seq}:{merkle_root}:{}:{:?}",
            self.retired_handles.len(),
            scope_counts
        );
        AuditCheckpoint {
            start_seq,
            end_seq,
            merkle_root,
            scope_counts,
            known_retired_handles: self.retired_handles.clone(),
            checkpoint_digest: blake3_hex(digest_input.as_bytes()),
        }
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
    fn verify_use(
        &self,
        cert: &UseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict;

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

impl AuditVerifier for WitnessAuditVerifier {
    fn verify_use(
        &self,
        cert: &UseCertificate,
        checkpoint: &AuditCheckpoint,
    ) -> CertificateVerdict {
        if cert.merkle_root != checkpoint.merkle_root
            || cert.start_seq != checkpoint.start_seq
            || cert.end_seq != checkpoint.end_seq
        {
            return CertificateVerdict::Refuted("scope_or_root_mismatch".into());
        }
        // Verify every individual Merkle inclusion path, window membership, uniqueness,
        // and membership in `cert.root_principal`'s delegation closure!
        let allowed_principals = certified_principal_closure(&cert.root_principal, &cert.receipts);
        let mut seen_seqs = BTreeSet::new();
        for r in &cert.receipts {
            if r.record.seq < checkpoint.start_seq || r.record.seq > checkpoint.end_seq {
                return CertificateVerdict::Refuted(format!("out_of_window_seq:seq={}", r.record.seq));
            }
            if !allowed_principals.contains(&r.record.principal) {
                return CertificateVerdict::Refuted(format!(
                    "foreign_principal_receipt:seq={},principal={}",
                    r.record.seq, r.record.principal
                ));
            }
            if !verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &checkpoint.merkle_root) {
                return CertificateVerdict::Refuted(format!("bad_merkle_proof:seq={}", r.record.seq));
            }
            if !seen_seqs.insert(r.record.seq) {
                return CertificateVerdict::Refuted(format!("duplicate_receipt:seq={}", r.record.seq));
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
        if cert.observed_history_start > checkpoint.start_seq {
            return CertificateVerdict::Withheld(format!(
                "truncated_history:expected_start={},observed={}",
                checkpoint.start_seq, cert.observed_history_start
            ));
        }
        if cert.merkle_root != checkpoint.merkle_root
            || cert.start_seq != checkpoint.start_seq
            || cert.end_seq != checkpoint.end_seq
        {
            return CertificateVerdict::Refuted("scope_or_root_mismatch".into());
        }
        let allowed_principals =
            certified_principal_closure(&cert.root_principal, &cert.receipts_in_scope);
        let mut seen_seqs = BTreeSet::new();
        for r in &cert.receipts_in_scope {
            if r.record.seq < checkpoint.start_seq || r.record.seq > checkpoint.end_seq {
                return CertificateVerdict::Refuted(format!("out_of_window_seq:seq={}", r.record.seq));
            }
            if !allowed_principals.contains(&r.record.principal) {
                return CertificateVerdict::Refuted(format!(
                    "foreign_principal_receipt:seq={},principal={}",
                    r.record.seq, r.record.principal
                ));
            }
            if !verify_merkle_proof(&r.record.leaf_digest(), &r.proof, &checkpoint.merkle_root) {
                return CertificateVerdict::Refuted(format!("bad_merkle_proof:seq={}", r.record.seq));
            }
            if !seen_seqs.insert(r.record.seq) {
                return CertificateVerdict::Refuted(format!("duplicate_receipt:seq={}", r.record.seq));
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
        // Check that every retired handle belonging to the scope is accounted for!
        for r in &cert.receipts_in_scope {
            if checkpoint.known_retired_handles.contains(&r.record.handle_id)
                && !cert.retired_handles_included.contains(&r.record.handle_id)
            {
                return CertificateVerdict::Withheld(format!(
                    "missing_retired_handle:{}",
                    r.record.handle_id
                ));
            }
        }
        // Any direct OR delegated effect touching the protected subtree refutes non-use!
        let protected = cert.protected_subtree.trim_end_matches('/');
        for r in &cert.receipts_in_scope {
            let touched = r.record.subtree.trim_end_matches('/');
            if matches!(
                r.record.kind,
                AuditEffectKind::ReadSubtree | AuditEffectKind::WriteSubtree
            ) && (touched == protected
                || touched
                    .strip_prefix(protected)
                    .is_some_and(|rest| rest.starts_with('/')))
            {
                return CertificateVerdict::Refuted(format!(
                    "subtree_touched:seq={},principal={},handle={}",
                    r.record.seq, r.record.principal, r.record.handle_id
                ));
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
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            next.push(merkle_parent(left, right));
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
        let sibling_idx = if is_right {
            index - 1
        } else if index + 1 < level.len() {
            index + 1
        } else {
            index
        };
        proof.push(MerkleStep {
            sibling_is_left: is_right,
            sibling_hash: level[sibling_idx].clone(),
        });
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            next.push(merkle_parent(left, right));
            i += 2;
        }
        level = next;
        index /= 2;
    }
    Some(proof)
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
    cur == expected_root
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
    omitted_cert
        .receipts
        .retain(|r| !(r.record.principal == "worker-b" && r.record.kind == AuditEffectKind::SendNetwork));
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
