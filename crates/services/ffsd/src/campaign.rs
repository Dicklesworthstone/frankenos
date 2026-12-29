//! `STO.10 G1` (`fos-3uj6m`: `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`):
//! Frozen G1 root workload corpus, exhaustive numbered write/flush crash-cut campaign
//! (including torn multi-sector writes & independent journal-data / commit-marker /
//! home-sector persistence permutations), six-clause §18.12 crash-contract oracle,
//! and dishonest-primary same-device replica rejection vs independent-replica recovery.

use crate::device::{
    BLOCK_SIZE, ByteDevice, FfsdError, SimByteDevice, TOTAL_BLOCKS, audit_replica_placement,
};
use crate::ext4::{FfsdServer, JournalOp, RecoveredState, recover_ext4_image};
use depotd::blake3_hex;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WorkloadSpec {
    pub name: String,
    pub ops: Vec<(String, JournalOp, bool)>, // (op_id, op, sync_immediately)
    pub expected_final_digest: String,
    pub allowed_prefixes: Vec<BTreeMap<String, Vec<u8>>>,
    pub synced_milestones: Vec<(usize, String, Vec<u8>)>, // (after_op_index, name, bytes)
    pub rename_pairs: Vec<(String, String)>,              // (old_name, new_name) for clause (d)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FrozenCorpus {
    pub expected_count: usize,
    pub workloads: Vec<WorkloadSpec>,
    pub corpus_digest: String,
}

impl FrozenCorpus {
    /// Freeze the canonical G1 root corpus (`fos-zhab`, 5 bounded workloads covering
    /// create/write/fsync, atomic rename over existing, unlink+recreate, truncate, multi-file).
    pub fn canonical_g1() -> Self {
        type RawWorkloadDef = (
            &'static str,
            Vec<(&'static str, JournalOp, bool)>,
            Vec<(&'static str, &'static str)>,
        );
        let raw_defs: Vec<RawWorkloadDef> = vec![
            (
                "create_write_fsync",
                vec![
                    (
                        "w1-op1",
                        JournalOp::CreateWrite {
                            name: "etc/os-release".into(),
                            content: b"NAME=FrankenOS\n".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w1-op2",
                        JournalOp::CreateWrite {
                            name: "etc/hostname".into(),
                            content: b"franken-g1\n".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                ],
                vec![],
            ),
            (
                "atomic_rename_over_existing",
                vec![
                    (
                        "w2-op1",
                        JournalOp::CreateWrite {
                            name: "cfg.toml".into(),
                            content: b"v=1\n".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w2-op2",
                        JournalOp::CreateWrite {
                            name: "cfg.toml.new".into(),
                            content: b"v=2\n".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w2-op3",
                        JournalOp::Rename {
                            old_name: "cfg.toml.new".into(),
                            new_name: "cfg.toml".into(),
                        },
                        true,
                    ),
                ],
                vec![("cfg.toml.new", "cfg.toml")],
            ),
            (
                "unlink_and_recreate",
                vec![
                    (
                        "w3-op1",
                        JournalOp::CreateWrite {
                            name: "tmp/a".into(),
                            content: b"alpha".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w3-op2",
                        JournalOp::Unlink {
                            name: "tmp/a".into(),
                        },
                        true,
                    ),
                    (
                        "w3-op3",
                        JournalOp::CreateWrite {
                            name: "tmp/a".into(),
                            content: b"beta".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                ],
                vec![],
            ),
            (
                "truncate_and_rewrite",
                vec![
                    (
                        "w4-op1",
                        JournalOp::CreateWrite {
                            name: "log.bin".into(),
                            content: b"0123456789abcdef".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w4-op2",
                        JournalOp::Truncate {
                            name: "log.bin".into(),
                            new_len: 4,
                        },
                        true,
                    ),
                ],
                vec![],
            ),
            (
                "multi_file_barrier",
                vec![
                    (
                        "w5-op1",
                        JournalOp::CreateWrite {
                            name: "a.txt".into(),
                            content: b"first".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w5-op2",
                        JournalOp::CreateWrite {
                            name: "b.txt".into(),
                            content: b"second".to_vec(),
                            synced: true,
                        },
                        true,
                    ),
                    (
                        "w5-op3",
                        JournalOp::Rename {
                            old_name: "a.txt".into(),
                            new_name: "c.txt".into(),
                        },
                        true,
                    ),
                ],
                vec![("a.txt", "c.txt")],
            ),
        ];

        let mut workloads = Vec::new();
        let mut corpus_preimage = String::new();
        for (name, ops_raw, renames) in raw_defs {
            let mut state = BTreeMap::new();
            let mut prefixes = vec![state.clone()];
            let mut synced_milestones = Vec::new();
            let mut ops = Vec::new();
            for (idx, (oid, op, sync_now)) in ops_raw.into_iter().enumerate() {
                RecoveredState::apply_op(&mut state, &op);
                prefixes.push(state.clone());
                if sync_now
                    && let JournalOp::CreateWrite {
                        name: ref fname,
                        ref content,
                        synced: true,
                    } = op
                {
                    synced_milestones.push((idx + 1, fname.clone(), content.clone()));
                }
                ops.push((oid.to_string(), op, sync_now));
            }
            let expected_final_digest = RecoveredState::compute_namespace_digest(&state);
            corpus_preimage.push_str(name);
            corpus_preimage.push(':');
            corpus_preimage.push_str(&expected_final_digest);
            corpus_preimage.push('\n');
            workloads.push(WorkloadSpec {
                name: name.to_string(),
                ops,
                expected_final_digest,
                allowed_prefixes: prefixes,
                synced_milestones,
                rename_pairs: renames
                    .into_iter()
                    .map(|(a, b)| (a.to_string(), b.to_string()))
                    .collect(),
            });
        }
        let corpus_digest = blake3_hex(corpus_preimage.as_bytes());
        Self {
            expected_count: workloads.len(),
            workloads,
            corpus_digest,
        }
    }

    fn verify_self_consistent(&self) -> Result<(), FfsdError> {
        if self.expected_count == 0 || self.workloads.is_empty() {
            return Err(FfsdError::CorpusMismatch(
                "frozen corpus must contain at least one workload".into(),
            ));
        }
        if self.workloads.len() != self.expected_count {
            return Err(FfsdError::CorpusMismatch(format!(
                "corpus workload length {} does not match expected_count {}",
                self.workloads.len(),
                self.expected_count
            )));
        }
        let mut seen_names = BTreeSet::new();
        let mut corpus_preimage = String::new();
        for (idx, wl) in self.workloads.iter().enumerate() {
            if wl.name.is_empty() || !seen_names.insert(wl.name.as_str()) {
                return Err(FfsdError::CorpusMismatch(format!(
                    "workload #{idx} has empty or duplicate name `{}`",
                    wl.name
                )));
            }
            let mut state = BTreeMap::new();
            let mut expected_prefixes = vec![state.clone()];
            let mut expected_milestones = Vec::new();
            for (op_idx, (_, op, sync_now)) in wl.ops.iter().enumerate() {
                RecoveredState::apply_op(&mut state, op);
                expected_prefixes.push(state.clone());
                if *sync_now
                    && let JournalOp::CreateWrite {
                        name: fname,
                        content,
                        synced: true,
                    } = op
                {
                    expected_milestones.push((op_idx + 1, fname.clone(), content.clone()));
                }
            }
            if wl.allowed_prefixes != expected_prefixes {
                return Err(FfsdError::CorpusMismatch(format!(
                    "workload #{idx} (`{}`) allowed_prefixes do not match ops replay",
                    wl.name
                )));
            }
            if wl.synced_milestones != expected_milestones {
                return Err(FfsdError::CorpusMismatch(format!(
                    "workload #{idx} (`{}`) synced_milestones do not match synced ops",
                    wl.name
                )));
            }
            let expected_final = RecoveredState::compute_namespace_digest(&state);
            if wl.expected_final_digest != expected_final {
                return Err(FfsdError::CorpusMismatch(format!(
                    "workload #{idx} (`{}`) expected_final_digest mismatch: expected {expected_final}, got {}",
                    wl.name, wl.expected_final_digest
                )));
            }
            corpus_preimage.push_str(&wl.name);
            corpus_preimage.push(':');
            corpus_preimage.push_str(&expected_final);
            corpus_preimage.push('\n');
        }
        let recomputed_digest = blake3_hex(corpus_preimage.as_bytes());
        if self.corpus_digest != recomputed_digest {
            return Err(FfsdError::CorpusMismatch(format!(
                "corpus digest inconsistent with workloads: expected {recomputed_digest}, got {}",
                self.corpus_digest
            )));
        }
        Ok(())
    }

    /// Verify frozen corpus count, internal self-consistency, and reference digests before awarding
    /// campaign credit (`fos-zhab`).
    pub fn verify_integrity(&self, reference: &FrozenCorpus) -> Result<(), FfsdError> {
        if self.expected_count != reference.expected_count
            || self.workloads.len() != reference.expected_count
        {
            return Err(FfsdError::CorpusMismatch(format!(
                "workload count mismatch: expected {}, got {} (expected_count={})",
                reference.expected_count,
                self.workloads.len(),
                self.expected_count
            )));
        }
        for (idx, (cand, exp)) in self
            .workloads
            .iter()
            .zip(reference.workloads.iter())
            .enumerate()
        {
            if cand != exp {
                return Err(FfsdError::CorpusMismatch(format!(
                    "workload #{idx} (`{}`) integrity mismatch: expected {}, got {}",
                    exp.name, exp.expected_final_digest, cand.expected_final_digest
                )));
            }
        }
        if self.corpus_digest != reference.corpus_digest {
            return Err(FfsdError::CorpusMismatch(format!(
                "corpus digest mismatch: expected {}, got {}",
                reference.corpus_digest, self.corpus_digest
            )));
        }
        self.verify_self_consistent()?;
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CampaignReport {
    pub workloads_run: usize,
    pub total_cuts_expected: usize,
    pub total_cuts_executed: usize,
    pub omitted_cuts: Vec<usize>,
    pub oracle_failures: Vec<String>,
    pub campaign_credit_granted: bool,
    pub campaign_digest: String,
}

/// Evaluate all six §18.12 crash-contract clauses on one recovered cut image (`FOS-INV-17`).
pub fn verify_crash_contract(
    workload: &WorkloadSpec,
    recovered: &RecoveredState,
    min_flushed_lsn: u64,
    known_written_bytes: &BTreeSet<Vec<u8>>,
) -> Result<(), FfsdError> {
    // (a) Structural ext4 consistency.
    if !recovered.superblock_magic_valid {
        return Err(FfsdError::OracleViolation(
            "clause(a): invalid ext4 superblock".into(),
        ));
    }
    // (b) Every durably synced write/barrier before the cut MUST survive recovery!
    if recovered.watermark_lsn < min_flushed_lsn {
        return Err(FfsdError::OracleViolation(format!(
            "clause(b): durable fsync prefix regressed: expected watermark >= {min_flushed_lsn}, got {}",
            recovered.watermark_lsn
        )));
    }
    for (milestone_lsn, fname, expected_bytes) in &workload.synced_milestones {
        if *milestone_lsn as u64 == recovered.watermark_lsn
            && recovered.files.get(fname) != Some(expected_bytes)
        {
            return Err(FfsdError::OracleViolation(format!(
                "clause(b): synced milestone `{fname}` at lsn {milestone_lsn} corrupted"
            )));
        }
    }
    // (c) Namespace state MUST match the exact allowed contiguous journal prefix at `watermark_lsn`!
    let recomputed_digest = RecoveredState::compute_namespace_digest(&recovered.files);
    if recovered.namespace_digest != recomputed_digest {
        return Err(FfsdError::OracleViolation(format!(
            "clause(c): recovered namespace_digest `{}` disagrees with files `{recomputed_digest}`",
            recovered.namespace_digest
        )));
    }
    let matches_prefix = usize::try_from(recovered.watermark_lsn)
        .ok()
        .and_then(|idx| workload.allowed_prefixes.get(idx))
        == Some(&recovered.files);
    if !matches_prefix {
        return Err(FfsdError::OracleViolation(format!(
            "clause(c): recovered namespace `{}` is not an allowed contiguous prefix of `{}`",
            recovered.namespace_digest, workload.name
        )));
    }
    // (d) Rename over existing or between paths yields old or new, never neither!
    for (old_name, new_name) in &workload.rename_pairs {
        if recovered.watermark_lsn >= 1
            && !recovered.files.contains_key(old_name)
            && !recovered.files.contains_key(new_name)
        {
            return Err(FfsdError::OracleViolation(format!(
                "clause(d): atomic rename `{old_name}` -> `{new_name}` lost both names"
            )));
        }
    }
    // (e) No file exposes bytes that were never written to any file in this workload!
    for (fname, bytes) in &recovered.files {
        if !known_written_bytes.contains(bytes) {
            return Err(FfsdError::OracleViolation(format!(
                "clause(e): file `{fname}` exposed unwritten bytes"
            )));
        }
    }
    // (f) Journal recovery forms an exact contiguous prefix with no orphan commit gaps.
    if recovered.watermark_lsn != recovered.committed_ops.len() as u64 {
        return Err(FfsdError::OracleViolation(
            "clause(f): non-contiguous journal commit prefix".into(),
        ));
    }
    for (idx, (lsn, op_id, op)) in recovered.committed_ops.iter().enumerate() {
        let expected_lsn = (idx as u64) + 1;
        if *lsn != expected_lsn {
            return Err(FfsdError::OracleViolation(format!(
                "clause(f): journal commit gap at index {idx}: expected lsn {expected_lsn}, got {lsn}"
            )));
        }
        match workload.ops.get(idx) {
            Some((exp_id, exp_op, _)) if exp_id == op_id && exp_op == op => {}
            _ => {
                return Err(FfsdError::OracleViolation(format!(
                    "clause(f): committed op at lsn {lsn} (`{op_id}`) does not match workload prefix"
                )));
            }
        }
    }
    Ok(())
}

/// Run the exhaustive `STO.10` G1 crash-cut matrix over `corpus` (`fos-iyxc`).
/// If `omit_cut_index` is `Some(k)`, simulates omitting cut `k` so negative-control tests
/// prove coverage fails closed on ANY omitted cut!
pub fn run_exhaustive_crash_campaign(
    corpus: &FrozenCorpus,
    reference: &FrozenCorpus,
    omit_cut_index: Option<usize>,
) -> Result<CampaignReport, FfsdError> {
    corpus.verify_integrity(reference)?;

    let mut total_cuts_expected = 0usize;
    let mut total_cuts_executed = 0usize;
    let mut omitted_cuts = Vec::new();
    let mut oracle_failures = Vec::new();
    let mut digest_acc = String::new();
    let mut global_cut_idx = 0usize;

    for workload in &corpus.workloads {
        let dev = SimByteDevice::new("sim-root-disk");
        let mut srv = FfsdServer::format_and_mount(dev, 1, 8)?;
        srv.open_activation("campaign");
        let initial_img = srv.device().snapshot_durable_bytes()?;
        let base_ops = srv.device().history().len();

        // Derive known written/truncated file payloads directly from the verified prefix states
        // so truncating one file never admits forged truncated slices of unrelated files.
        let known_bytes: BTreeSet<Vec<u8>> = workload
            .allowed_prefixes
            .iter()
            .flat_map(|prefix| prefix.values().cloned())
            .collect();
        let mut commit_flush_rel_seqs: Vec<(usize, u64)> = Vec::new();
        for (op_idx, (op_id, op, sync_now)) in workload.ops.iter().enumerate() {
            srv.prepare_private("campaign", 1, op_id, op.clone())?;
            srv.publish_private(op_id, *sync_now)?;
            if *sync_now {
                let rel_after = srv.device().history().len() - base_ops;
                commit_flush_rel_seqs.push((rel_after, (op_idx + 1) as u64));
            }
        }

        // Verify final recovered state matches reference final digest!
        let final_img = srv.device().snapshot_durable_bytes()?;
        let final_rec = recover_ext4_image(&final_img)?;
        if final_rec.namespace_digest != workload.expected_final_digest {
            oracle_failures.push(format!("{}:final_digest_mismatch", workload.name));
        }

        // Enumerate EVERY numbered device write and flush after format!
        let history = srv.device().history();
        let workload_ops = &history[base_ops..];
        let total_wl_ops = workload_ops.len();

        // Permutations: all 2^3 subsets of (persist_jdata, persist_marker, persist_home)
        // plus torn-last-write combinations for journal data, commit marker, and home sectors.
        let perms = [
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (true, true, false, false),
            (true, false, true, false),
            (false, true, true, false),
            (true, true, true, false),
            (true, false, false, true),
            (false, true, false, true),
            (true, true, false, true),
            (true, true, true, true),
        ];

        for cut_rel in 1..=total_wl_ops {
            global_cut_idx += 1;
            total_cuts_expected += 1;
            if omit_cut_index == Some(global_cut_idx) {
                omitted_cuts.push(global_cut_idx);
                continue;
            }
            let min_flushed_lsn = commit_flush_rel_seqs
                .iter()
                .filter(|(rel, _)| *rel <= cut_rel)
                .map(|(_, lsn)| *lsn)
                .max()
                .unwrap_or(0);
            for &(pj, pm, ph, tear) in &perms {
                let cut_img = SimByteDevice::materialize_cut(
                    &initial_img,
                    workload_ops,
                    cut_rel,
                    pj,
                    pm,
                    ph,
                    tear,
                )?;
                let rec = recover_ext4_image(&cut_img)?;
                if let Err(e) = verify_crash_contract(workload, &rec, min_flushed_lsn, &known_bytes)
                {
                    oracle_failures.push(format!("{}@cut{cut_rel}: {e}", workload.name));
                }
                let dig = rec
                    .namespace_digest
                    .strip_prefix("blake3:")
                    .unwrap_or(&rec.namespace_digest);
                digest_acc.push_str(dig.get(..8).unwrap_or(dig));
            }
            total_cuts_executed += 1;
        }
    }

    if !omitted_cuts.is_empty() {
        return Err(FfsdError::OmittedCutPoint(omitted_cuts[0]));
    }
    if let Some(requested_omit) = omit_cut_index {
        return Err(FfsdError::OmittedCutPoint(requested_omit));
    }
    let campaign_credit_granted = oracle_failures.is_empty()
        && total_cuts_executed == total_cuts_expected
        && total_cuts_expected > 0;
    Ok(CampaignReport {
        workloads_run: corpus.workloads.len(),
        total_cuts_expected,
        total_cuts_executed,
        omitted_cuts,
        oracle_failures,
        campaign_credit_granted,
        campaign_digest: blake3_hex(digest_acc.as_bytes()),
    })
}

/// `fos-8het`: Acknowledge a lost primary flush; compare same-device replica (MUST reject
/// durability credit!) against independent-device replica (recovers committed prefix!).
pub fn run_dishonest_flush_replica_check() -> Result<(bool, bool, u64), FfsdError> {
    // 1. Same-device replica -> MUST fail closed (`SameDeviceReplicaForbidden`)!
    let mut prim_same = SimByteDevice::new("nvme0n1");
    let mut repl_same = SimByteDevice::new("nvme0n1"); // SAME physical device ID!
    crate::ext4::format_ext4_root(&mut prim_same, 1)?;
    crate::ext4::format_ext4_root(&mut repl_same, 1)?;
    let same_rejected = matches!(
        audit_replica_placement(&prim_same, &repl_same),
        Err(FfsdError::SameDeviceReplicaForbidden(_))
    );

    // 2. Dishonest primary drops its flush, while independent-device replica persists durably!
    let mut prim = SimByteDevice::new("nvme0n1");
    let mut repl = SimByteDevice::new("nvme1n1"); // Independent physical device!
    crate::ext4::format_ext4_root(&mut prim, 1)?;
    crate::ext4::format_ext4_root(&mut repl, 1)?;

    let mut srv_p = FfsdServer::remount_from_device(prim, 4)?;
    let mut srv_r = FfsdServer::remount_from_device(repl, 4)?;
    srv_p.open_activation("client");
    srv_r.open_activation("client");

    // Dishonest primary drops ALL flushes while acknowledging sync()!
    srv_p.device_mut().set_dishonest_drop_flushes(true);
    let op = JournalOp::CreateWrite {
        name: "critical.db".into(),
        content: b"committed-payload".to_vec(),
        synced: true,
    };
    srv_p.prepare_private("client", 1, "op-8het", op.clone())?;
    srv_p.publish_private("op-8het", true)?;
    srv_r.prepare_private("client", 1, "op-8het", op)?;
    srv_r.publish_private("op-8het", true)?;

    // Power cut on primary loses dishonest primary's unpersisted write, while independent replica preserves it!
    srv_p.device_mut().crash_power_cut();
    srv_r.device_mut().crash_power_cut();

    let audit = audit_replica_placement(srv_p.device(), srv_r.device())?;
    let p_durable = srv_p.device().snapshot_durable_bytes()?;
    let r_durable = srv_r.device().snapshot_durable_bytes()?;
    let rec_p = recover_ext4_image(&p_durable)?;
    let rec_r = recover_ext4_image(&r_durable)?;
    let primary_lost_commit = rec_p.watermark_lsn == 0 && !rec_p.files.contains_key("critical.db");
    let replica_recovered = primary_lost_commit
        && audit.independent_domains
        && audit.durability_credit_granted
        && r_durable.len() == TOTAL_BLOCKS * BLOCK_SIZE
        && rec_r.watermark_lsn == 1
        && rec_r.files.get("critical.db").map(Vec::as_slice) == Some(b"committed-payload");

    Ok((same_rejected, replica_recovered, rec_r.watermark_lsn))
}
