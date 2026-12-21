//! `STO.10 G1` (`fos-3uj6m`: `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`)
//! exhaustive write/flush crash-cut campaign and dishonest-primary replica tests.
#![forbid(unsafe_code)]

use ffsd::campaign::{
    FrozenCorpus, run_dishonest_flush_replica_check, run_exhaustive_crash_campaign,
};
use ffsd::device::FfsdError;
use ffsd::run_sto10_integrated;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_zhab_corpus_alteration_or_removal_detected_before_credit() {
    let reference = FrozenCorpus::canonical_g1();
    assert_eq!(reference.expected_count, 5);
    assert!(reference.verify_integrity(&reference).is_ok());

    let mut missing = reference.clone();
    missing.workloads.pop();
    assert!(matches!(
        missing.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));

    let mut tampered = reference.clone();
    tampered.workloads[1].expected_final_digest = "blake3:deadbeef".into();
    assert!(matches!(
        tampered.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));

    // Regression: mutating workload ops while keeping digests untouched MUST also fail integrity!
    let mut ops_tampered = reference.clone();
    ops_tampered.workloads[0].ops.pop();
    assert!(matches!(
        ops_tampered.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));
}

#[test]
fn fos_iyxc_exhaustive_write_and_flush_cuts_pass_and_omitted_cut_fails() {
    let corpus = FrozenCorpus::canonical_g1();
    let rep = run_exhaustive_crash_campaign(&corpus, &corpus, None).expect("exhaustive campaign");
    assert!(rep.campaign_credit_granted);
    assert!(rep.total_cuts_expected >= 40, "expected >=40 numbered write/flush cuts");
    assert_eq!(rep.total_cuts_executed, rep.total_cuts_expected);
    assert!(rep.oracle_failures.is_empty());

    // Omitting a single numbered cut MUST fail coverage!
    assert!(matches!(
        run_exhaustive_crash_campaign(&corpus, &corpus, Some(3)),
        Err(FfsdError::OmittedCutPoint(3))
    ));
}

#[test]
fn fos_8het_dishonest_flush_same_device_replica_rejected_vs_independent_replica() {
    let (same_rejected, replica_recovered, replica_lsn) =
        run_dishonest_flush_replica_check().expect("replica check");
    assert!(same_rejected, "same-device replica must be refused durability credit");
    assert!(replica_recovered, "independent-device replica must recover committed prefix");
    assert_eq!(replica_lsn, 1);

    // `fos-0268x` & `fos-vptb5`: Verify real served ext4 persistence profiles
    // (`dishonest-drop-flush`, `skip-flush`) and same-domain vs independent-domain replicas!
    verify_served_ext4_persistence_profiles_and_replica_domains();
}

fn verify_served_ext4_persistence_profiles_and_replica_domains() {
    use depotd::blake3_hex;
    use ffsd::ext4_fs::{DEFAULT_VOLUME_BLOCKS, Ext4Volume};
    use ffsd::recovery_binding::{
        BackendEngine, CheckStatus, ClientAckRecord, EmbeddingKind, IndependentReaderReport,
        PersistenceProfile, ReaderKind, RecoveryEvidenceBundle, RejectionReason, ReplicaEvidence,
        evaluate_recovery_evidence, inspect_block_boundary,
    };
    use ffsd::server::{Ext4SocketServer, ServeOptions, encode_hex};
    use std::collections::BTreeMap;

    let tmp_base = PathBuf::from(format!("/tmp/fos-sto10-prof-{}", std::process::id()));
    let prim_path = tmp_base.with_extension("prim.ext4");
    let repl_path = tmp_base.with_extension("repl.ext4");
    let skip_path = tmp_base.with_extension("skip.ext4");
    struct Clean3(PathBuf, PathBuf, PathBuf);
    impl Drop for Clean3 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
        }
    }
    let _clean = Clean3(prim_path.clone(), repl_path.clone(), skip_path.clone());

    let p_vol = Ext4Volume::create_file(&prim_path, DEFAULT_VOLUME_BLOCKS, "PRIM").expect("prim");
    let p_base = p_vol.to_bytes();
    drop(p_vol);
    let r_vol = Ext4Volume::create_file(&repl_path, DEFAULT_VOLUME_BLOCKS, "REPL").expect("repl");
    drop(r_vol);
    let s_vol = Ext4Volume::create_file(&skip_path, DEFAULT_VOLUME_BLOCKS, "SKIP").expect("skip");
    let s_base = s_vol.to_bytes();
    drop(s_vol);

    // 1. Dishonest primary drops flushes on `nvme0n1`: server RAM sees `/crit.txt`, durable disk loses it!
    let mut p_opts = ServeOptions::default_for_mount(2);
    p_opts.persistence_profile = PersistenceProfile::DishonestDropFlushes;
    p_opts.device_id = Some("nvme0n1".to_owned());
    p_opts.source_revision = "rev-sto10".to_owned();
    let mut p_srv = Ext4SocketServer::open_with_options(&prim_path, p_opts).expect("open prim");
    let crit = b"CRITICAL-SYNCED-BYTES";
    let wr = p_srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c1\",\"mount_gen\":2,\"op_id\":\"op-crit\",\"path\":\"/crit.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(crit)
    ));
    assert!(wr.contains("\"ok\":true"), "{wr}");
    assert_eq!(p_srv.volume().read_file("/crit.txt").unwrap(), crit);
    let p_durable = p_srv.volume().snapshot_durable_bytes();
    assert_eq!(p_durable, p_base, "dishonest drop-flush left durable disk unchanged");
    // Fresh disk open confirms `/crit.txt` is LOST on durable media!
    let p_reopen = Ext4Volume::open_file(&prim_path).expect("reopen prim");
    assert!(p_reopen.read_file("/crit.txt").is_err());

    let p_stream = p_srv.volume().trace_recorder().expect("rec").stream().clone();
    let p_det = inspect_block_boundary(&p_base);
    let p_reader = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-sto10".to_owned(),
        image_digest: blake3_hex(&p_durable),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: BTreeMap::new(), // lost on durable primary!
    };
    let acks = vec![ClientAckRecord::file_write(
        "op-crit",
        "c1",
        2,
        "/crit.txt",
        crit.to_vec(),
        true,
    )];

    // (a) Dishonest primary alone -> REJECTED (`DishonestFlushWithoutIndependentReplica` + `LostAcknowledgedWrite`).
    let bundle_alone = RecoveryEvidenceBundle {
        declared_source_revision: "rev-sto10".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: p_det.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: p_det.geometry_tag(),
        declared_mount_gen: 2,
        declared_owner_pid: std::process::id(),
        declared_serving_instance_id: None,
        declared_run_id: None,
        base_image_bytes: &p_base,
        cut_image_bytes: &p_durable,
        stream: &p_stream,
        cut_index: p_stream.events.len(),
        executed_cut_indices: Some((1..=p_stream.events.len()).collect()),
        acknowledged_ops: acks.clone(),
        independent_client_log: None,
        reader_report: Some(p_reader.clone()),
        replica: None,
        asserted_receipt_digest: None,
    };
    let j_alone = evaluate_recovery_evidence(&bundle_alone);
    assert_eq!(j_alone.status, CheckStatus::Failed);
    assert!(
        j_alone
            .rejections
            .contains(&RejectionReason::DishonestFlushWithoutIndependentReplica)
            && j_alone
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::LostAcknowledgedWrite { .. })),
        "{j_alone:?}"
    );

    // (b) Same-domain replica (`nvme0n1`) -> REJECTED (`SameDomainReplicaForbidden`)!
    let mut repl_files = BTreeMap::new();
    repl_files.insert("/crit.txt".to_owned(), crit.to_vec());
    let mut bundle_same = bundle_alone.clone();
    bundle_same.replica = Some(ReplicaEvidence {
        device_id: "nvme0n1".to_owned(),
        recovered_files: repl_files.clone(),
        structural_valid: true,
    });
    let j_same = evaluate_recovery_evidence(&bundle_same);
    assert_eq!(j_same.status, CheckStatus::Failed);
    assert!(
        j_same
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::SameDomainReplicaForbidden { .. })),
        "{j_same:?}"
    );

    // (c) Independent-domain honest replica (`nvme1n1`) preserves `/crit.txt` cleanly!
    let mut r_opts = ServeOptions::default_for_mount(2);
    r_opts.persistence_profile = PersistenceProfile::HonestSyncAll;
    r_opts.device_id = Some("nvme1n1".to_owned());
    r_opts.source_revision = "rev-sto10".to_owned();
    let mut r_srv = Ext4SocketServer::open_with_options(&repl_path, r_opts).expect("open repl");
    let r_wr = r_srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c1\",\"mount_gen\":2,\"op_id\":\"op-crit\",\"path\":\"/crit.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(crit)
    ));
    assert!(r_wr.contains("\"ok\":true"), "{r_wr}");
    let r_reopen = Ext4Volume::open_file(&repl_path).expect("reopen repl");
    assert_eq!(r_reopen.read_file("/crit.txt").unwrap(), crit);
    let mut bundle_indep = bundle_alone.clone();
    bundle_indep.replica = Some(ReplicaEvidence {
        device_id: "nvme1n1".to_owned(),
        recovered_files: repl_files,
        structural_valid: true,
    });
    let j_indep = evaluate_recovery_evidence(&bundle_indep);
    assert_eq!(j_indep.status, CheckStatus::Passed, "{j_indep:?}");
    assert!(j_indep.hosted_served_recovery_credit);
    assert!(j_indep.independent_recovery_credit);
    assert!(!j_indep.g1_root_qualified);

    // 2. Skipped-flush profile (`skip-flush`) emits writes with zero flushes (`sync_debt > 0`) -> REJECTED!
    let mut s_opts = ServeOptions::default_for_mount(2);
    s_opts.persistence_profile = PersistenceProfile::SkipFlush;
    s_opts.device_id = Some("nvme2n1".to_owned());
    s_opts.source_revision = "rev-sto10".to_owned();
    let mut s_srv = Ext4SocketServer::open_with_options(&skip_path, s_opts).expect("open skip");
    let s_wr = s_srv.handle_line(&format!(
        "{{\"op\":\"write\",\"client_id\":\"c1\",\"mount_gen\":2,\"op_id\":\"op-skip\",\"path\":\"/crit.txt\",\"data_hex\":\"{}\"}}",
        encode_hex(crit)
    ));
    assert!(s_wr.contains("\"ok\":true"), "{s_wr}");
    let s_stream = s_srv.volume().trace_recorder().expect("rec").stream().clone();
    assert_eq!(s_stream.flush_count(), 0);
    assert!(s_stream.current_sync_debt() > 0);
    let s_durable = s_srv.volume().snapshot_durable_bytes();
    let s_det = inspect_block_boundary(&s_base);
    let s_reader = IndependentReaderReport {
        reader_kind: ReaderKind::CrossProcessSpecObserver,
        reader_tool: "sto_recovery_judge.py".to_owned(),
        status: CheckStatus::Passed,
        reason: None,
        source_revision: "rev-sto10".to_owned(),
        image_digest: blake3_hex(&s_durable),
        detected_format: "ext4-extent-4k-0xef53".to_owned(),
        structural_valid: true,
        recovered_files: BTreeMap::new(),
    };
    let s_bundle = RecoveryEvidenceBundle {
        declared_source_revision: "rev-sto10".to_owned(),
        declared_engine: BackendEngine::ServedExt4Fs,
        declared_features: s_det.features_string(),
        declared_transport: "unix-socket".to_owned(),
        declared_embedding: EmbeddingKind::Hosted,
        declared_format: "ext4-extent-4k-0xef53".to_owned(),
        declared_geometry: s_det.geometry_tag(),
        declared_mount_gen: 2,
        declared_owner_pid: std::process::id(),
        declared_serving_instance_id: None,
        declared_run_id: None,
        base_image_bytes: &s_base,
        cut_image_bytes: &s_durable,
        stream: &s_stream,
        cut_index: s_stream.events.len(),
        executed_cut_indices: Some((1..=s_stream.events.len()).collect()),
        acknowledged_ops: vec![ClientAckRecord::file_write(
            "op-skip",
            "c1",
            2,
            "/crit.txt",
            crit.to_vec(),
            true,
        )],
        independent_client_log: None,
        reader_report: Some(s_reader),
        replica: None,
        asserted_receipt_digest: None,
    };
    let j_skip = evaluate_recovery_evidence(&s_bundle);
    assert_eq!(j_skip.status, CheckStatus::Failed);
    assert!(
        j_skip
            .rejections
            .iter()
            .any(|r| matches!(r, RejectionReason::SkippedFlushDebtOutstanding { sync_debt } if *sync_debt > 0))
            && j_skip
                .rejections
                .iter()
                .any(|r| matches!(r, RejectionReason::LostAcknowledgedWrite { .. })),
        "{j_skip:?}"
    );
}

#[test]
fn fos_vt0q_integrated_campaign_and_python_e2e_harness() {
    let r1 = run_sto10_integrated().expect("run 1");
    let r2 = run_sto10_integrated().expect("run 2");
    assert!(r1.contains("\"all_passed\":true"), "r1: {r1}");
    assert_eq!(r1, r2, "crash campaign must be deterministic across clean fixtures");

    let bin = std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-B")
        .arg(repo_root.join("scripts/test_sto10_e2e.py"))
        .arg("--bin")
        .arg(bin)
        .output()
        .expect("run scripts/test_sto10_e2e.py");
    assert!(
        out.status.success(),
        "test_sto10_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
