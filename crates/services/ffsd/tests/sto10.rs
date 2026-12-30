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

    // Regression: empty corpus, forged self-referential corpus_digest, widened allowed_prefixes,
    // and duplicate workload names MUST all fail closed even when verified against themselves.
    let empty = FrozenCorpus {
        expected_count: 0,
        workloads: Vec::new(),
        corpus_digest: depotd::blake3_hex(b""),
    };
    assert!(matches!(
        empty.verify_integrity(&empty),
        Err(FfsdError::CorpusMismatch(_))
    ));

    let mut forged_digest = reference.clone();
    forged_digest.corpus_digest = "blake3:0000000000000000000000000000000000000000000000000000000000000000".into();
    assert!(matches!(
        forged_digest.verify_integrity(&forged_digest),
        Err(FfsdError::CorpusMismatch(_))
    ));

    let mut forged_prefix = reference.clone();
    forged_prefix.workloads[0].allowed_prefixes.push(std::collections::BTreeMap::new());
    assert!(matches!(
        forged_prefix.verify_integrity(&forged_prefix),
        Err(FfsdError::CorpusMismatch(_))
    ));

    let mut dup_name = reference.clone();
    dup_name.workloads[1].name = dup_name.workloads[0].name.clone();
    assert!(matches!(
        dup_name.verify_integrity(&dup_name),
        Err(FfsdError::CorpusMismatch(_))
    ));
}

#[test]
fn fos_iyxc_exhaustive_write_and_flush_cuts_pass_and_omitted_cut_fails() {
    let corpus = FrozenCorpus::canonical_g1();
    let rep = run_exhaustive_crash_campaign(&corpus, &corpus, None).expect("exhaustive campaign");
    assert!(rep.campaign_credit_granted);
    assert!(
        rep.total_cuts_expected >= 40,
        "expected >=40 numbered write/flush cuts"
    );
    assert_eq!(rep.total_cuts_executed, rep.total_cuts_expected);
    assert!(rep.oracle_failures.is_empty());

    // Omitting a single numbered cut MUST fail coverage!
    assert!(matches!(
        run_exhaustive_crash_campaign(&corpus, &corpus, Some(3)),
        Err(FfsdError::OmittedCutPoint(3))
    ));
    // Out-of-range omit requests MUST also fail closed rather than silently granting credit!
    assert!(matches!(
        run_exhaustive_crash_campaign(&corpus, &corpus, Some(0)),
        Err(FfsdError::OmittedCutPoint(0))
    ));
    assert!(matches!(
        run_exhaustive_crash_campaign(&corpus, &corpus, Some(999_999)),
        Err(FfsdError::OmittedCutPoint(999_999))
    ));

    verify_crash_contract_clause_c_and_f_hardening(&corpus);
}

fn verify_crash_contract_clause_c_and_f_hardening(corpus: &FrozenCorpus) {
    use ffsd::campaign::verify_crash_contract;
    use ffsd::ext4::RecoveredState;
    use std::collections::BTreeSet;

    let wl = &corpus.workloads[0];
    let known_bytes: BTreeSet<Vec<u8>> = wl
        .allowed_prefixes
        .iter()
        .flat_map(|p| p.values().cloned())
        .collect();
    let files_at_2 = wl.allowed_prefixes[2].clone();
    let valid_digest = RecoveredState::compute_namespace_digest(&files_at_2);
    let valid_state = RecoveredState {
        superblock_magic_valid: true,
        mount_gen: 1,
        watermark_lsn: 2,
        committed_ops: vec![
            (1, wl.ops[0].0.clone(), wl.ops[0].1.clone()),
            (2, wl.ops[1].0.clone(), wl.ops[1].1.clone()),
        ],
        files: files_at_2,
        namespace_digest: valid_digest,
    };
    assert!(verify_crash_contract(wl, &valid_state, 2, &known_bytes).is_ok());

    // Planted-negative: non-contiguous LSN gap `(1, 3)` with length 2 MUST fail clause (f)!
    let mut gapped = valid_state.clone();
    gapped.committed_ops[1].0 = 3;
    assert!(matches!(
        verify_crash_contract(wl, &gapped, 2, &known_bytes),
        Err(FfsdError::OracleViolation(msg)) if msg.contains("clause(f)")
    ));

    // Planted-negative: mismatched committed op_id at LSN 2 MUST fail clause (f)!
    let mut wrong_op = valid_state.clone();
    wrong_op.committed_ops[1].1 = "forged-op".into();
    assert!(matches!(
        verify_crash_contract(wl, &wrong_op, 2, &known_bytes),
        Err(FfsdError::OracleViolation(msg)) if msg.contains("clause(f)")
    ));

    // Planted-negative: stale/tampered namespace_digest MUST fail clause (c)!
    let mut bad_digest = valid_state;
    bad_digest.namespace_digest = "blake3:deadbeef".into();
    assert!(matches!(
        verify_crash_contract(wl, &bad_digest, 2, &known_bytes),
        Err(FfsdError::OracleViolation(msg)) if msg.contains("clause(c)")
    ));
}

#[test]
fn fos_8het_dishonest_flush_same_device_replica_rejected_vs_independent_replica() {
    let (same_rejected, replica_recovered, replica_lsn) =
        run_dishonest_flush_replica_check().expect("replica check");
    assert!(
        same_rejected,
        "same-device replica must be refused durability credit"
    );
    assert!(
        replica_recovered,
        "independent-device replica must recover committed prefix"
    );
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
    assert_eq!(
        p_durable, p_base,
        "dishonest drop-flush left durable disk unchanged"
    );
    // Fresh disk open confirms `/crit.txt` is LOST on durable media!
    let p_reopen = Ext4Volume::open_file(&prim_path).expect("reopen prim");
    assert!(p_reopen.read_file("/crit.txt").is_err());

    let p_stream = p_srv
        .volume()
        .trace_recorder()
        .expect("rec")
        .stream()
        .clone();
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
        executed_cut_indices: None,
        executed_cuts: None,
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
    let s_stream = s_srv
        .volume()
        .trace_recorder()
        .expect("rec")
        .stream()
        .clone();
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
        executed_cut_indices: None,
        executed_cuts: None,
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
fn fos_3uj6m_1_crash_state_builder_unit_cases_sampling_and_journaled_control() {
    use depotd::blake3_hex;
    use ffsd::crash_states::{
        CrashStateKind, DEFAULT_SAMPLE_SIZE, EXHAUSTIVE_WRITE_LIMIT, INNER_SECTOR_BOUNDARIES,
        SECTOR_SIZE, build_crash_states_from_trace, run_tiny_journaled_control,
    };
    use ffsd::device::BLOCK_SIZE;
    use ffsd::recovery_binding::{
        BlockTraceEvent, ObservedBlockStream, PersistenceProfile, TraceEventKind,
    };
    use std::collections::BTreeSet;

    let make_blk = |fill: u8| -> [u8; BLOCK_SIZE] { [fill; BLOCK_SIZE] };
    let make_w = |seq: usize, lba: u64, blk: [u8; BLOCK_SIZE]| BlockTraceEvent {
        seq,
        kind: TraceEventKind::WriteBlock,
        lba: Some(lba),
        byte_len: BLOCK_SIZE,
        pre_block_digest: None,
        post_block_digest: Some(blake3_hex(&blk)),
        post_block_bytes: Some(blk.to_vec()),
        flushed_durably: false,
        sync_debt: 1,
        op_id: format!("op-{seq}"),
        client_id: "c1".into(),
        op_name: "write".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "unit-dev".into(),
        durable_prefix_digest: String::new(),
    };
    let make_f = |seq: usize| BlockTraceEvent {
        seq,
        kind: TraceEventKind::Flush,
        lba: None,
        byte_len: 0,
        pre_block_digest: None,
        post_block_digest: None,
        post_block_bytes: None,
        flushed_durably: true,
        sync_debt: 0,
        op_id: format!("fl-{seq}"),
        client_id: "c1".into(),
        op_name: "fsync".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "unit-dev".into(),
        durable_prefix_digest: String::new(),
    };

    let base = vec![0x00u8; 20 * BLOCK_SIZE];

    // 1. No write (empty trace and flush-only trace).
    let no_write = build_crash_states_from_trace(&base, &[], 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(no_write.groups.len(), 1);
    assert_eq!(no_write.total_subset_states, 1);
    assert_eq!(no_write.total_torn_states, 0);
    assert_eq!(no_write.groups[0].subset_states[0].bytes, base);
    assert!(!no_write.any_sampled);

    let flush_only =
        build_crash_states_from_trace(&base, &[make_f(1)], 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(flush_only.groups.len(), 1);
    assert_eq!(flush_only.total_subset_states, 1);
    assert_eq!(flush_only.total_torn_states, 0);

    // 2. One pending write -> 2 subset states + 14 torn states (7 boundaries x {none, all}).
    let b1 = make_blk(0x11);
    let one_evs = vec![make_w(1, 0, b1), make_f(2)];
    let one = build_crash_states_from_trace(&base, &one_evs, 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(one.groups.len(), 1);
    assert_eq!(one.total_subset_states, 2);
    assert_eq!(one.total_torn_states, INNER_SECTOR_BOUNDARIES * 2);
    assert_eq!(
        one.groups[0].subset_states[0].bytes[0..BLOCK_SIZE],
        [0x00; BLOCK_SIZE]
    );
    assert_eq!(one.groups[0].subset_states[1].bytes[0..BLOCK_SIZE], b1);
    for ts in &one.groups[0].torn_states {
        if let CrashStateKind::TornSector { sectors_kept, .. } = ts.kind {
            let cut = sectors_kept * SECTOR_SIZE;
            assert!(ts.bytes[0..cut].iter().all(|&x| x == 0x11));
            assert!(ts.bytes[cut..BLOCK_SIZE].iter().all(|&x| x == 0x00));
        } else {
            panic!("expected TornSector");
        }
    }

    // 3. Three pending writes -> exact 8 states checked against a hand-written list, and every
    //    image reached by `materialize_durable_cut` is contained in the generated subset states!
    let wa = make_blk(0xAA);
    let wb = make_blk(0xBB);
    let wc = make_blk(0xCC);
    let three_evs = vec![
        make_w(1, 0, wa),
        make_w(2, 1, wb),
        make_w(3, 2, wc),
        make_f(4),
    ];
    let three = build_crash_states_from_trace(&base, &three_evs, 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(three.groups.len(), 1);
    assert_eq!(three.total_subset_states, 8);
    assert_eq!(three.total_torn_states, 3 * INNER_SECTOR_BOUNDARIES * 2);
    let expected_hand_triples: [(u8, u8, u8); 8] = [
        (0x00, 0x00, 0x00), // {}
        (0xAA, 0x00, 0x00), // {0}
        (0x00, 0xBB, 0x00), // {1}
        (0xAA, 0xBB, 0x00), // {0, 1}
        (0x00, 0x00, 0xCC), // {2}
        (0xAA, 0x00, 0xCC), // {0, 2}
        (0x00, 0xBB, 0xCC), // {1, 2}
        (0xAA, 0xBB, 0xCC), // {0, 1, 2}
    ];
    for (idx, &(e0, e1, e2)) in expected_hand_triples.iter().enumerate() {
        let st = &three.groups[0].subset_states[idx];
        assert_eq!(st.bytes[0], e0, "mask {idx} lba 0");
        assert_eq!(st.bytes[BLOCK_SIZE], e1, "mask {idx} lba 1");
        assert_eq!(st.bytes[2 * BLOCK_SIZE], e2, "mask {idx} lba 2");
    }
    let subset_digests: BTreeSet<String> = three.groups[0]
        .subset_states
        .iter()
        .map(|s| s.image_digest.clone())
        .collect();
    let zero_blk_digest = blake3_hex(&[0u8; BLOCK_SIZE]);
    let base_digest = blake3_hex(&base);
    let mut post3_img = base.clone();
    post3_img[0..BLOCK_SIZE].copy_from_slice(&wa);
    post3_img[BLOCK_SIZE..2 * BLOCK_SIZE].copy_from_slice(&wb);
    post3_img[2 * BLOCK_SIZE..3 * BLOCK_SIZE].copy_from_slice(&wc);
    let post3_digest = blake3_hex(&post3_img);
    let three_evs_bound: Vec<BlockTraceEvent> = three_evs
        .into_iter()
        .map(|mut ev| {
            if ev.kind == TraceEventKind::WriteBlock {
                ev.pre_block_digest = Some(zero_blk_digest.clone());
                ev.durable_prefix_digest = base_digest.clone();
            } else {
                ev.durable_prefix_digest = post3_digest.clone();
            }
            ev
        })
        .collect();
    let stream3 = ObservedBlockStream {
        source_revision: "unit".into(),
        engine: ffsd::recovery_binding::BackendEngine::ServedExt4Fs,
        format_id: "ext4-extent-4k-0xef53".into(),
        geometry_tag: "unit".into(),
        features: "unit".into(),
        transport: "unit".into(),
        embedding: ffsd::recovery_binding::EmbeddingKind::Hosted,
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "unit-dev".into(),
        persistence_profile: PersistenceProfile::HonestSyncAll,
        base_image_digest: base_digest,
        events: three_evs_bound,
        stream_digest: String::new(),
    };
    for cut_k in 0..=stream3.events.len() {
        let replay_bytes = stream3.materialize_durable_cut(&base, cut_k).unwrap();
        assert!(
            subset_digests.contains(&blake3_hex(&replay_bytes)),
            "durable cut {cut_k} must be reached by subset builder"
        );
    }

    // 4. Two flush groups: group 0 has 2 writes (4 subsets), group 1 starts from post-flush-0
    //    durable image and has 3 writes (8 subsets).
    let two_grp_evs = vec![
        make_w(1, 0, wa),
        make_w(2, 1, wb),
        make_f(3),
        make_w(4, 2, wc),
        make_w(5, 3, make_blk(0xDD)),
        make_w(6, 4, make_blk(0xEE)),
        make_f(7),
    ];
    let two_grp =
        build_crash_states_from_trace(&base, &two_grp_evs, 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(two_grp.groups.len(), 2);
    assert_eq!(two_grp.groups[0].subset_states.len(), 4);
    assert_eq!(two_grp.groups[1].subset_states.len(), 8);
    // Group 1 empty subset MUST already contain group 0's flushed writes (0xAA and 0xBB)!
    assert_eq!(two_grp.groups[1].subset_states[0].bytes[0], 0xAA);
    assert_eq!(two_grp.groups[1].subset_states[0].bytes[BLOCK_SIZE], 0xBB);
    assert_eq!(
        two_grp.groups[1].subset_states[0].bytes[2 * BLOCK_SIZE],
        0x00
    );

    // 5. Same block written twice in one group: preserves intermediate write `B1` at mask 0b01
    //    and tears second write over both `base` (`none_other`) and `B1` (`all_other`)!
    let dup_evs = vec![make_w(1, 5, wa), make_w(2, 5, wb), make_f(3)];
    let dup = build_crash_states_from_trace(&base, &dup_evs, 42, DEFAULT_SAMPLE_SIZE).unwrap();
    assert_eq!(dup.groups[0].subset_states.len(), 4);
    let lba5_vals: Vec<u8> = dup.groups[0]
        .subset_states
        .iter()
        .map(|s| s.bytes[5 * BLOCK_SIZE])
        .collect();
    assert_eq!(lba5_vals, vec![0x00, 0xAA, 0xBB, 0xBB]);
    let w1_all_other_tear3 = dup.groups[0]
        .torn_states
        .iter()
        .find(|s| {
            matches!(
                s.kind,
                CrashStateKind::TornSector {
                    write_index: 1,
                    lba: 5,
                    sectors_kept: 3,
                    others_present: true
                }
            )
        })
        .expect("w1 tear3 all_other");
    let off5 = 5 * BLOCK_SIZE;
    assert!(
        w1_all_other_tear3.bytes[off5..off5 + 3 * SECTOR_SIZE]
            .iter()
            .all(|&b| b == 0xBB)
    );
    assert!(
        w1_all_other_tear3.bytes[off5 + 3 * SECTOR_SIZE..off5 + BLOCK_SIZE]
            .iter()
            .all(|&b| b == 0xAA)
    );

    // 6. Above the 12-write exhaustive limit -> sampled deterministically with seed and size!
    let mut big_evs = Vec::new();
    for i in 0..(EXHAUSTIVE_WRITE_LIMIT + 2) {
        big_evs.push(make_w(i + 1, i as u64, make_blk((0x30 + i) as u8)));
    }
    big_evs.push(make_f(EXHAUSTIVE_WRITE_LIMIT + 3));
    let sampled_a = build_crash_states_from_trace(&base, &big_evs, 0xCAFE_1234, 64).unwrap();
    let sampled_b = build_crash_states_from_trace(&base, &big_evs, 0xCAFE_1234, 64).unwrap();
    assert!(sampled_a.any_sampled);
    assert!(sampled_a.groups[0].sampled);
    assert_eq!(sampled_a.groups[0].sample_seed, Some(0xCAFE_1234));
    assert_eq!(sampled_a.groups[0].sample_size, Some(64));
    assert_eq!(sampled_a.groups[0].subset_states.len(), 64);
    assert_eq!(
        sampled_a.groups[0].torn_states.len(),
        (EXHAUSTIVE_WRITE_LIMIT + 2) * INNER_SECTOR_BOUNDARIES * 2
    );
    assert_eq!(
        sampled_a, sampled_b,
        "sampled subsets must be deterministic"
    );

    // 7. Small non-ext4 journaled control: passes in every state with flush; fails with flush removed!
    let ctrl_ok = run_tiny_journaled_control(false).expect("control ok");
    assert_eq!(ctrl_ok.failed_subset_states, 0, "{ctrl_ok:?}");
    assert_eq!(ctrl_ok.failed_torn_states, 0, "{ctrl_ok:?}");
    assert!(ctrl_ok.subset_states_checked >= 8 && ctrl_ok.torn_states_checked >= 56);

    let ctrl_mut = run_tiny_journaled_control(true).expect("control mutated");
    assert!(
        ctrl_mut.failed_subset_states + ctrl_mut.failed_torn_states > 0,
        "removing commit flush MUST fail at least one crash state: {ctrl_mut:?}"
    );

    verify_crash_state_builder_and_tiny_journal_hardening();
}

fn verify_crash_state_builder_and_tiny_journal_hardening() {
    use depotd::blake3_hex;
    use ffsd::crash_states::{
        CrashStateKind, DEFAULT_SAMPLE_SIZE, EXHAUSTIVE_WRITE_LIMIT,
        build_crash_states_from_trace, recover_tiny_journaled_copy,
    };
    use ffsd::device::BLOCK_SIZE;
    use ffsd::recovery_binding::{BlockTraceEvent, TraceEventKind};
    use std::collections::BTreeSet;

    let make_w = |seq: usize, lba: u64, blk: [u8; BLOCK_SIZE]| BlockTraceEvent {
        seq,
        kind: TraceEventKind::WriteBlock,
        lba: Some(lba),
        byte_len: BLOCK_SIZE,
        pre_block_digest: None,
        post_block_digest: Some(blake3_hex(&blk)),
        post_block_bytes: Some(blk.to_vec()),
        flushed_durably: false,
        sync_debt: 1,
        op_id: format!("op-{seq}"),
        client_id: "c1".into(),
        op_name: "write".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "unit-dev".into(),
        durable_prefix_digest: String::new(),
    };
    let make_f = |seq: usize| BlockTraceEvent {
        seq,
        kind: TraceEventKind::Flush,
        lba: None,
        byte_len: 0,
        pre_block_digest: None,
        post_block_digest: None,
        post_block_bytes: None,
        flushed_durably: true,
        sync_debt: 0,
        op_id: format!("fl-{seq}"),
        client_id: "c1".into(),
        op_name: "fsync".into(),
        mount_gen: 1,
        owner_pid: 1,
        block_owner_device_id: "unit-dev".into(),
        durable_prefix_digest: String::new(),
    };

    let base = vec![0x00u8; 70 * BLOCK_SIZE];

    // 1. Out-of-bounds u64::MAX LBA fails closed with OutOfBounds.
    let oob_evs = vec![make_w(1, u64::MAX, [0x11; BLOCK_SIZE]), make_f(2)];
    assert!(matches!(
        build_crash_states_from_trace(&base, &oob_evs, 1, DEFAULT_SAMPLE_SIZE),
        Err(FfsdError::OutOfBounds(u64::MAX))
    ));

    // 2. Tampered post_block_digest fails closed.
    let mut bad_dig = make_w(1, 0, [0x22; BLOCK_SIZE]);
    bad_dig.post_block_digest = Some(blake3_hex(&[0x33; BLOCK_SIZE]));
    assert!(matches!(
        build_crash_states_from_trace(&base, &[bad_dig, make_f(2)], 1, DEFAULT_SAMPLE_SIZE),
        Err(FfsdError::Io(_))
    ));

    // 3. Mismatched byte_len fails closed.
    let mut bad_len = make_w(1, 0, [0x22; BLOCK_SIZE]);
    bad_len.byte_len = BLOCK_SIZE - 1;
    assert!(matches!(
        build_crash_states_from_trace(&base, &[bad_len, make_f(2)], 1, DEFAULT_SAMPLE_SIZE),
        Err(FfsdError::Io(_))
    ));

    // 4. Non-monotonic trace sequence fails closed.
    let non_mono = vec![
        make_w(2, 0, [0x11; BLOCK_SIZE]),
        make_w(2, 1, [0x22; BLOCK_SIZE]),
    ];
    assert!(matches!(
        build_crash_states_from_trace(&base, &non_mono, 1, DEFAULT_SAMPLE_SIZE),
        Err(FfsdError::Io(_))
    ));

    // 5. Sampled group with m > 64 writes sets mask == 0 on every subset (no bit truncation collision).
    let mut wide_evs = Vec::new();
    for i in 0..66usize {
        wide_evs.push(make_w(i + 1, i as u64, [(0x40 + i) as u8; BLOCK_SIZE]));
    }
    wide_evs.push(make_f(67));
    let wide = build_crash_states_from_trace(&base, &wide_evs, 0xBEEF, 16).unwrap();
    assert!(wide.any_sampled);
    assert_eq!(wide.groups[0].subset_states.len(), 16);
    let mut seen_sets = BTreeSet::new();
    for st in &wide.groups[0].subset_states {
        assert!(matches!(st.kind, CrashStateKind::Subset { .. }));
        if let CrashStateKind::Subset { mask, write_indices } = &st.kind {
            assert_eq!(*mask, 0, "m > 64 sampled subset must report mask=0");
            assert!(seen_sets.insert(write_indices.clone()));
        }
    }

    // 6. Clamped sample_size == 0 reports effective sample_size == 2 consistently.
    let mut clamp_evs = Vec::new();
    for i in 0..(EXHAUSTIVE_WRITE_LIMIT + 1) {
        clamp_evs.push(make_w(i + 1, i as u64, [(0x10 + i) as u8; BLOCK_SIZE]));
    }
    clamp_evs.push(make_f(EXHAUSTIVE_WRITE_LIMIT + 2));
    let clamped = build_crash_states_from_trace(&base, &clamp_evs, 99, 0).unwrap();
    assert_eq!(clamped.sample_size, 2);
    assert_eq!(clamped.groups[0].sample_size, Some(2));
    assert_eq!(clamped.groups[0].subset_states.len(), 2);

    // 7. Tiny journal recovery hardening: no stale-journal rollback, mismatched-seq or zero-seq ignored,
    //    while torn home still replays valid committed journal.
    let enc_home = |seq: u64, val: &[u8]| -> [u8; BLOCK_SIZE] {
        let mut blk = [0u8; BLOCK_SIZE];
        blk[0..8].copy_from_slice(b"TINYHOME");
        blk[8..16].copy_from_slice(&seq.to_le_bytes());
        blk[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
        blk[20..20 + val.len()].copy_from_slice(val);
        let d = blake3_hex(&blk[..BLOCK_SIZE - 64]);
        let hex = d.strip_prefix("blake3:").unwrap_or(&d).as_bytes();
        blk[BLOCK_SIZE - 64..BLOCK_SIZE].copy_from_slice(&hex[..64]);
        blk
    };
    let enc_jdat = |seq: u64, val: &[u8]| -> [u8; BLOCK_SIZE] {
        let mut blk = [0u8; BLOCK_SIZE];
        blk[0..8].copy_from_slice(b"TINYJDAT");
        blk[8..16].copy_from_slice(&seq.to_le_bytes());
        blk[16..20].copy_from_slice(&(val.len() as u32).to_le_bytes());
        blk[20..20 + val.len()].copy_from_slice(val);
        blk
    };
    let enc_jcmt = |seq: u64, committed: bool, jdat: &[u8; BLOCK_SIZE]| -> [u8; BLOCK_SIZE] {
        let mut blk = [0u8; BLOCK_SIZE];
        blk[0..8].copy_from_slice(b"TINYJCMT");
        blk[8..16].copy_from_slice(&seq.to_le_bytes());
        blk[16] = u8::from(committed);
        let dd = blake3_hex(jdat);
        let dhex = dd.strip_prefix("blake3:").unwrap_or(&dd).as_bytes();
        blk[24..88].copy_from_slice(&dhex[..64]);
        let cd = blake3_hex(&blk[..BLOCK_SIZE - 64]);
        let chex = cd.strip_prefix("blake3:").unwrap_or(&cd).as_bytes();
        blk[BLOCK_SIZE - 64..BLOCK_SIZE].copy_from_slice(&chex[..64]);
        blk
    };
    let pack = |home: [u8; BLOCK_SIZE], jdat: [u8; BLOCK_SIZE], jcmt: [u8; BLOCK_SIZE]| -> Vec<u8> {
        let mut img = vec![0u8; 4 * BLOCK_SIZE];
        img[0..BLOCK_SIZE].copy_from_slice(&home);
        img[BLOCK_SIZE..2 * BLOCK_SIZE].copy_from_slice(&jdat);
        img[2 * BLOCK_SIZE..3 * BLOCK_SIZE].copy_from_slice(&jcmt);
        img
    };

    let home_v3 = enc_home(3, b"HOME-V3");
    let jdat_v2 = enc_jdat(2, b"OLD-V2");
    let jcmt_v2 = enc_jcmt(2, true, &jdat_v2);
    // Stale journal seq=2 MUST NOT overwrite newer intact home seq=3!
    assert_eq!(
        recover_tiny_journaled_copy(&pack(home_v3, jdat_v2, jcmt_v2)).unwrap(),
        (3, b"HOME-V3".to_vec())
    );
    // Torn/corrupt home DOES replay valid committed journal seq=2.
    let mut torn_home = home_v3;
    torn_home[0] ^= 0xFF;
    assert_eq!(
        recover_tiny_journaled_copy(&pack(torn_home, jdat_v2, jcmt_v2)).unwrap(),
        (2, b"OLD-V2".to_vec())
    );
    // Mismatched jcmt_seq != jdat_seq MUST NOT be replayed over intact home.
    let home_v1 = enc_home(1, b"HOME-V1");
    let jcmt_mismatch = enc_jcmt(5, true, &jdat_v2);
    assert_eq!(
        recover_tiny_journaled_copy(&pack(home_v1, jdat_v2, jcmt_mismatch)).unwrap(),
        (1, b"HOME-V1".to_vec())
    );
    // Zero-seq journal MUST NOT be replayed.
    let jdat_zero = enc_jdat(0, b"ZERO");
    let jcmt_zero = enc_jcmt(0, true, &jdat_zero);
    assert_eq!(
        recover_tiny_journaled_copy(&pack(home_v1, jdat_zero, jcmt_zero)).unwrap(),
        (1, b"HOME-V1".to_vec())
    );
}

#[test]
fn fos_vt0q_integrated_campaign_and_python_e2e_harness() {
    let r1 = run_sto10_integrated().expect("run 1");
    let r2 = run_sto10_integrated().expect("run 2");
    assert!(r1.contains("\"all_passed\":true"), "r1: {r1}");
    assert_eq!(
        r1, r2,
        "crash campaign must be deterministic across clean fixtures"
    );

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let repo_root = {
        let env_root = std::env::var("FOS_REPO_ROOT").ok().map(PathBuf::from);
        let manifest_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(3)
            .expect("repo root")
            .to_path_buf();
        if let Some(r) = env_root.filter(|p| p.join("scripts/test_sto10_e2e.py").is_file()) {
            r
        } else if manifest_root.join("scripts/test_sto10_e2e.py").is_file() {
            manifest_root
        } else {
            let mut cur = std::env::current_dir().expect("cwd");
            loop {
                if cur.join("scripts/test_sto10_e2e.py").is_file() {
                    break cur;
                }
                if !cur.pop() {
                    break manifest_root;
                }
            }
        }
    };
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sto10_e2e.py"))
        .arg("--bin")
        .arg(bin)
        .output()
        .expect("run scripts/test_sto10_e2e.py");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    // `fos-3uj6m.1`: Until ffsd publishes one ext4 change as a unit (`fos-mhng`, `fos-ea7s`,
    // `UCR-37`), `test_sto10_e2e.py` MUST report the real-ext4 mid-sync crash check as failing
    // (exit 1, `"result": "failed"`) while verifying all controls and binding checks pass.
    // Once single-unit publication lands, exit 0 + `"result": "passed"` is accepted too.
    assert!(
        out.status.code() == Some(0) || out.status.code() == Some(1),
        "test_sto10_e2e.py returned unexpected status {:?}:\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    assert!(
        stdout.contains("\"controls_passed\": true")
            && stdout.contains("\"served_binding_passed\": true")
            && stdout.contains("\"state_builder_unit_tests_passed\": true")
            && stdout.contains("\"real_ext4_journaled_control_available\": false"),
        "test_sto10_e2e.py missing required control/binding assertions:\nstdout:\n{stdout}\nstderr:\n{stderr}"
    );
    if out.status.code() == Some(1) {
        assert!(
            stdout.contains("\"result\": \"failed\"")
                && stdout.contains("\"fos-mhng\"")
                && stdout.contains("\"fos-ea7s\""),
            "failing test_sto10_e2e.py must honestly report result=failed and name repair owners:\n{stdout}"
        );
    } else {
        assert!(stdout.contains("\"result\": \"passed\""), "{stdout}");
    }
}

/// Independent read-only ext4 tree reader backed by FrankenFS (`ffs-core`), sharing no code
/// with `ffsd::ext4_fs`. Opens a crash-cut image in memory and walks every reachable directory
/// and regular file from root inode 2.
fn read_ext4_tree_with_ffs_core(
    image: Vec<u8>,
) -> Result<std::collections::BTreeMap<String, Vec<u8>>, String> {
    use asupersync::Budget;
    use asupersync::runtime::RuntimeBuilder;
    use ffs_block::ByteDevice;
    use ffs_core::{FileType, OpenFs, OpenOptions};
    use ffs_error::FfsError;
    use ffs_types::{ByteOffset, InodeNumber};
    use std::collections::BTreeMap;

    struct ReadOnlyMemDevice(Vec<u8>);

    impl ByteDevice for ReadOnlyMemDevice {
        fn len_bytes(&self) -> u64 {
            self.0.len() as u64
        }

        fn read_exact_at(
            &self,
            _cx: &asupersync::Cx,
            offset: ByteOffset,
            buf: &mut [u8],
        ) -> ffs_error::Result<()> {
            let start = usize::try_from(offset.0)
                .map_err(|_| FfsError::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
            let end = start
                .checked_add(buf.len())
                .ok_or_else(|| FfsError::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
            let slice = self
                .0
                .get(start..end)
                .ok_or_else(|| FfsError::Io(std::io::ErrorKind::UnexpectedEof.into()))?;
            buf.copy_from_slice(slice);
            Ok(())
        }

        fn write_all_at(
            &self,
            _cx: &asupersync::Cx,
            _offset: ByteOffset,
            _buf: &[u8],
        ) -> ffs_error::Result<()> {
            Err(FfsError::ReadOnly)
        }

        fn sync(&self, _cx: &asupersync::Cx) -> ffs_error::Result<()> {
            Ok(())
        }
    }

    let rt = RuntimeBuilder::current_thread()
        .build()
        .map_err(|e| format!("runtime: {e}"))?;
    let cx = rt.request_cx_with_budget(Budget::INFINITE);
    let fs = OpenFs::from_device(
        &cx,
        Box::new(ReadOnlyMemDevice(image)),
        &OpenOptions::default(),
    )
    .map_err(|e| format!("ffs-core open failed: {e}"))?;

    let mut files = BTreeMap::new();
    let mut dirs = vec![(InodeNumber(2), String::new())];
    while let Some((dir_ino, prefix)) = dirs.pop() {
        let mut offset = 0u64;
        loop {
            let page = fs
                .readdir(&cx, dir_ino, offset)
                .map_err(|e| format!("readdir `{prefix}` failed: {e}"))?;
            let Some(last) = page.last() else {
                break;
            };
            offset = last.offset;
            for entry in &page {
                let name = String::from_utf8(entry.name.clone())
                    .map_err(|_| format!("non-utf8 entry in `{prefix}`"))?;
                if name == "." || name == ".." {
                    continue;
                }
                let full_path = format!("{prefix}/{name}");
                let attr = fs.getattr(&cx, entry.ino).map_err(|e| {
                    format!("getattr `{full_path}` (ino {}) failed: {e}", entry.ino.0)
                })?;
                match attr.kind {
                    FileType::Directory => {
                        dirs.push((entry.ino, full_path));
                    }
                    FileType::RegularFile => {
                        let size = usize::try_from(attr.size)
                            .map_err(|_| format!("file `{full_path}` size overflows usize"))?;
                        let mut data = Vec::with_capacity(size);
                        while data.len() < size {
                            let want = u32::try_from((size - data.len()).min(1 << 20))
                                .map_err(|_| "chunk overflow".to_owned())?;
                            let part = fs
                                .read(&cx, entry.ino, data.len() as u64, want)
                                .map_err(|e| format!("read `{full_path}` failed: {e}"))?;
                            if part.is_empty() {
                                return Err(format!("short read on `{full_path}`"));
                            }
                            data.extend_from_slice(&part);
                        }
                        files.insert(full_path, data);
                    }
                    other => {
                        return Err(format!("unexpected file type {other:?} at `{full_path}`"));
                    }
                }
            }
        }
    }
    Ok(files)
}

fn attach_honest_trace_observer(vol: &mut ffsd::ext4_fs::Ext4Volume, tag: &str) {
    vol.attach_observer(
        "test-ordered-writes",
        "in-memory",
        ffsd::recovery_binding::EmbeddingKind::Simulated,
        ffsd::recovery_binding::PersistenceProfile::HonestSyncAll,
        format!("sim-{tag}"),
        1,
        None,
        true,
    )
    .expect("attach trace observer");
}

fn exhaustive_subsets_for_last_op(
    base_bytes: &[u8],
    vol: &ffsd::ext4_fs::Ext4Volume,
) -> ffsd::crash_states::TraceCrashStates {
    let stream = vol.trace_recorder().expect("observer attached").stream();
    let matrix = ffsd::crash_states::build_crash_states_from_trace(
        base_bytes,
        &stream.events,
        0x5701_0002,
        ffsd::crash_states::DEFAULT_SAMPLE_SIZE,
    )
    .expect("build exhaustive crash subsets");
    assert!(
        !matrix.any_sampled,
        "flush group exceeded exhaustive 2^m bound; test must enumerate every subset"
    );
    assert!(
        matrix.total_subset_states > 0,
        "expected non-empty subset crash states"
    );
    matrix
}

type Ext4WalkedTree = (
    std::collections::BTreeMap<String, Vec<String>>,
    std::collections::BTreeMap<String, Vec<u8>>,
);

fn walk_ext4_volume_tree(vol: &ffsd::ext4_fs::Ext4Volume) -> Result<Ext4WalkedTree, String> {
    use ffsd::ext4_fs::EntryKind;
    use std::collections::BTreeMap;

    let mut dirs: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut stack = vec!["/".to_owned()];
    while let Some(dir_path) = stack.pop() {
        let entries = vol
            .list_dir(&dir_path)
            .map_err(|e| format!("Ext4Volume::list_dir(`{dir_path}`) failed: {e}"))?;
        let mut names = Vec::with_capacity(entries.len());
        for entry in entries {
            names.push(entry.name.clone());
            let child_path = if dir_path == "/" {
                format!("/{}", entry.name)
            } else {
                format!("{dir_path}/{}", entry.name)
            };
            match entry.kind {
                EntryKind::Directory => stack.push(child_path),
                EntryKind::File => {
                    let bytes = vol.read_file(&child_path).map_err(|e| {
                        format!("Ext4Volume::read_file(`{child_path}`) failed: {e}")
                    })?;
                    files.insert(child_path, bytes);
                }
                other => {
                    return Err(format!("unexpected entry kind {other:?} at `{child_path}`"));
                }
            }
        }
        dirs.insert(dir_path, names);
    }
    Ok((dirs, files))
}

#[derive(Default, Debug, Clone, Copy)]
struct MatrixCounts {
    served: usize,
    refused: usize,
}

fn find_e2fsck_bin() -> &'static str {
    for cand in ["/sbin/e2fsck", "/usr/sbin/e2fsck", "e2fsck"] {
        if Command::new(cand).arg("-V").output().is_ok() {
            return cand;
        }
    }
    panic!("e2fsck not found on test host; refused-cut repair verification cannot run");
}

fn repair_refused_cut_with_e2fsck(
    st_bytes: &[u8],
    context: &str,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_E2FSCK_TMP: AtomicU64 = AtomicU64::new(1);
    let seq = NEXT_E2FSCK_TMP.fetch_add(1, Ordering::Relaxed);
    let tmp_path = PathBuf::from(format!(
        "/tmp/fos-sto10-e2fsck-{}-{seq}.ext4",
        std::process::id()
    ));
    struct CleanTmp(PathBuf);
    impl Drop for CleanTmp {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = CleanTmp(tmp_path.clone());
    std::fs::write(&tmp_path, st_bytes)
        .unwrap_or_else(|e| panic!("{context}: failed writing e2fsck copy: {e}"));

    let e2fsck = find_e2fsck_bin();
    let out = Command::new(e2fsck)
        .args(["-f", "-y"])
        .arg(&tmp_path)
        .output()
        .unwrap_or_else(|e| panic!("{context}: failed running {e2fsck} -fy: {e}"));
    let code = out.status.code().unwrap_or(-1);
    assert!(
        matches!(code, 0..=2),
        "{context}: {e2fsck} -fy failed with exit {code}:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    let repaired_bytes = std::fs::read(&tmp_path)
        .unwrap_or_else(|e| panic!("{context}: failed reading repaired copy: {e}"));
    read_ext4_tree_with_ffs_core(repaired_bytes)
        .unwrap_or_else(|e| panic!("{context}: repaired copy unreadable by ffs-core: {e}"))
}

/// Enforce "refused or right, never wrong" on a crash-cut image:
/// - If `Ext4Volume::open_bytes_for_write` accepts the cut (passes `fsck_validate`), read every
///   directory and file through both `ffs-core` and `Ext4Volume`, write one more 1-block file
///   into `/`, and re-read everything to prove the follow-up write harms no live file or dir.
/// - If `Ext4Volume::open_bytes_for_write` refuses the cut, require the error to advise `e2fsck`,
///   run `e2fsck -fy` on a copy, and return the repaired tree so the caller verifies no previously
///   acknowledged file was lost or corrupted.
fn verify_cut_readable_and_survives_follow_up_write(
    st_bytes: &[u8],
    context: &str,
    counts: &mut MatrixCounts,
) -> std::collections::BTreeMap<String, Vec<u8>> {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::Ext4Volume;

    let mut cut = match Ext4Volume::open_bytes_for_write(st_bytes) {
        Ok(vol) => {
            counts.served += 1;
            vol
        }
        Err(err) => {
            counts.refused += 1;
            let msg = err.to_string();
            assert!(
                msg.contains("e2fsck"),
                "{context}: writer refusal must advise running e2fsck on a copy, got: {msg}"
            );
            return repair_refused_cut_with_e2fsck(st_bytes, context);
        }
    };

    let ffs_before = read_ext4_tree_with_ffs_core(st_bytes.to_vec())
        .unwrap_or_else(|e| panic!("{context}: served cut unreadable by ffs-core: {e}"));
    let (dirs_before, vol_files_before) = walk_ext4_volume_tree(&cut).unwrap_or_else(|e| {
        panic!("{context}: Ext4Volume walk before follow-up write failed: {e}")
    });
    assert_eq!(
        vol_files_before, ffs_before,
        "{context}: Ext4Volume and ffs-core disagree before follow-up write"
    );

    let probe_path = "/__after_cut_probe.bin";
    let probe_bytes = vec![0xE5u8; BLOCK_SIZE];
    cut.write_file(probe_path, &probe_bytes)
        .unwrap_or_else(|e| panic!("{context}: follow-up write `{probe_path}` failed: {e}"));
    assert!(
        cut.fsck_validate()
            .unwrap_or_else(|e| panic!("{context}: fsck after follow-up write failed: {e}"))
            .valid
    );

    let (dirs_after, vol_files_after) = walk_ext4_volume_tree(&cut)
        .unwrap_or_else(|e| panic!("{context}: Ext4Volume walk after follow-up write failed: {e}"));
    let ffs_after = read_ext4_tree_with_ffs_core(cut.to_bytes())
        .unwrap_or_else(|e| panic!("{context}: ffs-core walk after follow-up write failed: {e}"));
    assert_eq!(
        vol_files_after, ffs_after,
        "{context}: Ext4Volume and ffs-core disagree after follow-up write"
    );

    assert_eq!(
        ffs_after.get(probe_path),
        Some(&probe_bytes),
        "{context}: follow-up probe file content corrupted"
    );
    for (dir_path, expected_names) in &dirs_before {
        let got_names = dirs_after.get(dir_path).unwrap_or_else(|| {
            panic!("{context}: directory `{dir_path}` vanished after follow-up write")
        });
        for name in expected_names {
            assert!(
                got_names.contains(name),
                "{context}: directory `{dir_path}` lost entry `{name}` after follow-up write (double-allocated dir block)"
            );
        }
    }
    for (file_path, expected_bytes) in &ffs_before {
        let got_bytes = ffs_after.get(file_path).unwrap_or_else(|| {
            panic!("{context}: file `{file_path}` vanished after follow-up write")
        });
        assert_eq!(
            got_bytes, expected_bytes,
            "{context}: follow-up write clobbered live file `{file_path}` (double allocation)"
        );
    }

    ffs_before
}

#[test]
fn fos_7tr81_non_journaled_create_and_overwrite_every_subset_is_readable() {
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "ORDCR").expect("format");
    vol.mkdir("/dir").expect("mkdir /dir");
    let keep_data = b"keep-intact-across-cuts\n".to_vec();
    vol.write_file("/dir/keep.txt", &keep_data)
        .expect("seed keep");

    // 1. Create a multi-block (6,000-byte) new file and check EVERY subset between ANY two flushes.
    let new_data: Vec<u8> = (0..6000u32).map(|i| ((i * 29 + 3) & 0xFF) as u8).collect();
    let base_before_create = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "create");
    vol.set_active_op("op-create".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/dir/new.txt", &new_data)
        .expect("create new.txt");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post-create fsck").valid);

    let create_matrix = exhaustive_subsets_for_last_op(&base_before_create, &vol);
    let mut create_counts = MatrixCounts::default();
    let mut saw_absent = false;
    let mut saw_present = false;
    for grp in &create_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("create group {} kind {:?}", grp.group_index, st.kind),
                &mut create_counts,
            );
            assert_eq!(files.get("/dir/keep.txt"), Some(&keep_data));
            match files.get("/dir/new.txt") {
                None => saw_absent = true,
                Some(got) => {
                    assert_eq!(
                        got, &new_data,
                        "create group {} kind {:?} exposed partial/corrupt bytes",
                        grp.group_index, st.kind
                    );
                    saw_present = true;
                }
            }
        }
    }
    eprintln!(
        "sto10 matrix op=write_file_create: served={} refused={}",
        create_counts.served, create_counts.refused
    );
    assert!(
        create_counts.served > 0 && create_counts.refused > 0,
        "create counts: {create_counts:?}"
    );
    assert!(
        saw_absent && saw_present,
        "create must transition from absent to complete new"
    );
    assert!(
        create_matrix.groups.len() >= 2,
        "create must flush data+inode ahead of directory link"
    );

    // 2. Overwrite `/dir/new.txt` with a distinct 2-block payload and check EVERY subset.
    let v2_data: Vec<u8> = (0..6000u32).map(|i| ((i * 41 + 17) & 0xFF) as u8).collect();
    let base_before_ow = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "overwrite");
    vol.set_active_op("op-overwrite".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/dir/new.txt", &v2_data)
        .expect("overwrite new.txt");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post-overwrite fsck").valid);

    let ow_matrix = exhaustive_subsets_for_last_op(&base_before_ow, &vol);
    let mut ow_counts = MatrixCounts::default();
    let mut saw_v1 = false;
    let mut saw_v2 = false;
    for grp in &ow_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("overwrite group {} kind {:?}", grp.group_index, st.kind),
                &mut ow_counts,
            );
            assert_eq!(files.get("/dir/keep.txt"), Some(&keep_data));
            let got = files
                .get("/dir/new.txt")
                .expect("overwritten file must never disappear");
            if got == &new_data {
                saw_v1 = true;
            } else if got == &v2_data {
                saw_v2 = true;
            } else {
                panic!(
                    "overwrite group {} kind {:?} exposed mixed/zeroed bytes (len={})",
                    grp.group_index,
                    st.kind,
                    got.len()
                );
            }
        }
    }
    eprintln!(
        "sto10 matrix op=write_file_overwrite: served={} refused={}",
        ow_counts.served, ow_counts.refused
    );
    assert!(
        ow_counts.served > 0 && ow_counts.refused > 0,
        "overwrite counts: {ow_counts:?}"
    );
    assert!(
        saw_v1 && saw_v2,
        "overwrite must transition cleanly from v1 to v2"
    );
    assert!(
        ow_matrix.groups.len() >= 3,
        "overwrite must flush new blocks, then inode switch, then old-block scrub"
    );
}

#[test]
fn fos_7tr81_non_journaled_rename_over_existing_every_subset_preserves_name_and_content() {
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "ORDRENOW").expect("format");
    vol.mkdir("/d1").expect("mkdir /d1");
    vol.mkdir("/d2").expect("mkdir /d2");
    let keep_data = b"keep-unrelated\n".to_vec();
    let src_data: Vec<u8> = (0..5000u32).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
    let old_dst_data: Vec<u8> = (0..5000u32).map(|i| ((i * 7 + 99) & 0xFF) as u8).collect();
    vol.write_file("/d2/keep.txt", &keep_data).expect("keep");

    // (a) Same-directory rename over an existing file.
    vol.write_file("/d1/src.txt", &src_data).expect("src");
    vol.write_file("/d1/dst.txt", &old_dst_data).expect("dst");
    let base_same = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "ren-over-same");
    vol.set_active_op("op-ren-same".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/src.txt", "/d1/dst.txt")
        .expect("same-dir rename over existing");
    vol.clear_active_op();
    assert!(
        vol.fsck_validate()
            .expect("post same-dir rename fsck")
            .valid
    );

    let same_matrix = exhaustive_subsets_for_last_op(&base_same, &vol);
    let mut same_counts = MatrixCounts::default();
    for grp in &same_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "same-dir rename-over group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut same_counts,
            );
            assert_eq!(files.get("/d2/keep.txt"), Some(&keep_data));
            let has_src = files.get("/d1/src.txt");
            let has_dst = files.get("/d1/dst.txt");
            assert!(
                has_src.is_some() || has_dst.is_some(),
                "same-dir rename-over lost both names at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
            if let Some(s) = has_src {
                assert_eq!(s, &src_data, "src corrupted");
            }
            let d = has_dst.expect("destination must stay present with old or new content");
            assert!(
                d == &old_dst_data || d == &src_data,
                "same-dir rename-over dst corrupted at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
        }
    }
    eprintln!(
        "sto10 matrix op=rename_over_same_dir: served={} refused={}",
        same_counts.served, same_counts.refused
    );
    assert!(
        same_counts.served > 0 && same_counts.refused > 0,
        "same-dir rename-over counts: {same_counts:?}"
    );
    assert!(
        same_matrix.groups.len() >= 2,
        "rename over existing must flush directory swap ahead of reclaiming old dst"
    );

    // (b) Cross-directory rename over an existing file.
    let src2_data: Vec<u8> = (0..5000u32).map(|i| ((i * 19 + 11) & 0xFF) as u8).collect();
    let old_dst2_data: Vec<u8> = (0..5000u32).map(|i| ((i * 23 + 71) & 0xFF) as u8).collect();
    vol.write_file("/d1/src2.txt", &src2_data).expect("src2");
    vol.write_file("/d2/dst2.txt", &old_dst2_data)
        .expect("dst2");
    let base_cross = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "ren-over-cross");
    vol.set_active_op("op-ren-cross".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/src2.txt", "/d2/dst2.txt")
        .expect("cross-dir rename over existing");
    vol.clear_active_op();
    assert!(
        vol.fsck_validate()
            .expect("post cross-dir rename-over fsck")
            .valid
    );

    let cross_matrix = exhaustive_subsets_for_last_op(&base_cross, &vol);
    let mut cross_counts = MatrixCounts::default();
    for grp in &cross_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "cross-dir rename-over group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut cross_counts,
            );
            assert_eq!(files.get("/d2/keep.txt"), Some(&keep_data));
            let has_src = files.get("/d1/src2.txt");
            let has_dst = files.get("/d2/dst2.txt");
            assert!(
                has_src.is_some() || has_dst.is_some(),
                "cross-dir rename-over lost both names at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
            if let Some(s) = has_src {
                assert_eq!(s, &src2_data, "src2 corrupted");
            }
            let d = has_dst.expect("cross-dir dst2 must stay present with old or new content");
            assert!(
                d == &old_dst2_data || d == &src2_data,
                "cross-dir rename-over dst2 corrupted at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
        }
    }
    eprintln!(
        "sto10 matrix op=rename_over_cross_dir: served={} refused={}",
        cross_counts.served, cross_counts.refused
    );
    assert!(
        cross_counts.served > 0 && cross_counts.refused > 0,
        "cross-dir rename-over counts: {cross_counts:?}"
    );
    assert!(
        cross_matrix.groups.len() >= 4,
        "cross-dir rename over existing must flush link bump, dst retarget, src unlink, reclaim"
    );
    let final_files = read_ext4_tree_with_ffs_core(vol.to_bytes()).expect("final ffs-core read");
    assert!(!final_files.contains_key("/d1/src2.txt"));
    assert_eq!(final_files.get("/d2/dst2.txt"), Some(&src2_data));
}

#[test]
fn fos_7tr81_non_journaled_rename_between_dirs_every_subset_keeps_at_least_one_name() {
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "ORDXDIR").expect("format");
    vol.mkdir("/d1").expect("mkdir /d1");
    vol.mkdir("/d2").expect("mkdir /d2");
    let keep_data = b"stay-put\n".to_vec();
    let move_data: Vec<u8> = (0..5500u32).map(|i| ((i * 37 + 1) & 0xFF) as u8).collect();
    vol.write_file("/d2/keep.txt", &keep_data).expect("keep");
    vol.write_file("/d1/moving.txt", &move_data)
        .expect("moving");

    // (a) Cross-directory rename into an existing destination directory block.
    let base_before = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "xdir-rename");
    vol.set_active_op("op-xdir".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/moving.txt", "/d2/moved.txt")
        .expect("cross-dir rename");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post xdir fsck").valid);

    let matrix = exhaustive_subsets_for_last_op(&base_before, &vol);
    let mut xdir_counts = MatrixCounts::default();
    let mut saw_only_old = false;
    let mut saw_only_new = false;
    for grp in &matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "cross-dir rename group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut xdir_counts,
            );
            assert_eq!(files.get("/d2/keep.txt"), Some(&keep_data));
            let old_opt = files.get("/d1/moving.txt");
            let new_opt = files.get("/d2/moved.txt");
            assert!(
                old_opt.is_some() || new_opt.is_some(),
                "cross-dir rename lost BOTH names at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
            if let Some(b) = old_opt {
                assert_eq!(b, &move_data, "old name bytes mismatch");
            }
            if let Some(b) = new_opt {
                assert_eq!(b, &move_data, "new name bytes mismatch");
            }
            if old_opt.is_some() && new_opt.is_none() {
                saw_only_old = true;
            }
            if old_opt.is_none() && new_opt.is_some() {
                saw_only_new = true;
            }
        }
    }
    eprintln!(
        "sto10 matrix op=rename_cross_dir: served={} refused={}",
        xdir_counts.served, xdir_counts.refused
    );
    assert!(
        xdir_counts.served > 0 && xdir_counts.refused > 0,
        "cross-dir rename counts: {xdir_counts:?}"
    );
    assert!(saw_only_old && saw_only_new);
    assert!(
        matrix.groups.len() >= 4,
        "cross-dir rename must separate link bump, dst link, src unlink, and final counter flush"
    );

    // (b) Cross-directory rename that must grow a second directory block in `/d2`.
    for idx in 0..15usize {
        let filler = format!("/d2/{idx:02}_{}", "f".repeat(249));
        vol.write_file(&filler, b"").expect("fill /d2 block 0");
    }
    let grow_data = b"cross-dir-grow-payload\n".to_vec();
    let grow_dst = format!("/d2/{}", "g".repeat(250));
    vol.write_file("/d1/grow_src.txt", &grow_data)
        .expect("grow_src");
    let base_grow = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "xdir-grow");
    vol.set_active_op("op-xdir-grow".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/grow_src.txt", &grow_dst)
        .expect("cross-dir rename growing dst");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post xdir grow fsck").valid);

    let grow_matrix = exhaustive_subsets_for_last_op(&base_grow, &vol);
    let mut grow_counts = MatrixCounts::default();
    for grp in &grow_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "cross-dir grow rename group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut grow_counts,
            );
            let old_opt = files.get("/d1/grow_src.txt");
            let new_opt = files.get(&grow_dst);
            assert!(
                old_opt.is_some() || new_opt.is_some(),
                "cross-dir grow rename lost BOTH names at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
            if let Some(b) = old_opt {
                assert_eq!(b, &grow_data);
            }
            if let Some(b) = new_opt {
                assert_eq!(b, &grow_data);
            }
        }
    }
    eprintln!(
        "sto10 matrix op=rename_cross_dir_grow: served={} refused={}",
        grow_counts.served, grow_counts.refused
    );
    assert!(
        grow_counts.served > 0 && grow_counts.refused > 0,
        "cross-dir grow counts: {grow_counts:?}"
    );

    // (c) Cross-parent directory rename: keeps a surviving directory name across all cuts;
    //     mid-move cuts with intermediate `..` or parent link counts are refused for writing
    //     until repaired with `e2fsck -fy`, which recovers the moved directory and its file.
    let mut dvol = Ext4Volume::format_memory(64, "XDIRMV").expect("format");
    dvol.mkdir("/d1").expect("mkdir /d1");
    dvol.mkdir("/d2").expect("mkdir /d2");
    dvol.mkdir("/d1/sub").expect("mkdir /d1/sub");
    let note_data = b"nested-child-survives-dir-move\n".to_vec();
    dvol.write_file("/d1/sub/note.txt", &note_data)
        .expect("seed note");
    let base_dir_mv = dvol.to_bytes();
    attach_honest_trace_observer(&mut dvol, "xdir-dir-mv");
    dvol.set_active_op("op-dir-mv".into(), "c1".into(), "mv".into(), 1);
    dvol.rename("/d1/sub", "/d2/sub")
        .expect("cross-parent dir rename");
    dvol.clear_active_op();
    assert!(dvol.fsck_validate().expect("post dir-mv fsck").valid);

    let dir_mv_matrix = exhaustive_subsets_for_last_op(&base_dir_mv, &dvol);
    let mut dir_mv_counts = MatrixCounts::default();
    for grp in &dir_mv_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "cross-parent dir rename group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut dir_mv_counts,
            );
            let old_note = files.get("/d1/sub/note.txt");
            let new_note = files.get("/d2/sub/note.txt");
            assert!(
                old_note.is_some() || new_note.is_some(),
                "cross-parent dir rename lost child file at group {} kind {:?}",
                grp.group_index,
                st.kind
            );
            if let Some(b) = old_note {
                assert_eq!(b, &note_data);
            }
            if let Some(b) = new_note {
                assert_eq!(b, &note_data);
            }
        }
    }
    eprintln!(
        "sto10 matrix op=rename_cross_parent_dir: served={} refused={}",
        dir_mv_counts.served, dir_mv_counts.refused
    );
    assert!(
        dir_mv_counts.served > 0 && dir_mv_counts.refused > 0,
        "cross-parent dir rename counts: {dir_mv_counts:?}"
    );
}

#[test]
fn fos_7tr81_non_journaled_unlink_every_subset_is_complete_old_or_absent() {
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "ORDUNLK").expect("format");
    vol.mkdir("/d1").expect("mkdir /d1");
    let keep_data = b"keep-after-unlink\n".to_vec();
    let victim_data: Vec<u8> = (0..5200u32).map(|i| ((i * 53 + 9) & 0xFF) as u8).collect();
    vol.write_file("/d1/keep.txt", &keep_data).expect("keep");
    vol.write_file("/d1/victim.txt", &victim_data)
        .expect("victim");

    let base_before = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "unlink");
    vol.set_active_op("op-unlink".into(), "c1".into(), "rm".into(), 1);
    vol.unlink("/d1/victim.txt").expect("unlink victim");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post-unlink fsck").valid);

    let matrix = exhaustive_subsets_for_last_op(&base_before, &vol);
    let mut unlink_counts = MatrixCounts::default();
    let mut saw_present = false;
    let mut saw_absent = false;
    for grp in &matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("unlink group {} kind {:?}", grp.group_index, st.kind),
                &mut unlink_counts,
            );
            assert_eq!(files.get("/d1/keep.txt"), Some(&keep_data));
            match files.get("/d1/victim.txt") {
                Some(got) => {
                    assert_eq!(
                        got, &victim_data,
                        "unlink group {} kind {:?} exposed zeroed/corrupt victim bytes",
                        grp.group_index, st.kind
                    );
                    saw_present = true;
                }
                None => saw_absent = true,
            }
        }
    }
    eprintln!(
        "sto10 matrix op=unlink: served={} refused={}",
        unlink_counts.served, unlink_counts.refused
    );
    assert!(
        unlink_counts.served > 0 && unlink_counts.refused > 0,
        "unlink counts: {unlink_counts:?}"
    );
    assert!(saw_present && saw_absent);
    assert!(
        matrix.groups.len() >= 2,
        "unlink must flush directory detachment before reclaiming inode and data blocks"
    );
}

#[test]
fn fos_7tr81_unordered_single_flush_control_and_full_volume_rename_refusal() {
    use ffsd::crash_states::{DEFAULT_SAMPLE_SIZE, build_crash_states_from_trace};
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::recovery_binding::TraceEventKind;

    // 1. Negative control: collapse the ordered cross-directory rename writes into ONE flush group
    //    (reproducing the old single-flush behavior from the 21 Dec measurement) and prove the
    //    independent `ffs-core` reader catches the missing-both-names subsets!
    let mut vol = Ext4Volume::format_memory(64, "CTRLFL").expect("format");
    vol.mkdir("/d1").expect("mkdir /d1");
    vol.mkdir("/d2").expect("mkdir /d2");
    let move_data = b"control-payload\n".to_vec();
    vol.write_file("/d1/moving.txt", &move_data)
        .expect("seed moving");
    let base_before = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "ctrl");
    vol.set_active_op("op-xdir-ctrl".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/moving.txt", "/d2/moved.txt")
        .expect("cross-dir rename");
    vol.clear_active_op();

    let orig_events = vol.trace_recorder().expect("rec").stream().events.clone();
    // Keep only the final write of each touched block (LBA) in ONE single flush group, exactly
    // mimicking the old `sync()` that flushed all dirty blocks together in ascending LBA order.
    let mut final_by_lba = std::collections::BTreeMap::new();
    for ev in &orig_events {
        if ev.kind == TraceEventKind::WriteBlock
            && let Some(lba) = ev.lba
        {
            final_by_lba.insert(lba, ev.clone());
        }
    }
    let mut collapsed = Vec::new();
    for (idx, mut ev) in final_by_lba.into_values().enumerate() {
        ev.seq = idx + 1;
        collapsed.push(ev);
    }
    let mut final_flush = orig_events
        .iter()
        .rev()
        .find(|e| e.kind == TraceEventKind::Flush)
        .expect("at least one flush")
        .clone();
    final_flush.seq = collapsed.len() + 1;
    collapsed.push(final_flush);

    let collapsed_matrix =
        build_crash_states_from_trace(&base_before, &collapsed, 0x5701_0002, DEFAULT_SAMPLE_SIZE)
            .expect("collapsed matrix");
    assert_eq!(collapsed_matrix.groups.len(), 1);
    let mut lost_both = 0usize;
    for st in &collapsed_matrix.groups[0].subset_states {
        let files = read_ext4_tree_with_ffs_core(st.bytes.clone()).expect("readable tree");
        if !files.contains_key("/d1/moving.txt") && !files.contains_key("/d2/moved.txt") {
            lost_both += 1;
        }
    }
    assert!(
        lost_both > 0,
        "negative control: single-flush cross-dir rename must lose both names in some subsets"
    );

    // 2. Refusal check: cross-dir rename requiring a new destination directory block on a full
    //    0-free-block volume refuses BEFORE writing or flushing a single block, leaving source intact.
    let mut full_vol = Ext4Volume::format_memory(32, "FULLREF").expect("format 32");
    full_vol.mkdir("/dst").expect("mkdir /dst");
    for idx in 0..15usize {
        let name = format!("/dst/{idx:02}_{}", "x".repeat(249));
        full_vol.write_file(&name, b"").expect("fill /dst");
    }
    let src_name = format!("/{}", "s".repeat(250));
    let dst_name = format!("/dst/{}", "d".repeat(250));
    full_vol
        .write_file(&src_name, b"must-survive")
        .expect("src");
    let free_blks = full_vol.fsck_validate().expect("fsck").free_blocks as usize;
    full_vol
        .write_file("/filler", &vec![0x77u8; free_blks * BLOCK_SIZE])
        .expect("fill");
    attach_honest_trace_observer(&mut full_vol, "full-refusal");
    assert!(full_vol.rename(&src_name, &dst_name).is_err());
    assert_eq!(
        full_vol
            .trace_recorder()
            .expect("rec")
            .stream()
            .events
            .len(),
        0,
        "refused full-volume rename must emit zero block writes or flushes"
    );
    assert!(full_vol.fsck_validate().expect("fsck after refusal").valid);
    let indep = read_ext4_tree_with_ffs_core(full_vol.to_bytes()).expect("ffs-core read");
    assert_eq!(
        indep.get(&src_name).map(Vec::as_slice),
        Some(b"must-survive".as_slice())
    );
}

#[test]
fn fos_7tr81_non_journaled_truncate_mkdir_grown_dir_and_rmdir_survive_follow_up_write() {
    use ffsd::ext4_fs::Ext4Volume;

    // 1. Overwrite to empty (`write_file(p, b"")`) must not clear old block bitmap before inode switch.
    let mut vol = Ext4Volume::format_memory(64, "BMTRUNC").expect("format");
    let orig: Vec<u8> = (0..5000u32).map(|i| ((i * 17 + 7) & 0xFF) as u8).collect();
    vol.write_file("/target.bin", &orig).expect("seed target");
    let base = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "truncate-empty");
    vol.set_active_op("op-trunc".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/target.bin", b"")
        .expect("truncate target to empty");
    vol.clear_active_op();
    assert!(vol.fsck_validate().expect("post-trunc fsck").valid);

    let trunc_matrix = exhaustive_subsets_for_last_op(&base, &vol);
    let mut trunc_counts = MatrixCounts::default();
    let mut saw_orig = false;
    let mut saw_empty = false;
    for grp in &trunc_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!(
                    "truncate-empty group {} kind {:?}",
                    grp.group_index, st.kind
                ),
                &mut trunc_counts,
            );
            let got = files
                .get("/target.bin")
                .expect("truncated file must remain present");
            if got == &orig {
                saw_orig = true;
            } else if got.is_empty() {
                saw_empty = true;
            } else {
                panic!(
                    "truncate-empty group {} kind {:?} exposed mixed bytes (len={})",
                    grp.group_index,
                    st.kind,
                    got.len()
                );
            }
        }
    }
    eprintln!(
        "sto10 matrix op=write_file_truncate_empty: served={} refused={}",
        trunc_counts.served, trunc_counts.refused
    );
    assert!(saw_orig && saw_empty);

    // 2. `mkdir` into an existing parent directory block.
    let mut mvol = Ext4Volume::format_memory(64, "BMMKDIR").expect("format");
    mvol.write_file("/keep.txt", b"keep-dir-test")
        .expect("seed keep");
    let mbase = mvol.to_bytes();
    attach_honest_trace_observer(&mut mvol, "mkdir");
    mvol.set_active_op("op-mkdir".into(), "c1".into(), "mkdir".into(), 1);
    mvol.mkdir("/sub").expect("mkdir /sub");
    mvol.clear_active_op();
    assert!(mvol.fsck_validate().expect("post-mkdir fsck").valid);
    let mkdir_matrix = exhaustive_subsets_for_last_op(&mbase, &mvol);
    let mut mkdir_counts = MatrixCounts::default();
    for grp in &mkdir_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("mkdir group {} kind {:?}", grp.group_index, st.kind),
                &mut mkdir_counts,
            );
            assert_eq!(
                files.get("/keep.txt").map(Vec::as_slice),
                Some(b"keep-dir-test".as_slice())
            );
        }
    }
    eprintln!(
        "sto10 matrix op=mkdir: served={} refused={}",
        mkdir_counts.served, mkdir_counts.refused
    );

    // 3. `write_file` create growing a directory block AND `mkdir` growing a directory block.
    let mut gvol = Ext4Volume::format_memory(64, "BMGROW").expect("format");
    gvol.mkdir("/d").expect("mkdir /d");
    for idx in 0..15usize {
        let filler = format!("/d/{idx:02}_{}", "x".repeat(249));
        gvol.write_file(&filler, b"").expect("fill /d block 0");
    }
    let grow_file = format!("/d/{}", "w".repeat(250));
    let grow_payload = b"grown-dir-create-payload".to_vec();
    let gbase1 = gvol.to_bytes();
    attach_honest_trace_observer(&mut gvol, "create-grow");
    gvol.set_active_op("op-cr-grow".into(), "c1".into(), "write".into(), 1);
    gvol.write_file(&grow_file, &grow_payload)
        .expect("create file growing /d");
    gvol.clear_active_op();
    assert!(gvol.fsck_validate().expect("post-create-grow fsck").valid);
    let cr_grow_matrix = exhaustive_subsets_for_last_op(&gbase1, &gvol);
    let mut cr_grow_counts = MatrixCounts::default();
    let mut cr_grow_saw_absent = 0usize;
    let mut cr_grow_saw_present = 0usize;
    for grp in &cr_grow_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("create-grow group {} kind {:?}", grp.group_index, st.kind),
                &mut cr_grow_counts,
            );
            if !files.is_empty() {
                for idx in 0..15usize {
                    let filler = format!("/d/{idx:02}_{}", "x".repeat(249));
                    assert!(
                        files.contains_key(&filler),
                        "create-grow group {} lost pre-existing filler {filler}",
                        grp.group_index
                    );
                }
                if let Some(got) = files.get(&grow_file) {
                    assert_eq!(got, &grow_payload);
                    cr_grow_saw_present += 1;
                } else {
                    cr_grow_saw_absent += 1;
                }
            }
        }
    }
    assert!(
        cr_grow_saw_absent > 0 && cr_grow_saw_present > 0,
        "create-grow must observe both absent ({cr_grow_saw_absent}) and present ({cr_grow_saw_present}) cuts"
    );
    eprintln!(
        "sto10 matrix op=write_file_create_grow: served={} refused={}",
        cr_grow_counts.served, cr_grow_counts.refused
    );

    let mut gmvol = Ext4Volume::format_memory(64, "BMGROWMK").expect("format");
    gmvol.mkdir("/d").expect("mkdir /d");
    for idx in 0..15usize {
        let filler = format!("/d/{idx:02}_{}", "y".repeat(249));
        gmvol.write_file(&filler, b"").expect("fill /d block 0");
    }
    let grow_dir = format!("/d/{}", "m".repeat(250));
    let gbase2 = gmvol.to_bytes();
    attach_honest_trace_observer(&mut gmvol, "mkdir-grow");
    gmvol.set_active_op("op-mk-grow".into(), "c1".into(), "mkdir".into(), 1);
    gmvol.mkdir(&grow_dir).expect("mkdir growing /d");
    gmvol.clear_active_op();
    assert!(gmvol.fsck_validate().expect("post-mkdir-grow fsck").valid);
    let mk_grow_matrix = exhaustive_subsets_for_last_op(&gbase2, &gmvol);
    let mut mk_grow_counts = MatrixCounts::default();
    for grp in &mk_grow_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("mkdir-grow group {} kind {:?}", grp.group_index, st.kind),
                &mut mk_grow_counts,
            );
            if !files.is_empty() {
                for idx in 0..15usize {
                    let filler = format!("/d/{idx:02}_{}", "y".repeat(249));
                    assert!(
                        files.contains_key(&filler),
                        "mkdir-grow group {} lost pre-existing filler {filler}",
                        grp.group_index
                    );
                }
            }
        }
    }
    eprintln!(
        "sto10 matrix op=mkdir_grow: served={} refused={}",
        mk_grow_counts.served, mk_grow_counts.refused
    );

    // 4. `rmdir` must keep surviving sibling files intact across both served and refused cuts.
    let mut rvol = Ext4Volume::format_memory(64, "BMRMDIR").expect("format");
    rvol.mkdir("/d1").expect("mkdir /d1");
    rvol.write_file("/d1/keep.txt", b"keep-rmdir")
        .expect("keep");
    rvol.mkdir("/d1/victim").expect("mkdir /d1/victim");
    let rbase = rvol.to_bytes();
    attach_honest_trace_observer(&mut rvol, "rmdir");
    rvol.set_active_op("op-rmdir".into(), "c1".into(), "rmdir".into(), 1);
    rvol.rmdir("/d1/victim").expect("rmdir /d1/victim");
    rvol.clear_active_op();
    assert!(rvol.fsck_validate().expect("post-rmdir fsck").valid);
    let rmdir_matrix = exhaustive_subsets_for_last_op(&rbase, &rvol);
    let mut rmdir_counts = MatrixCounts::default();
    for grp in &rmdir_matrix.groups {
        for st in &grp.subset_states {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("rmdir group {} kind {:?}", grp.group_index, st.kind),
                &mut rmdir_counts,
            );
            assert_eq!(
                files.get("/d1/keep.txt").map(Vec::as_slice),
                Some(b"keep-rmdir".as_slice())
            );
        }
    }
    eprintln!(
        "sto10 matrix op=rmdir: served={} refused={}",
        rmdir_counts.served, rmdir_counts.refused
    );

    let total_served = trunc_counts.served
        + mkdir_counts.served
        + cr_grow_counts.served
        + mk_grow_counts.served
        + rmdir_counts.served;
    let total_refused = trunc_counts.refused
        + mkdir_counts.refused
        + cr_grow_counts.refused
        + mk_grow_counts.refused
        + rmdir_counts.refused;
    assert!(
        total_served > 0 && total_refused > 0,
        "expected both served ({total_served}) and refused ({total_refused}) states"
    );
}

#[test]
fn fos_7tr81_offline_ext4_writers_refuse_damaged_volume_while_readers_still_read() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "OFFDMG").expect("format");
    let v1 = vec![0x11u8; BLOCK_SIZE];
    let v2 = vec![0x22u8; BLOCK_SIZE];
    vol.write_file("/a.bin", &v1).expect("seed /a.bin");
    vol.mkdir("/empty").expect("mkdir /empty");

    // Capture a real mid-flush overwrite cut where the block bitmap cleared `/a.bin`'s live
    // block while the inode still points to it (`fsck_validate` rejects it).
    let base = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "offline-dmg");
    vol.set_active_op("op-off-dmg".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/a.bin", &v2).expect("overwrite /a.bin");
    vol.clear_active_op();

    let matrix = exhaustive_subsets_for_last_op(&base, &vol);
    let damaged_bytes = matrix
        .groups
        .iter()
        .flat_map(|g| g.subset_states.iter())
        .find(|st| {
            Ext4Volume::open_bytes(&st.bytes).ok().is_some_and(|v| {
                v.fsck_validate().is_err() && v.read_file("/a.bin").ok() == Some(v1.clone())
            })
        })
        .expect("expected a mid-flush cut with damaged bitmap while /a.bin reads v1")
        .bytes
        .clone();

    let img_path = PathBuf::from(format!("/tmp/fos-offline-dmg-{}.ext4", std::process::id()));
    struct CleanImg(PathBuf);
    impl Drop for CleanImg {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = CleanImg(img_path.clone());
    std::fs::write(&img_path, &damaged_bytes).expect("write damaged cut image");

    let bin =
        std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let img_arg = img_path.to_string_lossy().to_string();

    // Every offline write command MUST refuse before writing a single byte, name the fault,
    // and advise running `e2fsck` on a copy.
    let write_cmds: &[&[&str]] = &[
        &[
            "ext4-write",
            "--image",
            &img_arg,
            "/probe.bin",
            "--data",
            "clobber",
        ],
        &["ext4-mkdir", "--image", &img_arg, "/newdir"],
        &["ext4-rm", "--image", &img_arg, "/a.bin"],
        &["ext4-rmdir", "--image", &img_arg, "/empty"],
        &["ext4-mv", "--image", &img_arg, "/a.bin", "/b.bin"],
    ];
    for argv in write_cmds {
        let out = Command::new(&bin).args(*argv).output().expect("run ffsd");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success(),
            "offline command {:?} must refuse damaged volume, got exit {:?} stderr={stderr}",
            argv,
            out.status.code()
        );
        assert!(
            stderr.contains("e2fsck") && stderr.contains("bitmap"),
            "offline command {:?} refusal must name the fault and mention e2fsck; stderr={stderr}",
            argv
        );
        assert_eq!(
            std::fs::read(&img_path).expect("re-read image"),
            damaged_bytes,
            "offline command {:?} modified damaged image despite refusal",
            argv
        );
    }

    // Read-only commands MUST still open and read intact files from the damaged volume.
    let cat_out = Command::new(&bin)
        .args(["ext4-cat", "--image", &img_arg, "/a.bin"])
        .output()
        .expect("run ext4-cat");
    assert!(
        cat_out.status.success(),
        "ext4-cat must still read damaged volume: {}",
        String::from_utf8_lossy(&cat_out.stderr)
    );
    assert_eq!(cat_out.stdout, v1);
}

#[test]
fn fos_7tr81_full_volume_overwrite_refuses_enospc_without_touching_old_file() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(32, "FULLOW").expect("format");
    let v1 = vec![0xAAu8; 2 * BLOCK_SIZE];
    let v2 = vec![0xBBu8; 2 * BLOCK_SIZE];
    let v3 = vec![0xCCu8; BLOCK_SIZE];
    vol.write_file("/victim.bin", &v1).expect("seed victim");
    let free = vol.fsck_validate().expect("fsck").free_blocks as usize;
    let filler1 = vec![0x55u8; (free - 1) * BLOCK_SIZE];
    vol.write_file("/filler1.bin", &filler1)
        .expect("leave 1 free block");

    // 1. Only 1 free block left: a 2-block overwrite cannot stage disjoint replacement blocks
    //    and MUST fail with no-space BEFORE writing or flushing a single block.
    attach_honest_trace_observer(&mut vol, "full-ow-2");
    let res = vol.write_file("/victim.bin", &v2);
    assert!(
        res.is_err(),
        "2-block overwrite with only 1 free block must refuse with no-space instead of overwriting in place"
    );
    assert_eq!(
        vol.trace_recorder().expect("rec").stream().events.len(),
        0,
        "refused full-volume overwrite must emit zero block writes or flushes"
    );
    assert!(vol.fsck_validate().expect("fsck after refusal").valid);
    let indep = read_ext4_tree_with_ffs_core(vol.to_bytes()).expect("ffs-core read");
    assert_eq!(indep.get("/victim.bin"), Some(&v1));
    assert_eq!(indep.get("/filler1.bin"), Some(&filler1));

    // 2. Zero free blocks left: even a shrinking 1-block overwrite cannot stage disjoint copy
    //    and MUST fail with no-space without touching `/victim.bin`, while truncating to empty
    //    (0 new blocks) still works cleanly and frees space.
    vol.write_file("/filler2.bin", &vec![0x66u8; BLOCK_SIZE])
        .expect("fill final block");
    assert_eq!(vol.fsck_validate().expect("fsck 0 free").free_blocks, 0);
    attach_honest_trace_observer(&mut vol, "full-ow-1");
    assert!(
        vol.write_file("/victim.bin", &v3).is_err(),
        "1-block overwrite with 0 free blocks must refuse with no-space"
    );
    assert_eq!(
        vol.trace_recorder().expect("rec").stream().events.len(),
        0,
        "refused 0-free overwrite must emit zero block writes or flushes"
    );
    assert_eq!(vol.read_file("/victim.bin").expect("v1 intact"), v1);

    vol.write_file("/victim.bin", b"")
        .expect("truncate to empty requires 0 new blocks");
    assert!(vol.read_file("/victim.bin").expect("empty").is_empty());
    assert_eq!(
        vol.fsck_validate().expect("fsck after trunc").free_blocks,
        2
    );
}

fn find_debugfs_bin() -> &'static str {
    for cand in ["/sbin/debugfs", "/usr/sbin/debugfs", "debugfs"] {
        if Command::new(cand).arg("-V").output().is_ok() {
            return cand;
        }
    }
    panic!("debugfs not found on test host; hard-link fsck_validate test cannot run");
}

fn run_debugfs_cmd(debugfs: &str, img: &std::path::Path, cmd: &str) {
    let out = Command::new(debugfs)
        .args(["-w", "-R", cmd])
        .arg(img)
        .output()
        .unwrap_or_else(|e| panic!("run {debugfs} -w -R `{cmd}` failed: {e}"));
    assert!(
        out.status.success(),
        "{debugfs} -w -R `{cmd}` failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn fos_7tr81_fsck_validate_accepts_hard_linked_files_and_rejects_bad_link_counts_or_dir_links() {
    use ffsd::ext4_fs::Ext4Volume;

    let debugfs = find_debugfs_bin();
    let e2fsck = find_e2fsck_bin();
    let base_tmp = PathBuf::from(format!("/tmp/fos-hlink-{}", std::process::id()));
    let valid_img = base_tmp.with_extension("valid.ext4");
    let high_img = base_tmp.with_extension("high.ext4");
    let low_img = base_tmp.with_extension("low.ext4");
    let dir_img = base_tmp.with_extension("dir.ext4");
    struct Clean4(PathBuf, PathBuf, PathBuf, PathBuf);
    impl Drop for Clean4 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
            let _ = std::fs::remove_file(&self.3);
        }
    }
    let _clean = Clean4(
        valid_img.clone(),
        high_img.clone(),
        low_img.clone(),
        dir_img.clone(),
    );

    // 1. Build a real Linux-valid ext4 volume with a hard-linked regular file (`/a.txt` & `/b.txt`
    //    sharing one inode with `links_count == 2`), created via `debugfs` and certified by `e2fsck -fn`.
    let mut vol = Ext4Volume::create_file(&valid_img, 64, "HLINK").expect("create_file");
    let payload = b"shared-hard-link-content\n".to_vec();
    vol.write_file("/a.txt", &payload).expect("write /a.txt");
    drop(vol);

    run_debugfs_cmd(debugfs, &valid_img, "ln /a.txt /b.txt");
    run_debugfs_cmd(debugfs, &valid_img, "set_inode_field /a.txt links_count 2");
    let chk = Command::new(e2fsck)
        .args(["-f", "-n"])
        .arg(&valid_img)
        .output()
        .expect("run e2fsck -fn on valid hard-linked image");
    let chk_stdout = String::from_utf8_lossy(&chk.stdout);
    assert!(
        chk.status.success() && !chk_stdout.contains("Fix? no"),
        "e2fsck -fn must accept debugfs hard-linked volume:\nstdout:\n{chk_stdout}\nstderr:\n{}",
        String::from_utf8_lossy(&chk.stderr)
    );

    // `Ext4Volume::open_file_for_write` / `fsck_validate` MUST accept this valid Linux volume!
    let mut opened = Ext4Volume::open_file_for_write(&valid_img)
        .expect("fsck_validate must accept valid hard-linked regular file");
    assert_eq!(opened.read_file("/a.txt").expect("read /a.txt"), payload);
    assert_eq!(opened.read_file("/b.txt").expect("read /b.txt"), payload);
    assert_eq!(opened.stat("/a.txt").expect("stat /a.txt").links, 2);
    assert_eq!(
        opened.stat("/a.txt").unwrap().ino,
        opened.stat("/b.txt").unwrap().ino
    );

    // Unlinking one hard link decrements `links_count` to 1 and keeps `/b.txt` valid for both
    // `fsck_validate` and `e2fsck -fn`.
    opened.unlink("/a.txt").expect("unlink /a.txt");
    assert!(opened.fsck_validate().expect("post-unlink fsck").valid);
    assert_eq!(opened.read_file("/b.txt").expect("read /b.txt"), payload);
    assert_eq!(opened.stat("/b.txt").expect("stat /b.txt").links, 1);
    drop(opened);
    let post_chk = Command::new(e2fsck)
        .args(["-f", "-n"])
        .arg(&valid_img)
        .output()
        .expect("run e2fsck -fn after unlinking one hard link");
    let post_chk_stdout = String::from_utf8_lossy(&post_chk.stdout);
    assert!(
        post_chk.status.success() && !post_chk_stdout.contains("Fix? no"),
        "e2fsck -fn failed after unlinking one hard link:\n{post_chk_stdout}"
    );

    // 2. Wrong-by-one link counts (3 instead of 2, and 1 instead of 2) MUST be rejected!
    let mut vol_high = Ext4Volume::create_file(&high_img, 64, "HLHIGH").expect("create high");
    vol_high.write_file("/a.txt", &payload).expect("write high");
    drop(vol_high);
    run_debugfs_cmd(debugfs, &high_img, "ln /a.txt /b.txt");
    run_debugfs_cmd(debugfs, &high_img, "set_inode_field /a.txt links_count 3");
    let hi_err = Ext4Volume::open_file_for_write(&high_img)
        .map(|_| ())
        .expect_err("links_count=3 for 2 names must be refused");
    assert!(
        hi_err.to_string().contains("link count mismatch"),
        "expected link count mismatch error, got: {hi_err}"
    );

    let mut vol_low = Ext4Volume::create_file(&low_img, 64, "HLLOW").expect("create low");
    vol_low.write_file("/a.txt", &payload).expect("write low");
    drop(vol_low);
    run_debugfs_cmd(debugfs, &low_img, "ln /a.txt /b.txt");
    run_debugfs_cmd(debugfs, &low_img, "set_inode_field /a.txt links_count 1");
    let lo_err = Ext4Volume::open_file_for_write(&low_img)
        .map(|_| ())
        .expect_err("links_count=1 for 2 names must be refused");
    assert!(
        lo_err.to_string().contains("link count mismatch"),
        "expected link count mismatch error, got: {lo_err}"
    );

    // 3. A directory with two parents (or two names in the same parent) MUST STILL be rejected!
    let mut vol_dir = Ext4Volume::create_file(&dir_img, 64, "HLDIR").expect("create dir");
    vol_dir.mkdir("/d1").expect("mkdir /d1");
    vol_dir.mkdir("/d2").expect("mkdir /d2");
    vol_dir.mkdir("/d1/sub").expect("mkdir /d1/sub");
    drop(vol_dir);
    run_debugfs_cmd(debugfs, &dir_img, "ln /d1/sub /d2/sub");
    run_debugfs_cmd(debugfs, &dir_img, "set_inode_field /d1/sub links_count 3");
    let dir_err = Ext4Volume::open_file_for_write(&dir_img)
        .map(|_| ())
        .expect_err("directory with two parents must remain rejected");
    let dir_err_s = dir_err.to_string();
    assert!(
        dir_err_s.contains("duplicate directory inode") || dir_err_s.contains("bad `..` target"),
        "expected duplicate directory or bad `..` error, got: {dir_err_s}"
    );
    // Also verify two names under the SAME parent (where `..` matches) still hit
    // `duplicate directory inode`.
    let mut vol_dir2 = Ext4Volume::create_file(&dir_img, 64, "HLDIR2").expect("create dir2");
    vol_dir2.mkdir("/d1").expect("mkdir /d1");
    vol_dir2.mkdir("/d1/sub").expect("mkdir /d1/sub");
    drop(vol_dir2);
    run_debugfs_cmd(debugfs, &dir_img, "ln /d1/sub /d1/sub2");
    run_debugfs_cmd(debugfs, &dir_img, "set_inode_field /d1/sub links_count 3");
    let dir_err2 = Ext4Volume::open_file_for_write(&dir_img)
        .map(|_| ())
        .expect_err("directory with two names in same parent must be rejected");
    assert!(
        dir_err2.to_string().contains("duplicate directory inode"),
        "expected duplicate directory inode error, got: {dir_err2}"
    );
}

#[test]
fn fos_7tr81_plain_open_file_refuses_every_mutating_method_on_damaged_volume() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::Ext4Volume;

    let mut vol = Ext4Volume::format_memory(64, "PLNDMG").expect("format");
    let v1 = vec![0x11u8; BLOCK_SIZE];
    let v2 = vec![0x22u8; BLOCK_SIZE];
    vol.write_file("/a.bin", &v1).expect("seed /a.bin");
    vol.mkdir("/empty").expect("mkdir /empty");

    let base = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "plain-dmg");
    vol.set_active_op("op-plain-dmg".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/a.bin", &v2).expect("overwrite /a.bin");
    vol.clear_active_op();

    let matrix = exhaustive_subsets_for_last_op(&base, &vol);
    let damaged_bytes = matrix
        .groups
        .iter()
        .flat_map(|g| g.subset_states.iter())
        .find(|st| {
            Ext4Volume::open_bytes(&st.bytes).ok().is_some_and(|v| {
                v.fsck_validate().is_err() && v.read_file("/a.bin").ok() == Some(v1.clone())
            })
        })
        .expect("damaged mid-flush cut")
        .bytes
        .clone();

    let img_path = PathBuf::from(format!("/tmp/fos-plain-dmg-{}.ext4", std::process::id()));
    struct CleanImg(PathBuf);
    impl Drop for CleanImg {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = CleanImg(img_path.clone());
    std::fs::write(&img_path, &damaged_bytes).expect("write damaged image");

    // Table covering every changing method of `Ext4Volume`: opening with plain `open_file`
    // MUST refuse before mutating anything and leave both memory and disk byte-identical.
    #[allow(clippy::type_complexity)]
    let ops: &[(&str, fn(&mut Ext4Volume) -> Result<(), FfsdError>)] = &[
        ("write_file_new", |v| {
            v.write_file("/probe.bin", b"x").map(|_| ())
        }),
        ("write_file_over", |v| {
            v.write_file("/a.bin", b"y").map(|_| ())
        }),
        ("append_file", |v| v.append_file("/a.bin", b"z").map(|_| ())),
        ("mkdir", |v| v.mkdir("/newdir").map(|_| ())),
        ("mkdir_p_new", |v| v.mkdir_p("/p/q").map(|_| ())),
        ("mkdir_p_existing", |v| v.mkdir_p("/empty").map(|_| ())),
        ("unlink", |v| v.unlink("/a.bin")),
        ("rmdir", |v| v.rmdir("/empty")),
        ("rename", |v| v.rename("/a.bin", "/b.bin")),
    ];

    for (name, op) in ops {
        let mut opened = Ext4Volume::open_file(&img_path).expect("plain open_file");
        // Calling twice verifies a failed check leaves the validated flag unset.
        for attempt in 1..=2 {
            let err = op(&mut opened).expect_err(&format!(
                "{name} attempt {attempt} must refuse damaged volume"
            ));
            let msg = err.to_string();
            assert!(
                msg.contains("e2fsck") && msg.contains("bitmap"),
                "{name} attempt {attempt} must name fault and advise e2fsck, got: {msg}"
            );
            assert_eq!(
                opened.to_bytes(),
                damaged_bytes,
                "{name} attempt {attempt} mutated in-memory volume bytes despite refusal"
            );
            assert_eq!(
                std::fs::read(&img_path).expect("read disk"),
                damaged_bytes,
                "{name} attempt {attempt} modified on-disk image despite refusal"
            );
        }
        // Reading the same damaged volume still works.
        assert_eq!(opened.read_file("/a.bin").expect("read /a.bin"), v1);
    }
}

#[test]
fn failed_sync_stops_ext4_volume_reports_outcome_unknown_and_writes_nothing_at_shutdown() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{Ext4SocketServer, ServeOptions, SocketRequest, encode_hex};

    let pid = std::process::id();
    let img_path = PathBuf::from(format!("/tmp/fos-stop-sync-{pid}.ext4"));
    let trace_path = PathBuf::from(format!("/tmp/fos-stop-sync-{pid}.jsonl"));
    let moved_path = PathBuf::from(format!("/tmp/fos-stop-sync-{pid}.jsonl.moved"));
    struct Clean3(PathBuf, PathBuf, PathBuf);
    impl Drop for Clean3 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
        }
    }
    let _clean = Clean3(img_path.clone(), trace_path.clone(), moved_path.clone());

    let mut init = Ext4Volume::create_file(&img_path, 64, "STOPSYN").expect("create_file");
    init.write_file("/keep.txt", b"MUST-SURVIVE").expect("seed");
    drop(init);
    let durable_before = std::fs::read(&img_path).expect("read initial durable image");

    let mut opts = ServeOptions::default_for_mount(1);
    opts.trace_path = Some(trace_path.clone());
    let mut srv = Ext4SocketServer::open_with_options(&img_path, opts).expect("open server");

    // Move the trace file away so Phase 1 `sync()` inside `unlink` fails.
    std::fs::rename(&trace_path, &moved_path).expect("move trace file");

    let rm_rep = srv.handle_request(SocketRequest {
        op: "rm".to_owned(),
        client_id: "c1".to_owned(),
        mount_gen: Some(1),
        op_id: Some("op-rm-fail".to_owned()),
        path: Some("/keep.txt".to_owned()),
        ..SocketRequest::default()
    });
    assert!(
        rm_rep.contains("\"ok\":false") && rm_rep.contains("\"code\":\"OUTCOME_UNKNOWN\""),
        "failed sync must report OUTCOME_UNKNOWN, got: {rm_rep}"
    );

    // Even after the trace file returns, the stopped volume must refuse reads, writes, checks,
    // and sync without writing a single byte to disk, including at shutdown.
    std::fs::rename(&moved_path, &trace_path).expect("restore trace file");
    for req in [
        SocketRequest {
            op: "check".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            ..SocketRequest::default()
        },
        SocketRequest {
            op: "cat".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            path: Some("/keep.txt".to_owned()),
            ..SocketRequest::default()
        },
        SocketRequest {
            op: "write".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            path: Some("/after.txt".to_owned()),
            data_hex: Some(encode_hex(b"nope")),
            ..SocketRequest::default()
        },
        SocketRequest {
            op: "fsync".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            ..SocketRequest::default()
        },
    ] {
        let rep = srv.handle_request(req);
        assert!(
            rep.contains("\"ok\":false") && rep.contains("\"code\":\"OUTCOME_UNKNOWN\""),
            "stopped volume must refuse subsequent op with OUTCOME_UNKNOWN: {rep}"
        );
    }

    let sd_rep = srv.handle_request(SocketRequest {
        op: "shutdown".to_owned(),
        client_id: "admin".to_owned(),
        mount_gen: Some(1),
        ..SocketRequest::default()
    });
    assert!(
        srv.shutdown_requested() && sd_rep.contains("\"code\":\"OUTCOME_UNKNOWN\""),
        "shutdown on stopped volume must request exit without claiming synced: {sd_rep}"
    );
    drop(srv);

    assert_eq!(
        std::fs::read(&img_path).expect("read image after shutdown"),
        durable_before,
        "stopped volume wrote bytes to disk during failed sync or shutdown"
    );
    let reopened = Ext4Volume::open_file_for_write(&img_path)
        .expect("reopened disk image must stay clean after stopped shutdown");
    assert_eq!(
        reopened.read_file("/keep.txt").expect("keep.txt intact"),
        b"MUST-SURVIVE"
    );
}

#[test]
fn fsck_validate_refuses_e2fsck_rejected_corruptions_and_accepts_linux_deleted_inodes() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::{
        BLOCK_BITMAP_BLOCK, EXT4_INODE_SIZE, EXT4_SB_OFFSET, Ext4Volume, INODE_TABLE_START_BLOCK,
    };

    let e2fsck = find_e2fsck_bin();
    let debugfs = find_debugfs_bin();
    let pid = std::process::id();
    let tmp = PathBuf::from(format!("/tmp/fos-fsck-strict-{pid}.ext4"));
    let linux_img = PathBuf::from(format!("/tmp/fos-fsck-linux-{pid}.ext4"));
    let mkfs_img = PathBuf::from(format!("/tmp/fos-fsck-mkfs-{pid}.ext4"));
    struct Clean3(PathBuf, PathBuf, PathBuf);
    impl Drop for Clean3 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
        }
    }
    let _clean = Clean3(tmp.clone(), linux_img.clone(), mkfs_img.clone());

    let mut base_vol = Ext4Volume::format_memory(64, "FSCKSTR").expect("format");
    base_vol
        .write_file("/a.txt", b"hello-world")
        .expect("write /a.txt");
    let st = base_vol.stat("/a.txt").expect("stat /a.txt");
    let base_bytes = base_vol.to_bytes();

    // Helper: verify real `e2fsck -fn` rejects `img`, then assert `fsck_validate` also rejects.
    let mut falsely_clean = Vec::new();
    let mut check_case = |label: &str, img: Vec<u8>| {
        std::fs::write(&tmp, &img).expect("write damaged image");
        let out = Command::new(e2fsck)
            .args(["-f", "-n"])
            .arg(&tmp)
            .output()
            .expect("run e2fsck -fn");
        assert!(
            !out.status.success(),
            "test setup bug: e2fsck -fn unexpectedly accepted `{label}`"
        );
        let opened = Ext4Volume::open_bytes(&img);
        if let Ok(v) = opened
            && v.fsck_validate().is_ok_and(|r| r.valid)
        {
            falsely_clean.push(label.to_owned());
        }
    };

    // Case 1: Corrupt directory entry `file_type` for `/a.txt` to 7 (SYMLINK) with FILETYPE set.
    {
        let mut img = base_bytes.clone();
        let root_off = 12 * BLOCK_SIZE;
        assert_eq!(&img[root_off + 24 + 8..root_off + 24 + 13], b"a.txt");
        img[root_off + 24 + 7] = 7; // EXT4_FT_SYMLINK on a regular file
        check_case("corrupt_dir_entry_file_type_symlink_on_reg", img);
    }

    // Case 2: Illegal '/' character inside directory entry name (`a/txt`).
    {
        let mut img = base_bytes.clone();
        let root_off = 12 * BLOCK_SIZE;
        img[root_off + 24 + 9] = b'/';
        check_case("illegal_slash_in_dir_entry_name", img);
    }

    // Case 3: Non-zero `i_dtime` on live allocated inode `/a.txt`.
    {
        let mut img = base_bytes.clone();
        let idx = (st.ino - 1) as usize;
        let ino_off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + idx * EXT4_INODE_SIZE;
        img[ino_off + 0x14..ino_off + 0x18].copy_from_slice(&12345u32.to_le_bytes());
        check_case("nonzero_i_dtime_on_live_inode", img);
    }

    // Case 4: Cleared block-bitmap padding bits beyond `block_count` (`64..32768`).
    {
        let mut img = base_bytes.clone();
        let bb_off = (BLOCK_BITMAP_BLOCK as usize) * BLOCK_SIZE;
        img[bb_off + 8] = 0x00; // bits 64..72 cleared to 0
        check_case("cleared_block_bitmap_padding_bits", img);
    }

    // Case 5: Corrupt inline extent header `eh_max = 65535` (must be 4 on inline inode extents).
    {
        let mut img = base_bytes.clone();
        let idx = (st.ino - 1) as usize;
        let ino_off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + idx * EXT4_INODE_SIZE;
        img[ino_off + 0x28 + 4..ino_off + 0x28 + 6].copy_from_slice(&u16::MAX.to_le_bytes());
        check_case("corrupt_inline_extent_eh_max", img);
    }

    // Case 6: `s_journal_inum = 8` with `HAS_JOURNAL` flag cleared, hiding a leaked block in inode 8.
    {
        let mut img = base_bytes.clone();
        let bb_off = (BLOCK_BITMAP_BLOCK as usize) * BLOCK_SIZE;
        img[bb_off + (63 / 8)] |= 1 << (63 % 8);
        let sb_off = EXT4_SB_OFFSET;
        let old_free = u32::from_le_bytes(img[sb_off + 0x0C..sb_off + 0x10].try_into().unwrap());
        img[sb_off + 0x0C..sb_off + 0x10].copy_from_slice(&(old_free - 1).to_le_bytes());
        img[BLOCK_SIZE + 0x0C..BLOCK_SIZE + 0x0E]
            .copy_from_slice(&((old_free - 1) as u16).to_le_bytes());
        img[sb_off + 0xE0..sb_off + 0xE4].copy_from_slice(&8u32.to_le_bytes()); // s_journal_inum = 8
        let j_off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + 7 * EXT4_INODE_SIZE;
        img[j_off..j_off + 2].copy_from_slice(&0x8180u16.to_le_bytes());
        img[j_off + 0x04..j_off + 0x08].copy_from_slice(&(BLOCK_SIZE as u32).to_le_bytes());
        img[j_off + 0x1A..j_off + 0x1C].copy_from_slice(&1u16.to_le_bytes());
        img[j_off + 0x1C..j_off + 0x20].copy_from_slice(&8u32.to_le_bytes());
        img[j_off + 0x20..j_off + 0x24].copy_from_slice(&0x0008_0000u32.to_le_bytes());
        img[j_off + 0x28..j_off + 0x2A].copy_from_slice(&0xF30Au16.to_le_bytes());
        img[j_off + 0x2A..j_off + 0x2C].copy_from_slice(&1u16.to_le_bytes());
        img[j_off + 0x2C..j_off + 0x2E].copy_from_slice(&4u16.to_le_bytes());
        img[j_off + 0x34..j_off + 0x38].copy_from_slice(&0u32.to_le_bytes());
        img[j_off + 0x38..j_off + 0x3A].copy_from_slice(&1u16.to_le_bytes());
        img[j_off + 0x3C..j_off + 0x40].copy_from_slice(&63u32.to_le_bytes());
        check_case("bogus_s_journal_inum_without_has_journal", img);
    }

    assert!(
        falsely_clean.is_empty(),
        "fsck_validate called e2fsck-rejected damaged volumes CLEAN: {falsely_clean:?}"
    );

    // Reverse check 1: Linux / e2fsprogs file deletion leaves `i_mode != 0` with `i_dtime != 0`
    // in an unallocated inode slot; stricter `fsck_validate` MUST still accept it cleanly!
    let mut del_vol = Ext4Volume::create_file(&linux_img, 64, "LINXDEL").expect("create linux_img");
    del_vol.write_file("/keep.txt", b"keep").expect("seed keep");
    del_vol.write_file("/gone.txt", b"bye").expect("seed gone");
    drop(del_vol);
    run_debugfs_cmd(debugfs, &linux_img, "rm /gone.txt");
    let chk_del = Command::new(e2fsck)
        .args(["-f", "-n"])
        .arg(&linux_img)
        .output()
        .expect("e2fsck after debugfs rm");
    let chk_del_stdout = String::from_utf8_lossy(&chk_del.stdout);
    assert!(
        chk_del.status.success() && !chk_del_stdout.contains("Fix? no"),
        "e2fsck failed after debugfs rm:\n{chk_del_stdout}"
    );
    let reopened_del = Ext4Volume::open_file_for_write(&linux_img)
        .expect("stricter fsck_validate must accept Linux/debugfs deleted inode (dtime != 0)");
    assert_eq!(reopened_del.read_file("/keep.txt").unwrap(), b"keep");

    // Reverse check 2: an image created directly by `mkfs.ext4` with the supported single-group
    // non-journaled geometry MUST be accepted by `open_file_for_write` / `fsck_validate`.
    let mkfs_bin = ["/sbin/mkfs.ext4", "/usr/sbin/mkfs.ext4", "mkfs.ext4"]
        .into_iter()
        .find(|cand| Command::new(cand).arg("-V").output().is_ok());
    if let Some(mkfs) = mkfs_bin {
        std::fs::write(&mkfs_img, vec![0u8; 256 * BLOCK_SIZE]).expect("create 1 MiB file");
        let mk_out = Command::new(mkfs)
            .args([
                "-q",
                "-F",
                "-b",
                "4096",
                "-I",
                "256",
                "-N",
                "128",
                "-O",
                "extents,filetype,large_file,^has_journal,^metadata_csum,^resize_inode,^dir_index,^ext_attr,^sparse_super,^64bit,^orphan_file,^flex_bg,^dir_nlink,^extra_isize,^huge_file",
            ])
            .arg(&mkfs_img)
            .output()
            .expect("run mkfs.ext4");
        assert!(
            mk_out.status.success(),
            "mkfs.ext4 failed:\n{}",
            String::from_utf8_lossy(&mk_out.stderr)
        );
        let mut from_mkfs = Ext4Volume::open_file_for_write(&mkfs_img)
            .expect("stricter fsck_validate must accept a clean mkfs.ext4 single-group volume");
        from_mkfs
            .write_file("/from_ffsd.txt", b"ok")
            .expect("write into mkfs.ext4 volume");
        assert!(from_mkfs.fsck_validate().expect("fsck").valid);
        drop(from_mkfs);
        let mk_chk = Command::new(e2fsck)
            .args(["-f", "-n"])
            .arg(&mkfs_img)
            .output()
            .expect("e2fsck on mkfs.ext4 volume after write");
        let mk_chk_stdout = String::from_utf8_lossy(&mk_chk.stdout);
        assert!(
            mk_chk.status.success() && !mk_chk_stdout.contains("Fix? no"),
            "e2fsck failed on mkfs.ext4 volume after ffsd write:\n{mk_chk_stdout}"
        );
    }
}

#[test]
fn fsck_validate_matches_e2fsck_on_all_served_crash_cuts() {
    use ffsd::ext4_fs::Ext4Volume;

    let e2fsck = find_e2fsck_bin();
    let pid = std::process::id();
    let tmp = PathBuf::from(format!("/tmp/fos-e2match-{pid}.ext4"));
    struct Clean1(PathBuf);
    impl Drop for Clean1 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = Clean1(tmp.clone());

    let mut disagreements = Vec::new();
    let mut check_matrix = |op_label: &str, base: &[u8], vol: &Ext4Volume| {
        let matrix = exhaustive_subsets_for_last_op(base, vol);
        for grp in &matrix.groups {
            for (sidx, st) in grp.subset_states.iter().enumerate() {
                let fsck_ok = Ext4Volume::open_bytes(&st.bytes)
                    .ok()
                    .and_then(|v| v.fsck_validate().ok())
                    .is_some_and(|r| r.valid);
                std::fs::write(&tmp, &st.bytes).expect("write cut");
                let out = Command::new(e2fsck)
                    .args(["-f", "-n"])
                    .arg(&tmp)
                    .output()
                    .expect("run e2fsck");
                let stdout = String::from_utf8_lossy(&out.stdout);
                // `e2fsck -fn` prints `Fix? no` for superblock summary-count errors even when
                // its exit status stays 0; a clean volume exits 0 with zero `Fix? no` prompts.
                let e2_clean = out.status.success() && !stdout.contains("Fix? no");
                if fsck_ok != e2_clean {
                    let diag = stdout
                        .lines()
                        .filter(|l| {
                            !l.starts_with("Pass ")
                                && !l.starts_with("e2fsck ")
                                && !l.contains("WARNING")
                                && !l.trim().is_empty()
                        })
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" | ");
                    disagreements.push(format!(
                        "{op_label} grp={} sub={sidx} kind={:?}: fsck={fsck_ok} e2fsck={e2_clean} [{diag}]",
                        grp.group_index, st.kind
                    ));
                }
            }
        }
    };

    let mut vol = Ext4Volume::format_memory(64, "E2MAT").expect("format");
    vol.mkdir("/d1").expect("mkdir /d1");
    vol.mkdir("/d2").expect("mkdir /d2");

    // 1. Create
    let b1 = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "e2-create");
    vol.set_active_op("op1".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/d1/a.txt", &vec![0x11u8; 5000])
        .expect("create");
    vol.clear_active_op();
    check_matrix("create", &b1, &vol);

    // 2. Replace
    let b2 = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "e2-replace");
    vol.set_active_op("op2".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/d1/a.txt", &vec![0x22u8; 5000])
        .expect("replace");
    vol.clear_active_op();
    check_matrix("replace", &b2, &vol);

    // 3. Cross-dir rename
    let b3 = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "e2-xdir-mv");
    vol.set_active_op("op3".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/a.txt", "/d2/b.txt").expect("rename");
    vol.clear_active_op();
    check_matrix("xdir_rename", &b3, &vol);

    // 4. Unlink
    let b4 = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "e2-unlink");
    vol.set_active_op("op4".into(), "c1".into(), "rm".into(), 1);
    vol.unlink("/d2/b.txt").expect("unlink");
    vol.clear_active_op();
    check_matrix("unlink", &b4, &vol);

    // 5. Mkdir
    let b5 = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "e2-mkdir");
    vol.set_active_op("op5".into(), "c1".into(), "mkdir".into(), 1);
    vol.mkdir("/d2/sub").expect("mkdir");
    vol.clear_active_op();
    check_matrix("mkdir", &b5, &vol);

    assert!(
        disagreements.is_empty(),
        "fsck_validate vs e2fsck disagreements on crash cuts ({}):\n{}",
        disagreements.len(),
        disagreements.join("\n")
    );
}

#[test]
fn fos_7tr81_open_bytes_refuses_deleted_inode_slot_on_create_and_mkdir_cuts() {
    use ffsd::device::BLOCK_SIZE;
    use ffsd::ext4_fs::{
        EXT4_INODE_SIZE, EntryKind, Ext4Volume, INODE_TABLE_START_BLOCK,
    };

    let debugfs = find_debugfs_bin();
    let e2fsck = find_e2fsck_bin();
    let pid = std::process::id();
    let file_img = PathBuf::from(format!("/tmp/fos-delino-file-{pid}.ext4"));
    let dir_img = PathBuf::from(format!("/tmp/fos-delino-dir-{pid}.ext4"));
    let dir_from_file_img = PathBuf::from(format!("/tmp/fos-delino-dirfile-{pid}.ext4"));
    struct Clean3(PathBuf, PathBuf, PathBuf);
    impl Drop for Clean3 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
        }
    }
    let _clean = Clean3(
        file_img.clone(),
        dir_img.clone(),
        dir_from_file_img.clone(),
    );

    let assert_linux_deleted_slot = |img_bytes: &[u8], ino: u32, label: &str| {
        let idx = (ino - 1) as usize;
        let off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + idx * EXT4_INODE_SIZE;
        let mode = u16::from_le_bytes(img_bytes[off..off + 2].try_into().unwrap());
        let dtime = u32::from_le_bytes(img_bytes[off + 0x14..off + 0x18].try_into().unwrap());
        let links = u16::from_le_bytes(img_bytes[off + 0x1A..off + 0x1C].try_into().unwrap());
        assert!(
            mode != 0 && dtime != 0 && links == 0,
            "{label}: expected Linux-deleted inode {ino} (mode!=0, dtime!=0, links==0), got mode=0x{mode:04x} dtime={dtime} links={links}"
        );
    };

    // 1. File creation reusing a slot left by Linux `debugfs rm`.
    {
        let mut seed = Ext4Volume::create_file(&file_img, 64, "DELFILE").expect("create");
        seed.write_file("/keep.txt", b"KEEP-INTACT-01")
            .expect("seed keep");
        let gone_ino = seed
            .write_file("/gone.txt", b"OLD-STALE-DELETED-PAYLOAD")
            .expect("seed gone");
        drop(seed);

        run_debugfs_cmd(debugfs, &file_img, "rm /gone.txt");
        let chk = Command::new(e2fsck)
            .args(["-f", "-n"])
            .arg(&file_img)
            .output()
            .expect("e2fsck");
        let chk_stdout = String::from_utf8_lossy(&chk.stdout);
        assert!(
            chk.status.success() && !chk_stdout.contains("Fix? no"),
            "e2fsck failed on seeded file_img:\n{chk_stdout}"
        );

        let mut vol = Ext4Volume::open_file_for_write(&file_img).expect("open_file_for_write");
        let base = vol.to_bytes();
        assert_linux_deleted_slot(&base, gone_ino, "create_file");

        let new_bytes = b"BRAND-NEW-FILE-CONTENT-9999";
        attach_honest_trace_observer(&mut vol, "delino-create");
        vol.set_active_op("op-cr".into(), "c1".into(), "write".into(), 1);
        let reused_ino = vol.write_file("/new.txt", new_bytes).expect("create /new.txt");
        vol.clear_active_op();
        assert_eq!(reused_ino, gone_ino, "expected create to reuse deleted inode slot");

        let matrix = exhaustive_subsets_for_last_op(&base, &vol);
        let last_grp = matrix.groups.last().expect("at least one flush group");
        let (mut saw_absent, mut saw_full_new, mut saw_error_on_new) = (0usize, 0usize, 0usize);

        for (sidx, st) in last_grp.subset_states.iter().enumerate() {
            let Ok(ro) = Ext4Volume::open_bytes(&st.bytes) else {
                saw_error_on_new += 1;
                continue;
            };
            let Ok(entries) = ro.list_dir("/") else {
                saw_error_on_new += 1;
                continue;
            };
            let mut found_new = false;
            for entry in &entries {
                match entry.name.as_str() {
                    "keep.txt" => {
                        assert_eq!(
                            ro.read_file("/keep.txt").expect("keep.txt readable"),
                            b"KEEP-INTACT-01",
                            "subset {sidx}: /keep.txt corrupted"
                        );
                    }
                    "new.txt" => {
                        found_new = true;
                        let read_res = ro.read_file("/new.txt");
                        let stat_res = ro.stat("/new.txt");
                        match (read_res, stat_res) {
                            (Ok(got), Ok(st_info)) => {
                                assert_eq!(
                                    got.as_slice(),
                                    new_bytes,
                                    "subset {sidx}: open_bytes read stale/wrong bytes for /new.txt instead of failing closed"
                                );
                                assert!(
                                    st_info.kind == EntryKind::File
                                        && st_info.size == new_bytes.len() as u64
                                        && st_info.links == 1,
                                    "subset {sidx}: unexpected stat for /new.txt: {st_info:?}"
                                );
                                saw_full_new += 1;
                            }
                            (Err(_), Err(_)) => {
                                saw_error_on_new += 1;
                            }
                            (r, s) => {
                                panic!(
                                    "subset {sidx}: inconsistent read/stat on /new.txt: read={r:?} stat={s:?}"
                                );
                            }
                        }
                    }
                    other => panic!("subset {sidx}: unexpected entry `{other}` in `/`"),
                }
            }
            if !found_new {
                assert!(ro.read_file("/new.txt").is_err());
                saw_absent += 1;
            }
        }
        assert!(
            saw_absent > 0 && saw_full_new > 0 && saw_error_on_new > 0,
            "create test must exercise absent ({saw_absent}), full ({saw_full_new}), and refused ({saw_error_on_new}) cuts"
        );
    }

    // 2. `mkdir` reusing both a Linux `debugfs rmdir` slot (deleted directory inode) and a
    //    Linux `debugfs rm` slot (deleted regular-file inode).
    for (img_path, delete_is_dir, tag) in [
        (&dir_img, true, "mkdir_reusing_deleted_dir"),
        (&dir_from_file_img, false, "mkdir_reusing_deleted_file"),
    ] {
        let mut seed = Ext4Volume::create_file(img_path, 64, "DELDIR").expect("create");
        seed.write_file("/keep.txt", b"KEEP-INTACT-02")
            .expect("seed keep");
        let gone_ino = if delete_is_dir {
            seed.mkdir("/olddir").expect("seed olddir")
        } else {
            seed.write_file("/gone.txt", b"OLD-FILE-BYTES")
                .expect("seed gone")
        };
        drop(seed);

        if delete_is_dir {
            run_debugfs_cmd(debugfs, img_path, "rmdir /olddir");
        } else {
            run_debugfs_cmd(debugfs, img_path, "rm /gone.txt");
        }
        let chk = Command::new(e2fsck)
            .args(["-f", "-n"])
            .arg(img_path)
            .output()
            .expect("e2fsck");
        let chk_stdout = String::from_utf8_lossy(&chk.stdout);
        assert!(
            chk.status.success() && !chk_stdout.contains("Fix? no"),
            "{tag}: e2fsck failed on seeded image:\n{chk_stdout}"
        );

        let mut vol = Ext4Volume::open_file_for_write(img_path).expect("open_file_for_write");
        let base = vol.to_bytes();
        assert_linux_deleted_slot(&base, gone_ino, tag);

        attach_honest_trace_observer(&mut vol, tag);
        vol.set_active_op("op-mk".into(), "c1".into(), "mkdir".into(), 1);
        let reused_ino = vol.mkdir("/newdir").expect("mkdir /newdir");
        vol.clear_active_op();
        assert_eq!(reused_ino, gone_ino, "{tag}: expected mkdir to reuse deleted inode");

        let matrix = exhaustive_subsets_for_last_op(&base, &vol);
        let last_grp = matrix.groups.last().expect("at least one flush group");
        let (mut saw_absent, mut saw_valid_dir, mut saw_error_on_dir) = (0usize, 0usize, 0usize);

        for (sidx, st) in last_grp.subset_states.iter().enumerate() {
            let Ok(ro) = Ext4Volume::open_bytes(&st.bytes) else {
                saw_error_on_dir += 1;
                continue;
            };
            let Ok(entries) = ro.list_dir("/") else {
                saw_error_on_dir += 1;
                continue;
            };
            let mut found_new = false;
            for entry in &entries {
                match entry.name.as_str() {
                    "keep.txt" => {
                        assert_eq!(
                            ro.read_file("/keep.txt").expect("keep.txt readable"),
                            b"KEEP-INTACT-02",
                            "{tag} subset {sidx}: /keep.txt corrupted"
                        );
                    }
                    "newdir" => {
                        found_new = true;
                        let ls_res = ro.list_dir("/newdir");
                        let stat_res = ro.stat("/newdir");
                        match (ls_res, stat_res) {
                            (Ok(children), Ok(st_info)) => {
                                assert!(
                                    children.is_empty()
                                        && st_info.kind == EntryKind::Directory
                                        && st_info.size == BLOCK_SIZE as u64
                                        && st_info.links == 2,
                                    "{tag} subset {sidx}: open_bytes returned invalid/deleted dir for /newdir: children={children:?} stat={st_info:?}"
                                );
                                saw_valid_dir += 1;
                            }
                            (Err(_), Err(_)) => {
                                saw_error_on_dir += 1;
                            }
                            (l, s) => {
                                panic!(
                                    "{tag} subset {sidx}: inconsistent list_dir/stat on /newdir: list={l:?} stat={s:?}"
                                );
                            }
                        }
                    }
                    other => panic!("{tag} subset {sidx}: unexpected entry `{other}` in `/`"),
                }
            }
            if !found_new {
                assert!(ro.list_dir("/newdir").is_err());
                saw_absent += 1;
            }
        }
        assert!(
            saw_absent > 0 && saw_valid_dir > 0 && saw_error_on_dir > 0,
            "{tag}: must exercise absent ({saw_absent}), valid ({saw_valid_dir}), and refused ({saw_error_on_dir}) cuts"
        );
    }

    // 3. Direct check of all three `read_inode` refusal guards (`mode == 0`, `dtime != 0`, `links_count == 0`).
    let mut direct = Ext4Volume::format_memory(64, "DELGRD").expect("format");
    let a_ino = direct.write_file("/a.txt", b"live").expect("write /a.txt");
    let good = direct.to_bytes();
    let idx = (a_ino - 1) as usize;
    let off = (INODE_TABLE_START_BLOCK as usize) * BLOCK_SIZE + idx * EXT4_INODE_SIZE;

    // (a) mode == 0 with EXT4_EXTENTS_FL still set
    let mut zero_mode = good.clone();
    zero_mode[off..off + 2].copy_from_slice(&0u16.to_le_bytes());
    let ro_zm = Ext4Volume::open_bytes(&zero_mode).expect("open_bytes");
    assert!(ro_zm.read_file("/a.txt").is_err(), "mode == 0 must fail read_file");
    assert!(ro_zm.stat("/a.txt").is_err(), "mode == 0 must fail stat");

    // (b) dtime != 0 with mode and links_count still live
    let mut nz_dtime = good.clone();
    nz_dtime[off + 0x14..off + 0x18].copy_from_slice(&42u32.to_le_bytes());
    let ro_dt = Ext4Volume::open_bytes(&nz_dtime).expect("open_bytes");
    assert!(ro_dt.read_file("/a.txt").is_err(), "dtime != 0 must fail read_file");
    assert!(ro_dt.stat("/a.txt").is_err(), "dtime != 0 must fail stat");

    // (c) links_count == 0 with mode != 0 and dtime == 0
    let mut zero_links = good;
    zero_links[off + 0x1A..off + 0x1C].copy_from_slice(&0u16.to_le_bytes());
    let ro_zl = Ext4Volume::open_bytes(&zero_links).expect("open_bytes");
    assert!(ro_zl.read_file("/a.txt").is_err(), "links_count == 0 must fail read_file");
    assert!(ro_zl.stat("/a.txt").is_err(), "links_count == 0 must fail stat");
}

#[test]
fn fos_7tr81_e2fsck_brings_back_no_wrong_file_from_a_reused_inode() {
    use ffsd::ext4_fs::Ext4Volume;

    let debugfs = find_debugfs_bin();
    let e2fsck = find_e2fsck_bin();
    let pid = std::process::id();
    let file_img = PathBuf::from(format!("/tmp/fos-reuse-file-e2fsck-{pid}.ext4"));
    struct Clean1(PathBuf);
    impl Drop for Clean1 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = Clean1(file_img.clone());

    let mut fvol = Ext4Volume::create_file(&file_img, 64, "REUSEE2").expect("create file_img");
    fvol.write_file("/old.txt", b"OLD-DELETED-FILE")
        .expect("seed /old.txt");
    let reused_ino = fvol.stat("/old.txt").expect("stat old").ino;
    fvol.write_file("/keep.txt", b"KEEP-INTACT")
        .expect("seed /keep.txt");
    drop(fvol);
    run_debugfs_cmd(debugfs, &file_img, "rm /old.txt");
    let chk = Command::new(e2fsck)
        .args(["-f", "-n"])
        .arg(&file_img)
        .output()
        .expect("e2fsck file_img");
    let chk_stdout = String::from_utf8_lossy(&chk.stdout);
    assert!(
        chk.status.success() && !chk_stdout.contains("Fix? no"),
        "e2fsck failed on file_img:\n{chk_stdout}"
    );

    let mut fvol = Ext4Volume::open_file_for_write(&file_img).expect("open_file_for_write");
    let new_payload: Vec<u8> = (0..5000u32).map(|i| ((i * 31 + 9) & 0xFF) as u8).collect();
    let fbase = fvol.to_bytes();
    attach_honest_trace_observer(&mut fvol, "reuse-file-e2");
    fvol.set_active_op("op-re2".into(), "c1".into(), "write".into(), 1);
    let got_ino = fvol
        .write_file("/new.txt", &new_payload)
        .expect("create /new.txt");
    fvol.clear_active_op();
    assert_eq!(got_ino, reused_ino);

    let fmatrix = exhaustive_subsets_for_last_op(&fbase, &fvol);
    let mut counts = MatrixCounts::default();
    let mut corrupted = Vec::new();
    for grp in &fmatrix.groups {
        for (sidx, st) in grp.subset_states.iter().enumerate() {
            let files = verify_cut_readable_and_survives_follow_up_write(
                &st.bytes,
                &format!("reuse-file-e2 grp={} sub={sidx}", grp.group_index),
                &mut counts,
            );
            assert_eq!(
                files.get("/keep.txt").map(Vec::as_slice),
                Some(b"KEEP-INTACT".as_slice())
            );
            if let Some(got) = files.get("/new.txt")
                && got != &new_payload
            {
                corrupted.push(format!(
                    "grp={} sub={sidx} kind={:?}: after e2fsck -fy, /new.txt exists with {} bytes instead of absent or {} bytes",
                    grp.group_index,
                    st.kind,
                    got.len(),
                    new_payload.len()
                ));
            }
        }
    }
    assert!(
        corrupted.is_empty(),
        "e2fsck -fy resurrected deleted inode as truncated/wrong /new.txt on {} Phase-2 cuts:\n{}",
        corrupted.len(),
        corrupted
            .iter()
            .take(5)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn fos_7tr81_fsck_validate_agrees_with_e2fsck_on_the_remaining_operations() {
    use ffsd::ext4_fs::Ext4Volume;

    let e2fsck = find_e2fsck_bin();
    let pid = std::process::id();
    let tmp = PathBuf::from(format!("/tmp/fos-e2probe-{pid}.ext4"));
    struct Clean1(PathBuf);
    impl Drop for Clean1 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }
    let _clean = Clean1(tmp.clone());

    let mut disagreements = Vec::new();
    let mut check_matrix = |op_label: &str, base: &[u8], vol: &Ext4Volume| {
        let matrix = exhaustive_subsets_for_last_op(base, vol);
        for grp in &matrix.groups {
            for (sidx, st) in grp.subset_states.iter().enumerate() {
                let fsck_ok = Ext4Volume::open_bytes(&st.bytes)
                    .ok()
                    .and_then(|v| v.fsck_validate().ok())
                    .is_some_and(|r| r.valid);
                std::fs::write(&tmp, &st.bytes).expect("write cut");
                let out = Command::new(e2fsck)
                    .args(["-f", "-n"])
                    .arg(&tmp)
                    .output()
                    .expect("run e2fsck");
                let stdout = String::from_utf8_lossy(&out.stdout);
                let e2_clean = out.status.success() && !stdout.contains("Fix? no");
                if fsck_ok != e2_clean {
                    let diag = stdout
                        .lines()
                        .filter(|l| {
                            !l.starts_with("Pass ")
                                && !l.starts_with("e2fsck ")
                                && !l.contains("WARNING")
                                && !l.trim().is_empty()
                        })
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" | ");
                    disagreements.push(format!(
                        "{op_label} grp={} sub={sidx} kind={:?}: fsck={fsck_ok} e2fsck={e2_clean} [{diag}]",
                        grp.group_index, st.kind
                    ));
                }
            }
        }
    };

    // 1. rmdir
    let mut vol = Ext4Volume::format_memory(64, "E2PRB").expect("format");
    vol.mkdir("/d1").expect("d1");
    vol.mkdir("/d2").expect("d2");
    vol.mkdir("/d1/sub").expect("sub");
    vol.write_file("/d1/a.txt", &vec![0x11u8; 5000]).expect("a");
    vol.write_file("/d2/b.txt", &vec![0x22u8; 5000]).expect("b");

    // 1a. dir_rename across parents
    let b = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "p-dirmv");
    vol.set_active_op("p1".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/sub", "/d2/sub").expect("dir mv");
    vol.clear_active_op();
    check_matrix("dir_rename", &b, &vol);

    // 1b. rmdir
    let b = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "p-rmdir");
    vol.set_active_op("p2".into(), "c1".into(), "rmdir".into(), 1);
    vol.rmdir("/d2/sub").expect("rmdir");
    vol.clear_active_op();
    check_matrix("rmdir", &b, &vol);

    // 1c. cross-dir rename over existing file
    let b = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "p-mvover");
    vol.set_active_op("p3".into(), "c1".into(), "mv".into(), 1);
    vol.rename("/d1/a.txt", "/d2/b.txt").expect("mv over");
    vol.clear_active_op();
    check_matrix("xdir_rename_over", &b, &vol);

    // 1d. truncate to 0 bytes
    let b = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "p-trunc");
    vol.set_active_op("p4".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/d2/b.txt", b"").expect("trunc");
    vol.clear_active_op();
    check_matrix("truncate_empty", &b, &vol);

    // 1e. 0-byte create
    let b = vol.to_bytes();
    attach_honest_trace_observer(&mut vol, "p-zero");
    vol.set_active_op("p5".into(), "c1".into(), "write".into(), 1);
    vol.write_file("/d1/zero.txt", b"").expect("zero");
    vol.clear_active_op();
    check_matrix("create_zero", &b, &vol);

    assert!(
        disagreements.is_empty(),
        "extra crash-cut disagreements ({}):\n{}",
        disagreements.len(),
        disagreements.join("\n")
    );
}

#[test]
fn fos_7tr81_a_client_admitted_before_a_failed_sync_gets_no_answer_from_memory() {
    use ffsd::ext4_fs::Ext4Volume;
    use ffsd::server::{
        ServeOptions, SocketRequest, encode_hex, encode_request_json, send_client_request,
        serve_unix_socket_with_options,
    };
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    use std::time::{Duration, Instant};

    let pid = std::process::id();
    let img_path = PathBuf::from(format!("/tmp/fos-stop-ro-{pid}.ext4"));
    let moved_path = PathBuf::from(format!("/tmp/fos-stop-ro-{pid}.ext4.moved"));
    let sock_path = PathBuf::from(format!("/tmp/fos-stop-ro-{pid}.sock"));
    struct Clean3(PathBuf, PathBuf, PathBuf);
    impl Drop for Clean3 {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(&self.1);
            let _ = std::fs::remove_file(&self.2);
        }
    }
    let _clean = Clean3(img_path.clone(), moved_path.clone(), sock_path.clone());

    let mut init = Ext4Volume::create_file(&img_path, 64, "STOPRO").expect("create");
    init.write_file("/keep.txt", b"SURVIVE-RO").expect("seed");
    drop(init);
    let durable_before = std::fs::read(&img_path).expect("read before");

    let opts = ServeOptions {
        max_concurrent_clients: 2,
        ..ServeOptions::default_for_mount(1)
    };
    std::thread::scope(|scope| {
        let img_ref = &img_path;
        let moved_ref = &moved_path;
        let sock_ref = &sock_path;
        let srv = scope.spawn(move || serve_unix_socket_with_options(img_ref, sock_ref, opts));
        let start = Instant::now();
        while !sock_ref.exists() {
            assert!(!srv.is_finished(), "server exited early");
            assert!(start.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(5));
        }

        // Pre-connect and admit BOTH clients before failing sync!
        let mut c1 = UnixStream::connect(sock_ref).expect("c1");
        let mut c2 = UnixStream::connect(sock_ref).expect("c2");
        c1.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        c2.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        std::thread::sleep(Duration::from_millis(20));

        // Move the backing image aside so `OpenOptions::open` fails in sync() even under root.
        std::fs::rename(img_ref, moved_ref).expect("move backing image");

        let req1 = encode_request_json(&SocketRequest {
            op: "write".to_owned(),
            client_id: "c1".to_owned(),
            mount_gen: Some(1),
            op_id: Some("op-ro-1".to_owned()),
            path: Some("/keep.txt".to_owned()),
            data_hex: Some(encode_hex(b"OVERWRITE")),
            ..SocketRequest::default()
        });
        c1.write_all(req1.as_bytes()).unwrap();
        c1.write_all(b"\n").unwrap();
        c1.flush().unwrap();
        let mut rep1 = String::new();
        BufReader::new(c1).read_line(&mut rep1).unwrap();
        assert!(
            rep1.contains("\"ok\":false") && rep1.contains("\"code\":\"OUTCOME_UNKNOWN\""),
            "c1 failed sync must report OUTCOME_UNKNOWN: {rep1}"
        );

        // Restore the backing image BEFORE already-admitted c2 sends a read!
        std::fs::rename(moved_ref, img_ref).expect("restore backing image");

        let req2 = encode_request_json(&SocketRequest {
            op: "cat".to_owned(),
            client_id: "c2".to_owned(),
            mount_gen: Some(1),
            path: Some("/keep.txt".to_owned()),
            ..SocketRequest::default()
        });
        c2.write_all(req2.as_bytes()).unwrap();
        c2.write_all(b"\n").unwrap();
        c2.flush().unwrap();
        let mut rep2 = String::new();
        BufReader::new(c2).read_line(&mut rep2).unwrap();
        assert!(
            rep2.contains("\"ok\":false") && rep2.contains("\"code\":\"OUTCOME_UNKNOWN\""),
            "already-admitted c2 read after failed sync must report OUTCOME_UNKNOWN: {rep2}"
        );

        // Shutdown on stopped volume must not flush dirty RAM blocks even though disk is writable again.
        let sd = send_client_request(
            sock_ref,
            &SocketRequest {
                op: "shutdown".to_owned(),
                client_id: "admin".to_owned(),
                mount_gen: Some(1),
                ..SocketRequest::default()
            },
        )
        .expect("shutdown");
        assert!(
            sd.contains("\"code\":\"OUTCOME_UNKNOWN\""),
            "shutdown on stopped volume must return OUTCOME_UNKNOWN: {sd}"
        );
        srv.join().expect("join").expect("clean exit");
    });

    assert_eq!(
        std::fs::read(&img_path).expect("read after"),
        durable_before,
        "stopped volume wrote bytes after backing file became writable again"
    );
}
