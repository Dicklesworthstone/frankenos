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
    use ffsd::recovery_binding::{BlockTraceEvent, ObservedBlockStream, PersistenceProfile, TraceEventKind};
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
    assert_eq!(one.groups[0].subset_states[0].bytes[0..BLOCK_SIZE], [0x00; BLOCK_SIZE]);
    assert_eq!(one.groups[0].subset_states[1].bytes[0..BLOCK_SIZE], b1);
    for ts in &one.groups[0].torn_states {
        if let CrashStateKind::TornSector {
            sectors_kept, ..
        } = ts.kind
        {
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
    let three_evs = vec![make_w(1, 0, wa), make_w(2, 1, wb), make_w(3, 2, wc), make_f(4)];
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
    assert_eq!(two_grp.groups[1].subset_states[0].bytes[2 * BLOCK_SIZE], 0x00);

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
    assert!(w1_all_other_tear3.bytes[off5..off5 + 3 * SECTOR_SIZE].iter().all(|&b| b == 0xBB));
    assert!(w1_all_other_tear3.bytes[off5 + 3 * SECTOR_SIZE..off5 + BLOCK_SIZE].iter().all(|&b| b == 0xAA));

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
    assert_eq!(sampled_a, sampled_b, "sampled subsets must be deterministic");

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
}

#[test]
fn fos_vt0q_integrated_campaign_and_python_e2e_harness() {
    let r1 = run_sto10_integrated().expect("run 1");
    let r2 = run_sto10_integrated().expect("run 2");
    assert!(r1.contains("\"all_passed\":true"), "r1: {r1}");
    assert_eq!(r1, r2, "crash campaign must be deterministic across clean fixtures");

    let bin = std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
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
