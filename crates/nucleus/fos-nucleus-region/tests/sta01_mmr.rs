#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_region::bootfs::blake3_hash;
use fos_nucleus_region::witness::{
    DurabilityClass, MmrEngine, RingAppendOutcome, WitnessError, WitnessKind, WitnessStore,
    compute_mmr_full_tree, verify_mmr_consistency_proof, verify_mmr_inclusion_proof,
};

fn deterministic_record_hash(stream_id: u64, seq: u64) -> [u8; 32] {
    let mut msg = [0u8; 32];
    msg[..8].copy_from_slice(b"sta01mmr");
    msg[8..16].copy_from_slice(&stream_id.to_le_bytes());
    msg[16..24].copy_from_slice(&seq.to_le_bytes());
    msg[24..32].copy_from_slice(&(seq.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
    blake3_hash(&msg)
}

#[test]
fn fos_gmu0o_5_mmr_matches_full_tree_oracle_at_powers_of_two_skewed_and_every_cut() {
    let mut alloc = AllocBudget::unlimited();
    let stream_id = 7u64;
    let mut engine = MmrEngine::new(stream_id);
    let mut leaves: Vec<[u8; 32]> = Vec::new();
    let mut roots: Vec<[u8; 32]> = Vec::new();

    // Exercise every size 1..=65: powers of two (1,2,4,8,16,32,64), skewed (3,5,7,11,15,17,31,33,63,65),
    // and every single intermediate crash cut!
    for n in 1u64..=65 {
        let rh = deterministic_record_hash(stream_id, n);
        leaves.push(rh);
        let inc = engine.append_leaf(&rh, &mut alloc).expect("append leaf");
        let full = compute_mmr_full_tree(stream_id, &leaves, &mut alloc).expect("full tree oracle");
        assert_eq!(inc.leaf_count, n);
        assert_eq!(inc.peak_count, n.count_ones() as usize);
        assert_eq!(inc.peaks_slice(), full.peaks_slice());
        assert_eq!(inc.frontier_hash, full.frontier_hash);
        assert_eq!(inc.mmr_root, full.mmr_root);
        roots.push(inc.mmr_root);

        // Verify inclusion proofs for boundary, middle, and tip leaves at key sizes.
        if matches!(
            n,
            1 | 2 | 3 | 4 | 5 | 7 | 8 | 9 | 15 | 16 | 17 | 31 | 32 | 33 | 63 | 64 | 65
        ) {
            for idx in [0u64, n / 2, n - 1] {
                let proof = engine.inclusion_proof_at(idx, n).expect("inclusion proof");
                verify_mmr_inclusion_proof(
                    stream_id,
                    &leaves[idx as usize],
                    n,
                    &inc.mmr_root,
                    &proof,
                )
                .expect("inclusion verifies against full-tree root");
            }
        }
    }

    // Verify consistency proofs across powers of two, skewed sizes, and arbitrary pairs!
    let checkpoints = [
        1u64, 2, 3, 4, 5, 7, 8, 9, 13, 16, 17, 23, 31, 32, 33, 47, 63, 64, 65,
    ];
    for &old_n in &checkpoints {
        for &new_n in &checkpoints {
            if new_n < old_n {
                continue;
            }
            let cproof = engine
                .consistency_proof_between(old_n, new_n)
                .expect("consistency proof");
            verify_mmr_consistency_proof(
                stream_id,
                old_n,
                &roots[(old_n - 1) as usize],
                new_n,
                &roots[(new_n - 1) as usize],
                &cproof,
            )
            .expect("consistency verifies");
        }
    }
}

#[test]
fn fos_gmu0o_5_refuses_swapped_leaf_wrong_height_truncated_frontier_and_other_stream_root() {
    let mut alloc = AllocBudget::unlimited();
    let stream_a = 101u64;
    let stream_b = 202u64;
    let mut eng_a = MmrEngine::new(stream_a);
    let mut eng_b = MmrEngine::new(stream_b);
    let mut leaves: Vec<[u8; 32]> = Vec::new();

    // Size 11 = 8 + 2 + 1 (3 peaks, skewed, height-3 + height-1 + height-0!)
    for n in 1u64..=11 {
        let rh = deterministic_record_hash(stream_a, n);
        leaves.push(rh);
        let _ = eng_a.append_leaf(&rh, &mut alloc).expect("append a");
        let _ = eng_b.append_leaf(&rh, &mut alloc).expect("append b");
    }
    let front_a = eng_a.frontier();
    let front_b = eng_b.frontier();
    // Identical leaves on two distinct streams MUST yield distinct roots (stream domain separation)!
    assert_ne!(front_a.mmr_root, front_b.mmr_root);

    let proof = eng_a.inclusion_proof_at(2, 11).expect("proof leaf 2");
    let clean = verify_mmr_inclusion_proof(stream_a, &leaves[2], 11, &front_a.mmr_root, &proof);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} mmr-inclusion {} 0 {clean:?}",
            leaves.len()
        );
    }
    clean.expect("clean proof verifies");

    // 1. Swapped leaf refused!
    let swapped = verify_mmr_inclusion_proof(stream_a, &leaves[3], 11, &front_a.mmr_root, &proof);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} mmr-swap {} 3 {swapped:?}",
            leaves.len()
        );
    }
    assert_eq!(swapped, Err(WitnessError::MmrRootMismatch));

    // 2. Wrong sibling height refused!
    let mut bad_height = proof;
    bad_height.siblings[0].height = 2;
    assert_eq!(
        verify_mmr_inclusion_proof(stream_a, &leaves[2], 11, &front_a.mmr_root, &bad_height),
        Err(WitnessError::InvalidMmrHeight)
    );

    // 3. Truncated frontier (missing peak) refused!
    let mut trunc_front = proof;
    trunc_front.peak_count -= 1;
    assert_eq!(
        verify_mmr_inclusion_proof(stream_a, &leaves[2], 11, &front_a.mmr_root, &trunc_front),
        Err(WitnessError::TruncatedFrontier)
    );

    // 4. Root from another stream (and proof against another stream) refused!
    assert_eq!(
        verify_mmr_inclusion_proof(stream_a, &leaves[2], 11, &front_b.mmr_root, &proof),
        Err(WitnessError::MmrRootMismatch)
    );
    assert_eq!(
        verify_mmr_inclusion_proof(stream_b, &leaves[2], 11, &front_b.mmr_root, &proof),
        Err(WitnessError::StreamMismatch)
    );

    // 5. Consistency proof negative controls: wrong height, truncated witness, cross-stream root!
    let old_root_a = eng_a.frontier_at(5).expect("front 5").mmr_root;
    let cproof = eng_a.consistency_proof_between(5, 11).expect("cproof");
    verify_mmr_consistency_proof(stream_a, 5, &old_root_a, 11, &front_a.mmr_root, &cproof)
        .expect("clean consistency");

    let mut bad_ch = cproof;
    bad_ch.witness_nodes[0].height += 1;
    assert_eq!(
        verify_mmr_consistency_proof(stream_a, 5, &old_root_a, 11, &front_a.mmr_root, &bad_ch),
        Err(WitnessError::InvalidMmrHeight)
    );

    let mut trunc_c = cproof;
    trunc_c.witness_count -= 1;
    assert_eq!(
        verify_mmr_consistency_proof(stream_a, 5, &old_root_a, 11, &front_a.mmr_root, &trunc_c),
        Err(WitnessError::TruncatedFrontier)
    );

    assert_eq!(
        verify_mmr_consistency_proof(stream_a, 5, &old_root_a, 11, &front_b.mmr_root, &cproof),
        Err(WitnessError::MmrRootMismatch)
    );
    assert_eq!(
        verify_mmr_consistency_proof(stream_b, 5, &old_root_a, 11, &front_b.mmr_root, &cproof),
        Err(WitnessError::StreamMismatch)
    );
}

#[test]
fn fos_gmu0o_5_post_truncation_retained_record_verifies_against_old_signed_head() {
    let mut alloc = AllocBudget::unlimited();
    let stream_id = 33u64;
    let mut eng = MmrEngine::new(stream_id);
    let mut leaves = Vec::new();
    for n in 1u64..=37 {
        let rh = deterministic_record_hash(stream_id, n);
        leaves.push(rh);
        let _ = eng.append_leaf(&rh, &mut alloc).expect("append");
    }

    // Record old signed heads at size 20 (skewed) and size 32 (power-of-two), plus current head 37.
    let old_head_20 = eng.frontier_at(20).expect("head 20");
    let old_head_32 = eng.frontier_at(32).expect("head 32");
    let cur_head_37 = eng.frontier();

    // Test BOTH a skewed truncation horizon (10) AND a power-of-two truncation horizon (16)!
    let stored = eng.stored_node_count();
    let dropped_10 = eng.truncate_prefix(10, &mut alloc).expect("truncate 10");
    assert!(dropped_10 > 0);
    // `fos-gmu0o.7`: the nodes it reports as dropped are gone from storage.
    assert_eq!(eng.stored_node_count(), stored - dropped_10);
    // Leaf 10 (seq 11) and leaf 17 (seq 18) are retained -> MUST verify against old_head_20!
    for &idx in &[10u64, 15, 17, 19] {
        let p20 = eng
            .inclusion_proof_at(idx, 20)
            .expect("post-trunc proof at 20");
        verify_mmr_inclusion_proof(
            stream_id,
            &leaves[idx as usize],
            20,
            &old_head_20.mmr_root,
            &p20,
        )
        .expect("retained record verifies against old signed head 20");
    }
    // Truncated leaf < 10 is no longer individually provable from retained storage.
    assert_eq!(
        eng.inclusion_proof_at(5, 20),
        Err(WitnessError::InvalidMmrProof)
    );

    // Advance truncation horizon to 16 -> retained leaves >= 16 STILL verify against old signed heads 20 & 32 AND current 37!
    let dropped_16 = eng.truncate_prefix(16, &mut alloc).expect("truncate 16");
    assert!(dropped_16 > 0);
    for &idx in &[16u64, 17, 19] {
        let p20 = eng
            .inclusion_proof_at(idx, 20)
            .expect("post-trunc-16 proof at 20");
        verify_mmr_inclusion_proof(
            stream_id,
            &leaves[idx as usize],
            20,
            &old_head_20.mmr_root,
            &p20,
        )
        .expect("retained record verifies against old signed head 20 after horizon 16");
        let p32 = eng
            .inclusion_proof_at(idx, 32)
            .expect("post-trunc-16 proof at 32");
        verify_mmr_inclusion_proof(
            stream_id,
            &leaves[idx as usize],
            32,
            &old_head_32.mmr_root,
            &p32,
        )
        .expect("retained record verifies against old signed head 32 after horizon 16");
        let p37 = eng
            .inclusion_proof_at(idx, 37)
            .expect("post-trunc-16 proof at 37");
        verify_mmr_inclusion_proof(
            stream_id,
            &leaves[idx as usize],
            37,
            &cur_head_37.mmr_root,
            &p37,
        )
        .expect("retained record verifies against current head 37 after horizon 16");
    }

    // Consistency proofs through truncation (`20 -> 32`, `20 -> 37`, `32 -> 37`) STILL verify!
    let c20_32 = eng.consistency_proof_between(20, 32).expect("c 20->32");
    verify_mmr_consistency_proof(
        stream_id,
        20,
        &old_head_20.mmr_root,
        32,
        &old_head_32.mmr_root,
        &c20_32,
    )
    .expect("consistency 20->32 holds after truncation");
    let c20_37 = eng.consistency_proof_between(20, 37).expect("c 20->37");
    verify_mmr_consistency_proof(
        stream_id,
        20,
        &old_head_20.mmr_root,
        37,
        &cur_head_37.mmr_root,
        &c20_37,
    )
    .expect("consistency 20->37 holds after truncation");
}

#[test]
fn fos_gmu0o_5_witness_store_frontier_ordering_recovery_recompute_and_legacy_no_root() {
    let mut alloc = AllocBudget::unlimited();

    // 1. Frontier must be flushed BEFORE covering commitment slot.
    let mut ws = WitnessStore::new_for_stream(9, 42, 64, 8);
    for i in 1u64..=5 {
        let _ = ws
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                &i.to_le_bytes(),
                true,
                &mut alloc,
            )
            .expect("append");
    }
    ws.inject_unflushed_frontier(4);
    let premature = ws.publish_commit_slot(true);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!("row=g1-observation {run} witness-unflushed 5 4 {premature:?}");
    }
    assert_eq!(premature, Err(WitnessError::FrontierNotFlushed));
    let _ = ws.flush_frontier_prefix().expect("flush frontier");
    assert_eq!(ws.publish_commit_slot(true), Ok(5));
    ws.acknowledge_sync(5).expect("covered prefix");
    ws.verify_invariants().expect("verified Sync");
    let root5 = ws.committed_mmr_root().expect("committed mmr root");
    let h3 = ws.record_hash_at(3).expect("record 3 hash");
    let p3 = ws.mmr_inclusion_proof_at(3, 5).expect("proof 3");
    verify_mmr_inclusion_proof(9, &h3, 5, &root5, &p3)
        .expect("proof verifies against committed slot");

    // 2. Recovery recomputes count/frontier/root and rejects tampered or truncated frontier!
    ws.inject_corrupt_persisted_frontier()
        .expect("corrupt frontier");
    let invariant = ws.verify_invariants();
    let ack = ws.acknowledge_sync(4);
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!("row=g1-observation {run} witness-proof 5 5 {invariant:?}-{ack:?}");
    }
    assert_eq!(invariant, Err(WitnessError::IntegrityRepairRequired));
    assert_eq!(ack, Err(WitnessError::IntegrityRepairRequired));
    assert!(!ws.records_slice()[3].sync_acknowledged);
    let damaged = ws.recover_after_power_loss();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        let refusal = damaged.as_ref().err();
        println!("row=g1-observation {run} witness-corrupt 5 5 {refusal:?}");
    }
    assert_eq!(damaged, Err(WitnessError::IntegrityRepairRequired));
    let _ = ws.flush_frontier_prefix().expect("restore frontier");
    ws.inject_truncated_persisted_frontier()
        .expect("truncate frontier");
    assert_eq!(
        ws.recover_after_power_loss(),
        Err(WitnessError::IntegrityRepairRequired)
    );
    let _ = ws.flush_frontier_prefix().expect("restore frontier again");
    let rep = ws.recover_after_power_loss().expect("clean recovery");
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} witness-stable {} 0 root-{}",
            rep.recovered_seq,
            rep.has_mmr_root && rep.mmr_root == root5,
        );
    }
    assert_eq!(rep.recovered_seq, 5);
    assert!(rep.has_mmr_root);
    assert_eq!(rep.mmr_root, root5);
    let verified = ws.verify_chain().expect("chain after recovery");
    assert_eq!(verified, 5);
    ws.inject_corrupt_record_hash(2).expect("break lower link");
    let broken = ws.verify_chain().unwrap_err();
    let refused = ws.acknowledge_sync(4).unwrap_err();
    let WitnessError::IntegrityBrokenChain { seq } = broken else {
        panic!("damaged record was not identified");
    };
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} witness-chain {verified} {seq} broken-link-ack-refused-{}",
            refused == broken
        );
    }
    assert_eq!(seq, 2);
    assert_eq!(refused, broken);
    assert!(!ws.records_slice()[3].sync_acknowledged);

    // 3. Legacy pre-MMR log still opens cleanly and reports NO root (`has_mmr_root == false`)!
    let mut legacy = WitnessStore::new_for_stream(12, 42, 32, 8);
    for i in 1u64..=3 {
        let _ = legacy
            .append_framed(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Sync,
                WitnessKind::Ordinary,
                &i.to_le_bytes(),
                true,
                &mut alloc,
            )
            .expect("legacy append");
    }
    assert_eq!(legacy.publish_legacy_commit_slot(true), Ok(3));
    assert!(!legacy.has_mmr_root());
    assert_eq!(legacy.committed_mmr_root(), None);
    let legacy_rep = legacy
        .recover_after_power_loss()
        .expect("legacy log recovers cleanly");
    assert_eq!(legacy_rep.recovered_seq, 3);
    assert!(!legacy_rep.has_mmr_root);
    assert_eq!(legacy_rep.mmr_root, [0u8; 32]);
    assert_eq!(
        legacy.acknowledge_sync(3),
        Err(WitnessError::PrefixNotStable)
    );
    legacy.flush_frontier_prefix().expect("rebuild proofs");
    assert_eq!(legacy.publish_commit_slot(true), Ok(3));
    legacy.acknowledge_sync(3).expect("new covering commitment");
    legacy.verify_invariants().expect("verified legacy prefix");
}

fn flushed(store: &mut WitnessStore, kind: WitnessKind) -> u64 {
    store
        .append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Sync,
            kind,
            b"operation",
            true,
            &mut AllocBudget::unlimited(),
        )
        .expect("flush test record")
}

fn mixed_labels() -> WitnessStore {
    let mut store = WitnessStore::new_for_stream(77, 42, 8, 2);
    assert_eq!(
        store.append_framed(
            42,
            42,
            1,
            1,
            0x80,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"restricted",
            true,
            &mut AllocBudget::unlimited(),
        ),
        Ok(1)
    );
    assert_eq!(flushed(&mut store, WitnessKind::EffectIntent(91)), 2);
    store
}

fn visible(store: &WitnessStore, clearance: u64) -> Vec<u64> {
    store
        .read_filtered(clearance, &mut AllocBudget::unlimited())
        .unwrap()
        .as_slice()
        .iter()
        .map(|record| record.seq)
        .collect()
}

#[test]
fn fos_im684_witness_reads_wait_for_publication() {
    let mut store = mixed_labels();
    let initial = visible(&store, 0x80);
    assert_eq!(
        store.verify_warm_journal_anchor(),
        Err(WitnessError::BootJournalMismatch)
    );
    assert_eq!(store.publish_commit_slot(true), Ok(2));
    store.acknowledge_sync(2).unwrap();
    assert_eq!(flushed(&mut store, WitnessKind::EffectReceipt(91)), 3);
    assert_eq!(
        store.append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Batched,
            WitnessKind::Ordinary,
            b"buffered",
            false,
            &mut AllocBudget::unlimited(),
        ),
        Ok(4)
    );
    let public = visible(&store, 0);
    let privileged = visible(&store, 0x80);
    store.verify_warm_journal_anchor().unwrap();
    assert_eq!(
        store.read_filtered(0, &mut AllocBudget::fail_on(1)).err(),
        Some(WitnessError::OutOfMemory)
    );
    let unanchored = store.publish_commit_slot(false).unwrap();
    assert_eq!(unanchored, 3);
    let published = visible(&store, 0);
    let stale = store.verify_warm_journal_anchor();
    store.flush_record(4).unwrap();
    assert_eq!(store.publish_commit_slot(true), Ok(4));
    store.verify_warm_journal_anchor().unwrap();
    let complete = visible(&store, 0);
    assert_eq!(store.rotate_checkpoint(4, false), Ok(0));
    assert_eq!(store.reclaim_segment(1), Ok(4));
    assert!(visible(&store, 0x80).is_empty());
    store.verify_warm_journal_anchor().unwrap();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} witness-views {} {unanchored} {}-{}-{}-{}-{}-{stale:?}",
            store.records_slice().len(),
            initial.len(),
            public.len(),
            privileged.len(),
            published.len(),
            complete.len()
        );
    }
    assert!(initial.is_empty());
    assert_eq!(public, [2]);
    assert_eq!(privileged, [1, 2]);
    assert_eq!(published, [2, 3]);
    assert_eq!(stale, Err(WitnessError::BootJournalMismatch));
    assert_eq!(complete, [2, 3, 4]);
}

#[test]
fn fos_im684_witness_reads_verify_hidden_records_and_the_warm_head() {
    enum Fault {
        Hidden,
        LegacyHidden,
        Proof,
        TornPeer,
    }
    let mut reads = 0;
    let mut anchors = 0;
    let mut allocations = 0;
    let faults = [
        Fault::Hidden,
        Fault::LegacyHidden,
        Fault::Proof,
        Fault::TornPeer,
    ];
    for fault in &faults {
        let mut store = mixed_labels();
        if matches!(fault, Fault::LegacyHidden) {
            assert_eq!(store.publish_legacy_commit_slot(true), Ok(2));
            assert_eq!(
                store.acknowledge_sync(2),
                Err(WitnessError::PrefixNotStable)
            );
        } else {
            assert_eq!(store.publish_commit_slot(true), Ok(2));
            store.acknowledge_sync(2).unwrap();
        }
        let journal = store.boot_journal();
        assert_eq!(visible(&store, 0), [2]);
        store.verify_warm_journal_anchor().unwrap();
        let expected = match fault {
            Fault::Hidden | Fault::LegacyHidden => {
                store.inject_corrupt_record_hash(1).unwrap();
                WitnessError::IntegrityBrokenChain { seq: 1 }
            }
            Fault::Proof => {
                store.inject_corrupt_persisted_frontier().unwrap();
                WitnessError::IntegrityRepairRequired
            }
            Fault::TornPeer => {
                store.inject_torn_peer_slot_preserving_group(1).unwrap();
                WitnessError::IntegrityRepairRequired
            }
        };
        let mut budget = AllocBudget::unlimited();
        reads += usize::from(store.read_filtered(0, &mut budget).err() == Some(expected));
        anchors += usize::from(store.verify_warm_journal_anchor() == Err(expected));
        allocations += budget.allocations;
        assert_eq!(store.boot_journal(), journal);
    }
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} witness-read-damage {} 1 {reads}-{anchors}-{allocations}",
            faults.len()
        );
    }
    assert_eq!((reads, anchors, allocations), (4, 4, 0));
}

#[test]
fn fos_im684_an_upgraded_stream_cannot_discard_its_sync_proof() {
    let mut store = WitnessStore::new_for_stream(77, 42, 8, 2);
    assert_eq!(flushed(&mut store, WitnessKind::Ordinary), 1);
    assert_eq!(store.publish_legacy_commit_slot(true), Ok(1));
    assert!(!store.recover_after_power_loss().unwrap().has_mmr_root);
    let expected = store.flush_frontier_prefix().unwrap();
    assert_eq!(store.publish_commit_slot(true), Ok(1));
    store.acknowledge_sync(1).unwrap();
    let journal = store.boot_journal();

    let downgrade = store.publish_legacy_commit_slot(true);
    let report = store.recover_after_power_loss().unwrap();
    let kept = report.has_mmr_root
        && report.mmr_root == expected.mmr_root
        && store.committed_mmr_root() == Some(expected.mmr_root)
        && journal == store.boot_journal();
    let checked = store.verify_invariants();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} sync-downgrade {} 1 {downgrade:?}-{kept}-{}",
            report.recovered_seq,
            checked.is_ok()
        );
    }
    assert_eq!(downgrade, Err(WitnessError::InvalidConfig));
    assert!(kept);
    assert_eq!(checked, Ok(()));
    assert_eq!(store.acknowledge_sync(1), Ok(()));
    assert_eq!(flushed(&mut store, WitnessKind::Ordinary), 2);
    assert_eq!(
        store.publish_legacy_commit_slot(false),
        Err(WitnessError::InvalidConfig)
    );
    assert_eq!(store.publish_commit_slot(true), Ok(2));
    store.acknowledge_sync(2).unwrap();
}

#[test]
fn fos_im684_a_broken_prefix_cannot_advance_or_be_reclaimed() {
    let mut store = WitnessStore::new(42, 8, 2);
    assert_eq!(flushed(&mut store, WitnessKind::EffectIntent(9)), 1);
    assert_eq!(store.publish_commit_slot(true), Ok(1));
    store.acknowledge_sync(1).unwrap();
    assert_eq!(store.rotate_checkpoint(1, false), Ok(1));
    let head = (store.boot_journal(), store.committed_mmr_root());
    store.advance_segment();
    assert_eq!(flushed(&mut store, WitnessKind::EffectReceipt(9)), 2);
    store.inject_corrupt_record_hash(1).unwrap();
    let publication = store.publish_commit_slot(true);
    let rotation = store.rotate_checkpoint(1, false);
    let reclaim = store.reclaim_segment(1);
    let held = (store.boot_journal(), store.committed_mmr_root()) == head;
    let broken = WitnessError::IntegrityBrokenChain { seq: 1 };
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} sync-corrupt-cut {} 1 {}-{}-{}-{held}",
            store.boot_journal().warm_seq,
            publication == Err(broken),
            rotation == Err(broken),
            reclaim == Err(broken)
        );
    }
    assert_eq!(publication, Err(broken));
    assert_eq!(rotation, Err(broken));
    assert_eq!(reclaim, Err(broken));
    assert_eq!(store.recover_unresolved_intents(), Err(broken));
    assert!(held);
    assert!(!store.records_slice()[0].reclaimed);
    assert_eq!(store.verify_chain(), Err(broken));
}

#[test]
fn fos_im684_a_flushed_receipt_cannot_settle_a_checkpointed_intent() {
    let mut store = WitnessStore::new(42, 8, 2);
    assert_eq!(flushed(&mut store, WitnessKind::EffectIntent(777)), 1);
    assert_eq!(store.publish_commit_slot(true), Ok(1));
    store.acknowledge_sync(1).unwrap();
    assert_eq!(store.rotate_checkpoint(1, false), Ok(1));
    store.advance_segment();
    assert_eq!(store.reclaim_segment(1), Ok(1));
    assert_eq!(flushed(&mut store, WitnessKind::EffectReceipt(777)), 2);
    let (ids, count) = store.recover_unresolved_intents().unwrap();
    let stable = store.boot_journal().warm_seq;
    assert_eq!(store.publish_commit_slot(true), Ok(2));
    let (_, settled) = store.recover_unresolved_intents().unwrap();
    let restart = store.recover_after_power_loss().unwrap();
    let (_, reopened) = store.recover_unresolved_intents().unwrap();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} sync-intent {} 2 {stable}-{count}-{}-{settled}-{reopened}",
            restart.recovered_seq, ids[0]
        );
    }
    assert_eq!(&ids[..count], &[777]);
    assert_eq!(
        (stable, settled, restart.recovered_seq, reopened),
        (1, 0, 2, 0)
    );
}

#[test]
fn fos_im684_checkpoint_overflow_never_returns_a_partial_intent_list() {
    let mut store = WitnessStore::new(42, 32, 2);
    // The receipt precedes intent 17. It cannot settle that later operation.
    assert_eq!(flushed(&mut store, WitnessKind::EffectReceipt(17)), 1);
    for id in 1..=16 {
        assert_eq!(flushed(&mut store, WitnessKind::EffectIntent(id)), id + 1);
    }
    assert_eq!(store.publish_commit_slot(true), Ok(17));
    assert_eq!(store.reclaim_segment(1), Err(WitnessError::PrefixNotStable));
    assert!(!store.records_slice().iter().any(|r| r.reclaimed));
    assert_eq!(store.rotate_checkpoint(17, false), Ok(16));
    store.advance_segment();
    assert_eq!(store.reclaim_segment(1), Ok(17));
    assert_eq!(flushed(&mut store, WitnessKind::EffectIntent(17)), 18);
    assert_eq!(store.publish_commit_slot(true), Ok(18));
    let full = store.recover_unresolved_intents();
    let refused = store.rotate_checkpoint(18, false);
    assert_eq!(full, Err(WitnessError::CheckpointCapacityExceeded));
    assert_eq!(refused, Err(WitnessError::CheckpointCapacityExceeded));
    assert_eq!(store.recover_after_power_loss().unwrap().recovered_seq, 18);
    assert_eq!(store.recover_unresolved_intents(), full);

    // A newer receipt frees one slot, but only after its publication.
    assert_eq!(flushed(&mut store, WitnessKind::EffectReceipt(1)), 19);
    assert_eq!(store.recover_unresolved_intents(), full);
    assert_eq!(store.publish_commit_slot(true), Ok(19));
    assert_eq!(store.rotate_checkpoint(19, true), Ok(16));
    let (pending, count) = store.recover_unresolved_intents().unwrap();
    let expected: Vec<u64> = (2..=17).collect();
    assert_eq!(&pending[..count], expected.as_slice());
    assert_eq!(store.rotate_checkpoint(19, false), Ok(16));
    let stale = store.rotate_checkpoint(17, false);
    assert_eq!(stale, Err(WitnessError::InvalidSequence));
    assert_eq!(store.reclaim_segment(2), Ok(2));
    let report = store.recover_after_power_loss().unwrap();
    let (again, n) = store.recover_unresolved_intents().unwrap();
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} sync-overflow {} 18 {refused:?}-{stale:?}-{n}-{}",
            report.recovered_seq,
            again[..n] == expected
        );
    }
    assert_eq!(&again[..n], expected.as_slice());
}

#[test]
fn fos_im684_sync_survives_successive_torn_slot_repairs() {
    // Retain the client's receipts independently of the slots and the recovered log.
    // Start the first fault on each physical slot. After a repair the generation
    // advances twice but the location of the newest slot has changed only once.
    for first in [1_u64, 2, 3] {
        let mut alloc = AllocBudget::unlimited();
        let mut store = WitnessStore::new_for_stream(23, 42, 16, 2);
        let mut receipts = Vec::new();
        for seq in 1..=first + 2 {
            let appended = store
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    &seq.to_le_bytes(),
                    true,
                    &mut alloc,
                )
                .expect("flush record and frontier");
            assert_eq!(appended, seq);
            if seq > 1 {
                // The new group's durable proof cannot authorize this record yet,
                // and must not invalidate the previous commitment.
                store.verify_invariants().expect("frontier ahead of slot");
                assert_eq!(
                    store.acknowledge_sync(seq),
                    Err(WitnessError::PrefixNotStable)
                );
            }
            assert_eq!(store.publish_commit_slot(true), Ok(seq));
            store.acknowledge_sync(seq).expect("client saw success");
            receipts.push(store.record_hash_at(seq).expect("hash at acknowledgement"));
            if seq < first {
                continue;
            }
            let slot = ((seq - 1) % 2) as usize;
            if seq == first + 2 {
                // A genuinely missing acknowledged record must not pass as a shorter
                // verified history, even when the remaining chain is self-consistent.
                store
                    .inject_damage_peer_slot_and_lose_tail(slot)
                    .expect("drop acknowledged group");
                let intact = store.verify_chain().expect("older prefix still valid");
                let missing = receipts
                    .iter()
                    .enumerate()
                    .find(|(i, hash)| store.record_hash_at(*i as u64 + 1).as_ref() != Some(*hash))
                    .map_or(0, |(i, _)| i + 1);
                let checked = store.verify_invariants().err();
                let rejected = store.recover_after_power_loss().err();
                if let Ok(run) = std::env::var("FOS_G1_RUN") {
                    println!(
                        "row=g1-observation {run} sync-lost-{first} {} {missing} {intact}-{checked:?}-{rejected:?}",
                        receipts.len()
                    );
                }
                assert_eq!(intact + 1, seq);
                assert_eq!(missing as u64, seq);
                assert_eq!(checked, Some(WitnessError::IntegrityRepairRequired));
                assert_eq!(rejected, Some(WitnessError::IntegrityRepairRequired));
                // A retry cannot replace the missing receipt with a new record
                // and declare it the eligible successor of the surviving slot.
                assert_eq!(
                    store.append_framed(
                        42,
                        42,
                        1,
                        1,
                        0,
                        DurabilityClass::Sync,
                        WitnessKind::Ordinary,
                        b"replacement",
                        true,
                        &mut alloc,
                    ),
                    Err(WitnessError::IntegrityRepairRequired)
                );
                assert_eq!(store.verify_chain(), Ok(intact));
                break;
            }
            store
                .inject_torn_peer_slot_preserving_group(slot)
                .expect("tear newest slot");
            for refused in [
                store.publish_commit_slot(true),
                store.publish_legacy_commit_slot(true),
                store.flush_record(seq).map(|()| seq),
                store.flush_frontier_prefix().map(|front| front.leaf_count),
            ] {
                assert_eq!(refused, Err(WitnessError::IntegrityRepairRequired));
            }
            let report = store
                .recover_after_power_loss()
                .expect("repair eligible group");
            let observed: Vec<_> = store
                .records_slice()
                .iter()
                .map(|r| r.record_hash)
                .collect();
            let repairs = seq - first + 1;
            let generation = report.repaired_slot_gen;
            let head = report.recovered_seq;
            let checked = store.verify_invariants();
            let preserved = observed == receipts;
            if let Ok(run) = std::env::var("FOS_G1_RUN") {
                println!(
                    "row=g1-observation {run} sync-repair-{first}-{repairs} {} 0 {head}-{generation}-{preserved}-{checked:?}",
                    receipts.len()
                );
            }
            assert!(preserved);
            assert_eq!(checked, Ok(()));
            assert!(report.repaired_torn_slot && report.media_fault_recorded);
            assert_eq!(report.rolled_forward_count, 1);
            assert_eq!(head, seq);
            assert_eq!(generation, seq + repairs);
            assert_eq!(store.media_fault_count(), repairs);
            let oracle = compute_mmr_full_tree(23, &receipts, &mut alloc).expect("receipt tree");
            assert_eq!(store.committed_mmr_root(), Some(oracle.mmr_root));
            let again = store.recover_after_power_loss().expect("second recovery");
            assert_eq!(again.recovered_seq, seq);
            assert!(!again.repaired_torn_slot);
            assert_eq!(again.rolled_forward_count, 0);
        }
    }
}

#[test]
fn fos_gmu0o_5_multi_group_crash_cuts_torn_slot_repair_and_ring_overflow_gap() {
    let mut alloc = AllocBudget::unlimited();

    // 1. Exhaustive crash-cut enumeration over a 3-group multi-group Sync append workload:
    //    Group 1: seq 1..=2 Sync; Group 2: seq 3..=5 Sync; Group 3: seq 6..=8 Sync.
    //    Every micro-step (append, partial flush, frontier flush, torn peer slot, commit, Sync ack)
    //    is a distinct crash cut. Every cut must recover a valid prefix containing all previously
    //    Sync-acknowledged records, matching a fresh full-tree MMR computation!
    const TOTAL_STEPS: usize = 25;
    let mut all_cut_hashes: Vec<(usize, Vec<[u8; 32]>)> = Vec::new();
    let mut signed_heads: Vec<(u64, [u8; 32])> = Vec::new();

    for cut in 0..=TOTAL_STEPS {
        let mut ws = WitnessStore::new_for_stream(17, 42, 64, 8);
        let mut acked_sync_seqs: Vec<u64> = Vec::new();
        let mut step = 0usize;
        let mut reached_torn_slot_cut = false;

        let mut tick = |cut_limit: usize| -> bool {
            step += 1;
            step <= cut_limit
        };

        // Group 1 (seq 1..=2)
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g1-r1",
                    false,
                    &mut alloc,
                )
                .expect("g1r1");
        }
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g1-r2",
                    false,
                    &mut alloc,
                )
                .expect("g1r2");
        }
        if tick(cut) {
            ws.flush_record(1).expect("flush 1");
        }
        if tick(cut) {
            ws.flush_record(2).expect("flush 2");
        }
        if tick(cut) {
            let _ = ws.flush_frontier_prefix().expect("front 2");
        }
        if tick(cut) {
            assert_eq!(ws.publish_commit_slot(true), Ok(2));
        }
        if tick(cut) {
            ws.acknowledge_sync(1).expect("ack 1");
            ws.acknowledge_sync(2).expect("ack 2");
            acked_sync_seqs.extend_from_slice(&[1, 2]);
        }

        // Group 2 (seq 3..=5) including a torn peer-slot cut right after flushing group 2!
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g2-r3",
                    false,
                    &mut alloc,
                )
                .expect("g2r3");
        }
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g2-r4",
                    false,
                    &mut alloc,
                )
                .expect("g2r4");
        }
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g2-r5",
                    false,
                    &mut alloc,
                )
                .expect("g2r5");
        }
        if tick(cut) {
            ws.flush_record(3).expect("flush 3");
        }
        if tick(cut) {
            ws.flush_record(4).expect("flush 4");
        }
        if tick(cut) {
            ws.flush_record(5).expect("flush 5");
        }
        if tick(cut) {
            let _ = ws.flush_frontier_prefix().expect("front 5");
        }
        if cut == 15 {
            // Exact Plan §20.1 torn peer slot cut (slot 1 damaged while slot 0 is intact at gen 1
            // and group 2 [seq 3..=5] is one complete publication-eligible flushed group).
            ws.inject_torn_peer_slot_preserving_group(1)
                .expect("inject torn slot 1");
            reached_torn_slot_cut = true;
        }
        if tick(cut) && !reached_torn_slot_cut {
            // step 15 normal path -> no-op marker for torn cut above
        }
        if tick(cut) {
            assert_eq!(ws.publish_commit_slot(true), Ok(5));
        }
        if tick(cut) {
            for s in 3..=5 {
                ws.acknowledge_sync(s).expect("ack g2");
                acked_sync_seqs.push(s);
            }
        }

        // Group 3 (seq 6..=8)
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g3-r6",
                    false,
                    &mut alloc,
                )
                .expect("g3r6");
        }
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g3-r7",
                    false,
                    &mut alloc,
                )
                .expect("g3r7");
        }
        if tick(cut) {
            let _ = ws
                .append_framed(
                    42,
                    42,
                    1,
                    1,
                    0,
                    DurabilityClass::Sync,
                    WitnessKind::Ordinary,
                    b"g3-r8",
                    false,
                    &mut alloc,
                )
                .expect("g3r8");
        }
        if tick(cut) {
            ws.flush_record(6).expect("flush 6");
        }
        if tick(cut) {
            ws.flush_record(7).expect("flush 7");
        }
        if tick(cut) {
            ws.flush_record(8).expect("flush 8");
        }
        if tick(cut) {
            let _ = ws.flush_frontier_prefix().expect("front 8");
        }
        if tick(cut) {
            assert_eq!(ws.publish_commit_slot(true), Ok(8));
            for s in 6..=8 {
                ws.acknowledge_sync(s).expect("ack g3");
                acked_sync_seqs.push(s);
            }
        }

        let rep = ws
            .recover_after_power_loss()
            .unwrap_or_else(|e| panic!("cut {cut} failed recovery: {e:?}"));
        if reached_torn_slot_cut {
            assert!(rep.repaired_torn_slot);
            assert!(rep.media_fault_recorded);
            assert_eq!(rep.repaired_slot_gen, 3); // S + 2 where S = 1!
            assert_eq!(ws.media_fault_count(), 1);
            assert_eq!(rep.recovered_seq, 5);
        }

        // Every previously acknowledged Sync record MUST survive in the recovered prefix.
        for &s in &acked_sync_seqs {
            assert!(
                s <= rep.recovered_seq,
                "cut {cut}: acknowledged Sync seq {s} lost (recovered_seq={})",
                rep.recovered_seq
            );
        }

        let rec_hashes: Vec<[u8; 32]> = ws.records_slice().iter().map(|r| r.record_hash).collect();
        assert_eq!(rec_hashes.len() as u64, rep.recovered_seq);
        all_cut_hashes.push((cut, rec_hashes.clone()));

        // Recovered MMR matches fresh full-tree calculation at EVERY crash cut!
        let fresh = compute_mmr_full_tree(17, &rec_hashes, &mut alloc).expect("fresh full tree");
        assert_eq!(ws.mmr_frontier().mmr_root, fresh.mmr_root);
        if rep.recovered_seq > 0 {
            assert!(rep.has_mmr_root);
            assert_eq!(rep.mmr_root, fresh.mmr_root);
            let last_h = ws.record_hash_at(rep.recovered_seq).expect("last hash");
            let inc = ws
                .mmr_inclusion_proof_at(rep.recovered_seq, rep.recovered_seq)
                .expect("inc proof");
            verify_mmr_inclusion_proof(17, &last_h, rep.recovered_seq, &fresh.mmr_root, &inc)
                .expect("cut inclusion proof verifies");
            for &(old_n, old_root) in &signed_heads {
                if old_n <= rep.recovered_seq {
                    let cp = ws
                        .mmr_consistency_proof(old_n, rep.recovered_seq)
                        .expect("cut consistency proof");
                    verify_mmr_consistency_proof(
                        17,
                        old_n,
                        &old_root,
                        rep.recovered_seq,
                        &fresh.mmr_root,
                        &cp,
                    )
                    .expect("cut consistency verifies");
                }
            }
            if !signed_heads.iter().any(|&(n, _)| n == rep.recovered_seq) {
                signed_heads.push((rep.recovered_seq, fresh.mmr_root));
            }
        }

        // Second recovery is strictly idempotent (`rolled_forward_count == 0`).
        let rep2 = ws.recover_after_power_loss().expect("idempotent recovery");
        assert_eq!(rep2.recovered_seq, rep.recovered_seq);
        assert_eq!(rep2.rolled_forward_count, 0);
        assert!(!rep2.repaired_torn_slot);
    }

    // Verify EVERY single crash cut recovered an exact prefix of the full committed log!
    let full_hashes = &all_cut_hashes.last().expect("final cut").1;
    assert_eq!(full_hashes.len(), 8);
    for (cut, rec_hashes) in &all_cut_hashes {
        assert_eq!(
            rec_hashes.as_slice(),
            &full_hashes[..rec_hashes.len()],
            "cut {cut} did not recover an exact prefix of the full log"
        );
    }

    // 2. Plan §20.1 negative control on torn peer slot:
    //    Two distinct sealed groups above intact slot (ambiguous) -> MUST REFUSE!
    let mut ambig = WitnessStore::new_for_stream(18, 42, 64, 8);
    let _ = ambig
        .append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"base",
            true,
            &mut alloc,
        )
        .expect("base");
    assert_eq!(ambig.publish_commit_slot(true), Ok(1));
    let _ = ambig
        .append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"gA",
            true,
            &mut alloc,
        )
        .expect("gA");
    ambig.seal_flush_group();
    let _ = ambig
        .append_framed(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Sync,
            WitnessKind::Ordinary,
            b"gB",
            true,
            &mut alloc,
        )
        .expect("gB");
    let _ = ambig.flush_frontier_prefix().expect("front");
    // An intact predecessor does not authorize collapsing two different
    // successor groups into a single publication.
    let before = ambig.committed_mmr_root();
    assert_eq!(
        ambig.recover_after_power_loss(),
        Err(WitnessError::IntegrityRepairRequired)
    );
    assert_eq!(ambig.committed_mmr_root(), before);
    assert_eq!(ambig.media_fault_count(), 0);
    assert_eq!(
        ambig.publish_commit_slot(true),
        Err(WitnessError::IntegrityRepairRequired)
    );
    assert_eq!(
        ambig.publish_legacy_commit_slot(true),
        Err(WitnessError::IntegrityRepairRequired)
    );
    assert_eq!(ambig.committed_mmr_root(), before);
    ambig
        .inject_torn_peer_slot_preserving_group(1)
        .expect("torn slot 1");
    assert_eq!(
        ambig.recover_after_power_loss(),
        Err(WitnessError::IntegrityRepairRequired)
    );

    // 3. Forced ring overflow leaves a framed `WitnessKind::GapRecord(dropped)` from the
    //    non-borrowable containment reserve even when ordinary region quota is full!
    let mut ring_ws = WitnessStore::new_for_stream(19, 42, 2, 4);
    ring_ws.set_ring_capacity(2).expect("ring cap 2");
    assert_eq!(
        ring_ws.append_with_ring_bound(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Async,
            WitnessKind::Ordinary,
            b"a1",
            false,
            &mut alloc,
        ),
        Ok(RingAppendOutcome::Appended(1))
    );
    assert_eq!(
        ring_ws.append_with_ring_bound(
            42,
            42,
            1,
            1,
            0,
            DurabilityClass::Async,
            WitnessKind::Ordinary,
            b"a2",
            false,
            &mut alloc,
        ),
        Ok(RingAppendOutcome::Appended(2))
    );
    for idx in 1u64..=3 {
        assert_eq!(
            ring_ws.append_with_ring_bound(
                42,
                42,
                1,
                1,
                0,
                DurabilityClass::Async,
                WitnessKind::Ordinary,
                b"overflow",
                false,
                &mut alloc,
            ),
            Ok(RingAppendOutcome::OverflowDropped { total_dropped: idx })
        );
    }
    assert_eq!(ring_ws.ring_overflow_dropped(), 3);
    ring_ws.flush_record(1).expect("flush 1");
    ring_ws.flush_record(2).expect("flush 2");
    let gap_seq = ring_ws
        .flush_pending_gap_record(42, 42, 1, 1, true, &mut alloc)
        .expect("emit gap record")
        .expect("expected gap seq");
    assert_eq!(gap_seq, 3);
    assert_eq!(ring_ws.ring_overflow_dropped(), 0);
    assert_eq!(ring_ws.records_slice()[2].kind, WitnessKind::GapRecord(3));
    assert_eq!(ring_ws.publish_commit_slot(true), Ok(3));
    ring_ws.verify_invariants().expect("gap record invariants");
}

#[test]
fn fos_gmu0o_5_python_sta01_e2e_harness_passes() {
    use std::path::PathBuf;
    use std::process::Command;

    let repo_root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("nucleus dir")
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf();
    let script = repo_root.join("scripts/test_sta01_e2e.py");
    let bin = env!("CARGO_BIN_EXE_fos-nucleus-region");
    let out = Command::new("python3")
        .args([
            "-IB",
            script.to_str().expect("utf8 script path"),
            "--bin",
            bin,
        ])
        .current_dir(&repo_root)
        .output()
        .expect("run scripts/test_sta01_e2e.py");
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "test_sta01_e2e.py failed (rc={:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        out.status.code()
    );
    assert!(
        stdout.contains("\"status\": \"passed\""),
        "expected passed status in test_sta01_e2e.py output:\n{stdout}"
    );
    assert!(
        stdout.contains("\"cases_passed\": 10"),
        "expected 10 passed STA.01 cases in test_sta01_e2e.py output:\n{stdout}"
    );
}
