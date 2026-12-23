//! `STA.01 G1` (`fos-gmu0o.5`) Hosted Witness BLAKE3 MMR persistence, legacy
//! pre-MMR opening, tamper/truncation rejection on reopen, and `PL-effect`
//! two-barrier Sync append cost measurement tests.
#![forbid(unsafe_code)]

use hosted_plane::atlas::HostedAtlas;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::witness::{
    HOSTED_COMMIT_SLOT_BYTES, HOSTED_COMMIT_SLOT_MAX_BYTES, HostedWitness, PlaneError, ProfileJail,
    WitnessKind, bench_hosted_witness_sync, compute_hosted_mmr_frontier, parse_blake3_hex,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

fn fresh_profile_dir(tag: &str) -> PathBuf {
    let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("fos-sta01-hosted-{tag}-{pid}-{seq}-{now}"));
    fs::create_dir(&dir).expect("create fresh profile dir");
    dir
}

#[test]
fn fos_gmu0o_5_hosted_mmr_two_barrier_commit_and_reopen_parity() {
    let dir = fresh_profile_dir("parity");
    let jail = ProfileJail::open(&dir).expect("open jail");

    let mut w = HostedWitness::open_with_mmr(&jail, "witness.jsonl", 7).expect("open mmr witness");
    assert!(w.has_mmr_root());
    assert_eq!(w.stream_id(), 7);
    assert_eq!(w.commit_slot_gen(), 0);

    for i in 1..=9u64 {
        let (rec, slot) = w
            .append_sync_with_mmr(
                &format!("op-{i}"),
                "svc:warden",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![("seq_hint", JsonValue::Int(i as i64))]),
            )
            .expect("append sync with mmr");
        assert_eq!(rec.seq, i);
        assert_eq!(slot.leaf_count, i);
        assert_eq!(slot.committed_seq, i);
        assert_eq!(slot.slot_gen, i);
        assert_eq!(slot.stream_id, 7);
    }

    // Batch append pushes records 10..=12 atomically across the two durability barriers.
    let batch = vec![
        (
            String::from("op-10"),
            String::from("svc:warden"),
            WitnessKind::OpIntent,
            JsonValue::obj(vec![("batch", JsonValue::Int(10))]),
        ),
        (
            String::from("op-11"),
            String::from("svc:warden"),
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("batch", JsonValue::Int(11))]),
        ),
        (
            String::from("op-12"),
            String::from("svc:warden"),
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("batch", JsonValue::Int(12))]),
        ),
    ];
    let (batch_recs, batch_slot) = w
        .append_batch_sync_with_mmr(&batch)
        .expect("append batch sync with mmr");
    assert_eq!(batch_recs.len(), 3);
    assert_eq!(batch_slot.leaf_count, 12);
    assert_eq!(batch_slot.slot_gen, 10);

    // Both alternating commitment slots exist and stay strictly <= 512 bytes.
    for slot_idx in 0..2 {
        let meta = fs::metadata(w.commit_slot_path(slot_idx)).expect("commit slot metadata");
        assert_eq!(meta.len() as usize, HOSTED_COMMIT_SLOT_BYTES);
        assert!(meta.len() as usize <= HOSTED_COMMIT_SLOT_MAX_BYTES);
    }

    // Independent recomputation matches persisted MMR root and differs across stream IDs.
    let hashes: Vec<[u8; 32]> = w
        .records()
        .iter()
        .map(|r| parse_blake3_hex(&r.record_hash).expect("parse record hash"))
        .collect();
    let expected = compute_hosted_mmr_frontier(7, &hashes).expect("compute expected frontier");
    assert_eq!(w.mmr_root(), Some(expected.mmr_root));

    let other_stream =
        compute_hosted_mmr_frontier(99, &hashes).expect("compute other stream frontier");
    assert_ne!(expected.mmr_root, other_stream.mmr_root);
    assert_ne!(expected.frontier_hash, other_stream.frontier_hash);

    // Reopen via both open() and open_with_mmr() recomputes and accepts exact state.
    let reopened = HostedWitness::open_with_mmr(&jail, "witness.jsonl", 7).expect("reopen mmr");
    assert!(reopened.has_mmr_root());
    assert_eq!(reopened.mmr_root(), Some(expected.mmr_root));
    assert_eq!(reopened.commit_slot_gen(), 10);

    let reopened_generic = HostedWitness::open(&jail, "witness.jsonl").expect("reopen generic");
    assert!(reopened_generic.has_mmr_root());
    assert_eq!(reopened_generic.mmr_root(), Some(expected.mmr_root));

    // Opening with wrong stream_id fails closed.
    let wrong_stream = HostedWitness::open_with_mmr(&jail, "witness.jsonl", 8);
    assert!(matches!(wrong_stream, Err(PlaneError::ChainTampered(_))));
}

#[test]
fn fos_im684_hosted_sync_survives_successive_torn_slot_repairs() {
    // Tear both possible physical destinations. Exercise the repaired writer
    // directly, then exercise a writer that inferred the slot from disk again.
    for (first, reopen) in [(1_u64, false), (2, false), (1, true), (2, true)] {
        let dir = fresh_profile_dir("successive-tears");
        let jail = ProfileJail::open(&dir).unwrap();
        let open = || HostedWitness::open_with_mmr(&jail, "sync.jsonl", 23);
        let mut writer = open().unwrap();
        let mut receipts = Vec::new();
        let entry = |i: u64| {
            (
                format!("sync-{i}"),
                String::from("svc:warden"),
                WitnessKind::OpCommit,
                JsonValue::obj(vec![("seq", JsonValue::Int(i as i64))]),
            )
        };
        for i in 1..=first {
            let (batch, _) = writer.append_batch_sync_with_mmr(&[entry(i)]).unwrap();
            receipts.push(parse_blake3_hex(&batch[0].record_hash).unwrap());
        }
        let check = |log: &HostedWitness, accepted: &[[u8; 32]], generation| {
            assert_eq!(log.commit_slot_gen(), generation);
            assert_eq!(log.head_seq(), accepted.len() as u64);
            assert_eq!(log.records().len(), accepted.len());
            for (i, (record, hash)) in log.records().iter().zip(accepted).enumerate() {
                assert_eq!(record.seq, i as u64 + 1);
                assert_eq!(parse_blake3_hex(&record.record_hash).unwrap(), *hash);
            }
            let expected = compute_hosted_mmr_frontier(23, accepted).unwrap();
            assert_eq!(log.mmr_root(), Some(expected.mmr_root));
        };
        let first_slot = writer.commit_slot_path(first as usize % 2);
        let second_slot = writer.commit_slot_path(1 - first as usize % 2);
        fs::write(&first_slot, b"torn first publication").unwrap();
        let mut repaired = open().expect("first repair");
        check(&repaired, &receipts, first + 1);
        assert_eq!(repaired.recovery_events().len(), 1);
        assert_eq!(repaired.recovery_events()[0].kind, "torn_slot_repaired");
        let held = fs::read(&first_slot).unwrap();
        if reopen {
            repaired = open().expect("reopen the repaired stream");
            check(&repaired, &receipts, first + 1);
            assert!(repaired.recovery_events().is_empty());
        }
        // The second group spans two records, so batch size and generation
        // cannot stand in for the physical slot number.
        let (batch, slot) = repaired
            .append_batch_sync_with_mmr(&[entry(first + 1), entry(first + 2)])
            .unwrap();
        assert_eq!(slot.slot_gen, first + 2);
        assert_eq!(batch.len(), 2);
        for rec in batch {
            receipts.push(parse_blake3_hex(&rec.record_hash).unwrap());
        }
        assert_eq!(
            fs::read(&first_slot).unwrap(),
            held,
            "overwrote repaired slot"
        );
        fs::write(&second_slot, b"torn second publication").unwrap();
        let recovered = open().expect("second repair");
        check(&recovered, &receipts, first + 3);
        assert_eq!(recovered.recovery_events().len(), 1);
        assert_eq!(recovered.recovery_events()[0].kind, "torn_slot_repaired");
        let mut again = open().expect("stable after second repair");
        check(&again, &receipts, first + 3);
        assert!(again.recovery_events().is_empty());

        // A valid shorter log and matching frontier cannot replace a lost
        // acknowledged group when its slot is unreadable.
        let prefix = fs::read(again.log_path()).unwrap();
        let frontier = fs::read(again.frontier_path()).unwrap();
        let (lost, _) = again
            .append_batch_sync_with_mmr(&[entry(first + 3)])
            .unwrap();
        assert_eq!(lost[0].seq, receipts.len() as u64 + 1);
        fs::write(again.log_path(), prefix).unwrap();
        fs::write(again.frontier_path(), frontier).unwrap();
        fs::write(&first_slot, b"lost newest group").unwrap();
        assert!(matches!(
            open(),
            Err(PlaneError::ChainTampered(reason))
                if reason.contains("without eligible successor group")
        ));
    }
}

#[test]
fn fos_im684_hosted_only_one_linked_publication_can_follow_the_last_slot() {
    let dir = fresh_profile_dir("pending-group");
    let jail = ProfileJail::open(&dir).unwrap();
    let open = || HostedWitness::open_with_mmr(&jail, "batch.jsonl", 29);
    let mut log = open().unwrap();
    let entry = |i: i64| {
        (
            format!("batch-{i}"),
            String::from("svc:warden"),
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("i", JsonValue::Int(i))]),
        )
    };
    let slot0 = log.commit_slot_path(0);
    let slot1 = log.commit_slot_path(1);
    let frontier = log.frontier_path();
    let path = log.log_path().to_owned();
    log.append_batch_sync_with_mmr(&[entry(1)]).unwrap();
    let genesis = fs::read(&slot0).unwrap();
    let first = fs::read(&slot1).unwrap();
    log.append_batch_sync_with_mmr(&[entry(2), entry(3)])
        .unwrap();
    let second = fs::read(&slot0).unwrap();
    let root = log.mmr_root();

    // Barrier one reached disk. The write of the second commitment did not.
    fs::write(&slot0, &genesis).unwrap();
    let recovered = open().expect("complete the missing publication");
    assert_eq!(recovered.commit_slot_gen(), 2);
    assert_eq!(recovered.head_seq(), 3);
    assert_eq!(recovered.mmr_root(), root);
    assert_eq!(recovered.recovery_events().len(), 1);
    assert_eq!(recovered.recovery_events()[0].kind, "commit_rolled_forward");
    assert_eq!(fs::read(&slot0).unwrap(), second);
    assert_eq!(fs::read(&slot1).unwrap(), first);
    let clean = open().unwrap();
    assert!(clean.recovery_events().is_empty());
    assert_eq!(clean.commit_slot_gen(), 2);

    let snapshot = || {
        [&path, &frontier, &slot0, &slot1, &log.recovery_log_path()]
            .map(|file| fs::read(file).unwrap())
    };
    let refuse = || {
        let before = snapshot();
        assert!(matches!(open(), Err(PlaneError::ChainTampered(_))));
        assert_eq!(snapshot(), before, "rejected history was modified");
    };
    // Two identical nonempty slots do not form a lineage.
    fs::write(&slot1, &second).unwrap();
    refuse();
    fs::write(&slot1, &first).unwrap();

    // A legacy frontier verifies the covered prefix. It cannot vouch for
    // unpublished records. The next real publication upgrades the envelope.
    let envelope = parse_json(&fs::read_to_string(&frontier).unwrap()).unwrap();
    let old = envelope.get("frontier").unwrap().to_canonical_string();
    fs::write(&frontier, format!("{old}\n")).unwrap();
    assert_eq!(open().unwrap().mmr_root(), root);
    fs::write(&slot0, &genesis).unwrap();
    refuse();
    fs::write(&slot0, &second).unwrap();
    let mut clean = open().unwrap();
    clean.append_batch_sync_with_mmr(&[entry(4)]).unwrap();
    let upgraded = parse_json(&fs::read_to_string(&frontier).unwrap()).unwrap();
    assert_eq!(upgraded.get("schema").and_then(JsonValue::as_u64), Some(2));
    assert_eq!(open().unwrap().records(), clean.records());

    let third = fs::read(&slot1).unwrap();
    let all = fs::read(&path).unwrap();
    // A newline-terminated corrupt record is not a cut last line.
    fs::write(&path, [all.as_slice(), b"{}\n"].concat()).unwrap();
    refuse();
    fs::write(&path, &all).unwrap();

    // Both suffixes have valid chains, proofs and counts. The latest end
    // marker belongs to slot two, not slot one. Neither intact nor damaged
    // peers can convert two batches into one.
    fs::write(&slot1, &first).unwrap();
    fs::write(&slot0, &genesis).unwrap();
    refuse();
    fs::write(&slot0, b"torn").unwrap();
    refuse();
    fs::write(&path, [all.as_slice(), b"{\"seq\":5"].concat()).unwrap();
    refuse();
    fs::write(&slot1, &third).unwrap();
    refuse();
}

#[test]
fn fos_im684_atlas_rebuild_uses_only_the_verified_mmr_cut() {
    let dir = fresh_profile_dir("read-cut");
    let jail = ProfileJail::open(&dir).unwrap();
    let open = || HostedWitness::open_with_mmr(&jail, "events.log", 31);
    let rebuild = || HostedAtlas::rebuild_from_witness(&jail, "events.log", "atlas.view");
    let view = jail.resolve_rel("atlas.view").unwrap();
    let register = |writer: &mut HostedWitness, id: &str| {
        let data = JsonValue::obj(vec![
            ("session_id", JsonValue::str_val(id)),
            ("alias", JsonValue::str_val(id)),
            ("zone_id", JsonValue::str_val("sandbox")),
            ("posture", JsonValue::str_val("hosted")),
        ]);
        writer
            .append_sync_with_mmr(id, "agent", WitnessKind::SessionRegister, data)
            .unwrap()
    };
    let mut writer = open().unwrap();
    let (one, _) = register(&mut writer, "one");
    let first = rebuild().unwrap();
    let canonical = fs::read(&view).unwrap();
    assert_eq!(first.applied_seq, one.seq);
    assert_eq!(first.sessions.len(), 1);
    assert!(first.sessions.contains_key("one"));
    let slot0 = writer.commit_slot_path(0);
    let slot1 = writer.commit_slot_path(1);
    let frontier = writer.frontier_path();
    let genesis = fs::read(&slot0).unwrap();
    let before = fs::read(&frontier).unwrap();
    let (two, _) = register(&mut writer, "two");
    let submitted = fs::read(&frontier).unwrap();
    let snapshot = || [writer.log_path(), &frontier, &slot0, &slot1].map(|p| fs::read(p).unwrap());

    // Stop before submission. Even a complete, correctly hashed line cannot
    // move the cut by itself. A poisoned view carries no authority either.
    fs::write(&slot0, genesis).unwrap();
    fs::write(&frontier, before).unwrap();
    fs::write(&view, b"untrusted projection").unwrap();
    let old = snapshot();
    let clean = rebuild().unwrap();
    assert_eq!(clean.cut_digest(), first.cut_digest());
    assert_eq!(clean.sessions, first.sessions);
    assert_eq!(fs::read(&view).unwrap(), canonical);
    assert_eq!(snapshot(), old);
    assert!(!writer.recovery_log_path().exists());
    assert!(!dir.join("events.log.cut").exists());

    // The end marker is durable but no covering slot exists. Inspecting
    // the stream does not repair it, truncate it or publish a newer view.
    fs::write(&frontier, submitted).unwrap();
    let pending = snapshot();
    let unknown = matches!(rebuild(), Err(PlaneError::OutcomeUnknown(_)));
    let unchanged = snapshot() == pending && fs::read(&view).unwrap() == canonical;
    assert!(unknown && unchanged);
    assert!(!writer.recovery_log_path().exists());
    let settled = open().expect("complete publication under the writer lock");
    let next = rebuild().unwrap();
    assert_eq!(next.applied_seq, two.seq);
    assert_eq!(next.sessions.len(), 2);
    assert!(next.sessions.contains_key("two"));
    assert_ne!(next.cut_digest(), first.cut_digest());
    assert_eq!(
        next.cut_digest(),
        HostedAtlas::rebuild_from_records(settled.records())
            .unwrap()
            .cut_digest()
    );

    // Losing the newest acknowledged record leaves a valid chain of one.
    // A rebuild may neither accept it nor destroy the two-record view.
    let retained = fs::read(&view).unwrap();
    let old_line = format!("{}\n", one.to_json().to_canonical_string());
    fs::write(writer.log_path(), old_line).unwrap();
    let damaged = snapshot();
    let first_missing = damaged[0].iter().filter(|b| **b == b'\n').count() as u64 + 1;
    assert_eq!(first_missing, two.seq);
    let rejected = matches!(rebuild(), Err(PlaneError::ChainTampered(_)));
    let kept = snapshot() == damaged && fs::read(&view).unwrap() == retained;
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        println!(
            "row=g1-observation {run} atlas-cut {} 0 {}-{}-{}",
            settled.head_seq(),
            clean.applied_seq,
            next.applied_seq,
            next.sessions.len()
        );
        println!(
            "row=g1-observation {run} atlas-unsettled {} {} {unknown}-{unchanged}",
            settled.head_seq(),
            clean.applied_seq + 1
        );
        println!(
            "row=g1-observation {run} atlas-short {} {} {rejected}-{kept}",
            settled.head_seq(),
            first_missing
        );
    }
    assert!(rejected && kept);
}

#[test]
fn fos_gmu0o_5_hosted_legacy_pre_mmr_log_opens_without_fabricating_root() {
    let dir = fresh_profile_dir("legacy");
    let jail = ProfileJail::open(&dir).expect("open jail");

    let mut legacy = HostedWitness::open(&jail, "legacy.jsonl").expect("open legacy");
    assert!(!legacy.has_mmr_root());
    assert_eq!(legacy.mmr_root(), None);
    for i in 1..=4u64 {
        legacy
            .append(
                &format!("legacy-op-{i}"),
                "svc:legacy",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![("n", JsonValue::Int(i as i64))]),
            )
            .expect("legacy append");
    }

    // Reopening a legacy pre-MMR log with open_with_mmr must NOT fabricate a historical root.
    let mut reopened =
        HostedWitness::open_with_mmr(&jail, "legacy.jsonl", 1).expect("reopen legacy with mmr");
    assert_eq!(reopened.head_seq(), 4);
    assert!(!reopened.has_mmr_root());
    assert_eq!(reopened.mmr_root(), None);
    assert_eq!(reopened.mmr_frontier(), None);

    // Attempting an MMR Sync append onto an unmigrated legacy log refuses cleanly.
    let refused = reopened.append_sync_with_mmr(
        "mix-op",
        "svc:legacy",
        WitnessKind::OpCommit,
        JsonValue::obj(vec![]),
    );
    assert!(matches!(refused, Err(PlaneError::InvalidInput(_))));
}

#[test]
fn fos_gmu0o_5_hosted_reopen_rejects_tampered_and_truncated_frontier_and_slot() {
    let dir = fresh_profile_dir("tamper");
    let jail = ProfileJail::open(&dir).expect("open jail");

    let mut w = HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3).expect("open mmr");
    for i in 1..=5u64 {
        w.append_sync_with_mmr(
            &format!("t-op-{i}"),
            "svc:warden",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("i", JsonValue::Int(i as i64))]),
        )
        .expect("append");
    }

    let frontier_path = w.frontier_path();
    let slot0_path = w.commit_slot_path(0);
    let slot1_path = w.commit_slot_path(1);
    let orig_frontier = fs::read(&frontier_path).expect("read frontier");
    let orig_slot0 = fs::read(&slot0_path).expect("read slot0");
    let orig_slot1 = fs::read(&slot1_path).expect("read slot1");

    // 1. Truncated frontier sidecar rejected on reopen.
    fs::write(&frontier_path, &orig_frontier[..orig_frontier.len() / 2]).expect("truncate");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));

    // 2. Tampered byte inside frontier sidecar rejected on reopen.
    let mut bad_frontier = orig_frontier.clone();
    if let Some(pos) = bad_frontier.windows(7).position(|w| w == b"blake3:") {
        let flip_idx = pos + 7;
        bad_frontier[flip_idx] = if bad_frontier[flip_idx] == b'0' {
            b'1'
        } else {
            b'0'
        };
    }
    fs::write(&frontier_path, &bad_frontier).expect("write tampered frontier");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    fs::write(&frontier_path, &orig_frontier).expect("restore frontier");

    // 3. Corrupt newest commit slot (slot1, gen=5) WITH complete flushed successor group (seq 5
    //    above slot0's seq 4) -> Plan §20.1 repairs damaged slot to S + 2 (gen=6) & records fault!
    let mut bad_slot1 = orig_slot1.clone();
    bad_slot1[100] ^= 0xFF;
    fs::write(&slot1_path, &bad_slot1).expect("corrupt slot1");
    let recovered = HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3)
        .expect("repair torn slot1 with complete successor group");
    assert_eq!(recovered.commit_slot_gen(), 6);
    assert_eq!(recovered.mmr_root(), w.mmr_root());
    assert!(
        recovered
            .recovery_events()
            .iter()
            .any(|e| e.kind == "torn_slot_repaired")
    );

    // 4. Corrupt older peer slot (slot0) when NO successor group follows the intact slot -> REFUSED!
    fs::write(&slot0_path, &orig_slot0).expect("restore slot0");
    fs::write(&slot1_path, &orig_slot1).expect("restore slot1");
    let mut bad_slot0 = orig_slot0.clone();
    bad_slot0[100] ^= 0xFF;
    fs::write(&slot0_path, &bad_slot0).expect("corrupt slot0");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));

    // 5. Corrupt BOTH commit slots -> REFUSED!
    fs::write(&slot1_path, &bad_slot1).expect("corrupt slot1 again");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    fs::write(&slot0_path, &orig_slot0).expect("restore slot0");
    fs::write(&slot1_path, &orig_slot1).expect("restore slot1");

    // 6. Removing the last record OR last committed group -> REFUSED!
    let orig_log = fs::read_to_string(w.log_path()).expect("read log");
    let minus_last_record: String = orig_log.lines().take(4).map(|l| format!("{l}\n")).collect();
    fs::write(w.log_path(), minus_last_record).expect("remove last record");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    let minus_last_group: String = orig_log.lines().take(2).map(|l| format!("{l}\n")).collect();
    fs::write(w.log_path(), minus_last_group).expect("remove last group");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    fs::write(w.log_path(), &orig_log).expect("restore log");

    // 7. Removing one whole commit slot file -> REFUSED!
    fs::remove_file(&slot1_path).expect("remove whole slot1");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    fs::write(&slot1_path, &orig_slot1).expect("restore slot1");
    fs::remove_file(&slot0_path).expect("remove whole slot0");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "tamper.jsonl", 3),
        Err(PlaneError::ChainTampered(_))
    ));
    fs::write(&slot0_path, &orig_slot0).expect("restore slot0");
}

#[test]
fn fos_gmu0o_5_hosted_torn_last_line_recovery_and_whole_slot_removal_detection() {
    use std::io::Write as _;

    let dir = fresh_profile_dir("torn-tail");
    let jail = ProfileJail::open(&dir).expect("open jail");

    let mut w = HostedWitness::open_with_mmr(&jail, "crash.jsonl", 11).expect("open mmr");
    for i in 1..=4u64 {
        w.append_sync_with_mmr(
            &format!("ack-{i}"),
            "svc:warden",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("n", JsonValue::Int(i as i64))]),
        )
        .expect("append sync");
    }
    let committed_root = w.mmr_root().expect("committed root");

    // Simulate a crash leaving a half-written trailing line AFTER the last commitment.
    let torn_fragment = b"{\"kind\":\"OpCommit\",\"op_id\":\"ack-5\",\"payload\":{\"n\":5";
    {
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(w.log_path())
            .expect("open log for torn write");
        f.write_all(torn_fragment).expect("write torn fragment");
        f.sync_all().expect("sync torn write");
    }

    // Reopen MUST discard the torn tail, record the event durably, preserve all 4 acknowledged
    // records intact, and allow subsequent Sync appends cleanly!
    let mut recovered =
        HostedWitness::open_with_mmr(&jail, "crash.jsonl", 11).expect("recover torn tail");
    assert_eq!(recovered.head_seq(), 4);
    assert_eq!(recovered.records().len(), 4);
    assert_eq!(recovered.mmr_root(), Some(committed_root));
    assert_eq!(
        recovered.recovered_torn_tail_bytes(),
        torn_fragment.len() as u64
    );
    assert!(
        recovered
            .recovery_events()
            .iter()
            .any(|e| e.kind == "torn_tail_discarded" && e.at_seq == 4)
    );
    let rec_log = fs::read_to_string(recovered.recovery_log_path()).expect("read recovery log");
    assert!(rec_log.contains("\"event\":\"torn_tail_discarded\""));

    // Subsequent append + clean reopen succeeds without any lingering corruption.
    let (rec5, slot5) = recovered
        .append_sync_with_mmr(
            "ack-5-clean",
            "svc:warden",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![("n", JsonValue::Int(5))]),
        )
        .expect("append after torn-tail recovery");
    assert_eq!(rec5.seq, 5);
    assert_eq!(slot5.leaf_count, 5);
    let reopened = HostedWitness::open_with_mmr(&jail, "crash.jsonl", 11).expect("clean reopen");
    assert_eq!(reopened.head_seq(), 5);
    assert_eq!(reopened.recovered_torn_tail_bytes(), 0);

    // Negative control: a torn line AT OR BEFORE the committed slot (damaging committed seq 5)
    // must NEVER be silently discarded -> fails closed with ChainTampered!
    let good_bytes = fs::read(reopened.log_path()).expect("read good log");
    fs::write(reopened.log_path(), &good_bytes[..good_bytes.len() - 12])
        .expect("tear committed seq 5");
    assert!(matches!(
        HostedWitness::open_with_mmr(&jail, "crash.jsonl", 11),
        Err(PlaneError::ChainTampered(_))
    ));
}

#[test]
fn fos_gmu0o_5_hosted_sync_bench_measures_two_barrier_pl_effect() {
    use hosted_plane::json::{JsonValue, parse_json};
    use std::process::Command;

    let dir = fresh_profile_dir("bench");
    let jail = ProfileJail::open(&dir).expect("open jail");

    let report =
        bench_hosted_witness_sync(&jail, "bench.jsonl", 1, 10, 2).expect("run witness bench");
    assert_eq!(report.embedding, "Hosted");
    assert!(!report.linux_ratio_claimed);
    assert_eq!(report.samples, 10);
    assert_eq!(report.batch_size, 2);
    assert_eq!(report.leaf_count, 20);
    assert_eq!(report.durability_barriers, 2);
    assert_eq!(report.slot_bytes, HOSTED_COMMIT_SLOT_BYTES);
    assert!(report.slot_bytes <= HOSTED_COMMIT_SLOT_MAX_BYTES);
    assert!(report.p50_us <= report.p95_us);
    assert!(report.p95_us <= report.p99_us);
    assert!(report.p99_us <= report.max_us);
    assert!(report.throughput_ops_s >= 1);
    assert!(report.mmr_root.starts_with("blake3:"));
    assert!(report.frontier_hash.starts_with("blake3:"));

    // Also exercise the real `hosted-plane witness-bench` CLI binary end-to-end (`samples=32`,
    // `batch_size=1`, both `sync_all` durability barriers) and verify its JSON envelope.
    let cli_dir = fresh_profile_dir("bench-cli");
    let bin = env!("CARGO_BIN_EXE_hosted-plane");
    let out = Command::new(bin)
        .args([
            "witness-bench",
            "--profile",
            cli_dir.to_str().expect("utf8 cli_dir"),
            "--samples",
            "32",
            "--batch-size",
            "1",
        ])
        .output()
        .expect("run hosted-plane witness-bench");
    assert!(
        out.status.success(),
        "witness-bench CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8 bench stdout");
    let fs_info = Command::new("df")
        .args(["-T", cli_dir.to_str().expect("utf8 cli_dir")])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default();
    eprintln!("PL-EFFECT-HOSTED-FS={fs_info}");
    eprintln!("PL-EFFECT-HOSTED-MEASUREMENT={}", stdout.trim());
    let parsed = parse_json(stdout.trim()).expect("parse witness-bench json");
    assert_eq!(parsed.get("ok").and_then(JsonValue::as_bool), Some(true));
    assert_eq!(
        parsed.get("embedding").and_then(JsonValue::as_str),
        Some("Hosted")
    );
    assert_eq!(
        parsed
            .get("linux_ratio_claimed")
            .and_then(JsonValue::as_bool),
        Some(false)
    );
    assert_eq!(
        parsed
            .get("durability_barriers")
            .and_then(JsonValue::as_u64),
        Some(2)
    );
    assert_eq!(
        parsed.get("leaf_count").and_then(JsonValue::as_u64),
        Some(32)
    );
    let p50 = parsed
        .get("p50_us")
        .and_then(JsonValue::as_u64)
        .expect("p50_us");
    let p95 = parsed
        .get("p95_us")
        .and_then(JsonValue::as_u64)
        .expect("p95_us");
    let p99 = parsed
        .get("p99_us")
        .and_then(JsonValue::as_u64)
        .expect("p99_us");
    assert!(p50 <= p95 && p95 <= p99);
}
