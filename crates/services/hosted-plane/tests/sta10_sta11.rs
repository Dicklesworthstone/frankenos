//! `STA.10 G2` (`fos-63ctu`: `fos-kv9h`, `fos-ppr6`, `fos-2s7k`) and
//! `STA.11 G2` (`fos-c2qsh`: `fos-2abt`, `fos-c42v`, `fos-ntyj`) integration tests.
#![forbid(unsafe_code)]

use depotd::blake3_hex;
use hosted_plane::anchors::{
    AllowanceLedger, AsOfOutcome, UnknownReason, capture_anchor, export_checkpoint_closure,
    query_as_of, restore_into_fresh_profile, verify_anchor, verify_export_closure,
};
use hosted_plane::atlas::HostedAtlas;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use std::collections::BTreeSet;
use std::env;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

fn temp_profile(label: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("fos-sta1011-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn fos_kv9h_fos_ppr6_as_of_anchor_replay_divergent_chain_and_unknown_reasons() {
    let root = temp_profile("kv9h");
    let jail = ProfileJail::open(&root).unwrap();
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").unwrap();

    witness
        .append(
            "op-1",
            "agent:a",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess-1")),
                ("alias", JsonValue::str_val("a")),
                ("zone_id", JsonValue::str_val("zone-1")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ]),
        )
        .unwrap();
    witness
        .append(
            "op-2",
            "agent:a",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("state.write")),
                ("effect_result", JsonValue::str_val("v1")),
            ]),
        )
        .unwrap();

    let anchor = capture_anchor(&witness, 1, 2, "atlas_state").unwrap();

    // Append later writes -> re-evaluating receipt at authenticated cut 2 MUST match result_hash!
    witness
        .append(
            "op-3",
            "agent:a",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("state.write")),
                ("effect_result", JsonValue::str_val("v2-later")),
            ]),
        )
        .unwrap();
    match verify_anchor(&witness, 1, &anchor).unwrap() {
        AsOfOutcome::Verified { result_hash, .. } => assert_eq!(result_hash, anchor.result_hash),
        other => panic!("expected verified as-of cut, got {other:?}"),
    }

    // Same-sequence divergent chain MUST fail closed with DivergentChainAtSequence!
    let div_root = temp_profile("kv9h-div");
    let div_jail = ProfileJail::open(&div_root).unwrap();
    let mut div_w = HostedWitness::open(&div_jail, "witness.jsonl").unwrap();
    div_w
        .append(
            "op-1",
            "agent:a",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("sess-1")),
                ("alias", JsonValue::str_val("a")),
                ("zone_id", JsonValue::str_val("zone-1")),
                ("posture", JsonValue::str_val("COOPERATIVE_GATE")),
            ]),
        )
        .unwrap();
    div_w
        .append(
            "op-2",
            "agent:a",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("state.write")),
                ("effect_result", JsonValue::str_val("FORGED")),
            ]),
        )
        .unwrap();
    assert!(matches!(
        verify_anchor(&div_w, 1, &anchor),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("DivergentChainAtSequence")
    ));

    // `fos-ppr6`: cut beyond retention & uncaptured live table return distinct Unknown reasons!
    assert_eq!(
        query_as_of(&witness, 3, 2, "atlas_state").unwrap(),
        AsOfOutcome::Unknown {
            reason: UnknownReason::HistoryTruncated {
                requested_seq: 2,
                retention_floor_seq: 3,
            }
        }
    );
    assert_eq!(
        query_as_of(&witness, 1, 3, "live_kernel_procs").unwrap(),
        AsOfOutcome::Unknown {
            reason: UnknownReason::UncapturedLiveTable {
                table: "live_kernel_procs".into(),
            }
        }
    );

    // Regression: empty or NUL-containing table names MUST be refused to protect NUL-delimited BLAKE3 preimages!
    assert!(matches!(
        query_as_of(&witness, 1, 2, ""),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("NUL-free")
    ));
    assert!(matches!(
        capture_anchor(&witness, 1, 2, "atlas\0evil"),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("NUL-free")
    ));
    let mut nul_anchor = anchor.clone();
    nul_anchor.table = "atlas\0evil".into();
    assert!(matches!(
        verify_anchor(&witness, 1, &nul_anchor),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("NUL-containing")
    ));
    // Malformed anchor with empty cut_hash or live_* table MUST fail closed as ChainTampered
    // even when cut_seq is out of retention range!
    let mut live_anchor = anchor.clone();
    live_anchor.table = "live_kernel_procs".into();
    live_anchor.cut_hash = String::new();
    live_anchor.anchor_digest = blake3_hex(
        format!(
            "FOS-ANCHOR-V1\0{}\0{}\0{}\0{}",
            live_anchor.cut_seq, live_anchor.cut_hash, live_anchor.table, live_anchor.result_hash
        )
        .as_bytes(),
    );
    assert!(matches!(
        verify_anchor(&witness, 99, &live_anchor),
        Err(PlaneError::ChainTampered(_))
    ));

    // Regression: HostedAtlas::apply MUST reject hash-chain prev_hash discontinuities!
    let mut bad_records = witness.records().to_vec();
    bad_records[1].prev_hash =
        "blake3:0000000000000000000000000000000000000000000000000000000000000000".into();
    assert!(matches!(
        HostedAtlas::rebuild_from_records(&bad_records),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("hash chain discontinuity")
    ));

    // Batch N32: direct `HostedAtlas::apply` MUST reject tampered record hashes and
    // `OpCommit` principal/method mismatches, and `persist` MUST refuse symlinks.
    let mut bad_hash = witness.records().to_vec();
    bad_hash[0].record_hash =
        "blake3:1111111111111111111111111111111111111111111111111111111111111111".into();
    assert!(matches!(
        HostedAtlas::rebuild_from_records(&bad_hash),
        Err(PlaneError::ChainTampered(_))
    ));
    let sym_atlas_root = temp_profile("sta10-atlas-symlink");
    let sym_jail = ProfileJail::open(&sym_atlas_root).unwrap();
    let outside_target = sym_atlas_root.with_extension("outside.txt");
    fs::write(&outside_target, b"keep").unwrap();
    std::os::unix::fs::symlink(&outside_target, sym_atlas_root.join("atlas.view")).unwrap();
    let empty_atlas = HostedAtlas::empty();
    assert!(matches!(
        empty_atlas.persist(&sym_jail, "atlas.view"),
        Err(PlaneError::LivePathForbidden(_) | PlaneError::InvalidInput(_))
    ));
    assert_eq!(HostedAtlas::saved_seq(&sym_jail, "atlas.view"), None);
    assert_eq!(fs::read(&outside_target).unwrap(), b"keep");
    let _ = fs::remove_file(&outside_target);
    let _ = fs::remove_dir_all(&sym_atlas_root);

    let mismatch_root = temp_profile("sta10-opcommit-mismatch");
    let mismatch_jail = ProfileJail::open(&mismatch_root).unwrap();
    let mut mismatch_w = HostedWitness::open(&mismatch_jail, "witness.log").unwrap();
    let mut commit_as = |principal: &str, kind| {
        let method = JsonValue::obj(vec![("method", JsonValue::str_val("workspace.edit"))]);
        mismatch_w.append("op-mismatch-1", principal, kind, method)
    };
    commit_as("alice", WitnessKind::OpIntent).unwrap();
    // The log refuses such a record since `fos-zckc7.16`. The view refuses it too, because
    // an older writer may have left one.
    assert!(matches!(
        commit_as("mallory", WitnessKind::OpCommit),
        Err(PlaneError::OperationTaken(_))
    ));
    commit_as("alice", WitnessKind::OpCommit).unwrap();
    let mut forged = mismatch_w.records().to_vec();
    HostedAtlas::rebuild_from_records(&forged).unwrap();
    let commit = &mut forged[1];
    commit.principal = "mallory".into();
    let preimage = format!(
        "FOS-WITNESS-V1\0{}\0{}\0{}\0{}\0OpCommit\0{}",
        commit.seq,
        commit.prev_hash,
        commit.op_id,
        commit.principal,
        commit.payload.to_canonical_string()
    );
    commit.record_hash = blake3_hex(preimage.as_bytes());
    assert!(matches!(
        HostedAtlas::rebuild_from_records(&forged),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("principal/method mismatch")
    ));
    let _ = fs::remove_dir_all(&mismatch_root);

    let _ = fs::remove_dir_all(&root);
    let _ = fs::remove_dir_all(&div_root);
}

#[test]
fn fos_2abt_fos_c42v_deterministic_export_omitted_component_and_lost_reply_restore() {
    let src_root = temp_profile("sta11-src");
    let restore_root = temp_profile("sta11-restore");
    let jail = ProfileJail::open(&src_root).unwrap();
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").unwrap();
    let mut allowance = AllowanceLedger::replay_from_records(witness.records(), 3);

    assert_eq!(
        allowance
            .spend(&mut witness, "spend-1", "agent:a", 2, false)
            .unwrap(),
        Some(1)
    );
    // Spend the LAST allowance unit and lose the reply (`fos-c42v`)!
    assert_eq!(
        allowance
            .spend(&mut witness, "spend-last", "agent:a", 1, true)
            .unwrap(),
        None
    );
    assert_eq!(allowance.remaining(), 0);

    // `fos-2abt`: export fixed prefix twice -> byte-for-byte identical!
    let e1 = export_checkpoint_closure(&witness, witness.head_seq(), 3).unwrap();
    let e2 = export_checkpoint_closure(&witness, witness.head_seq(), 3).unwrap();
    assert_eq!(e1.canonical_bytes, e2.canonical_bytes);
    assert_eq!(e1.closure_digest, e2.closure_digest);

    // Omit one referenced checkpoint component -> verification MUST fail!
    let mut tampered = parse_json(std::str::from_utf8(&e1.canonical_bytes).unwrap()).unwrap();
    if let JsonValue::Object(ref mut obj) = tampered
        && let Some(JsonValue::Object(comps)) = obj.get_mut("components")
    {
        comps.remove("allowance_ledger");
    }
    assert!(matches!(
        verify_export_closure(tampered.to_canonical_string().as_bytes()),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("MissingCheckpointComponent")
    ));

    // `fos-c42v`: restore strictly from export bytes into a completely fresh profile!
    let mut restored = restore_into_fresh_profile(&e1.canonical_bytes, &restore_root).unwrap();
    let genesis_atlas = HostedAtlas::rebuild_from_records(witness.records()).unwrap();
    let genesis_digest = blake3_hex(
        genesis_atlas
            .to_query_json()
            .to_canonical_string()
            .as_bytes(),
    );
    assert_eq!(restored.atlas_digest, genesis_digest);
    assert_eq!(restored.allowance.remaining(), 0);

    // `fos-zckc7.23`: a profile that has something is refused and stays as it is,
    // whether a restore or a server wrote its log.
    let served = temp_profile("sta11-served");
    fs::write(served.join("witness.log"), "a record\n").unwrap();
    fs::set_permissions(&served, fs::Permissions::from_mode(0o755)).unwrap();
    for used in [&restore_root, &served] {
        let mode = || fs::metadata(used).unwrap().permissions().mode();
        let files = || {
            let names = fs::read_dir(used)
                .unwrap()
                .map(|entry| entry.unwrap().path());
            let read = names.map(|path| (fs::read(&path).unwrap(), path));
            read.collect::<BTreeSet<_>>()
        };
        let before = (files(), mode());
        assert!(!before.0.is_empty());
        assert!(matches!(
            restore_into_fresh_profile(&e1.canonical_bytes, used),
            Err(PlaneError::InvalidInput(ref m)) if m.contains("completely empty")
        ));
        assert_eq!((files(), mode()), before);
    }
    // Attempting another spend after restore MUST be refused (`AllowanceExhausted`)!
    assert!(matches!(
        restored.allowance.spend(&mut restored.witness, "spend-dup", "agent:a", 1, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceExhausted")
    ));

    // Regression: unexpected extra component_digests entry MUST fail closed, AND
    // allowance units > i64::MAX MUST fail closed instead of wrapping negative!
    let mut extra_digest = parse_json(std::str::from_utf8(&e1.canonical_bytes).unwrap()).unwrap();
    if let JsonValue::Object(ref mut obj) = extra_digest
        && let Some(JsonValue::Object(digs)) = obj.get_mut("component_digests")
    {
        digs.insert(
            "rogue_component".into(),
            JsonValue::str_val("blake3:deadbeef"),
        );
    }
    assert!(matches!(
        verify_export_closure(extra_digest.to_canonical_string().as_bytes()),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("UnexpectedCheckpointComponentDigest")
    ));
    let mut huge_ledger = AllowanceLedger::replay_from_records(&[], u64::MAX);
    assert!(matches!(
        huge_ledger.spend(&mut witness, "spend-overflow", "agent:a", (i64::MAX as u64) + 1, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("i64::MAX")
    ));

    // Regression: extra top-level export fields and non-canonical whitespace MUST fail closed!
    let mut extra_top = parse_json(std::str::from_utf8(&e1.canonical_bytes).unwrap()).unwrap();
    if let JsonValue::Object(ref mut obj) = extra_top {
        obj.insert("rogue_top".into(), JsonValue::str_val("evil"));
    }
    assert!(matches!(
        verify_export_closure(extra_top.to_canonical_string().as_bytes()),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("UnexpectedExportTopLevelField")
    ));
    let mut non_canon = e1.canonical_bytes.clone();
    non_canon.push(b' ');
    assert!(matches!(
        verify_export_closure(&non_canon),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("NonCanonicalExportBundle")
    ));

    // Regression: AllowanceLedger idempotency conflict (different principal or units),
    // cumulative spent_units > i64::MAX, unfiltered non-allowance OpCommit, and unresolved
    // OpIntent MUST all fail closed!
    assert!(matches!(
        allowance.spend(&mut witness, "spend-1", "agent:mallory", 2, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceOpIdConflict")
    ));
    assert!(matches!(
        allowance.spend(&mut witness, "spend-1", "agent:a", 99, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceOpIdConflict")
    ));
    let mut max_ledger = AllowanceLedger::replay_from_records(&[], u64::MAX);
    let max_root = temp_profile("sta11-max");
    let max_jail = ProfileJail::open(&max_root).unwrap();
    let mut max_w = HostedWitness::open(&max_jail, "witness.jsonl").unwrap();
    assert!(
        max_ledger
            .spend(&mut max_w, "max-1", "agent:a", i64::MAX as u64, false)
            .is_ok()
    );
    assert!(matches!(
        max_ledger.spend(&mut max_w, "max-2", "agent:a", 1, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("i64::MAX")
    ));
    // Unrelated OpCommit with `allowance_units` must NOT poison AllowanceLedger, while an
    // uncommitted `allowance.spend` OpIntent MUST block blind re-spend on replay!
    max_w
        .append(
            "unrelated-op",
            "agent:a",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("other.op")),
                ("allowance_units", JsonValue::Int(0)),
            ]),
        )
        .unwrap();
    max_w
        .append(
            "dangling-intent",
            "agent:a",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("allowance.spend")),
                ("allowance_units", JsonValue::Int(1)),
            ]),
        )
        .unwrap();
    let mut replayed_max = AllowanceLedger::replay_from_records(max_w.records(), u64::MAX);
    assert!(!replayed_max.settled_ops.contains("unrelated-op"));
    assert!(matches!(
        replayed_max.spend(&mut max_w, "dangling-intent", "agent:a", 1, false),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("AllowanceIntentUnresolved")
    ));
    // Export with overspent allowance MUST be refused by verify_export_closure!
    let overspent_exp = export_checkpoint_closure(&witness, witness.head_seq(), 1).unwrap();
    assert!(matches!(
        verify_export_closure(&overspent_exp.canonical_bytes),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("AllowanceLedgerOverspentOrOverflow")
    ));
    let _ = fs::remove_dir_all(&max_root);

    let _ = fs::remove_dir_all(&src_root);
    let _ = fs::remove_dir_all(&restore_root);
}

#[test]
fn fos_2s7k_fos_ntyj_python_e2e_harness_passes() {
    let bin =
        env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sta10_sta11_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sta10_sta11_e2e.py");
    assert!(
        out.status.success(),
        "test_sta10_sta11_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
