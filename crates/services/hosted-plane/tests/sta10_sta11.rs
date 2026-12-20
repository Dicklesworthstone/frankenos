//! `STA.10 G2` (`fos-63ctu`: `fos-kv9h`, `fos-ppr6`, `fos-2s7k`) and
//! `STA.11 G2` (`fos-c2qsh`: `fos-2abt`, `fos-c42v`, `fos-ntyj`) integration tests.
#![forbid(unsafe_code)]

use hosted_plane::anchors::{
    AllowanceLedger, AsOfOutcome, UnknownReason, capture_anchor, export_checkpoint_closure,
    query_as_of, restore_into_fresh_profile, verify_anchor, verify_export_closure,
};
use hosted_plane::atlas::HostedAtlas;
use hosted_plane::json::{JsonValue, parse_json};
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use depotd::blake3_hex;
use std::env;
use std::fs;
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

    // Regression: HostedAtlas::apply MUST reject hash-chain prev_hash discontinuities!
    let mut bad_records = witness.records().to_vec();
    bad_records[1].prev_hash = "blake3:0000000000000000000000000000000000000000000000000000000000000000".into();
    assert!(matches!(
        HostedAtlas::rebuild_from_records(&bad_records),
        Err(PlaneError::ChainTampered(ref m)) if m.contains("hash chain discontinuity")
    ));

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

    assert_eq!(allowance.spend(&mut witness, "spend-1", "agent:a", 2, false).unwrap(), Some(1));
    // Spend the LAST allowance unit and lose the reply (`fos-c42v`)!
    assert_eq!(allowance.spend(&mut witness, "spend-last", "agent:a", 1, true).unwrap(), None);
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
    let genesis_digest = blake3_hex(genesis_atlas.to_query_json().to_canonical_string().as_bytes());
    assert_eq!(restored.atlas_digest, genesis_digest);
    assert_eq!(restored.allowance.remaining(), 0);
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
        digs.insert("rogue_component".into(), JsonValue::str_val("blake3:deadbeef"));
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

    let _ = fs::remove_dir_all(&src_root);
    let _ = fs::remove_dir_all(&restore_root);
}

#[test]
fn fos_2s7k_fos_ntyj_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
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
