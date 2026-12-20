//! `AGT.08 G2` (`fos-isw9w`: `fos-ocvk`, `fos-dbon`, `fos-ilfr`) and
//! `AGT.09 G2` (`fos-86dfk`: `fos-iqra`, `fos-gy2p`, `fos-6ybf`) integration tests.
#![forbid(unsafe_code)]

use hosted_plane::agent_plane::{
    BudgetError, BudgetLedger, CapsuleFieldSpec, Clearance, EpistemicValue, LiveBudgetCapture,
    assemble_situation_capsule, verify_capsule_receipt,
};
use hosted_plane::json::JsonValue;
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TMP: AtomicU64 = AtomicU64::new(1);

fn temp_profile(label: &str) -> PathBuf {
    let n = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
    let dir = env::temp_dir().join(format!("fos-agt0809-{label}-{}-{n}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[test]
fn fos_ocvk_fos_dbon_budget_carve_race_cleanup_protection_and_cancel_reconcile() {
    // `fos-ocvk`: total=100, cleanup=25, final_turn=15 -> available slice=60!
    // Race two 40-unit child carvings -> first wins (20 left), second refused, reserves untouched!
    let mut ledger = BudgetLedger::new(100, 25, 15).unwrap();
    assert_eq!(ledger.available(), 60);
    assert_eq!(ledger.carve_child("child-a", 40).unwrap(), 20);
    assert_eq!(
        ledger.carve_child("child-b", 40),
        Err(BudgetError::InsufficientAvailableBudget {
            requested: 40,
            available: 20,
        })
    );
    assert_eq!(ledger.cleanup_reserve(), 25);
    assert_eq!(ledger.final_turn_reserve(), 15);
    ledger.verify_conservation().unwrap();

    // `fos-dbon`: reserve max provider exposure (20), cancel, reconcile unknown conservatively,
    // and reject double release!
    assert_eq!(ledger.reserve_max_exposure("call-1", 20).unwrap(), 0);
    ledger.cancel_reservation("call-1").unwrap();
    assert_eq!(
        ledger.available(),
        0,
        "cancelled unresolved exposure must remain conservatively held"
    );
    assert_eq!(ledger.reconcile_exposure("call-1", None).unwrap(), (20, 0));
    assert_eq!(ledger.spent(), 20);
    assert_eq!(
        ledger.reconcile_exposure("call-1", Some(0)),
        Err(BudgetError::ReservationAlreadySettled("call-1".into()))
    );
    ledger.verify_conservation().unwrap();

    // Also verify partial observed usage refund conserves exact total!
    let mut l2 = BudgetLedger::new(100, 10, 10).unwrap();
    l2.reserve_max_exposure("call-2", 50).unwrap();
    l2.cancel_reservation("call-2").unwrap();
    assert_eq!(l2.reconcile_exposure("call-2", Some(12)).unwrap(), (12, 38));
    assert_eq!(l2.spent(), 12);
    assert_eq!(l2.available(), 68);
    assert!(matches!(
        l2.reconcile_exposure("call-2", Some(0)),
        Err(BudgetError::ReservationAlreadySettled(_))
    ));
    l2.verify_conservation().unwrap();
}

#[test]
fn fos_gy2p_fos_iqra_four_epistemic_states_and_live_capture_vs_old_receipt() {
    let root = temp_profile("agt09");
    let jail = ProfileJail::open(&root).unwrap();
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").unwrap();
    witness
        .append(
            "op-1",
            "agent:a",
            WitnessKind::SessionRegister,
            JsonValue::obj(vec![
                ("session_id", JsonValue::str_val("s1")),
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
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("n", JsonValue::Int(2))]),
        )
        .unwrap();

    let canary = "SECRET_CREDENTIAL_CANARY_4412";
    let specs = vec![
        CapsuleFieldSpec {
            key: "absent".into(),
            required_clearance: Clearance::Public,
            present: false,
            value: String::new(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "secret_key".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: canary.into(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "lagging".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "v1".into(),
            observed_cut: 1,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "lost_live".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "x".into(),
            observed_cut: 2,
            capture_lost: true,
        },
    ];

    let live1 = LiveBudgetCapture {
        capture_seq: 1,
        budget_spent: 10,
        budget_available: 70,
    };
    let cap1 =
        assemble_situation_capsule(&witness, Clearance::Internal, &live1, 1, &specs).unwrap();
    let raw1 = String::from_utf8(cap1.canonical_bytes.clone()).unwrap();
    assert!(
        !raw1.contains(canary),
        "Withheld field MUST NOT leak secret text"
    );
    assert_eq!(cap1.fields["absent"].tag(), "Missing");
    assert_eq!(cap1.fields["secret_key"].tag(), "Withheld");
    assert_eq!(cap1.fields["lagging"].tag(), "Stale");
    assert_eq!(cap1.fields["lost_live"].tag(), "Unknown");
    assert_eq!(
        cap1.fields["lagging"],
        EpistemicValue::Stale {
            field_key: "lagging".into(),
            observed_cut: 1,
            current_cut: 2,
        }
    );

    // `fos-iqra`: spend budget WITHOUT advancing Witness -> stale capture refused, fresh capture works,
    // AND old receipt `cap1` still verifies its exact original bytes!
    let live2 = LiveBudgetCapture {
        capture_seq: 2,
        budget_spent: 45,
        budget_available: 35,
    };
    assert!(matches!(
        assemble_situation_capsule(&witness, Clearance::Internal, &live2, 1, &specs),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("FreshLiveCaptureRequired")
    ));
    let cap2 =
        assemble_situation_capsule(&witness, Clearance::Internal, &live2, 2, &specs).unwrap();
    assert_eq!(cap2.witness_seq, cap1.witness_seq);
    assert_eq!(cap2.live_budget_spent, 45);
    assert_ne!(cap2.receipt_digest, cap1.receipt_digest);
    assert!(verify_capsule_receipt(&cap1));
    assert!(verify_capsule_receipt(&cap2));

    // Regression: unauthorized caller querying absent or capture-lost Secret fields MUST still
    // see `Withheld` (no existence/state oracle), and future `observed_cut > current_cut` MUST
    // return `Unknown` rather than `Known`!
    let extra_specs = vec![
        CapsuleFieldSpec {
            key: "absent_secret".into(),
            required_clearance: Clearance::Secret,
            present: false,
            value: String::new(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "lost_secret".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: canary.into(),
            observed_cut: 2,
            capture_lost: true,
        },
        CapsuleFieldSpec {
            key: "future_pub".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "unverified-future".into(),
            observed_cut: 99,
            capture_lost: false,
        },
    ];
    let cap3 =
        assemble_situation_capsule(&witness, Clearance::Public, &live2, 2, &extra_specs).unwrap();
    assert_eq!(cap3.fields["absent_secret"].tag(), "Withheld");
    assert_eq!(cap3.fields["lost_secret"].tag(), "Withheld");
    assert_eq!(cap3.fields["future_pub"].tag(), "Unknown");
    assert!(
        !String::from_utf8(cap3.canonical_bytes)
            .unwrap()
            .contains("unverified-future")
    );

    // Regression: duplicate field keys MUST fail closed (preventing a later Public spec from
    // overwriting a Secret/Withheld field), and mutating in-memory receipt fields MUST fail verify!
    let dup_specs = vec![
        CapsuleFieldSpec {
            key: "dup".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: canary.into(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "dup".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "spoof".into(),
            observed_cut: 2,
            capture_lost: false,
        },
    ];
    assert!(matches!(
        assemble_situation_capsule(&witness, Clearance::Public, &live2, 2, &dup_specs),
        Err(PlaneError::InvalidInput(ref m)) if m.contains("duplicate capsule field key")
    ));
    let mut tampered_cap = cap2.clone();
    tampered_cap.live_budget_spent = 0;
    assert!(!verify_capsule_receipt(&tampered_cap));

    // Regression: lagging/future absences MUST report Stale/Unknown (never Missing),
    // unauthorized Secret fields with huge observed_cut MUST emit Withheld (no cut oracle),
    // and forged capsule receipts (extra top-level keys, negative budget, bogus Stale cut)
    // MUST fail verify_capsule_receipt!
    let priority_specs = vec![
        CapsuleFieldSpec {
            key: "stale_absent".into(),
            required_clearance: Clearance::Public,
            present: false,
            value: String::new(),
            observed_cut: 1,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "future_absent".into(),
            required_clearance: Clearance::Public,
            present: false,
            value: String::new(),
            observed_cut: 99,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "secret_huge_cut".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: canary.into(),
            observed_cut: u64::MAX,
            capture_lost: false,
        },
    ];
    let cap_prio =
        assemble_situation_capsule(&witness, Clearance::Public, &live2, 2, &priority_specs)
            .unwrap();
    assert_eq!(cap_prio.fields["stale_absent"].tag(), "Stale");
    assert_eq!(cap_prio.fields["future_absent"].tag(), "Unknown");
    assert_eq!(cap_prio.fields["secret_huge_cut"].tag(), "Withheld");
    assert!(verify_capsule_receipt(&cap_prio));

    let mut extra_key_cap = cap2.clone();
    let mut parsed =
        hosted_plane::json::parse_json(std::str::from_utf8(&cap2.canonical_bytes).unwrap())
            .unwrap();
    if let JsonValue::Object(ref mut obj) = parsed {
        obj.insert("rogue".into(), JsonValue::Bool(true));
    }
    extra_key_cap.canonical_bytes = parsed.to_canonical_string().into_bytes();
    extra_key_cap.receipt_digest = depotd::blake3_hex(&extra_key_cap.canonical_bytes);
    assert!(!verify_capsule_receipt(&extra_key_cap));

    let mut bad_stale_cap = cap2.clone();
    bad_stale_cap.fields.insert(
        "lagging".into(),
        EpistemicValue::Stale {
            field_key: "other".into(),
            observed_cut: 2,
            current_cut: 2,
        },
    );
    let mut parsed2 =
        hosted_plane::json::parse_json(std::str::from_utf8(&cap2.canonical_bytes).unwrap())
            .unwrap();
    if let JsonValue::Object(ref mut obj) = parsed2
        && let Some(JsonValue::Object(fs_map)) = obj.get_mut("fields")
    {
        fs_map.insert("lagging".into(), bad_stale_cap.fields["lagging"].to_json());
    }
    bad_stale_cap.canonical_bytes = parsed2.to_canonical_string().into_bytes();
    bad_stale_cap.receipt_digest = depotd::blake3_hex(&bad_stale_cap.canonical_bytes);
    assert!(!verify_capsule_receipt(&bad_stale_cap));

    let _ = fs::remove_dir_all(&root);
}

#[test]
fn fos_ilfr_fos_6ybf_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_agt08_agt09_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_agt08_agt09_e2e.py");
    assert!(
        out.status.success(),
        "test_agt08_agt09_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
