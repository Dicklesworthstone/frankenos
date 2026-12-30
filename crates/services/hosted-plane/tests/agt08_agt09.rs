//! `AGT.08 G2` (`fos-isw9w`: `fos-ocvk`, `fos-dbon`, `fos-ilfr`) and
//! `AGT.09 G2` (`fos-86dfk`: `fos-iqra`, `fos-gy2p`, `fos-6ybf`) integration tests.
#![forbid(unsafe_code)]

use hosted_plane::agent_plane::{
    BudgetError, BudgetLedger, CapsuleFieldSpec, Clearance, EpistemicValue, LiveBudgetCapture,
    assemble_situation_capsule, assemble_situation_capsule_at_cut, verify_capsule_receipt,
};
use hosted_plane::bus::{FosUnixClient, HostedServer};
use hosted_plane::json::JsonValue;
use hosted_plane::witness::{HostedWitness, PlaneError, ProfileJail, WitnessKind};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_profile(label: &str) -> PathBuf {
    let dir = hosted_plane::witness::short_test_dir(label);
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
    assert_eq!(cap1.fields["absent"].tag(), "Absent");
    assert_eq!(cap1.fields["secret_key"].tag(), "Withheld");
    assert_eq!(cap1.fields["lagging"].tag(), "Stale");
    assert_eq!(cap1.fields["lost_live"].tag(), "Unknown");
    assert_eq!(
        cap1.fields["lagging"],
        EpistemicValue::Stale {
            value: JsonValue::str_val("v1"),
            as_of: "witness_seq:1".into(),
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
            value: JsonValue::str_val("v1"),
            as_of: "witness_seq:2".into(),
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

fn short_socket_profile(label: &str) -> PathBuf {
    let dir = hosted_plane::witness::short_test_dir(label);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create short socket dir");
    dir
}

struct CleanupDir(PathBuf);
impl Drop for CleanupDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Catches the old `handle_capsule_assemble` bug that served hardcoded test constants
/// (`prior-cut-value`, `missing_zone`, `lost_telemetry`, `CAPSULE_SECRET_CANARY_777`)
/// and verifies an honest empty slice for callers without any sessions.
#[test]
fn fos_iqra_live_capsule_from_state_and_empty_sessions_slice() {
    let root = CleanupDir(short_socket_profile("live"));
    let jail = ProfileJail::open(&root.0).expect("jail");
    let srv = HostedServer::start(jail).expect("start server");
    let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());

    // Live `capsule.assemble` for `"alice"` (introduced by FosUnixClient) builds real fields.
    let rep = cli
        .call(
            "alice",
            true,
            "op-cap-live-1",
            "capsule.assemble",
            JsonValue::obj(vec![("clearance", JsonValue::str_val("public"))]),
        )
        .expect("capsule.assemble");
    assert_eq!(rep.get("ok").and_then(JsonValue::as_bool), Some(true));
    let raw = rep.to_canonical_string();
    for forbidden in [
        "prior-cut-value",
        "missing_zone",
        "lost_telemetry",
        "stale_metric",
        "secret_custody_note",
        "CAPSULE_SECRET_CANARY_777",
    ] {
        assert!(
            !raw.contains(forbidden),
            "live capsule must not serve test constant `{forbidden}`: {raw}"
        );
    }
    let data = rep.get("data").expect("data");
    assert_eq!(
        data.get("receipt_verified").and_then(JsonValue::as_bool),
        Some(true)
    );
    let fields = data.get("fields").expect("fields");
    assert_eq!(
        fields
            .get("witness_head")
            .and_then(|f| f.get("state"))
            .and_then(JsonValue::as_str),
        Some("Known")
    );
    assert_eq!(
        fields
            .get("atlas_cut_digest")
            .and_then(|f| f.get("state"))
            .and_then(JsonValue::as_str),
        Some("Known")
    );
    assert_eq!(
        fields
            .get("caller_sessions")
            .and_then(|f| f.get("state"))
            .and_then(JsonValue::as_str),
        Some("Known")
    );
    let alice_sessions = fields
        .get("caller_sessions")
        .and_then(|f| f.get("value"))
        .and_then(JsonValue::as_str)
        .expect("alice sessions string");
    assert!(
        alice_sessions.starts_with("[\"sess_"),
        "alice should see her own live session: {alice_sessions}"
    );
    assert_eq!(
        fields
            .get("vault_custody")
            .and_then(|f| f.get("state"))
            .and_then(JsonValue::as_str),
        Some("Withheld")
    );

    // Caller with NO sessions gets an honest empty slice `[]` and `Absent` zone.
    {
        let st = srv.state().lock().expect("state lock");
        let head = st.witness().head_seq();
        let empty_cap = st
            .assemble_capsule_at_cut(head, "caller-without-sessions", Clearance::Public, None)
            .expect("assemble for caller without sessions");
        assert!(verify_capsule_receipt(&empty_cap));
        assert_eq!(
            empty_cap.fields.get("caller_sessions"),
            Some(&EpistemicValue::Known(JsonValue::str_val("[]")))
        );
        assert_eq!(
            empty_cap.fields.get("caller_zone"),
            Some(&EpistemicValue::Absent)
        );
        // Secret clearance at live cut reports real vault state (`locked`), never a canary.
        let sec_cap = st
            .assemble_capsule_at_cut(head, "caller-without-sessions", Clearance::Secret, None)
            .expect("secret clearance live capsule");
        assert!(verify_capsule_receipt(&sec_cap));
        assert_eq!(
            sec_cap.fields.get("vault_custody"),
            Some(&EpistemicValue::Known(JsonValue::str_val("locked")))
        );
        assert!(
            !String::from_utf8(sec_cap.canonical_bytes)
                .expect("utf8")
                .contains("CAPSULE_SECRET_CANARY_777")
        );
        // Refusal: future cut_seq > head_seq fails closed.
        assert!(
            st.assemble_capsule_at_cut(head + 1, "alice", Clearance::Public, None)
                .is_err()
        );
    }

    // Refusal: unapproved agent requesting `secret` clearance over nerve.sock is refused.
    let unapproved_secret = cli
        .call(
            "alice",
            true,
            "op-cap-secret-denied",
            "capsule.assemble",
            JsonValue::obj(vec![("clearance", JsonValue::str_val("secret"))]),
        )
        .expect("secret refusal reply");
    assert_eq!(
        unapproved_secret
            .get("error")
            .and_then(|e| e.get("code"))
            .and_then(JsonValue::as_str),
        Some("APPROVAL_REQUIRED")
    );

    // End alice's session -> alice now also receives an honest empty slice `[]`.
    let ended = cli
        .call(
            "alice",
            true,
            "op-end-alice",
            "session.end",
            JsonValue::obj(vec![]),
        )
        .expect("session.end");
    assert_eq!(ended.get("ok").and_then(JsonValue::as_bool), Some(true));
    {
        let st = srv.state().lock().expect("state lock");
        let head = st.witness().head_seq();
        let after_end = st
            .assemble_capsule_at_cut(head, "alice", Clearance::Public, None)
            .expect("assemble after session end");
        assert_eq!(
            after_end.fields.get("caller_sessions"),
            Some(&EpistemicValue::Known(JsonValue::str_val("[]")))
        );
        assert_eq!(
            after_end.fields.get("caller_zone"),
            Some(&EpistemicValue::Absent)
        );
    }

    assert!(srv.shutdown().expect("shutdown"));
}

/// Catches any implementation that reads current live state instead of the state at the
/// requested cut, or displays values observed after the cut as `Known`.
#[test]
fn fos_iqra_value_changed_after_cut_is_not_shown_as_current() {
    // 1. Direct `assemble_situation_capsule_at_cut` test on Witness with 2 cuts.
    let root = temp_profile("iqra-cut");
    let jail = ProfileJail::open(&root).expect("jail");
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
    let rec1 = witness
        .append(
            "op-cut-1",
            "agent:a",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("v", JsonValue::str_val("v1"))]),
        )
        .expect("rec1");
    let rec2 = witness
        .append(
            "op-cut-2",
            "agent:a",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("v", JsonValue::str_val("v2-post-cut"))]),
        )
        .expect("rec2");
    assert_ne!(rec1.record_hash, rec2.record_hash);

    let live = LiveBudgetCapture {
        capture_seq: 1,
        budget_spent: 0,
        budget_available: 100,
    };
    let specs = vec![
        CapsuleFieldSpec {
            key: "at_cut_val".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "v1".into(),
            observed_cut: 1,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "changed_after_cut".into(),
            required_clearance: Clearance::Public,
            present: true,
            value: "v2-post-cut".into(),
            observed_cut: 2,
            capture_lost: false,
        },
    ];
    let at_cut1 =
        assemble_situation_capsule_at_cut(&witness, 1, Clearance::Public, &live, 1, &specs)
            .expect("assemble at cut 1");
    assert!(verify_capsule_receipt(&at_cut1));
    assert_eq!(at_cut1.witness_seq, 1);
    assert_eq!(at_cut1.witness_hash, rec1.record_hash);
    assert_eq!(
        at_cut1.fields.get("at_cut_val"),
        Some(&EpistemicValue::Known(JsonValue::str_val("v1")))
    );
    assert_eq!(
        at_cut1
            .fields
            .get("changed_after_cut")
            .map(EpistemicValue::tag),
        Some("Unknown")
    );
    assert!(
        !String::from_utf8(at_cut1.canonical_bytes)
            .expect("utf8")
            .contains("v2-post-cut"),
        "post-cut value must not leak into cut-1 capsule"
    );
    // Refusal: cut ahead of witness head fails closed.
    assert!(
        assemble_situation_capsule_at_cut(&witness, 3, Clearance::Public, &live, 1, &specs)
            .is_err()
    );

    // 2. End-to-end live `HostedServer`: budget & session change AFTER cut are NOT shown at earlier cut.
    let srv_root = CleanupDir(short_socket_profile("cut"));
    let srv_jail = ProfileJail::open(&srv_root.0).expect("srv jail");
    let srv = HostedServer::start(srv_jail).expect("start srv");
    let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
    cli.introduce("alice").expect("introduce alice");

    let (cut_before, cut_before_hash) = {
        let st = srv.state().lock().expect("lock");
        (
            st.witness().head_seq(),
            st.witness().head_hash().to_string(),
        )
    };
    // Mutate state AFTER `cut_before`: spend 200 budget and register `"bob"`.
    let r_res = cli
        .call(
            "alice",
            true,
            "op-exp-res",
            "exposure.reserve",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("post-cut-res")),
                ("max_exposure", JsonValue::Int(200)),
            ]),
        )
        .expect("reserve");
    assert_eq!(r_res.get("ok").and_then(JsonValue::as_bool), Some(true));
    let r_rec = cli
        .call(
            "alice",
            true,
            "op-exp-rec",
            "exposure.reconcile",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("post-cut-res")),
                ("actual_usage", JsonValue::Int(200)),
            ]),
        )
        .expect("reconcile");
    assert_eq!(r_rec.get("ok").and_then(JsonValue::as_bool), Some(true));
    cli.introduce("bob").expect("introduce bob after cut");

    {
        let st = srv.state().lock().expect("lock");
        let head = st.witness().head_seq();
        assert!(head > cut_before);

        // At `cut_before`: budget_available is still 850 (1000 - 100 - 50) and bob had no session yet!
        let cap_before = st
            .assemble_capsule_at_cut(cut_before, "bob", Clearance::Public, None)
            .expect("capsule at cut_before");
        assert!(verify_capsule_receipt(&cap_before));
        assert_eq!(cap_before.witness_seq, cut_before);
        assert_eq!(cap_before.witness_hash, cut_before_hash);
        assert_eq!(
            cap_before.fields.get("budget_available"),
            Some(&EpistemicValue::Known(JsonValue::str_val("850")))
        );
        assert_eq!(
            cap_before.fields.get("caller_sessions"),
            Some(&EpistemicValue::Known(JsonValue::str_val("[]")))
        );
        assert_eq!(
            cap_before.fields.get("caller_zone"),
            Some(&EpistemicValue::Absent)
        );
        // Secret clearance at prior cut: vault has no historical snapshot -> Unknown, not current value.
        let cap_before_sec = st
            .assemble_capsule_at_cut(cut_before, "bob", Clearance::Secret, None)
            .expect("secret capsule at cut_before");
        assert_eq!(
            cap_before_sec
                .fields
                .get("vault_custody")
                .map(EpistemicValue::tag),
            Some("Unknown")
        );

        // At current `head`: budget_available is 650 and bob's session is now visible.
        let cap_now = st
            .assemble_capsule_at_cut(head, "bob", Clearance::Public, None)
            .expect("capsule at head");
        assert_eq!(
            cap_now.fields.get("budget_available"),
            Some(&EpistemicValue::Known(JsonValue::str_val("650")))
        );
        let Some(EpistemicValue::Known(JsonValue::Str(bob_sess))) =
            cap_now.fields.get("caller_sessions")
        else {
            panic!("expected Known bob sessions at head");
        };
        assert!(
            bob_sess.starts_with("[\"sess_"),
            "bob session at head: {bob_sess}"
        );
    }

    assert!(srv.shutdown().expect("shutdown srv"));
    let _ = fs::remove_dir_all(&root);
}

/// Catches any clearance leak (value, existence, length, or cut oracle) where a field
/// above the caller's clearance alters either the answer or its serialized byte size.
#[test]
fn fos_iqra_field_above_clearance_changes_neither_answer_nor_size() {
    let root = temp_profile("iqra-clearance-ni");
    let jail = ProfileJail::open(&root).expect("jail");
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
    witness
        .append(
            "op-ni-1",
            "agent:a",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("n", JsonValue::Int(1))]),
        )
        .expect("rec1");
    witness
        .append(
            "op-ni-2",
            "agent:a",
            WitnessKind::SessionEvent,
            JsonValue::obj(vec![("n", JsonValue::Int(2))]),
        )
        .expect("rec2");

    let live = LiveBudgetCapture {
        capture_seq: 1,
        budget_spent: 5,
        budget_available: 95,
    };
    let variants = [
        CapsuleFieldSpec {
            key: "secret_field".into(),
            required_clearance: Clearance::Secret,
            present: false,
            value: String::new(),
            observed_cut: 1,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "secret_field".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: "tiny".into(),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "secret_field".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: "S".repeat(4096),
            observed_cut: 2,
            capture_lost: false,
        },
        CapsuleFieldSpec {
            key: "secret_field".into(),
            required_clearance: Clearance::Secret,
            present: true,
            value: "X".repeat(8192),
            observed_cut: u64::MAX,
            capture_lost: true,
        },
    ];

    let public_base_spec = CapsuleFieldSpec {
        key: "public_field".into(),
        required_clearance: Clearance::Public,
        present: true,
        value: "visible".into(),
        observed_cut: 2,
        capture_lost: false,
    };

    for caller_clearance in [Clearance::Public, Clearance::Internal] {
        let mut baseline_bytes: Option<Vec<u8>> = None;
        let mut baseline_digest: Option<String> = None;
        for secret_spec in &variants {
            let specs = vec![public_base_spec.clone(), secret_spec.clone()];
            let cap =
                assemble_situation_capsule_at_cut(&witness, 2, caller_clearance, &live, 1, &specs)
                    .expect("assemble for lower clearance");
            assert!(verify_capsule_receipt(&cap));
            if let Some(ref expected_bytes) = baseline_bytes {
                assert_eq!(
                    cap.canonical_bytes.len(),
                    expected_bytes.len(),
                    "field above {caller_clearance:?} must not change response size"
                );
                assert_eq!(
                    &cap.canonical_bytes, expected_bytes,
                    "field above {caller_clearance:?} must not change response bytes"
                );
                assert_eq!(
                    Some(&cap.receipt_digest),
                    baseline_digest.as_ref(),
                    "field above {caller_clearance:?} must not change receipt digest"
                );
            } else {
                baseline_bytes = Some(cap.canonical_bytes);
                baseline_digest = Some(cap.receipt_digest);
            }
        }
    }

    // Sanity check: an authorized `Secret` caller DOES observe the distinct sizes/values.
    let sec_small = assemble_situation_capsule_at_cut(
        &witness,
        2,
        Clearance::Secret,
        &live,
        1,
        &[public_base_spec.clone(), variants[1].clone()],
    )
    .expect("secret small");
    let sec_large = assemble_situation_capsule_at_cut(
        &witness,
        2,
        Clearance::Secret,
        &live,
        1,
        &[public_base_spec, variants[2].clone()],
    )
    .expect("secret large");
    assert!(sec_large.canonical_bytes.len() > sec_small.canonical_bytes.len() + 4000);
    assert_ne!(sec_large.receipt_digest, sec_small.receipt_digest);

    let _ = fs::remove_dir_all(&root);
}

/// Catches `assemble_capsule_at_cut` building `LiveBudgetCapture` from `self.recorded` at `head`
/// instead of from the reconstructed `Recorded` state at `cut_seq`, leaking post-cut spend into a
/// historical cut receipt.
#[test]
fn fos_iqra_historical_cut_does_not_leak_post_cut_live_budget() {
    use hosted_plane::json::parse_json;

    let srv_root = CleanupDir(short_socket_profile("cut-torn"));
    let srv_jail = ProfileJail::open(&srv_root.0).expect("srv jail");
    let srv = HostedServer::start(srv_jail).expect("start srv");
    let mut cli = FosUnixClient::new(srv.nerve_socket().to_path_buf());
    cli.introduce("alice").expect("introduce alice");

    let cut_before = {
        let st = srv.state().lock().expect("lock");
        st.witness().head_seq()
    };

    let res_reply = cli
        .call(
            "alice",
            true,
            "op-torn-res",
            "exposure.reserve",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("post-cut")),
                ("max_exposure", JsonValue::Int(200)),
            ]),
        )
        .expect("reserve");
    assert_eq!(
        res_reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "exposure.reserve must succeed before verifying historical cut isolation: {res_reply:?}"
    );
    let rec_reply = cli
        .call(
            "alice",
            true,
            "op-torn-rec",
            "exposure.reconcile",
            JsonValue::obj(vec![
                ("res_id", JsonValue::str_val("post-cut")),
                ("actual_usage", JsonValue::Int(200)),
            ]),
        )
        .expect("reconcile");
    assert_eq!(
        rec_reply.get("ok").and_then(JsonValue::as_bool),
        Some(true),
        "exposure.reconcile must succeed before verifying historical cut isolation: {rec_reply:?}"
    );

    {
        let st = srv.state().lock().expect("lock");
        let head_after = st.witness().head_seq();
        assert!(
            head_after > cut_before,
            "witness head must advance after exposure reserve/reconcile (before={cut_before}, after={head_after})"
        );
        let head_cap = st
            .assemble_capsule_at_cut(head_after, "alice", Clearance::Public, None)
            .expect("head_after capsule");
        assert_eq!(
            head_cap.live_budget_spent, 200,
            "head capsule must reflect post-cut spend=200 so cut_before=0 proves true historical reconstruction"
        );
        let cap = st
            .assemble_capsule_at_cut(cut_before, "alice", Clearance::Public, Some(1))
            .expect("cut_before had capture_seq=1");
        assert!(verify_capsule_receipt(&cap));
        assert_eq!(
            cap.live_budget_spent, 0,
            "post-cut spend must not appear in pre-cut receipt"
        );
        let doc = parse_json(std::str::from_utf8(&cap.canonical_bytes).expect("utf8"))
            .expect("parse canonical");
        assert_eq!(
            doc.get("live_budget_available").and_then(JsonValue::as_u64),
            Some(850),
            "live_budget_available must agree with fields.budget_available at cut_before"
        );
        // Refusal: passing the post-cut capture_seq (3) for cut_before (capture_seq=1) fails closed
        // specifically with FreshLiveCaptureRequired (not an unrelated error).
        let err = st
            .assemble_capsule_at_cut(cut_before, "alice", Clearance::Public, Some(3))
            .expect_err("mismatched expected_capture_seq at historical cut must fail closed");
        assert!(
            err.to_string().contains("FreshLiveCaptureRequired"),
            "expected FreshLiveCaptureRequired for stale capture_seq, got: {err}"
        );
    }
    assert!(srv.shutdown().expect("shutdown"));
}

/// Catches `assemble_capsule_at_cut` reporting `Absent` instead of `Unknown` when a bound
/// workspace's projection failed to replay (`self.workspace_root.is_some()` and
/// `self.workspace.is_none()`), and reporting `Known("bound")` when never initialized.
#[test]
fn fos_iqra_failed_workspace_projection_reports_unknown_not_absent() {
    use hosted_plane::bus::HostedState;
    use hosted_plane::workflow::workspace_init;

    let root = CleanupDir(short_socket_profile("ws-unk"));
    let ws_dir = root.0.join("ws");
    fs::create_dir_all(&ws_dir).expect("ws dir");
    let jail = ProfileJail::open(&root.0).expect("jail");
    {
        let mut w = HostedWitness::open(&jail, "witness.log").expect("witness");
        // Malformed workspace.edit intent (missing `cost`) causes WorkspaceProjection::replay -> Err,
        // leaving `self.workspace_root = Some(...)` and `self.workspace = None`.
        w.append(
            "op-bad-ws",
            "alice",
            WitnessKind::OpIntent,
            JsonValue::obj(vec![("method", JsonValue::str_val("workspace.edit"))]),
        )
        .expect("append");
    }
    let st = HostedState::open_with_workspace(jail, ws_dir).expect("open");
    let head = st.witness().head_seq();
    let cap = st
        .assemble_capsule_at_cut(head, "alice", Clearance::Public, None)
        .expect("assemble");
    assert_eq!(
        cap.fields.get("workspace_status").map(EpistemicValue::tag),
        Some("Unknown"),
        "bound workspace whose projection failed to replay must be Unknown, not Absent: {:?}",
        cap.fields.get("workspace_status")
    );

    // Uninitialized directory with open_with_workspace must report Absent, not Known("bound").
    let uninit_root = CleanupDir(short_socket_profile("ws-uninit"));
    let uninit_ws = uninit_root.0.join("ws");
    fs::create_dir_all(&uninit_ws).expect("uninit ws");
    let uninit_jail = ProfileJail::open(&uninit_root.0).expect("uninit jail");
    let st_uninit = HostedState::open_with_workspace(uninit_jail, uninit_ws).expect("open uninit");
    let cap_uninit = st_uninit
        .assemble_capsule_at_cut(
            st_uninit.witness().head_seq(),
            "alice",
            Clearance::Public,
            None,
        )
        .expect("assemble uninit");
    assert_eq!(
        cap_uninit.fields.get("workspace_status"),
        Some(&EpistemicValue::Absent),
        "uninitialized workspace must not claim Known(\"bound\")"
    );

    // Properly initialized workspace reports Known("bound") at live head.
    let init_root = CleanupDir(short_socket_profile("ws-init"));
    let init_prof = init_root.0.join("p");
    let init_ws = init_root.0.join("w");
    fs::create_dir_all(&init_ws).expect("init ws");
    fs::write(init_ws.join("f.txt"), b"ok\n").expect("seed");
    workspace_init(&init_prof, &init_ws, 200, 20, 20).expect("workspace_init");
    let init_jail = ProfileJail::open(&init_prof).expect("init jail");
    let st_init = HostedState::open_with_workspace(init_jail, init_ws).expect("open init");
    let cap_init = st_init
        .assemble_capsule_at_cut(
            st_init.witness().head_seq(),
            "alice",
            Clearance::Public,
            None,
        )
        .expect("assemble init");
    assert_eq!(
        cap_init.fields.get("workspace_status"),
        Some(&EpistemicValue::Known(JsonValue::str_val("bound")))
    );
}

/// Catches `assemble_situation_capsule_at_cut` checking `observed_cut < current_cut` before
/// `!spec.present`, fabricating `Stale { value: "", .. }` for an absent lagging field.
#[test]
fn fos_gy2p_absent_lagging_field_must_not_emit_stale_empty_string() {
    let root = temp_profile("gy2p-absent-lag");
    let jail = ProfileJail::open(&root).expect("jail");
    let mut witness = HostedWitness::open(&jail, "witness.jsonl").expect("witness");
    for seq in 1..=2 {
        witness
            .append(
                &format!("op-{seq}"),
                "agent:a",
                WitnessKind::SessionEvent,
                JsonValue::obj(vec![("n", JsonValue::Int(seq))]),
            )
            .expect("append");
    }
    let live = LiveBudgetCapture {
        capture_seq: 1,
        budget_spent: 0,
        budget_available: 100,
    };
    let spec = CapsuleFieldSpec {
        key: "absent_lag".into(),
        required_clearance: Clearance::Public,
        present: false,
        value: String::new(),
        observed_cut: 1,
        capture_lost: false,
    };
    let cap = assemble_situation_capsule_at_cut(&witness, 2, Clearance::Public, &live, 1, &[spec])
        .expect("assemble");
    assert!(
        !matches!(
            cap.fields.get("absent_lag"),
            Some(EpistemicValue::Stale { value: JsonValue::Str(s), .. }) if s.is_empty()
        ),
        "absent lagging field must not fabricate Stale(\"\"): {:?}",
        cap.fields.get("absent_lag")
    );
    assert_eq!(
        cap.fields.get("absent_lag"),
        Some(&EpistemicValue::Stale {
            value: JsonValue::Null,
            as_of: "witness_seq:1".into(),
        }),
        "absent lagging field must record a stale null observation, not a fabricated string"
    );
    assert!(verify_capsule_receipt(&cap));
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
