//! `SEC.08 G2` integration tests (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`).
#![forbid(unsafe_code)]

use hosted_plane::identity::{
    FirstAuthorityManifest, IdentityAuthority, IdentityError, LoginTransport, ModelIdentity,
    StaleAtlasIdentityCache, assert_no_untagged_declared_model, check_attribution_completeness,
    run_sec08_integrated,
};
use hosted_plane::json::JsonValue;
use hosted_plane::witness::{HostedWitness, ProfileJail};
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_nffg_fos_6165_authoritative_revocation_delegation_recovery_and_epistemic_tags() {
    let dir = env::temp_dir().join(format!("fos-sec08-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_sec08_integrated(&dir, "unit-sec08", 1).expect("sec08 integrated");
    assert_eq!(report.get("fos_nffg").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_6165").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_84jd").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report
            .get("transitive_revocation_verified")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report
            .get("cold_restart_verified")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report
            .get("authority_unavailable_refused")
            .and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report.get("witness_verified").and_then(|v| v.as_bool()),
        Some(true)
    );
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: distinct key IDs & fingerprints, strict key-role separation, transitive
    // multi-hop delegator revocation, cold-restart Witness replay, and authority-unavailable fail-closed!
    let dir2 = env::temp_dir().join(format!("fos-sec08-reg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir2);
    fs::create_dir_all(&dir2).unwrap();
    let jail = ProfileJail::open(&dir2).unwrap();
    let witness = HostedWitness::open(&jail, "witness.log").unwrap();
    let mut auth = IdentityAuthority::try_open("h1", "ch1", witness).unwrap();
    let bad_manifest = FirstAuthorityManifest {
        enrollment_id: "e1".into(),
        host_id: "h1".into(),
        host_challenge: "ch1".into(),
        measured_image_digest: "img1".into(),
        login_key_id: "same-id".into(),
        login_pubkey_fp: "fp1".into(),
        approval_key_id: "same-id".into(),
        approval_pubkey_fp: "fp2".into(),
        recovery_key_id: "rec-id".into(),
        recovery_pubkey_fp: "fp3".into(),
    };
    assert_eq!(
        auth.enroll_first_authority(&bad_manifest),
        Err(IdentityError::DistinctKeysRequired)
    );
    let good_manifest = FirstAuthorityManifest {
        approval_key_id: "appr-id".into(),
        ..bad_manifest
    };
    auth.enroll_first_authority(&good_manifest).unwrap();
    // Duplicate key ID or duplicate pubkey fingerprint MUST be refused!
    assert_eq!(
        auth.register_delegated_key("same-id", "appr-id", "agent/x", "fp-agent"),
        Err(IdentityError::DistinctKeysRequired)
    );
    assert_eq!(
        auth.register_delegated_key("same-id", "del-dup-fp", "agent/x", "fp1"),
        Err(IdentityError::DistinctKeysRequired)
    );
    // Console recovery key MUST NEVER delegate agent keys!
    assert!(matches!(
        auth.register_delegated_key("rec-id", "del-from-rec", "agent/x", "fp-rec-del"),
        Err(IdentityError::KeyRoleForbidden(_))
    ));
    // Approval key MUST NEVER authenticate interactive login sessions!
    let mut stale_atlas = StaleAtlasIdentityCache::default();
    stale_atlas.mark_active("appr-id");
    stale_atlas.mark_active("same-id");
    assert!(matches!(
        auth.authenticate_key("appr-id", LoginTransport::RemoteNetwork, None, &stale_atlas),
        Err(IdentityError::KeyRoleForbidden(_))
    ));

    // Multi-hop delegation: same-id -> del-1 -> del-2!
    auth.register_delegated_key("same-id", "del-1", "agent/x", "fp-del1")
        .unwrap();
    auth.register_delegated_key("del-1", "del-2", "agent/y", "fp-del2")
        .unwrap();

    // DelegatedAgent cannot use human authenticate_key; human key cannot bind delegated session!
    assert!(matches!(
        auth.authenticate_key("del-1", LoginTransport::RemoteNetwork, None, &stale_atlas),
        Err(IdentityError::IncompleteAttribution(_))
    ));
    assert!(matches!(
        auth.bind_delegated_session(
            "same-id",
            "closure:sha256:m1",
            ModelIdentity {
                declared_model: "m".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        ),
        Err(IdentityError::IncompleteAttribution(_))
    ));
    let bound = auth
        .bind_delegated_session(
            "del-1",
            "closure:sha256:m1",
            ModelIdentity {
                declared_model: "m".into(),
                requested_at_broker: Some("m-broker".into()),
                local_verified_artifact_digest: Some("sha256:abc".into()),
            },
        )
        .unwrap();
    assert!(bound.session_id.starts_with("asess-"));
    assert!(!bound.session_id.contains("blake3:"));
    assert_eq!(bound.session_id.len(), "asess-".len() + 12);
    assert!(auth.verify_session_active(&bound.session_id).is_ok());

    // Revoking `appr-id` refuses subsequent approvals AND double-revoke refuses cleanly!
    assert_eq!(auth.attempt_grant_approval_with_key("appr-id"), Ok(()));
    auth.revoke_key("human/admin", "appr-id").unwrap();
    assert_eq!(
        auth.attempt_grant_approval_with_key("appr-id"),
        Err(IdentityError::KeyRevokedAuthoritatively("appr-id".into()))
    );
    assert_eq!(
        auth.revoke_key("human/admin", "appr-id"),
        Err(IdentityError::KeyRevokedAuthoritatively("appr-id".into()))
    );

    // Revoking root delegator `same-id` transitively revokes `del-1`, `del-2`, AND invalidates `bound`!
    auth.revoke_key("human/admin", "same-id").unwrap();
    assert_eq!(
        auth.verify_session_active(&bound.session_id),
        Err(IdentityError::KeyRevokedAuthoritatively("del-1".into()))
    );
    assert_eq!(
        auth.bind_delegated_session(
            "del-2",
            "closure:sha256:m2",
            ModelIdentity {
                declared_model: "m".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        ),
        Err(IdentityError::DelegatedKeyRevokedBeforeBind("del-2".into()))
    );
    assert_eq!(
        auth.register_delegated_key("same-id", "del-3", "agent/z", "fp-del3"),
        Err(IdentityError::KeyRevokedAuthoritatively("same-id".into()))
    );

    // Cold restart from disk `witness.log` preserves ALL revocations, epoch, and enrollment lock!
    let pre_sink = auth.observe_identity_sink();
    drop(auth);
    let witness2 = HostedWitness::open(&jail, "witness.log").unwrap();
    let mut reopened = IdentityAuthority::try_open("h1", "ch1", witness2).unwrap();
    let post_sink = reopened.observe_identity_sink();
    assert_eq!(post_sink.auth_epoch, pre_sink.auth_epoch);
    assert_eq!(post_sink.enrolled_keys, pre_sink.enrolled_keys);
    assert_eq!(post_sink.revoked_keys, pre_sink.revoked_keys);
    assert_eq!(post_sink.active_sessions, pre_sink.active_sessions);
    assert_eq!(
        reopened.enroll_first_authority(&good_manifest),
        Err(IdentityError::EnrollmentAlreadyConsumed("e1".into()))
    );
    assert_eq!(
        reopened.verify_session_active(&bound.session_id),
        Err(IdentityError::KeyRevokedAuthoritatively("del-1".into()))
    );
    // Revoked sessions must also be refused by `describe_session_json` and excluded from `active_sessions`.
    assert_eq!(post_sink.active_sessions, 0);
    assert_eq!(
        reopened.describe_session_json(&bound.session_id),
        Err(IdentityError::KeyRevokedAuthoritatively("del-1".into()))
    );
    assert_eq!(
        reopened.authenticate_key("same-id", LoginTransport::RemoteNetwork, None, &stale_atlas),
        Err(IdentityError::KeyRevokedAuthoritatively("same-id".into()))
    );
    // Epistemic-tag & attribution negative controls:
    let verified_true_spoof = JsonValue::obj(vec![(
        "model_identity",
        JsonValue::obj(vec![(
            "declared",
            JsonValue::obj(vec![
                ("epistemic_tag", JsonValue::str_val("declared")),
                ("model", JsonValue::str_val("spoof")),
                ("verified_fact", JsonValue::Bool(true)),
            ]),
        )]),
    )]);
    assert!(matches!(
        assert_no_untagged_declared_model(&verified_true_spoof),
        Err(IdentityError::UntaggedDeclaredModel(_))
    ));
    let mut bad_chain = bound.clone();
    bad_chain.delegator_chain = vec!["agent/x".into()]; // missing human root delegator!
    assert!(matches!(
        check_attribution_completeness(&bad_chain),
        Err(IdentityError::IncompleteAttribution(_))
    ));
    // Cross-host Witness media transplant MUST fail closed on replay (§22.10)!
    let witness_wrong_host = HostedWitness::open(&jail, "witness.log").unwrap();
    assert!(matches!(
        IdentityAuthority::try_open("wrong-host", "ch1", witness_wrong_host),
        Err(IdentityError::AuthorityUnavailable(_))
    ));
    // Authority-unavailable fail-closed control!
    reopened.set_authority_unavailable("witness_unavailable");
    assert!(matches!(
        reopened.authenticate_key(
            "rec-id",
            LoginTransport::LocalConsole,
            Some(reopened.auth_epoch()),
            &stale_atlas,
        ),
        Err(IdentityError::AuthorityUnavailable(_))
    ));
    assert!(matches!(
        reopened.describe_session_json(&bound.session_id),
        Err(IdentityError::AuthorityUnavailable(_))
    ));

    // Regression: a forged Witness log attempting a second enroll or re-registering a revoked
    // delegated key ID MUST fail closed on replay rather than un-revoking keys!
    let dir3 = env::temp_dir().join(format!("fos-sec08-replay-dup-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir3);
    fs::create_dir_all(&dir3).unwrap();
    let jail3 = ProfileJail::open(&dir3).unwrap();
    let mut w3 = HostedWitness::open(&jail3, "witness.log").unwrap();
    w3.append(
        "sec08-1",
        "system/init",
        hosted_plane::witness::WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("identity.enroll_first_authority")),
            ("epoch", JsonValue::Int(1)),
            ("enrollment_id", JsonValue::str_val("e1")),
            ("host_id", JsonValue::str_val("h1")),
            ("login_key_id", JsonValue::str_val("k-login")),
            ("login_pubkey_fp", JsonValue::str_val("fp-1")),
            ("approval_key_id", JsonValue::str_val("k-appr")),
            ("approval_pubkey_fp", JsonValue::str_val("fp-2")),
            ("recovery_key_id", JsonValue::str_val("k-rec")),
            ("recovery_pubkey_fp", JsonValue::str_val("fp-3")),
        ]),
    )
    .unwrap();
    w3.append(
        "sec08-2",
        "human/admin",
        hosted_plane::witness::WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("identity.revoke_key")),
            ("epoch", JsonValue::Int(2)),
            ("key_id", JsonValue::str_val("k-login")),
        ]),
    )
    .unwrap();
    w3.append(
        "sec08-3",
        "human/admin",
        hosted_plane::witness::WitnessKind::OpCommit,
        JsonValue::obj(vec![
            ("method", JsonValue::str_val("identity.register_delegated_key")),
            ("epoch", JsonValue::Int(2)),
            ("delegator_key_id", JsonValue::str_val("k-appr")),
            ("key_id", JsonValue::str_val("k-login")),
            ("principal_id", JsonValue::str_val("agent/resurrect")),
            ("pubkey_fp", JsonValue::str_val("fp-new")),
            (
                "delegator_chain",
                JsonValue::Array(vec![
                    JsonValue::str_val("human/admin"),
                    JsonValue::str_val("agent/resurrect"),
                ]),
            ),
        ]),
    )
    .unwrap();
    assert!(matches!(
        IdentityAuthority::try_open("h1", "ch1", w3),
        Err(IdentityError::AuthorityUnavailable(ref m)) if m.contains("duplicate delegated key")
    ));

    // Regression: forged Witness logs delegating from ConsoleRecovery, authenticating with
    // HumanApproval, or binding a delegated session with a revoked key MUST fail closed on replay!
    for (label, extra_payload, expected_substr) in [
        (
            "rec-del",
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.register_delegated_key")),
                ("epoch", JsonValue::Int(1)),
                ("delegator_key_id", JsonValue::str_val("k-rec")),
                ("key_id", JsonValue::str_val("k-bad-del")),
                ("principal_id", JsonValue::str_val("agent/forged")),
                ("pubkey_fp", JsonValue::str_val("fp-forged")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![
                        JsonValue::str_val("human/recovery-console"),
                        JsonValue::str_val("agent/forged"),
                    ]),
                ),
            ]),
            "console recovery key",
        ),
        (
            "appr-login",
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.authenticate")),
                ("epoch", JsonValue::Int(1)),
                ("session_id", JsonValue::str_val("sess-forged")),
                ("key_id", JsonValue::str_val("k-appr")),
                ("principal_id", JsonValue::str_val("human/admin")),
                ("kind", JsonValue::str_val("human")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![JsonValue::str_val("human/admin")]),
                ),
            ]),
            "forbidden key role",
        ),
        (
            "forged-chain",
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.register_delegated_key")),
                ("epoch", JsonValue::Int(1)),
                ("delegator_key_id", JsonValue::str_val("k-appr")),
                ("key_id", JsonValue::str_val("k-bad-chain")),
                ("principal_id", JsonValue::str_val("agent/forged")),
                ("pubkey_fp", JsonValue::str_val("fp-bad-chain")),
                (
                    "delegator_chain",
                    JsonValue::Array(vec![JsonValue::str_val("agent/forged")]),
                ),
            ]),
            "forged delegator_chain",
        ),
        (
            "forged-cascaded-revoke",
            JsonValue::obj(vec![
                ("method", JsonValue::str_val("identity.revoke_key")),
                ("epoch", JsonValue::Int(2)),
                ("key_id", JsonValue::str_val("k-login")),
                (
                    "cascaded_keys",
                    JsonValue::Array(vec![JsonValue::str_val("k-rec")]),
                ),
            ]),
            "forged cascaded key",
        ),
    ] {
        let d_bad = env::temp_dir().join(format!(
            "fos-sec08-replay-{label}-{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&d_bad);
        fs::create_dir_all(&d_bad).unwrap();
        let j_bad = ProfileJail::open(&d_bad).unwrap();
        let mut w_bad = HostedWitness::open(&j_bad, "witness.log").unwrap();
        w_bad
            .append(
                "sec08-1",
                "system/init",
                hosted_plane::witness::WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("method", JsonValue::str_val("identity.enroll_first_authority")),
                    ("epoch", JsonValue::Int(1)),
                    ("enrollment_id", JsonValue::str_val("e1")),
                    ("host_id", JsonValue::str_val("h1")),
                    ("login_key_id", JsonValue::str_val("k-login")),
                    ("login_pubkey_fp", JsonValue::str_val("fp-1")),
                    ("approval_key_id", JsonValue::str_val("k-appr")),
                    ("approval_pubkey_fp", JsonValue::str_val("fp-2")),
                    ("recovery_key_id", JsonValue::str_val("k-rec")),
                    ("recovery_pubkey_fp", JsonValue::str_val("fp-3")),
                ]),
            )
            .unwrap();
        w_bad
            .append(
                "sec08-2",
                "human/admin",
                hosted_plane::witness::WitnessKind::OpCommit,
                extra_payload,
            )
            .unwrap();
        assert!(
            matches!(
                IdentityAuthority::try_open("h1", "ch1", w_bad),
                Err(IdentityError::AuthorityUnavailable(ref m)) if m.contains(expected_substr)
            ),
            "expected replay failure containing `{expected_substr}` for `{label}`"
        );
        let _ = fs::remove_dir_all(&d_bad);
    }
    let _ = fs::remove_dir_all(&dir3);
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_84jd_python_e2e_harness_passes() {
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
    let out_unit = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sec08_e2e.py"))
        .arg("--unit")
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sec08_e2e.py --unit");
    assert!(
        out_unit.status.success(),
        "test_sec08_e2e.py --unit failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out_unit.stdout),
        String::from_utf8_lossy(&out_unit.stderr)
    );
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sec08_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sec08_e2e.py");
    assert!(
        out.status.success(),
        "test_sec08_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
