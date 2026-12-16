//! `SEC.08 G2` integration tests (`fos-tlkc3`: `fos-nffg`, `fos-6165`, `fos-84jd`).
#![forbid(unsafe_code)]

use hosted_plane::identity::run_sec08_integrated;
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
    assert_eq!(report.get("all_passed").and_then(|v| v.as_bool()), Some(true));

    // Regression: `enroll_first_authority` MUST reject duplicate key IDs even with distinct
    // fingerprints, and `register_delegated_key` MUST refuse overwriting an existing or revoked key!
    let dir2 = env::temp_dir().join(format!("fos-sec08-reg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir2);
    fs::create_dir_all(&dir2).unwrap();
    let jail = hosted_plane::witness::ProfileJail::open(&dir2).unwrap();
    let witness = hosted_plane::witness::HostedWitness::open(&jail, "witness.log").unwrap();
    let mut auth = hosted_plane::identity::IdentityAuthority::open("h1", "ch1", witness);
    let bad_manifest = hosted_plane::identity::FirstAuthorityManifest {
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
        Err(hosted_plane::identity::IdentityError::DistinctKeysRequired)
    );
    let good_manifest = hosted_plane::identity::FirstAuthorityManifest {
        approval_key_id: "appr-id".into(),
        ..bad_manifest
    };
    auth.enroll_first_authority(&good_manifest).unwrap();
    assert_eq!(
        auth.register_delegated_key("same-id", "appr-id", "agent/x", "fp-agent"),
        Err(hosted_plane::identity::IdentityError::DistinctKeysRequired)
    );
    auth.register_delegated_key("same-id", "del-1", "agent/x", "fp-del1").unwrap();
    // Regression: DelegatedAgent key cannot authenticate via human `authenticate_key`, and
    // human keys cannot bind delegated agent sessions; valid delegated session IDs strip `blake3:`!
    let stale_atlas = hosted_plane::identity::StaleAtlasIdentityCache::default();
    assert!(matches!(
        auth.authenticate_key(
            "del-1",
            hosted_plane::identity::LoginTransport::RemoteNetwork,
            None,
            &stale_atlas,
        ),
        Err(hosted_plane::identity::IdentityError::IncompleteAttribution(_))
    ));
    assert!(matches!(
        auth.bind_delegated_session(
            "same-id",
            "closure:sha256:m1",
            hosted_plane::identity::ModelIdentity {
                declared_model: "m".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        ),
        Err(hosted_plane::identity::IdentityError::IncompleteAttribution(_))
    ));
    let bound = auth
        .bind_delegated_session(
            "del-1",
            "closure:sha256:m1",
            hosted_plane::identity::ModelIdentity {
                declared_model: "m".into(),
                requested_at_broker: None,
                local_verified_artifact_digest: None,
            },
        )
        .unwrap();
    assert!(bound.session_id.starts_with("asess-"));
    assert!(!bound.session_id.contains("blake3:"));
    assert_eq!(bound.session_id.len(), "asess-".len() + 12);
    // Revoked HumanApproval key MUST fail closed in `attempt_grant_approval_with_key`!
    assert_eq!(auth.attempt_grant_approval_with_key("appr-id"), Ok(()));
    auth.revoke_key("human/admin", "appr-id").unwrap();
    assert_eq!(
        auth.attempt_grant_approval_with_key("appr-id"),
        Err(hosted_plane::identity::IdentityError::KeyRevokedAuthoritatively("appr-id".into()))
    );
    auth.revoke_key("human/admin", "del-1").unwrap();
    assert_eq!(
        auth.register_delegated_key("same-id", "del-1", "agent/x", "fp-del2"),
        Err(hosted_plane::identity::IdentityError::KeyRevokedAuthoritatively("del-1".into()))
    );
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_84jd_python_e2e_harness_passes() {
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
