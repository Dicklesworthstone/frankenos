//! `SEC.05 G2` integration tests (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`).
#![forbid(unsafe_code)]

use hosted_plane::secrets::run_sec05_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn temp_profile(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("fos-sec05-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    dir
}

#[test]
fn fos_o8t7_fos_pio9_operator_unlock_broker_custody_and_simulated_seal() {
    let dir = temp_profile("o8t7-pio9");
    let report = run_sec05_integrated(&dir, "unit-o8t7", 1).expect("sec05 integrated");
    assert_eq!(report.get("fos_o8t7").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_pio9").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_86nr_fos_p148_session_binding_rotation_revocation_and_canary_redaction() {
    let dir = temp_profile("86nr-p148");
    let report = run_sec05_integrated(&dir, "unit-86nr", 1).expect("sec05 integrated");
    assert_eq!(report.get("fos_86nr").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_p148").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("all_passed").and_then(|v| v.as_bool()), Some(true));

    // Regression: re-adding an active secret preserves historical material for crash scrubbing,
    // and neither `add_secret` nor `issue_credential_ref` may resurrect a revoked secret!
    let dir2 = temp_profile("sec05-reg");
    let jail = hosted_plane::witness::ProfileJail::open(&dir2).unwrap();
    let witness = hosted_plane::witness::HostedWitness::open(&jail, "witness.log").unwrap();
    let policy = hosted_plane::secrets::SimulatedSealPolicy {
        expected_release_profile: "p1".into(),
        min_rollback_floor: 1,
        host_config_digest: "cfg1".into(),
    };
    let boot = hosted_plane::secrets::ObservedBootProfile {
        release_profile: "p1".into(),
        rollback_counter: 1,
        host_config_digest: "cfg1".into(),
        release_signed: true,
    };
    let op = hosted_plane::secrets::VaultRole::OperatorUnlock { operator_id: "op".into() };
    let mut v = hosted_plane::secrets::SecretsVault::open(witness, "pw", policy, boot);
    v.unlock_vault(&op, "pw").unwrap();
    assert_eq!(v.add_secret(&op, "k1", b"OLD_SECRET_CANARY_991".to_vec()), Ok(1));
    assert_eq!(v.add_secret(&op, "k1", b"NEW_SECRET_CANARY_992".to_vec()), Ok(2));
    let (scrubbed, hits) = v.scrub_text("leak OLD_SECRET_CANARY_991 and NEW_SECRET_CANARY_992");
    assert_eq!(hits, 2);
    assert!(!scrubbed.contains("OLD_SECRET_CANARY_991"));
    // Regression: shorter secret registered alphabetically BEFORE a longer superstring secret
    // MUST NOT leave the longer secret's suffix unredacted!
    assert_eq!(v.add_secret(&op, "a_short", b"SUPER_TOK".to_vec()), Ok(1));
    assert_eq!(
        v.add_secret(&op, "z_long", b"SUPER_TOK_WITH_TAIL_8877".to_vec()),
        Ok(1)
    );
    let (longest_scrubbed, longest_hits) = v.scrub_text("err: SUPER_TOK_WITH_TAIL_8877!");
    assert_eq!(longest_hits, 1);
    assert!(!longest_scrubbed.contains("WITH_TAIL_8877"));
    assert_eq!(longest_scrubbed, "err: <REDACTED_NO_DUMP>!");
    v.revoke_secret(&op, "k1").unwrap();
    assert_eq!(
        v.add_secret(&op, "k1", b"RESURRECT".to_vec()),
        Err(hosted_plane::secrets::SecretError::SecretRevoked("k1".into()))
    );
    assert_eq!(
        v.issue_credential_ref(
            &op,
            hosted_plane::secrets::CredentialRef {
                ref_id: "r1".into(),
                client_id: "c1".into(),
                secret_id: "k1".into(),
                adapter: "a".into(),
                allowed_destination: "https://example.org".into(),
                allowed_ops: std::collections::BTreeSet::new(),
                bound_session_id: "s1".into(),
                remaining_uses: 1,
            }
        ),
        Err(hosted_plane::secrets::SecretError::SecretRevoked("k1".into()))
    );
    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_dq7u_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_sec05_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sec05_e2e.py");
    assert!(
        out.status.success(),
        "test_sec05_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
