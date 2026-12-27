//! `SEC.05 G2` integration tests (`fos-phl4l`: `fos-o8t7`, `fos-pio9`, `fos-86nr`, `fos-p148`, `fos-dq7u`).
#![forbid(unsafe_code)]

mod person;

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
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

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
    let op = hosted_plane::secrets::VaultRole::OperatorUnlock {
        operator_id: "op".into(),
    };
    let mut v = hosted_plane::secrets::SecretsVault::open(witness, Some("pw"), policy, boot);
    v.unlock_vault(&op, "pw").unwrap();
    // Regression: empty or delimiter-containing `secret_id` must fail closed before writing
    // Witness so custody recovery can never be bricked, and storing a secret value like `"v1"`
    // that overlaps `"added:<id>:v1"` must not corrupt Witness custody replay across reboot!
    for bad_id in ["", "bad:id", "bad id", "bad\nid"] {
        assert!(
            matches!(
                v.add_secret(&op, bad_id, b"NONEMPTY_VAL".to_vec()),
                Err(hosted_plane::secrets::SecretError::Witness(ref m)) if m == "invalid_secret_id"
            ),
            "malformed secret_id `{bad_id:?}` must fail closed"
        );
    }
    assert_eq!(v.add_secret(&op, "short_val", b"v1".to_vec()), Ok(1));
    v.set_observed_boot_profile(hosted_plane::secrets::ObservedBootProfile {
        release_profile: "p1".into(),
        rollback_counter: 1,
        host_config_digest: "cfg1".into(),
        release_signed: true,
    });
    v.unlock_vault(&op, "pw")
        .expect("reboot unlock must cleanly restore custody even when secret value overlaps :v1");
    assert_eq!(
        v.add_secret(&op, "k1", b"OLD_SECRET_CANARY_991".to_vec()),
        Ok(1)
    );
    assert_eq!(
        v.add_secret(&op, "k1", b"NEW_SECRET_CANARY_992".to_vec()),
        Ok(2)
    );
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
    // Regression: `broker_sign` must use length-prefixed keyed BLAKE3 so delimiter shifts
    // (`dst="a|b", session="c"` vs `dst="a", session="b|c"`) never forge colliding signatures!
    let mut sign_ops = std::collections::BTreeSet::new();
    sign_ops.insert(hosted_plane::secrets::CustodyOp::SignRequest);
    v.issue_credential_ref(
        &op,
        hosted_plane::secrets::CredentialRef {
            ref_id: "ref-delim-1".into(),
            client_id: "c-delim".into(),
            secret_id: "a_short".into(),
            adapter: "http".into(),
            allowed_destination: "a|b".into(),
            allowed_ops: sign_ops.clone(),
            bound_session_id: "c".into(),
            remaining_uses: 2,
        },
    )
    .expect("issue ref-delim-1");
    v.issue_credential_ref(
        &op,
        hosted_plane::secrets::CredentialRef {
            ref_id: "ref-delim-2".into(),
            client_id: "c-delim".into(),
            secret_id: "a_short".into(),
            adapter: "http".into(),
            allowed_destination: "a".into(),
            allowed_ops: sign_ops,
            bound_session_id: "b|c".into(),
            remaining_uses: 2,
        },
    )
    .expect("issue ref-delim-2");
    let broker_role = hosted_plane::secrets::VaultRole::BrokerClient {
        client_id: "c-delim".into(),
    };
    let s1 = v
        .broker_sign(
            &broker_role,
            &hosted_plane::secrets::BrokerSignRequest {
                ref_id: "ref-delim-1".into(),
                client_id: "c-delim".into(),
                destination: "a|b".into(),
                session_binding: "c".into(),
                payload_digest: "d".into(),
            },
        )
        .expect("broker_sign 1");
    let s2 = v
        .broker_sign(
            &broker_role,
            &hosted_plane::secrets::BrokerSignRequest {
                ref_id: "ref-delim-2".into(),
                client_id: "c-delim".into(),
                destination: "a".into(),
                session_binding: "b|c".into(),
                payload_digest: "d".into(),
            },
        )
        .expect("broker_sign 2");
    assert_ne!(
        s1.signature_hex, s2.signature_hex,
        "delimiter shift between destination and session_binding must not collide"
    );
    v.revoke_secret(&op, "k1").unwrap();
    assert_eq!(
        v.add_secret(&op, "k1", b"RESURRECT".to_vec()),
        Err(hosted_plane::secrets::SecretError::SecretRevoked(
            "k1".into()
        ))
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
        Err(hosted_plane::secrets::SecretError::SecretRevoked(
            "k1".into()
        ))
    );

    // Regression: malformed `secret.custody_bind` (missing/bad `salt:` prefix) MUST fail
    // closed as `witness_unreadable` instead of leaving `salt=None` and allowing a later bind,
    // unsupported custody `schema` MUST fail closed as `partial`, and post-revoke rotation in
    // Witness history MUST fail closed as `witness_unreadable`!
    {
        use hosted_plane::json::{JsonValue, parse_json};
        use hosted_plane::secrets::{
            ObservedBootProfile, SecretError, SecretsVault, SimulatedSealPolicy,
        };
        use hosted_plane::witness::{HostedWitness, ProfileJail, WitnessKind};

        let policy_r = || SimulatedSealPolicy {
            expected_release_profile: "p1".into(),
            min_rollback_floor: 1,
            host_config_digest: "cfg1".into(),
        };
        let boot_r = || ObservedBootProfile {
            release_profile: "p1".into(),
            rollback_counter: 1,
            host_config_digest: "cfg1".into(),
            release_signed: true,
        };

        // 1. Malformed CUSTODY_BIND followed by a valid CUSTODY_BIND must NOT silently rebind.
        let dir_bind = temp_profile("sec05-malformed-bind");
        let jail_bind = ProfileJail::open(&dir_bind).unwrap();
        let mut w_bind = HostedWitness::open(&jail_bind, "witness.log").unwrap();
        w_bind
            .append(
                "sec05-1",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.custody_bind")),
                    ("summary", JsonValue::str_val("malformed-no-salt-prefix")),
                ]),
            )
            .unwrap();
        w_bind
            .append(
                "sec05-2",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.custody_bind")),
                    (
                        "summary",
                        JsonValue::str_val(format!("salt:blake3:{}", "a".repeat(64))),
                    ),
                ]),
            )
            .unwrap();
        let mut v_bind = SecretsVault::open(w_bind, Some("pw"), policy_r(), boot_r());
        assert_eq!(
            v_bind.unlock_vault(&op, "pw"),
            Err(SecretError::Witness(
                "custody_unavailable:witness_unreadable".into()
            ))
        );
        let _ = fs::remove_dir_all(&dir_bind);

        // 2. Unsupported sealed custody schema version fails closed as `partial`.
        let dir_schema = temp_profile("sec05-bad-schema");
        let jail_schema = ProfileJail::open(&dir_schema).unwrap();
        let w_schema = HostedWitness::open(&jail_schema, "witness.log").unwrap();
        let mut v_schema = SecretsVault::open(w_schema, Some("pw"), policy_r(), boot_r());
        v_schema.unlock_vault(&op, "pw").unwrap();
        v_schema
            .add_secret(&op, "s1", b"SECRET_SCHEMA_CHECK".to_vec())
            .unwrap();
        drop(v_schema);
        let sealed_path = dir_schema.join("secrets-custody.sealed");
        let mut doc = parse_json(&fs::read_to_string(&sealed_path).unwrap()).unwrap();
        if let JsonValue::Object(ref mut m) = doc {
            m.insert("schema".into(), JsonValue::Int(2));
        }
        fs::write(&sealed_path, doc.to_canonical_string()).unwrap();
        let w_schema2 = HostedWitness::open(&jail_schema, "witness.log").unwrap();
        let mut v_schema2 = SecretsVault::open(w_schema2, Some("pw"), policy_r(), boot_r());
        assert_eq!(
            v_schema2.unlock_vault(&op, "pw"),
            Err(SecretError::Witness("custody_unavailable:partial".into()))
        );
        let _ = fs::remove_dir_all(&dir_schema);

        // 3. Post-revoke `secret.rotate` record in Witness fails closed as `witness_unreadable`.
        let dir_rev = temp_profile("sec05-post-revoke");
        let jail_rev = ProfileJail::open(&dir_rev).unwrap();
        let mut w_rev = HostedWitness::open(&jail_rev, "witness.log").unwrap();
        w_rev
            .append(
                "sec05-1",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.add")),
                    ("summary", JsonValue::str_val("added:k1:v1")),
                ]),
            )
            .unwrap();
        w_rev
            .append(
                "sec05-2",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.revoke")),
                    ("summary", JsonValue::str_val("revoked:k1")),
                ]),
            )
            .unwrap();
        w_rev
            .append(
                "sec05-3",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.rotate")),
                    ("summary", JsonValue::str_val("rotated:k1:v2")),
                ]),
            )
            .unwrap();
        let mut v_rev = SecretsVault::open(w_rev, Some("pw"), policy_r(), boot_r());
        assert_eq!(
            v_rev.unlock_vault(&op, "pw"),
            Err(SecretError::Witness(
                "custody_unavailable:witness_unreadable".into()
            ))
        );
        let _ = fs::remove_dir_all(&dir_rev);

        // 4. Regression S1/S3/S4/S5/S6/S8/S9:
        //    - S1: broker_sign / broker_inject_upstream never leak allowed_destination or
        //          bound_session_id via Display or fields, and never expose cross-client ref_id existence.
        //    - S3: invalid/empty operator_id fails closed before mutating vault state or Witness.
        //    - S4: mixed-case hex bypasses nothing in scrub_text; locked vault refuses crash emit;
        //          incident_id is scrubbed.
        //    - S5: non-string summary on secret.custody_bind/revoke and non-canonical version `+1` fail closed.
        //    - S6: extra top-level JSON field / whitespace / uppercase hex in sealed file fail closed.
        //    - S8: explicit_r3_declassify_to_zone tightened-egress posture survives cold restart.
        //    - S9: attempt > i64::MAX fails closed in run_sec05_integrated.
        let dir_h = temp_profile("sec05-hardening");
        let jail_h = ProfileJail::open(&dir_h).unwrap();
        let w_h = HostedWitness::open(&jail_h, "witness.log").unwrap();
        let mut vh = SecretsVault::open(w_h, Some("pw"), policy_r(), boot_r());
        let bad_op = hosted_plane::secrets::VaultRole::OperatorUnlock {
            operator_id: String::new(),
        };
        assert!(vh.unlock_vault(&bad_op, "pw").is_err());
        assert_eq!(vh.list_metadata(&op), Err(SecretError::VaultLocked));
        assert!(matches!(
            vh.emit_sanitized_crash_record("inc-locked", "panic"),
            Err(SecretError::VaultLocked)
        ));
        vh.unlock_vault(&op, "pw").unwrap();
        assert!(
            vh.add_secret(&bad_op, "ghost", b"GHOST_VAL".to_vec())
                .is_err()
        );
        assert!(vh.list_metadata(&op).unwrap().is_empty());
        vh.add_secret(&op, "sec1", b"AbCd_MixedHex_99".to_vec())
            .unwrap();
        // S4: mixed-case hex redaction + incident_id scrubbing.
        let mixed_hex = "416243645f4d697865644865785f3939"
            .chars()
            .enumerate()
            .map(|(i, c)| {
                if i % 2 == 0 {
                    c.to_ascii_uppercase()
                } else {
                    c
                }
            })
            .collect::<String>();
        let (scrubbed_mix, mix_hits) = vh.scrub_text(&format!("leak={mixed_hex}"));
        assert_eq!(mix_hits, 1);
        assert_eq!(scrubbed_mix, "leak=<REDACTED_NO_DUMP_HEX>");
        let crash_h = vh
            .emit_sanitized_crash_record("inc-AbCd_MixedHex_99", &format!("frame={mixed_hex}"))
            .unwrap();
        assert!(!crash_h.incident_id.contains("AbCd_MixedHex_99"));
        assert!(!crash_h.sanitized_summary.contains(&mixed_hex));
        assert_eq!(crash_h.redacted_matches, 2);

        // S1: no destination/session_binding leak, no cross-client ref_id oracle.
        let mut all_ops = std::collections::BTreeSet::new();
        all_ops.insert(hosted_plane::secrets::CustodyOp::SignRequest);
        all_ops.insert(hosted_plane::secrets::CustodyOp::InjectUpstreamHeader);
        vh.issue_credential_ref(
            &op,
            hosted_plane::secrets::CredentialRef {
                ref_id: "ref-owner-only".into(),
                client_id: "client-a".into(),
                secret_id: "sec1".into(),
                adapter: "http".into(),
                allowed_destination: "https://secret-dst.internal/v1".into(),
                allowed_ops: all_ops,
                bound_session_id: "sess-secret-token-77".into(),
                remaining_uses: 3,
            },
        )
        .unwrap();
        let role_a = hosted_plane::secrets::VaultRole::BrokerClient {
            client_id: "client-a".into(),
        };
        let role_b = hosted_plane::secrets::VaultRole::BrokerClient {
            client_id: "client-b".into(),
        };
        let dst_err = vh
            .broker_sign(
                &role_a,
                &hosted_plane::secrets::BrokerSignRequest {
                    ref_id: "ref-owner-only".into(),
                    client_id: "client-a".into(),
                    destination: "https://probe.invalid".into(),
                    session_binding: "wrong".into(),
                    payload_digest: "d".into(),
                },
            )
            .unwrap_err();
        assert!(matches!(
            dst_err,
            SecretError::DestinationNotAuthorized { .. }
        ));
        assert!(!dst_err.to_string().contains("secret-dst.internal"));
        assert!(!format!("{dst_err:?}").contains("secret-dst.internal"));
        let sess_err = vh
            .broker_sign(
                &role_a,
                &hosted_plane::secrets::BrokerSignRequest {
                    ref_id: "ref-owner-only".into(),
                    client_id: "client-a".into(),
                    destination: "https://secret-dst.internal/v1".into(),
                    session_binding: "wrong".into(),
                    payload_digest: "d".into(),
                },
            )
            .unwrap_err();
        assert!(matches!(
            sess_err,
            SecretError::SessionBindingMismatch { .. }
        ));
        assert!(!sess_err.to_string().contains("sess-secret-token-77"));
        assert!(!format!("{sess_err:?}").contains("sess-secret-token-77"));
        let inj_sess_err = vh
            .broker_inject_upstream(
                &role_a,
                "ref-owner-only",
                "wrong",
                "https://secret-dst.internal/v1",
                false,
            )
            .unwrap_err();
        assert!(!inj_sess_err.to_string().contains("sess-secret-token-77"));
        // Cross-client probe must return UnknownCredentialRef (indistinguishable from missing ref).
        assert_eq!(
            vh.broker_sign(
                &role_b,
                &hosted_plane::secrets::BrokerSignRequest {
                    ref_id: "ref-owner-only".into(),
                    client_id: "client-b".into(),
                    destination: "x".into(),
                    session_binding: "y".into(),
                    payload_digest: "d".into(),
                },
            ),
            Err(SecretError::UnknownCredentialRef("ref-owner-only".into()))
        );
        assert_eq!(
            vh.broker_inject_upstream(&role_b, "ref-owner-only", "y", "x", false),
            Err(SecretError::UnknownCredentialRef("ref-owner-only".into()))
        );
        // Mismatched req.client_id fails before ref lookup.
        assert_eq!(
            vh.broker_sign(
                &role_b,
                &hosted_plane::secrets::BrokerSignRequest {
                    ref_id: "nonexistent".into(),
                    client_id: "client-a".into(),
                    destination: "x".into(),
                    session_binding: "y".into(),
                    payload_digest: "d".into(),
                },
            ),
            Err(SecretError::ClientIdentityMismatch)
        );

        // S8: R3 declassification tightens zone egress AND survives cold restart!
        vh.explicit_r3_declassify_to_zone(&op, "sec1", "zone-declass-persist")
            .unwrap();
        assert!(vh.is_zone_egress_tightened("zone-declass-persist"));
        drop(vh);

        // S6: extra top-level field & non-canonical whitespace & uppercase hex fail closed.
        let sealed_h = dir_h.join("secrets-custody.sealed");
        let orig_sealed = fs::read_to_string(&sealed_h).unwrap();
        {
            let mut extra = parse_json(&orig_sealed).unwrap();
            if let JsonValue::Object(ref mut m) = extra {
                m.insert("extra".into(), JsonValue::str_val("injected"));
            }
            fs::write(&sealed_h, extra.to_canonical_string()).unwrap();
            let w_chk = HostedWitness::open(&jail_h, "witness.log").unwrap();
            let mut v_chk = SecretsVault::open(w_chk, Some("pw"), policy_r(), boot_r());
            assert_eq!(
                v_chk.unlock_vault(&op, "pw"),
                Err(SecretError::Witness("custody_unavailable:partial".into()))
            );
            // Whitespace tampering
            fs::write(&sealed_h, format!(" {orig_sealed}\n")).unwrap();
            let w_chk2 = HostedWitness::open(&jail_h, "witness.log").unwrap();
            let mut v_chk2 = SecretsVault::open(w_chk2, Some("pw"), policy_r(), boot_r());
            assert_eq!(
                v_chk2.unlock_vault(&op, "pw"),
                Err(SecretError::Witness("custody_unavailable:partial".into()))
            );
            // Uppercase hex tampering
            let mut upper = parse_json(&orig_sealed).unwrap();
            if let JsonValue::Object(ref mut m) = upper
                && let Some(JsonValue::Str(s)) = m.get_mut("salt")
            {
                *s = s.to_ascii_uppercase();
            }
            fs::write(&sealed_h, upper.to_canonical_string()).unwrap();
            let w_chk3 = HostedWitness::open(&jail_h, "witness.log").unwrap();
            let mut v_chk3 = SecretsVault::open(w_chk3, Some("pw"), policy_r(), boot_r());
            assert_eq!(
                v_chk3.unlock_vault(&op, "pw"),
                Err(SecretError::Witness("custody_unavailable:partial".into()))
            );
        }
        // Restore canonical sealed file and confirm cold restart restores tightened_egress_zones!
        fs::write(&sealed_h, &orig_sealed).unwrap();
        let w_re = HostedWitness::open(&jail_h, "witness.log").unwrap();
        let mut v_re = SecretsVault::open(w_re, Some("pw"), policy_r(), boot_r());
        v_re.unlock_vault(&op, "pw").unwrap();
        assert!(
            v_re.is_zone_egress_tightened("zone-declass-persist"),
            "R3 declassification egress tightening must survive cold restart"
        );
        let _ = fs::remove_dir_all(&dir_h);

        // S5: non-string summary on secret.custody_bind and non-canonical version `+1` fail closed.
        let dir_null = temp_profile("sec05-null-summary");
        let jail_null = ProfileJail::open(&dir_null).unwrap();
        let mut w_null = HostedWitness::open(&jail_null, "witness.log").unwrap();
        w_null
            .append(
                "sec05-1",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.custody_bind")),
                    ("summary", JsonValue::Null),
                ]),
            )
            .unwrap();
        let mut v_null = SecretsVault::open(w_null, Some("pw"), policy_r(), boot_r());
        assert_eq!(
            v_null.unlock_vault(&op, "pw"),
            Err(SecretError::Witness(
                "custody_unavailable:witness_unreadable".into()
            ))
        );
        let _ = fs::remove_dir_all(&dir_null);

        let dir_plus = temp_profile("sec05-plus-ver");
        let jail_plus = ProfileJail::open(&dir_plus).unwrap();
        let mut w_plus = HostedWitness::open(&jail_plus, "witness.log").unwrap();
        w_plus
            .append(
                "sec05-1",
                "op",
                WitnessKind::OpCommit,
                JsonValue::obj(vec![
                    ("actor", JsonValue::str_val("op")),
                    ("method", JsonValue::str_val("secret.add")),
                    ("summary", JsonValue::str_val("added:k1:v+1")),
                ]),
            )
            .unwrap();
        let mut v_plus = SecretsVault::open(w_plus, Some("pw"), policy_r(), boot_r());
        assert_eq!(
            v_plus.unlock_vault(&op, "pw"),
            Err(SecretError::Witness(
                "custody_unavailable:witness_unreadable".into()
            ))
        );
        let _ = fs::remove_dir_all(&dir_plus);

        // S9: attempt > i64::MAX fails closed.
        let dir_ovf = temp_profile("sec05-attempt-ovf");
        assert!(run_sec05_integrated(&dir_ovf, "ovf", (i64::MAX as u64) + 1).is_err());
        let _ = fs::remove_dir_all(&dir_ovf);
    }

    let _ = fs::remove_dir_all(&dir2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_dq7u_python_e2e_harness_passes() {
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

/// A `workspace-serve` server process, stopped with SIGKILL (a cold stop).
struct Served {
    child: std::process::Child,
    _stdout: std::io::BufReader<std::process::ChildStdout>,
    client: hosted_plane::bus::FosUnixClient,
    profile: PathBuf,
    tag: &'static str,
    seq: u32,
}

impl Served {
    const PASSPHRASE: &str = "passphrase-of-the-tests";

    fn start(profile: &std::path::Path, ws: &std::path::Path, tag: &'static str) -> Self {
        use std::io::{BufRead, Write};
        let bin = env::var("FOS_TEST_BIN")
            .unwrap_or_else(|_| env!("CARGO_BIN_EXE_hosted-plane").to_string());
        let mut child = Command::new(bin)
            .arg("workspace-serve")
            .arg("--profile")
            .arg(profile)
            .arg("--workspace")
            .arg(ws)
            .args(["--timeout-secs", "300"])
            .args(["--vault-passphrase-file", "/dev/stdin"])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn workspace-serve");
        // The server reads to the end of the file, so the pipe closes here.
        let mut passphrase = child.stdin.take().expect("stdin");
        writeln!(passphrase, "{}", Self::PASSPHRASE).expect("the passphrase");
        drop(passphrase);
        let mut stdout = std::io::BufReader::new(child.stdout.take().expect("stdout"));
        let mut ready = String::new();
        stdout.read_line(&mut ready).expect("ready line");
        let ready = hosted_plane::json::parse_json(&ready).expect("ready json");
        let sock = ready
            .get("nerve_sock")
            .and_then(hosted_plane::json::JsonValue::as_str)
            .expect("nerve_sock");
        let client = hosted_plane::bus::FosUnixClient::new(PathBuf::from(sock));
        Self {
            child,
            _stdout: stdout,
            client,
            profile: profile.to_path_buf(),
            tag,
            seq: 0,
        }
    }

    fn call(
        &mut self,
        actor: &str,
        method: &str,
        args: &[(&str, &str)],
    ) -> hosted_plane::json::JsonValue {
        use hosted_plane::json::JsonValue;
        self.seq += 1;
        let args = args.iter().map(|&(k, v)| match v.parse() {
            Ok(n) if k == "expected_version" => (k, JsonValue::Int(n)),
            _ => (k, JsonValue::str_val(v)),
        });
        let args = JsonValue::obj(args.collect());
        let op = format!("k378y-{}-{}", self.tag, self.seq);
        person::approved(&self.profile, &op, method, args, |op, method, args| {
            self.client
                .call(actor, true, op, method, args)
                .expect("call")
        })
    }

    fn edit(&mut self, content: &str, key: &str) -> hosted_plane::json::JsonValue {
        let args = [
            ("path", "config"),
            ("content", content),
            ("idempotency_key", key),
        ];
        self.call("alice", "workspace.edit", &args)
    }
}

impl Drop for Served {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `fos-k378y`: a second server process on the same profile restores sealed
/// custody, full history and revocations included, only through an authorized
/// unlock. It stays unavailable before that and after every bad recovery:
/// wrong passphrase, stale (lost-history), tampered, damaged or missing state.
/// Old references do not survive. The seal is simulated, not hardware evidence.
#[test]
fn fos_k378y_cold_restart_restores_sealed_custody_and_fails_closed() {
    use hosted_plane::json::{JsonValue, parse_json};
    use std::io::Read;

    const PASS: &str = Served::PASSPHRASE;
    let code = |reply: &JsonValue| -> Option<String> {
        let error = reply.get("error")?.get("code")?.as_str()?;
        Some(error.to_string())
    };
    let data = |reply: &JsonValue, key: &str| reply.get("data").and_then(|d| d.get(key)).cloned();

    // Short path: Unix socket names stay under 104 bytes.
    let root = PathBuf::from(format!("/tmp/fos-k378y-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    let (profile, ws) = (root.join("prof"), root.join("ws"));
    fs::create_dir_all(&ws).unwrap();
    fs::write(ws.join("config"), "initial").unwrap();
    hosted_plane::workflow::workspace_init(&profile, &ws, 200, 20, 20).unwrap();

    let mut random = [0u8; 64];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut random)
        .unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let [old, new, aux, third] = [0, 1, 2, 3].map(|i| hex(&random[i * 16..(i + 1) * 16]));
    let new_hex = hex(new.as_bytes()).to_uppercase();
    let materials = [&old, &new, &aux, &third];
    let leaks = |text: &[u8]| {
        materials.iter().any(|m| {
            [m.to_string(), hex(m.as_bytes())].iter().any(|needle| {
                text.windows(needle.len())
                    .any(|w| w.eq_ignore_ascii_case(needle.as_bytes()))
            })
        })
    };
    let ok = |reply: &JsonValue| {
        let shown = reply.to_canonical_string();
        assert!(!leaks(shown.as_bytes()), "raw material in a reply");
        let ok = reply.get("ok").and_then(JsonValue::as_bool) == Some(true);
        if !ok {
            eprintln!("{shown}");
        }
        ok
    };

    // First server: register, rotate, revoke, issue a reference.
    let sealed = profile.join("secrets-custody.sealed");
    let sign = [
        ("ref_id", "ref"),
        ("destination", "https://api.example"),
        ("payload_digest", "digest"),
    ];
    let stale = {
        let mut a = Served::start(&profile, &ws, "a");
        assert!(ok(&a.call(
            "alice",
            "workspace.lease.acquire",
            &[("path", "config")]
        )));
        assert!(ok(&a.call(
            "operator",
            "secret.unlock",
            &[("passphrase", PASS)]
        )));
        assert!(ok(&a.call(
            "operator",
            "secret.add",
            &[("secret_id", "key"), ("value", &old)]
        )));
        let stale = fs::read(&sealed).expect("sealed after the first add");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&sealed).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode & 0o077,
                0,
                "sealed custody file must not grant group/other permissions (got {mode:04o})"
            );
        }
        assert!(ok(&a.call(
            "operator",
            "secret.rotate",
            &[
                ("secret_id", "key"),
                ("value", &new),
                ("expected_version", "1")
            ]
        )));
        assert!(ok(&a.call(
            "operator",
            "secret.add",
            &[("secret_id", "aux"), ("value", &aux)]
        )));
        assert!(ok(&a.call(
            "operator",
            "secret.revoke",
            &[("secret_id", "aux")]
        )));
        let issue = [
            ("secret_id", "key"),
            ("ref_id", "ref"),
            ("client_id", "alice"),
            ("allowed_destination", "https://api.example"),
        ];
        assert!(ok(&a.call("operator", "secret.issue-ref", &issue)));
        assert!(ok(&a.call("alice", "secret.sign", &sign)));
        stale
    };

    // Second process, same profile: unavailable before an authorized recovery.
    let mut b = Served::start(&profile, &ws, "b");
    let unavailable = |b: &mut Served| {
        assert_eq!(
            code(&b.edit("entry=cold", "cold")).as_deref(),
            Some("CUSTODY_UNAVAILABLE")
        );
    };
    unavailable(&mut b);
    let reply = b.call(
        "operator",
        "secret.unlock",
        &[("passphrase", "not-the-passphrase")],
    );
    assert_eq!(code(&reply).as_deref(), Some("INVALID_OPERATOR_PASSPHRASE"));
    unavailable(&mut b);

    // Bad recoveries leave it unavailable: lost history, tampering, damage, absence.
    let good = fs::read(&sealed).unwrap();
    let tampered = {
        let mut doc = parse_json(std::str::from_utf8(&good).unwrap()).unwrap();
        let JsonValue::Object(map) = &mut doc else {
            panic!("sealed state is an object")
        };
        let ct = map.get("ciphertext").and_then(JsonValue::as_str).unwrap();
        let flipped = if ct.starts_with('0') { "1" } else { "0" };
        let ct = format!("{flipped}{}", &ct[1..]);
        map.insert("ciphertext".into(), JsonValue::str_val(ct));
        doc.to_canonical_string().into_bytes()
    };
    let aside = profile.join("custody-aside");
    for (bad, reason) in [
        (Some(stale.clone()), "stale"),
        (Some(tampered), "mismatched"),
        (Some(good[..good.len() / 2].to_vec()), "partial"),
        (None, "missing"),
    ] {
        fs::write(&sealed, &good).unwrap();
        match bad {
            Some(bytes) => fs::write(&sealed, bytes).unwrap(),
            None => fs::rename(&sealed, &aside).unwrap(),
        }
        let reply = b.call("operator", "secret.unlock", &[("passphrase", PASS)]);
        assert_eq!(code(&reply).as_deref(), Some("WITNESS_ERROR"), "{reason}");
        assert!(
            reply
                .to_canonical_string()
                .contains(&format!("custody_unavailable:{reason}"))
        );
        unavailable(&mut b);
    }
    fs::rename(&aside, &sealed).unwrap();
    assert!(fs::read(&sealed).unwrap() == good);

    // Authorized recovery restores versions, revocation and the full history.
    assert!(ok(&b.call(
        "operator",
        "secret.unlock",
        &[("passphrase", PASS)]
    )));
    // Nobody can claim a role in the vault.
    for role in ["broker", "operator", "bogus"] {
        let claim = b.call("alice", "secret.list", &[("role", role)]);
        assert_eq!(code(&claim).as_deref(), Some("INVALID_ARGUMENT"), "{role}");
    }
    let list = b.call("operator", "secret.list", &[]);
    assert!(ok(&list));
    let rows = data(&list, "secrets").unwrap();
    let row = |id: &str| {
        let row = rows
            .as_array()?
            .iter()
            .find(|r| r.get("secret_id").and_then(JsonValue::as_str) == Some(id))?;
        Some((
            row.get("version")?.as_u64()?,
            row.get("revoked")?.as_bool()?,
        ))
    };
    assert_eq!(
        (row("key"), row("aux")),
        (Some((2, false)), Some((1, true)))
    );
    for (i, protected) in [&old, &new, &new_hex, &aux].into_iter().enumerate() {
        let reply = b.edit(&format!("entry={protected}"), &format!("protected-{i}"));
        assert_eq!(
            code(&reply).as_deref(),
            Some("EXFIL_REFUSED"),
            "protected {i}"
        );
    }
    assert_eq!(
        code(&b.call("alice", "secret.sign", &sign)).as_deref(),
        Some("UNKNOWN_CREDENTIAL_REF")
    );
    let reply = b.call(
        "operator",
        "secret.rotate",
        &[
            ("secret_id", "aux"),
            ("value", &third),
            ("expected_version", "1"),
        ],
    );
    assert_eq!(code(&reply).as_deref(), Some("SECRET_REVOKED"));
    let third_version = [
        ("secret_id", "key"),
        ("value", third.as_str()),
        ("expected_version", "2"),
    ];
    let reply = b.call("operator", "secret.rotate", &third_version);
    assert!(ok(&reply));
    assert_eq!(data(&reply, "version").and_then(|v| v.as_u64()), Some(3));
    // The same call again replaces nothing (`fos-3uuir`).
    let again = b.call("operator", "secret.rotate", &third_version);
    assert_eq!(code(&again).as_deref(), Some("SECRET_VERSION_CONFLICT"));

    // An unrelated leased edit is accepted, and charged, exactly once.
    let first = b.edit("entry=cold", "after");
    let again = b.edit("entry=cold", "after");
    assert!(ok(&first) && ok(&again));
    assert_eq!(data(&first, "charged"), Some(JsonValue::Int(1)));
    assert_eq!(data(&again, "replayed"), Some(JsonValue::Bool(true)));
    assert_eq!(data(&again, "charged"), Some(JsonValue::Int(0)));
    assert_eq!(fs::read_to_string(ws.join("config")).unwrap(), "entry=cold");
    drop(b);

    // Regression S2 & S7:
    // - S2: pre-created symlink at `secrets-custody.sealed.tmp` cannot escape ProfileJail or
    //       downgrade file mode; symlink at `secrets-custody.sealed` fails restore as `unreadable`.
    // - S7: deleting `secrets-witness.log` while `secrets-custody.sealed` stays on disk must still
    //       fail closed with `CUSTODY_UNAVAILABLE` on workspace edits.
    #[cfg(unix)]
    {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let outside_victim = root.join("outside-victim.txt");
        fs::write(&outside_victim, b"UNTOUCHED").unwrap();
        let tmp_sym = profile.join("secrets-custody.sealed.tmp");
        symlink(&outside_victim, &tmp_sym).unwrap();
        {
            let mut c = Served::start(&profile, &ws, "c");
            assert!(ok(&c.call(
                "operator",
                "secret.unlock",
                &[("passphrase", PASS)]
            )));
            assert!(ok(&c.call(
                "operator",
                "secret.add",
                &[("secret_id", "after_sym"), ("value", "S2_NEW_VAL_99")]
            )));
        }
        assert_eq!(
            fs::read(&outside_victim).unwrap(),
            b"UNTOUCHED",
            "symlink at secrets-custody.sealed.tmp must never be followed"
        );
        let mode = fs::symlink_metadata(&sealed).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode & 0o077, 0);
        let _ = fs::remove_file(&tmp_sym);

        // Symlink replacing `secrets-custody.sealed` fails closed on unlock as `unreadable`.
        let saved_sealed = fs::read(&sealed).unwrap();
        fs::remove_file(&sealed).unwrap();
        symlink(&outside_victim, &sealed).unwrap();
        {
            let mut d = Served::start(&profile, &ws, "d");
            let reply = d.call("operator", "secret.unlock", &[("passphrase", PASS)]);
            assert_eq!(code(&reply).as_deref(), Some("WITNESS_ERROR"));
            assert!(
                reply
                    .to_canonical_string()
                    .contains("custody_unavailable:unreadable")
            );
        }
        fs::remove_file(&sealed).unwrap();
        fs::write(&sealed, &saved_sealed).unwrap();
        fs::set_permissions(&sealed, fs::Permissions::from_mode(0o600)).unwrap();

        // S7: deleting `secrets-witness.log` while `secrets-custody.sealed` remains on disk
        // must NOT allow unscreened workspace edits!
        let sw_log = profile.join("secrets-witness.log");
        let saved_log = fs::read(&sw_log).unwrap();
        fs::remove_file(&sw_log).unwrap();
        {
            let mut e = Served::start(&profile, &ws, "e");
            assert_eq!(
                code(&e.edit("entry=orphaned", "orphan-edit")).as_deref(),
                Some("CUSTODY_UNAVAILABLE")
            );
        }
        fs::write(&sw_log, &saved_log).unwrap();
    }

    // No raw or hex material anywhere in the profile or workspace.
    let mut dirs = vec![root.clone()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            let kind = fs::symlink_metadata(&path).unwrap().file_type();
            if kind.is_dir() {
                dirs.push(path);
            } else if kind.is_file() {
                assert!(
                    !leaks(&fs::read(&path).unwrap()),
                    "raw material in {}",
                    path.display()
                );
            }
        }
    }
    let _ = fs::remove_dir_all(&root);
}

#[test]
fn witness_rejects_nul_in_op_id_and_principal_preventing_preimage_ambiguity() {
    use hosted_plane::json::JsonValue;
    use hosted_plane::witness::{
        HostedWitness, PlaneError, ProfileJail, WitnessKind, WitnessRecord,
    };

    let dir = std::env::temp_dir().join(format!(
        "fos-witness-nul-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let jail = ProfileJail::open(&dir).expect("open jail");
    let mut w = HostedWitness::open(&jail, "witness.log").expect("open witness");

    // Append must refuse embedded NUL bytes in op_id or principal.
    assert!(matches!(
        w.append(
            "op\0split",
            "alice",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![])
        ),
        Err(PlaneError::InvalidInput(_))
    ));
    assert!(matches!(
        w.append(
            "op-1",
            "ali\0ce",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![])
        ),
        Err(PlaneError::InvalidInput(_))
    ));
    assert_eq!(w.head_seq(), 0);

    // Valid append succeeds cleanly, and WitnessRecord::from_json rejects NUL fields too.
    let rec = w
        .append(
            "op-ok",
            "alice",
            WitnessKind::OpCommit,
            JsonValue::obj(vec![]),
        )
        .expect("valid append");
    let mut forged_fields = match rec.to_json() {
        JsonValue::Object(m) => m,
        _ => panic!("expected object"),
    };
    forged_fields.insert("op_id".to_string(), JsonValue::str_val("op\0ok"));
    assert!(matches!(
        WitnessRecord::from_json(&JsonValue::Object(forged_fields)),
        Err(PlaneError::ChainTampered(_))
    ));

    let _ = fs::remove_dir_all(&dir);
}
