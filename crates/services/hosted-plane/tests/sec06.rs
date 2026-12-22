//! `SEC.06 G2` integration tests (`fos-w7zqs`: `fos-2hpa`, `fos-x5o8`, `fos-qxau`).
#![forbid(unsafe_code)]

use hosted_plane::approvals::run_sec06_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_2hpa_fos_x5o8_challenge_summary_auth_replay_and_independent_reviewer() {
    let dir = env::temp_dir().join(format!("fos-sec06-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_sec06_integrated(&dir, "unit-sec06", 1).expect("sec06 integrated");
    assert_eq!(report.get("fos_2hpa").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_x5o8").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report.get("admitted_votes").and_then(|v| v.as_u64()),
        Some(1)
    );
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: pre-issuance votes (`cast_at_ms < issued_at_ms`), duplicate reviewer
    // votes across re-issued challenges, and `|` field-boundary digest collisions fail closed!
    use hosted_plane::approvals::{
        ApprovalBroker, ApprovalChallenge, ApprovalError, ApprovalVote, Effect, ReviewerIdentity,
    };
    use hosted_plane::json::JsonValue;
    let effect = |method: &str| Effect {
        method: method.into(),
        target: "tgt".into(),
        details: JsonValue::Null,
    };
    let eff = &effect("eff");
    assert_ne!(
        ApprovalChallenge::compute_digest("op", "p", "e", "a|b", "c", "n", 100),
        ApprovalChallenge::compute_digest("op", "p", "e", "a", "b|c", "n", 100),
    );
    let mut b = ApprovalBroker::new();
    let ch = b.issue_challenge("op-1", "prop", eff, "comp", "n1", 10_000, 5_000);
    let rev = ReviewerIdentity {
        principal_id: "alice".into(),
        controller_chain: vec!["console".into()],
        spawner_id: "init".into(),
    };
    let early = ApprovalVote {
        operation_id: "op-1".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch.canonical_digest.clone(),
        presence_nonce: "n1".into(),
        reviewer: rev.clone(),
        approved: true,
        cast_at_ms: 9_999,
    };
    assert!(matches!(
        b.submit_vote(&early),
        Err(ApprovalError::ChallengeExpired { .. })
    ));
    let ok_vote = ApprovalVote {
        cast_at_ms: 10_500,
        ..early
    };
    assert_eq!(b.submit_vote(&ok_vote), Ok(1));
    let ch2 = b.issue_challenge("op-1", "prop", eff, "comp", "n2", 11_000, 5_000);
    let dup_reviewer = ApprovalVote {
        operation_id: "op-1".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch2.canonical_digest,
        presence_nonce: "n2".into(),
        reviewer: rev,
        approved: true,
        cast_at_ms: 11_500,
    };
    assert!(matches!(
        b.submit_vote(&dup_reviewer),
        Err(ApprovalError::DependentReviewerRefused { .. })
    ));
    // Regression: if a registered neutral spawner ITSELF proposes an operation, a reviewer
    // directly spawned by that spawner MUST still be refused!
    b.register_neutral_spawner("init.supervisor");
    let ch_sup = b.issue_challenge(
        "op-sup",
        "init.supervisor",
        eff,
        "comp",
        "n3",
        12_000,
        5_000,
    );
    let sup_child_vote = ApprovalVote {
        operation_id: "op-sup".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch_sup.canonical_digest,
        presence_nonce: "n3".into(),
        reviewer: ReviewerIdentity {
            principal_id: "child-of-init".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        },
        approved: true,
        cast_at_ms: 12_500,
    };
    assert!(matches!(
        b.submit_vote(&sup_child_vote),
        Err(ApprovalError::DependentReviewerRefused { .. })
    ));

    // Regression: re-issuing an operation_id with changed terms MUST invalidate prior admitted
    // votes, and empty reviewer principal or empty nonce MUST fail closed!
    let ch_changed = b.issue_challenge(
        "op-1",
        "prop",
        &effect("eff-NEW"),
        "comp",
        "n4",
        13_000,
        5_000,
    );
    assert_eq!(b.admitted_count("op-1"), 0);
    let empty_rev_vote = ApprovalVote {
        operation_id: "op-1".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch_changed.canonical_digest,
        presence_nonce: "n4".into(),
        reviewer: ReviewerIdentity {
            principal_id: String::new(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        },
        approved: true,
        cast_at_ms: 13_500,
    };
    assert!(matches!(
        b.submit_vote(&empty_rev_vote),
        Err(ApprovalError::DependentReviewerRefused { .. })
    ));

    // Regression: re-issuing a challenge after expiry MUST prune expired votes (never resurrect
    // or extend a voter's signed expires_at_ms), and empty proposer_id MUST fail closed!
    let ch_exp = b.issue_challenge("op-exp", "prop", eff, "comp", "n5", 20_000, 5_000);
    let v_exp = ApprovalVote {
        operation_id: "op-exp".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch_exp.canonical_digest,
        presence_nonce: "n5".into(),
        reviewer: ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        },
        approved: true,
        cast_at_ms: 21_000,
    };
    assert_eq!(b.submit_vote(&v_exp), Ok(1));
    assert_eq!(b.admitted_count_at("op-exp", 25_000), 1);
    assert_eq!(b.admitted_count_at("op-exp", 25_001), 0);
    let _ch_after = b.issue_challenge("op-exp", "prop", eff, "comp", "n6", 30_000, 5_000);
    assert_eq!(
        b.admitted_count("op-exp"),
        0,
        "expired prior vote must not be resurrected by re-issuance"
    );
    let ch_empty_prop = b.issue_challenge("op-empty-prop", "", eff, "comp", "n7", 30_000, 5_000);
    let empty_prop_vote = ApprovalVote {
        operation_id: "op-empty-prop".into(),
        presented_compensation_summary: "comp".into(),
        signed_challenge_digest: ch_empty_prop.canonical_digest,
        presence_nonce: "n7".into(),
        reviewer: ReviewerIdentity {
            principal_id: "bob".into(),
            controller_chain: vec!["console".into()],
            spawner_id: "init.supervisor".into(),
        },
        approved: true,
        cast_at_ms: 31_000,
    };
    assert!(matches!(
        b.submit_vote(&empty_prop_vote),
        Err(ApprovalError::DependentReviewerRefused { .. })
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_qxau_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_sec06_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sec06_e2e.py");
    assert!(
        out.status.success(),
        "test_sec06_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
