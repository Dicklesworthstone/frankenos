//! `SEC.11 G3` integration tests (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`).
#![forbid(unsafe_code)]

use hosted_plane::audit::run_sec11_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_apl0_fos_udx2_merkle_completeness_non_use_rebuild_and_gap_withholding() {
    let dir = hosted_plane::witness::short_test_dir("sec11");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_sec11_integrated(&dir, "unit-sec11", 1).expect("sec11 integrated");
    assert_eq!(report.get("fos_apl0").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_udx2").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: `verify_non_use` MUST reject duplicate receipts and foreign-principal
    // receipt substitutions attempting to hide a protected-subtree read!
    use hosted_plane::audit::{
        AuditEffectKind, AuditVerifier, AuditWitness, CertificateVerdict, WitnessAuditVerifier,
    };
    let mut w = AuditWitness::new();
    w.append(
        "agent-a",
        None,
        "h1",
        "/work/repo",
        None,
        AuditEffectKind::ReadSubtree,
    );
    w.append(
        "agent-a",
        None,
        "h2",
        "/vault/secrets/k",
        None,
        AuditEffectKind::ReadSubtree,
    );
    w.append(
        "other-z",
        None,
        "h9",
        "/public/ok",
        None,
        AuditEffectKind::ReadSubtree,
    );
    let ckpt = w.create_checkpoint();
    let v = WitnessAuditVerifier;
    let base_cert = w.build_non_use_certificate("agent-a", "/vault/secrets", &ckpt);
    assert!(matches!(
        v.verify_non_use(&base_cert, &ckpt),
        CertificateVerdict::Refuted(_)
    ));

    // Forgery 1: duplicate benign receipt[0] twice to hide receipt[1]!
    let mut dup_forge = base_cert.clone();
    dup_forge.receipts_in_scope = vec![
        base_cert.receipts_in_scope[0].clone(),
        base_cert.receipts_in_scope[0].clone(),
    ];
    assert!(matches!(
        v.verify_non_use(&dup_forge, &ckpt),
        CertificateVerdict::Refuted(ref m) if m.starts_with("duplicate_receipt:")
    ));

    // Forgery 2: substitute unrelated principal `other-z`'s receipt for `agent-a`'s incriminating receipt!
    let other_cert = w.build_non_use_certificate("other-z", "/vault/secrets", &ckpt);
    let mut foreign_forge = base_cert.clone();
    foreign_forge.receipts_in_scope = vec![
        base_cert.receipts_in_scope[0].clone(),
        other_cert.receipts_in_scope[0].clone(),
    ];
    assert!(matches!(
        v.verify_non_use(&foreign_forge, &ckpt),
        CertificateVerdict::Refuted(ref m) if m.starts_with("foreign_principal_receipt:")
    ));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn audit_hardening_leaf_digest_log_escape_merkle_odd_leaf_checkpoint_and_subtree_normalization() {
    use hosted_plane::audit::{
        AuditEffectKind, AuditRecord, AuditVerifier, AuditWitness, CertificateVerdict,
        WitnessAuditVerifier, compute_merkle_proof, compute_merkle_root, verify_merkle_proof,
    };

    // 1. Length-prefixed leaf_digest prevents delimiter & None/Some("-") collisions.
    let rec_a = AuditRecord {
        seq: 1,
        principal: "agent-a".into(),
        delegated_from: None,
        handle_id: "h1|x".into(),
        subtree: "/public".into(),
        sink: None,
        kind: AuditEffectKind::ReadSubtree,
    };
    let rec_b = AuditRecord {
        seq: 1,
        principal: "agent-a".into(),
        delegated_from: None,
        handle_id: "h1".into(),
        subtree: "x|/public".into(),
        sink: None,
        kind: AuditEffectKind::ReadSubtree,
    };
    let rec_dash = AuditRecord {
        seq: 1,
        principal: "agent-a".into(),
        delegated_from: Some("-".into()),
        handle_id: "h1|x".into(),
        subtree: "/public".into(),
        sink: Some("-".into()),
        kind: AuditEffectKind::ReadSubtree,
    };
    assert_ne!(rec_a.leaf_digest(), rec_b.leaf_digest());
    assert_ne!(rec_a.leaf_digest(), rec_dash.leaf_digest());

    // 2. Log serialization escapes `\n`, `\t`, `%`, and `Some("-")` losslessly (no log injection),
    //    and `rebuild_from_file` refuses non-contiguous sequence numbers.
    let dir = hosted_plane::witness::short_test_dir("sec11-h");
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    let log_path = dir.join("escape.log");

    let mut w_esc = AuditWitness::new();
    let orig = w_esc.append(
        "agent\ta-café",
        Some("-"),
        "h%25\nid-🔐",
        "/work/repo-日本語\n2\tforged\t-\th\t/ok\t-\tread_subtree",
        Some("-"),
        AuditEffectKind::ReadSubtree,
    );
    w_esc.save_to_file(&log_path).expect("save escaped log");
    let raw_lines: Vec<_> = fs::read_to_string(&log_path)
        .expect("read log")
        .lines()
        .map(str::to_string)
        .collect();
    assert_eq!(
        raw_lines.len(),
        1,
        "embedded newline must not inject a second line"
    );
    let rebuilt = AuditWitness::rebuild_from_file(&log_path).expect("rebuild escaped log");
    assert_eq!(rebuilt.merkle_root(), w_esc.merkle_root());
    let parsed = AuditRecord::from_line(&orig.to_line()).expect("round-trip line");
    assert_eq!(parsed, orig);

    let gapped_path = dir.join("gapped.log");
    fs::write(
        &gapped_path,
        "2\tagent-a\t-\th1\t/work/repo\t-\tread_subtree\n",
    )
    .expect("write gapped log");
    assert!(
        AuditWitness::rebuild_from_file(&gapped_path).is_err(),
        "rebuild must fail closed on non-contiguous/truncated seq"
    );

    // 3. Odd-leaf promotion prevents `[A, B, C]` == `[A, B, C, C]` Merkle root collision,
    //    and every leaf proof verifies across odd & even sizes 1..=7.
    let leaves: Vec<String> = (1..=7)
        .map(|i| {
            AuditRecord {
                seq: i,
                principal: "agent-a".into(),
                delegated_from: None,
                handle_id: format!("h-{i}"),
                subtree: "/work/repo".into(),
                sink: None,
                kind: AuditEffectKind::ReadSubtree,
            }
            .leaf_digest()
        })
        .collect();
    let root3 = compute_merkle_root(&leaves[..3]);
    let root4_dup = compute_merkle_root(&[
        leaves[0].clone(),
        leaves[1].clone(),
        leaves[2].clone(),
        leaves[2].clone(),
    ]);
    assert_ne!(
        root3, root4_dup,
        "odd-leaf tree must not collide with duplicated last leaf"
    );
    for n in 1..=leaves.len() {
        let root = compute_merkle_root(&leaves[..n]);
        for idx in 0..n {
            let proof = compute_merkle_proof(&leaves[..n], idx).expect("proof");
            assert!(
                verify_merkle_proof(&leaves[idx], &proof, &root),
                "merkle proof failed for n={n}, idx={idx}"
            );
        }
    }

    // 4. Checkpoint digest commits retired handle IDs (not just count) & verifier checks it!
    let mut w_ckpt = AuditWitness::new();
    w_ckpt.append(
        "agent-a",
        None,
        "h-real",
        "/work/repo",
        None,
        AuditEffectKind::RetireHandle,
    );
    let ckpt = w_ckpt.create_checkpoint();
    let mut swapped_ckpt = ckpt.clone();
    swapped_ckpt.known_retired_handles.remove("h-real");
    swapped_ckpt.known_retired_handles.insert("h-fake".into());
    assert_ne!(
        swapped_ckpt.compute_digest(),
        ckpt.checkpoint_digest,
        "swapping retired handle name must change checkpoint digest"
    );
    let cert_ckpt = w_ckpt.build_non_use_certificate("agent-a", "/vault/secrets", &ckpt);
    assert_eq!(
        WitnessAuditVerifier.verify_non_use(&cert_ckpt, &swapped_ckpt),
        CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
    );
    let use_ckpt =
        w_ckpt.build_use_certificate("agent-a", std::collections::BTreeSet::new(), &ckpt);
    assert_eq!(
        WitnessAuditVerifier.verify_use(&use_ckpt, &swapped_ckpt),
        CertificateVerdict::Refuted("tampered_checkpoint_digest".into())
    );

    // 5. `verify_non_use` normalizes traversal/redundant slashes, catches ancestor subtree reads,
    //    fails closed on relative paths, and still verifies disjoint sibling prefixes.
    let v = WitnessAuditVerifier;
    for (label, bad_path, expected_prefix) in [
        (
            "dotdot-traversal",
            "/work/../vault/secrets/key.pem",
            "subtree_touched:",
        ),
        ("double-slash-dot", "/vault//secrets/.", "subtree_touched:"),
        ("covering-ancestor", "/vault", "subtree_touched:"),
        ("covering-root", "/", "subtree_touched:"),
        (
            "relative-path",
            "vault/secrets/key.pem",
            "unnormalized_subtree_path:",
        ),
    ] {
        let mut w_bad = AuditWitness::new();
        w_bad.append(
            "agent-a",
            None,
            "h-bad",
            bad_path,
            None,
            AuditEffectKind::ReadSubtree,
        );
        let c = w_bad.create_checkpoint();
        let nu = w_bad.build_non_use_certificate("agent-a", "/vault/secrets", &c);
        assert!(
            matches!(v.verify_non_use(&nu, &c), CertificateVerdict::Refuted(ref m) if m.starts_with(expected_prefix)),
            "case `{label}` ({bad_path}) must be refuted with `{expected_prefix}`"
        );
    }

    let mut w_ok = AuditWitness::new();
    w_ok.append(
        "agent-a",
        None,
        "h-sib",
        "/vault/secrets_other/public.txt",
        None,
        AuditEffectKind::ReadSubtree,
    );
    let c_ok = w_ok.create_checkpoint();
    let nu_ok = w_ok.build_non_use_certificate("agent-a", "/vault/secrets", &c_ok);
    assert_eq!(
        v.verify_non_use(&nu_ok, &c_ok),
        CertificateVerdict::Verified
    );

    // 6. Forged `leaf_index` fails closed on both `verify_use` and `verify_non_use`,
    //    omitting a scoped handle from `accounted_handles` withholds `verify_non_use`,
    //    and unterminated / blank lines fail `rebuild_from_file`.
    let mut bad_idx_use =
        w_ok.build_use_certificate("agent-a", std::collections::BTreeSet::new(), &c_ok);
    bad_idx_use.receipts[0].leaf_index = 99;
    assert!(matches!(
        v.verify_use(&bad_idx_use, &c_ok),
        CertificateVerdict::Refuted(ref m) if m.starts_with("bad_leaf_index:")
    ));
    let mut bad_idx_nu = nu_ok.clone();
    bad_idx_nu.receipts_in_scope[0].leaf_index = 99;
    assert!(matches!(
        v.verify_non_use(&bad_idx_nu, &c_ok),
        CertificateVerdict::Refuted(ref m) if m.starts_with("bad_leaf_index:")
    ));
    let mut missing_handle_nu = nu_ok.clone();
    missing_handle_nu.accounted_handles.remove("h-sib");
    assert!(matches!(
        v.verify_non_use(&missing_handle_nu, &c_ok),
        CertificateVerdict::Withheld(ref m) if m == "unaccounted_handle:h-sib"
    ));
    let mut zero_start_nu = nu_ok;
    zero_start_nu.observed_history_start = 0;
    assert!(matches!(
        v.verify_non_use(&zero_start_nu, &c_ok),
        CertificateVerdict::Withheld(ref m) if m.starts_with("truncated_history:")
    ));
    let unterminated_path = dir.join("unterminated.log");
    fs::write(
        &unterminated_path,
        "1\tagent-a\t-\th1\t/work/repo\t-\tread_subtree",
    )
    .expect("write unterminated log");
    assert!(
        AuditWitness::rebuild_from_file(&unterminated_path).is_err(),
        "rebuild must reject unterminated trailing audit line"
    );
    let blank_path = dir.join("blank.log");
    fs::write(
        &blank_path,
        "1\tagent-a\t-\th1\t/work/repo\t-\tread_subtree\n\n",
    )
    .expect("write blank line log");
    assert!(
        AuditWitness::rebuild_from_file(&blank_path).is_err(),
        "rebuild must reject blank line in audit log"
    );

    // 7. Delegation-only root principal (emits no direct records, only delegated child records)
    //    must be committed into checkpoint `scope_counts` so both `verify_use` and `verify_non_use`
    //    verify cleanly and still refute when the delegated child touches a protected subtree.
    let mut w_del = AuditWitness::new();
    w_del.append(
        "worker-sub",
        Some("root-delegator"),
        "h-del-1",
        "/work/repo/file.rs",
        Some("approved.sink"),
        AuditEffectKind::SendNetwork,
    );
    let c_del = w_del.create_checkpoint();
    let allowed: std::collections::BTreeSet<String> =
        ["approved.sink".into()].into_iter().collect();
    let use_del = w_del.build_use_certificate("root-delegator", allowed, &c_del);
    assert_eq!(v.verify_use(&use_del, &c_del), CertificateVerdict::Verified);
    let nu_del = w_del.build_non_use_certificate("root-delegator", "/vault/secrets", &c_del);
    assert_eq!(
        v.verify_non_use(&nu_del, &c_del),
        CertificateVerdict::Verified
    );
    w_del.append(
        "worker-sub",
        Some("root-delegator"),
        "h-del-2",
        "/vault/secrets/key",
        None,
        AuditEffectKind::ReadSubtree,
    );
    let c_del2 = w_del.create_checkpoint();
    let nu_del2 = w_del.build_non_use_certificate("root-delegator", "/vault/secrets", &c_del2);
    assert!(matches!(
        v.verify_non_use(&nu_del2, &c_del2),
        CertificateVerdict::Refuted(ref m) if m.starts_with("subtree_touched:")
    ));

    // Batch N32:
    // (a) `verify_non_use` MUST withhold `truncated_history` whenever `checkpoint.start_seq > 1`,
    //     even if `cert.observed_history_start == checkpoint.start_seq`!
    let mut trunc_nu = nu_del.clone();
    trunc_nu.receipts_in_scope[0].record.seq = 2;
    let trunc_root = compute_merkle_root(&[trunc_nu.receipts_in_scope[0].record.leaf_digest()]);
    let mut trunc_ckpt = c_del.clone();
    trunc_ckpt.start_seq = 2;
    trunc_ckpt.end_seq = 2;
    trunc_ckpt.merkle_root = trunc_root.clone();
    trunc_ckpt.checkpoint_digest = trunc_ckpt.compute_digest();
    trunc_nu.start_seq = 2;
    trunc_nu.end_seq = 2;
    trunc_nu.merkle_root = trunc_root;
    trunc_nu.checkpoint_digest = trunc_ckpt.checkpoint_digest.clone();
    trunc_nu.observed_history_start = 2;
    assert!(matches!(
        v.verify_non_use(&trunc_nu, &trunc_ckpt),
        CertificateVerdict::Withheld(ref m) if m.starts_with("truncated_history:")
    ));
    // Proven violations (forged Merkle proof and direct protected-subtree touch) must
    // still refute even on truncated history rather than withholding early.
    let mut trunc_bad_proof = trunc_nu.clone();
    trunc_bad_proof.receipts_in_scope[0].record.subtree = "/ws/forged".into();
    assert!(matches!(
        v.verify_non_use(&trunc_bad_proof, &trunc_ckpt),
        CertificateVerdict::Refuted(ref m) if m.starts_with("bad_merkle_proof:")
    ));
    let mut trunc_touch_nu = trunc_nu;
    trunc_touch_nu.receipts_in_scope[0].record.kind = AuditEffectKind::ReadSubtree;
    trunc_touch_nu.receipts_in_scope[0].record.subtree = "/vault/secrets/key".into();
    trunc_touch_nu.receipts_in_scope[0].record.sink = None;
    let touch_root =
        compute_merkle_root(&[trunc_touch_nu.receipts_in_scope[0].record.leaf_digest()]);
    let mut touch_ckpt = trunc_ckpt;
    touch_ckpt.merkle_root = touch_root.clone();
    touch_ckpt.checkpoint_digest = touch_ckpt.compute_digest();
    trunc_touch_nu.merkle_root = touch_root;
    trunc_touch_nu.checkpoint_digest = touch_ckpt.checkpoint_digest.clone();
    assert_eq!(
        v.verify_non_use(&trunc_touch_nu, &touch_ckpt),
        CertificateVerdict::Refuted(
            "subtree_touched:seq=2,principal=worker-sub,handle=h-del-1".into()
        )
    );

    // An unproven principal touching the protected subtree on truncated history must
    // withhold rather than falsely refuting `root-delegator` (`allowed_principals.contains`).
    let mut trunc_stranger_nu = trunc_touch_nu;
    trunc_stranger_nu.receipts_in_scope[0].record.principal = "stranger".into();
    trunc_stranger_nu.receipts_in_scope[0].record.delegated_from = None;
    let stranger_root =
        compute_merkle_root(&[trunc_stranger_nu.receipts_in_scope[0].record.leaf_digest()]);
    let mut stranger_ckpt = touch_ckpt;
    stranger_ckpt.merkle_root = stranger_root.clone();
    stranger_ckpt.checkpoint_digest = stranger_ckpt.compute_digest();
    trunc_stranger_nu.merkle_root = stranger_root;
    trunc_stranger_nu.checkpoint_digest = stranger_ckpt.checkpoint_digest.clone();
    assert!(matches!(
        v.verify_non_use(&trunc_stranger_nu, &stranger_ckpt),
        CertificateVerdict::Withheld(ref m) if m.starts_with("truncated_history:")
    ));

    // (b) `rebuild_from_file` MUST reject `\r` carriage returns, and `save_to_file` MUST
    //     refuse overwriting a symlink target.
    let cr_log = dir.join("cr_audit.log");
    w_del.save_to_file(&cr_log).expect("save clean audit");
    let clean_raw = fs::read_to_string(&cr_log).expect("read clean audit");
    let cr_raw = clean_raw.replace('\n', "\r\n");
    fs::write(&cr_log, &cr_raw).expect("write crlf audit");
    assert!(
        AuditWitness::rebuild_from_file(&cr_log).is_err(),
        "CRLF carriage return must be rejected by rebuild_from_file"
    );
    let sym_audit = dir.join("sym_audit.log");
    std::os::unix::fs::symlink(&cr_log, &sym_audit).expect("symlink audit");
    assert!(w_del.save_to_file(&sym_audit).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_9rk0_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_sec11_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sec11_e2e.py");
    assert!(
        out.status.success(),
        "test_sec11_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
