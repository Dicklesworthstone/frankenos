//! `REL.05 G2` integration tests (`fos-v8ia7`: `fos-3yqs`, `fos-bmkt`, `fos-znsu`).
#![forbid(unsafe_code)]

use hosted_plane::doctor::run_rel05_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_3yqs_fos_bmkt_zero_write_diagnosis_and_missing_prerequisite_detection() {
    let dir = env::temp_dir().join(format!("fos-rel05-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_rel05_integrated(&dir, "unit-rel05", 1).expect("rel05 integrated");
    assert_eq!(report.get("fos_3yqs").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_bmkt").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(
        report.get("healthy_writes").and_then(|v| v.as_i64()),
        Some(0)
    );
    assert_eq!(
        report.get("damaged_writes").and_then(|v| v.as_i64()),
        Some(0)
    );
    assert_eq!(
        report.get("all_passed").and_then(|v| v.as_bool()),
        Some(true)
    );

    // Regression: directory symlink loop inside profile MUST NOT recurse infinitely or escape,
    // invalid UTF-8 in witness.log MUST fail closed, and misplaced Depot fan-out objects MUST fail!
    use hosted_plane::doctor::{CheckStatus, diagnose_profile_readonly};
    let loop_dir = dir.join("healthy");
    std::os::unix::fs::symlink(".", loop_dir.join("symlink_loop")).expect("create loop symlink");
    let rep_loop = diagnose_profile_readonly(&loop_dir, false).expect("symlink-safe diagnose");
    assert_eq!(rep_loop.overall_status, CheckStatus::Passed);
    assert_eq!(rep_loop.observed_writes, 0);
    assert!(rep_loop.tree_unchanged);

    // Misplaced fan-out object under wrong 2-char bucket MUST be flagged corrupt!
    let body = b"fan-out-mismatch-payload";
    let digest = depotd::blake3_hex(body);
    let hex = digest.strip_prefix("blake3:").unwrap_or(&digest);
    let bad_bucket = if hex.starts_with("zz") { "aa" } else { "zz" };
    let bad_dir = loop_dir.join(format!("depot/domains/test/objects/{bad_bucket}"));
    fs::create_dir_all(&bad_dir).expect("create bad fan dir");
    fs::write(bad_dir.join(hex), body).expect("write misplaced object");
    let rep_fan = diagnose_profile_readonly(&loop_dir, false).expect("diagnose misplaced fan-out");
    assert_eq!(rep_fan.overall_status, CheckStatus::Failed);
    assert!(
        rep_fan
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Invalid UTF-8 bytes in witness.log MUST fail witness_chain_integrity cleanly!
    let utf8_dir = dir.join("bad_utf8");
    fs::create_dir_all(&utf8_dir).expect("create bad_utf8 dir");
    fs::write(utf8_dir.join("witness.log"), [0xff, 0xfe, b'\n']).expect("write bad utf8");
    let rep_utf8 = diagnose_profile_readonly(&utf8_dir, false).expect("diagnose bad utf8");
    assert_eq!(rep_utf8.overall_status, CheckStatus::Failed);
    assert!(rep_utf8.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity" && f.detail.contains("invalid UTF-8")
    }));

    // Unterminated trailing witness record (no final '\n') and injected blank lines MUST fail
    // witness_chain_integrity in lockstep with HostedWitness::verify_and_read_all()!
    let healthy_witness =
        fs::read_to_string(loop_dir.join("witness.log")).expect("read healthy witness");
    let unterminated_dir = dir.join("unterminated_witness");
    fs::create_dir_all(&unterminated_dir).expect("create unterminated_witness dir");
    fs::write(
        unterminated_dir.join("witness.log"),
        healthy_witness.trim_end_matches('\n'),
    )
    .expect("write unterminated witness");
    let rep_unterm =
        diagnose_profile_readonly(&unterminated_dir, false).expect("diagnose unterminated");
    assert_eq!(rep_unterm.overall_status, CheckStatus::Failed);
    assert!(rep_unterm.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("unterminated")
    }));

    let blank_dir = dir.join("blank_line_witness");
    fs::create_dir_all(&blank_dir).expect("create blank_line_witness dir");
    fs::write(
        blank_dir.join("witness.log"),
        format!("\n{healthy_witness}"),
    )
    .expect("write blank-line witness");
    let rep_blank = diagnose_profile_readonly(&blank_dir, false).expect("diagnose blank line");
    assert_eq!(rep_blank.overall_status, CheckStatus::Failed);
    assert!(rep_blank.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("blank line")
    }));

    // Non-2-char fan-out bucket (e.g. 1-char prefix) MUST be flagged corrupt!
    let short_fan_dir = dir.join("short_fan");
    fs::create_dir_all(&short_fan_dir).expect("create short_fan dir");
    fs::write(short_fan_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    let short_bucket = &hex[..1];
    let short_obj_dir = short_fan_dir.join(format!("depot/domains/test/objects/{short_bucket}"));
    fs::create_dir_all(&short_obj_dir).expect("create 1-char fan dir");
    fs::write(short_obj_dir.join(hex), body).expect("write short-fan object");
    let rep_short_fan =
        diagnose_profile_readonly(&short_fan_dir, false).expect("diagnose short fan");
    assert!(
        rep_short_fan
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Regression: a symlink planted inside depot/objects MUST fail depot_object_integrity
    // (never silently skipped!) while performing zero writes and leaving the tree unchanged.
    let sym_depot_dir = dir.join("sym_depot");
    fs::create_dir_all(sym_depot_dir.join("depot/objects")).expect("create sym depot dir");
    fs::write(sym_depot_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    std::os::unix::fs::symlink(
        "/etc/hosts",
        sym_depot_dir.join("depot/objects/blake3:deadbeef"),
    )
    .expect("plant depot symlink");
    let rep_sym_depot =
        diagnose_profile_readonly(&sym_depot_dir, false).expect("diagnose sym depot");
    assert_eq!(rep_sym_depot.observed_writes, 0);
    assert!(rep_sym_depot.tree_unchanged);
    assert!(
        rep_sym_depot
            .findings
            .iter()
            .any(|f| { f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed })
    );

    // Batch N32:
    // (a) Symlink `witness.log` and symlink `atlas.view` MUST report explicit symlink refusal
    //     (not "missing"), non-canonical / CRLF witness lines MUST fail `witness_chain_integrity`,
    //     and tampered `atlas.view` payload fields with matching top-level cut/head/seq MUST fail
    //     `atlas_witness_agreement`!
    let sym_w_dir = dir.join("sym_witness");
    fs::create_dir_all(&sym_w_dir).expect("create sym_witness dir");
    std::os::unix::fs::symlink("/etc/hosts", sym_w_dir.join("witness.log")).expect("sym witness");
    let rep_sym_w = diagnose_profile_readonly(&sym_w_dir, false).expect("diag sym witness");
    assert!(rep_sym_w.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity"
            && f.status == CheckStatus::Failed
            && f.detail.contains("symlink")
    }));

    let cr_w_dir = dir.join("crlf_witness");
    fs::create_dir_all(&cr_w_dir).expect("create crlf_witness dir");
    let crlf_witness = healthy_witness.replace('\n', "\r\n");
    fs::write(cr_w_dir.join("witness.log"), crlf_witness.as_bytes()).expect("write crlf witness");
    let rep_crlf = diagnose_profile_readonly(&cr_w_dir, false).expect("diag crlf witness");
    assert!(
        rep_crlf.findings.iter().any(|f| {
            f.check_id == "witness_chain_integrity" && f.status == CheckStatus::Failed
        })
    );

    let view_tamper_dir = dir.join("view_tamper");
    fs::create_dir_all(&view_tamper_dir).expect("create view_tamper dir");
    fs::write(view_tamper_dir.join("witness.log"), &healthy_witness).expect("copy witness");
    let jail_vt = hosted_plane::witness::ProfileJail::open(&view_tamper_dir).expect("jail vt");
    let atlas_vt = hosted_plane::atlas::HostedAtlas::rebuild_from_witness(
        &jail_vt,
        "witness.log",
        "atlas.view",
    )
    .expect("rebuild atlas.view");
    let mut view_doc = atlas_vt.to_query_json();
    if let hosted_plane::json::JsonValue::Object(ref mut m) = view_doc {
        m.insert(
            "sessions".into(),
            hosted_plane::json::JsonValue::Array(vec![hosted_plane::json::JsonValue::str_val(
                "forged-session",
            )]),
        );
    }
    fs::write(
        view_tamper_dir.join("atlas.view"),
        format!("{}\n", view_doc.to_canonical_string()),
    )
    .expect("write tampered atlas.view");
    let rep_vt = diagnose_profile_readonly(&view_tamper_dir, false).expect("diag view tamper");
    assert!(
        rep_vt.findings.iter().any(|f| {
            f.check_id == "atlas_witness_agreement" && f.status == CheckStatus::Failed
        })
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_znsu_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_rel05_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel05_e2e.py");
    assert!(
        out.status.success(),
        "test_rel05_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
