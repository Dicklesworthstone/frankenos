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
    assert_eq!(report.get("healthy_writes").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(report.get("damaged_writes").and_then(|v| v.as_i64()), Some(0));
    assert_eq!(report.get("all_passed").and_then(|v| v.as_bool()), Some(true));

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
    assert!(rep_fan.findings.iter().any(|f| {
        f.check_id == "depot_object_integrity" && f.status == CheckStatus::Failed
    }));

    // Invalid UTF-8 bytes in witness.log MUST fail witness_chain_integrity cleanly!
    let utf8_dir = dir.join("bad_utf8");
    fs::create_dir_all(&utf8_dir).expect("create bad_utf8 dir");
    fs::write(utf8_dir.join("witness.log"), [0xff, 0xfe, b'\n']).expect("write bad utf8");
    let rep_utf8 = diagnose_profile_readonly(&utf8_dir, false).expect("diagnose bad utf8");
    assert_eq!(rep_utf8.overall_status, CheckStatus::Failed);
    assert!(rep_utf8.findings.iter().any(|f| {
        f.check_id == "witness_chain_integrity" && f.detail.contains("invalid UTF-8")
    }));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_znsu_python_e2e_harness_passes() {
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
