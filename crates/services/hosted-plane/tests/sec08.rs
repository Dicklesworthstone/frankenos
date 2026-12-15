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
