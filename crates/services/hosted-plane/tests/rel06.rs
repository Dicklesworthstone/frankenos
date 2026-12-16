//! `REL.06 G2` integration tests (`fos-se6vq`: `fos-644h7`, `fos-qzqix`, `fos-9ocx0`).
#![forbid(unsafe_code)]

use hosted_plane::crash::run_rel06_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_644h7_fos_qzqix_clearance_crash_views_and_fallback_harvest() {
    let dir = env::temp_dir().join(format!("fos-rel06-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_rel06_integrated(&dir, "unit-rel06", 1).expect("rel06 integrated");
    assert_eq!(report.get("fos_644h7").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_qzqix").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("egress_bytes").and_then(|v| v.as_u64()), Some(0));
    assert_eq!(report.get("all_passed").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_9ocx0_python_e2e_harness_passes() {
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
        .arg(repo_root.join("scripts/test_rel06_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel06_e2e.py");
    assert!(
        out.status.success(),
        "test_rel06_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
