//! `SEC.11 G3` integration tests (`fos-hvqp0`: `fos-apl0`, `fos-udx2`, `fos-9rk0`).
#![forbid(unsafe_code)]

use hosted_plane::audit::run_sec11_integrated;
use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_apl0_fos_udx2_merkle_completeness_non_use_rebuild_and_gap_withholding() {
    let dir = env::temp_dir().join(format!("fos-sec11-unit-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp profile");
    let report = run_sec11_integrated(&dir, "unit-sec11", 1).expect("sec11 integrated");
    assert_eq!(report.get("fos_apl0").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("fos_udx2").and_then(|v| v.as_bool()), Some(true));
    assert_eq!(report.get("all_passed").and_then(|v| v.as_bool()), Some(true));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fos_9rk0_python_e2e_harness_passes() {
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
