//! `STO.15 G3` integration tests (`fos-0ch0f`: `fos-peeo`, `fos-k44g`, `fos-50o0`).
#![forbid(unsafe_code)]

use ffsd::formats::run_sto15_integrated;
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_peeo_fos_k44g_dual_esp_fat_policy_and_readonly_secondary_formats() {
    let out = run_sto15_integrated().expect("run_sto15_integrated");
    assert!(out.contains("\"fos_peeo\":true"), "fos-peeo failed: {out}");
    assert!(out.contains("\"fos_k44g\":true"), "fos-k44g failed: {out}");
    assert!(out.contains("\"all_passed\":true"), "unexpected: {out}");
}

#[test]
fn fos_50o0_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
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
        .arg(repo_root.join("scripts/test_sto15_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sto15_e2e.py");
    assert!(
        out.status.success(),
        "test_sto15_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
