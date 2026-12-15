//! `REL.01 G3` integration tests (`fos-34vy6`: `fos-dv1w`, `fos-1ga3`, `fos-c3vp`).
#![forbid(unsafe_code)]

use fos_image::installer::run_rel01_g3_case;
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_dv1w_fos_1ga3_disposable_installer_cuts_and_cross_root_double_build() {
    let r1 = run_rel01_g3_case("fos-dv1w").expect("fos-dv1w");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(r1.contains("\"host_provisioning_external\":true"), "unexpected: {r1}");

    let r2 = run_rel01_g3_case("fos-1ga3").expect("fos-1ga3");
    assert!(r2.contains("\"byte_for_byte_identical\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"divergence_input\":\"constellation.lock\""), "unexpected: {r2}");
}

#[test]
fn fos_c3vp_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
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
        .arg(repo_root.join("scripts/test_rel01_g3_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_rel01_g3_e2e.py");
    assert!(
        out.status.success(),
        "test_rel01_g3_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
