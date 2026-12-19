//! `NUC.21` G0 integrated E2E wrapper (`fos-ee4` / `fos-4sup2`).
//! Invokes `scripts/test_nuc21_e2e.py` against the compiled `fos-nucleus-collections` binary.
#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::Command;

#[test]
#[cfg(not(miri))]
fn nuc21_e2e_harness_passes_controls() {
    let root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../.."));
    let bin = std::env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-nucleus-collections").to_string());

    let output = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_nuc21_e2e.py",
            "--lane",
            "cli-controls",
            "--bin",
        ])
        .arg(&bin)
        .current_dir(&root)
        .output()
        .expect("launch NUC.21 CLI controls harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "NUC.21 cli-controls harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"status\": \"passed\"")
            && stdout.contains("\"cases_passed\": 6")
            && stdout.contains("\"cases_failed\": 0")
            && stdout.contains("\"infallible_alloc_lint\": \"clean\""),
        "NUC.21 cli-controls summary did not report 6/6 clean passes:\n{stdout}"
    );
}
