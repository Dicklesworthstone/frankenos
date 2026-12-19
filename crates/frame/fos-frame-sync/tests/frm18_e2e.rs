//! `FRM.18` G0 integrated E2E wrapper (`fos-xvq` / `fos-4moud`).
//! Invokes `scripts/test_frm18_e2e.py` against the compiled `fos-frame-sync` binary.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
#[cfg(not(miri))]
fn frm18_e2e_harness_passes_controls() {
    let root = std::env::var_os("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.."));
    let bin = std::env::var_os("FOS_TEST_BIN")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_fos-frame-sync")));

    // 1. Run scoped `cli-controls` lane (17 deterministic positive & negative controls).
    let output = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_frm18_e2e.py",
            "--lane",
            "cli-controls",
            "--bin",
        ])
        .arg(&bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.18 CLI controls harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "FRM.18 cli-controls harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"status\": \"passed\"")
            && stdout.contains("\"cases_passed\": 17")
            && stdout.contains("\"cases_failed\": 0")
            && stdout.contains("\"qualifies_hardware_smp\": false"),
        "FRM.18 cli-controls summary did not report 17/17 clean passes:\n{stdout}"
    );

    // 2. C5 negative control: `--lane full` must exit 2 (`did-not-run`) because bare-metal
    //    hardware SMP stress is not run in this host harness.
    let full = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_frm18_e2e.py",
            "--lane",
            "full",
            "--bin",
        ])
        .arg(&bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.18 full did-not-run control");
    let full_out = String::from_utf8_lossy(&full.stdout);
    assert_eq!(
        full.status.code(),
        Some(2),
        "FRM.18 full lane must exit 2 (did-not-run), got {:?}:\n{full_out}",
        full.status.code()
    );
    assert!(
        full_out.contains("\"status\": \"did-not-run\"")
            && full_out.contains("\"hardware_smp_stress\""),
        "FRM.18 full did-not-run control missing expected fields:\n{full_out}"
    );
}
