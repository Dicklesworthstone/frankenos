//! LAB.03 G0 integrated E2E test (`fos-beg`).
//! Invokes `scripts/test_lab03_e2e.py` against the freshly compiled `fos-simdev` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn lab03_e2e_harness_passes_all_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let simdev_bin = env!("CARGO_BIN_EXE_fos-simdev");

    let output = Command::new("python3")
        .args(["-IB", "scripts/test_lab03_e2e.py", "--bin"])
        .arg(simdev_bin)
        .current_dir(&root)
        .output()
        .expect("launch LAB.03 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "LAB.03 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"cases_total\": 10")
            && stdout.contains("\"cases_passed\": 10")
            && stdout.contains("\"cases_failed\": 0"),
        "LAB.03 E2E summary did not report 10/10 clean passes:\n{stdout}"
    );
}
