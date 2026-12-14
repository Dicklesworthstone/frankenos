//! LAB.09 G0 integrated readiness harness test (`fos-6f8`).
//! Invokes `scripts/test_lab09_e2e.py` against the freshly compiled `fos-fuzz` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn lab09_e2e_harness_passes_all_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let fuzz_bin = env!("CARGO_BIN_EXE_fos-fuzz");

    let output = Command::new("python3")
        .args(["-IB", "scripts/test_lab09_e2e.py", "--bin"])
        .arg(fuzz_bin)
        .current_dir(&root)
        .output()
        .expect("launch LAB.09 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "LAB.09 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"cases_total\": 12")
            && stdout.contains("\"cases_passed\": 12")
            && stdout.contains("\"cases_failed\": 0"),
        "LAB.09 E2E summary did not report 12/12 clean passes:\n{stdout}"
    );
}
