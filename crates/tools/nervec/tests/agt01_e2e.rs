//! AGT.01 G0 integrated end-to-end verification test (`fos-a6k`).
//! Invokes `scripts/test_agt01_e2e.py` against the freshly compiled `nervec` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn agt01_e2e_harness_passes_all_23_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let nervec_bin = env!("CARGO_BIN_EXE_nervec");

    let output = Command::new("python3")
        .args(["-IB", "scripts/test_agt01_e2e.py", "--emit-rows", "--bin"])
        .arg(nervec_bin)
        .current_dir(&root)
        .output()
        .expect("launch AGT.01 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut row_count = 0usize;
    let mut summary_count = 0usize;
    for line in stdout.lines() {
        if line.starts_with("row=agt01 ") {
            row_count += 1;
            println!("{line}");
        } else if line.starts_with("row=agt01-summary ") {
            summary_count += 1;
            println!("{line}");
        }
    }
    assert!(
        output.status.success(),
        "AGT.01 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert_eq!(row_count, 23, "missing or extra AGT.01 evidence rows");
    assert_eq!(summary_count, 1, "missing AGT.01 terminal summary row");
    assert!(
        stdout.contains("\"cases_total\": 23")
            && stdout.contains("\"cases_passed\": 23")
            && stdout.contains("\"cases_failed\": 0")
            && stdout.contains("\"cases_unrun\": 0")
            && stdout.contains("\"source_sha256_unchanged\": true"),
        "AGT.01 E2E summary did not report 23/23 clean passes:\n{stdout}"
    );
}
