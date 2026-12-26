//! AGT.01 G0 integrated end-to-end verification test (`fos-a6k`).
//! Invokes `scripts/test_agt01_e2e.py` against the freshly compiled `nervec` binary.
#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::process::Command;

#[test]
fn agt01_e2e_harness_passes_all_23_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let nervec_bin = env!("CARGO_BIN_EXE_nervec");

    // A worker can put both scratch roots under the same checkout, beyond the length of
    // a Unix socket address. Exercise both real listeners in that setting on every host.
    let scratch = std::env::var_os("BIG_SCRATCH")
        .filter(|base| !base.is_empty())
        .map_or_else(std::env::temp_dir, PathBuf::from)
        .join("agt01-long-path-".repeat(7));
    std::fs::create_dir_all(&scratch).expect("create long AGT.01 scratch path");
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_agt01_e2e.py", "--emit-rows", "--bin"])
        .arg(nervec_bin)
        .env("BIG_SCRATCH", &scratch)
        .env("TMPDIR", &scratch)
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
