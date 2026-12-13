//! GOV.09 G1 integrated end-to-end verification test (`fos-s65`).
//! Runs `scripts/test_gov09_g1_e2e.py` against the compiled `fos-mir-gate` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn gov09_g1_e2e_harness_passes_all_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_fos-mir-gate");
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_gov09_g1_e2e.py", "--bin", bin])
        .current_dir(&root)
        .output()
        .expect("launch GOV.09 G1 E2E harness");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    let mut count = 0;
    let mut summaries = 0;
    for line in stdout.lines() {
        if line.starts_with("row=gov09-g1 ") {
            count += 1;
            println!("{line}");
        } else if line.starts_with("row=gov09-g1-summary ") {
            summaries += 1;
            println!("{line}");
        }
    }
    assert!(
        output.status.success(),
        "GOV.09 G1 E2E harness exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert_eq!(count, 19, "missing or extra GOV.09 G1 cases");
    assert_eq!(summaries, 1);
    assert!(
        stdout.contains("\"failed\": []")
            && stdout.contains("\"unrun\": []")
            && stdout.contains("\"duplicates\": []")
            && stdout.contains("\"foreign\": []"),
        "GOV.09 G1 E2E summary reported failed, unrun, duplicate, or foreign cases:\n{stdout}"
    );
}
