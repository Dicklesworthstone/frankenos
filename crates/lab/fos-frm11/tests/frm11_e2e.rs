//! `FRM.11` G0 integrated E2E wrapper (`fos-rv5`).
//! Invokes `scripts/test_frm11_e2e.py` against the compiled `fos-frm11` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
#[cfg(not(miri))]
fn frm11_e2e_harness_passes_controls() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_fos-frm11");

    // In cargo test (e.g. on Linux RCH workers without local miri), run the deterministic
    // 9 CLI cases unless `cargo miri` is installed; `scripts/test_frm11_e2e.py` automatically
    // detects `cargo miri` and adds the 3 live Miri controls (12/12) whenever Miri is present!
    let output = Command::new("python3")
        .args(["-IB", "scripts/test_frm11_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.11 E2E harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "FRM.11 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"status\": \"passed\"") && stdout.contains("\"cases_failed\": 0"),
        "FRM.11 E2E summary did not report clean pass:\n{stdout}"
    );
}
