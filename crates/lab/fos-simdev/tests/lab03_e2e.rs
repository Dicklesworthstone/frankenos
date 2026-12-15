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
        stdout.contains("\"cases_total\": 28")
            && stdout.contains("\"cases_passed\": 28")
            && stdout.contains("\"cases_failed\": 0"),
        "LAB.03 E2E summary did not report 28/28 clean passes:\n{stdout}"
    );

    // Also run the LAB.03 G1 integrated E2E harness (`fos-pci` joining `fos-mmz` + `fos-uwx`).
    let g1 = Command::new("python3")
        .args(["-IB", "scripts/test_lab03_g1_e2e.py", "--bin"])
        .arg(simdev_bin)
        .current_dir(&root)
        .output()
        .expect("launch LAB.03 G1 E2E harness");

    let g1_out = String::from_utf8_lossy(&g1.stdout);
    let g1_err = String::from_utf8_lossy(&g1.stderr);
    assert!(
        g1.status.success(),
        "LAB.03 G1 E2E harness failed (exit {:?}):\nstdout:\n{g1_out}\nstderr:\n{g1_err}",
        g1.status.code()
    );
    assert!(
        g1_out.contains("\"cases_total\": 12")
            && g1_out.contains("\"cases_passed\": 12")
            && g1_out.contains("\"cases_failed\": 0"),
        "LAB.03 G1 E2E summary did not report 12/12 clean passes:\n{g1_out}"
    );
}
