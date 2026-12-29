//! Integrated E2E Rust test wrapper verifying `scripts/test_lab11_e2e.py` (`fos-t6oo6`)
//! and `scripts/test_lab04_e2e.py` (`fos-wse` / `fos-3iml4`) against the freshly built
//! `fos-oracle-readiness` binary.
#![forbid(unsafe_code)]

use std::path::Path;
use std::process::Command;

#[test]
fn lab11_and_lab04_e2e_harnesses_pass_all_cases() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let bin = env!("CARGO_BIN_EXE_fos-oracle-readiness");

    for (script, expected_cases) in [
        ("scripts/test_lab11_e2e.py", 6usize),
        ("scripts/test_lab04_e2e.py", 12usize),
        ("scripts/test_lab04_g1_e2e.py", 15usize),
    ] {
        let output = Command::new("python3")
            .args(["-IB", script, "--bin"])
            .arg(bin)
            .current_dir(&root)
            .output()
            .expect("launch E2E harness");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        if script == "scripts/test_lab04_e2e.py" && std::env::var_os("FOS_LAB04_RUN").is_some() {
            let mut row_count = 0usize;
            let mut summary_count = 0usize;
            for line in stdout.lines() {
                if line.starts_with("row=lab04 ") {
                    row_count += 1;
                    println!("{line}");
                } else if line.starts_with("row=lab04-summary ") {
                    summary_count += 1;
                    println!("{line}");
                }
            }
            assert_eq!(row_count, expected_cases, "missing or extra LAB.04 gate rows");
            assert_eq!(summary_count, 1, "missing LAB.04 gate summary");
        }
        assert!(
            output.status.success(),
            "{script} failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        );
        let total_needle = format!("\"cases_total\": {expected_cases}");
        let passed_needle = format!("\"cases_passed\": {expected_cases}");
        assert!(
            stdout.contains(&total_needle)
                && stdout.contains(&passed_needle)
                && stdout.contains("\"cases_failed\": 0"),
            "{script} did not report {expected_cases}/{expected_cases} clean passes:\n{stdout}"
        );
    }

    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let out = Command::new(bin)
            .arg(OsStr::from_bytes(b"\xff"))
            .output()
            .expect("launch fos-oracle-readiness non-utf8");
        assert_eq!(out.status.code(), Some(2), "non-utf8 arg must exit 2");
        assert!(String::from_utf8_lossy(&out.stdout).contains("\"code\":\"INVALID_ARG\""));
    }
}
