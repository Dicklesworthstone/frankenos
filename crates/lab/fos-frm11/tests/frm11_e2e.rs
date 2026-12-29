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

    // 1. Run the explicit `cli-controls` scope (9 deterministic CLI/bounded/Kani-pin/SIMD controls).
    //    This verifies the CLI surface without claiming full FRM.11 live-Miri/Kani qualification.
    let output = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_frm11_e2e.py",
            "--lane",
            "cli-controls",
            "--bin",
        ])
        .arg(bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.11 CLI controls harness");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "FRM.11 cli-controls harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    assert!(
        stdout.contains("\"status\": \"passed\"")
            && stdout.contains("\"cases_passed\": 9")
            && stdout.contains("\"cases_failed\": 0")
            && stdout.contains("\"qualifies_frm11\": false"),
        "FRM.11 cli-controls summary did not report honest scoped pass:\n{stdout}"
    );

    // 2. C5 three-state negative control: default `full` lane with live Miri/Kani unrun MUST
    //    return exit 2 (`did-not-run`), NEVER exit 0!
    let full_unrun = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_frm11_e2e.py",
            "--skip-live-miri",
            "--bin",
        ])
        .arg(bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.11 full did-not-run control");
    let full_out = String::from_utf8_lossy(&full_unrun.stdout);
    assert_eq!(
        full_unrun.status.code(),
        Some(2),
        "FRM.11 full lane with unrun Miri/Kani must exit 2 (did-not-run), got {:?}:\n{full_out}",
        full_unrun.status.code()
    );
    assert!(
        full_out.contains("\"status\": \"did-not-run\"")
            && full_out.contains("\"live_miri\"")
            && full_out.contains("\"live_kani\"")
            && full_out.contains("\"qualifies_frm11\": false"),
        "FRM.11 full did-not-run control missing expected fields:\n{full_out}"
    );

    // 3. C5 three-state negative control: `--lane miri` with Miri unrun MUST exit 2 (`did-not-run`)!
    let miri_unrun = Command::new("python3")
        .args([
            "-IB",
            "scripts/test_frm11_e2e.py",
            "--lane",
            "miri",
            "--skip-live-miri",
            "--bin",
        ])
        .arg(bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.11 miri did-not-run control");
    let miri_out = String::from_utf8_lossy(&miri_unrun.stdout);
    assert_eq!(
        miri_unrun.status.code(),
        Some(2),
        "FRM.11 miri lane with unrun Miri must exit 2 (did-not-run), got {:?}:\n{miri_out}",
        miri_unrun.status.code()
    );
    assert!(
        miri_out.contains("\"status\": \"did-not-run\"") && miri_out.contains("\"live_miri\""),
        "FRM.11 miri did-not-run control missing expected fields:\n{miri_out}"
    );

    // 4. `fos-d38ur` (FRM.11 G1 readiness): scripted independent fixture run (10/10 cases).
    let g1 = Command::new("python3")
        .args(["-IB", "scripts/test_frm11_g1_e2e.py", "--bin"])
        .arg(bin)
        .current_dir(&root)
        .output()
        .expect("launch FRM.11 G1 readiness harness");
    let g1_out = String::from_utf8_lossy(&g1.stdout);
    let g1_err = String::from_utf8_lossy(&g1.stderr);
    assert!(
        g1.status.success(),
        "FRM.11 G1 readiness harness failed (exit {:?}):\nstdout:\n{g1_out}\nstderr:\n{g1_err}",
        g1.status.code()
    );
    assert!(
        g1_out.contains("\"cases_total\": 10")
            && g1_out.contains("\"cases_passed\": 10")
            && g1_out.contains("\"cases_failed\": 0"),
        "FRM.11 G1 readiness summary mismatch:\n{g1_out}"
    );

    // 5. CLI fail-closed controls: trailing args on miri-surface, duplicate value flags,
    //    and non-UTF-8 arguments must exit 2 (`INVALID_ARG`) without panicking.
    for bad_args in [
        &["miri-surface", "--bogus"][..],
        &["bounded-check", "--depth", "1", "--depth", "5"],
        &["simd-selftest", "--isa", "x86_64", "--isa", "aarch64"],
        &["kani-pin-check", "--checks", "1", "--checks", "2"],
    ] {
        let out = Command::new(bin)
            .args(bad_args)
            .output()
            .expect("run fos-frm11 bad args");
        assert_eq!(out.status.code(), Some(2), "{bad_args:?}");
        assert!(
            String::from_utf8_lossy(&out.stdout).contains("\"code\":\"INVALID_ARG\""),
            "{bad_args:?}: {}",
            String::from_utf8_lossy(&out.stdout)
        );
    }
    #[cfg(unix)]
    {
        use std::ffi::OsStr;
        use std::os::unix::ffi::OsStrExt;
        let out = Command::new(bin)
            .arg(OsStr::from_bytes(b"\xff"))
            .output()
            .expect("run fos-frm11 non-utf8");
        assert_eq!(out.status.code(), Some(2), "non-utf8 must exit 2");
        assert!(String::from_utf8_lossy(&out.stdout).contains("\"code\":\"INVALID_ARG\""));
    }
}
