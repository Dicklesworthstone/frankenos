//! LAB.09 G0 integrated readiness harness test (`fos-6f8`).
//! Invokes `scripts/test_lab09_e2e.py` against the freshly compiled `fos-fuzz` binary.
#![forbid(unsafe_code)]

use fos_fuzz::nuc10::run_all_nuc10_checks;
use std::path::Path;
use std::process::Command;

#[cfg(miri)]
const NUC10_SORTED_SEEDS: u64 = 8;
#[cfg(not(miri))]
const NUC10_SORTED_SEEDS: u64 = 512;
#[cfg(miri)]
const NUC10_PORT_SEEDS: u64 = 4;
#[cfg(not(miri))]
const NUC10_PORT_SEEDS: u64 = 128;

#[test]
fn lab09_e2e_harness_passes_all_cases() {
    let (s_stats, p_stats, o_stats, n_stats) =
        run_all_nuc10_checks(NUC10_SORTED_SEEDS, NUC10_PORT_SEEDS).unwrap();
    assert_eq!(s_stats.seeds, NUC10_SORTED_SEEDS);
    assert!(s_stats.wrap_boundary_fires > 0);
    assert_eq!(p_stats.seeds, NUC10_PORT_SEEDS);
    assert!(p_stats.oneshot_once_verified > 0);
    assert!(o_stats.oom_arm_checks > 0 && o_stats.oom_advance_checks > 0);
    assert_eq!(n_stats.controls_passed, 5);

    #[cfg(not(miri))]
    {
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
        if std::env::var_os("FOS_LAB09_RUN").is_some() {
            let mut row_count = 0usize;
            let mut summary_count = 0usize;
            for line in stdout.lines() {
                if line.starts_with("row=lab09 ") {
                    row_count += 1;
                    println!("{line}");
                } else if line.starts_with("row=lab09-summary ") {
                    summary_count += 1;
                    println!("{line}");
                }
            }
            assert_eq!(row_count, 29, "missing or extra LAB.09 gate rows");
            assert_eq!(summary_count, 1, "missing LAB.09 gate summary");
        }
        assert!(
            output.status.success(),
            "LAB.09 E2E harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        );
        assert!(
            stdout.contains("\"cases_total\": 29")
                && stdout.contains("\"cases_passed\": 29")
                && stdout.contains("\"cases_failed\": 0"),
            "LAB.09 E2E summary did not report 29/29 clean passes:\n{stdout}"
        );

        let nuc10_out = Command::new("python3")
            .args(["-IB", "scripts/test_nuc10_e2e.py", "--bin"])
            .arg(fuzz_bin)
            .current_dir(&root)
            .output()
            .expect("launch NUC.10 E2E harness");
        let n10_stdout = String::from_utf8_lossy(&nuc10_out.stdout);
        let n10_stderr = String::from_utf8_lossy(&nuc10_out.stderr);
        assert!(
            nuc10_out.status.success(),
            "NUC.10 E2E harness failed (exit {:?}):\nstdout:\n{n10_stdout}\nstderr:\n{n10_stderr}",
            nuc10_out.status.code()
        );
        assert!(
            n10_stdout.contains("\"cases_total\": 5")
                && n10_stdout.contains("\"cases_passed\": 5")
                && n10_stdout.contains("\"cases_failed\": 0")
                && n10_stdout.contains("\"status\": \"passed\""),
            "NUC.10 E2E summary did not report 5/5 clean passes:\n{n10_stdout}"
        );
    }
}
