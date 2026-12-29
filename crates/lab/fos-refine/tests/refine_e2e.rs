//! Integrated E2E differential test for `fos-refine`.
#![forbid(unsafe_code)]

use fos_refine::nuc13::run_all_nuc13_checks;
use fos_refine::{
    minimal_objects_v1_divergence, run_funded_guests_grace_differential,
    run_hand_worked_and_seeded_faults, run_objects_v1_differential,
};
#[cfg(not(miri))]
use std::path::Path;
#[cfg(not(miri))]
use std::process::Command;

#[cfg(miri)]
const E2E_SEEDS: u64 = 4;
#[cfg(not(miri))]
const E2E_SEEDS: u64 = 64;
#[cfg(miri)]
const NUC13_DERIVE_SEEDS: u64 = 8;
#[cfg(not(miri))]
const NUC13_DERIVE_SEEDS: u64 = 2_000;
#[cfg(miri)]
const NUC13_CAMPAIGN_SEEDS: u64 = 4;
#[cfg(not(miri))]
const NUC13_CAMPAIGN_SEEDS: u64 = 256;

#[test]
fn refine_e2e_harness_passes_controls() {
    run_hand_worked_and_seeded_faults().unwrap();
    run_funded_guests_grace_differential().unwrap();
    let stats = run_objects_v1_differential(E2E_SEEDS, 16384).unwrap_or_else(|d| {
        panic!(
            "{d:?}\nminimal replay: {:?}",
            minimal_objects_v1_divergence(d.seed, 16384)
        )
    });
    assert_eq!(stats.total_steps, E2E_SEEDS * 64);
    let (n13_derive, n13_camp, n13_ctrl) =
        run_all_nuc13_checks(NUC13_DERIVE_SEEDS, NUC13_CAMPAIGN_SEEDS).unwrap();
    assert_eq!(n13_derive.seeds, NUC13_DERIVE_SEEDS);
    assert!(n13_camp.total_steps >= NUC13_CAMPAIGN_SEEDS * 48);
    assert_eq!(n13_ctrl.controls_passed, 5);
    #[cfg(not(miri))]
    if let Ok(run) = std::env::var("FOS_G1_RUN") {
        let fos_nucleus_region::cx::CxError::AttributionMismatch {
            attributed_cost,
            total_cost,
            attributed_cpu,
            total_cpu,
        } = n13_ctrl.attribution_error
        else {
            panic!("missing attribution mismatch")
        };
        println!(
            "row=g1-observation {run} cx-uncharged {} {} attribution-{attributed_cost}-{total_cost}-{attributed_cpu}-{total_cpu}",
            n13_ctrl.controls_passed, n13_ctrl.attribution_control
        );
    }

    #[cfg(not(miri))]
    {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        let bin = env!("CARGO_BIN_EXE_fos-refine");
        // Defaults apply only to omitted arguments. A typo must never run
        // another profile, and an empty campaign cannot count as a pass.
        for args in [
            &["objects-v1", "0", "16384"][..],
            &["objects-v1", "18446744073709551615", "4096"],
            &["objects-v1", "invalid"],
            &["objects-v1", "1", "invalid"],
            &["objects-v1", "1", "8192"],
            &["objects-v1", "1", "4096", "extra"],
            &["seed-records", "0", "4096"],
            &["seed-records", "257", "4096"],
            &["seed-records", "1", "8192"],
            &["hand-worked", "extra"],
            &["funded-guests-grace", "extra"],
        ] {
            let bad = Command::new(bin).args(args).output().unwrap();
            assert_eq!(bad.status.code(), Some(1), "{args:?}");
            assert!(bad.stdout.is_empty(), "{args:?}");
            assert!(String::from_utf8_lossy(&bad.stderr).contains("\"status\":\"failed\""));
        }
        #[cfg(unix)]
        {
            use std::ffi::OsStr;
            use std::os::unix::ffi::OsStrExt;
            let bad = Command::new(bin)
                .arg(OsStr::from_bytes(b"\xff"))
                .output()
                .unwrap();
            assert_eq!(bad.status.code(), Some(1), "non-utf8 must exit 1");
            assert!(bad.stdout.is_empty());
            assert!(String::from_utf8_lossy(&bad.stderr).contains("\"status\":\"failed\""));
        }
        let output = Command::new("python3")
            .args(["-IB", "scripts/nuc_diff_evidence.py", "--bin", bin])
            .current_dir(&root)
            .output()
            .expect("launch NUC.01/02 differential E2E harness");
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let mut count = 0usize;
        let mut summaries = 0usize;
        for line in stdout.lines() {
            if line.starts_with("row=nuc-diff ") {
                count += 1;
                println!("{line}");
            } else if line.starts_with("row=nuc-diff-summary ") {
                summaries += 1;
                println!("{line}");
            }
        }
        assert!(
            output.status.success(),
            "NUC.01/02 differential E2E harness exited with {:?}\nstdout:\n{stdout}\nstderr:\n{stderr}",
            output.status.code()
        );
        assert_eq!(count, 8, "missing or extra NUC.01/02 differential cases");
        assert_eq!(summaries, 1, "missing NUC.01/02 differential summary");
        assert!(
            stdout.contains("\"failed\": []")
                && stdout.contains("\"unrun\": []")
                && stdout.contains("\"duplicates\": []")
                && stdout.contains("\"foreign\": []"),
            "NUC.01/02 differential summary reported failed, unrun, duplicate, or foreign cases"
        );

        let nuc13_out = Command::new("python3")
            .args(["-IB", "scripts/test_nuc13_e2e.py", "--refine-bin", bin])
            .current_dir(&root)
            .output()
            .expect("launch NUC.13 differential E2E harness");
        let n13_stdout = String::from_utf8_lossy(&nuc13_out.stdout);
        let n13_stderr = String::from_utf8_lossy(&nuc13_out.stderr);
        assert!(
            nuc13_out.status.success(),
            "NUC.13 differential E2E harness exited with {:?}\nstdout:\n{n13_stdout}\nstderr:\n{n13_stderr}",
            nuc13_out.status.code()
        );
        assert!(
            n13_stdout.contains("\"cases_passed\": 5")
                && n13_stdout.contains("\"cases_failed\": 0")
                && n13_stdout.contains("\"status\": \"passed\""),
            "NUC.13 differential E2E summary did not report 5/5 passed:\n{n13_stdout}"
        );

        let cancel_out = Command::new(bin)
            .args(["cancel-severity", "256"])
            .current_dir(&root)
            .output()
            .expect("launch fos-refine cancel-severity");
        let cancel_stdout = String::from_utf8_lossy(&cancel_out.stdout);
        let cancel_stderr = String::from_utf8_lossy(&cancel_out.stderr);
        assert!(
            cancel_out.status.success(),
            "fos-refine cancel-severity failed ({:?}):\nstdout:\n{cancel_stdout}\nstderr:\n{cancel_stderr}",
            cancel_out.status.code()
        );
        assert!(
            cancel_stdout.contains("\"status\":\"passed\"")
                && cancel_stdout.contains("\"source_tree\":")
                && cancel_stdout.contains("\"embedding\":\"Simulated\"")
                && cancel_stdout.contains("\"table_kinds_verified\":11")
                && cancel_stdout.contains("\"shutdown_during_user_cancel_verified\":true")
                && cancel_stdout.contains("\"first_wins_control_rejected\":true"),
            "unexpected cancel-severity output:\n{cancel_stdout}"
        );
        let cancel_zero = Command::new(bin)
            .args(["cancel-severity", "0"])
            .current_dir(&root)
            .output()
            .expect("launch fos-refine cancel-severity 0");
        assert_eq!(
            cancel_zero.status.code(),
            Some(2),
            "zero-case cancel-severity must exit 2 (did-not-run)"
        );
        assert!(
            String::from_utf8_lossy(&cancel_zero.stdout).contains("\"status\":\"did-not-run\""),
            "zero-case cancel-severity must report did-not-run"
        );
    }
}
