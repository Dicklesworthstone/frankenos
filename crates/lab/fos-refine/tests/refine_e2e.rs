//! Integrated E2E differential test for `fos-refine`.
#![forbid(unsafe_code)]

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
            &["hand-worked", "extra"],
            &["funded-guests-grace", "extra"],
        ] {
            let bad = Command::new(bin).args(args).output().unwrap();
            assert_eq!(bad.status.code(), Some(1), "{args:?}");
            assert!(bad.stdout.is_empty(), "{args:?}");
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
        assert_eq!(count, 6, "missing or extra NUC.01/02 differential cases");
        assert_eq!(summaries, 1, "missing NUC.01/02 differential summary");
        assert!(
            stdout.contains("\"failed\": []")
                && stdout.contains("\"unrun\": []")
                && stdout.contains("\"duplicates\": []")
                && stdout.contains("\"foreign\": []"),
            "NUC.01/02 differential summary reported failed, unrun, duplicate, or foreign cases"
        );
    }
}
