//! `STA.08 G3` integration tests (`fos-3uook`: `fos-uwmif`, `fos-g6uik`,
//! `fos-hgl71`, `fos-sj7rg`, `fos-0c1ty`, `fos-sulbf`, `fos-jtrdg`).
#![forbid(unsafe_code)]

use fos_image::update::run_sta08_case;
use std::env;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_uwmif_fos_g6uik_inactive_staging_cold_warm_separation_and_witness_endurance() {
    let r1 = run_sta08_case("fos-uwmif").expect("fos-uwmif");
    assert!(r1.contains("\"status\":\"passed\""), "unexpected: {r1}");
    assert!(r1.contains("\"esp_writes\":0"), "expected 0 FAT writes: {r1}");

    let r2 = run_sta08_case("fos-g6uik").expect("fos-g6uik");
    assert!(r2.contains("\"status\":\"passed\""), "unexpected: {r2}");
    assert!(r2.contains("\"cold_writes_during_seals\":0"), "unexpected: {r2}");
}

#[test]
fn fos_hgl71_fos_sj7rg_thresholds_crash_cuts_and_floor_pending_reconciliation() {
    let r1 = run_sta08_case("fos-hgl71").expect("fos-hgl71");
    assert!(r1.contains("\"thresholds_verified\":3"), "unexpected: {r1}");
    assert!(r1.contains("\"fourth_trial_boot_prohibited\":true"), "unexpected: {r1}");

    let r2 = run_sta08_case("fos-sj7rg").expect("fos-sj7rg");
    assert!(r2.contains("\"final_floor\":3"), "unexpected: {r2}");
    assert!(r2.contains("\"physical_nv_writes\":2"), "unexpected: {r2}");
}

#[test]
fn fos_0c1ty_fos_sulbf_spent_grant_migration_fence_and_dual_journal_recovery() {
    let r1 = run_sta08_case("fos-0c1ty").expect("fos-0c1ty");
    assert!(r1.contains("\"spent_grant_refused_after_rollback\":true"), "unexpected: {r1}");

    let r2 = run_sta08_case("fos-sulbf").expect("fos-sulbf");
    assert!(r2.contains("\"missing_reader_blocked\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"stale_writer_fenced\":true"), "unexpected: {r2}");
    assert!(r2.contains("\"dual_corrupt_recovered_slot\":\"SLOT-B\""), "unexpected: {r2}");
}

#[test]
fn fos_jtrdg_python_e2e_harness_passes() {
    let bin = env::var("FOS_TEST_BIN")
        .unwrap_or_else(|_| env!("CARGO_BIN_EXE_fos-image").to_string());
    let repo_root = env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .parent()
                .and_then(|p| p.parent())
                .and_then(|p| p.parent())
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-IB")
        .arg(repo_root.join("scripts/test_sta08_e2e.py"))
        .arg("--bin")
        .arg(&bin)
        .current_dir(&repo_root)
        .output()
        .expect("invoke test_sta08_e2e.py");
    assert!(
        out.status.success(),
        "test_sta08_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
