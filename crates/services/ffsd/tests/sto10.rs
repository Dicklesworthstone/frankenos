//! `STO.10 G1` (`fos-3uj6m`: `fos-zhab`, `fos-iyxc`, `fos-8het`, `fos-vt0q`)
//! exhaustive write/flush crash-cut campaign and dishonest-primary replica tests.
#![forbid(unsafe_code)]

use ffsd::campaign::{
    FrozenCorpus, run_dishonest_flush_replica_check, run_exhaustive_crash_campaign,
};
use ffsd::device::FfsdError;
use ffsd::run_sto10_integrated;
use std::path::PathBuf;
use std::process::Command;

#[test]
fn fos_zhab_corpus_alteration_or_removal_detected_before_credit() {
    let reference = FrozenCorpus::canonical_g1();
    assert_eq!(reference.expected_count, 5);
    assert!(reference.verify_integrity(&reference).is_ok());

    let mut missing = reference.clone();
    missing.workloads.pop();
    assert!(matches!(
        missing.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));

    let mut tampered = reference.clone();
    tampered.workloads[1].expected_final_digest = "blake3:deadbeef".into();
    assert!(matches!(
        tampered.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));

    // Regression: mutating workload ops while keeping digests untouched MUST also fail integrity!
    let mut ops_tampered = reference.clone();
    ops_tampered.workloads[0].ops.pop();
    assert!(matches!(
        ops_tampered.verify_integrity(&reference),
        Err(FfsdError::CorpusMismatch(_))
    ));
}

#[test]
fn fos_iyxc_exhaustive_write_and_flush_cuts_pass_and_omitted_cut_fails() {
    let corpus = FrozenCorpus::canonical_g1();
    let rep = run_exhaustive_crash_campaign(&corpus, &corpus, None).expect("exhaustive campaign");
    assert!(rep.campaign_credit_granted);
    assert!(rep.total_cuts_expected >= 40, "expected >=40 numbered write/flush cuts");
    assert_eq!(rep.total_cuts_executed, rep.total_cuts_expected);
    assert!(rep.oracle_failures.is_empty());

    // Omitting a single numbered cut MUST fail coverage!
    assert!(matches!(
        run_exhaustive_crash_campaign(&corpus, &corpus, Some(3)),
        Err(FfsdError::OmittedCutPoint(3))
    ));
}

#[test]
fn fos_8het_dishonest_flush_same_device_replica_rejected_vs_independent_replica() {
    let (same_rejected, replica_recovered, replica_lsn) =
        run_dishonest_flush_replica_check().expect("replica check");
    assert!(same_rejected, "same-device replica must be refused durability credit");
    assert!(replica_recovered, "independent-device replica must recover committed prefix");
    assert_eq!(replica_lsn, 1);
}

#[test]
fn fos_vt0q_integrated_campaign_and_python_e2e_harness() {
    let r1 = run_sto10_integrated().expect("run 1");
    let r2 = run_sto10_integrated().expect("run 2");
    assert!(r1.contains("\"all_passed\":true"), "r1: {r1}");
    assert_eq!(r1, r2, "crash campaign must be deterministic across clean fixtures");

    let bin = std::env::var("FOS_TEST_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_ffsd").to_string());
    let repo_root = std::env::var("FOS_REPO_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|_| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR"))
                .ancestors()
                .nth(3)
                .expect("repo root")
                .to_path_buf()
        });
    let out = Command::new("python3")
        .arg("-B")
        .arg(repo_root.join("scripts/test_sto10_e2e.py"))
        .arg("--bin")
        .arg(bin)
        .output()
        .expect("run scripts/test_sto10_e2e.py");
    assert!(
        out.status.success(),
        "test_sto10_e2e.py failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
