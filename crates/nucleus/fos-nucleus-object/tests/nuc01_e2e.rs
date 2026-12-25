//! Integrated E2E scenario test for `NUC.01` (`fos-27m`).
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{
    Cleanup, CleanupPlace, ConsumerKind, ConsumerSpec, CreateOptions, DeriveOptions, ObjectError,
    ObjectManager, RegionPhase, RevokeOutcome, Rights, SimpleRegionLedger, TransferSpec,
};
#[cfg(not(miri))]
use std::path::Path;
#[cfg(not(miri))]
use std::process::Command;

#[test]
fn nuc01_e2e_harness_passes_controls() {
    let mut budget = AllocBudget::unlimited();
    let mut ledger = SimpleRegionLedger::new_root(64, 64, 64, true, &mut budget).unwrap();
    let home = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();
    let recv = ledger.open_child(0, 1, 16, 16, 16, &mut budget).unwrap();

    let mut mgr = ObjectManager::new(true);
    let table = mgr.create_table(1, 32, u64::MAX, &mut budget).unwrap();

    let orig = mgr
        .create_object(
            &mut ledger,
            table,
            home,
            CreateOptions::memory_object(42, 1),
            None,
            &mut budget,
        )
        .unwrap();
    let (derived, revoker) = mgr
        .derive_revocable(
            &mut ledger,
            table,
            orig,
            Rights::READ.union(Rights::TRANSFER).union(Rights::MAP_READ),
            DeriveOptions { unmaps: true },
            &mut budget,
        )
        .unwrap();
    let transferred = mgr
        .transfer(
            &mut ledger,
            TransferSpec {
                src_table: table,
                handle: derived,
                dst_table: table,
                dst_region: recv,
                mask: None,
            },
            &mut budget,
        )
        .unwrap();
    let _mapping = mgr
        .register_consumer(
            &mut ledger,
            ConsumerSpec {
                table_id: table,
                handle: transferred,
                consumer_region: recv,
                kind: ConsumerKind::Mapping,
                dma_stalled: false,
            },
            &mut budget,
        )
        .unwrap();

    // Pause recipient, revoke via selective revoker, then retry.
    ledger.set_member_away(recv, true).unwrap();
    assert_eq!(
        mgr.revoke_cell(&mut ledger, table, revoker, 16, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    assert!(mgr.revoker_is_retired(&ledger, table, revoker).unwrap());
    ledger.set_member_away(recv, false).unwrap();

    assert_eq!(
        mgr.read_value(&ledger, table, transferred),
        Err(ObjectError::Revoked)
    );
    assert_eq!(
        mgr.write_value(&ledger, table, transferred, 77),
        Err(ObjectError::Revoked)
    );
    assert_eq!(mgr.read_value(&ledger, table, orig), Ok(42));
    assert_eq!(mgr.census().active_consumers_on_revoked_cells, 0);

    // Close home region -> revokes remaining object and leaves zero surviving mappings.
    ledger.set_phase(home, RegionPhase::Finalizing).unwrap();
    let mut place = CleanupPlace::Start;
    assert_eq!(
        mgr.clean_region(&mut ledger, home, &mut place, usize::MAX, &mut budget),
        Ok(Cleanup::Retired)
    );
    ledger.set_phase(home, RegionPhase::Closed).unwrap();

    assert_eq!(
        mgr.read_value(&ledger, table, orig),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);
}

/// `fos-27m`: the scripted run judges every CLI row against the step and field
/// tables in `scripts/test_nuc01_e2e.py`, reconciles the frozen case list and
/// maps each case to its unit tests. A missing binary must report did-not-run.
#[test]
#[cfg(not(miri))]
fn fos_27m_scripted_rows_match_independent_expectations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let run_lane = |lane: &str, bin: &str| {
        Command::new("python3")
            .args([
                "-IB",
                "scripts/test_nuc01_e2e.py",
                "--lane",
                lane,
                "--bin",
                bin,
            ])
            .current_dir(&root)
            .output()
            .expect("launch NUC.01 harness")
    };
    let output = run_lane("simulated", env!("CARGO_BIN_EXE_fos-nucleus-object"));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "NUC.01 harness failed (exit {:?}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status.code()
    );
    for field in [
        "\"status\": \"passed\"",
        "\"cases_expected\": 13",
        "\"cases_passed\": 13",
        "\"cases_failed\": 0",
        "\"cases_unrun\": 0",
        "\"gaps\": []",
    ] {
        assert!(
            stdout.contains(field),
            "NUC.01 summary lacks {field}:\n{stdout}"
        );
    }

    // `fos-37ycc` (G2): verify the descriptor-alias lane (`dup`/`dup2`, `fork`/`exec`, `SCM_RIGHTS`).
    let alias_out = run_lane(
        "descriptor-aliases",
        env!("CARGO_BIN_EXE_fos-nucleus-object"),
    );
    let alias_stdout = String::from_utf8_lossy(&alias_out.stdout);
    let alias_stderr = String::from_utf8_lossy(&alias_out.stderr);
    assert!(
        alias_out.status.success(),
        "NUC.01 descriptor-aliases harness failed (exit {:?}):\nstdout:\n{alias_stdout}\nstderr:\n{alias_stderr}",
        alias_out.status.code()
    );
    for field in [
        "\"status\": \"passed\"",
        "\"cases_expected\": 5",
        "\"cases_passed\": 5",
        "\"cases_failed\": 0",
        "\"cases_unrun\": 0",
        "\"gaps\": []",
        "\"qualifies_g2_descriptor_aliases\": true",
    ] {
        assert!(
            alias_stdout.contains(field),
            "NUC.01 descriptor-aliases summary lacks {field}:\n{alias_stdout}"
        );
    }

    let missing = run_lane(
        "simulated",
        "crates/nucleus/fos-nucleus-object/no-such-binary",
    );
    let missing_out = String::from_utf8_lossy(&missing.stdout);
    assert_eq!(
        missing.status.code(),
        Some(2),
        "a missing binary must exit 2:\n{missing_out}"
    );
    assert!(
        missing_out.contains("\"status\": \"did-not-run\""),
        "{missing_out}"
    );
}
