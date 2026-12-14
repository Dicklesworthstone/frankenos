//! Integrated E2E scenario test for `NUC.01` (`fos-27m`).
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_object::{
    ConsumerKind, ConsumerSpec, CreateOptions, DeriveOptions, ObjectError, ObjectManager,
    RegionPhase, RevokeOutcome, Rights, SimpleRegionLedger, TransferSpec,
};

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
    assert_eq!(
        mgr.retire_region_objects(&mut ledger, home, 16, &mut budget),
        Ok(RevokeOutcome::Retired)
    );
    ledger.set_phase(home, RegionPhase::Closed).unwrap();

    assert_eq!(
        mgr.read_value(&ledger, table, orig),
        Err(ObjectError::StaleHandle)
    );
    assert_eq!(mgr.census().active_consumers_on_revoked_objects, 0);
}
