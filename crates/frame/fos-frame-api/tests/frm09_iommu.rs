//! `FRM.09 G3` (`fos-cgfg2`: `fos-jkt9`, `fos-glhb`, `fos-k5lp`, `fos-mkj2`, `fos-pwgh`)
//! — Safe `#![no_std]` IOMMU management, `DmaRegion`, firmware reserved windows,
//! transitive isolation/reset groups, interrupt remapping across all three hardware
//! families (Intel VT-d EIM, AMD-Vi 128-bit GA/XT, Arm SMMUv3), and persistent charged
//! quarantine under wedged hardware (`FOS-INV-24`).

use fos_frame_api::Provenance;
use fos_frame_api::acpi::{parse_dmar, parse_ivrs};
use fos_frame_api::iommu::{
    CacheMaintenanceOp, DeviceDescriptor, DeviceId, DmaDirection, DmaFaultKind, DmaOwner,
    DmaRights, DomainState, DrainOutcome, FaultRecord, InterruptFaultKind, IommuController,
    IommuError, IommuFamily, IommuHardwareCaps, IrteMode, LEGACY_MAX_APIC_ID, PrincipalId,
    ReservedWindow, ReservedWindowKind, ReservedWindowScope, ResetProfile, SeededIommuDefect,
};
use fos_frame_api::mmu::Granule;

fn finalize_acpi_table(buf: &mut [u8]) {
    let len = buf.len() as u32;
    buf[4..8].copy_from_slice(&len.to_le_bytes());
    buf[9] = 0;
    let sum: u8 = buf.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    buf[9] = 0u8.wrapping_sub(sum);
}

/// Build a valid Intel VT-d DMAR table with one DRHD and one RMRR scoped to `(bus, dev, func)`.
fn build_dmar_with_rmrr(
    intr_remap: bool,
    x2apic_opt_out: bool,
    rmrr_base: u64,
    rmrr_limit: u64,
    bus: u8,
    dev: u8,
    func: u8,
) -> Vec<u8> {
    let mut t = vec![0u8; 48];
    t[0..4].copy_from_slice(b"DMAR");
    t[8] = 1; // revision
    t[36] = 47; // HAW = 47 -> host_address_width = 48
    let mut flags = 0u8;
    if intr_remap {
        flags |= 1;
    }
    if x2apic_opt_out {
        flags |= 2;
    }
    t[37] = flags;

    // DRHD (type=0, len=16, include_pci_all=1, segment=0, register_base=0xFED9_0000)
    let mut drhd = vec![0u8; 16];
    drhd[0..2].copy_from_slice(&0u16.to_le_bytes());
    drhd[2..4].copy_from_slice(&16u16.to_le_bytes());
    drhd[4] = 1; // INCLUDE_PCI_ALL
    drhd[8..16].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
    t.extend_from_slice(&drhd);

    // RMRR (type=1, len=24+8=32, segment=0, base, limit, one PCI endpoint scope)
    let mut rmrr = vec![0u8; 32];
    rmrr[0..2].copy_from_slice(&1u16.to_le_bytes());
    rmrr[2..4].copy_from_slice(&32u16.to_le_bytes());
    rmrr[8..16].copy_from_slice(&rmrr_base.to_le_bytes());
    rmrr[16..24].copy_from_slice(&rmrr_limit.to_le_bytes());
    // Device scope: type=1 (PCI Endpoint), len=8, enum_id=0, start_bus=bus, path=[(dev, func)]
    rmrr[24] = 1;
    rmrr[25] = 8;
    rmrr[28] = 0;
    rmrr[29] = bus;
    rmrr[30] = dev;
    rmrr[31] = func;
    t.extend_from_slice(&rmrr);

    finalize_acpi_table(&mut t);
    t
}

/// Build a valid AMD-Vi IVRS table with one IVHD and one IVMD scoped to `[start_dev..=end_dev]`.
fn build_ivrs_with_ivmd(
    ivmd_base: u64,
    ivmd_len: u64,
    start_dev: DeviceId,
    end_dev: DeviceId,
) -> Vec<u8> {
    let mut t = vec![0u8; 48];
    t[0..4].copy_from_slice(b"IVRS");
    t[8] = 2; // revision
    // IVinfo: pa_size=48 (bits 21:15), va_size=48 (bits 14:8), gva_size=2 (bits 7:5)
    let iv_info: u32 = (48u32 << 15) | (48u32 << 8) | (2u32 << 5);
    t[36..40].copy_from_slice(&iv_info.to_le_bytes());

    // IVHD type 0x10 (len=24+4=28), cap_offset=0x40, iommu_base=0xFEB0_0000 (16 KiB aligned)
    let mut ivhd = vec![0u8; 28];
    ivhd[0] = 0x10;
    ivhd[2..4].copy_from_slice(&28u16.to_le_bytes());
    ivhd[4..6].copy_from_slice(&0x0002u16.to_le_bytes()); // IOMMU device_id
    ivhd[6..8].copy_from_slice(&0x0040u16.to_le_bytes()); // cap_offset
    ivhd[8..16].copy_from_slice(&0xFEB0_0000u64.to_le_bytes());
    // One 4-byte device entry (type 0x02 = Select)
    ivhd[24] = 0x02;
    ivhd[25..27].copy_from_slice(&start_dev.0.to_le_bytes());
    t.extend_from_slice(&ivhd);

    // IVMD type 0x22 (DeviceRange, len=32), flags=unity|read|write (0b0111)
    let mut ivmd = vec![0u8; 32];
    ivmd[0] = 0x22;
    ivmd[1] = 0b0111;
    ivmd[2..4].copy_from_slice(&32u16.to_le_bytes());
    ivmd[4..6].copy_from_slice(&start_dev.0.to_le_bytes());
    ivmd[6..8].copy_from_slice(&end_dev.0.to_le_bytes());
    ivmd[16..24].copy_from_slice(&ivmd_base.to_le_bytes());
    ivmd[24..32].copy_from_slice(&ivmd_len.to_le_bytes());
    t.extend_from_slice(&ivmd);

    finalize_acpi_table(&mut t);
    t
}

fn make_dev(
    id: DeviceId,
    reset_group: u16,
    peer_group: u16,
    acs_isolated: bool,
    ats_capable: bool,
    trust_domain: u16,
    protected_mmio_granule: Option<u64>,
) -> DeviceDescriptor {
    DeviceDescriptor {
        id,
        segment: 0,
        dma_alias_group: 0,
        peer_group,
        interrupt_group: 0,
        reset_group,
        acs_isolated,
        ats_capable,
        firmware_trust_domain: trust_domain,
        protected_mmio_granule,
    }
}

#[test]
fn fos_jkt9_topology_reserved_windows_and_partial_reset_group_refusal() {
    let dev_a = DeviceId::from_bdf(1, 0, 0);
    let dev_b = DeviceId::from_bdf(1, 0, 1);
    let dev_c = DeviceId::from_bdf(1, 1, 0);
    let dev_isolated = DeviceId::from_bdf(2, 0, 0);
    let rmrr_base = 0x7E00_0000u64;
    let rmrr_limit = 0x7E00_1FFFu64; // 8 KiB inclusive

    let dmar_raw = build_dmar_with_rmrr(true, false, rmrr_base, rmrr_limit, 1, 0, 0);
    let dmar = parse_dmar(&dmar_raw).expect("valid DMAR table");
    let caps = IommuHardwareCaps::from_dmar(&dmar, Provenance::Simulated, true, true, true)
        .expect("valid VT-d caps");
    assert_eq!(caps.family, IommuFamily::IntelVtd);

    let mut ctrl = IommuController::new(caps, IrteMode::IntelVtdEim).expect("VT-d EIM init");
    assert_eq!(ctrl.ingest_dmar_rmrrs(&dmar, 1).expect("ingest RMRR"), 1);
    // Firmware reserved window MUST be excluded from the frame allocator!
    assert!(ctrl.is_allocator_excluded(rmrr_base, 4096));
    assert!(ctrl.is_allocator_excluded(rmrr_base + 4096, 4096));
    assert!(!ctrl.is_allocator_excluded(rmrr_base + 8192, 4096));

    // Register transitive group: (dev_a, dev_b) share reset_group=10, (dev_b, dev_c) share
    // non-ACS peer_group=20 => {dev_a, dev_b, dev_c} form ONE inseparable isolation/reset group.
    let g_a = ctrl
        .register_device(make_dev(dev_a, 10, 0, true, false, 1, None))
        .unwrap();
    let g_b = ctrl
        .register_device(make_dev(dev_b, 10, 20, false, false, 1, None))
        .unwrap();
    let g_c = ctrl
        .register_device(make_dev(dev_c, 0, 20, false, false, 1, None))
        .unwrap();
    let g_iso = ctrl
        .register_device(make_dev(dev_isolated, 0, 0, true, false, 1, None))
        .unwrap();
    assert_eq!(ctrl.device_group(dev_a), Some(g_a));
    assert_eq!(ctrl.device_group(dev_b), Some(g_a));
    assert_eq!(ctrl.device_group(dev_c), Some(g_a));
    assert_eq!(g_a, g_b);
    assert_eq!(g_b, g_c);
    assert_ne!(g_iso, g_a);
    assert_eq!(ctrl.group_member_count(g_a), 3);

    // Core fos-jkt9 requirement: refuse partial ownership of a shared reset group with a reserved window!
    assert_eq!(
        ctrl.admit_group(PrincipalId(100), &[dev_a], 1, false),
        Err(IommuError::PartialGroupOwnership)
    );
    assert_eq!(
        ctrl.admit_group(PrincipalId(100), &[dev_a, dev_b], 1, false),
        Err(IommuError::PartialGroupOwnership)
    );
    // Stale topology generation MUST also refuse.
    assert_eq!(
        ctrl.admit_group(PrincipalId(100), &[dev_a, dev_b, dev_c], 99, false),
        Err(IommuError::StaleTopologyGeneration)
    );
    // Bus mastering remains blocked in the default-blocking domain after refused admission.
    assert_eq!(
        ctrl.simulate_device_dma(dev_a, rmrr_base, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked))
    );

    // Admitting the COMPLETE group succeeds, starts with bus mastering OFF, then permits only
    // narrowly scoped RMRR unity access on dev_a (NOT dev_b or unmapped ranges!).
    let dom = ctrl
        .admit_group(PrincipalId(100), &[dev_a, dev_b, dev_c], 1, false)
        .expect("complete group admitted");
    assert_eq!(
        ctrl.simulate_device_dma(dev_a, rmrr_base, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked))
    );
    ctrl.enable_bus_mastering(dom).unwrap();
    assert_eq!(
        ctrl.simulate_device_dma(dev_a, rmrr_base, 64, true),
        Ok(rmrr_base)
    );
    assert_eq!(
        ctrl.simulate_device_dma(dev_b, rmrr_base, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::UnmappedAddress))
    );
    ctrl.verify_invariants().unwrap();

    // Isolated positive control: isolated device admits cleanly on its own.
    let dom_iso = ctrl
        .admit_group(PrincipalId(101), &[dev_isolated], 1, false)
        .expect("isolated device admits cleanly");
    ctrl.enable_bus_mastering(dom_iso).unwrap();
    ctrl.verify_invariants().unwrap();

    // Topology change bumps topology_gen, fences & quarantines active domains, and disables bus mastering.
    let gen2 = ctrl.notify_topology_change();
    assert_eq!(gen2, 2);
    assert_eq!(
        ctrl.domain_snapshot(dom).unwrap().state,
        DomainState::Quarantined
    );
    assert!(!ctrl.domain_snapshot(dom).unwrap().bus_mastering_enabled);
    assert_eq!(
        ctrl.simulate_device_dma(dev_a, rmrr_base, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked))
    );
    ctrl.verify_invariants().unwrap();

    // AMD-Vi IVRS + IVMD ingestion & cross-trust-boundary refusal check.
    let dev_amd_a = DeviceId::from_bdf(3, 0, 0);
    let dev_amd_b = DeviceId::from_bdf(3, 0, 1);
    let ivrs_raw = build_ivrs_with_ivmd(0x7F00_0000, 0x2000, dev_amd_a, dev_amd_b);
    let ivrs = parse_ivrs(&ivrs_raw).expect("valid IVRS");
    let amd_caps =
        IommuHardwareCaps::from_ivrs(&ivrs, Provenance::Simulated, true, true, true, true, false)
            .expect("valid AMD-Vi caps");
    let mut amd_ctrl = IommuController::new(amd_caps, IrteMode::AmdViGa128Xt).unwrap();
    assert_eq!(amd_ctrl.ingest_ivrs_ivmds(&ivrs, 0, 1).unwrap(), 1);
    assert!(amd_ctrl.is_allocator_excluded(0x7F00_0000, 4096));
    amd_ctrl
        .register_device(make_dev(dev_amd_a, 0, 0, true, false, 1, None))
        .unwrap();
    // Put dev_amd_b in a DIFFERENT firmware trust domain while coupled by the same IVMD range!
    amd_ctrl
        .register_device(make_dev(dev_amd_b, 0, 0, true, false, 2, None))
        .unwrap();
    assert_eq!(
        amd_ctrl.admit_group(PrincipalId(200), &[dev_amd_a, dev_amd_b], 1, false),
        Err(IommuError::ReservedWindowBoundaryViolation)
    );
    amd_ctrl.verify_invariants().unwrap();

    // Seeded negative control: disabling partial-group rejection MUST be caught by verify_invariants()!
    let mut broken = IommuController::with_seeded_defect(
        caps,
        IrteMode::IntelVtdEim,
        SeededIommuDefect::AllowPartialResetGroup,
    )
    .unwrap();
    broken.ingest_dmar_rmrrs(&dmar, 1).unwrap();
    broken
        .register_device(make_dev(dev_a, 10, 0, true, false, 1, None))
        .unwrap();
    broken
        .register_device(make_dev(dev_b, 10, 0, true, false, 1, None))
        .unwrap();
    let bad_dom = broken
        .admit_group(PrincipalId(100), &[dev_a], 1, false)
        .expect("seeded defect permits partial reset group");
    assert_eq!(
        broken.domain_snapshot(bad_dom).unwrap().state,
        DomainState::Active
    );
    assert_eq!(
        broken.verify_invariants(),
        Err("active domain owns partial isolation group (FOS-INV-24)")
    );
}

#[test]
fn fos_glhb_dma_rights_direction_cache_coherence_and_msix_granule_refusal() {
    let dev = DeviceId::from_bdf(0, 4, 0);
    let msix_page = 0xFE00_4000u64;
    let reserved_page = 0x7E10_0000u64;

    // Non-coherent Arm SMMUv3 exercises full outer-shareable clean/invalidate paths!
    let caps = IommuHardwareCaps::arm_smmu_v3(Provenance::Simulated, 48, true, false, false)
        .expect("Arm SMMUv3 caps");
    let mut ctrl = IommuController::new(caps, IrteMode::ArmSmmuV3Its).unwrap();
    ctrl.add_reserved_window(ReservedWindow {
        segment: 0,
        base: reserved_page,
        len: 4096,
        kind: ReservedWindowKind::ArmSmmuReserved,
        scope: ReservedWindowScope::SingleDevice(dev),
        unity_mapped: false,
        readable: false,
        writable: false,
        exclusion_range: true,
        firmware_trust_domain: 1,
    })
    .unwrap();
    ctrl.register_device(make_dev(dev, 0, 0, true, false, 1, Some(msix_page)))
        .unwrap();
    let dom = ctrl
        .admit_group(PrincipalId(300), &[dev], 1, false)
        .unwrap();
    ctrl.enable_bus_mastering(dom).unwrap();

    // Core fos-glhb requirement: deny device writes on a ReadOnly grant BEFORE programming translations!
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::FromDevice,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::WriteOnReadOnlyGrant)
    );
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::WriteOnReadOnlyGrant)
    );
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::WriteOnly,
            DmaDirection::ToDevice,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::ReadOnWriteOnlyGrant)
    );
    assert_eq!(ctrl.active_mapping_count(dom), 0);
    assert_eq!(ctrl.domain_snapshot(dom).unwrap().pinned_bytes, 0);

    // Refuse reserved-window and MSI-X granule aliases before programming translations.
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1000_1000,
            reserved_page,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::ToDevice,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::OverlapsReservedWindow)
    );
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1000_2000,
            msix_page,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::ProtectedRegisterGranuleAlias)
    );

    // Valid ReadOnly + ToDevice map succeeds, enforces non-coherent Arm clean + outer-shareable
    // ordering, blocks CPU write during device ownership while permitting CPU read, and traps device writes!
    let mut ro_reg = ctrl
        .map_dma(
            dom,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::ToDevice,
            Granule::Page4K,
            false,
        )
        .expect("ReadOnly + ToDevice valid");
    assert_eq!(ro_reg.owner(), DmaOwner::Cpu);
    assert_eq!(
        ro_reg.sync_for_device(caps.coherent_dma),
        Ok(CacheMaintenanceOp::CleanOuterShareable)
    );
    assert_eq!(ro_reg.owner(), DmaOwner::Device);
    assert_eq!(
        ro_reg.check_cpu_write(),
        Err(IommuError::OwnershipViolation)
    );
    assert_eq!(ro_reg.check_cpu_read(), Ok(()));
    assert_eq!(
        ctrl.simulate_device_dma(dev, 0x1000_0000, 64, false),
        Ok(0x8000_0000)
    );
    assert_eq!(
        ctrl.simulate_device_dma(dev, 0x1000_0000, 64, true),
        Err(IommuError::DmaFault(DmaFaultKind::WritePermissionDenied))
    );
    assert_eq!(
        ctrl.simulate_device_dma(dev, 0x2000_0000, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::UnmappedAddress))
    );
    assert_eq!(
        ro_reg.sync_for_cpu(caps.coherent_dma),
        Ok(CacheMaintenanceOp::NoneOrdered)
    );

    // Valid ReadWrite + FromDevice denies BOTH CPU reads AND CPU writes during device ownership!
    let mut rx_reg = ctrl
        .map_dma(
            dom,
            0x1001_0000,
            0x8001_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::FromDevice,
            Granule::Page4K,
            false,
        )
        .expect("ReadWrite + FromDevice valid");
    assert_eq!(
        rx_reg.sync_for_device(false),
        Ok(CacheMaintenanceOp::InvalidateOuterShareable)
    );
    assert_eq!(rx_reg.check_cpu_read(), Err(IommuError::OwnershipViolation));
    assert_eq!(
        rx_reg.check_cpu_write(),
        Err(IommuError::OwnershipViolation)
    );
    assert_eq!(
        ctrl.simulate_device_dma(dev, 0x1001_0000, 128, true),
        Ok(0x8001_0000)
    );
    assert_eq!(
        rx_reg.sync_for_cpu(false),
        Ok(CacheMaintenanceOp::InvalidateOuterShareable)
    );
    // Coherent platforms retain ordering barrier while eliding maintenance.
    assert_eq!(
        rx_reg.sync_for_device(true),
        Ok(CacheMaintenanceOp::NoneOrdered)
    );
    assert_eq!(
        rx_reg.sync_for_cpu(true),
        Ok(CacheMaintenanceOp::NoneOrdered)
    );

    // Shared writable physical cache line without bounce storage MUST be refused!
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x1002_0000,
            0x8001_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        ),
        Err(IommuError::SharedCacheLine)
    );
    // Dedicated bounce storage records needs_bounce = true explicitly.
    let bounce_reg = ctrl
        .map_dma(
            dom,
            0x1003_0000,
            0x8002_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            true,
        )
        .expect("bounce storage mapping");
    assert!(bounce_reg.needs_bounce());
    ctrl.verify_invariants().unwrap();

    // Seeded negative control: skipping pre-map rights check MUST be caught by verify_invariants()!
    let mut broken = IommuController::with_seeded_defect(
        caps,
        IrteMode::ArmSmmuV3Its,
        SeededIommuDefect::SkipPreMapRightsCheck,
    )
    .unwrap();
    broken
        .register_device(make_dev(dev, 0, 0, true, false, 1, None))
        .unwrap();
    let bdom = broken
        .admit_group(PrincipalId(300), &[dev], 1, false)
        .unwrap();
    let _bad_reg = broken
        .map_dma(
            bdom,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::FromDevice,
            Granule::Page4K,
            false,
        )
        .expect("seeded defect skipped pre-map check");
    assert_eq!(
        broken.verify_invariants(),
        Err("mapping direction violates grant rights (FOS-INV-24)")
    );
}

#[test]
fn fos_k5lp_synchronous_host_and_device_atc_invalidation_before_reuse() {
    let dev = DeviceId::from_bdf(4, 0, 0);
    let dmar_raw = build_dmar_with_rmrr(true, false, 0x7E20_0000, 0x7E20_0FFF, 9, 0, 0);
    let dmar = parse_dmar(&dmar_raw).unwrap();
    let caps =
        IommuHardwareCaps::from_dmar(&dmar, Provenance::Simulated, true, true, true).unwrap();

    let mut ctrl = IommuController::new(caps, IrteMode::IntelVtdEim).unwrap();
    ctrl.register_device(make_dev(dev, 0, 0, true, true, 1, None))
        .unwrap();
    let dom = ctrl
        .admit_group(PrincipalId(400), &[dev], 1, true)
        .expect("ATS-enabled group");
    assert!(ctrl.domain_snapshot(dom).unwrap().ats_enabled);
    ctrl.enable_bus_mastering(dom).unwrap();

    let reg = ctrl
        .map_dma(
            dom,
            0x3000_0000,
            0x9000_0000,
            8192,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        )
        .unwrap();
    assert_eq!(ctrl.domain_snapshot(dom).unwrap().pinned_bytes, 8192);

    // Begin unmap: translation stops immediately, but pin remains held!
    let token = ctrl.begin_unmap_dma(&reg).unwrap();
    assert_eq!(
        ctrl.simulate_device_dma(dev, 0x3000_0000, 64, false),
        Err(IommuError::DmaFault(DmaFaultKind::UnmappedAddress))
    );
    assert_eq!(ctrl.domain_snapshot(dom).unwrap().pinned_bytes, 8192);

    // Untrusted driver acknowledgements carry ZERO release authority (§11.1).
    assert_eq!(
        ctrl.complete_iommu_invalidation(&token, false),
        Err(IommuError::UntrustedDriverAck)
    );
    assert_eq!(
        ctrl.complete_device_atc_invalidation(&token, false),
        Err(IommuError::UntrustedDriverAck)
    );
    assert_eq!(
        ctrl.complete_platform_drain(&token, false),
        Err(IommuError::UntrustedDriverAck)
    );

    // Core fos-k5lp scenario: host IOMMU invalidation + drain complete, but device ATC invalidation
    // is DELAYED -> early frame reuse MUST be forbidden!
    assert_eq!(
        ctrl.retire_dma_frame(token),
        Err(IommuError::PendingIommuInvalidation)
    );
    ctrl.complete_iommu_invalidation(&token, true).unwrap();
    ctrl.complete_platform_drain(&token, true).unwrap();
    assert_eq!(
        ctrl.retire_dma_frame(token),
        Err(IommuError::PendingDeviceInvalidation)
    );
    assert_eq!(ctrl.domain_snapshot(dom).unwrap().pinned_bytes, 8192);

    // Once trusted device ATC invalidation completes, single-use token retires the frame once
    // and rejects replay!
    ctrl.complete_device_atc_invalidation(&token, true).unwrap();
    assert_eq!(ctrl.retire_dma_frame(token), Ok(0x9000_0000));
    assert_eq!(ctrl.domain_snapshot(dom).unwrap().pinned_bytes, 0);
    assert_eq!(
        ctrl.retire_dma_frame(token),
        Err(IommuError::StaleRetirementToken)
    );
    ctrl.verify_invariants().unwrap();

    // Seeded negative control: skipping device ATC wait prematurely recycles the frame!
    let mut broken = IommuController::with_seeded_defect(
        caps,
        IrteMode::IntelVtdEim,
        SeededIommuDefect::SkipDeviceAtcWait,
    )
    .unwrap();
    broken
        .register_device(make_dev(dev, 0, 0, true, true, 1, None))
        .unwrap();
    let bdom = broken
        .admit_group(PrincipalId(400), &[dev], 1, true)
        .unwrap();
    let breg = broken
        .map_dma(
            bdom,
            0x3000_0000,
            0x9000_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        )
        .unwrap();
    let btok = broken.begin_unmap_dma(&breg).unwrap();
    broken.complete_iommu_invalidation(&btok, true).unwrap();
    broken.complete_platform_drain(&btok, true).unwrap();
    // Without ATC completion, broken controller wrongly allows reuse (proving control sensitivity).
    assert_eq!(broken.retire_dma_frame(btok), Ok(0x9000_0000));
}

#[test]
fn fos_mkj2_interrupt_remapping_three_families_sparse_ids_and_stale_vector_block() {
    // 1. Intel VT-d: EIM qualification + legacy 32-bit low-ID affinity vs sparse APIC IDs >= 255.
    let dmar_raw = build_dmar_with_rmrr(true, false, 0x7E30_0000, 0x7E30_0FFF, 9, 0, 0);
    let dmar = parse_dmar(&dmar_raw).unwrap();
    let vtd_no_readback =
        IommuHardwareCaps::from_dmar(&dmar, Provenance::Simulated, false, true, false).unwrap();
    assert_eq!(
        IommuController::new(vtd_no_readback, IrteMode::IntelVtdEim).err(),
        Some(IommuError::ExtendedModeNotQualified)
    );
    // Legacy 32-bit IRTEs retain low-ID affinity (<= 254) and refuse 255 (broadcast) and sparse >= 255.
    let dev_a = DeviceId::from_bdf(5, 0, 0);
    let dev_b = DeviceId::from_bdf(6, 0, 0);
    let mut legacy = IommuController::new(vtd_no_readback, IrteMode::Legacy32Bit).unwrap();
    legacy
        .register_device(make_dev(dev_a, 0, 0, true, false, 1, None))
        .unwrap();
    let d_leg = legacy
        .admit_group(PrincipalId(500), &[dev_a], 1, false)
        .unwrap();
    assert!(
        legacy
            .program_irte(0, d_leg, dev_a, 0x40, LEGACY_MAX_APIC_ID)
            .is_ok()
    );
    assert_eq!(
        legacy.program_irte(1, d_leg, dev_a, 0x41, 255),
        Err(IommuError::DestinationRequiresExtendedMode)
    );
    assert_eq!(
        legacy.program_irte(1, d_leg, dev_a, 0x41, 512),
        Err(IommuError::DestinationRequiresExtendedMode)
    );
    legacy.verify_invariants().unwrap();

    // 2. AMD-Vi 128-bit GA entries in XT mode require GASup && XTSup AND enable/readback check!
    let ivrs_raw = build_ivrs_with_ivmd(0x7F10_0000, 0x1000, DeviceId(0x900), DeviceId(0x900));
    let ivrs = parse_ivrs(&ivrs_raw).unwrap();
    for (ga, xt, rb) in [
        (false, true, true),
        (true, false, true),
        (true, true, false),
    ] {
        let bad_caps =
            IommuHardwareCaps::from_ivrs(&ivrs, Provenance::Simulated, ga, xt, rb, true, false)
                .unwrap();
        assert_eq!(
            IommuController::new(bad_caps, IrteMode::AmdViGa128Xt).err(),
            Some(IommuError::ExtendedModeNotQualified)
        );
    }
    let amd_caps =
        IommuHardwareCaps::from_ivrs(&ivrs, Provenance::Simulated, true, true, true, true, false)
            .unwrap();
    let mut amd = IommuController::new(amd_caps, IrteMode::AmdViGa128Xt).unwrap();
    amd.register_device(make_dev(dev_a, 0, 0, true, false, 1, None))
        .unwrap();
    amd.register_device(make_dev(dev_b, 0, 0, true, false, 1, None))
        .unwrap();
    let dom_a = amd
        .admit_group(PrincipalId(501), &[dev_a], 1, false)
        .unwrap();
    let dom_b = amd
        .admit_group(PrincipalId(502), &[dev_b], 1, false)
        .unwrap();

    // Sparse extended destination ID >= 255 succeeds under AMD-Vi 128-bit GA/XT!
    let old_h = amd
        .program_irte(0, dom_a, dev_a, 0x50, 768)
        .expect("sparse destination 768 under AMD-Vi GA/XT");
    let deliv = amd
        .deliver_interrupt(dev_a, old_h.index, 0x50, old_h.epoch)
        .unwrap();
    assert_eq!(deliv.domain_id, dom_a);
    assert_eq!(deliv.dest_apic_id, 768);

    // Forged vector not granted to dev_a and spoofed source dev_b MUST be blocked & logged!
    assert_eq!(
        amd.deliver_interrupt(dev_a, old_h.index, 0x51, old_h.epoch),
        Err(IommuError::InterruptBlocked(
            InterruptFaultKind::ForgedVector
        ))
    );
    assert_eq!(
        amd.deliver_interrupt(dev_b, old_h.index, 0x50, old_h.epoch),
        Err(IommuError::InterruptBlocked(
            InterruptFaultKind::SourceMismatch
        ))
    );

    // Reassign IRTE slot 0 from dom_a/dev_a to dom_b/dev_b: requires IRTE cache invalidation!
    assert_eq!(
        amd.reassign_irte(0, dom_b, dev_b, 0x60, 1024, false),
        Err(IommuError::PendingIrteInvalidation)
    );
    let new_h = amd
        .reassign_irte(0, dom_b, dev_b, 0x60, 1024, true)
        .expect("reassigned IRTE");
    assert!(new_h.epoch > old_h.epoch);

    // Core fos-mkj2 scenario: send stale vector after reassignment -> blocked (delivered to
    // NEITHER new tenant dom_b NOR retired handler dom_a)!
    assert_eq!(
        amd.deliver_interrupt(dev_a, old_h.index, 0x50, old_h.epoch),
        Err(IommuError::InterruptBlocked(
            InterruptFaultKind::StaleVectorAfterReassignment
        ))
    );
    // Even if dev_b sends the new vector tagged with the stale old epoch, it is STILL blocked!
    assert_eq!(
        amd.deliver_interrupt(dev_b, new_h.index, 0x60, old_h.epoch),
        Err(IommuError::InterruptBlocked(
            InterruptFaultKind::StaleVectorAfterReassignment
        ))
    );
    assert!(matches!(
        amd.fault_at(amd.fault_count() - 1),
        Some(FaultRecord::Interrupt {
            kind: InterruptFaultKind::StaleVectorAfterReassignment,
            ..
        })
    ));
    // New tenant's fresh vector/epoch delivers strictly to dom_b on sparse CPU 1024!
    let deliv_b = amd
        .deliver_interrupt(dev_b, new_h.index, 0x60, new_h.epoch)
        .unwrap();
    assert_eq!(deliv_b.domain_id, dom_b);
    assert_eq!(deliv_b.dest_apic_id, 1024);
    amd.verify_invariants().unwrap();

    // 3. Arm SMMUv3 ITS qualification control.
    let arm_not_ready =
        IommuHardwareCaps::arm_smmu_v3(Provenance::Simulated, 48, false, false, false).unwrap();
    assert_eq!(
        IommuController::new(arm_not_ready, IrteMode::ArmSmmuV3Its).err(),
        Some(IommuError::ExtendedModeNotQualified)
    );

    // Seeded negative control: skipping IRTE epoch check wrongly allows stale-epoch delivery to dom_b!
    let mut broken = IommuController::with_seeded_defect(
        amd_caps,
        IrteMode::AmdViGa128Xt,
        SeededIommuDefect::SkipIrteEpochCheck,
    )
    .unwrap();
    broken
        .register_device(make_dev(dev_a, 0, 0, true, false, 1, None))
        .unwrap();
    broken
        .register_device(make_dev(dev_b, 0, 0, true, false, 1, None))
        .unwrap();
    let ba = broken
        .admit_group(PrincipalId(501), &[dev_a], 1, false)
        .unwrap();
    let bb = broken
        .admit_group(PrincipalId(502), &[dev_b], 1, false)
        .unwrap();
    let bold = broken.program_irte(0, ba, dev_a, 0x50, 768).unwrap();
    let bnew = broken
        .reassign_irte(0, bb, dev_b, 0x60, 1024, true)
        .unwrap();
    assert_eq!(
        broken
            .deliver_interrupt(dev_b, bnew.index, 0x60, bold.epoch)
            .unwrap()
            .domain_id,
        bb
    );
}

#[test]
fn fos_pwgh_wedged_hardware_drain_timeout_retains_charged_quarantine_across_retries() {
    let dev = DeviceId::from_bdf(7, 0, 0);
    let dmar_raw = build_dmar_with_rmrr(true, false, 0x7E40_0000, 0x7E40_0FFF, 9, 0, 0);
    let dmar = parse_dmar(&dmar_raw).unwrap();
    let caps =
        IommuHardwareCaps::from_dmar(&dmar, Provenance::Simulated, true, true, true).unwrap();

    let mut ctrl = IommuController::new(caps, IrteMode::IntelVtdEim).unwrap();
    ctrl.register_device(make_dev(dev, 0, 0, true, true, 1, None))
        .unwrap();
    let dom = ctrl.admit_group(PrincipalId(600), &[dev], 1, true).unwrap();
    ctrl.enable_bus_mastering(dom).unwrap();

    let r1 = ctrl
        .map_dma(
            dom,
            0x4000_0000,
            0xA000_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        )
        .unwrap();
    let _r2 = ctrl
        .map_dma(
            dom,
            0x4001_0000,
            0xA001_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::FromDevice,
            Granule::Page4K,
            false,
        )
        .unwrap();
    let irte = ctrl.program_irte(3, dom, dev, 0x70, 300).unwrap();
    let tok1 = ctrl.begin_unmap_dma(&r1).unwrap();
    ctrl.complete_iommu_invalidation(&tok1, true).unwrap();
    ctrl.complete_device_atc_invalidation(&tok1, true).unwrap();
    ctrl.complete_platform_drain(&tok1, true).unwrap();

    // Begin teardown: bus mastering OFF, IRTE masked, full 8192 bytes held under supervisor charge.
    ctrl.begin_domain_teardown(dom).unwrap();
    assert_eq!(
        ctrl.deliver_interrupt(dev, irte.index, 0x70, irte.epoch),
        Err(IommuError::InterruptBlocked(
            InterruptFaultKind::InactiveEntry
        ))
    );

    // Reject untrusted driver ack and invalid reset profiles (§11.1).
    assert_eq!(
        ctrl.execute_reset_and_drain(
            dom,
            ResetProfile::Flr100Ms,
            true,
            true,
            DrainOutcome::Drained,
            false
        ),
        Err(IommuError::UntrustedDriverAck)
    );
    assert_eq!(
        ctrl.execute_reset_and_drain(
            dom,
            ResetProfile::D3HotToD0 {
                retains_state: true
            },
            true,
            true,
            DrainOutcome::Drained,
            true,
        ),
        Err(IommuError::StateRetainingResetRejected)
    );
    assert_eq!(
        ctrl.execute_reset_and_drain(
            dom,
            ResetProfile::SecondaryBusReset {
                all_group_siblings_fenced: false,
            },
            true,
            true,
            DrainOutcome::Drained,
            true,
        ),
        Err(IommuError::UnfencedSiblingOnReset)
    );
    assert_eq!(
        ctrl.execute_reset_and_drain(
            dom,
            ResetProfile::VirtioStatusZeroReadback {
                readback_zero: false,
            },
            true,
            true,
            DrainOutcome::Drained,
            true,
        ),
        Err(IommuError::ResetReadbackFailed)
    );

    // Core fos-pwgh scenario: time out the final drain across repeated retries and retain the
    // exact charged quarantine without recycling a single frame!
    for expected_retry in 4..=6u32 {
        assert_eq!(
            ctrl.execute_reset_and_drain(
                dom,
                ResetProfile::Flr100Ms,
                true,
                true,
                DrainOutcome::TimedOut,
                true,
            ),
            Err(IommuError::DrainTimedOutQuarantined)
        );
        let snap = ctrl.domain_snapshot(dom).unwrap();
        assert_eq!(snap.state, DomainState::Quarantined);
        assert!(!snap.bus_mastering_enabled);
        assert_eq!(snap.pinned_bytes, 8192);
        assert_eq!(snap.quarantine_charge_bytes, 8192);
        assert_eq!(snap.quarantine_retry_count, expected_retry);
        // Neither individual frame retirement nor device reassignment can bypass quarantine!
        assert_eq!(
            ctrl.retire_dma_frame(tok1),
            Err(IommuError::DomainQuarantined)
        );
        assert_eq!(
            ctrl.admit_group(PrincipalId(601), &[dev], 1, false),
            Err(IommuError::DomainQuarantined)
        );
        ctrl.verify_invariants().unwrap();
    }

    // Only a trusted completed reset + IOMMU & ATC invalidation + completed drain retires frames!
    let proof = ctrl
        .execute_reset_and_drain(
            dom,
            ResetProfile::SecondaryBusReset {
                all_group_siblings_fenced: true,
            },
            true,
            true,
            DrainOutcome::Drained,
            true,
        )
        .expect("trusted retirement proof");
    assert_eq!(proof.domain_id, dom);
    assert_eq!(proof.retired_bytes, 8192);
    let snap = ctrl.domain_snapshot(dom).unwrap();
    assert_eq!(snap.state, DomainState::Retired);
    assert_eq!(snap.pinned_bytes, 0);
    assert_eq!(snap.quarantine_charge_bytes, 0);
    ctrl.verify_invariants().unwrap();

    // After kernel retirement proof, the reset device can be cleanly admitted to a fresh domain!
    let fresh_dom = ctrl.admit_group(PrincipalId(602), &[dev], 1, true).unwrap();
    assert_ne!(fresh_dom, dom);
    ctrl.verify_invariants().unwrap();

    // Seeded negative control: releasing frames on drain timeout wrongly drops quarantine!
    let mut broken = IommuController::with_seeded_defect(
        caps,
        IrteMode::IntelVtdEim,
        SeededIommuDefect::ReleaseFramesOnDrainTimeout,
    )
    .unwrap();
    broken
        .register_device(make_dev(dev, 0, 0, true, true, 1, None))
        .unwrap();
    let bdom = broken
        .admit_group(PrincipalId(600), &[dev], 1, true)
        .unwrap();
    let _br = broken
        .map_dma(
            bdom,
            0x4000_0000,
            0xA000_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        )
        .unwrap();
    broken.begin_domain_teardown(bdom).unwrap();
    let bad_proof = broken
        .execute_reset_and_drain(
            bdom,
            ResetProfile::Flr100Ms,
            true,
            true,
            DrainOutcome::TimedOut,
            true,
        )
        .expect("seeded defect wrongly recycled frames on timeout");
    assert_eq!(bad_proof.retired_bytes, 4096);
    assert_eq!(
        broken.domain_snapshot(bdom).unwrap().state,
        DomainState::Retired
    );

    assert_iommu_hardening_regressions();
}

fn assert_iommu_hardening_regressions() {
    let caps = IommuHardwareCaps::arm_smmu_v3(Provenance::Simulated, 64, true, true, true).unwrap();
    let mut ctrl = IommuController::new(caps, IrteMode::ArmSmmuV3Its).unwrap();
    let dev_a = DeviceId::from_bdf(2, 0, 0);
    let dev_b = DeviceId::from_bdf(2, 1, 0);

    // Inverted DeviceRange reserved window and unaligned protected MMIO granule fail closed.
    assert_eq!(
        ctrl.add_reserved_window(ReservedWindow {
            segment: 0,
            base: 0x1000_0000,
            len: 4096,
            kind: ReservedWindowKind::ArmSmmuReserved,
            scope: ReservedWindowScope::DeviceRange {
                start: dev_b,
                end: dev_a,
            },
            unity_mapped: false,
            readable: false,
            writable: false,
            exclusion_range: true,
            firmware_trust_domain: 1,
        }),
        Err(IommuError::InvalidReservedWindow)
    );
    assert_eq!(
        ctrl.register_device(make_dev(dev_a, 7, 0, true, true, 1, Some(0x2000_0004))),
        Err(IommuError::InvalidAddressRange)
    );

    // 4 KiB-aligned protected MMIO granule inside a 16 KiB mapping must still be caught as alias.
    ctrl.register_device(make_dev(dev_a, 7, 0, true, true, 1, Some(0x2000_1000)))
        .unwrap();
    let dom = ctrl
        .admit_group(PrincipalId(700), &[dev_a], 1, true)
        .unwrap();
    assert_eq!(
        ctrl.map_dma(
            dom,
            0x3000_0000,
            0x2000_0000,
            16_384,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page16K,
            false,
        ),
        Err(IommuError::ProtectedRegisterGranuleAlias)
    );

    // Hotplugging a reset-group sibling onto an already-Active domain fails closed instead of
    // silently leaving an Active domain owning a partial isolation group.
    assert_eq!(
        ctrl.register_device(make_dev(dev_b, 7, 0, true, true, 1, None)),
        Err(IommuError::PartialGroupOwnership)
    );

    // Mapping near u64::MAX on 64-bit host_address_width must not overflow cache-line end calc.
    let high_paddr = u64::MAX - 4095 - 4096; // 4 KiB aligned: 0xFFFF_FFFF_FFFF_E000
    let reg = ctrl
        .map_dma(
            dom,
            0x4000_0000,
            high_paddr,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::Bidirectional,
            Granule::Page4K,
            false,
        )
        .unwrap();

    // Adding a reserved window overlapping an active mapping fails closed.
    assert_eq!(
        ctrl.add_reserved_window(ReservedWindow {
            segment: 0,
            base: 0x4000_0000,
            len: 4096,
            kind: ReservedWindowKind::ArmSmmuReserved,
            scope: ReservedWindowScope::AllPeripherals,
            unity_mapped: false,
            readable: false,
            writable: false,
            exclusion_range: true,
            firmware_trust_domain: 1,
        }),
        Err(IommuError::OverlapsReservedWindow)
    );

    // Quiescing domain must not allow individual unmap/retire to drift pinned_bytes vs quarantine charge.
    let tok = ctrl.begin_unmap_dma(&reg).unwrap();
    ctrl.complete_iommu_invalidation(&tok, true).unwrap();
    ctrl.complete_device_atc_invalidation(&tok, true).unwrap();
    ctrl.complete_platform_drain(&tok, true).unwrap();
    ctrl.begin_domain_teardown(dom).unwrap();
    assert_eq!(ctrl.retire_dma_frame(tok), Err(IommuError::DomainNotActive));

    // Topology change quarantines PendingInvalidation mappings too, blocking completion/retirement.
    let _gen2 = ctrl.notify_topology_change();
    assert_eq!(
        ctrl.complete_iommu_invalidation(&tok, true),
        Err(IommuError::StaleRetirementToken)
    );
    assert_eq!(
        ctrl.retire_dma_frame(tok),
        Err(IommuError::DomainQuarantined)
    );
    ctrl.verify_invariants().unwrap();
}
