//! `FRM.15 G5` (`fos-ku5ni`: `fos-zshh`, `fos-ypox`, `fos-eaj1`, `fos-iwm4`, `fos-33nn`,
//! `fos-zjfz`, `fos-844r`) — Safe `#![no_std]` 16 KiB granule and Apple Silicon platform tests.
//!
//! Each test covers the normal path, nearest boundary / refusal, and a seeded wrong-result
//! negative control caught by the contract or independent verifier.

#![forbid(unsafe_code)]

use fos_frame_api::granule16k::{
    AppleDartHarness, BlockLevel16K, CoreClusterKind, Elf16KDecision, Elf16KPolicy, ElfSegment4K,
    GRANULE_16K_BYTES, Granule16KError, Granule16KTable, Handoff16KMap, HeterogeneousTopology16K,
    L2_BLOCK_32M_BYTES, LEGACY_4K_BYTES, MAX_16K_MAPPINGS, Perm16K, Reserved16KExtent,
    Seeded16KDefect, SubpageBarMediator, admit_4k_elf_on_16k, evaluate_g5_workload_matrix,
    verify_elf16k_decision,
};

#[test]
fn fos_zshh_16k_tables_32m_l2_blocks_forbid_l1_and_split_boundary() {
    let mut tbl = Granule16KTable::new();

    // Baseline 16 KiB format forbids L1 blocks (§6.6).
    assert_eq!(
        tbl.map(
            64 * 1024 * 1024 * 1024,
            64 * 1024 * 1024 * 1024,
            BlockLevel16K::L1BlockForbidden,
            Perm16K::ReadWrite,
        ),
        Err(Granule16KError::L1BlockForbiddenOn16K)
    );

    // 4 KiB-only misaligned addresses are refused at both L3 (16 KiB) and L2 (32 MiB).
    assert_eq!(
        tbl.map(
            LEGACY_4K_BYTES,
            GRANULE_16K_BYTES,
            BlockLevel16K::L3Page16K,
            Perm16K::Read
        ),
        Err(Granule16KError::Unaligned16KAddress)
    );
    assert_eq!(
        tbl.map(
            GRANULE_16K_BYTES,
            L2_BLOCK_32M_BYTES,
            BlockLevel16K::L2Block32M,
            Perm16K::ReadWrite,
        ),
        Err(Granule16KError::Unaligned32MBlock)
    );

    // Valid 32 MiB L2 block and split 16 KiB L3 pages translate accurately across boundaries.
    let l2_va = L2_BLOCK_32M_BYTES * 2;
    let l2_pa = L2_BLOCK_32M_BYTES * 4;
    let l2_gen = tbl
        .map(l2_va, l2_pa, BlockLevel16K::L2Block32M, Perm16K::ReadWrite)
        .expect("aligned 32 MiB L2 block must map");
    assert_eq!(
        tbl.translate(l2_va + L2_BLOCK_32M_BYTES - 1),
        Some((l2_pa + L2_BLOCK_32M_BYTES - 1, Perm16K::ReadWrite))
    );
    assert_eq!(tbl.translate(l2_va + L2_BLOCK_32M_BYTES), None);

    // Overlap with existing 32 MiB block is refused.
    assert_eq!(
        tbl.map(
            l2_va + GRANULE_16K_BYTES,
            0x8000_0000,
            BlockLevel16K::L3Page16K,
            Perm16K::Read,
        ),
        Err(Granule16KError::OverlappingMapping)
    );

    // Split multi-granule range maps cleanly and fails atomically on capacity overflow.
    let split_va = l2_va + L2_BLOCK_32M_BYTES;
    let split_pa = 0x1_0000_0000;
    assert_eq!(
        tbl.map_split_range(split_va, split_pa, GRANULE_16K_BYTES * 3, Perm16K::ReadExec),
        Ok(3)
    );
    assert_eq!(
        tbl.translate(split_va + GRANULE_16K_BYTES * 2 + 0x123),
        Some((split_pa + GRANULE_16K_BYTES * 2 + 0x123, Perm16K::ReadExec))
    );
    let oversized_va = split_va + GRANULE_16K_BYTES * 8;
    assert_eq!(
        tbl.map_split_range(
            oversized_va,
            0x2_0000_0000,
            GRANULE_16K_BYTES * (MAX_16K_MAPPINGS as u64 + 1),
            Perm16K::Read,
        ),
        Err(Granule16KError::CapacityExceeded)
    );
    assert_eq!(tbl.translate(oversized_va), None);

    // Unmap requires TLB invalidation before retirement; stale tokens fail closed.
    let tok = tbl.begin_unmap(l2_va).expect("begin_unmap");
    assert_eq!(tok.va(), l2_va);
    assert_eq!(tok.pa(), l2_pa);
    assert_eq!(tok.len(), L2_BLOCK_32M_BYTES);
    assert!(!tok.is_empty());
    assert_eq!(tok.gen_id(), l2_gen);
    assert_eq!(tbl.translate(l2_va), None);
    assert_eq!(
        tbl.retire(tok),
        Err(Granule16KError::PendingTlbInvalidation)
    );
    tbl.complete_invalidation(&tok)
        .expect("complete_invalidation");
    assert_eq!(tbl.retire(tok), Ok(l2_pa));
    assert_eq!(tbl.retire(tok), Err(Granule16KError::StaleRetirementToken));
    assert!(tbl.verify_invariants().is_ok());

    // Seeded negative control: allowing a forbidden L1 block is caught by invariant verification.
    let mut bad = Granule16KTable::with_seeded_defect(Seeded16KDefect::AllowL1Block);
    let _ = bad
        .map(
            64 * 1024 * 1024 * 1024,
            64 * 1024 * 1024 * 1024,
            BlockLevel16K::L1BlockForbidden,
            Perm16K::ReadWrite,
        )
        .expect("seeded defect permits L1 block");
    assert!(bad.verify_invariants().is_err());
}

#[test]
fn fos_ypox_separate_4k_elf_permissions_sharing_16k_host_granule() {
    // Disjoint 16 KiB host granules admit directly without W+X alias.
    let clean_segs = [
        ElfSegment4K {
            vaddr: 0x0040_0000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadExec,
            relocatable_private_copy_ok: false,
        },
        ElfSegment4K {
            vaddr: 0x0040_4000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadWrite,
            relocatable_private_copy_ok: false,
        },
    ];
    let direct = admit_4k_elf_on_16k(
        &clean_segs,
        Elf16KPolicy::RejectBeforeAccess,
        Seeded16KDefect::None,
    )
    .expect("disjoint 16 KiB granules must admit directly");
    assert_eq!(
        direct,
        Elf16KDecision::AdmittedDirect16K { host_granules: 2 }
    );
    assert!(verify_elf16k_decision(direct).is_ok());

    // 4 KiB RX text at +0x0000 and 4 KiB RW data at +0x1000 share ONE 16 KiB host granule!
    let shared_non_reloc = [
        ElfSegment4K {
            vaddr: 0x0040_0000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadExec,
            relocatable_private_copy_ok: false,
        },
        ElfSegment4K {
            vaddr: 0x0040_1000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadWrite,
            relocatable_private_copy_ok: false,
        },
    ];
    assert_eq!(
        admit_4k_elf_on_16k(
            &shared_non_reloc,
            Elf16KPolicy::RejectBeforeAccess,
            Seeded16KDefect::None,
        ),
        Err(Granule16KError::MixedPermission16KGranule)
    );
    assert_eq!(
        admit_4k_elf_on_16k(
            &shared_non_reloc,
            Elf16KPolicy::SplitPrivateCopiesOrReject,
            Seeded16KDefect::None,
        ),
        Err(Granule16KError::MixedPermission16KGranule)
    );
    let routed = admit_4k_elf_on_16k(
        &shared_non_reloc,
        Elf16KPolicy::RouteTo4KVesselIfNeeded,
        Seeded16KDefect::None,
    )
    .expect("non-relocatable mixed ELF routes cleanly to 4 KiB Vessel");
    assert_eq!(routed, Elf16KDecision::RoutedTo4KVessel);
    assert!(verify_elf16k_decision(routed).is_ok());

    // Relocatable segments sharing a 16 KiB granule split onto disjoint private 16 KiB granules.
    let shared_reloc = [
        ElfSegment4K {
            vaddr: 0x0040_0000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadExec,
            relocatable_private_copy_ok: true,
        },
        ElfSegment4K {
            vaddr: 0x0040_1000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadWrite,
            relocatable_private_copy_ok: true,
        },
    ];
    let split = admit_4k_elf_on_16k(
        &shared_reloc,
        Elf16KPolicy::SplitPrivateCopiesOrReject,
        Seeded16KDefect::None,
    )
    .expect("relocatable segments split cleanly");
    assert_eq!(
        split,
        Elf16KDecision::IsolatedSplit16K {
            host_granules: 3,
            split_copies: 1,
        }
    );
    assert!(verify_elf16k_decision(split).is_ok());

    // Malformed overlapping or unaligned ELF segments fail closed.
    assert_eq!(
        admit_4k_elf_on_16k(&[], Elf16KPolicy::RejectBeforeAccess, Seeded16KDefect::None),
        Err(Granule16KError::InvalidElfSegment)
    );
    let overlapping = [
        ElfSegment4K {
            vaddr: 0x0040_0000,
            len: LEGACY_4K_BYTES * 2,
            perm: Perm16K::ReadExec,
            relocatable_private_copy_ok: true,
        },
        ElfSegment4K {
            vaddr: 0x0040_1000,
            len: LEGACY_4K_BYTES,
            perm: Perm16K::ReadWrite,
            relocatable_private_copy_ok: true,
        },
    ];
    assert_eq!(
        admit_4k_elf_on_16k(
            &overlapping,
            Elf16KPolicy::RouteTo4KVesselIfNeeded,
            Seeded16KDefect::None,
        ),
        Err(Granule16KError::InvalidElfSegment)
    );

    // Seeded negative control: exposing a mixed W+X 16 KiB frame is caught by FOS-INV-11 verifier.
    let bad = admit_4k_elf_on_16k(
        &shared_non_reloc,
        Elf16KPolicy::RejectBeforeAccess,
        Seeded16KDefect::AllowMixedPermission16KFrame,
    )
    .expect("seeded defect returns unsafe mixed W+X decision");
    assert_eq!(bad, Elf16KDecision::UnsafeMixedWxGranule);
    assert!(verify_elf16k_decision(bad).is_err());
}

#[test]
fn fos_eaj1_firmware_handoff_retries_preserve_accepted_gen_and_16k_extents() {
    let mut map = Handoff16KMap::new();
    let gen1 = [
        Reserved16KExtent {
            base: GRANULE_16K_BYTES * 4,
            len: GRANULE_16K_BYTES * 2,
            tag: 1,
        },
        Reserved16KExtent {
            base: GRANULE_16K_BYTES * 16,
            len: GRANULE_16K_BYTES,
            tag: 2,
        },
    ];

    // Accepting without staged handoff fails closed; unaligned/overlapping extents are refused.
    assert_eq!(map.accept_staged(), Err(Granule16KError::NoStagedHandoff));
    assert_eq!(
        map.stage_retry(
            1,
            &[Reserved16KExtent {
                base: LEGACY_4K_BYTES,
                len: GRANULE_16K_BYTES,
                tag: 9,
            }]
        ),
        Err(Granule16KError::InvalidReservedExtent)
    );

    // Stage and accept generation 1.
    map.stage_retry(1, &gen1).expect("stage gen1");
    assert_eq!(map.accept_staged(), Ok(1));
    assert_eq!(map.accepted_generation(), 1);
    assert_eq!(map.accepted_extents(), &gen1);

    // Stale generation and dropping a previously reserved extent fail closed.
    assert_eq!(
        map.stage_retry(1, &gen1),
        Err(Granule16KError::StaleHandoffGeneration)
    );
    assert_eq!(
        map.stage_retry(2, &gen1[..1]),
        Err(Granule16KError::InvalidReservedExtent)
    );

    // Stage generation 2 (superset preserving all gen1 reserved extents) and reject -> gen1 intact.
    let gen2 = [
        gen1[0],
        gen1[1],
        Reserved16KExtent {
            base: GRANULE_16K_BYTES * 32,
            len: GRANULE_16K_BYTES * 4,
            tag: 3,
        },
    ];
    map.stage_retry(2, &gen2).expect("stage gen2");
    map.reject_staged().expect("reject gen2");
    assert_eq!(map.accepted_generation(), 1);
    assert_eq!(map.accepted_extents(), &gen1);

    // Stage generation 3 and accept -> gen3 replaces gen1 cleanly.
    map.stage_retry(3, &gen2).expect("stage gen3");
    assert_eq!(map.accept_staged(), Ok(3));
    assert_eq!(map.accepted_generation(), 3);
    assert_eq!(map.accepted_extents(), &gen2);

    // Seeded negative control: retaining a rejected retry generation diverges from accepted state.
    let mut bad =
        Handoff16KMap::with_seeded_defect(Seeded16KDefect::RetainRejectedHandoffGeneration);
    bad.stage_retry(1, &gen1).expect("bad stage gen1");
    assert_eq!(bad.accept_staged(), Ok(1));
    bad.stage_retry(2, &gen2).expect("bad stage gen2");
    bad.reject_staged().expect("bad reject gen2");
    assert_ne!(
        bad.accepted_generation(),
        1,
        "seeded defect must visibly corrupt accepted_generation so verifier catches it"
    );
    assert_eq!(bad.accepted_generation(), 2);
}

#[test]
fn fos_iwm4_mediate_subpage_bar_and_tpm_locality_refuse_crossings() {
    let mut med = SubpageBarMediator::new(64, 16, 2, 0xA5, Seeded16KDefect::None);

    // Permitted locality and in-range aligned subpage BAR read/write succeed.
    med.mediated_write(2, 64, 4, 0x1122_3344)
        .expect("in-range write");
    assert_eq!(med.mediated_read(2, 64, 4), Ok(0x1122_3344));
    assert_eq!(med.mediated_read(2, 76, 4), Ok(0));

    // Wrong TPM locality fails closed without touching backing page.
    assert_eq!(
        med.mediated_write(0, 64, 4, 0xDEAD_BEEF),
        Err(Granule16KError::ForbiddenLocality)
    );
    assert_eq!(
        med.mediated_read(1, 64, 4),
        Err(Granule16KError::ForbiddenLocality)
    );
    assert_eq!(med.mediated_read(2, 64, 4), Ok(0x1122_3344));

    // Unaligned width and boundary-crossing accesses are refused; adjacent sentinel stays untouched.
    assert_eq!(
        med.mediated_read(2, 65, 4),
        Err(Granule16KError::InvalidAccessWidth)
    );
    assert_eq!(
        med.mediated_read(2, 64, 3),
        Err(Granule16KError::InvalidAccessWidth)
    );
    assert_eq!(
        med.mediated_read(2, 78, 4),
        Err(Granule16KError::InvalidAccessWidth)
    );
    assert_eq!(
        med.mediated_read(2, 80, 4),
        Err(Granule16KError::SubpageAccessCrossesBarRange)
    );
    assert_eq!(
        med.mediated_write(2, 80, 4, 0x5555_5555),
        Err(Granule16KError::SubpageAccessCrossesBarRange)
    );
    assert_eq!(med.raw_adjacent_byte_for_oracle(80), Some(0xA5));
    assert_eq!(med.raw_adjacent_byte_for_oracle(63), Some(0xA5));

    // Seeded negative control: exposing adjacent sentinel on crossing read is visibly caught.
    let bad = SubpageBarMediator::new(
        64,
        16,
        2,
        0xA5,
        Seeded16KDefect::ExposeAdjacentRegisterOnCrossingAccess,
    );
    assert_eq!(bad.mediated_read(2, 80, 4), Ok(0xA5A5_A5A5));
}

#[test]
fn fos_33nn_heterogeneous_topology_and_clock_exclude_delayed_cpu() {
    let mut topo = HeterogeneousTopology16K::new();
    let p0 = topo.add_cpu(CoreClusterKind::Performance).expect("p0");
    let p1 = topo.add_cpu(CoreClusterKind::Performance).expect("p1");
    let e0 = topo.add_cpu(CoreClusterKind::Efficiency).expect("e0");
    let e1 = topo.add_cpu(CoreClusterKind::Efficiency).expect("e1");

    // Only p0 and e0 join and deliver timer interrupts; p1 and e1 remain delayed.
    topo.record_cpu_join_and_timer(p0, 10_000).expect("join p0");
    topo.record_cpu_join_and_timer(e0, 12_500).expect("join e0");
    assert_eq!(
        topo.record_cpu_join_and_timer(99, 1_000),
        Err(Granule16KError::CpuOutOfRange)
    );

    assert_eq!(
        topo.require_participating(p0),
        Ok(CoreClusterKind::Performance)
    );
    assert_eq!(
        topo.require_participating(e0),
        Ok(CoreClusterKind::Efficiency)
    );
    assert_eq!(
        topo.require_participating(p1),
        Err(Granule16KError::DelayedCpuNotParticipating)
    );
    assert_eq!(
        topo.require_participating(e1),
        Err(Granule16KError::DelayedCpuNotParticipating)
    );

    let snap = topo.snapshot();
    assert_eq!(snap.configured_cpus, 4);
    assert_eq!(snap.participating_mask, (1 << p0) | (1 << e0));
    assert_eq!(snap.delayed_mask, (1 << p1) | (1 << e1));
    assert_eq!(snap.participating_p_cores, 1);
    assert_eq!(snap.participating_e_cores, 1);
    assert_eq!(snap.max_observed_clock_ns, 12_500);
    assert!(topo.verify_snapshot(snap).is_ok());

    // Seeded negative control: fabricating participation for delayed CPUs fails snapshot verification.
    let mut bad = HeterogeneousTopology16K::with_seeded_defect(
        Seeded16KDefect::FabricateDelayedCpuParticipation,
    );
    let bp0 = bad.add_cpu(CoreClusterKind::Performance).expect("bp0");
    let _be0 = bad.add_cpu(CoreClusterKind::Efficiency).expect("be0");
    bad.record_cpu_join_and_timer(bp0, 5_000).expect("join bp0");
    let bad_snap = bad.snapshot();
    assert_eq!(bad_snap.participating_mask, 0b11);
    assert!(bad.verify_snapshot(bad_snap).is_err());
}

#[test]
fn fos_zjfz_apple_dart_16k_isolation_preserves_neighbor_sentinel() {
    let sentinel_addr = GRANULE_16K_BYTES * 2;
    let sentinel_val = 0xCAFE_BABE_1616_1616;
    let mut dart = AppleDartHarness::new(sentinel_addr, sentinel_val, Seeded16KDefect::None);

    // 4 KiB-only DART mapping and mapping overlapping the neighbor sentinel fail closed.
    assert_eq!(
        dart.admit_16k_mapping(LEGACY_4K_BYTES, GRANULE_16K_BYTES, true),
        Err(Granule16KError::Unaligned16KAddress)
    );
    assert_eq!(
        dart.admit_16k_mapping(sentinel_addr, GRANULE_16K_BYTES, true),
        Err(Granule16KError::OverlappingMapping)
    );

    // Admit one RW 16 KiB granule and one RO 16 KiB granule.
    dart.admit_16k_mapping(GRANULE_16K_BYTES, GRANULE_16K_BYTES, true)
        .expect("admit rw");
    dart.admit_16k_mapping(GRANULE_16K_BYTES * 4, GRANULE_16K_BYTES, false)
        .expect("admit ro");
    assert_eq!(
        dart.admit_16k_mapping(GRANULE_16K_BYTES, GRANULE_16K_BYTES, true),
        Err(Granule16KError::OverlappingMapping)
    );

    // In-bounds writes and reads succeed; RO write and out-of-bounds write fault & keep sentinel intact.
    assert_eq!(dart.device_write(GRANULE_16K_BYTES, 8, 0x1111), Ok(()));
    assert_eq!(dart.device_read(GRANULE_16K_BYTES * 4, 8), Ok(()));
    assert_eq!(
        dart.device_write(GRANULE_16K_BYTES * 4, 8, 0x2222),
        Err(Granule16KError::OutsideAdmittedDartMapping)
    );
    assert_eq!(
        dart.device_write(sentinel_addr, 8, 0xDEAD_DEAD_DEAD_DEAD),
        Err(Granule16KError::OutsideAdmittedDartMapping)
    );
    assert_eq!(
        dart.device_read(sentinel_addr, 8),
        Err(Granule16KError::OutsideAdmittedDartMapping)
    );
    assert_eq!(dart.neighbor_sentinel(), sentinel_val);
    assert_eq!(dart.fault_count(), 3);

    // Seeded negative control: OOB DART write corrupting neighbor sentinel is caught immediately.
    let mut bad = AppleDartHarness::new(
        sentinel_addr,
        sentinel_val,
        Seeded16KDefect::AllowOutOfBoundsDartWrite,
    );
    bad.admit_16k_mapping(GRANULE_16K_BYTES, GRANULE_16K_BYTES, true)
        .expect("bad admit");
    assert_eq!(bad.device_write(sentinel_addr, 8, 0xBAD0_BAD0), Ok(()));
    assert_ne!(bad.neighbor_sentinel(), sentinel_val);
    assert_eq!(bad.neighbor_sentinel(), 0xBAD0_BAD0);
}

#[test]
fn fos_844r_g5_matrix_detects_missing_g3_workload_distinct_from_app_and_recovery() {
    let req_app = 0b0111;
    let req_rec = 0b0011;
    let req_g3 = 0b1111;

    // Complete matrix passes all three independent axes.
    let full = evaluate_g5_workload_matrix(
        req_app,
        req_app,
        req_rec,
        req_rec,
        req_g3,
        req_g3,
        Seeded16KDefect::None,
    );
    assert!(full.app_passed);
    assert!(full.recovery_passed);
    assert!(full.g3_workloads_complete);
    assert_eq!(full.missing_g3_workload_mask, 0);
    assert!(full.overall_passed);

    // Missing one G3 workload cell fails overall while keeping app + recovery green and pinpointing the gap.
    let partial = evaluate_g5_workload_matrix(
        req_app,
        req_app,
        req_rec,
        req_rec,
        req_g3,
        0b1011,
        Seeded16KDefect::None,
    );
    assert!(partial.app_passed);
    assert!(partial.recovery_passed);
    assert!(!partial.g3_workloads_complete);
    assert_eq!(partial.missing_g3_workload_mask, 0b0100);
    assert!(!partial.overall_passed);

    // Zero required masks never pass (Doctrine C5: zero cases never pass).
    let zero = evaluate_g5_workload_matrix(
        0,
        0,
        req_rec,
        req_rec,
        req_g3,
        req_g3,
        Seeded16KDefect::None,
    );
    assert!(!zero.app_passed);
    assert!(!zero.overall_passed);

    // Seeded negative control: ignoring missing G3 workload cell yields contradictory overall_passed.
    let bad = evaluate_g5_workload_matrix(
        req_app,
        req_app,
        req_rec,
        req_rec,
        req_g3,
        0b1011,
        Seeded16KDefect::IgnoreMissingG3WorkloadCell,
    );
    assert!(!bad.g3_workloads_complete);
    assert_eq!(bad.missing_g3_workload_mask, 0b0100);
    assert!(
        bad.overall_passed,
        "seeded defect must visibly contradict !g3_workloads_complete so reconciliation fails"
    );

    assert_granule16k_hardening_regressions();
}

fn assert_granule16k_hardening_regressions() {
    // 1. Topology snapshot verifier must reject forged delayed_mask or core-cluster counts.
    let mut topo = HeterogeneousTopology16K::new();
    let p0 = topo.add_cpu(CoreClusterKind::Performance).unwrap();
    let _e0 = topo.add_cpu(CoreClusterKind::Efficiency).unwrap();
    topo.record_cpu_join_and_timer(p0, 1_000).unwrap();
    let good = topo.snapshot();
    topo.verify_snapshot(good).unwrap();
    let mut forged_counts = good;
    forged_counts.participating_p_cores = 2;
    assert!(topo.verify_snapshot(forged_counts).is_err());
    let mut forged_delayed = good;
    forged_delayed.delayed_mask = 0;
    assert!(topo.verify_snapshot(forged_delayed).is_err());

    // 2. DART 16 KiB mapping must refuse aliasing anywhere in the neighbor sentinel's 16 KiB granule
    //    even when the sentinel resides at a non-zero subpage offset within that granule.
    let sentinel_in_granule = GRANULE_16K_BYTES * 3 + 0x100;
    let mut dart = AppleDartHarness::new(sentinel_in_granule, 0xABCD, Seeded16KDefect::None);
    assert_eq!(
        dart.admit_16k_mapping(GRANULE_16K_BYTES * 3, GRANULE_16K_BYTES, true),
        Err(Granule16KError::OverlappingMapping)
    );
    dart.admit_16k_mapping(GRANULE_16K_BYTES * 4, GRANULE_16K_BYTES, true)
        .unwrap();
}
