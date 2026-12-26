//! Host & Miri unit/contract tests for `FRM.02` (`fos-frame-x86_64`, `fos-2u1kb`).
//! Strictly `#![forbid(unsafe_code)]` — verifies all safe x86_64 contracts before QEMU execution.
#![forbid(unsafe_code)]

use fos_frame_api::trap::{
    AddrWidth, HANDLE_CLOSE_OFFSET, THREAD_EXIT_OFFSET, THREAD_YIELD_OFFSET, UserReturnPlan,
    UserStop,
};
use fos_frame_x86_64::acpi;
use fos_frame_x86_64::acpi::Nodes as _;
use fos_frame_x86_64::cpuid::{MissingFeature, RawCpuid, X86Features};
use fos_frame_x86_64::entropy::{EntropyError, condition_boot_entropy, scrub_transfer_buffer};
use fos_frame_x86_64::fb::{FramebufferInfo, PixelFormat, verify_simulator_contracts};
use fos_frame_x86_64::idt::{
    FaultFixup, Idt, IdtEntry, VECTOR_BP, VECTOR_DF, VECTOR_MC, VECTOR_NMI, VECTOR_PF,
    lookup_fixup, validate_return_rip,
};
use fos_frame_x86_64::markers::{format_marker, is_valid_attempt, marker_line, ready_line};
use fos_frame_x86_64::paging::{
    EarlyPageTables, PAGE_SIZE_2M, PAGE_SIZE_4K, PTE_ACCESSED, PTE_CACHE_DISABLE, PTE_DIRTY,
    PTE_GLOBAL, PTE_HUGE, PTE_NO_EXECUTE, PTE_PRESENT, PTE_USER, PTE_WRITABLE, PTE_WRITE_THROUGH,
    PageTable, PagingError, USER_DATA_PAGES, is_canonical_48, make_leaf_4k, split_vaddr,
    validate_leaf_pte,
};
use fos_frame_x86_64::smp::{
    self, ApPlan, CpuPlace, Entries, Machine, SmpRefusal, SmpReport, Wait, layout, slot,
};
use fos_frame_x86_64::topology::{self, ApicLayout, LayoutError, Numa, Topology, TopologyError};
use fos_frame_x86_64::user::{self, EntryPlan, Tss, UserImage, UserStep, UserTrap};
use std::sync::atomic::{AtomicU64, Ordering};

fn full_valid_cpuid() -> RawCpuid {
    RawCpuid {
        max_basic_leaf: 7,
        leaf1_ecx: (1 << 21) | (1 << 24) | (1 << 30) | (1 << 17),
        leaf1_edx: 0,
        leaf7_ebx: (1 << 7) | (1 << 20) | (1 << 18),
        leaf7_ecx: 1 << 2,
        max_ext_leaf: 0x8000_0007,
        ext1_edx: (1 << 20) | (1 << 29),
        ext7_edx: 1 << 8,
    }
}

#[test]
fn fos_64e_cpuid_required_features_and_individual_mask_refusals() {
    let valid = X86Features::from_raw(full_valid_cpuid());
    assert_eq!(valid.check_required(), Ok(()));
    assert!(valid.rdrand && valid.rdseed && valid.tsc_deadline && valid.invtsc && valid.umip);

    // Masking ANY required feature MUST fail closed with its exact MissingFeature name.
    let mut no_lm = full_valid_cpuid();
    no_lm.ext1_edx &= !(1 << 29);
    assert_eq!(
        X86Features::from_raw(no_lm).check_required(),
        Err(MissingFeature::LongMode)
    );

    let mut no_nx = full_valid_cpuid();
    no_nx.ext1_edx &= !(1 << 20);
    assert_eq!(
        X86Features::from_raw(no_nx).check_required(),
        Err(MissingFeature::Nx)
    );

    let mut no_smep = full_valid_cpuid();
    no_smep.leaf7_ebx &= !(1 << 7);
    assert_eq!(
        X86Features::from_raw(no_smep).check_required(),
        Err(MissingFeature::Smep)
    );

    let mut no_smap = full_valid_cpuid();
    no_smap.leaf7_ebx &= !(1 << 20);
    assert_eq!(
        X86Features::from_raw(no_smap).check_required(),
        Err(MissingFeature::Smap)
    );

    let mut no_x2apic = full_valid_cpuid();
    no_x2apic.leaf1_ecx &= !(1 << 21);
    assert_eq!(
        X86Features::from_raw(no_x2apic).check_required(),
        Err(MissingFeature::X2Apic)
    );

    // Low max_basic_leaf (< 7) must not accidentally read stale leaf7 bits.
    let mut low_leaf = full_valid_cpuid();
    low_leaf.max_basic_leaf = 1;
    assert_eq!(
        X86Features::from_raw(low_leaf).check_required(),
        Err(MissingFeature::Smep)
    );
}

#[test]
fn fos_64e_entropy_refuses_no_source_and_degenerate_inputs_and_scrubs_transfer() {
    assert_eq!(
        condition_boot_entropy(None, None, None).err(),
        Some(EntropyError::NoQualifyingSource)
    );
    assert_eq!(
        condition_boot_entropy(Some([0u8; 32]), None, None).err(),
        Some(EntropyError::DegenerateInput)
    );
    assert_eq!(
        condition_boot_entropy(Some([0xAAu8; 32]), None, None).err(),
        Some(EntropyError::DegenerateInput)
    );
    assert_eq!(
        condition_boot_entropy(None, Some([0u64; 4]), None).err(),
        Some(EntropyError::DegenerateInput)
    );
    assert_eq!(
        condition_boot_entropy(None, Some([7, 7, 7, 7]), None).err(),
        Some(EntropyError::DegenerateInput)
    );

    let mut fw = [0u8; 32];
    for (i, b) in fw.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(37).wrapping_add(11);
    }
    let mut seed = condition_boot_entropy(Some(fw), Some([1, 2, 3, 4]), None).unwrap();
    assert_eq!(seed.provenance().source_count(), 2);
    assert!(seed.provenance().firmware_rng && seed.provenance().hw_rdrand);
    let d1 = seed.next_u64();
    let d2 = seed.next_u64();
    assert_ne!(d1, d2);
    // fos-4954o: purpose-separated seed derivation is distinct per purpose, distinct across
    // calls, distinct from a different input, and deterministic for the same input.
    let mut s_a = condition_boot_entropy(Some(fw), Some([1, 2, 3, 4]), None).unwrap();
    let mut s_b = condition_boot_entropy(Some(fw), Some([1, 2, 3, 4]), None).unwrap();
    let mut s_c = condition_boot_entropy(Some(fw), Some([1, 2, 3, 5]), None).unwrap();
    let p1 = s_a.derive_purpose_seed(b"frame.nucleus.csprng.v1");
    let p1_same = s_b.derive_purpose_seed(b"frame.nucleus.csprng.v1");
    let p1_other_boot = s_c.derive_purpose_seed(b"frame.nucleus.csprng.v1");
    let p2_same_tag_next = s_a.derive_purpose_seed(b"frame.nucleus.csprng.v1");
    let p2_other_tag = s_b.derive_purpose_seed(b"frame.other.purpose.v1");
    assert_eq!(p1, p1_same);
    assert_ne!(p1, [0u8; 32]);
    assert_ne!(p1, p1_other_boot);
    assert_ne!(p1, p2_same_tag_next);
    assert_ne!(p1, p2_other_tag);
    assert_ne!(p2_same_tag_next, p2_other_tag);
    seed.zeroize();

    scrub_transfer_buffer(&mut fw);
    assert!(fw.iter().all(|&b| b == 0));
}

#[test]
fn fos_64e_paging_wx_non_global_canonicality_and_guard_page_unmap() {
    assert!(is_canonical_48(0x0000_7FFF_FFFF_F000));
    assert!(is_canonical_48(0xFFFF_8000_0000_0000));
    assert!(!is_canonical_48(0x0000_8000_0000_0000));
    assert!(!is_canonical_48(0x0001_0000_0000_0000));
    assert_eq!(
        split_vaddr(0x0000_8000_0000_0000),
        Err(PagingError::NonCanonicalAddress)
    );

    // W^X enforced at construction and validation.
    assert_eq!(
        make_leaf_4k(0x2000, true, true, false),
        Err(PagingError::WritableAndExecutable)
    );
    assert_eq!(
        make_leaf_4k(0x2001, true, false, false),
        Err(PagingError::MisalignedAddress)
    );
    let rw_pte = make_leaf_4k(0x4000, true, false, false).unwrap();
    assert_eq!(validate_leaf_pte(rw_pte), Ok(()));
    assert_ne!(rw_pte & PTE_NO_EXECUTE, 0);
    assert_eq!(rw_pte & PTE_GLOBAL, 0);

    let rx_pte = make_leaf_4k(0x8000, false, true, false).unwrap();
    assert_eq!(validate_leaf_pte(rx_pte), Ok(()));
    assert_eq!(rx_pte & PTE_WRITABLE, 0);
    assert_eq!(rx_pte & PTE_NO_EXECUTE, 0);

    // Seeded global bit or W+X mutant MUST fail validation.
    assert_eq!(
        validate_leaf_pte(rw_pte | PTE_GLOBAL),
        Err(PagingError::GlobalBitForbidden)
    );
    assert_eq!(
        validate_leaf_pte(0x4000 | PTE_PRESENT | PTE_WRITABLE),
        Err(PagingError::WritableAndExecutable)
    );

    // Build full 4 GiB strict W^X early identity table (`RO+X` `.text`, unmapped guard, `RW+NX` rest)!
    let mut tables = EarlyPageTables::empty();
    let text_start = 0x0620_1000;
    let text_end = 0x0620_4000;
    let guard_vaddr = 0x0620_5000;
    let rw_vaddr = 0x0620_6000;
    let info = 0x0621_0000;
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            text_start,
            text_end,
            [guard_vaddr, 0x0620_a000],
            info,
            0x0620_b000,
        )
        .unwrap();
    let (_, _, _, text_idx) = split_vaddr(text_start).unwrap();
    let (_, _, _, guard_idx) = split_vaddr(guard_vaddr).unwrap();
    let (_, _, _, rw_idx) = split_vaddr(rw_vaddr).unwrap();
    assert_eq!(tables.pts[0].entries[guard_idx] & PTE_PRESENT, 0);
    assert_eq!(validate_leaf_pte(tables.pts[0].entries[text_idx]), Ok(()));
    assert_eq!(tables.pts[0].entries[text_idx] & PTE_WRITABLE, 0);
    assert_eq!(tables.pts[0].entries[text_idx] & PTE_NO_EXECUTE, 0);
    assert_eq!(validate_leaf_pte(tables.pts[0].entries[rw_idx]), Ok(()));
    assert_ne!(tables.pts[0].entries[rw_idx] & PTE_NO_EXECUTE, 0);
    let root = 0x000f_f000;
    let idx = split_vaddr(info).unwrap().3;
    assert!(tables.maps_boot_info(root, info));
    assert!(!tables.maps_boot_data(root, info - 1, 2));
    assert!(tables.maps_boot_data(root, info - 1, 1));
    for i in 0..4 {
        let addr = info + i * PAGE_SIZE_4K;
        assert!(!tables.maps_boot_data(root, addr, 1));
        let slot = split_vaddr(addr).unwrap().3;
        assert_eq!(
            tables.pts[0].entries[slot],
            addr | PTE_PRESENT | PTE_NO_EXECUTE
        );
        for bit in [PTE_WRITABLE, PTE_USER, PTE_NO_EXECUTE, PAGE_SIZE_4K] {
            tables.pts[0].entries[slot] ^= bit;
            assert!(!tables.maps_boot_info(root, info));
            tables.pts[0].entries[slot] ^= bit;
        }
    }
    assert!(tables.maps_boot_data(root, info + 4 * PAGE_SIZE_4K, 1));
    assert!(!tables.maps_boot_data(root, 0x0620_9fff, 2));
    assert_eq!(tables.pts[0].entries[10], 0);
    assert!(tables.maps_boot_data(root, 0x0620_b000, 4 * PAGE_SIZE_4K));
    for addr in [
        info + 1,
        guard_vaddr,
        text_start,
        rw_vaddr,
        0x2000_0000,
        3 << 30,
    ] {
        assert!(!tables.maps_boot_info(root, addr));
    }
    let original = tables.pts[0].entries[idx];
    for bit in [
        PTE_PRESENT,
        PTE_NO_EXECUTE,
        PTE_WRITABLE,
        PTE_USER,
        PTE_GLOBAL,
        PAGE_SIZE_4K,
    ] {
        tables.pts[0].entries[idx] = original ^ bit;
        assert!(!tables.maps_boot_info(root, info));
    }
    tables.pts[0].entries[idx] = original;
    assert!(!tables.maps_boot_info(root + PAGE_SIZE_4K, info));
    assert!(tables.maps_boot_data(root, rw_vaddr, 4097));
    assert!(tables.maps_boot_data(root, 0x3fff_ffff, 2));
    assert!(tables.maps_boot_data(root, guard_vaddr - 1, 1));
    assert!(!tables.maps_boot_data(root, guard_vaddr - 1, 2));
    assert!(!tables.maps_boot_data(root, text_start, 1));
    assert!(!tables.maps_boot_data(root, 3 << 30, 1));
    assert!(!tables.maps_boot_data(root, u64::MAX, 2));
    assert!(!tables.maps_boot_data(root, rw_vaddr, 0));
    assert!(!tables.maps_boot_data(root + 4096, rw_vaddr, 1));
    // The first question after threads have run comes when the CPU has used these entries.
    let used = PTE_ACCESSED | PTE_DIRTY;
    let block = (0x2000_0000_u64 >> 21) as usize;
    tables.pml4.entries[0] |= PTE_ACCESSED;
    tables.pdpt.entries[0] |= PTE_ACCESSED;
    tables.pts[0].entries[rw_idx] |= used;
    tables.pds[0].entries[block] |= used;
    assert!(tables.maps_boot_data(root, rw_vaddr, 4097));
    assert!(tables.maps_boot_data(root, 0x2000_0000, 4097));
    for bit in [
        PTE_PRESENT,
        PTE_NO_EXECUTE,
        PTE_WRITABLE,
        PTE_USER,
        PTE_GLOBAL,
    ] {
        tables.pts[0].entries[rw_idx] ^= bit;
        tables.pds[0].entries[block] ^= bit;
        assert!(!tables.maps_boot_data(root, rw_vaddr, 1), "{bit:#x}");
        assert!(!tables.maps_boot_data(root, 0x2000_0000, 1), "{bit:#x}");
        tables.pts[0].entries[rw_idx] ^= bit;
        tables.pds[0].entries[block] ^= bit;
    }
    tables.pts[0].entries[rw_idx] ^= 4096;
    assert!(!tables.maps_boot_data(root, rw_vaddr, 1));
    tables.pdpt.entries[1] = 0;
    assert!(!tables.maps_boot_data(root, 0x3fff_ffff, 2));

    // 2 MiB boundary straddle (`.text` in window N, `guard` in window N+1) MUST succeed!
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            0x061F_E000,
            0x0620_2000,
            [0x0620_5000, 0x061f_c000],
            0x0620_6000,
            0x0620_b000,
        )
        .unwrap();
    assert!(tables.maps_boot_data(root, 0x061f_d000, 4096));
    assert_eq!(tables.pts[1].entries[508], 0);
    assert!(!tables.maps_boot_data(root, 0x061f_d000, 4097));
    assert!(tables.maps_boot_info(root, 0x0620_6000));
    // The handoff alone forces a second split. A huge RW leaf must not
    // survive under the final two pages.
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            text_start,
            text_end,
            [guard_vaddr, 0x0620_a000],
            0x063f_e000,
            0x0620_b000,
        )
        .unwrap();
    assert!(tables.maps_boot_info(root, 0x063f_e000));
    assert!(tables.maps_boot_data(root, 0x0640_2000, 1));
    for bad in [
        guard_vaddr,
        0x0620_a000,
        0x0620_7000,
        0x061f_f000,
        (3 << 30) - 4096,
        3 << 30,
        u64::MAX,
        u64::MAX - 4095,
        text_start,
    ] {
        assert!(
            tables
                .build_identity_4g(
                    0x0010_0000,
                    [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
                    [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
                    text_start,
                    text_end,
                    [guard_vaddr, 0x0620_a000],
                    bad,
                    0x0620_b000,
                )
                .is_err()
        );
    }
    for second in [guard_vaddr, info, text_start, 3 << 30, guard_vaddr + 1] {
        assert!(
            tables
                .build_identity_4g(
                    0x0010_0000,
                    [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
                    [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
                    text_start,
                    text_end,
                    [guard_vaddr, second],
                    info,
                    0x0620_b000,
                )
                .is_err()
        );
    }
    // Overlapping `.text` and `guard_vaddr` MUST fail closed!
    assert_eq!(
        tables.build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            0x0620_1000,
            0x0620_6000,
            [0x0620_5000, 0x0620_a000],
            0x0620_7000,
            0x0620_b000,
        ),
        Err(PagingError::WritableAndExecutable)
    );

    // UEFI GOP framebuffer simulator contracts + EarlyPageTables::map_framebuffer coverage.
    verify_simulator_contracts().unwrap();
    let (mut fb_tables, fb_root) = early_tables();
    let fb_2g = FramebufferInfo {
        base: 0x8000_0000,
        size: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        stride: 1280,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(fb_tables.map_framebuffer(fb_root, fb_2g, 39), Ok(()));
    assert!(fb_tables.maps_framebuffer(fb_root, fb_2g));
    assert!(fb_tables.fb_pdpt.entries.iter().all(|&e| e == 0));
    assert!(fb_tables.fb_pd.entries.iter().all(|&e| e == 0));

    // Non-page-aligned raw size (800x600x4 = 1_920_000, % 4096 == 3072) rounds up cleanly.
    let fb_800 = FramebufferInfo {
        base: 0x8100_0000,
        size: 800 * 600 * 4,
        width: 800,
        height: 600,
        stride: 800,
        format: PixelFormat::Rgbx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(fb_800.page_aligned_size(), 1_921_024);
    assert_eq!(fb_tables.map_framebuffer(fb_root, fb_800, 39), Ok(()));
    assert!(fb_tables.maps_framebuffer(fb_root, fb_800));

    // 3..4 GiB MMIO aperture (e.g., Skylake Surface Book 3000x2000 at 0xC000_0000).
    let fb_3g = FramebufferInfo {
        base: 0xC000_0000,
        size: 3000 * 2000 * 4,
        width: 3000,
        height: 2000,
        stride: 3000,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(fb_tables.map_framebuffer(fb_root, fb_3g, 39), Ok(()));
    assert!(fb_tables.maps_framebuffer(fb_root, fb_3g));

    // >= 4 GiB aperture uses dedicated fb_pd, coexisting cleanly with hi_pd PCI MMIO in another GiB.
    let fb_hi = FramebufferInfo {
        base: 0x40_0000_0000,
        size: 3000 * 2000 * 4,
        width: 3000,
        height: 2000,
        stride: 3000,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(fb_tables.map_framebuffer(fb_root, fb_hi, 39), Ok(()));
    assert!(fb_tables.maps_framebuffer(fb_root, fb_hi));
    assert_eq!(
        fb_tables.map_mmio_high(fb_root, 0x40_4000_0000, 0x20_0000),
        Ok(())
    );
    assert!(fb_tables.maps_framebuffer(fb_root, fb_hi));
    assert!(fb_tables.maps_mmio(fb_root, 0x40_4000_0000, 0x20_0000));
    // Same 1 GiB slot collision with PCI hi_pd fails closed without corrupting framebuffer mapping.
    let before_conflict = snapshot(&fb_tables);
    assert_eq!(
        fb_tables.map_mmio_high(fb_root, 0x40_1000_0000, 0x20_0000),
        Err(PagingError::MmioWindowInUse)
    );
    assert_eq!(snapshot(&fb_tables), before_conflict);
    assert!(fb_tables.maps_framebuffer(fb_root, fb_hi));

    // >= 512 GiB (PML4 index 1) via dedicated fb_pdpt + fb_pd; rejected when phys_bits is too small.
    let (mut fb_tables_hi4, _) = early_tables();
    let fb_512g = FramebufferInfo {
        base: 0x80_0000_0000,
        size: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        stride: 1280,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    let pristine = snapshot(&fb_tables_hi4);
    assert_eq!(
        fb_tables_hi4.map_framebuffer(fb_root, fb_512g, 39),
        Err(PagingError::OutOfEarlyIdentityRange)
    );
    assert_eq!(snapshot(&fb_tables_hi4), pristine);
    assert_eq!(fb_tables_hi4.map_framebuffer(fb_root, fb_512g, 46), Ok(()));
    assert!(fb_tables_hi4.maps_framebuffer(fb_root, fb_512g));

    // Negative controls: split kernel window overlap, 4 GiB / 1 GiB boundary crossings, bad root/phys_bits.
    let fb_split_overlap = FramebufferInfo {
        base: 0x0620_0000,
        size: 800 * 600 * 4,
        width: 800,
        height: 600,
        stride: 800,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(
        fb_tables.map_framebuffer(fb_root, fb_split_overlap, 39),
        Err(PagingError::MmioWindowInUse)
    );
    assert!(!fb_tables.maps_framebuffer(fb_root, fb_split_overlap));
    let fb_cross_4g = FramebufferInfo {
        base: 0xFFE0_0000,
        size: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        stride: 1280,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(
        fb_tables.map_framebuffer(fb_root, fb_cross_4g, 39),
        Err(PagingError::OutOfEarlyIdentityRange)
    );
    let fb_cross_1g = FramebufferInfo {
        base: 0x40_3FE0_0000,
        size: 1280 * 800 * 4,
        width: 1280,
        height: 800,
        stride: 1280,
        format: PixelFormat::Bgrx8888,
    }
    .validate()
    .unwrap();
    assert_eq!(
        fb_tables.map_framebuffer(fb_root, fb_cross_1g, 39),
        Err(PagingError::OutOfEarlyIdentityRange)
    );
    assert_eq!(
        fb_tables.map_framebuffer(fb_root + 1, fb_2g, 39),
        Err(PagingError::MisalignedAddress)
    );
    assert_eq!(
        fb_tables.map_framebuffer(fb_root, fb_2g, 31),
        Err(PagingError::OutOfEarlyIdentityRange)
    );
    assert_eq!(PAGE_SIZE_4K, 4096);
}

#[test]
fn fos_721_idt_descriptors_fixup_lookup_and_markers() {
    let mut idt = Idt::empty();
    let bp_addr = 0xFFFF_8000_0010_1234;
    let pf_addr = 0xFFFF_8000_0010_5678;
    idt.set_gate(VECTOR_BP, bp_addr, 0x38, 0).unwrap();
    idt.set_gate(VECTOR_PF, pf_addr, 0x38, 0).unwrap();
    idt.set_gate(VECTOR_NMI, bp_addr, 0x38, 1).unwrap();
    idt.set_gate(VECTOR_DF, bp_addr, 0x38, 2).unwrap();
    idt.set_gate(VECTOR_MC, bp_addr, 0x38, 3).unwrap();

    assert!(idt.entries[VECTOR_BP].is_present());
    assert_eq!(idt.entries[VECTOR_BP].handler_addr(), bp_addr);
    assert_eq!(idt.entries[VECTOR_PF].handler_addr(), pf_addr);
    let matches = fos_frame_x86_64::idt::boot_info_write_fault;
    let info = 0x0620_6000;
    assert!(matches(info, info, 3));
    assert!(!matches(info, info + 1, 3));
    for bit in 0..64 {
        assert!(!matches(info, info, 3 ^ (1 << bit)));
    }
    assert_eq!(idt.entries[VECTOR_NMI].ist, 1);

    // Non-canonical handler or invalid IST or zero CS selector rejected.
    assert_eq!(
        IdtEntry::interrupt_gate(0x0000_8000_0000_0000, 0x38, 0),
        None
    );
    assert_eq!(IdtEntry::interrupt_gate(bp_addr, 0x38, 8), None);
    assert_eq!(IdtEntry::interrupt_gate(bp_addr, 0, 0), None);

    // Fault fixup lookup & return RIP canonicality (§6.5).
    let table = [FaultFixup {
        fault_ip: 0x0610_0100,
        recover_ip: 0x0610_0108,
    }];
    assert_eq!(lookup_fixup(&table, 0x0610_0100), Some(0x0610_0108));
    assert_eq!(lookup_fixup(&table, 0x0610_0104), None);
    assert!(validate_return_rip(0x0000_7FFF_FFFF_F000, true));
    assert!(!validate_return_rip(0xFFFF_8000_0000_0000, true));
    assert!(!validate_return_rip(0x0000_8000_0000_0000, false));

    assert!(is_valid_attempt("frm02-clean-1"));
    assert!(!is_valid_attempt("bad attempt"));
    let line = format_marker("trap", "frm02-clean-1", "bp_vector=3 pf_vector=14", true).unwrap();
    assert_eq!(
        line.as_str(),
        "FOS_BOOT:trap arch=x86_64 attempt=frm02-clean-1 bp_vector=3 pf_vector=14 ok\n"
    );

    // This exceeded the old 256-byte buffer and silently lost the final
    // serial record even after all system calls and a clean QEMU shutdown.
    let attempt = "a".repeat(64);
    let details = concat!(
        "granule=4096 status=brought_up frames=100000 restored=100000 passes=2 ",
        "elf=1 bootfs=1 file=1 root=1 workers=2 turns=4 resumes=2 idle=1 ",
        "user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 ",
        "heap=64 slab=1 reclaimed=64 ticks=4 guards=2"
    );
    assert!(is_valid_attempt(&attempt));
    let ready = format_marker("ready", &attempt, details, true).unwrap();
    assert_eq!(
        ready.as_str(),
        format!("FOS_BOOT:ready arch=x86_64 attempt={attempt} {details} ok\n")
    );
    assert!(format_marker("ready", &attempt, &details.repeat(2), true).is_err());
    // fos-a5cnf: the widest ready record a verifier can provoke still leaves 64 bytes free.
    // NET.01 adds the lab TCP and HTTP results (`fos-boot` main.rs); the widest pair is a
    // failed echo with the longest probe reason next to a served page.
    let widest = format!(
        "{details} tcp=err:probe_no_interrupt http=ok:200:65535:0123456789abcdef {}",
        "h".repeat(63)
    );
    assert_eq!(
        ready_line(&attempt, &widest, true).unwrap().as_str(),
        format!("FOS_BOOT:ready arch=x86_64 attempt={attempt} {widest} ok\n")
    );
    // Only the ready record has that room; every other line keeps the smaller buffer.
    assert!(format_marker("ready", &attempt, &widest, true).is_err());
    // fos-lbmwn: a line that cannot fit still prints, as the stage's short failure.
    assert_eq!(
        marker_line("ready", &attempt, details, true)
            .unwrap()
            .as_str(),
        ready.as_str()
    );
    assert_eq!(
        marker_line("ready", &attempt, &details.repeat(2), true)
            .unwrap()
            .as_str(),
        format!("FOS_BOOT:ready arch=x86_64 attempt={attempt} reason=marker_overflow fail\n")
    );
}

/// The live layout of the existing paging test: text 0x0620_1000..0x0620_4000,
/// guards at 0x0620_5000 and 0x0620_a000, BootInfo at 0x0621_0000.
/// The bundle on the heap: with a leaf table for each block of the loaded
/// window it is too large for many copies on a test thread's stack.
fn early_tables() -> (Box<EarlyPageTables>, u64) {
    let mut tables = Box::new(EarlyPageTables::empty());
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            0x0620_1000,
            0x0620_4000,
            [0x0620_5000, 0x0620_a000],
            0x0621_0000,
            0x0620_b000,
        )
        .unwrap();
    (tables, 0x000f_f000)
}

fn image() -> UserImage {
    UserImage {
        program: 0x0620_1000,
        gateway: 0x0620_2000,
        stack: 0x0620_b000,
        info: 0x0621_0000,
        boot_file: true,
    }
}

/// The tables of the bundle in the order in which they lie in memory.
fn tables_of(t: &EarlyPageTables) -> Vec<&PageTable> {
    let mut tables = vec![&t.pml4, &t.pdpt];
    tables.extend(t.pds.iter().chain(&t.pts));
    tables.extend([&t.hi_pdpt, &t.hi_pd, &t.pt_dev, &t.fb_pdpt, &t.fb_pd]);
    tables.extend([&t.probe_pdpt, &t.probe_pd, &t.probe_pt]);
    tables.extend([&t.program.pml4, &t.program.pdpt, &t.program.pd]);
    tables.extend(&t.program.pts);
    // After them comes where the leaf tables of the pool are.
    assert_eq!((tables.len() + 1) * 4096, size_of::<EarlyPageTables>());
    tables
}

/// Every table of the bundle, to show a refusal changed none of them.
fn snapshot(t: &EarlyPageTables) -> Vec<[u64; 512]> {
    tables_of(t).iter().map(|table| table.entries).collect()
}

/// A leaf that a walk found: its address, its frame and its size, and whether
/// all levels let ring 3 in, let a write through and let code run.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Reached {
    at: u64,
    frame: u64,
    bytes: u64,
    user: bool,
    write: bool,
    run: bool,
}

/// The entries of the pool's leaf table at this address, if one is there.
fn pool_table(t: &EarlyPageTables, at: u64) -> Option<[u64; 512]> {
    let mut tables = t.leaves?.as_chunks::<512>().0.iter();
    let table = tables.find(|table| table.as_ptr().addr() as u64 == at)?;
    Some(core::array::from_fn(|i| table[i].load(Ordering::Relaxed)))
}

/// Go from the top-level table at `top` to each leaf, as the CPU does, in the
/// bundle at `root` and the pool's leaf tables. The second answer has each link
/// that leads elsewhere.
fn walk(t: &EarlyPageTables, root: u64, top: u64) -> (Vec<Reached>, Vec<(u64, u64)>) {
    let tables = tables_of(t);
    let (mut leaves, mut out) = (Vec::new(), Vec::new());
    let mut todo = vec![(top, 39u32, 0u64, [true; 3])];
    while let Some((table, shift, base, [user, write, run])) = todo.pop() {
        let found = table.checked_sub(root).map(|offset| offset as usize / 4096);
        let own = found.and_then(|n| tables.get(n)).map(|own| own.entries);
        let Some(entries) = own.or_else(|| pool_table(t, table)) else {
            out.push((base, table));
            continue;
        };
        for (i, entry) in entries.into_iter().enumerate() {
            if entry & PTE_PRESENT == 0 {
                continue;
            }
            let at = base | (i as u64) << shift;
            let user = user && entry & PTE_USER != 0;
            let write = write && entry & PTE_WRITABLE != 0;
            let run = run && entry & PTE_NO_EXECUTE == 0;
            let bytes = 1u64 << shift;
            let frame = entry & 0x000F_FFFF_FFFF_F000 & !(bytes - 1);
            if shift == 12 || entry & PTE_HUGE != 0 {
                leaves.push(Reached {
                    at,
                    frame,
                    bytes,
                    user,
                    write,
                    run,
                });
            } else {
                let next = entry & 0x000F_FFFF_FFFF_F000;
                todo.push((next, shift - 9, at, [user, write, run]));
            }
        }
    }
    leaves.sort();
    out.sort();
    (leaves, out)
}

/// The fixture's layout with the user data at `user_data` and BootInfo at
/// `info`.
fn build_with(t: &mut EarlyPageTables, info: u64, user_data: u64) -> Result<(), PagingError> {
    t.build_identity_4g(
        0x0010_0000,
        [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
        [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
        0x0620_1000,
        0x0620_4000,
        [0x0620_5000, 0x0620_a000],
        info,
        user_data,
    )
}

#[test]
fn fos_anc01_user_data_across_a_2mib_boundary_gets_its_own_window() {
    // The ts1 placement: the stack and control page end the text block and
    // the file window starts the next one, which nothing else splits.
    let root = 0x000f_f000;
    let stack = 0x063f_e000;
    let image = UserImage { stack, ..image() };
    let window = stack + 2 * PAGE_SIZE_4K;
    assert_eq!(window, 0x0640_0000);
    let mut tables = EarlyPageTables::empty();
    build_with(&mut tables, image.info, stack).unwrap();
    // The next block is split too, every leaf still kernel RW + NX, and the
    // text block keeps its guards and handoff pages.
    let block = (0x0640_0000u64 >> 21) as usize;
    assert_eq!(
        tables.pds[0].entries[block],
        0x0010_6000 | PTE_PRESENT | PTE_WRITABLE
    );
    assert!(tables.maps_boot_data(root, window, 512 * PAGE_SIZE_4K));
    assert!(tables.maps_boot_data(root, stack - PAGE_SIZE_4K, 3 * PAGE_SIZE_4K));
    assert!(tables.maps_boot_info(root, image.info));
    for guard in [0x0620_5000, 0x0620_a000] {
        assert_eq!(tables.pts[0].entries[split_vaddr(guard).unwrap().3], 0);
    }
    assert_eq!(tables.install_user_image(root, image), Ok(()));
    assert!(tables.maps_user_image(root, image));
    let user = PTE_PRESENT | PTE_USER;
    let a = |t: &EarlyPageTables, addr: u64| t.pts[0].entries[split_vaddr(addr).unwrap().3];
    assert_eq!(a(&tables, image.program), image.program | user);
    assert_eq!(a(&tables, image.gateway), image.gateway | user);
    assert_eq!(
        a(&tables, stack),
        stack | user | PTE_WRITABLE | PTE_NO_EXECUTE
    );
    assert_eq!(
        a(&tables, stack + PAGE_SIZE_4K),
        (stack + PAGE_SIZE_4K) | user | PTE_NO_EXECUTE
    );
    // The file window aliases the sealed body; its neighbours stay kernel
    // data, and the handoff pages stay supervisor RO + NX.
    assert_eq!(
        tables.pts[1].entries[0],
        (image.info + 3 * PAGE_SIZE_4K) | user | PTE_NO_EXECUTE
    );
    assert!(tables.maps_boot_data(root, window + PAGE_SIZE_4K, 511 * PAGE_SIZE_4K));
    assert!(tables.maps_boot_data(root, stack - PAGE_SIZE_4K, PAGE_SIZE_4K));
    assert!(tables.maps_boot_info(root, image.info));
    assert!(!tables.maps_boot_data(root, window, 1));
    assert_eq!(tables.pds[0].entries[block] & PTE_USER, PTE_USER);

    // Up to four windows are split (fos-w6zq5): BootInfo ends in the next
    // block, and the user data lies one or two blocks on.
    let good = snapshot(&tables);
    let mut shared = EarlyPageTables::empty();
    for (info, user_data) in [
        (0x063f_e000, 0x0680_0000),
        (0x063f_e000, 0x063f_f000 + 0x20_0000),
        (0x063f_e000, 0x067f_f000),
    ] {
        build_with(&mut shared, info, user_data).unwrap();
        assert!(shared.maps_boot_info(root, info), "{user_data:#x}");
        let bytes = USER_DATA_PAGES * PAGE_SIZE_4K;
        assert!(
            shared.maps_boot_data(root, user_data, bytes),
            "{user_data:#x}"
        );
        assert!(
            shared.maps_boot_data(root, 0x0620_6000, PAGE_SIZE_4K),
            "{user_data:#x}"
        );
    }
    // A fifth is refused before anything is written: BootInfo and the user
    // data each cross into blocks of their own.
    assert_eq!(
        build_with(&mut tables, 0x065f_e000, 0x069f_f000),
        Err(PagingError::OutOfEarlyIdentityRange)
    );
    assert!(snapshot(&tables) == good);
    // The same crossing beside BootInfo's block needs no third window.
    build_with(&mut shared, 0x063f_e000, 0x0640_2000).unwrap();
    assert!(shared.maps_boot_info(root, 0x063f_e000));
    assert!(shared.maps_boot_data(root, 0x0640_2000, 3 * PAGE_SIZE_4K));
    // Misaligned, past the identity RAM, or wrapping user data is refused,
    // and so is a misaligned directory, all before anything is written.
    for (user_data, want) in [
        (stack + 8, PagingError::MisalignedAddress),
        (
            (3 << 30) - 2 * PAGE_SIZE_4K,
            PagingError::OutOfEarlyIdentityRange,
        ),
        (u64::MAX - 0xFFF, PagingError::OutOfEarlyIdentityRange),
    ] {
        assert_eq!(build_with(&mut tables, image.info, user_data), Err(want));
        assert!(snapshot(&tables) == good, "{user_data:#x}");
    }
    // The last pages below the cached gigabytes still fit, in a second window.
    let last = (3 << 30) - USER_DATA_PAGES * PAGE_SIZE_4K;
    build_with(&mut tables, image.info, last).unwrap();
    assert!(tables.maps_boot_data(root, last, USER_DATA_PAGES * PAGE_SIZE_4K));
    let good = snapshot(&tables);
    assert_eq!(
        tables.build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3008, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            0x0620_1000,
            0x0620_4000,
            [0x0620_5000, 0x0620_a000],
            image.info,
            stack,
        ),
        Err(PagingError::MisalignedAddress)
    );
    assert!(snapshot(&tables) == good);
}

#[test]
fn fos_w6zq5_an_image_across_three_blocks_still_maps() {
    // The kernel loaded 1.5 MiB into a block: its text crosses into the next
    // one, and its guards, BootInfo and user data lie in the third, as on the
    // boots that stopped at `early_page_table_build_failed`.
    let root = 0x000f_f000;
    let (text_start, text_end) = (0x0618_1000, 0x062f_8000);
    let guards = [0x0641_0000, 0x0642_0000];
    let (info, user_data) = (0x0643_0000, 0x0644_0000);
    let mut tables = EarlyPageTables::empty();
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            [0x0010_5000, 0x0010_6000, 0x0010_7000, 0x0010_8000],
            text_start,
            text_end,
            guards,
            info,
            user_data,
        )
        .unwrap();
    // The guards' block was split first, then the two of the text.
    let link = |split: u64| (0x0010_5000 + split * PAGE_SIZE_4K) | PTE_PRESENT | PTE_WRITABLE;
    let block = |addr: u64| (addr >> 21) as usize;
    assert_eq!(tables.pds[0].entries[block(guards[0])], link(0));
    assert_eq!(tables.pds[0].entries[block(text_start)], link(1));
    assert_eq!(tables.pds[0].entries[block(text_end)], link(2));
    // Text is RO + X in both of its blocks, to its last page.
    let leaf = |split: usize, addr: u64| tables.pts[split].entries[split_vaddr(addr).unwrap().3];
    for (split, page) in [
        (1, text_start),
        (1, 0x061f_f000),
        (2, 0x0620_0000),
        (2, text_end - PAGE_SIZE_4K),
    ] {
        let pte = leaf(split, page);
        let bits = PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE;
        assert_eq!(pte & bits, PTE_PRESENT, "{page:#x}");
        assert_eq!(validate_leaf_pte(pte), Ok(()), "{page:#x}");
    }
    // What follows is RW + NX, the guards are unmapped and BootInfo is
    // RO + NX.
    assert!(tables.maps_boot_data(root, text_end, guards[0] - text_end));
    assert!(!tables.maps_boot_data(root, text_end - PAGE_SIZE_4K, 1));
    for guard in guards {
        assert_eq!(leaf(0, guard), 0, "{guard:#x}");
    }
    assert!(tables.maps_boot_info(root, info));
    let bytes = USER_DATA_PAGES * PAGE_SIZE_4K;
    assert!(tables.maps_boot_data(root, user_data, bytes));
    assert!(tables.pts[3].entries.iter().all(|&entry| entry == 0));
}

#[test]
fn fos_qjph_msix_table_page_alone_becomes_uncached_in_its_block() {
    // q35 puts a virtio function's MSI-X table in BAR1, in the gigabyte the
    // identity map caches.
    let (mut tables, root) = early_tables();
    let page = 0x8101_1000;
    let block = page & !0x1F_FFFF;
    let (gb, pd) = (2, ((page >> 21) & 511) as usize);
    let cached = block | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | PTE_HUGE;
    assert_eq!(tables.pds[gb].entries[pd], cached);
    assert!(!tables.maps_uncached_page(root, page));
    // The CPU may have set accessed and dirty bits on the block.
    tables.pds[gb].entries[pd] |= PTE_ACCESSED | PTE_DIRTY;
    let before = snapshot(&tables);
    tables.map_uncached_page(root, page).unwrap();
    let table = root + std::mem::offset_of!(EarlyPageTables, pt_dev) as u64;
    assert_eq!(
        tables.pds[gb].entries[pd],
        table | PTE_PRESENT | PTE_WRITABLE
    );
    assert!(tables.maps_uncached_page(root, page));
    for (i, &leaf) in tables.pt_dev.entries.iter().enumerate() {
        let addr = block + i as u64 * PAGE_SIZE_4K;
        let kind = if addr == page {
            PTE_WRITE_THROUGH | PTE_CACHE_DISABLE
        } else {
            0
        };
        assert_eq!(
            leaf,
            addr | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | kind,
            "{addr:#x}"
        );
        assert_eq!(validate_leaf_pte(leaf), Ok(()));
    }
    // Nothing else changed.
    let after = snapshot(&tables);
    let changed: Vec<usize> = (0..before.len())
        .filter(|&i| before[i] != after[i])
        .collect();
    // The gigabyte's directory (2 + 2) and pt_dev (12).
    assert_eq!(changed, [4, 12]);
    // Accessed and dirty bits on the new leaves are the CPU's.
    let idx = ((page >> 12) & 511) as usize;
    tables.pt_dev.entries[idx] |= PTE_ACCESSED | PTE_DIRTY;
    assert!(tables.maps_uncached_page(root, page));
    // Any other bit on any leaf, the link, or another page is refused.
    for (i, bit) in [
        (idx, PTE_CACHE_DISABLE),
        (idx, PTE_WRITE_THROUGH),
        (idx, PTE_NO_EXECUTE),
        (idx, PTE_WRITABLE),
        (idx, PTE_USER),
        (idx, PAGE_SIZE_4K),
        (idx - 1, PTE_CACHE_DISABLE),
        (idx + 1, PTE_WRITE_THROUGH),
        (0, PTE_GLOBAL),
        (511, PTE_PRESENT),
    ] {
        tables.pt_dev.entries[i] ^= bit;
        assert!(!tables.maps_uncached_page(root, page), "{i} ^ {bit:#x}");
        tables.pt_dev.entries[i] ^= bit;
    }
    assert!(tables.maps_uncached_page(root, page));
    assert!(!tables.maps_uncached_page(root, page + PAGE_SIZE_4K));
    assert!(!tables.maps_uncached_page(root, page + 8));
    assert!(!tables.maps_uncached_page(root + PAGE_SIZE_4K, page));
    tables.pds[gb].entries[pd] ^= PTE_HUGE;
    assert!(!tables.maps_uncached_page(root, page));
    tables.pds[gb].entries[pd] ^= PTE_HUGE;
    tables.pdpt.entries[gb] ^= PAGE_SIZE_4K;
    assert!(!tables.maps_uncached_page(root, page));
    tables.pdpt.entries[gb] ^= PAGE_SIZE_4K;
    tables.pml4.entries[0] ^= PAGE_SIZE_4K;
    assert!(!tables.maps_uncached_page(root, page));
    tables.pml4.entries[0] ^= PAGE_SIZE_4K;
    assert!(tables.maps_uncached_page(root, page));

    // Only one block is ever split, and splitting twice is refused, each
    // without a change.
    let split = snapshot(&tables);
    for (pa, want) in [
        (page, PagingError::MmioWindowInUse),
        (page + PAGE_SIZE_4K, PagingError::MmioWindowInUse),
        (0x8160_0000, PagingError::MmioWindowInUse),
    ] {
        assert_eq!(tables.map_uncached_page(root, pa), Err(want), "{pa:#x}");
        assert!(snapshot(&tables) == split, "{pa:#x}");
    }
    // A block that is not the pristine cached leaf, a misaligned page, one
    // outside the cached gigabytes or under another root is refused without
    // a change.
    let ram_block = 0x0620_0000 >> 21;
    for (pa, rootp, tweak, want) in [
        (page + 8, root, None, PagingError::MisalignedAddress),
        (3 << 30, root, None, PagingError::OutOfEarlyIdentityRange),
        (
            0xFEE0_0000,
            root,
            None,
            PagingError::OutOfEarlyIdentityRange,
        ),
        (
            page,
            root + PAGE_SIZE_4K,
            None,
            PagingError::OutOfEarlyIdentityRange,
        ),
        (0x0620_5000, root, None, PagingError::MmioWindowInUse),
        (page, root, Some(PTE_USER), PagingError::MmioWindowInUse),
        (
            page,
            root,
            Some(PTE_CACHE_DISABLE),
            PagingError::MmioWindowInUse,
        ),
        (page, root, Some(PTE_HUGE), PagingError::MmioWindowInUse),
        (
            page,
            root,
            Some(PAGE_SIZE_4K << 9),
            PagingError::MmioWindowInUse,
        ),
    ] {
        let (mut fresh, _) = early_tables();
        if let Some(bit) = tweak {
            fresh.pds[gb].entries[pd] ^= bit;
        }
        let before = snapshot(&fresh);
        assert_eq!(fresh.map_uncached_page(rootp, pa), Err(want), "{pa:#x}");
        assert!(snapshot(&fresh) == before, "{pa:#x}");
    }
    let (fresh, _) = early_tables();
    assert_ne!(fresh.pds[0].entries[ram_block] & PTE_HUGE, PTE_HUGE);
}

#[test]
fn fos_10ij_x86_user_leaves_convert_in_place_and_recheck_exactly() {
    let (mut tables, root) = early_tables();
    let image = image();
    let bare = UserImage {
        boot_file: false,
        ..image
    };
    let leaf = |t: &EarlyPageTables, addr: u64| t.pts[0].entries[split_vaddr(addr).unwrap().3];
    let window = image.stack + 2 * PAGE_SIZE_4K;
    let (mut empty, _) = early_tables();
    empty.install_user_image(root, bare).unwrap();
    assert!(empty.maps_user_image(root, bare));
    assert!(!empty.maps_user_image(root, image));
    assert_eq!(leaf(&empty, window), 0);
    assert!(!tables.maps_user_image(root, image));
    assert_eq!(tables.install_user_image(root, image), Ok(()));
    assert!(tables.maps_user_image(root, image));
    // The handoff page and ordinary kernel data stay supervisor-only. A user
    // leaf is no longer kernel boot data, so the exact check refuses it.
    assert!(tables.maps_boot_info(root, image.info));
    assert!(tables.maps_boot_data(root, 0x0620_6000, 1));
    assert!(!tables.maps_boot_data(root, image.stack, 1));
    let user = PTE_PRESENT | PTE_USER;
    assert_eq!(leaf(&tables, image.program), image.program | user);
    assert_eq!(leaf(&tables, image.gateway), image.gateway | user);
    assert_eq!(
        leaf(&tables, image.stack),
        image.stack | user | PTE_WRITABLE | PTE_NO_EXECUTE
    );
    assert_eq!(
        leaf(&tables, image.stack + PAGE_SIZE_4K),
        (image.stack + PAGE_SIZE_4K) | user | PTE_NO_EXECUTE
    );
    assert_eq!(
        leaf(&tables, window),
        (image.info + 3 * PAGE_SIZE_4K) | user | PTE_NO_EXECUTE
    );
    assert!(!tables.maps_user_image(root, bare));
    assert!(!tables.maps_boot_data(root, window, 1));
    for addr in [
        image.program,
        image.gateway,
        image.stack,
        image.stack + PAGE_SIZE_4K,
    ] {
        assert_eq!(validate_leaf_pte(leaf(&tables, addr)), Ok(()));
    }
    assert_eq!(leaf(&tables, 0x0620_3000) & PTE_USER, 0);
    // The CPU sets accessed and dirty bits once CR3 is live. Only those are ignored.
    let idx = split_vaddr(image.stack).unwrap().3;
    tables.pts[0].entries[idx] |= PTE_ACCESSED | PTE_DIRTY;
    tables.pml4.entries[0] |= PTE_ACCESSED;
    assert!(tables.maps_user_image(root, image));
    // Every seeded change to a user leaf, its links or the handoff page is refused.
    for (addr, bit) in [
        (image.program, PTE_USER),
        (image.program, PTE_WRITABLE),
        (image.gateway, PTE_NO_EXECUTE),
        (image.stack, PTE_NO_EXECUTE),
        (image.stack, PTE_GLOBAL),
        (image.stack + PAGE_SIZE_4K, PTE_WRITABLE),
        (window, PTE_WRITABLE),
        (window, PTE_NO_EXECUTE),
        (window, PTE_GLOBAL),
        (window, PTE_USER),
        (window, PAGE_SIZE_4K),
        (image.info, PTE_USER),
        (image.info, PTE_WRITABLE),
        (image.info + PAGE_SIZE_4K, PTE_NO_EXECUTE),
        (image.info + 2 * PAGE_SIZE_4K, PTE_WRITABLE),
        (image.info + 3 * PAGE_SIZE_4K, PTE_USER),
    ] {
        let idx = split_vaddr(addr).unwrap().3;
        tables.pts[0].entries[idx] ^= bit;
        assert!(!tables.maps_user_image(root, image), "{addr:#x} ^ {bit:#x}");
        tables.pts[0].entries[idx] ^= bit;
    }
    assert!(tables.maps_user_image(root, image));
    tables.pdpt.entries[0] &= !PTE_USER;
    assert!(!tables.maps_user_image(root, image));
    assert!(!tables.maps_user_image(root + PAGE_SIZE_4K, image));

    // Conversion requires the exact pristine leaves: RO+X code, RW+NX data.
    for bad in [
        UserImage {
            program: 0x0620_6000,
            ..image
        }, // RW data cannot become user code
        UserImage {
            stack: 0x0620_3000,
            ..image
        }, // text cannot become a stack
        UserImage {
            stack: 0x0620_9000,
            ..image
        }, // control page would be a guard
        UserImage {
            stack: 0x0620_e000,
            ..image
        }, // file window would replace BootInfo
        UserImage {
            stack: image.info + PAGE_SIZE_4K,
            ..image
        }, // a payload leaf cannot be repurposed for userspace
        UserImage {
            gateway: image.program,
            ..image
        }, // overlapping pages
        UserImage {
            program: 0x0620_1800,
            ..image
        }, // misaligned
        UserImage {
            info: 0x0620_6000,
            ..image
        }, // not the read-only handoff page
        UserImage {
            stack: 0x2000_0000,
            ..image
        }, // outside the 4 KiB windows
        UserImage {
            program: 0,
            ..image
        },
    ] {
        let (mut fresh, root) = early_tables();
        assert!(fresh.install_user_image(root, bad).is_err(), "{bad:x?}");
    }
}

#[test]
fn fos_10ij_x86_entry_plans_validate_before_privilege_transition() {
    let image = image();
    let handle = (7 << 32) | 3;
    let launch = UserStep::Start { handle };
    assert_eq!(image.plan(UserStep::Start { handle: 0 }), None);
    assert_eq!(image.plan(UserStep::AfterYield { handle: 0 }), None);
    assert_eq!(image.plan(UserStep::AfterDuplicate { handle: 0 }), None);
    assert_eq!(
        image.plan(UserStep::AfterReplace {
            old: handle,
            handle
        }),
        None
    );
    assert_eq!(image.plan(UserStep::AfterStaleCopy { handle: 0 }), None);
    assert_eq!(
        image.plan(UserStep::AfterDuplicateClose { handle: 0 }),
        None
    );
    assert_eq!(image.plan(UserStep::AfterClose { handle: 0 }), None);
    let bare = UserImage {
        boot_file: false,
        ..image
    };
    assert_eq!(bare.plan(UserStep::BootFile), None);
    let file = image.plan(UserStep::BootFile).unwrap();
    assert_eq!(file.pc, image.program + 256);
    assert_eq!(file.sp, image.stack + PAGE_SIZE_4K);
    assert_eq!(file.value, image.stack + 2 * PAGE_SIZE_4K);
    assert_eq!(file.transfer, UserReturnPlan::CheckedIretqWithFixup);
    assert!(
        !UserImage {
            info: (3 << 30) - 4096,
            ..image
        }
        .valid()
    );
    for index in 0..4 {
        let alias = image.info + index * PAGE_SIZE_4K;
        for bad in [
            UserImage {
                stack: alias,
                ..image
            },
            UserImage {
                gateway: alias,
                ..image
            },
            UserImage {
                program: alias,
                ..image
            },
        ] {
            assert_eq!(bad.plan(launch), None, "{bad:x?}");
        }
    }
    let top = image.stack + PAGE_SIZE_4K;
    let iretq = UserReturnPlan::CheckedIretqWithFixup;
    assert_eq!(
        image.plan(UserStep::Isolation),
        Some(EntryPlan {
            transfer: iretq,
            pc: image.program,
            sp: top,
            value: image.info,
            flags: user::USER_RFLAGS,
        })
    );
    assert_eq!(
        image.plan(launch),
        Some(EntryPlan {
            transfer: iretq,
            pc: image.program + 8,
            sp: top,
            value: handle,
            flags: user::USER_RFLAGS,
        })
    );
    assert_eq!(
        image.plan(UserStep::AfterYield { handle }),
        Some(EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: image.gateway + THREAD_YIELD_OFFSET + 2,
            sp: top - 16,
            value: 0,
            flags: user::USER_RFLAGS,
        })
    );
    let copy = 2u64 << 32;
    assert_eq!(
        image.plan(UserStep::AfterDuplicate { handle: copy }),
        Some(EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: image.gateway + 32 + 2,
            sp: top - 16,
            value: copy,
            flags: user::USER_RFLAGS,
        })
    );
    let replacement = 3u64 << 32;
    assert_eq!(
        image.plan(UserStep::AfterReplace {
            old: copy,
            handle: replacement
        }),
        Some(EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: image.gateway + 48 + 2,
            sp: top - 64,
            value: replacement,
            flags: user::USER_RFLAGS,
        })
    );
    for (step, depth, value) in [
        (
            UserStep::AfterStaleCopy {
                handle: replacement,
            },
            64,
            0x1_0000_0010,
        ),
        (UserStep::AfterDuplicateClose { handle }, 48, 0),
        (UserStep::AfterClose { handle }, 16, 0),
        (UserStep::AfterBadHandle, 32, 0x1_0000_0010),
    ] {
        assert_eq!(
            image.plan(step),
            Some(EntryPlan {
                transfer: UserReturnPlan::Sysret,
                pc: image.gateway + 16 + 2,
                sp: top - depth,
                value,
                flags: user::USER_RFLAGS,
            })
        );
    }
    assert_eq!(
        UserImage {
            info: image.program,
            ..image
        }
        .plan(launch),
        None
    );

    // The installed context: exact ring-3 selectors, IF set, nothing else. SYSRET
    // only when RCX is the RIP the call left and the kernel did not build it.
    let resumed = user::context(image.gateway + THREAD_YIELD_OFFSET + 2, top - 16, false);
    assert_eq!(
        resumed.validate(AddrWidth::Bits48),
        Ok(UserReturnPlan::Sysret)
    );
    assert_eq!(
        user::context(image.program, top, true).validate(AddrWidth::Bits48),
        Ok(iretq)
    );
    // Noncanonical or kernel-half RCX/RSP and privileged flags fail closed first.
    for (pc, sp) in [
        (1 << 47, top),
        (0xffff_8000_0000_0000, top),
        (image.program, 1 << 47),
    ] {
        assert!(
            user::context(pc, sp, false)
                .validate(AddrWidth::Bits48)
                .is_err(),
            "{pc:#x} {sp:#x}"
        );
    }
    for flags in [
        0x2,
        0x202 | 0x3000,
        0x202 | 0x4000,
        0x202 | 0x4_0000,
        0x202 | 0x100,
    ] {
        let mut ctx = resumed;
        ctx.rflags = flags;
        assert!(ctx.validate(AddrWidth::Bits48).is_err(), "{flags:#x}");
    }
    let mut kernel_cs = resumed;
    kernel_cs.cs = user::KERNEL_CODE;
    assert!(kernel_cs.validate(AddrWidth::Bits48).is_err());
    let mut skewed = resumed;
    skewed.rcx += 1;
    assert_eq!(skewed.validate(AddrWidth::Bits48), Ok(iretq));
}

#[test]
fn fos_10ij_x86_traps_accept_only_the_exact_site_state_and_order() {
    let image = image();
    let top = image.stack + PAGE_SIZE_4K;
    // Values observed on QEMU: the #PF image carries RF, SYSCALL's R11 does not.
    let isolation = UserTrap {
        pc: image.program,
        sp: top,
        status: 0x1_0202,
        syndrome: user::USER_READ_PROTECTION,
        far: image.info,
        value: image.info,
        mask: 0,
        regs: [0; 16],
    };
    let start = UserTrap {
        pc: image.gateway + THREAD_YIELD_OFFSET + 2,
        sp: top - 16,
        status: 0x206,
        syndrome: user::SYSCALL_SYNDROME,
        far: 0,
        value: 42,
        mask: 0,
        regs: [0; 16],
    };
    let handle = (7 << 32) | 3;
    let launch = UserStep::Start { handle };
    let duplicate = UserTrap {
        pc: image.gateway + 32 + 2,
        value: handle,
        mask: 1,
        ..start
    };
    let close = UserTrap {
        pc: image.gateway + HANDLE_CLOSE_OFFSET + 2,
        value: handle,
        ..start
    };
    let copy = 2u64 << 32;
    let replace = UserTrap {
        pc: image.gateway + 48 + 2,
        value: copy,
        sp: top - 64,
        ..close
    };
    let stale_copy = UserTrap {
        pc: close.pc,
        ..replace
    };
    let replacement = 3u64 << 32;
    let close_replacement = UserTrap {
        value: replacement,
        sp: top - 48,
        ..close
    };
    let retry = UserTrap {
        sp: top - 32,
        ..close
    };
    let exit = UserTrap {
        pc: image.gateway + THREAD_EXIT_OFFSET + 2,
        sp: top,
        status: 0x246,
        value: 0,
        ..start
    };
    assert_eq!(user::USER_READ_PROTECTION, (14 << 32) | 5);
    let store = UserTrap {
        pc: image.program + 320,
        syndrome: (14 << 32) | 7,
        far: top + 4096,
        value: top + 4096,
        ..isolation
    };
    assert!(
        !UserImage {
            boot_file: false,
            ..image
        }
        .accepts(UserStep::BootFile, store)
    );
    assert!(!image.accepts(
        UserStep::BootFile,
        UserTrap {
            syndrome: user::USER_READ_PROTECTION,
            ..store
        }
    ));
    let steps = [
        (UserStep::Isolation, isolation),
        (launch, start),
        (UserStep::AfterYield { handle }, duplicate),
        (UserStep::AfterDuplicate { handle: copy }, replace),
        (
            UserStep::AfterReplace {
                old: copy,
                handle: replacement,
            },
            stale_copy,
        ),
        (
            UserStep::AfterStaleCopy {
                handle: replacement,
            },
            close_replacement,
        ),
        (UserStep::AfterDuplicateClose { handle }, close),
        (UserStep::AfterClose { handle }, retry),
        (UserStep::AfterBadHandle, exit),
        (UserStep::BootFile, store),
    ];
    for (i, &(step, trap)) in steps.iter().enumerate() {
        assert!(image.accepts(step, trap), "{step:?}");
        if trap.syndrome == user::SYSCALL_SYNDROME {
            for mask in [trap.mask ^ 1, 3, 5, u64::MAX] {
                assert!(!image.accepts(step, UserTrap { mask, ..trap }));
            }
        }
        // A trap is accepted only for its own step: order cannot be skipped.
        for (j, &(other, _)) in steps.iter().enumerate() {
            assert_eq!(image.accepts(other, trap), i == j, "{step:?} as {other:?}");
        }
        let mutants = [
            UserTrap {
                pc: trap.pc + 1,
                ..trap
            },
            UserTrap {
                pc: trap.pc - 1,
                ..trap
            },
            UserTrap {
                sp: trap.sp - 8,
                ..trap
            },
            UserTrap {
                value: trap.value ^ 1,
                ..trap
            },
            UserTrap {
                far: trap.far ^ 0x1000,
                ..trap
            },
            UserTrap {
                syndrome: user::fault_syndrome(6, 0),
                ..trap
            },
            UserTrap {
                syndrome: user::fault_syndrome(13, 0),
                ..trap
            },
            UserTrap {
                status: trap.status & !0x200,
                ..trap
            }, // IF clear
            UserTrap {
                status: trap.status | 0x100,
                ..trap
            }, // TF
            UserTrap {
                status: trap.status | 0x3000,
                ..trap
            }, // IOPL 3
            UserTrap {
                status: trap.status | 0x4_0000,
                ..trap
            }, // AC
            UserTrap {
                status: trap.status ^ 0x1_0000,
                ..trap
            }, // RF only on a fault
        ];
        for mutant in mutants {
            assert!(!image.accepts(step, mutant), "{step:?} {mutant:x?}");
        }
    }
    // A SYSCALL from anywhere but the sealed gateway stubs is never a native call.
    for site in [
        image.program + 0x20,
        image.gateway,
        image.gateway + 8,
        image.gateway + THREAD_EXIT_OFFSET + 8,
        image.gateway + THREAD_YIELD_OFFSET + 16,
        image.stack,
    ] {
        for &(step, observed) in &steps[1..] {
            let trap = UserTrap {
                pc: site + 2,
                ..observed
            };
            assert!(!image.accepts(step, trap), "{site:#x}");
        }
    }
    assert!(
        !UserImage {
            gateway: image.gateway + 8,
            ..image
        }
        .accepts(launch, start)
    );

    // Nucleus receives the trapping instruction, never the return RIP, and
    // only for an accepted trap.
    let root = 0x000f_f000;
    let stop = |instruction, handle| UserStop {
        root,
        gateway: image.gateway,
        instruction,
        handle,
        mask: 0,
    };
    assert_eq!(
        image.stop(UserStep::Isolation, isolation, root),
        Some(stop(image.program, 0))
    );
    assert_eq!(
        image.stop(UserStep::BootFile, store, root),
        Some(stop(image.program + 320, 0))
    );
    assert_eq!(
        image.stop(launch, start, root),
        Some(stop(image.gateway + THREAD_YIELD_OFFSET, 0))
    );
    assert_eq!(
        image.stop(UserStep::AfterYield { handle }, duplicate, root),
        Some(UserStop {
            mask: 1,
            ..stop(image.gateway + 32, handle)
        })
    );
    assert_eq!(
        image.stop(UserStep::AfterDuplicate { handle: copy }, replace, root),
        Some(stop(image.gateway + 48, copy))
    );
    for ((step, observed), operand) in steps[4..8].iter().zip([copy, replacement, handle, handle]) {
        assert_eq!(
            image.stop(*step, *observed, root),
            Some(stop(image.gateway + 16, operand))
        );
    }
    assert_eq!(
        image.stop(UserStep::AfterBadHandle, exit, root),
        Some(stop(image.gateway + THREAD_EXIT_OFFSET, 0))
    );
    assert_eq!(image.stop(UserStep::AfterBadHandle, start, root), None);
    assert_eq!(image.stop(launch, UserTrap { pc: 1, ..start }, root), None);
    assert_eq!(image.stop(launch, UserTrap::default(), root), None);
}

#[test]
fn fos_10ij_x86_gdt_tss_and_syscall_msrs_encode_the_ring_split() {
    let tss_base = 0x0000_1234_5678_9a00;
    let gdt = user::gdt(tss_base);
    assert_eq!(gdt[0], 0);
    let dpl = |d: u64| (d >> 45) & 3;
    let long = |d: u64| (d >> 53) & 1;
    let executable = |d: u64| (d >> 43) & 1;
    let present = |d: u64| (d >> 47) & 1;
    let selector = |s: u16| gdt[usize::from(s >> 3)];
    for (sel, ring, code) in [
        (user::KERNEL_CODE, 0, 1),
        (user::KERNEL_DATA, 0, 0),
        (user::USER_DATA, 3, 0),
        (user::USER_CODE, 3, 1),
    ] {
        let d = selector(sel);
        assert_eq!(
            (present(d), dpl(d), executable(d), long(d)),
            (1, ring, code, code),
            "{sel:#x}"
        );
        assert_eq!(u64::from(sel & 3), ring);
    }
    // SYSCALL: CS = STAR[47:32], SS = +8. SYSRET: CS = STAR[63:48] + 16, SS = +8. Not every
    // processor adds RPL 3 to them (`fos-dvffv`), so the sums are the selectors themselves.
    let syscall_cs = (user::STAR >> 32) & 0xffff;
    let sysret_base = user::STAR >> 48;
    assert_eq!(
        (syscall_cs, syscall_cs + 8),
        (u64::from(user::KERNEL_CODE), u64::from(user::KERNEL_DATA))
    );
    assert_eq!(
        (sysret_base + 16, sysret_base + 8),
        (u64::from(user::USER_CODE), u64::from(user::USER_DATA))
    );
    // The TSS descriptor: available 64-bit TSS, DPL 0, limit 103, base split across both words.
    let (low, high) = (
        selector(user::TSS_SELECTOR),
        gdt[usize::from(user::TSS_SELECTOR >> 3) + 1],
    );
    assert_eq!((low >> 40) & 0xff, 0x89);
    assert_eq!(low & 0xffff, u64::from(user::TSS_BYTES - 1));
    let base = ((low >> 16) & 0xff_ffff) | (((low >> 56) & 0xff) << 24) | (high << 32);
    assert_eq!(base, tss_base);
    let tss = Tss::new();
    assert_eq!((tss.rsp0(), tss.io_map_base()), (0, user::TSS_BYTES));
    assert_eq!(core::mem::size_of::<Tss>() as u32, user::TSS_BYTES);
    // SYSCALL masks IF, TF, DF, AC, NT and IOPL; ring 3 starts with IF alone.
    assert_eq!(user::FMASK, 0x4_7700);
    assert_eq!(user::USER_RFLAGS, 0x202);
}

fn same_tables(a: &EarlyPageTables, b: &EarlyPageTables) -> bool {
    let all = |t: &EarlyPageTables| {
        [&t.pml4, &t.pdpt, &t.hi_pdpt, &t.hi_pd]
            .into_iter()
            .chain(&t.pds)
            .chain(&t.pts)
            .flat_map(|table| table.entries)
            .collect::<Vec<_>>()
    };
    all(a) == all(b)
}

fn copy_tables(tables: &EarlyPageTables) -> Box<EarlyPageTables> {
    let mut copy = Box::new(EarlyPageTables::empty());
    copy.pml4 = PageTable {
        entries: tables.pml4.entries,
    };
    copy.pdpt = PageTable {
        entries: tables.pdpt.entries,
    };
    for (to, from) in copy.pds.iter_mut().zip(&tables.pds) {
        to.entries = from.entries;
    }
    copy.hi_pdpt = tables.hi_pdpt;
    copy.hi_pd = tables.hi_pd;
    copy
}

/// A q35-shaped configuration space: host bridge, virtio block function and
/// the multifunction ICH9 device, each with I/O, memory and bus master on
/// and a capability list. Keyed by ECAM address.
fn q35_config(base: u64) -> std::collections::BTreeMap<u64, u32> {
    let mut space = std::collections::BTreeMap::new();
    for (dev, func, id, class, header) in [
        (0u64, 0u64, 0x29c0_8086u32, 0x06_0000u32, 0x00u32),
        (2, 0, 0x1001_1af4, 0x01_0000, 0x00),
        (31, 0, 0x2918_8086, 0x06_0100, 0x80),
        (31, 2, 0x2922_8086, 0x01_0601, 0x00),
        (31, 3, 0x2930_8086, 0x0c_0500, 0x00),
    ] {
        let page = base | (dev << 15) | (func << 12);
        space.insert(page, id);
        space.insert(page | 4, 0x0010_0007);
        space.insert(page | 8, (class << 8) | 2);
        space.insert(page | 0xC, header << 16);
    }
    space
}

/// The capabilities QEMU gives a virtio function, written into `space` for the
/// function whose configuration starts at `page`: MSI-X at 0x98 with `vectors`
/// entries, its table at BAR1 + 0 and pending bits at BAR1 + 0x800, then the
/// PCI_CFG, notify, device, ISR and common vendor capabilities down to 0x40.
fn virtio_caps(space: &mut std::collections::BTreeMap<u64, u32>, page: u64, vectors: u32) {
    space.insert(page + 0x34, 0x98);
    space.insert(page + 0x98, 0x11 | (0x84 << 8) | ((vectors - 1) << 16));
    space.insert(page + 0x9C, 1);
    space.insert(page + 0xA0, 0x801);
    for (at, next, len, kind) in [
        (0x84u64, 0x70u32, 0x14u32, 5u32),
        (0x70, 0x60, 0x14, 2),
        (0x60, 0x50, 0x10, 4),
        (0x50, 0x40, 0x10, 3),
        (0x40, 0, 0x10, 1),
    ] {
        space.insert(page + at, 0x09 | (next << 8) | (len << 16) | (kind << 24));
    }
}

#[test]
fn fos_op9q_ecam_scan_and_quiesce_touch_only_checked_uncached_windows() {
    use fos_frame_pci::{Ecam, Function, PciError, QuiesceError};
    use fos_frame_x86_64::ecam::{
        MAX_FUNCTIONS, ScanError, function_line, inventory_line, quiesce, quiesce_line, scan,
    };
    use std::cell::RefCell;

    let (tables, root) = early_tables();
    // Power-on PAT: PA3, which PWT and PCD select, is uncached.
    let pat = 0x0007_0406_0007_0406;
    let q35 = Ecam {
        base: 0xE000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    };
    let second = Ecam {
        base: 0xD000_0000,
        segment: 1,
        start_bus: 0,
        end_bus: 0,
    };
    // Arm's virt puts ECAM here; on x86 it stands for any window above 4 GiB.
    let high = Ecam {
        base: 0x40_1000_0000,
        segment: 2,
        start_bus: 0,
        end_bus: 0,
    };
    let mut space = q35_config(q35.base);
    space.extend(q35_config(second.base));
    space.extend(q35_config(high.base));
    let run = |tables: &EarlyPageTables, root: u64, pat: u64, windows: &[Option<Ecam>]| {
        let mut reads = Vec::new();
        let mut found = Vec::new();
        let result = scan(
            windows,
            tables,
            root,
            pat,
            |addr| {
                reads.push(addr);
                space.get(&addr).copied().unwrap_or(u32::MAX)
            },
            |ecam, p| found.push((ecam.segment, p.at, p.vendor, p.device, p.class)),
        );
        (result, reads, found)
    };
    // Quiesce over a copy of `space`; writes to `stuck` are ignored. Returns
    // the result, every access in order and the space afterwards.
    let quiet = |tables: &EarlyPageTables,
                 root: u64,
                 pat: u64,
                 windows: &[Option<Ecam>],
                 stuck: Option<u64>| {
        let after = RefCell::new(space.clone());
        let log = RefCell::new(Vec::new());
        let result = quiesce(
            windows,
            tables,
            root,
            pat,
            |addr| {
                log.borrow_mut().push((addr, None));
                after.borrow().get(&addr).copied().unwrap_or(u32::MAX)
            },
            |addr, value| {
                log.borrow_mut().push((addr, Some(value)));
                if stuck != Some(addr) {
                    after.borrow_mut().insert(addr, value);
                }
            },
        );
        (result, log.into_inner(), after.into_inner())
    };

    let (result, reads, found) = run(&tables, root, pat, &[Some(q35), None]);
    assert_eq!(result, Ok(5));
    let at = |device, function| Function {
        bus: 0,
        device,
        function,
    };
    assert_eq!(
        found,
        [
            (0, at(0, 0), 0x8086, 0x29c0, 0x06_0000),
            (0, at(2, 0), 0x1af4, 0x1001, 0x01_0000),
            (0, at(31, 0), 0x8086, 0x2918, 0x06_0100),
            (0, at(31, 2), 0x8086, 0x2922, 0x01_0601),
            (0, at(31, 3), 0x8086, 0x2930, 0x0c_0500),
        ]
    );
    // Identity, class and header dwords only, all inside the window.
    assert!(reads.iter().all(
        |&a| (q35.base..q35.base + q35.span()).contains(&a) && matches!(a & 0xFFF, 0 | 8 | 0xC)
    ));
    // Every device of every bus answers its identity read once.
    assert_eq!(reads.iter().filter(|&&a| a & 0x7FFF == 0).count(), 256 * 32);

    // Quiesce writes one command dword per listed function: bus master off,
    // decoding kept, the status half as zeros. Nothing else is written.
    let (result, log, after) = quiet(&tables, root, pat, &[Some(q35), None], None);
    assert_eq!(result, Ok(5));
    let commands: Vec<u64> = found.iter().map(|f| q35.address(f.1, 4).unwrap()).collect();
    let writes: Vec<(u64, u32)> = log
        .iter()
        .filter_map(|&(addr, value)| value.map(|v| (addr, v)))
        .collect();
    assert_eq!(
        writes,
        commands
            .iter()
            .map(|&a| (a, 0x0000_0003))
            .collect::<Vec<_>>()
    );
    assert!(log.iter().all(|&(a, _)| {
        (q35.base..q35.base + q35.span()).contains(&a) && matches!(a & 0xFFF, 0 | 4 | 8 | 0xC)
    }));
    // Each write is followed by its readback before the next function.
    for &a in &commands {
        let w = log.iter().position(|&e| e == (a, Some(3))).unwrap();
        assert_eq!(log[w + 1], (a, None));
    }
    for (&a, &v) in &after {
        let want = if commands.contains(&a) { 3 } else { space[&a] };
        assert_eq!(v, want, "{a:#x}");
    }
    // A function whose bus master bit does not clear is reported; the pass
    // still clears the functions after it.
    let (result, _, after) = quiet(&tables, root, pat, &[Some(q35)], Some(commands[1]));
    assert_eq!(
        result,
        Err(ScanError::Quiesce(QuiesceError::Command(
            PciError::CommandStuck {
                at: at(2, 0),
                wanted: 0x0003,
                read: 0x0007,
            }
        )))
    );
    assert_eq!(
        commands.iter().map(|a| after[a]).collect::<Vec<_>>(),
        [3, 0x0010_0007, 3, 3, 3]
    );

    // Each refusal comes before the first read, whichever window is bad.
    let ram = Ecam {
        base: 0xB000_0000,
        ..q35
    };
    let past_4g = Ecam {
        base: 0xF800_0000,
        ..q35
    };
    let below = Ecam {
        base: 0xBFF0_0000,
        end_bus: 0,
        ..q35
    };
    for (windows, pat, root, want) in [
        (
            [Some(q35), None],
            0x0007_0406_0707_0406,
            root,
            ScanError::Pat,
        ),
        (
            [Some(q35), None],
            0x0007_0406_0607_0406,
            root,
            ScanError::Pat,
        ),
        ([Some(ram), None], pat, root, ScanError::Unmapped(ram)),
        (
            [Some(past_4g), None],
            pat,
            root,
            ScanError::Unmapped(past_4g),
        ),
        ([Some(below), None], pat, root, ScanError::Unmapped(below)),
        ([Some(q35), Some(ram)], pat, root, ScanError::Unmapped(ram)),
        (
            [Some(q35), None],
            pat,
            root + 0x1000,
            ScanError::Unmapped(q35),
        ),
    ] {
        let (result, reads, found) = run(&tables, root, pat, &windows);
        assert_eq!(result, Err(want));
        assert!(reads.is_empty() && found.is_empty(), "{want:?}");
        let (result, log, _) = quiet(&tables, root, pat, &windows, None);
        assert_eq!((result, log.len()), (Err(want), 0), "{want:?}");
    }
    let (result, reads, _) = run(&tables, root, pat, &[None, None]);
    assert_eq!((result, reads.len()), (Ok(0), 0));
    let (result, log, _) = quiet(&tables, root, pat, &[None, None], None);
    assert_eq!((result, log.len()), (Ok(0), 0));
    // Windows are listed in table order and their counts add up.
    let (result, _, found) = run(&tables, root, pat, &[Some(q35), Some(second)]);
    assert_eq!(result, Ok(10));
    assert_eq!(
        found.iter().map(|f| f.0).collect::<Vec<_>>(),
        [0, 0, 0, 0, 0, 1, 1, 1, 1, 1]
    );
    let (result, _, after) = quiet(&tables, root, pat, &[Some(q35), Some(second)], None);
    assert_eq!(result, Ok(10));
    assert_eq!(after.values().filter(|&&v| v == 3).count(), 10);

    // The last block of the window must keep the exact uncached leaf.
    let last = (((q35.base + q35.span() - 1) >> 21) & 511) as usize;
    let entry = tables.pds[3].entries[last];
    for (damaged, ok) in [
        (entry | PTE_ACCESSED | PTE_DIRTY, true),
        (entry & !(1 << 4), false),
        (entry & !(1 << 3), false),
        (entry & !PTE_NO_EXECUTE, false),
        (entry & !PTE_WRITABLE, false),
        (entry | PTE_USER, false),
        (entry | PTE_GLOBAL, false),
        (entry ^ (1 << 21), false),
    ] {
        let mut tampered = copy_tables(&tables);
        tampered.pds[3].entries[last] = damaged;
        let (result, reads, _) = run(&tampered, root, pat, &[Some(q35)]);
        assert_eq!(result.is_ok(), ok, "{damaged:#x}");
        assert_eq!(reads.is_empty(), !ok);
        let (result, log, _) = quiet(&tampered, root, pat, &[Some(q35)], None);
        assert_eq!((result.is_ok(), log.is_empty()), (ok, !ok), "{damaged:#x}");
    }
    // The walk must reach that directory: a last-gigabyte link to the RAM
    // directory, or a top link elsewhere, is refused before any read.
    for (pml4, pdpt) in [
        (tables.pml4.entries[0], tables.pdpt.entries[2]),
        (tables.pml4.entries[0] + 0x1000, tables.pdpt.entries[3]),
    ] {
        let mut tampered = copy_tables(&tables);
        tampered.pml4.entries[0] = pml4;
        tampered.pdpt.entries[3] = pdpt;
        let (result, reads, _) = run(&tampered, root, pat, &[Some(q35)]);
        assert_eq!((result, reads.len()), (Err(ScanError::Unmapped(q35)), 0));
    }
    assert!(tables.maps_mmio(root, 0xFFFF_F000, 0x1000));
    // A misaligned root would otherwise hide in the links' flag bits.
    assert!(!tables.maps_mmio(root + 1, 0xFFFF_F000, 0x1000));
    assert!(!tables.maps_mmio(root, 0xFFFF_F000, 0x1001));
    assert!(!tables.maps_mmio(root, 0xC000_0000, 0));
    assert!(!tables.maps_mmio(root, u64::MAX - 0xFFF, 0x1000));

    // A window holding more functions than the list is refused unlisted.
    let crowded = |functions: u64| {
        let mut space = std::collections::BTreeMap::new();
        for n in 0..functions {
            let page = q35.base | ((n / 32) << 20) | ((n % 32) << 15);
            space.insert(page, 0x1000_1af4u32);
            space.insert(page | 4, 0x0000_0007);
            space.insert(page | 0xC, 0);
        }
        space
    };
    for (functions, want) in [
        (MAX_FUNCTIONS as u64, Ok(MAX_FUNCTIONS)),
        (MAX_FUNCTIONS as u64 + 1, Err(ScanError::Full(q35))),
    ] {
        let space = crowded(functions);
        let mut listed = 0;
        let result = scan(
            &[Some(q35)],
            &tables,
            root,
            pat,
            |addr| space.get(&addr).copied().unwrap_or(u32::MAX),
            |_, _| listed += 1,
        );
        assert_eq!(result, want);
        assert_eq!(listed, if want.is_ok() { functions } else { 0 });
        // Quiesce still clears every function the list holds and reports
        // the rest unreached.
        let space = RefCell::new(space);
        let result = quiesce(
            &[Some(q35)],
            &tables,
            root,
            pat,
            |addr| space.borrow().get(&addr).copied().unwrap_or(u32::MAX),
            |addr, value| {
                space.borrow_mut().insert(addr, value);
            },
        );
        let full = Err(ScanError::Quiesce(QuiesceError::Full(q35)));
        assert_eq!(result, if want.is_ok() { want } else { full });
        let off = space.borrow().values().filter(|&&v| v == 3).count();
        assert_eq!(off, MAX_FUNCTIONS);
    }

    // A window above the identity map is read only once map_mmio_high adds it.
    let mut mapped = copy_tables(&tables);
    let (result, reads, _) = run(&mapped, root, pat, &[Some(high)]);
    assert_eq!((result, reads.len()), (Err(ScanError::Unmapped(high)), 0));
    mapped.map_mmio_high(root, high.base, high.span()).unwrap();
    let (result, reads, found) = run(&mapped, root, pat, &[Some(q35), Some(high)]);
    assert_eq!(result, Ok(10));
    assert_eq!(found[5].0, 2);
    assert!(
        reads
            .iter()
            .all(|&a| a < 1 << 32 || (high.base..high.base + high.span()).contains(&a))
    );
    // The directory serves one gigabyte. Every refusal leaves every table as it was.
    let before = copy_tables(&mapped);
    for (pa, len, want) in [
        (0xC0_0000_0000, 0x4000, PagingError::MmioWindowInUse),
        (0x40_4000_0000, 0x1000, PagingError::MmioWindowInUse),
        (0xE000_0000, 0x1000, PagingError::OutOfEarlyIdentityRange),
        (0x1_3FFF_F000, 0x2000, PagingError::OutOfEarlyIdentityRange),
        (high.base, 0, PagingError::OutOfEarlyIdentityRange),
        (1 << 47, 0x1000, PagingError::OutOfEarlyIdentityRange),
        (
            u64::MAX - 0xFFF,
            0x2000,
            PagingError::OutOfEarlyIdentityRange,
        ),
    ] {
        assert_eq!(mapped.map_mmio_high(root, pa, len), Err(want), "{pa:#x}");
        assert!(same_tables(&mapped, &before), "{pa:#x}");
    }
    assert_eq!(
        mapped.map_mmio_high(root + 1, high.base, 0x1000),
        Err(PagingError::MisalignedAddress)
    );
    // Mapping again keeps the bits the CPU set; a neighbour block is added.
    let slot = ((high.base >> 21) & 511) as usize;
    mapped.hi_pd.entries[slot] |= PTE_ACCESSED | PTE_DIRTY;
    mapped.pdpt.entries[256] |= PTE_ACCESSED;
    let used = mapped.hi_pd.entries[slot];
    mapped.map_mmio_high(root, high.base, 0x1000).unwrap();
    assert_eq!(mapped.hi_pd.entries[slot], used);
    assert_ne!(mapped.pdpt.entries[256] & PTE_ACCESSED, 0);
    assert!(!mapped.maps_mmio(root, high.base + 0x20_0000, 0x1000));
    mapped
        .map_mmio_high(root, high.base + 0x20_0000, 0x1000)
        .unwrap();
    assert!(mapped.maps_mmio(root, high.base, 0x40_0000));
    // An entry holding anything else refuses the whole span before any write.
    let mut cached = copy_tables(&mapped);
    cached.hi_pd.entries[slot + 3] = (used + 3 * 0x20_0000) & !(PTE_ACCESSED | PTE_DIRTY | 0x18);
    let before = copy_tables(&cached);
    assert_eq!(
        cached.map_mmio_high(root, high.base, 4 * 0x20_0000),
        Err(PagingError::MmioWindowInUse)
    );
    assert!(same_tables(&cached, &before));
    assert!(!cached.maps_mmio(root, high.base + 3 * 0x20_0000, 0x1000));
    // q35's virtio-blk BAR4 at 768 GiB goes through the directory's own upper table.
    let mut bar = copy_tables(&tables);
    bar.map_mmio_high(root, 0xC0_0000_0000, 0x4000).unwrap();
    assert!(bar.maps_mmio(root, 0xC0_0000_0000, 0x4000));
    assert!(!bar.maps_mmio(root, 0xC0_0020_0000, 0x1000));
    assert_eq!(
        bar.pml4.entries[1],
        (root + std::mem::offset_of!(EarlyPageTables, hi_pdpt) as u64) | PTE_PRESENT | PTE_WRITABLE
    );
    // Another gigabyte, whether under the identity map's upper table or a
    // second top slot, would alias the one directory: refused unwritten.
    let before = copy_tables(&bar);
    for pa in [high.base, 0x140_0040_0000] {
        assert_eq!(
            bar.map_mmio_high(root, pa, 0x1000),
            Err(PagingError::MmioWindowInUse)
        );
        assert!(same_tables(&bar, &before));
    }
    // Without the identity map's own upper link nothing is added under it.
    let mut cut = copy_tables(&tables);
    cut.pml4.entries[0] += 0x1000;
    let before = copy_tables(&cut);
    assert_eq!(
        cut.map_mmio_high(root, high.base, 0x1000),
        Err(PagingError::MmioWindowInUse)
    );
    assert!(same_tables(&cut, &before));
    // Only links into this bundle count.
    for cut in [1usize, 0] {
        let mut broken = copy_tables(&bar);
        if cut == 1 {
            broken.pml4.entries[1] += 0x1000;
        } else {
            broken.hi_pdpt.entries[256] += 0x1000;
        }
        assert!(!broken.maps_mmio(root, 0xC0_0000_0000, 0x4000));
    }

    // Low-32-bit PCIe Root Port BAR0 in [2 GiB, 3 GiB): map_mmio_low converts one
    // unsplit cached 2 MiB block to uncached MMIO_LEAF, never touching split tables.
    {
        let mut low_mmio = copy_tables(&tables);
        assert!(!low_mmio.maps_mmio(root, 0x8100_0000, 0x4000));
        low_mmio.map_mmio_low(root, 0x8100_0000, 0x4000).unwrap();
        assert!(low_mmio.maps_mmio(root, 0x8100_0000, 0x4000));
        // Idempotent on an already-converted low MMIO block; neighbouring block stays cached.
        low_mmio.map_mmio_low(root, 0x8100_0000, 0x4000).unwrap();
        assert!(!low_mmio.maps_mmio(root, 0x8120_0000, 0x4000));
        // Refuses >= 3 GiB, zero length, cross-block spans, and split kernel/device blocks.
        assert_eq!(
            low_mmio.map_mmio_low(root, 0xC000_0000, 0x4000),
            Err(PagingError::OutOfEarlyIdentityRange)
        );
        assert_eq!(
            low_mmio.map_mmio_low(root, 0x8100_0000, 0),
            Err(PagingError::OutOfEarlyIdentityRange)
        );
        assert_eq!(
            low_mmio.map_mmio_low(root, 0x811F_F000, 0x2000),
            Err(PagingError::OutOfEarlyIdentityRange)
        );
        assert_eq!(
            low_mmio.map_mmio_low(root, 0x0620_0000, 0x4000),
            Err(PagingError::MmioWindowInUse)
        );
    }

    // One line per function, then the count or the reason; never another id.
    let blk = fos_frame_pci::Present {
        at: at(2, 0),
        vendor: 0x1af4,
        device: 0x1001,
        class: 0x01_0000,
        header: 0,
    };
    assert_eq!(
        function_line("t1", &Ecam { segment: 1, ..q35 }, &blk)
            .unwrap()
            .as_str(),
        "FOS_PCI:function arch=x86_64 attempt=t1 at=0001:00:02.0 id=1af4:1001 class=010000 ok\n"
    );
    for (result, line) in [
        (Ok(5), "windows=1 functions=5 ok"),
        (Err(ScanError::Pat), "reason=pat fail"),
        (Err(ScanError::Unmapped(q35)), "reason=window_unmapped fail"),
        (Err(ScanError::Full(q35)), "reason=inventory_full fail"),
    ] {
        assert_eq!(
            inventory_line("t1", 1, result).unwrap().as_str(),
            format!("FOS_PCI:inventory arch=x86_64 attempt=t1 {line}\n")
        );
    }
    assert!(function_line("bad id", &q35, &blk).is_err());
    assert!(inventory_line("", 1, Ok(0)).is_err());
    let stuck = PciError::CommandStuck {
        at: at(2, 0),
        wanted: 3,
        read: 7,
    };
    for (result, line) in [
        (Ok(5), "functions=5 bus_master=0 ok"),
        (Err(ScanError::Pat), "reason=pat fail"),
        (Err(ScanError::Unmapped(q35)), "reason=window_unmapped fail"),
        (
            Err(ScanError::Quiesce(QuiesceError::Full(q35))),
            "reason=inventory_full fail",
        ),
        (
            Err(ScanError::Quiesce(QuiesceError::Command(stuck))),
            "reason=bus_master_stuck fail",
        ),
        (
            Err(ScanError::Quiesce(QuiesceError::Command(PciError::Absent(
                at(2, 0),
            )))),
            "reason=function_vanished fail",
        ),
        (
            Err(ScanError::Quiesce(QuiesceError::Command(
                PciError::CommandBits(8),
            ))),
            "reason=command_refused fail",
        ),
    ] {
        assert_eq!(
            quiesce_line("t1", result).unwrap().as_str(),
            format!("FOS_PCI:quiesce arch=x86_64 attempt=t1 {line}\n")
        );
    }
    assert!(quiesce_line("a b", Ok(0)).is_err());
}

#[test]
fn fos_op9q_claim_maps_virtio_blk_bars_uncached_and_decodes_memory() {
    use fos_frame_pci::{Arp, Printed, VIRTIO_BLK, VIRTIO_CONSOLE, VIRTIO_NET};
    use fos_frame_pci::{Bar, CapabilityError, ClaimError, Ecam, Function};
    use fos_frame_x86_64::ecam::{
        ScanError, arp_line, caps_line, claim, claim_line, console_line, nic_line, printed_line,
    };
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    let (tables, root) = early_tables();
    // `copy_tables` leaves the user tables out: compare copies with copies.
    let plain = copy_tables(&tables);
    let pat = 0x0007_0406_0007_0406;
    let q35 = Ecam {
        base: 0xE000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    };
    // The disk at 00:02.0 as OVMF leaves it once bus mastering is off: I/O
    // BAR0, BAR1 in the cached gigabyte below 3 GiB, BAR4 at 768 GiB.
    let blk = q35.base | (2 << 15);
    let mut space = q35_config(q35.base);
    space.insert(blk | 4, 0x0010_0001);
    virtio_caps(&mut space, blk, 5);
    // A network function at 00:03.0 for the second claim: BAR4 in the
    // disk's 2 MiB, just past the disk's BAR4.
    let net = q35.base | (3 << 15);
    let mut writable = BTreeMap::new();
    for (offset, mask) in [
        (0x10u64, 0x0000_FFE0u32),
        (0x14, 0xFFFF_F000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0xFFFF_C000),
        (0x24, 0xFFFF_FFFF),
    ] {
        writable.insert(net | offset, mask);
    }
    // A console at 00:04.0 for the third claim: BAR4 in the same 2 MiB.
    let con = q35.base | (4 << 15);
    for (offset, mask) in [
        (0x10u64, 0x0000_FFE0u32),
        (0x14, 0xFFFF_F000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0xFFFF_C000),
        (0x24, 0xFFFF_FFFF),
    ] {
        writable.insert(con | offset, mask);
    }
    for (offset, value, mask) in [
        (0x10u64, 0x0000_6041u32, 0x0000_FFC0u32),
        (0x14, 0x8101_1000, 0xFFFF_F000),
        (0x18, 0, 0),
        (0x1C, 0, 0),
        (0x20, 0x0000_000C, 0xFFFF_C000),
        (0x24, 0x0000_00C0, 0xFFFF_FFFF),
    ] {
        space.insert(blk | offset, value);
        writable.insert(blk | offset, mask);
    }
    // Each BAR keeps its size and type bits; a command write keeps status.
    let run_ids = |tables: &mut EarlyPageTables,
                   pat: u64,
                   bits: u32,
                   windows: &[Option<Ecam>],
                   space: &BTreeMap<u64, u32>,
                   ids: &[(u16, u16)]| {
        let after = RefCell::new(space.clone());
        let log = RefCell::new(Vec::new());
        let result = claim(
            Ok(6),
            windows,
            tables,
            root,
            pat,
            bits,
            ids,
            |addr| {
                log.borrow_mut().push((addr, None));
                after.borrow().get(&addr).copied().unwrap_or(u32::MAX)
            },
            |addr, value| {
                log.borrow_mut().push((addr, Some(value)));
                let mut after = after.borrow_mut();
                let old = after.get(&addr).copied().unwrap_or(0);
                let new = match writable.get(&addr) {
                    Some(&w) => (value & w) | (old & !w),
                    None => (old & 0xFFFF_0000) | (value & 0xFFFF),
                };
                after.insert(addr, new);
            },
        );
        (result, log.into_inner(), after.into_inner())
    };
    let run = |tables: &mut EarlyPageTables,
               pat: u64,
               bits: u32,
               windows: &[Option<Ecam>],
               space: &BTreeMap<u64, u32>| {
        run_ids(tables, pat, bits, windows, space, &VIRTIO_BLK)
    };
    let bar = |base, len, memory, prefetchable| {
        Some(Bar {
            base,
            len,
            memory,
            prefetchable,
        })
    };

    // BAR4 gets the high directory; BAR1's gigabyte is cached, so it is left
    // unmapped rather than change a live entry. Memory decoding comes on,
    // bus mastering stays off, every BAR keeps its value, and nothing but
    // the disk's BAR and command dwords is written.
    let mut claimed = copy_tables(&tables);
    let (result, log, after) = run(&mut claimed, pat, 40, &[Some(q35)], &space);
    let c = result.unwrap().unwrap();
    assert_eq!(
        c.function.at,
        Function {
            bus: 0,
            device: 2,
            function: 0
        }
    );
    assert_eq!(
        c.bars,
        [
            bar(0x6040, 0x40, false, false),
            bar(0x8101_1000, 0x1000, true, false),
            None,
            None,
            bar(0xC0_0000_0000, 0x4000, true, true),
            None,
        ]
    );
    assert_eq!(
        c.mapped,
        [None, None, None, None, Some(0xC0_0000_0000), None]
    );
    assert_eq!(c.command, 0x0003);
    let mut want = copy_tables(&tables);
    want.map_mmio_high(root, 0xC0_0000_0000, 0x4000).unwrap();
    assert!(same_tables(&claimed, &want));
    assert!(claimed.maps_mmio(root, 0xC0_0000_0000, 0x4000));
    let mut decoded = space.clone();
    decoded.insert(blk | 4, 0x0010_0003);
    assert_eq!(after, decoded);
    assert!(
        log.iter()
            .all(|&(a, _)| (q35.base..q35.base + q35.span()).contains(&a))
    );
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == blk | 4 || (blk | 0x10..=blk | 0x24).contains(&a))
    );

    // A BAR in the uncached gigabyte is reached in place, with no table
    // written; one past the physical width is not mapped.
    let mut low = space.clone();
    low.insert(blk | 0x14, 0xC100_0000);
    let mut narrow = copy_tables(&tables);
    let (result, _, _) = run(&mut narrow, pat, 39, &[Some(q35)], &low);
    let c = result.unwrap().unwrap();
    assert_eq!(c.mapped, [None, Some(0xC100_0000), None, None, None, None]);
    assert!(same_tables(&narrow, &plain));
    // A width of 64 or more bounds nothing.
    let mut wide = copy_tables(&tables);
    let (result, _, _) = run(&mut wide, pat, 255, &[Some(q35)], &space);
    assert_eq!(result.unwrap().unwrap().mapped[4], Some(0xC0_0000_0000));

    // No BAR the CPU can reach: refused, no table and no command changed.
    // Past the physical width, or with the high directory serving another
    // gigabyte.
    let mut busy = copy_tables(&tables);
    busy.map_mmio_high(root, 0x40_1000_0000, 0x1000).unwrap();
    for (name, base, bits) in [("narrow", &plain, 39), ("busy", &busy, 40)] {
        let mut t = copy_tables(base);
        let (result, _, after) = run(&mut t, pat, bits, &[Some(q35)], &space);
        assert_eq!(
            result,
            Err(ScanError::Claim(ClaimError::Unmapped)),
            "{name}"
        );
        assert!(same_tables(&t, base), "{name}");
        assert_eq!(after, space, "{name}");
    }

    // Refused before any access: the PAT, or a window the root does not map
    // uncached.
    let cached = Ecam {
        base: 0x8000_0000,
        ..q35
    };
    for (pat, windows, want) in [
        // PA3 write-back.
        (0x0007_0406_0607_0406, Some(q35), ScanError::Pat),
        (pat, Some(cached), ScanError::Unmapped(cached)),
    ] {
        let mut t = copy_tables(&tables);
        let (result, log, _) = run(&mut t, pat, 40, &[windows], &space);
        assert_eq!((result, log.len()), (Err(want), 0));
        assert!(same_tables(&t, &plain));
    }

    // Bus mastering not shown off everywhere: nothing touched.
    let mut t = copy_tables(&tables);
    let touched = RefCell::new(0);
    let not_quiet = claim(
        Err(ScanError::Pat),
        &[Some(q35)],
        &mut t,
        root,
        pat,
        40,
        &VIRTIO_BLK,
        |_| {
            *touched.borrow_mut() += 1;
            u32::MAX
        },
        |_, _| *touched.borrow_mut() += 1,
    );
    assert_eq!(
        (not_quiet, touched.into_inner()),
        (Err(ScanError::NotQuiesced), 0)
    );
    assert!(same_tables(&t, &plain));

    // No disk: nothing written.
    let mut bare = space.clone();
    bare.insert(blk, 0x1005_1AF4);
    let mut t = copy_tables(&tables);
    let (result, log, _) = run(&mut t, pat, 40, &[Some(q35)], &bare);
    assert_eq!(result, Ok(None));
    assert!(log.iter().all(|&(_, v)| v.is_none()));

    // The network function, claimed after the disk by its own IDs: its BAR4
    // shares the 2 MiB the disk's claim mapped, so it is reached in place
    // and no table changes. Only its own BAR and command dwords are
    // written. Without one, the same IDs claim nothing and write nothing.
    let mut both = space.clone();
    for (offset, value) in [
        (0u64, 0x1000_1AF4u32),
        (4, 0x0010_0001),
        (8, 0x0200_0000),
        (0xC, 0),
        (0x10, 0x0000_6081),
        (0x14, 0x8101_2000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0x0000_400C),
        (0x24, 0x0000_00C0),
    ] {
        both.insert(net | offset, value);
    }
    virtio_caps(&mut both, net, 6);
    let mut t = copy_tables(&tables);
    let (disk, _, after_disk) = run(&mut t, pat, 40, &[Some(q35)], &both);
    assert_eq!(disk.unwrap().unwrap().function.at.device, 2);
    let with_disk = copy_tables(&t);
    let (nic, log, after_nic) = run_ids(&mut t, pat, 40, &[Some(q35)], &after_disk, &VIRTIO_NET);
    let nic = nic.unwrap().unwrap();
    assert_eq!((nic.function.at.device, nic.function.device), (3, 0x1000));
    assert_eq!(nic.bars[4], bar(0xC0_0000_4000, 0x4000, true, true));
    assert_eq!(
        nic.mapped,
        [None, None, None, None, Some(0xC0_0000_4000), None]
    );
    assert!(same_tables(&t, &with_disk));
    let mut decoded = after_disk.clone();
    decoded.insert(net | 4, 0x0010_0003);
    assert_eq!(after_nic, decoded);
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == net | 4 || (net | 0x10..=net | 0x24).contains(&a))
    );

    // The console, claimed after the network function by its own IDs: its
    // BARs share the blocks the disk's claim mapped, so it too is reached in
    // place and no entry changes. Only its own BAR and command dwords are
    // written.
    let mut all = after_nic.clone();
    for (offset, value) in [
        (0u64, 0x1003_1AF4u32),
        (4, 0x0010_0001),
        (8, 0x0780_0000),
        (0xC, 0),
        (0x10, 0x0000_60A1),
        (0x14, 0x8101_3000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0x0000_800C),
        (0x24, 0x0000_00C0),
    ] {
        all.insert(con | offset, value);
    }
    virtio_caps(&mut all, con, 7);
    let with_nic = copy_tables(&t);
    let (console, log, after_console) =
        run_ids(&mut t, pat, 40, &[Some(q35)], &all, &VIRTIO_CONSOLE);
    let console = console.unwrap().unwrap();
    assert_eq!(
        (console.function.at.device, console.function.device),
        (4, 0x1003)
    );
    assert_eq!(console.function.class, 0x07_80_00);
    assert_eq!(
        console.mapped,
        [None, None, None, None, Some(0xC0_0000_8000), None]
    );
    assert!(same_tables(&t, &with_nic));
    let mut decoded = all.clone();
    decoded.insert(con | 4, 0x0010_0003);
    assert_eq!(after_console, decoded);
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == con | 4 || (con | 0x10..=con | 0x24).contains(&a))
    );
    let mut t = copy_tables(&tables);
    let (result, log, _) = run_ids(&mut t, pat, 40, &[Some(q35)], &after_nic, &VIRTIO_CONSOLE);
    assert_eq!(result, Ok(None));
    assert!(log.iter().all(|&(_, v)| v.is_none()));
    assert_eq!(
        console_line("q-1", Ok(Some(&console))).unwrap().as_str(),
        "FOS_PCI:console arch=x86_64 attempt=q-1 at=0000:00:04.0 id=1af4:1003 \
         bar1=0x81013000+0x1000@none bar4=0xc000008000+0x4000@0xc000008000 command=0x0003 ok\n"
    );
    assert_eq!(
        caps_line("q-1", Ok(Some(&console))).unwrap().as_str(),
        "FOS_PCI:caps arch=x86_64 attempt=q-1 at=0000:00:04.0 caps=11,09,09,09,09,09 \
         msix=7 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    let printed = Printed {
        bytes: 46,
        digest: 0xFEED,
    };
    assert_eq!(
        printed_line("q-1", Ok(Some((&console, printed))))
            .unwrap()
            .as_str(),
        "FOS_PCI:printed arch=x86_64 attempt=q-1 at=0000:00:04.0 bytes=46 \
         fnv1a64=000000000000feed ok\n"
    );
    assert_eq!(
        printed_line("q-1", Err("console_refused"))
            .unwrap()
            .as_str(),
        "FOS_PCI:printed arch=x86_64 attempt=q-1 reason=console_refused fail\n"
    );
    assert!(console_line("bad attempt", Ok(None)).is_err());
    assert!(printed_line("bad attempt", Ok(None)).is_err());
    let mut t = copy_tables(&tables);
    let (result, log, _) = run_ids(&mut t, pat, 40, &[Some(q35)], &space, &VIRTIO_NET);
    assert_eq!(result, Ok(None));
    assert!(log.iter().all(|&(_, v)| v.is_none()));
    assert!(same_tables(&t, &plain));
    assert_eq!(
        nic_line("q-1", Ok(Some(&nic))).unwrap().as_str(),
        "FOS_PCI:nic arch=x86_64 attempt=q-1 at=0000:00:03.0 id=1af4:1000 \
         bar1=0x81012000+0x1000@none bar4=0xc000004000+0x4000@0xc000004000 command=0x0003 ok\n"
    );
    assert_eq!(
        caps_line("q-1", Ok(Some(&nic))).unwrap().as_str(),
        "FOS_PCI:caps arch=x86_64 attempt=q-1 at=0000:00:03.0 caps=11,09,09,09,09,09 \
         msix=6 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    assert_eq!(
        nic_line("q-1", Err(ScanError::NotQuiesced))
            .unwrap()
            .as_str(),
        "FOS_PCI:nic arch=x86_64 attempt=q-1 reason=not_quiesced fail\n"
    );
    let arp = Arp {
        mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
        ip: [10, 0, 2, 15],
        gateway: [10, 0, 2, 2],
        gateway_mac: [0x52, 0x55, 10, 0, 2, 2],
    };
    assert_eq!(
        arp_line("q-1", Ok(Some((&nic, arp)))).unwrap().as_str(),
        "FOS_PCI:arp arch=x86_64 attempt=q-1 at=0000:00:03.0 mac=52:54:00:12:34:56 \
         ip=10.0.2.15 gateway=10.0.2.2 gateway_mac=52:55:0a:00:02:02 ok\n"
    );
    assert!(nic_line("bad attempt", Ok(None)).is_err());
    assert!(arp_line("bad attempt", Ok(None)).is_err());

    // The line.
    let mut decoded_claim = copy_tables(&tables);
    let (result, _, _) = run(&mut decoded_claim, pat, 40, &[Some(q35)], &space);
    let c = result.unwrap().unwrap();
    let line = |result| claim_line("q-1", result).unwrap().as_str().to_owned();
    assert_eq!(
        line(Ok(Some(&c))),
        "FOS_PCI:claim arch=x86_64 attempt=q-1 at=0000:00:02.0 id=1af4:1001 \
         bar1=0x81011000+0x1000@none bar4=0xc000000000+0x4000@0xc000000000 command=0x0003 ok\n"
    );
    assert_eq!(
        line(Ok(None)),
        "FOS_PCI:claim arch=x86_64 attempt=q-1 at=none ok\n"
    );
    for (error, reason) in [
        (ScanError::NotQuiesced, "not_quiesced"),
        (ScanError::Claim(ClaimError::Unmapped), "bars_unmapped"),
        (ScanError::Pat, "pat"),
        (ScanError::Unmapped(q35), "window_unmapped"),
    ] {
        assert_eq!(
            line(Err(error)),
            format!("FOS_PCI:claim arch=x86_64 attempt=q-1 reason={reason} fail\n")
        );
    }
    assert!(claim_line("bad attempt", Ok(None)).is_err());
    assert_eq!(
        caps_line("q-1", Ok(Some(&c))).unwrap().as_str(),
        "FOS_PCI:caps arch=x86_64 attempt=q-1 at=0000:00:02.0 caps=11,09,09,09,09,09 \
         msix=5 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    assert_eq!(
        caps_line("q-1", Ok(None)).unwrap().as_str(),
        "FOS_PCI:caps arch=x86_64 attempt=q-1 at=none ok\n"
    );
    assert!(caps_line("bad attempt", Ok(None)).is_err());

    // A capability list that loops refuses the claim: memory decoding goes
    // back off and every register is as it was.
    let mut looping = space.clone();
    looping.insert(blk | 0x40, 0x0110_8409);
    let mut t = copy_tables(&tables);
    let (result, _, after) = run(&mut t, pat, 40, &[Some(q35)], &looping);
    let refused = ScanError::Claim(ClaimError::Capabilities(CapabilityError::Loop(0x84)));
    assert_eq!(result, Err(refused));
    assert_eq!(after, looping);
    assert_eq!(
        caps_line("q-1", Err(refused)).unwrap().as_str(),
        "FOS_PCI:caps arch=x86_64 attempt=q-1 reason=caps_loop fail\n"
    );
}

// ---------------------------------------------------------------------------
// FRM.10 x86_64 ACPI static tables (fos-op9q): MADT, FADT and HPET.

fn acpi_sum(bytes: &[u8]) -> u8 {
    bytes.iter().fold(0u8, |s, b| s.wrapping_add(*b))
}

/// Make a table's bytes sum to zero again through its header checksum.
fn acpi_reseal(t: &mut [u8]) {
    t[9] = 0;
    t[9] = 0u8.wrapping_sub(acpi_sum(t));
}

/// A checksummed ACPI table: 36-byte header with `revision`, then `body`.
fn acpi_table(signature: &[u8; 4], revision: u8, body: &[u8]) -> Vec<u8> {
    let len = 36 + body.len();
    let mut t = vec![0u8; len];
    t[..4].copy_from_slice(signature);
    t[4..8].copy_from_slice(&(len as u32).to_le_bytes());
    t[8] = revision;
    t[36..].copy_from_slice(body);
    acpi_reseal(&mut t);
    t
}

/// An ACPI 2.0 RSDP whose two checksums hold over `bytes` patched at `at`.
fn acpi_rsdp_patched(xsdt: u64, revision: u8, at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut r = vec![0u8; 36];
    r[..8].copy_from_slice(b"RSD PTR ");
    r[15] = revision;
    r[20..24].copy_from_slice(&36u32.to_le_bytes());
    r[24..32].copy_from_slice(&xsdt.to_le_bytes());
    r[at..at + bytes.len()].copy_from_slice(bytes);
    r[8] = r[8].wrapping_sub(acpi_sum(&r[..20]));
    r[32] = r[32].wrapping_sub(acpi_sum(&r));
    r
}

fn lapic(uid: u8, id: u8, flags: u32) -> Vec<u8> {
    let mut e = vec![0, 8, uid, id];
    e.extend(flags.to_le_bytes());
    e
}

fn x2apic(id: u32, flags: u32, uid: u32) -> Vec<u8> {
    let mut e = vec![9, 16, 0, 0];
    e.extend(id.to_le_bytes());
    e.extend(flags.to_le_bytes());
    e.extend(uid.to_le_bytes());
    e
}

fn ioapic(id: u8, address: u32, gsi_base: u32) -> Vec<u8> {
    let mut e = vec![1, 12, id, 0];
    e.extend(address.to_le_bytes());
    e.extend(gsi_base.to_le_bytes());
    e
}

fn iso(bus: u8, irq: u8, gsi: u32, flags: u16) -> Vec<u8> {
    let mut e = vec![2, 10, bus, irq];
    e.extend(gsi.to_le_bytes());
    e.extend(flags.to_le_bytes());
    e
}

fn nmi_source(flags: u16, gsi: u32) -> Vec<u8> {
    let mut e = vec![3, 8];
    e.extend(flags.to_le_bytes());
    e.extend(gsi.to_le_bytes());
    e
}

fn lapic_nmi(uid: u8, flags: u16, lint: u8) -> Vec<u8> {
    let mut e = vec![4, 6, uid];
    e.extend(flags.to_le_bytes());
    e.push(lint);
    e
}

fn x2apic_nmi(flags: u16, uid: u32, lint: u8) -> Vec<u8> {
    let mut e = vec![10, 12];
    e.extend(flags.to_le_bytes());
    e.extend(uid.to_le_bytes());
    e.extend([lint, 0, 0, 0]);
    e
}

fn lapic_override(address: u64) -> Vec<u8> {
    let mut e = vec![5, 12, 0, 0];
    e.extend(address.to_le_bytes());
    e
}

/// `entry` cut or padded to `len` bytes, its length byte saying so.
fn resized(mut entry: Vec<u8>, len: u8) -> Vec<u8> {
    entry.resize(usize::from(len), 0);
    entry[1] = len;
    entry
}

fn madt_table(revision: u8, lapic_at: u32, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = lapic_at.to_le_bytes().to_vec();
    body.extend(1u32.to_le_bytes());
    for e in entries {
        body.extend(e);
    }
    acpi_table(b"APIC", revision, &body)
}

/// The table offset of entry `i`.
fn entry_at(entries: &[Vec<u8>], i: usize) -> usize {
    44 + entries[..i].iter().map(Vec::len).sum::<usize>()
}

/// q35 as QEMU describes it: two processors and a third absent, one I/O
/// APIC, IRQ 0 on GSI 2 and the PCI interrupts 5, 9, 10 and 11 level and
/// active high, NMI on LINT1 of every processor, and an entry type Frame
/// does not use.
fn q35_madt_entries() -> Vec<Vec<u8>> {
    vec![
        lapic(0, 0, 1),
        lapic(1, 1, 1),
        lapic(2, 2, 0),
        ioapic(0, 0xFEC0_0000, 0),
        iso(0, 0, 2, 0),
        iso(0, 5, 5, 0xD),
        iso(0, 9, 9, 0xD),
        iso(0, 10, 10, 0xD),
        iso(0, 11, 11, 0xD),
        lapic_nmi(0xFF, 0, 1),
        vec![0x7F, 4, 0xAA, 0xBB],
    ]
}

/// q35's FADT shape: SCI 9, the PM timer at port 0x608 in both fields, a
/// keyboard controller, a 24-bit timer and the reset register at port 0xCF9
/// taking 0x0F. Fields past `len` are left out.
fn fadt_bytes(revision: u8, len: usize) -> Vec<u8> {
    let mut t = vec![0u8; len];
    let mut put = |at: usize, v: &[u8]| {
        if at + v.len() <= len {
            t[at..at + v.len()].copy_from_slice(v);
        }
    };
    put(46, &9u16.to_le_bytes());
    put(76, &0x608u32.to_le_bytes());
    put(91, &[4]);
    put(109, &2u16.to_le_bytes());
    put(112, &(1u32 << 10).to_le_bytes());
    put(116, &[1, 8, 0, 1]);
    put(120, &0xCF9u64.to_le_bytes());
    put(128, &[0x0F]);
    put(208, &[1, 32, 0, 3]);
    put(212, &0x608u64.to_le_bytes());
    acpi_table(b"FACP", revision, &t[36..])
}

/// `fadt_bytes(revision, len)` with `bytes` written at `at`.
fn fadt_patched(revision: u8, len: usize, at: usize, bytes: &[u8]) -> Vec<u8> {
    let mut t = fadt_bytes(revision, len);
    t[at..at + bytes.len()].copy_from_slice(bytes);
    acpi_reseal(&mut t);
    t
}

/// An HPET description: `id` is the event timer block ID.
fn hpet_bytes(id: u32, space: u8, address: u64, protection: u8) -> Vec<u8> {
    let mut b = id.to_le_bytes().to_vec();
    b.extend([space, 64, 0, 0]);
    b.extend(address.to_le_bytes());
    b.push(0);
    b.extend(128u16.to_le_bytes());
    b.push(protection);
    acpi_table(b"HPET", 1, &b)
}

/// q35's HPET: Intel, revision 1, three comparators (the field holds the
/// last one's number), a 64-bit counter, legacy routes.
const HPET_ID: u32 = 1 | (2 << 8) | (1 << 13) | (1 << 15) | (0x8086 << 16);
const ACPI_RSDP_AT: u64 = 0x000F_0000;
const ACPI_XSDT_AT: u64 = 0x7FE0_0000;
const FADT_AT: u64 = 0x7FE1_0000;
const MADT_AT: u64 = 0x7FE2_0000;
const HPET_AT: u64 = 0x7FE3_0000;

/// Firmware tables at their addresses. A read is answered only inside one
/// table, and every read is logged.
struct AcpiMemory {
    tables: Vec<(u64, Vec<u8>)>,
    reads: std::cell::RefCell<Vec<(u64, usize)>>,
}

impl AcpiMemory {
    /// The RSDP, an XSDT naming `named` in order, and those tables.
    fn new(named: Vec<(u64, Vec<u8>)>) -> Self {
        let mut body = Vec::new();
        for (at, _) in &named {
            body.extend(at.to_le_bytes());
        }
        let mut tables = vec![
            (ACPI_RSDP_AT, acpi_rsdp_patched(ACPI_XSDT_AT, 2, 15, &[2])),
            (ACPI_XSDT_AT, acpi_table(b"XSDT", 1, &body)),
        ];
        tables.extend(named);
        Self {
            tables,
            reads: std::cell::RefCell::new(Vec::new()),
        }
    }

    fn read(&self, at: u64, len: usize) -> Option<&[u8]> {
        self.reads.borrow_mut().push((at, len));
        self.tables.iter().find_map(|(base, bytes)| {
            let off = usize::try_from(at.checked_sub(*base)?).ok()?;
            bytes.get(off..off.checked_add(len)?)
        })
    }

    fn discover(&self) -> Result<acpi::Platform, acpi::AcpiError> {
        acpi::discover(ACPI_RSDP_AT, |at, len| self.read(at, len))
    }
}

/// q35's tables in its XSDT order, with an MCFG and a WAET Frame passes over.
fn q35_acpi(madt: Vec<u8>, fadt: Vec<u8>, hpet: Vec<u8>) -> AcpiMemory {
    AcpiMemory::new(vec![
        (FADT_AT, fadt),
        (MADT_AT, madt),
        (HPET_AT, hpet),
        (0x7FE4_0000, acpi_table(b"MCFG", 1, &[0; 28])),
        (0x7FE5_0000, acpi_table(b"WAET", 1, &[0; 4])),
    ])
}

fn q35_platform() -> AcpiMemory {
    q35_acpi(
        madt_table(1, 0xFEE0_0000, &q35_madt_entries()),
        fadt_bytes(3, 244),
        hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0),
    )
}

#[test]
fn fos_op9q_x86_acpi_lists_processors_interrupt_controllers_and_timers() {
    let mem = q35_platform();
    let platform = mem.discover().unwrap();
    let madt = platform.madt.unwrap().unwrap();
    assert_eq!((madt.lapic, madt.pcat_compat), (0xFEE0_0000, true));
    let cpu = |apic_id, uid, enabled| acpi::Cpu {
        apic_id,
        uid,
        enabled,
    };
    // The absent processor is left out.
    assert_eq!(madt.cpus(), [cpu(0, 0, true), cpu(1, 1, true)]);
    assert_eq!(madt.enabled_cpus(), 2);
    assert_eq!(
        madt.io_apics(),
        [acpi::IoApic {
            id: 0,
            address: 0xFEC0_0000,
            gsi_base: 0
        }]
    );
    let irqs: Vec<(u8, u32, u16)> = madt
        .overrides()
        .iter()
        .map(|o| (o.irq, o.gsi, o.flags))
        .collect();
    assert_eq!(
        irqs,
        [
            (0, 2, 0),
            (5, 5, 0xD),
            (9, 9, 0xD),
            (10, 10, 0xD),
            (11, 11, 0xD)
        ]
    );
    assert_eq!(
        madt.local_nmis(),
        [acpi::LocalNmi {
            uid: None,
            flags: 0,
            lint: 1
        }]
    );
    // IRQ 0 is the PIT on GSI 2; an IRQ with no override keeps its number.
    assert_eq!(madt.isa_gsi(0), Some((2, 0)));
    assert_eq!(madt.isa_gsi(1), Some((1, 0)));
    assert_eq!(madt.isa_gsi(9), Some((9, 0xD)));
    assert_eq!(madt.isa_gsi(16), None);

    let fadt = platform.fadt.unwrap().unwrap();
    assert_eq!((fadt.revision, fadt.sci, fadt.boot_arch), (3, 9, 2));
    assert_eq!(
        fadt.pm_timer,
        Some(acpi::PmTimer {
            space: 1,
            address: 0x608,
            bits: 24
        })
    );
    assert_eq!(
        fadt.reset,
        Some(acpi::Reset {
            space: 1,
            address: 0xCF9,
            value: 0x0F
        })
    );
    assert!(fadt.has_8042() && !fadt.vga_absent() && !fadt.cmos_rtc_absent());
    assert!(!fadt.msi_unsupported() && !fadt.hardware_reduced());

    assert_eq!(
        platform.hpet,
        Some(Ok(acpi::Hpet {
            address: 0xFED0_0000,
            vendor: 0x8086,
            revision: 1,
            comparators: 3,
            counter_64: true,
            legacy_replacement: true,
            number: 0,
            min_tick: 128,
            page_protection: 0,
        }))
    );
    // The root, then each named table's header; only the three Frame parses
    // are read whole, and nothing else is read.
    let madt_len = mem.tables[3].1.len();
    let want = [
        (ACPI_RSDP_AT, 36),
        (ACPI_XSDT_AT, 36),
        (ACPI_XSDT_AT, 76),
        (FADT_AT, 36),
        (FADT_AT, 244),
        (MADT_AT, 36),
        (MADT_AT, madt_len),
        (HPET_AT, 36),
        (HPET_AT, 56),
        (0x7FE4_0000, 36),
        (0x7FE5_0000, 36),
    ];
    assert_eq!(*mem.reads.borrow(), want);

    // Without PCAT_COMPAT there are no 8259s to mask.
    let mut no_pic = madt_table(1, 0xFEE0_0000, &q35_madt_entries());
    no_pic[40] = 0;
    acpi_reseal(&mut no_pic);
    assert!(!acpi::parse_madt(&no_pic).unwrap().pcat_compat);

    // A platform with no HPET and no FADT keeps its MADT, and says so.
    let only = AcpiMemory::new(vec![(
        MADT_AT,
        madt_table(1, 0xFEE0_0000, &q35_madt_entries()),
    )]);
    let platform = only.discover().unwrap();
    assert!(platform.madt.unwrap().is_ok());
    assert_eq!((platform.fadt, platform.hpet), (None, None));
}

#[test]
fn fos_op9q_x86_acpi_keeps_sparse_x2apic_numbering_up_to_its_bound() {
    // The reference class crosses APIC ID 254 (§11.2): 254 and 255 come as
    // x2APIC entries, one sparse high ID is online-capable only.
    let entries = vec![
        lapic(0, 0, 1),
        x2apic(254, 1, 1),
        x2apic(255, 1, 2),
        x2apic(0x0001_0000, 2, 3),
        x2apic_nmi(0, 2, 0),
        x2apic_nmi(0, u32::MAX, 1),
    ];
    let madt = acpi::parse_madt(&madt_table(5, 0xFEE0_0000, &entries)).unwrap();
    let ids: Vec<(u32, u32, bool)> = madt
        .cpus()
        .iter()
        .map(|c| (c.apic_id, c.uid, c.enabled))
        .collect();
    assert_eq!(
        ids,
        [
            (0, 0, true),
            (254, 1, true),
            (255, 2, true),
            (0x0001_0000, 3, false)
        ]
    );
    assert_eq!(madt.enabled_cpus(), 3);
    let nmis: Vec<(Option<u32>, u8)> = madt.local_nmis().iter().map(|n| (n.uid, n.lint)).collect();
    assert_eq!(nmis, [(Some(2), 0), (None, 1)]);
    // Before MADT revision 5 the online-capable bit is reserved: that
    // processor is not usable.
    let madt = acpi::parse_madt(&madt_table(4, 0xFEE0_0000, &entries)).unwrap();
    assert_eq!(madt.cpus().len(), 3);

    // Exactly 512 usable processors fit; one more is refused at its entry.
    // Unusable entries do not count, whatever their IDs.
    let mut many: Vec<Vec<u8>> = (0..512u32).map(|i| x2apic(i * 4, 1, i)).collect();
    many.insert(7, lapic(0xFE, 0xFF, 0));
    many.insert(9, x2apic(0, 0, 0));
    let full = acpi::parse_madt(&madt_table(5, 0xFEE0_0000, &many)).unwrap();
    assert_eq!(full.cpus().len(), 512);
    many.push(x2apic(0x10_0000, 1, 0x10_0000));
    assert_eq!(
        acpi::parse_madt(&madt_table(5, 0xFEE0_0000, &many)),
        Err(acpi::TableError::Full(entry_at(&many, many.len() - 1)))
    );
}

#[test]
fn fos_op9q_x86_acpi_refuses_a_damaged_madt_and_keeps_the_others() {
    use acpi::TableError::{self, Duplicate, Entry, Full, Length, NoProcessor, Value};
    let good = q35_platform().discover().unwrap();
    let base = q35_madt_entries();
    // `base` with entry `i` replaced, or appended when `i` is its length.
    let with = |i: usize, e: Vec<u8>| {
        let mut v = base.clone();
        if i < v.len() {
            v[i] = e;
        } else {
            v.push(e);
        }
        v
    };
    // Each damaged MADT, the refusal and the entry and field it names.
    type Refusal = fn(usize) -> TableError;
    let cases: Vec<(Vec<Vec<u8>>, Refusal, usize, usize)> = vec![
        // Entries cut short, overrunning the table, or of the wrong length.
        (with(11, vec![0x7F]), Entry, 11, 0),
        (with(11, vec![0x7F, 1]), Entry, 11, 0),
        (with(11, vec![0x7F, 9, 0]), Entry, 11, 0),
        (with(1, resized(lapic(1, 1, 1), 7)), Entry, 1, 0),
        (with(1, resized(lapic(1, 1, 1), 9)), Entry, 1, 0),
        (with(3, resized(ioapic(1, 0xFEC0_0000, 0), 11)), Entry, 3, 0),
        (with(11, resized(x2apic(9, 1, 9), 15)), Entry, 11, 0),
        (with(9, resized(lapic_nmi(0xFF, 0, 1), 7)), Entry, 9, 0),
        // A usable processor at the broadcast ID; the same ID or UID twice,
        // across both entry types.
        (with(1, lapic(1, 0xFF, 1)), Value, 1, 3),
        (with(11, x2apic(u32::MAX, 1, 7)), Value, 11, 4),
        (with(1, lapic(1, 0, 1)), Duplicate, 1, 3),
        (with(11, x2apic(1, 1, 7)), Duplicate, 11, 4),
        (with(1, lapic(0, 1, 1)), Duplicate, 1, 2),
        (with(11, x2apic(7, 1, 1)), Duplicate, 11, 12),
        // I/O APICs: no address, a misaligned one, a repeated ID or GSI base.
        (with(3, ioapic(0, 0, 0)), Value, 3, 4),
        (with(3, ioapic(0, 0xFEC0_0008, 0)), Value, 3, 4),
        (with(11, ioapic(0, 0xFEC0_1000, 24)), Duplicate, 11, 2),
        (with(11, ioapic(1, 0xFEC0_1000, 0)), Duplicate, 11, 8),
        // Overrides: not ISA, past IRQ 15, reserved polarity or trigger, an
        // IRQ given twice.
        (with(4, iso(1, 0, 2, 0)), Value, 4, 2),
        (with(4, iso(0, 16, 2, 0)), Value, 4, 3),
        (with(4, iso(0, 0, 2, 0b10)), Value, 4, 8),
        (with(4, iso(0, 0, 2, 0b1000)), Value, 4, 8),
        (with(11, iso(0, 9, 20, 0xF)), Duplicate, 11, 3),
        // NMI sources and local NMIs: reserved flags, a LINT input past 1.
        (with(11, nmi_source(0b10, 0)), Value, 11, 2),
        (with(9, lapic_nmi(0xFF, 0b1000, 1)), Value, 9, 3),
        (with(9, lapic_nmi(0xFF, 0, 2)), Value, 9, 5),
        (with(11, x2apic_nmi(0b10, 0, 1)), Value, 11, 2),
        (with(11, x2apic_nmi(0, 0, 2)), Value, 11, 8),
        // The local APIC address: overridden twice, or to no or an unaligned
        // address.
        (
            [
                base.clone(),
                vec![lapic_override(0xFEE0_0000), lapic_override(0xFEE0_0000)],
            ]
            .concat(),
            Duplicate,
            12,
            4,
        ),
        (with(11, lapic_override(0)), Value, 11, 4),
        (with(11, lapic_override(0xFEE0_0800)), Value, 11, 4),
        // More local NMIs than the table bound.
        (
            [vec![lapic(0, 0, 1)], vec![lapic_nmi(0xFF, 0, 1); 17]].concat(),
            Full,
            17,
            0,
        ),
    ];
    for (entries, refusal, i, field) in &cases {
        let mem = q35_acpi(
            madt_table(1, 0xFEE0_0000, entries),
            fadt_bytes(3, 244),
            hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0),
        );
        let got = mem.discover().unwrap();
        let want = refusal(entry_at(entries, *i) + field);
        assert_eq!(got.madt, Some(Err(want)), "{want:?} {entries:02x?}");
        assert_eq!((got.fadt, got.hpet), (good.fadt, good.hpet));
    }
    // No processor enabled, only absent ones.
    let none = madt_table(1, 0xFEE0_0000, &[lapic(0, 0, 0), lapic(1, 1, 2)]);
    assert_eq!(acpi::parse_madt(&none), Err(NoProcessor));
    // The MADT's own address field, when nothing overrides it.
    for at in [0, 0xFEE0_0010] {
        assert_eq!(acpi::parse_madt(&madt_table(1, at, &base)), Err(Value(36)));
    }
    // An override replaces it, and is what Frame keeps.
    let moved = [base.clone(), vec![lapic_override(0x1_0000_0000)]].concat();
    let moved = acpi::parse_madt(&madt_table(1, 0xFEE0_0000, &moved)).unwrap();
    assert_eq!(moved.lapic, 0x1_0000_0000);
    assert_eq!(
        acpi::parse_madt(&acpi_table(b"APIC", 1, &[0; 7])),
        Err(Length)
    );

    // The table as read: a bad checksum, a length below the header or past
    // 1 MiB, a body the reader cannot supply.
    let fadt = fadt_bytes(3, 244);
    let hpet = hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0);
    let mut bad_sum = madt_table(1, 0xFEE0_0000, &base);
    bad_sum[50] ^= 1;
    let mut short_len = madt_table(1, 0xFEE0_0000, &base);
    short_len[4..8].copy_from_slice(&35u32.to_le_bytes());
    let mut long_len = madt_table(1, 0xFEE0_0000, &base);
    long_len[4..8].copy_from_slice(&((1u32 << 20) + 1).to_le_bytes());
    let mut cut = madt_table(1, 0xFEE0_0000, &base);
    cut.truncate(60);
    for (madt, want) in [
        (bad_sum, TableError::Checksum),
        (short_len, Length),
        (long_len, Length),
        (cut, TableError::Unreadable(MADT_AT)),
    ] {
        let got = q35_acpi(madt, fadt.clone(), hpet.clone())
            .discover()
            .unwrap();
        assert_eq!(got.madt, Some(Err(want)), "{want:?}");
        assert_eq!((got.fadt, got.hpet), (good.fadt, good.hpet));
    }
}

#[test]
fn fos_op9q_x86_acpi_refuses_a_damaged_fadt_or_hpet_and_keeps_the_others() {
    use acpi::TableError::{Length, Repeated, Value};
    let good = q35_platform().discover().unwrap();
    let madt = madt_table(1, 0xFEE0_0000, &q35_madt_entries());
    let hpet = hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0);
    // Too short for its revision; a PM timer outside I/O and memory space,
    // past the port range or unaligned in memory, of the wrong length; a
    // reset register of the wrong space or width, at no address, past the
    // port range, or not in the table.
    for (fadt, want) in [
        (fadt_bytes(1, 115), Length),
        (fadt_bytes(3, 243), Length),
        (fadt_patched(3, 244, 208, &[2]), Value(208)),
        (
            fadt_patched(3, 244, 212, &0xFFFDu64.to_le_bytes()),
            Value(208),
        ),
        (
            fadt_patched(3, 244, 208, &[0, 32, 0, 3, 0x0A, 0x06]),
            Value(208),
        ),
        (fadt_patched(1, 129, 91, &[2]), Value(91)),
        (
            fadt_patched(1, 129, 76, &0xFFFDu32.to_le_bytes()),
            Value(76),
        ),
        (fadt_patched(3, 244, 116, &[3]), Value(116)),
        (fadt_patched(3, 244, 117, &[16]), Value(116)),
        (fadt_patched(3, 244, 118, &[1]), Value(116)),
        (fadt_patched(3, 244, 120, &[0; 8]), Value(116)),
        (
            fadt_patched(3, 244, 120, &0x1_0000u64.to_le_bytes()),
            Value(116),
        ),
        (
            fadt_patched(1, 128, 112, &(1u32 << 10).to_le_bytes()),
            Length,
        ),
    ] {
        let got = q35_acpi(madt.clone(), fadt, hpet.clone())
            .discover()
            .unwrap();
        assert_eq!(got.fadt, Some(Err(want)), "{want:?}");
        assert_eq!((got.madt, got.hpet), (good.madt, good.hpet));
    }
    // The 64-bit timer field in memory space is kept as given, and wins over
    // the legacy port; a port at the top of the range still fits.
    let in_memory = fadt_patched(3, 244, 208, &[0, 32, 0, 3, 0, 0x10, 0xC0, 0xFE]);
    assert_eq!(
        acpi::parse_fadt(&in_memory).unwrap().pm_timer,
        Some(acpi::PmTimer {
            space: 0,
            address: 0xFEC0_1000,
            bits: 24
        })
    );
    let top = fadt_patched(3, 244, 212, &0xFFFCu64.to_le_bytes());
    assert_eq!(
        acpi::parse_fadt(&top).unwrap().pm_timer.unwrap().address,
        0xFFFC
    );
    // An ACPI 1.0 FADT: the legacy timer port, 24 bits without TMR_VAL_EXT,
    // no IA-PC flags even where the bytes are set.
    let old = acpi::parse_fadt(&fadt_patched(1, 116, 112, &0u32.to_le_bytes())).unwrap();
    assert_eq!(
        (old.boot_arch, old.pm_timer, old.reset),
        (
            0,
            Some(acpi::PmTimer {
                space: 1,
                address: 0x608,
                bits: 24
            }),
            None
        )
    );
    // Before revision 3 the 64-bit fields are not read, whatever they hold.
    let rev2 = acpi::parse_fadt(&fadt_patched(2, 244, 212, &0x700u64.to_le_bytes())).unwrap();
    assert_eq!(rev2.pm_timer.map(|p| p.address), Some(0x608));
    // No VGA and no CMOS clock.
    let bare = (1u16 << 2) | (1 << 5);
    let bare = acpi::parse_fadt(&fadt_patched(3, 244, 109, &bare.to_le_bytes())).unwrap();
    assert!(bare.vga_absent() && bare.cmos_rtc_absent());
    assert!(!bare.has_8042() && !bare.msi_unsupported());
    // Hardware-reduced: no timer and no reset register given, none reported.
    let mut reduced = fadt_bytes(3, 244);
    reduced[76..80].fill(0);
    reduced[212..220].fill(0);
    reduced[112..116].copy_from_slice(&(1u32 << 20).to_le_bytes());
    acpi_reseal(&mut reduced);
    let reduced = acpi::parse_fadt(&reduced).unwrap();
    assert!(reduced.hardware_reduced());
    assert_eq!((reduced.pm_timer, reduced.reset), (None, None));
    let no_msi = acpi::parse_fadt(&fadt_patched(3, 244, 109, &(1u16 << 3).to_le_bytes())).unwrap();
    assert!(no_msi.msi_unsupported() && !no_msi.has_8042());

    // HPET: no revision, no or the all-ones vendor, not memory, no or an
    // unaligned address, a reserved page protection, too short.
    let fadt = fadt_bytes(3, 244);
    for (hpet, want) in [
        (hpet_bytes(HPET_ID & !0xFF, 0, 0xFED0_0000, 0), Value(36)),
        (hpet_bytes(HPET_ID & 0xFFFF, 0, 0xFED0_0000, 0), Value(38)),
        (
            hpet_bytes(HPET_ID | 0xFFFF_0000, 0, 0xFED0_0000, 0),
            Value(38),
        ),
        (hpet_bytes(HPET_ID, 1, 0xFED0_0000, 0), Value(40)),
        (hpet_bytes(HPET_ID, 0, 0, 0), Value(44)),
        (hpet_bytes(HPET_ID, 0, 0xFED0_0200, 0), Value(44)),
        (hpet_bytes(HPET_ID, 0, 0xFED0_0000, 3), Value(55)),
        (acpi_table(b"HPET", 1, &[1; 19]), Length),
    ] {
        let got = q35_acpi(madt.clone(), fadt.clone(), hpet)
            .discover()
            .unwrap();
        assert_eq!(got.hpet, Some(Err(want)), "{want:?}");
        assert_eq!((got.madt, got.fadt), (good.madt, good.fadt));
    }
    // One comparator, a 32-bit counter, no legacy routes.
    let plain = acpi::parse_hpet(&hpet_bytes(1 | (0x1022 << 16), 0, 0xFED0_0000, 0)).unwrap();
    assert_eq!(
        (
            plain.vendor,
            plain.comparators,
            plain.counter_64,
            plain.legacy_replacement
        ),
        (0x1022, 1, false, false)
    );
    // OEM attributes in the protection byte's high nibble are not refused.
    let oem = acpi::parse_hpet(&hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0x21)).unwrap();
    assert_eq!(oem.page_protection, 1);

    // A second or third table of a kind makes that facility ambiguous, even
    // when every copy is good; the second copy is never read whole.
    for copies in [2, 3] {
        let mut named = vec![(FADT_AT, fadt.clone())];
        for i in 0..copies {
            named.push((MADT_AT + i * 0x1000, madt.clone()));
        }
        let mem = AcpiMemory::new(named);
        let got = mem.discover().unwrap();
        assert_eq!(got.madt, Some(Err(Repeated)));
        assert_eq!((got.fadt, got.hpet), (good.fadt, None));
        let second = mem
            .reads
            .borrow()
            .iter()
            .filter(|r| r.0 == MADT_AT + 0x1000)
            .count();
        assert_eq!(second, 1);
    }
}

#[test]
fn fos_op9q_x86_acpi_root_refusals_read_nothing_past_them() {
    use acpi::AcpiError::{Checksum, Length, Revision, Signature, Unreadable};
    // The q35 tables with the RSDP rebuilt around `bytes` at `at`, its
    // checksums holding.
    let rsdp = |at: usize, bytes: &[u8]| {
        let mut mem = q35_platform();
        mem.tables[0].1 = acpi_rsdp_patched(ACPI_XSDT_AT, 2, at, bytes);
        mem
    };
    // The same with the XSDT patched and resealed.
    let xsdt = |at: usize, bytes: &[u8]| {
        let mut mem = q35_platform();
        let t = &mut mem.tables[1].1;
        t[at..at + bytes.len()].copy_from_slice(bytes);
        acpi_reseal(t);
        mem
    };
    // The first 20 bytes no longer sum to zero, though all 36 still do.
    let mut rsdp_sum = q35_platform();
    let r = &mut rsdp_sum.tables[0].1;
    r[8] = r[8].wrapping_add(1);
    r[32] = r[32].wrapping_sub(1);
    let mut rsdp_ext_sum = q35_platform();
    rsdp_ext_sum.tables[0].1[32] ^= 1;
    let mut xsdt_sum = q35_platform();
    xsdt_sum.tables[1].1[40] ^= 1;
    for (mem, want, reads) in [
        (rsdp(0, b"RSD PTX "), Signature, 1),
        (rsdp(15, &[1]), Revision(1), 1),
        (rsdp(20, &20u32.to_le_bytes()), Length, 1),
        (rsdp_sum, Checksum, 1),
        (rsdp_ext_sum, Checksum, 1),
        (
            rsdp(24, &0x6000_0000u64.to_le_bytes()),
            Unreadable(0x6000_0000),
            2,
        ),
        (
            rsdp(24, &(u64::MAX - 8).to_le_bytes()),
            Unreadable(u64::MAX - 8),
            1,
        ),
        (xsdt(0, b"RSDT"), Signature, 3),
        (xsdt(4, &35u32.to_le_bytes()), Length, 2),
        (xsdt(4, &((1u32 << 20) + 1).to_le_bytes()), Length, 2),
        (xsdt(4, &84u32.to_le_bytes()), Unreadable(ACPI_XSDT_AT), 3),
        (xsdt_sum, Checksum, 3),
        (xsdt(36, &0u64.to_le_bytes()), Unreadable(0), 3),
        (
            xsdt(44, &0x7000_0000u64.to_le_bytes()),
            Unreadable(0x7000_0000),
            6,
        ),
        (
            xsdt(36, &(u64::MAX - 20).to_le_bytes()),
            Unreadable(u64::MAX - 20),
            3,
        ),
    ] {
        assert_eq!(mem.discover(), Err(want), "{want:?}");
        // The walk stopped where it refused; the wrapping addresses were
        // never asked for.
        let asked = mem.reads.borrow();
        assert_eq!(asked.len(), reads, "{want:?} {asked:x?}");
        assert!(
            asked
                .iter()
                .all(|&(at, len)| at.checked_add(len as u64).is_some())
        );
    }
    // A null entry is refused even where address 0 reads as memory.
    let mut null = xsdt(36, &0u64.to_le_bytes());
    null.tables.push((0, vec![0; 64]));
    assert_eq!(null.discover(), Err(Unreadable(0)));
    assert_eq!(null.reads.borrow().len(), 3);
    // A reader that answers short is refused like one that cannot answer:
    // at the root, the walk; at a table, that table.
    let mem = q35_platform();
    let short = |at, len| mem.read(at, len).map(|b: &[u8]| &b[..len - 1]);
    assert_eq!(
        acpi::discover(ACPI_RSDP_AT, short),
        Err(Unreadable(ACPI_RSDP_AT))
    );
    let platform = acpi::discover(ACPI_RSDP_AT, |at, len| {
        let short = at == MADT_AT && len > 36;
        mem.read(at, len)
            .map(|b| if short { &b[..len - 1] } else { b })
    })
    .unwrap();
    assert_eq!(
        platform.madt,
        Some(Err(acpi::TableError::Unreadable(MADT_AT)))
    );
    assert!(platform.fadt.unwrap().is_ok() && platform.hpet.unwrap().is_ok());
    // An XSDT that names no table, or ends inside an entry, is refused.
    for body in [vec![], vec![0u8; 12]] {
        let mut mem = q35_platform();
        mem.tables[1].1 = acpi_table(b"XSDT", 1, &body);
        assert_eq!(mem.discover(), Err(Length));
    }
    // 256 entries are walked; 257 are refused before any is read.
    let many = |n: u64| {
        let mut mem = q35_platform();
        let body: Vec<u8> = (0..n).flat_map(|_| 0x7FE5_0000u64.to_le_bytes()).collect();
        mem.tables[1].1 = acpi_table(b"XSDT", 1, &body);
        mem
    };
    let walked = many(256);
    assert_eq!(
        walked.discover(),
        Ok(acpi::Platform {
            madt: None,
            fadt: None,
            hpet: None
        })
    );
    assert_eq!(walked.reads.borrow().len(), 3 + 256);
    let refused = many(257);
    assert_eq!(refused.discover(), Err(Length));
    assert_eq!(refused.reads.borrow().len(), 3);
}

#[test]
fn fos_op9q_x86_acpi_lines_name_each_table_its_facts_or_its_refusal() {
    let text = |found: Option<Result<&acpi::Platform, acpi::AcpiError>>| {
        let lines = acpi::platform_lines("q-1", found).unwrap();
        lines.map(|l| l.as_str().to_owned())
    };
    let head = |name: &str| format!("FOS_ACPI:{name} arch=x86_64 attempt=q-1 ");
    let q35 = q35_platform().discover().unwrap();
    assert_eq!(
        text(Some(Ok(&q35))),
        [
            head("madt")
                + "cpus=2 enabled=2 apic_max=1 lapic=0xfee00000 ioapics=1 ioapic=0xfec00000 \
                   overrides=5 irq0=2 nmis=1 pcat=1 ok\n",
            head("fadt")
                + "sci=9 msi=1 hw_reduced=0 i8042=1 pmtmr=io:0x608/24 reset=io:0xcf9/0xf ok\n",
            head("hpet") + "at=0xfed00000 vendor=0x8086 comparators=3 counter=64 legacy=1 ok\n",
        ]
    );
    // Absent tables, and a refusal with and without an offset.
    let mut entries = q35_madt_entries();
    entries[1] = lapic(1, 0, 1);
    let mut bad_sum = hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0);
    bad_sum[40] ^= 1;
    let mem = AcpiMemory::new(vec![
        (MADT_AT, madt_table(1, 0xFEE0_0000, &entries)),
        (HPET_AT, bad_sum),
    ]);
    let damaged = mem.discover().unwrap();
    let offset = entry_at(&entries, 1) + 3;
    assert_eq!(
        text(Some(Ok(&damaged))),
        [
            head("madt") + &format!("reason=duplicate offset={offset:#x} fail\n"),
            head("fadt") + "at=none ok\n",
            head("hpet") + "reason=checksum fail\n",
        ]
    );
    // What else a table can say: x2APIC IDs past 254 and no I/O APIC; a
    // hardware-reduced FADT forbidding MSI, its timer in memory and no reset
    // register; an HPET with a 32-bit counter and no legacy routes.
    let madt = madt_table(5, 0xFEE0_0000, &[x2apic(0x1_0000, 1, 0), x2apic(7, 2, 1)]);
    let mut fadt = fadt_bytes(3, 244);
    fadt[109..111].copy_from_slice(&(1u16 << 3).to_le_bytes());
    fadt[112..116].copy_from_slice(&((1u32 << 20) | (1 << 8)).to_le_bytes());
    fadt[208] = 0;
    fadt[212..220].copy_from_slice(&0xFEC0_1000u64.to_le_bytes());
    acpi_reseal(&mut fadt);
    let hpet = hpet_bytes(1 | (0x1022 << 16), 0, 0xFED0_0400, 0);
    let other = q35_acpi(madt, fadt, hpet).discover().unwrap();
    assert_eq!(
        text(Some(Ok(&other))),
        [
            head("madt")
                + "cpus=2 enabled=1 apic_max=65536 lapic=0xfee00000 ioapics=0 ioapic=none \
                   overrides=0 irq0=0 nmis=0 pcat=1 ok\n",
            head("fadt")
                + "sci=9 msi=0 hw_reduced=1 i8042=0 pmtmr=mem:0xfec01000/32 reset=none ok\n",
            head("hpet") + "at=0xfed00400 vendor=0x1022 comparators=1 counter=32 legacy=0 ok\n",
        ]
    );
    // A reset register in PCI configuration space.
    let pci_reset = q35_acpi(
        madt_table(1, 0xFEE0_0000, &q35_madt_entries()),
        fadt_patched(3, 244, 116, &[2]),
        hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0),
    );
    let pci_reset = pci_reset.discover().unwrap();
    assert!(text(Some(Ok(&pci_reset)))[1].ends_with(" reset=pci:0xcf9/0xf ok\n"));
    // The kernel resets the machine through a port alone (`fos-uf3v8`).
    let grants = |msi, reset| acpi::Grants { msi, reset };
    assert_eq!(pci_reset.grants(), grants(true, None));
    assert_eq!(q35.grants(), grants(true, Some((0xCF9, 0x0F))));
    let refused = Err(acpi::AcpiError::Checksum);
    assert_eq!(acpi::Grants::of(&refused), grants(false, None));
    // No 8259s to mask.
    let mut no_pic = madt_table(1, 0xFEE0_0000, &q35_madt_entries());
    no_pic[40] = 0;
    acpi_reseal(&mut no_pic);
    let no_pic = q35_acpi(
        no_pic,
        fadt_bytes(3, 244),
        hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0),
    );
    let no_pic = no_pic.discover().unwrap();
    assert!(text(Some(Ok(&no_pic)))[0].ends_with(" nmis=1 pcat=0 ok\n"));
    // A refused root, or no RSDP, refuses every facility.
    let mut root = q35_platform();
    root.tables[1].1[40] ^= 1;
    let refused = root.discover();
    assert_eq!(refused, Err(acpi::AcpiError::Checksum));
    assert_eq!(
        text(Some(Err(acpi::AcpiError::Checksum))),
        ["madt", "fadt", "hpet"].map(|n| head(n) + "reason=root_checksum fail\n")
    );
    assert_eq!(
        text(None),
        ["madt", "fadt", "hpet"].map(|n| head(n) + "reason=no_rsdp fail\n")
    );
    // Each refusal's word, and the offset only where the refusal names one.
    use acpi::TableError as T;
    let words: Vec<(&str, Option<usize>)> = [
        T::Unreadable(9),
        T::Length,
        T::Checksum,
        T::Repeated,
        T::Entry(1),
        T::Value(2),
        T::Duplicate(3),
        T::Full(4),
        T::NoProcessor,
    ]
    .map(|e| (e.reason(), e.offset()))
    .to_vec();
    assert_eq!(
        words,
        [
            ("unreadable", None),
            ("length", None),
            ("checksum", None),
            ("repeated", None),
            ("entry", Some(1)),
            ("value", Some(2)),
            ("duplicate", Some(3)),
            ("full", Some(4)),
            ("no_processor", None),
        ]
    );
    use acpi::AcpiError as A;
    let roots = [
        A::Unreadable(1),
        A::Signature,
        A::Revision(1),
        A::Length,
        A::Checksum,
    ]
    .map(A::reason);
    assert_eq!(
        roots,
        [
            "root_unreadable",
            "root_signature",
            "root_revision",
            "root_length",
            "root_checksum"
        ]
    );
    // An attempt LAB.06 would refuse prints nothing.
    for attempt in ["", "q 1", &"a".repeat(65)] {
        assert!(acpi::platform_lines(attempt, Some(Ok(&q35))).is_err());
    }
}

/// An SRAT: the reserved 1, eight reserved bytes, then `entries`.
fn srat_table(revision: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = 1u32.to_le_bytes().to_vec();
    body.extend([0; 8]);
    for e in entries {
        body.extend(e);
    }
    acpi_table(b"SRAT", revision, &body)
}

/// Processor local APIC affinity: the domain's low byte at 2, its upper
/// three bytes at 9.
fn cpu_affinity(domain: u32, apic: u8, flags: u32) -> Vec<u8> {
    let d = domain.to_le_bytes();
    let mut e = vec![0, 16, d[0], apic];
    e.extend(flags.to_le_bytes());
    e.push(0);
    e.extend(&d[1..]);
    e.extend(0u32.to_le_bytes());
    e
}

fn x2apic_affinity(domain: u32, id: u32, flags: u32) -> Vec<u8> {
    let mut e = vec![2, 24, 0, 0];
    e.extend(domain.to_le_bytes());
    e.extend(id.to_le_bytes());
    e.extend(flags.to_le_bytes());
    e.extend([0; 8]);
    e
}

fn memory_affinity(domain: u32, base: u64, length: u64, flags: u32) -> Vec<u8> {
    let mut e = vec![1, 40];
    e.extend(domain.to_le_bytes());
    e.extend([0, 0]);
    e.extend(base.to_le_bytes());
    e.extend(length.to_le_bytes());
    e.extend([0; 4]);
    e.extend(flags.to_le_bytes());
    e.extend([0; 8]);
    e
}

fn slit_table(n: u64, distances: &[u8]) -> Vec<u8> {
    let mut body = n.to_le_bytes().to_vec();
    body.extend(distances);
    acpi_table(b"SLIT", 1, &body)
}

const SRAT_AT: u64 = 0x7FE6_0000;
const SLIT_AT: u64 = 0x7FE7_0000;

/// Two nodes: APIC IDs 0 and 1 and the low memory in domain 0; IDs 2 and 3,
/// x2APIC ID 300 and the upper memory (hot-pluggable at the top) in domain 1.
/// A disabled processor repeating ID 0, a disabled range overlapping the
/// first, and a GICC entry Frame passes over.
fn two_node_srat_entries() -> Vec<Vec<u8>> {
    vec![
        cpu_affinity(0, 0, 1),
        cpu_affinity(0, 1, 1),
        cpu_affinity(1, 2, 1),
        cpu_affinity(1, 3, 1),
        cpu_affinity(1, 0, 0),
        x2apic_affinity(1, 300, 1),
        memory_affinity(0, 0, 0xA_0000, 1),
        memory_affinity(0, 0x10_0000, 0x7F0_0000, 1),
        memory_affinity(1, 0x800_0000, 0x800_0000, 1),
        memory_affinity(1, 0x1000_0000, 0x1000_0000, 3),
        memory_affinity(1, 0, 0x1000, 0),
        [vec![3, 18], vec![0; 16]].concat(),
    ]
}

/// The q35 tables and, after them, an SRAT and a SLIT.
fn numa_acpi(srat: Vec<u8>, slit: Vec<u8>) -> AcpiMemory {
    let mut mem = q35_platform();
    let named = [(SRAT_AT, srat), (SLIT_AT, slit)];
    let xsdt = &mut mem.tables[1].1;
    for (at, _) in &named {
        xsdt.extend(at.to_le_bytes());
    }
    let len = xsdt.len() as u32;
    xsdt[4..8].copy_from_slice(&len.to_le_bytes());
    acpi_reseal(xsdt);
    mem.tables.extend(named);
    mem
}

#[test]
fn fos_op9q_x86_acpi_topology_lists_domains_and_distances() {
    let srat = srat_table(3, &two_node_srat_entries());
    let srat_len = srat.len();
    // Distances need not be symmetric.
    let mem = numa_acpi(srat, slit_table(2, &[10, 20, 22, 10]));
    let topology = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
    let srat = topology.srat.unwrap().unwrap();
    let cpus: Vec<(u32, u32)> = srat.cpus().iter().map(|c| (c.apic_id, c.domain)).collect();
    assert_eq!(cpus, [(0, 0), (1, 0), (2, 1), (3, 1), (300, 1)]);
    assert_eq!(
        (srat.domain_of(1), srat.domain_of(300), srat.domain_of(4)),
        (Some(0), Some(1), None)
    );
    let range = |domain, base, length, hot_pluggable| acpi::MemoryAffinity {
        base,
        length,
        domain,
        hot_pluggable,
        non_volatile: false,
    };
    assert_eq!(
        srat.memory(),
        [
            range(0, 0, 0xA_0000, false),
            range(0, 0x10_0000, 0x7F0_0000, false),
            range(1, 0x800_0000, 0x800_0000, false),
            range(1, 0x1000_0000, 0x1000_0000, true),
        ]
    );
    let slit = topology.slit.unwrap().unwrap();
    assert_eq!(slit.localities(), 2);
    assert_eq!(
        [
            slit.distance(0, 0),
            slit.distance(0, 1),
            slit.distance(1, 0)
        ],
        [Some(10), Some(20), Some(22)]
    );
    assert_eq!((slit.distance(2, 0), slit.distance(0, 2)), (None, None));
    // Only the SRAT and SLIT are read whole; every other table only as far
    // as its header.
    let whole: Vec<(u64, usize)> = mem
        .reads
        .borrow()
        .iter()
        .copied()
        .filter(|&(at, len)| len != 36 && at != ACPI_XSDT_AT)
        .collect();
    assert_eq!(whole, [(SRAT_AT, srat_len), (SLIT_AT, 48)]);
    // The platform walk passes over them.
    let platform = mem.discover().unwrap();
    assert_eq!(platform, q35_platform().discover().unwrap());
    // Without them, there is no topology to report.
    let plain = q35_platform();
    let none = acpi::discover_topology(ACPI_RSDP_AT, |at, len| plain.read(at, len)).unwrap();
    assert_eq!((none.srat, none.slit), (None, None));
    // Non-volatile memory, and an x2APIC entry in a later domain.
    let srat = acpi::parse_srat(&srat_table(
        3,
        &[
            memory_affinity(2, 0x4000_0000, 0x1000, 5),
            x2apic_affinity(63, 0x1_0000, 1),
        ],
    ))
    .unwrap();
    assert!(srat.memory()[0].non_volatile && !srat.memory()[0].hot_pluggable);
    assert_eq!(srat.domain_of(0x1_0000), Some(63));
    // Before SRAT revision 2 only a processor's low domain byte counts.
    let wide = [cpu_affinity(0x0100_0005, 7, 1)];
    let old = acpi::parse_srat(&srat_table(1, &wide)).unwrap();
    assert_eq!(old.domain_of(7), Some(5));
    let entry = srat_entry_at(&wide, 0);
    assert_eq!(
        acpi::parse_srat(&srat_table(2, &wide)),
        Err(acpi::TableError::Full(entry + 2))
    );
    // Exactly 64 localities fit.
    let n = acpi::MAX_DOMAINS;
    let matrix: Vec<u8> = (0..n * n)
        .map(|i| if i / n == i % n { 10 } else { 0xFF })
        .collect();
    let slit = acpi::parse_slit(&slit_table(64, &matrix)).unwrap();
    assert_eq!(
        (
            slit.localities(),
            slit.distance(63, 63),
            slit.distance(0, 63)
        ),
        (64, Some(10), Some(0xFF))
    );
}

/// The table offset of SRAT entry `i`.
fn srat_entry_at(entries: &[Vec<u8>], i: usize) -> usize {
    48 + entries[..i].iter().map(Vec::len).sum::<usize>()
}

#[test]
fn fos_op9q_x86_acpi_topology_refuses_a_damaged_srat_or_slit() {
    use acpi::TableError::{self, Duplicate, Entry, Full, Length, Repeated, Value};
    let base = two_node_srat_entries();
    let with = |i: usize, e: Vec<u8>| {
        let mut v = base.clone();
        if i < v.len() {
            v[i] = e;
        } else {
            v.push(e);
        }
        v
    };
    let end = base.len();
    type Refusal = fn(usize) -> TableError;
    let cases: Vec<(Vec<Vec<u8>>, Refusal, usize, usize)> = vec![
        // Entries cut short, overrunning the table, or of the wrong length.
        (with(end, vec![9]), Entry, end, 0),
        (with(end, vec![9, 1]), Entry, end, 0),
        (with(end, vec![9, 4, 0]), Entry, end, 0),
        (with(0, resized(cpu_affinity(0, 0, 1), 15)), Entry, 0, 0),
        (
            with(5, resized(x2apic_affinity(1, 300, 1), 25)),
            Entry,
            5,
            0,
        ),
        (
            with(6, resized(memory_affinity(0, 0, 0xA_0000, 1), 39)),
            Entry,
            6,
            0,
        ),
        (with(11, resized(vec![3, 18], 17)), Entry, 11, 0),
        (with(end, resized(vec![4, 12], 13)), Entry, end, 0),
        (with(end, resized(vec![5, 32], 31)), Entry, end, 0),
        (with(end, resized(vec![6, 32], 33)), Entry, end, 0),
        // An enabled processor at the broadcast ID, or repeating an ID
        // across both entry types; a domain past the bound.
        (with(1, cpu_affinity(0, 0xFF, 1)), Value, 1, 3),
        (with(5, x2apic_affinity(1, u32::MAX, 1)), Value, 5, 8),
        (with(5, x2apic_affinity(1, 3, 1)), Duplicate, 5, 8),
        (with(3, cpu_affinity(1, 2, 1)), Duplicate, 3, 3),
        (with(3, cpu_affinity(64, 3, 1)), Full, 3, 2),
        (with(5, x2apic_affinity(64, 300, 1)), Full, 5, 4),
        // Memory: empty, wrapping, past the domain bound, or overlapping an
        // enabled range by one byte either way.
        (with(9, memory_affinity(1, 0x1000_0000, 0, 1)), Value, 9, 16),
        (
            with(9, memory_affinity(1, u64::MAX - 0xFFF, 0x1001, 1)),
            Value,
            9,
            16,
        ),
        (
            with(9, memory_affinity(64, 0x1000_0000, 0x1000, 1)),
            Full,
            9,
            2,
        ),
        (
            with(9, memory_affinity(1, 0xFFF_FFFF, 0x1000, 1)),
            Duplicate,
            9,
            8,
        ),
        (
            with(end, memory_affinity(0, 0xA_0000, 0x6_0001, 1)),
            Duplicate,
            end,
            8,
        ),
    ];
    for (entries, refusal, i, field) in &cases {
        let want = refusal(srat_entry_at(entries, *i) + field);
        let mem = numa_acpi(srat_table(3, entries), slit_table(2, &[10, 21, 21, 10]));
        let got = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
        assert_eq!(got.srat, Some(Err(want)), "{want:?} {entries:02x?}");
        assert!(got.slit.unwrap().is_ok());
    }
    // Ranges that only touch are not an overlap; a disabled entry may say
    // anything.
    let touching = with(end, memory_affinity(0, 0xA_0000, 0x6_0000, 1));
    assert_eq!(
        acpi::parse_srat(&srat_table(3, &touching))
            .unwrap()
            .memory()
            .len(),
        5
    );
    let ignored = [
        cpu_affinity(0, 0, 1),
        cpu_affinity(99, 0xFF, 0),
        x2apic_affinity(99, u32::MAX, 0),
        memory_affinity(99, u64::MAX, 0, 0),
    ];
    let srat = acpi::parse_srat(&srat_table(3, &ignored)).unwrap();
    assert_eq!((srat.cpus().len(), srat.memory().len()), (1, 0));
    // Bounds: 512 processors and 64 ranges fit, one more of either does not.
    let mut cpus: Vec<Vec<u8>> = (0..512u32).map(|i| x2apic_affinity(i % 64, i, 1)).collect();
    assert_eq!(
        acpi::parse_srat(&srat_table(3, &cpus))
            .unwrap()
            .cpus()
            .len(),
        512
    );
    cpus.push(x2apic_affinity(0, 512, 1));
    assert_eq!(
        acpi::parse_srat(&srat_table(3, &cpus)),
        Err(Full(srat_entry_at(&cpus, 512)))
    );
    let mut ranges: Vec<Vec<u8>> = (0..64u64)
        .map(|i| memory_affinity(0, i << 20, 1 << 20, 1))
        .collect();
    assert_eq!(
        acpi::parse_srat(&srat_table(3, &ranges))
            .unwrap()
            .memory()
            .len(),
        64
    );
    ranges.push(memory_affinity(0, 64 << 20, 1 << 20, 1));
    assert_eq!(
        acpi::parse_srat(&srat_table(3, &ranges)),
        Err(Full(srat_entry_at(&ranges, 64)))
    );
    assert_eq!(
        acpi::parse_srat(&acpi_table(b"SRAT", 3, &[0; 11])),
        Err(Length)
    );
    // Each parser reads only its own table.
    assert_eq!(
        acpi::parse_srat(&slit_table(2, &[10, 20, 22, 10])),
        Err(Length)
    );
    let mut posing = slit_table(1, &[10]);
    assert!(acpi::parse_slit(&posing).is_ok());
    posing[..4].copy_from_slice(b"SRAT");
    acpi_reseal(&mut posing);
    assert_eq!(acpi::parse_slit(&posing), Err(Length));

    // SLIT: no localities, more than the bound, a matrix of the wrong size,
    // a diagonal other than 10, a reserved distance.
    let srat = srat_table(3, &base);
    for (slit, want) in [
        (slit_table(0, &[]), Value(36)),
        (slit_table(65, &[]), Full(36)),
        (slit_table(2, &[10, 21, 21]), Length),
        (slit_table(2, &[10, 21, 21, 10, 10]), Length),
        (slit_table(1, &[11]), Value(44)),
        (slit_table(2, &[10, 21, 21, 9]), Value(47)),
        (slit_table(2, &[10, 9, 21, 10]), Value(45)),
        (acpi_table(b"SLIT", 1, &[1; 7]), Length),
    ] {
        let mem = numa_acpi(srat.clone(), slit);
        let got = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
        assert_eq!(got.slit, Some(Err(want)), "{want:?}");
        assert!(got.srat.unwrap().is_ok());
    }
    // Two SRATs make the affinity ambiguous; the SLIT stands.
    let mut mem = numa_acpi(srat.clone(), slit_table(2, &[10, 21, 21, 10]));
    let xsdt = &mut mem.tables[1].1;
    xsdt.extend(SRAT_AT.to_le_bytes());
    let len = xsdt.len() as u32;
    xsdt[4..8].copy_from_slice(&len.to_le_bytes());
    acpi_reseal(xsdt);
    let got = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
    assert_eq!(got.srat, Some(Err(Repeated)));
    assert!(got.slit.unwrap().is_ok());

    // In place, a parse keeps nothing of what its slot held (`fos-i12zh`).
    let mut slot = acpi::parse_srat(&srat_table(3, &cpus[..512])).unwrap();
    assert_eq!(acpi::parse_srat_into(&srat, &mut slot), Ok(()));
    assert_eq!(slot, acpi::parse_srat(&srat).unwrap());
    let two = slit_table(2, &[10, 21, 21, 10]);
    let mut slit = acpi::parse_slit(&slit_table(3, &[10, 30, 30, 30, 10, 30, 30, 30, 10])).unwrap();
    assert_eq!(acpi::parse_slit_into(&two, &mut slit), Ok(()));
    assert_eq!(slit, acpi::parse_slit(&two).unwrap());
}

/// SplitMix64: a fixed seed gives the same inputs on every run.
struct Splitmix(u64);

impl Splitmix {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

const FUZZ_ROUNDS: usize = 4000;
/// Every campaign takes well under a second; one still running after this
/// has hung, and the input it was on is named.
const FUZZ_DEADLINE: std::time::Duration = std::time::Duration::from_secs(120);
const INTERESTING: [u32; 15] = [
    0,
    1,
    2,
    4,
    9,
    10,
    15,
    16,
    36,
    63,
    64,
    0x7F,
    0xFF,
    0xFFFF,
    u32::MAX,
];
const INTERESTING_WIDE: [u64; 5] = [0, 0xFFFF_FFFF, 1 << 63, u64::MAX - 35, u64::MAX];

/// One to four edits: a bit flip, an interesting byte, dword or qword, a cut,
/// random bytes appended, or a slice of the body repeated at the end.
fn mutate(rng: &mut Splitmix, seed: &[u8]) -> Vec<u8> {
    let mut t = seed.to_vec();
    for _ in 0..1 + rng.below(4) {
        let pick = INTERESTING[rng.below(INTERESTING.len())];
        let wide = INTERESTING_WIDE[rng.below(INTERESTING_WIDE.len())];
        match rng.below(7) {
            0 if !t.is_empty() => {
                let i = rng.below(t.len());
                t[i] ^= 1 << rng.below(8);
            }
            1 if !t.is_empty() => {
                let i = rng.below(t.len());
                t[i] = pick as u8;
            }
            2 if t.len() >= 4 => {
                let i = rng.below(t.len() - 3);
                t[i..i + 4].copy_from_slice(&pick.to_le_bytes());
            }
            3 => t.truncate(rng.below(t.len() + 1)),
            4 => {
                for _ in 0..rng.below(48) {
                    t.push(rng.next() as u8);
                }
            }
            5 if t.len() > 36 => {
                let from = 36 + rng.below(t.len() - 36);
                let to = from + rng.below(t.len() - from + 1).min(48);
                t.extend_from_within(from..to);
            }
            6 if t.len() >= 8 => {
                let i = rng.below(t.len() - 7);
                t[i..i + 8].copy_from_slice(&wide.to_le_bytes());
            }
            _ => {}
        }
    }
    t
}

/// Run `campaign` on its own thread. It publishes each input before trying
/// it, so a panic or a hang is reported with the input that caused it.
fn watched<T: Send + 'static>(
    name: &str,
    campaign: impl FnOnce(&std::sync::Mutex<Vec<u8>>) -> T + Send + 'static,
) -> T {
    let current = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let shared = std::sync::Arc::clone(&current);
    let (sent, done) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| campaign(&shared)));
        let _ = sent.send(outcome);
    });
    let input = || current.lock().map(|i| i.clone()).unwrap_or_default();
    match done.recv_timeout(FUZZ_DEADLINE) {
        Ok(outcome) => {
            worker.join().expect("a campaign that reported has ended");
            outcome.unwrap_or_else(|_| panic!("{name} broke on {:02x?}", input()))
        }
        // A hung campaign cannot be joined; it ends with the test process.
        Err(_) => panic!("{name} hung on {:02x?}", input()),
    }
}

/// Mutate `seed` `FUZZ_ROUNDS` times; `check` must neither panic nor hang,
/// and says whether the input was accepted. Both outcomes must occur often
/// enough that the run exercised the parser past its first refusal.
fn fuzz(name: &str, seed: &[u8], rng: &mut Splitmix, check: fn(&[u8]) -> bool) {
    assert!(check(seed), "{name} seed is accepted");
    let inputs: Vec<Vec<u8>> = (0..FUZZ_ROUNDS).map(|_| mutate(rng, seed)).collect();
    let accepted = watched(name, move |current| {
        let mut accepted = 0;
        for input in &inputs {
            *current.lock().unwrap() = input.clone();
            accepted += usize::from(check(input));
        }
        accepted
    });
    assert!(
        (FUZZ_ROUNDS / 20..=FUZZ_ROUNDS - FUZZ_ROUNDS / 20).contains(&accepted),
        "{name}: {accepted} of {FUZZ_ROUNDS} accepted"
    );
}

/// A refusal names a byte of the table it refused, if it names one.
fn names_inside(error: acpi::TableError, len: usize) -> bool {
    error.offset().is_none_or(|at| at < len)
}

fn le(t: &[u8], at: usize, width: usize) -> u64 {
    t[at..at + width]
        .iter()
        .rev()
        .fold(0, |v, &b| (v << 8) | u64::from(b))
}

/// Each entry type's length, where the spec fixes one.
const MADT_FIXED: [(u8, usize); 8] = [
    (0, 8),
    (1, 12),
    (2, 10),
    (3, 8),
    (4, 6),
    (5, 12),
    (9, 16),
    (10, 12),
];
const SRAT_FIXED: [(u8, usize); 7] = [
    (0, 16),
    (1, 40),
    (2, 24),
    (3, 18),
    (4, 12),
    (5, 32),
    (6, 32),
];

/// The entries from `start`, which must tile the table exactly: each at
/// least two bytes, and of its type's length where the spec fixes one.
fn entries_of<'t>(t: &'t [u8], start: usize, fixed: &[(u8, usize)]) -> Vec<&'t [u8]> {
    let mut entries = Vec::new();
    let mut off = start;
    while off < t.len() {
        let len = usize::from(*t.get(off + 1).expect("a whole entry header"));
        assert!(len >= 2 && off + len <= t.len(), "entry at {off}");
        if let Some(&(_, want)) = fixed.iter().find(|&&(kind, _)| kind == t[off]) {
            assert_eq!(len, want, "entry at {off}");
        }
        entries.push(&t[off..off + len]);
        off += len;
    }
    entries
}

/// MPS INTI flags: polarity and trigger mode 2 are reserved.
fn inti_valid(flags: u64) -> bool {
    flags & 3 != 2 && (flags >> 2) & 3 != 2
}

/// An accepted MADT keeps exactly the usable processors, I/O APICs, ISA
/// overrides and local NMIs its entries list, in table order, and the local
/// APIC block an override moves it to, as the spec lays the entries out.
fn madt_matches_layout(m: &acpi::Madt, t: &[u8]) {
    let usable = |flags: u64| flags & 1 != 0 || (t[8] >= 5 && flags & 2 != 0);
    let (mut cpus, mut io, mut overrides, mut nmis) =
        (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let (mut lapic, mut moved) = (le(t, 36, 4), 0);
    for e in entries_of(t, 44, &MADT_FIXED) {
        match e[0] {
            0 if usable(le(e, 4, 4)) => {
                assert_ne!(e[3], 0xFF, "broadcast");
                cpus.push((le(e, 3, 1), le(e, 2, 1), le(e, 4, 4) & 1 != 0));
            }
            9 if usable(le(e, 8, 4)) => {
                cpus.push((le(e, 4, 4), le(e, 12, 4), le(e, 8, 4) & 1 != 0));
            }
            1 => io.push((le(e, 2, 1), le(e, 4, 4), le(e, 8, 4))),
            2 => {
                assert_eq!(e[2], 0, "ISA bus");
                overrides.push((le(e, 3, 1), le(e, 4, 4), le(e, 8, 2)));
            }
            3 => assert!(inti_valid(le(e, 2, 2))),
            4 => nmis.push((
                (e[2] != 0xFF).then(|| le(e, 2, 1)),
                le(e, 3, 2),
                le(e, 5, 1),
            )),
            10 => {
                let uid = le(e, 4, 4);
                let all = uid == u64::from(u32::MAX);
                nmis.push(((!all).then_some(uid), le(e, 2, 2), le(e, 8, 1)));
            }
            5 => {
                moved += 1;
                lapic = le(e, 4, 8);
            }
            _ => {}
        }
    }
    assert!(moved <= 1, "one override at most");
    assert_eq!(m.lapic, lapic);
    let kept: Vec<_> = m
        .cpus()
        .iter()
        .map(|c| (u64::from(c.apic_id), u64::from(c.uid), c.enabled))
        .collect();
    assert_eq!(kept, cpus);
    let kept: Vec<_> = m
        .io_apics()
        .iter()
        .map(|a| (u64::from(a.id), u64::from(a.address), u64::from(a.gsi_base)))
        .collect();
    assert_eq!(kept, io);
    let kept: Vec<_> = m
        .overrides()
        .iter()
        .map(|o| (u64::from(o.irq), u64::from(o.gsi), u64::from(o.flags)))
        .collect();
    assert_eq!(kept, overrides);
    let kept: Vec<_> = m
        .local_nmis()
        .iter()
        .map(|n| (n.uid.map(u64::from), u64::from(n.flags), u64::from(n.lint)))
        .collect();
    assert_eq!(kept, nmis);
}

/// What the spec says of an accepted MADT read from `t`.
fn madt_holds(m: &acpi::Madt, t: &[u8]) {
    assert_eq!(&t[..4], b"APIC");
    madt_matches_layout(m, t);
    assert_eq!(m.pcat_compat, t[40] & 1 != 0);
    let cpus = m.cpus();
    assert!(cpus.len() <= 512);
    assert_eq!(m.enabled_cpus(), cpus.iter().filter(|c| c.enabled).count());
    assert!(m.enabled_cpus() >= 1);
    for (i, c) in cpus.iter().enumerate() {
        assert_ne!(c.apic_id, u32::MAX);
        assert!(
            cpus[..i]
                .iter()
                .all(|o| o.apic_id != c.apic_id && o.uid != c.uid)
        );
    }
    assert!(
        m.lapic != 0 && m.lapic.is_multiple_of(0x1000),
        "{:#x}",
        m.lapic
    );
    let io = m.io_apics();
    assert!(io.len() <= 16);
    for (i, a) in io.iter().enumerate() {
        assert!(a.address != 0 && a.address.is_multiple_of(16));
        assert!(
            io[..i]
                .iter()
                .all(|o| o.id != a.id && o.gsi_base != a.gsi_base)
        );
    }
    let overrides = m.overrides();
    assert!(overrides.len() <= 16);
    for (i, o) in overrides.iter().enumerate() {
        assert!(o.irq <= 15 && inti_valid(u64::from(o.flags)));
        assert!(overrides[..i].iter().all(|p| p.irq != o.irq));
        assert_eq!(m.isa_gsi(o.irq), Some((o.gsi, o.flags)));
    }
    assert!(m.local_nmis().len() <= 16);
    assert!(
        m.local_nmis()
            .iter()
            .all(|n| n.lint <= 1 && inti_valid(u64::from(n.flags)))
    );
}

fn fadt_holds(f: &acpi::Fadt, t: &[u8]) {
    assert_eq!(&t[..4], b"FACP");
    assert_eq!(
        (u64::from(f.revision), u64::from(f.sci), u64::from(f.flags)),
        (u64::from(t[8]), le(t, 46, 2), le(t, 112, 4))
    );
    if let Some(timer) = f.pm_timer {
        assert_eq!(timer.bits, if f.flags & (1 << 8) != 0 { 32 } else { 24 });
        match timer.space {
            0 => assert!(f.revision >= 3 && timer.address != 0 && timer.address.is_multiple_of(4)),
            1 => assert!(timer.address <= 0xFFFC),
            space => panic!("timer in space {space}"),
        }
    }
    let x_timer = (f.revision >= 3)
        .then(|| (t[208], le(t, 212, 8)))
        .filter(|&(_, address)| address != 0);
    match (f.pm_timer, x_timer) {
        (Some(timer), Some(x)) => assert_eq!((timer.space, timer.address), x),
        (Some(timer), None) => {
            assert_eq!((timer.space, timer.address, t[91]), (1, le(t, 76, 4), 4))
        }
        (None, x) => assert!(x.is_none() && le(t, 76, 4) == 0),
    }
    assert_eq!(f.reset.is_some(), f.flags & (1 << 10) != 0);
    if let Some(reset) = f.reset {
        assert_eq!(
            (reset.space, t[117], t[118], reset.address, reset.value),
            (t[116], 8, 0, le(t, 120, 8), t[128])
        );
        assert!(reset.space <= 2 && reset.address != 0);
        assert!(reset.space != 1 || reset.address <= 0xFFFF);
    }
    let boot_arch = if f.revision >= 3 { le(t, 109, 2) } else { 0 };
    assert_eq!(u64::from(f.boot_arch), boot_arch);
    assert_eq!(
        [
            f.has_8042(),
            f.vga_absent(),
            f.msi_unsupported(),
            f.cmos_rtc_absent(),
            f.hardware_reduced()
        ],
        [
            boot_arch & 2 != 0,
            boot_arch & 4 != 0,
            boot_arch & 8 != 0,
            boot_arch & 0x20 != 0,
            f.flags & (1 << 20) != 0
        ]
    );
}

fn hpet_holds(h: &acpi::Hpet, t: &[u8]) {
    assert_eq!(&t[..4], b"HPET");
    assert_eq!(t[40], 0, "memory space");
    let id = le(t, 36, 4);
    assert_eq!(
        (
            h.revision,
            h.counter_64,
            h.legacy_replacement,
            h.page_protection
        ),
        (
            t[36],
            id & (1 << 13) != 0,
            id & (1 << 15) != 0,
            t[55] & 0x0F
        )
    );
    assert_eq!(
        (u64::from(h.vendor), u64::from(h.comparators), h.address),
        (id >> 16, ((id >> 8) & 0x1F) + 1, le(t, 44, 8))
    );
    assert!(h.address != 0 && h.address.is_multiple_of(1024));
    assert!(!matches!(h.vendor, 0 | 0xFFFF) && h.revision != 0);
    assert!(h.page_protection <= 2);
}

fn srat_holds(s: &acpi::Srat, t: &[u8]) {
    assert_eq!(&t[..4], b"SRAT");
    let wide = t[8] >= 2;
    let (mut want_cpus, mut want_ranges) = (Vec::new(), Vec::new());
    for e in entries_of(t, 48, &SRAT_FIXED) {
        match e[0] {
            0 if le(e, 4, 4) & 1 != 0 => {
                assert_ne!(e[3], 0xFF, "broadcast");
                let high = if wide { le(e, 9, 3) } else { 0 };
                want_cpus.push((u64::from(e[3]), le(e, 2, 1) | (high << 8)));
            }
            2 if le(e, 12, 4) & 1 != 0 => want_cpus.push((le(e, 8, 4), le(e, 4, 4))),
            1 if le(e, 28, 4) & 1 != 0 => {
                want_ranges.push((le(e, 8, 8), le(e, 16, 8), le(e, 2, 4), le(e, 28, 4) & 6));
            }
            _ => {}
        }
    }
    let kept: Vec<(u64, u64)> = s
        .cpus()
        .iter()
        .map(|c| (u64::from(c.apic_id), u64::from(c.domain)))
        .collect();
    assert_eq!(kept, want_cpus);
    let kept: Vec<(u64, u64, u64, u64)> = s
        .memory()
        .iter()
        .map(|r| {
            let flags = (u64::from(r.hot_pluggable) << 1) | (u64::from(r.non_volatile) << 2);
            (r.base, r.length, u64::from(r.domain), flags)
        })
        .collect();
    assert_eq!(kept, want_ranges);
    let cpus = s.cpus();
    assert!(cpus.len() <= 512);
    for (i, c) in cpus.iter().enumerate() {
        assert!(c.apic_id != u32::MAX && c.domain < 64);
        assert!(cpus[..i].iter().all(|o| o.apic_id != c.apic_id));
        assert_eq!(s.domain_of(c.apic_id), Some(c.domain));
    }
    let ranges = s.memory();
    assert!(ranges.len() <= 64);
    for (i, r) in ranges.iter().enumerate() {
        assert!(r.length != 0 && r.domain < 64);
        let end = r
            .base
            .checked_add(r.length)
            .expect("a kept range does not wrap");
        assert!(
            ranges[..i]
                .iter()
                .all(|o| end <= o.base || o.base + o.length <= r.base)
        );
    }
}

fn slit_holds(s: &acpi::Slit, t: &[u8]) {
    assert_eq!(&t[..4], b"SLIT");
    let n = s.localities();
    assert_eq!(n as u64, le(t, 36, 8));
    assert_eq!(t.len(), 44 + n * n);
    assert!((1..=64).contains(&n));
    for from in 0..n {
        assert_eq!(s.distance(from, from), Some(10));
        for to in 0..n {
            assert_eq!(s.distance(from, to), Some(t[44 + from * n + to]));
            assert!(s.distance(from, to).is_some_and(|d| d >= 10));
        }
    }
    assert_eq!((s.distance(n, 0), s.distance(0, n)), (None, None));
}

#[test]
fn fos_op9q_x86_acpi_fuzzed_tables_never_panic_and_keep_their_invariants() {
    let mut rng = Splitmix(0x0F05_ACB1_0000_0001);
    let sparse_madt = madt_table(
        5,
        0xFEE0_0000,
        &[
            x2apic(65536, 1, 0),
            x2apic(254, 2, 1),
            lapic(2, 3, 1),
            ioapic(0, 0xFEC0_0000, 0),
            ioapic(1, 0xFEC0_1000, 24),
            iso(0, 9, 9, 0xD),
            x2apic_nmi(0, u32::MAX, 1),
            lapic_override(0xFEE0_0000),
        ],
    );
    let madt = |t: &[u8]| match acpi::parse_madt(t) {
        Ok(m) => {
            madt_holds(&m, t);
            true
        }
        Err(e) => {
            assert!(names_inside(e, t.len()), "{e:?}");
            false
        }
    };
    let q35_madt = madt_table(1, 0xFEE0_0000, &q35_madt_entries());
    fuzz("madt q35", &q35_madt, &mut rng, madt);
    fuzz("madt sparse", &sparse_madt, &mut rng, madt);
    let fadt = |t: &[u8]| match acpi::parse_fadt(t) {
        Ok(f) => {
            fadt_holds(&f, t);
            true
        }
        Err(e) => {
            assert!(names_inside(e, t.len()), "{e:?}");
            false
        }
    };
    fuzz("fadt 3", &fadt_bytes(3, 244), &mut rng, fadt);
    fuzz("fadt 2", &fadt_bytes(2, 129), &mut rng, fadt);
    let hpet = |t: &[u8]| match acpi::parse_hpet(t) {
        Ok(h) => {
            hpet_holds(&h, t);
            true
        }
        Err(e) => {
            assert!(names_inside(e, t.len()), "{e:?}");
            false
        }
    };
    let q35_hpet = hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0);
    fuzz("hpet", &q35_hpet, &mut rng, hpet);
    let srat = |t: &[u8]| match acpi::parse_srat(t) {
        Ok(s) => {
            srat_holds(&s, t);
            true
        }
        Err(e) => {
            assert!(names_inside(e, t.len()), "{e:?}");
            false
        }
    };
    let two_node = srat_table(3, &two_node_srat_entries());
    fuzz("srat 3", &two_node, &mut rng, srat);
    let narrow = [
        cpu_affinity(0, 0, 1),
        cpu_affinity(1, 1, 1),
        memory_affinity(1, 0, 0x1000, 1),
        [vec![6, 32], vec![0; 30]].concat(),
    ];
    fuzz("srat 1", &srat_table(1, &narrow), &mut rng, srat);
    let slit = |t: &[u8]| match acpi::parse_slit(t) {
        Ok(s) => {
            slit_holds(&s, t);
            true
        }
        Err(e) => {
            assert!(names_inside(e, t.len()), "{e:?}");
            false
        }
    };
    let matrix = [10, 20, 30, 21, 10, 20, 31, 22, 10];
    fuzz("slit", &slit_table(3, &matrix), &mut rng, slit);
}

/// Make the first `len` bytes of `t` sum to zero by setting byte `at`.
fn reseal_at(t: &mut [u8], len: usize, at: usize) {
    t[at] = 0;
    t[at] = 0u8.wrapping_sub(acpi_sum(&t[..len]));
}

impl AcpiMemory {
    /// Like `read`, but a range past a table's end gives what is left of it,
    /// as a reader that trusts the caller's length might.
    fn read_up_to(&self, at: u64, len: usize) -> Option<&[u8]> {
        self.reads.borrow_mut().push((at, len));
        self.tables.iter().find_map(|(base, bytes)| {
            let rest = bytes.get(usize::try_from(at.checked_sub(*base)?).ok()?..)?;
            Some(&rest[..len.min(rest.len())])
        })
    }
}

/// What the spec says of a root the walk accepted: the RSDP's signature,
/// revision, length and both checksums, and an XSDT with its signature,
/// checksum and 1 to 256 whole entries, none of them null.
fn root_holds(mem: &AcpiMemory) {
    let rsdp = mem
        .read(ACPI_RSDP_AT, 36)
        .expect("an accepted RSDP is readable");
    assert_eq!(&rsdp[..8], b"RSD PTR ");
    assert!(rsdp[15] >= 2 && le(rsdp, 20, 4) == 36);
    assert!(acpi_sum(&rsdp[..20]) == 0 && acpi_sum(rsdp) == 0);
    let at = le(rsdp, 24, 8);
    let len = le(
        mem.read(at, 36).expect("an accepted XSDT is readable"),
        4,
        4,
    ) as usize;
    let xsdt = mem.read(at, len).expect("all of it");
    assert!(&xsdt[..4] == b"XSDT" && acpi_sum(xsdt) == 0);
    assert!((len - 36).is_multiple_of(8) && (1..=256).contains(&((len - 36) / 8)));
    assert!((36..len).step_by(8).all(|e| le(xsdt, e, 8) != 0));
}

/// With the root intact, a facility the XSDT names once is parsed from a
/// table whose declared length fits it and whose bytes sum to zero; named
/// twice, it is refused as repeated; not named, it is absent.
fn named_holds<T>(
    mem: &AcpiMemory,
    signature: &[u8; 4],
    slot: &Option<Result<T, acpi::TableError>>,
) {
    let named: Vec<&Vec<u8>> = mem.tables[2..]
        .iter()
        .map(|(_, t)| t)
        .filter(|t| t.starts_with(signature))
        .collect();
    match (named.as_slice(), slot) {
        ([], None) => {}
        ([_, _, ..], Some(Err(acpi::TableError::Repeated))) => {}
        ([t], Some(Ok(_))) => {
            let len = le(t, 4, 4) as usize;
            assert!((36..=t.len()).contains(&len) && acpi_sum(&t[..len]) == 0);
        }
        ([_], Some(Err(_))) => {}
        (named, slot) => panic!(
            "{} named {} times, slot {}",
            String::from_utf8_lossy(signature),
            named.len(),
            match slot {
                None => "absent",
                Some(Ok(_)) => "parsed",
                Some(Err(_)) => "refused",
            }
        ),
    }
}

#[test]
fn fos_op9q_x86_acpi_fuzzed_roots_never_ask_a_wrapping_range_and_always_print() {
    let (platforms, topologies) = watched("acpi roots", |current| {
        let mut rng = Splitmix(0x0F05_ACB1_0000_0002);
        let (mut platforms, mut topologies) = (0, 0);
        for _ in 0..FUZZ_ROUNDS {
            let mut mem = numa_acpi(
                srat_table(3, &two_node_srat_entries()),
                slit_table(2, &[10, 20, 22, 10]),
            );
            let which = rng.below(mem.tables.len());
            let donor = 2 + rng.below(mem.tables.len() - 2);
            let donor = <[u8; 4]>::try_from(&mem.tables[donor].1[..4]).unwrap();
            let bytes = mutate(&mut rng, &mem.tables[which].1);
            mem.tables[which].1 = bytes;
            // Most of the time keep a table's header honest, so its body
            // reaches the parser rather than stopping at the length or sum.
            let table = &mut mem.tables[which].1;
            if which > 0 && table.len() >= 36 && rng.below(4) != 0 {
                // Sometimes become a kind the XSDT already names.
                if which >= 2 && rng.below(8) == 0 {
                    table[..4].copy_from_slice(&donor);
                }
                let len = table.len() as u32;
                table[4..8].copy_from_slice(&len.to_le_bytes());
                acpi_reseal(table);
            }
            // A damaged RSDP gets its extended checksum back, and most
            // often its first one too.
            if which == 0 && table.len() >= 36 {
                match rng.below(4) {
                    0 => {}
                    1 => reseal_at(table, 36, 32),
                    _ => {
                        reseal_at(table, 20, 8);
                        reseal_at(table, 36, 32);
                    }
                }
            }
            let short = rng.below(4) == 0;
            // The published input is the damaged table's index, then its
            // bytes.
            *current.lock().unwrap() = [vec![which as u8], mem.tables[which].1.clone()].concat();
            let mem = &mem;
            let read = |at: u64, len: usize| {
                assert!(
                    at.checked_add(len as u64).is_some(),
                    "asked for {at:#x}+{len}"
                );
                if short {
                    mem.read_up_to(at, len)
                } else {
                    mem.read(at, len)
                }
            };
            let platform = acpi::discover(ACPI_RSDP_AT, read);
            assert_eq!(platform, acpi::discover(ACPI_RSDP_AT, read), "one answer");
            let topology = acpi::discover_topology(ACPI_RSDP_AT, read);
            assert_eq!(platform.is_ok(), topology.is_ok(), "one root");
            if platform.is_ok() {
                root_holds(mem);
            }
            if which >= 2 {
                // Only a header too short to read refuses an intact root.
                assert_eq!(platform.is_err(), mem.tables[which].1.len() < 36);
            }
            let table_at = |sig: &[u8; 4]| {
                mem.tables
                    .iter()
                    .find(|(_, t)| t.starts_with(sig))
                    .map(|(_, t)| &t[..(le(t, 4, 4) as usize).min(t.len())])
            };
            if let Ok(p) = &platform {
                if let (Some(Ok(m)), Some(t)) = (&p.madt, table_at(b"APIC")) {
                    madt_holds(m, t);
                }
                if let (Some(Ok(f)), Some(t)) = (&p.fadt, table_at(b"FACP")) {
                    fadt_holds(f, t);
                }
                if let (Some(Ok(h)), Some(t)) = (&p.hpet, table_at(b"HPET")) {
                    hpet_holds(h, t);
                }
                if which >= 2 {
                    named_holds(mem, b"APIC", &p.madt);
                    named_holds(mem, b"FACP", &p.fadt);
                    named_holds(mem, b"HPET", &p.hpet);
                }
            }
            if let Ok(t) = &topology {
                if let (Some(Ok(s)), Some(bytes)) = (&t.srat, table_at(b"SRAT")) {
                    srat_holds(s, bytes);
                }
                if let (Some(Ok(s)), Some(bytes)) = (&t.slit, table_at(b"SLIT")) {
                    slit_holds(s, bytes);
                }
                if which >= 2 {
                    named_holds(mem, b"SRAT", &t.srat);
                    named_holds(mem, b"SLIT", &t.slit);
                }
            }
            let found = Some(platform.as_ref().map_err(|e| *e));
            let lines =
                acpi::platform_lines("fuzz-1", found).expect("every platform fits its lines");
            for (line, name) in lines.iter().zip(["madt", "fadt", "hpet"]) {
                let text = line.as_str();
                assert!(text.starts_with(&format!("FOS_ACPI:{name} arch=x86_64 attempt=fuzz-1 ")));
                assert!(
                    text.ends_with(" ok\n") || text.ends_with(" fail\n"),
                    "{text}"
                );
                assert_eq!(text.matches('\n').count(), 1);
            }
            platforms += usize::from(platform.is_ok());
            topologies += usize::from(topology.is_ok());
        }
        (platforms, topologies)
    });
    // Most rounds damage one table, not the root; some damage the root.
    assert!(platforms > FUZZ_ROUNDS / 2 && platforms < FUZZ_ROUNDS);
    assert_eq!(platforms, topologies);
}

#[test]
fn fos_op9q_x86_acpi_msi_needs_a_fadt_that_allows_it() {
    let madt = || madt_table(1, 0xFEE0_0000, &q35_madt_entries());
    let hpet = || hpet_bytes(HPET_ID, 0, 0xFED0_0000, 0);
    let with_fadt = |fadt: Vec<u8>| q35_acpi(madt(), fadt, hpet()).discover().unwrap();
    // q35's FADT allows MSI.
    assert!(with_fadt(fadt_bytes(3, 244)).msi_allowed());
    // IAPC_BOOT_ARCH bit 3 forbids it; every other bit leaves it allowed.
    let boot_arch = |bits: u16| with_fadt(fadt_patched(3, 244, 109, &bits.to_le_bytes()));
    assert!(!boot_arch(1 << 3).msi_allowed());
    assert!(boot_arch(!(1 << 3)).msi_allowed());
    // Before revision 3 the FADT has no boot flags, whatever those bytes hold.
    assert!(with_fadt(fadt_patched(2, 129, 109, &(1u16 << 3).to_le_bytes())).msi_allowed());
    // A refused FADT, or none, leaves the answer unknown: no MSI.
    let refused = with_fadt(fadt_patched(3, 244, 117, &[16]));
    assert_eq!(refused.fadt, Some(Err(acpi::TableError::Value(116))));
    assert!(!refused.msi_allowed());
    let none = AcpiMemory::new(vec![(MADT_AT, madt()), (HPET_AT, hpet())]);
    let none = none.discover().unwrap();
    assert_eq!(none.fadt, None);
    assert!(!none.msi_allowed());
}

/// CPUID as QEMU's `qemu64` answers it on the processor with x2APIC ID
/// `apic` under `-smp sockets=_,cores=_,threads=_`: basic leaves up to 0xD,
/// leaf 0xB with an SMT then a core level, no hybrid bit.
fn qemu_cpuid(cores: u32, threads: u32, apic: u32) -> impl Fn(u32, u32) -> [u32; 4] {
    let bits = |n: u32| 32 - (n - 1).leading_zeros();
    let (smt, package) = (bits(threads), bits(threads) + bits(cores));
    move |leaf, sub| match (leaf, sub) {
        (0, _) => [0xD, 0, 0, 0],
        (0xB, 0) => [smt, threads, 0x100, apic],
        (0xB, 1) => [package, cores * threads, 0x201, apic],
        (0xB, s) => [0, 0, s & 0xFF, apic],
        _ => [0; 4],
    }
}

/// CPUID answering `levels` (`[eax, ebx, ecx]` per subleaf, then zeros)
/// for `leaf`, with `max` as the highest basic leaf and `edx7` as leaf 7's
/// EDX.
fn cpuid_levels(
    max: u32,
    leaf: u32,
    levels: Vec<[u32; 3]>,
    edx7: u32,
) -> impl Fn(u32, u32) -> [u32; 4] {
    move |l, sub| match l {
        0 => [max, 0, 0, 0],
        7 => [0, 0, 0, edx7],
        _ if l == leaf => levels
            .get(sub as usize)
            .map_or([0, 0, sub & 0xFF, 5], |&[a, b, c]| [a, b, c, 5]),
        _ => [0; 4],
    }
}

/// Two packages of three cores of two threads, as QEMU numbers them: each
/// package's IDs start at a multiple of 8, so 6, 7, 14 and 15 are unused.
const TWO_SOCKET_IDS: [u8; 12] = [0, 1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13];

fn two_socket_madt(extra: &[Vec<u8>]) -> Vec<u8> {
    let mut entries: Vec<Vec<u8>> = (0u8..)
        .zip(TWO_SOCKET_IDS)
        .map(|(uid, id)| lapic(uid, id, 1))
        .collect();
    entries.extend_from_slice(extra);
    // Revision 5 (ACPI 6.3) gives flags bit 1, online-capable, its meaning.
    madt_table(5, 0xFEE0_0000, &entries)
}

/// QEMU's SRAT for that machine with `-m 128M` split into two 64 MiB nodes:
/// package 0 and the low memory below the 640 KiB hole in domain 0,
/// package 1 and the second 64 MiB in domain 1.
fn two_node_numa_entries() -> Vec<Vec<u8>> {
    let mut entries: Vec<Vec<u8>> = TWO_SOCKET_IDS
        .iter()
        .map(|&id| cpu_affinity(u32::from(id >= 8), id, 1))
        .collect();
    entries.push(memory_affinity(0, 0, 0xA_0000, 1));
    entries.push(memory_affinity(0, 0x10_0000, 0x3F0_0000, 1));
    entries.push(memory_affinity(1, 0x400_0000, 0x400_0000, 1));
    entries
}

/// The platform tables plus an SRAT and SLIT, each left out when `None`.
fn topo_acpi(madt: Vec<u8>, srat: Option<Vec<u8>>, slit: Option<Vec<u8>>) -> AcpiMemory {
    let mut named = vec![(MADT_AT, madt)];
    named.extend(srat.map(|t| (SRAT_AT, t)));
    named.extend(slit.map(|t| (SLIT_AT, t)));
    AcpiMemory::new(named)
}

/// The two `FOS_TOPO:` lines for these tables, read with this CPUID.
fn topo_lines(mem: &AcpiMemory, cpuid: impl Fn(u32, u32) -> [u32; 4]) -> [String; 2] {
    let platform = mem.discover().unwrap();
    let tables = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
    let madt = platform.madt.and_then(Result::ok);
    let cpus = match &madt {
        Some(m) => ApicLayout::read(cpuid)
            .map_err(TopologyError::Layout)
            .and_then(|layout| Topology::new(m, layout)),
        None => Err(TopologyError::NoMadt),
    };
    let numa = match &madt {
        Some(m) => Numa::new(m, &tables),
        None => Ok(None),
    };
    let lines = topology::topology_lines("one", &cpus, &numa).unwrap();
    lines.map(|l| l.as_str().to_string())
}

#[test]
fn fos_m65l_x86_topology_reads_the_apic_id_layout_from_cpuid() {
    // QEMU, two packages of three cores of two threads: one thread bit and
    // two core bits, so ID 13 (0b1101) is package 1, core 2, thread 1.
    let layout = ApicLayout::read(qemu_cpuid(3, 2, 9)).unwrap();
    assert_eq!(
        (
            layout.leaf(),
            layout.thread_bits(),
            layout.core_bits(),
            layout.reader()
        ),
        (0xB, 1, 2, 9)
    );
    assert!(!layout.hybrid());
    assert_eq!(layout.place(13), (1, 2, 1));
    assert_eq!(layout.place(8), (1, 0, 0));
    assert_eq!(layout.place(5), (0, 2, 1));
    // One thread per core: no thread bits.
    let single = ApicLayout::read(qemu_cpuid(4, 1, 0)).unwrap();
    assert_eq!((single.thread_bits(), single.core_bits()), (0, 2));
    assert_eq!(single.place(7), (1, 3, 0));
    // Leaf 0x1F wins when it names levels: SMT, core, then die, whose shift
    // numbers the package. Without leaf 7's hybrid bit the tiers are uniform.
    let dies = vec![[1, 2, 0x100], [4, 16, 0x201], [6, 64, 0x502]];
    let wide = ApicLayout::read(cpuid_levels(0x1F, 0x1F, dies.clone(), 1 << 15)).unwrap();
    assert_eq!(
        (
            wide.leaf(),
            wide.thread_bits(),
            wide.core_bits(),
            wide.reader()
        ),
        (0x1F, 1, 5, 5)
    );
    assert!(wide.hybrid());
    // Package 1, core 0b01101, thread 1.
    assert_eq!(wide.place((1 << 6) | (0b01101 << 1) | 1), (1, 0b01101, 1));
    // A leaf 0x1F that counts nothing at subleaf 0 falls back to 0xB.
    let both = move |l: u32, s: u32| match l {
        0 => [0x1F, 0, 0, 0],
        0xB => qemu_cpuid(3, 2, 1)(l, s),
        0x1F => [0, 0, s & 0xFF, 1],
        _ => [0; 4],
    };
    assert_eq!(ApicLayout::read(both).unwrap().leaf(), 0xB);
    // The first level need not be SMT: a core level alone has no thread bits.
    let cores_only = ApicLayout::read(cpuid_levels(0xD, 0xB, vec![[3, 8, 0x200]], 0)).unwrap();
    assert_eq!((cores_only.thread_bits(), cores_only.core_bits()), (0, 3));
    // Only EAX bits 0-4 are a shift: the reserved bits above are dropped,
    // and a shift may reach 16 bits and beyond.
    let wide_ids = vec![[0xFFFF_FFE1, 2, 0x100], [17, 4, 0x201]];
    let layout = ApicLayout::read(cpuid_levels(0xD, 0xB, wide_ids, 0)).unwrap();
    assert_eq!((layout.thread_bits(), layout.core_bits()), (1, 16));
    assert_eq!(layout.place(0x3_0001), (1, 0x8000, 1));
    // Equal shifts at two levels are allowed: a die of one module.
    let flat = vec![[1, 2, 0x100], [3, 8, 0x201], [3, 8, 0x302]];
    assert_eq!(
        ApicLayout::read(cpuid_levels(0x1F, 0x1F, flat, 0))
            .unwrap()
            .core_bits(),
        2
    );
}

#[test]
fn fos_m65l_x86_topology_refuses_a_layout_cpuid_cannot_vouch_for() {
    let refuse =
        |max: u32, levels: Vec<[u32; 3]>| ApicLayout::read(cpuid_levels(max, 0xB, levels, 0));
    let good = || vec![[1, 2, 0x100], [3, 6, 0x201]];
    assert!(refuse(0xB, good()).is_ok());
    // No leaf: the basic leaves stop below 0xB, or subleaf 0 counts nothing.
    assert_eq!(refuse(0xA, good()), Err(LayoutError::NoLeaf));
    assert_eq!(refuse(0xD, vec![[1, 0, 0x100]]), Err(LayoutError::NoLeaf));
    // Subleaf 0 names no level though it counts processors.
    assert_eq!(refuse(0xD, vec![[1, 2, 0x000]]), Err(LayoutError::Level(0)));
    // A level that echoes another subleaf, repeats or falls below the last,
    // is past die group, or counts nothing.
    for bad in [[3, 6, 0x200], [3, 6, 0x101], [3, 6, 0x701], [3, 0, 0x201]] {
        assert_eq!(
            refuse(0xD, vec![[1, 2, 0x100], bad]),
            Err(LayoutError::Level(1)),
            "{bad:?}"
        );
    }
    assert_eq!(
        refuse(0xD, vec![[1, 2, 0x200], [3, 6, 0x101]]),
        Err(LayoutError::Level(1))
    );
    // A shift below the last level's.
    assert_eq!(
        refuse(0xD, vec![[2, 2, 0x100], [1, 6, 0x201]]),
        Err(LayoutError::Shift(1))
    );
    // Six rising levels end at subleaf 6 whatever it holds: no seventh is read.
    let six: Vec<[u32; 3]> = (0..6).map(|i| [i + 1, 2, ((i + 1) << 8) | i]).collect();
    let mut seven = six.clone();
    seven.push([7, 2, (6 << 8) | 6]);
    assert_eq!(refuse(0xD, six).map(|l| l.core_bits()), Ok(5));
    assert_eq!(refuse(0xD, seven), Err(LayoutError::Level(6)));
    // The lines name the refusal and its subleaf.
    let mem = topo_acpi(two_socket_madt(&[]), None, None);
    let level = cpuid_levels(0xD, 0xB, vec![[1, 2, 0x100], [3, 6, 0x101]], 0);
    assert_eq!(
        topo_lines(&mem, level)[0],
        "FOS_TOPO:cpus arch=x86_64 attempt=one reason=cpuid_level subleaf=1 fail\n"
    );
    assert_eq!(
        topo_lines(&mem, cpuid_levels(0xA, 0xB, good(), 0))[0],
        "FOS_TOPO:cpus arch=x86_64 attempt=one reason=cpuid_no_leaf fail\n"
    );
}

#[test]
fn fos_m65l_x86_topology_places_qemu_processors_and_numa_nodes() {
    let mem = topo_acpi(
        two_socket_madt(&[]),
        Some(srat_table(3, &two_node_numa_entries())),
        Some(slit_table(2, &[10, 21, 21, 10])),
    );
    let platform = mem.discover().unwrap();
    let madt = platform.madt.unwrap().unwrap();
    let topology = Topology::new(&madt, ApicLayout::read(qemu_cpuid(3, 2, 0)).unwrap()).unwrap();
    let places: Vec<_> = topology
        .cpus()
        .map(|c| (c.apic_id, c.package, c.core, c.thread))
        .collect();
    assert_eq!(places[5], (5, 0, 2, 1));
    assert_eq!(places[6], (8, 1, 0, 0));
    assert_eq!(places[11], (13, 1, 2, 1));
    assert_eq!(
        (
            topology.cpus().count(),
            topology.online(),
            topology.packages(),
            topology.cores()
        ),
        (12, 12, 2, 6)
    );
    let tables = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
    let numa = Numa::new(&madt, &tables).unwrap().unwrap();
    assert_eq!(numa.domains().collect::<Vec<_>>(), [0, 1]);
    assert_eq!((numa.cpus(0), numa.cpus(1), numa.cpus(2)), (6, 6, 0));
    assert_eq!((numa.memory(0), numa.memory(1)), (0x3FA_0000, 0x400_0000));
    assert_eq!(
        (
            numa.distance(0, 1),
            numa.distance(1, 1),
            numa.distance(2, 0)
        ),
        (Some(21), Some(10), None)
    );
    // As the kernel numbers them, when the processor with ID 9 has started the boot: it is
    // 0, and the others count from 1 in the order of the MADT.
    let started = Topology::new(&madt, ApicLayout::read(qemu_cpuid(3, 2, 9)).unwrap()).unwrap();
    let plan = ApPlan::new(&started, Some(Q35_PM)).unwrap();
    let place = |cluster, node| Some(CpuPlace { cluster, node });
    let seen = |numa: Option<&Numa<'_>>| -> Vec<_> {
        (0..13)
            .map(|number| plan.place(number, &started, numa))
            .collect()
    };
    let sides = |far| {
        let mut want = vec![place(0, 0); 13];
        want[0] = place(1, far);
        want[7..12].fill(place(1, far));
        want[12] = None;
        want
    };
    assert_eq!(seen(Some(&numa)), sides(1));
    assert_eq!(seen(None), sides(0));
    assert_eq!(
        topo_lines(&mem, qemu_cpuid(3, 2, 0)),
        [
            "FOS_TOPO:cpus arch=x86_64 attempt=one leaf=0xb thread_bits=1 core_bits=2 cpus=12 online=12 \
             packages=2 cores=6 boot=0 tiers=uniform ok\n",
            "FOS_TOPO:numa arch=x86_64 attempt=one nodes=2 ids=0,1 cpus=6,6 memory=0x3fa0000,0x4000000 \
             distances=10,21/21,10 ok\n",
        ]
    );
    // q35 by default: one processor, no SRAT.
    let one = topo_acpi(madt_table(1, 0xFEE0_0000, &[lapic(0, 0, 1)]), None, None);
    assert_eq!(
        topo_lines(&one, qemu_cpuid(1, 1, 0)),
        [
            "FOS_TOPO:cpus arch=x86_64 attempt=one leaf=0xb thread_bits=0 core_bits=0 cpus=1 online=1 \
             packages=1 cores=1 boot=0 tiers=uniform ok\n",
            "FOS_TOPO:numa arch=x86_64 attempt=one nodes=1 srat=none ok\n",
        ]
    );
}

#[test]
fn fos_m65l_x86_topology_counts_what_the_tables_hold_and_refuses_what_they_cannot_place() {
    let srat = |entries: &[Vec<u8>]| Some(srat_table(3, entries));
    let numa_line = |madt: Vec<u8>, srat: Option<Vec<u8>>, slit: Option<Vec<u8>>| {
        topo_lines(&topo_acpi(madt, srat, slit), qemu_cpuid(3, 2, 0))[1].clone()
    };
    let head = "FOS_TOPO:numa arch=x86_64 attempt=one ";
    // An online-capable processor (flags bit 1) is listed but not online; a
    // disabled one is not listed. ID 14 is package 1, core 3, thread 0, in
    // a domain of its own with no memory.
    let extra = [lapic(12, 14, 2), lapic(13, 15, 0)];
    let mut entries = two_node_numa_entries();
    entries.push(cpu_affinity(2, 14, 1));
    let mem = topo_acpi(two_socket_madt(&extra), srat(&entries), None);
    let platform = mem.discover().unwrap();
    let madt = platform.madt.unwrap().unwrap();
    let topology = Topology::new(&madt, ApicLayout::read(qemu_cpuid(3, 2, 0)).unwrap()).unwrap();
    let waiting: Vec<_> = topology
        .cpus()
        .filter(|c| !c.online)
        .map(|c| c.apic_id)
        .collect();
    assert_eq!(waiting, [14]);
    let [cpus, numa] = topo_lines(&mem, qemu_cpuid(3, 2, 0));
    assert!(
        cpus.contains(" cpus=13 online=12 packages=2 cores=7 "),
        "{cpus}"
    );
    // Without a SLIT there are no distances.
    assert_eq!(
        numa,
        format!(
            "{head}nodes=3 ids=0,1,2 cpus=6,6,1 memory=0x3fa0000,0x4000000,0x0 distances=none ok\n"
        )
    );
    // Hot-pluggable memory is not counted, a domain holding only memory is
    // a node, and the SLIT's rows are read in order. Four nodes are all
    // listed.
    let mut entries = two_node_numa_entries();
    entries.push(memory_affinity(1, 0x800_0000, 0x800_0000, 0b11));
    entries.push(memory_affinity(3, 0x1000_0000, 0x10_0000, 1));
    entries.push(memory_affinity(2, 0x2000_0000, 0x20_0000, 1));
    let slit = slit_table(
        4,
        &[
            10, 21, 31, 41, 22, 10, 32, 42, 31, 33, 10, 43, 41, 42, 44, 10,
        ],
    );
    let mem = topo_acpi(two_socket_madt(&[]), srat(&entries), Some(slit));
    let tables = acpi::discover_topology(ACPI_RSDP_AT, |at, len| mem.read(at, len)).unwrap();
    let numa = Numa::new(&mem.discover().unwrap().madt.unwrap().unwrap(), &tables)
        .unwrap()
        .unwrap();
    assert_eq!(
        (
            numa.cpus(3),
            numa.cpus(64),
            numa.distance(1, 0),
            numa.distance(0, 4)
        ),
        (0, 0, Some(22), None)
    );
    assert_eq!(
        topo_lines(&mem, qemu_cpuid(3, 2, 0))[1],
        format!(
            "{head}nodes=4 ids=0,1,2,3 cpus=6,6,0,0 memory=0x3fa0000,0x4000000,0x200000,0x100000 \
             distances=10,21,31,41/22,10,32,42/31,33,10,43/41,42,44,10 ok\n"
        )
    );
    // Five nodes: four listed, one more.
    let mut entries = two_node_numa_entries();
    entries.extend((2..5).map(|d| memory_affinity(d, 0x1000_0000 * u64::from(d), 0x10_0000, 1)));
    let line = numa_line(two_socket_madt(&[]), srat(&entries), None);
    assert!(line.ends_with(" ids=0,1,2,3 cpus=6,6,0,0 memory=0x3fa0000,0x4000000,0x100000,0x100000 distances=none more=1 ok\n"), "{line}");
    assert!(line.starts_with(&format!("{head}nodes=5 ")), "{line}");
    // A processor the SRAT does not place, a domain the SLIT has no row
    // for, and either table refused: NUMA is unknown.
    let mut entries = two_node_numa_entries();
    entries.remove(11);
    assert_eq!(
        numa_line(two_socket_madt(&[]), srat(&entries), None),
        format!("{head}reason=srat_unplaced apic=13 fail\n")
    );
    assert_eq!(
        numa_line(
            two_socket_madt(&[]),
            srat(&two_node_numa_entries()),
            Some(slit_table(1, &[10]))
        ),
        format!("{head}reason=slit_short domain=1 fail\n")
    );
    let mut bad = srat_table(3, &two_node_numa_entries());
    bad[9] ^= 1;
    assert_eq!(
        numa_line(two_socket_madt(&[]), Some(bad), None),
        format!("{head}reason=srat_checksum fail\n")
    );
    let mut entries = two_node_numa_entries();
    entries.push(memory_affinity(0, 0x10_0000, 0, 1));
    assert_eq!(
        numa_line(two_socket_madt(&[]), srat(&entries), None),
        format!(
            "{head}reason=srat_value offset={:#x} fail\n",
            48 + 12 * 16 + 3 * 40 + 16
        )
    );
    assert_eq!(
        numa_line(
            two_socket_madt(&[]),
            srat(&two_node_numa_entries()),
            Some(slit_table(2, &[10, 21, 21, 9]))
        ),
        format!("{head}reason=slit_value offset={:#x} fail\n", 44 + 3)
    );
    // No SRAT: one node, whatever the SLIT says.
    assert_eq!(
        numa_line(two_socket_madt(&[]), None, Some(slit_table(1, &[9]))),
        format!("{head}nodes=1 srat=none ok\n")
    );
}

#[test]
fn fos_m65l_x86_topology_needs_the_reading_processor_online_in_the_madt() {
    let cpus_line = |madt: Vec<u8>, reader: u32| {
        topo_lines(&topo_acpi(madt, None, None), qemu_cpuid(3, 2, reader))[0].clone()
    };
    let head = "FOS_TOPO:cpus arch=x86_64 attempt=one ";
    assert!(cpus_line(two_socket_madt(&[]), 13).ends_with(" boot=13 tiers=uniform ok\n"));
    // ID 6 is not listed; ID 14 is listed but only online-capable.
    assert_eq!(
        cpus_line(two_socket_madt(&[]), 6),
        format!("{head}reason=boot_unlisted apic=6 fail\n")
    );
    assert_eq!(
        cpus_line(two_socket_madt(&[lapic(12, 14, 2)]), 14),
        format!("{head}reason=boot_unlisted apic=14 fail\n")
    );
    // No MADT: nothing to place, and no NUMA to give.
    let none = AcpiMemory::new(vec![(SRAT_AT, srat_table(3, &two_node_numa_entries()))]);
    assert_eq!(
        topo_lines(&none, qemu_cpuid(3, 2, 0)),
        [
            format!("{head}reason=no_madt fail\n"),
            "FOS_TOPO:numa arch=x86_64 attempt=one nodes=1 srat=none ok\n".to_string()
        ]
    );
    // A hybrid part's tiers stay unread until each core reports its type.
    let hybrid = cpuid_levels(0xD, 0xB, vec![[1, 2, 0x100], [3, 6, 0x201]], 1 << 15);
    let madt = madt_table(1, 0xFEE0_0000, &[lapic(0, 5, 1)]);
    assert!(
        topo_lines(&topo_acpi(madt, None, None), hybrid)[0].ends_with(" boot=5 tiers=unread ok\n")
    );
    // An attempt the boot log cannot carry prints nothing.
    let cpus = Err(TopologyError::NoMadt);
    assert!(topology::topology_lines("bad attempt", &cpus, &Ok(None)).is_err());
}

/// The plan for a MADT read by processor `reader` on QEMU's 3-core 2-thread
/// CPUID.
fn smp_plan(madt: &[u8], reader: u32, timer: Option<acpi::PmTimer>) -> Result<ApPlan, SmpRefusal> {
    let madt = acpi::parse_madt(madt).unwrap();
    let layout = ApicLayout::read(qemu_cpuid(3, 2, reader)).unwrap();
    ApPlan::new(&Topology::new(&madt, layout).unwrap(), timer)
}

const Q35_PM: acpi::PmTimer = acpi::PmTimer {
    space: 1,
    address: 0x608,
    bits: 24,
};
const SMP_PAGE: u64 = 0x9_F000;
const SMP_STACKS: u64 = 0x7E0_0000;

fn reserved(plan: ApPlan) -> ApPlan {
    plan.reserve(|pages, below| match below {
        0xA_0000 => Some(SMP_PAGE),
        _ => Some(SMP_STACKS + (22 - pages as u64) * 4096),
    })
    .unwrap()
}

#[test]
fn fos_w4qs_x86_smp_plans_the_enabled_processors_other_than_the_reader() {
    // ID 14 is online-capable only: a hot-add slot, never started.
    let madt = two_socket_madt(&[lapic(12, 14, 2)]);
    let plan = smp_plan(&madt, 0, Some(Q35_PM)).unwrap();
    assert_eq!(plan.ids(), [1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13]);
    assert_eq!((plan.listed(), plan.clock()), (12, Some((0x608, 24))));
    assert_eq!(
        (plan.page(), plan.stacks(), plan.stack_bytes()),
        (0, 0, 22 * 4096)
    );
    let plan = smp_plan(&madt, 9, Some(Q35_PM)).unwrap();
    assert_eq!(plan.ids(), [0, 1, 2, 3, 4, 5, 8, 10, 11, 12, 13]);
    // A 32-bit timer keeps its width.
    let wide = acpi::PmTimer { bits: 32, ..Q35_PM };
    assert_eq!(
        smp_plan(&madt, 0, Some(wide)).unwrap().clock(),
        Some((0x608, 32))
    );

    // Starting another processor needs a clock it can read by port.
    for timer in [
        None,
        Some(acpi::PmTimer {
            space: 0,
            address: 0xFED0_00F0,
            bits: 32,
        }),
        Some(acpi::PmTimer { space: 0, ..Q35_PM }),
        Some(acpi::PmTimer {
            address: 0x1_0000,
            ..Q35_PM
        }),
    ] {
        assert_eq!(smp_plan(&madt, 0, timer), Err(SmpRefusal::NoClock));
    }
    // Alone, nothing is started and no clock is needed.
    let alone = smp_plan(&madt_table(1, 0xFEE0_0000, &[lapic(0, 0, 1)]), 0, None).unwrap();
    assert_eq!(
        (alone.ids(), alone.listed(), alone.clock()),
        (&[][..], 1, None)
    );

    // 127 others fit; 128 do not, and nothing is listed.
    let many = |n: u8| {
        madt_table(
            5,
            0xFEE0_0000,
            &(0..n).map(|i| lapic(i, i, 1)).collect::<Vec<_>>(),
        )
    };
    let full = smp_plan(&many(128), 0, Some(Q35_PM)).unwrap();
    assert_eq!(
        (full.ids().len(), full.ids()[126], full.listed()),
        (127, 127, 128)
    );
    assert_eq!(
        smp_plan(&many(129), 0, Some(Q35_PM)),
        Err(SmpRefusal::OverLimit(129))
    );
    assert_eq!(
        smp_plan(&many(129), 0, None),
        Err(SmpRefusal::OverLimit(129))
    );
}

#[test]
fn fos_w4qs_x86_smp_reserves_the_page_and_stacks_below_their_limits() {
    let plan = smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap();
    let mut asked = Vec::new();
    let got = plan
        .reserve(|pages, below| {
            asked.push((pages, below));
            Some(if below == 0xA_0000 {
                SMP_PAGE
            } else {
                SMP_STACKS
            })
        })
        .unwrap();
    assert_eq!(asked, [(1, 0xA_0000), (22, 3 << 30)]);
    assert_eq!((got.page(), got.stacks()), (SMP_PAGE, SMP_STACKS));

    let with = |page: Option<u64>, stacks: Option<u64>| {
        plan.reserve(|_, below| if below == 0xA_0000 { page } else { stacks })
    };
    for page in [
        None,
        Some(0),
        Some(0x9_F800),
        Some(0xA_0000),
        Some(0xF_F000),
    ] {
        assert_eq!(
            with(page, Some(SMP_STACKS)),
            Err(SmpRefusal::NoPage),
            "{page:?}"
        );
    }
    assert!(with(Some(0x1000), Some(SMP_STACKS)).is_ok());
    let top = 3u64 << 30;
    for stacks in [
        None,
        Some(0),
        Some(SMP_STACKS + 8),
        Some(top - 21 * 4096),
        Some(u64::MAX - 4095),
    ] {
        assert_eq!(
            with(Some(SMP_PAGE), stacks),
            Err(SmpRefusal::NoPage),
            "{stacks:?}"
        );
    }
    assert_eq!(
        with(Some(SMP_PAGE), Some(top - 22 * 4096))
            .unwrap()
            .stacks(),
        top - 22 * 4096
    );

    // The two fault stacks of a processor lie below its own stack, which the
    // stub starts at the end of its two pages, and above its neighbour's.
    let block = |slot: u64| SMP_STACKS + slot * 8192;
    for slot in [0, 1, 10] {
        assert_eq!(
            ApPlan::fault_stacks(SMP_STACKS, slot as usize),
            [block(slot) + 2048, block(slot) + 4096]
        );
        assert_eq!(smp::STACK_BYTES, block(slot + 1) - block(slot));
    }

    // Alone, the firmware is never asked.
    let alone = smp_plan(&madt_table(1, 0xFEE0_0000, &[lapic(0, 0, 1)]), 0, None).unwrap();
    let alone = alone.reserve(|_, _| panic!("nothing to reserve")).unwrap();
    assert!(alone.memory_mapped(|_, _| panic!("nothing to check")));

    let spans = std::cell::RefCell::new(Vec::new());
    assert!(got.memory_mapped(|start, len| {
        spans.borrow_mut().push((start, len));
        true
    }));
    assert_eq!(
        spans.into_inner(),
        [(SMP_PAGE, 4096), (SMP_STACKS, 22 * 4096)]
    );
    assert!(!got.memory_mapped(|start, _| start != SMP_STACKS));
    assert!(!got.memory_mapped(|start, _| start != SMP_PAGE));
}

#[test]
fn fos_w4qs_x86_smp_writes_the_startup_page_the_stub_expects() {
    let plan = reserved(smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap());
    let stub: Vec<u8> = (0..41).map(|i| 0xA0 ^ i).collect();
    let to = Entries {
        entry32: 0x7E0_1000,
        entry64: 0x7E0_1100,
        root: 0x7E8_0000,
        rust: 0x1_2345_6789,
    };
    let mut page = [0xCC; 4096];
    assert_eq!(
        smp::fill_page(&mut page, &plan, &stub, to, 0xBEEF),
        Ok(0x9F)
    );
    let at = |o: usize, n: usize| le(&page, o, n);
    assert_eq!(&page[..41], &stub[..]);
    assert!(page[41..0x100].iter().all(|&b| b == 0));
    // Null, flat 32-bit code, flat 32-bit data, 64-bit code.
    assert_eq!(
        [at(0x100, 8), at(0x108, 8), at(0x110, 8), at(0x118, 8)],
        [
            0,
            0x00CF_9A00_0000_FFFF,
            0x00CF_9200_0000_FFFF,
            0x00AF_9A00_0000_FFFF
        ]
    );
    assert_eq!(at(0x108, 8) >> 53 & 3, 0b10, "32-bit code: D set, L clear");
    assert_eq!(at(0x118, 8) >> 53 & 3, 0b01, "64-bit code: L set, D clear");
    assert_eq!((at(0x120, 2), at(0x122, 4)), (31, 0x9_F100));
    assert_eq!(at(0x128, 8), 0, "empty IDT: limit 0");
    assert_eq!((at(0x130, 4), at(0x134, 2)), (0x7E0_1000, 0x08));
    assert_eq!(at(0x138, 4), 0x7E8_0000);
    assert_eq!((at(0x140, 4), at(0x144, 2)), (0x7E0_1100, 0x18));
    assert_eq!(
        (at(0x148, 4), at(0x150, 8), at(0x158, 8)),
        (11, SMP_STACKS, 0x1_2345_6789)
    );
    assert_eq!(at(0x160, 2), 0xBEEF);
    let ids: Vec<u64> = (0..11).map(|i| at(0x200 + 4 * i, 4)).collect();
    assert_eq!(ids, [1, 2, 3, 4, 5, 8, 9, 10, 11, 12, 13]);
    // Nothing else survives from before.
    let written = [
        (0..0x12E),
        (0x130..0x136),
        (0x138..0x13C),
        (0x140..0x146),
        (0x148..0x162),
        (0x200..0x22C),
    ];
    for (i, &b) in page.iter().enumerate() {
        assert!(
            b == 0 || written.iter().any(|r| r.contains(&i)),
            "byte {i:#x}"
        );
    }
    assert_eq!(
        (layout::GDT, layout::IDS, layout::ENTRY, layout::GENERATION),
        (0x100, 0x200, 0x158, 0x160)
    );

    // Refusals leave the page as it was.
    let refuse = |plan: &ApPlan, stub: &[u8], to: Entries| {
        let mut page = [0xCC; 4096];
        let result = smp::fill_page(&mut page, plan, stub, to, 1);
        assert!(page.iter().all(|&b| b == 0xCC));
        result
    };
    let high = 1u64 << 32;
    for bad in [
        Entries {
            entry32: high,
            ..to
        },
        Entries {
            entry64: high + 0x100,
            ..to
        },
        Entries { root: high, ..to },
    ] {
        assert_eq!(refuse(&plan, &stub, bad), Err(SmpRefusal::Above4g));
    }
    assert!(
        smp::fill_page(
            &mut page,
            &plan,
            &stub,
            Entries {
                root: high - 4096,
                ..to
            },
            1
        )
        .is_ok()
    );
    assert_eq!(refuse(&plan, &[0x90; 257], to), Err(SmpRefusal::StubSize));
    assert!(smp::fill_page(&mut page, &plan, &[0x90; 256], to, 1).is_ok());
    let unreserved = smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap();
    assert_eq!(refuse(&unreserved, &stub, to), Err(SmpRefusal::NoPage));
}

/// Ticks per modeled PM timer read. It divides `INIT_WAIT` and `SIPI_WAIT`,
/// so a wait that overshoots by one read shows.
const STEP: u64 = 5;

/// How a modeled processor answers, by one swap of its report word: after
/// its first startup IPI, only after its second, never, with another ID, or
/// stamped with another start's generation.
#[derive(Clone, Copy)]
enum Answer {
    After(u64),
    Second(u64),
    Never,
    Wrong(u32, u64),
    Stale(u16, u64),
}

/// A machine whose PM timer advances `step` ticks per read from `origin`,
/// wrapping at `bits`, and whose processors answer as `answers` says: each
/// swaps its word from open to reported for the generation it found on the
/// page, once, and only if the word is still open for that generation.
struct Model {
    now: u64,
    step: u64,
    origin: u64,
    bits: u32,
    generation: u16,
    ids: Vec<u32>,
    answers: Vec<Answer>,
    words: Vec<u64>,
    /// Each processor's swap, once made: whether it took.
    swaps: Vec<Option<bool>>,
    calls: Vec<(u64, &'static str, u32)>,
}

impl Model {
    fn new(plan: &ApPlan, generation: u16, answers: Vec<Answer>) -> Self {
        let n = plan.ids().len();
        Self {
            now: 0,
            step: STEP,
            origin: 0,
            bits: 24,
            generation,
            ids: plan.ids().to_vec(),
            answers,
            words: vec![0; n],
            swaps: vec![None; n],
            calls: Vec::new(),
        }
    }

    fn sipis(&self, apic: u32) -> Vec<u64> {
        self.calls
            .iter()
            .filter(|c| c.1 == "sipi" && c.2 == apic)
            .map(|c| c.0)
            .collect()
    }

    fn init_at(&self, apic: u32) -> u64 {
        self.calls
            .iter()
            .find(|c| c.1 == "init" && c.2 == apic)
            .unwrap()
            .0
    }

    fn closes(&self) -> Vec<u32> {
        self.calls
            .iter()
            .filter(|c| c.1 == "close")
            .map(|c| c.2)
            .collect()
    }

    /// Make every swap whose time has come.
    fn arrive(&mut self) {
        for at in 0..self.ids.len() {
            if self.swaps[at].is_some() {
                continue;
            }
            let apic = self.ids[at];
            let (n, delay, generation, id) = match self.answers[at] {
                Answer::After(d) => (0, d, self.generation, apic),
                Answer::Second(d) => (1, d, self.generation, apic),
                Answer::Never => continue,
                Answer::Wrong(id, d) => (0, d, self.generation, id),
                Answer::Stale(g, d) => (0, d, g, apic),
            };
            let due = self
                .sipis(apic)
                .get(n)
                .is_some_and(|&t| self.now >= t + delay);
            if due {
                let took = self.words[at] == slot::open(generation);
                if took {
                    self.words[at] = slot::reported(generation, id);
                }
                self.swaps[at] = Some(took);
            }
        }
    }
}

impl Machine for Model {
    fn init(&mut self, apic: u32) {
        self.calls.push((self.now, "init", apic));
    }

    fn startup(&mut self, apic: u32, vector: u8) {
        assert_eq!(vector, 0x9F);
        self.calls.push((self.now, "sipi", apic));
    }

    fn count(&mut self) -> u32 {
        self.now += self.step;
        ((self.origin + self.now) & ((1u64 << self.bits) - 1)) as u32
    }

    fn open(&mut self, at: usize, word: u64) {
        self.calls.push((self.now, "open", at as u32));
        self.words[at] = word;
    }

    fn read(&mut self, at: usize) -> u64 {
        self.arrive();
        self.words[at]
    }

    fn close(&mut self, at: usize, from: u64, to: u64) -> Result<u64, u64> {
        self.arrive();
        self.calls.push((self.now, "close", at as u32));
        let word = self.words[at];
        if word != from {
            return Err(word);
        }
        self.words[at] = to;
        Ok(word)
    }
}

const GEN: u16 = 0x0102;

#[test]
fn fos_w4qs_x86_smp_starts_each_processor_in_turn_and_waits_on_the_pm_timer() {
    let plan = reserved(smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap());
    let ids = plan.ids().to_vec();

    // All answer at once: each word opened, INIT, 10 ms, one startup IPI
    // each, in MADT order; no window needs closing.
    let mut m = Model::new(&plan, GEN, vec![Answer::After(100); 11]);
    let report = smp::start(&plan, 0x9F, GEN, &mut m);
    assert_eq!(
        report,
        SmpReport {
            listed: 12,
            started: 11,
            ..SmpReport::default()
        }
    );
    let order: Vec<(&str, u32)> = m
        .calls
        .iter()
        .filter(|c| c.1 != "sipi")
        .map(|c| (c.1, c.2))
        .collect();
    let expected: Vec<(&str, u32)> = ids
        .iter()
        .enumerate()
        .flat_map(|(at, &apic)| [("open", at as u32), ("init", apic)])
        .collect();
    assert_eq!(order, expected);
    let reported: Vec<u64> = ids.iter().map(|&id| slot::reported(GEN, id)).collect();
    assert_eq!(m.words, reported);
    for &apic in &ids {
        let sipis = m.sipis(apic);
        assert_eq!(sipis.len(), 1, "{apic}");
        assert!(sipis[0] - m.init_at(apic) >= smp::INIT_WAIT);
        assert!(sipis[0] - m.init_at(apic) < smp::INIT_WAIT + 2 * m.step);
    }
    // Each starts only once the one before has answered, and as soon as it has.
    for pair in ids.windows(2) {
        let answered = m.sipis(pair[0])[0] + 100;
        assert!((answered..answered + 2 * m.step).contains(&m.init_at(pair[1])));
    }

    // Slot 2 answers only the second startup IPI, slot 4 never, which takes
    // the whole reserve, slot 6 after its window has closed (late), slots 8
    // and 9 with other IDs, and slot 10 just as its wait ends: its swap lands
    // before the close.
    let Wait { window, reserve } = smp::ANSWER_WAIT;
    assert_eq!((window, reserve), (smp::PM_HZ / 2, 10 * smp::PM_HZ));
    let late = smp::SIPI_WAIT + window + 1_000;
    let edge = STEP * (window.div_ceil(STEP) + 1);
    let mut answers = vec![Answer::After(50); 11];
    answers[2] = Answer::Second(10);
    answers[4] = Answer::Never;
    answers[6] = Answer::After(late);
    answers[8] = Answer::Wrong(99, 10);
    answers[9] = Answer::Wrong(98, 10);
    answers[10] = Answer::Second(edge);
    let mut m = Model::new(&plan, GEN, answers);
    let report = smp::start(&plan, 0x9F, GEN, &mut m);
    assert_eq!(
        report,
        SmpReport {
            listed: 12,
            started: 7,
            missing: 2,
            first_missing: Some(ids[4]),
            mismatched: 2,
            first_mismatched: Some(ids[8]),
        }
    );
    assert_eq!(m.closes(), [4, 6, 10]);
    let second = m.sipis(ids[2]);
    assert_eq!(second.len(), 2);
    assert!((smp::SIPI_WAIT..smp::SIPI_WAIT + 2 * m.step).contains(&(second[1] - second[0])));
    assert_eq!(m.sipis(ids[10]).len(), 2);
    assert_eq!(
        (m.swaps[10], m.words[10]),
        (Some(true), slot::reported(GEN, ids[10]))
    );
    for (at, wait) in [(4, window + reserve), (6, window)] {
        let sipis = m.sipis(ids[at]);
        let next = m.init_at(ids[at + 1]);
        assert_eq!(sipis.len(), 2);
        assert!((wait..wait + 2 * m.step).contains(&(next - sipis[1])));
    }
    // The late one did answer, during a later slot's wait, and was refused:
    // its window stays closed and it never joins. The others keep theirs.
    assert_eq!((m.swaps[6], m.words[6]), (Some(false), slot::closed(GEN)));
    assert_eq!((m.swaps[4], m.words[4]), (None, slot::closed(GEN)));
    assert_eq!(
        (m.words[5], m.words[7], m.words[8]),
        (
            slot::reported(GEN, ids[5]),
            slot::reported(GEN, ids[7]),
            slot::reported(GEN, 99)
        )
    );

    // The timer wraps mid-wait at 24 and at 32 bits; waits stay their length.
    for (bits, origin) in [(24, (1u64 << 24) - 5_000), (32, (1u64 << 32) - 5_000)] {
        let mut m = Model::new(&plan, GEN, vec![Answer::After(100); 11]);
        let wide = acpi::PmTimer {
            bits: bits as u8,
            ..Q35_PM
        };
        let wplan = reserved(smp_plan(&two_socket_madt(&[]), 0, Some(wide)).unwrap());
        (m.bits, m.origin) = (bits, origin);
        assert_eq!(smp::start(&wplan, 0x9F, GEN, &mut m).started, 11);
        let gap = m.sipis(ids[0])[0] - m.init_at(ids[0]);
        assert!(
            (smp::INIT_WAIT..smp::INIT_WAIT + 2 * m.step).contains(&gap),
            "{bits}: {gap}"
        );
    }

    // Alone: no INIT, no startup IPI, no clock read, with or without a clock.
    for timer in [None, Some(Q35_PM)] {
        let alone = smp_plan(&madt_table(1, 0xFEE0_0000, &[lapic(0, 0, 1)]), 0, timer).unwrap();
        let mut m = Model::new(&alone, GEN, Vec::new());
        let report = smp::start(&alone, 0, GEN, &mut m);
        assert_eq!(
            (report.listed, report.started, m.calls.len(), m.now),
            (1, 0, 0, 0)
        );
    }
}

/// On a crowded host a processor can report long after its startup IPI. It
/// joins as long as the reserve of the start lasts, and silent ones do not
/// add up.
#[test]
fn fos_gmu0o_3_2_x86_smp_waits_for_late_processors_out_of_one_reserve() {
    let plan = reserved(smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap());
    let ids = plan.ids().to_vec();
    let Wait { window, reserve } = smp::ANSWER_WAIT;
    let mut answers = vec![Answer::After(50); 11];
    answers[1] = Answer::Second(window + reserve / 2);
    // This one costs nothing of the half that is left.
    answers[2] = Answer::Second(window - 100);
    answers[3] = Answer::Second(window + reserve / 4);
    // A quarter is left, and it needs more.
    answers[5] = Answer::Second(window + reserve / 4 + 1_000);
    answers[7] = Answer::Second(window + 1_000);
    let mut m = Model::new(&plan, GEN, answers);
    let report = smp::start(&plan, 0x9F, GEN, &mut m);
    assert_eq!(
        report,
        SmpReport {
            listed: 12,
            started: 9,
            missing: 2,
            first_missing: Some(ids[5]),
            ..SmpReport::default()
        }
    );
    assert_eq!(m.closes(), [5, 7]);

    // Nobody answers: a window for each, and one reserve for all.
    let mut m = Model::new(&plan, GEN, vec![Answer::Never; 11]);
    let report = smp::start(&plan, 0x9F, GEN, &mut m);
    assert_eq!((report.started, report.missing), (0, 11));
    let each = smp::INIT_WAIT + smp::SIPI_WAIT + window;
    let all = 11 * each + reserve;
    // Each of the three waits reads the clock once before it begins, and its
    // last read can be a step too late.
    assert!((all..all + 11 * 3 * 2 * STEP).contains(&m.now), "{}", m.now);
}

#[test]
fn fos_w4qs_x86_smp_admits_a_report_only_inside_the_window_of_its_own_generation() {
    // Each word names one state of one generation; only a report for the
    // asked generation yields an ID, all 32 bits of it.
    for generation in [0u16, 1, 2, 0xFFFF] {
        let next = generation.wrapping_add(1);
        for id in [0, 7, 0x8000_0001, u32::MAX] {
            let word = slot::reported(generation, id);
            assert_eq!(slot::id(word, generation), Some(id));
            assert_eq!(slot::id(word, next), None);
            assert_eq!(slot::id(word | (1 << 40), generation), None);
        }
        let states = [
            slot::open(generation),
            slot::reported(generation, 0),
            slot::closed(generation),
            slot::open(next),
        ];
        for (i, a) in states.iter().enumerate() {
            assert!(states[i + 1..].iter().all(|b| a != b), "{generation} {i}");
        }
        for word in [0, slot::open(generation), slot::closed(generation)] {
            assert_eq!(slot::id(word, generation), None, "{word:#x}");
        }
    }

    let plan = reserved(smp_plan(&two_socket_madt(&[]), 0, Some(Q35_PM)).unwrap());
    let ids = plan.ids().to_vec();
    // Generation 2 runs. Slot 3 is a processor still carrying generation 1,
    // answering inside slot 3's window; slot 5 answers the same way with
    // generation 2 and joins.
    let mut answers = vec![Answer::After(50); 11];
    answers[3] = Answer::Stale(1, 10);
    answers[5] = Answer::Stale(2, 10);
    let mut m = Model::new(&plan, 2, answers);
    let report = smp::start(&plan, 0x9F, 2, &mut m);
    assert_eq!(
        report,
        SmpReport {
            listed: 12,
            started: 10,
            missing: 1,
            first_missing: Some(ids[3]),
            ..SmpReport::default()
        }
    );
    assert_eq!((m.swaps[3], m.words[3]), (Some(false), slot::closed(2)));
    assert_eq!(
        (m.swaps[5], m.words[5]),
        (Some(true), slot::reported(2, ids[5]))
    );
    assert_eq!(m.closes(), [3]);

    // Reports left in the words, of this generation or the last, count for
    // nothing: each word is opened before its processor is woken.
    for left in [1, 2] {
        let mut m = Model::new(&plan, 2, vec![Answer::Never; 11]);
        m.words = ids.iter().map(|&id| slot::reported(left, id)).collect();
        let report = smp::start(&plan, 0x9F, 2, &mut m);
        assert_eq!(
            (report.started, report.missing, report.first_missing),
            (0, 11, Some(ids[0])),
            "{left}"
        );
        assert_eq!(m.words, vec![slot::closed(2); 11]);
    }

    // A report that lands in the closing swap's place: the swap fails and
    // the report counts. Any other word found there counts for nothing.
    struct Racing(u64);
    impl Machine for Racing {
        fn init(&mut self, _: u32) {}
        fn startup(&mut self, _: u32, _: u8) {}
        fn count(&mut self) -> u32 {
            self.0 += 1_000;
            self.0 as u32 & 0xFF_FFFF
        }
        fn open(&mut self, _: usize, _: u64) {}
        fn read(&mut self, _: usize) -> u64 {
            slot::open(2)
        }
        fn close(&mut self, at: usize, from: u64, to: u64) -> Result<u64, u64> {
            assert_eq!((from, to), (slot::open(2), slot::closed(2)));
            match at {
                0 => Err(slot::reported(2, 1)),
                1 => Err(slot::reported(2, 77)),
                2 => Err(slot::reported(1, 3)),
                3 => Err(slot::closed(2)),
                _ => Ok(from),
            }
        }
    }
    let report = smp::start(&plan, 0x9F, 2, &mut Racing(0));
    assert_eq!(
        report,
        SmpReport {
            listed: 12,
            started: 1,
            missing: 9,
            first_missing: Some(ids[2]),
            mismatched: 1,
            first_mismatched: Some(ids[1]),
        }
    );
}

#[test]
fn fos_w4qs_x86_smp_line_reports_counts_missing_and_refusals() {
    let line =
        |r: Result<SmpReport, SmpRefusal>| smp::smp_line("one", &r).unwrap().as_str().to_owned();
    let head = "FOS_SMP:start arch=x86_64 attempt=one ";
    let full = SmpReport {
        listed: 12,
        started: 11,
        ..SmpReport::default()
    };
    assert_eq!(
        line(Ok(full)),
        format!("{head}listed=12 started=11 online=12 ok\n")
    );
    let alone = SmpReport {
        listed: 1,
        ..SmpReport::default()
    };
    assert_eq!(
        line(Ok(alone)),
        format!("{head}listed=1 started=0 online=1 ok\n")
    );
    let missing = SmpReport {
        started: 9,
        missing: 2,
        first_missing: Some(4),
        ..full
    };
    assert_eq!(
        line(Ok(missing)),
        format!("{head}listed=12 started=9 online=10 missing=2 first_missing=4 fail\n")
    );
    let wrong = SmpReport {
        started: 10,
        mismatched: 1,
        first_mismatched: Some(8),
        ..full
    };
    assert_eq!(
        line(Ok(wrong)),
        format!("{head}listed=12 started=10 online=11 mismatched=1 first_mismatched=8 fail\n")
    );
    let both = SmpReport {
        started: 8,
        mismatched: 1,
        first_mismatched: Some(8),
        ..missing
    };
    assert_eq!(
        line(Ok(both)),
        format!(
            "{head}listed=12 started=8 online=9 missing=2 first_missing=4 mismatched=1 first_mismatched=8 fail\n"
        )
    );
    for (refusal, text) in [
        (SmpRefusal::NoTopology, "reason=no_topology"),
        (SmpRefusal::NoClock, "reason=no_clock"),
        (SmpRefusal::OverLimit(129), "reason=over_limit listed=129"),
        (SmpRefusal::NoPage, "reason=no_page"),
        (SmpRefusal::Above4g, "reason=above_4g"),
        (SmpRefusal::StubSize, "reason=stub_size"),
    ] {
        assert_eq!(line(Err(refusal)), format!("{head}{text} fail\n"));
    }
    for attempt in ["", "two words", "a=b"] {
        assert!(smp::smp_line(attempt, &Ok(full)).is_err(), "{attempt:?}");
    }
}

/// `fos-jotdz`, `fos-xm6wm`, `fos-1njuo`: ring 3 sees a loaded program's
/// pages on its blocks' own runs, each page with its own access, only while
/// Frame's writable block over each run is gone; copies and retirement swap
/// the two views exactly. A block the image names no page in may keep a run,
/// which ring 3 does not see either.
#[test]
fn fos_jotdz_x86_loaded_leaves_install_recheck_and_retire_exactly() {
    use fos_frame_api::trap::{
        LOADED_BLOCKS, LOADED_SPANS, LOADED_WINDOW, LoadedFrames, LoadedImage, LoadedSpan,
        PageAccess, Personality,
    };
    use fos_frame_x86_64::paging::LOADED;
    let root = 0x000f_f000;
    let user_data = 0x0620_b000;
    let mut tables = EarlyPageTables::empty();
    build_with(&mut tables, 0x0622_0000, user_data).unwrap();
    // Blocks 0, 1 and 7 hold pages; block 3 a run and no page.
    let mut frames = LoadedFrames::one(0x0800_0000, 0x0620_3000);
    frames.runs[1] = Some(0x0a00_0000);
    frames.runs[7] = Some(0x0a40_0000);
    let mut spare = frames;
    spare.runs[3] = Some(0x0c00_0000);
    let at = |page: u64| LOADED.base + page * PAGE_SIZE_4K;
    let span = |page, pages, access| {
        Some(LoadedSpan {
            base: at(page),
            pages,
            access,
        })
    };
    let mut spans = [None; LOADED_SPANS];
    spans[0] = span(0, 1, PageAccess::Read);
    spans[1] = span(1, 2, PageAccess::ReadExecute);
    spans[2] = span(3, 700, PageAccess::ReadWrite);
    let image = LoadedImage {
        spans,
        stack: at(4063),
        stack_pages: 32,
        gateway: LOADED.gateway,
        entry: at(1),
        sp: LOADED.gateway - 0x50,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    assert_eq!(LOADED.gateway, at(LOADED_WINDOW as u64));
    assert_eq!(image.blocks(LOADED), 0b1000_0011);
    let refused = Err(PagingError::OutOfEarlyIdentityRange);
    let block = |run: u64| run | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NO_EXECUTE;
    // Each run's identity block in the first two gigabytes.
    let held = |t: &EarlyPageTables, run: u64| {
        let gb = (run >> 30) as usize;
        t.pds[gb].entries[((run >> 21) & 511) as usize]
    };
    let pristine = snapshot(&tables);
    assert!(spare.each().all(|(_, run)| tables.holds_run(root, run)));
    assert!(!tables.maps_loaded(root, frames, &image));
    assert_eq!(tables.hide_loaded(root, frames, &image), refused);
    assert_eq!(tables.retire_loaded(root, frames, &image), refused);
    assert!(snapshot(&tables) == pristine);
    // The CPU may have set accessed and dirty bits on Frame's blocks.
    tables.pds[0].entries[64] |= PTE_ACCESSED | PTE_DIRTY;
    tables.pds[0].entries[82] |= PTE_ACCESSED;
    assert_eq!(tables.install_loaded(root, spare, &image), Ok(()));
    assert!(tables.maps_loaded(root, spare, &image));
    // The run of a block with no page is hidden all the same.
    assert_eq!(held(&tables, 0x0c00_0000), 0);
    let user = PTE_PRESENT | PTE_USER;
    for block in 0..LOADED_BLOCKS {
        for (i, &leaf) in tables.program.pts[block].entries.iter().enumerate() {
            let page = block * 512 + i;
            let frame = spare.runs[block].map_or(0, |run| run + i as u64 * PAGE_SIZE_4K);
            let want = match page {
                0 => frame | user | PTE_NO_EXECUTE,
                1..=2 => frame | user,
                3..=702 | 4063..=4094 => frame | user | PTE_WRITABLE | PTE_NO_EXECUTE,
                4095 => frames.gateway | user,
                _ => 0,
            };
            assert_eq!(leaf, want, "page {page}");
            assert_eq!(validate_leaf_pte(leaf), Ok(()), "page {page}");
        }
    }
    for (b, &link) in tables.program.pd.entries.iter().enumerate() {
        assert_eq!(link != 0, [0, 1, 7].contains(&b), "{b}");
    }
    // `DEC-25`: no writable view of the frames is left, and Frame's own text
    // leaf for the gateway did not change.
    for (_, run) in spare.each() {
        assert_eq!(held(&tables, run), 0);
        assert!(!tables.holds_run(root, run));
    }
    assert_eq!(
        tables.pts[0].entries[split_vaddr(frames.gateway).unwrap().3],
        frames.gateway | PTE_PRESENT
    );
    // Every seeded change to a leaf, a link or Frame's block is refused.
    type Entry = fn(&mut EarlyPageTables) -> &mut u64;
    let seeds: [(Entry, u64); 24] = [
        (|t| &mut t.program.pts[0].entries[0], PTE_WRITABLE),
        (|t| &mut t.program.pts[0].entries[0], PTE_NO_EXECUTE),
        (|t| &mut t.program.pts[0].entries[1], PTE_WRITABLE),
        (|t| &mut t.program.pts[0].entries[2], PTE_NO_EXECUTE),
        (|t| &mut t.program.pts[0].entries[3], PTE_NO_EXECUTE),
        (|t| &mut t.program.pts[0].entries[511], PTE_USER),
        (|t| &mut t.program.pts[1].entries[0], PAGE_SIZE_4K),
        (|t| &mut t.program.pts[1].entries[190], PTE_USER),
        (|t| &mut t.program.pts[1].entries[191], PTE_PRESENT),
        (|t| &mut t.program.pts[3].entries[0], PTE_PRESENT),
        (|t| &mut t.program.pts[7].entries[478], PTE_PRESENT),
        (|t| &mut t.program.pts[7].entries[510], PTE_GLOBAL),
        (|t| &mut t.program.pts[7].entries[511], PTE_WRITABLE),
        (|t| &mut t.program.pts[7].entries[511], PTE_USER),
        (|t| &mut t.program.pml4.entries[255], PTE_USER),
        (|t| &mut t.program.pdpt.entries[0], PAGE_SIZE_4K),
        (|t| &mut t.program.pdpt.entries[1], PTE_PRESENT),
        (|t| &mut t.program.pd.entries[0], PTE_USER),
        (|t| &mut t.program.pd.entries[1], PAGE_SIZE_4K),
        (|t| &mut t.program.pd.entries[3], PTE_PRESENT),
        (|t| &mut t.program.pd.entries[511], PTE_PRESENT),
        (|t| &mut t.pds[0].entries[64], 0x0800_0083 | PTE_NO_EXECUTE),
        (|t| &mut t.pds[0].entries[96], 0x0c00_0083 | PTE_NO_EXECUTE),
        (|t| &mut t.program.pts[2].entries[0], PTE_PRESENT),
    ];
    for (n, (entry, bits)) in seeds.into_iter().enumerate() {
        *entry(&mut tables) ^= bits;
        assert!(!tables.maps_loaded(root, spare, &image), "seed {n}");
        *entry(&mut tables) ^= bits;
    }
    let mut elsewhere = spare;
    elsewhere.runs[1] = Some(0x0a00_0000 + PAGE_SIZE_2M);
    assert!(!tables.maps_loaded(root, elsewhere, &image));
    let mut swapped = spare;
    swapped.runs.swap(0, 1);
    assert!(!tables.maps_loaded(root, swapped, &image));
    // The CPU's own bits are not a change.
    tables.program.pts[0].entries[3] |= PTE_ACCESSED | PTE_DIRTY;
    tables.program.pd.entries[7] |= PTE_ACCESSED;
    tables.program.pml4.entries[255] |= PTE_ACCESSED;
    assert!(tables.maps_loaded(root, spare, &image));
    // A second install finds the runs gone, and changes nothing.
    let installed = snapshot(&tables);
    assert_eq!(tables.install_loaded(root, spare, &image), refused);
    assert_eq!(tables.show_loaded(root, spare, &image), refused);
    assert!(snapshot(&tables) == installed);
    // Around a copy Frame holds the runs and ring 3 nothing, then the reverse.
    assert_eq!(tables.hide_loaded(root, spare, &image), Ok(()));
    for (_, run) in spare.each() {
        assert!(tables.holds_run(root, run));
        assert_eq!(held(&tables, run), block(run));
    }
    assert_eq!(tables.program.pml4.entries[255], 0);
    assert!(!tables.maps_loaded(root, spare, &image));
    assert_eq!(tables.hide_loaded(root, spare, &image), refused);
    assert_eq!(tables.show_loaded(root, spare, &image), Ok(()));
    assert!(spare.each().all(|(_, run)| held(&tables, run) == 0));
    assert!(tables.maps_loaded(root, spare, &image));
    // Retiring leaves the tables as they were built.
    assert_eq!(tables.retire_loaded(root, spare, &image), Ok(()));
    assert!(spare.each().all(|(_, run)| tables.holds_run(root, run)));
    assert!(snapshot(&tables) == pristine);

    // Refused before anything is written: a run that is not one whole block
    // Frame holds, a block the image names that has none, one run behind
    // two blocks, a gateway that is not a text page, and an image that does
    // not fit the window.
    let mut twice = image;
    twice.spans[3] = span(702, 1, PageAccess::ReadExecute);
    let mut beyond = image;
    beyond.spans[3] = span(LOADED_WINDOW as u64, 1, PageAccess::ReadWrite);
    let with = |block: usize, run: Option<u64>| {
        let mut runs = frames.runs;
        runs[block] = run;
        runs
    };
    for (runs, gateway, bad) in [
        (
            with(0, Some(0x0800_0000 + PAGE_SIZE_4K)),
            frames.gateway,
            image,
        ),
        (with(1, Some(0x0620_0000)), frames.gateway, image),
        (with(7, Some(0xC000_0000)), frames.gateway, image),
        (with(1, None), frames.gateway, image),
        (with(7, None), frames.gateway, image),
        (with(1, Some(0x0800_0000)), frames.gateway, image),
        (with(3, Some(0x0a40_0000)), frames.gateway, image),
        (frames.runs, user_data, image),
        (frames.runs, 0x0800_0000, image),
        (frames.runs, frames.gateway, twice),
        (frames.runs, frames.gateway, beyond),
        (
            frames.runs,
            frames.gateway,
            LoadedImage {
                gateway: frames.gateway,
                ..image
            },
        ),
        (
            frames.runs,
            frames.gateway,
            LoadedImage {
                stack: LOADED.base - PAGE_SIZE_4K,
                ..image
            },
        ),
    ] {
        let bad_frames = LoadedFrames { runs, gateway };
        assert_eq!(
            tables.install_loaded(root, bad_frames, &bad),
            refused,
            "{bad_frames:?} {bad:?}"
        );
        assert!(snapshot(&tables) == pristine, "{bad_frames:?} {bad:?}");
    }
    // So is a table or slot something else already uses.
    for entry in [
        (|t| &mut t.program.pts[0].entries[400]) as Entry,
        |t| &mut t.program.pts[5].entries[0],
        |t| &mut t.program.pd.entries[7],
        |t| &mut t.program.pdpt.entries[7],
        |t| &mut t.program.pml4.entries[255],
        |t| &mut t.program.pml4.entries[1],
        |t| &mut t.pml4.entries[255],
    ] {
        *entry(&mut tables) = PTE_PRESENT;
        assert_eq!(tables.install_loaded(root, frames, &image), refused);
        *entry(&mut tables) = 0;
        assert!(snapshot(&tables) == pristine);
    }
    // FOS-INV-11: Personality::Linux never maps the native gateway page for
    // Ring 3, and links no table for it: one block alone is enough.
    let mut one = image;
    one.spans[2] = span(3, 300, PageAccess::ReadWrite);
    one.stack = at(470);
    one.sp = at(502) - 0x50;
    let linux_img = LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..one
    };
    let first = LoadedFrames::one(0x0800_0000, frames.gateway);
    assert_eq!(linux_img.linked_blocks(LOADED), 1);
    assert_eq!(tables.install_loaded(root, first, &linux_img), Ok(()));
    assert!(tables.maps_loaded(root, first, &linux_img));
    assert!(!tables.maps_loaded(root, first, &one));
    assert_eq!(tables.program.pts[7].entries[511], 0);
    assert_eq!(tables.program.pd.entries[7], 0);
    assert_eq!(tables.retire_loaded(root, first, &linux_img), Ok(()));
    assert!(snapshot(&tables) == pristine);
    // `fos-2fzdm`: one that runs may have given up its code, the page of its entry too.
    let mut given_up = linux_img;
    given_up.spans[1] = span(1, 2, PageAccess::Read);
    assert!(!LOADED.takes(&given_up));
    assert_eq!(tables.install_loaded(root, first, &given_up), Ok(()));
    assert!(tables.maps_loaded(root, first, &given_up));
    assert!(!tables.maps_loaded(root, first, &linux_img));
    assert_eq!(tables.retire_loaded(root, first, &given_up), Ok(()));
    assert!(snapshot(&tables) == pristine);
}

/// `fos-gmu0o.3.3`: a program has the lower half of a root of its own, so one
/// that is linked at a fixed address (`fos-2kcsk`) needs nothing of the kernel's
/// to make room for it. A walk over the tables says what each root reaches.
#[test]
fn fos_gmu0o_3_3_a_loaded_program_has_a_root_of_its_own() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LoadedFrames, LoadedImage, LoadedSpan, LoadedWindow, PageAccess, Personality,
    };
    use fos_frame_x86_64::paging::LOADED;
    let root = 0x000f_f000;
    let own = EarlyPageTables::program_root(root);
    let refused = Err(PagingError::OutOfEarlyIdentityRange);
    assert_eq!(LoadedWindow::FIXED.base, 0x40_0000);
    for window in [LOADED, LoadedWindow::FIXED] {
        let mut tables = Box::new(EarlyPageTables::empty());
        build_with(&mut tables, 0x0622_0000, 0x0620_b000).unwrap();
        // The entry part, as Frame links it at the boot.
        let entry_part = (511 << 39, 0x0630_0000);
        tables.pml4.entries[511] = entry_part.1 | PTE_PRESENT | PTE_WRITABLE;
        let native = window == LOADED;
        let at = |page: u64| window.base + page * PAGE_SIZE_4K;
        // The frames at the fixed window's own address back a program too.
        let mut frames = LoadedFrames::one(LoadedWindow::FIXED.base, 0x0620_3000);
        frames.runs[3] = Some(0x0c00_0000);
        frames.runs[7] = Some(0x0a00_0000);
        let span = |page, pages, access| {
            Some(LoadedSpan {
                base: at(page),
                pages,
                access,
            })
        };
        let mut spans = [None; LOADED_SPANS];
        spans[0] = span(0, 2, PageAccess::ReadExecute);
        spans[1] = span(2, 300, PageAccess::ReadWrite);
        spans[2] = span(302, 1, PageAccess::Read);
        let image = LoadedImage {
            spans,
            stack: at(4063),
            stack_pages: 32,
            gateway: if native { window.gateway } else { 0 },
            entry: at(1),
            sp: at(4095) - 0x50,
            personality: if native {
                Personality::Native
            } else {
                Personality::Linux
            },
            initial_handle: 0,
            service_handle: 0,
        };
        let page = |page: u64, frame, write, run| Reached {
            at: at(page),
            frame,
            bytes: PAGE_SIZE_4K,
            user: true,
            write,
            run,
        };
        let (first, last) = (LoadedWindow::FIXED.base, 0x0a00_0000 - 7 * PAGE_SIZE_2M);
        let on = |run: u64, n: u64| run + n * PAGE_SIZE_4K;
        let mut want: Vec<Reached> = (0..2).map(|n| page(n, on(first, n), false, true)).collect();
        want.extend((2..302).map(|n| page(n, on(first, n), true, false)));
        want.push(page(302, on(first, 302), false, false));
        want.extend((4063..4095).map(|n| page(n, on(last, n), true, false)));
        want.extend(native.then(|| page(4095, frames.gateway, false, true)));

        let pristine = snapshot(&tables);
        let kernel = walk(&tables, root, root);
        assert_eq!(kernel.1, [entry_part]);
        assert_eq!(kernel.0.iter().filter(|leaf| leaf.user).count(), 0);
        assert_eq!(walk(&tables, root, own), (vec![], vec![]));
        // What the kernel's root has while the program has its runs: the same
        // but for them, so it cannot write what the program may execute.
        let lent = |frame: u64| {
            frames
                .each()
                .any(|(_, run)| (run..run + PAGE_SIZE_2M).contains(&frame))
        };
        let mut without = kernel.clone();
        without.0.retain(|leaf| !lent(leaf.frame));
        assert_eq!(without.0.len() + 3, kernel.0.len());

        assert_eq!(tables.install_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), (want.clone(), vec![entry_part]));
        assert_eq!(walk(&tables, root, root), without);
        assert!(tables.maps_loaded(root, frames, &image));
        assert!(!tables.holds_run(root, 0x0e00_0000));
        // The CPU's own bits are not a change, in either root.
        tables.pml4.entries[511] |= PTE_ACCESSED;
        tables.program.pdpt.entries[0] |= PTE_ACCESSED;
        assert!(tables.maps_loaded(root, frames, &image));

        // Anything more or less in either root is one. The other window is as
        // empty as each entry that nobody ever needs.
        type Entry = fn(&mut EarlyPageTables) -> &mut u64;
        let (slot, _, block, _) = split_vaddr(window.base).unwrap();
        let other = if native { 0 } else { 255 };
        type Seed<'a> = (&'a dyn Fn(&mut EarlyPageTables) -> &mut u64, u64);
        let seeds: [Seed<'_>; 13] = [
            (&|t| &mut t.program.pml4.entries[slot], PTE_USER),
            (&|t| &mut t.program.pml4.entries[other], PTE_PRESENT),
            (&|t| &mut t.program.pml4.entries[256], PTE_PRESENT),
            (&|t| &mut t.program.pml4.entries[511], PTE_PRESENT),
            (&|t| &mut t.program.pml4.entries[511], PTE_USER),
            (&|t| &mut t.program.pml4.entries[511], PAGE_SIZE_4K),
            (&|t| &mut t.program.pdpt.entries[1], PTE_PRESENT),
            (&|t| &mut t.program.pd.entries[block + 3], PTE_PRESENT),
            (&|t| &mut t.program.pd.entries[block + 8], PTE_PRESENT),
            (&|t| &mut t.pml4.entries[0], PTE_USER),
            (&|t| &mut t.pml4.entries[255], PTE_PRESENT),
            (&|t| &mut t.pds[0].entries[2], PTE_PRESENT),
            (&|t| &mut t.pds[0].entries[80], PTE_PRESENT),
        ];
        for (n, (entry, bits)) in seeds.into_iter().enumerate() {
            *entry(&mut tables) ^= bits;
            assert!(!tables.maps_loaded(root, frames, &image), "seed {n}");
            assert_eq!(tables.hide_loaded(root, frames, &image), refused);
            *entry(&mut tables) ^= bits;
        }

        // Around a copy the kernel has the runs and the program's root nothing.
        assert_eq!(tables.hide_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), (vec![], vec![]));
        assert_eq!(walk(&tables, root, root), kernel);
        assert!(!tables.maps_loaded(root, frames, &image));
        assert_eq!(tables.show_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), (want, vec![entry_part]));
        assert_eq!(walk(&tables, root, root), without);
        assert_eq!(tables.retire_loaded(root, frames, &image), Ok(()));
        tables.pml4.entries[511] &= !PTE_ACCESSED;
        assert!(snapshot(&tables) == pristine);

        // An image may not name pages of both windows.
        let mut both = image;
        both.spans[3] = Some(LoadedSpan {
            base: if native {
                LoadedWindow::FIXED.base
            } else {
                LOADED.base
            },
            pages: 1,
            access: PageAccess::Read,
        });
        assert_eq!(tables.install_loaded(root, frames, &both), refused);
        // Nor is there room while the probe has its page, or for the program
        // while a leaf of another is left.
        tables
            .set_probe_page(root, Some((0x0640_0000, false, false, false)))
            .unwrap();
        assert_eq!(tables.install_loaded(root, frames, &image), refused);
        tables.set_probe_page(root, None).unwrap();
        for entry in [
            (|t| &mut t.program.pts[2].entries[9]) as Entry,
            |t| &mut t.program.pd.entries[100],
            |t| &mut t.program.pml4.entries[7],
        ] {
            *entry(&mut tables) = PTE_PRESENT;
            assert_eq!(tables.install_loaded(root, frames, &image), refused);
            *entry(&mut tables) = 0;
        }
        assert!(snapshot(&tables) == pristine);
    }
}

/// `fos-gmu0o.3.3`: a fault at a page that is there and is none of the program's
/// says that the processor was not on the program's root.
#[test]
fn fos_gmu0o_3_3_a_fault_tells_whose_page_it_met() {
    use fos_frame_api::trap::{LOADED_SPANS, LoadedImage, LoadedSpan, PageAccess, Personality};
    use fos_frame_x86_64::paging::LOADED;
    let mut spans = [None; LOADED_SPANS];
    spans[0] = Some(LoadedSpan {
        base: LOADED.base,
        pages: 2,
        access: PageAccess::ReadExecute,
    });
    let native = LoadedImage {
        spans,
        stack: LOADED.gateway - 2 * PAGE_SIZE_4K,
        stack_pages: 1,
        gateway: LOADED.gateway,
        entry: LOADED.base,
        sp: LOADED.gateway - PAGE_SIZE_4K - 0x50,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    let linux = LoadedImage {
        gateway: 0,
        personality: Personality::Linux,
        ..native
    };
    let fault = |vector, error, far| UserTrap {
        syndrome: user::fault_syndrome(vector, error),
        far,
        ..UserTrap::default()
    };
    // The local APIC, the page after the program's last one, and address 0.
    for foreign in [
        0xFEE0_0000,
        LOADED.base + 2 * PAGE_SIZE_4K,
        0,
        (1 << 47) - 1,
    ] {
        for image in [&native, &linux] {
            for error in [0b101, 0b111, 0b1_0101] {
                assert!(user::met_foreign_page(image, &fault(14, error, foreign)));
                // Nothing is there: the program's own mistake.
                assert!(!user::met_foreign_page(
                    image,
                    &fault(14, error & !1, foreign)
                ));
            }
            // An error code of another exception has other bits.
            assert!(!user::met_foreign_page(image, &fault(13, 1, foreign)));
        }
    }
    // Its own pages, which it may not write, and the entry part's in the
    // other half, which every root has.
    for own in [
        LOADED.base,
        LOADED.base + 2 * PAGE_SIZE_4K - 1,
        native.stack,
        fos_frame_x86_64::entry::BASE,
        u64::MAX,
    ] {
        for image in [&native, &linux] {
            assert!(!user::met_foreign_page(image, &fault(14, 0b111, own)));
        }
    }
    let gateway = fault(14, 0b111, LOADED.gateway + 4095);
    assert!(!user::met_foreign_page(&native, &gateway));
    assert!(user::met_foreign_page(&linux, &gateway));
}

/// `fos-lsuqz`: a program starts with the ABI's control words and zero
/// registers, in the layout `FXRSTOR64` reads, and only a canonical
/// lower-half address becomes its FS base.
#[test]
fn fos_lsuqz_x86_thread_state_starts_clear_and_takes_only_user_fs_bases() {
    let mut state = user::ThreadState::FRESH;
    assert_eq!(state, user::ThreadState::default());
    assert_eq!((state.fx_area() as usize % 16, state.fs_base()), (0, 0));
    for addr in [0x0000_7FFF_FFFF_FFFF, 0x20_1000, 0] {
        assert!(state.set_fs_base(addr));
        assert_eq!(state.fs_base(), addr);
    }
    assert!(state.set_fs_base(0x20_1000));
    for addr in [
        0x0000_8000_0000_0000,
        0xFFFF_7FFF_FFFF_FFFF,
        u64::MAX << 47,
        u64::MAX,
    ] {
        assert!(!state.set_fs_base(addr), "{addr:#x}");
        assert_eq!(state.fs_base(), 0x20_1000);
    }
}

/// `fos-9xdjs.2`: GS base takes what FS base takes, and neither moves the
/// other or anything else that the program keeps.
#[test]
fn fos_9xdjs_2_x86_thread_state_takes_only_user_gs_bases() {
    let mut state = user::ThreadState::FRESH;
    assert_eq!(state.gs_base(), 0);
    assert!(state.set_fs_base(0x20_1000));
    for addr in [0x0000_7FFF_FFFF_FFFF, 0, 0x20_2000] {
        assert!(state.set_gs_base(addr));
        assert_eq!((state.gs_base(), state.fs_base()), (addr, 0x20_1000));
    }
    for addr in [
        0x0000_8000_0000_0000,
        0xFFFF_7FFF_FFFF_FFFF,
        u64::MAX << 47,
        u64::MAX,
    ] {
        assert!(!state.set_gs_base(addr), "{addr:#x}");
        assert_eq!((state.gs_base(), state.fs_base()), (0x20_2000, 0x20_1000));
    }
    assert!(state.set_fs_base(0x20_3000));
    assert_eq!(state.gs_base(), 0x20_2000);
    let mut same = user::ThreadState::FRESH;
    assert!(same.set_fs_base(0x20_3000) && same.set_gs_base(0x20_2000));
    assert_eq!(state, same);
}

/// `fos-jotdz`: the loaded program enters at its entry with only RDI set,
/// resumes from a yield with every saved register, and only `SYSCALL` at an
/// exact call-gateway stub with its own flags is a call.
#[test]
fn fos_jotdz_x86_loaded_entry_resume_and_stops_are_exact() {
    use fos_frame_api::trap::{
        ABI_QUERY_ID, CHANNEL_CREATE_ID, CHANNEL_RECEIVE_ID, CHANNEL_SEND_ID, HANDLE_CLOSE_ID,
        HANDLE_DUPLICATE_ID, HANDLE_REPLACE_ID, HANDLE_REVOKE_ID, LOADED_SPANS, LoadedImage,
        LoadedSpan, LoadedStop, PageAccess, Personality, REGION_CLOSE_ID, REGION_OPEN_ID,
        THREAD_EXIT_ID, THREAD_YIELD_ID,
    };
    use user::{R8, R9, R10, R11, RAX, RCX, RDI, RDX, RSI, RSP};
    let base = 0x0620_e000;
    let gateway = 0x0620_3000;
    let mut spans = [None; LOADED_SPANS];
    spans[1] = Some(LoadedSpan {
        base: base + 0x1000,
        pages: 1,
        access: PageAccess::ReadExecute,
    });
    let image = LoadedImage {
        spans,
        stack: base + 0x8000,
        stack_pages: 1,
        gateway,
        entry: base + 0x1010,
        sp: base + 0x8FB0,
        personality: Personality::Native,
        initial_handle: 0,
        service_handle: 0,
    };
    let (plan, regs) = user::loaded_start(&image).unwrap();
    assert_eq!(
        plan,
        EntryPlan {
            transfer: UserReturnPlan::CheckedIretqWithFixup,
            pc: image.entry,
            sp: image.sp,
            value: 0,
            flags: user::USER_RFLAGS,
        }
    );
    let mut expected = [0; 16];
    expected[RDI] = gateway;
    assert_eq!(regs, expected);
    // Initial capability handle is delivered in RSI and service channel in R8.
    let with_handle = LoadedImage {
        initial_handle: 1u64 << 32,
        service_handle: (1u64 << 32) | 1,
        ..image
    };
    let (_, handle_regs) = user::loaded_start(&with_handle).unwrap();
    expected[RSI] = with_handle.initial_handle;
    expected[R8] = with_handle.service_handle;
    assert_eq!(handle_regs, expected);
    // A kernel-half entry or SP is refused before any transfer.
    for bad in [
        LoadedImage {
            entry: 0xFFFF_8000_0000_0000,
            ..image
        },
        LoadedImage {
            sp: 0x0000_8000_0000_0000,
            ..image
        },
    ] {
        assert_eq!(user::loaded_start(&bad), None, "{bad:?}");
    }

    // The trap at the yield stub: RCX is the RET after it, R11 the flags.
    let mut saved = [0u64; 16];
    for (i, word) in saved.iter_mut().enumerate() {
        *word = 0x0101_0101_0101_0101 * (i as u64 + 1);
    }
    let yielded = UserTrap {
        pc: gateway + 160 + 2,
        sp: image.sp - 8,
        status: 0x202 | 0x8d5,
        syndrome: user::SYSCALL_SYNDROME,
        far: 0,
        value: saved[RAX],
        mask: saved[2],
        regs: saved,
    };
    let root = 0x000f_f000;
    let expected_args = [saved[RDI], saved[RSI], saved[R8], saved[R9]];
    assert_eq!(
        user::loaded_stop(&image, &yielded, root),
        LoadedStop::Call {
            root,
            id: THREAD_YIELD_ID,
            instruction: gateway + 160,
            argument: saved[RAX],
            mask: saved[RDX],
            args: expected_args,
        }
    );
    let (plan, regs) = user::loaded_resume(&image, &yielded).unwrap();
    assert_eq!(
        plan,
        EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: gateway + 162,
            sp: image.sp - 8,
            value: 0,
            flags: user::USER_RFLAGS,
        }
    );
    let mut restored = saved;
    restored[RAX] = 0;
    restored[RCX] = gateway + 162;
    restored[R11] = user::USER_RFLAGS;
    restored[RSP] = image.sp - 8;
    assert_eq!(regs, restored);
    // loaded_resume_call refuses yield and accepts all 10 non-yield resumable calls.
    assert_eq!(user::loaded_resume_call(&image, &yielded, 1, 0), None);
    for (id, offset) in [
        (ABI_QUERY_ID, 0u64),
        (HANDLE_CLOSE_ID, 16u64),
        (HANDLE_DUPLICATE_ID, 32u64),
        (HANDLE_REPLACE_ID, 48u64),
        (HANDLE_REVOKE_ID, 64u64),
        (REGION_OPEN_ID, 80u64),
        (REGION_CLOSE_ID, 96u64),
        (CHANNEL_CREATE_ID, 224u64),
        (CHANNEL_SEND_ID, 240u64),
        (CHANNEL_RECEIVE_ID, 256u64),
    ] {
        let htrap = UserTrap {
            pc: gateway + offset + 2,
            value: 1u64 << 32,
            mask: 1,
            ..yielded
        };
        assert_eq!(
            user::loaded_stop(&image, &htrap, root),
            LoadedStop::Call {
                root,
                id,
                instruction: gateway + offset,
                argument: 1u64 << 32,
                mask: 1,
                args: expected_args,
            }
        );
        assert_eq!(user::loaded_resume(&image, &htrap), None);
        let (hplan, hregs) = user::loaded_resume_call(&image, &htrap, (1u64 << 32) | 1, 0).unwrap();
        assert_eq!(hplan.transfer, UserReturnPlan::Sysret);
        assert_eq!(hplan.pc, gateway + offset + 2);
        assert_eq!(hregs[RAX], (1u64 << 32) | 1);
        assert_eq!(hregs[RDX], 0);
        assert_eq!(hregs[RDI], saved[RDI]);
    }
    // Only a yield resumes via loaded_resume; exit and every other site never resume.
    let exited = UserTrap {
        pc: gateway + 144 + 2,
        value: 5,
        ..yielded
    };
    assert_eq!(
        user::loaded_stop(&image, &exited, root),
        LoadedStop::Call {
            root,
            id: THREAD_EXIT_ID,
            instruction: gateway + 144,
            argument: 5,
            mask: saved[RDX],
            args: expected_args,
        }
    );
    assert_eq!(user::loaded_resume(&image, &exited), None);
    assert_eq!(user::loaded_resume_call(&image, &exited, 0, 0), None);
    // An exit needs no stack.
    let lost = UserTrap { sp: 8, ..exited };
    let kernels = UserTrap { sp: !7, ..exited };
    for trap in [lost, kernels] {
        assert_eq!(
            user::loaded_stop(&image, &trap, root),
            user::loaded_stop(&image, &exited, root)
        );
    }
    let refused = |trap: UserTrap| LoadedStop::Refused {
        pc: trap.pc,
        syndrome: trap.syndrome,
    };
    for trap in [
        // An unmapped gateway slot (slot 8), an off-by-one site, the program page.
        UserTrap {
            pc: gateway + 128 + 2,
            ..yielded
        },
        UserTrap {
            pc: gateway + 160 + 3,
            ..yielded
        },
        UserTrap {
            pc: image.entry + 2,
            ..yielded
        },
        UserTrap { pc: 1, ..yielded },
        // A stack pointer that no return takes, after a yield and after another call.
        UserTrap {
            sp: 1 << 47,
            ..yielded
        },
        UserTrap { sp: !7, ..yielded },
        UserTrap {
            pc: gateway + 2,
            sp: !7,
            ..yielded
        },
        // A fault, a nonzero fault address, foreign flags.
        UserTrap {
            syndrome: user::USER_READ_PROTECTION,
            ..yielded
        },
        UserTrap { far: 8, ..yielded },
        UserTrap {
            status: 0x202 | 0x400,
            ..yielded
        },
        UserTrap {
            status: 0x2,
            ..yielded
        },
    ] {
        assert_eq!(
            user::loaded_stop(&image, &trap, root),
            refused(trap),
            "{trap:?}"
        );
        assert_eq!(user::loaded_resume(&image, &trap), None, "{trap:?}");
    }
    // FOS-INV-11 + Linux System V AMD64 syscall trap decoding & resume.
    let linux_img = LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..image
    };
    let (_, lstart_regs) = user::loaded_start(&linux_img).unwrap();
    assert_eq!(lstart_regs, [0u64; 16]);
    let mut lregs = saved;
    lregs[RAX] = 1; // write(1, buf, len)
    let ltrap = UserTrap {
        pc: base + 0x1020 + 2,
        regs: lregs,
        ..yielded
    };
    assert_eq!(
        user::loaded_stop(&linux_img, &ltrap, root),
        LoadedStop::LinuxSyscall {
            root,
            instruction: base + 0x1020,
            nr: 1,
            args: [
                lregs[RDI], lregs[RSI], lregs[RDX], lregs[R10], lregs[R8], lregs[R9],
            ],
            exit_status: None,
            is_yield: false,
        }
    );
    let stopped = |trap: &UserTrap| user::loaded_stop(&linux_img, trap, root);
    let (lplan, lret) = user::loaded_resume_linux(&stopped(&ltrap), &ltrap, 12).unwrap();
    assert_eq!(lplan.transfer, UserReturnPlan::Sysret);
    assert_eq!(lplan.pc, base + 0x1022);
    assert_eq!(lret[RAX], 12);
    assert_eq!(lret[RDX], lregs[RDX]);
    assert_eq!(lret[R10], lregs[R10]);
    // SYSCALL from unmapped gateway under Linux is refused; exit_group(0) cannot resume.
    let bad_site = UserTrap {
        pc: gateway + 2,
        regs: lregs,
        ..yielded
    };
    assert_eq!(
        user::loaded_stop(&linux_img, &bad_site, root),
        refused(bad_site)
    );
    let mut lexit_regs = lregs;
    lexit_regs[RAX] = 231;
    lexit_regs[RDI] = 7;
    let lexit = UserTrap {
        pc: base + 0x1030 + 2,
        regs: lexit_regs,
        ..yielded
    };
    assert!(matches!(
        user::loaded_stop(&linux_img, &lexit, root),
        LoadedStop::LinuxSyscall {
            nr: 231,
            exit_status: Some(7),
            ..
        }
    ));
    for trap in [lexit, bad_site] {
        assert_eq!(user::loaded_resume_linux(&stopped(&trap), &trap, 0), None);
    }
}

/// `fos-3k4gv`: a tick finds a Linux program at any instruction, and it goes on
/// there with every register and the flags it computes with. Nothing else it
/// put in RFLAGS comes back, and only its next instruction can refuse it.
#[test]
fn fos_3k4gv_x86_tick_goes_on_where_it_was() {
    use fos_frame_api::trap::{
        LOADED_SPANS, LoadedContext, LoadedImage, LoadedStop, Personality, TICK_NS,
    };
    use user::{RAX, RSP, ThreadState, USER_RFLAGS};
    let linux = LoadedImage {
        spans: [None; LOADED_SPANS],
        stack: 0x0621_6000,
        stack_pages: 1,
        gateway: 0,
        entry: 0x0620_f010,
        sp: 0x0621_6fb0,
        personality: Personality::Linux,
        initial_handle: 0,
        service_handle: 0,
    };
    let native = LoadedImage {
        personality: Personality::Native,
        ..linux
    };
    let mut regs = [0; 16];
    for (i, word) in regs.iter_mut().enumerate() {
        *word = 0x0101_0101_0101_0101 * (i as u64 + 1);
    }
    // CF, ZF and DF are the program's own.
    let kept = 0x441;
    let tick = UserTrap {
        pc: 0x0620_f123,
        sp: linux.sp - 24,
        status: USER_RFLAGS | kept,
        syndrome: user::TICK_SYNDROME,
        far: 0,
        value: regs[RAX],
        mask: regs[2],
        regs,
    };
    assert_eq!(user::loaded_stop(&linux, &tick, 0), LoadedStop::Tick);
    let expected = EntryPlan {
        transfer: UserReturnPlan::CheckedIretqWithFixup,
        pc: tick.pc,
        sp: tick.sp,
        value: regs[RAX],
        flags: USER_RFLAGS | kept,
    };
    let mut restored = regs;
    restored[RSP] = tick.sp;
    assert_eq!(
        user::loaded_after_tick(&linux, &tick),
        Some((expected, restored))
    );
    // TF, IOPL, NT, RF, AC and ID do not come back.
    let odd = UserTrap {
        status: tick.status | 0x100 | 0x3000 | 0x4000 | 0x1_0000 | 0x4_0000 | 0x20_0000,
        ..tick
    };
    let (plan, _) = user::loaded_after_tick(&linux, &odd).unwrap();
    assert_eq!(plan, expected);
    // RSP is only ever used in ring 3, so any value goes back as it is.
    for sp in [0, 3, 0x0000_8000_0000_0000, u64::MAX] {
        let (plan, regs) = user::loaded_after_tick(&linux, &UserTrap { sp, ..tick }).unwrap();
        assert_eq!((plan.sp, regs[RSP]), (sp, sp));
    }
    // No address of a program's next, a native program, and any other stop.
    let refused = |trap: UserTrap| LoadedStop::Refused {
        pc: trap.pc,
        syndrome: trap.syndrome,
    };
    for pc in [0x0000_8000_0000_0000, 0xffff_8000_0000_0000] {
        let trap = UserTrap { pc, ..tick };
        assert_eq!(user::loaded_stop(&linux, &trap, 0), refused(trap));
        assert_eq!(user::loaded_after_tick(&linux, &trap), None);
    }
    assert_eq!(user::loaded_stop(&native, &tick, 0), refused(tick));
    assert_eq!(user::loaded_after_tick(&native, &tick), None);
    let call = UserTrap {
        syndrome: user::SYSCALL_SYNDROME,
        status: USER_RFLAGS,
        ..tick
    };
    assert_eq!(user::loaded_after_tick(&linux, &call), None);
    let stop = user::loaded_stop(&linux, &tick, 0);
    assert_eq!(user::loaded_resume_linux(&stop, &tick, 0), None);

    // Where a handler returns to, the flags come back by the same rule.
    let mut thread = ThreadState::FRESH;
    let mut at = user::loaded_context(&odd, &thread);
    assert_eq!(at.flags, odd.status);
    assert_eq!(
        user::loaded_resume_at(&linux, &at, &mut thread),
        Some((expected, restored))
    );
    at.flags = LoadedContext::ZERO.flags;
    let (plan, _) = user::loaded_resume_at(&linux, &at, &mut thread).unwrap();
    assert_eq!(plan.flags, USER_RFLAGS);
    at.sp = 0x0000_8000_0000_0000;
    assert_eq!(user::loaded_resume_at(&linux, &at, &mut thread), None);

    // A millisecond of QEMU's timer, a slow one's, and no measurement.
    assert_eq!(user::tick_count(62_500, 1_000_000), 625_000);
    assert_eq!(user::tick_count(1_500, 1_000_000), 15_000);
    assert_eq!(user::tick_count(125_000, 2_000_000), 625_000);
    let unmeasured = (TICK_NS / 16) as u32;
    for (counted, passed) in [(0, 0), (0, 1_000_000), (5, 0), (u32::MAX, 1)] {
        assert_eq!(user::tick_count(counted, passed), unmeasured);
    }
}

/// What a processor lets ring 3 do through three links and a leaf: where it leads, and whether the
/// program can read, write and run there. By the SDM, volume 3, 4.6 and 4.7.
fn ring3_access(links: [u64; 3], leaf: u64) -> Option<(u64, [bool; 3])> {
    use fos_frame_x86_64::paging::{
        ADDR_MASK_4K, PTE_HUGE, PTE_NO_EXECUTE, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    };
    let all = |bit: u64| links.iter().chain([&leaf]).all(|entry| entry & bit != 0);
    let huge = links.iter().any(|link| link & PTE_HUGE != 0);
    let run = links
        .iter()
        .chain([&leaf])
        .all(|entry| entry & PTE_NO_EXECUTE == 0);
    let there = all(PTE_PRESENT) && all(PTE_USER) && !huge;
    there.then_some((leaf & ADDR_MASK_4K, [true, all(PTE_WRITABLE), run]))
}

/// `fos-gmu0o.3.3`: an entry allows what its permission says and nothing else, and no processor has
/// a reason to write to it.
#[test]
fn fos_gmu0o_3_3_x86_program_entries_allow_what_they_say() {
    use fos_frame_api::mmu::Perm;
    use fos_frame_x86_64::paging::{
        ADDR_MASK_4K, PTE_ACCESSED, PTE_DIRTY, program_leaf, program_link,
    };
    const OTHER: u64 = 1 << 3 | 1 << 4 | 1 << 7 | 1 << 8 | 0xE00 | 0x7FF << 52;
    for page in [0x1000, 0x4020_1000, ADDR_MASK_4K] {
        let links = [
            program_link(0x2000),
            program_link(page),
            program_link(0x9000),
        ];
        assert_eq!(links[1] & ADDR_MASK_4K, page);
        for (perm, allowed) in [
            (Perm::Read, [true, false, false]),
            (Perm::ReadWrite, [true, true, false]),
            (Perm::ReadExec, [true, false, true]),
        ] {
            let leaf = program_leaf(page, perm);
            assert_eq!(ring3_access(links, leaf), Some((page, allowed)), "{perm:?}");
            assert!(leaf & PTE_ACCESSED != 0 && (leaf & PTE_DIRTY != 0) == allowed[1]);
            assert_eq!(leaf & OTHER, 0, "caches, global, another size or a key");
        }
        assert_eq!(program_leaf(page, Perm::None), 0);
        for link in links {
            assert_eq!((link & PTE_ACCESSED, link & OTHER), (PTE_ACCESSED, 0));
        }
    }
}

/// `fos-gmu0o.3.3`: whatever stops a program of an address space, it goes on with all that it had,
/// and only a fault that it can repair counts as one.
#[test]
fn fos_gmu0o_3_3_x86_a_program_of_a_space_goes_on_with_all_it_had() {
    use fos_frame_api::space::{Access, Stop};
    use fos_frame_x86_64::user::{RAX, RSP, ThreadState, USER_RFLAGS};
    let mut program = user::Program::new(0x40_0080, [7, 8, 9]);
    let plan = program.plan().unwrap();
    assert_eq!(
        (plan.transfer, plan.pc, plan.sp, plan.flags),
        (
            UserReturnPlan::CheckedIretqWithFixup,
            0x40_0080,
            0,
            USER_RFLAGS
        )
    );
    let (regs, thread) = program.registers();
    let mut first = [0; 16];
    (first[7], first[6], first[2]) = (7, 8, 9);
    assert_eq!((*regs, *thread), (first, ThreadState::FRESH));

    // CF, ZF and DF are the program's own. RSP is not among the saved registers.
    let regs = core::array::from_fn(|reg| {
        if reg == RSP {
            0
        } else {
            0x1111 * (reg as u64 + 1)
        }
    });
    let trap = UserTrap {
        pc: 0x40_0123,
        sp: 0x7000_0008,
        status: USER_RFLAGS | 0x441 | 0x4_0000,
        syndrome: user::SYSCALL_SYNDROME,
        far: 0xABCD_E123,
        value: regs[RAX],
        mask: regs[2],
        regs,
    };
    let check = |syndrome: u64, stop: Stop| {
        let mut program = program.clone();
        assert_eq!(
            program.stopped(&UserTrap { syndrome, ..trap }),
            stop,
            "{syndrome:x}"
        );
        let plan = program.plan().unwrap();
        assert_eq!(
            (plan.pc, plan.sp, plan.value),
            (trap.pc, trap.sp, regs[RAX])
        );
        assert_eq!(plan.flags, USER_RFLAGS | 0x441);
        let mut kept = regs;
        kept[RSP] = trap.sp;
        assert_eq!(
            (*program.registers().0, program.result()),
            (kept, regs[RAX])
        );
        assert_eq!(plan.transfer, UserReturnPlan::CheckedIretqWithFixup);
    };
    check(user::SYSCALL_SYNDROME, Stop::Call);
    check(user::TICK_SYNDROME, Stop::Turn);
    // Bit 0 says that there was an entry, and bits 1, 2 and 4 a write, ring 3 and a fetch. Any
    // other bit is a broken table, a key or a shadow stack.
    for error in 0..=0xFFFF_u32 {
        let syndrome = user::fault_syndrome(14, error);
        let access = match error & !1 {
            0b0_0100 => Some(Access::Read),
            0b0_0110 => Some(Access::Write),
            0b1_0100 => Some(Access::Execute),
            _ => None,
        };
        let address = trap.far;
        let fault = access.map(|access| Stop::Fault { address, access });
        check(syndrome, fault.unwrap_or(Stop::Refused(syndrome)));
    }
    for vector in (0..=255).filter(|&vector| vector != 14) {
        for error in [0, 0b100, 0b110, 0b1_0100] {
            let syndrome = user::fault_syndrome(vector, error);
            check(syndrome, Stop::Refused(syndrome));
            let refused = user::refused_return(vector, error);
            check(refused, Stop::Refused(refused));
        }
    }
    // Right behind the last address of a program there is no next instruction.
    let end = UserTrap {
        pc: 0x0000_8000_0000_0000,
        ..trap
    };
    assert_eq!(program.stopped(&end), Stop::Call);
    assert_eq!(program.plan(), None);
}

#[test]
fn fos_rl8q_msi_and_msix_vectors_allocate_through_irq_line_and_deliver() {
    use fos_frame_api::time::{IrqController, IrqCx, IrqLine, TimeError};
    use fos_frame_pci::{
        Bar, CAP_MSI, CAP_MSIX, VectorAllocError, allocate_vectors, capabilities, msi_capability,
        msix_placement,
    };

    fn on_device_irq(cx: &mut IrqCx<'_>) {
        cx.acknowledge();
        let _ = cx.enqueue_deferred(0x1000_0000 | u64::from(cx.vector()));
    }

    // 1. Parse a 64-bit MSI capability requesting 4 vectors and allocate 4 IrqLines via IrqController.
    let mut msi_cfg = [0u8; 256];
    msi_cfg[0x06] = 0x10;
    msi_cfg[0x34] = 0x50;
    msi_cfg[0x50] = CAP_MSI;
    msi_cfg[0x51] = 0;
    // MMC=2 (4 vectors), 64-bit address capable (bit 7), per-vector masking (bit 8).
    let msi_ctl: u16 = (2 << 1) | (1 << 7) | (1 << 8);
    msi_cfg[0x52..0x54].copy_from_slice(&msi_ctl.to_le_bytes());
    msi_cfg[0x54..0x58].copy_from_slice(&0xFEE0_0000u32.to_le_bytes());
    msi_cfg[0x58..0x5C].copy_from_slice(&0x0000_0000u32.to_le_bytes());
    msi_cfg[0x5C..0x5E].copy_from_slice(&0x0050u16.to_le_bytes());

    let msi_caps = capabilities(&msi_cfg).unwrap();
    let msi = msi_capability(&msi_cfg, &msi_caps).unwrap().unwrap();
    assert_eq!(msi.vectors, 4);
    assert!(msi.addr64 && msi.per_vector_mask);

    let mut ctrl = IrqController::new();
    let (msi_lines, count) = allocate_vectors::<4, IrqController, IrqLine, TimeError>(
        &mut ctrl,
        u16::from(msi.vectors),
        4,
        |c, i| c.allocate_vector(0x50 + i as u16, 0, on_device_irq),
        |c, line| {
            let _ = c.release_vector(line);
        },
    )
    .unwrap();
    assert_eq!(count, 4);
    for (i, line) in msi_lines.iter().enumerate() {
        let line = line.unwrap();
        assert_eq!(line.vector, 0x50 + i as u16);
        assert_eq!(ctrl.deliver(line.vector), Ok(true));
        assert_eq!(ctrl.irq_seq(line.vector), Ok(1));
    }
    assert_eq!(
        ctrl.deferred_slice(),
        &[0x1000_0050, 0x1000_0051, 0x1000_0052, 0x1000_0053]
    );
    ctrl.clear_deferred();

    // 2. Parse an MSI-X capability (3 vectors in BAR1) and verify atomic rollback when one
    // vector hits the reserved broadcast vector 0xFF (leaving earlier slots unallocated).
    let mut msix_cfg = [0u8; 256];
    msix_cfg[0x06] = 0x10;
    msix_cfg[0x34] = 0x98;
    msix_cfg[0x98] = CAP_MSIX;
    msix_cfg[0x9A..0x9C].copy_from_slice(&2u16.to_le_bytes()); // 3 entries
    msix_cfg[0x9C..0xA0].copy_from_slice(&1u32.to_le_bytes());
    msix_cfg[0xA0..0xA4].copy_from_slice(&(0x0800u32 | 1).to_le_bytes());
    let mut bars = [None; 6];
    bars[1] = Some(Bar {
        memory: true,
        prefetchable: false,
        base: 0xFE00_0000,
        len: 0x1000,
    });
    let msix_caps = capabilities(&msix_cfg).unwrap();
    let msix = msix_placement(&msix_cfg, &msix_caps, &bars)
        .unwrap()
        .unwrap();
    assert_eq!(msix.vectors, 3);

    // Base 0xFD -> 0xFD, 0xFE succeed, 0xFF fails ReservedBroadcastVector -> rollback frees 0xFD & 0xFE!
    let failed = allocate_vectors::<4, IrqController, IrqLine, TimeError>(
        &mut ctrl,
        msix.vectors,
        3,
        |c, i| c.allocate_vector(0xFD + i as u16, 0, on_device_irq),
        |c, line| {
            let _ = c.release_vector(line);
        },
    );
    assert_eq!(
        failed,
        Err(VectorAllocError::Allocator(
            TimeError::ReservedBroadcastVector
        ))
    );
    assert_eq!(ctrl.irq_seq(0xFD), Err(TimeError::VectorNotAllocated));
    assert_eq!(ctrl.irq_seq(0xFE), Err(TimeError::VectorNotAllocated));

    // Re-allocate cleanly at 0x60..=0x62, verify mask suppresses delivery, unmask delivers to interrupt object.
    let (msix_lines, msix_count) = allocate_vectors::<4, IrqController, IrqLine, TimeError>(
        &mut ctrl,
        msix.vectors,
        3,
        |c, i| c.allocate_vector(0x60 + i as u16, 0, on_device_irq),
        |c, line| {
            let _ = c.release_vector(line);
        },
    )
    .unwrap();
    assert_eq!(msix_count, 3);
    let line0 = msix_lines[0].unwrap();
    ctrl.mask(line0).unwrap();
    assert_eq!(ctrl.deliver(line0.vector), Ok(false));
    assert_eq!(ctrl.irq_seq(line0.vector), Ok(0));
    ctrl.unmask(line0).unwrap();
    assert_eq!(ctrl.deliver(line0.vector), Ok(true));
    assert_eq!(ctrl.irq_seq(line0.vector), Ok(1));
    assert_eq!(ctrl.deferred_slice(), &[0x1000_0060]);
}

#[test]
fn fos_bezq_x86_seam_vectors_and_unsupported_classification() {
    use fos_frame_api::Provenance;
    use fos_frame_api::seam::{
        BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RW_NX_4K,
        FrameSeamBackend, SEAM_VECTORS, SeamOutcome, SeamRefusal, SeamVector, UnsupportedVector,
    };
    use fos_frame_x86_64::seam::X86FrameBackend;

    let mut x86 = X86FrameBackend::new(Provenance::Simulated);
    assert_eq!(x86.kind(), BackendKind::X86_64);
    assert_eq!(
        x86.run_vector(SeamVector::LeafRoExec4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)
    );
    assert_eq!(
        x86.run_vector(SeamVector::LeafRwNx4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)
    );
    assert_eq!(
        x86.run_vector(SeamVector::LeafDeviceMmio4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)
    );
    assert_eq!(
        x86.run_vector(SeamVector::RefuseWx4K),
        SeamOutcome::Refused(SeamRefusal::WritableAndExecutable)
    );
    assert_eq!(
        x86.run_vector(SeamVector::Granule16KLeafRoExec),
        SeamOutcome::Unsupported(UnsupportedVector::Granule16K)
    );
    assert_eq!(
        x86.run_vector(SeamVector::HardwareMteTagCheck),
        SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
    );
    for vec in SEAM_VECTORS {
        let out = x86.run_vector(vec);
        match vec {
            SeamVector::Granule16KLeafRoExec => {
                assert_eq!(out, SeamOutcome::Unsupported(UnsupportedVector::Granule16K));
            }
            SeamVector::HardwareMteTagCheck => {
                assert_eq!(
                    out,
                    SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
                );
            }
            _ => assert!(!matches!(out, SeamOutcome::Unsupported(_))),
        }
    }
}

fn dmar_scope(kind: u8, enum_id: u8, start_bus: u8, path: &[(u8, u8)]) -> Vec<u8> {
    let mut s = vec![kind, (6 + path.len() * 2) as u8, 0, 0, enum_id, start_bus];
    for &(dev, func) in path {
        s.push(dev);
        s.push(func);
    }
    s
}

fn dmar_drhd(flags: u8, segment: u16, reg_base: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut e = Vec::new();
    let total = 16 + scopes.iter().map(Vec::len).sum::<usize>();
    e.extend(0u16.to_le_bytes());
    e.extend((total as u16).to_le_bytes());
    e.push(flags);
    e.push(0);
    e.extend(segment.to_le_bytes());
    e.extend(reg_base.to_le_bytes());
    for sc in scopes {
        e.extend(sc);
    }
    e
}

fn dmar_rmrr(segment: u16, base: u64, limit: u64, scopes: &[Vec<u8>]) -> Vec<u8> {
    let mut e = Vec::new();
    let total = 24 + scopes.iter().map(Vec::len).sum::<usize>();
    e.extend(1u16.to_le_bytes());
    e.extend((total as u16).to_le_bytes());
    e.extend(0u16.to_le_bytes());
    e.extend(segment.to_le_bytes());
    e.extend(base.to_le_bytes());
    e.extend(limit.to_le_bytes());
    for sc in scopes {
        e.extend(sc);
    }
    e
}

fn dmar_table(haw: u8, flags: u8, entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = vec![haw, flags, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    for e in entries {
        body.extend(e);
    }
    acpi_table(b"DMAR", 1, &body)
}

fn ivrs_ivhd(kind: u8, flags: u8, dev_id: u16, cap: u16, base: u64, dev_entries: &[u8]) -> Vec<u8> {
    let hdr_len = if kind == 0x10 { 24 } else { 40 };
    let total = hdr_len + dev_entries.len();
    let mut e = vec![0u8; hdr_len];
    e[0] = kind;
    e[1] = flags;
    e[2..4].copy_from_slice(&(total as u16).to_le_bytes());
    e[4..6].copy_from_slice(&dev_id.to_le_bytes());
    e[6..8].copy_from_slice(&cap.to_le_bytes());
    e[8..16].copy_from_slice(&base.to_le_bytes());
    e.extend(dev_entries);
    e
}

fn ivrs_ivmd(kind: u8, flags: u8, dev_id: u16, aux: u16, start: u64, len: u64) -> Vec<u8> {
    let mut e = vec![0u8; 32];
    e[0] = kind;
    e[1] = flags;
    e[2..4].copy_from_slice(&32u16.to_le_bytes());
    e[4..6].copy_from_slice(&dev_id.to_le_bytes());
    e[6..8].copy_from_slice(&aux.to_le_bytes());
    e[16..24].copy_from_slice(&start.to_le_bytes());
    e[24..32].copy_from_slice(&len.to_le_bytes());
    e
}

fn ivrs_table(pa_size: u8, va_size: u8, gva_size: u8, blocks: &[Vec<u8>]) -> Vec<u8> {
    let iv_info =
        (u32::from(pa_size) << 15) | (u32::from(va_size) << 8) | (u32::from(gva_size) << 5);
    let mut body = Vec::new();
    body.extend(iv_info.to_le_bytes());
    body.extend([0u8; 8]);
    for b in blocks {
        body.extend(b);
    }
    acpi_table(b"IVRS", 2, &body)
}

fn tpm2_table(
    platform_class: u16,
    control_area: u64,
    start_method: u32,
    log: Option<(u32, u64)>,
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(platform_class.to_le_bytes());
    body.extend(0u16.to_le_bytes());
    body.extend(control_area.to_le_bytes());
    body.extend(start_method.to_le_bytes());
    if let Some((laml, lasa)) = log {
        body.extend([0u8; 12]);
        body.extend(laml.to_le_bytes());
        body.extend(lasa.to_le_bytes());
    }
    acpi_table(b"TPM2", 4, &body)
}

fn x86_pptt_node(flags: u32, parent: u32, uid: u32, private: &[u32]) -> Vec<u8> {
    let mut e = Vec::new();
    e.push(0);
    e.push((20 + private.len() * 4) as u8);
    e.extend(0u16.to_le_bytes());
    e.extend(flags.to_le_bytes());
    e.extend(parent.to_le_bytes());
    e.extend(uid.to_le_bytes());
    e.extend((private.len() as u32).to_le_bytes());
    for r in private {
        e.extend(r.to_le_bytes());
    }
    e
}

fn x86_pptt_table(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut body = Vec::new();
    for e in entries {
        body.extend(e);
    }
    acpi_table(b"PPTT", 2, &body)
}

#[test]
fn fos_op9q_x86_acpi_dmar_ivrs_tpm2_and_pptt_parse_and_refuse_hostile_tables() {
    use acpi::{DmarScopeType, IvmdScope, TableError};

    // 1. Valid DMAR with DRHD (include-all + IOAPIC scope) + RMRR (USB endpoint).
    let valid_dmar = dmar_table(
        38,
        0b101,
        &[
            dmar_drhd(1, 0, 0xFED9_0000, &[dmar_scope(3, 2, 0, &[(31, 0)])]),
            dmar_rmrr(
                0,
                0x000E_0000,
                0x000E_FFFF,
                &[dmar_scope(1, 0, 0, &[(29, 0)])],
            ),
        ],
    );
    let dmar = acpi::parse_dmar(&valid_dmar).expect("valid DMAR parses");
    assert_eq!(dmar.host_address_width, 39);
    assert!(dmar.intr_remap && !dmar.x2apic_opt_out && dmar.dma_ctrl_platform_opt_in);
    assert_eq!(dmar.drhds().len(), 1);
    assert_eq!(dmar.drhds()[0].register_base, 0xFED9_0000);
    assert!(dmar.drhds()[0].include_pci_all);
    assert_eq!(dmar.rmrrs().len(), 1);
    assert_eq!(
        (dmar.rmrrs()[0].base, dmar.rmrrs()[0].limit),
        (0xE_0000, 0xE_FFFF)
    );
    let rmrr_scopes = dmar.scopes_of(dmar.rmrrs()[0].scope_start, dmar.rmrrs()[0].scope_count);
    assert_eq!(rmrr_scopes.len(), 1);
    assert_eq!(rmrr_scopes[0].scope_type, DmarScopeType::PciEndpoint);
    assert_eq!(rmrr_scopes[0].path(), &[(29, 0)]);

    // Hostile DMAR refusals: bad HAW, wrapping/inverted RMRR, duplicate DRHD base,
    // overlapping RMRRs, missing scope on non-include-all DRHD, invalid PCI dev >= 32.
    assert_eq!(
        acpi::parse_dmar(&dmar_table(64, 0, &[])),
        Err(TableError::Value(36))
    );
    let wrap_rmrr = dmar_table(
        38,
        0,
        &[dmar_rmrr(
            0,
            u64::MAX - 0xFFF,
            u64::MAX,
            &[dmar_scope(1, 0, 0, &[(1, 0)])],
        )],
    );
    assert_eq!(
        acpi::parse_dmar(&wrap_rmrr),
        Err(TableError::Value(48 + 16))
    );
    let inv_rmrr = dmar_table(
        38,
        0,
        &[dmar_rmrr(
            0,
            0x20000,
            0x1FFFF,
            &[dmar_scope(1, 0, 0, &[(1, 0)])],
        )],
    );
    assert_eq!(acpi::parse_dmar(&inv_rmrr), Err(TableError::Value(48 + 16)));
    let dup_drhd = dmar_table(
        38,
        0,
        &[
            dmar_drhd(0, 0, 0xFED9_0000, &[dmar_scope(1, 0, 0, &[(1, 0)])]),
            dmar_drhd(0, 0, 0xFED9_0000, &[dmar_scope(1, 0, 0, &[(2, 0)])]),
        ],
    );
    assert!(matches!(
        acpi::parse_dmar(&dup_drhd),
        Err(TableError::Duplicate(_))
    ));
    let empty_non_all = dmar_table(38, 0, &[dmar_drhd(0, 0, 0xFED9_0000, &[])]);
    assert_eq!(
        acpi::parse_dmar(&empty_non_all),
        Err(TableError::Value(48 + 4))
    );
    let bad_dev = dmar_table(
        38,
        0,
        &[dmar_drhd(
            0,
            0,
            0xFED9_0000,
            &[dmar_scope(1, 0, 0, &[(32, 0)])],
        )],
    );
    assert!(matches!(
        acpi::parse_dmar(&bad_dev),
        Err(TableError::Value(_))
    ));

    // 2. Valid IVRS with IVHD (0x11) + IVMD (0x21 single device unity-mapped R/W).
    let dev_entries = [
        0x02, 0x08, 0x00, 0x00, // 4-byte Select entry (bus 0 dev 1 fn 0)
        0x42, 0x10, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, // 8-byte Alias Select entry
    ];
    let valid_ivrs = ivrs_table(
        48,
        48,
        3,
        &[
            ivrs_ivhd(0x11, 0x30, 0x0002, 0x40, 0xFEB0_0000, &dev_entries),
            ivrs_ivmd(0x21, 0b0111, 0x0008, 0, 0x0010_0000, 0x2000),
        ],
    );
    let ivrs = acpi::parse_ivrs(&valid_ivrs).expect("valid IVRS parses");
    assert_eq!((ivrs.pa_size, ivrs.va_size, ivrs.gva_size), (48, 48, 3));
    assert_eq!(ivrs.ivhds().len(), 1);
    assert_eq!(ivrs.ivhds()[0].iommu_base, 0xFEB0_0000);
    assert_eq!(ivrs.ivhds()[0].device_entries, 2);
    assert_eq!(ivrs.ivmds().len(), 1);
    assert_eq!(ivrs.ivmds()[0].scope, IvmdScope::SingleDevice);
    assert!(ivrs.ivmds()[0].unity_mapped && ivrs.ivmds()[0].readable && ivrs.ivmds()[0].writable);

    // Hostile IVRS refusals: wrapping IVMD, unaligned IOMMU base, bad cap_offset, inverted range.
    let wrap_ivmd = ivrs_table(
        48,
        48,
        3,
        &[ivrs_ivmd(0x20, 1, 0, 0, u64::MAX - 0xFFF, 0x2000)],
    );
    assert_eq!(
        acpi::parse_ivrs(&wrap_ivmd),
        Err(TableError::Value(48 + 24))
    );
    let bad_base = ivrs_table(48, 48, 3, &[ivrs_ivhd(0x10, 0, 2, 0x40, 0xFEB0_1000, &[])]);
    assert_eq!(acpi::parse_ivrs(&bad_base), Err(TableError::Value(48 + 8)));
    let bad_range = ivrs_table(
        48,
        48,
        3,
        &[ivrs_ivmd(0x22, 1, 0x0020, 0x0010, 0x10000, 0x1000)],
    );
    assert_eq!(acpi::parse_ivrs(&bad_range), Err(TableError::Value(48 + 6)));

    // 3. Valid TPM2 (CRB start method 7 + event log area) & hostile refusals.
    let valid_tpm2 = tpm2_table(0, 0xFED4_0040, 7, Some((0x1_0000, 0x7FD0_0000)));
    let tpm2 = acpi::parse_tpm2(&valid_tpm2).expect("valid TPM2 parses");
    assert_eq!(tpm2.platform_class, 0);
    assert_eq!(tpm2.control_area, 0xFED4_0040);
    assert_eq!(tpm2.start_method, 7);
    assert_eq!(tpm2.log_area_min_len, Some(0x1_0000));
    assert_eq!(tpm2.log_area_start, Some(0x7FD0_0000));

    assert_eq!(
        acpi::parse_tpm2(&tpm2_table(2, 0xFED4_0040, 7, None)),
        Err(TableError::Value(36))
    );
    assert_eq!(
        acpi::parse_tpm2(&tpm2_table(0, 0, 7, None)),
        Err(TableError::Value(40))
    );
    assert_eq!(
        acpi::parse_tpm2(&tpm2_table(0, 0xFED4_0040, 99, None)),
        Err(TableError::Value(48))
    );
    assert_eq!(
        acpi::parse_tpm2(&tpm2_table(
            0,
            0xFED4_0040,
            7,
            Some((0x2000, u64::MAX - 0xFFF))
        )),
        Err(TableError::Value(68))
    );

    // 4. Valid PPTT (1 package -> 2 leaf cores + 1 cache) & cycle refusal.
    let pkg_off = 36u32;
    let valid_pptt = x86_pptt_table(&[
        x86_pptt_node(0x01, 0, 0, &[]),       // package at offset 36
        x86_pptt_node(0x0A, pkg_off, 0, &[]), // leaf core 0 at offset 56
        x86_pptt_node(0x0A, pkg_off, 1, &[]), // leaf core 1 at offset 76
        vec![
            1, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
    ]);
    let pptt = acpi::parse_pptt(&valid_pptt).expect("valid PPTT parses");
    assert_eq!(
        (
            pptt.processor_nodes,
            pptt.packages,
            pptt.leaves,
            pptt.caches
        ),
        (3, 1, 2, 1)
    );
    let cyclic_pptt = x86_pptt_table(&[
        x86_pptt_node(0x01, 56, 0, &[]),
        x86_pptt_node(0x00, 36, 1, &[]),
    ]);
    assert!(matches!(
        acpi::parse_pptt(&cyclic_pptt),
        Err(TableError::Value(_))
    ));

    // 5. Full RSDP/XSDT `discover_security` walk: valid set, isolated refusal (§6.14),
    //    repeated table refusal, and wrapping table range refusal before reader call.
    let mem = AcpiMemory::new(vec![
        (0x7FE6_0000, valid_dmar.clone()),
        (0x7FE7_0000, valid_ivrs.clone()),
        (0x7FE8_0000, valid_tpm2.clone()),
        (0x7FE9_0000, valid_pptt.clone()),
    ]);
    let sec = acpi::discover_security(ACPI_RSDP_AT, |at, len| mem.read(at, len))
        .expect("discover_security succeeds");
    assert_eq!(sec.dmar, Some(Ok(dmar)));
    assert_eq!(sec.ivrs, Some(Ok(ivrs)));
    assert_eq!(sec.tpm2, Some(Ok(tpm2)));
    assert_eq!(sec.pptt, Some(Ok(pptt)));

    // Corrupt TPM2 checksum alone: DMAR, IVRS, PPTT still stand (§6.14).
    let mut bad_tpm2 = valid_tpm2.clone();
    bad_tpm2[51] ^= 0xFF;
    let isolated = AcpiMemory::new(vec![
        (0x7FE6_0000, valid_dmar.clone()),
        (0x7FE8_0000, bad_tpm2),
        (0x7FE9_0000, valid_pptt.clone()),
    ]);
    let iso_sec = acpi::discover_security(ACPI_RSDP_AT, |at, len| isolated.read(at, len)).unwrap();
    assert_eq!(iso_sec.dmar, Some(Ok(dmar)));
    assert_eq!(iso_sec.tpm2, Some(Err(TableError::Checksum)));
    assert_eq!(iso_sec.pptt, Some(Ok(pptt)));

    // Repeated DMAR disables DMAR without affecting TPM2.
    let repeated = AcpiMemory::new(vec![
        (0x7FE6_0000, valid_dmar.clone()),
        (0x7FE6_4000, valid_dmar),
        (0x7FE8_0000, valid_tpm2),
    ]);
    let rep_sec = acpi::discover_security(ACPI_RSDP_AT, |at, len| repeated.read(at, len)).unwrap();
    assert_eq!(rep_sec.dmar, Some(Err(TableError::Repeated)));
    assert_eq!(rep_sec.tpm2, Some(Ok(tpm2)));

    // Wrapping XSDT table pointer refused BEFORE asking the reader.
    let wrap_at = u64::MAX - 15;
    let wrap_mem = AcpiMemory::new(vec![(wrap_at, vec![0u8; 36])]);
    let err = acpi::discover_security(ACPI_RSDP_AT, |at, len| {
        assert!(
            at.checked_add(len as u64).is_some(),
            "reader must never see wrapping range"
        );
        wrap_mem.read(at, len)
    });
    assert_eq!(err, Err(acpi::AcpiError::Unreadable(wrap_at)));
}

#[test]
fn fos_op9q_x86_acpi_fuzzed_dmar_ivrs_tpm2_and_pptt_never_panic_and_keep_invariants() {
    let mut rng = Splitmix(0x0F05_D1A2_2026_1222);

    let dmar_seed = dmar_table(
        38,
        0b001,
        &[
            dmar_drhd(1, 0, 0xFED9_0000, &[dmar_scope(3, 2, 0, &[(31, 0)])]),
            dmar_rmrr(
                0,
                0x000E_0000,
                0x000E_FFFF,
                &[dmar_scope(1, 0, 0, &[(29, 0)])],
            ),
        ],
    );
    let ivrs_seed = ivrs_table(
        48,
        48,
        3,
        &[
            ivrs_ivhd(
                0x11,
                0x30,
                0x0002,
                0x40,
                0xFEB0_0000,
                &[0x02, 0x08, 0x00, 0x00],
            ),
            ivrs_ivmd(0x21, 0b0111, 0x0008, 0, 0x0010_0000, 0x2000),
        ],
    );
    let tpm2_seed = tpm2_table(0, 0xFED4_0040, 7, Some((0x1_0000, 0x7FD0_0000)));
    let pptt_seed = x86_pptt_table(&[
        x86_pptt_node(0x01, 0, 0, &[]),
        x86_pptt_node(0x0A, 36, 0, &[]),
        x86_pptt_node(0x0A, 36, 1, &[]),
    ]);

    fuzz("dmar", &dmar_seed, &mut rng, |t| {
        match acpi::parse_dmar(t) {
            Ok(d) => {
                assert_eq!(t.get(..4), Some(b"DMAR".as_slice()));
                assert!((1..=64).contains(&d.host_address_width));
                for drhd in d.drhds() {
                    assert!(drhd.register_base != 0 && drhd.register_base.is_multiple_of(4096));
                    assert!(drhd.register_base.checked_add(4096).is_some());
                }
                for rmrr in d.rmrrs() {
                    assert!(rmrr.base.is_multiple_of(4096));
                    assert!(rmrr.limit >= rmrr.base && rmrr.limit.checked_add(1).is_some());
                    assert!(rmrr.scope_count >= 1);
                }
                true
            }
            Err(e) => {
                assert!(names_inside(e, t.len()), "{e:?}");
                false
            }
        }
    });

    fuzz("ivrs", &ivrs_seed, &mut rng, |t| {
        match acpi::parse_ivrs(t) {
            Ok(v) => {
                assert_eq!(t.get(..4), Some(b"IVRS".as_slice()));
                assert!((1..=64).contains(&v.pa_size) && (1..=64).contains(&v.va_size));
                for h in v.ivhds() {
                    assert!(h.iommu_base != 0 && h.iommu_base.is_multiple_of(16384));
                    assert!(h.iommu_base.checked_add(16384).is_some());
                    assert!((0x40..256).contains(&h.cap_offset) && h.cap_offset.is_multiple_of(4));
                }
                for m in v.ivmds() {
                    assert!(m.start_addr.is_multiple_of(4096));
                    assert!(m.mem_length != 0 && m.mem_length.is_multiple_of(4096));
                    assert!(m.start_addr.checked_add(m.mem_length).is_some());
                }
                true
            }
            Err(e) => {
                assert!(names_inside(e, t.len()), "{e:?}");
                false
            }
        }
    });

    fuzz("tpm2", &tpm2_seed, &mut rng, |t| {
        match acpi::parse_tpm2(t) {
            Ok(m) => {
                assert_eq!(t.get(..4), Some(b"TPM2".as_slice()));
                assert!(m.platform_class <= 1);
                assert!((1..=13).contains(&m.start_method));
                if let (Some(laml), Some(lasa)) = (m.log_area_min_len, m.log_area_start) {
                    assert!(laml > 0 && lasa != 0 && lasa.checked_add(u64::from(laml)).is_some());
                }
                true
            }
            Err(e) => {
                assert!(names_inside(e, t.len()), "{e:?}");
                false
            }
        }
    });

    fuzz("pptt", &pptt_seed, &mut rng, |t| {
        match acpi::parse_pptt(t) {
            Ok(p) => {
                assert_eq!(t.get(..4), Some(b"PPTT".as_slice()));
                assert!(p.processor_nodes <= 1024);
                assert!(p.packages <= p.processor_nodes && p.leaves <= p.processor_nodes);
                true
            }
            Err(e) => {
                assert!(names_inside(e, t.len()), "{e:?}");
                false
            }
        }
    });
}

#[test]
fn fos_zyju8_the_page_of_the_probe_is_the_only_leaf_of_its_tables() {
    use fos_frame_x86_64::paging::LOADED;
    let (mut tables, root) = early_tables();
    let empty = snapshot(&tables);
    let link = |offset: usize| (root + offset as u64) | PTE_PRESENT | PTE_WRITABLE | PTE_USER;
    let links = [
        link(std::mem::offset_of!(EarlyPageTables, probe_pdpt)),
        link(std::mem::offset_of!(EarlyPageTables, probe_pd)),
        link(std::mem::offset_of!(EarlyPageTables, probe_pt)),
    ];
    let (slot, pdpt, pd, pt) = split_vaddr(LOADED.base).unwrap();
    assert_eq!((pdpt, pd, pt), (0, 0, 0));
    let (frame, run) = (0x0640_0000, 0x0800_0000);
    assert!(tables.holds_run(root, run));
    // One after the other, as x86 allows. Only the page of the two tasks has
    // the user bit, and nobody can write that.
    for (leaf, want) in [
        (
            (frame, false, false, false),
            frame | PTE_PRESENT | PTE_NO_EXECUTE,
        ),
        (
            (frame + PAGE_SIZE_4K, false, false, false),
            (frame + PAGE_SIZE_4K) | PTE_PRESENT | PTE_NO_EXECUTE,
        ),
        (
            (frame, true, false, false),
            frame | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE,
        ),
        ((frame, false, true, false), frame | PTE_PRESENT),
        ((frame, false, true, true), frame | PTE_PRESENT | PTE_USER),
    ] {
        tables.set_probe_page(root, Some(leaf)).unwrap();
        assert_eq!(tables.probe_pt.entries[0], want);
        assert_eq!(
            [
                tables.pml4.entries[slot],
                tables.probe_pdpt.entries[0],
                tables.probe_pd.entries[0],
            ],
            links
        );
        // No program can be mapped meanwhile.
        assert!(!tables.holds_run(root, run));
        // The CPU's own bits do not make the page somebody else's.
        tables.pml4.entries[slot] |= PTE_ACCESSED;
        tables.probe_pdpt.entries[0] |= PTE_ACCESSED;
        tables.probe_pd.entries[0] |= PTE_ACCESSED;
        tables.probe_pt.entries[0] |= PTE_ACCESSED | PTE_DIRTY;
    }
    for _ in 0..2 {
        tables.set_probe_page(root, None).unwrap();
        assert!(snapshot(&tables) == empty);
    }
    assert!(tables.holds_run(root, run));

    for (leaf, want) in [
        (
            (frame, true, true, false),
            PagingError::WritableAndExecutable,
        ),
        (
            (frame, true, true, true),
            PagingError::WritableAndExecutable,
        ),
        (
            (frame + 8, false, false, false),
            PagingError::MisalignedAddress,
        ),
        (
            (1 << 52, false, false, false),
            PagingError::MisalignedAddress,
        ),
    ] {
        assert_eq!(tables.set_probe_page(root, Some(leaf)), Err(want));
        assert!(snapshot(&tables) == empty);
    }

    // Anything else in the window's tables is refused, and kept.
    let others: [fn(&mut EarlyPageTables) -> &mut u64; 8] = [
        |t| &mut t.pml4.entries[255],
        |t| &mut t.probe_pdpt.entries[0],
        |t| &mut t.probe_pdpt.entries[1],
        |t| &mut t.probe_pd.entries[1],
        |t| &mut t.probe_pt.entries[0],
        |t| &mut t.probe_pt.entries[1],
        |t| &mut t.probe_pt.entries[511],
        // A program is mapped.
        |t| &mut t.program.pml4.entries[255],
    ];
    for (i, other) in others.into_iter().enumerate() {
        let (mut used, _) = early_tables();
        *other(&mut used) = 0x0700_0000 | PTE_PRESENT;
        let before = snapshot(&used);
        for leaf in [None, Some((frame, false, false, false))] {
            assert_eq!(
                used.set_probe_page(root, leaf),
                Err(PagingError::MmioWindowInUse),
                "{i}"
            );
            assert!(snapshot(&used) == before, "{i}");
        }
    }
}

/// `fos-zpsb`: a watchpoint would stop the kernel too, so a program gets one
/// only where the kernel never looks, and DR7 turns on just those it has.
#[test]
fn fos_zpsb_x86_watchpoints_stay_in_the_program_window() {
    use fos_frame_x86_64::paging::LOADED;
    let window = LOADED.range();
    let mut thread = user::ThreadState::FRESH;
    assert_eq!(user::dr7(thread.watch()), 0x400);
    for (slot, addr) in [
        (0, window.start - 8),
        (0, window.end),
        (0, window.start + 4),
        (0, 0x20_0000),
        (0, 0),
        (0, 0xFFFF_8000_0000_0000),
        (4, window.start),
    ] {
        assert!(!thread.set_watch(slot, addr), "{slot} {addr:#x}");
        assert_eq!(thread, user::ThreadState::FRESH);
    }
    assert!(thread.set_watch(0, window.start));
    assert_eq!(user::dr7(thread.watch()), 0x400 | 0x1 | 0xB_0000);
    assert!(thread.set_watch(3, window.end - 8));
    assert_eq!(user::dr7(thread.watch()), 0x400 | 0x41 | 0xB00B_0000);
    assert_eq!(
        thread.watch().watch_addrs,
        [window.start, 0, 0, window.end - 8]
    );
}

/// `fos-zpsb`: the two tasks differ in every register they check, so one that
/// finds what the other left finds something wrong. Each seeded loss changes
/// its own kind of register and nothing else.
#[test]
fn fos_zpsb_x86_tasks_differ_in_every_register_they_check() {
    use fos_frame_api::mmu::TaskLoss;
    use fos_frame_x86_64::paging::LOADED;
    use user::{RAX, RSP, TaskState, USER_RFLAGS};
    let saved = |task: &TaskState| user::loaded_context(&UserTrap::default(), &task.thread).fp;
    // Every number a task checks, in the order it does.
    let numbers = |task: &TaskState| -> Vec<u64> {
        let fx = saved(task);
        let at = |at: usize| u64::from_le_bytes(fx[at..at + 8].try_into().unwrap());
        let registers = std::iter::once(RAX).chain(2..14).map(|reg| task.regs[reg]);
        let x87 = (0..8).map(|k| at(32 + 16 * k));
        let xmm = (2..32).map(|k| at(160 + 8 * k));
        registers.chain(x87).chain(xmm).collect()
    };
    let tasks = [0, 1].map(|task| {
        let mut state = TaskState::EMPTY;
        state.reset(task);
        state
    });
    for (task, state) in tasks.iter().enumerate() {
        let sequence = numbers(state);
        assert_eq!(sequence.len(), 1 + 12 + 8 + 30);
        assert!(
            sequence
                .windows(2)
                .all(|pair| pair[1] - pair[0] == TaskState::STEP)
        );
        let words = LOADED.base + 2048 + 64 * task as u64;
        assert_eq!(state.regs[15], TaskState::WORD[task]);
        assert_eq!(state.thread.fs_base(), words);
        assert_eq!(state.thread.watch().active_mask, 1 << task);
        assert_eq!(state.thread.watch().watch_addrs[task], words + 8);
        // All eight x87 registers are in use, as MMX leaves them.
        let fx = saved(state);
        assert_eq!(fx[4], 0xFF);
        assert!((0..8).all(|k| fx[40 + 16 * k..48 + 16 * k] == [0xFF, 0xFF, 0, 0, 0, 0, 0, 0]));
        for (plan, pc) in [
            (state.plan(), LOADED.base + 16),
            (state.watch_plan(), LOADED.base),
        ] {
            assert_eq!(
                plan,
                Some(user::EntryPlan {
                    transfer: UserReturnPlan::CheckedIretqWithFixup,
                    pc,
                    sp: state.regs[RSP],
                    value: state.count(),
                    flags: USER_RFLAGS,
                })
            );
        }
    }
    let (first, second) = (numbers(&tasks[0]), numbers(&tasks[1]));
    assert!(first.iter().all(|number| !second.contains(number)));

    let kinds = |a: &TaskState, b: &TaskState| {
        let (fx, other) = (saved(a), saved(b));
        let control = |fx: &[u8]| (fx[0], fx[1], fx[24], fx[25], fx[26], fx[27]);
        [
            (TaskLoss::Integer, a.regs != b.regs),
            (TaskLoss::Vector, fx[160..416] != other[160..416]),
            (TaskLoss::X87, fx[32..160] != other[32..160]),
            (TaskLoss::Control, control(&fx) != control(&other)),
            (
                TaskLoss::ThreadPointer,
                a.thread.fs_base() != b.thread.fs_base(),
            ),
            (TaskLoss::Watchpoint, a.thread.watch() != b.thread.watch()),
        ]
        .into_iter()
        .filter_map(|(loss, changed)| changed.then_some(loss))
        .collect::<Vec<_>>()
    };
    let all = kinds(&tasks[0], &tasks[1]);
    assert_eq!(all.len(), 6);
    for (task, own) in tasks.iter().enumerate() {
        for &loss in &all {
            let mut state = *own;
            state.damage(task, loss);
            assert_eq!(kinds(&state, own), [loss]);
        }
        for none in [TaskLoss::Stalled, TaskLoss::Trap] {
            let mut state = *own;
            state.damage(task, none);
            assert_eq!(state, *own);
        }
    }
}

/// `fos-zpsb`: only the end of its turn lets a task go on, with the registers
/// it was stopped with. Everything else says what it lost.
#[test]
fn fos_zpsb_x86_a_task_says_what_it_lost() {
    use fos_frame_api::mmu::TaskLoss;
    use fos_frame_x86_64::paging::LOADED;
    use user::{RSP, TaskState, USER_RFLAGS, fault_syndrome};
    const LOSSES: [TaskLoss; 6] = [
        TaskLoss::Integer,
        TaskLoss::Vector,
        TaskLoss::X87,
        TaskLoss::Control,
        TaskLoss::ThreadPointer,
        TaskLoss::Watchpoint,
    ];
    let failed = LOADED.base + 0x500;
    let ended = |syndrome: u64, pc: u64| UserTrap {
        pc,
        sp: 7,
        status: USER_RFLAGS | 1,
        syndrome,
        regs: [9; 16],
        ..UserTrap::default()
    };
    for task in [0, 1] {
        let mut start = TaskState::EMPTY;
        start.reset(task);
        let undefined = fault_syndrome(6, 0);
        for (syndrome, pc, loss) in [
            (undefined, failed, TaskLoss::ThreadPointer),
            (undefined, failed + 2, TaskLoss::Integer),
            (undefined, failed + 4, TaskLoss::X87),
            (undefined, failed + 6, TaskLoss::Vector),
            (undefined, failed + 8, TaskLoss::Trap),
            (undefined, failed - 2, TaskLoss::Trap),
            (fault_syndrome(1, 0), failed, TaskLoss::Watchpoint),
            // A read that faults, and then a fetch.
            (fault_syndrome(14, 0b100), failed, TaskLoss::ThreadPointer),
            (fault_syndrome(14, 0b101), failed, TaskLoss::ThreadPointer),
            (fault_syndrome(14, 0b10100), failed, TaskLoss::Trap),
            (user::SYSCALL_SYNDROME, failed, TaskLoss::Trap),
        ] {
            let mut state = start;
            let lost = state.after(task, &ended(syndrome, pc), failed);
            assert_eq!((lost, state), (Some(loss), start), "{syndrome:#x} {pc:#x}");
        }
        let tick = ended(user::TICK_SYNDROME, LOADED.base + 100);
        let mut state = start;
        assert_eq!(state.after(task, &tick, failed), None);
        let mut regs = [9; 16];
        regs[RSP] = 7;
        assert_eq!((state.regs, state.pc), (regs, LOADED.base + 100));
        assert_eq!(state.flags, USER_RFLAGS | 1);
        assert_eq!(state.count(), 9);
        // The control words come with the state that the processor stored.
        let mut state = start;
        state.damage(task, TaskLoss::Control);
        assert_eq!(state.after(task, &tick, failed), Some(TaskLoss::Control));
        // Wherever the task was stopped, it begins a round without the thing.
        for loss in LOSSES {
            let (mut stopped, mut fresh) = (start, start);
            assert_eq!(stopped.after(task, &tick, failed), None);
            stopped.damage(task, loss);
            fresh.damage(task, loss);
            assert_eq!((stopped, stopped.pc), (fresh, start.pc), "{loss:?}");
        }
    }
}

use fos_frame_api::trap::CodeRange;
use fos_frame_x86_64::nmi::{self, NmiFault, NmiFrame, NmiPlace, NmiReport, NmiWindows, Pauses};

/// Windows of 16 bytes. The first two touch, as the linked ones do, and so do those
/// of the copy.
fn nmi_windows() -> NmiWindows {
    let range = |start| CodeRange {
        start,
        end: start + 16,
    };
    NmiWindows {
        entry: [range(0x1000), range(0x4000)],
        swapped: [range(0x1010), range(0x4010)],
        leave: range(0x2000),
        copy: range(0x3000),
        copy_swapped: range(0x3010),
        on_program_root: [range(0x2000), range(0x5000), range(0x5010)],
        gates: range(0x6000),
    }
}

fn nmi_at(rip: u64, cs: u64) -> NmiFrame {
    NmiFrame {
        rip,
        cs,
        ..NmiFrame::default()
    }
}

#[test]
fn fos_n1sn_an_nmi_is_placed_by_its_cs_and_then_by_the_exact_range() {
    let windows = nmi_windows();
    assert!(windows.valid());
    for (rip, place) in [
        (0xfff, NmiPlace::Kernel),
        (0x1000, NmiPlace::Entry),
        (0x100f, NmiPlace::Entry),
        (0x1010, NmiPlace::Swapped),
        (0x101f, NmiPlace::Swapped),
        (0x1020, NmiPlace::Kernel),
        (0x1fff, NmiPlace::Kernel),
        (0x2000, NmiPlace::Leave),
        (0x200f, NmiPlace::Leave),
        (0x2010, NmiPlace::Kernel),
        (0x3000, NmiPlace::Copy),
        (0x300f, NmiPlace::Copy),
        (0x3010, NmiPlace::CopySwapped),
        (0x301f, NmiPlace::CopySwapped),
        (0x3020, NmiPlace::Kernel),
        (0x4000, NmiPlace::Entry),
        (0x4010, NmiPlace::Swapped),
        (0x4020, NmiPlace::Kernel),
        (0x6000, NmiPlace::Kernel),
    ] {
        assert_eq!(windows.place(&nmi_at(rip, 0x08)), place, "{rip:#x}");
        // A program that jumps there is still a program.
        assert_eq!(
            windows.place(&nmi_at(rip, 0x23)),
            NmiPlace::User,
            "{rip:#x}"
        );
    }
    // Ranges that share a byte, or have none, cannot tell the places apart.
    let mut shared = windows;
    shared.swapped[0].start -= 1;
    assert!(!shared.valid());
    let mut empty = windows;
    empty.leave.end = empty.leave.start;
    assert!(!empty.valid());
}

#[test]
fn fos_n1sn_each_place_has_its_gs_bases_whatever_the_program_chose() {
    const BLOCK: u64 = 0x10_0000;
    // Nothing, another processor's block, and an address with the high bit.
    for program in [0, 0x20_0000, 0xffff_8000_0000_0000] {
        for place in NmiPlace::ALL {
            let (live, saved) = match place {
                NmiPlace::Swapped | NmiPlace::CopySwapped => (BLOCK, program),
                _ => (program, BLOCK),
            };
            assert!(place.has_bases(live, saved, BLOCK, program), "{place:?}");
            assert!(!place.has_bases(saved, live, BLOCK, program), "{place:?}");
            assert!(
                !place.has_bases(live, saved + 8, BLOCK, program),
                "{place:?}"
            );
            assert_eq!(
                place.has_bases(live + 8, saved, BLOCK, program),
                place == NmiPlace::Kernel,
                "{place:?}"
            );
        }
    }
}

#[test]
fn fos_n1sn_ac_comes_back_only_inside_the_copy() {
    const AC: u64 = 1 << 18;
    const REST: u64 = 0x0040_0cd7;
    let windows = nmi_windows();
    assert_eq!(nmi::CLEARED, AC | 1 << 10);
    for (rip, cs, kept) in [
        (0x3000, 0x23, false),
        (0x9000, 0x23, false),
        (0x3000, 0x08, true),
        (0x301f, 0x08, true),
        (0x1000, 0x08, false),
        (0x1010, 0x08, false),
        (0x2000, 0x08, false),
        (0x3020, 0x08, false),
    ] {
        let mut frame = nmi_at(rip, cs);
        frame.rflags = REST | AC;
        let want = if kept { REST | AC } else { REST };
        assert_eq!(windows.flags(&frame), want, "{rip:#x} {cs:#x}");
        frame.rflags = REST;
        assert_eq!(windows.flags(&frame), REST, "{rip:#x} {cs:#x}");
    }
}

#[test]
fn fos_n1sn_the_interrupted_program_shows_whatever_it_lost() {
    use fos_frame_x86_64::user::{R11, RCX, RSP};
    let (pc, sp, after) = (0x4000_0100, 0x4000_2000, 0x4000_0110);
    for sysret in [false, true] {
        let plan = nmi::call_plan(pc, sp, sysret).unwrap();
        assert_eq!(plan.transfer == UserReturnPlan::Sysret, sysret);
        assert_eq!((plan.pc, plan.sp), (pc, sp));
        assert_eq!(plan.flags, user::USER_RFLAGS | nmi::CLEARED);
        // An address that is not canonical, and one of the kernel's.
        for bad in [1 << 47, 1 << 63] {
            assert_eq!(nmi::call_plan(bad, sp, sysret), None);
            assert_eq!(nmi::call_plan(pc, bad, sysret), None);
        }
    }
    let regs = nmi::call_regs(7);
    assert!((0..16).all(|a| (0..a).all(|b| regs[a] != regs[b])));
    assert_ne!(regs, nmi::call_regs(8));

    let mut good = UserTrap {
        pc: after,
        sp,
        status: user::USER_RFLAGS | nmi::CLEARED | 0x44, // the countdown ends with ZF and PF
        syndrome: user::SYSCALL_SYNDROME,
        regs,
        ..UserTrap::default()
    };
    good.regs[RCX] = after;
    good.regs[R11] = good.status;
    good.regs[RSP] = 0;
    let lost = |trap: &UserTrap| nmi::call_lost(trap, &regs, sp, after);
    assert_eq!(lost(&good), None);
    for at in 0..16 {
        let mut trap = good;
        trap.regs[at] ^= 1 << 40;
        assert_eq!(lost(&trap), Some(NmiFault::Registers), "register {at}");
    }
    let mut trap = good;
    trap.status ^= 1 << 18;
    trap.regs[R11] = trap.status;
    assert_eq!(lost(&trap), None, "an NMI takes AC away");
    for flag in [1 << 21, 1 << 10, 1 << 9, 1 << 8] {
        let mut trap = good;
        trap.status ^= flag;
        trap.regs[R11] = trap.status;
        assert_eq!(lost(&trap), Some(NmiFault::Registers), "flag {flag:#x}");
    }
    let mut trap = good;
    trap.sp += 8;
    assert_eq!(lost(&trap), Some(NmiFault::Registers));
    trap = good;
    trap.pc += 2;
    assert_eq!(lost(&trap), Some(NmiFault::Trap));
    trap = good;
    trap.syndrome = user::fault_syndrome(14, 0b100);
    assert_eq!(lost(&trap), Some(NmiFault::Trap));
}

#[test]
fn fos_yr6x_the_nmi_line_passes_only_with_every_place_and_both_watchdogs() {
    let good = NmiReport {
        cpu: 1,
        sent: 40,
        taken: 40,
        places: [9, 1, 2, 3, 4, 5, 16],
        nested: 6,
        last: 1,
        fault: None,
        abandoned: 2,
    };
    assert!(good.passed());
    assert_eq!(
        good.to_string(),
        "cpu=1 sent=40 taken=40 user=9 entry=1 swapped=2 leave=3 copy=4 copy_swapped=5 kernel=16 \
         nested=6 last=1 abandoned=2 fault=none ok"
    );
    // Nothing special happens in the rest of the kernel, so that one may be 0.
    for at in 0..7 {
        let mut report = good;
        report.places[at] = 0;
        assert_eq!(report.passed(), at == 6, "{at}");
    }
    for bad in [
        NmiReport { taken: 39, ..good },
        NmiReport { nested: 0, ..good },
        NmiReport { last: 0, ..good },
        NmiReport {
            abandoned: 1,
            ..good
        },
        NmiReport {
            abandoned: 3,
            ..good
        },
        NmiReport::default(),
    ] {
        assert!(!bad.passed() && bad.to_string().ends_with(" fault=none fail"));
    }
    for code in 1..=8 {
        let fault = NmiFault::from_code(code).unwrap();
        assert_eq!(fault as u32, code);
        let line = NmiReport {
            fault: Some(fault),
            ..good
        }
        .to_string();
        assert!(
            line.ends_with(&format!(" fault={} fail", fault.name())),
            "{line}"
        );
    }
    assert_eq!(NmiFault::from_code(0), None);
    assert_eq!(NmiFault::from_code(9), None);

    // The widest line still fits the buffer, which drops one that does not.
    let widest = NmiReport {
        cpu: 1,
        sent: 1_000_002,
        taken: 1_000_002,
        places: [1_000_002; 7],
        nested: 1_000_002,
        last: 1_000_002,
        fault: Some(NmiFault::Registers),
        abandoned: 2,
    };
    use core::fmt::Write as _;
    let mut line = fos_frame_x86_64::markers::MarkerBuf::new();
    let attempt = "a".repeat(64);
    writeln!(
        line,
        "FOS_TRAP:nmi arch=x86_64 attempt={attempt} ranges=fail {widest}"
    )
    .unwrap();
    assert!(line.as_str().len() <= 384 - 32, "{}", line.as_str().len());
}

#[test]
fn fos_n1sn_pauses_reach_both_a_window_and_a_whole_round() {
    for seed in [0, 1, 2, 0x9E37_79B9, u32::MAX] {
        let turns =
            |mut pauses: Pauses| -> Vec<u32> { (0..4000).map(|_| pauses.turns()).collect() };
        let all = turns(Pauses::new(seed));
        assert_eq!(all, turns(Pauses::new(seed)));
        assert!(all.iter().all(|&turns| turns < Pauses::LIMIT));
        let short = all.iter().filter(|&&turns| turns < 16).count();
        let long = all.iter().filter(|&&turns| turns >= 1024).count();
        assert!(
            short > 1000 && long > 200,
            "{seed:#x}: {short} short, {long} long"
        );
    }
}

/// `fos-10ij`: the frames that the boot probe hands to `IRETQ` are broken by
/// the manual's rules, with the error code the probe expects, and the check
/// refuses each before it could get there.
#[test]
fn fos_10ij_x86_broken_returns_break_a_rule_of_iretq_and_never_pass_the_check() {
    use fos_frame_api::trap::X86UserContext;
    let gdt = user::gdt(0x1000);
    // Intel SDM volume 2, IRET, a 64-bit return from ring 0: the error code of
    // the `#GP`, or none if the program gets the processor.
    let iretq = |rip: u64, cs: u16, ss: u16| {
        let fits = |selector: u16, code: u64| {
            let entry = gdt.get(usize::from(selector >> 3)).copied().unwrap_or(0);
            let field = |bit: u32, mask: u64| entry >> bit & mask;
            // Present, not a system segment, code or writable data, and as
            // privileged as the selector asks.
            (field(47, 1), field(44, 1), field(43, 1)) == (1, 1, code)
                && (code == 1 || field(41, 1) == 1)
                && field(45, 3) == u64::from(selector & 3)
        };
        let name = |selector: u16| Some(u32::from(selector & !3));
        if cs & !3 == 0 || !fits(cs, 1) {
            name(cs)
        } else if ss & 3 != cs & 3 || ss & !3 == 0 || !fits(ss, 0) {
            name(ss)
        } else {
            (rip >= 1 << 47).then_some(0)
        }
    };
    assert_eq!(iretq(0x40_0000, user::USER_CODE, user::USER_DATA), None);
    for (rip, cs, ss, error) in user::BROKEN_RETURNS {
        assert_eq!(iretq(rip, cs, ss), Some(error), "{rip:#x} {cs:#x} {ss:#x}");
        let context = X86UserContext {
            rip,
            rcx: rip,
            rsp: 0x40_0000,
            rflags: user::USER_RFLAGS,
            cs,
            ss,
            fs_base: 0,
            gs_base: 0,
            modified_by_kernel: true,
            gprs: [0; 16],
        };
        assert!(context.validate(AddrWidth::Bits48).is_err(), "{context:x?}");
        // No fault of a program's own looks like it, nor a call or a turn's end.
        let refused = user::refused_return(13, error);
        assert_ne!(refused, user::fault_syndrome(13, error));
        assert!(![user::SYSCALL_SYNDROME, user::TICK_SYNDROME].contains(&refused));
    }
}

/// `fos-91zi`: what the guest's stray call is taken for. Without a call, or
/// with one from somewhere else, the line does not pass.
#[test]
fn fos_91zi_x86_call_from_a_program_page_needs_the_gateway_there() {
    use fos_frame_api::trap::LoadedImage;
    let page = user::TaskState::PAGE;
    let after = page + 0x542;
    let image = LoadedImage::stray(page, after - 2);
    let (plan, regs) = user::loaded_start(&image).unwrap();
    assert_eq!((plan.pc, plan.flags), (after - 2, user::USER_RFLAGS));
    let made = UserTrap {
        pc: after,
        sp: plan.sp,
        status: plan.flags,
        syndrome: user::SYSCALL_SYNDROME,
        regs,
        ..UserTrap::default()
    };
    let refused = "strays=4086 refused=4086 stubs=12 called=0 first=stub:0 fail";
    for (trap, want) in [
        (
            made,
            "strays=4086 refused=4086 stubs=12 called=12 first=none ok",
        ),
        (
            UserTrap {
                syndrome: user::fault_syndrome(6, 0),
                ..made
            },
            refused,
        ),
        (
            UserTrap {
                status: made.status | 0x100,
                ..made
            },
            refused,
        ),
        // One slot further on, where two slots without a call have one.
        (
            UserTrap {
                pc: after + 16,
                ..made
            },
            "strays=4086 refused=4084 stubs=12 called=0 first=stray:121 fail",
        ),
    ] {
        assert_eq!(user::stray_calls(&image, &trap, after).to_string(), want);
    }
}

/// The guard pages below the stacks of kernel threads leave the map, and nothing
/// else does. The stacks may reach into blocks that nobody has split yet.
#[test]
fn fos_gmu0o_3_2_guards_of_thread_stacks_leave_the_map() {
    const STACK: u64 = 5 * PAGE_SIZE_4K;
    let (mut tables, root) = early_tables();
    let image = image();
    // The third of six stacks lies across the end of the block.
    let first = 0x0640_0000 - 2 * STACK - PAGE_SIZE_4K;
    for n in 0..6 {
        let guard = first + n * STACK;
        assert!(tables.maps_boot_data(root, guard, STACK), "{n}");
        assert_eq!(tables.unmap_guard(root, guard), Ok(()), "{n}");
        assert!(!tables.maps_boot_data(root, guard, 1), "{n}");
        assert!(!tables.maps_boot_data(root, guard + 4095, 1), "{n}");
        assert!(tables.maps_boot_data(root, guard - 4096, 4096), "{n}");
        assert!(
            tables.maps_boot_data(root, guard + 4096, STACK - 4096),
            "{n}"
        );
    }
    assert!(tables.maps_boot_info(root, image.info));
    let leaves = tables.pts.iter().flat_map(|table| &table.entries);
    assert!(leaves.clone().all(|&leaf| validate_leaf_pte(leaf).is_ok()));

    let before = snapshot(&tables);
    for (page, what) in [
        (first, "a guard already"),
        (image.program, "text"),
        (image.info, "the handoff"),
        (first + 1, "no page"),
        (3 << 30, "a device"),
        (u64::MAX - 4095, "past everything"),
    ] {
        assert!(tables.unmap_guard(root, page).is_err(), "{what}");
        assert!(snapshot(&tables) == before, "{what}");
    }
    assert!(tables.unmap_guard(root + 4096, first + 4096).is_err());
    // Two blocks are split, two leaf tables are left. A block with a device in
    // it does not get one.
    let device = 0x2000_0000;
    assert_eq!(tables.map_uncached_page(root, device), Ok(()));
    let before = snapshot(&tables);
    for page in [device, device + PAGE_SIZE_4K] {
        assert!(tables.unmap_guard(root, page).is_err());
        assert!(snapshot(&tables) == before);
    }
    assert_eq!(tables.unmap_guard(root, 0x0700_0000), Ok(()));
    assert_eq!(tables.unmap_guard(root, 0x0900_0000), Ok(()));
    let before = snapshot(&tables);
    assert!(tables.unmap_guard(root, 0x0B00_0000).is_err());
    assert!(snapshot(&tables) == before);
}

/// Memory for leaf tables, with what somebody else has left in it.
#[repr(C, align(4096))]
struct Leaves([AtomicU64; Self::BLOCKS * 512]);

impl Leaves {
    const BLOCKS: usize = 70;

    const fn used() -> Self {
        Self([const { AtomicU64::new(u64::MAX) }; Self::BLOCKS * 512])
    }
}

/// These blocks as bits.
fn bits(blocks: &[usize]) -> [u64; 2] {
    let mut bits = [0; 2];
    for block in blocks {
        bits[block / 64] |= 1 << (block % 64);
    }
    bits
}

/// `fos-gmu0o.3.3`: each page that an address space can get has an entry of its own in the kernel's
/// tables, so that it can be sealed. Nothing is translated in another way than before.
#[test]
fn fos_gmu0o_3_3_pages_of_the_pool_have_an_entry_each() {
    static LEAVES: [Leaves; 2] = [const { Leaves::used() }; 2];
    let [first, second] = LEAVES.each_ref().map(|leaves| &leaves.0[..]);
    // What each page of the first GiB is, in blocks of either size.
    let pages = |t: &EarlyPageTables, root| {
        let (leaves, out) = walk(t, root, root);
        assert_eq!(out, []);
        let low = leaves.into_iter().filter(|leaf| leaf.at < 1 << 30);
        let pages = low.flat_map(|leaf| {
            (0..leaf.bytes).step_by(4096).map(move |more| Reached {
                at: leaf.at + more,
                frame: leaf.frame + more,
                bytes: 4096,
                ..leaf
            })
        });
        pages.collect::<Vec<_>>()
    };
    // As the boot leaves them: a program of the image, guards in its block and in the next one.
    let image = image();
    let boot = || {
        let (mut tables, root) = early_tables();
        assert_eq!(tables.install_user_image(root, image), Ok(()));
        for guard in [0x063F_0000, 0x0640_0000] {
            assert_eq!(tables.unmap_guard(root, guard), Ok(()));
        }
        (tables, root)
    };
    let (mut whole, root) = boot();
    let (mut tables, _) = boot();
    let blocks = bits(&[1, 2, 49, 50, 64, 69]);
    assert!(tables.leaves_of(root, &blocks).is_none());
    assert_eq!(tables.split_blocks(root, 0, first, &blocks), Ok(()));
    assert!(pages(&tables, root) == pages(&whole, root));
    // Every other block is as large as before.
    for (block, entry) in tables.pds[0].entries.iter().enumerate() {
        let is_split = block < 128 && blocks[block / 64] >> (block % 64) & 1 != 0;
        assert_eq!(entry & PTE_HUGE == 0, is_split, "{block}");
    }
    // The tables of the bundle that the blocks had are empty, and so is each that nobody uses.
    assert!(tables.pts.iter().all(|table| table.entries == [0; 512]));
    for (block, table) in first.as_chunks::<512>().0.iter().enumerate() {
        let is_used = blocks[block / 64] >> (block % 64) & 1 != 0;
        let is_empty = table.iter().all(|leaf| leaf.load(Ordering::Relaxed) == 0);
        assert_eq!(is_empty, !is_used, "{block}");
    }
    assert!(tables.maps_boot_info(root, image.info) && tables.maps_user_image(root, image));
    assert!(tables.maps_boot_data(root, 1 << 21, 2 << 21));
    assert!(core::ptr::eq(
        tables.leaves_of(root, &blocks).unwrap(),
        first
    ));
    for other in [51, 0, 71, 127] {
        let more = bits(&[1, other]);
        assert!(tables.leaves_of(root, &more).is_none(), "{other}");
    }
    assert!(tables.leaves_of(root + 4096, &blocks).is_none());

    // What the CPU notes in the entries says nothing about where they lead. One page can be sealed.
    let page = 64 * 512 + 7;
    let at = page as u64 * 4096;
    first[page].fetch_or(PTE_ACCESSED | PTE_DIRTY, Ordering::Relaxed);
    tables.pds[0].entries[64] |= PTE_ACCESSED;
    assert!(tables.leaves_of(root, &blocks).is_some());
    assert!(tables.maps_boot_data(root, 64 << 21, 1 << 21));
    first[page].fetch_and(!PTE_WRITABLE, Ordering::Relaxed);
    let sealed = pages(&tables, root).into_iter();
    let news = sealed
        .zip(pages(&whole, root))
        .filter(|(new, old)| new != old);
    let news: Vec<_> = news.collect();
    assert_eq!(news.len(), 1);
    assert!(news[0].0.at == at && !news[0].0.write && news[0].1.write);
    assert!(!tables.maps_boot_data(root, at, 4096));
    assert!(tables.maps_boot_data(root, at - 4096, 4096));
    assert!(tables.maps_boot_data(root, at + 4096, 4096));
    first[page].fetch_or(PTE_WRITABLE, Ordering::Relaxed);

    // The program of the image goes, with the same result.
    for tables in [&mut whole, &mut tables] {
        assert_eq!(tables.retire_user_image(root, image), Ok(()));
        assert!(!tables.maps_user_image(root, image));
    }
    assert!(pages(&tables, root) == pages(&whole, root));
    assert!(pages(&tables, root).iter().all(|leaf| !leaf.user));

    // What the pool cannot name, a device, a table that begins inside a page, and a second time.
    let refused = |root, base, leaves, device| {
        let (mut tables, _) = boot();
        if device {
            assert_eq!(tables.map_uncached_page(0x000F_F000, 64 << 21), Ok(()));
        }
        assert!(tables.split_blocks(root, base, leaves, &blocks).is_err());
    };
    refused(root + 4096, 0, second, false);
    refused(root, 1 << 30, second, false);
    refused(root, 0, &second[1..], false);
    refused(root, 0, second, true);
    assert!(tables.split_blocks(root, 0, second, &blocks).is_err());
}
