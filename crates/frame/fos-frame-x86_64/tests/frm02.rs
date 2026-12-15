//! Host & Miri unit/contract tests for `FRM.02` (`fos-frame-x86_64`, `fos-2u1kb`).
//! Strictly `#![forbid(unsafe_code)]` — verifies all safe x86_64 contracts before QEMU execution.
#![forbid(unsafe_code)]

use fos_frame_x86_64::cpuid::{MissingFeature, RawCpuid, X86Features};
use fos_frame_x86_64::entropy::{EntropyError, condition_boot_entropy, scrub_transfer_buffer};
use fos_frame_x86_64::idt::{
    FaultFixup, Idt, IdtEntry, VECTOR_BP, VECTOR_DF, VECTOR_MC, VECTOR_NMI, VECTOR_PF,
    lookup_fixup, validate_return_rip,
};
use fos_frame_x86_64::markers::{format_marker, is_valid_attempt};
use fos_frame_x86_64::paging::{
    EarlyPageTables, PAGE_SIZE_4K, PTE_GLOBAL, PTE_NO_EXECUTE, PTE_PRESENT, PTE_USER, PTE_WRITABLE,
    PagingError, is_canonical_48, make_leaf_4k, split_vaddr, validate_leaf_pte,
};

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
    let info = 0x0620_8000;
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            0x0010_5000,
            0x0010_6000,
            text_start,
            text_end,
            [guard_vaddr, 0x0620_a000],
            info,
        )
        .unwrap();
    let (_, _, _, text_idx) = split_vaddr(text_start).unwrap();
    let (_, _, _, guard_idx) = split_vaddr(guard_vaddr).unwrap();
    let (_, _, _, rw_idx) = split_vaddr(rw_vaddr).unwrap();
    assert_eq!(tables.pt_a.entries[guard_idx] & PTE_PRESENT, 0);
    assert_eq!(validate_leaf_pte(tables.pt_a.entries[text_idx]), Ok(()));
    assert_eq!(tables.pt_a.entries[text_idx] & PTE_WRITABLE, 0);
    assert_eq!(tables.pt_a.entries[text_idx] & PTE_NO_EXECUTE, 0);
    assert_eq!(validate_leaf_pte(tables.pt_a.entries[rw_idx]), Ok(()));
    assert_ne!(tables.pt_a.entries[rw_idx] & PTE_NO_EXECUTE, 0);
    let root = 0x000f_f000;
    let idx = split_vaddr(info).unwrap().3;
    assert!(tables.maps_boot_info(root, info));
    assert!(!tables.maps_boot_data(root, info - 1, 2));
    assert!(tables.maps_boot_data(root, info - 1, 1));
    assert!(tables.maps_boot_data(root, info + PAGE_SIZE_4K, 1));
    assert!(!tables.maps_boot_data(root, 0x0620_9fff, 2));
    assert_eq!(tables.pt_a.entries[10], 0);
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
    let original = tables.pt_a.entries[idx];
    for bit in [
        PTE_PRESENT,
        PTE_NO_EXECUTE,
        PTE_WRITABLE,
        PTE_USER,
        PTE_GLOBAL,
        PAGE_SIZE_4K,
    ] {
        tables.pt_a.entries[idx] = original ^ bit;
        assert!(!tables.maps_boot_info(root, info));
    }
    tables.pt_a.entries[idx] = original;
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
    tables.pt_a.entries[rw_idx] ^= 4096;
    assert!(!tables.maps_boot_data(root, rw_vaddr, 1));
    tables.pdpt.entries[1] = 0;
    assert!(!tables.maps_boot_data(root, 0x3fff_ffff, 2));

    // 2 MiB boundary straddle (`.text` in window N, `guard` in window N+1) MUST succeed!
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            0x0010_5000,
            0x0010_6000,
            0x061F_E000,
            0x0620_2000,
            [0x0620_5000, 0x061f_c000],
            0x0620_6000,
        )
        .unwrap();
    assert!(tables.maps_boot_data(root, 0x061f_d000, 4096));
    assert_eq!(tables.pt_b.entries[508], 0);
    assert!(!tables.maps_boot_data(root, 0x061f_d000, 4097));
    assert!(tables.maps_boot_info(root, 0x0620_6000));
    for bad in [guard_vaddr, 0x0620_a000, 3 << 30, u64::MAX, text_start] {
        assert!(
            tables
                .build_identity_4g(
                    0x0010_0000,
                    [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
                    0x0010_5000,
                    0x0010_6000,
                    text_start,
                    text_end,
                    [guard_vaddr, 0x0620_a000],
                    bad,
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
                    0x0010_5000,
                    0x0010_6000,
                    text_start,
                    text_end,
                    [guard_vaddr, second],
                    info,
                )
                .is_err()
        );
    }
    // Overlapping `.text` and `guard_vaddr` MUST fail closed!
    assert_eq!(
        tables.build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            0x0010_5000,
            0x0010_6000,
            0x0620_1000,
            0x0620_6000,
            [0x0620_5000, 0x0620_a000],
            0x0620_7000,
        ),
        Err(PagingError::WritableAndExecutable)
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
}
