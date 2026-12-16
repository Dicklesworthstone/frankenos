//! Host & Miri unit/contract tests for `FRM.02` (`fos-frame-x86_64`, `fos-2u1kb`).
//! Strictly `#![forbid(unsafe_code)]` — verifies all safe x86_64 contracts before QEMU execution.
#![forbid(unsafe_code)]

use fos_frame_api::trap::{
    AddrWidth, HANDLE_CLOSE_OFFSET, THREAD_EXIT_OFFSET, THREAD_YIELD_OFFSET, UserReturnPlan,
    UserStop,
};
use fos_frame_x86_64::cpuid::{MissingFeature, RawCpuid, X86Features};
use fos_frame_x86_64::entropy::{EntropyError, condition_boot_entropy, scrub_transfer_buffer};
use fos_frame_x86_64::idt::{
    FaultFixup, Idt, IdtEntry, VECTOR_BP, VECTOR_DF, VECTOR_MC, VECTOR_NMI, VECTOR_PF,
    lookup_fixup, validate_return_rip,
};
use fos_frame_x86_64::markers::{format_marker, is_valid_attempt};
use fos_frame_x86_64::paging::{
    EarlyPageTables, PAGE_SIZE_4K, PTE_ACCESSED, PTE_DIRTY, PTE_GLOBAL, PTE_NO_EXECUTE,
    PTE_PRESENT, PTE_USER, PTE_WRITABLE, PageTable, PagingError, is_canonical_48, make_leaf_4k,
    split_vaddr, validate_leaf_pte,
};
use fos_frame_x86_64::user::{self, EntryPlan, Tss, UserImage, UserStep, UserTrap};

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
    let info = 0x0621_0000;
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
    for i in 0..4 {
        let addr = info + i * PAGE_SIZE_4K;
        assert!(!tables.maps_boot_data(root, addr, 1));
        let slot = split_vaddr(addr).unwrap().3;
        assert_eq!(
            tables.pt_a.entries[slot],
            addr | PTE_PRESENT | PTE_NO_EXECUTE
        );
        for bit in [PTE_WRITABLE, PTE_USER, PTE_NO_EXECUTE, PAGE_SIZE_4K] {
            tables.pt_a.entries[slot] ^= bit;
            assert!(!tables.maps_boot_info(root, info));
            tables.pt_a.entries[slot] ^= bit;
        }
    }
    assert!(tables.maps_boot_data(root, info + 4 * PAGE_SIZE_4K, 1));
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
    // The handoff alone forces a second split. A huge RW leaf must not
    // survive under the final two pages.
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            0x0010_5000,
            0x0010_6000,
            text_start,
            text_end,
            [guard_vaddr, 0x0620_a000],
            0x063f_e000,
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
}

/// The live layout of the existing paging test: text 0x0620_1000..0x0620_4000,
/// guards at 0x0620_5000 and 0x0620_a000, BootInfo at 0x0621_0000.
fn early_tables() -> (EarlyPageTables, u64) {
    let mut tables = EarlyPageTables::empty();
    tables
        .build_identity_4g(
            0x0010_0000,
            [0x0010_1000, 0x0010_2000, 0x0010_3000, 0x0010_4000],
            0x0010_5000,
            0x0010_6000,
            0x0620_1000,
            0x0620_4000,
            [0x0620_5000, 0x0620_a000],
            0x0621_0000,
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

#[test]
fn fos_10ij_x86_user_leaves_convert_in_place_and_recheck_exactly() {
    let (mut tables, root) = early_tables();
    let image = image();
    let bare = UserImage {
        boot_file: false,
        ..image
    };
    let leaf = |t: &EarlyPageTables, addr: u64| t.pt_a.entries[split_vaddr(addr).unwrap().3];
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
    tables.pt_a.entries[idx] |= PTE_ACCESSED | PTE_DIRTY;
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
        tables.pt_a.entries[idx] ^= bit;
        assert!(!tables.maps_user_image(root, image), "{addr:#x} ^ {bit:#x}");
        tables.pt_a.entries[idx] ^= bit;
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
            value: image.info
        })
    );
    assert_eq!(
        image.plan(launch),
        Some(EntryPlan {
            transfer: iretq,
            pc: image.program + 8,
            sp: top,
            value: handle
        })
    );
    assert_eq!(
        image.plan(UserStep::AfterYield { handle }),
        Some(EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: image.gateway + THREAD_YIELD_OFFSET + 2,
            sp: top - 16,
            value: 0
        })
    );
    let copy = 2u64 << 32;
    assert_eq!(
        image.plan(UserStep::AfterDuplicate { handle: copy }),
        Some(EntryPlan {
            transfer: UserReturnPlan::Sysret,
            pc: image.gateway + 32 + 2,
            sp: top - 16,
            value: copy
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
            value: replacement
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
    };
    let start = UserTrap {
        pc: image.gateway + THREAD_YIELD_OFFSET + 2,
        sp: top - 16,
        status: 0x206,
        syndrome: user::SYSCALL_SYNDROME,
        far: 0,
        value: 42,
        mask: 0,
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
    // SYSCALL: CS = STAR[47:32], SS = +8. SYSRET: CS = STAR[63:48] + 16, SS = +8, RPL 3.
    let syscall_cs = (user::STAR >> 32) & 0xffff;
    let sysret_base = user::STAR >> 48;
    assert_eq!(
        (syscall_cs, syscall_cs + 8),
        (u64::from(user::KERNEL_CODE), u64::from(user::KERNEL_DATA))
    );
    assert_eq!((sysret_base + 16) | 3, u64::from(user::USER_CODE));
    assert_eq!((sysret_base + 8) | 3, u64::from(user::USER_DATA));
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
        [&t.pml4, &t.pdpt, &t.pt_a, &t.pt_b, &t.hi_pdpt, &t.hi_pd]
            .into_iter()
            .chain(&t.pds)
            .flat_map(|table| table.entries)
            .collect::<Vec<_>>()
    };
    all(a) == all(b)
}

fn copy_tables(tables: &EarlyPageTables) -> EarlyPageTables {
    let mut copy = EarlyPageTables::empty();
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
        (root + 0x8000) | PTE_PRESENT | PTE_WRITABLE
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
    use fos_frame_pci::{Arp, VIRTIO_BLK, VIRTIO_NET};
    use fos_frame_pci::{Bar, ClaimError, Ecam, Function};
    use fos_frame_x86_64::ecam::{ScanError, arp_line, claim, claim_line, nic_line};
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
}
