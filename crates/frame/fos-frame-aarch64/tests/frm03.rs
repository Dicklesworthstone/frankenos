//! Host & Miri unit/contract tests for `FRM.03` (`fos-frame-aarch64`, `fos-whf6d`).
//! Strictly `#![forbid(unsafe_code)]` — verifies all safe aarch64 contracts before QEMU execution.
#![forbid(unsafe_code)]

use fos_frame_aarch64::discovery::{
    DiscoveryError, DiscoverySource, FDT_MAGIC, PlatformResources, apply_acpi_table, discover_acpi,
    discover_dtb, parse_acpi_rsdp, parse_dtb, table_range_allowed,
};
use fos_frame_aarch64::entropy::{EntropyError, condition_boot_entropy};
use fos_frame_aarch64::features::{
    ArmFeatures, GRANULE_4K, GRANULE_16K, MissingArmFeature, RawArmIds,
};
use fos_frame_aarch64::markers::format_marker;
use fos_frame_aarch64::mmu::{
    DESC_AP_RO_EL1, DESC_AP_RW_EL1, DESC_AP_USER, DESC_PXN, DESC_UXN, DESC_VALID, EarlyArmTables,
    MmuError, PAGE_SIZE_1G, PAGE_SIZE_4K, TCR_VALUE_4K_39BIT, make_el1_page_4k, validate_el1_leaf,
};
use fos_frame_aarch64::vectors::{
    ArmFaultFixup, EC_BRK64, EC_DATA_ABORT_SAME_EL, ExceptionClass, decode_esr_el1,
    is_translation_fault, is_valid_vbar_el1, lookup_fixup,
};

fn armv81_max_ids() -> RawArmIds {
    RawArmIds {
        current_el_raw: 1 << 2,                      // EL1
        id_aa64mmfr0_el1: (0x1 << 20) | 0x2,         // 4K (TGran4=0) + 16K + 40-bit PA
        id_aa64mmfr1_el1: 0x2 << 20,                 // PAN supported
        id_aa64isar0_el1: (0x2 << 20) | (0x1 << 60), // LSE + RNDR
        id_aa64pfr0_el1: 0x1 << 24,                  // GICv3 sysregs
    }
}

fn finalize_acpi_checksum(table: &mut [u8]) {
    table[9] = 0;
    let sum: u8 = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    table[9] = 0u8.wrapping_sub(sum);
}

fn build_synthetic_dtb() -> Vec<u8> {
    let mut strings = Vec::new();
    let add_str = |buf: &mut Vec<u8>, s: &[u8]| -> u32 {
        let off = buf.len() as u32;
        buf.extend_from_slice(s);
        buf.push(0);
        off
    };
    let s_compat = add_str(&mut strings, b"compatible");
    let s_reg = add_str(&mut strings, b"reg");
    let s_irqs = add_str(&mut strings, b"interrupts");
    let s_method = add_str(&mut strings, b"method");

    let mut st = Vec::new();
    let push_u32 = |buf: &mut Vec<u8>, v: u32| buf.extend_from_slice(&v.to_be_bytes());
    let begin_node = |buf: &mut Vec<u8>, name: &[u8]| {
        push_u32(buf, 1);
        buf.extend_from_slice(name);
        buf.push(0);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    };
    let add_prop = |buf: &mut Vec<u8>, name_off: u32, val: &[u8]| {
        push_u32(buf, 3);
        push_u32(buf, val.len() as u32);
        push_u32(buf, name_off);
        buf.extend_from_slice(val);
        while !buf.len().is_multiple_of(4) {
            buf.push(0);
        }
    };
    let end_node = |buf: &mut Vec<u8>| push_u32(buf, 2);

    begin_node(&mut st, b"");
    // PL011
    begin_node(&mut st, b"pl011@9000000");
    add_prop(&mut st, s_compat, b"arm,pl011\0arm,primecell\0");
    let mut reg_uart = Vec::new();
    reg_uart.extend_from_slice(&0x0900_0000u64.to_be_bytes());
    reg_uart.extend_from_slice(&0x1000u64.to_be_bytes());
    add_prop(&mut st, s_reg, &reg_uart);
    end_node(&mut st);

    // GICv3
    begin_node(&mut st, b"intc@8000000");
    add_prop(&mut st, s_compat, b"arm,gic-v3\0");
    let mut reg_gic = Vec::new();
    reg_gic.extend_from_slice(&0x0800_0000u64.to_be_bytes());
    reg_gic.extend_from_slice(&0x10000u64.to_be_bytes());
    reg_gic.extend_from_slice(&0x080A_0000u64.to_be_bytes());
    reg_gic.extend_from_slice(&0xF6_0000u64.to_be_bytes());
    add_prop(&mut st, s_reg, &reg_gic);
    end_node(&mut st);

    // Arch timer (2nd triple: PPI=1, nr=14 -> 16+14=30)
    begin_node(&mut st, b"timer");
    add_prop(&mut st, s_compat, b"arm,armv8-timer\0");
    let mut irqs = Vec::new();
    for v in [1u32, 13, 0xF04, 1, 14, 0xF04] {
        irqs.extend_from_slice(&v.to_be_bytes());
    }
    add_prop(&mut st, s_irqs, &irqs);
    end_node(&mut st);

    // PSCI
    begin_node(&mut st, b"psci");
    add_prop(&mut st, s_compat, b"arm,psci-1.0\0arm,psci-0.2\0");
    add_prop(&mut st, s_method, b"hvc\0");
    end_node(&mut st);

    end_node(&mut st);
    push_u32(&mut st, 9); // FDT_END

    let off_struct = 40u32;
    let off_strings = off_struct + st.len() as u32;
    let totalsize = off_strings + strings.len() as u32;
    let mut dtb = Vec::with_capacity(totalsize as usize);
    for word in [
        FDT_MAGIC,
        totalsize,
        off_struct,
        off_strings,
        40,
        17,
        16,
        0,
        strings.len() as u32,
        st.len() as u32,
    ] {
        dtb.extend_from_slice(&word.to_be_bytes());
    }
    dtb.extend_from_slice(&st);
    dtb.extend_from_slice(&strings);
    dtb
}

#[test]
fn fos_typ_arm_features_refuse_armv80_lacking_pan_or_lse_or_bad_granule() {
    let f = ArmFeatures::from_raw(armv81_max_ids());
    assert_eq!(f.check_required(GRANULE_4K), Ok(()));
    assert_eq!(f.check_required(GRANULE_16K), Ok(()));
    assert_eq!(
        f.check_required(65536),
        Err(MissingArmFeature::UnsupportedGranule)
    );

    // Armv8.0 profile (cortex-a53): PAN=0 -> MUST fail closed!
    let mut v80 = armv81_max_ids();
    v80.id_aa64mmfr1_el1 = 0;
    assert_eq!(
        ArmFeatures::from_raw(v80).check_required(GRANULE_4K),
        Err(MissingArmFeature::Pan)
    );

    // Missing LSE -> MUST fail closed!
    let mut no_lse = armv81_max_ids();
    no_lse.id_aa64isar0_el1 = 0;
    assert_eq!(
        ArmFeatures::from_raw(no_lse).check_required(GRANULE_4K),
        Err(MissingArmFeature::Lse)
    );

    // Unsupported 16 KiB granule on CPU with TGran16 = 0 -> MUST fail closed!
    let mut no_16k = armv81_max_ids();
    no_16k.id_aa64mmfr0_el1 &= !(0xF << 20);
    assert_eq!(
        ArmFeatures::from_raw(no_16k).check_required(GRANULE_16K),
        Err(MissingArmFeature::UnsupportedGranule)
    );
}

#[test]
fn fos_typ_acpi_and_dtb_discovery_agree_on_qemu_virt_essentials() {
    // 1. Parse synthetic DTB.
    let dtb = build_synthetic_dtb();
    let dtb_res = parse_dtb(&dtb).unwrap();
    assert_eq!(dtb_res.pl011_base, 0x0900_0000);
    assert_eq!(dtb_res.gic_version, 3);
    assert_eq!(dtb_res.gicd_base, 0x0800_0000);
    assert_eq!(dtb_res.gicr_base, 0x080A_0000);
    assert_eq!(dtb_res.timer_ppi, 30);
    assert!(dtb_res.psci_hvc);
    for (base, span, minimum) in [
        (0x0900_0000_u64, 0x1000_u64, 0x1000_u64),
        (0x0800_0000, 0x1_0000, 0x1000),
        (0x080A_0000, 0xF6_0000, 0x2_0000),
    ] {
        let size = dtb
            .windows(16)
            .position(|s| s[..8] == base.to_be_bytes() && s[8..] == span.to_be_bytes())
            .unwrap()
            + 8;
        for invalid in [minimum - 1, u64::MAX] {
            let mut short = dtb.clone();
            short[size..size + 8].copy_from_slice(&invalid.to_be_bytes());
            assert!(!parse_dtb(&short).unwrap().supports_early_mmio());
        }
    }
    let timer = dtb
        .windows(12)
        .position(|s| s == [0, 0, 0, 1, 0, 0, 0, 14, 0, 0, 15, 4])
        .unwrap();
    for (offset, value) in [(0, 0_u32), (4, 16), (4, u32::MAX)] {
        let mut invalid = dtb.clone();
        invalid[timer + offset..timer + offset + 4].copy_from_slice(&value.to_be_bytes());
        assert_eq!(
            parse_dtb(&invalid),
            Err(DiscoveryError::MissingEssentialResource)
        );
    }
    let mut absent = dtb.clone();
    let prop = dtb.windows(10).position(|s| s == b"interrupts").unwrap();
    absent[prop] = b'x';
    assert_eq!(
        parse_dtb(&absent),
        Err(DiscoveryError::MissingEssentialResource)
    );

    // Bad DTB magic rejected cleanly.
    let mut bad_dtb = dtb.clone();
    bad_dtb[0] = 0;
    assert_eq!(parse_dtb(&bad_dtb), Err(DiscoveryError::BadMagic));

    // 2. Build matching ACPI RSDP, SPCR, MADT, GTDT, and FADT and verify equivalence!
    let mut rsdp = [0u8; 36];
    rsdp[0..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&0x4100_0000u64.to_le_bytes());
    let sum20: u8 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[8] = 0u8.wrapping_sub(sum20);
    let sum36: u8 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[32] = 0u8.wrapping_sub(sum36);
    assert_eq!(parse_acpi_rsdp(&rsdp), Ok(0x4100_0000));

    let mut acpi_res = PlatformResources::default();

    let mut spcr = vec![0u8; 80];
    spcr[0..4].copy_from_slice(b"SPCR");
    spcr[4..8].copy_from_slice(&80u32.to_le_bytes());
    spcr[36] = 3; // ARM PL011
    spcr[44..52].copy_from_slice(&0x0900_0000u64.to_le_bytes());
    finalize_acpi_checksum(&mut spcr);
    apply_acpi_table(&spcr, &mut acpi_res).unwrap();
    assert_eq!(acpi_res.spcr_interface_type, 3);
    for index in [36, 40] {
        let mut wrong = spcr.clone();
        wrong[index] = 1;
        finalize_acpi_checksum(&mut wrong);
        assert_eq!(
            apply_acpi_table(&wrong, &mut PlatformResources::default()),
            Err(DiscoveryError::UnsupportedStructure)
        );
    }

    let mut madt = vec![0u8; 44 + 24 + 16 + 16 + 16];
    let madt_len = madt.len() as u32;
    madt[0..4].copy_from_slice(b"APIC");
    madt[4..8].copy_from_slice(&madt_len.to_le_bytes());
    // GICD entry (type 0x0C, len 24)
    madt[44] = 0x0C;
    madt[45] = 24;
    madt[44 + 8..44 + 16].copy_from_slice(&0x0800_0000u64.to_le_bytes());
    madt[44 + 20] = 3;
    // GICR entry (type 0x0E, len 16)
    madt[68] = 0x0E;
    madt[69] = 16;
    madt[68 + 4..68 + 12].copy_from_slice(&0x080A_0000u64.to_le_bytes());
    madt[68 + 12..68 + 16].copy_from_slice(&0xF6_0000_u32.to_le_bytes());
    // GIC ITS entry (type 0x0F, len 16, QEMU virt)
    madt[84] = 0x0F;
    madt[85] = 16;
    madt[84 + 8..84 + 16].copy_from_slice(&0x0808_0000u64.to_le_bytes());
    // GIC MSI Frame entry (type 0x0D, len 16, Apple VF GICv2m)
    madt[100] = 0x0D;
    madt[101] = 16;
    madt[100 + 8..100 + 16].copy_from_slice(&0x1FFF_0000u64.to_le_bytes());
    finalize_acpi_checksum(&mut madt);
    apply_acpi_table(&madt, &mut acpi_res).unwrap();
    let mut short = madt.clone();
    short[80..84].copy_from_slice(&0x1_ffff_u32.to_le_bytes());
    finalize_acpi_checksum(&mut short);
    assert_eq!(
        apply_acpi_table(&short, &mut PlatformResources::default()),
        Err(DiscoveryError::MissingEssentialResource)
    );
    assert_eq!(acpi_res.gic_its_base, 0x0808_0000);
    assert_eq!(acpi_res.gic_msi_frame_base, 0x1FFF_0000);

    let mut mcfg = vec![0u8; 60];
    mcfg[0..4].copy_from_slice(b"MCFG");
    mcfg[4..8].copy_from_slice(&60u32.to_le_bytes());
    let ecam_base = 0x40_1000_0000u64;
    mcfg[44..52].copy_from_slice(&ecam_base.to_le_bytes());
    mcfg[55] = 255;
    finalize_acpi_checksum(&mut mcfg);
    apply_acpi_table(&mcfg, &mut acpi_res).unwrap();
    assert_eq!(
        acpi_res.ecam[0],
        Some(fos_frame_pci::Ecam {
            base: ecam_base,
            segment: 0,
            start_bus: 0,
            end_bus: 255,
        })
    );
    assert!(acpi_res.ecam[1..].iter().all(Option::is_none));
    let unchanged = acpi_res;
    assert_eq!(
        apply_acpi_table(&mcfg, &mut acpi_res),
        Err(DiscoveryError::UnsupportedStructure)
    );
    assert_eq!(acpi_res, unchanged);
    // The firmware base names bus zero even if this segment only exposes
    // buses 16 through 31. Check both ends against physical addresses.
    let mut partial = mcfg.clone();
    partial[54..56].copy_from_slice(&[16, 31]);
    finalize_acpi_checksum(&mut partial);
    let mut ranges = PlatformResources::default();
    apply_acpi_table(&partial, &mut ranges).unwrap();
    let window = ranges.ecam[0].unwrap();
    for (bus, device, function, offset, address) in [
        (16, 0, 0, 0, 0x40_1100_0000),
        (31, 31, 7, 0xffc, 0x40_11ff_fffc),
    ] {
        let at = fos_frame_pci::Function {
            bus,
            device,
            function,
        };
        assert_eq!(window.address(at, offset), Some(address));
    }
    // The length alone fits but adding the starting bus would wrap.
    partial[44..52].copy_from_slice(&0xffff_ffff_fe00_0000_u64.to_le_bytes());
    finalize_acpi_checksum(&mut partial);
    assert_eq!(
        apply_acpi_table(&partial, &mut PlatformResources::default()),
        Err(DiscoveryError::UnsupportedStructure)
    );
    // Valid checksums cannot rescue missing, malformed or ambiguous allocations.
    for len in [44, 59, 60, 76] {
        let mut bad = mcfg.clone();
        bad.resize(len, 0);
        bad[4..8].copy_from_slice(&(len as u32).to_le_bytes());
        if len == 60 {
            bad[44..52].fill(0);
        } else if len == 76 {
            bad[60..68].copy_from_slice(&(ecam_base + (1 << 28)).to_le_bytes());
        }
        finalize_acpi_checksum(&mut bad);
        let mut resources = PlatformResources::default();
        assert_eq!(
            apply_acpi_table(&bad, &mut resources),
            Err(DiscoveryError::UnsupportedStructure)
        );
        assert_eq!(resources, PlatformResources::default());
        if len == 76 {
            bad[68] = 1; // adjacent window in a different segment is legal
            finalize_acpi_checksum(&mut bad);
            apply_acpi_table(&bad, &mut resources).unwrap();
            assert_eq!(resources.ecam[1].unwrap().segment, 1);
            bad[60..68].copy_from_slice(&(ecam_base + (255 << 20)).to_le_bytes());
            finalize_acpi_checksum(&mut bad);
            assert_eq!(
                apply_acpi_table(&bad, &mut PlatformResources::default()),
                Err(DiscoveryError::UnsupportedStructure)
            );
        }
    }

    let mut gtdt = vec![0u8; 96];
    gtdt[0..4].copy_from_slice(b"GTDT");
    gtdt[4..8].copy_from_slice(&96u32.to_le_bytes());
    gtdt[48..52].copy_from_slice(&29u32.to_le_bytes()); // Secure EL1 Physical Timer
    gtdt[56..60].copy_from_slice(&30u32.to_le_bytes()); // Non-Secure EL1 Physical Timer (CNTP_*)
    gtdt[64..68].copy_from_slice(&27u32.to_le_bytes()); // Virtual EL1 Timer (CNTV_*)
    finalize_acpi_checksum(&mut gtdt);
    apply_acpi_table(&gtdt, &mut acpi_res).unwrap();
    for invalid in [0_u32, 15, 32, u32::MAX] {
        gtdt[56..60].copy_from_slice(&invalid.to_le_bytes());
        finalize_acpi_checksum(&mut gtdt);
        assert_eq!(
            apply_acpi_table(&gtdt, &mut PlatformResources::default()),
            Err(DiscoveryError::MissingEssentialResource)
        );
    }

    let mut fadt = vec![0u8; 140];
    fadt[0..4].copy_from_slice(b"FACP");
    fadt[4..8].copy_from_slice(&140u32.to_le_bytes());
    fadt[129..131].copy_from_slice(&0x0003u16.to_le_bytes()); // PSCI_COMPLIANT | PSCI_USE_HVC
    finalize_acpi_checksum(&mut fadt);
    apply_acpi_table(&fadt, &mut acpi_res).unwrap();

    // The actual EFI path follows this chain. A valid checksum on the
    // directory never authorizes an out-of-map or truncated child read.
    gtdt[56..60].copy_from_slice(&30u32.to_le_bytes());
    finalize_acpi_checksum(&mut gtdt);
    let mut xsdt = [0u8; 76];
    xsdt[..4].copy_from_slice(b"XSDT");
    xsdt[4..8].copy_from_slice(&76u32.to_le_bytes());
    for (i, addr) in [0x1000_u64, 0x2000, 0x3000, 0x4000, 0x5000]
        .iter()
        .enumerate()
    {
        xsdt[36 + i * 8..44 + i * 8].copy_from_slice(&addr.to_le_bytes());
    }
    finalize_acpi_checksum(&mut xsdt);
    let resolve = |directory: &[u8], timer: &[u8]| {
        discover_acpi(0x6000, |addr, size| {
            let bytes = match addr {
                0x6000 => &rsdp[..],
                0x4100_0000 => directory,
                0x1000 => &spcr,
                0x2000 => &madt,
                0x3000 => &mcfg,
                0x4000 => timer,
                0x5000 => &fadt,
                _ => return None,
            };
            bytes.get(..size)
        })
    };
    assert_eq!(resolve(&xsdt, &gtdt), Ok(acpi_res));
    for short in [35, 36, gtdt.len() - 1] {
        assert_eq!(
            resolve(&xsdt, &gtdt[..short]),
            Err(DiscoveryError::InvalidTableRange)
        );
    }
    for foreign in [0, 0x7000, u64::MAX, 0x2000, 0x3000] {
        let mut bad = xsdt;
        bad[60..68].copy_from_slice(&foreign.to_le_bytes());
        finalize_acpi_checksum(&mut bad);
        let reason = if matches!(foreign, 0x2000 | 0x3000) {
            DiscoveryError::UnsupportedStructure
        } else {
            DiscoveryError::InvalidTableRange
        };
        assert_eq!(resolve(&bad, &gtdt), Err(reason));
    }
    let resolve_tree = |available: usize| {
        discover_dtb(0x8000, |addr, size| {
            (addr == 0x8000 && size <= available).then(|| &dtb[..size])
        })
    };
    assert_eq!(resolve_tree(dtb.len()), Ok(dtb_res));
    assert_eq!(
        resolve_tree(dtb.len() - 1),
        Err(DiscoveryError::InvalidTableRange)
    );

    assert!(acpi_res.agrees_on_essentials(dtb_res));
    assert!(acpi_res.supports_early_mmio());
    assert!(dtb_res.supports_early_mmio());
    // Stride includes padding. The next descriptor is adjacent but cannot
    // supply the last byte of a table owned by the first one.
    let mut map = [0_u8; 96];
    for (idx, record) in map.as_chunks_mut::<48>().0.iter_mut().enumerate() {
        record[0] = 9 + idx as u8;
        record[8..16].copy_from_slice(&(0x1000 + idx as u64 * 4096).to_le_bytes());
        record[24] = 1;
    }
    let acpi = DiscoverySource::Acpi;
    let tree = DiscoverySource::DeviceTree;
    assert!(table_range_allowed(&map, 48, 0x1fdc, 36, acpi));
    assert!(table_range_allowed(&map, 48, 0x2000, 4096, acpi));
    let mut installed = map;
    installed[0] = 4;
    assert!(table_range_allowed(&installed, 48, 0x1000, 4096, tree));
    assert!(!table_range_allowed(&installed, 48, 0x1000, 4096, acpi));
    assert!(!table_range_allowed(&installed, 48, 0x1000, 4097, tree));
    for (addr, len) in [
        (0, 1),
        (0x1000, 0),
        (0xfff, 2),
        (0x1fdc, 37),
        (0x3000, 1),
        (u64::MAX, 1),
    ] {
        assert!(!table_range_allowed(&map, 48, addr, len, acpi));
    }
    for stride in [0, 32, 47, 96 + 8] {
        assert!(!table_range_allowed(&map, stride, 0x1000, 36, acpi));
    }
    for (offset, byte) in [(0, 7), (0, 11), (33, 0x20), (31, 255), (48 + 9, 0x10)] {
        let mut bad = map;
        bad[offset] = byte;
        assert!(!table_range_allowed(&bad, 48, 0x1000, 36, acpi));
        assert!(!table_range_allowed(&bad, 48, 0x1000, 36, tree));
    }
    for bad in [
        PlatformResources {
            psci_hvc: false,
            ..dtb_res
        },
        PlatformResources {
            gicr_base: 0,
            ..dtb_res
        },
        PlatformResources {
            timer_ppi: 32,
            ..dtb_res
        },
        PlatformResources {
            gicd_base: dtb_res.pl011_base,
            ..dtb_res
        },
        PlatformResources {
            pl011_base: 0x9000001,
            ..dtb_res
        },
        PlatformResources {
            gicr_base: 0x3fff_0000,
            ..dtb_res
        },
        PlatformResources {
            gicr_base: u64::MAX - 4095,
            ..dtb_res
        },
        PlatformResources {
            gic_version: 2,
            ..dtb_res
        },
    ] {
        assert!(!bad.supports_early_mmio());
    }
    assert!(
        PlatformResources {
            gic_version: 2,
            gicc_base: 0x0801_0000,
            gicr_base: 0,
            ..dtb_res
        }
        .supports_early_mmio()
    );
    let mut malformed = dtb.clone();
    malformed[12..16].copy_from_slice(&40u32.to_be_bytes());
    assert_eq!(
        parse_dtb(&malformed),
        Err(DiscoveryError::UnsupportedStructure)
    );
    let mut malformed = dtb.clone();
    let hvc = dtb.windows(4).position(|s| s == b"hvc\0").unwrap();
    malformed[hvc + 3] = b'!';
    assert!(!parse_dtb(&malformed).unwrap().supports_early_mmio());
    let mut partial = madt.clone();
    partial.push(0x0c);
    partial[4..8].copy_from_slice(&(madt_len + 1).to_le_bytes());
    finalize_acpi_checksum(&mut partial);
    assert_eq!(
        apply_acpi_table(&partial, &mut PlatformResources::default()),
        Err(DiscoveryError::Truncated)
    );
    // Tampered checksum MUST fail closed!
    fadt[129] ^= 1;
    assert_eq!(
        apply_acpi_table(&fadt, &mut acpi_res),
        Err(DiscoveryError::BadChecksum)
    );
}

#[test]
fn el0_image_rejects_aliases_and_permission_drift() {
    use fos_frame_aarch64::mmu::*;
    use fos_frame_aarch64::vectors::UserImage;
    let root = 0x4100_0000;
    let image = UserImage {
        program: 0x441f_f000,
        gateway: 0x4420_0000,
        stack: 0x4420_1000,
        info: 0x4420_8000,
        boot_file: true,
    };
    assert!(
        !UserImage {
            info: 0x7fff_f000,
            ..image
        }
        .valid()
    );
    for index in 0..4 {
        let alias = image.info + index * 4096;
        assert!(
            !UserImage {
                stack: alias,
                ..image
            }
            .valid()
        );
        assert!(
            !UserImage {
                gateway: alias,
                ..image
            }
            .valid()
        );
        assert!(
            !UserImage {
                program: alias,
                ..image
            }
            .valid()
        );
    }
    let mut tables = EarlyArmTables::empty();
    tables
        .build_virt_early(
            root + 4096,
            root + 8192,
            root + 12288,
            image.program,
            image.stack,
            [0x4420_4000, 0x4420_5000],
            image.info,
        )
        .unwrap();
    for bad in [
        UserImage {
            gateway: image.program,
            ..image
        },
        UserImage {
            stack: image.info - 4096,
            ..image
        },
        UserImage {
            stack: image.info - 8192,
            ..image
        },
        UserImage {
            stack: image.info + 4096,
            ..image
        },
        UserImage {
            program: image.stack + 4096,
            ..image
        },
        UserImage {
            stack: 0x4420_4000,
            ..image
        },
        UserImage {
            stack: u64::MAX,
            ..image
        },
    ] {
        assert!(tables.install_user_image(root, bad).is_err());
        assert!(tables.maps_vectors(root, image.program));
    }
    let bare = UserImage {
        boot_file: false,
        ..image
    };
    let mut empty = EarlyArmTables {
        l1: tables.l1,
        l2_ram: tables.l2_ram,
        l3_a: tables.l3_a,
        l3_b: tables.l3_b,
    };
    empty.install_user_image(root, bare).unwrap();
    assert_eq!(empty.l3_a.entries[3], 0);
    assert!(empty.maps_user_image(root, bare));
    assert!(!empty.maps_user_image(root, image));
    tables.install_user_image(root, image).unwrap();
    assert!(!tables.maps_user_image(root, bare));
    assert_eq!(tables.l3_a.entries[3] & ADDR_MASK_4K, image.info + 3 * 4096);
    assert!(!tables.maps_boot_data(root, image.stack + 8192, 1));
    assert!(tables.maps_user_image(root, image));
    assert!(!tables.maps_vectors(root, image.program));
    assert!(!tables.maps_boot_data(root, image.stack, 1));
    assert_eq!(tables.l3_a.entries[4], 0);
    for slot in 8..12 {
        tables.l3_a.entries[slot] ^= DESC_AP_USER;
        assert!(!tables.maps_user_image(root, image));
        tables.l3_a.entries[slot] ^= DESC_AP_USER;
    }
    for (slot, ro, nx) in [
        (0, true, false),
        (1, false, true),
        (2, true, true),
        (3, true, true),
    ] {
        let leaf = tables.l3_a.entries[slot];
        assert_eq!(leaf & DESC_AP_RO_EL1 != 0, ro);
        assert_eq!(leaf & DESC_UXN != 0, nx);
        for bit in [
            DESC_AP_USER,
            DESC_AP_RO_EL1,
            DESC_PXN,
            DESC_UXN,
            DESC_NG,
            PAGE_SIZE_4K,
        ] {
            tables.l3_a.entries[slot] ^= bit;
            assert!(!tables.maps_user_image(root, image));
            tables.l3_a.entries[slot] = leaf;
        }
    }
}

#[test]
fn fos_hoi_mmu_wx_esr_decoding_entropy_and_markers() {
    // TCR_EL1.A1 == 0 (§6.6 One Active ASID).
    assert_eq!(TCR_VALUE_4K_39BIT & (1 << 22), 0);

    // W^X and UXN enforcement on EL1 leaf descriptors.
    assert_eq!(
        make_el1_page_4k(0x4100_0000, true, true, false, true),
        Err(MmuError::WritableAndExecutable)
    );
    let rw = make_el1_page_4k(0x4100_0000, true, false, false, true).unwrap();
    assert_eq!(validate_el1_leaf(rw), Ok(()));
    assert_ne!(rw & DESC_UXN, 0);
    assert_ne!(rw & DESC_PXN, 0);

    // Missing UXN or RW+executable mutant rejected!
    assert_eq!(
        validate_el1_leaf(rw & !DESC_UXN),
        Err(MmuError::KernelUserExecMissing)
    );
    assert_eq!(
        validate_el1_leaf(0x4100_0000 | DESC_VALID | DESC_AP_RW_EL1 | DESC_UXN),
        Err(MmuError::WritableAndExecutable)
    );

    // Early virt table splits `.text` (RO+X+UXN), guard page (unmapped), and RW data (RW+PXN+UXN)
    // across BOTH single-block and 2-MiB-boundary-straddling layouts with 100% W^X!
    let mut tables = EarlyArmTables::empty();
    let text_start = 0x4420_1000;
    let text_end = 0x4420_4000;
    let guard = 0x4420_5000;
    let rw_pg = 0x4420_6000;
    let info = 0x4421_0000;
    tables
        .build_virt_early(
            0x4100_1000,
            0x4100_2000,
            0x4100_3000,
            text_start,
            text_end,
            [guard, 0x4420_a000],
            info,
        )
        .unwrap();
    let text_i = ((text_start >> 12) & 0x1FF) as usize;
    let guard_i = ((guard >> 12) & 0x1FF) as usize;
    let rw_i = ((rw_pg >> 12) & 0x1FF) as usize;
    assert_eq!(tables.l3_a.entries[guard_i] & DESC_VALID, 0);
    assert_eq!(validate_el1_leaf(tables.l3_a.entries[text_i]), Ok(()));
    assert_eq!(tables.l3_a.entries[text_i] & DESC_PXN, 0);
    assert_eq!(validate_el1_leaf(tables.l3_a.entries[rw_i]), Ok(()));
    assert_ne!(tables.l3_a.entries[rw_i] & DESC_PXN, 0);
    let root = 0x4100_0000;
    assert!(tables.maps_boot_info(root, info));
    assert!(tables.maps_boot_data(root, rw_pg, 4097));
    assert!(!tables.maps_boot_data(root, 0x4420_9fff, 2));
    assert_eq!(tables.l3_a.entries[10], 0);
    assert!(tables.maps_boot_data(root, 0x4420_b000, 4 * 4096));
    assert!(tables.maps_boot_data(root, info - 1, 1));
    for i in 0..4 {
        let addr = info + i * PAGE_SIZE_4K;
        assert!(!tables.maps_boot_data(root, addr, 1));
        let slot = ((addr >> 12) & 511) as usize;
        for bit in [
            DESC_AP_RO_EL1,
            DESC_AP_USER,
            DESC_PXN,
            DESC_UXN,
            PAGE_SIZE_4K,
        ] {
            tables.l3_a.entries[slot] ^= bit;
            assert!(!tables.maps_boot_info(root, info));
            tables.l3_a.entries[slot] ^= bit;
        }
    }
    assert!(tables.maps_boot_data(root, info + 4 * PAGE_SIZE_4K, 1));
    assert!(tables.maps_boot_data(root, 0x441f_ffff, 2));
    for (addr, len) in [
        (info - 1, 2),
        (guard - 1, 2),
        (text_start, 1),
        (rw_pg, 0),
        (0x3fff_ffff, 2),
        (0x7fff_ffff, 2),
        (u64::MAX, 1),
    ] {
        assert!(!tables.maps_boot_data(root, addr, len));
    }
    for bad in [info + 1, guard, text_start, rw_pg, 0x4000_0000, 0x8000_0000] {
        assert!(!tables.maps_boot_info(root, bad));
    }
    let info_i = ((info >> 12) & 511) as usize;
    let original = tables.l3_a.entries[info_i];
    for bit in [
        DESC_VALID,
        DESC_PXN,
        DESC_UXN,
        DESC_AP_RO_EL1,
        DESC_AP_USER,
        4096,
    ] {
        tables.l3_a.entries[info_i] = original ^ bit;
        assert!(!tables.maps_boot_info(root, info));
    }
    tables.l3_a.entries[info_i] = original;
    assert!(!tables.maps_boot_info(root + 4096, info));
    assert!(tables.maps_vectors(root, text_start + 2048));
    for bad in [guard, rw_pg, text_start + 4, text_start + PAGE_SIZE_1G] {
        assert!(!tables.maps_vectors(root, bad));
    }
    let saved = tables.l3_a.entries[text_i];
    for mask in [
        DESC_VALID,
        DESC_PXN,
        DESC_UXN,
        DESC_AP_RO_EL1,
        DESC_AP_USER,
        4096,
    ] {
        tables.l3_a.entries[text_i] = saved ^ mask;
        assert!(!tables.maps_vectors(root, text_start));
    }
    tables.l3_a.entries[text_i] = saved;
    assert!(!tables.maps_vectors(root + 4096, text_start));

    // 2 MiB boundary straddle (`.text` in block N, `guard` in block N+1) MUST succeed cleanly!
    tables
        .build_virt_early(
            0x4100_1000,
            0x4100_2000,
            0x4100_3000,
            0x441F_E000,
            0x4420_2000,
            [0x4420_5000, 0x441f_c000],
            0x4420_6000,
        )
        .unwrap();
    assert!(tables.maps_vectors(root, 0x441F_F800));
    assert_eq!(tables.l3_b.entries[508], 0);
    assert!(tables.maps_boot_info(root, 0x4420_6000));
    tables.l2_ram.entries[0x20] = 0;
    assert!(!tables.maps_vectors(root, 0x441F_F800));
    tables
        .build_virt_early(
            root + 4096,
            root + 8192,
            root + 12288,
            text_start,
            text_end,
            [guard, 0x4420_a000],
            0x443f_e000,
        )
        .unwrap();
    assert!(tables.maps_boot_info(root, 0x443f_e000));
    assert!(tables.maps_boot_data(root, 0x4440_2000, 1));
    for bad in [
        guard,
        0x4420_a000,
        0x4420_7000,
        0x441f_f000,
        0x7fff_f000,
        0x8000_0000,
        u64::MAX,
        u64::MAX - 4095,
        text_start,
    ] {
        assert!(
            tables
                .build_virt_early(
                    0x4100_1000,
                    0x4100_2000,
                    0x4100_3000,
                    text_start,
                    text_end,
                    [guard, 0x4420_a000],
                    bad,
                )
                .is_err()
        );
    }
    for second in [guard, info, text_start, 0x8000_0000, guard + 1] {
        assert!(
            tables
                .build_virt_early(
                    0x4100_1000,
                    0x4100_2000,
                    0x4100_3000,
                    text_start,
                    text_end,
                    [guard, second],
                    info,
                )
                .is_err()
        );
    }
    // Overlapping `.text` and `guard_vaddr` MUST fail closed!
    assert_eq!(
        tables.build_virt_early(
            0x4100_1000,
            0x4100_2000,
            0x4100_3000,
            0x4420_1000,
            0x4420_6000,
            [0x4420_5000, 0x4420_a000],
            0x4420_7000,
        ),
        Err(MmuError::WritableAndExecutable)
    );

    // ESR_EL1 decoding for BRK64 (0x3C) and L3 Translation Fault (0x25, DFSC=7).
    let brk_esr = u64::from(EC_BRK64) << 26;
    assert_eq!(decode_esr_el1(brk_esr), ExceptionClass::Brk64 { imm16: 0 });
    let dabt_esr = (u64::from(EC_DATA_ABORT_SAME_EL) << 26) | 0b00_0111;
    assert_eq!(
        decode_esr_el1(dabt_esr),
        ExceptionClass::DataAbortSameEl {
            dfsc: 7,
            write_not_read: false,
        }
    );
    assert!(is_translation_fault(7));
    assert!(!is_translation_fault(0));
    let matches = fos_frame_aarch64::vectors::boot_info_write_fault;
    let store = (u64::from(EC_DATA_ABORT_SAME_EL) << 26) | (1 << 6) | 15;
    assert!(matches(info, info, store));
    assert!(!matches(info, info + 1, store));
    for bit in (0..11).chain(26..32) {
        assert!(!matches(info, info, store ^ (1 << bit)));
    }

    assert!(is_valid_vbar_el1(0x4400_1800));
    assert!(!is_valid_vbar_el1(0));
    assert!(!is_valid_vbar_el1(0x4400_1804));

    let fixups = [ArmFaultFixup {
        fault_pc: 0x4400_1000,
        recover_pc: 0x4400_100C,
    }];
    assert_eq!(lookup_fixup(&fixups, 0x4400_1000), Some(0x4400_100C));
    assert_eq!(lookup_fixup(&fixups, 0x4400_1004), None);

    // Fail-closed entropy check.
    assert_eq!(
        condition_boot_entropy(None, None).err(),
        Some(EntropyError::NoQualifyingSource)
    );
    assert_eq!(
        condition_boot_entropy(None, Some([0; 4])).err(),
        Some(EntropyError::DegenerateInput)
    );
    let mut seed = condition_boot_entropy(None, Some([11, 22, 33, 44])).unwrap();
    assert_ne!(seed.next_u64(), seed.next_u64());
    seed.zeroize();

    let line = format_marker("ready", "frm03-acpi-1", "granule=4096", true).unwrap();
    assert_eq!(
        line.as_str(),
        "FOS_BOOT:ready arch=aarch64 attempt=frm03-acpi-1 granule=4096 ok\n"
    );

    // A maximum-length attempt and signed probe exceeded the old 256-byte buffer.
    let attempt = "x".repeat(64);
    let mmu = "granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped \
               pl011=9000000 gicd=8000000 gicr=80a0000 hvc=1 stack_mapped=1 \
               handoff_mapped=1 bootinfo_bytes=296 bootinfo_ro=1";
    let line = format_marker("mmu", &attempt, mmu, true).unwrap();
    assert_eq!(
        line.as_str(),
        format!("FOS_BOOT:mmu arch=aarch64 attempt={attempt} {mmu} ok\n")
    );
    assert!(format_marker("mmu", &attempt, &mmu.repeat(2), true).is_err());
    let ready = concat!(
        "granule=4096 status=brought_up frames=100000 restored=100000 passes=2 ",
        "elf=1 bootfs=1 file=1 root=1 workers=2 turns=4 resumes=2 idle=1 ",
        "user=1 isolated=1 table=1 calls=8 dup=1 replace=1 closed=2 stale=2 returned=1 exited=1 retired=1 ",
        "heap=64 slab=1 reclaimed=64 ticks=4 guards=2"
    );
    assert_eq!(
        format_marker("ready", &attempt, ready, true)
            .unwrap()
            .as_str(),
        format!("FOS_BOOT:ready arch=aarch64 attempt={attempt} {ready} ok\n")
    );
}
