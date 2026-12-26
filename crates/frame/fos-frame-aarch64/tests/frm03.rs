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
use fos_frame_aarch64::markers::{format_marker, marker_line, ready_line};
use fos_frame_aarch64::mmu::{
    COMPONENT_SPACE, DESC_AF, DESC_AP_RO_EL1, DESC_AP_RW_EL1, DESC_AP_USER, DESC_ATTR_NORMAL,
    DESC_NG, DESC_PXN, DESC_TABLE_OR_PAGE, DESC_UXN, DESC_VALID, EarlyArmTables, KERNEL_SPACE,
    MAIR_VALUE, MmuError, PAGE_SIZE_4K, PROGRAM_SPACE, ProgramTables, TCR_VALUE_4K,
    TranslationTable, make_el1_page_4k, translation_base, validate_el1_leaf,
};
use fos_frame_aarch64::vectors::{
    ArmFaultFixup, EC_BRK64, EC_DATA_ABORT_SAME_EL, ExceptionClass, decode_esr_el1,
    is_translation_fault, is_valid_vbar_el1, lookup_fixup,
};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};

fn armv81_max_ids() -> RawArmIds {
    RawArmIds {
        current_el_raw: 1 << 2,                      // EL1
        id_aa64mmfr0_el1: (0x1 << 20) | 0x2,         // 4K (TGran4=0) + 16K + 40-bit PA
        id_aa64mmfr1_el1: 0x2 << 20,                 // PAN supported
        id_aa64isar0_el1: (0x2 << 20) | (0x1 << 60), // LSE + RNDR
        id_aa64pfr0_el1: 0x1 << 24,                  // GICv3 sysregs
        midr_el1: 0,
    }
}

fn finalize_acpi_checksum(table: &mut [u8]) {
    table[9] = 0;
    let sum: u8 = table.iter().fold(0u8, |acc, &b| acc.wrapping_add(b));
    table[9] = 0u8.wrapping_sub(sum);
}

fn build_synthetic_dtb() -> Vec<u8> {
    build_dtb_with(&[])
}

/// The synthetic tree plus one node per entry, each a list of properties.
fn build_dtb_with(nodes: &[Vec<(&[u8], Vec<u8>)>]) -> Vec<u8> {
    let nodes: Vec<DtNode> = nodes
        .iter()
        .map(|props| DtNode {
            name: b"pcie",
            props: props.iter().map(|(n, v)| (n.to_vec(), v.clone())).collect(),
            children: Vec::new(),
        })
        .collect();
    build_dtb_tree(&nodes)
}

/// A device-tree node for [`build_dtb_tree`]: its name, its properties in
/// order, then its children.
struct DtNode {
    name: &'static [u8],
    props: Vec<(Vec<u8>, Vec<u8>)>,
    children: Vec<DtNode>,
}

/// A node with these properties and children.
fn dt(name: &'static [u8], props: &[(&[u8], &[u8])], children: Vec<DtNode>) -> DtNode {
    DtNode {
        name,
        props: props
            .iter()
            .map(|&(n, v)| (n.to_vec(), v.to_vec()))
            .collect(),
        children,
    }
}

/// Big-endian cells, as a property value.
fn cells(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|v| v.to_be_bytes()).collect()
}

/// The synthetic tree plus these root children, nested as given.
fn build_dtb_tree(nodes: &[DtNode]) -> Vec<u8> {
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

    /// The tree's tokens in order: a node, its properties, its children,
    /// its end.
    enum Step<'a> {
        Begin(&'a [u8]),
        Prop(&'a [u8], &'a [u8]),
        End,
    }
    fn steps<'a>(node: &'a DtNode, out: &mut Vec<Step<'a>>) {
        out.push(Step::Begin(node.name));
        for (name, value) in &node.props {
            out.push(Step::Prop(name, value));
        }
        for child in &node.children {
            steps(child, out);
        }
        out.push(Step::End);
    }
    let mut flat = Vec::new();
    for node in nodes {
        steps(node, &mut flat);
    }
    for step in flat {
        match step {
            Step::Begin(name) => begin_node(&mut st, name),
            Step::Prop(name, value) => {
                let name = add_str(&mut strings, name);
                add_prop(&mut st, name, value);
            }
            Step::End => end_node(&mut st),
        }
    }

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
    use fos_frame_aarch64::features::BootTimer;
    use fos_frame_api::Provenance::Simulated;

    for hz in [1, 32_768, 62_500_000, 62_500_001, u64::from(u32::MAX)] {
        let timer = BootTimer::from_frequency(hz, Simulated).unwrap();
        assert_eq!(timer.frequency_hz, hz);
        assert_eq!(timer.probe_ticks, hz.div_ceil(200).max(1_000));
        assert_eq!(timer.worker_ticks, hz.div_ceil(250));
        assert!(timer.probe_ticks <= i32::MAX as u64);
        assert!(timer.worker_ticks <= i32::MAX as u64);
    }
    for invalid in [0, u64::from(u32::MAX) + 1, u64::MAX] {
        assert!(BootTimer::from_frequency(invalid, Simulated).is_err());
    }

    // One that comes after the timer was turned off is nobody's, and is not a bad one.
    for control in 0..8 {
        let on = control & 1 != 0;
        assert_eq!(BootTimer::raised(control), on.then_some(control));
    }

    // A matching PPI alone is insufficient. Only enabled, unmasked and
    // expired can advance a turn. A later valid IRQ cannot repair a bad one.
    for prior in 0..5 {
        for control in 0..8 {
            let next = BootTimer::next_irq_count(prior, control);
            if control == 5 {
                assert_eq!(next, prior + 1);
                assert_eq!(BootTimer::check_irq(prior, next), Ok(next));
            } else {
                assert_eq!(
                    BootTimer::check_irq(prior, next),
                    Err("generic_timer_invalid_irq")
                );
                assert_eq!(BootTimer::next_irq_count(next, 5), next);
            }
        }
        let first = BootTimer::next_irq_count(prior, 5);
        let duplicate = BootTimer::next_irq_count(first, 5);
        assert_eq!(
            BootTimer::check_irq(prior, prior),
            Err("generic_timer_irq_did_not_fire")
        );
        assert_eq!(
            BootTimer::check_irq(prior, duplicate),
            Err("generic_timer_multiple_irqs")
        );
    }
    let full = BootTimer::next_irq_count(usize::MAX - 1, 5);
    assert!(BootTimer::check_irq(usize::MAX - 1, full).is_err());
    assert_eq!(BootTimer::next_irq_count(full, 5), full);
    assert_eq!(
        BootTimer::check_irq(full, 0),
        Err("generic_timer_invalid_irq")
    );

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
            root + 8192,
            root + 12288,
            root + 16384,
            image.program,
            image.stack,
            [0x4420_4000, 0x4420_5000],
            image.info,
        )
        .unwrap();
    let built = snapshot(&tables);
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
        assert!(snapshot(&tables) == built);
    }
    let bare = UserImage {
        boot_file: false,
        ..image
    };
    let mut empty = copy_arm(&tables);
    empty.install_user_image(root, bare).unwrap();
    assert_eq!(empty.l3_a.entries[3], 0);
    assert!(empty.maps_user_image(root, bare));
    assert!(!empty.maps_user_image(root, image));
    tables.install_user_image(root, image).unwrap();
    assert!(!tables.maps_user_image(root, bare));
    assert_eq!(tables.l3_a.entries[3] & ADDR_MASK_4K, image.info + 3 * 4096);
    assert!(!tables.maps_boot_data(root, image.stack + 8192, 1));
    assert!(tables.maps_user_image(root, image));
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
    assert_eq!(TCR_VALUE_4K & (1 << 22), 0);
    // The lower half has 48 bits and four levels, the upper one 39 and three. Both have pages
    // of 4 KiB and shared tables in the caches, and both are walked (EPD0, EPD1). Identifiers have eight bits, no address is tagged and the
    // processor sets no accessed or dirty bit.
    let field = |low: u32, bits: u32| TCR_VALUE_4K >> low & ((1 << bits) - 1);
    assert_eq!([field(0, 6), field(16, 6)], [64 - 48, 64 - 39]);
    assert_eq!([field(14, 2), field(30, 2)], [0b00, 0b10]);
    assert_eq!([field(8, 6), field(24, 6)], [0b11_01_01; 2]);
    assert_eq!([field(7, 1), field(23, 1), field(35, 29)], [0; 3]);
    let spaces = [KERNEL_SPACE, PROGRAM_SPACE, COMPONENT_SPACE];
    let bases = spaces.map(|space| translation_base(0x4100_0000, space));
    assert_eq!(
        bases,
        [0x4100_0000, 1 << 48 | 0x4100_0000, 2 << 48 | 0x4100_0000]
    );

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
            0x4100_2000,
            0x4100_3000,
            0x4100_4000,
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
    // EL1 executes the text and nothing else. Nothing is for EL0 and nothing is global.
    let run = |t: &EarlyArmTables| -> Vec<u64> {
        let leaves = walk(t, root, root);
        assert!(leaves.iter().all(|leaf| {
            (leaf.at, leaf.user, leaf.global) == (leaf.frame, false, false)
                && !(leaf.run && leaf.write)
        }));
        let run = leaves.iter().filter(|leaf| leaf.run);
        run.flat_map(|leaf| (leaf.at..leaf.at + leaf.bytes).step_by(4096))
            .collect()
    };
    assert_eq!(run(&tables), [0x4420_1000, 0x4420_2000, 0x4420_3000]);

    // 2 MiB boundary straddle (`.text` in block N, `guard` in block N+1) MUST succeed cleanly!
    tables
        .build_virt_early(
            0x4100_2000,
            0x4100_3000,
            0x4100_4000,
            0x441F_E000,
            0x4420_2000,
            [0x4420_5000, 0x441f_c000],
            0x4420_6000,
        )
        .unwrap();
    assert_eq!(
        run(&tables),
        [0x441F_E000, 0x441F_F000, 0x4420_0000, 0x4420_1000]
    );
    assert_eq!(tables.l3_b.entries[508], 0);
    assert!(tables.maps_boot_info(root, 0x4420_6000));
    tables
        .build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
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
                    0x4100_2000,
                    0x4100_3000,
                    0x4100_4000,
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
                    0x4100_2000,
                    0x4100_3000,
                    0x4100_4000,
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
            0x4100_2000,
            0x4100_3000,
            0x4100_4000,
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
    // fos-4954o: purpose-separated seed derivation is distinct per purpose, across calls,
    // and across different boot inputs, and deterministic for identical inputs.
    let mut s_a = condition_boot_entropy(None, Some([11, 22, 33, 44])).unwrap();
    let mut s_b = condition_boot_entropy(None, Some([11, 22, 33, 44])).unwrap();
    let mut s_c = condition_boot_entropy(None, Some([11, 22, 33, 45])).unwrap();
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
    let mut scratch = p1;
    fos_frame_aarch64::entropy::scrub_transfer_buffer(&mut scratch);
    assert_eq!(scratch, [0u8; 32]);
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
    // fos-a5cnf: the widest ready record a verifier can provoke still leaves 64 bytes free:
    // 16 KiB granule, six-digit frame counts, and NET.01's lab TCP and HTTP results with a
    // failed echo carrying the longest probe reason next to a served page.
    let widest = format!(
        "{} tcp=err:probe_no_interrupt http=ok:200:65535:0123456789abcdef {}",
        ready.replacen("granule=4096", "granule=16384", 1),
        "h".repeat(63)
    );
    assert_eq!(
        ready_line(&attempt, &widest, true).unwrap().as_str(),
        format!("FOS_BOOT:ready arch=aarch64 attempt={attempt} {widest} ok\n")
    );
    // Only the ready record has that room; every other line keeps the smaller buffer.
    assert!(format_marker("ready", &attempt, &widest, true).is_err());
    // fos-lbmwn: a line that cannot fit still prints, as the stage's short failure.
    assert_eq!(
        marker_line("mmu", &attempt, mmu, true).unwrap().as_str(),
        line.as_str()
    );
    assert_eq!(
        marker_line("mmu", &attempt, &mmu.repeat(2), true)
            .unwrap()
            .as_str(),
        format!("FOS_BOOT:mmu arch=aarch64 attempt={attempt} reason=marker_overflow fail\n")
    );
}

/// A copy on the heap: with a leaf table for each block of the loaded window
/// the bundle is too large for many copies on a test thread's stack.
fn copy_arm(t: &EarlyArmTables) -> Box<EarlyArmTables> {
    Box::new(EarlyArmTables {
        l0: t.l0,
        l1: t.l1,
        l2_ram: t.l2_ram,
        l3_a: t.l3_a,
        l3_b: t.l3_b,
        l2_dev: t.l2_dev,
        l2_remap: t.l2_remap,
        l2_low: t.l2_low,
        l3_c: t.l3_c,
        probe_l2: t.probe_l2,
        probe_l3: t.probe_l3,
        program: ProgramTables {
            l0: t.program.l0,
            l1: t.program.l1,
            l2: t.program.l2,
            l3: t.program.l3,
        },
        leaves: t.leaves,
    })
}

/// Every table of the bundle, in the order in which it has them.
fn tables_of(t: &EarlyArmTables) -> Vec<&TranslationTable> {
    let mut tables = vec![&t.l0, &t.l1, &t.l2_ram, &t.l3_a, &t.l3_b];
    tables.extend([&t.l2_dev, &t.l2_remap]);
    tables.extend([&t.l2_low, &t.l3_c, &t.probe_l2, &t.probe_l3]);
    tables.extend([&t.program.l0, &t.program.l1, &t.program.l2]);
    tables.extend(&t.program.l3);
    // After them comes where the leaf tables of the pool are.
    assert_eq!((tables.len() + 1) * 4096, size_of::<EarlyArmTables>());
    tables
}

/// Every entry of the bundle, to show a refusal changed none of them.
fn snapshot(t: &EarlyArmTables) -> Vec<[u64; 512]> {
    tables_of(t).iter().map(|table| table.entries).collect()
}

fn same_arm(a: &EarlyArmTables, b: &EarlyArmTables) -> bool {
    snapshot(a) == snapshot(b)
}

/// A leaf that a walk found: its address, its frame and its size, whether EL0
/// has it too, whether it can be written, whether anybody executes it, and
/// whether the TLB keeps it for every root.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Reached {
    at: u64,
    frame: u64,
    bytes: u64,
    user: bool,
    write: bool,
    run: bool,
    global: bool,
}

/// The entries of the pool's leaf table at this address, if one is there.
fn pool_table(t: &EarlyArmTables, at: u64) -> Option<[u64; 512]> {
    let mut tables = t.leaves?.as_chunks::<512>().0.iter();
    let table = tables.find(|table| table.as_ptr().addr() as u64 == at)?;
    Some(core::array::from_fn(|i| table[i].load(Ordering::Relaxed)))
}

/// Go from the first table at `top` to each leaf, as the processor does, in the
/// bundle at `root` and the pool's leaf tables. No link leads elsewhere.
fn walk(t: &EarlyArmTables, root: u64, top: u64) -> Vec<Reached> {
    const FRAME: u64 = 0x0000_FFFF_FFFF_F000;
    let tables = tables_of(t);
    let mut leaves = Vec::new();
    let mut todo = vec![(top, 39u32, 0u64)];
    while let Some((table, shift, base)) = todo.pop() {
        let own = usize::try_from(table - root).unwrap() / 4096;
        let own = tables.get(own).map(|own| own.entries);
        let entries = own.or_else(|| pool_table(t, table)).unwrap();
        for (i, entry) in entries.into_iter().enumerate() {
            let at = base | (i as u64) << shift;
            match (entry & 0b11, shift) {
                (0b00 | 0b10, _) => {}
                (0b11, 21 | 30 | 39) => {
                    assert_eq!(entry & !FRAME, 0b11, "a link that limits nothing");
                    todo.push((entry & FRAME, shift - 9, at));
                }
                (0b11, 12) | (0b01, 21) => {
                    let bit = |n: u32| entry >> n & 1 == 1;
                    // EL1 never executes what is EL0's, and the reverse.
                    assert!(bit(6) && bit(53) || !bit(6) && bit(54), "{entry:#x}");
                    leaves.push(Reached {
                        at,
                        frame: entry & FRAME,
                        bytes: 1 << shift,
                        user: bit(6),
                        write: !bit(7),
                        run: !(bit(53) && bit(54)),
                        global: !bit(11),
                    });
                }
                _ => panic!("a block at level {shift}"),
            }
        }
    }
    leaves.sort();
    leaves
}

/// QEMU virt's functions: the host bridge at 00:00.0 and virtio-blk at
/// 00:01.0, each left by EDK2 with I/O and bus mastering on, memory off.
fn virt_config(base: u64) -> BTreeMap<u64, u32> {
    let mut space = BTreeMap::new();
    for (device, id, class) in [
        (0u64, 0x0008_1b36u32, 0x0600_0000u32),
        (1, 0x1001_1af4, 0x0100_0000),
    ] {
        let page = base + (device << 15);
        space.insert(page, id);
        space.insert(page + 4, 0x0010_0005);
        space.insert(page + 8, class);
        space.insert(page + 0xC, 0);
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
fn fos_op9q_arm_ecam_windows_map_device_list_and_quiesce_virt() {
    use fos_frame_aarch64::ecam::{
        ScanError, function_line, inventory_line, quiesce, quiesce_line, scan,
    };
    use fos_frame_pci::{Ecam, Function, MAX_FUNCTIONS, PciError, Present, QuiesceError};
    use std::cell::RefCell;

    // The device tree names virt's window like MCFG; a malformed one refuses discovery.
    let virt = Ecam {
        base: 0x40_1000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    };
    let be64 = |v: &[u64]| v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>();
    let be32 = |v: &[u32]| v.iter().flat_map(|x| x.to_be_bytes()).collect::<Vec<u8>>();
    let node = |reg: Option<Vec<u8>>, bus: Option<Vec<u8>>, domain: Option<Vec<u8>>| {
        let mut props: Vec<(&[u8], Vec<u8>)> =
            vec![(b"compatible", b"pci-host-ecam-generic\0".to_vec())];
        props.extend(reg.map(|r| (b"reg".as_slice(), r)));
        props.extend(bus.map(|b| (b"bus-range".as_slice(), b)));
        props.extend(domain.map(|d| (b"linux,pci-domain".as_slice(), d)));
        props
    };
    let reg = be64(&[virt.base, 0x1000_0000]);
    let buses = be32(&[0, 255]);
    let good = node(Some(reg.clone()), Some(buses.clone()), Some(be32(&[0])));
    let plain = parse_dtb(&build_synthetic_dtb()).unwrap();
    let parsed = parse_dtb(&build_dtb_with(std::slice::from_ref(&good))).unwrap();
    assert_eq!(parsed.ecam[0], Some(virt));
    assert!(parsed.ecam[1..].iter().all(Option::is_none));
    assert_eq!(
        PlatformResources {
            ecam: plain.ecam,
            ..parsed
        },
        plain
    );
    let no_domain = node(Some(reg.clone()), Some(buses.clone()), None);
    assert_eq!(
        parse_dtb(&build_dtb_with(&[no_domain])).unwrap().ecam[0],
        Some(virt)
    );
    let second = Ecam {
        base: 0x40_2000_0000,
        segment: 1,
        start_bus: 16,
        end_bus: 31,
    };
    let two = [
        good.clone(),
        node(
            Some(be64(&[second.base, 0x100_0000])),
            Some(be32(&[16, 31])),
            Some(be32(&[1])),
        ),
    ];
    assert_eq!(
        parse_dtb(&build_dtb_with(&two)).unwrap().ecam[..2],
        [Some(virt), Some(second)]
    );
    for (name, bad) in [
        (
            "short span",
            node(
                Some(be64(&[virt.base, 0x800_0000])),
                Some(buses.clone()),
                None,
            ),
        ),
        (
            "misaligned",
            node(
                Some(be64(&[virt.base + 0x8_0000, 0x1000_0000])),
                Some(buses.clone()),
                None,
            ),
        ),
        (
            "zero base",
            node(Some(be64(&[0, 0x1000_0000])), Some(buses.clone()), None),
        ),
        (
            "wraps",
            node(
                Some(be64(&[0xFFFF_FFFF_FFF0_0000, 0x1000_0000])),
                Some(buses.clone()),
                None,
            ),
        ),
        (
            "two regions",
            node(
                Some(be64(&[virt.base, 0x1000_0000, 0])),
                Some(buses.clone()),
                None,
            ),
        ),
        (
            "short reg",
            node(Some(be64(&[virt.base])), Some(buses.clone()), None),
        ),
        ("no reg", node(None, Some(buses.clone()), None)),
        (
            "reversed buses",
            node(
                Some(be64(&[virt.base, 0x10_0000])),
                Some(be32(&[5, 4])),
                None,
            ),
        ),
        // Truncating 256 to a byte would give one bus, which fits this span.
        (
            "bus past 255",
            node(
                Some(be64(&[virt.base, 0x10_0000])),
                Some(be32(&[0, 256])),
                None,
            ),
        ),
        (
            "start past 255",
            node(Some(reg.clone()), Some(be32(&[256, 255])), None),
        ),
        (
            "one bus cell",
            node(Some(reg.clone()), Some(be32(&[0])), None),
        ),
        (
            "three bus cells",
            node(Some(reg.clone()), Some(be32(&[0, 255, 0])), None),
        ),
        ("no buses", node(Some(reg.clone()), None, None)),
        (
            "wide domain",
            node(
                Some(reg.clone()),
                Some(buses.clone()),
                Some(be32(&[0x1_0000])),
            ),
        ),
        (
            "two domain cells",
            node(Some(reg.clone()), Some(buses.clone()), Some(be32(&[0, 0]))),
        ),
    ] {
        assert_eq!(
            parse_dtb(&build_dtb_with(&[bad])),
            Err(DiscoveryError::UnsupportedStructure),
            "{name}"
        );
    }
    // A property running past the structure block, a `compatible` cut
    // before its NUL, and a tree shorter than its header says are truncated:
    // refused before any window is taken.
    let whole = build_dtb_with(std::slice::from_ref(&good));
    assert_eq!(parse_dtb(&whole).unwrap().ecam[0], Some(virt));
    let value = whole
        .windows(22)
        .position(|w| w == b"pci-host-ecam-generic ")
        .unwrap();
    // A property's length word sits eight bytes before its value.
    let truncated = |len: u32| {
        let mut t = whole.clone();
        t[value - 8..value - 4].copy_from_slice(&len.to_be_bytes());
        t
    };
    assert_eq!(parse_dtb(&truncated(22)), Ok(parsed));
    for (name, cut) in [
        ("past the block", truncated(0x1000)),
        ("no NUL", truncated(21)),
        ("short tree", whole[..whole.len() - 4].to_vec()),
    ] {
        assert_eq!(parse_dtb(&cut), Err(DiscoveryError::Truncated), "{name}");
    }
    // Two owners for one bus or one page, and a ninth window, are refused.
    let alias = node(Some(reg.clone()), Some(buses.clone()), Some(be32(&[1])));
    let same_bus = node(
        Some(be64(&[0x40_3000_0000, 0x10_0000])),
        Some(be32(&[255, 255])),
        None,
    );
    let nine: Vec<_> = (0..9u64)
        .map(|i| {
            node(
                Some(be64(&[0x40_0000_0000 + (i << 20), 1 << 20])),
                Some(be32(&[0, 0])),
                Some(be32(&[i as u32])),
            )
        })
        .collect();
    assert_eq!(
        parse_dtb(&build_dtb_with(&nine[..8]))
            .unwrap()
            .ecam
            .iter()
            .flatten()
            .count(),
        8
    );
    for (name, nodes) in [
        ("alias", vec![good.clone(), alias]),
        ("same bus", vec![good.clone(), same_bus]),
        ("nine", nine),
    ] {
        assert_eq!(
            parse_dtb(&build_dtb_with(&nodes)),
            Err(DiscoveryError::UnsupportedStructure),
            "{name}"
        );
    }

    // The early root reaches the window only once the device directory maps it.
    let root = 0x4100_0000;
    let mut tables = EarlyArmTables::empty();
    tables
        .build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
            0x4420_1000,
            0x4420_4000,
            [0x4420_5000, 0x4420_a000],
            0x4421_0000,
        )
        .unwrap();
    // `highmem=off` puts the window in the low device gigabyte instead.
    let low = Ecam {
        base: 0x3F00_0000,
        segment: 1,
        start_bus: 0,
        end_bus: 15,
    };
    let mut space = virt_config(virt.base);
    space.extend(virt_config(low.base));
    let run = |tables: &EarlyArmTables, root: u64, mair: u64, windows: &[Option<Ecam>]| {
        let mut reads = Vec::new();
        let mut found = Vec::new();
        let result = scan(
            windows,
            tables,
            root,
            mair,
            |addr| {
                reads.push(addr);
                space.get(&addr).copied().unwrap_or(u32::MAX)
            },
            |ecam, p| found.push((ecam.segment, p.at, p.vendor, p.device, p.class)),
        );
        (result, reads, found)
    };
    // Quiesce over a copy of `space`: the result, every access in order and
    // the space afterwards.
    let quiet = |tables: &EarlyArmTables, root: u64, mair: u64, windows: &[Option<Ecam>]| {
        let after = RefCell::new(space.clone());
        let log = RefCell::new(Vec::new());
        let result = quiesce(
            windows,
            tables,
            root,
            mair,
            |addr| {
                log.borrow_mut().push((addr, None));
                after.borrow().get(&addr).copied().unwrap_or(u32::MAX)
            },
            |addr, value| {
                log.borrow_mut().push((addr, Some(value)));
                after.borrow_mut().insert(addr, value);
            },
        );
        (result, log.into_inner(), after.into_inner())
    };
    let at = |device| Function {
        bus: 0,
        device,
        function: 0,
    };
    let virt_found = |segment| {
        vec![
            (segment, at(0), 0x1b36, 0x0008, 0x06_0000),
            (segment, at(1), 0x1af4, 0x1001, 0x01_0000),
        ]
    };
    let (result, reads, _) = run(&tables, root, MAIR_VALUE, &[Some(virt)]);
    assert_eq!((result, reads.len()), (Err(ScanError::Unmapped(virt)), 0));
    let (result, _, found) = run(&tables, root, MAIR_VALUE, &[Some(low)]);
    assert_eq!((result, found), (Ok(2), virt_found(1)));

    let fresh = copy_arm(&tables);
    tables.map_device(root, virt.base, virt.span()).unwrap();
    let link = (root + 5 * 4096) | DESC_VALID | DESC_TABLE_OR_PAGE;
    assert_eq!(tables.l1.entries[256], link);
    for (i, &entry) in tables.l2_dev.entries.iter().enumerate() {
        let want = (128..256).contains(&i).then(|| {
            (0x40_0000_0000 + ((i as u64) << 21))
                | DESC_VALID
                | DESC_AF
                | DESC_AP_RW_EL1
                | DESC_NG
                | DESC_PXN
                | DESC_UXN
        });
        assert_eq!(entry, want.unwrap_or(0), "{i}");
    }
    // A rebuild starts with an empty directory.
    let mut rebuilt = copy_arm(&tables);
    rebuilt
        .build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
            0x4420_1000,
            0x4420_4000,
            [0x4420_5000, 0x4420_a000],
            0x4421_0000,
        )
        .unwrap();
    assert!(same_arm(&rebuilt, &fresh));
    let mut changed = copy_arm(&tables);
    changed.l1.entries[256] = 0;
    changed.l2_dev = fresh.l2_dev;
    assert!(same_arm(&changed, &fresh));
    let (result, reads, found) = run(&tables, root, MAIR_VALUE, &[Some(virt), None, Some(low)]);
    assert_eq!(result, Ok(4));
    assert_eq!(found, [virt_found(0), virt_found(1)].concat());
    assert!(reads.iter().all(|&a| {
        [0, 8, 0xC].contains(&(a & 0xFFF))
            && [virt, low]
                .iter()
                .any(|w| (w.base..w.base + w.span()).contains(&a))
    }));
    // One identity read per empty slot, three per present function.
    assert_eq!(reads.len(), 256 * 32 + 16 * 32 + 2 * 2 * 2);
    // Quiesce writes one command dword per function, bus master off and I/O
    // kept, each followed by its readback; nothing else is written.
    let (result, log, after) = quiet(&tables, root, MAIR_VALUE, &[Some(virt), None, Some(low)]);
    assert_eq!(result, Ok(4));
    let commands: Vec<u64> = [virt, low]
        .iter()
        .flat_map(|w| [w.base + 4, w.base + (1 << 15) + 4])
        .collect();
    let writes: Vec<(u64, u32)> = log.iter().filter_map(|&(a, v)| v.map(|v| (a, v))).collect();
    assert_eq!(writes, commands.iter().map(|&a| (a, 1)).collect::<Vec<_>>());
    for &a in &commands {
        let w = log.iter().position(|&e| e == (a, Some(1))).unwrap();
        assert_eq!(log[w + 1], (a, None));
    }
    assert!(log.iter().all(|&(a, _)| {
        [0, 4, 8, 0xC].contains(&(a & 0xFFF))
            && [virt, low]
                .iter()
                .any(|w| (w.base..w.base + w.span()).contains(&a))
    }));
    for (&a, &v) in &after {
        let want = if commands.contains(&a) { 1 } else { space[&a] };
        assert_eq!(v, want, "{a:#x}");
    }

    // Each refuses before any read.
    let mut refusals: Vec<(&str, Box<EarlyArmTables>, u64, u64, Ecam)> = Vec::new();
    for (name, mair) in [
        ("nGnRE", MAIR_VALUE | 0x04),
        ("normal", 0xFF),
        ("attr0 only", 0x44),
    ] {
        refusals.push((name, copy_arm(&tables), root, mair, virt));
    }
    refusals.push((
        "misaligned root",
        copy_arm(&tables),
        root + 8,
        MAIR_VALUE,
        low,
    ));
    refusals.push((
        "other root",
        copy_arm(&tables),
        root + 0x1000,
        MAIR_VALUE,
        low,
    ));
    for (name, f) in [
        ("read-only", (|e| e | DESC_AP_RO_EL1) as fn(u64) -> u64),
        ("user", |e| e | DESC_AP_USER),
        ("executable", |e| e & !DESC_PXN),
        ("user executable", |e| e & !DESC_UXN),
        ("normal memory", |e| e | DESC_ATTR_NORMAL),
        ("no access flag", |e| e & !DESC_AF),
        ("table", |e| e | DESC_TABLE_OR_PAGE),
        ("address", |e| e ^ (1 << 21)),
        ("invalid", |e| e & !DESC_VALID),
    ] {
        // The window's first and last blocks.
        for leaf in [128, 255] {
            let mut t = copy_arm(&tables);
            t.l2_dev.entries[leaf] = f(t.l2_dev.entries[leaf]);
            refusals.push((name, t, root, MAIR_VALUE, virt));
        }
        let mut t = copy_arm(&tables);
        let block = &mut t.l2_low.entries[(low.base >> 21) as usize];
        *block = f(*block);
        refusals.push((name, t, root, MAIR_VALUE, low));
    }
    let mut t = copy_arm(&tables);
    t.l1.entries[0] += 0x1000;
    refusals.push(("low link", t, root, MAIR_VALUE, low));
    let mut t = copy_arm(&tables);
    t.l1.entries[256] += 0x1000;
    refusals.push(("link", t, root, MAIR_VALUE, virt));
    for (name, t, root, mair, window) in refusals {
        let (result, reads, _) = run(&t, root, mair, &[Some(low), Some(virt)]);
        let want = if mair == MAIR_VALUE {
            ScanError::Unmapped(window)
        } else {
            ScanError::Mair
        };
        assert_eq!((result, reads.len()), (Err(want), 0), "{name}");
        let (result, log, _) = quiet(&t, root, mair, &[Some(low), Some(virt)]);
        assert_eq!((result, log.len()), (Err(want), 0), "{name}");
    }
    for (start, len) in [
        (virt.base, 0),
        (virt.base, u64::MAX),
        (0x4000_0000, 0x1000),
        (0x80_0000_0000, 0x1000),
        (virt.base + virt.span(), 0x1000),
    ] {
        assert!(!tables.maps_device(root, start, len), "{start:#x}");
    }

    // One gigabyte per directory, every entry checked before any is written.
    let before = copy_arm(&tables);
    for (pa, len, want) in [
        (low.base, low.span(), MmuError::OutOfEarlyRange),
        (0x4000_0000, 0x1000, MmuError::OutOfEarlyRange),
        (0x7FFF_F000, 0x2000, MmuError::OutOfEarlyRange),
        (0x40_3FF0_0000, 0x20_0000, MmuError::OutOfEarlyRange),
        (virt.base, 0, MmuError::OutOfEarlyRange),
        (0x80_0000_0000, 0x1000, MmuError::OutOfEarlyRange),
        (0x7F_FFFF_F000, 0x2000, MmuError::OutOfEarlyRange),
        (u64::MAX - 0xFFF, 0x2000, MmuError::OutOfEarlyRange),
        (0x41_0000_0000, 0x1000, MmuError::DeviceWindowInUse),
    ] {
        assert_eq!(tables.map_device(root, pa, len), Err(want), "{pa:#x}");
        assert!(same_arm(&tables, &before), "{pa:#x}");
    }
    assert_eq!(
        tables.map_device(root + 1, virt.base, 0x1000),
        Err(MmuError::MisalignedAddress)
    );
    tables.map_device(root, virt.base, virt.span()).unwrap();
    assert!(same_arm(&tables, &before));
    let mut conflict = copy_arm(&tables);
    conflict.l2_dev.entries[127] =
        0x40_0FE0_0000 | DESC_VALID | DESC_AF | DESC_AP_RO_EL1 | DESC_PXN | DESC_UXN;
    let held = copy_arm(&conflict);
    assert_eq!(
        conflict.map_device(root, virt.base - 0x20_0000, 0x40_0000),
        Err(MmuError::DeviceWindowInUse)
    );
    assert!(same_arm(&conflict, &held));
    let mut elsewhere = copy_arm(&tables);
    elsewhere.l1.entries[256] = 0;
    let held = copy_arm(&elsewhere);
    assert_eq!(
        elsewhere.map_device(root, virt.base, 0x1000),
        Err(MmuError::DeviceWindowInUse)
    );
    assert!(same_arm(&elsewhere, &held));
    let mut squatted = copy_arm(&fresh);
    squatted.l1.entries[256] = 0x40_0000_0000 | DESC_VALID | DESC_AF;
    assert_eq!(
        squatted.map_device(root, virt.base, 0x1000),
        Err(MmuError::DeviceWindowInUse)
    );
    tables
        .map_device(root, virt.base + virt.span(), 0x1000)
        .unwrap();
    assert!(tables.maps_device(root, virt.base, virt.span() + 0x20_0000));
    let mut other = copy_arm(&fresh);
    other.map_device(root, 0x10_0000_0000, 0x1000).unwrap();
    assert_eq!(other.l1.entries[64], link);

    // Exactly 64 functions are listed; 65 are refused unlisted.
    for (count, want) in [
        (MAX_FUNCTIONS as u64, Ok(MAX_FUNCTIONS)),
        (MAX_FUNCTIONS as u64 + 1, Err(ScanError::Full(low))),
    ] {
        let space: BTreeMap<u64, u32> = (0..count)
            .flat_map(|i| {
                let page = low.base + ((i / 32) << 20) + ((i % 32) << 15);
                [
                    (page, 0x1001_1af4),
                    (page + 4, 0x0010_0005),
                    (page + 8, 0x0100_0000),
                    (page + 0xC, 0),
                ]
            })
            .collect();
        let mut found = 0;
        let result = scan(
            &[Some(low)],
            &tables,
            root,
            MAIR_VALUE,
            |addr| space.get(&addr).copied().unwrap_or(u32::MAX),
            |_, _| found += 1,
        );
        assert_eq!(result, want);
        assert_eq!(found, want.unwrap_or(0));
        // Every listed function is cleared; the one past the list is not.
        let space = RefCell::new(space);
        let result = quiesce(
            &[Some(low)],
            &tables,
            root,
            MAIR_VALUE,
            |addr| space.borrow().get(&addr).copied().unwrap_or(u32::MAX),
            |addr, value| {
                space.borrow_mut().insert(addr, value);
            },
        );
        let full = Err(ScanError::Quiesce(QuiesceError::Full(low)));
        assert_eq!(result, if want.is_ok() { want } else { full });
        let off = space.borrow().values().filter(|&&v| v == 1).count();
        assert_eq!(off, MAX_FUNCTIONS);
    }

    // One line per function, then the count or the reason; never another id.
    let blk = Present {
        at: at(1),
        vendor: 0x1af4,
        device: 0x1001,
        class: 0x01_0000,
        header: 0,
    };
    assert_eq!(
        function_line("frm03-acpi-max", &second, &blk)
            .unwrap()
            .as_str(),
        "FOS_PCI:function arch=aarch64 attempt=frm03-acpi-max at=0001:00:01.0 id=1af4:1001 class=010000 ok\n"
    );
    for (result, tail) in [
        (Ok(2), "windows=1 functions=2 ok"),
        (Err(ScanError::Mair), "reason=mair fail"),
        (
            Err(ScanError::Unmapped(virt)),
            "reason=window_unmapped fail",
        ),
        (Err(ScanError::Full(virt)), "reason=inventory_full fail"),
    ] {
        assert_eq!(
            inventory_line("a", 1, result).unwrap().as_str(),
            format!("FOS_PCI:inventory arch=aarch64 attempt=a {tail}\n")
        );
    }
    let stuck = PciError::CommandStuck {
        at: at(1),
        wanted: 1,
        read: 5,
    };
    for (result, tail) in [
        (Ok(2), "functions=2 bus_master=0 ok"),
        (Err(ScanError::Mair), "reason=mair fail"),
        (
            Err(ScanError::Unmapped(virt)),
            "reason=window_unmapped fail",
        ),
        (
            Err(ScanError::Quiesce(QuiesceError::Command(stuck))),
            "reason=bus_master_stuck fail",
        ),
        (
            Err(ScanError::Quiesce(QuiesceError::Full(virt))),
            "reason=inventory_full fail",
        ),
    ] {
        assert_eq!(
            quiesce_line("a", result).unwrap().as_str(),
            format!("FOS_PCI:quiesce arch=aarch64 attempt=a {tail}\n")
        );
    }
    for attempt in ["", "a b", "a\n", &"x".repeat(65)] {
        assert!(function_line(attempt, &virt, &blk).is_err());
        assert!(inventory_line(attempt, 1, Ok(2)).is_err());
        assert!(quiesce_line(attempt, Ok(2)).is_err());
    }
}

#[test]
fn fos_op9q_arm_claim_maps_virtio_blk_bars_and_decodes_memory() {
    use fos_frame_aarch64::ecam::{
        ScanError, arp_line, caps_line, claim, claim_line, console_line, nic_line, printed_line,
    };
    use fos_frame_aarch64::mmu::REMAP_GIGABYTE;
    use fos_frame_pci::{Arp, Printed, VIRTIO_BLK, VIRTIO_CONSOLE, VIRTIO_NET};
    use fos_frame_pci::{Bar, CapabilityError, ClaimError, Ecam};
    use std::cell::RefCell;

    let root = 0x4100_0000;
    let mut tables = EarlyArmTables::empty();
    tables
        .build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
            0x4420_1000,
            0x4420_4000,
            [0x4420_5000, 0x4420_a000],
            0x4421_0000,
        )
        .unwrap();
    let virt = Ecam {
        base: 0x40_1000_0000,
        segment: 0,
        start_bus: 0,
        end_bus: 255,
    };
    tables.map_device(root, virt.base, virt.span()).unwrap();
    let plain = copy_arm(&tables);
    // The disk at 00:01.0 as EDK2 leaves it once bus mastering is off: I/O
    // BAR0 at bus address 0, BAR1 in the low device gigabyte, BAR4 at
    // 512 GiB past the 39-bit identity map; I/O decoding on, memory off.
    let blk = virt.base + (1 << 15);
    let mut space = virt_config(virt.base);
    space.insert(blk + 4, 0x0010_0001);
    virtio_caps(&mut space, blk, 5);
    // A network function at 00:02.0 for the second claim: BAR1 beside the
    // disk's, BAR4 in the disk's 2 MiB just past the disk's BAR4.
    let net = virt.base + (2 << 15);
    let mut writable = BTreeMap::new();
    for (offset, mask) in [
        (0x10u64, 0x0000_FFE0u32),
        (0x14, 0xFFFF_F000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0xFFFF_C000),
        (0x24, 0xFFFF_FFFF),
    ] {
        writable.insert(net + offset, mask);
    }
    // A console at 00:03.0 for the third claim: BAR1 beside the network
    // function's, BAR4 in the same 2 MiB.
    let con = virt.base + (3 << 15);
    for (offset, mask) in [
        (0x10u64, 0x0000_FFE0u32),
        (0x14, 0xFFFF_F000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0xFFFF_C000),
        (0x24, 0xFFFF_FFFF),
    ] {
        writable.insert(con + offset, mask);
    }
    for (offset, value, mask) in [
        (0x10u64, 0x0000_0001u32, 0x0000_FFC0u32),
        (0x14, 0x1000_0000, 0xFFFF_F000),
        (0x18, 0, 0),
        (0x1C, 0, 0),
        (0x20, 0x0000_000C, 0xFFFF_C000),
        (0x24, 0x0000_0080, 0xFFFF_FFFF),
    ] {
        space.insert(blk + offset, value);
        writable.insert(blk + offset, mask);
    }
    // Each BAR keeps its size and type bits; a command write keeps status.
    let run_ids = |tables: &mut EarlyArmTables,
                   mair: u64,
                   windows: &[Option<Ecam>],
                   space: &BTreeMap<u64, u32>,
                   ids: &[(u16, u16)]| {
        let after = RefCell::new(space.clone());
        let log = RefCell::new(Vec::new());
        let result = claim(
            Ok(2),
            windows,
            tables,
            root,
            mair,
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
    let run =
        |tables: &mut EarlyArmTables,
         mair: u64,
         windows: &[Option<Ecam>],
         space: &BTreeMap<u64, u32>| { run_ids(tables, mair, windows, space, &VIRTIO_BLK) };
    let bar = |base, len, memory, prefetchable| {
        Some(Bar {
            base,
            len,
            memory,
            prefetchable,
        })
    };
    let remap = REMAP_GIGABYTE << 30;
    let link = (root + 6 * 4096) | DESC_VALID | DESC_TABLE_OR_PAGE;
    // Device-nGnRnE is attribute 0.
    let device = DESC_VALID | DESC_AF | DESC_AP_RW_EL1 | DESC_NG | DESC_PXN | DESC_UXN;

    // BAR1 is reached in place; BAR4 through the remap directory at the
    // last gigabyte. Memory decoding comes on, bus mastering stays off,
    // every BAR keeps its value, and only the disk's BAR and command dwords
    // are written. No other entry changes.
    let mut claimed = copy_arm(&tables);
    let (result, log, after) = run(&mut claimed, MAIR_VALUE, &[Some(virt)], &space);
    let c = result.unwrap().unwrap();
    assert_eq!(
        c.bars,
        [
            bar(0, 0x40, false, false),
            bar(0x1000_0000, 0x1000, true, false),
            None,
            None,
            bar(0x80_0000_0000, 0x4000, true, true),
            None,
        ]
    );
    assert_eq!(
        c.mapped,
        [None, Some(0x1000_0000), None, None, Some(remap), None]
    );
    assert_eq!(c.command, 0x0003);
    assert_eq!(claimed.l1.entries[REMAP_GIGABYTE as usize], link);
    assert_eq!(claimed.l2_remap.entries[0], 0x80_0000_0000 | device);
    assert!(claimed.l2_remap.entries[1..].iter().all(|&e| e == 0));
    let mut undone = copy_arm(&claimed);
    undone.l1.entries[REMAP_GIGABYTE as usize] = 0;
    undone.l2_remap.entries[0] = 0;
    assert!(same_arm(&undone, &plain));
    assert_eq!(claimed.remapped(root, 0x80_0000_0000, 0x4000), Some(remap));
    assert_eq!(claimed.remapped(root, 0x80_0020_0000, 0x1000), None);
    let mut decoded = space.clone();
    decoded.insert(blk + 4, 0x0010_0003);
    assert_eq!(after, decoded);
    assert!(
        log.iter()
            .all(|&(a, _)| (virt.base..virt.base + virt.span()).contains(&a))
    );
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == blk + 4 || (blk + 0x10..=blk + 0x24).contains(&a))
    );

    // A BAR past the 40-bit output limit, or with the remap directory or
    // its L1 slot serving something else, is not mapped; BAR1 still is.
    let mut far = space.clone();
    far.insert(blk + 0x24, 0x100);
    let mut busy = copy_arm(&tables);
    busy.map_remap(root, 0x90_0000_0000, 0x1000).unwrap();
    let mut squatted = copy_arm(&tables);
    squatted.l1.entries[REMAP_GIGABYTE as usize] = remap | device;
    for (name, base, space) in [
        ("past 1 TiB", &plain, &far),
        ("directory busy", &busy, &space),
        ("slot squatted", &squatted, &space),
    ] {
        let mut t = copy_arm(base);
        let (result, _, _) = run(&mut t, MAIR_VALUE, &[Some(virt)], space);
        let mapped = result.unwrap().unwrap().mapped;
        assert_eq!(
            mapped,
            [None, Some(0x1000_0000), None, None, None, None],
            "{name}"
        );
        assert!(same_arm(&t, base), "{name}");
    }

    // A BAR in the device directory's gigabyte is added there at its own
    // address.
    let mut beside = space.clone();
    beside.insert(blk + 0x20, 0x2000_000C);
    beside.insert(blk + 0x24, 0x40);
    let mut t = copy_arm(&tables);
    let (result, _, _) = run(&mut t, MAIR_VALUE, &[Some(virt)], &beside);
    assert_eq!(result.unwrap().unwrap().mapped[4], Some(0x40_2000_0000));
    assert_eq!(t.l2_dev.entries[256], 0x40_2000_0000 | device);
    assert!(t.maps_device(root, 0x40_2000_0000, 0x1000));

    // Bus mastering not shown off everywhere: nothing touched.
    let mut t = copy_arm(&tables);
    let touched = RefCell::new(0);
    let not_quiet = claim(
        Err(ScanError::Mair),
        &[Some(virt)],
        &mut t,
        root,
        MAIR_VALUE,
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
    assert!(same_arm(&t, &plain));

    // No BAR the CPU can reach: BAR1 in RAM's gigabyte and BAR4 past the
    // output limit. Refused with no entry and no command changed.
    let mut unreachable = far.clone();
    unreachable.insert(blk + 0x14, 0x5000_0000);
    let mut t = copy_arm(&tables);
    let (result, _, after) = run(&mut t, MAIR_VALUE, &[Some(virt)], &unreachable);
    assert_eq!(result, Err(ScanError::Claim(ClaimError::Unmapped)));
    assert!(same_arm(&t, &plain));
    assert_eq!(after, unreachable);

    // Refused before any access: MAIR attribute 0 not Device-nGnRnE, or a
    // window the root does not map.
    let unmapped = Ecam {
        base: 0x40_2000_0000,
        ..virt
    };
    for (mair, window, want) in [
        (MAIR_VALUE | 0x04, virt, ScanError::Mair),
        (MAIR_VALUE, unmapped, ScanError::Unmapped(unmapped)),
    ] {
        let mut t = copy_arm(&tables);
        let (result, log, _) = run(&mut t, mair, &[Some(window)], &space);
        assert_eq!((result, log.len()), (Err(want), 0));
        assert!(same_arm(&t, &plain));
    }

    // map_remap: every refusal leaves every table as it was.
    let mut mapped = copy_arm(&tables);
    assert_eq!(mapped.map_remap(root, 0x80_0000_0000, 0x4000), Ok(remap));
    let before = copy_arm(&mapped);
    for (pa, len, want) in [
        (0x80_0000_1000, 0, MmuError::OutOfEarlyRange),
        (0x40_1000_0000, 0x1000, MmuError::OutOfEarlyRange),
        (0x80_3FFF_F000, 0x2000, MmuError::OutOfEarlyRange),
        (0xFF_FFFF_F000, 0x2000, MmuError::OutOfEarlyRange),
        (1 << 40, 0x1000, MmuError::OutOfEarlyRange),
        (u64::MAX - 0xFFF, 0x2000, MmuError::OutOfEarlyRange),
        (0x81_0000_0000, 0x1000, MmuError::DeviceWindowInUse),
    ] {
        assert_eq!(mapped.map_remap(root, pa, len), Err(want), "{pa:#x}");
        assert!(same_arm(&mapped, &before), "{pa:#x}");
    }
    assert_eq!(
        mapped.map_remap(root + 1, 0x80_0000_0000, 0x1000),
        Err(MmuError::MisalignedAddress)
    );
    // Mapping again changes nothing; a neighbour block is added.
    assert_eq!(
        mapped.map_remap(root, 0x80_0000_1000, 0x1000),
        Ok(remap + 0x1000)
    );
    assert!(same_arm(&mapped, &before));
    assert_eq!(
        mapped.map_remap(root, 0x80_0020_0000, 0x1000),
        Ok(remap + 0x20_0000)
    );
    assert_eq!(
        mapped.remapped(root, 0x80_0000_0000, 0x40_0000),
        Some(remap)
    );
    // An entry holding anything else refuses the whole span unwritten.
    let mut odd = copy_arm(&mapped);
    odd.l2_remap.entries[3] = (0x80_0060_0000 | device) | DESC_AP_RO_EL1;
    let before = copy_arm(&odd);
    assert_eq!(
        odd.map_remap(root, 0x80_0040_0000, 0x40_0000),
        Err(MmuError::DeviceWindowInUse)
    );
    assert!(same_arm(&odd, &before));
    assert_eq!(odd.remapped(root, 0x80_0060_0000, 0x1000), None);
    // remapped follows only this bundle's link, inside one gigabyte.
    assert_eq!(mapped.remapped(root + 0x1000, 0x80_0000_0000, 0x1000), None);
    assert_eq!(mapped.remapped(root, 0x80_0000_1000, 0), None);
    assert_eq!(mapped.remapped(root, 0x80_3FFF_F000, 0x2000), None);
    // Entries the walk would accept on both sides of a gigabyte still do
    // not make one span: its addresses would run past 39 bits.
    let mut seam = copy_arm(&mapped);
    seam.l2_remap.entries[511] = 0x80_3FE0_0000 | device;
    seam.l2_remap.entries[0] = 0x80_4000_0000 | device;
    assert_eq!(seam.remapped(root, 0x80_3FFF_F000, 0x2000), None);
    assert_eq!(
        seam.remapped(root, 0x80_3FFF_F000, 0x1000),
        Some(remap + 0x3FFF_F000)
    );
    // A rebuilt root starts with an empty remap directory.
    seam.build_virt_early(
        root + 8192,
        root + 12288,
        root + 16384,
        0x4420_1000,
        0x4420_4000,
        [0x4420_5000, 0x4420_a000],
        0x4421_0000,
    )
    .unwrap();
    assert!(seam.l2_remap.entries.iter().all(|&e| e == 0));
    let mut cut = copy_arm(&mapped);
    cut.l1.entries[REMAP_GIGABYTE as usize] += 0x1000;
    assert_eq!(cut.remapped(root, 0x80_0000_0000, 0x1000), None);

    // The network function, claimed after the disk by its own IDs: its BAR1
    // and BAR4 share the blocks the disk's claim mapped, so both are reached
    // (BAR4 through the remap) and no entry changes. Only its own BAR and
    // command dwords are written. Without one, the same IDs claim nothing
    // and write nothing.
    let mut both = space.clone();
    for (offset, value) in [
        (0u64, 0x1000_1AF4u32),
        (4, 0x0010_0001),
        (8, 0x0200_0000),
        (0xC, 0),
        (0x10, 0x0000_0041),
        (0x14, 0x1000_1000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0x0000_400C),
        (0x24, 0x0000_0080),
    ] {
        both.insert(net + offset, value);
    }
    virtio_caps(&mut both, net, 6);
    let mut t = copy_arm(&tables);
    let (disk, _, after_disk) = run(&mut t, MAIR_VALUE, &[Some(virt)], &both);
    assert_eq!(disk.unwrap().unwrap().function.at.device, 1);
    let with_disk = copy_arm(&t);
    let (nic, log, after_nic) =
        run_ids(&mut t, MAIR_VALUE, &[Some(virt)], &after_disk, &VIRTIO_NET);
    let nic = nic.unwrap().unwrap();
    assert_eq!((nic.function.at.device, nic.function.device), (2, 0x1000));
    assert_eq!(nic.bars[4], bar(0x80_0000_4000, 0x4000, true, true));
    assert_eq!(
        nic.mapped,
        [
            None,
            Some(0x1000_1000),
            None,
            None,
            Some(remap + 0x4000),
            None
        ]
    );
    assert!(same_arm(&t, &with_disk));
    let mut decoded = after_disk.clone();
    decoded.insert(net + 4, 0x0010_0003);
    assert_eq!(after_nic, decoded);
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == net + 4 || (net + 0x10..=net + 0x24).contains(&a))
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
        (0x10, 0x0000_0081),
        (0x14, 0x1000_2000),
        (0x18, 0),
        (0x1C, 0),
        (0x20, 0x0000_800C),
        (0x24, 0x0000_0080),
    ] {
        all.insert(con + offset, value);
    }
    virtio_caps(&mut all, con, 7);
    let with_nic = copy_arm(&t);
    let (console, log, after_console) =
        run_ids(&mut t, MAIR_VALUE, &[Some(virt)], &all, &VIRTIO_CONSOLE);
    let console = console.unwrap().unwrap();
    assert_eq!(
        (console.function.at.device, console.function.device),
        (3, 0x1003)
    );
    assert_eq!(console.function.class, 0x07_80_00);
    assert_eq!(
        console.mapped,
        [
            None,
            Some(0x1000_2000),
            None,
            None,
            Some(remap + 0x8000),
            None
        ]
    );
    assert!(same_arm(&t, &with_nic));
    let mut decoded = all.clone();
    decoded.insert(con + 4, 0x0010_0003);
    assert_eq!(after_console, decoded);
    assert!(
        log.iter()
            .filter_map(|&(a, v)| v.map(|_| a))
            .all(|a| a == con + 4 || (con + 0x10..=con + 0x24).contains(&a))
    );
    let mut t = copy_arm(&tables);
    let (result, log, _) = run_ids(
        &mut t,
        MAIR_VALUE,
        &[Some(virt)],
        &after_nic,
        &VIRTIO_CONSOLE,
    );
    assert_eq!(result, Ok(None));
    assert!(log.iter().all(|&(_, v)| v.is_none()));
    assert_eq!(
        console_line("v-1", Ok(Some(&console))).unwrap().as_str(),
        "FOS_PCI:console arch=aarch64 attempt=v-1 at=0000:00:03.0 id=1af4:1003 \
         bar1=0x10002000+0x1000@0x10002000 bar4=0x8000008000+0x4000@0x7fc0008000 command=0x0003 ok\n"
    );
    let printed = Printed {
        bytes: 46,
        digest: 0xFEED,
    };
    assert_eq!(
        printed_line("v-1", Ok(Some((&console, printed))))
            .unwrap()
            .as_str(),
        "FOS_PCI:printed arch=aarch64 attempt=v-1 at=0000:00:03.0 bytes=46 \
         fnv1a64=000000000000feed ok\n"
    );
    assert_eq!(
        printed_line("v-1", Err("console_refused"))
            .unwrap()
            .as_str(),
        "FOS_PCI:printed arch=aarch64 attempt=v-1 reason=console_refused fail\n"
    );
    assert!(console_line("", Ok(None)).is_err());
    assert!(printed_line("", Ok(None)).is_err());
    let mut t = copy_arm(&tables);
    let (result, log, _) = run_ids(&mut t, MAIR_VALUE, &[Some(virt)], &space, &VIRTIO_NET);
    assert_eq!(result, Ok(None));
    assert!(log.iter().all(|&(_, v)| v.is_none()));
    assert!(same_arm(&t, &plain));
    assert_eq!(
        nic_line("v-1", Ok(Some(&nic))).unwrap().as_str(),
        "FOS_PCI:nic arch=aarch64 attempt=v-1 at=0000:00:02.0 id=1af4:1000 \
         bar1=0x10001000+0x1000@0x10001000 bar4=0x8000004000+0x4000@0x7fc0004000 command=0x0003 ok\n"
    );
    assert_eq!(
        nic_line("v-1", Err(ScanError::Mair)).unwrap().as_str(),
        "FOS_PCI:nic arch=aarch64 attempt=v-1 reason=mair fail\n"
    );
    let arp = Arp {
        mac: [0x52, 0x54, 0, 0x12, 0x34, 0x56],
        ip: [10, 0, 2, 15],
        gateway: [10, 0, 2, 2],
        gateway_mac: [0x52, 0x55, 10, 0, 2, 2],
    };
    assert_eq!(
        arp_line("v-1", Ok(Some((&nic, arp)))).unwrap().as_str(),
        "FOS_PCI:arp arch=aarch64 attempt=v-1 at=0000:00:02.0 mac=52:54:00:12:34:56 \
         ip=10.0.2.15 gateway=10.0.2.2 gateway_mac=52:55:0a:00:02:02 ok\n"
    );
    assert!(nic_line("", Ok(None)).is_err());
    assert!(arp_line("", Ok(None)).is_err());

    // The line.
    let line = |result| claim_line("v-1", result).unwrap().as_str().to_owned();
    assert_eq!(
        line(Ok(Some(&c))),
        "FOS_PCI:claim arch=aarch64 attempt=v-1 at=0000:00:01.0 id=1af4:1001 \
         bar1=0x10000000+0x1000@0x10000000 bar4=0x8000000000+0x4000@0x7fc0000000 command=0x0003 ok\n"
    );
    assert_eq!(
        line(Ok(None)),
        "FOS_PCI:claim arch=aarch64 attempt=v-1 at=none ok\n"
    );
    for (error, reason) in [
        (ScanError::NotQuiesced, "not_quiesced"),
        (ScanError::Claim(ClaimError::Unmapped), "bars_unmapped"),
        (ScanError::Mair, "mair"),
    ] {
        assert_eq!(
            line(Err(error)),
            format!("FOS_PCI:claim arch=aarch64 attempt=v-1 reason={reason} fail\n")
        );
    }
    assert!(claim_line("", Ok(None)).is_err());
    assert_eq!(
        caps_line("v-1", Ok(Some(&c))).unwrap().as_str(),
        "FOS_PCI:caps arch=aarch64 attempt=v-1 at=0000:00:01.0 caps=11,09,09,09,09,09 \
         msix=5 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    assert_eq!(
        caps_line("v-1", Ok(Some(&nic))).unwrap().as_str(),
        "FOS_PCI:caps arch=aarch64 attempt=v-1 at=0000:00:02.0 caps=11,09,09,09,09,09 \
         msix=6 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    assert_eq!(
        caps_line("v-1", Ok(Some(&console))).unwrap().as_str(),
        "FOS_PCI:caps arch=aarch64 attempt=v-1 at=0000:00:03.0 caps=11,09,09,09,09,09 \
         msix=7 table=bar1+0x0 pba=bar1+0x800 ok\n"
    );
    assert_eq!(
        caps_line("v-1", Ok(None)).unwrap().as_str(),
        "FOS_PCI:caps arch=aarch64 attempt=v-1 at=none ok\n"
    );
    assert!(caps_line("", Ok(None)).is_err());

    // A capability list that loops refuses the claim: memory decoding goes
    // back off and every register is as it was.
    let mut looping = space.clone();
    looping.insert(blk + 0x40, 0x0110_8409);
    let mut t = copy_arm(&tables);
    let (result, _, after) = run(&mut t, MAIR_VALUE, &[Some(virt)], &looping);
    let refused = ScanError::Claim(ClaimError::Capabilities(CapabilityError::Loop(0x84)));
    assert_eq!(result, Err(refused));
    assert_eq!(after, looping);
    assert_eq!(
        caps_line("v-1", Err(refused)).unwrap().as_str(),
        "FOS_PCI:caps arch=aarch64 attempt=v-1 reason=caps_loop fail\n"
    );
}

/// A MADT with a GICv3 distributor and one GICC of `length` bytes for each
/// `(flags, mpidr)`; the MPIDR is written only when the entry has room.
fn madt_with_giccs(giccs: &[(u32, u64)], length: u8) -> Vec<u8> {
    let mut madt = vec![0u8; 44];
    madt[0..4].copy_from_slice(b"APIC");
    let mut gicd = [0u8; 24];
    gicd[0] = 0x0C;
    gicd[1] = 24;
    gicd[8..16].copy_from_slice(&0x0800_0000u64.to_le_bytes());
    gicd[20] = 3;
    madt.extend_from_slice(&gicd);
    for (i, &(flags, mpidr)) in giccs.iter().enumerate() {
        let mut gicc = vec![0u8; usize::from(length)];
        gicc[0] = 0x0B;
        gicc[1] = length;
        // The CPU interface number and the ACPI processor UID, as QEMU sets them.
        gicc[4..8].copy_from_slice(&(i as u32).to_le_bytes());
        gicc[8..12].copy_from_slice(&(i as u32).to_le_bytes());
        gicc[12..16].copy_from_slice(&flags.to_le_bytes());
        if gicc.len() >= 76 {
            gicc[68..76].copy_from_slice(&mpidr.to_le_bytes());
        }
        madt.extend_from_slice(&gicc);
    }
    let len = madt.len() as u32;
    madt[4..8].copy_from_slice(&len.to_le_bytes());
    finalize_acpi_checksum(&mut madt);
    madt
}

fn madt_cpus(giccs: &[(u32, u64)], length: u8) -> Result<PlatformResources, DiscoveryError> {
    let mut res = PlatformResources::default();
    apply_acpi_table(&madt_with_giccs(giccs, length), &mut res).map(|()| res)
}

/// A `cpu` node with these `reg` cells and further properties.
fn cpu_node(
    reg: &[u32],
    extra: &[(&'static [u8], &'static [u8])],
) -> Vec<(&'static [u8], Vec<u8>)> {
    let cells = reg.iter().flat_map(|c| c.to_be_bytes()).collect();
    let mut node = vec![(b"device_type".as_slice(), b"cpu\0".to_vec())];
    if !reg.is_empty() {
        node.push((b"reg".as_slice(), cells));
    }
    node.extend(extra.iter().map(|&(name, value)| (name, value.to_vec())));
    node
}

#[test]
fn fos_w4qs_aarch64_smp_lists_the_enabled_processors_either_description_gives() {
    use fos_frame_aarch64::discovery::MAX_CPUS;
    use fos_frame_aarch64::smp::{affinity, mpidr, number, own_affinity, sgi_target, slot_of};

    // Affinity: Aff3 (bits 39:32) and Aff2..Aff0 (bits 23:0) pack into 32
    // bits and back; any other bit refuses a description's MPIDR, while a
    // live MPIDR_EL1 drops its flags.
    assert_eq!(affinity(0x0000_0001_0002_0304), Some(0x0102_0304));
    assert_eq!(mpidr(0x0102_0304), 0x0000_0001_0002_0304);
    // The register that raises an interrupt there has the fields elsewhere.
    assert_eq!(
        sgi_target(0x0102_0304),
        1 << 48 | 2 << 32 | 3 << 16 | 1 << 4
    );
    assert_eq!(sgi_target(0xFF00_005B), 0xFF << 48 | 5 << 44 | 1 << 11);
    assert_eq!(sgi_target(0), 1);
    // Whichever slot the boot processor has: it is 0, and the numbers of the
    // others go on from there in their order.
    for listed in 1..=8 {
        for boot in 0..listed {
            let others = (0..listed).filter(|&slot| slot != boot);
            let numbers: Vec<_> = others.map(|slot| number(slot, boot)).collect();
            assert_eq!(number(boot, boot), 0);
            assert_eq!(numbers, (1..listed).collect::<Vec<_>>(), "boot slot {boot}");
            for slot in 0..listed {
                assert_eq!(slot_of(number(slot, boot), boot), slot, "boot slot {boot}");
            }
        }
    }
    assert_eq!(affinity(0xFF_00FF_FFFF), Some(u32::MAX));
    for bit in [24, 30, 31, 40, 63] {
        assert_eq!(affinity(1 << bit), None, "bit {bit}");
    }
    assert_eq!(own_affinity(0x8100_0003 | (1 << 30) | (1 << 40)), 3);
    assert_eq!(own_affinity(0x0000_0002_8000_0105), 0x0200_0105);

    // ACPI: enabled GICCs only, in MADT order; disabled and online-capable
    // entries are not started.
    let giccs = [
        (1, 0x0),
        (0, 0x2),
        (1, 0x0000_0001_0000_0101),
        (8, 0x3),
        (1 | 8, 0x1),
    ];
    let acpi = madt_cpus(&giccs, 80).unwrap();
    assert_eq!(acpi.cpus.ids(), &[0, 0x0100_0101, 1]);
    assert_eq!(acpi.cpus.listed(), 3);
    assert_eq!(acpi.gicd_base, 0x0800_0000);
    // ACPI 5.1's 76 bytes carry the MPIDR; anything shorter refuses the MADT.
    assert_eq!(madt_cpus(&giccs, 76).unwrap().cpus, acpi.cpus);
    for short in [40, 68, 75] {
        assert_eq!(
            madt_cpus(&giccs, short),
            Err(DiscoveryError::Truncated),
            "{short}"
        );
    }
    for (giccs, why) in [
        (&[(1, 0x0), (1, 0x8000_0001)][..], "flag bit 31"),
        (&[(1, 0x0), (1, 0x0100_0000)][..], "MT bit 24"),
        (&[(1, 0x0), (1, 0x100_0000_0000)][..], "bit 40"),
        (&[(1, 0x5), (1, 0x5)][..], "listed twice"),
    ] {
        assert_eq!(
            madt_cpus(giccs, 80),
            Err(DiscoveryError::UnsupportedStructure),
            "{why}"
        );
    }
    // A disabled entry is not listed, so neither its bits nor a repeat count.
    let quiet = madt_cpus(&[(1, 0x5), (0, 0x5), (0, 0x8000_0000)], 80).unwrap();
    assert_eq!(quiet.cpus.ids(), &[5]);
    // Past MAX_CPUS only the count goes on.
    let many: Vec<_> = (0..MAX_CPUS as u64 + 2).map(|i| (1, i)).collect();
    let crowd = madt_cpus(&many, 80).unwrap();
    assert_eq!(crowd.cpus.listed(), MAX_CPUS + 2);
    assert_eq!(crowd.cpus.ids().len(), MAX_CPUS);
    assert_eq!(crowd.cpus.ids()[MAX_CPUS - 1], MAX_CPUS as u32 - 1);

    // Device Tree: `cpu` nodes by `reg`, one cell or two; status and method
    // rule a node out, and other device types are not processors.
    let mut memory = vec![(b"device_type".as_slice(), b"memory\0".to_vec())];
    memory.push((b"reg".as_slice(), vec![0; 16]));
    let nodes = [
        cpu_node(&[0], &[]),
        cpu_node(&[0x1, 0x101], &[(b"status", b"okay\0")]),
        cpu_node(&[4], &[(b"status", b"disabled\0")]),
        cpu_node(&[5], &[(b"enable-method", b"spin-table\0")]),
        cpu_node(&[1], &[(b"enable-method", b"psci\0"), (b"status", b"ok\0")]),
        cpu_node(&[], &[(b"status", b"fail\0")]),
        memory,
    ];
    let tree = parse_dtb(&build_dtb_with(&nodes)).unwrap();
    assert_eq!(tree.cpus, acpi.cpus);
    for (node, why) in [
        (cpu_node(&[], &[]), "no reg"),
        (cpu_node(&[0, 0, 0], &[]), "three cells"),
        (cpu_node(&[0x0100_0000], &[]), "MT bit 24"),
        (cpu_node(&[0x100, 0], &[]), "bit 40"),
        (cpu_node(&[0], &[]), "listed twice"),
    ] {
        let refused = [cpu_node(&[0], &[(b"enable-method", b"psci\0")]), node];
        assert_eq!(
            parse_dtb(&build_dtb_with(&refused)),
            Err(DiscoveryError::UnsupportedStructure),
            "{why}"
        );
    }
    let mut odd = cpu_node(&[], &[]);
    odd.push((b"reg".as_slice(), vec![0; 3]));
    assert_eq!(
        parse_dtb(&build_dtb_with(&[odd])),
        Err(DiscoveryError::UnsupportedStructure)
    );
}

#[test]
fn fos_w4qs_aarch64_smp_plans_reserves_and_records_what_a_secondary_reads() {
    use fos_frame_aarch64::discovery::{Cpus, MAX_CPUS};
    use fos_frame_aarch64::smp::{
        ApPlan, Boot, MAX_APS, STACK_BASE, STACK_BYTES, STACK_LIMIT, SmpRefusal, Wait, context,
        layout,
    };
    use std::cell::RefCell;

    let list = |mpidrs: &[u64]| {
        let mut cpus = Cpus::default();
        for &m in mpidrs {
            cpus.push(m).unwrap();
        }
        cpus
    };
    let four = list(&[0, 1, 2, 3]);
    let other = list(&[0, 1, 2, 4]);
    let plan = ApPlan::new(Some(&four), None).unwrap();
    assert_eq!(plan.ids(), &[0, 1, 2, 3]);
    assert_eq!(plan.listed(), 4);
    assert_eq!(ApPlan::new(None, Some(&four)), Ok(plan));
    assert_eq!(ApPlan::new(Some(&four), Some(&four)), Ok(plan));
    assert_eq!(
        ApPlan::new(Some(&four), Some(&other)),
        Err(SmpRefusal::AcpiDtbMismatch)
    );
    assert_eq!(
        ApPlan::new(Some(&four), Some(&list(&[0, 1, 2]))),
        Err(SmpRefusal::AcpiDtbMismatch)
    );
    assert_eq!(ApPlan::new(None, None).unwrap().listed(), 0);
    assert_eq!(MAX_APS, MAX_CPUS - 1);
    let full = list(&(0..MAX_CPUS as u64).collect::<Vec<_>>());
    assert_eq!(ApPlan::new(Some(&full), None).unwrap().listed(), MAX_CPUS);
    let mut over = full;
    over.push(0x100).unwrap();
    assert_eq!(
        ApPlan::new(Some(&over), None),
        Err(SmpRefusal::OverLimit(MAX_CPUS + 1))
    );

    // Two pages per listed processor, the reader's included, in one run of
    // 1-2 GiB. Only the reader: nothing reserved and nothing to map.
    let asked = RefCell::new(Vec::new());
    let reserve = |plan: ApPlan, base: Option<u64>| {
        plan.reserve(|pages, below| {
            asked.borrow_mut().push((pages, below));
            base
        })
    };
    let alone = ApPlan::new(Some(&list(&[7])), None).unwrap();
    let alone = reserve(alone, Some(STACK_BASE)).unwrap();
    assert!(asked.borrow().is_empty());
    assert_eq!(alone.stacks(), 0);
    assert!(alone.memory_mapped(|_, _| false));
    assert_eq!(alone.boot(1, 2, [3, 5], 4), Err(SmpRefusal::NoPage));

    let base = 0x4800_0000;
    let reserved = reserve(plan, Some(base)).unwrap();
    assert_eq!(*asked.borrow(), [(8, STACK_LIMIT)]);
    assert_eq!(
        (reserved.stacks(), reserved.stack_bytes()),
        (base, 4 * STACK_BYTES)
    );
    let seen = RefCell::new(Vec::new());
    assert!(reserved.memory_mapped(|start, len| {
        seen.borrow_mut().push((start, len));
        true
    }));
    assert_eq!(*seen.borrow(), [(base, 4 * STACK_BYTES)]);
    assert!(!reserved.memory_mapped(|_, _| false));
    let top = STACK_LIMIT - 4 * STACK_BYTES;
    assert_eq!(reserve(plan, Some(top)).unwrap().stacks(), top);
    assert_eq!(
        reserve(plan, Some(STACK_BASE)).unwrap().stacks(),
        STACK_BASE
    );
    for bad in [
        None,
        Some(0),
        Some(STACK_BASE - 4096),
        Some(base + 8),
        Some(top + 4096),
        Some(!0xFFF),
    ] {
        assert_eq!(reserve(plan, bad), Err(SmpRefusal::NoPage), "{bad:?}");
    }
    assert_eq!(plan.boot(1, 2, [3, 5], 4), Err(SmpRefusal::NoPage));

    // The record the entry reads with its MMU off, word by word.
    let boot = reserved
        .boot(
            0xFF00,
            0x2_0080_3519,
            [0x4010_0000, 0x4020_0000],
            0x3058_1985,
        )
        .unwrap();
    assert_eq!(
        boot,
        Boot {
            mair: 0xFF00,
            tcr: 0x2_0080_3519,
            ttbr0: 0x4010_0000,
            ttbr1: 0x4020_0000,
            sctlr: 0x3058_1985,
            stacks: base,
            count: 4,
        }
    );
    let words = boot.words();
    assert_eq!(words.len(), layout::WORDS);
    for (offset, value) in [
        (layout::MAIR, boot.mair),
        (layout::TCR, boot.tcr),
        (layout::TTBR0, boot.ttbr0),
        (layout::SCTLR, boot.sctlr),
        (layout::STACKS, boot.stacks),
        (layout::COUNT, boot.count),
        (layout::TTBR1, boot.ttbr1),
    ] {
        assert_eq!(offset % 8, 0);
        assert_eq!(words[offset / 8], value, "offset {offset}");
    }
    assert_eq!(context(5, 0xBEEF), 0xBEEF_0000_0005);
    assert_eq!(context(MAX_APS, 0), MAX_APS as u64);
    let wait = Wait::reports(62_500_000);
    assert_eq!((wait.window, wait.reserve), (31_250_000, 625_000_000));
}

/// How a modeled processor answers `CPU_ON`.
#[derive(Clone, Copy, Debug)]
enum Arrival {
    /// Swaps in a report of `id` this many ticks later, from open only.
    After(u64, u32),
    /// The same, stamped with another generation.
    Stamped(u64, u16),
    /// Overwrites its word with another generation's report.
    Rogue(u64, u16),
    Never,
    /// PSCI refuses with this status.
    Refused(i64),
}

/// A machine whose processors answer `CPU_ON` after set delays, each answer
/// one swap of its word, on a counter advancing `step` per read.
struct ArmModel {
    answers: Vec<(u64, Arrival)>,
    words: Vec<u64>,
    now: u64,
    step: u64,
    pending: Vec<(u64, usize, Arrival, u16, u32)>,
    calls: Vec<(u64, u64, u64)>,
    swaps: Vec<(usize, bool)>,
}

impl ArmModel {
    fn new(answers: &[(u64, Arrival)], step: u64) -> Self {
        Self {
            answers: answers.to_vec(),
            words: vec![0; 8],
            now: 0,
            step,
            pending: Vec::new(),
            calls: Vec::new(),
            swaps: Vec::new(),
        }
    }

    fn arrive(&mut self) {
        use fos_frame_aarch64::smp::slot;
        let now = self.now;
        let (due, later): (Vec<_>, Vec<_>) = self.pending.drain(..).partition(|p| p.0 <= now);
        self.pending = later;
        for (_, at, arrival, generation, own) in due {
            let word = &mut self.words[at];
            let (from, to) = match arrival {
                Arrival::After(_, id) => (slot::open(generation), slot::reported(generation, id)),
                Arrival::Stamped(_, stamp) => (slot::open(stamp), slot::reported(stamp, own)),
                Arrival::Rogue(_, stamp) => (*word, slot::reported(stamp, own)),
                Arrival::Never | Arrival::Refused(_) => continue,
            };
            let landed = *word == from;
            if landed {
                *word = to;
            }
            self.swaps.push((at, landed));
        }
    }
}

impl fos_frame_aarch64::smp::Machine for ArmModel {
    fn cpu_on(&mut self, mpidr: u64, context: u64) -> i64 {
        use fos_frame_aarch64::smp::{affinity, slot};
        let (at, generation) = ((context & 0xFFFF_FFFF) as usize, (context >> 32) as u16);
        assert_eq!(self.words[at], slot::open(generation), "opened first");
        self.calls.push((mpidr, context, self.now));
        let arrival = self
            .answers
            .iter()
            .find(|a| a.0 == mpidr)
            .map_or(Arrival::Never, |a| a.1);
        let delay = match arrival {
            Arrival::Refused(status) => return status,
            Arrival::Never => return 0,
            Arrival::After(d, _) | Arrival::Stamped(d, _) | Arrival::Rogue(d, _) => d,
        };
        let own = affinity(mpidr).unwrap();
        self.pending
            .push((self.now + delay, at, arrival, generation, own));
        0
    }

    fn count(&mut self) -> u64 {
        self.now += self.step;
        self.arrive();
        self.now
    }

    fn open(&mut self, slot: usize, word: u64) {
        self.words[slot] = word;
    }

    fn read(&mut self, slot: usize) -> u64 {
        self.words[slot]
    }

    fn close(&mut self, slot: usize, from: u64, to: u64) -> Result<u64, u64> {
        let word = self.words[slot];
        if word == from {
            self.words[slot] = to;
            Ok(word)
        } else {
            Err(word)
        }
    }
}

#[test]
fn fos_w4qs_aarch64_smp_starts_each_processor_through_cpu_on_inside_its_window() {
    use fos_frame_aarch64::discovery::Cpus;
    use fos_frame_aarch64::smp::{
        ApPlan, SmpRefusal, SmpReport, Wait, context, mpidr, slot, start,
    };

    const STEP: u64 = 5;
    const WAIT: u64 = 50;
    const ALONE: Wait = Wait {
        window: WAIT,
        reserve: 0,
    };
    const GEN: u16 = 0x0203;
    let plan_of = |ids: &[u32]| {
        let mut cpus = Cpus::default();
        for &id in ids {
            cpus.push(mpidr(id)).unwrap();
        }
        ApPlan::new(Some(&cpus), None).unwrap()
    };

    // Every other processor answers inside its window; the reader, listed
    // third, is never started and its word never touched.
    let ids = [0x0000_0000, 0x0000_0101, 0x0100_0000, 0x0100_0203];
    let plan = plan_of(&ids);
    let mut m = ArmModel::new(
        &[
            (mpidr(ids[0]), Arrival::After(3 * STEP, ids[0])),
            (mpidr(ids[1]), Arrival::After(0, ids[1])),
            (mpidr(ids[3]), Arrival::After(WAIT - STEP, ids[3])),
        ],
        STEP,
    );
    m.words[2] = 0xDEAD;
    let report = start(&plan, ids[2], GEN, ALONE, &mut m).unwrap();
    assert_eq!(
        report,
        SmpReport {
            listed: 4,
            started: 3,
            ..SmpReport::new(4)
        }
    );
    assert!(report.complete());
    let started: Vec<_> = m.calls.iter().map(|c| (c.0, c.1)).collect();
    assert_eq!(
        started,
        [
            (mpidr(ids[0]), context(0, GEN)),
            (mpidr(ids[1]), context(1, GEN)),
            (mpidr(ids[3]), context(3, GEN)),
        ]
    );
    assert_eq!(m.words[2], 0xDEAD);
    for at in [0, 1, 3] {
        assert_eq!(m.words[at], slot::reported(GEN, ids[at]));
    }
    // Each answer ends its wait: the next start follows its report.
    assert_eq!(m.calls[1].2 - m.calls[0].2, 3 * STEP);
    assert_eq!(m.calls[2].2 - m.calls[1].2, STEP);

    // The ways a processor fails to join, in one start. Leftover reports of
    // this generation count for nothing: each word is opened before CPU_ON.
    let ids = [0, 1, 2, 3, 4, 5, 6, 7];
    let plan = plan_of(&ids);
    let mut m = ArmModel::new(
        &[
            (1, Arrival::Refused(-2)),
            (2, Arrival::Never),
            (3, Arrival::After(WAIT + 2 * STEP, 3)),
            (4, Arrival::After(WAIT + STEP, 4)),
            (5, Arrival::After(STEP, 0x0100_0000)),
            (6, Arrival::Stamped(STEP, GEN - 1)),
            (7, Arrival::Rogue(STEP, GEN - 1)),
        ],
        STEP,
    );
    for (at, &id) in ids.iter().enumerate().skip(1) {
        m.words[at] = slot::reported(GEN, id);
    }
    let report = start(&plan, 0, GEN, ALONE, &mut m).unwrap();
    assert_eq!(
        report,
        SmpReport {
            listed: 8,
            started: 1,
            missing: 5,
            first_missing: Some(1),
            mismatched: 1,
            first_mismatched: Some(5),
        }
    );
    assert!(!report.complete());
    let when = |target: u64| m.calls.iter().find(|c| c.0 == target).unwrap().2;
    // A refusal is missing at once, its word closed; silence takes the window.
    assert_eq!(when(2), when(1));
    assert_eq!(m.words[1], slot::closed(GEN));
    assert_eq!(when(3) - when(2), WAIT + STEP);
    assert_eq!(m.words[2], slot::closed(GEN));
    // Late by one step: closed first, so its swap fails and it stays out.
    assert_eq!(m.words[3], slot::closed(GEN));
    assert!(m.swaps.contains(&(3, false)));
    // Just as the wait ends: the report beats the close and counts.
    assert_eq!(m.words[4], slot::reported(GEN, 4));
    assert!(m.swaps.contains(&(4, true)));
    assert_eq!(m.words[5], slot::reported(GEN, 0x0100_0000));
    // Another generation's stamp never swaps; a report forced in under one
    // is found by the close and still not counted.
    assert!(m.swaps.contains(&(6, false)));
    assert_eq!(m.words[6], slot::closed(GEN));
    assert_eq!(m.words[7], slot::reported(GEN - 1, 7));
    assert_eq!(m.words[0], 0);
    assert!(m.pending.is_empty());

    // Unlisted reader: nothing starts. Alone: nothing to start or wait for.
    let mut m = ArmModel::new(&[], STEP);
    let plan = plan_of(&[1, 2]);
    assert_eq!(
        start(&plan, 0, GEN, ALONE, &mut m),
        Err(SmpRefusal::ReaderUnlisted)
    );
    let alone = plan_of(&[9]);
    assert_eq!(start(&alone, 9, GEN, ALONE, &mut m), Ok(SmpReport::new(1)));
    assert!(m.calls.is_empty());
    assert_eq!((m.now, m.words), (0, vec![0; 8]));
}

/// On a crowded host a processor can report long after its `CPU_ON`. It joins
/// as long as the reserve of the start lasts, and silent ones do not add up.
#[test]
fn fos_gmu0o_3_2_aarch64_smp_waits_for_late_processors_out_of_one_reserve() {
    use fos_frame_aarch64::discovery::Cpus;
    use fos_frame_aarch64::smp::{ApPlan, SmpReport, Wait, slot, start};

    let mut cpus = Cpus::default();
    for id in 0..7 {
        cpus.push(id).unwrap();
    }
    let plan = ApPlan::new(Some(&cpus), None).unwrap();
    let wait = Wait {
        window: 50,
        reserve: 100,
    };
    let answers = [
        (1, Arrival::After(110, 1)),
        // This one costs nothing of what is left.
        (2, Arrival::After(45, 2)),
        (3, Arrival::After(80, 3)),
        // 20 are left, and it needs more.
        (4, Arrival::After(85, 4)),
        (5, Arrival::After(45, 5)),
        (6, Arrival::Never),
    ];
    let mut m = ArmModel::new(&answers, 5);
    let report = start(&plan, 0, 1, wait, &mut m).unwrap();
    assert_eq!(
        report,
        SmpReport {
            started: 4,
            missing: 2,
            first_missing: Some(4),
            ..SmpReport::new(7)
        }
    );
    assert_eq!(m.words[4], slot::closed(1));

    // Nobody answers: a window for each, and one reserve for all. The clock is
    // read once before each wait begins.
    let mut m = ArmModel::new(&[], 5);
    let report = start(&plan, 0, 1, wait, &mut m).unwrap();
    assert_eq!((report.started, report.missing), (0, 6));
    assert_eq!(m.now, 6 * (5 + 50) + 100);
}

#[test]
fn fos_w4qs_aarch64_smp_line_reports_counts_missing_and_refusals() {
    use fos_frame_aarch64::smp::{SmpRefusal, SmpReport, smp_line};

    let line = |r: Result<SmpReport, SmpRefusal>| smp_line("a-1", &r).unwrap().as_str().to_owned();
    assert_eq!(
        line(Ok(SmpReport::new(1))),
        "FOS_SMP:start arch=aarch64 attempt=a-1 listed=1 started=0 online=1 ok\n"
    );
    let mut full = SmpReport::new(4);
    for id in 1..4 {
        full.count(id, Some(id));
    }
    assert_eq!(
        line(Ok(full)),
        "FOS_SMP:start arch=aarch64 attempt=a-1 listed=4 started=3 online=4 ok\n"
    );
    let mut short = SmpReport::new(5);
    short.count(1, Some(1));
    short.count(2, None);
    short.count(0x0100_0003, Some(3));
    short.count(4, None);
    assert_eq!(
        line(Ok(short)),
        "FOS_SMP:start arch=aarch64 attempt=a-1 listed=5 started=1 online=2 missing=2 first_missing=2 mismatched=1 first_mismatched=16777219 fail\n"
    );
    // A processor that joins as another fails the start with none missing.
    let mut other = SmpReport::new(3);
    other.count(1, Some(1));
    other.count(2, Some(0x0100_0002));
    assert_eq!(
        line(Ok(other)),
        "FOS_SMP:start arch=aarch64 attempt=a-1 listed=3 started=1 online=2 mismatched=1 first_mismatched=2 fail\n"
    );
    for (refusal, text) in [
        (SmpRefusal::AcpiDtbMismatch, "reason=acpi_dtb_mismatch fail"),
        (SmpRefusal::NoPage, "reason=no_page fail"),
        (SmpRefusal::ReaderUnlisted, "reason=reader_unlisted fail"),
        (
            SmpRefusal::OverLimit(130),
            "reason=over_limit listed=130 fail",
        ),
    ] {
        assert_eq!(
            line(Err(refusal)),
            format!("FOS_SMP:start arch=aarch64 attempt=a-1 {text}\n")
        );
    }
}

// FRM.07 topology (`fos-m65l`): PPTT, SRAT and SLIT, and the device tree's
// `cpu-map`, `numa-node-id` and distance map.

/// A raw PPTT processor node: flags, the parent's offset (0 for none), the
/// ID, and its private resources.
fn pptt_node(flags: u32, parent: usize, id: u32, private: &[u32]) -> Vec<u8> {
    let mut e = vec![0u8; 20];
    e[1] = (20 + 4 * private.len()) as u8;
    e[4..8].copy_from_slice(&flags.to_le_bytes());
    e[8..12].copy_from_slice(&(parent as u32).to_le_bytes());
    e[12..16].copy_from_slice(&id.to_le_bytes());
    e[16..20].copy_from_slice(&(private.len() as u32).to_le_bytes());
    for p in private {
        e.extend_from_slice(&p.to_le_bytes());
    }
    e
}

/// A table's length and checksum set.
fn acpi_seal(mut t: Vec<u8>) -> Vec<u8> {
    let len = t.len() as u32;
    t[4..8].copy_from_slice(&len.to_le_bytes());
    finalize_acpi_checksum(&mut t);
    t
}

/// A PPTT of these raw entries.
fn pptt_raw(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut t = vec![0u8; 36];
    t[..4].copy_from_slice(b"PPTT");
    t[8] = 2;
    for e in entries {
        t.extend_from_slice(e);
    }
    acpi_seal(t)
}

/// Where processor node `i` of [`pptt_table`] starts.
const fn pptt_at(i: usize) -> usize {
    36 + 20 * i
}

/// A PPTT of processor nodes `(flags, parent index, id)`, 20 bytes each.
fn pptt_table(nodes: &[(u32, Option<usize>, u32)]) -> Vec<u8> {
    let entries: Vec<_> = nodes
        .iter()
        .map(|&(flags, parent, id)| pptt_node(flags, parent.map_or(0, pptt_at), id, &[]))
        .collect();
    pptt_raw(&entries)
}

// PPTT flags: physical package, ID valid, thread, leaf, identical.
const PKG: u32 = 0x1;
const ID: u32 = 0x2;
const THR: u32 = 0x4;
const LEAF: u32 = 0x8;
const SAME: u32 = 0x10;

/// QEMU virt's PPTT with one processor: the leaf sits right under the socket.
fn virt_pptt_1() -> Vec<u8> {
    pptt_table(&[
        (PKG | SAME, None, 0),
        (PKG | SAME, Some(0), 0),
        (ID | LEAF, Some(1), 0),
    ])
}

/// QEMU virt's PPTT for `-smp 8,sockets=2,clusters=1,cores=2,threads=2`: a
/// root package, then per socket a package, a cluster, two cores and two
/// threads each, UIDs 0 to 7. The sockets start at 56 and 216.
fn virt_pptt_8() -> Vec<u8> {
    let mut nodes = vec![(PKG | SAME, None, 0)];
    let mut uid = 0;
    for socket in 0..2 {
        let s = nodes.len();
        nodes.push((PKG | SAME, Some(0), socket));
        let c = nodes.len();
        nodes.push((SAME, Some(s), 0));
        for core in 0..2 {
            let k = nodes.len();
            nodes.push((SAME, Some(c), core));
            for _ in 0..2 {
                nodes.push((ID | THR | LEAF, Some(k), uid));
                uid += 1;
            }
        }
    }
    pptt_table(&nodes)
}

fn srat_table(entries: &[Vec<u8>]) -> Vec<u8> {
    let mut t = vec![0u8; 48];
    t[..4].copy_from_slice(b"SRAT");
    t[8] = 3;
    t[36] = 1;
    for e in entries {
        t.extend_from_slice(e);
    }
    acpi_seal(t)
}

fn gicc_affinity(domain: u32, uid: u32, flags: u32) -> Vec<u8> {
    let mut e = vec![0u8; 18];
    e[0] = 3;
    e[1] = 18;
    e[2..6].copy_from_slice(&domain.to_le_bytes());
    e[6..10].copy_from_slice(&uid.to_le_bytes());
    e[10..14].copy_from_slice(&flags.to_le_bytes());
    e
}

fn memory_affinity(domain: u32, base: u64, length: u64, flags: u32) -> Vec<u8> {
    let mut e = vec![0u8; 40];
    e[0] = 1;
    e[1] = 40;
    e[2..6].copy_from_slice(&domain.to_le_bytes());
    e[8..16].copy_from_slice(&base.to_le_bytes());
    e[16..24].copy_from_slice(&length.to_le_bytes());
    e[28..32].copy_from_slice(&flags.to_le_bytes());
    e
}

fn slit_table(n: u64, distances: &[u8]) -> Vec<u8> {
    let mut t = vec![0u8; 44];
    t[..4].copy_from_slice(b"SLIT");
    t[8] = 1;
    t[36..44].copy_from_slice(&n.to_le_bytes());
    t.extend_from_slice(distances);
    acpi_seal(t)
}

/// QEMU virt's ACPI tables with these GICCs, then `extra`: the RSDP at
/// 0x6000, the XSDT at 0x4100_0000, and table `i` at `0x1_0000 * (i + 1)`
/// (SPCR, MADT, GTDT, FADT, then the extras from 0x5_0000).
fn virt_acpi(giccs: &[(u32, u64)], extra: &[Vec<u8>]) -> BTreeMap<u64, Vec<u8>> {
    let mut spcr = vec![0u8; 80];
    spcr[..4].copy_from_slice(b"SPCR");
    spcr[36] = 3;
    spcr[44..52].copy_from_slice(&0x0900_0000u64.to_le_bytes());
    let mut gtdt = vec![0u8; 96];
    gtdt[..4].copy_from_slice(b"GTDT");
    gtdt[56..60].copy_from_slice(&30u32.to_le_bytes());
    let mut fadt = vec![0u8; 140];
    fadt[..4].copy_from_slice(b"FACP");
    fadt[129..131].copy_from_slice(&3u16.to_le_bytes());
    let mut tables = vec![
        acpi_seal(spcr),
        madt_with_giccs(giccs, 80),
        acpi_seal(gtdt),
        acpi_seal(fadt),
    ];
    tables.extend(extra.iter().cloned());
    let mut memory = BTreeMap::new();
    let mut xsdt = vec![0u8; 36];
    xsdt[..4].copy_from_slice(b"XSDT");
    xsdt[8] = 1;
    for (i, table) in tables.into_iter().enumerate() {
        let at = 0x1_0000 * (i as u64 + 1);
        xsdt.extend_from_slice(&at.to_le_bytes());
        memory.insert(at, table);
    }
    memory.insert(0x4100_0000, acpi_seal(xsdt));
    let mut rsdp = vec![0u8; 36];
    rsdp[..8].copy_from_slice(b"RSD PTR ");
    rsdp[15] = 2;
    rsdp[20..24].copy_from_slice(&36u32.to_le_bytes());
    rsdp[24..32].copy_from_slice(&0x4100_0000u64.to_le_bytes());
    let sum20: u8 = rsdp[..20].iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[8] = 0u8.wrapping_sub(sum20);
    let sum36: u8 = rsdp.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    rsdp[32] = 0u8.wrapping_sub(sum36);
    memory.insert(0x6000, rsdp);
    memory
}

fn discover(memory: &BTreeMap<u64, Vec<u8>>) -> Result<PlatformResources, DiscoveryError> {
    discover_acpi(0x6000, |addr, size| memory.get(&addr)?.get(..size))
}

/// Processors listed `(mpidr, name, numa-node-id)`, in order.
fn listing(
    cpus: &[(u64, u32, Option<u32>)],
) -> (
    fos_frame_aarch64::discovery::Cpus,
    fos_frame_aarch64::discovery::CpuNames,
) {
    let mut list = fos_frame_aarch64::discovery::Cpus::default();
    let mut names = fos_frame_aarch64::discovery::CpuNames::default();
    for (i, &(mpidr, name, node)) in cpus.iter().enumerate() {
        list.push(mpidr).unwrap();
        names.set(i, Some(name), node).unwrap();
    }
    (list, names)
}

/// A device-tree `cpu` node with this one-cell `reg`, `phandle` and
/// `numa-node-id`.
fn dt_cpu(reg: u32, phandle: u32, node: Option<u32>) -> DtNode {
    let mut cpu = dt(
        b"cpu@0",
        &[
            (b"device_type", b"cpu\0"),
            (b"reg", &cells(&[reg])),
            (b"enable-method", b"psci\0"),
            (b"phandle", &cells(&[phandle])),
        ],
        Vec::new(),
    );
    if let Some(node) = node {
        cpu.props.push((b"numa-node-id".to_vec(), cells(&[node])));
    }
    cpu
}

/// A `cpu-map` node: a core or thread naming this phandle.
fn dt_leaf(name: &'static [u8], phandle: u32) -> DtNode {
    dt(name, &[(b"cpu", &cells(&[phandle]))], Vec::new())
}

/// A memory node over these ranges, with this raw `numa-node-id`.
fn dt_memory(ranges: &[(u64, u64)], node: Option<&[u8]>) -> DtNode {
    let reg: Vec<u8> = ranges
        .iter()
        .flat_map(|(base, len)| [base.to_be_bytes(), len.to_be_bytes()].concat())
        .collect();
    let mut memory = dt(
        b"memory",
        &[(b"device_type", b"memory\0"), (b"reg", &reg)],
        Vec::new(),
    );
    if let Some(node) = node {
        memory.props.push((b"numa-node-id".to_vec(), node.to_vec()));
    }
    memory
}

/// A distance map with these (from, to, distance) cells.
fn dt_distances(triples: &[u32]) -> DtNode {
    dt(
        b"distance-map",
        &[
            (b"compatible", b"numa-distance-map-v1\0"),
            (b"distance-matrix", &cells(triples)),
        ],
        Vec::new(),
    )
}

/// QEMU virt's device tree with one processor: socket0/cluster0/core0.
fn virt_tree_1() -> Vec<u8> {
    let map = dt(
        b"cpu-map",
        &[],
        vec![dt(
            b"socket0",
            &[],
            vec![dt(b"cluster0", &[], vec![dt_leaf(b"core0", 0x8008)])],
        )],
    );
    build_dtb_tree(&[
        dt(b"cpus", &[], vec![dt_cpu(0, 0x8008, None), map]),
        dt_memory(&[(0x4000_0000, 0x1000_0000)], None),
    ])
}

/// QEMU virt's device tree for the eight processors of [`virt_pptt_8`]
/// over two 128 MiB nodes 21 apart: phandles 0x8008 down to 0x8001.
fn virt_tree_8() -> Vec<u8> {
    const SOCKETS: [&[u8]; 2] = [b"socket0", b"socket1"];
    const CORES: [&[u8]; 2] = [b"core0", b"core1"];
    const THREADS: [&[u8]; 2] = [b"thread0", b"thread1"];
    let mut cpus: Vec<DtNode> = (0..8).map(|i| dt_cpu(i, 0x8008 - i, Some(i / 4))).collect();
    let sockets = (0..2u32)
        .map(|s| {
            let cores = (0..2u32)
                .map(|c| {
                    let threads = (0..2u32)
                        .map(|t| dt_leaf(THREADS[t as usize], 0x8008 - (4 * s + 2 * c + t)))
                        .collect();
                    dt(CORES[c as usize], &[], threads)
                })
                .collect();
            dt(SOCKETS[s as usize], &[], vec![dt(b"cluster0", &[], cores)])
        })
        .collect();
    cpus.push(dt(b"cpu-map", &[], sockets));
    build_dtb_tree(&[
        dt(b"cpus", &[], cpus),
        dt_memory(&[(0x4800_0000, 0x100_0000)], Some(&cells(&[1])[..])),
        dt_memory(&[(0x4000_0000, 0x800_0000)], Some(&cells(&[0])[..])),
        dt_distances(&[0, 0, 10, 0, 1, 21, 1, 0, 21, 1, 1, 10]),
    ])
}

/// The structure-block offsets of the nodes or properties of this name, in
/// tree order.
fn fdt_find(tree: &[u8], name: &str) -> Vec<usize> {
    let word = |o: usize| u32::from_be_bytes(tree[o..o + 4].try_into().unwrap()) as usize;
    let (st, strings) = (word(8), word(12));
    let cstr =
        |o: usize| -> Vec<u8> { tree[o..].iter().take_while(|&&b| b != 0).copied().collect() };
    let mut found = Vec::new();
    let mut at = 0;
    loop {
        match word(st + at) {
            1 => {
                let node = cstr(st + at + 4);
                if node == name.as_bytes() {
                    found.push(at);
                }
                at += 4 + (node.len() + 4) / 4 * 4;
            }
            2 | 4 => at += 4,
            3 => {
                let len = word(st + at + 4);
                if cstr(strings + word(st + at + 8)) == name.as_bytes() {
                    found.push(at);
                }
                at += 12 + len.div_ceil(4) * 4;
            }
            _ => return found,
        }
    }
}

fn lines_of(lines: [fos_frame_aarch64::markers::MarkerBuf; 2]) -> [String; 2] {
    lines.map(|l| l.as_str().to_owned())
}

/// Both `FOS_TOPO:` lines, as the loader makes them from the ACPI tables.
fn acpi_lines(
    attempt: &str,
    res: &PlatformResources,
    boot: u32,
    tables: &fos_frame_aarch64::topology::AcpiTables<'_>,
) -> Result<[fos_frame_aarch64::markers::MarkerBuf; 2], std::fmt::Error> {
    use fos_frame_aarch64::topology::{Source, acpi_numa, acpi_places, topology_lines};
    let cpus = acpi_places(res, boot, tables.pptt);
    topology_lines(attempt, Source::Pptt, &cpus, &acpi_numa(res, tables))
}

/// And from the device tree.
fn tree_lines(
    attempt: &str,
    res: &PlatformResources,
    boot: u32,
    tree: &[u8],
) -> Result<[fos_frame_aarch64::markers::MarkerBuf; 2], std::fmt::Error> {
    use fos_frame_aarch64::topology::{Source, topology_lines, tree_numa, tree_places};
    let cpus = tree_places(res, boot, tree);
    topology_lines(attempt, Source::CpuMap, &cpus, &tree_numa(res, tree))
}

#[test]
fn fos_m65l_aarch64_topology_places_qemu_virt_by_pptt_and_cpu_map() {
    use fos_frame_aarch64::discovery::Named;
    use fos_frame_aarch64::smp::CpuPlace;
    use fos_frame_aarch64::topology::{AcpiTables, Place, Topology, acpi_numa, tree_numa};

    // One processor: its leaf sits under the socket, so the socket is its
    // cluster too. No SRAT gives one node.
    let one = virt_acpi(&[(1, 0)], &[virt_pptt_1()]);
    let res = discover(&one).unwrap();
    assert_eq!(
        (res.pptt, res.srat, res.slit),
        (Named::At(0x5_0000), Named::Absent, Named::Absent)
    );
    assert_eq!(res.cpu_names.name(0), Some(0));
    let read = |addr: u64, size: usize| one.get(&addr)?.get(..size);
    assert_eq!(
        lines_of(acpi_lines("t-1", &res, 0, &AcpiTables::read(&res, read)).unwrap()),
        [
            "FOS_TOPO:cpus arch=aarch64 attempt=t-1 source=pptt cpus=1 packages=1 clusters=1 cores=1 boot=0x0 tiers=unread ok\n",
            "FOS_TOPO:numa arch=aarch64 attempt=t-1 nodes=1 srat=none ok\n",
        ]
    );

    // Two sockets of one cluster of two cores of two threads, over nodes of
    // 128 MiB and 16 MiB 21 apart: the values QEMU's own tables give for
    // the harness's VIRT_NUMA_ARGS.
    let giccs: Vec<_> = (0..8).map(|i| (1, i)).collect();
    let mut affinity: Vec<_> = (0..8).map(|uid| gicc_affinity(uid / 4, uid, 1)).collect();
    affinity.push(memory_affinity(0, 0x4000_0000, 0x800_0000, 1));
    affinity.push(memory_affinity(1, 0x4800_0000, 0x100_0000, 1));
    let tables = [
        virt_pptt_8(),
        srat_table(&affinity),
        slit_table(2, &[10, 21, 21, 10]),
    ];
    let eight = virt_acpi(&giccs, &tables);
    let res = discover(&eight).unwrap();
    assert_eq!(
        (res.pptt, res.srat, res.slit),
        (
            Named::At(0x5_0000),
            Named::At(0x6_0000),
            Named::At(0x7_0000)
        )
    );
    let read = |addr: u64, size: usize| eight.get(&addr)?.get(..size);
    assert_eq!(
        lines_of(acpi_lines("t-8", &res, 0, &AcpiTables::read(&res, read)).unwrap()),
        [
            "FOS_TOPO:cpus arch=aarch64 attempt=t-8 source=pptt cpus=8 packages=2 clusters=2 cores=4 boot=0x0 tiers=unread ok\n",
            "FOS_TOPO:numa arch=aarch64 attempt=t-8 nodes=2 ids=0,1 cpus=4,4 memory=0x8000000,0x1000000 distances=10,21/21,10 ok\n",
        ]
    );
    let topology = Topology::from_pptt(&tables[0], &res.cpus, &res.cpu_names, 5).unwrap();
    let first = Place {
        package: 56,
        cluster: 76,
        core: 96,
    };
    assert_eq!(topology.place(0), Some(first));
    assert_eq!(topology.place(1), Some(first));
    assert_eq!(topology.place(3), Some(Place { core: 156, ..first }));
    assert_eq!(
        topology.place(4),
        Some(Place {
            package: 216,
            cluster: 236,
            core: 256
        })
    );
    assert_eq!((topology.place(8), topology.boot()), (None, 5));
    // As the kernel numbers them: 5 has started the boot and is 0, so 0 to 4 count from 1.
    let numa = acpi_numa(&res, &AcpiTables::read(&res, read)).unwrap();
    let near = CpuPlace {
        cluster: 76,
        node: 0,
    };
    let far = CpuPlace {
        cluster: 236,
        node: 1,
    };
    let seen: Vec<_> = (0..9)
        .map(|number| topology.numbered(number, &res.cpus, numa.as_ref()))
        .collect();
    let want = [far, near, near, near, near, far, far, far].map(Some);
    assert_eq!((&seen[..8], seen[8]), (&want[..], None));
    // Without nodes there is one, and the clusters stay apart.
    let alone = topology.numbered(0, &res.cpus, None);
    assert_eq!(alone, Some(CpuPlace { node: 0, ..far }));

    // The device tree QEMU gives the same machines.
    let tree = virt_tree_1();
    let res = parse_dtb(&tree).unwrap();
    assert_eq!(
        (res.cpu_names.name(0), res.cpu_names.node(0)),
        (Some(0x8008), None)
    );
    assert_eq!(
        lines_of(tree_lines("t-1", &res, 0, &tree).unwrap()),
        [
            "FOS_TOPO:cpus arch=aarch64 attempt=t-1 source=cpu-map cpus=1 packages=1 clusters=1 cores=1 boot=0x0 tiers=unread ok\n",
            "FOS_TOPO:numa arch=aarch64 attempt=t-1 nodes=1 numa-node-id=none ok\n",
        ]
    );
    let tree = virt_tree_8();
    let res = parse_dtb(&tree).unwrap();
    assert_eq!(
        (res.cpu_names.name(7), res.cpu_names.node(7)),
        (Some(0x8001), Some(1))
    );
    assert_eq!(
        lines_of(tree_lines("t-8", &res, 0, &tree).unwrap()),
        [
            "FOS_TOPO:cpus arch=aarch64 attempt=t-8 source=cpu-map cpus=8 packages=2 clusters=2 cores=4 boot=0x0 tiers=unread ok\n",
            "FOS_TOPO:numa arch=aarch64 attempt=t-8 nodes=2 ids=0,1 cpus=4,4 memory=0x8000000,0x1000000 distances=10,21/21,10 ok\n",
        ]
    );
    let topology = Topology::from_cpu_map(&tree, &res.cpus, &res.cpu_names, 7).unwrap();
    let numa = tree_numa(&res, &tree).unwrap();
    let nodes = [0, 1, 4, 5, 7].map(|number| {
        let place = topology.numbered(number, &res.cpus, numa.as_ref());
        place.map(|place| place.node)
    });
    assert_eq!(nodes, [1, 0, 0, 1, 1].map(Some));
    let [zero, one, two, four] = [0, 1, 2, 4].map(|i| topology.place(i).unwrap());
    assert_eq!(zero, one);
    assert_eq!(
        (two.package, two.cluster, two.core == zero.core),
        (zero.package, zero.cluster, false)
    );
    assert_ne!(four.package, zero.package);
}

#[test]
fn fos_m65l_aarch64_topology_counts_noncontiguous_ids_and_asymmetric_siblings() {
    use fos_frame_aarch64::topology::{Place, Topology};

    // Package A: a core of two threads (UIDs 7 and 3) and a core of one
    // (UID 100) right under it. Package B: a cluster with a core of three
    // threads (9, 1000, 42), a leaf whose UID is not listed, and a leaf
    // without a valid ID that repeats UID 9.
    let t = pptt_table(&[
        (PKG, None, 0),
        (0, Some(0), 0),
        (ID | THR | LEAF, Some(1), 7),
        (ID | THR | LEAF, Some(1), 3),
        (ID | LEAF, Some(0), 100),
        (PKG, None, 1),
        (0, Some(5), 0),
        (0, Some(6), 0),
        (ID | THR | LEAF, Some(7), 9),
        (ID | THR | LEAF, Some(7), 1000),
        (ID | THR | LEAF, Some(7), 42),
        (ID | LEAF, Some(6), 5),
        (LEAF, Some(6), 9),
    ]);
    // Listed out of order, with affinities far apart.
    let (cpus, names) = listing(&[
        (0x1_0000_0000, 1000, None),
        (0x0, 7, None),
        (0x2, 100, None),
        (0x101, 9, None),
        (0x1, 3, None),
        (0x2_0000, 42, None),
    ]);
    let topology = Topology::from_pptt(&t, &cpus, &names, 0x101).unwrap();
    assert_eq!(
        (
            topology.cpus(),
            topology.packages(),
            topology.clusters(),
            topology.cores()
        ),
        (6, 2, 2, 3)
    );
    let a = Place {
        package: 36,
        cluster: 36,
        core: 56,
    };
    let b = Place {
        package: 136,
        cluster: 156,
        core: 176,
    };
    let single = Place { core: 116, ..a };
    assert_eq!(
        (0..6)
            .map(|i| topology.place(i).unwrap())
            .collect::<Vec<_>>(),
        [b, a, single, b, a, b]
    );

    // A leaf that is its own package is its own cluster too.
    let (pair, pair_names) = listing(&[(0, 0, None), (1, 1, None)]);
    let flat = pptt_table(&[(PKG | ID | LEAF, None, 0), (PKG | ID | LEAF, None, 1)]);
    let topology = Topology::from_pptt(&flat, &pair, &pair_names, 0).unwrap();
    assert_eq!(
        (topology.place(0), topology.place(1)),
        (
            Some(Place {
                package: 36,
                cluster: 36,
                core: 36
            }),
            Some(Place {
                package: 56,
                cluster: 56,
                core: 56
            })
        )
    );
    assert_eq!((topology.packages(), topology.clusters()), (2, 2));
    // One package of two clusters, read from the second processor: the
    // line gives each count and the reader as listed.
    let split = pptt_table(&[
        (PKG, None, 0),
        (0, Some(0), 0),
        (0, Some(0), 1),
        (ID | LEAF, Some(1), 0),
        (ID | LEAF, Some(2), 1),
    ]);
    let topology = Topology::from_pptt(&split, &pair, &pair_names, 1).unwrap();
    let [line, _] = fos_frame_aarch64::topology::topology_lines(
        "s-2",
        fos_frame_aarch64::topology::Source::Pptt,
        &Ok(topology),
        &Ok(None),
    )
    .unwrap();
    assert_eq!(
        line.as_str(),
        "FOS_TOPO:cpus arch=aarch64 attempt=s-2 source=pptt cpus=2 packages=1 clusters=2 \
         cores=2 boot=0x1 tiers=unread ok\n"
    );

    // The same shape through a cpu-map with no sockets: the map's children
    // are the packages, and a nested cluster holds the core of three.
    let map = dt(
        b"cpu-map",
        &[],
        vec![
            dt(
                b"cluster0",
                &[],
                vec![
                    dt(
                        b"core0",
                        &[],
                        vec![dt_leaf(b"thread0", 0x51), dt_leaf(b"thread1", 0x7)],
                    ),
                    dt_leaf(b"core1", 0x300),
                ],
            ),
            dt(
                b"cluster1",
                &[],
                vec![dt(
                    b"cluster0",
                    &[],
                    vec![dt(
                        b"core7",
                        &[],
                        vec![
                            dt_leaf(b"thread0", 0x9),
                            dt_leaf(b"thread1", 0x2),
                            dt_leaf(b"thread2", 0x1000),
                        ],
                    )],
                )],
            ),
        ],
    );
    let tree = build_dtb_tree(&[dt(
        b"cpus",
        &[],
        vec![
            dt_cpu(0x101, 0x2, None),
            dt_cpu(0, 0x51, None),
            dt_cpu(1, 0x7, None),
            dt_cpu(0x200, 0x300, None),
            dt_cpu(5, 0x1000, None),
            dt_cpu(0x1_0000, 0x9, None),
            map,
        ],
    )]);
    let res = parse_dtb(&tree).unwrap();
    let topology = Topology::from_cpu_map(&tree, &res.cpus, &res.cpu_names, 5).unwrap();
    assert_eq!(
        (
            topology.cpus(),
            topology.packages(),
            topology.clusters(),
            topology.cores()
        ),
        (6, 2, 2, 3)
    );
    let place = |i| topology.place(i).unwrap();
    assert_eq!(
        (place(1), place(4), place(5)),
        (place(2), place(0), place(0))
    );
    let [first, nested] = [
        fdt_find(&tree, "cluster0")[0],
        fdt_find(&tree, "cluster0")[1],
    ];
    assert_eq!(
        (place(1).package, place(1).cluster),
        (first as u32, first as u32)
    );
    assert_eq!(
        (place(3).package, place(3).cluster),
        (first as u32, first as u32)
    );
    assert_ne!(place(3).core, place(1).core);
    assert_eq!(place(0).cluster, nested as u32);
    assert_eq!(place(0).package, fdt_find(&tree, "cluster1")[0] as u32);
}

#[test]
fn fos_m65l_aarch64_topology_refuses_damaged_pptt_and_cpu_map() {
    use fos_frame_aarch64::topology::{
        MAX_DEPTH, PPTT_NODES, Source, Topology, TopologyError, topology_lines,
    };
    use fos_frame_api::acpi::TableError::{self, *};

    let (cpus, names) = listing(&[(0, 0, None)]);
    let cores = |t: &[u8]| Topology::from_pptt(t, &cpus, &names, 0).map(|t| t.cores());
    let table = |e: TableError| Err(TopologyError::Table(e));
    let root = pptt_node(PKG, 0, 0, &[]);
    let leaf = pptt_node(ID | LEAF, 36, 0, &[]);
    assert_eq!(cores(&pptt_raw(&[root.clone(), leaf.clone()])), Ok(1));

    // Framing: a short or foreign table, an entry cut short, of the wrong
    // length for its type or past the end. Caches, ID structures and
    // unknown types are skipped once framed; private resources are counted.
    let base = pptt_raw(&[root.clone(), leaf.clone()]);
    assert_eq!(cores(&base[..35]), table(Length));
    let mut foreign = base.clone();
    foreign[3] = b'X';
    assert_eq!(cores(&foreign), table(Length));
    assert_eq!(cores(&base[..base.len() - 1]), table(Entry(56)));
    let private = pptt_node(PKG, 0, 0, &[0x1234, 0x5678]);
    let late_leaf = pptt_node(ID | LEAF, 36, 0, &[]);
    assert_eq!(
        cores(&pptt_raw(&[private.clone(), late_leaf.clone()])),
        Ok(1)
    );
    for count in [0u8, 1, 3, 0xFF] {
        let mut miscounted = private.clone();
        miscounted[16] = count;
        assert_eq!(
            cores(&pptt_raw(&[miscounted, late_leaf.clone()])),
            table(Entry(36)),
            "{count}"
        );
    }
    let raw = |kind: u8, len: u8| {
        let mut e = vec![0u8; usize::from(len).max(2)];
        e[0] = kind;
        e[1] = len;
        e
    };
    let skipped = [raw(1, 24), raw(1, 28), raw(2, 30), raw(7, 2), raw(9, 40)];
    let mut entries = vec![root.clone()];
    entries.extend(skipped.iter().cloned());
    entries.push(pptt_node(ID | LEAF, 36, 0, &[]));
    assert_eq!(cores(&pptt_raw(&entries)), Ok(1));
    for bad in [
        raw(0, 19),
        raw(1, 26),
        raw(1, 20),
        raw(2, 29),
        raw(7, 1),
        raw(7, 0),
    ] {
        let t = pptt_raw(&[root.clone(), leaf.clone(), bad.clone()]);
        assert_eq!(cores(&t), table(Entry(76)), "{bad:?}");
    }
    // A well-framed cache whose bytes the table ends inside.
    let cut = pptt_raw(&[root.clone(), leaf.clone(), raw(1, 24)]);
    assert_eq!(cores(&cut[..cut.len() - 1]), table(Entry(76)));

    // Parents: into a node, a cache, a leaf, a thread under a thread, a
    // node its own parent, more than MAX_DEPTH ancestors.
    let value_at_parent = |nodes: &[Vec<u8>], at: usize| {
        assert_eq!(cores(&pptt_raw(nodes)), table(Value(at + 8)), "{at}");
    };
    value_at_parent(&[root.clone(), pptt_node(ID | LEAF, 40, 0, &[])], 56);
    value_at_parent(
        &[root.clone(), raw(1, 24), pptt_node(ID | LEAF, 56, 0, &[])],
        80,
    );
    value_at_parent(
        &[root.clone(), leaf.clone(), pptt_node(ID | LEAF, 56, 9, &[])],
        76,
    );
    value_at_parent(
        &[
            root.clone(),
            pptt_node(THR, 36, 0, &[]),
            pptt_node(ID | THR | LEAF, 56, 0, &[]),
        ],
        76,
    );
    value_at_parent(&[pptt_node(PKG, 36, 0, &[]), leaf.clone()], 36);
    for between in [MAX_DEPTH - 1, MAX_DEPTH] {
        let mut nodes = vec![(PKG, None, 0)];
        nodes.extend((0..between).map(|i| (0, Some(i), 0)));
        nodes.push((ID | LEAF, Some(between), 0));
        let expected = if between < MAX_DEPTH {
            Ok(1)
        } else {
            table(Value(pptt_at(between + 1) + 8))
        };
        assert_eq!(cores(&pptt_table(&nodes)), expected, "{between}");
    }
    // A thread at the root has no core, and a core with no package above.
    assert_eq!(
        cores(&pptt_table(&[(PKG, None, 0), (ID | THR | LEAF, None, 0)])),
        table(Value(56 + 8))
    );
    assert_eq!(
        cores(&pptt_table(&[(0, None, 0), (ID | LEAF, Some(0), 0)])),
        table(Value(56 + 4))
    );
    // A second leaf for a listed UID; more nodes than kept.
    assert_eq!(
        cores(&pptt_table(&[
            (PKG, None, 0),
            (ID | LEAF, Some(0), 0),
            (ID | LEAF, Some(0), 0)
        ])),
        table(Duplicate(76 + 12))
    );
    for count in [PPTT_NODES, PPTT_NODES + 1] {
        let mut nodes = vec![(PKG, None, 0), (ID | LEAF, Some(0), 0)];
        nodes.extend((2..count as u32).map(|uid| (ID | LEAF, Some(0), uid)));
        let expected = if count <= PPTT_NODES {
            Ok(1)
        } else {
            table(Full(pptt_at(PPTT_NODES)))
        };
        assert_eq!(cores(&pptt_table(&nodes)), expected, "{count}");
    }
    // Unplaced: another UID, a leaf without a valid ID, a node no leaf.
    for flags_uid in [(ID | LEAF, 1), (LEAF, 0), (ID, 0)] {
        let t = pptt_table(&[(PKG, None, 0), (flags_uid.0, Some(0), flags_uid.1)]);
        assert_eq!(cores(&t), Err(TopologyError::Unplaced(0)), "{flags_uid:?}");
    }
    // The reader must be listed, and no more than MAX_CPUS are.
    assert_eq!(
        Topology::from_pptt(&base, &cpus, &names, 1),
        Err(TopologyError::BootUnlisted(1))
    );
    let crowd: Vec<_> = (0..129u64).map(|i| (i, i as u32, None)).collect();
    let (many, many_names) = listing(&crowd);
    assert_eq!(
        Topology::from_pptt(&base, &many, &many_names, 0),
        Err(TopologyError::OverLimit(129))
    );

    // The cpu-map, on a tree that otherwise places processor 0.
    let tree_with = |map: Vec<DtNode>| {
        build_dtb_tree(&[dt(
            b"cpus",
            &[],
            vec![dt_cpu(0, 0x10, None), dt(b"cpu-map", &[], map)],
        )])
    };
    let place = |tree: &[u8]| {
        let res = parse_dtb(tree).unwrap();
        Topology::from_cpu_map(tree, &res.cpus, &res.cpu_names, 0).map(|t| t.cores())
    };
    let ok = || vec![dt(b"socket0", &[], vec![dt_leaf(b"core0", 0x10)])];
    assert_eq!(place(&tree_with(ok())), Ok(1));
    // A processor the map does not name is ignored.
    let mut extra = ok();
    extra.push(dt(b"socket1", &[], vec![dt_leaf(b"core0", 0x99)]));
    assert_eq!(place(&tree_with(extra)), Ok(1));
    let refused = |map: Vec<DtNode>, name: &str, nth: usize, why: fn(usize) -> TableError| {
        let tree = tree_with(map);
        let at = fdt_find(&tree, name)[nth];
        assert_eq!(place(&tree), table(why(at)), "{name}");
    };
    for name in [&b"die0"[..], b"core", b"core0a"] {
        let map = vec![dt(
            b"socket0",
            &[],
            vec![dt_leaf(b"core0", 0x10), dt(name, &[], Vec::new())],
        )];
        refused(map, std::str::from_utf8(name).unwrap(), 0, Value);
    }
    refused(
        vec![dt(b"socket0", &[(b"cpu", &cells(&[0x10]))], Vec::new())],
        "cpu",
        0,
        Value,
    );
    refused(
        vec![dt(b"cluster0", &[(b"cpu", &cells(&[0x10]))], Vec::new())],
        "cpu",
        0,
        Value,
    );
    refused(
        vec![dt(b"core0", &[(b"cpu", &cells(&[0x10, 0]))], Vec::new())],
        "cpu",
        0,
        Entry,
    );
    refused(
        vec![dt(b"cluster0", &[], vec![dt_leaf(b"thread0", 0x10)])],
        "thread0",
        0,
        Value,
    );
    refused(
        vec![dt(
            b"core0",
            &[(b"cpu", &cells(&[0x10]))],
            vec![dt_leaf(b"thread0", 0x11)],
        )],
        "thread0",
        0,
        Value,
    );
    refused(
        vec![dt(
            b"cluster0",
            &[],
            vec![dt(b"socket0", &[], vec![dt_leaf(b"core0", 0x10)])],
        )],
        "socket0",
        0,
        Value,
    );
    refused(
        vec![dt(b"core0", &[], vec![dt(b"core1", &[], Vec::new())])],
        "core1",
        0,
        Value,
    );
    refused(
        vec![dt(
            b"socket0",
            &[],
            vec![dt_leaf(b"core0", 0x10), dt_leaf(b"core1", 0x10)],
        )],
        "cpu",
        1,
        Duplicate,
    );
    // Clusters may nest MAX_DEPTH - 1 deep above a core, and no deeper.
    let nest = |depth: usize| {
        (0..depth).fold(vec![dt_leaf(b"core0", 0x10)], |inner, _| {
            vec![dt(b"cluster0", &[], inner)]
        })
    };
    assert_eq!(place(&tree_with(nest(MAX_DEPTH - 1))), Ok(1));
    refused(nest(MAX_DEPTH), "core0", 0, Value);
    // No map, and a listed processor the map leaves out.
    let unmapped = build_dtb_tree(&[dt(b"cpus", &[], vec![dt_cpu(0, 0x10, None)])]);
    assert_eq!(place(&unmapped), Err(TopologyError::Absent));
    // Only the root's own `cpus` holds the map.
    let nested = build_dtb_tree(&[
        dt(b"cpus", &[], vec![dt_cpu(0, 0x10, None)]),
        dt(
            b"soc",
            &[],
            vec![dt(b"cpus", &[], vec![dt(b"cpu-map", &[], ok())])],
        ),
    ]);
    assert_eq!(place(&nested), Err(TopologyError::Absent));
    assert_eq!(
        place(&tree_with(vec![dt_leaf(b"core0", 0x11)])),
        Err(TopologyError::Unplaced(0))
    );
    let unnamed = build_dtb_tree(&[dt(
        b"cpus",
        &[],
        vec![
            dt(
                b"cpu@0",
                &[(b"device_type", b"cpu\0"), (b"reg", &cells(&[0]))],
                Vec::new(),
            ),
            dt(b"cpu-map", &[], ok()),
        ],
    )]);
    assert_eq!(place(&unnamed), Err(TopologyError::Unplaced(0)));

    // Each refusal's words on the line.
    for (cpus, text) in [
        (TopologyError::Absent, "reason=absent"),
        (
            TopologyError::Table(Value(0x2c)),
            "reason=value offset=0x2c",
        ),
        (TopologyError::Table(Repeated), "reason=repeated"),
        (
            TopologyError::Table(Unreadable(0x5000)),
            "reason=unreadable",
        ),
        (
            TopologyError::Unplaced(0x0100_0000),
            "reason=unplaced cpu=0x1000000",
        ),
        (
            TopologyError::BootUnlisted(0x101),
            "reason=boot_unlisted cpu=0x101",
        ),
        (
            TopologyError::OverLimit(129),
            "reason=over_limit listed=129",
        ),
    ] {
        for source in [Source::Pptt, Source::CpuMap] {
            let [line, _] = topology_lines("a-1", source, &Err(cpus), &Ok(None)).unwrap();
            assert_eq!(
                line.as_str(),
                format!(
                    "FOS_TOPO:cpus arch=aarch64 attempt=a-1 source={} {text} fail\n",
                    source.as_str()
                )
            );
        }
    }
}

#[test]
fn fos_m65l_aarch64_numa_from_srat_and_slit_and_from_the_tree() {
    use fos_frame_aarch64::discovery::{CpuNames, Cpus, Named};
    use fos_frame_aarch64::topology::{AcpiTables, Numa, NumaError, Source, topology_lines};
    use fos_frame_api::acpi::TableError::*;
    use fos_frame_api::acpi::{Nodes, parse_slit, parse_srat};

    // SRAT: GICC affinity by UID, a disabled entry skipped, a memory-only
    // and hot-pluggable node; the SLIT's rows need not be symmetric.
    let (cpus, names) = listing(&[(0, 10, None), (1, 11, None), (2, 12, None)]);
    let srat = parse_srat(&srat_table(&[
        gicc_affinity(1, 11, 1),
        gicc_affinity(0, 10, 1),
        gicc_affinity(3, 12, 1),
        gicc_affinity(64, 10, 0),
        memory_affinity(0, 0x4000_0000, 0x1000_0000, 1),
        memory_affinity(2, 0x8000_0000, 0x1000_0000, 3),
    ]))
    .unwrap();
    assert_eq!(srat.giccs().len(), 3);
    assert_eq!(srat.domain_of_uid(12), Some(3));
    let rows = [
        10, 20, 30, 40, 21, 10, 22, 23, 31, 32, 10, 33, 41, 42, 43, 10,
    ];
    let slit = parse_slit(&slit_table(4, &rows)).unwrap();
    let numa = Numa::from_srat(&srat, Some(&slit), &cpus, &names).unwrap();
    assert_eq!(numa.domains().collect::<Vec<_>>(), [0, 1, 2, 3]);
    assert_eq!([0, 1, 2, 3, 4].map(|d| numa.cpus(d)), [1, 1, 0, 1, 0]);
    assert_eq!([0, 1, 2].map(|d| numa.memory(d)), [0x1000_0000, 0, 0]);
    assert_eq!(
        (
            numa.distance(0, 1),
            numa.distance(1, 0),
            numa.distance(3, 2)
        ),
        (Some(20), Some(21), Some(43))
    );
    let bare = Numa::from_srat(&srat, None, &cpus, &names).unwrap();
    assert!(!bare.has_distances());
    assert_eq!(bare.distance(0, 0), None);
    // Unknown: an unplaced processor, a SLIT short of a domain in use.
    let (more, more_names) = listing(&[(0, 10, None), (7, 99, None)]);
    assert_eq!(
        Numa::from_srat(&srat, None, &more, &more_names),
        Err(NumaError::Unplaced(7))
    );
    let short = parse_slit(&slit_table(3, &[10, 20, 20, 20, 10, 20, 20, 20, 10])).unwrap();
    assert_eq!(
        Numa::from_srat(&srat, Some(&short), &cpus, &names),
        Err(NumaError::Unmeasured(3))
    );
    // The shared parser refuses a repeated UID and a domain past the bound.
    assert_eq!(
        parse_srat(&srat_table(&[
            gicc_affinity(0, 10, 1),
            gicc_affinity(1, 10, 1)
        ])),
        Err(Duplicate(48 + 18 + 6))
    );
    assert_eq!(
        parse_srat(&srat_table(&[gicc_affinity(64, 10, 1)])),
        Err(Full(48 + 2))
    );

    // Through the boot's reader: a refused SRAT or SLIT leaves NUMA unknown,
    // and a table named twice is refused.
    let giccs = [(1, 0)];
    let pptt = virt_pptt_1();
    let gicc0 = || srat_table(&[gicc_affinity(0, 0, 1)]);
    for (extra, text) in [
        (
            vec![pptt.clone(), gicc0(), gicc0()],
            "reason=srat_repeated fail",
        ),
        (
            vec![pptt.clone(), gicc0(), slit_table(1, &[11])],
            "reason=slit_value offset=0x2c fail",
        ),
        (
            vec![
                pptt.clone(),
                srat_table(&[gicc_affinity(0, 0, 1), gicc_affinity(0, 0, 1)]),
            ],
            "reason=srat_duplicate offset=0x48 fail",
        ),
        (
            vec![pptt.clone(), srat_table(&[gicc_affinity(0, 5, 1)])],
            "reason=srat_unplaced cpu=0x0 fail",
        ),
        (
            vec![
                pptt.clone(),
                srat_table(&[gicc_affinity(1, 0, 1)]),
                slit_table(1, &[10]),
            ],
            "reason=slit_short domain=1 fail",
        ),
        (
            vec![pptt.clone(), gicc0()],
            "nodes=1 ids=0 cpus=1 memory=0x0 distances=none ok",
        ),
    ] {
        let memory = virt_acpi(&giccs, &extra);
        let res = discover(&memory).unwrap();
        let read = |addr: u64, size: usize| memory.get(&addr)?.get(..size);
        let tables = AcpiTables::read(&res, read);
        let [cpu_line, numa_line] = lines_of(acpi_lines("n-1", &res, 0, &tables).unwrap());
        assert!(
            cpu_line.ends_with(" cpus=1 packages=1 clusters=1 cores=1 boot=0x0 tiers=unread ok\n")
        );
        assert_eq!(
            numa_line,
            format!("FOS_TOPO:numa arch=aarch64 attempt=n-1 {text}\n")
        );
    }
    // Tables read whole and checksummed; a PPTT named twice is refused.
    let memory = virt_acpi(&giccs, &[pptt.clone(), pptt.clone()]);
    let res = discover(&memory).unwrap();
    assert_eq!(res.pptt, Named::Repeated);
    let read = |addr: u64, size: usize| memory.get(&addr)?.get(..size);
    let tables = AcpiTables::read(&res, read);
    assert_eq!(
        (tables.pptt, tables.srat, tables.slit),
        (Some(Err(Repeated)), None, None)
    );
    let [cpu_line, _] = lines_of(acpi_lines("n-1", &res, 0, &tables).unwrap());
    assert!(cpu_line.ends_with(" source=pptt reason=repeated fail\n"));
    let mut damaged = pptt.clone();
    damaged[40] ^= 1;
    let mut stretched = pptt.clone();
    stretched[4..8].copy_from_slice(&(1u32 << 20 | 1).to_le_bytes());
    let mut squashed = pptt.clone();
    squashed[4..8].copy_from_slice(&35u32.to_le_bytes());
    for (bytes, reach, text) in [
        (damaged, usize::MAX, "reason=checksum"),
        (pptt.clone(), pptt.len() - 1, "reason=unreadable"),
        (pptt.clone(), 35, "reason=unreadable"),
        (stretched, usize::MAX, "reason=length"),
        (squashed, usize::MAX, "reason=length"),
    ] {
        let res = PlatformResources {
            pptt: Named::At(0x9000),
            ..res
        };
        let read = |addr: u64, size: usize| {
            (addr == 0x9000 && size <= reach)
                .then(|| bytes.get(..size))
                .flatten()
        };
        let tables = AcpiTables::read(&res, read);
        assert_eq!((tables.srat, tables.slit), (None, None));
        let [cpu_line, _] = lines_of(acpi_lines("n-1", &res, 0, &tables).unwrap());
        assert!(
            cpu_line.ends_with(&format!(" source=pptt {text} fail\n")),
            "{cpu_line}"
        );
    }
    // A reader that returns fewer bytes than asked is not trusted.
    let res = PlatformResources {
        pptt: Named::At(0x9000),
        ..res
    };
    let short = |_: u64, size: usize| pptt.get(..size.min(pptt.len() - 1));
    assert_eq!(
        AcpiTables::read(&res, short).pptt,
        Some(Err(Unreadable(0x9000)))
    );

    // The device tree: processor and memory node IDs, then the distance map.
    let tree_of = |ids: [Option<u32>; 2], rest: Vec<DtNode>| {
        let mut root = vec![dt(
            b"cpus",
            &[],
            vec![dt_cpu(0, 0x10, ids[0]), dt_cpu(1, 0x11, ids[1])],
        )];
        root.extend(rest);
        build_dtb_tree(&root)
    };
    let numa_of = |tree: &[u8]| {
        let res = parse_dtb(tree).unwrap();
        Numa::from_tree(tree, &res.cpus, &res.cpu_names)
    };
    let one = cells(&[1]);
    let zero = cells(&[0]);
    let two_nodes = || {
        vec![
            dt_memory(&[(0x4000_0000, 0x800_0000)], Some(&zero)),
            dt_memory(
                &[(0x4800_0000, 0x400_0000), (0x5000_0000, 0x400_0000)],
                Some(&one),
            ),
        ]
    };
    let with_map = |triples: &[u32]| {
        let mut rest = two_nodes();
        rest.push(dt_distances(triples));
        rest
    };
    let full = [0, 0, 10, 0, 1, 21, 1, 0, 31, 1, 1, 10];
    let numa = numa_of(&tree_of([Some(0), Some(1)], with_map(&full)))
        .unwrap()
        .unwrap();
    assert_eq!(numa.domains().collect::<Vec<_>>(), [0, 1]);
    assert_eq!(
        [0, 1].map(|d| (numa.cpus(d), numa.memory(d))),
        [(1, 0x800_0000), (1, 0x800_0000)]
    );
    assert_eq!(
        (numa.distance(0, 1), numa.distance(1, 0)),
        (Some(21), Some(31))
    );
    // No ID and no map: one node. IDs and no map: no distances.
    let plain = vec![dt_memory(&[(0x4000_0000, 0x800_0000)], None)];
    assert_eq!(numa_of(&tree_of([None, None], plain)), Ok(None));
    let unmeasured = numa_of(&tree_of([Some(0), Some(1)], two_nodes()))
        .unwrap()
        .unwrap();
    assert!(!unmeasured.has_distances());
    // Only a node whose device_type is exactly "memory" holds memory.
    let mut lookalike = two_nodes();
    lookalike[1].props[0].1 = b"memory-mapped\0".to_vec();
    let numa = numa_of(&tree_of([Some(0), Some(0)], lookalike))
        .unwrap()
        .unwrap();
    assert_eq!(numa.domains().collect::<Vec<_>>(), [0]);
    assert_eq!(numa.memory(0), 0x800_0000);
    // A memory node's ID alone gives NUMA, which then must place each
    // processor.
    let memory_only = vec![dt_memory(&[(0x4000_0000, 0x800_0000)], Some(&zero))];
    assert_eq!(
        numa_of(&tree_of([None, None], memory_only)),
        Err(NumaError::Unplaced(0))
    );
    // A processor or memory node without a usable ID.
    for (ids, rest, refusal) in [
        ([None, None], with_map(&full), NumaError::Unplaced(0)),
        ([Some(0), None], two_nodes(), NumaError::Unplaced(1)),
        ([Some(64), Some(0)], two_nodes(), NumaError::Unplaced(0)),
        (
            [Some(0), Some(0)],
            vec![dt_memory(&[(0x4000_0000, 0x1000)], None)],
            NumaError::UnplacedMemory(0x4000_0000),
        ),
        (
            [Some(0), Some(0)],
            vec![dt_memory(&[(0x4000_0000, 0x1000)], Some(&cells(&[64])[..]))],
            NumaError::UnplacedMemory(0x4000_0000),
        ),
    ] {
        assert_eq!(numa_of(&tree_of(ids, rest)), Err(refusal));
    }
    // Damaged memory nodes and maps, refused at their offsets.
    // The synthetic tree's UART and GIC and the two processors each have a
    // `reg` before the first memory node's.
    const MEMORY_REG: usize = 4;
    let refused = |rest: Vec<DtNode>,
                   name: &str,
                   nth: usize,
                   at: &dyn Fn(usize) -> usize,
                   why: fn(usize) -> fos_frame_api::acpi::TableError| {
        let tree = tree_of([Some(0), Some(1)], rest);
        let found = fdt_find(&tree, name)[nth];
        assert_eq!(
            numa_of(&tree),
            Err(NumaError::Tree(why(at(found)))),
            "{name}"
        );
    };
    let same = |at: usize| at;
    let mut short_id = two_nodes();
    short_id[0].props[2].1 = vec![0, 0];
    refused(short_id, "numa-node-id", 2, &same, Entry);
    let mut long_id = two_nodes();
    long_id[0].props[2].1 = cells(&[0, 0]);
    refused(long_id, "numa-node-id", 2, &same, Entry);
    let mut bad_reg = two_nodes();
    bad_reg[0].props[1].1 = vec![0; 12];
    refused(bad_reg, "reg", MEMORY_REG, &same, Entry);
    let mut no_reg = two_nodes();
    no_reg[0].props.remove(1);
    refused(no_reg, "memory", 0, &same, Entry);
    for (ranges, k, why) in [
        (vec![(0x4000_0000, 0)], 0, Value as fn(usize) -> _),
        (vec![(u64::MAX - 1, 4)], 0, Value),
        (
            vec![(0x4000_0000, 0x2000), (0x4000_1000, 0x2000)],
            1,
            Duplicate,
        ),
    ] {
        let rest = vec![dt_memory(&ranges, Some(&zero))];
        let tree = tree_of([Some(0), Some(0)], rest);
        let reg = fdt_find(&tree, "reg")[MEMORY_REG];
        assert_eq!(
            numa_of(&tree),
            Err(NumaError::Tree(why(reg + 12 + 16 * k))),
            "{ranges:x?}"
        );
    }
    let touching = vec![dt_memory(
        &[(0x4000_0000, 0x1000), (0x4000_1000, 0x1000)],
        Some(&zero),
    )];
    assert!(numa_of(&tree_of([Some(0), Some(0)], touching)).is_ok());
    let crowd: Vec<_> = (0..65u64)
        .map(|i| (0x4000_0000 + i * 0x1000, 0x1000))
        .collect();
    let tree = tree_of([Some(0), Some(0)], vec![dt_memory(&crowd, Some(&zero))]);
    let reg = fdt_find(&tree, "reg")[MEMORY_REG];
    assert_eq!(
        numa_of(&tree),
        Err(NumaError::Tree(Full(reg + 12 + 16 * 64)))
    );
    let triple = |k: usize| move |at: usize| at + 12 + 12 * k;
    let matrix = "distance-matrix";
    refused(with_map(&[0, 64, 21]), matrix, 0, &triple(0), Full);
    refused(with_map(&[64, 0, 21]), matrix, 0, &triple(0), Full);
    refused(
        with_map(&[0, 0, 10, 1, 1, 11]),
        matrix,
        0,
        &triple(1),
        Value,
    );
    refused(with_map(&[0, 1, 9]), matrix, 0, &triple(0), Value);
    refused(with_map(&[0, 1, 256]), matrix, 0, &triple(0), Value);
    refused(
        with_map(&[0, 1, 21, 0, 1, 21]),
        matrix,
        0,
        &triple(1),
        Duplicate,
    );
    let mut odd = with_map(&full);
    odd[2].props[1].1.push(0);
    refused(odd, matrix, 0, &same, Entry);
    let mut empty = with_map(&full);
    empty[2].props[1].1.clear();
    refused(empty, matrix, 0, &same, Entry);
    let mut missing = with_map(&full);
    missing[2].props.remove(1);
    refused(missing, "distance-map", 0, &same, Entry);
    let mut twice = with_map(&full);
    twice.push(dt_distances(&full));
    refused(twice, "distance-map", 1, &same, Duplicate);
    assert_eq!(
        numa_of(&tree_of(
            [Some(0), Some(1)],
            with_map(&[0, 0, 10, 0, 1, 21, 1, 1, 10])
        )),
        Err(NumaError::Unmeasured(1))
    );
    // A domain's distance to itself must be given too.
    assert_eq!(
        numa_of(&tree_of(
            [Some(0), Some(1)],
            with_map(&[0, 1, 21, 1, 0, 21, 1, 1, 10])
        )),
        Err(NumaError::Unmeasured(0))
    );
    // More processors than are kept.
    let mut crowd = Cpus::default();
    for mpidr in 0..129 {
        crowd.push(mpidr).unwrap();
    }
    assert_eq!(
        Numa::from_tree(
            &tree_of([None, None], Vec::new()),
            &crowd,
            &CpuNames::default()
        ),
        Err(NumaError::OverLimit(129))
    );

    // Each refusal's words on the line, by source.
    for (numa, source, text) in [
        (Ok(None), Source::CpuMap, "nodes=1 numa-node-id=none ok"),
        (
            Err(NumaError::Srat(Repeated)),
            Source::Pptt,
            "reason=srat_repeated fail",
        ),
        (
            Err(NumaError::Slit(Value(0x2c))),
            Source::Pptt,
            "reason=slit_value offset=0x2c fail",
        ),
        (
            Err(NumaError::Unplaced(7)),
            Source::Pptt,
            "reason=srat_unplaced cpu=0x7 fail",
        ),
        (
            Err(NumaError::Unplaced(7)),
            Source::CpuMap,
            "reason=dt_unplaced cpu=0x7 fail",
        ),
        (
            Err(NumaError::Unmeasured(3)),
            Source::Pptt,
            "reason=slit_short domain=3 fail",
        ),
        (
            Err(NumaError::Unmeasured(3)),
            Source::CpuMap,
            "reason=dt_short domain=3 fail",
        ),
        (
            Err(NumaError::Tree(Entry(0x40))),
            Source::CpuMap,
            "reason=dt_entry offset=0x40 fail",
        ),
        (
            Err(NumaError::UnplacedMemory(0x4000_0000)),
            Source::CpuMap,
            "reason=dt_unplaced memory=0x40000000 fail",
        ),
        (
            Err(NumaError::OverLimit(129)),
            Source::Pptt,
            "reason=over_limit listed=129 fail",
        ),
    ] {
        let [_, line] = topology_lines(
            "a-1",
            source,
            &Err(fos_frame_aarch64::topology::TopologyError::Absent),
            &numa,
        )
        .unwrap();
        assert_eq!(
            line.as_str(),
            format!("FOS_TOPO:numa arch=aarch64 attempt=a-1 {text}\n")
        );
    }
}

#[test]
fn fos_m65l_aarch64_discovery_names_each_listed_processor() {
    use fos_frame_aarch64::discovery::{CpuNames, MAX_CPUS};

    // ACPI: the GICC's UID, enabled entries only; a UID given twice refuses.
    let acpi = madt_cpus(&[(1, 0), (0, 7), (1, 0x101)], 80).unwrap();
    assert_eq!(
        (acpi.cpu_names.name(0), acpi.cpu_names.name(1)),
        (Some(0), Some(2))
    );
    assert_eq!(
        (acpi.cpu_names.name(2), acpi.cpu_names.node(0)),
        (None, None)
    );
    let mut twice = madt_with_giccs(&[(1, 0), (1, 1), (0, 2)], 80);
    let second_uid = 44 + 24 + 80 + 8;
    twice[second_uid..second_uid + 4].copy_from_slice(&0u32.to_le_bytes());
    finalize_acpi_checksum(&mut twice);
    assert_eq!(
        apply_acpi_table(&twice, &mut PlatformResources::default()),
        Err(DiscoveryError::UnsupportedStructure)
    );
    // A disabled entry repeating a UID is not listed, so it does not count.
    let mut quiet = madt_with_giccs(&[(1, 0), (1, 1), (0, 2)], 80);
    let third_uid = 44 + 24 + 160 + 8;
    quiet[third_uid..third_uid + 4].copy_from_slice(&0u32.to_le_bytes());
    finalize_acpi_checksum(&mut quiet);
    assert!(apply_acpi_table(&quiet, &mut PlatformResources::default()).is_ok());

    // Device tree: phandle and numa-node-id, one cell each.
    let tree = build_dtb_tree(&[dt(
        b"cpus",
        &[],
        vec![dt_cpu(0, 0x10, Some(3)), dt_cpu(1, 0x20, None)],
    )]);
    let res = parse_dtb(&tree).unwrap();
    assert_eq!(
        [0, 1].map(|i| (res.cpu_names.name(i), res.cpu_names.node(i))),
        [(Some(0x10), Some(3)), (Some(0x20), None)]
    );
    let disabled = dt(
        b"cpu",
        &[
            (b"device_type", b"cpu\0"),
            (b"reg", &cells(&[2])),
            (b"status", b"disabled\0"),
            (b"phandle", &cells(&[0x10])),
        ],
        Vec::new(),
    );
    let tree = build_dtb_tree(&[dt(b"cpus", &[], vec![dt_cpu(0, 0x10, None), disabled])]);
    assert!(parse_dtb(&tree).is_ok());
    for (second, why) in [
        (dt_cpu(1, 0x10, None), "phandle twice"),
        (
            dt(
                b"cpu",
                &[
                    (b"device_type", b"cpu\0"),
                    (b"reg", &cells(&[1])),
                    (b"phandle", &cells(&[0x20, 0])),
                ],
                Vec::new(),
            ),
            "wide phandle",
        ),
        (
            dt(
                b"cpu",
                &[
                    (b"device_type", b"cpu\0"),
                    (b"reg", &cells(&[1])),
                    (b"numa-node-id", &[0, 1]),
                ],
                Vec::new(),
            ),
            "short numa-node-id",
        ),
    ] {
        let tree = build_dtb_tree(&[dt(b"cpus", &[], vec![dt_cpu(0, 0x10, None), second])]);
        assert_eq!(
            parse_dtb(&tree),
            Err(DiscoveryError::UnsupportedStructure),
            "{why}"
        );
    }
    // Past MAX_CPUS nothing more is kept, though a kept name still refuses.
    let mut names = CpuNames::default();
    names.set(MAX_CPUS - 1, Some(9), Some(1)).unwrap();
    assert_eq!(names.set(MAX_CPUS, Some(8), None), Ok(()));
    assert_eq!(
        names.set(MAX_CPUS + 1, Some(9), None),
        Err(DiscoveryError::UnsupportedStructure)
    );
    assert_eq!(
        (
            names.name(MAX_CPUS - 1),
            names.node(MAX_CPUS - 1),
            names.name(MAX_CPUS)
        ),
        (Some(9), Some(1), None)
    );
}

/// `fos-jotdz`, `fos-xm6wm`, `fos-1njuo`: EL0 sees a loaded program's pages
/// on its blocks' own runs, each page with its own access, only while
/// Frame's writable block over each run is gone; copies and retirement swap
/// the two views exactly, and no valid descriptor ever changes to another
/// valid one. A block the image names no page in may keep a run, which EL0
/// does not see either.
#[test]
fn fos_jotdz_arm_loaded_leaves_install_recheck_and_retire_exactly() {
    use fos_frame_aarch64::mmu::*;
    use fos_frame_api::trap::{
        LOADED_BLOCKS, LOADED_SPANS, LOADED_WINDOW, LoadedFrames, LoadedImage, LoadedSpan,
        PageAccess, Personality,
    };
    let root = 0x4100_0000;
    let info = 0x4420_8000;
    let mut tables = EarlyArmTables::empty();
    // Text is three pages, the last one the call gateway.
    tables
        .build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
            0x441f_f000,
            0x4420_2000,
            [0x4420_4000, 0x4420_5000],
            info,
        )
        .unwrap();
    // Blocks 0, 1 and 7 hold pages; block 3 a run and no page.
    let mut frames = LoadedFrames::one(0x4800_0000, 0x4420_1000);
    frames.runs[1] = Some(0x4a00_0000);
    frames.runs[7] = Some(0x4a40_0000);
    let mut spare = frames;
    spare.runs[3] = Some(0x4c00_0000);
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
        initial_handle: 0,
        service_handle: 0,
        personality: Personality::Native,
    };
    assert_eq!(LOADED.base, 510 << 30);
    assert_eq!(LOADED.gateway, at(LOADED_WINDOW as u64));
    assert_eq!(image.blocks(LOADED), 0b1000_0011);
    let refused = Err(MmuError::OutOfEarlyRange);
    // Each run's identity block in the RAM gigabyte.
    let block = |run: u64| {
        run | DESC_VALID
            | DESC_AF
            | DESC_ATTR_NORMAL
            | DESC_SH_INNER
            | DESC_AP_RW_EL1
            | DESC_NG
            | DESC_PXN
            | DESC_UXN
    };
    let held = |t: &EarlyArmTables, run: u64| t.l2_ram.entries[((run >> 21) & 511) as usize];
    let pristine = snapshot(&tables);
    for (_, run) in spare.each() {
        assert_eq!(held(&tables, run), block(run));
        assert!(tables.holds_run(root, run));
    }
    assert!(!tables.maps_loaded(root, spare, &image));
    assert_eq!(tables.hide_loaded(root, spare, &image), refused);
    assert_eq!(tables.retire_loaded(root, spare, &image), refused);
    assert!(snapshot(&tables) == pristine);

    assert_eq!(tables.install_loaded(root, spare, &image), Ok(()));
    assert!(tables.maps_loaded(root, spare, &image));
    let user = DESC_VALID
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_ATTR_NORMAL
        | DESC_SH_INNER
        | DESC_NG
        | DESC_PXN
        | DESC_AP_USER;
    for block in 0..LOADED_BLOCKS {
        for (i, &leaf) in tables.program.l3[block].entries.iter().enumerate() {
            let page = block * 512 + i;
            let frame = spare.runs[block].map_or(0, |run| run + i as u64 * PAGE_SIZE_4K);
            let want = match page {
                0 => frame | user | DESC_UXN | DESC_AP_RO_EL1,
                1..=2 => frame | user | DESC_AP_RO_EL1,
                3..=702 | 4063..=4094 => frame | user | DESC_UXN,
                4095 => frames.gateway | user | DESC_AP_RO_EL1,
                _ => 0,
            };
            assert_eq!(leaf, want, "page {page}");
            // Nothing EL0 can write executes at EL0, and nothing here at EL1.
            assert!(
                leaf == 0 || leaf & DESC_PXN != 0 && leaf & (DESC_AP_RO_EL1 | DESC_UXN) != 0,
                "page {page}"
            );
        }
    }
    for (b, &link) in tables.program.l2.entries.iter().enumerate() {
        assert_eq!(link != 0, [0, 1, 7].contains(&b), "{b}");
    }
    // `DEC-25`: no writable view of the frames is left. Beside it only the
    // program's own tables and their link changed, the link from invalid.
    for (_, run) in spare.each() {
        assert_eq!(held(&tables, run), 0);
        assert!(!tables.holds_run(root, run));
    }
    let installed = snapshot(&tables);
    for (n, (now, then)) in installed.iter().zip(&pristine).enumerate() {
        for (i, (now, then)) in now.iter().zip(then).enumerate() {
            assert!(
                now == then || *now == 0 || *then == 0,
                "table {n} entry {i}: {then:#x} became {now:#x}"
            );
            // The program's are the last ones, its root first.
            let runs = [64, 80, 82, 96];
            let mine =
                n == 2 && runs.contains(&i) || n > 12 || [(11, 0), (12, 510)].contains(&(n, i));
            assert!(mine || now == then, "table {n} entry {i}");
        }
    }
    // Every seeded change to a leaf, a link or Frame's block is refused.
    type Entry = fn(&mut EarlyArmTables) -> &mut u64;
    let seeds: [(Entry, u64); 27] = [
        (|t| &mut t.program.l3[0].entries[0], DESC_AP_RO_EL1),
        (|t| &mut t.program.l3[0].entries[0], DESC_UXN),
        (|t| &mut t.program.l3[0].entries[1], DESC_AP_RO_EL1),
        (|t| &mut t.program.l3[0].entries[2], DESC_PXN),
        (|t| &mut t.program.l3[0].entries[3], DESC_UXN),
        (|t| &mut t.program.l3[0].entries[511], DESC_AP_USER),
        (|t| &mut t.program.l3[1].entries[190], PAGE_SIZE_4K),
        (|t| &mut t.program.l3[1].entries[191], DESC_VALID),
        (|t| &mut t.program.l3[3].entries[0], DESC_VALID),
        (|t| &mut t.program.l3[7].entries[478], DESC_VALID),
        (|t| &mut t.program.l3[7].entries[510], DESC_NG),
        (|t| &mut t.program.l3[7].entries[511], DESC_AP_RO_EL1),
        (|t| &mut t.program.l3[7].entries[511], DESC_AP_USER),
        (|t| &mut t.program.l1.entries[510], PAGE_SIZE_4K),
        (|t| &mut t.program.l1.entries[0], DESC_VALID),
        (|t| &mut t.program.l1.entries[509], DESC_VALID),
        (|t| &mut t.program.l0.entries[0], DESC_VALID),
        (|t| &mut t.program.l0.entries[0], PAGE_SIZE_4K),
        (|t| &mut t.program.l0.entries[1], DESC_VALID),
        (|t| &mut t.l1.entries[510], DESC_VALID),
        (|t| &mut t.program.l2.entries[0], DESC_VALID),
        (|t| &mut t.program.l2.entries[1], PAGE_SIZE_4K),
        (|t| &mut t.program.l2.entries[3], DESC_VALID),
        (|t| &mut t.program.l2.entries[511], DESC_VALID),
        (|t| &mut t.l2_ram.entries[64], DESC_VALID),
        (|t| &mut t.l2_ram.entries[96], DESC_VALID),
        (|t| &mut t.program.l2.entries[8], DESC_VALID),
    ];
    for (n, (entry, bits)) in seeds.into_iter().enumerate() {
        *entry(&mut tables) ^= bits;
        assert!(!tables.maps_loaded(root, spare, &image), "seed {n}");
        *entry(&mut tables) ^= bits;
    }
    let mut elsewhere = spare;
    elsewhere.runs[1] = Some(0x4a00_0000 + PAGE_SIZE_2M);
    assert!(!tables.maps_loaded(root, elsewhere, &image));
    let mut swapped = spare;
    swapped.runs.swap(0, 1);
    assert!(!tables.maps_loaded(root, swapped, &image));
    // A second install finds the runs gone, and changes nothing.
    assert_eq!(tables.install_loaded(root, spare, &image), refused);
    assert_eq!(tables.show_loaded(root, spare, &image), refused);
    assert!(snapshot(&tables) == installed);
    // Around a copy Frame holds the runs and EL0 nothing, then the reverse.
    assert_eq!(tables.hide_loaded(root, spare, &image), Ok(()));
    for (_, run) in spare.each() {
        assert!(tables.holds_run(root, run));
        assert_eq!(held(&tables, run), block(run));
    }
    assert_eq!(tables.program.l1.entries[510], 0);
    assert_eq!(tables.program.l0.entries, [0; 512]);
    assert!(!tables.maps_loaded(root, spare, &image));
    assert_eq!(tables.hide_loaded(root, spare, &image), refused);
    assert_eq!(tables.show_loaded(root, spare, &image), Ok(()));
    assert!(snapshot(&tables) == installed);
    assert!(tables.maps_loaded(root, spare, &image));
    // Retiring leaves the tables as they were built.
    assert_eq!(tables.retire_loaded(root, spare, &image), Ok(()));
    assert!(snapshot(&tables) == pristine);

    // Refused before anything is written: a run that is not one whole block
    // Frame holds, a block the image names that has none, one run behind two
    // blocks, a gateway that is not a text page, and an image that does not
    // fit the window.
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
            with(0, Some(0x4800_0000 + PAGE_SIZE_4K)),
            frames.gateway,
            image,
        ),
        (with(1, Some(0x4420_0000)), frames.gateway, image),
        (with(7, Some(0x0800_0000)), frames.gateway, image),
        (with(1, None), frames.gateway, image),
        (with(7, None), frames.gateway, image),
        (with(1, Some(0x4800_0000)), frames.gateway, image),
        (with(3, Some(0x4a40_0000)), frames.gateway, image),
        (frames.runs, info, image),
        (frames.runs, 0x4420_3000, image),
        (frames.runs, 0x4420_4000, image),
        (frames.runs, 0x4460_0000, image),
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
        (|t| &mut t.program.l3[0].entries[400]) as Entry,
        |t| &mut t.program.l3[5].entries[0],
        |t| &mut t.program.l2.entries[7],
        |t| &mut t.program.l1.entries[510],
        |t| &mut t.program.l1.entries[0],
        |t| &mut t.program.l0.entries[0],
        |t| &mut t.program.l0.entries[511],
        |t| &mut t.l1.entries[510],
    ] {
        *entry(&mut tables) = DESC_VALID;
        assert_eq!(tables.install_loaded(root, frames, &image), refused);
        *entry(&mut tables) = 0;
        assert!(snapshot(&tables) == pristine);
    }
    // FOS-INV-11: Personality::Linux (gateway == 0) never maps the native
    // gateway for EL0, and links no table for it: one block alone is enough.
    let mut one = image;
    one.spans[2] = span(3, 300, PageAccess::ReadWrite);
    one.stack = at(470);
    one.sp = at(502) - 0x50;
    let linux_img = LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..one
    };
    let first = LoadedFrames::one(0x4800_0000, frames.gateway);
    assert_eq!(linux_img.linked_blocks(LOADED), 1);
    assert_eq!(tables.install_loaded(root, first, &linux_img), Ok(()));
    assert!(tables.maps_loaded(root, first, &linux_img));
    assert!(!tables.maps_loaded(root, first, &one));
    assert_eq!(tables.program.l3[7].entries[511], 0);
    assert_eq!(tables.program.l2.entries[7], 0);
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
/// to make room for it, where QEMU `virt` has its flash. A walk over the tables
/// says what each root reaches.
#[test]
fn fos_gmu0o_3_3_a_loaded_program_has_a_root_of_its_own() {
    use fos_frame_aarch64::mmu::*;
    use fos_frame_api::trap::{
        LOADED_SPANS, LoadedFrames, LoadedImage, LoadedSpan, LoadedWindow, PageAccess, Personality,
    };
    let root = 0x4100_0000;
    let own = EarlyArmTables::program_root(root);
    let refused = Err(MmuError::OutOfEarlyRange);
    assert_eq!(LoadedWindow::FIXED.base, 0x40_0000);
    for window in [LOADED, LoadedWindow::FIXED] {
        let mut tables = Box::new(EarlyArmTables::empty());
        tables
            .build_virt_early(
                root + 8192,
                root + 12288,
                root + 16384,
                0x441f_f000,
                0x4420_2000,
                [0x4420_4000, 0x4420_5000],
                0x4420_8000,
            )
            .unwrap();
        let native = window == LOADED;
        let at = |page: u64| window.base + page * PAGE_SIZE_4K;
        let mut frames = LoadedFrames::one(0x4800_0000, 0x4420_1000);
        frames.runs[3] = Some(0x4c00_0000);
        frames.runs[7] = Some(0x4a00_0000);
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
            global: false,
        };
        let (first, last) = (0x4800_0000, 0x4a00_0000 - 7 * PAGE_SIZE_2M);
        let on = |run: u64, n: u64| run + n * PAGE_SIZE_4K;
        let mut want: Vec<Reached> = (0..2).map(|n| page(n, on(first, n), false, true)).collect();
        want.extend((2..302).map(|n| page(n, on(first, n), true, false)));
        want.push(page(302, on(first, 302), false, false));
        want.extend((4063..4095).map(|n| page(n, on(last, n), true, false)));
        want.extend(native.then(|| page(4095, frames.gateway, false, true)));

        let pristine = snapshot(&tables);
        let kernel = walk(&tables, root, root);
        assert!(kernel.iter().all(|leaf| !leaf.user && !leaf.global));
        // The whole low gigabyte is devices, whatever a program needs there.
        assert!(tables.maps_device(root, 0, PAGE_SIZE_1G));
        assert_eq!(walk(&tables, root, own), []);
        // What the kernel's root has while the program has its runs: the same
        // but for them, so it cannot write what the program may execute.
        let lent = |frame: u64| {
            frames
                .each()
                .any(|(_, run)| (run..run + PAGE_SIZE_2M).contains(&frame))
        };
        let mut without = kernel.clone();
        without.retain(|leaf| !lent(leaf.frame));
        assert_eq!(without.len() + 3, kernel.len());

        assert_eq!(tables.install_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), want);
        assert_eq!(walk(&tables, root, root), without);
        assert!(tables.maps_loaded(root, frames, &image));
        assert!(!tables.holds_run(root, 0x4e00_0000));

        // Anything more or less in either root is one. The other window is as
        // empty as each entry that nobody ever needs.
        type Entry = fn(&mut EarlyArmTables) -> &mut u64;
        let (gigabyte, block) = (
            (window.base >> 30) as usize,
            (window.base >> 21) as usize % 512,
        );
        let other = 510 - gigabyte;
        type Seed<'a> = (&'a dyn Fn(&mut EarlyArmTables) -> &mut u64, u64);
        let seeds: [Seed<'_>; 14] = [
            (&|t| &mut t.program.l0.entries[0], DESC_TABLE_OR_PAGE),
            (&|t| &mut t.program.l0.entries[0], PAGE_SIZE_4K),
            (&|t| &mut t.program.l0.entries[1], DESC_VALID),
            (&|t| &mut t.program.l1.entries[gigabyte], DESC_TABLE_OR_PAGE),
            (&|t| &mut t.program.l1.entries[gigabyte], PAGE_SIZE_4K),
            (&|t| &mut t.program.l1.entries[other], DESC_VALID),
            (&|t| &mut t.program.l1.entries[1], DESC_VALID),
            (&|t| &mut t.program.l2.entries[block + 3], DESC_VALID),
            (&|t| &mut t.program.l2.entries[block + 8], DESC_VALID),
            (&|t| &mut t.program.l3[0].entries[1], DESC_AP_RO_EL1),
            (&|t| &mut t.program.l3[0].entries[1], DESC_NG),
            (&|t| &mut t.l1.entries[510], DESC_VALID),
            (&|t| &mut t.l2_ram.entries[64], DESC_VALID),
            (&|t| &mut t.l2_ram.entries[80], DESC_VALID),
        ];
        for (n, (entry, bits)) in seeds.into_iter().enumerate() {
            *entry(&mut tables) ^= bits;
            assert!(!tables.maps_loaded(root, frames, &image), "seed {n}");
            assert_eq!(tables.hide_loaded(root, frames, &image), refused);
            *entry(&mut tables) ^= bits;
        }

        // Around a copy the kernel has the runs and the program's root nothing.
        assert_eq!(tables.hide_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), []);
        assert_eq!(walk(&tables, root, root), kernel);
        assert!(!tables.maps_loaded(root, frames, &image));
        assert_eq!(tables.show_loaded(root, frames, &image), Ok(()));
        assert_eq!(walk(&tables, root, own), want);
        assert_eq!(walk(&tables, root, root), without);
        assert_eq!(tables.retire_loaded(root, frames, &image), Ok(()));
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
            .set_probe_page(root, Some((0x4440_0000, false, false, false)))
            .unwrap();
        assert_eq!(tables.install_loaded(root, frames, &image), refused);
        tables.set_probe_page(root, None).unwrap();
        for entry in [
            (|t| &mut t.program.l3[2].entries[9]) as Entry,
            |t| &mut t.program.l2.entries[100],
            |t| &mut t.program.l1.entries[7],
            |t| &mut t.program.l0.entries[7],
        ] {
            *entry(&mut tables) = DESC_VALID;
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
    use fos_frame_aarch64::mmu::LOADED;
    use fos_frame_aarch64::vectors::{UserTrap, met_foreign_page};
    use fos_frame_api::trap::{LOADED_SPANS, LoadedImage, LoadedSpan, PageAccess, Personality};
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
    // The class, WnR and a 32-bit instruction, and the status with its level.
    let fault = |class: u64, status: u64, far| UserTrap {
        syndrome: class << 26 | 1 << 25 | 1 << 6 | status,
        far,
        ..task_trap(0, 0)
    };
    // The UART, the page after the program's last one, and address 0.
    for foreign in [
        0x0900_0000,
        LOADED.base + 2 * PAGE_SIZE_4K,
        0,
        1 << 39,
        (1 << 48) - 1,
    ] {
        for image in [&native, &linux] {
            for class in [0x20, 0x24] {
                for level in 1..4 {
                    assert!(met_foreign_page(
                        image,
                        &fault(class, 0b1100 | level, foreign)
                    ));
                    // Nothing is there, or its access flag is not set.
                    for status in [0b0100, 0b1000] {
                        let trap = fault(class, status | level, foreign);
                        assert!(!met_foreign_page(image, &trap));
                    }
                }
                // Alignment, and a table that could not be read.
                for status in [0b10_0001, 0b01_1100] {
                    assert!(!met_foreign_page(image, &fault(class, status, foreign)));
                }
            }
            // An SVC and a misaligned stack pointer have no such status.
            for class in [0x15, 0x26] {
                assert!(!met_foreign_page(image, &fault(class, 0b1111, foreign)));
            }
        }
    }
    // Its own pages, which it may not write, and the entry part's in the
    // other half, which every root has.
    for own in [
        LOADED.base,
        LOADED.base + 2 * PAGE_SIZE_4K - 1,
        native.stack,
        fos_frame_aarch64::entry::BASE,
        u64::MAX,
    ] {
        for image in [&native, &linux] {
            assert!(!met_foreign_page(image, &fault(0x24, 0b1111, own)));
        }
    }
    let gateway = fault(0x24, 0b1111, LOADED.gateway + 4095);
    assert!(!met_foreign_page(&native, &gateway));
    assert!(met_foreign_page(&linux, &gateway));
}

/// What a processor lets EL0 do through three links and a leaf, with `SCTLR_EL1.WXN` set: where it
/// leads, and whether the program can read, write and run there. By the Arm ARM, D8.3 and D8.4.
fn el0_access(links: [u64; 3], leaf: u64) -> Option<(u64, [bool; 3])> {
    let bit = |entry: u64, n: u32| entry >> n & 1 == 1;
    // A link could take rights away from all that is below it (bits 59 to 63).
    let limited = links.iter().any(|link| link >> 59 != 0);
    let there = links
        .iter()
        .chain([&leaf])
        .all(|entry| entry & 0b11 == 0b11);
    // AP[1] opens a page for EL0, AP[2] closes it for writing. The access flag is never set by
    // the processor.
    if limited || !there || !bit(leaf, 6) || !bit(leaf, 10) {
        return None;
    }
    let write = !bit(leaf, 7);
    let run = !bit(leaf, 54) && !write;
    Some((leaf & 0x0000_FFFF_FFFF_F000, [true, write, run]))
}

/// `fos-gmu0o.3.3`: an entry allows what its permission says and nothing else, the kernel never runs
/// a program's page, and no translation of one space holds for another.
#[test]
fn fos_gmu0o_3_3_arm_program_entries_allow_what_they_say() {
    use fos_frame_aarch64::mmu::{
        FIRST_SPACE, SPACES_END, program_leaf, program_link, space_base, space_page,
    };
    use fos_frame_api::mmu::Perm;
    // The secure state, guarded pages, dirty state, runs of entries, and what is for software.
    const OTHER: u64 = 1 << 5 | 0b111 << 50 | 0x1FF << 55;
    for page in [0x1000, 0x4020_1000, (1 << 40) - 0x1000] {
        let links = [
            program_link(0x2000),
            program_link(page),
            program_link(0x9000),
        ];
        assert_eq!(links, [0x2003, page | 3, 0x9003]);
        for (perm, allowed) in [
            (Perm::Read, [true, false, false]),
            (Perm::ReadWrite, [true, true, false]),
            (Perm::ReadExec, [true, false, true]),
        ] {
            let leaf = program_leaf(page, perm);
            assert_eq!(el0_access(links, leaf), Some((page, allowed)), "{perm:?}");
            let kernel = DESC_NG | DESC_PXN;
            assert_eq!(leaf & (kernel | OTHER), kernel, "{perm:?}");
            // Memory in all caches, shared by all processors, as the kernel has it itself.
            assert_eq!(MAIR_VALUE >> (8 * (leaf >> 2 & 7)) & 0xFF, 0xFF);
            assert_eq!(leaf >> 8 & 0b11, 0b11);
        }
        assert_eq!(program_leaf(page, Perm::None), 0);
    }

    let mut bases = (0..(SPACES_END - FIRST_SPACE) as usize)
        .map(|place| space_base(0x4567_8000, place))
        .collect::<Vec<_>>();
    assert_eq!(bases.len(), 253);
    let kernels = [KERNEL_SPACE, PROGRAM_SPACE, COMPONENT_SPACE];
    bases.extend(kernels.map(|space| translation_base(0x4567_8000, space)));
    // Eight bits is what a processor compares (`TCR_EL1.AS`). The rest has to be zero.
    let mut identifiers = [false; 256];
    for base in bases {
        assert_eq!(base & 0x0000_FFFF_FFFF_FFFF, 0x4567_8000);
        let own = &mut identifiers[usize::try_from(base >> 48).unwrap()];
        assert!(!core::mem::replace(own, true), "{base:#x}");
    }

    // `TLBI VAE1` takes the identifier in the same place, no hint of a level in bits 44 to 47, and
    // below that the number of the page. Whatever a program has used, no other space is meant.
    for (address, number) in [
        (0x40_1fff, 0x401),
        ((1 << 47) - 1, (1 << 35) - 1),
        (u64::MAX, (1 << 44) - 1),
    ] {
        for place in [0, 252] {
            let space = (FIRST_SPACE + place as u64) << 48;
            assert_eq!(space_page(place, address), space | number, "{address:#x}");
        }
    }
}

/// `fos-gmu0o.3.3`: whatever stops a program of an address space, it goes on with all that it had,
/// and only a fault that it can repair counts as one.
#[test]
fn fos_gmu0o_3_3_arm_a_program_of_a_space_goes_on_with_all_it_had() {
    use fos_frame_aarch64::vectors::{
        PointerKeys, Program, REFUSED_RETURN, SVC_SYNDROME, TICK_SYNDROME, ThreadState, UserTrap,
    };
    use fos_frame_api::space::{Access, Stop};
    let keys = PointerKeys::draw(&[1, 2, 3, 4], 5);
    let mut program = Program::new(0x40_0080, [7, 8, 9], keys);
    let plan = program.plan().unwrap();
    assert_eq!((plan.pc, plan.sp, plan.flags), (0x40_0080, 0, 0));
    let (regs, thread) = program.registers();
    let mut first = [0; 31];
    first[..3].copy_from_slice(&[7, 8, 9]);
    assert_eq!((*regs, *thread), (first, ThreadState::fresh(keys)));

    // N and C are the program's own. So is a stack pointer that is no use to it.
    let regs = core::array::from_fn(|reg| 0x1111 * (reg as u64 + 1));
    let trap = UserTrap {
        pc: 0x40_0124,
        sp: 0xFFFF_0000_0000_0003,
        status: 0xA000_0000 | 1 << 21 | 1 << 12 | 0b11 << 10,
        syndrome: SVC_SYNDROME,
        far: 0xABCD_E123,
        value: regs[0],
        mask: regs[1],
        regs,
    };
    let check = |syndrome: u64, stop: Stop| {
        let mut program = program.clone();
        let stopped = program.stopped(&UserTrap { syndrome, ..trap });
        assert_eq!(stopped, stop, "{syndrome:x}");
        let plan = program.plan().unwrap();
        assert_eq!(
            (plan.pc, plan.sp, plan.flags),
            (trap.pc, trap.sp, 0xA000_0000)
        );
        assert_eq!((*program.registers().0, program.result()), (regs, regs[0]));
    };
    check(SVC_SYNDROME, Stop::Call);
    check(TICK_SYNDROME, Stop::Turn);
    let address = trap.far;
    for other in [SVC_SYNDROME | 1, 0, REFUSED_RETURN] {
        check(other, Stop::Refused(other));
    }
    // Every status an abort can have. What says that there is no entry for this, by the Arm ARM,
    // is a translation fault, an access flag fault or a permission fault at one of four levels.
    for class in 0..64 {
        for status in 0..64 {
            let repairable = (0b00_0100..=0b00_1111).contains(&status);
            // Bit 6 says that it was a write, but also that it was an instruction for the caches,
            // and bit 8 that it was one of those. Without an address (bit 10) nobody can help.
            for (bits, data) in [
                (0, Some(Access::Read)),
                (1 << 6, Some(Access::Write)),
                (1 << 8 | 1 << 6, Some(Access::Read)),
                (1 << 10, None),
                (1 << 10 | 1 << 6, None),
            ] {
                let access = match class {
                    0x24 => data,
                    // An instruction abort has no such bits.
                    0x20 if bits & 1 << 10 == 0 => Some(Access::Execute),
                    _ => None,
                };
                let syndrome = class << 26 | 1 << 25 | bits | status;
                let fault = access.filter(|_| repairable);
                let stop = fault.map(|access| Stop::Fault { address, access });
                if syndrome != SVC_SYNDROME {
                    check(syndrome, stop.unwrap_or(Stop::Refused(syndrome)));
                }
            }
        }
    }
    // Between two instructions, and right behind the last address, there is no next one.
    for pc in [0x40_0122, 1 << 47] {
        assert_eq!(program.stopped(&UserTrap { pc, ..trap }), Stop::Call);
        assert_eq!(program.plan(), None);
    }
}

/// `fos-jotdz`: the loaded program enters with only the gateway in X0,
/// resumes every register after `thread_yield` with a zero result, and any
/// other site, syndrome or saved state stops it.
#[test]
fn fos_jotdz_arm_loaded_entry_resume_and_stops_are_exact() {
    use fos_frame_aarch64::vectors::{
        EntryPlan, SVC_SYNDROME, UserTrap, loaded_resume, loaded_resume_call, loaded_resume_linux,
        loaded_start, loaded_stop,
    };
    use fos_frame_api::trap::{
        ABI_QUERY_ID, CHANNEL_CREATE_ID, CHANNEL_RECEIVE_ID, CHANNEL_SEND_ID, HANDLE_CLOSE_ID,
        HANDLE_DUPLICATE_ID, HANDLE_REPLACE_ID, HANDLE_REVOKE_ID, LOADED_SPANS, LoadedImage,
        LoadedSpan, LoadedStop, PageAccess, Personality, REGION_CLOSE_ID, REGION_OPEN_ID,
        THREAD_EXIT_ID, THREAD_YIELD_ID,
    };
    let base = 0x4421_0000;
    let gateway = 0x4420_1000;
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
        initial_handle: 0,
        service_handle: 0,
        personality: Personality::Native,
    };
    let (plan, regs) = loaded_start(&image).unwrap();
    assert_eq!(
        plan,
        EntryPlan {
            pc: image.entry,
            sp: image.sp,
            flags: 0,
        }
    );
    let mut expected = [0; 31];
    expected[0] = gateway;
    assert_eq!(regs, expected);
    let with_handle = LoadedImage {
        initial_handle: 1u64 << 32,
        service_handle: (1u64 << 32) | 1,
        ..image
    };
    let (_, handle_regs) = loaded_start(&with_handle).unwrap();
    expected[1] = with_handle.initial_handle;
    expected[2] = with_handle.service_handle;
    assert_eq!(handle_regs, expected);
    for bad in [
        LoadedImage {
            entry: 0xFFFF_0000_0000_1000,
            ..image
        },
        LoadedImage {
            entry: image.entry + 2,
            ..image
        },
        LoadedImage {
            sp: image.sp + 8,
            ..image
        },
    ] {
        assert_eq!(loaded_start(&bad), None, "{bad:?}");
    }

    let mut saved = [0u64; 31];
    for (i, word) in saved.iter_mut().enumerate() {
        *word = 0x0101_0101_0101_0101 * (i as u64 + 1);
    }
    let yielded = UserTrap {
        pc: gateway + 160 + 4,
        sp: image.sp,
        status: 0x6000_0000, // Z and C set: EL0t, nothing masked
        syndrome: SVC_SYNDROME,
        far: 0x1234,
        value: saved[0],
        mask: saved[1],
        regs: saved,
    };
    let root = 0x4100_0000;
    let expected_args = [saved[2], saved[3], saved[4], saved[5]];
    assert_eq!(
        loaded_stop(&image, &yielded, root),
        LoadedStop::Call {
            root,
            id: THREAD_YIELD_ID,
            instruction: gateway + 160,
            argument: saved[0],
            mask: saved[1],
            args: expected_args,
        }
    );
    let (plan, regs) = loaded_resume(&image, &yielded).unwrap();
    assert_eq!(
        plan,
        EntryPlan {
            pc: gateway + 164,
            sp: image.sp,
            flags: 0,
        }
    );
    let mut restored = saved;
    restored[0] = 0;
    assert_eq!(regs, restored);
    assert_eq!(loaded_resume_call(&image, &yielded, 1, 0), None);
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
            pc: gateway + offset + 4,
            value: 1u64 << 32,
            mask: 1,
            ..yielded
        };
        assert_eq!(
            loaded_stop(&image, &htrap, root),
            LoadedStop::Call {
                root,
                id,
                instruction: gateway + offset,
                argument: 1u64 << 32,
                mask: 1,
                args: expected_args,
            }
        );
        assert_eq!(loaded_resume(&image, &htrap), None);
        let (hplan, hregs) = loaded_resume_call(&image, &htrap, (1u64 << 32) | 1, 0).unwrap();
        assert_eq!(
            hplan,
            EntryPlan {
                pc: gateway + offset + 4,
                sp: image.sp,
                flags: 0,
            }
        );
        assert_eq!(hregs[0], (1u64 << 32) | 1);
        assert_eq!(hregs[1], 0);
        assert_eq!(hregs[2], saved[2]);
    }
    let exited = UserTrap {
        pc: gateway + 144 + 4,
        value: 5,
        ..yielded
    };
    assert_eq!(
        loaded_stop(&image, &exited, root),
        LoadedStop::Call {
            root,
            id: THREAD_EXIT_ID,
            instruction: gateway + 144,
            argument: 5,
            mask: saved[1],
            args: expected_args,
        }
    );
    assert_eq!(loaded_resume(&image, &exited), None);
    assert_eq!(loaded_resume_call(&image, &exited, 0, 0), None);
    // An exit needs no stack.
    for sp in [8, !15] {
        assert_eq!(
            loaded_stop(&image, &UserTrap { sp, ..exited }, root),
            loaded_stop(&image, &exited, root)
        );
    }
    // `BLR` to a stub on a BTI processor leaves BTYPE in SPSR: still a call,
    // and the resume clears it.
    let branched = UserTrap {
        status: 0x6000_0800,
        ..yielded
    };
    assert_eq!(
        loaded_stop(&image, &branched, root),
        loaded_stop(&image, &yielded, root)
    );
    assert_eq!(
        loaded_resume(&image, &branched),
        loaded_resume(&image, &yielded)
    );
    for trap in [
        // An unmapped gateway slot (slot 8), an off-by-one site, the program page.
        UserTrap {
            pc: gateway + 128 + 4,
            ..yielded
        },
        UserTrap {
            pc: gateway + 160 + 8,
            ..yielded
        },
        UserTrap {
            pc: image.entry + 4,
            ..yielded
        },
        UserTrap { pc: 2, ..yielded },
        // A stack pointer that no return takes, after a yield and after another call.
        UserTrap {
            sp: image.sp + 8,
            ..yielded
        },
        UserTrap { sp: !15, ..yielded },
        UserTrap {
            pc: gateway + 4,
            sp: image.sp + 8,
            ..yielded
        },
        // A data abort, an SVC with an immediate, a masked or EL1 state.
        UserTrap {
            syndrome: 0x9200_000f,
            ..yielded
        },
        UserTrap {
            syndrome: SVC_SYNDROME | 1,
            ..yielded
        },
        UserTrap {
            status: 0x3c0,
            ..yielded
        },
        UserTrap {
            status: 0x5,
            ..yielded
        },
        // SSBS, PAN and single-step state are not the program's to change.
        UserTrap {
            status: 0x6000_1000,
            ..yielded
        },
        UserTrap {
            status: 0x40_0000,
            ..yielded
        },
        UserTrap {
            status: 0x20_0000,
            ..yielded
        },
    ] {
        assert_eq!(
            loaded_stop(&image, &trap, root),
            LoadedStop::Refused {
                pc: trap.pc,
                syndrome: trap.syndrome
            },
            "{trap:?}"
        );
        assert_eq!(loaded_resume(&image, &trap), None, "{trap:?}");
    }

    // FOS-INV-11 + AArch64 Linux SVC #0 syscall trap decoding & resume.
    let linux_img = LoadedImage {
        personality: Personality::Linux,
        gateway: 0,
        ..image
    };
    let (_, lstart_regs) = loaded_start(&linux_img).unwrap();
    assert_eq!(lstart_regs, [0u64; 31]);
    let mut lregs = saved;
    lregs[8] = 64; // write(1, buf, len)
    let ltrap = UserTrap {
        pc: base + 0x1020 + 4,
        regs: lregs,
        ..yielded
    };
    assert_eq!(
        loaded_stop(&linux_img, &ltrap, root),
        LoadedStop::LinuxSyscall {
            root,
            instruction: base + 0x1020,
            nr: 64,
            args: [lregs[0], lregs[1], lregs[2], lregs[3], lregs[4], lregs[5]],
            exit_status: None,
            is_yield: false,
        }
    );
    let stopped = |trap: &UserTrap| loaded_stop(&linux_img, trap, root);
    let (lplan, lres_regs) = loaded_resume_linux(&stopped(&ltrap), &ltrap, 22).unwrap();
    assert_eq!(
        lplan,
        EntryPlan {
            pc: base + 0x1024,
            sp: image.sp,
            flags: 0,
        }
    );
    assert_eq!(lres_regs[0], 22);
    assert_eq!(lres_regs[1..], lregs[1..]);
    // SVC #0 from unmapped native gateway VA is refused under Personality::Linux!
    assert_eq!(
        loaded_stop(&linux_img, &yielded, root),
        LoadedStop::Refused {
            pc: yielded.pc,
            syndrome: yielded.syndrome,
        }
    );
    // exit_group(0) (nr=94) decodes exit_status=Some(0) and cannot resume.
    let mut eregs = lregs;
    eregs[8] = 94;
    eregs[0] = 0;
    let etrap = UserTrap {
        regs: eregs,
        ..ltrap
    };
    assert_eq!(
        loaded_stop(&linux_img, &etrap, root),
        LoadedStop::LinuxSyscall {
            root,
            instruction: base + 0x1020,
            nr: 94,
            args: [eregs[0], eregs[1], eregs[2], eregs[3], eregs[4], eregs[5]],
            exit_status: Some(0),
            is_yield: false,
        }
    );
    for trap in [etrap, yielded] {
        assert_eq!(loaded_resume_linux(&stopped(&trap), &trap, 0), None);
    }
}

/// `fos-3k4gv`: a tick finds a Linux program at any instruction, and it goes on
/// there with every register and its condition flags. Nothing else of PSTATE
/// comes back, and only its next instruction can refuse it.
#[test]
fn fos_3k4gv_arm_tick_goes_on_where_it_was() {
    use fos_frame_aarch64::vectors::{
        EntryPlan, SVC_SYNDROME, TICK_SYNDROME, ThreadState, UserTrap, loaded_after_tick,
        loaded_context, loaded_resume_at, loaded_resume_linux, loaded_stop, tick_count,
    };
    use fos_frame_api::trap::{LOADED_SPANS, LoadedImage, LoadedStop, Personality};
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
    let mut regs = [0; 31];
    for (i, word) in regs.iter_mut().enumerate() {
        *word = 0x0101_0101_0101_0101 * (i as u64 + 1);
    }
    // N and C are the program's own.
    let kept = 0xa000_0000;
    let tick = UserTrap {
        pc: 0x0620_f124,
        sp: linux.sp - 32,
        status: kept,
        syndrome: TICK_SYNDROME,
        far: 0,
        value: regs[0],
        mask: regs[1],
        regs,
    };
    assert_eq!(loaded_stop(&linux, &tick, 0), LoadedStop::Tick);
    let expected = EntryPlan {
        pc: tick.pc,
        sp: tick.sp,
        flags: kept,
    };
    assert_eq!(loaded_after_tick(&linux, &tick), Some((expected, regs)));
    // BTYPE, SSBS, DIT and TCO do not come back.
    let odd = UserTrap {
        status: kept | 0xc00 | 1 << 12 | 1 << 24 | 1 << 25,
        ..tick
    };
    assert_eq!(loaded_after_tick(&linux, &odd), Some((expected, regs)));
    // SP_EL0 is only ever used at EL0, so any value goes back as it is.
    for sp in [0, 8, 0x0000_8000_0000_0000, u64::MAX] {
        let (plan, _) = loaded_after_tick(&linux, &UserTrap { sp, ..tick }).unwrap();
        assert_eq!(plan.sp, sp);
    }
    // No address of a program's next, a native program, and any other stop.
    let refused = |trap: UserTrap| LoadedStop::Refused {
        pc: trap.pc,
        syndrome: trap.syndrome,
    };
    for pc in [tick.pc + 2, 0x0000_8000_0000_0000, 0xffff_8000_0000_0000] {
        let trap = UserTrap { pc, ..tick };
        assert_eq!(loaded_stop(&linux, &trap, 0), refused(trap));
        assert_eq!(loaded_after_tick(&linux, &trap), None);
    }
    assert_eq!(loaded_stop(&native, &tick, 0), refused(tick));
    assert_eq!(loaded_after_tick(&native, &tick), None);
    let call = UserTrap {
        syndrome: SVC_SYNDROME,
        ..tick
    };
    assert_eq!(loaded_after_tick(&linux, &call), None);
    let stop = loaded_stop(&linux, &tick, 0);
    assert_eq!(loaded_resume_linux(&stop, &tick, 0), None);

    // Where a handler returns to, the flags come back by the same rule.
    let mut thread = ThreadState::FRESH;
    let mut at = loaded_context(&odd, &thread);
    assert_eq!(at.flags, odd.status);
    assert_eq!(
        loaded_resume_at(&linux, &at, &mut thread),
        Some((expected, regs))
    );
    at.sp += 8;
    assert_eq!(loaded_resume_at(&linux, &at, &mut thread), None);

    // Ten milliseconds of QEMU's counter and of a slower one.
    assert_eq!(tick_count(1_000_000_000), 10_000_000);
    assert_eq!(tick_count(62_500_000), 625_000);
    assert_eq!(tick_count(24_000_000), 240_000);
}

#[test]
fn fos_bezq_arm_seam_vectors_and_16k_granule_classification() {
    use fos_frame_aarch64::seam::ArmFrameBackend;
    use fos_frame_api::Provenance;
    use fos_frame_api::seam::{
        BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RO_EXEC_16K,
        DIGEST_LEAF_RW_NX_4K, FrameSeamBackend, SEAM_VECTORS, SeamOutcome, SeamRefusal, SeamVector,
        UnsupportedVector,
    };

    let mut arm = ArmFrameBackend::new(Provenance::Simulated);
    assert_eq!(arm.kind(), BackendKind::Aarch64);
    assert_eq!(
        arm.run_vector(SeamVector::LeafRoExec4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)
    );
    assert_eq!(
        arm.run_vector(SeamVector::LeafRwNx4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)
    );
    assert_eq!(
        arm.run_vector(SeamVector::LeafDeviceMmio4K),
        SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)
    );
    assert_eq!(
        arm.run_vector(SeamVector::RefuseWx4K),
        SeamOutcome::Refused(SeamRefusal::WritableAndExecutable)
    );
    assert_eq!(
        arm.run_vector(SeamVector::Granule16KLeafRoExec),
        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_16K)
    );
    assert_eq!(
        arm.run_vector(SeamVector::HardwareMteTagCheck),
        SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
    );
    for vec in SEAM_VECTORS {
        let out = arm.run_vector(vec);
        if vec == SeamVector::HardwareMteTagCheck {
            assert_eq!(
                out,
                SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
            );
        } else {
            assert!(!matches!(out, SeamOutcome::Unsupported(_)));
        }
    }
}

#[test]
fn fos_op9q_arm_dtb_acpi_and_pptt_parsers_are_fuzz_clean() {
    use fos_frame_aarch64::discovery;
    use fos_frame_aarch64::topology::{self, Topology};

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }
        fn below(&mut self, n: usize) -> usize {
            (self.next() as usize) % n
        }
    }

    fn mutate_bytes(rng: &mut Rng, seed: &[u8]) -> Vec<u8> {
        let mut buf = seed.to_vec();
        let edits = 1 + rng.below(3);
        for _ in 0..edits {
            match rng.below(6) {
                0 if !buf.is_empty() => {
                    let i = rng.below(buf.len());
                    buf[i] ^= 1u8 << rng.below(8);
                }
                1 if !buf.is_empty() => {
                    let i = rng.below(buf.len());
                    const INTERESTING: [u8; 6] = [0x00, 0x01, 0x04, 0x7F, 0x80, 0xFF];
                    buf[i] = INTERESTING[rng.below(INTERESTING.len())];
                }
                2 if buf.len() >= 4 => {
                    let i = rng.below(buf.len() - 3);
                    let v: u32 = match rng.below(5) {
                        0 => 0,
                        1 => 1,
                        2 => 4,
                        3 => u32::MAX,
                        _ => 0xFFFF_FFF0,
                    };
                    buf[i..i + 4].copy_from_slice(&v.to_be_bytes());
                }
                3 if !buf.is_empty() => {
                    let new_len = rng.below(buf.len());
                    buf.truncate(new_len);
                }
                4 => {
                    let extra = 1 + rng.below(16);
                    let byte = rng.next() as u8;
                    buf.resize(buf.len() + extra, byte);
                }
                _ if buf.len() >= 2 => {
                    let a = rng.below(buf.len());
                    let b = rng.below(buf.len());
                    buf.swap(a, b);
                }
                _ => {}
            }
        }
        buf
    }

    const ROUNDS: usize = 4_000;
    let mut rng = Rng(0x0F05_A64F_0000_0001);

    // 0. Reject wrapping physical ranges BEFORE asking the firmware reader on
    //    both ACPI (`discover_acpi`, `AcpiTables::read`) and DTB (`discover_dtb`).
    assert_eq!(
        discovery::discover_acpi(u64::MAX - 15, |at, len| {
            panic!("discover_acpi asked reader for wrapping range {at:#x}+{len}");
        }),
        Err(DiscoveryError::InvalidTableRange)
    );
    assert_eq!(
        discovery::discover_dtb(u64::MAX - 15, |at, len| {
            panic!("discover_dtb asked reader for wrapping range {at:#x}+{len}");
        }),
        Err(DiscoveryError::InvalidTableRange)
    );
    let wrap_res = PlatformResources {
        pptt: discovery::Named::At(u64::MAX - 15),
        ..PlatformResources::default()
    };
    let wrap_tables = topology::AcpiTables::read(&wrap_res, |at, len| {
        panic!("AcpiTables::read asked reader for wrapping range {at:#x}+{len}");
    });
    assert_eq!(
        wrap_tables.pptt,
        Some(Err(fos_frame_api::acpi::TableError::Unreadable(
            u64::MAX - 15
        )))
    );

    // 1. Fuzz DTB discovery (`parse_dtb`) over QEMU virt DTB seed + cpu-map tree.
    let dtb_seed = build_synthetic_dtb();
    let baseline_dtb = discovery::parse_dtb(&dtb_seed).expect("baseline virt DTB parses");
    assert_eq!(baseline_dtb.pl011_base, 0x0900_0000);
    let mut dtb_ok = 0usize;
    let mut dtb_err = 0usize;
    for _ in 0..ROUNDS {
        let mut cand = mutate_bytes(&mut rng, &dtb_seed);
        if rng.below(4) == 0 && cand.len() >= 8 {
            // Keep FDT magic + exact totalsize intact on 25% of inputs so mutations
            // reach deep into the structure/strings blocks and property decoders.
            let len = cand.len() as u32;
            cand[0..4].copy_from_slice(&discovery::FDT_MAGIC.to_be_bytes());
            cand[4..8].copy_from_slice(&len.to_be_bytes());
        }
        match discovery::parse_dtb(&cand) {
            Ok(res) => {
                assert!(res.timer_ppi != 0);
                assert!(matches!(res.gic_version, 0 | 2 | 3));
                assert!(fos_frame_pci::distinct(&res.ecam).is_ok());
                if res.supports_early_mmio() {
                    assert!(res.pl011_base != 0 && res.gicd_base != 0);
                }
                for win in res.ecam.iter().flatten() {
                    assert!(win.start_bus <= win.end_bus);
                    assert!(win.base != 0);
                }
                dtb_ok += 1;
            }
            Err(_) => dtb_err += 1,
        }
    }
    assert!(
        dtb_ok >= 50 && dtb_err >= 50,
        "dtb fuzz coverage ok={dtb_ok} err={dtb_err}"
    );

    // 2. Fuzz DTB `/cpus/cpu-map` topology parser (`Topology::from_cpu_map`).
    let tree8 = virt_tree_8();
    let res8 = discovery::parse_dtb(&tree8).expect("virt_tree_8 parses");
    let topo8 = Topology::from_cpu_map(&tree8, &res8.cpus, &res8.cpu_names, 0)
        .expect("virt_tree_8 topology parses");
    assert_eq!((topo8.packages(), topo8.cores()), (2, 4));
    let mut cm_ok = 0usize;
    let mut cm_err = 0usize;
    for _ in 0..ROUNDS {
        let cand = mutate_bytes(&mut rng, &tree8);
        match Topology::from_cpu_map(&cand, &res8.cpus, &res8.cpu_names, 0) {
            Ok(t) => {
                assert!(t.packages() >= 1 && t.cores() >= 1);
                assert!(t.place(res8.cpus.ids().len() - 1).is_some());
                cm_ok += 1;
            }
            Err(_) => cm_err += 1,
        }
    }
    assert!(
        cm_ok >= 50 && cm_err >= 50,
        "cpu-map fuzz coverage ok={cm_ok} err={cm_err}"
    );

    // 3. Fuzz Arm ACPI PPTT parser (`Topology::from_pptt` + `fos_frame_api::acpi::parse_pptt`).
    let pptt8 = virt_pptt_8();
    let giccs: Vec<_> = (0..8).map(|i| (1u32, i as u64)).collect();
    let acpi_mem = virt_acpi(&giccs, core::slice::from_ref(&pptt8));
    let acpi_res = discover(&acpi_mem).expect("virt_acpi 8 parses");
    assert!(Topology::from_pptt(&pptt8, &acpi_res.cpus, &acpi_res.cpu_names, 0).is_ok());
    let mut pptt_ok = 0usize;
    let mut pptt_err = 0usize;
    for _ in 0..ROUNDS {
        let mut cand = mutate_bytes(&mut rng, &pptt8);
        if rng.below(3) == 0 && cand.len() >= 36 {
            cand[0..4].copy_from_slice(b"PPTT");
            let len = cand.len() as u32;
            cand[4..8].copy_from_slice(&len.to_le_bytes());
            finalize_acpi_checksum(&mut cand);
        }
        let _ = fos_frame_api::acpi::parse_pptt(&cand);
        match Topology::from_pptt(&cand, &acpi_res.cpus, &acpi_res.cpu_names, 0) {
            Ok(t) => {
                assert!(t.packages() >= 1 && t.cores() >= 1);
                pptt_ok += 1;
            }
            Err(topology::TopologyError::Table(e)) => {
                if let Some(off) = e.offset() {
                    assert!(off < cand.len(), "offset {off} outside len {}", cand.len());
                }
                pptt_err += 1;
            }
            Err(_) => pptt_err += 1,
        }
    }
    assert!(
        pptt_ok >= 50 && pptt_err >= 50,
        "pptt fuzz coverage ok={pptt_ok} err={pptt_err}"
    );

    // 4. Fuzz Arm ACPI root/table discovery (`discover_acpi`) with strict non-wrapping reader check.
    let mut acpi_ok = 0usize;
    let mut acpi_err = 0usize;
    for _ in 0..ROUNDS {
        let mut mem = acpi_mem.clone();
        let keys: Vec<u64> = mem.keys().copied().collect();
        let pick = keys[rng.below(keys.len())];
        if let Some(tbl) = mem.get_mut(&pick) {
            *tbl = mutate_bytes(&mut rng, tbl);
            if rng.below(2) == 0 && tbl.len() >= 36 && pick != 0x6000 {
                let len = tbl.len() as u32;
                tbl[4..8].copy_from_slice(&len.to_le_bytes());
                finalize_acpi_checksum(tbl);
            }
        }
        let res = discovery::discover_acpi(0x6000, |at, len| {
            assert!(
                at.checked_add(len as u64).is_some(),
                "Arm ACPI walk must never ask for a wrapping range"
            );
            mem.iter().find_map(|(&base, bytes)| {
                let off = usize::try_from(at.checked_sub(base)?).ok()?;
                bytes.get(off..off.checked_add(len)?)
            })
        });
        match res {
            Ok(r) => {
                assert!(matches!(r.gic_version, 0 | 2 | 3));
                assert!(fos_frame_pci::distinct(&r.ecam).is_ok());
                if r.supports_early_mmio() {
                    assert!(r.pl011_base != 0 && r.gicd_base != 0);
                }
                acpi_ok += 1;
            }
            Err(_) => acpi_err += 1,
        }
    }
    assert!(
        acpi_ok >= 50 && acpi_err >= 50,
        "arm acpi fuzz coverage ok={acpi_ok} err={acpi_err}"
    );
}

#[test]
fn fos_zyju8_probe_page_breaks_before_it_makes_and_gives_the_window_back() {
    use fos_frame_aarch64::mmu::{DESC_NG, DESC_SH_INNER, LOADED};
    let root = 0x4100_0000;
    let early = || {
        let mut tables = Box::new(EarlyArmTables::empty());
        tables
            .build_virt_early(
                root + 8192,
                root + 12288,
                root + 16384,
                0x4420_1000,
                0x4420_4000,
                [0x4420_5000, 0x4420_a000],
                0x4421_0000,
            )
            .unwrap();
        tables
    };
    let mut tables = early();
    let empty = copy_arm(&tables);
    let link = |offset: usize| (root + offset as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
    let links = [
        link(std::mem::offset_of!(EarlyArmTables, probe_l2)),
        link(std::mem::offset_of!(EarlyArmTables, probe_l3)),
    ];
    let top = (LOADED.base >> 30) as usize;
    assert_eq!(LOADED.base, (top as u64) << 30);
    let (frame, run) = (0x4440_0000, 0x4600_0000);
    assert!(tables.holds_run(root, run));
    let page = DESC_VALID
        | DESC_TABLE_OR_PAGE
        | DESC_AF
        | DESC_NG
        | DESC_UXN
        | DESC_ATTR_NORMAL
        | DESC_SH_INNER;
    for (leaf, want) in [
        (
            (frame, false, false, false),
            frame | page | DESC_AP_RO_EL1 | DESC_PXN,
        ),
        (
            (frame + PAGE_SIZE_4K, false, false, false),
            (frame + PAGE_SIZE_4K) | page | DESC_AP_RO_EL1 | DESC_PXN,
        ),
        ((frame, true, false, false), frame | page | DESC_PXN),
        ((frame, false, true, false), frame | page | DESC_AP_RO_EL1),
        // A page that EL0 runs, EL1 does not.
        (
            (frame, false, true, true),
            ((frame | page) & !DESC_UXN) | DESC_AP_RO_EL1 | DESC_AP_USER | DESC_PXN,
        ),
        (
            (frame, false, false, true),
            frame | page | DESC_AP_RO_EL1 | DESC_AP_USER | DESC_PXN,
        ),
    ] {
        tables.set_probe_page(root, Some(leaf)).unwrap();
        assert_eq!(tables.probe_l3.entries[0], want);
        assert_eq!([tables.l1.entries[top], tables.probe_l2.entries[0]], links);
        // No program can be mapped meanwhile.
        assert!(!tables.holds_run(root, run));
        // A live page is not replaced: it must lead nowhere first.
        let live = copy_arm(&tables);
        assert_eq!(
            tables.set_probe_page(root, Some((frame, false, false, false))),
            Err(MmuError::DeviceWindowInUse)
        );
        assert!(same_arm(&tables, &live));
        for _ in 0..2 {
            tables.set_probe_page(root, None).unwrap();
            assert!(same_arm(&tables, &empty));
        }
    }
    assert!(tables.holds_run(root, run));

    for (leaf, want) in [
        ((frame, true, true, false), MmuError::WritableAndExecutable),
        ((frame, true, true, true), MmuError::WritableAndExecutable),
        (
            (frame + 8, false, false, false),
            MmuError::MisalignedAddress,
        ),
        ((1 << 52, false, false, false), MmuError::MisalignedAddress),
    ] {
        assert_eq!(tables.set_probe_page(root, Some(leaf)), Err(want));
        assert!(same_arm(&tables, &empty));
    }

    // Anything else in the window's tables is refused, and kept.
    let others: [fn(&mut EarlyArmTables) -> &mut u64; 8] = [
        |t| &mut t.program.l0.entries[0],
        |t| &mut t.l1.entries[510],
        |t| &mut t.probe_l2.entries[0],
        |t| &mut t.probe_l2.entries[1],
        |t| &mut t.probe_l3.entries[0],
        |t| &mut t.probe_l3.entries[1],
        |t| &mut t.probe_l3.entries[511],
        |t| &mut t.program.l1.entries[510],
    ];
    for (i, other) in others.into_iter().enumerate() {
        let mut used = early();
        *other(&mut used) = 0x4700_0000 | DESC_VALID;
        let before = copy_arm(&used);
        for leaf in [None, Some((frame, false, false, false))] {
            assert_eq!(
                used.set_probe_page(root, leaf),
                Err(MmuError::DeviceWindowInUse),
                "{i}"
            );
            assert!(same_arm(&used, &before), "{i}");
        }
    }
}

/// `fos-zpsb`: a processor wakes its own redistributor, found by its affinity,
/// or none at all. Another one's would leave its timer without an interrupt.
#[test]
fn fos_zpsb_arm_each_processor_finds_its_own_redistributor() {
    use fos_frame_aarch64::discovery::MAX_CPUS;
    use fos_frame_aarch64::smp::redistributor;
    const FIRST: u64 = 0x080A_0000;
    const VLPIS: u32 = 1 << 1;
    const LAST: u32 = 1 << 4;
    // Each frame's GICR_TYPER, low word then affinity, one stride apart.
    let run = |stride: u64, kinds: &'static [(u32, u32)]| {
        move |at: u64| {
            let (frame, reg) = ((at - FIRST) / stride, (at - FIRST) % stride);
            let (low, affinity) = kinds[frame as usize];
            match reg {
                0x8 => low,
                0xC => affinity,
                _ => panic!("{reg:#x}"),
            }
        }
    };
    let v3 = run(
        0x2_0000,
        &[(0, 0), (1 << 8, 1), (0, 0x0200_0105), (LAST, 3), (0, 4)],
    );
    for (affinity, frame) in [(0, 0), (1, 1), (0x0200_0105, 2), (3, 3)] {
        let found = redistributor(FIRST, affinity, v3);
        assert_eq!(found, Some(FIRST + frame * 0x2_0000));
    }
    // The one after the last belongs to nobody here.
    assert_eq!(redistributor(FIRST, 4, v3), None);
    let v4 = run(0x4_0000, &[(VLPIS, 7), (VLPIS | LAST, 8)]);
    assert_eq!(redistributor(FIRST, 8, v4), Some(FIRST + 0x4_0000));
    assert_eq!(redistributor(FIRST, 9, v4), None);

    // No address, one that is not mapped, and a run that never ends.
    let never = |_: u64| -> u32 { panic!("read") };
    assert_eq!(redistributor(0, 0, never), None);
    assert_eq!(redistributor(1 << 30, 0, never), None);
    let reads = std::cell::Cell::new(0);
    let endless = |at: u64| {
        reads.set(reads.get() + 1);
        assert!(at < 1 << 30);
        0
    };
    assert_eq!(redistributor(FIRST, 1, endless), None);
    assert_eq!(reads.replace(0), 2 * MAX_CPUS);
    assert_eq!(redistributor((1 << 30) - 0x2_0000, 1, endless), None);
    assert_eq!(reads.get(), 2);
}

/// `fos-zpsb`: a program gets a watchpoint only on its own memory, in a slot
/// that every processor has, and it stops EL0 alone.
#[test]
fn fos_zpsb_arm_watchpoints_stay_in_the_program_window() {
    use fos_frame_aarch64::mmu::LOADED;
    use fos_frame_aarch64::vectors::{ThreadState, WATCH_SLOTS, watch_control};
    let window = LOADED.range();
    let mut thread = ThreadState::FRESH;
    for (slot, addr) in [
        (0, window.start - 8),
        (0, window.end),
        (0, window.start + 4),
        (0, 0x4000_0000),
        (0, 0),
        (0, 0xFFFF_8000_0000_0000),
        (WATCH_SLOTS, window.start),
    ] {
        assert!(!thread.set_watch(slot, addr), "{slot} {addr:#x}");
        assert_eq!(thread, ThreadState::FRESH);
    }
    let controls = |thread: &ThreadState| [0, 1].map(|slot| watch_control(thread.watch(), slot));
    assert_eq!(controls(&thread), [0, 0]);
    assert!(thread.set_watch(1, window.end - 8));
    assert_eq!(thread.watch().watch_addrs, [0, window.end - 8, 0, 0]);
    // Enabled, for EL0 only, loads and stores, all eight bytes.
    assert_eq!(controls(&thread), [0, 0x1FFD]);
    assert!(thread.set_watch(0, window.start));
    assert_eq!(controls(&thread), [0x1FFD, 0x1FFD]);
}

fn task_trap(syndrome: u64, far: u64) -> fos_frame_aarch64::vectors::UserTrap {
    fos_frame_aarch64::vectors::UserTrap {
        pc: fos_frame_aarch64::vectors::TaskState::PAGE + 100,
        sp: 7,
        status: 0x6000_0000 | 1 << 21,
        syndrome,
        far,
        value: 0,
        mask: 0,
        regs: [9; 31],
    }
}

/// `fos-zpsb`: the two tasks differ in every register they check, so one that
/// finds what the other left finds something wrong. Each seeded loss changes
/// its own kind of register and nothing else.
#[test]
fn fos_zpsb_arm_tasks_differ_in_every_register_they_check() {
    use fos_frame_aarch64::mmu::LOADED;
    use fos_frame_aarch64::vectors::{EntryPlan, TaskState, loaded_context};
    use fos_frame_api::mmu::TaskLoss;
    let saved = |task: &TaskState| loaded_context(&task_trap(0, 0), &task.thread).fp;
    // Every number a task checks, in the order it does.
    let numbers = |task: &TaskState| -> Vec<u64> {
        let fp = saved(task);
        let halves = fp[16..512].as_chunks::<8>().0;
        let registers = std::iter::once(0).chain(3..29).map(|reg| task.regs[reg]);
        let vectors = halves.iter().map(|half| u64::from_le_bytes(*half));
        registers.chain([task.sp]).chain(vectors).collect()
    };
    let tasks = [0, 1].map(|task| {
        let mut state = TaskState::EMPTY;
        state.reset(task);
        state
    });
    for (task, state) in tasks.iter().enumerate() {
        let sequence = numbers(state);
        assert_eq!(sequence.len(), 1 + 26 + 1 + 62);
        assert!(
            sequence
                .windows(2)
                .all(|pair| pair[1] - pair[0] == TaskState::STEP)
        );
        let words = LOADED.base + 2048 + 64 * task as u64;
        assert_eq!(state.regs[30], TaskState::WORD[task]);
        assert_eq!(state.regs[29], TaskState::UNSIGNED);
        assert_eq!(state.thread.thread_pointer(), words);
        assert_eq!(state.thread.watch().active_mask, 1 << task);
        assert_eq!(state.thread.watch().watch_addrs[task], words + 8);
        for (plan, pc) in [
            (state.plan(), LOADED.base + 16),
            (state.watch_plan(), LOADED.base),
        ] {
            let sp = state.sp;
            assert_eq!(plan, Some(EntryPlan { pc, sp, flags: 0 }));
        }
    }
    let (first, second) = (numbers(&tasks[0]), numbers(&tasks[1]));
    assert!(first.iter().all(|number| !second.contains(number)));

    let kinds = |a: &TaskState, b: &TaskState| {
        let (fp, other) = (saved(a), saved(b));
        let (thread, others) = (&a.thread, &b.thread);
        [
            (TaskLoss::Integer, (a.regs, a.sp) != (b.regs, b.sp)),
            (TaskLoss::Vector, fp[..512] != other[..512]),
            (TaskLoss::Control, fp[512..] != other[512..]),
            (
                TaskLoss::ThreadPointer,
                thread.thread_pointer() != others.thread_pointer(),
            ),
            (TaskLoss::Watchpoint, thread.watch() != others.watch()),
            (TaskLoss::Keys, thread.keys() != others.keys()),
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
        for none in [TaskLoss::X87, TaskLoss::Stalled, TaskLoss::Trap] {
            let mut state = *own;
            state.damage(task, none);
            assert_eq!(state, *own);
        }
    }
}

/// `fos-zpsb`: only the end of its turn lets a task go on, with the registers
/// it was stopped with. Everything else says what it lost.
#[test]
fn fos_zpsb_arm_a_task_says_what_it_lost() {
    use fos_frame_aarch64::vectors::{SVC_SYNDROME, TICK_SYNDROME, TaskState};
    use fos_frame_api::mmu::TaskLoss;
    const WATCHPOINT: u64 = 0xD200_0022;
    const LOSSES: [TaskLoss; 6] = [
        TaskLoss::Integer,
        TaskLoss::Vector,
        TaskLoss::Control,
        TaskLoss::ThreadPointer,
        TaskLoss::Watchpoint,
        TaskLoss::Keys,
    ];
    let brk = |code: u64| 0xF200_0000 | code;
    for task in [0, 1] {
        let mut start = TaskState::EMPTY;
        start.reset(task);
        for (syndrome, loss) in [
            (brk(1), TaskLoss::Integer),
            (brk(2), TaskLoss::Vector),
            (brk(5), TaskLoss::ThreadPointer),
            (brk(6), TaskLoss::Watchpoint),
            (brk(0), TaskLoss::Trap),
            (brk(9), TaskLoss::Keys),
            (brk(10), TaskLoss::Trap),
            (WATCHPOINT, TaskLoss::Watchpoint),
            // A read that faults, and then a fetch.
            (0x9200_0007, TaskLoss::ThreadPointer),
            (0x8200_0007, TaskLoss::Trap),
            (0x0200_0000, TaskLoss::Trap),
            (SVC_SYNDROME, TaskLoss::Trap),
            // An interrupt that was not the timer's.
            (0, TaskLoss::Trap),
        ] {
            let mut state = start;
            let lost = state.after(task, &task_trap(syndrome, 0));
            assert_eq!((lost, state), (Some(loss), start), "{syndrome:#x}");
        }
        let own = TaskState::words(task) + TaskState::WATCHED;
        let other = TaskState::words(1 - task) + TaskState::WATCHED;
        assert!(TaskState::watched(task, &task_trap(WATCHPOINT, own)));
        assert!(!TaskState::watched(task, &task_trap(WATCHPOINT, other)));
        assert!(!TaskState::watched(task, &task_trap(brk(6), own)));

        // The condition flags go on with the task, and nothing else of SPSR.
        let tick = task_trap(TICK_SYNDROME, 0);
        let mut state = start;
        assert_eq!(state.after(task, &tick), None);
        assert_eq!((state.regs, state.sp), ([9; 31], 7));
        assert_eq!((state.pc, state.flags), (tick.pc, 0x6000_0000));
        assert_eq!(state.count(), 9);
        let mut state = start;
        state.damage(task, TaskLoss::Control);
        assert_eq!(state.after(task, &tick), Some(TaskLoss::Control));
        // Wherever the task was stopped, it begins a round without the thing.
        for loss in LOSSES {
            let (mut stopped, mut fresh) = (start, start);
            assert_eq!(stopped.after(task, &tick), None);
            // It keeps what its keys made.
            fresh.regs[TaskState::SIGNED] = 9;
            stopped.damage(task, loss);
            fresh.damage(task, loss);
            assert_eq!((stopped, stopped.pc), (fresh, start.pc), "{loss:?}");
        }
    }
}

/// `fos-10ij`: each status that the boot probe hands to `ERET` is illegal by
/// the manual's rules, and the check refuses it before it could get there.
#[test]
fn fos_10ij_arm_broken_returns_are_illegal_and_never_pass_the_check() {
    use fos_frame_aarch64::vectors::{BROKEN_RETURNS, REFUSED_RETURN, SVC_SYNDROME, TICK_SYNDROME};
    use fos_frame_api::trap::{AddrWidth, Arm64UserContext, TrapError};
    // Arm ARM, illegal exception returns from AArch64 at EL1: a mode with bit 1
    // set, EL0 with an SP of its own, or a higher level.
    let illegal = |status: u64| {
        let mode = status & 0x1f;
        mode & 0x10 == 0 && (mode & 2 != 0 || mode == 1 || mode >> 2 > 1)
    };
    // EL0t, EL1t and EL1h are the modes that ERET does take there.
    assert!([0b0000, 0b0100, 0b0101].iter().all(|&mode| !illegal(mode)));
    for status in BROKEN_RETURNS {
        assert!(illegal(status), "{status:#x}");
        assert_eq!(status & !0x1f, 0xf << 6, "interrupts stay masked");
        let context = Arm64UserContext {
            elr_el1: 0x40_0000,
            sp_el0: 0x40_0000,
            spsr_el1: status,
            tpidr_el0: 0,
            x: [0; 31],
        };
        assert_eq!(
            context.validate(AddrWidth::Bits48),
            Err(TrapError::InvalidExceptionLevel(status))
        );
    }
    const {
        assert!(REFUSED_RETURN != TICK_SYNDROME && REFUSED_RETURN >> 26 != SVC_SYNDROME >> 26);
    }
}

/// `fos-vggb`: no two programs of a boot share a word of their keys, another
/// seed gives other keys, and nothing prints them.
#[test]
fn fos_vggb_every_program_draws_keys_of_its_own() {
    use fos_frame_aarch64::vectors::{PointerKeys, ThreadState};
    use std::collections::HashSet;
    const SEED: [u64; 4] = [0x1111, 0x2222, 0x3333, 0x4444];
    let words: HashSet<u64> = (0..1000)
        .flat_map(|draw| *PointerKeys::draw(&SEED, draw).words())
        .collect();
    assert_eq!(words.len(), 1000 * PointerKeys::WORDS);
    assert_eq!(PointerKeys::draw(&SEED, 7), PointerKeys::draw(&SEED, 7));
    for bit in 0..256 {
        let mut seed = SEED;
        seed[bit / 64] ^= 1 << (bit % 64);
        let other = PointerKeys::draw(&seed, 0);
        let known = |word: &u64| words.contains(word);
        assert!(!other.words().iter().any(known), "seed bit {bit}");
    }
    let last = PointerKeys::draw(&SEED, 12_345);
    assert!(!last.words().iter().any(|word| words.contains(word)));

    let thread = ThreadState::fresh(last);
    assert_eq!((thread.keys(), thread.thread_pointer()), (&last, 0));
    let printed = format!("{thread:?}");
    assert!(printed.contains("PointerKeys(..)"), "{printed}");
    for word in last.words() {
        assert!(!printed.contains(&word.to_string()), "{printed}");
    }
}

/// `fos-vggb`: an installation that ends early leaves words of both sets, and
/// each word has a change of its own.
#[test]
fn fos_vggb_a_cut_installation_mixes_two_sets_of_keys() {
    use fos_frame_aarch64::vectors::PointerKeys;
    let [own, other] = [0, 1].map(|draw| PointerKeys::draw(&[5, 6, 7, 8], draw));
    for cut in 0..=PointerKeys::WORDS {
        let mixed = other.cut(cut, &own);
        for (n, word) in mixed.words().iter().enumerate() {
            let from = if n < cut { &other } else { &own };
            assert_eq!(*word, from.words()[n], "cut {cut} word {n}");
        }
    }
    for n in 0..PointerKeys::WORDS {
        let changed = own.changed(n);
        for at in 0..PointerKeys::WORDS {
            let differs = changed.words()[at] != own.words()[at];
            assert_eq!(differs, at == n, "word {n} at {at}");
        }
        assert_eq!(changed.changed(n), own);
    }
}

/// `fos-vggb`: a task learns what its keys make from the check that failed,
/// and from no other trap. A generic signature is the upper half of a word.
#[test]
fn fos_vggb_a_task_signs_only_from_its_own_failed_check() {
    use fos_frame_aarch64::vectors::{TICK_SYNDROME, TaskState};
    const KEYS: u64 = 0xF200_0009;
    const SIGNED: u64 = 0x89AB_CDEF << 32;
    let mut start = TaskState::EMPTY;
    start.reset(0);
    start.unsign();
    assert_eq!(start.regs[29], 0);
    for (syndrome, signed, taken) in [
        (KEYS, SIGNED, true),
        (KEYS, 0, false),
        (KEYS, SIGNED | 1, false),
        (0xF200_0001, SIGNED, false),
        (TICK_SYNDROME, SIGNED, false),
        (9, SIGNED, false),
    ] {
        let mut trap = task_trap(syndrome, 0);
        trap.regs[1] = signed;
        let mut state = start;
        assert_eq!(state.sign(&trap), taken, "{syndrome:#x} {signed:#x}");
        let mut expected = start;
        if taken {
            expected.regs[29] = signed;
        }
        assert_eq!(state, expected);
    }
}

/// `fos-vggb`: the probe passes only with every cut kept and every changed
/// word noticed as such, and its line names the first that was not.
#[test]
fn fos_vggb_the_key_line_names_the_first_miss() {
    use fos_frame_aarch64::vectors::KeyReport;
    use fos_frame_api::mmu::TaskLoss;
    let run = |cuts: u32, missed: Option<u32>, words: u32, unseen: Option<u32>| {
        let mut report = KeyReport::new(true);
        for cut in 0..cuts {
            report.cut((missed == Some(cut)).then_some(TaskLoss::Keys));
        }
        for word in 0..words {
            report.changed((unseen != Some(word)).then_some(TaskLoss::Keys));
        }
        report.to_string()
    };
    for (line, expected) in [
        (
            run(22, None, 10, None),
            "signs=1 cuts=22 kept=22 changed=10 caught=10 first=none ok",
        ),
        (
            run(22, Some(5), 10, Some(3)),
            "signs=1 cuts=22 kept=21 changed=10 caught=9 first=cut:5:keys fail",
        ),
        (
            run(22, None, 10, Some(3)),
            "signs=1 cuts=22 kept=22 changed=10 caught=9 first=changed:3:nothing fail",
        ),
        (
            run(21, None, 10, None),
            "signs=1 cuts=21 kept=21 changed=10 caught=10 first=none fail",
        ),
        (
            run(22, None, 9, None),
            "signs=1 cuts=22 kept=22 changed=9 caught=9 first=none fail",
        ),
    ] {
        assert_eq!(line, expected);
    }
    // Another loss is not the one that was seeded.
    let mut report = KeyReport::new(true);
    report.changed(Some(TaskLoss::Integer));
    assert!(report.to_string().ends_with("first=changed:0:integer fail"));
    // A processor without keys has nothing to show.
    let mut report = KeyReport::new(false);
    let none = "signs=0 cuts=0 kept=0 changed=0 caught=0 first=none ok";
    assert_eq!(report.to_string(), none);
    report.cut(None);
    assert!(!report.passed());
}

/// `fos-vggb`: the fields of the ID registers and the control bits, after the
/// Arm ARM.
#[test]
fn fos_vggb_a_processor_signs_with_both_kinds_of_keys_or_not_at_all() {
    use fos_frame_aarch64::vectors::{SIGN_ADDRESSES, signs_pointers};
    // APA, API, GPA and GPI of ID_AA64ISAR1_EL1, bits 4, 8, 24 and 28, then
    // GPA3 and APA3 of ID_AA64ISAR2_EL1, bits 8 and 12.
    for (isar1, isar2, signs) in [
        (0x0100_0010, 0, true),
        (0x1000_0100, 0, true),
        (0, 0x1100, true),
        (0x0100_0000, 0x1000, true),
        (0, 0, false),
        (0x0000_0110, 0, false),
        (0x1100_0000, 0, false),
        (!0xFF00_0FF0, !0xFF00, false),
    ] {
        assert_eq!(signs_pointers(isar1, isar2), signs, "{isar1:#x} {isar2:#x}");
    }
    // EnDB is bit 13, EnDA bit 27, EnIB bit 30 and EnIA bit 31.
    assert_eq!(SIGN_ADDRESSES, 0xC800_2000);
}

/// `fos-91zi`: what the guest's stray call is taken for. Without a call, or
/// with one from somewhere else, the line does not pass.
#[test]
fn fos_91zi_arm_call_from_a_program_page_needs_the_gateway_there() {
    use fos_frame_aarch64::vectors::{
        SVC_SYNDROME, TaskState, UserTrap, loaded_start, stray_calls,
    };
    use fos_frame_api::trap::LoadedImage;
    let page = TaskState::PAGE;
    let after = page + 0x544;
    let image = LoadedImage::stray(page, after - 4);
    let (plan, regs) = loaded_start(&image).unwrap();
    assert_eq!((plan.pc, plan.flags), (after - 4, 0));
    let made = UserTrap {
        pc: after,
        sp: plan.sp,
        value: regs[0],
        mask: regs[1],
        far: 0,
        syndrome: SVC_SYNDROME,
        status: plan.flags,
        regs,
    };
    let refused = "strays=4086 refused=4086 stubs=12 called=0 first=stub:0 fail";
    for (trap, want) in [
        (
            made,
            "strays=4086 refused=4086 stubs=12 called=12 first=none ok",
        ),
        // `SVC #1`, and a status that no program has.
        (
            UserTrap {
                syndrome: SVC_SYNDROME | 1,
                ..made
            },
            refused,
        ),
        (
            UserTrap {
                status: 0x5,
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
        assert_eq!(stray_calls(&image, &trap, after).to_string(), want);
    }
}

/// The guard pages below the stacks of kernel threads leave the map, and nothing
/// else does. The stacks may reach into a block that nobody has split yet.
#[test]
fn fos_gmu0o_3_2_guards_of_thread_stacks_leave_the_map() {
    const STACK: u64 = 5 * 4096;
    let root = 0x4100_0000;
    let (text, info) = (0x4420_1000, 0x4420_6000);
    let build = |tables: &mut EarlyArmTables, text_end, guards, info| {
        tables.build_virt_early(
            root + 8192,
            root + 12288,
            root + 16384,
            text,
            text_end,
            guards,
            info,
        )
    };
    let mut tables = Box::new(EarlyArmTables::empty());
    let guards = [0x4420_4000, 0x4420_5000];
    build(&mut tables, text + 0x3000, guards, info).unwrap();
    // The third of six stacks lies across the end of the block.
    let first = 0x4440_0000 - 2 * STACK - 4096;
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
    let executes = |t: &EarlyArmTables, text: std::ops::Range<u64>| {
        let leaves = walk(t, root, root).into_iter().filter(|leaf| leaf.run);
        leaves.map(|leaf| leaf.at).eq(text.step_by(4096))
    };
    assert!(executes(&tables, text..text + 0x3000));
    assert!(tables.maps_boot_info(root, info));
    assert_eq!(tables.unmap_guard(root, 0x4460_0000), Ok(()));
    let sound = |table: &TranslationTable| {
        let mut leaves = table.entries.iter();
        leaves.all(|&leaf| validate_el1_leaf(leaf).is_ok())
    };
    assert!(sound(&tables.l3_a) && sound(&tables.l3_b) && sound(&tables.l3_c));

    let before = copy_arm(&tables);
    for (page, what) in [
        (first, "a guard already"),
        (text, "text"),
        (info, "the handoff"),
        (first + 1, "no page"),
        (0x4480_0000, "a fourth block"),
        (0x3000_0000, "a device"),
        (0x8000_0000, "past the RAM"),
        (u64::MAX - 4095, "past everything"),
    ] {
        assert!(tables.unmap_guard(root, page).is_err(), "{what}");
        assert!(same_arm(&tables, &before), "{what}");
    }
    assert!(tables.unmap_guard(root + 4096, first + 4096).is_err());
    assert!(same_arm(&tables, &before));

    // The image itself may lie in three blocks, but not in four. With three
    // split already, no block is left for a guard.
    let far = [0x4440_4000, 0x4440_5000];
    build(&mut tables, 0x4440_1000, far, 0x4460_0000).unwrap();
    for block in [0x4420_0000, 0x4440_0000, 0x4460_0000] {
        assert!(tables.maps_boot_data(root, block + 0x10_0000, 4096) || block == 0x4420_0000);
    }
    assert!(tables.maps_boot_info(root, 0x4460_0000));
    assert!(executes(&tables, text..0x4440_1000));
    assert!(!tables.maps_boot_data(root, far[0], 1));
    assert_eq!(tables.unmap_guard(root, 0x4470_0000), Ok(()));
    assert!(tables.unmap_guard(root, 0x4480_0000).is_err());
    let fourth = [0x4440_4000, 0x4480_5000];
    assert_eq!(
        build(&mut tables, 0x4440_1000, fourth, 0x4460_0000),
        Err(MmuError::OutOfEarlyRange)
    );
    // A table that the next build does not need holds nothing from before.
    build(&mut tables, 0x4440_1000, far, 0x4460_0000).unwrap();
    assert_ne!(tables.l3_c.entries, TranslationTable::empty().entries);
    build(&mut tables, text + 0x3000, guards, info).unwrap();
    assert_eq!(tables.l3_c.entries, TranslationTable::empty().entries);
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
    use fos_frame_aarch64::vectors::UserImage;
    const RAM: u64 = 1 << 30;
    static LEAVES: [Leaves; 2] = [const { Leaves::used() }; 2];
    let [first, second] = LEAVES.each_ref().map(|leaves| &leaves.0[..]);
    let root = 0x4100_0000;
    // What each page is, in blocks of either size.
    let pages = |t: &EarlyArmTables| {
        let pages = walk(t, root, root).into_iter().flat_map(|leaf| {
            (0..leaf.bytes).step_by(4096).map(move |more| Reached {
                at: leaf.at + more,
                frame: leaf.frame + more,
                bytes: 4096,
                ..leaf
            })
        });
        pages.collect::<Vec<_>>()
    };
    // As the boot leaves them: a program of the image in two blocks, and a guard in a third one.
    let image = UserImage {
        program: 0x441F_F000,
        gateway: 0x4420_0000,
        stack: 0x4420_1000,
        info: 0x4420_8000,
        boot_file: true,
    };
    let guards = [0x4420_4000, 0x4420_5000];
    let [l2, l3_a, l3_b] = [2, 3, 4].map(|table| root + table * 4096);
    let boot = || {
        let mut tables = Box::new(EarlyArmTables::empty());
        let (text, end) = (image.program, image.stack);
        let built = tables.build_virt_early(l2, l3_a, l3_b, text, end, guards, image.info);
        assert_eq!(built, Ok(()));
        assert_eq!(tables.install_user_image(root, image), Ok(()));
        assert_eq!(tables.unmap_guard(root, 0x4460_0000), Ok(()));
        tables
    };
    let (mut whole, mut tables) = (boot(), boot());
    let blocks = bits(&[0, 32, 33, 35, 64, 69]);
    assert!(tables.leaves_of(root, &blocks).is_none());
    assert_eq!(tables.split_blocks(root, RAM, first, &blocks), Ok(()));
    assert!(pages(&tables) == pages(&whole));
    // The tables of the bundle that the blocks had are empty, and so is each that nobody uses.
    for table in [&tables.l3_a, &tables.l3_b, &tables.l3_c] {
        assert!(table.entries == [0; 512]);
    }
    for (block, table) in first.as_chunks::<512>().0.iter().enumerate() {
        let is_used = blocks[block / 64] >> (block % 64) & 1 != 0;
        let is_empty = table.iter().all(|leaf| leaf.load(Ordering::Relaxed) == 0);
        assert_eq!(is_empty, !is_used, "{block}");
    }
    assert!(tables.maps_boot_info(root, image.info) && tables.maps_user_image(root, image));
    assert!(tables.maps_boot_data(root, RAM, 2 << 21));
    assert!(core::ptr::eq(
        tables.leaves_of(root, &blocks).unwrap(),
        first
    ));
    for other in [34, 1, 71, 127] {
        let more = bits(&[0, other]);
        assert!(tables.leaves_of(root, &more).is_none(), "{other}");
    }
    assert!(tables.leaves_of(root + 4096, &blocks).is_none());

    // One page can be sealed.
    let page = 64 * 512 + 7;
    let at = RAM + page as u64 * 4096;
    first[page].fetch_or(DESC_AP_RO_EL1, Ordering::Relaxed);
    let sealed = pages(&tables).into_iter();
    let news = sealed.zip(pages(&whole)).filter(|(new, old)| new != old);
    let news: Vec<_> = news.collect();
    assert_eq!(news.len(), 1);
    assert!(news[0].0.at == at && !news[0].0.write && news[0].1.write);
    assert!(!tables.maps_boot_data(root, at, 4096));
    assert!(tables.maps_boot_data(root, at - 4096, 4096));
    assert!(tables.maps_boot_data(root, at + 4096, 4096));
    first[page].fetch_and(!DESC_AP_RO_EL1, Ordering::Relaxed);

    // The program of the image goes, with the same result.
    for tables in [&mut whole, &mut tables] {
        assert_eq!(tables.retire_user_image(root, image), Ok(()));
        assert!(!tables.maps_user_image(root, image));
    }
    assert!(pages(&tables) == pages(&whole));
    assert!(pages(&tables).iter().all(|leaf| !leaf.user));

    // What the pool cannot name, a table that begins inside a page, and a second time.
    let refused = |root, base, leaves| {
        let mut tables = boot();
        assert!(tables.split_blocks(root, base, leaves, &blocks).is_err());
    };
    refused(root + 4096, RAM, second);
    refused(root, 0, second);
    refused(root, RAM, &second[1..]);
    assert!(tables.split_blocks(root, RAM, second, &blocks).is_err());
}
