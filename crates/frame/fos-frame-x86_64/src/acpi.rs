//! `FRM.10` (`fos-op9q`, plan §6.12, §6.14) — x86_64 ACPI static tables:
//! the MADT (processors and interrupt controllers), the FADT and the HPET.
//!
//! Pure parsers over table bytes the loader reads in place before
//! `ExitBootServices`. The RSDP and XSDT are checked as
//! `fos_frame_pci::discover_mcfg` checks them, and a damaged root refuses
//! discovery. A damaged table disables only its own facility (§6.14): each
//! table's outcome is reported on its own.

use core::fmt::{self, Write};

use crate::markers::{MarkerBuf, is_valid_attempt};

/// Logical processors listed at most: more than the 256 threads of the
/// reference class (§11.2), with room for sparse x2APIC numbering.
pub const MAX_CPUS: usize = 512;
/// I/O APICs listed at most.
pub const MAX_IO_APICS: usize = 16;
/// ISA interrupt overrides: one per ISA IRQ.
pub const MAX_OVERRIDES: usize = 16;
/// Local APIC NMI entries listed at most.
pub const MAX_LOCAL_NMIS: usize = 16;

const SDT_HEADER: usize = 36;
const MAX_TABLE: usize = 1 << 20;
const MAX_XSDT_ENTRIES: usize = 256;
const MADT_ENTRIES: usize = 44;

/// The root could not be walked: no table is trusted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AcpiError {
    /// The reader refused this range, returned it short, or it wraps.
    Unreadable(u64),
    /// Not `RSD PTR ` or not `XSDT`.
    Signature,
    /// The RSDP predates ACPI 2.0, so there is no XSDT.
    Revision(u8),
    /// A length field out of range, or an XSDT that lists no table or a
    /// partial entry.
    Length,
    Checksum,
}

/// One table refused: its facility is disabled, the others stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    Unreadable(u64),
    /// Shorter than its fixed fields, or longer than 1 MiB.
    Length,
    Checksum,
    /// The XSDT names a second table with this signature: no single authority.
    Repeated,
    /// An entry at this offset is cut short, runs past the table, or has the
    /// wrong length for its type.
    Entry(usize),
    /// A field at this offset holds a reserved or impossible value.
    Value(usize),
    /// An APIC ID, processor UID, I/O APIC ID, GSI base, ISA source or
    /// address override at this offset was already given.
    Duplicate(usize),
    /// More entries of this kind than the table bound, at this offset.
    Full(usize),
    /// No enabled processor.
    NoProcessor,
}

/// One usable logical processor: enabled now, or online-capable (absent at
/// boot, may be added later).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cpu {
    pub apic_id: u32,
    pub uid: u32,
    pub enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IoApic {
    pub id: u8,
    pub address: u32,
    pub gsi_base: u32,
}

/// An ISA IRQ delivered on another GSI, or with other polarity or trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsaOverride {
    pub irq: u8,
    pub gsi: u32,
    /// MPS INTI flags: polarity in bits 0-1, trigger mode in bits 2-3.
    pub flags: u16,
}

/// Which local APIC input carries NMI, for one processor UID or all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocalNmi {
    pub uid: Option<u32>,
    pub flags: u16,
    pub lint: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Madt {
    /// The local APIC block: the address override when one is given.
    pub lapic: u64,
    /// Dual 8259 PICs are present and must be masked.
    pub pcat_compat: bool,
    cpus: [Cpu; MAX_CPUS],
    cpu_count: usize,
    io_apics: [IoApic; MAX_IO_APICS],
    io_apic_count: usize,
    overrides: [IsaOverride; MAX_OVERRIDES],
    override_count: usize,
    nmis: [LocalNmi; MAX_LOCAL_NMIS],
    nmi_count: usize,
}

impl Madt {
    /// Usable processors in table order. Entries neither enabled nor
    /// online-capable are left out.
    pub fn cpus(&self) -> &[Cpu] {
        &self.cpus[..self.cpu_count]
    }

    pub fn enabled_cpus(&self) -> usize {
        self.cpus().iter().filter(|c| c.enabled).count()
    }

    pub fn io_apics(&self) -> &[IoApic] {
        &self.io_apics[..self.io_apic_count]
    }

    pub fn overrides(&self) -> &[IsaOverride] {
        &self.overrides[..self.override_count]
    }

    pub fn local_nmis(&self) -> &[LocalNmi] {
        &self.nmis[..self.nmi_count]
    }

    /// The GSI and INTI flags of an ISA IRQ: its override, else the same
    /// number with the bus's defaults (flags 0).
    pub fn isa_gsi(&self, irq: u8) -> Option<(u32, u16)> {
        if irq > 15 {
            return None;
        }
        Some(
            self.overrides()
                .iter()
                .find(|o| o.irq == irq)
                .map_or((u32::from(irq), 0), |o| (o.gsi, o.flags)),
        )
    }
}

/// The ACPI PM timer, 24 or 32 bits wide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PmTimer {
    /// Generic address space: 0 memory, 1 I/O. The legacy field is a port.
    pub space: u8,
    pub address: u64,
    pub bits: u8,
}

/// The reset register and the value that resets the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reset {
    /// Generic address space: 0 memory, 1 I/O, 2 PCI configuration.
    pub space: u8,
    pub address: u64,
    pub value: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fadt {
    pub revision: u8,
    pub sci: u16,
    /// IA-PC boot architecture flags; 0 before FADT revision 3 (ACPI 2.0),
    /// where the field is reserved.
    pub boot_arch: u16,
    pub flags: u32,
    pub pm_timer: Option<PmTimer>,
    pub reset: Option<Reset>,
}

impl Fadt {
    pub const fn has_8042(&self) -> bool {
        self.boot_arch & (1 << 1) != 0
    }

    pub const fn vga_absent(&self) -> bool {
        self.boot_arch & (1 << 2) != 0
    }

    /// The platform forbids MSI and MSI-X: no device interrupt may be routed
    /// by message.
    pub const fn msi_unsupported(&self) -> bool {
        self.boot_arch & (1 << 3) != 0
    }

    pub const fn cmos_rtc_absent(&self) -> bool {
        self.boot_arch & (1 << 5) != 0
    }

    pub const fn hardware_reduced(&self) -> bool {
        self.flags & (1 << 20) != 0
    }
}

/// One HPET block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hpet {
    /// Physical address of the 1 KiB register block.
    pub address: u64,
    pub vendor: u16,
    pub revision: u8,
    pub comparators: u8,
    pub counter_64: bool,
    pub legacy_replacement: bool,
    pub number: u8,
    pub min_tick: u16,
    /// 0 none, 1 4 KiB, 2 64 KiB guard around the block.
    pub page_protection: u8,
}

impl AcpiError {
    /// The `reason=` word of the boot log's `FOS_ACPI:` lines.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unreadable(_) => "root_unreadable",
            Self::Signature => "root_signature",
            Self::Revision(_) => "root_revision",
            Self::Length => "root_length",
            Self::Checksum => "root_checksum",
        }
    }
}

impl TableError {
    /// The `reason=` word of the boot log's `FOS_ACPI:` lines.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::Unreadable(_) => "unreadable",
            Self::Length => "length",
            Self::Checksum => "checksum",
            Self::Repeated => "repeated",
            Self::Entry(_) => "entry",
            Self::Value(_) => "value",
            Self::Duplicate(_) => "duplicate",
            Self::Full(_) => "full",
            Self::NoProcessor => "no_processor",
        }
    }

    /// The table offset a refusal names, if any.
    pub const fn offset(self) -> Option<usize> {
        match self {
            Self::Entry(at) | Self::Value(at) | Self::Duplicate(at) | Self::Full(at) => Some(at),
            _ => None,
        }
    }
}

/// Each facility's table: `None` when the XSDT names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Platform {
    pub madt: Option<Result<Madt, TableError>>,
    pub fadt: Option<Result<Fadt, TableError>>,
    pub hpet: Option<Result<Hpet, TableError>>,
}

impl Platform {
    /// A device interrupt may be routed by message only when a FADT was
    /// parsed and does not forbid it. With no FADT, or a refused one, the
    /// platform's answer is unknown and MSI stays off (§6.14).
    pub fn msi_allowed(&self) -> bool {
        matches!(self.fadt, Some(Ok(f)) if !f.msi_unsupported())
    }
}

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |s, b| s.wrapping_add(*b)) == 0
}

/// Walk the RSDP and XSDT and hand each named table's signature, with a
/// loader for its checksummed body, to `each`. Only the ranges the reader is
/// asked for are read; a range that would wrap is refused before it is asked.
fn walk<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
    mut each: impl FnMut(&[u8], &dyn Fn() -> Result<&'a [u8], TableError>),
) -> Result<(), AcpiError> {
    let fetch = |at: u64, len: usize| {
        at.checked_add(len as u64)
            .and_then(|_| read(at, len))
            .filter(|bytes| bytes.len() == len)
    };
    let root = fetch(rsdp, SDT_HEADER).ok_or(AcpiError::Unreadable(rsdp))?;
    if root.get(..8) != Some(b"RSD PTR ".as_slice()) {
        return Err(AcpiError::Signature);
    }
    let revision = root[15];
    if revision < 2 {
        return Err(AcpiError::Revision(revision));
    }
    if u32_at(root, 20) != Some(SDT_HEADER as u32) {
        return Err(AcpiError::Length);
    }
    if !checksum_ok(&root[..20]) || !checksum_ok(root) {
        return Err(AcpiError::Checksum);
    }
    let xsdt_at = u64_at(root, 24).ok_or(AcpiError::Length)?;
    let header = fetch(xsdt_at, SDT_HEADER).ok_or(AcpiError::Unreadable(xsdt_at))?;
    let len = u32_at(header, 4).ok_or(AcpiError::Length)? as usize;
    if !(SDT_HEADER..=MAX_TABLE).contains(&len) {
        return Err(AcpiError::Length);
    }
    let xsdt = fetch(xsdt_at, len).ok_or(AcpiError::Unreadable(xsdt_at))?;
    if xsdt.get(..4) != Some(b"XSDT".as_slice()) {
        return Err(AcpiError::Signature);
    }
    if !checksum_ok(xsdt) {
        return Err(AcpiError::Checksum);
    }
    let (entries, rest) = xsdt[SDT_HEADER..].as_chunks::<8>();
    if entries.is_empty() || entries.len() > MAX_XSDT_ENTRIES || !rest.is_empty() {
        return Err(AcpiError::Length);
    }
    // A table the root names must be readable: its signature decides which
    // facility it serves. Its body is read only if that facility is parsed.
    let table = |at: u64, header: &[u8]| {
        let len = u32_at(header, 4).ok_or(TableError::Length)? as usize;
        if !(SDT_HEADER..=MAX_TABLE).contains(&len) {
            return Err(TableError::Length);
        }
        let bytes = fetch(at, len).ok_or(TableError::Unreadable(at))?;
        if checksum_ok(bytes) {
            Ok(bytes)
        } else {
            Err(TableError::Checksum)
        }
    };
    for entry in entries {
        let at = u64::from_le_bytes(*entry);
        if at == 0 {
            return Err(AcpiError::Unreadable(0));
        }
        let header = fetch(at, SDT_HEADER).ok_or(AcpiError::Unreadable(at))?;
        each(&header[..4], &|| table(at, header));
    }
    Ok(())
}

/// Walk the RSDP and XSDT, then parse each MADT, FADT and HPET the XSDT
/// names.
pub fn discover<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<Platform, AcpiError> {
    let mut platform = Platform {
        madt: None,
        fadt: None,
        hpet: None,
    };
    walk(rsdp, read, |signature, body| match signature {
        b"APIC" => fill(&mut platform.madt, || body().and_then(parse_madt)),
        b"FACP" => fill(&mut platform.fadt, || body().and_then(parse_fadt)),
        b"HPET" => fill(&mut platform.hpet, || body().and_then(parse_hpet)),
        _ => {}
    })?;
    Ok(platform)
}

/// Walk the RSDP and XSDT, then parse the SRAT and SLIT the XSDT names
/// (§6.12, for `FRM.07`). Kept apart from [`discover`] so the boot path's
/// stack does not carry topology it does not use.
pub fn discover_topology<'a>(
    rsdp: u64,
    read: impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Result<Topology, AcpiError> {
    let mut topology = Topology {
        srat: None,
        slit: None,
    };
    walk(rsdp, read, |signature, body| match signature {
        b"SRAT" => fill(&mut topology.srat, || body().and_then(parse_srat)),
        b"SLIT" => fill(&mut topology.slit, || body().and_then(parse_slit)),
        _ => {}
    })?;
    Ok(topology)
}

/// The first table of a kind is parsed; a second makes the facility
/// ambiguous, whatever either says.
fn fill<T>(
    slot: &mut Option<Result<T, TableError>>,
    parse: impl FnOnce() -> Result<T, TableError>,
) {
    *slot = Some(match slot {
        None => parse(),
        Some(_) => Err(TableError::Repeated),
    });
}

/// MPS INTI flags: polarity and trigger mode 2 are reserved.
fn inti_ok(flags: u16) -> bool {
    flags & 0b11 != 0b10 && (flags >> 2) & 0b11 != 0b10
}

/// Parse a checksummed MADT. Entry types Frame does not use are skipped once
/// their length is checked.
pub fn parse_madt(t: &[u8]) -> Result<Madt, TableError> {
    if t.len() < MADT_ENTRIES || t.get(..4) != Some(b"APIC".as_slice()) {
        return Err(TableError::Length);
    }
    let mut madt = Madt {
        lapic: 0,
        pcat_compat: u32_at(t, 40).is_some_and(|f| f & 1 != 0),
        cpus: [Cpu {
            apic_id: 0,
            uid: 0,
            enabled: false,
        }; MAX_CPUS],
        cpu_count: 0,
        io_apics: [IoApic {
            id: 0,
            address: 0,
            gsi_base: 0,
        }; MAX_IO_APICS],
        io_apic_count: 0,
        overrides: [IsaOverride {
            irq: 0,
            gsi: 0,
            flags: 0,
        }; MAX_OVERRIDES],
        override_count: 0,
        nmis: [LocalNmi {
            uid: None,
            flags: 0,
            lint: 0,
        }; MAX_LOCAL_NMIS],
        nmi_count: 0,
    };
    let revision = t[8];
    let mut lapic = (u64::from(u32_at(t, 36).unwrap_or(0)), 36);
    let mut lapic_override = false;
    let mut off = MADT_ENTRIES;
    while off < t.len() {
        let (Some(&kind), Some(&len)) = (t.get(off), t.get(off + 1)) else {
            return Err(TableError::Entry(off));
        };
        let len = usize::from(len);
        let fixed = match kind {
            0 => Some(8),
            1 => Some(12),
            2 => Some(10),
            3 => Some(8),
            4 => Some(6),
            5 => Some(12),
            9 => Some(16),
            10 => Some(12),
            _ => None,
        };
        if len < 2 || off + len > t.len() || fixed.is_some_and(|want| want != len) {
            return Err(TableError::Entry(off));
        }
        let e = &t[off..off + len];
        let field = |at: usize| off + at;
        match kind {
            // Processor local APIC, and processor local x2APIC.
            0 | 9 => {
                let (apic_id, uid, flags, broadcast) = if kind == 0 {
                    (u32::from(e[3]), u32::from(e[2]), u32_at(e, 4), 0xFF)
                } else {
                    (
                        u32_at(e, 4).unwrap_or(0),
                        u32_at(e, 12).unwrap_or(0),
                        u32_at(e, 8),
                        u32::MAX,
                    )
                };
                let flags = flags.unwrap_or(0);
                // Online-capable is bit 1 from MADT revision 5 (ACPI 6.3);
                // before that the bit is reserved.
                let enabled = flags & 1 != 0;
                let capable = flags & 2 != 0 && revision >= 5;
                // Neither: the processor is unusable and its entry ignored,
                // whatever its ID says.
                if enabled || capable {
                    let (id_at, uid_at) = if kind == 0 { (3, 2) } else { (4, 12) };
                    if apic_id == broadcast {
                        return Err(TableError::Value(field(id_at)));
                    }
                    if madt.cpus().iter().any(|c| c.apic_id == apic_id) {
                        return Err(TableError::Duplicate(field(id_at)));
                    }
                    if madt.cpus().iter().any(|c| c.uid == uid) {
                        return Err(TableError::Duplicate(field(uid_at)));
                    }
                    let slot = madt
                        .cpus
                        .get_mut(madt.cpu_count)
                        .ok_or(TableError::Full(off))?;
                    *slot = Cpu {
                        apic_id,
                        uid,
                        enabled,
                    };
                    madt.cpu_count += 1;
                }
            }
            // I/O APIC.
            1 => {
                let io = IoApic {
                    id: e[2],
                    address: u32_at(e, 4).unwrap_or(0),
                    gsi_base: u32_at(e, 8).unwrap_or(0),
                };
                if io.address == 0 || !io.address.is_multiple_of(16) {
                    return Err(TableError::Value(field(4)));
                }
                if madt.io_apics().iter().any(|o| o.id == io.id) {
                    return Err(TableError::Duplicate(field(2)));
                }
                if madt.io_apics().iter().any(|o| o.gsi_base == io.gsi_base) {
                    return Err(TableError::Duplicate(field(8)));
                }
                let slot = madt
                    .io_apics
                    .get_mut(madt.io_apic_count)
                    .ok_or(TableError::Full(off))?;
                *slot = io;
                madt.io_apic_count += 1;
            }
            // Interrupt source override: ISA only.
            2 => {
                let o = IsaOverride {
                    irq: e[3],
                    gsi: u32_at(e, 4).unwrap_or(0),
                    flags: u16_at(e, 8).unwrap_or(0),
                };
                if e[2] != 0 {
                    return Err(TableError::Value(field(2)));
                }
                if o.irq > 15 {
                    return Err(TableError::Value(field(3)));
                }
                if !inti_ok(o.flags) {
                    return Err(TableError::Value(field(8)));
                }
                if madt.overrides().iter().any(|p| p.irq == o.irq) {
                    return Err(TableError::Duplicate(field(3)));
                }
                let slot = madt
                    .overrides
                    .get_mut(madt.override_count)
                    .ok_or(TableError::Full(off))?;
                *slot = o;
                madt.override_count += 1;
            }
            // NMI source: checked, not kept.
            3 => {
                if !inti_ok(u16_at(e, 2).unwrap_or(0)) {
                    return Err(TableError::Value(field(2)));
                }
            }
            // Local APIC NMI and local x2APIC NMI.
            4 | 10 => {
                let (uid, flags, lint) = if kind == 4 {
                    (
                        (e[2] != 0xFF).then_some(u32::from(e[2])),
                        u16_at(e, 3).unwrap_or(0),
                        (e[5], 5),
                    )
                } else {
                    let uid = u32_at(e, 4).unwrap_or(0);
                    (
                        (uid != u32::MAX).then_some(uid),
                        u16_at(e, 2).unwrap_or(0),
                        (e[8], 8),
                    )
                };
                if !inti_ok(flags) {
                    return Err(TableError::Value(field(if kind == 4 { 3 } else { 2 })));
                }
                if lint.0 > 1 {
                    return Err(TableError::Value(field(lint.1)));
                }
                let slot = madt
                    .nmis
                    .get_mut(madt.nmi_count)
                    .ok_or(TableError::Full(off))?;
                *slot = LocalNmi {
                    uid,
                    flags,
                    lint: lint.0,
                };
                madt.nmi_count += 1;
            }
            // Local APIC address override.
            5 => {
                if lapic_override {
                    return Err(TableError::Duplicate(field(4)));
                }
                lapic_override = true;
                lapic = (u64_at(e, 4).unwrap_or(0), field(4));
            }
            _ => {}
        }
        off += len;
    }
    if lapic.0 == 0 || !lapic.0.is_multiple_of(4096) {
        return Err(TableError::Value(lapic.1));
    }
    madt.lapic = lapic.0;
    if madt.enabled_cpus() == 0 {
        return Err(TableError::NoProcessor);
    }
    Ok(madt)
}

/// A generic address structure's space, width, offset and address.
fn gas(t: &[u8], at: usize) -> Option<(u8, u8, u8, u64)> {
    Some((
        *t.get(at)?,
        *t.get(at + 1)?,
        *t.get(at + 2)?,
        u64_at(t, at + 4)?,
    ))
}

/// Parse a checksummed FADT. ACPI 1.0 tables (revision below 3) end at the
/// reset register and carry no IA-PC boot flags.
pub fn parse_fadt(t: &[u8]) -> Result<Fadt, TableError> {
    let revision = *t.get(8).ok_or(TableError::Length)?;
    if t.get(..4) != Some(b"FACP".as_slice()) || t.len() < 116 || (revision >= 3 && t.len() < 244) {
        return Err(TableError::Length);
    }
    let flags = u32_at(t, 112).unwrap_or(0);
    let tmr_ext = flags & (1 << 8) != 0;
    let bits = if tmr_ext { 32 } else { 24 };
    // The 64-bit block wins when it is given; the legacy port otherwise. The
    // 4-byte counter must lie wholly in the port range, or be aligned in
    // memory.
    let pm_timer = match gas(t, 208).filter(|_| revision >= 3) {
        Some((space, _, _, address)) if address != 0 => {
            let fits = match space {
                0 => address.is_multiple_of(4),
                1 => address <= 0xFFFC,
                _ => false,
            };
            if !fits {
                return Err(TableError::Value(208));
            }
            Some(PmTimer {
                space,
                address,
                bits,
            })
        }
        _ => match u32_at(t, 76).unwrap_or(0) {
            0 => None,
            _ if t[91] != 4 => return Err(TableError::Value(91)),
            port if port > 0xFFFC => return Err(TableError::Value(76)),
            port => Some(PmTimer {
                space: 1,
                address: u64::from(port),
                bits,
            }),
        },
    };
    let reset = if flags & (1 << 10) != 0 {
        let (space, width, offset, address) = gas(t, 116)
            .filter(|_| t.len() >= 129)
            .ok_or(TableError::Length)?;
        // Memory, I/O or PCI configuration space; one byte at bit 0.
        if space > 2
            || width != 8
            || offset != 0
            || address == 0
            || (space == 1 && address > 0xFFFF)
        {
            return Err(TableError::Value(116));
        }
        Some(Reset {
            space,
            address,
            value: t[128],
        })
    } else {
        None
    };
    Ok(Fadt {
        revision,
        sci: u16_at(t, 46).unwrap_or(0),
        boot_arch: if revision >= 3 {
            u16_at(t, 109).unwrap_or(0)
        } else {
            0
        },
        flags,
        pm_timer,
        reset,
    })
}

/// Parse a checksummed HPET description.
pub fn parse_hpet(t: &[u8]) -> Result<Hpet, TableError> {
    if t.get(..4) != Some(b"HPET".as_slice()) || t.len() < 56 {
        return Err(TableError::Length);
    }
    let id = u32_at(t, 36).unwrap_or(0);
    let (revision, vendor) = (id as u8, (id >> 16) as u16);
    if revision == 0 {
        return Err(TableError::Value(36));
    }
    if vendor == 0 || vendor == u16::MAX {
        return Err(TableError::Value(38));
    }
    let (space, _, _, address) = gas(t, 40).ok_or(TableError::Length)?;
    if space != 0 {
        return Err(TableError::Value(40));
    }
    if address == 0 || !address.is_multiple_of(1024) {
        return Err(TableError::Value(44));
    }
    let page_protection = t[55] & 0x0F;
    if page_protection > 2 {
        return Err(TableError::Value(55));
    }
    Ok(Hpet {
        address,
        vendor,
        revision,
        comparators: ((id >> 8) & 0x1F) as u8 + 1,
        counter_64: id & (1 << 13) != 0,
        legacy_replacement: id & (1 << 15) != 0,
        number: t[52],
        min_tick: u16_at(t, 53).unwrap_or(0),
        page_protection,
    })
}

/// Proximity domains, and SLIT localities, at most: the reference class has
/// far fewer, and a domain number is an index into the SLIT.
pub const MAX_DOMAINS: usize = 64;
/// SRAT memory ranges listed at most.
pub const MAX_MEMORY_RANGES: usize = 64;
const SRAT_ENTRIES: usize = 48;
const SLIT_ENTRIES: usize = 44;

/// An enabled processor's proximity domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuAffinity {
    pub apic_id: u32,
    pub domain: u32,
}

/// An enabled memory range's proximity domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryAffinity {
    pub base: u64,
    pub length: u64,
    pub domain: u32,
    pub hot_pluggable: bool,
    pub non_volatile: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Srat {
    cpus: [CpuAffinity; MAX_CPUS],
    cpu_count: usize,
    memory: [MemoryAffinity; MAX_MEMORY_RANGES],
    memory_count: usize,
}

impl Srat {
    /// Enabled processors in table order; disabled entries are left out.
    pub fn cpus(&self) -> &[CpuAffinity] {
        &self.cpus[..self.cpu_count]
    }

    /// Enabled memory ranges in table order.
    pub fn memory(&self) -> &[MemoryAffinity] {
        &self.memory[..self.memory_count]
    }

    pub fn domain_of(&self, apic_id: u32) -> Option<u32> {
        self.cpus()
            .iter()
            .find(|c| c.apic_id == apic_id)
            .map(|c| c.domain)
    }
}

/// Relative distances between localities: 10 to itself, 255 unreachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slit {
    localities: usize,
    distances: [u8; MAX_DOMAINS * MAX_DOMAINS],
}

impl Slit {
    pub const fn localities(&self) -> usize {
        self.localities
    }

    pub fn distance(&self, from: usize, to: usize) -> Option<u8> {
        (from < self.localities && to < self.localities)
            .then(|| self.distances[from * self.localities + to])
    }
}

/// The topology tables: `None` when the XSDT names none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topology {
    pub srat: Option<Result<Srat, TableError>>,
    pub slit: Option<Result<Slit, TableError>>,
}

/// Parse a checksummed SRAT. Affinity types Frame does not use (GICC, ITS,
/// generic initiators and ports) are skipped once their length is checked;
/// disabled entries are skipped whatever they say.
pub fn parse_srat(t: &[u8]) -> Result<Srat, TableError> {
    if t.len() < SRAT_ENTRIES || t.get(..4) != Some(b"SRAT".as_slice()) {
        return Err(TableError::Length);
    }
    // Before revision 2 (ACPI 3.0) a processor's domain is its low byte only.
    let wide = t[8] >= 2;
    let mut srat = Srat {
        cpus: [CpuAffinity {
            apic_id: 0,
            domain: 0,
        }; MAX_CPUS],
        cpu_count: 0,
        memory: [MemoryAffinity {
            base: 0,
            length: 0,
            domain: 0,
            hot_pluggable: false,
            non_volatile: false,
        }; MAX_MEMORY_RANGES],
        memory_count: 0,
    };
    let mut off = SRAT_ENTRIES;
    while off < t.len() {
        let (Some(&kind), Some(&len)) = (t.get(off), t.get(off + 1)) else {
            return Err(TableError::Entry(off));
        };
        let len = usize::from(len);
        let fixed = match kind {
            0 => Some(16),
            1 => Some(40),
            2 => Some(24),
            3 => Some(18),
            4 => Some(12),
            5 | 6 => Some(32),
            _ => None,
        };
        if len < 2 || off + len > t.len() || fixed.is_some_and(|want| want != len) {
            return Err(TableError::Entry(off));
        }
        let e = &t[off..off + len];
        let field = |at: usize| off + at;
        let flags = |at: usize| u32_at(e, at).unwrap_or(0);
        match kind {
            // Processor local APIC and local x2APIC affinity.
            0 | 2 if flags(if kind == 0 { 4 } else { 12 }) & 1 != 0 => {
                let (apic_id, domain, broadcast, id_at, domain_at) = if kind == 0 {
                    let high = if wide {
                        u32::from(e[9]) | u32::from(e[10]) << 8 | u32::from(e[11]) << 16
                    } else {
                        0
                    };
                    (u32::from(e[3]), u32::from(e[2]) | high << 8, 0xFF, 3, 2)
                } else {
                    (
                        u32_at(e, 8).unwrap_or(0),
                        u32_at(e, 4).unwrap_or(0),
                        u32::MAX,
                        8,
                        4,
                    )
                };
                if apic_id == broadcast {
                    return Err(TableError::Value(field(id_at)));
                }
                if domain as usize >= MAX_DOMAINS {
                    return Err(TableError::Full(field(domain_at)));
                }
                if srat.cpus().iter().any(|c| c.apic_id == apic_id) {
                    return Err(TableError::Duplicate(field(id_at)));
                }
                let slot = srat
                    .cpus
                    .get_mut(srat.cpu_count)
                    .ok_or(TableError::Full(off))?;
                *slot = CpuAffinity { apic_id, domain };
                srat.cpu_count += 1;
            }
            // Memory affinity.
            1 if flags(28) & 1 != 0 => {
                let range = MemoryAffinity {
                    base: u64_at(e, 8).unwrap_or(0),
                    length: u64_at(e, 16).unwrap_or(0),
                    domain: u32_at(e, 2).unwrap_or(0),
                    hot_pluggable: flags(28) & 2 != 0,
                    non_volatile: flags(28) & 4 != 0,
                };
                let Some(end) = range
                    .base
                    .checked_add(range.length)
                    .filter(|_| range.length != 0)
                else {
                    return Err(TableError::Value(field(16)));
                };
                if range.domain as usize >= MAX_DOMAINS {
                    return Err(TableError::Full(field(2)));
                }
                if srat
                    .memory()
                    .iter()
                    .any(|m| range.base < m.base + m.length && m.base < end)
                {
                    return Err(TableError::Duplicate(field(8)));
                }
                let slot = srat
                    .memory
                    .get_mut(srat.memory_count)
                    .ok_or(TableError::Full(off))?;
                *slot = range;
                srat.memory_count += 1;
            }
            _ => {}
        }
        off += len;
    }
    Ok(srat)
}

/// Parse a checksummed SLIT: a square matrix of one byte per pair, 10 on
/// the diagonal, no reserved value (0 to 9) anywhere.
pub fn parse_slit(t: &[u8]) -> Result<Slit, TableError> {
    if t.len() < SLIT_ENTRIES || t.get(..4) != Some(b"SLIT".as_slice()) {
        return Err(TableError::Length);
    }
    let n = u64_at(t, 36).unwrap_or(0);
    if n == 0 {
        return Err(TableError::Value(36));
    }
    if n > MAX_DOMAINS as u64 {
        return Err(TableError::Full(36));
    }
    let n = n as usize;
    if t.len() != SLIT_ENTRIES + n * n {
        return Err(TableError::Length);
    }
    let mut slit = Slit {
        localities: n,
        distances: [0; MAX_DOMAINS * MAX_DOMAINS],
    };
    for (i, &d) in t[SLIT_ENTRIES..].iter().enumerate() {
        let diagonal = i / n == i % n;
        if d < 10 || (diagonal && d != 10) {
            return Err(TableError::Value(SLIT_ENTRIES + i));
        }
        slit.distances[i] = d;
    }
    Ok(slit)
}

/// The boot log's `FOS_ACPI:madt`, `fadt` and `hpet` lines, in that order:
/// what Frame took from each table, `at=none` for a table the XSDT does not
/// name, or the refusal and the offset it names. With no RSDP (`None`), or a
/// refused root, every line carries that refusal.
pub fn platform_lines(
    attempt: &str,
    found: Option<Result<&Platform, AcpiError>>,
) -> Result<[MarkerBuf; 3], fmt::Error> {
    if !is_valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let mut lines = [MarkerBuf::new(), MarkerBuf::new(), MarkerBuf::new()];
    let names = ["madt", "fadt", "hpet"];
    for (out, name) in lines.iter_mut().zip(names) {
        write!(out, "FOS_ACPI:{name} arch=x86_64 attempt={attempt} ")?;
    }
    let p = match found {
        None => {
            for out in &mut lines {
                writeln!(out, "reason=no_rsdp fail")?;
            }
            return Ok(lines);
        }
        Some(Err(e)) => {
            for out in &mut lines {
                writeln!(out, "reason={} fail", e.reason())?;
            }
            return Ok(lines);
        }
        Some(Ok(p)) => p,
    };
    let [madt_out, fadt_out, hpet_out] = &mut lines;
    match &p.madt {
        Some(Ok(m)) => {
            let apic_max = m.cpus().iter().map(|c| c.apic_id).max().unwrap_or(0);
            write!(
                madt_out,
                "cpus={} enabled={} apic_max={} lapic={:#x} ioapics={} ioapic=",
                m.cpus().len(),
                m.enabled_cpus(),
                apic_max,
                m.lapic,
                m.io_apics().len(),
            )?;
            match m.io_apics().first() {
                Some(io) => write!(madt_out, "{:#x}", io.address)?,
                None => madt_out.write_str("none")?,
            }
            writeln!(
                madt_out,
                " overrides={} irq0={} nmis={} pcat={} ok",
                m.overrides().len(),
                m.isa_gsi(0).map_or(0, |(gsi, _)| gsi),
                m.local_nmis().len(),
                u8::from(m.pcat_compat),
            )?;
        }
        None => writeln!(madt_out, "at=none ok")?,
        Some(Err(e)) => refusal(madt_out, *e)?,
    }
    match &p.fadt {
        Some(Ok(f)) => {
            write!(
                fadt_out,
                "sci={} msi={} hw_reduced={} i8042={} pmtmr=",
                f.sci,
                u8::from(!f.msi_unsupported()),
                u8::from(f.hardware_reduced()),
                u8::from(f.has_8042()),
            )?;
            match f.pm_timer {
                Some(t) => write!(fadt_out, "{}:{:#x}/{}", space(t.space), t.address, t.bits)?,
                None => fadt_out.write_str("none")?,
            }
            fadt_out.write_str(" reset=")?;
            match f.reset {
                Some(r) => write!(
                    fadt_out,
                    "{}:{:#x}/{:#x}",
                    space(r.space),
                    r.address,
                    r.value
                )?,
                None => fadt_out.write_str("none")?,
            }
            writeln!(fadt_out, " ok")?;
        }
        None => writeln!(fadt_out, "at=none ok")?,
        Some(Err(e)) => refusal(fadt_out, *e)?,
    }
    match &p.hpet {
        Some(Ok(h)) => writeln!(
            hpet_out,
            "at={:#x} vendor={:#06x} comparators={} counter={} legacy={} ok",
            h.address,
            h.vendor,
            h.comparators,
            if h.counter_64 { 64 } else { 32 },
            u8::from(h.legacy_replacement),
        )?,
        None => writeln!(hpet_out, "at=none ok")?,
        Some(Err(e)) => refusal(hpet_out, *e)?,
    }
    Ok(lines)
}

/// A refused table: the reason and any offset it names.
fn refusal(out: &mut MarkerBuf, e: TableError) -> fmt::Result {
    match e.offset() {
        Some(at) => writeln!(out, "reason={} offset={at:#x} fail", e.reason()),
        None => writeln!(out, "reason={} fail", e.reason()),
    }
}

/// A generic address space's name on a `FOS_ACPI:` line.
const fn space(id: u8) -> &'static str {
    match id {
        0 => "mem",
        1 => "io",
        _ => "pci",
    }
}
