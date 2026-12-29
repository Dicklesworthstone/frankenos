//! `FRM.10` static ACPI tables both architectures read the same way
//! (plan §6.7, §6.12, §6.14): the SRAT and SLIT that place processors and
//! memory in NUMA nodes (`FRM.07`), the refusal every table parser reports,
//! and the boot log's NUMA facts, which an aarch64 device tree also gives.
//! Pure parsers over checksummed table bytes the loader reads in place
//! before `ExitBootServices`; no hardware access.

use core::fmt::{self, Write};

/// One table refused: its facility is disabled, the others stand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TableError {
    Unreadable(u64),
    /// Shorter than its fixed fields, or longer than 1 MiB.
    Length,
    Checksum,
    /// The root names a second table with this signature: no single authority.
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

impl TableError {
    /// The `reason=` word of the boot log's `FOS_ACPI:` and `FOS_TOPO:` lines.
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

fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// Processors the SRAT places at most, of each kind: more than the 256
/// threads of the reference class (§11.2), with room for sparse numbering.
pub const SRAT_CPUS: usize = 512;
/// Proximity domains, and SLIT localities, at most: the reference class has
/// far fewer, and a domain number is an index into the SLIT.
pub const MAX_DOMAINS: usize = 64;
/// SRAT memory ranges listed at most.
pub const MAX_MEMORY_RANGES: usize = 64;
const SRAT_ENTRIES: usize = 48;
const SLIT_ENTRIES: usize = 44;

/// An enabled x86 processor's proximity domain, by APIC ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuAffinity {
    pub apic_id: u32,
    pub domain: u32,
}

/// An enabled aarch64 processor's proximity domain, by the ACPI processor
/// UID its MADT GICC entry gives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GiccAffinity {
    pub uid: u32,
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
    cpus: [CpuAffinity; SRAT_CPUS],
    cpu_count: usize,
    giccs: [GiccAffinity; SRAT_CPUS],
    gicc_count: usize,
    memory: [MemoryAffinity; MAX_MEMORY_RANGES],
    memory_count: usize,
}

impl Srat {
    /// No processor and no memory range: what [`parse_srat_into`] starts from.
    pub const EMPTY: Self = Self {
        cpus: [CpuAffinity {
            apic_id: 0,
            domain: 0,
        }; SRAT_CPUS],
        cpu_count: 0,
        giccs: [GiccAffinity { uid: 0, domain: 0 }; SRAT_CPUS],
        gicc_count: 0,
        memory: [MemoryAffinity {
            base: 0,
            length: 0,
            domain: 0,
            hot_pluggable: false,
            non_volatile: false,
        }; MAX_MEMORY_RANGES],
        memory_count: 0,
    };

    /// Enabled local APIC and x2APIC processors in table order; disabled
    /// entries are left out.
    pub fn cpus(&self) -> &[CpuAffinity] {
        &self.cpus[..self.cpu_count]
    }

    /// Enabled GICC processors in table order.
    pub fn giccs(&self) -> &[GiccAffinity] {
        &self.giccs[..self.gicc_count]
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

    pub fn domain_of_uid(&self, uid: u32) -> Option<u32> {
        self.giccs().iter().find(|c| c.uid == uid).map(|c| c.domain)
    }
}

/// Relative distances between localities: 10 to itself, 255 unreachable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Slit {
    localities: usize,
    distances: [u8; MAX_DOMAINS * MAX_DOMAINS],
}

impl Slit {
    /// No locality: what [`parse_slit_into`] starts from.
    pub const EMPTY: Self = Self {
        localities: 0,
        distances: [0; MAX_DOMAINS * MAX_DOMAINS],
    };

    pub const fn localities(&self) -> usize {
        self.localities
    }

    pub fn distance(&self, from: usize, to: usize) -> Option<u8> {
        (from < self.localities && to < self.localities)
            .then(|| self.distances[from * self.localities + to])
    }
}

/// Parse a checksummed SRAT. Processors are kept by kind: local APIC and
/// x2APIC affinity by APIC ID, GICC affinity by processor UID. Affinity types
/// Frame does not use (ITS, generic initiators and ports) are skipped once
/// their length is checked; disabled entries are skipped whatever they say.
pub fn parse_srat(t: &[u8]) -> Result<Srat, TableError> {
    let mut srat = Srat::EMPTY;
    parse_srat_into(t, &mut srat).map(|()| srat)
}

/// [`parse_srat`] into `srat`, which it first empties, so a caller on the
/// firmware's stack keeps the one copy it holds (`fos-i12zh`). After an error
/// `srat` holds part of the table: discard it.
pub fn parse_srat_into(t: &[u8], srat: &mut Srat) -> Result<(), TableError> {
    *srat = Srat::EMPTY;
    if t.len() < SRAT_ENTRIES || t.get(..4) != Some(b"SRAT".as_slice()) {
        return Err(TableError::Length);
    }
    // Before revision 2 (ACPI 3.0) a processor's domain is its low byte only.
    let wide = t[8] >= 2;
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
            // GICC affinity: domain at 2, processor UID at 6, flags at 10.
            3 if flags(10) & 1 != 0 => {
                let (domain, uid) = (u32_at(e, 2).unwrap_or(0), u32_at(e, 6).unwrap_or(0));
                if domain as usize >= MAX_DOMAINS {
                    return Err(TableError::Full(field(2)));
                }
                if srat.giccs().iter().any(|c| c.uid == uid) {
                    return Err(TableError::Duplicate(field(6)));
                }
                let slot = srat
                    .giccs
                    .get_mut(srat.gicc_count)
                    .ok_or(TableError::Full(off))?;
                *slot = GiccAffinity { uid, domain };
                srat.gicc_count += 1;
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
    Ok(())
}

/// Parse a checksummed SLIT: a square matrix of one byte per pair, 10 on
/// the diagonal, no reserved value (0 to 9) anywhere.
pub fn parse_slit(t: &[u8]) -> Result<Slit, TableError> {
    let mut slit = Slit::EMPTY;
    parse_slit_into(t, &mut slit).map(|()| slit)
}

/// [`parse_slit`] into `slit`, which it first empties (`fos-i12zh`). After an
/// error `slit` holds part of the matrix: discard it.
pub fn parse_slit_into(t: &[u8], slit: &mut Slit) -> Result<(), TableError> {
    *slit = Slit::EMPTY;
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
    slit.localities = n;
    for (i, &d) in t[SLIT_ENTRIES..].iter().enumerate() {
        let diagonal = i / n == i % n;
        if d < 10 || (diagonal && d != 10) {
            return Err(TableError::Value(SLIT_ENTRIES + i));
        }
        slit.distances[i] = d;
    }
    Ok(())
}

/// Nodes the boot log's NUMA line lists by domain at most.
pub const LISTED_NODES: usize = 4;

/// The NUMA nodes as a description gives them: every listed processor is
/// placed, and with distances every domain in use has a row.
pub trait Nodes {
    /// Domains in use, ascending: each places a processor or a memory range.
    fn domains(&self) -> impl Iterator<Item = u32> + '_;
    /// Listed processors in this domain.
    fn cpus(&self, domain: u32) -> usize;
    /// Bytes of memory present at boot in this domain.
    fn memory(&self, domain: u32) -> u64;
    /// The distance from one domain to another, `None` without distances.
    fn distance(&self, from: u32, to: u32) -> Option<u8>;
    fn has_distances(&self) -> bool;
}

/// The facts of a `FOS_TOPO:numa` line after its prefix: `nodes=`, then
/// for up to [`LISTED_NODES`] domains their `ids=`, `cpus=`, `memory=` and
/// `distances=` as rows (`none` without distances), `more=` past them, and
/// `ok`.
pub fn nodes_line(out: &mut impl Write, n: &impl Nodes) -> fmt::Result {
    let listed = || n.domains().take(LISTED_NODES);
    let nodes = n.domains().count();
    write!(out, "nodes={nodes}")?;
    let mut list = |name: &str, item: &dyn Fn(u32, &mut dyn Write) -> fmt::Result| {
        write!(out, " {name}=")?;
        for (i, d) in listed().enumerate() {
            if i > 0 {
                out.write_char(',')?;
            }
            item(d, out)?;
        }
        Ok::<(), fmt::Error>(())
    };
    list("ids", &|d, o| write!(o, "{d}"))?;
    list("cpus", &|d, o| write!(o, "{}", n.cpus(d)))?;
    list("memory", &|d, o| write!(o, "{:#x}", n.memory(d)))?;
    out.write_str(" distances=")?;
    if n.has_distances() {
        for (i, from) in listed().enumerate() {
            if i > 0 {
                out.write_char('/')?;
            }
            for (j, to) in listed().enumerate() {
                if j > 0 {
                    out.write_char(',')?;
                }
                // Every domain in use has a row: the description was checked.
                write!(out, "{}", n.distance(from, to).unwrap_or(0))?;
            }
        }
    } else {
        out.write_str("none")?;
    }
    if nodes > LISTED_NODES {
        write!(out, " more={}", nodes - LISTED_NODES)?;
    }
    writeln!(out, " ok")
}

/// A refused table on a boot line: `reason=` the table's name and the
/// refusal, any offset it names, and `fail`.
pub fn refusal(out: &mut impl Write, table: &str, e: TableError) -> fmt::Result {
    match e.offset() {
        Some(at) => writeln!(out, "reason={table}_{} offset={at:#x} fail", e.reason()),
        None => writeln!(out, "reason={table}_{} fail", e.reason()),
    }
}

// ---------------------------------------------------------------------------
// DMAR (Intel VT-d), IVRS (AMD-Vi), TPM2 (TCG), and PPTT static ACPI parsers
// (`fos-op9q`, plan §6.12, §6.14, §11.1)
// ---------------------------------------------------------------------------

const DMAR_HEADER: usize = 48;
/// Maximum DMA remapping hardware units (DRHD) kept per DMAR table.
pub const MAX_DMAR_DRHDS: usize = 16;
/// Maximum reserved memory region entries (RMRR) kept per DMAR table.
pub const MAX_DMAR_RMRRS: usize = 32;
/// Maximum device scopes kept across DRHD and RMRR entries in one DMAR table.
pub const MAX_DMAR_SCOPES: usize = 64;
/// Maximum PCI bridge path hops inside one DMAR device scope.
pub const MAX_DMAR_PATH: usize = 8;

/// Kind of device named by a DMAR device-scope entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmarScopeType {
    PciEndpoint = 1,
    PciSubHierarchy = 2,
    IoApic = 3,
    MsiCapableHpet = 4,
    AcpiNamespaceDevice = 5,
}

impl DmarScopeType {
    const fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Self::PciEndpoint),
            2 => Some(Self::PciSubHierarchy),
            3 => Some(Self::IoApic),
            4 => Some(Self::MsiCapableHpet),
            5 => Some(Self::AcpiNamespaceDevice),
            _ => None,
        }
    }
}

/// One validated DMAR device-scope entry (`(device, function)` path hops).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarDeviceScope {
    pub scope_type: DmarScopeType,
    pub enumeration_id: u8,
    pub start_bus: u8,
    path: [(u8, u8); MAX_DMAR_PATH],
    path_len: usize,
}

impl DmarDeviceScope {
    const EMPTY: Self = Self {
        scope_type: DmarScopeType::PciEndpoint,
        enumeration_id: 0,
        start_bus: 0,
        path: [(0, 0); MAX_DMAR_PATH],
        path_len: 0,
    };

    pub fn path(&self) -> &[(u8, u8)] {
        &self.path[..self.path_len]
    }
}

/// One validated Intel VT-d DMA Remapping Hardware Unit Definition (DRHD).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarDrhd {
    pub include_pci_all: bool,
    pub segment: u16,
    pub register_base: u64,
    pub scope_start: usize,
    pub scope_count: usize,
}

impl DmarDrhd {
    const EMPTY: Self = Self {
        include_pci_all: false,
        segment: 0,
        register_base: 0,
        scope_start: 0,
        scope_count: 0,
    };
}

/// One validated Intel VT-d Reserved Memory Region Reporting entry (RMRR).
/// Both `base` and `limit` are inclusive bounds; `(base..=limit)` is 4 KiB-page aligned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmarRmrr {
    pub segment: u16,
    pub base: u64,
    pub limit: u64,
    pub scope_start: usize,
    pub scope_count: usize,
}

impl DmarRmrr {
    const EMPTY: Self = Self {
        segment: 0,
        base: 0,
        limit: 0,
        scope_start: 0,
        scope_count: 0,
    };
}

/// Parsed Intel VT-d DMAR static ACPI table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Dmar {
    /// Physical address width in bits (`HAW + 1`, 1..=64).
    pub host_address_width: u8,
    pub intr_remap: bool,
    pub x2apic_opt_out: bool,
    pub dma_ctrl_platform_opt_in: bool,
    drhds: [DmarDrhd; MAX_DMAR_DRHDS],
    drhd_count: usize,
    rmrrs: [DmarRmrr; MAX_DMAR_RMRRS],
    rmrr_count: usize,
    scopes: [DmarDeviceScope; MAX_DMAR_SCOPES],
    scope_count: usize,
    pub atsr_count: usize,
    pub rhsa_count: usize,
}

impl Dmar {
    pub const EMPTY: Self = Self {
        host_address_width: 0,
        intr_remap: false,
        x2apic_opt_out: false,
        dma_ctrl_platform_opt_in: false,
        drhds: [DmarDrhd::EMPTY; MAX_DMAR_DRHDS],
        drhd_count: 0,
        rmrrs: [DmarRmrr::EMPTY; MAX_DMAR_RMRRS],
        rmrr_count: 0,
        scopes: [DmarDeviceScope::EMPTY; MAX_DMAR_SCOPES],
        scope_count: 0,
        atsr_count: 0,
        rhsa_count: 0,
    };

    pub fn drhds(&self) -> &[DmarDrhd] {
        &self.drhds[..self.drhd_count]
    }

    pub fn rmrrs(&self) -> &[DmarRmrr] {
        &self.rmrrs[..self.rmrr_count]
    }

    pub fn scopes(&self) -> &[DmarDeviceScope] {
        &self.scopes[..self.scope_count]
    }

    pub fn scopes_of(&self, start: usize, count: usize) -> &[DmarDeviceScope] {
        self.scopes
            .get(start..start.saturating_add(count).min(self.scope_count))
            .unwrap_or(&[])
    }
}

fn parse_dmar_scopes(
    entry: &[u8],
    entry_off: usize,
    start: usize,
    mut record: impl FnMut(DmarDeviceScope, usize) -> Result<(), TableError>,
) -> Result<usize, TableError> {
    let mut pos = start;
    let mut count = 0usize;
    while pos < entry.len() {
        let abs = entry_off + pos;
        let (Some(&kind), Some(&len)) = (entry.get(pos), entry.get(pos + 1)) else {
            return Err(TableError::Entry(abs));
        };
        let len = usize::from(len);
        if len < 8 || !(len - 6).is_multiple_of(2) || pos + len > entry.len() {
            return Err(TableError::Entry(abs));
        }
        let scope_type = DmarScopeType::from_u8(kind).ok_or(TableError::Value(abs))?;
        let hops = (len - 6) / 2;
        if hops > MAX_DMAR_PATH {
            return Err(TableError::Full(abs));
        }
        let mut scope = DmarDeviceScope {
            scope_type,
            enumeration_id: entry[pos + 4],
            start_bus: entry[pos + 5],
            path: [(0, 0); MAX_DMAR_PATH],
            path_len: hops,
        };
        for h in 0..hops {
            let dev = entry[pos + 6 + h * 2];
            let func = entry[pos + 7 + h * 2];
            if dev >= 32 || func >= 8 {
                return Err(TableError::Value(abs + 6 + h * 2));
            }
            scope.path[h] = (dev, func);
        }
        record(scope, abs)?;
        count += 1;
        pos += len;
    }
    Ok(count)
}

/// Parse a checksummed Intel VT-d DMAR static ACPI table.
pub fn parse_dmar(t: &[u8]) -> Result<Dmar, TableError> {
    let mut dmar = Dmar::EMPTY;
    parse_dmar_into(t, &mut dmar).map(|()| dmar)
}

/// Parse a checksummed DMAR table into caller-owned storage.
pub fn parse_dmar_into(t: &[u8], dmar: &mut Dmar) -> Result<(), TableError> {
    *dmar = Dmar::EMPTY;
    if t.len() < DMAR_HEADER || t.get(..4) != Some(b"DMAR".as_slice()) {
        return Err(TableError::Length);
    }
    let haw = t[36];
    if haw > 63 {
        return Err(TableError::Value(36));
    }
    dmar.host_address_width = haw + 1;
    let flags = t[37];
    dmar.intr_remap = flags & 1 != 0;
    dmar.x2apic_opt_out = flags & 2 != 0;
    dmar.dma_ctrl_platform_opt_in = flags & 4 != 0;

    let mut off = DMAR_HEADER;
    while off < t.len() {
        let (Some(kind), Some(len)) = (u16_at(t, off), u16_at(t, off + 2)) else {
            return Err(TableError::Entry(off));
        };
        let len = usize::from(len);
        if len < 4 || off + len > t.len() {
            return Err(TableError::Entry(off));
        }
        let e = &t[off..off + len];
        match kind {
            // Type 0: DRHD (DMA Remapping Hardware Unit Definition)
            0 => {
                if len < 16 {
                    return Err(TableError::Entry(off));
                }
                let include_pci_all = e[4] & 1 != 0;
                let segment = u16_at(e, 6).unwrap_or(0);
                let register_base = u64_at(e, 8).unwrap_or(0);
                if register_base == 0
                    || !register_base.is_multiple_of(4096)
                    || register_base.checked_add(4096).is_none()
                {
                    return Err(TableError::Value(off + 8));
                }
                if dmar
                    .drhds()
                    .iter()
                    .any(|d| d.register_base == register_base)
                {
                    return Err(TableError::Duplicate(off + 8));
                }
                if include_pci_all
                    && dmar
                        .drhds()
                        .iter()
                        .any(|d| d.segment == segment && d.include_pci_all)
                {
                    return Err(TableError::Duplicate(off + 6));
                }
                let scope_start = dmar.scope_count;
                let scope_count = parse_dmar_scopes(e, off, 16, |scope, abs| {
                    let slot = dmar
                        .scopes
                        .get_mut(dmar.scope_count)
                        .ok_or(TableError::Full(abs))?;
                    *slot = scope;
                    dmar.scope_count += 1;
                    Ok(())
                })?;
                if !include_pci_all && scope_count == 0 {
                    return Err(TableError::Value(off + 4));
                }
                let slot = dmar
                    .drhds
                    .get_mut(dmar.drhd_count)
                    .ok_or(TableError::Full(off))?;
                *slot = DmarDrhd {
                    include_pci_all,
                    segment,
                    register_base,
                    scope_start,
                    scope_count,
                };
                dmar.drhd_count += 1;
            }
            // Type 1: RMRR (Reserved Memory Region Reporting)
            1 => {
                if len < 24 {
                    return Err(TableError::Entry(off));
                }
                let segment = u16_at(e, 6).unwrap_or(0);
                let base = u64_at(e, 8).unwrap_or(0);
                let limit = u64_at(e, 16).unwrap_or(0);
                if !base.is_multiple_of(4096) {
                    return Err(TableError::Value(off + 8));
                }
                let Some(end_excl) = limit.checked_add(1) else {
                    return Err(TableError::Value(off + 16));
                };
                if limit < base || !end_excl.is_multiple_of(4096) {
                    return Err(TableError::Value(off + 16));
                }
                if dmar
                    .rmrrs()
                    .iter()
                    .any(|r| r.segment == segment && base <= r.limit && r.base <= limit)
                {
                    return Err(TableError::Duplicate(off + 8));
                }
                let scope_start = dmar.scope_count;
                let scope_count = parse_dmar_scopes(e, off, 24, |scope, abs| {
                    let slot = dmar
                        .scopes
                        .get_mut(dmar.scope_count)
                        .ok_or(TableError::Full(abs))?;
                    *slot = scope;
                    dmar.scope_count += 1;
                    Ok(())
                })?;
                if scope_count == 0 {
                    return Err(TableError::Value(off + 24.min(len - 1)));
                }
                let slot = dmar
                    .rmrrs
                    .get_mut(dmar.rmrr_count)
                    .ok_or(TableError::Full(off))?;
                *slot = DmarRmrr {
                    segment,
                    base,
                    limit,
                    scope_start,
                    scope_count,
                };
                dmar.rmrr_count += 1;
            }
            // Type 2: ATSR (Root Port ATS Capability)
            2 => {
                if len < 8 {
                    return Err(TableError::Entry(off));
                }
                parse_dmar_scopes(e, off, 8, |_, _| Ok(()))?;
                dmar.atsr_count += 1;
            }
            // Type 3: RHSA (Remapping Hardware Static Affinity)
            3 => {
                if len != 20 {
                    return Err(TableError::Entry(off));
                }
                let reg = u64_at(e, 8).unwrap_or(0);
                if reg == 0 || !reg.is_multiple_of(4096) || reg.checked_add(4096).is_none() {
                    return Err(TableError::Value(off + 8));
                }
                dmar.rhsa_count += 1;
            }
            // Type 4: ANDD (ACPI Name-space Device Declaration)
            4 => {
                if len < 9 {
                    return Err(TableError::Entry(off));
                }
                if !e[8..].contains(&0) {
                    return Err(TableError::Value(off + 8));
                }
            }
            // Type 5: SATC (SoC Integrated Address Translation Cache)
            5 => {
                if len < 8 {
                    return Err(TableError::Entry(off));
                }
                parse_dmar_scopes(e, off, 8, |_, _| Ok(()))?;
            }
            _ => {}
        }
        off += len;
    }
    Ok(())
}

const IVRS_HEADER: usize = 48;
/// Maximum AMD-Vi IVHD IOMMU definitions kept per IVRS table.
pub const MAX_IVRS_IVHDS: usize = 16;
/// Maximum AMD-Vi IVMD memory definitions kept per IVRS table.
pub const MAX_IVRS_IVMDS: usize = 32;

/// Scope of an AMD-Vi IVMD memory reservation block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IvmdScope {
    AllPeripherals = 0x20,
    SingleDevice = 0x21,
    DeviceRange = 0x22,
}

/// One validated AMD-Vi IVHD IOMMU hardware definition block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvrsIvhd {
    pub block_type: u8,
    pub flags: u8,
    pub device_id: u16,
    pub cap_offset: u16,
    pub iommu_base: u64,
    pub pci_segment: u16,
    pub iommu_info: u16,
    pub device_entries: usize,
}

impl IvrsIvhd {
    const EMPTY: Self = Self {
        block_type: 0,
        flags: 0,
        device_id: 0,
        cap_offset: 0,
        iommu_base: 0,
        pci_segment: 0,
        iommu_info: 0,
        device_entries: 0,
    };
}

/// One validated AMD-Vi IVMD memory definition block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IvrsIvmd {
    pub scope: IvmdScope,
    pub flags: u8,
    pub device_id: u16,
    pub aux_data: u16,
    pub start_addr: u64,
    pub mem_length: u64,
    pub unity_mapped: bool,
    pub readable: bool,
    pub writable: bool,
    pub exclusion_range: bool,
}

impl IvrsIvmd {
    const EMPTY: Self = Self {
        scope: IvmdScope::AllPeripherals,
        flags: 0,
        device_id: 0,
        aux_data: 0,
        start_addr: 0,
        mem_length: 0,
        unity_mapped: false,
        readable: false,
        writable: false,
        exclusion_range: false,
    };
}

/// Parsed AMD-Vi IVRS static ACPI table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Ivrs {
    pub pa_size: u8,
    pub va_size: u8,
    pub gva_size: u8,
    ivhds: [IvrsIvhd; MAX_IVRS_IVHDS],
    ivhd_count: usize,
    ivmds: [IvrsIvmd; MAX_IVRS_IVMDS],
    ivmd_count: usize,
}

impl Ivrs {
    pub const EMPTY: Self = Self {
        pa_size: 0,
        va_size: 0,
        gva_size: 0,
        ivhds: [IvrsIvhd::EMPTY; MAX_IVRS_IVHDS],
        ivhd_count: 0,
        ivmds: [IvrsIvmd::EMPTY; MAX_IVRS_IVMDS],
        ivmd_count: 0,
    };

    pub fn ivhds(&self) -> &[IvrsIvhd] {
        &self.ivhds[..self.ivhd_count]
    }

    pub fn ivmds(&self) -> &[IvrsIvmd] {
        &self.ivmds[..self.ivmd_count]
    }
}

/// Parse a checksummed AMD-Vi IVRS static ACPI table.
pub fn parse_ivrs(t: &[u8]) -> Result<Ivrs, TableError> {
    let mut ivrs = Ivrs::EMPTY;
    parse_ivrs_into(t, &mut ivrs).map(|()| ivrs)
}

/// Parse a checksummed IVRS table into caller-owned storage.
pub fn parse_ivrs_into(t: &[u8], ivrs: &mut Ivrs) -> Result<(), TableError> {
    *ivrs = Ivrs::EMPTY;
    if t.len() < IVRS_HEADER || t.get(..4) != Some(b"IVRS".as_slice()) {
        return Err(TableError::Length);
    }
    let iv_info = u32_at(t, 36).unwrap_or(0);
    let pa_size = ((iv_info >> 15) & 0x7F) as u8;
    let va_size = ((iv_info >> 8) & 0x7F) as u8;
    let gva_size = ((iv_info >> 5) & 0x07) as u8;
    if pa_size == 0 || pa_size > 64 || va_size == 0 || va_size > 64 {
        return Err(TableError::Value(36));
    }
    ivrs.pa_size = pa_size;
    ivrs.va_size = va_size;
    ivrs.gva_size = gva_size;

    let mut off = IVRS_HEADER;
    while off < t.len() {
        let (Some(&kind), Some(&flags), Some(len)) =
            (t.get(off), t.get(off + 1), u16_at(t, off + 2))
        else {
            return Err(TableError::Entry(off));
        };
        let len = usize::from(len);
        if len < 4 || off + len > t.len() {
            return Err(TableError::Entry(off));
        }
        let e = &t[off..off + len];
        match kind {
            // IVHD (I/O Virtualization Hardware Definition)
            0x10 | 0x11 | 0x40 => {
                let hdr_len = if kind == 0x10 { 24 } else { 40 };
                if len < hdr_len {
                    return Err(TableError::Entry(off));
                }
                let device_id = u16_at(e, 4).unwrap_or(0);
                let cap_offset = u16_at(e, 6).unwrap_or(0);
                if cap_offset < 0x40 || !cap_offset.is_multiple_of(4) || cap_offset >= 256 {
                    return Err(TableError::Value(off + 6));
                }
                let iommu_base = u64_at(e, 8).unwrap_or(0);
                if iommu_base == 0
                    || !iommu_base.is_multiple_of(16384)
                    || iommu_base.checked_add(16384).is_none()
                {
                    return Err(TableError::Value(off + 8));
                }
                if ivrs.ivhds().iter().any(|h| h.iommu_base == iommu_base) {
                    return Err(TableError::Duplicate(off + 8));
                }
                let pci_segment = u16_at(e, 16).unwrap_or(0);
                let iommu_info = u16_at(e, 18).unwrap_or(0);

                // Validate device-entry framing inside `e[hdr_len..]`.
                let mut pos = hdr_len;
                let mut device_entries = 0usize;
                while pos < e.len() {
                    let et = e[pos];
                    let step = match et >> 6 {
                        0 => 4,
                        1 => 8,
                        _ if et == 0xF0 => {
                            if pos + 22 > e.len() {
                                return Err(TableError::Entry(off + pos));
                            }
                            22 + usize::from(e[pos + 21])
                        }
                        _ => return Err(TableError::Entry(off + pos)),
                    };
                    if pos + step > e.len() {
                        return Err(TableError::Entry(off + pos));
                    }
                    device_entries += 1;
                    pos += step;
                }

                let slot = ivrs
                    .ivhds
                    .get_mut(ivrs.ivhd_count)
                    .ok_or(TableError::Full(off))?;
                *slot = IvrsIvhd {
                    block_type: kind,
                    flags,
                    device_id,
                    cap_offset,
                    iommu_base,
                    pci_segment,
                    iommu_info,
                    device_entries,
                };
                ivrs.ivhd_count += 1;
            }
            // IVMD (I/O Virtualization Memory Definition)
            0x20..=0x22 => {
                if len != 32 {
                    return Err(TableError::Entry(off));
                }
                let scope = match kind {
                    0x20 => IvmdScope::AllPeripherals,
                    0x21 => IvmdScope::SingleDevice,
                    _ => IvmdScope::DeviceRange,
                };
                let device_id = u16_at(e, 4).unwrap_or(0);
                let aux_data = u16_at(e, 6).unwrap_or(0);
                if scope == IvmdScope::DeviceRange && aux_data < device_id {
                    return Err(TableError::Value(off + 6));
                }
                let start_addr = u64_at(e, 16).unwrap_or(0);
                let mem_length = u64_at(e, 24).unwrap_or(0);
                if !start_addr.is_multiple_of(4096) {
                    return Err(TableError::Value(off + 16));
                }
                let Some(end) = start_addr
                    .checked_add(mem_length)
                    .filter(|_| mem_length != 0 && mem_length.is_multiple_of(4096))
                else {
                    return Err(TableError::Value(off + 24));
                };
                if ivrs.ivmds().iter().any(|m| {
                    let scopes_overlap = match (m.scope, scope) {
                        (IvmdScope::AllPeripherals, _) | (_, IvmdScope::AllPeripherals) => true,
                        (IvmdScope::SingleDevice, IvmdScope::SingleDevice) => {
                            m.device_id == device_id
                        }
                        (IvmdScope::SingleDevice, IvmdScope::DeviceRange) => {
                            m.device_id >= device_id && m.device_id <= aux_data
                        }
                        (IvmdScope::DeviceRange, IvmdScope::SingleDevice) => {
                            device_id >= m.device_id && device_id <= m.aux_data
                        }
                        (IvmdScope::DeviceRange, IvmdScope::DeviceRange) => {
                            m.device_id <= aux_data && device_id <= m.aux_data
                        }
                    };
                    scopes_overlap && start_addr < m.start_addr + m.mem_length && m.start_addr < end
                }) {
                    return Err(TableError::Duplicate(off + 16));
                }
                let slot = ivrs
                    .ivmds
                    .get_mut(ivrs.ivmd_count)
                    .ok_or(TableError::Full(off))?;
                *slot = IvrsIvmd {
                    scope,
                    flags,
                    device_id,
                    aux_data,
                    start_addr,
                    mem_length,
                    unity_mapped: flags & 1 != 0,
                    readable: flags & 2 != 0,
                    writable: flags & 4 != 0,
                    exclusion_range: flags & 8 != 0,
                };
                ivrs.ivmd_count += 1;
            }
            _ => {}
        }
        off += len;
    }
    Ok(())
}

const TPM2_MIN_LEN: usize = 52;
const TPM2_PARAMS_END: usize = 64;
const TPM2_LOG_END: usize = 76;

/// Parsed TCG ACPI TPM 2.0 static table (`TPM2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tpm2 {
    /// 0 = client platform, 1 = server platform.
    pub platform_class: u16,
    /// Physical address of the TPM 2.0 control area (CRB / MMIO).
    pub control_area: u64,
    /// TCG start method (1..=13; e.g. 6 = MMIO, 7 = CRB, 8 = CRB+ACPI, 12 = FIFO).
    pub start_method: u32,
    /// Optional event log area minimum length (`LAML`).
    pub log_area_min_len: Option<u32>,
    /// Optional event log area physical start address (`LASA`).
    pub log_area_start: Option<u64>,
}

/// Parse a checksummed TCG ACPI `TPM2` static table.
pub fn parse_tpm2(t: &[u8]) -> Result<Tpm2, TableError> {
    if t.len() < TPM2_MIN_LEN || t.get(..4) != Some(b"TPM2".as_slice()) {
        return Err(TableError::Length);
    }
    if t.len() > TPM2_PARAMS_END && t.len() < TPM2_LOG_END {
        return Err(TableError::Length);
    }
    let platform_class = u16_at(t, 36).unwrap_or(0);
    if platform_class > 1 {
        return Err(TableError::Value(36));
    }
    let control_area = u64_at(t, 40).unwrap_or(0);
    let start_method = u32_at(t, 48).unwrap_or(0);
    if start_method == 0 || start_method > 13 {
        return Err(TableError::Value(48));
    }
    let needs_crb_addr = matches!(start_method, 6 | 7 | 8 | 11 | 13);
    if needs_crb_addr
        && (control_area == 0
            || !control_area.is_multiple_of(4)
            || control_area.checked_add(0x40).is_none())
    {
        return Err(TableError::Value(40));
    }
    let (log_area_min_len, log_area_start) = if t.len() >= TPM2_LOG_END {
        let laml = u32_at(t, 64).unwrap_or(0);
        let lasa = u64_at(t, 68).unwrap_or(0);
        if laml > 0 {
            if lasa == 0 || lasa.checked_add(u64::from(laml)).is_none() {
                return Err(TableError::Value(68));
            }
            (Some(laml), Some(lasa))
        } else {
            (None, None)
        }
    } else {
        (None, None)
    };
    Ok(Tpm2 {
        platform_class,
        control_area,
        start_method,
        log_area_min_len,
        log_area_start,
    })
}

const PPTT_HEADER: usize = 36;
const MAX_PPTT_NODES: usize = 1024;
const MAX_PPTT_DEPTH: usize = 8;

/// Validated structural summary of an ACPI `PPTT` (Processor Properties Topology Table)
/// usable on both x86_64 and aarch64 (§6.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PpttSummary {
    pub processor_nodes: usize,
    pub packages: usize,
    pub leaves: usize,
    pub threads: usize,
    pub caches: usize,
}

/// Parse and structurally validate a checksummed ACPI `PPTT` table: checks every
/// entry length/framing, parent offset validity, acyclic bounded depth (`<= 8`),
/// and node capacity (`<= 1024`).
pub fn parse_pptt(t: &[u8]) -> Result<PpttSummary, TableError> {
    if t.len() < PPTT_HEADER || t.get(..4) != Some(b"PPTT".as_slice()) {
        return Err(TableError::Length);
    }
    let mut starts = [0u32; MAX_PPTT_NODES];
    let mut node_count = 0usize;
    let mut packages = 0usize;
    let mut leaves = 0usize;
    let mut threads = 0usize;
    let mut caches = 0usize;
    let mut off = PPTT_HEADER;

    while off < t.len() {
        let (Some(&kind), Some(&len)) = (t.get(off), t.get(off + 1)) else {
            return Err(TableError::Entry(off));
        };
        let len = usize::from(len);
        if len < 2 || off + len > t.len() {
            return Err(TableError::Entry(off));
        }
        match kind {
            // Processor hierarchy node: 20 bytes + 4 bytes per private resource.
            0 => {
                if len < 20 {
                    return Err(TableError::Entry(off));
                }
                let Some(resources) = u32_at(t, off + 16) else {
                    return Err(TableError::Entry(off));
                };
                let want = (resources as usize)
                    .checked_mul(4)
                    .and_then(|n| n.checked_add(20));
                if want != Some(len) {
                    return Err(TableError::Entry(off));
                }
                let slot = starts.get_mut(node_count).ok_or(TableError::Full(off))?;
                *slot = off as u32;
                node_count += 1;
                let flags = u32_at(t, off + 4).unwrap_or(0);
                if flags & 1 != 0 {
                    packages += 1;
                }
                if flags & (1 << 3) != 0 {
                    leaves += 1;
                }
                if flags & (1 << 4) != 0 {
                    threads += 1;
                }
            }
            // Cache type structure (ACPI 6.2+: 24 bytes; ACPI 6.4+: 28 bytes).
            1 => {
                if len < 24 {
                    return Err(TableError::Entry(off));
                }
                caches += 1;
            }
            // ID structure (deprecated in ACPI 6.3+, fixed 30 bytes).
            2 if len != 30 => return Err(TableError::Entry(off)),
            _ => {}
        }
        off += len;
    }

    // Verify every processor node's parent reference and acyclic bounded depth.
    let active = &starts[..node_count];
    for &at in active {
        let mut cur = at;
        let mut depth = 0usize;
        loop {
            let parent = u32_at(t, cur as usize + 8).unwrap_or(0);
            if parent == 0 {
                break;
            }
            if active.binary_search(&parent).is_err() {
                return Err(TableError::Value(cur as usize + 8));
            }
            let parent_flags = u32_at(t, parent as usize + 4).unwrap_or(0);
            if parent_flags & (1 << 3) != 0 {
                // A leaf cannot be a parent.
                return Err(TableError::Value(cur as usize + 8));
            }
            depth += 1;
            if depth > MAX_PPTT_DEPTH {
                return Err(TableError::Value(at as usize + 8));
            }
            cur = parent;
        }
    }

    Ok(PpttSummary {
        processor_nodes: node_count,
        packages,
        leaves,
        threads,
        caches,
    })
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    fn build_ivrs_with_two_ivmds(
        e1: (u8, u16, u16, u64, u64),
        e2: (u8, u16, u16, u64, u64),
    ) -> [u8; 48 + 32 + 32] {
        let mut buf = [0u8; 48 + 32 + 32];
        let total = buf.len();
        buf[0..4].copy_from_slice(b"IVRS");
        buf[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        buf[8] = 2;
        let iv_info: u32 = (48u32 << 15) | (48u32 << 8);
        buf[36..40].copy_from_slice(&iv_info.to_le_bytes());
        for (idx, (kind, dev, aux, start, len)) in [e1, e2].into_iter().enumerate() {
            let o = 48 + idx * 32;
            buf[o] = kind;
            buf[o + 1] = 0x07; // unity + read + write
            buf[o + 2..o + 4].copy_from_slice(&32u16.to_le_bytes());
            buf[o + 4..o + 6].copy_from_slice(&dev.to_le_bytes());
            buf[o + 6..o + 8].copy_from_slice(&aux.to_le_bytes());
            buf[o + 16..o + 24].copy_from_slice(&start.to_le_bytes());
            buf[o + 24..o + 32].copy_from_slice(&len.to_le_bytes());
        }
        let sum: u8 = buf.iter().fold(0u8, |a, &b| a.wrapping_add(b));
        buf[9] = 0u8.wrapping_sub(sum);
        buf
    }

    #[test]
    fn parse_ivrs_rejects_overlapping_device_ranges_and_cross_scope_ivmds() {
        let overlap_ranges = build_ivrs_with_two_ivmds(
            (0x22, 0x0010, 0x0020, 0x1_0000, 0x1_0000),
            (0x22, 0x0018, 0x0028, 0x1_0000, 0x1_0000),
        );
        assert!(matches!(
            parse_ivrs(&overlap_ranges),
            Err(TableError::Duplicate(_))
        ));

        let cross_scope = build_ivrs_with_two_ivmds(
            (0x20, 0x0000, 0x0000, 0x2_0000, 0x1_0000),
            (0x21, 0x0008, 0x0000, 0x2_0000, 0x1_0000),
        );
        assert!(matches!(
            parse_ivrs(&cross_scope),
            Err(TableError::Duplicate(_))
        ));
    }
}
