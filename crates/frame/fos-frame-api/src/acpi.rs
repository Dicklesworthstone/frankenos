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
