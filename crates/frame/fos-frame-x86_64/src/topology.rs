//! Processor and memory topology on x86_64 (§6.7, `FRM.07`): each logical
//! CPU's package, core and hardware thread, and the NUMA node of each CPU
//! and memory range. Every source is static. CPUID's extended topology leaf
//! says how an x2APIC ID divides, the MADT which processors exist, and the
//! SRAT and SLIT which node each belongs to and how far apart nodes are.
//!
//! [`Topology`] and [`Numa`] are views over the parsed tables. They copy no
//! processor list, so the boot stack carries no second one.
//!
//! 100% safe `no_std` Rust.

use core::fmt::{self, Write as _};

use crate::acpi::{self, Cpu, Madt, Slit, Srat, TableError};
use crate::markers::{MarkerBuf, is_valid_attempt};

/// Levels CPUID may name: SMT, core, module, tile, die and die group.
const MAX_LEVELS: u32 = 6;
const LEVEL_SMT: u32 = 1;
/// Nodes the `FOS_TOPO:numa` line lists one by one.
pub const LISTED_NODES: usize = 4;

/// How an x2APIC ID divides, from CPUID leaf 0x1F, else 0xB. Its low
/// `smt_shift` bits number the thread within its core. The bits below
/// `package_shift` number the core within its package, modules, tiles and
/// dies included. The rest number the package.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApicLayout {
    leaf: u32,
    smt_shift: u32,
    package_shift: u32,
    reader: u32,
    hybrid: bool,
}

/// Why CPUID gives no usable layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// Neither leaf 0x1F nor leaf 0xB is implemented.
    NoLeaf,
    /// This subleaf names no level, echoes another subleaf, does not rise
    /// above the last level, or counts no processors.
    Level(u32),
    /// This subleaf's shift is below the last level's.
    Shift(u32),
}

impl LayoutError {
    /// The `reason=` word of the `FOS_TOPO:cpus` line.
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoLeaf => "cpuid_no_leaf",
            Self::Level(_) => "cpuid_level",
            Self::Shift(_) => "cpuid_shift",
        }
    }

    /// The subleaf a refusal names, if any.
    pub const fn subleaf(self) -> Option<u32> {
        match self {
            Self::Level(sub) | Self::Shift(sub) => Some(sub),
            Self::NoLeaf => None,
        }
    }
}

impl ApicLayout {
    /// Read the layout through `cpuid(leaf, subleaf)`, which returns
    /// `[eax, ebx, ecx, edx]`. Every level must echo its subleaf, count at
    /// least one processor, and rise above the last with a shift no smaller.
    /// Levels rise within 1..=6, so at most seven subleaves are read.
    pub fn read(cpuid: impl Fn(u32, u32) -> [u32; 4]) -> Result<Self, LayoutError> {
        let max = cpuid(0, 0)[0];
        let names_levels = |leaf: u32| max >= leaf && cpuid(leaf, 0)[1] & 0xFFFF != 0;
        let leaf = if names_levels(0x1F) {
            0x1F
        } else if names_levels(0xB) {
            0xB
        } else {
            return Err(LayoutError::NoLeaf);
        };
        let mut layout = Self {
            leaf,
            smt_shift: 0,
            package_shift: 0,
            reader: cpuid(leaf, 0)[3],
            // A leaf at or above 0xB was found, so leaf 7 exists.
            hybrid: cpuid(7, 0)[3] & (1 << 15) != 0,
        };
        let (mut sub, mut last) = (0, 0);
        loop {
            let [eax, ebx, ecx, _] = cpuid(leaf, sub);
            let level = (ecx >> 8) & 0xFF;
            if level == 0 && sub > 0 {
                return Ok(layout);
            }
            if level <= last || level > MAX_LEVELS || ecx & 0xFF != sub || ebx & 0xFFFF == 0 {
                return Err(LayoutError::Level(sub));
            }
            let shift = eax & 0x1F;
            if shift < layout.package_shift {
                return Err(LayoutError::Shift(sub));
            }
            if level == LEVEL_SMT {
                layout.smt_shift = shift;
            }
            layout.package_shift = shift;
            last = level;
            sub += 1;
        }
    }

    /// Read this processor's layout with the `cpuid` instruction.
    #[cfg(target_arch = "x86_64")]
    pub fn read_this_cpu() -> Result<Self, LayoutError> {
        Self::read(|leaf, sub| {
            let r = core::arch::x86_64::__cpuid_count(leaf, sub);
            [r.eax, r.ebx, r.ecx, r.edx]
        })
    }

    /// The leaf read: 0x1F or 0xB.
    pub const fn leaf(&self) -> u32 {
        self.leaf
    }

    /// Bits numbering the thread within its core.
    pub const fn thread_bits(&self) -> u32 {
        self.smt_shift
    }

    /// Bits numbering the core within its package.
    pub const fn core_bits(&self) -> u32 {
        self.package_shift - self.smt_shift
    }

    /// The x2APIC ID of the processor that read the layout.
    pub const fn reader(&self) -> u32 {
        self.reader
    }

    /// CPUID.(7,0):EDX[15]: the part mixes core types. Telling them apart
    /// needs leaf 0x1A on each core, so until each runs, tiers are unread.
    pub const fn hybrid(&self) -> bool {
        self.hybrid
    }

    /// The package, the core within it, and the thread within that core.
    pub const fn place(&self, apic_id: u32) -> (u32, u32, u32) {
        // Both shifts come from 5-bit fields, so each is at most 31.
        let below_package = apic_id & ((1 << self.package_shift) - 1);
        (
            apic_id >> self.package_shift,
            below_package >> self.smt_shift,
            apic_id & ((1 << self.smt_shift) - 1),
        )
    }
}

/// One logical processor's place.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogicalCpu {
    pub apic_id: u32,
    pub package: u32,
    pub core: u32,
    pub thread: u32,
    /// Enabled at boot; otherwise online-capable, to be added later.
    pub online: bool,
}

/// Why the processors cannot be placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyError {
    Layout(LayoutError),
    /// There is no MADT, or it was refused.
    NoMadt,
    /// The processor that read CPUID is not an enabled MADT processor.
    Reader(u32),
}

/// The MADT's processors placed by the layout.
#[derive(Clone, Copy, Debug)]
pub struct Topology<'a> {
    cpus: &'a [Cpu],
    layout: ApicLayout,
}

impl<'a> Topology<'a> {
    pub fn new(madt: &'a Madt, layout: ApicLayout) -> Result<Self, TopologyError> {
        let reader = layout.reader();
        if !madt.cpus().iter().any(|c| c.enabled && c.apic_id == reader) {
            return Err(TopologyError::Reader(reader));
        }
        Ok(Self {
            cpus: madt.cpus(),
            layout,
        })
    }

    pub const fn layout(&self) -> ApicLayout {
        self.layout
    }

    /// Every processor in MADT order, online-capable ones included.
    pub fn cpus(&self) -> impl Iterator<Item = LogicalCpu> + '_ {
        self.cpus.iter().map(|c| {
            let (package, core, thread) = self.layout.place(c.apic_id);
            LogicalCpu {
                apic_id: c.apic_id,
                package,
                core,
                thread,
                online: c.enabled,
            }
        })
    }

    pub fn online(&self) -> usize {
        self.cpus.iter().filter(|c| c.enabled).count()
    }

    /// Distinct packages.
    pub fn packages(&self) -> usize {
        self.distinct(|c| (c.package, 0))
    }

    /// Distinct cores across all packages.
    pub fn cores(&self) -> usize {
        self.distinct(|c| (c.package, c.core))
    }

    /// How many processors have a key no earlier processor has.
    fn distinct(&self, key: impl Fn(&LogicalCpu) -> (u32, u32)) -> usize {
        self.cpus()
            .enumerate()
            .filter(|(i, c)| !self.cpus().take(*i).any(|e| key(&e) == key(c)))
            .count()
    }
}

/// Why NUMA is unknown though an SRAT was named.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaError {
    Srat(TableError),
    Slit(TableError),
    /// A MADT processor the SRAT does not place.
    Unplaced(u32),
    /// A domain in use that the SLIT has no row for.
    Unmeasured(u32),
}

/// The NUMA nodes as the SRAT and SLIT give them. Every MADT processor is
/// placed. With a SLIT, every domain in use has a row of distances.
#[derive(Clone, Copy, Debug)]
pub struct Numa<'a> {
    srat: &'a Srat,
    slit: Option<&'a Slit>,
    cpus: [u16; acpi::MAX_DOMAINS],
}

impl<'a> Numa<'a> {
    /// `Ok(None)` without an SRAT: one node, distances unknown. A refused
    /// SRAT or SLIT leaves NUMA unknown (§6.14).
    pub fn new(madt: &Madt, tables: &'a acpi::Topology) -> Result<Option<Self>, NumaError> {
        let srat = match &tables.srat {
            None => return Ok(None),
            Some(Err(e)) => return Err(NumaError::Srat(*e)),
            Some(Ok(s)) => s,
        };
        let slit = match &tables.slit {
            None => None,
            Some(Err(e)) => return Err(NumaError::Slit(*e)),
            Some(Ok(s)) => Some(s),
        };
        let mut cpus = [0u16; acpi::MAX_DOMAINS];
        for cpu in madt.cpus() {
            // The SRAT parser bounds every domain by MAX_DOMAINS.
            let slot = srat
                .domain_of(cpu.apic_id)
                .and_then(|d| cpus.get_mut(d as usize))
                .ok_or(NumaError::Unplaced(cpu.apic_id))?;
            *slot += 1;
        }
        let numa = Self { srat, slit, cpus };
        if let Some(slit) = slit
            && let Some(d) = numa.domains().find(|&d| d as usize >= slit.localities())
        {
            return Err(NumaError::Unmeasured(d));
        }
        Ok(Some(numa))
    }

    /// Domains in use, ascending: each places a processor or a memory range.
    pub fn domains(&self) -> impl Iterator<Item = u32> + '_ {
        (0..acpi::MAX_DOMAINS as u32).filter(|&d| {
            self.cpus[d as usize] > 0 || self.srat.memory().iter().any(|m| m.domain == d)
        })
    }

    /// MADT processors in this domain.
    pub fn cpus(&self, domain: u32) -> usize {
        self.cpus
            .get(domain as usize)
            .map_or(0, |&n| usize::from(n))
    }

    /// Bytes of memory present at boot in this domain: hot-pluggable ranges
    /// are left out.
    pub fn memory(&self, domain: u32) -> u64 {
        self.srat
            .memory()
            .iter()
            .filter(|m| m.domain == domain && !m.hot_pluggable)
            .fold(0, |sum, m| sum.saturating_add(m.length))
    }

    /// The SLIT's distance, `None` without a SLIT.
    pub fn distance(&self, from: u32, to: u32) -> Option<u8> {
        self.slit?.distance(from as usize, to as usize)
    }

    pub const fn has_distances(&self) -> bool {
        self.slit.is_some()
    }
}

/// The boot log's two `FOS_TOPO:` lines (`FRM.07`). The first places the
/// processors, the second gives the NUMA nodes. Up to [`LISTED_NODES`]
/// nodes are listed by domain, each with its processors and memory, then
/// the distances between them as rows.
pub fn topology_lines(
    attempt: &str,
    cpus: &Result<Topology<'_>, TopologyError>,
    numa: &Result<Option<Numa<'_>>, NumaError>,
) -> Result<[MarkerBuf; 2], fmt::Error> {
    if !is_valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let mut lines = [MarkerBuf::new(), MarkerBuf::new()];
    let [cpu_out, numa_out] = &mut lines;
    write!(cpu_out, "FOS_TOPO:cpus arch=x86_64 attempt={attempt} ")?;
    write!(numa_out, "FOS_TOPO:numa arch=x86_64 attempt={attempt} ")?;
    match cpus {
        Ok(t) => {
            let layout = t.layout();
            writeln!(
                cpu_out,
                "leaf={:#x} thread_bits={} core_bits={} cpus={} online={} packages={} cores={} boot={} tiers={} ok",
                layout.leaf(),
                layout.thread_bits(),
                layout.core_bits(),
                t.cpus().count(),
                t.online(),
                t.packages(),
                t.cores(),
                layout.reader(),
                if layout.hybrid() { "unread" } else { "uniform" },
            )?;
        }
        Err(TopologyError::Layout(e)) => match e.subleaf() {
            Some(sub) => writeln!(cpu_out, "reason={} subleaf={sub} fail", e.reason())?,
            None => writeln!(cpu_out, "reason={} fail", e.reason())?,
        },
        Err(TopologyError::NoMadt) => writeln!(cpu_out, "reason=no_madt fail")?,
        Err(TopologyError::Reader(id)) => writeln!(cpu_out, "reason=boot_unlisted apic={id} fail")?,
    }
    match numa {
        Ok(None) => writeln!(numa_out, "nodes=1 srat=none ok")?,
        Ok(Some(n)) => numa_line(numa_out, n)?,
        Err(NumaError::Srat(e)) => refusal(numa_out, "srat", *e)?,
        Err(NumaError::Slit(e)) => refusal(numa_out, "slit", *e)?,
        Err(NumaError::Unplaced(id)) => writeln!(numa_out, "reason=srat_unplaced apic={id} fail")?,
        Err(NumaError::Unmeasured(d)) => writeln!(numa_out, "reason=slit_short domain={d} fail")?,
    }
    Ok(lines)
}

/// A refused SRAT or SLIT: the table, the reason and any offset it names.
fn refusal(out: &mut MarkerBuf, table: &str, e: TableError) -> fmt::Result {
    match e.offset() {
        Some(at) => writeln!(out, "reason={table}_{} offset={at:#x} fail", e.reason()),
        None => writeln!(out, "reason={table}_{} fail", e.reason()),
    }
}

fn numa_line(out: &mut MarkerBuf, n: &Numa<'_>) -> fmt::Result {
    let listed = || n.domains().take(LISTED_NODES);
    let nodes = n.domains().count();
    write!(out, "nodes={nodes}")?;
    let mut list = |name: &str, item: &dyn Fn(u32, &mut MarkerBuf) -> fmt::Result| {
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
                // Every domain in use has a row: `Numa::new` checked.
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
