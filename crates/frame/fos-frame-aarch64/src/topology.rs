//! Processor and memory topology on aarch64 (§6.7, `FRM.07`): each listed
//! processor's package, cluster and core, and the NUMA node of each
//! processor and memory range. Every source is static: the ACPI PPTT, SRAT
//! and SLIT, or the device tree's `cpu-map`, `numa-node-id` and distance
//! map. MPIDR is never read as topology (`docs/spec/drivers.md`).
//!
//! 100% safe `no_std` Rust.

use core::fmt::{self, Write as _};

use fos_frame_api::acpi::{
    self, MAX_DOMAINS, MAX_MEMORY_RANGES, Nodes, Slit, Srat, TableError, nodes_line, refusal,
};

use crate::discovery::{
    self, CpuNames, Cpus, FDT_BEGIN_NODE, FDT_END, FDT_END_NODE, FDT_NOP, FDT_PROP, MAX_CPUS,
    Named, PlatformResources, compatible_contains, cstr_at, read_u32_be, read_u64_be,
};
use crate::markers::{MarkerBuf, is_valid_attempt};
use crate::smp::{CpuPlace, slot_of};

/// PPTT processor nodes kept at most: a leaf, core, cluster and package for
/// each of 128 processors, with room to spare.
pub const PPTT_NODES: usize = 1024;
/// Levels a chain of PPTT parents, or the `cpu-map` below its own node,
/// may have at most.
pub const MAX_DEPTH: usize = 8;

const PPTT_HEADER: usize = 36;
const PACKAGE: u32 = 1 << 0;
const ID_VALID: u32 = 1 << 1;
const THREAD: u32 = 1 << 2;
const LEAF: u32 = 1 << 3;

/// Where the processors' places come from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    Pptt,
    CpuMap,
}

impl Source {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pptt => "pptt",
            Self::CpuMap => "cpu-map",
        }
    }
}

/// A listed processor's place: the offsets of its package, cluster and
/// core nodes, in the PPTT or in the tree's structure block. Two processors
/// share a core exactly when their `core` is equal, and so on up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Place {
    pub package: u32,
    pub cluster: u32,
    pub core: u32,
}

/// Why the processors could not be placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TopologyError {
    /// No PPTT, or no `cpu-map`.
    Absent,
    /// The PPTT or the `cpu-map` refused.
    Table(TableError),
    /// A listed processor nothing places: its packed affinity.
    Unplaced(u32),
    /// The reading processor is not listed: its packed affinity.
    BootUnlisted(u32),
    /// More processors listed than are kept.
    OverLimit(usize),
}

impl From<TableError> for TopologyError {
    fn from(e: TableError) -> Self {
        Self::Table(e)
    }
}

/// Every listed processor, placed once.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Topology {
    places: [Place; MAX_CPUS],
    cpus: usize,
    boot: u32,
}

impl Topology {
    /// Listed processor `i`'s place.
    pub fn place(&self, i: usize) -> Option<Place> {
        self.places[..self.cpus].get(i).copied()
    }

    /// Where the processor with Frame's `number` sits (`smp::number`). `cpus` is the
    /// listing that this was made from. Without nodes all are in one.
    pub fn numbered(&self, number: usize, cpus: &Cpus, numa: Option<&Numa>) -> Option<CpuPlace> {
        let boot = cpus.ids().iter().position(|&id| id == self.boot)?;
        let i = slot_of(number, boot);
        let cluster = self.place(i)?.cluster;
        let node = match numa {
            None => 0,
            Some(numa) => numa.node(i)?,
        };
        Some(CpuPlace { cluster, node })
    }

    /// Processors listed, each placed once.
    pub const fn cpus(&self) -> usize {
        self.cpus
    }

    pub fn packages(&self) -> usize {
        self.distinct(|p| p.package)
    }

    pub fn clusters(&self) -> usize {
        self.distinct(|p| p.cluster)
    }

    /// Cores: threads of one core count once.
    pub fn cores(&self) -> usize {
        self.distinct(|p| p.core)
    }

    /// The reading processor's packed affinity.
    pub const fn boot(&self) -> u32 {
        self.boot
    }

    fn distinct(&self, key: impl Fn(&Place) -> u32) -> usize {
        let places = &self.places[..self.cpus];
        places
            .iter()
            .enumerate()
            .filter(|(i, p)| !places[..*i].iter().any(|e| key(e) == key(p)))
            .count()
    }

    /// The listing every source starts from: at most [`MAX_CPUS`], the
    /// reading processor among them.
    fn listing(cpus: &Cpus, boot: u32) -> Result<Self, TopologyError> {
        if cpus.listed() > MAX_CPUS {
            return Err(TopologyError::OverLimit(cpus.listed()));
        }
        if !cpus.ids().contains(&boot) {
            return Err(TopologyError::BootUnlisted(boot));
        }
        Ok(Self {
            places: [Place::default(); MAX_CPUS],
            cpus: cpus.listed(),
            boot,
        })
    }

    /// Every listed processor must have been placed.
    fn complete(self, cpus: &Cpus, placed: &[bool; MAX_CPUS]) -> Result<Self, TopologyError> {
        match cpus.ids().iter().zip(placed).find(|(_, p)| !**p) {
            Some((&id, _)) => Err(TopologyError::Unplaced(id)),
            None => Ok(self),
        }
    }

    /// Place the listed processors by the PPTT, each through the leaf its
    /// GICC's UID names.
    pub fn from_pptt(
        t: &[u8],
        cpus: &Cpus,
        names: &CpuNames,
        boot: u32,
    ) -> Result<Self, TopologyError> {
        let mut topology = Self::listing(cpus, boot)?;
        if t.len() < PPTT_HEADER || t.get(..4) != Some(b"PPTT".as_slice()) {
            return Err(TableError::Length.into());
        }
        // Frame every entry and keep where each processor node starts.
        let mut starts = [0u32; PPTT_NODES];
        let mut count = 0;
        let mut off = PPTT_HEADER;
        while off < t.len() {
            let (Some(&kind), Some(&len)) = (t.get(off), t.get(off + 1)) else {
                return Err(TableError::Entry(off).into());
            };
            let len = usize::from(len);
            let framed = match kind {
                0 => u32_at(t, off + 16).is_some_and(|n| {
                    len.checked_sub(20)
                        .is_some_and(|rest| rest % 4 == 0 && rest / 4 == n as usize)
                }),
                1 => len == 24 || len == 28,
                2 => len == 30,
                _ => len >= 2,
            };
            if !framed || off + len > t.len() {
                return Err(TableError::Entry(off).into());
            }
            if kind == 0 {
                *starts.get_mut(count).ok_or(TableError::Full(off))? = off as u32;
                count += 1;
            }
            off += len;
        }
        let pptt = Pptt {
            t,
            starts: &starts[..count],
        };
        // Every parent is another processor node and no leaf, and a thread's
        // parent is no thread.
        for &at in pptt.starts {
            let field = at as usize + 8;
            let (flags, parent) = pptt.node(at).ok_or(TableError::Value(field))?;
            if parent == 0 {
                continue;
            }
            let (up, _) = pptt.node(parent).ok_or(TableError::Value(field))?;
            if up & LEAF != 0 || (flags & THREAD != 0 && up & THREAD != 0) {
                return Err(TableError::Value(field).into());
            }
        }
        // Every chain ends within MAX_DEPTH parents: a longer one loops.
        for &at in pptt.starts {
            let mut up = at;
            for _ in 0..=MAX_DEPTH {
                up = pptt.node(up).map_or(0, |(_, parent)| parent);
                if up == 0 {
                    break;
                }
            }
            if up != 0 {
                return Err(TableError::Value(at as usize + 8).into());
            }
        }
        // Each leaf with a listed UID places that processor.
        let mut placed = [false; MAX_CPUS];
        for &at in pptt.starts {
            let (Some((flags, parent)), Some(uid)) = (pptt.node(at), u32_at(t, at as usize + 12))
            else {
                continue;
            };
            if (flags & (LEAF | ID_VALID)) != (LEAF | ID_VALID) {
                continue;
            }
            let Some(i) = (0..cpus.ids().len()).find(|&i| names.name(i) == Some(uid)) else {
                continue;
            };
            if placed[i] {
                return Err(TableError::Duplicate(at as usize + 12).into());
            }
            let core = if flags & THREAD != 0 { parent } else { at };
            if core == 0 {
                return Err(TableError::Value(at as usize + 8).into());
            }
            // The chains are bounded, so this ends.
            let mut package = core;
            loop {
                let (flags, parent) = pptt
                    .node(package)
                    .ok_or(TableError::Value(at as usize + 4))?;
                if flags & PACKAGE != 0 {
                    break;
                }
                if parent == 0 {
                    return Err(TableError::Value(at as usize + 4).into());
                }
                package = parent;
            }
            let cluster = match pptt.node(core) {
                Some((_, parent)) if core != package => parent,
                _ => package,
            };
            placed[i] = true;
            topology.places[i] = Place {
                package,
                cluster,
                core,
            };
        }
        topology.complete(cpus, &placed)
    }

    /// Place the listed processors by `/cpus/cpu-map`, each through the
    /// core or thread whose `cpu` names its phandle.
    pub fn from_cpu_map(
        tree: &[u8],
        cpus: &Cpus,
        names: &CpuNames,
        boot: u32,
    ) -> Result<Self, TopologyError> {
        let mut topology = Self::listing(cpus, boot)?;
        let mut placed = [false; MAX_CPUS];
        // The open nodes from the root: where each starts, its kind, and
        // whether it names a processor itself.
        let mut path = [(0u32, Kind::Other, false); LEVELS];
        let mut level = 0usize;
        let mut map = false;
        walk(tree, |token| {
            match token {
                Token::Begin(at, name) => {
                    let parent = level.checked_sub(1).and_then(|l| path.get(l)).copied();
                    let kind = match parent {
                        Some((_, Kind::Other, _)) if level == 1 && name == b"cpus" => Kind::Cpus,
                        Some((_, Kind::Cpus, _)) if name == b"cpu-map" => {
                            if map {
                                return Err(TableError::Duplicate(at).into());
                            }
                            map = true;
                            Kind::CpuMap
                        }
                        Some((_, p, names_cpu)) if p.in_map() => {
                            let kind = map_kind(name).ok_or(TableError::Value(at))?;
                            let allowed = match kind {
                                Kind::Socket => p == Kind::CpuMap,
                                Kind::Cluster | Kind::Core => {
                                    matches!(p, Kind::CpuMap | Kind::Socket | Kind::Cluster)
                                }
                                _ => p == Kind::Core && !names_cpu,
                            };
                            if !allowed || level >= LEVELS {
                                return Err(TableError::Value(at).into());
                            }
                            kind
                        }
                        _ => Kind::Other,
                    };
                    if let Some(open) = path.get_mut(level) {
                        *open = (at as u32, kind, false);
                    }
                    level += 1;
                }
                Token::End => level = level.saturating_sub(1),
                Token::Prop(at, b"cpu", value) => {
                    let Some(open) = level.checked_sub(1).and_then(|l| path.get_mut(l)) else {
                        return Ok(());
                    };
                    match open.1 {
                        Kind::Core | Kind::Thread => {}
                        Kind::Socket | Kind::Cluster => return Err(TableError::Value(at).into()),
                        _ => return Ok(()),
                    }
                    if open.2 {
                        return Err(TableError::Duplicate(at).into());
                    }
                    let Some(phandle) = read_u32_be(value, 0).filter(|_| value.len() == 4) else {
                        return Err(TableError::Entry(at).into());
                    };
                    open.2 = true;
                    let Some(i) = (0..cpus.ids().len()).find(|&i| names.name(i) == Some(phandle))
                    else {
                        return Ok(());
                    };
                    if placed[i] {
                        return Err(TableError::Duplicate(at).into());
                    }
                    let place = map_place(&path[..level]).ok_or(TableError::Value(at))?;
                    placed[i] = true;
                    topology.places[i] = place;
                }
                Token::Prop(..) => {}
            }
            Ok::<(), TopologyError>(())
        })?;
        if !map {
            return Err(TopologyError::Absent);
        }
        topology.complete(cpus, &placed)
    }
}

/// A checked PPTT's processor nodes, by their offsets in ascending order.
struct Pptt<'a> {
    t: &'a [u8],
    starts: &'a [u32],
}

impl Pptt<'_> {
    /// A processor node's flags and parent, if one starts at `at`.
    fn node(&self, at: u32) -> Option<(u32, u32)> {
        self.starts.binary_search(&at).ok()?;
        Some((
            u32_at(self.t, at as usize + 4)?,
            u32_at(self.t, at as usize + 8)?,
        ))
    }
}

fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// Root, `/cpus`, `cpu-map`, then [`MAX_DEPTH`] levels below it.
const LEVELS: usize = 3 + MAX_DEPTH;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Other,
    Cpus,
    CpuMap,
    Socket,
    Cluster,
    Core,
    Thread,
}

impl Kind {
    /// The `cpu-map` or a node below it.
    const fn in_map(self) -> bool {
        !matches!(self, Self::Other | Self::Cpus)
    }
}

/// A `cpu-map` node's kind by its name: a known word, then digits.
fn map_kind(name: &[u8]) -> Option<Kind> {
    let words: [(&[u8], Kind); 4] = [
        (b"socket", Kind::Socket),
        (b"cluster", Kind::Cluster),
        (b"core", Kind::Core),
        (b"thread", Kind::Thread),
    ];
    words.into_iter().find_map(|(word, kind)| {
        let digits = name.strip_prefix(word)?;
        (!digits.is_empty() && digits.iter().all(u8::is_ascii_digit)).then_some(kind)
    })
}

/// The place of the core or thread that ends `path`. The package is the
/// `cpu-map`'s own child, at level 3: a socket, which sits only there, or
/// else the outermost cluster or the core itself.
fn map_place(path: &[(u32, Kind, bool)]) -> Option<Place> {
    let leaf = path.len().checked_sub(1)?;
    let core = if path.get(leaf)?.1 == Kind::Thread {
        leaf.checked_sub(1)?
    } else {
        leaf
    };
    let package = 3;
    let cluster = if core == package {
        package
    } else {
        core.checked_sub(1)?
    };
    Some(Place {
        package: path.get(package)?.0,
        cluster: path.get(cluster)?.0,
        core: path.get(core)?.0,
    })
}

/// A token of the structure block, at its offset there.
enum Token<'a> {
    Begin(usize, &'a [u8]),
    Prop(usize, &'a [u8], &'a [u8]),
    End,
}

/// Visit the tree's tokens in order, `FDT_NOP` skipped, up to `FDT_END`.
/// A token that cannot be read or violates FDT nesting/property framing
/// refuses the walk at its offset.
fn walk<'a, E: From<TableError>>(
    tree: &'a [u8],
    mut visit: impl FnMut(Token<'a>) -> Result<(), E>,
) -> Result<(), E> {
    let (blk, strings) = discovery::fdt_blocks(tree).map_err(|_| TableError::Length)?;
    let mut off = 0usize;
    let mut depth = 0usize;
    let mut root_seen = false;
    let mut properties_allowed = false;
    while let Some(token) = read_u32_be(blk, off) {
        let at = off;
        off += 4;
        match token {
            FDT_BEGIN_NODE => {
                if depth == 0 && root_seen {
                    return Err(TableError::Entry(at).into());
                }
                let name = cstr_at(blk, off).ok_or(TableError::Entry(at))?;
                if name.is_empty() != (depth == 0) {
                    return Err(TableError::Entry(at).into());
                }
                let step = (name.len() + 4) & !3;
                let next = off.checked_add(step).ok_or(TableError::Entry(at))?;
                if next > blk.len() {
                    return Err(TableError::Entry(at).into());
                }
                off = next;
                root_seen = true;
                properties_allowed = true;
                depth += 1;
                visit(Token::Begin(at, name))?;
            }
            FDT_END_NODE => {
                depth = depth.checked_sub(1).ok_or(TableError::Entry(at))?;
                properties_allowed = false;
                visit(Token::End)?;
            }
            FDT_PROP => {
                if !properties_allowed {
                    return Err(TableError::Entry(at).into());
                }
                let (Some(len), Some(name_at)) = (read_u32_be(blk, off), read_u32_be(blk, off + 4))
                else {
                    return Err(TableError::Entry(at).into());
                };
                let start = off + 8;
                let value = start
                    .checked_add(len as usize)
                    .and_then(|end| blk.get(start..end))
                    .ok_or(TableError::Entry(at))?;
                let aligned = value
                    .len()
                    .checked_add(3)
                    .map(|n| n & !3)
                    .ok_or(TableError::Entry(at))?;
                let next = start.checked_add(aligned).ok_or(TableError::Entry(at))?;
                if next > blk.len() {
                    return Err(TableError::Entry(at).into());
                }
                let name = cstr_at(strings, name_at as usize).ok_or(TableError::Entry(at))?;
                off = next;
                visit(Token::Prop(at, name, value))?;
            }
            FDT_NOP => {}
            FDT_END => {
                if depth != 0 || !root_seen || off != blk.len() {
                    return Err(TableError::Entry(at).into());
                }
                return Ok(());
            }
            _ => return Err(TableError::Entry(at).into()),
        }
    }
    Err(TableError::Entry(off).into())
}

/// Why NUMA is unknown though the description gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumaError {
    Srat(TableError),
    Slit(TableError),
    /// The device tree's `numa-node-id`, memory or distance map refused,
    /// at this structure-block offset.
    Tree(TableError),
    /// A listed processor no node holds: its packed affinity.
    Unplaced(u32),
    /// A memory range no node holds: its base.
    UnplacedMemory(u64),
    /// A domain in use with no distance to another in use.
    Unmeasured(u32),
    /// More processors listed than are kept.
    OverLimit(usize),
}

impl From<TableError> for NumaError {
    fn from(e: TableError) -> Self {
        Self::Tree(e)
    }
}

/// The NUMA nodes: processors and memory present at boot by domain, and
/// with distances, a row for every domain in use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Numa {
    /// Of each listed processor.
    nodes: [Option<u8>; MAX_CPUS],
    cpus: [u16; MAX_DOMAINS],
    memory: [u64; MAX_DOMAINS],
    /// Bit `d`: domain `d` holds a processor or a memory range.
    held: u64,
    distances: Option<[[u8; MAX_DOMAINS]; MAX_DOMAINS]>,
}

impl Nodes for Numa {
    fn domains(&self) -> impl Iterator<Item = u32> + '_ {
        (0..MAX_DOMAINS as u32).filter(|&d| self.held & (1 << d) != 0)
    }

    fn cpus(&self, domain: u32) -> usize {
        self.cpus
            .get(domain as usize)
            .map_or(0, |&n| usize::from(n))
    }

    fn memory(&self, domain: u32) -> u64 {
        self.memory.get(domain as usize).copied().unwrap_or(0)
    }

    fn distance(&self, from: u32, to: u32) -> Option<u8> {
        self.distances
            .as_ref()?
            .get(from as usize)?
            .get(to as usize)
            .copied()
    }

    fn has_distances(&self) -> bool {
        self.distances.is_some()
    }
}

impl Numa {
    fn new(cpus: &Cpus) -> Result<Self, NumaError> {
        if cpus.listed() > MAX_CPUS {
            return Err(NumaError::OverLimit(cpus.listed()));
        }
        Ok(Self {
            nodes: [None; MAX_CPUS],
            cpus: [0; MAX_DOMAINS],
            memory: [0; MAX_DOMAINS],
            held: 0,
            distances: None,
        })
    }

    /// Hold listed processor `i` in `domain`, which must be below [`MAX_DOMAINS`].
    fn hold_cpu(&mut self, i: usize, domain: u32) {
        if let Some(n) = self.cpus.get_mut(domain as usize)
            && let Some(node) = self.nodes.get_mut(i)
        {
            *n += 1;
            *node = Some(domain as u8);
            self.held |= 1 << domain;
        }
    }

    /// The node of listed processor `i`.
    pub fn node(&self, i: usize) -> Option<u32> {
        self.nodes.get(i).copied().flatten().map(u32::from)
    }

    /// Hold a range in `domain`; hot-pluggable memory adds no bytes.
    fn hold_memory(&mut self, domain: u32, length: u64, hot_pluggable: bool) {
        if let Some(bytes) = self.memory.get_mut(domain as usize) {
            if !hot_pluggable {
                *bytes = bytes.saturating_add(length);
            }
            self.held |= 1 << domain;
        }
    }

    /// The nodes the SRAT gives, each listed processor placed by its UID's
    /// GICC affinity, with the SLIT's distances when there is one.
    pub fn from_srat(
        srat: &Srat,
        slit: Option<&Slit>,
        cpus: &Cpus,
        names: &CpuNames,
    ) -> Result<Self, NumaError> {
        let mut numa = Self::new(cpus)?;
        for (i, &id) in cpus.ids().iter().enumerate() {
            // The SRAT parser bounds every domain by MAX_DOMAINS.
            let domain = names
                .name(i)
                .and_then(|uid| srat.domain_of_uid(uid))
                .ok_or(NumaError::Unplaced(id))?;
            numa.hold_cpu(i, domain);
        }
        for m in srat.memory() {
            numa.hold_memory(m.domain, m.length, m.hot_pluggable);
        }
        if let Some(slit) = slit {
            if let Some(d) = numa.domains().find(|&d| d as usize >= slit.localities()) {
                return Err(NumaError::Unmeasured(d));
            }
            let mut rows = [[0; MAX_DOMAINS]; MAX_DOMAINS];
            for from in numa.domains() {
                for to in numa.domains() {
                    rows[from as usize][to as usize] =
                        slit.distance(from as usize, to as usize).unwrap_or(0);
                }
            }
            numa.distances = Some(rows);
        }
        Ok(numa)
    }

    /// The nodes the device tree gives: `None` when no processor or memory
    /// node has a `numa-node-id` and there is no distance map.
    pub fn from_tree(
        tree: &[u8],
        cpus: &Cpus,
        names: &CpuNames,
    ) -> Result<Option<Self>, NumaError> {
        let mut numa = Self::new(cpus)?;
        let mut ranges = [(0u64, 0u64, None::<u32>); MAX_MEMORY_RANGES];
        let mut count = 0;
        let mut rows = [[0u8; MAX_DOMAINS]; MAX_DOMAINS];
        let mut map = false;
        let mut memory_ids = false;
        let mut node = RootChild::default();
        let mut level = 0usize;
        walk(tree, |token| {
            match token {
                Token::Begin(at, _) => {
                    if level == 1 {
                        node = RootChild {
                            at,
                            ..RootChild::default()
                        };
                    }
                    level += 1;
                }
                Token::Prop(at, name, value) if level == 2 => {
                    let slot = match name {
                        b"device_type" => &mut node.device_type,
                        b"status" => &mut node.status,
                        b"compatible" => &mut node.compatible,
                        b"numa-node-id" => &mut node.id,
                        b"reg" => &mut node.reg,
                        b"distance-matrix" => &mut node.matrix,
                        _ => return Ok(()),
                    };
                    if slot.replace((at, value)).is_some() {
                        return Err(TableError::Duplicate(at));
                    }
                }
                Token::Prop(..) => {}
                Token::End => {
                    level = level.saturating_sub(1);
                    if level != 1 {
                        return Ok(());
                    }
                    if node
                        .status
                        .is_some_and(|(_, s)| s != b"okay\0" && s != b"ok\0")
                    {
                        return Ok(());
                    }
                    if node.device_type.is_some_and(|(_, v)| v == b"memory\0") {
                        let id = match node.id {
                            None => None,
                            Some((at, v)) => Some(
                                read_u32_be(v, 0)
                                    .filter(|_| v.len() == 4)
                                    .ok_or(TableError::Entry(at))?,
                            ),
                        };
                        memory_ids |= id.is_some();
                        let (at, reg) = node.reg.ok_or(TableError::Entry(node.at))?;
                        if reg.is_empty() || !reg.len().is_multiple_of(16) {
                            return Err(TableError::Entry(at));
                        }
                        for (k, pair) in reg.as_chunks::<16>().0.iter().enumerate() {
                            let pair_at = at + 12 + 16 * k;
                            let (base, length) = (
                                read_u64_be(pair, 0).unwrap_or(0),
                                read_u64_be(pair, 8).unwrap_or(0),
                            );
                            let Some(end) = base.checked_add(length).filter(|_| length != 0) else {
                                return Err(TableError::Value(pair_at));
                            };
                            if ranges[..count]
                                .iter()
                                .any(|&(b, l, _)| base < b + l && b < end)
                            {
                                return Err(TableError::Duplicate(pair_at));
                            }
                            *ranges.get_mut(count).ok_or(TableError::Full(pair_at))? =
                                (base, length, id);
                            count += 1;
                        }
                    }
                    if node
                        .compatible
                        .is_some_and(|(_, v)| compatible_contains(v, b"numa-distance-map-v1"))
                    {
                        if map {
                            return Err(TableError::Duplicate(node.at));
                        }
                        map = true;
                        let (at, matrix) = node.matrix.ok_or(TableError::Entry(node.at))?;
                        if matrix.is_empty() || !matrix.len().is_multiple_of(12) {
                            return Err(TableError::Entry(at));
                        }
                        for (k, triple) in matrix.as_chunks::<12>().0.iter().enumerate() {
                            let triple_at = at + 12 + 12 * k;
                            let cell = |i: usize| read_u32_be(triple, 4 * i).unwrap_or(u32::MAX);
                            let (from, to, distance) =
                                (cell(0) as usize, cell(1) as usize, cell(2));
                            let Some(entry) = rows.get_mut(from).and_then(|r| r.get_mut(to)) else {
                                return Err(TableError::Full(triple_at));
                            };
                            let usable = if from == to {
                                distance == 10
                            } else {
                                (10..=255).contains(&distance)
                            };
                            if !usable {
                                return Err(TableError::Value(triple_at));
                            }
                            if *entry != 0 {
                                return Err(TableError::Duplicate(triple_at));
                            }
                            *entry = distance as u8;
                        }
                    }
                }
            }
            Ok(())
        })
        .map_err(NumaError::Tree)?;
        let listed_ids = (0..cpus.ids().len()).any(|i| names.node(i).is_some());
        if !(map || memory_ids || listed_ids) {
            return Ok(None);
        }
        let usable = |d: Option<u32>| d.filter(|&d| (d as usize) < MAX_DOMAINS);
        for (i, &id) in cpus.ids().iter().enumerate() {
            numa.hold_cpu(i, usable(names.node(i)).ok_or(NumaError::Unplaced(id))?);
        }
        for &(base, length, id) in &ranges[..count] {
            numa.hold_memory(
                usable(id).ok_or(NumaError::UnplacedMemory(base))?,
                length,
                false,
            );
        }
        if map {
            for from in numa.domains() {
                if numa
                    .domains()
                    .any(|to| rows[from as usize][to as usize] == 0)
                {
                    return Err(NumaError::Unmeasured(from));
                }
            }
            numa.distances = Some(rows);
        }
        Ok(Some(numa))
    }
}

/// A root child's properties, by the offset of each.
#[derive(Clone, Copy, Default)]
struct RootChild<'a> {
    at: usize,
    device_type: Option<(usize, &'a [u8])>,
    status: Option<(usize, &'a [u8])>,
    compatible: Option<(usize, &'a [u8])>,
    id: Option<(usize, &'a [u8])>,
    reg: Option<(usize, &'a [u8])>,
    matrix: Option<(usize, &'a [u8])>,
}

/// A table discovery noted, read whole and checksummed.
fn table<'a>(
    named: Named,
    read: &impl Fn(u64, usize) -> Option<&'a [u8]>,
) -> Option<Result<&'a [u8], TableError>> {
    let address = match named {
        Named::Absent => return None,
        Named::Repeated => return Some(Err(TableError::Repeated)),
        Named::At(address) => address,
    };
    let whole = || {
        let fetch = |len: usize| {
            address
                .checked_add(len as u64)
                .and_then(|_| read(address, len))
                .filter(|t| t.len() == len)
                .ok_or(TableError::Unreadable(address))
        };
        let header = fetch(PPTT_HEADER)?;
        let len = u32_at(header, 4).ok_or(TableError::Unreadable(address))? as usize;
        if !(PPTT_HEADER..=1 << 20).contains(&len) {
            return Err(TableError::Length);
        }
        let t = fetch(len)?;
        if !discovery::acpi_checksum_valid(t) {
            return Err(TableError::Checksum);
        }
        Ok(t)
    };
    Some(whole())
}

/// The PPTT, SRAT and SLIT discovery noted, each read whole and checksummed
/// (`None` where the XSDT names none). The loader reads them while the
/// firmware's memory map can vouch for each range, then parses them in a
/// frame of its own once that map's buffer is gone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AcpiTables<'a> {
    pub pptt: Option<Result<&'a [u8], TableError>>,
    pub srat: Option<Result<&'a [u8], TableError>>,
    pub slit: Option<Result<&'a [u8], TableError>>,
}

impl<'a> AcpiTables<'a> {
    pub fn read(res: &PlatformResources, read: impl Fn(u64, usize) -> Option<&'a [u8]>) -> Self {
        Self {
            pptt: table(res.pptt, &read),
            srat: table(res.srat, &read),
            slit: table(res.slit, &read),
        }
    }
}

/// The processors as the PPTT that discovery noted places them. This and the
/// nodes are each parsed in a frame of their own, one after the other.
#[inline(never)]
pub fn acpi_places(
    res: &PlatformResources,
    boot: u32,
    pptt: Option<Result<&[u8], TableError>>,
) -> Result<Topology, TopologyError> {
    let t = pptt.ok_or(TopologyError::Absent)??;
    Topology::from_pptt(t, &res.cpus, &res.cpu_names, boot)
}

/// The nodes as the SRAT and SLIT give them, `Ok(None)` without an SRAT. A refused
/// SRAT or SLIT leaves NUMA unknown.
#[inline(never)]
pub fn acpi_numa(
    res: &PlatformResources,
    tables: &AcpiTables<'_>,
) -> Result<Option<Numa>, NumaError> {
    // Parsed in place: a table returned by value would stack a copy in the
    // parser's frame too (`fos-i12zh`).
    let mut srat = acpi::Srat::EMPTY;
    match tables.srat {
        None => return Ok(None),
        Some(t) => t
            .and_then(|t| acpi::parse_srat_into(t, &mut srat))
            .map_err(NumaError::Srat)?,
    }
    let mut slit = acpi::Slit::EMPTY;
    let slit = match tables.slit {
        None => None,
        Some(t) => {
            t.and_then(|t| acpi::parse_slit_into(t, &mut slit))
                .map_err(NumaError::Slit)?;
            Some(&slit)
        }
    };
    Numa::from_srat(&srat, slit, &res.cpus, &res.cpu_names).map(Some)
}

/// The processors as the device tree places them.
#[inline(never)]
pub fn tree_places(
    res: &PlatformResources,
    boot: u32,
    tree: &[u8],
) -> Result<Topology, TopologyError> {
    Topology::from_cpu_map(tree, &res.cpus, &res.cpu_names, boot)
}

/// The nodes as the device tree gives them.
#[inline(never)]
pub fn tree_numa(res: &PlatformResources, tree: &[u8]) -> Result<Option<Numa>, NumaError> {
    Numa::from_tree(tree, &res.cpus, &res.cpu_names)
}

/// The boot log's two `FOS_TOPO:` lines (`FRM.07`): where the processors
/// sit, then the NUMA nodes, in the form x86_64 prints them.
pub fn topology_lines(
    attempt: &str,
    source: Source,
    cpus: &Result<Topology, TopologyError>,
    numa: &Result<Option<Numa>, NumaError>,
) -> Result<[MarkerBuf; 2], fmt::Error> {
    if !is_valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let mut lines = [MarkerBuf::new(), MarkerBuf::new()];
    let [cpu_out, numa_out] = &mut lines;
    write!(
        cpu_out,
        "FOS_TOPO:cpus arch=aarch64 attempt={attempt} source={} ",
        source.as_str()
    )?;
    write!(numa_out, "FOS_TOPO:numa arch=aarch64 attempt={attempt} ")?;
    match cpus {
        Ok(t) => writeln!(
            cpu_out,
            "cpus={} packages={} clusters={} cores={} boot={:#x} tiers=unread ok",
            t.cpus(),
            t.packages(),
            t.clusters(),
            t.cores(),
            t.boot(),
        )?,
        Err(TopologyError::Absent) => writeln!(cpu_out, "reason=absent fail")?,
        Err(TopologyError::Table(e)) => match e.offset() {
            Some(at) => writeln!(cpu_out, "reason={} offset={at:#x} fail", e.reason())?,
            None => writeln!(cpu_out, "reason={} fail", e.reason())?,
        },
        Err(TopologyError::Unplaced(id)) => writeln!(cpu_out, "reason=unplaced cpu={id:#x} fail")?,
        Err(TopologyError::BootUnlisted(id)) => {
            writeln!(cpu_out, "reason=boot_unlisted cpu={id:#x} fail")?;
        }
        Err(TopologyError::OverLimit(n)) => writeln!(cpu_out, "reason=over_limit listed={n} fail")?,
    }
    let (none, unplaced, short) = match source {
        Source::Pptt => ("srat", "srat_unplaced", "slit_short"),
        Source::CpuMap => ("numa-node-id", "dt_unplaced", "dt_short"),
    };
    match numa {
        Ok(None) => writeln!(numa_out, "nodes=1 {none}=none ok")?,
        Ok(Some(n)) => nodes_line(numa_out, n)?,
        Err(NumaError::Srat(e)) => refusal(numa_out, "srat", *e)?,
        Err(NumaError::Slit(e)) => refusal(numa_out, "slit", *e)?,
        Err(NumaError::Tree(e)) => refusal(numa_out, "dt", *e)?,
        Err(NumaError::Unplaced(id)) => writeln!(numa_out, "reason={unplaced} cpu={id:#x} fail")?,
        Err(NumaError::UnplacedMemory(base)) => {
            writeln!(numa_out, "reason=dt_unplaced memory={base:#x} fail")?;
        }
        Err(NumaError::Unmeasured(d)) => writeln!(numa_out, "reason={short} domain={d} fail")?,
        Err(NumaError::OverLimit(n)) => writeln!(numa_out, "reason=over_limit listed={n} fail")?,
    }
    Ok(lines)
}
