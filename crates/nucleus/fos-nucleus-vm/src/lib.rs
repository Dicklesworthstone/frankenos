//! `NUC.05` Nucleus virtual memory (`fos-ovzy`, `fos-i2be`, `fos-r0w8`,
//! `fos-5z37`, `fos-bjud`, `fos-urkl`, `fos-molk`, `fos-71g2`, `docs/spec/vm.md`):
//! address spaces as trees of areas, mappings linked on both their owning
//! region's list and their backing object's reverse index, anonymous/physical/
//! sealed memory objects, 4 KiB and 16 KiB sparse page-table companions,
//! per-root-slot lock-ordered multi-root operations (zero whole-space lock),
//! generation-validated reverse walks, separate execute publication, safe
//! pinned/unpinned cloning, and the `FrameEpoch` COW freeze protocol.
//!
//! [`Vm`] is the sequential model. [`shared::VmCore`] is what several CPUs run at
//! the same time (`fos-i2be`), and [`Vm`] judges it.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
//! crates, fallible allocation through `AllocBudget`. Every operation checks
//! everything before it changes anything, so a refusal leaves the model as it
//! was. The census oracles recompute every balance from raw records and share
//! no counter with the operations they check.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

mod clone;
mod cow;
mod exec_pub;
mod fault;
mod locking;
mod reverse;
pub mod shared;
mod table;

pub use cow::{ActiveWritableTlb, FrameEpoch, FrameMeta};
pub use exec_pub::ExecPubState;
pub use locking::{LockKind, LockOracle, LockSnapshot, LockViolation, MAX_RECORDED_LOCKS};
pub use reverse::{ReverseAction, ReverseEntry, ReverseStepOutcome, ReverseWalk};
pub use table::{LEVELS, slot_span, slot_span_for};

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{CollectionError, FallibleMap, FallibleVec};
pub use fos_nucleus_object::{RegionId, Rights};

pub const PAGE: u64 = fos_frame_sync::PAGE_SIZE_4K;
pub const PAGE_16K: u64 = fos_frame_sync::PAGE_SIZE_16K;
/// The canonical lower half on both ISAs, minus the null guard page.
pub const USER_START: u64 = fos_frame_sync::PAGE_SIZE_4K;
pub const USER_END: u64 = 1 << 47;

/// Record charges, paid by the address space's home region (areas) and by the
/// owning region (mappings).
pub const AREA_BYTES: u64 = 64;
pub const MAPPING_BYTES: u64 = 32;

/// G1 limits, refused with [`VmError::Limit`].
pub const MAX_AREAS: usize = 64;
pub const MAX_SPACE_MAPPINGS: usize = 256;
pub const MAX_REGION_MAPPINGS: usize = 4096;

pub type CpuId = u16;

/// Architectural translation granule (`Plan §6.5, §6.6`, `fos-71g2`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Granule {
    /// 4 KiB pages, 4 levels, 512 slots per table (9 bits/level, L4 slot = 512 GiB).
    #[default]
    K4,
    /// 16 KiB pages, 3 levels, 2048 slots per table (11 bits/level, L3 slot = 64 GiB).
    K16,
}

impl Granule {
    pub const fn page_size(self) -> u64 {
        match self {
            Self::K4 => PAGE,
            Self::K16 => PAGE_16K,
        }
    }

    pub const fn levels(self) -> u8 {
        match self {
            Self::K4 => 4,
            Self::K16 => 3,
        }
    }

    pub const fn fanout(self) -> usize {
        match self {
            Self::K4 => 512,
            Self::K16 => 2048,
        }
    }

    pub const fn bits_per_level(self) -> u64 {
        match self {
            Self::K4 => 9,
            Self::K16 => 11,
        }
    }
}

/// Area rights (Appendix A.4). `CODEGEN` is outside this increment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AreaRights(u8);

impl AreaRights {
    pub const NONE: Self = Self(0);
    pub const MAP: Self = Self(1);
    pub const UNMAP: Self = Self(1 << 1);
    pub const PROTECT: Self = Self(1 << 2);
    pub const SUBDIVIDE: Self = Self(1 << 3);
    pub const ALL: Self = Self(0b1111);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        self.0 & required.0 == required.0
    }
}

/// Frame's permission type (§6.2): there is no writable-and-executable value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm {
    None,
    R,
    RW,
    RX,
}

impl Perm {
    pub const fn writable(self) -> bool {
        matches!(self, Self::RW)
    }

    pub const fn executable(self) -> bool {
        matches!(self, Self::RX)
    }

    /// The handle rights a mapping with this permission needs.
    pub const fn needs(self) -> Rights {
        match self {
            Self::None => Rights::NONE,
            Self::R => Rights::MAP_READ,
            Self::RW => Rights::MAP_READ.union(Rights::MAP_WRITE),
            Self::RX => Rights::MAP_READ.union(Rights::EXECUTE),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectKind {
    Anonymous,
    Physical,
    Sealed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sharing {
    Private,
    Shared,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmError {
    Rights,
    Range,
    Overlap,
    Rule,
    Limit,
    NoMemory,
    Stale,
    /// The region still homes a live address space or memory object, or a
    /// pinned/freezing frame has active external writers or pending shootdowns.
    Busy,
}

impl From<CollectionError> for VmError {
    fn from(_: CollectionError) -> Self {
        Self::NoMemory
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SpaceId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AreaId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectId(pub usize);
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MappingId(pub usize);
/// The frame behind an object page. `Model` frames are committed anonymous
/// pages, numbered by the model and never reused. `Physical` frames are pinned
/// backing at that physical address (`vmo_pin`), which Frame installs as is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FrameId {
    Model(usize),
    Physical(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// What the faulting thread observes (§9.4, §9.6). Graft turns an event into the
/// Linux signal or waits for instruction publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultEvent {
    NoMapping,
    Permission,
    /// The PTE grants `RX`, but this CPU's instruction stream is not yet
    /// synchronized to `required_gen` (`fos-bjud`).
    ExecNotPublished {
        required_gen: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved {
    Mapped {
        frame: FrameId,
        committed: bool,
    },
    /// A competing write fault observed `FrameEpoch::Freezing` and parked
    /// cancellably until the writer shootdown completes (`fos-molk`).
    Parked {
        frame: FrameId,
        freeze_gen: u64,
    },
    Event(FaultEvent),
}

/// An installed base-page translation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Translation {
    pub frame: FrameId,
    pub perm: Perm,
}

/// A memory-object handle as the caller holds it: the object and its rights.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectHandle {
    pub object: ObjectId,
    pub rights: Rights,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Area {
    pub space: SpaceId,
    pub parent: Option<AreaId>,
    pub start: u64,
    pub end: u64,
    pub rights: AreaRights,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Object {
    pub kind: ObjectKind,
    pub pages: u64,
    pub page_size: u64,
    pub no_dump: bool,
    pub home: RegionId,
    /// The physical address of page 0 when the backing is pinned (`vmo_pin`).
    pub base: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub space: SpaceId,
    pub area: AreaId,
    pub start: u64,
    pub end: u64,
    pub object: ObjectId,
    pub offset: u64,
    pub perm: Perm,
    /// The handle rights at map time. `vm_protect` never exceeds them.
    pub ceiling: Rights,
    pub sharing: Sharing,
    pub region: RegionId,
    /// Monotonic generation assigned at creation/move/split for execute-publication invalidation (`fos-5z37`).
    pub generation: u64,
    /// Stable pre-split origin generation assigned at creation so middle-split `vm_unmap`,
    /// `vm_protect`, and `vm_move` preserve reverse-walk coverage of surviving pieces.
    pub origin_gen: u64,
    /// True once relocated by `vm_move`, so an in-flight reverse walk still finds this
    /// mapping (and any later split piece) at its new address.
    pub moved: bool,
    /// When set, `as_clone` replaces this mapping with a fresh zero-filled object (`fos-urkl`).
    pub wipe_on_clone: bool,
}

/// Everything `vm_map` needs besides the area and the handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MapRequest {
    pub start: u64,
    pub len: u64,
    pub offset: u64,
    pub perm: Perm,
    pub sharing: Sharing,
    pub region: RegionId,
}

#[derive(Clone, Copy, Debug)]
struct Space {
    home: RegionId,
    root: AreaId,
    /// The root page table (level 4 for 4 KiB, level 3 for 16 KiB).
    table: usize,
    granule: Granule,
    areas: usize,
    mappings: usize,
}

#[derive(Debug)]
struct Region {
    limit: u64,
    charged: u64,
    list: FallibleVec<MappingId>,
}

/// Seeded model faults for negative controls (`docs/spec/vm.md`, lab
/// scenarios). Each must make an independent check fail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seed {
    SkipSubset,
    AcceptOverlap,
    ProtectAllowsRx,
    ForgetUnlink,
    /// Leave a removed mapping on its object's reverse list, but not on its region's list.
    ForgetReverseUnlink,
    /// Do not count a removed mapping down in its address space.
    ForgetMappingCount,
    KeepTranslations,
    SkipTableClear,
    AcceptPinnedOverlap,
    /// `fos-r0w8`: fail to roll back the first root slot when the last slot fails preallocation.
    PartialMultiRootCommit,
    /// `fos-5z37`: hold `ObjectReverse` while acquiring `RootSlot` during reverse walks.
    ReverseWalkLockInversion,
    /// `fos-5z37`: match reverse-walk targets by address without revalidating mapping generation.
    SkipReverseGenerationCheck,
    /// `fos-bjud`: allow `Access::Execute` on a CPU without matching instruction-sync generation.
    SkipExecSyncCheck,
    /// `fos-urkl`: permit cloning a pinned private frame while external writers are active.
    AllowUnstabilizedPinnedClone,
    /// `fos-urkl`: redirect the parent away from its pinned frame during `vmo_clone`.
    RedirectParentPinnedFrame,
    /// `fos-molk`: skip the COW freeze fence and copy before delayed writer shootdown ACKs.
    SkipFreezeFence,
}

/// The first discrepancy an oracle finds, in a fixed order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CensusFault {
    Shape(AreaId),
    MappingShape(MappingId),
    UnsealedExecutable(MappingId),
    WritableSealed(MappingId),
    WritableExecutable {
        object: ObjectId,
        page: u64,
    },
    RegionList(MappingId),
    RegionEntry(RegionId),
    Budget(RegionId),
    Count(SpaceId),
    StaleTranslation {
        space: SpaceId,
        page: u64,
    },
    Table(usize),
    Coverage(MappingId),
    /// Two live objects pin the same physical frame.
    PinnedAlias(ObjectId, ObjectId),
    /// Object reverse-mapping index disagrees with live mappings (`fos-5z37`, `fos-r0w8`).
    ReverseIndex(ObjectId),
    /// Lock hierarchy or ascending slot order violated (`fos-5z37`, `fos-r0w8`).
    LockOrder(LockViolation),
    /// Stale or unsafe per-CPU execute-publication proof (`fos-bjud`).
    ExecPublication {
        cpu: CpuId,
        space: SpaceId,
        page: u64,
    },
    /// Frame freeze / pin / writable-TLB invariant violated (`fos-molk`, `fos-urkl`).
    FrameState(FrameId),
}

#[derive(Debug, Default)]
pub struct Vm {
    spaces: FallibleVec<Option<Space>>,
    areas: FallibleVec<Option<Area>>,
    objects: FallibleVec<Option<Object>>,
    mappings: FallibleVec<Option<Mapping>>,
    regions: FallibleVec<Option<Region>>,
    tables: FallibleVec<Option<table::Table>>,
    /// Per-object reverse mapping lists (`fos-5z37`, `fos-r0w8`).
    object_reverse: FallibleVec<Option<FallibleVec<ReverseEntry>>>,
    /// (object, object page) to its committed frame.
    committed: FallibleMap<(usize, u64), FrameId>,
    /// Per-frame metadata (payer, content tag, pins, external writers, FrameEpoch).
    frames: FallibleMap<FrameId, FrameMeta>,
    /// (space, page address) to its installed translation.
    translations: FallibleMap<(usize, u64), Translation>,
    /// Active multi-CPU writable TLB entries for COW shootdown tracking (`fos-molk`).
    active_writable_tlbs: FallibleVec<ActiveWritableTlb>,
    /// Independent mapping & execute-publication generations per `(space, page)` (`fos-bjud`).
    exec_pub: FallibleMap<(usize, u64), ExecPubState>,
    /// Per-CPU synchronized execute generation for `(cpu, space, page)` (`fos-bjud`).
    cpu_exec_sync: FallibleMap<(CpuId, usize, u64), u64>,
    /// Currently parked CPUs excluded from execute publication until re-entry (`fos-bjud`).
    parked_cpus: FallibleMap<CpuId, bool>,
    locks: LockOracle,
    next_frame: usize,
    next_mapping_gen: u64,
    next_exec_gen: u64,
    seed: Option<Seed>,
}

const fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// A nonempty page-aligned `[start, start + len)` inside `[lo, hi)`.
fn span_with_page(
    start: u64,
    len: u64,
    lo: u64,
    hi: u64,
    page_size: u64,
) -> Result<(u64, u64), VmError> {
    let end = start.checked_add(len).ok_or(VmError::Range)?;
    if len == 0
        || !start.is_multiple_of(page_size)
        || !len.is_multiple_of(page_size)
        || start < lo
        || end > hi
    {
        return Err(VmError::Range);
    }
    Ok((start, end))
}

impl Vm {
    pub fn new() -> Self {
        Self::default()
    }

    /// Install one seeded fault. Only negative controls call this.
    pub fn seed(&mut self, seed: Seed) {
        self.seed = Some(seed);
    }

    /// Clear any active seeded fault.
    pub fn clear_seed(&mut self) {
        self.seed = None;
    }

    fn seeded(&self, seed: Seed) -> bool {
        self.seed == Some(seed)
    }

    /// Locks acquired by the most recent VM operation (for the lock-set oracle).
    pub fn last_lock_set(&self) -> ([Option<LockKind>; MAX_RECORDED_LOCKS], usize) {
        (self.locks.last_op_locks(), self.locks.last_op_len())
    }

    pub fn last_lock_snapshot(&self) -> LockSnapshot {
        self.locks.last_op_snapshot()
    }

    pub fn lock_violation(&self) -> Option<LockViolation> {
        self.locks.violation()
    }

    pub fn space_granule(&self, id: SpaceId) -> Option<Granule> {
        self.space(id).ok().map(|s| s.granule)
    }

    pub fn committed_frame(&self, object: ObjectId, page_idx: u64) -> Option<FrameId> {
        self.committed.get(&(object.0, page_idx)).copied()
    }

    pub fn region_open(
        &mut self,
        limit: u64,
        alloc: &mut AllocBudget,
    ) -> Result<RegionId, VmError> {
        let id = self.regions.len();
        let region = Region {
            limit,
            charged: 0,
            list: FallibleVec::default(),
        };
        self.regions.try_push(Some(region), alloc)?;
        Ok(id)
    }

    fn region(&self, id: RegionId) -> Result<&Region, VmError> {
        self.regions
            .get(id)
            .and_then(Option::as_ref)
            .ok_or(VmError::Stale)
    }

    fn region_mut(&mut self, id: RegionId) -> Result<&mut Region, VmError> {
        self.regions
            .get_mut(id)
            .and_then(Option::as_mut)
            .ok_or(VmError::Stale)
    }

    pub fn region_charged(&self, id: RegionId) -> Option<u64> {
        self.region(id).ok().map(|r| r.charged)
    }

    pub fn region_mappings(&self, id: RegionId) -> Option<&[MappingId]> {
        self.region(id).ok().map(|r| r.list.as_slice())
    }

    pub(crate) fn afford(&self, id: RegionId, bytes: u64) -> Result<(), VmError> {
        let region = self.region(id)?;
        match region.charged.checked_add(bytes) {
            Some(total) if total <= region.limit => Ok(()),
            _ => Err(VmError::NoMemory),
        }
    }

    pub(crate) fn charge(&mut self, id: RegionId, bytes: u64) {
        if let Ok(region) = self.region_mut(id) {
            region.charged += bytes;
        }
    }

    pub(crate) fn refund(&mut self, id: RegionId, bytes: u64) {
        if let Ok(region) = self.region_mut(id) {
            region.charged -= bytes;
        }
    }

    fn space(&self, id: SpaceId) -> Result<&Space, VmError> {
        self.spaces
            .get(id.0)
            .and_then(Option::as_ref)
            .ok_or(VmError::Stale)
    }

    fn space_mut(&mut self, id: SpaceId) -> Result<&mut Space, VmError> {
        self.spaces
            .get_mut(id.0)
            .and_then(Option::as_mut)
            .ok_or(VmError::Stale)
    }

    pub fn area(&self, id: AreaId) -> Option<&Area> {
        self.areas.get(id.0).and_then(Option::as_ref)
    }

    pub fn object(&self, id: ObjectId) -> Option<&Object> {
        self.objects.get(id.0).and_then(Option::as_ref)
    }

    pub fn mapping(&self, id: MappingId) -> Option<&Mapping> {
        self.mappings.get(id.0).and_then(Option::as_ref)
    }

    /// Every live mapping in id order.
    pub fn mappings(&self) -> impl Iterator<Item = (MappingId, &Mapping)> {
        self.mappings
            .as_slice()
            .iter()
            .enumerate()
            .filter_map(|(i, m)| m.as_ref().map(|m| (MappingId(i), m)))
    }

    /// Every live area in id order.
    pub fn areas(&self) -> impl Iterator<Item = (AreaId, &Area)> {
        self.areas
            .as_slice()
            .iter()
            .enumerate()
            .filter_map(|(i, a)| a.as_ref().map(|a| (AreaId(i), a)))
    }

    /// Is any child area or mapping directly under `area` inside `range`?
    fn occupied(&self, area: AreaId, range: (u64, u64)) -> bool {
        self.occupied_excluding(area, range, None)
    }

    fn occupied_excluding(
        &self,
        area: AreaId,
        range: (u64, u64),
        exclude: Option<MappingId>,
    ) -> bool {
        self.areas()
            .any(|(_, a)| a.parent == Some(area) && overlaps((a.start, a.end), range))
            || self.mappings().any(|(id, m)| {
                Some(id) != exclude && m.area == area && overlaps((m.start, m.end), range)
            })
    }

    /// Create a 4 KiB-granule address space over `[start, end)` whose root area
    /// holds every right. The home region pays for every area record and page table.
    pub fn space_create(
        &mut self,
        home: RegionId,
        start: u64,
        end: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(SpaceId, AreaId), VmError> {
        self.space_create_with_granule(home, start, end, Granule::K4, alloc)
    }

    /// Create an address space with an explicit translation granule (`Granule::K4`
    /// or `Granule::K16`, `fos-71g2`).
    pub fn space_create_with_granule(
        &mut self,
        home: RegionId,
        start: u64,
        end: u64,
        granule: Granule,
        alloc: &mut AllocBudget,
    ) -> Result<(SpaceId, AreaId), VmError> {
        let page_size = granule.page_size();
        let (start, end) = span_with_page(
            start,
            end.wrapping_sub(start),
            USER_START.max(page_size),
            USER_END,
            page_size,
        )?;
        self.afford(home, AREA_BYTES + page_size)?;
        let space = SpaceId(self.spaces.len());
        let root = AreaId(self.areas.len());
        self.areas.try_push(
            Some(Area {
                space,
                parent: None,
                start,
                end,
                rights: AreaRights::ALL,
            }),
            alloc,
        )?;
        let table = match self.new_table(space, granule, granule.levels(), 0, None, home, alloc) {
            Ok(table) => table,
            Err(e) => {
                self.areas.pop();
                return Err(e);
            }
        };
        let record = Space {
            home,
            root,
            table,
            granule,
            areas: 1,
            mappings: 0,
        };
        if let Err(e) = self.spaces.try_push(Some(record), alloc) {
            self.areas.pop();
            self.free(table);
            return Err(e.into());
        }
        self.charge(home, AREA_BYTES);
        Ok((space, root))
    }

    /// `area_create`: needs `SUBDIVIDE`, and the child's rights are a subset
    /// of the parent's.
    pub fn area_create(
        &mut self,
        parent: AreaId,
        start: u64,
        len: u64,
        rights: AreaRights,
        alloc: &mut AllocBudget,
    ) -> Result<AreaId, VmError> {
        let p = *self.area(parent).ok_or(VmError::Stale)?;
        if !p.rights.contains(AreaRights::SUBDIVIDE)
            || (!p.rights.contains(rights) && !self.seeded(Seed::SkipSubset))
        {
            return Err(VmError::Rights);
        }
        let space = *self.space(p.space)?;
        let range = span_with_page(start, len, p.start, p.end, space.granule.page_size())?;
        if self.occupied(parent, range) {
            return Err(VmError::Overlap);
        }
        if space.areas >= MAX_AREAS {
            return Err(VmError::Limit);
        }
        self.afford(space.home, AREA_BYTES)?;
        let id = AreaId(self.areas.len());
        self.areas.try_push(
            Some(Area {
                space: p.space,
                parent: Some(parent),
                start: range.0,
                end: range.1,
                rights,
            }),
            alloc,
        )?;
        self.charge(space.home, AREA_BYTES);
        self.space_mut(p.space)?.areas += 1;
        Ok(id)
    }

    /// Is `area` `ancestor` or beneath it?
    fn within(&self, mut area: AreaId, ancestor: AreaId) -> bool {
        loop {
            if area == ancestor {
                return true;
            }
            match self.area(area).and_then(|a| a.parent) {
                Some(up) => area = up,
                None => return false,
            }
        }
    }

    /// Remove one mapping, its region link, its object reverse-index entry, and
    /// its charge. Never allocates.
    pub(crate) fn drop_mapping(&mut self, id: MappingId) {
        let Some(m) = self.mappings.get_mut(id.0).and_then(Option::take) else {
            return;
        };
        self.invalidate(m.space, m.start, m.end);
        if !self.seeded(Seed::SkipTableClear)
            && let Ok(space) = self.space(m.space)
        {
            let table = space.table;
            self.assign(table, m.start, m.end, None);
        }
        self.unlist(id, &m);
    }

    /// Take out one mapping whatever its area allows. A region or a space that ends step by step
    /// ends its mappings with this.
    pub fn mapping_end(&mut self, id: MappingId) -> Result<(), VmError> {
        self.mapping(id).ok_or(VmError::Stale)?;
        self.drop_mapping(id);
        Ok(())
    }

    /// Take a mapping whose record is gone out of the lists and counts. Never allocates.
    fn unlist(&mut self, id: MappingId, m: &Mapping) {
        if !self.seeded(Seed::ForgetUnlink) {
            if let Ok(region) = self.region_mut(m.region)
                && let Some(at) = region.list.as_slice().iter().position(|&x| x == id)
            {
                let _removed = region
                    .list
                    .try_swap_remove(at)
                    .expect("region mapping index returned by position() is in bounds");
            }
            if !self.seeded(Seed::ForgetReverseUnlink) {
                self.reverse_remove(m.object, id);
            }
        }
        self.refund(m.region, MAPPING_BYTES);
        if !self.seeded(Seed::ForgetMappingCount)
            && let Ok(space) = self.space_mut(m.space)
        {
            space.mappings -= 1;
        }
    }

    /// Remove `top` and everything beneath it in one step, without allocating.
    fn drop_subtree(&mut self, top: AreaId) {
        for i in 0..self.mappings.len() {
            let inside = self
                .mapping(MappingId(i))
                .is_some_and(|m| self.within(m.area, top));
            if inside {
                self.drop_mapping(MappingId(i));
            }
        }
        for k in (0..self.areas.len()).rev() {
            let id = AreaId(k);
            if self.area(id).is_none() || !self.within(id, top) {
                continue;
            }
            let Some(area) = self.areas.get_mut(k).and_then(Option::take) else {
                continue;
            };
            if let Ok(space) = self.space_mut(area.space) {
                space.areas -= 1;
                let home = space.home;
                self.refund(home, AREA_BYTES);
            }
        }
    }

    /// `area_destroy`: needs `UNMAP` on the parent that holds `child`.
    pub fn area_destroy(&mut self, parent: AreaId, child: AreaId) -> Result<(), VmError> {
        let p = *self.area(parent).ok_or(VmError::Stale)?;
        let c = *self.area(child).ok_or(VmError::Stale)?;
        if c.parent != Some(parent) {
            return Err(VmError::Stale);
        }
        if !p.rights.contains(AreaRights::UNMAP) {
            return Err(VmError::Rights);
        }
        self.drop_subtree(child);
        Ok(())
    }

    /// Destroy the address space: its root area and everything beneath it.
    pub fn space_destroy(&mut self, id: SpaceId) -> Result<(), VmError> {
        let Space { root, table, .. } = *self.space(id)?;
        self.drop_subtree(root);
        self.free(table);
        if let Some(slot) = self.spaces.get_mut(id.0) {
            *slot = None;
        }
        Ok(())
    }

    /// Cleanup helper for rolling back newly created objects on failed `as_clone`.
    /// An object loses the frame of this page. The last one that has the frame frees it.
    fn drop_page(&mut self, key: (usize, u64), frame: FrameId) {
        self.committed.remove(&key);
        let still_shared = self.committed.as_slice().iter().any(|(_, f)| *f == frame);
        if !still_shared
            && self
                .frames
                .get(&frame)
                .is_some_and(|meta| meta.pin_count == 0)
            && let Some(meta) = self.frames.remove(&frame)
            && let Some(payer) = meta.payer
        {
            self.refund(payer, meta.page_size);
        }
    }

    pub(crate) fn destroy_unmapped_object(&mut self, oid: ObjectId) {
        if let Some(o) = self.object(oid).copied()
            && let Some(base) = o.base
            && let Some(end) = o
                .pages
                .checked_mul(o.page_size)
                .and_then(|bytes| base.checked_add(bytes))
        {
            while let Some(&(fid, _)) = self.frames.as_slice().iter().find(|(fid, meta)| {
                matches!(*fid, FrameId::Physical(addr) if base <= addr && addr < end)
                    && meta.pin_count == 0
            }) {
                self.frames.remove(&fid);
            }
        }
        while let Some(&(key, frame)) = self
            .committed
            .as_slice()
            .iter()
            .find(|((o, _), _)| *o == oid.0)
        {
            self.drop_page(key, frame);
        }
        if let Some(slot) = self.object_reverse.get_mut(oid.0) {
            *slot = None;
        }
        if let Some(slot) = self.objects.get_mut(oid.0) {
            *slot = None;
        }
    }

    /// Destroy an object that nothing maps, with its pages. `Busy` while a
    /// mapping needs it or somebody outside holds one of its pages.
    pub fn vmo_destroy(&mut self, object: ObjectId) -> Result<(), VmError> {
        let o = *self.object(object).ok_or(VmError::Stale)?;
        let mapped = self.mappings().any(|(_, m)| m.object == object);
        let pinned_phys = o.base.is_some_and(|base| {
            let end = o
                .pages
                .checked_mul(o.page_size)
                .and_then(|bytes| base.checked_add(bytes))
                .unwrap_or(u64::MAX);
            self.frames.as_slice().iter().any(|(fid, meta)| {
                matches!(*fid, FrameId::Physical(addr) if base <= addr && addr < end)
                    && meta.pin_count != 0
            })
        });
        let pages = self.committed.as_slice().iter();
        let mut frames = pages.filter(|((o, _), _)| *o == object.0);
        let pinned = |frame| {
            self.frames
                .get(frame)
                .is_some_and(|meta| meta.pin_count != 0)
        };
        if mapped || pinned_phys || frames.any(|(_, frame)| pinned(frame)) {
            return Err(VmError::Busy);
        }
        self.destroy_unmapped_object(object);
        Ok(())
    }

    /// `vmo_create`: a 4 KiB-granule anonymous or physical object. Sealed
    /// objects come only from [`Vm::vmo_seal`].
    pub fn vmo_create(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        no_dump: bool,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.vmo_create_granule(home, pages, kind, no_dump, Granule::K4, alloc)
    }

    /// Create an anonymous or physical object with an explicit translation granule.
    pub fn vmo_create_granule(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        no_dump: bool,
        granule: Granule,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.region(home)?;
        let page_size = granule.page_size();
        if pages == 0 || pages.checked_mul(page_size).is_none() {
            return Err(VmError::Range);
        }
        let rights = match kind {
            ObjectKind::Anonymous => Rights::READ
                .union(Rights::WRITE)
                .union(Rights::MAP_READ)
                .union(Rights::MAP_WRITE),
            ObjectKind::Physical => Rights::MAP_READ.union(Rights::MAP_WRITE),
            ObjectKind::Sealed => return Err(VmError::Rule),
        };
        let object = ObjectId(self.objects.len());
        self.objects.try_push(
            Some(Object {
                kind,
                pages,
                page_size,
                no_dump,
                home,
                base: None,
            }),
            alloc,
        )?;
        if let Err(e) = self.reverse_init_object(alloc) {
            self.objects.pop();
            return Err(e);
        }
        Ok(ObjectHandle { object, rights })
    }

    /// `vmo_pin`: a 4 KiB-granule object over `pages` frames that already exist
    /// at the physical address `base`.
    pub fn vmo_pin(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        base: u64,
        admitted: bool,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.vmo_pin_granule(home, pages, kind, base, admitted, Granule::K4, alloc)
    }

    /// `vmo_pin_granule`: pinned backing with an explicit granule.
    #[allow(clippy::too_many_arguments)]
    pub fn vmo_pin_granule(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        base: u64,
        admitted: bool,
        granule: Granule,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.region(home)?;
        let page_size = granule.page_size();
        let end = pages
            .checked_mul(page_size)
            .and_then(|size| base.checked_add(size));
        let Some(end) = end.filter(|_| pages != 0 && base.is_multiple_of(page_size)) else {
            return Err(VmError::Range);
        };
        let rights = match kind {
            ObjectKind::Anonymous => return Err(VmError::Rule),
            ObjectKind::Physical => Rights::MAP_READ.union(Rights::MAP_WRITE),
            ObjectKind::Sealed if admitted => {
                Rights::READ.union(Rights::MAP_READ).union(Rights::EXECUTE)
            }
            ObjectKind::Sealed => Rights::READ.union(Rights::MAP_READ),
        };
        let overlaps = self.objects.as_slice().iter().flatten().any(|o| {
            o.base
                .is_some_and(|b| b < end && base < b + o.pages * o.page_size)
        });
        if overlaps && !self.seeded(Seed::AcceptPinnedOverlap) {
            return Err(VmError::Overlap);
        }
        let object = ObjectId(self.objects.len());
        self.objects.try_push(
            Some(Object {
                kind,
                pages,
                page_size,
                no_dump: false,
                home,
                base: Some(base),
            }),
            alloc,
        )?;
        if let Err(e) = self.reverse_init_object(alloc) {
            self.objects.pop();
            return Err(e);
        }
        Ok(ObjectHandle { object, rights })
    }

    /// `vmo_seal`: a new immutable object. Only a caller that has admitted the
    /// contents as executable (§22.9) receives `EXECUTE`. `NO_DUMP` carries over.
    /// Refuses with `VmError::Busy` if any committed page is pinned (`Plan §9.3`).
    pub fn vmo_seal(
        &mut self,
        source: ObjectHandle,
        admitted: bool,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        let o = *self.object(source.object).ok_or(VmError::Stale)?;
        if !source.rights.contains(Rights::READ) {
            return Err(VmError::Rights);
        }
        // A pinned source would leave two objects on the same frames.
        if o.kind == ObjectKind::Physical || o.base.is_some() {
            return Err(VmError::Rule);
        }
        // Plan §9.3 rule 4: reject sealing while active DMA / registered pins hold frames
        // or a COW freeze still has unacknowledged remote writable TLB entries.
        for &((oid, _), frame) in self.committed.as_slice() {
            if oid == source.object.0
                && self.frames.get(&frame).is_some_and(|m| {
                    m.pin_count > 0 || m.external_writers > 0 || m.epoch.is_freezing()
                })
            {
                return Err(VmError::Busy);
            }
        }
        let object = ObjectId(self.objects.len());
        self.objects.try_push(
            Some(Object {
                kind: ObjectKind::Sealed,
                ..o
            }),
            alloc,
        )?;
        if let Err(e) = self.reverse_init_object(alloc) {
            self.objects.pop();
            return Err(e);
        }
        let rights = Rights::READ.union(Rights::MAP_READ);
        let rights = if admitted {
            rights.union(Rights::EXECUTE)
        } else {
            rights
        };
        Ok(ObjectHandle { object, rights })
    }

    /// The mapping rules (§9.3 rules 1, 2 and 4): only sealed objects execute,
    /// and sealed objects are never writable.
    fn rule(kind: ObjectKind, perm: Perm) -> Result<(), VmError> {
        let sealed = kind == ObjectKind::Sealed;
        if (perm.executable() && !sealed) || (perm.writable() && sealed) {
            return Err(VmError::Rule);
        }
        Ok(())
    }

    /// `vm_map` at a fixed address. Every check, root-slot lock acquisition (in
    /// ascending order), page-table boundary preallocation, region-list and
    /// reverse-index insertion, and budget charge precede publication.
    pub fn vm_map(
        &mut self,
        area: AreaId,
        handle: ObjectHandle,
        req: MapRequest,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        self.vm_map_inner(area, handle, req, (false, None), alloc)
    }

    /// `vm_map` with `WIPE_ON_CLONE` enabled (`Plan §7.8, §9.4`, `fos-urkl`).
    pub fn vm_map_wipe_on_clone(
        &mut self,
        area: AreaId,
        handle: ObjectHandle,
        req: MapRequest,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        self.vm_map_inner(area, handle, req, (true, None), alloc)
    }

    /// `vm_map` for a copy of the mapping `of` in another space. Parts of one map stay parts of
    /// one there, so they can become one mapping again.
    pub fn vm_map_copy(
        &mut self,
        area: AreaId,
        handle: ObjectHandle,
        req: MapRequest,
        of: &Mapping,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        let kept = (of.wipe_on_clone, Some(of.origin_gen));
        self.vm_map_inner(area, handle, req, kept, alloc)
    }

    fn vm_map_inner(
        &mut self,
        area: AreaId,
        handle: ObjectHandle,
        req: MapRequest,
        (wipe_on_clone, origin): (bool, Option<u64>),
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        let a = *self.area(area).ok_or(VmError::Stale)?;
        let o = *self.object(handle.object).ok_or(VmError::Stale)?;
        let sp = *self.space(a.space)?;
        let page_size = sp.granule.page_size();
        let listed = self.region(req.region)?.list.len();
        if !a.rights.contains(AreaRights::MAP) || !handle.rights.contains(req.perm.needs()) {
            return Err(VmError::Rights);
        }
        Self::rule(o.kind, req.perm)?;
        if o.page_size != page_size {
            return Err(VmError::Range);
        }
        let range = span_with_page(req.start, req.len, a.start, a.end, page_size)?;
        let size = o.pages * o.page_size;
        if !req.offset.is_multiple_of(page_size)
            || req.offset.checked_add(req.len).is_none_or(|end| end > size)
        {
            return Err(VmError::Range);
        }
        if self.occupied(area, range) && !self.seeded(Seed::AcceptOverlap) {
            return Err(VmError::Overlap);
        }
        if sp.mappings >= MAX_SPACE_MAPPINGS || listed >= MAX_REGION_MAPPINGS {
            return Err(VmError::Limit);
        }
        self.afford(req.region, MAPPING_BYTES)?;

        // Acquire only the root slots covering `[range.0, range.1)` in ascending order.
        self.locks.begin_op();
        let slots = self.root_slot_range(sp.granule, range.0, range.1);
        for slot in slots.0..=slots.1 {
            self.locks.acquire(LockKind::RootSlot {
                space: a.space,
                slot,
            });
        }

        let res = (|| {
            let splits = self.boundaries(sp.table, [range.0, range.1], alloc)?;
            // Re-check when `req.region` is also `space.home` and just paid for page tables.
            if let Err(e) = self.afford(req.region, MAPPING_BYTES) {
                self.unsplit_all(&splits);
                return Err(e);
            }
            let id = MappingId(self.mappings.len());
            let generation = self.next_mapping_gen.saturating_add(1);
            let origin_gen = origin.unwrap_or(generation);
            if let Err(e) = self.mappings.try_push(
                Some(Mapping {
                    space: a.space,
                    area,
                    start: range.0,
                    end: range.1,
                    object: handle.object,
                    offset: req.offset,
                    perm: req.perm,
                    ceiling: handle.rights,
                    sharing: req.sharing,
                    region: req.region,
                    generation,
                    origin_gen,
                    moved: false,
                    wipe_on_clone,
                }),
                alloc,
            ) {
                self.unsplit_all(&splits);
                return Err(e.into());
            }
            if let Err(e) = self.region_mut(req.region)?.list.try_push(id, alloc) {
                self.mappings.pop();
                self.unsplit_all(&splits);
                return Err(e.into());
            }
            let rev_entry = ReverseEntry {
                mapping: id,
                space: a.space,
                start: range.0,
                end: range.1,
                offset: req.offset,
                generation,
                origin_gen,
            };
            if let Err(e) = self.reverse_insert(handle.object, rev_entry, alloc) {
                if let Ok(r) = self.region_mut(req.region) {
                    let _ = r.list.pop();
                }
                self.mappings.pop();
                self.unsplit_all(&splits);
                return Err(e);
            }
            self.next_mapping_gen = generation;
            self.assign(sp.table, range.0, range.1, Some(id));
            self.charge(req.region, MAPPING_BYTES);
            self.space_mut(a.space)?.mappings += 1;
            Ok(id)
        })();

        self.release_root_slot_range(a.space, Some(slots));
        res
    }

    /// Atomic cross-root or intra-root mapping move (`fos-r0w8`, Plan §9.5):
    /// moves the exact live mapping `[src_start, src_start + len)` from `src_area`
    /// to `[dst_start, dst_start + len)` in `dst_area` (same address space).
    ///
    /// Acquires ALL involved root slots across both old and new ranges in strict
    /// ascending order, preallocates every page-table boundary BEFORE mutating
    /// any slot or reverse entry, and rolls back completely if preallocation fails
    /// on the last slot.
    pub fn vm_move(
        &mut self,
        src_area: AreaId,
        src_start: u64,
        dst_area: AreaId,
        dst_start: u64,
        len: u64,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        let sa = *self.area(src_area).ok_or(VmError::Stale)?;
        let da = *self.area(dst_area).ok_or(VmError::Stale)?;
        if sa.space != da.space {
            return Err(VmError::Rule);
        }
        if !sa.rights.contains(AreaRights::UNMAP) || !da.rights.contains(AreaRights::MAP) {
            return Err(VmError::Rights);
        }
        let sp = *self.space(sa.space)?;
        let page_size = sp.granule.page_size();
        let src_range = span_with_page(src_start, len, sa.start, sa.end, page_size)?;
        let dst_range = span_with_page(dst_start, len, da.start, da.end, page_size)?;

        let (mid, m) = self
            .mappings()
            .find(|(_, m)| m.area == src_area && m.start == src_range.0 && m.end == src_range.1)
            .map(|(id, m)| (id, *m))
            .ok_or(VmError::Range)?;

        if src_area == dst_area && src_range == dst_range {
            return Ok(mid);
        }
        if self.occupied_excluding(dst_area, dst_range, Some(mid)) {
            return Err(VmError::Overlap);
        }

        // Collect all unique root slots touched by either source or destination,
        // sorted strictly ascending so multi-root lock acquisition never deadlocks.
        let s_slots = self.root_slot_range(sp.granule, src_range.0, src_range.1);
        let d_slots = self.root_slot_range(sp.granule, dst_range.0, dst_range.1);
        let lo = s_slots.0.min(d_slots.0);
        let hi = s_slots.1.max(d_slots.1);
        let in_span = |slot: u16| {
            (slot >= s_slots.0 && slot <= s_slots.1) || (slot >= d_slots.0 && slot <= d_slots.1)
        };
        self.locks.begin_op();
        for slot in lo..=hi {
            if in_span(slot) {
                self.locks.acquire(LockKind::RootSlot {
                    space: sa.space,
                    slot,
                });
            }
        }

        let res = (|| {
            // Phase 1: preallocate ALL destination boundaries before mutating anything!
            let dst_splits = self.boundaries(sp.table, [dst_range.0, dst_range.1], alloc)?;
            // Phase 2 (no allocation): invalidate old translations, install destination slots
            // FIRST (preserving shared leaf tables when source and destination share a leaf
            // or overlap), then clear only `src_range \ dst_range`, update metadata +
            // generation, and synchronize the reverse index.
            self.invalidate(sa.space, src_range.0, src_range.1);
            self.assign(sp.table, dst_range.0, dst_range.1, Some(mid));
            if !overlaps(src_range, dst_range) {
                self.assign(sp.table, src_range.0, src_range.1, None);
            } else if src_range.0 < dst_range.0 {
                self.assign(sp.table, src_range.0, dst_range.0, None);
            } else if dst_range.1 < src_range.1 {
                self.assign(sp.table, dst_range.1, src_range.1, None);
            }
            let next_gen = self.next_mapping_gen.saturating_add(1);
            self.next_mapping_gen = next_gen;
            if let Some(slot) = self.mappings.get_mut(mid.0).and_then(Option::as_mut) {
                slot.area = dst_area;
                slot.start = dst_range.0;
                slot.end = dst_range.1;
                slot.generation = next_gen;
                slot.moved = true;
            }
            let rev_lock = LockKind::ObjectReverse(m.object);
            self.locks.acquire(rev_lock);
            if let Some(list) = self
                .object_reverse
                .get_mut(m.object.0)
                .and_then(Option::as_mut)
                && let Some(pos) = list.as_slice().iter().position(|e| e.mapping == mid)
                && let Some(e) = list.get_mut(pos)
            {
                e.start = dst_range.0;
                e.end = dst_range.1;
                e.generation = next_gen;
            }
            self.locks.release(rev_lock);
            let _ = dst_splits;
            Ok(mid)
        })();

        for slot in (lo..=hi).rev() {
            if in_span(slot) {
                self.locks.release(LockKind::RootSlot {
                    space: sa.space,
                    slot,
                });
            }
        }
        res
    }

    /// The range in `area`, refused if a child area intersects it: a child
    /// area changes only through its own handle or `area_destroy`.
    fn direct_range(
        &self,
        area: AreaId,
        right: AreaRights,
        start: u64,
        len: u64,
    ) -> Result<(u64, u64), VmError> {
        let a = self.area(area).ok_or(VmError::Stale)?;
        if !a.rights.contains(right) {
            return Err(VmError::Rights);
        }
        let page_size = self.space(a.space)?.granule.page_size();
        let range = span_with_page(start, len, a.start, a.end, page_size)?;
        if self
            .areas()
            .any(|(_, c)| c.parent == Some(area) && overlaps((c.start, c.end), range))
        {
            return Err(VmError::Overlap);
        }
        Ok(range)
    }

    /// `vm_unmap`: remove, trim or split every mapping in `area` that meets
    /// the range. Only a split adds a record, and at most one mapping can be
    /// split, so its limit, charge, table boundaries, and reverse-index entry
    /// are checked and prepared before anything commits.
    pub fn vm_unmap(
        &mut self,
        area: AreaId,
        start: u64,
        len: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let (s, e) = self.direct_range(area, AreaRights::UNMAP, start, len)?;
        if !self
            .mappings()
            .any(|(_, m)| m.area == area && overlaps((m.start, m.end), (s, e)))
        {
            return Ok(());
        }
        let space = self.area(area).ok_or(VmError::Stale)?.space;
        let sp = *self.space(space)?;
        let split = self
            .mappings()
            .find(|(_, m)| m.area == area && m.start < s && e < m.end)
            .map(|(id, _)| id);

        // Lock the union of `[s, e)` and every overlapping mapping's span in ascending
        // root-slot order so left-trim, right-trim, and split `vm_unmap` never mutate
        // a cross-root mapping's metadata in an unlocked root slot (`DEC-20`).
        let (mut lock_start, mut lock_end) = (s, e);
        for (_, m) in self.mappings() {
            if m.area == area && overlaps((m.start, m.end), (s, e)) {
                lock_start = lock_start.min(m.start);
                lock_end = lock_end.max(m.end);
            }
        }
        self.locks.begin_op();
        let slots = self.root_slot_range(sp.granule, lock_start, lock_end);
        for slot in slots.0..=slots.1 {
            self.locks.acquire(LockKind::RootSlot { space, slot });
        }

        let res = (|| {
            let splits = self.boundaries(sp.table, [s, e], alloc)?;
            if let Some(id) = split {
                if let Err(error) = self.split_mapping(id, e, alloc) {
                    self.unsplit_all(&splits);
                    return Err(error);
                }
                self.invalidate_exec_range(space, e, lock_end);
            }
            self.invalidate(space, s, e);
            self.assign(sp.table, s, e, None);
            for i in 0..self.mappings.len() {
                let id = MappingId(i);
                let Some(m) = self.mapping(id).copied() else {
                    continue;
                };
                if m.area != area || !overlaps((m.start, m.end), (s, e)) {
                    continue;
                }
                if m.start < s {
                    self.set_span(id, m.object, m.start, s, m.offset);
                } else if m.end <= e {
                    self.drop_mapping(id);
                } else {
                    self.set_span(id, m.object, e, m.end, m.offset + (e - m.start));
                }
            }
            Ok(())
        })();

        self.release_root_slot_range(space, Some(slots));
        res
    }

    /// `vm_discard`: the private memory in the range is zero from now on, and its frames go.
    /// The answer is how many pages had one. What has no mapping is passed over. An object
    /// that others can see is refused with `Rule`: one that is mapped as shared, or one of
    /// whose pages a second mapping has. A handle without the right to write is refused
    /// with `Rights`, because the contents change.
    pub fn vm_discard(&mut self, area: AreaId, start: u64, len: u64) -> Result<usize, VmError> {
        let range = self.direct_range(area, AreaRights::UNMAP, start, len)?;
        let space = self.area(area).ok_or(VmError::Stale)?.space;
        let granule = self.space(space)?.granule;
        let part = |m: &Mapping| {
            let (from, to) = (range.0.max(m.start), range.1.min(m.end));
            let first = m.offset + (from - m.start);
            (first, first + (to - from))
        };
        for (id, m) in self.mappings() {
            if m.area != area || !overlaps((m.start, m.end), range) {
                continue;
            }
            if !m.ceiling.contains(Perm::RW.needs()) {
                return Err(VmError::Rights);
            }
            let bytes = part(m);
            let seen = self.mappings().any(|(other, o)| {
                let span = (o.offset, o.offset + (o.end - o.start));
                other != id && o.object == m.object && overlaps(span, bytes)
            });
            if m.sharing == Sharing::Shared || seen {
                return Err(VmError::Rule);
            }
            self.may_discard(m.object, bytes)?;
        }
        self.locks.begin_op();
        let slots = self.root_slot_range(granule, range.0, range.1);
        for slot in slots.0..=slots.1 {
            self.locks.acquire(LockKind::RootSlot { space, slot });
        }
        let mut count = 0;
        for i in 0..self.mappings.len() {
            if let Some(m) = self.mapping(MappingId(i)).copied()
                && m.area == area
                && overlaps((m.start, m.end), range)
            {
                count += self.discard_bytes(m.object, part(&m));
            }
        }
        self.release_root_slot_range(space, Some(slots));
        Ok(count)
    }

    /// The same for pages of an object, through whatever mappings.
    pub fn vmo_discard(
        &mut self,
        object: ObjectId,
        first: u64,
        pages: u64,
    ) -> Result<usize, VmError> {
        let o = self.object(object).ok_or(VmError::Stale)?;
        let end = first.checked_add(pages).ok_or(VmError::Range)?;
        if pages == 0 || end > o.pages {
            return Err(VmError::Range);
        }
        let bytes = (first * o.page_size, end * o.page_size);
        self.may_discard(object, bytes)?;
        Ok(self.discard_bytes(object, bytes))
    }

    /// Only memory can be discarded, and no page of which a device has the address or on
    /// which a freeze waits.
    fn may_discard(&self, object: ObjectId, bytes: (u64, u64)) -> Result<(), VmError> {
        let o = self.object(object).ok_or(VmError::Stale)?;
        if o.kind != ObjectKind::Anonymous {
            return Err(VmError::Rule);
        }
        let pages = (bytes.0 / o.page_size, bytes.1 / o.page_size);
        let busy = self.committed.as_slice().iter().any(|((of, page), frame)| {
            let meta = self.frames.get(frame);
            *of == object.0
                && (pages.0..pages.1).contains(page)
                && (meta.is_some_and(|meta| meta.pin_count != 0)
                    || self.frame_has_pending_writers(*frame))
        });
        if busy { Err(VmError::Busy) } else { Ok(()) }
    }

    /// The bytes are whole pages.
    fn discard_bytes(&mut self, object: ObjectId, bytes: (u64, u64)) -> usize {
        for i in 0..self.mappings.len() {
            if let Some(m) = self.mapping(MappingId(i)).copied()
                && m.object == object
                && overlaps((m.offset, m.offset + (m.end - m.start)), bytes)
            {
                let map_end_off = m.offset + (m.end - m.start);
                let from = m.start + (bytes.0.max(m.offset) - m.offset);
                let to = m.start + (bytes.1.min(map_end_off) - m.offset);
                self.invalidate(m.space, from, to);
            }
        }
        let page_size = self.object(object).map_or(PAGE, |o| o.page_size);
        let pages = bytes.0 / page_size..bytes.1 / page_size;
        let mut count = 0;
        while let Some(&(key, frame)) = self
            .committed
            .as_slice()
            .iter()
            .find(|((of, page), _)| *of == object.0 && pages.contains(page))
        {
            self.drop_page(key, frame);
            count += 1;
        }
        count
    }

    /// Split a mapping at a border of its table slots. The lower part keeps the name. The
    /// upper one counts and is charged like a mapping, and a refusal changes nothing. It has
    /// a new generation, so once nothing can be refused any more the caller takes away the
    /// proofs of execution there.
    fn split_mapping(
        &mut self,
        id: MappingId,
        at: u64,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        let m = *self.mapping(id).ok_or(VmError::Stale)?;
        let sp = *self.space(m.space)?;
        let listed = self.region(m.region)?.list.len();
        if sp.mappings >= MAX_SPACE_MAPPINGS || listed >= MAX_REGION_MAPPINGS {
            return Err(VmError::Limit);
        }
        self.afford(m.region, MAPPING_BYTES)?;
        let right = MappingId(self.mappings.len());
        let generation = self.next_mapping_gen.saturating_add(1);
        let offset = m.offset + (at - m.start);
        let upper = Mapping {
            start: at,
            offset,
            generation,
            ..m
        };
        self.mappings.try_push(Some(upper), alloc)?;
        if let Err(error) = self.region_mut(m.region)?.list.try_push(right, alloc) {
            self.mappings.pop();
            return Err(error.into());
        }
        let entry = ReverseEntry {
            mapping: right,
            space: m.space,
            start: at,
            end: m.end,
            offset,
            generation,
            origin_gen: m.origin_gen,
        };
        if let Err(error) = self.reverse_insert(m.object, entry, alloc) {
            if let Ok(region) = self.region_mut(m.region) {
                let _ = region.list.pop();
            }
            self.mappings.pop();
            return Err(error);
        }
        self.next_mapping_gen = generation;
        self.rename(sp.table, at, m.end, right);
        self.charge(m.region, MAPPING_BYTES);
        self.space_mut(m.space)?.mappings += 1;
        self.set_span(id, m.object, m.start, at, m.offset);
        Ok(right)
    }

    /// The mapping that goes on where this one ends, if both are parts of what one map
    /// made and nothing else tells them apart.
    fn continuation(&self, id: MappingId) -> Option<MappingId> {
        let m = self.mapping(id)?;
        let mut others = self.mappings();
        let next = others.find(|(_, next)| {
            **next
                == Mapping {
                    start: m.end,
                    end: next.end,
                    offset: m.offset + (m.end - m.start),
                    generation: next.generation,
                    ..*m
                }
        });
        next.map(|(id, _)| id)
    }

    /// Make a mapping and its continuation one, which has the name and the generation of the
    /// first. Never allocates.
    fn join_mappings(&mut self, left: MappingId, right: MappingId) {
        let (Some(l), Some(r)) = (self.mapping(left).copied(), self.mapping(right).copied()) else {
            return;
        };
        if let Ok(space) = self.space(l.space) {
            let table = space.table;
            self.rename(table, r.start, r.end, left);
        }
        if let Some(record) = self.mappings.get_mut(right.0) {
            *record = None;
        }
        self.unlist(right, &r);
        self.set_span(left, l.object, l.start, r.end, l.offset);
    }

    fn set_span(&mut self, id: MappingId, object: ObjectId, start: u64, end: u64, offset: u64) {
        if let Some(m) = self.mappings.get_mut(id.0).and_then(Option::as_mut) {
            m.start = start;
            m.end = end;
            m.offset = offset;
        }
        self.reverse_update_span(object, id, start, end, offset);
    }

    /// `vm_protect`: give all that is mapped in the range this permission. A mapping that
    /// the range cuts is split, so that can be refused like a map, and then nothing has
    /// changed. Parts of one map that become alike again are one mapping afterwards. The
    /// new permission stays within the handle rights recorded at map time and obeys the
    /// mapping rules. The answer is how many mappings the range met.
    pub fn vm_protect(
        &mut self,
        area: AreaId,
        start: u64,
        len: u64,
        perm: Perm,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let range = self.direct_range(area, AreaRights::PROTECT, start, len)?;
        let space = self.area(area).ok_or(VmError::Stale)?.space;
        let sp = *self.space(space)?;
        let mut count = 0;
        // What each end of the range cuts, and all that these mappings cover.
        let mut cuts = [None; 2];
        let mut reach = range;
        for (id, m) in self.mappings() {
            if m.area != area || !overlaps((m.start, m.end), range) {
                continue;
            }
            if !m.ceiling.contains(perm.needs()) && !self.seeded(Seed::ProtectAllowsRx) {
                return Err(VmError::Rights);
            }
            let kind = self.object(m.object).ok_or(VmError::Stale)?.kind;
            if !(self.seeded(Seed::ProtectAllowsRx) && perm == Perm::RX) {
                Self::rule(kind, perm)?;
            }
            count += 1;
            for (cut, border) in cuts.iter_mut().zip([range.0, range.1]) {
                if m.perm != perm && m.start < border && border < m.end {
                    *cut = Some((id, border));
                    reach = (reach.0.min(m.start), reach.1.max(m.end));
                }
            }
        }
        self.locks.begin_op();
        let slots = self.root_slot_range(sp.granule, reach.0, reach.1);
        for slot in slots.0..=slots.1 {
            self.locks.acquire(LockKind::RootSlot { space, slot });
        }

        let res = (|| {
            let [low, high] = cuts;
            let splits = match (low.or(high), high.or(low)) {
                (Some((_, first)), Some((_, second))) => {
                    self.boundaries(sp.table, [first, second], alloc)?
                }
                _ => [None; 2],
            };
            // The upper end comes first, because the lower part keeps the name.
            let mut done = None;
            for (id, border) in [high, low].into_iter().flatten() {
                match self.split_mapping(id, border, alloc) {
                    Ok(right) => done = Some((id, right)),
                    Err(error) => {
                        if let Some((left, right)) = done {
                            self.join_mappings(left, right);
                        }
                        self.unsplit_all(&splits);
                        return Err(error);
                    }
                }
            }
            if let Some((_, border)) = low.or(high) {
                self.invalidate_exec_range(space, border, reach.1);
            }
            for i in 0..self.mappings.len() {
                if let Some(m) = self.mappings.get_mut(i).and_then(Option::as_mut)
                    && m.area == area
                    && overlaps((m.start, m.end), range)
                {
                    m.perm = perm;
                }
            }
            self.invalidate(space, range.0, range.1);
            for i in 0..self.mappings.len() {
                let left = MappingId(i);
                while let Some(right) = self.continuation(left)
                    && let (Some(l), Some(r)) = (self.mapping(left), self.mapping(right).copied())
                {
                    let whole = self.root_slot_range(sp.granule, l.start, r.end);
                    let near = l.area == area && range.0 <= l.end && l.end <= range.1;
                    // Only what is locked.
                    if !near || whole.0 < slots.0 || slots.1 < whole.1 {
                        break;
                    }
                    self.invalidate_exec_range(space, r.start, r.end);
                    self.join_mappings(left, right);
                }
            }
            Ok(count)
        })();

        self.release_root_slot_range(space, Some(slots));
        res
    }

    /// Close a region: remove every mapping on its list from every address
    /// space. A region that still homes an address space or a memory object
    /// is refused with `Busy`: those need their own teardown first.
    pub fn region_close(&mut self, id: RegionId) -> Result<usize, VmError> {
        self.region(id)?;
        let homes_space = self
            .spaces
            .as_slice()
            .iter()
            .flatten()
            .any(|s| s.home == id);
        let homes_object = self
            .objects
            .as_slice()
            .iter()
            .flatten()
            .any(|o| o.home == id);
        let pays_frame = self
            .frames
            .as_slice()
            .iter()
            .any(|(_, m)| m.payer == Some(id));
        if homes_space || homes_object || pays_frame {
            return Err(VmError::Busy);
        }
        let mut removed = 0;
        for i in 0..self.mappings.len() {
            if self.mapping(MappingId(i)).is_some_and(|m| m.region == id) {
                self.drop_mapping(MappingId(i));
                removed += 1;
            }
        }
        if !self.seeded(Seed::ForgetUnlink)
            && let Some(slot) = self.regions.get_mut(id)
        {
            *slot = None;
        }
        Ok(removed)
    }

    /// Recompute every invariant from the raw records (`docs/spec/vm.md`,
    /// Invariants). The order of checks, and so of faults, is fixed.
    pub fn census(&self) -> Result<(), CensusFault> {
        if let Some(v) = self.locks.violation() {
            return Err(CensusFault::LockOrder(v));
        }
        self.census_shape()?;
        self.census_wx()?;
        self.census_regions()?;
        self.census_counts()?;
        self.census_translations()?;
        self.census_tables()?;
        self.census_pinned()?;
        self.census_reverse_index()?;
        self.census_exec_publication()?;
        self.census_frames()
    }

    /// Pinned extents of live objects are pairwise disjoint.
    fn census_pinned(&self) -> Result<(), CensusFault> {
        let pinned = || {
            self.objects
                .as_slice()
                .iter()
                .enumerate()
                .filter_map(|(id, o)| {
                    let o = o.as_ref()?;
                    Some((ObjectId(id), o.base?, o.base? + o.pages * o.page_size))
                })
        };
        for (a, a0, a1) in pinned() {
            if let Some((b, ..)) = pinned().find(|&(b, b0, b1)| a < b && b0 < a1 && a0 < b1) {
                return Err(CensusFault::PinnedAlias(a, b));
            }
        }
        Ok(())
    }

    /// Phase one of every table change: make each address a slot boundary.
    /// On failure every table created by this call is released and its parent
    /// slot restored, leaving pre-existing tables untouched (unless the
    /// `Seed::PartialMultiRootCommit` negative control is active).
    fn boundaries(
        &mut self,
        table: usize,
        addrs: [u64; 2],
        alloc: &mut AllocBudget,
    ) -> Result<[Option<table::Split>; 2], VmError> {
        let s0 = self.materialize(table, addrs[0], alloc)?;
        let s1 = match self.materialize(table, addrs[1], alloc) {
            Ok(split) => split,
            Err(e) => {
                if !self.seeded(Seed::PartialMultiRootCommit) {
                    self.unsplit(s0);
                }
                return Err(e);
            }
        };
        Ok([s0, s1])
    }

    fn census_shape(&self) -> Result<(), CensusFault> {
        for (id, a) in self.areas() {
            let Some(p) = a.parent else { continue };
            let Some(parent) = self.area(p) else {
                return Err(CensusFault::Shape(id));
            };
            let siblings = self.areas().any(|(other, b)| {
                other != id && b.parent == a.parent && overlaps((a.start, a.end), (b.start, b.end))
            });
            if parent.space != a.space
                || a.start < parent.start
                || a.end > parent.end
                || !parent.rights.contains(a.rights)
                || siblings
            {
                return Err(CensusFault::Shape(id));
            }
        }
        for (id, m) in self.mappings() {
            let Some(area) = self.area(m.area) else {
                return Err(CensusFault::MappingShape(id));
            };
            let under = |b: &Area| b.parent == Some(m.area);
            let clash = self
                .areas()
                .any(|(_, b)| under(b) && overlaps((m.start, m.end), (b.start, b.end)))
                || self.mappings().any(|(other, n)| {
                    other != id && n.area == m.area && overlaps((m.start, m.end), (n.start, n.end))
                });
            if area.space != m.space || m.start < area.start || m.end > area.end || clash {
                return Err(CensusFault::MappingShape(id));
            }
        }
        Ok(())
    }

    /// Per object page: never writable through one mapping while executable
    /// through another, never writable when sealed, never executable unless
    /// sealed (`FOS-INV-11`).
    fn census_wx(&self) -> Result<(), CensusFault> {
        for (i, m) in self.mappings() {
            for (j, n) in self.mappings() {
                if j <= i || m.object != n.object {
                    continue;
                }
                let a = (m.offset, m.offset + (m.end - m.start));
                let b = (n.offset, n.offset + (n.end - n.start));
                let mixed = (m.perm.writable() && n.perm.executable())
                    || (m.perm.executable() && n.perm.writable());
                if mixed && overlaps(a, b) {
                    let page_size = self.object(m.object).map_or(PAGE, |o| o.page_size);
                    return Err(CensusFault::WritableExecutable {
                        object: m.object,
                        page: a.0.max(b.0) / page_size,
                    });
                }
            }
        }
        for (id, m) in self.mappings() {
            let kind = self.object(m.object).map(|o| o.kind);
            if m.perm.writable() && kind == Some(ObjectKind::Sealed) {
                return Err(CensusFault::WritableSealed(id));
            }
            if m.perm.executable() && kind != Some(ObjectKind::Sealed) {
                return Err(CensusFault::UnsealedExecutable(id));
            }
        }
        Ok(())
    }

    /// Every mapping is on its region's list exactly once, every list entry is
    /// a live mapping of that region, and each region's charge equals its
    /// records plus unique committed frames.
    fn census_regions(&self) -> Result<(), CensusFault> {
        for (id, m) in self.mappings() {
            let listed = self
                .region(m.region)
                .map(|r| r.list.as_slice().iter().filter(|&&x| x == id).count());
            if listed != Ok(1) {
                return Err(CensusFault::RegionList(id));
            }
        }
        for (_, meta) in self.frames.as_slice() {
            if let Some(payer) = meta.payer
                && self.region(payer).is_err()
            {
                return Err(CensusFault::Budget(payer));
            }
        }
        for (rid, region) in self.regions.as_slice().iter().enumerate() {
            let Some(region) = region else { continue };
            if region
                .list
                .as_slice()
                .iter()
                .any(|&x| self.mapping(x).is_none_or(|m| m.region != rid))
            {
                return Err(CensusFault::RegionEntry(rid));
            }
            let maps = self.mappings().filter(|(_, m)| m.region == rid).count() as u64;
            let areas = self
                .areas()
                .filter(|(_, a)| self.space(a.space).is_ok_and(|s| s.home == rid))
                .count() as u64;
            let table_bytes: u64 = self
                .tables
                .as_slice()
                .iter()
                .flatten()
                .filter(|t| t.payer == rid)
                .map(|t| t.granule.page_size())
                .sum();
            let records = maps * MAPPING_BYTES + areas * AREA_BYTES + table_bytes;
            if region.charged != records + self.committed_bytes(rid)
                || region.charged > region.limit
            {
                return Err(CensusFault::Budget(rid));
            }
        }
        Ok(())
    }

    fn census_counts(&self) -> Result<(), CensusFault> {
        for (i, space) in self.spaces.as_slice().iter().enumerate() {
            let Some(space) = space else { continue };
            let id = SpaceId(i);
            let areas = self.areas().filter(|(_, a)| a.space == id).count();
            let maps = self.mappings().filter(|(_, m)| m.space == id).count();
            if areas != space.areas || maps != space.mappings {
                return Err(CensusFault::Count(id));
            }
        }
        Ok(())
    }
}
