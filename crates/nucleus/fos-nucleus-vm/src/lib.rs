//! `NUC.05` first increment (`fos-ovzy`, `docs/spec/vm.md`): address spaces as
//! trees of areas, mappings linked on their owning region's list, anonymous,
//! physical and sealed memory objects, map limits with named payers, and the
//! §9.3 mapping rules behind `FOS-INV-11`.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
//! crates, fallible allocation through `AllocBudget`. Every operation checks
//! everything before it changes anything, so a refusal leaves the model as it
//! was. The census oracles recompute every balance from raw records and share
//! no counter with the operations they check.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod fault;
mod table;

pub use table::{LEVELS, slot_span};

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{CollectionError, FallibleMap, FallibleVec};
pub use fos_nucleus_object::{RegionId, Rights};

pub const PAGE: u64 = 4096;
/// The canonical lower half on both ISAs, minus the null page.
pub const USER_START: u64 = 0x1000;
pub const USER_END: u64 = 1 << 47;

/// Record charges, paid by the address space's home region (areas) and by the
/// owning region (mappings).
pub const AREA_BYTES: u64 = 64;
pub const MAPPING_BYTES: u64 = 32;

/// G1 limits, refused with [`VmError::Limit`].
pub const MAX_AREAS: usize = 64;
pub const MAX_SPACE_MAPPINGS: usize = 256;
pub const MAX_REGION_MAPPINGS: usize = 256;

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
    /// The region still homes a live address space or memory object.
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

/// What the faulting thread observes (§9.4). Graft turns an event into the
/// Linux signal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultEvent {
    NoMapping,
    Permission,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolved {
    Mapped { frame: FrameId, committed: bool },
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
    /// The root page table (level 4).
    table: usize,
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
    KeepTranslations,
    SkipTableClear,
    AcceptPinnedOverlap,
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
}

#[derive(Debug, Default)]
pub struct Vm {
    spaces: FallibleVec<Option<Space>>,
    areas: FallibleVec<Option<Area>>,
    objects: FallibleVec<Option<Object>>,
    mappings: FallibleVec<Option<Mapping>>,
    regions: FallibleVec<Option<Region>>,
    tables: FallibleVec<Option<table::Table>>,
    /// (object, object page) to its committed frame.
    committed: FallibleMap<(usize, u64), FrameId>,
    /// (space, page address) to its installed translation.
    translations: FallibleMap<(usize, u64), Translation>,
    next_frame: usize,
    seed: Option<Seed>,
}

const fn overlaps(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 < b.1 && b.0 < a.1
}

/// A nonempty page-aligned `[start, start + len)` inside `[lo, hi)`.
fn span(start: u64, len: u64, lo: u64, hi: u64) -> Result<(u64, u64), VmError> {
    let end = start.checked_add(len).ok_or(VmError::Range)?;
    if len == 0
        || !start.is_multiple_of(PAGE)
        || !len.is_multiple_of(PAGE)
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

    fn seeded(&self, seed: Seed) -> bool {
        self.seed == Some(seed)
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

    fn afford(&self, id: RegionId, bytes: u64) -> Result<(), VmError> {
        let region = self.region(id)?;
        match region.charged.checked_add(bytes) {
            Some(total) if total <= region.limit => Ok(()),
            _ => Err(VmError::NoMemory),
        }
    }

    fn charge(&mut self, id: RegionId, bytes: u64) {
        if let Ok(region) = self.region_mut(id) {
            region.charged += bytes;
        }
    }

    fn refund(&mut self, id: RegionId, bytes: u64) {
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
        self.areas()
            .any(|(_, a)| a.parent == Some(area) && overlaps((a.start, a.end), range))
            || self
                .mappings()
                .any(|(_, m)| m.area == area && overlaps((m.start, m.end), range))
    }

    /// Create an address space over `[start, end)` whose root area holds
    /// every right. The home region pays for every area record.
    pub fn space_create(
        &mut self,
        home: RegionId,
        start: u64,
        end: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(SpaceId, AreaId), VmError> {
        let (start, end) = span(start, end.wrapping_sub(start), USER_START, USER_END)?;
        self.afford(home, AREA_BYTES + PAGE)?;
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
        let table = match self.new_table(space, LEVELS, 0, None, home, alloc) {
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
        let range = span(start, len, p.start, p.end)?;
        if self.occupied(parent, range) {
            return Err(VmError::Overlap);
        }
        let space = *self.space(p.space)?;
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

    /// Remove one mapping, its region link and its charge. Never fails for a
    /// live mapping: the link is found and removed without allocation.
    fn drop_mapping(&mut self, id: MappingId) {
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
        if !self.seeded(Seed::ForgetUnlink)
            && let Ok(region) = self.region_mut(m.region)
            && let Some(at) = region.list.as_slice().iter().position(|&x| x == id)
        {
            let _ = region.list.try_swap_remove(at);
        }
        self.refund(m.region, MAPPING_BYTES);
        if let Ok(space) = self.space_mut(m.space) {
            space.mappings -= 1;
        }
    }

    /// Remove `top` and everything beneath it in one step, without
    /// allocating. A child is always created after its parent, so walking ids
    /// downwards removes descendants before the links that reach them.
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

    /// `vmo_create`: an anonymous or physical object. Sealed objects come
    /// only from [`Vm::vmo_seal`].
    pub fn vmo_create(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        no_dump: bool,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.region(home)?;
        if pages == 0 || pages.checked_mul(PAGE).is_none() {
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
                no_dump,
                home,
                base: None,
            }),
            alloc,
        )?;
        Ok(ObjectHandle { object, rights })
    }

    /// `vmo_pin`: an object over `pages` frames that already exist at the
    /// physical address `base`, such as a verified program image, a boot page or
    /// a device window. A fault installs those frames and never allocates or
    /// charges one. `Sealed` receives `EXECUTE` only when `admitted`, as from
    /// `vmo_seal`; `Physical` maps read or read-write and never executes.
    /// Pinned extents never overlap, so each physical frame belongs to one
    /// object and a sealed frame has no writable alias.
    pub fn vmo_pin(
        &mut self,
        home: RegionId,
        pages: u64,
        kind: ObjectKind,
        base: u64,
        admitted: bool,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.region(home)?;
        let end = pages
            .checked_mul(PAGE)
            .and_then(|size| base.checked_add(size));
        let Some(end) = end.filter(|_| pages != 0 && base.is_multiple_of(PAGE)) else {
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
        let overlaps = self
            .objects
            .as_slice()
            .iter()
            .flatten()
            .any(|o| o.base.is_some_and(|b| b < end && base < b + o.pages * PAGE));
        if overlaps && !self.seeded(Seed::AcceptPinnedOverlap) {
            return Err(VmError::Overlap);
        }
        let object = ObjectId(self.objects.len());
        self.objects.try_push(
            Some(Object {
                kind,
                pages,
                no_dump: false,
                home,
                base: Some(base),
            }),
            alloc,
        )?;
        Ok(ObjectHandle { object, rights })
    }

    /// `vmo_seal`: a new immutable object. Only a caller that has admitted the
    /// contents as executable (§22.9) receives `EXECUTE`. `NO_DUMP` carries over.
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
        let object = ObjectId(self.objects.len());
        self.objects.try_push(
            Some(Object {
                kind: ObjectKind::Sealed,
                ..o
            }),
            alloc,
        )?;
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

    /// `vm_map` at a fixed address. Every check and the charge precede the
    /// single insertion that also links the owning region's list.
    pub fn vm_map(
        &mut self,
        area: AreaId,
        handle: ObjectHandle,
        req: MapRequest,
        alloc: &mut AllocBudget,
    ) -> Result<MappingId, VmError> {
        let a = *self.area(area).ok_or(VmError::Stale)?;
        let o = *self.object(handle.object).ok_or(VmError::Stale)?;
        let listed = self.region(req.region)?.list.len();
        if !a.rights.contains(AreaRights::MAP) || !handle.rights.contains(req.perm.needs()) {
            return Err(VmError::Rights);
        }
        Self::rule(o.kind, req.perm)?;
        let range = span(req.start, req.len, a.start, a.end)?;
        let size = o.pages * PAGE;
        if !req.offset.is_multiple_of(PAGE)
            || req.offset.checked_add(req.len).is_none_or(|end| end > size)
        {
            return Err(VmError::Range);
        }
        if self.occupied(area, range) && !self.seeded(Seed::AcceptOverlap) {
            return Err(VmError::Overlap);
        }
        if self.space(a.space)?.mappings >= MAX_SPACE_MAPPINGS || listed >= MAX_REGION_MAPPINGS {
            return Err(VmError::Limit);
        }
        self.afford(req.region, MAPPING_BYTES)?;
        let table = self.space(a.space)?.table;
        let splits = self.boundaries(table, [range.0, range.1], alloc)?;
        // Re-check when `req.region` is also `space.home` and just paid for page tables.
        if let Err(e) = self.afford(req.region, MAPPING_BYTES) {
            self.unsplit_all(&splits);
            return Err(e);
        }
        let id = MappingId(self.mappings.len());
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
        self.assign(table, range.0, range.1, Some(id));
        self.charge(req.region, MAPPING_BYTES);
        self.space_mut(a.space)?.mappings += 1;
        Ok(id)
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
        let range = span(start, len, a.start, a.end)?;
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
    /// split, so its limit and charge are checked before anything changes.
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
        let table = self.space(space)?.table;
        let split = self
            .mappings()
            .find(|(_, m)| m.area == area && m.start < s && e < m.end)
            .map(|(id, m)| (id, *m));
        if let Some((_, m)) = split {
            let listed = self.region(m.region)?.list.len();
            if self.space(m.space)?.mappings >= MAX_SPACE_MAPPINGS || listed >= MAX_REGION_MAPPINGS
            {
                return Err(VmError::Limit);
            }
            self.afford(m.region, MAPPING_BYTES)?;
        }
        let splits = self.boundaries(table, [s, e], alloc)?;
        if let Some((_, m)) = split {
            // Re-check when `m.region` is also `space.home` and just paid for page tables.
            if let Err(err) = self.afford(m.region, MAPPING_BYTES) {
                self.unsplit_all(&splits);
                return Err(err);
            }
            let right = MappingId(self.mappings.len());
            if let Err(err) = self.mappings.try_push(
                Some(Mapping {
                    start: e,
                    offset: m.offset + (e - m.start),
                    ..m
                }),
                alloc,
            ) {
                self.unsplit_all(&splits);
                return Err(err.into());
            }
            if let Err(err) = self.region_mut(m.region)?.list.try_push(right, alloc) {
                self.mappings.pop();
                self.unsplit_all(&splits);
                return Err(err.into());
            }
            self.assign(table, e, m.end, Some(right));
            self.charge(m.region, MAPPING_BYTES);
            self.space_mut(m.space)?.mappings += 1;
        }
        self.invalidate(space, s, e);
        self.assign(table, s, e, None);
        for i in 0..self.mappings.len() {
            let id = MappingId(i);
            let Some(m) = self.mapping(id).copied() else {
                continue;
            };
            if m.area != area || !overlaps((m.start, m.end), (s, e)) {
                continue;
            }
            if split.is_some_and(|(sid, _)| sid == id) || m.start < s {
                self.set_span(id, m.start, s, m.offset);
            } else if m.end <= e {
                self.drop_mapping(id);
            } else {
                self.set_span(id, e, m.end, m.offset + (e - m.start));
            }
        }
        Ok(())
    }

    fn set_span(&mut self, id: MappingId, start: u64, end: u64, offset: u64) {
        if let Some(m) = self.mappings.get_mut(id.0).and_then(Option::as_mut) {
            m.start = start;
            m.end = end;
            m.offset = offset;
        }
    }

    /// `vm_protect` over whole mappings. The new permission stays within the
    /// handle rights recorded at map time and obeys the mapping rules.
    pub fn vm_protect(
        &mut self,
        area: AreaId,
        start: u64,
        len: u64,
        perm: Perm,
    ) -> Result<usize, VmError> {
        let range = self.direct_range(area, AreaRights::PROTECT, start, len)?;
        let mut count = 0;
        for (_, m) in self.mappings() {
            if m.area != area || !overlaps((m.start, m.end), range) {
                continue;
            }
            if m.start < range.0 || range.1 < m.end {
                return Err(VmError::Range);
            }
            if !m.ceiling.contains(perm.needs()) && !self.seeded(Seed::ProtectAllowsRx) {
                return Err(VmError::Rights);
            }
            let kind = self.object(m.object).ok_or(VmError::Stale)?.kind;
            if !(self.seeded(Seed::ProtectAllowsRx) && perm == Perm::RX) {
                Self::rule(kind, perm)?;
            }
            count += 1;
        }
        for i in 0..self.mappings.len() {
            if let Some(m) = self.mappings.get_mut(i).and_then(Option::as_mut)
                && m.area == area
                && overlaps((m.start, m.end), range)
            {
                m.perm = perm;
            }
        }
        let space = self.area(area).ok_or(VmError::Stale)?.space;
        self.invalidate(space, range.0, range.1);
        Ok(count)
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
        if homes_space || homes_object {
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
        self.census_shape()?;
        self.census_wx()?;
        self.census_regions()?;
        self.census_counts()?;
        self.census_translations()?;
        self.census_tables()?;
        self.census_pinned()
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
                    Some((ObjectId(id), o.base?, o.base? + o.pages * PAGE))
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
    /// slot restored, leaving pre-existing tables untouched.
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
                self.unsplit(s0);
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
                    return Err(CensusFault::WritableExecutable {
                        object: m.object,
                        page: a.0.max(b.0) / PAGE,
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
    /// records.
    fn census_regions(&self) -> Result<(), CensusFault> {
        for (id, m) in self.mappings() {
            let listed = self
                .region(m.region)
                .map(|r| r.list.as_slice().iter().filter(|&&x| x == id).count());
            if listed != Ok(1) {
                return Err(CensusFault::RegionList(id));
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
            let tables = self.tables.as_slice().iter().flatten();
            let tables = tables.filter(|t| t.payer == rid).count() as u64;
            let records = maps * MAPPING_BYTES + areas * AREA_BYTES + tables * PAGE;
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
