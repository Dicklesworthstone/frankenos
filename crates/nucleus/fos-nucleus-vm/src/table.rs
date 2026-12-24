//! Sparse page-table companions (§9.5, `fos-i2be`, `fos-r0w8`, `fos-71g2`):
//! the page table is the index, supporting both the 4 KiB (x86_64/Arm64
//! 4-level, 512-slot) and 16 KiB (Arm64 3-level, 2048-slot) geometries.
//!
//! A slot records which mapping owns its whole span, or points at a child table
//! one level down; it never does both. A mapping that covers an upper-level
//! entry's whole span is recorded in that slot, so a sparse reservation allocates
//! no leaf table. A child is created only where a range boundary falls inside
//! an entry, or when a fault needs a leaf.
//!
//! Every change runs in two phases. [`Vm::materialize`] makes an address a slot
//! boundary at every level. It may allocate, but each child it creates repeats
//! its parent's owner, so it never changes which mapping owns a page, and a
//! failure needs only [`Vm::unsplit`]. [`Vm::assign`] then sets owners over a
//! range whose boundaries are already materialized, and never allocates.

use crate::{CensusFault, Granule, MappingId, PAGE, RegionId, SpaceId, Vm, VmError};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

pub(crate) const FANOUT_4K: usize = 512;
pub(crate) const FANOUT_16K: usize = 2048;
pub const LEVELS: u8 = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) mapping: Option<MappingId>,
    pub(crate) child: Option<usize>,
}

#[derive(Debug)]
#[allow(clippy::large_enum_variant)]
pub(crate) enum TableSlots {
    /// Fixed inline array for 4 KiB geometry so `new_table` performs one allocation.
    K4([Slot; FANOUT_4K]),
    /// Pre-sized heap array for 16 KiB geometry (2048 slots) so `assign` never allocates.
    K16(FallibleVec<Slot>),
}

impl TableSlots {
    fn as_slice(&self) -> &[Slot] {
        match self {
            Self::K4(arr) => arr,
            Self::K16(vec) => vec.as_slice(),
        }
    }

    fn get_mut(&mut self, index: usize) -> Option<&mut Slot> {
        match self {
            Self::K4(arr) => arr.get_mut(index),
            Self::K16(vec) => vec.get_mut(index),
        }
    }
}

#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) space: SpaceId,
    /// The address space's home region, charged `granule.page_size()` per table (§9.10).
    pub(crate) payer: RegionId,
    pub(crate) granule: Granule,
    pub(crate) level: u8,
    pub(crate) base: u64,
    pub(crate) slots: TableSlots,
}

/// The slot a fault or boundary materialization split first, and the owner its new child repeated.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Split {
    table: usize,
    index: usize,
    owner: Option<MappingId>,
}

/// Bytes covered by one slot at `level` (1 is the leaf) for the 4 KiB granule.
pub const fn slot_span(level: u8) -> u64 {
    PAGE << (9 * (level as u64 - 1))
}

/// Bytes covered by one slot at `level` (1 is the leaf) for `granule`.
pub const fn slot_span_for(granule: Granule, level: u8) -> u64 {
    granule.page_size() << (granule.bits_per_level() * (level as u64 - 1))
}

impl Vm {
    pub(crate) fn root_slot_range(&self, granule: Granule, start: u64, end: u64) -> (u16, u16) {
        let root_span = slot_span_for(granule, granule.levels());
        let first = (start / root_span) as u16;
        let last = (end.saturating_sub(1) / root_span) as u16;
        (first, last)
    }

    fn table(&self, id: usize) -> Option<&Table> {
        self.tables.get(id).and_then(Option::as_ref)
    }

    fn slot_mut(&mut self, table: usize, index: usize) -> Option<&mut Slot> {
        self.tables
            .get_mut(table)
            .and_then(Option::as_mut)
            .and_then(|t| t.slots.get_mut(index))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new_table(
        &mut self,
        space: SpaceId,
        granule: Granule,
        level: u8,
        base: u64,
        owner: Option<MappingId>,
        payer: RegionId,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let cost = granule.page_size();
        self.afford(payer, cost)?;
        let slot = Slot {
            mapping: owner,
            child: None,
        };
        let slots = match granule {
            Granule::K4 => TableSlots::K4([slot; FANOUT_4K]),
            Granule::K16 => {
                let mut vec = FallibleVec::default();
                vec.try_reserve(FANOUT_16K, alloc)?;
                for _ in 0..FANOUT_16K {
                    vec.try_push(slot, alloc)?;
                }
                TableSlots::K16(vec)
            }
        };
        let id = self.tables.len();
        self.tables.try_push(
            Some(Table {
                space,
                payer,
                granule,
                level,
                base,
                slots,
            }),
            alloc,
        )?;
        self.charge(payer, cost);
        Ok(id)
    }

    /// The child under `(table, index)`, created with the slot's owner.
    fn child(
        &mut self,
        table: usize,
        index: usize,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        let t = self.table(table).ok_or(VmError::Stale)?;
        let slot = t.slots.as_slice()[index];
        if let Some(child) = slot.child {
            return Ok(child);
        }
        let (space, granule, level, base, payer) = (
            t.space,
            t.granule,
            t.level - 1,
            t.base + index as u64 * slot_span_for(t.granule, t.level),
            t.payer,
        );
        let child = self.new_table(space, granule, level, base, slot.mapping, payer, alloc)?;
        if let Some(s) = self.slot_mut(table, index) {
            *s = Slot {
                mapping: None,
                child: Some(child),
            };
        }
        Ok(child)
    }

    /// Make `addr` a slot boundary at every level below `root`, returning the
    /// first slot split (if any) so a later failure can undo every new table
    /// via [`Vm::unsplit`] without touching pre-existing tables.
    pub(crate) fn materialize(
        &mut self,
        root: usize,
        addr: u64,
        alloc: &mut AllocBudget,
    ) -> Result<Option<Split>, VmError> {
        let mut table = root;
        let mut first = None;
        loop {
            let t = self.table(table).ok_or(VmError::Stale)?;
            let width = slot_span_for(t.granule, t.level);
            if addr.is_multiple_of(width) {
                return Ok(first);
            }
            let index = ((addr - t.base) / width) as usize;
            let slot = t.slots.as_slice()[index];
            table = match slot.child {
                Some(child) => child,
                None => match self.child(table, index, alloc) {
                    Ok(child) => {
                        first.get_or_insert(Split {
                            table,
                            index,
                            owner: slot.mapping,
                        });
                        child
                    }
                    Err(e) => {
                        self.unsplit(first);
                        return Err(e);
                    }
                },
            };
        }
    }

    /// Give every page of `[start, end)` the owner `owner`. The boundaries
    /// must already be materialized; this never allocates.
    pub(crate) fn assign(&mut self, table: usize, start: u64, end: u64, owner: Option<MappingId>) {
        let Some(t) = self.table(table) else { return };
        let (base, granule, level) = (t.base, t.granule, t.level);
        let width = slot_span_for(granule, level);
        let fanout = granule.fanout() as u64;
        let limit = base + fanout * width;
        if end <= base || limit <= start {
            return;
        }
        let first = (start.max(base) - base) / width;
        let last = (end.min(limit) - base).div_ceil(width);
        for i in first as usize..last as usize {
            let entry = base + i as u64 * width;
            let Some(slot) = self.table(table).map(|t| t.slots.as_slice()[i]) else {
                return;
            };
            if start <= entry && entry + width <= end {
                if let Some(child) = slot.child {
                    self.free(child);
                }
                if let Some(s) = self.slot_mut(table, i) {
                    *s = Slot {
                        mapping: owner,
                        child: None,
                    };
                }
            } else if let Some(child) = slot.child {
                self.assign(child, start, end, owner);
                if self.empty(child) {
                    self.free(child);
                    if let Some(s) = self.slot_mut(table, i) {
                        *s = Slot::default();
                    }
                }
            }
        }
    }

    /// Give the pages of `[start, end)`, which one mapping has, to `owner`. The
    /// boundaries must already be materialized. Every table stays, because the
    /// pages stay mapped.
    pub(crate) fn rename(&mut self, table: usize, start: u64, end: u64, owner: MappingId) {
        let Some(t) = self.table(table) else { return };
        let (base, width) = (t.base, slot_span_for(t.granule, t.level));
        let limit = base + t.granule.fanout() as u64 * width;
        if end <= base || limit <= start {
            return;
        }
        let first = (start.max(base) - base) / width;
        let last = (end.min(limit) - base).div_ceil(width);
        for i in first as usize..last as usize {
            let Some(slot) = self.slot_mut(table, i) else {
                return;
            };
            match slot.child {
                Some(child) => self.rename(child, start, end, owner),
                None => slot.mapping = Some(owner),
            }
        }
    }

    fn empty(&self, table: usize) -> bool {
        self.table(table)
            .is_some_and(|t| t.slots.as_slice().iter().all(|s| *s == Slot::default()))
    }

    /// Release `table` and every table beneath it.
    pub(crate) fn free(&mut self, table: usize) {
        let fanout = self.table(table).map_or(0, |t| t.slots.as_slice().len());
        for i in 0..fanout {
            if let Some(child) = self.table(table).and_then(|t| t.slots.as_slice()[i].child) {
                self.free(child);
            }
        }
        if let Some(t) = self.tables.get_mut(table).and_then(Option::take) {
            self.refund(t.payer, t.granule.page_size());
        }
    }

    /// Undo a sequence of boundary splits in reverse order so descendant splits
    /// are freed before ancestor splits.
    pub(crate) fn unsplit_all(&mut self, splits: &[Option<Split>]) {
        for &split in splits.iter().rev() {
            self.unsplit(split);
        }
    }

    /// The owner of the page at `addr`, without changing any table.
    pub(crate) fn owner_at(&self, root: usize, addr: u64) -> Result<Option<MappingId>, VmError> {
        let mut table = root;
        loop {
            let t = self.table(table).ok_or(VmError::Stale)?;
            let width = slot_span_for(t.granule, t.level);
            let Some(offset) = addr.checked_sub(t.base) else {
                return Ok(None);
            };
            let Some(&slot) = t.slots.as_slice().get((offset / width) as usize) else {
                return Ok(None);
            };
            match (slot.child, slot.mapping) {
                (Some(child), _) => table = child,
                (None, owner) => return Ok(owner),
            }
        }
    }

    /// Split the whole-entry owner of `addr` down to a leaf table, as a
    /// hardware walk would need. A split never changes owners. Returns the
    /// slot that received the first new child, if any, so a fault that then
    /// installs nothing can [`Vm::unsplit`] it. A failure part way undoes
    /// itself.
    pub(crate) fn split_to_leaf(
        &mut self,
        root: usize,
        addr: u64,
        alloc: &mut AllocBudget,
    ) -> Result<Option<Split>, VmError> {
        let mut table = root;
        let mut first = None;
        loop {
            let t = self.table(table).ok_or(VmError::Stale)?;
            if t.level == 1 {
                return Ok(first);
            }
            let width = slot_span_for(t.granule, t.level);
            let index = ((addr - t.base) / width) as usize;
            let slot = t.slots.as_slice()[index];
            table = match slot.child {
                Some(child) => child,
                None => match self.child(table, index, alloc) {
                    Ok(child) => {
                        first.get_or_insert(Split {
                            table,
                            index,
                            owner: slot.mapping,
                        });
                        child
                    }
                    Err(e) => {
                        self.unsplit(first);
                        return Err(e);
                    }
                },
            };
        }
    }

    /// Undo [`Vm::split_to_leaf`]: release the tables it created and give the
    /// slot back the owner they repeated, refunding every table.
    pub(crate) fn unsplit(&mut self, split: Option<Split>) {
        let Some(Split {
            table,
            index,
            owner,
        }) = split
        else {
            return;
        };
        if let Some(child) = self
            .table(table)
            .and_then(|t| t.slots.as_slice()[index].child)
        {
            self.free(child);
        }
        if let Some(s) = self.slot_mut(table, index) {
            *s = Slot {
                mapping: owner,
                child: None,
            };
        }
    }

    /// Live tables of `space` at `level`.
    pub fn tables_at(&self, space: SpaceId, level: u8) -> usize {
        self.tables
            .as_slice()
            .iter()
            .flatten()
            .filter(|t| t.space == space && t.level == level)
            .count()
    }

    /// Each live space has one root, every other table hangs from exactly one
    /// parent slot at the right level and base, no non-root table is empty,
    /// every owner is a live mapping of the space that covers the slot's span,
    /// and each mapping's slots cover exactly its pages.
    pub(crate) fn census_tables(&self) -> Result<(), CensusFault> {
        let roots = self.spaces.as_slice().iter().flatten().map(|s| s.table);
        for (id, t) in self.tables.as_slice().iter().enumerate() {
            let Some(t) = t else { continue };
            let fault = CensusFault::Table(id);
            let root = roots.clone().any(|r| r == id);
            let parents = self
                .tables
                .as_slice()
                .iter()
                .flatten()
                .flat_map(|p| {
                    p.slots
                        .as_slice()
                        .iter()
                        .enumerate()
                        .map(move |(i, s)| (p, i, s))
                })
                .filter(|(_, _, s)| s.child == Some(id))
                .count();
            let space_ok = self
                .space(t.space)
                .is_ok_and(|s| s.home == t.payer && s.granule == t.granule);
            if !space_ok || (root && (t.level != t.granule.levels() || t.base != 0)) {
                return Err(fault);
            }
            if !root && (parents != 1 || self.empty(id)) {
                return Err(fault);
            }
            let width = slot_span_for(t.granule, t.level);
            for (i, slot) in t.slots.as_slice().iter().enumerate() {
                let entry = t.base + i as u64 * width;
                if let Some(child) = slot.child {
                    let ok = slot.mapping.is_none()
                        && self.table(child).is_some_and(|c| {
                            c.level + 1 == t.level
                                && c.base == entry
                                && c.space == t.space
                                && c.granule == t.granule
                        });
                    if !ok {
                        return Err(fault);
                    }
                }
                if let Some(owner) = slot.mapping {
                    let covers = self.mapping(owner).is_some_and(|m| {
                        m.space == t.space && m.start <= entry && entry + width <= m.end
                    });
                    if !covers {
                        return Err(fault);
                    }
                }
            }
        }
        for (id, m) in self.mappings() {
            let covered: u64 = self
                .tables
                .as_slice()
                .iter()
                .flatten()
                .map(|t| {
                    t.slots
                        .as_slice()
                        .iter()
                        .filter(|s| s.mapping == Some(id))
                        .count() as u64
                        * slot_span_for(t.granule, t.level)
                })
                .sum();
            if covered != m.end - m.start {
                return Err(CensusFault::Coverage(id));
            }
        }
        Ok(())
    }
}
