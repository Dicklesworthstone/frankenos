//! Sparse page-table companions (§9.5, `fos-i2be`): the page table is the index.
//!
//! Each table has 512 slots. A slot records which mapping owns its whole span,
//! or points at a child table one level down; it never does both. A mapping
//! that covers an upper-level entry's whole span is recorded in that slot, so a
//! sparse reservation allocates no leaf table. A child is created only where a
//! range boundary falls inside an entry, or when a fault needs a leaf.
//!
//! Every change runs in two phases. [`Vm::materialize`] makes an address a slot
//! boundary at every level. It may allocate, but each child it creates repeats
//! its parent's owner, so it never changes which mapping owns a page, and a
//! failure needs only [`Vm::unsplit`]. [`Vm::assign`] then sets owners over a
//! range whose boundaries are already materialized, and never allocates.
//! Four-level x86_64 geometry with 4 KiB base pages. The Arm 16 KiB geometry
//! (§6.6) is a later variant.

use crate::{CensusFault, MappingId, PAGE, RegionId, SpaceId, Vm, VmError};
use fos_frame_sync::AllocBudget;

pub(crate) const FANOUT: usize = 512;
pub const LEVELS: u8 = 4;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Slot {
    pub(crate) mapping: Option<MappingId>,
    pub(crate) child: Option<usize>,
}

#[derive(Debug)]
pub(crate) struct Table {
    pub(crate) space: SpaceId,
    /// The address space's home region, charged `PAGE` per table (§9.10).
    pub(crate) payer: RegionId,
    pub(crate) level: u8,
    pub(crate) base: u64,
    pub(crate) slots: [Slot; FANOUT],
}

/// The slot a fault split first, and the owner its new child repeated.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Split {
    table: usize,
    index: usize,
    owner: Option<MappingId>,
}

/// Bytes covered by one slot at `level` (1 is the leaf).
pub const fn slot_span(level: u8) -> u64 {
    PAGE << (9 * (level as u64 - 1))
}

impl Vm {
    fn table(&self, id: usize) -> Option<&Table> {
        self.tables.get(id).and_then(Option::as_ref)
    }

    fn slot_mut(&mut self, table: usize, index: usize) -> Option<&mut Slot> {
        self.tables
            .get_mut(table)
            .and_then(Option::as_mut)
            .map(|t| &mut t.slots[index])
    }

    pub(crate) fn new_table(
        &mut self,
        space: SpaceId,
        level: u8,
        base: u64,
        owner: Option<MappingId>,
        payer: RegionId,
        alloc: &mut AllocBudget,
    ) -> Result<usize, VmError> {
        self.afford(payer, PAGE)?;
        let id = self.tables.len();
        let slot = Slot {
            mapping: owner,
            child: None,
        };
        self.tables.try_push(
            Some(Table {
                space,
                payer,
                level,
                base,
                slots: [slot; FANOUT],
            }),
            alloc,
        )?;
        self.charge(payer, PAGE);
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
        let slot = t.slots[index];
        if let Some(child) = slot.child {
            return Ok(child);
        }
        let (space, level, base) = (
            t.space,
            t.level - 1,
            t.base + index as u64 * slot_span(t.level),
        );
        let child = self.new_table(space, level, base, slot.mapping, t.payer, alloc)?;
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
            let width = slot_span(t.level);
            if addr.is_multiple_of(width) {
                return Ok(first);
            }
            let index = ((addr - t.base) / width) as usize;
            let slot = t.slots[index];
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
        let (base, width) = (t.base, slot_span(t.level));
        let limit = base + FANOUT as u64 * width;
        if end <= base || limit <= start {
            return;
        }
        let first = (start.max(base) - base) / width;
        let last = (end.min(limit) - base).div_ceil(width);
        for i in first as usize..last as usize {
            let entry = base + i as u64 * width;
            let Some(slot) = self.table(table).map(|t| t.slots[i]) else {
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

    fn empty(&self, table: usize) -> bool {
        self.table(table)
            .is_some_and(|t| t.slots.iter().all(|s| *s == Slot::default()))
    }

    /// Release `table` and every table beneath it.
    pub(crate) fn free(&mut self, table: usize) {
        for i in 0..FANOUT {
            if let Some(child) = self.table(table).and_then(|t| t.slots[i].child) {
                self.free(child);
            }
        }
        if let Some(t) = self.tables.get_mut(table).and_then(Option::take) {
            self.refund(t.payer, PAGE);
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
            let slot = t.slots[((addr - t.base) / slot_span(t.level)) as usize];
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
            let index = ((addr - t.base) / slot_span(t.level)) as usize;
            let slot = t.slots[index];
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
        if let Some(child) = self.table(table).and_then(|t| t.slots[index].child) {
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
                .flat_map(|p| p.slots.iter().enumerate().map(move |(i, s)| (p, i, s)))
                .filter(|(_, _, s)| s.child == Some(id))
                .count();
            let payer = self.space(t.space).map(|s| s.home);
            if payer != Ok(t.payer) || (root && (t.level != LEVELS || t.base != 0)) {
                return Err(fault);
            }
            if !root && (parents != 1 || self.empty(id)) {
                return Err(fault);
            }
            for (i, slot) in t.slots.iter().enumerate() {
                let entry = t.base + i as u64 * slot_span(t.level);
                if let Some(child) = slot.child {
                    let ok = slot.mapping.is_none()
                        && self.table(child).is_some_and(|c| {
                            c.level + 1 == t.level && c.base == entry && c.space == t.space
                        });
                    if !ok {
                        return Err(fault);
                    }
                }
                if let Some(owner) = slot.mapping {
                    let covers = self.mapping(owner).is_some_and(|m| {
                        m.space == t.space
                            && m.start <= entry
                            && entry + slot_span(t.level) <= m.end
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
                    t.slots.iter().filter(|s| s.mapping == Some(id)).count() as u64
                        * slot_span(t.level)
                })
                .sum();
            if covered != m.end - m.start {
                return Err(CensusFault::Coverage(id));
            }
        }
        Ok(())
    }
}
