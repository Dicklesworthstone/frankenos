//! Per-object reverse mapping index and lock-order-safe reverse walks
//! (`NUC.05`, Plan §9.5, `fos-5z37`).
//!
//! Every live mapping carries a monotonic `generation` and is indexed on its
//! backing object's reverse list. Reverse walks (`reverse_walk_begin` +
//! `reverse_walk_step`) snapshot candidate entries under `ObjectReverse(obj)`,
//! release that lock BEFORE acquiring any `RootSlot` mapping lock, and then
//! revalidate `(mapping_id, space, object, start, end, generation)` under the
//! mapping lock so a concurrent same-address replacement is never clobbered.

use crate::locking::LockKind;
use crate::{
    CensusFault, Mapping, MappingId, ObjectId, Perm, Seed, SpaceId, Vm, VmError, overlaps,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// One entry on an object's reverse mapping list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReverseEntry {
    pub mapping: MappingId,
    pub space: SpaceId,
    pub start: u64,
    pub end: u64,
    pub offset: u64,
    pub generation: u64,
    /// Stable pre-split origin generation so a middle-split `vm_unmap` cannot let
    /// the surviving right half escape an in-flight reverse walk.
    pub origin_gen: u64,
}

impl ReverseEntry {
    /// Whether this mapping still has a page of what was listed here (including after
    /// `vm_move`, `vm_protect`, or middle-split `vm_unmap`).
    fn is_part(&self, object: ObjectId, id: MappingId, m: &Mapping) -> bool {
        (m.space, m.object, m.origin_gen) == (self.space, object, self.origin_gen)
            && (m.moved || id == self.mapping || overlaps((m.start, m.end), (self.start, self.end)))
    }
}

/// Operation applied to each validated mapping during a reverse walk.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReverseAction {
    /// Remove the mapping completely (e.g. object truncation / revocation).
    Unmap,
    /// Downgrade any writable mapping to read-only (`Perm::R`) and invalidate translations.
    WriteProtect,
    /// Invalidate installed translations without removing the mapping.
    InvalidateTranslations,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReverseStepOutcome {
    /// Mapping matched its snapshotted generation and the action was applied.
    Applied {
        mapping: MappingId,
        space: SpaceId,
        start: u64,
    },
    /// Mapping was removed or replaced at the same address before the walk reached it;
    /// the replacement was preserved untouched.
    SkippedStale {
        mapping: MappingId,
        space: SpaceId,
        start: u64,
    },
    /// All snapshotted entries have been processed.
    Done,
}

/// Snapshot cursor for a reverse walk over one object's mappings.
/// Holds NO locks while live (unless `Seed::ReverseWalkLockInversion` is active).
#[derive(Debug)]
pub struct ReverseWalk {
    pub object: ObjectId,
    entries: FallibleVec<ReverseEntry>,
    cursor: usize,
    leaked_reverse_lock: bool,
}

impl ReverseWalk {
    pub fn remaining(&self) -> usize {
        self.entries.len().saturating_sub(self.cursor)
    }
}

impl Vm {
    pub fn object_reverse_entries(&self, object: ObjectId) -> Option<&[ReverseEntry]> {
        self.object_reverse
            .get(object.0)
            .and_then(Option::as_ref)
            .map(|v| v.as_slice())
    }

    pub(crate) fn reverse_init_object(&mut self, alloc: &mut AllocBudget) -> Result<(), VmError> {
        self.object_reverse
            .try_push(Some(FallibleVec::default()), alloc)?;
        Ok(())
    }

    pub(crate) fn reverse_insert(
        &mut self,
        object: ObjectId,
        entry: ReverseEntry,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        let rev_lock = LockKind::ObjectReverse(object);
        self.locks.acquire(rev_lock);
        let res = match self
            .object_reverse
            .get_mut(object.0)
            .and_then(Option::as_mut)
        {
            Some(list) => list.try_push(entry, alloc).map_err(VmError::from),
            None => Err(VmError::Stale),
        };
        self.locks.release(rev_lock);
        res
    }

    pub(crate) fn reverse_remove(&mut self, object: ObjectId, mapping: MappingId) {
        let rev_lock = LockKind::ObjectReverse(object);
        self.locks.acquire(rev_lock);
        if let Some(list) = self
            .object_reverse
            .get_mut(object.0)
            .and_then(Option::as_mut)
            && let Some(pos) = list.as_slice().iter().position(|e| e.mapping == mapping)
        {
            let _removed = list
                .try_swap_remove(pos)
                .expect("reverse-map index returned by position() is in bounds");
        }
        self.locks.release(rev_lock);
    }

    pub(crate) fn reverse_update_span(
        &mut self,
        object: ObjectId,
        mapping: MappingId,
        start: u64,
        end: u64,
        offset: u64,
    ) {
        let rev_lock = LockKind::ObjectReverse(object);
        self.locks.acquire(rev_lock);
        if let Some(list) = self
            .object_reverse
            .get_mut(object.0)
            .and_then(Option::as_mut)
            && let Some(pos) = list.as_slice().iter().position(|e| e.mapping == mapping)
            && let Some(e) = list.get_mut(pos)
        {
            e.start = start;
            e.end = end;
            e.offset = offset;
        }
        self.locks.release(rev_lock);
    }

    /// Phase 1 of a reverse walk (`fos-5z37`): acquire `ObjectReverse(object)`,
    /// snapshot candidate mappings, and release `ObjectReverse(object)` BEFORE
    /// returning so no mapping lock is ever acquired while holding the reverse lock.
    pub fn reverse_walk_begin(
        &mut self,
        object: ObjectId,
        alloc: &mut AllocBudget,
    ) -> Result<ReverseWalk, VmError> {
        self.object(object).ok_or(VmError::Stale)?;
        self.locks.begin_op();
        let rev_lock = LockKind::ObjectReverse(object);
        self.locks.acquire(rev_lock);

        let mut entries = FallibleVec::default();
        let src_len = self
            .object_reverse
            .get(object.0)
            .and_then(Option::as_ref)
            .map_or(0, |v| v.len());
        for i in 0..src_len {
            let entry = self
                .object_reverse
                .get(object.0)
                .and_then(Option::as_ref)
                .and_then(|v| v.get(i))
                .copied();
            if let Some(entry) = entry
                && let Err(e) = entries.try_push(entry, alloc)
            {
                self.locks.release(rev_lock);
                return Err(e.into());
            }
        }

        let leaked_reverse_lock = self.seeded(Seed::ReverseWalkLockInversion);
        if !leaked_reverse_lock {
            // Normal safe path: release ObjectReverse BEFORE any RootSlot lock is acquired.
            self.locks.release(rev_lock);
        }

        Ok(ReverseWalk {
            object,
            entries,
            cursor: 0,
            leaked_reverse_lock,
        })
    }

    /// Phase 2 of a reverse walk (`fos-5z37`): acquire the target space's
    /// `RootSlot` locks in ascending order (with `ObjectReverse` released),
    /// revalidate the snapshotted mapping's generation, and skip any stale
    /// entry so a same-address replacement is preserved intact.
    pub fn reverse_walk_step(
        &mut self,
        walk: &mut ReverseWalk,
        action: ReverseAction,
    ) -> Result<ReverseStepOutcome, VmError> {
        let Some(&entry) = walk.entries.get(walk.cursor) else {
            if walk.leaked_reverse_lock {
                self.locks.release(LockKind::ObjectReverse(walk.object));
                walk.leaked_reverse_lock = false;
            }
            return Ok(ReverseStepOutcome::Done);
        };
        walk.cursor += 1;

        self.locks.begin_op();
        // A `vm_protect` or `vm_move` can have split, joined, or relocated what the walk saw.
        let (mut start, mut end) = (entry.start, entry.end);
        for (mid, m) in self.mappings() {
            if entry.is_part(walk.object, mid, m) {
                (start, end) = (start.min(m.start), end.max(m.end));
            }
        }
        let slots = match self.space(entry.space) {
            Ok(sp) => Some(self.root_slot_range(sp.granule, start, end)),
            Err(_) => None,
        };
        if let Some((first, last)) = slots {
            for slot in first..=last {
                self.locks.acquire(LockKind::RootSlot {
                    space: entry.space,
                    slot,
                });
            }
        }

        let outcome = if self.seeded(Seed::SkipReverseGenerationCheck) {
            // Seeded defect: match by address alone, ignoring generation/object!
            let target = self
                .mappings()
                .find(|(_, m)| m.space == entry.space && m.start == entry.start)
                .map(|(id, _)| id);
            if let Some(mid) = target {
                let Some(m) = self.mapping(mid).copied() else {
                    self.release_root_slot_range(entry.space, slots);
                    return Ok(ReverseStepOutcome::SkippedStale {
                        mapping: entry.mapping,
                        space: entry.space,
                        start: entry.start,
                    });
                };
                match action {
                    ReverseAction::Unmap => {
                        self.drop_mapping(mid);
                    }
                    ReverseAction::WriteProtect => {
                        if m.perm.writable() {
                            if let Some(slot) =
                                self.mappings.get_mut(mid.0).and_then(Option::as_mut)
                            {
                                slot.perm = Perm::R;
                            }
                            self.invalidate(m.space, m.start, m.end);
                        }
                    }
                    ReverseAction::InvalidateTranslations => {
                        self.invalidate(m.space, m.start, m.end);
                    }
                }
                ReverseStepOutcome::Applied {
                    mapping: mid,
                    space: m.space,
                    start: m.start,
                }
            } else {
                ReverseStepOutcome::SkippedStale {
                    mapping: entry.mapping,
                    space: entry.space,
                    start: entry.start,
                }
            }
        } else {
            // Safe path: revalidate space, object, and pre-split `origin_gen` across all
            // surviving pieces that match this entry (including after `vm_move`). All of
            // them are locked in ascending root-slot order. A concurrent trim, split, join,
            // or `vm_move` preserves `origin_gen`, so no page can escape `Unmap`,
            // `WriteProtect`, or `InvalidateTranslations`, while same-address replacements
            // mint a new `origin_gen`.
            let mut first_applied: Option<(MappingId, SpaceId, u64)> = None;
            let total_mappings = self.mappings.len();
            for i in 0..total_mappings {
                let mid = MappingId(i);
                let Some(m) = self.mapping(mid).copied() else {
                    continue;
                };
                if !entry.is_part(walk.object, mid, &m) {
                    continue;
                }
                match action {
                    ReverseAction::Unmap => {
                        self.drop_mapping(mid);
                    }
                    ReverseAction::WriteProtect => {
                        if m.perm.writable() {
                            if let Some(slot) =
                                self.mappings.get_mut(mid.0).and_then(Option::as_mut)
                            {
                                slot.perm = Perm::R;
                            }
                            self.invalidate(m.space, m.start, m.end);
                        }
                    }
                    ReverseAction::InvalidateTranslations => {
                        self.invalidate(m.space, m.start, m.end);
                    }
                }
                if first_applied.is_none() {
                    first_applied = Some((mid, m.space, m.start));
                }
            }
            if let Some((mid, space, start)) = first_applied {
                ReverseStepOutcome::Applied {
                    mapping: mid,
                    space,
                    start,
                }
            } else {
                ReverseStepOutcome::SkippedStale {
                    mapping: entry.mapping,
                    space: entry.space,
                    start: entry.start,
                }
            }
        };

        self.release_root_slot_range(entry.space, slots);
        if walk.cursor >= walk.entries.len() && walk.leaked_reverse_lock {
            self.locks.release(LockKind::ObjectReverse(walk.object));
            walk.leaked_reverse_lock = false;
        }
        Ok(outcome)
    }

    pub(crate) fn release_root_slot_range(&mut self, space: SpaceId, slots: Option<(u16, u16)>) {
        if let Some((first, last)) = slots {
            for slot in (first..=last).rev() {
                self.locks.release(LockKind::RootSlot { space, slot });
            }
        }
    }

    /// Independent two-way reverse-index census (`fos-5z37`, `fos-r0w8`):
    /// every live mapping appears exactly once on its object's reverse list
    /// with matching `(space, start, end, offset, generation)`, and no stale
    /// reverse entry exists on any object.
    pub(crate) fn census_reverse_index(&self) -> Result<(), CensusFault> {
        for (id, m) in self.mappings() {
            let Some(list) = self.object_reverse_entries(m.object) else {
                return Err(CensusFault::ReverseIndex(m.object));
            };
            let matches = list
                .iter()
                .filter(|e| {
                    e.mapping == id
                        && e.space == m.space
                        && e.start == m.start
                        && e.end == m.end
                        && e.offset == m.offset
                        && e.generation == m.generation
                        && e.origin_gen == m.origin_gen
                })
                .count();
            if matches != 1 {
                return Err(CensusFault::ReverseIndex(m.object));
            }
        }
        for (oid, list) in self.object_reverse.as_slice().iter().enumerate() {
            let Some(list) = list else { continue };
            let object = ObjectId(oid);
            if self.object(object).is_none() && !list.is_empty() {
                return Err(CensusFault::ReverseIndex(object));
            }
            for e in list.as_slice() {
                let valid = self.mapping(e.mapping).is_some_and(|m| {
                    m.object == object
                        && m.space == e.space
                        && m.start == e.start
                        && m.end == e.end
                        && m.offset == e.offset
                        && m.generation == e.generation
                        && m.origin_gen == e.origin_gen
                });
                if !valid {
                    return Err(CensusFault::ReverseIndex(object));
                }
            }
        }
        Ok(())
    }
}
