//! Per-root-slot and hierarchical lock-order oracle (`NUC.05`, Plan §9.5:
//! `fos-r0w8`, `fos-5z37`).
//!
//! Enforces DEC-20 / C9 structurally: there is no whole-address-space lock for
//! map, unmap, protect, move, or fault operations. Operations lock only the
//! root slots covering their range in strict ascending `(space, slot)` order.
//!
//! Strict global lock hierarchy (no cycles / no lock inversion):
//!   rank 1: `RootSlot { space, slot }`  — ascending `(space.0, slot)`
//!   rank 2: `ObjectReverse(object)`     — ascending `object.0`
//!   rank 3: `FrameGuard(frame)`         — ascending frame key
//!
//! Reverse walks (`fos-5z37`) MUST release `ObjectReverse` completely before
//! acquiring any `RootSlot` lock. Acquiring `RootSlot` while holding
//! `ObjectReverse` is recorded as a `LockViolation::Inversion` and fails
//! `Vm::census()`.
//!
//! Fixed-capacity inline storage ensures oracle recording never allocates from
//! `AllocBudget` and therefore never perturbs fallible-allocation rollback tests.

use crate::{FrameId, ObjectId, SpaceId};

pub const MAX_RECORDED_LOCKS: usize = 64;
pub const MAX_HELD_LOCKS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockKind {
    RootSlot { space: SpaceId, slot: u16 },
    ObjectReverse(ObjectId),
    FrameGuard(FrameId),
}

impl LockKind {
    const fn rank(self) -> u8 {
        match self {
            Self::RootSlot { .. } => 1,
            Self::ObjectReverse(_) => 2,
            Self::FrameGuard(_) => 3,
        }
    }

    const fn key(self) -> (u8, u64, u64) {
        match self {
            Self::RootSlot { space, slot } => (1, space.0 as u64, slot as u64),
            Self::ObjectReverse(obj) => (2, obj.0 as u64, 0),
            Self::FrameGuard(FrameId::Model(id)) => (3, 0, id as u64),
            Self::FrameGuard(FrameId::Physical(addr)) => (3, 1, addr),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockViolation {
    /// Attempted to acquire a lower-rank lock while holding a higher-rank lock
    /// (for example, `RootSlot` while holding `ObjectReverse`).
    Inversion { held: LockKind, requested: LockKind },
    /// Attempted to acquire locks of the same rank out of strict ascending order
    /// (or re-acquire an already-held lock).
    OutOfOrder { held: LockKind, requested: LockKind },
    /// Fixed inline lock-oracle storage was exhausted without coalescing; fail closed
    /// rather than silently dropping a held lock from hierarchy enforcement.
    CapacityExceeded { requested: LockKind },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockEntry {
    RootRange {
        space: SpaceId,
        start: u16,
        end: u16,
    },
    Single(LockKind),
}

impl LockEntry {
    const fn rank(self) -> u8 {
        match self {
            Self::RootRange { .. } => 1,
            Self::Single(k) => k.rank(),
        }
    }

    const fn contains(self, lock: LockKind) -> bool {
        match (self, lock) {
            (
                Self::RootRange { space, start, end },
                LockKind::RootSlot {
                    space: s,
                    slot,
                },
            ) => space.0 == s.0 && slot >= start && slot <= end,
            (Self::Single(k), l) => k.key().0 == l.key().0 && k.key().1 == l.key().1 && k.key().2 == l.key().2,
            _ => false,
        }
    }

    const fn max_lock(self) -> LockKind {
        match self {
            Self::RootRange { space, end, .. } => LockKind::RootSlot { space, slot: end },
            Self::Single(k) => k,
        }
    }

    const fn from_lock(lock: LockKind) -> Self {
        match lock {
            LockKind::RootSlot { space, slot } => Self::RootRange {
                space,
                start: slot,
                end: slot,
            },
            other => Self::Single(other),
        }
    }
}

/// Coalesced inline snapshot of all locks acquired during a single operation.
/// Contiguous `RootSlot` ranges (up to all 2048 slots on 16 KiB) occupy a single
/// entry, preventing silent truncation on large sparse mappings.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockSnapshot {
    entries: [Option<LockEntry>; MAX_RECORDED_LOCKS],
    len: usize,
    overflowed: bool,
}

impl Default for LockSnapshot {
    fn default() -> Self {
        Self {
            entries: [None; MAX_RECORDED_LOCKS],
            len: 0,
            overflowed: false,
        }
    }
}

impl LockSnapshot {
    fn record(&mut self, lock: LockKind) {
        if let LockKind::RootSlot { space, slot } = lock {
            for entry in self.entries[..self.len].iter_mut().flatten() {
                if let LockEntry::RootRange {
                    space: s,
                    start,
                    end,
                } = entry
                    && *s == space
                {
                    if slot >= *start && slot <= *end {
                        return;
                    }
                    if end.checked_add(1) == Some(slot) {
                        *end = slot;
                        return;
                    }
                    if slot.checked_add(1) == Some(*start) {
                        *start = slot;
                        return;
                    }
                }
            }
        } else if self.entries[..self.len]
            .iter()
            .flatten()
            .any(|e| e.contains(lock))
        {
            return;
        }
        if self.len < MAX_RECORDED_LOCKS {
            self.entries[self.len] = Some(LockEntry::from_lock(lock));
            self.len += 1;
        } else {
            self.overflowed = true;
        }
    }

    pub fn contains(&self, lock: LockKind) -> bool {
        self.entries[..self.len]
            .iter()
            .flatten()
            .any(|e| e.contains(lock))
    }

    pub fn overflowed(&self) -> bool {
        self.overflowed
    }

    /// True iff both snapshots are complete (not overflowed) and share no `RootSlot` lock.
    pub fn root_slots_disjoint(&self, other: &Self) -> bool {
        if self.overflowed || other.overflowed {
            return false;
        }
        for ea in self.entries[..self.len].iter().flatten() {
            let LockEntry::RootRange {
                space: sa,
                start: a0,
                end: a1,
            } = *ea
            else {
                continue;
            };
            for eb in other.entries[..other.len].iter().flatten() {
                if let LockEntry::RootRange {
                    space: sb,
                    start: b0,
                    end: b1,
                } = *eb
                    && sa == sb
                    && a0 <= b1
                    && b0 <= a1
                {
                    return false;
                }
            }
        }
        true
    }
}

#[derive(Clone, Debug)]
pub struct LockOracle {
    held: [Option<LockEntry>; MAX_HELD_LOCKS],
    held_len: usize,
    last_op: [Option<LockKind>; MAX_RECORDED_LOCKS],
    last_op_len: usize,
    last_snapshot: LockSnapshot,
    violation: Option<LockViolation>,
}

impl Default for LockOracle {
    fn default() -> Self {
        Self {
            held: [None; MAX_HELD_LOCKS],
            held_len: 0,
            last_op: [None; MAX_RECORDED_LOCKS],
            last_op_len: 0,
            last_snapshot: LockSnapshot::default(),
            violation: None,
        }
    }
}

impl LockOracle {
    pub fn begin_op(&mut self) {
        self.last_op = [None; MAX_RECORDED_LOCKS];
        self.last_op_len = 0;
        self.last_snapshot = LockSnapshot::default();
    }

    pub fn acquire(&mut self, lock: LockKind) {
        if self.violation.is_none() {
            for entry in self.held[..self.held_len].iter().flatten().copied() {
                if lock.rank() < entry.rank() {
                    self.violation = Some(LockViolation::Inversion {
                        held: entry.max_lock(),
                        requested: lock,
                    });
                    break;
                }
                if lock.rank() == entry.rank() {
                    let held_max = entry.max_lock();
                    if entry.contains(lock) || lock.key() <= held_max.key() {
                        self.violation = Some(LockViolation::OutOfOrder {
                            held: held_max,
                            requested: lock,
                        });
                        break;
                    }
                }
            }
        }
        let mut coalesced = false;
        if let LockKind::RootSlot { space, slot } = lock
            && self.held_len > 0
            && let Some(LockEntry::RootRange {
                space: s,
                end,
                ..
            }) = &mut self.held[self.held_len - 1]
            && *s == space
            && end.checked_add(1) == Some(slot)
        {
            *end = slot;
            coalesced = true;
        }
        if !coalesced {
            if self.held_len < MAX_HELD_LOCKS {
                self.held[self.held_len] = Some(LockEntry::from_lock(lock));
                self.held_len += 1;
            } else if self.violation.is_none() {
                self.violation = Some(LockViolation::CapacityExceeded { requested: lock });
            }
        }
        self.last_snapshot.record(lock);
        if self.last_op_len < MAX_RECORDED_LOCKS
            && !self.last_op[..self.last_op_len]
                .iter()
                .flatten()
                .any(|&k| k == lock)
        {
            self.last_op[self.last_op_len] = Some(lock);
            self.last_op_len += 1;
        }
    }

    pub fn release(&mut self, lock: LockKind) {
        if let LockKind::RootSlot { space, slot } = lock {
            if let Some(pos) = self.held[..self.held_len].iter().rposition(|e| {
                matches!(
                    e,
                    Some(LockEntry::RootRange { space: s, start, end })
                        if *s == space && slot >= *start && slot <= *end
                )
            }) {
                let Some(LockEntry::RootRange { start, end, .. }) = self.held[pos] else {
                    return;
                };
                if start == end {
                    for i in pos..self.held_len.saturating_sub(1) {
                        self.held[i] = self.held[i + 1];
                    }
                    self.held_len -= 1;
                    self.held[self.held_len] = None;
                } else if slot == start {
                    self.held[pos] = Some(LockEntry::RootRange {
                        space,
                        start: start + 1,
                        end,
                    });
                } else if slot == end {
                    self.held[pos] = Some(LockEntry::RootRange {
                        space,
                        start,
                        end: end - 1,
                    });
                } else if self.held_len < MAX_HELD_LOCKS {
                    // Split range `[start..=end]` into `[start..=slot-1]` and `[slot+1..=end]`.
                    for i in (pos + 1..self.held_len).rev() {
                        self.held[i + 1] = self.held[i];
                    }
                    self.held[pos] = Some(LockEntry::RootRange {
                        space,
                        start,
                        end: slot - 1,
                    });
                    self.held[pos + 1] = Some(LockEntry::RootRange {
                        space,
                        start: slot + 1,
                        end,
                    });
                    self.held_len += 1;
                } else if self.violation.is_none() {
                    self.violation = Some(LockViolation::CapacityExceeded { requested: lock });
                }
            }
            return;
        }
        if let Some(pos) = self.held[..self.held_len]
            .iter()
            .rposition(|s| *s == Some(LockEntry::Single(lock)))
        {
            for i in pos..self.held_len.saturating_sub(1) {
                self.held[i] = self.held[i + 1];
            }
            self.held_len -= 1;
            self.held[self.held_len] = None;
        }
    }

    pub fn release_all_held(&mut self) {
        for slot in &mut self.held[..self.held_len] {
            *slot = None;
        }
        self.held_len = 0;
    }

    pub fn is_holding(&self, lock: LockKind) -> bool {
        self.held[..self.held_len]
            .iter()
            .flatten()
            .any(|e| e.contains(lock))
    }

    pub fn violation(&self) -> Option<LockViolation> {
        self.violation
    }

    pub fn last_op_locks(&self) -> [Option<LockKind>; MAX_RECORDED_LOCKS] {
        self.last_op
    }

    pub fn last_op_len(&self) -> usize {
        self.last_op_len
    }

    pub fn last_op_snapshot(&self) -> LockSnapshot {
        self.last_snapshot
    }

    /// True if two recorded lock sets share no `RootSlot` lock.
    pub fn root_slots_disjoint(
        a: &[Option<LockKind>],
        a_len: usize,
        b: &[Option<LockKind>],
        b_len: usize,
    ) -> bool {
        for la in a[..a_len].iter().flatten() {
            if matches!(la, LockKind::RootSlot { .. })
                && b[..b_len].iter().flatten().any(|lb| lb == la)
            {
                return false;
            }
        }
        true
    }
}
