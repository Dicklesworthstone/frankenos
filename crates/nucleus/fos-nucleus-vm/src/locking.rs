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
}

#[derive(Clone, Debug)]
pub struct LockOracle {
    held: [Option<LockKind>; MAX_HELD_LOCKS],
    held_len: usize,
    last_op: [Option<LockKind>; MAX_RECORDED_LOCKS],
    last_op_len: usize,
    violation: Option<LockViolation>,
}

impl Default for LockOracle {
    fn default() -> Self {
        Self {
            held: [None; MAX_HELD_LOCKS],
            held_len: 0,
            last_op: [None; MAX_RECORDED_LOCKS],
            last_op_len: 0,
            violation: None,
        }
    }
}

impl LockOracle {
    pub fn begin_op(&mut self) {
        self.last_op = [None; MAX_RECORDED_LOCKS];
        self.last_op_len = 0;
    }

    pub fn acquire(&mut self, lock: LockKind) {
        if self.violation.is_none() {
            for existing in self.held[..self.held_len].iter().flatten().copied() {
                if lock.rank() < existing.rank() {
                    self.violation = Some(LockViolation::Inversion {
                        held: existing,
                        requested: lock,
                    });
                    break;
                }
                if lock.rank() == existing.rank() && lock.key() <= existing.key() {
                    self.violation = Some(LockViolation::OutOfOrder {
                        held: existing,
                        requested: lock,
                    });
                    break;
                }
            }
        }
        if self.held_len < MAX_HELD_LOCKS {
            self.held[self.held_len] = Some(lock);
            self.held_len += 1;
        }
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
        if let Some(pos) = self.held[..self.held_len]
            .iter()
            .rposition(|s| *s == Some(lock))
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
            .any(|&k| k == lock)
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
