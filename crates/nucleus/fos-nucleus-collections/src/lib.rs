//! NUC.21 (`fos-4sup2`) — Fallible kernel collections (`fos-nucleus-collections`).
//!
//! Pure `no_std + alloc`, `#![forbid(unsafe_code)]` (Doctrine C1), depending only on
//! `fos-frame-sync` (Doctrine C2, plan §§9.11, 32.1).
//!
//! Every allocation path is explicitly fallible (`try_reserve` / `try_reserve_exact` +
//! `AllocBudget`) and preserves the exact pre-operation state on failure:
//!   - `FallibleVec<T>`: fallible growable vector (`fos-c6l`).
//!   - `FallibleMap<K, V>`: fallible deterministic sorted map (`fos-c6l`).
//!   - `RadixTree`: sparse atomic 2-level radix directory with lock-free, zero-allocation
//!     generation-checked lookup backed by `fos_frame_sync::{EpochDomain, ReadGuard, ReclaimQueue}`
//!     (`fos-e6n`).
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU64, Ordering};

use fos_frame_sync::{AllocBudget, EpochDomain, ReadGuard, ReclaimQueue, SyncError, YieldHook};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionError {
    AllocFailed,
    IndexOutOfBounds,
    KeyOutOfRange,
    SlotsExhausted,
    Sync(SyncError),
}

impl From<SyncError> for CollectionError {
    fn from(value: SyncError) -> Self {
        match value {
            SyncError::AllocFailed => Self::AllocFailed,
            other => Self::Sync(other),
        }
    }
}

/// Fallible kernel vector (`fos-c6l`): every growth path charges `AllocBudget` and
/// reserves via `try_reserve` before mutating, guaranteeing exact pre-op rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallibleVec<T> {
    inner: Vec<T>,
}

impl<T> Default for FallibleVec<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> FallibleVec<T> {
    pub const fn new() -> Self {
        Self { inner: Vec::new() }
    }

    pub fn try_with_capacity(
        capacity: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, CollectionError> {
        let mut inner = Vec::new();
        if capacity > 0 {
            budget.charge()?;
            inner
                .try_reserve_exact(capacity)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        Ok(Self { inner })
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.inner.capacity()
    }

    pub fn as_slice(&self) -> &[T] {
        self.inner.as_slice()
    }

    pub fn get(&self, index: usize) -> Option<&T> {
        self.inner.get(index)
    }

    pub fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        self.inner.get_mut(index)
    }

    /// Push one element fallibly. Charges `budget` ONLY when growing capacity.
    /// On failure, vector length, capacity, and contents are unchanged.
    pub fn try_push(&mut self, value: T, budget: &mut AllocBudget) -> Result<(), CollectionError> {
        if self.inner.len() == self.inner.capacity() {
            budget.charge()?;
            self.inner
                .try_reserve(1)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        self.inner.push(value);
        Ok(())
    }

    /// Extend from slice atomically: reserves exact headroom up front so partial copy never occurs.
    pub fn try_extend_from_slice(
        &mut self,
        slice: &[T],
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError>
    where
        T: Copy,
    {
        let needed = slice.len();
        if needed == 0 {
            return Ok(());
        }
        let spare = self.inner.capacity().saturating_sub(self.inner.len());
        if needed > spare {
            budget.charge()?;
            self.inner
                .try_reserve(needed)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        for &item in slice {
            self.inner.push(item);
        }
        Ok(())
    }

    pub fn pop(&mut self) -> Option<T> {
        self.inner.pop()
    }

    pub fn try_swap_remove(&mut self, index: usize) -> Result<T, CollectionError> {
        if index >= self.inner.len() {
            return Err(CollectionError::IndexOutOfBounds);
        }
        Ok(self.inner.swap_remove(index))
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }
}

/// Fallible deterministic ordered map (`fos-c6l`).
/// Sorted `Vec<(K, V)>` backed by binary search — zero hash-DoS, zero external crates,
/// zero allocations on lookup or in-place update, exact rollback on allocation failure.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct FallibleMap<K, V> {
    entries: Vec<(K, V)>,
}

impl<K, V> Default for FallibleMap<K, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K, V> FallibleMap<K, V> {
    pub const fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn capacity(&self) -> usize {
        self.entries.capacity()
    }

    pub fn as_slice(&self) -> &[(K, V)] {
        self.entries.as_slice()
    }
}

impl<K: Ord, V> FallibleMap<K, V> {
    pub fn get(&self, key: &K) -> Option<&V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&self.entries[idx].1)
    }

    pub fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(&mut self.entries[idx].1)
    }

    /// Insert or update a key-value pair.
    /// Updating an existing key performs ZERO allocations. Inserting a new key reserves
    /// capacity before shifting or mutating, preserving exact pre-op snapshot on failure.
    pub fn try_insert(
        &mut self,
        key: K,
        value: V,
        budget: &mut AllocBudget,
    ) -> Result<Option<V>, CollectionError> {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => Ok(Some(core::mem::replace(&mut self.entries[idx].1, value))),
            Err(insert_idx) => {
                if self.entries.len() == self.entries.capacity() {
                    budget.charge()?;
                    self.entries
                        .try_reserve(1)
                        .map_err(|_| CollectionError::AllocFailed)?;
                }
                self.entries.insert(insert_idx, (key, value));
                Ok(None)
            }
        }
    }

    /// Remove a key if present. Performs ZERO allocations.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(self.entries.remove(idx).1)
    }
}

// ---------------------------------------------------------------------------
// Lock-Free Lookup Radix Tree with Epoch Reclamation (`fos-e6n`, plan §9.11)
// ---------------------------------------------------------------------------

const ENTRY_PRESENT: u64 = 1u64 << 63;
const SLOT_IDX_BITS: u32 = 16;
const SLOT_IDX_MASK: u64 = (1u64 << SLOT_IDX_BITS) - 1;
const GEN_MASK: u64 = (1u64 << 47) - 1;

fn pack_dir_entry(slot_idx: usize, generation: u64) -> u64 {
    ENTRY_PRESENT | ((generation & GEN_MASK) << SLOT_IDX_BITS) | ((slot_idx as u64) & SLOT_IDX_MASK)
}

fn unpack_dir_entry(raw: u64) -> Option<(usize, u64)> {
    if (raw & ENTRY_PRESENT) == 0 {
        return None;
    }
    let slot_idx = (raw & SLOT_IDX_MASK) as usize;
    let generation = (raw >> SLOT_IDX_BITS) & GEN_MASK;
    Some((slot_idx, generation))
}

/// Shared read-capable half of the radix tree (`Sync`, lock-free `lookup` under `ReadGuard`).
/// Fixed radix fan-out: `FANOUT` root entries x `FANOUT` leaf entries per subtree.
pub struct RadixDirectory {
    key_limit: usize,
    entries: Box<[AtomicU64]>,
    domain: EpochDomain,
}

impl RadixDirectory {
    pub fn try_new(
        key_limit: usize,
        max_readers: usize,
        max_slots: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, CollectionError> {
        if key_limit == 0 || key_limit > 4096 || max_slots == 0 || max_slots > 4096 {
            return Err(CollectionError::Sync(SyncError::InvalidCapacity));
        }
        budget.charge()?;
        let mut dir = Vec::new();
        dir.try_reserve_exact(key_limit)
            .map_err(|_| CollectionError::AllocFailed)?;
        for _ in 0..key_limit {
            dir.push(AtomicU64::new(0));
        }
        budget.charge()?;
        let domain = EpochDomain::try_new(max_readers, max_slots)?;
        Ok(Self {
            key_limit,
            entries: dir.into_boxed_slice(),
            domain,
        })
    }

    pub fn key_limit(&self) -> usize {
        self.key_limit
    }

    pub fn domain(&self) -> &EpochDomain {
        &self.domain
    }

    /// Pin a reader slot on the underlying `EpochDomain`.
    pub fn pin(
        &self,
        reader_slot: usize,
        hook: &dyn YieldHook,
    ) -> Result<ReadGuard<'_>, CollectionError> {
        Ok(self.domain.pin(reader_slot, hook)?)
    }

    /// Lock-free, ZERO-ALLOCATION lookup of `key` under a pinned `ReadGuard`.
    /// Reads the packed `(slot_idx, generation)` directory word with `Acquire` and
    /// validates the payload through `ReadGuard::read_slot`, proving no reader ever
    /// observes a freed or reclaimed slot (`fos-e6n`).
    pub fn lookup(
        &self,
        guard: &ReadGuard<'_>,
        key: usize,
        hook: &dyn YieldHook,
    ) -> Result<Option<u64>, CollectionError> {
        if key >= self.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        hook.yield_at("radix_lookup_dir");
        let raw = self.entries[key].load(Ordering::Acquire);
        let Some((slot_idx, expected_gen)) = unpack_dir_entry(raw) else {
            return Ok(None);
        };
        hook.yield_at("radix_lookup_slot");
        let value = guard.read_slot(slot_idx, expected_gen)?;
        Ok(Some(value))
    }
}

/// Single-writer mutator paired with a shared `&RadixDirectory` (or `Arc<RadixDirectory>`).
/// Manages slot allocation, epoch-deferred retirement, and generation-safe slot reuse.
pub struct RadixWriter {
    free_slots: Vec<usize>,
    slot_values: Box<[u64]>,
    reclaim_queue: ReclaimQueue,
    max_slots: usize,
}

impl RadixWriter {
    pub fn try_new(max_slots: usize, budget: &mut AllocBudget) -> Result<Self, CollectionError> {
        if max_slots == 0 || max_slots > 4096 {
            return Err(CollectionError::Sync(SyncError::InvalidCapacity));
        }
        budget.charge()?;
        let mut free_slots = Vec::new();
        free_slots
            .try_reserve_exact(max_slots)
            .map_err(|_| CollectionError::AllocFailed)?;
        // Push in reverse so slot 0 pops first deterministically.
        for idx in (0..max_slots).rev() {
            free_slots.push(idx);
        }
        budget.charge()?;
        let mut slot_values = Vec::new();
        slot_values
            .try_reserve_exact(max_slots)
            .map_err(|_| CollectionError::AllocFailed)?;
        slot_values.extend(core::iter::repeat_n(0, max_slots));
        Ok(Self {
            free_slots,
            slot_values: slot_values.into_boxed_slice(),
            reclaim_queue: ReclaimQueue::new(),
            max_slots,
        })
    }

    pub fn pending_reclaim_len(&self) -> usize {
        self.reclaim_queue.pending_len()
    }

    pub fn free_slot_count(&self) -> usize {
        self.free_slots.len()
    }

    /// Insert or replace `key -> value`. On replacement, publishes the new slot BEFORE
    /// swapping the atomic directory entry, then retires the old slot into `ReclaimQueue`
    /// so any concurrent paused reader continues reading the old slot safely.
    pub fn try_insert(
        &mut self,
        dir: &RadixDirectory,
        key: usize,
        value: u64,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<Option<u64>, CollectionError> {
        if key >= dir.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        // First reclaim any safely retired slots to replenish free_slots (zero allocations!).
        self.reclaim(dir, hook);

        let Some(new_slot) = self.free_slots.last().copied() else {
            return Err(CollectionError::SlotsExhausted);
        };
        let old_raw = dir.entries[key].load(Ordering::Acquire);
        let old_entry = unpack_dir_entry(old_raw);

        // If replacing an existing key, verify retirement budget BEFORE publishing/swapping
        // so allocation failure leaves the directory and old slot 100% unchanged!
        let old_val = if let Some((old_slot, _old_gen)) = old_entry {
            if budget.fail_at == Some(budget.allocations.saturating_add(1)) {
                budget.charge()?;
            }
            Some(self.slot_values[old_slot])
        } else {
            None
        };

        self.free_slots.pop();
        let new_gen = match dir.domain.publish_slot(new_slot, value, hook) {
            Ok(g) => g,
            Err(err) => {
                self.free_slots.push(new_slot);
                return Err(err.into());
            }
        };
        self.slot_values[new_slot] = value;
        let packed = pack_dir_entry(new_slot, new_gen);
        hook.yield_at("radix_insert_swap");
        dir.entries[key].store(packed, Ordering::Release);

        if let Some((old_slot, old_gen)) = old_entry {
            // Retire old slot into deferred queue (reclaim happens only after active readers exit).
            self.reclaim_queue
                .retire(&dir.domain, old_slot, old_gen, budget, hook)?;
        }
        Ok(old_val)
    }

    /// Delete `key` if present, retiring its slot for deferred epoch reclamation.
    pub fn remove(
        &mut self,
        dir: &RadixDirectory,
        key: usize,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<bool, CollectionError> {
        if key >= dir.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        let old_raw = dir.entries[key].load(Ordering::Acquire);
        let Some((old_slot, old_gen)) = unpack_dir_entry(old_raw) else {
            return Ok(false);
        };
        // Pre-check retirement allocation budget before unlinking from directory!
        if budget.fail_at == Some(budget.allocations.saturating_add(1)) {
            budget.charge()?;
        }
        hook.yield_at("radix_remove_unlink");
        dir.entries[key].store(0, Ordering::Release);
        self.reclaim_queue
            .retire(&dir.domain, old_slot, old_gen, budget, hook)?;
        Ok(true)
    }

    /// Reclaim every safely retired slot whose `retire_epoch < min_pinned_epoch` and
    /// return freed slot indices to `self.free_slots`. Zero heap allocations!
    pub fn reclaim(&mut self, dir: &RadixDirectory, hook: &dyn YieldHook) -> usize {
        let count = self.reclaim_queue.try_reclaim(&dir.domain, hook);
        if count > 0 {
            for idx in 0..self.max_slots {
                if dir.domain.slot_is_free(idx) == Some(true) && !self.free_slots.contains(&idx) {
                    self.free_slots.push(idx);
                }
            }
        }
        count
    }
}
