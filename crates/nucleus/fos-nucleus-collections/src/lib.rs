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
//!   - `Slots<T>`, `Chain<T>`: slots that never move, and lists in them (`fos-twuo4`).
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

pub mod slots;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use fos_frame_sync::{AllocBudget, EpochDomain, ReadGuard, ReclaimQueue, SyncError, YieldHook};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionError {
    AllocFailed,
    IndexOutOfBounds,
    KeyOutOfRange,
    SlotsExhausted,
    DirectoryMismatch,
    GenerationExhausted,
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

/// A refused insertion hands the offered value back with the reason, so the
/// caller keeps ownership and can retry or release it on its own path.
#[derive(Debug, Eq, PartialEq)]
pub struct Refused<T> {
    pub error: CollectionError,
    pub value: T,
}

impl<T> From<Refused<T>> for CollectionError {
    fn from(refused: Refused<T>) -> Self {
        refused.error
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

    /// Borrow distinct entries without copying either or exposing vector growth.
    pub fn get_pair_mut(&mut self, a: usize, b: usize) -> Option<(&mut T, &mut T)> {
        let [first, second] = self.inner.get_disjoint_mut([a, b]).ok()?;
        Some((first, second))
    }

    /// Fund the next `additional` pushes before a caller publishes any state.
    /// A failed reservation leaves the vector unchanged.
    pub fn try_reserve(
        &mut self,
        additional: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        if additional > self.inner.capacity() - self.inner.len() {
            budget.charge()?;
            self.inner
                .try_reserve(additional)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        Ok(())
    }

    /// As [`Self::try_reserve`], but without room to spare. For lists that seldom grow:
    /// each growth may move the whole list.
    pub fn try_reserve_exact(
        &mut self,
        additional: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        if additional > self.inner.capacity() - self.inner.len() {
            budget.charge()?;
            self.inner
                .try_reserve_exact(additional)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        Ok(())
    }

    /// Push one element, handing it back in `Refused` if growth is refused.
    pub fn try_push_owned(&mut self, value: T, budget: &mut AllocBudget) -> Result<(), Refused<T>> {
        if let Err(error) = self.try_reserve(1, budget) {
            return Err(Refused { error, value });
        }
        self.inner.push(value);
        Ok(())
    }

    /// Push one element fallibly. Charges `budget` only when growing capacity.
    /// A refused value is dropped; `try_push_owned` returns it instead.
    pub fn try_push(&mut self, value: T, budget: &mut AllocBudget) -> Result<(), CollectionError> {
        self.try_push_owned(value, budget)
            .map_err(|refused| refused.error)
    }

    /// Preserve relative order. Validate and fund the shift before moving any
    /// element, handing the value back in `Refused` on either refusal.
    pub fn try_insert_owned(
        &mut self,
        index: usize,
        value: T,
        budget: &mut AllocBudget,
    ) -> Result<(), Refused<T>> {
        let funded = if index > self.len() {
            Err(CollectionError::IndexOutOfBounds)
        } else {
            self.try_reserve(1, budget)
        };
        if let Err(error) = funded {
            return Err(Refused { error, value });
        }
        self.inner.insert(index, value);
        Ok(())
    }

    /// Preserve relative order. A refused value is dropped; `try_insert_owned`
    /// returns it instead.
    pub fn try_insert(
        &mut self,
        index: usize,
        value: T,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        self.try_insert_owned(index, value, budget)
            .map_err(|refused| refused.error)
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
        self.try_reserve(slice.len(), budget)?;
        self.inner.extend_from_slice(slice);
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

    /// Remove a contiguous run, preserving both neighbors' order without allocating.
    pub fn try_remove_range(
        &mut self,
        range: core::ops::Range<usize>,
    ) -> Result<(), CollectionError> {
        if range.start > range.end || range.end > self.len() {
            return Err(CollectionError::IndexOutOfBounds);
        }
        drop(self.inner.drain(range));
        Ok(())
    }

    /// Move all of `other` to the end, if there is room for it already.
    pub fn take_all(&mut self, other: &mut Self) -> bool {
        let fits = other.len() <= self.capacity() - self.len();
        if fits {
            self.inner.append(&mut other.inner);
        }
        fits
    }

    pub fn clear(&mut self) {
        self.inner.clear();
    }

    /// Drop every element that `keep` refuses, in order, without allocating.
    pub fn retain(&mut self, keep: impl FnMut(&T) -> bool) {
        self.inner.retain(keep);
    }
}

impl FallibleVec<u8> {
    /// Append zero bytes without requesting spare capacity. A caller that
    /// charges each byte of a buffer can fund the exact difference up front.
    pub fn try_extend_zeroed(
        &mut self,
        additional: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), CollectionError> {
        if additional > self.capacity() - self.len() {
            budget.charge()?;
            self.inner
                .try_reserve_exact(additional)
                .map_err(|_| CollectionError::AllocFailed)?;
        }
        // The reservation above bounds the sum and covers the entire fill.
        self.inner.resize(self.len() + additional, 0);
        Ok(())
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

    /// Forget every pair and keep the memory.
    pub fn clear(&mut self) {
        self.entries.clear();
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

    /// Insert or update a key-value pair, handing both back in `Refused` if a new
    /// key's growth is refused. Updating an existing key performs ZERO allocations
    /// and returns the old value. Inserting a new key reserves capacity before
    /// shifting or mutating, preserving the exact pre-op snapshot on failure.
    pub fn try_insert_owned(
        &mut self,
        key: K,
        value: V,
        budget: &mut AllocBudget,
    ) -> Result<Option<V>, Refused<(K, V)>> {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => Ok(Some(core::mem::replace(&mut self.entries[idx].1, value))),
            Err(insert_idx) => {
                if self.entries.len() == self.entries.capacity() {
                    let funded = budget
                        .charge()
                        .map_err(CollectionError::from)
                        .and_then(|()| {
                            self.entries
                                .try_reserve(1)
                                .map_err(|_| CollectionError::AllocFailed)
                        });
                    if let Err(error) = funded {
                        return Err(Refused {
                            error,
                            value: (key, value),
                        });
                    }
                }
                self.entries.insert(insert_idx, (key, value));
                Ok(None)
            }
        }
    }

    /// Insert or update a key-value pair. A refused pair is dropped;
    /// `try_insert_owned` returns it instead.
    pub fn try_insert(
        &mut self,
        key: K,
        value: V,
        budget: &mut AllocBudget,
    ) -> Result<Option<V>, CollectionError> {
        self.try_insert_owned(key, value, budget)
            .map_err(|refused| refused.error)
    }

    /// Remove a key if present. Performs ZERO allocations.
    pub fn remove(&mut self, key: &K) -> Option<V> {
        let idx = self.entries.binary_search_by(|(k, _)| k.cmp(key)).ok()?;
        Some(self.entries.remove(idx).1)
    }
}

// ---------------------------------------------------------------------------
// 2-Level Sparse Lock-Free Lookup Radix Tree with Epoch Reclamation (`fos-e6n`)
// ---------------------------------------------------------------------------

pub const RADIX_FANOUT: usize = 64;
const ENTRY_PRESENT: u64 = 1u64 << 63;
const SLOT_IDX_BITS: u32 = 16;
const SLOT_IDX_MASK: u64 = (1u64 << SLOT_IDX_BITS) - 1;
const GEN_MASK: u64 = (1u64 << 47) - 1;

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

fn pack_dir_entry(slot_idx: usize, generation: u64) -> Result<u64, CollectionError> {
    if (slot_idx as u64) > SLOT_IDX_MASK {
        return Err(CollectionError::Sync(SyncError::InvalidSlotIndex));
    }
    if generation == 0 || generation > GEN_MASK {
        return Err(CollectionError::GenerationExhausted);
    }
    Ok(ENTRY_PRESENT | (generation << SLOT_IDX_BITS) | ((slot_idx as u64) & SLOT_IDX_MASK))
}

fn unpack_dir_entry(raw: u64) -> Option<(usize, u64)> {
    if (raw & ENTRY_PRESENT) == 0 {
        return None;
    }
    let slot_idx = (raw & SLOT_IDX_MASK) as usize;
    let generation = (raw >> SLOT_IDX_BITS) & GEN_MASK;
    Some((slot_idx, generation))
}

struct RadixLeaf {
    entries: [AtomicU64; RADIX_FANOUT],
}

impl RadixLeaf {
    fn new_empty() -> Self {
        Self {
            entries: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}

/// Shared read-capable half of the 2-level sparse 64x64 radix tree (`Sync`, lock-free
/// zero-allocation `lookup` under `ReadGuard`).
pub struct RadixDirectory {
    id: u64,
    key_limit: usize,
    root: Box<[AtomicUsize]>,
    leaves: Box<[RadixLeaf]>,
    domain: EpochDomain,
    writer_claimed: AtomicBool,
}

/// Upper bound on tracked epoch slots per `RadixDirectory` (`EpochDomain` capacity limit).
pub const MAX_EPOCH_SLOTS: usize = 4096;

impl RadixDirectory {
    pub fn try_new(
        key_limit: usize,
        max_readers: usize,
        max_slots: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, CollectionError> {
        if key_limit == 0
            || key_limit > RADIX_FANOUT * RADIX_FANOUT
            || max_readers == 0
            || max_readers > 256
            || max_slots == 0
            || max_slots > MAX_EPOCH_SLOTS
        {
            return Err(CollectionError::Sync(SyncError::InvalidCapacity));
        }
        let num_roots = key_limit.div_ceil(RADIX_FANOUT);
        let max_leaves = num_roots;

        budget.charge()?;
        let mut root = Vec::new();
        root.try_reserve_exact(num_roots)
            .map_err(|_| CollectionError::AllocFailed)?;
        for _ in 0..num_roots {
            root.push(AtomicUsize::new(0));
        }

        budget.charge()?;
        let mut leaves = Vec::new();
        leaves
            .try_reserve_exact(max_leaves)
            .map_err(|_| CollectionError::AllocFailed)?;
        for _ in 0..max_leaves {
            leaves.push(RadixLeaf::new_empty());
        }

        budget.charge()?;
        let domain = EpochDomain::try_new(max_readers, max_slots)?;
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        Ok(Self {
            id,
            key_limit,
            root: root.into_boxed_slice(),
            leaves: leaves.into_boxed_slice(),
            domain,
            writer_claimed: AtomicBool::new(false),
        })
    }

    pub fn id(&self) -> u64 {
        self.id
    }

    pub fn key_limit(&self) -> usize {
        self.key_limit
    }

    pub fn allocated_leaf_count(&self) -> usize {
        self.root
            .iter()
            .filter(|r| r.load(Ordering::Acquire) != 0)
            .count()
    }

    /// Pin a reader slot on the underlying `EpochDomain`.
    pub fn pin(
        &self,
        reader_slot: usize,
        hook: &dyn YieldHook,
    ) -> Result<ReadGuard<'_>, CollectionError> {
        Ok(self.domain.pin(reader_slot, hook)?)
    }

    /// Lock-free, ZERO-ALLOCATION 2-level sparse lookup of `key` under a pinned `ReadGuard`.
    pub fn lookup(
        &self,
        guard: &ReadGuard<'_>,
        key: usize,
        hook: &dyn YieldHook,
    ) -> Result<Option<u64>, CollectionError> {
        if !guard.belongs_to(&self.domain) {
            return Err(CollectionError::DirectoryMismatch);
        }
        if key >= self.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        let root_idx = key / RADIX_FANOUT;
        let leaf_off = key % RADIX_FANOUT;
        hook.yield_at("radix_lookup_root");
        let leaf_tag = self.root[root_idx].load(Ordering::Acquire);
        if leaf_tag == 0 {
            return Ok(None);
        }
        hook.yield_at("radix_lookup_leaf");
        let raw = self.leaves[leaf_tag - 1].entries[leaf_off].load(Ordering::Acquire);
        let Some((slot_idx, expected_gen)) = unpack_dir_entry(raw) else {
            return Ok(None);
        };
        hook.yield_at("radix_lookup_slot");
        let value = guard.read_slot(slot_idx, expected_gen)?;
        Ok(Some(value))
    }
}

const FREE_BITMAP_WORDS: usize = MAX_EPOCH_SLOTS.div_ceil(64);

/// Single-writer mutator bound by unique `dir_id` to a `RadixDirectory`.
/// Manages lazy leaf activation, slot allocation, pre-reserved epoch retirement,
/// and generation-safe slot reuse.
pub struct RadixWriter {
    dir_id: u64,
    free_slots: Vec<usize>,
    free_bitmap: [u64; FREE_BITMAP_WORDS],
    slot_values: Box<[u64]>,
    reclaim_queue: ReclaimQueue,
    next_leaf: usize,
    max_leaves: usize,
    max_slots: usize,
}

impl RadixWriter {
    #[inline]
    fn is_free(&self, idx: usize) -> bool {
        (self.free_bitmap[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    #[inline]
    fn set_free(&mut self, idx: usize, free: bool) {
        let mask = 1u64 << (idx % 64);
        if free {
            self.free_bitmap[idx / 64] |= mask;
        } else {
            self.free_bitmap[idx / 64] &= !mask;
        }
    }

    /// Construct a single writer bound to `dir`, pre-allocating slot tracking and reclaim headroom.
    /// Each `RadixDirectory` may be bound to at most one `RadixWriter` over its lifetime so writer
    /// private state (`next_leaf`, `free_slots`, `slot_values`, `reclaim_queue`) can never alias
    /// or diverge from `dir`.
    pub fn try_for_directory(
        dir: &RadixDirectory,
        budget: &mut AllocBudget,
    ) -> Result<Self, CollectionError> {
        if dir.writer_claimed.load(Ordering::Acquire) {
            return Err(CollectionError::DirectoryMismatch);
        }
        let max_slots = dir.domain.slot_count();
        if max_slots > MAX_EPOCH_SLOTS {
            return Err(CollectionError::Sync(SyncError::InvalidCapacity));
        }
        let max_leaves = dir.leaves.len();
        budget.charge()?;
        let mut free_slots = Vec::new();
        free_slots
            .try_reserve_exact(max_slots)
            .map_err(|_| CollectionError::AllocFailed)?;
        let mut free_bitmap = [0u64; FREE_BITMAP_WORDS];
        for idx in (0..max_slots).rev() {
            free_slots.push(idx);
            free_bitmap[idx / 64] |= 1u64 << (idx % 64);
        }
        budget.charge()?;
        let mut slot_values = Vec::new();
        slot_values
            .try_reserve_exact(max_slots)
            .map_err(|_| CollectionError::AllocFailed)?;
        slot_values.extend(core::iter::repeat_n(0, max_slots));
        let reclaim_queue = ReclaimQueue::try_with_capacity(max_slots, budget)?;
        if dir
            .writer_claimed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return Err(CollectionError::DirectoryMismatch);
        }
        Ok(Self {
            dir_id: dir.id,
            free_slots,
            free_bitmap,
            slot_values: slot_values.into_boxed_slice(),
            reclaim_queue,
            next_leaf: 0,
            max_leaves,
            max_slots,
        })
    }

    pub fn pending_reclaim_len(&self) -> usize {
        self.reclaim_queue.pending_len()
    }

    pub fn free_slot_count(&self) -> usize {
        self.free_slots.len()
    }

    /// Insert or replace `key -> value`. Lazily activates the target 64-entry leaf bucket,
    /// reserves retirement headroom BEFORE swapping the atomic leaf word, and retires any
    /// replaced slot into `ReclaimQueue` with zero post-swap allocation.
    pub fn try_insert(
        &mut self,
        dir: &RadixDirectory,
        key: usize,
        value: u64,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<Option<u64>, CollectionError> {
        if dir.id != self.dir_id {
            return Err(CollectionError::DirectoryMismatch);
        }
        if key >= dir.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        self.reclaim(dir, hook);

        let Some(new_slot) = self.free_slots.last().copied() else {
            return Err(CollectionError::SlotsExhausted);
        };
        if (new_slot as u64) > SLOT_IDX_MASK {
            return Err(CollectionError::Sync(SyncError::InvalidSlotIndex));
        }

        let root_idx = key / RADIX_FANOUT;
        let leaf_off = key % RADIX_FANOUT;
        let existing_leaf_tag = dir.root[root_idx].load(Ordering::Acquire);

        let old_entry = if existing_leaf_tag != 0 {
            let old_raw =
                dir.leaves[existing_leaf_tag - 1].entries[leaf_off].load(Ordering::Acquire);
            unpack_dir_entry(old_raw)
        } else {
            None
        };

        // Check lazy leaf activation capacity & budget BEFORE any mutation!
        let need_new_leaf = existing_leaf_tag == 0;
        if need_new_leaf {
            if self.next_leaf >= self.max_leaves {
                return Err(CollectionError::SlotsExhausted);
            }
            budget.charge()?;
        }

        // Pre-reserve retirement queue entry BEFORE publishing or swapping the leaf entry!
        let old_val = if let Some((old_slot, _old_gen)) = old_entry {
            self.reclaim_queue.try_reserve_one(budget)?;
            Some(self.slot_values[old_slot])
        } else {
            None
        };

        // Publish new value slot first (still invisible in radix directory if this fails).
        self.free_slots.pop();
        self.set_free(new_slot, false);
        let new_gen = match dir.domain.publish_slot(new_slot, value, hook) {
            Ok(g) => g,
            Err(err) => {
                self.free_slots.push(new_slot);
                self.set_free(new_slot, true);
                return Err(err.into());
            }
        };
        let packed = match pack_dir_entry(new_slot, new_gen) {
            Ok(p) => p,
            Err(err) => {
                // Slot was published but never exposed; ensure reclaim headroom exists
                // even on a fresh insert (`old_entry.is_none()`) so `new_slot` is not leaked.
                if old_entry.is_none() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "only a slot whose generations are used up gets here; without room it is not used again"
                    )]
                    let _ = self.reclaim_queue.try_reserve_one(budget);
                }
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "no reader has seen this slot, and one that is not retired is only not used again"
                )]
                let _ = self
                    .reclaim_queue
                    .retire_reserved(&dir.domain, new_slot, new_gen, hook);
                return Err(err);
            }
        };
        self.slot_values[new_slot] = value;

        let leaf_idx = if need_new_leaf {
            let lid = self.next_leaf;
            self.next_leaf += 1;
            dir.leaves[lid].entries[leaf_off].store(packed, Ordering::Release);
            hook.yield_at("radix_publish_leaf");
            dir.root[root_idx].store(lid + 1, Ordering::Release);
            lid
        } else {
            let lid = existing_leaf_tag - 1;
            hook.yield_at("radix_insert_swap");
            dir.leaves[lid].entries[leaf_off].store(packed, Ordering::Release);
            lid
        };
        let _ = leaf_idx;

        if let Some((old_slot, old_gen)) = old_entry {
            self.reclaim_queue
                .retire_reserved(&dir.domain, old_slot, old_gen, hook)?;
        }
        Ok(old_val)
    }

    /// Delete `key` if present, reserving retirement headroom BEFORE unlinking.
    pub fn remove(
        &mut self,
        dir: &RadixDirectory,
        key: usize,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<bool, CollectionError> {
        if dir.id != self.dir_id {
            return Err(CollectionError::DirectoryMismatch);
        }
        if key >= dir.key_limit {
            return Err(CollectionError::KeyOutOfRange);
        }
        let root_idx = key / RADIX_FANOUT;
        let leaf_off = key % RADIX_FANOUT;
        let leaf_tag = dir.root[root_idx].load(Ordering::Acquire);
        if leaf_tag == 0 {
            return Ok(false);
        }
        let old_raw = dir.leaves[leaf_tag - 1].entries[leaf_off].load(Ordering::Acquire);
        let Some((old_slot, old_gen)) = unpack_dir_entry(old_raw) else {
            return Ok(false);
        };
        // Pre-reserve retirement queue entry BEFORE unlinking from leaf!
        self.reclaim_queue.try_reserve_one(budget)?;
        hook.yield_at("radix_remove_unlink");
        dir.leaves[leaf_tag - 1].entries[leaf_off].store(0, Ordering::Release);
        self.reclaim_queue
            .retire_reserved(&dir.domain, old_slot, old_gen, hook)?;
        Ok(true)
    }

    /// Reclaim every safely retired slot whose `retire_epoch < min_pinned_epoch` and
    /// return freed slot indices to `self.free_slots`. Zero heap allocations!
    pub fn reclaim(&mut self, dir: &RadixDirectory, hook: &dyn YieldHook) -> usize {
        if dir.id != self.dir_id {
            return 0;
        }
        let count = self.reclaim_queue.try_reclaim(&dir.domain, hook);
        if count > 0 {
            for idx in 0..self.max_slots {
                if dir.domain.slot_is_free(idx) == Some(true) && !self.is_free(idx) {
                    self.set_free(idx, true);
                    self.free_slots.push(idx);
                }
            }
        }
        count
    }
}
