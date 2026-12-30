//! FRM.18 (`fos-4moud`) — Kernel synchronization primitives (`fos-frame-sync`).
//!
//! Pure `no_std + alloc`, zero external crates (Doctrine C2). `unsafe` is denied
//! but for the three ledgered sites of `IrqSpinMutex` (Doctrine C1).
//!
//! Provides:
//!   1. `PubCell`: Release/Acquire atomic payload publication + explicit `Relaxed` mutant
//!      for weak-memory verification (`fos-3s1`, `fos-lmq`).
//!   2. `MpscInbox`: Lock-free multi-producer, single-consumer bounded wake inbox using
//!      Vyukov sequence-stamped atomic slots (`fos-3s1`, plan §8.1).
//!   3. `EpochDomain` + lifetime-bound `ReadGuard<'a>` + `ReclaimQueue`: Epoch-based
//!      deferred reclamation with generation-checked slot reclamation oracle (`fos-tv9`).
//!   4. `CpuLockState` + `SleepingLock` + `AllocBudget`: Per-CPU hold list implementing
//!      the `docs/spec/locking.md` hierarchy, nested IRQ mask save/restore, NMI refusal,
//!      priority inheritance with single-removal cancellation, and fallible allocation
//!      injection at reservation and hold-list boundaries (`fos-e4g`, `fos-tv9`, `fos-pkf`).
//!   5. `IrqSpinLock` lends shared state, `IrqSpinMutex` owns plain data and lends it
//!      exclusively (`fos-gmu0o.8`, `fos-8jmrg`).
#![no_std]
#![deny(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::cell::UnsafeCell;
use core::marker::PhantomData;
use core::mem::ManuallyDrop;
use core::ops::{Deref, DerefMut};
use core::ptr;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};

/// Architectural 4 KiB translation granule exported by Frame (Plan §6.9, DEC-28).
pub const PAGE_SIZE_4K: u64 = 4096;
/// Architectural 16 KiB translation granule exported by Frame (Plan §6.9, FRM.15).
pub const PAGE_SIZE_16K: u64 = 16384;
/// Supported architectural page sizes for dual-granule replay and validation (Plan §6.9).
pub const SUPPORTED_PAGE_SIZES: [u32; 2] = [PAGE_SIZE_4K as u32, PAGE_SIZE_16K as u32];
/// Backend-selected architectural page size (Plan §6.9, DEC-28).
///
/// Code above Frame obtains page sizes from this backend constant (or a runtime
/// `page_size` parameter in lab/multi-granule code) instead of writing literal `4096`.
#[cfg(feature = "page-16k")]
pub const PAGE_SIZE: u64 = PAGE_SIZE_16K;
#[cfg(not(feature = "page-16k"))]
pub const PAGE_SIZE: u64 = PAGE_SIZE_4K;

/// Injectable lab yield hook invoked at synchronization transitions so `fos-lab`
/// can deterministically interleave concurrent schedules.
pub trait YieldHook {
    fn yield_at(&self, point: &'static str);
}

#[derive(Clone, Copy, Debug, Default)]
pub struct NoopYield;

impl YieldHook for NoopYield {
    #[inline]
    fn yield_at(&self, _point: &'static str) {}
}

#[derive(Debug, Default)]
pub struct CountingYield {
    pub count: AtomicUsize,
}

impl YieldHook for CountingYield {
    #[inline]
    fn yield_at(&self, _point: &'static str) {
        self.count.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncError {
    AlreadyPublished,
    /// Another publisher has claimed the cell but its value is not visible yet.
    /// Unlike `AlreadyPublished`, a reader may still find the cell empty.
    PublishInProgress,
    InvalidCapacity,
    InboxFull,
    AllocFailed,
    InvalidReaderSlot,
    ReaderSlotBusy,
    InvalidSlotIndex,
    UseAfterReclaim {
        slot: usize,
        expected_gen: u64,
        actual_gen: u64,
    },
    StaleGeneration {
        slot: usize,
        expected_gen: u64,
        actual_gen: u64,
    },
    SlotNotLive {
        slot: usize,
    },
    HoldListFull,
    LockContextRefused(LockClass),
    LockOrderViolation {
        held: LockClass,
        requested: LockClass,
    },
    ReleaseMismatch {
        top: Option<LockClass>,
        requested: LockClass,
    },
    ReleaseWrongFrame {
        guard_frame: u8,
        current_frame: u8,
    },
    LeakedGuard(LockClass),
    WouldBlock {
        wait: WaitKind,
        blocker: Option<LockClass>,
    },
    IrqNestingOverflow {
        max_depth: u8,
    },
    NotInIrqFrame,
    NotInNmiFrame,
    AlreadyInNmiFrame,
    IrqMasked,
    GenerationExhausted,
    CancelledBeforeAcquire,
    AlreadyWaiting(u64),
    NotWaiting(u64),
    NotOwner {
        expected: Option<u64>,
        actual: u64,
    },
    CannotCancelInsideCriticalSection,
    IrqNotMaskedWhileHeld,
    IrqTakenWhileLockHeld,
}

// ---------------------------------------------------------------------------
// 1. Release/Acquire Atomic Publication (`fos-3s1`, `fos-lmq`)
// ---------------------------------------------------------------------------

const PUB_EMPTY: u8 = 0;
const PUB_CLAIMING: u8 = 1;
const PUB_READY: u8 = 2;

/// Single-shot atomic publication cell verifying Release/Acquire happens-before
/// of non-synchronized payload stores on weak memory models.
pub struct PubCell {
    payload: AtomicU64,
    tag: AtomicU64,
    state: AtomicU8,
}

impl PubCell {
    pub const fn new() -> Self {
        Self {
            payload: AtomicU64::new(0),
            tag: AtomicU64::new(0),
            state: AtomicU8::new(PUB_EMPTY),
        }
    }

    /// Correct Release publication: claims exclusive writer state via CAS BEFORE storing
    /// payload and tag (preventing concurrent-publisher tearing), then publishes with Release.
    /// A loser reports what its claim saw: `AlreadyPublished` once the value is
    /// visible, `PublishInProgress` while the winner has yet to release it.
    pub fn publish(&self, payload: u64, tag: u64, hook: &dyn YieldHook) -> Result<(), SyncError> {
        self.state
            .compare_exchange(
                PUB_EMPTY,
                PUB_CLAIMING,
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .map_err(|seen| match seen {
                PUB_READY => SyncError::AlreadyPublished,
                _ => SyncError::PublishInProgress,
            })?;
        self.payload.store(payload, Ordering::Relaxed);
        self.tag.store(tag, Ordering::Relaxed);
        hook.yield_at("pub_before_release");
        self.state.store(PUB_READY, Ordering::Release);
        Ok(())
    }

    /// Correct Acquire consumption: observes initialized payload & tag once published.
    pub fn try_consume(&self, hook: &dyn YieldHook) -> Option<(u64, u64)> {
        if self.state.load(Ordering::Acquire) != PUB_READY {
            return None;
        }
        hook.yield_at("pub_after_acquire");
        Some((
            self.payload.load(Ordering::Relaxed),
            self.tag.load(Ordering::Relaxed),
        ))
    }

    /// Seeded ordering-defect mutant (`fos-lmq`): omits Release ordering on publish.
    pub fn publish_relaxed_mutant(&self, payload: u64, tag: u64) -> Result<(), SyncError> {
        if self.state.load(Ordering::Relaxed) != PUB_EMPTY {
            return Err(SyncError::AlreadyPublished);
        }
        self.payload.store(payload, Ordering::Relaxed);
        self.tag.store(tag, Ordering::Relaxed);
        self.state
            .compare_exchange(PUB_EMPTY, PUB_READY, Ordering::Relaxed, Ordering::Relaxed)
            .map_err(|_| SyncError::AlreadyPublished)?;
        Ok(())
    }

    /// Seeded ordering-defect mutant (`fos-lmq`): omits Acquire ordering on read.
    pub fn try_consume_relaxed_mutant(&self) -> Option<(u64, u64)> {
        if self.state.load(Ordering::Relaxed) != PUB_READY {
            return None;
        }
        Some((
            self.payload.load(Ordering::Relaxed),
            self.tag.load(Ordering::Relaxed),
        ))
    }
}

impl Default for PubCell {
    fn default() -> Self {
        Self::new()
    }
}

// ---------------------------------------------------------------------------
// 2. Lock-Free Multi-Producer Bounded Wake Inbox (`fos-3s1`, plan §8.1)
// ---------------------------------------------------------------------------

struct InboxSlot {
    seq: AtomicUsize,
    val: AtomicU64,
}

/// Bounded lock-free MPSC wake inbox (Vyukov sequence-stamped ring).
/// Safe Rust only; power-of-two capacity; fallible construction.
pub struct MpscInbox {
    slots: Box<[InboxSlot]>,
    mask: usize,
    enqueue_pos: AtomicUsize,
    dequeue_pos: AtomicUsize,
}

impl MpscInbox {
    pub fn try_new(capacity: usize) -> Result<Self, SyncError> {
        if capacity < 2 || !capacity.is_power_of_two() || capacity > (1 << 20) {
            return Err(SyncError::InvalidCapacity);
        }
        let mut vec = Vec::new();
        vec.try_reserve_exact(capacity)
            .map_err(|_| SyncError::AllocFailed)?;
        for i in 0..capacity {
            vec.push(InboxSlot {
                seq: AtomicUsize::new(i),
                val: AtomicU64::new(0),
            });
        }
        Ok(Self {
            slots: vec.into_boxed_slice(),
            mask: capacity - 1,
            enqueue_pos: AtomicUsize::new(0),
            dequeue_pos: AtomicUsize::new(0),
        })
    }

    pub fn capacity(&self) -> usize {
        self.mask + 1
    }

    /// Lock-free producer push. Never blocks; fails closed with `InboxFull` when full.
    pub fn push(&self, wake_ticket: u64, hook: &dyn YieldHook) -> Result<(), SyncError> {
        self.post(wake_ticket, hook).map(|_| ())
    }

    /// Return the ring position of this publication, valid until it is consumed.
    /// Two identical payloads can be pending at distinct positions.
    pub fn post(&self, wake_ticket: u64, hook: &dyn YieldHook) -> Result<usize, SyncError> {
        let mut pos = self.enqueue_pos.load(Ordering::Relaxed);
        loop {
            let slot = &self.slots[pos & self.mask];
            let seq = slot.seq.load(Ordering::Acquire);
            let diff = seq.wrapping_sub(pos) as isize;
            if diff == 0 {
                hook.yield_at("inbox_push_cas");
                match self.enqueue_pos.compare_exchange_weak(
                    pos,
                    pos.wrapping_add(1),
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => {
                        // A claimed slot stays invisible until its sequence store, and
                        // the consumer stops there: a later commit is not yet poppable.
                        hook.yield_at("inbox_push_commit");
                        slot.val.store(wake_ticket, Ordering::Relaxed);
                        slot.seq.store(pos.wrapping_add(1), Ordering::Release);
                        return Ok(pos);
                    }
                    Err(next) => pos = next,
                }
            } else if diff < 0 {
                return Err(SyncError::InboxFull);
            } else {
                pos = self.enqueue_pos.load(Ordering::Relaxed);
            }
        }
    }

    /// Quiescent inspection by the consumer. The sequence distinguishes a
    /// published ticket from an uncommitted producer or a reused ring cell.
    pub fn published_at(&self, pos: usize) -> Option<u64> {
        let slot = &self.slots[pos & self.mask];
        (slot.seq.load(Ordering::Acquire) == pos.wrapping_add(1))
            .then(|| slot.val.load(Ordering::Relaxed))
    }

    /// Inspect the next committed ticket without freeing the cell. The single
    /// consumer can reserve output before committing with `pop`.
    pub fn front(&self) -> Option<(usize, u64)> {
        let pos = self.dequeue_pos.load(Ordering::Relaxed);
        self.published_at(pos).map(|ticket| (pos, ticket))
    }

    /// Whether nobody has claimed a cell that the consumer has not taken yet. A ticket on
    /// its way counts: [`Self::front`] does not see it, nor any ticket behind it.
    pub fn is_empty(&self) -> bool {
        self.enqueue_pos.load(Ordering::Relaxed) == self.dequeue_pos.load(Ordering::Relaxed)
    }

    /// Single-consumer pop. Returns `None` if no committed wake ticket is ready.
    pub fn pop(&self, hook: &dyn YieldHook) -> Option<u64> {
        let pos = self.dequeue_pos.load(Ordering::Relaxed);
        let slot = &self.slots[pos & self.mask];
        let seq = slot.seq.load(Ordering::Acquire);
        let diff = seq.wrapping_sub(pos.wrapping_add(1)) as isize;
        if diff == 0 {
            hook.yield_at("inbox_pop_commit");
            let val = slot.val.load(Ordering::Relaxed);
            self.dequeue_pos
                .store(pos.wrapping_add(1), Ordering::Relaxed);
            slot.seq
                .store(pos.wrapping_add(self.mask + 1), Ordering::Release);
            Some(val)
        } else {
            None
        }
    }
}

// ---------------------------------------------------------------------------
// 3. Epoch-Based Deferred Reclamation & Lifetime-Bound `ReadGuard` (`fos-tv9`)
// ---------------------------------------------------------------------------

const PIN_BIT: u64 = 1u64 << 63;
const EPOCH_MASK: u64 = !PIN_BIT;
const SLOT_FREE: u8 = 0;
const SLOT_LIVE: u8 = 1;
const SLOT_RETIRED: u8 = 2;
const SLOT_RECLAIMING: u8 = 3;
const SLOT_CLAIMING: u8 = 4;
const SLOT_STATE_SHIFT: u32 = 56;
const MAX_SAFE_GENERATION: u64 = (1u64 << 47) - 1;
static NEXT_DOMAIN_ID: AtomicU64 = AtomicU64::new(1);

#[inline]
const fn pack_slot_meta(state: u8, generation: u64) -> u64 {
    ((state as u64) << SLOT_STATE_SHIFT) | (generation & MAX_SAFE_GENERATION)
}

#[inline]
const fn unpack_slot_meta(meta: u64) -> (u8, u64) {
    ((meta >> SLOT_STATE_SHIFT) as u8, meta & MAX_SAFE_GENERATION)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ReclaimOutcome {
    Freed,
    PermanentlyRetired,
    Ignored,
}

/// Generation-checked epoch reclamation domain shared by lock-free readers and writers.
pub struct EpochDomain {
    domain_id: u64,
    global_epoch: AtomicU64,
    reader_pins: Box<[AtomicU64]>,
    slot_meta: Box<[AtomicU64]>,
    slot_payloads: Box<[AtomicU64]>,
}

/// Lifetime-bound read-side guard. Dropping releases the reader's epoch pin.
pub struct ReadGuard<'a> {
    domain: &'a EpochDomain,
    reader_slot: usize,
    pinned_epoch: u64,
}

impl<'a> ReadGuard<'a> {
    pub fn pinned_epoch(&self) -> u64 {
        self.pinned_epoch
    }

    pub fn reader_slot(&self) -> usize {
        self.reader_slot
    }

    /// True if this guard pins `domain` (prevents cross-domain lookup confusion).
    pub fn belongs_to(&self, domain: &EpochDomain) -> bool {
        core::ptr::eq(self.domain, domain)
    }

    /// Read a generation-checked published slot while pinned.
    /// Reclamation oracle invariant: a reader holding a guard from `<= retire_epoch`
    /// MUST NEVER observe `SLOT_FREE` (freed/reclaimed node).
    pub fn read_slot(&self, slot_idx: usize, expected_gen: u64) -> Result<u64, SyncError> {
        self.domain.read_slot_pinned(slot_idx, expected_gen)
    }
}

impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        self.domain.reader_pins[self.reader_slot].store(0, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetiredEntry {
    pub slot_idx: usize,
    pub generation: u64,
    pub retire_epoch: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct QueuedEntry {
    domain_id: u64,
    entry: RetiredEntry,
}

/// Writer-side deferred reclamation queue with fallible enqueue.
#[derive(Debug, Default)]
pub struct ReclaimQueue {
    retired: Vec<QueuedEntry>,
}

impl ReclaimQueue {
    pub const fn new() -> Self {
        Self {
            retired: Vec::new(),
        }
    }

    pub fn try_with_capacity(capacity: usize, budget: &mut AllocBudget) -> Result<Self, SyncError> {
        let mut retired = Vec::new();
        if capacity > 0 {
            budget.charge()?;
            retired
                .try_reserve_exact(capacity)
                .map_err(|_| SyncError::AllocFailed)?;
        }
        Ok(Self { retired })
    }

    pub fn pending_len(&self) -> usize {
        self.retired.len()
    }

    /// Reserve space for one additional retired entry up front (fallible, before unlink).
    pub fn try_reserve_one(&mut self, budget: &mut AllocBudget) -> Result<(), SyncError> {
        budget.charge()?;
        if self.retired.len() == self.retired.capacity() {
            self.retired
                .try_reserve(1)
                .map_err(|_| SyncError::AllocFailed)?;
        }
        Ok(())
    }

    /// Retire a slot using already-reserved queue headroom (never allocates after unlink).
    pub fn retire_reserved(
        &mut self,
        domain: &EpochDomain,
        slot_idx: usize,
        generation: u64,
        hook: &dyn YieldHook,
    ) -> Result<u64, SyncError> {
        if self.retired.len() == self.retired.capacity() {
            return Err(SyncError::AllocFailed);
        }
        let retire_epoch = domain.mark_retired(slot_idx, generation, hook)?;
        self.retired.push(QueuedEntry {
            domain_id: domain.domain_id,
            entry: RetiredEntry {
                slot_idx,
                generation,
                retire_epoch,
            },
        });
        Ok(retire_epoch)
    }

    /// Retire a live slot and advance the domain epoch.
    pub fn retire(
        &mut self,
        domain: &EpochDomain,
        slot_idx: usize,
        generation: u64,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<u64, SyncError> {
        self.try_reserve_one(budget)?;
        self.retire_reserved(domain, slot_idx, generation, hook)
    }

    /// Reclaim every retired slot whose `retire_epoch < min_pinned_epoch`.
    /// Performs zero heap allocations (in-place `retain`) and never reclaims
    /// a slot visible to any paused `ReadGuard`.
    pub fn try_reclaim(&mut self, domain: &EpochDomain, hook: &dyn YieldHook) -> usize {
        hook.yield_at("epoch_reclaim_scan");
        let min_active = domain.min_pinned_epoch();
        let mut reclaimed = 0usize;
        self.retired.retain(|queued| {
            if queued.domain_id != domain.domain_id {
                return true;
            }
            let entry = queued.entry;
            if entry.retire_epoch < min_active {
                match domain.finish_reclaim(entry.slot_idx, entry.generation) {
                    ReclaimOutcome::Freed => {
                        reclaimed += 1;
                        false
                    }
                    ReclaimOutcome::PermanentlyRetired => false,
                    ReclaimOutcome::Ignored => true,
                }
            } else {
                true
            }
        });
        reclaimed
    }
}

impl EpochDomain {
    pub fn try_new(max_readers: usize, num_slots: usize) -> Result<Self, SyncError> {
        if max_readers == 0 || max_readers > 256 || num_slots == 0 || num_slots > 65_536 {
            return Err(SyncError::InvalidCapacity);
        }
        let mut reader_pins = Vec::new();
        reader_pins
            .try_reserve_exact(max_readers)
            .map_err(|_| SyncError::AllocFailed)?;
        for _ in 0..max_readers {
            reader_pins.push(AtomicU64::new(0));
        }
        let mut slot_meta = Vec::new();
        let mut slot_payloads = Vec::new();
        slot_meta
            .try_reserve_exact(num_slots)
            .map_err(|_| SyncError::AllocFailed)?;
        slot_payloads
            .try_reserve_exact(num_slots)
            .map_err(|_| SyncError::AllocFailed)?;
        for _ in 0..num_slots {
            slot_meta.push(AtomicU64::new(pack_slot_meta(SLOT_FREE, 1)));
            slot_payloads.push(AtomicU64::new(0));
        }
        Ok(Self {
            domain_id: NEXT_DOMAIN_ID.fetch_add(1, Ordering::Relaxed),
            global_epoch: AtomicU64::new(1),
            reader_pins: reader_pins.into_boxed_slice(),
            slot_meta: slot_meta.into_boxed_slice(),
            slot_payloads: slot_payloads.into_boxed_slice(),
        })
    }

    pub fn current_epoch(&self) -> u64 {
        self.global_epoch.load(Ordering::Acquire)
    }

    pub fn slot_count(&self) -> usize {
        self.slot_meta.len()
    }

    /// Pin `reader_slot` at the current global epoch, returning a lifetime-bound guard.
    pub fn pin(
        &self,
        reader_slot: usize,
        hook: &dyn YieldHook,
    ) -> Result<ReadGuard<'_>, SyncError> {
        if reader_slot >= self.reader_pins.len() {
            return Err(SyncError::InvalidReaderSlot);
        }
        let initial_epoch = self.global_epoch.load(Ordering::SeqCst) & EPOCH_MASK;
        hook.yield_at("epoch_pin");
        self.reader_pins[reader_slot]
            .compare_exchange(
                0,
                PIN_BIT | initial_epoch,
                Ordering::SeqCst,
                Ordering::Relaxed,
            )
            .map_err(|_| SyncError::ReaderSlotBusy)?;
        // Refresh pin to the latest global epoch before returning the guard so a yield
        // prior to the CAS cannot pin a stale epoch unnecessarily.
        let epoch = self.global_epoch.load(Ordering::SeqCst) & EPOCH_MASK;
        self.reader_pins[reader_slot].store(PIN_BIT | epoch, Ordering::SeqCst);
        Ok(ReadGuard {
            domain: self,
            reader_slot,
            pinned_epoch: epoch,
        })
    }

    /// Publish a payload into a free slot, returning its current generation.
    /// Claims exclusive ownership (`SLOT_FREE -> SLOT_CLAIMING`) atomically with the
    /// slot generation BEFORE writing the payload so a concurrent or duplicate call
    /// can never overwrite a live slot.
    pub fn publish_slot(
        &self,
        slot_idx: usize,
        payload: u64,
        hook: &dyn YieldHook,
    ) -> Result<u64, SyncError> {
        if slot_idx >= self.slot_meta.len() {
            return Err(SyncError::InvalidSlotIndex);
        }
        let meta = self.slot_meta[slot_idx].load(Ordering::Acquire);
        let (state, generation) = unpack_slot_meta(meta);
        if state != SLOT_FREE {
            return Err(SyncError::SlotNotLive { slot: slot_idx });
        }
        if generation == 0 || generation > MAX_SAFE_GENERATION {
            return Err(SyncError::GenerationExhausted);
        }
        self.slot_meta[slot_idx]
            .compare_exchange(
                meta,
                pack_slot_meta(SLOT_CLAIMING, generation),
                Ordering::Acquire,
                Ordering::Relaxed,
            )
            .map_err(|_| SyncError::SlotNotLive { slot: slot_idx })?;
        // Release pairs with read_slot_pinned's post-read Acquire fence so a
        // reader observing the republished payload cannot validate against a
        // stale prior-generation slot_meta load under weak memory ordering.
        self.slot_payloads[slot_idx].store(payload, Ordering::Release);
        hook.yield_at("epoch_publish_slot");
        self.slot_meta[slot_idx].store(pack_slot_meta(SLOT_LIVE, generation), Ordering::Release);
        Ok(generation)
    }

    fn read_slot_pinned(&self, slot_idx: usize, expected_gen: u64) -> Result<u64, SyncError> {
        if slot_idx >= self.slot_meta.len() {
            return Err(SyncError::InvalidSlotIndex);
        }
        let (state, actual_gen) =
            unpack_slot_meta(self.slot_meta[slot_idx].load(Ordering::Acquire));
        if state == SLOT_FREE || state == SLOT_RECLAIMING || state == SLOT_CLAIMING {
            return Err(SyncError::UseAfterReclaim {
                slot: slot_idx,
                expected_gen,
                actual_gen,
            });
        }
        if actual_gen != expected_gen {
            return Err(SyncError::StaleGeneration {
                slot: slot_idx,
                expected_gen,
                actual_gen,
            });
        }
        let payload = self.slot_payloads[slot_idx].load(Ordering::Relaxed);
        // Post-read validation rejects a stale/unpinned reader racing with finish_reclaim.
        fence(Ordering::Acquire);
        let (state2, gen2) = unpack_slot_meta(self.slot_meta[slot_idx].load(Ordering::Acquire));
        if state2 == SLOT_FREE || state2 == SLOT_RECLAIMING || state2 == SLOT_CLAIMING {
            return Err(SyncError::UseAfterReclaim {
                slot: slot_idx,
                expected_gen,
                actual_gen: gen2,
            });
        }
        if gen2 != expected_gen {
            return Err(SyncError::StaleGeneration {
                slot: slot_idx,
                expected_gen,
                actual_gen: gen2,
            });
        }
        Ok(payload)
    }

    fn mark_retired(
        &self,
        slot_idx: usize,
        expected_gen: u64,
        hook: &dyn YieldHook,
    ) -> Result<u64, SyncError> {
        if slot_idx >= self.slot_meta.len() {
            return Err(SyncError::InvalidSlotIndex);
        }
        if expected_gen == 0 || expected_gen > MAX_SAFE_GENERATION {
            let (_, actual_gen) =
                unpack_slot_meta(self.slot_meta[slot_idx].load(Ordering::Acquire));
            return Err(SyncError::StaleGeneration {
                slot: slot_idx,
                expected_gen,
                actual_gen,
            });
        }
        let (_, pre_gen) = unpack_slot_meta(self.slot_meta[slot_idx].load(Ordering::Acquire));
        if pre_gen != expected_gen {
            return Err(SyncError::StaleGeneration {
                slot: slot_idx,
                expected_gen,
                actual_gen: pre_gen,
            });
        }
        hook.yield_at("epoch_retire_slot");
        if let Err(seen) = self.slot_meta[slot_idx].compare_exchange(
            pack_slot_meta(SLOT_LIVE, expected_gen),
            pack_slot_meta(SLOT_RETIRED, expected_gen),
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            let (_, actual_gen) = unpack_slot_meta(seen);
            if actual_gen != expected_gen {
                return Err(SyncError::StaleGeneration {
                    slot: slot_idx,
                    expected_gen,
                    actual_gen,
                });
            }
            return Err(SyncError::SlotNotLive { slot: slot_idx });
        }
        let retire_epoch = self.global_epoch.fetch_add(1, Ordering::SeqCst);
        Ok(retire_epoch)
    }

    pub fn min_pinned_epoch(&self) -> u64 {
        fence(Ordering::SeqCst);
        let mut min_ep = u64::MAX;
        for pin in self.reader_pins.iter() {
            let v = pin.load(Ordering::SeqCst);
            if (v & PIN_BIT) != 0 {
                let ep = v & EPOCH_MASK;
                if ep < min_ep {
                    min_ep = ep;
                }
            }
        }
        min_ep
    }

    fn finish_reclaim(&self, slot_idx: usize, expected_gen: u64) -> ReclaimOutcome {
        let Some(meta_atom) = self.slot_meta.get(slot_idx) else {
            return ReclaimOutcome::Ignored;
        };
        if expected_gen == 0 || expected_gen > MAX_SAFE_GENERATION {
            return ReclaimOutcome::Ignored;
        }
        if meta_atom
            .compare_exchange(
                pack_slot_meta(SLOT_RETIRED, expected_gen),
                pack_slot_meta(SLOT_RECLAIMING, expected_gen),
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return ReclaimOutcome::Ignored;
        }
        if expected_gen >= MAX_SAFE_GENERATION {
            // Do not wrap generation; leave permanently retired.
            meta_atom.store(
                pack_slot_meta(SLOT_RETIRED, expected_gen),
                Ordering::Release,
            );
            return ReclaimOutcome::PermanentlyRetired;
        }
        fence(Ordering::SeqCst);
        self.slot_payloads[slot_idx].store(0, Ordering::Release);
        meta_atom.store(
            pack_slot_meta(SLOT_FREE, expected_gen + 1),
            Ordering::Release,
        );
        ReclaimOutcome::Freed
    }

    pub fn slot_is_free(&self, slot_idx: usize) -> Option<bool> {
        self.slot_meta
            .get(slot_idx)
            .map(|m| unpack_slot_meta(m.load(Ordering::Acquire)).0 == SLOT_FREE)
    }

    pub fn slot_generation(&self, slot_idx: usize) -> Option<u64> {
        self.slot_meta
            .get(slot_idx)
            .map(|m| unpack_slot_meta(m.load(Ordering::Acquire)).1)
    }
}

// ---------------------------------------------------------------------------
// 4. Fallible Allocator Injection, Lock-Order Hold List, IRQ & PI (`fos-e4g`, `fos-pkf`)
// ---------------------------------------------------------------------------

/// Deterministic allocation-failure injector (`fos-pkf`, `NUC.21`).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct AllocBudget {
    pub allocations: usize,
    pub fail_at: Option<usize>,
    /// Every allocation after the failed one fails too, as when memory has run out.
    pub lasting: bool,
}

impl AllocBudget {
    pub const fn unlimited() -> Self {
        Self {
            allocations: 0,
            fail_at: None,
            lasting: false,
        }
    }

    /// Fail only the `nth` allocation. The ones after it succeed again.
    pub const fn fail_on(nth: usize) -> Self {
        Self {
            allocations: 0,
            fail_at: Some(nth),
            lasting: false,
        }
    }

    /// Fail the `nth` allocation and every later one: undoing the refused step gets no memory either.
    pub const fn fail_from(nth: usize) -> Self {
        Self {
            allocations: 0,
            fail_at: Some(nth),
            lasting: true,
        }
    }

    pub fn charge(&mut self) -> Result<(), SyncError> {
        let Some(next) = self.allocations.checked_add(1) else {
            return Err(SyncError::AllocFailed);
        };
        if self
            .fail_at
            .is_some_and(|at| next == at || (self.lasting && next > at))
        {
            self.allocations = next;
            return Err(SyncError::AllocFailed);
        }
        self.allocations = next;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LockClass {
    Sleeping(u64),
    PageTable(u64),
    Mappings(u64),
    RunQueue(usize),
    /// The record of an object, by its place. A CPU holds two at most (`fos-twuo4`).
    Object(u64),
    /// The record of a region, by its place. The deepest regions have the lowest places.
    Region(u64),
    IrqShared(u64),
    Preempt,
    MaskIrq,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WaitKind {
    Sleep,
    Ipi,
    Component,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecFrame {
    Normal,
    Irq,
    Nmi,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct HoldEntry {
    guard: LockClass,
    frame_depth: u8,
    reverse_leaf: bool,
    saved_explicit_mask: bool,
}

/// Per-CPU lock-order hold list & nested interrupt/preemption state machine
/// implementing `docs/spec/locking.md` (`FRM.18`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CpuLockState {
    cpu_id: usize,
    explicit_irq_masked: bool,
    frame_stack: Vec<ExecFrame>,
    holds: Vec<HoldEntry>,
    max_holds: usize,
    max_irq_depth: u8,
    cancel_requested: bool,
}

impl CpuLockState {
    pub fn try_new(cpu_id: usize, max_holds: usize, max_irq_depth: u8) -> Result<Self, SyncError> {
        if max_holds == 0 || max_irq_depth == 0 || max_irq_depth > u8::MAX - 2 {
            return Err(SyncError::InvalidCapacity);
        }
        let mut frame_stack = Vec::new();
        frame_stack
            .try_reserve_exact(usize::from(max_irq_depth) + 2)
            .map_err(|_| SyncError::AllocFailed)?;
        let mut holds = Vec::new();
        holds
            .try_reserve_exact(max_holds)
            .map_err(|_| SyncError::AllocFailed)?;
        Ok(Self {
            cpu_id,
            explicit_irq_masked: false,
            frame_stack,
            holds,
            max_holds,
            max_irq_depth,
            cancel_requested: false,
        })
    }

    pub fn cpu_id(&self) -> usize {
        self.cpu_id
    }

    pub fn current_frame(&self) -> ExecFrame {
        self.frame_stack
            .last()
            .copied()
            .unwrap_or(ExecFrame::Normal)
    }

    pub fn irq_depth(&self) -> u8 {
        self.frame_stack
            .iter()
            .filter(|&&f| f == ExecFrame::Irq)
            .count() as u8
    }

    pub fn frame_depth(&self) -> u8 {
        self.frame_stack.len() as u8
    }

    pub fn hold_count(&self) -> usize {
        self.holds.len()
    }

    pub fn preempt_depth(&self) -> usize {
        self.holds
            .iter()
            .filter(|h| !matches!(h.guard, LockClass::Sleeping(_) | LockClass::MaskIrq))
            .count()
    }

    pub fn effective_irq_masked(&self) -> bool {
        use LockClass::*;
        self.explicit_irq_masked
            || self
                .holds
                .iter()
                .any(|h| matches!(h.guard, MaskIrq | IrqShared(_) | Object(_) | Region(_)))
    }

    pub fn set_explicit_irq_mask(&mut self, masked: bool) {
        self.explicit_irq_masked = masked;
    }

    /// Record cancellation request. Allowed outside a borrowed spin-critical section
    /// or deferred until release (`fos-pkf`).
    pub fn request_cancel(&mut self) {
        self.cancel_requested = true;
    }

    pub fn clear_cancel(&mut self) {
        self.cancel_requested = false;
    }

    pub fn cancel_pending(&self) -> bool {
        self.cancel_requested
    }

    /// Poll cancellation at a safe boundary (before acquire or after final release).
    /// A request stays deferred wherever `docs/spec/locking.md` refuses a wait: in a
    /// handler, with IRQs masked (by a guard or on entry) and under a spin lock or
    /// `PreemptGuard`, since acting on it means draining, and draining waits.
    pub fn poll_cancel_boundary(&self) -> Result<(), SyncError> {
        if self.preempt_depth() > 0
            || self.effective_irq_masked()
            || self.current_frame() != ExecFrame::Normal
        {
            return Err(SyncError::CannotCancelInsideCriticalSection);
        }
        if self.cancel_requested {
            return Err(SyncError::CancelledBeforeAcquire);
        }
        Ok(())
    }

    pub fn enter_irq(&mut self) -> Result<(), SyncError> {
        if self.current_frame() == ExecFrame::Nmi {
            return Err(SyncError::AlreadyInNmiFrame);
        }
        if self.effective_irq_masked() {
            return Err(SyncError::IrqMasked);
        }
        if self.irq_depth() >= self.max_irq_depth {
            return Err(SyncError::IrqNestingOverflow {
                max_depth: self.max_irq_depth,
            });
        }
        self.frame_stack.push(ExecFrame::Irq);
        Ok(())
    }

    pub fn exit_irq(&mut self) -> Result<(), SyncError> {
        if self.current_frame() != ExecFrame::Irq {
            return Err(SyncError::NotInIrqFrame);
        }
        let depth = self.frame_depth();
        if let Some(top) = self.holds.last()
            && top.frame_depth >= depth
        {
            return Err(SyncError::LeakedGuard(top.guard));
        }
        self.frame_stack.pop();
        Ok(())
    }

    pub fn enter_nmi(&mut self) -> Result<bool, SyncError> {
        if self.current_frame() == ExecFrame::Nmi {
            return Err(SyncError::AlreadyInNmiFrame);
        }
        // Report effective IRQ mask (including held guards) to the NMI frame.
        let reported_mask = self.effective_irq_masked();
        self.frame_stack.push(ExecFrame::Nmi);
        Ok(reported_mask)
    }

    pub fn exit_nmi(&mut self) -> Result<(), SyncError> {
        if self.current_frame() != ExecFrame::Nmi {
            return Err(SyncError::NotInNmiFrame);
        }
        let depth = self.frame_depth();
        if let Some(top) = self.holds.last()
            && top.frame_depth >= depth
        {
            return Err(SyncError::LeakedGuard(top.guard));
        }
        self.frame_stack.pop();
        Ok(())
    }

    /// Acquire a lock or guard following `docs/spec/locking.md`.
    /// Checks cancellation before acquisition and injects fallible hold-list reservation.
    pub fn acquire(
        &mut self,
        requested: LockClass,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<(), SyncError> {
        self.acquire_inner(requested, None, budget, hook)
            .map(|_| ())
    }

    /// Opportunistic `try_acquire` for reclaim (`PageTable`) or work stealing (`RunQueue`).
    /// When `available == false`, hold list and preempt depth are completely unchanged.
    pub fn try_acquire(
        &mut self,
        requested: LockClass,
        available: bool,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<bool, SyncError> {
        self.acquire_inner(requested, Some(available), budget, hook)
    }

    /// Try the source queue and prepay the destination hold before detaching
    /// work. On success the caller owns only its local run queue and must
    /// release it. A miss or refusal leaves neither queue held by this call.
    pub fn try_take_remote(
        &mut self,
        source: &Self,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
        detach: impl FnOnce() -> bool,
    ) -> Result<bool, SyncError> {
        let remote = LockClass::RunQueue(source.cpu_id);
        let available =
            source.cpu_id != self.cpu_id && !source.holds.iter().any(|entry| entry.guard == remote);
        if !self.try_acquire(remote, available, budget, hook)? {
            return Ok(false);
        }
        let funding = budget.charge();
        let taken = funding.is_ok() && detach();
        self.release(remote, hook)?;
        funding?;
        if taken {
            // Both guards require the same frame, hold-list room and lock
            // order. Exclusive access keeps that context unchanged across
            // detach; the local guard reuses the just-released list cell.
            self.record_hold(LockClass::RunQueue(self.cpu_id), false, hook);
        }
        Ok(taken)
    }

    fn acquire_inner(
        &mut self,
        requested: LockClass,
        attempt: Option<bool>,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<bool, SyncError> {
        use LockClass::*;
        let frame = self.current_frame();

        // Deliver cancellation before taking a new outer lock when unpinned and unmasked.
        if self.cancel_requested
            && self.holds.is_empty()
            && frame == ExecFrame::Normal
            && !self.effective_irq_masked()
        {
            return Err(SyncError::CancelledBeforeAcquire);
        }

        let allowed = match requested {
            MaskIrq | Preempt => frame != ExecFrame::Nmi,
            IrqShared(_) => frame != ExecFrame::Nmi && self.effective_irq_masked(),
            Object(_) | Region(_) => frame == ExecFrame::Normal && self.effective_irq_masked(),
            Sleeping(_) => {
                frame == ExecFrame::Normal && !self.effective_irq_masked() && self.holds.is_empty()
            }
            RunQueue(owner) => {
                frame == ExecFrame::Normal && (owner == self.cpu_id || attempt.is_some())
            }
            PageTable(_) | Mappings(_) => frame == ExecFrame::Normal,
        };
        if !allowed || (attempt.is_some() && !matches!(requested, PageTable(_) | RunQueue(_))) {
            return Err(SyncError::LockContextRefused(requested));
        }

        let mut reverse_leaf = false;
        if !matches!(requested, MaskIrq | Preempt) {
            let mut held_cursor = false;
            let mut held_object = false;
            for hold in &self.holds {
                let held = hold.guard;
                let valid = match (held, requested) {
                    (MaskIrq | Preempt, _) => true,
                    (Sleeping(_), _) => !matches!(requested, RunQueue(_)),
                    (PageTable(a), PageTable(b)) => {
                        held_cursor = true;
                        a < b
                    }
                    (PageTable(_), Mappings(_)) => true,
                    (Mappings(_), PageTable(_)) if attempt.is_some() && !held_cursor => {
                        reverse_leaf = true;
                        true
                    }
                    (Object(a), Object(b)) => a < b && !core::mem::replace(&mut held_object, true),
                    (Object(_), Region(_)) => true,
                    (Region(a), Region(b)) => a < b,
                    (Object(_) | Region(_), _) => false,
                    (_, IrqShared(_) | Object(_) | Region(_)) => {
                        !matches!(held, IrqShared(_) | RunQueue(_))
                    }
                    _ => false,
                };
                if hold.reverse_leaf || !valid {
                    return Err(SyncError::LockOrderViolation { held, requested });
                }
            }
        }

        if attempt == Some(false) {
            return Ok(false);
        }

        if self.holds.len() >= self.max_holds {
            return Err(SyncError::HoldListFull);
        }

        // Fallible hold-list insertion check (`fos-pkf`): failure leaves state untouched.
        budget.charge()?;
        self.record_hold(requested, reverse_leaf, hook);
        Ok(true)
    }

    fn record_hold(&mut self, requested: LockClass, reverse_leaf: bool, hook: &dyn YieldHook) {
        hook.yield_at("lock_acquire");

        let saved_mask = self.explicit_irq_masked;
        if matches!(requested, LockClass::MaskIrq) {
            self.explicit_irq_masked = true;
        }
        self.holds.push(HoldEntry {
            guard: requested,
            frame_depth: self.frame_depth(),
            reverse_leaf,
            saved_explicit_mask: saved_mask,
        });
    }

    /// Release the top guard on the hold list, strictly matching LIFO order and IRQ frame.
    pub fn release(&mut self, requested: LockClass, hook: &dyn YieldHook) -> Result<(), SyncError> {
        let Some(top) = self.holds.last().copied() else {
            return Err(SyncError::ReleaseMismatch {
                top: None,
                requested,
            });
        };
        if top.frame_depth != self.frame_depth() {
            return Err(SyncError::ReleaseWrongFrame {
                guard_frame: top.frame_depth,
                current_frame: self.frame_depth(),
            });
        }
        if top.guard != requested {
            return Err(SyncError::ReleaseMismatch {
                top: Some(top.guard),
                requested,
            });
        }
        hook.yield_at("lock_release");
        self.holds.pop();
        if top.guard == LockClass::MaskIrq {
            self.explicit_irq_masked = top.saved_explicit_mask;
        }
        Ok(())
    }

    pub fn check_wait(&self, wait: WaitKind) -> Result<(), SyncError> {
        let blocker = self
            .holds
            .iter()
            .rev()
            .map(|h| h.guard)
            .find(|g| wait != WaitKind::Sleep || !matches!(g, LockClass::Sleeping(_)));
        if blocker.is_some()
            || self.current_frame() != ExecFrame::Normal
            || self.effective_irq_masked()
        {
            return Err(SyncError::WouldBlock { wait, blocker });
        }
        Ok(())
    }

    pub fn check_thread_exit(&self) -> Result<(), SyncError> {
        if let Some(top) = self.holds.last() {
            return Err(SyncError::LeakedGuard(top.guard));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// 5. Priority-Inheriting Sleeping Lock with Single-Removal Cancellation (`fos-pkf`)
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WaitNode {
    pub thread_id: u64,
    pub base_prio: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AcquireOutcome {
    Acquired,
    Parked { donated_prio: u8 },
}

/// Sleeping lock with priority donation and exact-once wait-node & donation removal
/// on grant, fault, or cancellation (`docs/spec/locking.md`, `fos-4moud`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SleepingLock {
    lock_id: u64,
    owner: Option<(u64, u8)>, // (thread_id, base_prio)
    effective_owner_prio: u8,
    waiters: Vec<WaitNode>,
}

impl SleepingLock {
    pub const fn new(lock_id: u64) -> Self {
        Self {
            lock_id,
            owner: None,
            effective_owner_prio: 0,
            waiters: Vec::new(),
        }
    }

    pub fn lock_id(&self) -> u64 {
        self.lock_id
    }

    pub fn owner(&self) -> Option<u64> {
        self.owner.map(|(tid, _)| tid)
    }

    pub fn owner_effective_priority(&self) -> u8 {
        self.effective_owner_prio
    }

    pub fn waiter_count(&self) -> usize {
        self.waiters.len()
    }

    fn recompute_effective_prio(&mut self) {
        let Some((_, base)) = self.owner else {
            self.effective_owner_prio = 0;
            return;
        };
        let mut eff = base;
        for w in &self.waiters {
            if w.base_prio > eff {
                eff = w.base_prio;
            }
        }
        self.effective_owner_prio = eff;
    }

    /// Acquire if unowned; otherwise fallibly publish a cancellable wait node and
    /// donate priority to the current owner.
    pub fn lock_or_park(
        &mut self,
        thread_id: u64,
        base_prio: u8,
        cancelled: bool,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<AcquireOutcome, SyncError> {
        if cancelled {
            return Err(SyncError::CancelledBeforeAcquire);
        }
        if self.owner.is_none() {
            hook.yield_at("pi_acquire_uncontended");
            self.owner = Some((thread_id, base_prio));
            self.effective_owner_prio = base_prio;
            return Ok(AcquireOutcome::Acquired);
        }
        if self.owner.map(|(t, _)| t) == Some(thread_id)
            || self.waiters.iter().any(|w| w.thread_id == thread_id)
        {
            return Err(SyncError::AlreadyWaiting(thread_id));
        }
        // Fallible reservation for wait-node publication (`fos-pkf`).
        budget.charge()?;
        self.waiters
            .try_reserve(1)
            .map_err(|_| SyncError::AllocFailed)?;
        hook.yield_at("pi_donate");
        self.waiters.push(WaitNode {
            thread_id,
            base_prio,
        });
        self.recompute_effective_prio();
        Ok(AcquireOutcome::Parked {
            donated_prio: self.effective_owner_prio,
        })
    }

    /// Cancel a parked waiter, removing its wait node and priority donation exactly once.
    pub fn cancel_waiter(&mut self, thread_id: u64, hook: &dyn YieldHook) -> Result<u8, SyncError> {
        let Some(pos) = self.waiters.iter().position(|w| w.thread_id == thread_id) else {
            return Err(SyncError::NotWaiting(thread_id));
        };
        hook.yield_at("pi_cancel_undonate");
        self.waiters.remove(pos);
        self.recompute_effective_prio();
        Ok(self.effective_owner_prio)
    }

    /// Release ownership and grant to the highest-priority remaining waiter (FIFO tie-break).
    pub fn unlock(
        &mut self,
        caller_id: u64,
        hook: &dyn YieldHook,
    ) -> Result<Option<u64>, SyncError> {
        match self.owner {
            Some((tid, _)) if tid == caller_id => {}
            other => {
                return Err(SyncError::NotOwner {
                    expected: other.map(|(t, _)| t),
                    actual: caller_id,
                });
            }
        }
        hook.yield_at("pi_unlock_handoff");
        if self.waiters.is_empty() {
            self.owner = None;
            self.effective_owner_prio = 0;
            return Ok(None);
        }
        let mut best_idx = 0usize;
        for i in 1..self.waiters.len() {
            if self.waiters[i].base_prio > self.waiters[best_idx].base_prio {
                best_idx = i;
            }
        }
        let next = self.waiters.remove(best_idx);
        self.owner = Some((next.thread_id, next.base_prio));
        self.recompute_effective_prio();
        Ok(Some(next.thread_id))
    }
}

// ---------------------------------------------------------------------------
// 6. Leaf IRQ-Safe Ticket Spin Lock (`IrqSpinLock`, `docs/spec/locking.md`)
// ---------------------------------------------------------------------------

/// Hardware or simulated interrupt-masking backend for [`IrqSpinLock`].
///
/// `fos-frame-sync` executes no instruction for it; callers supply the
/// architecture or virtual-CPU IRQ masking implementation.
pub trait IrqMask {
    /// Save the current CPU's IRQ-masked state and mask IRQs. Returns `true`
    /// if IRQs were already masked before this call.
    fn save_and_mask(&self) -> bool;
    /// Restore the prior IRQ-masked state returned by [`Self::save_and_mask`].
    fn restore(&self, prev_masked: bool);
    /// Whether IRQs are currently masked on this CPU.
    fn is_masked(&self) -> bool;
}

/// Mask backend for early boot paths where hardware interrupts are already
/// masked on the executing processor (`cli` on x86_64, `DAIF.I=1` on aarch64).
#[derive(Clone, Copy, Debug, Default)]
pub struct AlreadyMaskedIrq;

impl IrqMask for AlreadyMaskedIrq {
    #[inline]
    fn save_and_mask(&self) -> bool {
        true
    }

    #[inline]
    fn restore(&self, _prev_masked: bool) {}

    #[inline]
    fn is_masked(&self) -> bool {
        true
    }
}

/// Safe atomic IRQ-mask tracker for host tests and `fos-lab` virtual CPUs.
///
/// Tracks nested save/restore semantics and rejects any interrupt delivery
/// attempted while IRQs are masked, while catching unlawful interrupt delivery
/// if a buggy caller holds a spin lock with IRQs unmasked.
#[derive(Debug)]
pub struct AtomicIrqMask {
    masked: AtomicBool,
    delivered_unmasked: AtomicUsize,
    deferred_while_masked: AtomicUsize,
    violations: AtomicUsize,
}

impl AtomicIrqMask {
    pub const fn new(initially_masked: bool) -> Self {
        Self {
            masked: AtomicBool::new(initially_masked),
            delivered_unmasked: AtomicUsize::new(0),
            deferred_while_masked: AtomicUsize::new(0),
            violations: AtomicUsize::new(0),
        }
    }

    pub fn set_masked(&self, masked: bool) {
        self.masked.store(masked, Ordering::Release);
    }

    /// Probe interrupt delivery on this CPU.
    ///
    /// - When IRQs are masked: cleanly defers (`Err(SyncError::IrqMasked)`).
    /// - When IRQs are unmasked and a lock is held: records a violation and
    ///   fails closed (`Err(SyncError::IrqTakenWhileLockHeld)`).
    /// - When IRQs are unmasked and no lock is held: delivers (`Ok(())`).
    pub fn deliver_irq(&self, lock_held: bool) -> Result<(), SyncError> {
        if self.masked.load(Ordering::Acquire) {
            self.deferred_while_masked.fetch_add(1, Ordering::Relaxed);
            return Err(SyncError::IrqMasked);
        }
        if lock_held {
            self.violations.fetch_add(1, Ordering::Relaxed);
            return Err(SyncError::IrqTakenWhileLockHeld);
        }
        self.delivered_unmasked.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    pub fn delivered_count(&self) -> usize {
        self.delivered_unmasked.load(Ordering::Relaxed)
    }

    pub fn deferred_count(&self) -> usize {
        self.deferred_while_masked.load(Ordering::Relaxed)
    }

    pub fn violation_count(&self) -> usize {
        self.violations.load(Ordering::Relaxed)
    }
}

impl Default for AtomicIrqMask {
    fn default() -> Self {
        Self::new(false)
    }
}

impl IrqMask for AtomicIrqMask {
    #[inline]
    fn save_and_mask(&self) -> bool {
        self.masked.swap(true, Ordering::AcqRel)
    }

    #[inline]
    fn restore(&self, prev_masked: bool) {
        self.masked.store(prev_masked, Ordering::Release);
    }

    #[inline]
    fn is_masked(&self) -> bool {
        self.masked.load(Ordering::Acquire)
    }
}

/// Negative-control [`IrqMask`] that intentionally fails to mask IRQs so tests
/// prove [`IrqSpinLock`] catches an unmasked interrupt taken while held.
#[derive(Clone, Copy, Debug, Default)]
pub struct UnmaskedFaultIrq;

impl IrqMask for UnmaskedFaultIrq {
    #[inline]
    fn save_and_mask(&self) -> bool {
        false
    }

    #[inline]
    fn restore(&self, _prev_masked: bool) {}

    #[inline]
    fn is_masked(&self) -> bool {
        false
    }
}

/// Locked-cost and integrity telemetry recorded by [`IrqSpinLock`].
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct IrqSpinStats {
    pub acquires: u64,
    pub contended: u64,
    pub spins: u64,
    pub irq_violations: u64,
}

const NO_HOLDER_CPU: usize = usize::MAX;

/// Turns that a waiter gives each ticket in front of it before it stops
/// waiting for them. Longer than a hand-over between running processors.
pub const TURNS_PER_PLACE: u32 = 2048;

/// Leaf IRQ-safe ticket spin lock (`LockClass::IrqShared`, `docs/spec/locking.md`).
///
/// Masks interrupts via the caller-supplied [`IrqMask`] BEFORE taking a ticket
/// and restores the previous interrupt mask AFTER releasing the ticket. The
/// protected state `S` holds interior-mutable atomic fields accessible
/// exclusively through [`IrqSpinGuard`]. [`IrqSpinMutex`] owns plain data.
///
/// `held` alone decides who is in. The tickets decide whose turn it is: a
/// waiter may take a free lock once every earlier ticket is finished. That is
/// the order of arrival. A virtual processor can stand still while its turn
/// comes, though, because its host runs something else (`fos-ay93u`). So a
/// waiter also takes a free lock after [`TURNS_PER_PLACE`] turns for each
/// ticket that is still in front of it. Nobody is passed before someone has
/// waited that long, and each such wait lets every processor pass once at most.
pub struct IrqSpinLock<S = ()> {
    lock_id: u64,
    held: AtomicBool,
    next_ticket: AtomicUsize,
    /// Tickets that are over, in whatever order. At most `next_ticket`.
    finished: AtomicUsize,
    turns_per_place: u32,
    holder_cpu: AtomicUsize,
    acquires: AtomicU64,
    contended: AtomicU64,
    spins: AtomicU64,
    irq_violations: AtomicU64,
    state: S,
}

impl<S> IrqSpinLock<S> {
    pub const fn new(lock_id: u64, state: S) -> Self {
        Self {
            lock_id,
            held: AtomicBool::new(false),
            next_ticket: AtomicUsize::new(0),
            finished: AtomicUsize::new(0),
            turns_per_place: TURNS_PER_PLACE,
            holder_cpu: AtomicUsize::new(NO_HOLDER_CPU),
            acquires: AtomicU64::new(0),
            contended: AtomicU64::new(0),
            spins: AtomicU64::new(0),
            irq_violations: AtomicU64::new(0),
            state,
        }
    }

    /// The same lock with another wait for each ticket in front. The lab sets
    /// it: few turns for short schedules, none or endless ones as defects.
    #[must_use]
    pub const fn with_turns_per_place(mut self, turns: u32) -> Self {
        self.turns_per_place = turns;
        self
    }

    #[inline]
    pub const fn lock_id(&self) -> u64 {
        self.lock_id
    }

    #[inline]
    pub fn is_locked(&self) -> bool {
        self.held.load(Ordering::Acquire)
    }

    #[inline]
    pub fn holder_cpu(&self) -> Option<usize> {
        let holder = self.holder_cpu.load(Ordering::Acquire);
        (holder != NO_HOLDER_CPU).then_some(holder)
    }

    #[inline]
    pub fn stats(&self) -> IrqSpinStats {
        IrqSpinStats {
            acquires: self.acquires.load(Ordering::Relaxed),
            contended: self.contended.load(Ordering::Relaxed),
            spins: self.spins.load(Ordering::Relaxed),
            irq_violations: self.irq_violations.load(Ordering::Relaxed),
        }
    }

    pub fn reset_stats(&self) {
        self.acquires.store(0, Ordering::Relaxed);
        self.contended.store(0, Ordering::Relaxed);
        self.spins.store(0, Ordering::Relaxed);
        self.irq_violations.store(0, Ordering::Relaxed);
    }

    #[inline]
    pub fn get_mut(&mut self) -> &mut S {
        &mut self.state
    }

    #[inline]
    pub fn into_inner(self) -> S {
        self.state
    }

    /// Take the lock if it is free. Everything the last holder wrote is visible
    /// after that.
    #[inline]
    fn enter(&self) -> bool {
        !self.held.load(Ordering::Relaxed)
            && self
                .held
                .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
    }

    /// Whether a waiter may take a free lock after `waited` turns. Once it may,
    /// it always may: `finished` only grows. An old value of it makes the wait
    /// longer and nothing else.
    #[inline]
    fn has_its_turn(&self, ticket: usize, waited: u64) -> bool {
        let ahead = ticket.wrapping_sub(self.finished.load(Ordering::Relaxed)) as isize;
        ahead <= 0 || waited >= (ahead as u64).saturating_mul(self.turns_per_place.into())
    }

    fn lock_after_mask<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
        prev_masked: bool,
        hook: &dyn YieldHook,
    ) -> IrqSpinGuard<'a, S, M> {
        let my_ticket = self.next_ticket.fetch_add(1, Ordering::Relaxed);
        let mut local_spins = 0u64;
        while !(self.has_its_turn(my_ticket, local_spins) && self.enter()) {
            local_spins = local_spins.saturating_add(1);
            hook.yield_at("irq_spin_wait");
            core::hint::spin_loop();
        }
        self.holder_cpu.store(cpu_id, Ordering::Release);
        self.acquires.fetch_add(1, Ordering::Relaxed);
        if local_spins > 0 {
            self.contended.fetch_add(1, Ordering::Relaxed);
            self.spins.fetch_add(local_spins, Ordering::Relaxed);
        }
        if !mask.is_masked() {
            self.irq_violations.fetch_add(1, Ordering::Relaxed);
        }
        IrqSpinGuard {
            lock: self,
            mask,
            prev_masked,
            cpu_id,
        }
    }

    /// Mask IRQs on the caller CPU and acquire the ticket spin lock.
    pub fn lock<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
        hook: &dyn YieldHook,
    ) -> IrqSpinGuard<'a, S, M> {
        let prev_masked = mask.save_and_mask();
        self.lock_after_mask(cpu_id, mask, prev_masked, hook)
    }

    /// Acquire the lock and fail closed if the caller's [`IrqMask`] did not
    /// actually mask interrupts (catching unmasked critical sections before
    /// spinning and again after acquisition).
    pub fn lock_strict<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
        hook: &dyn YieldHook,
    ) -> Result<IrqSpinGuard<'a, S, M>, SyncError> {
        let prev_masked = mask.save_and_mask();
        if !mask.is_masked() {
            self.irq_violations.fetch_add(1, Ordering::Relaxed);
            mask.restore(prev_masked);
            return Err(SyncError::IrqNotMaskedWhileHeld);
        }
        let guard = self.lock_after_mask(cpu_id, mask, prev_masked, hook);
        if !mask.is_masked() {
            drop(guard);
            return Err(SyncError::IrqNotMaskedWhileHeld);
        }
        Ok(guard)
    }

    /// Non-blocking acquisition. Restores the prior IRQ mask immediately when busy.
    pub fn try_lock<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
    ) -> Option<IrqSpinGuard<'a, S, M>> {
        let prev_masked = mask.save_and_mask();
        let current = self.finished.load(Ordering::Acquire);
        if self
            .next_ticket
            .compare_exchange(
                current,
                current.wrapping_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            mask.restore(prev_masked);
            return None;
        }
        if !self.enter() {
            // Someone who came later waited its time out and is in.
            self.finished.fetch_add(1, Ordering::Release);
            mask.restore(prev_masked);
            return None;
        }
        self.holder_cpu.store(cpu_id, Ordering::Release);
        self.acquires.fetch_add(1, Ordering::Relaxed);
        if !mask.is_masked() {
            self.irq_violations.fetch_add(1, Ordering::Relaxed);
        }
        Some(IrqSpinGuard {
            lock: self,
            mask,
            prev_masked,
            cpu_id,
        })
    }

    /// Acquire under full `docs/spec/locking.md` verification (`LockClass::MaskIrq`
    /// followed by leaf `LockClass::IrqShared(lock_id)` on `cpu`).
    ///
    /// Refuses NMI context, nested `IrqShared`, `RunQueue -> IrqShared`,
    /// hold-list exhaustion, allocation budget failure, and unmasked IRQ backends
    /// without mutating `cpu` or holding the spin lock on failure.
    pub fn lock_with_cpu_state<'a, M: IrqMask>(
        &'a self,
        cpu: &mut CpuLockState,
        mask: &'a M,
        budget: &mut AllocBudget,
        hook: &dyn YieldHook,
    ) -> Result<CheckedIrqSpinGuard<'a, S, M>, SyncError> {
        cpu.acquire(LockClass::MaskIrq, budget, hook)?;
        if let Err(err) = cpu.acquire(LockClass::IrqShared(self.lock_id), budget, hook) {
            cpu.release(LockClass::MaskIrq, hook)
                .expect("MaskIrq just acquired in lock_with_cpu_state must release cleanly");
            return Err(err);
        }
        let guard = match self.lock_strict(cpu.cpu_id(), mask, hook) {
            Ok(guard) => guard,
            Err(err) => {
                cpu.release(LockClass::IrqShared(self.lock_id), hook)
                    .expect("IrqShared just acquired in lock_with_cpu_state must release cleanly");
                cpu.release(LockClass::MaskIrq, hook)
                    .expect("MaskIrq just acquired in lock_with_cpu_state must release cleanly");
                return Err(err);
            }
        };
        Ok(CheckedIrqSpinGuard { guard: Some(guard) })
    }

    /// The state without the lock (`fos-gmu0o.20`). It is made of atomics, so each read by itself is
    /// sound, but nothing keeps two of them together. A field may be used like this only if its
    /// declaration says what holds for it then.
    #[inline]
    pub fn unlocked(&self) -> &S {
        &self.state
    }

    /// Explicit unlocked access solely for negative-control fault injection
    /// (`fos-gmu0o.8` missing-lock mutant) so verifiers can prove races are caught.
    #[inline]
    pub fn state_bypass_lock_for_fault_control(&self) -> &S {
        &self.state
    }
}

/// Active guard for [`IrqSpinLock`]. Frees the lock with `Ordering::Release`,
/// finishes the ticket and restores the saved IRQ mask on drop.
pub struct IrqSpinGuard<'a, S, M: IrqMask> {
    lock: &'a IrqSpinLock<S>,
    mask: &'a M,
    prev_masked: bool,
    cpu_id: usize,
}

impl<S, M: IrqMask> IrqSpinGuard<'_, S, M> {
    #[inline]
    pub fn cpu_id(&self) -> usize {
        self.cpu_id
    }

    #[inline]
    pub fn prev_irq_masked(&self) -> bool {
        self.prev_masked
    }

    /// Verify IRQs remain masked throughout the critical section.
    #[inline]
    pub fn check_irq_masked(&self) -> Result<(), SyncError> {
        if !self.mask.is_masked() {
            self.lock.irq_violations.fetch_add(1, Ordering::Relaxed);
            return Err(SyncError::IrqNotMaskedWhileHeld);
        }
        Ok(())
    }

    /// Probe an interrupt arrival while this lock is held. Succeeds (`Ok(())`)
    /// only when IRQs are masked (so the interrupt is deferred); fails closed
    /// with `Err(SyncError::IrqTakenWhileLockHeld)` if an interrupt can fire
    /// inside the critical section.
    pub fn probe_irq_while_held(&self) -> Result<(), SyncError> {
        if !self.mask.is_masked() {
            self.lock.irq_violations.fetch_add(1, Ordering::Relaxed);
            return Err(SyncError::IrqTakenWhileLockHeld);
        }
        Ok(())
    }
}

impl<S, M: IrqMask> Deref for IrqSpinGuard<'_, S, M> {
    type Target = S;

    #[inline]
    fn deref(&self) -> &Self::Target {
        &self.lock.state
    }
}

impl<S, M: IrqMask> Drop for IrqSpinGuard<'_, S, M> {
    fn drop(&mut self) {
        if !self.mask.is_masked() {
            self.lock.irq_violations.fetch_add(1, Ordering::Relaxed);
        }
        self.lock.holder_cpu.store(NO_HOLDER_CPU, Ordering::Release);
        self.lock.held.store(false, Ordering::Release);
        self.lock.finished.fetch_add(1, Ordering::Release);
        self.mask.restore(self.prev_masked);
    }
}

/// Guard returned by [`IrqSpinLock::lock_with_cpu_state`] that enforces matching
/// LIFO release on `CpuLockState` (`IrqShared` then `MaskIrq`).
#[must_use]
pub struct CheckedIrqSpinGuard<'a, S, M: IrqMask> {
    guard: Option<IrqSpinGuard<'a, S, M>>,
}

impl<S, M: IrqMask> CheckedIrqSpinGuard<'_, S, M> {
    #[inline]
    pub fn state(&self) -> &S {
        self.guard.as_ref().expect("checked irq guard active")
    }

    pub fn unlock(mut self, cpu: &mut CpuLockState, hook: &dyn YieldHook) -> Result<(), SyncError> {
        let Some(guard) = self.guard.take() else {
            return Ok(());
        };
        let lock_id = guard.lock.lock_id;
        let expected_cpu = guard.cpu_id();
        if cpu.cpu_id() != expected_cpu {
            drop(guard);
            return Err(SyncError::NotOwner {
                expected: Some(expected_cpu as u64),
                actual: cpu.cpu_id() as u64,
            });
        }
        let depth = cpu.frame_depth();
        match cpu.holds.as_slice() {
            [.., prev, top]
                if top.guard == LockClass::IrqShared(lock_id)
                    && top.frame_depth == depth
                    && prev.guard == LockClass::MaskIrq
                    && prev.frame_depth == depth => {}
            [.., top] if top.frame_depth != depth => {
                drop(guard);
                return Err(SyncError::ReleaseWrongFrame {
                    guard_frame: top.frame_depth,
                    current_frame: depth,
                });
            }
            [.., top] => {
                let requested = if top.guard == LockClass::IrqShared(lock_id) {
                    LockClass::MaskIrq
                } else {
                    LockClass::IrqShared(lock_id)
                };
                drop(guard);
                return Err(SyncError::ReleaseMismatch {
                    top: Some(top.guard),
                    requested,
                });
            }
            [] => {
                drop(guard);
                return Err(SyncError::ReleaseMismatch {
                    top: None,
                    requested: LockClass::IrqShared(lock_id),
                });
            }
        }
        let masked_ok = guard.check_irq_masked();
        drop(guard);
        cpu.release(LockClass::IrqShared(lock_id), hook)?;
        cpu.release(LockClass::MaskIrq, hook)?;
        masked_ok
    }
}

/// An [`IrqSpinLock`] that owns its data and lends it exclusively (`fos-8jmrg`).
///
/// [`IrqSpinLock`] lends its state shared, so that state has to be made of
/// atomics. Behind this one a run queue can be a plain value.
pub struct IrqSpinMutex<T> {
    lock: IrqSpinLock,
    value: UnsafeCell<T>,
}

// SAFETY: SITE-SYNC-001: a shared reference reaches `value` only through a guard, and `held`
// admits one guard at a time. Its Acquire and Release hand the value from one
// CPU to the next, which is a move between them, so `T: Send` is enough.
#[allow(unsafe_code)]
unsafe impl<T: Send> Sync for IrqSpinMutex<T> {}

impl<T> IrqSpinMutex<T> {
    pub const fn new(lock_id: u64, value: T) -> Self {
        Self {
            lock: IrqSpinLock::new(lock_id, ()),
            value: UnsafeCell::new(value),
        }
    }

    /// See [`IrqSpinLock::with_turns_per_place`].
    #[must_use]
    pub const fn with_turns_per_place(mut self, turns: u32) -> Self {
        self.lock.turns_per_place = turns;
        self
    }

    /// The lock without the data: its id, holder and counters.
    #[inline]
    pub const fn raw(&self) -> &IrqSpinLock {
        &self.lock
    }

    /// Whoever has the lock to itself needs no turn.
    #[inline]
    pub fn get_mut(&mut self) -> &mut T {
        self.value.get_mut()
    }

    #[inline]
    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }

    /// See [`IrqSpinLock::lock`].
    #[inline]
    pub fn lock<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
        hook: &dyn YieldHook,
    ) -> IrqSpinMutexGuard<'a, T, M> {
        IrqSpinMutexGuard {
            _held: self.lock.lock(cpu_id, mask, hook),
            value: &self.value,
        }
    }

    /// See [`IrqSpinLock::try_lock`].
    #[inline]
    pub fn try_lock<'a, M: IrqMask>(
        &'a self,
        cpu_id: usize,
        mask: &'a M,
    ) -> Option<IrqSpinMutexGuard<'a, T, M>> {
        Some(IrqSpinMutexGuard {
            _held: self.lock.try_lock(cpu_id, mask)?,
            value: &self.value,
        })
    }
}

/// The data of an [`IrqSpinMutex`] while its lock is held. The reference to the
/// cell keeps the guard on the CPU that took it: it is neither `Send` nor `Sync`.
pub struct IrqSpinMutexGuard<'a, T, M: IrqMask> {
    _held: IrqSpinGuard<'a, (), M>,
    value: &'a UnsafeCell<T>,
}

impl<T, M: IrqMask> Deref for IrqSpinMutexGuard<'_, T, M> {
    type Target = T;

    #[inline]
    #[allow(unsafe_code)]
    fn deref(&self) -> &T {
        // SAFETY: SITE-SYNC-002: `_held` keeps every other guard out until this one is gone,
        // and `&self` keeps `deref_mut` of this one out for as long as the
        // result lives.
        unsafe { &*self.value.get() }
    }
}

impl<T, M: IrqMask> DerefMut for IrqSpinMutexGuard<'_, T, M> {
    #[inline]
    #[allow(unsafe_code)]
    fn deref_mut(&mut self) -> &mut T {
        // SAFETY: SITE-SYNC-003: `_held` keeps every other guard out until this one is gone,
        // and `&mut self` makes this the only reference out of this one.
        unsafe { &mut *self.value.get() }
    }
}

/// Several [`IrqSpinMutex`]es that one CPU takes one after the other and frees again, the last
/// one first. A guard for each would repeat the CPU and the mask, and a kernel thread that
/// holds dozens of locks has only a few pages of stack.
pub struct IrqSpinMutexSet<'a, T, M: IrqMask, const N: usize> {
    taken: [Option<&'a IrqSpinMutex<T>>; N],
    len: usize,
    cpu_id: usize,
    mask: &'a M,
    /// How the first lock found the mask. The others found it closed.
    prev_masked: bool,
    /// Like a guard, it stays on the CPU that took the locks.
    stays: PhantomData<&'a UnsafeCell<T>>,
}

impl<'a, T, M: IrqMask, const N: usize> IrqSpinMutexSet<'a, T, M, N> {
    pub const fn new(cpu_id: usize, mask: &'a M) -> Self {
        Self {
            taken: [None; N],
            len: 0,
            cpu_id,
            mask,
            prev_masked: false,
            stays: PhantomData,
        }
    }

    /// Take one more, see [`IrqSpinLock::lock`]. `false` says that the set is full, or
    /// already holds `mutex`, and has not taken it.
    #[must_use]
    pub fn lock(&mut self, mutex: &'a IrqSpinMutex<T>, hook: &dyn YieldHook) -> bool {
        if self
            .taken
            .iter()
            .take(self.len)
            .any(|one| one.is_some_and(|one| ptr::eq(one, mutex)))
        {
            return false;
        }
        let Some(slot) = self.taken.get_mut(self.len) else {
            return false;
        };
        let guard = ManuallyDrop::new(mutex.lock.lock(self.cpu_id, self.mask, hook));
        if self.len == 0 {
            self.prev_masked = guard.prev_masked;
        }
        *slot = Some(mutex);
        self.len += 1;
        true
    }

    /// The data of `mutex`, if the set has taken it.
    pub fn get_mut(&mut self, mutex: &IrqSpinMutex<T>) -> Option<&mut T> {
        let own = |one: &Option<&IrqSpinMutex<T>>| one.is_some_and(|one| ptr::eq(one, mutex));
        let at = self.taken.iter().take(self.len).position(own)?;
        self.value(at)
    }

    /// Work on the data of all that the set has taken, the first one first.
    pub fn for_each_mut(&mut self, mut work: impl FnMut(&mut T)) {
        for at in 0..self.len {
            if let Some(value) = self.value(at) {
                work(value);
            }
        }
    }

    #[allow(unsafe_code)]
    fn value(&mut self, at: usize) -> Option<&mut T> {
        let mutex = self.taken.get(at).copied().flatten()?;
        // SAFETY: SITE-SYNC-007: a mutex is in `taken` from when the set took its lock until just before the
        // set frees it, so nobody else has a reference to its value, and `&mut self` makes
        // this the only one out of the set.
        Some(unsafe { &mut *mutex.value.get() })
    }

    /// Free the lock that was taken last. `before` sees it while it is still held. `false`
    /// says that the set has none.
    pub fn unlock_last(&mut self, before: impl FnOnce(&IrqSpinLock)) -> bool {
        let Some(last) = self.len.checked_sub(1) else {
            return false;
        };
        let Some(slot) = self.taken.get_mut(last) else {
            return false;
        };
        let Some(mutex) = *slot else {
            return false;
        };
        before(&mutex.lock);
        *slot = None;
        self.len = last;
        drop(IrqSpinGuard {
            lock: &mutex.lock,
            mask: self.mask,
            prev_masked: last != 0 || self.prev_masked,
            cpu_id: self.cpu_id,
        });
        true
    }
}

impl<T, M: IrqMask, const N: usize> Drop for IrqSpinMutexSet<'_, T, M, N> {
    fn drop(&mut self) {
        while self.unlock_last(|_| {}) {}
    }
}

/// How long one processor waits for others.
///
/// The turns of a loop say nothing about the others: on a crowded host they can
/// stand still while this one turns (`fos-ay93u`). Only time counts, and only
/// time in which nothing happened. A leap of the clock from one turn to the
/// next counts little: then this one stood still, and maybe the others too.
#[derive(Clone, Copy, Debug)]
pub struct Patience {
    now: fn() -> u64,
    ticks: u64,
}

impl Patience {
    /// Give up after `ticks` of the clock `now` without any progress.
    pub const fn new(now: fn() -> u64, ticks: u64) -> Self {
        Self { now, ticks }
    }

    pub fn now(&self) -> u64 {
        (self.now)()
    }

    /// The same time in turns that last `ticks` each. Returns `0` if `ticks == 0`.
    pub const fn turns(&self, ticks: u64) -> u64 {
        match self.ticks.checked_div(ticks) {
            Some(v) => v,
            None => 0,
        }
    }

    /// Wait until `done`. `progress` is a number that changes with everything
    /// the others get done. The answer is whether they are done.
    #[must_use]
    pub fn until(&self, done: impl Fn() -> bool, progress: impl Fn() -> u64) -> bool {
        let (mut seen, mut last, mut waited) = (progress(), self.now(), 0u64);
        while !done() {
            let now = self.now();
            waited = waited.saturating_add(now.wrapping_sub(last).min(self.ticks / 64 + 1));
            last = now;
            let at = progress();
            if at != seen {
                (seen, waited) = (at, 0);
            } else if waited >= self.ticks {
                return done();
            }
            core::hint::spin_loop();
        }
        true
    }
}

/// A value that is put in once and then stays for as long as the cell.
///
/// Nobody takes a lock to read it, so all CPUs can read the directory of a pool
/// that still grows (`fos-twuo4`).
pub struct OnceSlot<T> {
    state: AtomicU8,
    value: UnsafeCell<Option<T>>,
}

// SAFETY: SITE-SYNC-004: `set` moves a value in from any CPU, which needs `T: Send`, and `get`
// lends it to all of them, which needs `T: Sync`. The value is written by the one
// CPU that claimed the empty cell and read only after its Release store.
#[allow(unsafe_code)]
unsafe impl<T: Send + Sync> Sync for OnceSlot<T> {}

impl<T> Default for OnceSlot<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T> OnceSlot<T> {
    pub const fn new() -> Self {
        Self {
            state: AtomicU8::new(PUB_EMPTY),
            value: UnsafeCell::new(None),
        }
    }

    #[inline]
    #[allow(unsafe_code)]
    pub fn get(&self) -> Option<&T> {
        if self.state.load(Ordering::Acquire) != PUB_READY {
            return None;
        }
        // SAFETY: SITE-SYNC-005: the cell is ready, which happens once and for good. Nobody writes
        // to it any more, and the Acquire load has seen the whole value.
        unsafe { (*self.value.get()).as_ref() }
    }

    /// Put the value in. Whoever comes second gets its own back, maybe before the
    /// first one can be read.
    #[allow(unsafe_code)]
    pub fn set(&self, value: T) -> Result<(), T> {
        if self
            .state
            .compare_exchange(
                PUB_EMPTY,
                PUB_CLAIMING,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_err()
        {
            return Err(value);
        }
        // SAFETY: SITE-SYNC-006: only one CPU ever claims the cell, and nobody reads it before it
        // is ready, so this is the only reference. What it overwrites is `None`.
        unsafe { *self.value.get() = Some(value) };
        self.state.store(PUB_READY, Ordering::Release);
        Ok(())
    }
}

#[cfg(test)]
mod irq_spinlock_tests {
    use super::*;

    /// A clock that goes on by one with each look at it.
    fn looks() -> u64 {
        static LOOKS: AtomicU64 = AtomicU64::new(0);
        LOOKS.fetch_add(1, Ordering::Relaxed)
    }

    /// A clock that jumps by `2^60` on each look so `Patience` saturation at `u64::MAX` finishes in 64 turns.
    fn huge_leaps() -> u64 {
        static HUGE: AtomicU64 = AtomicU64::new(0);
        HUGE.fetch_add(1u64 << 60, Ordering::Relaxed)
    }

    #[test]
    fn fos_ay93u_patience_ends_only_without_progress() {
        // One step in every 40 looks, 100 steps: 80 times the patience in all.
        let turns = AtomicU64::new(0);
        let steps = || turns.fetch_add(1, Ordering::Relaxed) / 40;
        let slow = Patience::new(looks, 50);
        assert!(slow.until(|| turns.load(Ordering::Relaxed) >= 4000, steps));

        // Defect: it does not look at what the others do. The same wait fails.
        let more = AtomicU64::new(0);
        let late = || more.fetch_add(1, Ordering::Relaxed) >= 4000;
        assert!(!slow.until(late, || 0));

        // The clock leaps on every turn. That is not the patience of one turn.
        let leaps = Patience::new(|| looks() * 1000, 50);
        let few = AtomicU64::new(0);
        assert!(leaps.until(|| few.fetch_add(1, Ordering::Relaxed) >= 40, || 0));
        assert!(!leaps.until(|| false, || 0));

        // The others stop after 3 steps. It goes on for its patience and no more.
        turns.store(0, Ordering::Relaxed);
        let stops = || steps().min(3);
        assert!(!slow.until(|| false, stops));
        let waited = turns.load(Ordering::Relaxed);
        assert!((120 + 49..=120 + 52).contains(&waited), "{waited}");
        assert!(Patience::new(looks, 0).until(|| true, || 0));

        // Regression: `ticks == u64::MAX` must saturate rather than overflow/wrap,
        // and `turns(0)` must fail closed to `0` rather than panicking on divide-by-zero.
        assert!(!Patience::new(huge_leaps, u64::MAX).until(|| false, || 0));
        assert_eq!(slow.turns(10), 5);
        assert_eq!(slow.turns(0), 0);
    }

    #[test]
    fn fos_ay93u_a_waiter_has_its_turn_by_order_or_by_time() {
        let lock = IrqSpinLock::new(7, ()).with_turns_per_place(10);
        let mask = AtomicIrqMask::new(true);
        let in_it = lock.lock(0, &mask, &NoopYield);
        assert!(lock.has_its_turn(0, 0) && !lock.enter());
        assert!(!lock.has_its_turn(1, 9) && lock.has_its_turn(1, 10));
        assert!(!lock.has_its_turn(3, 29) && lock.has_its_turn(3, 30));
        drop(in_it);
        assert!(lock.has_its_turn(1, 0) && !lock.has_its_turn(2, 9));

        // Someone takes a ticket and stands still. The next one waits its time
        // out, and the lock still counts the first ticket as open.
        lock.next_ticket.fetch_add(1, Ordering::Relaxed);
        assert!(lock.try_lock(1, &mask).is_none());
        drop(lock.lock(2, &mask, &NoopYield));
        assert_eq!(lock.stats().spins, 10);
        assert!(!lock.is_locked() && lock.has_its_turn(1, 0));

        // The numbers may wrap around.
        let old = IrqSpinLock::new(8, ());
        old.next_ticket.store(usize::MAX, Ordering::Relaxed);
        old.finished.store(usize::MAX, Ordering::Relaxed);
        for _ in 0..3 {
            drop(old.lock(0, &mask, &NoopYield));
            drop(old.try_lock(0, &mask).expect("nobody else is there"));
        }
        assert_eq!((old.stats().acquires, old.stats().spins), (6, 0));
    }

    #[test]
    fn irq_spinlock_masks_and_restores_nested_irq_state() {
        let lock = IrqSpinLock::new(42, AtomicU64::new(0));
        let mask = AtomicIrqMask::new(false);
        assert!(!mask.is_masked());

        {
            let guard = lock.lock(0, &mask, &NoopYield);
            assert!(mask.is_masked());
            assert!(!guard.prev_irq_masked());
            assert_eq!(lock.holder_cpu(), Some(0));
            assert!(lock.is_locked());
            assert_eq!(mask.deliver_irq(true), Err(SyncError::IrqMasked));
            assert_eq!(guard.probe_irq_while_held(), Ok(()));
            guard.fetch_add(7, Ordering::Relaxed);
            // Non-blocking try_lock must see busy and keep IRQs masked on caller.
            assert!(lock.try_lock(1, &mask).is_none());
            assert!(mask.is_masked());
        }

        assert!(!mask.is_masked());
        assert!(!lock.is_locked());
        assert_eq!(lock.holder_cpu(), None);
        assert_eq!(mask.deliver_irq(false), Ok(()));
        assert_eq!(mask.deferred_count(), 1);
        assert_eq!(mask.delivered_count(), 1);
        assert_eq!(lock.stats().acquires, 1);
        assert_eq!(lock.stats().irq_violations, 0);

        // When IRQs were already masked before acquire, drop keeps them masked.
        mask.set_masked(true);
        {
            let guard = lock.try_lock(1, &mask).expect("uncontended try_lock");
            assert!(guard.prev_irq_masked());
            assert!(mask.is_masked());
            assert_eq!(guard.load(Ordering::Relaxed), 7);
        }
        assert!(mask.is_masked());
        assert_eq!(lock.stats().acquires, 2);
    }

    #[test]
    fn irq_spinlock_enforces_locking_spec_hierarchy_and_catches_unmasked_irq() {
        let lock_a = IrqSpinLock::new(101, AtomicU64::new(0));
        let lock_b = IrqSpinLock::new(102, AtomicU64::new(0));
        let mask = AtomicIrqMask::new(false);
        let mut cpu = CpuLockState::try_new(0, 8, 4).unwrap();
        let mut budget = AllocBudget::unlimited();

        // Legal: PageTable -> Mappings -> IrqSpinLock (leaf).
        cpu.acquire(LockClass::PageTable(1), &mut budget, &NoopYield)
            .unwrap();
        cpu.acquire(LockClass::Mappings(9), &mut budget, &NoopYield)
            .unwrap();
        let g = lock_a
            .lock_with_cpu_state(&mut cpu, &mask, &mut budget, &NoopYield)
            .unwrap();
        assert!(cpu.effective_irq_masked());
        // Interrupt cannot enter while IrqSpinLock is held.
        assert_eq!(cpu.enter_irq(), Err(SyncError::IrqMasked));
        // Nested IrqSpinLock is forbidden (leaf class).
        assert_eq!(
            lock_b
                .lock_with_cpu_state(&mut cpu, &mask, &mut budget, &NoopYield)
                .err(),
            Some(SyncError::LockOrderViolation {
                held: LockClass::IrqShared(101),
                requested: LockClass::IrqShared(102),
            })
        );
        // Waiting / sleeping under IrqSpinLock is forbidden.
        assert!(matches!(
            cpu.check_wait(WaitKind::Sleep),
            Err(SyncError::WouldBlock { .. })
        ));
        g.unlock(&mut cpu, &NoopYield).unwrap();
        cpu.release(LockClass::Mappings(9), &NoopYield).unwrap();
        cpu.release(LockClass::PageTable(1), &NoopYield).unwrap();
        assert_eq!(cpu.hold_count(), 0);
        assert!(!mask.is_masked());

        // Forbidden: RunQueue -> IrqSpinLock.
        cpu.acquire(LockClass::RunQueue(0), &mut budget, &NoopYield)
            .unwrap();
        assert_eq!(
            lock_a
                .lock_with_cpu_state(&mut cpu, &mask, &mut budget, &NoopYield)
                .err(),
            Some(SyncError::LockOrderViolation {
                held: LockClass::RunQueue(0),
                requested: LockClass::IrqShared(101),
            })
        );
        cpu.release(LockClass::RunQueue(0), &NoopYield).unwrap();

        // Forbidden: NMI -> IrqSpinLock.
        cpu.enter_nmi().unwrap();
        assert_eq!(
            lock_a
                .lock_with_cpu_state(&mut cpu, &mask, &mut budget, &NoopYield)
                .err(),
            Some(SyncError::LockContextRefused(LockClass::MaskIrq))
        );
        cpu.exit_nmi().unwrap();

        // Seeded fault: unmasked IRQ backend is caught immediately.
        let bad_mask = UnmaskedFaultIrq;
        assert_eq!(
            lock_a.lock_strict(0, &bad_mask, &NoopYield).err(),
            Some(SyncError::IrqNotMaskedWhileHeld)
        );
        assert_eq!(
            lock_a
                .lock_with_cpu_state(&mut cpu, &bad_mask, &mut budget, &NoopYield)
                .err(),
            Some(SyncError::IrqNotMaskedWhileHeld)
        );
        assert_eq!(cpu.hold_count(), 0);
        assert!(lock_a.stats().irq_violations >= 2);

        // Regression: broken UnmaskedFaultIrq must fail closed BEFORE spinning or
        // bumping `acquires`, even while another CPU holds `lock_a`.
        let held_by_cpu0 = lock_a.lock(0, &mask, &NoopYield);
        let stats_before = lock_a.stats();
        let mut cpu1 = CpuLockState::try_new(1, 8, 4).unwrap();
        assert_eq!(
            lock_a.lock_strict(1, &bad_mask, &NoopYield).err(),
            Some(SyncError::IrqNotMaskedWhileHeld)
        );
        assert_eq!(
            lock_a
                .lock_with_cpu_state(&mut cpu1, &bad_mask, &mut budget, &NoopYield)
                .err(),
            Some(SyncError::IrqNotMaskedWhileHeld)
        );
        assert_eq!(cpu1.hold_count(), 0);
        assert_eq!(lock_a.stats().acquires, stats_before.acquires);
        assert_eq!(lock_a.stats().spins, stats_before.spins);
        assert_eq!(
            lock_a.stats().irq_violations,
            stats_before.irq_violations + 2
        );
        drop(held_by_cpu0);

        // Seeded fault: unmasking mid-hold and taking an interrupt is caught.
        let guard = lock_a.lock(0, &mask, &NoopYield);
        mask.set_masked(false);
        assert_eq!(
            mask.deliver_irq(true),
            Err(SyncError::IrqTakenWhileLockHeld)
        );
        assert_eq!(
            guard.probe_irq_while_held(),
            Err(SyncError::IrqTakenWhileLockHeld)
        );
        drop(guard);
        assert_eq!(mask.violation_count(), 1);
    }

    #[test]
    fn irq_spinlock_valid_inside_irq_handler_and_preserves_outer_mask() {
        let lock = IrqSpinLock::new(77, AtomicU64::new(0));
        let mask = AtomicIrqMask::new(false);
        let mut cpu = CpuLockState::try_new(0, 8, 4).unwrap();
        let mut budget = AllocBudget::unlimited();

        cpu.enter_irq().unwrap();
        let g = lock
            .lock_with_cpu_state(&mut cpu, &mask, &mut budget, &NoopYield)
            .unwrap();
        g.state().fetch_add(1, Ordering::Relaxed);
        g.unlock(&mut cpu, &NoopYield).unwrap();
        cpu.exit_irq().unwrap();
        assert_eq!(cpu.hold_count(), 0);
        assert_eq!(lock.into_inner().into_inner(), 1);
    }
}
