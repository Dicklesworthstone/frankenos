//! FRM.18 (`fos-4moud`) — Kernel synchronization primitives (`fos-frame-sync`).
//!
//! Pure `no_std + alloc`, zero external crates (Doctrine C2), `#![forbid(unsafe_code)]`
//! (Doctrine C1 — strictly safer than the C1 allowlist budget).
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
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU8, AtomicU64, AtomicUsize, Ordering, fence};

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

    /// Inspect the next committed ticket without freeing the cell. The
    /// consumer can reserve output before committing with `pop`.
    pub fn front(&mut self) -> Option<(usize, u64)> {
        let pos = self.dequeue_pos.load(Ordering::Relaxed);
        self.published_at(pos).map(|ticket| (pos, ticket))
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
}

impl AllocBudget {
    pub const fn unlimited() -> Self {
        Self {
            allocations: 0,
            fail_at: None,
        }
    }

    pub const fn fail_on(nth: usize) -> Self {
        Self {
            allocations: 0,
            fail_at: Some(nth),
        }
    }

    pub fn charge(&mut self) -> Result<(), SyncError> {
        let next = self.allocations.saturating_add(1);
        if self.fail_at == Some(next) {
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
        self.explicit_irq_masked
            || self
                .holds
                .iter()
                .any(|h| matches!(h.guard, LockClass::MaskIrq | LockClass::IrqShared(_)))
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
                    (_, IrqShared(_)) => !matches!(held, IrqShared(_) | RunQueue(_)),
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
