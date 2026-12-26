//! `NUC.10 G1` (`fos-2d5ua`): Per-CPU hierarchical 256-slot timer wheel,
//! near-deadline min-heap, overflow min-heap, generation-stamped O(1) cancelable
//! timer objects, slack coalescing, and tickless next-shot synthesis (`plan §8.10`, `§10.5`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline. Cancellation and slot release use
//! an intrusive free list and are strictly O(1) and infallible (zero allocation).
#![forbid(unsafe_code)]

use crate::RegionId;
use core::num::NonZeroU64;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::{FallibleMap, FallibleVec};

/// Slots per hierarchical wheel level (`§8.10`, asupersync design).
pub const WHEEL_SLOTS: usize = 256;

/// Number of hierarchical levels (1 ms, 256 ms, 65.5 s, 16,777 s -> ~49.7 days).
pub const WHEEL_LEVELS: usize = 4;

/// Coarse base tick of wheel level 0 (1 ms in nanoseconds).
pub const WHEEL_TICK_NS: u64 = 1_000_000;

/// Deadlines within 4 ms of `now_ns` are placed in the exact-nanosecond near-deadline heap.
pub const NEAR_HORIZON_NS: u64 = 4_000_000;

/// Opaque generation-stamped timer handle (`O(1)` cancellation, safe across slot reuse).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerHandle {
    pub slot: u32,
    pub generation: u64,
}

/// The first deadline fixes the phase, including after a delayed wakeup.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PeriodicTimer {
    pub first_deadline_ns: u64,
    pub period_ns: NonZeroU64,
    pub slack_ns: u64,
}

/// One batch per due generation, ordered by first outstanding deadline and slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiredTimer {
    pub handle: TimerHandle,
    pub owner_region: RegionId,
    pub key: u64,
    pub deadline_ns: u64,
    pub slack_ns: u64,
    pub fired_at_ns: u64,
    pub periodic: bool,
    pub expiries: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerError {
    OutOfMemory,
    InvalidHandle,
    StaleHandle,
    GenerationExhausted,
    SequenceExhausted,
    ClockRegression,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Vacant { next_free: Option<u32> },
    Armed,
}

#[derive(Clone, Copy, Debug)]
struct TimerSlot {
    generation: u64,
    state: SlotState,
    owner_region: RegionId,
    key: u64,
    deadline_ns: u64,
    slack_ns: u64,
    period_ns: Option<NonZeroU64>,
}

impl TimerSlot {
    /// Count due edges in constant time, even across a long sleep. Compute
    /// the next deadline from the remainder so the last edge never wraps.
    fn expiry(self, now: u64) -> Result<(u64, Option<u64>), TimerError> {
        let Some(period) = self.period_ns else {
            return Ok((1, None));
        };
        let elapsed = now - self.deadline_ns;
        let count = (elapsed / period)
            .checked_add(1)
            .ok_or(TimerError::SequenceExhausted)?;
        let next = now.checked_add(period.get() - elapsed % period);
        Ok((count, next))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Destination {
    Near,
    Bucket(usize, usize),
    Overflow,
}

/// Entry stored inside the wheel buckets, near-deadline heap, or overflow heap.
/// Lazy deletion: if `slots[slot].generation != generation`, the entry is stale and discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueueEntry {
    deadline_ns: u64,
    slot: u32,
    generation: u64,
}

impl QueueEntry {
    fn live_slot(self, slots: &[TimerSlot]) -> Option<TimerSlot> {
        slots.get(self.slot as usize).copied().filter(|slot| {
            slot.state == SlotState::Armed
                && slot.generation == self.generation
                && slot.deadline_ns == self.deadline_ns
        })
    }
}

// Keep cancellation O(1). Only scan a destination if its next reservation
// would grow the backing store. A heap must restore order after swap-removal.
fn reclaim_stale(
    items: &mut FallibleVec<QueueEntry>,
    slots: &[TimerSlot],
    additional: usize,
) -> Result<bool, TimerError> {
    if additional <= items.capacity() - items.len() {
        return Ok(false);
    }
    let before = items.len();
    for i in (0..before).rev() {
        let entry = items
            .get(i)
            .ok_or(TimerError::InvariantViolation("missing timer queue entry"))?;
        if entry.live_slot(slots).is_none() {
            items
                .try_swap_remove(i)
                .map_err(|_| TimerError::InvariantViolation("missing stale timer"))?;
        }
    }
    Ok(items.len() != before)
}

/// Binary min-heap over `FallibleVec<QueueEntry>` ordered by `(deadline_ns, slot)`.
struct MinHeap {
    items: FallibleVec<QueueEntry>,
}

impl MinHeap {
    fn new() -> Self {
        Self {
            items: FallibleVec::new(),
        }
    }

    fn peek(&self) -> Option<QueueEntry> {
        self.items.as_slice().first().copied()
    }

    fn key(e: QueueEntry) -> (u64, u32) {
        (e.deadline_ns, e.slot)
    }

    fn swap_entries(&mut self, a: usize, b: usize) {
        if a == b {
            return;
        }
        let va = *self.items.get(a).expect("valid heap index a");
        let vb = *self.items.get(b).expect("valid heap index b");
        *self.items.get_mut(a).expect("valid heap index a") = vb;
        *self.items.get_mut(b).expect("valid heap index b") = va;
    }

    fn reclaim(&mut self, slots: &[TimerSlot], additional: usize) -> Result<(), TimerError> {
        if reclaim_stale(&mut self.items, slots, additional)? {
            for parent in (0..self.items.len() / 2).rev() {
                self.sift_down(parent);
            }
        }
        Ok(())
    }

    fn try_push(
        &mut self,
        entry: QueueEntry,
        slots: &[TimerSlot],
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        self.reclaim(slots, 1)?;
        self.items
            .try_push(entry, budget)
            .map_err(|_| TimerError::OutOfMemory)?;
        let mut idx = self.items.len() - 1;
        while idx > 0 {
            let parent = (idx - 1) / 2;
            let cur = *self.items.get(idx).unwrap();
            let par = *self.items.get(parent).unwrap();
            if Self::key(cur) < Self::key(par) {
                self.swap_entries(idx, parent);
                idx = parent;
            } else {
                break;
            }
        }
        Ok(())
    }

    fn pop(&mut self) -> Option<QueueEntry> {
        let len = self.items.len();
        if len == 0 {
            return None;
        }
        self.swap_entries(0, len - 1);
        let top = self.items.pop()?;
        self.sift_down(0);
        Some(top)
    }

    fn sift_down(&mut self, mut idx: usize) {
        while idx < self.items.len() / 2 {
            let left = idx * 2 + 1;
            let right = left + 1;
            // Every internal node has a left child. Only the last parent
            // can lack a right child.
            let entries = self.items.as_slice();
            let smallest = if entries
                .get(right)
                .is_some_and(|&entry| Self::key(entry) < Self::key(entries[left]))
            {
                right
            } else {
                left
            };
            if Self::key(entries[idx]) <= Self::key(entries[smallest]) {
                break;
            }
            self.swap_entries(idx, smallest);
            idx = smallest;
        }
    }
}

// One directory entry per word of the occupancy bitmap. Allocate the
// corresponding bucket headers together, on the first arm or renewal in
// that word. A near or overflow timer needs none of the 1,024 headers.
type WheelWord = FallibleVec<FallibleVec<QueueEntry>>;
const WORD_BITS: usize = u64::BITS as usize;
const WORDS_PER_LEVEL: usize = WHEEL_SLOTS / WORD_BITS;

/// Per-CPU hierarchical timer wheel + near-deadline heap + overflow heap (`NUC.10`, §8.10).
pub struct CpuTimerWheel {
    now_ns: u64,
    slots: FallibleVec<TimerSlot>,
    free_head: Option<u32>,
    active_count: usize,
    /// Exact-nanosecond min-heap for near deadlines (`<= now_ns + NEAR_HORIZON_NS`).
    near_heap: MinHeap,
    wheel: FallibleVec<WheelWord>,
    /// A set bit always has a funded, nonempty bucket, even after a refusal.
    wheel_bitmap: [[u64; WORDS_PER_LEVEL]; WHEEL_LEVELS],
    /// Min-heap for deadlines beyond wheel level 3 horizon.
    overflow_heap: MinHeap,
    // Scratch counts for long renewals. No allocation for one-shots or
    // short periods. Capacity is reused after an allocation refusal.
    renewals: FallibleMap<Destination, usize>,
}

impl CpuTimerWheel {
    pub fn try_new(initial_now_ns: u64, budget: &mut AllocBudget) -> Result<Self, TimerError> {
        let words = WHEEL_LEVELS * WORDS_PER_LEVEL;
        let mut wheel =
            FallibleVec::try_with_capacity(words, budget).map_err(|_| TimerError::OutOfMemory)?;
        for _ in 0..words {
            wheel
                .try_push(FallibleVec::new(), budget)
                .map_err(|_| TimerError::OutOfMemory)?;
        }
        Ok(Self {
            now_ns: initial_now_ns,
            slots: FallibleVec::new(),
            free_head: None,
            active_count: 0,
            near_heap: MinHeap::new(),
            wheel,
            wheel_bitmap: [[0; WORDS_PER_LEVEL]; WHEEL_LEVELS],
            overflow_heap: MinHeap::new(),
            renewals: FallibleMap::new(),
        })
    }

    pub fn now_ns(&self) -> u64 {
        self.now_ns
    }

    pub fn active_count(&self) -> usize {
        self.active_count
    }

    pub fn is_idle(&self) -> bool {
        self.active_count == 0
    }

    fn word_index(level: usize, slot: usize) -> usize {
        level * WORDS_PER_LEVEL + slot / WORD_BITS
    }

    // Prepare the whole word before setting any bit. If the subsequent
    // entry reservation fails, keep the empty queues for the next arm.
    fn fund_bucket<'a>(
        wheel: &'a mut FallibleVec<WheelWord>,
        level: usize,
        slot: usize,
        budget: &mut AllocBudget,
    ) -> Result<&'a mut FallibleVec<QueueEntry>, TimerError> {
        let word = wheel
            .get_mut(Self::word_index(level, slot))
            .ok_or(TimerError::InvariantViolation("wheel word OOB"))?;
        if word.is_empty() {
            let mut buckets = WheelWord::try_with_capacity(WORD_BITS, budget)
                .map_err(|_| TimerError::OutOfMemory)?;
            for _ in 0..WORD_BITS {
                buckets
                    .try_push(FallibleVec::new(), budget)
                    .map_err(|_| TimerError::OutOfMemory)?;
            }
            *word = buckets;
        }
        word.get_mut(slot % WORD_BITS)
            .ok_or(TimerError::InvariantViolation("wheel bucket OOB"))
    }

    #[inline]
    fn set_bitmap(&mut self, level: usize, slot: usize) {
        self.wheel_bitmap[level][slot / WORD_BITS] |= 1u64 << (slot % WORD_BITS);
    }

    #[inline]
    fn clear_bitmap(&mut self, level: usize, slot: usize) {
        self.wheel_bitmap[level][slot / WORD_BITS] &= !(1u64 << (slot % WORD_BITS));
    }

    fn live_entry(&self, entry: QueueEntry) -> Option<TimerSlot> {
        entry.live_slot(self.slots.as_slice())
    }

    fn armed_slot(&self, handle: TimerHandle) -> Option<&TimerSlot> {
        self.slots
            .get(handle.slot as usize)
            .filter(|s| s.state == SlotState::Armed && s.generation == handle.generation)
    }

    pub(super) fn is_armed(&self, handle: TimerHandle) -> bool {
        self.armed_slot(handle).is_some()
    }

    fn destination(now_ns: u64, deadline_ns: u64) -> Destination {
        let delta_ns = deadline_ns.saturating_sub(now_ns);
        if delta_ns <= NEAR_HORIZON_NS {
            return Destination::Near;
        }
        let delta_ticks = delta_ns / WHEEL_TICK_NS;
        let target_tick = deadline_ns / WHEEL_TICK_NS;
        for level in 0..WHEEL_LEVELS {
            if delta_ticks < 1u64 << (8 * (level + 1)) {
                let slot = ((target_tick >> (8 * level)) & 0xff) as usize;
                return Destination::Bucket(level, slot);
            }
        }
        Destination::Overflow
    }

    fn route_entry(
        &mut self,
        entry: QueueEntry,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        match Self::destination(self.now_ns, entry.deadline_ns) {
            Destination::Near => self
                .near_heap
                .try_push(entry, self.slots.as_slice(), budget),
            Destination::Overflow => {
                self.overflow_heap
                    .try_push(entry, self.slots.as_slice(), budget)
            }
            Destination::Bucket(level, slot) => {
                let bucket = Self::fund_bucket(&mut self.wheel, level, slot, budget)?;
                reclaim_stale(bucket, self.slots.as_slice(), 1)?;
                bucket
                    .try_push(entry, budget)
                    .map_err(|_| TimerError::OutOfMemory)?;
                self.set_bitmap(level, slot);
                Ok(())
            }
        }
    }

    /// Arm a new timer object with `(deadline_ns, slack_ns)` owned by `owner_region`.
    /// Fallible: on `OutOfMemory`, leaves the wheel state completely unchanged.
    pub fn arm(
        &mut self,
        owner_region: RegionId,
        key: u64,
        deadline_ns: u64,
        slack_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<TimerHandle, TimerError> {
        self.arm_with_period(owner_region, key, deadline_ns, None, slack_ns, budget)
    }

    pub(super) fn arm_with_period(
        &mut self,
        owner_region: RegionId,
        key: u64,
        deadline_ns: u64,
        period_ns: Option<NonZeroU64>,
        slack_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<TimerHandle, TimerError> {
        let (slot_idx, generation, reused_prev_free) = if let Some(idx) = self.free_head {
            let slot = &self.slots.as_slice()[idx as usize];
            let SlotState::Vacant { next_free } = slot.state else {
                return Err(TimerError::InvariantViolation("corrupt free list head"));
            };
            let gen_next = slot
                .generation
                .checked_add(1)
                .ok_or(TimerError::GenerationExhausted)?;
            (idx, gen_next, Some(next_free))
        } else {
            let idx = u32::try_from(self.slots.len()).map_err(|_| TimerError::OutOfMemory)?;
            (idx, 1u64, None)
        };

        let entry = QueueEntry {
            deadline_ns,
            slot: slot_idx,
            generation,
        };

        // Allocate/reserve slot storage BEFORE mutating free_head or routing if pushing new slot!
        if reused_prev_free.is_none() {
            self.slots
                .try_push(
                    TimerSlot {
                        generation,
                        state: SlotState::Armed,
                        owner_region,
                        key,
                        deadline_ns,
                        slack_ns,
                        period_ns,
                    },
                    budget,
                )
                .map_err(|_| TimerError::OutOfMemory)?;
        }

        if let Err(err) = self.route_entry(entry, budget) {
            if reused_prev_free.is_none() {
                let _ = self.slots.pop();
            }
            return Err(err);
        }

        if let Some(next_free) = reused_prev_free {
            self.free_head = next_free;
            let slot = self
                .slots
                .get_mut(slot_idx as usize)
                .ok_or(TimerError::InvariantViolation("slot index OOB"))?;
            slot.generation = generation;
            slot.state = SlotState::Armed;
            slot.owner_region = owner_region;
            slot.key = key;
            slot.deadline_ns = deadline_ns;
            slot.slack_ns = slack_ns;
            slot.period_ns = period_ns;
        }

        self.active_count += 1;
        Ok(TimerHandle {
            slot: slot_idx,
            generation,
        })
    }

    fn release_slot_infallible(&mut self, slot_idx: u32) {
        if let Some(slot) = self.slots.get_mut(slot_idx as usize) {
            // Bump generation on release so any lingering handle or queued entry is immediately stale!
            slot.generation = slot.generation.saturating_add(1);
            if slot.generation < u64::MAX {
                slot.state = SlotState::Vacant {
                    next_free: self.free_head,
                };
                self.free_head = Some(slot_idx);
            } else {
                // Permanently retire a generation-exhausted slot so it cannot poison `free_head`.
                slot.state = SlotState::Vacant { next_free: None };
            }
            self.active_count -= 1;
        }
    }

    /// O(1) infallible zero-allocation timer cancellation by generation-stamped handle (`§8.10`).
    pub fn cancel(&mut self, handle: TimerHandle) -> Result<(), TimerError> {
        let slot = self
            .slots
            .as_slice()
            .get(handle.slot as usize)
            .ok_or(TimerError::InvalidHandle)?;
        if slot.state != SlotState::Armed || slot.generation != handle.generation {
            return Err(TimerError::StaleHandle);
        }
        self.release_slot_infallible(handle.slot);
        Ok(())
    }

    /// Cancel all live timers owned by `region` (called on region close for `FOS-INV-01` quiescence).
    pub fn cancel_region(&mut self, region: RegionId) -> usize {
        self.cancel_matching(|owner| owner == region)
    }

    pub(super) fn cancel_matching(&mut self, remove: impl Fn(RegionId) -> bool) -> usize {
        let mut cancelled = 0usize;
        let len = self.slots.len();
        for idx in 0..len {
            let slot = self.slots.as_slice()[idx];
            if slot.state == SlotState::Armed && remove(slot.owner_region) {
                self.release_slot_infallible(idx as u32);
                cancelled += 1;
            }
        }
        cancelled
    }

    /// Re-route any live wheel or overflow entries now eligible for `near_heap` or firing at `up_to_ns`.
    fn promote_due_into_near(
        &mut self,
        up_to_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        let horizon_ns = up_to_ns.saturating_add(NEAR_HORIZON_NS);
        // 1. Check overflow heap top entries.
        while let Some(top) = self.overflow_heap.peek() {
            if self.live_entry(top).is_none() {
                let _ = self.overflow_heap.pop();
                continue;
            }
            if top.deadline_ns <= horizon_ns {
                // Keep the only live copy in overflow until the push succeeds.
                self.near_heap
                    .try_push(top, self.slots.as_slice(), budget)?;
                self.overflow_heap.pop();
            } else {
                break;
            }
        }
        // 2. Scan non-empty hierarchical wheel buckets via occupancy bitmaps and promote due entries.
        for level in 0..WHEEL_LEVELS {
            for word_idx in 0..WORDS_PER_LEVEL {
                let mut mask = self.wheel_bitmap[level][word_idx];
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = word_idx * WORD_BITS + bit;
                    let bucket = self
                        .wheel
                        .get_mut(Self::word_index(level, slot))
                        .and_then(|word| word.get_mut(bit))
                        .ok_or(TimerError::InvariantViolation("unfunded wheel bit"))?;
                    // Buckets are unordered. Remove each entry only after its
                    // transfer, so a later refusal cannot duplicate it on retry.
                    let mut i = 0;
                    while let Some(&entry) = bucket.get(i) {
                        if entry.live_slot(self.slots.as_slice()).is_some() {
                            if entry.deadline_ns > horizon_ns {
                                i += 1;
                                continue;
                            }
                            self.near_heap
                                .try_push(entry, self.slots.as_slice(), budget)?;
                        }
                        bucket
                            .try_swap_remove(i)
                            .map_err(|_| TimerError::InvariantViolation("missing wheel entry"))?;
                    }
                    if bucket.is_empty() {
                        self.clear_bitmap(level, slot);
                    }
                }
            }
        }
        Ok(())
    }

    /// Compute the optimal next one-shot hardware timer deadline combining:
    /// - earliest armed timer deadline (with slack coalescing across overlapping windows!),
    /// - optional scheduler `slice_end_ns`,
    /// - optional `timed_lane_deadline_ns`.
    ///
    /// Returns `None` when the CPU is completely idle with zero armed timers (`§8.10`: no periodic tick!).
    pub fn next_shot_ns(
        &self,
        slice_end_ns: Option<u64>,
        timed_lane_deadline_ns: Option<u64>,
    ) -> Option<u64> {
        let timer_shot = self.earliest_coalesced_timer_shot();
        let mut best: Option<u64> = timer_shot;
        for cand in [slice_end_ns, timed_lane_deadline_ns].into_iter().flatten() {
            best = Some(best.map_or(cand, |b| b.min(cand)));
        }
        best
    }

    /// Slack-aware coalescing shot: finds the earliest armed deadline `d_min` and its upper
    /// bound `u_min = min(deadline + slack)` over all timers starting within `[d_min, u_min]`,
    /// returning the latest deadline inside `[d_min, u_min]` so all overlapping timers wake together
    /// without violating any single timer's `deadline + slack` guarantee!
    fn earliest_coalesced_timer_shot(&self) -> Option<u64> {
        if self.active_count == 0 {
            return None;
        }
        let mut min_upper = u64::MAX;
        let mut found = false;
        for slot in self.slots.as_slice() {
            if slot.state == SlotState::Armed {
                found = true;
                let upper = slot.deadline_ns.saturating_add(slot.slack_ns);
                if upper < min_upper {
                    min_upper = upper;
                }
            }
        }
        if !found {
            return None;
        }
        // Pick the latest hard `deadline_ns <= min_upper` so every timer whose hard deadline falls
        // at or before `min_upper` coalesces into a single wake, while never firing any timer early!
        let mut coalesced_target = 0u64;
        for slot in self.slots.as_slice() {
            if slot.state == SlotState::Armed && slot.deadline_ns <= min_upper {
                coalesced_target = coalesced_target.max(slot.deadline_ns);
            }
        }
        Some(coalesced_target.max(self.now_ns))
    }

    /// Advance monotonic clock to `new_now_ns` and fire all timers whose `deadline_ns <= new_now_ns`.
    /// Never fires a timer before its `deadline_ns` and never misses an expired timer!
    pub fn advance_to(
        &mut self,
        new_now_ns: u64,
        out: &mut FallibleVec<FiredTimer>,
        budget: &mut AllocBudget,
    ) -> Result<usize, TimerError> {
        self.prepare_advance(new_now_ns, out, None, budget)?;
        self.fire_prepared(new_now_ns, out, false, budget)
    }

    /// Fund the batch without publishing time. Include one sequence for each
    /// surviving generation, plus any extra edges it will deliver or renew.
    pub(super) fn prepare_advance(
        &mut self,
        new_now_ns: u64,
        out: &mut FallibleVec<FiredTimer>,
        survives: Option<&dyn Fn(RegionId) -> bool>,
        budget: &mut AllocBudget,
    ) -> Result<u64, TimerError> {
        if new_now_ns < self.now_ns {
            return Err(TimerError::ClockRegression);
        }
        if survives.is_none() {
            self.promote_due_into_near(new_now_ns, budget)?;
        }

        // A prior attempt may have stopped partway through preparation.
        while let Some(&(dest, _)) = self.renewals.as_slice().last() {
            self.renewals.remove(&dest);
        }
        let mut due = 0;
        let mut extra = 0_u64;
        let mut reserve_expiry = |slot: TimerSlot| -> Result<(), TimerError> {
            if slot.deadline_ns > new_now_ns {
                return Ok(());
            }
            due += 1;
            let (count, next) = slot.expiry(new_now_ns)?;
            // A surviving generation must still have one future edge funded.
            extra = extra
                .checked_add(if next.is_some() { count } else { count - 1 })
                .ok_or(TimerError::SequenceExhausted)?;
            let Some(next) = next else { return Ok(()) };
            let dest = Self::destination(new_now_ns, next);
            // Each near renewal reuses the entry popped just before it.
            if dest != Destination::Near {
                let n = self.renewals.get(&dest).copied().unwrap_or(0);
                self.renewals
                    .try_insert(dest, n + 1, budget)
                    .map_err(|_| TimerError::OutOfMemory)?;
            }
            Ok(())
        };
        let slots = self.slots.as_slice();
        let near = &mut self.near_heap.items;
        let horizon = new_now_ns.saturating_add(NEAR_HORIZON_NS);
        let beyond_horizon = |entries: &[QueueEntry], keep: &dyn Fn(RegionId) -> bool| {
            entries
                .iter()
                .filter(|entry| entry.deadline_ns > horizon)
                .filter_map(|entry| entry.live_slot(slots))
                .filter(|slot| keep(slot.owner_region))
                .count()
        };
        let active = if let Some(keep) = survives {
            // Cancellation can still be refused by a later funding step.
            // Size the heap after cancellation without removing a live copy
            // or moving a dying owner out of the way of an overflow sibling.
            // A refused later sample may already have promoted farther entries.
            let mut needed = beyond_horizon(near.as_slice(), keep);
            let mut active = 0;
            for &slot in slots {
                if slot.state == SlotState::Armed && keep(slot.owner_region) {
                    active += 1;
                    needed += usize::from(slot.deadline_ns <= horizon);
                    reserve_expiry(slot)?;
                }
            }
            near.try_reserve(needed.saturating_sub(near.len()), budget)
                .map_err(|_| TimerError::OutOfMemory)?;
            active
        } else {
            for &entry in near.as_slice() {
                if let Some(slot) = entry.live_slot(slots) {
                    reserve_expiry(slot)?;
                }
            }
            self.active_count
        };
        let sequences = (active as u64)
            .checked_add(extra)
            .ok_or(TimerError::SequenceExhausted)?;
        for &(dest, count) in self.renewals.as_slice() {
            let items = match dest {
                Destination::Near => continue,
                Destination::Overflow => {
                    if survives.is_none() {
                        // A live overflow root can hide stale entries.
                        self.overflow_heap.reclaim(slots, count)?;
                    }
                    &mut self.overflow_heap.items
                }
                Destination::Bucket(level, slot) => {
                    Self::fund_bucket(&mut self.wheel, level, slot, budget)?
                }
            };
            let additional = if let Some(keep) = survives {
                // All survivors through the horizon will move into near
                // before any renewals. A later push reclaims stale entries.
                let staying = beyond_horizon(items.as_slice(), keep);
                count.saturating_sub(items.len() - staying)
            } else {
                count
            };
            items
                .try_reserve(additional, budget)
                .map_err(|_| TimerError::OutOfMemory)?;
        }
        out.try_reserve(due, budget)
            .map_err(|_| TimerError::OutOfMemory)?;
        Ok(sequences)
    }

    /// Only cancellation can intervene between preparation and publication.
    pub(super) fn fire_prepared(
        &mut self,
        new_now_ns: u64,
        out: &mut FallibleVec<FiredTimer>,
        defer_promotion: bool,
        budget: &mut AllocBudget,
    ) -> Result<usize, TimerError> {
        if defer_promotion {
            self.promote_due_into_near(new_now_ns, budget)?;
        }
        self.now_ns = new_now_ns;
        let mut fired = 0usize;
        while let Some(top) = self.near_heap.peek() {
            let Some(slot) = self.live_entry(top) else {
                let _ = self.near_heap.pop();
                continue;
            };
            if top.deadline_ns > new_now_ns {
                break;
            }
            let (expiries, next) = slot.expiry(new_now_ns)?;
            // The reservation covers every live entry through new_now_ns.
            out.try_push(
                FiredTimer {
                    handle: TimerHandle {
                        slot: top.slot,
                        generation: top.generation,
                    },
                    owner_region: slot.owner_region,
                    key: slot.key,
                    deadline_ns: slot.deadline_ns,
                    slack_ns: slot.slack_ns,
                    fired_at_ns: new_now_ns,
                    periodic: slot.period_ns.is_some(),
                    expiries,
                },
                budget,
            )
            .map_err(|_| TimerError::OutOfMemory)?;
            let _ = self.near_heap.pop();
            if let Some(deadline_ns) = next {
                self.route_entry(QueueEntry { deadline_ns, ..top }, budget)?;
                self.slots
                    .get_mut(top.slot as usize)
                    .ok_or(TimerError::InvariantViolation("missing periodic slot"))?
                    .deadline_ns = deadline_ns;
            } else {
                self.release_slot_infallible(top.slot);
            }
            fired += 1;
        }
        Ok(fired)
    }

    /// Independent structural invariant check on the timer wheel.
    pub fn verify_invariants(&self) -> Result<(), TimerError> {
        if self.wheel.len() != WHEEL_LEVELS * WORDS_PER_LEVEL {
            return Err(TimerError::InvariantViolation("wheel directory length"));
        }
        let masks = self.wheel_bitmap.iter().flatten();
        for (&mask, word) in masks.zip(self.wheel.as_slice()) {
            if !word.is_empty() && word.len() != WORD_BITS {
                return Err(TimerError::InvariantViolation("partial wheel word"));
            }
            let mut occupied = 0;
            for (bit, bucket) in word.as_slice().iter().enumerate() {
                if !bucket.is_empty() {
                    occupied |= 1u64 << bit;
                }
            }
            if mask != occupied {
                return Err(TimerError::InvariantViolation("wheel bitmap mismatch"));
            }
        }
        for heap in [&self.near_heap, &self.overflow_heap] {
            for (i, child) in heap.items.as_slice().iter().enumerate().skip(1) {
                let parent = heap
                    .items
                    .get((i - 1) / 2)
                    .ok_or(TimerError::InvariantViolation("missing heap parent"))?;
                if (parent.deadline_ns, parent.slot) > (child.deadline_ns, child.slot) {
                    return Err(TimerError::InvariantViolation("timer heap order"));
                }
            }
        }
        let mut armed = 0usize;
        for (index, slot) in self.slots.as_slice().iter().enumerate() {
            if slot.state == SlotState::Armed {
                armed += 1;
                let entries = self
                    .near_heap
                    .items
                    .as_slice()
                    .iter()
                    .chain(self.overflow_heap.items.as_slice())
                    .chain(
                        self.wheel
                            .as_slice()
                            .iter()
                            .flat_map(|word| word.as_slice())
                            .flat_map(|bucket| bucket.as_slice()),
                    );
                let copies = entries
                    .filter(|entry| {
                        entry.slot as usize == index
                            && entry.generation == slot.generation
                            && entry.deadline_ns == slot.deadline_ns
                    })
                    .count();
                if copies != 1 {
                    return Err(TimerError::InvariantViolation(
                        "armed generation must be queued exactly once",
                    ));
                }
                if slot.deadline_ns.saturating_add(slot.slack_ns) < self.now_ns {
                    // Note: caller may hold an un-advanced deadline only if `advance_to` wasn't called yet;
                    // after `advance_to(now)`, zero armed timers may have `deadline_ns <= now_ns`!
                    return Err(TimerError::InvariantViolation(
                        "armed timer expired past deadline+slack without firing",
                    ));
                }
            }
        }
        if armed != self.active_count {
            return Err(TimerError::InvariantViolation(
                "active_count disagrees with armed slot scan",
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fos_p3cu_near_and_overflow_need_no_wheel_buckets() {
        let b = &mut AllocBudget::unlimited();
        let mut wheel = CpuTimerWheel::try_new(0, b).unwrap();
        wheel.arm(1, 1, NEAR_HORIZON_NS, 0, b).unwrap();
        wheel.arm(1, 2, u64::MAX, 0, b).unwrap();
        // One 4 KiB boot frame must suffice for the directory alone.
        let headers = core::mem::size_of_val(wheel.wheel.as_slice());
        assert!(headers <= 4096, "{headers} bytes of empty queue headers");
        assert!(wheel.wheel.as_slice().iter().all(|w| w.capacity() == 0));
        wheel.verify_invariants().unwrap();
    }

    #[test]
    fn fos_p3cu_timer_words_cover_every_slot_across_wrap() {
        let b = &mut AllocBudget::unlimited();
        for level in 0..WHEEL_LEVELS {
            let stride = WHEEL_TICK_NS << (8 * level);
            for origin in [0, 128] {
                let mut wheel = CpuTimerWheel::try_new(origin * stride, b).unwrap();
                let mut out = FallibleVec::new();
                // Each sweep omits the near end. Shifting the origin by half
                // a turn puts those slots in the middle of the other sweep.
                for step in (8..256).rev() {
                    let when = (origin + step) * stride;
                    wheel.arm(1, step, when, 0, b).unwrap();
                }
                wheel.verify_invariants().unwrap();
                let last = (origin + 255) * stride;
                assert_eq!(wheel.advance_to(last - 1, &mut out, b), Ok(247));
                assert_eq!(wheel.next_shot_ns(None, None), Some(last));
                assert_eq!(wheel.advance_to(last, &mut out, b), Ok(1));
                for (step, fired) in (8..256).zip(out.as_slice()) {
                    assert_eq!(
                        (fired.key, fired.deadline_ns),
                        (step, (origin + step) * stride)
                    );
                }
                assert_eq!(out.len(), 248);
                assert!(wheel.is_idle());
                assert_eq!(wheel.wheel_bitmap, [[0; 4]; WHEEL_LEVELS]);
                wheel.verify_invariants().unwrap();
            }
        }
    }

    #[test]
    fn fos_p3cu_fund_each_timer_word_before_publishing() {
        let period = 128 * WHEEL_TICK_NS;
        // Reuse an existing slot. Refuse first the bucket headers, then
        // the first entry in one of the newly funded queues.
        for cut in 1..=2 {
            let b = &mut AllocBudget::unlimited();
            let mut w = CpuTimerWheel::try_new(0, b).unwrap();
            let old = w.arm(1, 1, 2, 0, b).unwrap();
            w.cancel(old).unwrap();
            let mut short = AllocBudget::fail_from(cut);
            assert_eq!(
                w.arm(1, 2, period, 0, &mut short),
                Err(TimerError::OutOfMemory)
            );
            assert!(w.is_idle());
            assert_eq!(w.next_shot_ns(None, None), None);
            w.verify_invariants().unwrap();
            let next = w.arm(1, 2, period, 0, b).unwrap();
            assert_eq!(next.slot, old.slot);
            assert_eq!(w.cancel(old), Err(TimerError::StaleHandle));
            w.verify_invariants().unwrap();
        }

        // Re-arming a periodic timer can touch a new word during a tick.
        for cut in 1..=16 {
            let b = &mut AllocBudget::unlimited();
            let mut w = CpuTimerWheel::try_new(0, b).unwrap();
            let mut out = FallibleVec::new();
            let h = w
                .arm_with_period(1, 2, 17, NonZeroU64::new(period), 0, b)
                .unwrap();
            let mut short = AllocBudget::fail_from(cut);
            let attempt = w.prepare_advance(17, &mut out, Some(&|_| true), &mut short);
            if attempt == Err(TimerError::OutOfMemory) {
                assert!(out.is_empty());
                assert_eq!(w.now_ns(), 0);
                assert!(w.is_armed(h));
                assert_eq!(w.next_shot_ns(None, None), Some(17));
                w.verify_invariants().unwrap();
                w.prepare_advance(17, &mut out, Some(&|_| true), b).unwrap();
            } else {
                attempt.unwrap();
            }
            let mut fixed = AllocBudget::fail_from(1);
            assert_eq!(w.fire_prepared(17, &mut out, true, &mut fixed), Ok(1));
            assert_eq!(fixed.allocations, 0);
            assert_eq!(out.len(), 1);
            assert_eq!(out.as_slice()[0].handle, h);
            assert_eq!(w.next_shot_ns(None, None), Some(17 + period));
            w.verify_invariants().unwrap();
            w.cancel(h).unwrap();
            // Reuse a funded bucket and a free slot with no further growth.
            let next = w.arm(1, 3, 17 + period, 0, &mut fixed).unwrap();
            assert_eq!(w.cancel(h), Err(TimerError::StaleHandle));
            assert_eq!(w.advance_to(17 + period, &mut out, b), Ok(1));
            assert_eq!(out.as_slice()[1].handle, next);
            w.verify_invariants().unwrap();
            if attempt.is_ok() {
                return;
            }
        }
        panic!("no fully funded renewal");
    }
}
