//! `NUC.10 G1` (`fos-2d5ua`): Per-CPU hierarchical 256-slot timer wheel,
//! near-deadline min-heap, overflow min-heap, generation-stamped O(1) cancelable
//! timer objects, slack coalescing, and tickless next-shot synthesis (`plan §8.10`, `§10.5`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline. Cancellation and slot release use
//! an intrusive free list and are strictly O(1) and infallible (zero allocation).
#![forbid(unsafe_code)]

use crate::RegionId;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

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

/// Signal payload emitted when a timer fires.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FiredTimer {
    pub handle: TimerHandle,
    pub owner_region: RegionId,
    pub key: u64,
    pub deadline_ns: u64,
    pub slack_ns: u64,
    pub fired_at_ns: u64,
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
}

/// Entry stored inside the wheel buckets, near-deadline heap, or overflow heap.
/// Lazy deletion: if `slots[slot].generation != generation`, the entry is stale and discarded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueueEntry {
    deadline_ns: u64,
    slot: u32,
    generation: u64,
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

    fn try_push(&mut self, entry: QueueEntry, budget: &mut AllocBudget) -> Result<(), TimerError> {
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
        let new_len = self.items.len();
        let mut idx = 0usize;
        loop {
            let left = idx * 2 + 1;
            let right = left + 1;
            let mut smallest = idx;
            if left < new_len
                && Self::key(*self.items.get(left).unwrap())
                    < Self::key(*self.items.get(smallest).unwrap())
            {
                smallest = left;
            }
            if right < new_len
                && Self::key(*self.items.get(right).unwrap())
                    < Self::key(*self.items.get(smallest).unwrap())
            {
                smallest = right;
            }
            if smallest == idx {
                break;
            }
            self.swap_entries(idx, smallest);
            idx = smallest;
        }
        Some(top)
    }
}

/// Per-CPU hierarchical timer wheel + near-deadline heap + overflow heap (`NUC.10`, §8.10).
pub struct CpuTimerWheel {
    now_ns: u64,
    slots: FallibleVec<TimerSlot>,
    free_head: Option<u32>,
    active_count: usize,
    /// Exact-nanosecond min-heap for near deadlines (`<= now_ns + NEAR_HORIZON_NS`).
    near_heap: MinHeap,
    /// 4 hierarchical wheel levels x 256 slots (`4 * 256 = 1024` buckets).
    wheel: FallibleVec<FallibleVec<QueueEntry>>,
    /// Non-empty bucket occupancy bitmask (`4` levels x `4` u64 words = 256 bits per level).
    wheel_bitmap: [[u64; 4]; WHEEL_LEVELS],
    /// Min-heap for deadlines beyond wheel level 3 horizon.
    overflow_heap: MinHeap,
}

impl CpuTimerWheel {
    pub fn try_new(initial_now_ns: u64, budget: &mut AllocBudget) -> Result<Self, TimerError> {
        let total_buckets = WHEEL_LEVELS * WHEEL_SLOTS;
        let mut wheel = FallibleVec::try_with_capacity(total_buckets, budget)
            .map_err(|_| TimerError::OutOfMemory)?;
        for _ in 0..total_buckets {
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
            wheel_bitmap: [[0u64; 4]; WHEEL_LEVELS],
            overflow_heap: MinHeap::new(),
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

    #[inline]
    fn bucket_index(level: usize, slot: usize) -> usize {
        level * WHEEL_SLOTS + slot
    }

    #[inline]
    fn set_bitmap(&mut self, level: usize, slot: usize) {
        self.wheel_bitmap[level][slot / 64] |= 1u64 << (slot % 64);
    }

    #[inline]
    fn clear_bitmap(&mut self, level: usize, slot: usize) {
        self.wheel_bitmap[level][slot / 64] &= !(1u64 << (slot % 64));
    }

    fn is_entry_live(&self, entry: QueueEntry) -> bool {
        self.slots
            .as_slice()
            .get(entry.slot as usize)
            .is_some_and(|s| s.state == SlotState::Armed && s.generation == entry.generation)
    }

    /// Route an armed timer entry into `near_heap`, hierarchical `wheel`, or `overflow_heap`.
    fn route_entry(
        &mut self,
        entry: QueueEntry,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        let delta_ns = entry.deadline_ns.saturating_sub(self.now_ns);
        if delta_ns <= NEAR_HORIZON_NS {
            return self.near_heap.try_push(entry, budget);
        }
        let delta_ticks = delta_ns / WHEEL_TICK_NS;
        let target_tick = entry.deadline_ns / WHEEL_TICK_NS;
        let level_opt = if delta_ticks < 256 {
            Some((0usize, (target_tick & 0xFF) as usize))
        } else if delta_ticks < (1u64 << 16) {
            Some((1usize, ((target_tick >> 8) & 0xFF) as usize))
        } else if delta_ticks < (1u64 << 24) {
            Some((2usize, ((target_tick >> 16) & 0xFF) as usize))
        } else if delta_ticks < (1u64 << 32) {
            Some((3usize, ((target_tick >> 24) & 0xFF) as usize))
        } else {
            None
        };
        if let Some((level, bucket_slot)) = level_opt {
            let bidx = Self::bucket_index(level, bucket_slot);
            self.wheel
                .get_mut(bidx)
                .ok_or(TimerError::InvariantViolation("wheel bucket OOB"))?
                .try_push(entry, budget)
                .map_err(|_| TimerError::OutOfMemory)?;
            self.set_bitmap(level, bucket_slot);
            Ok(())
        } else {
            self.overflow_heap.try_push(entry, budget)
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
            if !self.is_entry_live(top) {
                let _ = self.overflow_heap.pop();
                continue;
            }
            if top.deadline_ns <= horizon_ns {
                // Keep the only live copy in overflow until the push succeeds.
                self.near_heap.try_push(top, budget)?;
                self.overflow_heap.pop();
            } else {
                break;
            }
        }
        // 2. Scan non-empty hierarchical wheel buckets via occupancy bitmaps and promote due entries.
        for level in 0..WHEEL_LEVELS {
            for word_idx in 0..4 {
                let mut mask = self.wheel_bitmap[level][word_idx];
                while mask != 0 {
                    let bit = mask.trailing_zeros() as usize;
                    mask &= mask - 1;
                    let slot = word_idx * 64 + bit;
                    let bidx = Self::bucket_index(level, slot);
                    // Buckets are unordered. Remove each entry only after its
                    // transfer, so a later refusal cannot duplicate it on retry.
                    let mut i = 0;
                    while let Some(&entry) = self.wheel.as_slice()[bidx].get(i) {
                        if self.is_entry_live(entry) {
                            if entry.deadline_ns > horizon_ns {
                                i += 1;
                                continue;
                            }
                            self.near_heap.try_push(entry, budget)?;
                        }
                        self.wheel
                            .get_mut(bidx)
                            .ok_or(TimerError::InvariantViolation("wheel bucket OOB"))?
                            .try_swap_remove(i)
                            .map_err(|_| TimerError::InvariantViolation("missing wheel entry"))?;
                    }
                    if self.wheel.as_slice()[bidx].is_empty() {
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
        self.prepare_advance(new_now_ns, out, budget)?;
        self.fire_prepared(new_now_ns, out, budget)
    }

    /// Move entries and fund the batch without publishing time or firing.
    /// A later refusal (e.g. finalizer admission) can safely leave it here.
    pub(super) fn prepare_advance(
        &mut self,
        new_now_ns: u64,
        out: &mut FallibleVec<FiredTimer>,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        if new_now_ns < self.now_ns {
            return Err(TimerError::ClockRegression);
        }
        self.promote_due_into_near(new_now_ns, budget)?;

        // Advancing time and publishing expiries form one observable batch.
        // Ignore cancelled generations when funding the caller's output.
        let due = self
            .near_heap
            .items
            .as_slice()
            .iter()
            .filter(|entry| entry.deadline_ns <= new_now_ns && self.is_entry_live(**entry))
            .count();
        out.try_reserve(due, budget)
            .map_err(|_| TimerError::OutOfMemory)
    }

    /// Only cancellation can intervene between preparation and publication.
    pub(super) fn fire_prepared(
        &mut self,
        new_now_ns: u64,
        out: &mut FallibleVec<FiredTimer>,
        budget: &mut AllocBudget,
    ) -> Result<usize, TimerError> {
        self.now_ns = new_now_ns;
        let mut fired = 0usize;
        while let Some(top) = self.near_heap.peek() {
            if !self.is_entry_live(top) {
                let _ = self.near_heap.pop();
                continue;
            }
            if top.deadline_ns > new_now_ns {
                break;
            }
            let slot = self.slots.as_slice()[top.slot as usize];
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
                },
                budget,
            )
            .map_err(|_| TimerError::OutOfMemory)?;
            let _ = self.near_heap.pop();
            self.release_slot_infallible(top.slot);
            fired += 1;
        }
        Ok(fired)
    }

    /// Independent structural invariant check on the timer wheel.
    pub fn verify_invariants(&self) -> Result<(), TimerError> {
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
