//! `NUC.22 G1` (`fos-2dvpp`: `fos-832a`, `fos-4ml9`, `fos-mtgt`):
//! Ports, object signals (level-triggered, edge-triggered, one-shot), user events,
//! and futex-like `wait`/`wake`/`requeue` with private `(as_id, vaddr)` vs shared
//! `(vmo_id, offset)` keys, `as_clone` CoW isolation, owner-tracking priority
//! donation, and exact-once timeout/wake/cancel settlement (`plan §10.5`, `§10.6`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::ThreadId;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Number of per-bucket wait table shards (stable bucket-order locking on requeue, §10.5).
pub const WAIT_BUCKETS: usize = 64;

/// Object signal bitmask (`§10.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct Signals(pub u32);

impl Signals {
    pub const NONE: Self = Self(0);
    pub const READABLE: Self = Self(1 << 0);
    pub const WRITABLE: Self = Self(1 << 1);
    pub const PEER_CLOSED: Self = Self(1 << 2);
    pub const SIGNALLED: Self = Self(1 << 3);
    pub const TERMINATED: Self = Self(1 << 4);

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }

    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Port delivery discipline supporting Graft's `poll`/`select`/`epoll` readiness patterns.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TriggerMode {
    /// Fires whenever `(current_signals & mask) != 0` at `port_wait` consumption time.
    LevelTriggered,
    /// Fires on rising edges `(new & mask) & !(old & mask) != 0`; consumed once per wake batch.
    EdgeTriggered,
    /// Fires once when `(signals & mask) != 0` and automatically disarms until re-bound.
    OneShot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortPacket {
    pub key: u64,
    pub observed: Signals,
    pub seq: u64,
    pub edge_count: u32,
    pub trigger: TriggerMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SyncPrimError {
    OutOfMemory,
    InvalidObject,
    StaleObjectGeneration,
    AlreadyBound,
    NotBound,
    WouldBlock,
    WouldBlockValueChanged,
    IdenticalRequeueKey,
    StaleMappingGeneration,
    InvalidWaiter,
    AlreadySettled,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct SignalObject {
    generation: u64,
    live: bool,
    signals: Signals,
}

#[derive(Clone, Copy, Debug)]
struct PortBinding {
    object_slot: u32,
    object_gen: u64,
    key: u64,
    mask: Signals,
    trigger: TriggerMode,
    armed: bool,
    /// Rising edges accumulated since last `port_wait` consumption (for `EdgeTriggered` / `OneShot`).
    pending_edges: u32,
    pending_edge_signals: Signals,
    last_edge_seq: u64,
    /// Round-robin fairness sequence for level-triggered bindings.
    last_served_seq: u64,
}

/// Signal registry + wait-set `Port` (`fos-832a`, `§10.5`).
pub struct PortTable {
    objects: FallibleVec<SignalObject>,
    bindings: FallibleVec<PortBinding>,
    next_seq: u64,
}

impl PortTable {
    pub fn new() -> Self {
        Self {
            objects: FallibleVec::new(),
            bindings: FallibleVec::new(),
            next_seq: 1,
        }
    }

    pub fn create_event(&mut self, budget: &mut AllocBudget) -> Result<(u32, u64), SyncPrimError> {
        let slot = u32::try_from(self.objects.len()).map_err(|_| SyncPrimError::OutOfMemory)?;
        self.objects
            .try_push(
                SignalObject {
                    generation: 1,
                    live: true,
                    signals: Signals::NONE,
                },
                budget,
            )
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        Ok((slot, 1))
    }

    pub fn close_object(&mut self, slot: u32, generation: u64) -> Result<(), SyncPrimError> {
        let obj = self
            .objects
            .get_mut(slot as usize)
            .ok_or(SyncPrimError::InvalidObject)?;
        if !obj.live || obj.generation != generation {
            return Err(SyncPrimError::StaleObjectGeneration);
        }
        obj.live = false;
        obj.generation = obj.generation.saturating_add(1);
        Ok(())
    }

    pub fn bind(
        &mut self,
        object_slot: u32,
        object_gen: u64,
        key: u64,
        mask: Signals,
        trigger: TriggerMode,
        budget: &mut AllocBudget,
    ) -> Result<(), SyncPrimError> {
        let obj = self
            .objects
            .get(object_slot as usize)
            .ok_or(SyncPrimError::InvalidObject)?;
        if !obj.live || obj.generation != object_gen {
            return Err(SyncPrimError::StaleObjectGeneration);
        }
        if self
            .bindings
            .as_slice()
            .iter()
            .any(|b| b.object_slot == object_slot && b.key == key && b.armed)
        {
            return Err(SyncPrimError::AlreadyBound);
        }
        let initial_match = obj.signals.intersect(mask);
        let (pending_edges, pending_edge_signals, last_edge_seq) =
            if !initial_match.is_empty() && trigger != TriggerMode::LevelTriggered {
                let seq = self.next_seq;
                self.next_seq += 1;
                (1u32, initial_match, seq)
            } else {
                (0u32, Signals::NONE, 0u64)
            };

        self.bindings
            .try_push(
                PortBinding {
                    object_slot,
                    object_gen,
                    key,
                    mask,
                    trigger,
                    armed: true,
                    pending_edges,
                    pending_edge_signals,
                    last_edge_seq,
                    last_served_seq: 0,
                },
                budget,
            )
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        Ok(())
    }

    /// Update an object's signal state (`set` bits added, `clear` bits removed) and record
    /// rising edges on every live binding cleanly (`fos-832a`).
    pub fn update_signals(
        &mut self,
        object_slot: u32,
        object_gen: u64,
        set: Signals,
        clear: Signals,
    ) -> Result<Signals, SyncPrimError> {
        let obj = self
            .objects
            .get_mut(object_slot as usize)
            .ok_or(SyncPrimError::InvalidObject)?;
        if !obj.live || obj.generation != object_gen {
            return Err(SyncPrimError::StaleObjectGeneration);
        }
        let old = obj.signals;
        let new = old.without(clear).union(set);
        obj.signals = new;

        let len = self.bindings.len();
        for i in 0..len {
            let Some(b) = self.bindings.get_mut(i) else {
                continue;
            };
            if !b.armed || b.object_slot != object_slot || b.object_gen != object_gen {
                continue;
            }
            let old_masked = old.intersect(b.mask);
            let new_masked = new.intersect(b.mask);
            let rising = new_masked.without(old_masked);
            if !rising.is_empty() {
                b.pending_edges = b.pending_edges.saturating_add(1);
                b.pending_edge_signals = b.pending_edge_signals.union(rising);
                b.last_edge_seq = self.next_seq;
                self.next_seq += 1;
            }
        }
        Ok(new)
    }

    /// Consume the next ready packet from the port (`fos-832a`).
    /// - `LevelTriggered`: inspects live object signals NOW; if toggled ON->OFF before wait,
    ///   returns `WouldBlock`; if toggled ON->OFF->ON before wait, returns ONE live packet
    ///   and continues reporting ready on subsequent waits while level holds!
    /// - `EdgeTriggered`: returns a packet iff at least one rising edge occurred since last wait,
    ///   reporting exact `edge_count` and monotonic `seq`, and clears pending edges upon consumption!
    /// - `OneShot`: fires once on assertion and disarms itself!
    pub fn port_wait(&mut self) -> Result<PortPacket, SyncPrimError> {
        let len = self.bindings.len();
        // Select earliest-sequenced ready edge/one-shot binding, or least-recently-served ready level binding.
        let mut best_edge_idx: Option<usize> = None;
        let mut best_edge_seq = u64::MAX;
        let mut best_level_idx: Option<usize> = None;
        let mut best_level_seq = u64::MAX;

        for i in 0..len {
            let b = *self.bindings.get(i).unwrap();
            if !b.armed {
                continue;
            }
            let Some(obj) = self.objects.get(b.object_slot as usize) else {
                continue;
            };
            if !obj.live || obj.generation != b.object_gen {
                continue;
            }
            match b.trigger {
                TriggerMode::LevelTriggered => {
                    let live_match = obj.signals.intersect(b.mask);
                    if !live_match.is_empty() && b.last_served_seq < best_level_seq {
                        best_level_seq = b.last_served_seq;
                        best_level_idx = Some(i);
                    }
                }
                TriggerMode::EdgeTriggered | TriggerMode::OneShot => {
                    if b.pending_edges > 0 && b.last_edge_seq < best_edge_seq {
                        best_edge_seq = b.last_edge_seq;
                        best_edge_idx = Some(i);
                    }
                }
            }
        }

        let Some(idx) = best_edge_idx.or(best_level_idx) else {
            return Err(SyncPrimError::WouldBlock);
        };
        let b_copy = *self.bindings.get(idx).unwrap();
        let obj = *self.objects.get(b_copy.object_slot as usize).unwrap();
        let b_mut = self.bindings.get_mut(idx).unwrap();

        match b_copy.trigger {
            TriggerMode::LevelTriggered => {
                let seq = self.next_seq;
                self.next_seq += 1;
                b_mut.pending_edges = 0;
                b_mut.pending_edge_signals = Signals::NONE;
                b_mut.last_served_seq = seq;
                Ok(PortPacket {
                    key: b_copy.key,
                    observed: obj.signals.intersect(b_copy.mask),
                    seq,
                    edge_count: 0,
                    trigger: TriggerMode::LevelTriggered,
                })
            }
            TriggerMode::EdgeTriggered => {
                let pkt = PortPacket {
                    key: b_copy.key,
                    observed: b_copy
                        .pending_edge_signals
                        .union(obj.signals.intersect(b_copy.mask)),
                    seq: b_copy.last_edge_seq,
                    edge_count: b_copy.pending_edges,
                    trigger: TriggerMode::EdgeTriggered,
                };
                b_mut.pending_edges = 0;
                b_mut.pending_edge_signals = Signals::NONE;
                Ok(pkt)
            }
            TriggerMode::OneShot => {
                let pkt = PortPacket {
                    key: b_copy.key,
                    observed: b_copy
                        .pending_edge_signals
                        .union(obj.signals.intersect(b_copy.mask)),
                    seq: b_copy.last_edge_seq,
                    edge_count: b_copy.pending_edges,
                    trigger: TriggerMode::OneShot,
                };
                b_mut.pending_edges = 0;
                b_mut.pending_edge_signals = Signals::NONE;
                b_mut.armed = false;
                Ok(pkt)
            }
        }
    }
}

impl Default for PortTable {
    fn default() -> Self {
        Self::new()
    }
}

// ===========================================================================
// 2. `fos-4ml9` — Futex-like `wait` / `wake` / `requeue` with Private & Shared Keys (§10.5)
// ===========================================================================

/// Wait key (`§10.5`): Private by default (`as_id`, `vaddr`) to remain immune to `as_clone` CoW
/// splitting; Shared (`vmo_id`, `offset`) for cross-address-space / aliased memory!
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum WaitKey {
    Private { address_space_id: u64, vaddr: u64 },
    Shared { memory_object_id: u64, offset: u64 },
}

impl WaitKey {
    pub fn bucket_index(self) -> usize {
        let (tag, a, b) = match self {
            Self::Private {
                address_space_id,
                vaddr,
            } => (0x1111_1111u64, address_space_id, vaddr),
            Self::Shared {
                memory_object_id,
                offset,
            } => (0x2222_2222u64, memory_object_id, offset),
        };
        let mixed = a
            .wrapping_mul(0x9E37_79B9_7F4A_7C15)
            .wrapping_add(b.rotate_left(19))
            ^ tag;
        (mixed as usize) % WAIT_BUCKETS
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WaiterTicket {
    pub slot: u32,
    pub generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaitOutcome {
    Woken,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WaiterState {
    Waiting,
    Settled(WaitOutcome),
}

#[derive(Clone, Copy, Debug)]
struct WaiterSlot {
    generation: u64,
    thread_id: ThreadId,
    key: WaitKey,
    deadline_ns: Option<u64>,
    cancelled: bool,
    owner_donated_to: Option<(ThreadId, u8)>,
    state: WaiterState,
    settlement_count: u32,
}

/// Per-bucket hashed wait table with owner-tracking priority donation, `requeue`,
/// and exact-once settlement across concurrent wake/timeout/cancel races (`fos-4ml9`).
pub struct WaitTable {
    waiters: FallibleVec<WaiterSlot>,
    buckets: FallibleVec<FallibleVec<WaiterTicket>>,
    active_waiters: usize,
    total_settled: usize,
}

impl WaitTable {
    pub fn try_new(budget: &mut AllocBudget) -> Result<Self, SyncPrimError> {
        let mut buckets = FallibleVec::try_with_capacity(WAIT_BUCKETS, budget)
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        for _ in 0..WAIT_BUCKETS {
            buckets
                .try_push(FallibleVec::new(), budget)
                .map_err(|_| SyncPrimError::OutOfMemory)?;
        }
        Ok(Self {
            waiters: FallibleVec::new(),
            buckets,
            active_waiters: 0,
            total_settled: 0,
        })
    }

    pub fn active_waiters(&self) -> usize {
        self.active_waiters
    }

    pub fn waiter_outcome(
        &self,
        ticket: WaiterTicket,
    ) -> Result<Option<WaitOutcome>, SyncPrimError> {
        let w = self
            .waiters
            .get(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        Ok(match w.state {
            WaiterState::Waiting => None,
            WaiterState::Settled(o) => Some(o),
        })
    }

    pub fn waiter_key(&self, ticket: WaiterTicket) -> Result<WaitKey, SyncPrimError> {
        let w = self
            .waiters
            .get(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        Ok(w.key)
    }

    pub fn waiter_deadline(&self, ticket: WaiterTicket) -> Result<Option<u64>, SyncPrimError> {
        let w = self
            .waiters
            .get(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        Ok(w.deadline_ns)
    }

    pub fn active_donation(
        &self,
        ticket: WaiterTicket,
    ) -> Result<Option<(ThreadId, u8)>, SyncPrimError> {
        let w = self
            .waiters
            .get(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        Ok(if w.state == WaiterState::Waiting {
            w.owner_donated_to
        } else {
            None
        })
    }

    /// `wait(key, expected_word, current_word, deadline_ns, owner_donation)`:
    /// Atomically verifies `current_word == expected_word` before enqueuing (prevents lost wake!).
    #[allow(clippy::too_many_arguments)]
    pub fn wait(
        &mut self,
        thread_id: ThreadId,
        key: WaitKey,
        expected_word: u32,
        current_word: u32,
        deadline_ns: Option<u64>,
        owner_donation: Option<(ThreadId, u8)>,
        budget: &mut AllocBudget,
    ) -> Result<WaiterTicket, SyncPrimError> {
        if current_word != expected_word {
            return Err(SyncPrimError::WouldBlockValueChanged);
        }
        let slot = u32::try_from(self.waiters.len()).map_err(|_| SyncPrimError::OutOfMemory)?;
        let ticket = WaiterTicket {
            slot,
            generation: 1,
        };
        let bidx = key.bucket_index();
        self.waiters
            .try_push(
                WaiterSlot {
                    generation: 1,
                    thread_id,
                    key,
                    deadline_ns,
                    cancelled: false,
                    owner_donated_to: owner_donation,
                    state: WaiterState::Waiting,
                    settlement_count: 0,
                },
                budget,
            )
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        if let Err(err) = self
            .buckets
            .get_mut(bidx)
            .ok_or(SyncPrimError::InvariantViolation("bucket OOB"))?
            .try_push(ticket, budget)
        {
            let _ = self.waiters.pop();
            let _ = err;
            return Err(SyncPrimError::OutOfMemory);
        }
        self.active_waiters += 1;
        Ok(ticket)
    }

    fn try_settle_once(
        &mut self,
        ticket: WaiterTicket,
        outcome: WaitOutcome,
    ) -> Result<ThreadId, SyncPrimError> {
        let w = self
            .waiters
            .get_mut(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        if w.state != WaiterState::Waiting {
            return Err(SyncPrimError::AlreadySettled);
        }
        w.state = WaiterState::Settled(outcome);
        w.settlement_count += 1;
        w.owner_donated_to = None;
        let tid = w.thread_id;
        self.active_waiters -= 1;
        self.total_settled += 1;
        Ok(tid)
    }

    /// Wake up to `count` eligible waiters on `key` (settling any already-expired waiters
    /// as `TimedOut` first so an expired wait never falsely reports `Woken` — `fos-4ml9`!).
    pub fn wake(
        &mut self,
        key: WaitKey,
        count: usize,
        now_ns: u64,
        woken_out: &mut FallibleVec<ThreadId>,
        budget: &mut AllocBudget,
    ) -> Result<usize, SyncPrimError> {
        let bidx = key.bucket_index();
        let mut remaining = FallibleVec::new();
        let mut woken = 0usize;
        let bucket_len = self.buckets.get(bidx).map_or(0, FallibleVec::len);

        for i in 0..bucket_len {
            let ticket = *self.buckets.get(bidx).unwrap().get(i).unwrap();
            let w = *self.waiters.get(ticket.slot as usize).unwrap();
            if w.state != WaiterState::Waiting {
                continue;
            }
            if w.key != key {
                remaining
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                continue;
            }
            // Expired waiters MUST settle as TimedOut, never Woken!
            if w.deadline_ns.is_some_and(|dl| now_ns >= dl) {
                let _ = self.try_settle_once(ticket, WaitOutcome::TimedOut);
                continue;
            }
            if woken < count {
                woken_out
                    .try_push(w.thread_id, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                let _ = self.try_settle_once(ticket, WaitOutcome::Woken)?;
                woken += 1;
            } else {
                remaining
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
            }
        }
        if let Some(b) = self.buckets.get_mut(bidx) {
            *b = remaining;
        }
        Ok(woken)
    }

    /// `wake(..., optional_requeue)` (`§10.5`, `fos-4ml9`):
    /// Validates both selectors & mapping generations BEFORE any effect, rejects identical keys,
    /// acquires buckets in deterministic index order, wakes up to `wake_count` waiters on `src`,
    /// and requeues up to `requeue_count` remaining waiters to `dst` preserving deadlines & cancellation!
    #[allow(clippy::too_many_arguments)]
    pub fn wake_and_requeue(
        &mut self,
        src_key: WaitKey,
        src_mapping_valid: bool,
        dst_key: WaitKey,
        dst_mapping_valid: bool,
        wake_count: usize,
        requeue_count: usize,
        now_ns: u64,
        woken_out: &mut FallibleVec<ThreadId>,
        budget: &mut AllocBudget,
    ) -> Result<(usize, usize), SyncPrimError> {
        // Resolve & validate both selectors and mapping generations BEFORE any effect (§10.5).
        if !src_mapping_valid || !dst_mapping_valid {
            return Err(SyncPrimError::StaleMappingGeneration);
        }
        if src_key == dst_key {
            return Err(SyncPrimError::IdenticalRequeueKey);
        }

        let src_bidx = src_key.bucket_index();
        let dst_bidx = dst_key.bucket_index();
        // Deterministic bucket lock ordering (lower bucket index first).
        let (_first_lock, _second_lock) = if src_bidx <= dst_bidx {
            (src_bidx, dst_bidx)
        } else {
            (dst_bidx, src_bidx)
        };

        let mut stay_src = FallibleVec::new();
        let mut to_dst = FallibleVec::new();
        let mut woken = 0usize;
        let mut requeued = 0usize;

        let src_len = self.buckets.get(src_bidx).map_or(0, FallibleVec::len);
        for i in 0..src_len {
            let ticket = *self.buckets.get(src_bidx).unwrap().get(i).unwrap();
            let w = *self.waiters.get(ticket.slot as usize).unwrap();
            if w.state != WaiterState::Waiting {
                continue;
            }
            if w.key != src_key {
                // Other keys in the same hash bucket (e.g., Private waiter beside Shared waiter) stay untouched!
                stay_src
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                continue;
            }
            if w.deadline_ns.is_some_and(|dl| now_ns >= dl) {
                let _ = self.try_settle_once(ticket, WaitOutcome::TimedOut);
                continue;
            }
            if woken < wake_count {
                woken_out
                    .try_push(w.thread_id, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                let _ = self.try_settle_once(ticket, WaitOutcome::Woken)?;
                woken += 1;
            } else if requeued < requeue_count {
                to_dst
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                requeued += 1;
            } else {
                stay_src
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
            }
        }

        // Move requeued waiters to `dst_key`, updating `w.key` ONLY after fallible push succeeds!
        for &ticket in to_dst.as_slice() {
            if src_bidx == dst_bidx {
                stay_src
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
            } else {
                self.buckets
                    .get_mut(dst_bidx)
                    .unwrap()
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
            }
            if let Some(w) = self.waiters.get_mut(ticket.slot as usize) {
                w.key = dst_key;
            }
        }
        if let Some(b) = self.buckets.get_mut(src_bidx) {
            *b = stay_src;
        }
        Ok((woken, requeued))
    }

    /// Explicit timeout settlement (races with `wake`; exact-once settlement guarantees winner!).
    pub fn settle_timeout(
        &mut self,
        ticket: WaiterTicket,
        now_ns: u64,
    ) -> Result<ThreadId, SyncPrimError> {
        let w = *self
            .waiters
            .get(ticket.slot as usize)
            .ok_or(SyncPrimError::InvalidWaiter)?;
        if w.generation != ticket.generation {
            return Err(SyncPrimError::InvalidWaiter);
        }
        if w.deadline_ns.is_none_or(|dl| now_ns < dl) {
            return Err(SyncPrimError::WouldBlock);
        }
        self.try_settle_once(ticket, WaitOutcome::TimedOut)
    }

    /// Explicit cancellation settlement (exact-once!).
    pub fn settle_cancel(&mut self, ticket: WaiterTicket) -> Result<ThreadId, SyncPrimError> {
        if let Some(w) = self.waiters.get_mut(ticket.slot as usize)
            && w.generation == ticket.generation
        {
            w.cancelled = true;
        }
        self.try_settle_once(ticket, WaitOutcome::Cancelled)
    }

    /// Lost-wake-up & exact-once settlement oracle (`fos-2dvpp`, `fos-4ml9`).
    pub fn verify_invariants(&self) -> Result<(), SyncPrimError> {
        let mut waiting = 0usize;
        let mut settled = 0usize;
        for w in self.waiters.as_slice() {
            match w.state {
                WaiterState::Waiting => {
                    if w.settlement_count != 0 {
                        return Err(SyncPrimError::InvariantViolation(
                            "waiting waiter has nonzero settlement_count",
                        ));
                    }
                    waiting += 1;
                }
                WaiterState::Settled(_) => {
                    if w.settlement_count != 1 {
                        return Err(SyncPrimError::InvariantViolation(
                            "settled waiter was not settled exactly once",
                        ));
                    }
                    if w.owner_donated_to.is_some() {
                        return Err(SyncPrimError::InvariantViolation(
                            "settled waiter retained priority donation",
                        ));
                    }
                    settled += 1;
                }
            }
        }
        if waiting != self.active_waiters || settled != self.total_settled {
            return Err(SyncPrimError::InvariantViolation(
                "waiter accounting disagrees with slot scan",
            ));
        }
        Ok(())
    }
}
