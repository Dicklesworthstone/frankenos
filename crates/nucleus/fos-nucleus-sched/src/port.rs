//! `NUC.22 G1` (`fos-2dvpp`: `fos-832a`, `fos-4ml9`, `fos-mtgt`):
//! Ports, object signals (level-triggered, edge-triggered, one-shot), user events,
//! and futex-like `wait`/`wake`/`requeue` with private `(as_id, vaddr)` vs shared
//! `(vmo_id, offset)` keys, `as_clone` CoW isolation, owner-tracking priority
//! donation, and exact-once timeout/wake/cancel settlement (`plan §10.5`, `§10.6`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::timer::{CpuTimerWheel, FiredTimer, TimerError, TimerHandle};
use crate::{RegionId, ThreadId};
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
    pub edge_count: u64,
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
    SequenceExhausted,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug)]
struct SignalObject {
    generation: u64,
    live: bool,
    signals: Signals,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Source {
    Event {
        slot: u32,
        generation: u64,
    },
    Timer {
        handle: TimerHandle,
        region: RegionId,
    },
}

#[derive(Clone, Copy, Debug)]
struct PortBinding {
    source: Source,
    key: u64,
    mask: Signals,
    trigger: TriggerMode,
    /// Edges since the last wait. One-shot bindings latch only the first.
    pending_edges: u64,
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
        let source = Source::Event {
            slot: object_slot,
            generation: object_gen,
        };
        if self
            .bindings
            .as_slice()
            .iter()
            .any(|b| b.source == source && b.key == key)
        {
            return Err(SyncPrimError::AlreadyBound);
        }
        let initial_match = obj.signals.intersect(mask);
        let initial_edge = !initial_match.is_empty() && trigger != TriggerMode::LevelTriggered;
        let after_bind = self
            .next_seq
            .checked_add(u64::from(initial_edge))
            .ok_or(SyncPrimError::SequenceExhausted)?;

        self.bindings
            .try_push(
                PortBinding {
                    source,
                    key,
                    mask,
                    trigger,
                    pending_edges: u64::from(initial_edge),
                    pending_edge_signals: if initial_edge {
                        initial_match
                    } else {
                        Signals::NONE
                    },
                    last_edge_seq: if initial_edge { self.next_seq } else { 0 },
                    last_served_seq: 0,
                },
                budget,
            )
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        self.next_seq = after_bind;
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
        let rising = new.without(old);
        let source = Source::Event {
            slot: object_slot,
            generation: object_gen,
        };
        let accepts = |b: &PortBinding| {
            b.source == source
                && b.trigger != TriggerMode::LevelTriggered
                && (b.trigger != TriggerMode::OneShot || b.pending_edges == 0)
                && !rising.intersect(b.mask).is_empty()
        };
        // Validate the full fan-out before publishing any edge. Level waiters
        // read the object directly and consume a sequence only on delivery.
        let mut after_update = self.next_seq;
        for b in self.bindings.as_slice() {
            if accepts(b) {
                if b.pending_edges == u64::MAX {
                    return Err(SyncPrimError::SequenceExhausted);
                }
                after_update = after_update
                    .checked_add(1)
                    .ok_or(SyncPrimError::SequenceExhausted)?;
            }
        }
        obj.signals = new;
        for i in 0..self.bindings.len() {
            if let Some(b) = self.bindings.get_mut(i)
                && accepts(b)
            {
                b.pending_edges += 1;
                b.pending_edge_signals = b.pending_edge_signals.union(rising.intersect(b.mask));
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
        self.wait_for(None)
    }

    fn wait_for(&mut self, owner: Option<RegionId>) -> Result<PortPacket, SyncPrimError> {
        // Select earliest-sequenced ready edge/one-shot binding, or least-recently-served ready level binding.
        let mut best_edge_idx = None;
        let mut best_edge_seq = u64::MAX;
        let mut best_level_idx = None;
        let mut best_level_seq = u64::MAX;

        for (i, b) in self.bindings.as_slice().iter().enumerate() {
            let live = match b.source {
                Source::Event { slot, generation } => {
                    let Some(obj) = self.objects.get(slot as usize) else {
                        return Err(SyncPrimError::InvalidObject);
                    };
                    if !obj.live || obj.generation != generation {
                        continue;
                    }
                    obj.signals.intersect(b.mask)
                }
                Source::Timer { region, .. } if owner == Some(region) => b.pending_edge_signals,
                Source::Timer { .. } => continue,
            };
            match b.trigger {
                TriggerMode::LevelTriggered => {
                    if !live.is_empty()
                        && best_level_idx.is_none_or(|_| b.last_served_seq < best_level_seq)
                    {
                        best_level_seq = b.last_served_seq;
                        best_level_idx = Some((i, live));
                    }
                }
                TriggerMode::EdgeTriggered | TriggerMode::OneShot => {
                    if b.pending_edges > 0
                        && best_edge_idx.is_none_or(|_| b.last_edge_seq < best_edge_seq)
                    {
                        best_edge_seq = b.last_edge_seq;
                        best_edge_idx = Some((i, live));
                    }
                }
            }
        }

        let Some((idx, live)) = best_edge_idx.or(best_level_idx) else {
            return Err(SyncPrimError::WouldBlock);
        };
        let b_mut = self
            .bindings
            .get_mut(idx)
            .ok_or(SyncPrimError::InvariantViolation("missing ready binding"))?;
        let b_copy = *b_mut;

        match b_copy.trigger {
            TriggerMode::LevelTriggered => {
                let seq = self.next_seq;
                self.next_seq = seq.checked_add(1).ok_or(SyncPrimError::SequenceExhausted)?;
                b_mut.pending_edges = 0;
                b_mut.pending_edge_signals = Signals::NONE;
                b_mut.last_served_seq = seq;
                Ok(PortPacket {
                    key: b_copy.key,
                    observed: live,
                    seq,
                    edge_count: 0,
                    trigger: TriggerMode::LevelTriggered,
                })
            }
            TriggerMode::EdgeTriggered => {
                let pkt = PortPacket {
                    key: b_copy.key,
                    observed: b_copy.pending_edge_signals.union(live),
                    seq: b_copy.last_edge_seq,
                    edge_count: b_copy.pending_edges,
                    trigger: TriggerMode::EdgeTriggered,
                };
                if matches!(b_copy.source, Source::Timer { .. }) {
                    // Timer bindings hold only unread edges. The live wheel
                    // generation supplies the next binding on demand.
                    self.bindings
                        .try_swap_remove(idx)
                        .map_err(|_| SyncPrimError::InvariantViolation("missing timer binding"))?;
                } else {
                    b_mut.pending_edges = 0;
                    b_mut.pending_edge_signals = Signals::NONE;
                }
                Ok(pkt)
            }
            TriggerMode::OneShot => {
                let pkt = PortPacket {
                    key: b_copy.key,
                    observed: b_copy.pending_edge_signals,
                    seq: b_copy.last_edge_seq,
                    edge_count: b_copy.pending_edges,
                    trigger: TriggerMode::OneShot,
                };
                self.bindings
                    .try_remove_range(idx..idx + 1)
                    .map_err(|_| SyncPrimError::InvariantViolation("missing one-shot binding"))?;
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

/// A CPU-local wait set for timers. Reserve one binding and the first
/// sequence number per armed generation, but materialize them only on fire.
/// This keeps cancellation O(1) and an unread packet independent of slot reuse.
pub(super) struct TimerPort {
    wheel: CpuTimerWheel,
    port: PortTable,
    fired: FallibleVec<FiredTimer>,
}

impl TimerPort {
    pub(super) fn try_new(now_ns: u64, budget: &mut AllocBudget) -> Result<Self, TimerError> {
        Ok(Self {
            wheel: CpuTimerWheel::try_new(now_ns, budget)?,
            port: PortTable::new(),
            fired: FallibleVec::new(),
        })
    }

    pub(super) fn arm(
        &mut self,
        region: RegionId,
        key: u64,
        deadline_ns: u64,
        period_ns: Option<core::num::NonZeroU64>,
        slack_ns: u64,
        budget: &mut AllocBudget,
    ) -> Result<TimerHandle, TimerError> {
        let active = self.wheel.active_count();
        if active as u64 >= u64::MAX - self.port.next_seq {
            return Err(TimerError::SequenceExhausted);
        }
        let needed = active.checked_add(1).ok_or(TimerError::OutOfMemory)?;
        self.port
            .bindings
            .try_reserve(needed, budget)
            .map_err(|_| TimerError::OutOfMemory)?;
        self.wheel
            .arm_with_period(region, key, deadline_ns, period_ns, slack_ns, budget)
    }

    pub(super) fn next_shot_ns(&self, slice: Option<u64>) -> Option<u64> {
        self.wheel.next_shot_ns(slice, None)
    }

    pub(super) fn cancel(&mut self, handle: TimerHandle) -> Result<(), TimerError> {
        self.wheel.cancel(handle)
    }

    pub(super) fn cancel_matching(&mut self, remove: impl Fn(RegionId) -> bool) -> usize {
        let bindings = &mut self.port.bindings;
        let mut retired = 0;
        for i in (0..bindings.len()).rev() {
            if let Some(Source::Timer { region, handle }) = bindings.get(i).map(|b| b.source)
                && remove(region)
            {
                // An armed periodic timer with unread edges counts once.
                retired += usize::from(!self.wheel.is_armed(handle));
                let _removed = bindings
                    .try_swap_remove(i)
                    .expect("loop bound i < bindings.len()");
            }
        }
        retired + self.wheel.cancel_matching(remove)
    }

    pub(super) fn prepare_advance(
        &mut self,
        now_ns: u64,
        survives: Option<&dyn Fn(RegionId) -> bool>,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        let sequences = self
            .wheel
            .prepare_advance(now_ns, &mut self.fired, survives, budget)?;
        self.port
            .next_seq
            .checked_add(sequences)
            .ok_or(TimerError::SequenceExhausted)?;
        Ok(())
    }

    pub(super) fn fire_prepared(
        &mut self,
        now_ns: u64,
        defer_promotion: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), TimerError> {
        self.wheel
            .fire_prepared(now_ns, &mut self.fired, defer_promotion, budget)?;
        for fired in self.fired.as_slice() {
            let source = Source::Timer {
                handle: fired.handle,
                region: fired.owner_region,
            };
            // Preparation funded all these edges. Even the accumulated
            // unread count cannot exceed the sequences issued by this port.
            self.port.next_seq += fired.expiries;
            let last_edge_seq = self.port.next_seq - 1;
            if fired.periodic
                && let Some(idx) = self
                    .port
                    .bindings
                    .as_slice()
                    .iter()
                    .position(|b| b.source == source)
            {
                let binding = self
                    .port
                    .bindings
                    .get_mut(idx)
                    .ok_or(TimerError::InvariantViolation("missing unread timer"))?;
                binding.pending_edges += fired.expiries;
                binding.last_edge_seq = last_edge_seq;
                continue;
            }
            let binding = PortBinding {
                source,
                key: fired.key,
                mask: Signals::SIGNALLED,
                trigger: if fired.periodic {
                    TriggerMode::EdgeTriggered
                } else {
                    TriggerMode::OneShot
                },
                pending_edges: fired.expiries,
                pending_edge_signals: Signals::SIGNALLED,
                last_edge_seq,
                last_served_seq: 0,
            };
            self.port.bindings.try_push(binding, budget).map_err(|_| {
                TimerError::InvariantViolation("reserved timer binding unavailable")
            })?;
        }
        self.fired.clear();
        Ok(())
    }

    pub(super) fn take(&mut self, region: RegionId) -> Result<Option<PortPacket>, TimerError> {
        match self.port.wait_for(Some(region)) {
            Ok(packet) => Ok(Some(packet)),
            Err(SyncPrimError::WouldBlock) => Ok(None),
            Err(_) => Err(TimerError::InvariantViolation("invalid timer port")),
        }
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
        self.wake_batch(key, count, None, now_ns, woken_out, budget)
            .map(|(woken, _)| woken)
    }

    /// `wake(..., optional_requeue)` (`§10.5`, `fos-4ml9`):
    /// Validates both selectors & mapping generations BEFORE any effect, rejects identical keys,
    /// wakes up to `wake_count` waiters on `src`,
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

        self.wake_batch(
            src_key,
            wake_count,
            Some((dst_key, requeue_count)),
            now_ns,
            woken_out,
            budget,
        )
    }

    // Exclusive access serializes both buckets in this model. Count actual
    // eligible tickets first: caller limits may be as large as usize::MAX.
    fn wake_batch(
        &mut self,
        src_key: WaitKey,
        wake_count: usize,
        requeue: Option<(WaitKey, usize)>,
        now_ns: u64,
        woken_out: &mut FallibleVec<ThreadId>,
        budget: &mut AllocBudget,
    ) -> Result<(usize, usize), SyncPrimError> {
        let (dst_key, requeue_count) = requeue.unwrap_or((src_key, 0));
        let src = src_key.bucket_index();
        let dst = dst_key.bucket_index();
        let source = self.buckets.as_slice()[src].as_slice();
        let src_len = source.len();
        let mut eligible = 0usize;
        for ticket in source {
            let w = self
                .waiters
                .get(ticket.slot as usize)
                .ok_or(SyncPrimError::InvalidWaiter)?;
            if w.generation != ticket.generation || w.key.bucket_index() != src {
                return Err(SyncPrimError::InvariantViolation("misplaced wait ticket"));
            }
            if w.state == WaiterState::Waiting
                && w.key == src_key
                && w.deadline_ns.is_none_or(|dl| now_ns < dl)
            {
                eligible += 1;
            }
        }
        let wakes = eligible.min(wake_count);
        let moves = (eligible - wakes).min(requeue_count);
        self.buckets
            .get_mut(dst)
            .ok_or(SyncPrimError::InvariantViolation("destination bucket OOB"))?
            .try_reserve(moves, budget)
            .map_err(|_| SyncPrimError::OutOfMemory)?;
        // The externally owned vector grows last, so even its capacity is
        // unchanged if the destination cannot be funded.
        woken_out
            .try_reserve(wakes, budget)
            .map_err(|_| SyncPrimError::OutOfMemory)?;

        // Compact survivors into the original prefix. Append moved tickets
        // after existing destination waiters, even for a hash collision.
        // Only visit the original prefix so no ticket can be selected twice.
        let mut kept = 0usize;
        let mut woken = 0usize;
        let mut requeued = 0usize;
        for i in 0..src_len {
            let ticket = self.buckets.as_slice()[src].as_slice()[i];
            let w = self.waiters.as_slice()[ticket.slot as usize];
            if w.state != WaiterState::Waiting {
                continue;
            }
            if w.key == src_key && w.deadline_ns.is_some_and(|dl| now_ns >= dl) {
                self.try_settle_once(ticket, WaitOutcome::TimedOut)?;
            } else if w.key == src_key && woken < wakes {
                woken_out
                    .try_push(w.thread_id, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                self.try_settle_once(ticket, WaitOutcome::Woken)?;
                woken += 1;
            } else if w.key == src_key && requeued < moves {
                self.buckets
                    .get_mut(dst)
                    .ok_or(SyncPrimError::InvariantViolation("destination bucket OOB"))?
                    .try_push(ticket, budget)
                    .map_err(|_| SyncPrimError::OutOfMemory)?;
                self.waiters
                    .get_mut(ticket.slot as usize)
                    .ok_or(SyncPrimError::InvalidWaiter)?
                    .key = dst_key;
                requeued += 1;
            } else {
                if kept != i {
                    *self
                        .buckets
                        .get_mut(src)
                        .and_then(|b| b.get_mut(kept))
                        .ok_or(SyncPrimError::InvariantViolation("missing source ticket"))? =
                        ticket;
                }
                kept += 1;
            }
        }
        self.buckets
            .get_mut(src)
            .ok_or(SyncPrimError::InvariantViolation("source bucket OOB"))?
            .try_remove_range(kept..src_len)
            .map_err(|_| SyncPrimError::InvariantViolation("invalid source compaction"))?;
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
        if w.state != WaiterState::Waiting {
            return Err(SyncPrimError::AlreadySettled);
        }
        if w.deadline_ns.is_none_or(|dl| now_ns < dl) {
            return Err(SyncPrimError::WouldBlock);
        }
        self.try_settle_once(ticket, WaitOutcome::TimedOut)
    }

    /// Explicit cancellation settlement (exact-once!).
    pub fn settle_cancel(&mut self, ticket: WaiterTicket) -> Result<ThreadId, SyncPrimError> {
        self.try_settle_once(ticket, WaitOutcome::Cancelled)
    }

    /// Lost-wake-up & exact-once settlement oracle (`fos-2dvpp`, `fos-4ml9`).
    pub fn verify_invariants(&self) -> Result<(), SyncPrimError> {
        let mut waiting = 0usize;
        let mut settled = 0usize;
        for (index, w) in self.waiters.as_slice().iter().enumerate() {
            match w.state {
                WaiterState::Waiting => {
                    let occurrences = self.buckets.as_slice()[w.key.bucket_index()]
                        .as_slice()
                        .iter()
                        .filter(|t| t.slot as usize == index && t.generation == w.generation)
                        .count();
                    if occurrences != 1 {
                        return Err(SyncPrimError::InvariantViolation(
                            "live waiter must appear exactly once in its bucket",
                        ));
                    }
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
