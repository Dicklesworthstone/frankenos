//! Deterministic virtual clock, interrupt controller, and scenario-fed entropy tape (`fos-8x4`).
//! Zero wall clock, zero host randomness, zero nondeterministic map iteration.

use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TimerEvent {
    pub timer_id: u32,
    pub deadline_tick: u64,
    pub vector: u8,
}

#[derive(Clone, Debug, Default)]
pub struct VirtualClock {
    now: u64,
    timers: BTreeMap<(u64, u32), TimerEvent>,
}

impl VirtualClock {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn now(&self) -> u64 {
        self.now
    }

    pub fn schedule_timer(&mut self, timer_id: u32, deadline_tick: u64, vector: u8) {
        self.timers.retain(|&(_, id), _| id != timer_id);
        self.timers.insert(
            (deadline_tick, timer_id),
            TimerEvent {
                timer_id,
                deadline_tick,
                vector,
            },
        );
    }

    /// Advance the virtual clock to `target_tick` (or apply a deterministic jump) and return
    /// all expired timers in canonical `(deadline_tick, timer_id)` order.
    pub fn advance_to(&mut self, target_tick: u64) -> Result<Vec<TimerEvent>, &'static str> {
        if target_tick < self.now {
            return Err("BackwardsClockTick");
        }
        self.now = target_tick;
        let due_keys: Vec<(u64, u32)> = self
            .timers
            .keys()
            .copied()
            .take_while(|&(deadline, _)| deadline <= self.now)
            .collect();
        let mut fired = Vec::with_capacity(due_keys.len());
        for k in due_keys {
            if let Some(ev) = self.timers.remove(&k) {
                fired.push(ev);
            }
        }
        Ok(fired)
    }

    pub fn pending_count(&self) -> usize {
        self.timers.len()
    }

    /// Return the earliest scheduled timer deadline, if any.
    pub fn next_deadline(&self) -> Option<u64> {
        self.timers.keys().next().map(|&(deadline, _)| deadline)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScheduledIrq {
    pub delivery_tick: u64,
    pub seq: u64,
    pub vector: u8,
    pub priority: u8,
    pub spurious: bool,
}

#[derive(Clone, Debug, Default)]
pub struct VirtualIrqController {
    next_seq: u64,
    mask_floor: u8,
    pending: BTreeMap<(u64, u8, u64), ScheduledIrq>,
}

impl VirtualIrqController {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_mask_floor(&mut self, floor: u8) {
        self.mask_floor = floor;
    }

    pub fn mask_floor(&self) -> u8 {
        self.mask_floor
    }

    pub fn enqueue(&mut self, delivery_tick: u64, vector: u8, priority: u8, spurious: bool) {
        let seq = self.next_seq;
        self.next_seq += 1;
        // Order by delivery_tick asc, higher priority first (u8::MAX - priority), seq asc.
        let key = (delivery_tick, u8::MAX.saturating_sub(priority), seq);
        self.pending.insert(
            key,
            ScheduledIrq {
                delivery_tick,
                seq,
                vector,
                priority,
                spurious,
            },
        );
    }

    /// Pop all due and unmasked interrupts at `now_tick` in deterministic priority order.
    pub fn poll_deliverable(&mut self, now_tick: u64) -> Vec<ScheduledIrq> {
        let mut ready = Vec::new();
        let mut keep = BTreeMap::new();
        for (k, irq) in std::mem::take(&mut self.pending) {
            if irq.delivery_tick <= now_tick && irq.priority >= self.mask_floor {
                ready.push(irq);
            } else {
                keep.insert(k, irq);
            }
        }
        self.pending = keep;
        ready.sort_by_key(|irq| (u8::MAX.saturating_sub(irq.priority), irq.delivery_tick, irq.seq));
        ready
    }

    pub fn deferred_count(&self) -> usize {
        self.pending.len()
    }

    /// Return the earliest delivery tick among currently unmasked pending IRQs.
    pub fn next_deliverable_tick(&self) -> Option<u64> {
        self.pending
            .values()
            .filter(|irq| irq.priority >= self.mask_floor)
            .map(|irq| irq.delivery_tick)
            .min()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntropyRefusal {
    pub code: &'static str,
    pub requested: usize,
    pub remaining: usize,
    pub tick: u64,
    pub irq_vector: Option<u8>,
}

/// Strictly scenario-driven entropy source (`fos-8x4`): never calls OS RNG.
#[derive(Clone, Debug)]
pub struct EntropyTape {
    bytes: Vec<u8>,
    cursor: usize,
}

impl EntropyTape {
    pub fn new(bytes: Vec<u8>) -> Self {
        Self { bytes, cursor: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.cursor)
    }

    pub fn fill(
        &mut self,
        dest: &mut [u8],
        tick: u64,
        irq_vector: Option<u8>,
    ) -> Result<(), EntropyRefusal> {
        if self.remaining() < dest.len() {
            return Err(EntropyRefusal {
                code: "EntropyExhausted",
                requested: dest.len(),
                remaining: self.remaining(),
                tick,
                irq_vector,
            });
        }
        let end = self.cursor + dest.len();
        dest.copy_from_slice(&self.bytes[self.cursor..end]);
        self.cursor = end;
        Ok(())
    }
}
