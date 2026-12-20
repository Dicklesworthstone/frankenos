//! Independent sorted-list executable specification for `NUC.10 G1` (`fos-2d5ua`):
//! timer wheel fire order, strict no-early-expiry, slack coalescing, tickless idle,
//! O(1) generation-stamped cancellation, periodic multi-edge counting, and per-CPU
//! region-bound timer-port signal delivery (`plan §8.10`, `§10.5`).
//!
//! Pure `std`, `#![forbid(unsafe_code)]`, zero Nucleus imports, zero wheel/heap
//! data structures: all expiries are derived directly from a plain slot vector
//! sorted by `(deadline_ns, slot)`.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::num::NonZeroU64;

/// Independent mirror of `Signals::SIGNALLED` bitmask (`1 << 3`, `§10.5`).
pub const REF_SIGNAL_SIGNALLED: u32 = 1 << 3;

/// Generation-stamped handle in the sorted-list reference model.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RefTimerHandle {
    pub slot: u32,
    pub generation: u64,
}

/// One fired timer batch emitted by `RefTimerList::advance_to`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefFiredTimer {
    pub handle: RefTimerHandle,
    pub owner_region: usize,
    pub key: u64,
    pub deadline_ns: u64,
    pub slack_ns: u64,
    pub fired_at_ns: u64,
    pub periodic: bool,
    pub expiries: u64,
}

/// Typed refusals of the independent timer specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefTimerError {
    InvalidHandle,
    StaleHandle,
    GenerationExhausted,
    SequenceExhausted,
    ClockRegression,
    InvalidCpu,
    RegionNotOpen,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RefTimerSlot {
    generation: u64,
    armed: bool,
    owner_region: usize,
    key: u64,
    deadline_ns: u64,
    slack_ns: u64,
    period_ns: Option<NonZeroU64>,
}

/// Plain sorted-list reference model of a single CPU's timer store (`§8.10`).
///
/// Uses no hierarchical wheel, occupancy bitmaps, near-deadline heap, overflow
/// heap, or lazy deletion. Every expiry scan sorts armed timers directly by
/// `(deadline_ns, slot)`.
#[derive(Clone, Debug)]
pub struct RefTimerList {
    now_ns: u64,
    slots: Vec<RefTimerSlot>,
    free_stack: Vec<u32>,
    active_count: usize,
}

impl RefTimerList {
    pub fn new(initial_now_ns: u64) -> Self {
        Self {
            now_ns: initial_now_ns,
            slots: Vec::new(),
            free_stack: Vec::new(),
            active_count: 0,
        }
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

    pub fn is_armed(&self, handle: RefTimerHandle) -> bool {
        self.slots
            .get(handle.slot as usize)
            .is_some_and(|s| s.armed && s.generation == handle.generation)
    }

    pub fn arm(
        &mut self,
        owner_region: usize,
        key: u64,
        deadline_ns: u64,
        slack_ns: u64,
    ) -> Result<RefTimerHandle, RefTimerError> {
        self.arm_with_period(owner_region, key, deadline_ns, None, slack_ns)
    }

    pub fn arm_with_period(
        &mut self,
        owner_region: usize,
        key: u64,
        deadline_ns: u64,
        period_ns: Option<NonZeroU64>,
        slack_ns: u64,
    ) -> Result<RefTimerHandle, RefTimerError> {
        let (slot_idx, generation) = if let Some(&idx) = self.free_stack.last() {
            let slot = &self.slots[idx as usize];
            let next_gen = slot
                .generation
                .checked_add(1)
                .ok_or(RefTimerError::GenerationExhausted)?;
            self.free_stack.pop();
            self.slots[idx as usize] = RefTimerSlot {
                generation: next_gen,
                armed: true,
                owner_region,
                key,
                deadline_ns,
                slack_ns,
                period_ns,
            };
            (idx, next_gen)
        } else {
            let idx = u32::try_from(self.slots.len()).map_err(|_| RefTimerError::InvalidHandle)?;
            self.slots.push(RefTimerSlot {
                generation: 1,
                armed: true,
                owner_region,
                key,
                deadline_ns,
                slack_ns,
                period_ns,
            });
            (idx, 1)
        };
        self.active_count += 1;
        Ok(RefTimerHandle {
            slot: slot_idx,
            generation,
        })
    }

    fn release_slot(&mut self, slot_idx: u32) {
        let slot = &mut self.slots[slot_idx as usize];
        debug_assert!(slot.armed);
        slot.armed = false;
        slot.generation = slot.generation.saturating_add(1);
        if slot.generation < u64::MAX {
            self.free_stack.push(slot_idx);
        }
        self.active_count -= 1;
    }

    pub fn cancel(&mut self, handle: RefTimerHandle) -> Result<(), RefTimerError> {
        let slot = self
            .slots
            .get(handle.slot as usize)
            .ok_or(RefTimerError::InvalidHandle)?;
        if !slot.armed || slot.generation != handle.generation {
            return Err(RefTimerError::StaleHandle);
        }
        self.release_slot(handle.slot);
        Ok(())
    }

    pub fn cancel_matching(&mut self, mut predicate: impl FnMut(usize) -> bool) -> usize {
        let mut removed = 0usize;
        for idx in 0..self.slots.len() {
            if self.slots[idx].armed && predicate(self.slots[idx].owner_region) {
                self.release_slot(idx as u32);
                removed += 1;
            }
        }
        removed
    }

    pub fn cancel_region(&mut self, region: usize) -> usize {
        self.cancel_matching(|owner| owner == region)
    }

    /// Slack-coalesced next hardware timer shot over the plain slot list (`§8.10`).
    ///
    /// Returns `None` when idle with no external slice/timed-lane deadlines.
    pub fn next_shot_ns(
        &self,
        slice_end_ns: Option<u64>,
        timed_lane_deadline_ns: Option<u64>,
    ) -> Option<u64> {
        let timer_shot = if self.active_count == 0 {
            None
        } else {
            let min_upper = self
                .slots
                .iter()
                .filter(|s| s.armed)
                .map(|s| s.deadline_ns.saturating_add(s.slack_ns))
                .min()?;
            let coalesced = self
                .slots
                .iter()
                .filter(|s| s.armed && s.deadline_ns <= min_upper)
                .map(|s| s.deadline_ns)
                .max()
                .unwrap_or(0);
            Some(coalesced.max(self.now_ns))
        };
        let mut best = timer_shot;
        for cand in [slice_end_ns, timed_lane_deadline_ns].into_iter().flatten() {
            best = Some(best.map_or(cand, |b| b.min(cand)));
        }
        best
    }

    /// Advance monotonic clock to `new_now_ns`, validate all due expiries atomically
    /// before mutating state, and return all fired timers sorted strictly by
    /// `(deadline_ns, slot)`.
    pub fn advance_to(&mut self, new_now_ns: u64) -> Result<Vec<RefFiredTimer>, RefTimerError> {
        if new_now_ns < self.now_ns {
            return Err(RefTimerError::ClockRegression);
        }

        // Collect all due armed timers in exact sorted-list order: `(deadline_ns, slot)`.
        let mut due: Vec<(u64, u32)> = self
            .slots
            .iter()
            .enumerate()
            .filter(|(_, s)| s.armed && s.deadline_ns <= new_now_ns)
            .map(|(i, s)| (s.deadline_ns, i as u32))
            .collect();
        due.sort_unstable();

        // Pre-validate every due timer (e.g., periodic SequenceExhausted) before publishing time.
        let mut plan: Vec<(u32, RefFiredTimer, Option<u64>)> = Vec::with_capacity(due.len());
        for (_, slot_idx) in due {
            let slot = self.slots[slot_idx as usize];
            let (expiries, next_deadline) = match slot.period_ns {
                None => (1u64, None),
                Some(period) => {
                    let elapsed = new_now_ns - slot.deadline_ns;
                    let count = (elapsed / period)
                        .checked_add(1)
                        .ok_or(RefTimerError::SequenceExhausted)?;
                    let next = new_now_ns.checked_add(period.get() - (elapsed % period));
                    (count, next)
                }
            };
            plan.push((
                slot_idx,
                RefFiredTimer {
                    handle: RefTimerHandle {
                        slot: slot_idx,
                        generation: slot.generation,
                    },
                    owner_region: slot.owner_region,
                    key: slot.key,
                    deadline_ns: slot.deadline_ns,
                    slack_ns: slot.slack_ns,
                    fired_at_ns: new_now_ns,
                    periodic: slot.period_ns.is_some(),
                    expiries,
                },
                next_deadline,
            ));
        }

        // Commit time advance and slot transitions.
        self.now_ns = new_now_ns;
        let mut out = Vec::with_capacity(plan.len());
        for (slot_idx, fired, next_deadline) in plan {
            if let Some(next_dl) = next_deadline {
                self.slots[slot_idx as usize].deadline_ns = next_dl;
            } else {
                self.release_slot(slot_idx);
            }
            out.push(fired);
        }
        Ok(out)
    }
}

/// Independent mirror of a delivered timer-port packet (`§10.5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RefPortPacket {
    pub key: u64,
    pub observed_bits: u32,
    pub seq: u64,
    pub edge_count: u64,
    pub periodic: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct RefPendingPacket {
    handle: RefTimerHandle,
    region: usize,
    key: u64,
    seq: u64,
    edge_count: u64,
    periodic: bool,
}

#[derive(Clone, Copy, Debug)]
struct RefRegionEntry {
    parent: Option<usize>,
    open: bool,
    grant_deadline: u64,
}

#[derive(Clone, Debug)]
struct RefCpuTimerPort {
    list: RefTimerList,
    unread: Vec<RefPendingPacket>,
    next_seq: u64,
}

impl RefCpuTimerPort {
    fn new(now_ns: u64) -> Self {
        Self {
            list: RefTimerList::new(now_ns),
            unread: Vec::new(),
            next_seq: 1,
        }
    }

    fn cancel_matching(&mut self, mut remove: impl FnMut(usize) -> bool) -> usize {
        let mut retired = 0usize;
        let mut i = self.unread.len();
        while i > 0 {
            i -= 1;
            let pkt = self.unread[i];
            if remove(pkt.region) {
                if !self.list.is_armed(pkt.handle) {
                    retired += 1;
                }
                self.unread.swap_remove(i);
            }
        }
        retired + self.list.cancel_matching(remove)
    }
}

/// Opaque handle returned by `RefTimerPortModel` (tracks CPU ownership).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RefScheduledTimer {
    pub cpu: usize,
    pub handle: RefTimerHandle,
}

/// Independent multi-CPU + region-tree specification for `Scheduler` timer ports
/// (`§8.10`, `§10.5`).
#[derive(Clone, Debug)]
pub struct RefTimerPortModel {
    tree_now_ns: u64,
    regions: Vec<RefRegionEntry>,
    cpu_now_ns: Vec<u64>,
    cpu_ports: Vec<Option<RefCpuTimerPort>>,
}

impl RefTimerPortModel {
    pub fn new(cpu_count: usize, root_deadline: u64) -> Self {
        Self {
            tree_now_ns: 0,
            regions: vec![RefRegionEntry {
                parent: None,
                open: root_deadline > 0,
                grant_deadline: root_deadline,
            }],
            cpu_now_ns: vec![0; cpu_count],
            cpu_ports: vec![None; cpu_count],
        }
    }

    pub fn carve_region(
        &mut self,
        parent: usize,
        requested_deadline: u64,
    ) -> Result<usize, RefTimerError> {
        let p = *self
            .regions
            .get(parent)
            .ok_or(RefTimerError::RegionNotOpen)?;
        if !p.open {
            return Err(RefTimerError::RegionNotOpen);
        }
        let effective_deadline = requested_deadline.min(p.grant_deadline);
        if effective_deadline <= self.tree_now_ns {
            return Err(RefTimerError::RegionNotOpen);
        }
        let id = self.regions.len();
        self.regions.push(RefRegionEntry {
            parent: Some(parent),
            open: true,
            grant_deadline: effective_deadline,
        });
        Ok(id)
    }

    pub fn is_region_open(&self, region: usize) -> bool {
        self.regions.get(region).is_some_and(|r| r.open)
    }

    fn retire_closed_regions_on_all_cpus(&mut self) {
        for port in self.cpu_ports.iter_mut().flatten() {
            let regions = &self.regions;
            port.cancel_matching(|id| !regions.get(id).is_some_and(|r| r.open));
        }
    }

    /// Cancel `region` and all of its descendants, retiring every armed timer and
    /// unread signal packet belonging to the subtree across all CPUs.
    pub fn cancel_region_tree(&mut self, region: usize) -> Result<(), RefTimerError> {
        if !self.is_region_open(region) {
            return Err(RefTimerError::RegionNotOpen);
        }
        self.regions[region].open = false;
        // Allocation order is topological (children always have id > parent).
        for idx in (region + 1)..self.regions.len() {
            if let Some(parent) = self.regions[idx].parent
                && !self.regions[parent].open
            {
                self.regions[idx].open = false;
            }
        }
        self.retire_closed_regions_on_all_cpus();
        Ok(())
    }

    pub fn arm_timer(
        &mut self,
        cpu: usize,
        region: usize,
        key: u64,
        deadline_ns: u64,
        slack_ns: u64,
    ) -> Result<RefScheduledTimer, RefTimerError> {
        self.arm_inner(cpu, region, key, deadline_ns, None, slack_ns)
    }

    pub fn arm_periodic_timer(
        &mut self,
        cpu: usize,
        region: usize,
        key: u64,
        first_deadline_ns: u64,
        period_ns: NonZeroU64,
        slack_ns: u64,
    ) -> Result<RefScheduledTimer, RefTimerError> {
        self.arm_inner(
            cpu,
            region,
            key,
            first_deadline_ns,
            Some(period_ns),
            slack_ns,
        )
    }

    fn arm_inner(
        &mut self,
        cpu: usize,
        region: usize,
        key: u64,
        deadline_ns: u64,
        period_ns: Option<NonZeroU64>,
        slack_ns: u64,
    ) -> Result<RefScheduledTimer, RefTimerError> {
        if !self.is_region_open(region) {
            return Err(RefTimerError::RegionNotOpen);
        }
        if cpu >= self.cpu_ports.len() {
            return Err(RefTimerError::InvalidCpu);
        }
        let now = self.cpu_now_ns[cpu];
        let port = self.cpu_ports[cpu].get_or_insert_with(|| RefCpuTimerPort::new(now));
        if port.list.active_count() as u64 >= u64::MAX - port.next_seq {
            return Err(RefTimerError::SequenceExhausted);
        }
        let handle = port
            .list
            .arm_with_period(region, key, deadline_ns, period_ns, slack_ns)?;
        Ok(RefScheduledTimer { cpu, handle })
    }

    pub fn cancel_timer(&mut self, timer: RefScheduledTimer) -> Result<(), RefTimerError> {
        let port = self
            .cpu_ports
            .get_mut(timer.cpu)
            .ok_or(RefTimerError::InvalidCpu)?
            .as_mut()
            .ok_or(RefTimerError::InvalidHandle)?;
        port.list.cancel(timer.handle)
    }

    pub fn cancel_region_timers(&mut self, region: usize) -> usize {
        let mut retired = 0usize;
        for port in self.cpu_ports.iter_mut().flatten() {
            retired += port.cancel_matching(|id| id == region);
        }
        retired
    }

    /// Advance `cpu` to `now_ns`, retiring regions whose grant deadlines elapsed
    /// across all CPUs before firing surviving timers on `cpu` into its port.
    pub fn on_timer_tick(
        &mut self,
        cpu: usize,
        now_ns: u64,
    ) -> Result<Vec<RefFiredTimer>, RefTimerError> {
        let cpu_now = *self.cpu_now_ns.get(cpu).ok_or(RefTimerError::InvalidCpu)?;
        if now_ns < cpu_now {
            return Err(RefTimerError::ClockRegression);
        }

        // Pre-validate surviving expiries and sequence bounds before mutating anything.
        if let Some(port) = &self.cpu_ports[cpu] {
            let mut probe = port.list.clone();
            if now_ns > self.tree_now_ns {
                let regions = &self.regions;
                probe.cancel_matching(|owner| {
                    !regions
                        .get(owner)
                        .is_some_and(|r| r.open && r.grant_deadline > now_ns)
                });
            }
            let fired_probe = probe.advance_to(now_ns)?;
            let mut extra = 0u64;
            for f in &fired_probe {
                let survives_after = probe.is_armed(f.handle);
                extra = extra
                    .checked_add(if survives_after {
                        f.expiries
                    } else {
                        f.expiries - 1
                    })
                    .ok_or(RefTimerError::SequenceExhausted)?;
            }
            let active_before = if now_ns > self.tree_now_ns {
                port.list
                    .slots
                    .iter()
                    .filter(|s| {
                        s.armed
                            && self
                                .regions
                                .get(s.owner_region)
                                .is_some_and(|r| r.open && r.grant_deadline > now_ns)
                    })
                    .count()
            } else {
                port.list.active_count()
            };
            let seq_needed = (active_before as u64)
                .checked_add(extra)
                .ok_or(RefTimerError::SequenceExhausted)?;
            port.next_seq
                .checked_add(seq_needed)
                .ok_or(RefTimerError::SequenceExhausted)?;
        }

        // Advance region tree clock first if later, cancelling expired grants across all CPUs.
        if now_ns > self.tree_now_ns {
            self.tree_now_ns = now_ns;
            let mut any_expired = false;
            for idx in 0..self.regions.len() {
                if self.regions[idx].open && self.regions[idx].grant_deadline <= now_ns {
                    self.regions[idx].open = false;
                    any_expired = true;
                }
            }
            if any_expired {
                self.retire_closed_regions_on_all_cpus();
            }
        }

        let fired = if let Some(port) = &mut self.cpu_ports[cpu] {
            let fired = port.list.advance_to(now_ns)?;
            for f in &fired {
                port.next_seq += f.expiries;
                let last_edge_seq = port.next_seq - 1;
                if f.periodic
                    && let Some(existing) = port
                        .unread
                        .iter_mut()
                        .find(|p| p.handle == f.handle && p.region == f.owner_region)
                {
                    existing.edge_count += f.expiries;
                    existing.seq = last_edge_seq;
                    continue;
                }
                port.unread.push(RefPendingPacket {
                    handle: f.handle,
                    region: f.owner_region,
                    key: f.key,
                    seq: last_edge_seq,
                    edge_count: f.expiries,
                    periodic: f.periodic,
                });
            }
            fired
        } else {
            Vec::new()
        };

        self.cpu_now_ns[cpu] = now_ns;
        Ok(fired)
    }

    pub fn take_timer_packet(
        &mut self,
        cpu: usize,
        region: usize,
    ) -> Result<Option<RefPortPacket>, RefTimerError> {
        if !self.is_region_open(region) {
            return Err(RefTimerError::RegionNotOpen);
        }
        let port = match self
            .cpu_ports
            .get_mut(cpu)
            .ok_or(RefTimerError::InvalidCpu)?
        {
            Some(p) => p,
            None => return Ok(None),
        };
        let best_idx = port
            .unread
            .iter()
            .enumerate()
            .filter(|(_, p)| p.region == region)
            .min_by_key(|(_, p)| p.seq)
            .map(|(i, _)| i);
        let Some(idx) = best_idx else {
            return Ok(None);
        };
        let pkt = port.unread.remove(idx);
        Ok(Some(RefPortPacket {
            key: pkt.key,
            observed_bits: REF_SIGNAL_SIGNALLED,
            seq: pkt.seq,
            edge_count: pkt.edge_count,
            periodic: pkt.periodic,
        }))
    }

    pub fn compute_next_deadline(&self, cpu: usize) -> Result<Option<u64>, RefTimerError> {
        let cpu_now = *self.cpu_now_ns.get(cpu).ok_or(RefTimerError::InvalidCpu)?;
        let mut earliest = self.cpu_ports[cpu]
            .as_ref()
            .and_then(|p| p.list.next_shot_ns(None, None));
        if cpu == 0
            && let Some(reg_dl) = self
                .regions
                .iter()
                .filter(|r| r.open && r.grant_deadline != u64::MAX)
                .map(|r| r.grant_deadline)
                .min()
        {
            earliest = Some(earliest.map_or(reg_dl, |e| e.min(reg_dl)));
        }
        Ok(earliest.map(|d| d.max(cpu_now)))
    }

    pub fn active_timer_count(&self, cpu: usize) -> usize {
        self.cpu_ports
            .get(cpu)
            .and_then(Option::as_ref)
            .map_or(0, |p| p.list.active_count())
    }

    pub fn has_open_finite_region_deadline(&self) -> bool {
        self.regions
            .iter()
            .any(|r| r.open && r.grant_deadline != u64::MAX)
    }
}

/// Independent oracle fault categories for `NUC.10` (`fos-2d5ua`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TimerOracleFault {
    EarlyExpiry {
        handle: RefTimerHandle,
        deadline_ns: u64,
        fired_at_ns: u64,
    },
    FireTimeMismatch {
        handle: RefTimerHandle,
        expected_now_ns: u64,
        fired_at_ns: u64,
    },
    ZeroExpiryCount {
        handle: RefTimerHandle,
    },
    OutOfOrderFire {
        prev: (u64, u32),
        curr: (u64, u32),
    },
    WrongSignalMask {
        key: u64,
        observed_bits: u32,
    },
    DuplicateOrDroppedOneShotSignal {
        key: u64,
        expected_count: u64,
        observed_count: u64,
    },
    TicklessIdleViolation {
        observed_next_shot: u64,
    },
}

/// Oracle 1: Verify strict no-early-expiry and exact `(deadline_ns, slot)` fire order.
pub fn check_fire_order_and_no_early_expiry(
    now_ns: u64,
    fired: &[RefFiredTimer],
) -> Result<(), TimerOracleFault> {
    let mut prev: Option<(u64, u32)> = None;
    for item in fired {
        if item.fired_at_ns != now_ns {
            return Err(TimerOracleFault::FireTimeMismatch {
                handle: item.handle,
                expected_now_ns: now_ns,
                fired_at_ns: item.fired_at_ns,
            });
        }
        if item.deadline_ns > item.fired_at_ns {
            return Err(TimerOracleFault::EarlyExpiry {
                handle: item.handle,
                deadline_ns: item.deadline_ns,
                fired_at_ns: item.fired_at_ns,
            });
        }
        if item.expiries == 0 {
            return Err(TimerOracleFault::ZeroExpiryCount {
                handle: item.handle,
            });
        }
        let key = (item.deadline_ns, item.handle.slot);
        if let Some(prev_key) = prev
            && prev_key >= key
        {
            return Err(TimerOracleFault::OutOfOrderFire {
                prev: prev_key,
                curr: key,
            });
        }
        prev = Some(key);
    }
    Ok(())
}

/// Oracle 2: Verify every expired one-shot timer raises `SIGNALLED` exactly once per expiry.
pub fn check_once_per_expiry(
    expected_oneshot_keys: &[u64],
    delivered_packets: &[RefPortPacket],
) -> Result<(), TimerOracleFault> {
    let mut expected: BTreeMap<u64, u64> = BTreeMap::new();
    for &k in expected_oneshot_keys {
        *expected.entry(k).or_insert(0) += 1;
    }
    let mut observed: BTreeMap<u64, u64> = BTreeMap::new();
    for pkt in delivered_packets {
        if pkt.observed_bits != REF_SIGNAL_SIGNALLED {
            return Err(TimerOracleFault::WrongSignalMask {
                key: pkt.key,
                observed_bits: pkt.observed_bits,
            });
        }
        if !pkt.periodic {
            if pkt.edge_count != 1 {
                return Err(TimerOracleFault::DuplicateOrDroppedOneShotSignal {
                    key: pkt.key,
                    expected_count: 1,
                    observed_count: pkt.edge_count,
                });
            }
            let count = observed.entry(pkt.key).or_insert(0);
            *count = count.saturating_add(1);
        }
    }
    for (&k, &exp) in &expected {
        let obs = observed.get(&k).copied().unwrap_or(0);
        if obs != exp {
            return Err(TimerOracleFault::DuplicateOrDroppedOneShotSignal {
                key: k,
                expected_count: exp,
                observed_count: obs,
            });
        }
    }
    for (&k, &obs) in &observed {
        if !expected.contains_key(&k) {
            return Err(TimerOracleFault::DuplicateOrDroppedOneShotSignal {
                key: k,
                expected_count: 0,
                observed_count: obs,
            });
        }
    }
    Ok(())
}

/// Oracle 3: Verify tickless idle — an idle CPU with zero armed timers and no finite
/// external/region deadline must program `None` (no periodic tick).
pub fn check_tickless_idle(
    active_timers: usize,
    has_external_deadline: bool,
    next_shot: Option<u64>,
) -> Result<(), TimerOracleFault> {
    if active_timers == 0
        && !has_external_deadline
        && let Some(observed_next_shot) = next_shot
    {
        return Err(TimerOracleFault::TicklessIdleViolation { observed_next_shot });
    }
    Ok(())
}
