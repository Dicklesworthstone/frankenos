//! `NUC.20 G1` (`fos-l1jou`: `fos-24zq`, `fos-qp8s`, `fos-n37n`):
//! Forced finalization of non-cooperative member threads, bounded forced ending of
//! non-cooperative guests with zero user grace (`DetachedCancelled` server-funded
//! tombstone preserving unaffected client progress), preemption-point bounds in long
//! kernel loops (`FOS-INV-08`), per-mapping foreign teardown reserve enforcement,
//! per-CPU escrow with recall & exact conservation (`FOS-INV-04`), and budget pacers
//! (`§7.3`, `§7.5`, `§7.7`, `§8.2`, `§10.4`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::{CancelKind, RegionOutcome};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{RegionId, RegionPhase};

/// Normative per-call preemption-point bound (`docs/spec/nucleus-objects.md`, `FOS-INV-08`).
pub const PREEMPTION_POINT_BOUND: u32 = 64;

/// Protected CPU teardown units required per registered foreign mapping (`fos-qp8s`).
pub const TEARDOWN_RESERVE_PER_MAPPING: u64 = 2;

/// Maximum simulated CPUs for per-CPU escrow conservation (`fos-qp8s`, `FOS-INV-04`).
pub const MAX_ESCROW_CPUS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FinalizerError {
    OutOfMemory,
    InvalidRegion,
    InvalidGuest,
    InvalidCpu,
    RegionNotOpen,
    RegionNotCancelled,
    UnfundedTeardownRefused,
    InsufficientEscrow,
    InvalidPacerConfig,
    PreemptionBoundExceeded {
        steps_without_yield: u32,
        bound: u32,
    },
    InvariantViolation(&'static str),
}

/// Execution phase at which cancellation arrives (`fos-24zq`, `§10.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestPhase {
    Normal,
    DuringMutation,
    HoldingLock,
    Destructor,
    NestedAdoption { parent_guest_id: u64 },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ActorDisposition {
    Running,
    TerminatedAtPreemption,
    DetachedCancelledTombstone { server_grace_cpu: u64 },
    CompletedCleanly,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemberThread {
    pub thread_id: u64,
    pub region: RegionId,
    pub cooperative: bool,
    pub steps_until_preemption: u32,
    pub ipi_sent: bool,
    pub disposition: ActorDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuestActivation {
    pub guest_id: u64,
    pub caller_region: RegionId,
    pub server_domain: u64,
    pub isolated: bool,
    pub cooperative: bool,
    pub phase: GuestPhase,
    pub holds_private_lock: bool,
    pub server_reserved_grace: u64,
    pub steps_until_preemption: u32,
    pub disposition: ActorDisposition,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForeignMappingRecord {
    pub object_id: u64,
    pub consumer_region: RegionId,
    pub reserved_teardown_cpu: u64,
    pub retired: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FinalizerRegion {
    pub id: RegionId,
    pub phase: RegionPhase,
    pub user_grace_cpu: u64,
    pub free_cpu: u64,
    pub protected_teardown_cpu: u64,
    pub teardown_spent_cpu: u64,
    pub cancel_kind: Option<CancelKind>,
    pub outcome: Option<RegionOutcome>,
    pub close_steps_taken: u32,
}

/// Result of driving forced finalization on a cancelled region (`fos-24zq`, `FOS-INV-08`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForcedCloseReport {
    pub region: RegionId,
    pub steps_taken: u32,
    pub members_terminated: u32,
    pub guests_detached: u32,
    pub foreign_mappings_retired: u32,
    pub server_faulted: bool,
}

/// Per-CPU lock-free local escrow ledger with recall & exact `FOS-INV-04` conservation (`fos-qp8s`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PerCpuEscrow {
    pub initial_total: u64,
    pub central_pool: u64,
    pub cpu_balance: [u64; MAX_ESCROW_CPUS],
    pub cpu_spent: [u64; MAX_ESCROW_CPUS],
    pub cpu_count: usize,
    pub recalls_completed: u64,
}

impl PerCpuEscrow {
    pub fn new(cpu_count: usize, initial_total: u64) -> Result<Self, FinalizerError> {
        if cpu_count == 0 || cpu_count > MAX_ESCROW_CPUS {
            return Err(FinalizerError::InvalidCpu);
        }
        Ok(Self {
            initial_total,
            central_pool: initial_total,
            cpu_balance: [0; MAX_ESCROW_CPUS],
            cpu_spent: [0; MAX_ESCROW_CPUS],
            cpu_count,
            recalls_completed: 0,
        })
    }

    pub fn draw(&mut self, cpu: usize, amount: u64) -> Result<(), FinalizerError> {
        if cpu >= self.cpu_count {
            return Err(FinalizerError::InvalidCpu);
        }
        if self.central_pool < amount {
            return Err(FinalizerError::InsufficientEscrow);
        }
        let next_bal =
            self.cpu_balance[cpu]
                .checked_add(amount)
                .ok_or(FinalizerError::InvariantViolation(
                    "escrow cpu balance overflow",
                ))?;
        self.central_pool -= amount;
        self.cpu_balance[cpu] = next_bal;
        Ok(())
    }

    pub fn spend_local(&mut self, cpu: usize, amount: u64) -> Result<(), FinalizerError> {
        if cpu >= self.cpu_count {
            return Err(FinalizerError::InvalidCpu);
        }
        if self.cpu_balance[cpu] < amount {
            return Err(FinalizerError::InsufficientEscrow);
        }
        let next_spent =
            self.cpu_spent[cpu]
                .checked_add(amount)
                .ok_or(FinalizerError::InvariantViolation(
                    "escrow cpu spent overflow",
                ))?;
        self.cpu_balance[cpu] -= amount;
        self.cpu_spent[cpu] = next_spent;
        Ok(())
    }

    pub fn recall_cpu(&mut self, cpu: usize) -> Result<u64, FinalizerError> {
        if cpu >= self.cpu_count {
            return Err(FinalizerError::InvalidCpu);
        }
        let unspent = self.cpu_balance[cpu];
        let next_central =
            self.central_pool
                .checked_add(unspent)
                .ok_or(FinalizerError::InvariantViolation(
                    "escrow central overflow",
                ))?;
        self.cpu_balance[cpu] = 0;
        self.central_pool = next_central;
        self.recalls_completed += 1;
        Ok(unspent)
    }

    pub fn recall_all(&mut self) -> u64 {
        let mut reclaimed = 0u64;
        for cpu in 0..self.cpu_count {
            let amt = self.cpu_balance[cpu];
            reclaimed = reclaimed.saturating_add(amt);
            self.central_pool = self.central_pool.saturating_add(amt);
            self.cpu_balance[cpu] = 0;
        }
        self.recalls_completed += 1;
        reclaimed
    }

    /// `FOS-INV-04` exact conservation across central pool + every CPU's unspent + spent!
    pub fn verify_conservation(&self) -> Result<(), FinalizerError> {
        let mut total = self.central_pool;
        for cpu in 0..self.cpu_count {
            total = total
                .checked_add(self.cpu_balance[cpu])
                .and_then(|v| v.checked_add(self.cpu_spent[cpu]))
                .ok_or(FinalizerError::InvariantViolation("escrow sum overflow"))?;
        }
        if total != self.initial_total {
            return Err(FinalizerError::InvariantViolation(
                "per-CPU escrow conservation violated (FOS-INV-04)",
            ));
        }
        Ok(())
    }
}

/// Periodic budget pacer (`§7.5`): total refills released across all ticks MUST sum to `total_carve`!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetPacer {
    pub total_carve: u64,
    pub amount_per_period: u64,
    pub period_ns: u64,
    pub released_total: u64,
    pub next_release_ns: Option<u64>,
}

impl BudgetPacer {
    pub fn new(
        total_carve: u64,
        amount_per_period: u64,
        period_ns: u64,
        start_ns: u64,
    ) -> Result<Self, FinalizerError> {
        if amount_per_period == 0 || period_ns == 0 {
            return Err(FinalizerError::InvalidPacerConfig);
        }
        Ok(Self {
            total_carve,
            amount_per_period,
            period_ns,
            released_total: 0,
            next_release_ns: Some(start_ns),
        })
    }

    /// Advance pacer to `now_ns`, returning newly released units (strictly capped at `total_carve`).
    pub fn tick(&mut self, now_ns: u64) -> u64 {
        let Some(next_ns) = self.next_release_ns else {
            return 0;
        };
        if self.released_total >= self.total_carve || now_ns < next_ns {
            return 0;
        }
        let elapsed = now_ns - next_ns;
        let periods = (elapsed / self.period_ns).saturating_add(1);
        let want = periods.saturating_mul(self.amount_per_period);
        let rem = self.total_carve - self.released_total;
        let grant = want.min(rem);
        self.released_total += grant;
        self.next_release_ns = periods
            .checked_mul(self.period_ns)
            .and_then(|delta| next_ns.checked_add(delta));
        grant
    }

    pub const fn remaining(&self) -> u64 {
        self.total_carve - self.released_total
    }
}

/// `NUC.20 G1` Forced Finalization, Bounded Guest Ending, Foreign Teardown Reserve, and Escrow Engine.
pub struct FinalizerRuntime {
    regions: FallibleVec<FinalizerRegion>,
    members: FallibleVec<MemberThread>,
    guests: FallibleVec<GuestActivation>,
    foreign_mappings: FallibleVec<ForeignMappingRecord>,
    fenced_shared_domains: FallibleVec<u64>,
    completed_unrelated_clients: u64,
}

impl Default for FinalizerRuntime {
    fn default() -> Self {
        Self::new()
    }
}

impl FinalizerRuntime {
    pub fn new() -> Self {
        Self {
            regions: FallibleVec::new(),
            members: FallibleVec::new(),
            guests: FallibleVec::new(),
            foreign_mappings: FallibleVec::new(),
            fenced_shared_domains: FallibleVec::new(),
            completed_unrelated_clients: 0,
        }
    }

    pub fn region(&self, id: RegionId) -> Result<FinalizerRegion, FinalizerError> {
        self.regions
            .as_slice()
            .get(id)
            .copied()
            .ok_or(FinalizerError::InvalidRegion)
    }

    pub fn foreign_mappings(&self) -> &[ForeignMappingRecord] {
        self.foreign_mappings.as_slice()
    }

    pub fn completed_unrelated_clients(&self) -> u64 {
        self.completed_unrelated_clients
    }

    pub fn create_region(
        &mut self,
        free_cpu: u64,
        user_grace_cpu: u64,
        budget: &mut AllocBudget,
    ) -> Result<RegionId, FinalizerError> {
        let id = self.regions.len();
        self.regions
            .try_push(
                FinalizerRegion {
                    id,
                    phase: RegionPhase::Open,
                    user_grace_cpu,
                    free_cpu,
                    protected_teardown_cpu: 0,
                    teardown_spent_cpu: 0,
                    cancel_kind: None,
                    outcome: None,
                    close_steps_taken: 0,
                },
                budget,
            )
            .map_err(|_| FinalizerError::OutOfMemory)?;
        Ok(id)
    }

    pub fn add_member(
        &mut self,
        thread_id: u64,
        region: RegionId,
        cooperative: bool,
        steps_until_preemption: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), FinalizerError> {
        let r = self.region(region)?;
        if r.phase != RegionPhase::Open {
            return Err(FinalizerError::RegionNotOpen);
        }
        self.members
            .try_push(
                MemberThread {
                    thread_id,
                    region,
                    cooperative,
                    steps_until_preemption,
                    ipi_sent: false,
                    disposition: ActorDisposition::Running,
                },
                budget,
            )
            .map_err(|_| FinalizerError::OutOfMemory)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn add_guest(
        &mut self,
        guest_id: u64,
        caller_region: RegionId,
        server_domain: u64,
        isolated: bool,
        cooperative: bool,
        phase: GuestPhase,
        holds_private_lock: bool,
        server_reserved_grace: u64,
        steps_until_preemption: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), FinalizerError> {
        let r = self.region(caller_region)?;
        if r.phase != RegionPhase::Open {
            return Err(FinalizerError::RegionNotOpen);
        }
        self.guests
            .try_push(
                GuestActivation {
                    guest_id,
                    caller_region,
                    server_domain,
                    isolated,
                    cooperative,
                    phase,
                    holds_private_lock,
                    server_reserved_grace,
                    steps_until_preemption,
                    disposition: ActorDisposition::Running,
                },
                budget,
            )
            .map_err(|_| FinalizerError::OutOfMemory)
    }

    /// `fos-qp8s`: Register a foreign mapping on `object_id` (fixed object count!) by reserving
    /// `TEARDOWN_RESERVE_PER_MAPPING` protected CPU units BEFORE admission!
    /// Refuses unfunded teardown cleanly with `UnfundedTeardownRefused`.
    pub fn register_foreign_mapping(
        &mut self,
        object_id: u64,
        consumer_region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<usize, FinalizerError> {
        {
            let r = self.region(consumer_region)?;
            if r.phase != RegionPhase::Open {
                return Err(FinalizerError::RegionNotOpen);
            }
            if r.free_cpu < TEARDOWN_RESERVE_PER_MAPPING {
                return Err(FinalizerError::UnfundedTeardownRefused);
            }
        }
        let idx = self.foreign_mappings.len();
        self.foreign_mappings
            .try_push(
                ForeignMappingRecord {
                    object_id,
                    consumer_region,
                    reserved_teardown_cpu: TEARDOWN_RESERVE_PER_MAPPING,
                    retired: false,
                },
                budget,
            )
            .map_err(|_| FinalizerError::OutOfMemory)?;
        if let Some(r) = self.regions.get_mut(consumer_region) {
            r.free_cpu -= TEARDOWN_RESERVE_PER_MAPPING;
            r.protected_teardown_cpu += TEARDOWN_RESERVE_PER_MAPPING;
        }
        Ok(idx)
    }

    /// Seeded fault control (`fos-qp8s`): inject a mapping missing its teardown reservation so
    /// `verify_invariants()` proves it catches unfunded foreign teardown!
    pub fn inject_unfunded_mapping_for_test(
        &mut self,
        object_id: u64,
        consumer_region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), FinalizerError> {
        let _ = self.region(consumer_region)?;
        self.foreign_mappings
            .try_push(
                ForeignMappingRecord {
                    object_id,
                    consumer_region,
                    reserved_teardown_cpu: 0,
                    retired: false,
                },
                budget,
            )
            .map_err(|_| FinalizerError::OutOfMemory)
    }

    pub fn cancel_region(
        &mut self,
        region: RegionId,
        kind: CancelKind,
    ) -> Result<(), FinalizerError> {
        let r = self
            .regions
            .get_mut(region)
            .ok_or(FinalizerError::InvalidRegion)?;
        if r.phase == RegionPhase::Closed {
            return Err(FinalizerError::RegionNotOpen);
        }
        r.cancel_kind = Some(r.cancel_kind.map_or(kind, |prev| prev.strengthen(kind)));
        if r.phase == RegionPhase::Open {
            r.phase = RegionPhase::Draining;
        }
        Ok(())
    }

    /// Complete an unrelated client's guest activation cleanly (proving zero collateral impact!).
    pub fn complete_client_guest(&mut self, guest_id: u64) -> Result<(), FinalizerError> {
        let g = self
            .guests
            .as_slice()
            .iter()
            .position(|g| g.guest_id == guest_id && g.disposition == ActorDisposition::Running)
            .ok_or(FinalizerError::InvalidGuest)?;
        let caller_reg = self.guests.as_slice()[g].caller_region;
        if self.region(caller_reg)?.phase != RegionPhase::Open {
            return Err(FinalizerError::RegionNotOpen);
        }
        let dom = self.guests.as_slice()[g].server_domain;
        if self.fenced_shared_domains.as_slice().contains(&dom) {
            return Err(FinalizerError::InvariantViolation(
                "domain was fenced due to unisolated shared heap",
            ));
        }
        if let Some(gm) = self.guests.get_mut(g) {
            gm.disposition = ActorDisposition::CompletedCleanly;
        }
        self.completed_unrelated_clients += 1;
        Ok(())
    }

    pub fn guest_disposition(&self, guest_id: u64) -> Result<ActorDisposition, FinalizerError> {
        self.guests
            .as_slice()
            .iter()
            .find(|g| g.guest_id == guest_id)
            .map(|g| g.disposition)
            .ok_or(FinalizerError::InvalidGuest)
    }

    /// `fos-24zq` + `FOS-INV-08`: Atomically validate and drive bounded forced finalization of a
    /// cancelled region with non-cooperative members and guests (including nested adoption chains
    /// and zero user grace!), retiring all funded foreign mappings and verifying EVERY actor reaches
    /// its preemption point within `PREEMPTION_POINT_BOUND` BEFORE mutating state!
    pub fn drive_forced_finalization(
        &mut self,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<ForcedCloseReport, FinalizerError> {
        let protected_avail = {
            let r = self.region(region)?;
            if r.phase != RegionPhase::Draining {
                return Err(FinalizerError::RegionNotCancelled);
            }
            r.protected_teardown_cpu
        };

        // Phase 1 (Validation + planning — ZERO mutations until every check & allocation succeeds!):
        let mut max_steps = 0u32;
        for m in self.members.as_slice() {
            if m.region != region || m.disposition != ActorDisposition::Running {
                continue;
            }
            if m.steps_until_preemption > PREEMPTION_POINT_BOUND {
                return Err(FinalizerError::PreemptionBoundExceeded {
                    steps_without_yield: m.steps_until_preemption,
                    bound: PREEMPTION_POINT_BOUND,
                });
            }
            if m.steps_until_preemption > max_steps {
                max_steps = m.steps_until_preemption;
            }
        }

        // Collect all affected guest indices: direct guests of `region` + transitive nested adoptions!
        let mut target_guests: FallibleVec<usize> = FallibleVec::new();
        let mut target_guest_ids: FallibleVec<u64> = FallibleVec::new();
        for (i, g) in self.guests.as_slice().iter().enumerate() {
            if g.caller_region == region && g.disposition == ActorDisposition::Running {
                target_guests
                    .try_push(i, budget)
                    .map_err(|_| FinalizerError::OutOfMemory)?;
                target_guest_ids
                    .try_push(g.guest_id, budget)
                    .map_err(|_| FinalizerError::OutOfMemory)?;
            }
        }
        loop {
            let mut added = false;
            for (i, g) in self.guests.as_slice().iter().enumerate() {
                if g.disposition != ActorDisposition::Running
                    || target_guests.as_slice().contains(&i)
                {
                    continue;
                }
                if let GuestPhase::NestedAdoption { parent_guest_id } = g.phase
                    && target_guest_ids.as_slice().contains(&parent_guest_id)
                {
                    target_guests
                        .try_push(i, budget)
                        .map_err(|_| FinalizerError::OutOfMemory)?;
                    target_guest_ids
                        .try_push(g.guest_id, budget)
                        .map_err(|_| FinalizerError::OutOfMemory)?;
                    added = true;
                }
            }
            if !added {
                break;
            }
        }

        let mut new_fenced_domains: FallibleVec<u64> = FallibleVec::new();
        let mut server_faulted = false;
        for &gi in target_guests.as_slice() {
            let g = self.guests.as_slice()[gi];
            if g.steps_until_preemption > PREEMPTION_POINT_BOUND {
                return Err(FinalizerError::PreemptionBoundExceeded {
                    steps_without_yield: g.steps_until_preemption,
                    bound: PREEMPTION_POINT_BOUND,
                });
            }
            if g.steps_until_preemption > max_steps {
                max_steps = g.steps_until_preemption;
            }
            let unsafe_shared = !g.isolated
                && (g.holds_private_lock
                    || matches!(
                        g.phase,
                        GuestPhase::HoldingLock | GuestPhase::DuringMutation
                    ));
            if unsafe_shared {
                server_faulted = true;
                if !self
                    .fenced_shared_domains
                    .as_slice()
                    .contains(&g.server_domain)
                    && !new_fenced_domains.as_slice().contains(&g.server_domain)
                {
                    new_fenced_domains
                        .try_push(g.server_domain, budget)
                        .map_err(|_| FinalizerError::OutOfMemory)?;
                }
            }
        }

        // Validate foreign mappings teardown reserves up front!
        let mut total_teardown_need = 0u64;
        for fm in self.foreign_mappings.as_slice() {
            if fm.consumer_region != region || fm.retired {
                continue;
            }
            if fm.reserved_teardown_cpu < TEARDOWN_RESERVE_PER_MAPPING {
                return Err(FinalizerError::InvariantViolation(
                    "missing foreign teardown reservation during finalization",
                ));
            }
            total_teardown_need = total_teardown_need
                .checked_add(fm.reserved_teardown_cpu)
                .ok_or(FinalizerError::InvariantViolation("teardown sum overflow"))?;
        }
        if total_teardown_need > protected_avail {
            return Err(FinalizerError::InvariantViolation(
                "protected teardown balance underflow",
            ));
        }

        // Pre-commit any new fenced domains fallibly BEFORE mutating actors or region phase!
        self.fenced_shared_domains
            .try_extend_from_slice(new_fenced_domains.as_slice(), budget)
            .map_err(|_| FinalizerError::OutOfMemory)?;

        // Phase 2 (Infallible atomic commit of forced finalization!):
        if let Some(r) = self.regions.get_mut(region) {
            r.phase = RegionPhase::Finalizing;
        }

        let mut members_terminated = 0u32;
        for i in 0..self.members.len() {
            let m = self.members.as_slice()[i];
            if m.region != region || m.disposition != ActorDisposition::Running {
                continue;
            }
            if let Some(mm) = self.members.get_mut(i) {
                mm.ipi_sent = true;
                mm.disposition = ActorDisposition::TerminatedAtPreemption;
            }
            members_terminated += 1;
        }

        let mut guests_detached = 0u32;
        for &gi in target_guests.as_slice() {
            if let Some(gm) = self.guests.get_mut(gi) {
                gm.disposition = ActorDisposition::DetachedCancelledTombstone {
                    server_grace_cpu: gm.server_reserved_grace,
                };
                guests_detached += 1;
            }
        }

        let mut mappings_retired = 0u32;
        for i in 0..self.foreign_mappings.len() {
            let fm = self.foreign_mappings.as_slice()[i];
            if fm.consumer_region != region || fm.retired {
                continue;
            }
            if let Some(fmm) = self.foreign_mappings.get_mut(i) {
                fmm.retired = true;
            }
            mappings_retired += 1;
        }

        if let Some(r) = self.regions.get_mut(region) {
            r.protected_teardown_cpu -= total_teardown_need;
            r.teardown_spent_cpu += total_teardown_need;
            let kind = r.cancel_kind.unwrap_or(CancelKind::User);
            r.phase = RegionPhase::Closed;
            r.outcome = Some(RegionOutcome::Cancelled(kind));
            r.close_steps_taken = max_steps;
        }

        Ok(ForcedCloseReport {
            region,
            steps_taken: max_steps,
            members_terminated,
            guests_detached,
            foreign_mappings_retired: mappings_retired,
            server_faulted,
        })
    }

    /// Independent `FOS-INV-08` (bounded close, zero guests/members on `Closed` regions) +
    /// foreign teardown reserve oracle (`fos-qp8s`)!
    pub fn verify_invariants(&self) -> Result<(), FinalizerError> {
        for r in self.regions.as_slice() {
            let live_mappings_reserved: u64 = self
                .foreign_mappings
                .as_slice()
                .iter()
                .filter(|fm| fm.consumer_region == r.id && !fm.retired)
                .map(|fm| fm.reserved_teardown_cpu)
                .sum();
            let live_mapping_count = self
                .foreign_mappings
                .as_slice()
                .iter()
                .filter(|fm| fm.consumer_region == r.id && !fm.retired)
                .count() as u64;
            if live_mappings_reserved < live_mapping_count * TEARDOWN_RESERVE_PER_MAPPING {
                return Err(FinalizerError::InvariantViolation(
                    "missing foreign teardown reservation",
                ));
            }
            if r.protected_teardown_cpu != live_mappings_reserved {
                return Err(FinalizerError::InvariantViolation(
                    "region protected_teardown_cpu diverged from live foreign mappings",
                ));
            }
            if r.phase == RegionPhase::Closed {
                if r.close_steps_taken > PREEMPTION_POINT_BOUND {
                    return Err(FinalizerError::InvariantViolation(
                        "closed region exceeded preemption point bound (FOS-INV-08)",
                    ));
                }
                let live_members = self
                    .members
                    .as_slice()
                    .iter()
                    .filter(|m| m.region == r.id && m.disposition == ActorDisposition::Running)
                    .count();
                let live_guests = self
                    .guests
                    .as_slice()
                    .iter()
                    .filter(|g| {
                        g.caller_region == r.id && g.disposition == ActorDisposition::Running
                    })
                    .count();
                if live_members != 0 || live_guests != 0 || live_mapping_count != 0 {
                    return Err(FinalizerError::InvariantViolation(
                        "Closed region still owns live member, guest, or foreign mapping (FOS-INV-08)",
                    ));
                }
            }
        }
        Ok(())
    }
}
