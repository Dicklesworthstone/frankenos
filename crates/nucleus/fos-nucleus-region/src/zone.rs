//! `SEC.02 G1` (`fos-b9wwz`: `fos-gu1g`, `fos-4gf0`, `fos-rbpb`):
//! Zone object, versioned zone descriptors, templates, strict parent-to-child
//! capability/budget/clearance monotonicity, session pair (`harness` vs `exec`)
//! isolation, Witness descriptor audit chain, and quiescent sibling-preserving
//! zone closure (`§22.2`, `§22.3`, `§22.4`, `FOS-INV-10`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::Budget;
use crate::cx::LabelSet;
use crate::gateway::Personality;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{RegionId, RegionPhase, Rights};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ZoneId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneError {
    OutOfMemory,
    InvalidZone,
    ZoneNotOpen,
    MissingZoneCreateRight,
    CapabilityExceedsParent,
    ClearanceExceedsParent,
    InitialLabelInvalid,
    BudgetExceedsParent,
    PriorityCeilingInvalid,
    DeadlineExceedsParent,
    LiveChildZonesRemain,
    PendingObligationsRemain,
    SessionSplitViolated,
    MediationLevelInvalid,
    InvariantViolation(&'static str),
}

/// Session-pair role (`§22.4`): enforces strict split between `Harness` and disposable `Exec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneRole {
    System,
    Operator,
    Developer,
    AgentHarness,
    AgentExec,
    Helper,
    Connector,
    MicroVm,
}

/// Typed capability grant inside a `ZoneDescriptor`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneCapGrant {
    pub object_id: u64,
    pub rights: Rights,
    pub path_hash: u64,
    pub standing_grant: bool,
}

/// Witness hash-chained record emitted on every zone creation, descriptor update, or close (`§22.4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessDescriptorEvent {
    pub seq: u64,
    pub prev_hash: u64,
    pub event_hash: u64,
    pub zone_id: ZoneId,
    pub parent_zone: Option<ZoneId>,
    pub policy_epoch: u64,
    pub event_kind: ZoneEventKind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ZoneEventKind {
    Created = 1,
    DescriptorUpdated = 2,
    Closed = 3,
}

/// Specification to create a child zone under an open parent zone (`fos-gu1g`, `fos-4gf0`).
#[derive(Clone, Debug)]
pub struct ChildZoneSpec<'a> {
    pub name_hash: u64,
    pub template_hash: u64,
    pub owner_principal: u64,
    pub personality: Personality,
    pub role: ZoneRole,
    pub depot_image_digest: u64,
    pub capabilities: &'a [ZoneCapGrant],
    pub budget: Budget,
    pub clearance: LabelSet,
    pub initial_label: LabelSet,
    pub allow_zone_create: bool,
    pub mediation_level: u8,
}

/// Live or closed zone descriptor (`§22.4`).
#[derive(Debug)]
pub struct ZoneDescriptor {
    pub id: ZoneId,
    pub name_hash: u64,
    pub template_hash: u64,
    pub parent: Option<ZoneId>,
    pub root_region: RegionId,
    pub owner_principal: u64,
    pub personality: Personality,
    pub role: ZoneRole,
    pub depot_image_digest: u64,
    pub phase: RegionPhase,
    pub allow_zone_create: bool,
    pub policy_epoch: u64,
    pub mediation_level: u8,
    pub capabilities: FallibleVec<ZoneCapGrant>,
    pub granted_budget: Budget,
    pub free_cost: u64,
    pub spent_cost: u64,
    pub free_cpu: u64,
    pub spent_cpu: u64,
    pub free_mem_guarantee: u64,
    pub pending_obligations: u32,
    pub clearance: LabelSet,
    pub initial_label: LabelSet,
}

impl ZoneDescriptor {
    fn covers_capability(&self, req: &ZoneCapGrant) -> bool {
        Self::slice_covers_capability(self.capabilities.as_slice(), req)
    }

    fn slice_covers_capability(grants: &[ZoneCapGrant], req: &ZoneCapGrant) -> bool {
        grants.iter().any(|p| {
            p.object_id == req.object_id
                && p.path_hash == req.path_hash
                && req.rights.is_subset_of(p.rights)
                && (!req.standing_grant || p.standing_grant)
        })
    }
}

/// Deterministic FNV-1a-style 64-bit hash mixer for Witness descriptor chaining (zero external deps).
fn chain_hash(prev: u64, seq: u64, zone_id: usize, epoch: u64, kind: u64) -> u64 {
    let mut h = prev ^ 0xcbf2_9ce4_8422_2325_u64;
    for v in [seq, zone_id as u64, epoch, kind] {
        h ^= v;
        h = h.wrapping_mul(0x0000_0100_0000_01b3_u64);
    }
    h
}

/// `SEC.02 G1` Zone Hierarchy, Capability-Monotonicity, Budget Carving & Witness Chain Manager.
pub struct ZoneManager {
    next_region_id: RegionId,
    zones: FallibleVec<ZoneDescriptor>,
    witness_log: FallibleVec<WitnessDescriptorEvent>,
    witness_head_hash: u64,
}

impl ZoneManager {
    pub fn try_new_root(
        root_region: RegionId,
        owner_principal: u64,
        capabilities: &[ZoneCapGrant],
        budget_grant: Budget,
        clearance: LabelSet,
        initial_label: LabelSet,
        alloc: &mut AllocBudget,
    ) -> Result<Self, ZoneError> {
        if !clearance.dominates(initial_label) {
            return Err(ZoneError::InitialLabelInvalid);
        }
        if budget_grant.memory_guarantee > budget_grant.memory_limit {
            return Err(ZoneError::BudgetExceedsParent);
        }
        let mut caps = FallibleVec::try_with_capacity(capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        let mut zones = FallibleVec::new();
        zones
            .try_push(
                ZoneDescriptor {
                    id: ZoneId(0),
                    name_hash: 0x5957_0000, // "system"
                    template_hash: 0x5957_7001,
                    parent: None,
                    root_region,
                    owner_principal,
                    personality: Personality::Native,
                    role: ZoneRole::System,
                    depot_image_digest: 0x0001_0001,
                    phase: RegionPhase::Open,
                    allow_zone_create: true,
                    policy_epoch: 1,
                    mediation_level: 1,
                    capabilities: caps,
                    granted_budget: budget_grant,
                    free_cost: budget_grant.cost,
                    spent_cost: 0,
                    free_cpu: budget_grant.cpu,
                    spent_cpu: 0,
                    free_mem_guarantee: budget_grant.memory_guarantee,
                    pending_obligations: 0,
                    clearance,
                    initial_label,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        let next_region_id = root_region.checked_add(1).ok_or(ZoneError::InvalidZone)?;
        let mut mgr = Self {
            next_region_id,
            zones,
            witness_log: FallibleVec::new(),
            witness_head_hash: 0x5EC0_2000_0000_0001,
        };
        mgr.record_witness(ZoneId(0), None, 1, ZoneEventKind::Created, alloc)?;
        Ok(mgr)
    }

    pub fn zone(&self, id: ZoneId) -> Result<&ZoneDescriptor, ZoneError> {
        self.zones
            .as_slice()
            .get(id.0)
            .ok_or(ZoneError::InvalidZone)
    }

    pub fn zone_count(&self) -> usize {
        self.zones.len()
    }

    pub fn witness_log(&self) -> &[WitnessDescriptorEvent] {
        self.witness_log.as_slice()
    }

    fn record_witness(
        &mut self,
        zone_id: ZoneId,
        parent_zone: Option<ZoneId>,
        policy_epoch: u64,
        event_kind: ZoneEventKind,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let seq = (self.witness_log.len() as u64) + 1;
        let prev_hash = self.witness_head_hash;
        let event_hash = chain_hash(prev_hash, seq, zone_id.0, policy_epoch, event_kind as u64);
        self.witness_log
            .try_push(
                WitnessDescriptorEvent {
                    seq,
                    prev_hash,
                    event_hash,
                    zone_id,
                    parent_zone,
                    policy_epoch,
                    event_kind,
                },
                alloc,
            )
            .map_err(|_| ZoneError::OutOfMemory)?;
        self.witness_head_hash = event_hash;
        Ok(())
    }

    /// `fos-gu1g` & `fos-4gf0`: Create an attenuated child zone under `parent_id`.
    /// Validates ALL capability subsets, clearance ceiling, initial label floor, budget bounds,
    /// priority ceiling, deadline, and session-pair `exec` restrictions BEFORE mutating parent
    /// balances or publishing a zone/Witness record!
    pub fn create_child_zone(
        &mut self,
        parent_id: ZoneId,
        spec: &ChildZoneSpec<'_>,
        alloc: &mut AllocBudget,
    ) -> Result<ZoneId, ZoneError> {
        let (parent_epoch, parent_free_cost, parent_free_cpu, parent_free_mem) = {
            let p = self.zone(parent_id)?;
            if p.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if !p.allow_zone_create {
                return Err(ZoneError::MissingZoneCreateRight);
            }
            // §22.4 Session pair rule: `AgentExec` MUST NOT carry standing grants!
            if spec.role == ZoneRole::AgentExec
                && spec.capabilities.iter().any(|c| c.standing_grant)
            {
                return Err(ZoneError::SessionSplitViolated);
            }
            // 1. Capability monotonicity: EVERY requested capability MUST be a subset of parent's!
            for req in spec.capabilities {
                if !p.covers_capability(req) {
                    return Err(ZoneError::CapabilityExceedsParent);
                }
            }
            // 2. Clearance ceiling: child clearance MUST NOT exceed parent's clearance!
            if !p.clearance.dominates(spec.clearance) {
                return Err(ZoneError::ClearanceExceedsParent);
            }
            // 3. Initial label: child starts >= parent initial_label and <= child clearance!
            if !spec.initial_label.dominates(p.initial_label)
                || !spec.clearance.dominates(spec.initial_label)
            {
                return Err(ZoneError::InitialLabelInvalid);
            }
            // 4. Budget monotonicity: carved cost, cpu, mem_guarantee fit in parent's free balances;
            //    memory_limit <= parent.memory_limit; priority_ceiling >= parent; deadline <= parent!
            if spec.budget.memory_guarantee > spec.budget.memory_limit
                || spec.budget.memory_limit > p.granted_budget.memory_limit
                || spec.budget.cost > p.free_cost
                || spec.budget.cpu > p.free_cpu
                || spec.budget.memory_guarantee > p.free_mem_guarantee
            {
                return Err(ZoneError::BudgetExceedsParent);
            }
            if spec.budget.priority_ceiling < p.granted_budget.priority_ceiling {
                return Err(ZoneError::PriorityCeilingInvalid);
            }
            if spec.budget.deadline > p.granted_budget.deadline {
                return Err(ZoneError::DeadlineExceedsParent);
            }
            // 5. Mediation level: valid levels 1..=4, child cannot claim stronger (lower) posture than parent.
            if spec.mediation_level == 0
                || spec.mediation_level > 4
                || spec.mediation_level < p.mediation_level
            {
                return Err(ZoneError::MediationLevelInvalid);
            }
            (
                p.policy_epoch,
                p.free_cost,
                p.free_cpu,
                p.free_mem_guarantee,
            )
        };

        let next_region_id = self
            .next_region_id
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;

        // Pre-allocate child capability vector fallibly before mutating parent!
        let mut caps = FallibleVec::try_with_capacity(spec.capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in spec.capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }

        let child_id = ZoneId(self.zones.len());
        let child_region = self.next_region_id;
        let desc = ZoneDescriptor {
            id: child_id,
            name_hash: spec.name_hash,
            template_hash: spec.template_hash,
            parent: Some(parent_id),
            root_region: child_region,
            owner_principal: spec.owner_principal,
            personality: spec.personality,
            role: spec.role,
            depot_image_digest: spec.depot_image_digest,
            phase: RegionPhase::Open,
            allow_zone_create: spec.allow_zone_create,
            policy_epoch: parent_epoch,
            mediation_level: spec.mediation_level,
            capabilities: caps,
            granted_budget: spec.budget,
            free_cost: spec.budget.cost,
            spent_cost: 0,
            free_cpu: spec.budget.cpu,
            spent_cpu: 0,
            free_mem_guarantee: spec.budget.memory_guarantee,
            pending_obligations: 0,
            clearance: spec.clearance,
            initial_label: spec.initial_label,
        };
        self.zones
            .try_push(desc, alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        // Record Witness event; rollback zone push on OOM so parent balance stays untouched!
        if self
            .record_witness(
                child_id,
                Some(parent_id),
                parent_epoch,
                ZoneEventKind::Created,
                alloc,
            )
            .is_err()
        {
            let _ = self.zones.pop();
            return Err(ZoneError::OutOfMemory);
        }

        // Atomic carve from parent balances (guaranteed in-bounds by Phase 1)!
        if let Some(p) = self.zones.get_mut(parent_id.0) {
            p.free_cost = parent_free_cost - spec.budget.cost;
            p.free_cpu = parent_free_cpu - spec.budget.cpu;
            p.free_mem_guarantee = parent_free_mem - spec.budget.memory_guarantee;
        }
        self.next_region_id = next_region_id;
        Ok(child_id)
    }

    pub fn spend_zone_budget(&mut self, id: ZoneId, cost: u64, cpu: u64) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        if z.free_cost < cost || z.free_cpu < cpu {
            return Err(ZoneError::BudgetExceedsParent);
        }
        let next_spent_cost = z
            .spent_cost
            .checked_add(cost)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        let next_spent_cpu = z
            .spent_cpu
            .checked_add(cpu)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        z.free_cost -= cost;
        z.spent_cost = next_spent_cost;
        z.free_cpu -= cpu;
        z.spent_cpu = next_spent_cpu;
        Ok(())
    }

    pub fn open_obligation(&mut self, id: ZoneId) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        z.pending_obligations = z
            .pending_obligations
            .checked_add(1)
            .ok_or(ZoneError::BudgetExceedsParent)?;
        Ok(())
    }

    pub fn settle_obligation(&mut self, id: ZoneId) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        if z.phase != RegionPhase::Open {
            return Err(ZoneError::ZoneNotOpen);
        }
        if z.pending_obligations == 0 {
            return Err(ZoneError::PendingObligationsRemain);
        }
        z.pending_obligations -= 1;
        Ok(())
    }

    /// Monotonically attenuate a live zone's capability descriptor and record the change in Witness (`§22.4`).
    /// Refuses any widening beyond the zone's existing capabilities, any standing grant on `AgentExec`,
    /// or any removal that would leave an open child zone holding authority its parent no longer covers.
    pub fn attenuate_zone_capabilities(
        &mut self,
        id: ZoneId,
        new_capabilities: &[ZoneCapGrant],
        new_epoch: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let parent = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if new_epoch <= z.policy_epoch {
                return Err(ZoneError::InvariantViolation("policy epoch must advance"));
            }
            if z.role == ZoneRole::AgentExec && new_capabilities.iter().any(|c| c.standing_grant) {
                return Err(ZoneError::SessionSplitViolated);
            }
            for req in new_capabilities {
                if !z.covers_capability(req) {
                    return Err(ZoneError::CapabilityExceedsParent);
                }
            }
            // Do not revoke a parent capability while an open child descriptor still relies on it.
            for child in self.zones.as_slice() {
                if child.parent == Some(id) && child.phase != RegionPhase::Closed {
                    for ccap in child.capabilities.as_slice() {
                        if !ZoneDescriptor::slice_covers_capability(new_capabilities, ccap) {
                            return Err(ZoneError::LiveChildZonesRemain);
                        }
                    }
                }
            }
            z.parent
        };

        let mut caps = FallibleVec::try_with_capacity(new_capabilities.len(), alloc)
            .map_err(|_| ZoneError::OutOfMemory)?;
        for c in new_capabilities {
            caps.try_push(*c, alloc)
                .map_err(|_| ZoneError::OutOfMemory)?;
        }
        self.record_witness(
            id,
            parent,
            new_epoch,
            ZoneEventKind::DescriptorUpdated,
            alloc,
        )?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.capabilities = caps;
            z.policy_epoch = new_epoch;
        }
        Ok(())
    }

    /// Update a zone's policy epoch and emit a mandatory Witness descriptor-change record (`§22.4`).
    pub fn bump_policy_epoch(
        &mut self,
        id: ZoneId,
        new_epoch: u64,
        alloc: &mut AllocBudget,
    ) -> Result<(), ZoneError> {
        let (parent, old_epoch) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            (z.parent, z.policy_epoch)
        };
        if new_epoch <= old_epoch {
            return Err(ZoneError::InvariantViolation("policy epoch must advance"));
        }
        self.record_witness(
            id,
            parent,
            new_epoch,
            ZoneEventKind::DescriptorUpdated,
            alloc,
        )?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.policy_epoch = new_epoch;
        }
        Ok(())
    }

    /// `fos-4gf0`: Close a quiescent zone, refunding unspent carved budget cleanly to its parent
    /// and charging its spent totals to parent while leaving ALL sibling zones 100% untouched!
    pub fn close_zone(&mut self, id: ZoneId, alloc: &mut AllocBudget) -> Result<(), ZoneError> {
        let (parent_id, epoch, ret_cost, spent_cost, ret_cpu, spent_cpu, ret_mem) = {
            let z = self.zone(id)?;
            if z.phase != RegionPhase::Open {
                return Err(ZoneError::ZoneNotOpen);
            }
            if z.pending_obligations != 0 {
                return Err(ZoneError::PendingObligationsRemain);
            }
            if self
                .zones
                .as_slice()
                .iter()
                .any(|c| c.parent == Some(id) && c.phase != RegionPhase::Closed)
            {
                return Err(ZoneError::LiveChildZonesRemain);
            }
            (
                z.parent,
                z.policy_epoch,
                z.free_cost,
                z.spent_cost,
                z.free_cpu,
                z.spent_cpu,
                z.free_mem_guarantee,
            )
        };

        let parent_updates = if let Some(pid) = parent_id {
            let p = self.zone(pid)?;
            Some((
                pid,
                p.free_cost
                    .checked_add(ret_cost)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.spent_cost
                    .checked_add(spent_cost)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.free_cpu
                    .checked_add(ret_cpu)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.spent_cpu
                    .checked_add(spent_cpu)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
                p.free_mem_guarantee
                    .checked_add(ret_mem)
                    .ok_or(ZoneError::BudgetExceedsParent)?,
            ))
        } else {
            None
        };

        self.record_witness(id, parent_id, epoch, ZoneEventKind::Closed, alloc)?;
        if let Some(z) = self.zones.get_mut(id.0) {
            z.phase = RegionPhase::Closed;
            z.free_cost = 0;
            z.free_cpu = 0;
            z.free_mem_guarantee = 0;
        }
        if let Some((pid, fc, sc, fcpu, scpu, fm)) = parent_updates
            && let Some(p) = self.zones.get_mut(pid.0)
        {
            p.free_cost = fc;
            p.spent_cost = sc;
            p.free_cpu = fcpu;
            p.spent_cpu = scpu;
            p.free_mem_guarantee = fm;
        }
        Ok(())
    }

    /// Seeded fault control (`fos-rbpb`): deliberately corrupt a child's clearance to verify the
    /// independent capability-monotonicity oracle catches it!
    pub fn corrupt_child_clearance_for_test(
        &mut self,
        id: ZoneId,
        bad_clearance: LabelSet,
    ) -> Result<(), ZoneError> {
        let z = self.zones.get_mut(id.0).ok_or(ZoneError::InvalidZone)?;
        z.clearance = bad_clearance;
        Ok(())
    }

    /// Independent capability-monotonicity, quiescence, budget-conservation, and Witness hash-chain
    /// oracle (`fos-b9wwz`)!
    pub fn verify_invariants(&self) -> Result<(), ZoneError> {
        // 1. Verify Witness hash chain integrity!
        let mut expected_prev = 0x5EC0_2000_0000_0001_u64;
        for (idx, ev) in self.witness_log.as_slice().iter().enumerate() {
            let seq = (idx as u64) + 1;
            if ev.seq != seq || ev.prev_hash != expected_prev {
                return Err(ZoneError::InvariantViolation("witness log chain broken"));
            }
            let h = chain_hash(
                ev.prev_hash,
                ev.seq,
                ev.zone_id.0,
                ev.policy_epoch,
                ev.event_kind as u64,
            );
            if ev.event_hash != h {
                return Err(ZoneError::InvariantViolation("witness event hash mismatch"));
            }
            expected_prev = h;
        }
        if expected_prev != self.witness_head_hash {
            return Err(ZoneError::InvariantViolation("witness head hash mismatch"));
        }

        // 2. Verify monotonicity, session split, quiescence, and exact tree-wide cost/cpu/memory conservation!
        for z in self.zones.as_slice() {
            if z.granted_budget.memory_guarantee > z.granted_budget.memory_limit {
                return Err(ZoneError::InvariantViolation(
                    "zone memory_guarantee exceeds memory_limit",
                ));
            }
            if z.mediation_level == 0 || z.mediation_level > 4 {
                return Err(ZoneError::InvariantViolation(
                    "zone mediation_level invalid",
                ));
            }
            if z.role == ZoneRole::AgentExec
                && z.capabilities.as_slice().iter().any(|c| c.standing_grant)
            {
                return Err(ZoneError::InvariantViolation(
                    "AgentExec zone holds standing grant",
                ));
            }
            if let Some(pid) = z.parent {
                let p = self.zone(pid)?;
                if !p.clearance.dominates(z.clearance) {
                    return Err(ZoneError::InvariantViolation(
                        "child clearance exceeds parent ceiling",
                    ));
                }
                if !z.initial_label.dominates(p.initial_label)
                    || !z.clearance.dominates(z.initial_label)
                {
                    return Err(ZoneError::InvariantViolation("child initial_label invalid"));
                }
                if z.granted_budget.memory_limit > p.granted_budget.memory_limit
                    || z.granted_budget.priority_ceiling < p.granted_budget.priority_ceiling
                    || z.granted_budget.deadline > p.granted_budget.deadline
                    || z.mediation_level < p.mediation_level
                {
                    return Err(ZoneError::InvariantViolation(
                        "child budget or mediation exceeds parent bounds",
                    ));
                }
                for c in z.capabilities.as_slice() {
                    if !p.covers_capability(c) {
                        return Err(ZoneError::InvariantViolation(
                            "child capability exceeds parent descriptor",
                        ));
                    }
                }
            }
            if z.phase == RegionPhase::Closed {
                if z.pending_obligations != 0
                    || z.free_cost != 0
                    || z.free_cpu != 0
                    || z.free_mem_guarantee != 0
                {
                    return Err(ZoneError::InvariantViolation(
                        "closed zone retained obligations or unreturned budget",
                    ));
                }
                if self
                    .zones
                    .as_slice()
                    .iter()
                    .any(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                {
                    return Err(ZoneError::InvariantViolation(
                        "closed zone still has live child zone",
                    ));
                }
            }
            // Exact conservation at every live zone:
            // granted_budget == free + spent + sum(live children's granted_budget)
            if z.phase == RegionPhase::Open {
                let live_child_cost = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| acc.checked_add(c.granted_budget.cost))
                    .ok_or(ZoneError::InvariantViolation("zone cost sum overflow"))?;
                let live_child_cpu = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| acc.checked_add(c.granted_budget.cpu))
                    .ok_or(ZoneError::InvariantViolation("zone cpu sum overflow"))?;
                let live_child_mem = self
                    .zones
                    .as_slice()
                    .iter()
                    .filter(|c| c.parent == Some(z.id) && c.phase != RegionPhase::Closed)
                    .try_fold(0_u64, |acc, c| {
                        acc.checked_add(c.granted_budget.memory_guarantee)
                    })
                    .ok_or(ZoneError::InvariantViolation("zone mem sum overflow"))?;
                let total_cost = z
                    .free_cost
                    .checked_add(z.spent_cost)
                    .and_then(|v| v.checked_add(live_child_cost))
                    .ok_or(ZoneError::InvariantViolation(
                        "zone cost conservation overflow",
                    ))?;
                let total_cpu = z
                    .free_cpu
                    .checked_add(z.spent_cpu)
                    .and_then(|v| v.checked_add(live_child_cpu))
                    .ok_or(ZoneError::InvariantViolation(
                        "zone cpu conservation overflow",
                    ))?;
                let total_mem = z.free_mem_guarantee.checked_add(live_child_mem).ok_or(
                    ZoneError::InvariantViolation("zone mem conservation overflow"),
                )?;
                if total_cost != z.granted_budget.cost {
                    return Err(ZoneError::InvariantViolation(
                        "zone cost budget conservation violated",
                    ));
                }
                if total_cpu != z.granted_budget.cpu {
                    return Err(ZoneError::InvariantViolation(
                        "zone cpu budget conservation violated",
                    ));
                }
                if total_mem != z.granted_budget.memory_guarantee {
                    return Err(ZoneError::InvariantViolation(
                        "zone memory_guarantee conservation violated",
                    ));
                }
            }
        }
        Ok(())
    }
}
