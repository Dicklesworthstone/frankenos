//! `RTM.07 G1` (`fos-i83f3`: `fos-k82z`, `fos-psn9`, `fos-5jsv`):
//! Sealed `init` Service Supervision Tree, Startup Graph Cycle Refusal,
//! Non-Overlapping Crash-Only Restart (`FOS-INV-04`), Seeded Back-Off (`FOS-INV-09`),
//! Non-Borrowable Audit Reserve (§7.10), and Bounded G1 Volatile Serial Audit Sink (§17.3).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::bootfs::{
    BLAKE3_OUT_LEN, BOOTFS_PAGE_SIZE, BootfsArchive, BootfsError, MODE_EXEC, blake3_hash,
};
use crate::cx::LabelSet;
use crate::elf_loader::{
    ElfError, InitialUserStack, LoaderResourceLedger, PF_W, ProgramStart, StagedElfImage,
    TargetIsa, build_initial_stack, load_static_elf64, release_staged_elf,
};
use crate::gateway::{Personality, encode_handle};
use crate::process::{
    GrantId, MAPPING_BYTES, ProcessError, ProcessId, ProcessManager, ProcessMapping,
    SpawnHandleEntry, SpawnParent, SpawnSpec,
};
use crate::{
    Budget, ROOT_REGION, RegionClosedEvent, RegionError, RegionOp, RegionOutcome, RegionReply,
    RegionRuntime,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{
    HandleValue, ObjectError, RegionId, RegionPhase, Rights, TableId, TransferSpec,
};

pub const MAX_DEPS_PER_SERVICE: usize = 4;
pub const SERIAL_AUDIT_RING_CAP: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitError {
    OutOfMemory,
    InvalidManifest,
    DuplicateServiceId,
    UnknownDependency { service_id: u64, dep_id: u64 },
    DependencyCycleDetected,
    AmbientAuthorityEscalation { service_id: u64 },
    DependenciesNotReady { service_id: u64 },
    ServiceNotFound,
    InvalidStateTransition,
    PredecessorRegionNotClosed { service_id: u64, old_region_id: u64 },
    BackoffNotElapsed { earliest_tick: u64 },
    OrdinaryAuditFull,
    AuditReserveExhausted,
    RestartIntensityExceeded { service_id: u64 },
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RestartPolicy {
    Permanent = 0,
    Transient = 1,
    Temporary = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SupervisionStrategy {
    OneForOne = 0,
    OneForAll = 1,
    RestForOne = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ServiceLifecycle {
    Stopped = 0,
    Starting = 1,
    Ready = 2,
    Draining = 3,
    Closed = 4,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum SupervisorMode {
    Normal = 0,
    AuditDegradedRecovery = 1,
    RecoveryMode = 2,
    ShuttingDown = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditPool {
    Ordinary = 0,
    InitReserve = 1,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AuditEventKind {
    OrdinaryServiceEvent = 0,
    ServiceStart = 1,
    ServiceReady = 2,
    ServiceFault = 3,
    RegionClosed = 4,
    CapabilityGrantRederived = 5,
    ServiceRestartExec = 6,
    AuditDegradedEntered = 7,
    RecoveryModeEntered = 8,
    ServiceShutdown = 9,
}

/// Signed service manifest (`§17.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceManifest {
    pub service_id: u64,
    pub artifact_digest: [u8; 32],
    pub capability_rights_mask: u64,
    pub requires: [u64; MAX_DEPS_PER_SERVICE],
    pub requires_len: usize,
    pub after: [u64; MAX_DEPS_PER_SERVICE],
    pub after_len: usize,
    pub restart_policy: RestartPolicy,
    pub strategy: SupervisionStrategy,
    pub max_restarts: u32,
    pub window_ticks: u64,
    pub backoff_base_ticks: u64,
    pub backoff_max_ticks: u64,
    pub readiness_deadline_ticks: u64,
    pub shutdown_budget_ticks: u64,
    pub critical: bool,
    pub pinned_boot_chain: bool,
}

impl ServiceManifest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        service_id: u64,
        artifact_tag: &[u8],
        capability_rights_mask: u64,
        requires: &[u64],
        after: &[u64],
        restart_policy: RestartPolicy,
        max_restarts: u32,
        window_ticks: u64,
        backoff_base_ticks: u64,
        backoff_max_ticks: u64,
        critical: bool,
        pinned_boot_chain: bool,
    ) -> Result<Self, InitError> {
        if service_id == 0
            || requires.len() > MAX_DEPS_PER_SERVICE
            || after.len() > MAX_DEPS_PER_SERVICE
            || backoff_max_ticks < backoff_base_ticks
        {
            return Err(InitError::InvalidManifest);
        }
        let mut req_arr = [0u64; MAX_DEPS_PER_SERVICE];
        req_arr[..requires.len()].copy_from_slice(requires);
        let mut aft_arr = [0u64; MAX_DEPS_PER_SERVICE];
        aft_arr[..after.len()].copy_from_slice(after);
        Ok(Self {
            service_id,
            artifact_digest: blake3_hash(artifact_tag),
            capability_rights_mask,
            requires: req_arr,
            requires_len: requires.len(),
            after: aft_arr,
            after_len: after.len(),
            restart_policy,
            strategy: SupervisionStrategy::OneForOne,
            max_restarts,
            window_ticks,
            backoff_base_ticks,
            backoff_max_ticks,
            readiness_deadline_ticks: 1_000,
            shutdown_budget_ticks: 500,
            critical,
            pinned_boot_chain,
        })
    }

    /// Bind this manifest directly to a verified sealed `bootfs` `file_hash` digest (`§17.3`, `§18.3`).
    pub const fn with_artifact_digest(mut self, digest: [u8; BLAKE3_OUT_LEN]) -> Self {
        self.artifact_digest = digest;
        self
    }
}

/// Scrubbed metadata-only G1 serial audit line (`§17.3`, `§31.5`: zero secret payloads!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SerialAuditLine {
    pub seq: u64,
    pub tick: u64,
    pub service_id: u64,
    pub region_id: u64,
    pub event_kind: AuditEventKind,
    pub pool: AuditPool,
    pub drained_to_serial: bool,
}

/// G1 bootstrap `fos situation` audit posture slice (`§17.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditSituationSlice {
    pub posture_audit_volatile: bool,
    pub durable_anchor_available: bool,
    pub ordinary_used: usize,
    pub ordinary_capacity: usize,
    pub init_reserve_used: usize,
    pub init_reserve_capacity: usize,
    pub buffered_records: usize,
    pub drained_serial_lines: u64,
    pub witnessd_running: bool,
    pub recursive_witness_waits: u64,
    pub mode: SupervisorMode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceSlot {
    pub manifest: ServiceManifest,
    pub state: ServiceLifecycle,
    pub active_region_id: u64,
    /// Evidence for the most recent completed stop, never an active grant.
    pub(crate) retired_region_id: u64,
    pub active_instances: u32,
    pub granted_rights_mask: u64,
    pub start_count: u32,
    pub restart_count: u32,
    pub window_start_tick: u64,
    pub restarts_in_window: u32,
    pub next_restart_earliest_tick: u64,
    pub last_start_tick: u64,
    pub max_concurrent_instances: u32,
}

/// `RTM.07 G1` sealed `init` supervisor engine (`§17.3`, `FOS-INV-04`, `FOS-INV-09`).
pub struct InitSupervisor {
    root_rights_mask: u64,
    lab_seed: u64,
    witness_service_id: Option<u64>,
    mode: SupervisorMode,
    graph_validated: bool,
    next_region_id: u64,
    next_audit_seq: u64,
    lost_audit_records: u64,
    ordinary_capacity: usize,
    ordinary_used: usize,
    init_reserve_capacity: usize,
    init_reserve_used: usize,
    drained_serial_lines: u64,
    recursive_witness_waits: u64,
    services: FallibleVec<ServiceSlot>,
    topo_order: FallibleVec<u64>,
    audit_ring: FallibleVec<SerialAuditLine>,
}

impl InitSupervisor {
    pub fn new(
        root_rights_mask: u64,
        lab_seed: u64,
        witness_service_id: Option<u64>,
        ordinary_capacity: usize,
        init_reserve_capacity: usize,
    ) -> Self {
        Self {
            root_rights_mask,
            lab_seed,
            witness_service_id,
            mode: SupervisorMode::Normal,
            graph_validated: false,
            next_region_id: 100,
            next_audit_seq: 1,
            lost_audit_records: 0,
            ordinary_capacity,
            ordinary_used: 0,
            init_reserve_capacity,
            init_reserve_used: 0,
            drained_serial_lines: 0,
            recursive_witness_waits: 0,
            services: FallibleVec::new(),
            topo_order: FallibleVec::new(),
            audit_ring: FallibleVec::new(),
        }
    }

    pub const fn mode(&self) -> SupervisorMode {
        self.mode
    }

    pub fn topo_order(&self) -> &[u64] {
        self.topo_order.as_slice()
    }

    pub fn audit_ring(&self) -> &[SerialAuditLine] {
        self.audit_ring.as_slice()
    }

    /// Count of supervisor audit records lost under OOM or audit-reserve exhaustion (`fos-gmu0o.19`).
    pub const fn lost_audit_records(&self) -> u64 {
        self.lost_audit_records
    }

    /// Next monotonic supervisor audit sequence number; advances even when a recovery audit record
    /// cannot be enqueued so gaps stay visible (`fos-gmu0o.19`).
    pub const fn next_audit_seq(&self) -> u64 {
        self.next_audit_seq
    }

    pub fn service_slot(&self, service_id: u64) -> Option<ServiceSlot> {
        self.services
            .as_slice()
            .iter()
            .find(|s| s.manifest.service_id == service_id)
            .copied()
    }

    pub fn started_service_count(&self) -> usize {
        self.services
            .as_slice()
            .iter()
            .filter(|s| s.start_count > 0)
            .count()
    }

    fn is_witnessd_running(&self) -> bool {
        let Some(wid) = self.witness_service_id else {
            return false;
        };
        self.services
            .as_slice()
            .iter()
            .any(|s| s.manifest.service_id == wid && s.state == ServiceLifecycle::Ready)
    }

    pub fn situation_slice(&self) -> AuditSituationSlice {
        let buffered = self
            .audit_ring
            .as_slice()
            .iter()
            .filter(|l| !l.drained_to_serial)
            .count();
        AuditSituationSlice {
            posture_audit_volatile: true,
            durable_anchor_available: false,
            ordinary_used: self.ordinary_used,
            ordinary_capacity: self.ordinary_capacity,
            init_reserve_used: self.init_reserve_used,
            init_reserve_capacity: self.init_reserve_capacity,
            buffered_records: buffered,
            drained_serial_lines: self.drained_serial_lines,
            witnessd_running: self.is_witnessd_running(),
            recursive_witness_waits: self.recursive_witness_waits,
            mode: self.mode,
        }
    }

    /// Register a signed manifest. Rejects duplicate service IDs and ambient authority escalation!
    pub fn register_manifest(
        &mut self,
        manifest: ServiceManifest,
        budget: &mut AllocBudget,
    ) -> Result<(), InitError> {
        if self
            .services
            .as_slice()
            .iter()
            .any(|s| s.manifest.service_id == manifest.service_id)
        {
            return Err(InitError::DuplicateServiceId);
        }
        if (manifest.capability_rights_mask & !self.root_rights_mask) != 0 {
            return Err(InitError::AmbientAuthorityEscalation {
                service_id: manifest.service_id,
            });
        }
        self.services
            .try_push(
                ServiceSlot {
                    manifest,
                    state: ServiceLifecycle::Stopped,
                    active_region_id: 0,
                    retired_region_id: 0,
                    active_instances: 0,
                    granted_rights_mask: 0,
                    start_count: 0,
                    restart_count: 0,
                    window_start_tick: 0,
                    restarts_in_window: 0,
                    next_restart_earliest_tick: 0,
                    last_start_tick: 0,
                    max_concurrent_instances: 0,
                },
                budget,
            )
            .map_err(|_| InitError::OutOfMemory)?;
        self.graph_validated = false;
        self.topo_order.clear();
        Ok(())
    }

    /// `fos-k82z`: Validate every manifest dependency edge and perform deterministic Kahn
    /// topological sort. Any cycle fails closed with `Err(InitError::DependencyCycleDetected)`
    /// BEFORE any service is started!
    pub fn validate_and_plan_boot_order(
        &mut self,
        budget: &mut AllocBudget,
    ) -> Result<usize, InitError> {
        let n = self.services.len();
        self.graph_validated = false;
        self.topo_order.clear();

        let mut indegree: FallibleVec<usize> =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| InitError::OutOfMemory)?;
        let mut emitted: FallibleVec<bool> =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| InitError::OutOfMemory)?;
        for _ in 0..n {
            indegree
                .try_push(0, budget)
                .map_err(|_| InitError::OutOfMemory)?;
            emitted
                .try_push(false, budget)
                .map_err(|_| InitError::OutOfMemory)?;
        }

        // Verify all dependencies exist and compute unique indegree per service.
        for i in 0..n {
            let m = self.services.as_slice()[i].manifest;
            let mut seen_deps = [0u64; MAX_DEPS_PER_SERVICE * 2];
            let mut seen_len = 0usize;
            for &dep in &m.requires[..m.requires_len] {
                if dep == m.service_id {
                    return Err(InitError::DependencyCycleDetected);
                }
                if !self
                    .services
                    .as_slice()
                    .iter()
                    .any(|s| s.manifest.service_id == dep)
                {
                    return Err(InitError::UnknownDependency {
                        service_id: m.service_id,
                        dep_id: dep,
                    });
                }
                if !seen_deps[..seen_len].contains(&dep) {
                    seen_deps[seen_len] = dep;
                    seen_len += 1;
                }
            }
            for &dep in &m.after[..m.after_len] {
                if dep == m.service_id {
                    return Err(InitError::DependencyCycleDetected);
                }
                if !self
                    .services
                    .as_slice()
                    .iter()
                    .any(|s| s.manifest.service_id == dep)
                {
                    return Err(InitError::UnknownDependency {
                        service_id: m.service_id,
                        dep_id: dep,
                    });
                }
                if !seen_deps[..seen_len].contains(&dep) {
                    seen_deps[seen_len] = dep;
                    seen_len += 1;
                }
            }
            if let Some(deg) = indegree.get_mut(i) {
                *deg = seen_len;
            }
        }

        let mut plan: FallibleVec<u64> =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| InitError::OutOfMemory)?;
        for _ in 0..n {
            // Pick the lowest service_id with indegree == 0 for deterministic startup order.
            let mut chosen: Option<usize> = None;
            for i in 0..n {
                if !emitted.as_slice()[i] && indegree.as_slice()[i] == 0 {
                    chosen = match chosen {
                        None => Some(i),
                        Some(prev) => {
                            if self.services.as_slice()[i].manifest.service_id
                                < self.services.as_slice()[prev].manifest.service_id
                            {
                                Some(i)
                            } else {
                                Some(prev)
                            }
                        }
                    };
                }
            }
            let Some(u) = chosen else {
                return Err(InitError::DependencyCycleDetected);
            };
            if let Some(em) = emitted.get_mut(u) {
                *em = true;
            }
            let uid = self.services.as_slice()[u].manifest.service_id;
            plan.try_push(uid, budget)
                .map_err(|_| InitError::OutOfMemory)?;

            for v in 0..n {
                if emitted.as_slice()[v] {
                    continue;
                }
                let vm = self.services.as_slice()[v].manifest;
                let depends_on_u = vm.requires[..vm.requires_len].contains(&uid)
                    || vm.after[..vm.after_len].contains(&uid);
                if depends_on_u && let Some(deg) = indegree.get_mut(v) {
                    *deg = deg.saturating_sub(1);
                }
            }
        }

        self.topo_order = plan;
        self.graph_validated = true;
        Ok(n)
    }

    fn ensure_audit_headroom(
        &mut self,
        allow_init_reserve: bool,
        needed: usize,
    ) -> Result<(), InitError> {
        let ord_free = self.ordinary_capacity.saturating_sub(self.ordinary_used);
        let res_free = if allow_init_reserve {
            self.init_reserve_capacity
                .saturating_sub(self.init_reserve_used)
        } else {
            0
        };
        let ring_free = SERIAL_AUDIT_RING_CAP.saturating_sub(self.audit_ring.len())
            + self
                .audit_ring
                .as_slice()
                .iter()
                .filter(|l| l.drained_to_serial)
                .count();
        if ord_free.saturating_add(res_free) < needed || ring_free < needed {
            if allow_init_reserve {
                self.mode = SupervisorMode::AuditDegradedRecovery;
                return Err(InitError::AuditReserveExhausted);
            }
            return Err(InitError::OrdinaryAuditFull);
        }
        Ok(())
    }

    fn try_reserve_audit(
        &mut self,
        needed: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), InitError> {
        let cap_gap = SERIAL_AUDIT_RING_CAP.saturating_sub(self.audit_ring.len());
        let to_reserve = needed.min(cap_gap);
        if to_reserve > 0 {
            self.audit_ring
                .try_reserve(to_reserve, budget)
                .map_err(|_| InitError::OutOfMemory)?;
        }
        Ok(())
    }

    fn emit_audit(
        &mut self,
        tick: u64,
        service_id: u64,
        region_id: u64,
        event_kind: AuditEventKind,
        allow_init_reserve: bool,
        budget: &mut AllocBudget,
    ) -> Result<AuditPool, InitError> {
        let pool = if self.ordinary_used < self.ordinary_capacity {
            AuditPool::Ordinary
        } else if allow_init_reserve {
            if self.init_reserve_used < self.init_reserve_capacity {
                AuditPool::InitReserve
            } else {
                self.mode = SupervisorMode::AuditDegradedRecovery;
                return Err(InitError::AuditReserveExhausted);
            }
        } else {
            return Err(InitError::OrdinaryAuditFull);
        };

        let line = SerialAuditLine {
            seq: self.next_audit_seq,
            tick,
            service_id,
            region_id,
            event_kind,
            pool,
            drained_to_serial: false,
        };
        if self.audit_ring.len() < SERIAL_AUDIT_RING_CAP {
            self.audit_ring
                .try_push(line, budget)
                .map_err(|_| InitError::OutOfMemory)?;
        } else {
            // Bounded protected ring: reclaim oldest drained slot while preserving strict seq order!
            let Some(pos) = self
                .audit_ring
                .as_slice()
                .iter()
                .position(|l| l.drained_to_serial)
            else {
                if allow_init_reserve {
                    self.mode = SupervisorMode::AuditDegradedRecovery;
                    return Err(InitError::AuditReserveExhausted);
                }
                return Err(InitError::OrdinaryAuditFull);
            };
            let last_idx = self.audit_ring.len() - 1;
            for k in pos..last_idx {
                let next_val = self.audit_ring.as_slice()[k + 1];
                if let Some(dst) = self.audit_ring.get_mut(k) {
                    *dst = next_val;
                }
            }
            if let Some(dst) = self.audit_ring.get_mut(last_idx) {
                *dst = line;
            }
        }
        match pool {
            AuditPool::Ordinary => self.ordinary_used += 1,
            AuditPool::InitReserve => self.init_reserve_used += 1,
        }
        self.next_audit_seq += 1;
        Ok(pool)
    }

    /// Ordinary non-init audit write (`fos-psn9`): NEVER allowed to borrow `init`'s audit reserve!
    pub fn emit_ordinary_audit(
        &mut self,
        tick: u64,
        service_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), InitError> {
        let _ = self.emit_audit(
            tick,
            service_id,
            0,
            AuditEventKind::OrdinaryServiceEvent,
            false,
            budget,
        )?;
        Ok(())
    }

    /// Start a service once its dependencies are `Ready` and the startup graph is validated (`fos-k82z`).
    /// Attenuates handles from `init`'s root rights mask (`granted = manifest.rights & root`).
    pub fn start_service(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, InitError> {
        if !self.graph_validated {
            return Err(InitError::DependencyCycleDetected);
        }
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state != ServiceLifecycle::Stopped {
            return Err(InitError::InvalidStateTransition);
        }
        if slot.active_instances != 0 {
            return Err(InitError::PredecessorRegionNotClosed {
                service_id,
                old_region_id: slot.active_region_id,
            });
        }
        // Check all hard & ordering dependencies are Ready.
        for &dep in &slot.manifest.requires[..slot.manifest.requires_len] {
            if !self
                .services
                .as_slice()
                .iter()
                .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
            {
                return Err(InitError::DependenciesNotReady { service_id });
            }
        }
        for &dep in &slot.manifest.after[..slot.manifest.after_len] {
            if !self
                .services
                .as_slice()
                .iter()
                .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
            {
                return Err(InitError::DependenciesNotReady { service_id });
            }
        }

        let region_id = self.next_region_id;
        let (next_id, starts) = self.next_run_counters(&slot)?;
        let _ = self.emit_audit(
            now_tick,
            service_id,
            region_id,
            AuditEventKind::ServiceStart,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        self.next_region_id = next_id;

        let granted = slot.manifest.capability_rights_mask & self.root_rights_mask;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Starting;
            sm.active_region_id = region_id;
            sm.active_instances = 1;
            sm.granted_rights_mask = granted;
            sm.start_count = starts;
            sm.last_start_tick = now_tick;
            if sm.active_instances > sm.max_concurrent_instances {
                sm.max_concurrent_instances = sm.active_instances;
            }
        }
        Ok(region_id)
    }

    /// Check both counters before publishing either start audit record.
    fn next_run_counters(&self, slot: &ServiceSlot) -> Result<(u64, u32), InitError> {
        let next_id = self
            .next_region_id
            .checked_add(1)
            .ok_or(InitError::InvalidStateTransition)?;
        let starts = slot
            .start_count
            .checked_add(1)
            .ok_or(InitError::InvalidStateTransition)?;
        Ok((next_id, starts))
    }

    /// Signal readiness on the supervision channel (`§17.3`).
    pub fn signal_ready(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), InitError> {
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state != ServiceLifecycle::Starting {
            return Err(InitError::InvalidStateTransition);
        }
        let _ = self.emit_audit(
            now_tick,
            service_id,
            slot.active_region_id,
            AuditEventKind::ServiceReady,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Ready;
        }
        Ok(())
    }

    /// Stop a service cleanly (e.g., stopping `witnessd` in `fos-psn9` to create audit pressure!).
    pub fn stop_service(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), InitError> {
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state != ServiceLifecycle::Ready && slot.state != ServiceLifecycle::Starting {
            return Err(InitError::InvalidStateTransition);
        }
        let _ = self.emit_audit(
            now_tick,
            service_id,
            slot.active_region_id,
            AuditEventKind::ServiceShutdown,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Stopped;
            sm.active_instances = 0;
            sm.retired_region_id = slot.active_region_id;
            sm.active_region_id = 0;
        }
        Ok(())
    }

    /// Fault/crash a supervised service (`fos-psn9`):
    /// - Transitions service to `Draining` (`active_instances` remains 1 until predecessor region closes!).
    /// - Records fault evidence (using `init` reserve for pinned boot chain without waiting on `witnessd`!).
    pub fn fault_service(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, InitError> {
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state != ServiceLifecycle::Ready && slot.state != ServiceLifecycle::Starting {
            return Err(InitError::InvalidStateTransition);
        }
        // NOTE: NEVER wait on stopped witnessd! Draw from init reserve if pinned boot chain!
        let _ = self.emit_audit(
            now_tick,
            service_id,
            slot.active_region_id,
            AuditEventKind::ServiceFault,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        let old_region = slot.active_region_id;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Draining;
        }
        Ok(old_region)
    }

    /// Deterministic seeded exponential back-off with jitter (`FOS-INV-09`).
    pub fn compute_backoff_ticks(&self, manifest: &ServiceManifest, attempt: u32) -> u64 {
        let shift = attempt.min(10);
        let exp = manifest
            .backoff_base_ticks
            .saturating_mul(1u64 << shift)
            .min(manifest.backoff_max_ticks);
        let mut msg = [0u8; 20];
        msg[..8].copy_from_slice(&self.lab_seed.to_le_bytes());
        msg[8..16].copy_from_slice(&manifest.service_id.to_le_bytes());
        msg[16..20].copy_from_slice(&attempt.to_le_bytes());
        let h = blake3_hash(&msg);
        let jitter_raw = u64::from_le_bytes([h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]]);
        let spread = (exp / 4).max(1);
        let jitter = jitter_raw % spread;
        exp.saturating_add(jitter).min(manifest.backoff_max_ticks)
    }

    /// Complete predecessor region closure (`fos-psn9`, `FOS-INV-04`), unlocking non-overlapping restart!
    pub fn complete_region_closure(
        &mut self,
        service_id: u64,
        region_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, InitError> {
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state != ServiceLifecycle::Draining || slot.active_region_id != region_id {
            return Err(InitError::InvalidStateTransition);
        }
        let _ = self.emit_audit(
            now_tick,
            service_id,
            region_id,
            AuditEventKind::RegionClosed,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        let backoff = self.compute_backoff_ticks(&slot.manifest, slot.restart_count);
        let earliest = now_tick.saturating_add(backoff);
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Closed;
            sm.active_instances = 0;
            sm.retired_region_id = region_id;
            sm.active_region_id = 0;
            sm.next_restart_earliest_tick = earliest;
        }
        Ok(earliest)
    }

    /// Attempt to spawn replacement for a faulted service (`fos-psn9`, `FOS-INV-04`):
    /// - REFUSES overlap (`Err(InitError::PredecessorRegionNotClosed)`) while predecessor is still `Draining`!
    /// - Enforces seeded back-off (`FOS-INV-09`) and restart intensity bounds (`RecoveryMode` on critical overflow).
    /// - Re-derives attenuated handles from `init`'s retained root rights mask and emits grant + exec
    ///   evidence using `init`'s non-borrowable reserve when ordinary audit is full!
    pub fn spawn_replacement(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, InitError> {
        let pos = self
            .services
            .as_slice()
            .iter()
            .position(|s| s.manifest.service_id == service_id)
            .ok_or(InitError::ServiceNotFound)?;
        let slot = self.services.as_slice()[pos];
        if slot.state == ServiceLifecycle::Draining || slot.active_instances > 0 {
            return Err(InitError::PredecessorRegionNotClosed {
                service_id,
                old_region_id: slot.active_region_id,
            });
        }
        if slot.state != ServiceLifecycle::Closed {
            return Err(InitError::InvalidStateTransition);
        }
        if slot.manifest.restart_policy == RestartPolicy::Temporary {
            return Err(InitError::InvalidStateTransition);
        }
        if now_tick < slot.next_restart_earliest_tick {
            return Err(InitError::BackoffNotElapsed {
                earliest_tick: slot.next_restart_earliest_tick,
            });
        }

        // Enforce restart intensity window (`§17.3`).
        let (new_window_start, new_restarts_in_window) = if slot.restarts_in_window == 0
            || now_tick.saturating_sub(slot.window_start_tick) > slot.manifest.window_ticks
        {
            (now_tick, 1)
        } else {
            (slot.window_start_tick, slot.restarts_in_window + 1)
        };
        if new_restarts_in_window > slot.manifest.max_restarts {
            if slot.manifest.critical {
                self.mode = SupervisorMode::RecoveryMode;
                if self
                    .emit_audit(
                        now_tick,
                        service_id,
                        0,
                        AuditEventKind::RecoveryModeEntered,
                        true,
                        budget,
                    )
                    .is_err()
                {
                    self.next_audit_seq = self.next_audit_seq.saturating_add(1);
                    self.lost_audit_records = self.lost_audit_records.saturating_add(1);
                }
            }
            return Err(InitError::RestartIntensityExceeded { service_id });
        }

        // Check hard dependencies (`requires`) are still Ready before replacement starts.
        for &dep in &slot.manifest.requires[..slot.manifest.requires_len] {
            if !self
                .services
                .as_slice()
                .iter()
                .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
            {
                return Err(InitError::DependenciesNotReady { service_id });
            }
        }

        let new_region_id = self.next_region_id;
        let (next_id, starts) = self.next_run_counters(&slot)?;
        // Atomically verify headroom for BOTH prerequisite grant re-derivation AND exec audit records
        // before emitting either, so partial audit records cannot leak on exhaustion!
        let ord_free = self.ordinary_capacity.saturating_sub(self.ordinary_used);
        let res_free = if slot.manifest.pinned_boot_chain {
            self.init_reserve_capacity
                .saturating_sub(self.init_reserve_used)
        } else {
            0
        };
        if ord_free.saturating_add(res_free) < 2 {
            if slot.manifest.pinned_boot_chain {
                self.mode = SupervisorMode::AuditDegradedRecovery;
                return Err(InitError::AuditReserveExhausted);
            }
            return Err(InitError::OrdinaryAuditFull);
        }
        let ring_free = SERIAL_AUDIT_RING_CAP.saturating_sub(self.audit_ring.len())
            + self
                .audit_ring
                .as_slice()
                .iter()
                .filter(|l| l.drained_to_serial)
                .count();
        if ring_free < 2 {
            if slot.manifest.pinned_boot_chain {
                self.mode = SupervisorMode::AuditDegradedRecovery;
                return Err(InitError::AuditReserveExhausted);
            }
            return Err(InitError::OrdinaryAuditFull);
        }
        // Pre-reserve audit ring backing storage for BOTH restart records so an OOM on the
        // second record cannot leave a leaked partial grant-rederivation audit record.
        self.try_reserve_audit(2, budget)?;
        let _ = self.emit_audit(
            now_tick,
            service_id,
            new_region_id,
            AuditEventKind::CapabilityGrantRederived,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        let _ = self.emit_audit(
            now_tick,
            service_id,
            new_region_id,
            AuditEventKind::ServiceRestartExec,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        self.next_region_id = next_id;

        let granted = slot.manifest.capability_rights_mask & self.root_rights_mask;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Starting;
            sm.active_region_id = new_region_id;
            sm.active_instances = 1;
            sm.granted_rights_mask = granted;
            sm.start_count = starts;
            sm.restart_count += 1;
            sm.window_start_tick = new_window_start;
            sm.restarts_in_window = new_restarts_in_window;
            sm.last_start_tick = now_tick;
            if sm.active_instances > sm.max_concurrent_instances {
                sm.max_concurrent_instances = sm.active_instances;
            }
        }
        Ok(new_region_id)
    }

    /// Drain buffered evidence to the scrubbed metadata-only G1 serial audit sink (`§17.3`, `§31.5`),
    /// returning ordered sequence numbers drained and releasing ordinary/reserve ring slots!
    pub fn drain_to_serial_sink(&mut self) -> usize {
        let mut drained = 0usize;
        for i in 0..self.audit_ring.len() {
            let line = self.audit_ring.as_slice()[i];
            if !line.drained_to_serial {
                if let Some(lm) = self.audit_ring.get_mut(i) {
                    lm.drained_to_serial = true;
                }
                match line.pool {
                    AuditPool::Ordinary => {
                        self.ordinary_used = self.ordinary_used.saturating_sub(1);
                    }
                    AuditPool::InitReserve => {
                        self.init_reserve_used = self.init_reserve_used.saturating_sub(1);
                    }
                }
                self.drained_serial_lines += 1;
                drained += 1;
            }
        }
        drained
    }

    /// Reverse-order shutdown order (`§17.3` responsibility #4).
    pub fn shutdown_in_reverse_order(
        &mut self,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<usize, InitError> {
        self.mode = SupervisorMode::ShuttingDown;
        let mut stopped = 0usize;
        let mut i = self.topo_order.len();
        while i > 0 {
            i -= 1;
            let sid = self.topo_order.as_slice()[i];
            if let Some(slot) = self.service_slot(sid)
                && (slot.state == ServiceLifecycle::Ready
                    || slot.state == ServiceLifecycle::Starting)
            {
                self.stop_service(sid, now_tick, budget)?;
                stopped += 1;
            }
        }
        Ok(stopped)
    }

    pub fn verify_invariants(&self) -> Result<(), InitError> {
        if self.ordinary_used > self.ordinary_capacity
            || self.init_reserve_used > self.init_reserve_capacity
        {
            return Err(InitError::InvariantViolation(
                "audit ordinary or reserve usage exceeded capacity",
            ));
        }
        if self.recursive_witness_waits != 0 {
            return Err(InitError::InvariantViolation(
                "init performed recursive wait on stopped witnessd",
            ));
        }
        for s in self.services.as_slice() {
            if s.active_instances > 1 || s.max_concurrent_instances > 1 {
                return Err(InitError::InvariantViolation(
                    "overlapping service instances violated FOS-INV-04",
                ));
            }
            if (s.granted_rights_mask & !self.root_rights_mask) != 0 {
                return Err(InitError::InvariantViolation(
                    "service holds rights outside init root handle set",
                ));
            }
        }
        let mut prev_seq = 0u64;
        for l in self.audit_ring.as_slice() {
            if l.seq <= prev_seq {
                return Err(InitError::InvariantViolation(
                    "serial audit ring sequence order violated",
                ));
            }
            prev_seq = l.seq;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Integrated Kernel Service Runtime (`RTM.07` + `STO.02` + `GFT.02` + `NUC.01/02/11`)
// ---------------------------------------------------------------------------

/// Typed fail-closed errors returned by `KernelServiceSupervisor` when bridging
/// `init` supervision to real `bootfs` sealed ELF64 verification, `RegionRuntime`
/// child regions/tables, and `ProcessManager` process records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KernelServiceError {
    Init(InitError),
    Bootfs(BootfsError),
    Elf(ElfError),
    Region(RegionError),
    Object(ObjectError),
    Process(ProcessError),
    ArtifactDigestMismatch,
    ExecutableNotSealedOrWx,
    ServiceNotLaunched,
    InvariantViolation(&'static str),
}

impl From<InitError> for KernelServiceError {
    fn from(e: InitError) -> Self {
        Self::Init(e)
    }
}

impl From<BootfsError> for KernelServiceError {
    fn from(e: BootfsError) -> Self {
        Self::Bootfs(e)
    }
}

impl From<ElfError> for KernelServiceError {
    fn from(e: ElfError) -> Self {
        Self::Elf(e)
    }
}

impl From<RegionError> for KernelServiceError {
    fn from(e: RegionError) -> Self {
        Self::Region(e)
    }
}

impl From<ObjectError> for KernelServiceError {
    fn from(e: ObjectError) -> Self {
        Self::Object(e)
    }
}

impl From<ProcessError> for KernelServiceError {
    fn from(e: ProcessError) -> Self {
        Self::Process(e)
    }
}

/// Complete launch specification binding a registered `ServiceManifest` to its
/// sealed `bootfs` ELF64 binary, target ISA, funded child region budget, and
/// initial System V stack parameters.
#[derive(Clone, Copy, Debug)]
pub struct KernelServiceLaunchSpec<'a> {
    pub service_id: u64,
    pub bootfs_path: &'a str,
    pub isa: TargetIsa,
    pub pie_load_bias: u64,
    pub region_grant: Budget,
    pub max_handle_slots: usize,
    pub argv: &'a [&'a str],
    pub envp: &'a [&'a str],
    pub stack_top: u64,
    pub vdso_base: u64,
    pub random_bytes: [u8; 16],
    pub service_mailbox_initial: u64,
}

/// Snapshot of a live kernel-backed service instance returned by `launch_service`
/// and `restart_service`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelServiceInstance {
    pub service_id: u64,
    pub supervisor_region_token: u64,
    pub kernel_region: RegionId,
    pub handle_table: TableId,
    pub process_id: ProcessId,
    pub grant_id: GrantId,
    pub root_mailbox_handle: HandleValue,
    pub service_mailbox_handle: HandleValue,
    pub service_handle_bits: u64,
    pub granted_rights: Rights,
    pub isa: TargetIsa,
    pub entry_va: u64,
    pub initial_sp: u64,
    pub staged_pages: u64,
    pub elf_file_hash: [u8; BLAKE3_OUT_LEN],
    pub generation: u32,
}

/// Proof record returned once a faulted or stopped service's kernel child region,
/// isolated handle table, process record, grant, and staged ELF pages are retired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceRetirementReport {
    pub service_id: u64,
    pub retired_region: RegionId,
    pub retired_table: TableId,
    pub retired_process: ProcessId,
    pub retired_handle: HandleValue,
    pub retired_handle_bits: u64,
    pub closed_event: RegionClosedEvent,
    pub freed_staged_pages: u64,
    pub earliest_restart_tick: Option<u64>,
}

struct LiveServiceBinding {
    instance: KernelServiceInstance,
    staged_elf: Option<StagedElfImage>,
    initial_stack: Option<InitialUserStack>,
    active: bool,
}

struct ServiceRootBinding {
    service_id: u64,
    root_mailbox_handle: HandleValue,
    generation: u32,
}

/// Integrated kernel service supervisor bridging `InitSupervisor` (`RTM.07`) to:
/// - `BootfsArchive` (`STO.02`) per-page BLAKE3 sealed ELF64 verification,
/// - `elf_loader` (`GFT.02`) ISA/W^X/NX-stack validation & System V stack setup,
/// - `RegionRuntime` (`NUC.02`) funded child regions, isolated handle tables &
///   attenuated capability grants (`NUC.01`), and
/// - `ProcessManager` (`NUC.11`) sealed process records & clone generations.
pub struct KernelServiceSupervisor {
    supervisor: InitSupervisor,
    loader_ledger: LoaderResourceLedger,
    roots: FallibleVec<ServiceRootBinding>,
    bindings: FallibleVec<LiveServiceBinding>,
}

impl KernelServiceSupervisor {
    pub fn new(
        root_rights_mask: u64,
        lab_seed: u64,
        witness_service_id: Option<u64>,
        ordinary_capacity: usize,
        init_reserve_capacity: usize,
    ) -> Self {
        Self {
            supervisor: InitSupervisor::new(
                root_rights_mask,
                lab_seed,
                witness_service_id,
                ordinary_capacity,
                init_reserve_capacity,
            ),
            loader_ledger: LoaderResourceLedger::default(),
            roots: FallibleVec::new(),
            bindings: FallibleVec::new(),
        }
    }

    pub const fn supervisor(&self) -> &InitSupervisor {
        &self.supervisor
    }

    pub fn supervisor_mut(&mut self) -> &mut InitSupervisor {
        &mut self.supervisor
    }

    pub const fn loader_ledger(&self) -> LoaderResourceLedger {
        self.loader_ledger
    }

    pub fn register_manifest(
        &mut self,
        manifest: ServiceManifest,
        budget: &mut AllocBudget,
    ) -> Result<(), KernelServiceError> {
        self.supervisor.register_manifest(manifest, budget)?;
        Ok(())
    }

    pub fn validate_and_plan_boot_order(
        &mut self,
        budget: &mut AllocBudget,
    ) -> Result<usize, KernelServiceError> {
        Ok(self.supervisor.validate_and_plan_boot_order(budget)?)
    }

    pub fn active_instance(&self, service_id: u64) -> Option<KernelServiceInstance> {
        self.bindings
            .as_slice()
            .iter()
            .rev()
            .find(|b| b.active && b.instance.service_id == service_id)
            .map(|b| b.instance)
    }

    pub fn active_initial_stack(&self, service_id: u64) -> Option<&InitialUserStack> {
        self.bindings
            .as_slice()
            .iter()
            .rev()
            .find(|b| b.active && b.instance.service_id == service_id)
            .and_then(|b| b.initial_stack.as_ref())
    }

    fn verify_and_stage_bootfs_elf(
        &mut self,
        manifest: &ServiceManifest,
        spec: &KernelServiceLaunchSpec<'_>,
        bootfs: &mut BootfsArchive,
        bootfs_image: &[u8],
        page_size: u64,
        budget: &mut AllocBudget,
    ) -> Result<(StagedElfImage, InitialUserStack, [u8; BLAKE3_OUT_LEN]), KernelServiceError> {
        let sealed = bootfs.open_sealed(spec.bootfs_path, budget)?;
        if !sealed.is_wx_clean() || (sealed.mode & MODE_EXEC) == 0 {
            return Err(KernelServiceError::ExecutableNotSealedOrWx);
        }
        if sealed.file_hash != manifest.artifact_digest {
            return Err(KernelServiceError::ArtifactDigestMismatch);
        }

        let body_len = usize::try_from(sealed.body_len)
            .map_err(|_| KernelServiceError::Bootfs(BootfsError::MalformedOffset))?;
        let mut verified_elf = FallibleVec::try_with_capacity(body_len, budget)
            .map_err(|_| KernelServiceError::Init(InitError::OutOfMemory))?;
        for page_idx in 0..sealed.page_count {
            let page = bootfs.fault_page_from_image(&sealed, page_idx, bootfs_image, budget)?;
            let remaining = body_len.saturating_sub(verified_elf.len());
            let take = remaining.min(BOOTFS_PAGE_SIZE);
            verified_elf
                .try_extend_from_slice(&page[..take], budget)
                .map_err(|_| KernelServiceError::Init(InitError::OutOfMemory))?;
        }

        let staged = load_static_elf64(
            verified_elf.as_slice(),
            spec.isa,
            page_size,
            spec.pie_load_bias,
            false,
            &mut self.loader_ledger,
            budget,
        )?;
        let stack = match build_initial_stack(
            &staged,
            spec.stack_top,
            // A native service has no user: its authority is its handles.
            ProgramStart {
                argv: spec.argv,
                envp: spec.envp,
                name: spec.bootfs_path.as_bytes(),
                uid: 0,
                gid: 0,
            },
            spec.vdso_base,
            spec.random_bytes,
            budget,
        ) {
            Ok(stack) => stack,
            Err(err) => {
                release_staged_elf(staged, &mut self.loader_ledger);
                return Err(err.into());
            }
        };
        Ok((staged, stack, sealed.file_hash))
    }

    fn precheck_launch_or_restart(
        &self,
        service_id: u64,
        now_tick: u64,
        is_restart: bool,
    ) -> Result<ServiceSlot, KernelServiceError> {
        if !self.supervisor.graph_validated {
            return Err(InitError::DependencyCycleDetected.into());
        }
        let slot = self
            .supervisor
            .service_slot(service_id)
            .ok_or(InitError::ServiceNotFound)?;
        if is_restart {
            if slot.state == ServiceLifecycle::Draining || slot.active_instances > 0 {
                return Err(InitError::PredecessorRegionNotClosed {
                    service_id,
                    old_region_id: slot.active_region_id,
                }
                .into());
            }
            if slot.state != ServiceLifecycle::Closed
                || slot.manifest.restart_policy == RestartPolicy::Temporary
            {
                return Err(InitError::InvalidStateTransition.into());
            }
            if now_tick < slot.next_restart_earliest_tick {
                return Err(InitError::BackoffNotElapsed {
                    earliest_tick: slot.next_restart_earliest_tick,
                }
                .into());
            }
            for &dep in &slot.manifest.requires[..slot.manifest.requires_len] {
                if !self
                    .supervisor
                    .services
                    .as_slice()
                    .iter()
                    .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
                {
                    return Err(InitError::DependenciesNotReady { service_id }.into());
                }
            }
        } else {
            if slot.state != ServiceLifecycle::Stopped {
                return Err(InitError::InvalidStateTransition.into());
            }
            if slot.active_instances != 0 {
                return Err(InitError::PredecessorRegionNotClosed {
                    service_id,
                    old_region_id: slot.active_region_id,
                }
                .into());
            }
            for &dep in &slot.manifest.requires[..slot.manifest.requires_len] {
                if !self
                    .supervisor
                    .services
                    .as_slice()
                    .iter()
                    .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
                {
                    return Err(InitError::DependenciesNotReady { service_id }.into());
                }
            }
            for &dep in &slot.manifest.after[..slot.manifest.after_len] {
                if !self
                    .supervisor
                    .services
                    .as_slice()
                    .iter()
                    .any(|s| s.manifest.service_id == dep && s.state == ServiceLifecycle::Ready)
                {
                    return Err(InitError::DependenciesNotReady { service_id }.into());
                }
            }
        }
        Ok(slot)
    }

    fn rollback_kernel_child(
        regions: &mut RegionRuntime,
        child: RegionId,
        _budget: &mut AllocBudget,
    ) {
        // Use a dedicated teardown reserve so caller AllocBudget exhaustion during launch/restart
        // rollback can never prevent closing and refunding the uncommitted child region.
        let mut teardown_budget = AllocBudget::unlimited();
        for op in [
            RegionOp::Cancel(child),
            RegionOp::Drain(child),
            RegionOp::Finalize(child),
            RegionOp::Close(child),
        ] {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "idempotent child-region teardown walk during failed launch rollback; earlier phases may already be settled"
            )]
            let _ = regions.step(op, &mut teardown_budget);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn rollback_kernel_launch(
        &mut self,
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        service_id: u64,
        now_tick: u64,
        stop_supervisor: bool,
        process_id: Option<ProcessId>,
        grant_id: Option<GrantId>,
        transient_dup: Option<HandleValue>,
        release_root: Option<HandleValue>,
        child_region: RegionId,
        staged: Option<StagedElfImage>,
        budget: &mut AllocBudget,
    ) {
        if stop_supervisor {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "rolling back just-started supervisor state while returning primary allocation failure"
            )]
            let _ = self.supervisor.stop_service(service_id, now_tick, budget);
        }
        if let Some(pid) = process_id {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "exiting uncommitted process during failed launch rollback"
            )]
            let _ = processes.exit_process(pid, RegionOutcome::Faulted, -1);
        }
        if let Some(gid) = grant_id {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "revoking uncommitted grant during failed launch rollback"
            )]
            let _ = processes.revoke_grant(gid);
        }
        if let Some(dup) = transient_dup {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "releasing transient duplicated mailbox handle during failed transfer rollback"
            )]
            let _ = regions
                .objects
                .release(&mut regions.core, regions.table_id, dup, budget);
        }
        if let Some(root_h) = release_root {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "releasing newly created root mailbox handle during failed launch rollback"
            )]
            let _ = regions.step(RegionOp::Release(root_h), budget);
        }
        Self::rollback_kernel_child(regions, child_region, budget);
        if let Some(img) = staged {
            release_staged_elf(img, &mut self.loader_ledger);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn launch_or_restart_inner(
        &mut self,
        spec: &KernelServiceLaunchSpec<'_>,
        bootfs: &mut BootfsArchive,
        bootfs_image: &[u8],
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        now_tick: u64,
        is_restart: bool,
        budget: &mut AllocBudget,
    ) -> Result<KernelServiceInstance, KernelServiceError> {
        let slot = self.precheck_launch_or_restart(spec.service_id, now_tick, is_restart)?;

        // Check restart intensity & audit headroom before touching RegionRuntime/ProcessManager
        // so exhausted restarts still trigger InitSupervisor's RecoveryMode/AuditDegraded transitions
        // cleanly without carving or closing a throwaway child region!
        if is_restart {
            let new_restarts_in_window = if slot.restarts_in_window == 0
                || now_tick.saturating_sub(slot.window_start_tick) > slot.manifest.window_ticks
            {
                1
            } else {
                slot.restarts_in_window + 1
            };
            let ord_free = self
                .supervisor
                .ordinary_capacity
                .saturating_sub(self.supervisor.ordinary_used);
            let res_free = if slot.manifest.pinned_boot_chain {
                self.supervisor
                    .init_reserve_capacity
                    .saturating_sub(self.supervisor.init_reserve_used)
            } else {
                0
            };
            let ring_free = SERIAL_AUDIT_RING_CAP.saturating_sub(self.supervisor.audit_ring.len())
                + self
                    .supervisor
                    .audit_ring
                    .as_slice()
                    .iter()
                    .filter(|l| l.drained_to_serial)
                    .count();
            if new_restarts_in_window > slot.manifest.max_restarts
                || ord_free.saturating_add(res_free) < 2
                || ring_free < 2
            {
                let err = self
                    .supervisor
                    .spawn_replacement(spec.service_id, now_tick, budget)
                    .expect_err("prechecked restart overflow/audit exhaustion must refuse");
                return Err(err.into());
            }
        }

        // Pre-reserve supervisor audit, root-binding, and live-binding slots BEFORE touching
        // bootfs/RegionRuntime/ProcessManager so Step 5 and binding publication can never OOM
        // and leave InitSupervisor desynchronized from KernelServiceSupervisor!
        let needed_audit = if is_restart { 2 } else { 1 };
        self.supervisor
            .ensure_audit_headroom(slot.manifest.pinned_boot_chain, needed_audit)?;
        self.supervisor.try_reserve_audit(needed_audit, budget)?;
        if !self
            .roots
            .as_slice()
            .iter()
            .any(|r| r.service_id == spec.service_id)
        {
            self.roots
                .try_reserve(1, budget)
                .map_err(|_| InitError::OutOfMemory)?;
        }
        self.bindings
            .try_reserve(1, budget)
            .map_err(|_| InitError::OutOfMemory)?;

        // 1. Verify sealed bootfs ELF64 binary page-by-page, validate ISA/W^X, and build stack.
        let (staged, stack, elf_file_hash) = self.verify_and_stage_bootfs_elf(
            &slot.manifest,
            spec,
            bootfs,
            bootfs_image,
            u64::from(regions.page_size()),
            budget,
        )?;
        let entry_va = staged.entry_va;
        let initial_sp = stack.initial_sp;
        let staged_pages = staged.staged_pages;

        // 2. Carve funded child region & isolated per-process handle table in RegionRuntime.
        let granted_rights = Rights::from_bits(
            slot.manifest.capability_rights_mask & self.supervisor.root_rights_mask,
        );
        let (child_region, child_table) = match regions.carve_process(
            ROOT_REGION,
            spec.region_grant,
            spec.max_handle_slots,
            u64::from(u32::MAX),
            budget,
        ) {
            Ok(pair) => pair,
            Err(err) => {
                release_staged_elf(staged, &mut self.loader_ledger);
                return Err(err.into());
            }
        };

        // 3. Create or reuse the supervisor's root mailbox handle and transfer an attenuated
        //    duplicate into the service's isolated handle table.
        let existing_root = self
            .roots
            .as_slice()
            .iter()
            .position(|r| r.service_id == spec.service_id);
        let (root_mailbox_handle, created_root) = match existing_root {
            Some(idx) => (self.roots.as_slice()[idx].root_mailbox_handle, false),
            None => match regions.step(
                RegionOp::Create(ROOT_REGION, spec.service_mailbox_initial),
                budget,
            ) {
                Ok(RegionReply::Handle(h)) => (h, true),
                Ok(_) => {
                    Self::rollback_kernel_child(regions, child_region, budget);
                    release_staged_elf(staged, &mut self.loader_ledger);
                    return Err(RegionError::WrongPhase.into());
                }
                Err(err) => {
                    Self::rollback_kernel_child(regions, child_region, budget);
                    release_staged_elf(staged, &mut self.loader_ledger);
                    return Err(err.into());
                }
            },
        };

        let dup_mask = granted_rights.union(Rights::TRANSFER);
        let root_opt = created_root.then_some(root_mailbox_handle);
        let transient_dup = match regions.objects.duplicate(
            &mut regions.core,
            regions.table_id,
            root_mailbox_handle,
            dup_mask,
            budget,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    None,
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(err.into());
            }
        };

        let service_mailbox_handle = match regions.objects.transfer(
            &mut regions.core,
            TransferSpec {
                src_table: regions.table_id,
                handle: transient_dup,
                dst_table: child_table,
                dst_region: child_region,
                mask: Some(granted_rights),
            },
            budget,
        ) {
            Ok(h) => h,
            Err(err) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    None,
                    Some(transient_dup),
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(err.into());
            }
        };

        let service_handle_bits = match encode_handle(service_mailbox_handle) {
            Ok(bits) => bits,
            Err(_) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    None,
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(ObjectError::StaleHandle.into());
            }
        };

        // 4. Register the service grant and spawn a real sealed `ProcessRecord` in `ProcessManager`.
        let svc_label = LabelSet::new(0, u16::MAX, 0, 1);
        let (grant_id, grant_gen) =
            match processes.register_grant(spec.service_id, granted_rights, svc_label, budget) {
                Ok(pair) => pair,
                Err(err) => {
                    self.rollback_kernel_launch(
                        regions,
                        processes,
                        spec.service_id,
                        now_tick,
                        false,
                        None,
                        None,
                        None,
                        root_opt,
                        child_region,
                        Some(staged),
                        budget,
                    );
                    return Err(err.into());
                }
            };

        let mut mappings = match FallibleVec::try_with_capacity(staged.segments.len(), budget) {
            Ok(v) => v,
            Err(_) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    Some(grant_id),
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(InitError::OutOfMemory.into());
            }
        };
        for seg in staged.segments.as_slice() {
            let mut digest_sample = [0u8; MAPPING_BYTES];
            digest_sample.copy_from_slice(&elf_file_hash);
            if mappings
                .try_push(
                    ProcessMapping {
                        va: seg.va_start,
                        backing_id: seg.file_offset,
                        wipe_on_clone: (seg.flags & PF_W) != 0,
                        no_dump: false,
                        is_alias_of_wipe: false,
                        bytes: digest_sample,
                    },
                    budget,
                )
                .is_err()
            {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    Some(grant_id),
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(InitError::OutOfMemory.into());
            }
        }

        let exec_digest_u64 = u64::from_le_bytes([
            elf_file_hash[0],
            elf_file_hash[1],
            elf_file_hash[2],
            elf_file_hash[3],
            elf_file_hash[4],
            elf_file_hash[5],
            elf_file_hash[6],
            elf_file_hash[7],
        ]);
        let handle_entries = [SpawnHandleEntry {
            target_slot: service_mailbox_handle.slot,
            grant_id,
            expected_gen: grant_gen,
            requested_rights: granted_rights,
        }];
        let spawn_spec = SpawnSpec {
            executable_digest: exec_digest_u64,
            executable_sealed: true,
            depot_admitted: true,
            personality: Personality::Native,
            isolation_domain: spec.service_id,
            parent: SpawnParent::CallerRegion(ROOT_REGION),
            spawner_label: svc_label,
            derived_cx_label: svc_label,
            args_label: svc_label,
            handles: &handle_entries,
            mappings: mappings.as_slice(),
            deadline_ns: u64::MAX,
            cancelled: false,
        };
        let process_id = match processes.process_spawn(&spawn_spec, budget) {
            Ok(pid) => pid,
            Err(err) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    None,
                    Some(grant_id),
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(err.into());
            }
        };

        // 5. Commit supervisor transition and bind live kernel objects.
        let sup_res = if is_restart {
            self.supervisor
                .spawn_replacement(spec.service_id, now_tick, budget)
        } else {
            self.supervisor
                .start_service(spec.service_id, now_tick, budget)
        };
        let supervisor_region_token = match sup_res {
            Ok(tok) => tok,
            Err(err) => {
                self.rollback_kernel_launch(
                    regions,
                    processes,
                    spec.service_id,
                    now_tick,
                    false,
                    Some(process_id),
                    Some(grant_id),
                    None,
                    root_opt,
                    child_region,
                    Some(staged),
                    budget,
                );
                return Err(err.into());
            }
        };

        let generation = match existing_root {
            Some(idx) => {
                let next_gen = self.roots.as_slice()[idx].generation.saturating_add(1);
                if let Some(rm) = self.roots.get_mut(idx) {
                    rm.generation = next_gen;
                }
                next_gen
            }
            None => {
                if self
                    .roots
                    .try_push(
                        ServiceRootBinding {
                            service_id: spec.service_id,
                            root_mailbox_handle,
                            generation: 1,
                        },
                        budget,
                    )
                    .is_err()
                {
                    self.rollback_kernel_launch(
                        regions,
                        processes,
                        spec.service_id,
                        now_tick,
                        true,
                        Some(process_id),
                        Some(grant_id),
                        None,
                        root_opt,
                        child_region,
                        Some(staged),
                        budget,
                    );
                    return Err(InitError::OutOfMemory.into());
                }
                1
            }
        };

        let instance = KernelServiceInstance {
            service_id: spec.service_id,
            supervisor_region_token,
            kernel_region: child_region,
            handle_table: child_table,
            process_id,
            grant_id,
            root_mailbox_handle,
            service_mailbox_handle,
            service_handle_bits,
            granted_rights,
            isa: spec.isa,
            entry_va,
            initial_sp,
            staged_pages,
            elf_file_hash,
            generation,
        };
        if self
            .bindings
            .try_push(
                LiveServiceBinding {
                    instance,
                    staged_elf: Some(staged),
                    initial_stack: Some(stack),
                    active: true,
                },
                budget,
            )
            .is_err()
        {
            if created_root {
                let _ = self.roots.pop();
            } else if let Some(idx) = existing_root
                && let Some(rm) = self.roots.get_mut(idx)
            {
                rm.generation = rm.generation.saturating_sub(1);
            }
            self.rollback_kernel_launch(
                regions,
                processes,
                spec.service_id,
                now_tick,
                true,
                Some(process_id),
                Some(grant_id),
                None,
                root_opt,
                child_region,
                None,
                budget,
            );
            self.loader_ledger.live_images = self.loader_ledger.live_images.saturating_sub(1);
            self.loader_ledger.live_staged_pages = self
                .loader_ledger
                .live_staged_pages
                .saturating_sub(staged_pages);
            return Err(InitError::OutOfMemory.into());
        }
        Ok(instance)
    }

    /// Launch a registered service from its sealed `bootfs` ELF64 binary into a real funded
    /// child `RegionRuntime` region, isolated handle table, and `ProcessManager` process record!
    #[allow(clippy::too_many_arguments)]
    pub fn launch_service(
        &mut self,
        spec: &KernelServiceLaunchSpec<'_>,
        bootfs: &mut BootfsArchive,
        bootfs_image: &[u8],
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<KernelServiceInstance, KernelServiceError> {
        self.launch_or_restart_inner(
            spec,
            bootfs,
            bootfs_image,
            regions,
            processes,
            now_tick,
            false,
            budget,
        )
    }

    /// Signal readiness on a launched service (`Starting -> Ready`).
    pub fn mark_service_ready(
        &mut self,
        service_id: u64,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), KernelServiceError> {
        if self.active_instance(service_id).is_none() {
            return Err(KernelServiceError::ServiceNotLaunched);
        }
        self.supervisor.signal_ready(service_id, now_tick, budget)?;
        Ok(())
    }

    /// Fault a running service: marks it `Draining` in `InitSupervisor` AND drives its real
    /// kernel child region into `Closing -> Draining` in `RegionRuntime`. Any restart attempt
    /// before `complete_service_retirement` fails closed with `PredecessorRegionNotClosed`!
    pub fn fault_service(
        &mut self,
        service_id: u64,
        regions: &mut RegionRuntime,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, KernelServiceError> {
        let slot = self
            .supervisor
            .service_slot(service_id)
            .ok_or(InitError::ServiceNotFound)?;
        if slot.state != ServiceLifecycle::Ready && slot.state != ServiceLifecycle::Starting {
            return Err(InitError::InvalidStateTransition.into());
        }
        let inst = self
            .active_instance(service_id)
            .ok_or(KernelServiceError::ServiceNotLaunched)?;
        // Validate & pre-reserve audit capacity BEFORE mutating RegionRuntime so OOM or audit
        // exhaustion can never leave RegionRuntime and InitSupervisor desynchronized!
        self.supervisor
            .ensure_audit_headroom(slot.manifest.pinned_boot_chain, 1)?;
        self.supervisor.try_reserve_audit(1, budget)?;

        let phase = regions.core.account(inst.kernel_region)?.phase;
        if phase == RegionPhase::Open {
            regions.step(RegionOp::Cancel(inst.kernel_region), budget)?;
        }
        if regions.core.account(inst.kernel_region)?.phase == RegionPhase::Closing {
            regions.step(RegionOp::Drain(inst.kernel_region), budget)?;
        }
        let sup_region_tok = self
            .supervisor
            .fault_service(service_id, now_tick, budget)?;
        Ok(sup_region_tok)
    }

    /// Complete retirement of a faulted (`Draining`) service:
    /// - Drives its real child `RegionRuntime` region through `Finalize -> Close`, retiring all
    ///   handles owned by the crashed service and returning unused budget to `ROOT_REGION`,
    /// - Exits its `ProcessRecord` and revokes its `LiveGrant`,
    /// - Releases all staged ELF64 pages from `LoaderResourceLedger`, and
    /// - Unlocks non-overlapping restart after seeded backoff in `InitSupervisor`!
    pub fn complete_service_retirement(
        &mut self,
        service_id: u64,
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<ServiceRetirementReport, KernelServiceError> {
        let slot = self
            .supervisor
            .service_slot(service_id)
            .ok_or(InitError::ServiceNotFound)?;
        if slot.state != ServiceLifecycle::Draining {
            return Err(InitError::InvalidStateTransition.into());
        }
        let pos = self
            .bindings
            .as_slice()
            .iter()
            .rposition(|b| b.active && b.instance.service_id == service_id)
            .ok_or(KernelServiceError::ServiceNotLaunched)?;
        let inst = self.bindings.as_slice()[pos].instance;

        // Fail closed BEFORE mutating RegionRuntime/ProcessManager if audit cannot record closure!
        self.supervisor
            .ensure_audit_headroom(slot.manifest.pinned_boot_chain, 1)?;
        self.supervisor.try_reserve_audit(1, budget)?;

        let prev_closed_len = regions.closed_events().len();
        if regions.core.account(inst.kernel_region)?.phase == RegionPhase::Draining {
            regions.step(RegionOp::Finalize(inst.kernel_region), budget)?;
        }
        regions.step(RegionOp::Close(inst.kernel_region), budget)?;
        let closed_event = regions
            .closed_events()
            .get(prev_closed_len)
            .copied()
            .ok_or(KernelServiceError::InvariantViolation(
                "missing RegionClosedEvent after service region closure",
            ))?;

        let _ = processes.exit_process(inst.process_id, RegionOutcome::Faulted, -1)?;
        processes.revoke_grant(inst.grant_id)?;

        let earliest = self.supervisor.complete_region_closure(
            service_id,
            inst.supervisor_region_token,
            now_tick,
            budget,
        )?;

        let mut freed_pages = 0u64;
        if let Some(binding) = self.bindings.get_mut(pos) {
            binding.active = false;
            if let Some(staged) = binding.staged_elf.take() {
                freed_pages = staged.staged_pages;
                release_staged_elf(staged, &mut self.loader_ledger);
            }
            binding.initial_stack = None;
        }

        Ok(ServiceRetirementReport {
            service_id,
            retired_region: inst.kernel_region,
            retired_table: inst.handle_table,
            retired_process: inst.process_id,
            retired_handle: inst.service_mailbox_handle,
            retired_handle_bits: inst.service_handle_bits,
            closed_event,
            freed_staged_pages: freed_pages,
            earliest_restart_tick: Some(earliest),
        })
    }

    /// Cleanly stop a running service, closing its real kernel child region, retiring its
    /// handles, returning its budget to `ROOT_REGION`, exiting its process with code 0, and
    /// freeing its staged ELF64 pages!
    pub fn stop_service_clean(
        &mut self,
        service_id: u64,
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<ServiceRetirementReport, KernelServiceError> {
        let slot = self
            .supervisor
            .service_slot(service_id)
            .ok_or(InitError::ServiceNotFound)?;
        if slot.state != ServiceLifecycle::Ready && slot.state != ServiceLifecycle::Starting {
            return Err(InitError::InvalidStateTransition.into());
        }
        let pos = self
            .bindings
            .as_slice()
            .iter()
            .rposition(|b| b.active && b.instance.service_id == service_id)
            .ok_or(KernelServiceError::ServiceNotLaunched)?;
        let inst = self.bindings.as_slice()[pos].instance;

        // Fail closed BEFORE mutating RegionRuntime/ProcessManager if audit cannot record shutdown!
        self.supervisor
            .ensure_audit_headroom(slot.manifest.pinned_boot_chain, 1)?;
        self.supervisor.try_reserve_audit(1, budget)?;

        let prev_closed_len = regions.closed_events().len();
        if regions.core.account(inst.kernel_region)?.phase == RegionPhase::Open {
            regions.step(RegionOp::Cancel(inst.kernel_region), budget)?;
        }
        if regions.core.account(inst.kernel_region)?.phase == RegionPhase::Closing {
            regions.step(RegionOp::Drain(inst.kernel_region), budget)?;
        }
        if regions.core.account(inst.kernel_region)?.phase == RegionPhase::Draining {
            regions.step(RegionOp::Finalize(inst.kernel_region), budget)?;
        }
        regions.step(RegionOp::Close(inst.kernel_region), budget)?;
        let closed_event = regions
            .closed_events()
            .get(prev_closed_len)
            .copied()
            .ok_or(KernelServiceError::InvariantViolation(
                "missing RegionClosedEvent after clean stop",
            ))?;

        let _ = processes.exit_process(inst.process_id, RegionOutcome::Ok, 0)?;
        processes.revoke_grant(inst.grant_id)?;
        self.supervisor.stop_service(service_id, now_tick, budget)?;

        let mut freed_pages = 0u64;
        if let Some(binding) = self.bindings.get_mut(pos) {
            binding.active = false;
            if let Some(staged) = binding.staged_elf.take() {
                freed_pages = staged.staged_pages;
                release_staged_elf(staged, &mut self.loader_ledger);
            }
            binding.initial_stack = None;
        }

        Ok(ServiceRetirementReport {
            service_id,
            retired_region: inst.kernel_region,
            retired_table: inst.handle_table,
            retired_process: inst.process_id,
            retired_handle: inst.service_mailbox_handle,
            retired_handle_bits: inst.service_handle_bits,
            closed_event,
            freed_staged_pages: freed_pages,
            earliest_restart_tick: None,
        })
    }

    /// Spawn a replacement instance for a retired service after seeded backoff:
    /// re-verifies the sealed `bootfs` ELF64 binary, carves a brand-new child region &
    /// isolated handle table, re-derives attenuated handles from `init`'s retained root object,
    /// and spawns a brand-new `ProcessRecord` with a strictly distinct clone generation!
    #[allow(clippy::too_many_arguments)]
    pub fn restart_service(
        &mut self,
        spec: &KernelServiceLaunchSpec<'_>,
        bootfs: &mut BootfsArchive,
        bootfs_image: &[u8],
        regions: &mut RegionRuntime,
        processes: &mut ProcessManager,
        now_tick: u64,
        budget: &mut AllocBudget,
    ) -> Result<KernelServiceInstance, KernelServiceError> {
        self.launch_or_restart_inner(
            spec,
            bootfs,
            bootfs_image,
            regions,
            processes,
            now_tick,
            true,
            budget,
        )
    }

    /// Cross-subsystem invariant oracle verifying `InitSupervisor`, `RegionRuntime`,
    /// `ProcessManager`, and `LoaderResourceLedger` conservation together!
    pub fn verify_all_invariants(
        &self,
        regions: &RegionRuntime,
        processes: &ProcessManager,
    ) -> Result<(), KernelServiceError> {
        self.supervisor.verify_invariants()?;
        regions.verify_invariants().map_err(|_| {
            KernelServiceError::InvariantViolation("RegionRuntime invariant failed")
        })?;
        processes.verify_invariants()?;

        let mut expected_live_images = 0u64;
        let mut expected_live_pages = 0u64;
        for b in self.bindings.as_slice() {
            if b.active {
                expected_live_images += 1;
                expected_live_pages += b.instance.staged_pages;
            }
        }
        if self.loader_ledger.live_images != expected_live_images
            || self.loader_ledger.live_staged_pages != expected_live_pages
        {
            return Err(KernelServiceError::InvariantViolation(
                "LoaderResourceLedger diverged from active supervised services",
            ));
        }
        Ok(())
    }
}
