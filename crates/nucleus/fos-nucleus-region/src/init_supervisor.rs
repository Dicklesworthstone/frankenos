//! `RTM.07 G1` (`fos-i83f3`: `fos-k82z`, `fos-psn9`, `fos-5jsv`):
//! Sealed `init` Service Supervision Tree, Startup Graph Cycle Refusal,
//! Non-Overlapping Crash-Only Restart (`FOS-INV-04`), Seeded Back-Off (`FOS-INV-09`),
//! Non-Borrowable Audit Reserve (§7.10), and Bounded G1 Volatile Serial Audit Sink (§17.3).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::bootfs::blake3_hash;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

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
            indegree.try_push(0, budget).map_err(|_| InitError::OutOfMemory)?;
            emitted.try_push(false, budget).map_err(|_| InitError::OutOfMemory)?;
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
            plan.try_push(uid, budget).map_err(|_| InitError::OutOfMemory)?;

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
        if slot.state != ServiceLifecycle::Stopped && slot.state != ServiceLifecycle::Closed {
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
        let _ = self.emit_audit(
            now_tick,
            service_id,
            region_id,
            AuditEventKind::ServiceStart,
            slot.manifest.pinned_boot_chain,
            budget,
        )?;
        self.next_region_id += 1;

        let granted = slot.manifest.capability_rights_mask & self.root_rights_mask;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Starting;
            sm.active_region_id = region_id;
            sm.active_instances = 1;
            sm.granted_rights_mask = granted;
            sm.start_count += 1;
            sm.last_start_tick = now_tick;
            if sm.active_instances > sm.max_concurrent_instances {
                sm.max_concurrent_instances = sm.active_instances;
            }
        }
        Ok(region_id)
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
        if slot.state == ServiceLifecycle::Stopped || slot.state == ServiceLifecycle::Closed {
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
    pub fn compute_backoff_ticks(
        &self,
        manifest: &ServiceManifest,
        attempt: u32,
    ) -> u64 {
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
                let _ = self.emit_audit(
                    now_tick,
                    service_id,
                    0,
                    AuditEventKind::RecoveryModeEntered,
                    true,
                    budget,
                );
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
        self.next_region_id += 1;

        let granted = slot.manifest.capability_rights_mask & self.root_rights_mask;
        if let Some(sm) = self.services.get_mut(pos) {
            sm.state = ServiceLifecycle::Starting;
            sm.active_region_id = new_region_id;
            sm.active_instances = 1;
            sm.granted_rights_mask = granted;
            sm.start_count += 1;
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
                && (slot.state == ServiceLifecycle::Ready || slot.state == ServiceLifecycle::Starting)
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
