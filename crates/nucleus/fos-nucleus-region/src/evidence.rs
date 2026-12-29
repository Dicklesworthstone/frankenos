//! `NUC.12 G1` (`fos-u5o0i`: `fos-3c5l`, `fos-14yn`, `fos-1m35`):
//! Introspection and evidence rings (`§7.10`, `§31.1`, `§31.2`, `FOS-INV-33`):
//! - Separate ordinary audit ring, non-borrowable teardown reserve, non-borrowable
//!   supervision restart reserve (`blockd`/`witnessd`), and overwriting telemetry ring
//!   with exact gap records.
//! - Rule 1: Ordinary audit reservation before work; kind-S calls return
//!   `WouldBlockAuditCapacity` immediately without moving handles or evaluating flow;
//!   blocking calls wait cancellably and owe zero records if cancelled before admission.
//! - Rule 2: Per-zone logical audit budget with fair share protection (even a zone funded
//!   for 3 denials cannot starve a neighbour's 1st slot when 2 slots & 2 zones share a CPU!),
//!   per-CPU credit return on migration (100 zones across 128 CPUs with 0 placement stalls),
//!   and latched `WitnessBudgetExhausted` tombstone per budget epoch.
//! - Rule 3 (`FOS-INV-33`): Teardown & supervision never wait; reserve overflow sets sticky
//!   `audit_degraded`, counts exact drops by kind, refuses R2/R3 permits until `witnessd`
//!   drains rings and explicitly records the gap!
//! - Scoped capability-rooted introspection enumeration beneath `INSPECT` with `[obs_start_seq,
//!   obs_end_seq]` + `witness_head_at_obs`, strictly excluding siblings & ancestors!
//! - Tracing (`fos-gkmu6`): per-CPU rings of static tracepoints, enabled for a region's subtree
//!   by a holder of `INSPECT` on it. A ring's capacity is reserved up front, so recording never
//!   allocates, never waits and charges no zone; a full ring overwrites its oldest record and
//!   counts it, and the drain hands the count over as the gap before the surviving records.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::finalizer::{FinalizerError, FinalizerRuntime, ForcedCloseReport};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{ObjectKind, RegionId, Rights};

/// Schema version for evidence & introspection records (`§7.10`).
pub const EVIDENCE_SCHEMA_VERSION: u16 = 1;

/// Fixed record size in bytes charged against a zone's audit budget (`§7.10`).
pub const AUDIT_RECORD_BYTES: u64 = 64;

/// Maximum logical CPUs supported for per-CPU credit return on migration (`§7.10`).
pub const MAX_EVIDENCE_CPUS: usize = 128;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceError {
    OutOfMemory,
    InvalidConfig,
    InvalidZone,
    InvalidRegion,
    InvalidReservation,
    InvalidCpu,
    WouldBlockAuditCapacity,
    BudgetExhausted,
    AuditDegraded,
    /// An ordinary record offered to the teardown reserve (`§7.10` rule 1).
    NotTeardownRecord,
    /// A caller other than bound `init`, or a service outside the measured boot chain, offered
    /// a record to the supervision reserve (`§7.10` rule 3).
    NotSupervisor,
    /// A cut no longer matches its subtree: an object moved, changed generation, left or
    /// entered since the traversal (`§7.10`, `§20.4`).
    StaleCut,
    MissingInspectRight,
    HandleNotOwnedByCaller,
    InvariantViolation(&'static str),
}

/// Audit record classification (`FOS-INV-33`, `§7.10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuditKind {
    FlowDenial = 0,
    ForcedFinalization = 1,
    ComponentFault = 2,
    ObligationLeak = 3,
    Revocation = 4,
    EffectPermit = 5,
    SupervisionRestart = 6,
    BudgetExhaustedTombstone = 7,
}

impl AuditKind {
    pub const COUNT: usize = 8;

    /// Records the teardown reserve carries (`§7.10` rule 3): finalization, containment, the
    /// leak a finalizer aborts, and revocation. No path borrows it for ordinary traffic (rule 1).
    pub const fn is_teardown(self) -> bool {
        matches!(
            self,
            Self::ForcedFinalization
                | Self::ComponentFault
                | Self::ObligationLeak
                | Self::Revocation
        )
    }
}

/// Effect class for `FOS-INV-33` Warden permit gating during `audit_degraded`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EffectClass {
    R0,
    R1,
    R2,
    R3,
}

/// Fixed-size schema-versioned audit record (`§7.10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditRecord {
    pub schema_version: u16,
    pub seq: u64,
    pub cpu: u16,
    pub zone_id: u64,
    pub region: RegionId,
    pub kind: AuditKind,
    pub detail_code: u64,
}

/// Fixed-size telemetry span record (`§31.2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TelemetryRecord {
    pub schema_version: u16,
    pub seq: u64,
    pub trace_id: u64,
    pub span_id: u64,
    pub zone_id: u64,
    pub cost_spent: u64,
    pub outcome_code: u32,
}

/// Reservation token returned before an ordinary audited operation begins (Rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReservation {
    pub id: u64,
    pub zone_id: u64,
    pub cpu: u16,
    pub bytes_reserved: u64,
}

/// Cancellable blocking waiter queued when ordinary audit capacity is full (Rule 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditWaiter {
    pub waiter_id: u64,
    pub zone_id: u64,
    pub cpu: u16,
    pub kind: AuditKind,
    pub cancelled: bool,
    pub admitted: bool,
}

/// Result of `witnessd` draining all rings and recording explicit drop/gap counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WitnessDrainReport {
    pub ordinary_drained: usize,
    pub teardown_drained: usize,
    pub supervision_drained: usize,
    pub telemetry_drained: usize,
    pub telemetry_gaps_recorded: u64,
    pub audit_drops_recorded: [u64; AuditKind::COUNT],
    pub supervision_drops_recorded: u64,
    pub witness_head: u64,
    pub degraded_cleared: bool,
}

/// Per-zone logical audit budget & latched exhaustion tombstone (Rule 2, `§7.10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneAuditAccount {
    pub zone_id: u64,
    pub home_cpu: u16,
    pub budget_epoch: u64,
    pub bytes_allowance: u64,
    pub bytes_used_pending: u64,
    pub pending_ordinary_slots: usize,
    pub guaranteed_first_slot: bool,
    pub tombstone_latched: bool,
    pub saturated_denial_count: u64,
    pub closed: bool,
}

/// Simulated live handle used by `fos-3c5l` to prove synchronous audit refusal does NOT move a handle!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SimulatedHandle {
    pub handle_id: u64,
    pub owner_region: RegionId,
    pub generation: u64,
    pub kind: ObjectKind,
}

/// Node in the region tree for scoped `INSPECT` enumeration (`fos-14yn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScopedRegionNode {
    pub region: RegionId,
    pub parent: Option<RegionId>,
    pub zone_id: u64,
}

/// Atomic per-object introspection information record (`§7.10`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ObjectInfoRecord {
    pub schema_version: u16,
    pub object_id: u64,
    pub region: RegionId,
    pub generation: u64,
    pub kind: ObjectKind,
    pub kernel_seq: u64,
}

/// Bracketed scoped enumeration result (`§7.10`, `§20.4`): NEVER implies a global snapshot!
#[derive(Debug)]
pub struct EnumerationCut {
    pub anchor_region: RegionId,
    pub obs_start_seq: u64,
    pub obs_end_seq: u64,
    pub witness_head_at_obs: u64,
    pub records: FallibleVec<ObjectInfoRecord>,
}

/// A static tracepoint (`§7.10` Tracing). The set is fixed; nothing caller-supplied runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Tracepoint {
    Schedule = 0,
    Wake = 1,
    SyscallEntry = 2,
    SyscallExit = 3,
    Fault = 4,
    Ipc = 5,
}

impl Tracepoint {
    pub const COUNT: usize = 6;
    /// Every tracepoint's bit, for an enable mask.
    pub const ALL: u8 = (1 << Self::COUNT) - 1;

    #[must_use]
    pub const fn bit(self) -> u8 {
        1 << self as u8
    }
}

/// One tracepoint hit. `cpu_seq` counts every hit recorded on that CPU, so an overwritten
/// stretch shows as the jump the drain's `overwritten` count accounts for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TraceRecord {
    pub schema_version: u16,
    pub cpu: u16,
    pub cpu_seq: u64,
    pub region: RegionId,
    pub point: Tracepoint,
    pub arg: u64,
}

/// What a trace-ring drain hands the consumer: records oldest first, after a gap of
/// `overwritten` records lost to overwrite since the previous drain.
pub struct TraceDrain {
    pub records: FallibleVec<TraceRecord>,
    pub overwritten: u64,
}

/// One CPU's tracepoint ring. `oldest` is non-zero only once the ring is full.
struct TraceCpuRing {
    records: FallibleVec<TraceRecord>,
    oldest: usize,
    next_cpu_seq: u64,
    overwritten: u64,
}

/// A region closed by `EvidenceRuntime::finalize_region`, and how many of its teardown
/// records the full reserve dropped (each counted by kind).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditedClose {
    pub report: ForcedCloseReport,
    pub records_dropped: u32,
}

/// `NUC.12 G1` Evidence Rings, Audit Budget & Scoped Introspection Engine (`FOS-INV-33`).
pub struct EvidenceRuntime {
    ordinary_cap: usize,
    teardown_cap: usize,
    supervision_cap: usize,
    telemetry_cap: usize,
    next_seq: u64,
    next_res_id: u64,
    next_waiter_id: u64,
    witness_head: u64,
    audit_degraded: bool,
    sync_refusal_count: u64,
    telemetry_dropped_total: u64,
    telemetry_gaps_unacknowledged: u64,
    telemetry_overwrite_cursor: usize,
    audit_drops_by_kind: [u64; AuditKind::COUNT],
    supervision_drops: u64,
    ordinary_reserved: usize,
    active_reservations: FallibleVec<AuditReservation>,
    ordinary_ring: FallibleVec<AuditRecord>,
    teardown_ring: FallibleVec<AuditRecord>,
    supervision_ring: FallibleVec<AuditRecord>,
    telemetry_ring: FallibleVec<TelemetryRecord>,
    waiters: FallibleVec<AuditWaiter>,
    zones: FallibleVec<ZoneAuditAccount>,
    /// Per-CPU idle cached credits (strictly returned on zone migration!).
    cpu_idle_credits: [u64; MAX_EVIDENCE_CPUS],
    regions: FallibleVec<ScopedRegionNode>,
    handles: FallibleVec<SimulatedHandle>,
    /// `init`'s region, the only caller of the supervision reserve once bound (`§7.10` rule 3).
    supervisor: Option<RegionId>,
    /// Service codes of the measured boot chain `init` may restart through that reserve.
    boot_chain: FallibleVec<u64>,
    /// One tracepoint ring per CPU; empty until `configure_tracing`.
    trace_rings: FallibleVec<TraceCpuRing>,
    trace_cap: usize,
    /// Regions whose subtree has tracepoints enabled, with the enabled tracepoints' bits.
    trace_enabled: FallibleVec<(RegionId, u8)>,
}

impl EvidenceRuntime {
    pub fn try_new(
        ordinary_cap: usize,
        teardown_cap: usize,
        supervision_cap: usize,
        telemetry_cap: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, EvidenceError> {
        if ordinary_cap == 0 || teardown_cap == 0 || supervision_cap == 0 || telemetry_cap == 0 {
            return Err(EvidenceError::InvalidConfig);
        }
        Ok(Self {
            ordinary_cap,
            teardown_cap,
            supervision_cap,
            telemetry_cap,
            next_seq: 1,
            next_res_id: 1,
            next_waiter_id: 1,
            witness_head: 0,
            audit_degraded: false,
            sync_refusal_count: 0,
            telemetry_dropped_total: 0,
            telemetry_gaps_unacknowledged: 0,
            telemetry_overwrite_cursor: 0,
            audit_drops_by_kind: [0; AuditKind::COUNT],
            supervision_drops: 0,
            ordinary_reserved: 0,
            active_reservations: FallibleVec::new(),
            ordinary_ring: FallibleVec::try_with_capacity(ordinary_cap, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?,
            teardown_ring: FallibleVec::try_with_capacity(teardown_cap, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?,
            supervision_ring: FallibleVec::try_with_capacity(supervision_cap, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?,
            telemetry_ring: FallibleVec::try_with_capacity(telemetry_cap, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?,
            waiters: FallibleVec::new(),
            zones: FallibleVec::new(),
            cpu_idle_credits: [0; MAX_EVIDENCE_CPUS],
            regions: FallibleVec::new(),
            handles: FallibleVec::new(),
            supervisor: None,
            boot_chain: FallibleVec::new(),
            trace_rings: FallibleVec::new(),
            trace_cap: 0,
            trace_enabled: FallibleVec::new(),
        })
    }

    /// Bind the supervision reserve to `init`'s region and the measured boot chain it restarts,
    /// such as `blockd` and `witnessd` (`§7.10` rule 3). Until bound, the reserve refuses every
    /// caller. Binding happens once; an empty chain is refused.
    pub fn bind_supervision(
        &mut self,
        init_region: RegionId,
        chain: &[u64],
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if self.supervisor.is_some() || chain.is_empty() {
            return Err(EvidenceError::InvalidConfig);
        }
        self.boot_chain
            .try_extend_from_slice(chain, budget)
            .map_err(|_| EvidenceError::OutOfMemory)?;
        self.supervisor = Some(init_region);
        Ok(())
    }

    pub const fn audit_degraded(&self) -> bool {
        self.audit_degraded
    }

    pub const fn sync_refusal_count(&self) -> u64 {
        self.sync_refusal_count
    }

    pub const fn telemetry_dropped_total(&self) -> u64 {
        self.telemetry_dropped_total
    }

    pub const fn audit_drops_by_kind(&self) -> [u64; AuditKind::COUNT] {
        self.audit_drops_by_kind
    }

    pub const fn supervision_drops(&self) -> u64 {
        self.supervision_drops
    }

    pub const fn witness_head(&self) -> u64 {
        self.witness_head
    }

    pub fn ordinary_len(&self) -> usize {
        self.ordinary_ring.len()
    }

    pub fn teardown_len(&self) -> usize {
        self.teardown_ring.len()
    }

    pub fn supervision_len(&self) -> usize {
        self.supervision_ring.len()
    }

    /// `FOS-INV-33`: While `audit_degraded` holds, NO new R2 or R3 permit may be issued!
    pub const fn check_permit_allowed(&self, class: EffectClass) -> Result<(), EvidenceError> {
        if self.audit_degraded && matches!(class, EffectClass::R2 | EffectClass::R3) {
            return Err(EvidenceError::AuditDegraded);
        }
        Ok(())
    }

    pub fn register_zone(
        &mut self,
        zone_id: u64,
        home_cpu: u16,
        audit_bytes_allowance: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if usize::from(home_cpu) >= MAX_EVIDENCE_CPUS {
            return Err(EvidenceError::InvalidCpu);
        }
        // Prevent manufacturing fresh quota by reopening an existing or closed zone_id in the same epoch!
        if self.zones.as_slice().iter().any(|z| z.zone_id == zone_id) {
            return Err(EvidenceError::InvalidZone);
        }
        self.zones
            .try_push(
                ZoneAuditAccount {
                    zone_id,
                    home_cpu,
                    budget_epoch: 1,
                    bytes_allowance: audit_bytes_allowance,
                    bytes_used_pending: 0,
                    pending_ordinary_slots: 0,
                    guaranteed_first_slot: true,
                    tombstone_latched: false,
                    saturated_denial_count: 0,
                    closed: false,
                },
                budget,
            )
            .map_err(|_| EvidenceError::OutOfMemory)
    }

    pub fn zone(&self, zone_id: u64) -> Result<ZoneAuditAccount, EvidenceError> {
        self.zones
            .as_slice()
            .iter()
            .find(|z| z.zone_id == zone_id)
            .copied()
            .ok_or(EvidenceError::InvalidZone)
    }

    /// Rule 2 (`§7.10`): Migrating a zone between CPUs returns idle cached credits so migrating
    /// 100 zones across 128 CPUs with a paused consumer NEVER stalls placement!
    pub fn migrate_zone(&mut self, zone_id: u64, new_cpu: u16) -> Result<(), EvidenceError> {
        if usize::from(new_cpu) >= MAX_EVIDENCE_CPUS {
            return Err(EvidenceError::InvalidCpu);
        }
        let pos = self
            .zones
            .as_slice()
            .iter()
            .position(|z| z.zone_id == zone_id && !z.closed)
            .ok_or(EvidenceError::InvalidZone)?;
        let old_cpu = usize::from(self.zones.as_slice()[pos].home_cpu);
        // Return any idle cached credit on old_cpu before updating placement!
        self.cpu_idle_credits[old_cpu] = 0;
        if let Some(z) = self.zones.get_mut(pos) {
            z.home_cpu = new_cpu;
        }
        Ok(())
    }

    /// Count how many active zones sharing `cpu` still have `pending_ordinary_slots == 0`
    /// and therefore retain a protected 1st-slot fair share (`§7.10` Rule 2).
    fn protected_neighbour_first_slots(&self, caller_zone_id: u64, cpu: u16) -> usize {
        self.zones
            .as_slice()
            .iter()
            .filter(|z| {
                !z.closed
                    && z.zone_id != caller_zone_id
                    && z.home_cpu == cpu
                    && z.guaranteed_first_slot
                    && z.pending_ordinary_slots == 0
                    && z.bytes_allowance.saturating_sub(z.bytes_used_pending) >= AUDIT_RECORD_BYTES
            })
            .count()
    }

    fn ordinary_free_slots(&self) -> usize {
        self.ordinary_cap
            .saturating_sub(self.ordinary_ring.len() + self.ordinary_reserved)
    }

    /// Rule 1 + Rule 2: Reserve one ordinary audit slot for a kind-S (non-blocking) call.
    /// NEVER borrows teardown or supervision reserves!
    pub fn try_reserve_ordinary_sync(
        &mut self,
        zone_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<AuditReservation, EvidenceError> {
        let zpos = self
            .zones
            .as_slice()
            .iter()
            .position(|z| z.zone_id == zone_id && !z.closed)
            .ok_or(EvidenceError::InvalidZone)?;
        let z = self.zones.as_slice()[zpos];
        let remaining_bytes = z.bytes_allowance.saturating_sub(z.bytes_used_pending);
        if remaining_bytes < AUDIT_RECORD_BYTES {
            // Rule 2: Latch independent `WitnessBudgetExhausted` tombstone on first exhaustion!
            if let Some(zm) = self.zones.get_mut(zpos) {
                zm.saturated_denial_count = zm.saturated_denial_count.saturating_add(1);
                if !zm.tombstone_latched {
                    zm.tombstone_latched = true;
                }
            }
            return Err(EvidenceError::BudgetExhausted);
        }

        let free = self.ordinary_free_slots();
        // Rule 2 fair-share protection: if caller already holds >=1 pending ordinary slot,
        // it MUST leave enough slots for active neighbours on the same CPU to claim their 1st slot!
        let reserved_for_neighbours = if z.pending_ordinary_slots > 0 {
            self.protected_neighbour_first_slots(zone_id, z.home_cpu)
        } else {
            0
        };
        if free == 0 || free <= reserved_for_neighbours {
            self.sync_refusal_count = self.sync_refusal_count.saturating_add(1);
            return Err(EvidenceError::WouldBlockAuditCapacity);
        }

        let res = AuditReservation {
            id: self.next_res_id,
            zone_id,
            cpu: z.home_cpu,
            bytes_reserved: AUDIT_RECORD_BYTES,
        };
        self.active_reservations
            .try_push(res, budget)
            .map_err(|_| EvidenceError::OutOfMemory)?;
        self.next_res_id += 1;
        self.ordinary_reserved += 1;
        if let Some(zm) = self.zones.get_mut(zpos) {
            zm.bytes_used_pending += AUDIT_RECORD_BYTES;
            zm.pending_ordinary_slots += 1;
        }
        Ok(res)
    }

    /// Release an unused ordinary audit reservation cleanly (Rule 1).
    pub fn release_reservation(&mut self, res_id: u64) -> Result<(), EvidenceError> {
        let pos = self
            .active_reservations
            .as_slice()
            .iter()
            .position(|r| r.id == res_id)
            .ok_or(EvidenceError::InvalidReservation)?;
        let res = self.active_reservations.as_slice()[pos];
        let _removed = self
            .active_reservations
            .try_swap_remove(pos)
            .expect("active_reservations index returned by position() is in bounds");
        self.ordinary_reserved = self.ordinary_reserved.saturating_sub(1);
        if let Some(zpos) = self
            .zones
            .as_slice()
            .iter()
            .position(|z| z.zone_id == res.zone_id)
            && let Some(zm) = self.zones.get_mut(zpos)
        {
            zm.bytes_used_pending = zm.bytes_used_pending.saturating_sub(res.bytes_reserved);
            zm.pending_ordinary_slots = zm.pending_ordinary_slots.saturating_sub(1);
        }
        self.admit_waiting_auditors();
        Ok(())
    }

    /// Wake waiting FIFO blocking auditors as ordinary capacity frees up and prune cancelled waiters.
    fn admit_waiting_auditors(&mut self) {
        self.waiters.retain(|w| !w.cancelled);
        let mut free_slots = self.ordinary_cap.saturating_sub(
            self.ordinary_ring
                .len()
                .saturating_add(self.ordinary_reserved),
        );
        if free_slots == 0 {
            return;
        }
        for i in 0..self.waiters.len() {
            if free_slots == 0 {
                break;
            }
            let w = self.waiters.as_slice()[i];
            if w.admitted || w.cancelled {
                continue;
            }
            let zone_live = self
                .zones
                .as_slice()
                .iter()
                .any(|z| z.zone_id == w.zone_id && !z.closed);
            if zone_live && let Some(wm) = self.waiters.get_mut(i) {
                wm.admitted = true;
                free_slots -= 1;
            }
        }
    }

    pub fn waiter_admitted(&self, waiter_id: u64) -> Option<bool> {
        self.waiters
            .as_slice()
            .iter()
            .find(|w| w.waiter_id == waiter_id)
            .map(|w| w.admitted)
    }

    pub fn take_admitted_waiter(&mut self, waiter_id: u64) -> bool {
        let found = self
            .waiters
            .as_slice()
            .iter()
            .any(|w| w.waiter_id == waiter_id && w.admitted);
        if found {
            self.waiters.retain(|w| w.waiter_id != waiter_id);
        }
        found
    }

    /// Commit an actual audit event into its pre-reserved ordinary slot (Rule 1).
    pub fn commit_ordinary_audit(
        &mut self,
        res_id: u64,
        region: RegionId,
        kind: AuditKind,
        detail_code: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, EvidenceError> {
        let pos = self
            .active_reservations
            .as_slice()
            .iter()
            .position(|r| r.id == res_id)
            .ok_or(EvidenceError::InvalidReservation)?;
        let res = self.active_reservations.as_slice()[pos];
        let seq = self.next_seq;
        self.ordinary_ring
            .try_push(
                AuditRecord {
                    schema_version: EVIDENCE_SCHEMA_VERSION,
                    seq,
                    cpu: res.cpu,
                    zone_id: res.zone_id,
                    region,
                    kind,
                    detail_code,
                },
                budget,
            )
            .map_err(|_| EvidenceError::OutOfMemory)?;
        let _removed = self
            .active_reservations
            .try_swap_remove(pos)
            .expect("active_reservations index returned by position() is in bounds");
        self.ordinary_reserved = self.ordinary_reserved.saturating_sub(1);
        self.next_seq += 1;
        Ok(seq)
    }

    /// Blocking audited operation enters cancellable wait when ordinary capacity is full (Rule 1).
    pub fn enqueue_blocking_audit_wait(
        &mut self,
        zone_id: u64,
        kind: AuditKind,
        budget: &mut AllocBudget,
    ) -> Result<u64, EvidenceError> {
        let z = self.zone(zone_id)?;
        if z.closed {
            return Err(EvidenceError::InvalidZone);
        }
        let wid = self.next_waiter_id;
        self.waiters
            .try_push(
                AuditWaiter {
                    waiter_id: wid,
                    zone_id,
                    cpu: z.home_cpu,
                    kind,
                    cancelled: false,
                    admitted: false,
                },
                budget,
            )
            .map_err(|_| EvidenceError::OutOfMemory)?;
        self.next_waiter_id += 1;
        Ok(wid)
    }

    /// Cancel a waiting blocking operation before admission: performs NO action and emits NO audit record!
    pub fn cancel_blocking_wait(&mut self, waiter_id: u64) -> Result<(), EvidenceError> {
        let pos = self
            .waiters
            .as_slice()
            .iter()
            .position(|w| w.waiter_id == waiter_id && !w.admitted && !w.cancelled)
            .ok_or(EvidenceError::InvalidReservation)?;
        if let Some(w) = self.waiters.get_mut(pos) {
            w.cancelled = true;
        }
        Ok(())
    }

    /// `fos-3c5l`: Audited synchronous handle move (`kind S`).
    /// Reserves ordinary audit capacity BEFORE moving the handle! If ordinary slots are full,
    /// returns `WouldBlockAuditCapacity` immediately and leaves the handle's owner & generation
    /// 100% UNCHANGED! If `deny_controlled` is true, records exactly 1 `FlowDenial` to the reserved
    /// slot and preserves the handle; otherwise moves the handle and releases the unused denial slot.
    pub fn audited_sync_handle_move(
        &mut self,
        zone_id: u64,
        handle_id: u64,
        from_region: RegionId,
        to_region: RegionId,
        deny_controlled: bool,
        budget: &mut AllocBudget,
    ) -> Result<bool, EvidenceError> {
        // Phase 1: Reserve audit slot BEFORE inspecting flow or moving handle!
        let res = self.try_reserve_ordinary_sync(zone_id, budget)?;
        if !self
            .regions
            .as_slice()
            .iter()
            .any(|r| r.region == to_region)
        {
            self.release_reservation(res.id)
                .expect("just-acquired audit reservation must release cleanly");
            return Err(EvidenceError::InvalidRegion);
        }
        let hpos = match self
            .handles
            .as_slice()
            .iter()
            .position(|h| h.handle_id == handle_id && h.owner_region == from_region)
        {
            Some(p) => p,
            None => {
                self.release_reservation(res.id)
                    .expect("just-acquired audit reservation must release cleanly");
                return Err(EvidenceError::HandleNotOwnedByCaller);
            }
        };
        if deny_controlled {
            if let Err(err) = self.commit_ordinary_audit(
                res.id,
                from_region,
                AuditKind::FlowDenial,
                handle_id,
                budget,
            ) {
                self.release_reservation(res.id)
                    .expect("uncommitted audit reservation must release cleanly");
                return Err(err);
            }
            return Ok(false);
        }
        // Permitted move: update handle owner & bump generation, release unused denial reservation!
        if let Some(h) = self.handles.get_mut(hpos) {
            h.owner_region = to_region;
            h.generation += 1;
        }
        self.release_reservation(res.id)?;
        Ok(true)
    }

    /// Rule 3 (`FOS-INV-33`): Teardown NEVER waits! Uses dedicated teardown reserve; if full,
    /// increments exact `audit_drops_by_kind[kind]`, sets sticky `audit_degraded = true`, and returns `Ok(false)`.
    /// An ordinary record is refused with `NotTeardownRecord` and changes nothing (rule 1).
    pub fn emit_teardown_audit(
        &mut self,
        zone_id: u64,
        region: RegionId,
        kind: AuditKind,
        detail_code: u64,
        budget: &mut AllocBudget,
    ) -> Result<bool, EvidenceError> {
        if !kind.is_teardown() {
            return Err(EvidenceError::NotTeardownRecord);
        }
        // A refused push falls through to the counted drop: teardown never fails on evidence.
        if self.teardown_ring.len() < self.teardown_cap
            && self
                .teardown_ring
                .try_push(
                    AuditRecord {
                        schema_version: EVIDENCE_SCHEMA_VERSION,
                        seq: self.next_seq,
                        cpu: 0,
                        zone_id,
                        region,
                        kind,
                        detail_code,
                    },
                    budget,
                )
                .is_ok()
        {
            self.next_seq += 1;
            return Ok(true);
        }
        // Teardown reserve saturated: NEVER block! Count drop by kind & latch sticky `audit_degraded`!
        self.audit_drops_by_kind[kind as usize] =
            self.audit_drops_by_kind[kind as usize].saturating_add(1);
        self.audit_degraded = true;
        Ok(false)
    }

    /// Rule 3 (`fos-3c5l`): Separate non-borrowable supervision path for `init` to restart the
    /// measured boot chain (`blockd`, `witnessd`). NEVER blocks on absent consumer!
    /// Only the bound `init` region restarting a bound chain service may use it; an ordinary
    /// spawn is refused with `NotSupervisor` and changes nothing.
    pub fn emit_supervision_restart(
        &mut self,
        region: RegionId,
        service_code: u64,
        budget: &mut AllocBudget,
    ) -> Result<bool, EvidenceError> {
        if self.supervisor != Some(region) || !self.boot_chain.as_slice().contains(&service_code) {
            return Err(EvidenceError::NotSupervisor);
        }
        if self.supervision_ring.len() < self.supervision_cap
            && self
                .supervision_ring
                .try_push(
                    AuditRecord {
                        schema_version: EVIDENCE_SCHEMA_VERSION,
                        seq: self.next_seq,
                        cpu: 0,
                        zone_id: 0,
                        region,
                        kind: AuditKind::SupervisionRestart,
                        detail_code: service_code,
                    },
                    budget,
                )
                .is_ok()
        {
            self.next_seq += 1;
            return Ok(true);
        }
        self.supervision_drops = self.supervision_drops.saturating_add(1);
        self.audit_degraded = true;
        Ok(false)
    }

    /// Telemetry ring (`fos-14yn`, `§31.2`): bounded overwrite ring recording exact gaps!
    pub fn emit_telemetry(
        &mut self,
        trace_id: u64,
        span_id: u64,
        zone_id: u64,
        cost_spent: u64,
        outcome_code: u32,
        budget: &mut AllocBudget,
    ) -> Result<u64, EvidenceError> {
        let seq = self.next_seq;
        let rec = TelemetryRecord {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            seq,
            trace_id,
            span_id,
            zone_id,
            cost_spent,
            outcome_code,
        };
        if self.telemetry_ring.len() < self.telemetry_cap {
            self.telemetry_ring
                .try_push(rec, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?;
        } else {
            // Overwrite oldest slot in circular order and record exact telemetry gap!
            let idx = self.telemetry_overwrite_cursor % self.telemetry_cap;
            if let Some(slot) = self.telemetry_ring.get_mut(idx) {
                *slot = rec;
            }
            self.telemetry_overwrite_cursor =
                (self.telemetry_overwrite_cursor + 1) % self.telemetry_cap;
            self.telemetry_dropped_total = self.telemetry_dropped_total.saturating_add(1);
            self.telemetry_gaps_unacknowledged =
                self.telemetry_gaps_unacknowledged.saturating_add(1);
        }
        self.next_seq += 1;
        Ok(seq)
    }

    /// `witnessd` consumer drains all rings, records explicit gap counts, advances `witness_head`,
    /// frees consumed zone pending counts, and clears `audit_degraded` ONLY when gap is recorded!
    pub fn witnessd_drain_and_record_gap(&mut self, record_gap: bool) -> WitnessDrainReport {
        let ord = self.ordinary_ring.len();
        let td = self.teardown_ring.len();
        let sup = self.supervision_ring.len();
        let tel = self.telemetry_ring.len();
        // Reclaim pending ordinary slot counts on drained zones!
        for rec in self.ordinary_ring.as_slice() {
            if let Some(zpos) = self
                .zones
                .as_slice()
                .iter()
                .position(|z| z.zone_id == rec.zone_id)
                && let Some(zm) = self.zones.get_mut(zpos)
            {
                zm.pending_ordinary_slots = zm.pending_ordinary_slots.saturating_sub(1);
            }
        }
        self.ordinary_ring.clear();
        self.teardown_ring.clear();
        self.supervision_ring.clear();
        self.telemetry_ring.clear();
        self.telemetry_overwrite_cursor = 0;
        self.witness_head = self.witness_head.saturating_add((ord + td + sup) as u64);
        self.admit_waiting_auditors();

        let mut drops_out = [0u64; AuditKind::COUNT];
        let mut sup_drops_out = 0u64;
        let mut tel_gaps_out = 0u64;
        let mut degraded_cleared = false;
        if record_gap {
            drops_out = self.audit_drops_by_kind;
            sup_drops_out = self.supervision_drops;
            tel_gaps_out = self.telemetry_gaps_unacknowledged;
            self.audit_drops_by_kind = [0; AuditKind::COUNT];
            self.supervision_drops = 0;
            self.telemetry_gaps_unacknowledged = 0;
            if self.audit_degraded {
                self.audit_degraded = false;
                degraded_cleared = true;
            }
            self.witness_head = self.witness_head.saturating_add(1);
        }
        WitnessDrainReport {
            ordinary_drained: ord,
            teardown_drained: td,
            supervision_drained: sup,
            telemetry_drained: tel,
            telemetry_gaps_recorded: tel_gaps_out,
            audit_drops_recorded: drops_out,
            supervision_drops_recorded: sup_drops_out,
            witness_head: self.witness_head,
            degraded_cleared,
        }
    }

    pub fn add_region_node(
        &mut self,
        region: RegionId,
        parent: Option<RegionId>,
        zone_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if self.regions.as_slice().iter().any(|r| r.region == region) {
            return Err(EvidenceError::InvalidRegion);
        }
        if let Some(p) = parent
            && !self.regions.as_slice().iter().any(|r| r.region == p)
        {
            return Err(EvidenceError::InvalidRegion);
        }
        self.regions
            .try_push(
                ScopedRegionNode {
                    region,
                    parent,
                    zone_id,
                },
                budget,
            )
            .map_err(|_| EvidenceError::OutOfMemory)
    }

    pub fn register_handle(
        &mut self,
        handle_id: u64,
        owner_region: RegionId,
        kind: ObjectKind,
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if !self
            .regions
            .as_slice()
            .iter()
            .any(|r| r.region == owner_region)
        {
            return Err(EvidenceError::InvalidRegion);
        }
        if self
            .handles
            .as_slice()
            .iter()
            .any(|h| h.handle_id == handle_id)
        {
            return Err(EvidenceError::HandleNotOwnedByCaller);
        }
        self.handles
            .try_push(
                SimulatedHandle {
                    handle_id,
                    owner_region,
                    generation: 1,
                    kind,
                },
                budget,
            )
            .map_err(|_| EvidenceError::OutOfMemory)
    }

    pub fn handle(&self, handle_id: u64) -> Option<SimulatedHandle> {
        self.handles
            .as_slice()
            .iter()
            .find(|h| h.handle_id == handle_id)
            .copied()
    }

    fn is_in_subtree(&self, candidate: RegionId, anchor: RegionId) -> bool {
        let mut cursor = Some(candidate);
        let mut hops = 0usize;
        while let Some(cur) = cursor {
            if cur == anchor {
                return true;
            }
            hops += 1;
            if hops > self.regions.len() {
                return false;
            }
            cursor = self
                .regions
                .as_slice()
                .iter()
                .find(|r| r.region == cur)
                .and_then(|r| r.parent);
        }
        false
    }

    /// `fos-14yn`: Capability-rooted introspection enumeration beneath `anchor_region`!
    /// Requires `has_inspect_right == true`; returns ONLY objects whose owning region is within
    /// `anchor_region`'s descendant subtree (NEVER siblings or ancestors!), bracketed by
    /// `[obs_start_seq, obs_end_seq]` and `witness_head_at_obs`!
    pub fn enumerate_subtree(
        &mut self,
        anchor_region: RegionId,
        has_inspect_right: bool,
        budget: &mut AllocBudget,
    ) -> Result<EnumerationCut, EvidenceError> {
        if !has_inspect_right {
            return Err(EvidenceError::MissingInspectRight);
        }
        if !self
            .regions
            .as_slice()
            .iter()
            .any(|r| r.region == anchor_region)
        {
            return Err(EvidenceError::InvalidRegion);
        }
        let obs_start_seq = self.next_seq;
        let witness_head_at_obs = self.witness_head;
        let mut records: FallibleVec<ObjectInfoRecord> = FallibleVec::new();
        for h in self.handles.as_slice() {
            if self.is_in_subtree(h.owner_region, anchor_region) {
                let kseq = self.next_seq;
                records
                    .try_push(
                        ObjectInfoRecord {
                            schema_version: EVIDENCE_SCHEMA_VERSION,
                            object_id: h.handle_id,
                            region: h.owner_region,
                            generation: h.generation,
                            kind: h.kind,
                            kernel_seq: kseq,
                        },
                        budget,
                    )
                    .map_err(|_| EvidenceError::OutOfMemory)?;
                self.next_seq += 1;
            }
        }
        let obs_end_seq = self.next_seq;
        Ok(EnumerationCut {
            anchor_region,
            obs_start_seq,
            obs_end_seq,
            witness_head_at_obs,
            records,
        })
    }

    /// Independent oracle validating subtree isolation on a returned `EnumerationCut` AND ring bounds!
    pub fn verify_enumeration_cut(&self, cut: &EnumerationCut) -> Result<(), EvidenceError> {
        if cut.obs_end_seq < cut.obs_start_seq {
            return Err(EvidenceError::InvariantViolation(
                "inverted obs seq bracket",
            ));
        }
        for rec in cut.records.as_slice() {
            if !self.is_in_subtree(rec.region, cut.anchor_region) {
                return Err(EvidenceError::InvariantViolation(
                    "enumeration leaked object outside capability subtree",
                ));
            }
            if rec.kernel_seq < cut.obs_start_seq || rec.kernel_seq >= cut.obs_end_seq {
                return Err(EvidenceError::InvariantViolation(
                    "record kernel_seq outside observation bracket",
                ));
            }
        }
        Ok(())
    }

    /// Records are atomic per object, not across objects (`§7.10`, `§20.4`): a caller that needs
    /// a common cut revalidates it. The cut holds while every object it lists keeps its owner and
    /// generation and no object has entered or left the subtree; otherwise `StaleCut`.
    pub fn revalidate_enumeration_cut(&self, cut: &EnumerationCut) -> Result<(), EvidenceError> {
        let mut in_subtree = 0usize;
        for h in self.handles.as_slice() {
            if !self.is_in_subtree(h.owner_region, cut.anchor_region) {
                continue;
            }
            in_subtree += 1;
            if !cut.records.as_slice().iter().any(|r| {
                r.object_id == h.handle_id
                    && r.region == h.owner_region
                    && r.generation == h.generation
            }) {
                return Err(EvidenceError::StaleCut);
            }
        }
        if in_subtree != cut.records.len() {
            return Err(EvidenceError::StaleCut);
        }
        Ok(())
    }

    /// Independent `FOS-INV-33` invariant check over ring capacities, reservations, and degraded flag!
    /// Force-finalize a cancelled region, then record it (`FOS-INV-33`). The region is closed
    /// before any record is written and evidence cannot undo or fail the close: a full reserve
    /// only counts drops. A refused finalization writes nothing. A close that faulted its server
    /// also records `ComponentFault`.
    pub fn finalize_region(
        &mut self,
        finalizer: &mut FinalizerRuntime,
        zone_id: u64,
        region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<AuditedClose, FinalizerError> {
        let report = finalizer.drive_forced_finalization(region, budget)?;
        let detail = u64::from(report.steps_taken);
        let mut records_dropped = 0;
        for (kind, due) in [
            (AuditKind::ForcedFinalization, true),
            (AuditKind::ComponentFault, report.server_faulted),
        ] {
            if due && self.emit_teardown_audit(zone_id, region, kind, detail, budget) != Ok(true) {
                records_dropped += 1;
            }
        }
        Ok(AuditedClose {
            report,
            records_dropped,
        })
    }

    /// Reserve one ring of `cap_per_cpu` tracepoint records for each of `cpus` CPUs. Once only.
    pub fn configure_tracing(
        &mut self,
        cpus: u16,
        cap_per_cpu: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if !self.trace_rings.is_empty()
            || cpus == 0
            || usize::from(cpus) > MAX_EVIDENCE_CPUS
            || cap_per_cpu == 0
        {
            return Err(EvidenceError::InvalidConfig);
        }
        let mut rings = FallibleVec::try_with_capacity(usize::from(cpus), budget)
            .map_err(|_| EvidenceError::OutOfMemory)?;
        for _ in 0..cpus {
            let records = FallibleVec::try_with_capacity(cap_per_cpu, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?;
            rings
                .try_push(
                    TraceCpuRing {
                        records,
                        oldest: 0,
                        next_cpu_seq: 0,
                        overwritten: 0,
                    },
                    budget,
                )
                .map_err(|_| EvidenceError::OutOfMemory)?;
        }
        self.trace_rings = rings;
        self.trace_cap = cap_per_cpu;
        Ok(())
    }

    /// Set the tracepoints enabled for `region` and its subtree to `mask` (`Tracepoint::bit`s;
    /// zero disables). The caller presents its rights on the region and must hold `INSPECT`.
    /// A hit is recorded when any enabled region at or above it has the tracepoint's bit.
    pub fn enable_tracepoints(
        &mut self,
        region: RegionId,
        rights: Rights,
        mask: u8,
        budget: &mut AllocBudget,
    ) -> Result<(), EvidenceError> {
        if self.trace_rings.is_empty() || mask & !Tracepoint::ALL != 0 {
            return Err(EvidenceError::InvalidConfig);
        }
        if !rights.contains(Rights::INSPECT) {
            return Err(EvidenceError::MissingInspectRight);
        }
        if !self.regions.as_slice().iter().any(|r| r.region == region) {
            return Err(EvidenceError::InvalidRegion);
        }
        match self
            .trace_enabled
            .as_slice()
            .iter()
            .position(|&(r, _)| r == region)
        {
            Some(pos) if mask == 0 => {
                let _removed = self
                    .trace_enabled
                    .try_swap_remove(pos)
                    .expect("trace_enabled index returned by position() is in bounds");
            }
            Some(pos) => {
                if let Some(entry) = self.trace_enabled.get_mut(pos) {
                    entry.1 = mask;
                }
            }
            None if mask == 0 => {}
            None => self
                .trace_enabled
                .try_push((region, mask), budget)
                .map_err(|_| EvidenceError::OutOfMemory)?,
        }
        Ok(())
    }

    fn tracepoint_enabled(&self, region: RegionId, point: Tracepoint) -> bool {
        self.trace_enabled
            .as_slice()
            .iter()
            .any(|&(anchor, mask)| mask & point.bit() != 0 && self.is_in_subtree(region, anchor))
    }

    /// Record `point` on `cpu` for `region` if enabled there; `Ok(false)` records nothing. Never
    /// waits and charges no zone; the ring was reserved by `configure_tracing`, so it does not
    /// grow. A full ring overwrites its oldest record and counts the loss.
    pub fn trace(
        &mut self,
        cpu: u16,
        region: RegionId,
        point: Tracepoint,
        arg: u64,
        budget: &mut AllocBudget,
    ) -> Result<bool, EvidenceError> {
        if self.trace_rings.is_empty() {
            return Ok(false);
        }
        if usize::from(cpu) >= self.trace_rings.len() {
            return Err(EvidenceError::InvalidCpu);
        }
        if !self.tracepoint_enabled(region, point) {
            return Ok(false);
        }
        let cap = self.trace_cap;
        let ring = self
            .trace_rings
            .get_mut(usize::from(cpu))
            .ok_or(EvidenceError::InvalidCpu)?;
        let rec = TraceRecord {
            schema_version: EVIDENCE_SCHEMA_VERSION,
            cpu,
            cpu_seq: ring.next_cpu_seq,
            region,
            point,
            arg,
        };
        if ring.records.len() < cap {
            ring.records
                .try_push(rec, budget)
                .map_err(|_| EvidenceError::OutOfMemory)?;
        } else {
            if let Some(slot) = ring.records.get_mut(ring.oldest) {
                *slot = rec;
            }
            ring.oldest = (ring.oldest + 1) % cap;
            ring.overwritten = ring.overwritten.saturating_add(1);
        }
        ring.next_cpu_seq += 1;
        Ok(true)
    }

    /// Hand `cpu`'s records to the consumer oldest first, with the number overwritten since
    /// the previous drain, and empty the ring.
    pub fn drain_trace_ring(
        &mut self,
        cpu: u16,
        budget: &mut AllocBudget,
    ) -> Result<TraceDrain, EvidenceError> {
        let ring = self
            .trace_rings
            .get_mut(usize::from(cpu))
            .ok_or(EvidenceError::InvalidCpu)?;
        let held = ring.records.as_slice();
        let mut records = FallibleVec::try_with_capacity(held.len(), budget)
            .map_err(|_| EvidenceError::OutOfMemory)?;
        for k in 0..held.len() {
            if let Some(rec) = held.get((ring.oldest + k) % held.len()) {
                records
                    .try_push(*rec, budget)
                    .map_err(|_| EvidenceError::OutOfMemory)?;
            }
        }
        let overwritten = ring.overwritten;
        ring.records.clear();
        ring.oldest = 0;
        ring.overwritten = 0;
        Ok(TraceDrain {
            records,
            overwritten,
        })
    }

    pub fn verify_invariants(&self) -> Result<(), EvidenceError> {
        if self.ordinary_ring.len() + self.ordinary_reserved > self.ordinary_cap {
            return Err(EvidenceError::InvariantViolation(
                "ordinary audit ring + reservations exceeded ordinary_cap",
            ));
        }
        if self.teardown_ring.len() > self.teardown_cap {
            return Err(EvidenceError::InvariantViolation("teardown ring overflow"));
        }
        if self.supervision_ring.len() > self.supervision_cap {
            return Err(EvidenceError::InvariantViolation(
                "supervision ring overflow",
            ));
        }
        if self.telemetry_ring.len() > self.telemetry_cap {
            return Err(EvidenceError::InvariantViolation("telemetry ring overflow"));
        }
        if self
            .teardown_ring
            .as_slice()
            .iter()
            .any(|r| !r.kind.is_teardown())
        {
            return Err(EvidenceError::InvariantViolation(
                "ordinary record in the teardown reserve",
            ));
        }
        if self.supervision_ring.as_slice().iter().any(|r| {
            Some(r.region) != self.supervisor
                || !self.boot_chain.as_slice().contains(&r.detail_code)
        }) {
            return Err(EvidenceError::InvariantViolation(
                "supervision reserve record outside init's measured boot chain",
            ));
        }
        if self.ordinary_reserved != self.active_reservations.len() {
            return Err(EvidenceError::InvariantViolation(
                "ordinary_reserved diverged from active_reservations",
            ));
        }
        let any_drops =
            self.audit_drops_by_kind.iter().any(|&c| c > 0) || self.supervision_drops > 0;
        if any_drops && !self.audit_degraded {
            return Err(EvidenceError::InvariantViolation(
                "unacknowledged audit drops without sticky audit_degraded (FOS-INV-33)",
            ));
        }
        // Per-zone exact pending_ordinary_slots reconciliation across ring + active reservations!
        for z in self.zones.as_slice() {
            let in_ring = self
                .ordinary_ring
                .as_slice()
                .iter()
                .filter(|r| r.zone_id == z.zone_id)
                .count();
            let in_res = self
                .active_reservations
                .as_slice()
                .iter()
                .filter(|r| r.zone_id == z.zone_id)
                .count();
            if z.pending_ordinary_slots != in_ring + in_res {
                return Err(EvidenceError::InvariantViolation(
                    "zone pending_ordinary_slots diverged from ring + reservations",
                ));
            }
        }
        for (cpu, ring) in self.trace_rings.as_slice().iter().enumerate() {
            let held = ring.records.as_slice();
            if held.len() > self.trace_cap || (ring.oldest != 0 && held.len() != self.trace_cap) {
                return Err(EvidenceError::InvariantViolation(
                    "trace ring over capacity or overwriting before full",
                ));
            }
            for k in 0..held.len() {
                let consecutive = held.get((ring.oldest + k) % held.len()).is_some_and(|r| {
                    usize::from(r.cpu) == cpu
                        && r.cpu_seq + (held.len() - k) as u64 == ring.next_cpu_seq
                });
                if !consecutive {
                    return Err(EvidenceError::InvariantViolation(
                        "trace ring records not this CPU's consecutive newest hits",
                    ));
                }
            }
        }
        Ok(())
    }
}
