//! `NUC.11 G1` (`fos-fn8tz`: `fos-nwsa`, `fos-s8qu`, `fos-ybnd`):
//! Process lifecycle, `process_spawn` with explicit parent region/zone, exact
//! handle-table population (no ambient inheritance), `FOS-INV-12` label floor
//! calculation, `FOS-INV-22` Depot-admitted sealed executable checks, template
//! quiescence admission, `WIPE_ON_CLONE` + alias zeroing, strictly distinct
//! clone generations, and cold-vs-template spawn equivalence (`§7.8`, `§9.4`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::RegionOutcome;
use crate::cx::LabelSet;
use crate::gateway::Personality;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{RegionId, Rights};

pub const MAPPING_BYTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ProcessId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct TemplateId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct GrantId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcessError {
    OutOfMemory,
    ExecutableNotSealedOrAdmitted,
    MissingParentRight,
    ParentRegionNotOpen,
    SpawnTimedOut,
    SpawnCancelled,
    StaleGrant,
    DuplicateHandleSlot,
    InvalidHandleValue,
    InvalidProcess,
    InvalidTemplate,
    MissingSnapshotRight,
    NotSingleThreaded,
    ObligationsInFlight,
    UnresolvedExternalRefs,
    LivePollingQueues,
    BorrowedPages,
    CustodyBindings,
    NoDumpStateForbidden,
    CrossDomainTemplateDenied,
    TemplateLabelFloorViolated,
    TemplatePersonalityMismatch,
    NotDeclaredSnapshotSafe,
    LiveChildrenRemain,
    ProcessAlreadyExited,
    InvariantViolation(&'static str),
}

/// Parent scope target for `process_spawn` (`§7.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpawnParent {
    CallerRegion(RegionId),
    ExplicitRegion {
        region: RegionId,
        has_open_child: bool,
    },
    ZoneRoot {
        zone_id: u64,
        root_region: RegionId,
        has_spawn_in: bool,
    },
}

/// Registered kernel grant that a spawn manifest may place into a child's handle slot (`fos-nwsa`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveGrant {
    pub generation: u64,
    pub object_id: u64,
    pub rights: Rights,
    pub label: LabelSet,
    pub revoked: bool,
}

/// Explicit handle-slot entry in a `SpawnSpec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpawnHandleEntry {
    pub target_slot: usize,
    pub grant_id: GrantId,
    pub expected_gen: u64,
    pub requested_rights: Rights,
}

/// Installed handle inside a spawned process's handle table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessHandle {
    pub slot: usize,
    pub slot_generation: u64,
    pub object_id: u64,
    pub rights: Rights,
    pub label: LabelSet,
}

/// Fixed-size simulated mapping region proving exact byte preservation vs `WIPE_ON_CLONE` zeroing!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessMapping {
    pub va: u64,
    pub backing_id: u64,
    pub wipe_on_clone: bool,
    pub no_dump: bool,
    pub is_alias_of_wipe: bool,
    pub bytes: [u8; MAPPING_BYTES],
}

/// Specification passed to `process_spawn` or `template_spawn` (`§7.8`).
#[derive(Clone, Debug)]
pub struct SpawnSpec<'a> {
    pub executable_digest: u64,
    pub executable_sealed: bool,
    pub depot_admitted: bool,
    pub personality: Personality,
    pub isolation_domain: u64,
    pub parent: SpawnParent,
    pub spawner_label: LabelSet,
    pub derived_cx_label: LabelSet,
    pub args_label: LabelSet,
    pub handles: &'a [SpawnHandleEntry],
    pub mappings: &'a [ProcessMapping],
    pub deadline_ns: u64,
    pub cancelled: bool,
}

/// Kernel-checked quiescence & hygiene state of a process candidate for `template_create` (`§7.8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProcessHygiene {
    pub thread_count: u32,
    pub in_flight_obligations: u32,
    pub unresolved_external_refs: u32,
    pub live_polling_queues: u32,
    pub borrowed_pages: u32,
    pub custody_bindings: u32,
    /// Process's own self-declaration; kernel NEVER trusts this alone!
    pub declared_snapshot_safe: bool,
}

impl Default for ProcessHygiene {
    fn default() -> Self {
        Self {
            thread_count: 1,
            in_flight_obligations: 0,
            unresolved_external_refs: 0,
            live_polling_queues: 0,
            borrowed_pages: 0,
            custody_bindings: 0,
            declared_snapshot_safe: true,
        }
    }
}

#[derive(Debug)]
pub struct ProcessRecord {
    pub id: ProcessId,
    pub parent_region: RegionId,
    pub root_region: RegionId,
    pub personality: Personality,
    pub isolation_domain: u64,
    pub executable_digest: u64,
    pub effective_label: LabelSet,
    pub clone_generation: u64,
    pub handles: FallibleVec<ProcessHandle>,
    pub mappings: FallibleVec<ProcessMapping>,
    pub hygiene: ProcessHygiene,
    pub exit_result: Option<(RegionOutcome, i32)>,
}

#[derive(Debug)]
struct TemplateRecord {
    source_domain: u64,
    executable_digest: u64,
    personality: Personality,
    retained_label_floor: LabelSet,
    mappings: FallibleVec<ProcessMapping>,
}

/// Result of comparing a cold-spawned process against a template-spawned process (`fos-s8qu`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ColdVsTemplateReport {
    pub handles_identical: bool,
    pub unaffected_mappings_identical: bool,
    pub wipe_ranges_all_zero: bool,
    pub labels_identical: bool,
    pub clone_generations_distinct: bool,
}

/// `NUC.11 G1` Process lifecycle, atomic spawn, template, and label-floor manager.
pub struct ProcessManager {
    now_ns: u64,
    next_region_id: RegionId,
    next_clone_gen: u64,
    open_regions: FallibleVec<RegionId>,
    grants: FallibleVec<LiveGrant>,
    processes: FallibleVec<ProcessRecord>,
    templates: FallibleVec<TemplateRecord>,
}

impl ProcessManager {
    pub fn try_new(root_region: RegionId, budget: &mut AllocBudget) -> Result<Self, ProcessError> {
        let mut open_regions = FallibleVec::new();
        open_regions
            .try_push(root_region, budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        Ok(Self {
            now_ns: 0,
            next_region_id: root_region + 1,
            next_clone_gen: 1,
            open_regions,
            grants: FallibleVec::new(),
            processes: FallibleVec::new(),
            templates: FallibleVec::new(),
        })
    }

    pub fn advance_clock(&mut self, now_ns: u64) {
        if now_ns > self.now_ns {
            self.now_ns = now_ns;
        }
    }

    pub fn process_count(&self) -> usize {
        self.processes.len()
    }

    pub fn open_region_count(&self) -> usize {
        self.open_regions.len()
    }

    pub fn process(&self, id: ProcessId) -> Result<&ProcessRecord, ProcessError> {
        self.processes
            .as_slice()
            .get(id.0)
            .ok_or(ProcessError::InvalidProcess)
    }

    pub fn set_hygiene(
        &mut self,
        id: ProcessId,
        hygiene: ProcessHygiene,
    ) -> Result<(), ProcessError> {
        let p = self
            .processes
            .get_mut(id.0)
            .ok_or(ProcessError::InvalidProcess)?;
        p.hygiene = hygiene;
        Ok(())
    }

    /// Seed bytes in an existing process mapping (used in `fos-s8qu` to seed a `WIPE_ON_CLONE` sentinel!).
    pub fn write_mapping_bytes(
        &mut self,
        id: ProcessId,
        mapping_idx: usize,
        fill: u8,
    ) -> Result<(), ProcessError> {
        let p = self
            .processes
            .get_mut(id.0)
            .ok_or(ProcessError::InvalidProcess)?;
        let m = p
            .mappings
            .get_mut(mapping_idx)
            .ok_or(ProcessError::InvalidProcess)?;
        m.bytes = [fill; MAPPING_BYTES];
        Ok(())
    }

    pub fn register_grant(
        &mut self,
        object_id: u64,
        rights: Rights,
        label: LabelSet,
        budget: &mut AllocBudget,
    ) -> Result<(GrantId, u64), ProcessError> {
        let gid = GrantId(self.grants.len());
        self.grants
            .try_push(
                LiveGrant {
                    generation: 1,
                    object_id,
                    rights,
                    label,
                    revoked: false,
                },
                budget,
            )
            .map_err(|_| ProcessError::OutOfMemory)?;
        Ok((gid, 1))
    }

    pub fn revoke_grant(&mut self, gid: GrantId) -> Result<(), ProcessError> {
        let g = self.grants.get_mut(gid.0).ok_or(ProcessError::StaleGrant)?;
        g.revoked = true;
        g.generation += 1;
        Ok(())
    }

    fn resolve_parent_region(&self, parent: SpawnParent) -> Result<RegionId, ProcessError> {
        let reg = match parent {
            SpawnParent::CallerRegion(r) => r,
            SpawnParent::ExplicitRegion {
                region,
                has_open_child,
            } => {
                if !has_open_child {
                    return Err(ProcessError::MissingParentRight);
                }
                region
            }
            SpawnParent::ZoneRoot {
                root_region,
                has_spawn_in,
                ..
            } => {
                if !has_spawn_in {
                    return Err(ProcessError::MissingParentRight);
                }
                root_region
            }
        };
        if !self.open_regions.as_slice().contains(&reg) {
            return Err(ProcessError::ParentRegionNotOpen);
        }
        Ok(reg)
    }

    /// Phase 1: Validate EVERY handle grant & compute `FOS-INV-12` effective label BEFORE mutating state!
    fn validate_manifest_handles(
        &self,
        spec: &SpawnSpec<'_>,
        budget: &mut AllocBudget,
    ) -> Result<(FallibleVec<ProcessHandle>, LabelSet), ProcessError> {
        // Reject duplicate target slots in the manifest!
        for i in 0..spec.handles.len() {
            for j in (i + 1)..spec.handles.len() {
                if spec.handles[i].target_slot == spec.handles[j].target_slot {
                    return Err(ProcessError::DuplicateHandleSlot);
                }
            }
        }
        let mut eff_label = spec
            .spawner_label
            .join(spec.derived_cx_label)
            .join(spec.args_label);
        let mut out = FallibleVec::try_with_capacity(spec.handles.len(), budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        for entry in spec.handles {
            let g = self
                .grants
                .as_slice()
                .get(entry.grant_id.0)
                .ok_or(ProcessError::StaleGrant)?;
            if g.revoked || g.generation != entry.expected_gen {
                return Err(ProcessError::StaleGrant);
            }
            if g.object_id == 0 || !entry.requested_rights.is_subset_of(g.rights) {
                return Err(ProcessError::InvalidHandleValue);
            }
            eff_label = eff_label.join(g.label);
            out.try_push(
                ProcessHandle {
                    slot: entry.target_slot,
                    slot_generation: 1,
                    object_id: g.object_id,
                    rights: entry.requested_rights,
                    label: g.label,
                },
                budget,
            )
            .map_err(|_| ProcessError::OutOfMemory)?;
        }
        Ok((out, eff_label))
    }

    /// Cold `process_spawn` (`fos-nwsa`, `§7.8`, `FOS-INV-12`, `FOS-INV-22`):
    /// validates executable sealing/Depot admission, parent authority, deadline/cancel, and ALL
    /// manifest grants atomically before publishing a process or root region!
    pub fn process_spawn(
        &mut self,
        spec: &SpawnSpec<'_>,
        budget: &mut AllocBudget,
    ) -> Result<ProcessId, ProcessError> {
        if !spec.executable_sealed || !spec.depot_admitted {
            return Err(ProcessError::ExecutableNotSealedOrAdmitted);
        }
        if spec.cancelled {
            return Err(ProcessError::SpawnCancelled);
        }
        if self.now_ns >= spec.deadline_ns {
            return Err(ProcessError::SpawnTimedOut);
        }
        let parent_region = self.resolve_parent_region(spec.parent)?;
        let (handles, eff_label) = self.validate_manifest_handles(spec, budget)?;

        let mut mappings = FallibleVec::try_with_capacity(spec.mappings.len(), budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        for m in spec.mappings {
            mappings
                .try_push(*m, budget)
                .map_err(|_| ProcessError::OutOfMemory)?;
        }

        // Atomic publish of child root region + process record!
        let root_region = self.next_region_id;
        self.open_regions
            .try_push(root_region, budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        let pid = ProcessId(self.processes.len());
        let clone_gen = self.next_clone_gen;
        if self
            .processes
            .try_push(
                ProcessRecord {
                    id: pid,
                    parent_region,
                    root_region,
                    personality: spec.personality,
                    isolation_domain: spec.isolation_domain,
                    executable_digest: spec.executable_digest,
                    effective_label: eff_label,
                    clone_generation: clone_gen,
                    handles,
                    mappings,
                    hygiene: ProcessHygiene::default(),
                    exit_result: None,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.open_regions.pop();
            return Err(ProcessError::OutOfMemory);
        }
        self.next_region_id += 1;
        self.next_clone_gen += 1;
        Ok(pid)
    }

    /// `template_create` (`fos-s8qu`, `§7.8`): enforces kernel quiescence checks (single thread,
    /// 0 obligations, 0 external refs, 0 polling queues, 0 borrowed pages, 0 custody bindings,
    /// 0 `NO_DUMP` mappings) and zeroes EVERY `WIPE_ON_CLONE` mapping and alias!
    pub fn template_create(
        &mut self,
        src_pid: ProcessId,
        caller_has_snapshot_right: bool,
        budget: &mut AllocBudget,
    ) -> Result<TemplateId, ProcessError> {
        if !caller_has_snapshot_right {
            return Err(ProcessError::MissingSnapshotRight);
        }
        let src = self.process(src_pid)?;
        if src.exit_result.is_some() {
            return Err(ProcessError::ProcessAlreadyExited);
        }
        // Kernel checks at quiescence — process's `declared_snapshot_safe` is required AND NEVER
        // bypasses the kernel's own checks!
        if !src.hygiene.declared_snapshot_safe {
            return Err(ProcessError::NotDeclaredSnapshotSafe);
        }
        if src.hygiene.thread_count != 1 {
            return Err(ProcessError::NotSingleThreaded);
        }
        if src.hygiene.in_flight_obligations != 0 {
            return Err(ProcessError::ObligationsInFlight);
        }
        if src.hygiene.unresolved_external_refs != 0 {
            return Err(ProcessError::UnresolvedExternalRefs);
        }
        if src.hygiene.live_polling_queues != 0 {
            return Err(ProcessError::LivePollingQueues);
        }
        if src.hygiene.borrowed_pages != 0 {
            return Err(ProcessError::BorrowedPages);
        }
        if src.hygiene.custody_bindings != 0 {
            return Err(ProcessError::CustodyBindings);
        }
        for m in src.mappings.as_slice() {
            if m.no_dump {
                return Err(ProcessError::NoDumpStateForbidden);
            }
        }

        // Identify all non-zero backing_ids belonging to any `WIPE_ON_CLONE` mapping so EVERY
        // alias of wipe-on-clone storage is zeroed without falsely colliding unbacked (0) regions!
        let mut wiped_backings: FallibleVec<u64> = FallibleVec::new();
        for m in src.mappings.as_slice() {
            if (m.wipe_on_clone || m.is_alias_of_wipe) && m.backing_id != 0 {
                wiped_backings
                    .try_push(m.backing_id, budget)
                    .map_err(|_| ProcessError::OutOfMemory)?;
            }
        }

        let mut snap_mappings = FallibleVec::try_with_capacity(src.mappings.len(), budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        for m in src.mappings.as_slice() {
            let mut copy = *m;
            if copy.wipe_on_clone
                || copy.is_alias_of_wipe
                || (copy.backing_id != 0 && wiped_backings.as_slice().contains(&copy.backing_id))
            {
                copy.bytes = [0u8; MAPPING_BYTES];
                copy.wipe_on_clone = true;
            }
            snap_mappings
                .try_push(copy, budget)
                .map_err(|_| ProcessError::OutOfMemory)?;
        }

        let tid = TemplateId(self.templates.len());
        let src_domain = src.isolation_domain;
        let exec_digest = src.executable_digest;
        let personality = src.personality;
        let floor = src.effective_label;
        self.templates
            .try_push(
                TemplateRecord {
                    source_domain: src_domain,
                    executable_digest: exec_digest,
                    personality,
                    retained_label_floor: floor,
                    mappings: snap_mappings,
                },
                budget,
            )
            .map_err(|_| ProcessError::OutOfMemory)?;
        Ok(tid)
    }

    /// `template_spawn` (`fos-s8qu`, `§7.8`): clones CoW mappings with EVERY `WIPE_ON_CLONE` view
    /// zero-filled, assigns a unique `clone_generation`, issues ONLY handles from `spec` (NEVER
    /// copying handles from the template!), and enforces cross-domain label-floor recheck!
    pub fn template_spawn(
        &mut self,
        tpl_id: TemplateId,
        spec: &SpawnSpec<'_>,
        cross_domain_rechecked: bool,
        budget: &mut AllocBudget,
    ) -> Result<ProcessId, ProcessError> {
        if spec.cancelled {
            return Err(ProcessError::SpawnCancelled);
        }
        if self.now_ns >= spec.deadline_ns {
            return Err(ProcessError::SpawnTimedOut);
        }
        let (source_domain, exec_digest, tpl_personality, retained_label_floor, mapping_count) = {
            let tpl = self
                .templates
                .as_slice()
                .get(tpl_id.0)
                .ok_or(ProcessError::InvalidTemplate)?;
            (
                tpl.source_domain,
                tpl.executable_digest,
                tpl.personality,
                tpl.retained_label_floor,
                tpl.mappings.len(),
            )
        };
        if spec.personality != tpl_personality {
            return Err(ProcessError::TemplatePersonalityMismatch);
        }
        if spec.isolation_domain != source_domain && !cross_domain_rechecked {
            return Err(ProcessError::CrossDomainTemplateDenied);
        }
        let parent_region = self.resolve_parent_region(spec.parent)?;
        let (handles, mut eff_label) = self.validate_manifest_handles(spec, budget)?;
        // Cross-domain or same-domain template reuse MUST respect retained label floor!
        if spec.isolation_domain != source_domain && !eff_label.dominates(retained_label_floor) {
            return Err(ProcessError::TemplateLabelFloorViolated);
        }
        eff_label = eff_label.join(retained_label_floor);

        // Clone mappings fallibly (zero infallible `.clone()`!) while guaranteeing ALL
        // `WIPE_ON_CLONE` & alias ranges are strictly zeroed!
        let mut child_mappings = FallibleVec::try_with_capacity(mapping_count, budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        for m in self.templates.as_slice()[tpl_id.0].mappings.as_slice() {
            let mut copy = *m;
            if copy.wipe_on_clone || copy.is_alias_of_wipe {
                copy.bytes = [0u8; MAPPING_BYTES];
            }
            child_mappings
                .try_push(copy, budget)
                .map_err(|_| ProcessError::OutOfMemory)?;
        }

        let root_region = self.next_region_id;
        self.open_regions
            .try_push(root_region, budget)
            .map_err(|_| ProcessError::OutOfMemory)?;
        let pid = ProcessId(self.processes.len());
        let clone_gen = self.next_clone_gen;
        if self
            .processes
            .try_push(
                ProcessRecord {
                    id: pid,
                    parent_region,
                    root_region,
                    personality: tpl_personality,
                    isolation_domain: spec.isolation_domain,
                    executable_digest: exec_digest,
                    effective_label: eff_label,
                    clone_generation: clone_gen,
                    handles,
                    mappings: child_mappings,
                    hygiene: ProcessHygiene::default(),
                    exit_result: None,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.open_regions.pop();
            return Err(ProcessError::OutOfMemory);
        }
        self.next_region_id += 1;
        self.next_clone_gen += 1;
        Ok(pid)
    }

    /// Exit a process by closing its root region (`§7.8`): first exit code wins; refuses while
    /// any child process spawned under this process's root region is still live!
    pub fn exit_process(
        &mut self,
        pid: ProcessId,
        outcome: RegionOutcome,
        exit_code: i32,
    ) -> Result<(RegionOutcome, i32), ProcessError> {
        let (already, root_reg) = {
            let p = self.process(pid)?;
            (p.exit_result, p.root_region)
        };
        if let Some(prev) = already {
            return Ok(prev);
        }
        if self
            .processes
            .as_slice()
            .iter()
            .any(|child| child.exit_result.is_none() && child.parent_region == root_reg)
        {
            return Err(ProcessError::LiveChildrenRemain);
        }
        if let Some(p) = self.processes.get_mut(pid.0) {
            p.exit_result = Some((outcome, exit_code));
        }
        if let Some(pos) = self
            .open_regions
            .as_slice()
            .iter()
            .position(|&r| r == root_reg)
        {
            let _removed = self
                .open_regions
                .try_swap_remove(pos)
                .expect("open_regions index returned by position() is in bounds");
        }
        Ok((outcome, exit_code))
    }

    /// `fos-s8qu`: Compare a cold-spawned process against a template-spawned process!
    pub fn compare_cold_vs_template(
        &self,
        cold_id: ProcessId,
        tpl_id: ProcessId,
    ) -> Result<ColdVsTemplateReport, ProcessError> {
        let cold = self.process(cold_id)?;
        let tpl = self.process(tpl_id)?;
        let handles_identical = cold.handles.as_slice() == tpl.handles.as_slice();
        let labels_identical = cold.effective_label == tpl.effective_label
            && cold.personality == tpl.personality
            && cold.executable_digest == tpl.executable_digest;
        let clone_generations_distinct = cold.clone_generation != tpl.clone_generation;
        let mut unaffected_mappings_identical = cold.mappings.len() == tpl.mappings.len();
        let mut wipe_ranges_all_zero = true;
        if unaffected_mappings_identical {
            for (cm, tm) in cold.mappings.as_slice().iter().zip(tpl.mappings.as_slice()) {
                if cm.va != tm.va || cm.backing_id != tm.backing_id {
                    unaffected_mappings_identical = false;
                }
                if cm.wipe_on_clone
                    || cm.is_alias_of_wipe
                    || tm.wipe_on_clone
                    || tm.is_alias_of_wipe
                {
                    if tm.bytes != [0u8; MAPPING_BYTES] {
                        wipe_ranges_all_zero = false;
                    }
                } else if cm.bytes != tm.bytes {
                    unaffected_mappings_identical = false;
                }
            }
        }
        Ok(ColdVsTemplateReport {
            handles_identical,
            unaffected_mappings_identical,
            wipe_ranges_all_zero,
            labels_identical,
            clone_generations_distinct,
        })
    }

    /// Region-ownership census & handle-exclusivity oracle (`fos-fn8tz`):
    /// verifies NO path ever created a process outside a region, every live process owns a distinct
    /// open root region under an open parent region, clone generations are strictly unique, and no
    /// exited process retains an open root region!
    pub fn verify_invariants(&self) -> Result<(), ProcessError> {
        for (i, p) in self.processes.as_slice().iter().enumerate() {
            if p.clone_generation == 0 {
                return Err(ProcessError::InvariantViolation(
                    "zero clone_generation on process",
                ));
            }
            let is_open = self.open_regions.as_slice().contains(&p.root_region);
            match p.exit_result {
                None => {
                    if !is_open {
                        return Err(ProcessError::InvariantViolation(
                            "live process lacks an open root region",
                        ));
                    }
                    if !self.open_regions.as_slice().contains(&p.parent_region) {
                        return Err(ProcessError::InvariantViolation(
                            "live process outlived its parent region",
                        ));
                    }
                }
                Some(_) if is_open => {
                    return Err(ProcessError::InvariantViolation(
                        "exited process still holds an open root region",
                    ));
                }
                _ => {}
            }
            for other in &self.processes.as_slice()[(i + 1)..] {
                if p.root_region == other.root_region {
                    return Err(ProcessError::InvariantViolation(
                        "two processes share a root region",
                    ));
                }
                if p.clone_generation == other.clone_generation {
                    return Err(ProcessError::InvariantViolation(
                        "two processes share a clone_generation",
                    ));
                }
            }
        }
        Ok(())
    }
}
