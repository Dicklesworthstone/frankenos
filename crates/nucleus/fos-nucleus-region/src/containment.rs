//! `NUC.16 G1` (`fos-eq97v`: `fos-gr32`, `fos-b94g`, `fos-r340`, `fos-d7z2`,
//! `fos-elkm`, `fos-l3u0`):
//! Fault containment for in-kernel components (`§7.9`, `§14.2`, `FOS-INV-48`):
//! - Per-instance isolated arenas with distinct protection keys (NEVER sharing a
//!   single protection key across concurrently reachable arenas!) and core handle
//!   hold lists (`fos-gr32`), reclaiming partial ledger acquisitions exactly once
//!   without leaking or double-releasing and preserving sibling arenas.
//! - Instance-owned sleeping locks with queued sibling waiters and priority
//!   inheritance (`fos-b94g`): faulting a lock owner atomically aborts all locks,
//!   wakes every queued waiter with `InstanceFaulted`, forbids reacquisition by
//!   surviving threads, and clears every inheritance record.
//! - Bidirectional stack/root trampoline mediation (`fos-r340`): interruptible at
//!   every pivot step in both directions (`EnterComponent` / `ExitToCore`), always
//!   resuming on a protected continuation with forbidden-access sentinel rejection
//!   for any foreign instance arena.
//! - Nested handler timeout during core mutation (`fos-d7z2`): at `core_depth > 0`,
//!   either completes the core mutation safely before retirement OR escalates to
//!   a `CoreFaultCrashpack` without ever exposing partial state.
//! - Panic, stack overflow, and watchdog expiry at `core_depth == 0` (`fos-elkm`):
//!   atomically marks ONLY the faulted instance `Faulted`, denies entry, cancels
//!   its region with zero user grace, stops siblings by rendezvous, restores exact
//!   heap/hold-list/budget baselines, leaves other zones untouched, and enforces
//!   the static component lint set rejecting recursion, shared statics, and
//!   unbounded loops!
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{RegionId, RegionPhase};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct InstanceId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ContainmentError {
    OutOfMemory,
    InvalidInstance,
    InvalidThread,
    InvalidLock,
    DuplicateProtectionKey,
    InstanceFaulted,
    CrossArenaAccessDenied,
    CoreFaultEscalated,
    LintRejected(&'static str),
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstanceState {
    Active,
    Faulted,
    Retired,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ComponentFaultKind {
    Panic,
    StackOverflow,
    WatchdogExpiry,
    HandlerTimeout,
}

/// Trampoline pivot step in either direction (`fos-r340`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PivotStep {
    CoreSide,
    SwitchingToComponentStack,
    SwitchingProtectionKey,
    ComponentSide,
    RestoringCoreKey,
    RestoringCoreStack,
}

/// Core handle / arena frame entry on an instance's hold list (`fos-gr32`, `FOS-INV-48`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HoldEntry {
    pub hold_id: u64,
    pub instance: InstanceId,
    pub core_ref_id: u64,
    pub pages: u64,
    /// Two-phase ledger publication flag: distinguishes committed holds from interrupted partial holds!
    pub committed_to_ledger: bool,
    pub release_count: u32,
}

/// Sleeping lock owned by a component instance (`fos-b94g`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstanceLock {
    pub lock_id: u64,
    pub instance: InstanceId,
    pub owner_thread: Option<u64>,
    pub aborted: bool,
    pub inherited_priority: Option<u8>,
}

/// Thread executing inside or waiting on a component instance (`fos-b94g`, `fos-d7z2`, `fos-r340`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentThread {
    pub thread_id: u64,
    pub instance: InstanceId,
    pub core_depth: u32,
    pub core_mutation_in_progress: bool,
    pub pivot: PivotStep,
    pub waiting_on_lock: Option<u64>,
    pub woken_with_fault: bool,
    pub stopped_at_rendezvous: bool,
    pub protected_continuation_pc: u64,
}

/// Per-instance isolated arena & protection-key record (`fos-gr32`, `fos-elkm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentInstance {
    pub id: InstanceId,
    pub region: RegionId,
    pub region_phase: RegionPhase,
    pub protection_key: u16,
    pub arena_base: u64,
    pub arena_pages: u64,
    pub heap_bytes_allocated: u64,
    pub budget_remaining: u64,
    pub state: InstanceState,
    pub fault_kind: Option<ComponentFaultKind>,
}

/// Core-fault crashpack emitted when a fault or unresolvable timeout strikes at `core_depth > 0`!
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoreFaultCrashpack {
    pub instance: InstanceId,
    pub thread_id: u64,
    pub core_depth: u32,
    pub kind: ComponentFaultKind,
    pub partial_state_exposed: bool,
}

/// Static component lint input (`fos-elkm`: rejects recursion, shared statics, unbounded loops!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComponentLintProfile {
    pub has_recursion: bool,
    pub has_shared_mutable_static: bool,
    pub has_unbounded_loop: bool,
}

/// Check the mandatory component lint set (`NUC.16` acceptance criterion).
pub const fn check_component_lint(profile: ComponentLintProfile) -> Result<(), ContainmentError> {
    if profile.has_recursion {
        return Err(ContainmentError::LintRejected(
            "recursion forbidden in component",
        ));
    }
    if profile.has_shared_mutable_static {
        return Err(ContainmentError::LintRejected(
            "shared mutable static forbidden in component",
        ));
    }
    if profile.has_unbounded_loop {
        return Err(ContainmentError::LintRejected(
            "unbounded loop forbidden in component",
        ));
    }
    Ok(())
}

/// `NUC.16 G1` Component Fault Containment & Arena Isolation Runtime (`FOS-INV-48`).
pub struct ContainmentRuntime {
    page_size: u64,
    baseline_free_frames: u64,
    current_free_frames: u64,
    next_hold_id: u64,
    instances: FallibleVec<ComponentInstance>,
    holds: FallibleVec<HoldEntry>,
    locks: FallibleVec<InstanceLock>,
    threads: FallibleVec<ComponentThread>,
    crashpacks: FallibleVec<CoreFaultCrashpack>,
    core_state_version: u64,
    core_state_dirty: bool,
}

impl ContainmentRuntime {
    pub fn new(total_frames: u64) -> Self {
        Self::with_page_size(total_frames, fos_frame_sync::PAGE_SIZE)
    }

    pub fn with_page_size(total_frames: u64, page_size: u64) -> Self {
        let page_size = if page_size == fos_frame_sync::PAGE_SIZE_4K
            || page_size == fos_frame_sync::PAGE_SIZE_16K
        {
            page_size
        } else {
            fos_frame_sync::PAGE_SIZE
        };
        Self {
            page_size,
            baseline_free_frames: total_frames,
            current_free_frames: total_frames,
            next_hold_id: 1,
            instances: FallibleVec::new(),
            holds: FallibleVec::new(),
            locks: FallibleVec::new(),
            threads: FallibleVec::new(),
            crashpacks: FallibleVec::new(),
            core_state_version: 1,
            core_state_dirty: false,
        }
    }

    pub const fn page_size(&self) -> u64 {
        self.page_size
    }

    pub const fn current_free_frames(&self) -> u64 {
        self.current_free_frames
    }

    pub const fn baseline_free_frames(&self) -> u64 {
        self.baseline_free_frames
    }

    pub const fn core_state_dirty(&self) -> bool {
        self.core_state_dirty
    }

    pub fn crashpacks(&self) -> &[CoreFaultCrashpack] {
        self.crashpacks.as_slice()
    }

    pub fn instance(&self, id: InstanceId) -> Result<ComponentInstance, ContainmentError> {
        self.instances
            .as_slice()
            .get(id.0)
            .copied()
            .ok_or(ContainmentError::InvalidInstance)
    }

    pub fn thread(&self, tid: u64) -> Result<ComponentThread, ContainmentError> {
        self.threads
            .as_slice()
            .iter()
            .find(|t| t.thread_id == tid)
            .copied()
            .ok_or(ContainmentError::InvalidThread)
    }

    pub fn lock(&self, lock_id: u64) -> Result<InstanceLock, ContainmentError> {
        self.locks
            .as_slice()
            .iter()
            .find(|l| l.lock_id == lock_id)
            .copied()
            .ok_or(ContainmentError::InvalidLock)
    }

    /// `fos-gr32`: Create an isolated component instance with a DISTINCT protection key (refuses
    /// sharing a key with any active concurrently reachable instance!) and dedicated arena frames.
    pub fn create_instance(
        &mut self,
        region: RegionId,
        protection_key: u16,
        arena_base: u64,
        arena_pages: u64,
        budget_grant: u64,
        budget: &mut AllocBudget,
    ) -> Result<InstanceId, ContainmentError> {
        if protection_key == 0
            || arena_pages == 0
            || self.instances.as_slice().iter().any(|inst| {
                inst.state == InstanceState::Active && inst.protection_key == protection_key
            })
        {
            return Err(ContainmentError::DuplicateProtectionKey);
        }
        if arena_base == 0 || !arena_base.is_multiple_of(self.page_size) {
            return Err(ContainmentError::CrossArenaAccessDenied);
        }
        let Some(arena_bytes) = arena_pages.checked_mul(self.page_size) else {
            return Err(ContainmentError::CrossArenaAccessDenied);
        };
        let Some(arena_end) = arena_base.checked_add(arena_bytes) else {
            return Err(ContainmentError::CrossArenaAccessDenied);
        };
        if self.instances.as_slice().iter().any(|inst| {
            if inst.state != InstanceState::Active {
                return false;
            }
            let Some(other_bytes) = inst.arena_pages.checked_mul(self.page_size) else {
                return true;
            };
            let Some(other_end) = inst.arena_base.checked_add(other_bytes) else {
                return true;
            };
            arena_base < other_end && inst.arena_base < arena_end
        }) {
            return Err(ContainmentError::CrossArenaAccessDenied);
        }
        if self.current_free_frames < arena_pages {
            return Err(ContainmentError::OutOfMemory);
        }
        let id = InstanceId(self.instances.len());
        self.instances
            .try_push(
                ComponentInstance {
                    id,
                    region,
                    region_phase: RegionPhase::Open,
                    protection_key,
                    arena_base,
                    arena_pages,
                    heap_bytes_allocated: 0,
                    budget_remaining: budget_grant,
                    state: InstanceState::Active,
                    fault_kind: None,
                },
                budget,
            )
            .map_err(|_| ContainmentError::OutOfMemory)?;
        self.current_free_frames -= arena_pages;
        Ok(id)
    }

    pub fn register_thread(
        &mut self,
        thread_id: u64,
        instance: InstanceId,
        protected_continuation_pc: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), ContainmentError> {
        let inst = self.instance(instance)?;
        if inst.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        if self
            .threads
            .as_slice()
            .iter()
            .any(|t| t.thread_id == thread_id)
        {
            return Err(ContainmentError::InvalidThread);
        }
        self.threads
            .try_push(
                ComponentThread {
                    thread_id,
                    instance,
                    core_depth: 0,
                    core_mutation_in_progress: false,
                    pivot: PivotStep::ComponentSide,
                    waiting_on_lock: None,
                    woken_with_fault: false,
                    stopped_at_rendezvous: false,
                    protected_continuation_pc,
                },
                budget,
            )
            .map_err(|_| ContainmentError::OutOfMemory)
    }

    /// `fos-gr32`: Two-phase hold acquisition (`committed_to_ledger = false` simulates an NMI cut
    /// mid-acquisition during ledger publication!). Reclaim releases BOTH committed and partial
    /// holds EXACTLY ONCE!
    pub fn acquire_hold(
        &mut self,
        instance: InstanceId,
        core_ref_id: u64,
        pages: u64,
        complete_ledger_publish: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, ContainmentError> {
        let inst = self.instance(instance)?;
        if inst.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        if self.current_free_frames < pages {
            return Err(ContainmentError::OutOfMemory);
        }
        #[cfg(feature = "lab-seed-4096-charge")]
        let charge_unit = fos_frame_sync::PAGE_SIZE_4K;
        #[cfg(not(feature = "lab-seed-4096-charge"))]
        let charge_unit = self.page_size;
        let hold_bytes = pages
            .checked_mul(charge_unit)
            .ok_or(ContainmentError::OutOfMemory)?;
        let next_heap = inst
            .heap_bytes_allocated
            .checked_add(hold_bytes)
            .ok_or(ContainmentError::OutOfMemory)?;
        let hid = self.next_hold_id;
        self.holds
            .try_push(
                HoldEntry {
                    hold_id: hid,
                    instance,
                    core_ref_id,
                    pages,
                    committed_to_ledger: complete_ledger_publish,
                    release_count: 0,
                },
                budget,
            )
            .map_err(|_| ContainmentError::OutOfMemory)?;
        self.next_hold_id += 1;
        self.current_free_frames -= pages;
        if let Some(im) = self.instances.get_mut(instance.0) {
            im.heap_bytes_allocated = next_heap;
        }
        Ok(hid)
    }

    /// `fos-b94g`: Create and acquire/wait on an instance-owned sleeping lock with priority inheritance.
    pub fn create_lock(
        &mut self,
        lock_id: u64,
        instance: InstanceId,
        budget: &mut AllocBudget,
    ) -> Result<(), ContainmentError> {
        let inst = self.instance(instance)?;
        if inst.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        if self.locks.as_slice().iter().any(|l| l.lock_id == lock_id) {
            return Err(ContainmentError::InvalidLock);
        }
        self.locks
            .try_push(
                InstanceLock {
                    lock_id,
                    instance,
                    owner_thread: None,
                    aborted: false,
                    inherited_priority: None,
                },
                budget,
            )
            .map_err(|_| ContainmentError::OutOfMemory)
    }

    pub fn lock_acquire_or_wait(
        &mut self,
        lock_id: u64,
        thread_id: u64,
        waiter_priority: u8,
    ) -> Result<bool, ContainmentError> {
        let lpos = self
            .locks
            .as_slice()
            .iter()
            .position(|l| l.lock_id == lock_id)
            .ok_or(ContainmentError::InvalidLock)?;
        let l = self.locks.as_slice()[lpos];
        if l.aborted || self.instance(l.instance)?.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        let tpos = self
            .threads
            .as_slice()
            .iter()
            .position(|t| t.thread_id == thread_id)
            .ok_or(ContainmentError::InvalidThread)?;
        if self.threads.as_slice()[tpos].instance != l.instance {
            return Err(ContainmentError::CrossArenaAccessDenied);
        }
        if self.threads.as_slice()[tpos].stopped_at_rendezvous {
            return Err(ContainmentError::InstanceFaulted);
        }
        if l.owner_thread == Some(thread_id)
            || self.threads.as_slice()[tpos].waiting_on_lock.is_some()
        {
            return Err(ContainmentError::InvalidLock);
        }
        if l.owner_thread.is_none() {
            if let Some(lm) = self.locks.get_mut(lpos) {
                lm.owner_thread = Some(thread_id);
            }
            return Ok(true);
        }
        // Contended: enqueue waiter and record priority inheritance boost!
        if let Some(lm) = self.locks.get_mut(lpos) {
            lm.inherited_priority = Some(match lm.inherited_priority {
                Some(cur) => cur.min(waiter_priority),
                None => waiter_priority,
            });
        }
        if let Some(tm) = self.threads.get_mut(tpos) {
            tm.waiting_on_lock = Some(lock_id);
        }
        Ok(false)
    }

    /// `fos-r340`: Interrupt a bidirectional stack/key pivot at any step -> resolves deterministically
    /// to the thread's protected continuation PC and verifies forbidden-access sentinel isolation!
    pub fn interrupt_pivot(
        &mut self,
        thread_id: u64,
        step: PivotStep,
        attempted_target_instance: InstanceId,
    ) -> Result<u64, ContainmentError> {
        let tpos = self
            .threads
            .as_slice()
            .iter()
            .position(|t| t.thread_id == thread_id)
            .ok_or(ContainmentError::InvalidThread)?;
        let t = self.threads.as_slice()[tpos];
        let home = self.instance(t.instance)?;
        if home.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        let target = self.instance(attempted_target_instance)?;
        // Forbidden-access sentinel: a thread can NEVER touch another instance's arena or key!
        if attempted_target_instance != t.instance || target.protection_key != home.protection_key {
            return Err(ContainmentError::CrossArenaAccessDenied);
        }
        // Any interrupted pivot step in either direction unwinds cleanly back to CoreSide!
        let _ = step;
        if let Some(tm) = self.threads.get_mut(tpos) {
            tm.pivot = PivotStep::CoreSide;
        }
        Ok(t.protected_continuation_pc)
    }

    /// `fos-d7z2`: Begin a nested core mutation (`core_depth += 1`, `core_mutation_in_progress = true`).
    pub fn enter_core_mutation(&mut self, thread_id: u64) -> Result<(), ContainmentError> {
        let tpos = self
            .threads
            .as_slice()
            .iter()
            .position(|t| t.thread_id == thread_id)
            .ok_or(ContainmentError::InvalidThread)?;
        let t = self.threads.as_slice()[tpos];
        if t.stopped_at_rendezvous || self.instance(t.instance)?.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        if let Some(tm) = self.threads.get_mut(tpos) {
            tm.core_depth += 1;
            tm.core_mutation_in_progress = true;
        }
        self.core_state_dirty = true;
        Ok(())
    }

    /// `fos-d7z2`: Race a nested handler timeout against an active core mutation!
    /// If `can_finish_safely == true`, finishes the core mutation cleanly BEFORE retiring the instance
    /// (zero partial core state exposed!). Otherwise escalates atomically to a `CoreFaultCrashpack`
    /// while fencing core state (zero partial state exposed!).
    pub fn expire_nested_handler_during_core(
        &mut self,
        thread_id: u64,
        can_finish_safely: bool,
        budget: &mut AllocBudget,
    ) -> Result<bool, ContainmentError> {
        let tpos = self
            .threads
            .as_slice()
            .iter()
            .position(|t| t.thread_id == thread_id)
            .ok_or(ContainmentError::InvalidThread)?;
        let t = self.threads.as_slice()[tpos];
        if self.instance(t.instance)?.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        if t.core_depth == 0 {
            self.inject_component_fault(
                t.instance,
                thread_id,
                ComponentFaultKind::HandlerTimeout,
                budget,
            )?;
            return Ok(true);
        }
        let sibling_in_core = self
            .threads
            .as_slice()
            .iter()
            .any(|th| th.instance == t.instance && th.thread_id != thread_id && th.core_depth > 0);
        if can_finish_safely && t.core_depth == 1 && !sibling_in_core {
            // Complete core mutation atomically, restore clean core state, THEN retire instance!
            self.core_state_version += 1;
            if let Some(tm) = self.threads.get_mut(tpos) {
                tm.core_mutation_in_progress = false;
                tm.core_depth -= 1;
            }
            self.core_state_dirty = self
                .threads
                .as_slice()
                .iter()
                .any(|th| th.core_mutation_in_progress);
            self.retire_faulted_instance(t.instance, ComponentFaultKind::HandlerTimeout);
            return Ok(true);
        }
        // Unrecoverable fault/expiry at non-zero core depth -> emit CoreFaultCrashpack, NEVER expose partial state!
        self.crashpacks
            .try_push(
                CoreFaultCrashpack {
                    instance: t.instance,
                    thread_id,
                    core_depth: t.core_depth,
                    kind: ComponentFaultKind::HandlerTimeout,
                    partial_state_exposed: false,
                },
                budget,
            )
            .map_err(|_| ContainmentError::OutOfMemory)?;
        for i in 0..self.threads.len() {
            if self.threads.as_slice()[i].instance == t.instance
                && let Some(tm) = self.threads.get_mut(i)
            {
                tm.core_depth = 0;
                tm.core_mutation_in_progress = false;
            }
        }
        self.core_state_dirty = self
            .threads
            .as_slice()
            .iter()
            .any(|th| th.core_mutation_in_progress);
        Err(ContainmentError::CoreFaultEscalated)
    }

    fn retire_faulted_instance(&mut self, instance: InstanceId, kind: ComponentFaultKind) {
        // 1. Mark instance Faulted, cancel its region with zero grace, abort all locks & wake waiters!
        for i in 0..self.locks.len() {
            if self.locks.as_slice()[i].instance == instance
                && let Some(lm) = self.locks.get_mut(i)
            {
                lm.aborted = true;
                lm.owner_thread = None;
                lm.inherited_priority = None;
            }
        }
        for i in 0..self.threads.len() {
            if self.threads.as_slice()[i].instance == instance
                && let Some(tm) = self.threads.get_mut(i)
            {
                if tm.waiting_on_lock.is_some() {
                    tm.waiting_on_lock = None;
                    tm.woken_with_fault = true;
                }
                tm.stopped_at_rendezvous = true;
            }
        }
        // 2. Reclaim EVERY hold (both committed & interrupted partial acquisitions!) EXACTLY ONCE!
        let mut reclaimed_pages = 0u64;
        for i in 0..self.holds.len() {
            let h = self.holds.as_slice()[i];
            if h.instance == instance && h.release_count == 0 {
                reclaimed_pages += h.pages;
                if let Some(hm) = self.holds.get_mut(i) {
                    hm.release_count = 1;
                }
            }
        }
        // 3. Reclaim instance's arena pages and transition instance to Retired / Closed!
        let arena_pages = self
            .instances
            .as_slice()
            .get(instance.0)
            .map_or(0, |im| im.arena_pages);
        if let Some(im) = self.instances.get_mut(instance.0) {
            im.fault_kind = Some(kind);
            im.state = InstanceState::Retired;
            im.region_phase = RegionPhase::Closed;
            im.heap_bytes_allocated = 0;
            im.arena_pages = 0;
        }
        self.current_free_frames += reclaimed_pages + arena_pages;
    }

    /// `fos-elkm` + `fos-b94g` + `fos-gr32`: Inject Panic / StackOverflow / WatchdogExpiry!
    /// At `core_depth == 0`, retires ONLY `instance`, restoring exact frame/heap/hold baselines while
    /// leaving sibling instances 100% untouched. At `core_depth > 0`, emits a `CoreFaultCrashpack`!
    pub fn inject_component_fault(
        &mut self,
        instance: InstanceId,
        thread_id: u64,
        kind: ComponentFaultKind,
        budget: &mut AllocBudget,
    ) -> Result<(), ContainmentError> {
        let inst = self.instance(instance)?;
        if inst.state != InstanceState::Active {
            return Err(ContainmentError::InstanceFaulted);
        }
        let t = self.thread(thread_id)?;
        if t.instance != instance {
            return Err(ContainmentError::CrossArenaAccessDenied);
        }
        let max_instance_core_depth = self
            .threads
            .as_slice()
            .iter()
            .filter(|th| th.instance == instance)
            .map(|th| th.core_depth)
            .max()
            .unwrap_or(0);
        if t.core_depth > 0 || max_instance_core_depth > 0 {
            self.crashpacks
                .try_push(
                    CoreFaultCrashpack {
                        instance,
                        thread_id,
                        core_depth: t.core_depth.max(max_instance_core_depth),
                        kind,
                        partial_state_exposed: false,
                    },
                    budget,
                )
                .map_err(|_| ContainmentError::OutOfMemory)?;
            for i in 0..self.threads.len() {
                if self.threads.as_slice()[i].instance == instance
                    && let Some(tm) = self.threads.get_mut(i)
                {
                    tm.core_depth = 0;
                    tm.core_mutation_in_progress = false;
                }
            }
            self.core_state_dirty = self
                .threads
                .as_slice()
                .iter()
                .any(|th| th.core_mutation_in_progress);
            return Err(ContainmentError::CoreFaultEscalated);
        }
        self.retire_faulted_instance(instance, kind);
        Ok(())
    }

    /// Independent `FOS-INV-48` containment & baseline oracle:
    /// verifies ZERO double-releases, ZERO leaked frames/holds on retired instances, ZERO live locks
    /// or inheritance records on retired instances, and EXACT frame conservation!
    pub fn verify_invariants(&self) -> Result<(), ContainmentError> {
        let mut live_frames = 0u64;
        for inst in self.instances.as_slice() {
            if inst.state == InstanceState::Active {
                live_frames += inst.arena_pages;
                let mut held_pages = 0u64;
                for h in self.holds.as_slice() {
                    if h.instance == inst.id && h.release_count == 0 {
                        held_pages = held_pages
                            .checked_add(h.pages)
                            .ok_or(ContainmentError::InvariantViolation("held page overflow"))?;
                    }
                }
                let expected_bytes = held_pages
                    .checked_mul(self.page_size)
                    .ok_or(ContainmentError::InvariantViolation("held byte overflow"))?;
                if inst.heap_bytes_allocated != expected_bytes {
                    return Err(ContainmentError::InvariantViolation(
                        "instance heap byte charge diverged from active page size (Plan §6.9)",
                    ));
                }
            } else {
                if inst.arena_pages != 0 || inst.heap_bytes_allocated != 0 {
                    return Err(ContainmentError::InvariantViolation(
                        "retired instance leaked arena or heap storage (FOS-INV-48)",
                    ));
                }
                if inst.region_phase != RegionPhase::Closed {
                    return Err(ContainmentError::InvariantViolation(
                        "retired instance region not Closed",
                    ));
                }
            }
        }
        for h in self.holds.as_slice() {
            if h.release_count > 1 {
                return Err(ContainmentError::InvariantViolation(
                    "core hold released more than once (FOS-INV-48)",
                ));
            }
            let inst = self.instance(h.instance)?;
            if inst.state != InstanceState::Active && h.release_count != 1 {
                return Err(ContainmentError::InvariantViolation(
                    "retired instance left unreleased hold (FOS-INV-48)",
                ));
            }
            if h.release_count == 0 {
                live_frames += h.pages;
            }
        }
        for l in self.locks.as_slice() {
            let inst = self.instance(l.instance)?;
            if inst.state != InstanceState::Active
                && (!l.aborted || l.owner_thread.is_some() || l.inherited_priority.is_some())
            {
                return Err(ContainmentError::InvariantViolation(
                    "retired instance retained active lock or inheritance record",
                ));
            }
        }
        if self.current_free_frames + live_frames != self.baseline_free_frames {
            return Err(ContainmentError::InvariantViolation(
                "frame baseline conservation violated after component faults (FOS-INV-48)",
            ));
        }
        Ok(())
    }
}
