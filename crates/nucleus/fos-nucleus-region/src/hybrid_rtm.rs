//! `RTM.01 G1` (`fos-y1h26`: `fos-pq3p`, `fos-zl1b`, `fos-g9o8`):
//! Hybrid Process Support — Native Control-Page Cancellation Dispatch,
//! Pure-Linux Isolation, and `clone` / `fork` / `vfork` Control-Page Generation
//! & Pre-`exec` Gateway Fencing (`§14.6`, `§17.1`, `FOS-INV-04`, `FOS-INV-10`,
//! `FOS-INV-11`, `FOS-INV-12`, `FOS-INV-14`):
//! - Cancels a Hybrid worker parked on native work and wakes it strictly through
//!   its current `(control_page_id, control_gen)` without granting pure Linux
//!   processes native gateway or control-page access (`fos-pq3p`).
//! - Probes the first child TLS read after `fork`, requiring a brand-new
//!   `control_page_id` and strictly higher `control_gen` distinct from the
//!   parent, and strictly fences native gateway access on `vfork` children until
//!   `exec` completes (`fos-zl1b`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use crate::graft_tier0::ProcessPersona;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HybridError {
    OutOfMemory,
    DuplicateWorker,
    WorkerNotFound,
    PureLinuxGatewayDenied,
    VforkGatewayFencedBeforeExec,
    ParentSuspendedInVfork,
    StaleControlGeneration,
    InvalidTransition,
    InvariantViolation(&'static str),
}

/// Kernel-owned per-thread control page descriptor (`fos-pq3p`, `fos-zl1b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ControlPageSlot {
    pub control_page_id: u64,
    pub generation: u64,
    pub owner_pid: u64,
    pub owner_tid: u64,
    pub cancel_pending: bool,
    pub woken_count: u32,
    pub gateway_fenced: bool,
    pub retired: bool,
}

/// Hybrid or PureLinux worker thread state (`RTM.01 G1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HybridWorker {
    pub pid: u64,
    pub tid: u64,
    pub persona: ProcessPersona,
    pub parked_on_native: bool,
    pub suspended_for_vfork: bool,
    pub vfork_parent_pid: Option<u64>,
    pub vfork_exec_completed: bool,
    pub control_page_id: u64,
    pub control_gen: u64,
    pub tls_tp: u64,
    pub tls_sentinel: u64,
    pub first_tls_read_gen: Option<u64>,
}

/// Result of probing a child's first TLS read after `fork` (`fos-zl1b`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChildTlsProbe {
    pub tls_tp: u64,
    pub tls_sentinel: u64,
    pub control_page_id: u64,
    pub control_gen: u64,
}

/// `RTM.01 G1` Hybrid Process & Control-Page Supervision Runtime.
pub struct HybridRuntime {
    page_size: u64,
    next_control_page_id: u64,
    next_control_gen: u64,
    next_tls_tp: u64,
    workers: FallibleVec<HybridWorker>,
    control_pages: FallibleVec<ControlPageSlot>,
    /// Exact `(child_pid, child_tid, parent_pid, parent_tid)` waiters for vfork resume.
    vfork_waiters: FallibleVec<(u64, u64, u64, u64)>,
}

impl HybridRuntime {
    pub const fn new() -> Self {
        Self::with_page_size(fos_frame_sync::PAGE_SIZE)
    }

    pub const fn with_page_size(page_size: u64) -> Self {
        let page_size = if page_size == fos_frame_sync::PAGE_SIZE_4K
            || page_size == fos_frame_sync::PAGE_SIZE_16K
        {
            page_size
        } else {
            fos_frame_sync::PAGE_SIZE
        };
        Self {
            page_size,
            next_control_page_id: 1,
            next_control_gen: 1,
            next_tls_tp: 0x0000_7000_0000_0000 + page_size,
            workers: FallibleVec::new(),
            control_pages: FallibleVec::new(),
            vfork_waiters: FallibleVec::new(),
        }
    }

    pub const fn page_size(&self) -> u64 {
        self.page_size
    }

    pub fn worker(&self, pid: u64, tid: u64) -> Result<HybridWorker, HybridError> {
        self.workers
            .as_slice()
            .iter()
            .find(|w| w.pid == pid && w.tid == tid)
            .copied()
            .ok_or(HybridError::WorkerNotFound)
    }

    pub fn control_page(&self, control_page_id: u64) -> Result<ControlPageSlot, HybridError> {
        self.control_pages
            .as_slice()
            .iter()
            .find(|c| c.control_page_id == control_page_id)
            .copied()
            .ok_or(HybridError::WorkerNotFound)
    }

    fn worker_pos(&self, pid: u64, tid: u64) -> Result<usize, HybridError> {
        self.workers
            .as_slice()
            .iter()
            .position(|w| w.pid == pid && w.tid == tid)
            .ok_or(HybridError::WorkerNotFound)
    }

    fn control_pos(&self, control_page_id: u64) -> Result<usize, HybridError> {
        self.control_pages
            .as_slice()
            .iter()
            .position(|c| c.control_page_id == control_page_id)
            .ok_or(HybridError::WorkerNotFound)
    }

    fn alloc_control_page(
        &mut self,
        owner_pid: u64,
        owner_tid: u64,
        gateway_fenced: bool,
        budget: &mut AllocBudget,
    ) -> Result<(u64, u64), HybridError> {
        let cid = self.next_control_page_id;
        let cgen = self.next_control_gen;
        self.control_pages
            .try_push(
                ControlPageSlot {
                    control_page_id: cid,
                    generation: cgen,
                    owner_pid,
                    owner_tid,
                    cancel_pending: false,
                    woken_count: 0,
                    gateway_fenced,
                    retired: false,
                },
                budget,
            )
            .map_err(|_| HybridError::OutOfMemory)?;
        self.next_control_page_id += 1;
        self.next_control_gen += 1;
        Ok((cid, cgen))
    }

    /// Spawn a fresh root worker (`Hybrid` or `PureLinux`).
    pub fn spawn_worker(
        &mut self,
        pid: u64,
        tid: u64,
        persona: ProcessPersona,
        tls_sentinel: u64,
        budget: &mut AllocBudget,
    ) -> Result<HybridWorker, HybridError> {
        if self
            .workers
            .as_slice()
            .iter()
            .any(|w| w.pid == pid && w.tid == tid)
        {
            return Err(HybridError::DuplicateWorker);
        }
        let gateway_fenced = persona == ProcessPersona::PureLinux;
        let (cid, cgen) = self.alloc_control_page(pid, tid, gateway_fenced, budget)?;
        let tp = self.next_tls_tp;
        let w = HybridWorker {
            pid,
            tid,
            persona,
            parked_on_native: false,
            suspended_for_vfork: false,
            vfork_parent_pid: None,
            vfork_exec_completed: true,
            control_page_id: cid,
            control_gen: cgen,
            tls_tp: tp,
            tls_sentinel,
            first_tls_read_gen: None,
        };
        if self.workers.try_push(w, budget).is_err() {
            let _ = self.control_pages.pop();
            return Err(HybridError::OutOfMemory);
        }
        self.next_tls_tp += self.page_size;
        Ok(w)
    }

    /// Attempt native gateway entry (`fos-pq3p`, `fos-zl1b`):
    /// - `PureLinux` is ALWAYS refused (`PureLinuxGatewayDenied`).
    /// - A `vfork` child before `exec` is ALWAYS refused (`VforkGatewayFencedBeforeExec`).
    /// - A stale `presented_gen != current.control_gen` is ALWAYS refused (`StaleControlGeneration`).
    pub fn attempt_native_gateway(
        &self,
        pid: u64,
        tid: u64,
        presented_gen: u64,
    ) -> Result<(), HybridError> {
        let w = self.worker(pid, tid)?;
        if w.persona == ProcessPersona::PureLinux {
            return Err(HybridError::PureLinuxGatewayDenied);
        }
        if w.suspended_for_vfork {
            return Err(HybridError::ParentSuspendedInVfork);
        }
        if w.vfork_parent_pid.is_some() && !w.vfork_exec_completed {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        let cp = self.control_page(w.control_page_id)?;
        if cp.retired || cp.generation != presented_gen || w.control_gen != presented_gen {
            return Err(HybridError::StaleControlGeneration);
        }
        if cp.gateway_fenced {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        Ok(())
    }

    /// `fos-pq3p`: Park an authorized `Hybrid` worker on native kernel/service work!
    pub fn park_on_native_work(&mut self, pid: u64, tid: u64) -> Result<(u64, u64), HybridError> {
        let wpos = self.worker_pos(pid, tid)?;
        let w = self.workers.as_slice()[wpos];
        self.attempt_native_gateway(pid, tid, w.control_gen)?;
        if w.parked_on_native {
            return Err(HybridError::InvalidTransition);
        }
        if let Some(wm) = self.workers.get_mut(wpos) {
            wm.parked_on_native = true;
        }
        Ok((w.control_page_id, w.control_gen))
    }

    /// `fos-pq3p`: Dispatch Hybrid cancellation strictly through the worker's CURRENT control page
    /// `(control_page_id, expected_gen)`, waking a parked worker without touching pure Linux!
    pub fn cancel_hybrid_worker(
        &mut self,
        pid: u64,
        tid: u64,
        expected_gen: u64,
    ) -> Result<ControlPageSlot, HybridError> {
        let wpos = self.worker_pos(pid, tid)?;
        let w = self.workers.as_slice()[wpos];
        if w.persona == ProcessPersona::PureLinux {
            return Err(HybridError::PureLinuxGatewayDenied);
        }
        if w.suspended_for_vfork {
            return Err(HybridError::ParentSuspendedInVfork);
        }
        let cpos = self.control_pos(w.control_page_id)?;
        let cp = self.control_pages.as_slice()[cpos];
        if (w.vfork_parent_pid.is_some() && !w.vfork_exec_completed) || cp.gateway_fenced {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        if cp.retired || cp.generation != expected_gen || w.control_gen != expected_gen {
            return Err(HybridError::StaleControlGeneration);
        }
        let was_parked = w.parked_on_native;
        if let Some(cm) = self.control_pages.get_mut(cpos) {
            cm.cancel_pending = true;
            if was_parked {
                cm.woken_count += 1;
            }
        }
        if let Some(wm) = self.workers.get_mut(wpos) {
            wm.parked_on_native = false;
        }
        Ok(self.control_pages.as_slice()[cpos])
    }

    /// `fos-zl1b`: `clone` a thread inside a Hybrid process with distinct TLS & control page!
    pub fn clone_thread(
        &mut self,
        pid: u64,
        parent_tid: u64,
        new_tid: u64,
        tls_sentinel: u64,
        budget: &mut AllocBudget,
    ) -> Result<HybridWorker, HybridError> {
        let parent = self.worker(pid, parent_tid)?;
        if parent.parked_on_native {
            return Err(HybridError::InvalidTransition);
        }
        if parent.suspended_for_vfork {
            return Err(HybridError::ParentSuspendedInVfork);
        }
        if parent.vfork_parent_pid.is_some() && !parent.vfork_exec_completed {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        self.spawn_worker(pid, new_tid, parent.persona, tls_sentinel, budget)
    }

    /// `fos-zl1b`: `fork` a Hybrid process -> child receives a BRAND-NEW `control_page_id` AND
    /// strictly higher `control_gen > parent.control_gen` before its first TLS read!
    pub fn fork_hybrid(
        &mut self,
        parent_pid: u64,
        parent_tid: u64,
        child_pid: u64,
        child_tid: u64,
        budget: &mut AllocBudget,
    ) -> Result<HybridWorker, HybridError> {
        let parent = self.worker(parent_pid, parent_tid)?;
        if parent.suspended_for_vfork {
            return Err(HybridError::ParentSuspendedInVfork);
        }
        if parent.vfork_parent_pid.is_some() && !parent.vfork_exec_completed {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        self.spawn_worker(
            child_pid,
            child_tid,
            parent.persona,
            parent.tls_sentinel ^ 0x5555_0001,
            budget,
        )
    }

    /// `fos-zl1b`: Probe the first TLS read of a child after `fork`, recording the observed
    /// `control_gen` and confirming it belongs to a live, non-retired control page!
    pub fn probe_first_tls_read(
        &mut self,
        pid: u64,
        tid: u64,
    ) -> Result<ChildTlsProbe, HybridError> {
        let wpos = self.worker_pos(pid, tid)?;
        let w = self.workers.as_slice()[wpos];
        let cp = self.control_page(w.control_page_id)?;
        if cp.retired || cp.generation != w.control_gen {
            return Err(HybridError::StaleControlGeneration);
        }
        if let Some(wm) = self.workers.get_mut(wpos)
            && wm.first_tls_read_gen.is_none()
        {
            wm.first_tls_read_gen = Some(w.control_gen);
        }
        Ok(ChildTlsProbe {
            tls_tp: w.tls_tp,
            tls_sentinel: w.tls_sentinel,
            control_page_id: w.control_page_id,
            control_gen: w.control_gen,
        })
    }

    /// `fos-zl1b`: `vfork` a child — suspends the parent AND strictly fences native gateway entry
    /// on the child (`gateway_fenced = true`) until `exec_after_vfork` completes!
    pub fn vfork_hybrid(
        &mut self,
        parent_pid: u64,
        parent_tid: u64,
        child_pid: u64,
        child_tid: u64,
        budget: &mut AllocBudget,
    ) -> Result<HybridWorker, HybridError> {
        let ppos = self.worker_pos(parent_pid, parent_tid)?;
        let parent = self.workers.as_slice()[ppos];
        if parent.parked_on_native {
            return Err(HybridError::InvalidTransition);
        }
        if parent.suspended_for_vfork {
            return Err(HybridError::ParentSuspendedInVfork);
        }
        if parent.vfork_parent_pid.is_some() && !parent.vfork_exec_completed {
            return Err(HybridError::VforkGatewayFencedBeforeExec);
        }
        if self
            .workers
            .as_slice()
            .iter()
            .any(|w| w.pid == child_pid && w.tid == child_tid)
        {
            return Err(HybridError::DuplicateWorker);
        }
        let (cid, cgen) = self.alloc_control_page(child_pid, child_tid, true, budget)?;
        let child = HybridWorker {
            pid: child_pid,
            tid: child_tid,
            persona: parent.persona,
            parked_on_native: false,
            suspended_for_vfork: false,
            vfork_parent_pid: Some(parent_pid),
            vfork_exec_completed: false,
            control_page_id: cid,
            control_gen: cgen,
            tls_tp: parent.tls_tp,
            tls_sentinel: parent.tls_sentinel,
            first_tls_read_gen: None,
        };
        if self.workers.try_push(child, budget).is_err() {
            let _ = self.control_pages.pop();
            return Err(HybridError::OutOfMemory);
        }
        if self
            .vfork_waiters
            .try_push((child_pid, child_tid, parent_pid, parent_tid), budget)
            .is_err()
        {
            let _ = self.workers.pop();
            let _ = self.control_pages.pop();
            return Err(HybridError::OutOfMemory);
        }
        if let Some(pm) = self.workers.get_mut(ppos) {
            pm.suspended_for_vfork = true;
        }
        Ok(child)
    }

    /// `fos-zl1b`: Complete `exec` on a `vfork` child — retires the fenced pre-exec control page,
    /// allocates a brand-new address space & control generation for `new_persona`, and resumes parent!
    pub fn exec_after_vfork(
        &mut self,
        child_pid: u64,
        child_tid: u64,
        new_persona: ProcessPersona,
        budget: &mut AllocBudget,
    ) -> Result<HybridWorker, HybridError> {
        let wpos = self.worker_pos(child_pid, child_tid)?;
        let child = self.workers.as_slice()[wpos];
        let Some(parent_pid) = child.vfork_parent_pid else {
            return Err(HybridError::InvalidTransition);
        };
        if child.vfork_exec_completed {
            return Err(HybridError::InvalidTransition);
        }
        // Plan §10.1 / FOS-INV-04: PureLinux processes may NEVER escalate into Hybrid or Native
        // across vfork+exec to acquire an unfenced native gateway!
        if child.persona == ProcessPersona::PureLinux && new_persona != ProcessPersona::PureLinux {
            return Err(HybridError::PureLinuxGatewayDenied);
        }
        let fenced_new = new_persona == ProcessPersona::PureLinux;
        let (new_cid, new_cgen) = self.alloc_control_page(child_pid, child_tid, fenced_new, budget)?;
        // Retire old fenced pre-exec control page!
        if let Ok(old_cpos) = self.control_pos(child.control_page_id)
            && let Some(old_cp) = self.control_pages.get_mut(old_cpos)
        {
            old_cp.retired = true;
        }
        let new_tp = self.next_tls_tp;
        self.next_tls_tp += self.page_size;
        if let Some(wm) = self.workers.get_mut(wpos) {
            wm.persona = new_persona;
            wm.vfork_exec_completed = true;
            wm.control_page_id = new_cid;
            wm.control_gen = new_cgen;
            wm.tls_tp = new_tp;
            wm.first_tls_read_gen = None;
        }
        // Resume ONLY the exact suspended vfork parent thread `(parent_pid, parent_tid)`
        // and remove the consumed waiter entry!
        let parent_tid = self
            .vfork_waiters
            .as_slice()
            .iter()
            .find(|&&(cp, ct, pp, _)| cp == child_pid && ct == child_tid && pp == parent_pid)
            .map(|&(_, _, _, pt)| pt);
        self.vfork_waiters
            .retain(|&(cp, ct, pp, _)| !(cp == child_pid && ct == child_tid && pp == parent_pid));
        for i in 0..self.workers.len() {
            let w = self.workers.as_slice()[i];
            let tid_matches = parent_tid.is_none_or(|pt| w.tid == pt);
            if w.pid == parent_pid
                && tid_matches
                && w.suspended_for_vfork
                && let Some(pm) = self.workers.get_mut(i)
            {
                pm.suspended_for_vfork = false;
            }
        }
        Ok(self.workers.as_slice()[wpos])
    }

    /// Exit or abort a pre-exec `vfork` child without calling `exec`, retiring its
    /// fenced control page and resuming the suspended parent thread so it never deadlocks.
    pub fn abort_vfork(&mut self, child_pid: u64, child_tid: u64) -> Result<(), HybridError> {
        let wpos = self.worker_pos(child_pid, child_tid)?;
        let child = self.workers.as_slice()[wpos];
        let Some(parent_pid) = child.vfork_parent_pid else {
            return Err(HybridError::InvalidTransition);
        };
        if child.vfork_exec_completed {
            return Err(HybridError::InvalidTransition);
        }
        if let Ok(old_cpos) = self.control_pos(child.control_page_id)
            && let Some(old_cp) = self.control_pages.get_mut(old_cpos)
        {
            old_cp.retired = true;
        }
        let parent_tid = self
            .vfork_waiters
            .as_slice()
            .iter()
            .find(|&&(cp, ct, pp, _)| cp == child_pid && ct == child_tid && pp == parent_pid)
            .map(|&(_, _, _, pt)| pt);
        self.vfork_waiters
            .retain(|&(cp, ct, pp, _)| !(cp == child_pid && ct == child_tid && pp == parent_pid));
        self.workers
            .retain(|w| !(w.pid == child_pid && w.tid == child_tid));
        for i in 0..self.workers.len() {
            let w = self.workers.as_slice()[i];
            let tid_matches = parent_tid.is_none_or(|pt| w.tid == pt);
            if w.pid == parent_pid
                && tid_matches
                && w.suspended_for_vfork
                && let Some(pm) = self.workers.get_mut(i)
            {
                pm.suspended_for_vfork = false;
            }
        }
        Ok(())
    }

    pub fn verify_invariants(&self) -> Result<(), HybridError> {
        let ws = self.workers.as_slice();
        for (i, w) in ws.iter().enumerate() {
            if w.parked_on_native && w.suspended_for_vfork {
                return Err(HybridError::InvariantViolation(
                    "worker simultaneously parked on native work and suspended for vfork",
                ));
            }
            let cp = self.control_page(w.control_page_id)?;
            if cp.retired || cp.generation != w.control_gen {
                return Err(HybridError::InvariantViolation(
                    "live worker bound to retired or mismatched control-page generation",
                ));
            }
            if w.persona == ProcessPersona::PureLinux && !cp.gateway_fenced {
                return Err(HybridError::InvariantViolation(
                    "PureLinux worker was not gateway-fenced (fos-pq3p)",
                ));
            }
            if w.vfork_parent_pid.is_some() && !w.vfork_exec_completed && !cp.gateway_fenced {
                return Err(HybridError::InvariantViolation(
                    "vfork child lacked pre-exec gateway fence (fos-zl1b)",
                ));
            }
            // No two live workers may ever share the same control_page_id!
            for other in &ws[(i + 1)..] {
                if w.control_page_id == other.control_page_id {
                    return Err(HybridError::InvariantViolation(
                        "two workers shared identical control_page_id (fos-zl1b)",
                    ));
                }
            }
        }
        Ok(())
    }
}

impl Default for HybridRuntime {
    fn default() -> Self {
        Self::new()
    }
}
