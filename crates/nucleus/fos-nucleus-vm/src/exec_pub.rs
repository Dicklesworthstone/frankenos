//! Separate execute publication from mapping permission (`NUC.05`, Plan §9.3,
//! §9.6, `fos-bjud`).
//!
//! Tracks `mapping_gen` and `exec_gen` independently per `(space, page)` and
//! tracks per-CPU instruction-stream synchronization proofs. Installing or
//! modifying an `RX` translation advances `exec_gen` without automatically
//! certifying active or parked CPUs. Execution on an unsynchronized CPU is
//! blocked (`FaultEvent::ExecNotPublished`) until `sync_icache_for_exec`
//! consumes writer-retirement evidence and publishes that exact generation on
//! that specific CPU. A local cache sync on CPU 0 never certifies CPU 1.

use crate::{CensusFault, CpuId, FrameId, ObjectId, SpaceId, Vm, VmError};
use fos_frame_sync::AllocBudget;

/// Independent mapping and instruction-publication generations for `(space, page)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExecPubState {
    pub mapping_gen: u64,
    pub exec_gen: u64,
}

impl Vm {
    /// Current independent mapping and execute-publication generations for `(space, page)`.
    pub fn exec_pub_state(&self, space: SpaceId, addr: u64) -> Option<ExecPubState> {
        let page_size = self.space(space).ok()?.granule.page_size();
        let page = addr & !(page_size - 1);
        self.exec_pub.get(&(space.0, page)).copied()
    }

    /// The instruction-publication generation synchronized on `cpu` for `(space, page)`.
    pub fn cpu_synced_exec_gen(&self, cpu: CpuId, space: SpaceId, addr: u64) -> Option<u64> {
        let page_size = self.space(space).ok()?.granule.page_size();
        let page = addr & !(page_size - 1);
        self.cpu_exec_sync.get(&(cpu, space.0, page)).copied()
    }

    /// Park a CPU (idle / context switch out): clears all per-CPU execute-sync
    /// proofs for `cpu` so it cannot execute stale instruction generations upon
    /// waking without a checked re-entry barrier (`Plan §9.6`).
    pub fn cpu_park(&mut self, cpu: CpuId, alloc: &mut AllocBudget) -> Result<(), VmError> {
        self.parked_cpus.try_insert(cpu, true, alloc)?;
        self.clear_cpu_exec_sync(cpu);
        Ok(())
    }

    /// Checked re-entry barrier for a previously parked CPU (`Plan §9.6`).
    pub fn cpu_reenter(&mut self, cpu: CpuId) {
        self.parked_cpus.remove(&cpu);
        self.clear_cpu_exec_sync(cpu);
    }

    pub fn is_cpu_parked(&self, cpu: CpuId) -> bool {
        self.parked_cpus.get(&cpu).copied().unwrap_or(false)
    }

    fn clear_cpu_exec_sync(&mut self, cpu: CpuId) {
        while let Some(&(key, _)) = self
            .cpu_exec_sync
            .as_slice()
            .iter()
            .find(|((c, _, _), _)| *c == cpu)
        {
            self.cpu_exec_sync.remove(&key);
        }
    }

    /// Wipe all execute-publication records and per-CPU sync proofs in `[start, end)`
    /// and advance `next_exec_gen` monotonically so any subsequent install requires a
    /// strictly newer instruction synchronization proof.
    pub(crate) fn invalidate_exec_range(&mut self, space: SpaceId, start: u64, end: u64) {
        while let Some(&(key, _)) = self
            .cpu_exec_sync
            .as_slice()
            .iter()
            .find(|((_, s, page), _)| *s == space.0 && start <= *page && *page < end)
        {
            self.cpu_exec_sync.remove(&key);
        }
        let mut invalidated_any = false;
        while let Some(&(key, _)) = self
            .exec_pub
            .as_slice()
            .iter()
            .find(|((s, page), _)| *s == space.0 && start <= *page && *page < end)
        {
            self.exec_pub.remove(&key);
            invalidated_any = true;
        }
        if invalidated_any {
            self.next_exec_gen = self.next_exec_gen.saturating_add(1);
        }
    }

    /// Ensure an `(space, page)` entry exists in `exec_pub` when a PTE changes
    /// or is freshly installed, returning its required `exec_gen`.
    pub(crate) fn record_exec_pte_install(
        &mut self,
        space: SpaceId,
        page: u64,
        mapping_gen: u64,
        alloc: &mut AllocBudget,
    ) -> Result<ExecPubState, VmError> {
        if let Some(&existing) = self.exec_pub.get(&(space.0, page))
            && existing.mapping_gen == mapping_gen
        {
            return Ok(existing);
        }
        let next_gen = self.next_exec_gen.saturating_add(1);
        let state = ExecPubState {
            mapping_gen,
            exec_gen: next_gen,
        };
        self.exec_pub.try_insert((space.0, page), state, alloc)?;
        self.next_exec_gen = next_gen;
        // A new PTE / mapping generation invalidates prior per-CPU I-cache sync proofs.
        while let Some(&(key, _)) = self
            .cpu_exec_sync
            .as_slice()
            .iter()
            .find(|((_, s, p), _)| *s == space.0 && *p == page)
        {
            self.cpu_exec_sync.remove(&key);
        }
        Ok(state)
    }

    /// Resolve the backing frame for `(object, obj_page)` across both pinned
    /// physical objects (`object.base`) and committed anonymous/sealed frames.
    pub(crate) fn backing_frame(
        &self,
        object: ObjectId,
        obj_page: u64,
        page_size: u64,
    ) -> Option<FrameId> {
        match self.object(object)?.base {
            Some(base) => base
                .checked_add(obj_page.checked_mul(page_size)?)
                .map(FrameId::Physical),
            None => self.committed.get(&(object.0, obj_page)).copied(),
        }
    }

    /// Synchronize the instruction stream on `cpu` for `(space, addr)` (`fos-bjud`,
    /// Plan §9.6 `sync_icache_for_exec`).
    ///
    /// Consumes writer-retirement evidence: refuses with `VmError::Busy` if `cpu`
    /// is parked, if any writable mapping or active writable translation exists
    /// for the backing `(object, page)`, or if the backing frame is still freezing
    /// with pending writer shootdowns. Publishes `exec_gen` ONLY for `cpu` (never
    /// certifying other CPUs).
    pub fn sync_icache_for_exec(
        &mut self,
        space: SpaceId,
        addr: u64,
        cpu: CpuId,
        alloc: &mut AllocBudget,
    ) -> Result<u64, VmError> {
        if self.is_cpu_parked(cpu) {
            return Err(VmError::Busy);
        }
        let sp = *self.space(space)?;
        let page_size = sp.granule.page_size();
        let page = addr & !(page_size - 1);
        if page >= crate::USER_END {
            return Err(VmError::Stale);
        }
        let Some(owner) = self.owner_at(sp.table, page)? else {
            return Err(VmError::Stale);
        };
        let m = *self.mapping(owner).ok_or(VmError::Stale)?;
        if !m.perm.executable() {
            return Err(VmError::Rule);
        }
        let obj_page = (m.offset + (page - m.start)) / page_size;
        if self.has_writable_alias(m.object, obj_page, page_size) {
            return Err(VmError::Busy);
        }
        // Check that any backing frame (committed or pinned physical) is not
        // mid-freeze or held by an active external DMA writer.
        if let Some(frame) = self.backing_frame(m.object, obj_page, page_size)
            && self.frame_has_pending_writers(frame)
        {
            return Err(VmError::Busy);
        }
        // Publish exec_pub and cpu_exec_sync atomically: an OOM on either map must
        // leave both maps, next_exec_gen, and every other CPU's proofs untouched.
        if let Some(&existing) = self.exec_pub.get(&(space.0, page))
            && existing.mapping_gen == m.generation
        {
            self.cpu_exec_sync
                .try_insert((cpu, space.0, page), existing.exec_gen, alloc)?;
            return Ok(existing.exec_gen);
        }
        let next_gen = self.next_exec_gen.saturating_add(1);
        let state = ExecPubState {
            mapping_gen: m.generation,
            exec_gen: next_gen,
        };
        let prev_cpu_sync = self.cpu_exec_sync.get(&(cpu, space.0, page)).copied();
        self.cpu_exec_sync
            .try_insert((cpu, space.0, page), state.exec_gen, alloc)?;
        if let Err(e) = self.exec_pub.try_insert((space.0, page), state, alloc) {
            match prev_cpu_sync {
                Some(old) => {
                    let _prev = self
                        .cpu_exec_sync
                        .try_insert((cpu, space.0, page), old, &mut AllocBudget::unlimited())
                        .expect("restoring existing cpu_exec_sync key under unlimited budget");
                }
                None => {
                    self.cpu_exec_sync.remove(&(cpu, space.0, page));
                }
            }
            return Err(e.into());
        }
        self.next_exec_gen = next_gen;
        // A new mapping generation invalidates every other CPU's prior I-cache sync proof.
        while let Some(&(key, _)) = self
            .cpu_exec_sync
            .as_slice()
            .iter()
            .find(|((c, s, p), _)| *c != cpu && *s == space.0 && *p == page)
        {
            self.cpu_exec_sync.remove(&key);
        }
        Ok(state.exec_gen)
    }

    pub(crate) fn has_writable_alias(
        &self,
        object: ObjectId,
        obj_page: u64,
        page_size: u64,
    ) -> bool {
        let byte_start = obj_page.saturating_mul(page_size);
        let byte_end = byte_start.saturating_add(page_size);
        self.mappings().any(|(_, m)| {
            m.object == object
                && m.perm.writable()
                && m.offset < byte_end
                && byte_start < m.offset + (m.end - m.start)
        }) || self
            .active_writable_tlbs
            .as_slice()
            .iter()
            .any(|t| t.object == object && t.obj_page == obj_page)
    }

    /// Independent execute-publication census (`fos-bjud`):
    /// no CPU may retain an execute-sync proof for a page that lacks a live
    /// executable mapping, has any writable alias, is parked, or mismatches `exec_gen`.
    pub(crate) fn census_exec_publication(&self) -> Result<(), CensusFault> {
        for &((cpu, space, page), synced_gen) in self.cpu_exec_sync.as_slice() {
            let sid = SpaceId(space);
            if self.is_cpu_parked(cpu) {
                return Err(CensusFault::ExecPublication {
                    cpu,
                    space: sid,
                    page,
                });
            }
            let Some(pub_state) = self.exec_pub.get(&(space, page)) else {
                return Err(CensusFault::ExecPublication {
                    cpu,
                    space: sid,
                    page,
                });
            };
            if synced_gen != pub_state.exec_gen {
                return Err(CensusFault::ExecPublication {
                    cpu,
                    space: sid,
                    page,
                });
            }
            let Some((_, m)) = self
                .mappings()
                .find(|(_, m)| m.space == sid && m.start <= page && page < m.end)
            else {
                return Err(CensusFault::ExecPublication {
                    cpu,
                    space: sid,
                    page,
                });
            };
            let page_size = self
                .space(sid)
                .map_or(crate::PAGE, |s| s.granule.page_size());
            let obj_page = (m.offset + (page - m.start)) / page_size;
            if !m.perm.executable()
                || m.generation != pub_state.mapping_gen
                || self.has_writable_alias(m.object, obj_page, page_size)
                || self
                    .backing_frame(m.object, obj_page, page_size)
                    .is_some_and(|f| self.frame_has_pending_writers(f))
            {
                return Err(CensusFault::ExecPublication {
                    cpu,
                    space: sid,
                    page,
                });
            }
        }
        Ok(())
    }
}
