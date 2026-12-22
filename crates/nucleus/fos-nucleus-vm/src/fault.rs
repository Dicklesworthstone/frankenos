//! Base-page fault paths (`NUC.05`, Plan §9.4 & §9.6: `fos-i2be`, `fos-bjud`,
//! `fos-molk`, `fos-71g2`).
//!
//! - [`Vm::fault`]: single-CPU base-page fault path (4 KiB and 16 KiB granules).
//! - [`Vm::fault_on_cpu`]: multi-CPU fault path enforcing:
//!   - per-root-slot locking without a whole-address-space lock (`fos-r0w8`),
//!   - independent execute publication (`FaultEvent::ExecNotPublished` until
//!     `sync_icache_for_exec` certifies that specific CPU, `fos-bjud`),
//!   - `FrameEpoch` COW freeze parking (`Resolved::Parked` while a delayed
//!     writer still holds a stale writable TLB entry, `fos-molk`), and
//!   - copy-on-write break into a fresh `Mutable { gen: g + 1 }` successor frame
//!     initialized from the frozen image (preserving any late store).

use crate::cow::{ActiveWritableTlb, FrameEpoch, FrameMeta};
use crate::locking::LockKind;
use crate::{
    Access, CensusFault, CpuId, FaultEvent, FrameId, Mapping, ObjectKind, Perm, Resolved, Seed,
    SpaceId, Translation, USER_END, Vm, VmError,
};
use fos_frame_sync::AllocBudget;

impl Vm {
    /// Resolve one fault on the single-CPU model. A refusal (`NoMemory`, `Stale`)
    /// changes nothing.
    pub fn fault(
        &mut self,
        space: SpaceId,
        addr: u64,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        self.fault_inner(None, space, addr, access, alloc)
    }

    /// Resolve one fault on a specific CPU (`fos-bjud`, `fos-molk`), enforcing
    /// per-CPU execute-publication synchronization and multi-CPU writable TLB
    /// tracking for COW freeze shootdowns.
    pub fn fault_on_cpu(
        &mut self,
        cpu: CpuId,
        space: SpaceId,
        addr: u64,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        self.fault_inner(Some(cpu), space, addr, access, alloc)
    }

    fn fault_inner(
        &mut self,
        cpu: Option<CpuId>,
        space: SpaceId,
        addr: u64,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let sp = *self.space(space)?;
        let page_size = sp.granule.page_size();
        let page = addr & !(page_size - 1);
        if page >= USER_END {
            return Ok(Resolved::Event(FaultEvent::NoMapping));
        }

        // Acquire only the single root slot covering `page` (no whole-space lock).
        self.locks.begin_op();
        let (slot, _) = self.root_slot_range(sp.granule, page, page + page_size);
        let root_lock = LockKind::RootSlot { space, slot };
        self.locks.acquire(root_lock);

        let res = (|| {
            // The page table is the index: the lookup names the owning mapping.
            let Some(owner) = self.owner_at(sp.table, page)? else {
                return Ok(Resolved::Event(FaultEvent::NoMapping));
            };
            let m = *self.mapping(owner).ok_or(VmError::Stale)?;
            let allowed = match access {
                Access::Read => m.perm != Perm::None,
                Access::Write => m.perm.writable(),
                Access::Execute => m.perm.executable(),
            };
            if !allowed {
                return Ok(Resolved::Event(FaultEvent::Permission));
            }

            // Check COW freeze state BEFORE splitting tables so a parked fault
            // allocates no leaf table and leaves no charge behind (`fos-molk`).
            let obj_page = (m.offset + (page - m.start)) / page_size;
            let key = (m.object.0, obj_page);
            if access == Access::Write
                && let Some(existing_frame) = self.backing_frame(m.object, obj_page, page_size)
                && let Some(meta) = self.frames.get(&existing_frame)
                && let FrameEpoch::Freezing { generation, .. } = meta.epoch
                && !self.seeded(Seed::SkipFreezeFence)
            {
                return Ok(Resolved::Parked {
                    frame: existing_frame,
                    freeze_gen: generation,
                });
            }

            // Multi-CPU execute publication gate (`fos-bjud`, Plan §9.6):
            // installing an RX PTE does NOT certify instruction fetch on `cpu`
            // until `sync_icache_for_exec(space, page, cpu)` publishes `exec_gen`.
            if let Some(cid) = cpu
                && access == Access::Execute
            {
                let prev_trans = self.translations.get(&(space.0, page)).copied();
                let split = self.split_to_leaf(sp.table, page, alloc)?;
                let installed = self.install(Some(cid), space, page, page_size, &m, access, alloc);
                let Ok(Resolved::Mapped { frame, committed }) = installed else {
                    self.unsplit(split);
                    return installed;
                };
                let pub_state = match self.record_exec_pte_install(space, page, m.generation, alloc)
                {
                    Ok(st) => st,
                    Err(e) => {
                        if committed {
                            self.committed.remove(&key);
                            if let Some(removed) = self.frames.remove(&frame)
                                && let Some(payer) = removed.payer
                            {
                                self.refund(payer, removed.page_size);
                            }
                            self.next_frame -= 1;
                        }
                        match prev_trans {
                            Some(t) => {
                                let _prev = self
                                    .translations
                                    .try_insert((space.0, page), t, &mut AllocBudget::unlimited())
                                    .expect("restoring existing translation key under unlimited budget");
                            }
                            None => {
                                self.translations.remove(&(space.0, page));
                            }
                        }
                        self.unsplit(split);
                        return Err(e);
                    }
                };
                let synced = !self.is_cpu_parked(cid)
                    && self.cpu_synced_exec_gen(cid, space, page) == Some(pub_state.exec_gen);
                if !synced && !self.seeded(Seed::SkipExecSyncCheck) {
                    return Ok(Resolved::Event(FaultEvent::ExecNotPublished {
                        required_gen: pub_state.exec_gen,
                    }));
                }
                return installed;
            }

            // Only an installed translation needs the leaf table. A refusal or
            // non-mapped fault event after the split releases it, so the fault
            // leaves no table or charge.
            let split = self.split_to_leaf(sp.table, page, alloc)?;
            let resolved = self.install(cpu, space, page, page_size, &m, access, alloc);
            if !matches!(resolved, Ok(Resolved::Mapped { .. })) {
                self.unsplit(split);
            }
            resolved
        })();

        self.locks.release(root_lock);
        res
    }

    /// Install the translation for `page` of `m`, committing an anonymous page
    /// on first touch or breaking COW on a `Frozen` frame. A refusal installs,
    /// commits, and charges nothing.
    #[allow(clippy::too_many_arguments)]
    fn install(
        &mut self,
        cpu: Option<CpuId>,
        space: SpaceId,
        page: u64,
        page_size: u64,
        m: &Mapping,
        access: Access,
        alloc: &mut AllocBudget,
    ) -> Result<Resolved, VmError> {
        let object = *self.object(m.object).ok_or(VmError::Stale)?;
        let obj_page = (m.offset + (page - m.start)) / page_size;
        let key = (m.object.0, obj_page);

        let prev_trans = self.translations.get(&(space.0, page)).copied();
        let restore_trans = |vm: &mut Self| match prev_trans {
            Some(t) => {
                let _prev = vm
                    .translations
                    .try_insert((space.0, page), t, &mut AllocBudget::unlimited())
                    .expect("restoring existing translation key under unlimited budget");
            }
            None => {
                vm.translations.remove(&(space.0, page));
            }
        };

        if let Some(base) = object.base {
            // Pinned backing is present from creation: nothing to commit.
            let frame = FrameId::Physical(base + obj_page * page_size);
            let frame_epoch = self
                .frames
                .get(&frame)
                .map_or(FrameEpoch::Mutable { generation: 1 }, |fm| fm.epoch);
            if access == Access::Write && !matches!(frame_epoch, FrameEpoch::Mutable { .. }) {
                return Ok(Resolved::Event(FaultEvent::Permission));
            }
            let effective_perm =
                if m.perm.writable() && !matches!(frame_epoch, FrameEpoch::Mutable { .. }) {
                    Perm::R
                } else {
                    m.perm
                };
            let translation = Translation {
                frame,
                perm: effective_perm,
            };
            self.translations
                .try_insert((space.0, page), translation, alloc)?;
            if let Some(cid) = cpu
                && effective_perm.writable()
                && let Err(e) = self.record_writable_tlb(
                    ActiveWritableTlb {
                        cpu: cid,
                        space,
                        page,
                        object: m.object,
                        obj_page,
                        frame,
                        generation: frame_epoch.generation(),
                    },
                    alloc,
                )
            {
                restore_trans(self);
                return Err(e);
            }
            return Ok(Resolved::Mapped {
                frame,
                committed: false,
            });
        }

        let existing = self.committed.get(&key).copied();

        // Copy-on-write break on write to a Frozen (or seeded-bypass Freezing) frame (`fos-molk`).
        if access == Access::Write
            && let Some(old_frame) = existing
            && let Some(old_meta) = self.frames.get(&old_frame).copied()
            && (old_meta.epoch.is_frozen()
                || (old_meta.epoch.is_freezing() && self.seeded(Seed::SkipFreezeFence)))
        {
            let init_content = match old_meta.epoch {
                FrameEpoch::Frozen { frozen_content, .. } => frozen_content,
                _ => old_meta.content,
            };
            let next_gen = old_meta.epoch.generation().saturating_add(1);
            let charged = object.kind == ObjectKind::Anonymous;
            if charged {
                self.afford(object.home, page_size)?;
            }
            let new_frame = FrameId::Model(self.next_frame);
            let new_meta = FrameMeta {
                payer: if charged { Some(object.home) } else { None },
                page_size,
                content: init_content,
                pin_count: 0,
                external_writers: 0,
                no_dump: old_meta.no_dump || object.no_dump,
                epoch: FrameEpoch::Mutable {
                    generation: next_gen,
                },
            };
            let translation = Translation {
                frame: new_frame,
                perm: m.perm,
            };
            self.frames.try_insert(new_frame, new_meta, alloc)?;
            if let Err(e) = self
                .translations
                .try_insert((space.0, page), translation, alloc)
            {
                self.frames.remove(&new_frame);
                return Err(e.into());
            }
            if let Err(e) = self.committed.try_insert(key, new_frame, alloc) {
                restore_trans(self);
                self.frames.remove(&new_frame);
                return Err(e.into());
            }
            if let Some(cid) = cpu
                && let Err(e) = self.record_writable_tlb(
                    ActiveWritableTlb {
                        cpu: cid,
                        space,
                        page,
                        object: m.object,
                        obj_page,
                        frame: new_frame,
                        generation: next_gen,
                    },
                    alloc,
                )
            {
                let _prev = self
                    .committed
                    .try_insert(key, old_frame, &mut AllocBudget::unlimited())
                    .expect("restoring existing committed frame key under unlimited budget");
                restore_trans(self);
                self.frames.remove(&new_frame);
                return Err(e);
            }
            self.next_frame += 1;
            if charged {
                self.charge(object.home, page_size);
            }
            // Invalidate any sibling mapping's cached translation of `m.object` at `obj_page`
            // that still points at `old_frame` (while leaving other objects' shared COW
            // mappings of `old_frame` and our own freshly installed `(space, page)` intact).
            let byte_off = obj_page * page_size;
            for idx in 0..self.mappings.len() {
                let Some(other) = self.mapping(crate::MappingId(idx)).copied() else {
                    continue;
                };
                if other.object == m.object
                    && other.offset <= byte_off
                    && byte_off < other.offset + (other.end - other.start)
                {
                    let other_page = other.start + (byte_off - other.offset);
                    if (other.space, other_page) != (space, page) {
                        self.invalidate(other.space, other_page, other_page + page_size);
                    }
                }
            }
            // Reclaim `old_frame` if this COW break removed the last committed reference to it
            // and no DMA/buffer pins keep it alive (`frame_unpin` reclaims once pin_count == 0).
            let old_still_referenced = self
                .committed
                .as_slice()
                .iter()
                .any(|(_, f)| *f == old_frame);
            if !old_still_referenced
                && self
                    .frames
                    .get(&old_frame)
                    .is_some_and(|meta| meta.pin_count == 0)
                && let Some(removed) = self.frames.remove(&old_frame)
                && let Some(payer) = removed.payer
            {
                self.refund(payer, removed.page_size);
            }
            return Ok(Resolved::Mapped {
                frame: new_frame,
                committed: true,
            });
        }

        let charged = existing.is_none() && object.kind == ObjectKind::Anonymous;
        if charged {
            self.afford(object.home, page_size)?;
        }
        let frame = existing.unwrap_or(FrameId::Model(self.next_frame));
        let frame_epoch = existing
            .and_then(|f| self.frames.get(&f).map(|fm| fm.epoch))
            .unwrap_or(FrameEpoch::Mutable { generation: 1 });
        let frame_gen = frame_epoch.generation();
        // A read fault on a writable mapping backed by a Freezing or Frozen COW
        // frame MUST install a read-only (`Perm::R`) hardware translation so a
        // subsequent store traps into COW break instead of mutating the shared
        // or frozen frame (`Plan §9.6`, `fos-molk`).
        let effective_perm =
            if m.perm.writable() && !matches!(frame_epoch, FrameEpoch::Mutable { .. }) {
                Perm::R
            } else {
                m.perm
            };
        let translation = Translation {
            frame,
            perm: effective_perm,
        };
        self.translations
            .try_insert((space.0, page), translation, alloc)?;
        if existing.is_none() {
            let meta = FrameMeta {
                payer: if charged { Some(object.home) } else { None },
                page_size,
                content: 0,
                pin_count: 0,
                external_writers: 0,
                no_dump: object.no_dump,
                epoch: FrameEpoch::Mutable { generation: 1 },
            };
            if let Err(e) = self.frames.try_insert(frame, meta, alloc) {
                restore_trans(self);
                return Err(e.into());
            }
            if let Err(e) = self.committed.try_insert(key, frame, alloc) {
                self.frames.remove(&frame);
                restore_trans(self);
                return Err(e.into());
            }
            self.next_frame += 1;
        }
        if let Some(cid) = cpu
            && effective_perm.writable()
            && let Err(e) = self.record_writable_tlb(
                ActiveWritableTlb {
                    cpu: cid,
                    space,
                    page,
                    object: m.object,
                    obj_page,
                    frame,
                    generation: frame_gen,
                },
                alloc,
            )
        {
            if existing.is_none() {
                self.committed.remove(&key);
                self.frames.remove(&frame);
                self.next_frame -= 1;
            }
            restore_trans(self);
            return Err(e);
        }
        if charged {
            self.charge(object.home, page_size);
        }
        Ok(Resolved::Mapped {
            frame,
            committed: existing.is_none(),
        })
    }

    pub fn translation(&self, space: SpaceId, addr: u64) -> Option<Translation> {
        let page_size = self.space(space).ok()?.granule.page_size();
        self.translations
            .get(&(space.0, addr & !(page_size - 1)))
            .copied()
    }

    /// Remove every translation (and active writable TLB / execute-publication proof)
    /// of `space` inside `[start, end)`, without allocating.
    pub(crate) fn invalidate(&mut self, space: SpaceId, start: u64, end: u64) {
        if self.seeded(Seed::KeepTranslations) {
            return;
        }
        while let Some(&(key, _)) = self
            .translations
            .as_slice()
            .iter()
            .find(|((s, page), _)| *s == space.0 && start <= *page && *page < end)
        {
            self.translations.remove(&key);
        }
        self.drop_writable_tlbs_in_range(space, start, end);
        self.invalidate_exec_range(space, start, end);
    }

    /// Committed frame bytes charged to `region` across all unique live frames (`FOS-INV-07`).
    pub(crate) fn committed_bytes(&self, region: usize) -> u64 {
        self.frames
            .as_slice()
            .iter()
            .filter_map(|(_, meta)| {
                if meta.payer == Some(region) {
                    Some(meta.page_size)
                } else {
                    None
                }
            })
            .sum()
    }

    /// Every translation lies in a live mapping of its space, carries that
    /// mapping's permission and names the frame committed for that object page,
    /// or its pinned frame.
    pub(crate) fn census_translations(&self) -> Result<(), CensusFault> {
        for &((space, page), t) in self.translations.as_slice() {
            let sid = SpaceId(space);
            let fault = CensusFault::StaleTranslation { space: sid, page };
            let Ok(sp) = self.space(sid) else {
                return Err(fault);
            };
            let page_size = sp.granule.page_size();
            let Some((_, m)) = self
                .mappings()
                .find(|(_, m)| m.space.0 == space && m.start <= page && page < m.end)
            else {
                return Err(fault);
            };
            let key = (m.object.0, (m.offset + (page - m.start)) / page_size);
            let frame = match self.object(m.object).and_then(|o| o.base) {
                Some(base) => Some(FrameId::Physical(base + key.1 * page_size)),
                None => self.committed.get(&key).copied(),
            };
            let expected_perm = match frame.and_then(|f| self.frames.get(&f)) {
                Some(meta)
                    if m.perm.writable() && !matches!(meta.epoch, FrameEpoch::Mutable { .. }) =>
                {
                    Perm::R
                }
                _ => m.perm,
            };
            if expected_perm != t.perm || frame != Some(t.frame) {
                return Err(fault);
            }
        }
        Ok(())
    }
}
