//! Safe cloning of pinned and unpinned memory (`vmo_clone`, `as_clone`,
//! `WIPE_ON_CLONE`, `NO_DUMP` monotonicity — `NUC.05`, Plan §9.4: `fos-urkl`,
//! `fos-molk`).
//!
//! Rules enforced (`Plan §9.4`):
//! - Cloning a pinned private frame while external DMA/device writers are active
//!   refuses with `VmError::Busy` and changes nothing.
//! - Once external writers are drained (stabilized), a pinned private frame is
//!   eagerly copied into a brand-new private frame for the child (charged to the
//!   child's home region), while the parent KEEPS its original pinned frame so
//!   device writes remain directed to the parent's frame.
//! - Unpinned private frames enter the `FrameEpoch` COW freeze protocol so
//!   parent and child share the frozen frame until first write.
//! - Intentional `Sharing::Shared` mappings stay shared across `as_clone`.
//! - Mappings flagged `wipe_on_clone` receive a fresh zero-filled anonymous
//!   object in the child, preserving `no_dump` monotonically.

use crate::cow::{FrameEpoch, FrameMeta, MAX_PENDING_CPUS};
use crate::{
    AreaId, FrameId, MapRequest, MappingId, Object, ObjectHandle, ObjectId, ObjectKind, RegionId,
    Rights, Seed, Sharing, SpaceId, Vm, VmError,
};
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

/// Refuses every allocation: for a push whose room was reserved before the first change, so
/// that a missing reservation is an error and not a rollback note that was never written.
const fn reserved() -> AllocBudget {
    AllocBudget::fail_on(1)
}

impl Vm {
    /// Clone an anonymous or sealed memory object (`fos-urkl`, `fos-molk`, Plan §9.4).
    ///
    /// - Refuses `Physical` or `vmo_pin` objects (`VmError::Rule`) and handles
    ///   without `Rights::READ` (`VmError::Rights`).
    /// - Refuses with `VmError::Busy` if any committed page is pinned with active
    ///   external writers (unless `Seed::AllowUnstabilizedPinnedClone` is set).
    /// - Stabilized pinned pages are eagerly copied into fresh private frames for
    ///   the child, leaving the parent's pinned frame untouched.
    /// - Unpinned pages transition via `begin_cow_freeze` and are shared COW.
    /// - `no_dump` is monotonically preserved on the child object and every copied frame.
    pub fn vmo_clone(
        &mut self,
        source: ObjectHandle,
        home: RegionId,
        alloc: &mut AllocBudget,
    ) -> Result<ObjectHandle, VmError> {
        self.vmo_clone_inner(source, home, alloc, None)
    }

    fn vmo_clone_inner(
        &mut self,
        source: ObjectHandle,
        home: RegionId,
        alloc: &mut AllocBudget,
        mut deferred_freeze: Option<&mut FallibleVec<FrameId>>,
    ) -> Result<ObjectHandle, VmError> {
        self.region(home)?;
        let src = *self.object(source.object).ok_or(VmError::Stale)?;
        if !source.rights.contains(Rights::READ) {
            return Err(VmError::Rights);
        }
        if src.kind == ObjectKind::Physical || src.base.is_some() {
            return Err(VmError::Rule);
        }

        // Preflight: collect committed pages, check external writers on pinned frames,
        // verify unpinned Mutable frames fit within MAX_PENDING_CPUS for COW freeze,
        // and compute exact eager-copy charge before any state mutation!
        let charged = src.kind == ObjectKind::Anonymous;
        let mut pages_to_clone: FallibleVec<(u64, FrameId, bool, u64, bool)> =
            FallibleVec::default();
        let mut eager_bytes: u64 = 0;
        let mut pinned_count: usize = 0;
        for &((oid, page_idx), frame) in self.committed.as_slice() {
            if oid != source.object.0 {
                continue;
            }
            let meta = self.frames.get(&frame).copied().ok_or(VmError::Stale)?;
            if meta.pin_count > 0 {
                if (meta.external_writers > 0 && !self.seeded(Seed::AllowUnstabilizedPinnedClone))
                    || (meta.epoch.is_freezing() && !self.seeded(Seed::SkipFreezeFence))
                {
                    return Err(VmError::Busy);
                }
                if charged {
                    eager_bytes = eager_bytes
                        .checked_add(src.page_size)
                        .ok_or(VmError::NoMemory)?;
                }
                pinned_count += 1;
                pages_to_clone
                    .try_push((page_idx, frame, true, meta.content, meta.no_dump), alloc)?;
            } else {
                if matches!(meta.epoch, FrameEpoch::Mutable { .. }) {
                    let mut seen = [None; MAX_PENDING_CPUS];
                    let mut seen_len = 0usize;
                    for t in self.active_writable_tlbs.as_slice() {
                        if t.frame == frame && !seen[..seen_len].contains(&Some(t.cpu)) {
                            if seen_len >= MAX_PENDING_CPUS {
                                return Err(VmError::Limit);
                            }
                            seen[seen_len] = Some(t.cpu);
                            seen_len += 1;
                        }
                    }
                }
                pages_to_clone
                    .try_push((page_idx, frame, false, meta.content, meta.no_dump), alloc)?;
                if let Some(freeze_list) = deferred_freeze.as_mut() {
                    // The enclosing `as_clone` freezes these once nothing can fail any more.
                    freeze_list.try_push(frame, alloc)?;
                }
            }
        }
        if eager_bytes > 0 {
            self.afford(home, eager_bytes)?;
        }

        // Reserve the rollback notes BEFORE mutating `self.objects`, `self.frames`, or
        // `self.committed`.
        let mut inserted_keys: FallibleVec<(usize, u64)> = FallibleVec::default();
        inserted_keys.try_reserve(pages_to_clone.len(), alloc)?;
        let mut created_frames: FallibleVec<FrameId> = FallibleVec::default();
        created_frames.try_reserve(pinned_count, alloc)?;

        let child_id = ObjectId(self.objects.len());
        let child_obj = Object {
            kind: src.kind,
            pages: src.pages,
            page_size: src.page_size,
            no_dump: src.no_dump,
            home,
            base: None,
        };
        self.objects.try_push(Some(child_obj), alloc)?;
        if let Err(e) = self.reverse_init_object(alloc) {
            self.objects.pop();
            return Err(e);
        }

        let saved_next_frame = self.next_frame;
        let mut charged_so_far: u64 = 0;

        let commit_res: Result<(), VmError> = (|| {
            for &(page_idx, parent_frame, is_pinned, content, frame_no_dump) in
                pages_to_clone.as_slice()
            {
                // Each note comes before its change: undoing a change that was refused does nothing.
                inserted_keys.try_push((child_id.0, page_idx), &mut reserved())?;
                if is_pinned {
                    // Stabilized pinned private frame: eager copy into a brand-new private frame!
                    let new_frame = FrameId::Model(self.next_frame);
                    let new_meta = FrameMeta {
                        payer: if charged { Some(home) } else { None },
                        page_size: src.page_size,
                        content,
                        pin_count: 0,
                        external_writers: 0,
                        no_dump: frame_no_dump || src.no_dump,
                        epoch: FrameEpoch::Mutable { generation: 1 },
                    };
                    created_frames.try_push(new_frame, &mut reserved())?;
                    self.frames.try_insert(new_frame, new_meta, alloc)?;
                    self.next_frame += 1;

                    if self.seeded(Seed::RedirectParentPinnedFrame) {
                        // Seeded defect: illegally redirect parent away from its pinned device frame!
                        self.committed
                            .try_insert((source.object.0, page_idx), new_frame, alloc)?;
                        self.committed
                            .try_insert((child_id.0, page_idx), parent_frame, alloc)?;
                    } else {
                        self.committed
                            .try_insert((child_id.0, page_idx), new_frame, alloc)?;
                    }
                    if charged {
                        self.charge(home, src.page_size);
                        charged_so_far += src.page_size;
                    }
                } else {
                    // Unpinned frame: insert shared COW entry first; freeze after all
                    // fallible allocations succeed so a failed clone touches nothing.
                    self.committed
                        .try_insert((child_id.0, page_idx), parent_frame, alloc)?;
                }
            }
            Ok(())
        })();

        if let Err(e) = commit_res {
            for &key in inserted_keys.as_slice() {
                self.committed.remove(&key);
            }
            for &fid in created_frames.as_slice() {
                self.frames.remove(&fid);
            }
            self.next_frame = saved_next_frame;
            if charged_so_far > 0 {
                self.refund(home, charged_so_far);
            }
            self.object_reverse.pop();
            self.objects.pop();
            return Err(e);
        }

        // Non-fallible phase: transition shared unpinned parent frames now, unless an
        // enclosing `as_clone` still has fallible work to do.
        if deferred_freeze.is_none() {
            for &(_, parent_frame, is_pinned, _, _) in pages_to_clone.as_slice() {
                if !is_pinned {
                    self.begin_cow_freeze(parent_frame)?;
                }
            }
        }

        let rights = if src.kind == ObjectKind::Sealed {
            source.rights
        } else {
            Rights::READ
                .union(Rights::WRITE)
                .union(Rights::MAP_READ)
                .union(Rights::MAP_WRITE)
        };
        Ok(ObjectHandle {
            object: child_id,
            rights,
        })
    }

    /// Clone an entire address space (`as_clone`, Plan §9.4, `fos-urkl`, `fos-molk`):
    /// - Recreates the area tree with identical geometry, rights, and granule.
    /// - Preserves `Sharing::Shared` mappings against the same backing object.
    /// - Replaces `wipe_on_clone` mappings with fresh zeroed anonymous objects
    ///   (monotonically keeping `no_dump`).
    /// - Clones `Sharing::Private` mappings through `vmo_clone` (refusing `Busy`
    ///   on unstabilized pinned frames before modifying anything, eagerly copying
    ///   stabilized pinned frames while preserving the parent's pinned frame, and
    ///   COW-freezing unpinned frames).
    pub fn as_clone(
        &mut self,
        parent_space: SpaceId,
        child_home: RegionId,
        alloc: &mut AllocBudget,
    ) -> Result<(SpaceId, AreaId), VmError> {
        self.region(child_home)?;
        let sp = *self.space(parent_space)?;
        let root_area = *self.area(sp.root).ok_or(VmError::Stale)?;

        // Preflight: validate every Private non-wipe mapping (object kind, pinned
        // external writers, and MAX_PENDING_CPUS freeze cap) BEFORE creating the
        // child space so refusals leave zero side effects.
        for (_, m) in self.mappings() {
            if m.space != parent_space || m.sharing != Sharing::Private || m.wipe_on_clone {
                continue;
            }
            let src_obj = *self.object(m.object).ok_or(VmError::Stale)?;
            if src_obj.kind == ObjectKind::Physical || src_obj.base.is_some() {
                return Err(VmError::Rule);
            }
            for &((oid, _), frame) in self.committed.as_slice() {
                if oid == m.object.0
                    && let Some(meta) = self.frames.get(&frame)
                {
                    if meta.pin_count > 0
                        && ((meta.external_writers > 0
                            && !self.seeded(Seed::AllowUnstabilizedPinnedClone))
                            || (meta.epoch.is_freezing() && !self.seeded(Seed::SkipFreezeFence)))
                    {
                        return Err(VmError::Busy);
                    }
                    if meta.pin_count == 0 && matches!(meta.epoch, FrameEpoch::Mutable { .. }) {
                        let mut seen = [None; MAX_PENDING_CPUS];
                        let mut seen_len = 0usize;
                        for t in self.active_writable_tlbs.as_slice() {
                            if t.frame == frame && !seen[..seen_len].contains(&Some(t.cpu)) {
                                if seen_len >= MAX_PENDING_CPUS {
                                    return Err(VmError::Limit);
                                }
                                seen[seen_len] = Some(t.cpu);
                                seen_len += 1;
                            }
                        }
                    }
                }
            }
        }

        // Snapshot areas of `parent_space` in id order (parents always precede children).
        let mut src_areas: FallibleVec<(AreaId, Option<AreaId>, u64, u64, crate::AreaRights)> =
            FallibleVec::default();
        for (aid, a) in self.areas() {
            if a.space == parent_space {
                src_areas.try_push((aid, a.parent, a.start, a.end, a.rights), alloc)?;
            }
        }
        let mut src_maps: FallibleVec<(MappingId, crate::Mapping)> = FallibleVec::default();
        for (mid, m) in self.mappings() {
            if m.space == parent_space {
                src_maps.try_push((mid, *m), alloc)?;
            }
        }

        let (child_space, child_root) = self.space_create_with_granule(
            child_home,
            root_area.start,
            root_area.end,
            sp.granule,
            alloc,
        )?;

        let mut area_map: FallibleVec<(AreaId, AreaId)> = FallibleVec::default();
        if let Err(e) = area_map.try_push((sp.root, child_root), alloc) {
            self.space_destroy(child_space)
                .expect("freshly created child_space must destroy cleanly on rollback");
            return Err(e.into());
        }

        // Recreate child areas.
        for &(old_id, old_parent, start, end, rights) in src_areas.as_slice() {
            let Some(old_parent) = old_parent else {
                continue;
            };
            let Some(&(_, new_parent)) =
                area_map.as_slice().iter().find(|&&(o, _)| o == old_parent)
            else {
                self.space_destroy(child_space)
                    .expect("freshly created child_space must destroy cleanly on rollback");
                return Err(VmError::Stale);
            };
            let new_area = match self.area_create(new_parent, start, end - start, rights, alloc) {
                Ok(a) => a,
                Err(e) => {
                    self.space_destroy(child_space)
                        .expect("freshly created child_space must destroy cleanly on rollback");
                    return Err(e);
                }
            };
            if let Err(e) = area_map.try_push((old_id, new_area), alloc) {
                self.space_destroy(child_space)
                    .expect("freshly created child_space must destroy cleanly on rollback");
                return Err(e.into());
            }
        }

        // Recreate mappings, cloning private objects and zero-replacing wipe_on_clone mappings.
        // Defer `begin_cow_freeze` until ALL fallible clone steps succeed so a mid-clone
        // refusal never freezes parent frames or invalidates parent translations.
        let mut cloned_objs: FallibleVec<(ObjectId, ObjectHandle)> = FallibleVec::default();
        // An object can have mappings of both kinds, so what is wiped has a list of its own.
        let mut wiped_objs: FallibleVec<(ObjectId, ObjectHandle)> = FallibleVec::default();
        let mut created_objs: FallibleVec<ObjectId> = FallibleVec::default();
        let mut frames_to_freeze: FallibleVec<FrameId> = FallibleVec::default();
        let cleanup_clone =
            |vm: &mut Self, child_space: SpaceId, created: &FallibleVec<ObjectId>| {
                vm.space_destroy(child_space)
                    .expect("freshly created child_space must destroy cleanly on rollback");
                for &oid in created.as_slice().iter().rev() {
                    vm.destroy_unmapped_object(oid);
                }
            };
        for &(_, m) in src_maps.as_slice() {
            let Some(&(_, new_area)) = area_map.as_slice().iter().find(|&&(o, _)| o == m.area)
            else {
                cleanup_clone(self, child_space, &created_objs);
                return Err(VmError::Stale);
            };
            let src_obj = match self.object(m.object).copied() {
                Some(o) => o,
                None => {
                    cleanup_clone(self, child_space, &created_objs);
                    return Err(VmError::Stale);
                }
            };
            let handle = if m.wipe_on_clone
                && let Some(&(_, fresh)) =
                    wiped_objs.as_slice().iter().find(|&&(o, _)| o == m.object)
            {
                ObjectHandle {
                    object: fresh.object,
                    rights: m.ceiling.intersect(fresh.rights),
                }
            } else if m.wipe_on_clone {
                // Plan §7.8 / §9.4: WIPE_ON_CLONE gets a fresh zero-filled object, preserving no_dump.
                // The parts of one mapping get the same one, so they can become one mapping again.
                let fresh = match self.vmo_create_granule(
                    child_home,
                    src_obj.pages,
                    ObjectKind::Anonymous,
                    src_obj.no_dump,
                    sp.granule,
                    alloc,
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        cleanup_clone(self, child_space, &created_objs);
                        return Err(e);
                    }
                };
                if let Err(e) = created_objs.try_push(fresh.object, alloc) {
                    self.destroy_unmapped_object(fresh.object);
                    cleanup_clone(self, child_space, &created_objs);
                    return Err(e.into());
                }
                if let Err(e) = wiped_objs.try_push((m.object, fresh), alloc) {
                    cleanup_clone(self, child_space, &created_objs);
                    return Err(e.into());
                }
                ObjectHandle {
                    object: fresh.object,
                    rights: m.ceiling.intersect(fresh.rights),
                }
            } else if m.sharing == Sharing::Shared {
                // Intentional shared mappings stay shared!
                ObjectHandle {
                    object: m.object,
                    rights: m.ceiling,
                }
            } else if let Some(&(_, existing_clone)) =
                cloned_objs.as_slice().iter().find(|&&(o, _)| o == m.object)
            {
                ObjectHandle {
                    object: existing_clone.object,
                    rights: m.ceiling,
                }
            } else {
                let cloned = match self.vmo_clone_inner(
                    ObjectHandle {
                        object: m.object,
                        rights: m.ceiling.union(Rights::READ),
                    },
                    child_home,
                    alloc,
                    Some(&mut frames_to_freeze),
                ) {
                    Ok(h) => h,
                    Err(e) => {
                        cleanup_clone(self, child_space, &created_objs);
                        return Err(e);
                    }
                };
                if let Err(e) = created_objs.try_push(cloned.object, alloc) {
                    self.destroy_unmapped_object(cloned.object);
                    cleanup_clone(self, child_space, &created_objs);
                    return Err(e.into());
                }
                if let Err(e) = cloned_objs.try_push((m.object, cloned), alloc) {
                    cleanup_clone(self, child_space, &created_objs);
                    return Err(e.into());
                }
                ObjectHandle {
                    object: cloned.object,
                    rights: m.ceiling,
                }
            };

            let req = MapRequest {
                start: m.start,
                len: m.end - m.start,
                offset: m.offset,
                perm: m.perm,
                sharing: m.sharing,
                region: child_home,
            };
            if let Err(e) = self.vm_map_copy(new_area, handle, req, &m, alloc) {
                cleanup_clone(self, child_space, &created_objs);
                return Err(e);
            }
        }

        // Non-fallible commit phase: freeze all shared unpinned parent frames now that
        // every child area, object, and mapping is committed.
        for &frame in frames_to_freeze.as_slice() {
            let _ = self.begin_cow_freeze(frame)?;
        }

        Ok((child_space, child_root))
    }
}
