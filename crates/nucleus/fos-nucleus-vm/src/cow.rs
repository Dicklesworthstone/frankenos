//! `FrameMeta`, pin/external-writer tracking, multi-CPU writable TLB entries,
//! and the `FrameEpoch` COW freeze protocol (`NUC.05`, Plan §9.4 & §9.6:
//! `fos-urkl`, `fos-molk`).
//!
//! State machine for a frame under COW freeze (`Plan §9.6`):
//!   `Mutable { gen }` -> `Freezing { gen, pending_cpus, enumeration_sealed }`
//!     (published BEFORE downgrading the first writable translation!)
//!   -> `Frozen { gen, frozen_content }`
//!     (published ONLY AFTER `enumeration_sealed`, all `pending_cpus` have sent
//!      matching-generation shootdown ACKs, and `external_writers == 0`).
//!
//! While `Freezing`:
//! - New writers and pins are blocked (`VmError::Busy`).
//! - Competing COW faults park (`Resolved::Parked { frame, freeze_gen }`) rather
//!   than copying an unstable image while a writer still holds a stale TLB entry.
//! - A delayed writer's `late_store_via_stale_tlb` before its ACK lands cleanly
//!   in the frame and becomes part of `frozen_content` once its ACK arrives.

use crate::locking::LockKind;
use crate::{
    CensusFault, CpuId, FrameId, ObjectId, ObjectKind, RegionId, Seed, SpaceId, Vm, VmError,
};
use fos_frame_sync::AllocBudget;

pub const MAX_PENDING_CPUS: usize = 8;

/// Frame freeze epoch state (`Plan §9.6`, `fos-molk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameEpoch {
    Mutable {
        generation: u64,
    },
    Freezing {
        generation: u64,
        pending_cpus: [Option<CpuId>; MAX_PENDING_CPUS],
        pending_len: u8,
        enumeration_sealed: bool,
    },
    Frozen {
        generation: u64,
        frozen_content: u64,
    },
}

impl FrameEpoch {
    pub const fn generation(self) -> u64 {
        match self {
            Self::Mutable { generation }
            | Self::Freezing { generation, .. }
            | Self::Frozen { generation, .. } => generation,
        }
    }

    pub const fn is_freezing(self) -> bool {
        matches!(self, Self::Freezing { .. })
    }

    pub const fn is_frozen(self) -> bool {
        matches!(self, Self::Frozen { .. })
    }
}

/// Per-frame metadata (`Plan §9.4, §9.6, §9.10`): ownership charge payer,
/// deterministic simulated content tag, pin refcount, external writer count,
/// monotone `no_dump` bit, and `FrameEpoch` freeze state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameMeta {
    /// Payer region charged `page_size` bytes for this frame (`None` for externally pinned/non-charged frames).
    pub payer: Option<RegionId>,
    pub page_size: u64,
    pub content: u64,
    pub pin_count: u32,
    pub external_writers: u32,
    pub no_dump: bool,
    pub epoch: FrameEpoch,
}

/// Active writable hardware TLB entry on a specific CPU (`fos-molk`, `fos-bjud`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActiveWritableTlb {
    pub cpu: CpuId,
    pub space: SpaceId,
    pub page: u64,
    pub object: ObjectId,
    pub obj_page: u64,
    pub frame: FrameId,
    pub generation: u64,
}

impl Vm {
    pub fn frame_meta(&self, frame: FrameId) -> Option<&FrameMeta> {
        self.frames.get(&frame)
    }

    pub fn frame_content(&self, frame: FrameId) -> Option<u64> {
        self.frames.get(&frame).map(|m| m.content)
    }

    pub(crate) fn frame_has_pending_writers(&self, frame: FrameId) -> bool {
        self.frames.get(&frame).is_some_and(|m| {
            m.external_writers > 0 || matches!(m.epoch, FrameEpoch::Freezing { .. })
        })
    }

    /// Write simulated page content to a live `Mutable` frame (used by tests to
    /// verify exact content visibility across COW, cloning, and late stores).
    /// Refuses `Sealed` or executable (`Perm::RX`) frames (`DEC-25` / `FOS-INV-11`).
    pub fn write_frame_content(&mut self, frame: FrameId, content: u64) -> Result<(), VmError> {
        let sealed_or_exec = self.frame_is_sealed_or_executable(frame);
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&frame) {
            Some(meta) => {
                if sealed_or_exec {
                    Err(VmError::Rule)
                } else {
                    match meta.epoch {
                        FrameEpoch::Mutable { .. } => {
                            meta.content = content;
                            Ok(())
                        }
                        FrameEpoch::Freezing { .. } => Err(VmError::Busy),
                        FrameEpoch::Frozen { .. } => Err(VmError::Rule),
                    }
                }
            }
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        res
    }

    /// Pin page `page_idx` of `object` for DMA or a registered buffer (`fos-urkl`,
    /// Plan §9.4). If an anonymous page is not yet committed (shared zero page),
    /// materializes a private zeroed frame first and charges `object.home`.
    pub fn frame_pin(
        &mut self,
        object: ObjectId,
        page_idx: u64,
        alloc: &mut AllocBudget,
    ) -> Result<FrameId, VmError> {
        let obj = *self.object(object).ok_or(VmError::Stale)?;
        if page_idx >= obj.pages {
            return Err(VmError::Range);
        }
        let frame = if let Some(base) = obj.base {
            let fid = FrameId::Physical(base + page_idx * obj.page_size);
            if self.frames.get(&fid).is_none() {
                self.frames.try_insert(
                    fid,
                    FrameMeta {
                        payer: None,
                        page_size: obj.page_size,
                        content: 0,
                        pin_count: 0,
                        external_writers: 0,
                        no_dump: obj.no_dump,
                        epoch: FrameEpoch::Mutable { generation: 1 },
                    },
                    alloc,
                )?;
            }
            fid
        } else if let Some(&existing) = self.committed.get(&(object.0, page_idx)) {
            existing
        } else {
            // Plan §9.4: materialize a private zeroed frame before pinning a shared zero page.
            let charged = obj.kind == ObjectKind::Anonymous;
            if charged {
                self.afford(obj.home, obj.page_size)?;
            }
            let fid = FrameId::Model(self.next_frame);
            let meta = FrameMeta {
                payer: if charged { Some(obj.home) } else { None },
                page_size: obj.page_size,
                content: 0,
                pin_count: 0,
                external_writers: 0,
                no_dump: obj.no_dump,
                epoch: FrameEpoch::Mutable { generation: 1 },
            };
            self.frames.try_insert(fid, meta, alloc)?;
            if let Err(e) = self.committed.try_insert((object.0, page_idx), fid, alloc) {
                self.frames.remove(&fid);
                return Err(e.into());
            }
            self.next_frame += 1;
            if charged {
                self.charge(obj.home, obj.page_size);
            }
            fid
        };

        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&frame) {
            Some(meta) => {
                if meta.epoch.is_freezing() {
                    Err(VmError::Busy)
                } else if let Some(next) = meta.pin_count.checked_add(1) {
                    meta.pin_count = next;
                    Ok(frame)
                } else {
                    Err(VmError::Limit)
                }
            }
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        res
    }

    /// Release one pin on `frame`. Refuses if external writers are still active on the last pin.
    /// If the last pin drops on a model frame that is no longer referenced by any object
    /// (for example after all COW mappings broke away while DMA held a pin), reclaims the
    /// frame and refunds its payer.
    pub fn frame_unpin(&mut self, frame: FrameId) -> Result<(), VmError> {
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&frame) {
            Some(meta) => {
                if meta.pin_count == 0 {
                    Err(VmError::Rule)
                } else if meta.pin_count == 1 && meta.external_writers > 0 {
                    Err(VmError::Busy)
                } else {
                    meta.pin_count -= 1;
                    Ok(meta.pin_count == 0)
                }
            }
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        let dropped_to_zero = res?;
        if dropped_to_zero
            && matches!(frame, FrameId::Model(_))
            && !self.committed.as_slice().iter().any(|(_, f)| *f == frame)
            && let Some(removed) = self.frames.remove(&frame)
            && let Some(payer) = removed.payer
        {
            self.refund(payer, removed.page_size);
        }
        Ok(())
    }

    /// True if `frame` backs any `ObjectKind::Sealed` object (pinned physical or
    /// committed model) or any live executable (`Perm::RX`) mapping (`DEC-25` /
    /// `FOS-INV-11`: no sealed/executable frame may accept external DMA writes).
    fn frame_is_sealed_or_executable(&self, frame: FrameId) -> bool {
        match frame {
            FrameId::Physical(phys) => {
                for (oid, obj) in self.objects.as_slice().iter().enumerate() {
                    let Some(obj) = obj else {
                        continue;
                    };
                    let Some(base) = obj.base else {
                        continue;
                    };
                    let end = base.saturating_add(obj.pages.saturating_mul(obj.page_size));
                    if base <= phys && phys < end {
                        if obj.kind == ObjectKind::Sealed {
                            return true;
                        }
                        let byte_off = phys - base;
                        if self.mappings().any(|(_, m)| {
                            m.object.0 == oid
                                && m.perm.executable()
                                && m.offset <= byte_off
                                && byte_off < m.offset + (m.end - m.start)
                        }) {
                            return true;
                        }
                    }
                }
                false
            }
            FrameId::Model(_) => {
                for &((oid, obj_page), f) in self.committed.as_slice() {
                    if f != frame {
                        continue;
                    }
                    let Some(obj) = self.object(ObjectId(oid)) else {
                        continue;
                    };
                    if obj.kind == ObjectKind::Sealed {
                        return true;
                    }
                    let byte_off = obj_page.saturating_mul(obj.page_size);
                    if self.mappings().any(|(_, m)| {
                        m.object.0 == oid
                            && m.perm.executable()
                            && m.offset <= byte_off
                            && byte_off < m.offset + (m.end - m.start)
                    }) {
                        return true;
                    }
                }
                false
            }
        }
    }

    /// Begin an external DMA/device write against a pinned frame (`fos-urkl`).
    pub fn external_writer_begin(&mut self, frame: FrameId) -> Result<(), VmError> {
        let sealed_or_exec = self.frame_is_sealed_or_executable(frame);
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&frame) {
            Some(meta) => {
                if meta.pin_count == 0 || sealed_or_exec {
                    Err(VmError::Rule)
                } else if !matches!(meta.epoch, FrameEpoch::Mutable { .. }) {
                    Err(VmError::Busy)
                } else if let Some(next) = meta.external_writers.checked_add(1) {
                    meta.external_writers = next;
                    Ok(())
                } else {
                    Err(VmError::Limit)
                }
            }
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        res
    }

    /// Complete/drain an external DMA/device write against a pinned frame, optionally
    /// delivering its final written value into `meta.content` (`fos-urkl`).
    pub fn external_writer_drain(
        &mut self,
        frame: FrameId,
        written_content: Option<u64>,
    ) -> Result<(), VmError> {
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&frame) {
            Some(meta) => {
                if meta.external_writers == 0 {
                    Err(VmError::Rule)
                } else {
                    if let Some(val) = written_content {
                        meta.content = val;
                    }
                    meta.external_writers -= 1;
                    // If the frame was freezing and waiting only on this external writer, seal to Frozen.
                    if let FrameEpoch::Freezing {
                        generation,
                        pending_len: 0,
                        enumeration_sealed: true,
                        ..
                    } = meta.epoch
                        && meta.external_writers == 0
                    {
                        meta.epoch = FrameEpoch::Frozen {
                            generation,
                            frozen_content: meta.content,
                        };
                    }
                    Ok(())
                }
            }
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        res
    }

    /// Record an active writable TLB entry on `cpu` when a write fault installs `frame`.
    pub(crate) fn record_writable_tlb(
        &mut self,
        entry: ActiveWritableTlb,
        alloc: &mut AllocBudget,
    ) -> Result<(), VmError> {
        if let Some(pos) = self
            .active_writable_tlbs
            .as_slice()
            .iter()
            .position(|t| t.cpu == entry.cpu && t.space == entry.space && t.page == entry.page)
            && let Some(slot) = self.active_writable_tlbs.get_mut(pos)
        {
            *slot = entry;
            return Ok(());
        }
        self.active_writable_tlbs.try_push(entry, alloc)?;
        Ok(())
    }

    pub(crate) fn drop_writable_tlbs_in_range(&mut self, space: SpaceId, start: u64, end: u64) {
        let mut dropped_any = false;
        let mut i = 0;
        while i < self.active_writable_tlbs.len() {
            let hit = self
                .active_writable_tlbs
                .get(i)
                .is_some_and(|t| t.space == space && start <= t.page && t.page < end);
            if hit {
                let _removed = self
                    .active_writable_tlbs
                    .try_swap_remove(i)
                    .expect("loop bound i < active_writable_tlbs.len()");
                dropped_any = true;
            } else {
                i += 1;
            }
        }
        if !dropped_any {
            return;
        }
        // Any `FrameEpoch::Freezing` frame whose pending CPU just lost its last
        // active writable TLB entry must retire that CPU (and promote to `Frozen`
        // if no pending CPUs or external writers remain) so unmap/protect/move/
        // teardown never permanently strands the frame in `Freezing` (`FOS-INV-27`).
        let mut fi = 0;
        while fi < self.frames.len() {
            let Some(&(fid, meta)) = self.frames.as_slice().get(fi) else {
                break;
            };
            if let FrameEpoch::Freezing {
                generation,
                pending_cpus,
                pending_len,
                enumeration_sealed,
            } = meta.epoch
            {
                let mut new_pending = [None; MAX_PENDING_CPUS];
                let mut new_len: u8 = 0;
                for cpu in pending_cpus[..pending_len as usize].iter().flatten() {
                    let still_live = self
                        .active_writable_tlbs
                        .as_slice()
                        .iter()
                        .any(|t| t.frame == fid && t.cpu == *cpu);
                    if still_live {
                        new_pending[new_len as usize] = Some(*cpu);
                        new_len += 1;
                    }
                }
                if new_len != pending_len {
                    let fg = LockKind::FrameGuard(fid);
                    self.locks.acquire(fg);
                    if let Some(live_meta) = self.frames.get_mut(&fid) {
                        if enumeration_sealed && new_len == 0 && live_meta.external_writers == 0 {
                            live_meta.epoch = FrameEpoch::Frozen {
                                generation,
                                frozen_content: live_meta.content,
                            };
                        } else {
                            live_meta.epoch = FrameEpoch::Freezing {
                                generation,
                                pending_cpus: new_pending,
                                pending_len: new_len,
                                enumeration_sealed,
                            };
                        }
                    }
                    self.locks.release(fg);
                }
            }
            fi += 1;
        }
    }

    /// Begin the `FrameEpoch` COW freeze protocol on `frame` (`fos-molk`, Plan §9.6):
    /// publishes `Mutable(g) -> Freezing(g, pending_acks)` BEFORE downgrading the
    /// first writable translation, enumerates active remote writer CPUs, seals
    /// enumeration, and transitions to `Frozen(g)` only once all writer shootdowns
    /// and external writers have completed.
    pub fn begin_cow_freeze(&mut self, frame: FrameId) -> Result<u64, VmError> {
        if matches!(frame, FrameId::Physical(_)) {
            return Err(VmError::Rule);
        }
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let cur = match self.frames.get(&frame) {
            Some(m) => *m,
            None => {
                self.locks.release(fg);
                return Err(VmError::Stale);
            }
        };
        match cur.epoch {
            FrameEpoch::Frozen { generation, .. } | FrameEpoch::Freezing { generation, .. } => {
                self.locks.release(fg);
                Ok(generation)
            }
            FrameEpoch::Mutable { generation } => {
                // Step 1: enumerate all CPUs holding active writable TLB entries for `frame`
                // BEFORE mutating state; fail closed if more than MAX_PENDING_CPUS writers exist.
                let mut pending = [None; MAX_PENDING_CPUS];
                let mut pending_len: u8 = 0;
                for t in self.active_writable_tlbs.as_slice() {
                    if t.frame == frame
                        && !pending[..pending_len as usize]
                            .iter()
                            .flatten()
                            .any(|&c| c == t.cpu)
                    {
                        if (pending_len as usize) >= MAX_PENDING_CPUS {
                            self.locks.release(fg);
                            return Err(VmError::Limit);
                        }
                        pending[pending_len as usize] = Some(t.cpu);
                        pending_len += 1;
                    }
                }
                // Step 2: publish Freezing BEFORE downgrading the first writable translation!
                if let Some(meta) = self.frames.get_mut(&frame) {
                    meta.epoch = FrameEpoch::Freezing {
                        generation,
                        pending_cpus: [None; MAX_PENDING_CPUS],
                        pending_len: 0,
                        enumeration_sealed: false,
                    };
                }
                // Step 3: downgrade installed writable translations for `frame` so new faults
                // must enter the fault path and observe `Freezing` / `Frozen`.
                if !self.seeded(Seed::KeepTranslations) {
                    while let Some(&(key, _)) = self
                        .translations
                        .as_slice()
                        .iter()
                        .find(|(_, tr)| tr.frame == frame && tr.perm.writable())
                    {
                        self.translations.remove(&key);
                    }
                }
                // Step 4: seal enumeration and transition to Frozen ONLY if zero pending ACKs & zero external writers.
                if let Some(meta) = self.frames.get_mut(&frame) {
                    if pending_len == 0 && meta.external_writers == 0 {
                        meta.epoch = FrameEpoch::Frozen {
                            generation,
                            frozen_content: meta.content,
                        };
                    } else {
                        meta.epoch = FrameEpoch::Freezing {
                            generation,
                            pending_cpus: pending,
                            pending_len,
                            enumeration_sealed: true,
                        };
                    }
                }
                self.locks.release(fg);
                Ok(generation)
            }
        }
    }

    /// Execute a delayed writer's store through its still-live stale writable TLB
    /// entry BEFORE it sends its shootdown ACK (`fos-molk`, Plan §9.6).
    ///
    /// Once `ack_shootdown` retires the CPU's stale TLB entry, this refuses with `VmError::Stale`.
    pub fn late_store_via_stale_tlb(
        &mut self,
        cpu: CpuId,
        space: SpaceId,
        addr: u64,
        new_content: u64,
    ) -> Result<FrameId, VmError> {
        let page_size = self.space(space)?.granule.page_size();
        let page = addr & !(page_size - 1);
        let tlb = self
            .active_writable_tlbs
            .as_slice()
            .iter()
            .find(|t| t.cpu == cpu && t.space == space && t.page == page)
            .copied()
            .ok_or(VmError::Stale)?;
        let fg = LockKind::FrameGuard(tlb.frame);
        self.locks.acquire(fg);
        let res = match self.frames.get_mut(&tlb.frame) {
            Some(meta) => match meta.epoch {
                FrameEpoch::Mutable { .. } | FrameEpoch::Freezing { .. } => {
                    meta.content = new_content;
                    Ok(tlb.frame)
                }
                FrameEpoch::Frozen { .. } => Err(VmError::Stale),
            },
            None => Err(VmError::Stale),
        };
        self.locks.release(fg);
        res
    }

    /// Acknowledge a delayed writer TLB shootdown for `(frame, cpu, gen)` (`fos-molk`).
    ///
    /// Rejects stale generations with `VmError::Stale`. Returns `Ok(true)` when
    /// this ACK completes the freeze and publishes `FrameEpoch::Frozen { gen, frozen_content }`.
    pub fn ack_shootdown(
        &mut self,
        frame: FrameId,
        cpu: CpuId,
        generation: u64,
    ) -> Result<bool, VmError> {
        let fg = LockKind::FrameGuard(frame);
        self.locks.acquire(fg);
        let Some(meta) = self.frames.get_mut(&frame) else {
            self.locks.release(fg);
            return Err(VmError::Stale);
        };
        let FrameEpoch::Freezing {
            generation: active_gen,
            mut pending_cpus,
            mut pending_len,
            enumeration_sealed,
        } = meta.epoch
        else {
            self.locks.release(fg);
            return Err(VmError::Stale);
        };
        if generation != active_gen {
            self.locks.release(fg);
            return Err(VmError::Stale);
        }
        let Some(pos) = pending_cpus[..pending_len as usize]
            .iter()
            .position(|c| *c == Some(cpu))
        else {
            self.locks.release(fg);
            return Err(VmError::Stale);
        };
        for i in pos..(pending_len as usize).saturating_sub(1) {
            pending_cpus[i] = pending_cpus[i + 1];
        }
        pending_len -= 1;
        pending_cpus[pending_len as usize] = None;

        let became_frozen = enumeration_sealed && pending_len == 0 && meta.external_writers == 0;
        if became_frozen {
            meta.epoch = FrameEpoch::Frozen {
                generation: active_gen,
                frozen_content: meta.content,
            };
        } else {
            meta.epoch = FrameEpoch::Freezing {
                generation: active_gen,
                pending_cpus,
                pending_len,
                enumeration_sealed,
            };
        }
        self.locks.release(fg);

        // Retire `cpu`'s active writable TLB entries for `frame`.
        let mut i = 0;
        while i < self.active_writable_tlbs.len() {
            let hit = self
                .active_writable_tlbs
                .get(i)
                .is_some_and(|t| t.cpu == cpu && t.frame == frame);
            if hit {
                let _removed = self
                    .active_writable_tlbs
                    .try_swap_remove(i)
                    .expect("loop bound i < active_writable_tlbs.len()");
            } else {
                i += 1;
            }
        }
        Ok(became_frozen)
    }

    /// Independent frame-state census (`fos-molk`, `fos-urkl`):
    /// - A `Frozen` frame has zero active writable TLB entries and zero external writers.
    /// - A `Frozen` frame's `frozen_content` matches `meta.content`.
    /// - Every `active_writable_tlbs` entry refers to a live frame that is NOT `Frozen`.
    pub(crate) fn census_frames(&self) -> Result<(), CensusFault> {
        for &(fid, meta) in self.frames.as_slice() {
            if let FrameEpoch::Freezing {
                pending_cpus,
                pending_len,
                enumeration_sealed: true,
                ..
            } = meta.epoch
            {
                let len = pending_len as usize;
                if len > MAX_PENDING_CPUS || (len == 0 && meta.external_writers == 0) {
                    return Err(CensusFault::FrameState(fid));
                }
                for slot in &pending_cpus[..len] {
                    let Some(cpu) = *slot else {
                        return Err(CensusFault::FrameState(fid));
                    };
                    if !self
                        .active_writable_tlbs
                        .as_slice()
                        .iter()
                        .any(|t| t.frame == fid && t.cpu == cpu)
                    {
                        return Err(CensusFault::FrameState(fid));
                    }
                }
            }
            if let FrameEpoch::Frozen { frozen_content, .. } = meta.epoch {
                if meta.external_writers > 0 || frozen_content != meta.content {
                    return Err(CensusFault::FrameState(fid));
                }
                if self
                    .active_writable_tlbs
                    .as_slice()
                    .iter()
                    .any(|t| t.frame == fid)
                {
                    return Err(CensusFault::FrameState(fid));
                }
            }
            if meta.external_writers > 0 && meta.pin_count == 0 {
                return Err(CensusFault::FrameState(fid));
            }
            if matches!(fid, FrameId::Model(_))
                && meta.pin_count == 0
                && !self.committed.as_slice().iter().any(|(_, f)| *f == fid)
            {
                return Err(CensusFault::FrameState(fid));
            }
        }
        Ok(())
    }
}
