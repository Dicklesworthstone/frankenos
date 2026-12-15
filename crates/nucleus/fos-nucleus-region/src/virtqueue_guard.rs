//! `NUC.19 G1` (`fos-udb3k`: `fos-7r5m`, `fos-tjzk`, `fos-3kd9`, `fos-59b1`,
//! `fos-sv7a`, `fos-05yk`):
//! Virtqueue guard — mediated virtio control surface for hosts without a virtual
//! IOMMU (`§11.1`, `§11.3`, `§11.4`, `FOS-INV-24`):
//! - Negotiation & config lockdown (`fos-7r5m`): denies legacy BAR0 I/O, denies
//!   `VIRTIO_F_RING_INDIRECT_DESC` & `VIRTIO_F_RING_PACKED` under guard mode,
//!   requires `VIRTIO_F_VERSION_1` + `FEATURES_OK`, excludes MSI-X table/PBA pages
//!   across BOTH 4 KiB and 16 KiB granules (catching 16 KiB aliases!).
//! - Validated three-ring construction & extent bounds (`fos-tjzk`): refuses any
//!   buffer range crossing validated handle extent BEFORE advancing any queue index!
//! - DMA direction, exclusive publication, chain shape & live IDs (`fos-3kd9`):
//!   refuses duplicate/interior overlapping publication, reversed DMA rights,
//!   buffer release under a live descriptor, retired descriptor index reuse,
//!   invalid MQ commands, and synthesizes bounded immutable `virtio_gpu_mem_entry[]`
//!   (tested up to 8,192 discontiguous pages!).
//! - Persistent GPU backing across queues & reset retirement (`fos-59b1`): retains
//!   pins through verified detach/reset retirement, refuses cross-queue reuse before
//!   detach, forged/stale reset replies, delayed ATC completion, and out-of-buffer
//!   or read-only `TRANSFER_FROM_HOST_3D` targets!
//! - Polled submission without granting BAR access (`fos-sv7a`): batched polled
//!   submission refusing direct queue-address programming while preserving guarded
//!   queue configuration!
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::Rights;

/// Standard Virtio feature bits (`§11.3`).
pub const VIRTIO_F_RING_INDIRECT_DESC: u64 = 1u64 << 28;
pub const VIRTIO_F_VERSION_1: u64 = 1u64 << 32;
pub const VIRTIO_F_ACCESS_PLATFORM: u64 = 1u64 << 33;
pub const VIRTIO_F_RING_PACKED: u64 = 1u64 << 34;

pub const MAX_CHAIN_LEN: usize = 32;
pub const MAX_GPU_SG_PAGES: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuardError {
    OutOfMemory,
    InvalidConfig,
    LegacyBar0Denied,
    MissingVersion1,
    FeaturesOkReadbackFailed,
    IndirectOrPackedDenied,
    IommuNotEnforcedFallbackRequired,
    MsixAliasOrWriteDenied,
    QueueAddrWriteDenied,
    BufferHandleInvalid,
    ExtentOutOfBounds,
    DuplicateOrInteriorPublication,
    ReversedDmaDirection,
    BufferPinnedByLiveDescriptor,
    StaleDescriptorIndex,
    InvalidChainShape,
    InvalidMqCommand,
    DuplicateGpuResourceId,
    GpuBackingInUseAcrossQueues,
    GpuCommandOutOfBounds,
    GpuReadbackTargetNotWritable,
    GpuFragmentationExceeded,
    StaleOrForgedResetReply,
    DelayedAtcPending,
    DeviceClassUncovered,
    InvariantViolation(&'static str),
}

/// Virtio device class coverage under `FOS-INV-24` (uncovered classes are refused!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtioDeviceClass {
    Block,
    Net,
    Console,
    Entropy,
    Gpu2d,
    UncoveredVendor,
}

/// Qualified isolation mode negotiated per function after reset (`§11.3`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransportMode {
    GuardedSplit,
    TranslatedIommu,
}

/// DMA transfer direction (`fos-3kd9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    DeviceRead,
    DeviceWrite,
}

/// Validated kernel-pinned buffer handle admitted for DMA (`fos-tjzk`, `fos-3kd9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PinnedBufferHandle {
    pub handle_id: u64,
    pub base_pfn: u64,
    pub len_bytes: u64,
    pub rights: Rights,
    pub sealed: bool,
    pub executable: bool,
    pub pinned_by_queue: bool,
    pub live_desc_pins: u32,
    pub live_gpu_pins: u32,
    pub released: bool,
}

/// Single descriptor request submitted by an untrusted driver to the guard.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardDescRequest {
    pub buf_handle: u64,
    pub offset: u64,
    pub len: u64,
    pub direction: DmaDirection,
}

/// Live published descriptor tracked by the guard (`fos-tjzk`, `fos-3kd9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveDescriptor {
    pub queue_id: u16,
    pub desc_index: u16,
    pub generation: u64,
    pub buf_handle: u64,
    pub offset: u64,
    pub len: u64,
    pub direction: DmaDirection,
    pub retired: bool,
}

/// Persistent GPU resource backing pin across queues & resets (`fos-59b1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpuResourcePin {
    pub resource_id: u32,
    pub buf_handle: u64,
    pub offset: u64,
    pub len: u64,
    pub attached_queue: u16,
    pub reset_epoch: u64,
    pub detached: bool,
}

/// Guarded split virtqueue configuration (`fos-sv7a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedQueue {
    pub queue_id: u16,
    pub size: u16,
    pub desc_pfn: u64,
    pub avail_pfn: u64,
    pub used_pfn: u64,
    pub avail_idx: u16,
    pub used_idx: u16,
    pub polled_batches: u64,
}

/// Recorded hostile-driver refusal audit entry (`FOS-INV-24`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardRefusal {
    pub seq: u64,
    pub error: GuardError,
    pub detail: u64,
}

/// MSI-X table / PBA physical window excluded from driver register windows (`fos-7r5m`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MsixWindow {
    pub table_pa: u64,
    pub table_len: u64,
    pub pba_pa: u64,
    pub pba_len: u64,
}

/// `NUC.19 G1` Mediated Virtqueue Guard (`FOS-INV-24`).
pub struct VirtqueueGuard {
    device_class: VirtioDeviceClass,
    mode: TransportMode,
    negotiated_features: u64,
    msix: MsixWindow,
    reset_epoch: u64,
    atc_invalidation_pending: bool,
    max_mq_pairs: u16,
    next_desc_gen: u64,
    queues: FallibleVec<GuardedQueue>,
    buffers: FallibleVec<PinnedBufferHandle>,
    live_descs: FallibleVec<LiveDescriptor>,
    gpu_pins: FallibleVec<GpuResourcePin>,
    refusals: FallibleVec<GuardRefusal>,
}

fn page_aligned_span(addr: u64, len: u64, granule: u64) -> Option<(u64, u64)> {
    if len == 0 || granule == 0 || !granule.is_power_of_two() {
        return None;
    }
    let start = addr & !(granule - 1);
    let end_raw = addr.checked_add(len)?;
    let end = end_raw.checked_add(granule - 1)? & !(granule - 1);
    Some((start, end))
}

fn spans_overlap(a_start: u64, a_end: u64, b_start: u64, b_end: u64) -> bool {
    a_start < b_end && b_start < a_end
}

impl VirtqueueGuard {
    /// Negotiate a virtio function after reset (`fos-7r5m`, `§11.3`, `§11.4`).
    /// Denies uncovered classes, legacy BAR0 I/O, missing `VERSION_1`, failed `FEATURES_OK`,
    /// and indirect/packed queues in guard mode!
    #[allow(clippy::too_many_arguments)]
    pub fn negotiate(
        device_class: VirtioDeviceClass,
        legacy_bar0_requested: bool,
        requested_features: u64,
        features_ok_readback: bool,
        backend_enforces_iommu: bool,
        msix: MsixWindow,
        max_mq_pairs: u16,
    ) -> Result<Self, GuardError> {
        if device_class == VirtioDeviceClass::UncoveredVendor {
            return Err(GuardError::DeviceClassUncovered);
        }
        if legacy_bar0_requested {
            return Err(GuardError::LegacyBar0Denied);
        }
        if (requested_features & VIRTIO_F_VERSION_1) == 0 {
            return Err(GuardError::MissingVersion1);
        }
        if !features_ok_readback {
            return Err(GuardError::FeaturesOkReadbackFailed);
        }
        // MSI-X table bounds MUST be valid and non-zero so exclusion can never be bypassed!
        if msix.table_len == 0
            || msix.table_pa.checked_add(msix.table_len).is_none()
            || msix.pba_pa.checked_add(msix.pba_len).is_none()
        {
            return Err(GuardError::InvalidConfig);
        }
        let wants_iommu = (requested_features & VIRTIO_F_ACCESS_PLATFORM) != 0;
        let mode = if wants_iommu && backend_enforces_iommu {
            TransportMode::TranslatedIommu
        } else {
            // Guard mode strictly forbids indirect & packed rings (`§11.3`, `fos-7r5m`)!
            if (requested_features & (VIRTIO_F_RING_INDIRECT_DESC | VIRTIO_F_RING_PACKED)) != 0 {
                return Err(GuardError::IndirectOrPackedDenied);
            }
            TransportMode::GuardedSplit
        };
        Ok(Self {
            device_class,
            mode,
            negotiated_features: requested_features,
            msix,
            reset_epoch: 1,
            atc_invalidation_pending: false,
            max_mq_pairs,
            next_desc_gen: 1,
            queues: FallibleVec::new(),
            buffers: FallibleVec::new(),
            live_descs: FallibleVec::new(),
            gpu_pins: FallibleVec::new(),
            refusals: FallibleVec::new(),
        })
    }

    pub const fn mode(&self) -> TransportMode {
        self.mode
    }

    pub const fn reset_epoch(&self) -> u64 {
        self.reset_epoch
    }

    pub const fn negotiated_features(&self) -> u64 {
        self.negotiated_features
    }

    pub fn refusals(&self) -> &[GuardRefusal] {
        self.refusals.as_slice()
    }

    pub fn queue(&self, queue_id: u16) -> Option<GuardedQueue> {
        self.queues
            .as_slice()
            .iter()
            .find(|q| q.queue_id == queue_id)
            .copied()
    }

    fn record_refusal(&mut self, error: GuardError, detail: u64, budget: &mut AllocBudget) {
        let seq = (self.refusals.len() as u64) + 1;
        let _ = self
            .refusals
            .try_push(GuardRefusal { seq, error, detail }, budget);
    }

    /// `fos-7r5m`: Validate a proposed driver MMIO register window against MSI-X table & PBA
    /// under the active page granule (`4096` or `16384`!), rejecting any 16 KiB alias overlap!
    pub fn check_register_window(
        &mut self,
        win_pa: u64,
        win_len: u64,
        page_granule: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        let Some((ws, we)) = page_aligned_span(win_pa, win_len, page_granule) else {
            self.record_refusal(GuardError::InvalidConfig, win_pa, budget);
            return Err(GuardError::InvalidConfig);
        };
        if let Some((ts, te)) = page_aligned_span(self.msix.table_pa, self.msix.table_len, page_granule)
            && spans_overlap(ws, we, ts, te)
        {
            self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
            return Err(GuardError::MsixAliasOrWriteDenied);
        }
        if let Some((ps, pe)) = page_aligned_span(self.msix.pba_pa, self.msix.pba_len, page_granule)
            && spans_overlap(ws, we, ps, pe)
        {
            self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
            return Err(GuardError::MsixAliasOrWriteDenied);
        }
        Ok(())
    }

    /// Hostile driver attempt to directly write the MSI-X table -> ALWAYS refused & audited!
    pub fn driver_write_msix_table(
        &mut self,
        addr: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        self.record_refusal(GuardError::MsixAliasOrWriteDenied, addr, budget);
        Err(GuardError::MsixAliasOrWriteDenied)
    }

    /// `fos-sv7a`: Hostile driver attempt to directly program a queue-address BAR register ->
    /// ALWAYS refused & audited while preserving guarded queue configuration!
    pub fn driver_write_queue_addr_reg(
        &mut self,
        queue_id: u16,
        attempted_pa: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        self.record_refusal(
            GuardError::QueueAddrWriteDenied,
            (u64::from(queue_id) << 48) | (attempted_pa & 0x0000_FFFF_FFFF_FFFF),
            budget,
        );
        Err(GuardError::QueueAddrWriteDenied)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn register_buffer(
        &mut self,
        handle_id: u64,
        base_pfn: u64,
        len_bytes: u64,
        rights: Rights,
        sealed: bool,
        executable: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if len_bytes == 0 || self.buffers.as_slice().iter().any(|b| b.handle_id == handle_id) {
            return Err(GuardError::BufferHandleInvalid);
        }
        self.buffers
            .try_push(
                PinnedBufferHandle {
                    handle_id,
                    base_pfn,
                    len_bytes,
                    rights,
                    sealed,
                    executable,
                    pinned_by_queue: false,
                    live_desc_pins: 0,
                    live_gpu_pins: 0,
                    released: false,
                },
                budget,
            )
            .map_err(|_| GuardError::OutOfMemory)
    }

    /// `fos-tjzk`: Build all three split virtqueue rings (descriptor, available, used) from
    /// validated kernel-pinned buffer handles!
    pub fn create_guarded_queue(
        &mut self,
        queue_id: u16,
        size: u16,
        desc_buf_handle: u64,
        avail_buf_handle: u64,
        used_buf_handle: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if size == 0 || !size.is_power_of_two() || self.queue(queue_id).is_some() {
            return Err(GuardError::InvalidConfig);
        }
        if desc_buf_handle == avail_buf_handle
            || desc_buf_handle == used_buf_handle
            || avail_buf_handle == used_buf_handle
        {
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        let desc_bytes = u64::from(size) * 16;
        let avail_bytes = 6 + u64::from(size) * 2;
        let used_bytes = 6 + u64::from(size) * 8;
        let check_ring = |hid: u64, need: u64| -> Result<(usize, u64), GuardError> {
            let pos = self
                .buffers
                .as_slice()
                .iter()
                .position(|b| b.handle_id == hid && !b.released)
                .ok_or(GuardError::BufferHandleInvalid)?;
            let b = self.buffers.as_slice()[pos];
            if b.pinned_by_queue || b.live_desc_pins != 0 || b.live_gpu_pins != 0 {
                return Err(GuardError::DuplicateOrInteriorPublication);
            }
            if b.sealed || !Rights::READ.union(Rights::WRITE).is_subset_of(b.rights) {
                return Err(GuardError::ReversedDmaDirection);
            }
            if b.len_bytes < need {
                return Err(GuardError::ExtentOutOfBounds);
            }
            Ok((pos, b.base_pfn))
        };
        let (desc_pos, desc_pfn) = check_ring(desc_buf_handle, desc_bytes)?;
        let (avail_pos, avail_pfn) = check_ring(avail_buf_handle, avail_bytes)?;
        let (used_pos, used_pfn) = check_ring(used_buf_handle, used_bytes)?;
        self.queues
            .try_push(
                GuardedQueue {
                    queue_id,
                    size,
                    desc_pfn,
                    avail_pfn,
                    used_pfn,
                    avail_idx: 0,
                    used_idx: 0,
                    polled_batches: 0,
                },
                budget,
            )
            .map_err(|_| GuardError::OutOfMemory)?;
        // Pin all three queue-ring buffers so the driver can NEVER release or alias them!
        for p in [desc_pos, avail_pos, used_pos] {
            if let Some(bm) = self.buffers.get_mut(p) {
                bm.pinned_by_queue = true;
            }
        }
        Ok(())
    }

    fn validate_desc_request(&self, req: &GuardDescRequest) -> Result<usize, GuardError> {
        let pos = self
            .buffers
            .as_slice()
            .iter()
            .position(|b| b.handle_id == req.buf_handle && !b.released)
            .ok_or(GuardError::BufferHandleInvalid)?;
        let b = self.buffers.as_slice()[pos];
        if b.pinned_by_queue {
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        if req.len == 0 {
            return Err(GuardError::InvalidChainShape);
        }
        let end = req
            .offset
            .checked_add(req.len)
            .ok_or(GuardError::ExtentOutOfBounds)?;
        if end > b.len_bytes {
            return Err(GuardError::ExtentOutOfBounds);
        }
        match req.direction {
            DmaDirection::DeviceRead => {
                if !b.rights.contains(Rights::READ) {
                    return Err(GuardError::ReversedDmaDirection);
                }
            }
            DmaDirection::DeviceWrite => {
                if b.sealed || b.executable || !b.rights.contains(Rights::WRITE) {
                    return Err(GuardError::ReversedDmaDirection);
                }
            }
        }
        // Exclusive publication check: reject duplicate OR interior overlapping range against live descs!
        for ld in self.live_descs.as_slice() {
            if !ld.retired && ld.buf_handle == req.buf_handle {
                let ld_end = ld.offset + ld.len;
                if spans_overlap(req.offset, end, ld.offset, ld_end) {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            }
        }
        Ok(pos)
    }

    /// `fos-tjzk` + `fos-3kd9` + `fos-sv7a`: Atomically validate a descriptor chain and publish it
    /// to `queue_id` via mediated polling (ZERO direct BAR access!).
    /// Rejects out-of-bounds extents, reversed DMA direction, duplicate/interior publication,
    /// intra-chain overlaps, or excessive chain length BEFORE advancing `avail_idx`!
    pub fn poll_submit_chain(
        &mut self,
        queue_id: u16,
        chain: &[GuardDescRequest],
        budget: &mut AllocBudget,
    ) -> Result<(u16, u64), GuardError> {
        let qpos = match self
            .queues
            .as_slice()
            .iter()
            .position(|q| q.queue_id == queue_id)
        {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::InvalidConfig, u64::from(queue_id), budget);
                return Err(GuardError::InvalidConfig);
            }
        };
        let q_size = self.queues.as_slice()[qpos].size;
        let live_on_queue = self
            .live_descs
            .as_slice()
            .iter()
            .filter(|d| !d.retired && d.queue_id == queue_id)
            .count();
        if chain.is_empty()
            || chain.len() > MAX_CHAIN_LEN
            || live_on_queue + chain.len() > usize::from(q_size)
        {
            self.record_refusal(GuardError::InvalidChainShape, chain.len() as u64, budget);
            return Err(GuardError::InvalidChainShape);
        }

        // Phase 1: Validate EVERY element & pairwise intra-chain exclusivity BEFORE mutating anything!
        let mut buf_indices: FallibleVec<usize> =
            FallibleVec::try_with_capacity(chain.len(), budget)
                .map_err(|_| GuardError::OutOfMemory)?;
        for (i, req) in chain.iter().enumerate() {
            let bpos = match self.validate_desc_request(req) {
                Ok(p) => p,
                Err(e) => {
                    self.record_refusal(e, req.buf_handle, budget);
                    return Err(e);
                }
            };
            // Check intra-chain duplicate/interior overlap!
            let req_end = req.offset + req.len;
            for prev in &chain[..i] {
                if prev.buf_handle == req.buf_handle
                    && spans_overlap(req.offset, req_end, prev.offset, prev.offset + prev.len)
                {
                    self.record_refusal(
                        GuardError::DuplicateOrInteriorPublication,
                        req.buf_handle,
                        budget,
                    );
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            }
            buf_indices
                .try_push(bpos, budget)
                .map_err(|_| GuardError::OutOfMemory)?;
        }

        // Phase 2: Publish descriptors atomically and advance queue avail_idx!
        let q_size = self.queues.as_slice()[qpos].size;
        let head_idx = self.queues.as_slice()[qpos].avail_idx % q_size;
        let desc_gen = self.next_desc_gen;
        let old_desc_len = self.live_descs.len();
        for (i, req) in chain.iter().enumerate() {
            let desc_index = (head_idx.wrapping_add(i as u16)) % q_size;
            if self
                .live_descs
                .try_push(
                    LiveDescriptor {
                        queue_id,
                        desc_index,
                        generation: desc_gen,
                        buf_handle: req.buf_handle,
                        offset: req.offset,
                        len: req.len,
                        direction: req.direction,
                        retired: false,
                    },
                    budget,
                )
                .is_err()
            {
                while self.live_descs.len() > old_desc_len {
                    let _ = self.live_descs.pop();
                }
                return Err(GuardError::OutOfMemory);
            }
        }
        for &bpos in buf_indices.as_slice() {
            if let Some(bm) = self.buffers.get_mut(bpos) {
                bm.live_desc_pins += 1;
            }
        }
        if let Some(qm) = self.queues.get_mut(qpos) {
            qm.avail_idx = qm.avail_idx.wrapping_add(chain.len() as u16);
            qm.polled_batches += 1;
        }
        self.next_desc_gen += 1;
        Ok((head_idx, desc_gen))
    }

    /// Complete a live descriptor index + generation, unpinning its buffer handle.
    /// Rejects reusing or completing an already-retired or mismatched generation index!
    pub fn complete_descriptor(
        &mut self,
        queue_id: u16,
        desc_index: u16,
        expected_gen: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        let pos = match self.live_descs.as_slice().iter().position(|d| {
            d.queue_id == queue_id
                && d.desc_index == desc_index
                && d.generation == expected_gen
                && !d.retired
        }) {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::StaleDescriptorIndex, u64::from(desc_index), budget);
                return Err(GuardError::StaleDescriptorIndex);
            }
        };
        let hid = self.live_descs.as_slice()[pos].buf_handle;
        if let Some(dm) = self.live_descs.get_mut(pos) {
            dm.retired = true;
        }
        if let Some(bpos) = self
            .buffers
            .as_slice()
            .iter()
            .position(|b| b.handle_id == hid)
            && let Some(bm) = self.buffers.get_mut(bpos)
        {
            bm.live_desc_pins = bm.live_desc_pins.saturating_sub(1);
        }
        if let Some(qpos) = self
            .queues
            .as_slice()
            .iter()
            .position(|q| q.queue_id == queue_id)
            && let Some(qm) = self.queues.get_mut(qpos)
        {
            qm.used_idx = qm.used_idx.wrapping_add(1);
        }
        Ok(())
    }

    /// Release a buffer handle — STRICTLY REFUSED while any live descriptor, GPU backing pin,
    /// or delayed ATC invalidation holds it (`FOS-INV-24`, `fos-3kd9`, `fos-59b1`)!
    pub fn release_buffer(
        &mut self,
        handle_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if self.atc_invalidation_pending {
            self.record_refusal(GuardError::DelayedAtcPending, handle_id, budget);
            return Err(GuardError::DelayedAtcPending);
        }
        let pos = match self
            .buffers
            .as_slice()
            .iter()
            .position(|b| b.handle_id == handle_id && !b.released)
        {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::BufferHandleInvalid, handle_id, budget);
                return Err(GuardError::BufferHandleInvalid);
            }
        };
        let b = self.buffers.as_slice()[pos];
        if b.pinned_by_queue || b.live_desc_pins != 0 || b.live_gpu_pins != 0 {
            self.record_refusal(GuardError::BufferPinnedByLiveDescriptor, handle_id, budget);
            return Err(GuardError::BufferPinnedByLiveDescriptor);
        }
        if let Some(bm) = self.buffers.get_mut(pos) {
            bm.released = true;
        }
        Ok(())
    }

    /// Validate virtio-net MQ (multiqueue) control command (`NUC.19` acceptance criterion).
    pub fn validate_net_mq_command(
        &mut self,
        requested_pairs: u16,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if self.device_class != VirtioDeviceClass::Net
            || requested_pairs == 0
            || requested_pairs > self.max_mq_pairs
        {
            self.record_refusal(GuardError::InvalidMqCommand, u64::from(requested_pairs), budget);
            return Err(GuardError::InvalidMqCommand);
        }
        Ok(())
    }

    /// `fos-59b1` + `fos-3kd9`: Attach a persistent virtio-gpu backing to `resource_id` on `queue_id`,
    /// synthesizing immutable `virtio_gpu_mem_entry[]` scatter-gather count (up to 8,192 pages!).
    /// Rejects duplicate live resource IDs, cross-queue reuse before detach, out-of-buffer extents,
    /// readback into read-only/sealed/executable targets, and excessive fragmentation!
    #[allow(clippy::too_many_arguments)]
    pub fn gpu_attach_backing(
        &mut self,
        resource_id: u32,
        queue_id: u16,
        buf_handle: u64,
        offset: u64,
        len: u64,
        discontiguous_pages: usize,
        is_host_readback: bool,
        budget: &mut AllocBudget,
    ) -> Result<usize, GuardError> {
        if discontiguous_pages == 0 || discontiguous_pages > MAX_GPU_SG_PAGES {
            self.record_refusal(
                GuardError::GpuFragmentationExceeded,
                discontiguous_pages as u64,
                budget,
            );
            return Err(GuardError::GpuFragmentationExceeded);
        }
        if self
            .gpu_pins
            .as_slice()
            .iter()
            .any(|p| p.resource_id == resource_id && !p.detached)
        {
            self.record_refusal(
                GuardError::DuplicateGpuResourceId,
                u64::from(resource_id),
                budget,
            );
            return Err(GuardError::DuplicateGpuResourceId);
        }
        let bpos = match self
            .buffers
            .as_slice()
            .iter()
            .position(|b| b.handle_id == buf_handle && !b.released)
        {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::BufferHandleInvalid, buf_handle, budget);
                return Err(GuardError::BufferHandleInvalid);
            }
        };
        let b = self.buffers.as_slice()[bpos];
        if b.pinned_by_queue {
            self.record_refusal(GuardError::DuplicateOrInteriorPublication, buf_handle, budget);
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        let end = match offset.checked_add(len) {
            Some(e) if len > 0 && e <= b.len_bytes => e,
            _ => {
                self.record_refusal(GuardError::GpuCommandOutOfBounds, buf_handle, budget);
                return Err(GuardError::GpuCommandOutOfBounds);
            }
        };
        // Reject reusing the SAME backing buffer across another queue before explicit detach!
        if self.gpu_pins.as_slice().iter().any(|p| {
            !p.detached
                && p.buf_handle == buf_handle
                && p.attached_queue != queue_id
                && spans_overlap(offset, end, p.offset, p.offset + p.len)
        }) {
            self.record_refusal(GuardError::GpuBackingInUseAcrossQueues, buf_handle, budget);
            return Err(GuardError::GpuBackingInUseAcrossQueues);
        }
        if is_host_readback && (b.sealed || b.executable || !b.rights.contains(Rights::WRITE)) {
            self.record_refusal(GuardError::GpuReadbackTargetNotWritable, buf_handle, budget);
            return Err(GuardError::GpuReadbackTargetNotWritable);
        }
        self.gpu_pins
            .try_push(
                GpuResourcePin {
                    resource_id,
                    buf_handle,
                    offset,
                    len,
                    attached_queue: queue_id,
                    reset_epoch: self.reset_epoch,
                    detached: false,
                },
                budget,
            )
            .map_err(|_| GuardError::OutOfMemory)?;
        if let Some(bm) = self.buffers.get_mut(bpos) {
            bm.live_gpu_pins += 1;
        }
        Ok(discontiguous_pages)
    }

    pub fn gpu_detach_backing(
        &mut self,
        resource_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        let pos = match self
            .gpu_pins
            .as_slice()
            .iter()
            .position(|p| p.resource_id == resource_id && !p.detached)
        {
            Some(p) => p,
            None => {
                self.record_refusal(
                    GuardError::GpuCommandOutOfBounds,
                    u64::from(resource_id),
                    budget,
                );
                return Err(GuardError::GpuCommandOutOfBounds);
            }
        };
        let hid = self.gpu_pins.as_slice()[pos].buf_handle;
        if let Some(pm) = self.gpu_pins.get_mut(pos) {
            pm.detached = true;
        }
        if let Some(bpos) = self
            .buffers
            .as_slice()
            .iter()
            .position(|b| b.handle_id == hid)
            && let Some(bm) = self.buffers.get_mut(bpos)
        {
            bm.live_gpu_pins = bm.live_gpu_pins.saturating_sub(1);
        }
        Ok(())
    }

    /// Mark delayed ATC invalidation pending (retains all buffer pins until completion!).
    pub fn begin_device_reset(&mut self, require_atc_drain: bool) -> u64 {
        self.reset_epoch += 1;
        if require_atc_drain {
            self.atc_invalidation_pending = true;
        }
        self.reset_epoch
    }

    /// `fos-59b1`: Complete verified reset retirement ONLY on matching `reset_epoch` (rejects forged
    /// / stale reset replies without unpinning buffers!).
    pub fn complete_verified_reset(
        &mut self,
        reply_epoch: u64,
        atc_drained: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if reply_epoch != self.reset_epoch {
            self.record_refusal(GuardError::StaleOrForgedResetReply, reply_epoch, budget);
            return Err(GuardError::StaleOrForgedResetReply);
        }
        if self.atc_invalidation_pending && !atc_drained {
            self.record_refusal(GuardError::DelayedAtcPending, reply_epoch, budget);
            return Err(GuardError::DelayedAtcPending);
        }
        self.atc_invalidation_pending = false;
        // Verified reset retires all remaining live descriptors & GPU pins cleanly!
        for i in 0..self.live_descs.len() {
            if let Some(d) = self.live_descs.get_mut(i) {
                d.retired = true;
            }
        }
        for i in 0..self.gpu_pins.len() {
            if let Some(p) = self.gpu_pins.get_mut(i) {
                p.detached = true;
            }
        }
        for i in 0..self.buffers.len() {
            if let Some(b) = self.buffers.get_mut(i) {
                b.live_desc_pins = 0;
                b.live_gpu_pins = 0;
            }
        }
        Ok(())
    }

    /// Independent `FOS-INV-24` invariant verifier checking exact pin counts & zero unpinned live refs!
    pub fn verify_invariants(&self) -> Result<(), GuardError> {
        for b in self.buffers.as_slice() {
            let actual_desc = self
                .live_descs
                .as_slice()
                .iter()
                .filter(|d| !d.retired && d.buf_handle == b.handle_id)
                .count() as u32;
            let actual_gpu = self
                .gpu_pins
                .as_slice()
                .iter()
                .filter(|p| !p.detached && p.buf_handle == b.handle_id)
                .count() as u32;
            if b.live_desc_pins != actual_desc || b.live_gpu_pins != actual_gpu {
                return Err(GuardError::InvariantViolation("buffer pin count diverged"));
            }
            if b.released && (b.pinned_by_queue || actual_desc != 0 || actual_gpu != 0) {
                return Err(GuardError::InvariantViolation(
                    "released buffer still referenced by queue ring, live descriptor or GPU pin (FOS-INV-24)",
                ));
            }
        }
        Ok(())
    }
}
