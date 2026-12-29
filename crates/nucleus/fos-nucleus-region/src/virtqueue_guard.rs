//! `NUC.19 G1` (`fos-udb3k`: `fos-7r5m`, `fos-tjzk`, `fos-3kd9`, `fos-59b1`,
//! `fos-sv7a`, `fos-05yk`):
//! Virtqueue guard — mediated virtio control surface for hosts without a virtual
//! IOMMU (`§11.1`, `§11.3`, `§11.4`, `FOS-INV-24`):
//! - Negotiation & config lockdown (`fos-7r5m`): denies legacy BAR0 I/O, denies
//!   `VIRTIO_F_RING_INDIRECT_DESC` & `VIRTIO_F_RING_PACKED` under guard mode,
//!   requires `VIRTIO_F_VERSION_1` + `FEATURES_OK`, excludes MSI-X table/PBA pages
//!   across BOTH 4 KiB and 16 KiB granules (catching 16 KiB aliases!).
//! - Byte-accurate Virtio 1.2 split-ring discipline (`fos-tjzk`, `fos-3kd9`,
//!   `fos-sv7a`): per-queue FIFO free list (oldest-first reuse so out-of-order
//!   completions NEVER overwrite live descriptor slots!), private `next` links
//!   (`F_NEXT`), one `avail` entry per chain head (`avail_idx += 1`), one `used`
//!   element retiring the entire chain (`used_idx += 1`), device-readable before
//!   device-writable chain ordering, used-ring validation (`IndexJump`, `BadId`,
//!   `NotHead`, `Overlong`) with sticky queue quarantine until verified reset!
//! - Exclusive publication & DMA direction (`fos-3kd9`): refuses duplicate or
//!   interior overlapping ranges, reversed DMA rights, buffer release under live
//!   descriptors or queue rings, invalid MQ commands, and synthesizes bounded
//!   immutable `virtio_gpu_mem_entry[]` (tested up to 8,192 discontiguous pages!).
//! - Persistent GPU backing across queues & reset retirement (`fos-59b1`): retains
//!   pins through verified detach/reset retirement, refuses cross-queue reuse before
//!   detach, forged/stale reset replies, delayed ATC completion, and out-of-buffer
//!   or read-only `TRANSFER_FROM_HOST_3D` targets!
//! - virtio-net control (`fos-05yk`, `§11.3`): the control queue and multiple
//!   queue pairs are qualified together. Nucleus authorizes its own copy of each
//!   pair-count command (exact framing, count, one at a time) before the control
//!   queue admits a chain. Data queues of pairs the device has not acknowledged
//!   are refused. A reply counts only in the epoch it was asked in, and a reset
//!   or a failed reply falls back to one pair.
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

/// virtio-net control queue and multiple queue pairs: qualified together (`§11.3`).
pub const VIRTIO_NET_F_CTRL_VQ: u64 = 1u64 << 17;
pub const VIRTIO_NET_F_MQ: u64 = 1u64 << 22;
const NET_MULTIQUEUE: u64 = VIRTIO_NET_F_CTRL_VQ | VIRTIO_NET_F_MQ;
/// The multiqueue control class and its one command (virtio 1.2 §5.1.6.5.5).
pub const NET_CTRL_MQ: u8 = 4;
pub const NET_CTRL_MQ_VQ_PAIRS_SET: u8 = 0;
pub const NET_CTRL_OK: u8 = 0;
pub const NET_CTRL_ERR: u8 = 1;
/// Bytes the device reads for a pair-count command: class, command, count.
pub const NET_CTRL_COMMAND_LEN: u64 = 4;
/// Most pairs whose control queue index (`2 × pairs`) fits a 16-bit queue select.
pub const MAX_MQ_PAIRS: u16 = 0x7FFF;

pub const MAX_CHAIN_LEN: usize = 32;
pub const MAX_QUEUE_SIZE: u16 = 32768;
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
    QueueFull,
    QueueQuarantined,
    UsedIndexJump,
    UsedOverlong,
    InvalidMqCommand,
    /// One of `CTRL_VQ` and `MQ` without the other.
    MqWithoutControlQueue,
    /// A data queue of a pair the device has not acknowledged.
    QueuePairInactive,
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

/// Split-ring descriptor flag: the chain continues at `next`.
pub const DESC_F_NEXT: u16 = 1;
/// Split-ring descriptor flag: the device writes this buffer.
pub const DESC_F_WRITE: u16 = 2;

/// One authorized split-ring descriptor, as the guard would have the device read it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RingDesc {
    pub slot: u16,
    pub addr: u64,
    pub len: u32,
    pub flags: u16,
    pub next: u16,
}

/// Live published descriptor tracked by the guard (`fos-tjzk`, `fos-3kd9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LiveDescriptor {
    pub queue_id: u16,
    pub desc_index: u16,
    pub chain_head: u16,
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

/// Guarded split virtqueue observable snapshot (`fos-sv7a`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuardedQueue {
    pub queue_id: u16,
    pub size: u16,
    pub desc_pfn: u64,
    pub avail_pfn: u64,
    pub used_pfn: u64,
    pub avail_idx: u16,
    pub used_idx: u16,
    pub in_flight: u16,
    pub free_descriptors: u16,
    pub quarantined: bool,
    pub polled_batches: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LiveChain {
    head: u16,
    len: u16,
    generation: u64,
    writable_capacity: u32,
}

/// Private per-queue Virtio 1.2 split-ring state: FIFO free list + private `next` links!
struct QueueState {
    meta: GuardedQueue,
    /// FIFO circular buffer of free descriptor indices (oldest reused first!).
    free: FallibleVec<u16>,
    free_head: usize,
    free_len: usize,
    /// Private copy of each descriptor's `next` link (`DESC_F_NEXT`).
    next_link: FallibleVec<u16>,
    /// Live chains keyed by head descriptor slot `0..size`.
    chains: FallibleVec<Option<LiveChain>>,
    /// O(1) index from live `desc_index` to its position inside `VirtqueueGuard::live_descs`.
    slot_pos: FallibleVec<Option<usize>>,
}

impl QueueState {
    fn try_new(
        queue_id: u16,
        size: u16,
        desc_pfn: u64,
        avail_pfn: u64,
        used_pfn: u64,
        budget: &mut AllocBudget,
    ) -> Result<Self, GuardError> {
        let n = usize::from(size);
        let mut free =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| GuardError::OutOfMemory)?;
        let mut next_link =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| GuardError::OutOfMemory)?;
        let mut chains =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| GuardError::OutOfMemory)?;
        let mut slot_pos =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| GuardError::OutOfMemory)?;
        for i in 0..n {
            free.try_push(i as u16, budget)
                .map_err(|_| GuardError::OutOfMemory)?;
            next_link
                .try_push(0u16, budget)
                .map_err(|_| GuardError::OutOfMemory)?;
            chains
                .try_push(None, budget)
                .map_err(|_| GuardError::OutOfMemory)?;
            slot_pos
                .try_push(None, budget)
                .map_err(|_| GuardError::OutOfMemory)?;
        }
        Ok(Self {
            meta: GuardedQueue {
                queue_id,
                size,
                desc_pfn,
                avail_pfn,
                used_pfn,
                avail_idx: 0,
                used_idx: 0,
                in_flight: 0,
                free_descriptors: size,
                quarantined: false,
                polled_batches: 0,
            },
            free,
            free_head: 0,
            free_len: n,
            next_link,
            chains,
            slot_pos,
        })
    }

    fn take_free(&mut self) -> u16 {
        let sz = usize::from(self.meta.size);
        let idx = self.free.as_slice()[self.free_head];
        self.free_head = (self.free_head + 1) % sz;
        self.free_len -= 1;
        self.meta.free_descriptors = self.free_len as u16;
        idx
    }

    fn give_free(&mut self, idx: u16) {
        let sz = usize::from(self.meta.size);
        let at = (self.free_head + self.free_len) % sz;
        if let Some(slot) = self.free.get_mut(at) {
            *slot = idx;
        }
        self.free_len += 1;
        self.meta.free_descriptors = self.free_len as u16;
    }

    /// Return taken slots to the front of the FIFO free list in original order on OOM rollback!
    fn unwind_taken(&mut self, taken: &[u16]) {
        let sz = usize::from(self.meta.size);
        for &idx in taken.iter().rev() {
            self.free_head = (self.free_head + sz - 1) % sz;
            if let Some(slot) = self.free.get_mut(self.free_head) {
                *slot = idx;
            }
            self.free_len += 1;
        }
        self.meta.free_descriptors = self.free_len as u16;
    }

    fn reset_after_verified_device_reset(&mut self) {
        let n = usize::from(self.meta.size);
        for i in 0..n {
            if let Some(slot) = self.free.get_mut(i) {
                *slot = i as u16;
            }
            if let Some(nl) = self.next_link.get_mut(i) {
                *nl = 0;
            }
            if let Some(ch) = self.chains.get_mut(i) {
                *ch = None;
            }
            if let Some(sp) = self.slot_pos.get_mut(i) {
                *sp = None;
            }
        }
        self.free_head = 0;
        self.free_len = n;
        self.meta.avail_idx = 0;
        self.meta.used_idx = 0;
        self.meta.in_flight = 0;
        self.meta.free_descriptors = self.meta.size;
        self.meta.quarantined = false;
    }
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

/// An authorized pair-count command, until its reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NetControl {
    pairs: u16,
    epoch: u64,
    published: bool,
}

/// `NUC.19 G1` Mediated Virtqueue Guard (`FOS-INV-24`).
pub struct VirtqueueGuard {
    device_class: VirtioDeviceClass,
    mode: TransportMode,
    page_size: u64,
    negotiated_features: u64,
    msix: MsixWindow,
    reset_epoch: u64,
    reset_in_progress: bool,
    atc_invalidation_pending: bool,
    max_mq_pairs: u16,
    active_mq_pairs: u16,
    net_control: Option<NetControl>,
    next_desc_gen: u64,
    queues: FallibleVec<QueueState>,
    buffers: FallibleVec<PinnedBufferHandle>,
    live_descs: FallibleVec<LiveDescriptor>,
    gpu_pins: FallibleVec<GpuResourcePin>,
    /// Refusal records emitted on failed descriptor/window/ring validations (`fos-gmu0o.19`).
    refusals: FallibleVec<GuardRefusal>,
    /// Next monotonic refusal sequence number; advances even under OOM so dropped refusals
    /// leave an observable sequence gap (`fos-gmu0o.19`, plan §7.10).
    next_refusal_seq: u64,
    /// Number of refusal records lost under memory exhaustion (`fos-gmu0o.19`, plan §7.10).
    lost_refusals: u64,
}

fn page_aligned_span(addr: u64, len: u64, granule: u64) -> Option<(u64, u64)> {
    if len == 0 || granule < fos_frame_sync::PAGE_SIZE_4K || !granule.is_power_of_two() {
        return None;
    }
    let start = addr & !(granule - 1);
    let end_raw = addr.checked_add(len)?;
    let end = end_raw.checked_add(granule - 1)? & !(granule - 1);
    Some((start, end))
}

fn page_index_range(addr: u64, len: u64, granule: u64) -> Option<(u64, u64)> {
    if len == 0 || granule < fos_frame_sync::PAGE_SIZE_4K || !granule.is_power_of_two() {
        return None;
    }
    let last_byte = addr.checked_add(len.checked_sub(1)?)?;
    Some((addr / granule, last_byte / granule))
}

fn page_ranges_overlap(a: (u64, u64), b: (u64, u64)) -> bool {
    a.0 <= b.1 && b.0 <= a.1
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
        // `§11.3`: the control queue and multiple pairs together or not at all. Without
        // them a network function has one pair, whatever the caller claims.
        let net_mq = requested_features & NET_MULTIQUEUE;
        let max_mq_pairs = if device_class != VirtioDeviceClass::Net || net_mq == 0 {
            1
        } else if net_mq != NET_MULTIQUEUE {
            return Err(GuardError::MqWithoutControlQueue);
        } else if (1..=MAX_MQ_PAIRS).contains(&max_mq_pairs) {
            max_mq_pairs
        } else {
            return Err(GuardError::InvalidConfig);
        };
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
            page_size: fos_frame_sync::PAGE_SIZE,
            negotiated_features: requested_features,
            msix,
            reset_epoch: 1,
            reset_in_progress: false,
            atc_invalidation_pending: false,
            max_mq_pairs,
            active_mq_pairs: 1,
            net_control: None,
            next_desc_gen: 1,
            queues: FallibleVec::new(),
            buffers: FallibleVec::new(),
            live_descs: FallibleVec::new(),
            gpu_pins: FallibleVec::new(),
            refusals: FallibleVec::new(),
            next_refusal_seq: 1,
            lost_refusals: 0,
        })
    }

    /// Active architectural page size used for PFN translation and MSI-X alias checks (Plan §6.9).
    pub const fn page_size(&self) -> u64 {
        self.page_size
    }

    /// Override the guard's active architectural page size (`4 KiB` or `16 KiB`) before registering
    /// buffers or creating queues (Plan §6.9 dual-granule lab verification).
    pub fn with_page_size(mut self, page_size: u64) -> Result<Self, GuardError> {
        if (page_size != fos_frame_sync::PAGE_SIZE_4K && page_size != fos_frame_sync::PAGE_SIZE_16K)
            || !self.buffers.is_empty()
            || !self.queues.is_empty()
        {
            return Err(GuardError::InvalidConfig);
        }
        self.page_size = page_size;
        Ok(self)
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

    /// Pairs the device has acknowledged; 1 until then and after every reset.
    pub const fn active_mq_pairs(&self) -> u16 {
        self.active_mq_pairs
    }

    fn net_multiqueue(&self) -> bool {
        self.device_class == VirtioDeviceClass::Net
            && self.negotiated_features & NET_MULTIQUEUE == NET_MULTIQUEUE
    }

    /// virtio-net: the control queue's index, after every pair's queues.
    pub fn net_control_queue(&self) -> Option<u16> {
        self.net_multiqueue().then(|| 2 * self.max_mq_pairs)
    }

    /// A network chain may go only to a queue of an acknowledged pair, or to the
    /// control queue as the one authorized command: 4 readable bytes, 1 writable.
    fn admit_net_chain(&self, queue_id: u16, chain: &[GuardDescRequest]) -> Result<(), GuardError> {
        if self.device_class != VirtioDeviceClass::Net {
            return Ok(());
        }
        if Some(queue_id) == self.net_control_queue() {
            let bytes = |direction| {
                chain
                    .iter()
                    .filter(|d| d.direction == direction)
                    .map(|d| d.len)
                    .fold(0u64, u64::saturating_add)
            };
            let framed = bytes(DmaDirection::DeviceRead) == NET_CTRL_COMMAND_LEN
                && bytes(DmaDirection::DeviceWrite) == 1;
            return match self.net_control {
                Some(c) if !c.published && framed => Ok(()),
                _ => Err(GuardError::InvalidMqCommand),
            };
        }
        if queue_id / 2 >= self.active_mq_pairs {
            return Err(GuardError::QueuePairInactive);
        }
        Ok(())
    }

    /// Authorize Nucleus's own copy of a pair-count command before the control
    /// queue admits it: exactly class `MQ`, command `VQ_PAIRS_SET` and a count of
    /// 1 to the device's maximum, one command at a time. Returns the count.
    pub fn authorize_net_control(
        &mut self,
        command: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<u16, GuardError> {
        let refuse = |guard: &mut Self, detail: u64, budget: &mut AllocBudget| {
            guard.record_refusal(GuardError::InvalidMqCommand, detail, budget);
            Err(GuardError::InvalidMqCommand)
        };
        if self.reset_in_progress || self.net_control.is_some() {
            return refuse(self, self.reset_epoch, budget);
        }
        let &[class, cmd, lo, hi] = command else {
            return refuse(self, command.len() as u64, budget);
        };
        if class != NET_CTRL_MQ || cmd != NET_CTRL_MQ_VQ_PAIRS_SET {
            return refuse(self, u64::from(u16::from_le_bytes([class, cmd])), budget);
        }
        let pairs = u16::from_le_bytes([lo, hi]);
        self.validate_net_mq_command(pairs, budget)?;
        self.net_control = Some(NetControl {
            pairs,
            epoch: self.reset_epoch,
            published: false,
        });
        Ok(pairs)
    }

    /// The device's reply to the published command, read by Nucleus after the
    /// control queue's used element: it counts only in the epoch it was asked in.
    /// `OK` activates the count. `ERR` keeps the previous count. A reply that
    /// wrote other than one byte, or any other ack, is refused and falls back to
    /// one pair. Returns the pairs now active.
    pub fn reconcile_net_control(
        &mut self,
        epoch: u64,
        written: u32,
        ack: u8,
        budget: &mut AllocBudget,
    ) -> Result<u16, GuardError> {
        if let Some(ctrl_q) = self.net_control_queue()
            && self.queue(ctrl_q).is_some_and(|q| q.quarantined)
        {
            self.net_control = None;
            self.active_mq_pairs = 1;
            self.record_refusal(GuardError::QueueQuarantined, u64::from(ctrl_q), budget);
            return Err(GuardError::QueueQuarantined);
        }
        let Some(c) = self
            .net_control
            .filter(|c| c.published && c.epoch == epoch && epoch == self.reset_epoch)
        else {
            self.record_refusal(GuardError::InvalidMqCommand, epoch, budget);
            return Err(GuardError::InvalidMqCommand);
        };
        self.net_control = None;
        match (written, ack) {
            (1, NET_CTRL_OK) => self.active_mq_pairs = c.pairs,
            (1, NET_CTRL_ERR) => {}
            _ => {
                self.active_mq_pairs = 1;
                let detail = u64::from(written) << 8 | u64::from(ack);
                self.record_refusal(GuardError::InvalidMqCommand, detail, budget);
                return Err(GuardError::InvalidMqCommand);
            }
        }
        Ok(self.active_mq_pairs)
    }

    pub fn refusals(&self) -> &[GuardRefusal] {
        self.refusals.as_slice()
    }

    /// Next monotonic refusal sequence number; advances even under OOM so dropped records leave
    /// an observable gap (`fos-gmu0o.19`).
    pub const fn next_refusal_seq(&self) -> u64 {
        self.next_refusal_seq
    }

    /// Number of refusal records lost under memory exhaustion (`fos-gmu0o.19`).
    pub const fn lost_refusals(&self) -> u64 {
        self.lost_refusals
    }

    pub fn live_descriptors(&self) -> &[LiveDescriptor] {
        self.live_descs.as_slice()
    }

    /// O(1) lookup of the currently live descriptor occupying `(queue_id, desc_index)`.
    pub fn live_descriptor(&self, queue_id: u16, desc_index: u16) -> Option<LiveDescriptor> {
        let q = self
            .queues
            .as_slice()
            .iter()
            .find(|q| q.meta.queue_id == queue_id)?;
        let pos = (*q.slot_pos.get(usize::from(desc_index))?)?;
        self.live_descs.get(pos).copied()
    }

    /// Walk the guard's private `next_link` chain starting from a live chain `head` on `queue_id`,
    /// writing the ordered descriptor indices into `out[..len]` and returning `Some(len)`.
    /// Returns `None` if `queue_id` does not exist or `head` is not a currently live chain head.
    pub fn chain_slots(
        &self,
        queue_id: u16,
        head: u16,
        out: &mut [u16; MAX_CHAIN_LEN],
    ) -> Option<usize> {
        let q = self
            .queues
            .as_slice()
            .iter()
            .find(|q| q.meta.queue_id == queue_id)?;
        let chain = (*q.chains.get(usize::from(head))?)?;
        let len = usize::from(chain.len);
        if len == 0 || len > MAX_CHAIN_LEN {
            return None;
        }
        let mut cursor = head;
        for slot in out.iter_mut().take(len) {
            *slot = cursor;
            cursor = *q.next_link.get(usize::from(cursor))?;
        }
        Some(len)
    }

    /// Read-only lookup of a registered, non-released buffer handle (for ring publication).
    pub fn buffer(&self, handle_id: u64) -> Option<PinnedBufferHandle> {
        self.buffers
            .as_slice()
            .iter()
            .find(|b| b.handle_id == handle_id && !b.released)
            .copied()
    }

    pub fn queue(&self, queue_id: u16) -> Option<GuardedQueue> {
        self.queues
            .as_slice()
            .iter()
            .find(|q| q.meta.queue_id == queue_id)
            .map(|q| q.meta)
    }

    /// The exact split-ring descriptors the guard authorized for the live chain at `head`, in
    /// chain order, for byte-level publication (`fos-sv7a`): each buffer's physical base plus
    /// offset, the length, `NEXT`/`WRITE` flags and the private `next` link. `None` when `head` is
    /// not a live chain head on `queue_id`.
    pub fn chain_entries(
        &self,
        queue_id: u16,
        head: u16,
        out: &mut [RingDesc; MAX_CHAIN_LEN],
    ) -> Option<usize> {
        let q = self
            .queues
            .as_slice()
            .iter()
            .find(|q| q.meta.queue_id == queue_id)?;
        let chain = (*q.chains.as_slice().get(usize::from(head))?)?;
        let len = usize::from(chain.len);
        if len == 0 || len > MAX_CHAIN_LEN {
            return None;
        }
        let mut cursor = head;
        for (k, entry) in out.iter_mut().enumerate().take(len) {
            let pos = (*q.slot_pos.as_slice().get(usize::from(cursor))?)?;
            let d = self.live_descs.as_slice().get(pos)?;
            if d.queue_id != queue_id || d.desc_index != cursor || d.generation != chain.generation
            {
                return None;
            }
            let b = self
                .buffers
                .as_slice()
                .iter()
                .find(|b| b.handle_id == d.buf_handle)?;
            let last = k + 1 == len;
            let next = if last {
                0
            } else {
                *q.next_link.as_slice().get(usize::from(cursor))?
            };
            let write = d.direction == DmaDirection::DeviceWrite;
            *entry = RingDesc {
                slot: cursor,
                addr: b.base_pfn.checked_mul(self.page_size)?.checked_add(d.offset)?,
                len: u32::try_from(d.len).ok()?,
                flags: if last { 0 } else { DESC_F_NEXT } | if write { DESC_F_WRITE } else { 0 },
                next,
            };
            cursor = next;
        }
        Some(len)
    }

    fn record_refusal(&mut self, error: GuardError, detail: u64, budget: &mut AllocBudget) {
        let seq = self.next_refusal_seq;
        self.next_refusal_seq = self.next_refusal_seq.saturating_add(1);
        if self
            .refusals
            .try_push(GuardRefusal { seq, error, detail }, budget)
            .is_err()
        {
            self.lost_refusals = self.lost_refusals.saturating_add(1);
        }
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
        let Some((ts, te)) =
            page_aligned_span(self.msix.table_pa, self.msix.table_len, page_granule)
        else {
            self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
            return Err(GuardError::MsixAliasOrWriteDenied);
        };
        if spans_overlap(ws, we, ts, te) {
            self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
            return Err(GuardError::MsixAliasOrWriteDenied);
        }
        if self.msix.pba_len > 0 {
            let Some((ps, pe)) =
                page_aligned_span(self.msix.pba_pa, self.msix.pba_len, page_granule)
            else {
                self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
                return Err(GuardError::MsixAliasOrWriteDenied);
            };
            if spans_overlap(ws, we, ps, pe) {
                self.record_refusal(GuardError::MsixAliasOrWriteDenied, win_pa, budget);
                return Err(GuardError::MsixAliasOrWriteDenied);
            }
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
        if len_bytes == 0
            || self
                .buffers
                .as_slice()
                .iter()
                .any(|b| b.handle_id == handle_id)
        {
            return Err(GuardError::BufferHandleInvalid);
        }
        let page_size = self.page_size;
        let Some(pa_start) = base_pfn.checked_mul(page_size) else {
            return Err(GuardError::ExtentOutOfBounds);
        };
        let Some(new_pg) = page_index_range(pa_start, len_bytes, page_size) else {
            return Err(GuardError::ExtentOutOfBounds);
        };
        // Reject physical aliasing with MSI-X table/PBA or any existing live buffer handle
        // (including guarded queue ring frames) so a second handle cannot bypass DMA exclusivity!
        // Fail closed if MSI-X span calculation overflows (`FOS-INV-24`).
        if self.msix.table_len > 0 {
            let Some(t_pg) = page_index_range(self.msix.table_pa, self.msix.table_len, page_size)
            else {
                return Err(GuardError::MsixAliasOrWriteDenied);
            };
            if page_ranges_overlap(new_pg, t_pg) {
                return Err(GuardError::MsixAliasOrWriteDenied);
            }
        }
        if self.msix.pba_len > 0 {
            let Some(p_pg) = page_index_range(self.msix.pba_pa, self.msix.pba_len, page_size)
            else {
                return Err(GuardError::MsixAliasOrWriteDenied);
            };
            if page_ranges_overlap(new_pg, p_pg) {
                return Err(GuardError::MsixAliasOrWriteDenied);
            }
        }
        for existing in self.buffers.as_slice() {
            if existing.released {
                continue;
            }
            // Two live handles sharing `base_pfn` always alias page 0 even for scatter-gather
            // GPU buffers; for non-GPU devices (or ANY guarded queue ring buffer, even on Gpu2d),
            // reject any overlapping active-granule page range up front (`FOS-INV-24`).
            if existing.base_pfn == base_pfn {
                return Err(GuardError::DuplicateOrInteriorPublication);
            }
            if self.device_class != VirtioDeviceClass::Gpu2d || existing.pinned_by_queue {
                let Some(ex_pa) = existing.base_pfn.checked_mul(page_size) else {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                };
                let Some(ex_pg) = page_index_range(ex_pa, existing.len_bytes, page_size) else {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                };
                if page_ranges_overlap(new_pg, ex_pg) {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            }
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
    /// validated kernel-pinned buffer handles, initializing the per-queue FIFO free list!
    pub fn create_guarded_queue(
        &mut self,
        queue_id: u16,
        size: u16,
        desc_buf_handle: u64,
        avail_buf_handle: u64,
        used_buf_handle: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if size == 0
            || size > MAX_QUEUE_SIZE
            || !size.is_power_of_two()
            || self.queue(queue_id).is_some()
        {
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
            if b.sealed || b.executable || !Rights::READ.union(Rights::WRITE).is_subset_of(b.rights)
            {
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
        let qstate = QueueState::try_new(queue_id, size, desc_pfn, avail_pfn, used_pfn, budget)?;
        self.queues
            .try_push(qstate, budget)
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
        if req.len == 0 || req.len > u64::from(u32::MAX) {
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
        let page_size = self.page_size;
        let req_pa_start = b
            .base_pfn
            .checked_mul(page_size)
            .and_then(|pa| pa.checked_add(req.offset))
            .ok_or(GuardError::ExtentOutOfBounds)?;
        let req_pa_end = req_pa_start
            .checked_add(req.len)
            .ok_or(GuardError::ExtentOutOfBounds)?;
        // Never allow split-ring DMA to physically alias a guarded queue ring buffer, even
        // through a distinct handle on scatter-gather device classes.
        for ring_buf in self.buffers.as_slice() {
            if ring_buf.pinned_by_queue
                && !ring_buf.released
                && let Some(r_pa) = ring_buf.base_pfn.checked_mul(page_size)
                && let Some(r_end) = r_pa.checked_add(ring_buf.len_bytes)
                && spans_overlap(req_pa_start, req_pa_end, r_pa, r_end)
            {
                return Err(GuardError::DuplicateOrInteriorPublication);
            }
        }
        // Exclusive publication check: reject duplicate OR interior overlapping range against
        // both live descriptors (by handle and by contiguous split-ring physical span) AND
        // persistent GPU backings (`FOS-INV-24`)!
        for ld in self.live_descs.as_slice() {
            if ld.retired {
                continue;
            }
            if ld.buf_handle == req.buf_handle {
                let ld_end = ld.offset + ld.len;
                if spans_overlap(req.offset, end, ld.offset, ld_end) {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            } else if let Some(lb) = self
                .buffers
                .as_slice()
                .iter()
                .find(|buf| buf.handle_id == ld.buf_handle)
                && let Some(ld_pa_start) = lb
                    .base_pfn
                    .checked_mul(page_size)
                    .and_then(|pa| pa.checked_add(ld.offset))
                && let Some(ld_pa_end) = ld_pa_start.checked_add(ld.len)
                && spans_overlap(req_pa_start, req_pa_end, ld_pa_start, ld_pa_end)
            {
                return Err(GuardError::DuplicateOrInteriorPublication);
            }
        }
        for gp in self.gpu_pins.as_slice() {
            if !gp.detached && gp.buf_handle == req.buf_handle {
                let gp_end = gp.offset + gp.len;
                if spans_overlap(req.offset, end, gp.offset, gp_end) {
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            }
        }
        Ok(pos)
    }

    /// `fos-tjzk` + `fos-3kd9` + `fos-sv7a`: Atomically validate a Virtio 1.2 split-ring chain and
    /// publish it via mediated polling (ZERO direct BAR access!):
    /// - Allocates slots from the queue's FIFO free list (oldest-first) so out-of-order completions
    ///   NEVER reuse or overwrite live descriptor slots!
    /// - Enforces device-readable descriptors before device-writable descriptors (§2.7.13).
    /// - Advances `avail_idx` by EXACTLY `1` per chain head!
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
            .position(|q| q.meta.queue_id == queue_id)
        {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::InvalidConfig, u64::from(queue_id), budget);
                return Err(GuardError::InvalidConfig);
            }
        };
        if self.reset_in_progress || self.queues.as_slice()[qpos].meta.quarantined {
            self.record_refusal(GuardError::QueueQuarantined, u64::from(queue_id), budget);
            return Err(GuardError::QueueQuarantined);
        }
        let q_size = self.queues.as_slice()[qpos].meta.size;
        let q_free = self.queues.as_slice()[qpos].free_len;
        // Virtio 1.2 §2.7.13: all DeviceRead descriptors must precede all DeviceWrite descriptors!
        let first_write = chain
            .iter()
            .position(|d| d.direction == DmaDirection::DeviceWrite)
            .unwrap_or(chain.len());
        let order_ok = chain[first_write..]
            .iter()
            .all(|d| d.direction == DmaDirection::DeviceWrite);
        let writable_cap: u64 = chain
            .iter()
            .filter(|d| d.direction == DmaDirection::DeviceWrite)
            .map(|d| d.len)
            .fold(0u64, u64::saturating_add);

        if chain.is_empty()
            || chain.len() > MAX_CHAIN_LEN
            || chain.len() > usize::from(q_size)
            || !order_ok
            || writable_cap > u64::from(u32::MAX)
        {
            self.record_refusal(GuardError::InvalidChainShape, chain.len() as u64, budget);
            return Err(GuardError::InvalidChainShape);
        }
        if chain.len() > q_free {
            self.record_refusal(GuardError::QueueFull, chain.len() as u64, budget);
            return Err(GuardError::QueueFull);
        }
        if let Err(e) = self.admit_net_chain(queue_id, chain) {
            self.record_refusal(e, u64::from(queue_id), budget);
            return Err(e);
        }

        // Phase 1: Validate EVERY element & pairwise intra-chain exclusivity BEFORE taking any slot!
        // Uses a fixed stack array (`chain.len() <= MAX_CHAIN_LEN`) so steady-state submission
        // performs ZERO temporary heap allocations.
        let mut buf_indices = [0usize; MAX_CHAIN_LEN];
        for (i, req) in chain.iter().enumerate() {
            let bpos = match self.validate_desc_request(req) {
                Ok(p) => p,
                Err(e) => {
                    self.record_refusal(e, req.buf_handle, budget);
                    return Err(e);
                }
            };
            let req_end = req.offset + req.len;
            let req_b = self.buffers.as_slice()[bpos];
            let page_size = self.page_size;
            let Some(req_pa_start) = req_b
                .base_pfn
                .checked_mul(page_size)
                .and_then(|pa| pa.checked_add(req.offset))
            else {
                self.record_refusal(GuardError::ExtentOutOfBounds, req.buf_handle, budget);
                return Err(GuardError::ExtentOutOfBounds);
            };
            let Some(req_pa_end) = req_pa_start.checked_add(req.len) else {
                self.record_refusal(GuardError::ExtentOutOfBounds, req.buf_handle, budget);
                return Err(GuardError::ExtentOutOfBounds);
            };
            for (j, prev) in chain[..i].iter().enumerate() {
                let prev_b = self.buffers.as_slice()[buf_indices[j]];
                let Some(prev_pa_start) = prev_b
                    .base_pfn
                    .checked_mul(page_size)
                    .and_then(|pa| pa.checked_add(prev.offset))
                else {
                    self.record_refusal(GuardError::ExtentOutOfBounds, prev.buf_handle, budget);
                    return Err(GuardError::ExtentOutOfBounds);
                };
                let Some(prev_pa_end) = prev_pa_start.checked_add(prev.len) else {
                    self.record_refusal(GuardError::ExtentOutOfBounds, prev.buf_handle, budget);
                    return Err(GuardError::ExtentOutOfBounds);
                };
                let same_handle_overlap = prev.buf_handle == req.buf_handle
                    && spans_overlap(req.offset, req_end, prev.offset, prev.offset + prev.len);
                let phys_overlap = spans_overlap(req_pa_start, req_pa_end, prev_pa_start, prev_pa_end);
                if same_handle_overlap || phys_overlap {
                    self.record_refusal(
                        GuardError::DuplicateOrInteriorPublication,
                        req.buf_handle,
                        budget,
                    );
                    return Err(GuardError::DuplicateOrInteriorPublication);
                }
            }
            buf_indices[i] = bpos;
        }

        // Phase 2: Pop `chain.len()` slots from the FIFO free list & publish descriptors atomically!
        let mut taken = [0u16; MAX_CHAIN_LEN];
        if let Some(qm) = self.queues.get_mut(qpos) {
            for slot in taken.iter_mut().take(chain.len()) {
                *slot = qm.take_free();
            }
        }
        let taken_slice = &taken[..chain.len()];
        let head_idx = taken_slice[0];
        let desc_gen = self.next_desc_gen;
        let old_desc_len = self.live_descs.len();

        for (req, &desc_index) in chain.iter().zip(taken_slice.iter()) {
            if self
                .live_descs
                .try_push(
                    LiveDescriptor {
                        queue_id,
                        desc_index,
                        chain_head: head_idx,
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
                // Exact atomic rollback: pop pushed descriptors AND unwind FIFO free list!
                while self.live_descs.len() > old_desc_len {
                    let _ = self.live_descs.pop();
                }
                if let Some(qm) = self.queues.get_mut(qpos) {
                    qm.unwind_taken(taken_slice);
                }
                return Err(GuardError::OutOfMemory);
            }
        }

        // Link private `next_link`, register `slot_pos` + `LiveChain`, pin buffers, and advance `avail_idx += 1`!
        if let Some(qm) = self.queues.get_mut(qpos) {
            for (i, &cur) in taken_slice.iter().enumerate() {
                let next = taken_slice.get(i + 1).copied().unwrap_or(0);
                if let Some(nl) = qm.next_link.get_mut(usize::from(cur)) {
                    *nl = next;
                }
                if let Some(sp) = qm.slot_pos.get_mut(usize::from(cur)) {
                    *sp = Some(old_desc_len + i);
                }
            }
            if let Some(ch) = qm.chains.get_mut(usize::from(head_idx)) {
                *ch = Some(LiveChain {
                    head: head_idx,
                    len: chain.len() as u16,
                    generation: desc_gen,
                    writable_capacity: writable_cap as u32,
                });
            }
            qm.meta.avail_idx = qm.meta.avail_idx.wrapping_add(1);
            qm.meta.in_flight += 1;
            qm.meta.polled_batches += 1;
        }
        for &bpos in &buf_indices[..chain.len()] {
            if let Some(bm) = self.buffers.get_mut(bpos) {
                bm.live_desc_pins += 1;
            }
        }
        self.next_desc_gen += 1;
        if Some(queue_id) == self.net_control_queue()
            && let Some(c) = self.net_control.as_mut()
        {
            c.published = true;
        }
        Ok((head_idx, desc_gen))
    }

    /// Validate a device `used` ring element `(seen_used_idx, head_id, written_len)` and retire the
    /// ENTIRE chain atomically (`§11.3` Live references):
    /// - Rejects `seen_used_idx` advancing by more than `in_flight` (`UsedIndexJump`).
    /// - Rejects out-of-range `head_id`, free/interior/duplicate heads (`StaleDescriptorIndex`),
    ///   and `written_len > writable_capacity` (`UsedOverlong`).
    /// - ANY anomaly sets sticky `quarantined = true` on the queue until verified device reset and
    ///   frees NOTHING!
    pub fn reap_used_element(
        &mut self,
        queue_id: u16,
        seen_used_idx: u16,
        head_id: u32,
        written_len: u32,
        expected_gen: Option<u64>,
        budget: &mut AllocBudget,
    ) -> Result<u64, GuardError> {
        let qpos = match self
            .queues
            .as_slice()
            .iter()
            .position(|q| q.meta.queue_id == queue_id)
        {
            Some(p) => p,
            None => {
                self.record_refusal(GuardError::InvalidConfig, u64::from(queue_id), budget);
                return Err(GuardError::InvalidConfig);
            }
        };
        let q_meta = self.queues.as_slice()[qpos].meta;
        if self.reset_in_progress || q_meta.quarantined {
            self.record_refusal(GuardError::QueueQuarantined, u64::from(queue_id), budget);
            return Err(GuardError::QueueQuarantined);
        }
        let advanced = seen_used_idx.wrapping_sub(q_meta.used_idx);
        if advanced == 0 || advanced > q_meta.in_flight {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(GuardError::UsedIndexJump, u64::from(advanced), budget);
            return Err(GuardError::UsedIndexJump);
        }
        if head_id >= u32::from(q_meta.size) {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(GuardError::StaleDescriptorIndex, u64::from(head_id), budget);
            return Err(GuardError::StaleDescriptorIndex);
        }
        let head = head_id as u16;
        let Some(chain) = self.queues.as_slice()[qpos].chains.as_slice()[usize::from(head)] else {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(GuardError::StaleDescriptorIndex, u64::from(head), budget);
            return Err(GuardError::StaleDescriptorIndex);
        };
        if let Some(exp) = expected_gen
            && chain.generation != exp
        {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(GuardError::StaleDescriptorIndex, u64::from(head), budget);
            return Err(GuardError::StaleDescriptorIndex);
        }
        if written_len > chain.writable_capacity {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(GuardError::UsedOverlong, u64::from(written_len), budget);
            return Err(GuardError::UsedOverlong);
        }

        // Valid used element: walk private `next_link`, return ALL chain slots to FIFO tail,
        // retire ALL descriptors in the chain, unpin EVERY buffer, and advance `used_idx += 1`!
        let mut chain_slots = [0u16; MAX_CHAIN_LEN];
        let mut cursor = head;
        for slot in chain_slots.iter_mut().take(usize::from(chain.len)) {
            *slot = cursor;
            cursor = self.queues.as_slice()[qpos].next_link.as_slice()[usize::from(cursor)];
        }
        if let Some(qm) = self.queues.get_mut(qpos) {
            for &s in chain_slots.iter().take(usize::from(chain.len)) {
                qm.give_free(s);
            }
            if let Some(ch) = qm.chains.get_mut(usize::from(head)) {
                *ch = None;
            }
            qm.meta.in_flight -= 1;
            qm.meta.used_idx = qm.meta.used_idx.wrapping_add(1);
        }
        // O(chain.len) removal of retired descriptors from `live_descs` via `slot_pos` + swap-remove,
        // bounding `live_descs` strictly by total queue size with zero unbounded heap growth!
        for &s in chain_slots.iter().take(usize::from(chain.len)) {
            let pos_opt = self
                .queues
                .get_mut(qpos)
                .and_then(|qm| qm.slot_pos.get_mut(usize::from(s)))
                .and_then(Option::take);
            if let Some(pos) = pos_opt
                && let Ok(d) = self.live_descs.try_swap_remove(pos)
            {
                if let Some(bpos) = self
                    .buffers
                    .as_slice()
                    .iter()
                    .position(|b| b.handle_id == d.buf_handle)
                    && let Some(bm) = self.buffers.get_mut(bpos)
                {
                    bm.live_desc_pins = bm.live_desc_pins.saturating_sub(1);
                }
                if let Some(moved) = self.live_descs.get(pos).copied()
                    && let Some(mqpos) = self
                        .queues
                        .as_slice()
                        .iter()
                        .position(|q| q.meta.queue_id == moved.queue_id)
                    && let Some(mq) = self.queues.get_mut(mqpos)
                    && let Some(sp) = mq.slot_pos.get_mut(usize::from(moved.desc_index))
                {
                    *sp = Some(pos);
                }
            }
        }
        Ok(chain.generation)
    }

    /// Complete a live chain by head index + expected generation + device written length!
    pub fn complete_chain(
        &mut self,
        queue_id: u16,
        head_idx: u16,
        expected_gen: u64,
        written_len: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        let next_used = match self.queue(queue_id) {
            Some(q) => q.used_idx.wrapping_add(1),
            None => {
                self.record_refusal(GuardError::InvalidConfig, u64::from(queue_id), budget);
                return Err(GuardError::InvalidConfig);
            }
        };
        let _ = self.reap_used_element(
            queue_id,
            next_used,
            u32::from(head_idx),
            written_len,
            Some(expected_gen),
            budget,
        )?;
        Ok(())
    }

    /// Compatible single-call completion wrapper retiring the full chain rooted at `desc_index`.
    /// Any stale/duplicate completion quarantines the queue until verified reset!
    pub fn complete_descriptor(
        &mut self,
        queue_id: u16,
        desc_index: u16,
        expected_gen: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        let Some(qpos) = self
            .queues
            .as_slice()
            .iter()
            .position(|q| q.meta.queue_id == queue_id)
        else {
            self.record_refusal(GuardError::InvalidConfig, u64::from(queue_id), budget);
            return Err(GuardError::InvalidConfig);
        };
        let q = self.queues.as_slice()[qpos].meta;
        if q.quarantined {
            self.record_refusal(GuardError::QueueQuarantined, u64::from(queue_id), budget);
            return Err(GuardError::QueueQuarantined);
        }
        if q.in_flight == 0 {
            if let Some(qm) = self.queues.get_mut(qpos) {
                qm.meta.quarantined = true;
            }
            self.record_refusal(
                GuardError::StaleDescriptorIndex,
                u64::from(desc_index),
                budget,
            );
            return Err(GuardError::StaleDescriptorIndex);
        }
        self.complete_chain(queue_id, desc_index, expected_gen, 0, budget)
    }

    /// Release a buffer handle — STRICTLY REFUSED while any queue ring, live descriptor, GPU backing
    /// pin, or delayed ATC invalidation holds it (`FOS-INV-24`, `fos-3kd9`, `fos-59b1`)!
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
        if !self.net_multiqueue() || requested_pairs == 0 || requested_pairs > self.max_mq_pairs {
            self.record_refusal(
                GuardError::InvalidMqCommand,
                u64::from(requested_pairs),
                budget,
            );
            return Err(GuardError::InvalidMqCommand);
        }
        Ok(())
    }

    /// `fos-59b1` + `fos-3kd9`: Attach a persistent virtio-gpu backing to `resource_id` on `queue_id`,
    /// synthesizing immutable `virtio_gpu_mem_entry[]` scatter-gather count (up to 8,192 pages!).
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
        if self.reset_in_progress || self.queue(queue_id).is_some_and(|q| q.quarantined) {
            self.record_refusal(GuardError::QueueQuarantined, u64::from(queue_id), budget);
            return Err(GuardError::QueueQuarantined);
        }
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
            self.record_refusal(
                GuardError::DuplicateOrInteriorPublication,
                buf_handle,
                budget,
            );
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        let end = match offset.checked_add(len) {
            Some(e) if len > 0 && e <= b.len_bytes => e,
            _ => {
                self.record_refusal(GuardError::GpuCommandOutOfBounds, buf_handle, budget);
                return Err(GuardError::GpuCommandOutOfBounds);
            }
        };
        let attach_pg = match b
            .base_pfn
            .checked_mul(self.page_size)
            .and_then(|pa| pa.checked_add(offset))
            .and_then(|pa| page_index_range(pa, len, self.page_size))
        {
            Some(r) => r,
            None => {
                self.record_refusal(GuardError::GpuCommandOutOfBounds, buf_handle, budget);
                return Err(GuardError::GpuCommandOutOfBounds);
            }
        };
        // Reject GPU backing spans that physically alias any guarded virtqueue ring buffer (`FOS-INV-24`).
        if self.buffers.as_slice().iter().any(|existing| {
            !existing.released
                && existing.pinned_by_queue
                && existing
                    .base_pfn
                    .checked_mul(self.page_size)
                    .and_then(|pa| page_index_range(pa, existing.len_bytes, self.page_size))
                    .is_none_or(|ex_pg| page_ranges_overlap(attach_pg, ex_pg))
        }) {
            self.record_refusal(
                GuardError::DuplicateOrInteriorPublication,
                buf_handle,
                budget,
            );
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        if self.live_descs.as_slice().iter().any(|ld| {
            !ld.retired
                && ld.buf_handle == buf_handle
                && spans_overlap(offset, end, ld.offset, ld.offset + ld.len)
        }) {
            self.record_refusal(
                GuardError::DuplicateOrInteriorPublication,
                buf_handle,
                budget,
            );
            return Err(GuardError::DuplicateOrInteriorPublication);
        }
        for p in self.gpu_pins.as_slice() {
            if p.detached {
                continue;
            }
            if p.buf_handle == buf_handle && spans_overlap(offset, end, p.offset, p.offset + p.len)
            {
                let err = if p.attached_queue != queue_id {
                    GuardError::GpuBackingInUseAcrossQueues
                } else {
                    GuardError::DuplicateOrInteriorPublication
                };
                self.record_refusal(err, buf_handle, budget);
                return Err(err);
            }
        }
        if is_host_readback {
            if b.sealed || b.executable || !b.rights.contains(Rights::WRITE) {
                self.record_refusal(GuardError::GpuReadbackTargetNotWritable, buf_handle, budget);
                return Err(GuardError::GpuReadbackTargetNotWritable);
            }
        } else if !b.rights.contains(Rights::READ) {
            self.record_refusal(GuardError::ReversedDmaDirection, buf_handle, budget);
            return Err(GuardError::ReversedDmaDirection);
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
        let pin = self.gpu_pins.as_slice()[pos];
        if self.reset_in_progress
            || self.queue(pin.attached_queue).is_some_and(|q| q.quarantined)
        {
            self.record_refusal(
                GuardError::QueueQuarantined,
                u64::from(resource_id),
                budget,
            );
            return Err(GuardError::QueueQuarantined);
        }
        let hid = pin.buf_handle;
        let _removed = self
            .gpu_pins
            .try_swap_remove(pos)
            .expect("gpu_pins index returned by position() is in bounds");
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
        self.reset_in_progress = true;
        // A reset device runs one pair, and any command in flight is void.
        self.active_mq_pairs = 1;
        self.net_control = None;
        if require_atc_drain {
            self.atc_invalidation_pending = true;
        }
        self.reset_epoch
    }

    /// `fos-59b1`: Complete verified reset retirement ONLY while a reset is in progress AND on
    /// matching `reset_epoch` (rejects unrequested, duplicate, or forged/stale reset replies
    /// without unpinning live DMA buffers!), restoring every queue's FIFO free list and clearing
    /// any sticky quarantine!
    pub fn complete_verified_reset(
        &mut self,
        reply_epoch: u64,
        atc_drained: bool,
        budget: &mut AllocBudget,
    ) -> Result<(), GuardError> {
        if !self.reset_in_progress || reply_epoch != self.reset_epoch {
            self.record_refusal(GuardError::StaleOrForgedResetReply, reply_epoch, budget);
            return Err(GuardError::StaleOrForgedResetReply);
        }
        if self.atc_invalidation_pending && !atc_drained {
            self.record_refusal(GuardError::DelayedAtcPending, reply_epoch, budget);
            return Err(GuardError::DelayedAtcPending);
        }
        self.reset_in_progress = false;
        self.atc_invalidation_pending = false;
        self.live_descs.clear();
        self.gpu_pins.clear();
        for i in 0..self.buffers.len() {
            if let Some(b) = self.buffers.get_mut(i) {
                b.live_desc_pins = 0;
                b.live_gpu_pins = 0;
            }
        }
        for i in 0..self.queues.len() {
            if let Some(q) = self.queues.get_mut(i) {
                q.reset_after_verified_device_reset();
            }
        }
        Ok(())
    }

    /// Independent `FOS-INV-24` invariant oracle:
    /// - Unique live `(queue_id, desc_index)` pairs (catches ANY out-of-order slot overwrite!).
    /// - Exact partition of every queue's `0..size` slots across FIFO free list and live chains!
    /// - Exact `in_flight` chain count and `free_descriptors` match!
    /// - Exact buffer `live_desc_pins` / `live_gpu_pins` and zero released-while-pinned!
    pub fn verify_invariants(&self) -> Result<(), GuardError> {
        // 0. Active and requested pair counts stay within what was negotiated.
        let pending = self.net_control.map_or(1, |c| c.pairs);
        if !(1..=self.max_mq_pairs).contains(&self.active_mq_pairs)
            || !(1..=self.max_mq_pairs).contains(&pending)
        {
            return Err(GuardError::InvariantViolation(
                "pair count outside negotiation",
            ));
        }
        // 1. Live `(queue_id, desc_index)` uniqueness & zero retired leaks in `live_descs`!
        let descs = self.live_descs.as_slice();
        for (i, a) in descs.iter().enumerate() {
            if a.retired {
                return Err(GuardError::InvariantViolation(
                    "retired descriptor remained in live_descs",
                ));
            }
            for b in &descs[(i + 1)..] {
                if a.queue_id == b.queue_id && a.desc_index == b.desc_index {
                    return Err(GuardError::InvariantViolation(
                        "duplicate live (queue_id, desc_index) descriptor slot (FOS-INV-24)",
                    ));
                }
            }
        }

        // 2. Per-queue exact free-list + live-descriptor + `slot_pos` partition & chain census!
        let mut total_live_across_queues = 0usize;
        for q in self.queues.as_slice() {
            let sz = usize::from(q.meta.size);
            if q.free_len > sz
                || usize::from(q.meta.free_descriptors) != q.free_len
                || q.slot_pos.len() != sz
            {
                return Err(GuardError::InvariantViolation("queue free_len mismatch"));
            }
            let live_count = descs
                .iter()
                .filter(|d| !d.retired && d.queue_id == q.meta.queue_id)
                .count();
            total_live_across_queues += live_count;
            if q.free_len + live_count != sz {
                return Err(GuardError::InvariantViolation(
                    "queue free_len + live_descs != queue size",
                ));
            }
            let mut chain_count = 0u16;
            let mut chain_desc_sum = 0usize;
            for (slot_idx, opt) in q.chains.as_slice().iter().enumerate() {
                if let Some(c) = opt {
                    if usize::from(c.head) != slot_idx {
                        return Err(GuardError::InvariantViolation("chain head mismatch"));
                    }
                    chain_count += 1;
                    chain_desc_sum += usize::from(c.len);
                }
            }
            if chain_count != q.meta.in_flight || chain_desc_sum != live_count {
                return Err(GuardError::InvariantViolation(
                    "queue in_flight chains diverged from live descriptors",
                ));
            }
            // Verify EVERY slot `0..sz` appears in EXACTLY ONE of: free list OR live descriptors,
            // AND `slot_pos[s]` matches `live_descs` bijectively!
            for s in 0..q.meta.size {
                let mut in_free = 0usize;
                for k in 0..q.free_len {
                    if q.free.as_slice()[(q.free_head + k) % sz] == s {
                        in_free += 1;
                    }
                }
                let in_live = descs
                    .iter()
                    .filter(|d| !d.retired && d.queue_id == q.meta.queue_id && d.desc_index == s)
                    .count();
                if in_free + in_live != 1 {
                    return Err(GuardError::InvariantViolation(
                        "descriptor slot lost, duplicated, or simultaneously free and live",
                    ));
                }
                let sp = q.slot_pos.as_slice()[usize::from(s)];
                if in_live == 1 {
                    let Some(pos) = sp else {
                        return Err(GuardError::InvariantViolation(
                            "live descriptor missing slot_pos entry",
                        ));
                    };
                    let Some(ld) = descs.get(pos) else {
                        return Err(GuardError::InvariantViolation(
                            "slot_pos index out of bounds",
                        ));
                    };
                    if ld.queue_id != q.meta.queue_id || ld.desc_index != s {
                        return Err(GuardError::InvariantViolation(
                            "slot_pos points to wrong descriptor",
                        ));
                    }
                } else if sp.is_some() {
                    return Err(GuardError::InvariantViolation(
                        "free slot retains stale slot_pos entry",
                    ));
                }
            }
        }
        if total_live_across_queues != descs.len() {
            return Err(GuardError::InvariantViolation(
                "live_descs contains descriptor for unknown queue",
            ));
        }

        // 3. Exact buffer pin counts and zero released-while-pinned!
        for b in self.buffers.as_slice() {
            let actual_desc = descs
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

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn gpu2d_ring_aliasing_high_msix_overflow_and_reset_detach_fail_closed() {
        let mut budget = AllocBudget::unlimited();
        // 1. High-end MSI-X window where `page_aligned_span` overflows u64 must still fail closed.
        let mut hi = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Gpu2d,
            false,
            VIRTIO_F_VERSION_1,
            true,
            true,
            MsixWindow {
                table_pa: 0xFFFF_FFFF_FFFF_E000,
                table_len: 0x1001,
                pba_pa: 0x1000,
                pba_len: 0x100,
            },
            1,
        )
        .unwrap();
        assert_eq!(
            hi.register_buffer(
                1,
                0xFFFF_FFFF_FFFF_E000 / 4096,
                4096,
                Rights::READ.union(Rights::WRITE),
                false,
                false,
                &mut budget,
            ),
            Err(GuardError::MsixAliasOrWriteDenied)
        );

        // 2. Gpu2d ring-buffer physical overlap & same-queue overlapping pins & reset-time detach.
        let mut vg = VirtqueueGuard::negotiate(
            VirtioDeviceClass::Gpu2d,
            false,
            VIRTIO_F_VERSION_1,
            true,
            true,
            MsixWindow {
                table_pa: 0x1000,
                table_len: 0x100,
                pba_pa: 0x2000,
                pba_len: 0x100,
            },
            1,
        )
        .unwrap();
        let rw = Rights::READ.union(Rights::WRITE);
        vg.register_buffer(1, 100, 8192, rw, false, false, &mut budget).unwrap();
        vg.register_buffer(2, 110, 4096, rw, false, false, &mut budget).unwrap();
        vg.register_buffer(3, 120, 8192, rw, false, false, &mut budget).unwrap();
        vg.create_guarded_queue(0, 512, 1, 2, 3, &mut budget).unwrap();

        // Registering a second buffer aliasing page 101 of ring buffer 1 must be rejected even on Gpu2d.
        assert_eq!(
            vg.register_buffer(4, 101, 4096, rw, false, false, &mut budget),
            Err(GuardError::DuplicateOrInteriorPublication)
        );

        // Register a clean backing buffer and attach it.
        vg.register_buffer(5, 200, 8192, rw, false, false, &mut budget).unwrap();
        vg.gpu_attach_backing(10, 0, 5, 0, 4096, 1, true, &mut budget).unwrap();
        // Same-queue overlapping GPU backing must be rejected.
        assert_eq!(
            vg.gpu_attach_backing(11, 0, 5, 0, 4096, 1, true, &mut budget),
            Err(GuardError::DuplicateOrInteriorPublication)
        );
        // Detaching while reset is in progress must fail closed.
        vg.begin_device_reset(false);
        assert_eq!(
            vg.gpu_detach_backing(10, &mut budget),
            Err(GuardError::QueueQuarantined)
        );
    }
}
