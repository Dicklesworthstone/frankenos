//! `NUC.09 G1` (`fos-hs0yo`: `fos-4izm`, `fos-unu8`, `fos-5njt`, `fos-zr6d`,
//! `fos-a5k7`, `fos-ivw8`, `fos-ejlt`, `fos-fu4x`, `fos-hpjh`):
//! Memory Objects, Pager Protocol, and Single Coherent Page Cache (`§9.2`,
//! `§9.7`, `§9.8`, `§9.9`, `§9.10`, `DEC-12`, `FOS-INV-16`, `FOS-INV-31`):
//! - Typed VMOs (`Anonymous`, `PagerBacked`, `Physical`, `SealedDepot`,
//!   `SealedFileSnapshot`, `SealedAnonymous`) with monotone `NO_DUMP`, creator
//!   home-zone charge preservation, and sealed immutability (`fos-4izm`).
//! - Generation-bound pager fault requests `(object_id, object_gen, mount_gen)`
//!   rejecting stale remount replies before mapping (`fos-unu8`).
//! - Lock-free-across-IPC fault coalescing with independent waiter cancellation
//!   preserving surviving readers (`fos-5njt`).
//! - Single coherent page cache uniting shared mappings and descriptor reads,
//!   while private COW and retired snapshots keep distinct versions (`fos-zr6d`).
//! - Frozen stable writeback images preserving concurrent redirties and sticky
//!   per-holder writeback error reporting (`fos-a5k7`, `FOS-INV-31`).
//! - Contiguous durability prefixes (`staged >= visible >= durable`) withholding
//!   sync until every preceding write is durable (`fos-ivw8`, `FOS-INV-16`).
//! - Truncate & revocation fencing with pinned-frame quarantine preventing reuse
//!   until every outstanding pin retires (`fos-ejlt`).
//! - Preallocated zero-allocation S3-FIFO + reserved-writeback reclaim path
//!   draining dirty RAM under zero heap budget without ever evicting
//!   `SealedAnonymous` frames (`fos-fu4x`, `§9.10`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::RegionId;

/// Compact deterministic simulated page payload size (64 bytes per cache frame).
pub const CACHE_PAGE_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VmoId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandleId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct PagerReqId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct WritebackId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheError {
    OutOfMemory,
    InvalidZone,
    InvalidMount,
    InvalidVmo,
    InvalidHandle,
    InvalidFrame,
    InvalidRequest,
    InvalidWriteback,
    InvalidRange,
    SealedImmutable,
    PhysicalExecutableDenied,
    ExecutableRequiresSealed,
    ReadOnlyHandle,
    DirtyQuotaExceeded,
    StalePagerGeneration,
    AccessFenced,
    PageNotPresent,
    PrefixNotYetDurable,
    StickyWritebackError,
    NoEvictableFrames,
    /// Reclaim has to wait for writes that it has already started.
    ReserveExhausted,
    InvariantViolation(&'static str),
}

/// Typed VMO backing classification (`§9.2`, `§9.9`, `fos-4izm`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmoKind {
    Anonymous,
    PagerBacked {
        mount_id: u64,
        mount_gen: u64,
        inode_id: u64,
    },
    Physical {
        device_grant: u64,
    },
    SealedDepot {
        root_digest: u64,
        source_pinned: bool,
    },
    SealedFileSnapshot {
        source_vmo: VmoId,
        pinned_epoch: u64,
        durable_backed: bool,
    },
    SealedAnonymous,
}

impl VmoKind {
    pub const fn is_sealed(self) -> bool {
        matches!(
            self,
            Self::SealedDepot { .. } | Self::SealedFileSnapshot { .. } | Self::SealedAnonymous
        )
    }

    pub const fn mount_id(self) -> Option<u64> {
        match self {
            Self::PagerBacked { mount_id, .. } => Some(mount_id),
            _ => None,
        }
    }
}

/// Zone memory & dirty-page accounting home (`§9.9`, `fos-4izm`, `fos-fu4x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZoneAccount {
    pub zone_id: u64,
    pub dirty_quota_limit: u64,
    pub dirty_pages_charged: u64,
    pub memory_limit_frames: u64,
    pub frames_charged: u64,
}

/// Filesystem mount generation & mount-funded dirty obligation tracker (`fos-unu8`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountRecord {
    pub mount_id: u64,
    pub mount_gen: u64,
    pub dirty_quota_limit: u64,
    pub dirty_pages_charged: u64,
}

/// Memory object descriptor (`§9.2`, `FOS-INV-16`, `FOS-INV-31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MemoryObject {
    pub id: VmoId,
    pub kind: VmoKind,
    pub home_zone: u64,
    pub home_region: RegionId,
    pub object_id: u64,
    pub object_gen: u64,
    pub size_pages: u64,
    pub no_dump: bool,
    pub revoked: bool,
    pub staged_epoch: u64,
    pub visible_epoch: u64,
    pub durable_epoch: u64,
    pub sticky_error_epoch: u64,
}

/// Authorized handle / mapping descriptor to a VMO (`fos-4izm`, `fos-zr6d`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheHandle {
    pub id: HandleId,
    pub vmo_id: VmoId,
    pub writable: bool,
    pub is_shared_mapping: bool,
    pub executable: bool,
    pub reported_error_epoch: u64,
    pub closed: bool,
}

/// Lifecycle state of a physical page-cache frame (`fos-ejlt`, `fos-fu4x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameLifecycle {
    Free,
    Live,
    /// Truncated or revoked while `pin_count > 0`: access is fenced and reuse is FORBIDDEN!
    QuarantinedPinned,
}

/// S3-FIFO queue residency (`§9.7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum S3Queue {
    None,
    Small,
    Main,
}

/// Physical frame slot inside the single Nucleus page cache (`§9.7`, `FOS-INV-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheFrame {
    pub frame_id: usize,
    pub lifecycle: FrameLifecycle,
    pub owner_vmo: Option<VmoId>,
    pub owner_zone: u64,
    pub page_index: u64,
    pub dirty: bool,
    pub dirty_gen: u64,
    pub under_writeback: bool,
    pub pin_count: u32,
    pub fenced: bool,
    pub no_dump: bool,
    pub access_freq: u8,
    pub s3_queue: S3Queue,
    pub bytes: [u8; CACHE_PAGE_BYTES],
}

impl CacheFrame {
    const fn empty(frame_id: usize) -> Self {
        Self {
            frame_id,
            lifecycle: FrameLifecycle::Free,
            owner_vmo: None,
            owner_zone: 0,
            page_index: 0,
            dirty: false,
            dirty_gen: 0,
            under_writeback: false,
            pin_count: 0,
            fenced: false,
            no_dump: false,
            access_freq: 0,
            s3_queue: S3Queue::None,
            bytes: [0u8; CACHE_PAGE_BYTES],
        }
    }
}

/// Result of initiating a page fault (`fos-5njt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultAction {
    AlreadyPresent(usize),
    IssuePagerIpc(PagerReqId),
    Coalesced(PagerReqId),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagerReqState {
    Pending,
    Completed(usize),
    RejectedStale,
}

/// Generation-bound pager read request (`fos-unu8`, `fos-5njt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagerFaultRequest {
    pub req_id: PagerReqId,
    pub vmo_id: VmoId,
    pub object_id: u64,
    pub object_gen: u64,
    pub mount_id: u64,
    pub mount_gen: u64,
    pub page_index: u64,
    pub superseded_by_write: bool,
    pub state: PagerReqState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WaiterState {
    Waiting,
    Cancelled,
    Completed(usize),
    FailedStale,
}

/// Waiter attached to an in-flight coalesced pager fault (`fos-5njt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultWaiter {
    pub waiter_id: u64,
    pub req_id: PagerReqId,
    pub state: WaiterState,
}

/// Per-write epoch durability ledger (`fos-ivw8`, `FOS-INV-16`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct EpochWrite {
    vmo_id: VmoId,
    epoch: u64,
    page_index: u64,
    target_dirty_gen: u64,
    durable: bool,
}

/// Frozen stable writeback operation (`fos-a5k7`, `FOS-INV-31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WritebackOp {
    pub id: WritebackId,
    pub vmo_id: VmoId,
    pub frame_id: usize,
    pub page_index: u64,
    pub frozen_dirty_gen: u64,
    pub frozen_bytes: [u8; CACHE_PAGE_BYTES],
    pub completed: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WritebackOutcome {
    Cleaned,
    /// Page was redirtied while writeback was in flight: successor dirty state preserved!
    RedirtiedPreserved,
    /// Writeback failed: dirty bit preserved and sticky error epoch bumped (`FOS-INV-31`)!
    IoErrorSticky,
}

fn remove_at<T: Copy>(v: &mut FallibleVec<T>, idx: usize) {
    let len = v.len();
    if idx >= len {
        return;
    }
    for i in idx..(len - 1) {
        let next = v.as_slice()[i + 1];
        if let Some(slot) = v.get_mut(i) {
            *slot = next;
        }
    }
    let _ = v.pop();
}

/// Summary emitted by zero-allocation dirty-RAM saturation reclaim (`fos-fu4x`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimReport {
    pub frames_reclaimed: usize,
    /// Dirty pages staged by this call. Each is reclaimable once its write has succeeded.
    pub reserve_slots_used: usize,
    pub sealed_anon_preserved: usize,
    pub heap_alloc_bytes: usize,
}

/// `NUC.09 G1` Single Page Cache, Memory Object & Pager Protocol Runtime (`FOS-INV-16`, `FOS-INV-31`).
pub struct PageCacheRuntime {
    total_frames: usize,
    next_object_gen: u64,
    frames: FallibleVec<CacheFrame>,
    /// Preallocated stack of free frame indices (capacity == `total_frames`: zero alloc on push/pop!).
    free_frames: FallibleVec<usize>,
    /// Preallocated S3-FIFO queues (capacity == `total_frames`: zero alloc on reclaim!).
    s3_small: FallibleVec<usize>,
    s3_main: FallibleVec<usize>,
    s3_ghost: FallibleVec<u64>,
    /// Preallocated slots for the writes that reclaim starts (`fos-fu4x`); a completed one is free.
    reserve_wb: FallibleVec<WritebackOp>,
    zones: FallibleVec<ZoneAccount>,
    mounts: FallibleVec<MountRecord>,
    vmos: FallibleVec<MemoryObject>,
    handles: FallibleVec<CacheHandle>,
    pager_reqs: FallibleVec<PagerFaultRequest>,
    waiters: FallibleVec<FaultWaiter>,
    writebacks: FallibleVec<WritebackOp>,
    epoch_writes: FallibleVec<EpochWrite>,
    /// Lock-held-across-IPC detector (`fos-5njt`): MUST stay `0` at every pager IPC boundary!
    cache_lock_depth: u32,
    max_lock_depth_across_ipc: u32,
    pager_ipc_issued: u64,
    scrubbed_frames: u64,
}

impl PageCacheRuntime {
    /// Construct a page cache runtime, preallocating EVERY frame slot, free-list entry, S3-FIFO
    /// queue slot, and reserved emergency writeback slot up front (`fos-fu4x`, `§9.10`)!
    pub fn try_new(
        total_frames: usize,
        reserve_wb_slots: usize,
        budget: &mut AllocBudget,
    ) -> Result<Self, CacheError> {
        if total_frames == 0 || reserve_wb_slots == 0 {
            return Err(CacheError::InvalidRange);
        }
        let mut frames = FallibleVec::try_with_capacity(total_frames, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        let mut free_frames = FallibleVec::try_with_capacity(total_frames, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        for i in 0..total_frames {
            frames
                .try_push(CacheFrame::empty(i), budget)
                .map_err(|_| CacheError::OutOfMemory)?;
            // Push in reverse so frame 0 pops first deterministically.
            free_frames
                .try_push(total_frames - 1 - i, budget)
                .map_err(|_| CacheError::OutOfMemory)?;
        }
        let s3_small = FallibleVec::try_with_capacity(total_frames, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        let s3_main = FallibleVec::try_with_capacity(total_frames, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        let s3_ghost = FallibleVec::try_with_capacity(total_frames, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        let mut reserve_wb = FallibleVec::try_with_capacity(reserve_wb_slots, budget)
            .map_err(|_| CacheError::OutOfMemory)?;
        for slot in 0..reserve_wb_slots {
            let free = WritebackOp {
                id: WritebackId(slot),
                vmo_id: VmoId(0),
                frame_id: 0,
                page_index: 0,
                frozen_dirty_gen: 0,
                frozen_bytes: [0; CACHE_PAGE_BYTES],
                completed: true,
            };
            reserve_wb
                .try_push(free, budget)
                .map_err(|_| CacheError::OutOfMemory)?;
        }
        Ok(Self {
            total_frames,
            next_object_gen: 1,
            frames,
            free_frames,
            s3_small,
            s3_main,
            s3_ghost,
            reserve_wb,
            zones: FallibleVec::new(),
            mounts: FallibleVec::new(),
            vmos: FallibleVec::new(),
            handles: FallibleVec::new(),
            pager_reqs: FallibleVec::new(),
            waiters: FallibleVec::new(),
            writebacks: FallibleVec::new(),
            epoch_writes: FallibleVec::new(),
            cache_lock_depth: 0,
            max_lock_depth_across_ipc: 0,
            pager_ipc_issued: 0,
            scrubbed_frames: 0,
        })
    }

    pub const fn total_frames(&self) -> usize {
        self.total_frames
    }

    pub fn free_frame_count(&self) -> usize {
        self.free_frames.len()
    }

    pub const fn pager_ipc_issued(&self) -> u64 {
        self.pager_ipc_issued
    }

    pub const fn max_lock_depth_across_ipc(&self) -> u32 {
        self.max_lock_depth_across_ipc
    }

    pub const fn scrubbed_frames(&self) -> u64 {
        self.scrubbed_frames
    }

    pub fn zone(&self, zone_id: u64) -> Result<ZoneAccount, CacheError> {
        self.zones
            .as_slice()
            .iter()
            .find(|z| z.zone_id == zone_id)
            .copied()
            .ok_or(CacheError::InvalidZone)
    }

    pub fn mount(&self, mount_id: u64) -> Result<MountRecord, CacheError> {
        self.mounts
            .as_slice()
            .iter()
            .find(|m| m.mount_id == mount_id)
            .copied()
            .ok_or(CacheError::InvalidMount)
    }

    pub fn vmo(&self, id: VmoId) -> Result<MemoryObject, CacheError> {
        self.vmos
            .as_slice()
            .get(id.0)
            .copied()
            .ok_or(CacheError::InvalidVmo)
    }

    pub fn frame(&self, frame_id: usize) -> Result<CacheFrame, CacheError> {
        self.frames
            .as_slice()
            .get(frame_id)
            .copied()
            .ok_or(CacheError::InvalidFrame)
    }

    pub fn writeback(&self, id: WritebackId) -> Result<WritebackOp, CacheError> {
        self.writebacks
            .as_slice()
            .get(id.0)
            .copied()
            .ok_or(CacheError::InvalidWriteback)
    }

    pub fn waiter_state(&self, waiter_id: u64) -> Result<WaiterState, CacheError> {
        self.waiters
            .as_slice()
            .iter()
            .find(|w| w.waiter_id == waiter_id)
            .map(|w| w.state)
            .ok_or(CacheError::InvalidRequest)
    }

    pub fn register_zone(
        &mut self,
        zone_id: u64,
        memory_limit_frames: u64,
        dirty_quota_limit: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), CacheError> {
        if self.zones.as_slice().iter().any(|z| z.zone_id == zone_id) {
            return Err(CacheError::InvalidZone);
        }
        self.zones
            .try_push(
                ZoneAccount {
                    zone_id,
                    dirty_quota_limit,
                    dirty_pages_charged: 0,
                    memory_limit_frames,
                    frames_charged: 0,
                },
                budget,
            )
            .map_err(|_| CacheError::OutOfMemory)
    }

    pub fn register_mount(
        &mut self,
        mount_id: u64,
        dirty_quota_limit: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, CacheError> {
        if self
            .mounts
            .as_slice()
            .iter()
            .any(|m| m.mount_id == mount_id)
        {
            return Err(CacheError::InvalidMount);
        }
        self.mounts
            .try_push(
                MountRecord {
                    mount_id,
                    mount_gen: 1,
                    dirty_quota_limit,
                    dirty_pages_charged: 0,
                },
                budget,
            )
            .map_err(|_| CacheError::OutOfMemory)?;
        Ok(1)
    }

    /// `fos-unu8`: Remount `mount_id`, bumping `mount_gen` and revoking VMOs tied to the prior
    /// mount generation so stale pager replies for reused object numbers can NEVER populate new VMOs!
    pub fn remount(&mut self, mount_id: u64) -> Result<u64, CacheError> {
        let mpos = self
            .mounts
            .as_slice()
            .iter()
            .position(|m| m.mount_id == mount_id)
            .ok_or(CacheError::InvalidMount)?;
        let old_gen = self.mounts.as_slice()[mpos].mount_gen;
        let new_gen = old_gen + 1;
        if let Some(mm) = self.mounts.get_mut(mpos) {
            mm.mount_gen = new_gen;
        }
        // Revoke all VMOs belonging to the superseded mount generation!
        let n = self.vmos.len();
        for i in 0..n {
            let v = self.vmos.as_slice()[i];
            if !v.revoked
                && matches!(
                    v.kind,
                    VmoKind::PagerBacked {
                        mount_id: mid,
                        mount_gen: mg,
                        ..
                    } if mid == mount_id && mg == old_gen
                )
            {
                let _freed = self
                    .revoke_vmo(v.id)
                    .expect("non-revoked VMO from live vmos table must revoke cleanly");
            }
        }
        Ok(new_gen)
    }

    fn zone_pos(&self, zone_id: u64) -> Result<usize, CacheError> {
        self.zones
            .as_slice()
            .iter()
            .position(|z| z.zone_id == zone_id)
            .ok_or(CacheError::InvalidZone)
    }

    fn mount_pos(&self, mount_id: u64) -> Result<usize, CacheError> {
        self.mounts
            .as_slice()
            .iter()
            .position(|m| m.mount_id == mount_id)
            .ok_or(CacheError::InvalidMount)
    }

    /// Create an Anonymous, Physical, or SealedDepot VMO bound to `home_zone` & `home_region` (`fos-4izm`).
    #[allow(clippy::too_many_arguments)]
    pub fn create_vmo(
        &mut self,
        kind: VmoKind,
        object_id: u64,
        size_pages: u64,
        home_zone: u64,
        home_region: RegionId,
        no_dump: bool,
        budget: &mut AllocBudget,
    ) -> Result<VmoId, CacheError> {
        let _ = self.zone_pos(home_zone)?;
        if size_pages == 0 {
            return Err(CacheError::InvalidRange);
        }
        let kind = match kind {
            VmoKind::PagerBacked {
                mount_id, inode_id, ..
            } => {
                let m = self.mount(mount_id)?;
                VmoKind::PagerBacked {
                    mount_id,
                    mount_gen: m.mount_gen,
                    inode_id,
                }
            }
            other => other,
        };
        let id = VmoId(self.vmos.len());
        let obj_gen = self.next_object_gen;
        self.vmos
            .try_push(
                MemoryObject {
                    id,
                    kind,
                    home_zone,
                    home_region,
                    object_id,
                    object_gen: obj_gen,
                    size_pages,
                    no_dump,
                    revoked: false,
                    staged_epoch: 0,
                    visible_epoch: 0,
                    durable_epoch: 0,
                    sticky_error_epoch: 0,
                },
                budget,
            )
            .map_err(|_| CacheError::OutOfMemory)?;
        self.next_object_gen += 1;
        Ok(id)
    }

    /// `fos-4izm`: Seal an `Anonymous` VMO into `SealedAnonymous` — retains exact creator `home_zone`
    /// charge, makes all bytes immutable, and makes its frames NON-EVICTABLE under memory pressure!
    pub fn seal_anonymous(&mut self, vmo_id: VmoId) -> Result<(), CacheError> {
        let v = self.vmo(vmo_id)?;
        if v.revoked {
            return Err(CacheError::AccessFenced);
        }
        if v.kind != VmoKind::Anonymous {
            return Err(CacheError::SealedImmutable);
        }
        if let Some(vm) = self.vmos.get_mut(vmo_id.0) {
            vm.kind = VmoKind::SealedAnonymous;
        }
        Ok(())
    }

    /// `fos-4izm` + `fos-zr6d`: Create a `SealedFileSnapshot` pinning an immutable copy of all live
    /// pages of `source_vmo` at its current `visible_epoch`! Retains dirty quota on `home_zone`
    /// until independently backed (subsequent overwrites to `source_vmo` NEVER mutate this snapshot!).
    pub fn seal_file_snapshot(
        &mut self,
        source_vmo: VmoId,
        home_zone: u64,
        home_region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<VmoId, CacheError> {
        let src = self.vmo(source_vmo)?;
        if src.revoked {
            return Err(CacheError::AccessFenced);
        }
        if matches!(src.kind, VmoKind::Physical { .. }) {
            return Err(CacheError::PhysicalExecutableDenied);
        }
        // Collect live source pages BEFORE creating `snap_id` so OOM leaves ZERO orphaned VMOs!
        let mut to_copy: FallibleVec<(u64, bool, [u8; CACHE_PAGE_BYTES])> = FallibleVec::new();
        for f in self.frames.as_slice() {
            if f.lifecycle == FrameLifecycle::Live && f.owner_vmo == Some(source_vmo) && !f.fenced {
                to_copy
                    .try_push((f.page_index, f.dirty, f.bytes), budget)
                    .map_err(|_| CacheError::OutOfMemory)?;
            }
        }
        let snap_id = self.create_vmo(
            VmoKind::SealedFileSnapshot {
                source_vmo,
                pinned_epoch: src.visible_epoch,
                durable_backed: false,
            },
            src.object_id,
            src.size_pages,
            home_zone,
            home_region,
            src.no_dump, // monotone NO_DUMP!
            budget,
        )?;
        for &(pidx, was_dirty, bytes) in to_copy.as_slice() {
            let fid = match self.alloc_frame_for_vmo(snap_id, pidx, was_dirty) {
                Ok(f) => f,
                Err(e) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "revoking partially populated snapshot VMO while propagating frame allocation error"
                    )]
                    let _ = self.revoke_vmo(snap_id);
                    return Err(e);
                }
            };
            if let Some(fm) = self.frames.get_mut(fid) {
                fm.bytes = bytes;
                if was_dirty {
                    fm.dirty = true;
                    fm.dirty_gen = 1;
                }
            }
        }
        Ok(snap_id)
    }

    /// `fos-zr6d`: Fork a private COW copy of `source_vmo` at `page_index` — distinct frame, monotone
    /// `NO_DUMP`, immune to subsequent parent modifications!
    pub fn fork_private_cow(
        &mut self,
        source_vmo: VmoId,
        page_index: u64,
        home_zone: u64,
        home_region: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<VmoId, CacheError> {
        let src = self.vmo(source_vmo)?;
        if src.revoked || page_index >= src.size_pages {
            return Err(CacheError::AccessFenced);
        }
        let src_fid = self
            .find_live_frame(source_vmo, page_index)
            .ok_or(CacheError::PageNotPresent)?;
        let src_bytes = self.frames.as_slice()[src_fid].bytes;
        let child = self.create_vmo(
            VmoKind::Anonymous,
            src.object_id,
            src.size_pages,
            home_zone,
            home_region,
            src.no_dump,
            budget,
        )?;
        let dst_fid = match self.alloc_frame_for_vmo(child, page_index, false) {
            Ok(f) => f,
            Err(e) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "revoking newly created COW child VMO while propagating frame allocation error"
                )]
                let _ = self.revoke_vmo(child);
                return Err(e);
            }
        };
        if let Some(fm) = self.frames.get_mut(dst_fid) {
            fm.bytes = src_bytes;
        }
        Ok(child)
    }

    /// Open a handle / mapping descriptor to `vmo_id` (`fos-4izm`, `fos-zr6d`).
    pub fn open_handle(
        &mut self,
        vmo_id: VmoId,
        writable: bool,
        is_shared_mapping: bool,
        executable: bool,
        budget: &mut AllocBudget,
    ) -> Result<HandleId, CacheError> {
        let v = self.vmo(vmo_id)?;
        if v.revoked {
            return Err(CacheError::AccessFenced);
        }
        if writable && v.kind.is_sealed() {
            return Err(CacheError::SealedImmutable);
        }
        if executable {
            if matches!(v.kind, VmoKind::Physical { .. }) {
                return Err(CacheError::PhysicalExecutableDenied);
            }
            if !v.kind.is_sealed() || writable {
                return Err(CacheError::ExecutableRequiresSealed);
            }
        }
        let id = HandleId(self.handles.len());
        self.handles
            .try_push(
                CacheHandle {
                    id,
                    vmo_id,
                    writable,
                    is_shared_mapping,
                    executable,
                    reported_error_epoch: v.sticky_error_epoch,
                    closed: false,
                },
                budget,
            )
            .map_err(|_| CacheError::OutOfMemory)?;
        Ok(id)
    }

    fn handle_checked(&self, hid: HandleId) -> Result<CacheHandle, CacheError> {
        let h = self
            .handles
            .as_slice()
            .get(hid.0)
            .copied()
            .ok_or(CacheError::InvalidHandle)?;
        if h.closed {
            return Err(CacheError::InvalidHandle);
        }
        Ok(h)
    }

    fn find_live_frame(&self, vmo_id: VmoId, page_index: u64) -> Option<usize> {
        self.frames.as_slice().iter().position(|f| {
            f.lifecycle == FrameLifecycle::Live
                && f.owner_vmo == Some(vmo_id)
                && f.page_index == page_index
                && !f.fenced
        })
    }

    fn s3_remove(&mut self, frame_id: usize) {
        if let Some(p) = self.s3_small.as_slice().iter().position(|&x| x == frame_id) {
            remove_at(&mut self.s3_small, p);
        }
        if let Some(p) = self.s3_main.as_slice().iter().position(|&x| x == frame_id) {
            remove_at(&mut self.s3_main, p);
        }
    }

    fn s3_insert_preallocated(&mut self, vmo_id: VmoId, page_index: u64, frame_id: usize) {
        let key = ((vmo_id.0 as u64) << 32) ^ page_index;
        let was_ghost = self.s3_ghost.as_slice().iter().position(|&k| k == key);
        let mut zero_b = AllocBudget::fail_on(1);
        if let Some(gp) = was_ghost {
            remove_at(&mut self.s3_ghost, gp);
            if self.s3_main.len() < self.total_frames {
                self.s3_main
                    .try_push(frame_id, &mut zero_b)
                    .expect("s3_main is preallocated to total_frames");
            }
            if let Some(fm) = self.frames.get_mut(frame_id) {
                fm.s3_queue = S3Queue::Main;
            }
        } else {
            if self.s3_small.len() < self.total_frames {
                self.s3_small
                    .try_push(frame_id, &mut zero_b)
                    .expect("s3_small is preallocated to total_frames");
            }
            if let Some(fm) = self.frames.get_mut(frame_id) {
                fm.s3_queue = S3Queue::Small;
            }
        }
    }

    fn s3_record_ghost_preallocated(&mut self, vmo_id: VmoId, page_index: u64) {
        let key = ((vmo_id.0 as u64) << 32) ^ page_index;
        if self.s3_ghost.as_slice().contains(&key) {
            return;
        }
        if self.s3_ghost.len() == self.total_frames {
            remove_at(&mut self.s3_ghost, 0);
        }
        let mut zero_b = AllocBudget::fail_on(1);
        self.s3_ghost
            .try_push(key, &mut zero_b)
            .expect("s3_ghost is preallocated to total_frames");
    }

    /// Allocate one physical frame from preallocated `free_frames` charging `vmo.home_zone`
    /// (and dirty quota if `mark_dirty`). NEVER exceeds `zone.memory_limit_frames` or `dirty_quota_limit`!
    fn alloc_frame_for_vmo(
        &mut self,
        vmo_id: VmoId,
        page_index: u64,
        mark_dirty: bool,
    ) -> Result<usize, CacheError> {
        let v = self.vmo(vmo_id)?;
        let zpos = self.zone_pos(v.home_zone)?;
        let z = self.zones.as_slice()[zpos];
        if z.frames_charged >= z.memory_limit_frames {
            return Err(CacheError::OutOfMemory);
        }
        let mpos = match v.kind.mount_id() {
            Some(mid) => Some(self.mount_pos(mid)?),
            None => None,
        };
        if mark_dirty {
            if z.dirty_pages_charged >= z.dirty_quota_limit {
                return Err(CacheError::DirtyQuotaExceeded);
            }
            if let Some(mp) = mpos {
                let m = self.mounts.as_slice()[mp];
                if m.dirty_pages_charged >= m.dirty_quota_limit {
                    return Err(CacheError::DirtyQuotaExceeded);
                }
            }
        }
        let fid = self.free_frames.pop().ok_or(CacheError::OutOfMemory)?;
        if let Some(zm) = self.zones.get_mut(zpos) {
            zm.frames_charged += 1;
            if mark_dirty {
                zm.dirty_pages_charged += 1;
            }
        }
        if mark_dirty
            && let Some(mp) = mpos
            && let Some(mm) = self.mounts.get_mut(mp)
        {
            mm.dirty_pages_charged += 1;
        }
        if let Some(fm) = self.frames.get_mut(fid) {
            *fm = CacheFrame {
                frame_id: fid,
                lifecycle: FrameLifecycle::Live,
                owner_vmo: Some(vmo_id),
                owner_zone: v.home_zone,
                page_index,
                dirty: mark_dirty,
                dirty_gen: u64::from(mark_dirty),
                under_writeback: false,
                pin_count: 0,
                fenced: false,
                no_dump: v.no_dump,
                access_freq: 0,
                s3_queue: S3Queue::None,
                bytes: [0u8; CACHE_PAGE_BYTES],
            };
        }
        if matches!(
            v.kind,
            VmoKind::PagerBacked { .. } | VmoKind::SealedDepot { .. }
        ) {
            self.s3_insert_preallocated(vmo_id, page_index, fid);
        }
        Ok(fid)
    }

    fn release_frame_to_free(&mut self, frame_id: usize) {
        let f = self.frames.as_slice()[frame_id];
        if f.lifecycle == FrameLifecycle::Free {
            return;
        }
        if f.no_dump {
            self.scrubbed_frames += 1;
        }
        if let Some(vid) = f.owner_vmo
            && let Ok(v) = self.vmo(vid)
        {
            if let Ok(zpos) = self.zone_pos(f.owner_zone)
                && let Some(zm) = self.zones.get_mut(zpos)
            {
                zm.frames_charged = zm.frames_charged.saturating_sub(1);
                if f.dirty {
                    zm.dirty_pages_charged = zm.dirty_pages_charged.saturating_sub(1);
                }
            }
            if f.dirty
                && let Some(mid) = v.kind.mount_id()
                && let Ok(mpos) = self.mount_pos(mid)
                && let Some(mm) = self.mounts.get_mut(mpos)
            {
                mm.dirty_pages_charged = mm.dirty_pages_charged.saturating_sub(1);
            }
        }
        self.s3_remove(frame_id);
        if let Some(fm) = self.frames.get_mut(frame_id) {
            *fm = CacheFrame::empty(frame_id);
        }
        // `free_frames` was preallocated to `total_frames` -> ZERO heap allocation!
        let mut noop = AllocBudget::fail_on(1);
        self.free_frames
            .try_push(frame_id, &mut noop)
            .expect("free_frames is preallocated to total_frames");
    }

    /// `fos-5njt` + `fos-unu8`: Initiate a page fault on a `PagerBacked` VMO, coalescing duplicate
    /// waiters onto one in-flight `PagerFaultRequest` WITHOUT holding any cache lock across IPC!
    pub fn begin_page_fault(
        &mut self,
        vmo_id: VmoId,
        page_index: u64,
        waiter_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<FaultAction, CacheError> {
        if self
            .waiters
            .as_slice()
            .iter()
            .any(|w| w.waiter_id == waiter_id)
        {
            return Err(CacheError::InvalidRequest);
        }
        // Brief metadata lock ONLY for lookup/registration; ALWAYS dropped BEFORE emitting pager IPC!
        self.cache_lock_depth += 1;
        let lookup_res: Result<(FaultAction, bool), CacheError> = (|| {
            let v = self.vmo(vmo_id)?;
            if v.revoked || page_index >= v.size_pages {
                return Err(CacheError::AccessFenced);
            }
            if let Some(fid) = self.find_live_frame(vmo_id, page_index) {
                return Ok((FaultAction::AlreadyPresent(fid), false));
            }
            let VmoKind::PagerBacked {
                mount_id,
                mount_gen,
                ..
            } = v.kind
            else {
                return Err(CacheError::InvalidVmo);
            };
            // Coalesce onto an existing Pending request for `(vmo_id, page_index)`!
            if let Some(existing) = self.pager_reqs.as_slice().iter().find(|r| {
                r.state == PagerReqState::Pending
                    && r.vmo_id == vmo_id
                    && r.page_index == page_index
            }) {
                let req_id = existing.req_id;
                self.waiters
                    .try_push(
                        FaultWaiter {
                            waiter_id,
                            req_id,
                            state: WaiterState::Waiting,
                        },
                        budget,
                    )
                    .map_err(|_| CacheError::OutOfMemory)?;
                return Ok((FaultAction::Coalesced(req_id), false));
            }
            let req_id = PagerReqId(self.pager_reqs.len());
            self.pager_reqs
                .try_push(
                    PagerFaultRequest {
                        req_id,
                        vmo_id,
                        object_id: v.object_id,
                        object_gen: v.object_gen,
                        mount_id,
                        mount_gen,
                        page_index,
                        superseded_by_write: false,
                        state: PagerReqState::Pending,
                    },
                    budget,
                )
                .map_err(|_| CacheError::OutOfMemory)?;
            if self
                .waiters
                .try_push(
                    FaultWaiter {
                        waiter_id,
                        req_id,
                        state: WaiterState::Waiting,
                    },
                    budget,
                )
                .is_err()
            {
                let _ = self.pager_reqs.pop();
                return Err(CacheError::OutOfMemory);
            }
            Ok((FaultAction::IssuePagerIpc(req_id), true))
        })();
        // Release cache lock BEFORE returning / emitting pager IPC!
        self.cache_lock_depth -= 1;

        let (action, emit_ipc) = lookup_res?;
        if emit_ipc {
            if self.cache_lock_depth > self.max_lock_depth_across_ipc {
                self.max_lock_depth_across_ipc = self.cache_lock_depth;
            }
            self.pager_ipc_issued += 1;
        }
        Ok(action)
    }

    /// `fos-5njt`: Cancel a single waiter on a coalesced fault without disturbing surviving waiters!
    pub fn cancel_fault_waiter(&mut self, waiter_id: u64) -> Result<(), CacheError> {
        let wpos = self
            .waiters
            .as_slice()
            .iter()
            .position(|w| w.waiter_id == waiter_id)
            .ok_or(CacheError::InvalidRequest)?;
        if self.waiters.as_slice()[wpos].state != WaiterState::Waiting {
            return Err(CacheError::InvalidRequest);
        }
        if let Some(wm) = self.waiters.get_mut(wpos) {
            wm.state = WaiterState::Cancelled;
        }
        Ok(())
    }

    /// `fos-unu8` + `fos-5njt`: Deliver a pager fill reply for `req_id`.
    /// Strictly validates `(object_id, object_gen, mount_gen)` against BOTH the request AND the live
    /// VMO + mount generation — rejecting stale replies BEFORE mapping a single byte!
    pub fn deliver_pager_fill(
        &mut self,
        req_id: PagerReqId,
        reply_object_id: u64,
        reply_object_gen: u64,
        reply_mount_gen: u64,
        bytes: [u8; CACHE_PAGE_BYTES],
    ) -> Result<usize, CacheError> {
        let req = self
            .pager_reqs
            .as_slice()
            .get(req_id.0)
            .copied()
            .ok_or(CacheError::InvalidRequest)?;
        if req.state != PagerReqState::Pending {
            return Err(CacheError::InvalidRequest);
        }
        let v = self.vmo(req.vmo_id)?;
        let current_mount_gen = match v.kind {
            VmoKind::PagerBacked {
                mount_id,
                mount_gen,
                ..
            } => {
                let m = self.mount(mount_id)?;
                if m.mount_gen != mount_gen {
                    0
                } else {
                    mount_gen
                }
            }
            _ => 0,
        };
        if v.revoked
            || req.page_index >= v.size_pages
            || reply_object_id != req.object_id
            || reply_object_gen != req.object_gen
            || reply_mount_gen != req.mount_gen
            || v.object_id != reply_object_id
            || v.object_gen != reply_object_gen
            || current_mount_gen != reply_mount_gen
        {
            if let Some(rm) = self.pager_reqs.get_mut(req_id.0) {
                rm.state = PagerReqState::RejectedStale;
            }
            for i in 0..self.waiters.len() {
                if self.waiters.as_slice()[i].req_id == req_id
                    && self.waiters.as_slice()[i].state == WaiterState::Waiting
                    && let Some(wm) = self.waiters.get_mut(i)
                {
                    wm.state = WaiterState::FailedStale;
                }
            }
            return Err(CacheError::StalePagerGeneration);
        }

        // An already-live cache frame holds authoritative data (from a concurrent write—even
        // if already cleaned by writeback—or an earlier fill); a delayed pager fill must never
        // overwrite it with pre-write backing bytes. If the frame was written after this fault
        // began and then cleaned & evicted, reject the stale fill so pre-write bytes can never
        // resurrect (`FOS-INV-16`).
        let (fid, freshly_allocated) = match self.find_live_frame(req.vmo_id, req.page_index) {
            Some(existing) => (existing, false),
            None => {
                if req.superseded_by_write {
                    if let Some(rm) = self.pager_reqs.get_mut(req_id.0) {
                        rm.state = PagerReqState::RejectedStale;
                    }
                    for i in 0..self.waiters.len() {
                        if self.waiters.as_slice()[i].req_id == req_id
                            && self.waiters.as_slice()[i].state == WaiterState::Waiting
                            && let Some(wm) = self.waiters.get_mut(i)
                        {
                            wm.state = WaiterState::FailedStale;
                        }
                    }
                    return Err(CacheError::StalePagerGeneration);
                }
                (
                    self.alloc_frame_for_vmo(req.vmo_id, req.page_index, false)?,
                    true,
                )
            }
        };
        if freshly_allocated && let Some(fm) = self.frames.get_mut(fid) {
            fm.bytes = bytes;
        }
        if let Some(rm) = self.pager_reqs.get_mut(req_id.0) {
            rm.state = PagerReqState::Completed(fid);
        }
        // Wake every NON-CANCELLED waiter cleanly; leave cancelled waiters `Cancelled`!
        for i in 0..self.waiters.len() {
            if self.waiters.as_slice()[i].req_id == req_id
                && self.waiters.as_slice()[i].state == WaiterState::Waiting
                && let Some(wm) = self.waiters.get_mut(i)
            {
                wm.state = WaiterState::Completed(fid);
            }
        }
        Ok(fid)
    }

    /// `fos-zr6d` + `fos-4izm` + `fos-a5k7` + `fos-ivw8`: Write bytes into a VMO page via an
    /// authorized handle or shared mapping.
    /// - Refuses ANY sealed VMO (even through a pre-seal writable handle!) with `SealedImmutable`.
    /// - Uses the SINGLE canonical cache frame for `(vmo_id, page_index)` (`FOS-INV-16`).
    /// - If the frame is currently under stalled writeback, increments `dirty_gen` without altering
    ///   the in-flight frozen writeback snapshot (`fos-a5k7`).
    /// - Advances `staged_epoch` & `visible_epoch` and returns the new write epoch (`fos-ivw8`).
    pub fn write_via_handle(
        &mut self,
        handle_id: HandleId,
        page_index: u64,
        offset: usize,
        data: &[u8],
        budget: &mut AllocBudget,
    ) -> Result<u64, CacheError> {
        let h = self.handle_checked(handle_id)?;
        let v = self.vmo(h.vmo_id)?;
        if v.revoked || page_index >= v.size_pages {
            return Err(CacheError::AccessFenced);
        }
        if v.kind.is_sealed() {
            return Err(CacheError::SealedImmutable);
        }
        if matches!(v.kind, VmoKind::Physical { .. }) {
            return Err(CacheError::InvalidRange);
        }
        if !h.writable {
            return Err(CacheError::ReadOnlyHandle);
        }
        let end = offset
            .checked_add(data.len())
            .ok_or(CacheError::InvalidRange)?;
        if end > CACHE_PAGE_BYTES {
            return Err(CacheError::InvalidRange);
        }
        let existing_fid = self.find_live_frame(h.vmo_id, page_index);
        let new_dirty_gen = existing_fid.map_or(1, |f| self.frames.as_slice()[f].dirty_gen + 1);
        let new_epoch = v.staged_epoch + 1;
        let pushed_epoch = matches!(v.kind, VmoKind::PagerBacked { .. });
        if pushed_epoch {
            self.epoch_writes
                .try_push(
                    EpochWrite {
                        vmo_id: h.vmo_id,
                        epoch: new_epoch,
                        page_index,
                        target_dirty_gen: new_dirty_gen,
                        durable: false,
                    },
                    budget,
                )
                .map_err(|_| CacheError::OutOfMemory)?;
        }

        let fid = match existing_fid {
            Some(existing) => {
                // If transitioning clean -> dirty, charge zone & mount dirty quotas first!
                if !self.frames.as_slice()[existing].dirty {
                    let zpos = self.zone_pos(v.home_zone)?;
                    if self.zones.as_slice()[zpos].dirty_pages_charged
                        >= self.zones.as_slice()[zpos].dirty_quota_limit
                    {
                        if pushed_epoch {
                            let _ = self.epoch_writes.pop();
                        }
                        return Err(CacheError::DirtyQuotaExceeded);
                    }
                    let mpos = match v.kind.mount_id() {
                        Some(mid) => Some(self.mount_pos(mid)?),
                        None => None,
                    };
                    if let Some(mp) = mpos
                        && self.mounts.as_slice()[mp].dirty_pages_charged
                            >= self.mounts.as_slice()[mp].dirty_quota_limit
                    {
                        if pushed_epoch {
                            let _ = self.epoch_writes.pop();
                        }
                        return Err(CacheError::DirtyQuotaExceeded);
                    }
                    if let Some(zm) = self.zones.get_mut(zpos) {
                        zm.dirty_pages_charged += 1;
                    }
                    if let Some(mp) = mpos
                        && let Some(mm) = self.mounts.get_mut(mp)
                    {
                        mm.dirty_pages_charged += 1;
                    }
                }
                existing
            }
            None => match self.alloc_frame_for_vmo(h.vmo_id, page_index, true) {
                Ok(f) => f,
                Err(e) => {
                    if pushed_epoch {
                        let _ = self.epoch_writes.pop();
                    }
                    return Err(e);
                }
            },
        };

        if let Some(fm) = self.frames.get_mut(fid) {
            fm.bytes[offset..end].copy_from_slice(data);
            fm.dirty = true;
            fm.dirty_gen = new_dirty_gen;
            fm.access_freq = fm.access_freq.saturating_add(1);
        }
        if let Some(vm) = self.vmos.get_mut(h.vmo_id.0) {
            vm.staged_epoch = new_epoch;
            vm.visible_epoch = new_epoch;
        }
        // Mark any in-flight pager fill targeting this page superseded so if the written frame
        // is later cleaned and evicted, the delayed pre-write fill cannot resurrect old data.
        for req_idx in 0..self.pager_reqs.len() {
            let req = self.pager_reqs.as_slice()[req_idx];
            if req.state == PagerReqState::Pending
                && req.vmo_id == h.vmo_id
                && req.page_index == page_index
                && let Some(rm) = self.pager_reqs.get_mut(req_idx)
            {
                rm.superseded_by_write = true;
            }
        }
        Ok(new_epoch)
    }

    /// `fos-zr6d`: Read a page through an authorized handle or shared mapping from the SINGLE
    /// coherent page cache frame (`FOS-INV-16`), returning `(frame_id, bytes)`!
    pub fn read_via_handle(
        &mut self,
        handle_id: HandleId,
        page_index: u64,
    ) -> Result<(usize, [u8; CACHE_PAGE_BYTES]), CacheError> {
        let h = self.handle_checked(handle_id)?;
        let v = self.vmo(h.vmo_id)?;
        if v.revoked || page_index >= v.size_pages {
            return Err(CacheError::AccessFenced);
        }
        let fid = self
            .find_live_frame(h.vmo_id, page_index)
            .ok_or(CacheError::PageNotPresent)?;
        if let Some(fm) = self.frames.get_mut(fid) {
            fm.access_freq = fm.access_freq.saturating_add(1);
            return Ok((fid, fm.bytes));
        }
        Err(CacheError::InvalidFrame)
    }

    /// `fos-a5k7`: Freeze a stable writeback image of dirty page `(vmo_id, page_index)` at its
    /// current `dirty_gen` without blocking concurrent redirties!
    pub fn begin_writeback(
        &mut self,
        vmo_id: VmoId,
        page_index: u64,
        budget: &mut AllocBudget,
    ) -> Result<WritebackId, CacheError> {
        let v = self.vmo(vmo_id)?;
        if v.revoked || page_index >= v.size_pages {
            return Err(CacheError::AccessFenced);
        }
        if !matches!(v.kind, VmoKind::PagerBacked { .. }) {
            return Err(CacheError::InvalidWriteback);
        }
        let fid = self
            .find_live_frame(vmo_id, page_index)
            .ok_or(CacheError::PageNotPresent)?;
        let f = self.frames.as_slice()[fid];
        if !f.dirty {
            return Err(CacheError::InvalidWriteback);
        }
        let wb_id = WritebackId(self.writebacks.len());
        self.writebacks
            .try_push(
                WritebackOp {
                    id: wb_id,
                    vmo_id,
                    frame_id: fid,
                    page_index,
                    frozen_dirty_gen: f.dirty_gen,
                    frozen_bytes: f.bytes,
                    completed: false,
                },
                budget,
            )
            .map_err(|_| CacheError::OutOfMemory)?;
        if let Some(fm) = self.frames.get_mut(fid) {
            fm.under_writeback = true;
        }
        Ok(wb_id)
    }

    fn recompute_durable_prefix(&mut self, vmo_id: VmoId) {
        let Ok(v) = self.vmo(vmo_id) else {
            return;
        };
        let mut prefix = v.durable_epoch;
        loop {
            let next = prefix + 1;
            if next > v.visible_epoch {
                break;
            }
            let covered = self
                .epoch_writes
                .as_slice()
                .iter()
                .find(|ew| ew.vmo_id == vmo_id && ew.epoch == next)
                .is_some_and(|ew| ew.durable);
            if covered {
                prefix = next;
            } else {
                break;
            }
        }
        if let Some(vm) = self.vmos.get_mut(vmo_id.0) {
            vm.durable_epoch = prefix;
        }
    }

    /// `fos-a5k7` + `fos-ivw8` (`FOS-INV-16`, `FOS-INV-31`): Complete an in-flight writeback!
    /// - On I/O failure (`io_ok == false`): NEVER discards dirty bit; bumps `sticky_error_epoch`.
    /// - On success (`io_ok == true`): marks covered epoch writes durable, recomputes contiguous
    ///   `durable_epoch` prefix, and clears `dirty` ONLY if `frame.dirty_gen == wb.frozen_dirty_gen`!
    ///   If the page was redirtied in flight, the successor's dirty state & quota debt stay intact!
    pub fn complete_writeback(
        &mut self,
        wb_id: WritebackId,
        io_ok: bool,
    ) -> Result<WritebackOutcome, CacheError> {
        let wb = self.writeback(wb_id)?;
        if wb.completed {
            return Err(CacheError::InvalidWriteback);
        }
        if let Some(wbm) = self.writebacks.get_mut(wb_id.0) {
            wbm.completed = true;
        }
        Ok(self.finish_writeback(wb, io_ok))
    }

    /// `fos-fu4x`: The write that reclaim has staged in reserve slot `slot` for the pager.
    pub fn staged_writeback(&self, slot: usize) -> Option<&WritebackOp> {
        self.reserve_wb
            .as_slice()
            .get(slot)
            .filter(|w| !w.completed)
    }

    /// `fos-fu4x`: The pager reports what became of the write in reserve slot `slot`, and the
    /// slot is free again. As in `complete_writeback`, only a success makes the page clean.
    pub fn complete_staged_writeback(
        &mut self,
        slot: usize,
        io_ok: bool,
    ) -> Result<WritebackOutcome, CacheError> {
        let wb = *self
            .staged_writeback(slot)
            .ok_or(CacheError::InvalidWriteback)?;
        if let Some(wbm) = self.reserve_wb.get_mut(slot) {
            wbm.completed = true;
        }
        Ok(self.finish_writeback(wb, io_ok))
    }

    fn finish_writeback(&mut self, wb: WritebackOp, io_ok: bool) -> WritebackOutcome {
        let still_in_flight = self
            .writebacks
            .as_slice()
            .iter()
            .chain(self.reserve_wb.as_slice())
            .any(|w| !w.completed && w.frame_id == wb.frame_id);
        if let Some(fm) = self.frames.get_mut(wb.frame_id) {
            fm.under_writeback = still_in_flight;
        }

        if !io_ok {
            // FOS-INV-31: sticky writeback error until reported to EVERY holder; dirty bit NEVER
            // cleared on live frames! If the frame was already quarantined by truncate/revocation
            // and now has zero pins and no remaining writeback, release it so it cannot leak forever.
            if let Some(vm) = self.vmos.get_mut(wb.vmo_id.0) {
                vm.sticky_error_epoch += 1;
            }
            let f = self.frames.as_slice()[wb.frame_id];
            if f.lifecycle == FrameLifecycle::QuarantinedPinned
                && f.pin_count == 0
                && !f.under_writeback
            {
                self.release_frame_to_free(wb.frame_id);
            }
            return WritebackOutcome::IoErrorSticky;
        }

        let f = self.frames.as_slice()[wb.frame_id];
        if f.lifecycle == FrameLifecycle::QuarantinedPinned {
            if f.pin_count == 0 && !f.under_writeback {
                self.release_frame_to_free(wb.frame_id);
            }
            return WritebackOutcome::Cleaned;
        }
        if f.lifecycle != FrameLifecycle::Live
            || f.owner_vmo != Some(wb.vmo_id)
            || f.page_index != wb.page_index
        {
            return WritebackOutcome::Cleaned;
        }

        // Mark all epoch writes for `(vmo_id, page_index)` covered by `frozen_dirty_gen` as durable!
        for i in 0..self.epoch_writes.len() {
            let ew = self.epoch_writes.as_slice()[i];
            if ew.vmo_id == wb.vmo_id
                && ew.page_index == wb.page_index
                && ew.target_dirty_gen <= wb.frozen_dirty_gen
                && let Some(ewm) = self.epoch_writes.get_mut(i)
            {
                ewm.durable = true;
            }
        }
        self.recompute_durable_prefix(wb.vmo_id);
        if f.dirty_gen > wb.frozen_dirty_gen {
            // Redirtied during stalled writeback -> preserve successor's dirty state & quota debt!
            return WritebackOutcome::RedirtiedPreserved;
        }
        if f.dirty {
            if let Some(fm) = self.frames.get_mut(wb.frame_id) {
                fm.dirty = false;
            }
            if let Ok(zpos) = self.zone_pos(f.owner_zone)
                && let Some(zm) = self.zones.get_mut(zpos)
            {
                zm.dirty_pages_charged = zm.dirty_pages_charged.saturating_sub(1);
            }
            if let Ok(v) = self.vmo(wb.vmo_id)
                && let Some(mid) = v.kind.mount_id()
                && let Ok(mpos) = self.mount_pos(mid)
                && let Some(mm) = self.mounts.get_mut(mpos)
            {
                mm.dirty_pages_charged = mm.dirty_pages_charged.saturating_sub(1);
            }
        }
        WritebackOutcome::Cleaned
    }

    /// `fos-ivw8` + `fos-a5k7`: Request `fsync` up to `target_epoch` via `handle_id`.
    /// - If a sticky writeback error has not yet been reported to this handle -> reports
    ///   `Err(CacheError::StickyWritebackError)` (consuming the error for THIS handle only so
    ///   other holders STILL observe it!).
    /// - If `vmo.durable_epoch < target_epoch` -> returns `Err(CacheError::PrefixNotYetDurable)`!
    pub fn sync_via_handle(
        &mut self,
        handle_id: HandleId,
        target_epoch: u64,
    ) -> Result<u64, CacheError> {
        let h = self.handle_checked(handle_id)?;
        let v = self.vmo(h.vmo_id)?;
        if v.revoked {
            return Err(CacheError::AccessFenced);
        }
        if h.reported_error_epoch < v.sticky_error_epoch {
            if let Some(hm) = self.handles.get_mut(handle_id.0) {
                hm.reported_error_epoch = v.sticky_error_epoch;
            }
            return Err(CacheError::StickyWritebackError);
        }
        if v.durable_epoch < target_epoch {
            return Err(CacheError::PrefixNotYetDurable);
        }
        Ok(v.durable_epoch)
    }

    /// `fos-ejlt`: Pin a live cache frame (e.g. active DMA or pager loan) preventing reuse!
    pub fn pin_frame(&mut self, vmo_id: VmoId, page_index: u64) -> Result<usize, CacheError> {
        let v = self.vmo(vmo_id)?;
        if v.revoked || page_index >= v.size_pages {
            return Err(CacheError::AccessFenced);
        }
        let fid = self
            .find_live_frame(vmo_id, page_index)
            .ok_or(CacheError::PageNotPresent)?;
        if let Some(fm) = self.frames.get_mut(fid) {
            fm.pin_count = fm.pin_count.saturating_add(1);
        }
        Ok(fid)
    }

    /// `fos-ejlt`: Release a frame pin. If the frame was quarantined by truncate/revocation and now
    /// has zero pins and no active writeback, scrubs (if `no_dump`) and returns it to `free_frames`!
    pub fn unpin_frame(&mut self, frame_id: usize) -> Result<bool, CacheError> {
        let f = self.frame(frame_id)?;
        if f.pin_count == 0 {
            return Err(CacheError::InvalidFrame);
        }
        let new_pins = f.pin_count - 1;
        if let Some(fm) = self.frames.get_mut(frame_id) {
            fm.pin_count = new_pins;
        }
        if f.lifecycle == FrameLifecycle::QuarantinedPinned && new_pins == 0 && !f.under_writeback {
            self.release_frame_to_free(frame_id);
            return Ok(true);
        }
        Ok(false)
    }

    /// `fos-ejlt` + `fos-4izm`: Truncate a VMO to `new_size_pages`.
    /// - Refuses ANY sealed VMO or alias with `SealedImmutable`!
    /// - Fences all pages `>= new_size_pages`; pinned frames enter `QuarantinedPinned` and CANNOT
    ///   be reused until all pins retire!
    pub fn truncate_via_handle(
        &mut self,
        handle_id: HandleId,
        new_size_pages: u64,
    ) -> Result<usize, CacheError> {
        let h = self.handle_checked(handle_id)?;
        let v = self.vmo(h.vmo_id)?;
        if v.revoked {
            return Err(CacheError::AccessFenced);
        }
        if v.kind.is_sealed() {
            return Err(CacheError::SealedImmutable);
        }
        if matches!(v.kind, VmoKind::Physical { .. }) {
            return Err(CacheError::InvalidRange);
        }
        if !h.writable {
            return Err(CacheError::ReadOnlyHandle);
        }
        if let Some(vm) = self.vmos.get_mut(h.vmo_id.0) {
            vm.size_pages = new_size_pages;
        }
        // Invalidate any pending pager fills targeting truncated pages so a later extend
        // cannot resurrect pre-truncate backing bytes via an in-flight fill reply.
        for req_idx in 0..self.pager_reqs.len() {
            let req = self.pager_reqs.as_slice()[req_idx];
            if req.state == PagerReqState::Pending
                && req.vmo_id == h.vmo_id
                && req.page_index >= new_size_pages
            {
                if let Some(rm) = self.pager_reqs.get_mut(req_idx) {
                    rm.state = PagerReqState::RejectedStale;
                }
                let rid = PagerReqId(req_idx);
                for wi in 0..self.waiters.len() {
                    if self.waiters.as_slice()[wi].req_id == rid
                        && self.waiters.as_slice()[wi].state == WaiterState::Waiting
                        && let Some(wm) = self.waiters.get_mut(wi)
                    {
                        wm.state = WaiterState::FailedStale;
                    }
                }
            }
        }
        let mut quarantined = 0usize;
        for fid in 0..self.total_frames {
            let f = self.frames.as_slice()[fid];
            if f.lifecycle == FrameLifecycle::Live
                && f.owner_vmo == Some(h.vmo_id)
                && f.page_index >= new_size_pages
            {
                if f.pin_count > 0 || f.under_writeback {
                    if let Some(fm) = self.frames.get_mut(fid) {
                        fm.fenced = true;
                        fm.lifecycle = FrameLifecycle::QuarantinedPinned;
                    }
                    self.s3_remove(fid);
                    quarantined += 1;
                } else {
                    self.release_frame_to_free(fid);
                }
            }
        }
        // Discard writeback obligations for pages removed by truncation so `sync_via_handle`
        // cannot deadlock forever waiting on discarded dirty pages (`FOS-INV-16`).
        let mut cleared_truncated_epochs = false;
        for i in 0..self.epoch_writes.len() {
            let ew = self.epoch_writes.as_slice()[i];
            if ew.vmo_id == h.vmo_id && ew.page_index >= new_size_pages && !ew.durable {
                if let Some(ewm) = self.epoch_writes.get_mut(i) {
                    ewm.durable = true;
                }
                cleared_truncated_epochs = true;
            }
        }
        if cleared_truncated_epochs {
            self.recompute_durable_prefix(h.vmo_id);
        }
        Ok(quarantined)
    }

    /// `fos-ejlt` + `fos-unu8`: Revoke a VMO completely — fences all accesses immediately,
    /// quarantining any pinned frames until their pins retire and scrubbing/freeing unpinned frames!
    pub fn revoke_vmo(&mut self, vmo_id: VmoId) -> Result<usize, CacheError> {
        let v = self.vmo(vmo_id)?;
        if v.revoked {
            return Ok(0);
        }
        if let Some(vm) = self.vmos.get_mut(vmo_id.0) {
            vm.revoked = true;
        }
        let mut quarantined = 0usize;
        for fid in 0..self.total_frames {
            let f = self.frames.as_slice()[fid];
            if f.lifecycle == FrameLifecycle::Live && f.owner_vmo == Some(vmo_id) {
                if f.pin_count > 0 || f.under_writeback {
                    if let Some(fm) = self.frames.get_mut(fid) {
                        fm.fenced = true;
                        fm.lifecycle = FrameLifecycle::QuarantinedPinned;
                    }
                    self.s3_remove(fid);
                    quarantined += 1;
                } else {
                    self.release_frame_to_free(fid);
                }
            }
        }
        Ok(quarantined)
    }

    fn is_frame_reclaimable(&self, f: &CacheFrame) -> bool {
        if f.lifecycle != FrameLifecycle::Live || f.pin_count > 0 || f.under_writeback {
            return false;
        }
        let Some(vid) = f.owner_vmo else {
            return false;
        };
        let Ok(v) = self.vmo(vid) else {
            return false;
        };
        match v.kind {
            // `SealedAnonymous`, `Anonymous`, and `Physical` are NEVER evicted under G1 memory pressure!
            VmoKind::SealedAnonymous | VmoKind::Anonymous | VmoKind::Physical { .. } => false,
            VmoKind::SealedDepot { source_pinned, .. } => source_pinned && !f.dirty,
            VmoKind::SealedFileSnapshot { durable_backed, .. } => durable_backed && !f.dirty,
            VmoKind::PagerBacked { .. } => true,
        }
    }

    /// `fos-fu4x` (`§9.10`, `FOS-INV-31`): Zero-allocation dirty-RAM saturation reclaim!
    /// Uses ONLY preallocated `reserve_wb` slots, preallocated S3-FIFO queues, and preallocated
    /// `free_frames` — guaranteed `0` heap bytes allocated even when `zero_budget` has `0` bytes
    /// remaining! NEVER evicts `SealedAnonymous` frames!
    /// A dirty page is only staged here. The pager writes `staged_writeback`, reports the result
    /// with `complete_staged_writeback`, and the next call reclaims the pages that are now clean.
    pub fn reclaim_under_pressure_zero_alloc(
        &mut self,
        target_free_frames: usize,
        zero_budget: &mut AllocBudget,
    ) -> Result<ReclaimReport, CacheError> {
        let before_allocs = zero_budget.allocations;
        let mut reclaimed = 0usize;
        let mut reserve_used = 0usize;

        // Pass 1: S3-FIFO clean eviction — scan Small queue first (promoting hot pages with
        // `access_freq >= 2` to Main), then Main queue, then fallback scan of remaining clean frames!
        let mut idx = 0usize;
        while idx < self.s3_small.len() && self.free_frames.len() < target_free_frames {
            let fid = self.s3_small.as_slice()[idx];
            let f = self.frames.as_slice()[fid];
            if self.is_frame_reclaimable(&f) && !f.dirty {
                if f.access_freq >= 2 {
                    remove_at(&mut self.s3_small, idx);
                    let mut noop = AllocBudget::fail_on(1);
                    if self.s3_main.len() < self.total_frames {
                        self.s3_main
                            .try_push(fid, &mut noop)
                            .expect("s3_main is preallocated to total_frames");
                    }
                    if let Some(fm) = self.frames.get_mut(fid) {
                        fm.access_freq = 0;
                        fm.s3_queue = S3Queue::Main;
                    }
                    continue;
                }
                if let Some(vid) = f.owner_vmo {
                    self.s3_record_ghost_preallocated(vid, f.page_index);
                }
                self.release_frame_to_free(fid);
                reclaimed += 1;
                continue;
            }
            idx += 1;
        }
        let mut midx = 0usize;
        while midx < self.s3_main.len() && self.free_frames.len() < target_free_frames {
            let fid = self.s3_main.as_slice()[midx];
            let f = self.frames.as_slice()[fid];
            if self.is_frame_reclaimable(&f) && !f.dirty {
                if let Some(vid) = f.owner_vmo {
                    self.s3_record_ghost_preallocated(vid, f.page_index);
                }
                self.release_frame_to_free(fid);
                reclaimed += 1;
                continue;
            }
            midx += 1;
        }
        for fid in 0..self.total_frames {
            if self.free_frames.len() >= target_free_frames {
                break;
            }
            let f = self.frames.as_slice()[fid];
            if self.is_frame_reclaimable(&f) && !f.dirty {
                if let Some(vid) = f.owner_vmo {
                    self.s3_record_ghost_preallocated(vid, f.page_index);
                }
                self.release_frame_to_free(fid);
                reclaimed += 1;
            }
        }

        // Pass 2: stage dirty `PagerBacked` frames in the preallocated slots. They stay dirty, and
        // their epochs are not durable, until `complete_staged_writeback` reports a success.
        let mut in_flight = self
            .reserve_wb
            .as_slice()
            .iter()
            .filter(|w| !w.completed)
            .count();
        for fid in 0..self.total_frames {
            if self.free_frames.len() + in_flight >= target_free_frames {
                break;
            }
            let f = self.frames.as_slice()[fid];
            if !self.is_frame_reclaimable(&f) || !f.dirty {
                continue;
            }
            let Some(slot) = self.reserve_wb.as_slice().iter().position(|w| w.completed) else {
                break;
            };
            let Some(vid) = f.owner_vmo else {
                continue;
            };
            if let Some(wbm) = self.reserve_wb.get_mut(slot) {
                *wbm = WritebackOp {
                    id: WritebackId(slot),
                    vmo_id: vid,
                    frame_id: fid,
                    page_index: f.page_index,
                    frozen_dirty_gen: f.dirty_gen,
                    frozen_bytes: f.bytes,
                    completed: false,
                };
            }
            if let Some(fm) = self.frames.get_mut(fid) {
                fm.under_writeback = true;
            }
            reserve_used += 1;
            in_flight += 1;
        }

        let sealed_anon_preserved = self
            .frames
            .as_slice()
            .iter()
            .filter(|f| {
                f.lifecycle == FrameLifecycle::Live
                    && f.owner_vmo
                        .and_then(|vid| self.vmo(vid).ok())
                        .is_some_and(|v| v.kind == VmoKind::SealedAnonymous)
            })
            .count();

        let heap_alloc_bytes = zero_budget.allocations.saturating_sub(before_allocs);
        if heap_alloc_bytes != 0 {
            return Err(CacheError::InvariantViolation(
                "reclaim path allocated heap memory under zero-allocation constraint (§9.10)",
            ));
        }
        if reclaimed == 0 && reserve_used == 0 && self.free_frames.len() < target_free_frames {
            return Err(if in_flight > 0 {
                CacheError::ReserveExhausted
            } else {
                CacheError::NoEvictableFrames
            });
        }
        Ok(ReclaimReport {
            frames_reclaimed: reclaimed,
            reserve_slots_used: reserve_used,
            sealed_anon_preserved,
            heap_alloc_bytes,
        })
    }

    /// Independent `FOS-INV-16` & `FOS-INV-31` oracle:
    /// - Exact frame conservation (`free + live + quarantined == total_frames`, no duplicate free entries).
    /// - Zero cache locks ever held across pager IPC (`fos-5njt`).
    /// - `staged_epoch >= visible_epoch >= durable_epoch` on every VMO (`FOS-INV-16`).
    /// - Unique canonical live frame per `(vmo_id, page_index)` (`FOS-INV-16`).
    /// - Exact per-zone `frames_charged` & `dirty_pages_charged`, and exact per-mount dirty counts!
    /// - Zero `QuarantinedPinned` frames in `free_frames` (`fos-ejlt`).
    pub fn verify_invariants(&self) -> Result<(), CacheError> {
        if self.cache_lock_depth != 0 || self.max_lock_depth_across_ipc != 0 {
            return Err(CacheError::InvariantViolation(
                "cache lock held across pager IPC (fos-5njt)",
            ));
        }

        let mut live_cnt = 0usize;
        let mut quar_cnt = 0usize;
        let mut free_state_cnt = 0usize;
        for f in self.frames.as_slice() {
            let in_flight = self
                .writebacks
                .as_slice()
                .iter()
                .chain(self.reserve_wb.as_slice())
                .any(|w| !w.completed && w.frame_id == f.frame_id);
            if f.under_writeback != in_flight {
                return Err(CacheError::InvariantViolation(
                    "a frame and its writes in flight disagree (fos-fu4x)",
                ));
            }
            match f.lifecycle {
                FrameLifecycle::Free => free_state_cnt += 1,
                FrameLifecycle::Live => live_cnt += 1,
                FrameLifecycle::QuarantinedPinned => {
                    quar_cnt += 1;
                    if !f.fenced {
                        return Err(CacheError::InvariantViolation(
                            "quarantined pinned frame was not fenced (fos-ejlt)",
                        ));
                    }
                    if self.free_frames.as_slice().contains(&f.frame_id) {
                        return Err(CacheError::InvariantViolation(
                            "quarantined pinned frame appeared in free list (fos-ejlt)",
                        ));
                    }
                }
            }
        }
        if free_state_cnt != self.free_frames.len()
            || free_state_cnt + live_cnt + quar_cnt != self.total_frames
        {
            return Err(CacheError::InvariantViolation(
                "frame pool conservation violated",
            ));
        }

        // Verify unique canonical live frame per `(vmo_id, page_index)` (`FOS-INV-16`)!
        let fs = self.frames.as_slice();
        for (i, a) in fs.iter().enumerate() {
            if a.lifecycle != FrameLifecycle::Live {
                continue;
            }
            for b in &fs[(i + 1)..] {
                if b.lifecycle == FrameLifecycle::Live
                    && a.owner_vmo == b.owner_vmo
                    && a.page_index == b.page_index
                {
                    return Err(CacheError::InvariantViolation(
                        "duplicate live cache frame for same (vmo_id, page_index) (FOS-INV-16)",
                    ));
                }
            }
        }

        // Verify monotonic epochs `staged >= visible >= durable` on every VMO (`FOS-INV-16`)!
        for v in self.vmos.as_slice() {
            if v.staged_epoch < v.visible_epoch || v.visible_epoch < v.durable_epoch {
                return Err(CacheError::InvariantViolation(
                    "staged >= visible >= durable violated (FOS-INV-16)",
                ));
            }
        }

        // Reconcile per-zone frame & dirty charges!
        for z in self.zones.as_slice() {
            let actual_frames = fs
                .iter()
                .filter(|f| f.lifecycle != FrameLifecycle::Free && f.owner_zone == z.zone_id)
                .count() as u64;
            let actual_dirty = fs
                .iter()
                .filter(|f| {
                    f.lifecycle != FrameLifecycle::Free && f.owner_zone == z.zone_id && f.dirty
                })
                .count() as u64;
            if actual_frames != z.frames_charged
                || actual_dirty != z.dirty_pages_charged
                || actual_frames > z.memory_limit_frames
                || actual_dirty > z.dirty_quota_limit
            {
                return Err(CacheError::InvariantViolation(
                    "zone frame or dirty quota charge diverged (FOS-INV-31)",
                ));
            }
        }

        // Reconcile per-mount dirty counts!
        for m in self.mounts.as_slice() {
            let actual_m_dirty = fs
                .iter()
                .filter(|f| {
                    f.lifecycle != FrameLifecycle::Free
                        && f.dirty
                        && f.owner_vmo
                            .and_then(|vid| self.vmo(vid).ok())
                            .and_then(|v| v.kind.mount_id())
                            == Some(m.mount_id)
                })
                .count() as u64;
            if actual_m_dirty != m.dirty_pages_charged || actual_m_dirty > m.dirty_quota_limit {
                return Err(CacheError::InvariantViolation(
                    "mount dirty quota charge diverged (FOS-INV-31)",
                ));
            }
        }
        Ok(())
    }
}
