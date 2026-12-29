//! `NUC.08 G1` (`fos-9qmnm`: `fos-3f4p`, `fos-ks0q`, `fos-hfgw`, `fos-71r7`, `fos-r83j`,
//! `fos-mw0o`, `fos-ekdc`):
//! Completion rings with split protection-granule pages, kernel-authoritative shadow
//! sequencing, single-copy SQE admission, atomic wraparound `LINK` chain CQE reservation,
//! synchronous `RING_FULL` refusal (never emitted as a CQE), pre-consumption cancellation
//! fencing, registered-buffer & multishot credit generation fencing, explicit polling
//! bindings & `DEC-53` shared-ring upgrade validation, and `FOS-INV-28` exactly-once
//! terminal completion oracles (`§10.3`, `§A.5`, `§9.11`, `§10.9`).
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use crate::channel::{SharedRingMode, SharedRingUpgradeRequest};
use crate::cx::LabelSet;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;
use fos_nucleus_object::{RegionId, Rights};

pub const CQE_FLAG_MORE: u32 = 1 << 0;
pub const SQE_FLAG_LINK: u32 = 1 << 0;
pub const SQE_FLAG_DRAIN: u32 = 1 << 1;
pub const SQE_FLAG_EXPLICIT_CX: u32 = 1 << 2;

/// Cache-line isolated index word (`§A.5`: `sq_tail` and `cq_head` sit on distinct cache lines).
#[repr(C, align(64))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CacheLineIndex {
    pub value: u32,
    _pad: [u8; 60],
}

impl Default for CacheLineIndex {
    fn default() -> Self {
        Self {
            value: 0,
            _pad: [0u8; 60],
        }
    }
}

/// User-writable index page (`§A.5`). Untrusted proposals only; kernel shadows govern truth!
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UserIndexPage {
    pub sq_tail: CacheLineIndex,
    pub cq_head: CacheLineIndex,
}

const _: () = {
    assert!(core::mem::size_of::<CacheLineIndex>() == 64);
    assert!(core::mem::offset_of!(UserIndexPage, cq_head) >= 64);
};

/// Kernel-authoritative read-only header page (`§A.5`). Never user-writable!
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelHeaderPage {
    pub sq_head: u32,
    pub cq_tail: u32,
    pub sq_capacity: u32,
    pub cq_capacity: u32,
    pub need_enter: bool,
    pub ring_generation: u64,
    pub close_generation: u64,
    pub owner_as_gen: u64,
    pub owner_domain: u64,
}

/// Physical page layout verifying granule-level separation of user-writable vs kernel-RO pages (`fos-3f4p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingPageLayout {
    pub page_size: u32,
    pub kernel_header_pfn: u64,
    pub cqe_ring_pfn: u64,
    pub user_index_pfn: u64,
    pub sqe_ring_pfn: u64,
}

impl RingPageLayout {
    pub fn validate(&self) -> Result<(), RingError> {
        if !crate::SUPPORTED_PAGE_SIZES.contains(&self.page_size) {
            return Err(RingError::InvalidPageSize);
        }
        let ro = [self.kernel_header_pfn, self.cqe_ring_pfn];
        let rw = [self.user_index_pfn, self.sqe_ring_pfn];
        for r in ro {
            for w in rw {
                if r == w {
                    return Err(RingError::WritableAliasToAuthoritativePage);
                }
            }
        }
        if self.kernel_header_pfn == self.cqe_ring_pfn || self.user_index_pfn == self.sqe_ring_pfn {
            return Err(RingError::OverlappingRingPages);
        }
        Ok(())
    }

    pub const fn overlaps_authoritative(&self, pfn: u64) -> bool {
        pfn == self.kernel_header_pfn || pfn == self.cqe_ring_pfn
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RingError {
    OutOfMemory,
    InvalidCapacity,
    InvalidPageSize,
    OverlappingRingPages,
    WritableAliasToAuthoritativePage,
    RingNonTransferable,
    AddressSpaceIncarnationMismatch,
    CorruptProposedCqHead,
    CorruptProposedSqTail,
    RingFull,
    FutureSequenceRejected,
    StaleRingGeneration,
    StaleOperation,
    AlreadyCompleted,
    NoCreditsRemaining,
    CqeProgressBackpressure,
    InvalidCredits,
    InvalidBufferSlot,
    StaleBufferGeneration,
    BufferInUseByReader,
    PollingRequiresPrivatePages,
    PollingBindingRevoked,
    RevokedDelegationSlot,
    RightsExceedBinding,
    LabelFlowDenied,
    ManifestPeerDenied,
    UpgradeParameterMismatch,
    ExplicitMultiLevelNotAdmitted,
    RingClosed,
    InvariantViolation(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct OpId(pub usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegatedSlotRef {
    pub channel_gen: u64,
    pub slot_index: usize,
    pub slot_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SqeOp {
    Nop,
    TimerOneShot {
        deadline_ns: u64,
    },
    TimerMultishot {
        interval_ns: u64,
        initial_credits: u32,
    },
    WaitTimed {
        key: u64,
        deadline_ns: u64,
    },
    ReadRegisteredBuf {
        buf_slot: usize,
        buf_gen: u64,
    },
    ChannelSend {
        required_rights: Rights,
    },
    CancelBySeq {
        target_ring_gen: u64,
        target_seq: u32,
    },
    AddCredits {
        target_op_id: OpId,
        target_op_gen: u64,
        delta: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Sqe {
    pub user_data: u64,
    pub flags: u32,
    pub op: SqeOp,
    pub explicit_cx: Option<DelegatedSlotRef>,
}

impl Sqe {
    pub const fn nop(user_data: u64, flags: u32) -> Self {
        Self {
            user_data,
            flags,
            op: SqeOp::Nop,
            explicit_cx: None,
        }
    }
}

/// Terminal or progress completion status (`RING_FULL` is intentionally NOT representable as a CQE!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CqeStatus {
    Ok,
    Cancelled,
    TimedOut,
    FaultDenied,
    InvalidOperand,
}

/// Typed per-entry rejection or cascade reason (`RING_FULL` is intentionally NOT representable as a CQE!).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CqeError {
    RevokedDelegationSlot,
    RightsExceedBinding,
    LabelFlowDenied,
    InvalidBufferSlot,
    StaleBufferGeneration,
    BufferInUseByReader,
    InvalidCredits,
    StaleOperation,
    InvalidCancelTarget,
    IncompleteLinkChain,
    LinkedExit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cqe {
    pub user_data: u64,
    pub op_id: Option<OpId>,
    pub sq_seq: u32,
    pub status: CqeStatus,
    pub error: Option<CqeError>,
    pub flags: u32,
    pub value: u64,
    pub progress_seq: u32,
    pub completed_on_cpu: u32,
}

impl Cqe {
    pub const fn is_progress(&self) -> bool {
        (self.flags & CQE_FLAG_MORE) != 0
    }

    pub const fn is_terminal(&self) -> bool {
        !self.is_progress()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EnterOutcome {
    pub admitted: usize,
    pub pre_cancelled: usize,
    pub stopped_by_ring_full: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegatedCxSlot {
    pub channel_gen: u64,
    pub slot_gen: u64,
    pub region: RegionId,
    pub rights: Rights,
    pub label: LabelSet,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PollingBinding {
    pub binding_gen: u64,
    pub activation_gen: u64,
    pub region: RegionId,
    pub max_rights: Rights,
    pub label_floor: LabelSet,
    pub private_pages_only: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegBufState {
    Free,
    InFlight(OpId),
    DeliveredToReader,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegBufSlot {
    pub generation: u64,
    pub pfn: u64,
    pub len: u32,
    pub state: RegBufState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OpLifecycle {
    WaitingLink,
    Active,
}

#[derive(Clone, Copy, Debug)]
struct OpRecord {
    id: OpId,
    generation: u64,
    sq_seq: u32,
    user_data: u64,
    op: SqeOp,
    effective_region: RegionId,
    explicit_cx: Option<(usize, u64, u64)>,
    is_multishot: bool,
    credits_granted: u32,
    credits_remaining: u32,
    progress_emitted: u32,
    pre_cancelled: bool,
    dispatched: bool,
    admission_error: Option<(CqeStatus, CqeError)>,
    linked_next: Option<(usize, OpId)>,
    lifecycle: OpLifecycle,
}

#[derive(Clone, Copy, Debug)]
struct RetiredOpMeta {
    id: OpId,
    generation: u64,
    effective_region: RegionId,
    credits_remaining: u32,
    dispatched: bool,
}

#[derive(Clone, Copy, Debug)]
struct OpSlot {
    /// Monotonically increasing slot generation (starts at 1, increments on every retirement,
    /// and never resets on slot reuse).
    generation: u64,
    live: Option<OpRecord>,
    last_retired: Option<RetiredOpMeta>,
}

#[derive(Clone, Copy, Debug)]
struct ChainSlotPlan {
    slot_idx: usize,
    op_id: OpId,
    seq: u32,
    sqe: Sqe,
    effective_region: RegionId,
    was_pre_cancelled: bool,
    admission_error: Option<(CqeStatus, CqeError)>,
}

/// Pure modular distance on `u32` ring indices (Kani/wraparound verified: handles `u32::MAX` wrap!).
pub const fn ring_distance(tail: u32, head: u32) -> u32 {
    tail.wrapping_sub(head)
}

/// Map a modular `u32` sequence number into a power-of-two ring slot index.
pub const fn ring_slot(seq: u32, capacity: u32) -> usize {
    (seq & (capacity - 1)) as usize
}

/// `NUC.08 G1` Kernel Completion Ring runtime (`§10.3`, `§A.5`, `FOS-INV-28`).
///
/// Uses fixed-capacity preallocated storage (`sq_capacity` / `cq_capacity`) so submission and
/// completion run in constant memory with zero heap allocations after `try_new`.
pub struct CompletionRing {
    layout: RingPageLayout,
    header: KernelHeaderPage,
    /// Untrusted user-writable index page (proposals only!).
    pub user_index: UserIndexPage,
    /// User-writable SQE backing array (power-of-two length).
    sq_slots: FallibleVec<Sqe>,
    /// Kernel-authoritative read-only CQE backing array (power-of-two length).
    cq_slots: FallibleVec<Cqe>,
    /// Kernel shadow of `cq_head` (NEVER directly overwritten by user!).
    kernel_cq_head: u32,
    /// Reserved terminal CQE slots (1 per admitted non-terminal op).
    reserved_terminal_cqes: usize,
    /// Fixed-capacity (`cq_capacity`) active-operation slot table with monotonic per-slot generations.
    op_slots: FallibleVec<OpSlot>,
    /// Rotating cursor for `O(1)` amortized free-slot allocation in `op_slots`.
    alloc_cursor: usize,
    /// Monotonically increasing operation identifier assigned per consumed SQE.
    next_op_id: usize,
    /// Preallocated per-SQ-position pre-consumption cancellation cells (`sq_capacity`, `§10.3`).
    pre_cancel_cells: FallibleVec<Option<u32>>,
    /// Preallocated private SQE snapshot buffer (`sq_capacity`) for zero-alloc single-copy TOCTOU capture.
    sq_snapshot: FallibleVec<(u32, Sqe)>,
    /// Preallocated per-chain admission planning buffer (`sq_capacity`).
    chain_scratch: FallibleVec<ChainSlotPlan>,
    /// Preallocated per-chain duplicate-buffer tracker (`sq_capacity`).
    chain_buf_scratch: FallibleVec<usize>,
    /// Registered buffer slots (`fos-71r7`).
    reg_bufs: FallibleVec<RegBufSlot>,
    /// Pre-delegated `Cx` slots referenced by `SQE_FLAG_EXPLICIT_CX` (`fos-r83j`).
    delegated_slots: FallibleVec<DelegatedCxSlot>,
    /// Explicit kernel-installed polling binding (`fos-r83j`).
    polling_binding: Option<PollingBinding>,
    /// DEC-53 shared-ring upgrade handshake state (`fos-r83j`).
    shared_upgrade_a: Option<SharedRingUpgradeRequest>,
    shared_upgrade_installed: bool,
    /// Constant-memory completion and admission counters for `FOS-INV-28` conservation.
    total_sq_consumed: u64,
    total_ops_admitted: u64,
    total_cqes_emitted: u64,
    total_terminal_cqes: u64,
    total_progress_cqes: u64,
    now_ns: u64,
    closed: bool,
}

impl CompletionRing {
    #[allow(clippy::too_many_arguments)]
    pub fn try_new(
        layout: RingPageLayout,
        sq_capacity: u32,
        cq_capacity: u32,
        ring_generation: u64,
        owner_as_gen: u64,
        owner_domain: u64,
        initial_index_base: u32,
        budget: &mut AllocBudget,
    ) -> Result<Self, RingError> {
        layout.validate()?;
        if sq_capacity < 2
            || !sq_capacity.is_power_of_two()
            || cq_capacity < 2
            || !cq_capacity.is_power_of_two()
        {
            return Err(RingError::InvalidCapacity);
        }
        let sq_cap = sq_capacity as usize;
        let cq_cap = cq_capacity as usize;

        let mut sq_slots =
            FallibleVec::try_with_capacity(sq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_cap {
            sq_slots
                .try_push(Sqe::nop(0, 0), budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut cq_slots =
            FallibleVec::try_with_capacity(cq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        let zero_cqe = Cqe {
            user_data: 0,
            op_id: None,
            sq_seq: 0,
            status: CqeStatus::Ok,
            error: None,
            flags: 0,
            value: 0,
            progress_seq: 0,
            completed_on_cpu: 0,
        };
        for _ in 0..cq_cap {
            cq_slots
                .try_push(zero_cqe, budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut op_slots =
            FallibleVec::try_with_capacity(cq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..cq_cap {
            op_slots
                .try_push(
                    OpSlot {
                        generation: 1,
                        live: None,
                        last_retired: None,
                    },
                    budget,
                )
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut pre_cancel_cells =
            FallibleVec::try_with_capacity(sq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_cap {
            pre_cancel_cells
                .try_push(None, budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut sq_snapshot =
            FallibleVec::try_with_capacity(sq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_cap {
            sq_snapshot
                .try_push((0, Sqe::nop(0, 0)), budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let default_plan = ChainSlotPlan {
            slot_idx: 0,
            op_id: OpId(0),
            seq: 0,
            sqe: Sqe::nop(0, 0),
            effective_region: 0,
            was_pre_cancelled: false,
            admission_error: None,
        };
        let mut chain_scratch =
            FallibleVec::try_with_capacity(sq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_cap {
            chain_scratch
                .try_push(default_plan, budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut chain_buf_scratch =
            FallibleVec::try_with_capacity(sq_cap, budget).map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_cap {
            chain_buf_scratch
                .try_push(0, budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }

        let mut user_index = UserIndexPage::default();
        user_index.sq_tail.value = initial_index_base;
        user_index.cq_head.value = initial_index_base;

        Ok(Self {
            layout,
            header: KernelHeaderPage {
                sq_head: initial_index_base,
                cq_tail: initial_index_base,
                sq_capacity,
                cq_capacity,
                need_enter: false,
                ring_generation,
                close_generation: 0,
                owner_as_gen,
                owner_domain,
            },
            user_index,
            sq_slots,
            cq_slots,
            kernel_cq_head: initial_index_base,
            reserved_terminal_cqes: 0,
            op_slots,
            alloc_cursor: 0,
            next_op_id: 0,
            pre_cancel_cells,
            sq_snapshot,
            chain_scratch,
            chain_buf_scratch,
            reg_bufs: FallibleVec::new(),
            delegated_slots: FallibleVec::new(),
            polling_binding: None,
            shared_upgrade_a: None,
            shared_upgrade_installed: false,
            total_sq_consumed: 0,
            total_ops_admitted: 0,
            total_cqes_emitted: 0,
            total_terminal_cqes: 0,
            total_progress_cqes: 0,
            now_ns: 0,
            closed: false,
        })
    }

    pub fn header(&self) -> KernelHeaderPage {
        self.header
    }

    pub fn layout(&self) -> RingPageLayout {
        self.layout
    }

    pub fn kernel_cq_head(&self) -> u32 {
        self.kernel_cq_head
    }

    pub fn unread_cqes(&self) -> usize {
        ring_distance(self.header.cq_tail, self.kernel_cq_head) as usize
    }

    pub fn reserved_terminal_cqes(&self) -> usize {
        self.reserved_terminal_cqes
    }

    pub fn free_cqe_slots(&self) -> usize {
        (self.header.cq_capacity as usize)
            .saturating_sub(self.unread_cqes())
            .saturating_sub(self.reserved_terminal_cqes)
    }

    pub fn total_ops_admitted(&self) -> u64 {
        self.total_ops_admitted
    }

    pub fn total_cqes_emitted(&self) -> u64 {
        self.total_cqes_emitted
    }

    pub fn total_terminal_cqes(&self) -> u64 {
        self.total_terminal_cqes
    }

    pub fn total_progress_cqes(&self) -> u64 {
        self.total_progress_cqes
    }

    pub fn op_table_capacity(&self) -> usize {
        self.op_slots.capacity()
    }

    /// Total heap bytes reserved by this ring's internal storage (constant across submissions and
    /// completions once buffers/delegations are registered).
    pub fn allocated_bytes(&self) -> usize {
        use core::mem::size_of;
        self.sq_slots.capacity() * size_of::<Sqe>()
            + self.cq_slots.capacity() * size_of::<Cqe>()
            + self.op_slots.capacity() * size_of::<OpSlot>()
            + self.pre_cancel_cells.capacity() * size_of::<Option<u32>>()
            + self.sq_snapshot.capacity() * size_of::<(u32, Sqe)>()
            + self.chain_scratch.capacity() * size_of::<ChainSlotPlan>()
            + self.chain_buf_scratch.capacity() * size_of::<usize>()
            + self.reg_bufs.capacity() * size_of::<RegBufSlot>()
            + self.delegated_slots.capacity() * size_of::<DelegatedCxSlot>()
    }

    fn find_live_op_slot(&self, op_id: OpId) -> Option<usize> {
        let mask = (self.header.cq_capacity - 1) as usize;
        let fast = op_id.0 & mask;
        if let Some(slot) = self.op_slots.as_slice().get(fast)
            && slot.live.as_ref().is_some_and(|op| op.id == op_id)
        {
            return Some(fast);
        }
        self.op_slots
            .as_slice()
            .iter()
            .position(|slot| slot.live.as_ref().is_some_and(|op| op.id == op_id))
    }

    fn find_retired_op_meta(&self, op_id: OpId) -> Option<RetiredOpMeta> {
        let mask = (self.header.cq_capacity - 1) as usize;
        let fast = op_id.0 & mask;
        if let Some(slot) = self.op_slots.as_slice().get(fast)
            && let Some(meta) = slot.last_retired
            && meta.id == op_id
        {
            return Some(meta);
        }
        self.op_slots
            .as_slice()
            .iter()
            .find_map(|slot| slot.last_retired.filter(|m| m.id == op_id))
    }

    pub fn op_dispatched(&self, op_id: OpId) -> Result<bool, RingError> {
        if let Some(idx) = self.find_live_op_slot(op_id)
            && let Some(rec) = self.op_slots.as_slice()[idx].live.as_ref()
        {
            return Ok(rec.dispatched);
        }
        if let Some(meta) = self.find_retired_op_meta(op_id) {
            return Ok(meta.dispatched);
        }
        Err(RingError::StaleOperation)
    }

    pub fn op_generation(&self, op_id: OpId) -> Result<u64, RingError> {
        if let Some(idx) = self.find_live_op_slot(op_id)
            && let Some(rec) = self.op_slots.as_slice()[idx].live.as_ref()
        {
            return Ok(rec.generation);
        }
        if let Some(meta) = self.find_retired_op_meta(op_id) {
            return Ok(meta.generation);
        }
        Err(RingError::StaleOperation)
    }

    pub fn op_credits_remaining(&self, op_id: OpId) -> Result<u32, RingError> {
        if let Some(idx) = self.find_live_op_slot(op_id)
            && let Some(rec) = self.op_slots.as_slice()[idx].live.as_ref()
        {
            return Ok(rec.credits_remaining);
        }
        if let Some(meta) = self.find_retired_op_meta(op_id) {
            return Ok(meta.credits_remaining);
        }
        Err(RingError::StaleOperation)
    }

    pub fn op_effective_region(&self, op_id: OpId) -> Result<RegionId, RingError> {
        if let Some(idx) = self.find_live_op_slot(op_id)
            && let Some(rec) = self.op_slots.as_slice()[idx].live.as_ref()
        {
            return Ok(rec.effective_region);
        }
        if let Some(meta) = self.find_retired_op_meta(op_id) {
            return Ok(meta.effective_region);
        }
        Err(RingError::StaleOperation)
    }

    /// §10.3: Rings cannot be transferred or inherited across fork/exec/checkpoint!
    pub fn transfer_ring(&self) -> Result<(), RingError> {
        Err(RingError::RingNonTransferable)
    }

    /// User-side helper: write an SQE into the user-writable SQ ring and publish `user_index.sq_tail`.
    pub fn user_publish_sqe(&mut self, sqe: Sqe) -> Result<u32, RingError> {
        let seq = self.user_index.sq_tail.value;
        if ring_distance(seq, self.header.sq_head) >= self.header.sq_capacity {
            return Err(RingError::RingFull);
        }
        let slot = ring_slot(seq, self.header.sq_capacity);
        if let Some(cell) = self.sq_slots.get_mut(slot) {
            *cell = sqe;
        }
        self.user_index.sq_tail.value = seq.wrapping_add(1);
        Ok(seq)
    }

    /// Read unread CQEs from the kernel read-only CQE array without advancing kernel shadow yet.
    pub fn peek_unread_cqe(&self, offset: usize) -> Option<Cqe> {
        if offset >= self.unread_cqes() {
            return None;
        }
        let seq = self.kernel_cq_head.wrapping_add(offset as u32);
        let slot = ring_slot(seq, self.header.cq_capacity);
        self.cq_slots.as_slice().get(slot).copied()
    }

    /// `fos-3f4p`: Validate untrusted user-proposed `cq_head` against kernel shadows!
    /// Rejects any proposed head beyond `cq_tail`, preventing capacity inflation and preserving CQEs!
    pub fn reconcile_user_cq_head(&mut self) -> Result<u32, RingError> {
        let proposed = self.user_index.cq_head.value;
        let unread = ring_distance(self.header.cq_tail, self.kernel_cq_head);
        let advance = ring_distance(proposed, self.kernel_cq_head);
        if advance > unread {
            return Err(RingError::CorruptProposedCqHead);
        }
        self.kernel_cq_head = proposed;
        Ok(advance)
    }

    /// Register a buffer slot (`fos-3f4p`, `fos-71r7`), refusing zero-length, overflowing ranges,
    /// or ANY multi-page writable backdoor overlapping kernel-authoritative header or CQE pages!
    pub fn register_buffer(
        &mut self,
        pfn: u64,
        len: u32,
        writable: bool,
        budget: &mut AllocBudget,
    ) -> Result<(usize, u64), RingError> {
        if len == 0 {
            return Err(RingError::InvalidCapacity);
        }
        let page_sz = u64::from(self.layout.page_size);
        let page_count = u64::from(len).div_ceil(page_sz);
        let end_pfn = pfn
            .checked_add(page_count)
            .ok_or(RingError::WritableAliasToAuthoritativePage)?;
        if writable {
            for auth_pfn in [self.layout.kernel_header_pfn, self.layout.cqe_ring_pfn] {
                if auth_pfn >= pfn && auth_pfn < end_pfn {
                    return Err(RingError::WritableAliasToAuthoritativePage);
                }
            }
        }
        let idx = self.reg_bufs.len();
        self.reg_bufs
            .try_push(
                RegBufSlot {
                    generation: 1,
                    pfn,
                    len,
                    state: RegBufState::Free,
                },
                budget,
            )
            .map_err(|_| RingError::OutOfMemory)?;
        Ok((idx, 1))
    }

    pub fn buffer_slot(&self, idx: usize) -> Result<RegBufSlot, RingError> {
        self.reg_bufs
            .as_slice()
            .get(idx)
            .copied()
            .ok_or(RingError::InvalidBufferSlot)
    }

    /// Deliver an in-flight registered buffer to its reader, bumping `generation` so the old
    /// generation can NEVER recycle or corrupt the live reader's buffer (`fos-71r7`)!
    pub fn deliver_buffer_to_reader(&mut self, slot_idx: usize) -> Result<u64, RingError> {
        let slot = self
            .reg_bufs
            .get_mut(slot_idx)
            .ok_or(RingError::InvalidBufferSlot)?;
        if !matches!(slot.state, RegBufState::InFlight(_)) {
            return Err(RingError::InvalidBufferSlot);
        }
        slot.generation += 1;
        slot.state = RegBufState::DeliveredToReader;
        Ok(slot.generation)
    }

    /// Return a delivered buffer from the reader (`fos-71r7`): old generation MUST fail closed
    /// without freeing the current reader's buffer!
    pub fn return_buffer_from_reader(
        &mut self,
        slot_idx: usize,
        generation: u64,
    ) -> Result<(), RingError> {
        let slot = self
            .reg_bufs
            .get_mut(slot_idx)
            .ok_or(RingError::InvalidBufferSlot)?;
        if slot.generation != generation {
            return Err(RingError::StaleBufferGeneration);
        }
        if slot.state != RegBufState::DeliveredToReader {
            return Err(RingError::InvalidBufferSlot);
        }
        slot.generation += 1;
        slot.state = RegBufState::Free;
        Ok(())
    }

    /// Register a pre-delegated `Cx` slot for explicit SQE authorization (`fos-r83j`).
    pub fn register_delegated_slot(
        &mut self,
        slot: DelegatedCxSlot,
        budget: &mut AllocBudget,
    ) -> Result<DelegatedSlotRef, RingError> {
        let idx = self.delegated_slots.len();
        self.delegated_slots
            .try_push(slot, budget)
            .map_err(|_| RingError::OutOfMemory)?;
        Ok(DelegatedSlotRef {
            channel_gen: slot.channel_gen,
            slot_index: idx,
            slot_gen: slot.slot_gen,
        })
    }

    pub fn revoke_delegated_slot(&mut self, slot_idx: usize) -> Result<(), RingError> {
        let s = self
            .delegated_slots
            .get_mut(slot_idx)
            .ok_or(RingError::RevokedDelegationSlot)?;
        s.revoked = true;
        s.slot_gen += 1;
        Ok(())
    }

    /// Install an explicit kernel-bound producer activation for kernel-side polling (`fos-r83j`).
    pub fn enable_kernel_polling(&mut self, binding: PollingBinding) -> Result<(), RingError> {
        if !binding.private_pages_only {
            return Err(RingError::PollingRequiresPrivatePages);
        }
        if binding.revoked {
            return Err(RingError::PollingBindingRevoked);
        }
        self.polling_binding = Some(binding);
        Ok(())
    }

    pub fn revoke_polling_binding(&mut self) {
        if let Some(ref mut b) = self.polling_binding {
            b.revoked = true;
            b.binding_gen += 1;
        }
    }

    /// §10.3 park handshake: publish `NEED_ENTER` and recheck `sq_tail` & `close_generation` so
    /// no concurrent submission is ever lost! Returns `true` iff poller may safely sleep.
    pub fn poller_try_park(&mut self) -> bool {
        self.header.need_enter = true;
        if self.closed || self.user_index.sq_tail.value != self.header.sq_head {
            self.header.need_enter = false;
            return false;
        }
        true
    }

    /// `fos-hfgw`: Request cancellation of a published-but-unconsumed SQ position (or active op).
    /// Rejects future (unpublished) sequences and stale `ring_generation` after wrap/recreation!
    /// Never allocates.
    pub fn cancel_position(
        &mut self,
        target_ring_gen: u64,
        target_seq: u32,
        cpu_id: u32,
        _budget: &mut AllocBudget,
    ) -> Result<bool, RingError> {
        self.cancel_position_no_alloc(target_ring_gen, target_seq, cpu_id)
    }

    fn cancel_position_no_alloc(
        &mut self,
        target_ring_gen: u64,
        target_seq: u32,
        cpu_id: u32,
    ) -> Result<bool, RingError> {
        if target_ring_gen != self.header.ring_generation {
            return Err(RingError::StaleRingGeneration);
        }
        let published_count = ring_distance(self.user_index.sq_tail.value, self.header.sq_head);
        if published_count > self.header.sq_capacity {
            return Err(RingError::CorruptProposedSqTail);
        }
        let offset_from_head = ring_distance(target_seq, self.header.sq_head);
        if offset_from_head < published_count {
            // Target is published in SQ and NOT YET consumed: latch in preallocated per-position cell!
            let sq_slot = ring_slot(target_seq, self.header.sq_capacity);
            if let Some(cell) = self.pre_cancel_cells.get_mut(sq_slot) {
                *cell = Some(target_seq);
            }
            return Ok(true);
        }

        // Not in unconsumed SQ window: check if it matches an ALREADY-ADMITTED live op!
        if let Some(slot_idx) = self
            .op_slots
            .as_slice()
            .iter()
            .position(|slot| slot.live.as_ref().is_some_and(|o| o.sq_seq == target_seq))
        {
            self.complete_op_slot(slot_idx, cpu_id, CqeStatus::Cancelled, None, 0)?;
            return Ok(true);
        }

        // Distinguish already-retired past sequence vs future unpublished sequence in O(1)!
        let distance_behind_head = ring_distance(self.header.sq_head, target_seq);
        let consumed_window = self.total_sq_consumed.min(u64::from(u32::MAX / 2)) as u32;
        if distance_behind_head >= 1 && distance_behind_head <= consumed_window {
            return Err(RingError::StaleOperation);
        }
        Err(RingError::FutureSequenceRejected)
    }

    /// `fos-71r7`: Add credits to a live multishot op; rejects retired or stale-generation ops
    /// without reviving or mutating credits!
    pub fn add_credits(&mut self, op_id: OpId, op_gen: u64, delta: u32) -> Result<u32, RingError> {
        if delta == 0 {
            return Err(RingError::InvalidCredits);
        }
        let slot_idx = self
            .find_live_op_slot(op_id)
            .ok_or(RingError::StaleOperation)?;
        let op = self
            .op_slots
            .get_mut(slot_idx)
            .and_then(|s| s.live.as_mut())
            .ok_or(RingError::StaleOperation)?;
        if !op.is_multishot || op.generation != op_gen {
            return Err(RingError::StaleOperation);
        }
        op.credits_granted = op
            .credits_granted
            .checked_add(delta)
            .ok_or(RingError::InvalidCredits)?;
        op.credits_remaining = op
            .credits_remaining
            .checked_add(delta)
            .ok_or(RingError::InvalidCredits)?;
        Ok(op.credits_remaining)
    }

    /// Validate an individual SQE's context/delegation authority without leaking across batch entries!
    fn resolve_entry_authority(
        &self,
        sqe: &Sqe,
        default_region: RegionId,
        default_rights: Rights,
        default_label: LabelSet,
    ) -> Result<(RegionId, Rights, LabelSet), CqeError> {
        if (sqe.flags & SQE_FLAG_EXPLICIT_CX) != 0 {
            let slot_ref = sqe.explicit_cx.ok_or(CqeError::RevokedDelegationSlot)?;
            let slot = self
                .delegated_slots
                .as_slice()
                .get(slot_ref.slot_index)
                .ok_or(CqeError::RevokedDelegationSlot)?;
            if slot.revoked
                || slot.channel_gen != slot_ref.channel_gen
                || slot.slot_gen != slot_ref.slot_gen
            {
                return Err(CqeError::RevokedDelegationSlot);
            }
            if !slot.rights.is_subset_of(default_rights) {
                return Err(CqeError::RightsExceedBinding);
            }
            if !slot.label.dominates(default_label) {
                return Err(CqeError::LabelFlowDenied);
            }
            return Ok((slot.region, slot.rights, slot.label));
        }
        Ok((default_region, default_rights, default_label))
    }

    /// Trapped `ring_enter` (`fos-3f4p`, `fos-ks0q`, `fos-hfgw`, `fos-r83j`, `fos-9qmnm.1`):
    /// validates AS incarnation, reconciles user `cq_head`, copies submitted SQEs once into
    /// preallocated storage, atomically reserves complete `LINK` chains before consuming a single
    /// entry, emits per-entry error completions for malformed entries without wedging `sq_head`,
    /// and returns synchronous `RingFull` (NEVER emitting `RING_FULL` as a CQE!). Never allocates.
    #[allow(clippy::too_many_arguments)]
    pub fn ring_enter(
        &mut self,
        caller_as_gen: u64,
        caller_domain: u64,
        caller_region: RegionId,
        caller_rights: Rights,
        caller_label: LabelSet,
        cpu_id: u32,
        _budget: &mut AllocBudget,
    ) -> Result<EnterOutcome, RingError> {
        if self.closed {
            return Err(RingError::RingClosed);
        }
        if caller_as_gen != self.header.owner_as_gen || caller_domain != self.header.owner_domain {
            return Err(RingError::AddressSpaceIncarnationMismatch);
        }
        self.reconcile_user_cq_head()?;
        self.header.need_enter = false;
        self.consume_sq_entries(caller_region, caller_rights, caller_label, cpu_id)
    }

    /// Kernel-side polling consumer (`fos-r83j`): MUST use the explicit bound `PollingBinding`
    /// and NEVER borrows ambient poller credentials! Never allocates.
    pub fn poller_consume(
        &mut self,
        cpu_id: u32,
        _budget: &mut AllocBudget,
    ) -> Result<EnterOutcome, RingError> {
        if self.closed {
            return Err(RingError::RingClosed);
        }
        let binding = self
            .polling_binding
            .ok_or(RingError::PollingBindingRevoked)?;
        if binding.revoked || !binding.private_pages_only {
            return Err(RingError::PollingBindingRevoked);
        }
        self.reconcile_user_cq_head()?;
        self.header.need_enter = false;
        self.consume_sq_entries(
            binding.region,
            binding.max_rights,
            binding.label_floor,
            cpu_id,
        )
    }

    fn consume_sq_entries(
        &mut self,
        base_region: RegionId,
        base_rights: Rights,
        base_label: LabelSet,
        cpu_id: u32,
    ) -> Result<EnterOutcome, RingError> {
        let proposed_tail = self.user_index.sq_tail.value;
        let pending = ring_distance(proposed_tail, self.header.sq_head);
        if pending > self.header.sq_capacity {
            return Err(RingError::CorruptProposedSqTail);
        }
        if pending == 0 {
            return Ok(EnterOutcome {
                admitted: 0,
                pre_cancelled: 0,
                stopped_by_ring_full: false,
            });
        }

        // Single-copy TOCTOU snapshot of proposed SQEs into preallocated scratch (zero alloc!).
        let pending_usize = pending as usize;
        for i in 0..pending_usize {
            let seq = self.header.sq_head.wrapping_add(i as u32);
            let slot = ring_slot(seq, self.header.sq_capacity);
            let sqe = self.sq_slots.as_slice()[slot];
            if let Some(cell) = self.sq_snapshot.get_mut(i) {
                *cell = (seq, sqe);
            }
        }

        let cq_mask = (self.header.cq_capacity - 1) as usize;
        let mut cursor = 0usize;
        let mut admitted = 0usize;
        let mut pre_cancelled = 0usize;
        let mut stopped_by_ring_full = false;

        while cursor < pending_usize {
            // Compute complete LINK chain length starting at `cursor` (`fos-ks0q`)!
            let mut chain_end = cursor;
            while chain_end + 1 < pending_usize
                && (self.sq_snapshot.as_slice()[chain_end].1.flags & SQE_FLAG_LINK) != 0
            {
                chain_end += 1;
            }
            let chain_len = chain_end - cursor + 1;
            let incomplete_link_tail =
                (self.sq_snapshot.as_slice()[chain_end].1.flags & SQE_FLAG_LINK) != 0;

            // 1. Atomic CQE terminal reservation check (`fos-ks0q`): never consume a prefix!
            if chain_len > self.free_cqe_slots() {
                if admitted == 0 {
                    return Err(RingError::RingFull);
                }
                stopped_by_ring_full = true;
                break;
            }

            // 2. Plan distinct free op slots for this chain (`chain_len <= free_cqe_slots <= free_op_slots`).
            let mut probe = self.alloc_cursor;
            let mut chain_buf_count = 0usize;
            for offset in 0..chain_len {
                let mut found = None;
                for _ in 0..self.op_slots.len() {
                    let cand = probe;
                    probe = (probe + 1) & cq_mask;
                    if self.op_slots.as_slice()[cand].live.is_none() {
                        found = Some(cand);
                        break;
                    }
                }
                let slot_idx = found.ok_or(RingError::InvariantViolation(
                    "free_cqe_slots exceeded available op_slots",
                ))?;
                let (seq, sqe) = self.sq_snapshot.as_slice()[cursor + offset];
                let sq_slot = ring_slot(seq, self.header.sq_capacity);
                let was_pre_cancelled = self.pre_cancel_cells.as_slice()[sq_slot] == Some(seq);
                let op_id = OpId(self.next_op_id);
                self.next_op_id = self.next_op_id.wrapping_add(1);

                // Validate authority & operands per entry (never aborting ring_enter for entry errors!).
                let (effective_region, admission_error) = if incomplete_link_tail {
                    (
                        base_region,
                        Some((CqeStatus::InvalidOperand, CqeError::IncompleteLinkChain)),
                    )
                } else {
                    match self.resolve_entry_authority(&sqe, base_region, base_rights, base_label) {
                        Err(err) => (base_region, Some((CqeStatus::FaultDenied, err))),
                        Ok((eff_reg, eff_rights, _eff_label)) => {
                            let mut err_out = None;
                            if let SqeOp::ChannelSend { required_rights } = sqe.op
                                && !eff_rights.contains(required_rights)
                            {
                                err_out =
                                    Some((CqeStatus::FaultDenied, CqeError::RightsExceedBinding));
                            } else if let SqeOp::ReadRegisteredBuf { buf_slot, buf_gen } = sqe.op {
                                let dup_in_chain = self.chain_buf_scratch.as_slice()
                                    [..chain_buf_count]
                                    .contains(&buf_slot);
                                if dup_in_chain {
                                    err_out = Some((
                                        CqeStatus::FaultDenied,
                                        CqeError::BufferInUseByReader,
                                    ));
                                } else {
                                    match self.buffer_slot(buf_slot) {
                                        Err(_) => {
                                            err_out = Some((
                                                CqeStatus::InvalidOperand,
                                                CqeError::InvalidBufferSlot,
                                            ));
                                        }
                                        Ok(b) if b.generation != buf_gen => {
                                            err_out = Some((
                                                CqeStatus::InvalidOperand,
                                                CqeError::StaleBufferGeneration,
                                            ));
                                        }
                                        Ok(b) if b.state != RegBufState::Free => {
                                            err_out = Some((
                                                CqeStatus::FaultDenied,
                                                CqeError::BufferInUseByReader,
                                            ));
                                        }
                                        Ok(_) => {
                                            if let Some(bcell) =
                                                self.chain_buf_scratch.get_mut(chain_buf_count)
                                            {
                                                *bcell = buf_slot;
                                                chain_buf_count += 1;
                                            }
                                        }
                                    }
                                }
                            }
                            (eff_reg, err_out)
                        }
                    }
                };

                if let Some(plan_cell) = self.chain_scratch.get_mut(offset) {
                    *plan_cell = ChainSlotPlan {
                        slot_idx,
                        op_id,
                        seq,
                        sqe,
                        effective_region,
                        was_pre_cancelled,
                        admission_error,
                    };
                }
            }
            self.alloc_cursor = probe;

            // 3. Commit consumption (`sq_head`, pre-cancel cells, terminal reservations) atomically.
            self.header.sq_head = self.header.sq_head.wrapping_add(chain_len as u32);
            self.total_sq_consumed += chain_len as u64;
            self.total_ops_admitted += chain_len as u64;
            admitted += chain_len;

            if incomplete_link_tail {
                // §10.3: An incomplete published LINK head starts nothing; reject every consumed entry.
                for offset in 0..chain_len {
                    let plan = self.chain_scratch.as_slice()[offset];
                    let sq_slot = ring_slot(plan.seq, self.header.sq_capacity);
                    if let Some(cell) = self.pre_cancel_cells.get_mut(sq_slot)
                        && *cell == Some(plan.seq)
                    {
                        *cell = None;
                    }
                    let slot_gen = self.op_slots.as_slice()[plan.slot_idx].generation;
                    if let Some(slot) = self.op_slots.get_mut(plan.slot_idx) {
                        slot.last_retired = Some(RetiredOpMeta {
                            id: plan.op_id,
                            generation: slot_gen,
                            effective_region: plan.effective_region,
                            credits_remaining: 0,
                            dispatched: false,
                        });
                        slot.generation = slot.generation.saturating_add(1);
                    }
                    self.push_cqe_no_alloc(Cqe {
                        user_data: plan.sqe.user_data,
                        op_id: Some(plan.op_id),
                        sq_seq: plan.seq,
                        status: CqeStatus::InvalidOperand,
                        error: Some(CqeError::IncompleteLinkChain),
                        flags: 0,
                        value: 0,
                        progress_seq: 0,
                        completed_on_cpu: cpu_id,
                    })?;
                }
                cursor = chain_end + 1;
                continue;
            }

            // Install all `chain_len` op records in pre-planned fixed slots before running head.
            for offset in 0..chain_len {
                let plan = self.chain_scratch.as_slice()[offset];
                let sq_slot = ring_slot(plan.seq, self.header.sq_capacity);
                if plan.was_pre_cancelled {
                    if let Some(cell) = self.pre_cancel_cells.get_mut(sq_slot)
                        && *cell == Some(plan.seq)
                    {
                        *cell = None;
                    }
                    pre_cancelled += 1;
                }
                let (is_ms, init_credits) = match plan.sqe.op {
                    SqeOp::TimerMultishot {
                        initial_credits, ..
                    } => (true, initial_credits),
                    _ => (false, 0),
                };
                let linked_next = if offset + 1 < chain_len {
                    let next_plan = self.chain_scratch.as_slice()[offset + 1];
                    Some((next_plan.slot_idx, next_plan.op_id))
                } else {
                    None
                };
                if let Some(slot) = self.op_slots.get_mut(plan.slot_idx) {
                    let op_gen = slot.generation;
                    slot.live = Some(OpRecord {
                        id: plan.op_id,
                        generation: op_gen,
                        sq_seq: plan.seq,
                        user_data: plan.sqe.user_data,
                        op: plan.sqe.op,
                        effective_region: plan.effective_region,
                        explicit_cx: if (plan.sqe.flags & SQE_FLAG_EXPLICIT_CX) != 0 {
                            plan.sqe
                                .explicit_cx
                                .map(|r| (r.slot_index, r.channel_gen, r.slot_gen))
                        } else {
                            None
                        },
                        is_multishot: is_ms,
                        credits_granted: init_credits,
                        credits_remaining: init_credits,
                        progress_emitted: 0,
                        pre_cancelled: plan.was_pre_cancelled,
                        dispatched: false,
                        admission_error: plan.admission_error,
                        linked_next,
                        lifecycle: if offset == 0 {
                            OpLifecycle::Active
                        } else {
                            OpLifecycle::WaitingLink
                        },
                    });
                }
            }
            self.reserved_terminal_cqes += chain_len;

            // Execute chain head iteratively (handles sync completions, entry errors, and cascades).
            let head_slot = self.chain_scratch.as_slice()[0].slot_idx;
            self.activate_chain_from(head_slot, cpu_id)?;
            cursor = chain_end + 1;
        }

        Ok(EnterOutcome {
            admitted,
            pre_cancelled,
            stopped_by_ring_full,
        })
    }

    /// Dispatch a single live op slot without recursion; returns `Some((status, error, value))`
    /// if the op completes synchronously without waiting for an external event.
    fn dispatch_single_op_slot(
        &mut self,
        slot_idx: usize,
        cpu_id: u32,
    ) -> Result<Option<(CqeStatus, Option<CqeError>, u64)>, RingError> {
        let explicit_cx_revoked = {
            let rec = self
                .op_slots
                .as_slice()
                .get(slot_idx)
                .and_then(|s| s.live.as_ref())
                .ok_or(RingError::StaleOperation)?;
            if let Some((cx_idx, chan_gen, slot_gen)) = rec.explicit_cx {
                !matches!(
                    self.delegated_slots.as_slice().get(cx_idx),
                    Some(slot)
                        if !slot.revoked
                            && slot.channel_gen == chan_gen
                            && slot.slot_gen == slot_gen
                )
            } else {
                false
            }
        };
        let (op_id, is_pre_cancelled, admission_error, own_sq_seq, op_kind) = {
            let rec = self
                .op_slots
                .get_mut(slot_idx)
                .and_then(|s| s.live.as_mut())
                .ok_or(RingError::StaleOperation)?;
            if rec.dispatched {
                return Ok(None);
            }
            if rec.pre_cancelled {
                (rec.id, true, None, rec.sq_seq, rec.op)
            } else if let Some(err) = rec.admission_error {
                (rec.id, false, Some(err), rec.sq_seq, rec.op)
            } else if explicit_cx_revoked {
                (
                    rec.id,
                    false,
                    Some((CqeStatus::FaultDenied, CqeError::RevokedDelegationSlot)),
                    rec.sq_seq,
                    rec.op,
                )
            } else {
                rec.lifecycle = OpLifecycle::Active;
                rec.dispatched = true;
                (rec.id, false, None, rec.sq_seq, rec.op)
            }
        };

        if is_pre_cancelled {
            return Ok(Some((CqeStatus::Cancelled, None, 0)));
        }
        if let Some((status, err)) = admission_error {
            return Ok(Some((status, Some(err), 0)));
        }

        match op_kind {
            SqeOp::Nop => Ok(Some((CqeStatus::Ok, None, 0))),
            SqeOp::ReadRegisteredBuf { buf_slot, buf_gen } => {
                match self.reg_bufs.get_mut(buf_slot) {
                    None => {
                        if let Some(rec) =
                            self.op_slots.get_mut(slot_idx).and_then(|s| s.live.as_mut())
                        {
                            rec.dispatched = false;
                        }
                        Ok(Some((
                            CqeStatus::InvalidOperand,
                            Some(CqeError::InvalidBufferSlot),
                            0,
                        )))
                    }
                    Some(slot) if slot.generation != buf_gen => {
                        if let Some(rec) =
                            self.op_slots.get_mut(slot_idx).and_then(|s| s.live.as_mut())
                        {
                            rec.dispatched = false;
                        }
                        Ok(Some((
                            CqeStatus::InvalidOperand,
                            Some(CqeError::StaleBufferGeneration),
                            0,
                        )))
                    }
                    Some(slot) if slot.state != RegBufState::Free => {
                        if let Some(rec) =
                            self.op_slots.get_mut(slot_idx).and_then(|s| s.live.as_mut())
                        {
                            rec.dispatched = false;
                        }
                        Ok(Some((
                            CqeStatus::FaultDenied,
                            Some(CqeError::BufferInUseByReader),
                            0,
                        )))
                    }
                    Some(slot) => {
                        slot.state = RegBufState::InFlight(op_id);
                        Ok(None)
                    }
                }
            }
            SqeOp::AddCredits {
                target_op_id,
                target_op_gen,
                delta,
            } => {
                let (st, err) = match self.add_credits(target_op_id, target_op_gen, delta) {
                    Ok(_) => (CqeStatus::Ok, None),
                    Err(RingError::InvalidCredits) => {
                        (CqeStatus::InvalidOperand, Some(CqeError::InvalidCredits))
                    }
                    Err(_) => (CqeStatus::InvalidOperand, Some(CqeError::StaleOperation)),
                };
                Ok(Some((st, err, 0)))
            }
            SqeOp::CancelBySeq {
                target_ring_gen,
                target_seq,
            } => {
                let (st, err) = if target_ring_gen == self.header.ring_generation
                    && target_seq == own_sq_seq
                {
                    (
                        CqeStatus::InvalidOperand,
                        Some(CqeError::InvalidCancelTarget),
                    )
                } else {
                    match self.cancel_position_no_alloc(target_ring_gen, target_seq, cpu_id) {
                        Ok(_) => (CqeStatus::Ok, None),
                        Err(_) => (
                            CqeStatus::InvalidOperand,
                            Some(CqeError::InvalidCancelTarget),
                        ),
                    }
                };
                Ok(Some((st, err, 0)))
            }
            SqeOp::TimerOneShot { deadline_ns } if deadline_ns <= self.now_ns => {
                Ok(Some((CqeStatus::TimedOut, None, deadline_ns)))
            }
            SqeOp::WaitTimed { deadline_ns, .. } if deadline_ns <= self.now_ns => {
                Ok(Some((CqeStatus::TimedOut, None, deadline_ns)))
            }
            _ => Ok(None),
        }
    }

    fn activate_chain_from(&mut self, start_slot: usize, cpu_id: u32) -> Result<(), RingError> {
        if let Some((status, error, value)) = self.dispatch_single_op_slot(start_slot, cpu_id)? {
            let _ = self.complete_op_slot(start_slot, cpu_id, status, error, value)?;
        }
        Ok(())
    }

    fn push_cqe_no_alloc(&mut self, cqe: Cqe) -> Result<(), RingError> {
        if self.unread_cqes() >= self.header.cq_capacity as usize {
            return Err(RingError::InvariantViolation(
                "attempted CQE push into full CQ ring",
            ));
        }
        let slot = ring_slot(self.header.cq_tail, self.header.cq_capacity);
        if let Some(cell) = self.cq_slots.get_mut(slot) {
            *cell = cqe;
        }
        self.header.cq_tail = self.header.cq_tail.wrapping_add(1);
        self.total_cqes_emitted += 1;
        if cqe.is_progress() {
            self.total_progress_cqes += 1;
        } else {
            self.total_terminal_cqes += 1;
        }
        Ok(())
    }

    /// Emit one ordered multishot progress CQE (`fos-mw0o`, `FOS-INV-28`).
    /// Never steals from `reserved_terminal_cqes` and never allocates!
    pub fn emit_multishot_progress(
        &mut self,
        op_id: OpId,
        cpu_id: u32,
        value: u64,
        _budget: &mut AllocBudget,
    ) -> Result<u32, RingError> {
        // Check free non-reserved CQE space first so progress NEVER steals terminal reservations!
        if self.free_cqe_slots() == 0 {
            return Err(RingError::CqeProgressBackpressure);
        }
        let slot_idx = self
            .find_live_op_slot(op_id)
            .ok_or(RingError::StaleOperation)?;
        let (user_data, sq_seq, next_seq) = {
            let op = self.op_slots.as_slice()[slot_idx]
                .live
                .as_ref()
                .ok_or(RingError::StaleOperation)?;
            if !op.is_multishot || !matches!(op.lifecycle, OpLifecycle::Active) {
                return Err(RingError::StaleOperation);
            }
            if op.credits_remaining == 0 {
                return Err(RingError::NoCreditsRemaining);
            }
            (op.user_data, op.sq_seq, op.progress_emitted + 1)
        };
        self.push_cqe_no_alloc(Cqe {
            user_data,
            op_id: Some(op_id),
            sq_seq,
            status: CqeStatus::Ok,
            error: None,
            flags: CQE_FLAG_MORE,
            value,
            progress_seq: next_seq,
            completed_on_cpu: cpu_id,
        })?;
        if let Some(op) = self
            .op_slots
            .get_mut(slot_idx)
            .and_then(|s| s.live.as_mut())
        {
            op.credits_remaining -= 1;
            op.progress_emitted = next_seq;
        }
        Ok(next_seq)
    }

    /// Retire a single live op slot, emit its terminal CQE without allocation, release any
    /// cancelled `InFlight` registered buffer, and return its `(linked_next)`.
    fn retire_single_op_slot(
        &mut self,
        slot_idx: usize,
        cpu_id: u32,
        status: CqeStatus,
        error: Option<CqeError>,
        value: u64,
    ) -> Result<Option<(usize, OpId)>, RingError> {
        let rec = self.op_slots.as_slice()[slot_idx]
            .live
            .ok_or(RingError::StaleOperation)?;

        self.push_cqe_no_alloc(Cqe {
            user_data: rec.user_data,
            op_id: Some(rec.id),
            sq_seq: rec.sq_seq,
            status,
            error,
            flags: 0,
            value,
            progress_seq: 0,
            completed_on_cpu: cpu_id,
        })?;

        if let Some(slot) = self.op_slots.get_mut(slot_idx) {
            slot.live = None;
            slot.last_retired = Some(RetiredOpMeta {
                id: rec.id,
                generation: rec.generation,
                effective_region: rec.effective_region,
                credits_remaining: rec.credits_remaining,
                dispatched: rec.dispatched,
            });
            slot.generation = slot.generation.saturating_add(1);
        }
        self.reserved_terminal_cqes = self.reserved_terminal_cqes.saturating_sub(1);

        // If a ReadRegisteredBuf op was cancelled/errored while still InFlight, release its buffer slot
        // (bumping generation) so cancelled I/O never leaks a registered buffer!
        if status != CqeStatus::Ok
            && let SqeOp::ReadRegisteredBuf { buf_slot, .. } = rec.op
            && let Some(slot) = self.reg_bufs.get_mut(buf_slot)
            && slot.state == RegBufState::InFlight(rec.id)
        {
            slot.generation += 1;
            slot.state = RegBufState::Free;
        }

        Ok(rec.linked_next)
    }

    /// Iteratively complete `start_slot` and advance or cascade its `LINK` chain with O(1) stack
    /// depth and zero heap allocations. Returns the total number of ops retired.
    fn complete_op_slot(
        &mut self,
        start_slot: usize,
        cpu_id: u32,
        status: CqeStatus,
        error: Option<CqeError>,
        value: u64,
    ) -> Result<usize, RingError> {
        let mut next = self.retire_single_op_slot(start_slot, cpu_id, status, error, value)?;
        let mut prev_ok = status == CqeStatus::Ok;
        let mut retired = 1usize;

        while let Some((next_slot, next_id)) = next {
            let next_still_live = self
                .op_slots
                .as_slice()
                .get(next_slot)
                .and_then(|s| s.live.as_ref())
                .is_some_and(|op| op.id == next_id);
            if !next_still_live {
                break;
            }
            if prev_ok {
                if let Some((st, err, val)) = self.dispatch_single_op_slot(next_slot, cpu_id)? {
                    next = self.retire_single_op_slot(next_slot, cpu_id, st, err, val)?;
                    prev_ok = st == CqeStatus::Ok;
                    retired += 1;
                } else {
                    break;
                }
            } else {
                // Linked chain broken: cascade Cancelled(LinkedExit) without dispatching!
                next = self.retire_single_op_slot(
                    next_slot,
                    cpu_id,
                    CqeStatus::Cancelled,
                    Some(CqeError::LinkedExit),
                    0,
                )?;
                retired += 1;
            }
        }
        Ok(retired)
    }

    /// Emit the single terminal CQE for `op_id` (`FOS-INV-28`), consuming its pre-reserved terminal
    /// slot (succeeds even under 100% ordinary CQE saturation and zero allocation budget!) and
    /// advancing/cascading `LINK` chains!
    pub fn complete_op(
        &mut self,
        op_id: OpId,
        cpu_id: u32,
        status: CqeStatus,
        value: u64,
        _budget: &mut AllocBudget,
    ) -> Result<(), RingError> {
        if let Some(slot_idx) = self.find_live_op_slot(op_id) {
            let is_active = self.op_slots.as_slice()[slot_idx]
                .live
                .as_ref()
                .is_some_and(|op| matches!(op.lifecycle, OpLifecycle::Active));
            if !is_active {
                return Err(RingError::StaleOperation);
            }
            let _ = self.complete_op_slot(slot_idx, cpu_id, status, None, value)?;
            return Ok(());
        }
        if op_id.0 < self.next_op_id {
            return Err(RingError::AlreadyCompleted);
        }
        Err(RingError::StaleOperation)
    }

    /// Advance monotonic clock: expires pending `TimerOneShot` and `WaitTimed` ops (`fos-mw0o`).
    /// Never allocates.
    pub fn advance_clock(
        &mut self,
        new_now_ns: u64,
        cpu_id: u32,
        _budget: &mut AllocBudget,
    ) -> Result<usize, RingError> {
        if new_now_ns > self.now_ns {
            self.now_ns = new_now_ns;
        }
        let mut fired = 0usize;
        for i in 0..self.op_slots.len() {
            let due = match self.op_slots.as_slice()[i].live.as_ref() {
                Some(op) if matches!(op.lifecycle, OpLifecycle::Active) => match op.op {
                    SqeOp::TimerOneShot { deadline_ns } | SqeOp::WaitTimed { deadline_ns, .. } => {
                        deadline_ns <= self.now_ns
                    }
                    _ => false,
                },
                _ => false,
            };
            if due {
                let _ = self.complete_op_slot(i, cpu_id, CqeStatus::TimedOut, None, self.now_ns)?;
                fired += 1;
            }
        }
        Ok(fired)
    }

    /// Close ring before region reaches `Closed`: cancels every remaining active op into its
    /// reserved terminal CQE slot (`FOS-INV-28` completion census at region close!). Never allocates.
    pub fn close_and_drain(
        &mut self,
        cpu_id: u32,
        _budget: &mut AllocBudget,
    ) -> Result<usize, RingError> {
        self.closed = true;
        self.header.close_generation += 1;
        let mut cancelled = 0usize;
        for i in 0..self.op_slots.len() {
            if self.op_slots.as_slice()[i].live.is_some() {
                cancelled += self.complete_op_slot(i, cpu_id, CqeStatus::Cancelled, None, 0)?;
            }
        }
        Ok(cancelled)
    }

    /// `DEC-53` shared-ring upgrade validation (`fos-r83j`): refuses mismatched pairing nonces,
    /// unnamed peers, or un-admitted `ExplicitMultiLevel` WITHOUT installing endpoints!
    pub fn shared_ring_upgrade_step(
        &mut self,
        req: SharedRingUpgradeRequest,
        my_label: LabelSet,
        peer_label: LabelSet,
    ) -> Result<bool, RingError> {
        if self.closed {
            return Err(RingError::RingClosed);
        }
        if self.shared_upgrade_installed || req.max_messages == 0 || req.max_bytes == 0 {
            return Err(RingError::UpgradeParameterMismatch);
        }
        if !req.peer_named_in_manifest {
            return Err(RingError::ManifestPeerDenied);
        }
        if req.mode == SharedRingMode::ExplicitMultiLevel && !req.admitted_explicit_multi_level {
            return Err(RingError::ExplicitMultiLevelNotAdmitted);
        }
        if req.mode == SharedRingMode::Ordinary
            && (!peer_label.dominates(my_label) || !my_label.dominates(peer_label))
        {
            return Err(RingError::LabelFlowDenied);
        }
        if let Some(first) = self.shared_upgrade_a {
            if first.schema_hash != req.schema_hash
                || first.max_messages != req.max_messages
                || first.max_bytes != req.max_bytes
                || first.pairing_nonce != req.pairing_nonce
                || first.mode != req.mode
            {
                return Err(RingError::UpgradeParameterMismatch);
            }
            self.shared_upgrade_installed = true;
            self.shared_upgrade_a = None;
            return Ok(true);
        }
        self.shared_upgrade_a = Some(req);
        Ok(false)
    }

    pub fn shared_ring_installed(&self) -> bool {
        self.shared_upgrade_installed
    }

    /// Independent constant-memory `FOS-INV-28` completion, credit-bound, and CQE-reservation
    /// conservation oracle!
    pub fn verify_invariants(&self, require_all_terminal: bool) -> Result<(), RingError> {
        // 1. CQE reservation conservation: unread + reserved <= capacity!
        let cap = self.header.cq_capacity as usize;
        if self.unread_cqes() + self.reserved_terminal_cqes > cap {
            return Err(RingError::InvariantViolation(
                "unread + reserved_terminal_cqes exceeded cq_capacity",
            ));
        }

        // 2. Bounded fixed-capacity table check (zero unbounded history growth!).
        if self.op_slots.len() != cap
            || self.cq_slots.len() != cap
            || self.sq_slots.len() != self.header.sq_capacity as usize
            || self.pre_cancel_cells.len() != self.header.sq_capacity as usize
        {
            return Err(RingError::InvariantViolation(
                "ring backing tables diverged from fixed capacity",
            ));
        }

        // 3. Live op count & per-op credit bounds!
        let mut live_count = 0usize;
        for slot in self.op_slots.as_slice() {
            if let Some(op) = slot.live.as_ref() {
                live_count += 1;
                if !op.is_multishot && op.progress_emitted != 0 {
                    return Err(RingError::InvariantViolation(
                        "non-multishot op emitted progress CQE",
                    ));
                }
                if op.is_multishot
                    && (op.progress_emitted > op.credits_granted
                        || op.progress_emitted.saturating_add(op.credits_remaining)
                            != op.credits_granted)
                {
                    return Err(RingError::InvariantViolation(
                        "multishot progress exceeded credits or diverged from op ledger",
                    ));
                }
            }
        }
        if live_count != self.reserved_terminal_cqes {
            return Err(RingError::InvariantViolation(
                "reserved_terminal_cqes diverged from active ops count",
            ));
        }

        // 4. Global `FOS-INV-28` conservation across arbitrary operation counts!
        if self.total_terminal_cqes + (live_count as u64) != self.total_ops_admitted {
            return Err(RingError::InvariantViolation(
                "terminal CQEs + live ops diverged from total admitted ops (FOS-INV-28)",
            ));
        }
        if self.total_terminal_cqes + self.total_progress_cqes != self.total_cqes_emitted {
            return Err(RingError::InvariantViolation(
                "CQE counters diverged between total, terminal, and progress",
            ));
        }
        if require_all_terminal && live_count != 0 {
            return Err(RingError::InvariantViolation(
                "region closed with unterminated ring op (FOS-INV-28)",
            ));
        }

        // 5. Inspect unread CQEs currently buffered in `cq_slots`.
        for off in 0..self.unread_cqes() {
            let cqe = self
                .peek_unread_cqe(off)
                .ok_or(RingError::InvariantViolation("missing unread CQE in slot"))?;
            if cqe.is_progress() && cqe.progress_seq == 0 {
                return Err(RingError::InvariantViolation(
                    "multishot progress CQE had zero progress_seq",
                ));
            }
        }
        Ok(())
    }
}
