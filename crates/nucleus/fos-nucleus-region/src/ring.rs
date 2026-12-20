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
        if self.page_size != 4096 && self.page_size != 16384 {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cqe {
    pub user_data: u64,
    pub op_id: Option<OpId>,
    pub sq_seq: u32,
    pub status: CqeStatus,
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
    Terminal(CqeStatus),
}

#[derive(Clone, Debug)]
struct OpRecord {
    id: OpId,
    generation: u64,
    sq_seq: u32,
    user_data: u64,
    op: SqeOp,
    effective_region: RegionId,
    is_multishot: bool,
    credits_granted: u32,
    credits_remaining: u32,
    progress_emitted: u32,
    terminal_emitted: bool,
    terminal_count: u32,
    pre_cancelled: bool,
    dispatched: bool,
    linked_next: Option<OpId>,
    lifecycle: OpLifecycle,
}

#[derive(Clone, Copy, Debug)]
struct PreCancelEntry {
    sq_seq: u32,
    consumed: bool,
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
    /// Kernel-owned admitted operations ledger.
    ops: FallibleVec<OpRecord>,
    /// Pre-consumption cancellation requests for published-but-unconsumed SQ positions (`fos-hfgw`).
    pre_cancels: FallibleVec<PreCancelEntry>,
    /// Registered buffer slots (`fos-71r7`).
    reg_bufs: FallibleVec<RegBufSlot>,
    /// Pre-delegated `Cx` slots referenced by `SQE_FLAG_EXPLICIT_CX` (`fos-r83j`).
    delegated_slots: FallibleVec<DelegatedCxSlot>,
    /// Explicit kernel-installed polling binding (`fos-r83j`).
    polling_binding: Option<PollingBinding>,
    /// DEC-53 shared-ring upgrade handshake state (`fos-r83j`).
    shared_upgrade_a: Option<SharedRingUpgradeRequest>,
    shared_upgrade_installed: bool,
    /// Full append-only completion history for independent `FOS-INV-28` oracle verification.
    cqe_history: FallibleVec<Cqe>,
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
        let mut sq_slots = FallibleVec::try_with_capacity(sq_capacity as usize, budget)
            .map_err(|_| RingError::OutOfMemory)?;
        for _ in 0..sq_capacity {
            sq_slots
                .try_push(Sqe::nop(0, 0), budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }
        let mut cq_slots = FallibleVec::try_with_capacity(cq_capacity as usize, budget)
            .map_err(|_| RingError::OutOfMemory)?;
        let zero_cqe = Cqe {
            user_data: 0,
            op_id: None,
            sq_seq: 0,
            status: CqeStatus::Ok,
            flags: 0,
            value: 0,
            progress_seq: 0,
            completed_on_cpu: 0,
        };
        for _ in 0..cq_capacity {
            cq_slots
                .try_push(zero_cqe, budget)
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
            ops: FallibleVec::new(),
            pre_cancels: FallibleVec::new(),
            reg_bufs: FallibleVec::new(),
            delegated_slots: FallibleVec::new(),
            polling_binding: None,
            shared_upgrade_a: None,
            shared_upgrade_installed: false,
            cqe_history: FallibleVec::new(),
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

    pub fn cqe_history(&self) -> &[Cqe] {
        self.cqe_history.as_slice()
    }

    pub fn op_dispatched(&self, op_id: OpId) -> Result<bool, RingError> {
        let rec = self
            .ops
            .as_slice()
            .get(op_id.0)
            .ok_or(RingError::StaleOperation)?;
        Ok(rec.dispatched)
    }

    pub fn op_generation(&self, op_id: OpId) -> Result<u64, RingError> {
        let rec = self
            .ops
            .as_slice()
            .get(op_id.0)
            .ok_or(RingError::StaleOperation)?;
        Ok(rec.generation)
    }

    pub fn op_credits_remaining(&self, op_id: OpId) -> Result<u32, RingError> {
        let rec = self
            .ops
            .as_slice()
            .get(op_id.0)
            .ok_or(RingError::StaleOperation)?;
        Ok(rec.credits_remaining)
    }

    pub fn op_effective_region(&self, op_id: OpId) -> Result<RegionId, RingError> {
        let rec = self
            .ops
            .as_slice()
            .get(op_id.0)
            .ok_or(RingError::StaleOperation)?;
        Ok(rec.effective_region)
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
    pub fn cancel_position(
        &mut self,
        target_ring_gen: u64,
        target_seq: u32,
        cpu_id: u32,
        budget: &mut AllocBudget,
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
            // Target is published in SQ and NOT YET consumed! Register pre-consumption cancel!
            if !self
                .pre_cancels
                .as_slice()
                .iter()
                .any(|p| !p.consumed && p.sq_seq == target_seq)
            {
                self.pre_cancels
                    .try_push(
                        PreCancelEntry {
                            sq_seq: target_seq,
                            consumed: false,
                        },
                        budget,
                    )
                    .map_err(|_| RingError::OutOfMemory)?;
            }
            return Ok(true);
        }

        // Not in unconsumed SQ window: check if it matches an ALREADY-ADMITTED active op!
        if let Some(idx) = self
            .ops
            .as_slice()
            .iter()
            .position(|o| o.sq_seq == target_seq && !o.terminal_emitted)
        {
            self.complete_op(OpId(idx), cpu_id, CqeStatus::Cancelled, 0, budget)?;
            return Ok(true);
        }

        // Distinguish already-retired past sequence vs future unpublished sequence!
        if self
            .ops
            .as_slice()
            .iter()
            .any(|o| o.sq_seq == target_seq && o.terminal_emitted)
        {
            return Err(RingError::StaleOperation);
        }
        Err(RingError::FutureSequenceRejected)
    }

    /// `fos-71r7`: Add credits to a live multishot op; rejects retired/stale ops without reviving!
    pub fn add_credits(&mut self, op_id: OpId, op_gen: u64, delta: u32) -> Result<u32, RingError> {
        if delta == 0 {
            return Err(RingError::InvalidCredits);
        }
        let op = self.ops.get_mut(op_id.0).ok_or(RingError::StaleOperation)?;
        if !op.is_multishot || op.terminal_emitted || op.generation != op_gen {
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
    ) -> Result<(RegionId, Rights, LabelSet), RingError> {
        if (sqe.flags & SQE_FLAG_EXPLICIT_CX) != 0 {
            let slot_ref = sqe.explicit_cx.ok_or(RingError::RevokedDelegationSlot)?;
            let slot = self
                .delegated_slots
                .as_slice()
                .get(slot_ref.slot_index)
                .ok_or(RingError::RevokedDelegationSlot)?;
            if slot.revoked
                || slot.channel_gen != slot_ref.channel_gen
                || slot.slot_gen != slot_ref.slot_gen
            {
                return Err(RingError::RevokedDelegationSlot);
            }
            if !slot.rights.is_subset_of(default_rights) {
                return Err(RingError::RightsExceedBinding);
            }
            if !slot.label.dominates(default_label) {
                return Err(RingError::LabelFlowDenied);
            }
            return Ok((slot.region, slot.rights, slot.label));
        }
        Ok((default_region, default_rights, default_label))
    }

    /// Trapped `ring_enter` (`fos-3f4p`, `fos-ks0q`, `fos-hfgw`, `fos-r83j`):
    /// validates AS incarnation, reconciles user `cq_head`, copies submitted SQEs once,
    /// atomically reserves complete `LINK` chains before consuming a single entry,
    /// and returns synchronous `RingFull` (NEVER emitting `RING_FULL` as a CQE!).
    #[allow(clippy::too_many_arguments)]
    pub fn ring_enter(
        &mut self,
        caller_as_gen: u64,
        caller_domain: u64,
        caller_region: RegionId,
        caller_rights: Rights,
        caller_label: LabelSet,
        cpu_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<EnterOutcome, RingError> {
        if self.closed {
            return Err(RingError::RingClosed);
        }
        if caller_as_gen != self.header.owner_as_gen || caller_domain != self.header.owner_domain {
            return Err(RingError::AddressSpaceIncarnationMismatch);
        }
        self.reconcile_user_cq_head()?;
        self.header.need_enter = false;
        self.consume_sq_entries(caller_region, caller_rights, caller_label, cpu_id, budget)
    }

    /// Kernel-side polling consumer (`fos-r83j`): MUST use the explicit bound `PollingBinding`
    /// and NEVER borrows ambient poller credentials!
    pub fn poller_consume(
        &mut self,
        cpu_id: u32,
        budget: &mut AllocBudget,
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
            budget,
        )
    }

    fn consume_sq_entries(
        &mut self,
        base_region: RegionId,
        base_rights: Rights,
        base_label: LabelSet,
        cpu_id: u32,
        budget: &mut AllocBudget,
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

        // Single-copy TOCTOU snapshot of proposed SQEs!
        let mut snapshot: FallibleVec<(u32, Sqe)> =
            FallibleVec::try_with_capacity(pending as usize, budget)
                .map_err(|_| RingError::OutOfMemory)?;
        for i in 0..pending {
            let seq = self.header.sq_head.wrapping_add(i);
            let slot = ring_slot(seq, self.header.sq_capacity);
            let sqe = self.sq_slots.as_slice()[slot];
            snapshot
                .try_push((seq, sqe), budget)
                .map_err(|_| RingError::OutOfMemory)?;
        }

        let mut cursor = 0usize;
        let mut admitted = 0usize;
        let mut pre_cancelled = 0usize;
        let mut stopped_by_ring_full = false;

        while cursor < snapshot.len() {
            // Compute complete LINK chain length starting at `cursor` (`fos-ks0q`)!
            let mut chain_end = cursor;
            while chain_end + 1 < snapshot.len()
                && (snapshot.as_slice()[chain_end].1.flags & SQE_FLAG_LINK) != 0
            {
                chain_end += 1;
            }
            let chain_len = chain_end - cursor + 1;

            // Validate EVERY entry in the chain BEFORE consuming the first entry!
            // 1. Atomic CQE terminal reservation check (`fos-ks0q`)!
            if chain_len > self.free_cqe_slots() {
                if admitted == 0 {
                    return Err(RingError::RingFull);
                }
                stopped_by_ring_full = true;
                break;
            }

            // 2. Validate authority & operand checks per entry (without leaking explicit_cx across entries!).
            let mut entry_regions: FallibleVec<RegionId> =
                FallibleVec::try_with_capacity(chain_len, budget)
                    .map_err(|_| RingError::OutOfMemory)?;
            let mut chain_buf_slots: FallibleVec<usize> = FallibleVec::new();
            for item in &snapshot.as_slice()[cursor..=chain_end] {
                let (eff_reg, eff_rights, _eff_label) =
                    self.resolve_entry_authority(&item.1, base_region, base_rights, base_label)?;
                if let SqeOp::ChannelSend { required_rights } = item.1.op
                    && !eff_rights.contains(required_rights)
                {
                    return Err(RingError::RightsExceedBinding);
                }
                if let SqeOp::ReadRegisteredBuf { buf_slot, buf_gen } = item.1.op {
                    if chain_buf_slots.as_slice().contains(&buf_slot) {
                        return Err(RingError::BufferInUseByReader);
                    }
                    let b = self.buffer_slot(buf_slot)?;
                    if b.generation != buf_gen {
                        return Err(RingError::StaleBufferGeneration);
                    }
                    if b.state != RegBufState::Free {
                        return Err(RingError::BufferInUseByReader);
                    }
                    chain_buf_slots
                        .try_push(buf_slot, budget)
                        .map_err(|_| RingError::OutOfMemory)?;
                }
                entry_regions
                    .try_push(eff_reg, budget)
                    .map_err(|_| RingError::OutOfMemory)?;
            }

            // 3. Commit the whole chain atomically BEFORE dispatching or cascading any op!
            // Roll back partial `self.ops` pushes on OOM so a LINK chain NEVER commits partially!
            let first_op_idx = self.ops.len();
            let mut chain_pre_cancel_indices: FallibleVec<Option<usize>> =
                FallibleVec::try_with_capacity(chain_len, budget)
                    .map_err(|_| RingError::OutOfMemory)?;
            for offset in 0..chain_len {
                let (seq, sqe) = snapshot.as_slice()[cursor + offset];
                let op_id = OpId(first_op_idx + offset);
                let eff_reg = entry_regions.as_slice()[offset];
                let (is_ms, init_credits) = match sqe.op {
                    SqeOp::TimerMultishot {
                        initial_credits, ..
                    } => (true, initial_credits),
                    _ => (false, 0),
                };
                let linked_next = if offset + 1 < chain_len {
                    Some(OpId(first_op_idx + offset + 1))
                } else {
                    None
                };

                // Look up pre-cancel without marking consumed until ALL `chain_len` ops push cleanly!
                let pc_match = self
                    .pre_cancels
                    .as_slice()
                    .iter()
                    .position(|pc| !pc.consumed && pc.sq_seq == seq);
                let was_pre_cancelled = pc_match.is_some();
                chain_pre_cancel_indices
                    .try_push(pc_match, budget)
                    .map_err(|_| RingError::OutOfMemory)?;

                if self
                    .ops
                    .try_push(
                        OpRecord {
                            id: op_id,
                            generation: 1,
                            sq_seq: seq,
                            user_data: sqe.user_data,
                            op: sqe.op,
                            effective_region: eff_reg,
                            is_multishot: is_ms,
                            credits_granted: init_credits,
                            credits_remaining: init_credits,
                            progress_emitted: 0,
                            terminal_emitted: false,
                            terminal_count: 0,
                            pre_cancelled: was_pre_cancelled,
                            dispatched: false,
                            linked_next,
                            lifecycle: if offset == 0 {
                                OpLifecycle::Active
                            } else {
                                OpLifecycle::WaitingLink
                            },
                        },
                        budget,
                    )
                    .is_err()
                {
                    // Atomic rollback of partial chain on OOM!
                    for _ in 0..offset {
                        let _ = self.ops.pop();
                    }
                    return Err(RingError::OutOfMemory);
                }
            }

            // All `chain_len` records pushed cleanly: commit reservations, pre-cancel flags, & sq_head!
            for pc_opt in chain_pre_cancel_indices.as_slice() {
                if let Some(pc_i) = *pc_opt
                    && let Some(pc) = self.pre_cancels.get_mut(pc_i)
                {
                    pc.consumed = true;
                    pre_cancelled += 1;
                }
            }
            self.reserved_terminal_cqes += chain_len;
            self.header.sq_head = self.header.sq_head.wrapping_add(chain_len as u32);
            admitted += chain_len;

            // Now kick off the chain head (handles both normal dispatch and pre-cancel cascade cleanly!).
            self.dispatch_op_if_ready(OpId(first_op_idx), cpu_id, budget)?;
            cursor = chain_end + 1;
        }

        Ok(EnterOutcome {
            admitted,
            pre_cancelled,
            stopped_by_ring_full,
        })
    }

    fn dispatch_op_if_ready(
        &mut self,
        op_id: OpId,
        cpu_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), RingError> {
        let (is_pre_cancelled, own_sq_seq, op_kind) = {
            let rec = self.ops.get_mut(op_id.0).ok_or(RingError::StaleOperation)?;
            if rec.terminal_emitted || rec.dispatched {
                return Ok(());
            }
            if rec.pre_cancelled {
                (true, rec.sq_seq, rec.op)
            } else {
                rec.lifecycle = OpLifecycle::Active;
                rec.dispatched = true;
                (false, rec.sq_seq, rec.op)
            }
        };
        if is_pre_cancelled {
            // Dispatch NOTHING; emit exactly one terminal Cancelled CQE (cascades any linked tail)!
            return self.complete_op(op_id, cpu_id, CqeStatus::Cancelled, 0, budget);
        }
        match op_kind {
            SqeOp::Nop => {
                self.complete_op(op_id, cpu_id, CqeStatus::Ok, 0, budget)?;
            }
            SqeOp::ReadRegisteredBuf { buf_slot, buf_gen } => {
                let claimable = self
                    .reg_bufs
                    .as_slice()
                    .get(buf_slot)
                    .is_some_and(|s| s.generation == buf_gen && s.state == RegBufState::Free);
                if claimable {
                    if let Some(slot) = self.reg_bufs.get_mut(buf_slot) {
                        slot.state = RegBufState::InFlight(op_id);
                    }
                } else {
                    self.complete_op(op_id, cpu_id, CqeStatus::FaultDenied, 0, budget)?;
                }
            }
            SqeOp::AddCredits {
                target_op_id,
                target_op_gen,
                delta,
            } => {
                let st = match self.add_credits(target_op_id, target_op_gen, delta) {
                    Ok(_) => CqeStatus::Ok,
                    Err(_) => CqeStatus::InvalidOperand,
                };
                self.complete_op(op_id, cpu_id, st, 0, budget)?;
            }
            SqeOp::CancelBySeq {
                target_ring_gen,
                target_seq,
            } => {
                let st = if target_ring_gen == self.header.ring_generation
                    && target_seq == own_sq_seq
                {
                    CqeStatus::InvalidOperand
                } else {
                    match self.cancel_position(target_ring_gen, target_seq, cpu_id, budget) {
                        Ok(_) => CqeStatus::Ok,
                        Err(_) => CqeStatus::InvalidOperand,
                    }
                };
                self.complete_op(op_id, cpu_id, st, 0, budget)?;
            }
            SqeOp::TimerOneShot { deadline_ns } if deadline_ns <= self.now_ns => {
                self.complete_op(op_id, cpu_id, CqeStatus::TimedOut, deadline_ns, budget)?;
            }
            SqeOp::WaitTimed { deadline_ns, .. } if deadline_ns <= self.now_ns => {
                self.complete_op(op_id, cpu_id, CqeStatus::TimedOut, deadline_ns, budget)?;
            }
            _ => {}
        }
        Ok(())
    }

    fn push_cqe(&mut self, cqe: Cqe, budget: &mut AllocBudget) -> Result<(), RingError> {
        // Append history FIRST so OOM never mutates `cq_slots` or `header.cq_tail`!
        self.cqe_history
            .try_push(cqe, budget)
            .map_err(|_| RingError::OutOfMemory)?;
        let slot = ring_slot(self.header.cq_tail, self.header.cq_capacity);
        if let Some(cell) = self.cq_slots.get_mut(slot) {
            *cell = cqe;
        }
        self.header.cq_tail = self.header.cq_tail.wrapping_add(1);
        Ok(())
    }

    /// Emit one ordered multishot progress CQE (`fos-mw0o`, `FOS-INV-28`).
    /// Never steals from `reserved_terminal_cqes` and rolls back cleanly on OOM!
    pub fn emit_multishot_progress(
        &mut self,
        op_id: OpId,
        cpu_id: u32,
        value: u64,
        budget: &mut AllocBudget,
    ) -> Result<u32, RingError> {
        // Check free non-reserved CQE space first so progress NEVER steals terminal reservations!
        if self.free_cqe_slots() == 0 {
            return Err(RingError::CqeProgressBackpressure);
        }
        let (user_data, sq_seq, next_seq) = {
            let op = self
                .ops
                .as_slice()
                .get(op_id.0)
                .ok_or(RingError::StaleOperation)?;
            if !op.is_multishot || op.terminal_emitted {
                return Err(RingError::StaleOperation);
            }
            if op.credits_remaining == 0 {
                return Err(RingError::NoCreditsRemaining);
            }
            (op.user_data, op.sq_seq, op.progress_emitted + 1)
        };
        // Push CQE BEFORE mutating op credits/progress so OOM leaves ledger 100% consistent!
        self.push_cqe(
            Cqe {
                user_data,
                op_id: Some(op_id),
                sq_seq,
                status: CqeStatus::Ok,
                flags: CQE_FLAG_MORE,
                value,
                progress_seq: next_seq,
                completed_on_cpu: cpu_id,
            },
            budget,
        )?;
        if let Some(op) = self.ops.get_mut(op_id.0) {
            op.credits_remaining -= 1;
            op.progress_emitted = next_seq;
        }
        Ok(next_seq)
    }

    /// Emit the single terminal CQE for `op_id` (`FOS-INV-28`), consuming its pre-reserved terminal
    /// slot (succeeds even under 100% ordinary CQE saturation!) and advancing/cascading `LINK` chains!
    pub fn complete_op(
        &mut self,
        op_id: OpId,
        cpu_id: u32,
        status: CqeStatus,
        value: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), RingError> {
        let (user_data, sq_seq, linked_next, op_kind) = {
            let op = self
                .ops
                .as_slice()
                .get(op_id.0)
                .ok_or(RingError::StaleOperation)?;
            if op.terminal_emitted {
                return Err(RingError::AlreadyCompleted);
            }
            (op.user_data, op.sq_seq, op.linked_next, op.op)
        };
        // Push CQE FIRST so OOM never mutates op terminal state or `reserved_terminal_cqes`!
        self.push_cqe(
            Cqe {
                user_data,
                op_id: Some(op_id),
                sq_seq,
                status,
                flags: 0,
                value,
                progress_seq: 0,
                completed_on_cpu: cpu_id,
            },
            budget,
        )?;
        if let Some(op) = self.ops.get_mut(op_id.0) {
            op.terminal_emitted = true;
            op.terminal_count += 1;
            op.generation += 1;
            op.lifecycle = OpLifecycle::Terminal(status);
        }
        self.reserved_terminal_cqes = self.reserved_terminal_cqes.saturating_sub(1);

        // If a ReadRegisteredBuf op was cancelled/errored while still InFlight, release its buffer slot
        // (bumping generation) so cancelled I/O never leaks a registered buffer!
        if status != CqeStatus::Ok
            && let SqeOp::ReadRegisteredBuf { buf_slot, .. } = op_kind
            && let Some(slot) = self.reg_bufs.get_mut(buf_slot)
            && slot.state == RegBufState::InFlight(op_id)
        {
            slot.generation += 1;
            slot.state = RegBufState::Free;
        }

        if let Some(next_id) = linked_next {
            if status == CqeStatus::Ok {
                self.dispatch_op_if_ready(next_id, cpu_id, budget)?;
            } else if self
                .ops
                .as_slice()
                .get(next_id.0)
                .is_some_and(|op| !op.terminal_emitted)
            {
                // Linked chain broken: cascade Cancelled terminal without dispatching!
                self.complete_op(next_id, cpu_id, CqeStatus::Cancelled, 0, budget)?;
            }
        }
        Ok(())
    }

    /// Advance monotonic clock: expires pending `TimerOneShot` and `WaitTimed` ops (`fos-mw0o`).
    pub fn advance_clock(
        &mut self,
        new_now_ns: u64,
        cpu_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<usize, RingError> {
        if new_now_ns > self.now_ns {
            self.now_ns = new_now_ns;
        }
        let mut fired = 0usize;
        for i in 0..self.ops.len() {
            let due = {
                let op = &self.ops.as_slice()[i];
                if op.terminal_emitted || !matches!(op.lifecycle, OpLifecycle::Active) {
                    false
                } else {
                    match op.op {
                        SqeOp::TimerOneShot { deadline_ns }
                        | SqeOp::WaitTimed { deadline_ns, .. } => deadline_ns <= self.now_ns,
                        _ => false,
                    }
                }
            };
            if due {
                self.complete_op(OpId(i), cpu_id, CqeStatus::TimedOut, self.now_ns, budget)?;
                fired += 1;
            }
        }
        Ok(fired)
    }

    /// Close ring before region reaches `Closed`: cancels every remaining active op into its
    /// reserved terminal CQE slot (`FOS-INV-28` completion census at region close!).
    pub fn close_and_drain(
        &mut self,
        cpu_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<usize, RingError> {
        self.closed = true;
        self.header.close_generation += 1;
        let mut cancelled = 0usize;
        for i in 0..self.ops.len() {
            let still_live = !self.ops.as_slice()[i].terminal_emitted;
            if still_live {
                self.complete_op(OpId(i), cpu_id, CqeStatus::Cancelled, 0, budget)?;
                cancelled += 1;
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

    /// Independent `FOS-INV-28` exactly-once completion, ordering, credit-bound, and CQE-reservation
    /// conservation oracle!
    pub fn verify_invariants(&self, require_all_terminal: bool) -> Result<(), RingError> {
        // 1. CQE reservation conservation: unread + reserved <= capacity!
        let cap = self.header.cq_capacity as usize;
        if self.unread_cqes() + self.reserved_terminal_cqes > cap {
            return Err(RingError::InvariantViolation(
                "unread + reserved_terminal_cqes exceeded cq_capacity",
            ));
        }
        let expected_reserved = self
            .ops
            .as_slice()
            .iter()
            .filter(|o| !o.terminal_emitted)
            .count();
        if expected_reserved != self.reserved_terminal_cqes {
            return Err(RingError::InvariantViolation(
                "reserved_terminal_cqes diverged from active ops count",
            ));
        }

        // 2. Per-op `FOS-INV-28` checks against independent CQE history!
        for op in self.ops.as_slice() {
            let mut seen_progress = 0u32;
            let mut seen_terminal = 0u32;
            for cqe in self.cqe_history.as_slice() {
                if cqe.op_id != Some(op.id) {
                    continue;
                }
                if cqe.is_progress() {
                    if !op.is_multishot {
                        return Err(RingError::InvariantViolation(
                            "non-multishot op emitted progress CQE",
                        ));
                    }
                    if seen_terminal > 0 {
                        return Err(RingError::InvariantViolation(
                            "progress CQE emitted AFTER terminal CQE",
                        ));
                    }
                    seen_progress += 1;
                    if cqe.progress_seq != seen_progress {
                        return Err(RingError::InvariantViolation(
                            "out-of-order multishot progress CQE",
                        ));
                    }
                } else {
                    seen_terminal += 1;
                }
            }
            if seen_progress != op.progress_emitted || seen_progress > op.credits_granted {
                return Err(RingError::InvariantViolation(
                    "multishot progress exceeded credits or diverged from op ledger",
                ));
            }
            if seen_terminal != op.terminal_count || seen_terminal > 1 {
                return Err(RingError::InvariantViolation(
                    "op violated exactly-once terminal CQE (FOS-INV-28)",
                ));
            }
            if require_all_terminal && seen_terminal != 1 {
                return Err(RingError::InvariantViolation(
                    "region closed with unterminated ring op (FOS-INV-28)",
                ));
            }
        }
        Ok(())
    }
}
