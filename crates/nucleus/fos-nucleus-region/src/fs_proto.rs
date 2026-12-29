//! `STO.04 G1` (`fos-2rsi5`: `fos-9zk6`, `fos-l2xr`, `fos-az9f`, `fos-vac5`,
//! `fos-j88i`, `fos-23an`):
//! Filesystem-server protocol (`§18.5`, `§9.8`, `DEC-77`, `FOS-INV-16`,
//! `FOS-INV-31`, `FOS-INV-50`):
//! - Mount-owned shared decision table keyed by `(mount_gen, server_gen, slot_id,
//!   slot_gen, request_id)` where Nucleus is the exclusive writer (`DEC-77`).
//! - Recycling a staging slot bumps `slot_gen`; delivering a predecessor's
//!   `Prepared(staging_ref)` is strictly rejected without settling the active
//!   request (`fos-9zk6`).
//! - Frozen `StagingRef` binds invalidation set, delta, reply, and checksum in
//!   mount-owned protected storage; attempting to alter the frozen invalidation
//!   set before publication fails closed without changing the visible namespace
//!   or emitting notifications (`fos-l2xr`).
//! - Single-CAS linearization point (`Pending -> Committed` vs `Pending -> Aborted`)
//!   across forced close on either side of `commit_cas`: exactly one outcome, zero
//!   late mutation on abort, zero duplicate application on resume (`fos-az9f`).
//! - Out-of-order shard verdicts (`n+1` before `n`) park without letting
//!   `applied_lsn` or `sync_through` cross the gap, then drain contiguously and
//!   apply each LSN exactly once (`fos-vac5`).
//! - Cache lookup misses carry `min_visible_lsn`; when `applied_lsn < min_visible_lsn`
//!   the miss parks (`WaitVisibleLsn`) and NEVER installs a stale negative cache
//!   entry (`fos-j88i`).
//! - Generation-bound §9.8 write-back tickets (`staged >= visible >= durable`),
//!   sticky write-back errors (`FOS-INV-31`), independent vs atomic `MetaBatch`,
//!   and G1 fail-stop server reconciliation.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FsProtoError {
    OutOfMemory,
    InvalidConfig,
    InvalidSlot,
    SlotNotFree,
    SlotNotPending,
    StaleSlotGeneration,
    StaleServerGeneration,
    FrozenDeltaMutated,
    BaseVersionConflict,
    AlreadyCommitted,
    AlreadyAborted,
    AlreadyApplied,
    UnknownLsn,
    GapBlocksSync,
    WaitVisibleLsn(u64),
    StaleWriteTicket,
    ServerFenced,
    NodeNotFound,
    InvariantViolation(&'static str),
}

/// Namespace mutation captured in a frozen `StagingRef`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MutationKind {
    Create {
        name_hash: u64,
        inode_id: u64,
    },
    Unlink {
        name_hash: u64,
    },
    Rename {
        old_name_hash: u64,
        new_name_hash: u64,
        inode_id: u64,
    },
    MetaBatchAtomic {
        ops_count: u16,
        root_hash: u64,
    },
}

/// Deterministic integrity checksum over all fields of a frozen `StagingRef`.
#[allow(clippy::too_many_arguments)]
pub fn compute_staging_checksum(
    mount_gen: u64,
    server_gen: u64,
    slot_id: u16,
    slot_gen: u64,
    request_id: u64,
    base_version: u64,
    kind: MutationKind,
    invalidation_digest: u64,
    reply_code: i32,
    content_digest: u64,
) -> u64 {
    let (tag, a, b, c) = match kind {
        MutationKind::Create {
            name_hash,
            inode_id,
        } => (1u64, name_hash, inode_id, 0u64),
        MutationKind::Unlink { name_hash } => (2u64, name_hash, 0u64, 0u64),
        MutationKind::Rename {
            old_name_hash,
            new_name_hash,
            inode_id,
        } => (3u64, old_name_hash, new_name_hash, inode_id),
        MutationKind::MetaBatchAtomic {
            ops_count,
            root_hash,
        } => (4u64, u64::from(ops_count), root_hash, 0u64),
    };
    let inputs = [
        mount_gen,
        server_gen,
        u64::from(slot_id),
        slot_gen,
        request_id,
        base_version,
        tag,
        a,
        b,
        c,
        invalidation_digest,
        reply_code as u64,
        content_digest,
    ];
    let mut h: u64 = 0x9E37_79B9_7F4A_7C15;
    for v in inputs {
        h ^= v.wrapping_add(0xBF58_476D_1CE4_E5B9);
        h = h.rotate_left(27).wrapping_mul(0x94D0_49BB_1331_11EB);
    }
    h ^ (h >> 31)
}

/// Detached immutable preparation reference frozen before publication (`DEC-77`, `fos-l2xr`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagingRef {
    pub mount_gen: u64,
    pub server_gen: u64,
    pub slot_id: u16,
    pub slot_gen: u64,
    pub request_id: u64,
    pub base_version: u64,
    pub kind: MutationKind,
    pub invalidation_digest: u64,
    pub reply_code: i32,
    pub content_digest: u64,
    pub frozen_checksum: u64,
}

impl StagingRef {
    #[allow(clippy::too_many_arguments)]
    pub fn freeze(
        mount_gen: u64,
        server_gen: u64,
        slot_id: u16,
        slot_gen: u64,
        request_id: u64,
        base_version: u64,
        kind: MutationKind,
        invalidation_digest: u64,
        reply_code: i32,
        content_digest: u64,
    ) -> Self {
        let frozen_checksum = compute_staging_checksum(
            mount_gen,
            server_gen,
            slot_id,
            slot_gen,
            request_id,
            base_version,
            kind,
            invalidation_digest,
            reply_code,
            content_digest,
        );
        Self {
            mount_gen,
            server_gen,
            slot_id,
            slot_gen,
            request_id,
            base_version,
            kind,
            invalidation_digest,
            reply_code,
            content_digest,
            frozen_checksum,
        }
    }

    pub fn verify_checksum(&self) -> bool {
        self.frozen_checksum
            == compute_staging_checksum(
                self.mount_gen,
                self.server_gen,
                self.slot_id,
                self.slot_gen,
                self.request_id,
                self.base_version,
                self.kind,
                self.invalidation_digest,
                self.reply_code,
                self.content_digest,
            )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Free,
    Pending {
        request_id: u64,
        server_gen: u64,
        shard_id: u16,
        staged: Option<StagingRef>,
    },
    Committed {
        request_id: u64,
        lsn: u64,
        staging: StagingRef,
    },
    Aborted {
        request_id: u64,
    },
}

/// Mount-owned kernel decision slot (`DEC-77`, `FOS-INV-50`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecisionSlot {
    pub slot_id: u16,
    pub slot_gen: u64,
    pub state: SlotState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommittedEntry {
    pub lsn: u64,
    pub shard_id: u16,
    pub staging: StagingRef,
    pub applied: bool,
    pub apply_count: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceEntry {
    pub name_hash: u64,
    pub inode_id: u64,
    pub created_lsn: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NegativeCacheEntry {
    pub name_hash: u64,
    pub observed_lsn: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProtocolNotification {
    pub lsn: u64,
    pub request_id: u64,
    pub invalidation_digest: u64,
}

/// Per-node write-back epoch & sticky error tracker (`§9.8`, `FOS-INV-16`, `FOS-INV-31`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeWriteState {
    pub node_id: u64,
    pub node_gen: u64,
    pub frame_gen: u64,
    pub staged_epoch: u64,
    pub visible_epoch: u64,
    pub durable_epoch: u64,
    pub dirty: bool,
    pub open_holders: u32,
    pub sticky_error: Option<u32>,
    pub holders_pending_err: u32,
}

/// Generation-bound §9.8 write-back ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteTicket {
    pub ticket_id: u64,
    pub mount_gen: u64,
    pub server_gen: u64,
    pub node_id: u64,
    pub node_gen: u64,
    pub frame_gen: u64,
    pub range_start: u64,
    pub range_len: u64,
    pub staged_epoch: u64,
    pub settled: bool,
    pub failed: bool,
}

/// `STO.04 G1` Filesystem-Server Protocol Mount State (`DEC-77`, `FOS-INV-16/31/50`).
pub struct FsProtoMount {
    mount_gen: u64,
    server_gen: u64,
    server_fenced: bool,
    direct_layouts_active: u32,
    namespace_version: u64,
    committed_lsn: u64,
    applied_lsn: u64,
    durable_lsn: u64,
    next_ticket_id: u64,
    slots: FallibleVec<DecisionSlot>,
    committed_log: FallibleVec<CommittedEntry>,
    pending_verdicts: FallibleVec<u64>,
    applied_namespace: FallibleVec<NamespaceEntry>,
    negative_cache: FallibleVec<NegativeCacheEntry>,
    notifications: FallibleVec<ProtocolNotification>,
    nodes: FallibleVec<NodeWriteState>,
    tickets: FallibleVec<WriteTicket>,
}

impl FsProtoMount {
    pub fn try_new(
        mount_gen: u64,
        num_slots: u16,
        budget: &mut AllocBudget,
    ) -> Result<Self, FsProtoError> {
        if mount_gen == 0 || num_slots == 0 {
            return Err(FsProtoError::InvalidConfig);
        }
        let n = usize::from(num_slots);
        let mut slots =
            FallibleVec::try_with_capacity(n, budget).map_err(|_| FsProtoError::OutOfMemory)?;
        for i in 0..n {
            slots
                .try_push(
                    DecisionSlot {
                        slot_id: i as u16,
                        slot_gen: 1,
                        state: SlotState::Free,
                    },
                    budget,
                )
                .map_err(|_| FsProtoError::OutOfMemory)?;
        }
        Ok(Self {
            mount_gen,
            server_gen: 1,
            server_fenced: false,
            direct_layouts_active: 0,
            namespace_version: 1,
            committed_lsn: 0,
            applied_lsn: 0,
            durable_lsn: 0,
            next_ticket_id: 1,
            slots,
            committed_log: FallibleVec::new(),
            pending_verdicts: FallibleVec::new(),
            applied_namespace: FallibleVec::new(),
            negative_cache: FallibleVec::new(),
            notifications: FallibleVec::new(),
            nodes: FallibleVec::new(),
            tickets: FallibleVec::new(),
        })
    }

    pub const fn mount_gen(&self) -> u64 {
        self.mount_gen
    }

    pub const fn server_gen(&self) -> u64 {
        self.server_gen
    }

    pub const fn server_fenced(&self) -> bool {
        self.server_fenced
    }

    pub const fn namespace_version(&self) -> u64 {
        self.namespace_version
    }

    pub const fn committed_lsn(&self) -> u64 {
        self.committed_lsn
    }

    pub const fn applied_lsn(&self) -> u64 {
        self.applied_lsn
    }

    pub const fn durable_lsn(&self) -> u64 {
        self.durable_lsn
    }

    pub fn slot(&self, slot_id: u16) -> Option<DecisionSlot> {
        self.slots.get(usize::from(slot_id)).copied()
    }

    pub fn notifications(&self) -> &[ProtocolNotification] {
        self.notifications.as_slice()
    }

    pub fn committed_entries(&self) -> &[CommittedEntry] {
        self.committed_log.as_slice()
    }

    pub fn negative_cache(&self) -> &[NegativeCacheEntry] {
        self.negative_cache.as_slice()
    }

    pub fn applied_lookup(&self, name_hash: u64) -> Option<u64> {
        self.applied_namespace
            .as_slice()
            .iter()
            .find(|e| e.name_hash == name_hash)
            .map(|e| e.inode_id)
    }

    pub fn node_state(&self, node_id: u64) -> Option<NodeWriteState> {
        self.nodes
            .as_slice()
            .iter()
            .find(|n| n.node_id == node_id)
            .copied()
    }

    fn evict_negative_cache(&mut self, name_hash: u64) {
        let mut i = 0usize;
        while i < self.negative_cache.len() {
            if self.negative_cache.as_slice()[i].name_hash == name_hash {
                let _removed = self
                    .negative_cache
                    .try_swap_remove(i)
                    .expect("loop bound i < negative_cache.len()");
            } else {
                i += 1;
            }
        }
    }

    /// Seed an existing namespace entry prior to protocol mutations (e.g. target of `Rename`).
    pub fn seed_namespace_entry(
        &mut self,
        name_hash: u64,
        inode_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), FsProtoError> {
        if self.applied_lookup(name_hash).is_some() {
            return Err(FsProtoError::InvalidConfig);
        }
        self.applied_namespace
            .try_push(
                NamespaceEntry {
                    name_hash,
                    inode_id,
                    created_lsn: 0,
                },
                budget,
            )
            .map_err(|_| FsProtoError::OutOfMemory)?;
        self.evict_negative_cache(name_hash);
        Ok(())
    }

    /// Reserve a free decision slot for a new namespace mutation (`Free -> Pending`).
    pub fn reserve_slot(
        &mut self,
        slot_id: u16,
        request_id: u64,
        shard_id: u16,
    ) -> Result<u64, FsProtoError> {
        if self.server_fenced {
            return Err(FsProtoError::ServerFenced);
        }
        let Some(slot) = self.slots.get_mut(usize::from(slot_id)) else {
            return Err(FsProtoError::InvalidSlot);
        };
        if !matches!(slot.state, SlotState::Free) {
            return Err(FsProtoError::SlotNotFree);
        }
        slot.state = SlotState::Pending {
            request_id,
            server_gen: self.server_gen,
            shard_id,
            staged: None,
        };
        Ok(slot.slot_gen)
    }

    /// Recycle a settled (`Committed` or `Aborted`) decision slot, incrementing `slot_gen`
    /// monotonically so predecessor `Prepared` references are strictly rejected (`fos-9zk6`).
    pub fn recycle_slot(&mut self, slot_id: u16) -> Result<u64, FsProtoError> {
        let Some(slot) = self.slots.get_mut(usize::from(slot_id)) else {
            return Err(FsProtoError::InvalidSlot);
        };
        match slot.state {
            SlotState::Committed { .. } | SlotState::Aborted { .. } => {
                slot.slot_gen = slot
                    .slot_gen
                    .checked_add(1)
                    .ok_or(FsProtoError::InvalidConfig)?;
                slot.state = SlotState::Free;
                Ok(slot.slot_gen)
            }
            SlotState::Free | SlotState::Pending { .. } => Err(FsProtoError::SlotNotFree),
        }
    }

    /// Submit a frozen `Prepared(staging_ref)` from `ffsd` into mount-owned protected storage.
    /// Rejects stale `server_gen`, stale recycled `slot_gen` (`fos-9zk6`), or tampered checksums
    /// (`fos-l2xr`) WITHOUT settling or disturbing the current `Pending` request!
    pub fn submit_prepared(&mut self, staging: StagingRef) -> Result<(), FsProtoError> {
        if self.server_fenced || staging.server_gen != self.server_gen {
            return Err(FsProtoError::StaleServerGeneration);
        }
        if staging.mount_gen != self.mount_gen {
            return Err(FsProtoError::StaleSlotGeneration);
        }
        let Some(slot) = self.slots.get_mut(usize::from(staging.slot_id)) else {
            return Err(FsProtoError::InvalidSlot);
        };
        if slot.slot_gen != staging.slot_gen {
            return Err(FsProtoError::StaleSlotGeneration);
        }
        if !staging.verify_checksum() {
            return Err(FsProtoError::FrozenDeltaMutated);
        }
        match &mut slot.state {
            SlotState::Pending {
                request_id,
                server_gen,
                staged,
                ..
            } => {
                if *request_id != staging.request_id || *server_gen != staging.server_gen {
                    return Err(FsProtoError::StaleSlotGeneration);
                }
                if staged.is_some() {
                    // Attempting to replace/alter an already-frozen delta before publication!
                    return Err(FsProtoError::FrozenDeltaMutated);
                }
                *staged = Some(staging);
                Ok(())
            }
            SlotState::Committed { .. } => Err(FsProtoError::AlreadyCommitted),
            SlotState::Aborted { .. } => Err(FsProtoError::AlreadyAborted),
            SlotState::Free => Err(FsProtoError::SlotNotPending),
        }
    }

    /// `fos-l2xr`: Explicitly reject any attempt to alter a frozen delta's invalidation set
    /// before publication, leaving the visible namespace and notifications untouched!
    pub fn attempt_alter_frozen_invalidation(
        &self,
        slot_id: u16,
        slot_gen: u64,
        new_invalidation_digest: u64,
    ) -> Result<(), FsProtoError> {
        let Some(slot) = self.slots.get(usize::from(slot_id)) else {
            return Err(FsProtoError::InvalidSlot);
        };
        if slot.slot_gen != slot_gen {
            return Err(FsProtoError::StaleSlotGeneration);
        }
        match slot.state {
            SlotState::Pending {
                staged: Some(_), ..
            } => {
                let _ = new_invalidation_digest;
                Err(FsProtoError::FrozenDeltaMutated)
            }
            _ => Err(FsProtoError::SlotNotPending),
        }
    }

    /// Single-CAS commit linearization (`Pending -> Committed(staging_ref, lsn)`) (`DEC-77`,
    /// `FOS-INV-50`, `fos-az9f`, `fos-l2xr`).
    /// Atomically verifies `slot_gen`, `server_gen`, frozen invalidation digest, and base version,
    /// assigns the next contiguous mount namespace LSN, and publishes the verdict + notification.
    pub fn commit_cas(
        &mut self,
        slot_id: u16,
        slot_gen: u64,
        request_id: u64,
        expected_invalidation_digest: u64,
        budget: &mut AllocBudget,
    ) -> Result<(u64, i32), FsProtoError> {
        let Some(slot_copy) = self.slots.get(usize::from(slot_id)).copied() else {
            return Err(FsProtoError::InvalidSlot);
        };
        if slot_copy.slot_gen != slot_gen {
            return Err(FsProtoError::StaleSlotGeneration);
        }
        let (shard_id, staging) = match slot_copy.state {
            SlotState::Aborted { .. } => return Err(FsProtoError::AlreadyAborted),
            SlotState::Committed { .. } => return Err(FsProtoError::AlreadyCommitted),
            SlotState::Free => return Err(FsProtoError::SlotNotPending),
            SlotState::Pending {
                request_id: req,
                server_gen,
                shard_id,
                staged,
            } => {
                if req != request_id {
                    return Err(FsProtoError::StaleSlotGeneration);
                }
                if self.server_fenced || server_gen != self.server_gen {
                    return Err(FsProtoError::StaleServerGeneration);
                }
                let Some(sref) = staged else {
                    return Err(FsProtoError::SlotNotPending);
                };
                if !sref.verify_checksum()
                    || sref.invalidation_digest != expected_invalidation_digest
                {
                    return Err(FsProtoError::FrozenDeltaMutated);
                }
                if sref.base_version != self.namespace_version {
                    return Err(FsProtoError::BaseVersionConflict);
                }
                (shard_id, sref)
            }
        };

        let next_lsn = self
            .committed_lsn
            .checked_add(1)
            .ok_or(FsProtoError::InvalidConfig)?;

        // Stage fallible pushes BEFORE mutating `slot.state` or `committed_lsn` (OOM atomic!).
        self.committed_log
            .try_push(
                CommittedEntry {
                    lsn: next_lsn,
                    shard_id,
                    staging,
                    applied: false,
                    apply_count: 0,
                },
                budget,
            )
            .map_err(|_| FsProtoError::OutOfMemory)?;
        if self
            .notifications
            .try_push(
                ProtocolNotification {
                    lsn: next_lsn,
                    request_id,
                    invalidation_digest: staging.invalidation_digest,
                },
                budget,
            )
            .is_err()
        {
            let _ = self.committed_log.pop();
            return Err(FsProtoError::OutOfMemory);
        }

        // Linearization commit point!
        self.committed_lsn = next_lsn;
        self.namespace_version = self.namespace_version.saturating_add(1);
        if let Some(slot_mut) = self.slots.get_mut(usize::from(slot_id)) {
            slot_mut.state = SlotState::Committed {
                request_id,
                lsn: next_lsn,
                staging,
            };
        }
        // Invalidate any cached negative entry for a newly created/renamed/batched target name!
        let target_name = match staging.kind {
            MutationKind::Create { name_hash, .. } => Some(name_hash),
            MutationKind::Rename { new_name_hash, .. } => Some(new_name_hash),
            MutationKind::MetaBatchAtomic { root_hash, .. } => Some(root_hash),
            MutationKind::Unlink { .. } => None,
        };
        if let Some(nh) = target_name {
            self.evict_negative_cache(nh);
        }
        Ok((next_lsn, staging.reply_code))
    }

    /// Competing cancellation / forced-close CAS (`Pending -> Aborted`) (`DEC-77`, `fos-az9f`).
    /// Consumes ZERO LSN, publishes ZERO delta, emits ZERO notifications, and cannot overwrite
    /// an already-committed decision!
    pub fn abort_cas(
        &mut self,
        slot_id: u16,
        slot_gen: u64,
        request_id: u64,
    ) -> Result<(), FsProtoError> {
        let Some(slot) = self.slots.get_mut(usize::from(slot_id)) else {
            return Err(FsProtoError::InvalidSlot);
        };
        if slot.slot_gen != slot_gen {
            return Err(FsProtoError::StaleSlotGeneration);
        }
        match slot.state {
            SlotState::Committed { .. } => Err(FsProtoError::AlreadyCommitted),
            SlotState::Aborted { .. } => Err(FsProtoError::AlreadyAborted),
            SlotState::Free => Err(FsProtoError::SlotNotPending),
            SlotState::Pending {
                request_id: req, ..
            } => {
                if req != request_id {
                    return Err(FsProtoError::StaleSlotGeneration);
                }
                slot.state = SlotState::Aborted { request_id };
                Ok(())
            }
        }
    }

    fn apply_mutation_to_namespace(
        &mut self,
        lsn: u64,
        kind: MutationKind,
        budget: &mut AllocBudget,
    ) -> Result<(), FsProtoError> {
        match kind {
            MutationKind::Create {
                name_hash,
                inode_id,
            } => {
                if let Some(pos) = self
                    .applied_namespace
                    .as_slice()
                    .iter()
                    .position(|e| e.name_hash == name_hash)
                {
                    if let Some(em) = self.applied_namespace.get_mut(pos) {
                        em.inode_id = inode_id;
                        em.created_lsn = lsn;
                    }
                } else {
                    self.applied_namespace
                        .try_push(
                            NamespaceEntry {
                                name_hash,
                                inode_id,
                                created_lsn: lsn,
                            },
                            budget,
                        )
                        .map_err(|_| FsProtoError::OutOfMemory)?;
                }
                self.evict_negative_cache(name_hash);
            }
            MutationKind::Unlink { name_hash } => {
                if let Some(pos) = self
                    .applied_namespace
                    .as_slice()
                    .iter()
                    .position(|e| e.name_hash == name_hash)
                {
                    let _removed = self
                        .applied_namespace
                        .try_swap_remove(pos)
                        .expect("applied_namespace index returned by position() is in bounds");
                }
            }
            MutationKind::Rename {
                old_name_hash,
                new_name_hash,
                inode_id,
            } => {
                let old_pos = self
                    .applied_namespace
                    .as_slice()
                    .iter()
                    .position(|e| e.name_hash == old_name_hash);
                let new_pos = self
                    .applied_namespace
                    .as_slice()
                    .iter()
                    .position(|e| e.name_hash == new_name_hash);
                match (old_pos, new_pos) {
                    (Some(op), None) => {
                        if let Some(em) = self.applied_namespace.get_mut(op) {
                            em.name_hash = new_name_hash;
                            em.inode_id = inode_id;
                            em.created_lsn = lsn;
                        }
                    }
                    (Some(op), Some(np)) if op == np => {
                        if let Some(em) = self.applied_namespace.get_mut(op) {
                            em.inode_id = inode_id;
                            em.created_lsn = lsn;
                        }
                    }
                    (Some(op), Some(_)) => {
                        let _removed = self
                            .applied_namespace
                            .try_swap_remove(op)
                            .expect("old-path index returned by position() is in bounds");
                        if let Some(np) = self
                            .applied_namespace
                            .as_slice()
                            .iter()
                            .position(|e| e.name_hash == new_name_hash)
                            && let Some(em) = self.applied_namespace.get_mut(np)
                        {
                            em.inode_id = inode_id;
                            em.created_lsn = lsn;
                        }
                    }
                    (None, Some(np)) => {
                        if let Some(em) = self.applied_namespace.get_mut(np) {
                            em.inode_id = inode_id;
                            em.created_lsn = lsn;
                        }
                    }
                    (None, None) => {
                        self.applied_namespace
                            .try_push(
                                NamespaceEntry {
                                    name_hash: new_name_hash,
                                    inode_id,
                                    created_lsn: lsn,
                                },
                                budget,
                            )
                            .map_err(|_| FsProtoError::OutOfMemory)?;
                    }
                }
                self.evict_negative_cache(new_name_hash);
            }
            MutationKind::MetaBatchAtomic { root_hash, .. } => {
                if let Some(pos) = self
                    .applied_namespace
                    .as_slice()
                    .iter()
                    .position(|e| e.name_hash == root_hash)
                {
                    if let Some(em) = self.applied_namespace.get_mut(pos) {
                        em.created_lsn = lsn;
                    }
                } else {
                    self.applied_namespace
                        .try_push(
                            NamespaceEntry {
                                name_hash: root_hash,
                                inode_id: lsn,
                                created_lsn: lsn,
                            },
                            budget,
                        )
                        .map_err(|_| FsProtoError::OutOfMemory)?;
                }
                self.evict_negative_cache(root_hash);
            }
        }
        Ok(())
    }

    /// `fos-vac5`: Deliver a committed verdict for `lsn` on `shard_id`.
    /// Out-of-order verdicts (`n+1` before `n`) are parked without advancing `applied_lsn` across
    /// the gap. Once predecessor `n` arrives, contiguous entries drain in strict ascending order,
    /// applying each LSN EXACTLY ONCE! Duplicate delivery is refused (`AlreadyApplied`).
    pub fn deliver_shard_verdict(
        &mut self,
        shard_id: u16,
        lsn: u64,
        budget: &mut AllocBudget,
    ) -> Result<u64, FsProtoError> {
        let Some(pos) = self
            .committed_log
            .as_slice()
            .iter()
            .position(|e| e.lsn == lsn)
        else {
            return Err(FsProtoError::UnknownLsn);
        };
        let entry = self.committed_log.as_slice()[pos];
        if entry.shard_id != shard_id {
            return Err(FsProtoError::InvalidConfig);
        }
        if entry.applied || self.pending_verdicts.as_slice().contains(&lsn) {
            return Err(FsProtoError::AlreadyApplied);
        }
        // Apply immediately when in-order BEFORE touching `pending_verdicts` so OOM never
        // leaves `lsn` wedged in `pending_verdicts` (blocking retries with `AlreadyApplied`).
        // Pre-reserve namespace capacity for the entire contiguous drain run so mid-drain OOM
        // cannot strand already-parked entries after advancing `applied_lsn`.
        if lsn == self.applied_lsn + 1 {
            let mut drain_len = 1usize;
            let mut probe_lsn = lsn + 1;
            while self.pending_verdicts.as_slice().contains(&probe_lsn) {
                drain_len += 1;
                probe_lsn += 1;
            }
            self.applied_namespace
                .try_reserve(drain_len, budget)
                .map_err(|_| FsProtoError::OutOfMemory)?;
            self.apply_mutation_to_namespace(lsn, entry.staging.kind, budget)?;
            if let Some(cm) = self.committed_log.get_mut(pos) {
                cm.applied = true;
                cm.apply_count += 1;
            }
            self.applied_lsn = lsn;
        } else {
            self.pending_verdicts
                .try_push(lsn, budget)
                .map_err(|_| FsProtoError::OutOfMemory)?;
        }

        // Drain contiguous ascending LSNs strictly in order!
        loop {
            let next_lsn = self.applied_lsn + 1;
            let Some(pidx) = self
                .pending_verdicts
                .as_slice()
                .iter()
                .position(|&x| x == next_lsn)
            else {
                break;
            };
            let Some(cidx) = self
                .committed_log
                .as_slice()
                .iter()
                .position(|e| e.lsn == next_lsn)
            else {
                return Err(FsProtoError::InvariantViolation(
                    "pending verdict missing from committed_log",
                ));
            };
            let kind = self.committed_log.as_slice()[cidx].staging.kind;
            self.apply_mutation_to_namespace(next_lsn, kind, budget)?;
            let _removed = self
                .pending_verdicts
                .try_swap_remove(pidx)
                .expect("pending_verdicts index returned by position() is in bounds");
            if let Some(cm) = self.committed_log.get_mut(cidx) {
                cm.applied = true;
                cm.apply_count += 1;
            }
            self.applied_lsn = next_lsn;
        }
        Ok(self.applied_lsn)
    }

    /// `fos-vac5`: Advance durable namespace watermark `durable_lsn` through `target_lsn`.
    /// STRICTLY REFUSES crossing an unapplied LSN gap (`GapBlocksSync`)!
    pub fn sync_through(&mut self, target_lsn: u64) -> Result<u64, FsProtoError> {
        if target_lsn > self.committed_lsn {
            return Err(FsProtoError::UnknownLsn);
        }
        if target_lsn > self.applied_lsn {
            return Err(FsProtoError::GapBlocksSync);
        }
        if target_lsn > self.durable_lsn {
            self.durable_lsn = target_lsn;
        }
        Ok(self.durable_lsn)
    }

    /// `fos-j88i`: Cache lookup miss carrying required `min_visible_lsn`.
    /// If `applied_lsn < min_visible_lsn`, parks cleanly (`Err(WaitVisibleLsn(min_visible_lsn))`)
    /// and NEVER installs a stale negative cache entry!
    pub fn lookup_miss(
        &mut self,
        name_hash: u64,
        min_visible_lsn: u64,
        budget: &mut AllocBudget,
    ) -> Result<Option<u64>, FsProtoError> {
        if self.applied_lsn < min_visible_lsn {
            return Err(FsProtoError::WaitVisibleLsn(min_visible_lsn));
        }
        if let Some(ino) = self.applied_lookup(name_hash) {
            // Remove any older negative entry if present.
            let mut i = 0usize;
            while i < self.negative_cache.len() {
                if self.negative_cache.as_slice()[i].name_hash == name_hash {
                    let _removed = self
                        .negative_cache
                        .try_swap_remove(i)
                        .expect("loop bound i < negative_cache.len()");
                } else {
                    i += 1;
                }
            }
            return Ok(Some(ino));
        }
        if let Some(pos) = self
            .negative_cache
            .as_slice()
            .iter()
            .position(|e| e.name_hash == name_hash)
        {
            if let Some(nm) = self.negative_cache.get_mut(pos) {
                nm.observed_lsn = self.applied_lsn;
            }
        } else {
            self.negative_cache
                .try_push(
                    NegativeCacheEntry {
                        name_hash,
                        observed_lsn: self.applied_lsn,
                    },
                    budget,
                )
                .map_err(|_| FsProtoError::OutOfMemory)?;
        }
        Ok(None)
    }

    /// Register a file node for §9.8 write-back ticket and sticky-error tracking (`FOS-INV-16/31`).
    pub fn register_node(
        &mut self,
        node_id: u64,
        open_holders: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), FsProtoError> {
        if self
            .nodes
            .as_slice()
            .iter()
            .any(|n| n.node_id == node_id)
        {
            return Err(FsProtoError::InvalidConfig);
        }
        self.nodes
            .try_push(
                NodeWriteState {
                    node_id,
                    node_gen: 1,
                    frame_gen: 1,
                    staged_epoch: 0,
                    visible_epoch: 0,
                    durable_epoch: 0,
                    dirty: false,
                    open_holders: open_holders.max(1),
                    sticky_error: None,
                    holders_pending_err: 0,
                },
                budget,
            )
            .map_err(|_| FsProtoError::OutOfMemory)
    }

    pub fn stage_file_write(&mut self, node_id: u64) -> Result<u64, FsProtoError> {
        let Some(pos) = self
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.node_id == node_id)
        else {
            return Err(FsProtoError::NodeNotFound);
        };
        let nm = self.nodes.get_mut(pos).ok_or(FsProtoError::NodeNotFound)?;
        nm.staged_epoch = nm.staged_epoch.saturating_add(1);
        nm.frame_gen = nm.frame_gen.saturating_add(1);
        nm.dirty = true;
        Ok(nm.staged_epoch)
    }

    pub fn issue_write_ticket(
        &mut self,
        node_id: u64,
        range_start: u64,
        range_len: u64,
        budget: &mut AllocBudget,
    ) -> Result<WriteTicket, FsProtoError> {
        if self.server_fenced {
            return Err(FsProtoError::ServerFenced);
        }
        if range_start.checked_add(range_len).is_none() {
            return Err(FsProtoError::InvalidConfig);
        }
        let Some(node) = self.node_state(node_id) else {
            return Err(FsProtoError::NodeNotFound);
        };
        let ticket = WriteTicket {
            ticket_id: self.next_ticket_id,
            mount_gen: self.mount_gen,
            server_gen: self.server_gen,
            node_id,
            node_gen: node.node_gen,
            frame_gen: node.frame_gen,
            range_start,
            range_len,
            staged_epoch: node.staged_epoch,
            settled: false,
            failed: false,
        };
        self.tickets
            .try_push(ticket, budget)
            .map_err(|_| FsProtoError::OutOfMemory)?;
        self.next_ticket_id += 1;
        Ok(ticket)
    }

    /// Truncate a node, bumping `node_gen` to fence all outstanding write-back tickets!
    pub fn truncate_node(&mut self, node_id: u64) -> Result<u64, FsProtoError> {
        let Some(pos) = self
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.node_id == node_id)
        else {
            return Err(FsProtoError::NodeNotFound);
        };
        let nm = self.nodes.get_mut(pos).ok_or(FsProtoError::NodeNotFound)?;
        nm.node_gen = nm.node_gen.saturating_add(1);
        nm.staged_epoch = nm.staged_epoch.saturating_add(1);
        nm.dirty = true;
        Ok(nm.node_gen)
    }

    /// Settle a §9.8 write-back ticket, rejecting stale `server_gen` / `node_gen` / `frame_gen`
    /// without clearing newer dirty data, and latching sticky write-back errors (`FOS-INV-31`)!
    pub fn complete_write_ticket(
        &mut self,
        ticket_id: u64,
        io_error: Option<u32>,
    ) -> Result<(), FsProtoError> {
        let Some(tpos) = self
            .tickets
            .as_slice()
            .iter()
            .position(|t| t.ticket_id == ticket_id)
        else {
            return Err(FsProtoError::StaleWriteTicket);
        };
        let ticket = self.tickets.as_slice()[tpos];
        if ticket.settled
            || ticket.mount_gen != self.mount_gen
            || ticket.server_gen != self.server_gen
        {
            return Err(FsProtoError::StaleWriteTicket);
        }
        let Some(npos) = self
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.node_id == ticket.node_id)
        else {
            return Err(FsProtoError::NodeNotFound);
        };
        let node = self.nodes.as_slice()[npos];
        if ticket.node_gen != node.node_gen || ticket.frame_gen != node.frame_gen {
            return Err(FsProtoError::StaleWriteTicket);
        }
        if let Some(tm) = self.tickets.get_mut(tpos) {
            tm.settled = true;
            tm.failed = io_error.is_some();
        }
        let all_epoch_siblings_ok = self.tickets.as_slice().iter().all(|t| {
            t.mount_gen != ticket.mount_gen
                || t.server_gen != ticket.server_gen
                || t.node_id != ticket.node_id
                || t.node_gen != ticket.node_gen
                || t.frame_gen != ticket.frame_gen
                || t.staged_epoch != ticket.staged_epoch
                || (t.settled && !t.failed)
        });
        let nm = self.nodes.get_mut(npos).ok_or(FsProtoError::NodeNotFound)?;
        if let Some(err_code) = io_error {
            // Sticky write-back error: NEVER drop dirty page as clean (`FOS-INV-31`)!
            nm.sticky_error = Some(err_code);
            nm.holders_pending_err = nm.open_holders.max(1);
            nm.dirty = true;
        } else if all_epoch_siblings_ok {
            if ticket.staged_epoch > nm.visible_epoch {
                nm.visible_epoch = ticket.staged_epoch;
            }
            if ticket.staged_epoch > nm.durable_epoch {
                nm.durable_epoch = ticket.staged_epoch;
            }
            if nm.durable_epoch == nm.staged_epoch && nm.sticky_error.is_none() {
                nm.dirty = false;
            }
        }
        Ok(())
    }

    /// Report a sticky write-back error to one open holder; clears sticky error ONLY after EVERY
    /// affected holder has received it (`FOS-INV-31`).
    pub fn consume_holder_sticky_error(&mut self, node_id: u64) -> Result<Option<u32>, FsProtoError> {
        let Some(npos) = self
            .nodes
            .as_slice()
            .iter()
            .position(|n| n.node_id == node_id)
        else {
            return Err(FsProtoError::NodeNotFound);
        };
        let nm = self.nodes.get_mut(npos).ok_or(FsProtoError::NodeNotFound)?;
        let err = nm.sticky_error;
        if err.is_some() {
            nm.holders_pending_err = nm.holders_pending_err.saturating_sub(1);
            if nm.holders_pending_err == 0 {
                nm.sticky_error = None;
            }
        }
        Ok(err)
    }

    pub fn grant_direct_layout(&mut self) -> Result<(), FsProtoError> {
        if self.server_fenced {
            return Err(FsProtoError::ServerFenced);
        }
        self.direct_layouts_active = self.direct_layouts_active.saturating_add(1);
        Ok(())
    }

    pub const fn direct_layouts_active(&self) -> u32 {
        self.direct_layouts_active
    }

    /// G1 fail-stop server kill at any message boundary (`§18.5`):
    /// revokes direct-read layouts, fences admission, bumps `server_gen`, aborts pending slots
    /// WITHOUT altering committed verdicts or discarding sticky write-back errors!
    pub fn fail_stop_server(&mut self) {
        self.direct_layouts_active = 0;
        self.server_fenced = true;
        self.server_gen = self.server_gen.saturating_add(1);
        for i in 0..self.slots.len() {
            if let Some(sm) = self.slots.get_mut(i)
                && let SlotState::Pending { request_id, .. } = sm.state
            {
                sm.state = SlotState::Aborted { request_id };
            }
        }
    }

    /// Independent `FOS-INV-16`, `FOS-INV-31`, `FOS-INV-50` invariant oracle!
    pub fn verify_invariants(&self) -> Result<(), FsProtoError> {
        if !(self.committed_lsn >= self.applied_lsn && self.applied_lsn >= self.durable_lsn) {
            return Err(FsProtoError::InvariantViolation(
                "namespace frontiers violated committed >= applied >= durable (FOS-INV-50)",
            ));
        }
        // Every committed LSN 1..=committed_lsn appears exactly once; 1..=applied_lsn has apply_count == 1;
        // > applied_lsn has apply_count == 0 and !applied!
        if self.committed_log.len() as u64 != self.committed_lsn {
            return Err(FsProtoError::InvariantViolation(
                "committed_log length diverged from committed_lsn",
            ));
        }
        for (idx, entry) in self.committed_log.as_slice().iter().enumerate() {
            let expected_lsn = (idx as u64) + 1;
            if entry.lsn != expected_lsn {
                return Err(FsProtoError::InvariantViolation(
                    "committed_log LSN sequence gap or reordering",
                ));
            }
            if expected_lsn <= self.applied_lsn {
                if !entry.applied || entry.apply_count != 1 {
                    return Err(FsProtoError::InvariantViolation(
                        "applied prefix entry missing or applied more than once (FOS-INV-50)",
                    ));
                }
            } else if entry.applied || entry.apply_count != 0 {
                return Err(FsProtoError::InvariantViolation(
                    "LSN beyond contiguous applied_lsn was prematurely applied (FOS-INV-50)",
                ));
            }
        }
        // Zero stale negative cache entries covering a name created at or before observed_lsn!
        for neg in self.negative_cache.as_slice() {
            for ent in self.applied_namespace.as_slice() {
                if ent.name_hash == neg.name_hash && ent.created_lsn <= neg.observed_lsn {
                    return Err(FsProtoError::InvariantViolation(
                        "stale negative cache entry shadows committed namespace entry (fos-j88i)",
                    ));
                }
            }
        }
        // Per-node §9.8 epoch monotonicity (`FOS-INV-16`) & sticky write-back error preservation (`FOS-INV-31`)!
        for n in self.nodes.as_slice() {
            if !(n.staged_epoch >= n.visible_epoch && n.visible_epoch >= n.durable_epoch) {
                return Err(FsProtoError::InvariantViolation(
                    "node epochs violated staged >= visible >= durable (FOS-INV-16)",
                ));
            }
            if n.sticky_error.is_some() && !n.dirty {
                return Err(FsProtoError::InvariantViolation(
                    "dirty page with sticky write-back error was cleared as clean (FOS-INV-31)",
                ));
            }
            if n.staged_epoch > n.durable_epoch && !n.dirty {
                return Err(FsProtoError::InvariantViolation(
                    "unbacked staged epoch cleared as clean before durable coverage (FOS-INV-31)",
                ));
            }
        }
        Ok(())
    }
}
