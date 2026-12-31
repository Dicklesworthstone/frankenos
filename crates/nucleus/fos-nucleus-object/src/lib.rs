//! `NUC.01` (`fos-zkltf`): FrankenOS Nucleus object manager, handle tables,
//! capability rights, Tier-1 whole-object and Tier-2 selective revocation,
//! `handle_rehome`, and `object_rehome`.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external
//! crates, and fallible allocation discipline via `fos-nucleus-collections` and
//! `fos-frame-sync`.
#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

extern crate alloc;

pub mod descriptor;
pub use descriptor::{
    DescProcessId, DescriptorAliasManager, DescriptorError, Fd, OfdId, ScmChannelId,
};

use core::hint::spin_loop;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};

use fos_frame_sync::{AllocBudget, CpuLockState, LockClass, NoopYield, SyncError};
use fos_nucleus_collections::{CollectionError, FallibleVec};

/// Maximum nesting depth for selective revocation cells (`docs/spec/nucleus-objects.md`).
pub const MAX_REVOCATION_CHAIN_DEPTH: usize = 4;

/// Maximum admitted foreign consumers (mappings / I/O buffers / DMA registrations)
/// per object and per revocation cell (§7.5). Supports 5,000+ mapping races in G0/G1.
pub const MAX_FOREIGN_CONSUMERS: usize = 65_536;

/// Opaque region identifier (mirrors `fos-reference::Region` index semantics).
pub type RegionId = usize;

/// Opaque handle-table identifier (one handle table per process).
pub type TableId = usize;

/// Opaque kernel object identifier (internal index; never an ambient user name).
pub type ObjectId = usize;

/// Opaque selective revocation cell identifier.
pub type CellId = usize;

/// Opaque persistent consumer (mapping / I/O buffer / DMA registration) identifier.
pub type ConsumerId = usize;

/// Unique prepaid teardown ticket identifier (§7.5).
pub type TeardownTicketId = u64;

/// Distinct object generation counter, strictly separate from handle-slot generation (`fos-s4e`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectGeneration(pub u64);

/// Distinct handle-slot generation counter, strictly separate from object generation (`fos-s4e`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SlotGeneration(pub u64);

/// Opaque user-visible handle value carrying slot index and generation tag (`fos-s4e`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HandleValue {
    pub slot: usize,
    pub generation: SlotGeneration,
}

impl HandleValue {
    pub const fn new(slot: usize, generation: u64) -> Self {
        Self {
            slot,
            generation: SlotGeneration(generation),
        }
    }
}

/// Region lifecycle phase visible to the object manager (§7.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegionPhase {
    Open,
    Closing,
    Draining,
    Finalizing,
    Closed,
}

/// Reconciled §7.1 / §A.3 kernel object kinds (`fos-vet`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ObjectKind {
    // §A.3 REHOME allowlist (only when unpinned, non-custody, and not derived via a cell).
    File,
    Directory,
    MemoryObject,
    ChannelEndpoint,
    Socket,
    // Non-rehomeable kernel objects (§7.1, §A.3).
    ValueCell,
    Process,
    Thread,
    Region,
    Budget,
    Principal,
    Zone,
    Cx,
    AddressSpace,
    Area,
    FrameSpan,
    Ring,
    Port,
    Event,
    Timer,
    PtyKeeper,
    PtyMaster,
    PtySlave,
    DeviceGrant,
    Interrupt,
    IommuDomain,
    Vm,
    Vcpu,
    Lease,
    Permit,
    Grant,
    EvidenceRing,
    Team,
    Template,
    GraftInstance,
    Revoker,
    Pacer,
    ReplyToken,
    DelegationToken,
}

impl ObjectKind {
    /// Whether this object kind is on the §A.3 `REHOME` allowlist.
    pub const fn is_rehome_allowlisted(self) -> bool {
        matches!(
            self,
            Self::File
                | Self::Directory
                | Self::MemoryObject
                | Self::ChannelEndpoint
                | Self::Socket
        )
    }

    /// Whether handles to this kind may carry `DUPLICATE` (§A.3).
    pub const fn allows_duplicate(self) -> bool {
        !matches!(
            self,
            Self::PtyKeeper | Self::Lease | Self::ReplyToken | Self::DelegationToken
        )
    }

    /// Whether handles to this kind may carry `TRANSFER` (§A.3).
    pub const fn allows_transfer(self) -> bool {
        !matches!(self, Self::PtyKeeper | Self::Lease | Self::DelegationToken)
    }

    /// Whether handles to this kind may carry `DERIVE_REVOCABLE` (§A.3).
    pub const fn allows_derive_revocable(self) -> bool {
        self.allows_duplicate()
    }

    /// Whether this object kind is consumed on single use (§A.3).
    pub const fn is_one_shot(self) -> bool {
        matches!(self, Self::ReplyToken | Self::DelegationToken)
    }

    /// Whether `EXECUTE` may be set at creation of a sealed instance (§A.3, FOS-INV-03).
    pub const fn allows_sealed_execute(self) -> bool {
        matches!(self, Self::MemoryObject)
    }
}

/// Capability rights bitset with reserved upper bits for post-freeze additions (§A.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rights(u64);

impl Rights {
    pub const NONE: Self = Self(0);
    // Core access and model rights (bits 0..=4 align with fos-reference Rights bit layout).
    pub const READ: Self = Self(1 << 0);
    pub const WRITE: Self = Self(1 << 1);
    pub const DUPLICATE: Self = Self(1 << 2);
    pub const REVOKE: Self = Self(1 << 3);
    pub const TRANSFER: Self = Self(1 << 4);
    // Generic & object-specific §A.3 rights.
    pub const INSPECT: Self = Self(1 << 5);
    pub const WAIT: Self = Self(1 << 6);
    pub const DERIVE_REVOCABLE: Self = Self(1 << 7);
    pub const REHOME: Self = Self(1 << 8);
    pub const EXECUTE: Self = Self(1 << 9);
    pub const ACCEPT_ENTRY: Self = Self(1 << 10);
    pub const MAP_READ: Self = Self(1 << 11);
    pub const MAP_WRITE: Self = Self(1 << 12);
    pub const DMA_READ: Self = Self(1 << 13);
    pub const DMA_WRITE: Self = Self(1 << 14);
    pub const CONSUME: Self = Self(1 << 15);
    pub const SIGNAL: Self = Self(1 << 16);
    pub const MANAGE: Self = Self(1 << 17);

    /// All bits used in the `fos-reference` core value-cell profile.
    pub const MODEL_ALL: Self = Self(0b1_1111);

    /// Any right that permits mutating an object's backing memory (DEC-25 / FOS-INV-03 W^X).
    const WRITE_ANY: Self = Self(Self::WRITE.0 | Self::MAP_WRITE.0 | Self::DMA_WRITE.0);

    /// Full generic + memory + rehome set for creation of rehomeable objects.
    pub const DEFAULT_REHOMEABLE: Self = Self(
        Self::READ.0
            | Self::WRITE.0
            | Self::DUPLICATE.0
            | Self::REVOKE.0
            | Self::TRANSFER.0
            | Self::INSPECT.0
            | Self::WAIT.0
            | Self::DERIVE_REVOCABLE.0
            | Self::REHOME.0
            | Self::MAP_READ.0
            | Self::MAP_WRITE.0
            | Self::DMA_READ.0
            | Self::DMA_WRITE.0,
    );

    pub const fn from_bits(bits: u64) -> Self {
        Self(bits)
    }

    pub const fn bits(self) -> u64 {
        self.0
    }

    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    pub const fn intersect(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    pub const fn without(self, removed: Self) -> Self {
        Self(self.0 & !removed.0)
    }

    pub const fn contains(self, required: Self) -> bool {
        (self.0 & required.0) == required.0
    }

    pub const fn is_subset_of(self, superset: Self) -> bool {
        (self.0 & !superset.0) == 0
    }

    /// True if every bit in `self` is in the admitted `Draining` cleanup subset
    /// (`docs/spec/nucleus-objects.md`: READ, WRITE, REVOKE).
    pub const fn is_admitted_cleanup_subset(self) -> bool {
        let allowed = Self::READ.0 | Self::WRITE.0 | Self::REVOKE.0;
        self.0 != 0 && (self.0 & !allowed) == 0
    }
}

/// Per-entry confinement flags restricting `handle_rehome` (§7.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EntryFlags {
    pub borrowed: bool,
    pub per_activation: bool,
    pub one_shot: bool,
    pub registered: bool,
    pub custody_bound: bool,
    pub nondelegable: bool,
}

impl EntryFlags {
    pub const fn ordinary() -> Self {
        Self {
            borrowed: false,
            per_activation: false,
            one_shot: false,
            registered: false,
            custody_bound: false,
            nondelegable: false,
        }
    }

    /// True iff `handle_rehome` may promote this entry to a same-process ancestor (§7.3).
    pub const fn permits_entry_rehome(self) -> bool {
        !self.borrowed
            && !self.per_activation
            && !self.one_shot
            && !self.registered
            && !self.custody_bound
            && !self.nondelegable
    }
}

/// Options for `handle_derive_revocable` (§7.2, §A.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeriveOptions {
    /// Required for any derived handle that authorizes persistent mappings, I/O buffers,
    /// or device DMA registrations (§7.2).
    pub unmaps: bool,
}

/// Options for creating a new kernel object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreateOptions {
    pub kind: ObjectKind,
    pub initial_rights: Rights,
    pub initial_value: u64,
    /// Extra memory units (e.g., page charges) charged to the home region beyond
    /// the base 1-unit object record charge.
    pub page_charge: u64,
    /// Security/confinement label reference (§7.1, §7.8).
    pub label: u64,
    pub pinned: bool,
    pub custody_bound: bool,
    pub sealed_executable: bool,
    pub entry_flags: EntryFlags,
}

impl CreateOptions {
    /// Default value-cell object matching `fos-reference::Op::Create` (2 memory units total:
    /// 1 object + 1 entry, `Rights::MODEL_ALL`).
    pub const fn value_cell(initial_value: u64) -> Self {
        Self {
            kind: ObjectKind::ValueCell,
            initial_rights: Rights::MODEL_ALL,
            initial_value,
            page_charge: 0,
            label: 0,
            pinned: false,
            custody_bound: false,
            sealed_executable: false,
            entry_flags: EntryFlags::ordinary(),
        }
    }

    /// The rights of the first handle, if the kind and the marks of the object allow them
    /// (§A.3, DEC-25, FOS-INV-03).
    pub fn checked_rights(&self) -> Result<Rights, ObjectError> {
        let rights = self.initial_rights;
        if self.sealed_executable
            && (!self.kind.allows_sealed_execute()
                || rights.intersect(Rights::WRITE_ANY) != Rights::NONE)
        {
            return Err(ObjectError::ExecuteDenied);
        }
        if rights.contains(Rights::EXECUTE)
            && !(self.sealed_executable && self.kind.allows_sealed_execute())
        {
            return Err(ObjectError::ExecuteDenied);
        }
        if rights.contains(Rights::REHOME)
            && (!self.kind.is_rehome_allowlisted() || self.pinned || self.custody_bound)
        {
            return Err(ObjectError::NotRehomeable);
        }
        if (rights.contains(Rights::DUPLICATE) && !self.kind.allows_duplicate())
            || (rights.contains(Rights::TRANSFER) && !self.kind.allows_transfer())
            || (rights.contains(Rights::DERIVE_REVOCABLE) && !self.kind.allows_derive_revocable())
            || (rights.contains(Rights::ACCEPT_ENTRY) && self.kind != ObjectKind::Region)
        {
            return Err(ObjectError::RightsDenied);
        }
        Ok(rights)
    }

    /// Rehomeable memory object with explicit page charge and default rights.
    pub const fn memory_object(initial_value: u64, page_charge: u64) -> Self {
        Self {
            kind: ObjectKind::MemoryObject,
            initial_rights: Rights::DEFAULT_REHOMEABLE,
            initial_value,
            page_charge,
            label: 0,
            pinned: false,
            custody_bound: false,
            sealed_executable: false,
            entry_flags: EntryFlags::ordinary(),
        }
    }
}

/// Kind of persistent foreign consumer registered against an object/cell (§7.2, §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConsumerKind {
    Mapping,
    IoBuffer,
    DeviceDma,
}

/// Request descriptor for `ObjectManager::transfer` (`fos-umt`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferSpec {
    pub src_table: TableId,
    pub handle: HandleValue,
    pub dst_table: TableId,
    pub dst_region: RegionId,
    pub mask: Option<Rights>,
}

/// Request descriptor for `ObjectManager::register_consumer` (`fos-58i`, §7.2, §7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConsumerSpec {
    pub table_id: TableId,
    pub handle: HandleValue,
    pub consumer_region: RegionId,
    pub kind: ConsumerKind,
    pub dma_stalled: bool,
}

/// Which closer won the unique prepaid teardown ticket for a foreign consumer (§7.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketClaimant {
    HomeClose,
    ConsumerClose,
    SelectiveRevoke,
}

/// Outcome of Kind S `handle_revoke` on a revoker handle (§7.2, §A.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RevokeOutcome {
    Retired,
    Draining,
}

/// Where the cleanup of a region goes on (`docs/spec/nucleus-objects.md`, "Funded close").
///
/// The region gets no new handle, home object, cell or consumer while it ends. So nothing is
/// missed behind this place, and none is after the end that a list had when its turn came.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CleanupPlace {
    #[default]
    Start,
    Handle {
        table: TableId,
        slot: usize,
        /// The slots that this table had when its turn came.
        slots: usize,
        end: TableId,
    },
    Object {
        next: ObjectId,
        end: ObjectId,
    },
    Cell {
        next: CellId,
        end: CellId,
    },
    Consumer {
        next: ConsumerId,
        end: ConsumerId,
        /// The first one that a device still used when its turn came. Go back to it at the end.
        busy: Option<ConsumerId>,
    },
    Clean,
}

/// What a slice of [`ObjectManager::clean_region`] leaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cleanup {
    Retired,
    /// The steps are used up.
    More,
    /// A device still works on an object. The next slice looks at the consumers again.
    InUse,
}

/// Lifecycle state of a selective revocation cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellDrainState {
    Active,
    Draining,
    Retired,
}

/// Fixed-capacity inline revocation-cell ancestor chain (bounded by `MAX_REVOCATION_CHAIN_DEPTH`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RevocationChain {
    cells: [CellId; MAX_REVOCATION_CHAIN_DEPTH],
    len: usize,
}

impl Default for RevocationChain {
    fn default() -> Self {
        Self::empty()
    }
}

impl RevocationChain {
    pub const fn empty() -> Self {
        Self {
            cells: [0; MAX_REVOCATION_CHAIN_DEPTH],
            len: 0,
        }
    }

    pub const fn len(&self) -> usize {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn as_slice(&self) -> &[CellId] {
        &self.cells[..self.len]
    }

    pub fn try_push(&self, cell: CellId) -> Result<Self, ObjectError> {
        if self.len >= MAX_REVOCATION_CHAIN_DEPTH {
            return Err(ObjectError::RevocationDepthExceeded);
        }
        let mut next = *self;
        next.cells[next.len] = cell;
        next.len += 1;
        Ok(next)
    }
}

/// Typed fail-closed errors returned by `fos-nucleus-object` (Doctrine C8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObjectError {
    /// Slot is empty, out of bounds, retired-exhausted, or generation tag mismatched (`fos-s4e`).
    StaleHandle,
    /// Object generation bumped (Tier-1) or revocation-cell ancestor fenced (Tier-2).
    Revoked,
    /// Owner or home region is closing, fenced, finalizing, or closed.
    RegionClosing,
    /// Caller member is away in a guest scope (`Busy`).
    Busy,
    /// Object kind does not match the requested typed lookup (`fos-07u`).
    WrongObjectKind,
    /// Required capability rights missing or disallowed for this object kind (`fos-07u`).
    RightsDenied,
    /// `EXECUTE` requested on non-sealed or ineligible object (`FOS-INV-03`).
    ExecuteDenied,
    /// Region memory limit, guarantee, or teardown reserve insufficient (`BUDGET_EXHAUSTED`).
    BudgetExhausted,
    /// Unknown region identifier.
    NoRegion,
    /// Unknown handle-table identifier.
    NoTable,
    /// All slots in the handle table are occupied or permanently retired-exhausted (`fos-s4e`).
    SlotsExhausted,
    /// Snapshot/restore would wrap a generation counter or revive a retired-exhausted slot (`fos-s4e`).
    InvalidSnapshot,
    /// Revocation chain would exceed `MAX_REVOCATION_CHAIN_DEPTH` (`fos-58i`).
    RevocationDepthExceeded,
    /// Persistent mapping/buffer/DMA requested through a revocation cell lacking `UNMAPS` (§7.2).
    UnmapsRequired,
    /// Object or revocation cell reached `MAX_FOREIGN_CONSUMERS` (§7.5).
    ForeignConsumerLimitExceeded,
    /// Object is not on the §A.3 `REHOME` allowlist, or is pinned/custody-bound (`fos-574`).
    NotRehomeable,
    /// Handle derived through a revocation cell can never carry or exercise `REHOME` (§7.3).
    RehomeDeniedByRevocationCell,
    /// Entry flags forbid `handle_rehome` or target is not an open same-process ancestor (§7.3).
    EntryNotRehomeable,
    /// Unknown consumer identifier.
    NoConsumer,
    /// Consumer still has stalled DMA and cannot complete drain yet.
    DmaStalled,
    /// Lock ordering violation detected via `CpuLockState`.
    LockOrderViolation,
    /// Fallible allocation failed (OOM / `AllocBudget` exhaustion).
    OutOfMemory,
}

impl From<CollectionError> for ObjectError {
    fn from(err: CollectionError) -> Self {
        match err {
            CollectionError::AllocFailed => Self::OutOfMemory,
            CollectionError::SlotsExhausted | CollectionError::GenerationExhausted => {
                Self::SlotsExhausted
            }
            CollectionError::Sync(s) => s.into(),
            CollectionError::IndexOutOfBounds
            | CollectionError::KeyOutOfRange
            | CollectionError::DirectoryMismatch => Self::Busy,
        }
    }
}

impl From<SyncError> for ObjectError {
    fn from(err: SyncError) -> Self {
        match err {
            SyncError::AllocFailed => Self::OutOfMemory,
            SyncError::LockOrderViolation { .. } => Self::LockOrderViolation,
            SyncError::GenerationExhausted => Self::SlotsExhausted,
            _ => Self::Busy,
        }
    }
}

/// Pluggable region-accounting bridge implemented by `SimpleRegionLedger` (standalone `NUC.01`)
/// and by `fos-nucleus-region` (`NUC.02`), preserving strict §32.1 dependency edges.
pub trait RegionAccounting {
    fn region_phase(&self, region: RegionId) -> Result<RegionPhase, ObjectError>;
    fn is_cleanup_fenced(&self, region: RegionId) -> Result<bool, ObjectError>;
    fn is_member_at_home(&self, region: RegionId) -> Result<bool, ObjectError>;
    fn is_same_process_ancestor(
        &self,
        child: RegionId,
        ancestor: RegionId,
    ) -> Result<bool, ObjectError>;
    /// Atomically validate and debit `memory_units` + `teardown_units` on `region`.
    fn charge_local(
        &mut self,
        region: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError>;
    /// Release `memory_units` and refund `teardown_units` on `region`.
    fn refund_local(&mut self, region: RegionId, memory_units: u64, teardown_units: u64);
    /// Spend a previously reserved teardown unit (e.g., on closer teardown claim).
    fn spend_teardown(&mut self, region: RegionId, teardown_units: u64);
    /// Atomically move `memory_units` + `teardown_units` from `src` to `dst`, locking
    /// regions in ascending `RegionId` order and checking shared ancestor limits simultaneously.
    fn move_charge(
        &mut self,
        src: RegionId,
        dst: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError>;
}

/// Standalone region-accounting ledger for `NUC.01` tests, fuzzing, and scenarios.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionRecord {
    pub parent: Option<RegionId>,
    pub process_id: u64,
    pub phase: RegionPhase,
    pub cleanup_fenced: bool,
    pub member_away_as_guest: bool,
    pub memory_limit: u64,
    pub memory_guarantee: u64,
    pub memory_unassigned: u64,
    pub memory_local: u64,
    pub funded_teardown: bool,
    pub cpu_free: u64,
    pub cpu_protected: u64,
    pub cpu_spent: u64,
}

/// Hierarchical region ledger enforcing memory guarantees/limits, funded close reserves,
/// and ascending `RegionId` lock-order checks via `fos_frame_sync::CpuLockState`.
pub struct SimpleRegionLedger {
    regions: FallibleVec<RegionRecord>,
    scratch_load: FallibleVec<u128>,
    lock_state: CpuLockState,
}

impl SimpleRegionLedger {
    pub fn new_root(
        memory_limit: u64,
        memory_guarantee: u64,
        cpu_grant: u64,
        funded_teardown: bool,
        budget: &mut AllocBudget,
    ) -> Result<Self, ObjectError> {
        if memory_guarantee > memory_limit {
            return Err(ObjectError::BudgetExhausted);
        }
        let (cpu_free, cpu_protected) = if funded_teardown {
            if cpu_grant < 1 {
                return Err(ObjectError::BudgetExhausted);
            }
            (cpu_grant - 1, 1)
        } else {
            (cpu_grant, 0)
        };
        let lock_state = CpuLockState::try_new(0, 8, 4)?;
        let mut regions = FallibleVec::new();
        regions.try_push(
            RegionRecord {
                parent: None,
                process_id: 0,
                phase: RegionPhase::Open,
                cleanup_fenced: false,
                member_away_as_guest: false,
                memory_limit,
                memory_guarantee,
                memory_unassigned: memory_guarantee,
                memory_local: 0,
                funded_teardown,
                cpu_free,
                cpu_protected,
                cpu_spent: 0,
            },
            budget,
        )?;
        let mut scratch_load = FallibleVec::new();
        scratch_load.try_push(0, budget)?;
        Ok(Self {
            regions,
            scratch_load,
            lock_state,
        })
    }

    pub fn region(&self, id: RegionId) -> Result<&RegionRecord, ObjectError> {
        self.regions.get(id).ok_or(ObjectError::NoRegion)
    }

    pub fn region_count(&self) -> usize {
        self.regions.len()
    }

    pub fn open_child(
        &mut self,
        parent: RegionId,
        process_id: u64,
        memory_limit: u64,
        memory_guarantee: u64,
        cpu_grant: u64,
        budget: &mut AllocBudget,
    ) -> Result<RegionId, ObjectError> {
        let p = self.region(parent)?.clone();
        if p.phase != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }
        let eff_limit = memory_limit.min(p.memory_limit);
        if memory_guarantee > eff_limit
            || memory_guarantee > p.memory_unassigned.saturating_sub(p.memory_local)
        {
            return Err(ObjectError::BudgetExhausted);
        }
        if memory_guarantee != 0 {
            self.project_memory(parent, memory_guarantee, None, 0)?;
        }
        let (child_free, child_protected) = if p.funded_teardown {
            if cpu_grant < 1 {
                return Err(ObjectError::BudgetExhausted);
            }
            (cpu_grant - 1, 1)
        } else {
            (cpu_grant, 0)
        };
        if p.cpu_free < cpu_grant {
            return Err(ObjectError::BudgetExhausted);
        }

        // Pre-allocate both vectors before debiting parent so OOM rolls back cleanly.
        self.scratch_load.try_push(0, budget)?;
        let id = self.regions.len();
        if let Err(err) = self.regions.try_push(
            RegionRecord {
                parent: Some(parent),
                process_id,
                phase: RegionPhase::Open,
                cleanup_fenced: false,
                member_away_as_guest: false,
                memory_limit: eff_limit,
                memory_guarantee,
                memory_unassigned: memory_guarantee,
                memory_local: 0,
                funded_teardown: p.funded_teardown,
                cpu_free: child_free,
                cpu_protected: child_protected,
                cpu_spent: 0,
            },
            budget,
        ) {
            let _ = self.scratch_load.pop();
            return Err(err.into());
        }
        let parent_mut = self.regions.get_mut(parent).ok_or(ObjectError::NoRegion)?;
        parent_mut.cpu_free -= cpu_grant;
        parent_mut.memory_unassigned -= memory_guarantee;
        Ok(id)
    }

    pub fn set_phase(&mut self, region: RegionId, phase: RegionPhase) -> Result<(), ObjectError> {
        let rec = self.regions.get_mut(region).ok_or(ObjectError::NoRegion)?;
        rec.phase = phase;
        Ok(())
    }

    pub fn set_cleanup_fenced(
        &mut self,
        region: RegionId,
        fenced: bool,
    ) -> Result<(), ObjectError> {
        let rec = self.regions.get_mut(region).ok_or(ObjectError::NoRegion)?;
        rec.cleanup_fenced = fenced;
        Ok(())
    }

    pub fn set_member_away(&mut self, region: RegionId, away: bool) -> Result<(), ObjectError> {
        let rec = self.regions.get_mut(region).ok_or(ObjectError::NoRegion)?;
        rec.member_away_as_guest = away;
        Ok(())
    }

    /// Zero-allocation hierarchical memory limit/guarantee projection.
    fn project_memory(
        &mut self,
        dest: RegionId,
        add_units: u64,
        src: Option<RegionId>,
        sub_units: u64,
    ) -> Result<(), ObjectError> {
        let count = self.regions.len();
        debug_assert_eq!(self.scratch_load.len(), count);
        for id in 0..count {
            let local = u128::from(self.regions.as_slice()[id].memory_local);
            if let Some(slot) = self.scratch_load.get_mut(id) {
                *slot = local;
            }
        }
        if let Some(s) = src {
            let slot = self.scratch_load.get_mut(s).ok_or(ObjectError::NoRegion)?;
            *slot = slot
                .checked_sub(u128::from(sub_units))
                .ok_or(ObjectError::BudgetExhausted)?;
        }
        {
            let slot = self
                .scratch_load
                .get_mut(dest)
                .ok_or(ObjectError::NoRegion)?;
            *slot = slot
                .checked_add(u128::from(add_units))
                .ok_or(ObjectError::BudgetExhausted)?;
        }
        for id in (0..count).rev() {
            let rec = &self.regions.as_slice()[id];
            if rec.phase == RegionPhase::Closed {
                continue;
            }
            let cur = self.scratch_load.as_slice()[id];
            if cur > u128::from(rec.memory_limit) {
                return Err(ObjectError::BudgetExhausted);
            }
            if let Some(parent) = rec.parent {
                let contrib = cur.max(u128::from(rec.memory_guarantee));
                let pslot = self
                    .scratch_load
                    .get_mut(parent)
                    .ok_or(ObjectError::NoRegion)?;
                *pslot = pslot
                    .checked_add(contrib)
                    .ok_or(ObjectError::BudgetExhausted)?;
            }
        }
        Ok(())
    }
}

impl RegionAccounting for SimpleRegionLedger {
    fn region_phase(&self, region: RegionId) -> Result<RegionPhase, ObjectError> {
        Ok(self.region(region)?.phase)
    }

    fn is_cleanup_fenced(&self, region: RegionId) -> Result<bool, ObjectError> {
        Ok(self.region(region)?.cleanup_fenced)
    }

    fn is_member_at_home(&self, region: RegionId) -> Result<bool, ObjectError> {
        Ok(!self.region(region)?.member_away_as_guest)
    }

    fn is_same_process_ancestor(
        &self,
        child: RegionId,
        ancestor: RegionId,
    ) -> Result<bool, ObjectError> {
        let child_rec = self.region(child)?;
        let anc_rec = self.region(ancestor)?;
        if child == ancestor || child_rec.process_id != anc_rec.process_id {
            return Ok(false);
        }
        let mut cursor = child_rec.parent;
        let mut hops = 0usize;
        while let Some(p) = cursor {
            if p == ancestor {
                return Ok(true);
            }
            hops += 1;
            if hops > self.regions.len() {
                return Ok(false);
            }
            cursor = self.region(p)?.parent;
        }
        Ok(false)
    }

    fn charge_local(
        &mut self,
        region: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        let rec = self.region(region)?;
        if rec.funded_teardown && rec.cpu_free < teardown_units {
            return Err(ObjectError::BudgetExhausted);
        }
        if memory_units > 0 {
            self.project_memory(region, memory_units, None, 0)?;
        }
        let rec = self.regions.get_mut(region).ok_or(ObjectError::NoRegion)?;
        let new_mem = rec
            .memory_local
            .checked_add(memory_units)
            .ok_or(ObjectError::BudgetExhausted)?;
        let new_prot = if rec.funded_teardown {
            Some(
                rec.cpu_protected
                    .checked_add(teardown_units)
                    .ok_or(ObjectError::BudgetExhausted)?,
            )
        } else {
            None
        };
        rec.memory_local = new_mem;
        if let Some(prot) = new_prot {
            rec.cpu_free -= teardown_units;
            rec.cpu_protected = prot;
        }
        Ok(())
    }

    fn refund_local(&mut self, region: RegionId, memory_units: u64, teardown_units: u64) {
        if let Some(rec) = self.regions.get_mut(region) {
            rec.memory_local = rec.memory_local.saturating_sub(memory_units);
            if rec.funded_teardown {
                let refund = teardown_units.min(rec.cpu_protected);
                rec.cpu_protected -= refund;
                rec.cpu_free = rec.cpu_free.saturating_add(refund);
            }
        }
    }

    fn spend_teardown(&mut self, region: RegionId, teardown_units: u64) {
        if let Some(rec) = self.regions.get_mut(region)
            && rec.funded_teardown
        {
            let spend = teardown_units.min(rec.cpu_protected);
            rec.cpu_protected -= spend;
            rec.cpu_spent = rec.cpu_spent.saturating_add(spend);
        }
    }

    fn move_charge(
        &mut self,
        src: RegionId,
        dst: RegionId,
        memory_units: u64,
        teardown_units: u64,
    ) -> Result<(), ObjectError> {
        if src == dst {
            let _ = self.region(src)?;
            return Ok(());
        }
        // Acquire both home locks in strict ascending `RegionId` order via CpuLockState (DEC-52, §7.3).
        let (first, second) = if src < dst { (src, dst) } else { (dst, src) };
        let mut lock_budget = AllocBudget::unlimited();
        self.lock_state.acquire(
            LockClass::PageTable(first as u64),
            &mut lock_budget,
            &NoopYield,
        )?;
        if let Err(e) = self.lock_state.acquire(
            LockClass::PageTable(second as u64),
            &mut lock_budget,
            &NoopYield,
        ) {
            self.lock_state
                .release(LockClass::PageTable(first as u64), &NoopYield)
                .expect("first page-table lock just acquired must release cleanly");
            return Err(e.into());
        }

        let result = (|| {
            let src_rec = self.region(src)?;
            let dst_rec = self.region(dst)?;
            if src_rec.memory_local < memory_units {
                return Err(ObjectError::BudgetExhausted);
            }
            if dst_rec.funded_teardown && dst_rec.cpu_free < teardown_units {
                return Err(ObjectError::BudgetExhausted);
            }
            if memory_units > 0 {
                self.project_memory(dst, memory_units, Some(src), memory_units)?;
            }
            // Receiver pays BEFORE source is refunded (§7.5); compute both checked sums first so
            // overflow never mutates either field partially.
            {
                let dst_mut = self.regions.get_mut(dst).ok_or(ObjectError::NoRegion)?;
                let new_mem = dst_mut
                    .memory_local
                    .checked_add(memory_units)
                    .ok_or(ObjectError::BudgetExhausted)?;
                let new_prot = if dst_mut.funded_teardown {
                    Some(
                        dst_mut
                            .cpu_protected
                            .checked_add(teardown_units)
                            .ok_or(ObjectError::BudgetExhausted)?,
                    )
                } else {
                    None
                };
                dst_mut.memory_local = new_mem;
                if let Some(prot) = new_prot {
                    dst_mut.cpu_free -= teardown_units;
                    dst_mut.cpu_protected = prot;
                }
            }
            {
                let src_mut = self.regions.get_mut(src).ok_or(ObjectError::NoRegion)?;
                src_mut.memory_local -= memory_units;
                if src_mut.funded_teardown {
                    let refund = teardown_units.min(src_mut.cpu_protected);
                    src_mut.cpu_protected -= refund;
                    src_mut.cpu_free = src_mut.cpu_free.saturating_add(refund);
                }
            }
            Ok(())
        })();

        self.lock_state
            .release(LockClass::PageTable(second as u64), &NoopYield)
            .expect("second page-table lock just acquired must release cleanly");
        self.lock_state
            .release(LockClass::PageTable(first as u64), &NoopYield)
            .expect("first page-table lock just acquired must release cleanly");
        result
    }
}

/// Lifecycle linearization events emitted by `ObjectManager` (`fos-vet`, `fos-93u`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinearizationEvent {
    ObjectCreated {
        object_id: ObjectId,
        kind: ObjectKind,
        home: RegionId,
        generation: ObjectGeneration,
        handle: HandleValue,
        rights: Rights,
        memory_charge: u64,
    },
    HandlePublished {
        table_id: TableId,
        handle: HandleValue,
        object_id: ObjectId,
        owner: RegionId,
        rights: Rights,
        revocation_depth: usize,
    },
    HandleTransferred {
        src_table: TableId,
        old_handle: HandleValue,
        dst_table: TableId,
        new_handle: HandleValue,
        object_id: ObjectId,
        old_owner: RegionId,
        new_owner: RegionId,
        home: RegionId,
    },
    HandleRehomed {
        table_id: TableId,
        handle: HandleValue,
        object_id: ObjectId,
        old_owner: RegionId,
        new_owner: RegionId,
        home: RegionId,
    },
    ObjectRehomed {
        object_id: ObjectId,
        old_home: RegionId,
        new_home: RegionId,
        memory_charge: u64,
    },
    ObjectRevoked {
        object_id: ObjectId,
        new_generation: ObjectGeneration,
        consumers_fenced: usize,
    },
    CellRevoked {
        cell_id: CellId,
        outcome: RevokeOutcome,
        consumers_fenced: usize,
    },
    ConsumerRegistered {
        consumer_id: ConsumerId,
        object_id: ObjectId,
        consumer_region: RegionId,
        ticket_id: TeardownTicketId,
        chain_depth: usize,
    },
    ConsumerTornDown {
        consumer_id: ConsumerId,
        object_id: ObjectId,
        consumer_region: RegionId,
        ticket_id: TeardownTicketId,
        claimant: TicketClaimant,
    },
    HandleReleased {
        table_id: TableId,
        handle: HandleValue,
        object_id: ObjectId,
        owner: RegionId,
    },
    FinalReferenceRetired {
        object_id: ObjectId,
        home: RegionId,
    },
}

/// Kernel object metadata record (§7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRecord {
    pub id: ObjectId,
    pub kind: ObjectKind,
    pub home: RegionId,
    pub label: u64,
    pub generation: ObjectGeneration,
    pub refcount: usize,
    pub value: u64,
    pub page_charge: u64,
    pub pinned: bool,
    pub custody_bound: bool,
    pub sealed_executable: bool,
    pub revoked: bool,
    pub retired: bool,
    /// Target cell ID when `kind == ObjectKind::Revoker`.
    pub revoker_target_cell: Option<CellId>,
    /// Target region ID when `kind == ObjectKind::Region`.
    pub region_target: Option<RegionId>,
    pub active_consumers: usize,
}

impl ObjectRecord {
    /// Total memory units charged to the home region for this object (1 base + page_charge).
    pub const fn memory_charge(&self) -> u64 {
        1u64.saturating_add(self.page_charge)
    }

    /// Fixed teardown reserve units charged to the home region for this object.
    pub const fn teardown_charge(&self) -> u64 {
        1
    }
}

/// Handle-table entry (occupied slot contents).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    pub owner: RegionId,
    pub object_id: ObjectId,
    pub object_generation: ObjectGeneration,
    pub slot_generation: SlotGeneration,
    pub rights: Rights,
    pub revocation_chain: RevocationChain,
    pub flags: EntryFlags,
}

/// State of one slot in a handle table (`fos-s4e`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotState {
    Empty,
    Occupied(HandleEntry),
    RetiredExhausted,
}

/// Persistent per-slot state preserving monotonic high-water generation across release & restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleSlot {
    pub high_water_generation: u64,
    pub state: SlotState,
}

/// Snapshot of a handle table for save/restore generation-exhaustion qualification (`fos-s4e`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleTableSnapshot {
    pub process_id: u64,
    pub max_slots: usize,
    pub max_generation: u64,
    pub slots: FallibleVec<HandleSlot>,
}

/// Reserved slot token enabling exact atomic rollback before budget/state commit.
#[derive(Clone, Copy, Debug)]
struct SlotReservation {
    idx: usize,
    pushed_placeholder: bool,
}

/// Per-process handle table enforcing strict slot-generation monotonicity and exhaustion retirement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandleTable {
    pub process_id: u64,
    pub max_slots: usize,
    pub max_generation: u64,
    slots: FallibleVec<HandleSlot>,
    /// Tracks occupied slots restored via `restore_table` without a region accounting debit.
    /// Empty (zero allocations) on normally constructed tables.
    uncharged_slots: FallibleVec<bool>,
}

impl HandleTable {
    pub fn new(
        process_id: u64,
        max_slots: usize,
        max_generation: u64,
    ) -> Result<Self, ObjectError> {
        if max_slots == 0 || max_generation == 0 {
            return Err(ObjectError::InvalidSnapshot);
        }
        Ok(Self {
            process_id,
            max_slots,
            max_generation,
            slots: FallibleVec::new(),
            uncharged_slots: FallibleVec::new(),
        })
    }

    pub fn snapshot(&self, budget: &mut AllocBudget) -> Result<HandleTableSnapshot, ObjectError> {
        let mut copy = FallibleVec::try_with_capacity(self.slots.len(), budget)?;
        for slot in self.slots.as_slice() {
            copy.try_push(*slot, budget)?;
        }
        Ok(HandleTableSnapshot {
            process_id: self.process_id,
            max_slots: self.max_slots,
            max_generation: self.max_generation,
            slots: copy,
        })
    }

    /// Restore a handle table from snapshot, enforcing non-wrapping high-water generations
    /// and permanently retiring any exhausted slot (`fos-s4e`).
    pub fn restore(
        snapshot: &HandleTableSnapshot,
        budget: &mut AllocBudget,
    ) -> Result<Self, ObjectError> {
        if snapshot.max_slots == 0
            || snapshot.max_generation == 0
            || snapshot.slots.len() > snapshot.max_slots
        {
            return Err(ObjectError::InvalidSnapshot);
        }
        let mut slots = FallibleVec::try_with_capacity(snapshot.slots.len(), budget)?;
        for raw in snapshot.slots.as_slice() {
            if raw.high_water_generation > snapshot.max_generation {
                return Err(ObjectError::InvalidSnapshot);
            }
            let normalized = match raw.state {
                SlotState::Empty => {
                    if raw.high_water_generation >= snapshot.max_generation {
                        HandleSlot {
                            high_water_generation: snapshot.max_generation,
                            state: SlotState::RetiredExhausted,
                        }
                    } else {
                        *raw
                    }
                }
                SlotState::RetiredExhausted => {
                    if raw.high_water_generation != snapshot.max_generation {
                        return Err(ObjectError::InvalidSnapshot);
                    }
                    *raw
                }
                SlotState::Occupied(entry) => {
                    if entry.slot_generation.0 == 0
                        || entry.slot_generation.0 != raw.high_water_generation
                    {
                        return Err(ObjectError::InvalidSnapshot);
                    }
                    *raw
                }
            };
            slots.try_push(normalized, budget)?;
        }
        let has_occupied = snapshot
            .slots
            .as_slice()
            .iter()
            .any(|s| matches!(s.state, SlotState::Occupied(_)));
        let mut uncharged_slots = if has_occupied {
            FallibleVec::try_with_capacity(snapshot.slots.len(), budget)?
        } else {
            FallibleVec::new()
        };
        if has_occupied {
            for slot in slots.as_slice() {
                uncharged_slots.try_push(matches!(slot.state, SlotState::Occupied(_)), budget)?;
            }
        }
        Ok(Self {
            process_id: snapshot.process_id,
            max_slots: snapshot.max_slots,
            max_generation: snapshot.max_generation,
            slots,
            uncharged_slots,
        })
    }

    fn is_slot_charged(&self, idx: usize) -> bool {
        !self.uncharged_slots.get(idx).copied().unwrap_or(false)
    }

    fn reserve_uncharged_slot(
        &mut self,
        idx: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        while self.uncharged_slots.len() <= idx {
            self.uncharged_slots.try_push(false, budget)?;
        }
        Ok(())
    }

    fn mark_slot_charged(&mut self, idx: usize, charged: bool) {
        if charged {
            if let Some(flag) = self.uncharged_slots.get_mut(idx) {
                *flag = false;
            }
        } else {
            let flag = self
                .uncharged_slots
                .get_mut(idx)
                .expect("uncharged slot must be pre-reserved");
            *flag = true;
        }
    }

    /// Reserve one fresh slot (reusing lowest non-exhausted Empty slot, or appending a
    /// rollback-able Empty(0) placeholder if below `max_slots`).
    fn reserve_slot(
        &mut self,
        skip_idx: Option<usize>,
        budget: &mut AllocBudget,
    ) -> Result<SlotReservation, ObjectError> {
        for (idx, slot) in self.slots.as_slice().iter().enumerate() {
            if skip_idx == Some(idx) {
                continue;
            }
            if matches!(slot.state, SlotState::Empty)
                && slot.high_water_generation < self.max_generation
            {
                return Ok(SlotReservation {
                    idx,
                    pushed_placeholder: false,
                });
            }
        }
        if self.slots.len() >= self.max_slots {
            return Err(ObjectError::SlotsExhausted);
        }
        let idx = self.slots.len();
        self.slots.try_push(
            HandleSlot {
                high_water_generation: 0,
                state: SlotState::Empty,
            },
            budget,
        )?;
        Ok(SlotReservation {
            idx,
            pushed_placeholder: true,
        })
    }

    fn rollback_reservation(&mut self, res: SlotReservation) {
        if res.pushed_placeholder {
            let _ = self.slots.pop();
        }
    }

    /// Commit an entry into a previously reserved slot (100% infallible; zero allocations).
    fn commit_reservation(
        &mut self,
        res: SlotReservation,
        mut entry: HandleEntry,
        charged: bool,
    ) -> HandleValue {
        let slot = self
            .slots
            .get_mut(res.idx)
            .expect("reserved slot must exist");
        debug_assert!(matches!(slot.state, SlotState::Empty));
        let next_gen = slot.high_water_generation + 1;
        debug_assert!(next_gen <= self.max_generation);
        slot.high_water_generation = next_gen;
        entry.slot_generation = SlotGeneration(next_gen);
        slot.state = SlotState::Occupied(entry);
        self.mark_slot_charged(res.idx, charged);
        HandleValue {
            slot: res.idx,
            generation: SlotGeneration(next_gen),
        }
    }

    /// Lookup a handle by slot + generation without consulting object/region state.
    pub fn lookup_raw(&self, handle: HandleValue) -> Result<HandleEntry, ObjectError> {
        let slot = self
            .slots
            .get(handle.slot)
            .ok_or(ObjectError::StaleHandle)?;
        match slot.state {
            SlotState::Occupied(entry) if entry.slot_generation == handle.generation => Ok(entry),
            _ => Err(ObjectError::StaleHandle),
        }
    }

    /// Release an occupied slot, retiring it permanently if `high_water_generation == max_generation`.
    /// Returns the removed entry and whether it carried an active region accounting charge.
    fn remove_slot(&mut self, handle: HandleValue) -> Result<(HandleEntry, bool), ObjectError> {
        let was_charged = self.is_slot_charged(handle.slot);
        let slot = self
            .slots
            .get_mut(handle.slot)
            .ok_or(ObjectError::StaleHandle)?;
        match slot.state {
            SlotState::Occupied(entry) if entry.slot_generation == handle.generation => {
                slot.state = if slot.high_water_generation >= self.max_generation {
                    SlotState::RetiredExhausted
                } else {
                    SlotState::Empty
                };
                self.mark_slot_charged(handle.slot, true);
                Ok((entry, was_charged))
            }
            _ => Err(ObjectError::StaleHandle),
        }
    }

    pub fn slots(&self) -> &[HandleSlot] {
        self.slots.as_slice()
    }

    pub fn occupied_count(&self) -> usize {
        self.slots
            .as_slice()
            .iter()
            .filter(|s| matches!(s.state, SlotState::Occupied(_)))
            .count()
    }

    pub fn retired_exhausted_count(&self) -> usize {
        self.slots
            .as_slice()
            .iter()
            .filter(|s| matches!(s.state, SlotState::RetiredExhausted))
            .count()
    }
}

/// Selective revocation cell (Tier-2 revocation, §7.2, `fos-58i`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationCell {
    pub id: CellId,
    pub object_id: ObjectId,
    pub object_generation: ObjectGeneration,
    pub parent_cell: Option<CellId>,
    pub unmaps: bool,
    pub depth: usize,
    pub state: CellDrainState,
    /// A revoker revoked this cell or one above it. If the cell only ended with its object, this
    /// stays `false`, and a handle through it can go on with the end of the object.
    pub revoked: bool,
    pub retired_signal_sticky: bool,
    pub active_consumers: usize,
}

/// Registered foreign consumer (mapping, I/O buffer, or device DMA) with unique prepaid teardown ticket (§7.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForeignConsumer {
    pub id: ConsumerId,
    pub object_id: ObjectId,
    pub consumer_region: RegionId,
    pub kind: ConsumerKind,
    pub revocation_chain: RevocationChain,
    pub ticket_id: TeardownTicketId,
    pub dma_stalled: bool,
    pub active: bool,
    pub ticket_claimant: Option<TicketClaimant>,
}

/// Independent resource census across objects, handles, revocation cells, and consumers (`fos-zkltf`, `fos-93u`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectCensus {
    pub total_objects: usize,
    pub live_objects: usize,
    pub revoked_objects: usize,
    pub retired_objects: usize,
    pub total_live_handles: usize,
    pub retired_exhausted_slots: usize,
    pub active_consumers_total: usize,
    pub active_consumers_on_revoked_objects: usize,
    pub active_consumers_on_revoked_cells: usize,
    pub unclaimed_tickets_on_removed_consumers: usize,
}

/// Nucleus object manager owning objects, handle tables, revocation cells, and foreign consumers.
pub struct ObjectManager {
    objects: FallibleVec<ObjectRecord>,
    tables: FallibleVec<HandleTable>,
    cells: FallibleVec<RevocationCell>,
    consumers: FallibleVec<ForeignConsumer>,
    events: FallibleVec<LinearizationEvent>,
    events_dropped: u64,
    record_events: bool,
    next_ticket_id: TeardownTicketId,
    max_foreign_consumers: usize,
}

impl ObjectManager {
    pub fn new(record_events: bool) -> Self {
        Self {
            objects: FallibleVec::new(),
            tables: FallibleVec::new(),
            cells: FallibleVec::new(),
            consumers: FallibleVec::new(),
            events: FallibleVec::new(),
            events_dropped: 0,
            record_events,
            next_ticket_id: 1,
            max_foreign_consumers: MAX_FOREIGN_CONSUMERS,
        }
    }

    pub fn set_max_foreign_consumers(&mut self, limit: usize) {
        self.max_foreign_consumers = limit.min(MAX_FOREIGN_CONSUMERS);
    }

    pub fn events(&self) -> &[LinearizationEvent] {
        self.events.as_slice()
    }

    pub fn objects(&self) -> &[ObjectRecord] {
        self.objects.as_slice()
    }

    pub fn cells(&self) -> &[RevocationCell] {
        self.cells.as_slice()
    }

    pub fn consumers(&self) -> &[ForeignConsumer] {
        self.consumers.as_slice()
    }

    pub fn table(&self, table_id: TableId) -> Result<&HandleTable, ObjectError> {
        self.tables.get(table_id).ok_or(ObjectError::NoTable)
    }

    /// An entry is charged to its owner, regardless of the process whose
    /// table holds it or the region that owns the referenced object.
    pub fn owned_entry_count(&self, owner: RegionId) -> usize {
        self.tables
            .as_slice()
            .iter()
            .flat_map(HandleTable::slots)
            .filter(|s| matches!(s.state, SlotState::Occupied(entry) if entry.owner == owner))
            .count()
    }

    /// Room for `more` tables, so that a caller can make several or none.
    pub fn reserve_tables(
        &mut self,
        more: usize,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        Ok(self.tables.try_reserve(more, budget)?)
    }

    pub fn create_table(
        &mut self,
        process_id: u64,
        max_slots: usize,
        max_generation: u64,
        budget: &mut AllocBudget,
    ) -> Result<TableId, ObjectError> {
        let table = HandleTable::new(process_id, max_slots, max_generation)?;
        let id = self.tables.len();
        self.tables.try_push(table, budget)?;
        Ok(id)
    }

    pub fn snapshot_table(
        &self,
        table_id: TableId,
        budget: &mut AllocBudget,
    ) -> Result<HandleTableSnapshot, ObjectError> {
        self.table(table_id)?.snapshot(budget)
    }

    pub fn restore_table<A: RegionAccounting>(
        &mut self,
        accounting: &A,
        snapshot: &HandleTableSnapshot,
        budget: &mut AllocBudget,
    ) -> Result<TableId, ObjectError> {
        let restored = HandleTable::restore(snapshot, budget)?;
        for slot in restored.slots.as_slice() {
            if let SlotState::Occupied(entry) = slot.state {
                // A region that ends gets no new handle, because its cleanup may be past it.
                if accounting.region_phase(entry.owner)? != RegionPhase::Open {
                    return Err(ObjectError::RegionClosing);
                }
                let obj = self
                    .objects
                    .get(entry.object_id)
                    .ok_or(ObjectError::InvalidSnapshot)?;
                if accounting.region_phase(obj.home)? != RegionPhase::Open {
                    return Err(ObjectError::RegionClosing);
                }
                if obj.retired
                    || obj.refcount == 0
                    || entry.object_generation.0 == 0
                    || entry.object_generation.0 > obj.generation.0
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if entry.rights.contains(Rights::ACCEPT_ENTRY) && obj.kind != ObjectKind::Region {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if obj.kind == ObjectKind::Region && obj.region_target.is_none() {
                    return Err(ObjectError::InvalidSnapshot);
                }
                let revoker_allowed = Rights::REVOKE.union(Rights::WAIT).union(Rights::INSPECT);
                if obj.kind == ObjectKind::Revoker
                    && (obj.revoker_target_cell.is_none()
                        || !entry.revocation_chain.is_empty()
                        || !entry.rights.is_subset_of(revoker_allowed))
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if entry.rights.contains(Rights::EXECUTE)
                    && !(obj.sealed_executable && obj.kind.allows_sealed_execute())
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if obj.sealed_executable
                    && (!obj.kind.allows_sealed_execute()
                        || entry.rights.intersect(Rights::WRITE_ANY) != Rights::NONE)
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if (obj.kind.is_one_shot() && !entry.flags.one_shot)
                    || (obj.custody_bound && !entry.flags.custody_bound)
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if entry.rights.contains(Rights::REHOME)
                    && (!entry.revocation_chain.is_empty()
                        || !obj.kind.is_rehome_allowlisted()
                        || obj.pinned
                        || obj.custody_bound)
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                if (entry.rights.contains(Rights::DUPLICATE) && !obj.kind.allows_duplicate())
                    || (entry.rights.contains(Rights::TRANSFER) && !obj.kind.allows_transfer())
                    || (entry.rights.contains(Rights::DERIVE_REVOCABLE)
                        && !obj.kind.allows_derive_revocable())
                {
                    return Err(ObjectError::InvalidSnapshot);
                }
                let chain = entry.revocation_chain.as_slice();
                for (i, &cell_id) in chain.iter().enumerate() {
                    let cell = self
                        .cells
                        .get(cell_id)
                        .ok_or(ObjectError::InvalidSnapshot)?;
                    let expected_parent = (i > 0).then(|| chain[i - 1]);
                    if cell.object_id != entry.object_id
                        || cell.object_generation != entry.object_generation
                        || cell.depth != i + 1
                        || cell.parent_cell != expected_parent
                        || chain[i + 1..].contains(&cell_id)
                    {
                        return Err(ObjectError::InvalidSnapshot);
                    }
                }
            }
        }
        let id = self.tables.len();
        self.tables.try_push(restored, budget)?;
        let slot_count = self.tables.as_slice()[id].slots.len();
        for idx in 0..slot_count {
            if let SlotState::Occupied(entry) =
                self.tables.as_slice()[id].slots.as_slice()[idx].state
                && let Some(obj) = self.objects.get_mut(entry.object_id)
            {
                obj.refcount = obj.refcount.saturating_add(1);
            }
        }
        Ok(id)
    }

    /// Count of optional linearization trace events dropped under OOM (`fos-gmu0o.19`).
    pub const fn events_dropped(&self) -> u64 {
        self.events_dropped
    }

    fn emit_event(&mut self, ev: LinearizationEvent, budget: &mut AllocBudget) {
        if self.record_events && self.events.try_push(ev, budget).is_err() {
            self.events_dropped = self.events_dropped.saturating_add(1);
        }
    }

    /// Create a new kernel object owned by `home` and publish its initial handle in `table_id`.
    /// Pre-reserves storage and rolls back cleanly on either OOM or `BudgetExhausted`.
    pub fn create_object<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        home: RegionId,
        opts: CreateOptions,
        region_target: Option<RegionId>,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        if accounting.region_phase(home)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }
        if !accounting.is_member_at_home(home)? {
            return Err(ObjectError::Busy);
        }
        if opts.kind == ObjectKind::Revoker {
            return Err(ObjectError::WrongObjectKind);
        }
        let rights = opts.checked_rights()?;
        if opts.kind == ObjectKind::Region {
            let target = region_target.ok_or(ObjectError::NoRegion)?;
            let _ = accounting.region_phase(target)?;
        } else if region_target.is_some() {
            return Err(ObjectError::WrongObjectKind);
        }
        let _ = self.table(table_id)?;

        // Base 1 unit for object + page_charge + 1 unit for initial handle entry.
        let obj_mem = 1u64
            .checked_add(opts.page_charge)
            .ok_or(ObjectError::BudgetExhausted)?;
        let total_mem = obj_mem.checked_add(1).ok_or(ObjectError::BudgetExhausted)?;

        // 1. Reserve slot first (atomic rollback if later steps fail).
        let slot_res = self
            .tables
            .get_mut(table_id)
            .ok_or(ObjectError::NoTable)?
            .reserve_slot(None, budget)?;

        // 2. Push object record fallibly; roll back slot on OOM.
        let object_id = self.objects.len();
        let generation = ObjectGeneration(1);
        let mut entry_flags = opts.entry_flags;
        if opts.kind.is_one_shot() {
            entry_flags.one_shot = true;
        }
        if opts.custody_bound {
            entry_flags.custody_bound = true;
        }
        if let Err(err) = self.objects.try_push(
            ObjectRecord {
                id: object_id,
                kind: opts.kind,
                home,
                label: opts.label,
                generation,
                refcount: 1,
                value: opts.initial_value,
                page_charge: opts.page_charge,
                pinned: opts.pinned,
                custody_bound: opts.custody_bound,
                sealed_executable: opts.sealed_executable,
                revoked: false,
                retired: false,
                revoker_target_cell: None,
                region_target,
                active_consumers: 0,
            },
            budget,
        ) {
            if let Some(tbl) = self.tables.get_mut(table_id) {
                tbl.rollback_reservation(slot_res);
            }
            return Err(err.into());
        }

        // 3. Charge budgets (1 teardown unit for object + 1 teardown unit for handle entry).
        if let Err(err) = accounting.charge_local(home, total_mem, 2) {
            let _ = self.objects.pop();
            if let Some(tbl) = self.tables.get_mut(table_id) {
                tbl.rollback_reservation(slot_res);
            }
            return Err(err);
        }

        // 4. Commit slot infallibly.
        let entry = HandleEntry {
            owner: home,
            object_id,
            object_generation: generation,
            slot_generation: SlotGeneration(0),
            rights,
            revocation_chain: RevocationChain::empty(),
            flags: entry_flags,
        };
        let handle = self
            .tables
            .get_mut(table_id)
            .expect("table checked")
            .commit_reservation(slot_res, entry, true);

        self.emit_event(
            LinearizationEvent::ObjectCreated {
                object_id,
                kind: opts.kind,
                home,
                generation,
                handle,
                rights,
                memory_charge: obj_mem,
            },
            budget,
        );
        Ok(handle)
    }

    /// Strict pre-state admissibility check (`fos-07u`, `docs/spec/nucleus-objects.md`):
    /// 1. Live slot & matching slot generation -> `StaleHandle`
    /// 2. Live object & matching object generation -> `Revoked`
    /// 3. Full revocation-cell ancestry active -> `Revoked`
    /// 4. Owner & home region phases (allowing cleanup subset in `Draining`) -> `RegionClosing`
    /// 5. Expected object kind (if specified) -> `WrongObjectKind`
    /// 6. Required rights subset -> `RightsDenied`
    /// 7. Owner member is at home (not away in a guest scope) -> `Busy`
    pub fn authorize<A: RegionAccounting>(
        &self,
        accounting: &A,
        table_id: TableId,
        handle: HandleValue,
        expected_kind: Option<ObjectKind>,
        required_rights: Rights,
    ) -> Result<(HandleEntry, &ObjectRecord), ObjectError> {
        let entry = self.table(table_id)?.lookup_raw(handle)?;
        let obj = self
            .objects
            .get(entry.object_id)
            .ok_or(ObjectError::StaleHandle)?;

        // Tier-1 whole-object revocation check.
        if obj.revoked || obj.generation != entry.object_generation {
            return Err(ObjectError::Revoked);
        }

        // Tier-2 bounded selective revocation chain check.
        for &cell_id in entry.revocation_chain.as_slice() {
            let cell = self.cells.get(cell_id).ok_or(ObjectError::Revoked)?;
            if cell.state != CellDrainState::Active
                || cell.object_id != obj.id
                || cell.object_generation != obj.generation
            {
                return Err(ObjectError::Revoked);
            }
        }

        // Region phase check on BOTH entry.owner and obj.home before rights check.
        for region in [entry.owner, obj.home] {
            let phase = accounting.region_phase(region)?;
            match phase {
                RegionPhase::Open => {}
                RegionPhase::Draining
                    if !accounting.is_cleanup_fenced(region)?
                        && required_rights.is_admitted_cleanup_subset() => {}
                _ => return Err(ObjectError::RegionClosing),
            }
        }

        if let Some(kind) = expected_kind
            && obj.kind != kind
        {
            return Err(ObjectError::WrongObjectKind);
        }

        if !entry.rights.contains(required_rights) {
            return Err(ObjectError::RightsDenied);
        }

        if !accounting.is_member_at_home(entry.owner)? {
            return Err(ObjectError::Busy);
        }

        Ok((entry, obj))
    }

    /// Read payload value of an authorized handle (requires `Rights::READ`).
    pub fn read_value<A: RegionAccounting>(
        &self,
        accounting: &A,
        table_id: TableId,
        handle: HandleValue,
    ) -> Result<u64, ObjectError> {
        let (_, obj) = self.authorize(accounting, table_id, handle, None, Rights::READ)?;
        Ok(obj.value)
    }

    /// Write payload value of an authorized handle (requires `Rights::WRITE`).
    pub fn write_value<A: RegionAccounting>(
        &mut self,
        accounting: &A,
        table_id: TableId,
        handle: HandleValue,
        new_value: u64,
    ) -> Result<(), ObjectError> {
        let (entry, _) = self.authorize(accounting, table_id, handle, None, Rights::WRITE)?;
        let obj = self
            .objects
            .get_mut(entry.object_id)
            .ok_or(ObjectError::StaleHandle)?;
        obj.value = new_value;
        Ok(())
    }

    /// Duplicate a handle with monotone rights attenuation (`fos-umt`, FOS-INV-03).
    /// Computes exact intersection `entry.rights & mask` and preserves full revocation ancestry.
    pub fn duplicate<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        mask: Rights,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        let (entry, obj) = self.authorize(accounting, table_id, handle, None, Rights::DUPLICATE)?;
        if !obj.kind.allows_duplicate() || entry.flags.one_shot || entry.flags.nondelegable {
            return Err(ObjectError::RightsDenied);
        }
        let attenuated = entry.rights.intersect(mask);
        debug_assert!(attenuated.is_subset_of(entry.rights));

        let slot_res = self
            .tables
            .get_mut(table_id)
            .ok_or(ObjectError::NoTable)?
            .reserve_slot(None, budget)?;

        if let Err(err) = accounting.charge_local(entry.owner, 1, 1) {
            if let Some(tbl) = self.tables.get_mut(table_id) {
                tbl.rollback_reservation(slot_res);
            }
            return Err(err);
        }

        let new_entry = HandleEntry {
            owner: entry.owner,
            object_id: entry.object_id,
            object_generation: entry.object_generation,
            slot_generation: SlotGeneration(0),
            rights: attenuated,
            revocation_chain: entry.revocation_chain,
            flags: entry.flags,
        };
        let new_handle = self
            .tables
            .get_mut(table_id)
            .expect("table checked")
            .commit_reservation(slot_res, new_entry, true);
        if let Some(obj_mut) = self.objects.get_mut(entry.object_id) {
            obj_mut.refcount += 1;
        }
        self.emit_event(
            LinearizationEvent::HandlePublished {
                table_id,
                handle: new_handle,
                object_id: entry.object_id,
                owner: entry.owner,
                rights: attenuated,
                revocation_depth: entry.revocation_chain.len(),
            },
            budget,
        );
        Ok(new_handle)
    }

    /// Atomically replace a handle with an attenuated rights mask in a fresh generation (§A.4).
    /// Advances generation in-place when below `max_generation` (works even in a full table),
    /// or retires the exhausted slot and installs in a fresh slot at the boundary.
    /// Consumes the old handle value only on success; leaves old handle intact on refusal.
    pub fn replace<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        mask: Rights,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        let (entry, _) = self.authorize(accounting, table_id, handle, None, Rights::NONE)?;
        let attenuated = entry.rights.intersect(mask);
        debug_assert!(attenuated.is_subset_of(entry.rights));

        let can_advance_in_place = {
            let table = self.table(table_id)?;
            let slot = table
                .slots
                .get(handle.slot)
                .ok_or(ObjectError::StaleHandle)?;
            slot.high_water_generation < table.max_generation
        };

        let new_handle = if can_advance_in_place {
            let table = self.tables.get_mut(table_id).ok_or(ObjectError::NoTable)?;
            let slot = table
                .slots
                .get_mut(handle.slot)
                .ok_or(ObjectError::StaleHandle)?;
            let next_gen = slot.high_water_generation + 1;
            slot.high_water_generation = next_gen;
            let mut updated = entry;
            updated.slot_generation = SlotGeneration(next_gen);
            updated.rights = attenuated;
            slot.state = SlotState::Occupied(updated);
            HandleValue {
                slot: handle.slot,
                generation: SlotGeneration(next_gen),
            }
        } else {
            let was_charged = self.table(table_id)?.is_slot_charged(handle.slot);
            let slot_res = self
                .tables
                .get_mut(table_id)
                .ok_or(ObjectError::NoTable)?
                .reserve_slot(None, budget)?;
            if !was_charged
                && let Err(err) = self
                    .tables
                    .get_mut(table_id)
                    .expect("table checked")
                    .reserve_uncharged_slot(slot_res.idx, budget)
            {
                if let Some(tbl) = self.tables.get_mut(table_id) {
                    tbl.rollback_reservation(slot_res);
                }
                return Err(err);
            }
            let new_entry = HandleEntry {
                owner: entry.owner,
                object_id: entry.object_id,
                object_generation: entry.object_generation,
                slot_generation: SlotGeneration(0),
                rights: attenuated,
                revocation_chain: entry.revocation_chain,
                flags: entry.flags,
            };
            let table = self.tables.get_mut(table_id).expect("table checked");
            let nh = table.commit_reservation(slot_res, new_entry, was_charged);
            let _ = table.remove_slot(handle)?;
            nh
        };

        self.emit_event(
            LinearizationEvent::HandlePublished {
                table_id,
                handle: new_handle,
                object_id: entry.object_id,
                owner: entry.owner,
                rights: attenuated,
                revocation_depth: entry.revocation_chain.len(),
            },
            budget,
        );
        self.emit_event(
            LinearizationEvent::HandleReleased {
                table_id,
                handle,
                object_id: entry.object_id,
                owner: entry.owner,
            },
            budget,
        );
        Ok(new_handle)
    }

    /// Atomically transfer a handle entry per `spec` with optional rights
    /// attenuation (`fos-umt`, DEC-52). Preserves object home and full revocation chain.
    pub fn transfer<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        spec: TransferSpec,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        let TransferSpec {
            src_table,
            handle,
            dst_table,
            dst_region,
            mask,
        } = spec;
        // Check source handle and regions BEFORE checking destination (`docs/spec/nucleus-objects.md`).
        let (entry, obj) = self.authorize(accounting, src_table, handle, None, Rights::TRANSFER)?;
        let escapes_owner = dst_table != src_table || dst_region != entry.owner;
        if !obj.kind.allows_transfer()
            || entry.flags.nondelegable
            || (escapes_owner
                && (entry.flags.borrowed
                    || entry.flags.per_activation
                    || entry.flags.custody_bound
                    || obj.custody_bound))
        {
            return Err(ObjectError::RightsDenied);
        }
        let home = obj.home;
        let _ = self.table(dst_table)?;

        if entry.owner != dst_region && accounting.region_phase(dst_region)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }

        let new_rights = match mask {
            Some(m) => entry.rights.intersect(m),
            None => entry.rights,
        };
        debug_assert!(new_rights.is_subset_of(entry.rights));

        let src_charged = self.table(src_table)?.is_slot_charged(handle.slot);
        let slot_res = self
            .tables
            .get_mut(dst_table)
            .ok_or(ObjectError::NoTable)?
            .reserve_slot(None, budget)?;

        let dst_charged = if entry.owner != dst_region {
            let charge_res = if src_charged {
                accounting.move_charge(entry.owner, dst_region, 1, 1)
            } else {
                accounting.charge_local(dst_region, 1, 1)
            };
            if let Err(err) = charge_res {
                if let Some(tbl) = self.tables.get_mut(dst_table) {
                    tbl.rollback_reservation(slot_res);
                }
                return Err(err);
            }
            true
        } else {
            if !src_charged
                && let Err(err) = self
                    .tables
                    .get_mut(dst_table)
                    .expect("dst_table checked")
                    .reserve_uncharged_slot(slot_res.idx, budget)
            {
                if let Some(tbl) = self.tables.get_mut(dst_table) {
                    tbl.rollback_reservation(slot_res);
                }
                return Err(err);
            }
            src_charged
        };

        // Install in a distinct slot BEFORE removing the source entry (`fos-reference` rule).
        let new_entry = HandleEntry {
            owner: dst_region,
            object_id: entry.object_id,
            object_generation: entry.object_generation,
            slot_generation: SlotGeneration(0),
            rights: new_rights,
            revocation_chain: entry.revocation_chain,
            flags: entry.flags,
        };
        let new_handle = self
            .tables
            .get_mut(dst_table)
            .expect("dst_table checked")
            .commit_reservation(slot_res, new_entry, dst_charged);
        let _ = self
            .tables
            .get_mut(src_table)
            .expect("src_table checked")
            .remove_slot(handle)?;

        self.emit_event(
            LinearizationEvent::HandleTransferred {
                src_table,
                old_handle: handle,
                dst_table,
                new_handle,
                object_id: entry.object_id,
                old_owner: entry.owner,
                new_owner: dst_region,
                home,
            },
            budget,
        );
        Ok(new_handle)
    }

    /// Duplicate a handle directly into another table and region (atomic `duplicate` + `transfer`
    /// without consuming a transient slot in `src_table`, used by `fork` and `SCM_RIGHTS` aliases).
    /// Requires `DUPLICATE | TRANSFER`, monotone rights attenuation, and an `Open` destination region.
    pub fn duplicate_to<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        spec: TransferSpec,
        budget: &mut AllocBudget,
    ) -> Result<HandleValue, ObjectError> {
        let TransferSpec {
            src_table,
            handle,
            dst_table,
            dst_region,
            mask,
        } = spec;
        let (entry, obj) = self.authorize(
            accounting,
            src_table,
            handle,
            None,
            Rights::DUPLICATE.union(Rights::TRANSFER),
        )?;
        let escapes_owner = dst_table != src_table || dst_region != entry.owner;
        if !obj.kind.allows_duplicate()
            || !obj.kind.allows_transfer()
            || entry.flags.one_shot
            || entry.flags.nondelegable
            || (escapes_owner
                && (entry.flags.borrowed
                    || entry.flags.per_activation
                    || entry.flags.custody_bound
                    || obj.custody_bound))
        {
            return Err(ObjectError::RightsDenied);
        }
        let _ = self.table(dst_table)?;
        if accounting.region_phase(dst_region)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }

        let new_rights = match mask {
            Some(m) => entry.rights.intersect(m),
            None => entry.rights,
        };
        debug_assert!(new_rights.is_subset_of(entry.rights));

        let slot_res = self
            .tables
            .get_mut(dst_table)
            .ok_or(ObjectError::NoTable)?
            .reserve_slot(None, budget)?;

        if let Err(err) = accounting.charge_local(dst_region, 1, 1) {
            if let Some(tbl) = self.tables.get_mut(dst_table) {
                tbl.rollback_reservation(slot_res);
            }
            return Err(err);
        }

        let new_entry = HandleEntry {
            owner: dst_region,
            object_id: entry.object_id,
            object_generation: entry.object_generation,
            slot_generation: SlotGeneration(0),
            rights: new_rights,
            revocation_chain: entry.revocation_chain,
            flags: entry.flags,
        };
        let new_handle = self
            .tables
            .get_mut(dst_table)
            .expect("dst_table checked")
            .commit_reservation(slot_res, new_entry, true);
        if let Some(obj_mut) = self.objects.get_mut(entry.object_id) {
            obj_mut.refcount += 1;
        }
        self.emit_event(
            LinearizationEvent::HandlePublished {
                table_id: dst_table,
                handle: new_handle,
                object_id: entry.object_id,
                owner: dst_region,
                rights: new_rights,
                revocation_depth: entry.revocation_chain.len(),
            },
            budget,
        );
        Ok(new_handle)
    }

    /// Derive a selectively revocable handle and its revoker (`fos-58i`, §7.2, §A.3).
    /// Requires `DUPLICATE | DERIVE_REVOCABLE`, strips `REHOME`, and enforces
    /// `MAX_REVOCATION_CHAIN_DEPTH`.
    pub fn derive_revocable<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        mask: Rights,
        options: DeriveOptions,
        budget: &mut AllocBudget,
    ) -> Result<(HandleValue, HandleValue), ObjectError> {
        let (entry, obj) = self.authorize(
            accounting,
            table_id,
            handle,
            None,
            Rights::DUPLICATE.union(Rights::DERIVE_REVOCABLE),
        )?;
        if !obj.kind.allows_derive_revocable() || entry.flags.one_shot || entry.flags.nondelegable {
            return Err(ObjectError::RightsDenied);
        }
        let next_cell_id = self.cells.len();
        let parent_cell = entry.revocation_chain.as_slice().last().copied();
        let next_chain = entry.revocation_chain.try_push(next_cell_id)?;
        // Handles derived through a revocation cell NEVER carry REHOME (§7.3, §A.3).
        let derived_rights = entry.rights.intersect(mask).without(Rights::REHOME);
        debug_assert!(derived_rights.is_subset_of(entry.rights));
        debug_assert!(!derived_rights.contains(Rights::REHOME));

        // 1. Reserve TWO distinct slots in `table_id`.
        let d_res = self
            .tables
            .get_mut(table_id)
            .ok_or(ObjectError::NoTable)?
            .reserve_slot(None, budget)?;
        let r_res = match self
            .tables
            .get_mut(table_id)
            .expect("table checked")
            .reserve_slot(Some(d_res.idx), budget)
        {
            Ok(r) => r,
            Err(err) => {
                self.tables
                    .get_mut(table_id)
                    .expect("table checked")
                    .rollback_reservation(d_res);
                return Err(err);
            }
        };

        // 2. Push cell and revoker object fallibly with exact rollback on failure.
        let cell = RevocationCell {
            id: next_cell_id,
            object_id: entry.object_id,
            object_generation: entry.object_generation,
            parent_cell,
            unmaps: options.unmaps,
            depth: next_chain.len(),
            state: CellDrainState::Active,
            revoked: false,
            retired_signal_sticky: false,
            active_consumers: 0,
        };
        if let Err(err) = self.cells.try_push(cell, budget) {
            let tbl = self.tables.get_mut(table_id).expect("table checked");
            tbl.rollback_reservation(r_res);
            tbl.rollback_reservation(d_res);
            return Err(err.into());
        }

        let revoker_obj_id = self.objects.len();
        if let Err(err) = self.objects.try_push(
            ObjectRecord {
                id: revoker_obj_id,
                kind: ObjectKind::Revoker,
                home: entry.owner,
                label: 0,
                generation: ObjectGeneration(1),
                refcount: 1,
                value: next_cell_id as u64,
                page_charge: 0,
                pinned: false,
                custody_bound: false,
                sealed_executable: false,
                revoked: false,
                retired: false,
                revoker_target_cell: Some(next_cell_id),
                region_target: None,
                active_consumers: 0,
            },
            budget,
        ) {
            let _ = self.cells.pop();
            let tbl = self.tables.get_mut(table_id).expect("table checked");
            tbl.rollback_reservation(r_res);
            tbl.rollback_reservation(d_res);
            return Err(err.into());
        }

        // 3. Charge: derived entry (1 mem, 1 td) + revoker object (1 mem, 1 td) + revoker entry (1 mem, 1 td).
        if let Err(err) = accounting.charge_local(entry.owner, 3, 3) {
            let _ = self.objects.pop();
            let _ = self.cells.pop();
            let tbl = self.tables.get_mut(table_id).expect("table checked");
            tbl.rollback_reservation(r_res);
            tbl.rollback_reservation(d_res);
            return Err(err);
        }

        // 4. Commit both reserved slots infallibly.
        let derived_entry = HandleEntry {
            owner: entry.owner,
            object_id: entry.object_id,
            object_generation: entry.object_generation,
            slot_generation: SlotGeneration(0),
            rights: derived_rights,
            revocation_chain: next_chain,
            flags: entry.flags,
        };
        let revoker_rights = Rights::REVOKE.union(Rights::WAIT).union(Rights::INSPECT);
        let revoker_entry = HandleEntry {
            owner: entry.owner,
            object_id: revoker_obj_id,
            object_generation: ObjectGeneration(1),
            slot_generation: SlotGeneration(0),
            rights: revoker_rights,
            revocation_chain: RevocationChain::empty(),
            flags: EntryFlags::ordinary(),
        };
        let tbl = self.tables.get_mut(table_id).expect("table checked");
        let derived_handle = tbl.commit_reservation(d_res, derived_entry, true);
        let revoker_handle = tbl.commit_reservation(r_res, revoker_entry, true);

        if let Some(obj_mut) = self.objects.get_mut(entry.object_id) {
            obj_mut.refcount += 1;
        }

        self.emit_event(
            LinearizationEvent::HandlePublished {
                table_id,
                handle: derived_handle,
                object_id: entry.object_id,
                owner: entry.owner,
                rights: derived_rights,
                revocation_depth: next_chain.len(),
            },
            budget,
        );
        self.emit_event(
            LinearizationEvent::ObjectCreated {
                object_id: revoker_obj_id,
                kind: ObjectKind::Revoker,
                home: entry.owner,
                generation: ObjectGeneration(1),
                handle: revoker_handle,
                rights: revoker_rights,
                memory_charge: 1,
            },
            budget,
        );

        Ok((derived_handle, revoker_handle))
    }

    /// Register a persistent consumer (mapping, I/O buffer, or device DMA) through `spec.handle`
    /// (§7.2, §7.5). Enforces `Open` on owner, home, and consumer regions (never creating new
    /// persistent authority during `Draining`), `UNMAPS` on every ancestor revocation cell,
    /// `max_foreign_consumers`, and prepays a unique teardown ticket BEFORE publication.
    pub fn register_consumer<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        spec: ConsumerSpec,
        budget: &mut AllocBudget,
    ) -> Result<ConsumerId, ObjectError> {
        let ConsumerSpec {
            table_id,
            handle,
            consumer_region,
            kind,
            dma_stalled,
        } = spec;
        let required = match kind {
            ConsumerKind::Mapping => Rights::MAP_READ,
            ConsumerKind::IoBuffer => Rights::READ,
            ConsumerKind::DeviceDma => Rights::DMA_READ,
        };
        let (entry, obj) = self.authorize(accounting, table_id, handle, None, required)?;
        if matches!(obj.kind, ObjectKind::Region | ObjectKind::Revoker) {
            return Err(ObjectError::WrongObjectKind);
        }
        if entry.flags.one_shot {
            return Err(ObjectError::RightsDenied);
        }
        if consumer_region != entry.owner
            && (entry.flags.borrowed
                || entry.flags.per_activation
                || entry.flags.custody_bound
                || entry.flags.nondelegable
                || obj.custody_bound)
        {
            return Err(ObjectError::RightsDenied);
        }
        // Persistent registration creates new authority: ALL three regions must be strictly Open.
        if accounting.region_phase(entry.owner)? != RegionPhase::Open
            || accounting.region_phase(obj.home)? != RegionPhase::Open
            || accounting.region_phase(consumer_region)? != RegionPhase::Open
        {
            return Err(ObjectError::RegionClosing);
        }
        if obj.active_consumers >= self.max_foreign_consumers {
            return Err(ObjectError::ForeignConsumerLimitExceeded);
        }

        // Every ancestor revocation cell MUST carry `UNMAPS` and have capacity (§7.2, §7.5).
        for &cell_id in entry.revocation_chain.as_slice() {
            let cell = self.cells.get(cell_id).ok_or(ObjectError::Revoked)?;
            if cell.state != CellDrainState::Active {
                return Err(ObjectError::Revoked);
            }
            if !cell.unmaps {
                return Err(ObjectError::UnmapsRequired);
            }
            if cell.active_consumers >= self.max_foreign_consumers {
                return Err(ObjectError::ForeignConsumerLimitExceeded);
            }
        }

        let next_ticket = self
            .next_ticket_id
            .checked_add(1)
            .ok_or(ObjectError::SlotsExhausted)?;
        let ticket_id = self.next_ticket_id;
        let consumer_id = self.consumers.len();

        // Push consumer fallibly before debiting region so OOM rolls back cleanly.
        self.consumers.try_push(
            ForeignConsumer {
                id: consumer_id,
                object_id: entry.object_id,
                consumer_region,
                kind,
                revocation_chain: entry.revocation_chain,
                ticket_id,
                dma_stalled,
                active: true,
                ticket_claimant: None,
            },
            budget,
        )?;

        // Prepay unique teardown ticket + 1 mapping memory unit from `consumer_region` (§7.5).
        if let Err(err) = accounting.charge_local(consumer_region, 1, 1) {
            let _ = self.consumers.pop();
            return Err(err);
        }

        self.next_ticket_id = next_ticket;
        if let Some(obj_mut) = self.objects.get_mut(entry.object_id) {
            obj_mut.active_consumers += 1;
        }
        for &cell_id in entry.revocation_chain.as_slice() {
            if let Some(cell_mut) = self.cells.get_mut(cell_id) {
                cell_mut.active_consumers += 1;
            }
        }

        self.emit_event(
            LinearizationEvent::ConsumerRegistered {
                consumer_id,
                object_id: entry.object_id,
                consumer_region,
                ticket_id,
                chain_depth: entry.revocation_chain.len(),
            },
            budget,
        );
        Ok(consumer_id)
    }

    /// Release a stalled DMA hold on a registered consumer so bounded drain can finish.
    pub fn quiesce_consumer_dma(&mut self, consumer_id: ConsumerId) -> Result<(), ObjectError> {
        let consumer = self
            .consumers
            .get_mut(consumer_id)
            .ok_or(ObjectError::NoConsumer)?;
        consumer.dma_stalled = false;
        Ok(())
    }

    /// Claim and tear down one consumer's unique prepaid teardown ticket exactly once (§7.5).
    fn teardown_consumer_once<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        consumer_id: ConsumerId,
        claimant: TicketClaimant,
        budget: &mut AllocBudget,
    ) -> Result<bool, ObjectError> {
        let (active, dma_stalled, object_id, consumer_region, ticket_id, chain) = {
            let c = self
                .consumers
                .get(consumer_id)
                .ok_or(ObjectError::NoConsumer)?;
            (
                c.active,
                c.dma_stalled,
                c.object_id,
                c.consumer_region,
                c.ticket_id,
                c.revocation_chain,
            )
        };
        if !active {
            return Ok(false);
        }
        if dma_stalled {
            return Err(ObjectError::DmaStalled);
        }

        if let Some(c) = self.consumers.get_mut(consumer_id) {
            c.active = false;
            c.ticket_claimant = Some(claimant);
        }
        if let Some(obj) = self.objects.get_mut(object_id) {
            obj.active_consumers = obj.active_consumers.saturating_sub(1);
        }
        for &cell_id in chain.as_slice() {
            if let Some(cell) = self.cells.get_mut(cell_id) {
                cell.active_consumers = cell.active_consumers.saturating_sub(1);
                if cell.state == CellDrainState::Draining && cell.active_consumers == 0 {
                    cell.state = CellDrainState::Retired;
                    cell.retired_signal_sticky = true;
                }
            }
        }
        // Release mapping memory unit and spend the unique prepaid teardown ticket once (§7.5).
        accounting.refund_local(consumer_region, 1, 0);
        accounting.spend_teardown(consumer_region, 1);

        self.emit_event(
            LinearizationEvent::ConsumerTornDown {
                consumer_id,
                object_id,
                consumer_region,
                ticket_id,
                claimant,
            },
            budget,
        );
        self.retire_if_unreachable(accounting, object_id, budget);
        Ok(true)
    }

    /// The object has lost a handle or a consumer. If that was the last one, nobody can reach
    /// it again, and its home stops paying for it (`fos-1zh46`).
    fn retire_if_unreachable<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        object_id: ObjectId,
        budget: &mut AllocBudget,
    ) {
        let Some(obj) = self.objects.get_mut(object_id) else {
            return;
        };
        if obj.refcount != 0 || obj.active_consumers != 0 || obj.retired {
            return;
        }
        obj.retired = true;
        let (home, memory, teardown) = (obj.home, obj.memory_charge(), obj.teardown_charge());
        match accounting.region_phase(home) {
            // The close of the home has settled this. A foreign handle may end later.
            Ok(RegionPhase::Closed) | Err(_) => {}
            // What a region ends with is spent and not given back (§7.5).
            Ok(RegionPhase::Finalizing) => {
                accounting.refund_local(home, memory, 0);
                accounting.spend_teardown(home, teardown);
            }
            Ok(_) => accounting.refund_local(home, memory, teardown),
        }
        self.emit_event(
            LinearizationEvent::FinalReferenceRetired { object_id, home },
            budget,
        );
    }

    /// Tier-1 whole-object revocation via an authorized handle carrying `Rights::REVOKE` (`fos-heu`).
    /// Idempotent for holders with `Rights::REVOKE`, so bounded consumer drain can resume after
    /// `RevokeOutcome::Draining` (e.g., after `quiesce_consumer_dma`). A handle through a cell that
    /// was revoked on its own cannot resume it.
    pub fn revoke_whole_object<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<RevokeOutcome, ObjectError> {
        let entry = self.table(table_id)?.lookup_raw(handle)?;
        let obj = self
            .objects
            .get(entry.object_id)
            .ok_or(ObjectError::StaleHandle)?;

        if obj.revoked
            && obj.active_consumers > 0
            && obj.kind != ObjectKind::Revoker
            && entry.object_generation.0.checked_add(1) == Some(obj.generation.0)
            && entry.revocation_chain.as_slice().iter().all(|&cid| {
                // The first call has fenced all cells of the object, so their state says nothing.
                self.cells.get(cid).is_some_and(|cell| !cell.revoked)
            })
            && entry.rights.contains(Rights::REVOKE)
        {
            for region in [entry.owner, obj.home] {
                let phase = accounting.region_phase(region)?;
                match phase {
                    RegionPhase::Open => {}
                    RegionPhase::Draining
                        if !accounting.is_cleanup_fenced(region)?
                            && Rights::REVOKE.is_admitted_cleanup_subset() => {}
                    _ => return Err(ObjectError::RegionClosing),
                }
            }
            if !accounting.is_member_at_home(entry.owner)? {
                return Err(ObjectError::Busy);
            }
            return self.revoke_object_by_id(
                accounting,
                entry.object_id,
                max_teardown_steps,
                budget,
            );
        }

        let (entry, obj) = self.authorize(accounting, table_id, handle, None, Rights::REVOKE)?;
        if obj.kind == ObjectKind::Revoker {
            return Err(ObjectError::WrongObjectKind);
        }
        let object_id = entry.object_id;
        self.revoke_object_by_id(accounting, object_id, max_teardown_steps, budget)
    }

    /// Tier-1 whole-object revocation by object ID, for an authorized handle or
    /// home close only. Private: a bare object ID grants no authority (`fos-vet`).
    fn revoke_object_by_id<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        object_id: ObjectId,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<RevokeOutcome, ObjectError> {
        if self.void_handles_to(object_id, budget)? {
            for cell_idx in 0..self.cells.len() {
                if self.cells.as_slice()[cell_idx].object_id == object_id {
                    self.fence_cell(cell_idx);
                }
            }
        }

        // Bounded preemption-slice walk over unstalled foreign consumers targeting `object_id`.
        let mut steps = 0usize;
        let total = self.consumers.len();
        for cid in 0..total {
            if steps >= max_teardown_steps {
                break;
            }
            let targets = self
                .consumers
                .get(cid)
                .is_some_and(|c| c.active && !c.dma_stalled && c.object_id == object_id);
            if !targets {
                continue;
            }
            steps += 1;
            match self.teardown_consumer_once(accounting, cid, TicketClaimant::HomeClose, budget) {
                Ok(_) | Err(ObjectError::DmaStalled) => {}
                Err(e) => return Err(e),
            }
        }

        let remaining = self
            .objects
            .get(object_id)
            .map_or(0, |o| o.active_consumers);
        if remaining == 0 {
            Ok(RevokeOutcome::Retired)
        } else {
            Ok(RevokeOutcome::Draining)
        }
    }

    /// Revoke the object itself. Its cells and consumers are up to the caller. Says whether
    /// this was the first time.
    fn void_handles_to(
        &mut self,
        object_id: ObjectId,
        budget: &mut AllocBudget,
    ) -> Result<bool, ObjectError> {
        let obj = self
            .objects
            .get_mut(object_id)
            .ok_or(ObjectError::StaleHandle)?;
        if obj.revoked {
            return Ok(false);
        }
        let next = obj.generation.0.checked_add(1);
        let new_generation = ObjectGeneration(next.ok_or(ObjectError::SlotsExhausted)?);
        obj.revoked = true;
        obj.generation = new_generation;
        let consumers_fenced = obj.active_consumers;
        self.emit_event(
            LinearizationEvent::ObjectRevoked {
                object_id,
                new_generation,
                consumers_fenced,
            },
            budget,
        );
        Ok(true)
    }

    /// No new consumer through this cell. It retires with its last one.
    fn fence_cell(&mut self, cell_id: CellId) {
        if let Some(cell) = self.cells.get_mut(cell_id)
            && cell.state == CellDrainState::Active
        {
            cell.state = if cell.active_consumers == 0 {
                cell.retired_signal_sticky = true;
                CellDrainState::Retired
            } else {
                CellDrainState::Draining
            };
        }
    }

    /// True iff `cid == ancestor` or `cid`'s `parent_cell` chain reaches `ancestor`.
    fn cell_is_or_descends_from(&self, mut cid: CellId, ancestor: CellId) -> bool {
        for _ in 0..=MAX_REVOCATION_CHAIN_DEPTH {
            if cid == ancestor {
                return true;
            }
            let Some(parent) = self.cells.get(cid).and_then(|c| c.parent_cell) else {
                return false;
            };
            cid = parent;
        }
        false
    }

    /// Tier-2 selective revocation via a `Revoker` handle (`fos-58i`, §7.2, §A.4).
    /// Atomically fences admission immediately, returns `Retired` or `Draining` with sticky
    /// `RETIRED` completion signal once all dependent consumers drain. Idempotent on retry.
    pub fn revoke_cell<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        revoker_handle: HandleValue,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<RevokeOutcome, ObjectError> {
        let (_, obj) = self.authorize(
            accounting,
            table_id,
            revoker_handle,
            Some(ObjectKind::Revoker),
            Rights::REVOKE,
        )?;
        let cell_id = obj
            .revoker_target_cell
            .ok_or(ObjectError::WrongObjectKind)?;

        let (already_fenced, fenced_count) = {
            let cell = self.cells.get(cell_id).ok_or(ObjectError::Revoked)?;
            (cell.state != CellDrainState::Active, cell.active_consumers)
        };

        // Fence `cell_id` and every descendant cell in its revocation subtree so
        // descendant revokers retire cleanly once their consumers drain (§7.2).
        let cell_count = self.cells.len();
        for cid in 0..cell_count {
            if self.cell_is_or_descends_from(cid, cell_id) {
                self.fence_cell(cid);
                if let Some(cell) = self.cells.get_mut(cid) {
                    cell.revoked = true;
                }
            }
        }

        // Bounded drain pass claiming each unstalled tracked consumer's prepaid ticket once.
        let mut steps = 0usize;
        let total = self.consumers.len();
        for cid in 0..total {
            if steps >= max_teardown_steps {
                break;
            }
            let belongs = self.consumers.get(cid).is_some_and(|c| {
                c.active && !c.dma_stalled && c.revocation_chain.as_slice().contains(&cell_id)
            });
            if !belongs {
                continue;
            }
            steps += 1;
            match self.teardown_consumer_once(
                accounting,
                cid,
                TicketClaimant::SelectiveRevoke,
                budget,
            ) {
                Ok(_) | Err(ObjectError::DmaStalled) => {}
                Err(e) => return Err(e),
            }
        }

        for cid in 0..cell_count {
            if self.cell_is_or_descends_from(cid, cell_id)
                && let Some(cell) = self.cells.get_mut(cid)
                && cell.state == CellDrainState::Draining
                && cell.active_consumers == 0
            {
                cell.state = CellDrainState::Retired;
                cell.retired_signal_sticky = true;
            }
        }

        let outcome = {
            let cell = self.cells.get_mut(cell_id).ok_or(ObjectError::Revoked)?;
            if cell.active_consumers == 0 {
                cell.state = CellDrainState::Retired;
                cell.retired_signal_sticky = true;
                RevokeOutcome::Retired
            } else {
                cell.state = CellDrainState::Draining;
                RevokeOutcome::Draining
            }
        };

        if !already_fenced {
            self.emit_event(
                LinearizationEvent::CellRevoked {
                    cell_id,
                    outcome,
                    consumers_fenced: fenced_count,
                },
                budget,
            );
        }
        Ok(outcome)
    }

    /// Observe whether a `Revoker` handle's sticky `RETIRED` signal has fired (§7.2, §A.3).
    pub fn revoker_is_retired<A: RegionAccounting>(
        &self,
        accounting: &A,
        table_id: TableId,
        revoker_handle: HandleValue,
    ) -> Result<bool, ObjectError> {
        let (_, obj) = self.authorize(
            accounting,
            table_id,
            revoker_handle,
            Some(ObjectKind::Revoker),
            Rights::WAIT,
        )?;
        let cell_id = obj
            .revoker_target_cell
            .ok_or(ObjectError::WrongObjectKind)?;
        let cell = self.cells.get(cell_id).ok_or(ObjectError::Revoked)?;
        Ok(cell.retired_signal_sticky)
    }

    /// Close/tear down all active consumers belonging to `consumer_region` in bounded slices
    /// (consumer-close leg of the §7.5 three-way closer race).
    pub fn teardown_region_consumers<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        consumer_region: RegionId,
        max_teardown_steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<usize, ObjectError> {
        let mut torn_down = 0usize;
        let mut steps = 0usize;
        let total = self.consumers.len();
        for cid in 0..total {
            if steps >= max_teardown_steps {
                break;
            }
            let belongs = self.consumers.get(cid).is_some_and(|c| {
                c.active && !c.dma_stalled && c.consumer_region == consumer_region
            });
            if !belongs {
                continue;
            }
            steps += 1;
            match self.teardown_consumer_once(
                accounting,
                cid,
                TicketClaimant::ConsumerClose,
                budget,
            ) {
                Ok(true) => torn_down += 1,
                Ok(false) | Err(ObjectError::DmaStalled) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(torn_down)
    }

    /// Move object ownership and home charges atomically to `new_home` (`fos-574`, DEC-52).
    pub fn object_rehome<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        new_home: RegionId,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        let (entry, obj) = self.authorize(accounting, table_id, handle, None, Rights::REHOME)?;
        if !entry.revocation_chain.is_empty() {
            return Err(ObjectError::RehomeDeniedByRevocationCell);
        }
        if !obj.kind.is_rehome_allowlisted()
            || obj.pinned
            || obj.custody_bound
            || entry.flags.borrowed
            || entry.flags.per_activation
            || entry.flags.custody_bound
            || entry.flags.nondelegable
        {
            return Err(ObjectError::NotRehomeable);
        }
        let old_home = obj.home;
        let mem_charge = obj.memory_charge();
        let td_charge = obj.teardown_charge();

        if accounting.region_phase(new_home)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }
        if accounting.region_phase(old_home)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }

        // Locks both homes in strict ascending RegionId order inside `move_charge` (§7.3).
        accounting.move_charge(old_home, new_home, mem_charge, td_charge)?;

        if let Some(obj_mut) = self.objects.get_mut(entry.object_id) {
            obj_mut.home = new_home;
        }
        self.emit_event(
            LinearizationEvent::ObjectRehomed {
                object_id: entry.object_id,
                old_home,
                new_home,
                memory_charge: mem_charge,
            },
            budget,
        );
        Ok(())
    }

    /// Move ONLY a handle-table entry's slot liability to a surviving open same-process ancestor
    /// holding `ACCEPT_ENTRY` on its Region handle (`fos-574`, §7.3). Never moves object home
    /// and never authorizes `object_rehome`.
    pub fn handle_rehome<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        ancestor_region_handle: HandleValue,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        let (entry, obj) = self.authorize(accounting, table_id, handle, None, Rights::TRANSFER)?;
        if !obj.kind.allows_transfer()
            || obj.kind.is_one_shot()
            || obj.custody_bound
            || !entry.flags.permits_entry_rehome()
        {
            return Err(ObjectError::EntryNotRehomeable);
        }
        let home = obj.home;
        let (_, region_obj) = self.authorize(
            accounting,
            table_id,
            ancestor_region_handle,
            Some(ObjectKind::Region),
            Rights::ACCEPT_ENTRY,
        )?;
        let ancestor = region_obj
            .region_target
            .ok_or(ObjectError::WrongObjectKind)?;

        if !accounting.is_same_process_ancestor(entry.owner, ancestor)? {
            return Err(ObjectError::EntryNotRehomeable);
        }
        if accounting.region_phase(ancestor)? != RegionPhase::Open {
            return Err(ObjectError::RegionClosing);
        }

        // Move ONLY the 1-unit slot liability; object home, generations, and revocation chain stay intact.
        let src_charged = self.table(table_id)?.is_slot_charged(handle.slot);
        if src_charged {
            accounting.move_charge(entry.owner, ancestor, 1, 1)?;
        } else {
            accounting.charge_local(ancestor, 1, 1)?;
        }

        let table = self.tables.get_mut(table_id).ok_or(ObjectError::NoTable)?;
        let slot = table
            .slots
            .get_mut(handle.slot)
            .ok_or(ObjectError::StaleHandle)?;
        if let SlotState::Occupied(ref mut occ) = slot.state {
            occ.owner = ancestor;
        }
        table.mark_slot_charged(handle.slot, true);
        self.emit_event(
            LinearizationEvent::HandleRehomed {
                table_id,
                handle,
                object_id: entry.object_id,
                old_owner: entry.owner,
                new_owner: ancestor,
                home,
            },
            budget,
        );
        Ok(())
    }

    /// Pre-check whether releasing `handle` in `table_id` is currently admissible:
    /// live slot/generation, unfenced non-finalizing owner region, and member at home.
    pub fn check_release_admissible<A: RegionAccounting>(
        &self,
        accounting: &A,
        table_id: TableId,
        handle: HandleValue,
    ) -> Result<(), ObjectError> {
        let entry = self.table(table_id)?.lookup_raw(handle)?;
        let phase = accounting.region_phase(entry.owner)?;
        if accounting.is_cleanup_fenced(entry.owner)?
            || matches!(phase, RegionPhase::Finalizing | RegionPhase::Closed)
        {
            return Err(ObjectError::RegionClosing);
        }
        if !accounting.is_member_at_home(entry.owner)? {
            return Err(ObjectError::Busy);
        }
        Ok(())
    }

    /// Release a handle entry (even if its target object or revocation cell was revoked!).
    /// Requires a live current slot and unfenced owner region (`docs/spec/nucleus-objects.md`).
    pub fn release<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        handle: HandleValue,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        self.check_release_admissible(accounting, table_id, handle)?;

        let (entry, was_charged) = self
            .tables
            .get_mut(table_id)
            .ok_or(ObjectError::NoTable)?
            .remove_slot(handle)?;
        if was_charged {
            accounting.refund_local(entry.owner, 1, 1);
        }

        self.emit_event(
            LinearizationEvent::HandleReleased {
                table_id,
                handle,
                object_id: entry.object_id,
                owner: entry.owner,
            },
            budget,
        );

        if let Some(obj) = self.objects.get_mut(entry.object_id) {
            obj.refcount = obj.refcount.saturating_sub(1);
        }
        self.retire_if_unreachable(accounting, entry.object_id, budget);
        Ok(())
    }

    /// Take from a region that ends what it has: its handles, its home objects with their
    /// cells, its consumers and those that use a home object (DEC-52). Look at `steps` places
    /// and leave in `place` where to go on. An error leaves it at the place that failed.
    pub fn clean_region<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        region: RegionId,
        place: &mut CleanupPlace,
        steps: usize,
        budget: &mut AllocBudget,
    ) -> Result<Cleanup, ObjectError> {
        for _ in 0..steps {
            *place = match *place {
                CleanupPlace::Start => self.first_slot(0, self.tables.len()),
                CleanupPlace::Handle {
                    table,
                    slot,
                    slots,
                    end,
                } if table < end.min(self.tables.len())
                    && slot >= slots.min(self.tables.get(table).map_or(0, |t| t.slots.len())) =>
                {
                    self.first_slot(table + 1, end.min(self.tables.len()))
                }
                CleanupPlace::Handle {
                    table,
                    slot,
                    slots,
                    end,
                } if table < end.min(self.tables.len()) => {
                    let state = self
                        .tables
                        .get(table)
                        .and_then(|t| t.slots.get(slot))
                        .map(|s| s.state);
                    if let Some(SlotState::Occupied(entry)) = state
                        && entry.owner == region
                    {
                        self.drop_handle(accounting, table, slot, &entry, budget)?;
                    }
                    CleanupPlace::Handle {
                        table,
                        slot: slot + 1,
                        slots,
                        end: end.min(self.tables.len()),
                    }
                }
                CleanupPlace::Handle { .. } => CleanupPlace::Object {
                    next: 0,
                    end: self.objects.len(),
                },
                CleanupPlace::Object { next, end } if next < end.min(self.objects.len()) => {
                    if self.is_home(region, next) {
                        self.void_handles_to(next, budget)?;
                    }
                    CleanupPlace::Object {
                        next: next + 1,
                        end: end.min(self.objects.len()),
                    }
                }
                CleanupPlace::Object { .. } => CleanupPlace::Cell {
                    next: 0,
                    end: self.cells.len(),
                },
                CleanupPlace::Cell { next, end } if next < end.min(self.cells.len()) => {
                    if let Some(cell) = self.cells.get(next)
                        && self.is_home(region, cell.object_id)
                    {
                        self.fence_cell(next);
                    }
                    CleanupPlace::Cell {
                        next: next + 1,
                        end: end.min(self.cells.len()),
                    }
                }
                CleanupPlace::Cell { .. } => CleanupPlace::Consumer {
                    next: 0,
                    end: self.consumers.len(),
                    busy: None,
                },
                CleanupPlace::Consumer { next, end, busy }
                    if next < end.min(self.consumers.len()) =>
                {
                    let Some(consumer) = self.consumers.get(next) else {
                        return Ok(Cleanup::More);
                    };
                    let own = consumer.consumer_region == region;
                    let ends = consumer.active && (own || self.is_home(region, consumer.object_id));
                    let stalled = ends && consumer.dma_stalled;
                    if ends && !stalled {
                        let claimant = if own {
                            TicketClaimant::ConsumerClose
                        } else {
                            TicketClaimant::HomeClose
                        };
                        self.teardown_consumer_once(accounting, next, claimant, budget)?;
                    }
                    CleanupPlace::Consumer {
                        next: next + 1,
                        end: end.min(self.consumers.len()),
                        busy: busy.or(stalled.then_some(next)),
                    }
                }
                CleanupPlace::Consumer {
                    end,
                    busy: Some(first),
                    ..
                } => {
                    let bound = end.min(self.consumers.len());
                    if let Some(consumer) = self.consumers.get(first) {
                        *place = CleanupPlace::Consumer {
                            next: first,
                            end: bound,
                            busy: None,
                        };
                        if consumer.active && consumer.dma_stalled {
                            return Ok(Cleanup::InUse);
                        }
                        // The device has finished since then.
                        *place
                    } else {
                        CleanupPlace::Clean
                    }
                }
                CleanupPlace::Consumer { .. } => CleanupPlace::Clean,
                CleanupPlace::Clean => break,
            };
        }
        Ok(if *place == CleanupPlace::Clean {
            Cleanup::Retired
        } else {
            Cleanup::More
        })
    }

    /// The cleanup comes to this handle table.
    fn first_slot(&self, table: TableId, end: TableId) -> CleanupPlace {
        CleanupPlace::Handle {
            table,
            slot: 0,
            slots: self.tables.get(table).map_or(0, |table| table.slots.len()),
            end,
        }
    }

    fn is_home(&self, region: RegionId, object_id: ObjectId) -> bool {
        self.objects
            .get(object_id)
            .is_some_and(|o| o.home == region)
    }

    /// The owner of this handle ends. Its prepaid teardown pays.
    fn drop_handle<A: RegionAccounting>(
        &mut self,
        accounting: &mut A,
        table_id: TableId,
        slot: usize,
        entry: &HandleEntry,
        budget: &mut AllocBudget,
    ) -> Result<(), ObjectError> {
        let handle = HandleValue {
            slot,
            generation: entry.slot_generation,
        };
        let (_, was_charged) = self
            .tables
            .get_mut(table_id)
            .ok_or(ObjectError::NoTable)?
            .remove_slot(handle)?;
        if was_charged {
            accounting.refund_local(entry.owner, 1, 0);
            accounting.spend_teardown(entry.owner, 1);
        }
        if let Some(obj) = self.objects.get_mut(entry.object_id) {
            obj.refcount = obj.refcount.saturating_sub(1);
        }
        self.retire_if_unreachable(accounting, entry.object_id, budget);
        Ok(())
    }

    /// Whether the cleanup of `region` left nothing behind `place`.
    pub fn is_clean_behind(&self, region: RegionId, place: CleanupPlace) -> bool {
        const ALL: usize = usize::MAX;
        let (tables, slots, objects, cells, consumers) = match place {
            CleanupPlace::Start => (0, 0, 0, 0, 0),
            CleanupPlace::Handle { table, slot, .. } => (table, slot, 0, 0, 0),
            CleanupPlace::Object { next, .. } => (ALL, 0, next, 0, 0),
            CleanupPlace::Cell { next, .. } => (ALL, 0, ALL, next, 0),
            CleanupPlace::Consumer { next, .. } => (ALL, 0, ALL, ALL, next),
            CleanupPlace::Clean => (ALL, 0, ALL, ALL, ALL),
        };
        // From the first one that was busy on, all of them have their turn again.
        let again = match place {
            CleanupPlace::Consumer { busy, .. } => busy.unwrap_or(ALL),
            _ => ALL,
        };
        let tables = self
            .tables
            .as_slice()
            .iter()
            .enumerate()
            .flat_map(|(at, t)| {
                let seen = match at.cmp(&tables) {
                    core::cmp::Ordering::Less => ALL,
                    core::cmp::Ordering::Equal => slots,
                    core::cmp::Ordering::Greater => 0,
                };
                t.slots().iter().take(seen)
            });
        let mut handles = tables.filter_map(|slot| match slot.state {
            SlotState::Occupied(entry) => Some(entry.owner),
            _ => None,
        });
        let mut objects = self.objects.as_slice().iter().take(objects);
        let mut cells = self.cells.as_slice().iter().take(cells);
        let consumers = consumers.min(again);
        let mut consumers = self.consumers.as_slice().iter().take(consumers);
        handles.all(|owner| owner != region)
            && objects.all(|o| o.home != region || o.revoked)
            && cells
                .all(|c| c.state != CellDrainState::Active || !self.is_home(region, c.object_id))
            && consumers.all(|c| {
                let ends = c.consumer_region == region || self.is_home(region, c.object_id);
                !(c.active && ends)
            })
    }

    /// Independent census walking every object, handle table, revocation cell, and consumer.
    pub fn census(&self) -> ObjectCensus {
        let mut live_objects = 0usize;
        let mut revoked_objects = 0usize;
        let mut retired_objects = 0usize;
        for obj in self.objects.as_slice() {
            if obj.retired {
                retired_objects += 1;
            }
            if obj.revoked {
                revoked_objects += 1;
            } else if !obj.retired {
                live_objects += 1;
            }
        }
        let mut total_live_handles = 0usize;
        let mut retired_exhausted_slots = 0usize;
        for t in self.tables.as_slice() {
            total_live_handles += t.occupied_count();
            retired_exhausted_slots += t.retired_exhausted_count();
        }
        let mut active_consumers_total = 0usize;
        let mut active_consumers_on_revoked_objects = 0usize;
        let mut active_consumers_on_revoked_cells = 0usize;
        let mut unclaimed_tickets_on_removed_consumers = 0usize;
        for c in self.consumers.as_slice() {
            if c.active {
                active_consumers_total += 1;
                if self.objects.get(c.object_id).is_some_and(|o| o.revoked) {
                    active_consumers_on_revoked_objects += 1;
                }
                if c.revocation_chain.as_slice().iter().any(|&cid| {
                    self.cells
                        .get(cid)
                        .is_some_and(|cell| cell.state != CellDrainState::Active)
                }) {
                    active_consumers_on_revoked_cells += 1;
                }
            } else if c.ticket_claimant.is_none() {
                unclaimed_tickets_on_removed_consumers += 1;
            }
        }
        ObjectCensus {
            total_objects: self.objects.len(),
            live_objects,
            revoked_objects,
            retired_objects,
            total_live_handles,
            retired_exhausted_slots,
            active_consumers_total,
            active_consumers_on_revoked_objects,
            active_consumers_on_revoked_cells,
            unclaimed_tickets_on_removed_consumers,
        }
    }
}

// ---------------------------------------------------------------------------
// Lock-free / atomic transition-guarded concurrency fabric for Miri weak-memory
// verification of `fos-heu` (whole-object revocation racing grant publication)
// and §7.5 (3-way closer race on prepaid teardown tickets).
// 100% `#![no_std]` + `#![forbid(unsafe_code)]`.
// ---------------------------------------------------------------------------

const TICKET_UNCLAIMED: u8 = 0;
const TICKET_HOME: u8 = 1;
const TICKET_CONSUMER: u8 = 2;
const TICKET_CELL: u8 = 3;

/// Atomic publication/revocation guard serializing grant publication with whole-object
/// generation bump and selective cell fence under real multi-threaded Miri races (`fos-heu`).
pub struct AtomicRevocationObject {
    transition_lock: AtomicBool,
    object_revoked: AtomicBool,
    object_generation: AtomicU64,
    cell_active: AtomicBool,
    cell_retired_sticky: AtomicBool,
    published_slots: FallibleVec<AtomicU64>,
    ticket_states: FallibleVec<AtomicU8>,
    dma_stalled: FallibleVec<AtomicBool>,
}

impl AtomicRevocationObject {
    pub fn try_new(max_grants: usize, budget: &mut AllocBudget) -> Result<Self, ObjectError> {
        let mut published_slots = FallibleVec::try_with_capacity(max_grants, budget)?;
        let mut ticket_states = FallibleVec::try_with_capacity(max_grants, budget)?;
        let mut dma_stalled = FallibleVec::try_with_capacity(max_grants, budget)?;
        for _ in 0..max_grants {
            published_slots.try_push(AtomicU64::new(0), budget)?;
            ticket_states.try_push(AtomicU8::new(TICKET_UNCLAIMED), budget)?;
            dma_stalled.try_push(AtomicBool::new(false), budget)?;
        }
        Ok(Self {
            transition_lock: AtomicBool::new(false),
            object_revoked: AtomicBool::new(false),
            object_generation: AtomicU64::new(1),
            cell_active: AtomicBool::new(true),
            cell_retired_sticky: AtomicBool::new(false),
            published_slots,
            ticket_states,
            dma_stalled,
        })
    }

    fn lock_guard(&self) {
        while self
            .transition_lock
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            spin_loop();
        }
    }

    fn unlock_guard(&self) {
        self.transition_lock.store(false, Ordering::Release);
    }

    pub fn generation(&self) -> u64 {
        self.object_generation.load(Ordering::Acquire)
    }

    pub fn cell_retired(&self) -> bool {
        self.cell_retired_sticky.load(Ordering::Acquire)
    }

    /// Attempt to publish grant `slot` for `expected_gen` under the transition guard (`fos-heu`).
    pub fn publish_grant(
        &self,
        slot: usize,
        expected_gen: u64,
        stalled_dma: bool,
    ) -> Result<u64, ObjectError> {
        let pub_cell = self
            .published_slots
            .get(slot)
            .ok_or(ObjectError::ForeignConsumerLimitExceeded)?;
        let dma_cell = self
            .dma_stalled
            .get(slot)
            .ok_or(ObjectError::ForeignConsumerLimitExceeded)?;
        self.lock_guard();
        let cur_gen = self.object_generation.load(Ordering::Acquire);
        let active = self.cell_active.load(Ordering::Acquire);
        if cur_gen != expected_gen || !active {
            self.unlock_guard();
            return Err(ObjectError::Revoked);
        }
        if pub_cell.load(Ordering::Acquire) != 0 {
            self.unlock_guard();
            return Err(ObjectError::Busy);
        }
        dma_cell.store(stalled_dma, Ordering::Release);
        pub_cell.store(expected_gen, Ordering::Release);
        self.unlock_guard();
        Ok(expected_gen)
    }

    pub fn quiesce_dma(&self, slot: usize) {
        if let Some(d) = self.dma_stalled.get(slot) {
            d.store(false, Ordering::Release);
        }
    }

    fn try_claim_slot(&self, slot: usize, claimant: u8) -> Result<bool, ObjectError> {
        let pub_cell = self
            .published_slots
            .get(slot)
            .ok_or(ObjectError::NoConsumer)?;
        if pub_cell.load(Ordering::Acquire) == 0 {
            return Ok(false);
        }
        if self
            .dma_stalled
            .get(slot)
            .is_some_and(|d| d.load(Ordering::Acquire))
        {
            return Err(ObjectError::DmaStalled);
        }
        let ticket = self
            .ticket_states
            .get(slot)
            .ok_or(ObjectError::NoConsumer)?;
        Ok(ticket
            .compare_exchange(
                TICKET_UNCLAIMED,
                claimant,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_ok())
    }

    pub fn revoke_whole_object(&self) -> (u64, usize, usize) {
        self.lock_guard();
        let next_gen = if !self.object_revoked.swap(true, Ordering::AcqRel) {
            self.object_generation.fetch_add(1, Ordering::AcqRel) + 1
        } else {
            self.object_generation.load(Ordering::Acquire)
        };
        self.cell_active.store(false, Ordering::Release);
        self.unlock_guard();

        let mut claimed = 0usize;
        let mut stalled = 0usize;
        for slot in 0..self.published_slots.len() {
            match self.try_claim_slot(slot, TICKET_HOME) {
                Ok(true) => claimed += 1,
                Ok(false) => {}
                Err(ObjectError::DmaStalled) => stalled += 1,
                Err(_) => {}
            }
        }
        if self.remaining_active_mappings() == 0 {
            self.cell_retired_sticky.store(true, Ordering::Release);
        }
        (next_gen, claimed, stalled)
    }

    pub fn revoke_selective(&self) -> (RevokeOutcome, usize) {
        self.lock_guard();
        self.cell_active.store(false, Ordering::Release);
        self.unlock_guard();

        let mut claimed = 0usize;
        for slot in 0..self.published_slots.len() {
            match self.try_claim_slot(slot, TICKET_CELL) {
                Ok(true) => claimed += 1,
                Ok(false) | Err(ObjectError::DmaStalled) => {}
                Err(_) => {}
            }
        }
        if self.remaining_active_mappings() == 0 {
            self.cell_retired_sticky.store(true, Ordering::Release);
            (RevokeOutcome::Retired, claimed)
        } else {
            (RevokeOutcome::Draining, claimed)
        }
    }

    pub fn consumer_close_range(&self, start: usize, end: usize) -> usize {
        let mut claimed = 0usize;
        let bound = end.min(self.published_slots.len());
        for slot in start..bound {
            if let Ok(true) = self.try_claim_slot(slot, TICKET_CONSUMER) {
                claimed += 1;
            }
        }
        if !self.cell_active.load(Ordering::Acquire) && self.remaining_active_mappings() == 0 {
            self.cell_retired_sticky.store(true, Ordering::Release);
        }
        claimed
    }

    pub fn remaining_active_mappings(&self) -> usize {
        let mut active = 0usize;
        for slot in 0..self.published_slots.len() {
            let published = self.published_slots.as_slice()[slot].load(Ordering::Acquire) != 0;
            let claimed =
                self.ticket_states.as_slice()[slot].load(Ordering::Acquire) != TICKET_UNCLAIMED;
            if published && !claimed {
                active += 1;
            }
        }
        active
    }

    pub fn totals(&self) -> (usize, usize) {
        let mut published = 0usize;
        let mut claimed = 0usize;
        for slot in 0..self.published_slots.len() {
            if self.published_slots.as_slice()[slot].load(Ordering::Acquire) != 0 {
                published += 1;
            }
            if self.ticket_states.as_slice()[slot].load(Ordering::Acquire) != TICKET_UNCLAIMED {
                claimed += 1;
            }
        }
        (published, claimed)
    }

    pub fn is_grant_live(&self, slot: usize, grant_gen: u64) -> bool {
        let cur_gen = self.object_generation.load(Ordering::Acquire);
        let active = self.cell_active.load(Ordering::Acquire);
        let pub_gen = self
            .published_slots
            .get(slot)
            .map_or(0, |s| s.load(Ordering::Acquire));
        let unclaimed = self
            .ticket_states
            .get(slot)
            .is_some_and(|t| t.load(Ordering::Acquire) == TICKET_UNCLAIMED);
        cur_gen == grant_gen && active && pub_gen == grant_gen && unclaimed
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn create_object_rejects_orphan_revoker_and_non_region_accept_entry() {
        let mut budget = AllocBudget::unlimited();
        let mut ledger = SimpleRegionLedger::new_root(1024, 0, 1024, false, &mut budget).unwrap();
        let mut mgr = ObjectManager::new(false);
        let table = mgr.create_table(1, 16, 16, &mut budget).unwrap();

        let revoker_opts = CreateOptions {
            kind: ObjectKind::Revoker,
            ..CreateOptions::value_cell(42)
        };
        assert_eq!(
            mgr.create_object(&mut ledger, table, 0, revoker_opts, None, &mut budget),
            Err(ObjectError::WrongObjectKind)
        );

        let bad_accept = CreateOptions {
            initial_rights: Rights::READ.union(Rights::ACCEPT_ENTRY),
            ..CreateOptions::value_cell(7)
        };
        assert_eq!(
            mgr.create_object(&mut ledger, table, 0, bad_accept, None, &mut budget),
            Err(ObjectError::RightsDenied)
        );

        let region_accept = CreateOptions {
            kind: ObjectKind::Region,
            initial_rights: Rights::READ.union(Rights::ACCEPT_ENTRY),
            ..CreateOptions::value_cell(0)
        };
        assert!(
            mgr.create_object(&mut ledger, table, 0, region_accept, Some(0), &mut budget)
                .is_ok()
        );
    }
}
