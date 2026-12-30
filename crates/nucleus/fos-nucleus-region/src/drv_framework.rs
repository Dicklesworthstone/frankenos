//! `DRV.01 G1` (`fos-miugb`: `fos-1xv3`, `fos-xkel`, `fos-98e5`, `fos-rpkd`,
//! `fos-zws7`, `fos-p8wd`):
//! Driver framework: device capabilities, supervision, and typestate sessions
//! (`§11.1`, `§11.11`, `DEC-12`, `FOS-INV-24`):
//! - Compile-time typestate driver session (`Discovered -> Bound -> Configured ->
//!   Running -> Quiescing -> Released`, with `Faulted` reachable from every state).
//! - Unmatched devices stay `Unclaimed` with `bus_mastering == false` and an empty
//!   blocking IOMMU domain.
//! - Conservative transitive isolation & reset-group admission (`fos-1xv3`):
//!   refuses granting one function of a group sharing reset, requester ID, or
//!   peer routing; fences active grants on topology generation change.
//! - Typed device grants & subpage host-granule protection (`fos-xkel`): traps
//!   and refuses direct MMIO mapping when a doorbell shares a 4 KiB or 16 KiB
//!   granule with MSI-X or protected registers, requiring typed width-checked
//!   mediated doorbell access while trapping protected/unknown/crossing offsets.
//! - Owner-held DMA slots & non-coherent bidirectional cache synchronization
//!   (`fos-98e5`): models distinct `cpu_cache` and `main_ram` lines with data
//!   sentinels in both directions (`ToDevice` / `FromDevice`), refusing competing
//!   accesses and shared cache-line writers.
//! - Sequenced edge-triggered interrupt arming with poll rechecks (`fos-rpkd`):
//!   delivering an IRQ between drain and `interrupt_arm` returns `IrqArmBusy`
//!   without unmasking or stranding work, plus unconditional-arm negative control.
//! - Quarantine retirement gated on trusted kernel reset proof (`fos-zws7`):
//!   delays buffer reuse and routing restoration until DMA drain, ATC completion,
//!   status-zero reset verification, and IOTLB invalidation produce a kernel
//!   `RetirementProof`, plus `devd` restart-intensity exhaustion.
//!
//! Strictly `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, zero external crates,
//! fallible `AllocBudget` allocation discipline.
#![forbid(unsafe_code)]

use core::marker::PhantomData;
use fos_frame_sync::AllocBudget;
use fos_nucleus_collections::FallibleVec;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrvError {
    OutOfMemory,
    InvalidConfig,
    DeviceNotFound,
    InseparableIsolationGroup,
    TopologyStale,
    SubpageProtectedAlias,
    ProtectedRegisterTrapped,
    InvalidAccessWidth,
    SlotNotFound,
    SlotOwnershipViolation,
    CacheLineSharedViolation,
    IrqArmBusy { current_seq: u64 },
    RetirementNotProven,
    UntrustedResetAck,
    RestartLimitExceeded,
    DeviceFaulted,
    InvariantViolation(&'static str),
}

// ============================================================================
// 1. Compile-time Typestate Driver Session (`§11.1`)
// ============================================================================

pub struct Discovered;
pub struct Bound;
pub struct Configured;
pub struct Running;
pub struct Quiescing;
pub struct Released;
pub struct Faulted;

/// Typestate driver session whose lifecycle state is enforced at compile time!
#[derive(Debug)]
pub struct DriverSession<S> {
    pub device_id: u32,
    pub epoch: u64,
    pub topology_gen: u64,
    _state: PhantomData<S>,
}

impl DriverSession<Discovered> {
    pub const fn discover(device_id: u32, topology_gen: u64) -> Self {
        Self {
            device_id,
            epoch: 0,
            topology_gen,
            _state: PhantomData,
        }
    }

    pub const fn bind(self, epoch: u64) -> DriverSession<Bound> {
        DriverSession {
            device_id: self.device_id,
            epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

impl DriverSession<Bound> {
    pub const fn configure(self) -> DriverSession<Configured> {
        DriverSession {
            device_id: self.device_id,
            epoch: self.epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

impl DriverSession<Configured> {
    pub const fn start(self) -> DriverSession<Running> {
        DriverSession {
            device_id: self.device_id,
            epoch: self.epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

impl DriverSession<Running> {
    pub const fn quiesce(self) -> DriverSession<Quiescing> {
        DriverSession {
            device_id: self.device_id,
            epoch: self.epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

impl DriverSession<Quiescing> {
    pub const fn release(self) -> DriverSession<Released> {
        DriverSession {
            device_id: self.device_id,
            epoch: self.epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

impl<S> DriverSession<S> {
    /// `Faulted` is reachable from EVERY lifecycle state (`§11.1`).
    pub const fn fault(self) -> DriverSession<Faulted> {
        DriverSession {
            device_id: self.device_id,
            epoch: self.epoch,
            topology_gen: self.topology_gen,
            _state: PhantomData,
        }
    }
}

// ============================================================================
// 2. Isolation Groups, Subpage Register Grants, Non-Coherent DMA, IRQs, Quarantine
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceFunction {
    pub func_id: u32,
    pub requester_id: u16,
    pub reset_domain: u16,
    pub peer_group: u16,
    pub acs_isolated: bool,
    pub matched: bool,
    pub bus_mastering: bool,
    pub domain_id: Option<u64>,
    pub active_epoch: u64,
    pub quarantined: bool,
    pub faulted_permanently: bool,
    pub restart_count: u32,
    pub max_restarts: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegisterGrant {
    pub func_id: u32,
    pub bar_base: u64,
    pub bar_len: u64,
    pub protected_off: u64,
    pub protected_len: u64,
    pub doorbell_off: u64,
    pub doorbell_width: u64,
    pub host_granule: u64,
    pub direct_mmio_allowed: bool,
    pub mediated_doorbell_writes: u64,
    pub last_doorbell_value: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDir {
    ToDevice,
    FromDevice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotOwner {
    Allocator,
    Driver { func_id: u32 },
    Device { func_id: u32, dir: DmaDir },
    Quarantined { func_id: u32, epoch: u64 },
}

/// Non-coherent DMA slot modeling distinct `cpu_cache` vs `main_ram` bytes (`fos-98e5`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaSlot {
    pub slot_id: u32,
    pub cache_line_id: u64,
    pub owner: SlotOwner,
    pub cpu_cache: [u8; 8],
    pub main_ram: [u8; 8],
    pub synced_for_cpu: bool,
}

/// Sequenced edge-triggered interrupt object (`fos-rpkd`, `§11.1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SequencedIrq {
    pub irq_id: u32,
    pub func_id: u32,
    pub epoch: u64,
    pub masked: bool,
    pub irq_seq: u64,
    pub consumed_seq: u64,
    pub port_overflow_pending: bool,
    pub stranded_edges: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ResetDrainState {
    pub func_id: u32,
    pub quarantined_epoch: u64,
    pub bus_master_cleared: bool,
    pub dma_drained: bool,
    pub atc_invalidated: bool,
    pub status_zero_verified: bool,
    pub iotlb_invalidated: bool,
    pub routing_restored: bool,
    pub retirement_proven: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetirementProof {
    pub func_id: u32,
    pub retired_epoch: u64,
}

fn page_span(addr: u64, len: u64, granule: u64) -> Option<(u64, u64)> {
    if len == 0 || granule == 0 || !granule.is_power_of_two() {
        return None;
    }
    let start = addr & !(granule - 1);
    let end_raw = addr.checked_add(len)?;
    let end = end_raw.checked_add(granule - 1)? & !(granule - 1);
    Some((start, end))
}

fn overlaps(a0: u64, a1: u64, b0: u64, b1: u64) -> bool {
    a0 < b1 && b0 < a1
}

/// `DRV.01 G1` Driver Framework & `devd` Supervision Runtime (`FOS-INV-24`).
pub struct DriverFramework {
    topology_gen: u64,
    next_domain_id: u64,
    functions: FallibleVec<DeviceFunction>,
    grants: FallibleVec<RegisterGrant>,
    slots: FallibleVec<DmaSlot>,
    irqs: FallibleVec<SequencedIrq>,
    drains: FallibleVec<ResetDrainState>,
    proofs: FallibleVec<RetirementProof>,
    /// Tracks the `domain_id` captured on quarantine (1:1 with `functions`) so a subsequent
    /// `on_topology_change()` cannot orphan multi-function domain peers and requires no allocation.
    quarantined_domains: FallibleVec<Option<u64>>,
}

impl DriverFramework {
    pub const fn new() -> Self {
        Self {
            topology_gen: 1,
            next_domain_id: 1,
            functions: FallibleVec::new(),
            grants: FallibleVec::new(),
            slots: FallibleVec::new(),
            irqs: FallibleVec::new(),
            drains: FallibleVec::new(),
            proofs: FallibleVec::new(),
            quarantined_domains: FallibleVec::new(),
        }
    }

    pub const fn topology_gen(&self) -> u64 {
        self.topology_gen
    }

    pub fn function(&self, func_id: u32) -> Option<DeviceFunction> {
        self.functions
            .as_slice()
            .iter()
            .find(|f| f.func_id == func_id)
            .copied()
    }

    pub fn register_grant(&self, func_id: u32) -> Option<RegisterGrant> {
        self.grants
            .as_slice()
            .iter()
            .find(|g| g.func_id == func_id)
            .copied()
    }

    pub fn dma_slot(&self, slot_id: u32) -> Option<DmaSlot> {
        self.slots
            .as_slice()
            .iter()
            .find(|s| s.slot_id == slot_id)
            .copied()
    }

    pub fn irq(&self, irq_id: u32) -> Option<SequencedIrq> {
        self.irqs
            .as_slice()
            .iter()
            .find(|i| i.irq_id == irq_id)
            .copied()
    }

    pub fn drain_state(&self, func_id: u32) -> Option<ResetDrainState> {
        self.drains
            .as_slice()
            .iter()
            .find(|d| d.func_id == func_id)
            .copied()
    }

    /// Discover a PCI/platform function; starts `Unclaimed` with `bus_mastering = false` (`§11.1`).
    #[allow(clippy::too_many_arguments)]
    pub fn discover_function(
        &mut self,
        func_id: u32,
        requester_id: u16,
        reset_domain: u16,
        peer_group: u16,
        acs_isolated: bool,
        max_restarts: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), DrvError> {
        if self.function(func_id).is_some() {
            return Err(DrvError::InvalidConfig);
        }
        self.functions
            .try_reserve(1, budget)
            .map_err(|_| DrvError::OutOfMemory)?;
        self.quarantined_domains
            .try_reserve(1, budget)
            .map_err(|_| DrvError::OutOfMemory)?;
        self.functions
            .try_push(
                DeviceFunction {
                    func_id,
                    requester_id,
                    reset_domain,
                    peer_group,
                    acs_isolated,
                    matched: false,
                    bus_mastering: false,
                    domain_id: None,
                    active_epoch: 0,
                    quarantined: false,
                    faulted_permanently: false,
                    restart_count: 0,
                    max_restarts: max_restarts.max(1),
                },
                budget,
            )
            .map_err(|_| DrvError::OutOfMemory)?;
        self.quarantined_domains
            .try_push(None, budget)
            .map_err(|_| DrvError::OutOfMemory)
    }

    fn shares_isolation_dependency(a: &DeviceFunction, b: &DeviceFunction) -> bool {
        if a.func_id == b.func_id {
            return false;
        }
        // Conservative union of requester alias, shared reset domain, and non-ACS peer path!
        a.requester_id == b.requester_id
            || a.reset_domain == b.reset_domain
            || (a.peer_group == b.peer_group && (!a.acs_isolated || !b.acs_isolated))
    }

    /// `fos-1xv3`: Admit a set of functions into ONE protection domain under `expected_topology_gen`.
    /// Computes the transitive closure over requester alias, peer routing, and reset dependencies:
    /// refuses any partial subset splitting an inseparable group (`InseparableIsolationGroup`)!
    pub fn admit_isolation_group(
        &mut self,
        requested_funcs: &[u32],
        expected_topology_gen: u64,
    ) -> Result<u64, DrvError> {
        if expected_topology_gen != self.topology_gen {
            return Err(DrvError::TopologyStale);
        }
        if requested_funcs.is_empty() {
            return Err(DrvError::InvalidConfig);
        }
        // Validate every requested function exists and is not quarantined/faulted/already owned.
        for (idx, &fid) in requested_funcs.iter().enumerate() {
            if requested_funcs[..idx].contains(&fid) {
                return Err(DrvError::InvalidConfig);
            }
            let Some(f) = self.function(fid) else {
                return Err(DrvError::DeviceNotFound);
            };
            if f.faulted_permanently {
                return Err(DrvError::DeviceFaulted);
            }
            if f.quarantined {
                return Err(DrvError::RetirementNotProven);
            }
            if f.domain_id.is_some() {
                return Err(DrvError::InseparableIsolationGroup);
            }
        }
        // Transitive closure check: EVERY external function sharing a dependency with any member
        // of `requested_funcs` MUST also be included — never silently expand authority!
        for &fid in requested_funcs {
            let f = self.function(fid).ok_or(DrvError::DeviceNotFound)?;
            for other in self.functions.as_slice() {
                if Self::shares_isolation_dependency(&f, other)
                    && !requested_funcs.contains(&other.func_id)
                {
                    return Err(DrvError::InseparableIsolationGroup);
                }
            }
        }
        let domain_id = self.next_domain_id;
        self.next_domain_id += 1;
        for &fid in requested_funcs {
            if let Some(pos) = self
                .functions
                .as_slice()
                .iter()
                .position(|f| f.func_id == fid)
                && let Some(fm) = self.functions.get_mut(pos)
            {
                fm.matched = true;
                fm.domain_id = Some(domain_id);
                fm.active_epoch = fm.active_epoch.saturating_add(1);
                fm.bus_mastering = true;
            }
        }
        Ok(domain_id)
    }

    /// Advance `topology_gen` on bus/ACS/reset change, fencing all active grants for requalification.
    pub fn on_topology_change(&mut self) -> u64 {
        self.topology_gen = self.topology_gen.saturating_add(1);
        for i in 0..self.slots.len() {
            if let SlotOwner::Device { func_id, .. } = self.slots.as_slice()[i].owner
                && let Some(f) = self.function(func_id)
            {
                let epoch = f.active_epoch;
                if let Some(sm) = self.slots.get_mut(i) {
                    sm.owner = SlotOwner::Quarantined { func_id, epoch };
                }
                if let Some(fpos) = self
                    .functions
                    .as_slice()
                    .iter()
                    .position(|m| m.func_id == func_id)
                    && let Some(fm) = self.functions.get_mut(fpos)
                {
                    fm.quarantined = true;
                }
            }
        }
        // Propagate quarantine across every peer sharing an active domain with a quarantined
        // function BEFORE clearing `domain_id`, so multi-function peers cannot be re-admitted
        // while shared DMA hardware is still un-drained (`FOS-INV-24`).
        for i in 0..self.functions.len() {
            let f = self.functions.as_slice()[i];
            if !f.quarantined
                && let Some(dom) = f.domain_id
                && self
                    .functions
                    .as_slice()
                    .iter()
                    .any(|other| other.quarantined && other.domain_id == Some(dom))
                && let Some(fm) = self.functions.get_mut(i)
            {
                fm.quarantined = true;
            }
        }
        // Quarantine driver-held DMA slots for every quarantined function so none stay Driver-owned
        // once `domain_id` is cleared.
        for i in 0..self.slots.len() {
            if let SlotOwner::Driver { func_id } = self.slots.as_slice()[i].owner
                && let Some(f) = self.function(func_id)
                && f.quarantined
                && let Some(sm) = self.slots.get_mut(i)
            {
                sm.owner = SlotOwner::Quarantined {
                    func_id,
                    epoch: f.active_epoch,
                };
            }
        }
        for i in 0..self.functions.len() {
            let f = self.functions.as_slice()[i];
            if f.quarantined
                && f.domain_id.is_some()
                && let Some(qdom) = self.quarantined_domains.get_mut(i)
            {
                *qdom = f.domain_id;
            }
            if let Some(fm) = self.functions.get_mut(i) {
                fm.bus_mastering = false;
                fm.domain_id = None;
            }
        }
        for i in 0..self.irqs.len() {
            if let Some(im) = self.irqs.get_mut(i) {
                im.masked = true;
            }
        }
        self.topology_gen
    }

    /// `fos-xkel`: Issue a typed register grant for `func_id` under `host_granule` (`4096` or `16384`).
    /// If the doorbell offset shares a host granule with a protected register (e.g. MSI-X table),
    /// `direct_mmio_allowed` is forced to `false` so direct MMIO mapping fails closed and ONLY
    /// typed, width-checked mediated doorbell writes succeed!
    #[allow(clippy::too_many_arguments)]
    pub fn issue_register_grant(
        &mut self,
        func_id: u32,
        bar_base: u64,
        bar_len: u64,
        protected_off: u64,
        protected_len: u64,
        doorbell_off: u64,
        doorbell_width: u64,
        host_granule: u64,
        budget: &mut AllocBudget,
    ) -> Result<RegisterGrant, DrvError> {
        if self.function(func_id).is_none() {
            return Err(DrvError::DeviceNotFound);
        }
        if bar_len == 0
            || protected_len == 0
            || !matches!(doorbell_width, 2 | 4 | 8)
            || !host_granule.is_power_of_two()
            || host_granule < fos_frame_sync::PAGE_SIZE_4K
            || !doorbell_off.is_multiple_of(doorbell_width)
            || protected_off
                .checked_add(protected_len)
                .is_none_or(|e| e > bar_len)
            || doorbell_off
                .checked_add(doorbell_width)
                .is_none_or(|e| e > bar_len)
            || bar_base.checked_add(bar_len).is_none()
        {
            return Err(DrvError::InvalidConfig);
        }
        let db_pa = bar_base + doorbell_off;
        let prot_pa = bar_base + protected_off;
        let (db_s, db_e) =
            page_span(db_pa, doorbell_width, host_granule).ok_or(DrvError::InvalidConfig)?;
        let (pr_s, pr_e) =
            page_span(prot_pa, protected_len, host_granule).ok_or(DrvError::InvalidConfig)?;
        // Also ensure doorbell bytes themselves do not overlap protected bytes!
        if overlaps(
            doorbell_off,
            doorbell_off + doorbell_width,
            protected_off,
            protected_off + protected_len,
        ) {
            return Err(DrvError::ProtectedRegisterTrapped);
        }
        let subpage_aliased = overlaps(db_s, db_e, pr_s, pr_e);
        let grant = RegisterGrant {
            func_id,
            bar_base,
            bar_len,
            protected_off,
            protected_len,
            doorbell_off,
            doorbell_width,
            host_granule,
            direct_mmio_allowed: !subpage_aliased,
            mediated_doorbell_writes: 0,
            last_doorbell_value: 0,
        };
        if let Some(pos) = self
            .grants
            .as_slice()
            .iter()
            .position(|g| g.func_id == func_id)
        {
            if let Some(gm) = self.grants.get_mut(pos) {
                *gm = grant;
            }
        } else {
            self.grants
                .try_push(grant, budget)
                .map_err(|_| DrvError::OutOfMemory)?;
        }
        Ok(grant)
    }

    /// `fos-xkel`: Attempt direct MMIO mapping of the doorbell page — STRICTLY REFUSED when the
    /// doorbell shares a host granule with protected registers (`SubpageProtectedAlias`) or when
    /// the function is quarantined, permanently faulted, or lacks an active isolation domain!
    pub fn request_direct_mmio_map(&self, func_id: u32) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::ProtectedRegisterTrapped);
        }
        let Some(g) = self.register_grant(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if !g.direct_mmio_allowed {
            return Err(DrvError::SubpageProtectedAlias);
        }
        Ok(())
    }

    /// `fos-xkel`: Typed, width-checked, alignment-checked mediated MMIO write.
    /// Traps protected offsets, unknown offsets, crossing accesses, and mismatched widths!
    pub fn mediated_mmio_write(
        &mut self,
        func_id: u32,
        offset: u64,
        width: u64,
        value: u64,
    ) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::ProtectedRegisterTrapped);
        }
        let Some(pos) = self
            .grants
            .as_slice()
            .iter()
            .position(|g| g.func_id == func_id)
        else {
            return Err(DrvError::DeviceNotFound);
        };
        let g = self.grants.as_slice()[pos];
        let Some(end) = offset.checked_add(width) else {
            return Err(DrvError::InvalidAccessWidth);
        };
        if end > g.bar_len
            || width == 0
            || !matches!(width, 1 | 2 | 4 | 8)
            || !offset.is_multiple_of(width)
        {
            return Err(DrvError::InvalidAccessWidth);
        }
        // Trap any touch or crossing into protected registers!
        if overlaps(
            offset,
            end,
            g.protected_off,
            g.protected_off + g.protected_len,
        ) {
            return Err(DrvError::ProtectedRegisterTrapped);
        }
        // Only the exact declared doorbell offset and width are admitted!
        if offset != g.doorbell_off || width != g.doorbell_width {
            return Err(DrvError::ProtectedRegisterTrapped);
        }
        if let Some(gm) = self.grants.get_mut(pos) {
            gm.mediated_doorbell_writes += 1;
            gm.last_doorbell_value = value;
        }
        Ok(())
    }

    /// `fos-98e5`: Allocate a DMA slot owned by `func_id` on an exclusive `cache_line_id`
    /// (refuses sharing one cache line across independent writers!).
    pub fn alloc_dma_slot(
        &mut self,
        slot_id: u32,
        func_id: u32,
        cache_line_id: u64,
        budget: &mut AllocBudget,
    ) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        if self.dma_slot(slot_id).is_some() {
            return Err(DrvError::InvalidConfig);
        }
        // Never share one cache line across independent live writers (`§11.1`)!
        if self
            .slots
            .as_slice()
            .iter()
            .any(|s| s.cache_line_id == cache_line_id && !matches!(s.owner, SlotOwner::Allocator))
        {
            return Err(DrvError::CacheLineSharedViolation);
        }
        self.slots
            .try_push(
                DmaSlot {
                    slot_id,
                    cache_line_id,
                    owner: SlotOwner::Driver { func_id },
                    cpu_cache: [0u8; 8],
                    main_ram: [0u8; 8],
                    synced_for_cpu: true,
                },
                budget,
            )
            .map_err(|_| DrvError::OutOfMemory)
    }

    /// CPU writes a sentinel into `cpu_cache` ONLY while `Driver` owns the slot (non-coherent:
    /// does NOT update `main_ram` until `sync_for_device`!).
    pub fn cpu_write_slot(
        &mut self,
        slot_id: u32,
        func_id: u32,
        sentinel: [u8; 8],
    ) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        let Some(pos) = self
            .slots
            .as_slice()
            .iter()
            .position(|s| s.slot_id == slot_id)
        else {
            return Err(DrvError::SlotNotFound);
        };
        let sm = self.slots.get_mut(pos).ok_or(DrvError::SlotNotFound)?;
        if sm.owner != (SlotOwner::Driver { func_id }) {
            return Err(DrvError::SlotOwnershipViolation);
        }
        sm.cpu_cache = sentinel;
        Ok(())
    }

    /// Negative control helper: inspect what non-coherent hardware observes in `main_ram`!
    pub fn device_peek_main_ram(&self, slot_id: u32) -> Result<[u8; 8], DrvError> {
        let s = self.dma_slot(slot_id).ok_or(DrvError::SlotNotFound)?;
        Ok(s.main_ram)
    }

    /// `fos-98e5` Direction 1 (`sync_for_device`): flushes `cpu_cache -> main_ram` for `ToDevice`
    /// (or invalidates/hands over for `FromDevice`) and transfers ownership `Driver -> Device`!
    pub fn sync_for_device(
        &mut self,
        slot_id: u32,
        func_id: u32,
        dir: DmaDir,
    ) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        let Some(pos) = self
            .slots
            .as_slice()
            .iter()
            .position(|s| s.slot_id == slot_id)
        else {
            return Err(DrvError::SlotNotFound);
        };
        let sm = self.slots.get_mut(pos).ok_or(DrvError::SlotNotFound)?;
        if sm.owner != (SlotOwner::Driver { func_id }) {
            return Err(DrvError::SlotOwnershipViolation);
        }
        if dir == DmaDir::ToDevice {
            // Non-coherent clean: publish CPU cache line to main RAM before doorbell!
            sm.main_ram = sm.cpu_cache;
        }
        sm.synced_for_cpu = false;
        sm.owner = SlotOwner::Device { func_id, dir };
        Ok(())
    }

    /// Device DMA execution on a `Device`-owned slot: reads `main_ram` (`ToDevice`) or writes
    /// `main_ram` ONLY (leaving stale `cpu_cache` untouched until `sync_for_cpu`!) (`FromDevice`).
    pub fn device_dma_transfer(
        &mut self,
        slot_id: u32,
        func_id: u32,
        write_sentinel: Option<[u8; 8]>,
    ) -> Result<[u8; 8], DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || !f.bus_mastering || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        let Some(pos) = self
            .slots
            .as_slice()
            .iter()
            .position(|s| s.slot_id == slot_id)
        else {
            return Err(DrvError::SlotNotFound);
        };
        let sm = self.slots.get_mut(pos).ok_or(DrvError::SlotNotFound)?;
        match sm.owner {
            SlotOwner::Device {
                func_id: owner_fid,
                dir,
            } if owner_fid == func_id => match dir {
                DmaDir::ToDevice => {
                    if write_sentinel.is_some() {
                        return Err(DrvError::SlotOwnershipViolation);
                    }
                    Ok(sm.main_ram)
                }
                DmaDir::FromDevice => {
                    let data = write_sentinel.ok_or(DrvError::InvalidConfig)?;
                    // Non-coherent device writes main RAM directly; cpu_cache remains stale!
                    sm.main_ram = data;
                    Ok(sm.main_ram)
                }
            },
            _ => Err(DrvError::SlotOwnershipViolation),
        }
    }

    /// `fos-98e5` Direction 2 (`sync_for_cpu`): invalidates `cpu_cache <- main_ram` and returns
    /// ownership `Device -> Driver`!
    pub fn sync_for_cpu(&mut self, slot_id: u32, func_id: u32) -> Result<[u8; 8], DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        let Some(pos) = self
            .slots
            .as_slice()
            .iter()
            .position(|s| s.slot_id == slot_id)
        else {
            return Err(DrvError::SlotNotFound);
        };
        let sm = self.slots.get_mut(pos).ok_or(DrvError::SlotNotFound)?;
        match sm.owner {
            SlotOwner::Device {
                func_id: owner_fid,
                dir,
            } if owner_fid == func_id => {
                if dir == DmaDir::FromDevice {
                    // Non-coherent invalidate: reload CPU cache from main RAM!
                    sm.cpu_cache = sm.main_ram;
                }
                sm.synced_for_cpu = true;
                sm.owner = SlotOwner::Driver { func_id };
                Ok(sm.cpu_cache)
            }
            _ => Err(DrvError::SlotOwnershipViolation),
        }
    }

    /// CPU reads slot ONLY when owned by `Driver` and synced for CPU!
    pub fn cpu_read_slot(&self, slot_id: u32, func_id: u32) -> Result<[u8; 8], DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if f.quarantined || f.faulted_permanently || f.domain_id.is_none() {
            return Err(DrvError::SlotOwnershipViolation);
        }
        let s = self.dma_slot(slot_id).ok_or(DrvError::SlotNotFound)?;
        if s.owner != (SlotOwner::Driver { func_id }) || !s.synced_for_cpu {
            return Err(DrvError::SlotOwnershipViolation);
        }
        Ok(s.cpu_cache)
    }

    /// Bind a sequenced interrupt vector for `func_id` (`fos-rpkd`, `§11.1`).
    pub fn bind_irq(
        &mut self,
        irq_id: u32,
        func_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<(), DrvError> {
        let Some(f) = self.function(func_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        if self.irq(irq_id).is_some() {
            return Err(DrvError::InvalidConfig);
        }
        self.irqs
            .try_push(
                SequencedIrq {
                    irq_id,
                    func_id,
                    epoch: f.active_epoch,
                    masked: true,
                    irq_seq: 0,
                    consumed_seq: 0,
                    port_overflow_pending: false,
                    stranded_edges: 0,
                },
                budget,
            )
            .map_err(|_| DrvError::OutOfMemory)
    }

    /// Deliver a hardware interrupt edge: masks vector, increments nonwrapping `irq_seq`, retains
    /// unread edges across Port overflow!
    pub fn deliver_irq_edge(&mut self, irq_id: u32, port_overflow: bool) -> Result<u64, DrvError> {
        let Some(pos) = self.irqs.as_slice().iter().position(|i| i.irq_id == irq_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        let im = self.irqs.get_mut(pos).ok_or(DrvError::DeviceNotFound)?;
        im.masked = true;
        im.irq_seq = im.irq_seq.saturating_add(1);
        if port_overflow {
            im.port_overflow_pending = true;
        }
        Ok(im.irq_seq)
    }

    /// Driver consumes pending Port packet, advancing ONLY its cursor without unmasking hardware!
    pub fn consume_irq_cursor(&mut self, irq_id: u32) -> Result<u64, DrvError> {
        let Some(pos) = self.irqs.as_slice().iter().position(|i| i.irq_id == irq_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        let im = self.irqs.get_mut(pos).ok_or(DrvError::DeviceNotFound)?;
        im.consumed_seq = im.irq_seq;
        im.port_overflow_pending = false;
        Ok(im.consumed_seq)
    }

    /// `fos-rpkd`: Serialized `interrupt_arm(irq_id, expected_seq)`.
    /// If a new edge arrived between drain/recheck and arm (`expected_seq != irq_seq`), REFUSES
    /// the stale arm with `Err(IrqArmBusy { current_seq })` and leaves the vector masked so the
    /// driver drains again — ZERO stranded edges!
    pub fn interrupt_arm(&mut self, irq_id: u32, expected_seq: u64) -> Result<(), DrvError> {
        let Some(pos) = self.irqs.as_slice().iter().position(|i| i.irq_id == irq_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        let (func_id, irq_epoch) = {
            let im = &self.irqs.as_slice()[pos];
            (im.func_id, im.epoch)
        };
        let f = self.function(func_id).ok_or(DrvError::DeviceNotFound)?;
        if f.faulted_permanently
            || f.quarantined
            || f.domain_id.is_none()
            || irq_epoch != f.active_epoch
        {
            if let Some(im) = self.irqs.get_mut(pos) {
                im.masked = true;
            }
            if f.faulted_permanently {
                return Err(DrvError::DeviceFaulted);
            }
            if f.quarantined {
                return Err(DrvError::RetirementNotProven);
            }
            return Err(DrvError::TopologyStale);
        }
        let im = self.irqs.get_mut(pos).ok_or(DrvError::DeviceNotFound)?;
        if im.irq_seq != expected_seq || im.port_overflow_pending {
            // Keep masked so driver drains the newly arrived edge!
            im.masked = true;
            return Err(DrvError::IrqArmBusy {
                current_seq: im.irq_seq,
            });
        }
        im.masked = false;
        Ok(())
    }

    /// `fos-rpkd` negative control: unconditional arm bypassing `expected_seq` check strands any
    /// edge that arrived between recheck and arm!
    pub fn interrupt_arm_unconditional_mutant(&mut self, irq_id: u32) -> Result<u64, DrvError> {
        let Some(pos) = self.irqs.as_slice().iter().position(|i| i.irq_id == irq_id) else {
            return Err(DrvError::DeviceNotFound);
        };
        let im = self.irqs.get_mut(pos).ok_or(DrvError::DeviceNotFound)?;
        let missed = im.irq_seq.saturating_sub(im.consumed_seq);
        im.stranded_edges = im.stranded_edges.saturating_add(missed);
        im.masked = false;
        Ok(missed)
    }

    /// `fos-zws7`: Crash/close a driver region -> revoke registers, mask interrupts, move EVERY
    /// active DMA slot of `func_id` into `Quarantined { epoch }` and create a drain state!
    pub fn crash_and_quarantine(
        &mut self,
        func_id: u32,
        budget: &mut AllocBudget,
    ) -> Result<u64, DrvError> {
        let Some(fpos) = self
            .functions
            .as_slice()
            .iter()
            .position(|f| f.func_id == func_id)
        else {
            return Err(DrvError::DeviceNotFound);
        };
        let f = self.functions.as_slice()[fpos];
        if f.faulted_permanently {
            return Err(DrvError::DeviceFaulted);
        }
        if f.quarantined {
            return Err(DrvError::RetirementNotProven);
        }
        if f.domain_id.is_none() {
            return Err(DrvError::InvalidConfig);
        }
        let old_epoch = f.active_epoch;
        let next_restarts = f.restart_count + 1;

        let drain = ResetDrainState {
            func_id,
            quarantined_epoch: old_epoch,
            bus_master_cleared: false,
            dma_drained: false,
            atc_invalidated: false,
            status_zero_verified: false,
            iotlb_invalidated: false,
            routing_restored: false,
            retirement_proven: false,
        };
        if let Some(dpos) = self
            .drains
            .as_slice()
            .iter()
            .position(|d| d.func_id == func_id)
        {
            if let Some(dm) = self.drains.get_mut(dpos) {
                *dm = drain;
            }
        } else {
            self.drains
                .try_push(drain, budget)
                .map_err(|_| DrvError::OutOfMemory)?;
        }

        let old_dom = self.functions.as_slice()[fpos].domain_id;
        for i in 0..self.functions.len() {
            let m = self.functions.as_slice()[i];
            let matches_group =
                m.func_id == func_id || (old_dom.is_some() && m.domain_id == old_dom);
            if matches_group {
                if let Some(dom) = old_dom
                    && let Some(qdom) = self.quarantined_domains.get_mut(i)
                {
                    *qdom = Some(dom);
                }
                if let Some(fm) = self.functions.get_mut(i) {
                    fm.quarantined = true;
                    if fm.func_id == func_id {
                        fm.restart_count = next_restarts;
                    }
                }
            }
        }
        // Mask all interrupts for EVERY function in the quarantined isolation group!
        for i in 0..self.irqs.len() {
            let irq_fid = self.irqs.as_slice()[i].func_id;
            let in_group = self.functions.as_slice().iter().any(|f| {
                f.func_id == irq_fid
                    && (f.func_id == func_id || (old_dom.is_some() && f.domain_id == old_dom))
            });
            if in_group && let Some(im) = self.irqs.get_mut(i) {
                im.masked = true;
            }
        }
        // Quarantine ALL live DMA slots held by driver or device for EVERY function in the group!
        for i in 0..self.slots.len() {
            let slot_fid = match self.slots.as_slice()[i].owner {
                SlotOwner::Driver { func_id: fid } | SlotOwner::Device { func_id: fid, .. } => {
                    Some(fid)
                }
                _ => None,
            };
            if let Some(fid) = slot_fid
                && let Some(member) = self.functions.as_slice().iter().find(|f| {
                    f.func_id == fid
                        && (f.func_id == func_id || (old_dom.is_some() && f.domain_id == old_dom))
                })
            {
                let member_epoch = member.active_epoch;
                if let Some(sm) = self.slots.get_mut(i) {
                    sm.owner = SlotOwner::Quarantined {
                        func_id: fid,
                        epoch: member_epoch,
                    };
                }
            }
        }
        Ok(old_epoch)
    }

    /// `fos-zws7`: Attempt to release a quarantined DMA slot back to the allocator.
    /// STRICTLY REFUSED until a kernel `RetirementProof` exists for `(func_id, epoch)`!
    pub fn release_quarantined_slot(&mut self, slot_id: u32) -> Result<(), DrvError> {
        let Some(pos) = self
            .slots
            .as_slice()
            .iter()
            .position(|s| s.slot_id == slot_id)
        else {
            return Err(DrvError::SlotNotFound);
        };
        let SlotOwner::Quarantined { func_id, epoch } = self.slots.as_slice()[pos].owner else {
            return Err(DrvError::SlotOwnershipViolation);
        };
        let proven = self
            .proofs
            .as_slice()
            .iter()
            .any(|p| p.func_id == func_id && p.retired_epoch == epoch);
        if !proven {
            return Err(DrvError::RetirementNotProven);
        }
        if let Some(sm) = self.slots.get_mut(pos) {
            sm.owner = SlotOwner::Allocator;
        }
        Ok(())
    }

    /// `fos-zws7`: Untrusted driver ack carries ZERO release authority!
    pub fn untrusted_driver_reset_ack(&self, _func_id: u32) -> Result<(), DrvError> {
        Err(DrvError::UntrustedResetAck)
    }

    /// `fos-zws7`: Trusted kernel reset & retirement pipeline.
    /// Requires EVERY isolation step (clear bus mastering, drain pending DMA, complete ATC
    /// invalidation, verify status-zero reset, invalidate IOTLB) before recording `RetirementProof`,
    /// restoring interrupt routing under function mask, and admitting replacement `epoch + 1`!
    #[allow(clippy::too_many_arguments)]
    pub fn trusted_reset_and_restore_routing(
        &mut self,
        func_id: u32,
        bus_master_cleared: bool,
        dma_drained: bool,
        atc_invalidated: bool,
        status_zero_verified: bool,
        iotlb_invalidated: bool,
        budget: &mut AllocBudget,
    ) -> Result<u64, DrvError> {
        let Some(fpos) = self
            .functions
            .as_slice()
            .iter()
            .position(|f| f.func_id == func_id)
        else {
            return Err(DrvError::DeviceNotFound);
        };
        let f = self.functions.as_slice()[fpos];
        let dpos = if let Some(existing) = self
            .drains
            .as_slice()
            .iter()
            .position(|d| d.func_id == func_id)
        {
            if self.drains.as_slice()[existing].retirement_proven {
                // Allow trusted reset after a later `on_topology_change()` quarantined this
                // function in a strictly newer epoch without an intervening `crash_and_quarantine`.
                if f.quarantined
                    && f.domain_id.is_none()
                    && self.drains.as_slice()[existing].quarantined_epoch < f.active_epoch
                {
                    if let Some(dm) = self.drains.get_mut(existing) {
                        *dm = ResetDrainState {
                            func_id,
                            quarantined_epoch: f.active_epoch,
                            bus_master_cleared: false,
                            dma_drained: false,
                            atc_invalidated: false,
                            status_zero_verified: false,
                            iotlb_invalidated: false,
                            routing_restored: false,
                            retirement_proven: false,
                        };
                    }
                    existing
                } else {
                    return Err(DrvError::InvalidConfig);
                }
            } else {
                existing
            }
        } else if f.quarantined && f.domain_id.is_none() {
            // Topology change quarantined an active-DMA function directly without a crash record.
            let new_idx = self.drains.len();
            self.drains
                .try_push(
                    ResetDrainState {
                        func_id,
                        quarantined_epoch: f.active_epoch,
                        bus_master_cleared: false,
                        dma_drained: false,
                        atc_invalidated: false,
                        status_zero_verified: false,
                        iotlb_invalidated: false,
                        routing_restored: false,
                        retirement_proven: false,
                    },
                    budget,
                )
                .map_err(|_| DrvError::OutOfMemory)?;
            new_idx
        } else {
            return Err(DrvError::DeviceNotFound);
        };
        let old_epoch = self.drains.as_slice()[dpos].quarantined_epoch;
        if let Some(dm) = self.drains.get_mut(dpos) {
            dm.bus_master_cleared = bus_master_cleared;
            dm.dma_drained = dma_drained;
            dm.atc_invalidated = atc_invalidated;
            dm.status_zero_verified = status_zero_verified;
            dm.iotlb_invalidated = iotlb_invalidated;
        }
        if !(bus_master_cleared
            && dma_drained
            && atc_invalidated
            && status_zero_verified
            && iotlb_invalidated)
        {
            return Err(DrvError::RetirementNotProven);
        }

        let old_dom = f.domain_id;
        let exhausted = f.faulted_permanently || f.restart_count > f.max_restarts;

        // If `on_topology_change()` cleared `domain_id` while quarantined, compute the transitive
        // closure of quarantined isolation-group peers so EVERY member gets a retirement proof and
        // unquarantines cleanly WITHOUT silently restoring bus_mastering or splitting the group!
        if old_dom.is_none() {
            let n = self.functions.len();
            let qdom = self.quarantined_domains.as_slice()[fpos];
            let mut in_closure =
                FallibleVec::try_with_capacity(n, budget).map_err(|_| DrvError::OutOfMemory)?;
            for i in 0..n {
                let same_qdom = qdom.is_some()
                    && self.functions.as_slice()[i].quarantined
                    && self.quarantined_domains.as_slice()[i] == qdom;
                in_closure
                    .try_push(i == fpos || same_qdom, budget)
                    .map_err(|_| DrvError::OutOfMemory)?;
            }
            let mut changed = true;
            while changed {
                changed = false;
                for i in 0..n {
                    if !in_closure.as_slice()[i] {
                        continue;
                    }
                    let a = self.functions.as_slice()[i];
                    for j in 0..n {
                        if in_closure.as_slice()[j] {
                            continue;
                        }
                        let b = self.functions.as_slice()[j];
                        if b.quarantined && Self::shares_isolation_dependency(&a, &b) {
                            if let Some(slot) = in_closure.get_mut(j) {
                                *slot = true;
                            }
                            changed = true;
                        }
                    }
                }
            }
            let group_count = in_closure.as_slice().iter().filter(|&&m| m).count();
            self.proofs
                .try_reserve(group_count, budget)
                .map_err(|_| DrvError::OutOfMemory)?;
            for i in 0..n {
                if in_closure.as_slice()[i] {
                    let m = self.functions.as_slice()[i];
                    let retired_epoch = if m.func_id == func_id {
                        old_epoch
                    } else {
                        m.active_epoch
                    };
                    self.proofs
                        .try_push(
                            RetirementProof {
                                func_id: m.func_id,
                                retired_epoch,
                            },
                            budget,
                        )
                        .map_err(|_| DrvError::OutOfMemory)?;
                }
            }
            if let Some(dm) = self.drains.get_mut(dpos) {
                dm.retirement_proven = true;
                dm.routing_restored = false;
            }
            for i in 0..n {
                if in_closure.as_slice()[i] {
                    if let Some(qdom) = self.quarantined_domains.get_mut(i) {
                        *qdom = None;
                    }
                    if let Some(fm) = self.functions.get_mut(i) {
                        fm.bus_mastering = false;
                        fm.domain_id = None;
                        fm.quarantined = false;
                        if exhausted {
                            fm.faulted_permanently = true;
                        }
                    }
                }
            }
            if exhausted {
                return Err(DrvError::RestartLimitExceeded);
            }
            return Err(DrvError::TopologyStale);
        }

        // Pre-reserve and record kernel retirement proofs for EVERY function in the isolation group!
        let group_count = self
            .functions
            .as_slice()
            .iter()
            .filter(|m| m.func_id == func_id || (old_dom.is_some() && m.domain_id == old_dom))
            .count();
        self.proofs
            .try_reserve(group_count, budget)
            .map_err(|_| DrvError::OutOfMemory)?;
        for i in 0..self.functions.len() {
            let m = self.functions.as_slice()[i];
            if m.func_id == func_id || (old_dom.is_some() && m.domain_id == old_dom) {
                let retired_epoch = if m.func_id == func_id {
                    old_epoch
                } else {
                    m.active_epoch
                };
                self.proofs
                    .try_push(
                        RetirementProof {
                            func_id: m.func_id,
                            retired_epoch,
                        },
                        budget,
                    )
                    .map_err(|_| DrvError::OutOfMemory)?;
            }
        }
        if let Some(dm) = self.drains.get_mut(dpos) {
            dm.retirement_proven = true;
            dm.routing_restored = !exhausted;
        }

        if exhausted {
            // Left reset & permanently Faulted in Atlas across the whole isolation group!
            for i in 0..self.functions.len() {
                let matches_group = self.functions.as_slice()[i].func_id == func_id
                    || (old_dom.is_some() && self.functions.as_slice()[i].domain_id == old_dom);
                if matches_group {
                    if let Some(qdom) = self.quarantined_domains.get_mut(i) {
                        *qdom = None;
                    }
                    if let Some(fm) = self.functions.get_mut(i) {
                        fm.bus_mastering = false;
                        fm.domain_id = None;
                        fm.quarantined = false;
                        fm.faulted_permanently = true;
                    }
                }
            }
            return Err(DrvError::RestartLimitExceeded);
        }
        let new_epoch = f.active_epoch.saturating_add(1);
        let new_domain = self.next_domain_id;
        self.next_domain_id += 1;
        for i in 0..self.functions.len() {
            let matches_group = self.functions.as_slice()[i].func_id == func_id
                || (old_dom.is_some() && self.functions.as_slice()[i].domain_id == old_dom);
            if matches_group {
                if let Some(qdom) = self.quarantined_domains.get_mut(i) {
                    *qdom = None;
                }
                if let Some(fm) = self.functions.get_mut(i) {
                    fm.quarantined = false;
                    fm.active_epoch = fm.active_epoch.saturating_add(1);
                    fm.domain_id = Some(new_domain);
                    fm.bus_mastering = true;
                }
            }
        }
        // Rebuild interrupt routing for EVERY function in the group under function mask!
        for i in 0..self.irqs.len() {
            let irq_fid = self.irqs.as_slice()[i].func_id;
            let member_epoch = self.functions.as_slice().iter().find_map(|m| {
                (m.func_id == irq_fid
                    && (m.func_id == func_id || m.domain_id == Some(new_domain)))
                .then_some(m.active_epoch)
            });
            if let Some(member_epoch) = member_epoch
                && let Some(im) = self.irqs.get_mut(i)
            {
                im.epoch = member_epoch;
                im.masked = true;
                im.irq_seq = 0;
                im.consumed_seq = 0;
                im.port_overflow_pending = false;
            }
        }
        Ok(new_epoch)
    }

    /// Independent `FOS-INV-24` driver framework invariant oracle!
    pub fn verify_invariants(&self) -> Result<(), DrvError> {
        // 1. Unmatched / Faulted functions MUST have bus_mastering == false and domain_id == None!
        for f in self.functions.as_slice() {
            if !f.matched && (f.bus_mastering || f.domain_id.is_some()) {
                return Err(DrvError::InvariantViolation(
                    "unclaimed device has bus mastering or domain enabled (FOS-INV-24)",
                ));
            }
            if f.faulted_permanently && (f.bus_mastering || f.domain_id.is_some()) {
                return Err(DrvError::InvariantViolation(
                    "permanently faulted device retained active bus mastering or domain",
                ));
            }
            // 2. No inseparable group split across different domains!
            if let Some(dom) = f.domain_id {
                for other in self.functions.as_slice() {
                    if Self::shares_isolation_dependency(f, other) && other.domain_id != Some(dom) {
                        return Err(DrvError::InvariantViolation(
                            "inseparable isolation/reset group split across domains (FOS-INV-24)",
                        ));
                    }
                }
            }
        }
        // 3. No direct MMIO map overlapping a protected register granule!
        for g in self.grants.as_slice() {
            if g.direct_mmio_allowed {
                let Some((db_s, db_e)) = page_span(
                    g.bar_base + g.doorbell_off,
                    g.doorbell_width,
                    g.host_granule,
                ) else {
                    return Err(DrvError::InvariantViolation("invalid doorbell span"));
                };
                let Some((pr_s, pr_e)) = page_span(
                    g.bar_base + g.protected_off,
                    g.protected_len,
                    g.host_granule,
                ) else {
                    return Err(DrvError::InvariantViolation("invalid protected span"));
                };
                if overlaps(db_s, db_e, pr_s, pr_e) {
                    return Err(DrvError::InvariantViolation(
                        "direct MMIO allowed on granule overlapping protected register (FOS-INV-24)",
                    ));
                }
            }
        }
        // 4. Restored routing requires kernel retirement proof!
        for d in self.drains.as_slice() {
            if d.routing_restored && !d.retirement_proven {
                return Err(DrvError::InvariantViolation(
                    "routing restored without kernel retirement proof (FOS-INV-24)",
                ));
            }
        }
        Ok(())
    }
}

impl Default for DriverFramework {
    fn default() -> Self {
        Self::new()
    }
}
