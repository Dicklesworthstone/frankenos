//! `FRM.09` (`fos-cgfg2`, `fos-jkt9`, `fos-glhb`, `fos-k5lp`, `fos-mkj2`, `fos-pwgh`, `fos-ls0x`)
//! — Safe `#![no_std]` IOMMU management, `DmaRegion`, firmware reserved windows,
//! isolation/reset groups, interrupt remapping, and persistent charged quarantine (`FOS-INV-24`).
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies (Doctrine C1 & C2).
//! Models Intel VT-d (with EIM), AMD-Vi (with 128-bit GA entries in XT mode after `GASup`/`XTSup`
//! and enable/readback checks), and Arm SMMUv3 (with ITS stream-scoped routing), consuming the
//! validated static ACPI `Dmar` and `Ivrs` tables parsed by [`crate::acpi`].

use crate::Provenance;
use crate::acpi::{Dmar, DmarScopeType, IvmdScope, Ivrs};
use crate::mmu::Granule;

/// Standard IOMMU page size in bytes (`4 KiB`).
pub const IOMMU_PAGE_BYTES: u64 = 4096;
/// Cache-line granularity enforced for non-coherent DMA isolation (`64 B`).
pub const DMA_CACHE_LINE_BYTES: u64 = 64;
/// Maximum low-ID destination allowed under legacy 32-bit IRTEs (`255` is x86 broadcast).
pub const LEGACY_MAX_APIC_ID: u32 = 254;
/// Maximum registered PCI/platform devices per controller instance.
pub const MAX_IOMMU_DEVICES: usize = 32;
/// Maximum computed transitive isolation groups per controller instance.
pub const MAX_ISOLATION_GROUPS: usize = 32;
/// Maximum firmware reserved memory windows (`RMRR` / `IVMD` / SMMU reserved).
pub const MAX_RESERVED_WINDOWS: usize = 32;
/// Maximum protection domains per controller instance.
pub const MAX_IOMMU_DOMAINS: usize = 16;
/// Maximum tracked DMA mappings (active + pending invalidation + quarantined).
pub const MAX_DMA_MAPPINGS: usize = 64;
/// Maximum interrupt-remapping table entries (`IRTE`s).
pub const MAX_IRTES: usize = 64;
/// Maximum recorded DMA and interrupt fault audit records.
pub const MAX_FAULT_RECORDS: usize = 64;

/// Target hardware IOMMU family (§6.16 `FRM.09`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuFamily {
    IntelVtd,
    AmdVi,
    ArmSmmuV3,
}

/// Interrupt-remapping encoding and destination-width mode (§6.16 `FRM.09`, `fos-mkj2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrteMode {
    /// 32-bit IRTE retaining low-ID affinity (`0..=254`; rejects `255` broadcast and sparse `>= 255`).
    Legacy32Bit,
    /// Intel VT-d Extended Interrupt Mode (requires DMAR `intr_remap`, `!x2apic_opt_out`, EIM readback).
    IntelVtdEim,
    /// AMD-Vi 128-bit Guest-APIC entries with extended destinations in XT mode (`GASup && XTSup` + readback).
    AmdViGa128Xt,
    /// Arm SMMUv3 + GIC ITS stream-ID scoped interrupt translation.
    ArmSmmuV3Its,
}

/// Typed hardware capability probe for one IOMMU instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IommuHardwareCaps {
    pub family: IommuFamily,
    pub provenance: Provenance,
    /// Supported physical/guest address width in bits (`32..=64`).
    pub host_address_width: u8,
    /// True when DMA is hardware cache-coherent; false on non-coherent Arm requiring clean/invalidate.
    pub coherent_dma: bool,
    pub intel_intr_remap: bool,
    pub intel_x2apic_opt_out: bool,
    pub intel_eim_enabled_readback: bool,
    pub amd_ga_sup: bool,
    pub amd_xt_sup: bool,
    pub amd_ga_xt_enabled_readback: bool,
    pub arm_smmu_its_ready: bool,
    pub ats_supported: bool,
}

impl IommuHardwareCaps {
    /// Derive Intel VT-d capabilities from a validated ACPI `Dmar` table (`fos-jkt9`, `fos-mkj2`).
    pub fn from_dmar(
        dmar: &Dmar,
        provenance: Provenance,
        eim_enabled_readback: bool,
        coherent_dma: bool,
        ats_supported: bool,
    ) -> Result<Self, IommuError> {
        if dmar.drhds().is_empty() || dmar.host_address_width < 32 || dmar.host_address_width > 64 {
            return Err(IommuError::InvalidHardwareCaps);
        }
        Ok(Self {
            family: IommuFamily::IntelVtd,
            provenance,
            host_address_width: dmar.host_address_width,
            coherent_dma,
            intel_intr_remap: dmar.intr_remap,
            intel_x2apic_opt_out: dmar.x2apic_opt_out,
            intel_eim_enabled_readback: eim_enabled_readback,
            amd_ga_sup: false,
            amd_xt_sup: false,
            amd_ga_xt_enabled_readback: false,
            arm_smmu_its_ready: false,
            ats_supported,
        })
    }

    /// Derive AMD-Vi capabilities from a validated ACPI `Ivrs` table (`fos-jkt9`, `fos-mkj2`).
    pub fn from_ivrs(
        ivrs: &Ivrs,
        provenance: Provenance,
        ga_sup: bool,
        xt_sup: bool,
        ga_xt_enabled_readback: bool,
        coherent_dma: bool,
        ats_supported: bool,
    ) -> Result<Self, IommuError> {
        if ivrs.ivhds().is_empty() || ivrs.pa_size < 32 || ivrs.pa_size > 64 {
            return Err(IommuError::InvalidHardwareCaps);
        }
        Ok(Self {
            family: IommuFamily::AmdVi,
            provenance,
            host_address_width: ivrs.pa_size,
            coherent_dma,
            intel_intr_remap: false,
            intel_x2apic_opt_out: false,
            intel_eim_enabled_readback: false,
            amd_ga_sup: ga_sup,
            amd_xt_sup: xt_sup,
            amd_ga_xt_enabled_readback: ga_xt_enabled_readback,
            arm_smmu_its_ready: false,
            ats_supported,
        })
    }

    /// Construct Arm SMMUv3 capabilities with explicit coherence and ITS readiness.
    pub fn arm_smmu_v3(
        provenance: Provenance,
        pa_width: u8,
        its_ready: bool,
        coherent_dma: bool,
        ats_supported: bool,
    ) -> Result<Self, IommuError> {
        if !(32..=64).contains(&pa_width) {
            return Err(IommuError::InvalidHardwareCaps);
        }
        Ok(Self {
            family: IommuFamily::ArmSmmuV3,
            provenance,
            host_address_width: pa_width,
            coherent_dma,
            intel_intr_remap: false,
            intel_x2apic_opt_out: false,
            intel_eim_enabled_readback: false,
            amd_ga_sup: false,
            amd_xt_sup: false,
            amd_ga_xt_enabled_readback: false,
            arm_smmu_its_ready: its_ready,
            ats_supported,
        })
    }

    /// Qualify a requested interrupt-remapping mode against probed features and enable/readback checks.
    pub const fn qualify_irte_mode(&self, requested: IrteMode) -> Result<IrteMode, IommuError> {
        match (self.family, requested) {
            (IommuFamily::IntelVtd | IommuFamily::AmdVi, IrteMode::Legacy32Bit) => {
                Ok(IrteMode::Legacy32Bit)
            }
            (IommuFamily::IntelVtd, IrteMode::IntelVtdEim) => {
                if self.intel_intr_remap
                    && !self.intel_x2apic_opt_out
                    && self.intel_eim_enabled_readback
                {
                    Ok(IrteMode::IntelVtdEim)
                } else {
                    Err(IommuError::ExtendedModeNotQualified)
                }
            }
            (IommuFamily::AmdVi, IrteMode::AmdViGa128Xt) => {
                if self.amd_ga_sup && self.amd_xt_sup && self.amd_ga_xt_enabled_readback {
                    Ok(IrteMode::AmdViGa128Xt)
                } else {
                    Err(IommuError::ExtendedModeNotQualified)
                }
            }
            (IommuFamily::ArmSmmuV3, IrteMode::ArmSmmuV3Its) => {
                if self.arm_smmu_its_ready {
                    Ok(IrteMode::ArmSmmuV3Its)
                } else {
                    Err(IommuError::ExtendedModeNotQualified)
                }
            }
            _ => Err(IommuError::ExtendedModeNotQualified),
        }
    }

    const fn max_address_exclusive(&self) -> Option<u64> {
        if self.host_address_width >= 64 {
            None
        } else {
            Some(1u64 << self.host_address_width)
        }
    }
}

/// PCI Requester ID (`(bus << 8) | (dev << 3) | func`) or Arm SMMU Stream ID.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct DeviceId(pub u16);

impl DeviceId {
    pub const fn from_bdf(bus: u8, dev: u8, func: u8) -> Self {
        Self(((bus as u16) << 8) | (((dev & 0x1F) as u16) << 3) | ((func & 0x07) as u16))
    }
}

/// Conservative isolation & reset group identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupId(pub u16);

/// IOMMU protection domain identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainId(pub u16);

/// Owning driver/service principal identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrincipalId(pub u32);

/// Hardware topology and isolation metadata for one enumerated device (`fos-jkt9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceDescriptor {
    pub id: DeviceId,
    pub segment: u16,
    /// Nonzero ID shared by devices that alias to the same DMA requester ID.
    pub dma_alias_group: u16,
    /// Nonzero ID shared by multifunction/peer devices whose peer paths are not ACS-isolated.
    pub peer_group: u16,
    /// Nonzero ID shared by devices coupled by interrupt routing.
    pub interrupt_group: u16,
    /// Nonzero ID shared by devices coupled by a common reset boundary (e.g. secondary bus reset).
    pub reset_group: u16,
    /// True only when PCIe ACS isolates peer-to-peer DMA for this function.
    pub acs_isolated: bool,
    /// True if the function advertises PCIe ATS.
    pub ats_capable: bool,
    /// Firmware trust boundary identifier; groups/windows cannot span incompatible trust domains.
    pub firmware_trust_domain: u16,
    /// Optional page-aligned physical address holding protected registers (MSI-X table/PBA).
    pub protected_mmio_granule: Option<u64>,
}

/// Origin of a firmware reserved memory window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedWindowKind {
    DmarRmrr,
    IvrsIvmd,
    ArmSmmuReserved,
}

/// Requester scope to which a firmware reserved memory window applies.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservedWindowScope {
    AllPeripherals,
    SingleDevice(DeviceId),
    DeviceRange { start: DeviceId, end: DeviceId },
}

/// Validated firmware reserved memory window excluded from the frame allocator (`fos-jkt9`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReservedWindow {
    pub segment: u16,
    pub base: u64,
    pub len: u64,
    pub kind: ReservedWindowKind,
    pub scope: ReservedWindowScope,
    pub unity_mapped: bool,
    pub readable: bool,
    pub writable: bool,
    pub exclusion_range: bool,
    pub firmware_trust_domain: u16,
}

impl ReservedWindow {
    const EMPTY: Self = Self {
        segment: 0,
        base: 0,
        len: 0,
        kind: ReservedWindowKind::DmarRmrr,
        scope: ReservedWindowScope::AllPeripherals,
        unity_mapped: false,
        readable: false,
        writable: false,
        exclusion_range: false,
        firmware_trust_domain: 0,
    };

    pub const fn end_exclusive(&self) -> Option<u64> {
        self.base.checked_add(self.len)
    }

    pub const fn overlaps_range(&self, addr: u64, len: u64) -> bool {
        let Some(a_end) = addr.checked_add(len) else {
            return true;
        };
        let Some(w_end) = self.end_exclusive() else {
            return true;
        };
        addr < w_end && self.base < a_end
    }

    pub const fn applies_to(&self, segment: u16, dev: DeviceId) -> bool {
        if self.segment != segment {
            return false;
        }
        match self.scope {
            ReservedWindowScope::AllPeripherals => true,
            ReservedWindowScope::SingleDevice(id) => id.0 == dev.0,
            ReservedWindowScope::DeviceRange { start, end } => dev.0 >= start.0 && dev.0 <= end.0,
        }
    }
}

/// Device-side DMA permission grant (`fos-glhb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaRights {
    /// Device may read only; device writes are refused before programming translations.
    ReadOnly,
    /// Device may write only; device reads are refused before programming translations.
    WriteOnly,
    /// Device may both read and write.
    ReadWrite,
}

/// Transfer direction of a [`DmaRegion`] (`fos-glhb`, §11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaDirection {
    /// CPU writes payload, hands to device for DMA read.
    ToDevice,
    /// Device performs DMA write, hands back to CPU for read.
    FromDevice,
    /// Bidirectional DMA access.
    Bidirectional,
}

/// Current exclusive/shared ownership state of a [`DmaRegion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaOwner {
    Cpu,
    Device,
}

/// Cache maintenance and ordering barrier emitted by [`DmaRegion::sync_for_device`] /
/// [`DmaRegion::sync_for_cpu`] (§11.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CacheMaintenanceOp {
    /// Coherent platform (or read-only completion): memory ordering barrier retained, maintenance elided.
    NoneOrdered,
    /// Non-coherent platform before `ToDevice`: clean cache lines + outer-shareable DSB.
    CleanOuterShareable,
    /// Non-coherent platform around `FromDevice`: invalidate cache lines + outer-shareable DSB.
    InvalidateOuterShareable,
    /// Non-coherent platform before `Bidirectional`: clean+invalidate + outer-shareable DSB.
    CleanInvalidateOuterShareable,
}

/// Typed, ownership-tracked DMA region returned by [`IommuController::map_dma`] (`fos-glhb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaRegion {
    domain_id: DomainId,
    mapping_gen: u64,
    epoch: u64,
    iova: u64,
    paddr: u64,
    len: u64,
    grant_rights: DmaRights,
    direction: DmaDirection,
    owner: DmaOwner,
    needs_bounce: bool,
    last_sync: CacheMaintenanceOp,
}

impl DmaRegion {
    pub const fn domain_id(&self) -> DomainId {
        self.domain_id
    }

    pub const fn mapping_gen(&self) -> u64 {
        self.mapping_gen
    }

    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    pub const fn iova(&self) -> u64 {
        self.iova
    }

    pub const fn paddr(&self) -> u64 {
        self.paddr
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn grant_rights(&self) -> DmaRights {
        self.grant_rights
    }

    pub const fn direction(&self) -> DmaDirection {
        self.direction
    }

    pub const fn owner(&self) -> DmaOwner {
        self.owner
    }

    pub const fn needs_bounce(&self) -> bool {
        self.needs_bounce
    }

    pub const fn last_sync(&self) -> CacheMaintenanceOp {
        self.last_sync
    }

    /// §11.1: Deny competing CPU writers whenever the device owns the region.
    pub const fn check_cpu_write(&self) -> Result<(), IommuError> {
        match self.owner {
            DmaOwner::Cpu => Ok(()),
            DmaOwner::Device => Err(IommuError::OwnershipViolation),
        }
    }

    /// §11.1: Deny CPU readers while the device may write (`FromDevice` / `Bidirectional`).
    pub const fn check_cpu_read(&self) -> Result<(), IommuError> {
        match (self.owner, self.direction) {
            (DmaOwner::Cpu, _) | (DmaOwner::Device, DmaDirection::ToDevice) => Ok(()),
            (DmaOwner::Device, DmaDirection::FromDevice | DmaDirection::Bidirectional) => {
                Err(IommuError::OwnershipViolation)
            }
        }
    }

    /// Transfer ownership `Cpu -> Device` with required cache maintenance and ordering (§11.1).
    pub fn sync_for_device(
        &mut self,
        coherent_dma: bool,
    ) -> Result<CacheMaintenanceOp, IommuError> {
        if self.owner != DmaOwner::Cpu {
            return Err(IommuError::OwnershipViolation);
        }
        if !self.paddr.is_multiple_of(DMA_CACHE_LINE_BYTES)
            || !self.len.is_multiple_of(DMA_CACHE_LINE_BYTES)
        {
            return Err(IommuError::CacheLineUnaligned);
        }
        let op = if coherent_dma {
            CacheMaintenanceOp::NoneOrdered
        } else {
            match self.direction {
                DmaDirection::ToDevice => CacheMaintenanceOp::CleanOuterShareable,
                DmaDirection::FromDevice => CacheMaintenanceOp::InvalidateOuterShareable,
                DmaDirection::Bidirectional => CacheMaintenanceOp::CleanInvalidateOuterShareable,
            }
        };
        self.owner = DmaOwner::Device;
        self.last_sync = op;
        Ok(op)
    }

    /// Transfer ownership `Device -> Cpu` after device completion (§11.1).
    pub fn sync_for_cpu(&mut self, coherent_dma: bool) -> Result<CacheMaintenanceOp, IommuError> {
        if self.owner != DmaOwner::Device {
            return Err(IommuError::OwnershipViolation);
        }
        if !self.paddr.is_multiple_of(DMA_CACHE_LINE_BYTES)
            || !self.len.is_multiple_of(DMA_CACHE_LINE_BYTES)
        {
            return Err(IommuError::CacheLineUnaligned);
        }
        let op = if coherent_dma {
            CacheMaintenanceOp::NoneOrdered
        } else {
            match self.direction {
                DmaDirection::ToDevice => CacheMaintenanceOp::NoneOrdered,
                DmaDirection::FromDevice | DmaDirection::Bidirectional => {
                    CacheMaintenanceOp::InvalidateOuterShareable
                }
            }
        };
        self.owner = DmaOwner::Cpu;
        self.last_sync = op;
        Ok(op)
    }
}

/// Unforgeable single-use retirement token binding an unmapped DMA frame (`fos-k5lp`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DmaRetirementToken {
    domain_id: DomainId,
    iova: u64,
    paddr: u64,
    len: u64,
    mapping_gen: u64,
    epoch: u64,
}

impl DmaRetirementToken {
    pub const fn domain_id(&self) -> DomainId {
        self.domain_id
    }

    pub const fn mapping_gen(&self) -> u64 {
        self.mapping_gen
    }

    pub const fn paddr(&self) -> u64 {
        self.paddr
    }
}

/// Qualified reset profile executed by trusted kernel code during domain retirement (`fos-pwgh`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetProfile {
    /// PCIe Function-Level Reset with 100 ms recovery interval and bounded CRS polling.
    Flr100Ms,
    /// PCIe D3hot -> D0 transition; `retains_state = true` cannot certify reset (§11.1).
    D3HotToD0 { retains_state: bool },
    /// PCIe Secondary Bus Reset; valid only after every sibling in the isolation group is fenced.
    SecondaryBusReset { all_group_siblings_fenced: bool },
    /// Virtio status-zero reset requiring verified zero readback.
    VirtioStatusZeroReadback { readback_zero: bool },
}

/// Result of the final posted-DMA drain wait during domain teardown (`fos-pwgh`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrainOutcome {
    Drained,
    TimedOut,
}

/// Kernel-issued retirement proof certifying all DMA and translations stopped (`fos-k5lp`, `fos-pwgh`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetirementProof {
    pub domain_id: DomainId,
    pub epoch: u64,
    pub retired_bytes: u64,
    pub reset_used: ResetProfile,
}

/// Lifecycle state of an IOMMU protection domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainState {
    /// Blocking default or active translated domain.
    Active,
    /// Submissions fenced; draining prior to reset and retirement.
    Quiescing,
    /// Wedged/timed-out or topology-invalidated; pinned frames and supervisor charges retained indefinitely.
    Quarantined,
    /// Retired with kernel proof; zero pinned frames remain.
    Retired,
}

/// Snapshot of a protection domain's quarantine and charge state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DomainSnapshot {
    pub id: DomainId,
    pub group_id: GroupId,
    pub owner: PrincipalId,
    pub epoch: u64,
    pub topology_gen: u64,
    pub state: DomainState,
    pub bus_mastering_enabled: bool,
    pub ats_enabled: bool,
    pub pinned_bytes: u64,
    pub quarantine_charge_bytes: u64,
    pub quarantine_retry_count: u32,
}

/// Handle binding one programmed IRTE slot to its generation epoch (`fos-mkj2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IrteHandle {
    pub index: u16,
    pub epoch: u64,
}

/// Successful interrupt delivery attribution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InterruptDelivery {
    pub domain_id: DomainId,
    pub requester: DeviceId,
    pub vector: u8,
    pub dest_apic_id: u32,
    pub epoch: u64,
}

/// Classification of DMA faults trapped by the IOMMU.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DmaFaultKind {
    DomainBlocked,
    UnmappedAddress,
    WritePermissionDenied,
    ReadPermissionDenied,
}

/// Classification of blocked interrupt deliveries (`fos-mkj2`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterruptFaultKind {
    InactiveEntry,
    SourceMismatch,
    ForgedVector,
    StaleVectorAfterReassignment,
}

/// Audited fault record retained by [`IommuController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultRecord {
    Dma {
        requester: DeviceId,
        iova: u64,
        len: u64,
        is_write: bool,
        kind: DmaFaultKind,
    },
    Interrupt {
        requester: DeviceId,
        irte_index: u16,
        vector: u8,
        observed_epoch: u64,
        kind: InterruptFaultKind,
    },
}

/// Seeded defect controls for negative-control testing (`fos-jkt9`..`fos-pwgh`).
/// In normal operation, always [`SeededIommuDefect::None`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeededIommuDefect {
    None,
    /// `fos-jkt9` negative control: allow admitting a partial shared reset group.
    AllowPartialResetGroup,
    /// `fos-glhb` negative control: skip pre-map read-only grant check.
    SkipPreMapRightsCheck,
    /// `fos-k5lp` negative control: allow frame reuse before device ATC invalidation completes.
    SkipDeviceAtcWait,
    /// `fos-mkj2` negative control: skip IRTE epoch validation on interrupt delivery.
    SkipIrteEpochCheck,
    /// `fos-pwgh` negative control: drop quarantine and recycle frames on drain timeout.
    ReleaseFramesOnDrainTimeout,
}

/// Typed fail-closed errors returned by [`IommuController`] and [`DmaRegion`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IommuError {
    InvalidHardwareCaps,
    ExtendedModeNotQualified,
    CapacityExceeded,
    DuplicateDevice,
    UnknownDevice,
    InvalidReservedWindow,
    StaleTopologyGeneration,
    PartialGroupOwnership,
    ReservedWindowBoundaryViolation,
    DeviceAlreadyOwned,
    DomainNotFound,
    DomainNotActive,
    DomainQuarantined,
    BusMasteringRequiresActiveDomain,
    InvalidAddressRange,
    WriteOnReadOnlyGrant,
    ReadOnWriteOnlyGrant,
    OverlapsReservedWindow,
    ProtectedRegisterGranuleAlias,
    OverlappingIova,
    SharedCacheLine,
    CacheLineUnaligned,
    OwnershipViolation,
    DmaFault(DmaFaultKind),
    MappingNotFound,
    StaleRetirementToken,
    PendingIommuInvalidation,
    PendingDeviceInvalidation,
    PendingPlatformDrain,
    UntrustedDriverAck,
    DestinationRequiresExtendedMode,
    InvalidIrteIndex,
    IrteSlotBusy,
    PendingIrteInvalidation,
    DeviceNotInDomain,
    InterruptBlocked(InterruptFaultKind),
    StateRetainingResetRejected,
    UnfencedSiblingOnReset,
    ResetReadbackFailed,
    DrainTimedOutQuarantined,
}

#[derive(Clone, Copy)]
struct DeviceSlot {
    desc: DeviceDescriptor,
    group_id: GroupId,
    attached_domain: Option<DomainId>,
    bus_mastering_enabled: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum MappingState {
    Active,
    PendingInvalidation {
        iommu_invalidated: bool,
        device_atc_invalidated: bool,
        platform_drained: bool,
    },
    Quarantined,
    Retired,
}

#[derive(Clone, Copy)]
struct DmaMappingSlot {
    domain_id: DomainId,
    mapping_gen: u64,
    epoch: u64,
    iova: u64,
    paddr: u64,
    len: u64,
    grant_rights: DmaRights,
    direction: DmaDirection,
    state: MappingState,
}

#[derive(Clone, Copy)]
struct DomainSlot {
    id: DomainId,
    group_id: GroupId,
    owner: PrincipalId,
    epoch: u64,
    topology_gen: u64,
    state: DomainState,
    bus_mastering_enabled: bool,
    ats_enabled: bool,
    pinned_bytes: u64,
    quarantine_charge_bytes: u64,
    quarantine_retry_count: u32,
}

#[derive(Clone, Copy)]
struct IrteSlot {
    active: bool,
    domain_id: DomainId,
    requester: DeviceId,
    vector: u8,
    dest_apic_id: u32,
    epoch: u64,
}

impl IrteSlot {
    const EMPTY: Self = Self {
        active: false,
        domain_id: DomainId(0),
        requester: DeviceId(0),
        vector: 0,
        dest_apic_id: 0,
        epoch: 0,
    };
}

/// Safe `#![no_std]` IOMMU state machine and lab model (`FRM.09`, `FOS-INV-24`).
pub struct IommuController {
    caps: IommuHardwareCaps,
    irte_mode: IrteMode,
    defect: SeededIommuDefect,
    topology_gen: u64,
    next_domain_id: u16,
    next_epoch: u64,
    next_mapping_gen: u64,
    devices: [Option<DeviceSlot>; MAX_IOMMU_DEVICES],
    device_count: usize,
    reserved: [ReservedWindow; MAX_RESERVED_WINDOWS],
    reserved_count: usize,
    domains: [Option<DomainSlot>; MAX_IOMMU_DOMAINS],
    domain_count: usize,
    mappings: [Option<DmaMappingSlot>; MAX_DMA_MAPPINGS],
    mapping_count: usize,
    irtes: [IrteSlot; MAX_IRTES],
    faults: [Option<FaultRecord>; MAX_FAULT_RECORDS],
    fault_count: usize,
    fault_dropped: u64,
}

impl IommuController {
    /// Construct a new IOMMU controller with qualified interrupt-remapping mode.
    pub fn new(caps: IommuHardwareCaps, requested_irte_mode: IrteMode) -> Result<Self, IommuError> {
        Self::with_seeded_defect(caps, requested_irte_mode, SeededIommuDefect::None)
    }

    /// Construct a controller with an explicit [`SeededIommuDefect`] for negative-control testing.
    pub fn with_seeded_defect(
        caps: IommuHardwareCaps,
        requested_irte_mode: IrteMode,
        defect: SeededIommuDefect,
    ) -> Result<Self, IommuError> {
        let irte_mode = caps.qualify_irte_mode(requested_irte_mode)?;
        Ok(Self {
            caps,
            irte_mode,
            defect,
            topology_gen: 1,
            next_domain_id: 1,
            next_epoch: 1,
            next_mapping_gen: 1,
            devices: [None; MAX_IOMMU_DEVICES],
            device_count: 0,
            reserved: [ReservedWindow::EMPTY; MAX_RESERVED_WINDOWS],
            reserved_count: 0,
            domains: [None; MAX_IOMMU_DOMAINS],
            domain_count: 0,
            mappings: [None; MAX_DMA_MAPPINGS],
            mapping_count: 0,
            irtes: [IrteSlot::EMPTY; MAX_IRTES],
            faults: [None; MAX_FAULT_RECORDS],
            fault_count: 0,
            fault_dropped: 0,
        })
    }

    pub const fn caps(&self) -> IommuHardwareCaps {
        self.caps
    }

    pub const fn irte_mode(&self) -> IrteMode {
        self.irte_mode
    }

    pub const fn topology_gen(&self) -> u64 {
        self.topology_gen
    }

    pub fn reserved_windows(&self) -> &[ReservedWindow] {
        &self.reserved[..self.reserved_count]
    }

    pub const fn fault_count(&self) -> usize {
        self.fault_count
    }

    pub const fn fault_dropped(&self) -> u64 {
        self.fault_dropped
    }

    pub fn fault_at(&self, idx: usize) -> Option<FaultRecord> {
        self.faults.get(idx).copied().flatten()
    }

    /// Register a firmware reserved memory window and exclude it from the frame allocator (`fos-jkt9`).
    pub fn add_reserved_window(&mut self, window: ReservedWindow) -> Result<(), IommuError> {
        if let ReservedWindowScope::DeviceRange { start, end } = window.scope
            && start.0 > end.0
        {
            return Err(IommuError::InvalidReservedWindow);
        }
        if window.len == 0
            || !window.base.is_multiple_of(IOMMU_PAGE_BYTES)
            || !window.len.is_multiple_of(IOMMU_PAGE_BYTES)
            || window.base.checked_add(window.len).is_none()
        {
            return Err(IommuError::InvalidReservedWindow);
        }
        if let Some(limit) = self.caps.max_address_exclusive()
            && window.base + window.len > limit
        {
            return Err(IommuError::InvalidReservedWindow);
        }
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.state != MappingState::Retired
                && (window.overlaps_range(m.paddr, m.len) || window.overlaps_range(m.iova, m.len))
            {
                return Err(IommuError::OverlapsReservedWindow);
            }
        }
        for slot in self.devices[..self.device_count].iter().flatten() {
            if let Some(dom_id) = slot.attached_domain
                && self
                    .find_domain(dom_id)
                    .is_some_and(|d| d.state == DomainState::Active)
                && window.applies_to(slot.desc.segment, slot.desc.id)
            {
                if window.firmware_trust_domain != slot.desc.firmware_trust_domain {
                    return Err(IommuError::ReservedWindowBoundaryViolation);
                }
                if window.scope != ReservedWindowScope::AllPeripherals {
                    let expands = self.devices[..self.device_count]
                        .iter()
                        .flatten()
                        .any(|other| {
                            other.attached_domain != Some(dom_id)
                                && window.applies_to(other.desc.segment, other.desc.id)
                        });
                    if expands {
                        return Err(IommuError::ReservedWindowBoundaryViolation);
                    }
                }
            }
        }
        if self.reserved_count >= MAX_RESERVED_WINDOWS {
            return Err(IommuError::CapacityExceeded);
        }
        self.reserved[self.reserved_count] = window;
        self.reserved_count += 1;
        self.recompute_isolation_groups();
        Ok(())
    }

    /// Ingest every RMRR entry from a validated Intel VT-d `Dmar` table (`fos-jkt9`).
    pub fn ingest_dmar_rmrrs(
        &mut self,
        dmar: &Dmar,
        firmware_trust_domain: u16,
    ) -> Result<usize, IommuError> {
        let saved_count = self.reserved_count;
        let res = (|| -> Result<usize, IommuError> {
            let mut added = 0usize;
            for rmrr in dmar.rmrrs() {
                let len = rmrr
                    .limit
                    .checked_sub(rmrr.base)
                    .and_then(|d| d.checked_add(1))
                    .ok_or(IommuError::InvalidReservedWindow)?;
                let scopes = dmar.scopes_of(rmrr.scope_start, rmrr.scope_count);
                if scopes.is_empty() {
                    return Err(IommuError::InvalidReservedWindow);
                }
                for scope in scopes {
                    let dev_id = match scope.scope_type {
                        DmarScopeType::PciEndpoint => {
                            let [(dev, func)] = *scope.path() else {
                                return Err(IommuError::InvalidReservedWindow);
                            };
                            DeviceId::from_bdf(scope.start_bus, dev, func)
                        }
                        DmarScopeType::PciSubHierarchy => {
                            return Err(IommuError::InvalidReservedWindow);
                        }
                        _ => return Err(IommuError::InvalidReservedWindow),
                    };
                    self.add_reserved_window(ReservedWindow {
                        segment: rmrr.segment,
                        base: rmrr.base,
                        len,
                        kind: ReservedWindowKind::DmarRmrr,
                        scope: ReservedWindowScope::SingleDevice(dev_id),
                        unity_mapped: true,
                        readable: true,
                        writable: true,
                        exclusion_range: false,
                        firmware_trust_domain,
                    })?;
                    added += 1;
                }
            }
            Ok(added)
        })();
        if res.is_err() {
            self.reserved_count = saved_count;
            self.recompute_isolation_groups();
        }
        res
    }

    /// Ingest every IVMD entry from a validated AMD-Vi `Ivrs` table (`fos-jkt9`).
    pub fn ingest_ivrs_ivmds(
        &mut self,
        ivrs: &Ivrs,
        segment: u16,
        firmware_trust_domain: u16,
    ) -> Result<usize, IommuError> {
        let saved_count = self.reserved_count;
        let res = (|| -> Result<usize, IommuError> {
            let mut added = 0usize;
            for ivmd in ivrs.ivmds() {
                let scope = match ivmd.scope {
                    IvmdScope::AllPeripherals => ReservedWindowScope::AllPeripherals,
                    IvmdScope::SingleDevice => {
                        ReservedWindowScope::SingleDevice(DeviceId(ivmd.device_id))
                    }
                    IvmdScope::DeviceRange => ReservedWindowScope::DeviceRange {
                        start: DeviceId(ivmd.device_id),
                        end: DeviceId(ivmd.aux_data),
                    },
                };
                self.add_reserved_window(ReservedWindow {
                    segment,
                    base: ivmd.start_addr,
                    len: ivmd.mem_length,
                    kind: ReservedWindowKind::IvrsIvmd,
                    scope,
                    unity_mapped: ivmd.unity_mapped,
                    readable: ivmd.readable,
                    writable: ivmd.writable,
                    exclusion_range: ivmd.exclusion_range,
                    firmware_trust_domain,
                })?;
                added += 1;
            }
            Ok(added)
        })();
        if res.is_err() {
            self.reserved_count = saved_count;
            self.recompute_isolation_groups();
        }
        res
    }

    /// Returns true if any firmware reserved window excludes `[paddr, paddr + len)` from the frame allocator.
    pub fn is_allocator_excluded(&self, paddr: u64, len: u64) -> bool {
        self.reserved[..self.reserved_count]
            .iter()
            .any(|w| w.overlaps_range(paddr, len))
    }

    /// Register an enumerated device in the default-blocking domain with bus mastering disabled (`fos-jkt9`).
    pub fn register_device(&mut self, desc: DeviceDescriptor) -> Result<GroupId, IommuError> {
        if let Some(prot_page) = desc.protected_mmio_granule {
            if !prot_page.is_multiple_of(IOMMU_PAGE_BYTES)
                || prot_page.checked_add(IOMMU_PAGE_BYTES).is_none()
            {
                return Err(IommuError::InvalidAddressRange);
            }
            let prot_end = prot_page + IOMMU_PAGE_BYTES;
            for m in self.mappings[..self.mapping_count].iter().flatten() {
                if m.state != MappingState::Retired
                    && m.paddr < prot_end
                    && prot_page < m.paddr + m.len
                {
                    return Err(IommuError::ProtectedRegisterGranuleAlias);
                }
            }
        }
        if self.device_count >= MAX_IOMMU_DEVICES {
            return Err(IommuError::CapacityExceeded);
        }
        if self.find_device_index(desc.id).is_some() {
            return Err(IommuError::DuplicateDevice);
        }
        // Refuse hotplugging a sibling into an already-Active domain's isolation group without a
        // prior `notify_topology_change()`, which would silently leave an Active domain owning a
        // partial group (`FOS-INV-24`).
        for existing in self.devices[..self.device_count].iter().flatten() {
            if let Some(dom_id) = existing.attached_domain
                && self
                    .find_domain(dom_id)
                    .is_some_and(|d| d.state == DomainState::Active)
                && self.devices_coupled(&existing.desc, &desc)
            {
                return Err(IommuError::PartialGroupOwnership);
            }
        }
        let idx = self.device_count;
        self.devices[idx] = Some(DeviceSlot {
            desc,
            group_id: GroupId(idx as u16 + 1),
            attached_domain: None,
            bus_mastering_enabled: false,
        });
        self.device_count += 1;
        self.recompute_isolation_groups();
        Ok(self.devices[idx].map_or(GroupId(0), |s| s.group_id))
    }

    /// Query the computed conservative isolation group for a registered device.
    pub fn device_group(&self, dev: DeviceId) -> Option<GroupId> {
        let idx = self.find_device_index(dev)?;
        self.devices[idx].map(|s| s.group_id)
    }

    /// Count how many devices belong to `group_id`.
    pub fn group_member_count(&self, group_id: GroupId) -> usize {
        self.devices[..self.device_count]
            .iter()
            .flatten()
            .filter(|s| s.group_id == group_id)
            .count()
    }

    /// Admit an entire conservative isolation & reset group into a new protection domain (`fos-jkt9`).
    ///
    /// Bus mastering starts disabled; the caller enables it only after attaching the domain.
    pub fn admit_group(
        &mut self,
        owner: PrincipalId,
        requested: &[DeviceId],
        expected_topology_gen: u64,
        allow_ats: bool,
    ) -> Result<DomainId, IommuError> {
        if expected_topology_gen != self.topology_gen {
            return Err(IommuError::StaleTopologyGeneration);
        }
        if requested.is_empty() {
            return Err(IommuError::UnknownDevice);
        }
        if self.domain_count >= MAX_IOMMU_DOMAINS {
            return Err(IommuError::CapacityExceeded);
        }

        // Resolve requested device indices and forbid duplicates or unknown IDs.
        let mut req_indices = [0usize; MAX_IOMMU_DEVICES];
        if requested.len() > MAX_IOMMU_DEVICES {
            return Err(IommuError::CapacityExceeded);
        }
        for (pos, &dev_id) in requested.iter().enumerate() {
            let Some(idx) = self.find_device_index(dev_id) else {
                return Err(IommuError::UnknownDevice);
            };
            if req_indices[..pos].contains(&idx) {
                return Err(IommuError::DuplicateDevice);
            }
            req_indices[pos] = idx;
        }

        let first_slot = self.devices[req_indices[0]].ok_or(IommuError::UnknownDevice)?;
        let group_id = first_slot.group_id;
        let trust_domain = first_slot.desc.firmware_trust_domain;

        // Every requested device must be free, in the same group, and in the same firmware trust domain.
        let mut all_ats_capable = true;
        for &idx in &req_indices[..requested.len()] {
            let slot = self.devices[idx].ok_or(IommuError::UnknownDevice)?;
            if slot.group_id != group_id {
                return Err(IommuError::PartialGroupOwnership);
            }
            if let Some(existing) = slot.attached_domain {
                if let Some(dom) = self.find_domain(existing)
                    && dom.state == DomainState::Quarantined
                {
                    return Err(IommuError::DomainQuarantined);
                }
                return Err(IommuError::DeviceAlreadyOwned);
            }
            if slot.desc.firmware_trust_domain != trust_domain {
                return Err(IommuError::ReservedWindowBoundaryViolation);
            }
            if !slot.desc.ats_capable {
                all_ats_capable = false;
            }
        }

        // §11.1: Refuse partial ownership of a shared isolation/reset group (unless seeded defect active).
        let full_group_len = self.group_member_count(group_id);
        if self.defect != SeededIommuDefect::AllowPartialResetGroup
            && requested.len() != full_group_len
        {
            return Err(IommuError::PartialGroupOwnership);
        }

        // Validate every firmware reserved window touching any member of this group.
        for w in &self.reserved[..self.reserved_count] {
            let mut touches_requested = false;
            let mut touches_unrequested = false;
            for (idx, slot_opt) in self.devices.iter().enumerate().take(self.device_count) {
                let Some(slot) = *slot_opt else {
                    continue;
                };
                if w.applies_to(slot.desc.segment, slot.desc.id) {
                    if req_indices[..requested.len()].contains(&idx) {
                        touches_requested = true;
                        if w.firmware_trust_domain != trust_domain {
                            return Err(IommuError::ReservedWindowBoundaryViolation);
                        }
                    } else if w.scope != ReservedWindowScope::AllPeripherals {
                        touches_unrequested = true;
                    }
                }
            }
            if touches_requested && touches_unrequested {
                return Err(IommuError::ReservedWindowBoundaryViolation);
            }
        }

        let domain_id = DomainId(self.next_domain_id);
        self.next_domain_id = self.next_domain_id.saturating_add(1);
        let epoch = self.next_epoch;
        self.next_epoch = self.next_epoch.saturating_add(1);
        let ats_enabled = allow_ats && self.caps.ats_supported && all_ats_capable;

        let dom_idx = self.domain_count;
        self.domains[dom_idx] = Some(DomainSlot {
            id: domain_id,
            group_id,
            owner,
            epoch,
            topology_gen: self.topology_gen,
            state: DomainState::Active,
            bus_mastering_enabled: false,
            ats_enabled,
            pinned_bytes: 0,
            quarantine_charge_bytes: 0,
            quarantine_retry_count: 0,
        });
        self.domain_count += 1;

        for &idx in &req_indices[..requested.len()] {
            if let Some(slot) = self.devices[idx].as_mut() {
                slot.attached_domain = Some(domain_id);
                slot.bus_mastering_enabled = false;
            }
        }
        Ok(domain_id)
    }

    /// Enable bus mastering only after an Active translated protection domain is attached (§11.1).
    pub fn enable_bus_mastering(&mut self, domain_id: DomainId) -> Result<(), IommuError> {
        let Some(dom) = self.find_domain_mut(domain_id) else {
            return Err(IommuError::DomainNotFound);
        };
        if dom.state != DomainState::Active {
            return Err(IommuError::BusMasteringRequiresActiveDomain);
        }
        dom.bus_mastering_enabled = true;
        for slot in self.devices[..self.device_count].iter_mut().flatten() {
            if slot.attached_domain == Some(domain_id) {
                slot.bus_mastering_enabled = true;
            }
        }
        Ok(())
    }

    /// Handle a topology or reset-scope change: bump `topology_gen`, fence & quarantine active domains (`fos-jkt9`).
    pub fn notify_topology_change(&mut self) -> u64 {
        self.topology_gen = self.topology_gen.saturating_add(1);
        for dom in self.domains[..self.domain_count].iter_mut().flatten() {
            if dom.state == DomainState::Active || dom.state == DomainState::Quiescing {
                dom.state = DomainState::Quarantined;
                dom.bus_mastering_enabled = false;
                dom.quarantine_charge_bytes = dom.pinned_bytes;
            }
        }
        for slot in self.devices[..self.device_count].iter_mut().flatten() {
            slot.bus_mastering_enabled = false;
        }
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.state != MappingState::Retired {
                m.state = MappingState::Quarantined;
            }
        }
        for irte in &mut self.irtes {
            if irte.active {
                irte.active = false;
                irte.epoch = irte.epoch.saturating_add(1);
            }
        }
        self.recompute_isolation_groups();
        self.topology_gen
    }

    /// Query a snapshot of a domain's state and quarantine charges.
    pub fn domain_snapshot(&self, domain_id: DomainId) -> Option<DomainSnapshot> {
        let dom = self.find_domain(domain_id)?;
        Some(DomainSnapshot {
            id: dom.id,
            group_id: dom.group_id,
            owner: dom.owner,
            epoch: dom.epoch,
            topology_gen: dom.topology_gen,
            state: dom.state,
            bus_mastering_enabled: dom.bus_mastering_enabled,
            ats_enabled: dom.ats_enabled,
            pinned_bytes: dom.pinned_bytes,
            quarantine_charge_bytes: dom.quarantine_charge_bytes,
            quarantine_retry_count: dom.quarantine_retry_count,
        })
    }

    /// Map a pinned DMA range into `domain_id`, validating rights, direction, reserved windows,
    /// protected MMIO/MSI-X granules, and cache-line writer isolation BEFORE installing any entry (`fos-glhb`).
    #[allow(clippy::too_many_arguments)]
    pub fn map_dma(
        &mut self,
        domain_id: DomainId,
        iova: u64,
        paddr: u64,
        len: u64,
        grant_rights: DmaRights,
        direction: DmaDirection,
        granule: Granule,
        bounce_storage: bool,
    ) -> Result<DmaRegion, IommuError> {
        let dom = self
            .find_domain(domain_id)
            .ok_or(IommuError::DomainNotFound)?;
        match dom.state {
            DomainState::Active => {}
            DomainState::Quarantined => return Err(IommuError::DomainQuarantined),
            DomainState::Quiescing | DomainState::Retired => {
                return Err(IommuError::DomainNotActive);
            }
        }
        let dom_epoch = dom.epoch;

        let page = granule.page_bytes();
        if len == 0
            || !iova.is_multiple_of(page)
            || !paddr.is_multiple_of(page)
            || !len.is_multiple_of(page)
            || iova.checked_add(len).is_none()
            || paddr.checked_add(len).is_none()
        {
            return Err(IommuError::InvalidAddressRange);
        }
        if let Some(limit) = self.caps.max_address_exclusive()
            && (iova + len > limit || paddr + len > limit)
        {
            return Err(IommuError::InvalidAddressRange);
        }

        // `fos-glhb`: Deny device writes on a read-only grant BEFORE programming any translation!
        if self.defect != SeededIommuDefect::SkipPreMapRightsCheck {
            match (grant_rights, direction) {
                (DmaRights::ReadOnly, DmaDirection::FromDevice | DmaDirection::Bidirectional) => {
                    return Err(IommuError::WriteOnReadOnlyGrant);
                }
                (DmaRights::WriteOnly, DmaDirection::ToDevice | DmaDirection::Bidirectional) => {
                    return Err(IommuError::ReadOnWriteOnlyGrant);
                }
                _ => {}
            }
        }

        // Reject overlap with any firmware reserved window (allocator-excluded range).
        if self.is_allocator_excluded(paddr, len) || self.is_allocator_excluded(iova, len) {
            return Err(IommuError::OverlapsReservedWindow);
        }

        // Reject subpage/granule alias with any protected register page (MSI-X table/PBA).
        for slot in self.devices[..self.device_count].iter().flatten() {
            if let Some(prot_page) = slot.desc.protected_mmio_granule {
                let prot_start = prot_page & !(page - 1);
                let prot_end = prot_start.saturating_add(page);
                if paddr < prot_end && prot_start < paddr + len {
                    return Err(IommuError::ProtectedRegisterGranuleAlias);
                }
            }
        }

        // Reject overlapping IOVA in this domain AND reject shared writable physical cache lines.
        let new_writable = matches!(
            direction,
            DmaDirection::FromDevice | DmaDirection::Bidirectional
        );
        let new_cl_start = paddr & !(DMA_CACHE_LINE_BYTES - 1);
        let new_cl_end =
            (paddr + len).saturating_add(DMA_CACHE_LINE_BYTES - 1) & !(DMA_CACHE_LINE_BYTES - 1);
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.state == MappingState::Retired {
                continue;
            }
            if m.domain_id == domain_id && iova < m.iova + m.len && m.iova < iova + len {
                return Err(IommuError::OverlappingIova);
            }
            if paddr < m.paddr + m.len && m.paddr < paddr + len {
                match m.state {
                    MappingState::Quarantined => return Err(IommuError::DomainQuarantined),
                    MappingState::PendingInvalidation {
                        iommu_invalidated,
                        device_atc_invalidated,
                        ..
                    } => {
                        if !iommu_invalidated {
                            return Err(IommuError::PendingIommuInvalidation);
                        }
                        if !device_atc_invalidated {
                            return Err(IommuError::PendingDeviceInvalidation);
                        }
                        return Err(IommuError::PendingPlatformDrain);
                    }
                    MappingState::Active | MappingState::Retired => {}
                }
            }
            let existing_writable = matches!(
                m.direction,
                DmaDirection::FromDevice | DmaDirection::Bidirectional
            );
            if new_writable || existing_writable {
                let old_cl_start = m.paddr & !(DMA_CACHE_LINE_BYTES - 1);
                let old_cl_end = (m.paddr + m.len).saturating_add(DMA_CACHE_LINE_BYTES - 1)
                    & !(DMA_CACHE_LINE_BYTES - 1);
                if new_cl_start < old_cl_end && old_cl_start < new_cl_end {
                    return Err(IommuError::SharedCacheLine);
                }
            }
        }

        // Find a free or retired mapping slot.
        let slot_idx = if let Some(idx) = self.mappings[..self.mapping_count]
            .iter()
            .position(|m| matches!(m, Some(s) if s.state == MappingState::Retired))
        {
            idx
        } else if self.mapping_count < MAX_DMA_MAPPINGS {
            let idx = self.mapping_count;
            self.mapping_count += 1;
            idx
        } else {
            return Err(IommuError::CapacityExceeded);
        };

        let mapping_gen = self.next_mapping_gen;
        self.next_mapping_gen = self.next_mapping_gen.saturating_add(1);
        self.mappings[slot_idx] = Some(DmaMappingSlot {
            domain_id,
            mapping_gen,
            epoch: dom_epoch,
            iova,
            paddr,
            len,
            grant_rights,
            direction,
            state: MappingState::Active,
        });
        if let Some(d) = self.find_domain_mut(domain_id) {
            d.pinned_bytes = d.pinned_bytes.saturating_add(len);
        }

        Ok(DmaRegion {
            domain_id,
            mapping_gen,
            epoch: dom_epoch,
            iova,
            paddr,
            len,
            grant_rights,
            direction,
            owner: DmaOwner::Cpu,
            needs_bounce: bounce_storage,
            last_sync: CacheMaintenanceOp::NoneOrdered,
        })
    }

    /// Count currently active (translated) DMA mappings in `domain_id`.
    pub fn active_mapping_count(&self, domain_id: DomainId) -> usize {
        self.mappings[..self.mapping_count]
            .iter()
            .flatten()
            .filter(|m| m.domain_id == domain_id && m.state == MappingState::Active)
            .count()
    }

    /// Simulate a device DMA transaction through the IOMMU; traps out-of-domain and wrong-direction DMA (`FOS-INV-24`).
    pub fn simulate_device_dma(
        &mut self,
        requester: DeviceId,
        iova: u64,
        len: u64,
        is_write: bool,
    ) -> Result<u64, IommuError> {
        let Some(dev_idx) = self.find_device_index(requester) else {
            return Err(IommuError::UnknownDevice);
        };
        let dev_slot = self.devices[dev_idx].ok_or(IommuError::UnknownDevice)?;
        let Some(domain_id) = dev_slot.attached_domain else {
            self.record_fault(FaultRecord::Dma {
                requester,
                iova,
                len,
                is_write,
                kind: DmaFaultKind::DomainBlocked,
            });
            return Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked));
        };
        let Some(dom) = self.find_domain(domain_id) else {
            self.record_fault(FaultRecord::Dma {
                requester,
                iova,
                len,
                is_write,
                kind: DmaFaultKind::DomainBlocked,
            });
            return Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked));
        };
        if dom.state != DomainState::Active || !dom.bus_mastering_enabled {
            self.record_fault(FaultRecord::Dma {
                requester,
                iova,
                len,
                is_write,
                kind: DmaFaultKind::DomainBlocked,
            });
            return Err(IommuError::DmaFault(DmaFaultKind::DomainBlocked));
        }
        let Some(end) = iova.checked_add(len).filter(|_| len > 0) else {
            self.record_fault(FaultRecord::Dma {
                requester,
                iova,
                len,
                is_write,
                kind: DmaFaultKind::UnmappedAddress,
            });
            return Err(IommuError::DmaFault(DmaFaultKind::UnmappedAddress));
        };

        // Check active DMA translations first.
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.domain_id == domain_id
                && m.state == MappingState::Active
                && iova >= m.iova
                && end <= m.iova + m.len
            {
                let allows_write =
                    matches!(m.grant_rights, DmaRights::WriteOnly | DmaRights::ReadWrite)
                        && matches!(
                            m.direction,
                            DmaDirection::FromDevice | DmaDirection::Bidirectional
                        );
                let allows_read =
                    matches!(m.grant_rights, DmaRights::ReadOnly | DmaRights::ReadWrite)
                        && matches!(
                            m.direction,
                            DmaDirection::ToDevice | DmaDirection::Bidirectional
                        );
                if is_write && !allows_write {
                    self.record_fault(FaultRecord::Dma {
                        requester,
                        iova,
                        len,
                        is_write,
                        kind: DmaFaultKind::WritePermissionDenied,
                    });
                    return Err(IommuError::DmaFault(DmaFaultKind::WritePermissionDenied));
                }
                if !is_write && !allows_read {
                    self.record_fault(FaultRecord::Dma {
                        requester,
                        iova,
                        len,
                        is_write,
                        kind: DmaFaultKind::ReadPermissionDenied,
                    });
                    return Err(IommuError::DmaFault(DmaFaultKind::ReadPermissionDenied));
                }
                return Ok(m.paddr + (iova - m.iova));
            }
        }

        // Check narrowly scoped firmware unity-mapped reserved windows.
        for w in &self.reserved[..self.reserved_count] {
            if w.unity_mapped
                && !w.exclusion_range
                && w.applies_to(dev_slot.desc.segment, requester)
                && iova >= w.base
                && end <= w.base + w.len
            {
                if is_write && !w.writable {
                    self.record_fault(FaultRecord::Dma {
                        requester,
                        iova,
                        len,
                        is_write,
                        kind: DmaFaultKind::WritePermissionDenied,
                    });
                    return Err(IommuError::DmaFault(DmaFaultKind::WritePermissionDenied));
                }
                if !is_write && !w.readable {
                    self.record_fault(FaultRecord::Dma {
                        requester,
                        iova,
                        len,
                        is_write,
                        kind: DmaFaultKind::ReadPermissionDenied,
                    });
                    return Err(IommuError::DmaFault(DmaFaultKind::ReadPermissionDenied));
                }
                return Ok(iova);
            }
        }

        self.record_fault(FaultRecord::Dma {
            requester,
            iova,
            len,
            is_write,
            kind: DmaFaultKind::UnmappedAddress,
        });
        Err(IommuError::DmaFault(DmaFaultKind::UnmappedAddress))
    }

    /// Begin unmapping a DMA region, removing translation visibility while retaining its pin until
    /// host IOMMU invalidation, device ATC invalidation (if ATS), and platform drain complete (`fos-k5lp`).
    pub fn begin_unmap_dma(
        &mut self,
        region: &DmaRegion,
    ) -> Result<DmaRetirementToken, IommuError> {
        let dom = self
            .find_domain(region.domain_id)
            .ok_or(IommuError::DomainNotFound)?;
        match dom.state {
            DomainState::Active => {}
            DomainState::Quarantined => return Err(IommuError::DomainQuarantined),
            DomainState::Quiescing | DomainState::Retired => {
                return Err(IommuError::DomainNotActive);
            }
        }
        let ats_enabled = dom.ats_enabled;
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.domain_id == region.domain_id
                && m.mapping_gen == region.mapping_gen
                && m.epoch == region.epoch
                && m.iova == region.iova
                && m.paddr == region.paddr
                && m.len == region.len
                && m.state == MappingState::Active
            {
                m.state = MappingState::PendingInvalidation {
                    iommu_invalidated: false,
                    device_atc_invalidated: !ats_enabled,
                    platform_drained: false,
                };
                return Ok(DmaRetirementToken {
                    domain_id: m.domain_id,
                    iova: m.iova,
                    paddr: m.paddr,
                    len: m.len,
                    mapping_gen: m.mapping_gen,
                    epoch: m.epoch,
                });
            }
        }
        Err(IommuError::MappingNotFound)
    }

    /// Record completion of host IOMMU context/IOTLB invalidation for a pending unmap (`fos-k5lp`).
    pub fn complete_iommu_invalidation(
        &mut self,
        token: &DmaRetirementToken,
        trusted_kernel_source: bool,
    ) -> Result<(), IommuError> {
        if !trusted_kernel_source {
            return Err(IommuError::UntrustedDriverAck);
        }
        let m = self.find_pending_mapping_mut(token)?;
        if let MappingState::PendingInvalidation {
            iommu_invalidated, ..
        } = &mut m.state
        {
            *iommu_invalidated = true;
            return Ok(());
        }
        Err(IommuError::StaleRetirementToken)
    }

    /// Record completion of device ATS/ATC invalidation for a pending unmap (`fos-k5lp`).
    pub fn complete_device_atc_invalidation(
        &mut self,
        token: &DmaRetirementToken,
        trusted_kernel_source: bool,
    ) -> Result<(), IommuError> {
        if !trusted_kernel_source {
            return Err(IommuError::UntrustedDriverAck);
        }
        let m = self.find_pending_mapping_mut(token)?;
        if let MappingState::PendingInvalidation {
            device_atc_invalidated,
            ..
        } = &mut m.state
        {
            *device_atc_invalidated = true;
            return Ok(());
        }
        Err(IommuError::StaleRetirementToken)
    }

    /// Record completion of posted-DMA platform drain for a pending unmap (`fos-k5lp`).
    pub fn complete_platform_drain(
        &mut self,
        token: &DmaRetirementToken,
        trusted_kernel_source: bool,
    ) -> Result<(), IommuError> {
        if !trusted_kernel_source {
            return Err(IommuError::UntrustedDriverAck);
        }
        let m = self.find_pending_mapping_mut(token)?;
        if let MappingState::PendingInvalidation {
            platform_drained, ..
        } = &mut m.state
        {
            *platform_drained = true;
            return Ok(());
        }
        Err(IommuError::StaleRetirementToken)
    }

    /// Release a pinned DMA frame back to the allocator only after ALL required invalidations and
    /// drains have completed (`fos-k5lp`). Consumes `token` on success.
    pub fn retire_dma_frame(&mut self, token: DmaRetirementToken) -> Result<u64, IommuError> {
        let dom_state = self
            .find_domain(token.domain_id)
            .ok_or(IommuError::DomainNotFound)?
            .state;
        match dom_state {
            DomainState::Active => {}
            DomainState::Quarantined => return Err(IommuError::DomainQuarantined),
            DomainState::Quiescing | DomainState::Retired => {
                return Err(IommuError::DomainNotActive);
            }
        }
        let defect = self.defect;
        let (retired_paddr, retired_len) = {
            let m = self.find_pending_mapping_mut(&token)?;
            let MappingState::PendingInvalidation {
                iommu_invalidated,
                device_atc_invalidated,
                platform_drained,
            } = m.state
            else {
                return Err(IommuError::StaleRetirementToken);
            };
            if !iommu_invalidated {
                return Err(IommuError::PendingIommuInvalidation);
            }
            if defect != SeededIommuDefect::SkipDeviceAtcWait && !device_atc_invalidated {
                return Err(IommuError::PendingDeviceInvalidation);
            }
            if !platform_drained {
                return Err(IommuError::PendingPlatformDrain);
            }
            m.state = MappingState::Retired;
            (m.paddr, m.len)
        };
        if let Some(d) = self.find_domain_mut(token.domain_id) {
            d.pinned_bytes = d.pinned_bytes.saturating_sub(retired_len);
        }
        Ok(retired_paddr)
    }

    /// Program an interrupt-remapping table entry (`fos-mkj2`).
    pub fn program_irte(
        &mut self,
        index: usize,
        domain_id: DomainId,
        requester: DeviceId,
        vector: u8,
        dest_apic_id: u32,
    ) -> Result<IrteHandle, IommuError> {
        if index >= MAX_IRTES {
            return Err(IommuError::InvalidIrteIndex);
        }
        self.validate_irte_target(domain_id, requester, dest_apic_id)?;
        if self.irtes[index].active {
            return Err(IommuError::IrteSlotBusy);
        }
        let next_epoch = self.irtes[index].epoch.saturating_add(1);
        self.irtes[index] = IrteSlot {
            active: true,
            domain_id,
            requester,
            vector,
            dest_apic_id,
            epoch: next_epoch,
        };
        Ok(IrteHandle {
            index: index as u16,
            epoch: next_epoch,
        })
    }

    /// Reassign an IRTE slot to a new tenant only after synchronous IRTE invalidation (`fos-mkj2`).
    pub fn reassign_irte(
        &mut self,
        index: usize,
        new_domain_id: DomainId,
        new_requester: DeviceId,
        new_vector: u8,
        new_dest_apic_id: u32,
        irte_cache_invalidated: bool,
    ) -> Result<IrteHandle, IommuError> {
        if index >= MAX_IRTES {
            return Err(IommuError::InvalidIrteIndex);
        }
        if !irte_cache_invalidated {
            return Err(IommuError::PendingIrteInvalidation);
        }
        self.validate_irte_target(new_domain_id, new_requester, new_dest_apic_id)?;
        let next_epoch = self.irtes[index].epoch.saturating_add(1);
        self.irtes[index] = IrteSlot {
            active: true,
            domain_id: new_domain_id,
            requester: new_requester,
            vector: new_vector,
            dest_apic_id: new_dest_apic_id,
            epoch: next_epoch,
        };
        Ok(IrteHandle {
            index: index as u16,
            epoch: next_epoch,
        })
    }

    /// Deliver an interrupt message through the remapping table (`fos-mkj2`, `FOS-INV-24`).
    /// Forged vectors and stale post-reassignment vectors are blocked and logged without delivering
    /// to either the new tenant or the retired handler.
    pub fn deliver_interrupt(
        &mut self,
        requester: DeviceId,
        irte_index: u16,
        vector: u8,
        observed_epoch: u64,
    ) -> Result<InterruptDelivery, IommuError> {
        let idx = usize::from(irte_index);
        if idx >= MAX_IRTES {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::InactiveEntry,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::InactiveEntry,
            ));
        }
        let slot = self.irtes[idx];
        if !slot.active {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::InactiveEntry,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::InactiveEntry,
            ));
        }
        if self.defect != SeededIommuDefect::SkipIrteEpochCheck && observed_epoch != slot.epoch {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::StaleVectorAfterReassignment,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::StaleVectorAfterReassignment,
            ));
        }
        if slot.requester != requester {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::SourceMismatch,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::SourceMismatch,
            ));
        }
        if slot.vector != vector {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::ForgedVector,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::ForgedVector,
            ));
        }
        let dom = self.find_domain(slot.domain_id);
        if !matches!(dom, Some(d) if d.state == DomainState::Active) {
            self.record_fault(FaultRecord::Interrupt {
                requester,
                irte_index,
                vector,
                observed_epoch,
                kind: InterruptFaultKind::InactiveEntry,
            });
            return Err(IommuError::InterruptBlocked(
                InterruptFaultKind::InactiveEntry,
            ));
        }
        Ok(InterruptDelivery {
            domain_id: slot.domain_id,
            requester: slot.requester,
            vector: slot.vector,
            dest_apic_id: slot.dest_apic_id,
            epoch: slot.epoch,
        })
    }

    /// Begin domain teardown: fence submissions, disable bus mastering, mask IRTEs, and freeze
    /// quarantined pins under the supervisor's budget obligation (`fos-pwgh`).
    pub fn begin_domain_teardown(&mut self, domain_id: DomainId) -> Result<(), IommuError> {
        let Some(dom) = self.find_domain_mut(domain_id) else {
            return Err(IommuError::DomainNotFound);
        };
        if dom.state == DomainState::Retired {
            return Err(IommuError::DomainNotActive);
        }
        if dom.state == DomainState::Active {
            dom.state = DomainState::Quiescing;
        }
        dom.bus_mastering_enabled = false;
        dom.quarantine_charge_bytes = dom.pinned_bytes;
        for slot in self.devices[..self.device_count].iter_mut().flatten() {
            if slot.attached_domain == Some(domain_id) {
                slot.bus_mastering_enabled = false;
            }
        }
        for irte in &mut self.irtes {
            if irte.active && irte.domain_id == domain_id {
                irte.active = false;
                irte.epoch = irte.epoch.saturating_add(1);
            }
        }
        Ok(())
    }

    /// Attempt trusted reset, invalidation, and final drain for a quiescing or quarantined domain (`fos-pwgh`).
    ///
    /// On drain timeout, transitions/retains `DomainState::Quarantined` with every pinned frame
    /// and the full supervisor budget charge preserved across retries.
    pub fn execute_reset_and_drain(
        &mut self,
        domain_id: DomainId,
        reset: ResetProfile,
        iommu_invalidated: bool,
        atc_invalidated: bool,
        drain: DrainOutcome,
        trusted_kernel_source: bool,
    ) -> Result<RetirementProof, IommuError> {
        if !trusted_kernel_source {
            return Err(IommuError::UntrustedDriverAck);
        }
        let (dom_state, dom_epoch, ats_enabled) = {
            let dom = self
                .find_domain(domain_id)
                .ok_or(IommuError::DomainNotFound)?;
            (dom.state, dom.epoch, dom.ats_enabled)
        };
        if dom_state == DomainState::Retired {
            return Err(IommuError::DomainNotActive);
        }
        if dom_state == DomainState::Active {
            self.begin_domain_teardown(domain_id)?;
        }

        // Validate trusted reset profile (§11.1).
        match reset {
            ResetProfile::Flr100Ms => {}
            ResetProfile::D3HotToD0 { retains_state } => {
                if retains_state {
                    self.lock_quarantine(domain_id);
                    return Err(IommuError::StateRetainingResetRejected);
                }
            }
            ResetProfile::SecondaryBusReset {
                all_group_siblings_fenced,
            } => {
                if !all_group_siblings_fenced {
                    self.lock_quarantine(domain_id);
                    return Err(IommuError::UnfencedSiblingOnReset);
                }
            }
            ResetProfile::VirtioStatusZeroReadback { readback_zero } => {
                if !readback_zero {
                    self.lock_quarantine(domain_id);
                    return Err(IommuError::ResetReadbackFailed);
                }
            }
        }

        // Require completed IOMMU + ATC invalidation and non-timed-out drain.
        let missing_invalidation = !iommu_invalidated || (ats_enabled && !atc_invalidated);
        if drain == DrainOutcome::TimedOut || missing_invalidation {
            if self.defect == SeededIommuDefect::ReleaseFramesOnDrainTimeout
                && drain == DrainOutcome::TimedOut
            {
                return Ok(self.complete_retirement_inner(domain_id, dom_epoch, reset));
            }
            self.lock_quarantine(domain_id);
            if drain == DrainOutcome::TimedOut {
                return Err(IommuError::DrainTimedOutQuarantined);
            }
            return Err(if !iommu_invalidated {
                IommuError::PendingIommuInvalidation
            } else {
                IommuError::PendingDeviceInvalidation
            });
        }

        Ok(self.complete_retirement_inner(domain_id, dom_epoch, reset))
    }

    /// Independent `FOS-INV-24` invariant oracle verifying every conservation, isolation,
    /// rights, IRTE, and quarantine invariant across the entire controller state.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        // 1. Every device with bus mastering enabled must belong to an Active domain.
        for slot in self.devices[..self.device_count].iter().flatten() {
            if slot.bus_mastering_enabled {
                let Some(dom_id) = slot.attached_domain else {
                    return Err("bus mastering enabled on unattached device (FOS-INV-24)");
                };
                let Some(dom) = self.find_domain(dom_id) else {
                    return Err("bus mastering references missing domain (FOS-INV-24)");
                };
                if dom.state != DomainState::Active {
                    return Err("bus mastering enabled on non-active domain (FOS-INV-24)");
                }
            }
        }

        // 2. Active domains own a complete isolation group at current topology_gen;
        //    quarantined domains retain full supervisor charge and disable bus mastering;
        //    retired domains hold zero pins.
        for dom in self.domains[..self.domain_count].iter().flatten() {
            let mut active_or_held_bytes = 0u64;
            for m in self.mappings[..self.mapping_count].iter().flatten() {
                if m.domain_id == dom.id && m.state != MappingState::Retired {
                    active_or_held_bytes = active_or_held_bytes.saturating_add(m.len);
                }
            }
            if active_or_held_bytes != dom.pinned_bytes {
                return Err("domain pinned_bytes disagrees with tracked mappings (FOS-INV-24)");
            }
            match dom.state {
                DomainState::Active => {
                    if dom.topology_gen != self.topology_gen {
                        return Err("active domain outlived topology change (FOS-INV-24)");
                    }
                    let expected = self.group_member_count(dom.group_id);
                    let owned = self.devices[..self.device_count]
                        .iter()
                        .flatten()
                        .filter(|s| s.attached_domain == Some(dom.id))
                        .count();
                    if owned != expected {
                        return Err("active domain owns partial isolation group (FOS-INV-24)");
                    }
                }
                DomainState::Quarantined => {
                    if dom.bus_mastering_enabled {
                        return Err("quarantined domain kept bus mastering enabled (FOS-INV-24)");
                    }
                    if dom.quarantine_charge_bytes != dom.pinned_bytes {
                        return Err("quarantined domain lost supervisor byte charge (FOS-INV-24)");
                    }
                }
                DomainState::Retired => {
                    if dom.pinned_bytes != 0 || dom.quarantine_charge_bytes != 0 {
                        return Err("retired domain still holds pinned bytes (FOS-INV-24)");
                    }
                }
                DomainState::Quiescing => {
                    if dom.bus_mastering_enabled {
                        return Err("quiescing domain kept bus mastering enabled (FOS-INV-24)");
                    }
                }
            }
        }

        // 3. No non-retired mapping may violate grant rights, reserved windows, or MSI-X granules.
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.state == MappingState::Retired {
                continue;
            }
            if matches!(
                (m.grant_rights, m.direction),
                (
                    DmaRights::ReadOnly,
                    DmaDirection::FromDevice | DmaDirection::Bidirectional
                ) | (
                    DmaRights::WriteOnly,
                    DmaDirection::ToDevice | DmaDirection::Bidirectional
                )
            ) {
                return Err("mapping direction violates grant rights (FOS-INV-24)");
            }
            if self.is_allocator_excluded(m.paddr, m.len)
                || self.is_allocator_excluded(m.iova, m.len)
            {
                return Err("mapping overlaps firmware reserved window (FOS-INV-24)");
            }
            for slot in self.devices[..self.device_count].iter().flatten() {
                if let Some(prot_page) = slot.desc.protected_mmio_granule {
                    let prot_end = prot_page.saturating_add(IOMMU_PAGE_BYTES);
                    if m.paddr < prot_end && prot_page < m.paddr + m.len {
                        return Err("mapping aliases protected MMIO granule (FOS-INV-24)");
                    }
                }
            }
        }

        // 4. Every active IRTE must belong to an Active domain owning its requester and valid APIC width.
        for irte in &self.irtes {
            if !irte.active {
                continue;
            }
            let Some(dom) = self.find_domain(irte.domain_id) else {
                return Err("active IRTE references unknown domain (FOS-INV-24)");
            };
            if dom.state != DomainState::Active {
                return Err("active IRTE belongs to non-active domain (FOS-INV-24)");
            }
            let owns_requester = self
                .find_device_index(irte.requester)
                .and_then(|idx| self.devices[idx])
                .is_some_and(|slot| slot.attached_domain == Some(irte.domain_id));
            if !owns_requester {
                return Err("active IRTE requester not owned by domain (FOS-INV-24)");
            }
            if self.irte_mode == IrteMode::Legacy32Bit && irte.dest_apic_id > LEGACY_MAX_APIC_ID {
                return Err("legacy 32-bit IRTE holds sparse/broadcast destination (FOS-INV-24)");
            }
        }

        // 5. No active device may overlap a reserved window from a foreign firmware trust domain.
        for slot in self.devices[..self.device_count].iter().flatten() {
            if let Some(dom_id) = slot.attached_domain
                && self
                    .find_domain(dom_id)
                    .is_some_and(|d| d.state == DomainState::Active)
            {
                for w in &self.reserved[..self.reserved_count] {
                    if w.applies_to(slot.desc.segment, slot.desc.id)
                        && w.firmware_trust_domain != slot.desc.firmware_trust_domain
                    {
                        return Err(
                            "active device covered by foreign-trust reserved window (FOS-INV-24)",
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn lock_quarantine(&mut self, domain_id: DomainId) {
        if let Some(dom) = self.find_domain_mut(domain_id) {
            dom.state = DomainState::Quarantined;
            dom.bus_mastering_enabled = false;
            dom.quarantine_charge_bytes = dom.pinned_bytes;
            dom.quarantine_retry_count = dom.quarantine_retry_count.saturating_add(1);
        }
        for slot in self.devices[..self.device_count].iter_mut().flatten() {
            if slot.attached_domain == Some(domain_id) {
                slot.bus_mastering_enabled = false;
            }
        }
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.domain_id == domain_id && m.state != MappingState::Retired {
                m.state = MappingState::Quarantined;
            }
        }
    }

    fn complete_retirement_inner(
        &mut self,
        domain_id: DomainId,
        epoch: u64,
        reset_used: ResetProfile,
    ) -> RetirementProof {
        let mut retired_bytes = 0u64;
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.domain_id == domain_id && m.state != MappingState::Retired {
                retired_bytes = retired_bytes.saturating_add(m.len);
                m.state = MappingState::Retired;
            }
        }
        if let Some(dom) = self.find_domain_mut(domain_id) {
            dom.state = DomainState::Retired;
            dom.bus_mastering_enabled = false;
            dom.pinned_bytes = 0;
            dom.quarantine_charge_bytes = 0;
        }
        for slot in self.devices[..self.device_count].iter_mut().flatten() {
            if slot.attached_domain == Some(domain_id) {
                slot.attached_domain = None;
                slot.bus_mastering_enabled = false;
            }
        }
        RetirementProof {
            domain_id,
            epoch,
            retired_bytes,
            reset_used,
        }
    }

    fn validate_irte_target(
        &self,
        domain_id: DomainId,
        requester: DeviceId,
        dest_apic_id: u32,
    ) -> Result<(), IommuError> {
        let dom = self
            .find_domain(domain_id)
            .ok_or(IommuError::DomainNotFound)?;
        if dom.state != DomainState::Active {
            return Err(IommuError::DomainNotActive);
        }
        let dev_idx = self
            .find_device_index(requester)
            .ok_or(IommuError::UnknownDevice)?;
        let dev_slot = self.devices[dev_idx].ok_or(IommuError::UnknownDevice)?;
        if dev_slot.attached_domain != Some(domain_id) {
            return Err(IommuError::DeviceNotInDomain);
        }
        match self.irte_mode {
            IrteMode::Legacy32Bit => {
                if dest_apic_id > LEGACY_MAX_APIC_ID {
                    return Err(IommuError::DestinationRequiresExtendedMode);
                }
            }
            IrteMode::IntelVtdEim | IrteMode::AmdViGa128Xt | IrteMode::ArmSmmuV3Its => {
                if dest_apic_id == u32::MAX {
                    return Err(IommuError::DestinationRequiresExtendedMode);
                }
            }
        }
        Ok(())
    }

    fn find_device_index(&self, id: DeviceId) -> Option<usize> {
        self.devices[..self.device_count]
            .iter()
            .position(|slot| matches!(slot, Some(s) if s.desc.id == id))
    }

    fn find_domain(&self, id: DomainId) -> Option<&DomainSlot> {
        self.domains[..self.domain_count]
            .iter()
            .flatten()
            .find(|d| d.id == id)
    }

    fn find_domain_mut(&mut self, id: DomainId) -> Option<&mut DomainSlot> {
        self.domains[..self.domain_count]
            .iter_mut()
            .flatten()
            .find(|d| d.id == id)
    }

    fn find_pending_mapping_mut(
        &mut self,
        token: &DmaRetirementToken,
    ) -> Result<&mut DmaMappingSlot, IommuError> {
        self.mappings[..self.mapping_count]
            .iter_mut()
            .flatten()
            .find(|m| {
                m.domain_id == token.domain_id
                    && m.mapping_gen == token.mapping_gen
                    && m.epoch == token.epoch
                    && m.iova == token.iova
                    && m.paddr == token.paddr
                    && m.len == token.len
                    && matches!(m.state, MappingState::PendingInvalidation { .. })
            })
            .ok_or(IommuError::StaleRetirementToken)
    }

    fn record_fault(&mut self, record: FaultRecord) {
        if self.fault_count < MAX_FAULT_RECORDS {
            self.faults[self.fault_count] = Some(record);
            self.fault_count += 1;
        } else {
            self.fault_dropped = self.fault_dropped.saturating_add(1);
        }
    }

    fn devices_coupled(&self, a: &DeviceDescriptor, b: &DeviceDescriptor) -> bool {
        if a.segment != b.segment {
            return false;
        }
        let same_alias = a.dma_alias_group != 0 && a.dma_alias_group == b.dma_alias_group;
        let same_peer = (!a.acs_isolated || !b.acs_isolated)
            && a.peer_group != 0
            && a.peer_group == b.peer_group;
        let same_irq = a.interrupt_group != 0 && a.interrupt_group == b.interrupt_group;
        let same_reset = a.reset_group != 0 && a.reset_group == b.reset_group;
        let same_scoped_window = self.reserved[..self.reserved_count].iter().any(|w| {
            w.scope != ReservedWindowScope::AllPeripherals
                && w.applies_to(a.segment, a.id)
                && w.applies_to(b.segment, b.id)
        });
        same_alias || same_peer || same_irq || same_reset || same_scoped_window
    }

    /// Compute transitive union over DMA alias, peer (non-ACS), interrupt, reset, and scoped
    /// reserved-window dependencies (§11.1).
    fn recompute_isolation_groups(&mut self) {
        let n = self.device_count;
        let mut parent = [0usize; MAX_IOMMU_DEVICES];
        for (i, slot) in parent.iter_mut().enumerate().take(n) {
            *slot = i;
        }

        fn find(parent: &mut [usize; MAX_IOMMU_DEVICES], mut x: usize) -> usize {
            while parent[x] != x {
                parent[x] = parent[parent[x]];
                x = parent[x];
            }
            x
        }

        fn union(parent: &mut [usize; MAX_IOMMU_DEVICES], a: usize, b: usize) {
            let ra = find(parent, a);
            let rb = find(parent, b);
            if ra != rb {
                if ra < rb {
                    parent[rb] = ra;
                } else {
                    parent[ra] = rb;
                }
            }
        }

        for i in 0..n {
            let Some(a) = self.devices[i] else { continue };
            for j in (i + 1)..n {
                let Some(b) = self.devices[j] else { continue };
                if self.devices_coupled(&a.desc, &b.desc) {
                    union(&mut parent, i, j);
                }
            }
        }

        for (i, slot_opt) in self.devices.iter_mut().enumerate().take(n) {
            let root = find(&mut parent, i);
            if let Some(slot) = slot_opt.as_mut() {
                slot.group_id = GroupId(root as u16 + 1);
            }
        }
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use crate::acpi::parse_dmar;

    fn test_caps() -> IommuHardwareCaps {
        IommuHardwareCaps {
            family: IommuFamily::IntelVtd,
            provenance: Provenance::Simulated,
            host_address_width: 48,
            coherent_dma: true,
            intel_intr_remap: true,
            intel_x2apic_opt_out: false,
            intel_eim_enabled_readback: true,
            amd_ga_sup: false,
            amd_xt_sup: false,
            amd_ga_xt_enabled_readback: false,
            arm_smmu_its_ready: false,
            ats_supported: false,
        }
    }

    fn test_dev(id: DeviceId, trust_domain: u16) -> DeviceDescriptor {
        DeviceDescriptor {
            id,
            segment: 0,
            dma_alias_group: 0,
            peer_group: 0,
            interrupt_group: 0,
            reset_group: 0,
            acs_isolated: true,
            ats_capable: false,
            firmware_trust_domain: trust_domain,
            protected_mmio_granule: None,
        }
    }

    #[test]
    fn dma_direction_constrains_read_and_write_permissions() {
        let mut ctrl = IommuController::new(test_caps(), IrteMode::IntelVtdEim).unwrap();
        let dev_a = DeviceId::from_bdf(0, 1, 0);
        let dev_b = DeviceId::from_bdf(0, 2, 0);
        let _ga = ctrl.register_device(test_dev(dev_a, 1)).unwrap();
        let _gb = ctrl.register_device(test_dev(dev_b, 1)).unwrap();
        let tgen = ctrl.topology_gen;
        let dom_a = ctrl
            .admit_group(PrincipalId(1), &[dev_a], tgen, false)
            .unwrap();
        let dom_b = ctrl
            .admit_group(PrincipalId(2), &[dev_b], tgen, false)
            .unwrap();
        ctrl.enable_bus_mastering(dom_a).unwrap();
        ctrl.enable_bus_mastering(dom_b).unwrap();

        ctrl.map_dma(
            dom_a,
            0x1000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadWrite,
            DmaDirection::ToDevice,
            Granule::Page4K,
            false,
        )
        .unwrap();
        ctrl.map_dma(
            dom_b,
            0x2000_0000,
            0x8000_0000,
            4096,
            DmaRights::ReadOnly,
            DmaDirection::ToDevice,
            Granule::Page4K,
            false,
        )
        .unwrap();
        // ToDevice allows device reads, MUST refuse device writes even with ReadWrite grant.
        assert_eq!(
            ctrl.simulate_device_dma(dev_a, 0x1000_0000, 64, false),
            Ok(0x8000_0000)
        );
        assert_eq!(
            ctrl.simulate_device_dma(dev_a, 0x1000_0000, 64, true),
            Err(IommuError::DmaFault(DmaFaultKind::WritePermissionDenied))
        );

        // FromDevice allows device writes, MUST refuse device reads even with ReadWrite grant.
        let reg_w = ctrl
            .map_dma(
                dom_a,
                0x1001_0000,
                0x8001_0000,
                4096,
                DmaRights::ReadWrite,
                DmaDirection::FromDevice,
                Granule::Page4K,
                false,
            )
            .unwrap();
        assert_eq!(
            ctrl.simulate_device_dma(dev_a, 0x1001_0000, 64, true),
            Ok(0x8001_0000)
        );
        assert_eq!(
            ctrl.simulate_device_dma(dev_a, 0x1001_0000, 64, false),
            Err(IommuError::DmaFault(DmaFaultKind::ReadPermissionDenied))
        );

        // Passing `bounce_storage = true` MUST NOT bypass writable cache-line aliasing checks.
        assert_eq!(
            ctrl.map_dma(
                dom_b,
                0x2001_0000,
                0x8001_0000,
                4096,
                DmaRights::ReadOnly,
                DmaDirection::ToDevice,
                Granule::Page4K,
                true,
            ),
            Err(IommuError::SharedCacheLine)
        );

        // Remapping a frame while unmap invalidation is still pending MUST fail closed.
        let tok_w = ctrl.begin_unmap_dma(&reg_w).unwrap();
        assert_eq!(
            ctrl.map_dma(
                dom_b,
                0x2001_0000,
                0x8001_0000,
                4096,
                DmaRights::ReadOnly,
                DmaDirection::ToDevice,
                Granule::Page4K,
                false,
            ),
            Err(IommuError::PendingIommuInvalidation)
        );
        ctrl.complete_iommu_invalidation(&tok_w, true).unwrap();
        assert_eq!(
            ctrl.map_dma(
                dom_b,
                0x2001_0000,
                0x8001_0000,
                4096,
                DmaRights::ReadOnly,
                DmaDirection::ToDevice,
                Granule::Page4K,
                false,
            ),
            Err(IommuError::PendingPlatformDrain)
        );
        ctrl.complete_platform_drain(&tok_w, true).unwrap();
        assert_eq!(ctrl.retire_dma_frame(tok_w), Ok(0x8001_0000));

        // After topology quarantine, a new domain MUST NOT remap a quarantined physical frame.
        let tgen2 = ctrl.notify_topology_change();
        let dev_c = DeviceId::from_bdf(0, 4, 0);
        ctrl.register_device(test_dev(dev_c, 1)).unwrap();
        let dom_c = ctrl
            .admit_group(PrincipalId(3), &[dev_c], tgen2, false)
            .unwrap();
        assert_eq!(
            ctrl.map_dma(
                dom_c,
                0x3000_0000,
                0x8000_0000,
                4096,
                DmaRights::ReadOnly,
                DmaDirection::ToDevice,
                Granule::Page4K,
                false,
            ),
            Err(IommuError::DomainQuarantined)
        );
    }

    #[test]
    fn post_admission_all_peripherals_reserved_window_checks_trust_domain() {
        let mut ctrl = IommuController::new(test_caps(), IrteMode::IntelVtdEim).unwrap();
        let dev = DeviceId::from_bdf(0, 3, 0);
        let _g = ctrl.register_device(test_dev(dev, 1)).unwrap();
        let tgen = ctrl.topology_gen;
        let _dom = ctrl
            .admit_group(PrincipalId(1), &[dev], tgen, false)
            .unwrap();

        let err = ctrl.add_reserved_window(ReservedWindow {
            segment: 0,
            base: 0x7E00_0000,
            len: 4096,
            kind: ReservedWindowKind::IvrsIvmd,
            scope: ReservedWindowScope::AllPeripherals,
            unity_mapped: true,
            readable: true,
            writable: true,
            exclusion_range: false,
            firmware_trust_domain: 2,
        });
        assert_eq!(err, Err(IommuError::ReservedWindowBoundaryViolation));
        assert_eq!(ctrl.verify_invariants(), Ok(()));
    }

    #[test]
    fn ingest_dmar_rmrrs_refuses_multihop_and_subhierarchy_scopes() {
        let build_dmar = |scope_type: u8, path: &[(u8, u8)]| -> ([u8; 128], usize) {
            let mut buf = [0u8; 128];
            let scope_len = 6 + path.len() * 2;
            let rmrr_len = 24 + scope_len;
            let drhd_len = 16;
            let total = 48 + drhd_len + rmrr_len;
            buf[0..4].copy_from_slice(b"DMAR");
            buf[4..8].copy_from_slice(&(total as u32).to_le_bytes());
            buf[8] = 1;
            buf[36] = 47; // HAW = 48
            // DRHD at offset 48 (len 16)
            buf[48..50].copy_from_slice(&0u16.to_le_bytes());
            buf[50..52].copy_from_slice(&(drhd_len as u16).to_le_bytes());
            buf[52] = 1; // INCLUDE_PCI_ALL
            buf[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
            // RMRR at offset 64
            let ro = 48 + drhd_len;
            buf[ro..ro + 2].copy_from_slice(&1u16.to_le_bytes());
            buf[ro + 2..ro + 4].copy_from_slice(&(rmrr_len as u16).to_le_bytes());
            buf[ro + 8..ro + 16].copy_from_slice(&0x7E00_0000u64.to_le_bytes());
            buf[ro + 16..ro + 24].copy_from_slice(&0x7E00_0FFFu64.to_le_bytes());
            let so = ro + 24;
            buf[so] = scope_type;
            buf[so + 1] = scope_len as u8;
            buf[so + 5] = 0; // start_bus
            for (i, &(d, f)) in path.iter().enumerate() {
                buf[so + 6 + i * 2] = d;
                buf[so + 7 + i * 2] = f;
            }
            let sum: u8 = buf[..total].iter().fold(0u8, |a, &b| a.wrapping_add(b));
            buf[9] = 0u8.wrapping_sub(sum);
            (buf, total)
        };

        // 2-hop PCI endpoint path cannot be collapsed onto start_bus.
        let (raw_2hop, len_2hop) = build_dmar(1, &[(0x1C, 0), (0, 0)]);
        let dmar_2hop = parse_dmar(&raw_2hop[..len_2hop]).unwrap();
        let mut ctrl = IommuController::new(test_caps(), IrteMode::IntelVtdEim).unwrap();
        assert_eq!(
            ctrl.ingest_dmar_rmrrs(&dmar_2hop, 1),
            Err(IommuError::InvalidReservedWindow)
        );

        // PCI Sub-hierarchy cannot be truncated to a single device.
        let (raw_sub, len_sub) = build_dmar(2, &[(0x1C, 0)]);
        let dmar_sub = parse_dmar(&raw_sub[..len_sub]).unwrap();
        assert_eq!(
            ctrl.ingest_dmar_rmrrs(&dmar_sub, 1),
            Err(IommuError::InvalidReservedWindow)
        );

        // Non-PCI / unknown scope types (e.g. IOAPIC=3) must fail closed rather than skip.
        let (raw_ioapic, len_ioapic) = build_dmar(3, &[(0x1C, 0)]);
        let dmar_ioapic = parse_dmar(&raw_ioapic[..len_ioapic]).unwrap();
        assert_eq!(
            ctrl.ingest_dmar_rmrrs(&dmar_ioapic, 1),
            Err(IommuError::InvalidReservedWindow)
        );

        // Failed multi-RMRR ingestion MUST roll back earlier windows atomically.
        let mut multi = [0u8; 192];
        let drhd_len = 16;
        let rmrr1_len = 32; // valid 1-hop PCI endpoint scope (len 8)
        let rmrr2_len = 32; // invalid sub-hierarchy scope (type 2, len 8)
        let total = 48 + drhd_len + rmrr1_len + rmrr2_len;
        multi[0..4].copy_from_slice(b"DMAR");
        multi[4..8].copy_from_slice(&(total as u32).to_le_bytes());
        multi[8] = 1;
        multi[36] = 47;
        multi[48..50].copy_from_slice(&0u16.to_le_bytes());
        multi[50..52].copy_from_slice(&(drhd_len as u16).to_le_bytes());
        multi[52] = 1;
        multi[56..64].copy_from_slice(&0xFED9_0000u64.to_le_bytes());
        let r1 = 48 + drhd_len;
        multi[r1..r1 + 2].copy_from_slice(&1u16.to_le_bytes());
        multi[r1 + 2..r1 + 4].copy_from_slice(&(rmrr1_len as u16).to_le_bytes());
        multi[r1 + 8..r1 + 16].copy_from_slice(&0x7E10_0000u64.to_le_bytes());
        multi[r1 + 16..r1 + 24].copy_from_slice(&0x7E10_0FFFu64.to_le_bytes());
        multi[r1 + 24] = 1;
        multi[r1 + 25] = 8;
        multi[r1 + 30] = 0x1D;
        let r2 = r1 + rmrr1_len;
        multi[r2..r2 + 2].copy_from_slice(&1u16.to_le_bytes());
        multi[r2 + 2..r2 + 4].copy_from_slice(&(rmrr2_len as u16).to_le_bytes());
        multi[r2 + 8..r2 + 16].copy_from_slice(&0x7E20_0000u64.to_le_bytes());
        multi[r2 + 16..r2 + 24].copy_from_slice(&0x7E20_0FFFu64.to_le_bytes());
        multi[r2 + 24] = 2;
        multi[r2 + 25] = 8;
        multi[r2 + 30] = 0x1E;
        let sum: u8 = multi[..total].iter().fold(0u8, |a, &b| a.wrapping_add(b));
        multi[9] = 0u8.wrapping_sub(sum);
        let dmar_multi = parse_dmar(&multi[..total]).unwrap();
        assert_eq!(
            ctrl.ingest_dmar_rmrrs(&dmar_multi, 1),
            Err(IommuError::InvalidReservedWindow)
        );
        assert!(!ctrl.is_allocator_excluded(0x7E10_0000, 4096));
    }
}
