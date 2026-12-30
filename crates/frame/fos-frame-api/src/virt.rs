//! `FRM.12 G3` (`fos-2r6f2`: `fos-n6iz`, `fos-dzz6`, `fos-mh4p`, `fos-f5t6`, `fos-e4yk`, `fos-vuev`)
//! — Safe `#![no_std]` virtualization extensions (`Vcpu`, `GuestPageTable`) for AMD SVM,
//! Intel VMX, and Arm EL2/VHE (`OQ-11`), guarding `FOS-INV-01`, `FOS-INV-11`, and `FOS-INV-27`.
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies (Doctrine C1 & C2).

use crate::Provenance;
use crate::mmu::Granule;

/// Maximum virtual machines per controller instance.
pub const MAX_VMS: usize = 8;
/// Maximum vCPUs per controller instance.
pub const MAX_VCPUS: usize = 16;
/// Maximum stage-2 mappings tracked per controller instance.
pub const MAX_STAGE2_MAPPINGS: usize = 64;
/// Maximum VM interrupt bindings tracked per controller instance.
pub const MAX_VM_IRQ_BINDINGS: usize = 64;
/// Maximum allow-listed MSR/SysReg entries per VM policy.
pub const MAX_ALLOWED_MSRS: usize = 16;
/// Maximum allow-listed I/O port entries per VM policy.
pub const MAX_ALLOWED_PORTS: usize = 16;

/// Save-state bitmask flags required before admitting corresponding VM features (`fos-n6iz`).
pub const SAVE_BASE_GPRS: u32 = 1 << 0;
pub const SAVE_XSAVE_AVX: u32 = 1 << 1;
pub const SAVE_XSAVE_AVX512: u32 = 1 << 2;
pub const SAVE_DEBUG_REGS: u32 = 1 << 3;
pub const SAVE_LBR: u32 = 1 << 4;
pub const SAVE_CET_SSP: u32 = 1 << 5;
pub const SAVE_ARM_SVE: u32 = 1 << 6;
pub const SAVE_ARM_PAC: u32 = 1 << 7;
pub const SAVE_POSTED_IRQ: u32 = 1 << 8;

/// Arm `SPSR_EL2` mode bits (M[3:0]): EL0t (`0x0`), EL1t (`0x4`), EL1h (`0x5`) are valid guest modes;
/// EL2 (`0x8`/`0x9`) and EL3 (`0xC`/`0xD`) are forbidden for guest returns (`fos-mh4p`).
pub const ARM64_GUEST_SPSR_EL0T: u64 = 0x0;
pub const ARM64_GUEST_SPSR_EL1T: u64 = 0x4;
pub const ARM64_GUEST_SPSR_EL1H: u64 = 0x5;
pub const ARM64_HOST_SPSR_EL2H: u64 = 0x9;

/// Virtualization host architecture route (§12.1, §6.6, `OQ-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtArch {
    /// AMD SVM (primary G3 reference workstation route).
    AmdSvm,
    /// Intel VMX.
    IntelVmx,
    /// Arm EL2 with Virtualization Host Extensions (`OQ-11` default).
    ArmEl2Vhe,
    /// Arm EL1 kernel with minimal EL2 stub (`OQ-11` kept under test).
    ArmEl1El2Stub,
}

/// Optional VM capability requiring explicit host save-state support before admission (`fos-n6iz`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmFeature {
    NestedPaging,
    XsaveAvx,
    XsaveAvx512,
    DebugRegs,
    Lbr,
    CetShadowStack,
    ArmSve,
    ArmPac,
    PostedInterrupts,
}

impl VmFeature {
    pub const fn bit(self) -> u32 {
        match self {
            Self::NestedPaging => 1 << 0,
            Self::XsaveAvx => 1 << 1,
            Self::XsaveAvx512 => 1 << 2,
            Self::DebugRegs => 1 << 3,
            Self::Lbr => 1 << 4,
            Self::CetShadowStack => 1 << 5,
            Self::ArmSve => 1 << 6,
            Self::ArmPac => 1 << 7,
            Self::PostedInterrupts => 1 << 8,
        }
    }

    /// Host save-state components that MUST be wired before this VM feature can be admitted.
    pub const fn required_save_state(self) -> u32 {
        match self {
            Self::NestedPaging => SAVE_BASE_GPRS,
            Self::XsaveAvx => SAVE_BASE_GPRS | SAVE_XSAVE_AVX,
            Self::XsaveAvx512 => SAVE_BASE_GPRS | SAVE_XSAVE_AVX | SAVE_XSAVE_AVX512,
            Self::DebugRegs => SAVE_BASE_GPRS | SAVE_DEBUG_REGS,
            Self::Lbr => SAVE_BASE_GPRS | SAVE_LBR,
            Self::CetShadowStack => SAVE_BASE_GPRS | SAVE_CET_SSP,
            Self::ArmSve => SAVE_BASE_GPRS | SAVE_ARM_SVE,
            Self::ArmPac => SAVE_BASE_GPRS | SAVE_ARM_PAC,
            Self::PostedInterrupts => SAVE_BASE_GPRS | SAVE_POSTED_IRQ,
        }
    }

    /// True if this feature is architecturally valid on `arch`.
    pub const fn supported_on(self, arch: VirtArch) -> bool {
        matches!(
            (arch, self),
            (
                _,
                Self::NestedPaging | Self::DebugRegs | Self::PostedInterrupts
            ) | (
                VirtArch::AmdSvm | VirtArch::IntelVmx,
                Self::XsaveAvx | Self::XsaveAvx512 | Self::Lbr | Self::CetShadowStack,
            ) | (
                VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub,
                Self::ArmSve | Self::ArmPac
            )
        )
    }
}

/// Probed virtualization host hardware capabilities (`fos-n6iz`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VirtHostCaps {
    pub arch: VirtArch,
    pub provenance: Provenance,
    pub el2_accessible: bool,
    pub vhe_present: bool,
    pub supported_save_state: u32,
    pub max_asid_or_vmid: u16,
    pub max_cpus: u8,
}

impl VirtHostCaps {
    pub const fn new(
        arch: VirtArch,
        provenance: Provenance,
        el2_accessible: bool,
        vhe_present: bool,
        supported_save_state: u32,
        max_asid_or_vmid: u16,
        max_cpus: u8,
    ) -> Self {
        Self {
            arch,
            provenance,
            el2_accessible,
            vhe_present,
            supported_save_state,
            max_asid_or_vmid,
            max_cpus,
        }
    }

    pub const fn validate(&self) -> Result<(), VirtError> {
        if self.max_cpus == 0 || self.max_cpus > 64 || self.max_asid_or_vmid < 2 {
            return Err(VirtError::InvalidHostCaps);
        }
        if (self.supported_save_state & SAVE_BASE_GPRS) == 0 {
            return Err(VirtError::MissingRequiredSaveState);
        }
        match self.arch {
            VirtArch::ArmEl2Vhe => {
                if !self.el2_accessible {
                    return Err(VirtError::El2Unavailable);
                }
                if !self.vhe_present {
                    return Err(VirtError::VheUnavailable);
                }
            }
            VirtArch::ArmEl1El2Stub => {
                if !self.el2_accessible {
                    return Err(VirtError::El2Unavailable);
                }
            }
            VirtArch::AmdSvm | VirtArch::IntelVmx => {}
        }
        Ok(())
    }
}

/// Admitted VM capability mask coupled to verified host save-state support (`fos-n6iz`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmCapabilitySet {
    arch: VirtArch,
    admitted_mask: u32,
    bound_save_state: u32,
}

impl VmCapabilitySet {
    pub const fn new(arch: VirtArch, bound_save_state: u32) -> Self {
        Self {
            arch,
            admitted_mask: 0,
            bound_save_state,
        }
    }

    pub const fn admitted_mask(&self) -> u32 {
        self.admitted_mask
    }

    pub const fn bound_save_state(&self) -> u32 {
        self.bound_save_state
    }

    pub const fn contains(&self, feature: VmFeature) -> bool {
        (self.admitted_mask & feature.bit()) != 0
    }

    /// Offer a VM feature against `available_save_state`.
    /// Rejects features missing required save state while preserving the previous capability set unchanged.
    pub fn offer_feature(
        &mut self,
        feature: VmFeature,
        available_save_state: u32,
    ) -> Result<(), VirtError> {
        self.offer_feature_inner(feature, available_save_state, false)
    }

    fn offer_feature_inner(
        &mut self,
        feature: VmFeature,
        available_save_state: u32,
        ignore_save_state: bool,
    ) -> Result<(), VirtError> {
        if !feature.supported_on(self.arch) {
            return Err(VirtError::UnsupportedFeatureForArch);
        }
        let req = feature.required_save_state();
        if !ignore_save_state
            && ((available_save_state & req) != req || (self.bound_save_state & req) != req)
        {
            return Err(VirtError::MissingRequiredSaveState);
        }
        self.admitted_mask |= feature.bit();
        Ok(())
    }
}

/// Guest VM identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmId(pub u16);

/// Virtual CPU identifier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuId(pub u16);

/// Compile-time W^X stage-2 translation permissions (`FOS-INV-11`, `fos-f5t6`).
/// Writable-and-executable is inexpressible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage2Perm {
    None,
    Read,
    ReadWrite,
    ReadExec,
}

/// Validated second-stage memory type (§12.1 `vm_map_guest`, `fos-f5t6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage2MemType {
    /// Normal cacheable write-back RAM.
    NormalWb,
    /// Uncacheable / device-safe mapping (mandatory default for device BARs).
    DeviceUc,
    /// Write-combining permitted ONLY for authorized prefetchable apertures with compatible aliases.
    PrefetchableWc,
}

/// Architecture-specific stage-2 invalidation scope (§12.1, `fos-f5t6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage2InvalidationKind {
    /// Intel VMX scoped `INVEPT` + `INVVPID`.
    VmxInveptAndVpid,
    /// AMD SVM ASID invalidation via VMCB TLB control or safe ASID rollover.
    SvmAsidTlbControlOrRollover,
    /// AMD SVM `INVLPGA` alone — explicitly INSUFFICIENT for arbitrary nested translations (§12.1)!
    SvmInvlpgaOnly,
    /// Arm ordered `TLBI IPAS2E1IS` followed by `TLBI VMALLE1IS` with barriers in target VMID.
    ArmIpas2ThenVmalle1Is,
    /// Arm `TLBI IPAS2E1IS` alone without combined `VMALLE1IS` — INSUFFICIENT!
    ArmIpas2Only,
}

/// Unforgeable single-use retirement token for an unmapped stage-2 guest frame (`fos-f5t6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stage2RetirementToken {
    vm_id: VmId,
    gpa: u64,
    hpa: u64,
    len: u64,
    mapping_gen: u64,
}

impl Stage2RetirementToken {
    pub const fn vm_id(&self) -> VmId {
        self.vm_id
    }

    pub const fn hpa(&self) -> u64 {
        self.hpa
    }

    pub const fn mapping_gen(&self) -> u64 {
        self.mapping_gen
    }
}

/// Handle binding one virtual interrupt route to a `(vm_id, vcpu_id, vector, epoch)` (`fos-f5t6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VmIrqHandle {
    pub index: u16,
    pub vm_id: VmId,
    pub vcpu_id: VcpuId,
    pub vector: u8,
    pub epoch: u64,
}

/// Default-deny CPUID/MSR/SysReg/I/O-port policy for one VM (`fos-dzz6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CpuFeaturePolicy {
    /// Bitmask of exposed CPUID feature bits on leaf 1 (bits outside this mask return 0).
    pub cpuid_leaf1_exposed_mask: u64,
    allowed_msrs: [u32; MAX_ALLOWED_MSRS],
    allowed_msr_count: usize,
    allowed_ports: [u16; MAX_ALLOWED_PORTS],
    allowed_port_count: usize,
}

impl CpuFeaturePolicy {
    pub const fn default_deny(cpuid_leaf1_exposed_mask: u64) -> Self {
        Self {
            cpuid_leaf1_exposed_mask,
            allowed_msrs: [0; MAX_ALLOWED_MSRS],
            allowed_msr_count: 0,
            allowed_ports: [0; MAX_ALLOWED_PORTS],
            allowed_port_count: 0,
        }
    }

    pub fn allow_msr(&mut self, msr: u32) -> Result<(), VirtError> {
        if self.is_msr_allowed(msr) {
            return Ok(());
        }
        if self.allowed_msr_count >= MAX_ALLOWED_MSRS {
            return Err(VirtError::CapacityExceeded);
        }
        self.allowed_msrs[self.allowed_msr_count] = msr;
        self.allowed_msr_count += 1;
        Ok(())
    }

    pub fn allow_port(&mut self, port: u16) -> Result<(), VirtError> {
        if self.is_port_allowed(port) {
            return Ok(());
        }
        if self.allowed_port_count >= MAX_ALLOWED_PORTS {
            return Err(VirtError::CapacityExceeded);
        }
        self.allowed_ports[self.allowed_port_count] = port;
        self.allowed_port_count += 1;
        Ok(())
    }

    pub fn is_msr_allowed(&self, msr: u32) -> bool {
        self.allowed_msrs[..self.allowed_msr_count].contains(&msr)
    }

    pub fn is_port_allowed(&self, port: u16) -> bool {
        self.allowed_ports[..self.allowed_port_count].contains(&port)
    }
}

/// Guest feature/register probe evaluated against [`CpuFeaturePolicy`] (`fos-dzz6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestFeatureRequest {
    CpuidLeaf1Bit(u8),
    MsrRead(u32),
    MsrWrite { msr: u32, value: u64 },
    SysRegAccess(u32),
    IoPortIn(u16),
    IoPortOut { port: u16, value: u32 },
}

/// Defined architectural response returned to a guest on feature/register requests (`fos-dzz6`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GuestResponse {
    Allowed,
    CpuidExposed,
    CpuidZeroed,
    InjectGeneralProtectionFault,
    InjectUndefinedInstruction,
}

/// Arm EL2 guest architectural context (`fos-mh4p`, `OQ-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct El2GuestContext {
    pub elr_el2: u64,
    pub spsr_el2: u64,
    pub sp_el1: u64,
    pub sctlr_el1: u64,
    pub tpidr_el1: u64,
    pub gprs: [u64; 8],
}

impl El2GuestContext {
    pub const fn empty() -> Self {
        Self {
            elr_el2: 0,
            spsr_el2: ARM64_GUEST_SPSR_EL1H,
            sp_el1: 0,
            sctlr_el1: 0,
            tpidr_el1: 0,
            gprs: [0; 8],
        }
    }

    /// True if `spsr_el2` targets a valid AArch64 guest privilege level (`M[4:0]` = EL0t/EL1t/EL1h only;
    /// rejects AArch32 `M[4]=1`, EL2/EL3 host modes, `IL` bit 20, and reserved upper 32 bits).
    pub const fn is_valid_guest_spsr(&self) -> bool {
        (self.spsr_el2 >> 32) == 0
            && (self.spsr_el2 & (1 << 20)) == 0
            && matches!(
                self.spsr_el2 & 0x1F,
                ARM64_GUEST_SPSR_EL0T | ARM64_GUEST_SPSR_EL1T | ARM64_GUEST_SPSR_EL1H
            )
    }
}

/// Structured EL2 exit reason observed on a guest exception (`fos-mh4p`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum El2ExitReason {
    GuestSynchronousException { ec: u8, iss: u32, next_pc: u64 },
    Stage2DataAbort { ipa: u64 },
    HvcCall(u16),
    VirtualIrq,
    WfiTrap,
}

/// Preemption / migration register snapshot for VMX and SVM vCPUs (`fos-e4yk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuSnapshot {
    pub rip: u64,
    pub rsp: u64,
    pub rflags: u64,
    pub cr0: u64,
    pub cr3: u64,
    pub cr4: u64,
    pub efer: u64,
    pub fs_base: u64,
    pub gs_base: u64,
    pub gprs: [u64; 8],
}

impl VcpuSnapshot {
    pub const fn empty() -> Self {
        Self {
            rip: 0,
            rsp: 0,
            rflags: 0x2,
            cr0: 0x8005_0033,
            cr3: 0,
            cr4: 0x20,
            efer: 0x500,
            fs_base: 0,
            gs_base: 0,
            gprs: [0; 8],
        }
    }
}

/// Handshake evidence supplied when migrating a stopped vCPU to a new core (`fos-e4yk`, §12.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MigrationHandshake {
    pub target_cpu: u8,
    pub migration_ipi_acked: bool,
    /// Intel VMX: `VMCLEAR` executed and acknowledged on source CPU before target `VMPTRLD`.
    pub vmx_vmclear_acked_on_source: bool,
    /// AMD SVM: `CLGI`/`STGI` GIF discipline observed across transition.
    pub svm_gif_disciplined: bool,
    /// AMD SVM: `VMSAVE` on source and `VMLOAD` on target completed for auxiliary state.
    pub svm_vmsave_vmload_done: bool,
    /// §22.11 mitigations applied on entry/exit.
    pub rsb_stuffed: bool,
    pub verw_cleared: bool,
}

/// Snapshot of a vCPU's runtime and migration metadata (`fos-e4yk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VcpuStatus {
    pub id: VcpuId,
    pub vm_id: VmId,
    pub loaded_cpu: u8,
    pub running: bool,
    pub pending_irq: Option<u8>,
    pub vmcs_launched: bool,
    pub vmx_vmclear_clean: bool,
    pub svm_asid: u16,
    pub svm_vmcb_clean_bits: u32,
    pub host_state_cpu: u8,
    pub migrations: u32,
    pub epoch: u64,
}

/// Seeded negative-control defects for `FRM.12` unit verification (`fos-n6iz`..`fos-e4yk`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeededVirtDefect {
    None,
    /// `fos-n6iz`: admit a VM feature even without its required host save state.
    AdmitFeatureWithoutSaveState,
    /// `fos-dzz6`: allow a disallowed MSR write and mutate host state digest.
    AllowDisallowedMsr,
    /// `fos-mh4p`: import prior vCPU's `elr_el2`/`spsr_el2` on EL2 exception return.
    LeakPriorVcpuContextOnEl2Return,
    /// `fos-f5t6`: allow stage-2 frame reuse while caching CPUs still owe invalidation.
    AllowEarlyStage2Reuse,
    /// `fos-e4yk`: migrate a VMX vCPU without source-CPU `VMCLEAR`.
    SkipVmclearOnVmxMigration,
}

/// Typed fail-closed errors returned by [`VirtController`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VirtError {
    InvalidHostCaps,
    El2Unavailable,
    VheUnavailable,
    UnsupportedFeatureForArch,
    MissingRequiredSaveState,
    CapacityExceeded,
    VmNotFound,
    VcpuNotFound,
    VcpuStillRunning,
    PendingInjectionUndrained,
    TargetCpuOffline,
    UnansweredMigrationIpi,
    MissingVmclearOnSourceCpu,
    MissingSpeculativeMitigations,
    InvalidSvmWorldSwitch,
    IllegalGuestReturnState,
    WrongVirtArch,
    InvalidAddressRange,
    IncompatibleMemoryType,
    ExecutableRequiresWriterExclusion,
    OverlappingGpa,
    MappingNotFound,
    StaleRetirementToken,
    InsufficientInvalidationScope,
    PendingStage2Invalidation,
    PendingInterruptRetirement,
    InvalidIrqIndex,
    IrqSlotBusy,
    StaleInterruptBinding,
}

#[derive(Clone, Copy)]
struct VmSlot {
    id: VmId,
    caps: VmCapabilitySet,
    policy: CpuFeaturePolicy,
    vmid_or_asid_base: u16,
}

#[derive(Clone, Copy)]
struct VcpuSlot {
    id: VcpuId,
    vm_id: VmId,
    loaded_cpu: u8,
    host_state_cpu: u8,
    running: bool,
    pending_irq: Option<u8>,
    vmcs_launched: bool,
    vmx_vmclear_clean: bool,
    migrated_without_vmclear: bool,
    svm_asid: u16,
    svm_vmcb_clean_bits: u32,
    migrations: u32,
    epoch: u64,
    x86_ctx: VcpuSnapshot,
    el2_ctx: El2GuestContext,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage2State {
    Active,
    PendingInvalidation { caching_cpus_mask: u64 },
    Retired,
}

#[derive(Clone, Copy)]
struct Stage2Slot {
    vm_id: VmId,
    mapping_gen: u64,
    gpa: u64,
    hpa: u64,
    len: u64,
    perm: Stage2Perm,
    mem_type: Stage2MemType,
    writers_excluded: bool,
    caching_cpus_mask: u64,
    state: Stage2State,
}

#[derive(Clone, Copy)]
struct VmIrqSlot {
    active: bool,
    vm_id: VmId,
    vcpu_id: VcpuId,
    vector: u8,
    bound_hpa: Option<u64>,
    epoch: u64,
}

impl VmIrqSlot {
    const EMPTY: Self = Self {
        active: false,
        vm_id: VmId(0),
        vcpu_id: VcpuId(0),
        vector: 0,
        bound_hpa: None,
        epoch: 0,
    };
}

/// Safe `#![no_std]` virtualization extensions controller (`FRM.12`, `fos-2r6f2`).
pub struct VirtController {
    host: VirtHostCaps,
    defect: SeededVirtDefect,
    offline_cpu_mask: u64,
    host_state_digest: u64,
    last_el2_vcpu_ctx: Option<(VcpuId, El2GuestContext)>,
    next_vm_id: u16,
    next_vcpu_id: u16,
    next_mapping_gen: u64,
    cpu_asid_seq: [u16; 64],
    vms: [Option<VmSlot>; MAX_VMS],
    vm_count: usize,
    vcpus: [Option<VcpuSlot>; MAX_VCPUS],
    vcpu_count: usize,
    mappings: [Option<Stage2Slot>; MAX_STAGE2_MAPPINGS],
    mapping_count: usize,
    irqs: [VmIrqSlot; MAX_VM_IRQ_BINDINGS],
}

impl VirtController {
    pub fn new(host: VirtHostCaps) -> Result<Self, VirtError> {
        Self::with_seeded_defect(host, SeededVirtDefect::None)
    }

    pub fn with_seeded_defect(
        host: VirtHostCaps,
        defect: SeededVirtDefect,
    ) -> Result<Self, VirtError> {
        host.validate()?;
        Ok(Self {
            host,
            defect,
            offline_cpu_mask: 0,
            host_state_digest: 0xF050_1200_CAFE_BABEu64,
            last_el2_vcpu_ctx: None,
            next_vm_id: 1,
            next_vcpu_id: 1,
            next_mapping_gen: 1,
            cpu_asid_seq: [0; 64],
            vms: [None; MAX_VMS],
            vm_count: 0,
            vcpus: [None; MAX_VCPUS],
            vcpu_count: 0,
            mappings: [None; MAX_STAGE2_MAPPINGS],
            mapping_count: 0,
            irqs: [VmIrqSlot::EMPTY; MAX_VM_IRQ_BINDINGS],
        })
    }

    pub const fn host_caps(&self) -> VirtHostCaps {
        self.host
    }

    pub const fn host_state_digest(&self) -> u64 {
        self.host_state_digest
    }

    pub fn set_cpu_offline(&mut self, cpu: u8, offline: bool) -> Result<(), VirtError> {
        if cpu >= self.host.max_cpus {
            return Err(VirtError::TargetCpuOffline);
        }
        if offline
            && self.vcpus[..self.vcpu_count]
                .iter()
                .flatten()
                .any(|v| v.running && v.loaded_cpu == cpu)
        {
            return Err(VirtError::VcpuStillRunning);
        }
        let bit = 1u64 << cpu;
        if offline {
            self.offline_cpu_mask |= bit;
        } else {
            self.offline_cpu_mask &= !bit;
        }
        Ok(())
    }

    /// Create a VM with validated capability set and default-deny CPU/MSR policy (`fos-n6iz`).
    pub fn create_vm(
        &mut self,
        caps: VmCapabilitySet,
        policy: CpuFeaturePolicy,
    ) -> Result<VmId, VirtError> {
        if caps.arch != self.host.arch {
            return Err(VirtError::WrongVirtArch);
        }
        if self.defect != SeededVirtDefect::AdmitFeatureWithoutSaveState {
            if (caps.bound_save_state & self.host.supported_save_state) != caps.bound_save_state {
                return Err(VirtError::MissingRequiredSaveState);
            }
            for feat in [
                VmFeature::NestedPaging,
                VmFeature::XsaveAvx,
                VmFeature::XsaveAvx512,
                VmFeature::DebugRegs,
                VmFeature::Lbr,
                VmFeature::CetShadowStack,
                VmFeature::ArmSve,
                VmFeature::ArmPac,
                VmFeature::PostedInterrupts,
            ] {
                if caps.contains(feat) {
                    if !feat.supported_on(self.host.arch) {
                        return Err(VirtError::UnsupportedFeatureForArch);
                    }
                    let req = feat.required_save_state();
                    if (self.host.supported_save_state & req) != req
                        || (caps.bound_save_state & req) != req
                    {
                        return Err(VirtError::MissingRequiredSaveState);
                    }
                }
            }
        }
        if self.vm_count >= MAX_VMS || self.next_vm_id >= self.host.max_asid_or_vmid {
            return Err(VirtError::CapacityExceeded);
        }
        let id = VmId(self.next_vm_id);
        self.next_vm_id = self.next_vm_id.saturating_add(1);
        let vmid_or_asid_base = id.0;
        let idx = self.vm_count;
        self.vms[idx] = Some(VmSlot {
            id,
            caps,
            policy,
            vmid_or_asid_base,
        });
        self.vm_count += 1;
        Ok(id)
    }

    /// Offer an additional VM feature on an existing VM, rejecting missing host save state
    /// while preserving the prior capability set unchanged (`fos-n6iz`).
    pub fn offer_vm_feature(
        &mut self,
        vm_id: VmId,
        feature: VmFeature,
        available_save_state: u32,
    ) -> Result<(), VirtError> {
        let ignore = self.defect == SeededVirtDefect::AdmitFeatureWithoutSaveState;
        let effective_save_state = available_save_state & self.host.supported_save_state;
        let vm = self.find_vm_mut(vm_id).ok_or(VirtError::VmNotFound)?;
        vm.caps
            .offer_feature_inner(feature, effective_save_state, ignore)
    }

    pub fn vm_capabilities(&self, vm_id: VmId) -> Option<VmCapabilitySet> {
        self.find_vm(vm_id).map(|v| v.caps)
    }

    /// Allocate an AMD SVM ASID on `cpu` that does not collide with any other vCPU loaded
    /// on `cpu` (`1..self.host.max_asid_or_vmid`), preferring a value distinct from `avoid_asid`.
    fn allocate_svm_asid_on_cpu(
        &mut self,
        cpu: u8,
        exclude_vcpu: Option<VcpuId>,
        avoid_asid: Option<u16>,
    ) -> Result<u16, VirtError> {
        let max_asid = self.host.max_asid_or_vmid;
        if max_asid <= 1 {
            return Err(VirtError::CapacityExceeded);
        }
        let usable = usize::from(max_asid - 1);
        let cur_seq = self.cpu_asid_seq[usize::from(cpu)];
        let is_free = |cand: u16| -> bool {
            !self.vcpus[..self.vcpu_count]
                .iter()
                .flatten()
                .any(|v| v.loaded_cpu == cpu && Some(v.id) != exclude_vcpu && v.svm_asid == cand)
        };
        let mut fallback: Option<u16> = None;
        let mut cand = cur_seq;
        for _ in 0..usable {
            cand = if cand + 1 >= max_asid { 1 } else { cand + 1 };
            if is_free(cand) {
                if Some(cand) != avoid_asid {
                    self.cpu_asid_seq[usize::from(cpu)] = cand;
                    return Ok(cand);
                }
                fallback.get_or_insert(cand);
            }
        }
        if let Some(chosen) = fallback {
            self.cpu_asid_seq[usize::from(cpu)] = chosen;
            Ok(chosen)
        } else {
            Err(VirtError::CapacityExceeded)
        }
    }

    /// Create a vCPU bound to `vm_id` and initially loaded on an online `initial_cpu`.
    pub fn create_vcpu(&mut self, vm_id: VmId, initial_cpu: u8) -> Result<VcpuId, VirtError> {
        let vmid_base = self
            .find_vm(vm_id)
            .ok_or(VirtError::VmNotFound)?
            .vmid_or_asid_base;
        if initial_cpu >= self.host.max_cpus || (self.offline_cpu_mask & (1u64 << initial_cpu)) != 0
        {
            return Err(VirtError::TargetCpuOffline);
        }
        if self.vcpu_count >= MAX_VCPUS {
            return Err(VirtError::CapacityExceeded);
        }
        let initial_asid = if self.host.arch == VirtArch::AmdSvm {
            self.allocate_svm_asid_on_cpu(initial_cpu, None, None)?
        } else {
            vmid_base
        };
        let id = VcpuId(self.next_vcpu_id);
        self.next_vcpu_id = self.next_vcpu_id.saturating_add(1);
        let idx = self.vcpu_count;
        self.vcpus[idx] = Some(VcpuSlot {
            id,
            vm_id,
            loaded_cpu: initial_cpu,
            host_state_cpu: initial_cpu,
            running: false,
            pending_irq: None,
            vmcs_launched: false,
            vmx_vmclear_clean: true,
            migrated_without_vmclear: false,
            svm_asid: initial_asid,
            svm_vmcb_clean_bits: 0,
            migrations: 0,
            epoch: 1,
            x86_ctx: VcpuSnapshot::empty(),
            el2_ctx: El2GuestContext::empty(),
        });
        self.vcpu_count += 1;
        Ok(id)
    }

    pub fn vcpu_status(&self, vcpu_id: VcpuId) -> Option<VcpuStatus> {
        let v = self.find_vcpu(vcpu_id)?;
        Some(VcpuStatus {
            id: v.id,
            vm_id: v.vm_id,
            loaded_cpu: v.loaded_cpu,
            running: v.running,
            pending_irq: v.pending_irq,
            vmcs_launched: v.vmcs_launched,
            vmx_vmclear_clean: v.vmx_vmclear_clean,
            svm_asid: v.svm_asid,
            svm_vmcb_clean_bits: v.svm_vmcb_clean_bits,
            host_state_cpu: v.host_state_cpu,
            migrations: v.migrations,
            epoch: v.epoch,
        })
    }

    /// Evaluate a guest CPUID, MSR, SysReg, or I/O-port request under the VM's default-deny policy (`fos-dzz6`).
    pub fn handle_guest_feature_request(
        &mut self,
        vcpu_id: VcpuId,
        req: GuestFeatureRequest,
    ) -> Result<GuestResponse, VirtError> {
        let vm_id = self
            .find_vcpu(vcpu_id)
            .ok_or(VirtError::VcpuNotFound)?
            .vm_id;
        let policy = self.find_vm(vm_id).ok_or(VirtError::VmNotFound)?.policy;
        let is_arm = matches!(
            self.host.arch,
            VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub
        );
        match req {
            GuestFeatureRequest::CpuidLeaf1Bit(bit) => {
                if bit < 64 && (policy.cpuid_leaf1_exposed_mask & (1u64 << bit)) != 0 {
                    Ok(GuestResponse::CpuidExposed)
                } else {
                    Ok(GuestResponse::CpuidZeroed)
                }
            }
            GuestFeatureRequest::MsrRead(msr) => {
                if policy.is_msr_allowed(msr) {
                    Ok(GuestResponse::Allowed)
                } else {
                    Ok(GuestResponse::InjectGeneralProtectionFault)
                }
            }
            GuestFeatureRequest::MsrWrite { msr, value } => {
                if policy.is_msr_allowed(msr) {
                    Ok(GuestResponse::Allowed)
                } else if self.defect == SeededVirtDefect::AllowDisallowedMsr {
                    self.host_state_digest ^= value ^ u64::from(msr);
                    Ok(GuestResponse::Allowed)
                } else {
                    Ok(GuestResponse::InjectGeneralProtectionFault)
                }
            }
            GuestFeatureRequest::SysRegAccess(reg) => {
                if policy.is_msr_allowed(reg) {
                    Ok(GuestResponse::Allowed)
                } else if is_arm {
                    Ok(GuestResponse::InjectUndefinedInstruction)
                } else {
                    Ok(GuestResponse::InjectGeneralProtectionFault)
                }
            }
            GuestFeatureRequest::IoPortIn(port) | GuestFeatureRequest::IoPortOut { port, .. } => {
                if policy.is_port_allowed(port) {
                    Ok(GuestResponse::Allowed)
                } else {
                    Ok(GuestResponse::InjectGeneralProtectionFault)
                }
            }
        }
    }

    /// Install an Arm EL2 guest context for `vcpu_id`, rejecting illegal host-level SPSR (`fos-mh4p`).
    pub fn set_el2_context(
        &mut self,
        vcpu_id: VcpuId,
        ctx: El2GuestContext,
    ) -> Result<(), VirtError> {
        if !matches!(
            self.host.arch,
            VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub
        ) {
            return Err(VirtError::WrongVirtArch);
        }
        if !ctx.is_valid_guest_spsr() {
            return Err(VirtError::IllegalGuestReturnState);
        }
        let v = self.find_vcpu_mut(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
        if v.running {
            return Err(VirtError::VcpuStillRunning);
        }
        v.el2_ctx = ctx;
        Ok(())
    }

    pub fn el2_context(&self, vcpu_id: VcpuId) -> Option<El2GuestContext> {
        self.find_vcpu(vcpu_id).map(|v| v.el2_ctx)
    }

    /// Execute one Arm EL2 guest entry and exception exit, restoring exact per-vCPU PC/status
    /// without importing any prior vCPU context (`fos-mh4p`, `OQ-11`).
    pub fn el2_enter_and_exit(
        &mut self,
        vcpu_id: VcpuId,
        exit: El2ExitReason,
    ) -> Result<El2GuestContext, VirtError> {
        if !matches!(
            self.host.arch,
            VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub
        ) {
            return Err(VirtError::WrongVirtArch);
        }
        if !self.host.el2_accessible {
            return Err(VirtError::El2Unavailable);
        }
        let defect = self.defect;
        let prior_other = self
            .last_el2_vcpu_ctx
            .filter(|(prev_id, _)| *prev_id != vcpu_id)
            .map(|(_, ctx)| ctx);

        let offline_cpu_mask = self.offline_cpu_mask;
        let v = self.find_vcpu_mut(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
        if v.running {
            return Err(VirtError::VcpuStillRunning);
        }
        if (offline_cpu_mask & (1u64 << v.loaded_cpu)) != 0 {
            return Err(VirtError::TargetCpuOffline);
        }
        if !v.el2_ctx.is_valid_guest_spsr() {
            return Err(VirtError::IllegalGuestReturnState);
        }
        v.running = true;

        // Apply architectural guest exception exit update strictly to THIS vCPU's context.
        let mut restored = v.el2_ctx;
        if let El2ExitReason::GuestSynchronousException { next_pc, .. } = exit {
            restored.elr_el2 = next_pc;
        }
        if defect == SeededVirtDefect::LeakPriorVcpuContextOnEl2Return
            && let Some(leaked) = prior_other
        {
            restored.elr_el2 = leaked.elr_el2;
            restored.spsr_el2 = leaked.spsr_el2;
            restored.tpidr_el1 = leaked.tpidr_el1;
        }
        v.el2_ctx = restored;
        v.running = false;
        self.last_el2_vcpu_ctx = Some((vcpu_id, restored));
        Ok(restored)
    }

    /// Map a guest-physical range into the VM's second-stage page table (`fos-f5t6`, §12.1 `vm_map_guest`).
    #[allow(clippy::too_many_arguments)]
    pub fn vm_map_guest(
        &mut self,
        vm_id: VmId,
        gpa: u64,
        hpa: u64,
        len: u64,
        perm: Stage2Perm,
        mem_type: Stage2MemType,
        granule: Granule,
        writers_excluded: bool,
        authorized_prefetchable_aperture: bool,
        alias_compatible: bool,
    ) -> Result<u64, VirtError> {
        if self.find_vm(vm_id).is_none() {
            return Err(VirtError::VmNotFound);
        }
        if perm == Stage2Perm::None {
            return Err(VirtError::InvalidAddressRange);
        }
        let page = granule.page_bytes();
        if len == 0
            || !gpa.is_multiple_of(page)
            || !hpa.is_multiple_of(page)
            || !len.is_multiple_of(page)
            || gpa.checked_add(len).is_none()
            || hpa.checked_add(len).is_none()
        {
            return Err(VirtError::InvalidAddressRange);
        }
        // §12.1: WC is permitted ONLY for an authorized prefetchable aperture with compatible aliases.
        if mem_type == Stage2MemType::PrefetchableWc
            && (!authorized_prefetchable_aperture || !alias_compatible)
        {
            return Err(VirtError::IncompatibleMemoryType);
        }
        // §12.1 / FOS-INV-11: Direct execution requires writer exclusion and cannot run on DeviceUc/WC.
        if perm == Stage2Perm::ReadExec {
            if !writers_excluded {
                return Err(VirtError::ExecutableRequiresWriterExclusion);
            }
            if mem_type != Stage2MemType::NormalWb {
                return Err(VirtError::IncompatibleMemoryType);
            }
        }
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.state == Stage2State::Retired {
                continue;
            }
            if m.vm_id == vm_id && gpa < m.gpa + m.len && m.gpa < gpa + len {
                return Err(VirtError::OverlappingGpa);
            }
            if hpa < m.hpa + m.len && m.hpa < hpa + len {
                if matches!(m.state, Stage2State::PendingInvalidation { .. }) {
                    return Err(VirtError::PendingStage2Invalidation);
                }
                if m.mem_type != mem_type {
                    return Err(VirtError::IncompatibleMemoryType);
                }
                let wx_alias = (perm == Stage2Perm::ReadExec && m.perm == Stage2Perm::ReadWrite)
                    || (perm == Stage2Perm::ReadWrite && m.perm == Stage2Perm::ReadExec);
                if wx_alias {
                    return Err(VirtError::ExecutableRequiresWriterExclusion);
                }
                if m.vm_id != vm_id
                    && (perm == Stage2Perm::ReadWrite || m.perm == Stage2Perm::ReadWrite)
                {
                    return Err(VirtError::IncompatibleMemoryType);
                }
            }
        }

        let slot_idx = if let Some(idx) = self.mappings[..self.mapping_count]
            .iter()
            .position(|m| matches!(m, Some(s) if s.state == Stage2State::Retired))
        {
            idx
        } else if self.mapping_count < MAX_STAGE2_MAPPINGS {
            let idx = self.mapping_count;
            self.mapping_count += 1;
            idx
        } else {
            return Err(VirtError::CapacityExceeded);
        };

        let mapping_gen = self.next_mapping_gen;
        self.next_mapping_gen = self.next_mapping_gen.saturating_add(1);
        self.mappings[slot_idx] = Some(Stage2Slot {
            vm_id,
            mapping_gen,
            gpa,
            hpa,
            len,
            perm,
            mem_type,
            writers_excluded,
            caching_cpus_mask: 0,
            state: Stage2State::Active,
        });
        Ok(mapping_gen)
    }

    /// Record that `cpu` has cached the active stage-2 translation for `(vm_id, gpa)` (`fos-f5t6`).
    pub fn record_stage2_tlb_fill(
        &mut self,
        vm_id: VmId,
        gpa: u64,
        cpu: u8,
    ) -> Result<(), VirtError> {
        if cpu >= self.host.max_cpus {
            return Err(VirtError::TargetCpuOffline);
        }
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.vm_id == vm_id
                && m.state == Stage2State::Active
                && gpa >= m.gpa
                && gpa < m.gpa + m.len
            {
                m.caching_cpus_mask |= 1u64 << cpu;
                return Ok(());
            }
        }
        Err(VirtError::MappingNotFound)
    }

    /// Bind an interrupt vector to `(vm_id, vcpu_id)` with optional pinned HPA dependency (`fos-f5t6`).
    pub fn vm_bind_irq(
        &mut self,
        index: usize,
        vm_id: VmId,
        vcpu_id: VcpuId,
        vector: u8,
        bound_hpa: Option<u64>,
    ) -> Result<VmIrqHandle, VirtError> {
        if index >= MAX_VM_IRQ_BINDINGS {
            return Err(VirtError::InvalidIrqIndex);
        }
        let v = self.find_vcpu(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
        if v.vm_id != vm_id {
            return Err(VirtError::VmNotFound);
        }
        if self.irqs[index].active {
            return Err(VirtError::IrqSlotBusy);
        }
        let next_epoch = self.irqs[index].epoch.saturating_add(1);
        self.irqs[index] = VmIrqSlot {
            active: true,
            vm_id,
            vcpu_id,
            vector,
            bound_hpa,
            epoch: next_epoch,
        };
        Ok(VmIrqHandle {
            index: index as u16,
            vm_id,
            vcpu_id,
            vector,
            epoch: next_epoch,
        })
    }

    /// Retire an interrupt binding so stale posts are blocked and dependent frames can retire (`fos-f5t6`).
    pub fn retire_vm_irq(&mut self, handle: VmIrqHandle) -> Result<(), VirtError> {
        let idx = usize::from(handle.index);
        if idx >= MAX_VM_IRQ_BINDINGS {
            return Err(VirtError::InvalidIrqIndex);
        }
        let slot = &mut self.irqs[idx];
        if !slot.active || slot.epoch != handle.epoch || slot.vm_id != handle.vm_id {
            return Err(VirtError::StaleInterruptBinding);
        }
        slot.active = false;
        slot.epoch = slot.epoch.saturating_add(1);
        Ok(())
    }

    /// Post a virtual interrupt against an active binding, rejecting stale handles (`fos-f5t6`).
    pub fn post_vm_irq(&self, handle: VmIrqHandle) -> Result<(), VirtError> {
        let idx = usize::from(handle.index);
        if idx >= MAX_VM_IRQ_BINDINGS {
            return Err(VirtError::InvalidIrqIndex);
        }
        let slot = self.irqs[idx];
        if !slot.active
            || slot.epoch != handle.epoch
            || slot.vm_id != handle.vm_id
            || slot.vcpu_id != handle.vcpu_id
            || slot.vector != handle.vector
        {
            return Err(VirtError::StaleInterruptBinding);
        }
        Ok(())
    }

    /// Break an active stage-2 mapping and issue a retirement token capturing all caching CPUs (`fos-f5t6`).
    pub fn begin_unmap_stage2(
        &mut self,
        vm_id: VmId,
        gpa: u64,
    ) -> Result<Stage2RetirementToken, VirtError> {
        for m in self.mappings[..self.mapping_count].iter_mut().flatten() {
            if m.vm_id == vm_id && m.gpa == gpa && m.state == Stage2State::Active {
                let mask = m.caching_cpus_mask;
                m.state = Stage2State::PendingInvalidation {
                    caching_cpus_mask: mask,
                };
                return Ok(Stage2RetirementToken {
                    vm_id: m.vm_id,
                    gpa: m.gpa,
                    hpa: m.hpa,
                    len: m.len,
                    mapping_gen: m.mapping_gen,
                });
            }
        }
        Err(VirtError::MappingNotFound)
    }

    /// Acknowledge architecture-qualified stage-2 TLB invalidation on `cpu` (`fos-f5t6`).
    pub fn complete_stage2_invalidation(
        &mut self,
        token: &Stage2RetirementToken,
        cpu: u8,
        kind: Stage2InvalidationKind,
    ) -> Result<(), VirtError> {
        if cpu >= self.host.max_cpus {
            return Err(VirtError::TargetCpuOffline);
        }
        let valid_kind = matches!(
            (self.host.arch, kind),
            (VirtArch::IntelVmx, Stage2InvalidationKind::VmxInveptAndVpid)
                | (
                    VirtArch::AmdSvm,
                    Stage2InvalidationKind::SvmAsidTlbControlOrRollover
                )
                | (
                    VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub,
                    Stage2InvalidationKind::ArmIpas2ThenVmalle1Is,
                )
        );
        if !valid_kind {
            return Err(VirtError::InsufficientInvalidationScope);
        }
        let m = self.find_pending_stage2_mut(token)?;
        if let Stage2State::PendingInvalidation { caching_cpus_mask } = &mut m.state {
            *caching_cpus_mask &= !(1u64 << cpu);
            m.caching_cpus_mask = *caching_cpus_mask;
            return Ok(());
        }
        Err(VirtError::StaleRetirementToken)
    }

    /// Release a guest frame only after EVERY caching CPU has completed qualified stage-2
    /// invalidation AND every interrupt binding referencing that HPA has retired (`fos-f5t6`).
    pub fn retire_stage2_frame(&mut self, token: Stage2RetirementToken) -> Result<u64, VirtError> {
        let has_live_irq = self.irqs.iter().any(|irq| {
            irq.active
                && irq.vm_id == token.vm_id
                && irq
                    .bound_hpa
                    .is_some_and(|h| h >= token.hpa && h < token.hpa + token.len)
        });
        if has_live_irq {
            return Err(VirtError::PendingInterruptRetirement);
        }
        let defect = self.defect;
        let m = self.find_pending_stage2_mut(&token)?;
        let Stage2State::PendingInvalidation { caching_cpus_mask } = m.state else {
            return Err(VirtError::StaleRetirementToken);
        };
        if defect != SeededVirtDefect::AllowEarlyStage2Reuse && caching_cpus_mask != 0 {
            return Err(VirtError::PendingStage2Invalidation);
        }
        let hpa = m.hpa;
        m.state = Stage2State::Retired;
        Ok(hpa)
    }

    /// Save a preemption snapshot into an x86_64 (`AmdSvm`/`IntelVmx`) vCPU (`fos-e4yk`).
    pub fn save_vcpu_snapshot(
        &mut self,
        vcpu_id: VcpuId,
        snapshot: VcpuSnapshot,
        running: bool,
        pending_irq: Option<u8>,
    ) -> Result<(), VirtError> {
        let arch = self.host.arch;
        if !matches!(arch, VirtArch::AmdSvm | VirtArch::IntelVmx) {
            return Err(VirtError::WrongVirtArch);
        }
        let v = self.find_vcpu_mut(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
        v.x86_ctx = snapshot;
        v.running = running;
        v.pending_irq = pending_irq;
        if arch == VirtArch::IntelVmx {
            v.vmcs_launched = true;
            v.vmx_vmclear_clean = false;
        } else {
            v.svm_vmcb_clean_bits = 0xFFFF;
        }
        Ok(())
    }

    pub fn read_vcpu_snapshot(&self, vcpu_id: VcpuId) -> Option<VcpuSnapshot> {
        self.find_vcpu(vcpu_id).map(|v| v.x86_ctx)
    }

    /// Migrate a stopped VMX or SVM vCPU onto `handshake.target_cpu` (`fos-e4yk`, §12.1).
    pub fn migrate_vcpu(
        &mut self,
        vcpu_id: VcpuId,
        handshake: MigrationHandshake,
    ) -> Result<VcpuSnapshot, VirtError> {
        let arch = self.host.arch;
        if !matches!(arch, VirtArch::AmdSvm | VirtArch::IntelVmx) {
            return Err(VirtError::WrongVirtArch);
        }
        if handshake.target_cpu >= self.host.max_cpus
            || (self.offline_cpu_mask & (1u64 << handshake.target_cpu)) != 0
        {
            return Err(VirtError::TargetCpuOffline);
        }
        if !handshake.migration_ipi_acked {
            return Err(VirtError::UnansweredMigrationIpi);
        }
        if !handshake.rsb_stuffed || !handshake.verw_cleared {
            return Err(VirtError::MissingSpeculativeMitigations);
        }
        let defect = self.defect;

        // Validate every precondition on the vCPU and architecture handshake BEFORE mutating
        // `cpu_asid_seq` or any vCPU field so failed migrations are side-effect free.
        let prev_svm_asid = {
            let v = self.find_vcpu(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
            if v.running {
                return Err(VirtError::VcpuStillRunning);
            }
            if v.pending_irq.is_some() {
                return Err(VirtError::PendingInjectionUndrained);
            }
            match arch {
                VirtArch::IntelVmx => {
                    if !handshake.vmx_vmclear_acked_on_source
                        && defect != SeededVirtDefect::SkipVmclearOnVmxMigration
                    {
                        return Err(VirtError::MissingVmclearOnSourceCpu);
                    }
                }
                VirtArch::AmdSvm => {
                    if !handshake.svm_gif_disciplined || !handshake.svm_vmsave_vmload_done {
                        return Err(VirtError::InvalidSvmWorldSwitch);
                    }
                }
                VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub => {
                    return Err(VirtError::WrongVirtArch);
                }
            }
            v.svm_asid
        };

        // Allocate fresh non-colliding local SVM ASID on target CPU after validation succeeds.
        let fresh_svm_asid = if arch == VirtArch::AmdSvm {
            self.allocate_svm_asid_on_cpu(handshake.target_cpu, Some(vcpu_id), Some(prev_svm_asid))?
        } else {
            0
        };

        let v = self.find_vcpu_mut(vcpu_id).ok_or(VirtError::VcpuNotFound)?;
        match arch {
            VirtArch::IntelVmx => {
                v.vmcs_launched = false;
                v.vmx_vmclear_clean = handshake.vmx_vmclear_acked_on_source;
                if !handshake.vmx_vmclear_acked_on_source {
                    v.migrated_without_vmclear = true;
                }
            }
            VirtArch::AmdSvm => {
                v.svm_asid = fresh_svm_asid;
                v.svm_vmcb_clean_bits = 0; // conservative clean bits after migration (§12.1)
            }
            VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub => {
                return Err(VirtError::WrongVirtArch);
            }
        }

        v.loaded_cpu = handshake.target_cpu;
        v.host_state_cpu = handshake.target_cpu;
        v.migrations = v.migrations.saturating_add(1);
        v.epoch = v.epoch.saturating_add(1);
        Ok(v.x86_ctx)
    }

    /// Independent invariant oracle checking save-state coupling, W^X/memtype rules,
    /// stage-2 invalidation completeness, and VMX/SVM migration hygiene.
    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        let all_features = [
            VmFeature::NestedPaging,
            VmFeature::XsaveAvx,
            VmFeature::XsaveAvx512,
            VmFeature::DebugRegs,
            VmFeature::Lbr,
            VmFeature::CetShadowStack,
            VmFeature::ArmSve,
            VmFeature::ArmPac,
            VmFeature::PostedInterrupts,
        ];
        for vm in self.vms[..self.vm_count].iter().flatten() {
            for feat in all_features {
                if vm.caps.contains(feat) {
                    let req = feat.required_save_state();
                    if (self.host.supported_save_state & req) != req
                        || (vm.caps.bound_save_state() & req) != req
                    {
                        return Err("VM admitted feature without required host save state");
                    }
                }
            }
        }
        for m in self.mappings[..self.mapping_count].iter().flatten() {
            if m.state == Stage2State::Active
                && m.perm == Stage2Perm::ReadExec
                && (!m.writers_excluded || m.mem_type != Stage2MemType::NormalWb)
            {
                return Err("executable stage-2 mapping lacks writer exclusion or NormalWb");
            }
            if m.state == Stage2State::Retired && m.caching_cpus_mask != 0 {
                return Err("retired stage-2 frame still has unacknowledged caching CPUs");
            }
        }
        for (i, v) in self.vcpus[..self.vcpu_count].iter().enumerate() {
            let Some(v) = v else {
                continue;
            };
            if v.host_state_cpu != v.loaded_cpu {
                return Err("vCPU host state CPU disagrees with loaded CPU");
            }
            if self.host.arch == VirtArch::IntelVmx && v.migrated_without_vmclear {
                return Err("VMX vCPU migrated without VMCLEAR on source CPU");
            }
            if self.host.arch == VirtArch::AmdSvm {
                if v.svm_asid == 0 || v.svm_asid >= self.host.max_asid_or_vmid {
                    return Err("SVM vCPU holds out-of-range ASID");
                }
                for other in self.vcpus[(i + 1)..self.vcpu_count].iter().flatten() {
                    if other.vm_id != v.vm_id
                        && other.loaded_cpu == v.loaded_cpu
                        && other.svm_asid == v.svm_asid
                    {
                        return Err("distinct SVM VMs share an ASID on the same CPU");
                    }
                }
            }
            if matches!(
                self.host.arch,
                VirtArch::ArmEl2Vhe | VirtArch::ArmEl1El2Stub
            ) && !v.el2_ctx.is_valid_guest_spsr()
            {
                return Err("Arm vCPU holds illegal guest SPSR");
            }
        }
        Ok(())
    }

    fn find_vm(&self, id: VmId) -> Option<&VmSlot> {
        self.vms[..self.vm_count]
            .iter()
            .flatten()
            .find(|v| v.id == id)
    }

    fn find_vm_mut(&mut self, id: VmId) -> Option<&mut VmSlot> {
        self.vms[..self.vm_count]
            .iter_mut()
            .flatten()
            .find(|v| v.id == id)
    }

    fn find_vcpu(&self, id: VcpuId) -> Option<&VcpuSlot> {
        self.vcpus[..self.vcpu_count]
            .iter()
            .flatten()
            .find(|v| v.id == id)
    }

    fn find_vcpu_mut(&mut self, id: VcpuId) -> Option<&mut VcpuSlot> {
        self.vcpus[..self.vcpu_count]
            .iter_mut()
            .flatten()
            .find(|v| v.id == id)
    }

    fn find_pending_stage2_mut(
        &mut self,
        token: &Stage2RetirementToken,
    ) -> Result<&mut Stage2Slot, VirtError> {
        self.mappings[..self.mapping_count]
            .iter_mut()
            .flatten()
            .find(|m| {
                m.vm_id == token.vm_id
                    && m.mapping_gen == token.mapping_gen
                    && m.gpa == token.gpa
                    && m.hpa == token.hpa
                    && m.len == token.len
                    && matches!(m.state, Stage2State::PendingInvalidation { .. })
            })
            .ok_or(VirtError::StaleRetirementToken)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn svm_migration_never_collides_live_asids_across_vms() {
        let host = VirtHostCaps::new(
            VirtArch::AmdSvm,
            Provenance::Simulated,
            false,
            false,
            SAVE_BASE_GPRS,
            4, // usable ASIDs: 1, 2, 3
            2,
        );
        let mut ctrl = VirtController::new(host).unwrap();
        let vm1 = ctrl
            .create_vm(
                VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let vm2 = ctrl
            .create_vm(
                VmCapabilitySet::new(VirtArch::AmdSvm, SAVE_BASE_GPRS),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let v1 = ctrl.create_vcpu(vm1, 0).unwrap();
        let v2 = ctrl.create_vcpu(vm2, 1).unwrap();
        let v2_extra = ctrl.create_vcpu(vm2, 1).unwrap();
        let hs = MigrationHandshake {
            target_cpu: 1,
            migration_ipi_acked: true,
            vmx_vmclear_acked_on_source: false,
            svm_gif_disciplined: true,
            svm_vmsave_vmload_done: true,
            rsb_stuffed: true,
            verw_cleared: true,
        };
        ctrl.migrate_vcpu(v1, hs).unwrap();
        let a1 = ctrl.vcpu_status(v1).unwrap().svm_asid;
        let a2 = ctrl.vcpu_status(v2).unwrap().svm_asid;
        let a2b = ctrl.vcpu_status(v2_extra).unwrap().svm_asid;
        assert_ne!(a1, a2);
        assert_ne!(a1, a2b);
        assert_eq!(ctrl.verify_invariants(), Ok(()));

        // Exhausting all 3 usable ASIDs on CPU 1 must refuse a 4th vCPU migration.
        let v3 = ctrl.create_vcpu(vm1, 0).unwrap();
        assert_eq!(ctrl.migrate_vcpu(v3, hs), Err(VirtError::CapacityExceeded));
    }

    #[test]
    fn migrate_vcpu_enforces_speculative_mitigations_and_vmx_snapshot_preserves_invariants() {
        let host = VirtHostCaps::new(
            VirtArch::IntelVmx,
            Provenance::Simulated,
            false,
            false,
            SAVE_BASE_GPRS,
            16,
            2,
        );
        let mut ctrl = VirtController::new(host).unwrap();
        let vm = ctrl
            .create_vm(
                VmCapabilitySet::new(VirtArch::IntelVmx, SAVE_BASE_GPRS),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let vcpu = ctrl.create_vcpu(vm, 0).unwrap();
        let bad_hs = MigrationHandshake {
            target_cpu: 1,
            migration_ipi_acked: true,
            vmx_vmclear_acked_on_source: true,
            svm_gif_disciplined: false,
            svm_vmsave_vmload_done: false,
            rsb_stuffed: false,
            verw_cleared: true,
        };
        assert_eq!(
            ctrl.migrate_vcpu(vcpu, bad_hs),
            Err(VirtError::MissingSpeculativeMitigations)
        );
        let good_hs = MigrationHandshake {
            rsb_stuffed: true,
            ..bad_hs
        };
        ctrl.migrate_vcpu(vcpu, good_hs).unwrap();
        // Subsequent execution + preemption snapshot must NOT falsely fail VMX migration check.
        ctrl.save_vcpu_snapshot(vcpu, VcpuSnapshot::empty(), false, None)
            .unwrap();
        assert_eq!(ctrl.verify_invariants(), Ok(()));

        // EL2 SPSR validation must reject IL bit 20 and reserved upper bits.
        let mut il_ctx = El2GuestContext::empty();
        il_ctx.spsr_el2 = ARM64_GUEST_SPSR_EL1H | (1 << 20);
        assert!(!il_ctx.is_valid_guest_spsr());
        let mut hi_ctx = El2GuestContext::empty();
        hi_ctx.spsr_el2 = ARM64_GUEST_SPSR_EL1H | (1u64 << 32);
        assert!(!hi_ctx.is_valid_guest_spsr());

        // Arm EL2 entry checks running/offline gates; stage-2 checks None, PendingInvalidation,
        // and cross-VM ReadWrite HPA aliasing while permitting cross-VM Read-only sharing.
        let arm_host = VirtHostCaps::new(
            VirtArch::ArmEl2Vhe,
            Provenance::Simulated,
            true,
            true,
            SAVE_BASE_GPRS,
            8,
            2,
        );
        let mut arm = VirtController::new(arm_host).unwrap();
        let vm1 = arm
            .create_vm(
                VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let vm2 = arm
            .create_vm(
                VmCapabilitySet::new(VirtArch::ArmEl2Vhe, SAVE_BASE_GPRS),
                CpuFeaturePolicy::default_deny(0),
            )
            .unwrap();
        let v1 = arm.create_vcpu(vm1, 0).unwrap();
        arm.find_vcpu_mut(v1).unwrap().running = true;
        assert_eq!(
            arm.el2_enter_and_exit(v1, El2ExitReason::WfiTrap),
            Err(VirtError::VcpuStillRunning)
        );
        arm.find_vcpu_mut(v1).unwrap().running = false;
        arm.set_cpu_offline(0, true).unwrap();
        assert_eq!(
            arm.el2_enter_and_exit(v1, El2ExitReason::WfiTrap),
            Err(VirtError::TargetCpuOffline)
        );
        arm.set_cpu_offline(0, false).unwrap();

        assert_eq!(
            arm.vm_map_guest(
                vm1,
                0x1000_0000,
                0x8000_0000,
                4096,
                Stage2Perm::None,
                Stage2MemType::NormalWb,
                Granule::Page4K,
                false,
                false,
                false,
            ),
            Err(VirtError::InvalidAddressRange)
        );
        arm.vm_map_guest(
            vm1,
            0x1000_0000,
            0x8000_0000,
            4096,
            Stage2Perm::ReadWrite,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(
            arm.vm_map_guest(
                vm2,
                0x2000_0000,
                0x8000_0000,
                4096,
                Stage2Perm::Read,
                Stage2MemType::NormalWb,
                Granule::Page4K,
                false,
                false,
                false,
            ),
            Err(VirtError::IncompatibleMemoryType)
        );
        arm.record_stage2_tlb_fill(vm1, 0x1000_0000, 0).unwrap();
        let tok = arm.begin_unmap_stage2(vm1, 0x1000_0000).unwrap();
        assert_eq!(
            arm.vm_map_guest(
                vm2,
                0x2000_0000,
                0x8000_0000,
                4096,
                Stage2Perm::Read,
                Stage2MemType::NormalWb,
                Granule::Page4K,
                false,
                false,
                false,
            ),
            Err(VirtError::PendingStage2Invalidation)
        );
        arm.complete_stage2_invalidation(&tok, 0, Stage2InvalidationKind::ArmIpas2ThenVmalle1Is)
            .unwrap();
        assert_eq!(arm.retire_stage2_frame(tok), Ok(0x8000_0000));

        // Cross-VM read-only sharing of NormalWb HPA remains valid.
        arm.vm_map_guest(
            vm1,
            0x1001_0000,
            0x8001_0000,
            4096,
            Stage2Perm::Read,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        )
        .unwrap();
        arm.vm_map_guest(
            vm2,
            0x2001_0000,
            0x8001_0000,
            4096,
            Stage2Perm::Read,
            Stage2MemType::NormalWb,
            Granule::Page4K,
            false,
            false,
            false,
        )
        .unwrap();
        assert_eq!(arm.verify_invariants(), Ok(()));
    }
}
