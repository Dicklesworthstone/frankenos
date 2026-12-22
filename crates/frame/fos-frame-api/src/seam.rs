//! `FRM.17` (`fos-bufr8`, `fos-2b2f`, `fos-bezq`, `fos-8jsq`,
//! `docs/spec/page-tables-and-seam.md`):
//! Unified Frame seam conformance suite: one typed vector catalog executed across
//! the Simulated backend (`fos-lab`/`fos-frame-api`), `x86_64` backend (`fos-frame-x86_64`),
//! and `aarch64` backend (`fos-frame-aarch64`), verifying identical results across all
//! three backends, keeping deliberately unimplemented vectors distinctly classified as
//! [`SeamOutcome::Unsupported`], and catching any seeded single-backend divergence.
#![forbid(unsafe_code)]

use crate::Provenance;
use crate::mmu::{Granule, MappingFrameKind, MmuError, PageTable, Perm, RootId};
use crate::trap::{
    ARM64_SPSR_EL0T, AddrWidth, Arm64UserContext, GatewayDescriptor, GatewayStub,
    MAX_GATEWAY_STUBS, Personality, RFLAGS_IF, SyscallRoute, TrapError, X86UserContext,
    route_syscall,
};

pub const DIGEST_LEAF_RO_EXEC_4K: u64 = 0x4B00_0005;
pub const DIGEST_LEAF_RW_NX_4K: u64 = 0x4B00_0003;
pub const DIGEST_LEAF_DEVICE_MMIO_4K: u64 = 0x4B00_0013;
pub const DIGEST_LEAF_RO_EXEC_16K: u64 = 0x1600_0005;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BackendKind {
    Simulated,
    X86_64,
    Aarch64,
}

/// Frozen catalog of typed Frame seam conformance vectors (§6.11, `FRM.17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeamVector {
    LeafRoExec4K,
    LeafRwNx4K,
    LeafDeviceMmio4K,
    RefuseWx4K,
    RefuseMisaligned4K,
    RefuseForbiddenFrameKind,
    RefuseUserNonCanonicalPc,
    RefuseOffGatewaySyscall,
    RefuseBreakBeforeMakeOverwrite,
    RefuseStaleRetirementToken,
    Granule16KLeafRoExec,
    HardwareMteTagCheck,
}

pub const SEAM_VECTORS: [SeamVector; 12] = [
    SeamVector::LeafRoExec4K,
    SeamVector::LeafRwNx4K,
    SeamVector::LeafDeviceMmio4K,
    SeamVector::RefuseWx4K,
    SeamVector::RefuseMisaligned4K,
    SeamVector::RefuseForbiddenFrameKind,
    SeamVector::RefuseUserNonCanonicalPc,
    SeamVector::RefuseOffGatewaySyscall,
    SeamVector::RefuseBreakBeforeMakeOverwrite,
    SeamVector::RefuseStaleRetirementToken,
    SeamVector::Granule16KLeafRoExec,
    SeamVector::HardwareMteTagCheck,
];

impl SeamVector {
    pub const fn name(self) -> &'static str {
        match self {
            Self::LeafRoExec4K => "leaf_ro_exec_4k",
            Self::LeafRwNx4K => "leaf_rw_nx_4k",
            Self::LeafDeviceMmio4K => "leaf_device_mmio_4k",
            Self::RefuseWx4K => "refuse_wx_4k",
            Self::RefuseMisaligned4K => "refuse_misaligned_4k",
            Self::RefuseForbiddenFrameKind => "refuse_forbidden_frame_kind",
            Self::RefuseUserNonCanonicalPc => "refuse_user_non_canonical_pc",
            Self::RefuseOffGatewaySyscall => "refuse_off_gateway_syscall",
            Self::RefuseBreakBeforeMakeOverwrite => "refuse_break_before_make_overwrite",
            Self::RefuseStaleRetirementToken => "refuse_stale_retirement_token",
            Self::Granule16KLeafRoExec => "granule_16k_leaf_ro_exec",
            Self::HardwareMteTagCheck => "hardware_mte_tag_check",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeamRefusal {
    WritableAndExecutable,
    MisalignedAddress,
    ForbiddenFrameKind,
    NonCanonicalOrPrivilegedPc,
    OffGatewayTrap,
    BreakBeforeMakeRequired,
    StaleRetirementToken,
    OwnershipMutatedOnRefusal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnsupportedVector {
    Granule16K,
    HardwareMteTagCheck,
}

/// Typed outcome returned by every Frame backend for a [`SeamVector`].
///
/// Deliberately unimplemented primitives return [`Self::Unsupported`] so they are
/// classified separately from both [`Self::SupportedOk`] and [`Self::Refused`] (`fos-bezq`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeamOutcome {
    SupportedOk(u64),
    Refused(SeamRefusal),
    Unsupported(UnsupportedVector),
}

/// Safe seam conformance interface implemented by the Simulated, `x86_64`, and `aarch64` backends.
pub trait FrameSeamBackend {
    fn kind(&self) -> BackendKind;
    fn provenance(&self) -> Provenance;
    fn run_vector(&mut self, vector: SeamVector) -> SeamOutcome;
}

/// Seeded behavioral defects used exclusively by negative controls to prove
/// [`compare_backends`] catches any single-backend divergence (`FRM.17`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeededDefect {
    None,
    AllowWx4K,
    MutateOwnershipOnRefusal,
    ClaimMteSupported,
    Misclassify16K,
    AllowOffGatewaySyscall,
}

/// Shared helper exercising the common safe [`PageTable`] + [`route_syscall`] seam
/// invariants across backends (verifying exact unchanged ownership on every refusal).
pub fn run_common_page_table_vector(vector: SeamVector) -> Option<SeamOutcome> {
    match vector {
        SeamVector::RefuseForbiddenFrameKind => {
            let mut pt = PageTable::new(RootId(1), Granule::Page4K).ok()?;
            let before = pt.census();
            let res = pt.map_new(
                0x0010_0000,
                0x4010_0000,
                Perm::ReadWrite,
                MappingFrameKind::PageTable,
                false,
            );
            let after = pt.census();
            if before != after {
                return Some(SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal));
            }
            Some(match res {
                Err(MmuError::ForbiddenFrameKind) => {
                    SeamOutcome::Refused(SeamRefusal::ForbiddenFrameKind)
                }
                _ => SeamOutcome::SupportedOk(0xBAD),
            })
        }
        SeamVector::RefuseOffGatewaySyscall => {
            let mut stubs = [None; MAX_GATEWAY_STUBS];
            stubs[0] = Some(GatewayStub {
                stub_id: 1,
                trap_ip: 0x0020_0010,
            });
            let gw = GatewayDescriptor {
                base: 0x0020_0000,
                len: 4096,
                generation: 1,
                sealed_rx_only: true,
                writable: false,
                stubs,
            };
            match route_syscall(Personality::Native, Some(&gw), 1, 0x0020_0099) {
                Ok(SyscallRoute::FaultOffGateway) => {
                    Some(SeamOutcome::Refused(SeamRefusal::OffGatewayTrap))
                }
                _ => Some(SeamOutcome::SupportedOk(0xBAD)),
            }
        }
        SeamVector::RefuseBreakBeforeMakeOverwrite => {
            let mut pt = PageTable::new(RootId(1), Granule::Page4K).ok()?;
            pt.map_new(
                0x0010_0000,
                0x4010_0000,
                Perm::Read,
                MappingFrameKind::UserAnon,
                false,
            )
            .ok()?;
            let before = pt.census();
            let res = pt.map_new(
                0x0010_0000,
                0x4020_0000,
                Perm::ReadWrite,
                MappingFrameKind::UserAnon,
                false,
            );
            let after = pt.census();
            if before != after {
                return Some(SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal));
            }
            Some(match res {
                Err(MmuError::BreakBeforeMakeRequired) => {
                    SeamOutcome::Refused(SeamRefusal::BreakBeforeMakeRequired)
                }
                _ => SeamOutcome::SupportedOk(0xBAD),
            })
        }
        SeamVector::RefuseStaleRetirementToken => {
            let mut pt = PageTable::new(RootId(1), Granule::Page4K).ok()?;
            pt.map_new(
                0x0010_0000,
                0x4010_0000,
                Perm::Read,
                MappingFrameKind::UserAnon,
                false,
            )
            .ok()?;
            let tok_g1 = pt.break_entry(0x0010_0000).ok()?;
            pt.retire_token(&tok_g1, 0).ok()?;
            pt.map_new(
                0x0010_0000,
                0x4020_0000,
                Perm::Read,
                MappingFrameKind::UserAnon,
                false,
            )
            .ok()?;
            let _tok_g2 = pt.break_entry(0x0010_0000).ok()?;
            let before = pt.census();
            let res = pt.retire_token(&tok_g1, 0);
            let after = pt.census();
            if before != after {
                return Some(SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal));
            }
            Some(match res {
                Err(MmuError::StaleRetirementToken { .. }) => {
                    SeamOutcome::Refused(SeamRefusal::StaleRetirementToken)
                }
                _ => SeamOutcome::SupportedOk(0xBAD),
            })
        }
        _ => None,
    }
}

/// Simulated Frame seam backend (`fos-2b2f`, `Provenance::Simulated`).
pub struct SimulatedFrameBackend {
    defect: SeededDefect,
}

impl SimulatedFrameBackend {
    pub const fn new() -> Self {
        Self {
            defect: SeededDefect::None,
        }
    }

    pub const fn with_seeded_defect(defect: SeededDefect) -> Self {
        Self { defect }
    }
}

impl Default for SimulatedFrameBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl FrameSeamBackend for SimulatedFrameBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Simulated
    }

    fn provenance(&self) -> Provenance {
        Provenance::Simulated
    }

    fn run_vector(&mut self, vector: SeamVector) -> SeamOutcome {
        match (self.defect, vector) {
            (SeededDefect::AllowWx4K, SeamVector::RefuseWx4K) => {
                return SeamOutcome::SupportedOk(0xDEAD);
            }
            (SeededDefect::MutateOwnershipOnRefusal, SeamVector::RefuseForbiddenFrameKind) => {
                return SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal);
            }
            (SeededDefect::ClaimMteSupported, SeamVector::HardwareMteTagCheck) => {
                return SeamOutcome::SupportedOk(1);
            }
            (SeededDefect::Misclassify16K, SeamVector::Granule16KLeafRoExec) => {
                return SeamOutcome::Unsupported(UnsupportedVector::Granule16K);
            }
            (SeededDefect::AllowOffGatewaySyscall, SeamVector::RefuseOffGatewaySyscall) => {
                return SeamOutcome::SupportedOk(0);
            }
            _ => {}
        }

        if let Some(common) = run_common_page_table_vector(vector) {
            return common;
        }

        match vector {
            SeamVector::LeafRoExec4K => {
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page4K) else {
                    return SeamOutcome::Refused(SeamRefusal::WritableAndExecutable);
                };
                match pt.map_new(
                    0x0010_0000,
                    0x4010_0000,
                    Perm::ReadExec,
                    MappingFrameKind::UserSealed,
                    false,
                ) {
                    Ok(e) if e.perm() == Perm::ReadExec && !e.perm().is_writable() => {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                }
            }
            SeamVector::LeafRwNx4K => {
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page4K) else {
                    return SeamOutcome::Refused(SeamRefusal::WritableAndExecutable);
                };
                match pt.map_new(
                    0x0010_0000,
                    0x4010_0000,
                    Perm::ReadWrite,
                    MappingFrameKind::UserAnon,
                    false,
                ) {
                    Ok(e) if e.perm() == Perm::ReadWrite && !e.perm().is_executable() => {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                }
            }
            SeamVector::LeafDeviceMmio4K => {
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page4K) else {
                    return SeamOutcome::Refused(SeamRefusal::WritableAndExecutable);
                };
                match pt.map_new(
                    0x0010_0000,
                    0x4010_0000,
                    Perm::ReadWrite,
                    MappingFrameKind::UserDevice,
                    false,
                ) {
                    Ok(e)
                        if e.kind() == MappingFrameKind::UserDevice
                            && !e.perm().is_executable() =>
                    {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                }
            }
            SeamVector::RefuseWx4K => {
                // Compile-time W^X makes RW+X inexpressible in Perm; also verify
                // runtime device-exec refusal leaves ownership strictly unchanged.
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page4K) else {
                    return SeamOutcome::SupportedOk(0xBAD);
                };
                let before = pt.census();
                let res = pt.map_new(
                    0x0010_0000,
                    0x4010_0000,
                    Perm::ReadExec,
                    MappingFrameKind::UserDevice,
                    false,
                );
                if pt.census() != before {
                    return SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal);
                }
                match res {
                    Err(MmuError::DeviceCannotExecute) => {
                        SeamOutcome::Refused(SeamRefusal::WritableAndExecutable)
                    }
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::RefuseMisaligned4K => {
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page4K) else {
                    return SeamOutcome::SupportedOk(0xBAD);
                };
                let before = pt.census();
                let res = pt.map_new(
                    0x0010_0000,
                    0x4010_0123,
                    Perm::ReadWrite,
                    MappingFrameKind::UserAnon,
                    false,
                );
                if pt.census() != before {
                    return SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal);
                }
                match res {
                    Err(MmuError::MisalignedAddress) => {
                        SeamOutcome::Refused(SeamRefusal::MisalignedAddress)
                    }
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::RefuseUserNonCanonicalPc => {
                let bad_x86 = X86UserContext {
                    rip: 0x0000_8000_0000_1000,
                    rcx: 0x0000_8000_0000_1000,
                    rsp: 0x0000_0000_0040_0000,
                    rflags: RFLAGS_IF | 2,
                    cs: 0x23,
                    ss: 0x1b,
                    fs_base: 0,
                    gs_base: 0,
                    modified_by_kernel: false,
                    gprs: [0; 16],
                };
                let bad_arm = Arm64UserContext {
                    elr_el1: 0x0000_8000_0000_1000,
                    sp_el0: 0x0000_0000_0040_0000,
                    spsr_el1: ARM64_SPSR_EL0T,
                    tpidr_el0: 0,
                    x: [0; 31],
                };
                match (
                    bad_x86.validate(AddrWidth::Bits48),
                    bad_arm.validate(AddrWidth::Bits48),
                ) {
                    (
                        Err(TrapError::NonCanonicalAddress(_)),
                        Err(TrapError::NonCanonicalAddress(_)),
                    ) => SeamOutcome::Refused(SeamRefusal::NonCanonicalOrPrivilegedPc),
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::Granule16KLeafRoExec => {
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page16K) else {
                    return SeamOutcome::Refused(SeamRefusal::MisalignedAddress);
                };
                match pt.map_new(
                    0x0010_0000,
                    0x4010_0000,
                    Perm::ReadExec,
                    MappingFrameKind::UserSealed,
                    false,
                ) {
                    Ok(e) if e.granule() == Granule::Page16K && e.perm() == Perm::ReadExec => {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_16K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::MisalignedAddress),
                }
            }
            SeamVector::HardwareMteTagCheck => {
                SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck)
            }
            SeamVector::RefuseForbiddenFrameKind
            | SeamVector::RefuseOffGatewaySyscall
            | SeamVector::RefuseBreakBeforeMakeOverwrite
            | SeamVector::RefuseStaleRetirementToken => {
                // Reached only if the common run above could not set the vector up.
                SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DivergenceReason {
    BackendOutcomeMismatch,
    UnimplementedVectorNotClassifiedUnsupported,
    UnexpectedUnsupportedOnRequiredBackend,
    InvalidBackendIdentity,
    SharedContractViolation,
}

/// Authoritative expected outcome for every required common vector across all three
/// Frame backends (`fos-2b2f`, `fos-bezq`, `fos-bufr8`).
///
/// Returns `None` only for vectors whose support varies by architecture or is deliberately
/// unimplemented (`Granule16KLeafRoExec`, `HardwareMteTagCheck`), which are classified
/// explicitly in [`compare_backends`].
pub const fn expected_common_outcome(vector: SeamVector) -> Option<SeamOutcome> {
    match vector {
        SeamVector::LeafRoExec4K => Some(SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)),
        SeamVector::LeafRwNx4K => Some(SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)),
        SeamVector::LeafDeviceMmio4K => Some(SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)),
        SeamVector::RefuseWx4K => Some(SeamOutcome::Refused(SeamRefusal::WritableAndExecutable)),
        SeamVector::RefuseMisaligned4K => {
            Some(SeamOutcome::Refused(SeamRefusal::MisalignedAddress))
        }
        SeamVector::RefuseForbiddenFrameKind => {
            Some(SeamOutcome::Refused(SeamRefusal::ForbiddenFrameKind))
        }
        SeamVector::RefuseUserNonCanonicalPc => Some(SeamOutcome::Refused(
            SeamRefusal::NonCanonicalOrPrivilegedPc,
        )),
        SeamVector::RefuseOffGatewaySyscall => {
            Some(SeamOutcome::Refused(SeamRefusal::OffGatewayTrap))
        }
        SeamVector::RefuseBreakBeforeMakeOverwrite => {
            Some(SeamOutcome::Refused(SeamRefusal::BreakBeforeMakeRequired))
        }
        SeamVector::RefuseStaleRetirementToken => {
            Some(SeamOutcome::Refused(SeamRefusal::StaleRetirementToken))
        }
        SeamVector::Granule16KLeafRoExec | SeamVector::HardwareMteTagCheck => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeamDivergence {
    pub vector: SeamVector,
    pub left: BackendKind,
    pub left_outcome: SeamOutcome,
    pub right: BackendKind,
    pub right_outcome: SeamOutcome,
    pub reason: DivergenceReason,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConformanceReport {
    pub total_vectors: usize,
    pub identical_supported: usize,
    pub identical_refused: usize,
    pub classified_unsupported: usize,
    pub first_divergence: Option<SeamDivergence>,
}

impl ConformanceReport {
    pub const fn is_conformant(&self) -> bool {
        self.first_divergence.is_none()
            && self.total_vectors == SEAM_VECTORS.len()
            && self.identical_supported + self.identical_refused + self.classified_unsupported
                == self.total_vectors
    }
}

/// Compare the Simulated, `x86_64`, and `aarch64` Frame backends across every frozen
/// [`SEAM_VECTORS`] entry (`FRM.17`, `fos-2b2f`, `fos-bezq`).
pub fn compare_backends<S, X, A>(sim: &mut S, x86: &mut X, arm: &mut A) -> ConformanceReport
where
    S: FrameSeamBackend,
    X: FrameSeamBackend,
    A: FrameSeamBackend,
{
    let mut report = ConformanceReport {
        total_vectors: SEAM_VECTORS.len(),
        identical_supported: 0,
        identical_refused: 0,
        classified_unsupported: 0,
        first_divergence: None,
    };

    if sim.kind() != BackendKind::Simulated
        || x86.kind() != BackendKind::X86_64
        || arm.kind() != BackendKind::Aarch64
    {
        report.first_divergence = Some(SeamDivergence {
            vector: SEAM_VECTORS[0],
            left: sim.kind(),
            left_outcome: SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal),
            right: x86.kind(),
            right_outcome: SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal),
            reason: DivergenceReason::InvalidBackendIdentity,
        });
        return report;
    }

    for vector in SEAM_VECTORS {
        let s_out = sim.run_vector(vector);
        let x_out = x86.run_vector(vector);
        let a_out = arm.run_vector(vector);

        match vector {
            SeamVector::HardwareMteTagCheck => {
                let expected = SeamOutcome::Unsupported(UnsupportedVector::HardwareMteTagCheck);
                if s_out != expected {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::X86_64,
                        right_outcome: expected,
                        reason: DivergenceReason::UnimplementedVectorNotClassifiedUnsupported,
                    });
                    return report;
                }
                if x_out != expected {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::X86_64,
                        left_outcome: x_out,
                        right: BackendKind::Simulated,
                        right_outcome: expected,
                        reason: DivergenceReason::UnimplementedVectorNotClassifiedUnsupported,
                    });
                    return report;
                }
                if a_out != expected {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Aarch64,
                        left_outcome: a_out,
                        right: BackendKind::Simulated,
                        right_outcome: expected,
                        reason: DivergenceReason::UnimplementedVectorNotClassifiedUnsupported,
                    });
                    return report;
                }
                report.classified_unsupported += 1;
            }
            SeamVector::Granule16KLeafRoExec => {
                if x_out != SeamOutcome::Unsupported(UnsupportedVector::Granule16K) {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::X86_64,
                        left_outcome: x_out,
                        right: BackendKind::Simulated,
                        right_outcome: SeamOutcome::Unsupported(UnsupportedVector::Granule16K),
                        reason: DivergenceReason::UnimplementedVectorNotClassifiedUnsupported,
                    });
                    return report;
                }
                let expected_16k = SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_16K);
                if s_out != a_out {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::Aarch64,
                        right_outcome: a_out,
                        reason: if matches!(s_out, SeamOutcome::Unsupported(_))
                            || matches!(a_out, SeamOutcome::Unsupported(_))
                        {
                            DivergenceReason::UnexpectedUnsupportedOnRequiredBackend
                        } else {
                            DivergenceReason::BackendOutcomeMismatch
                        },
                    });
                    return report;
                }
                if s_out != expected_16k {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::Aarch64,
                        right_outcome: expected_16k,
                        reason: if matches!(s_out, SeamOutcome::Unsupported(_)) {
                            DivergenceReason::UnexpectedUnsupportedOnRequiredBackend
                        } else {
                            DivergenceReason::SharedContractViolation
                        },
                    });
                    return report;
                }
                report.classified_unsupported += 1;
            }
            _ => {
                if matches!(s_out, SeamOutcome::Unsupported(_))
                    || matches!(x_out, SeamOutcome::Unsupported(_))
                    || matches!(a_out, SeamOutcome::Unsupported(_))
                {
                    let (bad_backend, bad_outcome) = if matches!(s_out, SeamOutcome::Unsupported(_))
                    {
                        (BackendKind::Simulated, s_out)
                    } else if matches!(x_out, SeamOutcome::Unsupported(_)) {
                        (BackendKind::X86_64, x_out)
                    } else {
                        (BackendKind::Aarch64, a_out)
                    };
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: bad_backend,
                        left_outcome: bad_outcome,
                        right: BackendKind::Simulated,
                        right_outcome: s_out,
                        reason: DivergenceReason::UnexpectedUnsupportedOnRequiredBackend,
                    });
                    return report;
                }
                if s_out != x_out {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::X86_64,
                        right_outcome: x_out,
                        reason: DivergenceReason::BackendOutcomeMismatch,
                    });
                    return report;
                }
                if s_out != a_out {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::Aarch64,
                        right_outcome: a_out,
                        reason: DivergenceReason::BackendOutcomeMismatch,
                    });
                    return report;
                }
                if let Some(expected) = expected_common_outcome(vector)
                    && s_out != expected
                {
                    report.first_divergence = Some(SeamDivergence {
                        vector,
                        left: BackendKind::Simulated,
                        left_outcome: s_out,
                        right: BackendKind::Simulated,
                        right_outcome: expected,
                        reason: DivergenceReason::SharedContractViolation,
                    });
                    return report;
                }
                match s_out {
                    SeamOutcome::SupportedOk(_) => report.identical_supported += 1,
                    SeamOutcome::Refused(_) => report.identical_refused += 1,
                    SeamOutcome::Unsupported(_) => unreachable!(),
                }
            }
        }
    }

    report
}
