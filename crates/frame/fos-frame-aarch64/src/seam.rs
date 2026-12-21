//! `FRM.17` (`fos-bufr8`, `fos-bezq`) — `aarch64` Frame seam conformance backend.
//!
//! Pure safe `#![no_std]` adapter implementing [`fos_frame_api::seam::FrameSeamBackend`]
//! over `fos-frame-aarch64`'s real EL1 MMU (`crate::mmu`) and feature/granule checks
//! (`crate::features`), supporting both `4 KiB` and `16 KiB` granules while keeping
//! `HardwareMteTagCheck` explicitly classified as [`SeamOutcome::Unsupported`].
#![forbid(unsafe_code)]

use crate::features::GRANULE_16K;
use crate::mmu::{
    DESC_AF, DESC_AP_RO_EL1, DESC_AP_RW_EL1, DESC_ATTR_DEVICE, DESC_PXN, DESC_TABLE_OR_PAGE,
    DESC_UXN, DESC_VALID, MmuError, make_el1_page_4k, validate_el1_leaf,
};
use fos_frame_api::Provenance;
use fos_frame_api::mmu::{Granule, MappingFrameKind, PageTable, Perm, RootId};
use fos_frame_api::seam::{
    BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RO_EXEC_16K,
    DIGEST_LEAF_RW_NX_4K, FrameSeamBackend, SeamOutcome, SeamRefusal, SeamVector, SeededDefect,
    UnsupportedVector, run_common_page_table_vector,
};
use fos_frame_api::trap::{ARM64_SPSR_EL0T, AddrWidth, Arm64UserContext, TrapError};

pub struct ArmFrameBackend {
    provenance: Provenance,
    defect: SeededDefect,
}

impl ArmFrameBackend {
    pub const fn new(provenance: Provenance) -> Self {
        Self {
            provenance,
            defect: SeededDefect::None,
        }
    }

    pub const fn with_seeded_defect(provenance: Provenance, defect: SeededDefect) -> Self {
        Self { provenance, defect }
    }
}

impl FrameSeamBackend for ArmFrameBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::Aarch64
    }

    fn provenance(&self) -> Provenance {
        self.provenance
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
                match make_el1_page_4k(0x4010_0000, false, true, false, true) {
                    Ok(desc)
                        if validate_el1_leaf(desc).is_ok()
                            && (desc & DESC_VALID) != 0
                            && (desc & DESC_UXN) != 0
                            && (desc & DESC_AP_RO_EL1) != 0
                            && (desc & DESC_PXN) == 0 =>
                    {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                }
            }
            SeamVector::LeafRwNx4K => match make_el1_page_4k(0x4010_0000, true, false, false, true)
            {
                Ok(desc)
                    if validate_el1_leaf(desc).is_ok()
                        && (desc & DESC_VALID) != 0
                        && (desc & DESC_UXN) != 0
                        && (desc & DESC_PXN) != 0
                        && (desc & DESC_AP_RO_EL1) == 0 =>
                {
                    SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)
                }
                _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
            },
            SeamVector::LeafDeviceMmio4K => {
                match make_el1_page_4k(0x4010_0000, true, false, true, true) {
                    Ok(desc)
                        if validate_el1_leaf(desc).is_ok()
                            && (desc & (0b111 << 2)) == DESC_ATTR_DEVICE
                            && (desc & DESC_UXN) != 0
                            && (desc & DESC_PXN) != 0 =>
                    {
                        SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)
                    }
                    _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                }
            }
            SeamVector::RefuseWx4K => {
                let wx = make_el1_page_4k(0x4010_0000, true, true, false, true);
                let missing_uxn = validate_el1_leaf(
                    0x4010_0000 | DESC_VALID | DESC_TABLE_OR_PAGE | DESC_AF | DESC_AP_RW_EL1,
                );
                match (wx, missing_uxn) {
                    (
                        Err(MmuError::WritableAndExecutable),
                        Err(MmuError::KernelUserExecMissing),
                    ) => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::RefuseMisaligned4K => {
                match make_el1_page_4k(0x4010_0123, true, false, false, true) {
                    Err(MmuError::MisalignedAddress) => {
                        SeamOutcome::Refused(SeamRefusal::MisalignedAddress)
                    }
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::RefuseUserNonCanonicalPc => {
                let bad = Arm64UserContext {
                    elr_el1: 0x0000_8000_0000_1000,
                    sp_el0: 0x0000_0000_0040_0000,
                    spsr_el1: ARM64_SPSR_EL0T,
                    tpidr_el0: 0,
                    x: [0; 31],
                };
                match bad.validate(AddrWidth::Bits48) {
                    Err(TrapError::NonCanonicalAddress(_)) => {
                        SeamOutcome::Refused(SeamRefusal::NonCanonicalOrPrivilegedPc)
                    }
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::Granule16KLeafRoExec => {
                let paddr = 0x4010_0000u64;
                if !paddr.is_multiple_of(u64::from(GRANULE_16K)) {
                    return SeamOutcome::Refused(SeamRefusal::MisalignedAddress);
                }
                let Ok(desc) = make_el1_page_4k(paddr, false, true, false, true) else {
                    return SeamOutcome::Refused(SeamRefusal::WritableAndExecutable);
                };
                if validate_el1_leaf(desc).is_err() {
                    return SeamOutcome::Refused(SeamRefusal::WritableAndExecutable);
                }
                let Ok(mut pt) = PageTable::new(RootId(1), Granule::Page16K) else {
                    return SeamOutcome::Refused(SeamRefusal::MisalignedAddress);
                };
                match pt.map_new(
                    0x0010_0000,
                    paddr,
                    Perm::ReadExec,
                    MappingFrameKind::UserSealed,
                    false,
                ) {
                    Ok(entry) if entry.granule() == Granule::Page16K => {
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
                if let Some(outcome) = eval_common_vector(vector) {
                    outcome
                } else {
                    SeamOutcome::Refused(SeamRefusal::OwnershipMutatedOnRefusal)
                }
            }
        }
    }
}
