//! `FRM.17` (`fos-bufr8`, `fos-bezq`) — `x86_64` Frame seam conformance backend.
//!
//! Pure safe `#![no_std]` adapter implementing [`fos_frame_api::seam::FrameSeamBackend`]
//! over `fos-frame-x86_64`'s real 4-level paging (`crate::paging`) and user context
//! validation (`fos_frame_api::trap::X86UserContext`), keeping `16 KiB` granule and
//! `HardwareMteTagCheck` explicitly classified as [`SeamOutcome::Unsupported`].
#![forbid(unsafe_code)]

use crate::paging::{
    PTE_CACHE_DISABLE, PTE_GLOBAL, PTE_NO_EXECUTE, PTE_PRESENT, PTE_WRITABLE, PTE_WRITE_THROUGH,
    PagingError, is_canonical_48, make_leaf_4k, validate_leaf_pte,
};
use fos_frame_api::Provenance;
use fos_frame_api::seam::{
    BackendKind, DIGEST_LEAF_DEVICE_MMIO_4K, DIGEST_LEAF_RO_EXEC_4K, DIGEST_LEAF_RW_NX_4K,
    FrameSeamBackend, SeamOutcome, SeamRefusal, SeamVector, SeededDefect, UnsupportedVector,
    run_common_page_table_vector,
};
use fos_frame_api::trap::{AddrWidth, RFLAGS_IF, TrapError, X86UserContext};

pub struct X86FrameBackend {
    provenance: Provenance,
    defect: SeededDefect,
}

impl X86FrameBackend {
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

impl FrameSeamBackend for X86FrameBackend {
    fn kind(&self) -> BackendKind {
        BackendKind::X86_64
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
                return SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K);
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
            SeamVector::LeafRoExec4K => match make_leaf_4k(0x4010_0000, false, true, false) {
                Ok(pte)
                    if validate_leaf_pte(pte).is_ok()
                        && (pte & PTE_PRESENT) != 0
                        && (pte & PTE_WRITABLE) == 0
                        && (pte & PTE_NO_EXECUTE) == 0
                        && (pte & PTE_GLOBAL) == 0 =>
                {
                    SeamOutcome::SupportedOk(DIGEST_LEAF_RO_EXEC_4K)
                }
                _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
            },
            SeamVector::LeafRwNx4K => match make_leaf_4k(0x4010_0000, true, false, false) {
                Ok(pte)
                    if validate_leaf_pte(pte).is_ok()
                        && (pte & PTE_PRESENT) != 0
                        && (pte & PTE_WRITABLE) != 0
                        && (pte & PTE_NO_EXECUTE) != 0
                        && (pte & PTE_GLOBAL) == 0 =>
                {
                    SeamOutcome::SupportedOk(DIGEST_LEAF_RW_NX_4K)
                }
                _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
            },
            SeamVector::LeafDeviceMmio4K => match make_leaf_4k(0x4010_0000, true, false, true) {
                Ok(pte)
                    if validate_leaf_pte(pte).is_ok()
                        && (pte & (PTE_WRITE_THROUGH | PTE_CACHE_DISABLE | PTE_NO_EXECUTE))
                            == (PTE_WRITE_THROUGH | PTE_CACHE_DISABLE | PTE_NO_EXECUTE) =>
                {
                    SeamOutcome::SupportedOk(DIGEST_LEAF_DEVICE_MMIO_4K)
                }
                _ => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
            },
            SeamVector::RefuseWx4K => {
                let wx = make_leaf_4k(0x4010_0000, true, true, false);
                let global = validate_leaf_pte(0x4010_0000 | PTE_PRESENT | PTE_GLOBAL);
                match (wx, global) {
                    (
                        Err(PagingError::WritableAndExecutable),
                        Err(PagingError::GlobalBitForbidden),
                    ) => SeamOutcome::Refused(SeamRefusal::WritableAndExecutable),
                    _ => SeamOutcome::SupportedOk(0xBAD),
                }
            }
            SeamVector::RefuseMisaligned4K => match make_leaf_4k(0x4010_0123, true, false, false) {
                Err(PagingError::MisalignedAddress) => {
                    SeamOutcome::Refused(SeamRefusal::MisalignedAddress)
                }
                _ => SeamOutcome::SupportedOk(0xBAD),
            },
            SeamVector::RefuseUserNonCanonicalPc => {
                let bad_rip = 0x0000_8000_0000_1000;
                let bad = X86UserContext {
                    rip: bad_rip,
                    rcx: bad_rip,
                    rsp: 0x0000_0000_0040_0000,
                    rflags: RFLAGS_IF | 2,
                    cs: 0x23,
                    ss: 0x1b,
                    fs_base: 0,
                    gs_base: 0,
                    modified_by_kernel: false,
                    gprs: [0; 16],
                };
                if !is_canonical_48(bad_rip)
                    && matches!(
                        bad.validate(AddrWidth::Bits48),
                        Err(TrapError::NonCanonicalAddress(_))
                    )
                {
                    SeamOutcome::Refused(SeamRefusal::NonCanonicalOrPrivilegedPc)
                } else {
                    SeamOutcome::SupportedOk(0xBAD)
                }
            }
            // x86_64 base paging granule is 4 KiB only; 16 KiB is explicitly Unsupported.
            SeamVector::Granule16KLeafRoExec => {
                SeamOutcome::Unsupported(UnsupportedVector::Granule16K)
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
