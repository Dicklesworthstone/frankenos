//! `FRM.15 G5` (`fos-ku5ni`: `fos-zshh`, `fos-ypox`, `fos-eaj1`, `fos-iwm4`, `fos-33nn`,
//! `fos-zjfz`, `fos-844r`, `fos-o2nz`) — Safe `#![no_std]` 16 KiB granule and Apple Silicon
//! platform contract (`§6.6`, `§6.9`, `§11.10`, `§12.9`, `§14`, `§30.4`, `DEC-28`).
//!
//! Pure `#![no_std]`, `#![forbid(unsafe_code)]`, zero external dependencies (Doctrine C1 & C2).

/// Native 16 KiB page granule in bytes (`DEC-28`).
pub const GRANULE_16K_BYTES: u64 = 16_384;
/// 4 KiB legacy ELF segment alignment in bytes.
pub const LEGACY_4K_BYTES: u64 = 4_096;
/// Baseline 16 KiB L2 block size (`32 MiB`; §6.6 forbids L1 blocks in baseline 16 KiB format).
pub const L2_BLOCK_32M_BYTES: u64 = 32 * 1024 * 1024;
/// Maximum tracked mappings in [`Granule16KTable`].
pub const MAX_16K_MAPPINGS: usize = 64;
/// Maximum reserved 16 KiB firmware extents in [`Handoff16KMap`].
pub const MAX_16K_EXTENTS: usize = 32;
/// Maximum CPUs tracked in [`HeterogeneousTopology16K`].
pub const MAX_HETERO_CPUS: usize = 32;
/// Maximum DART 16 KiB mappings in [`AppleDartHarness`].
pub const MAX_DART_MAPPINGS: usize = 32;

/// W^X permissions for 16 KiB table entries and ELF segments (`FOS-INV-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Perm16K {
    None,
    Read,
    ReadWrite,
    ReadExec,
}

/// Page-table block level under baseline 16 KiB translation (§6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockLevel16K {
    /// L3 leaf (`16 KiB`).
    L3Page16K,
    /// L2 block (`32 MiB`).
    L2Block32M,
    /// L1 block — FORBIDDEN in baseline 16 KiB format (§6.6)!
    L1BlockForbidden,
}

/// Seeded negative-control defects for `FRM.15` unit testing (`fos-zshh`..`fos-844r`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seeded16KDefect {
    None,
    /// `fos-zshh`: allow forbidden L1 block in 16 KiB table.
    AllowL1Block,
    /// `fos-ypox`: allow a mixed RX+RW 16 KiB frame alias.
    AllowMixedPermission16KFrame,
    /// `fos-eaj1`: retain a rejected retry generation instead of rolling back.
    RetainRejectedHandoffGeneration,
    /// `fos-iwm4`: return adjacent register byte on a crossing subpage BAR read.
    ExposeAdjacentRegisterOnCrossingAccess,
    /// `fos-33nn`: report a delayed secondary CPU as participating before it joins.
    FabricateDelayedCpuParticipation,
    /// `fos-zjfz`: allow an out-of-bounds DART write to overwrite the neighboring sentinel.
    AllowOutOfBoundsDartWrite,
    /// `fos-844r`: report matrix passed even when a required G3 workload cell is omitted.
    IgnoreMissingG3WorkloadCell,
}

/// Typed fail-closed errors for `FRM.15` 16 KiB granule and Apple Silicon operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Granule16KError {
    L1BlockForbiddenOn16K,
    Unaligned16KAddress,
    Unaligned32MBlock,
    OverlappingMapping,
    CapacityExceeded,
    MappingNotFound,
    PendingTlbInvalidation,
    StaleRetirementToken,
    MixedPermission16KGranule,
    InvalidElfSegment,
    InvalidReservedExtent,
    StaleHandoffGeneration,
    NoStagedHandoff,
    SubpageAccessCrossesBarRange,
    InvalidAccessWidth,
    ForbiddenLocality,
    CpuOutOfRange,
    DelayedCpuNotParticipating,
    OutsideAdmittedDartMapping,
}

/// Single-use retirement token for an unmapped 16 KiB mapping (`fos-zshh`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Granule16KRetirementToken {
    va: u64,
    pa: u64,
    len: u64,
    gen_id: u64,
}

impl Granule16KRetirementToken {
    pub const fn va(&self) -> u64 {
        self.va
    }

    pub const fn pa(&self) -> u64 {
        self.pa
    }

    pub const fn len(&self) -> u64 {
        self.len
    }

    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub const fn gen_id(&self) -> u64 {
        self.gen_id
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Slot16KState {
    Active,
    PendingInvalidation { invalidated: bool },
    Retired,
}

#[derive(Clone, Copy)]
struct Mapping16KSlot {
    va: u64,
    pa: u64,
    len: u64,
    level: BlockLevel16K,
    perm: Perm16K,
    gen_id: u64,
    state: Slot16KState,
}

/// Baseline 16 KiB page table supporting `16 KiB` L3 pages and `32 MiB` L2 blocks (no L1 blocks) (`fos-zshh`).
pub struct Granule16KTable {
    defect: Seeded16KDefect,
    next_gen: u64,
    slots: [Option<Mapping16KSlot>; MAX_16K_MAPPINGS],
    count: usize,
}

impl Granule16KTable {
    pub const fn new() -> Self {
        Self::with_seeded_defect(Seeded16KDefect::None)
    }

    pub const fn with_seeded_defect(defect: Seeded16KDefect) -> Self {
        Self {
            defect,
            next_gen: 1,
            slots: [None; MAX_16K_MAPPINGS],
            count: 0,
        }
    }

    /// Map a `16 KiB` L3 page or `32 MiB` L2 block, refusing L1 blocks and misaligned ranges (`fos-zshh`).
    pub fn map(
        &mut self,
        va: u64,
        pa: u64,
        level: BlockLevel16K,
        perm: Perm16K,
    ) -> Result<u64, Granule16KError> {
        let len = match level {
            BlockLevel16K::L3Page16K => {
                if !va.is_multiple_of(GRANULE_16K_BYTES) || !pa.is_multiple_of(GRANULE_16K_BYTES) {
                    return Err(Granule16KError::Unaligned16KAddress);
                }
                GRANULE_16K_BYTES
            }
            BlockLevel16K::L2Block32M => {
                if !va.is_multiple_of(L2_BLOCK_32M_BYTES) || !pa.is_multiple_of(L2_BLOCK_32M_BYTES)
                {
                    return Err(Granule16KError::Unaligned32MBlock);
                }
                L2_BLOCK_32M_BYTES
            }
            BlockLevel16K::L1BlockForbidden => {
                if self.defect != Seeded16KDefect::AllowL1Block {
                    return Err(Granule16KError::L1BlockForbiddenOn16K);
                }
                64 * 1024 * 1024 * 1024
            }
        };
        if va.checked_add(len).is_none() || pa.checked_add(len).is_none() {
            return Err(Granule16KError::Unaligned16KAddress);
        }
        for s in self.slots[..self.count].iter().flatten() {
            if s.state != Slot16KState::Retired {
                if va < s.va + s.len && s.va < va + len {
                    return Err(Granule16KError::OverlappingMapping);
                }
                if pa < s.pa + s.len
                    && s.pa < pa + len
                    && matches!(
                        (perm, s.perm),
                        (Perm16K::ReadExec, Perm16K::ReadWrite)
                            | (Perm16K::ReadWrite, Perm16K::ReadExec)
                    )
                {
                    return Err(Granule16KError::MixedPermission16KGranule);
                }
            }
        }
        let idx = if let Some(pos) = self.slots[..self.count]
            .iter()
            .position(|s| matches!(s, Some(m) if m.state == Slot16KState::Retired))
        {
            pos
        } else if self.count < MAX_16K_MAPPINGS {
            let pos = self.count;
            self.count += 1;
            pos
        } else {
            return Err(Granule16KError::CapacityExceeded);
        };
        let gen_id = self.next_gen;
        self.next_gen = self.next_gen.saturating_add(1);
        self.slots[idx] = Some(Mapping16KSlot {
            va,
            pa,
            len,
            level,
            perm,
            gen_id,
            state: Slot16KState::Active,
        });
        Ok(gen_id)
    }

    /// Map a range spanning multiple `16 KiB` granules as individual split L3 pages (`fos-zshh`).
    pub fn map_split_range(
        &mut self,
        va_start: u64,
        pa_start: u64,
        len: u64,
        perm: Perm16K,
    ) -> Result<usize, Granule16KError> {
        if len == 0
            || !va_start.is_multiple_of(GRANULE_16K_BYTES)
            || !pa_start.is_multiple_of(GRANULE_16K_BYTES)
            || !len.is_multiple_of(GRANULE_16K_BYTES)
            || va_start.checked_add(len).is_none()
            || pa_start.checked_add(len).is_none()
        {
            return Err(Granule16KError::Unaligned16KAddress);
        }
        let pages_u64 = len / GRANULE_16K_BYTES;
        let retired = self.slots[..self.count]
            .iter()
            .filter(|s| matches!(s, Some(m) if m.state == Slot16KState::Retired))
            .count();
        let available = (MAX_16K_MAPPINGS - self.count) + retired;
        if pages_u64 > available as u64 {
            return Err(Granule16KError::CapacityExceeded);
        }
        let pages = pages_u64 as usize;
        // Pre-check VA overlap and PA W^X aliasing across every page before mutating.
        for s in self.slots[..self.count].iter().flatten() {
            if s.state != Slot16KState::Retired {
                if va_start < s.va + s.len && s.va < va_start + len {
                    return Err(Granule16KError::OverlappingMapping);
                }
                if pa_start < s.pa + s.len
                    && s.pa < pa_start + len
                    && matches!(
                        (perm, s.perm),
                        (Perm16K::ReadExec, Perm16K::ReadWrite)
                            | (Perm16K::ReadWrite, Perm16K::ReadExec)
                    )
                {
                    return Err(Granule16KError::MixedPermission16KGranule);
                }
            }
        }
        for i in 0..pages {
            let off = (i as u64) * GRANULE_16K_BYTES;
            self.map(
                va_start + off,
                pa_start + off,
                BlockLevel16K::L3Page16K,
                perm,
            )?;
        }
        Ok(pages)
    }

    /// Translate an arbitrary address through active 16 KiB / 32 MiB mappings.
    pub fn translate(&self, va: u64) -> Option<(u64, Perm16K)> {
        for s in self.slots[..self.count].iter().flatten() {
            if s.state == Slot16KState::Active && va >= s.va && va < s.va + s.len {
                return Some((s.pa + (va - s.va), s.perm));
            }
        }
        None
    }

    pub fn begin_unmap(&mut self, va: u64) -> Result<Granule16KRetirementToken, Granule16KError> {
        for s in self.slots[..self.count].iter_mut().flatten() {
            if s.state == Slot16KState::Active && s.va == va {
                s.state = Slot16KState::PendingInvalidation { invalidated: false };
                return Ok(Granule16KRetirementToken {
                    va: s.va,
                    pa: s.pa,
                    len: s.len,
                    gen_id: s.gen_id,
                });
            }
        }
        Err(Granule16KError::MappingNotFound)
    }

    pub fn complete_invalidation(
        &mut self,
        token: &Granule16KRetirementToken,
    ) -> Result<(), Granule16KError> {
        for s in self.slots[..self.count].iter_mut().flatten() {
            if s.va == token.va
                && s.pa == token.pa
                && s.len == token.len
                && s.gen_id == token.gen_id
                && matches!(s.state, Slot16KState::PendingInvalidation { .. })
            {
                s.state = Slot16KState::PendingInvalidation { invalidated: true };
                return Ok(());
            }
        }
        Err(Granule16KError::StaleRetirementToken)
    }

    pub fn retire(&mut self, token: Granule16KRetirementToken) -> Result<u64, Granule16KError> {
        for s in self.slots[..self.count].iter_mut().flatten() {
            if s.va == token.va
                && s.pa == token.pa
                && s.len == token.len
                && s.gen_id == token.gen_id
            {
                return match s.state {
                    Slot16KState::PendingInvalidation { invalidated: true } => {
                        s.state = Slot16KState::Retired;
                        Ok(s.pa)
                    }
                    Slot16KState::PendingInvalidation { invalidated: false } => {
                        Err(Granule16KError::PendingTlbInvalidation)
                    }
                    _ => Err(Granule16KError::StaleRetirementToken),
                };
            }
        }
        Err(Granule16KError::StaleRetirementToken)
    }

    pub fn verify_invariants(&self) -> Result<(), &'static str> {
        for (i, slot_opt) in self.slots[..self.count].iter().enumerate() {
            let Some(s) = slot_opt else { continue };
            if s.state == Slot16KState::Retired {
                continue;
            }
            if s.level == BlockLevel16K::L1BlockForbidden {
                return Err("forbidden L1 block present in baseline 16 KiB table");
            }
            let req_align = match s.level {
                BlockLevel16K::L3Page16K => GRANULE_16K_BYTES,
                BlockLevel16K::L2Block32M => L2_BLOCK_32M_BYTES,
                BlockLevel16K::L1BlockForbidden => unreachable!(),
            };
            if s.len != req_align
                || !s.va.is_multiple_of(req_align)
                || !s.pa.is_multiple_of(req_align)
                || s.va.checked_add(s.len).is_none()
                || s.pa.checked_add(s.len).is_none()
            {
                return Err("misaligned or overflowing mapping in 16 KiB table");
            }
            for other in self.slots[(i + 1)..self.count].iter().flatten() {
                if other.state != Slot16KState::Retired {
                    if s.va < other.va + other.len && other.va < s.va + s.len {
                        return Err("overlapping non-retired mappings in 16 KiB table");
                    }
                    if s.pa < other.pa + other.len
                        && other.pa < s.pa + s.len
                        && matches!(
                            (s.perm, other.perm),
                            (Perm16K::ReadExec, Perm16K::ReadWrite)
                                | (Perm16K::ReadWrite, Perm16K::ReadExec)
                        )
                    {
                        return Err("physical W^X alias across non-retired 16 KiB mappings");
                    }
                }
            }
        }
        Ok(())
    }
}

impl Default for Granule16KTable {
    fn default() -> Self {
        Self::new()
    }
}

/// 4 KiB-aligned ELF `PT_LOAD` segment evaluated on a 16 KiB host platform (`fos-ypox`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSegment4K {
    pub vaddr: u64,
    pub len: u64,
    pub perm: Perm16K,
    pub relocatable_private_copy_ok: bool,
}

/// Policy chosen when 4 KiB `RX` and `RW` ELF segments share a single 16 KiB host granule (`fos-ypox`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elf16KPolicy {
    RejectBeforeAccess,
    SplitPrivateCopiesOrReject,
    RouteTo4KVesselIfNeeded,
}

/// Qualified admission outcome for a 4 KiB ELF on a 16 KiB host (`fos-ypox`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Elf16KDecision {
    /// No 16 KiB granule mixes executable and writable permissions; direct 16 KiB map is safe.
    AdmittedDirect16K { host_granules: usize },
    /// Conflicting segments split onto disjoint 16 KiB host granules (zero W+X alias).
    IsolatedSplit16K {
        host_granules: usize,
        split_copies: usize,
    },
    /// Non-relocatable conflicting binary routed to a 4 KiB Vessel microVM (§14 / DEC-28).
    RoutedTo4KVessel,
    /// Seeded-defect-only invalid outcome: mixed W+X 16 KiB frame (caught by invariant verifier!).
    UnsafeMixedWxGranule,
}

/// Evaluate a 4 KiB-aligned ELF layout against a 16 KiB host granule (`fos-ypox`, `FOS-INV-11`).
pub fn admit_4k_elf_on_16k(
    segments: &[ElfSegment4K],
    policy: Elf16KPolicy,
    defect: Seeded16KDefect,
) -> Result<Elf16KDecision, Granule16KError> {
    if segments.is_empty() {
        return Err(Granule16KError::InvalidElfSegment);
    }
    for seg in segments {
        if seg.len == 0
            || !seg.vaddr.is_multiple_of(LEGACY_4K_BYTES)
            || !seg.len.is_multiple_of(LEGACY_4K_BYTES)
            || seg.vaddr.checked_add(seg.len).is_none()
        {
            return Err(Granule16KError::InvalidElfSegment);
        }
    }

    // Check every pair of segments for overlap or a shared 16 KiB host granule with conflicting RX vs RW perms.
    let mut mixed_granules = 0usize;
    let mut all_conflicting_relocatable = true;
    for (i, &a) in segments.iter().enumerate() {
        let a_g_start = a.vaddr / GRANULE_16K_BYTES;
        let a_g_end = (a.vaddr + a.len - 1) / GRANULE_16K_BYTES;
        for &b in &segments[(i + 1)..] {
            if a.vaddr < b.vaddr + b.len && b.vaddr < a.vaddr + a.len {
                return Err(Granule16KError::InvalidElfSegment);
            }
            let b_g_start = b.vaddr / GRANULE_16K_BYTES;
            let b_g_end = (b.vaddr + b.len - 1) / GRANULE_16K_BYTES;
            let shares_16k = a_g_start <= b_g_end && b_g_start <= a_g_end;
            let mixes_wx = (a.perm == Perm16K::ReadExec && b.perm == Perm16K::ReadWrite)
                || (a.perm == Perm16K::ReadWrite && b.perm == Perm16K::ReadExec);
            if shares_16k && mixes_wx {
                mixed_granules += 1;
                if !a.relocatable_private_copy_ok || !b.relocatable_private_copy_ok {
                    all_conflicting_relocatable = false;
                }
            }
        }
    }

    if mixed_granules == 0 {
        return Ok(Elf16KDecision::AdmittedDirect16K {
            host_granules: segments.len(),
        });
    }
    if defect == Seeded16KDefect::AllowMixedPermission16KFrame {
        return Ok(Elf16KDecision::UnsafeMixedWxGranule);
    }
    match policy {
        Elf16KPolicy::RejectBeforeAccess => Err(Granule16KError::MixedPermission16KGranule),
        Elf16KPolicy::SplitPrivateCopiesOrReject => {
            if all_conflicting_relocatable {
                Ok(Elf16KDecision::IsolatedSplit16K {
                    host_granules: segments.len() + mixed_granules,
                    split_copies: mixed_granules,
                })
            } else {
                Err(Granule16KError::MixedPermission16KGranule)
            }
        }
        Elf16KPolicy::RouteTo4KVesselIfNeeded => Ok(Elf16KDecision::RoutedTo4KVessel),
    }
}

/// Verify that an [`Elf16KDecision`] never exposes a mixed-permission frame (`FOS-INV-11`).
pub const fn verify_elf16k_decision(decision: Elf16KDecision) -> Result<(), &'static str> {
    match decision {
        Elf16KDecision::UnsafeMixedWxGranule => {
            Err("mixed writable+executable 16 KiB ELF granule exposed (FOS-INV-11)")
        }
        _ => Ok(()),
    }
}

/// Reserved 16 KiB firmware extent preserved across handoff retries (`fos-eaj1`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reserved16KExtent {
    pub base: u64,
    pub len: u64,
    pub tag: u16,
}

impl Reserved16KExtent {
    const EMPTY: Self = Self {
        base: 0,
        len: 0,
        tag: 0,
    };
}

/// Versioned firmware handoff map preserving only the accepted generation and reserved 16 KiB extents (`fos-eaj1`).
pub struct Handoff16KMap {
    defect: Seeded16KDefect,
    accepted_gen: u64,
    accepted_extents: [Reserved16KExtent; MAX_16K_EXTENTS],
    accepted_count: usize,
    staged_gen: Option<u64>,
    staged_extents: [Reserved16KExtent; MAX_16K_EXTENTS],
    staged_count: usize,
}

impl Handoff16KMap {
    pub const fn new() -> Self {
        Self::with_seeded_defect(Seeded16KDefect::None)
    }

    pub const fn with_seeded_defect(defect: Seeded16KDefect) -> Self {
        Self {
            defect,
            accepted_gen: 0,
            accepted_extents: [Reserved16KExtent::EMPTY; MAX_16K_EXTENTS],
            accepted_count: 0,
            staged_gen: None,
            staged_extents: [Reserved16KExtent::EMPTY; MAX_16K_EXTENTS],
            staged_count: 0,
        }
    }

    pub const fn accepted_generation(&self) -> u64 {
        self.accepted_gen
    }

    pub fn accepted_extents(&self) -> &[Reserved16KExtent] {
        &self.accepted_extents[..self.accepted_count]
    }

    /// Stage a candidate retry firmware handoff map, validating 16 KiB alignment and non-overlap.
    pub fn stage_retry(
        &mut self,
        generation: u64,
        extents: &[Reserved16KExtent],
    ) -> Result<(), Granule16KError> {
        if generation <= self.accepted_gen {
            return Err(Granule16KError::StaleHandoffGeneration);
        }
        if extents.len() > MAX_16K_EXTENTS {
            return Err(Granule16KError::CapacityExceeded);
        }
        for (i, &e) in extents.iter().enumerate() {
            if e.len == 0
                || !e.base.is_multiple_of(GRANULE_16K_BYTES)
                || !e.len.is_multiple_of(GRANULE_16K_BYTES)
                || e.base.checked_add(e.len).is_none()
            {
                return Err(Granule16KError::InvalidReservedExtent);
            }
            for &other in &extents[(i + 1)..] {
                if e.base < other.base + other.len && other.base < e.base + e.len {
                    return Err(Granule16KError::InvalidReservedExtent);
                }
            }
        }
        // Every previously accepted reserved 16 KiB extent must remain covered (preserved) in the retry!
        for prev in &self.accepted_extents[..self.accepted_count] {
            let preserved = extents
                .iter()
                .any(|e| e.base <= prev.base && e.base + e.len >= prev.base + prev.len);
            if !preserved {
                return Err(Granule16KError::InvalidReservedExtent);
            }
        }
        self.staged_gen = Some(generation);
        self.staged_count = extents.len();
        self.staged_extents[..extents.len()].copy_from_slice(extents);
        Ok(())
    }

    pub fn accept_staged(&mut self) -> Result<u64, Granule16KError> {
        let Some(gen_id) = self.staged_gen.take() else {
            return Err(Granule16KError::NoStagedHandoff);
        };
        self.accepted_gen = gen_id;
        self.accepted_count = self.staged_count;
        self.accepted_extents[..self.staged_count]
            .copy_from_slice(&self.staged_extents[..self.staged_count]);
        self.staged_count = 0;
        Ok(gen_id)
    }

    pub fn reject_staged(&mut self) -> Result<(), Granule16KError> {
        let Some(gen_id) = self.staged_gen.take() else {
            return Err(Granule16KError::NoStagedHandoff);
        };
        if self.defect == Seeded16KDefect::RetainRejectedHandoffGeneration {
            self.accepted_gen = gen_id;
            self.accepted_count = self.staged_count;
            self.accepted_extents[..self.staged_count]
                .copy_from_slice(&self.staged_extents[..self.staged_count]);
        }
        self.staged_count = 0;
        Ok(())
    }
}

impl Default for Handoff16KMap {
    fn default() -> Self {
        Self::new()
    }
}

/// Subpage BAR & TPM locality mediator inside a shared 16 KiB granule (`fos-iwm4`, §11.10).
pub struct SubpageBarMediator {
    defect: Seeded16KDefect,
    permitted_offset: usize,
    permitted_len: usize,
    permitted_locality: u8,
    backing_page: [u8; 256],
}

impl SubpageBarMediator {
    /// Construct a mediator permitting `[permitted_offset, permitted_offset + permitted_len)`
    /// inside a simulated 16 KiB register window (modeled over a 256-byte window slice).
    pub fn new(
        permitted_offset: usize,
        permitted_len: usize,
        permitted_locality: u8,
        adjacent_sentinel: u8,
        defect: Seeded16KDefect,
    ) -> Self {
        let mut backing_page = [adjacent_sentinel; 256];
        let end = permitted_offset.saturating_add(permitted_len).min(256);
        for b in &mut backing_page[permitted_offset.min(256)..end] {
            *b = 0;
        }
        Self {
            defect,
            permitted_offset,
            permitted_len,
            permitted_locality,
            backing_page,
        }
    }

    pub fn mediated_write(
        &mut self,
        locality: u8,
        offset: usize,
        width: usize,
        val: u32,
    ) -> Result<(), Granule16KError> {
        self.validate_access(locality, offset, width)?;
        let bytes = val.to_le_bytes();
        self.backing_page[offset..offset + width].copy_from_slice(&bytes[..width]);
        Ok(())
    }

    pub fn mediated_read(
        &self,
        locality: u8,
        offset: usize,
        width: usize,
    ) -> Result<u32, Granule16KError> {
        if let Err(err) = self.validate_access(locality, offset, width) {
            if self.defect == Seeded16KDefect::ExposeAdjacentRegisterOnCrossingAccess
                && err == Granule16KError::SubpageAccessCrossesBarRange
                && matches!(width, 1 | 2 | 4)
                && offset
                    .checked_add(width)
                    .is_some_and(|end| end <= self.backing_page.len())
            {
                let mut buf = [0u8; 4];
                buf[..width].copy_from_slice(&self.backing_page[offset..offset + width]);
                return Ok(u32::from_le_bytes(buf));
            }
            return Err(err);
        }
        let mut buf = [0u8; 4];
        buf[..width].copy_from_slice(&self.backing_page[offset..offset + width]);
        Ok(u32::from_le_bytes(buf))
    }

    pub fn raw_adjacent_byte_for_oracle(&self, offset: usize) -> Option<u8> {
        self.backing_page.get(offset).copied()
    }

    fn validate_access(
        &self,
        locality: u8,
        offset: usize,
        width: usize,
    ) -> Result<(), Granule16KError> {
        if locality != self.permitted_locality {
            return Err(Granule16KError::ForbiddenLocality);
        }
        if !matches!(width, 1 | 2 | 4) || !offset.is_multiple_of(width) {
            return Err(Granule16KError::InvalidAccessWidth);
        }
        let Some(end) = offset.checked_add(width) else {
            return Err(Granule16KError::SubpageAccessCrossesBarRange);
        };
        let bar_end = self.permitted_offset.saturating_add(self.permitted_len);
        if offset < self.permitted_offset || end > bar_end || end > self.backing_page.len() {
            return Err(Granule16KError::SubpageAccessCrossesBarRange);
        }
        Ok(())
    }
}

/// Heterogeneous core cluster classification for Apple Silicon (`fos-33nn`, §30.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreClusterKind {
    Performance,
    Efficiency,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct CpuSlot16K {
    cluster: CoreClusterKind,
    joined: bool,
    timer_irq_seen: bool,
    last_clock_ns: u64,
}

/// Snapshot of actual participating CPUs and clocks (`fos-33nn`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TopologyClockRecord {
    pub configured_cpus: usize,
    pub participating_mask: u32,
    pub participating_p_cores: usize,
    pub participating_e_cores: usize,
    pub delayed_mask: u32,
    pub max_observed_clock_ns: u64,
}

/// Heterogeneous topology and timer tracker reporting strictly actual participating CPUs (`fos-33nn`).
pub struct HeterogeneousTopology16K {
    defect: Seeded16KDefect,
    cpus: [Option<CpuSlot16K>; MAX_HETERO_CPUS],
    count: usize,
}

impl HeterogeneousTopology16K {
    pub const fn new() -> Self {
        Self::with_seeded_defect(Seeded16KDefect::None)
    }

    pub const fn with_seeded_defect(defect: Seeded16KDefect) -> Self {
        Self {
            defect,
            cpus: [None; MAX_HETERO_CPUS],
            count: 0,
        }
    }

    pub fn add_cpu(&mut self, cluster: CoreClusterKind) -> Result<usize, Granule16KError> {
        if self.count >= MAX_HETERO_CPUS {
            return Err(Granule16KError::CapacityExceeded);
        }
        let id = self.count;
        self.cpus[id] = Some(CpuSlot16K {
            cluster,
            joined: false,
            timer_irq_seen: false,
            last_clock_ns: 0,
        });
        self.count += 1;
        Ok(id)
    }

    pub fn record_cpu_join_and_timer(
        &mut self,
        cpu: usize,
        clock_ns: u64,
    ) -> Result<(), Granule16KError> {
        let Some(slot) = self.cpus.get_mut(cpu).and_then(Option::as_mut) else {
            return Err(Granule16KError::CpuOutOfRange);
        };
        slot.joined = true;
        slot.timer_irq_seen = true;
        slot.last_clock_ns = slot.last_clock_ns.max(clock_ns);
        Ok(())
    }

    pub fn require_participating(&self, cpu: usize) -> Result<CoreClusterKind, Granule16KError> {
        let Some(slot) = self.cpus.get(cpu).and_then(|s| *s) else {
            return Err(Granule16KError::CpuOutOfRange);
        };
        if slot.joined && slot.timer_irq_seen {
            Ok(slot.cluster)
        } else {
            Err(Granule16KError::DelayedCpuNotParticipating)
        }
    }

    pub fn snapshot(&self) -> TopologyClockRecord {
        let mut participating_mask = 0u32;
        let mut delayed_mask = 0u32;
        let mut p_cores = 0usize;
        let mut e_cores = 0usize;
        let mut max_clock = 0u64;
        for (i, slot_opt) in self.cpus.iter().enumerate().take(self.count) {
            let Some(slot) = *slot_opt else { continue };
            let actually_active = slot.joined && slot.timer_irq_seen;
            let reported_active =
                actually_active || self.defect == Seeded16KDefect::FabricateDelayedCpuParticipation;
            if reported_active {
                participating_mask |= 1u32 << i;
                match slot.cluster {
                    CoreClusterKind::Performance => p_cores += 1,
                    CoreClusterKind::Efficiency => e_cores += 1,
                }
                max_clock = max_clock.max(slot.last_clock_ns);
            } else {
                delayed_mask |= 1u32 << i;
            }
        }
        TopologyClockRecord {
            configured_cpus: self.count,
            participating_mask,
            participating_p_cores: p_cores,
            participating_e_cores: e_cores,
            delayed_mask,
            max_observed_clock_ns: max_clock,
        }
    }

    pub fn verify_snapshot(&self, rec: TopologyClockRecord) -> Result<(), &'static str> {
        if rec.configured_cpus != self.count {
            return Err("topology record configured_cpus disagrees with actual CPU count");
        }
        if (rec.participating_mask & rec.delayed_mask) != 0 {
            return Err("topology record marks a CPU both participating and delayed");
        }
        let mut expected_p = 0usize;
        let mut expected_e = 0usize;
        let mut expected_delayed = 0u32;
        for (i, slot_opt) in self.cpus.iter().enumerate().take(self.count) {
            let Some(slot) = *slot_opt else { continue };
            let active = slot.joined && slot.timer_irq_seen;
            let bit = 1u32 << i;
            if active != ((rec.participating_mask & bit) != 0) {
                return Err("topology record disagrees with actual participating CPUs");
            }
            if active {
                match slot.cluster {
                    CoreClusterKind::Performance => expected_p += 1,
                    CoreClusterKind::Efficiency => expected_e += 1,
                }
            } else {
                expected_delayed |= bit;
            }
        }
        if rec.delayed_mask != expected_delayed {
            return Err("topology record delayed_mask disagrees with actual delayed CPUs");
        }
        if rec.participating_p_cores != expected_p || rec.participating_e_cores != expected_e {
            return Err("topology record cluster core counts disagree with participating CPUs");
        }
        Ok(())
    }
}

impl Default for HeterogeneousTopology16K {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Clone, Copy)]
struct DartMapping {
    iova: u64,
    len: u64,
    writable: bool,
}

/// Apple DART 16 KiB device isolation harness with neighboring sentinel guard (`fos-zjfz`, `FOS-INV-24`).
pub struct AppleDartHarness {
    defect: Seeded16KDefect,
    mappings: [Option<DartMapping>; MAX_DART_MAPPINGS],
    count: usize,
    neighbor_sentinel_addr: u64,
    neighbor_sentinel_value: u64,
    faults: u32,
}

impl AppleDartHarness {
    pub const fn new(
        neighbor_sentinel_addr: u64,
        neighbor_sentinel_value: u64,
        defect: Seeded16KDefect,
    ) -> Self {
        Self {
            defect,
            mappings: [None; MAX_DART_MAPPINGS],
            count: 0,
            neighbor_sentinel_addr,
            neighbor_sentinel_value,
            faults: 0,
        }
    }

    pub fn admit_16k_mapping(
        &mut self,
        iova: u64,
        len: u64,
        writable: bool,
    ) -> Result<(), Granule16KError> {
        if len == 0
            || !iova.is_multiple_of(GRANULE_16K_BYTES)
            || !len.is_multiple_of(GRANULE_16K_BYTES)
            || iova.checked_add(len).is_none()
        {
            return Err(Granule16KError::Unaligned16KAddress);
        }
        let sentinel_granule = self.neighbor_sentinel_addr & !(GRANULE_16K_BYTES - 1);
        let sentinel_granule_end = sentinel_granule.saturating_add(GRANULE_16K_BYTES);
        if iova < sentinel_granule_end && sentinel_granule < iova + len {
            return Err(Granule16KError::OverlappingMapping);
        }
        for m in self.mappings[..self.count].iter().flatten() {
            if iova < m.iova + m.len && m.iova < iova + len {
                return Err(Granule16KError::OverlappingMapping);
            }
        }
        if self.count >= MAX_DART_MAPPINGS {
            return Err(Granule16KError::CapacityExceeded);
        }
        self.mappings[self.count] = Some(DartMapping {
            iova,
            len,
            writable,
        });
        self.count += 1;
        Ok(())
    }

    pub fn device_read(&mut self, iova: u64, len: u64) -> Result<(), Granule16KError> {
        let end = iova
            .checked_add(len)
            .filter(|_| len > 0)
            .ok_or(Granule16KError::OutsideAdmittedDartMapping)?;
        for m in self.mappings[..self.count].iter().flatten() {
            if iova >= m.iova && end <= m.iova + m.len {
                return Ok(());
            }
        }
        self.faults = self.faults.saturating_add(1);
        Err(Granule16KError::OutsideAdmittedDartMapping)
    }

    pub fn device_write(
        &mut self,
        iova: u64,
        len: u64,
        payload: u64,
    ) -> Result<(), Granule16KError> {
        let end = iova
            .checked_add(len)
            .filter(|_| len > 0)
            .ok_or(Granule16KError::OutsideAdmittedDartMapping)?;
        for m in self.mappings[..self.count].iter().flatten() {
            if m.writable && iova >= m.iova && end <= m.iova + m.len {
                return Ok(());
            }
        }
        self.faults = self.faults.saturating_add(1);
        if self.defect == Seeded16KDefect::AllowOutOfBoundsDartWrite
            && self.neighbor_sentinel_addr >= iova
            && self.neighbor_sentinel_addr < end
        {
            self.neighbor_sentinel_value = payload;
            return Ok(());
        }
        Err(Granule16KError::OutsideAdmittedDartMapping)
    }

    pub const fn neighbor_sentinel(&self) -> u64 {
        self.neighbor_sentinel_value
    }

    pub const fn fault_count(&self) -> u32 {
        self.faults
    }
}

/// Separate cell verdict report for repeated Apple Silicon G5 runs (`fos-844r`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct G5MatrixVerdict {
    pub app_passed: bool,
    pub recovery_passed: bool,
    pub g3_workloads_complete: bool,
    pub missing_g3_workload_mask: u32,
    pub overall_passed: bool,
}

/// Reconcile native application, recovery, and G3 workload cells independently (`fos-844r`).
pub const fn evaluate_g5_workload_matrix(
    required_app_mask: u32,
    observed_app_mask: u32,
    required_recovery_mask: u32,
    observed_recovery_mask: u32,
    required_g3_workload_mask: u32,
    observed_g3_workload_mask: u32,
    defect: Seeded16KDefect,
) -> G5MatrixVerdict {
    let app_passed =
        required_app_mask != 0 && (observed_app_mask & required_app_mask) == required_app_mask;
    let recovery_passed = required_recovery_mask != 0
        && (observed_recovery_mask & required_recovery_mask) == required_recovery_mask;
    let missing_g3 = required_g3_workload_mask & !observed_g3_workload_mask;
    let g3_complete = required_g3_workload_mask != 0 && missing_g3 == 0;
    let overall_passed = match defect {
        Seeded16KDefect::IgnoreMissingG3WorkloadCell => app_passed && recovery_passed,
        _ => app_passed && recovery_passed && g3_complete,
    };
    G5MatrixVerdict {
        app_passed,
        recovery_passed,
        g3_workloads_complete: g3_complete,
        missing_g3_workload_mask: missing_g3,
        overall_passed,
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn granule16k_rejects_physical_wx_aliasing_until_retired() {
        let mut tbl = Granule16KTable::new();
        tbl.map(
            0x1_0000,
            0x8_0000,
            BlockLevel16K::L3Page16K,
            Perm16K::ReadWrite,
        )
        .unwrap();
        assert_eq!(
            tbl.map(
                0x2_0000,
                0x8_0000,
                BlockLevel16K::L3Page16K,
                Perm16K::ReadExec
            ),
            Err(Granule16KError::MixedPermission16KGranule)
        );
        // Even while PendingInvalidation (not yet Retired), RX alias stays blocked.
        let tok = tbl.begin_unmap(0x1_0000).unwrap();
        assert_eq!(
            tbl.map_split_range(0x2_0000, 0x8_0000, GRANULE_16K_BYTES, Perm16K::ReadExec),
            Err(Granule16KError::MixedPermission16KGranule)
        );
        tbl.complete_invalidation(&tok).unwrap();
        tbl.retire(tok).unwrap();
        // Once retired, RX mapping on the reclaimed PA succeeds cleanly.
        tbl.map(
            0x2_0000,
            0x8_0000,
            BlockLevel16K::L3Page16K,
            Perm16K::ReadExec,
        )
        .unwrap();
        assert_eq!(tbl.verify_invariants(), Ok(()));
    }
}
