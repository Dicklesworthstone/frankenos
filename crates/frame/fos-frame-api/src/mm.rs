//! `FRM.04` (`fos-vxx35`, `fos-a1jl`, `fos-8yod`, `docs/spec/memory.md`):
//! Safe `#![no_std]` typed physical frame accounting, fallible size-class slab heap
//! with per-CPU magazines, hot-path zero-allocation probe (§9.11), and independent
//! `FrameCensusOracle`.
#![forbid(unsafe_code)]

pub const GRANULE_4K: u64 = 4096;
pub const GRANULE_16K: u64 = 16384;
/// Backend-selected architectural page size (Plan §6.9, DEC-28).
#[cfg(feature = "page-16k")]
pub const PAGE_SIZE: u64 = GRANULE_16K;
#[cfg(not(feature = "page-16k"))]
pub const PAGE_SIZE: u64 = GRANULE_4K;

/// Size classes for 4 KiB pages (§9.11, `docs/spec/memory.md`).
pub const SLAB_CLASSES: [usize; 8] = [16, 32, 64, 128, 256, 512, 1024, 2048];
pub const SLAB_CLASS_COUNT: usize = SLAB_CLASSES.len();
pub const MAX_SLAB_PAGES: usize = 64;
pub const MAX_MAGAZINE_CPUS: usize = 8;
pub const MAGAZINE_DEPTH: usize = 16;
pub const MAX_POOL_FRAMES: usize = 1024;
const MAX_SLOTS_PER_SLAB: usize = 256; // 4096 / 16 = 256

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmError {
    InvalidGranule,
    InvalidRange,
    DuplicateConventionalRange,
    ReservedBootOverlap,
    NoUsableFrames,
    OutOfMemory,
    SlabTableFull,
    InvalidCpu,
    InvalidSize,
    SizeTooLarge,
    InvalidHandle,
    DoubleFree,
    StaleToken,
    FrameStillMapped,
    AllocationForbidden,
    InjectedRefillFailure,
}

/// Typed physical frame ownership kind (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameKind {
    Untyped,
    Anon,
    PageTable,
    Dma,
    Sealed,
    Guest,
}

/// Firmware memory-map classification used during boot accounting (`fos-a1jl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryRangeKind {
    Conventional,
    BootUsed,
    Reserved,
    Loader,
    Runtime,
    Mmio,
    NonWb,
}

impl MemoryRangeKind {
    pub const fn is_reserved_like(self) -> bool {
        matches!(
            self,
            Self::Reserved | Self::Loader | Self::Runtime | Self::Mmio | Self::NonWb
        )
    }
}

/// Page-aligned half-open physical range `[start, end)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PhysicalRange {
    pub start: u64,
    pub end: u64,
    pub kind: MemoryRangeKind,
}

/// Disjoint per-frame accounting summary (`fos-a1jl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeReport {
    pub total_unique_frames: usize,
    pub free_frames: usize,
    pub reserved_frames: usize,
    pub boot_frames: usize,
    pub excluded_overlap_frames: usize,
}

/// Owned, generation-checked token for one physical frame (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameToken {
    pub index: usize,
    pub phys_addr: u64,
    pub granule: u64,
    pub kind: FrameKind,
    pub generation: u32,
}

/// Frame backing trait implemented by `TypedFramePool` (lab/Miri) and wrappable
/// around live `fos-frame-mm::BootFrames` in freestanding UEFI guests.
pub trait FrameSource {
    fn granule(&self) -> u64;
    fn alloc_frame(&mut self, kind: FrameKind) -> Result<FrameToken, MmError>;
    fn release_frame(&mut self, token: FrameToken) -> Result<(), MmError>;
    fn available_frames(&self) -> usize;
    fn total_frames(&self) -> usize;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameSlotState {
    Absent,
    Reserved,
    BootUsed,
    Free {
        generation: u32,
    },
    Allocated {
        kind: FrameKind,
        generation: u32,
        zeroed: bool,
        mapped: bool,
    },
    Quarantined {
        generation: u32,
    },
}

/// Deterministic, `#![no_std]` typed physical frame pool enforcing disjoint range
/// admission (`fos-a1jl`), zeroing on kind change (§6.2), and TLB/DMA quarantine (`FOS-INV-27`).
pub struct TypedFramePool {
    base: u64,
    granule: u64,
    slots: [FrameSlotState; MAX_POOL_FRAMES],
    total_managed: usize,
    available: usize,
    quarantined: usize,
    reserved_count: usize,
    boot_count: usize,
}

impl TypedFramePool {
    /// Admit firmware ranges with strict fail-closed rejection when any `Reserved`-like
    /// range overlaps a `BootUsed` allocation (`fos-a1jl`), while carving `Reserved` and
    /// `BootUsed` out of `Conventional` RAM so every frame is accounted for exactly once.
    pub fn from_firmware_ranges(
        base: u64,
        granule: u64,
        ranges: &[PhysicalRange],
        reject_reserved_boot_overlap: bool,
    ) -> Result<(Self, RangeReport), MmError> {
        if granule != GRANULE_4K && granule != GRANULE_16K {
            return Err(MmError::InvalidGranule);
        }
        if !base.is_multiple_of(granule) {
            return Err(MmError::InvalidRange);
        }
        let window_bytes = granule
            .checked_mul(MAX_POOL_FRAMES as u64)
            .ok_or(MmError::InvalidRange)?;
        let window_end = base
            .checked_add(window_bytes)
            .ok_or(MmError::InvalidRange)?;

        // Track per-frame presence masks across the 3 logical classes to detect overlaps cleanly.
        let mut seen_conv = [false; MAX_POOL_FRAMES];
        let mut seen_boot = [false; MAX_POOL_FRAMES];
        let mut seen_reserved = [false; MAX_POOL_FRAMES];

        for &r in ranges {
            if r.start >= r.end
                || !r.start.is_multiple_of(granule)
                || !r.end.is_multiple_of(granule)
            {
                return Err(MmError::InvalidRange);
            }
            let clamped_start = r.start.max(base);
            let clamped_end = r.end.min(window_end);
            if clamped_start >= clamped_end {
                continue;
            }
            let mut addr = clamped_start;
            while addr < clamped_end {
                let idx = ((addr - base) / granule) as usize;
                match r.kind {
                    MemoryRangeKind::Conventional => {
                        if seen_conv[idx] {
                            return Err(MmError::DuplicateConventionalRange);
                        }
                        seen_conv[idx] = true;
                    }
                    MemoryRangeKind::BootUsed => {
                        seen_boot[idx] = true;
                    }
                    kind if kind.is_reserved_like() => {
                        seen_reserved[idx] = true;
                    }
                    _ => {}
                }
                addr += granule;
            }
        }

        let mut slots = [FrameSlotState::Absent; MAX_POOL_FRAMES];
        let mut free_frames = 0usize;
        let mut reserved_frames = 0usize;
        let mut boot_frames = 0usize;
        let mut excluded_overlap_frames = 0usize;

        for idx in 0..MAX_POOL_FRAMES {
            if seen_reserved[idx] && seen_boot[idx] && reject_reserved_boot_overlap {
                return Err(MmError::ReservedBootOverlap);
            }
            if seen_reserved[idx] {
                slots[idx] = FrameSlotState::Reserved;
                reserved_frames += 1;
                if seen_conv[idx] || seen_boot[idx] {
                    excluded_overlap_frames += 1;
                }
            } else if seen_boot[idx] {
                slots[idx] = FrameSlotState::BootUsed;
                boot_frames += 1;
                if seen_conv[idx] {
                    excluded_overlap_frames += 1;
                }
            } else if seen_conv[idx] {
                slots[idx] = FrameSlotState::Free { generation: 1 };
                free_frames += 1;
            }
        }

        if free_frames == 0 {
            return Err(MmError::NoUsableFrames);
        }

        let total_unique_frames = free_frames + reserved_frames + boot_frames;
        let report = RangeReport {
            total_unique_frames,
            free_frames,
            reserved_frames,
            boot_frames,
            excluded_overlap_frames,
        };
        let pool = Self {
            base,
            granule,
            slots,
            total_managed: free_frames,
            available: free_frames,
            quarantined: 0,
            reserved_count: reserved_frames,
            boot_count: boot_frames,
        };
        Ok((pool, report))
    }

    pub const fn base(&self) -> u64 {
        self.base
    }

    pub const fn slots(&self) -> &[FrameSlotState; MAX_POOL_FRAMES] {
        &self.slots
    }

    pub const fn quarantined_frames(&self) -> usize {
        self.quarantined
    }

    pub const fn reserved_frames(&self) -> usize {
        self.reserved_count
    }

    pub const fn boot_frames(&self) -> usize {
        self.boot_count
    }

    fn matches_token(
        &self,
        token: &FrameToken,
        expected_kind: FrameKind,
        expected_gen: u32,
    ) -> bool {
        token.kind == expected_kind
            && token.generation == expected_gen
            && token.granule == self.granule
            && token.phys_addr
                == self
                    .base
                    .saturating_add((token.index as u64).saturating_mul(self.granule))
    }

    /// Mark an allocated frame as CPU-mapped or DMA-pinned so release enforces
    /// quarantine until `ack_shootdown` retires all stale translations (`FOS-INV-27`).
    pub fn mark_mapped(&mut self, token: &FrameToken) -> Result<(), MmError> {
        let Some(&slot) = self.slots.get(token.index) else {
            return Err(MmError::StaleToken);
        };
        match slot {
            FrameSlotState::Allocated {
                kind, generation, ..
            } if self.matches_token(token, kind, generation) => {
                if let FrameSlotState::Allocated { mapped, .. } = &mut self.slots[token.index] {
                    *mapped = true;
                }
                Ok(())
            }
            _ => Err(MmError::StaleToken),
        }
    }

    /// Retype an unmapped frame safely after zeroing (§6.2).
    pub fn retype_frame(
        &mut self,
        token: &mut FrameToken,
        new_kind: FrameKind,
    ) -> Result<(), MmError> {
        let Some(&slot) = self.slots.get(token.index) else {
            return Err(MmError::StaleToken);
        };
        match slot {
            FrameSlotState::Allocated {
                kind,
                generation,
                mapped,
                ..
            } if self.matches_token(token, kind, generation) => {
                if mapped {
                    return Err(MmError::FrameStillMapped);
                }
                let next_gen = generation.checked_add(1).ok_or(MmError::OutOfMemory)?;
                if let FrameSlotState::Allocated {
                    kind: slot_kind,
                    generation: slot_gen,
                    zeroed,
                    ..
                } = &mut self.slots[token.index]
                {
                    *slot_kind = new_kind;
                    *slot_gen = next_gen;
                    *zeroed = true;
                }
                token.kind = new_kind;
                token.generation = next_gen;
                Ok(())
            }
            _ => Err(MmError::StaleToken),
        }
    }

    /// Complete TLB/DMA invalidation on a quarantined frame, making it reusable (`FOS-INV-27`).
    pub fn ack_shootdown(&mut self, index: usize, generation: u32) -> Result<(), MmError> {
        let slot = self.slots.get_mut(index).ok_or(MmError::StaleToken)?;
        match *slot {
            FrameSlotState::Quarantined { generation: qgen } if qgen == generation => {
                self.quarantined -= 1;
                if let Some(next_gen) = qgen.checked_add(1) {
                    *slot = FrameSlotState::Free {
                        generation: next_gen,
                    };
                    self.available += 1;
                } else {
                    // Saturated generation: retire the slot permanently to prevent ABA revival.
                    *slot = FrameSlotState::Reserved;
                    self.total_managed = self.total_managed.saturating_sub(1);
                    self.reserved_count += 1;
                }
                Ok(())
            }
            _ => Err(MmError::StaleToken),
        }
    }

    /// Seeded fault helper for negative oracle tests: corrupts availability count.
    pub fn corrupt_available_for_test(&mut self, forged: usize) {
        self.available = forged;
    }

    /// Seeded fault helper for negative oracle tests: forces a frame into Quarantined.
    pub fn force_quarantine_for_test(&mut self, index: usize) {
        if let Some(slot) = self.slots.get_mut(index)
            && let FrameSlotState::Allocated { generation, .. } = *slot
        {
            *slot = FrameSlotState::Quarantined { generation };
            self.quarantined += 1;
        }
    }

    /// Test helper: sets a live slot's generation counter to `u32::MAX` so callers can
    /// verify ABA-safe permanent retirement and `reserved_count` accounting deterministically.
    pub fn force_saturated_generation_for_test(&mut self, index: usize) {
        if let Some(slot) = self.slots.get_mut(index) {
            match slot {
                FrameSlotState::Free { generation }
                | FrameSlotState::Allocated { generation, .. }
                | FrameSlotState::Quarantined { generation } => *generation = u32::MAX,
                FrameSlotState::Absent | FrameSlotState::Reserved | FrameSlotState::BootUsed => {}
            }
        }
    }
}

impl FrameSource for TypedFramePool {
    fn granule(&self) -> u64 {
        self.granule
    }

    fn alloc_frame(&mut self, kind: FrameKind) -> Result<FrameToken, MmError> {
        for (index, slot) in self.slots.iter_mut().enumerate() {
            if let FrameSlotState::Free { generation } = *slot {
                let Some(next_gen) = generation.checked_add(1) else {
                    *slot = FrameSlotState::Reserved;
                    self.available -= 1;
                    self.total_managed = self.total_managed.saturating_sub(1);
                    self.reserved_count += 1;
                    continue;
                };
                *slot = FrameSlotState::Allocated {
                    kind,
                    generation: next_gen,
                    zeroed: true,
                    mapped: false,
                };
                self.available -= 1;
                return Ok(FrameToken {
                    index,
                    phys_addr: self.base + (index as u64) * self.granule,
                    granule: self.granule,
                    kind,
                    generation: next_gen,
                });
            }
        }
        Err(MmError::OutOfMemory)
    }

    fn release_frame(&mut self, token: FrameToken) -> Result<(), MmError> {
        let Some(&slot) = self.slots.get(token.index) else {
            return Err(MmError::StaleToken);
        };
        match slot {
            FrameSlotState::Allocated {
                kind,
                generation,
                mapped,
                ..
            } if self.matches_token(&token, kind, generation) => {
                if mapped {
                    self.slots[token.index] = FrameSlotState::Quarantined { generation };
                    self.quarantined += 1;
                } else if let Some(next_gen) = generation.checked_add(1) {
                    self.slots[token.index] = FrameSlotState::Free {
                        generation: next_gen,
                    };
                    self.available += 1;
                } else {
                    self.slots[token.index] = FrameSlotState::Reserved;
                    self.total_managed = self.total_managed.saturating_sub(1);
                    self.reserved_count += 1;
                }
                Ok(())
            }
            FrameSlotState::Free { .. } | FrameSlotState::Quarantined { .. } => {
                Err(MmError::DoubleFree)
            }
            _ => Err(MmError::StaleToken),
        }
    }

    fn available_frames(&self) -> usize {
        self.available
    }

    fn total_frames(&self) -> usize {
        self.total_managed
    }
}

/// Fallible heap allocation budget & deterministic refill-fault injector (`fos-8yod`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapBudget {
    remaining_refills: Option<usize>,
    fail_on_refill_attempt: Option<usize>,
    refill_attempts: usize,
}

impl HeapBudget {
    pub const fn unlimited() -> Self {
        Self {
            remaining_refills: None,
            fail_on_refill_attempt: None,
            refill_attempts: 0,
        }
    }

    pub const fn with_refill_limit(limit: usize) -> Self {
        Self {
            remaining_refills: Some(limit),
            fail_on_refill_attempt: None,
            refill_attempts: 0,
        }
    }

    /// Fail specifically on the 1-indexed `nth` slab refill attempt (`fos-8yod`).
    pub const fn fail_on_refill(nth: usize) -> Self {
        Self {
            remaining_refills: None,
            fail_on_refill_attempt: Some(nth),
            refill_attempts: 0,
        }
    }

    pub const fn refill_attempts(&self) -> usize {
        self.refill_attempts
    }

    pub const fn remaining_refills(&self) -> Option<usize> {
        self.remaining_refills
    }

    fn charge_refill(&mut self) -> Result<(), MmError> {
        self.refill_attempts += 1;
        if self.fail_on_refill_attempt == Some(self.refill_attempts) {
            return Err(MmError::InjectedRefillFailure);
        }
        if let Some(rem) = &mut self.remaining_refills {
            if *rem == 0 {
                return Err(MmError::OutOfMemory);
            }
            *rem -= 1;
        }
        Ok(())
    }

    /// Restore a reserved refill unit when backing frame allocation fails so capacity is never lost (`fos-8yod`).
    fn refund_refill(&mut self) {
        if let Some(rem) = &mut self.remaining_refills {
            *rem = rem.saturating_add(1);
        }
    }
}

/// Counting-allocator hot-path probe (§9.11): proves named hot paths allocate zero times.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AllocProbe {
    forbid_depth: u32,
    total_allocs: u64,
    total_refills: u64,
    forbidden_attempts: u64,
}

impl AllocProbe {
    pub const fn new() -> Self {
        Self {
            forbid_depth: 0,
            total_allocs: 0,
            total_refills: 0,
            forbidden_attempts: 0,
        }
    }

    pub fn enter_no_alloc(&mut self) {
        self.forbid_depth = self.forbid_depth.saturating_add(1);
    }

    pub fn exit_no_alloc(&mut self) {
        self.forbid_depth = self.forbid_depth.saturating_sub(1);
    }

    pub const fn total_allocs(&self) -> u64 {
        self.total_allocs
    }

    pub const fn total_refills(&self) -> u64 {
        self.total_refills
    }

    pub const fn forbidden_attempts(&self) -> u64 {
        self.forbidden_attempts
    }
}

/// Generation-checked slab object handle returned by `KernelSlabHeap::alloc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabHandle {
    pub class_idx: u8,
    pub slab_idx: u16,
    pub slot_idx: u16,
    pub generation: u32,
    pub byte_len: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlabPage {
    pub backing: FrameToken,
    pub class_idx: u8,
    pub slot_count: u16,
    pub in_use: u16,
    pub generation: u32,
    pub published: bool,
    allocated_bitmap: [u64; 4],
}

impl SlabPage {
    fn new(backing: FrameToken, class_idx: u8, generation: u32) -> Self {
        let obj_size = SLAB_CLASSES[class_idx as usize] as u64;
        let count = ((backing.granule / obj_size) as usize).min(MAX_SLOTS_PER_SLAB) as u16;
        Self {
            backing,
            class_idx,
            slot_count: count,
            in_use: 0,
            generation,
            published: false,
            allocated_bitmap: [0; 4],
        }
    }

    fn is_slot_allocated(&self, slot_idx: u16) -> bool {
        if slot_idx >= self.slot_count {
            return false;
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        (self.allocated_bitmap[word] & bit) != 0
    }

    fn claim_free_slot(&mut self) -> Option<u16> {
        for slot in 0..self.slot_count {
            let word = (slot / 64) as usize;
            let bit = 1u64 << (slot % 64);
            if (self.allocated_bitmap[word] & bit) == 0 {
                self.allocated_bitmap[word] |= bit;
                self.in_use += 1;
                return Some(slot);
            }
        }
        None
    }

    fn release_slot(&mut self, slot_idx: u16) -> Result<(), MmError> {
        if slot_idx >= self.slot_count {
            return Err(MmError::InvalidHandle);
        }
        let word = (slot_idx / 64) as usize;
        let bit = 1u64 << (slot_idx % 64);
        if (self.allocated_bitmap[word] & bit) == 0 {
            return Err(MmError::DoubleFree);
        }
        self.allocated_bitmap[word] &= !bit;
        self.in_use -= 1;
        Ok(())
    }

    pub fn allocated_bits_count(&self) -> usize {
        self.allocated_bitmap
            .iter()
            .map(|w| w.count_ones() as usize)
            .sum()
    }
}

/// Fallible size-class slab kernel heap (`FRM.04`, `fos-8yod`, §9.11).
/// Per-CPU magazines serve hot frees/allocs without touching `FrameSource`; every slab
/// refill is fallible and atomic with zero published allocations or lost capacity on error.
/// It has room for the magazines of `CPUS` processors.
pub struct KernelSlabHeap<const CPUS: usize = MAX_MAGAZINE_CPUS> {
    cpu_count: usize,
    slabs: [Option<SlabPage>; MAX_SLAB_PAGES],
    magazines: [[[Option<SlabHandle>; MAGAZINE_DEPTH]; SLAB_CLASS_COUNT]; CPUS],
    magazine_lens: [[usize; SLAB_CLASS_COUNT]; CPUS],
    next_generation: u32,
    live_objects: usize,
    pub probe: AllocProbe,
}

impl KernelSlabHeap {
    pub fn try_new(cpu_count: usize) -> Result<Self, MmError> {
        if cpu_count == 0 || cpu_count > MAX_MAGAZINE_CPUS {
            return Err(MmError::InvalidCpu);
        }
        Ok(Self {
            cpu_count,
            ..Self::single_cpu()
        })
    }
}

impl<const CPUS: usize> KernelSlabHeap<CPUS> {
    /// Statically allocated boot metadata needs no heap to create the heap.
    pub const fn single_cpu() -> Self {
        const { assert!(CPUS != 0) };
        Self {
            cpu_count: 1,
            slabs: [None; MAX_SLAB_PAGES],
            magazines: [[[None; MAGAZINE_DEPTH]; SLAB_CLASS_COUNT]; CPUS],
            magazine_lens: [[0; SLAB_CLASS_COUNT]; CPUS],
            next_generation: 1,
            live_objects: 0,
            probe: AllocProbe::new(),
        }
    }

    pub const fn cpu_count(&self) -> usize {
        self.cpu_count
    }

    pub const fn live_objects(&self) -> usize {
        self.live_objects
    }

    pub const fn slabs(&self) -> &[Option<SlabPage>; MAX_SLAB_PAGES] {
        &self.slabs
    }

    pub fn active_slab_count(&self) -> usize {
        self.slabs.iter().filter(|s| s.is_some()).count()
    }

    pub fn has_cached_slot(&self, cpu: usize, bytes: usize) -> bool {
        cpu < self.cpu_count
            && Self::size_class_for(bytes).is_ok_and(|class| self.magazine_lens[cpu][class] != 0)
    }

    pub fn cached_in_magazines(&self) -> usize {
        let mut total = 0usize;
        for per_cpu in self.magazine_lens.iter().take(self.cpu_count) {
            for &len in per_cpu.iter().take(SLAB_CLASS_COUNT) {
                total += len;
            }
        }
        total
    }

    pub fn size_class_for(bytes: usize) -> Result<usize, MmError> {
        if bytes == 0 {
            return Err(MmError::InvalidSize);
        }
        for (idx, &cap) in SLAB_CLASSES.iter().enumerate() {
            if bytes <= cap {
                return Ok(idx);
            }
        }
        Err(MmError::SizeTooLarge)
    }

    /// Fallibly allocate one object in the smallest size class covering `bytes`.
    pub fn alloc(
        &mut self,
        cpu: usize,
        bytes: usize,
        source: &mut impl FrameSource,
        budget: &mut HeapBudget,
    ) -> Result<SlabHandle, MmError> {
        if cpu >= self.cpu_count {
            return Err(MmError::InvalidCpu);
        }
        if self.probe.forbid_depth > 0 {
            self.probe.forbidden_attempts = self.probe.forbidden_attempts.saturating_add(1);
            return Err(MmError::AllocationForbidden);
        }
        let class_idx = Self::size_class_for(bytes)?;

        // Fast path: per-CPU magazine pop (zero frame refill, zero cross-CPU lock).
        let mag_len = self.magazine_lens[cpu][class_idx];
        if mag_len > 0 {
            let mut handle = self.magazines[cpu][class_idx][mag_len - 1]
                .take()
                .ok_or(MmError::InvalidHandle)?;
            self.magazine_lens[cpu][class_idx] = mag_len - 1;
            handle.byte_len = bytes as u16;
            self.live_objects += 1;
            self.probe.total_allocs = self.probe.total_allocs.saturating_add(1);
            return Ok(handle);
        }

        // Medium path: claim a free slot from an existing published slab of `class_idx`.
        for (slab_idx, maybe_slab) in self.slabs.iter_mut().enumerate() {
            if let Some(slab) = maybe_slab
                && slab.published
                && slab.class_idx as usize == class_idx
                && let Some(slot_idx) = slab.claim_free_slot()
            {
                self.live_objects += 1;
                self.probe.total_allocs = self.probe.total_allocs.saturating_add(1);
                return Ok(SlabHandle {
                    class_idx: class_idx as u8,
                    slab_idx: slab_idx as u16,
                    slot_idx,
                    generation: slab.generation,
                    byte_len: bytes as u16,
                });
            }
        }

        // Slow path: slab refill (`fos-8yod` fail-closed atomicity — no partial publication or lost budget!).
        let free_desc = self
            .slabs
            .iter()
            .position(Option::is_none)
            .ok_or(MmError::SlabTableFull)?;
        budget.charge_refill()?;
        let backing = match source.alloc_frame(FrameKind::Anon) {
            Ok(frame) => frame,
            Err(err) => {
                budget.refund_refill();
                return Err(err);
            }
        };
        let generation = self.next_generation;
        let Some(next_gen) = generation.checked_add(1) else {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a source refuses only a token that it did not give out, and this one is from the call above"
            )]
            let _ = source.release_frame(backing);
            budget.refund_refill();
            return Err(MmError::SlabTableFull);
        };
        let mut new_slab = SlabPage::new(backing, class_idx as u8, generation);
        let Some(slot_idx) = new_slab.claim_free_slot() else {
            // Roll back backing frame AND budget if page cannot hold even one slot.
            #[expect(
                clippy::let_underscore_must_use,
                reason = "a source refuses only a token that it did not give out, and this one is still unused"
            )]
            let _ = source.release_frame(backing);
            budget.refund_refill();
            return Err(MmError::InvalidGranule);
        };
        self.next_generation = next_gen;
        new_slab.published = true;
        self.slabs[free_desc] = Some(new_slab);
        self.live_objects += 1;
        self.probe.total_allocs = self.probe.total_allocs.saturating_add(1);
        self.probe.total_refills = self.probe.total_refills.saturating_add(1);
        Ok(SlabHandle {
            class_idx: class_idx as u8,
            slab_idx: free_desc as u16,
            slot_idx,
            generation,
            byte_len: bytes as u16,
        })
    }

    /// Free a previously allocated handle. Rejects double-frees and stale generations.
    pub fn free(
        &mut self,
        cpu: usize,
        handle: SlabHandle,
        source: &mut impl FrameSource,
    ) -> Result<(), MmError> {
        if cpu >= self.cpu_count {
            return Err(MmError::InvalidCpu);
        }
        let class_idx = handle.class_idx as usize;
        if class_idx >= SLAB_CLASS_COUNT {
            return Err(MmError::InvalidHandle);
        }
        if handle.byte_len == 0 || usize::from(handle.byte_len) > SLAB_CLASSES[class_idx] {
            return Err(MmError::InvalidHandle);
        }
        let slab_idx = handle.slab_idx as usize;
        let slab = self
            .slabs
            .get(slab_idx)
            .and_then(Option::as_ref)
            .ok_or(MmError::InvalidHandle)?;
        if slab.class_idx != handle.class_idx || slab.generation != handle.generation {
            return Err(MmError::StaleToken);
        }
        if handle.slot_idx >= slab.slot_count {
            return Err(MmError::InvalidHandle);
        }
        if !slab.is_slot_allocated(handle.slot_idx) {
            return Err(MmError::DoubleFree);
        }
        // Reject if this exact handle is already sitting in ANY CPU magazine (double-free!).
        for c in 0..self.cpu_count {
            let len = self.magazine_lens[c][class_idx];
            for item in &self.magazines[c][class_idx][..len] {
                if let Some(cached) = item
                    && cached.slab_idx == handle.slab_idx
                    && cached.slot_idx == handle.slot_idx
                    && cached.generation == handle.generation
                {
                    return Err(MmError::DoubleFree);
                }
            }
        }

        let mag_len = self.magazine_lens[cpu][class_idx];
        if mag_len < MAGAZINE_DEPTH {
            self.live_objects = self.live_objects.saturating_sub(1);
            self.magazines[cpu][class_idx][mag_len] = Some(handle);
            self.magazine_lens[cpu][class_idx] = mag_len + 1;
            return Ok(());
        }

        // Magazine full: release back to slab (and reclaim empty backing frame) BEFORE
        // decrementing `live_objects` so a frame-release error leaves state consistent!
        self.release_slot_to_slab(handle, source)?;
        self.live_objects = self.live_objects.saturating_sub(1);
        Ok(())
    }

    /// Flush all per-CPU magazines back to their slabs and return every empty slab's
    /// backing frame to `source` (`fos-8yod` zero lost capacity verification).
    pub fn drain_magazines(&mut self, source: &mut impl FrameSource) -> Result<usize, MmError> {
        let mut reclaimed_frames = 0usize;
        for cpu in 0..self.cpu_count {
            for class_idx in 0..SLAB_CLASS_COUNT {
                while self.magazine_lens[cpu][class_idx] > 0 {
                    let pos = self.magazine_lens[cpu][class_idx] - 1;
                    if let Some(handle) = self.magazines[cpu][class_idx][pos] {
                        let before = self.active_slab_count();
                        // Release back to slab BEFORE removing the handle from the magazine
                        // so a `source.release_frame` failure never drops the handle or
                        // desynchronizes `FrameCensusOracle`.
                        self.release_slot_to_slab(handle, source)?;
                        self.magazines[cpu][class_idx][pos] = None;
                        self.magazine_lens[cpu][class_idx] = pos;
                        if self.active_slab_count() < before {
                            reclaimed_frames += 1;
                        }
                    } else {
                        self.magazine_lens[cpu][class_idx] = pos;
                    }
                }
            }
        }
        Ok(reclaimed_frames)
    }

    fn release_slot_to_slab(
        &mut self,
        handle: SlabHandle,
        source: &mut impl FrameSource,
    ) -> Result<(), MmError> {
        let slab_idx = handle.slab_idx as usize;
        let (should_reclaim, backing) = {
            let slab = self
                .slabs
                .get(slab_idx)
                .and_then(Option::as_ref)
                .ok_or(MmError::InvalidHandle)?;
            if slab.class_idx != handle.class_idx || slab.generation != handle.generation {
                return Err(MmError::StaleToken);
            }
            if handle.slot_idx >= slab.slot_count {
                return Err(MmError::InvalidHandle);
            }
            if !slab.is_slot_allocated(handle.slot_idx) {
                return Err(MmError::DoubleFree);
            }
            (slab.in_use == 1, slab.backing)
        };
        if should_reclaim {
            // Release backing frame before dropping the slab descriptor so a frame-release
            // refusal never leaks the slab or desynchronizes `FrameCensusOracle`.
            source.release_frame(backing)?;
            self.slabs[slab_idx] = None;
        } else if let Some(slab) = self.slabs[slab_idx].as_mut() {
            slab.release_slot(handle.slot_idx)?;
        }
        Ok(())
    }
}

/// The pages that one block of the kernel's heap covers: as many as a word has bits.
pub const HEAP_BLOCK_PAGES: usize = u64::BITS as usize;
/// The most blocks of the kernel's heap, with the one that it starts with.
pub const HEAP_BLOCKS: usize = 16;
const HEAP_PAGE: usize = GRANULE_4K as usize;
const HEAP_BLOCK_BYTES: usize = HEAP_BLOCK_PAGES * HEAP_PAGE;
/// Each page of a block can be a slab.
const _: () = assert!(HEAP_BLOCK_PAGES == MAX_SLAB_PAGES);

/// Pages for the kernel's heap. Bit `i` of `pages` stands for the one at `base + i * 4096`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeapBlock {
    pub base: usize,
    pub pages: u64,
}

impl HeapBlock {
    /// The address of each of its pages.
    pub fn addresses(self) -> impl Iterator<Item = usize> {
        (0..HEAP_BLOCK_PAGES)
            .filter(move |page| self.pages >> page & 1 != 0)
            .map(move |page| self.base + page * HEAP_PAGE)
    }
}

/// Why the kernel's heap has no memory for a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeapRefusal {
    /// Its blocks are too full. One more with `run` free pages in a row can help.
    Full { run: usize },
    /// One more cannot help: the table is full, or the heap has ended, or it never serves such a
    /// request.
    Denied,
}

/// The pages of one block. Slabs and whole runs both come from here.
struct HeapPages {
    block: HeapBlock,
    /// Those of its pages that are in use.
    busy: u64,
    /// For a page that is a slab, the generation of its token.
    tags: [u32; HEAP_BLOCK_PAGES],
    generation: u32,
}

impl HeapPages {
    /// `run` pages in a row from the first one on.
    fn mask(run: usize) -> Option<u64> {
        let unused = HEAP_BLOCK_PAGES.checked_sub(run)?;
        (run != 0).then(|| u64::MAX >> unused)
    }

    fn take(&mut self, run: usize) -> Option<usize> {
        let mask = Self::mask(run)?;
        let taken = self.busy | !self.block.pages;
        let first = (0..=mask.leading_zeros()).find(|first| taken & (mask << first) == 0)?;
        self.busy |= mask << first;
        Some(first as usize)
    }

    fn free(&self) -> usize {
        (self.block.pages & !self.busy).count_ones() as usize
    }

    fn address(&self, page: usize) -> usize {
        self.block.base + page * HEAP_PAGE
    }
}

impl FrameSource for HeapPages {
    fn granule(&self) -> u64 {
        GRANULE_4K
    }

    fn alloc_frame(&mut self, kind: FrameKind) -> Result<FrameToken, MmError> {
        if kind != FrameKind::Anon {
            return Err(MmError::InvalidHandle);
        }
        let generation = self.generation.checked_add(1).ok_or(MmError::OutOfMemory)?;
        let index = self.take(1).ok_or(MmError::OutOfMemory)?;
        self.generation = generation;
        self.tags[index] = generation;
        Ok(FrameToken {
            index,
            phys_addr: self.address(index) as u64,
            granule: self.granule(),
            kind,
            generation,
        })
    }

    fn release_frame(&mut self, token: FrameToken) -> Result<(), MmError> {
        if token.generation == 0
            || self.tags.get(token.index) != Some(&token.generation)
            || token.kind != FrameKind::Anon
            || token.granule != self.granule()
            || token.phys_addr != self.address(token.index) as u64
        {
            return Err(MmError::StaleToken);
        }
        self.tags[token.index] = 0;
        self.busy &= !(1 << token.index);
        Ok(())
    }

    fn available_frames(&self) -> usize {
        self.free()
    }

    fn total_frames(&self) -> usize {
        self.block.pages.count_ones() as usize
    }
}

/// A place in the heap's table, with the books of its block.
struct HeapPart {
    pages: HeapPages,
    /// For the first page of a whole run, how many pages the run has.
    whole: [u8; HEAP_BLOCK_PAGES],
    slabs: KernelSlabHeap<1>,
}

impl HeapPart {
    const fn empty() -> Self {
        Self {
            pages: HeapPages {
                block: HeapBlock { base: 0, pages: 0 },
                busy: 0,
                tags: [0; HEAP_BLOCK_PAGES],
                generation: 0,
            },
            whole: [0; HEAP_BLOCK_PAGES],
            slabs: KernelSlabHeap::single_cpu(),
        }
    }

    fn has_block(&self) -> bool {
        self.pages.block.pages != 0
    }

    /// Whether it has a block in which nothing lives. The magazines may still hold slots of it.
    fn is_idle(&self) -> bool {
        self.has_block() && self.slabs.live_objects() == 0 && self.whole.iter().all(|&run| run == 0)
    }

    /// Which page of its block lies at `address`.
    fn page_at(&self, address: usize) -> Option<usize> {
        let page = address.checked_sub(self.pages.block.base)? / HEAP_PAGE;
        (page < HEAP_BLOCK_PAGES && self.pages.block.pages >> page & 1 != 0).then_some(page)
    }

    fn allocate(
        &mut self,
        layout: core::alloc::Layout,
        budget: &mut HeapBudget,
    ) -> Result<usize, MmError> {
        let size = layout.size().max(layout.align());
        if size > SLAB_CLASSES[SLAB_CLASS_COUNT - 1] {
            let run = layout.size().div_ceil(HEAP_PAGE);
            let first = match self.pages.take(run) {
                Some(first) => first,
                None => {
                    // Slabs of which only the magazines hold slots can lie in the way.
                    self.slabs.drain_magazines(&mut self.pages)?;
                    self.pages.take(run).ok_or(MmError::OutOfMemory)?
                }
            };
            self.whole[first] = run as u8;
            return Ok(self.pages.address(first));
        }
        // Keep a matching cached slot even under pressure. Reclaiming its
        // backing could require a refill after the last funded refill.
        if self.pages.free() == 0
            && self.slabs.cached_in_magazines() != 0
            && !self.slabs.has_cached_slot(0, size)
        {
            self.slabs.drain_magazines(&mut self.pages)?;
        }
        let handle = self.slabs.alloc(0, size, &mut self.pages, budget)?;
        let slab = self.slabs.slabs()[handle.slab_idx as usize]
            .as_ref()
            .ok_or(MmError::InvalidHandle)?;
        let slot = handle.slot_idx as usize * SLAB_CLASSES[handle.class_idx as usize];
        Ok(slab.backing.phys_addr as usize + slot)
    }

    fn release(&mut self, address: usize, layout: core::alloc::Layout) -> Result<(), MmError> {
        let page = self.page_at(address).ok_or(MmError::InvalidHandle)?;
        if layout.size() == 0 {
            return Err(MmError::InvalidHandle);
        }
        let inside = (address - self.pages.block.base) % HEAP_PAGE;
        let size = layout.size().max(layout.align());
        if size > SLAB_CLASSES[SLAB_CLASS_COUNT - 1] {
            let run = layout.size().div_ceil(HEAP_PAGE);
            if inside != 0 || usize::from(self.whole[page]) != run {
                return Err(MmError::InvalidHandle);
            }
            let mask = HeapPages::mask(run).ok_or(MmError::InvalidHandle)?;
            self.whole[page] = 0;
            self.pages.busy &= !(mask << page);
            return Ok(());
        }
        let class = KernelSlabHeap::<1>::size_class_for(size)?;
        let stride = SLAB_CLASSES[class];
        if !inside.is_multiple_of(stride) {
            return Err(MmError::InvalidHandle);
        }
        let (index, slab) = self
            .slabs
            .slabs()
            .iter()
            .enumerate()
            .find_map(|(index, slab)| {
                let slab = slab.as_ref().filter(|slab| slab.backing.index == page)?;
                Some((index, slab))
            })
            .ok_or(MmError::InvalidHandle)?;
        let handle = SlabHandle {
            class_idx: class as u8,
            slab_idx: index as u16,
            slot_idx: (inside / stride) as u16,
            generation: slab.generation,
            byte_len: size as u16,
        };
        self.slabs.free(0, handle, &mut self.pages)
    }

    /// Take the block out of the table. Nothing may live in it.
    fn leave(&mut self) -> Result<HeapBlock, MmError> {
        if !self.is_idle() {
            return Err(MmError::InvalidHandle);
        }
        self.slabs.drain_magazines(&mut self.pages)?;
        if self.pages.busy != 0 {
            return Err(MmError::InvalidHandle);
        }
        let block = self.pages.block;
        self.pages.block.pages = 0;
        Ok(block)
    }
}

/// The kernel's heap: up to [`HEAP_BLOCKS`] blocks of pages (`fos-7pojb`, `docs/spec/memory.md`).
///
/// It keeps the books and never touches the memory that it gives out. [`HeapHome`] adds what
/// lies around it: the lock, the pool and the memory.
pub struct KernelHeap {
    parts: [HeapPart; HEAP_BLOCKS],
    budget: HeapBudget,
    /// The smallest [`Self::room`] so far.
    least: usize,
    /// It gives nothing any more: it has ended, or its books are wrong.
    closed: bool,
}

impl KernelHeap {
    pub const fn disabled() -> Self {
        Self {
            parts: [const { HeapPart::empty() }; HEAP_BLOCKS],
            budget: HeapBudget::unlimited(),
            least: HEAP_BLOCKS * HEAP_BLOCK_PAGES,
            closed: false,
        }
    }

    /// Begin with the block at `base`, all pages of which belong to the heap until the end.
    pub fn start(&mut self, base: usize, budget: HeapBudget) -> Result<(), &'static str> {
        if self.parts[0].has_block() || self.closed {
            return Err("reason=heap_reentry");
        }
        let block = HeapBlock {
            base,
            pages: u64::MAX,
        };
        if !self.is_new(block) {
            return Err("reason=heap_range");
        }
        self.parts[0].pages.block = block;
        self.budget = budget;
        Ok(())
    }

    /// Whether these are pages, and none of them is in the table already.
    fn is_new(&self, block: HeapBlock) -> bool {
        block.base != 0
            && block.pages != 0
            && block.base.is_multiple_of(HEAP_PAGE)
            && block.base.checked_add(HEAP_BLOCK_BYTES).is_some()
            && (block.addresses())
                .all(|page| self.parts.iter().all(|part| part.page_at(page).is_none()))
    }

    /// Serve a request from the blocks that are there.
    pub fn allocate(&mut self, layout: core::alloc::Layout) -> Result<usize, HeapRefusal> {
        let run = layout.size().div_ceil(HEAP_PAGE);
        if self.closed
            || !self.parts[0].has_block()
            || !(1..=HEAP_BLOCK_PAGES).contains(&run)
            || layout.align() > HEAP_PAGE
        {
            return Err(HeapRefusal::Denied);
        }
        let mut refusal = HeapRefusal::Denied;
        for part in &mut self.parts {
            if !part.has_block() {
                refusal = HeapRefusal::Full { run };
                continue;
            }
            match part.allocate(layout, &mut self.budget) {
                Ok(address) => {
                    self.least = self.least.min(self.room());
                    return Ok(address);
                }
                Err(MmError::OutOfMemory | MmError::SlabTableFull) => {}
                Err(_) => return Err(HeapRefusal::Denied),
            }
        }
        Err(refusal)
    }

    /// As [`Self::allocate`]. If the blocks that are there are still too full, `block` joins them
    /// first. The second result is `block` if it did not.
    pub fn allocate_with(
        &mut self,
        block: HeapBlock,
        layout: core::alloc::Layout,
    ) -> (Result<usize, HeapRefusal>, Option<HeapBlock>) {
        let served = self.allocate(layout);
        let Err(HeapRefusal::Full { .. }) = served else {
            return (served, Some(block));
        };
        let Some(place) = self.parts.iter().position(|part| !part.has_block()) else {
            return (served, Some(block));
        };
        if !self.is_new(block) {
            // Somebody else has pages of the heap. Nothing here can be trusted any more.
            self.closed = true;
            return (Err(HeapRefusal::Denied), None);
        }
        self.parts[place].pages.block = block;
        let served = self.allocate(layout);
        let left = served.is_err().then(|| self.leave(place)).flatten();
        (served, left)
    }

    /// Take back what [`Self::allocate`] has given for this layout. A block that the heap can do
    /// without after that is the result. It belongs to the pool, once it is zeroed.
    pub fn release(&mut self, address: usize, layout: core::alloc::Layout) -> Option<HeapBlock> {
        let place = (self.parts.iter()).position(|part| part.page_at(address).is_some());
        let Some(place) = place.filter(|&at| self.parts[at].release(address, layout).is_ok())
        else {
            self.closed = true;
            return None;
        };
        if place == 0 || !self.parts[place].is_idle() {
            return None;
        }
        // One empty block stays. Otherwise a caller at the border would move one at every call.
        let other = (1..HEAP_BLOCKS).find(|&at| at != place && self.parts[at].is_idle())?;
        self.leave(place.max(other))
    }

    /// The block after the first in which nothing lives, if there is one. There is never a second.
    pub fn leave_empty(&mut self) -> Option<HeapBlock> {
        let place = (1..HEAP_BLOCKS).find(|&at| self.parts[at].is_idle())?;
        self.leave(place)
    }

    /// A heap with wrong books keeps its pages.
    fn leave(&mut self, place: usize) -> Option<HeapBlock> {
        if self.closed {
            return None;
        }
        let block = self.parts[place].leave().ok();
        self.closed = block.is_none();
        block
    }

    pub fn blocks(&self) -> impl Iterator<Item = HeapBlock> {
        let there = self.parts.iter().filter(|part| part.has_block());
        there.map(|part| part.pages.block)
    }

    /// The free pages of its blocks.
    pub fn free_pages(&self) -> usize {
        self.parts.iter().map(|part| part.pages.free()).sum()
    }

    /// How many pages it could still give: the free ones of its blocks, and all of those that it
    /// may still take.
    pub fn room(&self) -> usize {
        let places = self.parts.iter().filter(|part| !part.has_block()).count();
        self.free_pages() + places * HEAP_BLOCK_PAGES
    }

    /// The smallest [`Self::room`] so far, and 0 after a refusal.
    pub fn least_room(&self) -> usize {
        self.least
    }

    fn refused(&mut self) {
        self.least = 0;
    }

    /// Nothing is given any more, whatever the result is. It says whether the first block has
    /// served small objects. Memory that somebody still has is an error, and so is a second block.
    pub fn finish(&mut self) -> Result<bool, &'static str> {
        let probe = &self.parts[0].slabs.probe;
        let used = probe.total_allocs() > 0 && probe.total_refills() > 0;
        let alone = !self.parts.iter().skip(1).any(HeapPart::has_block);
        let done = alone && self.leave(0).is_some();
        self.closed = true;
        done.then_some(used).ok_or("reason=heap_leak")
    }
}

/// What lies around the kernel's heap, and the steps that involve it (`fos-7pojb`).
///
/// No step holds the heap's lock while it asks the pool. So both locks stay leaves, and memory
/// can be allocated beneath any other lock.
pub trait HeapHome {
    /// Run `op` while nobody else is at the heap. `op` takes no other lock.
    fn with<T>(&self, op: impl FnOnce(&mut KernelHeap) -> T) -> T;

    /// Take a block with `run` free pages in a row out of the pool.
    fn take_block(&self, run: usize) -> Option<HeapBlock>;

    /// Give a block that is all zeros back to the pool.
    fn give_block(&self, block: HeapBlock);

    /// Overwrite these pages with zeros. False if they read otherwise after that: then nobody
    /// may use them again.
    fn zero(&self, block: HeapBlock) -> bool;

    fn allocate(&self, layout: core::alloc::Layout) -> Option<usize> {
        let served = match self.with(|heap| heap.allocate(layout)) {
            Err(HeapRefusal::Full { run }) => self.allocate_further(run, layout),
            served => served,
        };
        if served.is_err() {
            self.with(KernelHeap::refused);
        }
        served.ok()
    }

    /// As [`Self::allocate`], after the blocks of the heap were too full.
    fn allocate_further(
        &self,
        run: usize,
        layout: core::alloc::Layout,
    ) -> Result<usize, HeapRefusal> {
        let block = self.take_block(run).filter(|&block| self.zero(block));
        let Some(block) = block else {
            // Another processor may have brought one or released something meanwhile.
            return self.with(|heap| heap.allocate(layout));
        };
        let (served, left) = self.with(|heap| heap.allocate_with(block, layout));
        if let Some(left) = left {
            self.give_block(left);
        }
        served
    }

    fn release(&self, address: usize, layout: core::alloc::Layout) {
        if let Some(block) = self.with(|heap| heap.release(address, layout)) {
            self.give_back(block);
        }
    }

    fn give_back(&self, block: HeapBlock) {
        if self.zero(block) {
            self.give_block(block);
        }
    }

    /// Give the empty block back that the heap keeps, if there is one after the first.
    fn trim(&self) {
        if let Some(block) = self.with(KernelHeap::leave_empty) {
            self.give_back(block);
        }
    }

    /// See [`KernelHeap::finish`].
    fn finish(&self) -> Result<bool, &'static str> {
        self.trim();
        self.with(KernelHeap::finish)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmOracleFault {
    FrameCountConservationMismatch {
        expected_total: usize,
        observed_total: usize,
    },
    AvailableCountMismatch {
        reported: usize,
        counted_free: usize,
    },
    QuarantinedFrameReferencedBySlab(usize),
    DuplicateBackingFrameInSlabs(usize),
    SlabBackingNotAllocated(usize),
    SlabBitmapInUseMismatch(usize),
    UnpublishedSlabPresent(usize),
    LivePlusCachedObjectCountMismatch {
        expected: usize,
        observed: usize,
    },
    DuplicateMagazineHandle,
}

/// Independent frame-census and slab-conservation oracle (`FRM.04`, `FOS-INV-27`, `FOS-INV-48`).
pub struct FrameCensusOracle;

impl FrameCensusOracle {
    pub fn verify<const CPUS: usize>(
        pool: &TypedFramePool,
        heap: &KernelSlabHeap<CPUS>,
    ) -> Result<(), MmOracleFault> {
        let mut counted_free = 0usize;
        let mut counted_alloc = 0usize;
        let mut counted_quarantined = 0usize;
        let mut counted_reserved = 0usize;
        let mut counted_boot = 0usize;
        for slot in pool.slots() {
            match slot {
                FrameSlotState::Free { .. } => counted_free += 1,
                FrameSlotState::Allocated { .. } => counted_alloc += 1,
                FrameSlotState::Quarantined { .. } => counted_quarantined += 1,
                FrameSlotState::Reserved => counted_reserved += 1,
                FrameSlotState::BootUsed => counted_boot += 1,
                FrameSlotState::Absent => {}
            }
        }
        if counted_free != pool.available_frames() {
            return Err(MmOracleFault::AvailableCountMismatch {
                reported: pool.available_frames(),
                counted_free,
            });
        }
        if counted_quarantined != pool.quarantined_frames() {
            return Err(MmOracleFault::FrameCountConservationMismatch {
                expected_total: pool.quarantined_frames(),
                observed_total: counted_quarantined,
            });
        }
        if counted_reserved != pool.reserved_frames() {
            return Err(MmOracleFault::FrameCountConservationMismatch {
                expected_total: pool.reserved_frames(),
                observed_total: counted_reserved,
            });
        }
        if counted_boot != pool.boot_frames() {
            return Err(MmOracleFault::FrameCountConservationMismatch {
                expected_total: pool.boot_frames(),
                observed_total: counted_boot,
            });
        }
        let observed_total = counted_free + counted_alloc + counted_quarantined;
        if observed_total != pool.total_frames() {
            return Err(MmOracleFault::FrameCountConservationMismatch {
                expected_total: pool.total_frames(),
                observed_total,
            });
        }

        // Verify slab backing frames are unique, allocated (never quarantined), and published.
        let mut seen_backing = [false; MAX_POOL_FRAMES];
        let mut total_slab_in_use = 0usize;
        for (slab_idx, maybe_slab) in heap.slabs().iter().enumerate() {
            let Some(slab) = maybe_slab else {
                continue;
            };
            if !slab.published {
                return Err(MmOracleFault::UnpublishedSlabPresent(slab_idx));
            }
            let frame_idx = slab.backing.index;
            if frame_idx >= MAX_POOL_FRAMES {
                return Err(MmOracleFault::SlabBackingNotAllocated(slab_idx));
            }
            if seen_backing[frame_idx] {
                return Err(MmOracleFault::DuplicateBackingFrameInSlabs(frame_idx));
            }
            seen_backing[frame_idx] = true;
            match pool.slots()[frame_idx] {
                FrameSlotState::Allocated {
                    kind: FrameKind::Anon,
                    generation,
                    ..
                } if generation == slab.backing.generation => {}
                FrameSlotState::Quarantined { .. } => {
                    return Err(MmOracleFault::QuarantinedFrameReferencedBySlab(frame_idx));
                }
                _ => return Err(MmOracleFault::SlabBackingNotAllocated(slab_idx)),
            }
            if slab.allocated_bits_count() != slab.in_use as usize {
                return Err(MmOracleFault::SlabBitmapInUseMismatch(slab_idx));
            }
            total_slab_in_use += slab.in_use as usize;
        }

        // Verify magazine caches hold zero duplicates and exact object-count conservation.
        let cached = heap.cached_in_magazines();
        let expected_in_use = heap.live_objects() + cached;
        if total_slab_in_use != expected_in_use {
            return Err(MmOracleFault::LivePlusCachedObjectCountMismatch {
                expected: expected_in_use,
                observed: total_slab_in_use,
            });
        }

        // Check for duplicate handles across all CPU magazines by backing slot identity.
        for c1 in 0..heap.cpu_count {
            for k in 0..SLAB_CLASS_COUNT {
                let len1 = heap.magazine_lens[c1][k];
                for i1 in 0..len1 {
                    let Some(h1) = heap.magazines[c1][k][i1] else {
                        continue;
                    };
                    for c2 in c1..heap.cpu_count {
                        let start2 = if c1 == c2 { i1 + 1 } else { 0 };
                        let len2 = heap.magazine_lens[c2][k];
                        for &maybe_h2 in heap.magazines[c2][k].iter().take(len2).skip(start2) {
                            if let Some(h2) = maybe_h2
                                && h1.slab_idx == h2.slab_idx
                                && h1.slot_idx == h2.slot_idx
                                && h1.generation == h2.generation
                            {
                                return Err(MmOracleFault::DuplicateMagazineHandle);
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }
}
