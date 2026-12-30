//! `FRM.05` (`fos-zyju8`, `fos-b8s5`, `fos-5oti`, `fos-lpmw`, `fos-0pmt`, `fos-okdo`,
//! `fos-hmyw`, `docs/spec/page-tables-and-seam.md`):
//! Safe `#![no_std]` typed page-table transitions (compile-time W^X), generation-bound
//! `RetirementToken`, `x86_64` PCID ownership/rollover, `aarch64` ASID isolation/BBM,
//! active/idle CPU shootdown retirement, separate `sync_icache_for_exec` publication,
//! and Break-Before-Make huge-page splitting across 4 KiB and 16 KiB granules.
#![forbid(unsafe_code)]

#[cfg(kani)]
mod proofs;

use crate::trap::CallReport;

pub const MAX_CPUS: usize = 8;
/// The proofs (`mmu/proofs.rs`) take a table of four. A step treats every slot
/// alike and writes to one, and the rules are about two.
pub const MAX_TABLE_SLOTS: usize = if cfg!(kani) { 4 } else { 32 };
pub const MAX_PCID_SLOTS: usize = 16;
pub const MAX_ASID_SLOTS: usize = 16;
/// The proofs follow one entry, and nothing the model does looks at two.
pub const MAX_TLB_ENTRIES: usize = if cfg!(kani) { 2 } else { 32 };
pub const USER_VA_LIMIT_48: u64 = 1u64 << 47;

/// Safe replacement root reserved for kernel-only `CR3` (`PCID 0`) and empty
/// user `TTBR0` (`ASID 0`) during CPU park/idle departure (§9.6).
pub const KERNEL_ONLY_ROOT: RootId = RootId(0);

/// Address-space root identifier (`RootId(0)` is reserved for [`KERNEL_ONLY_ROOT`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RootId(pub u32);

/// Page-table translation granule (`4 KiB` on both ISAs; `16 KiB` on `aarch64` and lab).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Granule {
    Page4K,
    Page16K,
}

impl Granule {
    pub const fn page_bytes(self) -> u64 {
        match self {
            Self::Page4K => 4096,
            Self::Page16K => 16384,
        }
    }

    /// Leaf block size directly above the finest granule (`2 MiB` for 4 KiB, `32 MiB` for 16 KiB).
    pub const fn huge_bytes(self) -> u64 {
        match self {
            Self::Page4K => 2 * 1024 * 1024,
            Self::Page16K => 32 * 1024 * 1024,
        }
    }

    pub const fn subpages_per_huge(self) -> usize {
        (self.huge_bytes() / self.page_bytes()) as usize
    }

    /// The bytes one leaf covers, always a power of two.
    pub const fn leaf_bytes(self, huge: bool) -> u64 {
        if huge {
            self.huge_bytes()
        } else {
            self.page_bytes()
        }
    }

    pub const fn is_aligned(self, addr: u64, huge: bool) -> bool {
        addr & (self.leaf_bytes(huge) - 1) == 0
    }
}

/// Whether two ranges, each an address and its bytes, share a byte. This needs
/// no end of either, which could be past the last address.
const fn overlap((a, a_bytes): (u64, u64), (b, b_bytes): (u64, u64)) -> bool {
    if a <= b {
        b - a < a_bytes
    } else {
        a - b < b_bytes
    }
}

/// Compile-time W^X base permission set (`§6.2`, `FOS-INV-11`).
///
/// Writable-and-executable (`RW+X`) is intentionally **inexpressible** in the type system:
///
/// ```compile_fail
/// use fos_frame_api::mmu::Perm;
/// let _forbidden = Perm::ReadWriteExec;
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Perm {
    None,
    Read,
    ReadWrite,
    ReadExec,
}

impl Perm {
    pub const fn is_present(self) -> bool {
        !matches!(self, Self::None)
    }

    pub const fn is_readable(self) -> bool {
        !matches!(self, Self::None)
    }

    pub const fn is_writable(self) -> bool {
        matches!(self, Self::ReadWrite)
    }

    pub const fn is_executable(self) -> bool {
        matches!(self, Self::ReadExec)
    }
}

/// Frame ownership classification checked before admitting a user mapping (§6.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MappingFrameKind {
    UserAnon,
    UserSealed,
    UserDevice,
    KernelPrivate,
    PageTable,
}

impl MappingFrameKind {
    pub const fn is_user_mappable(self) -> bool {
        matches!(self, Self::UserAnon | Self::UserSealed | Self::UserDevice)
    }
}

/// Typed page-table leaf descriptor whose fields are private so raw integers
/// cannot forge an entry (`§6.2`, `fos-b8s5`).
///
/// ```compile_fail
/// use fos_frame_api::mmu::{Granule, MappingFrameKind, Perm, TableEntry};
/// let _forged = TableEntry {
///     paddr: 0x1000,
///     perm: Perm::ReadWrite,
///     granule: Granule::Page4K,
///     huge: false,
///     kind: MappingFrameKind::UserAnon,
///     mapping_gen: 1,
///     exec_gen: 0,
/// };
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableEntry {
    paddr: u64,
    perm: Perm,
    granule: Granule,
    huge: bool,
    kind: MappingFrameKind,
    mapping_gen: u64,
    exec_gen: u64,
}

impl TableEntry {
    pub const fn paddr(&self) -> u64 {
        self.paddr
    }

    pub const fn perm(&self) -> Perm {
        self.perm
    }

    pub const fn granule(&self) -> Granule {
        self.granule
    }

    pub const fn is_huge(&self) -> bool {
        self.huge
    }

    pub const fn kind(&self) -> MappingFrameKind {
        self.kind
    }

    pub const fn mapping_gen(&self) -> u64 {
        self.mapping_gen
    }

    pub const fn exec_gen(&self) -> u64 {
        self.exec_gen
    }
}

/// Generation-bound retirement witness returned when breaking a valid mapping (`fos-b8s5`).
///
/// Non-`Copy` and private-fielded: it can only retire the exact `(root, va, paddr, mapping_gen)`
/// that produced it, and only once all required TLB shootdown acknowledgements complete.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub struct RetirementToken {
    root: RootId,
    va: u64,
    paddr: u64,
    mapping_gen: u64,
    kind: MappingFrameKind,
}

impl RetirementToken {
    pub const fn root(&self) -> RootId {
        self.root
    }

    pub const fn va(&self) -> u64 {
        self.va
    }

    pub const fn paddr(&self) -> u64 {
        self.paddr
    }

    pub const fn mapping_gen(&self) -> u64 {
        self.mapping_gen
    }

    pub const fn kind(&self) -> MappingFrameKind {
        self.kind
    }
}

/// Writer-retirement evidence consumed by [`ShootdownDomain::sync_icache_for_exec`] (`fos-okdo`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterRetirementEvidence {
    root: RootId,
    va: u64,
    code_gen: u64,
    exec_gen: u64,
}

impl WriterRetirementEvidence {
    pub const fn root(&self) -> RootId {
        self.root
    }

    pub const fn va(&self) -> u64 {
        self.va
    }

    pub const fn code_gen(&self) -> u64 {
        self.code_gen
    }

    pub const fn exec_gen(&self) -> u64 {
        self.exec_gen
    }
}

/// Exact ownership census of a [`PageTable`] root for unchanged-ownership checks (`fos-2b2f`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnershipCensus {
    pub mapped_frames: usize,
    pub quarantined_frames: usize,
    pub root_gen: u64,
    pub next_mapping_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmuError {
    KernelRootReserved,
    NonCanonicalOrKernelVa,
    MisalignedAddress,
    EmptyPermission,
    ForbiddenFrameKind,
    DeviceCannotExecute,
    BreakBeforeMakeRequired,
    FrameAlreadyMapped,
    SlotTableFull,
    NotMapped,
    PendingRemoteAcks {
        remaining_mask: u8,
    },
    StaleRetirementToken {
        expected_gen: u64,
        provided_gen: u64,
    },
    ForeignRetirementToken,
    InvalidCpu,
    InvalidConfig,
    GlobalBitForbidden,
    StaleTlbSentinel {
        cpu: usize,
        pcid: u16,
        leaked_root: RootId,
        expected_root: RootId,
        leaked_sentinel: u64,
    },
    CrossRootAsidLeak {
        cpu: usize,
        asid: u16,
        leaked_root: RootId,
        expected_root: RootId,
    },
    StaleTranslationOnWake {
        cpu: usize,
        cached_gen: u64,
        live_gen: u64,
    },
    WritableAliasActive,
    WriterNotRetired,
    StaleWriterEvidence,
    CpuNotActive,
    StaleInstructionCache {
        cpu: usize,
        required_exec_gen: u64,
        synced_exec_gen: u64,
    },
    LockHeldAcrossShootdown,
    SplitAlreadyActive,
    NoActiveSplit,
    StaleShootdownAck,
    MissingPendingFence,
    InvalidSubpageIndex,
    GenerationExhausted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotState {
    Valid(TableEntry),
    Breaking(TableEntry),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TableSlot {
    va: u64,
    state: SlotState,
}

/// Safe `#![no_std]` typed page-table root enforcing compile-time W^X, forbidden
/// frame-kind refusal, Break-Before-Make, and generation-bound frame retirement (`fos-b8s5`).
pub struct PageTable {
    root: RootId,
    granule: Granule,
    root_gen: u64,
    next_mapping_gen: u64,
    slots: [Option<TableSlot>; MAX_TABLE_SLOTS],
}

impl PageTable {
    pub fn new(root: RootId, granule: Granule) -> Result<Self, MmuError> {
        if root == KERNEL_ONLY_ROOT {
            return Err(MmuError::KernelRootReserved);
        }
        Ok(Self {
            root,
            granule,
            root_gen: 1,
            next_mapping_gen: 1,
            slots: [None; MAX_TABLE_SLOTS],
        })
    }

    pub const fn root(&self) -> RootId {
        self.root
    }

    pub const fn granule(&self) -> Granule {
        self.granule
    }

    pub const fn root_gen(&self) -> u64 {
        self.root_gen
    }

    pub fn census(&self) -> OwnershipCensus {
        let mut mapped_frames = 0;
        let mut quarantined_frames = 0;
        for slot in self.slots.iter().flatten() {
            match slot.state {
                SlotState::Valid(_) => mapped_frames += 1,
                SlotState::Breaking(_) => quarantined_frames += 1,
            }
        }
        OwnershipCensus {
            mapped_frames,
            quarantined_frames,
            root_gen: self.root_gen,
            next_mapping_gen: self.next_mapping_gen,
        }
    }

    pub fn lookup(&self, va: u64) -> Option<TableEntry> {
        self.slots.iter().flatten().find_map(|slot| {
            if slot.va == va {
                match slot.state {
                    SlotState::Valid(entry) => Some(entry),
                    SlotState::Breaking(_) => None,
                }
            } else {
                None
            }
        })
    }

    /// Install a new validated mapping into an empty slot. No address and no
    /// frame it covers may belong to another mapping, also if one of the two is
    /// huge or is being broken.
    ///
    /// Any invalid transition fails closed with **zero mutation** of slots,
    /// `root_gen`, `next_mapping_gen`, or frame ownership.
    pub fn map_new(
        &mut self,
        va: u64,
        paddr: u64,
        perm: Perm,
        kind: MappingFrameKind,
        huge: bool,
    ) -> Result<TableEntry, MmuError> {
        if va >= USER_VA_LIMIT_48 {
            return Err(MmuError::NonCanonicalOrKernelVa);
        }
        if !self.granule.is_aligned(va, huge) || !self.granule.is_aligned(paddr, huge) {
            return Err(MmuError::MisalignedAddress);
        }
        if !perm.is_present() {
            return Err(MmuError::EmptyPermission);
        }
        if !kind.is_user_mappable() {
            return Err(MmuError::ForbiddenFrameKind);
        }
        if kind == MappingFrameKind::UserDevice && perm.is_executable() {
            return Err(MmuError::DeviceCannotExecute);
        }
        let bytes = self.granule.leaf_bytes(huge);
        let mut free_idx = None;
        for (idx, slot) in self.slots.iter().enumerate() {
            match slot {
                Some(existing) => {
                    let (SlotState::Valid(e) | SlotState::Breaking(e)) = existing.state;
                    let taken = e.granule.leaf_bytes(e.huge);
                    if overlap((existing.va, taken), (va, bytes)) {
                        return Err(MmuError::BreakBeforeMakeRequired);
                    }
                    if overlap((e.paddr, taken), (paddr, bytes)) {
                        return Err(MmuError::FrameAlreadyMapped);
                    }
                }
                None => {
                    if free_idx.is_none() {
                        free_idx = Some(idx);
                    }
                }
            }
        }
        let idx = free_idx.ok_or(MmuError::SlotTableFull)?;
        let mapping_gen = self.next_mapping_gen;
        let next_gen = mapping_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        let next_root_gen = self
            .root_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        let entry = TableEntry {
            paddr,
            perm,
            granule: self.granule,
            huge,
            kind,
            mapping_gen,
            exec_gen: if perm.is_executable() { 1 } else { 0 },
        };
        self.slots[idx] = Some(TableSlot {
            va,
            state: SlotState::Valid(entry),
        });
        self.next_mapping_gen = next_gen;
        self.root_gen = next_root_gen;
        Ok(entry)
    }

    /// Break a valid mapping (Break-Before-Make step 1), quarantining its physical
    /// frame until [`Self::retire_token`] consumes the exact [`RetirementToken`].
    pub fn break_entry(&mut self, va: u64) -> Result<RetirementToken, MmuError> {
        let next_root_gen = self
            .root_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        for slot in &mut self.slots {
            if let Some(slot) = slot
                && slot.va == va
            {
                return match slot.state {
                    SlotState::Valid(entry) => {
                        slot.state = SlotState::Breaking(entry);
                        self.root_gen = next_root_gen;
                        Ok(RetirementToken {
                            root: self.root,
                            va,
                            paddr: entry.paddr,
                            mapping_gen: entry.mapping_gen,
                            kind: entry.kind,
                        })
                    }
                    SlotState::Breaking(_) => Err(MmuError::BreakBeforeMakeRequired),
                };
            }
        }
        Err(MmuError::NotMapped)
    }

    /// Retire a broken mapping after remote shootdown acknowledgements complete (`FOS-INV-27`).
    ///
    /// Reusing a [`RetirementToken`] from an earlier mapping generation or foreign root
    /// is refused fail-closed without releasing any frame or clearing the live slot (`fos-b8s5`).
    pub fn retire_token(
        &mut self,
        token: &RetirementToken,
        remaining_ack_mask: u8,
    ) -> Result<u64, MmuError> {
        if token.root != self.root {
            return Err(MmuError::ForeignRetirementToken);
        }
        if remaining_ack_mask != 0 {
            return Err(MmuError::PendingRemoteAcks {
                remaining_mask: remaining_ack_mask,
            });
        }
        for slot_opt in &mut self.slots {
            if let Some(slot) = *slot_opt
                && slot.va == token.va
            {
                return match slot.state {
                    SlotState::Breaking(entry) => {
                        if entry.mapping_gen != token.mapping_gen || entry.paddr != token.paddr {
                            return Err(MmuError::StaleRetirementToken {
                                expected_gen: entry.mapping_gen,
                                provided_gen: token.mapping_gen,
                            });
                        }
                        *slot_opt = None;
                        Ok(entry.paddr)
                    }
                    SlotState::Valid(entry) => Err(MmuError::StaleRetirementToken {
                        expected_gen: entry.mapping_gen,
                        provided_gen: token.mapping_gen,
                    }),
                };
            }
        }
        Err(MmuError::StaleRetirementToken {
            expected_gen: 0,
            provided_gen: token.mapping_gen,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PcidBinding {
    pcid: u16,
    root: RootId,
    root_gen: u64,
    last_use: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct TlbSentinel {
    tag: u16,
    va: u64,
    owner_root: RootId,
    value: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PcidSwitchReport {
    pub pcid: u16,
    pub reused_cached: bool,
    pub recycled_and_flushed: bool,
    pub evicted_root: Option<RootId>,
}

/// `x86_64` per-CPU PCID ownership, LRU eviction, rollover flush, and non-global
/// leaf policy (`fos-5oti`, §9.6).
pub struct PcidSpace {
    cpu_count: usize,
    max_pcid: u16,
    use_seq: u64,
    active: [(u16, RootId, u64); MAX_CPUS],
    lru: [[Option<PcidBinding>; MAX_PCID_SLOTS]; MAX_CPUS],
    tlb: [[Option<TlbSentinel>; MAX_TLB_ENTRIES]; MAX_CPUS],
    pub flushes: u64,
}

impl PcidSpace {
    pub fn new(cpu_count: usize, max_pcid: u16) -> Result<Self, MmuError> {
        if cpu_count == 0
            || cpu_count > MAX_CPUS
            || max_pcid < 2
            || max_pcid as usize > MAX_PCID_SLOTS
        {
            return Err(MmuError::InvalidConfig);
        }
        Ok(Self {
            cpu_count,
            max_pcid,
            use_seq: 0,
            active: [(0, KERNEL_ONLY_ROOT, 0); MAX_CPUS],
            lru: [[None; MAX_PCID_SLOTS]; MAX_CPUS],
            tlb: [[None; MAX_TLB_ENTRIES]; MAX_CPUS],
            flushes: 0,
        })
    }

    /// Enforce `PTE.G == 0` on excluded user mappings across PCID/PGE transitions (§6.5).
    pub const fn validate_user_non_global(global_bit: bool) -> Result<(), MmuError> {
        if global_bit {
            Err(MmuError::GlobalBitForbidden)
        } else {
            Ok(())
        }
    }

    pub fn active_pcid(&self, cpu: usize) -> Result<u16, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        Ok(self.active[cpu].0)
    }

    /// Switch `cpu` to `(root, root_gen)`. `KERNEL_ONLY_ROOT` always uses `PCID 0`.
    /// When recycling an evicted PCID, flushes all cached TLB entries for that PCID
    /// before reuse unless `omit_recycle_flush` is set as a negative control (`fos-5oti`).
    pub fn switch_root(
        &mut self,
        cpu: usize,
        root: RootId,
        root_gen: u64,
        omit_recycle_flush: bool,
    ) -> Result<PcidSwitchReport, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if root == KERNEL_ONLY_ROOT {
            self.active[cpu] = (0, KERNEL_ONLY_ROOT, root_gen);
            return Ok(PcidSwitchReport {
                pcid: 0,
                reused_cached: true,
                recycled_and_flushed: false,
                evicted_root: None,
            });
        }
        self.use_seq = self
            .use_seq
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        let seq = self.use_seq;
        let cap = self.max_pcid as usize;

        for slot in &mut self.lru[cpu][..cap] {
            if let Some(slot) = slot
                && slot.root == root
                && slot.root_gen == root_gen
            {
                slot.last_use = seq;
                self.active[cpu] = (slot.pcid, root, root_gen);
                return Ok(PcidSwitchReport {
                    pcid: slot.pcid,
                    reused_cached: true,
                    recycled_and_flushed: false,
                    evicted_root: None,
                });
            }
        }

        // Allocate an unused PCID in 1..=max_pcid first.
        for idx in 0..cap {
            if self.lru[cpu][idx].is_none() {
                let pcid = (idx + 1) as u16;
                self.lru[cpu][idx] = Some(PcidBinding {
                    pcid,
                    root,
                    root_gen,
                    last_use: seq,
                });
                self.active[cpu] = (pcid, root, root_gen);
                return Ok(PcidSwitchReport {
                    pcid,
                    reused_cached: false,
                    recycled_and_flushed: false,
                    evicted_root: None,
                });
            }
        }

        // Evict the least-recently-used PCID that is not the currently active PCID.
        let current_pcid = self.active[cpu].0;
        let mut victim_idx = None;
        let mut oldest_use = u64::MAX;
        for (idx, binding) in self.lru[cpu][..cap].iter().enumerate() {
            if let Some(b) = binding
                && b.pcid != current_pcid
                && b.last_use < oldest_use
            {
                oldest_use = b.last_use;
                victim_idx = Some(idx);
            }
        }
        let victim_idx = victim_idx.unwrap_or(0);
        let Some(evicted) = self.lru[cpu][victim_idx] else {
            return Err(MmuError::InvalidConfig);
        };
        let pcid = evicted.pcid;

        if !omit_recycle_flush {
            for entry in &mut self.tlb[cpu] {
                if let Some(t) = entry
                    && t.tag == pcid
                {
                    *entry = None;
                }
            }
            self.flushes += 1;
        }

        self.lru[cpu][victim_idx] = Some(PcidBinding {
            pcid,
            root,
            root_gen,
            last_use: seq,
        });
        self.active[cpu] = (pcid, root, root_gen);
        Ok(PcidSwitchReport {
            pcid,
            reused_cached: false,
            recycled_and_flushed: !omit_recycle_flush,
            evicted_root: Some(evicted.root),
        })
    }

    pub fn cache_sentinel(&mut self, cpu: usize, va: u64, sentinel: u64) -> Result<(), MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let (pcid, root, _) = self.active[cpu];
        for slot in &mut self.tlb[cpu] {
            if let Some(t) = slot
                && t.tag == pcid
                && t.va == va
            {
                t.owner_root = root;
                t.value = sentinel;
                return Ok(());
            }
        }
        for slot in &mut self.tlb[cpu] {
            if slot.is_none() {
                *slot = Some(TlbSentinel {
                    tag: pcid,
                    va,
                    owner_root: root,
                    value: sentinel,
                });
                return Ok(());
            }
        }
        Err(MmuError::SlotTableFull)
    }

    pub fn probe_sentinel(
        &self,
        cpu: usize,
        va: u64,
        expected_root: RootId,
        fresh_value: u64,
    ) -> Result<u64, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let (pcid, _, _) = self.active[cpu];
        for entry in &self.tlb[cpu] {
            if let Some(entry) = entry
                && entry.tag == pcid
                && entry.va == va
            {
                if entry.owner_root != expected_root {
                    return Err(MmuError::StaleTlbSentinel {
                        cpu,
                        pcid,
                        leaked_root: entry.owner_root,
                        expected_root,
                        leaked_sentinel: entry.value,
                    });
                }
                return Ok(entry.value);
            }
        }
        Ok(fresh_value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct AsidBinding {
    asid: u16,
    root: RootId,
    asid_gen: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsidSwitchReport {
    pub asid: u16,
    pub asid_gen: u64,
    pub rollover_occurred: bool,
    pub pinned_active_cpus: usize,
}

/// `aarch64` ASID allocator (`TTBR0` ASID with `TCR_EL1.A1 = 0`), active-CPU pinning
/// across rollover, global inner-shareable flush before numeric reuse, and strict
/// Break-Before-Make validation (`fos-lpmw`, §9.6).
pub struct AsidSpace {
    cpu_count: usize,
    max_asid: u16,
    asid_gen: u64,
    next_asid: u16,
    active: [(u16, RootId, u64); MAX_CPUS],
    bindings: [Option<AsidBinding>; MAX_ASID_SLOTS],
    tlb: [[Option<TlbSentinel>; MAX_TLB_ENTRIES]; MAX_CPUS],
    pub rollovers: u64,
    pub global_flushes: u64,
}

impl AsidSpace {
    pub fn new(cpu_count: usize, max_asid: u16) -> Result<Self, MmuError> {
        if cpu_count == 0
            || cpu_count > MAX_CPUS
            || max_asid < 2
            || max_asid as usize > MAX_ASID_SLOTS
            || cpu_count >= max_asid as usize
        {
            return Err(MmuError::InvalidConfig);
        }
        Ok(Self {
            cpu_count,
            max_asid,
            asid_gen: 1,
            next_asid: 1,
            active: [(0, KERNEL_ONLY_ROOT, 1); MAX_CPUS],
            bindings: [None; MAX_ASID_SLOTS],
            tlb: [[None; MAX_TLB_ENTRIES]; MAX_CPUS],
            rollovers: 0,
            global_flushes: 0,
        })
    }

    /// Enforce Arm Break-Before-Make before changing a valid leaf's output address,
    /// block/page size, or memory attributes (§9.6, `fos-lpmw`).
    pub const fn validate_bbm_transition(
        old_valid: bool,
        broken_to_invalid_first: bool,
        tlbi_dsb_completed: bool,
    ) -> Result<(), MmuError> {
        if old_valid && (!broken_to_invalid_first || !tlbi_dsb_completed) {
            Err(MmuError::BreakBeforeMakeRequired)
        } else {
            Ok(())
        }
    }

    pub fn active_asid(&self, cpu: usize) -> Result<u16, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        Ok(self.active[cpu].0)
    }

    pub const fn asid_gen(&self) -> u64 {
        self.asid_gen
    }

    pub fn switch_root(
        &mut self,
        cpu: usize,
        root: RootId,
        omit_rollover_flush: bool,
    ) -> Result<AsidSwitchReport, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if root == KERNEL_ONLY_ROOT {
            self.active[cpu] = (0, KERNEL_ONLY_ROOT, self.asid_gen);
            return Ok(AsidSwitchReport {
                asid: 0,
                asid_gen: self.asid_gen,
                rollover_occurred: false,
                pinned_active_cpus: 0,
            });
        }
        let cap = self.max_asid as usize;
        for b in &self.bindings[..cap] {
            if let Some(b) = b
                && b.root == root
                && b.asid_gen == self.asid_gen
            {
                self.active[cpu] = (b.asid, root, self.asid_gen);
                return Ok(AsidSwitchReport {
                    asid: b.asid,
                    asid_gen: self.asid_gen,
                    rollover_occurred: false,
                    pinned_active_cpus: 0,
                });
            }
        }

        let mut rollover_occurred = false;
        let mut pinned_active_cpus = 0;

        if self.next_asid > self.max_asid {
            rollover_occurred = true;
            self.asid_gen = self
                .asid_gen
                .checked_add(1)
                .ok_or(MmuError::GenerationExhausted)?;
            self.rollovers += 1;
            self.bindings = [None; MAX_ASID_SLOTS];
            self.next_asid = 1;

            if !omit_rollover_flush {
                for c in 0..self.cpu_count {
                    self.tlb[c] = [None; MAX_TLB_ENTRIES];
                }
                self.global_flushes += 1;
            }

            // Re-pin every other active CPU's non-idle root before assigning to `cpu`.
            for c in 0..self.cpu_count {
                if c == cpu {
                    continue;
                }
                let (_, active_root, _) = self.active[c];
                if active_root == KERNEL_ONLY_ROOT {
                    continue;
                }
                let mut existing = None;
                for b in &self.bindings[..cap] {
                    if let Some(b) = b
                        && b.root == active_root
                        && b.asid_gen == self.asid_gen
                    {
                        existing = Some(b.asid);
                        break;
                    }
                }
                let pinned_asid = match existing {
                    Some(a) => a,
                    None => {
                        if self.next_asid > self.max_asid {
                            return Err(MmuError::SlotTableFull);
                        }
                        let a = self.next_asid;
                        self.next_asid += 1;
                        self.bindings[(a - 1) as usize] = Some(AsidBinding {
                            asid: a,
                            root: active_root,
                            asid_gen: self.asid_gen,
                        });
                        a
                    }
                };
                self.active[c] = (pinned_asid, active_root, self.asid_gen);
                pinned_active_cpus += 1;
            }
        }

        // Check if `root` was just pinned by another active CPU during rollover.
        for b in &self.bindings[..cap] {
            if let Some(b) = b
                && b.root == root
                && b.asid_gen == self.asid_gen
            {
                self.active[cpu] = (b.asid, root, self.asid_gen);
                return Ok(AsidSwitchReport {
                    asid: b.asid,
                    asid_gen: self.asid_gen,
                    rollover_occurred,
                    pinned_active_cpus,
                });
            }
        }

        if self.next_asid > self.max_asid {
            return Err(MmuError::SlotTableFull);
        }
        let asid = self.next_asid;
        self.next_asid += 1;
        self.bindings[(asid - 1) as usize] = Some(AsidBinding {
            asid,
            root,
            asid_gen: self.asid_gen,
        });
        self.active[cpu] = (asid, root, self.asid_gen);
        Ok(AsidSwitchReport {
            asid,
            asid_gen: self.asid_gen,
            rollover_occurred,
            pinned_active_cpus,
        })
    }

    pub fn cache_secret(&mut self, cpu: usize, va: u64, secret: u64) -> Result<(), MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let (asid, root, _) = self.active[cpu];
        for slot in &mut self.tlb[cpu] {
            if let Some(t) = slot
                && t.tag == asid
                && t.va == va
            {
                t.owner_root = root;
                t.value = secret;
                return Ok(());
            }
        }
        for slot in &mut self.tlb[cpu] {
            if slot.is_none() {
                *slot = Some(TlbSentinel {
                    tag: asid,
                    va,
                    owner_root: root,
                    value: secret,
                });
                return Ok(());
            }
        }
        Err(MmuError::SlotTableFull)
    }

    pub fn probe_secret(
        &self,
        cpu: usize,
        va: u64,
        expected_root: RootId,
        fresh_value: u64,
    ) -> Result<u64, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let (asid, _, _) = self.active[cpu];
        for entry in &self.tlb[cpu] {
            if let Some(entry) = entry
                && entry.tag == asid
                && entry.va == va
            {
                if entry.owner_root != expected_root {
                    return Err(MmuError::CrossRootAsidLeak {
                        cpu,
                        asid,
                        leaked_root: entry.owner_root,
                        expected_root,
                    });
                }
                return Ok(entry.value);
            }
        }
        Ok(fresh_value)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CpuLifecycle {
    Active {
        root: RootId,
        cached_gen: u64,
    },
    ParkedIdle {
        safe_root_installed: bool,
        barrier_done: bool,
        last_root: RootId,
        last_gen: u64,
    },
    Offline,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubpageRead {
    ParkedOnSplitting { split_gen: u64 },
    Value(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SplitOutcome {
    RolledForward,
    RestoredOriginal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SplitCompletion {
    pub split_gen: u64,
    pub outcome: SplitOutcome,
    pub woken_readers_mask: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum HugeSplitState {
    Inactive,
    Splitting {
        root: RootId,
        huge_va: u64,
        granule: Granule,
        split_gen: u64,
        target_mask: u8,
        acked_mask: u8,
        parked_readers_mask: u8,
        subpage_500_value: u64,
        requester_dead: bool,
    },
    SplitComplete {
        root: RootId,
        huge_va: u64,
        granule: Granule,
        split_gen: u64,
        subpage_500_value: u64,
    },
}

/// Unified multi-CPU shootdown, parked-CPU wake retirement (`fos-0pmt`),
/// separate instruction-cache publication (`fos-okdo`), and huge-page BBM split
/// coordinator (`fos-hmyw`) under plan §9.6.
pub struct ShootdownDomain {
    cpu_count: usize,
    root: RootId,
    root_gen: u64,
    cpus: [CpuLifecycle; MAX_CPUS],
    pending_shootdown_mask: u8,
    data_va: u64,
    data_value: u64,
    code_va: u64,
    code_word: u64,
    code_gen: u64,
    exec_gen: u64,
    writer_retired: bool,
    writable_alias_active: bool,
    icache_synced_gen: [u64; MAX_CPUS],
    next_split_gen: u64,
    split: HugeSplitState,
    pub wake_flushes: u64,
}

impl ShootdownDomain {
    pub fn new(
        cpu_count: usize,
        root: RootId,
        data_va: u64,
        code_va: u64,
    ) -> Result<Self, MmuError> {
        if cpu_count == 0 || cpu_count > MAX_CPUS || root == KERNEL_ONLY_ROOT {
            return Err(MmuError::InvalidConfig);
        }
        let mut cpus = [CpuLifecycle::Offline; MAX_CPUS];
        for slot in cpus.iter_mut().take(cpu_count) {
            *slot = CpuLifecycle::Active {
                root,
                cached_gen: 1,
            };
        }
        Ok(Self {
            cpu_count,
            root,
            root_gen: 1,
            cpus,
            pending_shootdown_mask: 0,
            data_va,
            data_value: 0xAA,
            code_va,
            code_word: 0,
            code_gen: 0,
            exec_gen: 0,
            writer_retired: true,
            writable_alias_active: false,
            icache_synced_gen: [0; MAX_CPUS],
            next_split_gen: 1,
            split: HugeSplitState::Inactive,
            wake_flushes: 0,
        })
    }

    pub const fn root_gen(&self) -> u64 {
        self.root_gen
    }

    pub const fn pending_shootdown_mask(&self) -> u8 {
        self.pending_shootdown_mask
    }

    pub fn cpu_state(&self, cpu: usize) -> Result<CpuLifecycle, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        Ok(self.cpus[cpu])
    }

    /// Park `cpu` onto the safe replacement root (`KERNEL_ONLY_ROOT`) with store-load
    /// ordering before clearing active membership (`fos-0pmt`, §9.6).
    pub fn park_cpu(&mut self, cpu: usize) -> Result<(), MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let (last_root, last_gen) = match self.cpus[cpu] {
            CpuLifecycle::Active { root, cached_gen } => (root, cached_gen),
            CpuLifecycle::ParkedIdle {
                last_root,
                last_gen,
                ..
            } => (last_root, last_gen),
            CpuLifecycle::Offline => (KERNEL_ONLY_ROOT, 0),
        };
        self.cpus[cpu] = CpuLifecycle::ParkedIdle {
            safe_root_installed: true,
            barrier_done: true,
            last_root,
            last_gen,
        };
        self.icache_synced_gen[cpu] = 0;
        let bit = 1u8 << cpu;
        self.pending_shootdown_mask &= !bit;
        if let HugeSplitState::Splitting {
            target_mask,
            acked_mask,
            ..
        } = &mut self.split
        {
            *target_mask &= !bit;
            *acked_mask &= !bit;
        }
        Ok(())
    }

    /// Take `cpu` offline and drop its active/icache proofs.
    pub fn offline_cpu(&mut self, cpu: usize) -> Result<(), MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        self.cpus[cpu] = CpuLifecycle::Offline;
        self.icache_synced_gen[cpu] = 0;
        let bit = 1u8 << cpu;
        self.pending_shootdown_mask &= !bit;
        if let HugeSplitState::Splitting {
            target_mask,
            acked_mask,
            ..
        } = &mut self.split
        {
            *target_mask &= !bit;
            *acked_mask &= !bit;
        }
        Ok(())
    }

    /// Invalidate `data_va` across all active CPUs on `self.root` and install `new_value`.
    /// Parked CPUs are NOT interrupted, retaining `last_gen < root_gen` until wake.
    pub fn invalidate_data(&mut self, new_value: u64) -> Result<u8, MmuError> {
        self.root_gen = self
            .root_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        self.data_value = new_value;
        let mut mask = 0u8;
        for cpu in 0..self.cpu_count {
            if let CpuLifecycle::Active { root, .. } = self.cpus[cpu]
                && root == self.root
            {
                mask |= 1u8 << cpu;
            }
        }
        self.pending_shootdown_mask = mask;
        Ok(mask)
    }

    /// Acknowledge active-CPU shootdown on `cpu`, advancing its cached generation.
    pub fn ack_data_shootdown(&mut self, cpu: usize) -> Result<(), MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let bit = 1u8 << cpu;
        if (self.pending_shootdown_mask & bit) == 0 {
            return Err(MmuError::StaleShootdownAck);
        }
        self.pending_shootdown_mask &= !bit;
        let pending_split_ack = matches!(
            self.split,
            HugeSplitState::Splitting {
                target_mask,
                acked_mask,
                ..
            } if ((target_mask & !acked_mask) & bit) != 0
        );
        if !pending_split_ack && let CpuLifecycle::Active { cached_gen, .. } = &mut self.cpus[cpu] {
            *cached_gen = self.root_gen;
        }
        Ok(())
    }

    /// Wake or rejoin `cpu` onto `self.root`: publishes active membership FIRST,
    /// compares `cached_gen` against `root_gen`, and flushes stale tags before use
    /// unless `omit_wake_flush` is set as a negative control (`fos-0pmt`).
    pub fn wake_cpu(&mut self, cpu: usize, omit_wake_flush: bool) -> Result<bool, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        let bit = 1u8 << cpu;
        if matches!(self.cpus[cpu], CpuLifecycle::Active { root, .. } if root == self.root) {
            let pending_split_ack = matches!(
                self.split,
                HugeSplitState::Splitting {
                    target_mask,
                    acked_mask,
                    ..
                } if ((target_mask & !acked_mask) & bit) != 0
            );
            if (self.pending_shootdown_mask & bit) != 0 || pending_split_ack {
                return Ok(false);
            }
        }
        let prior_gen = match self.cpus[cpu] {
            CpuLifecycle::Active { cached_gen, .. } => cached_gen,
            CpuLifecycle::ParkedIdle {
                safe_root_installed,
                barrier_done,
                last_gen,
                ..
            } => {
                if !safe_root_installed || !barrier_done {
                    return Err(MmuError::MissingPendingFence);
                }
                last_gen
            }
            CpuLifecycle::Offline => 0,
        };
        let stale = prior_gen < self.root_gen;
        let installed_gen = if stale && !omit_wake_flush {
            self.wake_flushes += 1;
            self.root_gen
        } else {
            prior_gen
        };
        self.cpus[cpu] = CpuLifecycle::Active {
            root: self.root,
            cached_gen: installed_gen,
        };
        Ok(stale && !omit_wake_flush)
    }

    /// Read `data_va` on `cpu`, trapping immediately if `cpu` still holds a stale tag (`fos-0pmt`).
    pub fn access_data(&self, cpu: usize, va: u64) -> Result<u64, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if va != self.data_va {
            return Err(MmuError::NotMapped);
        }
        match self.cpus[cpu] {
            CpuLifecycle::Active { root, cached_gen } if root == self.root => {
                if cached_gen != self.root_gen {
                    Err(MmuError::StaleTranslationOnWake {
                        cpu,
                        cached_gen,
                        live_gen: self.root_gen,
                    })
                } else {
                    Ok(self.data_value)
                }
            }
            _ => Err(MmuError::CpuNotActive),
        }
    }

    /// Core `writer_cpu` writes new executable bytes under a writable alias (`fos-okdo`).
    pub fn write_code_on_cpu(
        &mut self,
        writer_cpu: usize,
        va: u64,
        code_word: u64,
    ) -> Result<u64, MmuError> {
        if writer_cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if va != self.code_va {
            return Err(MmuError::NotMapped);
        }
        if !matches!(self.cpus[writer_cpu], CpuLifecycle::Active { root, .. } if root == self.root)
        {
            return Err(MmuError::CpuNotActive);
        }
        self.code_gen = self
            .code_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        self.code_word = code_word;
        self.writable_alias_active = true;
        self.writer_retired = false;
        Ok(self.code_gen)
    }

    /// Retire the code writer and remove the writable alias, emitting
    /// [`WriterRetirementEvidence`] for [`Self::sync_icache_for_exec`] (`fos-okdo`).
    pub fn retire_code_writer(
        &mut self,
        writer_cpu: usize,
        va: u64,
    ) -> Result<WriterRetirementEvidence, MmuError> {
        if writer_cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if va != self.code_va {
            return Err(MmuError::NotMapped);
        }
        if self.code_gen == 0 {
            return Err(MmuError::WriterNotRetired);
        }
        // Without a new generation the old proofs of synchronisation would
        // stand for the new code, so a refusal leaves the writer in place.
        self.exec_gen = self
            .exec_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        self.writable_alias_active = false;
        self.writer_retired = true;
        Ok(WriterRetirementEvidence {
            root: self.root,
            va,
            code_gen: self.code_gen,
            exec_gen: self.exec_gen,
        })
    }

    /// Separate instruction publication (`§9.6`, `fos-okdo`): consumes
    /// [`WriterRetirementEvidence`] and certifies instruction fetch on `target_cpu`
    /// ONLY (never silently certifying another CPU).
    pub fn sync_icache_for_exec(
        &mut self,
        target_cpu: usize,
        evidence: WriterRetirementEvidence,
    ) -> Result<(), MmuError> {
        if target_cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if !matches!(self.cpus[target_cpu], CpuLifecycle::Active { root, .. } if root == self.root)
        {
            return Err(MmuError::CpuNotActive);
        }
        if self.writable_alias_active {
            return Err(MmuError::WritableAliasActive);
        }
        if !self.writer_retired {
            return Err(MmuError::WriterNotRetired);
        }
        if evidence.root != self.root
            || evidence.va != self.code_va
            || evidence.code_gen != self.code_gen
            || evidence.exec_gen != self.exec_gen
        {
            return Err(MmuError::StaleWriterEvidence);
        }
        self.icache_synced_gen[target_cpu] = self.exec_gen;
        Ok(())
    }

    /// Fetch instructions at `va` on `cpu`; fails closed with
    /// [`MmuError::StaleInstructionCache`] until `cpu` completes [`Self::sync_icache_for_exec`].
    pub fn fetch_instruction(&self, cpu: usize, va: u64) -> Result<u64, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if va != self.code_va {
            return Err(MmuError::NotMapped);
        }
        if !matches!(self.cpus[cpu], CpuLifecycle::Active { root, .. } if root == self.root) {
            return Err(MmuError::CpuNotActive);
        }
        if self.writable_alias_active {
            return Err(MmuError::WritableAliasActive);
        }
        if self.exec_gen == 0 || self.icache_synced_gen[cpu] != self.exec_gen {
            return Err(MmuError::StaleInstructionCache {
                cpu,
                required_exec_gen: self.exec_gen,
                synced_exec_gen: self.icache_synced_gen[cpu],
            });
        }
        Ok(self.code_word)
    }

    /// Begin a Break-Before-Make huge-page split (`fos-hmyw`, §9.6): preallocated children
    /// assumed, publishes `SPLITTING(split_gen)`, invalidates the huge block, and requires
    /// table locks to be released before waiting on remote acknowledgements.
    pub fn begin_huge_split(
        &mut self,
        huge_va: u64,
        granule: Granule,
        caller_holds_table_lock: bool,
        subpage_500_value: u64,
    ) -> Result<(u64, u8), MmuError> {
        if caller_holds_table_lock {
            return Err(MmuError::LockHeldAcrossShootdown);
        }
        if !granule.is_aligned(huge_va, true) || huge_va >= USER_VA_LIMIT_48 {
            return Err(MmuError::MisalignedAddress);
        }
        if matches!(self.split, HugeSplitState::Splitting { .. }) {
            return Err(MmuError::SplitAlreadyActive);
        }
        let split_gen = self.next_split_gen;
        let next_split_gen = split_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        let next_root_gen = self
            .root_gen
            .checked_add(1)
            .ok_or(MmuError::GenerationExhausted)?;
        self.next_split_gen = next_split_gen;
        self.root_gen = next_root_gen;
        let mut target_mask = 0u8;
        for cpu in 0..self.cpu_count {
            if let CpuLifecycle::Active { root, .. } = self.cpus[cpu]
                && root == self.root
            {
                target_mask |= 1u8 << cpu;
            }
        }
        self.split = HugeSplitState::Splitting {
            root: self.root,
            huge_va,
            granule,
            split_gen,
            target_mask,
            acked_mask: 0,
            parked_readers_mask: 0,
            subpage_500_value,
            requester_dead: false,
        };
        Ok((split_gen, target_mask))
    }

    /// Mark the split requester as dead; the split must still roll forward or restore
    /// through the exact same remote-acknowledgement barrier (`fos-hmyw`, §9.6).
    pub fn mark_split_requester_dead(&mut self) -> Result<(), MmuError> {
        match &mut self.split {
            HugeSplitState::Splitting { requester_dead, .. } => {
                *requester_dead = true;
                Ok(())
            }
            _ => Err(MmuError::NoActiveSplit),
        }
    }

    /// Concurrent subpage read (e.g. subpage 500 mid-split): parks cleanly on
    /// `SPLITTING(g)` without ever signalling a hole (`fos-hmyw`).
    pub fn read_split_subpage(
        &mut self,
        cpu: usize,
        huge_va: u64,
        subpage_index: usize,
    ) -> Result<SubpageRead, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        match &mut self.split {
            HugeSplitState::Splitting {
                huge_va: active_va,
                granule,
                split_gen,
                parked_readers_mask,
                ..
            } if *active_va == huge_va => {
                if subpage_index >= granule.subpages_per_huge() {
                    return Err(MmuError::InvalidSubpageIndex);
                }
                *parked_readers_mask |= 1u8 << cpu;
                Ok(SubpageRead::ParkedOnSplitting {
                    split_gen: *split_gen,
                })
            }
            HugeSplitState::SplitComplete {
                huge_va: done_va,
                granule,
                subpage_500_value,
                ..
            } if *done_va == huge_va => {
                if subpage_index >= granule.subpages_per_huge() {
                    return Err(MmuError::InvalidSubpageIndex);
                }
                Ok(SubpageRead::Value(*subpage_500_value))
            }
            _ => Err(MmuError::NoActiveSplit),
        }
    }

    /// Deliver one remote shootdown acknowledgement for an active huge-page split (`fos-hmyw`).
    pub fn ack_huge_split(
        &mut self,
        cpu: usize,
        split_gen: u64,
        fence_completed: bool,
    ) -> Result<u8, MmuError> {
        if cpu >= self.cpu_count {
            return Err(MmuError::InvalidCpu);
        }
        if !matches!(self.cpus[cpu], CpuLifecycle::Active { root, .. } if root == self.root) {
            return Err(MmuError::CpuNotActive);
        }
        if !fence_completed {
            return Err(MmuError::MissingPendingFence);
        }
        match &mut self.split {
            HugeSplitState::Splitting {
                split_gen: active_gen,
                target_mask,
                acked_mask,
                ..
            } => {
                let bit = 1u8 << cpu;
                if split_gen != *active_gen || (*target_mask & bit) == 0 || (*acked_mask & bit) != 0
                {
                    return Err(MmuError::StaleShootdownAck);
                }
                *acked_mask |= bit;
                let remaining = *target_mask & !*acked_mask;
                if (self.pending_shootdown_mask & bit) == 0
                    && let CpuLifecycle::Active { cached_gen, .. } = &mut self.cpus[cpu]
                {
                    *cached_gen = self.root_gen;
                }
                Ok(remaining)
            }
            _ => Err(MmuError::StaleShootdownAck),
        }
    }

    /// Complete (roll forward or restore) an active huge-page split once every targeted
    /// remote CPU has acknowledged (`fos-hmyw`).
    pub fn finish_huge_split(
        &mut self,
        split_gen: u64,
        restore_original_if_dead: bool,
    ) -> Result<SplitCompletion, MmuError> {
        let HugeSplitState::Splitting {
            root,
            huge_va,
            granule,
            split_gen: active_gen,
            target_mask,
            acked_mask,
            parked_readers_mask,
            subpage_500_value,
            requester_dead,
        } = self.split
        else {
            return Err(MmuError::NoActiveSplit);
        };
        if split_gen != active_gen {
            return Err(MmuError::StaleShootdownAck);
        }
        let remaining_mask = target_mask & !acked_mask;
        if remaining_mask != 0 {
            return Err(MmuError::PendingRemoteAcks { remaining_mask });
        }
        if requester_dead && restore_original_if_dead {
            self.split = HugeSplitState::Inactive;
            Ok(SplitCompletion {
                split_gen,
                outcome: SplitOutcome::RestoredOriginal,
                woken_readers_mask: parked_readers_mask,
            })
        } else {
            self.split = HugeSplitState::SplitComplete {
                root,
                huge_va,
                granule,
                split_gen,
                subpage_500_value,
            };
            Ok(SplitCompletion {
                split_gen,
                outcome: SplitOutcome::RolledForward,
                woken_readers_mask: parked_readers_mask,
            })
        }
    }
}

/// The word in the frame the multi-CPU probe leaves ([`ProbePage::Old`]).
pub const PROBE_OLD: u32 = 0x0bad_01d0;
/// The word in the frame it goes to ([`ProbePage::New`]).
pub const PROBE_NEW: u32 = 0x600d_0e11;

/// Where the one address of the multi-CPU probe leads (`FRM.05`). No page is
/// writable and executable (`FOS-INV-11`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbePage {
    /// Nowhere.
    Unmapped,
    /// The frame that holds [`PROBE_OLD`], read-only.
    Old,
    /// The frame that holds [`PROBE_NEW`], read-only.
    New,
    /// The code frame, writable and never executable.
    CodeWrite,
    /// The code frame, executable and read-only.
    CodeExecute,
    /// The page of the two tasks that move between processors (`fos-zpsb`),
    /// for user mode, executable and read-only.
    Tasks,
}

/// What one processor does to its own cached copies in the multi-CPU probe.
/// The guest's processors and the tests' model run the same [`ProbeGate`].
pub trait ProbeCpu {
    /// The word at the probe address, through this processor's translation.
    fn load(&mut self) -> u32;
    /// What the function at the probe address returns.
    fn call(&mut self) -> u32;
    /// Be rid of this processor's translation of the probe address before
    /// the answer. On x86 it drops it here; on Arm the owner's broadcast did.
    fn invalidate(&mut self);
    /// Forget instructions fetched before the code was published.
    fn synchronize(&mut self);
    /// What a task can lose here. The migration probe takes each away once, to
    /// see that the loss is found.
    const RESIDUES: &'static [TaskLoss];
    /// Run this processor's task of `turn`, if any, in user mode until its
    /// time is up (`fos-zpsb`), and return what it had lost.
    fn task(&mut self, turn: TaskTurn) -> Option<TaskLoss>;
    /// This processor's part, as number `id`, while `victim` is interrupted
    /// where nothing masks it (`fos-n1sn`). False if it saw something wrong.
    fn interrupt(&mut self, id: u32, victim: u32) -> bool {
        let _ = (id, victim);
        true
    }
    /// One turn of a wait.
    fn relax(&mut self) {
        core::hint::spin_loop();
    }
}

/// The processor that changes the mapping and the code.
pub trait ProbeOwner: ProbeCpu {
    /// Whether a live leaf may be replaced while other processors still hold
    /// it. x86 allows that. Arm wants break-before-make, so there no
    /// processor may use the address between the two.
    const REPLACES_LIVE: bool;
    /// Lead the probe address to `page` and drop this processor's own
    /// translation. On Arm also break before make, with the broadcast that
    /// drops every processor's. False: refused, nothing changed.
    fn map(&mut self, page: ProbePage) -> bool;
    /// Write a function that returns `value` through the probe address.
    fn write_code(&mut self, value: u32);
    /// Make the code written last what any processor fetches next.
    fn publish_code(&mut self);
    /// Make a native call from the page of the tasks, which is no call
    /// gateway, and say what the kernel takes it for, wherever the gateway
    /// lies (`fos-91zi`).
    fn stray_call(&mut self) -> CallReport {
        CallReport::default()
    }
    /// Whether to go on to [`ProbeCpu::interrupt`] after the tasks.
    fn interrupts(&self) -> bool {
        false
    }
}

/// What the multi-CPU probe saw. Each count is of processors, the owner
/// included.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProbeReport {
    /// Took part, and should have.
    pub cpus: u32,
    pub expected: u32,
    /// Read the first frame before the change.
    pub first: u32,
    /// Still read it after the change and before their invalidation, which
    /// shows that they had it cached. `None` where the architecture forbids
    /// the read.
    pub cached: Option<u32>,
    /// Read the second frame after every processor's acknowledgement.
    pub fresh: u32,
    /// Ran the first function, then the one written over it.
    pub code_first: u32,
    pub code_fresh: u32,
    /// Every processor answered every step and the address leads nowhere.
    pub retired: bool,
    /// The migration probe, which only runs when this one passed.
    pub tasks: TaskReport,
    /// The owner's stray call, after the last turn of the tasks.
    pub calls: CallReport,
}

impl ProbeReport {
    /// Whether no processor used a stale translation or stale instructions.
    pub fn passed(&self) -> bool {
        self.retired
            && self.cpus == self.expected
            && [self.first, self.fresh, self.code_first, self.code_fresh]
                .iter()
                .all(|&count| count == self.cpus)
    }
}

impl core::fmt::Display for ProbeReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "cpus={} expected_cpus={} first={} cached=",
            self.cpus, self.expected, self.first
        )?;
        match self.cached {
            Some(count) => write!(f, "{count}")?,
            None => f.write_str("none")?,
        }
        write!(
            f,
            " fresh={} code_first={} code_fresh={} retired={} {}",
            self.fresh,
            self.code_first,
            self.code_fresh,
            u8::from(self.retired),
            if self.passed() { "ok" } else { "fail" }
        )
    }
}

/// What a task that moves between processors found changed (`fos-zpsb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TaskLoss {
    Integer = 1,
    Vector = 2,
    X87 = 3,
    /// The floating-point control words.
    Control = 4,
    ThreadPointer = 5,
    Watchpoint = 6,
    /// The task did not get on, however long its turn.
    Stalled = 7,
    /// Something other than the timer ended the turn, or it never began.
    Trap = 8,
    /// The keys that sign its pointers (`fos-vggb`).
    Keys = 9,
}

impl TaskLoss {
    const ALL: [Self; 9] = [
        Self::Integer,
        Self::Vector,
        Self::X87,
        Self::Control,
        Self::ThreadPointer,
        Self::Watchpoint,
        Self::Stalled,
        Self::Trap,
        Self::Keys,
    ];

    pub fn from_code(code: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|&loss| loss as u32 == code)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Integer => "integer",
            Self::Vector => "vector",
            Self::X87 => "x87",
            Self::Control => "control",
            Self::ThreadPointer => "thread_pointer",
            Self::Watchpoint => "watchpoint",
            Self::Stalled => "stalled",
            Self::Trap => "trap",
            Self::Keys => "keys",
        }
    }
}

/// One processor's part in one turn of the migration probe (`fos-zpsb`): two
/// tasks run at the same time on two processors, and then each moves on to the
/// next one, so every processor runs both.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskTurn {
    pub turn: u32,
    /// This processor, from 0 in the order they joined, of `cpus`.
    pub cpu: u32,
    pub cpus: u32,
    /// What this run takes away.
    pub residue: Option<TaskLoss>,
}

impl TaskTurn {
    /// Turns after which every processor has run both tasks twice.
    pub const fn count(cpus: u32) -> u32 {
        if cpus < 2 { 4 } else { cpus * 2 }
    }

    /// The task this processor runs, 0 or 1. A processor on its own takes them
    /// in turn.
    pub const fn task(self) -> Option<usize> {
        if self.cpus < 2 {
            return Some((self.turn % 2) as usize);
        }
        if self.turn % self.cpus == self.cpu {
            Some(0)
        } else if (self.turn + 1) % self.cpus == self.cpu {
            Some(1)
        } else {
            None
        }
    }

    /// Whether the task has not run before.
    pub const fn first(self) -> bool {
        self.turn == 0 || (self.cpus < 2 && self.turn == 1)
    }

    /// What the task has to begin again with as the other task would have it:
    /// in the second turn of a run that takes something away.
    pub const fn damage(self) -> Option<TaskLoss> {
        if self.turn == 1 { self.residue } else { None }
    }

    /// What the gate passes for a turn. No more than 128 processors start.
    const fn word(turn: u32, cpus: u32, residue: Option<TaskLoss>) -> u32 {
        let residue = match residue {
            Some(loss) => loss as u32,
            None => 0,
        };
        turn << 16 | residue << 8 | cpus
    }

    fn from_word(word: u32, cpu: u32) -> Self {
        Self {
            turn: word >> 16,
            cpu,
            cpus: word & 0xff,
            residue: TaskLoss::from_code(word >> 8 & 0xff),
        }
    }
}

/// What the migration probe saw.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TaskReport {
    pub cpus: u32,
    /// Turns that went well, and those there should be.
    pub turns: u32,
    pub expected: u32,
    /// What a task lost in the turn after those, and on which processor.
    pub lost: Option<(u32, TaskLoss)>,
    /// Things taken away from the tasks afterwards, and those they named.
    pub seeded: u32,
    pub caught: u32,
    /// Every processor answered every turn and the address leads nowhere.
    pub retired: bool,
}

impl TaskReport {
    /// Whether the tasks kept every register on every processor, and would
    /// have noticed otherwise.
    pub fn passed(&self) -> bool {
        self.retired
            && self.turns > 0
            && self.turns == self.expected
            && self.lost.is_none()
            && self.seeded > 0
            && self.caught == self.seeded
    }
}

impl core::fmt::Display for TaskReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "tasks=2 cpus={} turns={} expected_turns={} lost=",
            self.cpus, self.turns, self.expected
        )?;
        match self.lost {
            Some((cpu, loss)) => write!(f, "{}:cpu{cpu}", loss.name())?,
            None => f.write_str("none")?,
        }
        write!(
            f,
            " seeded={} caught={} retired={} {}",
            self.seeded,
            self.caught,
            u8::from(self.retired),
            if self.passed() { "ok" } else { "fail" }
        )
    }
}

/// One step of the probe, which every processor does before the next begins.
#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeStep {
    Load = 1,
    Call = 2,
    Invalidate = 3,
    Synchronize = 4,
    End = 5,
    Task = 6,
    Interrupt = 7,
}

/// The joined count's flag: the owner has begun, nobody joins any more.
const PROBE_CLOSED: u32 = 1 << 31;
/// A step word is its number times this, plus the [`ProbeStep`].
const PROBE_STEPS: u32 = 8;

/// The stale-translation and stale-instruction probe of `FRM.05`
/// (`fos-0pmt`, `fos-okdo`): one owner changes where an address leads, then
/// the code there, and every processor uses the address at each stage. The
/// owner begins a step only when all have answered the one before. So no
/// processor touches the address while it leads nowhere, which matters where
/// a secondary has no fault handler.
pub struct ProbeGate {
    joined: core::sync::atomic::AtomicU32,
    step: core::sync::atomic::AtomicU32,
    want: core::sync::atomic::AtomicU32,
    done: core::sync::atomic::AtomicU32,
    matched: core::sync::atomic::AtomicU32,
    /// The first loss of a run of the tasks: the processor, then the
    /// [`TaskLoss`] in the low byte. Zero for none.
    lost: core::sync::atomic::AtomicU32,
}

impl Default for ProbeGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ProbeGate {
    /// A gate for one run.
    pub const fn new() -> Self {
        use core::sync::atomic::AtomicU32;
        Self {
            joined: AtomicU32::new(0),
            step: AtomicU32::new(0),
            want: AtomicU32::new(0),
            done: AtomicU32::new(0),
            matched: AtomicU32::new(0),
            lost: AtomicU32::new(0),
        }
    }

    /// Do `step` on processor `id`: whether it gave `want`.
    fn perform<C: ProbeCpu>(&self, cpu: &mut C, id: u32, step: u32, want: u32) -> Option<bool> {
        use core::sync::atomic::Ordering;
        if step == ProbeStep::Load as u32 {
            Some(cpu.load() == want)
        } else if step == ProbeStep::Call as u32 {
            Some(cpu.call() == want)
        } else if step == ProbeStep::Invalidate as u32 {
            cpu.invalidate();
            Some(true)
        } else if step == ProbeStep::Synchronize as u32 {
            cpu.synchronize();
            Some(true)
        } else if step == ProbeStep::Task as u32 {
            let lost = cpu.task(TaskTurn::from_word(want, id));
            if let Some(loss) = lost {
                let word = id << 8 | loss as u32;
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "only the first loss of a run is kept"
                )]
                let _ = (self.lost).compare_exchange(0, word, Ordering::Relaxed, Ordering::Relaxed);
            }
            Some(lost.is_none())
        } else if step == ProbeStep::Interrupt as u32 {
            Some(cpu.interrupt(id, want))
        } else {
            None
        }
    }

    /// Another processor's part, until the owner ends the run or gives no
    /// step for `patience` turns. One that comes after the owner began does
    /// nothing: nobody waits for it, and the address may lead nowhere.
    pub fn follow<C: ProbeCpu>(&self, cpu: &mut C, patience: u64) {
        use core::sync::atomic::Ordering;
        let before = self.joined.fetch_add(1, Ordering::AcqRel);
        if before & PROBE_CLOSED != 0 {
            return;
        }
        let mut last = 0;
        loop {
            let mut waited = 0;
            let word = loop {
                let word = self.step.load(Ordering::Acquire);
                if word != last {
                    break word;
                }
                if waited >= patience {
                    return;
                }
                waited += 1;
                cpu.relax();
            };
            last = word;
            let want = self.want.load(Ordering::Relaxed);
            let Some(matched) = self.perform(cpu, before + 1, word % PROBE_STEPS, want) else {
                return;
            };
            self.matched
                .fetch_add(u32::from(matched), Ordering::Relaxed);
            self.done.fetch_add(1, Ordering::Release);
        }
    }

    /// The owner's part: wait up to `patience` turns for `others` processors
    /// to join, and again for each step. If one stops answering, the address
    /// stays as it is, since that processor may still use it.
    pub fn run<C: ProbeOwner>(&self, cpu: &mut C, others: u32, patience: u64) -> ProbeReport {
        use core::sync::atomic::Ordering;
        let mut waited = 0;
        while self.joined.load(Ordering::Acquire) < others && waited < patience {
            waited += 1;
            cpu.relax();
        }
        let joined = self.joined.fetch_or(PROBE_CLOSED, Ordering::AcqRel) & !PROBE_CLOSED;
        let mut report = ProbeReport {
            cpus: joined.saturating_add(1),
            expected: others.saturating_add(1),
            ..ProbeReport::default()
        };
        let mut lead = ProbeLead {
            gate: self,
            cpu,
            joined,
            patience,
            number: 0,
        };
        report.retired = lead.probe(&mut report).is_some();
        if report.passed() {
            report.tasks.retired = lead.tasks(&mut report.tasks, &mut report.calls).is_some();
        }
        if report.tasks.passed() && lead.cpu.interrupts() {
            lead.interrupts();
        }
        lead.begin(ProbeStep::End, 0);
        report
    }
}

/// The owner's side of a run.
struct ProbeLead<'a, C> {
    gate: &'a ProbeGate,
    cpu: &'a mut C,
    joined: u32,
    patience: u64,
    number: u32,
}

impl<C: ProbeOwner> ProbeLead<'_, C> {
    /// Publish the next step.
    fn begin(&mut self, step: ProbeStep, want: u32) {
        use core::sync::atomic::Ordering;
        self.gate.want.store(want, Ordering::Relaxed);
        self.gate.matched.store(0, Ordering::Relaxed);
        self.gate.done.store(0, Ordering::Relaxed);
        self.number += 1;
        self.gate
            .step
            .store(self.number * PROBE_STEPS + step as u32, Ordering::Release);
    }

    /// Have every processor do `step`: how many gave `want`, or `None` when
    /// one did not answer.
    fn all(&mut self, step: ProbeStep, want: u32) -> Option<u32> {
        use core::sync::atomic::Ordering;
        self.begin(step, want);
        let own = self.gate.perform(self.cpu, 0, step as u32, want)?;
        let mut waited = 0;
        while self.gate.done.load(Ordering::Acquire) < self.joined {
            if waited >= self.patience {
                return None;
            }
            waited += 1;
            self.cpu.relax();
        }
        Some(self.gate.matched.load(Ordering::Relaxed) + u32::from(own))
    }

    /// Lead the address to `page` and have every processor drop the old
    /// translation.
    fn turn(&mut self, page: ProbePage) -> Option<()> {
        if !self.cpu.map(page) {
            return None;
        }
        self.all(ProbeStep::Invalidate, 0).map(|_| ())
    }

    /// The whole run, or `None` where it stopped.
    fn probe(&mut self, report: &mut ProbeReport) -> Option<()> {
        self.turn(ProbePage::Old)?;
        report.first = self.all(ProbeStep::Load, PROBE_OLD)?;
        if !self.cpu.map(ProbePage::New) {
            return None;
        }
        if C::REPLACES_LIVE {
            report.cached = Some(self.all(ProbeStep::Load, PROBE_OLD)?);
        }
        self.all(ProbeStep::Invalidate, 0)?;
        report.fresh = self.all(ProbeStep::Load, PROBE_NEW)?;
        // A processor with a stale translation would run a page of data, and
        // fault.
        if report.fresh == report.cpus {
            report.code_first = self.code(1)?;
            report.code_fresh = self.code(2)?;
        }
        self.turn(ProbePage::Unmapped)
    }

    /// Move the two tasks around all processors, twice, then take one thing at
    /// a time away from them. `None` where a processor gave no answer: it may
    /// still run a task, so the page stays.
    fn tasks(&mut self, report: &mut TaskReport, calls: &mut CallReport) -> Option<()> {
        report.cpus = self.joined + 1;
        report.expected = TaskTurn::count(report.cpus);
        report.seeded = C::RESIDUES.len() as u32;
        self.turn(ProbePage::Tasks)?;
        (report.turns, report.lost) = self.migrate(report.expected, None)?;
        // Tasks that lose something by themselves say nothing about the rest.
        if report.lost.is_none() {
            for &residue in C::RESIDUES {
                let (_, lost) = self.migrate(2, Some(residue))?;
                report.caught += u32::from(lost.is_some_and(|(_, loss)| loss == residue));
            }
        }
        *calls = self.cpu.stray_call();
        self.turn(ProbePage::Unmapped)
    }

    /// Have the first two processors interrupt each other, one after the other,
    /// over the page of the tasks. What they saw is theirs to report. `None`
    /// where a processor gave no answer or saw something wrong. The owner is
    /// interrupted last, so that it can still say so.
    fn interrupts(&mut self) -> Option<()> {
        if self.joined == 0 {
            return None;
        }
        self.turn(ProbePage::Tasks)?;
        for victim in [1, 0] {
            if self.all(ProbeStep::Interrupt, victim)? != self.joined + 1 {
                return None;
            }
        }
        self.turn(ProbePage::Unmapped)
    }

    /// Up to `turns` turns of two new tasks: those that went well, and the
    /// loss that ended the run.
    #[allow(clippy::type_complexity)]
    fn migrate(
        &mut self,
        turns: u32,
        residue: Option<TaskLoss>,
    ) -> Option<(u32, Option<(u32, TaskLoss)>)> {
        use core::sync::atomic::Ordering;
        self.gate.lost.store(0, Ordering::Relaxed);
        let cpus = self.joined + 1;
        for turn in 0..turns {
            let word = TaskTurn::word(turn, cpus, residue);
            if self.all(ProbeStep::Task, word)? != cpus {
                let lost = self.gate.lost.load(Ordering::Relaxed);
                let loss = TaskLoss::from_code(lost & 0xff).unwrap_or(TaskLoss::Trap);
                return Some((turn, Some((lost >> 8, loss))));
            }
        }
        Some((turns, None))
    }

    /// Write a function that returns `value`, publish it, and have every
    /// processor run it.
    fn code(&mut self, value: u32) -> Option<u32> {
        self.turn(ProbePage::CodeWrite)?;
        self.cpu.write_code(value);
        self.turn(ProbePage::CodeExecute)?;
        self.cpu.publish_code();
        self.all(ProbeStep::Synchronize, 0)?;
        self.all(ProbeStep::Call, value)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn huge_split_advances_root_gen_so_parked_cpu_flushes_on_wake() {
        let mut dom = ShootdownDomain::new(2, RootId(8), 0x40_0000, 0x50_0000).unwrap();
        let huge_va = 0x20_0000;
        dom.park_cpu(1).unwrap();

        let (gen_id, target_mask) = dom
            .begin_huge_split(huge_va, Granule::Page4K, false, 0x500_C0DE)
            .unwrap();
        assert_eq!(target_mask, 0b01);
        assert_eq!(dom.ack_huge_split(0, gen_id, true), Ok(0));
        dom.finish_huge_split(gen_id, false).unwrap();

        // Active CPU 0 acked the split and stays synchronized.
        assert!(dom.access_data(0, 0x40_0000).is_ok());

        // Parked CPU 1 MUST observe stale root_gen and flush on wake (FOS-INV-27).
        assert_eq!(dom.wake_cpu(1, false), Ok(true));
        assert_eq!(dom.wake_flushes, 1);

        // Active CPU with both data shootdown and huge split pending MUST NOT advance
        // cached_gen on ack_data_shootdown alone or via wake_cpu bypass.
        let mut dom2 = ShootdownDomain::new(3, RootId(9), 0x40_0000, 0x50_0000).unwrap();
        let data_mask = dom2.invalidate_data(0xDEAD_BEEF).unwrap();
        assert_eq!(data_mask, 0b111);
        let (split_gen2, split_mask2) = dom2
            .begin_huge_split(huge_va, Granule::Page4K, false, 0x500_F00D)
            .unwrap();
        assert_eq!(split_mask2, 0b111);
        assert_eq!(dom2.wake_cpu(0, false), Ok(false));
        assert!(matches!(
            dom2.access_data(0, 0x40_0000),
            Err(MmuError::StaleTranslationOnWake { cpu: 0, .. })
        ));
        dom2.ack_data_shootdown(0).unwrap();
        assert!(matches!(
            dom2.access_data(0, 0x40_0000),
            Err(MmuError::StaleTranslationOnWake { cpu: 0, .. })
        ));
        assert_eq!(dom2.wake_cpu(0, false), Ok(false));
        dom2.ack_huge_split(0, split_gen2, true).unwrap();
        assert_eq!(dom2.access_data(0, 0x40_0000), Ok(0xDEAD_BEEF));

        // Parking / offlining CPUs mid-split retires their pending target bits and
        // refuses subsequent ack_huge_split from non-active CPUs.
        dom2.park_cpu(1).unwrap();
        dom2.offline_cpu(2).unwrap();
        assert_eq!(
            dom2.ack_huge_split(1, split_gen2, true),
            Err(MmuError::CpuNotActive)
        );
        assert_eq!(
            dom2.ack_huge_split(2, split_gen2, true),
            Err(MmuError::CpuNotActive)
        );
        dom2.finish_huge_split(split_gen2, false).unwrap();
        assert_eq!(dom2.wake_cpu(1, false), Ok(true));
        assert_eq!(dom2.access_data(1, 0x40_0000), Ok(0xDEAD_BEEF));
    }
}
