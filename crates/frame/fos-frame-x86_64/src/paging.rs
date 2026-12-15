//! x86_64 4-level page-table encoding, W^X verification, and guard-page splitting (plan §§6.5, 6.8).
//! 100% safe Rust.

pub const PAGE_SIZE_4K: u64 = 4096;
pub const PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
pub const ENTRIES_PER_TABLE: usize = 512;

pub const PTE_PRESENT: u64 = 1 << 0;
pub const PTE_WRITABLE: u64 = 1 << 1;
pub const PTE_USER: u64 = 1 << 2;
pub const PTE_WRITE_THROUGH: u64 = 1 << 3;
pub const PTE_CACHE_DISABLE: u64 = 1 << 4;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_NO_EXECUTE: u64 = 1 << 63;

pub const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
pub const ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingError {
    MisalignedAddress,
    NonCanonicalAddress,
    WritableAndExecutable,
    GlobalBitForbidden,
    GuardPageMapped,
    OutOfEarlyIdentityRange,
}

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct PageTable {
    pub entries: [u64; ENTRIES_PER_TABLE],
}

impl PageTable {
    pub const fn empty() -> Self {
        Self {
            entries: [0; ENTRIES_PER_TABLE],
        }
    }
}

/// Decompose a canonical 48-bit virtual address into `(pml4, pdpt, pd, pt)` indices.
pub const fn split_vaddr(vaddr: u64) -> Result<(usize, usize, usize, usize), PagingError> {
    if !is_canonical_48(vaddr) {
        return Err(PagingError::NonCanonicalAddress);
    }
    let pml4 = ((vaddr >> 39) & 0x1FF) as usize;
    let pdpt = ((vaddr >> 30) & 0x1FF) as usize;
    let pd = ((vaddr >> 21) & 0x1FF) as usize;
    let pt = ((vaddr >> 12) & 0x1FF) as usize;
    Ok((pml4, pdpt, pd, pt))
}

/// Check 48-bit x86_64 canonicality (bits 63..48 must sign-extend bit 47, §6.5).
pub const fn is_canonical_48(addr: u64) -> bool {
    let top = addr >> 47;
    top == 0 || top == 0x1_FFFF
}

/// Build a validated 4 KiB leaf PTE enforcing W^X and `PTE.G == 0` (§6.5, FOS-INV-11).
pub const fn make_leaf_4k(
    paddr: u64,
    writable: bool,
    executable: bool,
    device_mmio: bool,
) -> Result<u64, PagingError> {
    if (paddr & (PAGE_SIZE_4K - 1)) != 0 || (paddr & !ADDR_MASK_4K) != 0 {
        return Err(PagingError::MisalignedAddress);
    }
    if writable && executable {
        return Err(PagingError::WritableAndExecutable);
    }
    let mut flags = PTE_PRESENT;
    if writable {
        flags |= PTE_WRITABLE;
    }
    if !executable {
        flags |= PTE_NO_EXECUTE;
    }
    if device_mmio {
        flags |= PTE_WRITE_THROUGH | PTE_CACHE_DISABLE;
    }
    Ok(paddr | flags)
}

/// Validate an individual leaf PTE against W^X and non-global (`PTE.G == 0`) rules.
pub const fn validate_leaf_pte(pte: u64) -> Result<(), PagingError> {
    if (pte & PTE_PRESENT) == 0 {
        return Ok(());
    }
    if (pte & PTE_GLOBAL) != 0 {
        return Err(PagingError::GlobalBitForbidden);
    }
    let writable = (pte & PTE_WRITABLE) != 0;
    let executable = (pte & PTE_NO_EXECUTE) == 0;
    if writable && executable {
        return Err(PagingError::WritableAndExecutable);
    }
    Ok(())
}

/// Static 4-level early identity page-table bundle covering `0..4 GiB` with strict W^X
/// across every single leaf descriptor (FOS-INV-11, plan §6.5):
/// - All unsplit 2 MiB pages are `RW + NX` (non-global, `PTE.G == 0`).
/// - Up to two 2 MiB windows covering `[text_start, text_end)`, both guards and
///   `boot_info` are split into 4 KiB pages. Text is RO + X, both guards are
///   unmapped, BootInfo is RO + NX and every other 4 KiB page is RW + NX.
#[repr(C, align(4096))]
pub struct EarlyPageTables {
    pub pml4: PageTable,
    pub pdpt: PageTable,
    pub pds: [PageTable; 4],
    pub pt_a: PageTable,
    pub pt_b: PageTable,
}

impl EarlyPageTables {
    /// Check the complete byte span before loading CR3. Only follow links
    /// into our own contiguous bundle, never dereference a PTE as a pointer.
    pub fn maps_boot_data(&self, root: u64, start: u64, len: u64) -> bool {
        self.maps_data(root, start, len, true)
    }

    pub fn maps_boot_info(&self, root: u64, page: u64) -> bool {
        page.is_multiple_of(PAGE_SIZE_4K) && self.maps_data(root, page, PAGE_SIZE_4K, false)
    }

    fn maps_data(&self, root: u64, start: u64, len: u64, writable: bool) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        // The last GiB of the early identity map is reserved for MMIO.
        if len == 0 || end > (3 << 30) || root & !ADDR_MASK_4K != 0 {
            return false;
        }
        let link = |offset: usize| (root + offset as u64) | PTE_PRESENT | PTE_WRITABLE;
        if self.pml4.entries[0] != link(core::mem::offset_of!(Self, pdpt)) {
            return false;
        }
        let mut addr = start & ADDR_MASK_4K;
        while addr < end {
            let gb = (addr >> 30) as usize;
            let pd = core::mem::offset_of!(Self, pds) + gb * core::mem::size_of::<PageTable>();
            if self.pdpt.entries[gb] != link(pd) {
                return false;
            }
            let entry = self.pds[gb].entries[((addr >> 21) & 511) as usize];
            let flags = PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE;
            if entry & PTE_HUGE != 0 {
                if !writable || entry != (addr & ADDR_MASK_2M) | flags | PTE_HUGE {
                    return false;
                }
                addr = (addr & ADDR_MASK_2M) + PAGE_SIZE_2M;
                continue;
            }
            let pt = if entry == link(core::mem::offset_of!(Self, pt_a)) {
                &self.pt_a
            } else if entry == link(core::mem::offset_of!(Self, pt_b)) {
                &self.pt_b
            } else {
                return false;
            };
            let leaf =
                addr | PTE_PRESENT | PTE_NO_EXECUTE | if writable { PTE_WRITABLE } else { 0 };
            if pt.entries[((addr >> 12) & 511) as usize] != leaf {
                return false;
            }
            addr += PAGE_SIZE_4K;
        }
        true
    }

    pub const fn empty() -> Self {
        Self {
            pml4: PageTable::empty(),
            pdpt: PageTable::empty(),
            pds: [PageTable::empty(); 4],
            pt_a: PageTable::empty(),
            pt_b: PageTable::empty(),
        }
    }

    /// Populate early identity tables for `0..4 GiB` with section-accurate W^X (`RO + X` for
    /// `[text_start, text_end)`, unmapped guard, RO + NX BootInfo, RW + NX elsewhere) and verify
    /// every leaf PTE against `validate_leaf_pte`.
    #[allow(clippy::too_many_arguments)]
    pub fn build_identity_4g(
        &mut self,
        pdpt_phys: u64,
        pds_phys: [u64; 4],
        pt_a_phys: u64,
        pt_b_phys: u64,
        text_start: u64,
        text_end: u64,
        guards: [u64; 2],
        boot_info: u64,
    ) -> Result<(), PagingError> {
        if guards.iter().any(|addr| addr & (PAGE_SIZE_4K - 1) != 0)
            || (boot_info & (PAGE_SIZE_4K - 1)) != 0
            || (text_start & (PAGE_SIZE_4K - 1)) != 0
            || (text_end & (PAGE_SIZE_4K - 1)) != 0
            || (pdpt_phys & 0xFFF) != 0
            || (pt_a_phys & 0xFFF) != 0
            || (pt_b_phys & 0xFFF) != 0
        {
            return Err(PagingError::MisalignedAddress);
        }
        if text_start >= text_end {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        if guards
            .iter()
            .any(|addr| (text_start..text_end).contains(addr))
            || (text_start..text_end).contains(&boot_info)
        {
            return Err(PagingError::WritableAndExecutable);
        }
        // Splitting an MMIO block would also change the cache type of its neighbours.
        const RAM_END: u64 = 3 << 30;
        if guards.iter().any(|&addr| addr >= RAM_END)
            || boot_info >= RAM_END
            || guards.contains(&boot_info)
            || guards[0] == guards[1]
            || text_end > RAM_END
        {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }

        self.pml4 = PageTable::empty();
        self.pdpt = PageTable::empty();
        self.pt_a = PageTable::empty();
        self.pt_b = PageTable::empty();

        self.pml4.entries[0] = pdpt_phys | PTE_PRESENT | PTE_WRITABLE;

        for (gb, (pd, &pd_phys)) in self.pds.iter_mut().zip(pds_phys.iter()).enumerate() {
            if (pd_phys & 0xFFF) != 0 {
                return Err(PagingError::MisalignedAddress);
            }
            self.pdpt.entries[gb] = pd_phys | PTE_PRESENT | PTE_WRITABLE;
            let gb_base = (gb as u64) << 30;
            for (entry, slot) in pd.entries.iter_mut().enumerate() {
                let paddr = gb_base + (entry as u64) * PAGE_SIZE_2M;
                // Every 2 MiB block is strictly RW + NX (non-global); 3..4 GiB MMIO is uncacheable.
                let flags = if gb == 3 {
                    PTE_PRESENT
                        | PTE_WRITABLE
                        | PTE_HUGE
                        | PTE_WRITE_THROUGH
                        | PTE_CACHE_DISABLE
                        | PTE_NO_EXECUTE
                } else {
                    PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NO_EXECUTE
                };
                *slot = paddr | flags;
            }
        }

        // Collect distinct 2 MiB blocks covering the guards, BootInfo and text.
        let mut split_slots: [(usize, usize); 2] = [(usize::MAX, usize::MAX); 2];
        let mut split_count = 0usize;
        let mut push_window = |vaddr: u64| -> Result<(), PagingError> {
            let (pml4_i, pdpt_i, pd_i, _) = split_vaddr(vaddr)?;
            if pml4_i != 0 || pdpt_i >= 4 {
                return Err(PagingError::OutOfEarlyIdentityRange);
            }
            for &existing in &split_slots[..split_count] {
                if existing == (pdpt_i, pd_i) {
                    return Ok(());
                }
            }
            if split_count >= 2 {
                return Err(PagingError::OutOfEarlyIdentityRange);
            }
            split_slots[split_count] = (pdpt_i, pd_i);
            split_count += 1;
            Ok(())
        };
        for guard in guards {
            push_window(guard)?;
        }
        push_window(boot_info)?;
        let mut cur = text_start;
        while cur < text_end {
            push_window(cur)?;
            cur = (cur & ADDR_MASK_2M).saturating_add(PAGE_SIZE_2M);
        }

        let fill_pt = |pt: &mut PageTable, pdpt_i: usize, pd_i: usize| -> Result<(), PagingError> {
            let split_base = ((pdpt_i as u64) << 30) + ((pd_i as u64) << 21);
            for (pt_i, slot) in pt.entries.iter_mut().enumerate() {
                let paddr = split_base + (pt_i as u64) * PAGE_SIZE_4K;
                if guards.contains(&paddr) {
                    // Explicitly unmapped guard page -> guaranteed hardware #PF on read/write.
                    *slot = 0;
                } else if paddr == boot_info {
                    *slot = make_leaf_4k(paddr, false, false, false)?;
                } else if paddr >= text_start && paddr < text_end {
                    // Strictly Read-Only + Executable (`CR0.WP = 1`, `EFER.NXE = 1`).
                    *slot = make_leaf_4k(paddr, false, true, false)?;
                } else {
                    // Strictly Read-Write + No-Execute (`PTE.G == 0`).
                    *slot = make_leaf_4k(paddr, true, false, false)?;
                }
            }
            Ok(())
        };

        if split_count >= 1 {
            let (pdpt_i, pd_i) = split_slots[0];
            fill_pt(&mut self.pt_a, pdpt_i, pd_i)?;
            self.pds[pdpt_i].entries[pd_i] = pt_a_phys | PTE_PRESENT | PTE_WRITABLE;
        }
        if split_count == 2 {
            let (pdpt_i, pd_i) = split_slots[1];
            fill_pt(&mut self.pt_b, pdpt_i, pd_i)?;
            self.pds[pdpt_i].entries[pd_i] = pt_b_phys | PTE_PRESENT | PTE_WRITABLE;
        }

        // Full-table W^X & non-global postcondition audit across ALL 4 GiB!
        for (gb, pd) in self.pds.iter().enumerate() {
            for (pd_i, &entry) in pd.entries.iter().enumerate() {
                let is_split = split_slots[..split_count].contains(&(gb, pd_i));
                if !is_split {
                    validate_leaf_pte(entry)?;
                }
            }
        }
        for &entry in &self.pt_a.entries {
            validate_leaf_pte(entry)?;
        }
        for &entry in &self.pt_b.entries {
            validate_leaf_pte(entry)?;
        }

        for guard in guards {
            let (_, g_pdpt, g_pd, g_pt) = split_vaddr(guard)?;
            let guard_pte = if split_slots[0] == (g_pdpt, g_pd) {
                self.pt_a.entries[g_pt]
            } else {
                self.pt_b.entries[g_pt]
            };
            if (guard_pte & PTE_PRESENT) != 0 {
                return Err(PagingError::GuardPageMapped);
            }
        }
        Ok(())
    }
}
