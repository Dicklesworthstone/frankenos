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
pub const PTE_ACCESSED: u64 = 1 << 5;
pub const PTE_DIRTY: u64 = 1 << 6;
pub const PTE_HUGE: u64 = 1 << 7;
pub const PTE_GLOBAL: u64 = 1 << 8;
pub const PTE_NO_EXECUTE: u64 = 1 << 63;

pub const ADDR_MASK_4K: u64 = 0x000F_FFFF_FFFF_F000;
pub const ADDR_MASK_2M: u64 = 0x000F_FFFF_FFE0_0000;

use crate::user::UserImage;
use fos_frame_api::trap::{
    BLOCK_PAGES, LOADED_BLOCKS, LOADED_WINDOW, LoadedFrames, LoadedImage, LoadedWindow, PageAccess,
};

/// Where ring 3 sees a loaded program (`fos-xm6wm`, `fos-1njuo`): the pages
/// of one leaf table for each of its blocks in the lower half's last slot, far
/// from every identity address, with the call gateway in the last one.
pub const LOADED: LoadedWindow = {
    let base = 0x7F80_0000_0000;
    LoadedWindow {
        base,
        gateway: base + LoadedWindow::BYTES as u64,
    }
};
const LOADED_SLOT: usize = (LOADED.base >> 39) as usize;
/// The first identity directory's entry for [`LoadedWindow::FIXED`]'s first
/// block: the rest follow it.
const FIXED_BLOCK: usize = (LoadedWindow::FIXED.base / PAGE_SIZE_2M) as usize;
const _: () = assert!(
    LOADED_WINDOW + 1 == LOADED_BLOCKS * ENTRIES_PER_TABLE
        && BLOCK_PAGES == ENTRIES_PER_TABLE
        && LOADED_BLOCKS <= ENTRIES_PER_TABLE
        && fos_frame_mm::USER_BYTES == PAGE_SIZE_2M
        && LoadedWindow::BLOCK_BYTES as u64 == PAGE_SIZE_2M
        && LOADED.base.trailing_zeros() >= 39
        && LOADED_SLOT == 255
        && LoadedWindow::FIXED.base.is_multiple_of(PAGE_SIZE_2M)
        && FIXED_BLOCK + LOADED_BLOCKS <= ENTRIES_PER_TABLE
);

/// A link into this bundle. U grants nothing without a user leaf, and the CPU
/// sets A on links it walks, so neither bit decides whether the link is ours.
fn links(entry: u64, table: u64) -> bool {
    entry & !(PTE_USER | PTE_ACCESSED) == table | PTE_PRESENT | PTE_WRITABLE
}

/// Program and gateway are RO+X, the stack RW+NX and the control page RO+NX.
/// The last window can only alias the sealed body. Zero means unmapped.
fn user_leaves(image: UserImage) -> [(u64, u64); 5] {
    let user = PTE_PRESENT | PTE_USER;
    [
        (image.program, image.program | user),
        (image.gateway, image.gateway | user),
        (
            image.stack,
            image.stack | user | PTE_WRITABLE | PTE_NO_EXECUTE,
        ),
        (
            image.stack + PAGE_SIZE_4K,
            (image.stack + PAGE_SIZE_4K) | user | PTE_NO_EXECUTE,
        ),
        (
            image.stack + 2 * PAGE_SIZE_4K,
            if image.boot_file {
                (image.info + fos_frame_mm::BootPages::FILE_OFFSET) | user | PTE_NO_EXECUTE
            } else {
                0
            },
        ),
    ]
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PagingError {
    MisalignedAddress,
    NonCanonicalAddress,
    WritableAndExecutable,
    GlobalBitForbidden,
    GuardPageMapped,
    OutOfEarlyIdentityRange,
    /// The high MMIO directory already serves another gigabyte, or an
    /// entry the window needs holds something else.
    MmioWindowInUse,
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

/// How many 2 MiB blocks of the early identity map can be split into 4 KiB
/// pages: enough for text, guards, BootInfo and user data that span up to
/// 6 MiB, wherever in a block the firmware loads the image.
pub const EARLY_SPLITS: usize = 4;

/// Static 4-level early identity page-table bundle covering `0..4 GiB` with strict W^X
/// across every single leaf descriptor (FOS-INV-11, plan §6.5):
/// - All unsplit 2 MiB pages are `RW + NX` (non-global, `PTE.G == 0`).
/// - Up to [`EARLY_SPLITS`] 2 MiB windows covering `[text_start, text_end)`,
///   both guards, `boot_info` and the user data pages are split into 4 KiB
///   pages. Text is RO + X, both guards are unmapped, all handoff pages are
///   RO + NX and remaining data is RW + NX.
#[repr(C, align(4096))]
pub struct EarlyPageTables {
    pub pml4: PageTable,
    pub pdpt: PageTable,
    pub pds: [PageTable; 4],
    /// The leaf tables of the split windows, in the order the build found
    /// them.
    pub pts: [PageTable; EARLY_SPLITS],
    /// Device windows above the identity map share one directory, for one
    /// gigabyte at or above 4 GiB. Its own upper table serves a gigabyte at
    /// or above 512 GiB.
    pub hi_pdpt: PageTable,
    pub hi_pd: PageTable,
    /// One cached identity block split so a single device page in it is
    /// uncached ([`Self::map_uncached_page`]).
    pub pt_dev: PageTable,
    /// Dedicated upper tables for a UEFI GOP framebuffer residing at or above
    /// 4 GiB, keeping the framebuffer disjoint from `hi_pdpt`/`hi_pd` used by
    /// PCI ECAM/BAR claims.
    pub fb_pdpt: PageTable,
    pub fb_pd: PageTable,
    /// A loaded program's own tables ([`LOADED`]), linked into the root only
    /// while it is mapped: a leaf table for each block of its window.
    pub user_pdpt: PageTable,
    pub user_pd: PageTable,
    pub user_pt: [PageTable; LOADED_BLOCKS],
}

/// Pages from the user data address: stack, control page, file window.
pub const USER_DATA_PAGES: u64 = 3;
/// A 4 KiB leaf's uncached bits: PAT entry 3.
const UNCACHED: u64 = PTE_WRITE_THROUGH | PTE_CACHE_DISABLE;

/// An uncached, writable, never-executable 2 MiB device block.
const MMIO_LEAF: u64 =
    PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_WRITE_THROUGH | PTE_CACHE_DISABLE | PTE_NO_EXECUTE;
/// Identity addresses stay in the lower canonical half.
const HIGH_END: u64 = 1 << 47;

impl EarlyPageTables {
    /// Check the complete byte span before loading CR3. Only follow links
    /// into our own contiguous bundle, never dereference a PTE as a pointer.
    pub fn maps_boot_data(&self, root: u64, start: u64, len: u64) -> bool {
        self.maps_data(root, start, len, true)
    }

    pub fn maps_boot_info(&self, root: u64, page: u64) -> bool {
        page.is_multiple_of(PAGE_SIZE_4K)
            && self.maps_data(root, page, fos_frame_mm::BootPages::BYTES, false)
    }

    /// Whether every byte of `[start, start + len)` lies in a 2 MiB block
    /// that `root` maps to itself uncached, writable and never executable:
    /// the identity map's last gigabyte or the window
    /// [`Self::map_mmio_high`] added. The CPU may since have set accessed and
    /// dirty bits.
    pub fn maps_mmio(&self, root: u64, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if len == 0 || root & !ADDR_MASK_4K != 0 {
            return false;
        }
        let mut addr = start & ADDR_MASK_2M;
        while addr < end {
            match self.mmio_entry(root, addr) {
                Some(entry) if entry & !(PTE_ACCESSED | PTE_DIRTY) == addr | MMIO_LEAF => {}
                _ => return false,
            }
            addr += PAGE_SIZE_2M;
        }
        true
    }

    /// Map `[pa, pa + len)` to itself uncached, writable and never executable
    /// in 2 MiB blocks of the high directory. The span must lie in one
    /// gigabyte at or above 4 GiB. Every entry is checked before any is
    /// written, and only entries that are not present are filled, so no
    /// translation the CPU may have cached changes. The caller bounds `pa` by
    /// the CPU's physical address width.
    pub fn map_mmio_high(&mut self, root: u64, pa: u64, len: u64) -> Result<(), PagingError> {
        let end = pa
            .checked_add(len)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        if root & !ADDR_MASK_4K != 0 {
            return Err(PagingError::MisalignedAddress);
        }
        if len == 0 || pa < 4 << 30 || end > HIGH_END || pa >> 30 != (end - 1) >> 30 {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let at = |field: usize| root + field as u64;
        let (i4, i3) = ((pa >> 39) as usize, ((pa >> 30) & 511) as usize);
        let hi_pdpt = at(core::mem::offset_of!(Self, hi_pdpt));
        let hi_pd = at(core::mem::offset_of!(Self, hi_pd));
        let unused = |table: &PageTable| table.entries.iter().all(|&e| e == 0);
        let top = self.pml4.entries[i4];
        let upper = if i4 == 0 {
            if !links(top, at(core::mem::offset_of!(Self, pdpt))) {
                return Err(PagingError::MmioWindowInUse);
            }
            self.pdpt.entries[i3]
        } else if links(top, hi_pdpt) || (top == 0 && unused(&self.hi_pdpt)) {
            self.hi_pdpt.entries[i3]
        } else {
            return Err(PagingError::MmioWindowInUse);
        };
        if !(links(upper, hi_pd) || (upper == 0 && unused(&self.hi_pd))) {
            return Err(PagingError::MmioWindowInUse);
        }
        let blocks = (pa & ADDR_MASK_2M..end).step_by(PAGE_SIZE_2M as usize);
        let slot = |addr: u64| ((addr >> 21) & 511) as usize;
        if blocks.clone().any(|addr| {
            let entry = self.hi_pd.entries[slot(addr)];
            entry != 0 && entry & !(PTE_ACCESSED | PTE_DIRTY) != addr | MMIO_LEAF
        }) {
            return Err(PagingError::MmioWindowInUse);
        }
        if i4 != 0 && top == 0 {
            self.pml4.entries[i4] = hi_pdpt | PTE_PRESENT | PTE_WRITABLE;
        }
        let upper = if i4 == 0 {
            &mut self.pdpt.entries[i3]
        } else {
            &mut self.hi_pdpt.entries[i3]
        };
        if *upper == 0 {
            *upper = hi_pd | PTE_PRESENT | PTE_WRITABLE;
        }
        for addr in blocks {
            let entry = &mut self.hi_pd.entries[slot(addr)];
            if *entry == 0 {
                *entry = addr | MMIO_LEAF;
            }
        }
        Ok(())
    }

    /// Convert a single unsplit cached 2 MiB identity block in `[0, 3 GiB)` to
    /// an uncached writable never-executable `MMIO_LEAF` for a 32-bit PCIe BAR
    /// below 3 GiB (such as an NVMe controller behind a PCIe Root Port whose
    /// non-prefetchable bridge window sits in `[2 GiB, 3 GiB)`).
    ///
    /// Refused unless every byte lies in one 2 MiB block whose directory entry
    /// is still the unsplit cached RW+NX leaf written by [`Self::build_identity_4g`]
    /// (never touching split 4 KiB kernel/user/guard/device tables). The caller
    /// must prove that the entire 2 MiB block holds no conventional RAM,
    /// framebuffer, or loader image/stack, and must flush the TLB (CR3 reload)
    /// before accessing the BAR.
    pub fn map_mmio_low(&mut self, root: u64, pa: u64, len: u64) -> Result<(), PagingError> {
        let end = pa
            .checked_add(len)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        if root & !ADDR_MASK_4K != 0 {
            return Err(PagingError::MisalignedAddress);
        }
        if len == 0 || end > (3 << 30) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let block = pa & ADDR_MASK_2M;
        if ((end - 1) & ADDR_MASK_2M) != block {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let (gb, pd) = self
            .identity_entry(root, block)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        let entry = self.pds[gb].entries[pd];
        if entry & !(PTE_ACCESSED | PTE_DIRTY) == block | MMIO_LEAF {
            return Ok(());
        }
        let cached = block | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | PTE_HUGE;
        if entry & !(PTE_ACCESSED | PTE_DIRTY) != cached {
            return Err(PagingError::MmioWindowInUse);
        }
        self.pds[gb].entries[pd] = block | MMIO_LEAF;
        Ok(())
    }

    /// The 2 MiB directory entry for `addr` in the identity map (including any
    /// low 2 MiB block converted by [`Self::map_mmio_low`]) or the high window,
    /// following only links into this bundle. No other directory is reached, and
    /// [`Self::maps_mmio`] requires each entry to name its own address with
    /// uncached `MMIO_LEAF` flags, so cached RAM blocks never pass.
    fn mmio_entry(&self, root: u64, addr: u64) -> Option<u64> {
        let at = |field: usize| root + field as u64;
        let (i4, i3) = ((addr >> 39) as usize, ((addr >> 30) & 511) as usize);
        let pdpt = if i4 == 0 {
            links(self.pml4.entries[0], at(core::mem::offset_of!(Self, pdpt)))
                .then_some(&self.pdpt)?
        } else {
            links(
                *self.pml4.entries.get(i4)?,
                at(core::mem::offset_of!(Self, hi_pdpt)),
            )
            .then_some(&self.hi_pdpt)?
        };
        let pd_off = core::mem::offset_of!(Self, pds) + i3 * core::mem::size_of::<PageTable>();
        let pd = if i4 == 0 && i3 < 4 && links(pdpt.entries[i3], at(pd_off)) {
            &self.pds[i3]
        } else if links(pdpt.entries[i3], at(core::mem::offset_of!(Self, hi_pd))) {
            &self.hi_pd
        } else {
            return None;
        };
        Some(pd.entries[((addr >> 21) & 511) as usize])
    }

    fn maps_data(&self, root: u64, start: u64, len: u64, writable: bool) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        // The last GiB of the early identity map is reserved for MMIO.
        if len == 0 || end > (3 << 30) || root & !ADDR_MASK_4K != 0 {
            return false;
        }
        let link = |entry: u64, offset: usize| links(entry, root + offset as u64);
        if !link(self.pml4.entries[0], core::mem::offset_of!(Self, pdpt)) {
            return false;
        }
        let mut addr = start & ADDR_MASK_4K;
        while addr < end {
            let gb = (addr >> 30) as usize;
            let pd = core::mem::offset_of!(Self, pds) + gb * core::mem::size_of::<PageTable>();
            if !link(self.pdpt.entries[gb], pd) {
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
            let Some(split) = Self::split_of(root, entry) else {
                return false;
            };
            let pt = &self.pts[split];
            let leaf =
                addr | PTE_PRESENT | PTE_NO_EXECUTE | if writable { PTE_WRITABLE } else { 0 };
            if pt.entries[((addr >> 12) & 511) as usize] != leaf {
                return false;
            }
            addr += PAGE_SIZE_4K;
        }
        true
    }

    /// Convert the reserved leaves before loading CR3. Only the file body
    /// can have a second mapping. Both views are read-only and NX.
    pub fn install_user_image(&mut self, root: u64, image: UserImage) -> Result<(), PagingError> {
        if !image.valid() || !self.maps_boot_info(root, image.info) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let pages = user_leaves(image);
        for (i, &(addr, _)) in pages.iter().enumerate() {
            let expected = make_leaf_4k(addr, i >= 2, i < 2, false)?;
            if self.leaf(root, addr) != Some(expected) {
                return Err(PagingError::OutOfEarlyIdentityRange);
            }
        }
        for (addr, leaf) in pages {
            let (gb, pd) = ((addr >> 30) as usize, ((addr >> 21) & 511) as usize);
            // Its leaf was found above, so a split window holds it.
            let Some(split) = self.split_holding(root, addr) else {
                continue;
            };
            self.pml4.entries[0] |= PTE_USER;
            self.pdpt.entries[gb] |= PTE_USER;
            self.pds[gb].entries[pd] |= PTE_USER;
            self.pts[split].entries[((addr >> 12) & 511) as usize] = leaf;
        }
        if !self.maps_user_image(root, image) {
            return Err(PagingError::WritableAndExecutable);
        }
        Ok(())
    }

    /// Retire the bootstrap user image leaves before any loaded program runs
    /// (`FOS-INV-11`), restoring all 5 leaves back to supervisor-only mappings
    /// and clearing `PTE_USER` from the identity upper links when no fixed
    /// loaded window is active. The caller flushes the TLB immediately after.
    pub fn retire_user_image(&mut self, root: u64, image: UserImage) -> Result<(), PagingError> {
        if !image.valid() || !self.maps_user_image(root, image) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let pages = user_leaves(image);
        for (i, &(addr, _)) in pages.iter().enumerate() {
            let supervisor = make_leaf_4k(addr, i >= 2, i < 2, false)?;
            let (gb, pd) = ((addr >> 30) as usize, ((addr >> 21) & 511) as usize);
            // The image was checked mapped above, so a split window holds it.
            let Some(split) = self.split_holding(root, addr) else {
                continue;
            };
            self.pts[split].entries[((addr >> 12) & 511) as usize] = supervisor;
            self.pds[gb].entries[pd] &= !PTE_USER;
        }
        let fixed_linked = (0..LOADED_BLOCKS).any(|block| {
            let (_, entry) = Self::fixed_block(block);
            self.pds[0].entries[entry] & !PTE_ACCESSED == Self::block_link(root, block)
        });
        if !fixed_linked {
            self.pml4.entries[0] &= !PTE_USER;
            for entry in &mut self.pdpt.entries[..4] {
                *entry &= !PTE_USER;
            }
        }
        if self.has_bootstrap_user_leaves() {
            return Err(PagingError::WritableAndExecutable);
        }
        Ok(())
    }

    fn has_bootstrap_user_leaves(&self) -> bool {
        self.pts
            .iter()
            .flat_map(|pt| &pt.entries)
            .any(|&e| (e & (PTE_PRESENT | PTE_USER)) == (PTE_PRESENT | PTE_USER))
    }

    /// Recheck exact address, access, write and execute bits at each entry.
    /// The CPU sets accessed and dirty bits after CR3 is live; ignore only those.
    pub fn maps_user_image(&self, root: u64, image: UserImage) -> bool {
        let hw = PTE_ACCESSED | PTE_DIRTY;
        let user_path = |addr: u64| {
            let (gb, pd) = ((addr >> 30) as usize, ((addr >> 21) & 511) as usize);
            [
                self.pml4.entries[0],
                self.pdpt.entries[gb],
                self.pds[gb].entries[pd],
            ]
            .iter()
            .all(|link| link & PTE_USER != 0)
        };
        image.valid()
            && (0..fos_frame_mm::BootPages::COUNT).all(|i| {
                let addr = image.info + i as u64 * PAGE_SIZE_4K;
                self.leaf(root, addr).map(|leaf| leaf & !hw)
                    == Some(addr | PTE_PRESENT | PTE_NO_EXECUTE)
            })
            && user_leaves(image).iter().all(|&(addr, leaf)| {
                user_path(addr) && self.leaf(root, addr).map(|found| found & !hw) == Some(leaf)
            })
    }

    /// The leaves a valid loaded image needs (`fos-jotdz`, `fos-1njuo`), by
    /// block and index in that block's table: its spans and stack on the
    /// frames of their block's run and (for `Native` only) the call gateway
    /// RX in the last page, all user and non-global. A page whose block has
    /// no run has no leaf: [`Self::can_show`] refuses such frames first.
    /// Under `Personality::Linux` (`gateway == 0`), the native gateway page is
    /// never mapped for Ring 3 (`FOS-INV-11`).
    fn loaded_leaves(
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> impl Iterator<Item = (usize, usize, u64)> + '_ {
        let user = PTE_PRESENT | PTE_USER;
        let gateway = (image.gateway != 0).then_some((
            LOADED_BLOCKS - 1,
            BLOCK_PAGES - 1,
            frames.gateway | user,
        ));
        let base = LOADED.at(image.entry).base;
        image
            .all_spans()
            .flat_map(move |span| {
                let access = match span.access {
                    PageAccess::Read => PTE_NO_EXECUTE,
                    PageAccess::ReadExecute => 0,
                    PageAccess::ReadWrite => PTE_WRITABLE | PTE_NO_EXECUTE,
                };
                let first = (span.base.saturating_sub(base) / PAGE_SIZE_4K) as usize;
                (first..first + span.pages).filter_map(move |page| {
                    let (block, i) = (page / BLOCK_PAGES, page % BLOCK_PAGES);
                    let run = frames.runs.get(block).copied().flatten()?;
                    Some((block, i, (run + i as u64 * PAGE_SIZE_4K) | user | access))
                })
            })
            .chain(gateway)
    }

    /// A link from this bundle's root into its table at `offset`.
    fn bundle_link(root: u64, offset: usize) -> u64 {
        (root + offset as u64) | PTE_PRESENT | PTE_WRITABLE | PTE_USER
    }

    /// The link to `block`'s leaf table.
    fn block_link(root: u64, block: usize) -> u64 {
        let table = core::mem::offset_of!(Self, user_pt) + block * size_of::<PageTable>();
        Self::bundle_link(root, table)
    }

    /// Frame's own identity block over `run`.
    fn run_block(run: u64) -> u64 {
        run | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NO_EXECUTE
    }

    /// The fixed window's `block`: where it is, and its entry in the first
    /// identity directory.
    fn fixed_block(block: usize) -> (u64, usize) {
        let at = LoadedWindow::FIXED.base + (block * LoadedWindow::BLOCK_BYTES) as u64;
        (at, FIXED_BLOCK + block)
    }

    /// The identity entry that covers exactly `run`.
    fn run_entry(&self, root: u64, run: u64) -> Option<u64> {
        let (gb, pd) = self.identity_entry(root, run)?;
        run.is_multiple_of(PAGE_SIZE_2M)
            .then(|| self.pds[gb].entries[pd] & !(PTE_ACCESSED | PTE_DIRTY))
    }

    /// Whether Frame alone reaches `run` (`DEC-25`): its identity block is
    /// Frame's own RW+NX leaf and no user table is linked, high or fixed.
    pub fn holds_run(&self, root: u64, run: u64) -> bool {
        self.pml4.entries[LOADED_SLOT] == 0
            && (0..LOADED_BLOCKS).all(|block| {
                let (_, entry) = Self::fixed_block(block);
                self.pds[0].entries[entry] & !PTE_ACCESSED != Self::block_link(root, block)
            })
            && self.run_entry(root, run) == Some(Self::run_block(run))
    }

    /// Whether Frame holds every run and `image` can take them: a run for
    /// each block it names, none twice. A fixed program's tables take the
    /// place of the identity blocks at its window (`fos-1njuo`): Frame must
    /// hold those too, and their frames, which the pool set aside for nobody,
    /// are never a program's.
    fn can_show(&self, root: u64, frames: LoadedFrames, image: &LoadedImage) -> bool {
        let fixed = LOADED.at(image.entry) != LOADED;
        let hole = LoadedWindow::FIXED.base
            ..LoadedWindow::FIXED.base + (LOADED_BLOCKS * LoadedWindow::BLOCK_BYTES) as u64;
        let linked = image.linked_blocks(LOADED);
        frames.backs(image.blocks(LOADED))
            && frames.each().all(|(block, run)| {
                self.holds_run(root, run)
                    && !(fixed && hole.contains(&run))
                    && frames.each().all(|(other, at)| other == block || at != run)
            })
            && (!fixed
                || (0..LOADED_BLOCKS)
                    .filter(|block| linked & (1 << block) != 0)
                    .all(|block| self.holds_run(root, Self::fixed_block(block).0)))
    }

    /// Map a staged program with CR3 live; the caller flushes the TLB before
    /// entering it. Frame must hold the runs and the user tables be empty, or
    /// nothing changes.
    pub fn install_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), PagingError> {
        let hw = PTE_ACCESSED | PTE_DIRTY;
        let gateway = image.gateway == 0
            || self.leaf(root, frames.gateway).map(|leaf| leaf & !hw)
                == Some(frames.gateway | PTE_PRESENT);
        let empty = |table: &PageTable| table.entries.iter().all(|&entry| entry == 0);
        if !gateway
            || !LOADED.takes(image)
            || !self.can_show(root, frames, image)
            || !empty(&self.user_pdpt)
            || !empty(&self.user_pd)
            || !self.user_pt.iter().all(empty)
        {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        for (block, i, leaf) in Self::loaded_leaves(frames, image) {
            validate_leaf_pte(leaf)?;
            self.user_pt[block].entries[i] = leaf;
        }
        if LOADED.at(image.entry) == LOADED {
            let linked = image.linked_blocks(LOADED);
            self.user_pdpt.entries[0] =
                Self::bundle_link(root, core::mem::offset_of!(Self, user_pd));
            for block in (0..LOADED_BLOCKS).filter(|block| linked & (1 << block) != 0) {
                self.user_pd.entries[block] = Self::block_link(root, block);
            }
        }
        self.show_loaded(root, frames, image)?;
        if !self.maps_loaded(root, frames, image) {
            return Err(PagingError::WritableAndExecutable);
        }
        Ok(())
    }

    /// Recheck at every entry that ring 3 sees exactly the image: each leaf,
    /// each link and no other, and that Frame's writable view of the same
    /// frames is gone (`DEC-25`). The CPU may have set accessed and dirty
    /// bits.
    pub fn maps_loaded(&self, root: u64, frames: LoadedFrames, image: &LoadedImage) -> bool {
        let hw = PTE_ACCESSED | PTE_DIRTY;
        let high = LOADED.at(image.entry) == LOADED;
        let linked = image.linked_blocks(LOADED);
        let on = |block: usize| block < LOADED_BLOCKS && linked & (1 << block) != 0;
        let hole = LoadedWindow::FIXED.base
            ..LoadedWindow::FIXED.base + (LOADED_BLOCKS * LoadedWindow::BLOCK_BYTES) as u64;
        // Frame's block over each run is gone, and no run is the hole's.
        let hidden = frames.each().all(|(block, run)| {
            self.run_entry(root, run) == Some(0)
                && (high || !hole.contains(&run))
                && frames.each().all(|(other, at)| other == block || at != run)
        });
        // The links: the high window's, or the fixed window's in place of
        // its identity blocks, each to its own block's table and no other.
        let upper = if high {
            self.pml4.entries[LOADED_SLOT] & !PTE_ACCESSED
                == Self::bundle_link(root, core::mem::offset_of!(Self, user_pdpt))
                && self
                    .user_pdpt
                    .entries
                    .iter()
                    .enumerate()
                    .all(|(i, &entry)| {
                        entry & !PTE_ACCESSED
                            == if i == 0 {
                                Self::bundle_link(root, core::mem::offset_of!(Self, user_pd))
                            } else {
                                0
                            }
                    })
                && self
                    .user_pd
                    .entries
                    .iter()
                    .enumerate()
                    .all(|(block, &entry)| {
                        entry & !PTE_ACCESSED
                            == if on(block) {
                                Self::block_link(root, block)
                            } else {
                                0
                            }
                    })
        } else {
            self.pml4.entries[LOADED_SLOT] == 0
                && self.user_pdpt.entries.iter().all(|&entry| entry == 0)
                && self.user_pd.entries.iter().all(|&entry| entry == 0)
                && self.pml4.entries[0] & !PTE_ACCESSED
                    == Self::bundle_link(root, core::mem::offset_of!(Self, pdpt))
                && self.pdpt.entries[0] & !PTE_ACCESSED
                    == Self::bundle_link(root, core::mem::offset_of!(Self, pds))
        };
        // Below the fixed window's blocks Frame keeps its own, but for those
        // a fixed program links.
        let fixed = (0..LOADED_BLOCKS).all(|block| {
            let (at, entry) = Self::fixed_block(block);
            let found = self.pds[0].entries[entry] & !(PTE_ACCESSED | PTE_DIRTY);
            if !high && on(block) {
                found == Self::block_link(root, block)
            } else {
                found != Self::block_link(root, block) && (high || found == Self::run_block(at))
            }
        });
        let mut want = [0usize; LOADED_BLOCKS];
        for (block, _, _) in Self::loaded_leaves(frames, image) {
            want[block] += 1;
        }
        LOADED.takes(image)
            && frames.backs(image.blocks(LOADED))
            && !self.has_bootstrap_user_leaves()
            && hidden
            && upper
            && fixed
            && (0..LOADED_BLOCKS).all(|block| {
                let used = self.user_pt[block]
                    .entries
                    .iter()
                    .filter(|&&entry| entry != 0);
                used.count() == want[block]
            })
            && Self::loaded_leaves(frames, image)
                .all(|(block, i, leaf)| self.user_pt[block].entries[i] & !hw == leaf)
    }

    /// Give ring 3 the runs through the user tables: Frame's blocks go first.
    /// The caller flushes the TLB, and rechecks [`Self::maps_loaded`] before
    /// it enters.
    pub fn show_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), PagingError> {
        if !self.can_show(root, frames, image) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        for (_, run) in frames.each() {
            let (gb, pd) = self
                .identity_entry(root, run)
                .ok_or(PagingError::OutOfEarlyIdentityRange)?;
            self.pds[gb].entries[pd] = 0;
        }
        if LOADED.at(image.entry) == LOADED {
            self.pml4.entries[LOADED_SLOT] =
                Self::bundle_link(root, core::mem::offset_of!(Self, user_pdpt));
        } else {
            // U on these two grants nothing by itself: every other leaf below
            // them lacks it. The fixed window lies in the first gigabyte.
            self.pml4.entries[0] |= PTE_USER;
            self.pdpt.entries[0] |= PTE_USER;
            let linked = image.linked_blocks(LOADED);
            for block in (0..LOADED_BLOCKS).filter(|block| linked & (1 << block) != 0) {
                self.pds[0].entries[Self::fixed_block(block).1] = Self::block_link(root, block);
            }
        }
        Ok(())
    }

    /// Take the runs back for Frame's own copies; the leaves stay for
    /// [`Self::show_loaded`]. The caller flushes the TLB before it copies.
    pub fn hide_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), PagingError> {
        if !self.maps_loaded(root, frames, image) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        self.pml4.entries[LOADED_SLOT] = 0;
        if LOADED.at(image.entry) != LOADED {
            let linked = image.linked_blocks(LOADED);
            for block in (0..LOADED_BLOCKS).filter(|block| linked & (1 << block) != 0) {
                let (at, entry) = Self::fixed_block(block);
                self.pds[0].entries[entry] = Self::run_block(at);
            }
        }
        for (_, run) in frames.each() {
            let (gb, pd) = self
                .identity_entry(root, run)
                .ok_or(PagingError::OutOfEarlyIdentityRange)?;
            self.pds[gb].entries[pd] = Self::run_block(run);
        }
        Ok(())
    }

    /// Unmap the program for good and empty its tables; the caller flushes
    /// the TLB before scrubbing the frames.
    pub fn retire_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), PagingError> {
        self.hide_loaded(root, frames, image)?;
        self.user_pdpt.entries.fill(0);
        self.user_pd.entries.fill(0);
        for table in &mut self.user_pt {
            table.entries.fill(0);
        }
        if !frames.each().all(|(_, run)| self.holds_run(root, run)) {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        Ok(())
    }

    /// The 4 KiB leaf for `addr`, following only links into this bundle.
    fn leaf(&self, root: u64, addr: u64) -> Option<u64> {
        let gb = (addr >> 30) as usize;
        let pd = core::mem::offset_of!(Self, pds) + gb * core::mem::size_of::<PageTable>();
        if root & !ADDR_MASK_4K != 0
            || addr >= 3 << 30
            || !links(
                self.pml4.entries[0],
                root + core::mem::offset_of!(Self, pdpt) as u64,
            )
            || !links(self.pdpt.entries[gb], root + pd as u64)
        {
            return None;
        }
        let entry = self.pds[gb].entries[((addr >> 21) & 511) as usize];
        let split = Self::split_of(root, entry)?;
        Some(self.pts[split].entries[((addr >> 12) & 511) as usize])
    }

    /// Which of [`Self::pts`] the directory entry `entry` links, for a bundle
    /// at `root`.
    fn split_of(root: u64, entry: u64) -> Option<usize> {
        (0..EARLY_SPLITS).find(|&split| {
            let at = core::mem::offset_of!(Self, pts) + split * core::mem::size_of::<PageTable>();
            links(entry, root + at as u64)
        })
    }

    /// Which of [`Self::pts`] holds the leaf of `addr`, below 4 GiB.
    fn split_holding(&self, root: u64, addr: u64) -> Option<usize> {
        let entry = self.pds[(addr >> 30) as usize].entries[((addr >> 21) & 511) as usize];
        Self::split_of(root, entry)
    }

    /// The identity directory entry for `addr` below 3 GiB, reached only
    /// through links into this bundle.
    fn identity_entry(&self, root: u64, addr: u64) -> Option<(usize, usize)> {
        let gb = (addr >> 30) as usize;
        let pd = core::mem::offset_of!(Self, pds) + gb * core::mem::size_of::<PageTable>();
        let linked = root & !ADDR_MASK_4K == 0
            && addr < 3 << 30
            && links(
                self.pml4.entries[0],
                root + core::mem::offset_of!(Self, pdpt) as u64,
            )
            && links(self.pdpt.entries[gb], root + pd as u64);
        linked.then_some((gb, ((addr >> 21) & 511) as usize))
    }

    /// Unmap `page`, the guard below the stack of a kernel thread
    /// (`fos-gmu0o.3.2`). It has to be a data page of Frame's own, in a block
    /// that is split or that a leaf table without a use can split. Refused
    /// without a change otherwise. Only before the bundle is in use, because
    /// nobody drops an old translation here.
    pub fn unmap_guard(&mut self, root: u64, page: u64) -> Result<(), PagingError> {
        let data = make_leaf_4k(page, true, false, false)?;
        let (gb, pd) = self
            .identity_entry(root, page)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        let leaf = ((page >> 12) & 511) as usize;
        let entry = self.pds[gb].entries[pd];
        if let Some(split) = Self::split_of(root, entry) {
            if self.pts[split].entries[leaf] != data {
                return Err(PagingError::OutOfEarlyIdentityRange);
            }
            self.pts[split].entries[leaf] = 0;
            return Ok(());
        }
        let block = page & ADDR_MASK_2M;
        let whole = block | PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NO_EXECUTE;
        let used = |split| {
            let mut entries = self.pds.iter().flat_map(|pd| &pd.entries);
            entries.any(|&entry| Self::split_of(root, entry) == Some(split))
        };
        let spare = (0..EARLY_SPLITS).find(|&split| !used(split));
        let Some(spare) = spare.filter(|_| entry == whole) else {
            return Err(PagingError::OutOfEarlyIdentityRange);
        };
        for (i, slot) in self.pts[spare].entries.iter_mut().enumerate() {
            let addr = block + i as u64 * PAGE_SIZE_4K;
            *slot = make_leaf_4k(addr, true, false, false)?;
        }
        self.pts[spare].entries[leaf] = 0;
        let at = core::mem::offset_of!(Self, pts) + spare * core::mem::size_of::<PageTable>();
        self.pds[gb].entries[pd] = (root + at as u64) | PTE_PRESENT | PTE_WRITABLE;
        Ok(())
    }

    /// Make device `page` uncached where the identity map caches it, for a
    /// page only Frame writes, such as an MSI-X table. Its 2 MiB block must
    /// still be the cached RW + NX leaf [`Self::build_identity_4g`] wrote
    /// (the CPU may have set accessed and dirty bits), and the device table
    /// unused: the block becomes 4 KiB leaves with the same addresses and
    /// access, each still cached but `page`. Refused without a change
    /// otherwise. The caller flushes the block's cached translation before
    /// the CPU relies on the new leaves, and must know no RAM is at `page`.
    pub fn map_uncached_page(&mut self, root: u64, page: u64) -> Result<(), PagingError> {
        if !page.is_multiple_of(PAGE_SIZE_4K) {
            return Err(PagingError::MisalignedAddress);
        }
        let (gb, pd) = self
            .identity_entry(root, page)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        let block = page & ADDR_MASK_2M;
        let cached = block | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | PTE_HUGE;
        if self.pds[gb].entries[pd] & !(PTE_ACCESSED | PTE_DIRTY) != cached
            || self.pt_dev.entries.iter().any(|&e| e != 0)
        {
            return Err(PagingError::MmioWindowInUse);
        }
        for (i, slot) in self.pt_dev.entries.iter_mut().enumerate() {
            let addr = block + i as u64 * PAGE_SIZE_4K;
            let leaf = make_leaf_4k(addr, true, false, addr == page)?;
            *slot = leaf;
        }
        let table = root + core::mem::offset_of!(Self, pt_dev) as u64;
        self.pds[gb].entries[pd] = table | PTE_PRESENT | PTE_WRITABLE;
        Ok(())
    }

    /// Whether `root` maps device `page` to itself uncached, writable and
    /// never executable through the device table, with every other page of
    /// its block cached as before. The CPU may since have set accessed and
    /// dirty bits.
    pub fn maps_uncached_page(&self, root: u64, page: u64) -> bool {
        let Some((gb, pd)) = self.identity_entry(root, page) else {
            return false;
        };
        let table = root + core::mem::offset_of!(Self, pt_dev) as u64;
        let block = page & ADDR_MASK_2M;
        page.is_multiple_of(PAGE_SIZE_4K)
            && links(self.pds[gb].entries[pd], table)
            && self.pt_dev.entries.iter().enumerate().all(|(i, &leaf)| {
                let addr = block + i as u64 * PAGE_SIZE_4K;
                let kind = if addr == page { UNCACHED } else { 0 };
                leaf & !(PTE_ACCESSED | PTE_DIRTY)
                    == addr | PTE_PRESENT | PTE_WRITABLE | PTE_NO_EXECUTE | kind
            })
    }

    /// Lead the multi-CPU probe's address (`FRM.05`), the first page of
    /// [`LOADED`], to `leaf`, a frame with its writable, executable and user
    /// bits, or nowhere. It goes through the loaded program's tables, which
    /// must hold nothing else: otherwise refused without a change. The caller
    /// has every CPU drop its old translation.
    pub fn set_probe_page(
        &mut self,
        root: u64,
        leaf: Option<(u64, bool, bool, bool)>,
    ) -> Result<(), PagingError> {
        let leaf = match leaf {
            Some((frame, writable, executable, user)) => Some(
                make_leaf_4k(frame, writable, executable, false)? | if user { PTE_USER } else { 0 },
            ),
            None => None,
        };
        let links = [
            Self::bundle_link(root, core::mem::offset_of!(Self, user_pdpt)),
            Self::bundle_link(root, core::mem::offset_of!(Self, user_pd)),
            Self::block_link(root, 0),
        ];
        let now = [
            self.pml4.entries[LOADED_SLOT],
            self.user_pdpt.entries[0],
            self.user_pd.entries[0],
        ];
        let unused = |entries: &[u64]| entries.iter().all(|&entry| entry == 0);
        let ours = (now == [0; 3] && self.user_pt[0].entries[0] == 0)
            || (now.iter().zip(links)).all(|(&entry, link)| entry & !PTE_ACCESSED == link);
        if !ours
            || !unused(&self.user_pdpt.entries[1..])
            || !unused(&self.user_pd.entries[1..])
            || !unused(&self.user_pt[0].entries[1..])
            || !(self.user_pt[1..].iter()).all(|table| unused(&table.entries))
        {
            return Err(PagingError::MmioWindowInUse);
        }
        let [top, middle, low] = if leaf.is_some() { links } else { [0; 3] };
        // The leaf before the links that make it reachable.
        self.user_pt[0].entries[0] = leaf.unwrap_or(0);
        self.user_pd.entries[0] = low;
        self.user_pdpt.entries[0] = middle;
        self.pml4.entries[LOADED_SLOT] = top;
        Ok(())
    }

    pub const fn empty() -> Self {
        Self {
            pml4: PageTable::empty(),
            pdpt: PageTable::empty(),
            pds: [PageTable::empty(); 4],
            pts: [PageTable::empty(); EARLY_SPLITS],
            hi_pdpt: PageTable::empty(),
            hi_pd: PageTable::empty(),
            pt_dev: PageTable::empty(),
            fb_pdpt: PageTable::empty(),
            fb_pd: PageTable::empty(),
            user_pdpt: PageTable::empty(),
            user_pd: PageTable::empty(),
            user_pt: [PageTable::empty(); LOADED_BLOCKS],
        }
    }

    /// Map a validated UEFI GOP framebuffer `[fb.base, fb.aligned_end())` as
    /// writable, never-executable, non-global 2 MiB identity blocks.
    ///
    /// - Framebuffers in `0..3 GiB` reuse existing unsplit 2 MiB RW+NX blocks
    ///   (preserving firmware MTRR write-combining and avoiding split kernel/user
    ///   4 KiB windows).
    /// - Framebuffers in `3..4 GiB` reuse existing uncached `MMIO_LEAF` blocks.
    /// - Framebuffers at or above `4 GiB` map uncached `MMIO_LEAF` blocks in
    ///   dedicated `fb_pdpt`/`fb_pd` tables so they never collide with `hi_pd`.
    pub fn map_framebuffer(
        &mut self,
        root: u64,
        fb: crate::fb::ValidatedFb,
        phys_bits: u32,
    ) -> Result<(), PagingError> {
        let pa = fb.base;
        let len = fb.page_aligned_size();
        let end = pa
            .checked_add(len)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        if root & !ADDR_MASK_4K != 0 {
            return Err(PagingError::MisalignedAddress);
        }
        if len == 0 || phys_bits < 32 {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let max_pa = if phys_bits >= 47 {
            HIGH_END
        } else {
            1u64 << phys_bits
        };
        if end > max_pa {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        if end <= 4 << 30 {
            return if self.maps_framebuffer(root, fb) {
                Ok(())
            } else {
                Err(PagingError::MmioWindowInUse)
            };
        }
        if pa < 4 << 30 || end > HIGH_END || pa >> 30 != (end - 1) >> 30 {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let at = |field: usize| root + field as u64;
        let (i4, i3) = ((pa >> 39) as usize, ((pa >> 30) & 511) as usize);
        let fb_pdpt = at(core::mem::offset_of!(Self, fb_pdpt));
        let fb_pd = at(core::mem::offset_of!(Self, fb_pd));
        let unused = |table: &PageTable| table.entries.iter().all(|&e| e == 0);
        let top = self.pml4.entries[i4];
        let upper = if i4 == 0 {
            if !links(top, at(core::mem::offset_of!(Self, pdpt))) {
                return Err(PagingError::MmioWindowInUse);
            }
            self.pdpt.entries[i3]
        } else if links(top, fb_pdpt) || (top == 0 && unused(&self.fb_pdpt)) {
            self.fb_pdpt.entries[i3]
        } else {
            return Err(PagingError::MmioWindowInUse);
        };
        if !(links(upper, fb_pd) || (upper == 0 && unused(&self.fb_pd))) {
            return Err(PagingError::MmioWindowInUse);
        }
        let blocks = (pa & ADDR_MASK_2M..end).step_by(PAGE_SIZE_2M as usize);
        let slot = |addr: u64| ((addr >> 21) & 511) as usize;
        if blocks.clone().any(|addr| {
            let entry = self.fb_pd.entries[slot(addr)];
            entry != 0 && entry & !(PTE_ACCESSED | PTE_DIRTY) != addr | MMIO_LEAF
        }) {
            return Err(PagingError::MmioWindowInUse);
        }
        if i4 != 0 && top == 0 {
            self.pml4.entries[i4] = fb_pdpt | PTE_PRESENT | PTE_WRITABLE;
        }
        let upper = if i4 == 0 {
            &mut self.pdpt.entries[i3]
        } else {
            &mut self.fb_pdpt.entries[i3]
        };
        if *upper == 0 {
            *upper = fb_pd | PTE_PRESENT | PTE_WRITABLE;
        }
        for addr in blocks {
            let entry = &mut self.fb_pd.entries[slot(addr)];
            if *entry == 0 {
                *entry = addr | MMIO_LEAF;
            }
        }
        if !self.maps_framebuffer(root, fb) {
            return Err(PagingError::MmioWindowInUse);
        }
        Ok(())
    }

    /// Whether every 2 MiB block covering `[fb.base, fb.aligned_end())` is
    /// identity-mapped present, writable, non-executable, and non-global under
    /// `root` (never overlapping a 4 KiB split kernel/user window).
    pub fn maps_framebuffer(&self, root: u64, fb: crate::fb::ValidatedFb) -> bool {
        let Some(end) = fb.base.checked_add(fb.page_aligned_size()) else {
            return false;
        };
        if fb.page_aligned_size() == 0 || root & !ADDR_MASK_4K != 0 || end > HIGH_END {
            return false;
        }
        let at = |field: usize| root + field as u64;
        let hw = PTE_ACCESSED | PTE_DIRTY;
        let wb_leaf = PTE_PRESENT | PTE_WRITABLE | PTE_HUGE | PTE_NO_EXECUTE;
        let mut addr = fb.base & ADDR_MASK_2M;
        while addr < end {
            let (i4, i3, i2) = (
                (addr >> 39) as usize,
                ((addr >> 30) & 511) as usize,
                ((addr >> 21) & 511) as usize,
            );
            let Some(pdpt) = (if i4 == 0 {
                links(self.pml4.entries[0], at(core::mem::offset_of!(Self, pdpt)))
                    .then_some(&self.pdpt)
            } else {
                links(
                    *self.pml4.entries.get(i4).unwrap_or(&0),
                    at(core::mem::offset_of!(Self, fb_pdpt)),
                )
                .then_some(&self.fb_pdpt)
            }) else {
                return false;
            };
            let entry = if i4 == 0 && i3 < 4 {
                let pd_off =
                    core::mem::offset_of!(Self, pds) + i3 * core::mem::size_of::<PageTable>();
                if !links(pdpt.entries[i3], at(pd_off)) {
                    return false;
                }
                self.pds[i3].entries[i2]
            } else if links(pdpt.entries[i3], at(core::mem::offset_of!(Self, fb_pd))) {
                self.fb_pd.entries[i2]
            } else {
                return false;
            };
            let expected = if i4 == 0 && i3 < 3 {
                addr | wb_leaf
            } else {
                addr | MMIO_LEAF
            };
            if entry & !hw != expected || validate_leaf_pte(entry).is_err() {
                return false;
            }
            addr += PAGE_SIZE_2M;
        }
        true
    }

    /// Populate early identity tables for `0..4 GiB` with section-accurate W^X (`RO + X` for
    /// `[text_start, text_end)`, unmapped guard, RO + NX BootInfo, RW + NX elsewhere) and verify
    /// every leaf PTE against `validate_leaf_pte`. The [`USER_DATA_PAGES`] from `user_data` get
    /// 4 KiB leaves too, for [`Self::install_user_image`]. Everything is checked, including that
    /// [`EARLY_SPLITS`] windows suffice, before any table is written.
    #[allow(clippy::too_many_arguments)]
    pub fn build_identity_4g(
        &mut self,
        pdpt_phys: u64,
        pds_phys: [u64; 4],
        pts_phys: [u64; EARLY_SPLITS],
        text_start: u64,
        text_end: u64,
        guards: [u64; 2],
        boot_info: u64,
        user_data: u64,
    ) -> Result<(), PagingError> {
        if guards.iter().any(|addr| addr & (PAGE_SIZE_4K - 1) != 0)
            || (boot_info & (PAGE_SIZE_4K - 1)) != 0
            || (user_data & (PAGE_SIZE_4K - 1)) != 0
            || (text_start & (PAGE_SIZE_4K - 1)) != 0
            || (text_end & (PAGE_SIZE_4K - 1)) != 0
            || (pdpt_phys & !ADDR_MASK_4K) != 0
            || pts_phys.iter().any(|&phys| phys & !ADDR_MASK_4K != 0)
        {
            return Err(PagingError::MisalignedAddress);
        }
        if text_start >= text_end {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        let end = boot_info
            .checked_add(fos_frame_mm::BootPages::BYTES)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        let protected = boot_info..end;
        if guards
            .iter()
            .any(|addr| (text_start..text_end).contains(addr))
            || (boot_info < text_end && text_start < end)
        {
            return Err(PagingError::WritableAndExecutable);
        }
        // Splitting an MMIO block would also change the cache type of its neighbours.
        const RAM_END: u64 = 3 << 30;
        let user_end = user_data
            .checked_add(USER_DATA_PAGES * PAGE_SIZE_4K)
            .ok_or(PagingError::OutOfEarlyIdentityRange)?;
        if guards.iter().any(|&addr| addr >= RAM_END)
            || end > RAM_END
            || guards.iter().any(|addr| protected.contains(addr))
            || guards[0] == guards[1]
            || text_end > RAM_END
            || user_end > RAM_END
        {
            return Err(PagingError::OutOfEarlyIdentityRange);
        }
        if pds_phys
            .iter()
            .any(|pd_phys| (pd_phys & !ADDR_MASK_4K) != 0)
        {
            return Err(PagingError::MisalignedAddress);
        }

        // Collect distinct 2 MiB blocks covering the guards, BootInfo, text and
        // user data.
        let mut split_slots = [(usize::MAX, usize::MAX); EARLY_SPLITS];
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
            if split_count >= EARLY_SPLITS {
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
        push_window(end - PAGE_SIZE_4K)?;
        let mut cur = text_start;
        while cur < text_end {
            push_window(cur)?;
            cur = (cur & ADDR_MASK_2M).saturating_add(PAGE_SIZE_2M);
        }
        for page in 0..USER_DATA_PAGES {
            push_window(user_data + page * PAGE_SIZE_4K)?;
        }

        self.pml4 = PageTable::empty();
        self.pdpt = PageTable::empty();
        self.hi_pdpt = PageTable::empty();
        self.hi_pd = PageTable::empty();
        self.pt_dev = PageTable::empty();
        for table in [
            &mut self.fb_pdpt,
            &mut self.fb_pd,
            &mut self.user_pdpt,
            &mut self.user_pd,
        ]
        .into_iter()
        .chain(&mut self.user_pt)
        .chain(&mut self.pts)
        {
            table.entries.fill(0);
        }

        self.pml4.entries[0] = pdpt_phys | PTE_PRESENT | PTE_WRITABLE;

        for (gb, (pd, &pd_phys)) in self.pds.iter_mut().zip(pds_phys.iter()).enumerate() {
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

        let fill_pt = |pt: &mut PageTable, pdpt_i: usize, pd_i: usize| -> Result<(), PagingError> {
            let split_base = ((pdpt_i as u64) << 30) + ((pd_i as u64) << 21);
            for (pt_i, slot) in pt.entries.iter_mut().enumerate() {
                let paddr = split_base + (pt_i as u64) * PAGE_SIZE_4K;
                if guards.contains(&paddr) {
                    // Explicitly unmapped guard page -> guaranteed hardware #PF on read/write.
                    *slot = 0;
                } else if protected.contains(&paddr) {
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

        for (split, &(pdpt_i, pd_i)) in split_slots[..split_count].iter().enumerate() {
            fill_pt(&mut self.pts[split], pdpt_i, pd_i)?;
            self.pds[pdpt_i].entries[pd_i] = pts_phys[split] | PTE_PRESENT | PTE_WRITABLE;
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
        for &entry in self.pts.iter().flat_map(|pt| &pt.entries) {
            validate_leaf_pte(entry)?;
        }

        for guard in guards {
            let (_, g_pdpt, g_pd, g_pt) = split_vaddr(guard)?;
            let slots = &split_slots[..split_count];
            let split = slots.iter().position(|&slot| slot == (g_pdpt, g_pd));
            let split = split.ok_or(PagingError::GuardPageMapped)?;
            if (self.pts[split].entries[g_pt] & PTE_PRESENT) != 0 {
                return Err(PagingError::GuardPageMapped);
            }
        }
        Ok(())
    }
}
