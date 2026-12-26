//! aarch64 EL1 translation-table encoding, W^X verification, and guard-page splitting (plan §6.6).
//! 100% safe Rust.

use core::sync::atomic::{AtomicU64, Ordering};

use fos_frame_api::mmu::Perm;
use fos_frame_api::trap::{
    BLOCK_PAGES, LOADED_BLOCKS, LOADED_WINDOW, LoadedFrames, LoadedImage, LoadedWindow, PageAccess,
};

pub const PAGE_SIZE_4K: u64 = 4096;
pub const PAGE_SIZE_2M: u64 = 2 * 1024 * 1024;
pub const PAGE_SIZE_1G: u64 = 1024 * 1024 * 1024;
pub const ENTRIES_PER_TABLE: usize = 512;

pub const DESC_VALID: u64 = 1 << 0;
pub const DESC_TABLE_OR_PAGE: u64 = 1 << 1; // Table at L1/L2, Page at L3
pub const DESC_ATTR_DEVICE: u64 = 0 << 2; // MAIR AttrIdx 0 = Device-nGnRnE
pub const DESC_ATTR_NORMAL: u64 = 1 << 2; // MAIR AttrIdx 1 = Normal WBWA
pub const DESC_AP_RW_EL1: u64 = 0b00 << 6;
pub const DESC_AP_RO_EL1: u64 = 0b10 << 6;
pub const DESC_AP_USER: u64 = 0b01 << 6;
pub const DESC_SH_INNER: u64 = 0b11 << 8;
pub const DESC_AF: u64 = 1 << 10;
pub const DESC_NG: u64 = 1 << 11;
pub const DESC_PXN: u64 = 1 << 53;
pub const DESC_UXN: u64 = 1 << 54;

/// `MAIR_EL1`: Attr0 = 0x00 (Device-nGnRnE), Attr1 = 0xFF (Normal Inner/Outer WBWA).
pub const MAIR_VALUE: u64 = 0x0000_0000_0000_FF00;

/// `TCR_EL1` for pages of 4 KiB in both halves with `A1 = 0` (TTBR0 supplies ASID per §6.6). The lower
/// half has 48 bits and four levels, so programs have the same tables as on x86_64 (`docs/spec/vm.md`).
/// The upper one has 39 bits and three levels, which is enough for the entry part:
/// T0SZ=16, T1SZ=25, IRGN=WBWA(1), ORGN=WBWA(1), SH=IS(3), TG0=4K(0), TG1=4K(2), IPS=40-bit(2),
/// AS=0 (8-bit ASID, the lower half of the register's field).
pub const TCR_VALUE_4K: u64 = 16
    | (0b01 << 8)
    | (0b01 << 10)
    | (0b11 << 12)
    | (25 << 16)
    | (0b01 << 24)
    | (0b01 << 26)
    | (0b11 << 28)
    | (0b10 << 30)
    | (0b010 << 32);

/// The address-space identifiers of the roots that `TTBR0_EL1` can hold: the
/// kernel's, the loaded program's and the one of `FRM.16`'s component.
pub const KERNEL_SPACE: u64 = 0;
pub const PROGRAM_SPACE: u64 = 1;
pub const COMPONENT_SPACE: u64 = 2;
/// The identifiers from here on are those of the address spaces (`fos-gmu0o.3.3`), up to the
/// last one that has eight bits.
pub const FIRST_SPACE: u64 = 3;
pub const SPACES_END: u64 = 256;

/// The value of `TTBR0_EL1` for `root` with this identifier.
pub const fn translation_base(root: u64, space: u64) -> u64 {
    root | space << 48
}

/// The value of `TTBR0_EL1` for the address space at `place`.
pub const fn space_base(root: u64, place: usize) -> u64 {
    translation_base(root, FIRST_SPACE + place as u64)
}

/// What `TLBI VAE1` takes for the page of `address` in the address space at `place`.
pub const fn space_page(place: usize, address: u64) -> u64 {
    space_base(0, place) | ((address >> 12) & ((1 << 44) - 1))
}

pub const ADDR_MASK_4K: u64 = 0x0000_FFFF_FFFF_F000;
pub const ADDR_MASK_2M: u64 = 0x0000_FFFF_FFE0_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmuError {
    MisalignedAddress,
    WritableAndExecutable,
    KernelUserExecMissing,
    GuardPageMapped,
    OutOfEarlyRange,
    /// A leaf of the lower half that would hold for every root.
    Global,
    /// The device directory serves another gigabyte, or an entry holds
    /// something other than this mapping.
    DeviceWindowInUse,
}

/// Where EL0 sees a loaded program (`fos-xm6wm`, `fos-1njuo`): the pages of
/// one leaf table for each of its blocks in the gigabyte below
/// [`REMAP_GIGABYTE`] of a root of its own ([`ProgramTables`]), with the call
/// gateway in the last one.
pub const LOADED: LoadedWindow = {
    let base = (REMAP_GIGABYTE - 1) << 30;
    LoadedWindow {
        base,
        gateway: base + LoadedWindow::BYTES as u64,
    }
};
const LOADED_GIGABYTE: usize = (LOADED.base >> 30) as usize;
const _: () = assert!(
    LOADED_WINDOW + 1 == LOADED_BLOCKS * ENTRIES_PER_TABLE
        && BLOCK_PAGES == ENTRIES_PER_TABLE
        && LOADED_BLOCKS <= ENTRIES_PER_TABLE
        && fos_frame_mm::USER_BYTES == PAGE_SIZE_2M
        && LoadedWindow::BLOCK_BYTES as u64 == PAGE_SIZE_2M
);

/// The entries of a program's root and of its directory that lead to the first
/// block of `window`. All its blocks lie in one gigabyte, so one directory has
/// all of it.
const fn way_to(window: LoadedWindow) -> (usize, usize) {
    (
        (window.base >> 30) as usize,
        (window.base / PAGE_SIZE_2M) as usize % ENTRIES_PER_TABLE,
    )
}
const _: () = assert!(
    LOADED.base.is_multiple_of(PAGE_SIZE_2M)
        && LoadedWindow::FIXED.base.is_multiple_of(PAGE_SIZE_2M)
        && way_to(LOADED).1 + LOADED_BLOCKS <= ENTRIES_PER_TABLE
        && way_to(LoadedWindow::FIXED).1 + LOADED_BLOCKS <= ENTRIES_PER_TABLE
);

/// A writable Device-nGnRnE 2 MiB block that never executes, of the low
/// directory as [`EarlyArmTables::build_virt_early`] writes it or of the
/// device directories.
const DEVICE_BLOCK: u64 =
    DESC_VALID | DESC_ATTR_DEVICE | DESC_AP_RW_EL1 | DESC_AF | DESC_NG | DESC_PXN | DESC_UXN;

/// The L1 slot of the remap directory: virtual addresses from
/// `0x7F_C000_0000`, the last gigabyte below the root's first entry, the
/// only one that it uses.
pub const REMAP_GIGABYTE: u64 = 511;
/// Output addresses end here: `TCR_EL1.IPS` is 40 bits.
const OUTPUT_LIMIT: u64 = 1 << 40;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
pub struct TranslationTable {
    pub entries: [u64; ENTRIES_PER_TABLE],
}

impl TranslationTable {
    pub const fn empty() -> Self {
        Self {
            entries: [0; ENTRIES_PER_TABLE],
        }
    }
}

/// Build an EL1 4 KiB L3 page descriptor enforcing W^X and `UXN` on all kernel mappings (§6.6).
/// Only a page of the entry part ([`crate::entry`]) may be global.
pub const fn make_el1_page_4k(
    paddr: u64,
    writable: bool,
    executable: bool,
    device_mmio: bool,
    non_global: bool,
) -> Result<u64, MmuError> {
    if (paddr & (PAGE_SIZE_4K - 1)) != 0 || (paddr & !ADDR_MASK_4K) != 0 {
        return Err(MmuError::MisalignedAddress);
    }
    if writable && executable {
        return Err(MmuError::WritableAndExecutable);
    }
    let mut flags = DESC_VALID | DESC_TABLE_OR_PAGE | DESC_AF | DESC_UXN;
    if device_mmio {
        flags |= DESC_ATTR_DEVICE | DESC_PXN | DESC_AP_RW_EL1;
    } else {
        flags |= DESC_ATTR_NORMAL | DESC_SH_INNER;
        flags |= if writable {
            DESC_AP_RW_EL1
        } else {
            DESC_AP_RO_EL1
        };
        if !executable {
            flags |= DESC_PXN;
        }
    }
    if non_global {
        flags |= DESC_NG;
    }
    Ok(paddr | flags)
}

/// An entry of a leaf table for a program of an address space (`fos-gmu0o.3.3`). The access flag is
/// set from the start, and the processor sets no dirty state (`TCR_EL1`), so none ever writes to
/// the entry.
pub const fn program_leaf(address: u64, perm: Perm) -> u64 {
    let page = address & ADDR_MASK_4K
        | DESC_VALID
        | DESC_TABLE_OR_PAGE
        | DESC_ATTR_NORMAL
        | DESC_AP_USER
        | DESC_SH_INNER
        | DESC_AF
        | DESC_NG
        | DESC_PXN;
    match perm {
        Perm::None => 0,
        Perm::Read => page | DESC_AP_RO_EL1 | DESC_UXN,
        Perm::ReadWrite => page | DESC_UXN,
        Perm::ReadExec => page | DESC_AP_RO_EL1,
    }
}

/// An entry that leads to a lower table of such a space. The leaf decides what is allowed.
pub const fn program_link(address: u64) -> u64 {
    address & ADDR_MASK_4K | DESC_VALID | DESC_TABLE_OR_PAGE
}

/// Validate a leaf descriptor of the kernel's root for W^X, `UXN` (§6.6, FOS-INV-11) and `nG`.
pub const fn validate_el1_leaf(desc: u64) -> Result<(), MmuError> {
    if (desc & DESC_VALID) == 0 {
        return Ok(());
    }
    if (desc & DESC_UXN) == 0 || (desc & DESC_AP_USER) != 0 {
        return Err(MmuError::KernelUserExecMissing);
    }
    let ro = (desc & DESC_AP_RO_EL1) != 0;
    let pxn = (desc & DESC_PXN) != 0;
    if !ro && !pxn {
        return Err(MmuError::WritableAndExecutable);
    }
    if (desc & DESC_NG) == 0 {
        return Err(MmuError::Global);
    }
    Ok(())
}

/// Static 4 KiB EL1 translation tables covering QEMU `virt` (`0..2 GiB`) with
/// strict hardware-enforced W^X (`SCTLR_EL1.WXN = 1`, FOS-INV-11):
/// - L0[0]: the root's one entry, which leads to L1 and so to the first 512 GiB.
/// - L1[0] (`0x0000_0000..0x4000_0000`): L2 table of 2 MiB Device-nGnRnE MMIO blocks (PL011, GIC, flash),
///   all `RW + UXN + PXN`.
/// - L1[1] (`0x4000_0000..0x8000_0000`): L2 table of 512 × 2 MiB Normal WBWA blocks, all `RW + UXN + PXN`.
/// - Up to three 2 MiB blocks covering text, all guards and BootInfo are split into
///   4 KiB L3 pages: `[text_start, text_end)` mapped strictly `RO + X + UXN` (`PXN = 0`),
///   guards unmapped, all handoff pages RO + UXN + PXN, other data RW + UXN + PXN.
/// - One device directory of writable Device-nGnRnE 2 MiB blocks for PCI
///   configuration windows in a single gigabyte from 2 GiB up ([`Self::map_device`]).
/// - One remap directory of the same blocks for device registers in a single
///   gigabyte past the 512 GiB the root reaches at their own address, seen
///   at [`REMAP_GIGABYTE`] ([`Self::map_remap`]).
/// - A directory and a leaf table for the page of the multi-CPU probe, linked
///   only while it leads somewhere ([`Self::set_probe_page`]).
/// - The loaded program's root and tables, to which none of the others leads
///   ([`Self::install_loaded`]).
/// - Leaf tables in the frame pool for each block with pages that address
///   spaces can get ([`Self::split_blocks`]).
///
/// No leaf is global, because the program's root maps other pages at the same
/// addresses.
#[repr(C, align(4096))]
pub struct EarlyArmTables {
    pub l0: TranslationTable,
    pub l1: TranslationTable,
    pub l2_ram: TranslationTable,
    pub l3_a: TranslationTable,
    pub l3_b: TranslationTable,
    pub l2_dev: TranslationTable,
    pub l2_remap: TranslationTable,
    pub l2_low: TranslationTable,
    /// The third split block. The kernel's image can lie in three.
    pub l3_c: TranslationTable,
    pub probe_l2: TranslationTable,
    pub probe_l3: TranslationTable,
    pub program: ProgramTables,
    /// The tables that [`Self::split_blocks`] has linked. Entry `i` is for page
    /// `i` of the RAM that starts at [`PAGE_SIZE_1G`].
    pub leaves: Option<&'static [AtomicU64]>,
}

/// The root of the loaded program and the tables below it (`fos-gmu0o.3.3`).
/// A processor has this root in `TTBR0_EL1` while it runs the program, so all
/// of the lower half is the program's. The root leads nowhere unless Frame lets
/// the program have its runs.
#[repr(C, align(4096))]
pub struct ProgramTables {
    pub l0: TranslationTable,
    pub l1: TranslationTable,
    pub l2: TranslationTable,
    /// A leaf table for each block of its window.
    pub l3: [TranslationTable; LOADED_BLOCKS],
}

impl ProgramTables {
    const fn empty() -> Self {
        Self {
            l0: TranslationTable::empty(),
            l1: TranslationTable::empty(),
            l2: TranslationTable::empty(),
            l3: [TranslationTable::empty(); LOADED_BLOCKS],
        }
    }

    /// In place: the firmware's stack, on which this runs, has no room for a copy.
    fn clear(&mut self) {
        let upper = [&mut self.l0, &mut self.l1, &mut self.l2];
        for table in upper.into_iter().chain(&mut self.l3) {
            table.entries.fill(0);
        }
    }

    /// Whether the root leads nowhere.
    fn is_hidden(&self) -> bool {
        has(&self.l0, |_| 0) && has(&self.l1, |_| 0)
    }

    /// The tables with the leaves, and what leads to them.
    fn lower(&self) -> impl Iterator<Item = &TranslationTable> {
        core::iter::once(&self.l2).chain(&self.l3)
    }
}

/// Whether `table` has in each entry what `want` says.
fn has(table: &TranslationTable, want: impl Fn(usize) -> u64) -> bool {
    let mut entries = table.entries.iter().enumerate();
    entries.all(|(i, &entry)| entry == want(i))
}

impl EarlyArmTables {
    /// Whether the root has its link to the directory of the first 512 GiB.
    fn leads_to_l1(&self, root: u64) -> bool {
        self.l0.entries[0] == Self::bundle_link(root, core::mem::offset_of!(Self, l1))
    }

    /// Follow only known links in this bundle. Never dereference a descriptor.
    fn ram_entry(&self, root: u64, addr: u64) -> Option<(u64, u64)> {
        if !(PAGE_SIZE_1G..2 * PAGE_SIZE_1G).contains(&addr) || root & !ADDR_MASK_4K != 0 {
            return None;
        }
        let link = |offset: usize| (root + offset as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
        if !self.leads_to_l1(root)
            || self.l1.entries[1] != link(core::mem::offset_of!(Self, l2_ram))
        {
            return None;
        }
        let entry = self.l2_ram.entries[((addr >> 21) & 511) as usize];
        if entry & DESC_TABLE_OR_PAGE == 0 {
            return Some((entry, PAGE_SIZE_2M));
        }
        let table = if entry == link(core::mem::offset_of!(Self, l3_a)) {
            &self.l3_a
        } else if entry == link(core::mem::offset_of!(Self, l3_b)) {
            &self.l3_b
        } else if entry == link(core::mem::offset_of!(Self, l3_c)) {
            &self.l3_c
        } else {
            let leaf = self.pool_leaf(entry, addr)?;
            return Some((leaf.load(Ordering::Relaxed), PAGE_SIZE_4K));
        };
        Some((table.entries[((addr >> 12) & 511) as usize], PAGE_SIZE_4K))
    }

    /// The entry for `addr` in the pool's leaf tables, if `link` leads to the
    /// one for its block.
    fn pool_leaf(&self, link: u64, addr: u64) -> Option<&'static AtomicU64> {
        let leaves = self.leaves?;
        let page = (addr.checked_sub(PAGE_SIZE_1G)? / PAGE_SIZE_4K) as usize;
        let table = &raw const *leaves.get(page & !(ENTRIES_PER_TABLE - 1))?;
        let leads = link == table.addr() as u64 | DESC_VALID | DESC_TABLE_OR_PAGE;
        leads.then(|| leaves.get(page)).flatten()
    }

    /// Write the leaf for `addr`, which lies in RAM in a block that is split.
    fn set_leaf(&mut self, root: u64, addr: u64, leaf: u64) -> Result<(), MmuError> {
        let link = self.l2_ram.entries[((addr >> 21) & 511) as usize];
        if let Some(table) = self.split_table(root, addr) {
            table.entries[((addr >> 12) & 511) as usize] = leaf;
        } else {
            let entry = self.pool_leaf(link, addr);
            let entry = entry.ok_or(MmuError::OutOfEarlyRange)?;
            entry.store(leaf, Ordering::Relaxed);
        }
        Ok(())
    }

    /// Let the leaf tables of the frame pool translate these blocks of the RAM
    /// that starts at `base`, so that Frame can give up its own right to write
    /// for a single page (`fos-gmu0o.3.3`). Entry `i` of `leaves` is for page
    /// `i`. Nothing is translated in another way than before. A block that is
    /// split already hands its entries over, and its old table is empty then.
    /// Only before the bundle is in use, because nobody drops an old
    /// translation here.
    pub fn split_blocks(
        &mut self,
        root: u64,
        base: u64,
        leaves: &'static [AtomicU64],
        blocks: &[u64],
    ) -> Result<(), MmuError> {
        let first = leaves.as_ptr().addr() as u64;
        if base != PAGE_SIZE_1G || first & !ADDR_MASK_4K != 0 || self.leaves.is_some() {
            return Err(MmuError::MisalignedAddress);
        }
        self.leaves = Some(leaves);
        for (block, table) in leaves.as_chunks::<ENTRIES_PER_TABLE>().0.iter().enumerate() {
            let has_pages = blocks.get(block / 64);
            if has_pages.is_none_or(|bits| bits >> (block % 64) & 1 == 0) {
                for slot in table {
                    slot.store(0, Ordering::Relaxed);
                }
                continue;
            }
            let start = base + block as u64 * PAGE_SIZE_2M;
            for (i, slot) in table.iter().enumerate() {
                let addr = start + i as u64 * PAGE_SIZE_4K;
                let leaf = match self.ram_entry(root, addr) {
                    Some((leaf, PAGE_SIZE_4K)) => leaf,
                    Some((entry, _)) if entry == Self::run_block(start) => {
                        make_el1_page_4k(addr, true, false, false, true)?
                    }
                    _ => return Err(MmuError::OutOfEarlyRange),
                };
                slot.store(leaf, Ordering::Relaxed);
            }
            if let Some(old) = self.split_table(root, start) {
                old.entries.fill(0);
            }
            let table = first + block as u64 * PAGE_SIZE_4K;
            self.l2_ram.entries[((start >> 21) & 511) as usize] =
                table | DESC_VALID | DESC_TABLE_OR_PAGE;
        }
        Ok(())
    }

    /// The pool's leaf tables, if each of these blocks has its own there.
    pub fn leaves_of(&self, root: u64, blocks: &[u64]) -> Option<&'static [AtomicU64]> {
        let leaves = self.leaves?;
        let mut numbers = (0..blocks.len() * 64).filter(|n| blocks[n / 64] >> (n % 64) & 1 != 0);
        let all = numbers.all(|block| {
            let start = PAGE_SIZE_1G + block as u64 * PAGE_SIZE_2M;
            let link = self.l2_ram.entries.get(block);
            self.ram_entry(root, start).is_some()
                && link.is_some_and(|&link| self.pool_leaf(link, start).is_some())
        });
        all.then_some(leaves)
    }

    /// The leaf table that splits the block of `addr`, which lies in RAM.
    fn split_table(&mut self, root: u64, addr: u64) -> Option<&mut TranslationTable> {
        let link = self.l2_ram.entries[((addr >> 21) & 511) as usize];
        let is = |offset: usize| link == (root + offset as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
        if is(core::mem::offset_of!(Self, l3_a)) {
            Some(&mut self.l3_a)
        } else if is(core::mem::offset_of!(Self, l3_b)) {
            Some(&mut self.l3_b)
        } else if is(core::mem::offset_of!(Self, l3_c)) {
            Some(&mut self.l3_c)
        } else {
            None
        }
    }

    /// Unmap `page`, the guard below the stack of a kernel thread
    /// (`fos-gmu0o.3.2`). It has to be a data page of Frame's own, in a block
    /// that is split or that a leaf table without a use can split. Refused
    /// without a change otherwise: if `page` has an entry, so has each page of its
    /// block, and nothing fails after the first write. Only before the bundle is in
    /// use, because nobody drops an old translation here.
    pub fn unmap_guard(&mut self, root: u64, page: u64) -> Result<(), MmuError> {
        let data = make_el1_page_4k(page, true, false, false, true)?;
        let block = page & ADDR_MASK_2M;
        match self.ram_entry(root, page) {
            Some((entry, PAGE_SIZE_4K)) if entry == data => {}
            Some((entry, PAGE_SIZE_2M)) if entry == Self::run_block(block) => {
                let spare = [
                    core::mem::offset_of!(Self, l3_a),
                    core::mem::offset_of!(Self, l3_b),
                    core::mem::offset_of!(Self, l3_c),
                ]
                .map(|table| (root + table as u64) | DESC_VALID | DESC_TABLE_OR_PAGE)
                .into_iter()
                .find(|link| !self.l2_ram.entries.contains(link))
                .ok_or(MmuError::OutOfEarlyRange)?;
                self.l2_ram.entries[((page >> 21) & 511) as usize] = spare;
                let table = self
                    .split_table(root, page)
                    .ok_or(MmuError::OutOfEarlyRange)?;
                for (i, slot) in table.entries.iter_mut().enumerate() {
                    let addr = block + i as u64 * PAGE_SIZE_4K;
                    *slot = make_el1_page_4k(addr, true, false, false, true)?;
                }
            }
            _ => return Err(MmuError::OutOfEarlyRange),
        }
        self.set_leaf(root, page, 0)
    }

    pub fn maps_boot_info(&self, root: u64, page: u64) -> bool {
        let flags = DESC_VALID
            | DESC_TABLE_OR_PAGE
            | DESC_AF
            | DESC_UXN
            | DESC_PXN
            | DESC_ATTR_NORMAL
            | DESC_SH_INNER
            | DESC_AP_RO_EL1
            | DESC_NG;
        page.is_multiple_of(PAGE_SIZE_4K)
            && (0..fos_frame_mm::BootPages::COUNT).all(|i| {
                page.checked_add(i as u64 * PAGE_SIZE_4K)
                    .is_some_and(|addr| {
                        self.ram_entry(root, addr) == Some((addr | flags, PAGE_SIZE_4K))
                    })
            })
    }

    /// Convert the reserved leaves before TTBR0 installation.
    /// No new virtual alias of the executable pages exists at either privilege.
    pub fn install_user_image(
        &mut self,
        root: u64,
        image: crate::vectors::UserImage,
    ) -> Result<(), MmuError> {
        if !image.valid() || !self.maps_boot_info(root, image.info) {
            return Err(MmuError::OutOfEarlyRange);
        }
        let pages = [
            image.program,
            image.gateway,
            image.stack,
            image.stack + PAGE_SIZE_4K,
            image.stack + 2 * PAGE_SIZE_4K,
        ];
        for (i, addr) in pages.into_iter().enumerate() {
            let expected = make_el1_page_4k(addr, i >= 2, i < 2, false, true)?;
            if self.ram_entry(root, addr) != Some((expected, PAGE_SIZE_4K)) {
                return Err(MmuError::OutOfEarlyRange);
            }
        }
        for (i, addr) in pages.into_iter().enumerate() {
            let table = self
                .split_table(root, addr)
                .ok_or(MmuError::OutOfEarlyRange)?;
            let leaf = &mut table.entries[((addr >> 12) & 511) as usize];
            *leaf |= DESC_AP_USER | DESC_PXN;
            if i < 2 {
                *leaf &= !DESC_UXN;
            } else if i == 3 {
                *leaf |= DESC_AP_RO_EL1;
            } else if i == 4 {
                *leaf = if image.boot_file {
                    let body = image.info + fos_frame_mm::BootPages::FILE_OFFSET;
                    (*leaf & !ADDR_MASK_4K) | body | DESC_AP_RO_EL1
                } else {
                    0
                };
            }
        }
        if !self.maps_user_image(root, image) {
            return Err(MmuError::WritableAndExecutable);
        }
        Ok(())
    }

    /// Retire the bootstrap user image leaves before any loaded program runs
    /// (`FOS-INV-11`), restoring all 5 leaves back to EL1-only mappings.
    /// The caller invalidates the TLB immediately after.
    pub fn retire_user_image(
        &mut self,
        root: u64,
        image: crate::vectors::UserImage,
    ) -> Result<(), MmuError> {
        if !image.valid() || !self.maps_user_image(root, image) {
            return Err(MmuError::OutOfEarlyRange);
        }
        let pages = [
            image.program,
            image.gateway,
            image.stack,
            image.stack + PAGE_SIZE_4K,
            image.stack + 2 * PAGE_SIZE_4K,
        ];
        for (i, addr) in pages.into_iter().enumerate() {
            let supervisor = make_el1_page_4k(addr, i >= 2, i < 2, false, true)?;
            self.set_leaf(root, addr, supervisor)?;
        }
        if self.has_bootstrap_user_leaves() {
            return Err(MmuError::WritableAndExecutable);
        }
        Ok(())
    }

    fn has_bootstrap_user_leaves(&self) -> bool {
        let tables = [&self.l3_a, &self.l3_b, &self.l3_c].into_iter();
        let own = tables.flat_map(|table| table.entries);
        let pool = self.leaves.into_iter().flatten();
        own.chain(pool.map(|leaf| leaf.load(Ordering::Relaxed)))
            .any(|e| (e & (DESC_VALID | DESC_AP_USER)) == (DESC_VALID | DESC_AP_USER))
    }

    /// Recheck exact address, memory type, access and execute bits at each trap.
    pub fn maps_user_image(&self, root: u64, image: crate::vectors::UserImage) -> bool {
        let common = DESC_VALID
            | DESC_TABLE_OR_PAGE
            | DESC_AF
            | DESC_ATTR_NORMAL
            | DESC_SH_INNER
            | DESC_NG
            | DESC_PXN
            | DESC_AP_USER;
        let matches =
            |addr, flags| self.ram_entry(root, addr) == Some((addr | common | flags, PAGE_SIZE_4K));
        image.valid()
            && self.maps_boot_info(root, image.info)
            && matches(image.program, DESC_AP_RO_EL1)
            && matches(image.gateway, DESC_AP_RO_EL1)
            && matches(image.stack, DESC_UXN)
            && matches(image.stack + PAGE_SIZE_4K, DESC_UXN | DESC_AP_RO_EL1)
            && self.ram_entry(root, image.stack + 2 * PAGE_SIZE_4K)
                == Some((
                    if image.boot_file {
                        (image.info + fos_frame_mm::BootPages::FILE_OFFSET)
                            | common
                            | DESC_UXN
                            | DESC_AP_RO_EL1
                    } else {
                        0
                    },
                    PAGE_SIZE_4K,
                ))
    }

    /// The leaves a valid loaded image needs (`fos-jotdz`, `fos-1njuo`), by
    /// block and index in that block's table: its spans and stack on the
    /// frames of their block's run and (for `Native` only) the call gateway
    /// in the last page, all EL0, non-global and never executable at EL1. A
    /// page whose block has no run has no leaf: [`Self::can_show`] refuses
    /// such frames first. Under `Personality::Linux` (`gateway == 0`), the
    /// native gateway page is never mapped for EL0 (`FOS-INV-11`).
    fn loaded_leaves(
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> impl Iterator<Item = (usize, usize, u64)> + '_ {
        let user = DESC_VALID
            | DESC_TABLE_OR_PAGE
            | DESC_AF
            | DESC_ATTR_NORMAL
            | DESC_SH_INNER
            | DESC_NG
            | DESC_PXN
            | DESC_AP_USER;
        let gateway = (image.gateway != 0).then_some((
            LOADED_BLOCKS - 1,
            BLOCK_PAGES - 1,
            frames.gateway | user | DESC_AP_RO_EL1,
        ));
        let base = LOADED.at(image.entry).base;
        image
            .all_spans()
            .flat_map(move |span| {
                let access = match span.access {
                    PageAccess::Read => DESC_UXN | DESC_AP_RO_EL1,
                    PageAccess::ReadExecute => DESC_AP_RO_EL1,
                    PageAccess::ReadWrite => DESC_UXN,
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

    /// Where the loaded program's root is, for the bundle at `root`.
    pub const fn program_root(root: u64) -> u64 {
        root + core::mem::offset_of!(Self, program.l0) as u64
    }

    /// A link into the bundle at `root`, to its table at `offset`.
    fn bundle_link(root: u64, offset: usize) -> u64 {
        (root + offset as u64) | DESC_VALID | DESC_TABLE_OR_PAGE
    }

    /// The link of the program's root.
    fn program_link(root: u64) -> u64 {
        Self::bundle_link(root, core::mem::offset_of!(Self, program.l1))
    }

    /// The link to the program's directory.
    fn directory_link(root: u64) -> u64 {
        Self::bundle_link(root, core::mem::offset_of!(Self, program.l2))
    }

    /// The link to the leaf table of the program's `block`.
    fn block_link(root: u64, block: usize) -> u64 {
        let table = core::mem::offset_of!(Self, program.l3) + block * size_of::<TranslationTable>();
        Self::bundle_link(root, table)
    }

    /// Frame's own block over `run`: what [`Self::build_virt_early`] wrote.
    fn run_block(run: u64) -> u64 {
        run | DESC_VALID
            | DESC_ATTR_NORMAL
            | DESC_AP_RW_EL1
            | DESC_SH_INNER
            | DESC_AF
            | DESC_NG
            | DESC_PXN
            | DESC_UXN
    }

    /// Whether the identity entry that covers exactly `run` holds `want`.
    fn run_entry_is(&self, root: u64, run: u64, want: u64) -> bool {
        run.is_multiple_of(PAGE_SIZE_2M) && self.ram_entry(root, run) == Some((want, PAGE_SIZE_2M))
    }

    /// Whether Frame alone reaches `run` (`DEC-25`): its identity block is
    /// Frame's own RW leaf that never executes, the program's root leads
    /// nowhere, and the kernel's root to no page of the multi-CPU probe.
    pub fn holds_run(&self, root: u64, run: u64) -> bool {
        self.l1.entries[LOADED_GIGABYTE] == 0
            && self.program.is_hidden()
            && self.run_entry_is(root, run, Self::run_block(run))
    }

    /// Whether Frame holds every run and `image` can take them: a run for
    /// each block it names, none twice.
    fn can_show(&self, root: u64, frames: LoadedFrames, image: &LoadedImage) -> bool {
        frames.backs(image.blocks(LOADED))
            && frames.each().all(|(block, run)| {
                self.holds_run(root, run)
                    && frames.each().all(|(other, at)| other == block || at != run)
            })
    }

    /// Map a staged program in its own root, while no processor is on that
    /// one. The caller invalidates the TLB before the program is entered. Frame
    /// must hold the runs and the program's tables be empty, or nothing changes.
    /// Only invalid descriptors become valid and the runs' blocks the reverse,
    /// so no break-before-make is owed.
    pub fn install_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), MmuError> {
        let text = make_el1_page_4k(frames.gateway, false, true, false, true)?;
        if (image.gateway != 0
            && self.ram_entry(root, frames.gateway) != Some((text, PAGE_SIZE_4K)))
            || !LOADED.holds(image)
            || !self.can_show(root, frames, image)
            || !self.program.lower().all(|table| has(table, |_| 0))
        {
            return Err(MmuError::OutOfEarlyRange);
        }
        for (block, i, leaf) in Self::loaded_leaves(frames, image) {
            self.program.l3[block].entries[i] = leaf;
        }
        let (_, first) = way_to(LOADED.at(image.entry));
        let linked = image.linked_blocks(LOADED);
        for block in (0..LOADED_BLOCKS).filter(|block| linked & (1 << block) != 0) {
            self.program.l2.entries[first + block] = Self::block_link(root, block);
        }
        self.show_loaded(root, frames, image)?;
        if !self.maps_loaded(root, frames, image) {
            return Err(MmuError::WritableAndExecutable);
        }
        Ok(())
    }

    /// Recheck at every entry that the program's root maps exactly the image:
    /// each leaf, each link and no other. The kernel's root has nothing for
    /// EL0, and Frame's writable view of the program's frames is gone
    /// (`DEC-25`).
    pub fn maps_loaded(&self, root: u64, frames: LoadedFrames, image: &LoadedImage) -> bool {
        let linked = image.linked_blocks(LOADED);
        let (gigabyte, first) = way_to(LOADED.at(image.entry));
        let hidden = self.l1.entries[LOADED_GIGABYTE] == 0
            && !self.has_bootstrap_user_leaves()
            && frames.each().all(|(block, run)| {
                self.run_entry_is(root, run, 0)
                    && frames.each().all(|(other, at)| other == block || at != run)
            });
        let only = |table, at, link| has(table, |i| if i == at { link } else { 0 });
        let links = only(&self.program.l0, 0, Self::program_link(root))
            && only(&self.program.l1, gigabyte, Self::directory_link(root))
            && has(&self.program.l2, |i| match i.checked_sub(first) {
                Some(block) if block < LOADED_BLOCKS && linked & (1 << block) != 0 => {
                    Self::block_link(root, block)
                }
                _ => 0,
            });
        let mut want = [0usize; LOADED_BLOCKS];
        for (block, _, _) in Self::loaded_leaves(frames, image) {
            want[block] += 1;
        }
        LOADED.holds(image)
            && frames.backs(image.blocks(LOADED))
            && hidden
            && links
            && (self.program.l3.iter().zip(want)).all(|(table, want)| {
                table.entries.iter().filter(|&&entry| entry != 0).count() == want
            })
            && Self::loaded_leaves(frames, image)
                .all(|(block, i, leaf)| self.program.l3[block].entries[i] == leaf)
    }

    /// Give the program its runs: Frame's blocks go first. The caller
    /// invalidates the TLB, and rechecks [`Self::maps_loaded`] before it enters.
    pub fn show_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), MmuError> {
        if !self.can_show(root, frames, image) {
            return Err(MmuError::OutOfEarlyRange);
        }
        for (_, run) in frames.each() {
            self.l2_ram.entries[((run >> 21) & 511) as usize] = 0;
        }
        let (gigabyte, _) = way_to(LOADED.at(image.entry));
        self.program.l1.entries[gigabyte] = Self::directory_link(root);
        self.program.l0.entries[0] = Self::program_link(root);
        Ok(())
    }

    /// Take the runs back for Frame's own copies; the tables below the
    /// program's root stay for [`Self::show_loaded`]. The caller invalidates
    /// the TLB before it copies.
    pub fn hide_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), MmuError> {
        if !self.maps_loaded(root, frames, image) {
            return Err(MmuError::OutOfEarlyRange);
        }
        self.program.l0.entries.fill(0);
        self.program.l1.entries.fill(0);
        for (_, run) in frames.each() {
            self.l2_ram.entries[((run >> 21) & 511) as usize] = Self::run_block(run);
        }
        Ok(())
    }

    /// Clear the loaded-program tables after [`Self::hide_loaded`] and a
    /// live TLB invalidation (ARMv8 break-before-make before zeroing tables).
    pub fn clear_loaded_tables(&mut self, root: u64, frames: LoadedFrames) -> Result<(), MmuError> {
        if !self.program.is_hidden() {
            return Err(MmuError::OutOfEarlyRange);
        }
        self.program.l2.entries.fill(0);
        for table in &mut self.program.l3 {
            table.entries.fill(0);
        }
        if !frames.each().all(|(_, run)| self.holds_run(root, run)) {
            return Err(MmuError::OutOfEarlyRange);
        }
        Ok(())
    }

    /// Unmap the program for good and empty its tables; the caller
    /// invalidates the TLB before scrubbing the frames.
    pub fn retire_loaded(
        &mut self,
        root: u64,
        frames: LoadedFrames,
        image: &LoadedImage,
    ) -> Result<(), MmuError> {
        self.hide_loaded(root, frames, image)?;
        self.clear_loaded_tables(root, frames)
    }

    /// Lead the multi-CPU probe's address (`FRM.05`), the first page of
    /// [`LOADED`], to `leaf`, a frame with its writable, executable and user
    /// bits, or nowhere. That is in the kernel's root, where the probe's two
    /// tasks run too. Refused without a change while a program is mapped, or
    /// if the probe's tables hold anything else. A page that leads somewhere
    /// must lead nowhere first, with the broadcast after it (break-before-make).
    pub fn set_probe_page(
        &mut self,
        root: u64,
        leaf: Option<(u64, bool, bool, bool)>,
    ) -> Result<(), MmuError> {
        let leaf = match leaf {
            Some((frame, writable, executable, user)) => {
                let leaf = make_el1_page_4k(frame, writable, executable, false, true)?;
                Some(match (user, executable) {
                    (false, _) => leaf,
                    (true, false) => leaf | DESC_AP_USER,
                    (true, true) => (leaf & !DESC_UXN) | DESC_PXN | DESC_AP_USER,
                })
            }
            None => None,
        };
        let links = [
            Self::bundle_link(root, core::mem::offset_of!(Self, probe_l2)),
            Self::bundle_link(root, core::mem::offset_of!(Self, probe_l3)),
        ];
        let now = [self.l1.entries[LOADED_GIGABYTE], self.probe_l2.entries[0]];
        let nowhere = now == [0; 2] && self.probe_l3.entries[0] == 0;
        let alone = [&self.probe_l2, &self.probe_l3]
            .iter()
            .all(|table| table.entries[1..].iter().all(|&entry| entry == 0));
        if !(nowhere || (leaf.is_none() && now == links)) || !alone || !self.program.is_hidden() {
            return Err(MmuError::DeviceWindowInUse);
        }
        let [top, low] = if leaf.is_some() { links } else { [0; 2] };
        // The leaf before the links that make it reachable.
        self.probe_l3.entries[0] = leaf.unwrap_or(0);
        self.probe_l2.entries[0] = low;
        self.l1.entries[LOADED_GIGABYTE] = top;
        Ok(())
    }

    /// The root's link to the low directory.
    fn low_link(root: u64) -> u64 {
        (root + core::mem::offset_of!(Self, l2_low) as u64) | DESC_VALID | DESC_TABLE_OR_PAGE
    }

    /// The device entry for `addr` and the value it must hold: a block of
    /// the low directory or of the device directory, each reached through
    /// its own L1 link. Never dereference a descriptor.
    fn device_entry(&self, root: u64, addr: u64) -> Option<(u64, u64)> {
        let gigabyte = usize::try_from(addr >> 30).ok()?;
        if gigabyte >= LOADED_GIGABYTE || !self.leads_to_l1(root) {
            return None;
        }
        let top = *self.l1.entries.get(gigabyte)?;
        let (link, directory) = if gigabyte == 0 {
            (Self::low_link(root), &self.l2_low)
        } else {
            let at = root + core::mem::offset_of!(Self, l2_dev) as u64;
            (at | DESC_VALID | DESC_TABLE_OR_PAGE, &self.l2_dev)
        };
        (top == link).then(|| {
            (
                directory.entries[((addr >> 21) & 511) as usize],
                (addr & !(PAGE_SIZE_2M - 1)) | DEVICE_BLOCK,
            )
        })
    }

    /// Every byte of `[start, start + len)` is Device-nGnRnE memory that
    /// never executes, mapped writable at its own address: blocks of the low
    /// directory or of the device directory.
    pub fn maps_device(&self, root: u64, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if len == 0 || root & !ADDR_MASK_4K != 0 {
            return false;
        }
        let mut addr = start & !(PAGE_SIZE_2M - 1);
        while addr < end {
            match self.device_entry(root, addr) {
                Some((entry, want)) if entry == want => {}
                _ => return false,
            }
            addr += PAGE_SIZE_2M;
        }
        true
    }

    /// Map `[pa, pa + len)` writable as Device-nGnRnE at its own address,
    /// never executable, through the device directory. The span must lie in
    /// one gigabyte between 2 GiB and the 512 GiB the root covers, and the
    /// directory may serve only that gigabyte. Every entry is checked before
    /// any is written; one holding anything else refuses the span.
    pub fn map_device(&mut self, root: u64, pa: u64, len: u64) -> Result<(), MmuError> {
        if root & !ADDR_MASK_4K != 0 {
            return Err(MmuError::MisalignedAddress);
        }
        let end = pa.checked_add(len).ok_or(MmuError::OutOfEarlyRange)?;
        let gigabyte = pa >> 30;
        if len == 0
            || gigabyte < 2
            || gigabyte >= LOADED_GIGABYTE as u64
            || end > (LOADED_GIGABYTE as u64) << 30
            || gigabyte != (end - 1) >> 30
        {
            return Err(MmuError::OutOfEarlyRange);
        }
        let link =
            (root + core::mem::offset_of!(Self, l2_dev) as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
        let top = self.l1.entries[gigabyte as usize];
        let unused = self.l2_dev.entries.iter().all(|&e| e == 0);
        let blocks = ((pa >> 21) & 511) as usize..=(((end - 1) >> 21) & 511) as usize;
        let block = |i: usize| ((gigabyte << 30) + ((i as u64) << 21)) | DEVICE_BLOCK;
        if !(top == link || (top == 0 && unused))
            || blocks
                .clone()
                .any(|i| ![0, block(i)].contains(&self.l2_dev.entries[i]))
        {
            return Err(MmuError::DeviceWindowInUse);
        }
        self.l1.entries[gigabyte as usize] = link;
        for i in blocks {
            self.l2_dev.entries[i] = block(i);
        }
        Ok(())
    }

    /// Verify every page or block of a writable, non-executable EL1 data span.
    /// Map `[pa, pa + len)` writable as Device-nGnRnE, never executable,
    /// through the remap directory, and return the virtual address of `pa`:
    /// the same offset into [`REMAP_GIGABYTE`]. The span must lie in one
    /// gigabyte from 512 GiB up to the 40-bit output limit, and the directory
    /// may serve only that gigabyte. Every entry is checked before any is
    /// written; one holding anything else refuses the span. Only entries that
    /// are not valid change.
    pub fn map_remap(&mut self, root: u64, pa: u64, len: u64) -> Result<u64, MmuError> {
        if root & !ADDR_MASK_4K != 0 {
            return Err(MmuError::MisalignedAddress);
        }
        let end = pa.checked_add(len).ok_or(MmuError::OutOfEarlyRange)?;
        let gigabyte = pa >> 30;
        if len == 0
            || gigabyte < ENTRIES_PER_TABLE as u64
            || end > OUTPUT_LIMIT
            || gigabyte != (end - 1) >> 30
        {
            return Err(MmuError::OutOfEarlyRange);
        }
        let link =
            (root + core::mem::offset_of!(Self, l2_remap) as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
        let top = self.l1.entries[REMAP_GIGABYTE as usize];
        let block = |i: usize| ((gigabyte << 30) + ((i as u64) << 21)) | DEVICE_BLOCK;
        // Any block of another gigabyte would alias this one's addresses.
        if !(top == link || top == 0)
            || self
                .l2_remap
                .entries
                .iter()
                .enumerate()
                .any(|(i, &e)| e != 0 && e != block(i))
        {
            return Err(MmuError::DeviceWindowInUse);
        }
        let blocks = ((pa >> 21) & 511) as usize..=(((end - 1) >> 21) & 511) as usize;
        self.l1.entries[REMAP_GIGABYTE as usize] = link;
        for i in blocks {
            self.l2_remap.entries[i] = block(i);
        }
        Ok((REMAP_GIGABYTE << 30) + (pa & (PAGE_SIZE_1G - 1)))
    }

    /// The virtual address the remap directory gives `pa`, when every byte of
    /// `[pa, pa + len)` is mapped through it writable as Device-nGnRnE and
    /// never executable. Never dereference a descriptor.
    pub fn remapped(&self, root: u64, pa: u64, len: u64) -> Option<u64> {
        let end = pa.checked_add(len)?;
        let link =
            (root + core::mem::offset_of!(Self, l2_remap) as u64) | DESC_VALID | DESC_TABLE_OR_PAGE;
        if len == 0
            || root & !ADDR_MASK_4K != 0
            || !self.leads_to_l1(root)
            || self.l1.entries[REMAP_GIGABYTE as usize] != link
            || pa >> 30 != (end - 1) >> 30
        {
            return None;
        }
        let mut addr = pa & !(PAGE_SIZE_2M - 1);
        while addr < end {
            if self.l2_remap.entries[((addr >> 21) & 511) as usize] != addr | DEVICE_BLOCK {
                return None;
            }
            addr += PAGE_SIZE_2M;
        }
        Some((REMAP_GIGABYTE << 30) + (pa & (PAGE_SIZE_1G - 1)))
    }

    pub fn maps_boot_data(&self, root: u64, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if len == 0 || end > 2 * PAGE_SIZE_1G {
            return false;
        }
        let mut addr = start;
        while addr < end {
            let Some((entry, size)) = self.ram_entry(root, addr) else {
                return false;
            };
            let base = addr & !(size - 1);
            let mut expected = base
                | DESC_VALID
                | DESC_AF
                | DESC_ATTR_NORMAL
                | DESC_SH_INNER
                | DESC_NG
                | DESC_UXN
                | DESC_PXN
                | DESC_AP_RW_EL1;
            if size == PAGE_SIZE_4K {
                expected |= DESC_TABLE_OR_PAGE;
            }
            if entry != expected {
                return false;
            }
            addr = base + size;
        }
        true
    }

    pub const fn empty() -> Self {
        Self {
            l0: TranslationTable::empty(),
            l1: TranslationTable::empty(),
            l2_ram: TranslationTable::empty(),
            l3_a: TranslationTable::empty(),
            l3_b: TranslationTable::empty(),
            l2_dev: TranslationTable::empty(),
            l2_remap: TranslationTable::empty(),
            l2_low: TranslationTable::empty(),
            l3_c: TranslationTable::empty(),
            probe_l2: TranslationTable::empty(),
            probe_l3: TranslationTable::empty(),
            program: ProgramTables::empty(),
            leaves: None,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn build_virt_early(
        &mut self,
        l2_ram_phys: u64,
        l3_a_phys: u64,
        l3_b_phys: u64,
        text_start: u64,
        text_end: u64,
        guards: [u64; 2],
        boot_info: u64,
    ) -> Result<(), MmuError> {
        if guards.iter().any(|addr| addr & 0xFFF != 0)
            || (boot_info & 0xFFF) != 0
            || (text_start & 0xFFF) != 0
            || (text_end & 0xFFF) != 0
            || (l2_ram_phys & !ADDR_MASK_4K) != 0
            || (l3_a_phys & !ADDR_MASK_4K) != 0
            || (l3_b_phys & !ADDR_MASK_4K) != 0
        {
            return Err(MmuError::MisalignedAddress);
        }
        let l2_ram_off = core::mem::offset_of!(Self, l2_ram) as u64;
        if l2_ram_phys < l2_ram_off
            || l2_ram_phys >= OUTPUT_LIMIT
            || l3_a_phys >= OUTPUT_LIMIT
            || l3_b_phys >= OUTPUT_LIMIT
            || (l2_ram_phys - l2_ram_off)
                .checked_add(core::mem::size_of::<Self>() as u64)
                .is_none_or(|bundle_end| bundle_end > OUTPUT_LIMIT)
        {
            return Err(MmuError::OutOfEarlyRange);
        }
        if text_start >= text_end {
            return Err(MmuError::OutOfEarlyRange);
        }
        // Text, guards and the protected copy must be distinct.
        let end = boot_info
            .checked_add(fos_frame_mm::BootPages::BYTES)
            .ok_or(MmuError::OutOfEarlyRange)?;
        let protected = boot_info..end;
        if guards
            .iter()
            .any(|addr| (text_start..text_end).contains(addr))
            || (boot_info < text_end && text_start < end)
        {
            return Err(MmuError::WritableAndExecutable);
        }
        // QEMU `virt` RAM resides in L1[1] (`0x4000_0000..0x8000_0000`).
        let ram_lo = PAGE_SIZE_1G;
        let ram_hi = 2 * PAGE_SIZE_1G;
        if guards.iter().any(|addr| !(ram_lo..ram_hi).contains(addr))
            || boot_info < ram_lo
            || end > ram_hi
            || guards.iter().any(|addr| protected.contains(addr))
            || guards[0] == guards[1]
            || !(ram_lo..ram_hi).contains(&text_start)
            || text_end > ram_hi
        {
            return Err(MmuError::OutOfEarlyRange);
        }

        self.l0 = TranslationTable::empty();
        self.l1 = TranslationTable::empty();
        self.l2_ram = TranslationTable::empty();
        self.l3_a = TranslationTable::empty();
        self.l3_b = TranslationTable::empty();
        self.l3_c = TranslationTable::empty();
        self.l2_dev = TranslationTable::empty();
        self.l2_remap = TranslationTable::empty();
        self.probe_l2 = TranslationTable::empty();
        self.probe_l3 = TranslationTable::empty();
        self.program.clear();
        self.leaves = None;

        // L1[0]: Device-nGnRnE blocks (`0x0000_0000..0x3FFF_FFFF`), RW + UXN + PXN. The
        // directory is in this same bundle.
        let root = l2_ram_phys.wrapping_sub(core::mem::offset_of!(Self, l2_ram) as u64);
        self.l0.entries[0] = Self::bundle_link(root, core::mem::offset_of!(Self, l1));
        self.l1.entries[0] = Self::low_link(root);
        for (i, slot) in self.l2_low.entries.iter_mut().enumerate() {
            *slot = ((i as u64) << 21) | DEVICE_BLOCK;
        }
        // L1[1]: Table pointer to L2 covering `0x4000_0000..0x7FFF_FFFF`.
        self.l1.entries[1] = l2_ram_phys | DESC_VALID | DESC_TABLE_OR_PAGE;

        // Populate every L2 2 MiB Normal WBWA block as strictly non-executable (`RW + UXN + PXN`).
        for (i, slot) in self.l2_ram.entries.iter_mut().enumerate() {
            *slot = Self::run_block(PAGE_SIZE_1G + (i as u64) * PAGE_SIZE_2M);
        }

        // Collect the distinct 2 MiB blocks for guards, BootInfo and text.
        let mut split_l2 = [usize::MAX; 3];
        let mut split_count = 0usize;
        let mut push_l2 = |vaddr: u64| -> Result<(), MmuError> {
            let idx = ((vaddr >> 21) & 0x1FF) as usize;
            for &existing in &split_l2[..split_count] {
                if existing == idx {
                    return Ok(());
                }
            }
            if split_count >= split_l2.len() {
                return Err(MmuError::OutOfEarlyRange);
            }
            split_l2[split_count] = idx;
            split_count += 1;
            Ok(())
        };
        for guard in guards {
            push_l2(guard)?;
        }
        push_l2(boot_info)?;
        push_l2(end - PAGE_SIZE_4K)?;
        let mut cur = text_start;
        while cur < text_end {
            push_l2(cur)?;
            cur = (cur & ADDR_MASK_2M).saturating_add(PAGE_SIZE_2M);
        }

        let fill_l3 = |table: &mut TranslationTable, l2_idx: usize| -> Result<(), MmuError> {
            let split_base = PAGE_SIZE_1G + (l2_idx as u64) * PAGE_SIZE_2M;
            for (i, slot) in table.entries.iter_mut().enumerate() {
                let paddr = split_base + (i as u64) * PAGE_SIZE_4K;
                if guards.contains(&paddr) {
                    // Explicitly unmapped guard page -> guaranteed EL1 Data Abort!
                    *slot = 0;
                } else if paddr >= text_start && paddr < text_end {
                    // Strictly Read-Only + Executable + UXN (`SCTLR_EL1.WXN = 1` safe!).
                    *slot = make_el1_page_4k(paddr, false, true, false, true)?;
                } else if protected.contains(&paddr) {
                    *slot = make_el1_page_4k(paddr, false, false, false, true)?;
                } else {
                    // Strictly Read-Write + PXN + UXN (non-executable).
                    *slot = make_el1_page_4k(paddr, true, false, false, true)?;
                }
            }
            Ok(())
        };

        if split_count >= 1 {
            fill_l3(&mut self.l3_a, split_l2[0])?;
            self.l2_ram.entries[split_l2[0]] = l3_a_phys | DESC_VALID | DESC_TABLE_OR_PAGE;
        }
        if split_count >= 2 {
            fill_l3(&mut self.l3_b, split_l2[1])?;
            self.l2_ram.entries[split_l2[1]] = l3_b_phys | DESC_VALID | DESC_TABLE_OR_PAGE;
        }
        if split_count == 3 {
            fill_l3(&mut self.l3_c, split_l2[2])?;
            let l3_c_phys = root + core::mem::offset_of!(Self, l3_c) as u64;
            self.l2_ram.entries[split_l2[2]] = l3_c_phys | DESC_VALID | DESC_TABLE_OR_PAGE;
        }

        // Full-table W^X & UXN postcondition audit across every single leaf descriptor!
        for &entry in &self.l2_low.entries {
            validate_el1_leaf(entry)?;
        }
        for (idx, &entry) in self.l2_ram.entries.iter().enumerate() {
            let is_split = split_l2[..split_count].contains(&idx);
            if !is_split {
                validate_el1_leaf(entry)?;
            }
        }
        for &entry in &self.l3_a.entries {
            validate_el1_leaf(entry)?;
        }
        for &entry in &self.l3_b.entries {
            validate_el1_leaf(entry)?;
        }
        for &entry in &self.l3_c.entries {
            validate_el1_leaf(entry)?;
        }

        for guard in guards {
            let guard_l2 = ((guard >> 21) & 0x1FF) as usize;
            let guard_l3 = ((guard >> 12) & 0x1FF) as usize;
            let guard_desc = if split_l2[0] == guard_l2 {
                self.l3_a.entries[guard_l3]
            } else if split_l2[1] == guard_l2 {
                self.l3_b.entries[guard_l3]
            } else {
                self.l3_c.entries[guard_l3]
            };
            if (guard_desc & DESC_VALID) != 0 {
                return Err(MmuError::GuardPageMapped);
            }
        }
        Ok(())
    }
}
