//! The entry part (`fos-gmu0o.3.3`; `docs/spec/trap-and-user.md`, "The kernel's root and
//! the program's root"): the little that the kernel's root and every program's root have
//! in common. This says where it is, what is in it and which tables map it. Its code is
//! in `hw::entry`. 100% safe Rust.

use crate::paging::{
    ADDR_MASK_4K, ENTRIES_PER_TABLE, PAGE_SIZE_4K, PTE_ACCESSED, PTE_DIRTY, PTE_PRESENT,
    PTE_WRITABLE, PageTable, PagingError, make_leaf_4k,
};
use crate::smp::MAX_APS;
use crate::user::Tss;
use core::sync::atomic::AtomicU64;

/// The processors that can have a part.
pub const CPUS: usize = 1 + MAX_APS;
/// The last top-level entry leads there. Programs and the identity map have the lower
/// half, so the sign of a saved RIP says whether it is the entry part's.
pub const SLOT: usize = ENTRIES_PER_TABLE - 1;
pub const BASE: u64 = 0xFFFF_FF80_0000_0000;

/// The pages of one processor's part. A stack that grows too far meets one that nobody
/// can write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum PartPage {
    /// The code, the same page in every part. SYSCALL gives no stack and no register,
    /// so its code finds the processor's words by their distance.
    Text = 0,
    /// [`EntryFrames`].
    Frames = 1,
    /// [`EntryShared`], the same page in every part.
    Shared = 2,
    /// The stacks of `#DB` and `#DF`.
    Faults = 3,
    /// The IDT, the same page in every part.
    Gates = 4,
    /// The stack of NMIs, and the words of their stub.
    Nmi = 5,
    /// The [`Segments`] of this processor and of some others.
    Segments = 6,
}

impl PartPage {
    pub const ALL: [Self; 7] = [
        Self::Text,
        Self::Frames,
        Self::Shared,
        Self::Faults,
        Self::Gates,
        Self::Nmi,
        Self::Segments,
    ];

    /// Whether the page is writable, and whether it is executable.
    pub const fn access(self) -> (bool, bool) {
        match self {
            Self::Text => (false, true),
            Self::Shared | Self::Gates | Self::Segments => (false, false),
            Self::Frames | Self::Faults | Self::Nmi => (true, false),
        }
    }
}

/// The last page of a part stays unmapped.
pub const PART_PAGES: usize = 8;
pub const PART_BYTES: u64 = PART_PAGES as u64 * PAGE_SIZE_4K;
const LEAF_TABLES: usize = (CPUS * PART_PAGES).div_ceil(ENTRIES_PER_TABLE);

/// Where `page` of the part of processor `cpu` is, for both roots.
pub const fn at(cpu: usize, page: PartPage) -> u64 {
    BASE + cpu as u64 * PART_BYTES + page as u64 * PAGE_SIZE_4K
}

/// The two ways to a program, at the start of the code. The code is the same in every
/// part, and these two find what they need on the stack.
pub const LEAVE: u64 = at(0, PartPage::Text);
pub const SYSRET: u64 = LEAVE + 16;

/// The address in the first part of what every part has there, for the pages that all of
/// them share. Any other address stays as it is.
pub const fn in_first(address: u64) -> u64 {
    if processor_at(address).is_some() {
        BASE + (address - BASE) % PART_BYTES
    } else {
        address
    }
}

/// The processor whose part has `address`.
pub const fn processor_at(address: u64) -> Option<usize> {
    if address < BASE {
        return None;
    }
    let cpu = (address - BASE) / PART_BYTES;
    if cpu < CPUS as u64 {
        Some(cpu as usize)
    } else {
        None
    }
}

/// The stack on which a processor gets the frames of exceptions that come from a
/// program, and on which it puts the frame of its return. A frame begins at the first
/// word behind the stack. The CPU writes to the stack, and so may anybody.
#[repr(C, align(4096))]
pub struct EntryFrames {
    stack: [AtomicU64; 508],
    /// The root of the program that this processor runs next, or runs.
    pub program_root: AtomicU64,
    /// The kernel's stack pointer while a program runs.
    pub kernel_sp: AtomicU64,
    /// SYSCALL puts the program's stack pointer here until it has a stack.
    pub program_sp: AtomicU64,
    spare: AtomicU64,
}

/// The descriptors of one processor. The CPU reads them whenever it takes an exception,
/// and writes them only when it loads a segment that is not marked accessed, and the
/// task's. So they are read-only here, and each is loaded through the kernel's mapping.
#[repr(C, align(256))]
pub struct Segments {
    pub gdt: [u64; 7],
    pub tss: Tss,
}

#[repr(C, align(4096))]
pub struct SegmentPage(pub [Segments; SegmentPage::CPUS]);

impl Segments {
    pub const EMPTY: Self = Self {
        gdt: [0; 7],
        tss: Tss::new(),
    };
    /// How far its descriptors are from the start of the page.
    pub const fn offset(cpu: usize) -> u64 {
        (cpu % SegmentPage::CPUS * size_of::<Self>()) as u64
    }
}

impl SegmentPage {
    /// The processors that share a page, each at its own place in it.
    pub const CPUS: usize = PAGE_SIZE_4K as usize / size_of::<Segments>();
    pub const EMPTY: Self = Self([const { Segments::EMPTY }; Self::CPUS]);
}

/// What the entry code needs to know of the kernel. Written once, before any root but
/// the kernel's is there.
#[repr(C, align(4096))]
pub struct EntryShared {
    pub kernel_root: AtomicU64,
    /// Where a call goes on.
    pub syscall: AtomicU64,
    /// Where the kernel's stub for each vector is.
    pub to: [AtomicU64; 256],
}

const _: () = assert!(
    size_of::<EntryFrames>() == PAGE_SIZE_4K as usize
        && core::mem::offset_of!(EntryFrames, program_root).is_multiple_of(16)
        && size_of::<EntryShared>() == PAGE_SIZE_4K as usize
        && size_of::<SegmentPage>() == PAGE_SIZE_4K as usize
        && SegmentPage::CPUS > 1
        && LEAF_TABLES <= ENTRIES_PER_TABLE
        && BASE == !0 << 39
);

impl EntryFrames {
    pub const fn empty() -> Self {
        Self {
            stack: [const { AtomicU64::new(0) }; 508],
            program_root: AtomicU64::new(0),
            kernel_sp: AtomicU64::new(0),
            program_sp: AtomicU64::new(0),
            spare: AtomicU64::new(0),
        }
    }
    /// The page offset of the words, which is where the stack ends.
    pub const TOP: u64 = core::mem::offset_of!(Self, program_root) as u64;

    /// The end of the stack of processor `cpu` in the entry part.
    pub const fn top(cpu: usize) -> u64 {
        at(cpu, PartPage::Frames) + Self::TOP
    }
}

impl EntryShared {
    pub const fn empty() -> Self {
        Self {
            kernel_root: AtomicU64::new(0),
            syscall: AtomicU64::new(0),
            to: [const { AtomicU64::new(0) }; 256],
        }
    }
}

/// The tables below [`SLOT`]. Every root has the same ones, so a page of the entry part
/// cannot be in one of them alone.
#[repr(C, align(4096))]
pub struct EntryTables {
    upper: PageTable,
    middle: PageTable,
    leaves: [PageTable; LEAF_TABLES],
}

/// The pages behind a processor's part, in the order of [`PartPage::ALL`], or none for a
/// processor that has no part.
pub type Behind<'a> = &'a dyn Fn(usize) -> Option<[u64; PartPage::ALL.len()]>;

impl EntryTables {
    pub const EMPTY: Self = Self {
        upper: PageTable::empty(),
        middle: PageTable::empty(),
        leaves: [PageTable::empty(); LEAF_TABLES],
    };

    /// No link here has U, so nothing below is a program's.
    fn link(table: u64) -> u64 {
        table | PTE_PRESENT | PTE_WRITABLE
    }

    /// The entry of a root that leads to these tables, which are at `tables`.
    pub fn slot(tables: u64) -> u64 {
        Self::link(tables + core::mem::offset_of!(Self, upper) as u64)
    }

    fn leaf_table(tables: u64, table: usize) -> u64 {
        let at = core::mem::offset_of!(Self, leaves) + table * size_of::<PageTable>();
        Self::link(tables + at as u64)
    }

    /// What the leaf for page `page` of the entry part has to be.
    fn leaf(page: usize, behind: Behind<'_>) -> Result<u64, PagingError> {
        let (cpu, page) = (page / PART_PAGES, page % PART_PAGES);
        let Some(kind) = PartPage::ALL.get(page) else {
            return Ok(0);
        };
        let Some(pages) = (cpu < CPUS).then(|| behind(cpu)).flatten() else {
            return Ok(0);
        };
        let (writable, executable) = kind.access();
        make_leaf_4k(pages[page], writable, executable, false)
    }

    /// Fill the tables, which are at `tables` and which no root leads to yet.
    pub fn build(&mut self, tables: u64, behind: Behind<'_>) -> Result<(), PagingError> {
        if tables & !ADDR_MASK_4K != 0 {
            return Err(PagingError::MisalignedAddress);
        }
        self.upper = PageTable::empty();
        self.middle = PageTable::empty();
        self.upper.entries[0] = Self::link(tables + core::mem::offset_of!(Self, middle) as u64);
        for (table, leaves) in self.leaves.iter_mut().enumerate() {
            for (at, leaf) in leaves.entries.iter_mut().enumerate() {
                *leaf = Self::leaf(table * ENTRIES_PER_TABLE + at, behind)?;
            }
            self.middle.entries[table] = Self::leaf_table(tables, table);
        }
        Ok(())
    }

    /// Whether the tables, which are at `tables`, map the entry part and nothing else.
    /// The CPU may have set accessed and dirty bits.
    pub fn maps(&self, tables: u64, behind: Behind<'_>) -> bool {
        let same = |found: u64, want: u64| found & !(PTE_ACCESSED | PTE_DIRTY) == want;
        let middle = Self::link(tables + core::mem::offset_of!(Self, middle) as u64);
        let upper = (self.upper.entries.iter().enumerate())
            .all(|(at, &entry)| same(entry, if at == 0 { middle } else { 0 }));
        let lower = self.middle.entries.iter().enumerate().all(|(at, &entry)| {
            let want = if at < LEAF_TABLES {
                Self::leaf_table(tables, at)
            } else {
                0
            };
            same(entry, want)
        });
        let leaves = self.leaves.iter().flat_map(|table| &table.entries);
        upper
            && lower
            && (leaves.enumerate())
                .all(|(at, &leaf)| Self::leaf(at, behind).is_ok_and(|want| same(leaf, want)))
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn in_first_leaves_addresses_past_entry_region_unchanged() {
        let past_end = BASE + CPUS as u64 * PART_BYTES + 0x1234;
        assert_eq!(processor_at(past_end), None);
        assert_eq!(in_first(past_end), past_end);
        let in_cpu_1 = at(1, PartPage::Text) + 0x40;
        assert_eq!(processor_at(in_cpu_1), Some(1));
        assert_eq!(in_first(in_cpu_1), at(0, PartPage::Text) + 0x40);
    }
}
