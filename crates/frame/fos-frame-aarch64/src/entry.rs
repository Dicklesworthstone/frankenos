//! The entry part (`fos-gmu0o.3.3`; `docs/spec/trap-and-user.md`, "The kernel's root and
//! the program's root"): the little that a processor needs of the kernel while a program's
//! root is in `TTBR0_EL1`. `TTBR1_EL1` leads there and never changes. This says where it
//! is, what is in it and which tables map it. Its code is in `hw::entry`. 100% safe Rust.

use crate::discovery::MAX_CPUS;
use crate::mmu::{
    ADDR_MASK_4K, DESC_TABLE_OR_PAGE, DESC_VALID, ENTRIES_PER_TABLE, MmuError, PAGE_SIZE_4K,
    TranslationTable, make_el1_page_4k,
};
use crate::vectors::is_valid_vbar_el1;
use core::mem::offset_of;
use core::sync::atomic::AtomicU64;

/// The processors that can have a page here.
pub const CPUS: usize = MAX_CPUS;
/// The first address that `TTBR1_EL1` translates. Programs and all other code and stacks
/// of the kernel have the lower half, so the sign of a stack pointer says whether it is
/// the entry part's.
pub const BASE: u64 = 0xFFFF_FF80_0000_0000;
/// What `VBAR_EL1` holds. The code begins with the vectors, and the way to a program is
/// right behind them.
pub const VECTORS: u64 = BASE;
pub const LEAVE: u64 = VECTORS + 2048;

/// The pages of the entry part: the code, which begins with the vectors, then
/// [`EntryShared`], and then for each processor an unmapped page and its [`EntryFrames`].
const TEXT_PAGE: usize = 0;
const SHARED_PAGE: usize = 1;
const FIRST_FRAMES: usize = 3;
const PAGES: usize = FIRST_FRAMES + 2 * (CPUS - 1) + 1;

/// The stack on which a processor leaves for a program and gets the program's exceptions,
/// with the processor's words behind it.
#[repr(C, align(4096))]
pub struct EntryFrames {
    stack: [AtomicU64; 508],
    /// What `TTBR0_EL1` holds while this processor runs its next program.
    pub program_root: AtomicU64,
    /// The kernel's stack pointer while a program runs.
    pub kernel_sp: AtomicU64,
    spare: [AtomicU64; 2],
}

/// What the entry code needs to know of the kernel. Written once, before any processor
/// uses it. The last five are addresses of the kernel's own code.
#[repr(C, align(4096))]
pub struct EntryShared {
    /// What `TTBR0_EL1` holds in the kernel.
    pub kernel_root: AtomicU64,
    /// An exception and an interrupt in the kernel.
    pub sync: AtomicU64,
    pub irq: AtomicU64,
    /// The same from a program.
    pub program_sync: AtomicU64,
    pub program_irq: AtomicU64,
    /// Everything that nobody expects.
    pub unhandled: AtomicU64,
}

const _: () = assert!(
    size_of::<EntryFrames>() == PAGE_SIZE_4K as usize
        && EntryFrames::TOP.is_multiple_of(16)
        && size_of::<EntryShared>() == PAGE_SIZE_4K as usize
        && PAGES <= ENTRIES_PER_TABLE
        && BASE == !0 << 39
        && is_valid_vbar_el1(VECTORS)
);

impl EntryFrames {
    pub const fn empty() -> Self {
        Self {
            stack: [const { AtomicU64::new(0) }; 508],
            program_root: AtomicU64::new(0),
            kernel_sp: AtomicU64::new(0),
            spare: [const { AtomicU64::new(0) }; 2],
        }
    }
    /// The page offset of the words, which is where the stack ends.
    pub const TOP: u64 = offset_of!(Self, program_root) as u64;

    /// The end of the stack of processor `cpu` in the entry part.
    pub const fn top(cpu: usize) -> u64 {
        BASE + (FIRST_FRAMES + 2 * cpu) as u64 * PAGE_SIZE_4K + Self::TOP
    }
}

impl EntryShared {
    pub const fn empty() -> Self {
        Self {
            kernel_root: AtomicU64::new(0),
            sync: AtomicU64::new(0),
            irq: AtomicU64::new(0),
            program_sync: AtomicU64::new(0),
            program_irq: AtomicU64::new(0),
            unhandled: AtomicU64::new(0),
        }
    }
}

/// The pages behind the entry part.
pub struct Behind<'a> {
    pub text: u64,
    pub shared: u64,
    /// The [`EntryFrames`] of a processor, or none if it has no page here.
    pub frames: &'a dyn Fn(usize) -> Option<u64>,
}

impl Behind<'_> {
    /// What the leaf for page `page` of the entry part has to be. These are the only
    /// global leaves, because they hold for every root.
    fn leaf(&self, page: usize) -> Result<u64, MmuError> {
        let (behind, writable, executable) = match page {
            TEXT_PAGE => (Some(self.text), false, true),
            SHARED_PAGE => (Some(self.shared), false, false),
            FIRST_FRAMES..PAGES if (page - FIRST_FRAMES).is_multiple_of(2) => {
                ((self.frames)((page - FIRST_FRAMES) / 2), true, false)
            }
            _ => (None, false, false),
        };
        behind.map_or(Ok(0), |behind| {
            make_el1_page_4k(behind, writable, executable, false, false)
        })
    }
}

/// The tables that `TTBR1_EL1` leads to.
#[repr(C, align(4096))]
pub struct EntryTables {
    pub upper: TranslationTable,
    pub middle: TranslationTable,
    pub leaves: TranslationTable,
}

impl EntryTables {
    pub const EMPTY: Self = Self {
        upper: TranslationTable::empty(),
        middle: TranslationTable::empty(),
        leaves: TranslationTable::empty(),
    };

    /// The value of `TTBR1_EL1` for tables at `tables`.
    pub const fn root(tables: u64) -> u64 {
        tables + offset_of!(Self, upper) as u64
    }

    /// The only entry of the first table, and the only one of the second.
    const fn links(tables: u64) -> [u64; 2] {
        let link = DESC_VALID | DESC_TABLE_OR_PAGE;
        [
            (tables + offset_of!(Self, middle) as u64) | link,
            (tables + offset_of!(Self, leaves) as u64) | link,
        ]
    }

    /// Fill the tables, which are at `tables` and which no processor uses yet.
    pub fn build(&mut self, tables: u64, behind: &Behind<'_>) -> Result<(), MmuError> {
        if tables & !ADDR_MASK_4K != 0 {
            return Err(MmuError::MisalignedAddress);
        }
        self.upper = TranslationTable::empty();
        self.middle = TranslationTable::empty();
        for (page, leaf) in self.leaves.entries.iter_mut().enumerate() {
            *leaf = behind.leaf(page)?;
        }
        [self.upper.entries[0], self.middle.entries[0]] = Self::links(tables);
        Ok(())
    }

    /// Whether the tables, which are at `tables`, map the entry part and nothing else.
    /// The CPU changes nothing in them: `TCR_EL1` leaves accessed and dirty bits to
    /// the kernel.
    pub fn maps(&self, tables: u64, behind: &Behind<'_>) -> bool {
        let [upper, middle] = Self::links(tables);
        let only = |table: &TranslationTable, first| {
            table.entries[0] == first && table.entries[1..].iter().all(|&entry| entry == 0)
        };
        only(&self.upper, upper)
            && only(&self.middle, middle)
            && (self.leaves.entries.iter().enumerate())
                .all(|(page, &leaf)| behind.leaf(page) == Ok(leaf))
    }
}
