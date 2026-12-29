//! The computer's memory, and how its processor reaches it: through page tables, which the kernel
//! writes in the format of the hardware.
use crate::cpu::{Done, Trap};
use fos_frame_aarch64::mmu::{
    ADDR_MASK_4K, DESC_AP_RO_EL1, DESC_AP_USER, DESC_TABLE_OR_PAGE, DESC_UXN, DESC_VALID,
    program_leaf, program_link,
};
use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{
    Access, ENTRIES, Machine, PageNumber, Sealed, Visit, Words, read_bytes, write_bytes,
};
use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

pub const PAGE: u64 = 4096;
/// 128 MiB.
const PAGES: u32 = 1 << 15;
/// The address of the first page.
const BASE: u64 = 0x4000_0000;

pub struct Ram {
    /// The browser has to find room for a page only when the kernel first uses it.
    pages: Vec<OnceCell<Box<Words>>>,
    records: Vec<AtomicU64>,
    free: RefCell<Vec<PageNumber>>,
    visit: Visit,
    sealed: Sealed,
}

impl Ram {
    pub fn new() -> Self {
        Self {
            pages: (0..PAGES).map(|_| OnceCell::new()).collect(),
            records: (0..PAGES).map(|_| AtomicU64::new(0)).collect(),
            free: RefCell::new((0..PAGES).rev().map(PageNumber).collect()),
            visit: Visit::none(),
            sealed: Sealed::new(),
        }
    }

    pub fn total(&self) -> u32 {
        PAGES
    }

    pub fn free(&self) -> u32 {
        self.free.borrow().len() as u32
    }

    fn number(&self, address: u64) -> Option<PageNumber> {
        let offset = address.checked_sub(BASE)?;
        if !offset.is_multiple_of(PAGE) {
            return None;
        }
        let number = u32::try_from(offset / PAGE).ok()?;
        (number < PAGES).then_some(PageNumber(number))
    }

    fn words(&self, page: PageNumber) -> &Words {
        let empty = || Box::new([const { AtomicU64::new(0) }; ENTRIES]);
        self.pages[page.0 as usize].get_or_init(empty)
    }

    /// The entry for an address in the leaf table below this root, if there is one.
    fn walk(&self, root: u64, va: u64) -> Option<u64> {
        const HERE: u64 = DESC_VALID | DESC_TABLE_OR_PAGE;
        // The processor translates 48 bits. The others have to be zero.
        let first = (va >> 48 == 0).then_some(root)?;
        [39, 30, 21, 12].into_iter().try_fold(first, |above, bit| {
            let table = self.words(self.number(above & ADDR_MASK_4K)?);
            let entry = table[(va >> bit) as usize % ENTRIES].load(Relaxed);
            (entry & HERE == HERE).then_some(entry)
        })
    }
}

fn allows(entry: u64, access: Access) -> bool {
    let right = match access {
        Access::Read => true,
        Access::Write => entry & DESC_AP_RO_EL1 == 0,
        Access::Execute => entry & DESC_UXN == 0,
    };
    right && entry & DESC_AP_USER != 0
}

/// The machine under the kernel's address spaces. It has one processor, and while the kernel runs on
/// that, it is in no space and remembers nothing of any table. So nobody has to be told of a change.
pub struct Port(pub Rc<Ram>);

impl Machine for Port {
    fn pages(&self) -> u32 {
        PAGES
    }

    fn record(&self, page: PageNumber) -> &AtomicU64 {
        &self.0.records[page.0 as usize]
    }

    fn take(&self) -> Option<PageNumber> {
        let page = self.0.free.borrow_mut().pop()?;
        for word in self.words(page) {
            word.store(0, Relaxed);
        }
        Some(page)
    }

    fn give(&self, page: PageNumber) {
        self.0.free.borrow_mut().push(page);
    }

    fn address(&self, page: PageNumber) -> u64 {
        BASE + u64::from(page.0) * PAGE
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        self.0.number(address)
    }

    fn words(&self, page: PageNumber) -> &Words {
        self.0.words(page)
    }

    fn publish(&self) {}

    fn leaf(&self, address: u64, perm: Perm) -> u64 {
        program_leaf(address, perm)
    }

    fn table(&self, address: u64) -> u64 {
        program_link(address)
    }

    fn furnish(&self, _top: PageNumber) {}

    fn own_entries(&self) -> usize {
        ENTRIES / 2
    }

    fn sealed(&self) -> &Sealed {
        &self.0.sealed
    }

    /// The kernel has no mapping of its own here that could allow a write.
    fn seal(&self, _page: PageNumber) {}

    fn unseal(&self, _page: PageNumber) {}

    fn drop_kernel_translations(&self, _cpu: usize, _pause: &mut dyn FnMut()) {}

    fn say_inside(&self, _cpu: usize, space: Option<usize>) {
        match space {
            Some(space) => self.0.visit.enter(space),
            None => self.0.visit.leave(),
        }
    }

    fn is_visited(&self, space: usize) -> bool {
        self.0.visit.is_inside(space)
    }

    fn await_exits(&self, _space: usize, _pause: &mut dyn FnMut()) {}

    fn drop_translations(&self, _cpu: usize, _space: usize, _pause: &mut dyn FnMut()) {}
}

/// So many pages the processor remembers for each kind of access.
const KNOWN: usize = 64;

/// The memory as a program sees it that runs behind the tables of its space. The processor remembers
/// what it has found in them until the program stops.
pub struct Memory<'a> {
    ram: &'a Ram,
    root: u64,
    /// The number of a page of the space, and what is in it.
    known: [[Cell<(u64, &'a Words)>; KNOWN]; 3],
}

impl<'a> Memory<'a> {
    /// `None` if there is no table at this address.
    pub fn new(ram: &'a Ram, root: u64) -> Option<Self> {
        let none = (u64::MAX, ram.words(ram.number(root)?));
        let known = [(); 3].map(|()| [(); KNOWN].map(|()| Cell::new(none)));
        Some(Self { ram, root, known })
    }

    #[inline(always)]
    fn page(&self, va: u64, access: Access) -> Result<&'a Words, Trap> {
        let number = va / PAGE;
        let (known, words) = self.known[access as usize][number as usize % KNOWN].get();
        if known == number {
            return Ok(words);
        }
        self.find(va, access)
    }

    #[cold]
    fn find(&self, va: u64, access: Access) -> Result<&'a Words, Trap> {
        let entry = self.ram.walk(self.root, va);
        let page = entry
            .filter(|&entry| allows(entry, access))
            .and_then(|entry| self.ram.number(entry & ADDR_MASK_4K));
        let page = page.ok_or(Trap::Memory {
            at: va,
            access,
            found: entry.is_some(),
        })?;
        let (number, words) = (va / PAGE, self.ram.words(page));
        self.known[access as usize][number as usize % KNOWN].set((number, words));
        Ok(words)
    }

    #[inline(always)]
    pub fn load<const N: usize>(&self, va: u64, access: Access) -> Result<[u8; N], Trap> {
        let at = (va % PAGE) as usize;
        if at + N > PAGE as usize {
            return self.load_across(va, access);
        }
        let page = self.page(va, access)?;
        let mut bytes = [0; N];
        if at % 8 + N <= 8 {
            let word = page[at / 8].load(Relaxed) >> (at % 8 * 8);
            bytes.copy_from_slice(&word.to_le_bytes()[..N]);
        } else {
            read_bytes(page, at, &mut bytes);
        }
        Ok(bytes)
    }

    #[inline(always)]
    pub fn store<const N: usize>(&mut self, va: u64, src: [u8; N]) -> Done {
        let at = (va % PAGE) as usize;
        if at + N > PAGE as usize {
            return self.store_across(va, src);
        }
        let page = self.page(va, Access::Write)?;
        if at % 8 + N <= 8 {
            let (mut new, mut own) = ([0; 8], [0; 8]);
            new[..N].copy_from_slice(&src);
            own[..N].fill(0xFF);
            let [new, own] = [new, own].map(|b| u64::from_le_bytes(b) << (at % 8 * 8));
            let word = &page[at / 8];
            word.store(word.load(Relaxed) & !own | new, Relaxed);
        } else {
            write_bytes(page, at, &src);
        }
        Ok(())
    }

    /// The two pages that hold some bytes, and how many of them are in the first. Neither is touched
    /// unless the program may use both.
    fn both(&self, va: u64, access: Access) -> Result<([&'a Words; 2], usize), Trap> {
        let next = (va | (PAGE - 1)).wrapping_add(1);
        let pages = [self.page(va, access)?, self.page(next, access)?];
        Ok((pages, (PAGE - va % PAGE) as usize))
    }

    #[cold]
    fn load_across<const N: usize>(&self, va: u64, access: Access) -> Result<[u8; N], Trap> {
        let ([first, second], split) = self.both(va, access)?;
        let mut bytes = [0; N];
        let (head, rest) = bytes.split_at_mut(split);
        read_bytes(first, (va % PAGE) as usize, head);
        read_bytes(second, 0, rest);
        Ok(bytes)
    }

    #[cold]
    fn store_across<const N: usize>(&mut self, va: u64, src: [u8; N]) -> Done {
        let ([first, second], split) = self.both(va, Access::Write)?;
        let (head, rest) = src.split_at(split);
        write_bytes(first, (va % PAGE) as usize, head);
        write_bytes(second, 0, rest);
        Ok(())
    }
}
