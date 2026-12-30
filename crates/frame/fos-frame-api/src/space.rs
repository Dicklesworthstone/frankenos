//! Address spaces over real pages (`fos-gmu0o.3.3`, `docs/spec/page-tables-and-seam.md`, item 6).
//!
//! Nucleus decides what is mapped. [`Spaces`] writes the page tables and takes care that no page goes
//! back to the pool while a processor can still reach it, even if that decision is wrong. The lab and
//! both architectures run this code, each over its own [`Machine`].

use core::sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed, Ordering::SeqCst};

use crate::mmu::Perm;

pub const ENTRIES: usize = 512;
/// The level of a top table. Leaf tables have level 1.
pub const TOP: u8 = 4;

/// The address in an entry, on both architectures.
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
/// The processor ignores an entry without it.
const VALID: u64 = 1;
/// What a cleared entry has besides the address: a stamp in bits 1 to 11 and 52 to 62.
const STAMP_BITS: u32 = 22;
const STAMP: u64 = (1 << STAMP_BITS) - 1;

/// The record of a page: its kind, a stamp, the number of holders and the number of entries. A page
/// without a kind is in the pool.
const KIND: u64 = 7 << 61;
const MEMORY: u64 = 1 << 61;
const TABLE: u64 = 2 << 61;
/// It was sealed, and the kernel may write to it again. That is not known everywhere until a flush has
/// ended that began later. The number of the next page of this kind plus one stands in the lower half.
const GOING: u64 = 3 << 61;
/// Nobody writes to it any more. It is code when a flush has covered the stamp.
const SEALING: u64 = 4 << 61;
/// That flush has come. This has the bits of [`SEALING`] and one more.
const SEALED: u64 = 5 << 61;
/// Code of the image. It is no page of the pool, and nobody ever writes it.
const CODE: u64 = 6 << 61;
const STAMP_AT: u32 = 39;
const HOLDER: u64 = 1 << 20;
const MOST_HOLDERS: u64 = (1 << 19) - 1;
const ENTRY: u64 = 1;
const MOST_ENTRIES: u64 = (1 << 20) - 1;

/// No top table. The place is free.
const NO_TOP: u32 = 0;
const CLOSING: u32 = u32::MAX;

/// A page of the pool. Only a [`Machine`] can turn it into memory.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PageNumber(pub u32);

/// A page of memory. Programs and processors can change it at any time.
pub type Words = [AtomicU64; ENTRIES];

/// How a program uses an address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
    Execute,
}

/// Why a program is back in the kernel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// It called the kernel.
    Call,
    /// It cannot use this address, or not yet. The processor has dropped what it had itself of the
    /// address, so the program can go on with the same instruction when it may.
    Fault { address: u64, access: Access },
    /// Its turn is over, at any of its instructions.
    Turn,
    /// It did what no program may do, or could not go on. The number is the architecture's.
    Refused(u64),
}

/// Where the parts of the program begin that both architectures have in their page of code. Each
/// takes an address, a value and a count, and ends with a call that has its result: `STORE` writes
/// the value, and `LOAD` answers what is there. `COUNT` reads the value and writes one more, as often
/// as the count says. It answers what it wrote last, or what it read instead of that.
pub const STORE: u64 = 0;
pub const LOAD: u64 = 64;
pub const COUNT: u64 = 128;

/// What an architecture or the lab provides. Whoever makes one gives it to [`Spaces`] and to nobody
/// else, because its calls trust the numbers. So [`Spaces`] shows it to nobody either.
pub trait Machine {
    /// How many pages the pool has. Their numbers begin with 0.
    fn pages(&self) -> u32;
    /// The record of a page. All are 0 at first.
    fn record(&self, page: PageNumber) -> &AtomicU64;
    /// A page of zeros.
    fn take(&self) -> Option<PageNumber>;
    /// Nobody reaches the page any more.
    fn give(&self, page: PageNumber);
    fn address(&self, page: PageNumber) -> u64;
    /// The other way round.
    fn page_at(&self, address: u64) -> Option<PageNumber>;
    /// How many pages of code there are. They have been written before anybody has the machine, and all
    /// processors see that. Their numbers follow those of the pool, and they have records too.
    fn code(&self) -> u32 {
        0
    }
    fn words(&self, page: PageNumber) -> &Words;
    /// Every walk that begins after this sees what has been written to a table before.
    fn publish(&self);
    fn load(&self, table: PageNumber, index: usize) -> u64 {
        self.words(table)[index].load(SeqCst)
    }
    /// The answer is what was there. All processors see the entry when this returns.
    fn swap(&self, table: PageNumber, index: usize, entry: u64) -> u64 {
        let old = self.words(table)[index].swap(entry, SeqCst);
        self.publish();
        old
    }
    /// Write an entry where there is none, in one step. The answer is whether that was so.
    fn fill(&self, table: PageNumber, index: usize, entry: u64) -> bool {
        let word = &self.words(table)[index];
        let empty = word.compare_exchange(0, entry, SeqCst, SeqCst).is_ok();
        self.publish();
        empty
    }
    /// An entry of a leaf table for a program.
    fn leaf(&self, address: u64, perm: Perm) -> u64;
    /// An entry that leads to a lower table.
    fn table(&self, address: u64) -> u64;
    /// Give a new top table what the kernel needs in it.
    fn furnish(&self, top: PageNumber);
    /// How many entries of a top table, from the first on, belong to the program.
    fn own_entries(&self) -> usize;
    fn read(&self, page: PageNumber, at: usize, into: &mut [u8]) {
        read_bytes(self.words(page), at, into);
    }
    fn write(&self, page: PageNumber, at: usize, from: &[u8]) {
        write_bytes(self.words(page), at, from);
    }
    fn copy(&self, from: PageNumber, to: PageNumber) {
        for (from, to) in self.words(from).iter().zip(self.words(to)) {
            to.store(from.load(Relaxed), Relaxed);
        }
    }
    /// The one value for all pages that have a record here.
    fn sealed(&self) -> &Sealed;
    /// The kernel's own mapping of the page allows no writes any more. A processor may have the old one
    /// until the next [`Machine::drop_kernel_translations`]. What has been written is where instruction
    /// fetches get it from.
    fn seal(&self, page: PageNumber);
    /// The kernel's own mapping allows writes again. A processor may have the old one here too.
    fn unseal(&self, page: PageNumber);
    /// Return when no processor has a translation of the kernel's own mapping from before this call, and
    /// none has instructions from before of a page that is sealed now. `pause` is called while it waits.
    fn drop_kernel_translations(&self, cpu: usize, pause: &mut dyn FnMut());
    /// Processor `cpu` is inside this space from now on, or has left the last one. Every processor sees
    /// that when this returns ([`Visit`]).
    fn say_inside(&self, cpu: usize, space: Option<usize>);
    /// Whether a processor is inside this space.
    fn is_visited(&self, space: usize) -> bool;
    /// Return when each processor that is inside the space now has left once. `pause` is called while
    /// it waits.
    fn await_exits(&self, space: usize, pause: &mut dyn FnMut());
    /// Return when no processor has a translation or a remembered table of the space from before this
    /// call. `pause` is called while it waits.
    fn drop_translations(&self, cpu: usize, space: usize, pause: &mut dyn FnMut());
}

/// One holder of a page of memory.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the page never comes back"]
pub struct Page(PageNumber);

/// A page table, and whoever has the value is the only one who changes it.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the page never comes back"]
pub struct Table {
    page: PageNumber,
    link: Link,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Link {
    /// Nothing has ever led to it.
    New,
    In {
        space: u32,
        level: u8,
    },
    /// Taken out while `begun` had this value.
    Out {
        space: u32,
        level: u8,
        stamp: u64,
    },
}

/// What stands above a table: the top table of a space or another table.
pub enum Over<'a> {
    Top(usize),
    Table(&'a mut Table),
}

/// Counts the flushes of one root.
#[derive(Debug)]
struct Flushes {
    begun: AtomicU64,
    /// Every flush that had read a smaller value from `begun` covers what was cleared before it.
    done: AtomicU64,
}

impl Flushes {
    const fn new() -> Self {
        Self {
            begun: AtomicU64::new(0),
            done: AtomicU64::new(0),
        }
    }

    /// To be read after the store that a flush has to cover.
    fn stamp(&self) -> u64 {
        self.begun.load(SeqCst)
    }

    fn run(&self, flush: impl FnOnce()) {
        let begun = self.begun.fetch_add(1, SeqCst);
        flush();
        self.done.fetch_max(begun + 1, SeqCst);
    }

    /// Whether a flush has covered a stamp of which only the lowest bits are left. One that no flush has
    /// covered lies between the two counts. One that is ages old can look the same, until the next flush.
    fn have_covered(&self, stamp: u64) -> bool {
        let done = self.done.load(SeqCst);
        let open = self.begun.load(SeqCst) - done;
        stamp.wrapping_sub(done) & STAMP > open
    }
}

/// What [`Spaces`] has to know of all sealed pages together.
#[derive(Debug)]
pub struct Sealed {
    /// The flushes of the kernel's own mapping of the pages.
    flushes: Flushes,
    /// The number of the first page that is [`GOING`] plus one.
    going: AtomicU32,
}

impl Sealed {
    #[expect(clippy::new_without_default, reason = "there is one, in a static")]
    pub const fn new() -> Self {
        Self {
            flushes: Flushes::new(),
            going: AtomicU32::new(0),
        }
    }
}

/// A place for one address space.
#[derive(Debug)]
pub struct Space {
    /// The number of its top table plus one.
    top: AtomicU32,
    /// How many calls are just changing the top table.
    users: AtomicU32,
    flushes: Flushes,
}

impl Space {
    pub const fn empty() -> Self {
        Self {
            top: AtomicU32::new(NO_TOP),
            users: AtomicU32::new(0),
            flushes: Flushes::new(),
        }
    }
}

/// Which space a processor is inside, in the lower half, and above it how often it has left one. Only
/// the processor itself writes this.
#[derive(Debug)]
pub struct Visit(AtomicU64);

impl Visit {
    const LEFT: u64 = 1 << 32;

    pub const fn none() -> Self {
        Self(AtomicU64::new(0))
    }

    fn left(&self) -> u64 {
        self.0.load(SeqCst) & !(Self::LEFT - 1)
    }

    /// The processor will ask for the root of this space next.
    pub fn enter(&self, place: usize) {
        self.0.store(self.left() | (place as u64 + 1), SeqCst);
    }

    /// It has the kernel's root again.
    pub fn leave(&self) {
        self.0.store(self.left().wrapping_add(Self::LEFT), SeqCst);
    }

    pub fn is_inside(&self, place: usize) -> bool {
        self.0.load(SeqCst) & (Self::LEFT - 1) == place as u64 + 1
    }

    /// Whether one of these processors is inside.
    pub fn any(visits: &[Self], place: usize) -> bool {
        visits.iter().any(|visit| visit.is_inside(place))
    }

    /// Return when each processor that is inside now has left once. `call` interrupts one, which ends
    /// its stay. Where a processor that leaves keeps nothing of a space, this is all that
    /// [`Machine::drop_translations`] has to do: whoever comes in later walks the tables after the
    /// stores that the flush has to cover.
    pub fn end_all(visits: &[Self], place: usize, call: impl Fn(usize), pause: &mut dyn FnMut()) {
        for (cpu, visit) in visits.iter().enumerate() {
            let now = visit.0.load(SeqCst);
            if now & (Self::LEFT - 1) == place as u64 + 1 {
                call(cpu);
                while visit.0.load(SeqCst) == now {
                    pause();
                }
            }
        }
    }
}

/// Flushes of the kernel's own translations where each processor has to do its part itself
/// ([`Machine::drop_kernel_translations`]). `done` has a word for each processor.
#[derive(Debug)]
pub struct Drops<A> {
    /// How many flushes have begun.
    begun: AtomicU64,
    /// Which of them the processor has done its part for: so many, from the first on.
    done: A,
}

impl<A: AsRef<[AtomicU64]>> Drops<A> {
    /// All words of `done` are 0.
    pub const fn new(done: A) -> Self {
        Self {
            begun: AtomicU64::new(0),
            done,
        }
    }

    /// The part of processor `cpu` in every flush that has begun. It runs there, with interrupts masked.
    /// `drop` has the processor forget the kernel's own translations. A processor does this when it is
    /// called, and once when it has begun to take part.
    pub fn answer(&self, cpu: usize, drop: impl FnOnce()) {
        // One that begins later wants more than this processor is just forgetting. So the number is
        // read first.
        let begun = self.begun.load(SeqCst);
        let done = &self.done.as_ref()[cpu];
        if done.load(Relaxed) != begun {
            drop();
            done.store(begun, SeqCst);
        }
    }

    /// Return when each processor that takes part has forgotten what it had before this call. `call`
    /// interrupts one, and `own` is [`Self::answer`] on whichever processor this runs just then. It
    /// comes again and again, so two that wait for each other with interrupts masked both go on.
    ///
    /// A processor that begins to take part while this runs is called, or it finds the new number when
    /// it answers for the first time.
    pub fn run(
        &self,
        takes_part: impl Fn(usize) -> bool,
        call: impl Fn(usize),
        own: impl Fn(),
        pause: &mut dyn FnMut(),
    ) {
        let number = self.begun.fetch_add(1, SeqCst) + 1;
        own();
        let done = self.done.as_ref();
        let is_open = |cpu: &usize| takes_part(*cpu) && done[*cpu].load(SeqCst) < number;
        (0..done.len()).filter(is_open).for_each(call);
        while (0..done.len()).any(|cpu| is_open(&cpu)) {
            own();
            pause();
        }
    }
}

/// What [`Spaces::census`] finds in the records.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SpaceCensus {
    pub tables: u32,
    pub memory: u32,
    /// Pages that only a cleared entry keeps from the pool.
    pub without_holder: u32,
    /// How many of the pages of memory are sealed.
    pub sealed: u32,
    /// Pages that were sealed and that only a flush keeps from the pool ([`Spaces::reclaim`]).
    pub going: u32,
    pub holders: u64,
    pub entries: u64,
    /// Tables that came back too early, and calls that no correct caller makes.
    pub refused: u32,
}

/// An entry as [`Spaces`] reads it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Empty,
    Valid(PageNumber),
    Cleared(PageNumber, u64),
    /// It names nothing of the pool.
    Strange,
}

pub struct Spaces<M, S> {
    machine: M,
    spaces: S,
    refused: AtomicU32,
}

impl<M: Machine, S: AsRef<[Space]>> Spaces<M, S> {
    pub const fn new(machine: M, spaces: S) -> Self {
        Self {
            machine,
            spaces,
            refused: AtomicU32::new(0),
        }
    }

    fn space(&self, place: usize) -> Option<&Space> {
        self.spaces.as_ref().get(place)
    }

    /// No correct caller gets here. What it asked for has not been done.
    fn refuse(&self) {
        self.refused.fetch_add(1, SeqCst);
    }

    /// Change a count in the record of a page of memory. A count that has once been at its most stays
    /// there, and the page never comes back.
    fn count(&self, page: PageNumber, unit: u64, more: bool) -> u64 {
        let most = if unit == HOLDER {
            MOST_HOLDERS
        } else {
            MOST_ENTRIES
        };
        let next = |record: u64| {
            let count = (record / unit) & most;
            Some(match (more, count == most) {
                (_, true) => record,
                (true, false) => record + unit,
                (false, false) => record - unit,
            })
        };
        let record = self.machine.record(page);
        match record.try_update(SeqCst, SeqCst, next) {
            Ok(before) | Err(before) => next(before).unwrap_or(before),
        }
    }

    /// One claim less. The last one, whichever it was, gives the page back.
    fn release(&self, page: PageNumber, unit: u64) -> u64 {
        let left = self.count(page, unit, false);
        if holders(left) == 0 && entries(left) == 0 {
            match left & KIND {
                MEMORY => self.free(page),
                SEALING | SEALED => {
                    self.machine.unseal(page);
                    self.let_go(page);
                }
                _ => {}
            }
        }
        left
    }

    /// Keep a page that was sealed for the next flush that begins.
    fn let_go(&self, page: PageNumber) {
        let (record, going) = (self.machine.record(page), &self.machine.sealed().going);
        let mut next = going.load(SeqCst);
        loop {
            record.store(GOING | u64::from(next), SeqCst);
            match going.compare_exchange(next, page.0 + 1, SeqCst, SeqCst) {
                Ok(_) => return,
                Err(other) => next = other,
            }
        }
    }

    fn free(&self, page: PageNumber) {
        self.machine.record(page).store(0, SeqCst);
        self.machine.give(page);
    }

    fn take(&self, record: u64) -> Option<PageNumber> {
        let page = self.machine.take()?;
        self.machine.record(page).store(record, SeqCst);
        Some(page)
    }

    /// A page of zeros with one holder.
    pub fn take_page(&self) -> Option<Page> {
        self.take(MEMORY + HOLDER).map(Page)
    }

    /// One holder more.
    pub fn share(&self, page: &Page) -> Page {
        self.count(page.0, HOLDER, true);
        Page(page.0)
    }

    /// One holder of a page of code. Programs can read and run it.
    pub fn code(&self, which: u32) -> Option<Page> {
        let known = which < self.machine.code();
        known.then(|| {
            let page = PageNumber(self.machine.pages() + which);
            self.machine.record(page).fetch_or(CODE, SeqCst);
            self.count(page, HOLDER, true);
            Page(page)
        })
    }

    /// Whether somebody else has the page too. Code always counts as shared, so whoever wants to write to
    /// it gets a copy.
    pub fn is_shared(&self, page: &Page) -> bool {
        let record = self.machine.record(page.0).load(SeqCst);
        holders(record) > 1 || record & KIND != MEMORY
    }

    /// Whether an entry names the page. One that has been cleared does so until it is settled, or until
    /// its table goes back.
    pub fn is_named(&self, page: &Page) -> bool {
        entries(self.machine.record(page.0).load(SeqCst)) != 0
    }

    /// Let a page of memory become code for good. Nobody else has it, and no entry names it. Programs can
    /// run it after the next [`Spaces::flush_sealed`].
    pub fn seal(&self, page: &mut Page) {
        let record = self.machine.record(page.0);
        // Nobody else can use the page or its record as long as the caller has the only holder like this.
        let alone = record.compare_exchange(MEMORY + HOLDER, SEALING + HOLDER, SeqCst, SeqCst);
        if alone.is_err() {
            return self.refuse();
        }
        self.machine.seal(page.0);
        let stamp = self.machine.sealed().flushes.stamp() & STAMP;
        record.fetch_or(stamp << STAMP_AT, SeqCst);
    }

    /// Return when nobody can write any more to what was sealed before the call, and every processor gets
    /// the instructions that are there. The caller has no lock and can be interrupted.
    pub fn flush_sealed(&self, cpu: usize, pause: &mut dyn FnMut()) {
        let sealed = self.machine.sealed();
        // The flush begins after all of these have come, so it covers each of them. Whoever brings another
        // one meanwhile finds that in the list.
        let mut next = sealed.going.swap(0, SeqCst);
        sealed
            .flushes
            .run(|| self.machine.drop_kernel_translations(cpu, pause));
        while let Some(page) = next.checked_sub(1).map(PageNumber) {
            next = self.machine.record(page).load(SeqCst) as u32;
            self.free(page);
        }
    }

    /// Give the pool what was code and only waits for a flush. A page that the caller has brought and that
    /// is not in the list any more is in the hands of another processor, whose flush gives it to the pool.
    /// The caller has no lock and can be interrupted.
    pub fn reclaim(&self, cpu: usize, pause: &mut dyn FnMut()) {
        if self.machine.sealed().going.load(SeqCst) != 0 {
            self.flush_sealed(cpu, pause);
        }
    }

    /// Whether programs can run the page. Whoever seals one asks this after the flush, and then the
    /// answer stays yes. Much later the stamp could look like a new one.
    pub fn is_code(&self, page: &Page) -> bool {
        let record = self.machine.record(page.0);
        let now = record.load(SeqCst);
        let runs = self.runs(now);
        if runs && now & KIND == SEALING {
            record.fetch_or(SEALED, SeqCst);
        }
        runs
    }

    /// Whether programs can run a page with this record.
    fn runs(&self, record: u64) -> bool {
        let flushes = &self.machine.sealed().flushes;
        match record & KIND {
            CODE | SEALED => true,
            SEALING => flushes.have_covered(record >> STAMP_AT & STAMP),
            _ => false,
        }
    }

    /// One holder less. The answer is whether it was the last one of a page of memory. Entries can keep
    /// the page from the pool a little longer.
    pub fn give_page(&self, page: Page) -> bool {
        let left = self.release(page.0, HOLDER);
        holders(left) == 0 && left & KIND != CODE
    }

    /// Give a page that nobody else has the contents of another.
    pub fn copy(&self, from: &Page, to: &mut Page) {
        if from.0 == to.0 || self.is_shared(to) {
            return self.refuse();
        }
        self.machine.copy(from.0, to.0);
    }

    /// Read bytes of a page, which a program can change meanwhile. `false` if the page does not have
    /// them all.
    pub fn read(&self, page: &Page, at: usize, into: &mut [u8]) -> bool {
        let fits = fits(at, into.len());
        if fits {
            self.machine.read(page.0, at, into);
        } else {
            self.refuse();
        }
        fits
    }

    /// Write bytes of a page that has no other holder. `false` if it has one, or does not have room for
    /// them all.
    pub fn write(&self, page: &Page, at: usize, from: &[u8]) -> bool {
        let may = fits(at, from.len()) && !self.is_shared(page);
        if may {
            self.machine.write(page.0, at, from);
        } else {
            self.refuse();
        }
        may
    }

    pub fn take_table(&self) -> Option<Table> {
        let link = Link::New;
        self.take(TABLE).map(|page| Table { page, link })
    }

    /// Give back a table that nothing leads to, after the flush for that. The table must be empty. Its
    /// cleared entries are settled here.
    pub fn give_table(&self, table: Table) {
        let settled = match table.link {
            Link::New => true,
            Link::In { .. } => false,
            Link::Out { space, stamp, .. } => {
                let space = self.space(space as usize);
                space.is_some_and(|space| stamp < space.flushes.done.load(SeqCst))
            }
        };
        // Nobody has cleared an entry since the table was taken out, so the flush covers them all.
        let empty = |index| match self.entry(table.page, index) {
            Entry::Empty => true,
            Entry::Cleared(page, _) => self.empty(table.page, index, page),
            Entry::Valid(_) | Entry::Strange => false,
        };
        let full = (0..ENTRIES).filter(|&index| settled && !empty(index));
        if settled && full.count() == 0 {
            self.free(table.page);
        } else {
            self.refuse();
        }
    }

    /// Provide a top table for the space in this place. `false` if the pool is empty.
    pub fn open(&self, place: usize) -> bool {
        let Some(space) = self.space(place) else {
            self.refuse();
            return false;
        };
        let Some(top) = self.take(TABLE) else {
            return false;
        };
        self.machine.furnish(top);
        let free = space
            .top
            .compare_exchange(NO_TOP, top.0 + 1, SeqCst, SeqCst);
        if free.is_err() {
            self.free(top);
            self.refuse();
        }
        free.is_ok()
    }

    /// Take the top table away. Nothing hangs from it. Nobody gets the root any more, and this waits for
    /// the processors that have it. A program there finds no entry and stops.
    pub fn close(&self, cpu: usize, place: usize, pause: &mut dyn FnMut()) {
        let Some(space) = self.space(place) else {
            return self.refuse();
        };
        let open = |top| (top != NO_TOP && top != CLOSING).then_some(CLOSING);
        let Ok(top) = space.top.try_update(SeqCst, SeqCst, open) else {
            return self.refuse();
        };
        let top = PageNumber(top - 1);
        // A call that changes the table counts itself before it asks for that, so one of the two sees the
        // other. The entries come last, because a call that had the table can still write one until it no
        // longer counts.
        let used = space.users.load(SeqCst) != 0;
        let mut own = 0..self.machine.own_entries();
        if used || own.any(|index| self.machine.load(top, index) != 0) {
            space.top.store(top.0 + 1, SeqCst);
            return self.refuse();
        }
        self.flush(cpu, place, pause);
        // A processor says that it is inside before it asks for the root, so whoever has it is seen here.
        // There has been no entry since before the flush, so it has learned none that could stay.
        self.machine.await_exits(place, pause);
        self.free(top);
        space.top.store(NO_TOP, SeqCst);
    }

    /// Let a processor use the root of this space. `is_open` is asked when others can see that it is
    /// inside: whether this is still the space that the caller means. Whoever closes a space makes that
    /// answer no first. `run` gets the root, loads it, and has loaded the kernel's again when it returns.
    /// Interrupts are masked in between, except where the program runs.
    pub fn stay<R>(
        &self,
        cpu: usize,
        place: usize,
        is_open: impl FnOnce() -> bool,
        run: impl FnOnce(u64) -> R,
    ) -> Option<R> {
        self.machine.say_inside(cpu, Some(place));
        let root = is_open().then(|| self.root(place)).flatten();
        let done = root.map(run);
        self.machine.say_inside(cpu, None);
        done
    }

    /// Whether a processor is inside this space. If the answer of `is_open` is no by then and nobody is
    /// inside, no program runs there from now on. A processor can still come in, but only to be told that
    /// it has to leave.
    pub fn is_visited(&self, place: usize) -> bool {
        self.machine.is_visited(place)
    }

    /// The root for a processor that has said it is inside.
    pub fn root(&self, place: usize) -> Option<u64> {
        let top = self.space(place)?.top.load(SeqCst);
        let open = top != NO_TOP && top != CLOSING;
        open.then(|| self.machine.address(PageNumber(top - 1)))
    }

    /// The page, the level and the space of what stands above, if it has this entry.
    fn above(&self, over: &Over<'_>, index: usize) -> Option<(PageNumber, u8, u32)> {
        let (found, limit) = match over {
            Over::Top(place) => {
                let top = self.space(*place)?.top.load(SeqCst);
                let open = top != NO_TOP && top != CLOSING;
                (
                    open.then(|| (PageNumber(top - 1), TOP, *place as u32)),
                    self.machine.own_entries().min(ENTRIES),
                )
            }
            Over::Table(table) => (
                match table.link {
                    Link::In { space, level } => Some((table.page, level, space)),
                    Link::New | Link::Out { .. } => None,
                },
                ENTRIES,
            ),
        };
        found.filter(|&(_, level, _)| index < limit && level > 1)
    }

    /// Change an entry above a table. A top table cannot go meanwhile. The answer is whether that was
    /// right.
    fn change(
        &self,
        over: &Over<'_>,
        index: usize,
        with: impl FnOnce((PageNumber, u8, u32)) -> bool,
    ) {
        let space = match over {
            Over::Top(place) => self.space(*place),
            Over::Table(_) => None,
        };
        let user = |change: fn(&AtomicU32) -> u32| space.map(|space| change(&space.users));
        user(|users| users.fetch_add(1, SeqCst));
        if !self.above(over, index).is_some_and(with) {
            self.refuse();
        }
        user(|users| users.fetch_sub(1, SeqCst));
    }

    /// Let the walk through an empty entry reach a new table.
    pub fn link(&self, over: Over<'_>, index: usize, below: &mut Table) {
        self.change(&over, index, |(page, level, space)| {
            let entry = self.machine.table(self.machine.address(below.page));
            let right = below.link == Link::New && self.machine.fill(page, index, entry);
            if right {
                let level = level - 1;
                below.link = Link::In { space, level };
            }
            right
        });
    }

    /// Let the walk through the entry for this table reach nothing. The table comes back after a flush.
    pub fn unlink(&self, over: Over<'_>, index: usize, below: &mut Table) {
        self.change(&over, index, |(page, ..)| {
            let entry = self.machine.table(self.machine.address(below.page));
            let Link::In { space, level } = below.link else {
                return false;
            };
            let same = |entry: u64| entry & (ADDRESS | VALID);
            let right = same(self.machine.load(page, index)) == same(entry);
            if right {
                self.machine.swap(page, index, 0);
                let stamp = self.begun(space);
                below.link = Link::Out {
                    space,
                    level,
                    stamp,
                };
            }
            right
        });
    }

    /// To be read after the store that a flush has to cover.
    fn begun(&self, space: u32) -> u64 {
        let space = self.space(space as usize);
        space.map_or(u64::MAX, |space| space.flushes.stamp())
    }

    /// The space of a leaf table that is in the tree.
    fn leaf(&self, table: &Table, index: usize) -> Option<u32> {
        match table.link {
            Link::In { space, level: 1 } if index < ENTRIES => Some(space),
            _ => None,
        }
    }

    fn entry(&self, table: PageNumber, index: usize) -> Entry {
        match self.machine.load(table, index) {
            0 => Entry::Empty,
            entry if entry & VALID != 0 => {
                let page = self.machine.page_at(entry & ADDRESS);
                page.map_or(Entry::Strange, Entry::Valid)
            }
            entry => {
                let page = self.machine.page_at(!entry & ADDRESS);
                let stamp = entry >> 1 & 0x7FF | (entry >> 52 & 0x7FF) << 11;
                page.map_or(Entry::Strange, |page| Entry::Cleared(page, stamp))
            }
        }
    }

    /// Let an entry translate to `page`. If another page is there, or a cleared entry whose flush is not
    /// over, nothing changes. The program's access then faults again. No page can both be written and run,
    /// through whatever entries: only code runs, and nobody writes that.
    pub fn install(&self, leaf: &mut Table, index: usize, page: &Page, perm: Perm) {
        let record = self.machine.record(page.0).load(SeqCst);
        let right = match perm {
            Perm::None => false,
            Perm::Read => true,
            Perm::ReadWrite => record & KIND == MEMORY,
            Perm::ReadExec => self.runs(record),
        };
        if !right || self.leaf(leaf, index).is_none() {
            return self.refuse();
        }
        let new = match self.entry(leaf.page, index) {
            Entry::Empty => true,
            Entry::Valid(old) | Entry::Cleared(old, _) if old == page.0 => false,
            Entry::Cleared(..) if self.settle(leaf, index) => true,
            Entry::Cleared(..) | Entry::Valid(_) | Entry::Strange => return self.refuse(),
        };
        // The caller has the table for itself and holds the page, so nobody sees one without the other.
        if new {
            self.count(page.0, ENTRY, true);
        }
        let entry = self.machine.leaf(self.machine.address(page.0), perm);
        self.machine.swap(leaf.page, index, entry);
    }

    /// Let an entry translate to nothing. It names its page until it is settled. One that has been
    /// cleared before keeps its stamp, because the flush for that can settle it.
    pub fn clear(&self, leaf: &mut Table, index: usize) {
        let Some(space) = self.leaf(leaf, index) else {
            return self.refuse();
        };
        let page = match self.entry(leaf.page, index) {
            Entry::Empty => return,
            Entry::Cleared(..) => {
                self.settle(leaf, index);
                return;
            }
            Entry::Valid(page) => page,
            Entry::Strange => return self.refuse(),
        };
        let gone = !self.machine.address(page) & ADDRESS;
        self.machine.swap(leaf.page, index, gone);
        let stamp = self.begun(space) & STAMP;
        let stamp = (stamp & 0x7FF) << 1 | (stamp >> 11) << 52;
        self.machine.swap(leaf.page, index, gone | stamp);
    }

    /// Empty a cleared entry if a flush has covered it. The answer is whether it is empty now.
    pub fn settle(&self, leaf: &mut Table, index: usize) -> bool {
        let Some(space) = self.leaf(leaf, index) else {
            self.refuse();
            return false;
        };
        let (page, stamp) = match self.entry(leaf.page, index) {
            Entry::Empty => return true,
            Entry::Cleared(page, stamp) => (page, stamp),
            Entry::Valid(_) | Entry::Strange => return false,
        };
        let Some(space) = self.space(space as usize) else {
            return false;
        };
        space.flushes.have_covered(stamp) && self.empty(leaf.page, index, page)
    }

    fn empty(&self, leaf: PageNumber, index: usize, page: PageNumber) -> bool {
        self.machine.swap(leaf, index, 0);
        self.release(page, ENTRY);
        true
    }

    /// Return when no processor uses what was cleared or taken out in this space before the call. The
    /// caller has no lock and can be interrupted.
    pub fn flush(&self, cpu: usize, place: usize, pause: &mut dyn FnMut()) {
        let Some(space) = self.space(place) else {
            return self.refuse();
        };
        space
            .flushes
            .run(|| self.machine.drop_translations(cpu, place, pause));
    }

    /// Only while nobody changes anything.
    pub fn census(&self) -> SpaceCensus {
        let mut census = SpaceCensus {
            refused: self.refused.load(SeqCst),
            ..SpaceCensus::default()
        };
        for page in 0..self.machine.pages() + self.machine.code() {
            let record = self.machine.record(PageNumber(page)).load(SeqCst);
            let kind = record & KIND;
            match kind {
                TABLE => census.tables += 1,
                GOING => census.going += 1,
                MEMORY | SEALING | SEALED | CODE => {
                    census.holders += holders(record);
                    census.entries += entries(record);
                    if kind != CODE {
                        census.memory += 1;
                        census.without_holder += u32::from(holders(record) == 0);
                        census.sealed += u32::from(kind != MEMORY);
                    }
                }
                _ => {}
            }
        }
        census
    }
}

/// So many of `len` bytes from `at` on are in a word that begins before them.
fn head(at: usize, len: usize) -> usize {
    len.min((8 - at % 8) % 8)
}

/// Read bytes. They need not all be from one moment. What would lie behind the page is not read.
///
/// Nothing here can panic. The core calls this through a pointer, and the way to a panic would count for
/// the stack of every kernel thread.
pub fn read_bytes(page: &Words, at: usize, into: &mut [u8]) {
    let words = page.iter().skip(at / 8);
    let mut words = words.map(|word| word.load(Relaxed).to_le_bytes());
    let (first, rest) = into.split_at_mut(head(at, into.len()));
    let (whole, last) = rest.as_chunks_mut();
    for (into, from) in first.iter_mut().zip(words.by_ref().flatten().skip(at % 8)) {
        *into = from;
    }
    for (into, from) in whole.iter_mut().zip(words.by_ref()) {
        *into = from;
    }
    for (into, from) in last.iter_mut().zip(words.flatten()) {
        *into = from;
    }
}

/// Write bytes, and leave the others in the same words to whoever changes them meanwhile. Nothing is
/// written behind the page, and nothing here can panic.
pub fn write_bytes(page: &Words, at: usize, from: &[u8]) {
    let mut words = page.iter().skip(at / 8);
    let (first, rest) = from.split_at(head(at, from.len()));
    let (whole, last) = rest.as_chunks();
    let part = |word: &AtomicU64, before: usize, from: &[u8]| {
        let (mut new, mut own) = ([0; 8], [0; 8]);
        let places = new.iter_mut().zip(&mut own).skip(before);
        for ((new, own), from) in places.zip(from) {
            (*new, *own) = (*from, 0xFF);
        }
        let (new, own) = (u64::from_le_bytes(new), u64::from_le_bytes(own));
        word.update(Relaxed, Relaxed, |old| old & !own | new);
    };
    if !first.is_empty()
        && let Some(word) = words.next()
    {
        part(word, at % 8, first);
    }
    for (from, word) in whole.iter().zip(words.by_ref()) {
        word.store(u64::from_le_bytes(*from), Relaxed);
    }
    if !last.is_empty()
        && let Some(word) = words.next()
    {
        part(word, 0, last);
    }
}

const fn holders(record: u64) -> u64 {
    (record / HOLDER) & MOST_HOLDERS
}

const fn entries(record: u64) -> u64 {
    record & MOST_ENTRIES
}

fn fits(at: usize, len: usize) -> bool {
    at.checked_add(len).is_some_and(|end| end <= 4096)
}
