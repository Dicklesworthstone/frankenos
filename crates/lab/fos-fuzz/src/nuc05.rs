//! `NUC.05` G1 (`fos-i2be`, `fos-gmu0o.3.3`, `fos-ovzy`): several virtual CPUs change and use the same address spaces.
//!
//! [`run`] gives each `fos-lab` CPU a seeded script of calls to one [`VmCore`]. The machine under
//! it is a fake: each CPU has a TLB and remembers leaf tables, a page walk reads one table at a
//! time, and a shootdown is a request that every CPU answers when its interrupts are open.
//!
//! The judge is the sequential [`Vm`]. Each call does there, in the moment in which it takes
//! effect, what it does in [`VmCore`], and both have to give the same answer. A CPU may use a
//! translation that the reference no longer has only until the call that revoked it returns. When
//! a call returns, all that was revoked in its range up to its own moment is out of reach.
//!
//! Each page has a value (`fos-gmu0o.3.3`). A CPU that writes stores a new one, there and in the
//! reference, which copies the values of the private objects in the moment of a fork. Whoever reads
//! compares the two. A CPU fetches instructions through a cache of its own, and what that gets is as old as
//! the last time that the machine published the page.
//!
//! With a [`Slip`] the machine or a caller makes a mistake that the judge has to find.
//!
//! All evidence from here is Simulated.
#![forbid(unsafe_code)]

use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Deref;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use fos_frame_api::mmu;
use fos_frame_api::space::{
    self, Machine, Over, PageNumber, Sealed, Space, SpaceCensus, Spaces, Words,
};
use fos_frame_sync::{AllocBudget, IrqMask, YieldHook};
use fos_lab::cpu::{self, ScheduleMode};
use fos_nucleus_vm::shared::{
    Above, AreaKey, At, Forked, Hardware, MAX_LOCKED_ROOTS, ObjectKey, Places, RECORDS_IN_A_STEP,
    ROOTS, RegionKey, Request, Resolved, Slice, SpaceKey, Span, Step, Still, VmCore,
};
use fos_nucleus_vm::{
    self as vm, Access, AreaId, AreaRights, MapRequest, ObjectHandle, ObjectId, ObjectKind, PAGE,
    Perm, RegionId, Rights, Sharing, SpaceId, USER_END, USER_START, Vm, VmError,
};

use crate::frm04::LabYield;
use crate::minimize::DetRng;

const FANOUT: usize = 512;
/// What one leaf table translates.
const LEAF: u64 = PAGE << 9;
/// What one entry of the top table translates.
const ROOT: u64 = LEAF << 18;

/// What the CPUs of a run do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Campaign {
    /// Everything, in two spaces that share objects.
    Mixed,
    /// The same with a small pool and small budgets.
    Short,
    /// Each CPU stays in its own root slot of one space, with its own object.
    Apart,
    /// The control of [`Campaign::Apart`]: all of them in the same root slot.
    Together,
    /// Every CPU reads the same page of a reserved range at once.
    OnePage,
    /// Two CPUs with one part of [`PARTS`] each, around a single mapping of which both have used two
    /// pages before. They take [`Turns`]. See [`Campaign::cases`] for the seed.
    Pairs,
    /// The same with one part of [`FORK_PARTS`] each, in a space with a private and a shared object, or
    /// CPU 1 in the child that it has forked before. A third space has nothing in it. See [`fork_case`].
    Forks,
    /// The same with one part of [`LOAD_PARTS`] each, in a space that has forked before and has a program
    /// that every CPU has run.
    Loads,
    // The number of a campaign is a part of its seeds, so a new one comes last.
    /// [`Campaign::Mixed`] with areas, and with calls that go through them. Two of four seeds have a small
    /// pool and small budgets.
    Nested,
    /// The same as [`Campaign::Pairs`] with one part of [`AREA_PARTS`] each, in a space with an area in
    /// another one. See [`area_case`].
    Areas,
    /// The same with one part of [`END_PARTS`] each, in a space whose program and memory hang from one leaf
    /// table. CPU 1 also stops once, with a table in hand that nothing leads to any more.
    Ends,
}

impl Campaign {
    /// Its CPUs do everything, in two spaces.
    const fn is_mixed(self) -> bool {
        matches!(self, Self::Mixed | Self::Short | Self::Nested)
    }

    const fn is_short(self, seed: u64) -> bool {
        matches!(self, Self::Short) || matches!(self, Self::Nested) && seed % 4 >= 2
    }

    /// How many cases a small campaign has. Its seed is a case and this many times the step before
    /// which CPU 0 stops. The run counts "stopped" if CPU 0 has that many steps.
    #[must_use]
    pub const fn cases(self) -> Option<u64> {
        match self {
            Self::Pairs => Some(PARTS * PARTS),
            Self::Forks => Some(FORK_CASES),
            Self::Loads => Some(LOAD_PARTS * LOAD_PARTS),
            Self::Areas => Some(AREA_CASES),
            Self::Ends => Some(END_PARTS * END_PARTS),
            _ => None,
        }
    }
}

/// What a CPU does in [`Campaign::Pairs`]: touch a page that nobody has touched yet, unmap everything
/// or the middle, protect, put a mapping of another region in the place of this one, close the
/// region of the mapping, destroy the space and make the next one there, which begins in the same or
/// in another root slot, resolve a fault while no thread is there, take away the object with the
/// region that pays for its pages, protect the middle and take that back, or read the two pages that
/// are there: with their translations at hand, with their leaf tables only, or with nothing.
pub const PARTS: u64 = 14;

/// What a CPU does in [`Campaign::Forks`]: write a page that both spaces have, write one that only the
/// parent has and the next one, which nobody has, read all three, fork and use the new space, unmap
/// everything or the middle, protect, close the region of the mappings, end the space with its object, put
/// another private object in the place of the first and end that one, write a page of the shared object,
/// read all three with only their leaf tables at hand, resolve a write to the first page while no thread is
/// there and read it then, discard the middle and read a page of it, fork the space that has nothing in it,
/// or end that one and make the next in its place, which gets a mapping at once.
pub const FORK_PARTS: u64 = 16;

/// The parts that hold a space still themselves.
const FORKING: [u64; 2] = [3, 14];
const FORK_CASES: u64 = FORK_PARTS * (2 * FORK_PARTS + FORKING.len() as u64);

/// A case of [`Campaign::Forks`]: the parts of the two CPUs, whether CPU 1 works in the child, and whether it
/// gives its turn back once, after its fork and before it lets go. CPU 0 goes on there with a call that began
/// before the space stood still. These cases come last.
#[must_use]
pub fn fork_case(case: u64) -> ([u64; 2], bool, bool) {
    let (first, row) = (case % FORK_PARTS, case / FORK_PARTS);
    match row.checked_sub(2 * FORK_PARTS) {
        None => ([first, row % FORK_PARTS], row >= FORK_PARTS, false),
        Some(row) => ([first, FORKING[row as usize]], false, true),
    }
}

/// What a CPU does in [`Campaign::Loads`]: load a second program, seal it and run it, put a new program in the
/// place of the first, map the object of the second for writing and write there, end that object, write
/// or read three pages from the kernel of which the child has two, fork and use both spaces that way,
/// unmap or protect these pages, let the program write and read them, run the first program, end the
/// space with its objects, close the region of the mappings, or seal the second program too early.
pub const LOAD_PARTS: u64 = 14;

/// What a CPU does in [`Campaign::Areas`]: use the inner area, end it, end the outer one, end the inner one
/// and make the next in its place, unmap a part of it, unmap all through the outer one, protect it, map beside it
/// and into it through the outer one, make an area without `PROTECT` in it and use that, fork and end the outer
/// area in the child, discard the inner one, end the space, close the region of the mappings, or make an area
/// where the eighth part maps.
pub const AREA_PARTS: u64 = 14;

/// The part that forks.
const FORKS_AREAS: u64 = 9;
const AREA_CASES: u64 = AREA_PARTS * (AREA_PARTS + 1);

/// A case of [`Campaign::Areas`]: the parts of the two CPUs, and whether CPU 1 gives its turn back as in
/// [`fork_case`]. These cases come last here too.
#[must_use]
pub fn area_case(case: u64) -> ([u64; 2], bool) {
    let (first, row) = (case % AREA_PARTS, case / AREA_PARTS);
    let gives = row == AREA_PARTS;
    ([first, if gives { FORKS_AREAS } else { row }], gives)
}

/// What a CPU does in [`Campaign::Ends`]: end the space, end it and try after each step to end the program's
/// object or to seal the memory, unmap the program and end its object, unmap the memory and seal it, the same
/// two with the region of the mapping closed instead, unmap both at once and then do both, unmap the memory
/// only, fork without a place for the child's object, look in with the key of a space that is gone, or use
/// all of it.
pub const END_PARTS: u64 = 12;

const PLACES: Places = Places {
    spaces: 5,
    roots: ROOTS,
    objects: 14,
    regions: 5,
};
/// The scripts put new objects in so many slots. Behind these are the ones of forks.
const OURS: usize = 7;

/// Pages of code in the image, and the value of the first. The object of code has some of them.
const CODE: u64 = 640;
const CODE_VALUE: u64 = 1 << 40;
const OBJECT_OF_CODE: Span = (40, 600);

/// A mistake of the machine or of a caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// No CPU is asked to forget its translations.
    NoShootdown,
    /// None is asked if the call found no translation in the tables.
    IdleShootdown,
    /// The call comes with interrupts masked, as under another lock.
    Masked,
    /// A page table is back in the pool as soon as nothing links to it.
    EarlyTable,
    /// A caller unmaps each root slot on its own.
    TwoSteps,
    /// A caller takes `Busy` for the end of a close.
    EarlyClose,
    /// A caller takes the first slice of a close for all of it.
    OneSlice,
    /// A caller takes a discard that has to wait for one that is done.
    ShortDiscard,
    /// The machine charges the reader of a page that is there already for a new one.
    TwoPages,
    /// The machine does not count another holder of a page.
    LostHolder,
    /// The machine lets a page be written that should only be read.
    StaysWritable,
    /// The machine lets a page only be read that has just been copied for a write.
    StaysReadable,
    /// A copy has zeros and not the contents of the page.
    EmptyCopy,
    /// A page is sealed, and instruction fetches do not get what was written to it.
    NoPublish,
    /// The kernel can still write to a page that is sealed.
    KernelWrites,
    /// A flush for sealed pages lets the CPUs keep the instructions that they have.
    OldInstructions,
    /// It asks no other CPU to forget the kernel's old translations.
    NoSealFlush,
    /// It does not wait for the others.
    LateSealFlush,
    /// The kernel cannot write to a page again that was sealed.
    StaysSealed,
    /// A caller goes through the key of the whole space.
    WholeKey,
    /// A caller empties an area, and does not end it.
    OnlyEmpties,
    /// A caller gives a new area every right.
    EveryRight,
    /// The machine says of no page that an entry names it.
    Unnamed,
    /// The machine looks for sealed pages on their way back only when an object ends.
    LateReclaim,
    /// The machine does not say that a page of an object that ends has come back.
    LosesPages,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

/// One page table: its number, and what [`Spaces`] calls it.
pub struct Sheet(usize, space::Table);
/// One holder of a page.
pub struct Page(usize, space::Page);

/// When the reference gave up a translation that is still in a table or a TLB.
type Revoked = Option<u64>;

/// The kernel's own mapping of a page: whether it allows writes, and since when. A CPU that has forgotten
/// its translations later than that has no other one.
#[derive(Clone, Copy, Default)]
struct Kernel {
    is_sealed: bool,
    since: u64,
}

/// Where a CPU is about to flush, and has page tables in hand that nothing leads to any more.
const WITH_TABLES: &str = "vm_flush_tables";
/// Where a CPU has forked a space, and still holds it.
const BETWEEN: &str = "vm_between";
/// A CPU is asked to forget the kernel's translations, and not those of a space.
const KERNEL: usize = usize::MAX;
/// No CPU waits for the answer.
const NOBODY: usize = usize::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Entry {
    Empty,
    Table(usize),
    Page(usize, Perm, Revoked),
    /// The table is back in the pool.
    Poison,
}

/// What a table has here. One that is in the pool takes no memory, or a run would spend most of its time
/// on filling hundreds of tables that nobody uses.
fn entry(table: &[Entry], index: usize) -> Entry {
    table.get(index).copied().unwrap_or(Entry::Poison)
}

fn is_used(table: &[Entry]) -> bool {
    entry(table, 0) != Entry::Poison
}

#[derive(Clone, Copy, Debug)]
struct Cached {
    place: usize,
    page: u64,
    frame: usize,
    perm: Perm,
    revoked: Revoked,
}

type Answer = Result<u64, VmError>;

/// The areas and the private objects of a space in the reference, each with its copy.
type Copies = (Vec<(AreaId, AreaId)>, Vec<(ObjectId, ObjectId)>);

#[derive(Clone, Copy, Debug)]
enum What {
    Map(AreaKey, Request),
    Unmap(AreaKey, Span),
    Protect(AreaKey, Span, Perm),
    Fault(SpaceKey, u64, Access),
    CloseRegion(RegionKey),
    DestroySpace(SpaceKey),
    DestroyObject(ObjectKey),
    /// Let a space stand still for a fork.
    Hold(SpaceKey),
    /// Fork a space that this CPU holds still. The new one is at home in this region.
    Fork(SpaceKey, RegionKey),
    LetGo(SpaceKey),
    /// Copy these bytes of a program into the kernel, or write them there.
    Copy(SpaceKey, Span, Access),
    /// Write into an object, from the beginning of the first of these pages to the first word of the last.
    Load(ObjectKey, Span),
    Seal(ObjectKey),
    Discard(AreaKey, Span),
    MakeArea(AreaKey, Span, AreaRights),
    /// End the second one, which was made in the first.
    EndArea(AreaKey, AreaKey),
}

impl What {
    fn class(&self) -> &'static str {
        match self {
            Self::Map(..) => "map",
            Self::Unmap(..) => "unmap",
            Self::Protect(..) => "protect",
            Self::Fault(..) => "fault",
            Self::CloseRegion(_) => "region closed",
            Self::DestroySpace(_) => "space destroyed",
            Self::DestroyObject(_) => "object destroyed",
            Self::Hold(_) => "hold",
            Self::Fork(..) => "fork",
            Self::LetGo(_) => "let go",
            Self::Copy(..) => "copy",
            Self::Load(..) => "load",
            Self::Seal(_) => "seal",
            Self::Discard(..) => "discard",
            Self::MakeArea(..) => "area",
            Self::EndArea(..) => "area ended",
        }
    }

    /// The bytes that it copies, and whether it writes them.
    fn bytes(&self) -> Option<(Span, bool)> {
        match *self {
            Self::Copy(_, span, access) => Some((span, access == Access::Write)),
            Self::Load(_, (first, end)) => Some(((first * PAGE, (end - 1) * PAGE + WORD), true)),
            _ => None,
        }
    }
}

/// The word at the beginning of a page is its value.
const WORD: u64 = 8;

/// Page `number` of those that a range of bytes meets, and the bytes of the range in it.
fn part_of(span: Span, number: u64) -> (u64, Span) {
    let page = (span.0 & !(PAGE - 1)) + number * PAGE;
    (page, (span.0.max(page), span.1.min(page + PAGE)))
}

/// A call that has not returned yet.
struct Call {
    what: What,
    /// Something that it names was closed before it began.
    late: bool,
    /// Another call ran at the same time, or a CPU held still what it needs.
    company: bool,
    /// For the end of an object: another one of the same object ran at the same time.
    rival: bool,
    /// The machine has told it that a program is inside the space.
    visited: bool,
    answer: Option<Answer>,
    removed: u64,
    /// The ranges in which other CPUs may still use what this call revoked, and when it did.
    leaves: Vec<(usize, Span, u64)>,
    /// The private objects of a space, each with its copy in the fork, or an object and what it is after a seal.
    born: Vec<(ObjectId, ObjectId)>,
    /// The areas of a space, each with its copy in the fork, or the area that it has made, twice.
    areas: Vec<(AreaId, AreaId)>,
    /// How many pages it has copied, and what it writes, or has read as the reference has it.
    copied: u64,
    bytes: Vec<u8>,
    /// For a seal: what refused it when it began, and what the machine has told it since. For a discard:
    /// every rule that refused it at its moment,
    rules: Vec<VmError>,
    /// the pages of each object that its range has shown since it began,
    reach: BTreeSet<(ObjectId, u64, u64)>,
    /// the pages that were there all the time, by their addresses, which have to go,
    owed: Vec<(u64, (ObjectId, u64))>,
    /// the maps that have to refuse it as long as something of them is there,
    barred: Vec<u64>,
    /// and the areas in its own one, which have to refuse it as long as they are there.
    inner: Vec<AreaId>,
}

/// What the machine has seen a CPU do in one slice of an end, whatever the core says about it.
#[derive(Clone, Copy, Debug, Default)]
struct Work {
    flushes: usize,
    reclaims: usize,
    /// How many mappings the reference has lost by that.
    mappings: usize,
    /// Since the last pause: how many entries of leaf tables it has emptied, those that were empty among
    /// them,
    entries: usize,
    /// how many tables it has taken out,
    tables: usize,
    /// how many times it has let go of a page,
    pages: usize,
    /// and how many mappings have gone.
    records: usize,
    /// One of these was more than a step may do.
    is_large: bool,
}

impl Work {
    /// The CPU is about to flush, or to reclaim in the end of an object, or the slice is over. Each step does
    /// that once, and nothing of one kind on both sides of it. So what it has done of one kind since the last
    /// time belongs to one step.
    fn pause(&mut self) {
        // A leaf table goes with the two above it at most.
        self.is_large |= self.entries > FANOUT
            || self.tables > 3
            || self.pages > FANOUT
            || self.records > RECORDS_IN_A_STEP;
        (self.entries, self.tables, self.pages, self.records) = (0, 0, 0, 0);
    }

    /// How many steps in the end of `what` this is. `None` if one of them did more than a step may.
    fn steps(mut self, what: &What) -> Option<usize> {
        self.pause();
        // The end of a space flushes once in each step, and that of an object asks once for sealed pages.
        // In the end of a region a step is a mapping of any size.
        match what {
            What::CloseRegion(_) => Some(self.mappings),
            What::DestroySpace(_) => (!self.is_large).then_some(self.flushes),
            _ => (!self.is_large).then_some(self.reclaims),
        }
    }
}

#[derive(Default)]
struct Processor {
    work: Work,
    tlb: Vec<Cached>,
    /// Leaf tables that a walk may start from: the space, the first address and the table.
    near: Vec<(usize, u64, usize)>,
    /// It has answered a request, so a walk that is under way starts again.
    again: bool,
    asked: Vec<(usize, usize, Span)>,
    /// How many CPUs have not answered its own request yet.
    waits: usize,
    /// Its call has removed a translation from the tables.
    cleared: bool,
    /// What the others have to forget at its next flush.
    drops: Option<Span>,
    installed: Option<usize>,
    /// Its call has copied one page to another.
    copied: Option<(usize, usize)>,
    /// The space that it holds still, and whether it has forked that since. Then nothing changes there
    /// before it lets go.
    holds: Option<(SpaceKey, bool)>,
    /// What the core has given it for that.
    still: Option<Still>,
    /// What its last fork has made: the space and its private objects.
    forked: Option<(SpaceKey, Vec<ObjectKey>)>,
    /// What the core has said about that. It knows the copy of each area.
    copies: Option<Forked>,
    /// The area that it has made last.
    area: Option<AreaKey>,
    /// What its last seal has made.
    sealed: Option<(ObjectKey, Rights)>,
    /// The value of each page from which it has fetched instructions, as it was then.
    instructions: BTreeMap<usize, u64>,
    /// When it last forgot the kernel's translations.
    forgot: u64,
    call: Option<Call>,
    /// At its last step it had its interrupts masked.
    masked: bool,
    /// How many calls had begun when its last one ended, if no other call ran beside that one.
    quiet: Option<u64>,
    /// The space in which its program runs.
    inside: Option<SpaceKey>,
    /// It has been told there that the space is open, so its program runs until it leaves.
    runs: bool,
    done: bool,
}

impl Processor {
    fn is_inside(&self, place: usize) -> bool {
        self.inside.is_some_and(|key| key.place() == place)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Life {
    Live,
    Closing,
    Gone,
}

/// Two CPUs take turns. CPU 0 begins, and stops before one of its steps. Then CPU 1 runs to its end,
/// or until it has to wait for CPU 0. From there on they change at every step.
struct Turns {
    /// How many steps CPU 0 has until it stops.
    left: u64,
    now: usize,
    each: bool,
    /// The first time that CPU 1 comes to this step, CPU 0 goes on, to its end or until it has to wait.
    gives: Option<&'static str>,
}

struct Object {
    /// A fork names its objects when it returns.
    key: Option<ObjectKey>,
    id: ObjectId,
    home: RegionId,
    /// The only space that can map it.
    owner: Option<SpaceKey>,
    pages: u64,
    /// It is [`OBJECT_OF_CODE`].
    is_code: bool,
    is_sealed: bool,
    life: Life,
}

struct World {
    slip: Slip,
    short: bool,
    /// A flush drops all of a space, as `Spaces` wants it, and its tables are compared. Otherwise a
    /// flush drops no more than the core has asked for.
    whole: bool,
    /// How many calls have begun.
    begun: u64,
    /// The pages of [`Ram`] that nobody has, and the last one that somebody took.
    pool: Vec<usize>,
    taken: usize,
    tops: Vec<Vec<Entry>>,
    /// By the number of the page. Those in the pool are empty.
    tables: Vec<Vec<Entry>>,
    tables_left: usize,
    /// Tables that [`Slip::EarlyTable`] has given back.
    early: BTreeSet<usize>,
    pages_left: usize,
    /// After so many the machine leaves the pages as they are that it should seal.
    seals_left: usize,
    /// How many holders each page has, and its value. Those of code come last.
    pages: Vec<(u32, u64)>,
    /// The value that an instruction fetch gets from each page, if the CPU does not have it itself.
    fetched: Vec<u64>,
    kernel: Vec<Kernel>,
    /// The value that was stored last.
    stored: u64,
    /// Where each space begins and ends.
    ends: Span,
    /// How many objects the core has room for.
    object_places: usize,
    cpus: Vec<Processor>,
    model: Vm,
    /// A region, a space and its area that only the reference has. There it gets the pages of an object
    /// that no space maps.
    aside: (RegionId, SpaceId, AreaId),
    spaces: Vec<(SpaceKey, SpaceId, AreaId, Life)>,
    /// Every area whose key somebody has got, also if it is gone. The whole spaces are not here.
    areas: Vec<(AreaKey, AreaId)>,
    objects: Vec<Object>,
    regions: Vec<(RegionKey, RegionId, Life)>,
    /// The page that an object page has.
    backing: BTreeMap<(ObjectId, u64), usize>,
    /// The pages that a closed object had then, and has not given back yet.
    leaving: BTreeMap<ObjectKey, BTreeSet<usize>>,
    /// The value of an object page in the reference, if it is not zero.
    values: BTreeMap<(ObjectId, u64), u64>,
    /// Counts the moments in which something was revoked.
    clock: u64,
    /// No virtual CPU runs.
    alone: bool,
    turns: Option<Turns>,
    tally: BTreeMap<&'static str, u64>,
    fault: Option<String>,
}

fn unlimited() -> AllocBudget {
    AllocBudget::unlimited()
}

const fn contains(span: Span, page: u64) -> bool {
    span.0 <= page && page < span.1
}

/// The root slots that `span` meets.
const fn slots(span: Span) -> u64 {
    (span.1 - 1) / ROOT - span.0 / ROOT + 1
}

impl World {
    fn blame(&mut self, detail: impl FnOnce() -> String) {
        if self.fault.is_none() {
            self.fault = Some(detail());
        }
    }

    fn count(&mut self, class: &'static str) {
        *self.tally.entry(class).or_default() += 1;
    }

    fn outcome(&mut self) -> Outcome {
        Outcome {
            tally: std::mem::take(&mut self.tally),
            fault: self.fault.take(),
        }
    }

    /// What CPU `me` is told about the space that it is inside. No other CPU has a step between its
    /// question and this.
    fn told(&mut self, me: usize, key: SpaceKey, open: bool) {
        let life = self.space(key).map(|space| space.3);
        if open != (life == Some(Life::Live)) {
            self.blame(|| format!("CPU {me} is told {open} about {key:x?}, which is {life:?}"));
        }
        self.cpus[me].runs = open;
    }

    /// What each region can pay for.
    const fn budget(&self) -> u64 {
        if self.short { 24 * PAGE } else { u64::MAX }
    }

    fn space(&self, key: SpaceKey) -> Option<&(SpaceKey, SpaceId, AreaId, Life)> {
        self.spaces.iter().rev().find(|space| space.0 == key)
    }

    /// What the reference calls an area.
    fn area(&self, key: AreaKey) -> Option<AreaId> {
        if key == key.space().area() {
            return self.space(key.space()).map(|space| space.2);
        }
        let mut areas = self.areas.iter().rev();
        areas.find(|area| area.0 == key).map(|area| area.1)
    }

    /// An area as the reference has it, if it is still there.
    fn shape(&self, key: AreaKey) -> Option<&vm::Area> {
        self.area(key).and_then(|id| self.model.area(id))
    }

    fn span_of(&self, key: AreaKey) -> Option<Span> {
        self.shape(key).map(|area| (area.start, area.end))
    }

    /// The key of the area in which this one was made, as long as it is there.
    fn around(&self, key: AreaKey) -> Option<AreaKey> {
        let parent = self.shape(key)?.parent?;
        let mut areas = self.areas.iter().rev();
        let found = areas.find(|area| area.1 == parent).map(|area| area.0);
        Some(found.unwrap_or(key.space().area()))
    }

    /// The areas that were made in this one and meet a range.
    fn inside(&self, key: AreaKey, span: Span) -> impl Iterator<Item = AreaId> {
        let id = self.area(key);
        let areas = self.model.areas();
        let areas = areas.filter(move |(_, a)| a.parent.is_some() && a.parent == id);
        let areas = areas.filter(move |(_, a)| a.start < span.1 && span.0 < a.end);
        areas.map(|(id, _)| id)
    }

    /// The mappings of this area that meet a range. Those of an area in it are not among them.
    fn own(&self, key: AreaKey, span: Span) -> impl Iterator<Item = &vm::Mapping> {
        let id = self.area(key);
        let mappings = self.meets(key.space(), span);
        mappings.filter(move |m| Some(m.area) == id)
    }

    fn life_of_area(&self, key: AreaKey) -> Life {
        match self.shape(key) {
            Some(_) => self.life_of_space(key.space()),
            None => Life::Gone,
        }
    }

    fn life_of_region(&self, key: RegionKey) -> Life {
        let region = self.regions.iter().rev().find(|region| region.0 == key);
        region.map_or(Life::Gone, |region| region.2)
    }

    fn object(&self, key: ObjectKey) -> Option<&Object> {
        let mut objects = self.objects.iter().rev();
        objects.find(|object| object.key == Some(key))
    }

    fn life_of_object(&self, key: ObjectKey) -> Life {
        self.object(key).map_or(Life::Gone, |object| object.life)
    }

    fn is_private(&self, id: ObjectId) -> bool {
        let mut objects = self.objects.iter();
        objects.any(|object| object.id == id && object.owner.is_some())
    }

    fn is_code(&self, page: usize) -> bool {
        page + CODE as usize >= self.pages.len()
    }

    /// The page that an object page has.
    fn backing(&self, key: (ObjectId, u64)) -> Option<usize> {
        let mut objects = self.objects.iter();
        if objects.any(|object| object.id == key.0 && object.is_code) {
            let code = self.pages.len() - CODE as usize;
            return Some(code + (OBJECT_OF_CODE.0 + key.1) as usize);
        }
        self.backing.get(&key).copied()
    }

    /// Whether the page belongs to an object that was sealed.
    fn is_sealed(&self, page: usize) -> bool {
        let mut keys = self.backing.iter().filter(|(_, frame)| **frame == page);
        let sealed = |id: ObjectId| self.objects.iter().any(|o| o.id == id && o.is_sealed);
        keys.any(|(key, _)| sealed(key.0))
    }

    fn is_mapped(&self, id: ObjectId) -> bool {
        self.model.mappings().any(|(_, m)| m.object == id)
    }

    /// Every rule that refuses to load or seal this object as it is.
    fn refusals(&self, what: &What) -> Vec<VmError> {
        let (What::Load(key, _) | What::Seal(key)) = *what else {
            return Vec::new();
        };
        let Some(object) = self.object(key) else {
            return Vec::new();
        };
        let mut rules = Vec::new();
        if self.is_mapped(object.id) {
            rules.push(VmError::Busy);
        }
        let (first, end) = match *what {
            What::Load(_, pages) => pages,
            _ => (0, object.pages),
        };
        let mut there = self.backing.range((object.id, first)..(object.id, end));
        let count = there.clone().count() as u64;
        let shared = there.any(|(_, &page)| self.pages[page].0 > 1);
        if object.is_code || object.is_sealed || shared {
            rules.push(VmError::Rule);
        }
        if count != object.pages && matches!(what, What::Seal(_)) {
            rules.push(VmError::Range);
        }
        rules
    }

    /// The rule for which this mapping refuses a discard.
    fn keeps(&self, m: &vm::Mapping) -> Option<VmError> {
        match m.ceiling.contains(Perm::RW.needs()) {
            false => Some(VmError::Rights),
            true => (!self.is_private(m.object)).then_some(VmError::Rule),
        }
    }

    /// The rule by which this area itself forbids a discard.
    fn forbids(area: &vm::Area, span: Span) -> Option<VmError> {
        let is_outside = span.0 < area.start || area.end < span.1;
        match area.rights.contains(AreaRights::UNMAP) {
            false => Some(VmError::Rights),
            true => is_outside.then_some(VmError::Range),
        }
    }

    /// Every rule that can refuse a discard now. What the area forbids comes first, because the core
    /// looks at that before it takes the locks of a step.
    fn bars(&self, key: AreaKey, span: Span) -> Vec<VmError> {
        let Some(area) = self.shape(key) else {
            return vec![VmError::Stale];
        };
        let own = self.own(key, span).filter_map(|m| self.keeps(m));
        let inner = self.inside(key, span).map(|_| VmError::Overlap);
        let first = Self::forbids(area, span).into_iter();
        first.chain(own).chain(inner).collect()
    }

    /// The pages that a discard can take out in a range: the object, the first and the end.
    fn shown(&self, area: AreaKey, span: Span) -> Vec<(ObjectId, u64, u64)> {
        let part = |m: &vm::Mapping| {
            let number = |at: u64| (m.offset + (at - m.start)) / PAGE;
            let (first, end) = (span.0.max(m.start), span.1.min(m.end));
            (m.object, number(first), number(end))
        };
        let open = |m: &&vm::Mapping| self.keeps(m).is_none();
        self.own(area, span).filter(open).map(part).collect()
    }

    /// After each step: what the range of each discard shows now, and what of the pages that it
    /// has to take out has been there without a break.
    fn follow_discards(&mut self) {
        for cpu in 0..self.cpus.len() {
            let Some(mut call) = self.cpus[cpu].call.take() else {
                continue;
            };
            if let What::Discard(area, span) = call.what {
                call.reach.extend(self.shown(area, span));
                let id = self.space(area.space()).map(|space| space.1);
                call.owed.retain(|&(page, key)| {
                    let found = id.and_then(|id| self.mapped(id, page));
                    let same = found.is_some_and(|(m, number)| (m.object, number) == key);
                    same && self.backing.contains_key(&key)
                });
            }
            self.cpus[cpu].call = Some(call);
        }
    }

    /// A discard takes this page out of its object. It has to be one that its range has shown, and
    /// no CPU gets to it through the space of the object any more.
    fn discarded(&mut self, cpu: usize, call: &Call, (object, page): (ObjectKey, u64)) {
        let Some((id, owner)) = self.object(object).map(|o| (o.id, o.owner)) else {
            return self.blame(|| format!("CPU {cpu} discards page {page} of {object:?}"));
        };
        let shown =
            |&(of, first, end): &(ObjectId, u64, u64)| of == id && contains((first, end), page);
        let is_asked = matches!(call.what, What::Discard(..)) && call.reach.iter().any(shown);
        let frame = self.backing.remove(&(id, page));
        self.values.remove(&(id, page));
        let gone = self.model.vmo_discard(id, page, 1);
        if !is_asked || gone != Ok(usize::from(frame.is_some())) {
            let what = call.what;
            self.blame(|| {
                format!("CPU {cpu}: {what:x?} discards page {page} of {id:?}, reference {gone:?}")
            });
        }
        let (Some(frame), Some(owner)) = (frame, owner) else {
            return;
        };
        self.judge_change(cpu, owner, false);
        let tables = self.installed(owner.place(), (0, USER_END)).into_iter();
        let cached = self.cpus.iter().flat_map(|cpu| &cpu.tlb).copied();
        let mut all = tables.map(|(.., entry)| entry).chain(cached);
        let left = all.find(|entry| entry.place == owner.place() && entry.frame == frame);
        if let Some(entry) = left {
            self.blame(|| format!("CPU {cpu} has discarded page {page}, and one has {entry:x?}"));
        }
    }

    /// A map of a private object in another space, or while the object is mapped already.
    fn breaks_ownership(&self, what: &What) -> (bool, bool) {
        let What::Map(area, request) = what else {
            return (false, false);
        };
        let object = self.object(request.object);
        let Some((id, owner)) = object.and_then(|o| Some((o.id, o.owner?))) else {
            return (false, false);
        };
        (owner != area.space(), self.is_mapped(id))
    }

    fn life_of_space(&self, key: SpaceKey) -> Life {
        self.space(key).map_or(Life::Gone, |space| space.3)
    }

    /// Whether `Stale` is a right answer now.
    fn is_dead(&self, what: &What) -> bool {
        match what {
            What::Map(area, request) => {
                self.life_of_area(*area)
                    .max(self.life_of_object(request.object))
                    .max(self.life_of_region(request.region))
                    != Life::Live
            }
            What::Unmap(area, ..)
            | What::Protect(area, ..)
            | What::Discard(area, ..)
            | What::MakeArea(area, ..) => self.life_of_area(*area) != Life::Live,
            What::EndArea(area, inner) => {
                let there = self.life_of_area(*area).max(self.life_of_area(*inner)) == Life::Live;
                // The key of an area that was made in another one names nothing here.
                !there || self.shape(*inner).and_then(|a| a.parent) != self.area(*area)
            }
            What::Fault(space, ..) | What::Copy(space, ..) | What::Hold(space) => {
                self.life_of_space(*space) != Life::Live
            }
            // The space keeps its place until then.
            What::LetGo(_) => false,
            What::CloseRegion(region) => self.life_of_region(*region) == Life::Gone,
            What::DestroySpace(space) => self.life_of_space(*space) == Life::Gone,
            What::DestroyObject(object) => self.life_of_object(*object) == Life::Gone,
            What::Load(object, _) | What::Seal(object) => {
                self.life_of_object(*object) != Life::Live
            }
            What::Fork(space, region) => {
                self.life_of_space(*space).max(self.life_of_region(*region)) != Life::Live
            }
        }
    }

    /// The page of an object at this address, as the reference has it.
    fn mapped(&self, space: SpaceId, page: u64) -> Option<(&vm::Mapping, u64)> {
        let mut mappings = self.model.mappings().map(|(_, mapping)| mapping);
        let mapping = mappings.find(|m| m.space == space && contains((m.start, m.end), page))?;
        Some((mapping, (mapping.offset + (page - mapping.start)) / PAGE))
    }

    /// Every mapping of a space in the reference that meets a range.
    fn meets(&self, space: SpaceKey, span: Span) -> impl Iterator<Item = &vm::Mapping> {
        let space = self.space(space).map(|space| space.1);
        let mappings = self.model.mappings().map(|(_, mapping)| mapping);
        mappings.filter(move |m| Some(m.space) == space && m.start < span.1 && span.0 < m.end)
    }

    /// Whether a page of a private object can be in this range.
    fn has_private(&self, space: SpaceKey, span: Span) -> bool {
        self.meets(space, span).any(|m| self.is_private(m.object))
    }

    /// Whether this call has to wait because a CPU holds a space still, also if no other call runs now.
    fn is_held(&self, what: &What) -> bool {
        let mut held = self.cpus.iter().filter_map(|cpu| cpu.holds);
        match *what {
            What::Map(area, ..)
            | What::Unmap(area, ..)
            | What::Protect(area, ..)
            | What::Discard(area, ..)
            | What::MakeArea(area, ..)
            | What::EndArea(area, ..) => held.any(|(space, _)| space == area.space()),
            What::DestroySpace(key) | What::Hold(key) => held.any(|(space, _)| space == key),
            What::Fault(key, addr, _) => {
                let page = addr & !(PAGE - 1);
                held.any(|(space, _)| space == key && self.has_private(key, (page, page + PAGE)))
            }
            What::Copy(key, span, _) => {
                held.any(|(space, _)| space == key && self.has_private(key, span))
            }
            What::CloseRegion(key) => {
                let region = self.regions.iter().rev().find(|region| region.0 == key);
                let region = region.map(|region| region.1);
                held.any(|(space, _)| {
                    let mut all = self.meets(space, (0, USER_END));
                    all.any(|m| Some(m.region) == region)
                })
            }
            // Who forks has the space, and the others do not look at one.
            What::Fork(..)
            | What::LetGo(_)
            | What::DestroyObject(_)
            | What::Load(..)
            | What::Seal(_) => false,
        }
    }

    /// The core lets `cpu` hold this space still. Only one CPU can.
    fn hold(&mut self, cpu: usize, space: SpaceKey, still: Still) {
        let has_it = |cpu: &Processor| cpu.holds.is_some_and(|(held, _)| held == space);
        let other = self.cpus.iter().position(has_it);
        if still.space() != space || other.is_some() {
            self.blame(|| {
                format!("CPU {cpu} holds {space:x?} with {still:x?}, and so does {other:?}")
            });
        }
        let cpu = &mut self.cpus[cpu];
        (cpu.holds, cpu.still) = (Some((space, false)), Some(still));
    }

    /// `cpu` changes a mapping or a private page of this space, or ends it. If the space has been forked and
    /// still stands still, it has to stay as it was in the moment of the fork. And as long as a CPU holds it, it
    /// does not end.
    fn judge_change(&mut self, cpu: usize, space: SpaceKey, ends: bool) {
        let mut held = self.cpus.iter().filter_map(|cpu| cpu.holds);
        if held.any(|(held, is_forked)| held == space && (is_forked || ends)) {
            self.blame(|| format!("CPU {cpu} changes {space:x?}, which stands still"));
        }
    }

    /// The same for a call that takes effect with this answer.
    fn judge_effect(&mut self, cpu: usize, what: &What, answer: Answer) {
        match *what {
            _ if answer.is_err() => {}
            What::Map(area, ..)
            | What::Unmap(area, ..)
            | What::Protect(area, ..)
            | What::MakeArea(area, ..)
            | What::EndArea(area, ..) => self.judge_change(cpu, area.space(), false),
            What::DestroySpace(space) => self.judge_change(cpu, space, true),
            What::Fault(space, addr, _) if matches!(answer, Ok(2..)) => {
                let page = addr & !(PAGE - 1);
                if self.has_private(space, (page, page + PAGE)) {
                    self.judge_change(cpu, space, false);
                }
            }
            _ => {}
        }
    }

    fn forget(&mut self, cpu: usize, place: usize, span: Span) {
        let keeps = self.slip == Slip::OldInstructions;
        let cpu = &mut self.cpus[cpu];
        if place == KERNEL {
            self.clock += 1;
            cpu.forgot = self.clock;
            if !keeps {
                cpu.instructions.clear();
            }
            return;
        }
        cpu.tlb
            .retain(|entry| entry.place != place || !contains(span, entry.page));
        cpu.near
            .retain(|&(at, base, _)| at != place || base + LEAF <= span.0 || span.1 <= base);
        cpu.again = true;
    }

    fn answer(&mut self, cpu: usize) {
        for (from, place, span) in std::mem::take(&mut self.cpus[cpu].asked) {
            self.forget(cpu, place, span);
            if from != NOBODY {
                self.cpus[from].waits -= 1;
            }
        }
    }

    /// The kernel writes to a page on CPU `cpu`. It must not meet a translation that allows none.
    fn judge_kernel_write(&mut self, cpu: usize, page: usize) {
        let kernel = self.kernel[page];
        if kernel.is_sealed || kernel.since > self.cpus[cpu].forgot {
            self.blame(|| {
                format!("CPU {cpu} can stop when it writes page {page:x} for the kernel")
            });
        }
    }

    /// Programs can run a page from now on. No CPU can write there for the kernel.
    fn judge_code(&mut self, page: usize) {
        let kernel = self.kernel[page];
        let writer = self.cpus.iter().position(|cpu| cpu.forgot < kernel.since);
        if !kernel.is_sealed || writer.is_some() {
            self.blame(|| {
                format!("page {page:x} is code, and the kernel can write it: {writer:?}")
            });
        }
    }

    /// Whether the reference has this translation.
    fn is_valid(&self, entry: &Cached) -> bool {
        let mut spaces = self.spaces.iter().rev();
        let space = spaces.find(|space| space.0.place() == entry.place);
        let found = space.and_then(|space| self.mapped(space.1, entry.page));
        found.is_some_and(|(mapping, number)| {
            let backing = self.backing((mapping.object, number));
            let writes = mapping.perm.writable();
            let shared = self.pages[entry.frame].0 > 1;
            // Only a write finds out that a private page can be written again.
            let less = writes && entry.perm == Perm::R && self.is_private(mapping.object);
            backing == Some(entry.frame)
                && (less || mapping.perm == entry.perm && !(writes && shared))
        })
    }

    /// A holder has given `page` up. Each space in which a CPU reaches it needs one that is left.
    fn judge_holders(&mut self, page: usize) {
        let cached = self.cpus.iter().flat_map(|cpu| &cpu.tlb);
        let cached = cached.filter(|entry| entry.frame == page);
        let places: BTreeSet<_> = cached.map(|entry| entry.place).collect();
        let left = self.pages[page].0;
        // The spaces share an object of code, and it is one holder.
        let shares = left != 0 && (self.is_code(page) || self.is_sealed(page));
        if places.len() > left as usize && !shares {
            self.blame(|| {
                format!("page {page:x} has {left} holders left, and spaces {places:?} reach it")
            });
        }
    }

    /// CPU `cpu` uses `entry`. The reference has it too, or the call that revoked it still runs.
    fn judge_use(&mut self, cpu: usize, entry: Cached) {
        let mut spaces = self.spaces.iter().rev();
        let now = spaces.find(|space| space.0.place() == entry.place);
        let own = self.cpus[cpu].inside;
        if own.is_none() || own != now.map(|space| space.0) {
            return self.blame(|| format!("CPU {cpu} reaches {entry:x?} from {own:?}"));
        }
        if self.pages[entry.frame].0 == 0 {
            return self.blame(|| format!("CPU {cpu} reaches {entry:x?}, which is in the pool"));
        }
        if entry.perm.writable() && self.pages[entry.frame].0 > 1 {
            return self.blame(|| format!("CPU {cpu} can write {entry:x?}, which has two holders"));
        }
        let calls = self.cpus.iter().filter_map(|cpu| cpu.call.as_ref());
        let mut leaves = calls.flat_map(|call| &call.leaves);
        let good = match entry.revoked {
            None => self.is_valid(&entry),
            Some(when) => leaves.any(|leave| leave.2 == when),
        };
        if !good {
            self.blame(|| format!("CPU {cpu} still reaches {entry:x?}"));
        }
    }

    /// CPU `cpu` reads or writes a word through `entry`.
    fn access(&mut self, cpu: usize, entry: Cached, access: Access) {
        self.judge_use(cpu, entry);
        self.count("access");
        if access == Access::Write {
            if !entry.perm.writable() {
                self.blame(|| format!("CPU {cpu} writes through {entry:x?}"));
            }
            // A page that can be written has one holder. So this is the page of one object.
            self.stored += 1;
            self.pages[entry.frame].1 = self.stored;
            let backing = self.backing.iter();
            let here = backing.filter(|(_, frame)| **frame == entry.frame);
            self.values.extend(here.map(|(&key, _)| (key, self.stored)));
        } else if entry.revoked.is_none() {
            let mut spaces = self.spaces.iter().rev();
            let space = spaces.find(|space| space.0.place() == entry.place);
            let found = space.and_then(|space| self.mapped(space.1, entry.page));
            if let Some(key) = found.map(|(mapping, number)| (mapping.object, number)) {
                let mut value = self.pages[entry.frame].1;
                if access == Access::Execute {
                    let fetched = self.fetched[entry.frame];
                    let own = &mut self.cpus[cpu].instructions;
                    value = *own.entry(entry.frame).or_insert(fetched);
                    if !self.is_code(entry.frame) {
                        self.count("loaded program");
                    }
                }
                self.compare_value(cpu, entry.page, key, value);
            }
        }
    }

    /// The value of an object page in the reference.
    fn value_of(&self, key: (ObjectId, u64)) -> u64 {
        let code = self.backing(key).filter(|page| self.is_code(*page));
        let code = code.map(|_| CODE_VALUE + OBJECT_OF_CODE.0 + key.1);
        code.or(self.values.get(&key).copied()).unwrap_or(0)
    }

    /// The machine reads or writes these bytes of a page for the call of `cpu`. The reference says which
    /// page that has to be, and what is in it then.
    fn copies(&mut self, cpu: usize, frame: usize, bytes: Span, writes: bool) {
        let Some(mut call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu}: a copy without a call"));
        };
        let (span, _) = call.what.bytes().unwrap_or_default();
        let (page, part) = part_of(span, call.copied);
        let key = match call.what {
            What::Copy(space, _, access) if writes == (access == Access::Write) => {
                let space = self.space(space).map(|space| space.1);
                let found = space.and_then(|space| self.mapped(space, page));
                let found = found.filter(|(m, _)| m.perm != Perm::None);
                let found = found.filter(|(m, _)| !writes || m.perm.writable());
                found.map(|(mapping, number)| (mapping.object, number))
            }
            What::Load(object, _) if writes => self.loads(object, page / PAGE, frame),
            _ => None,
        };
        let changes = self.pages[frame].0 == 1 && !self.is_code(frame) && !self.is_sealed(frame);
        let right = key.and_then(|key| self.backing(key)) == Some(frame);
        if !right || (writes && !changes) || (page + bytes.0, page + bytes.1) != part {
            let (what, holders) = (call.what, self.pages[frame].0);
            self.blame(|| {
                format!(
                    "CPU {cpu}: {what:x?} copies {bytes:?} of page {frame:x}, which has {holders} holders"
                )
            });
        } else if let Some(key) = key {
            let mut word = self.value_of(key).to_le_bytes();
            for (address, byte) in (page..).zip(&mut word) {
                if contains(part, address) {
                    let other = &mut call.bytes[(address - span.0) as usize];
                    if writes {
                        *byte = *other;
                    } else {
                        *other = *byte;
                    }
                }
            }
            if writes {
                self.values.insert(key, u64::from_le_bytes(word));
            }
        }
        call.copied += 1;
        if part.1 == span.1 {
            let all = matches!(call.what, What::Copy(..)).then_some((span.1 - span.0) * 8);
            call.answer = Some(Ok(all.unwrap_or(0)));
        }
        self.cpus[cpu].call = Some(call);
    }

    /// A load has this page of an object. The reference gets one too if it is new.
    fn loads(&mut self, object: ObjectKey, number: u64, frame: usize) -> Option<(ObjectId, u64)> {
        let object = self.object(object)?;
        let (key, is_private) = ((object.id, number), object.owner.is_some());
        if object.life != Life::Live || number >= object.pages {
            return None;
        }
        if is_private && self.is_mapped(key.0) {
            return None;
        }
        if self.backing(key).is_none() {
            self.commit(key, Perm::RW).ok()?;
            self.backing.insert(key, frame);
        }
        Some(key)
    }

    /// The reference gives an object its page. For that it maps it aside.
    fn commit(&mut self, (object, number): (ObjectId, u64), perm: Perm) -> Result<(), VmError> {
        let (alloc, (region, space, area)) = (&mut unlimited(), self.aside);
        let rights = Rights::MAP_READ.union(Rights::MAP_WRITE);
        let request = MapRequest {
            start: ROOT,
            len: PAGE,
            offset: number * PAGE,
            perm,
            sharing: Sharing::Shared,
            region,
        };
        let handle = ObjectHandle { object, rights };
        self.model.vm_map(area, handle, request, alloc)?;
        let access = [Access::Read, Access::Write][usize::from(perm.writable())];
        let got = self.model.fault(space, ROOT, access, alloc)?;
        self.model.vm_unmap(area, ROOT, PAGE, alloc)?;
        let new = matches!(got, vm::Resolved::Mapped { committed, .. } if committed);
        new.then_some(()).ok_or(VmError::Rule)
    }

    /// The reference has a new object with the same pages, and the old one is gone.
    fn seal(&mut self, what: &What) -> Result<(ObjectId, ObjectId), VmError> {
        if let Some(rule) = self.refusals(what).first() {
            return Err(*rule);
        }
        let What::Seal(key) = *what else {
            return Err(VmError::Rule);
        };
        let object = self.object(key).ok_or(VmError::Stale)?;
        let (old, home, pages) = (object.id, object.home, object.pages);
        let handle = ObjectHandle {
            object: old,
            rights: Rights::READ,
        };
        let new = self.model.vmo_seal(handle, true, &mut unlimited())?.object;
        for page in 0..pages {
            self.commit((new, page), Perm::R)?;
            let frame = self.backing.remove(&(old, page)).ok_or(VmError::Range)?;
            self.backing.insert((new, page), frame);
            if let Some(value) = self.values.remove(&(old, page)) {
                self.values.insert((new, page), value);
            }
        }
        self.model.vmo_destroy(old)?;
        self.objects.push(Object {
            key: None,
            id: new,
            home,
            owner: None,
            pages,
            is_code: false,
            is_sealed: true,
            life: Life::Live,
        });
        Ok((old, new))
    }

    /// The seal of `cpu` returns with this key.
    fn name_sealed(&mut self, cpu: usize, made: (ObjectKey, Rights)) {
        let call = self.cpus[cpu].call.as_ref();
        let born = call.and_then(|call| call.born.first().copied());
        let mut objects = self.objects.iter_mut();
        let object = born.and_then(|born| objects.find(|o| o.id == born.1 && o.key.is_none()));
        let rights = Rights::READ.union(Rights::MAP_READ);
        match object {
            Some(object) if made.1 == rights.union(Rights::EXECUTE) => object.key = Some(made.0),
            _ => self.blame(|| format!("CPU {cpu}: {made:?} is the seal of nothing")),
        }
        self.cpus[cpu].sealed = Some(made);
    }

    /// The step of a copy in which its next page is settled.
    fn copy_step(
        &mut self,
        cpu: usize,
        call: &mut Call,
        (space, span, access): (SpaceKey, Span, Access),
    ) {
        let (page, part) = part_of(span, call.copied);
        match self.ask_model(&What::Fault(space, page, access)) {
            Ok(event @ 0..2) => call.answer = Some(Ok((part.0 - span.0) * 8 + 1 + event)),
            Ok(found) => {
                self.judge_effect(cpu, &What::Fault(space, page, access), Ok(found));
                if self.check_page(cpu, space, page, found == 3) {
                    let leaves = self.revoke(space.place(), (page, page + PAGE));
                    call.leaves.push(leaves);
                }
            }
            Err(error) => call.answer = Some(Err(error)),
        }
    }

    fn compare_value(&mut self, cpu: usize, page: u64, key: (ObjectId, u64), value: u64) {
        let wanted = self.value_of(key);
        if value != wanted {
            self.blame(|| format!("CPU {cpu}: {page:#x} has value {value}, reference {wanted}"));
        }
    }

    /// Every translation in a range of the tables: the table, the entry and what a TLB would keep.
    fn installed(&self, place: usize, span: Span) -> Vec<(usize, usize, Cached)> {
        let mut found = Vec::new();
        let mut tables = vec![(&self.tops[place], usize::MAX, 0, ROOT)];
        while let Some((entries, table, base, width)) = tables.pop() {
            let first = (span.0.max(base) - base) / width;
            let last = (span.1.min(base + width * entries.len() as u64) - base).div_ceil(width);
            for index in first..last {
                let page = base + index * width;
                match entries[index as usize] {
                    Entry::Table(below) => {
                        tables.push((&self.tables[below], below, page, width / FANOUT as u64));
                    }
                    Entry::Page(frame, perm, revoked) => {
                        let entry = Cached {
                            place,
                            page,
                            frame,
                            perm,
                            revoked,
                        };
                        found.push((table, index as usize, entry));
                    }
                    Entry::Empty | Entry::Poison => {}
                }
            }
        }
        found
    }

    /// Every CPU has used every page that is there, and remembers its leaf table.
    fn warm(&mut self, place: usize) {
        for (table, _, entry) in self.installed(place, (0, USER_END)) {
            for cpu in &mut self.cpus {
                cpu.tlb.push(entry);
                cpu.near.push((place, entry.page & !(LEAF - 1), table));
            }
        }
    }

    /// The reference has changed this range. Mark what it does not have any more.
    fn revoke(&mut self, place: usize, span: Span) -> (usize, Span, u64) {
        self.clock += 1;
        let now = Some(self.clock);
        for (table, index, entry) in self.installed(place, span) {
            if entry.revoked.is_none() && !self.is_valid(&entry) {
                self.tables[table][index] = Entry::Page(entry.frame, entry.perm, now);
            }
        }
        for cpu in 0..self.cpus.len() {
            for at in 0..self.cpus[cpu].tlb.len() {
                let entry = self.cpus[cpu].tlb[at];
                let here = entry.place == place && contains(span, entry.page);
                if here && entry.revoked.is_none() && !self.is_valid(&entry) {
                    self.cpus[cpu].tlb[at].revoked = now;
                }
            }
        }
        (place, span, self.clock)
    }

    /// CPU `cpu` is about to do a step. Say whose turn it is.
    fn take_turn(&mut self, cpu: usize, point: &str, masked: bool) {
        self.cpus[cpu].masked = masked;
        let done = self.cpus[cpu].done;
        let Some(turns) = self.turns.as_mut().filter(|turns| turns.now == cpu) else {
            return;
        };
        let waits = match point {
            // The other one answers without its turn, but not with interrupts masked. Without an
            // answer to wait for, this one waits until a program has left, which takes a turn.
            "vm_shootdown" => self.cpus[1 - cpu].masked || self.cpus[cpu].waits == 0,
            "irq_spin_wait" | "vm_idle" => true,
            _ => false,
        };
        if turns.each || done || waits {
            turns.each = true;
            turns.now = 1 - cpu;
        } else if cpu == 0 && turns.left == 0 {
            turns.now = 1;
            self.count("stopped");
        } else if cpu == 0 {
            turns.left -= 1;
        } else if turns.gives == Some(point) {
            // CPU 0 does not stop a second time.
            (turns.gives, turns.now, turns.left) = (None, 0, u64::MAX);
            let goes_on = self.cpus[0].call.is_some();
            self.count(match point {
                WITH_TABLES => "stopped with a table",
                _ if goes_on => "call from before a fork goes on",
                _ => "stopped before it lets go",
            });
        }
    }

    fn begin(&mut self, cpu: usize, what: What) {
        let late = self.is_dead(&what);
        self.begun += 1;
        if let What::LetGo(space) = what {
            // From here on the others can come before it returns.
            let held = self.cpus[cpu].holds.take();
            if held.is_none_or(|(held, _)| held != space) {
                self.blame(|| format!("CPU {cpu} lets go of {space:x?} and has {held:x?}"));
            }
        }
        let held = self.is_held(&what);
        if held {
            self.count("call on a space that stands still");
        }
        let (mut company, mut rival) = (held, false);
        let ended = |what: &What| match *what {
            What::DestroyObject(key) => Some(key),
            _ => None,
        };
        for call in self.cpus.iter_mut().filter_map(|cpu| cpu.call.as_mut()) {
            company = true;
            call.company = true;
            let same = ended(&what).is_some() && ended(&call.what) == ended(&what);
            rival |= same;
            call.rival |= same;
        }
        // Each word that it writes is a new one. The other bytes belong to no word.
        let (span, writes) = what.bytes().unwrap_or_default();
        let mut bytes = vec![if writes { 0xEE } else { 0 }; (span.1 - span.0) as usize];
        for page in (span.0 & !(PAGE - 1)..span.1)
            .step_by(PAGE as usize)
            .filter(|_| writes)
        {
            self.stored += 1;
            for (address, byte) in (page..).zip(self.stored.to_le_bytes()) {
                if contains(span, address) {
                    bytes[(address - span.0) as usize] = byte;
                }
            }
        }
        let (mut owed, mut barred, mut inner) = (Vec::new(), Vec::new(), Vec::new());
        if let What::Discard(area, span) = what {
            inner.extend(self.inside(area, span));
            for m in self.own(area, span) {
                barred.extend(self.keeps(m).map(|_| m.origin_gen));
                let there = self.backing.range((m.object, 0)..(m.object, u64::MAX));
                let there = there.map(|(&key, _)| {
                    (
                        m.start.wrapping_sub(m.offset).wrapping_add(key.1 * PAGE),
                        key,
                    )
                });
                let part = (span.0.max(m.start), span.1.min(m.end));
                owed.extend(there.filter(|&(page, _)| contains(part, page)));
            }
        }
        let rules = match what {
            What::Seal(_) => self.refusals(&what),
            _ => Vec::new(),
        };
        self.cpus[cpu].cleared = false;
        self.cpus[cpu].copied = None;
        self.cpus[cpu].call = Some(Call {
            what,
            late,
            company,
            rival,
            visited: false,
            answer: None,
            removed: 0,
            leaves: Vec::new(),
            born: Vec::new(),
            areas: Vec::new(),
            copied: 0,
            bytes,
            rules,
            reach: BTreeSet::new(),
            owed,
            barred,
            inner,
        });
        self.follow_discards();
    }

    fn ask_model(&mut self, what: &What) -> Answer {
        let alloc = &mut unlimited();
        match *what {
            What::Map(area, request) => {
                let area = self.area(area).ok_or(VmError::Stale)?;
                let object = self.object(request.object);
                let region = self.regions.iter().rev().find(|r| r.0 == request.region);
                let handle = ObjectHandle {
                    object: object.ok_or(VmError::Stale)?.id,
                    rights: request.rights,
                };
                let request = MapRequest {
                    start: request.start,
                    len: request.len,
                    offset: request.offset,
                    perm: request.perm,
                    sharing: Sharing::Shared,
                    region: region.ok_or(VmError::Stale)?.1,
                };
                let mapped = self.model.vm_map(area, handle, request, alloc);
                mapped.map(|_| 0)
            }
            What::Unmap(area, (start, end)) => {
                let area = self.area(area).ok_or(VmError::Stale)?;
                let unmapped = self.model.vm_unmap(area, start, end - start, alloc);
                unmapped.map(|()| 0)
            }
            What::Protect(area, (start, end), perm) => {
                let area = self.area(area).ok_or(VmError::Stale)?;
                let before = self.model.mappings().count();
                let changed = self.model.vm_protect(area, start, end - start, perm, alloc);
                let after = self.model.mappings().count();
                if before < after {
                    self.count("protect that splits");
                } else if after < before {
                    self.count("protect that joins");
                }
                changed.map(|count| count as u64)
            }
            What::Fault(space, addr, access) => {
                let space = self.space(space).ok_or(VmError::Stale)?.1;
                let found = self.mapped(space, addr & !(PAGE - 1));
                let key = found.map(|(mapping, number)| (mapping.object, number));
                let had = key.is_some_and(|key| self.backing.contains_key(&key));
                Ok(match self.model.fault(space, addr, access, alloc)? {
                    // It calls a copy committed too.
                    vm::Resolved::Mapped { committed, .. } => 2 + u64::from(committed && !had),
                    vm::Resolved::Event(vm::FaultEvent::NoMapping) => 0,
                    _ => 1,
                })
            }
            What::CloseRegion(key) => {
                let region = self.regions.iter().rev().find(|r| r.0 == key);
                let region = region.ok_or(VmError::Stale)?.1;
                self.model.region_close(region).map(|left| left as u64)
            }
            What::DestroySpace(space) => {
                let space = self.space(space).ok_or(VmError::Stale)?.1;
                self.model.space_destroy(space).map(|()| 0)
            }
            What::DestroyObject(key) => {
                let object = self.object(key).ok_or(VmError::Stale)?.id;
                self.model.vmo_destroy(object)?;
                self.backing.retain(|key, _| key.0 != object);
                self.values.retain(|key, _| key.0 != object);
                Ok(0)
            }
            What::Discard(area, span) => {
                let rules = self.bars(area, span);
                rules.first().map_or(Ok(0), |rule| Err(*rule))
            }
            // The answer is what the reference calls it. See `step`.
            What::MakeArea(area, (start, end), rights) => {
                let area = self.area(area).ok_or(VmError::Stale)?;
                let made = self
                    .model
                    .area_create(area, start, end - start, rights, alloc);
                made.map(|made| made.0 as u64)
            }
            What::EndArea(area, inner) => {
                let area = self.area(area).ok_or(VmError::Stale)?;
                let inner = self.area(inner).ok_or(VmError::Stale)?;
                self.model.area_destroy(area, inner).map(|()| 0)
            }
            // The reference has only one CPU, which does nothing between the calls of a fork.
            What::Hold(_) | What::LetGo(_) => Ok(0),
            // See `fork`, `copy_step`, `copies` and `seal`.
            What::Fork(..) | What::Copy(..) | What::Load(..) | What::Seal(_) => Ok(0),
        }
    }

    /// The reference makes the same areas and mappings in a new space, with a copy of each private
    /// object. The copy is at home where the object is.
    fn fork(
        &mut self,
        (space, region): (SpaceKey, RegionKey),
        child: SpaceKey,
    ) -> Result<Copies, VmError> {
        if self.is_dead(&What::Fork(space, region)) {
            return Err(VmError::Stale);
        }
        let alloc = &mut unlimited();
        let &(_, parent, whole, _) = self.space(space).ok_or(VmError::Stale)?;
        let region = self.regions.iter().rev().find(|r| r.0 == region);
        let region = region.ok_or(VmError::Stale)?.1;
        let mappings = self.model.mappings().map(|(_, mapping)| *mapping);
        let mappings: Vec<_> = mappings.filter(|m| m.space == parent).collect();
        let (start, end) = self.ends;
        let (id, area) = self.model.space_create(region, start, end, alloc)?;
        self.spaces.push((child, id, area, Life::Live));
        let mut copies = vec![(whole, area)];
        let copy_of = |copies: &[(AreaId, AreaId)], id: AreaId| {
            let copy = copies.iter().find(|pair| pair.0 == id);
            copy.map(|pair| pair.1).ok_or(VmError::Stale)
        };
        // An area comes after the one in which it was made.
        let areas = self.model.areas().filter(|(_, a)| a.space == parent);
        let areas: Vec<_> = areas.map(|(id, a)| (id, *a)).collect();
        for (id, a) in areas {
            if let Some(around) = a.parent {
                let around = copy_of(&copies, around)?;
                let len = a.end - a.start;
                let copy = self
                    .model
                    .area_create(around, a.start, len, a.rights, alloc)?;
                copies.push((id, copy));
            }
        }
        let mut born: Vec<(ObjectId, ObjectId)> = Vec::new();
        for m in mappings {
            let known = born.iter().find(|pair| pair.0 == m.object);
            let object = if let Some(pair) = known {
                pair.1
            } else if self.is_private(m.object) {
                let source = self.objects.iter().find(|object| object.id == m.object);
                let source = source.ok_or(VmError::Stale)?;
                let (home, pages) = (source.home, source.pages);
                let handle = ObjectHandle {
                    object: m.object,
                    rights: Rights::READ,
                };
                let id = self.model.vmo_clone(handle, home, alloc)?.object;
                self.objects.push(Object {
                    key: None,
                    id,
                    home,
                    owner: Some(child),
                    pages,
                    is_code: false,
                    is_sealed: false,
                    life: Life::Live,
                });
                born.push((m.object, id));
                id
            } else {
                m.object
            };
            let handle = ObjectHandle {
                object,
                rights: m.ceiling,
            };
            let request = MapRequest {
                start: m.start,
                len: m.end - m.start,
                offset: m.offset,
                perm: m.perm,
                sharing: Sharing::Shared,
                region,
            };
            let area = copy_of(&copies, m.area)?;
            self.model.vm_map_copy(area, handle, request, &m, alloc)?;
        }
        for &(old, new) in &born {
            let same = |key: ObjectId| (key == old).then_some(new);
            let backing = self.backing.iter();
            let backing: Vec<_> = backing
                .filter_map(|(key, frame)| Some(((same(key.0)?, key.1), *frame)))
                .collect();
            self.backing.extend(backing);
            let values = self.values.iter();
            let values: Vec<_> = values
                .filter_map(|(key, value)| Some(((same(key.0)?, key.1), *value)))
                .collect();
            self.values.extend(values);
        }
        Ok((copies, born))
    }

    /// `cpu` gets the key of the area that it has made.
    fn name_area(&mut self, cpu: usize, key: AreaKey) {
        let call = self.cpus[cpu].call.as_ref();
        let made = call.and_then(|call| call.areas.first().copied());
        let is_known = self.areas.iter().any(|area| area.0 == key);
        match made {
            Some((made, _)) if !is_known => self.areas.push((key, made)),
            _ => self.blame(|| format!("CPU {cpu}: {key:x?} is a new area, for {made:?}")),
        }
        self.cpus[cpu].area = Some(key);
    }

    /// The fork of `cpu` returns. Every key that somebody has by now names the copy of its area, or
    /// nothing if that was not there in the moment of the fork.
    fn name_copies(&mut self, cpu: usize, old: SpaceKey, forked: Forked) {
        let call = self.cpus[cpu].call.as_ref();
        let copies = call.map_or(Vec::new(), |call| call.areas.clone());
        let known = self.areas.iter().filter(|area| area.0.space() == old);
        let known: Vec<_> = known.copied().collect();
        for (key, id) in known {
            let copy = copies.iter().find(|pair| pair.0 == id).map(|pair| pair.1);
            match (forked.area(key), copy) {
                (Some(key), Some(copy)) => self.areas.push((key, copy)),
                // The reference has no area with this name.
                (Some(key), None) => self.areas.push((key, AreaId(usize::MAX))),
                (None, None) => {}
                (None, Some(copy)) => {
                    self.blame(|| format!("CPU {cpu}: {key:x?} has no copy, and it is {copy:?}"));
                }
            }
        }
        self.cpus[cpu].copies = Some(forked);
    }

    /// The fork of `cpu` returns with these objects.
    fn name_objects(&mut self, cpu: usize, space: SpaceKey, objects: &[(ObjectKey, ObjectKey)]) {
        let call = self.cpus[cpu].call.as_ref();
        let born = call.map_or(Vec::new(), |call| call.born.clone());
        for (old, new) in objects {
            let old = self.object(*old).map(|object| object.id);
            let copy = born.iter().find(|pair| Some(pair.0) == old);
            let copy = copy.and_then(|pair| self.objects.iter_mut().find(|o| o.id == pair.1));
            match copy {
                Some(copy) if copy.key.is_none() => copy.key = Some(*new),
                _ => self.blame(|| format!("CPU {cpu}: {new:?} is a copy of nothing")),
            }
        }
        if objects.len() != born.len() {
            self.blame(|| format!("CPU {cpu}: {objects:?}, reference {born:?}"));
        }
        self.cpus[cpu].forked = Some((space, objects.iter().map(|pair| pair.1).collect()));
    }

    fn live(&mut self, what: &What, now: Life) {
        match what {
            What::CloseRegion(key) => {
                let mut regions = self.regions.iter_mut().rev();
                regions.find(|r| r.0 == *key).expect("made here").2 = now;
            }
            What::DestroySpace(key) => {
                let mut spaces = self.spaces.iter_mut().rev();
                spaces.find(|s| s.0 == *key).expect("made here").3 = now;
            }
            What::DestroyObject(key) | What::Seal(key) => {
                let mut objects = self.objects.iter_mut().rev();
                let object = objects.find(|o| o.key == Some(*key));
                object.expect("made here").life = now;
            }
            _ => {}
        }
    }

    fn step(&mut self, cpu: usize, step: Step) {
        let Some(mut call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu}: {step:x?} without a call"));
        };
        match step {
            Step::Forked { child } => {
                let made = match call.what {
                    What::Fork(space, region) if call.answer.is_none() => {
                        let made = self.fork((space, region), child);
                        call.leaves.push(self.revoke(space.place(), self.ends));
                        made
                    }
                    _ => Err(VmError::Rule),
                };
                match made {
                    Ok(copies) => (call.areas, call.born) = copies,
                    Err(error) => {
                        self.blame(|| format!("CPU {cpu}: {:x?} forks, {error:?}", call.what));
                    }
                }
                if let Some((_, is_forked)) = &mut self.cpus[cpu].holds {
                    *is_forked = true;
                }
                call.answer = Some(Ok(0));
            }
            // What a fork does to its new space before that, nobody else can see.
            _ if matches!(call.what, What::Fork(..)) => {}
            Step::Closed => {
                self.live(&call.what, Life::Closing);
                if let What::DestroyObject(key) = call.what {
                    // Its pages go one after the other from here on, and nobody reaches one of them. So
                    // the reference has none any more.
                    let id = self.object(key).map(|object| object.id);
                    let has = self.backing.iter().filter(|(at, _)| Some(at.0) == id);
                    let pages = has.map(|(_, &page)| page).collect();
                    self.leaving.insert(key, pages);
                    let gone = self.ask_model(&call.what);
                    if gone != Ok(0) {
                        self.blame(|| {
                            format!("CPU {cpu}: {:x?} begins, reference {gone:?}", call.what)
                        });
                    }
                }
                if matches!(call.what, What::Seal(_)) {
                    let sealed = self.seal(&call.what);
                    call.born.extend(sealed.ok());
                    call.answer = Some(sealed.map(|_| 0));
                }
            }
            Step::Removed { space, start, end } => {
                let id = self.space(space).map(|space| space.1);
                let meets = |m: &vm::Mapping| Some(m.space) == id && m.start < end && start < m.end;
                let met = self.model.mappings().filter(|(_, m)| meets(m));
                let met = met.map(|(id, m)| (id, m.region, (m.start, m.end) == (start, end)));
                let met: Vec<_> = met.collect();
                // The end of a region leaves the mappings of every other one alone, and that of a space
                // leaves the next space in its place alone.
                let own = match call.what {
                    What::CloseRegion(key) => {
                        let region = self.regions.iter().rev().find(|r| r.0 == key);
                        region.is_some_and(|region| met.iter().all(|m| m.1 == region.1))
                    }
                    What::DestroySpace(key) => key == space,
                    _ => true,
                };
                // It goes as a whole, whatever its area allows.
                let is_whole = met
                    .iter()
                    .all(|m| m.2 && self.model.mapping_end(m.0).is_ok());
                if !is_whole || !own {
                    self.blame(|| format!("CPU {cpu}: {step:x?}, reference {met:?}"));
                }
                self.judge_change(cpu, space, false);
                call.removed += met.len() as u64;
                let work = &mut self.cpus[cpu].work;
                work.mappings += met.len();
                work.records += met.len();
                let leaves = self.revoke(space.place(), (start, end));
                call.leaves.push(leaves);
            }
            Step::Discarded { object, page } => self.discarded(cpu, &call, (object, page)),
            Step::Answer if call.answer.is_some() => {
                if self.slip != Slip::TwoSteps {
                    self.blame(|| format!("CPU {cpu}: {:x?} took effect twice", call.what));
                }
            }
            Step::Answer if let What::Copy(space, span, access) = call.what => {
                self.copy_step(cpu, &mut call, (space, span, access));
            }
            // The reference has done all of this at its beginning.
            Step::Answer if let What::DestroyObject(key) = call.what => {
                // Of all the CPUs that end it, one gets to its last step.
                let life = self.life_of_object(key);
                if life != Life::Closing {
                    self.blame(|| format!("CPU {cpu}: {key:x?} ends, and it is {life:?}"));
                }
                // One of them could still have some in hand. The next object in this place can have
                // another home, and that would get the refund.
                let left = self.leaving.remove(&key).unwrap_or_default();
                if !left.is_empty() {
                    self.blame(|| format!("CPU {cpu}: {key:x?} ends without its pages {left:x?}"));
                }
                self.live(&call.what, Life::Gone);
                call.answer = Some(Ok(0));
            }
            Step::Answer => {
                if let What::Discard(area, span) = call.what {
                    call.rules = self.bars(area, span);
                }
                let ends = match call.what {
                    What::EndArea(_, inner) => self.span_of(inner),
                    _ => None,
                };
                let broken = self.breaks_ownership(&call.what);
                let mut answer = self.ask_model(&call.what);
                if answer.is_ok() && broken != (false, false) {
                    self.blame(|| format!("CPU {cpu}: {:x?} breaks {broken:?}", call.what));
                }
                self.judge_effect(cpu, &call.what, answer);
                match call.what {
                    // Its object can have gone since. Then two rules refuse it.
                    What::Map(area, request)
                        if answer == Err(VmError::Stale) && self.shape(area).is_some() =>
                    {
                        let range = (request.start, request.start + request.len);
                        let mapped = self.meets(area.space(), range).next().is_some();
                        if mapped || self.inside(area, range).next().is_some() {
                            answer = Err(VmError::Overlap);
                        }
                    }
                    What::Unmap(area, span) if answer.is_ok() => {
                        let leaves = self.revoke(area.space().place(), span);
                        call.leaves.push(leaves);
                    }
                    What::EndArea(area, _) if let (Ok(_), Some(span)) = (answer, ends) => {
                        let leaves = self.revoke(area.space().place(), span);
                        call.leaves.push(leaves);
                    }
                    What::MakeArea(..) => {
                        let made = answer.map(|id| AreaId(id as usize));
                        call.areas.extend(made.ok().map(|id| (id, id)));
                        answer = made.map(|_| 0);
                    }
                    // Without a mapping there it promises nothing.
                    What::Protect(area, span, _) if matches!(answer, Ok(1..)) => {
                        let leaves = self.revoke(area.space().place(), span);
                        call.leaves.push(leaves);
                    }
                    What::Fault(space, addr, _) if matches!(answer, Ok(2..)) => {
                        let page = addr & !(PAGE - 1);
                        if self.check_page(cpu, space, page, answer == Ok(3)) {
                            // Nobody has a translation to the page before that.
                            let leaves = self.revoke(space.place(), (page, page + PAGE));
                            call.leaves.push(leaves);
                        }
                    }
                    _ => {}
                }
                if answer.is_ok() {
                    self.live(&call.what, Life::Gone);
                }
                call.answer = Some(match call.what {
                    What::CloseRegion(_) => answer.map(|left| left + call.removed),
                    _ => answer,
                });
            }
        }
        self.cpus[cpu].call = Some(call);
        self.follow_discards();
    }

    /// The fault has installed the one page that the object has there, or now has a copy of it there.
    /// The answer is whether it is a copy.
    fn check_page(&mut self, cpu: usize, space: SpaceKey, page: u64, first: bool) -> bool {
        let installed = self.cpus[cpu].installed.take();
        let copied = self.cpus[cpu].copied.take();
        let space = self.space(space).map(|space| space.1);
        let found = space.and_then(|space| self.mapped(space, page));
        let key = found.map(|(mapping, number)| (mapping.object, number));
        let had = key.and_then(|key| self.backing(key));
        let is_copy = !first && had.is_some() && copied == had.zip(installed);
        if let (true, Some(key), Some(frame)) = (first && had.is_none() || is_copy, key, installed)
        {
            self.backing.insert(key, frame);
        } else if first || had.is_none() || had != installed {
            self.blame(|| {
                format!("CPU {cpu}: page {page:#x} got {installed:?}, had {had:?}, first {first}")
            });
        }
        if let (Some(key), Some(frame)) = (key, installed) {
            self.compare_value(cpu, page, key, self.pages[frame].1);
        }
        is_copy
    }

    /// What the call of `cpu` writes, or has read.
    fn bytes_of(&self, cpu: usize) -> Vec<u8> {
        let call = self.cpus[cpu].call.as_ref();
        call.map_or(Vec::new(), |call| call.bytes.clone())
    }

    /// Whether a fork of this space can lack a place.
    fn is_full(&self, space: SpaceKey) -> bool {
        let spaces = self.spaces.iter().filter(|space| space.3 != Life::Gone);
        let objects = self.objects.iter().filter(|o| o.life != Life::Gone);
        let own = objects.clone().filter(|o| o.owner == Some(space));
        spaces.count() >= PLACES.spaces || objects.count() + own.count() > self.object_places
    }

    /// The call of `cpu` has returned with `got`.
    fn end(&mut self, cpu: usize, got: Answer) {
        let Some(call) = self.cpus[cpu].call.take() else {
            return self.blame(|| format!("CPU {cpu} returns from no call"));
        };
        self.cpus[cpu].quiet = (!call.company).then_some(self.begun);
        let shape = |answer: &Answer| {
            matches!(
                answer,
                Err(VmError::Range | VmError::Rights | VmError::Rule)
            )
        };
        let right = match (&call.answer, got) {
            // The mapping that refuses it is one of those in the range.
            (Some(_), Err(error)) if matches!(call.what, What::Discard(..)) => {
                self.count("discard that is refused");
                call.rules.contains(&error)
            }
            // What is done has none of the pages that it had to take out, and nothing that refuses it.
            // The rest has to wait for another CPU.
            (None, Ok(done)) if let What::Discard(area, (start, end)) = call.what => {
                let done = start + done;
                if done < end {
                    self.count("discard that waits");
                }
                let is_clean = call.owed.iter().all(|&(page, _)| page >= done);
                let mut met = self.own(area, (start, done));
                let mut inner = self.inside(area, (start, done));
                let has_bar = met.any(|m| call.barred.contains(&m.origin_gen))
                    || inner.any(|id| call.inner.contains(&id));
                let is_open = done == start || !has_bar;
                // An area that has gone since cannot be asked any more.
                let shape = self.shape(area);
                let may = shape.is_none_or(|a| Self::forbids(a, (start, end)).is_none());
                may && is_clean && is_open && (done == end || done < end && call.company)
            }
            (None, Err(VmError::Busy)) if matches!(call.what, What::Discard(..)) => false,
            // If several rules refuse it, either may be named.
            (Some(expected), _) => {
                *expected == got
                    || matches!(call.what, What::Protect(..)) && shape(expected) && shape(&got)
            }
            // No effect tells the others that a space stands still, or that it does not any more.
            (None, Ok(_)) if matches!(call.what, What::Hold(_) | What::LetGo(_)) => true,
            // The thread has to wait until another CPU has forked the space or copied the page.
            (None, Ok(4)) if matches!(call.what, What::Fault(..)) => {
                self.count("parked");
                call.company
            }
            // The same with the bytes that it has copied before.
            (None, Ok(code)) if matches!(call.what, What::Copy(..)) && code % 8 == 4 => {
                self.count("copy that waits");
                let (span, _) = call.what.bytes().unwrap_or_default();
                call.company && code / 8 == part_of(span, call.copied).1.0 - span.0
            }
            (None, Err(error @ (VmError::Busy | VmError::Rule | VmError::Range)))
                if matches!(call.what, What::Load(..) | What::Seal(_)) =>
            {
                self.count(match (call.what, error) {
                    (What::Load(..), _) => "load that is refused",
                    (_, VmError::Range) => "seal without all pages",
                    _ => "seal that is refused",
                });
                // Another call can have the object just now. But a seal says no other rule only because
                // somebody else is there: it was so when the seal began, or it is so now, or the machine
                // has shown it a shared page. If another seal comes before it, it hears `Busy` or `Stale`.
                let is_seal = matches!(call.what, What::Seal(_));
                let may = if is_seal && error != VmError::Busy {
                    call.rules.contains(&error)
                } else {
                    call.company
                };
                may || self.refusals(&call.what).contains(&error)
            }
            (None, Ok(_) | Err(VmError::Overlap)) => false,
            (None, Err(VmError::Stale)) => {
                if !call.late && matches!(call.what, What::DestroySpace(_)) {
                    self.count("space that another call has ended");
                }
                self.is_dead(&call.what)
            }
            // Once it is closed, only another CPU that gives pages of it back can still have it.
            (None, Err(VmError::Busy))
                if let What::DestroyObject(key) = call.what
                    && self.life_of_object(key) != Life::Live =>
            {
                self.count("object that another call ends");
                if self.leaving.get(&key).is_some_and(|left| !left.is_empty()) {
                    self.count("object with pages in another hand");
                }
                call.rival
            }
            (None, Err(VmError::Busy)) => {
                self.count("busy");
                if call.visited {
                    self.count("busy with a program");
                }
                call.company
                    || call.visited
                    || self.breaks_ownership(&call.what).1
                    || self.ask_model(&call.what) == got
            }
            (None, Err(VmError::Rule)) if self.breaks_ownership(&call.what).0 => {
                self.count("object of another space");
                true
            }
            (None, Err(VmError::NoMemory)) => {
                self.count("no memory");
                // The end of something needs none, and a space needs none to stand still.
                self.short
                    && !matches!(
                        call.what,
                        What::Hold(_)
                            | What::LetGo(_)
                            | What::CloseRegion(_)
                            | What::DestroySpace(_)
                            | What::DestroyObject(_)
                            | What::Seal(_)
                            | What::Discard(..)
                    )
            }
            (None, Err(VmError::Limit)) => {
                let large = match call.what {
                    What::Map(_, r) => slots((r.start, r.start + r.len)) > MAX_LOCKED_ROOTS as u64,
                    What::MakeArea(_, span, _) => slots(span) > MAX_LOCKED_ROOTS as u64,
                    What::Unmap(area, span) | What::Protect(area, span, _) => {
                        let met = self.meets(area.space(), span);
                        let met = met.fold(span, |all, m| (all.0.min(m.start), all.1.max(m.end)));
                        call.company || slots(met) > MAX_LOCKED_ROOTS as u64
                    }
                    What::Fork(space, _) => call.company || self.is_full(space),
                    _ => false,
                };
                self.count(match call.what {
                    What::Fork(..) => "fork without a place",
                    _ if large => "too many root slots",
                    What::MakeArea(..) => "too many areas",
                    _ => "too many mappings",
                });
                // The core does not mark the moment of its count, so the reference is asked only now. Another
                // CPU could have made room since, but no campaign is likely to fill a space.
                large || self.ask_model(&call.what) == got
            }
            (None, Err(_)) => {
                let expected = self.ask_model(&call.what);
                expected == got || expected == Err(VmError::Stale)
            }
        };
        // What was gone before the call began will not come back. So nobody has to wait for it.
        let waits = got == Err(VmError::Busy)
            && matches!(
                call.what,
                What::Load(..) | What::Seal(_) | What::DestroyObject(_)
            );
        if !right || (call.late && (got.is_ok() || waits)) {
            let state = (call.late, call.company, call.answer);
            self.blame(|| {
                format!(
                    "CPU {cpu}: {:x?} gave {got:?}, late, company and reference {state:?}",
                    call.what
                )
            });
        }
        if got.is_ok() {
            self.live(&call.what, Life::Gone);
        }
        // What was revoked there up to its own moment is out of reach now.
        for (place, span, when) in call.leaves {
            let old = |entry: &Cached| entry.revoked.is_some_and(|revoked| revoked <= when);
            let tables = self.installed(place, span).into_iter();
            let mut left = tables.map(|(.., entry)| entry).find(old);
            for cpu in &self.cpus {
                let mut here = cpu
                    .tlb
                    .iter()
                    .filter(|e| e.place == place && contains(span, e.page));
                left = left.or_else(|| here.find(|entry| old(entry)).copied());
            }
            if let Some(entry) = left {
                self.blame(|| format!("CPU {cpu} returns, and one still reaches {entry:x?}"));
            }
        }
    }
}

thread_local! {
    /// The virtual CPU that this thread is.
    static CPU: Cell<usize> = const { Cell::new(0) };
}

/// The simulated machine: the page tables that [`Spaces`] writes in its memory, and beside them the
/// same tables as the judge reads them.
pub struct Board {
    spaces: Spaces<Port, Vec<Space>>,
    /// The same machine.
    port: Port,
}

#[derive(Clone)]
struct Port(Arc<Ram>);

impl Deref for Port {
    type Target = Ram;
    fn deref(&self) -> &Ram {
        &self.0
    }
}

/// Memory with a pool, and the CPUs.
struct Ram {
    /// What is in each page, once it has been taken.
    words: Vec<OnceLock<Box<Words>>>,
    records: Vec<AtomicU64>,
    sealed: Sealed,
    world: Mutex<World>,
}

/// Entries of the simulated machine have the address where both architectures have it.
const VALID: u64 = 1;
const WRITES: u64 = 2;
const RUNS: u64 = 4;
const ADDRESS: u64 = 0x000F_FFFF_FFFF_F000;
/// Where the pool begins.
const POOL: u64 = 1 << 20;
/// All of a space.
const ALL: Span = (0, u64::MAX);

impl Ram {
    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().expect("a virtual CPU panicked")
    }
}

impl Port {
    fn word(&self, page: PageNumber, index: usize) -> &AtomicU64 {
        &self.words(page)[index]
    }

    fn wait_for_answers(&self, cpu: usize, pause: &mut dyn FnMut()) {
        loop {
            let world = self.world();
            if world.cpus[cpu].waits == 0 || world.fault.is_some() {
                break;
            }
            drop(world);
            pause();
        }
    }

    /// An entry as the judge has it. One that has been cleared is empty there.
    fn shows(&self, table: PageNumber, index: usize) -> Option<Entry> {
        let entry = self.word(table, index).load(SeqCst);
        if entry & VALID == 0 {
            return Some(Entry::Empty);
        }
        let page = self.page_at(entry & ADDRESS)?;
        // A page of code is not in the pool, so it is no table.
        let world = self.world();
        let is_table = (world.tables.get(page.0 as usize)).is_some_and(|table| is_used(table));
        drop(world);
        let perm = match (entry & WRITES != 0, entry & RUNS != 0) {
            (writes, false) => [Perm::R, Perm::RW][usize::from(writes)],
            (false, true) => Perm::RX,
            (true, true) => return None,
        };
        let page = page.0 as usize;
        Some(match is_table {
            true => Entry::Table(page),
            false => Entry::Page(page, perm, None),
        })
    }
}

impl Machine for Port {
    fn pages(&self) -> u32 {
        self.records.len() as u32 - self.code()
    }

    fn code(&self) -> u32 {
        CODE as u32
    }

    fn record(&self, page: PageNumber) -> &AtomicU64 {
        &self.records[page.0 as usize]
    }

    fn take(&self) -> Option<PageNumber> {
        let mut world = self.world();
        let Some(page) = world.pool.pop() else {
            world.blame(|| "the pool is empty before its limit".to_owned());
            return None;
        };
        world.taken = page;
        // It is a page of zeros because somebody has written them.
        world.judge_kernel_write(CPU.get(), page);
        world.pages[page].1 = 0;
        if let Some(words) = self.words[page].get() {
            words.iter().for_each(|word| word.store(0, SeqCst));
        }
        Some(PageNumber(page as u32))
    }

    fn give(&self, page: PageNumber) {
        let mut world = self.world();
        let page = page.0 as usize;
        let reaches = |cpu: &Processor| {
            let table = cpu.near.iter().any(|near| near.2 == page);
            table || cpu.tlb.iter().any(|entry| entry.frame == page)
        };
        let cpu = world.cpus.iter().position(reaches);
        if let Some(cpu) = cpu.filter(|_| world.whole) {
            world.blame(|| format!("page {page:x} goes to the pool, and CPU {cpu} reaches it"));
        }
        for cpu in 0..world.cpus.len() {
            world.judge_kernel_write(cpu, page);
        }
        world.pool.push(page);
    }

    fn address(&self, page: PageNumber) -> u64 {
        POOL + u64::from(page.0) * PAGE
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        let number = address.checked_sub(POOL)? / PAGE;
        (number < self.records.len() as u64).then_some(PageNumber(number as u32))
    }

    fn words(&self, page: PageNumber) -> &Words {
        let empty = || Box::new([const { AtomicU64::new(0) }; FANOUT]);
        self.words[page.0 as usize].get_or_init(empty)
    }

    fn publish(&self) {}

    fn leaf(&self, address: u64, perm: mmu::Perm) -> u64 {
        address
            | VALID
            | match perm {
                mmu::Perm::ReadWrite => WRITES,
                mmu::Perm::ReadExec => RUNS,
                mmu::Perm::Read | mmu::Perm::None => 0,
            }
    }

    fn table(&self, address: u64) -> u64 {
        address | VALID | WRITES
    }

    fn furnish(&self, top: PageNumber) {
        self.word(top, FANOUT - 1).store(VALID, SeqCst);
    }

    fn own_entries(&self) -> usize {
        ROOTS
    }

    fn read(&self, page: PageNumber, at: usize, into: &mut [u8]) {
        let word = self.world().pages[page.0 as usize].1.to_le_bytes();
        for (at, into) in (at..).zip(into) {
            *into = word.get(at).copied().unwrap_or(0);
        }
    }

    fn write(&self, page: PageNumber, at: usize, from: &[u8]) {
        let mut world = self.world();
        world.judge_kernel_write(CPU.get(), page.0 as usize);
        let value = &mut world.pages[page.0 as usize].1;
        let mut word = value.to_le_bytes();
        for (at, from) in word.iter_mut().skip(at).zip(from) {
            *at = *from;
        }
        *value = u64::from_le_bytes(word);
    }

    fn sealed(&self) -> &Sealed {
        &self.sealed
    }

    fn seal(&self, page: PageNumber) {
        let mut world = self.world();
        let page = page.0 as usize;
        let user = world
            .cpus
            .iter()
            .position(|cpu| cpu.tlb.iter().any(|e| e.frame == page));
        if let Some(cpu) = user {
            world.blame(|| format!("page {page:x} is sealed, and CPU {cpu} uses it"));
        }
        if world.slip != Slip::NoPublish {
            world.fetched[page] = world.pages[page].1;
        }
        if world.slip != Slip::KernelWrites {
            world.change_kernel(page, true);
        }
    }

    fn unseal(&self, page: PageNumber) {
        let mut world = self.world();
        if world.slip != Slip::StaysSealed {
            world.change_kernel(page.0 as usize, false);
        }
    }

    fn drop_kernel_translations(&self, cpu: usize, pause: &mut dyn FnMut()) {
        {
            let mut world = self.world();
            world.count("flush for sealed pages");
            world.forget(cpu, KERNEL, ALL);
            for other in (0..world.cpus.len()).filter(|&other| other != cpu) {
                if world.alone {
                    world.forget(other, KERNEL, ALL);
                } else if world.slip == Slip::LateSealFlush {
                    world.cpus[other].asked.push((NOBODY, KERNEL, ALL));
                } else if world.slip != Slip::NoSealFlush {
                    world.cpus[other].asked.push((cpu, KERNEL, ALL));
                    world.cpus[cpu].waits += 1;
                }
            }
        }
        self.wait_for_answers(cpu, pause);
    }

    fn copy(&self, from: PageNumber, to: PageNumber) {
        let mut world = self.world();
        world.judge_kernel_write(CPU.get(), to.0 as usize);
        let empty = world.slip == Slip::EmptyCopy;
        let value = world.pages[from.0 as usize].1;
        world.pages[to.0 as usize].1 = if empty { 0 } else { value };
    }

    fn say_inside(&self, _cpu: usize, _space: Option<usize>) {
        unreachable!("the programs of this lab have an address space of the judge");
    }

    fn is_visited(&self, space: usize) -> bool {
        self.world().cpus.iter().any(|cpu| cpu.is_inside(space))
    }

    fn await_exits(&self, space: usize, pause: &mut dyn FnMut()) {
        loop {
            let mut world = self.world();
            let mut inside = world.cpus.iter().filter(|cpu| cpu.is_inside(space));
            // One that has only come in is about to be told that it has to leave.
            let runs = inside.clone().any(|cpu| cpu.runs);
            if world.fault.is_some() || inside.next().is_none() {
                return;
            }
            if runs {
                return world.blame(|| "a close waits for a program".to_owned());
            }
            drop(world);
            pause();
        }
    }

    fn drop_translations(&self, cpu: usize, space: usize, pause: &mut dyn FnMut()) {
        {
            let mut world = self.world();
            let Some(range) = world.cpus[cpu].drops.take() else {
                return;
            };
            let range = if world.whole { ALL } else { range };
            world.forget(cpu, space, range);
            for other in (0..world.cpus.len()).filter(|&other| other != cpu) {
                if world.alone {
                    world.forget(other, space, range);
                } else {
                    world.cpus[other].asked.push((cpu, space, range));
                    world.cpus[cpu].waits += 1;
                }
            }
        }
        self.wait_for_answers(cpu, pause);
    }
}

/// A table of the judge.
#[derive(Clone, Copy)]
enum Place {
    Top(usize),
    Table(usize),
}

fn over(above: Above<'_, Sheet>) -> (Place, Over<'_>) {
    match above {
        Above::Top(place) => (Place::Top(place), Over::Top(place)),
        Above::Table(sheet) => (Place::Table(sheet.0), Over::Table(&mut sheet.1)),
    }
}

impl World {
    /// The kernel's own mapping of the page changes in the tables, and the CPUs keep what they have.
    fn change_kernel(&mut self, page: usize, is_sealed: bool) {
        self.clock += 1;
        let since = self.clock;
        self.kernel[page] = Kernel { is_sealed, since };
    }

    fn table(&mut self, place: Place) -> &mut Vec<Entry> {
        match place {
            Place::Top(place) => &mut self.tops[place],
            Place::Table(table) => {
                let table = &mut self.tables[table];
                if table.is_empty() {
                    table.resize(FANOUT, Entry::Poison);
                }
                table
            }
        }
    }
}

/// One of a limited number.
fn take_one(left: &mut usize) -> bool {
    let some = *left != 0;
    *left -= usize::from(some);
    some
}

impl Board {
    fn ram(&self) -> &Port {
        &self.port
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.ram().world()
    }

    /// Both have the same in this entry now.
    fn same(&self, place: Place, index: usize) {
        let table = match place {
            Place::Top(place) => {
                let root = self.spaces.root(place);
                root.and_then(|root| self.ram().page_at(root))
            }
            Place::Table(table) => Some(PageNumber(table as u32)),
        };
        let shows = table.and_then(|table| self.ram().shows(table, index));
        let mut world = self.world();
        let wanted = match world.table(place)[index] {
            Entry::Page(page, perm, _) => Entry::Page(page, perm, None),
            entry => entry,
        };
        if world.whole && shows != Some(wanted) {
            world.blame(|| format!("entry {index} is {shows:x?}, and the judge has {wanted:x?}"));
        }
    }

    /// While nobody changes anything: no entry differs, and the records are right.
    fn compare_tables(&self) {
        let (places, wanted) = {
            let world = self.world();
            if !world.whole {
                return;
            }
            let tops = (0..world.tops.len()).filter(|&at| is_used(&world.tops[at]));
            let tables = (0..world.tables.len()).filter(|&at| is_used(&world.tables[at]));
            let places = tops.map(Place::Top).chain(tables.map(Place::Table));
            let places: Vec<_> = places.collect();
            // Nothing has been refused, and no page is out of the pool without a holder.
            let memory = (0..world.pages.len()).filter(|&page| !world.is_code(page));
            let wanted = SpaceCensus {
                tables: places.len() as u32,
                memory: memory.filter(|&page| world.pages[page].0 != 0).count() as u32,
                sealed: world.kernel.iter().filter(|page| page.is_sealed).count() as u32,
                holders: world.pages.iter().map(|page| u64::from(page.0)).sum(),
                ..SpaceCensus::default()
            };
            (places, wanted)
        };
        for place in places {
            let entries = match place {
                Place::Top(_) => ROOTS,
                Place::Table(_) => FANOUT,
            };
            (0..entries).for_each(|index| self.same(place, index));
        }
        let found = self.spaces.census();
        if (SpaceCensus {
            entries: 0,
            ..found
        }) != wanted
        {
            let mut world = self.world();
            world.blame(|| format!("the records say {found:?}, and the judge {wanted:?}"));
        }
    }

    /// The CPU is about to wait for the others.
    fn before_flush<M: IrqMask>(&self, at: At<'_, M>, range: Span, point: &'static str) {
        let me = at.cpu;
        at.hook.yield_at(point);
        let mut world = self.world();
        if at.mask.is_masked() {
            world.blame(|| format!("CPU {me} waits for the others with interrupts masked"));
        }
        let cleared = std::mem::take(&mut world.cpus[me].cleared);
        let skipped = match world.slip {
            Slip::NoShootdown => true,
            Slip::IdleShootdown => !cleared,
            _ => false,
        };
        if skipped {
            return;
        }
        world.count(if cleared {
            "shootdown"
        } else {
            "shootdown without a translation of its own"
        });
        world.cpus[me].drops = Some(range);
    }
}

impl Hardware for Board {
    type Table = Sheet;
    type Frame = Page;

    fn open(&self, space: usize) -> bool {
        self.world().tops[space].fill(Entry::Empty);
        self.spaces.open(space)
    }

    fn close<M: IrqMask>(&self, at: At<'_, M>, space: usize) {
        self.before_flush(at, ALL, "vm_flush");
        {
            let mut world = self.world();
            if world.tops[space].iter().any(|entry| *entry != Entry::Empty) {
                world.blame(|| format!("the top table of place {space} is not empty"));
            }
        }
        self.spaces
            .close(at.cpu, space, &mut || at.hook.yield_at("vm_shootdown"));
        // Until here a program that was inside could walk through it. No step lies between.
        self.world().tops[space].fill(Entry::Poison);
    }

    fn is_visited<M: IrqMask>(&self, at: At<'_, M>, space: usize) -> bool {
        at.hook.yield_at("vm_visited");
        let visited = self.spaces.is_visited(space);
        if let Some(call) = self.world().cpus[at.cpu].call.as_mut() {
            call.visited = visited;
        }
        visited
    }

    fn take_table(&self) -> Option<Sheet> {
        if !take_one(&mut self.world().tables_left) {
            return None;
        }
        let own = self.spaces.take_table()?;
        let mut world = self.world();
        let table = world.taken;
        world.tables[table] = vec![Entry::Empty; FANOUT];
        Some(Sheet(table, own))
    }

    fn give_table(&self, Sheet(table, own): Sheet) {
        {
            let mut world = self.world();
            world.tables_left += 1;
            let left = world.tables[table]
                .iter()
                .any(|entry| *entry != Entry::Empty);
            if left && !world.early.remove(&table) {
                world.blame(|| format!("table {table} goes back and is not empty"));
            }
            world.tables[table] = Vec::new();
        }
        self.spaces.give_table(own);
    }

    fn take_frame(&self) -> Option<Page> {
        {
            let mut world = self.world();
            world.count("page taken");
            if !take_one(&mut world.pages_left) {
                return None;
            }
        }
        let own = self.spaces.take_page()?;
        let mut world = self.world();
        let page = world.taken;
        world.pages[page].0 = 1;
        Some(Page(page, own))
    }

    fn code(&self, which: u64) -> Option<Page> {
        let own = Hardware::code(&self.spaces, which)?;
        let mut world = self.world();
        let page = world.pages.len() - (CODE - which) as usize;
        world.pages[page].0 += 1;
        Some(Page(page, own))
    }

    fn give_frame(&self, Page(page, own): Page) -> bool {
        let last = self.spaces.give_page(own);
        let mut world = self.world();
        let me = CPU.get();
        world.cpus[me].work.pages += 1;
        let what = world.cpus[me].call.as_ref().map(|call| call.what);
        if let Some(What::DestroyObject(key)) = what
            && world.slip != Slip::LosesPages
            && let Some(left) = world.leaving.get_mut(&key)
        {
            left.remove(&page);
        }
        let (holders, is_code) = (world.pages[page].0, world.is_code(page));
        world.pages[page].0 = holders.saturating_sub(1);
        if world.whole && last != (holders == 1 && !is_code) {
            world.blame(|| format!("page {page:x} had {holders} holders, last: {last}"));
        }
        if holders > 1 || holders == 1 && is_code {
            world.judge_holders(page);
            return false;
        }
        world.count("page given back");
        let owner = world.backing.iter().find(|(_, backing)| **backing == page);
        if let Some(owner) = owner.map(|(key, _)| *key) {
            world.blame(|| format!("page {page:x} goes back, and {owner:?} still has it"));
        }
        if holders == 0 {
            world.blame(|| format!("page {page:x} goes back a second time"));
            return false;
        }
        world.judge_holders(page);
        world.pages_left += 1;
        true
    }

    fn share(&self, page: &Page) -> Page {
        let mut world = self.world();
        if world.slip != Slip::LostHolder {
            world.pages[page.0].0 += 1;
        }
        Page(page.0, self.spaces.share(&page.1))
    }

    fn is_shared(&self, page: &Page) -> bool {
        let real = self.spaces.is_shared(&page.1);
        let mut world = self.world();
        // Code counts as shared, so whoever wants to write to it gets a copy.
        let is_fixed = world.is_code(page.0) || world.kernel[page.0].is_sealed;
        let shared = world.pages[page.0].0 > 1 || is_fixed;
        if world.whole && shared != real {
            world.blame(|| format!("page {:x} is shared: {shared}, and {real}", page.0));
        }
        if shared
            && let Some(call) = world.cpus[CPU.get()].call.as_mut()
            && matches!(call.what, What::Seal(_))
        {
            call.rules.push(VmError::Rule);
        }
        shared
    }

    fn is_named(&self, page: &Page) -> bool {
        let mut world = self.world();
        let named = self.spaces.is_named(&page.1) && world.slip != Slip::Unnamed;
        if named {
            world.count("page that a table in hand names");
        }
        named
    }

    fn copy(&self, from: &Page, to: &mut Page) {
        {
            let mut world = self.world();
            let me = CPU.get();
            world.count("page copied");
            let (holders, new) = (world.pages[from.0].0, world.pages[to.0].0);
            let alone = world.cpus[me].call.as_ref().is_some_and(|c| !c.company);
            // The page can be sealed although the object could not be.
            let needless = holders == 1 && alone && !world.kernel[from.0].is_sealed;
            if holders == 0 || new != 1 || needless {
                world.blame(|| format!("CPU {me} copies {:x} with {holders} holders", from.0));
            }
            world.cpus[me].copied = Some((from.0, to.0));
        }
        self.spaces.copy(&from.1, &mut to.1);
    }

    fn read(&self, page: &Page, at: usize, into: &mut [u8]) {
        let bytes = (at as u64, (at + into.len()) as u64);
        self.world().copies(CPU.get(), page.0, bytes, false);
        if !self.spaces.read(&page.1, at, into) {
            let mut world = self.world();
            world.blame(|| format!("page {:x} has no bytes {bytes:?}", page.0));
        }
    }

    fn write(&self, page: &Page, at: usize, from: &[u8]) {
        let bytes = (at as u64, (at + from.len()) as u64);
        self.world().copies(CPU.get(), page.0, bytes, true);
        if !self.spaces.write(&page.1, at, from) {
            let mut world = self.world();
            world.blame(|| format!("page {:x} takes no bytes {bytes:?}", page.0));
        }
    }

    fn seal(&self, page: &mut Page) {
        let works = {
            let mut world = self.world();
            let left = world.seals_left;
            world.seals_left = left.saturating_sub(1);
            left != 0
        };
        if works {
            self.spaces.seal(&mut page.1);
        }
    }

    fn flush_sealed<M: IrqMask>(&self, at: At<'_, M>) {
        at.hook.yield_at("vm_flush");
        if at.mask.is_masked() {
            let mut world = self.world();
            world.blame(|| format!("CPU {} waits for the others with interrupts masked", at.cpu));
        }
        Hardware::flush_sealed(&self.spaces, at);
    }

    fn is_code(&self, page: &Page) -> bool {
        let real = self.spaces.is_code(&page.1);
        let mut world = self.world();
        if real && !world.is_code(page.0) {
            world.judge_code(page.0);
        }
        real
    }

    fn reclaim<M: IrqMask>(&self, at: At<'_, M>) {
        if at.mask.is_masked() {
            let mut world = self.world();
            world.blame(|| format!("CPU {} can wait here with interrupts masked", at.cpu));
        }
        let is_skipped = {
            let mut world = self.world();
            let late = world.slip == Slip::LateReclaim;
            let cpu = &mut world.cpus[at.cpu];
            let what = cpu.call.as_ref().map(|call| call.what);
            let ends_object = matches!(what, Some(What::DestroyObject(_)));
            if ends_object {
                cpu.work.pause();
            }
            cpu.work.reclaims += 1;
            late && !ends_object
        };
        if !is_skipped {
            Hardware::reclaim(&self.spaces, at);
        }
    }

    fn link(&self, above: Above<'_, Sheet>, index: usize, below: &mut Sheet) {
        let (place, above) = over(above);
        {
            let mut world = self.world();
            let new = Entry::Table(below.0);
            let old = std::mem::replace(&mut world.table(place)[index], new);
            if old != Entry::Empty {
                world.blame(|| format!("entry {index} was {old:?} and becomes {new:?}"));
            }
        }
        self.spaces.link(above, index, &mut below.1);
        self.same(place, index);
    }

    fn unlink(&self, above: Above<'_, Sheet>, index: usize, below: &mut Sheet) {
        let (place, above) = over(above);
        {
            let mut world = self.world();
            let old = std::mem::replace(&mut world.table(place)[index], Entry::Empty);
            if old != Entry::Table(below.0) {
                world.blame(|| format!("entry {index} was {old:?} and not table {}", below.0));
            }
            world.cpus[CPU.get()].work.tables += 1;
            if world.slip == Slip::EarlyTable {
                world.early.insert(below.0);
                world.tables[below.0].fill(Entry::Poison);
            }
        }
        self.spaces.unlink(above, index, &mut below.1);
        self.same(place, index);
    }

    fn install(&self, leaf: &mut Sheet, index: usize, page: &Page, perm: Perm) {
        let perm = {
            let mut world = self.world();
            let is_code = world.is_code(page.0);
            let is_copy = world.cpus[CPU.get()].copied.is_some();
            let perm = match world.slip {
                Slip::StaysWritable if perm == Perm::R && !is_code => Perm::RW,
                Slip::StaysReadable if perm == Perm::RW && is_copy => Perm::R,
                _ => perm,
            };
            world.count(if is_code {
                "page of code"
            } else {
                "page of memory"
            });
            let is_fixed = is_code || world.is_sealed(page.0);
            if perm.writable() && is_fixed || perm.executable() && !is_fixed {
                world.blame(|| format!("page {:x} gets {perm:?}, so code can change", page.0));
            }
            if perm.executable() && !is_code {
                world.judge_code(page.0);
            }
            let entry = &mut world.table(Place::Table(leaf.0))[index];
            let old = std::mem::replace(entry, Entry::Page(page.0, perm, None));
            if !matches!(old, Entry::Empty) && !matches!(old, Entry::Page(at, ..) if at == page.0) {
                world.blame(|| format!("page {} replaces {old:?}", page.0));
            }
            world.cpus[CPU.get()].installed = Some(page.0);
            perm
        };
        Hardware::install(&self.spaces, &mut leaf.1, index, &page.1, perm);
        self.same(Place::Table(leaf.0), index);
    }

    fn clear(&self, leaf: &mut Sheet, index: usize) {
        {
            let mut world = self.world();
            let entry = &mut world.table(Place::Table(leaf.0))[index];
            let old = std::mem::replace(entry, Entry::Empty);
            let cpu = &mut world.cpus[CPU.get()];
            cpu.cleared |= old != Entry::Empty;
            cpu.work.entries += 1;
        }
        self.spaces.clear(&mut leaf.1, index);
        self.same(Place::Table(leaf.0), index);
    }

    fn settle(&self, leaf: &mut Sheet, index: usize) {
        self.spaces.settle(&mut leaf.1, index);
        self.same(Place::Table(leaf.0), index);
    }

    fn flush<M: IrqMask>(&self, at: At<'_, M>, space: usize, range: Span) {
        let point = {
            let work = &mut self.world().cpus[at.cpu].work;
            let has_tables = work.tables != 0;
            work.pause();
            work.flushes += 1;
            if has_tables { WITH_TABLES } else { "vm_flush" }
        };
        self.before_flush(at, range, point);
        self.spaces
            .flush(at.cpu, space, &mut || at.hook.yield_at("vm_shootdown"));
    }

    fn took_effect(&self, cpu: usize, step: Step) {
        self.world().step(cpu, step);
    }
}

/// Counts how many locks a CPU has, as the interrupt mask of a real one does.
#[derive(Default)]
struct Nest {
    locks: Cell<u32>,
    /// How often another CPU could have run, while there is none.
    pauses: Cell<u32>,
}

/// No sequence of calls without a virtual CPU has nearly as many pauses.
const MOST_PAUSES: u32 = 1 << 24;

impl IrqMask for Nest {
    fn save_and_mask(&self) -> bool {
        self.locks.replace(self.locks.get() + 1) != 0
    }

    fn restore(&self, _prev_masked: bool) {
        self.locks.set(self.locks.get() - 1);
    }

    fn is_masked(&self) -> bool {
        self.locks.get() != 0
    }
}

/// Where no virtual CPU runs, there is no schedule that ends. Without this, a call that waits for something
/// that nobody does would run in circles for ever.
impl YieldHook for Nest {
    fn yield_at(&self, point: &'static str) {
        if std::thread::panicking() {
            return;
        }
        self.pauses.set(self.pauses.get() + 1);
        assert!(
            self.pauses.get() < MOST_PAUSES,
            "a call with nobody else there does not end, at {point}"
        );
    }
}

/// Between two steps of this CPU others run, and then it takes its interrupts.
struct Hook<'a> {
    lab: LabYield<'a>,
    mask: &'a Nest,
    board: &'a Board,
}

impl YieldHook for Hook<'_> {
    fn yield_at(&self, point: &'static str) {
        if std::thread::panicking() {
            return;
        }
        let (me, masked) = (CPU.get(), self.mask.is_masked());
        let mut waits = matches!(point, "irq_spin_wait" | "vm_shootdown" | "vm_idle");
        let mut world = self.board.world();
        if point == "irq_spin_wait" {
            world.count("wait for a lock");
        }
        world.take_turn(me, point, masked);
        loop {
            let mine = world.turns.as_ref().is_none_or(|turns| turns.now == me);
            waits |= !mine;
            drop(world);
            self.lab
                .yield_at(if waits { "irq_spin_wait" } else { point });
            world = self.board.world();
            if !masked {
                world.answer(me);
            }
            let over = self.lab.finish().is_err();
            if over {
                world.blame(|| format!("the schedule ended at {point}"));
            }
            let turns = world.turns.as_ref().filter(|_| world.fault.is_none());
            let mine = turns.is_none_or(|turns| turns.now == me);
            if mine || over {
                drop(world);
                // What runs in circles goes on without the schedule, so it has to be stopped here.
                // `run` makes a finding of it.
                assert!(!over, "the schedule ended at {point}");
                break;
            }
        }
    }
}

/// What the scripts name. A slot can hold something that is gone.
struct Slots {
    spaces: Vec<SpaceKey>,
    objects: Vec<(ObjectKey, Rights)>,
    /// Nobody closes the first.
    regions: Vec<RegionKey>,
    /// How far above [`HALVES`] a pair of parts has the mapping of the first space.
    up: u64,
    /// In [`Campaign::Areas`]: the outer and the inner one.
    areas: Vec<AreaKey>,
}

struct Script<'a, M: IrqMask> {
    campaign: Campaign,
    core: &'a VmCore<Board>,
    slots: &'a Mutex<Slots>,
    at: At<'a, M>,
    rng: DetRng,
}

/// Addresses at which ranges begin and end.
const EDGES: [u64; 13] = [
    ROOT - 2 * LEAF,
    ROOT - LEAF,
    ROOT - 2 * PAGE,
    ROOT - PAGE,
    ROOT,
    ROOT + PAGE,
    ROOT + 3 * PAGE,
    ROOT + LEAF,
    ROOT + LEAF + PAGE,
    ROOT + 2 * LEAF,
    2 * ROOT,
    2 * ROOT + PAGE,
    11 * ROOT,
];

/// Half of one root slot and half of the next.
const HALVES: Span = (ROOT / 2, ROOT / 2 + ROOT);

/// The areas of [`Campaign::Areas`]. The inner one lies in the outer one, and each in two root slots.
const OUTER: Span = HALVES;
const INNER: Span = (ROOT - 2 * LEAF, ROOT + 2 * LEAF);
/// What is mapped there: in the outer one, in the inner one, and beside both.
const BESIDE: Span = (ROOT - 4 * LEAF, ROOT - 2 * LEAF);
const MIDDLE: Span = (ROOT - LEAF, ROOT + LEAF);
const BEHIND: Span = (2 * ROOT - LEAF, 2 * ROOT + LEAF);
/// The parts of the outer and of the inner one that map something there.
const FREE: Span = (ROOT + 2 * LEAF, ROOT + 4 * LEAF);
const INNER_FREE: Span = (ROOT + LEAF, ROOT + 2 * LEAF);

/// What hangs from one leaf table in [`Campaign::Ends`]: a program and a piece of memory.
const PROGRAM: Span = (2 * ROOT, 2 * ROOT + 3 * PAGE);
const MEMORY: Span = (2 * ROOT + 4 * PAGE, 2 * ROOT + 7 * PAGE);

const WITHOUT_PROTECT: AreaRights = AreaRights::MAP
    .union(AreaRights::UNMAP)
    .union(AreaRights::SUBDIVIDE);
const WITHOUT_UNMAP: AreaRights = AreaRights::MAP
    .union(AreaRights::PROTECT)
    .union(AreaRights::SUBDIVIDE);

/// The pages of the object that [`whole`] maps in this range.
fn piece(object: (ObjectKey, Rights), region: RegionKey, (start, end): Span) -> Request {
    let all = whole(object, region);
    Request {
        start,
        len: end - start,
        offset: start - all.start,
        ..all
    }
}

/// The mapping of the small campaigns.
fn whole((object, rights): (ObjectKey, Rights), region: RegionKey) -> Request {
    Request {
        start: HALVES.0,
        len: HALVES.1 - HALVES.0,
        object,
        rights,
        offset: 0,
        perm: Perm::RW,
        region,
    }
}

/// End something slice by slice, as its owner does. CPU 0 takes one step at a time, and each of the others
/// one more than the CPU before it. The machine has to have seen as many steps as the core says, and none
/// that was too large. The answer is how many there were in all.
fn in_slices<T, M: IrqMask>(
    core: &VmCore<Board>,
    at: At<'_, M>,
    (what, slip): (What, Slip),
    mut next: impl FnMut(usize) -> Result<Slice<T>, VmError>,
) -> Result<usize, VmError> {
    let (most, mut all) = (at.cpu + 1, 0);
    loop {
        core.hardware().world().cpus[at.cpu].work = Work::default();
        let got = next(most);
        let mut world = core.hardware().world();
        let work = world.cpus[at.cpu].work;
        let told = got.as_ref().map_or(0, |slice| slice.steps);
        let idle = got.as_ref().is_ok_and(|slice| slice.end.is_none()) && told == 0;
        if world.fault.is_none() && (work.steps(&what) != Some(told) || told > most || idle) {
            let cpu = at.cpu;
            world.blame(|| {
                format!("CPU {cpu}: {what:x?} tells {told} steps of at most {most} for {work:?}")
            });
        }
        let slice = got?;
        all += slice.steps;
        if slice.end.is_some() || slip == Slip::OneSlice || world.fault.is_some() {
            return Ok(all);
        }
        world.count("slice");
        drop(world);
        at.hook.yield_at("vm_slice");
    }
}

/// Make a call, and let the judge see its beginning and its end.
fn call<M: IrqMask>(
    core: &VmCore<Board>,
    at: At<'_, M>,
    what: What,
    alloc: &mut AllocBudget,
) -> Answer {
    let (slip, alone) = {
        let mut world = core.hardware().world();
        world.begin(at.cpu, what);
        (world.slip, world.alone)
    };
    // The setup uses the right key, or it would be refused already.
    let through = |area: AreaKey| match slip {
        Slip::WholeKey if !alone => area.space().area(),
        _ => area,
    };
    let got = match what {
        What::Map(area, request) => core.map(at, through(area), &request, alloc).map(|()| 0),
        What::Unmap(area, (start, end)) => {
            let area = through(area);
            let middle = end & !(ROOT - 1);
            let split = slip == Slip::TwoSteps && start < middle && middle < end;
            let first = if split { middle } else { end };
            let mut unmapped = core.unmap(at, area, start, first - start, alloc);
            if split && unmapped.is_ok() {
                unmapped = core.unmap(at, area, middle, end - middle, alloc);
            }
            unmapped.map(|()| 0)
        }
        What::Protect(area, (start, end), perm) => core
            .protect(at, through(area), start, end - start, perm, alloc)
            .map(|count| count as u64),
        What::Fault(space, addr, access) => {
            core.fault(at, space, addr, access, alloc)
                .map(|resolved| match resolved {
                    Resolved::Mapped { .. } if slip == Slip::TwoPages => 3,
                    Resolved::Mapped { committed } => 2 + u64::from(committed),
                    Resolved::Event(vm::FaultEvent::NoMapping) => 0,
                    Resolved::Event(_) => 1,
                    Resolved::Parked => 4,
                })
        }
        What::CloseRegion(region) => in_slices(core, at, (what, slip), |most| {
            core.region_close(at, region, most, alloc)
        })
        .map(|removed| removed as u64),
        What::DestroySpace(space) => in_slices(core, at, (what, slip), |most| {
            let slice = core.space_destroy(at, space, most)?;
            if slice.end.as_ref().is_some_and(|gone| gone.space() != space) {
                let mut world = core.hardware().world();
                world.blame(|| format!("the end of {space:x?} names another space"));
            }
            Ok(slice)
        })
        .map(|_| 0),
        What::DestroyObject(object) => in_slices(core, at, (what, slip), |most| {
            core.object_destroy(at, object, most)
        })
        .map(|_| 0),
        What::Hold(space) => core.hold_still(at, space).map(|still| {
            core.hardware().world().hold(at.cpu, space, still);
            0
        }),
        What::Fork(space, region) => {
            let still = core.hardware().world().cpus[at.cpu].still.take();
            // The scripts fork only what their CPU holds, or the judge finds this answer.
            still.ok_or(VmError::Rule).and_then(|mut still| {
                let forked = core.fork(at, &mut still, region, alloc);
                let mut world = core.hardware().world();
                world.cpus[at.cpu].still = Some(still);
                let forked = forked?;
                world.name_objects(at.cpu, forked.space, &forked.objects);
                world.name_copies(at.cpu, space, forked);
                Ok(0)
            })
        }
        What::LetGo(_) => {
            let still = core.hardware().world().cpus[at.cpu].still.take();
            let still = still.ok_or(VmError::Rule);
            still.and_then(|still| core.let_go(at, still)).map(|()| 0)
        }
        What::Copy(space, span, access) => {
            let mut bytes = core.hardware().world().bytes_of(at.cpu);
            let copied = if access == Access::Write {
                core.write(at, space, span.0, &bytes, alloc)
            } else {
                // Nothing in the simulated memory has this value.
                bytes.fill(0x55);
                core.read(at, space, span.0, &mut bytes, alloc)
            };
            if let (Ok(copied), true) = (copied, access != Access::Write) {
                let mut world = core.hardware().world();
                let mut wanted = world.bytes_of(at.cpu);
                wanted[copied.bytes..].fill(0x55);
                if bytes != wanted {
                    world.blame(|| format!("CPU {}: {what:x?} gets other bytes", at.cpu));
                }
            }
            copied.map(|copied| {
                let code = match copied.stopped {
                    None => 0,
                    Some(Resolved::Event(vm::FaultEvent::NoMapping)) => 1,
                    Some(Resolved::Event(_)) => 2,
                    Some(Resolved::Parked) => 4,
                    Some(Resolved::Mapped { .. }) => 7,
                };
                copied.bytes as u64 * 8 + code
            })
        }
        What::Load(object, (first, _)) => {
            let bytes = core.hardware().world().bytes_of(at.cpu);
            let loaded = core.object_write(at, object, first * PAGE, &bytes, alloc);
            loaded.map(|()| 0)
        }
        What::Seal(object) => core.object_seal(at, object).map(|made| {
            core.hardware().world().name_sealed(at.cpu, made);
            0
        }),
        What::Discard(area, (start, end)) => {
            let done = core.discard(at, through(area), start, end - start);
            let all = slip == Slip::ShortDiscard;
            done.map(|done| if all { end - start } else { done })
        }
        What::MakeArea(area, (start, end), rights) => {
            let rights = match slip {
                Slip::EveryRight => AreaRights::ALL,
                _ => rights,
            };
            let made = core.area_create(at, area, (start, end - start), rights, alloc);
            made.map(|key| {
                core.hardware().world().name_area(at.cpu, key);
                0
            })
        }
        What::EndArea(area, inner) => {
            let span = core.hardware().world().span_of(inner);
            let ended = match span.filter(|_| slip == Slip::OnlyEmpties) {
                Some((start, end)) => core.unmap(at, inner, start, end - start, alloc),
                None => core.area_destroy(at, area, inner, alloc),
            };
            ended.map(|()| 0)
        }
    };
    let closes = matches!(what, What::CloseRegion(_) | What::DestroySpace(_));
    let got = if slip == Slip::EarlyClose && closes && got == Err(VmError::Busy) {
        Ok(0)
    } else {
        got
    };
    core.hardware().world().end(at.cpu, got);
    got
}

impl<M: IrqMask> Script<'_, M> {
    fn below(&mut self, limit: u64) -> u64 {
        (self.rng.next_u64() >> 16) % limit
    }

    fn one_in(&mut self, count: u64) -> bool {
        self.below(count) == 0
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.core.hardware().world()
    }

    fn slots(&self) -> MutexGuard<'_, Slots> {
        self.slots.lock().expect("a virtual CPU panicked")
    }

    fn call(&mut self, what: What) -> Answer {
        // One of its first allocations is refused.
        let short = self.world().short;
        let refuses = short && self.one_in(4);
        let mut alloc = if refuses {
            let forks = matches!(what, What::Fork(..));
            AllocBudget::fail_on(1 + self.below(if forks { 24 } else { 6 }) as usize)
        } else {
            unlimited()
        };
        call(self.core, self.at, what, &mut alloc)
    }

    /// The program of this CPU, which is inside, reads or writes one word. `false` is a fault.
    fn reaches(&self, place: usize, page: u64, access: Access) -> bool {
        let me = self.at.cpu;
        let allows = |perm: Perm| match access {
            Access::Read => perm != Perm::None,
            Access::Write => perm.writable(),
            Access::Execute => perm.executable(),
        };
        loop {
            self.at.hook.yield_at("vm_user");
            let mut world = self.world();
            if world.fault.is_some() {
                return true;
            }
            let mut cached = world.cpus[me].tlb.iter();
            let hit = cached.find(|entry| entry.place == place && entry.page == page);
            let hit = hit.copied();
            if let Some(entry) = hit.filter(|entry| allows(entry.perm)) {
                world.access(me, entry, access);
                return true;
            }
            drop(world);
            // One that allows less stays there until somebody drops it.
            if hit.is_some() || !self.walk(place, page).is_some_and(allows) {
                return false;
            }
        }
    }

    /// The thread of this CPU has its program read or write one word.
    fn touch(&mut self, space: SpaceKey, addr: u64, access: Access) {
        let (me, place, page) = (self.at.cpu, space.place(), addr & !(PAGE - 1));
        // In the small campaigns the part says it.
        if self.campaign.cases().is_none() && self.one_in(4) {
            self.world().cpus[me].tlb.clear();
        }
        // Others can take the page away again after each fault.
        let (mut tries, mut is_mapped) = (0, false);
        while tries < 8 {
            tries += 1;
            let reached = self.core.enter(space, |_, place, is_open| {
                self.at.hook.yield_at("vm_enter");
                self.world().cpus[me].inside = Some(space);
                self.at.hook.yield_at("vm_inside");
                let open = is_open();
                self.world().told(me, space, open);
                let reached = open.then(|| self.reaches(place, page, access));
                let mut world = self.world();
                world.cpus[me].runs = false;
                world.cpus[me].inside = None;
                reached
            });
            match reached {
                None => {
                    self.world().count("program without a space");
                    break;
                }
                Some(true) => break,
                Some(false) => {
                    // It has left the program, and drops what refused it.
                    let mut world = self.world();
                    let quiet = world.cpus[me].quiet == Some(world.begun);
                    if is_mapped && quiet {
                        world.blame(|| {
                            format!("CPU {me}: {access:?} at {page:x} faults again, with nobody else there")
                        });
                    }
                    let tlb = &mut world.cpus[me].tlb;
                    tlb.retain(|old| (old.place, old.page) != (place, page));
                }
            }
            let got = self.call(What::Fault(space, addr, access));
            is_mapped = matches!(got, Ok(2 | 3));
            match got {
                Ok(4) => {
                    tries -= 1;
                    if self.world().fault.is_some() {
                        break;
                    }
                    self.at.hook.yield_at("vm_idle");
                }
                Ok(2..) => {}
                Ok(0) => {
                    self.world().count("fault without a mapping");
                    break;
                }
                Ok(_) => {
                    self.world().count("fault without the right");
                    break;
                }
                Err(_) => break,
            }
        }
    }

    /// Read the tables from the top, or from a leaf table that this CPU remembers.
    fn walk(&self, place: usize, page: u64) -> Option<Perm> {
        let me = self.at.cpu;
        let base = page & !(LEAF - 1);
        'again: loop {
            let mut world = self.world();
            world.cpus[me].again = false;
            let mut near = world.cpus[me].near.iter();
            let near = near.find(|near| (near.0, near.1) == (place, base));
            let near = near.map(|near| near.2);
            let (mut table, mut level) = (near, if near.is_some() { 1 } else { 4 });
            loop {
                let index = (page / (PAGE << (9 * (level - 1)))) as usize % FANOUT;
                let entry = match table {
                    Some(table) => entry(&world.tables[table], index),
                    None => world.tops[place][index],
                };
                match entry {
                    Entry::Empty => return None,
                    Entry::Poison => {
                        world.blame(|| {
                            format!("CPU {me} walks to {page:#x} through a table of the pool")
                        });
                        return None;
                    }
                    Entry::Page(frame, perm, revoked) => {
                        let entry = Cached {
                            place,
                            page,
                            frame,
                            perm,
                            revoked,
                        };
                        world.judge_use(me, entry);
                        let cpu = &mut world.cpus[me];
                        cpu.tlb.retain(|old| (old.place, old.page) != (place, page));
                        cpu.tlb.push(entry);
                        return Some(perm);
                    }
                    Entry::Table(below) => {
                        level -= 1;
                        table = Some(below);
                        if level == 1 {
                            world.cpus[me].near.push((place, base, below));
                        }
                    }
                }
                drop(world);
                self.at.hook.yield_at("vm_walk");
                world = self.world();
                if world.fault.is_some() {
                    return None;
                }
                if world.cpus[me].again {
                    world.count("walk that starts again");
                    continue 'again;
                }
            }
        }
    }

    /// Put something new where the scripts found something that is gone. No new space begins below
    /// `from`.
    fn revive(&mut self, from: u64) {
        let budget = self.world().budget();
        let mut pick = self.below(3) as usize;
        if self.campaign == Campaign::Pairs {
            // A part ends the last region and waits until nothing has its home there.
            pick %= 2;
        }
        let mut slots = self.slots();
        let mut world = self.world();
        for at in 1..slots.regions.len() {
            if world.life_of_region(slots.regions[at]) == Life::Gone
                && let Ok(key) = self.core.region_create(budget)
            {
                let charged = self.core.charged(key);
                if charged != Ok(0) {
                    world.blame(|| format!("a new region pays already: {charged:?}"));
                }
                let id = world.model.region_open(u64::MAX, &mut unlimited());
                let id = id.expect("the reference has room");
                world.regions.push((key, id, Life::Live));
                slots.regions[at] = key;
            }
        }
        let home = slots.regions[pick % slots.regions.len()];
        // The others come with a fork only.
        let mixed = self.campaign.is_mixed();
        let ours = if mixed { OURS } else { slots.objects.len() };
        for at in 0..ours {
            if world.life_of_object(slots.objects[at].0) == Life::Gone {
                let owner = (3..5).contains(&at).then(|| slots.spaces[at - 3]);
                if owner.is_none_or(|owner| world.life_of_space(owner) == Life::Live) {
                    let made = if at == 5 {
                        // This one asks the machine for the pages of code.
                        drop(world);
                        let (first, pages) = OBJECT_OF_CODE;
                        let made = self.core.code_create(home, first, pages);
                        world = self.world();
                        made
                    } else {
                        self.core.object_create(home, pages_of(at), owner)
                    };
                    self.note_object(&mut world, &mut slots.objects[at], home, (at, owner), made);
                }
            }
        }
        for at in 0..slots.spaces.len().min(2) {
            if world.life_of_space(slots.spaces[at]) == Life::Gone {
                drop(world);
                self.new_space(&mut slots.spaces[at], home, from);
                world = self.world();
            }
        }
    }

    fn note_object(
        &self,
        world: &mut World,
        slot: &mut (ObjectKey, Rights),
        home: RegionKey,
        (at, owner): (usize, Option<SpaceKey>),
        made: Result<(ObjectKey, Rights), VmError>,
    ) {
        match made {
            Ok(made) => {
                let region = world.regions.iter().rev().find(|r| r.0 == home);
                let region = region.expect("made here").1;
                let handle = model_object(&mut world.model, region, pages_of(at), at == 5);
                let handle = handle.expect("the reference has room");
                if world.life_of_region(home) != Life::Live || handle.rights != made.1 {
                    world.blame(|| format!("{made:?} in a region that is closed"));
                }
                world.objects.push(Object {
                    key: Some(made.0),
                    id: handle.object,
                    home: region,
                    owner,
                    pages: pages_of(at),
                    is_code: at == 5,
                    is_sealed: false,
                    life: Life::Live,
                });
                *slot = made;
            }
            Err(VmError::Limit) => {}
            Err(VmError::Stale) if world.life_of_region(home) != Life::Live => {}
            Err(error) => world.blame(|| format!("no new object: {error:?}")),
        }
    }

    fn new_space(&self, slot: &mut SpaceKey, home: RegionKey, from: u64) {
        // This one asks the machine for a top table.
        let (first, end) = self.world().ends;
        let start = first.max(from);
        let made = self.core.space_create(home, start, end);
        let mut world = self.world();
        match made {
            Ok(key) => {
                let region = world.regions.iter().rev().find(|r| r.0 == home);
                let region = region.expect("made here").1;
                let alloc = &mut unlimited();
                let space = world.model.space_create(region, start, end, alloc);
                let (space, area) = space.expect("the reference has room");
                if world.life_of_region(home) != Life::Live {
                    world.blame(|| format!("{key:?} in a region that is closed"));
                }
                world.spaces.push((key, space, area, Life::Live));
                if start != first {
                    world.count("space that begins elsewhere");
                }
                *slot = key;
            }
            Err(VmError::Limit) => {}
            Err(VmError::NoMemory) if world.short => {}
            Err(VmError::Stale) if world.life_of_region(home) != Life::Live => {}
            Err(error) => world.blame(|| format!("no new space: {error:?}")),
        }
    }

    fn range(&mut self) -> Span {
        if matches!(self.campaign, Campaign::Apart | Campaign::Together) {
            let slot = match self.campaign {
                Campaign::Apart => 1 + self.at.cpu as u64,
                _ => 1,
            };
            let start = slot * ROOT + LEAF + self.below(4) * PAGE - 2 * PAGE;
            return (start, start + (1 + self.below(3)) * PAGE);
        }
        let edges = EDGES.len() as u64;
        let first = self.below(edges - 1);
        let more = 1 + self.below(4.min(edges - 1 - first));
        let mut end = EDGES[(first + more) as usize];
        // Most ranges fit into the root slots of one operation.
        if end == 11 * ROOT && !self.one_in(4) {
            end = 9 * ROOT;
        }
        (EDGES[first as usize], end)
    }

    /// The whole space, or an area of it. A few of them are gone. Only [`Campaign::Nested`] has areas
    /// for this.
    fn key_in(&mut self, space: SpaceKey) -> AreaKey {
        if self.campaign != Campaign::Nested {
            return space.area();
        }
        let (old, pick) = (self.one_in(8), self.below(1 << 20) as usize);
        let world = self.world();
        let known = world.areas.iter().map(|area| area.0);
        let known = known.filter(|key| key.space() == space);
        let mut known: Vec<_> = known
            .filter(|key| old || world.shape(*key).is_some())
            .collect();
        known.push(space.area());
        known[pick % known.len()]
    }

    /// A range, which most often lies in this area.
    fn range_in(&mut self, area: AreaKey) -> Span {
        let range = self.range();
        if area == area.space().area() || self.one_in(8) {
            return range;
        }
        let around = self.world().span_of(area).unwrap_or(range);
        let both = (range.0.max(around.0), range.1.min(around.1));
        if both.0 < both.1 { both } else { around }
    }

    fn page(&mut self) -> u64 {
        let (start, end) = self.range();
        if self.one_in(2) { start } else { end - PAGE }
    }

    /// The first or the last page of a mapping of `space`, or any page if it has none.
    fn page_of(&mut self, space: SpaceKey) -> u64 {
        let (other, first) = (self.page(), self.one_in(2));
        let pick = self.below(1 << 20) as usize;
        let world = self.world();
        let all = || world.meets(space, (USER_START, USER_END));
        let mapping = all().nth(pick % all().count().max(1));
        mapping.map_or(other, |m| if first { m.start } else { m.end - PAGE })
    }

    /// One step of the mixed script.
    fn act(&mut self) {
        let closes = self.campaign.is_mixed();
        let dice = self.below(match self.campaign {
            Campaign::Nested => 156,
            _ if closes => 132,
            _ => 84,
        });
        let pick = self.below(1 << 20) as usize;
        let (space, object, region) = {
            let (slots, world) = (self.slots(), self.world());
            let old = closes && pick.is_multiple_of(16);
            let spaces = &world.spaces;
            let space = if old {
                spaces[pick / 16 % spaces.len()].0
            } else {
                slots.spaces[pick % slots.spaces.len()]
            };
            let object = match self.campaign {
                Campaign::Apart => self.at.cpu,
                _ => pick / 2 % slots.objects.len(),
            };
            let object = slots.objects[object % slots.objects.len()];
            // Most maps of a private object are in its space.
            let owner = world.object(object.0).and_then(|object| object.owner);
            let own = (45..63).contains(&dice) && !pick.is_multiple_of(8);
            (
                owner.filter(|_| own).unwrap_or(space),
                object,
                slots.regions[pick / 8 % slots.regions.len()],
            )
        };
        match dice {
            0..45 => {
                let page = if closes && !self.one_in(4) {
                    self.page_of(space)
                } else {
                    self.page()
                };
                let page = page + 8 * self.below(PAGE / 8);
                let access = match self.below(8) {
                    0 => Access::Execute,
                    1..=3 => Access::Read,
                    _ => Access::Write,
                };
                self.touch(space, page, access);
            }
            45..63 => {
                let area = self.key_in(space);
                let (start, end) = self.range_in(area);
                let offset = [0, 1, 512, start / PAGE % (1 << 18)][self.below(4) as usize];
                // Most requests obey the rules for the kind of the object.
                let (usual, other) = match object.1.contains(Rights::EXECUTE) {
                    true => (Perm::RX, Perm::RW),
                    false => (Perm::RW, Perm::RX),
                };
                let perm = [Perm::R, usual, usual, usual, Perm::None, other];
                let rights = match self.below(6) {
                    0 => Rights::MAP_READ,
                    1 => Rights::MAP_READ
                        .union(Rights::MAP_WRITE)
                        .union(Rights::EXECUTE),
                    _ => object.1,
                };
                let request = Request {
                    start,
                    len: end - start,
                    object: object.0,
                    rights,
                    offset: offset * PAGE,
                    perm: perm[self.below(6) as usize],
                    region,
                };
                self.make(What::Map(area, request));
            }
            63..76 => {
                let area = self.key_in(space);
                let range = self.range_in(area);
                self.make(What::Unmap(area, range));
            }
            76..84 => {
                let area = self.key_in(space);
                let range = self.range_in(area);
                let perm = [Perm::R, Perm::RW, Perm::None, Perm::RX][self.below(4) as usize];
                let before = self.world().meets(space, range).next().map(|m| m.perm);
                if let Ok(1..) = self.call(What::Protect(area, range, perm)) {
                    self.world().count("protect");
                    // Half of the time this script takes it back, so that the parts of a mapping join again.
                    if let Some(before) = before
                        && self.campaign == Campaign::Mixed
                        && self.one_in(2)
                    {
                        self.make(What::Protect(area, range, before));
                    }
                }
            }
            84..90 if region != self.slots().regions[0] => {
                self.make(What::CloseRegion(region));
            }
            90..94 => self.leave(space),
            94..100 => {
                self.make(What::DestroyObject(object.0));
            }
            100..108 => {
                self.fork(space, region);
            }
            108..116 => {
                // From somewhere in one page to somewhere in the same or one of the next.
                let start = self.page_of(space) + 4 * self.below(PAGE / 4);
                let end = start + 1 + self.below(2 * PAGE);
                let access = [Access::Read, Access::Write][self.below(2) as usize];
                self.copy(space, (start, end), access);
            }
            116..119 => {
                // Most of them are for the object that is there for this.
                let small = self.slots().objects[OURS - 1];
                let object = if self.one_in(4) { object } else { small };
                let first = self.below(4);
                let end = first + 1 + self.below(4 - first);
                self.make(What::Load(object.0, (first, end)));
                if self.one_in(4) {
                    self.make(What::Seal(object.0));
                }
            }
            132..148 => {
                let area = self.key_in(space);
                let range = self.range_in(area);
                let rights = [
                    AreaRights::ALL,
                    AreaRights::ALL,
                    WITHOUT_PROTECT,
                    WITHOUT_UNMAP,
                    AreaRights::UNMAP.union(AreaRights::SUBDIVIDE),
                    AreaRights::MAP,
                ];
                let rights = rights[self.below(6) as usize];
                self.make_area(area, range, rights);
            }
            148.. => {
                let inner = self.key_in(space);
                let around = self.world().around(inner);
                // Sometimes it names one in which the area does not lie, or not directly.
                let around = around.filter(|_| !self.one_in(8));
                self.make(What::EndArea(around.unwrap_or(space.area()), inner));
            }
            124.. => {
                let area = self.key_in(space);
                let range = self.range_in(area);
                self.discard(area, range);
            }
            119.. => {
                let slot = OURS - 1;
                let start = [ROOT - 2 * PAGE, ROOT, 9 * ROOT][self.below(3) as usize];
                self.start_program(space, slot, (start, pages_of(slot)), region);
            }
            _ => {}
        }
        self.revive(USER_START);
    }

    /// Copy until the end, or until the program could not go on either.
    fn copy(&mut self, space: SpaceKey, mut span: Span, access: Access) {
        loop {
            match self.call(What::Copy(space, span, access)) {
                Ok(code) if code % 8 == 4 => {
                    span.0 += code / 8;
                    if self.world().fault.is_some() {
                        return;
                    }
                    self.at.hook.yield_at("vm_idle");
                }
                Ok(code) => {
                    let whole = code % 8 == 0;
                    let class = ["copy that ends early", "copy"][usize::from(whole)];
                    return self.world().count(class);
                }
                Err(_) => return,
            }
        }
    }

    /// Discard until the end, or until something in the range refuses it.
    fn discard(&mut self, area: AreaKey, mut span: Span) {
        while let Ok(done) = self.call(What::Discard(area, span)) {
            span.0 += done;
            if span.0 >= span.1 {
                return self.world().count("discard");
            }
            if self.world().fault.is_some() {
                return;
            }
            self.at.hook.yield_at("vm_idle");
        }
    }

    fn make_area(&mut self, around: AreaKey, span: Span, rights: AreaRights) -> Option<AreaKey> {
        self.insist(What::MakeArea(around, span, rights)).ok()?;
        let mut world = self.world();
        world.count("area");
        world.cpus[self.at.cpu].area.take()
    }

    /// Load the object in this slot, seal it, map all of it from `start` on and run each page.
    fn start_program(
        &mut self,
        space: SpaceKey,
        slot: usize,
        (start, pages): (u64, u64),
        region: RegionKey,
    ) {
        let object = self.slots().objects[slot].0;
        self.make(What::Load(object, (0, pages)));
        if self.seal(object, slot) {
            self.run_program(space, slot, (start, pages), region);
        }
    }

    /// Seal an object, and put what it is then in its slot.
    fn seal(&mut self, object: ObjectKey, slot: usize) -> bool {
        self.make(What::Seal(object));
        let sealed = self.world().cpus[self.at.cpu].sealed.take();
        let done = sealed.is_some();
        if let Some(sealed) = sealed {
            self.slots().objects[slot] = sealed;
        }
        done
    }

    fn run_program(
        &mut self,
        space: SpaceKey,
        slot: usize,
        (start, pages): (u64, u64),
        region: RegionKey,
    ) {
        let (object, rights) = self.slots().objects[slot];
        let request = Request {
            start,
            len: pages * PAGE,
            object,
            rights,
            offset: 0,
            perm: Perm::RX,
            region,
        };
        self.make(What::Map(space.area(), request));
        for page in 0..pages {
            self.touch(space, start + page * PAGE, Access::Execute);
        }
    }

    fn part(&mut self, part: u64) {
        let (space, object, region, other) = {
            let slots = self.slots();
            let regions = &slots.regions;
            (slots.spaces[0], slots.objects[0], regions[1], regions[0])
        };
        if part == 4 {
            self.make(What::Unmap(space.area(), HALVES));
        }
        let what = match part {
            0 => return self.touch(space, ROOT + 5 * LEAF, Access::Write),
            1 => What::Unmap(space.area(), HALVES),
            2 => What::Unmap(space.area(), (ROOT - LEAF, ROOT + LEAF)),
            3 => What::Protect(space.area(), HALVES, Perm::R),
            4 => What::Map(space.area(), whole(object, other)),
            5 => What::CloseRegion(region),
            6 | 13 => {
                self.destroy_space(space);
                // The next one comes into the place at once, with a mapping of its own. Whoever is still
                // ending the first leaves that alone, also if the next one begins in another root slot.
                let up = if part == 13 { ROOT } else { 0 };
                self.revive(up);
                self.slots().up = up;
                let request = whole(object, other);
                let start = request.start + up;
                What::Map(self.slots().spaces[0].area(), Request { start, ..request })
            }
            7 => What::Fault(space, ROOT - 5 * LEAF, Access::Read),
            8 => return self.take_away(object.0),
            9 => {
                let middle = (ROOT - LEAF, ROOT + LEAF);
                self.make(What::Protect(space.area(), middle, Perm::R));
                What::Protect(space.area(), middle, Perm::RW)
            }
            _ => {
                let mut world = self.world();
                let cpu = &mut world.cpus[self.at.cpu];
                if part > 10 {
                    cpu.tlb.clear();
                }
                if part > 11 {
                    cpu.near.clear();
                }
                drop(world);
                self.touch(space, ROOT - PAGE, Access::Read);
                return self.touch(space, ROOT, Access::Read);
            }
        };
        self.make(what);
    }

    /// Fork, and put the new space where the scripts find it, or end it if there are too many.
    fn fork(&mut self, space: SpaceKey, region: RegionKey) -> Option<SpaceKey> {
        self.copy_space(space, region).ok()?;
        let me = self.at.cpu;
        let (child, objects) = {
            let mut world = self.world();
            world.count("fork");
            world.cpus[me].forked.take()?
        };
        let kept = {
            let (mut slots, world) = (self.slots(), self.world());
            let gone = |space: &&mut SpaceKey| world.life_of_space(**space) == Life::Gone;
            let kept = if slots.spaces.len() < 4 {
                slots.spaces.push(child);
                true
            } else if let Some(space) = slots.spaces.iter_mut().skip(2).find(gone) {
                *space = child;
                true
            } else {
                false
            };
            let rights = slots.objects[0].1;
            for &object in objects.iter().filter(|_| kept) {
                let mut old = slots.objects.iter_mut().skip(OURS);
                match old.find(|old| world.life_of_object(old.0) == Life::Gone) {
                    Some(old) => old.0 = object,
                    None => slots.objects.push((object, rights)),
                }
            }
            kept
        };
        if !kept {
            self.leave(child);
        }
        Some(child)
    }

    /// The space goes, and then the objects that only it could map.
    fn leave(&mut self, space: SpaceKey) {
        self.destroy_space(space);
        for object in self.own_objects(space) {
            self.make(What::DestroyObject(object));
        }
    }

    fn own_objects(&self, space: SpaceKey) -> Vec<ObjectKey> {
        let world = self.world();
        let own = world.objects.iter();
        let own = own.filter(|o| o.owner == Some(space) && o.life == Life::Live);
        own.filter_map(|object| object.key).collect()
    }

    /// Try again while something in the same space is under way.
    fn insist(&mut self, what: What) -> Answer {
        loop {
            let got = self.call(what);
            if got != Err(VmError::Busy) || self.world().fault.is_some() {
                return got;
            }
            self.at.hook.yield_at("vm_idle");
        }
    }

    /// Fork a space as the kernel does it. Whoever holds it still lets go, whatever the fork has answered.
    fn copy_space(&mut self, space: SpaceKey, region: RegionKey) -> Answer {
        self.insist(What::Hold(space))?;
        let made = self.insist(What::Fork(space, region));
        if made == Err(VmError::Stale) {
            self.world().count("space that was closed before its fork");
        }
        // Here the others find it as the fork has left it.
        self.at.hook.yield_at(BETWEEN);
        let gone = self.call(What::LetGo(space));
        made.and(gone)
    }

    /// A part of [`Campaign::Forks`], in the parent or in its child.
    fn fork_part(&mut self, part: u64, side: usize) {
        let (space, region, payer, empty) = {
            let slots = self.slots();
            let region = slots.regions[[1, 3][side]];
            (
                slots.spaces[side],
                region,
                slots.regions[2],
                slots.spaces[2],
            )
        };
        match part {
            0 => self.touch(space, ROOT, Access::Write),
            1 => {
                for page in [ROOT + PAGE, ROOT + 2 * PAGE] {
                    self.touch(space, page, Access::Write);
                }
            }
            2 | 11 => {
                if part == 11 {
                    self.world().cpus[self.at.cpu].tlb.clear();
                }
                for page in [ROOT - PAGE, ROOT, ROOT + PAGE] {
                    self.touch(space, page, Access::Read);
                }
            }
            3 => {
                if self.copy_space(space, payer).is_err() {
                    return;
                }
                self.world().count("fork");
                let forked = self.world().cpus[self.at.cpu].forked.take();
                let Some((child, _)) = forked else { return };
                self.touch(child, ROOT, Access::Write);
                for space in [child, space] {
                    self.touch(space, ROOT + PAGE, Access::Read);
                }
            }
            4 => self.make(What::Unmap(space.area(), HALVES)),
            5 => self.make(What::Unmap(space.area(), (ROOT - LEAF, ROOT + LEAF))),
            6 => self.make(What::Protect(space.area(), HALVES, Perm::R)),
            7 => self.make(What::CloseRegion(region)),
            8 => self.leave(space),
            9 => {
                let old = self.own_objects(space);
                if self.insist(What::Unmap(space.area(), HALVES)).is_err() {
                    return;
                }
                // The pages of this one are zero, whoever is just copying one of the other.
                let mut made = self.slots().objects[1];
                let mut world = self.world();
                let new = self.core.object_create(payer, pages_of(0), Some(space));
                self.note_object(&mut world, &mut made, payer, (0, Some(space)), new);
                drop(world);
                self.make(What::Map(space.area(), whole(made, region)));
                self.touch(space, ROOT + PAGE, Access::Read);
                // Another CPU can still copy a page of the first. It gets the time to come back and find
                // the new one. It can also map one that it has just made in the same way.
                for object in old {
                    let what = What::DestroyObject(object);
                    for tries in 1.. {
                        let got = self.call(what);
                        if got.is_ok() {
                            self.world().count(what.class());
                        }
                        if got != Err(VmError::Busy) || self.world().fault.is_some() {
                            break;
                        }
                        if tries % 64 == 0 {
                            self.make(What::Unmap(space.area(), HALVES));
                        }
                        self.at.hook.yield_at("vm_idle");
                    }
                }
            }
            12 => {
                self.make(What::Fault(space, ROOT, Access::Write));
                self.touch(space, ROOT, Access::Read);
            }
            13 => {
                self.discard(space.area(), (ROOT - LEAF, ROOT + LEAF));
                self.touch(space, ROOT + PAGE, Access::Read);
            }
            14 => {
                if self.copy_space(empty, payer).is_ok() {
                    self.world().count("fork of an empty space");
                    let forked = self.world().cpus[self.at.cpu].forked.take();
                    if let Some((child, _)) = forked {
                        self.leave(child);
                    }
                }
            }
            15 => {
                // The next one comes into the place at once, and nobody holds that one still. The scripts
                // keep the key of the first.
                self.destroy_space(empty);
                let (mut next, home) = (empty, self.slots().regions[0]);
                self.new_space(&mut next, home, USER_START);
                let object = self.slots().objects[0];
                self.make(What::Map(next.area(), whole(object, region)));
                self.touch(next, ROOT, Access::Write);
            }
            _ => {
                self.touch(space, 2 * ROOT, Access::Write);
                self.touch(space, 2 * ROOT, Access::Read);
            }
        }
    }

    /// A part of [`Campaign::Loads`].
    fn load_part(&mut self, part: u64) {
        let (space, region, payer) = {
            let slots = self.slots();
            (slots.spaces[0], slots.regions[1], slots.regions[2])
        };
        let second = self.slots().objects[3].0;
        let own = (ROOT - PAGE + 4, ROOT + PAGE + WORD);
        match part {
            0 => {
                if self.insist(What::Load(second, (0, 3))).is_ok() && self.seal(second, 3) {
                    self.run_program(space, 3, (SECOND, 3), region);
                }
            }
            1 => {
                let first = self.slots().objects[2].0;
                for what in [
                    What::Unmap(space.area(), (FIRST, FIRST + 3 * PAGE)),
                    What::DestroyObject(first),
                ] {
                    if self.insist(what).is_err() {
                        return;
                    }
                }
                let mut made = self.slots().objects[2];
                let mut world = self.world();
                let new = self.core.object_create(payer, pages_of(7), Some(space));
                self.note_object(&mut world, &mut made, payer, (7, Some(space)), new);
                drop(world);
                self.slots().objects[2] = made;
                self.start_program(space, 2, (FIRST, 3), region);
            }
            2 => {
                let (object, rights) = self.slots().objects[3];
                let request = Request {
                    start: SECOND,
                    len: 3 * PAGE,
                    object,
                    rights,
                    offset: 0,
                    perm: Perm::RW,
                    region,
                };
                self.make(What::Map(space.area(), request));
                for page in [0, 2] {
                    self.touch(space, SECOND + page * PAGE, Access::Write);
                }
                let range = (SECOND, SECOND + 3 * PAGE);
                if self.insist(What::Unmap(space.area(), range)).is_ok() {
                    self.world().count("unmap");
                }
            }
            3 => self.make(What::DestroyObject(second)),
            4 => self.copy(space, own, Access::Write),
            5 => self.copy(space, own, Access::Read),
            6 => {
                if self.copy_space(space, payer).is_err() {
                    return;
                }
                self.world().count("fork");
                let forked = self.world().cpus[self.at.cpu].forked.take();
                let Some((child, _)) = forked else { return };
                self.touch(child, FIRST + PAGE, Access::Execute);
                self.copy(child, own, Access::Write);
                self.copy(space, own, Access::Read);
                // The first program could not go as long as this space has it.
                self.leave(child);
            }
            7 => self.make(What::Unmap(space.area(), HALVES)),
            8 => self.make(What::Protect(space.area(), HALVES, Perm::R)),
            9 => {
                self.touch(space, ROOT, Access::Write);
                self.touch(space, ROOT + PAGE, Access::Read);
            }
            10 => {
                self.world().cpus[self.at.cpu].tlb.clear();
                for page in 0..3 {
                    self.touch(space, FIRST + page * PAGE, Access::Execute);
                }
            }
            11 => self.leave(space),
            12 => self.make(What::CloseRegion(region)),
            _ => {
                self.make(What::Load(second, (0, 1)));
                if self.seal(second, 3) || self.call(What::Load(second, (1, 3))).is_err() {
                    return;
                }
                self.seal(second, 3);
            }
        }
    }

    /// A part of [`Campaign::Areas`].
    fn area_part(&mut self, part: u64) {
        let (space, region, payer, object, outer, inner) = {
            let slots = self.slots();
            let (regions, areas) = (&slots.regions, &slots.areas);
            let (outer, inner) = (areas[0], areas[1]);
            let shared = slots.objects[0];
            (
                slots.spaces[0],
                regions[1],
                regions[2],
                shared,
                outer,
                inner,
            )
        };
        match part {
            0 => {
                self.touch(space, ROOT, Access::Write);
                self.touch(space, ROOT - PAGE, Access::Read);
            }
            1 => self.make(What::EndArea(outer, inner)),
            2 => self.make(What::EndArea(space.area(), outer)),
            3 => {
                if self.insist(What::EndArea(outer, inner)).is_err() {
                    return;
                }
                self.world().count("area ended");
                let Some(next) = self.make_area(outer, INNER, AreaRights::ALL) else {
                    return;
                };
                self.make(What::Map(next, piece(object, region, MIDDLE)));
                self.touch(space, ROOT, Access::Write);
            }
            4 => self.make(What::Unmap(inner, (ROOT - PAGE, ROOT + PAGE))),
            5 => {
                // The first is refused as long as the inner one is there.
                self.make(What::Unmap(outer, OUTER));
                self.make(What::Unmap(outer, BESIDE));
            }
            6 => {
                self.make(What::Protect(inner, MIDDLE, Perm::R));
                self.make(What::Protect(outer, MIDDLE, Perm::RW));
            }
            7 => {
                self.make(What::Map(outer, piece(object, region, FREE)));
                self.make(What::Map(outer, piece(object, region, INNER_FREE)));
                self.touch(space, FREE.0, Access::Write);
            }
            8 => {
                let Some(made) = self.make_area(inner, INNER_FREE, WITHOUT_PROTECT) else {
                    return;
                };
                self.make(What::Map(made, piece(object, region, INNER_FREE)));
                self.touch(space, INNER_FREE.0, Access::Write);
                self.make(What::Protect(made, INNER_FREE, Perm::R));
            }
            9 => {
                if self.copy_space(space, payer).is_err() {
                    return;
                }
                let mut world = self.world();
                world.count("fork");
                let cpu = &mut world.cpus[self.at.cpu];
                let made = cpu.forked.take().zip(cpu.copies.take());
                drop(world);
                let Some(((child, _), copies)) = made else {
                    return;
                };
                if let Some(copy) = copies.area(outer) {
                    self.make(What::EndArea(child.area(), copy));
                }
                for (space, page) in [(child, ROOT), (child, 2 * ROOT), (space, ROOT)] {
                    self.touch(space, page, Access::Write);
                }
                self.leave(child);
            }
            10 => {
                self.discard(inner, MIDDLE);
                self.touch(space, ROOT, Access::Read);
            }
            11 => self.leave(space),
            12 => self.make(What::CloseRegion(region)),
            _ => {
                let Some(made) = self.make_area(outer, FREE, AreaRights::ALL) else {
                    return;
                };
                self.make(What::Map(made, piece(object, region, FREE)));
                self.touch(space, FREE.0, Access::Write);
            }
        }
    }

    /// A part of [`Campaign::Ends`].
    fn end_part(&mut self, part: u64) {
        let (space, gone, regions, program, memory) = {
            let slots = self.slots();
            let regions = [1, 2, 3].map(|at| slots.regions[at]);
            let (program, memory) = (slots.objects[2].0, slots.objects[3].0);
            (slots.spaces[0], slots.spaces[1], regions, program, memory)
        };
        let [of_program, payer, of_memory] = regions;
        let (end, seal) = (What::DestroyObject(program), What::Seal(memory));
        let unmap = |span| What::Unmap(space.area(), span);
        match part {
            0 => self.destroy_space(space),
            1 | 2 => {
                // What the space had mapped can go as soon as its records have gone, also if the other CPU
                // still has a table of it in hand.
                let last = if part == 1 { end } else { seal };
                loop {
                    let got = self.call(What::DestroySpace(space));
                    self.make(last);
                    let mut world = self.world();
                    if got.is_ok() {
                        world.count("space destroyed");
                    }
                    if got != Err(VmError::Busy) || world.fault.is_some() {
                        break;
                    }
                    drop(world);
                    self.at.hook.yield_at("vm_idle");
                }
                self.finish(last);
            }
            3 => {
                self.finish(unmap(PROGRAM));
                self.finish(end);
            }
            4 => {
                self.finish(unmap(MEMORY));
                self.finish(seal);
            }
            5 => {
                self.finish(What::CloseRegion(of_program));
                self.finish(end);
            }
            6 => {
                self.finish(What::CloseRegion(of_memory));
                self.finish(seal);
            }
            7 => {
                self.finish(unmap((PROGRAM.0, MEMORY.1)));
                self.finish(end);
                self.finish(seal);
            }
            8 => self.finish(unmap(MEMORY)),
            9 => {
                // Every place for an object is taken, so the child goes again before anybody has its key.
                // If the other CPU has ended an object, there is room for it.
                if self.copy_space(space, payer).is_ok() {
                    let mut world = self.world();
                    world.count("fork");
                    let made = world.cpus[self.at.cpu].forked.take();
                    drop(world);
                    if let Some((child, _)) = made {
                        self.leave(child);
                    }
                }
            }
            10 => self.touch(gone, ROOT, Access::Read),
            _ => {
                self.touch(space, PROGRAM.0, Access::Execute);
                self.touch(space, MEMORY.0, Access::Write);
                self.touch(space, ROOT, Access::Write);
            }
        }
    }

    /// Make a call until nothing else is in its way, and count it if it was not refused.
    fn finish(&mut self, what: What) {
        if self.insist(what).is_ok() {
            self.world().count(what.class());
        }
    }

    /// The object goes, and then the region that pays for its pages. The next one in that place
    /// comes at once.
    fn take_away(&mut self, object: ObjectKey) {
        let payer = self.slots().regions[2];
        for what in [What::DestroyObject(object), What::CloseRegion(payer)] {
            loop {
                if matches!(what, What::DestroyObject(_)) {
                    // Another CPU can end the space and map the object in the next one, perhaps
                    // further up.
                    let (space, up) = {
                        let slots = self.slots();
                        (slots.spaces[0], slots.up)
                    };
                    self.make(What::Unmap(space.area(), (HALVES.0 + up, HALVES.1 + up)));
                }
                if self.call(what) != Err(VmError::Busy) || self.world().fault.is_some() {
                    break;
                }
                self.world().count("busy with a part");
                self.at.hook.yield_at("vm_idle");
            }
        }
        self.revive(USER_START);
    }

    /// Make a call, and count it if it was not refused.
    fn make(&mut self, what: What) {
        if self.call(what).is_ok() {
            self.world().count(what.class());
        }
    }

    /// Programs can run there meanwhile.
    fn destroy_space(&mut self, space: SpaceKey) {
        let runs = |cpu: &Processor| cpu.inside == Some(space);
        let mut world = self.world();
        if world.cpus.iter().any(runs) {
            world.count("end of a space with a program");
        }
        drop(world);
        let what = What::DestroySpace(space);
        if self.insist(what).is_ok() {
            self.world().count(what.class());
        }
    }
}

/// How many pages the object in this place has. The last but one of [`OURS`] is code, and the last one is
/// there to be loaded. The one after that is a program of [`Campaign::Loads`].
fn pages_of(at: usize) -> u64 {
    match at {
        2 | 5 => 600,
        6 => 4,
        7 => 3,
        _ => 1 << 28,
    }
}

/// Where the programs of [`Campaign::Loads`] begin. The first lies across the border of two root slots.
const FIRST: u64 = 3 * ROOT - PAGE;
const SECOND: u64 = 3 * ROOT + LEAF;

/// The same object in the reference. Two of code never exist at once, so they can be in one place.
fn model_object(
    model: &mut Vm,
    home: RegionId,
    pages: u64,
    is_code: bool,
) -> Result<ObjectHandle, VmError> {
    let alloc = &mut unlimited();
    if is_code {
        model.vmo_pin(home, pages, ObjectKind::Sealed, PAGE, true, alloc)
    } else {
        model.vmo_create(home, pages, ObjectKind::Anonymous, false, alloc)
    }
}

/// A machine whose CPUs have not done anything yet.
fn machine(cpus: usize, short: bool, whole: bool, slip: Slip) -> Board {
    machine_for(PLACES.spaces, cpus, short, whole, slip)
}

fn machine_for(places: usize, cpus: usize, short: bool, whole: bool, slip: Slip) -> Board {
    let (tables, pages) = if short { (24, 7) } else { (320, 256) };
    // A page without a holder can still wait for a flush.
    let size = places + tables + 2 * pages;
    let (mut model, alloc) = (Vm::new(), &mut unlimited());
    let region = model.region_open(u64::MAX, alloc);
    let region = region.expect("the reference has room");
    let space = model.space_create(region, USER_START, USER_END, alloc);
    let (space, area) = space.expect("the reference has room");
    let world = Mutex::new(World {
        slip,
        short,
        whole,
        begun: 0,
        pool: (0..size).collect(),
        taken: 0,
        tops: vec![vec![Entry::Poison; ROOTS]; places],
        tables: vec![Vec::new(); size],
        tables_left: tables,
        early: BTreeSet::new(),
        pages_left: pages,
        seals_left: usize::MAX,
        pages: (0..size)
            .map(|_| (0, 0))
            .chain((0..CODE).map(|which| (0, CODE_VALUE + which)))
            .collect(),
        fetched: (0..size)
            .map(|_| 0)
            .chain((0..CODE).map(|which| CODE_VALUE + which))
            .collect(),
        kernel: vec![Kernel::default(); size + CODE as usize],
        stored: 0,
        ends: (USER_START, USER_END),
        object_places: PLACES.objects,
        cpus: (0..cpus).map(|_| Processor::default()).collect(),
        model,
        aside: (region, space, area),
        spaces: Vec::new(),
        areas: Vec::new(),
        objects: Vec::new(),
        regions: Vec::new(),
        backing: BTreeMap::new(),
        leaving: BTreeMap::new(),
        values: BTreeMap::new(),
        clock: 0,
        alone: true,
        turns: None,
        tally: BTreeMap::new(),
        fault: None,
    });
    let size = size + CODE as usize;
    let port = Port(Arc::new(Ram {
        words: (0..size).map(|_| OnceLock::new()).collect(),
        records: (0..size).map(|_| AtomicU64::new(0)).collect(),
        sealed: Sealed::new(),
        world,
    }));
    let empty = (0..places).map(|_| Space::empty()).collect();
    let spaces = Spaces::new(port.clone(), empty);
    Board { spaces, port }
}

/// Make one region home to as many objects as it takes, and then touch a page that it pays for, in a
/// space with all the root slots that there are. A space with one more is refused and costs nothing.
/// The answer is how many objects that were, and whether the page came. The judge does not follow this, so
/// nothing but the answer counts.
pub fn crowded_region() -> Result<(usize, bool), VmError> {
    let (alloc, mask) = (&mut unlimited(), Nest::default());
    let places = Places {
        spaces: 1,
        roots: 2,
        objects: 1 << 14,
        regions: 1,
    };
    let core = VmCore::try_new(machine(1, false, true, Slip::None), places, alloc)?;
    let region = core.region_create(u64::MAX)?;
    let more = core.space_create(region, USER_START, 2 * ROOT + PAGE);
    if more != Err(VmError::Limit) || core.charged(region) != Ok(0) {
        return Err(VmError::Rule);
    }
    let space = core.space_create(region, USER_START, 2 * ROOT)?;
    let object = core.object_create(region, 1 << 28, None)?;
    let mut objects = 1;
    loop {
        match core.object_create(region, 1, None) {
            Ok(_) => objects += 1,
            Err(VmError::Limit) => break,
            Err(error) => return Err(error),
        }
    }
    core.map(rest(&mask), space.area(), &whole(object, region), alloc)?;
    let got = core.fault(rest(&mask), space, ROOT, Access::Write, alloc)?;
    Ok((objects, matches!(got, Resolved::Mapped { committed: true })))
}

/// Fill one space after the other with mappings of one region. The answer is how many there were when one
/// was refused in a space that has room, what it was refused with, and what another region gets there. The
/// judge does not follow this, so nothing but the answer counts.
pub fn full_region() -> Result<(usize, [Result<(), VmError>; 2]), VmError> {
    let (alloc, mask) = (&mut unlimited(), Nest::default());
    let places = Places {
        spaces: 1 + vm::MAX_REGION_MAPPINGS / vm::MAX_SPACE_MAPPINGS,
        roots: 1,
        objects: 1,
        regions: 2,
    };
    let board = machine_for(places.spaces, 1, false, true, Slip::None);
    let core = VmCore::try_new(board, places, alloc)?;
    let (region, other) = (core.region_create(u64::MAX)?, core.region_create(u64::MAX)?);
    let object = core.object_create(region, 1, None)?;
    let mut map = |space: SpaceKey, at: u64, region| {
        let request = Request {
            start: LEAF + 2 * at * PAGE,
            len: PAGE,
            ..whole(object, region)
        };
        core.map(rest(&mask), space.area(), &request, alloc)
    };
    let mut mappings = 0;
    loop {
        let space = core.space_create(region, USER_START, ROOT)?;
        for at in 0..vm::MAX_SPACE_MAPPINGS as u64 {
            let got = map(space, at, region);
            if got.is_err() {
                return Ok((mappings, [got, map(space, at, other)]));
            }
            mappings += 1;
        }
    }
}

/// Ask a core that has a place for one space and one object for what it does not have: more places, code
/// that is not in the image, and addresses that no root slot of a space reaches. One space after the other
/// comes into the place, and each begins in another root slot. Then end all that there is. The region pays for
/// nothing then, and it can only close if no refused call has left something there. The judge does not follow
/// this. `Err` names the first wrong answer.
pub fn small_core() -> Result<(), String> {
    let (alloc, mask) = (&mut unlimited(), Nest::default());
    let places = Places {
        spaces: 1,
        roots: 2,
        objects: 1,
        regions: 1,
    };
    let failed = |error: VmError| format!("no core: {error:?}");
    let core = VmCore::try_new(machine(1, false, true, Slip::None), places, alloc);
    let core = core.map_err(failed)?;
    let region = core.region_create(u64::MAX).map_err(failed)?;
    fn right<T: core::fmt::Debug + PartialEq>(
        what: String,
        got: Result<T, VmError>,
        want: Result<T, VmError>,
    ) -> Result<(), String> {
        match got == want {
            true => Ok(()),
            false => Err(format!("{what}: {got:?} and not {want:?}")),
        }
    }
    let code = |(first, pages)| {
        let got = core.code_create(region, first, pages);
        (
            format!("{pages} pages of code from {first:#x}"),
            got.map(drop),
        )
    };
    for part in [
        (0, 0),
        (0, CODE + 1),
        (CODE, 1),
        (u64::MAX, 1),
        (u64::MAX, 2),
    ] {
        let (what, got) = code(part);
        right(what, got, Err(VmError::Range))?;
    }
    let (object, rights) = core.object_create(region, 1, None).map_err(failed)?;
    let (what, got) = code((0, 1));
    right(what, got, Err(VmError::Limit))?;
    let more = core.object_create(region, 1, None).map(drop);
    right("one more object".into(), more, Err(VmError::Limit))?;

    for first in [0, 3, USER_END / ROOT - 2, 1] {
        let (start, end) = ((first * ROOT).max(USER_START), (first + 2) * ROOT);
        let what = format!("a space from root slot {first} on");
        if first != 0 {
            let more = core.space_create(region, start - PAGE, end);
            right(
                format!("{what} and one page more"),
                more,
                Err(VmError::Limit),
            )?;
        }
        let space = core.space_create(region, start, end).map_err(failed)?;
        let more = core.space_create(region, start, end).map(drop);
        right("one more space".into(), more, Err(VmError::Limit))?;
        // Its last page, then nothing before and behind.
        let request = Request {
            start: end - PAGE,
            len: PAGE,
            ..whole((object, rights), region)
        };
        right(
            what.clone(),
            core.map(rest(&mask), space.area(), &request, alloc),
            Ok(()),
        )?;
        let got = core.fault(rest(&mask), space, end - PAGE, Access::Write, alloc);
        // The object keeps its page, so only the first space brings one.
        let committed = first == 0;
        let there = got == Ok(Resolved::Mapped { committed });
        let mapping = core.mapping_at(rest(&mask), space, end - PAGE);
        if !there || !matches!(mapping, Ok(Some(m)) if m.start == end - PAGE) {
            return Err(format!("{what}: {got:?} and {mapping:?}"));
        }
        let outside = [0, PAGE, start - PAGE, end, end + ROOT, USER_END, u64::MAX];
        let within = [start, end - 2 * PAGE];
        for addr in outside.into_iter().chain(within) {
            let got = core.fault(rest(&mask), space, addr, Access::Read, alloc);
            let mapping = core.mapping_at(rest(&mask), space, addr);
            let event = matches!(got, Ok(Resolved::Event(vm::FaultEvent::NoMapping)));
            if !event || !matches!(mapping, Ok(None)) {
                return Err(format!("{what}, {addr:#x}: {got:?} and {mapping:?}"));
            }
        }
        let ended = core.space_destroy(rest(&mask), space, 1);
        let ended = ended.map(|slice| (slice.steps, slice.end.map(|gone| gone.space())));
        right(format!("the end of {what}"), ended, Ok((1, Some(space))))?;
        // Whoever still has the old id finds nothing, wherever the next space begins.
        let late = core.mapping_at(rest(&mask), space, end - PAGE).map(drop);
        right(format!("{what} after its end"), late, Err(VmError::Stale))?;
    }
    // The object has one page, so its index has one node. That of code needs none.
    let all = |steps| {
        Ok(Slice {
            steps,
            end: Some(()),
        })
    };
    let ended = core.object_destroy(rest(&mask), object, 1);
    right("the end of the object".into(), ended, all(1))?;
    let (key, _) = core.code_create(region, CODE - 1, 1).map_err(failed)?;
    let ended = core.object_destroy(rest(&mask), key, 1);
    right("the end of the code".into(), ended, all(0))?;
    let charged = core.charged(region);
    right("what the region still pays for".into(), charged, Ok(0))?;
    let ended = core.region_close(rest(&mask), region, 1, alloc);
    right("the end of the region".into(), ended, all(0))
}

/// End a space and then an object of it, one step in each slice. The space has two mappings of the object
/// and 130 of one page. The larger one reaches over the border of two root slots and has pages behind two of
/// the three leaf tables that begin there. The object has pages in two of its three nodes. So the later root
/// slot takes two steps, one for each table. The earlier one takes two for its tables, in the second of which
/// the first records go, and two more for the other records. The object takes one for each node that is there and
/// one for that above them. The reference judges it all, and the answer is how many steps each of the two had.
pub fn ends_in_steps() -> Result<([u64; 2], Outcome), VmError> {
    const PAGES: u64 = 3 * FANOUT as u64;
    const BORDER: u64 = 3 * ROOT;
    let mask = Nest::default();
    let board = machine(1, false, true, Slip::None);
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited())?;
    let slots = first_slots(&core, Campaign::OnePage, 1)?;
    let space = first_space(&core)?;
    let region = slots.regions[1];
    let go = |what| call(&core, rest(&mask), what, &mut unlimited());
    let map = |object, start, pages| {
        let request = Request {
            start,
            len: pages * PAGE,
            ..whole(object, region)
        };
        go(What::Map(space.area(), request)).map(drop)
    };
    let own = new_object(&core, 0, PAGES, Some(space))?;
    let first = BORDER - 2 * PAGE;
    map(own, first, PAGES)?;
    for at in 0..130 {
        map(slots.objects[0], 2 * ROOT + 2 * at * PAGE, 1)?;
    }
    for page in [first, BORDER, first + 1029 * PAGE, 2 * ROOT] {
        go(What::Fault(space, page, Access::Write))?;
    }
    let steps = |what| {
        let slices = || core.hardware().world().tally.get("slice").copied();
        let before = slices().unwrap_or(0);
        go(what)?;
        Ok::<_, VmError>(1 + slices().unwrap_or(0) - before)
    };
    let steps = [
        steps(What::DestroySpace(space))?,
        steps(What::DestroyObject(own.0))?,
    ];
    clean_up(&mut core);
    let outcome = core.hardware().world().outcome();
    Ok((steps, outcome))
}

/// Discard across every border at which a discard has to stop and go on: the end of a leaf table and that of a
/// node of the index, which are different pages here, a gap between two mappings, and a node that the object
/// does not have. What lies beside the range stays. Then try it where the handle cannot write, and in an object
/// that others can map. The reference judges each step.
pub fn discards_across_borders() -> Result<Outcome, VmError> {
    const PAGES: u64 = FANOUT as u64 + 188;
    let mask = Nest::default();
    let board = machine(1, false, true, Slip::None);
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited())?;
    let slots = first_slots(&core, Campaign::OnePage, 1)?;
    let (space, region) = (slots.spaces[0], slots.regions[1]);
    let go = |what| call(&core, rest(&mask), what, &mut unlimited());
    let map = |start, (object, rights), pages, perm| {
        let request = Request {
            start,
            len: pages * PAGE,
            perm,
            ..whole((object, rights), region)
        };
        go(What::Map(space.area(), request))
    };
    let touch = |start: u64, pages: &[u64], access| {
        pages.iter().try_for_each(|page| {
            let word = start + page * PAGE;
            go(What::Copy(space, (word, word + WORD), access)).map(drop)
        })
    };
    let refused = |span, error| match go(What::Discard(space.area(), span)) {
        Err(got) if got == error => Ok(()),
        _ => Err(VmError::Busy),
    };

    // The leaf table ends in front of page 412, and the node behind page 511.
    let first = 2 * ROOT + 100 * PAGE;
    let own = new_object(&core, 0, PAGES, Some(space))?;
    map(first, own, PAGES, Perm::RW)?;
    let pages = [0, 1, 411, 412, 511, 512, PAGES - 2, PAGES - 1];
    touch(first, &pages, Access::Write)?;
    go(What::Discard(
        space.area(),
        (first + PAGE, first + (PAGES - 1) * PAGE),
    ))?;
    touch(first, &pages, Access::Read)?;

    // A gap, and then an object of which only the second node is there.
    let behind = first + (PAGES + 10) * PAGE;
    let sparse = new_object(&core, 0, PAGES, Some(space))?;
    map(behind, sparse, PAGES, Perm::RW)?;
    touch(behind, &[600], Access::Write)?;
    touch(first, &pages, Access::Write)?;
    go(What::Discard(
        space.area(),
        (first + PAGE, behind + PAGES * PAGE),
    ))?;
    touch(first, &pages, Access::Read)?;
    touch(behind, &[0, 600], Access::Read)?;

    // The program could not write what it finds then, or others would find it.
    let start = behind + (PAGES + 10) * PAGE;
    let (closed, _) = new_object(&core, 0, 4, Some(space))?;
    map(start, (closed, Rights::MAP_READ), 4, Perm::R)?;
    let open = start + 4 * PAGE;
    map(open, new_object(&core, 0, 4, None)?, 4, Perm::RW)?;
    touch(start, &[0, 1], Access::Read)?;
    touch(open, &[0, 1], Access::Write)?;
    refused((start, open), VmError::Rights)?;
    refused((open, open + 4 * PAGE), VmError::Rule)?;
    refused((behind, start + PAGE), VmError::Rights)?;
    touch(open, &[0, 1], Access::Read)?;
    compare(&core, &[first, behind, start, open]);
    clean_up(&mut core);
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

/// Split mappings and put them together again. After each step both have the same parts and charge the same
/// for them: when parts differ in what they allow, when they are alike again, when a part reaches beyond the
/// root slots of the call, and when the space has room for one more mapping but the call needs two.
pub fn parts_of_mappings() -> Result<Outcome, VmError> {
    let board = machine(1, false, true, Slip::None);
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited())?;
    let slots = first_slots(&core, Campaign::OnePage, 1)?;
    let done = cut_and_join(&core, (slots.spaces[0], slots.regions[1]));
    // After a first difference a later call can fail too. The first one is the reason.
    if core.hardware().world().fault.is_none() {
        done?;
        clean_up(&mut core);
    }
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

fn cut_and_join(
    core: &VmCore<Board>,
    (space, region): (SpaceKey, RegionKey),
) -> Result<(), VmError> {
    let mask = Nest::default();
    let go = |what| call(core, rest(&mask), what, &mut unlimited());
    let object = new_object(core, 0, 1 << 30, None)?;
    let map = |start, len| {
        let request = Request {
            start,
            len,
            ..whole(object, region)
        };
        go(What::Map(space.area(), request))
    };
    go(What::Unmap(space.area(), HALVES))?;
    // In one root slot, and across four of them.
    for (start, end, cut) in [
        (
            2 * ROOT,
            2 * ROOT + 8 * PAGE,
            (2 * ROOT + 2 * PAGE, 2 * ROOT + 5 * PAGE),
        ),
        (4 * ROOT, 8 * ROOT, (5 * ROOT + LEAF, 5 * ROOT + 2 * LEAF)),
    ] {
        let (from, to) = cut;
        let edges = [5 * ROOT, 6 * ROOT, 6 * ROOT - PAGE, 7 * ROOT];
        let mut pages = vec![start, from - PAGE, from, to - PAGE, to, end - PAGE];
        pages.extend(
            edges
                .into_iter()
                .filter(|page| contains((start, end), *page)),
        );
        let protect = |span, perm| {
            go(What::Protect(space.area(), span, perm))?;
            compare(core, &pages);
            Ok::<(), VmError>(())
        };
        map(start, end - start)?;
        go(What::Fault(space, to, Access::Write))?;
        protect(cut, Perm::R)?;
        // In a copy of the space they are parts of one map too.
        copy_alone(core, space, region)?;
        let forked = core.hardware().world().cpus[0].forked.take();
        let (child, copies) = forked.ok_or(VmError::Stale)?;
        let all = child.area();
        go(What::Protect(all, cut, Perm::RW))?;
        compare(core, &pages);
        // What the copy maps itself is none, also where it goes on with the next page of the object.
        let border = (end - PAGE, end + PAGE);
        for _ in 0..4 {
            let request = Request {
                start: end,
                len: PAGE,
                offset: end - start,
                ..whole(object, region)
            };
            go(What::Map(all, request))?;
            go(What::Protect(all, border, Perm::R))?;
            compare(core, &pages);
            go(What::Protect(all, border, Perm::RW))?;
            go(What::Unmap(all, (end, end + PAGE)))?;
        }
        go(What::DestroySpace(child))?;
        for copy in copies {
            go(What::DestroyObject(copy))?;
        }
        protect(cut, Perm::RW)?;
        protect((start, to), Perm::R)?;
        protect((from, end), Perm::R)?;
        protect((start, end), Perm::RW)?;
        go(What::Unmap(space.area(), (start, end)))?;
        compare(core, &pages);
    }

    // One more mapping has room, and both cuts are in the last one.
    let last = 9 * ROOT;
    map(last, 8 * PAGE)?;
    for at in 1..vm::MAX_SPACE_MAPPINGS as u64 - 1 {
        map(last + 16 * at * PAGE, PAGE)?;
    }
    let both = (last + 2 * PAGE, last + 5 * PAGE);
    if go(What::Protect(space.area(), both, Perm::R)) != Err(VmError::Limit) {
        return Err(VmError::Busy);
    }
    let pages = [last, both.0, both.1, last + 7 * PAGE];
    compare(core, &pages);
    go(What::Protect(space.area(), (last, both.1), Perm::R))?;
    compare(core, &pages);
    if map(last + 8 * PAGE, PAGE) != Err(VmError::Limit) {
        return Err(VmError::Busy);
    }
    Ok(())
}

/// Areas on one CPU: what each right allows, that an area takes all with it that is in it, that the end of a
/// region does not ask them, how the two sides of a fork change theirs, and how many a space can have. `Err`
/// names the first call with an answer that the spec does not allow. The reference judges each one too.
pub fn rights_of_areas() -> Result<Outcome, String> {
    on_one_cpu(use_rights)
}

/// What a space that stands still answers with nobody else there, before it is forked and after that: every
/// change waits, a thread waits for a private page, and one of a shared page comes in. When the space is let go,
/// all of it works. If it ends meanwhile, it cannot be forked any more, and it has its place until it is let go,
/// also without any mapping. `Err` names the first call with an answer that the spec does not allow.
pub fn still_space() -> Result<Outcome, String> {
    on_one_cpu(ask_while_still)
}

fn on_one_cpu(
    script: impl FnOnce(&VmCore<Board>) -> Result<(), String>,
) -> Result<Outcome, String> {
    let board = machine(1, false, true, Slip::None);
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited()).map_err(no_core)?;
    let done = script(&core);
    // After a first difference a later call can fail too. The first one is the reason.
    if core.hardware().world().fault.is_none() {
        done?;
        clean_up(&mut core);
    }
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

fn no_core(error: VmError) -> String {
    format!("no core: {error:?}")
}

fn use_rights(core: &VmCore<Board>) -> Result<(), String> {
    const RIGHTS: [AreaRights; 4] = [
        AreaRights::MAP,
        AreaRights::UNMAP,
        AreaRights::PROTECT,
        AreaRights::SUBDIVIDE,
    ];
    const AROUND: Span = (3 * ROOT - 2 * LEAF, 3 * ROOT + 2 * LEAF);
    const LOW: Span = (3 * ROOT - LEAF, 3 * ROOT + LEAF);
    const HIGH: Span = (3 * ROOT + LEAF, 3 * ROOT + 2 * LEAF);
    const LATE: Span = (5 * ROOT, 5 * ROOT + LEAF);
    let mask = Nest::default();
    let slots = first_slots(core, Campaign::OnePage, 1).map_err(no_core)?;
    let (space, shared) = (slots.spaces[0], slots.objects[0]);
    let (home, payer) = (slots.regions[0], slots.regions[1]);
    let own = new_object(core, 0, 2 * FANOUT as u64, Some(space)).map_err(no_core)?;
    let expect = |what: What, want: Result<(), VmError>| {
        let got = call(core, rest(&mask), what, &mut unlimited()).map(drop);
        if got == want {
            return Ok(());
        }
        Err(format!("{what:x?} gave {got:?} and not {want:?}"))
    };
    let make = |around, span, rights| {
        expect(What::MakeArea(around, span, rights), Ok(()))?;
        let made = core.hardware().world().cpus[0].area.take();
        made.ok_or_else(|| "an area without a key".to_owned())
    };
    let part = |object, region, (start, end): Span| Request {
        start,
        len: end - start,
        ..whole(object, region)
    };
    let write = |addr| {
        let word = (addr, addr + WORD);
        expect(What::Copy(space, word, Access::Write), Ok(()))
    };
    let pages = [LOW.0, 3 * ROOT, HIGH.0, LATE.0];

    let all = space.area();
    for lacks in RIGHTS {
        let others = RIGHTS.into_iter().filter(|right| *right != lacks);
        let rights = others.fold(AreaRights::NONE, AreaRights::union);
        let needs = |right| match rights.contains(right) {
            true => Ok(()),
            false => Err(VmError::Rights),
        };
        let area = make(all, AROUND, rights)?;
        let map = What::Map(area, part(own, payer, LOW));
        expect(map, needs(AreaRights::MAP))?;
        write(3 * ROOT)?;
        let protect = What::Protect(area, LOW, Perm::R);
        expect(protect, needs(AreaRights::PROTECT))?;
        expect(What::Discard(area, LOW), needs(AreaRights::UNMAP))?;
        expect(What::Unmap(area, LOW), needs(AreaRights::UNMAP))?;
        // The right is asked for before the range.
        let beyond = needs(AreaRights::UNMAP).and(Err(VmError::Range));
        expect(What::Unmap(area, LATE), beyond)?;
        expect(What::Discard(area, LATE), beyond)?;
        // It cannot give what it does not have.
        let more = What::MakeArea(area, HIGH, lacks);
        expect(more, Err(VmError::Rights))?;
        let same = What::MakeArea(area, HIGH, rights);
        expect(same, needs(AreaRights::SUBDIVIDE))?;
        let inner = core.hardware().world().cpus[0].area.take();
        if let Some(inner) = inner {
            let end = What::EndArea(area, inner);
            expect(end, needs(AreaRights::UNMAP))?;
        }
        compare(core, &pages);
        expect(What::EndArea(all, area), Ok(()))?;
        expect(What::Unmap(area, LOW), Err(VmError::Stale))?;
        compare(core, &pages);
    }

    // Three with the same range. The middle one goes with the inner one, and the outer one stays.
    let outer = make(all, AROUND, AreaRights::ALL)?;
    let middle = make(outer, AROUND, AreaRights::ALL)?;
    let inner = make(middle, AROUND, WITHOUT_UNMAP)?;
    expect(What::Map(inner, part(own, payer, LOW)), Ok(()))?;
    write(3 * ROOT)?;
    expect(What::Unmap(middle, LOW), Err(VmError::Overlap))?;
    compare(core, &pages);
    // It goes only through the one in which it was made.
    expect(What::EndArea(all, inner), Err(VmError::Stale))?;
    expect(What::EndArea(outer, middle), Ok(()))?;
    for gone in [middle, inner] {
        expect(What::Discard(gone, LOW), Err(VmError::Stale))?;
    }
    compare(core, &pages);
    expect(What::Map(outer, part(own, payer, LOW)), Ok(()))?;
    write(3 * ROOT)?;

    // Each side of a fork has the areas that were there, and changes them alone.
    let inner = make(outer, HIGH, WITHOUT_PROTECT)?;
    let larger = What::MakeArea(inner, AROUND, AreaRights::NONE);
    expect(larger, Err(VmError::Range))?;
    expect(What::Map(inner, part(shared, payer, HIGH)), Ok(()))?;
    copy_alone(core, space, home).map_err(|error| format!("a fork gave {error:?}"))?;
    let made = {
        let mut world = core.hardware().world();
        let cpu = &mut world.cpus[0];
        cpu.forked.take().zip(cpu.copies.take())
    };
    let ((child, objects), copies) = made.ok_or("a fork without a child")?;
    let copy = |key| {
        let copy = copies.area(key);
        copy.ok_or_else(|| format!("{key:x?} has no copy"))
    };
    let late = make(all, LATE, AreaRights::ALL)?;
    if let Some(copy) = copies.area(late) {
        return Err(format!("{late:x?} is younger than its copy {copy:x?}"));
    }
    let other = make(child.area(), LATE, WITHOUT_UNMAP)?;
    let protect = What::Protect(copy(inner)?, HIGH, Perm::R);
    expect(protect, Err(VmError::Rights))?;
    expect(What::EndArea(copy(outer)?, copy(inner)?), Ok(()))?;
    compare(core, &pages);
    expect(What::Unmap(inner, HIGH), Ok(()))?;
    expect(What::EndArea(all, late), Ok(()))?;
    expect(What::Map(other, part(shared, payer, LATE)), Ok(()))?;
    compare(core, &pages);
    expect(What::DestroySpace(child), Ok(()))?;
    for object in objects {
        expect(What::DestroyObject(object), Ok(()))?;
    }

    // An area comes and goes in one step, and that has the locks of at most eight root slots.
    let nine = What::MakeArea(all, (10 * ROOT, 19 * ROOT), AreaRights::ALL);
    expect(nine, Err(VmError::Limit))?;
    let eight = make(all, (10 * ROOT, 18 * ROOT), AreaRights::ALL)?;
    expect(What::EndArea(all, eight), Ok(()))?;

    // Who pays for a mapping can always end it.
    let fixed = make(all, LATE, WITHOUT_UNMAP)?;
    expect(What::Map(fixed, part(shared, payer, LATE)), Ok(()))?;
    expect(What::Unmap(fixed, LATE), Err(VmError::Rights))?;
    expect(What::CloseRegion(payer), Ok(()))?;
    compare(core, &pages);
    expect(What::Map(fixed, part(shared, home, LATE)), Ok(()))?;

    // The next space in the same place has none of them. The whole space counts as one.
    expect(What::DestroySpace(space), Ok(()))?;
    expect(What::DestroyObject(own.0), Ok(()))?;
    let next = first_space(core).map_err(no_core)?;
    compare(core, &pages);
    let (all, mut last) = (next.area(), next.area());
    for at in 1..vm::MAX_AREAS as u64 {
        let start = LOW.0 + at * PAGE;
        last = make(all, (start, start + PAGE), AreaRights::NONE)?;
    }
    let more = What::MakeArea(all, HIGH, AreaRights::NONE);
    expect(more, Err(VmError::Limit))?;
    expect(What::EndArea(all, last), Ok(()))?;
    expect(more, Ok(()))?;
    compare(core, &pages);
    Ok(())
}

fn ask_while_still(core: &VmCore<Board>) -> Result<(), String> {
    const OWN: Span = (2 * ROOT, 2 * ROOT + LEAF);
    const INNER: Span = (3 * ROOT, 3 * ROOT + LEAF);
    const FREE: Span = (4 * ROOT, 4 * ROOT + LEAF);
    const LATE: Span = (5 * ROOT, 5 * ROOT + LEAF);
    let mask = Nest::default();
    let slots = first_slots(core, Campaign::OnePage, 1).map_err(no_core)?;
    let (space, shared) = (slots.spaces[0], slots.objects[0]);
    let (home, payer) = (slots.regions[0], slots.regions[1]);
    let all = space.area();
    let own = new_object(core, 0, FANOUT as u64, Some(space)).map_err(no_core)?;
    let expect = |what: What, want: Answer| {
        let got = call(core, rest(&mask), what, &mut unlimited());
        if got == want {
            return Ok(());
        }
        Err(format!("{what:x?} gave {got:?} and not {want:?}"))
    };
    let works = |what: What| {
        let got = call(core, rest(&mask), what, &mut unlimited());
        got.map(drop)
            .map_err(|error| format!("{what:x?} gave {error:?}"))
    };
    let map = |object, (start, end): Span| {
        let request = Request {
            start,
            len: end - start,
            ..whole(object, home)
        };
        What::Map(all, request)
    };
    let word = (OWN.0, OWN.0 + WORD);
    works(map(own, OWN))?;
    works(What::Copy(space, word, Access::Write))?;
    let inner = first_area(core, all, INNER).map_err(no_core)?;
    let changes = [
        map(shared, FREE),
        What::Protect(all, OWN, Perm::R),
        What::Unmap(all, OWN),
        What::MakeArea(all, LATE, AreaRights::ALL),
        What::EndArea(all, inner),
        What::Hold(space),
    ];

    works(What::Hold(space))?;
    for (at, fork) in [None, Some(What::Fork(space, home))]
        .into_iter()
        .enumerate()
    {
        if let Some(fork) = fork {
            works(fork)?;
        }
        for what in changes {
            expect(what, Err(VmError::Busy))?;
        }
        expect(What::Discard(all, OWN), Ok(0))?;
        expect(What::Fault(space, OWN.0, Access::Write), Ok(4))?;
        expect(What::Copy(space, word, Access::Read), Ok(4))?;
        let page = HALVES.0 + at as u64 * PAGE;
        expect(What::Fault(space, page, Access::Write), Ok(3))?;
    }
    // This region pays for the mapping of the shared object.
    expect(What::CloseRegion(payer), Err(VmError::Busy))?;
    works(What::LetGo(space))?;

    // The first page is there, so the write gets a copy of it.
    expect(What::Fault(space, OWN.0, Access::Write), Ok(2))?;
    // All bytes of the word, and nothing stopped it.
    expect(What::Copy(space, word, Access::Read), Ok(8 * WORD))?;
    compare(core, &[OWN.0, INNER.0, FREE.0, LATE.0]);
    expect(What::Discard(all, OWN), Ok(LEAF))?;
    for what in changes {
        works(what)?;
    }
    works(What::LetGo(space))?;
    works(What::CloseRegion(payer))?;
    compare(core, &[OWN.0, INNER.0, FREE.0, LATE.0]);

    // The first one has its fork behind it and keeps its mapping until it is let go. The second has one too.
    let other = first_space(core).map_err(no_core)?;
    works(What::Map(other.area(), whole(shared, home)))?;
    let empty = first_space(core).map_err(no_core)?;
    for (space, is_forked) in [(space, true), (other, false), (empty, false)] {
        works(What::Hold(space))?;
        if is_forked {
            works(What::Fork(space, home))?;
        }
        expect(What::DestroySpace(space), Err(VmError::Busy))?;
        expect(What::Fork(space, home), Err(VmError::Stale))?;
        works(What::LetGo(space))?;
        works(What::DestroySpace(space))?;
        expect(What::Hold(space), Err(VmError::Stale))?;
    }
    Ok(())
}

/// Load a program that needs two nodes of the index, and run every page of it. As long as nobody has loaded
/// its last page it cannot become code, and it stays memory that can be written. The reference judges each
/// step, and in the end all is taken apart. The pool has these pages and no more.
pub fn large_program() -> Result<Outcome, VmError> {
    const PAGES: u64 = FANOUT as u64 + 3;
    let mask = Nest::default();
    let board = machine(1, false, true, Slip::None);
    board.world().pages_left = PAGES as usize;
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited())?;
    let slots = first_slots(&core, Campaign::OnePage, 1)?;
    let memory = new_object(&core, 0, PAGES, None)?.0;
    let go = |what| call(&core, rest(&mask), what, &mut unlimited());
    go(What::Load(memory, (0, PAGES - 1)))?;
    if go(What::Seal(memory)) != Err(VmError::Range) {
        return Err(VmError::Rule);
    }
    go(What::Load(memory, (PAGES - 1, PAGES)))?;
    let place = (slots.spaces[0], slots.regions[1]);
    run_sealed(&core, place, memory, (2 * ROOT, PAGES))?;
    clean_up(&mut core);
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

/// Each seal that has to be refused although nobody else is there: when the machine does not seal every page,
/// when a fork has a page too, and when the object is sealed or part of the image. After each refusal the
/// object has its contents, and it can be sealed once nothing speaks against that any more. A page that the
/// machine has sealed speaks against it until a copy has taken its place.
pub fn refused_seals() -> Result<Outcome, VmError> {
    const PAGES: u64 = 2;
    let mask = Nest::default();
    let board = machine(1, false, true, Slip::None);
    let mut core = VmCore::try_new(board, PLACES, &mut unlimited())?;
    let slots = first_slots(&core, Campaign::OnePage, 1)?;
    let (space, region) = (slots.spaces[0], slots.regions[1]);
    let go = |what| call(&core, rest(&mask), what, &mut unlimited());
    let refused = |what| match go(what) {
        Err(VmError::Rule) => Ok(()),
        _ => Err(VmError::Rights),
    };
    let span = (2 * ROOT, 2 * ROOT + PAGES * PAGE);
    let (memory, rights) = new_object(&core, 0, PAGES, Some(space))?;
    go(What::Load(memory, (0, PAGES)))?;

    // One of the two pages is sealed then. It can be read, and a write gets a copy.
    core.hardware().world().seals_left = 1;
    let half = core.object_seal(rest(&mask), memory);
    core.hardware().world().seals_left = usize::MAX;
    if half != Err(VmError::Rule) {
        return Err(VmError::Rights);
    }
    let request = Request {
        start: span.0,
        len: PAGES * PAGE,
        ..whole((memory, rights), region)
    };
    go(What::Map(space.area(), request))?;
    let busy = go(What::Load(memory, (0, 1)));
    if busy != Err(VmError::Busy) {
        return Err(VmError::Rights);
    }
    for access in [Access::Read, Access::Write] {
        go(What::Copy(space, span, access))?;
    }

    copy_alone(&core, space, region)?;
    let forked = core.hardware().world().cpus[0].forked.take();
    let (child, copies) = forked.ok_or(VmError::Stale)?;
    go(What::Unmap(space.area(), span))?;
    refused(What::Seal(memory))?;
    refused(What::Load(memory, (0, 1)))?;
    go(What::DestroySpace(child))?;
    for copy in copies {
        go(What::DestroyObject(copy))?;
    }

    let sealed = run_sealed(&core, (space, region), memory, (span.0, PAGES))?.0;
    go(What::Unmap(space.area(), span))?;
    refused(What::Seal(sealed))?;
    refused(What::Load(sealed, (0, 1)))?;
    // Who gets its place next has an object of memory.
    go(What::DestroyObject(sealed))?;
    let (next, _) = new_object(&core, 0, PAGES, None)?;
    go(What::Load(next, (0, PAGES)))?;

    let home = core.hardware().world().regions[0];
    let (code, _) = core.code_create(home.0, OBJECT_OF_CODE.0, OBJECT_OF_CODE.1)?;
    {
        let mut world = core.hardware().world();
        let id = model_object(&mut world.model, home.1, OBJECT_OF_CODE.1, true)?.object;
        world.objects.push(Object {
            key: Some(code),
            id,
            home: home.1,
            owner: None,
            pages: OBJECT_OF_CODE.1,
            is_code: true,
            is_sealed: false,
            life: Life::Live,
        });
    }
    refused(What::Seal(code))?;
    clean_up(&mut core);
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

/// Run one campaign with one seed. With `whole` a flush drops all of a space, as [`Spaces`] wants it, and
/// the tables that it writes are compared. `Err` says that the run itself did not come to its end.
pub fn run(campaign: Campaign, seed: u64, whole: bool, slip: Slip) -> Result<Outcome, String> {
    let cpus = match campaign.cases() {
        Some(_) => 2,
        None => 2 + (seed % 3) as usize,
    };
    let board = machine(cpus, campaign.is_short(seed), whole, slip);
    let mut places = PLACES;
    if campaign.cases().is_some() {
        // A fork looks at each root slot, and so does each slice of an end. There are only a few here, or
        // nearly all stops would lie before empty ones.
        places.roots = 4;
        board.world().ends = (USER_START, 4 * ROOT);
    }
    if campaign == Campaign::Ends {
        // The first ones take all of them, so a fork finds none.
        places.objects = 4;
        board.world().object_places = 4;
    }
    let failed = |error: VmError| format!("no core: {error:?}");
    let mut core = VmCore::try_new(board, places, &mut unlimited()).map_err(failed)?;
    let slots = Mutex::new(first_slots(&core, campaign, cpus).map_err(failed)?);

    let steps = match campaign {
        Campaign::OnePage => 1,
        _ if campaign.cases().is_some() => 1,
        _ => 40,
    };
    // PCT stops a CPU once, at one of so many yields. A CPU that waits makes no progress then. The
    // small campaigns choose the CPU themselves.
    let pct = |depth| ScheduleMode::pct(depth, 1 << 13).map_err(|e| format!("PCT mode: {e:?}"));
    let mode = match campaign.cases() {
        Some(_) => pct(1)?,
        None if seed.is_multiple_of(2) => ScheduleMode::Uniform,
        None => pct(2)?,
    };
    {
        let mut world = core.hardware().world();
        world.alone = false;
        world.turns = campaign.cases().map(|cases| Turns {
            left: seed / cases,
            now: 0,
            each: false,
            gives: match campaign {
                Campaign::Ends => Some(WITH_TABLES),
                Campaign::Forks if fork_case(seed % cases).2 => Some(BETWEEN),
                Campaign::Areas if area_case(seed % cases).1 => Some(BETWEEN),
                _ => None,
            },
        });
    }
    let on_cpu = |vcpu: &mut cpu::Cpu| {
        let id = vcpu.id();
        CPU.set(id);
        let mask = Nest::default();
        let hook = Hook {
            lab: LabYield::new(vcpu),
            mask: &mask,
            board: core.hardware(),
        };
        if slip == Slip::Masked {
            mask.locks.set(1);
        }
        let mut script = Script {
            campaign,
            core: &core,
            slots: &slots,
            at: At {
                cpu: id,
                mask: &mask,
                hook: &hook,
            },
            rng: DetRng::new(
                (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ ((id as u64 + 1) << 32 | campaign as u64),
            ),
        };
        if campaign.cases().is_some() {
            hook.yield_at("vm_start");
        }
        for _ in 0..steps {
            if script.world().fault.is_some() {
                break;
            }
            match campaign {
                Campaign::Pairs => script.part(seed / PARTS.pow(id as u32) % PARTS),
                Campaign::Forks => {
                    let (parts, is_child, _) = fork_case(seed % FORK_CASES);
                    script.fork_part(parts[id], usize::from(id == 1 && is_child));
                }
                Campaign::Loads => {
                    script.load_part(seed / LOAD_PARTS.pow(id as u32) % LOAD_PARTS);
                }
                Campaign::Areas => {
                    script.area_part(area_case(seed % AREA_CASES).0[id]);
                }
                Campaign::Ends => {
                    script.end_part(seed / END_PARTS.pow(id as u32) % END_PARTS);
                }
                Campaign::OnePage => {
                    let space = script.slots().spaces[0];
                    script.touch(space, ROOT + 5 * LEAF, Access::Write);
                }
                _ => script.act(),
            }
        }
        // It still answers the others.
        script.world().cpus[id].done = true;
        loop {
            let mut world = script.world();
            if world.fault.is_some() || world.cpus.iter().all(|cpu| cpu.done) {
                // Whoever still waits for its turn would not get it from a CPU that has left.
                world.turns = None;
                break;
            }
            drop(world);
            hook.yield_at("vm_idle");
        }
        hook.lab.finish()
    };
    let explore = || cpu::explore_with_mode(cpus, mode, seed, 1 << 17, on_cpu);
    let Ok(ran) = catch_unwind(AssertUnwindSafe(explore)) else {
        return Ok(after_panic(&core, "a virtual CPU panicked"));
    };
    if ran.is_err() && core.hardware().world().fault.is_none() {
        return Err(format!("fos-lab stopped: {:?}", ran.err()));
    }
    if core.hardware().world().fault.is_none() {
        core.hardware().world().alone = true;
        if catch_unwind(AssertUnwindSafe(|| clean_up(&mut core))).is_err() {
            return Ok(after_panic(&core, "the clean-up after the run panicked"));
        }
    }
    let outcome = core.hardware().world().outcome();
    Ok(outcome)
}

/// What a run has found that ended with a panic. The panic itself has said more.
fn after_panic(core: &VmCore<Board>, what: &str) -> Outcome {
    let world = core.hardware().ram().world.lock();
    let mut world = world.unwrap_or_else(PoisonError::into_inner);
    world.blame(|| what.to_owned());
    world.outcome()
}

fn first_slots(core: &VmCore<Board>, campaign: Campaign, cpus: usize) -> Result<Slots, VmError> {
    let alloc = &mut unlimited();
    let limit = core.hardware().world().budget();
    let (regions, objects, spaces) = match campaign {
        Campaign::Mixed | Campaign::Short | Campaign::Nested => (3, 3, 2),
        Campaign::Apart | Campaign::Together => (2, cpus, 1),
        Campaign::OnePage => (2, 1, 1),
        Campaign::Pairs => (3, 1, 1),
        Campaign::Forks | Campaign::Loads | Campaign::Areas | Campaign::Ends => (4, 1, 1),
    };
    let owners = match campaign {
        Campaign::Mixed | Campaign::Short | Campaign::Nested => 2,
        Campaign::Forks | Campaign::Loads | Campaign::Areas | Campaign::Ends => 1,
        _ => 0,
    };
    let mut slots = Slots {
        spaces: Vec::new(),
        objects: Vec::new(),
        regions: Vec::new(),
        up: 0,
        areas: Vec::new(),
    };
    for _ in 0..regions {
        let key = core.region_create(limit)?;
        let mut world = core.hardware().world();
        let id = world.model.region_open(u64::MAX, alloc)?;
        world.regions.push((key, id, Life::Live));
        slots.regions.push(key);
    }
    let region = |at: usize| {
        let (key, id, _) = core.hardware().world().regions[at];
        (key, id)
    };
    let home = region(0);
    let owner = match campaign {
        _ if campaign.cases().is_some() => region(2),
        _ => home,
    };
    for _ in 0..spaces {
        slots.spaces.push(first_space(core)?);
    }
    let private = slots.spaces.iter().take(owners).map(|space| Some(*space));
    let more = if campaign.is_mixed() { OURS - 5 } else { 0 };
    for (at, only) in std::iter::repeat_n(None, objects)
        .chain(private)
        .chain(std::iter::repeat_n(None, more))
        .enumerate()
    {
        // The small ones are for the scripts that also end objects.
        let pages = if regions == 3 { pages_of(at) } else { 1 << 28 };
        let made = match at {
            5 => core.code_create(owner.0, OBJECT_OF_CODE.0, OBJECT_OF_CODE.1)?,
            _ => core.object_create(owner.0, pages, only)?,
        };
        let mut world = core.hardware().world();
        // What the image does not have is refused, and the region has nothing of it then.
        let strange = [
            (41, 600),
            (CODE, 1),
            (0, CODE + 1),
            (0, 0),
            (u64::MAX, 1),
            (1, u64::MAX),
        ];
        for (first, pages) in strange.into_iter().filter(|_| at == 5) {
            drop(world);
            let got = core.code_create(owner.0, first, pages);
            world = core.hardware().world();
            if got != Err(VmError::Range) {
                world.blame(|| format!("{pages} pages of code from {first} on: {got:?}"));
            }
        }
        let handle = model_object(&mut world.model, owner.1, pages, at == 5)?;
        world.objects.push(Object {
            key: Some(made.0),
            id: handle.object,
            home: owner.1,
            owner: only,
            pages,
            is_code: at == 5,
            is_sealed: false,
            life: Life::Live,
        });
        slots.objects.push(made);
    }
    if matches!(campaign, Campaign::Forks | Campaign::Loads) {
        first_fork(core, &mut slots)?;
    }
    if campaign == Campaign::Forks {
        slots.spaces.push(first_space(core)?);
    }
    if campaign == Campaign::Loads {
        first_program(core, &mut slots)?;
    }
    if campaign == Campaign::Areas {
        first_areas(core, &mut slots)?;
    }
    if campaign == Campaign::Ends {
        first_ends(core, &mut slots)?;
    }
    if campaign == Campaign::Nested {
        for space in &slots.spaces {
            first_area(core, space.area(), (ROOT - LEAF, 2 * ROOT))?;
        }
    }
    if matches!(campaign, Campaign::OnePage | Campaign::Pairs) {
        let (mask, space) = (Nest::default(), slots.spaces[0]);
        let what = What::Map(space.area(), whole(slots.objects[0], slots.regions[1]));
        call(core, rest(&mask), what, alloc)?;
        if campaign == Campaign::Pairs {
            // So there is something to clear on both sides of the border.
            for page in [ROOT - PAGE, ROOT] {
                call(
                    core,
                    rest(&mask),
                    What::Fault(space, page, Access::Write),
                    alloc,
                )?;
            }
            core.hardware().world().warm(space.place());
        }
    }
    Ok(slots)
}

/// A space for the core and the reference, at home in the first region.
fn first_space(core: &VmCore<Board>) -> Result<SpaceKey, VmError> {
    let ((home, region, _), (start, end)) = {
        let world = core.hardware().world();
        (world.regions[0], world.ends)
    };
    let key = core.space_create(home, start, end)?;
    let mut world = core.hardware().world();
    let made = world
        .model
        .space_create(region, start, end, &mut unlimited())?;
    world.spaces.push((key, made.0, made.1, Life::Live));
    Ok(key)
}

/// A program writes a word to this page before the CPUs start.
fn first_write(core: &VmCore<Board>, space: SpaceKey, page: u64) -> Result<(), VmError> {
    let (mask, fault) = (Nest::default(), What::Fault(space, page, Access::Write));
    call(core, rest(&mask), fault, &mut unlimited())?;
    let mut world = core.hardware().world();
    world.cpus[0].inside = Some(space);
    for (.., entry) in world.installed(space.place(), (page, page + PAGE)) {
        world.access(0, entry, Access::Write);
    }
    world.cpus[0].inside = None;
    Ok(())
}

/// Fork a space with nobody else there.
fn copy_alone(core: &VmCore<Board>, space: SpaceKey, region: RegionKey) -> Answer {
    let mask = Nest::default();
    let go = |what| call(core, rest(&mask), what, &mut unlimited());
    go(What::Hold(space))?;
    let made = go(What::Fork(space, region));
    let gone = go(What::LetGo(space));
    made.and(gone)
}

/// An area that is there before the CPUs start. It allows everything.
fn first_area(core: &VmCore<Board>, around: AreaKey, span: Span) -> Result<AreaKey, VmError> {
    let mask = Nest::default();
    let what = What::MakeArea(around, span, AreaRights::ALL);
    call(core, rest(&mask), what, &mut unlimited())?;
    let made = core.hardware().world().cpus[0].area.take();
    made.ok_or(VmError::Stale)
}

/// An area in another one, with a mapping in each and one beside them. The one in the inner area is of
/// the private object. Every CPU has used two pages of that one and a page of each other one.
fn first_areas(core: &VmCore<Board>, slots: &mut Slots) -> Result<(), VmError> {
    let (mask, space) = (Nest::default(), slots.spaces[0]);
    let outer = first_area(core, space.area(), OUTER)?;
    let inner = first_area(core, outer, INNER)?;
    slots.areas = vec![outer, inner];
    let (shared, own) = (slots.objects[0], slots.objects[1]);
    for (area, object, span) in [
        (outer, shared, BESIDE),
        (inner, own, MIDDLE),
        (space.area(), shared, BEHIND),
    ] {
        let what = What::Map(area, piece(object, slots.regions[1], span));
        call(core, rest(&mask), what, &mut unlimited())?;
    }
    for page in [BESIDE.0, ROOT - PAGE, ROOT, 2 * ROOT] {
        first_write(core, space, page)?;
    }
    core.hardware().world().warm(space.place());
    Ok(())
}

/// A space with a private and a shared object, and its child. Both have the page on each side of the
/// border, and the parent has written a third one since. Every CPU has used all of them.
fn first_fork(core: &VmCore<Board>, slots: &mut Slots) -> Result<(), VmError> {
    let (mask, parent) = (Nest::default(), slots.spaces[0]);
    let go = |what| call(core, rest(&mask), what, &mut unlimited());
    let write = |page| first_write(core, parent, page);
    let shared = whole(slots.objects[0], slots.regions[1]);
    go(What::Map(
        parent.area(),
        whole(slots.objects[1], slots.regions[1]),
    ))?;
    let (start, len) = (2 * ROOT, LEAF);
    go(What::Map(
        parent.area(),
        Request {
            start,
            len,
            ..shared
        },
    ))?;
    let both = [ROOT - PAGE, ROOT, 2 * ROOT];
    both.into_iter().try_for_each(write)?;
    copy_alone(core, parent, slots.regions[3])?;
    let forked = core.hardware().world().cpus[0].forked.take();
    let child = forked.ok_or(VmError::Stale)?.0;
    slots.spaces.push(child);
    write(ROOT + PAGE)?;
    for space in [parent, child] {
        for page in both {
            go(What::Fault(space, page, Access::Read))?;
        }
        core.hardware().world().warm(space.place());
    }
    Ok(())
}

/// A program in the first space, of which every CPU has run each page, and the object of a second one, which
/// has no page yet.
fn first_program(core: &VmCore<Board>, slots: &mut Slots) -> Result<(), VmError> {
    let (mask, space) = (Nest::default(), slots.spaces[0]);
    let pages = pages_of(7);
    for _ in 0..2 {
        let made = new_object(core, 2, pages, Some(space))?;
        slots.objects.push(made);
    }
    let memory = slots.objects[2].0;
    let load = What::Load(memory, (0, pages));
    call(core, rest(&mask), load, &mut unlimited())?;
    slots.objects[2] = run_sealed(core, (space, slots.regions[1]), memory, (FIRST, pages))?;
    Ok(())
}

/// A program and a piece of loaded memory below one leaf table, each mapped for a region of its own. Before
/// them a shared object over the border of two root slots, with a leaf table on one side and two on the
/// other. Behind them the private object, which nobody has touched. A fork copies the mappings in this
/// order, so it has made all others when it finds no place for the copy of that object. Every CPU has used
/// each page that is there. The second space is gone, and the next child comes into its place.
fn first_ends(core: &VmCore<Board>, slots: &mut Slots) -> Result<(), VmError> {
    let (mask, space) = (Nest::default(), slots.spaces[0]);
    let [of_program, payer, of_memory] = [1, 2, 3].map(|at| slots.regions[at]);
    let (shared, own) = (slots.objects[0], slots.objects[1]);
    let go = |what| call(core, rest(&mask), what, &mut unlimited()).map(drop);
    let pages = (PROGRAM.1 - PROGRAM.0) / PAGE;
    let program = new_object(core, 2, pages, Some(space))?.0;
    go(What::Load(program, (0, pages)))?;
    let program = run_sealed(core, (space, of_program), program, (PROGRAM.0, pages))?;
    let memory = new_object(core, 2, pages, None)?;
    go(What::Load(memory.0, (0, pages)))?;
    slots.objects.extend([program, memory]);
    let part = |object, region, (start, end): Span| Request {
        start,
        len: end - start,
        ..whole(object, region)
    };
    for request in [
        part(memory, of_memory, MEMORY),
        part(shared, payer, HALVES),
        part(own, payer, (3 * ROOT, 4 * ROOT)),
    ] {
        go(What::Map(space.area(), request))?;
    }
    let memory = (0..pages).map(|page| MEMORY.0 + page * PAGE);
    for page in memory.chain([ROOT - PAGE, ROOT, ROOT + LEAF]) {
        first_write(core, space, page)?;
    }
    core.hardware().world().warm(space.place());
    let gone = first_space(core)?;
    go(What::DestroySpace(gone))?;
    slots.spaces.push(gone);
    Ok(())
}

/// An object of memory for the core and the reference, at home in this one of the first regions.
fn new_object(
    core: &VmCore<Board>,
    region: usize,
    pages: u64,
    owner: Option<SpaceKey>,
) -> Result<(ObjectKey, Rights), VmError> {
    let (key, home, _) = core.hardware().world().regions[region];
    let made = core.object_create(key, pages, owner)?;
    let mut world = core.hardware().world();
    let handle = model_object(&mut world.model, home, pages, false)?;
    world.objects.push(Object {
        key: Some(made.0),
        id: handle.object,
        home,
        owner,
        pages,
        is_code: false,
        is_sealed: false,
        life: Life::Live,
    });
    Ok(made)
}

/// Seal an object that has been loaded, map so many of its pages at `start`, and have every CPU run each.
fn run_sealed(
    core: &VmCore<Board>,
    (space, region): (SpaceKey, RegionKey),
    memory: ObjectKey,
    (start, pages): (u64, u64),
) -> Result<(ObjectKey, Rights), VmError> {
    let mask = Nest::default();
    let go = |what| call(core, rest(&mask), what, &mut unlimited());
    go(What::Seal(memory))?;
    let sealed = core.hardware().world().cpus[0].sealed.take();
    let sealed = sealed.ok_or(VmError::Stale)?;
    let request = Request {
        start,
        len: pages * PAGE,
        offset: 0,
        perm: Perm::RX,
        ..whole(sealed, region)
    };
    go(What::Map(space.area(), request))?;
    for page in 0..pages {
        go(What::Fault(space, start + page * PAGE, Access::Execute))?;
    }
    let mut world = core.hardware().world();
    world.warm(space.place());
    for cpu in 0..world.cpus.len() {
        world.cpus[cpu].inside = Some(space);
        for (.., entry) in world.installed(space.place(), (start, start + pages * PAGE)) {
            world.access(cpu, entry, Access::Execute);
        }
        world.cpus[cpu].inside = None;
    }
    Ok(sealed)
}

/// Where a call runs when no virtual CPU does.
fn rest(mask: &Nest) -> At<'_, Nest> {
    At {
        cpu: 0,
        mask,
        hook: mask,
    }
}

/// No virtual CPU runs any more. Compare all that is left, and then take it apart.
fn clean_up(core: &mut VmCore<Board>) {
    CPU.set(0);
    take_apart(core, Life::Closing);
    compare(core, &[]);
    census(core);
    core.hardware().compare_tables();
    take_apart(core, Life::Live);
    census(core);
    core.hardware().compare_tables();
    let mut world = core.hardware().world();
    let left = (
        world.tables.iter().filter(|table| is_used(table)).count(),
        world.pages.iter().filter(|page| page.0 != 0).count(),
        world.cpus.iter().map(|cpu| cpu.tlb.len()).sum::<usize>(),
    );
    if left != (0, 0, 0) {
        world.blame(|| format!("left behind, tables, pages and translations: {left:?}"));
    }
}

/// Close all that is in this state. Nobody else is there, so nothing is busy.
fn take_apart(core: &VmCore<Board>, state: Life) {
    let world = core.hardware().world();
    let spaces = world.spaces.iter().filter(|space| space.3 == state);
    let objects = world.objects.iter().filter(|object| object.life == state);
    let regions = world.regions.iter().filter(|region| region.2 == state);
    let all: Vec<_> = spaces
        .map(|space| What::DestroySpace(space.0))
        .chain(objects.filter_map(|object| Some(What::DestroyObject(object.key?))))
        .chain(regions.map(|region| What::CloseRegion(region.0)))
        .collect();
    drop(world);
    let mask = Nest::default();
    for what in all {
        if let Err(error) = call(core, rest(&mask), what, &mut unlimited()) {
            let mut world = core.hardware().world();
            world.blame(|| format!("{what:?} gives {error:?} with nobody else there"));
        }
    }
}

fn census(core: &mut VmCore<Board>) {
    let tables = core.hardware().world().tables.clone();
    let shows = |table: &Sheet, index: usize, expected: Option<(&Page, Perm)>| {
        entry(&tables[table.0], index)
            == expected.map_or(Entry::Empty, |(page, perm)| Entry::Page(page.0, perm, None))
    };
    let mut seen = vec![0; core.hardware().world().pages.len()];
    let result = core.census(shows, |page| {
        seen[page.0] += 1;
        seen[page.0] == 1
    });
    let mut world = core.hardware().world();
    if let Err(fault) = result {
        world.blame(|| fault.to_string());
    }
    let holders: Vec<u32> = world.pages.iter().map(|page| page.0).collect();
    if holders != seen {
        world.blame(|| format!("pages have {holders:?} holders, and objects have {seen:?}"));
    }
}

/// Both have the same mappings at the edges and at these pages, and both charge the same for them.
fn compare(core: &VmCore<Board>, more: &[u64]) {
    let mask = Nest::default();
    let mut world = core.hardware().world();
    let spaces: Vec<_> = world
        .spaces
        .iter()
        .filter(|s| s.3 == Life::Live)
        .copied()
        .collect();
    for (key, id, ..) in spaces {
        let ends = EDGES.iter().flat_map(|&edge| [edge - PAGE, edge]);
        let ends = ends.chain([9 * ROOT - PAGE, 9 * ROOT, USER_START]);
        for page in ends.chain(more.iter().copied()) {
            drop(world);
            let found = core.mapping_at(rest(&mask), key, page);
            world = core.hardware().world();
            let wanted = world.mapped(id, page).map(|(m, _)| *m);
            let same = match (found, wanted) {
                (Ok(None), None) => true,
                (Ok(Some(m)), Some(w)) => {
                    let object = world.object(m.object);
                    let region = world.regions.iter().rev().find(|r| r.0 == m.region);
                    (m.start, m.end, m.offset, m.perm, m.ceiling)
                        == (w.start, w.end, w.offset, w.perm, w.ceiling)
                        && object.is_some_and(|o| o.id == w.object)
                        && region.is_some_and(|r| r.1 == w.region)
                }
                _ => false,
            };
            if !same {
                world.blame(|| format!("{page:#x}: {found:x?}, reference {wanted:x?}"));
            }
        }
    }
    // Also of those that are gone, and of the copies.
    for at in 0..world.areas.len() {
        let key = world.areas[at].0;
        drop(world);
        let found = core.area(rest(&mask), key).ok();
        world = core.hardware().world();
        let found = found.map(|a| (a.start, a.end, a.rights));
        let wanted = world.shape(key).map(|a| (a.start, a.end, a.rights));
        if found != wanted {
            world.blame(|| format!("{key:x?}: {found:x?}, reference {wanted:x?}"));
        }
    }
    for at in 0..world.regions.len() {
        let (key, id, life) = world.regions[at];
        // In the reference nobody pays for a sealed object. In the core its home still pays for the
        // pages that were loaded.
        let paid = |o: &&Object| o.is_sealed && o.home == id && o.life != Life::Gone;
        let sealed: u64 = world.objects.iter().filter(paid).map(|o| o.pages).sum();
        let charged = core.charged(key).ok();
        let wanted = world.model.region_charged(id);
        let wanted = wanted.map(|bytes| bytes + sealed * PAGE);
        if life == Life::Live && charged != wanted {
            world.blame(|| format!("{key:?} pays {charged:?}, reference {wanted:?}"));
        }
    }
}
