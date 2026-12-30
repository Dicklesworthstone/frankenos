//! `FRM.05` (`fos-gmu0o.3.3`): the pages and tables of [`Spaces`] under a caller that keeps no rule
//! (`docs/spec/page-tables-and-seam.md`, lab scenario 9).
//!
//! Two to four virtual CPUs make calls in any order, and programs read and write meanwhile. A
//! second campaign has two CPUs do one thing each and stops the first at every step. The machine is
//! simulated: memory, the pool, and for each CPU its translations and the tables that it
//! remembers. The judge is asked when a page goes to the pool. Then nothing may lead to it. It also
//! knows how the kernel itself maps each page, and what each CPU may still have of that. So it says
//! whether anybody could write to a page that programs run.

use std::collections::BTreeMap;
use std::ops::Deref;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Mutex, MutexGuard};

use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{
    Drops, ENTRIES, Machine, Over, Page, PageNumber, Sealed, Space, Spaces, Table, Visit, Words,
};
use fos_frame_sync::YieldHook;
use fos_lab::cpu::{self, ScheduleMode, Stop};

use crate::frm04::LabYield;
use crate::minimize::DetRng;
use crate::programs::{ADDRESS, Arch, Rights};

const PAGES: usize = 56;
/// Pages of code. Their numbers follow those of the pool.
const CODE: usize = 2;
const PLACES: usize = 2;
const PAGE: usize = 4096;
/// Where the pool begins.
const BASE: u64 = 1 << 20;
/// On both architectures this bit says that an entry leads somewhere.
const VALID: u64 = 1;
/// The entries that the scripts use in a table. The upper tables have two of them.
const USED: usize = 4;
/// The entries of a top table that belong to the program.
const OWN: usize = 256;
/// A CPU is asked to forget the kernel's own translations, and not those of a space.
const KERNEL: usize = usize::MAX;
/// No CPU waits for the answer.
const NOBODY: usize = usize::MAX;
/// So many flushes have a number that fits into the lower part of a cleared entry.
const LOWER_PART: u64 = 1 << 11;

/// A mistake that the judge has to find. The machine makes it, and the script makes [`Slip::LateInside`] and
/// [`Slip::AsksNobody`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// A flush asks nobody.
    NoDrop,
    /// It leaves out one of those that it should ask.
    LeavesOutOne,
    /// It asks them and does not wait.
    LateFlush,
    /// CPUs drop their translations and keep the tables that they remember.
    KeepsTables,
    /// A CPU says that it is inside when it already has the root.
    LateInside,
    /// The kernel can still write to a page that is sealed.
    KernelWrites,
    /// A flush for sealed pages asks nobody.
    NoSealFlush,
    /// It does not wait for the others.
    LateSealFlush,
    /// A CPU that is called says that it has forgotten its translations, and forgets them then.
    AnswersFirst,
    /// The kernel cannot write again to a page that was sealed.
    StaysSealed,
    /// The record of a page loses the entry that has just been written.
    LosesEntry,
    /// A cleared entry has the number of the flush before.
    OldNumber,
    /// It has only the lower part of its number.
    LosesUpperPart,
    /// The script says that it has asked for the pages that were code, and has not.
    AsksNobody,
}

/// What a record says that a page is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Free,
    Memory,
    Table,
    /// It was sealed, and nobody has it any more.
    Going,
    Sealed,
    Code,
}

/// The kind of a page, its holders and its entries.
fn parts_of(record: &AtomicU64) -> (Kind, u64, u64) {
    let record = record.load(SeqCst);
    let kind = match record >> 61 {
        0 => return (Kind::Free, 0, 0),
        1 => Kind::Memory,
        2 => return (Kind::Table, 0, 0),
        3 => return (Kind::Going, 0, 0),
        4 | 5 => Kind::Sealed,
        _ => Kind::Code,
    };
    (kind, record >> 20 & 0x7_FFFF, record & 0xF_FFFF)
}

/// The kernel's own mapping of a page: whether it allows no writes, and since when. A CPU that has
/// forgotten its translations later than that has no other one.
#[derive(Clone, Copy, Default)]
struct Kernel {
    is_sealed: bool,
    since: u64,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    pub fault: Option<String>,
}

#[derive(Clone, Copy, Debug)]
struct Cached {
    space: usize,
    /// The number of the top table with which the CPU learned it.
    life: u64,
    address: u64,
    page: PageNumber,
    writes: bool,
}

/// A table that a walk may start from. On both architectures a CPU can remember those of every level.
#[derive(Clone, Copy, Debug)]
struct Near {
    space: usize,
    life: u64,
    level: usize,
    /// The part of the address that leads to it.
    way: u64,
    table: PageNumber,
}

#[derive(Default)]
struct Processor {
    root: Option<PageNumber>,
    tlb: Vec<Cached>,
    near: Vec<Near>,
    /// It has dropped something, so a walk that is under way starts again.
    again: bool,
    /// When it last forgot the kernel's own translations.
    forgot: u64,
    asked: Vec<(usize, usize)>,
    /// An interrupt waits that ends its program's turn.
    called: bool,
    /// An interrupt waits that has it forget the kernel's own translations.
    drops: bool,
    /// It takes no interrupt.
    masked: bool,
    /// It waits until the others have forgotten theirs.
    flushes: bool,
    /// So many steps it has made since then.
    late: u64,
    waits: usize,
    /// The pages that were code and that it has given back last, and for which it has not asked since.
    owes: Vec<PageNumber>,
    done: bool,
}

/// Who runs in [`Campaign::Pairs`].
struct Turns {
    now: usize,
    /// After so many steps CPU 0 stops until CPU 1 is ready.
    left: u64,
}

struct World {
    slip: Slip,
    turns: Option<Turns>,
    /// So many steps a CPU can go on before it answers a flush. One that waits answers at once.
    delay: u64,
    pool: Vec<PageNumber>,
    /// Pages that have been a table since they left the pool.
    tables: Vec<bool>,
    /// Each top table gets a number when it is new.
    lives: Vec<u64>,
    kernel: Vec<Kernel>,
    /// Counts the changes of the kernel's own mapping, and the moments in which a CPU forgets it.
    clock: u64,
    /// What programs have looked for.
    touched: Vec<(usize, u64)>,
    cpus: Vec<Processor>,
    tally: BTreeMap<&'static str, u64>,
    fault: Option<String>,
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

    fn change_kernel(&mut self, page: PageNumber, is_sealed: bool) {
        self.clock += 1;
        let since = self.clock;
        self.kernel[page.0 as usize] = Kernel { is_sealed, since };
    }

    /// The kernel can write to the page on this CPU without a fault.
    fn judge_kernel_write(&mut self, cpu: usize, page: PageNumber) {
        let kernel = self.kernel[page.0 as usize];
        if kernel.is_sealed || kernel.since > self.cpus[cpu].forgot {
            self.blame(|| format!("CPU {cpu} can stop when it writes {page:?} for the kernel"));
        }
    }

    fn forget(&mut self, cpu: usize, space: usize) {
        let keeps = self.slip == Slip::KeepsTables;
        if space == KERNEL {
            self.clock += 1;
            self.cpus[cpu].forgot = self.clock;
            return;
        }
        let cpu = &mut self.cpus[cpu];
        cpu.tlb.retain(|entry| entry.space != space);
        cpu.near.retain(|near| keeps || near.space != space);
        cpu.again = true;
    }

    /// Whether it also takes the interrupt that has it forget the kernel's own translations.
    fn answer(&mut self, cpu: usize, waits: bool) -> bool {
        let own = &mut self.cpus[cpu];
        own.late += 1;
        if own.asked.is_empty() && !own.called && !own.drops {
            own.late = 0;
        }
        if !waits && own.late <= self.delay {
            return false;
        }
        let drops = std::mem::take(&mut own.drops);
        for (from, space) in std::mem::take(&mut own.asked) {
            self.forget(cpu, space);
            if from != NOBODY {
                self.cpus[from].waits -= 1;
            }
        }
        drops
    }

    /// Whether the program on this CPU ends here because of a call.
    fn takes_call(&self, cpu: usize) -> bool {
        self.cpus[cpu].called && self.cpus[cpu].late > self.delay
    }
}

/// The simulated machine. It has the entries of its architecture. On x86_64 a CPU that leaves a space
/// drops all it has of it, and a flush has those inside leave. On aarch64 a flush asks everybody.
struct Ram {
    arch: Arch,
    words: Vec<AtomicU64>,
    records: Vec<AtomicU64>,
    sealed: Sealed,
    visits: Vec<Visit>,
    drops: Drops<Vec<AtomicU64>>,
    world: Mutex<World>,
}

impl Ram {
    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().expect("a virtual CPU panicked")
    }

    /// What the entry says to a processor. No program should ever meet one that is wrong.
    fn says(&self, entry: u64, is_leaf: bool) -> Option<(u64, Rights)> {
        self.arch.read(entry, is_leaf).unwrap_or_else(|()| {
            self.world()
                .blame(|| format!("no processor should meet the entry {entry:x}"));
            None
        })
    }

    fn word(&self, page: PageNumber, index: usize) -> &AtomicU64 {
        let page = page.0 as usize;
        let mut world = self.world();
        if world.pool.iter().any(|free| free.0 as usize == page) {
            world.blame(|| {
                format!("somebody uses word {index} of page {page}, which is in the pool")
            });
        }
        &self.words[page * ENTRIES + index]
    }

    /// The table and the entry that names the page, if there is one. It can be a cleared one.
    fn named(&self, page: PageNumber) -> Option<(usize, usize)> {
        let address = BASE + u64::from(page.0) * PAGE as u64;
        let tables = (0..PAGES).filter(|&at| parts_of(&self.records[at]).0 == Kind::Table);
        let mut entries = tables.flat_map(|table| (0..USED).map(move |index| (table, index)));
        entries.find(|&(table, index)| {
            let entry = self.words[table * ENTRIES + index].load(SeqCst);
            names(entry, address)
        })
    }
}

/// The machine as one CPU has it. Without a schedule nobody else runs.
struct Port<'a> {
    ram: &'a Ram,
    cpu: Option<(usize, LabYield<'a>)>,
}

impl Deref for Port<'_> {
    type Target = Ram;
    fn deref(&self) -> &Ram {
        self.ram
    }
}

impl Port<'_> {
    fn me(&self) -> usize {
        self.cpu.as_ref().map_or(0, |(me, _)| *me)
    }

    fn judge_write(&self, page: PageNumber) {
        let (kind, holders, _) = parts_of(&self.records[page.0 as usize]);
        let mut world = self.world();
        if holders != 1 || kind != Kind::Memory {
            world.blame(|| format!("somebody writes {page:?}, {kind:?} with {holders} holders"));
        }
        world.judge_kernel_write(self.me(), page);
    }

    /// Programs can run the page from now on. Nobody can write there through any translation, not
    /// even the kernel through one that a CPU has from before.
    fn judge_code(&self, page: PageNumber) {
        let mut world = self.world();
        let kernel = world.kernel[page.0 as usize];
        let writes = |cpu: &Processor| {
            let program = cpu
                .tlb
                .iter()
                .any(|entry| entry.page == page && entry.writes);
            program || cpu.forgot < kernel.since
        };
        let writer = world.cpus.iter().position(writes);
        if !kernel.is_sealed || writer.is_some() {
            world.blame(|| format!("{page:?} becomes code, and CPU {writer:?} can write there"));
        }
        world.count("sealed page runs");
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

    /// What a CPU does for each flush of the kernel's own translations on x86_64, without interrupts.
    fn do_part(&self) {
        let me = self.me();
        let before = std::mem::replace(&mut self.world().cpus[me].masked, true);
        let first = self.world().slip == Slip::AnswersFirst;
        let forget = || {
            self.step("forget kernel");
            self.world().forget(me, KERNEL);
            self.step("forgot kernel");
        };
        self.drops.answer(me, || {
            if !first {
                forget();
            }
        });
        if first {
            forget();
        }
        self.world().cpus[me].masked = before;
    }

    /// Others run here, and then this CPU takes its interrupts, sooner or later. One that has been
    /// stopped takes them too, if it does not take them late. Then it goes on when the other one waits.
    fn step(&self, point: &'static str) {
        let Some((me, lab)) = &self.cpu else { return };
        if self.world().cpus[*me].masked {
            lab.yield_at(point);
            return assert_eq!(lab.finish(), Ok(()), "the schedule ended at {point}");
        }
        if self.world().cpus[*me].done && point != "irq_spin_wait" {
            return;
        }
        if *me == 0 {
            let mut world = self.world();
            match &mut world.turns {
                Some(turns) if turns.left == 0 && turns.now == 0 => {
                    turns.now = 1;
                    world.count("stopped");
                }
                Some(turns) => turns.left = turns.left.saturating_sub(1),
                None => {}
            }
        }
        let waits = point == "irq_spin_wait";
        if waits {
            let mut world = self.world();
            let asks = world.cpus[*me].waits != 0 || world.cpus[*me].flushes;
            if !asks {
                // It has no answer to wait for, so it waits until a program has left. The other one
                // goes on for that. This is said once: if both did it again and again, neither would
                // get on.
                if let Some(turns) = &mut world.turns {
                    turns.now = 1 - *me;
                }
            } else if world.delay > 0 {
                world.turns = None;
            }
        }
        let mut point = point;
        loop {
            lab.yield_at(point);
            assert_eq!(lab.finish(), Ok(()), "the schedule ended at {point}");
            if self.world().answer(*me, waits) {
                self.world().count("flush for sealed pages that waits");
                self.do_part();
            }
            let world = self.world();
            if world.turns.as_ref().is_none_or(|turns| turns.now == *me) {
                return;
            }
            point = "irq_spin_wait";
        }
    }

    fn finish(&self) -> Result<(), Stop> {
        self.cpu.as_ref().map_or(Ok(()), |(_, lab)| lab.finish())
    }
}

/// The address that the entries on the way to it make up.
fn address_of(upper: [usize; 3], entry: usize) -> u64 {
    let way = upper.iter().chain([&entry]);
    way.fold(0, |address, &index| address << 9 | index as u64) << 12
}

fn is_code(page: PageNumber) -> bool {
    page.0 as usize >= PAGES
}

/// A cleared entry with another number of its flush. The rest stays, so it still names its page.
fn renumber(entry: u64, change: impl Fn(u64) -> u64) -> u64 {
    let part = LOWER_PART - 1;
    let number = change(entry >> 1 & part | (entry >> 52 & part) << 11);
    entry & !(part << 1 | part << 52) | (number & part) << 1 | (number >> 11 & part) << 52
}

/// Whether an entry leads to the page, or did before it was cleared.
fn names(entry: u64, address: u64) -> bool {
    entry != 0 && (if entry & VALID != 0 { entry } else { !entry }) & ADDRESS == address
}

impl Machine for &Port<'_> {
    fn pages(&self) -> u32 {
        PAGES as u32
    }

    fn code(&self) -> u32 {
        CODE as u32
    }

    fn record(&self, page: PageNumber) -> &AtomicU64 {
        self.step("record");
        &self.records[page.0 as usize]
    }

    fn take(&self) -> Option<PageNumber> {
        self.step("take");
        let mut world = self.world();
        let page = world.pool.pop()?;
        world.tables[page.0 as usize] = false;
        // It is a page of zeros because somebody writes them.
        world.judge_kernel_write(self.me(), page);
        drop(world);
        for index in 0..ENTRIES {
            self.words[page.0 as usize * ENTRIES + index].store(0, SeqCst);
        }
        Some(page)
    }

    fn give(&self, page: PageNumber) {
        self.step("give");
        let mut world = self.world();
        world.count("page back in the pool");
        if world.pool.contains(&page) || is_code(page) {
            world.blame(|| format!("{page:?} comes back a second time, or it is code"));
        }
        let own = page.0 as usize * ENTRIES;
        let left = |&index: &usize| self.words[own + index].load(SeqCst) != 0;
        if world.tables[page.0 as usize]
            && let Some(index) = (0..USED).find(left)
        {
            world.blame(|| format!("table {page:?} goes to the pool with entry {index}"));
        }
        let reaches = |cpu: &Processor| {
            let known = cpu.near.iter().any(|near| near.table == page) || cpu.root == Some(page);
            known || cpu.tlb.iter().any(|entry| entry.page == page)
        };
        if let Some(cpu) = world.cpus.iter().position(reaches) {
            world.blame(|| format!("{page:?} goes to the pool, and CPU {cpu} still reaches it"));
        }
        if let Some((table, index)) = self.named(page) {
            world.blame(|| {
                format!("{page:?} goes to the pool, and entry {index} of table {table} names it")
            });
        }
        for cpu in 0..world.cpus.len() {
            world.judge_kernel_write(cpu, page);
        }
        if world.kernel[page.0 as usize].since != 0 {
            world.count("sealed page back in the pool");
        }
        world.pool.push(page);
    }

    fn address(&self, page: PageNumber) -> u64 {
        BASE + u64::from(page.0) * PAGE as u64
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        let number = address.checked_sub(BASE)? / PAGE as u64;
        (number < (PAGES + CODE) as u64).then_some(PageNumber(number as u32))
    }

    fn words(&self, page: PageNumber) -> &Words {
        let own = &self.words[page.0 as usize * ENTRIES..][..ENTRIES];
        own.try_into().expect("a page has so many words")
    }

    fn publish(&self) {}

    fn load(&self, table: PageNumber, index: usize) -> u64 {
        // Nobody writes the others, so it makes no difference when they are read.
        let used = index < USED;
        if used {
            self.step("load");
        }
        let entry = self.word(table, index).load(SeqCst);
        self.world().tables[table.0 as usize] = true;
        if used {
            self.step("loaded");
        }
        entry
    }

    fn swap(&self, table: PageNumber, index: usize, entry: u64) -> u64 {
        self.step("swap");
        let slip = self.world().slip;
        let entry = match slip {
            _ if entry == 0 || entry & VALID != 0 => entry,
            Slip::OldNumber => renumber(entry, |number| number.wrapping_sub(1)),
            Slip::LosesUpperPart => renumber(entry, |number| number % LOWER_PART),
            _ => entry,
        };
        let old = self.word(table, index).swap(entry, SeqCst);
        // Entries of upper tables lead to tables.
        let page = self.page_at(entry & ADDRESS);
        let page = page.filter(|page| parts_of(&self.records[page.0 as usize]).0 != Kind::Table);
        if let (Some((_, Rights { writes, runs })), Some(page)) =
            (self.says(entry, page.is_some()), page)
        {
            let mut world = self.world();
            world.count(if runs { "code runs" } else { "page of memory" });
            if writes && (is_code(page) || world.kernel[page.0 as usize].is_sealed) {
                world.blame(|| format!("{page:?} gets an entry {entry:x}, so code can change"));
            }
            drop(world);
            if runs && !is_code(page) {
                self.judge_code(page);
            }
        }
        if let Some(page) = page.filter(|_| old == 0 && entry & VALID != 0)
            && slip == Slip::LosesEntry
        {
            // The lowest bits of a record count the entries.
            self.records[page.0 as usize].fetch_sub(1, SeqCst);
        }
        if old != 0 && entry & VALID != 0 && !names(old, entry & ADDRESS) {
            self.world().blame(|| {
                format!(
                    "entry {index} of table {table:?} goes from {old:x} to {entry:x} without being empty"
                )
            });
        }
        self.step("swapped");
        old
    }

    fn fill(&self, table: PageNumber, index: usize, entry: u64) -> bool {
        self.step("fill");
        let word = self.word(table, index);
        let empty = word.compare_exchange(0, entry, SeqCst, SeqCst).is_ok();
        self.world().tables[table.0 as usize] = true;
        self.step("filled");
        empty
    }

    fn leaf(&self, address: u64, perm: Perm) -> u64 {
        self.arch.leaf(address, perm)
    }

    fn table(&self, address: u64) -> u64 {
        self.arch.link(address)
    }

    fn furnish(&self, top: PageNumber) {
        self.word(top, ENTRIES - 1).store(VALID, SeqCst);
        let mut world = self.world();
        world.tables[top.0 as usize] = true;
        world.lives[top.0 as usize] = 1 + world.lives.iter().max().copied().unwrap_or(0);
    }

    fn own_entries(&self) -> usize {
        OWN
    }

    fn read(&self, page: PageNumber, at: usize, into: &mut [u8]) {
        self.step("read");
        into.fill(self.word(page, at / 8).load(SeqCst) as u8);
    }

    fn write(&self, page: PageNumber, at: usize, from: &[u8]) {
        self.step("write");
        self.judge_write(page);
        let value = u64::from(from.first().copied().unwrap_or(0));
        self.word(page, at / 8).store(value, SeqCst);
    }

    fn copy(&self, from: PageNumber, to: PageNumber) {
        self.step("copy");
        self.judge_write(to);
        let value = self.word(from, 0).load(SeqCst);
        self.word(to, 0).store(value, SeqCst);
    }

    fn sealed(&self) -> &Sealed {
        &self.sealed
    }

    fn seal(&self, page: PageNumber) {
        self.step("seal");
        if let Some((table, index)) = self.named(page) {
            self.world().blame(|| {
                format!("{page:?} is sealed, and entry {index} of table {table} names it")
            });
        }
        let mut world = self.world();
        if world.slip != Slip::KernelWrites {
            world.change_kernel(page, true);
        }
        drop(world);
        self.step("sealed");
    }

    fn unseal(&self, page: PageNumber) {
        self.step("unseal");
        let named = self.named(page).is_some();
        let mut world = self.world();
        let reaches = |cpu: &Processor| cpu.tlb.iter().any(|entry| entry.page == page);
        if named || world.cpus.iter().any(reaches) {
            world.blame(|| format!("the kernel can write {page:?}, and a program reaches it"));
        }
        if world.slip != Slip::StaysSealed {
            world.change_kernel(page, false);
        }
        // Somebody has had the page since another CPU has given it back.
        for cpu in &mut world.cpus {
            cpu.owes.retain(|&owed| owed != page);
        }
        world.cpus[self.me()].owes.push(page);
        drop(world);
        self.step("unsealed");
    }

    fn drop_kernel_translations(&self, cpu: usize, pause: &mut dyn FnMut()) {
        self.step("drop kernel");
        {
            let mut world = self.world();
            world.count("flush for sealed pages");
            if world.slip == Slip::NoSealFlush {
                return;
            }
            let is_late = world.slip == Slip::LateSealFlush;
            if self.arch == Arch::X86 && self.cpu.is_some() && !is_late {
                world.cpus[cpu].flushes = true;
                drop(world);
                let call = |other: usize| {
                    self.step("call");
                    self.world().cpus[other].drops = true;
                };
                // After a fault the others go home and answer nobody.
                let takes_part = |_| self.world().fault.is_none();
                self.drops.run(takes_part, call, || self.do_part(), pause);
                self.world().cpus[cpu].flushes = false;
                return self.step("dropped kernel");
            }
            world.forget(cpu, KERNEL);
            for other in (0..world.cpus.len()).filter(|&other| other != cpu) {
                if self.cpu.is_none() {
                    world.forget(other, KERNEL);
                } else if world.slip == Slip::LateSealFlush {
                    world.cpus[other].asked.push((NOBODY, KERNEL));
                } else {
                    world.cpus[other].asked.push((cpu, KERNEL));
                    world.cpus[cpu].waits += 1;
                }
            }
        }
        self.wait_for_answers(cpu, pause);
        self.step("dropped kernel");
    }

    fn say_inside(&self, cpu: usize, space: Option<usize>) {
        self.step("leave");
        match space {
            Some(space) => self.visits[cpu].enter(space),
            None => self.visits[cpu].leave(),
        }
        self.step("enter");
    }

    fn is_visited(&self, space: usize) -> bool {
        self.step("is visited");
        Visit::any(&self.visits, space)
    }

    fn await_exits(&self, space: usize, pause: &mut dyn FnMut()) {
        self.step("await exits");
        Visit::end_all(&self.visits, space, |_| {}, pause);
    }

    fn drop_translations(&self, cpu: usize, space: usize, pause: &mut dyn FnMut()) {
        self.step("drop");
        {
            let mut world = self.world();
            world.count("flush");
            if world.slip == Slip::NoDrop {
                return;
            }
            if self.arch == Arch::X86 {
                let leaves_out = world.slip == Slip::LeavesOutOne;
                drop(world);
                let last = |visit: &Visit| visit.is_inside(space);
                let last = self.visits.iter().rposition(last).filter(|_| leaves_out);
                let visits = &self.visits[..last.unwrap_or(self.visits.len())];
                let call = |other: usize| {
                    let mut world = self.world();
                    world.count("flush that waits");
                    world.cpus[other].called = true;
                };
                if self.world().slip == Slip::LateFlush {
                    let inside = |&other: &usize| visits[other].is_inside(space);
                    (0..visits.len()).filter(inside).for_each(call);
                } else {
                    Visit::end_all(visits, space, call, pause);
                }
                return self.step("dropped");
            }
            world.forget(cpu, space);
            let mut asked: Vec<usize> = (0..world.cpus.len())
                .filter(|&other| other != cpu)
                .collect();
            if world.slip == Slip::LeavesOutOne {
                asked.pop();
            }
            for other in asked {
                world.count("flush that waits");
                if self.cpu.is_none() {
                    world.forget(other, space);
                    continue;
                }
                if world.slip == Slip::LateFlush {
                    world.cpus[other].asked.push((NOBODY, space));
                    continue;
                }
                world.cpus[other].asked.push((cpu, space));
                world.cpus[cpu].waits += 1;
            }
        }
        self.wait_for_answers(cpu, pause);
        self.step("dropped");
    }
}

type Under<'a, 'p> = Spaces<&'a Port<'p>, &'a [Space]>;

/// The three tables below one entry of a top table, from the upper one on.
struct Branch {
    space: usize,
    at: [usize; 3],
    tables: Vec<Table>,
}

/// What a CPU can name. Whatever lies here nobody else uses.
#[derive(Default)]
struct Hand {
    pages: Vec<Page>,
    branches: Vec<Branch>,
    /// Tables of which it does not know where they hang.
    loose: Vec<Table>,
}

struct Script<'a, 'p> {
    me: usize,
    spaces: Under<'a, 'p>,
    ram: &'a Port<'p>,
    places: &'a [Space],
    /// CPUs leave things here for others.
    bag: &'a Mutex<Hand>,
    hand: Hand,
    rng: DetRng,
    /// Everybody works in one place, and spaces live briefly there.
    brief: bool,
}

/// What the scripts do where spaces live briefly, as numbers in [`Script::act`].
const BRIEF: [usize; 24] = [
    0, 0, 0, 0, 0, 0, 0, 7, 7, 7, 9, 9, 9, 13, 16, 18, 18, 18, 22, 22, 22, 23, 23, 23,
];

impl Script<'_, '_> {
    fn below(&mut self, limit: usize) -> usize {
        (self.rng.next_u64() >> 16) as usize % limit
    }

    fn one_in(&mut self, count: usize) -> bool {
        self.below(count) == 0
    }

    fn flush(&mut self, space: usize) {
        let ram = self.ram;
        self.spaces
            .flush(self.me, space, &mut || ram.step("irq_spin_wait"));
    }

    fn flush_sealed(&mut self) {
        let ram = self.ram;
        self.spaces
            .flush_sealed(self.me, &mut || ram.step("irq_spin_wait"));
        ram.world().cpus[self.me].owes.clear();
    }

    fn reclaim(&mut self) {
        let ram = self.ram;
        ram.step("reclaim");
        let asks = ram.world().slip != Slip::AsksNobody;
        if asks {
            self.spaces
                .reclaim(self.me, &mut || ram.step("irq_spin_wait"));
        }
        let mut world = ram.world();
        let own = std::mem::take(&mut world.cpus[self.me].owes);
        // Not every CPU has forgotten its translations since this one has given the page back. So this one
        // has not flushed: another CPU has the page in hand, and has not come to the end of its flush.
        let waits = |page: &PageNumber| {
            let since = world.kernel[page.0 as usize].since;
            parts_of(&ram.records[page.0 as usize]).0 == Kind::Going
                && world.cpus.iter().any(|cpu| since > cpu.forgot)
        };
        if asks && own.iter().any(waits) {
            world.count("list in the hands of another CPU");
        }
    }

    /// Pages that become code and go back at once, each before the flush for that. Then the CPU asks for them.
    fn give_code_back(&mut self) {
        for _ in 0..3 {
            for _ in 0..2 {
                if let Some(mut page) = self.spaces.take_page() {
                    self.spaces.seal(&mut page);
                    self.spaces.give_page(page);
                }
            }
            self.reclaim();
        }
    }

    /// Every address that a walk finds now.
    fn there(&self) -> Vec<(usize, u64)> {
        let ram = self.ram;
        let top = |space| Some((space, 0, ram.page_at(self.spaces.root(space)?)?));
        let mut found: Vec<_> = (0..PLACES).filter_map(top).collect();
        for level in (0..4).rev() {
            let below = |(space, way, table): (usize, u64, PageNumber)| {
                (0..USED).filter_map(move |index| {
                    let entry = ram.words[table.0 as usize * ENTRIES + index].load(SeqCst);
                    let below = ram.page_at(ram.says(entry, level == 0)?.0)?;
                    Some((space, way << 9 | index as u64, below))
                })
            };
            found = found.into_iter().flat_map(below).collect();
        }
        let address = |(space, way, _)| (space, way << 12);
        found.into_iter().map(address).collect()
    }

    /// What a program does on this CPU.
    fn touch(&mut self, space: usize, address: u64, writes: bool) {
        // Some go on until a call ends their turn, or for 64 accesses. In a pair each step more would be
        // one more run.
        let pairs = self.ram.world().turns.is_some();
        let long = !pairs && self.one_in(4);
        let times = if long { 64 } else { 1 + self.below(6) };
        let ram = self.ram;
        let me = self.me;
        let run = |root: u64| {
            let root = ram.page_at(root).expect("a page of the pool");
            ram.world().cpus[me].root = Some(root);
            for _ in 0..times {
                self.access(root, space, address, writes);
                ram.step("program");
                if ram.world().takes_call(me) {
                    break;
                }
            }
            // It has another root now.
            let mut world = ram.world();
            world.cpus[me].root = None;
            world.cpus[me].called = false;
            if ram.arch == Arch::X86 {
                world.cpus[me].tlb.clear();
                world.cpus[me].near.clear();
            }
        };
        if ram.world().slip != Slip::LateInside {
            self.spaces.stay(me, space, || true, run);
        } else if let Some(root) = self.spaces.root(space) {
            ram.step("late");
            ram.visits[me].enter(space);
            run(root);
            ram.visits[me].leave();
        }
    }

    fn access(&self, root: PageNumber, space: usize, address: u64, writes: bool) {
        let ram = self.ram;
        let me = self.me;
        let way = |level: usize| address >> (12 + 9 * level);
        'again: loop {
            let mut world = ram.world();
            world.cpus[me].again = false;
            let life = world.lives[root.0 as usize];
            let cpu = &world.cpus[me];
            let old = |of: &u64| *of != life;
            let near = cpu.near.iter().filter(|near| near.space == space);
            let cached = cpu.tlb.iter().filter(|entry| entry.space == space);
            if near.map(|near| near.life).any(|of| old(&of))
                || cached.map(|entry| entry.life).any(|of| old(&of))
            {
                world.blame(|| {
                    format!("CPU {me} still knows something of an earlier space in place {space}")
                });
                return;
            }
            let hit = cpu
                .tlb
                .iter()
                .find(|e| (e.space, e.address) == (space, address));
            if let Some(entry) = hit.copied().filter(|entry| entry.writes || !writes) {
                world.count("access");
                drop(world);
                ram.word(entry.page, 0);
                return;
            }
            let near = cpu
                .near
                .iter()
                .filter(|near| near.space == space && near.way == way(near.level))
                .min_by_key(|near| near.level);
            let (mut table, mut level) = near.map_or((root, 4), |near| (near.table, near.level));
            drop(world);
            loop {
                let index = (address >> (3 + 9 * level)) as usize % ENTRIES;
                let entry = ram.word(table, index).load(SeqCst);
                let below = ram.says(entry, level == 1);
                let below = below.and_then(|(at, rights)| Some((ram.page_at(at)?, rights)));
                let Some((below, rights)) = below else {
                    let seen = if entry == 0 {
                        "empty entry"
                    } else {
                        "cleared entry"
                    };
                    return ram.world().count(seen);
                };
                level -= 1;
                let mut world = ram.world();
                let cpu = &mut world.cpus[me];
                if level == 0 {
                    cpu.tlb.retain(|e| (e.space, e.address) != (space, address));
                    cpu.tlb.push(Cached {
                        space,
                        life,
                        address,
                        page: below,
                        writes: rights.writes,
                    });
                    if !rights.writes && writes {
                        return;
                    }
                    continue 'again;
                }
                table = below;
                let way = way(level);
                cpu.near.push(Near {
                    space,
                    life,
                    level,
                    way,
                    table,
                });
                drop(world);
                ram.step("walk");
                if ram.world().cpus[me].again {
                    continue 'again;
                }
            }
        }
    }

    fn act(&mut self) {
        let (brief, space) = (self.brief, self.below(PLACES));
        let space = if brief { 0 } else { space };
        let (branches, pages) = (self.hand.branches.len(), self.hand.pages.len());
        let entry = self.below(USED);
        let what = self.below(35);
        let what = if brief && what < 24 {
            BRIEF[what]
        } else {
            what
        };
        match what {
            0..=6 => {
                let upper = [self.below(2), self.below(2), self.below(2)];
                let writes = self.one_in(2);
                let known = if self.one_in(4) {
                    let world = self.ram.world();
                    world.touched.iter().rev().take(8).copied().collect()
                } else {
                    self.there()
                };
                let (space, address) = match known.len() {
                    0 => (space, address_of(upper, entry)),
                    count => known[self.below(count)],
                };
                self.ram.world().touched.push((space, address));
                self.touch(space, address, writes);
            }
            7 | 8 if !brief || branches == 0 => self.plant(space),
            9..=12 if branches != 0 => {
                let new = pages == 0 || self.one_in(3);
                let page = match new {
                    true if self.one_in(4) => self.spaces.code(self.rng.next_u64() as u32 % 2),
                    true => self.spaces.take_page(),
                    false => None,
                };
                self.hand.pages.extend(page);
                if self.hand.pages.is_empty() {
                    return;
                }
                let (page, branch) = (self.below(self.hand.pages.len()), self.below(branches));
                let perm =
                    [Perm::Read, Perm::ReadWrite, Perm::ReadWrite, Perm::ReadExec][self.below(4)];
                let hand = &mut self.hand;
                let branch = &mut hand.branches[branch];
                if let Some(leaf) = branch.tables.last_mut() {
                    self.spaces.install(leaf, entry, &hand.pages[page], perm);
                }
            }
            13 | 14 if branches != 0 => {
                let (branch, settles) = (self.below(branches), self.one_in(2));
                let branch = &mut self.hand.branches[branch];
                let space = branch.space;
                if let Some(leaf) = branch.tables.last_mut() {
                    self.spaces.clear(leaf, entry);
                }
                if settles {
                    self.flush(space);
                }
            }
            15 if branches != 0 => {
                let branch = self.below(branches);
                if let Some(leaf) = self.hand.branches[branch].tables.last_mut() {
                    self.spaces.settle(leaf, entry);
                }
            }
            16 | 17 if pages != 0 => {
                let page = self.below(pages);
                let page = self.hand.pages.swap_remove(page);
                self.spaces.give_page(page);
            }
            18 if branches != 0 => {
                let branch = self.below(branches);
                let branch = self.hand.branches.swap_remove(branch);
                self.fell(branch);
            }
            19 => {
                let mut bag = self.bag.lock().expect("a virtual CPU panicked");
                std::mem::swap(&mut *bag, &mut self.hand);
            }
            20 if pages != 0 => {
                let more = self.spaces.share(&self.hand.pages[0]);
                self.hand.pages.push(more);
                let (last, rest) = self.hand.pages.split_last_mut().expect("just now");
                self.spaces.copy(&rest[0], last);
                self.spaces.write(&rest[0], 8 * entry, &[1; 8]);
                self.spaces.read(&rest[0], 8 * entry, &mut [0; 8]);
            }
            21 => self.flush(space),
            22 if brief || self.one_in(3) => self.close(space),
            // Now and then without the flush.
            32 | 33 if pages != 0 => {
                let page = self.below(pages);
                self.spaces.seal(&mut self.hand.pages[page]);
                if !self.one_in(3) {
                    self.flush_sealed();
                }
            }
            34 => self.reclaim(),
            24.. => {
                self.any();
            }
            _ => {
                self.spaces.open(space);
            }
        }
    }

    /// One call with any arguments, right or wrong. The answer is its number here.
    fn any(&mut self) -> usize {
        let hand = &self.hand;
        let (tables, pages, branches) = (hand.loose.len(), hand.pages.len(), hand.branches.len());
        // There is no such place as the last one.
        let (index, space) = (self.below(USED), self.below(PLACES + 1));
        let what = self.below(21);
        match what {
            0 | 1 if tables < 8 => self.hand.loose.extend(self.spaces.take_table()),
            // There is no such page as the last one.
            2 if pages < 4 && self.one_in(3) => {
                let which = self.below(CODE + 1) as u32;
                self.hand.pages.extend(self.spaces.code(which));
            }
            2 if pages < 4 => self.hand.pages.extend(self.spaces.take_page()),
            3 if branches != 0 => {
                let branch = self.below(branches);
                let branch = self.hand.branches.swap_remove(branch);
                self.hand.loose.extend(branch.tables);
            }
            4..=8 if tables != 0 => {
                let (lower, upper) = (self.below(tables), self.below(tables));
                let mut lower = self.hand.loose.swap_remove(lower);
                let over = self.hand.loose.get_mut(upper);
                let over = over.map_or(Over::Top(space), Over::Table);
                if what < 8 {
                    self.spaces.link(over, index, &mut lower);
                } else {
                    self.spaces.unlink(over, index, &mut lower);
                }
                self.hand.loose.push(lower);
            }
            9 if tables != 0 => {
                let table = self.below(tables);
                self.spaces.give_table(self.hand.loose.swap_remove(table));
            }
            10 | 11 if tables != 0 && pages != 0 => {
                let (table, page) = (self.below(tables), self.below(pages));
                let perm = [Perm::Read, Perm::ReadWrite, Perm::ReadExec][self.below(3)];
                let leaf = &mut self.hand.loose[table];
                self.spaces
                    .install(leaf, index, &self.hand.pages[page], perm);
            }
            12 if tables != 0 => {
                let table = self.below(tables);
                self.spaces.clear(&mut self.hand.loose[table], index);
            }
            13 if tables != 0 => {
                let table = self.below(tables);
                self.spaces.settle(&mut self.hand.loose[table], index);
            }
            14 if pages != 0 => {
                let more = self.spaces.share(&self.hand.pages[0]);
                self.hand.pages.push(more);
            }
            15 if pages > 1 => {
                let (first, rest) = self.hand.pages.split_at_mut(1);
                self.spaces.copy(&first[0], &mut rest[0]);
            }
            16 => self.close(space),
            17 => self.flush(space),
            18 if pages != 0 => {
                let page = self.below(pages);
                self.spaces.seal(&mut self.hand.pages[page]);
            }
            19 => self.flush_sealed(),
            20 => self.reclaim(),
            _ => {
                self.spaces.open(space);
            }
        }
        what
    }

    /// Everything that a call can change.
    fn state(&self) -> (Vec<u64>, Vec<PageNumber>, String) {
        let ram = self.ram;
        let pages = ram.words.chunks(ENTRIES).zip(&ram.records);
        let taken = pages.filter(|(_, record)| record.load(SeqCst) != 0);
        let words = taken
            .flat_map(|(page, _)| &page[..USED])
            .chain(&ram.records)
            .map(|word| word.load(SeqCst))
            .collect();
        let places = format!("{:?}", self.places);
        (words, ram.world().pool.clone(), places)
    }

    /// Make one call after the other. One that is refused changes nothing.
    fn alone(&mut self) {
        for call in 0..400 {
            let (before, refused) = (self.state(), self.spaces.census().refused);
            let what = self.any();
            // A table that comes back too early is lost, and its entries that a flush has covered are
            // settled.
            let lost = what == 9;
            if self.spaces.census().refused != refused && !lost && self.state() != before {
                let ram = self.ram;
                ram.world()
                    .blame(|| format!("call {call}, a {what}, is refused and changes something"));
            }
            if self.ram.world().fault.is_some() {
                return;
            }
            let known = self.there();
            if !known.is_empty() {
                let (space, address) = known[self.below(known.len())];
                self.touch(space, address, call % 2 == 0);
            }
        }
    }

    /// Three tables below an entry of a top table. Somebody else can have the entry.
    fn plant(&mut self, space: usize) {
        let at = [self.below(2), self.below(2), self.below(2)];
        self.plant_at(space, at);
    }

    fn plant_at(&mut self, space: usize, at: [usize; 3]) {
        let mut tables: Vec<_> = (0..3).map_while(|_| self.spaces.take_table()).collect();
        for (level, index) in at.into_iter().enumerate().take(tables.len()) {
            let (upper, lower) = tables.split_at_mut(level);
            let over = upper.last_mut().map_or(Over::Top(space), Over::Table);
            self.spaces.link(over, index, &mut lower[0]);
        }
        if tables.len() == 3 {
            self.hand.branches.push(Branch { space, at, tables });
        } else {
            tables
                .into_iter()
                .for_each(|table| self.spaces.give_table(table));
        }
    }

    /// Take a branch apart, and now and then forget to clear the entries first, or to flush.
    fn fell(&mut self, branch: Branch) {
        let (level, clears, flushes) = (self.below(3), !self.one_in(4), !self.one_in(4));
        self.fell_to(level, branch, clears, flushes);
    }

    fn fell_to(&mut self, level: usize, mut branch: Branch, clears: bool, flushes: bool) {
        if clears && let Some(leaf) = branch.tables.last_mut() {
            (0..USED).for_each(|index| self.spaces.clear(leaf, index));
        }
        while branch.tables.len() > level {
            let last = branch.tables.len() - 1;
            let (upper, lower) = branch.tables.split_at_mut(last);
            let over = upper
                .last_mut()
                .map_or(Over::Top(branch.space), Over::Table);
            self.spaces.unlink(over, branch.at[last], &mut lower[0]);
            if flushes {
                self.flush(branch.space);
            }
            let table = branch.tables.pop().expect("longer than its level");
            self.spaces.give_table(table);
        }
        // What is left of it has no leaf table any more, so it only goes on being taken apart.
        if level == 0 {
            return;
        }
        while let Some(mut table) = branch.tables.pop() {
            let over = branch.tables.last_mut();
            let over = over.map_or(Over::Top(branch.space), Over::Table);
            self.spaces.unlink(over, branch.at[level - 1], &mut table);
            self.flush(branch.space);
            self.spaces.give_table(table);
        }
    }

    fn close(&mut self, space: usize) {
        let ram = self.ram;
        self.spaces
            .close(self.me, space, &mut || ram.step("irq_spin_wait"));
    }

    /// What this CPU has before a pair begins: a branch with a page of its own that programs can write
    /// and one that both CPUs have.
    fn furnish(&mut self, both: Page) {
        self.plant_at(0, [self.me, 0, 0]);
        self.hand.pages.extend(self.spaces.take_page());
        self.hand.pages.push(both);
        self.install(0, 0, Perm::ReadWrite);
        self.install(1, 1, Perm::Read);
    }

    /// Map a page of this CPU in its branch.
    fn install(&mut self, entry: usize, page: usize, perm: Perm) {
        let hand = &mut self.hand;
        let leaf = hand.branches.last_mut();
        if let Some(leaf) = leaf.and_then(|branch| branch.tables.last_mut())
            && let Some(page) = hand.pages.get(page)
        {
            self.spaces.install(leaf, entry, page, perm);
        }
    }

    fn clear(&mut self, entry: usize) {
        let leaf = self.hand.branches.last_mut();
        if let Some(leaf) = leaf.and_then(|branch| branch.tables.last_mut()) {
            self.spaces.clear(leaf, entry);
        }
    }

    fn settle(&mut self, entry: usize) {
        let leaf = self.hand.branches.last_mut();
        if let Some(leaf) = leaf.and_then(|branch| branch.tables.last_mut()) {
            self.spaces.settle(leaf, entry);
        }
    }

    /// Give away the first page, which is the CPU's own.
    fn give(&mut self) {
        if !self.hand.pages.is_empty() {
            let page = self.hand.pages.swap_remove(0);
            self.spaces.give_page(page);
        }
    }

    /// One of the [`PARTS`]. The first is a program's access and number 13 the end of the space.
    fn part(&mut self, part: u64) {
        let (mine, other) = (
            address_of([self.me, 0, 0], 0),
            address_of([1 - self.me, 0, 0], 0),
        );
        match part {
            0 => self.touch(0, mine, true),
            1 => self.touch(0, other, true),
            2 => self.touch(0, other + PAGE as u64, false),
            3 => {
                self.plant_at(0, [2 + self.me, 0, 0]);
                self.install(0, 0, Perm::ReadWrite);
                self.touch(0, address_of([2 + self.me, 0, 0], 0), true);
            }
            // As it should be, without a flush, and without clearing the entries.
            4..=6 => {
                if let Some(branch) = self.hand.branches.pop() {
                    self.fell_to(0, branch, part != 6, part != 5);
                }
            }
            7 => {
                self.clear(0);
                self.give();
                self.flush(0);
                self.settle(0);
            }
            // Without a flush of its own. It has a translation, and only another CPU's flush can end that.
            ASKS_NUMBER => {
                self.touch(0, mine, true);
                self.clear(0);
                self.settle(0);
                self.give();
            }
            // Another space's flush.
            9 => {
                self.clear(0);
                self.flush(1);
                self.settle(0);
                self.give();
            }
            // The place of one page gets the other.
            10 => {
                self.clear(1);
                self.flush(0);
                self.install(1, 0, Perm::Read);
            }
            11 => self.install(1, 0, Perm::ReadWrite),
            12 => self.flush(0),
            13 => self.close(0),
            14 => {
                self.close(0);
                self.spaces.open(0);
                self.touch(0, other, false);
            }
            15 => {
                if let Some(branch) = self.hand.branches.pop() {
                    self.fell_to(0, branch, true, true);
                }
                self.close(0);
            }
            // The flush does not cover what the other one takes out afterwards.
            16 => {
                self.flush(0);
                self.touch(0, other, false);
            }
            // The CPU's own page becomes code, as it should be and without the flush for that.
            17 | 18 => {
                self.clear(0);
                self.flush(0);
                self.settle(0);
                if let Some(page) = self.hand.pages.first_mut() {
                    self.spaces.seal(page);
                }
                if part == 17 {
                    self.flush_sealed();
                }
                self.install(0, 0, Perm::ReadExec);
                self.touch(0, mine, false);
            }
            // It was code, and goes back. The other one can flush too.
            19 => {
                self.clear(0);
                self.flush(0);
                self.settle(0);
                if let Some(page) = self.hand.pages.first_mut() {
                    self.spaces.seal(page);
                }
                self.give();
                self.reclaim();
            }
            // New pages, which the kernel writes.
            20 => {
                self.flush_sealed();
                for _ in 0..2 {
                    if let Some(page) = self.spaces.take_page() {
                        self.spaces.write(&page, 0, &[1; 8]);
                        self.spaces.give_page(page);
                    }
                }
            }
            21 => self.give(),
            // Another space has the place before the tables of the first one are back. Only the top
            // table has to be empty for that.
            _ => {
                self.touch(0, mine, true);
                if let Some(mut branch) = self.hand.branches.pop() {
                    let upper = &mut branch.tables[0];
                    self.spaces.unlink(Over::Top(0), branch.at[0], upper);
                    self.hand.loose.extend(branch.tables);
                }
                self.close(0);
                self.spaces.open(0);
                self.touch(0, mine, false);
            }
        }
    }
}

/// What a CPU does in [`Campaign::Pairs`], as numbers in [`Script::part`].
const PARTS: u64 = 23;
/// The one that asks for the number in a cleared entry before a flush has come.
const ASKS_NUMBER: u64 = 8;
/// The pairs, each with a branch for both CPUs, for one of them or for none, and on three kinds of
/// machine. On the first a flush calls the CPUs inside, and on the others it asks everybody. On the
/// last one a CPU answers only when it waits.
pub const PAIRS: u64 = 3 * 4 * PARTS * PARTS;

/// The number of a pair: the part of each CPU, which of them has a branch, and the kind of machine.
pub const fn pair(parts: [u64; 2], branch: [bool; 2], kind: u64) -> u64 {
    let without = !branch[0] as u64 + 2 * !branch[1] as u64;
    parts[0] + PARTS * (parts[1] + PARTS * (without + 4 * kind))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Campaign {
    /// Any calls in any order.
    Any,
    /// Seed `case + stop * PAIRS`: a pair, and the step at which CPU 0 stops until CPU 1 is ready.
    Pairs,
    /// One CPU makes single calls. A call that is refused must change nothing.
    Alone,
    /// Every CPU gives back pages that were code and asks for them. Then none of them waits any more.
    Returns,
}

/// Run one schedule. `Err` says that the run itself did not come to its end.
pub fn run(campaign: Campaign, seed: u64, slip: Slip) -> Result<Outcome, String> {
    let pairs = campaign == Campaign::Pairs;
    let case = seed % PAIRS;
    let cpus = match campaign {
        Campaign::Any | Campaign::Returns => 2 + (seed % 3) as usize,
        Campaign::Pairs => 2,
        Campaign::Alone => 1,
    };
    let size = PAGES + CODE;
    let words = (0..size * ENTRIES).map(|_| AtomicU64::new(0)).collect();
    let is_x86 = if pairs {
        case / (4 * PARTS * PARTS) == 0
    } else {
        (seed / 3).is_multiple_of(2)
    };
    let ram = Ram {
        arch: if is_x86 { Arch::X86 } else { Arch::Arm },
        words,
        records: (0..size).map(|_| AtomicU64::new(0)).collect(),
        sealed: Sealed::new(),
        visits: (0..cpus).map(|_| Visit::none()).collect(),
        drops: Drops::new((0..cpus).map(|_| AtomicU64::new(0)).collect()),
        world: Mutex::new(World {
            slip,
            turns: pairs.then_some(Turns {
                now: 0,
                left: seed / PAIRS,
            }),
            delay: match (pairs, case / (4 * PARTS * PARTS)) {
                (true, 0 | 1) => 0,
                (true, _) => u64::MAX,
                (false, _) => (seed / 12 % 2) * (seed / 24 % 32),
            },
            pool: (0..PAGES as u32).map(PageNumber).collect(),
            tables: vec![false; size],
            lives: vec![0; PAGES],
            kernel: vec![Kernel::default(); size],
            clock: 0,
            touched: Vec::new(),
            cpus: (0..cpus).map(|_| Processor::default()).collect(),
            tally: BTreeMap::new(),
            fault: None,
        }),
    };
    let places: Vec<_> = (0..PLACES).map(|_| Space::empty()).collect();
    let still = Port {
        ram: &ram,
        cpu: None,
    };
    let alone = Under::new(&still, &places);
    let bag = Mutex::new(Hand::default());
    let mut both = None;
    if !(0..PLACES).all(|place| alone.open(place)) {
        return Err("no top tables".to_owned());
    }
    if pairs && case % PARTS == ASKS_NUMBER {
        // A cleared entry has the number of its flush in two parts. A run alone would only need the
        // lower one, as it does where CPU 1 has this part.
        (0..LOWER_PART).for_each(|_| alone.flush(0, 0, &mut || {}));
        ram.world().tally.clear();
    }
    // Where a run begins.
    let hands: Vec<_> = (0..cpus)
        .map(|me| {
            let mut script = Script {
                me,
                spaces: Under::new(&still, &places),
                ram: &still,
                places: &places,
                bag: &bag,
                hand: Hand::default(),
                rng: DetRng::new((seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)),
                brief: false,
            };
            if campaign == Campaign::Alone {
                script.alone();
            }
            let without = case / (PARTS * PARTS);
            if pairs && without >> me & 1 == 0 {
                let both = both.get_or_insert_with(|| alone.take_page().expect("a full pool"));
                script.furnish(alone.share(both));
            }
            Mutex::new(script.hand)
        })
        .collect();
    if let Some(both) = both {
        alone.give_page(both);
    }
    // A run has about a thousand steps. In a pair only the turns say who runs, and with priorities the
    // other one need not be asked at each step.
    let mode = if !pairs && seed.is_multiple_of(2) {
        ScheduleMode::Uniform
    } else {
        ScheduleMode::pct(2 - usize::from(pairs), 1 << 10)
            .map_err(|error| format!("PCT mode: {error:?}"))?
    };
    let on_cpu = |vcpu: &mut cpu::Cpu| {
        let me = vcpu.id();
        let port = Port {
            ram: &ram,
            cpu: Some((me, LabYield::new(vcpu))),
        };
        let mut script = Script {
            me,
            spaces: Under::new(&port, &places),
            ram: &port,
            places: &places,
            bag: &bag,
            hand: std::mem::take(&mut hands[me].lock().expect("nobody else has it")),
            rng: DetRng::new(
                (if pairs { case } else { seed } + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    ^ ((me as u64 + 1) << 32),
            ),
            brief: (seed / 6).is_multiple_of(2),
        };
        if pairs {
            port.step("start");
            script.part(case / PARTS.pow(me as u32) % PARTS);
            ram.world().turns = None;
        } else if campaign == Campaign::Returns {
            script.give_code_back();
        } else {
            for _ in 0..60 {
                if ram.world().fault.is_some() {
                    break;
                }
                script.act();
            }
        }
        ram.world().cpus[me].done = true;
        let refused = script.spaces.census().refused;
        *ram.world().tally.entry("refused").or_default() += u64::from(refused);
        // It still answers the others.
        while {
            let world = ram.world();
            world.fault.is_none() && !world.cpus.iter().all(|cpu| cpu.done)
        } {
            port.step("irq_spin_wait");
        }
        port.finish()
    };
    if campaign != Campaign::Alone {
        let ran = cpu::explore_with_mode(cpus, mode, seed, 1 << 17, on_cpu);
        if ran.is_err() && ram.world().fault.is_none() {
            return Err(format!("fos-lab stopped: {:?}", ran.err()));
        }
    }
    // Nobody has to come once more for a page that somebody has asked for.
    if ram.world().fault.is_none() {
        let left = alone.census().going;
        let mut world = ram.world();
        if left != 0 && world.cpus.iter().all(|cpu| cpu.owes.is_empty()) {
            world.blame(|| format!("{left} pages still wait for a flush, and all CPUs have asked"));
        }
    }
    // Whatever the caller has done, a flush gives the pool each page that was code.
    if ram.world().fault.is_none() {
        alone.reclaim(0, &mut || {});
    }
    let census = alone.census();
    let mut world = ram.world();
    let named = |page: usize| {
        let address = (&&still).address(PageNumber(page as u32));
        let tables = (0..PAGES).filter(|&at| parts_of(&ram.records[at]).0 == Kind::Table);
        let entries = tables.flat_map(|table| &ram.words[table * ENTRIES..table * ENTRIES + USED]);
        entries
            .filter(|word| names(word.load(SeqCst), address))
            .count() as u64
    };
    if world.fault.is_none() {
        let known = (census.tables + census.memory) as usize;
        if known + world.pool.len() != PAGES || census.going != 0 {
            let pool = world.pool.len();
            world.blame(|| format!("{pool} pages in the pool of {PAGES}, and {census:?}"));
        }
        for (page, record) in ram.records.iter().enumerate() {
            let (kind, _, entries) = parts_of(record);
            let counts = matches!(kind, Kind::Memory | Kind::Sealed | Kind::Code);
            if counts && entries != named(page) {
                world.blame(|| {
                    format!(
                        "page {page} has {entries} entries, and {} name it",
                        named(page)
                    )
                });
            }
        }
        *world.tally.entry("without a holder").or_default() += u64::from(census.without_holder);
    }
    Ok(Outcome {
        tally: world.tally.clone(),
        fault: world.fault.clone(),
    })
}
