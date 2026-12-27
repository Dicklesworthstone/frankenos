//! `fos-gmu0o.3.3`: the boot's programs on virtual CPUs (`docs/spec/smp.md`, "The boot's programs").
//!
//! The code of [`fos_boot::programs`] runs here as it does in the guest, on the threads of
//! [`crate::threads`], and below it the address spaces of Frame. Only the machine is a model: the pages
//! are words, each CPU has translations and the tables that it remembers, and a program is what the
//! three parts of the page of code do, memory access by memory access. An interrupt can come between any
//! two of them. The entries are those that the two architectures get. Here they are read by rules of
//! their own.
//!
//! The evidence is Simulated: no register, no entry code and no controller.

use std::cell::Cell;
use std::ops::Deref;
use std::panic::resume_unwind;
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError, Weak};

use fos_boot::programs::{Plan, Play, Report, Runner};
use fos_boot::threads::{Kernel, Platform};
use fos_frame_aarch64::mmu;
use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{
    Access, COUNT, ENTRIES, LOAD, Machine, PageNumber, STORE, Sealed, Space, SpaceCensus, Spaces,
    Stop, Visit, Words, write_bytes,
};
use fos_frame_sync::{AllocBudget, YieldHook};
use fos_frame_x86_64::paging;
use fos_nucleus_sched::DEFAULT_TIMESLICE_NS;
use fos_nucleus_sched::shared::CpuSet;

use crate::threads::{Kind, Lab, explore};

const PAGE: u64 = 4096;
/// Enough for four families with two spaces each, and code that is loaded.
const PAGES: usize = 116;
/// The number of the page of code.
const CODE: PageNumber = PageNumber(PAGES as u32);
/// The address of the first page.
const BASE: u64 = 1 << 30;
const PLACES: usize = 8;
/// So often others ask for a page while the CPU that copies it stands still.
pub const ENOUGH: u64 = 300;
/// Where both architectures have the address in an entry.
pub(crate) const ADDRESS: u64 = 0x0000_FFFF_FFFF_F000;

/// Whose entries the machine has, and how its CPUs forget.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arch {
    /// Whoever leaves a program forgets everything. A flush calls those who are inside.
    X86,
    /// Translations stay, with the number of their space. All CPUs hear of a flush.
    Arm,
}

impl Arch {
    /// The entry that lets a program use the page at `address` like this.
    pub(crate) fn leaf(self, address: u64, perm: Perm) -> u64 {
        match self {
            Arch::X86 => paging::program_leaf(address, perm),
            Arch::Arm => mmu::program_leaf(address, perm),
        }
    }

    /// The entry that leads to the table at `address`.
    pub(crate) fn link(self, address: u64) -> u64 {
        match self {
            Arch::X86 => paging::program_link(address),
            Arch::Arm => mmu::program_link(address),
        }
    }

    /// What an entry says, by the architecture's rules. `Err` is one that no program of this kernel
    /// should ever meet.
    pub(crate) fn read(self, entry: u64, is_leaf: bool) -> Result<Option<(u64, Rights)>, ()> {
        let bit = |n: u32| entry >> n & 1 != 0;
        let (rights, right) = match self {
            // Present 0, writable 1, user 2, write-through 3, no cache 4, accessed 5, dirty 6,
            // large or PAT 7, global 8, never executed 63.
            Arch::X86 => {
                let (writes, runs) = (bit(1), !bit(63));
                let common = bit(2) && bit(5) && !bit(3) && !bit(4) && !bit(7) && !bit(8);
                let table = writes && runs;
                let leaf = writes == bit(6) && !(writes && runs);
                let right = common && if is_leaf { leaf } else { table };
                (Rights { writes, runs }, right)
            }
            // Valid 0, table or page 1, attributes 2 to 4, EL0 6, read-only 7, shareable 8 and 9,
            // accessed 10, not global 11, never executed by EL1 53 and by EL0 54. The upper
            // bits of a table entry would take rights away.
            Arch::Arm => {
                let (writes, runs) = (!bit(7), !bit(54));
                let normal = entry >> 2 & 0b111 == 1 && entry >> 8 & 0b11 == 0b11;
                let leaf = normal && bit(6) && bit(10) && bit(11) && bit(53) && !(writes && runs);
                let table = entry >> 59 == 0;
                let right = bit(1) && if is_leaf { leaf } else { table };
                (Rights { writes, runs }, right)
            }
        };
        match (bit(0), right) {
            (false, _) => Ok(None),
            (true, true) => Ok(Some((entry & ADDRESS, rights))),
            (true, false) => Err(()),
        }
    }
}

/// What is wrong with the machine. A run has to notice each mistake, and to bear the last one of these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Slip {
    None,
    /// A flush does not get to the last of those that it is for.
    LeavesOutOne,
    /// A CPU still has the translation that has just refused its program something.
    KeepsRefused,
    /// Whoever closes a space does not wait for the programs there.
    ClosesAtOnce,
    /// The kernel can still write to a page that was sealed.
    KernelWrites,
    /// No CPU forgets the kernel's own translations when it is asked to.
    KernelKeeps,
    /// A page fault says that there is an entry where the image of a loaded program has nothing.
    SeesForeign,
    /// No mistake: after a flush a CPU stands still, as one of a guest does while its host runs something
    /// else. A page that it copies is away until then, and once others ask for it hundreds of times.
    /// Before the flush they would not ask, because they still have their old translations.
    StandsStill,
}

#[derive(Clone, Copy)]
pub(crate) struct Rights {
    pub writes: bool,
    pub runs: bool,
}

#[derive(Clone, Copy)]
struct Cached {
    place: usize,
    page: u64,
    frame: PageNumber,
    rights: Rights,
}

/// What a CPU has besides the memory.
#[derive(Default)]
struct Walker {
    root: Option<PageNumber>,
    tlb: Vec<Cached>,
    /// Leaf tables that it remembers: the place, the part of the address and the table.
    near: Vec<(usize, u64, PageNumber)>,
    /// It has forgotten something, so a walk that is under way starts again.
    again: bool,
}

/// The kernel's own entry for a page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Own {
    writes: bool,
    /// No CPU has a translation from before it was like this.
    everywhere: bool,
}

struct World {
    pool: Vec<PageNumber>,
    cpus: Vec<Walker>,
    own: Vec<Own>,
}

pub struct Ram {
    pub(crate) arch: Arch,
    slip: Slip,
    /// So many are in the pool. The pages after them are code of the image.
    pages: usize,
    words: Vec<Box<Words>>,
    records: Vec<AtomicU64>,
    visits: Vec<Visit>,
    sealed: Sealed,
    /// The faults of the programs in each space.
    faults: [AtomicU64; PLACES],
    /// So many of them came at most while a CPU stood still.
    asked: AtomicU64,
    /// So often somebody wanted a page when none was free.
    dry: AtomicU64,
    world: Mutex<World>,
    kernel: OnceLock<Weak<Kernel<Lab>>>,
}

/// The only machine of [`Spaces`]. The lab looks at the same memory from outside.
pub struct Port(pub(crate) Arc<Ram>);

impl Deref for Port {
    type Target = Ram;
    fn deref(&self) -> &Ram {
        &self.0
    }
}

/// A program: one of the three parts, its registers, and what it had for the kernel.
pub struct Program {
    pc: u64,
    args: [u64; 3],
    /// `COUNT` has read its word and not written it yet.
    has_read: bool,
    result: u64,
}

/// What the kernel runs programs with.
pub struct Virtual {
    spaces: Spaces<Port, Vec<Space>>,
    ram: Arc<Ram>,
}

impl Ram {
    pub(crate) fn new(arch: Arch, slip: Slip, cpus: usize, pages: usize, code: usize) -> Self {
        // Each word of the pages of code is another one.
        let word = |page: usize, index| match page.checked_sub(pages) {
            Some(code) => ((code * ENTRIES + index) as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15),
            None => 0,
        };
        let page = |page| Box::new(std::array::from_fn(|at| AtomicU64::new(word(page, at))));
        let writes = |page| Own {
            writes: page < pages,
            everywhere: true,
        };
        let all = pages + code;
        Self {
            arch,
            slip,
            pages,
            words: (0..all).map(page).collect(),
            records: (0..all).map(|_| AtomicU64::new(0)).collect(),
            visits: (0..cpus).map(|_| Visit::none()).collect(),
            sealed: Sealed::new(),
            faults: [const { AtomicU64::new(0) }; PLACES],
            asked: AtomicU64::new(0),
            dry: AtomicU64::new(0),
            world: Mutex::new(World {
                pool: (0..pages as u32).map(PageNumber).collect(),
                cpus: (0..cpus).map(|_| Walker::default()).collect(),
                own: (0..all).map(writes).collect(),
            }),
            kernel: OnceLock::new(),
        }
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Of a run on virtual CPUs. Without them one thing happens after the other.
    fn scheduled(&self) -> Option<Arc<Kernel<Lab>>> {
        self.kernel.get().and_then(Weak::upgrade)
    }

    fn kernel(&self) -> Arc<Kernel<Lab>> {
        self.scheduled().expect("the run has the kernel")
    }

    /// Others go on here, if this is on a CPU at all.
    fn step(&self, point: &'static str) {
        if let Some(kernel) = self.scheduled()
            && Lab::is_on_cpu()
        {
            kernel.platform.yield_at(point);
        }
    }

    pub(crate) fn fail(&self, fault: String) -> ! {
        match self.scheduled() {
            Some(kernel) => kernel.platform.fail(fault),
            None => resume_unwind(Box::new(fault)),
        }
    }

    fn forget(&self, cpu: usize, place: usize) {
        let own = &mut self.world().cpus[cpu];
        own.tlb.retain(|entry| entry.place != place);
        own.near.retain(|near| near.0 != place);
        own.again = true;
    }

    /// The page that this address means for this program now, if it may do that. Others can go on
    /// at each table of the walk.
    pub(crate) fn translate(
        &self,
        cpu: usize,
        place: usize,
        address: u64,
        access: Access,
    ) -> Option<u32> {
        let page = address & !(PAGE - 1);
        let block = address >> 21;
        let allows = |rights: Rights| match access {
            Access::Read => true,
            Access::Write => rights.writes,
            Access::Execute => rights.runs,
        };
        'again: loop {
            let (mut table, mut level) = {
                let own = &mut self.world().cpus[cpu];
                own.again = false;
                let mut known = own.tlb.iter();
                if let Some(entry) = known.find(|e| (e.place, e.page) == (place, page)) {
                    return allows(entry.rights).then_some(entry.frame.0);
                }
                let near = own.near.iter().find(|n| (n.0, n.1) == (place, block));
                let root = own.root.expect("the CPU is inside a space");
                near.map_or((root, 4), |near| (near.2, 1))
            };
            loop {
                self.step("walk");
                let index = (address >> (3 + 9 * level)) as usize % ENTRIES;
                let mut world = self.world();
                if world.cpus[cpu].again {
                    continue 'again;
                }
                if world.pool.contains(&table) {
                    drop(world);
                    self.fail(format!("CPU {cpu} walks through {table:?}, which is free"));
                }
                let entry = self.words[table.0 as usize][index].load(SeqCst);
                let Ok(found) = self.arch.read(entry, level == 1) else {
                    drop(world);
                    self.fail(format!("entry {entry:#x} at level {level} of {address:#x}"));
                };
                let (below, rights) = found?;
                let below = self.page_of(below)?;
                let own = &mut world.cpus[cpu];
                if level == 1 {
                    own.tlb.push(Cached {
                        place,
                        page,
                        frame: below,
                        rights,
                    });
                    continue 'again;
                }
                level -= 1;
                table = below;
                if level == 1 {
                    own.near.push((place, block, table));
                }
            }
        }
    }

    /// Until no program in this space has a fault any more, or enough had one. Enough is once in a run.
    fn stand_still(&self, space: usize) {
        let faults = || self.faults[space].load(SeqCst);
        let (first, mut last, mut quiet) = (faults(), faults(), 0);
        while quiet < 128 && self.asked.load(SeqCst) < ENOUGH {
            self.step("host");
            quiet = if faults() == last { quiet + 1 } else { 0 };
            last = faults();
            self.asked.fetch_max(last - first, SeqCst);
        }
    }

    fn page_of(&self, address: u64) -> Option<PageNumber> {
        let number = address.checked_sub(BASE)? / PAGE;
        (number < self.words.len() as u64).then_some(PageNumber(number as u32))
    }

    /// The next access of a program to its memory, and the end if there is one.
    fn go_on(&self, cpu: usize, place: usize, program: &mut Program) -> Option<Stop> {
        let (pc, [address, value, times]) = (program.pc, program.args);
        let fault = |address, access| Some(Stop::Fault { address, access });
        let Some(page) = self.translate(cpu, place, pc, Access::Execute) else {
            return fault(pc, Access::Execute);
        };
        let part = pc % PAGE;
        let own = self.world().own[page as usize];
        let is_code = Own {
            writes: false,
            everywhere: true,
        };
        if own != is_code || ![STORE, LOAD, COUNT].contains(&part) {
            self.fail(format!("a program runs {pc:#x} in page {page}, {own:?}"));
        }
        let writes = part == STORE || program.has_read;
        let access = if writes { Access::Write } else { Access::Read };
        let Some(page) = self.translate(cpu, place, address, access) else {
            return fault(address, access);
        };
        if writes && !self.world().own[page as usize].writes {
            self.fail(format!("a program writes code at {address:#x}"));
        }
        let word = &self.words[page as usize][(address % PAGE / 8) as usize];
        let read = word.load(SeqCst);
        if part == LOAD || part == COUNT && !writes && read != value {
            program.result = read;
            return Some(Stop::Call);
        }
        if part == COUNT && !writes {
            program.has_read = true;
            return None;
        }
        let new = value + u64::from(part == COUNT);
        word.store(new, SeqCst);
        program.result = new;
        program.has_read = false;
        program.args = [address, new, times.wrapping_sub(1)];
        (part == STORE || times == 1).then_some(Stop::Call)
    }

    /// The kernel writes to this page.
    fn kernel_writes(&self, page: PageNumber) {
        let own = self.world().own[page.0 as usize];
        if !own.writes || !own.everywhere {
            self.fail(format!("the kernel writes to {page:?}, {own:?}"));
        }
    }

    /// Run the program on this CPU, whose interrupts are masked, until it stops or one is raised.
    fn run(&self, cpu: usize, place: usize, root: u64, program: &mut Program) -> Stop {
        let kernel = self.kernel();
        let lab = &kernel.platform;
        self.come_in(cpu, root);
        let stop = loop {
            self.step("program");
            lab.pass(DEFAULT_TIMESLICE_NS / 16);
            if lab.is_raised() {
                // A program without an end would keep all others from their turn where the
                // CPUs have priorities. So it goes behind them after each of its slices.
                self.step("irq_spin_wait");
                break Stop::Turn;
            }
            let times = [1, 2, 16, 256][lab.below(4) as usize];
            if let Some(stop) = (0..times).find_map(|_| self.go_on(cpu, place, program)) {
                break stop;
            }
        };
        if matches!(stop, Stop::Fault { .. }) {
            self.faults[place].fetch_add(1, SeqCst);
        }
        let refused = match stop {
            Stop::Fault { address, .. } => Some(address),
            _ => None,
        };
        self.go_out(cpu, place, refused);
        stop
    }

    pub(crate) fn come_in(&self, cpu: usize, root: u64) {
        self.world().cpus[cpu].root = self.page_of(root);
    }

    /// A CPU leaves a program, perhaps because it has refused it something at an address.
    pub(crate) fn go_out(&self, cpu: usize, place: usize, refused: Option<u64>) {
        let own = &mut self.world().cpus[cpu];
        own.root = None;
        let keeps = self.slip == Slip::KeepsRefused;
        match (self.arch, refused) {
            (Arch::X86, _) => {
                own.tlb.clear();
                own.near.clear();
            }
            (Arch::Arm, Some(address)) if !keeps => {
                let page = address & !(PAGE - 1);
                own.tlb.retain(|e| (e.place, e.page) != (place, page));
            }
            _ => {}
        }
    }

    /// Whether the kernel can write to a page, and whether all CPUs know by now what it can.
    pub(crate) fn kernel_can_write(&self, page: u32) -> (bool, bool) {
        let own = self.world().own[page as usize];
        (own.writes, own.everywhere)
    }

    /// So many pages are free, and so many there are for programs.
    pub(crate) fn free(&self) -> usize {
        self.world().pool.len()
    }

    pub(crate) fn all(&self) -> usize {
        self.pages
    }

    pub(crate) fn dry(&self) -> u64 {
        self.dry.load(SeqCst)
    }

    /// The word at this byte of a page.
    pub(crate) fn word(&self, page: u32, at: u64) -> &AtomicU64 {
        &self.words[page as usize][(at / 8) as usize]
    }

    /// Take the free pages but for so many away, and put back those that somebody took like this.
    pub(crate) fn leave_free(&self, count: usize, away: &mut Vec<PageNumber>) {
        let pool = &mut self.world().pool;
        pool.append(away);
        away.extend(pool.drain(count.min(pool.len())..));
    }

    /// Everything that a space translates, by its tables alone: the address, the page and the rights.
    pub(crate) fn walk(&self, root: u64) -> Vec<(u64, u32, Rights)> {
        let mut found = Vec::new();
        let mut open = vec![(self.page_of(root).expect("a root is a page"), 4, 0)];
        while let Some((table, level, above)) = open.pop() {
            let entries = if level == 4 { ENTRIES / 2 } else { ENTRIES };
            for (index, entry) in self.words[table.0 as usize][..entries].iter().enumerate() {
                let address = above | (index as u64) << (3 + 9 * level);
                let entry = entry.load(SeqCst);
                let Ok(read) = self.arch.read(entry, level == 1) else {
                    self.fail(format!("entry {entry:#x} at level {level} of {address:#x}"));
                };
                let Some((below, rights)) = read else {
                    continue;
                };
                let Some(page) = self.page_of(below) else {
                    self.fail(format!("entry {entry:#x} of {address:#x} leads nowhere"));
                };
                if level == 1 {
                    found.push((address, page.0, rights));
                } else {
                    open.push((page, level - 1, address));
                }
            }
        }
        found
    }
}

impl Machine for Port {
    fn pages(&self) -> u32 {
        self.pages as u32
    }

    fn code(&self) -> u32 {
        (self.words.len() - self.pages) as u32
    }

    fn record(&self, page: PageNumber) -> &AtomicU64 {
        &self.records[page.0 as usize]
    }

    fn take(&self) -> Option<PageNumber> {
        self.step("take");
        let Some(page) = self.world().pool.pop() else {
            self.dry.fetch_add(1, SeqCst);
            return None;
        };
        self.kernel_writes(page);
        for word in self.words(page) {
            word.store(0, SeqCst);
        }
        Some(page)
    }

    fn write(&self, page: PageNumber, at: usize, from: &[u8]) {
        self.kernel_writes(page);
        write_bytes(self.words(page), at, from);
    }

    fn copy(&self, from: PageNumber, to: PageNumber) {
        self.kernel_writes(to);
        for (from, to) in self.words(from).iter().zip(self.words(to)) {
            to.store(from.load(SeqCst), SeqCst);
        }
    }

    fn give(&self, page: PageNumber) {
        self.step("give");
        let mut world = self.world();
        let reaches = |cpu: &Walker| {
            let known = cpu.near.iter().any(|near| near.2 == page) || cpu.root == Some(page);
            known || cpu.tlb.iter().any(|entry| entry.frame == page)
        };
        let found = world.cpus.iter().position(reaches);
        let is_code = page.0 as usize >= self.pages;
        if found.is_none() && !world.pool.contains(&page) && !is_code {
            // The oldest comes last, so a page that somebody still reaches soon has another use.
            return world.pool.push(page);
        }
        drop(world);
        self.fail(format!("{page:?} becomes free, reached by CPU {found:?}"));
    }

    fn address(&self, page: PageNumber) -> u64 {
        BASE + u64::from(page.0) * PAGE
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        self.page_of(address)
    }

    fn words(&self, page: PageNumber) -> &Words {
        &self.words[page.0 as usize]
    }

    fn publish(&self) {
        self.step("publish");
    }

    fn leaf(&self, address: u64, perm: Perm) -> u64 {
        self.arch.leaf(address, perm)
    }

    fn table(&self, address: u64) -> u64 {
        self.arch.link(address)
    }

    fn furnish(&self, top: PageNumber) {
        if self.arch == Arch::X86 {
            self.words(top)[ENTRIES - 1].store(1, SeqCst);
        }
    }

    fn own_entries(&self) -> usize {
        ENTRIES / 2
    }

    fn sealed(&self) -> &Sealed {
        &self.sealed
    }

    /// The boot's programs seal only copies of the page of code.
    fn seal(&self, page: PageNumber) {
        self.step("seal");
        let differs = |(a, b): (&AtomicU64, &AtomicU64)| a.load(SeqCst) != b.load(SeqCst);
        let mut both = self.words(page).iter().zip(self.words(CODE));
        if self.scheduled().is_some()
            && let Some(word) = both.position(differs)
        {
            self.fail(format!("word {word} of {page:?} is not that of the code"));
        }
        self.world().own[page.0 as usize] = Own {
            writes: self.slip == Slip::KernelWrites,
            everywhere: false,
        };
    }

    fn unseal(&self, page: PageNumber) {
        self.step("unseal");
        self.world().own[page.0 as usize] = Own {
            writes: true,
            everywhere: false,
        };
    }

    /// Everybody forgets at once, somewhere between the two steps.
    fn drop_kernel_translations(&self, _cpu: usize, _pause: &mut dyn FnMut()) {
        self.step("forget kernel");
        if self.slip != Slip::KernelKeeps {
            for own in &mut self.world().own {
                own.everywhere = true;
            }
        }
        self.step("forgot kernel");
    }

    fn say_inside(&self, cpu: usize, space: Option<usize>) {
        self.step("say");
        let own = &self.visits[if Lab::is_on_cpu() {
            Lab::this_cpu()
        } else {
            cpu
        }];
        match space {
            Some(space) => own.enter(space),
            None => own.leave(),
        }
        self.step("said");
    }

    fn is_visited(&self, space: usize) -> bool {
        self.step("is visited");
        self.slip != Slip::ClosesAtOnce && Visit::any(&self.visits, space)
    }

    fn await_exits(&self, space: usize, pause: &mut dyn FnMut()) {
        if self.slip != Slip::ClosesAtOnce {
            Visit::end_all(&self.visits, space, |_| {}, pause);
        }
    }

    fn drop_translations(&self, _cpu: usize, space: usize, pause: &mut dyn FnMut()) {
        let leaves_out = usize::from(self.slip == Slip::LeavesOutOne);
        match self.arch {
            Arch::X86 => {
                let last = self.visits.iter().rposition(|visit| visit.is_inside(space));
                let all = last.map_or(0, |last| last + 1 - leaves_out);
                let call = |cpu| self.kernel().platform.interrupt(cpu);
                Visit::end_all(&self.visits[..all], space, call, pause);
            }
            Arch::Arm => {
                for cpu in 0..self.visits.len() - leaves_out {
                    self.step("flush");
                    self.forget(cpu, space);
                }
            }
        }
        if self.slip == Slip::StandsStill {
            self.stand_still(space);
        }
    }
}

impl Runner for Virtual {
    type Hardware = Spaces<Port, Vec<Space>>;
    type Program = Program;
    /// 100 slices. Virtual time goes by with the steps, so whoever waits in vain takes many.
    const PATIENCE_NS: u64 = 100 * DEFAULT_TIMESLICE_NS;

    fn hardware(&self) -> &Self::Hardware {
        &self.spaces
    }

    fn program(&self, pc: u64, args: [u64; 3]) -> Program {
        Program {
            pc,
            args,
            has_read: false,
            result: 0,
        }
    }

    fn enter(
        &self,
        place: usize,
        program: &mut Program,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Stop> {
        self.ram.kernel().platform.masked(|cpu| {
            let told = Cell::new(false);
            let asks = || {
                told.set(is_open());
                told.get()
            };
            let run = |root| {
                if !told.get() {
                    let what =
                        format!("CPU {cpu} runs a program in space {place}, which is not open");
                    self.ram.fail(what);
                }
                self.ram.run(cpu, place, root, program)
            };
            self.spaces.stay(cpu, place, asks, run)
        })
    }

    fn result(&self, program: &Program) -> u64 {
        program.result
    }

    fn census(&self) -> SpaceCensus {
        self.spaces.census()
    }
}

impl Virtual {
    fn new(arch: Arch, slip: Slip, cpus: usize) -> Self {
        let ram = Arc::new(Ram::new(arch, slip, cpus, PAGES, 1));
        let places = (0..PLACES).map(|_| Space::empty()).collect();
        Self {
            spaces: Spaces::new(Port(ram.clone()), places),
            ram,
        }
    }

    /// The kernel that runs these programs.
    pub(crate) fn meet(&self, kernel: Weak<Kernel<Lab>>) -> Result<(), String> {
        let met = self.ram.kernel.set(kernel);
        met.map_err(|_| "the programs have a kernel".to_owned())
    }
}

/// How a run ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// What the kernel itself reports, unless it stopped.
    pub report: Option<Report>,
    /// So many pages did not come back.
    pub missing: usize,
    pub fault: Option<String>,
    /// How often others asked for a page while a CPU stood still.
    pub asked: u64,
    /// How often the virtual CPUs changed over.
    pub turns: usize,
}

impl Outcome {
    pub fn passed(&self) -> bool {
        let passed = self.report.is_some_and(|report| report.passed());
        self.fault.is_none() && passed && self.missing == 0
    }
}

/// The boot's programs on `cpus` virtual CPUs, of which those in `online` have started. `seed` is that of
/// the schedule. The plan has its own.
pub fn run(
    seed: u64,
    (cpus, online): (usize, CpuSet),
    plan: Plan,
    arch: Arch,
    slip: Slip,
) -> Result<Outcome, String> {
    let workers = fos_boot::threads::workers(cpus);
    let budget = &mut AllocBudget::unlimited();
    let runner = Virtual::new(arch, slip, cpus);
    let play = Play::try_new(runner, plan, workers, budget).map_err(|e| format!("{e:?}"))?;
    let threads = fos_boot::threads::Plan {
        workers,
        rounds: 0,
        seed: plan.seed,
        slip: fos_boot::threads::Slip::None,
    };
    let (ran, play) = explore(seed, cpus, online, threads, Kind::Strict, Some(play))?;
    let mut play = play.ok_or("the programs are gone")?;
    let missing = PAGES - play.runner().ram.world().pool.len();
    let asked = play.runner().ram.asked.load(SeqCst);
    let over = ran.fault.is_none();
    Ok(Outcome {
        report: over.then(|| play.report(online.count_ones() as usize)),
        missing,
        fault: ran.fault,
        asked,
        turns: ran.turns,
    })
}
