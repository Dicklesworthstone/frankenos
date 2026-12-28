//! `fos-gmu0o.3.3`: loaded programs over the core of address spaces (`docs/spec/vm.md`, case 19).
//!
//! The code of [`fos_boot::processes`] runs here as it does in the guest: over Frame's address spaces,
//! with the page tables of either architecture in the memory of [`crate::programs`]. Only the processor
//! is a model. A program is a list of accesses to its memory and the way it stops then. For the judge a
//! process is an array of bytes with an access for each page. After every step he compares it with what
//! the tables of its space say.
//!
//! The evidence is Simulated: one processor, and neither registers nor entry code are real.

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Debug;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::rc::{Rc, Weak};
use std::sync::Arc;
use std::sync::atomic::Ordering::SeqCst;

use fos_boot::processes::{Entry, Processes, Ran, Runner, TURNS};
use fos_frame_aarch64::mmu;
use fos_frame_aarch64::vectors::{
    self, EC_DATA_ABORT_LOWER_EL, EC_INSTRUCTION_ABORT_LOWER_EL, LoadedArm, PointerKeys,
};
use fos_frame_api::space::{Access, PageNumber, Space, Spaces};
use fos_frame_api::trap::{
    BLOCK_PAGES, CHANNEL_SEND_ID, LOADED_SPANS, LOADED_SPARES, LOADED_WINDOW, LoadedContext,
    LoadedImage, LoadedIsa, LoadedSpan, LoadedStep, LoadedStop, LoadedWindow, MAX_LOADED_IO,
    Machine, PageAccess, Personality, THREAD_EXIT_ID, THREAD_YIELD_ID, TICK_NS,
};
use fos_frame_sync::{AllocBudget, AtomicIrqMask, NoopYield, YieldHook};
use fos_frame_x86_64::paging;
use fos_frame_x86_64::user::{self, LoadedX86};

use crate::minimize::DetRng;
use crate::programs::{Arch, Port, Ram, Slip};

const PAGE: u64 = 4096;
const PLACES: usize = 64;
/// So many slots a run uses that has no crowd, so that a turn often finds somebody in one.
const FEW: usize = 6;
/// Two pages of the image's code, as in the guest. The second one is the call gateway.
const CODE: usize = 2;
const GATEWAY: usize = 1;
/// So many turns after a program has gone, the others often look at all that they have.
const GONE: u32 = 4;

/// The registers that the judge follows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pc: u64,
    sp: u64,
    /// One that no call changes. Each program puts another number there again and again.
    mark: u64,
    /// The two with the results of a call.
    results: [u64; 2],
}

/// Why a program comes back from user mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// A Linux call has a number in a register. A native one has it in its address.
    Call(Option<u64>),
    Tick,
    Illegal,
    /// The processor found an entry there or not.
    Fault(u64, Access, bool),
}

/// What the model of the processor has of each architecture.
pub trait Isa: LoadedIsa<Thread: Debug + PartialEq> + Clone {
    const ARCH: Arch;
    const WINDOW: LoadedWindow;
    /// The length of the instruction that makes a call.
    const CALL: u64;
    /// The numbers of the registers in [`State`].
    const MARK: usize;
    const RESULTS: [usize; 2];
    /// Where the first vector register is among the floating-point registers.
    const VECTOR: usize;
    /// Linux calls: one that is no more than a call, `sched_yield`, the end of a thread, and that of all
    /// threads.
    const NUMBERS: [u64; 4];

    fn thread(draw: u64) -> Self::Thread;
    /// Whether a program finds the same in both.
    fn same(a: &Self::Thread, b: &Self::Thread) -> bool;
    fn state(plan: &Self::Plan, regs: &Self::Regs) -> State;
    fn trap(state: &State, regs: &Self::Regs, why: Why) -> Self::Trap;
}

impl Isa for LoadedX86 {
    const ARCH: Arch = Arch::X86;
    const WINDOW: LoadedWindow = paging::LOADED;
    const CALL: u64 = 2;
    const MARK: usize = 3;
    const RESULTS: [usize; 2] = [user::RAX, user::RDX];
    const VECTOR: usize = 160;
    const NUMBERS: [u64; 4] = [39, 24, 60, 231];

    fn thread(draw: u64) -> user::ThreadState {
        let mut thread = user::ThreadState::FRESH;
        assert!(thread.set_fs_base(draw * PAGE));
        thread
    }

    /// The mask of MXCSR is a fact about the processor, which it writes with the registers.
    fn same(a: &user::ThreadState, b: &user::ThreadState) -> bool {
        let [a, b] = [a, b].map(|thread| {
            let mut fp = user::loaded_context(&user::UserTrap::default(), thread).fp;
            fp[28..32].fill(0);
            (thread.fs_base(), thread.gs_base(), fp)
        });
        a == b
    }

    fn state(plan: &user::EntryPlan, regs: &[u64; 16]) -> State {
        assert_eq!(plan.value, regs[user::RAX], "the two values of RAX");
        State {
            pc: plan.pc,
            sp: plan.sp,
            mark: regs[Self::MARK],
            results: Self::RESULTS.map(|reg| regs[reg]),
        }
    }

    fn trap(state: &State, regs: &[u64; 16], why: Why) -> user::UserTrap {
        const PAGE_FAULT: u8 = 14;
        const USER: u32 = 1 << 2;
        let mut regs = *regs;
        regs[Self::MARK] = state.mark;
        regs[user::RSP] = 0;
        [regs[user::RAX], regs[user::RDX]] = state.results;
        let (syndrome, far) = match why {
            Why::Call(number) => {
                regs[user::RAX] = number.unwrap_or(regs[user::RAX]);
                (user::SYSCALL_SYNDROME, 0)
            }
            Why::Tick => (user::TICK_SYNDROME, 0),
            Why::Illegal => (user::fault_syndrome(6, 0), 0),
            Why::Fault(address, access, found) => {
                let how = match access {
                    Access::Read => 0,
                    Access::Write => 1 << 1,
                    Access::Execute => 1 << 4,
                };
                let error = USER | how | u32::from(found);
                (user::fault_syndrome(PAGE_FAULT, error), address)
            }
        };
        user::UserTrap {
            pc: state.pc,
            sp: state.sp,
            status: user::USER_RFLAGS,
            syndrome,
            far,
            value: regs[user::RAX],
            mask: regs[user::RDX],
            regs,
        }
    }
}

impl Isa for LoadedArm {
    const ARCH: Arch = Arch::Arm;
    const WINDOW: LoadedWindow = mmu::LOADED;
    const CALL: u64 = 4;
    const MARK: usize = 19;
    const RESULTS: [usize; 2] = [0, 1];
    const VECTOR: usize = 0;
    const NUMBERS: [u64; 4] = [172, 124, 93, 94];

    fn thread(draw: u64) -> vectors::ThreadState {
        vectors::ThreadState::fresh(PointerKeys::draw(&[1, 2, 3, 4], draw))
    }

    fn same(a: &vectors::ThreadState, b: &vectors::ThreadState) -> bool {
        a == b
    }

    fn state(plan: &vectors::EntryPlan, regs: &[u64; 31]) -> State {
        State {
            pc: plan.pc,
            sp: plan.sp,
            mark: regs[Self::MARK],
            results: Self::RESULTS.map(|reg| regs[reg]),
        }
    }

    fn trap(state: &State, regs: &[u64; 31], why: Why) -> vectors::UserTrap {
        const LONG: u64 = 1 << 25;
        // At the last level.
        const TRANSLATION: u64 = 0b000111;
        const PERMISSION: u64 = 0b001111;
        let class = |class: u8| u64::from(class) << 26 | LONG;
        let mut regs = *regs;
        regs[Self::MARK] = state.mark;
        [regs[0], regs[1]] = state.results;
        let (syndrome, far) = match why {
            Why::Call(number) => {
                regs[8] = number.unwrap_or(regs[8]);
                (vectors::SVC_SYNDROME, 0)
            }
            Why::Tick => (vectors::TICK_SYNDROME, 0),
            Why::Illegal => (LONG, 0),
            Why::Fault(address, access, found) => {
                let (kind, how) = match access {
                    Access::Read => (EC_DATA_ABORT_LOWER_EL, 0),
                    Access::Write => (EC_DATA_ABORT_LOWER_EL, 1 << 6),
                    Access::Execute => (EC_INSTRUCTION_ABORT_LOWER_EL, 0),
                };
                let status = if found { PERMISSION } else { TRANSLATION };
                (class(kind) | how | status, address)
            }
        };
        vectors::UserTrap {
            pc: state.pc,
            sp: state.sp,
            status: 0,
            syndrome,
            far,
            value: regs[0],
            mask: regs[1],
            regs,
        }
    }
}

type Bytes = Box<[u8; PAGE as usize]>;

const fn page_of(va: u64) -> u64 {
    va & !(PAGE - 1)
}

/// What a process has in its window, as the judge knows it.
#[derive(Clone)]
struct Memory {
    image: LoadedImage,
    /// By the address of the page. A page that is not here is zero.
    pages: BTreeMap<u64, Bytes>,
    /// Those that were executable at the start.
    code: BTreeSet<u64>,
    /// Code that the program has given back. Nobody gets these addresses again.
    dead: BTreeSet<u64>,
    /// The kernel's name of the space.
    name: Option<u64>,
}

type Shared = Rc<RefCell<Memory>>;

impl Memory {
    /// What the image says of the page, without the gateway.
    fn of_image(&self, va: u64) -> Option<PageAccess> {
        let image = &self.image;
        let stack = image.stack..image.stack + image.stack_pages as u64 * PAGE;
        if stack.contains(&va) {
            return Some(PageAccess::ReadWrite);
        }
        let mut spans = image.spans.iter().flatten();
        let span =
            spans.find(|span| (span.base..span.base + span.pages as u64 * PAGE).contains(&va));
        span.map(|span| span.access)
    }

    fn may(&self, va: u64, access: Access) -> bool {
        let is_gateway = !self.image.is_linux() && page_of(va) == self.image.gateway;
        let has = if is_gateway {
            Some(PageAccess::ReadExecute)
        } else {
            self.of_image(va)
        };
        match access {
            Access::Read => has.is_some(),
            Access::Write => has == Some(PageAccess::ReadWrite),
            Access::Execute => has == Some(PageAccess::ReadExecute),
        }
    }

    fn read(&self, va: u64, into: &mut [u8]) {
        for (at, byte) in (va..).zip(into) {
            let page = self.pages.get(&page_of(at));
            *byte = page.map_or(0, |page| page[(at % PAGE) as usize]);
        }
    }

    fn write(&mut self, va: u64, from: &[u8]) {
        for (at, &byte) in (va..).zip(from) {
            let page = self.pages.entry(page_of(at));
            page.or_insert_with(|| Box::new([0; PAGE as usize]))[(at % PAGE) as usize] = byte;
        }
    }

    fn word(&self, va: u64) -> u64 {
        let mut bytes = [0; 8];
        self.read(va, &mut bytes);
        u64::from_le_bytes(bytes)
    }
}

/// One instruction of a program that is no call.
#[derive(Clone, Copy, Debug)]
enum Act {
    Read(u64),
    Write(u64, u64),
    Jump(u64),
}

/// How a program stops after its last instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    Native(u16),
    Linux(u64),
    Tick,
    Illegal,
}

/// What the live program does until it stops.
struct Turn<I: Isa> {
    memory: Shared,
    /// The registers that it has to find, and then those that it has.
    state: State,
    thread: I::Thread,
    acts: VecDeque<Act>,
    end: End,
    /// It puts this in its register.
    mark: u64,
    /// The access that it could not make, and how often in a row.
    fault: Option<(u64, Access, u32)>,
    /// So many of its writes met a page that is there, but only to read.
    reused: u32,
    /// It has done what it may not.
    guilty: bool,
    /// So many interrupts come before its first instruction.
    cut: u32,
    /// Its first page fault comes at the very end of its time.
    long: bool,
    done: bool,
    /// The root that it had, and its time.
    root: u64,
    ns: u64,
}

/// The processor and its memory.
pub struct Board<I: Isa> {
    ram: Arc<Ram>,
    slip: Slip,
    mask: AtomicIrqMask,
    now: u64,
    draws: u64,
    /// So many calls of the core came.
    calls: Cell<usize>,
    /// In this call of the core this allocation fails.
    fails: Option<(usize, usize)>,
    turn: Option<Turn<I>>,
    /// The kernel only asks how much memory there is.
    only_asks: bool,
    /// Who was in each space at last.
    places: BTreeMap<usize, Weak<RefCell<Memory>>>,
}

impl<I: Isa> Board<I> {
    /// The tables of a space let a program do what its image says and no more, and lead to its bytes.
    fn compare(&self, root: u64, memory: &Memory) {
        for (va, page, rights) in self.ram.walk(root) {
            let wrong = (rights.writes && !memory.may(va, Access::Write))
                || (rights.runs && !memory.may(va, Access::Execute))
                || !memory.may(va, Access::Read);
            if wrong {
                let (writes, runs) = (rights.writes, rights.runs);
                let says = memory.of_image(va);
                self.ram.fail(format!(
                    "{va:#x} is mapped, writes {writes}, runs {runs}, but the image has {says:?}"
                ));
            }
            let known = memory.pages.get(&va);
            let known = known.map_or(&[][..], |bytes| bytes.as_chunks::<8>().0);
            for at in (0..PAGE).step_by(8) {
                let has = self.ram.word(page, at).load(SeqCst);
                let right = known.get(at as usize / 8).copied();
                let right = right.map_or(0, u64::from_le_bytes);
                if has != right {
                    let at = va + at;
                    self.ram
                        .fail(format!("{at:#x} has {has:#x} and not {right:#x}"));
                }
            }
        }
    }

    /// No page is writable anywhere while it is executable anywhere, and each space is right.
    fn audit(&self, hardware: &Spaces<Port, Vec<Space>>) {
        // The program would only fault once more, and nobody would see it.
        let refused = hardware.census().refused;
        if refused != 0 {
            self.ram
                .fail(format!("Frame refused {refused} calls of the core"));
        }
        let mut seen = BTreeMap::new();
        for place in 0..PLACES {
            let Some(root) = hardware.root(place) else {
                continue;
            };
            for (va, page, rights) in self.ram.walk(root) {
                let (writes, runs) = seen.entry(page).or_insert((None, None));
                let here = Some((place, va));
                *writes = writes.or(here.filter(|_| rights.writes));
                *runs = runs.or(here.filter(|_| rights.runs));
            }
            if let Some(memory) = self.places.get(&place).and_then(Weak::upgrade) {
                self.compare(root, &memory.borrow());
            }
        }
        for (page, (writes, runs)) in seen {
            let kernel = self.ram.kernel_can_write(page);
            if runs.is_some() && (writes.is_some() || kernel != (false, true)) {
                self.ram.fail(format!(
                    "page {page} runs at {runs:x?} and is written at {writes:x?}, by the kernel {kernel:?}"
                ));
            }
        }
    }

    /// The page behind an address that the program uses, or the fault that it gets.
    fn reach(&self, place: usize, turn: &Turn<I>, va: u64, access: Access) -> Result<u32, Why> {
        let page = self.ram.translate(0, place, va, access);
        if page.is_some() && !turn.memory.borrow().may(va, access) {
            self.ram.fail(format!(
                "a program has {access:?} of {va:#x}, which it may not"
            ));
        }
        page.ok_or_else(|| {
            let found = self.ram.translate(0, place, va, Access::Read);
            Why::Fault(va, access, found.is_some())
        })
    }

    /// The next instruction. An `Err` is the reason to come back.
    fn go_on(&self, place: usize, turn: &mut Turn<I>) -> Result<(), Why> {
        self.reach(place, turn, turn.state.pc, Access::Execute)?;
        let Some(&act) = turn.acts.front() else {
            return Err(match turn.end {
                End::Native(_) => Why::Call(None),
                End::Linux(number) => Why::Call(Some(number)),
                End::Tick => Why::Tick,
                End::Illegal => Why::Illegal,
            });
        };
        match act {
            Act::Read(va) => {
                let page = self.reach(place, turn, va, Access::Read)?;
                let has = self.ram.word(page, va % PAGE).load(SeqCst);
                let right = turn.memory.borrow().word(va);
                if has != right {
                    self.ram.fail(format!(
                        "a program reads {has:#x} at {va:#x} and not {right:#x}"
                    ));
                }
            }
            Act::Write(va, word) => {
                let page = self.reach(place, turn, va, Access::Write)?;
                self.ram.word(page, va % PAGE).store(word, SeqCst);
                turn.memory.borrow_mut().write(va, &word.to_le_bytes());
            }
            Act::Jump(va) => turn.state.pc = va,
        }
        turn.acts.pop_front();
        turn.fault = None;
        Ok(())
    }

    fn run(&mut self, place: usize, root: u64, entry: Entry<'_, I>, time: Option<u64>) -> Ran<I> {
        let Some(mut turn) = self.turn.take().filter(|turn| !turn.done) else {
            self.ram
                .fail("a program runs that should not go on".to_owned());
        };
        let (plan, regs, thread) = entry;
        let state = I::state(&plan, regs);
        if state != turn.state {
            let right = turn.state;
            self.ram.fail(format!(
                "a program goes on with {state:x?} and not {right:x?}"
            ));
        }
        if !I::same(thread, &turn.thread) {
            let right = turn.thread;
            self.ram.fail(format!(
                "a program goes on with another thread, {thread:x?} and not {right:x?}"
            ));
        }
        let is_linux = turn.memory.borrow().image.is_linux();
        if time == Some(0) {
            self.ram.fail("a program goes on after its turn".to_owned());
        }
        // What it has had of its turn is over, however often it came back for a page.
        if time != is_linux.then(|| TICK_NS - turn.ns) {
            let had = turn.ns;
            self.ram
                .fail(format!("a turn of {time:?} for a program that had {had}"));
        }
        self.places.insert(place, Rc::downgrade(&turn.memory));
        // Between two interrupts nothing happens, so of very many entries it looks at some.
        if turn.cut < 2 || turn.cut.is_multiple_of(1 << 12) {
            self.compare(root, &turn.memory.borrow());
        }
        self.ram.come_in(0, root);
        turn.state.mark = turn.mark;
        let why = if turn.cut > 0 {
            turn.cut -= 1;
            Why::Tick
        } else {
            loop {
                if let Err(why) = self.go_on(place, &mut turn) {
                    break why;
                }
            }
        };
        let mut refused = None;
        match why {
            Why::Fault(va, access, found) => {
                refused = Some(va);
                turn.reused += u32::from(found && access == Access::Write);
                let again = turn.fault.filter(|last| (last.0, last.1) == (va, access));
                let times = again.map_or(1, |last| last.2 + 1);
                if times > 3 {
                    self.ram
                        .fail(format!("a program asks for {va:#x} again and again"));
                }
                turn.fault = Some((va, access, times));
                turn.guilty = !turn.memory.borrow().may(va, access);
                turn.done = turn.guilty;
            }
            Why::Call(_) => {
                turn.state.pc += I::CALL;
                turn.done = true;
            }
            // Without turns it goes on.
            Why::Tick => turn.done = is_linux,
            Why::Illegal => turn.done = true,
        }
        self.ram.go_out(0, place, refused);
        let ns = time.map_or(0, |time| {
            if turn.long {
                time
            } else {
                time.min(TICK_NS / 64)
            }
        });
        self.now += ns;
        turn.ns += ns;
        turn.root = root;
        let why = match why {
            Why::Fault(va, access, false)
                if self.slip == Slip::SeesForeign
                    && turn.memory.borrow().of_image(va).is_none() =>
            {
                Why::Fault(va, access, true)
            }
            why => why,
        };
        let trap = I::trap(&turn.state, regs, why);
        self.turn = Some(turn);
        Ran { trap, root, ns }
    }
}

impl<I: Isa> Runner for Board<I> {
    type Isa = I;
    type Hardware = Spaces<Port, Vec<Space>>;
    type Mask = AtomicIrqMask;
    const WINDOW: LoadedWindow = I::WINDOW;
    const GATEWAY: u64 = GATEWAY as u64;

    fn cpu(&self) -> usize {
        0
    }

    fn mask(&self) -> &AtomicIrqMask {
        &self.mask
    }

    fn hook(&self) -> &dyn YieldHook {
        &NoopYield
    }

    fn budget(&self) -> AllocBudget {
        let call = self.calls.get();
        self.calls.set(call + 1);
        match self.fails {
            Some((fails, allocation)) if fails == call => AllocBudget::fail_on(allocation),
            _ => AllocBudget::unlimited(),
        }
    }

    fn thread(&mut self) -> Result<I::Thread, &'static str> {
        self.draws += 1;
        Ok(I::thread(self.draws))
    }

    fn enter(
        &mut self,
        hardware: &Self::Hardware,
        place: usize,
        entry: Entry<'_, I>,
        time: Option<u64>,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Result<Ran<I>, &'static str>> {
        hardware.stay(0, place, is_open, |root| {
            Ok(self.run(place, root, entry, time))
        })
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        self.now += 1;
        Ok(self.now)
    }

    /// The judge looks at everything when the kernel asks for this, but not in the middle of a step.
    fn machine(&self, hardware: &Self::Hardware) -> Machine {
        if !self.only_asks {
            self.audit(hardware);
        }
        Machine {
            pages: self.ram.all() as u32,
            free: self.ram.free() as u32,
            ..Machine::default()
        }
    }

    fn in_use(&self, hardware: &Self::Hardware) -> u64 {
        let census = hardware.census();
        u64::from(census.tables + census.memory + census.going)
    }
}

/// A program as the kernel loads it.
#[derive(Clone)]
struct File {
    image: LoadedImage,
    /// The pieces of the file, then those that every start brings itself.
    pieces: Vec<(u64, Vec<u8>)>,
    own: Vec<(u64, Vec<u8>)>,
}

/// What the kernel may do next with a process.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Waits {
    Yield,
    Call,
    Linux,
    Tick,
    /// It has ended, or it did what it may not, or there was no page for it.
    Over,
}

struct Process<I: Isa> {
    memory: Shared,
    state: State,
    thread: I::Thread,
    waits: Waits,
    child: bool,
    yielded: bool,
    /// Its other threads go where it goes.
    others: Vec<Other<I>>,
    /// Only the thread that ran has ended.
    exited: bool,
}

/// A thread that waits, in a slot of its own.
struct Other<I: Isa> {
    slot: usize,
    state: State,
    thread: I::Thread,
    waits: Waits,
}

/// How much there is of everything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supply {
    /// Nothing is ever refused for want of memory.
    Ample,
    /// Now and then only a few pages are free, or an allocation fails.
    Short,
    /// The programs may have so many pages.
    Limit(u64),
    /// In this call of the core, this allocation fails.
    Once(usize, usize),
    /// Only for [`crowd`]: the `fork` after so many children lacks the first allocation of this call.
    /// A program is kept then.
    AtChild(usize, usize),
}

/// What a run is about.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Usual,
    /// The code of each program fills a block of its window.
    Filled,
    /// Each program is the child of the one before.
    Line,
    /// The first program has a child in each slot of the loader.
    Crowd,
    /// The first program is a native one, and before it does anything more interrupts come than there
    /// are turns for something that the loader waits for.
    Interrupted,
}

impl Kind {
    /// The kernel uses so many slots.
    fn slots(self) -> usize {
        match self {
            Self::Usual | Self::Filled | Self::Line | Self::Interrupted => FEW,
            Self::Crowd => LOADED_SPARES,
        }
    }
}

/// What happened in a run, by name.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    pub tally: BTreeMap<&'static str, u64>,
    /// So many calls of the core.
    pub calls: usize,
}

struct Play<I: Isa> {
    kind: Kind,
    programs: Processes<Board<I>>,
    ram: Arc<Ram>,
    rng: DetRng,
    supply: Supply,
    /// So many pages all programs may have. So many were left of them before the last step, and are now.
    limit: usize,
    had: usize,
    room: usize,
    away: Vec<PageNumber>,
    files: Vec<File>,
    live: Option<Process<I>>,
    parked: [Option<Process<I>>; LOADED_SPARES],
    /// The file and its bytes, unless it may have gone for want of memory.
    kept: Option<(LoadedImage, BTreeMap<u64, Bytes>)>,
    may_have_gone: bool,
    /// In the last step one allocation failed, and nothing else was short. A program was kept until then.
    could_go: bool,
    /// The first program was killed, and whether it was one of Linux.
    killed: Option<bool>,
    /// In so many of the next turns a page may have lost its other holder.
    gone: u32,
    /// The live program only uses all its pages like this next.
    all: Option<Access>,
    /// The second half of the run.
    late: bool,
    /// The first program is there.
    has_begun: bool,
    /// All names that spaces ever had.
    names: BTreeSet<u64>,
    /// A space for which nobody could pay, so that no program runs there.
    unpaid: Option<u64>,
    /// While the instance ends: the spaces without programs that go with its region.
    closing: Option<Vec<u64>>,
    user_ns: u64,
    /// The number of each Linux call.
    called: Vec<u64>,
    outcome: Outcome,
    said: Rc<RefCell<VecDeque<String>>>,
}

/// So many pages a region pays at most for the lists that the core keeps of one space.
const LISTS: usize = 1;
/// A step that loads or keeps a program, one that only makes tables, and one for a single page of a
/// program each need no more pages than this. A page of a space in which nobody has run yet needs three
/// tables too.
const LOAD: usize = 24;
const TABLES: usize = 12;
const ONE: usize = 4;

impl<I: Isa> Play<I> {
    fn below(&mut self, limit: u64) -> u64 {
        (self.rng.next_u64() >> 16) % limit
    }

    fn one_in(&mut self, times: u64) -> bool {
        self.below(times) == 0
    }

    fn fail(&self, fault: String) -> ! {
        self.ram.fail(fault)
    }

    fn count(&mut self, what: &'static str) {
        *self.outcome.tally.entry(what).or_default() += 1;
    }

    fn bytes(&mut self, len: usize) -> Vec<u8> {
        (0..len).map(|_| self.below(256) as u8).collect()
    }

    /// Give a step to the loader. The second answer says whether it had to do with little then.
    fn step(&mut self, step: LoadedStep<'_>, what: String) -> (LoadedStop, bool) {
        {
            let mut said = self.said.borrow_mut();
            said.push_back(what);
            if said.len() > 12 {
                said.pop_front();
            }
        }
        let short = self.supply == Supply::Short;
        let board = self.programs.runner();
        let before = (self.ram.dry(), board.calls.get());
        match self.supply {
            Supply::Once(call, allocation) => board.fails = Some((call, allocation)),
            _ => board.fails = None,
        }
        if short && self.one_in(4) {
            let (call, allocation) = (self.below(4) as usize, 1 + self.below(3) as usize);
            self.programs.runner().fails = Some((before.1 + call, allocation));
        }
        if short && self.one_in(4) {
            let free = self.below(6) as usize;
            self.ram.leave_free(free, &mut self.away);
        }
        let stop = self.programs.step(step);
        self.ram.leave_free(usize::MAX, &mut self.away);
        let board = self.programs.runner();
        let failed = board
            .fails
            .is_some_and(|(call, _)| (before.1..board.calls.get()).contains(&call));
        self.outcome.calls = board.calls.get();
        let few_pages = self.ram.dry() != before.0 || matches!(self.supply, Supply::Limit(_));
        let little = few_pages || failed;
        self.could_go = failed && !few_pages && self.kept.is_some() && !self.may_have_gone;
        self.may_have_gone |= little;
        let stop = stop.unwrap_or_else(|reason| self.fail(reason.to_owned()));
        self.had = self.room;
        self.programs.runner().only_asks = true;
        self.look();
        self.programs.runner().only_asks = false;
        (stop, little)
    }

    /// The kernel hears how much memory there is, and that has to be right. Between two steps the judge
    /// compares everything else too.
    fn look(&mut self) {
        let mut machine = Machine::default();
        let step = LoadedStep::Machine(&mut machine);
        match self.programs.step(step) {
            Ok(LoadedStop::MemoryOk(0)) => {}
            stop => self.fail(format!("machine: {stop:?}")),
        }
        let (free, room) = (self.ram.free(), machine.free as usize);
        // A page of a program costs its region one page, and so do the lists of the core.
        let paid = self.ram.all() - free + LISTS * self.spaces();
        let least = free.min(self.limit.saturating_sub(paid));
        if !(least..=free).contains(&room) || machine.free > machine.pages {
            self.fail(format!("{machine:?}, but {least} to {free} are free"));
        }
        self.room = room;
    }

    /// No more spaces are there: of the programs, of the kept image, of a plan, one for which nobody could
    /// pay, one that ends in this step, and those that wait for the end of their region.
    fn spaces(&self) -> usize {
        let programs = self.live.iter().chain(self.parked.iter().flatten());
        programs.count() + 4 + self.closing.as_ref().map_or(0, Vec::len)
    }

    /// Under a limit, whether so few pages are left that a step can be refused which needs at most
    /// `need`.
    fn is_tight(&self, left: usize, need: usize) -> bool {
        !matches!(self.supply, Supply::Limit(_)) || left < need
    }

    /// The kernel must not ask for this now. Nothing changes then.
    fn refused(&mut self, step: LoadedStep<'_>, what: &str) {
        match self.programs.step(step) {
            Err("reason=loaded_order") => {}
            answer => self.fail(format!("{what}: {answer:?}")),
        }
    }

    /// What it must not ask for while a program is live.
    fn refusals(&mut self) {
        let slot = Some(self.below(self.kind.slots() as u64) as usize);
        let live = self.live.as_ref().expect("a program is live");
        let name = live.memory.borrow().name.expect("it has been named");
        self.refused(LoadedStep::EndSpace(name), "the end of a used space");
        self.refused(
            LoadedStep::Space { slot },
            "a second name, or one for nobody",
        );
        self.refused(LoadedStep::Unload, "an end while programs are there");
        let (stack, tls, ending) = (0, None, self.one_in(2));
        let live = self.live.as_ref().expect("a program is live");
        let own: Vec<usize> = live.others.iter().map(|other| other.slot).collect();
        for slot in 0..LOADED_SPARES {
            if self.is_free(slot) {
                continue;
            }
            self.refused(
                LoadedStep::Thread { slot, stack, tls },
                "a thread on another",
            );
            if self.parked[slot].is_none() {
                self.refused(LoadedStep::Swap { slot }, "a thread as a program");
                self.refused(LoadedStep::Discard { slot }, "a thread as a child");
            }
            if !own.contains(&slot) || ending {
                let step = LoadedStep::SwitchThread { slot, ending };
                self.refused(
                    step,
                    "no thread of this program, or the end of one that goes on",
                );
            }
        }
        self.look();
    }

    /// Neither a program nor a thread is in this slot.
    fn is_free(&self, slot: usize) -> bool {
        let mut processes = self.live.iter().chain(self.parked.iter().flatten());
        self.parked[slot].is_none()
            && processes.all(|process| process.others.iter().all(|other| other.slot != slot))
    }

    /// The kernel lets a region own the space of the planned program or of the child in the slot.
    fn name(&mut self, slot: Option<usize>) -> u64 {
        let (stop, _) = self.step(LoadedStep::Space { slot }, format!("name {slot:?}"));
        let LoadedStop::Space(name) = stop else {
            self.fail(format!("a name answers {stop:?}"));
        };
        if !self.names.insert(name) {
            self.fail(format!("{name:#x} was the name of another space"));
        }
        self.refused(LoadedStep::Space { slot }, "a second name");
        name
    }

    /// The region gives up this space, in which no program is left.
    fn end_space(&mut self, name: u64) {
        let free = self.ram.free();
        let (stop, _) = self.step(LoadedStep::EndSpace(name), format!("end {name:#x}"));
        if stop != LoadedStop::Space(name) || self.ram.free() <= free {
            let now = self.ram.free();
            self.fail(format!("{stop:?}, {free} pages were free and {now} are"));
        }
        self.refused(LoadedStep::EndSpace(name), "a second end");
        self.gone = GONE;
        self.count("space ended");
        self.look();
    }

    /// The plan is gone for which nobody paid.
    fn end_unpaid(&mut self) {
        if let Some(name) = self.unpaid.take() {
            self.end_space(name);
        }
    }

    /// This program has ended, and so many pages were free before. Its space stays until the kernel ends
    /// it, and that is not while another program is there.
    fn ended(&mut self, old: Process<I>, free: usize) {
        if self.ram.free() != free {
            let now = self.ram.free();
            self.fail(format!("{free} pages were free before an end, now {now}"));
        }
        let name = old.memory.borrow().name.expect("it has been named");
        if Rc::strong_count(&old.memory) > 1 {
            self.refused(LoadedStep::EndSpace(name), "the end of a shared space");
        } else if let Some(names) = &mut self.closing {
            names.push(name);
        } else {
            self.end_space(name);
        }
    }

    /// Nobody is there any more, so the instance ends.
    fn unload(&mut self) {
        let (stop, _) = self.step(LoadedStep::Unload, "unload".to_owned());
        if stop != LoadedStop::MemoryOk(0) || self.ram.free() != self.ram.all() {
            let missing = self.ram.all() - self.ram.free();
            self.fail(format!("{stop:?}, {missing} pages did not come back"));
        }
        self.kept = None;
        self.look();
    }

    /// Whether a step that needs fewer than `need` pages has done its work. If not, nothing has changed.
    fn took(
        &mut self,
        (stop, little): (LoadedStop, bool),
        what: &'static str,
        need: usize,
    ) -> bool {
        match stop {
            LoadedStop::MemoryOk(_) => {
                self.count(what);
                if self.could_go {
                    self.count("a kept program made room");
                }
                true
            }
            LoadedStop::MemoryDenied if little && self.is_tight(self.had, need) => {
                self.count("denied for want of memory");
                self.gives_up(what);
                false
            }
            stop => {
                let had = self.had;
                self.fail(format!(
                    "{what}: {stop:?}, little {little}, {had} were left"
                ));
            }
        }
    }

    /// This was refused, so nothing is kept any more. That goes first, and the loader tries again. Only
    /// what is kept itself has no second try.
    fn gives_up(&mut self, what: &'static str) {
        if self.could_go && !["kept", "started again without a file"].contains(&what) {
            self.fail(format!("{what}: refused, but a kept program could go"));
        }
        self.kept = None;
    }

    /// A layout with code, constants, data and a stack, near the borders of blocks or not, and bytes.
    fn file(&mut self, linux: bool) -> File {
        let window = if linux && self.one_in(4) {
            LoadedWindow::FIXED
        } else {
            I::WINDOW
        };
        let at = |page: u64| window.base + page * PAGE;
        let mut spans = [None; LOADED_SPANS];
        let block = BLOCK_PAGES as u64;
        let mut page = [0, 1, block - 2, 2 * block - 1][self.below(4) as usize];
        let mut more = 0;
        if self.kind == Kind::Filled {
            page -= u64::from(page == 1);
            more = page.next_multiple_of(block) - page + block - 1;
        }
        let (count, mut used) = (3 + self.below(3), 0);
        for number in 0..count {
            let access = match number {
                0 => PageAccess::ReadExecute,
                1 => PageAccess::Read,
                2 => PageAccess::ReadWrite,
                _ => [PageAccess::ReadExecute, PageAccess::ReadWrite][self.below(2) as usize],
            };
            // The first span is code.
            let pages = 1 + self.below(3) + std::mem::take(&mut more);
            spans[used] = Some(LoadedSpan {
                base: at(page),
                pages: pages as usize,
                access,
            });
            used += 1;
            page += pages + [0, 0, 1, block][self.below(4) as usize];
        }
        // The page through which a signal handler returns is in no file.
        let returns = linux && self.one_in(2);
        if returns {
            page += 1;
            spans[used] = Some(LoadedSpan {
                base: at(page),
                pages: 1,
                access: PageAccess::ReadExecute,
            });
        }
        let stack_pages = 2 + self.below(6);
        let stack = at(LOADED_WINDOW as u64 - stack_pages);
        let top = stack + stack_pages * PAGE;
        let mut pieces = Vec::new();
        for span in spans.into_iter().take(count as usize).flatten() {
            for _ in 0..self.below(3) {
                let room = span.pages as u64 * PAGE;
                let from = self.below(room);
                let len = 1 + self.below(room - from) as usize;
                pieces.push((span.base + from, self.bytes(len)));
            }
        }
        // One piece over the border of two spans that touch.
        let mut pairs = spans.iter().flatten().zip(spans.iter().skip(1).flatten());
        if let Some((first, _)) = pairs.find(|(a, b)| a.end() == b.base) {
            let end = first.end();
            pieces.push((end - 9, self.bytes(30)));
        }
        let sp = top - 16 * (1 + self.below(8));
        let len = (top - sp) as usize;
        let mut own = vec![(sp, self.bytes(len))];
        if returns {
            own.push((at(page), self.bytes(8)));
        }
        let entry = at(0) + (spans[0].map_or(0, |span| span.base) - at(0)) + 16 * self.below(64);
        let native = |value: u64| if linux { 0 } else { value };
        let image = LoadedImage {
            spans,
            stack,
            stack_pages: stack_pages as usize,
            gateway: native(window.gateway),
            entry,
            sp,
            personality: if linux {
                Personality::Linux
            } else {
                Personality::Native
            },
            initial_handle: native(1 << 32),
            service_handle: 0,
        };
        File { image, pieces, own }
    }

    /// Load a program from its file, or from what was kept of it. None is live.
    fn load(&mut self, file: usize) -> Option<Memory> {
        let File { image, pieces, own } = self.files[file].clone();
        let (stop, _) = self.step(LoadedStep::Plan(&image), format!("plan file {file}"));
        if stop != LoadedStop::MemoryOk(0) {
            self.fail(format!("a plan answers {stop:?}"));
        }
        self.end_unpaid();
        self.refused(LoadedStep::Space { slot: None }, "a name without a space");
        let mut pages = None;
        if self.one_in(2) {
            let same = self.kept.as_ref().is_some_and(|kept| kept.0 == image);
            let answer = self.step(LoadedStep::Kept, "kept".to_owned());
            if same && (answer.0 != LoadedStop::MemoryDenied || !self.may_have_gone) {
                if self.took(answer, "started again without a file", LOAD) {
                    pages = self.kept.as_ref().map(|kept| kept.1.clone());
                }
            } else if answer.0 != LoadedStop::MemoryDenied {
                self.fail(format!("nothing like this is kept: {answer:?}"));
            }
        }
        let from_file = pages.is_none();
        let mut memory = Memory {
            image,
            pages: pages.unwrap_or_default(),
            code: BTreeSet::new(),
            dead: BTreeSet::new(),
            name: None,
        };
        for span in image.spans.iter().flatten() {
            if span.access == PageAccess::ReadExecute {
                let pages = (0..span.pages as u64).map(|page| span.base + page * PAGE);
                memory.code.extend(pages);
            }
        }
        if from_file {
            for (va, src) in &pieces {
                if !self.stage(&mut memory, *va, src) {
                    return None;
                }
            }
            let is_kept = self.kind == Kind::Crowd && !self.has_begun;
            if !pieces.is_empty() && (is_kept || self.one_in(2)) {
                let answer = self.step(LoadedStep::Keep, "keep".to_owned());
                if self.took(answer, "kept", LOAD) {
                    self.kept = Some((image, memory.pages.clone()));
                    self.may_have_gone = false;
                } else {
                    self.kept = None;
                }
                self.look();
            }
        }
        for (va, src) in &own {
            if !self.stage(&mut memory, *va, src) {
                return None;
            }
        }
        Some(memory)
    }

    fn stage(&mut self, memory: &mut Memory, va: u64, src: &[u8]) -> bool {
        let what = format!("stage {} bytes at {va:#x}", src.len());
        let answer = self.step(LoadedStep::Stage { va, src }, what);
        let done = self.took(answer, "staged", LOAD);
        if done {
            memory.write(va, src);
        } else {
            self.refused(LoadedStep::Stage { va, src }, "a piece without a plan");
        }
        self.look();
        done
    }

    /// Start a program beside those that are parked, or in place of one of them.
    fn start(&mut self, replaces: Option<usize>) -> bool {
        let is_linux = |play: &Self, file: &usize| play.files[*file].image.is_linux();
        // After a program that was killed comes one of the same kind. Only a Linux program has children.
        let alone = self.parked.iter().all(Option::is_none);
        let with_children = matches!(self.kind, Kind::Line | Kind::Crowd) && !self.has_begun;
        let linux = (replaces.is_some() || with_children).then_some(true);
        let linux = linux.or((self.kind == Kind::Interrupted && !self.has_begun).then_some(false));
        let kind = self.killed.filter(|_| alone).or(linux);
        let candidates: Vec<usize> = (0..self.files.len())
            .filter(|file| kind.is_none_or(|kind| is_linux(self, file) == kind))
            .collect();
        let file = candidates[self.below(candidates.len() as u64) as usize];
        let Some(mut memory) = self.load(file) else {
            return false;
        };
        self.refused(
            LoadedStep::Start(&memory.image),
            "a start in no region's space",
        );
        if let Some(slot) = replaces {
            let step = LoadedStep::Replace { slot };
            self.refused(step, "a replacement in no region's space");
            if self.one_in(16) {
                // The rest of its file could not be read, and nobody has asked for a space.
                self.count("plan given up");
                return false;
            }
        }
        let name = self.name(None);
        memory.name = Some(name);
        self.refused(LoadedStep::EndSpace(name), "the end of a planned space");
        if self.one_in(16) {
            self.count("nobody paid for a space");
            if alone && self.one_in(2) {
                self.unload();
            } else {
                self.unpaid = Some(name);
            }
            return false;
        }
        let mut child = self.parked.iter().any(Option::is_some);
        let mut yielded = false;
        if let Some(slot) = replaces {
            let free = self.ram.free();
            let (stop, _) = self.step(LoadedStep::Replace { slot }, format!("replace {slot}"));
            if stop != LoadedStop::MemoryOk(0) {
                self.fail(format!("a replacement answers {stop:?}"));
            }
            let old = self.parked[slot].take().expect("somebody waits there");
            (child, yielded) = (old.child, old.yielded);
            self.ended(old, free);
        }
        let image = memory.image;
        if !image.is_linux() {
            let gateway = (0..PAGE).step_by(8).flat_map(|at| {
                let word = self.ram.word((self.ram.all() + GATEWAY) as u32, at);
                word.load(SeqCst).to_le_bytes()
            });
            let gateway: Vec<u8> = gateway.collect();
            memory.write(image.gateway, &gateway);
        }
        let draw = self.programs.runner().draws + 1;
        let mut results = [0; 2];
        if I::ARCH == Arch::Arm && !image.is_linux() {
            results = [image.gateway, image.initial_handle];
        }
        self.live = Some(Process {
            memory: Rc::new(RefCell::new(memory)),
            state: State {
                pc: image.entry,
                sp: image.sp,
                mark: 0,
                results,
            },
            thread: I::thread(draw),
            waits: Waits::Over,
            child,
            yielded,
            others: Vec::new(),
            exited: false,
        });
        self.count("started");
        self.go(LoadedStep::Start(&image), format!("start file {file}"));
        true
    }

    /// An address on a page that the program may use like this, if it has one.
    fn place(&mut self, access: Access) -> Option<u64> {
        let memory = self.live.as_ref()?.memory.clone();
        let memory = memory.borrow();
        let spans: Vec<LoadedSpan> = memory.image.all_spans().collect();
        let right = |span: &&LoadedSpan| memory.may(span.base, access);
        let spans: Vec<&LoadedSpan> = spans.iter().filter(right).collect();
        let span = *spans.get(self.below(spans.len().max(1) as u64) as usize)?;
        let page = match self.below(4) {
            0 => 0,
            1 => span.pages as u64 - 1,
            _ => self.below(span.pages as u64),
        };
        Some(span.base + page * PAGE + 8 * self.below(PAGE / 8))
    }

    /// Whether the live program may do what ends it. The run is over with its first program, so one that
    /// can have children stays for half of it.
    fn may_end(&self) -> bool {
        let live = self.live.as_ref().expect("a program is live");
        let may = self.late || live.child || !live.memory.borrow().image.is_linux();
        may && self.kind != Kind::Line
    }

    /// An address in each page that the live program may use like this.
    fn places(&self, access: Access) -> Vec<u64> {
        let live = self.live.as_ref().expect("a program is live");
        let memory = live.memory.borrow();
        let pages = memory.pages.keys().filter(|&&va| memory.may(va, access));
        pages.map(|&va| va + 8 * (va / PAGE % 512)).collect()
    }

    /// What the live program does next.
    fn acts(&mut self) -> VecDeque<Act> {
        let word = self.rng.next_u64();
        let write = |va: u64| Act::Write(va, word ^ va);
        match self.all.take() {
            Some(Access::Write) => {
                return self.places(Access::Write).into_iter().map(write).collect();
            }
            Some(access) => return self.places(access).into_iter().map(Act::Read).collect(),
            None => {}
        }
        let mut acts = VecDeque::new();
        // Who may have the pages of one that has gone for itself now, looks at all that it has and changes it.
        let alone = self.gone > 0;
        self.gone = self.gone.saturating_sub(1);
        if self.one_in(if alone { 2 } else { 6 }) {
            acts.extend(self.places(Access::Read).into_iter().map(Act::Read));
            if alone || self.one_in(2) {
                acts.extend(self.places(Access::Write).into_iter().map(write));
            }
        }
        for _ in 0..self.below(6) {
            let act = match self.below(5) {
                0 | 1 => self.place(Access::Read).map(Act::Read),
                2 | 3 => {
                    let word = self.rng.next_u64();
                    let place = self.place(Access::Write);
                    // Most look at a word before they change it.
                    acts.extend(place.filter(|_| !self.one_in(3)).map(Act::Read));
                    place.map(|va| Act::Write(va, word))
                }
                _ => self.place(Access::Execute).map(Act::Jump),
            };
            acts.extend(act);
        }
        // What it may not do ends it.
        if self.may_end() && self.one_in(24) {
            let live = self.live.as_ref().expect("a program is live");
            let base = I::WINDOW.at(live.memory.borrow().image.entry).base;
            let va = base + self.below(LOADED_WINDOW as u64 + 1) * PAGE;
            acts.push_back(match self.below(3) {
                0 => Act::Read(va),
                1 => Act::Write(va, 7),
                _ => Act::Jump(va),
            });
        }
        acts
    }

    /// The live program goes on with this step until it stops.
    fn go(&mut self, step: LoadedStep<'_>, what: String) {
        let in_order = self.all.is_some();
        let mut acts = self.acts();
        let may_end = self.may_end();
        let live = self.live.as_ref().expect("a program is live");
        let has_others = !live.others.is_empty();
        let image = live.memory.borrow().image;
        let end = if may_end && self.one_in(48) {
            End::Illegal
        } else if !image.is_linux() {
            let ids = [THREAD_YIELD_ID, CHANNEL_SEND_ID, CHANNEL_SEND_ID];
            let id = if self.one_in(24) {
                THREAD_EXIT_ID
            } else {
                ids[self.below(3) as usize]
            };
            acts.push_back(Act::Jump(image.gateway + 16 * u64::from(id)));
            End::Native(id)
        } else if self.one_in(6) {
            End::Tick
        } else {
            let number = if has_others && self.one_in(12) {
                2
            } else {
                let exits = may_end && self.one_in(16);
                self.below(2) as usize + if exits { 2 } else { 0 }
            };
            End::Linux(I::NUMBERS[number])
        };
        let mark = self.rng.next_u64();
        let cut = if self.kind == Kind::Interrupted && !self.has_begun {
            self.has_begun = true;
            self.count("interrupted without end");
            TURNS + 1
        } else {
            u32::from(!image.is_linux() && self.one_in(8))
        };
        let long = image.is_linux() && !in_order && self.one_in(8);
        let what = format!("{what}, {acts:x?}, {end:?}");
        let live = self.live.as_mut().expect("a program is live");
        let turn = Turn {
            memory: live.memory.clone(),
            state: live.state,
            thread: live.thread,
            acts,
            end,
            mark,
            fault: None,
            reused: 0,
            guilty: false,
            cut,
            long,
            done: false,
            root: 0,
            ns: 0,
        };
        self.programs.runner().turn = Some(turn);
        let starts = matches!(step, LoadedStep::Start(_));
        let (stop, little) = self.step(step, what);
        let turn = self.programs.runner().turn.take();
        let turn = turn.expect("a program keeps its turn");
        self.user_ns += turn.ns;
        for _ in 0..turn.reused {
            self.count("write to a page that it could read");
        }
        if cut > 0 && turn.done {
            self.count("interrupted");
        }
        let state = turn.state;
        let starved = stop == LoadedStop::NoMemory;
        let waits = match stop {
            // For a page that it may have, or for its code before it runs at all.
            LoadedStop::NoMemory
                if little && !turn.done && (turn.fault.is_some() || starts && turn.root == 0) =>
            {
                self.count("ended for want of memory");
                self.kept = None;
                Waits::Over
            }
            LoadedStop::Refused { pc, .. } if turn.guilty && pc == state.pc => {
                self.count("ended by its own fault");
                Waits::Over
            }
            LoadedStop::Refused { pc, .. }
                if turn.done && turn.end == End::Illegal && pc == state.pc =>
            {
                Waits::Over
            }
            LoadedStop::Tick if turn.done && turn.end == End::Tick => Waits::Tick,
            // Its page is there, but its time was over by then.
            LoadedStop::Tick if !turn.done && turn.ns == TICK_NS && self.is_there(&turn) => {
                self.count("turn over at a page fault");
                Waits::Tick
            }
            LoadedStop::Call {
                root,
                id,
                instruction,
                ..
            } if turn.done
                && turn.end == End::Native(id)
                && (root, instruction) == (turn.root, state.pc - I::CALL) =>
            {
                match id {
                    THREAD_YIELD_ID => Waits::Yield,
                    THREAD_EXIT_ID => Waits::Over,
                    _ => Waits::Call,
                }
            }
            LoadedStop::LinuxSyscall {
                root,
                instruction,
                nr,
                exit_status,
                is_yield,
                ..
            } if turn.done
                && turn.end == End::Linux(nr)
                && (root, instruction) == (turn.root, state.pc - I::CALL)
                && exit_status.is_some() == I::NUMBERS[2..].contains(&nr)
                && is_yield == (nr == I::NUMBERS[1]) =>
            {
                if exit_status.is_some() {
                    Waits::Over
                } else {
                    Waits::Linux
                }
            }
            stop => {
                let (end, guilty, fault) = (turn.end, turn.guilty, turn.fault);
                self.fail(format!(
                    "stopped with {stop:x?} at {state:x?}, {end:?}, guilty {guilty}, {fault:x?}, little {little}"
                ));
            }
        };
        let live = self.live.as_mut().expect("a program is live");
        live.state = state;
        live.waits = waits;
        live.exited = matches!(stop, LoadedStop::LinuxSyscall { nr, .. } if nr == I::NUMBERS[2]);
        if let LoadedStop::LinuxSyscall { nr, .. } = stop {
            self.called.push(nr);
        }
        live.yielded |= matches!(stop, LoadedStop::Call { id, .. } if id == THREAD_YIELD_ID)
            || matches!(stop, LoadedStop::LinuxSyscall { is_yield: true, .. });
        self.look();
        self.is_starved(starved, if turn.root == 0 { TABLES } else { ONE });
    }

    /// The program came back for a page that it may have, and has it now.
    fn is_there(&self, turn: &Turn<I>) -> bool {
        let Some((va, access, _)) = turn.fault.filter(|_| !turn.guilty) else {
            return false;
        };
        let mut pages = self.ram.walk(turn.root).into_iter();
        pages.any(|(page, _, rights)| {
            page == va & !(PAGE - 1)
                && match access {
                    Access::Read => true,
                    Access::Write => rights.writes,
                    Access::Execute => rights.runs,
                }
        })
    }

    /// Who got no page because of a limit has left fewer than so many.
    fn is_starved(&self, starved: bool, need: usize) {
        if starved && !self.is_tight(self.room, need) {
            self.fail(format!("no page, but {} are left", self.room));
        }
    }

    /// Let the live program go on after its stop.
    fn resume(&mut self) {
        let live = self.live.as_mut().expect("a program is live");
        let waits = live.waits;
        let (value, status) = (self.rng.next_u64(), self.rng.next_u64());
        let results = &mut live.state.results;
        let step = match waits {
            Waits::Yield => {
                results[0] = 0;
                LoadedStep::AfterYield
            }
            Waits::Call => {
                *results = [value, status];
                LoadedStep::AfterCall(value, status)
            }
            Waits::Linux => {
                results[0] = value;
                LoadedStep::AfterLinuxSyscall(value)
            }
            Waits::Tick => LoadedStep::AfterTick,
            Waits::Over => unreachable!("it has ended"),
        };
        self.go(step, format!("go on after {waits:?}"));
    }

    /// A signal handler starts, or one has returned.
    fn resume_elsewhere(&mut self) {
        let mut context = LoadedContext::ZERO;
        let step = LoadedStep::Context(&mut context);
        let (stop, _) = self.step(step, "context".to_owned());
        let live = self.live.as_ref().expect("a program is live");
        let (state, waits) = (live.state, live.waits);
        let results = I::RESULTS.map(|reg| context.regs[reg]);
        // The number of the call is where the result comes on x86_64.
        let same = waits == Waits::Linux && I::ARCH == Arch::X86 || results[0] == state.results[0];
        let has = (context.pc, context.sp, context.regs[I::MARK], results[1]);
        if stop != LoadedStop::MemoryOk(0)
            || !same
            || has != (state.pc, state.sp, state.mark, state.results[1])
        {
            self.fail(format!("{stop:?} with {context:x?}, but it has {state:x?}"));
        }
        let (Some(pc), Some(sp)) = (self.place(Access::Execute), self.place(Access::Write)) else {
            return self.resume();
        };
        let (pc, sp, mark) = (pc & !15, sp & !15, self.rng.next_u64());
        (context.pc, context.sp, context.regs[I::MARK]) = (pc, sp, mark);
        if self.one_in(8) {
            context.pc = 1 << 63;
            let step = LoadedStep::ResumeAt(&context);
            let (stop, _) = self.step(step, "resume at no address".to_owned());
            if stop != LoadedStop::MemoryDenied {
                self.fail(format!("a program went on nowhere: {stop:?}"));
            }
            context.pc = pc;
            self.count("no address to go on");
        }
        // It also puts another number into the first vector register.
        let word = self.rng.next_u64().to_le_bytes();
        context.fp[I::VECTOR..I::VECTOR + 8].copy_from_slice(&word);
        let live = self.live.as_mut().expect("a program is live");
        live.state = State {
            pc,
            sp,
            mark,
            results,
        };
        let taken = I::at(&context, &mut live.thread);
        assert!(taken.is_some(), "these are registers of a program");
        self.count("resumed elsewhere");
        self.go(LoadedStep::ResumeAt(&context), "resume at".to_owned());
    }

    /// The kernel reads or writes the memory of the live program.
    fn copy(&mut self) {
        let writes = self.one_in(2);
        let access = if writes { Access::Write } else { Access::Read };
        let base = {
            let live = self.live.as_ref().expect("a program is live");
            I::WINDOW.at(live.memory.borrow().image.entry).base
        };
        let near = self.place(access).filter(|_| !self.one_in(6));
        let anywhere = base + self.below(LOADED_WINDOW as u64 * PAGE);
        // Some go over the end of a page.
        let va = match self.below(3) {
            0 => {
                near.map(|va| (page_of(va) + PAGE).saturating_sub(self.below(MAX_LOADED_IO as u64)))
            }
            _ => near,
        };
        let va = va.unwrap_or(anywhere);
        let len = self.below(MAX_LOADED_IO as u64 + 2) as usize;
        let memory = self
            .live
            .as_ref()
            .expect("a program is live")
            .memory
            .clone();
        let may = {
            let memory = memory.borrow();
            let right = |at: u64| match memory.of_image(at) {
                Some(PageAccess::ReadWrite) => true,
                Some(_) => !writes,
                None => false,
            };
            len == 0 || len <= MAX_LOADED_IO && right(va) && right(va + len as u64 - 1)
        };
        let mut bytes = self.bytes(len);
        let mut old = vec![0; len];
        memory.borrow().read(va, &mut old);
        let what = format!("copy {len} bytes, {access:?} {va:#x}");
        let (stop, little) = if writes {
            self.step(LoadedStep::WriteUser { va, src: &bytes }, what)
        } else {
            let dst = &mut bytes;
            self.step(LoadedStep::ReadUser { va, dst }, what)
        };
        match stop {
            LoadedStop::MemoryOk(done) if may && done == len => {
                self.count(if writes { "written" } else { "read" });
                if writes {
                    memory.borrow_mut().write(va, &bytes);
                } else if bytes != old {
                    self.fail(format!("the kernel reads {bytes:x?} and not {old:x?}"));
                }
            }
            LoadedStop::MemoryDenied if !may => self.count("no address to copy"),
            LoadedStop::NoMemory if may && little => {
                self.count("copy without memory");
                self.kept = None;
                if writes {
                    self.settle(va, &old, &bytes);
                }
            }
            stop => self.fail(format!("copy: {stop:?}, may {may}, little {little}")),
        }
        self.look();
        self.is_starved(stop == LoadedStop::NoMemory, ONE);
    }

    /// A copy has stopped somewhere. Each page has all that it was to get, or nothing.
    fn settle(&mut self, va: u64, old: &[u8], new: &[u8]) {
        let live = self.live.as_ref().expect("a program is live");
        let memory = live.memory.clone();
        let mut from = 0;
        while from < old.len() {
            let page = page_of(va + from as u64) + PAGE;
            let to = old.len().min((page - va) as usize);
            let mut part = vec![0; to - from];
            let read = LoadedStep::ReadUser {
                va: va + from as u64,
                dst: &mut part,
            };
            // The limit of the instance stays. A page that has something can be read all the same.
            let supply = match self.supply {
                Supply::Limit(pages) => Supply::Limit(pages),
                _ => Supply::Ample,
            };
            let supply = std::mem::replace(&mut self.supply, supply);
            let (stop, little) = self.step(read, "settle".to_owned());
            self.supply = supply;
            match stop {
                LoadedStop::MemoryOk(done) if done == to - from => {}
                LoadedStop::NoMemory if little && self.is_tight(self.room, ONE) => {
                    part.copy_from_slice(&old[from..to]);
                }
                stop => self.fail(format!("cannot read what a copy left: {stop:?}")),
            }
            let part = &part[..];
            if part != &old[from..to] && part != &new[from..to] {
                self.fail(format!(
                    "a page has a part of a copy at {:#x}",
                    va + from as u64
                ));
            }
            memory.borrow_mut().write(va + from as u64, part);
            from = to;
        }
    }

    /// `mmap`, `munmap` or `mprotect`: one range gets one access.
    fn remap(&mut self) {
        let live = self.live.as_ref().expect("a program is live");
        let base = I::WINDOW.at(live.memory.borrow().image.entry).base;
        let window = LOADED_WINDOW as u64;
        let near = if self.one_in(2) {
            self.place(Access::Read)
        } else {
            None
        };
        let start = near.map_or_else(|| self.below(window), |va| (va - base) / PAGE);
        let len = match self.below(4) {
            0 => 1 + self.below(700),
            _ => 1 + self.below(8),
        };
        let range = start..(start + len).min(window);
        let access = match self.below(8) {
            0 => Some(PageAccess::ReadExecute),
            1 | 2 => None,
            3 | 4 => Some(PageAccess::Read),
            _ => Some(PageAccess::ReadWrite),
        };
        if self.change(range.clone(), access) && access.is_none() && self.one_in(2) {
            self.release(range);
            self.look();
        }
    }

    /// Give these pages this access. False if that did not happen.
    fn change(&mut self, range: std::ops::Range<u64>, access: Option<PageAccess>) -> bool {
        let shared = self
            .live
            .as_ref()
            .expect("a program is live")
            .memory
            .clone();
        let old = shared.borrow().image;
        let base = I::WINDOW.at(old.entry).base;
        let window = LOADED_WINDOW as u64;
        let at = |page: u64| base + page * PAGE;
        let memory = shared.borrow().clone();
        // The kernel gives nobody the stack or an address where code has gone.
        let stack = old.stack..old.stack + old.stack_pages as u64 * PAGE;
        if range
            .clone()
            .any(|page| stack.contains(&at(page)) || memory.dead.contains(&at(page)))
        {
            return false;
        }
        let mut spans: Vec<LoadedSpan> = Vec::new();
        for page in 0..window {
            let here = at(page);
            let now = if range.contains(&page) {
                access
            } else if stack.contains(&here) {
                None
            } else {
                memory.of_image(here)
            };
            let Some(now) = now else {
                continue;
            };
            match spans.last_mut() {
                Some(last) if last.end() == here && last.access == now => last.pages += 1,
                _ => spans.push(LoadedSpan {
                    base: here,
                    pages: 1,
                    access: now,
                }),
            }
        }
        if spans.len() > LOADED_SPANS {
            return false;
        }
        let image = LoadedImage {
            spans: std::array::from_fn(|index| spans.get(index).copied()),
            ..old
        };
        let gains = |page: u64| {
            access == Some(PageAccess::ReadExecute) && !memory.may(at(page), Access::Execute)
        };
        let thaws =
            |page: u64| access == Some(PageAccess::ReadWrite) && memory.code.contains(&at(page));
        let wrong = range.clone().any(|page| gains(page) || thaws(page));
        // It may give up the page that it started in, and its whole image (`fos-2fzdm`).
        let leaves_entry = old.exec_contains(old.entry) && !image.exec_contains(old.entry);
        let leaves_all = old.image_spans().next().is_some() && spans.is_empty();
        let what = format!("remap pages {range:?} to {access:?}");
        let answer = self.step(LoadedStep::Remap(&image), what);
        let mut changed = false;
        if wrong {
            if answer.0 != LoadedStop::MemoryDenied {
                self.fail(format!("a program may not become this: {answer:?}"));
            }
            self.count("remap refused");
        } else if self.took(answer, "remapped", TABLES) {
            changed = true;
            shared.borrow_mut().image = image;
            if leaves_entry {
                self.count("entry given up");
            }
            if leaves_all {
                self.count("image given up");
            }
        }
        self.look();
        changed
    }

    /// The program gives pages back, which it has unmapped or not.
    fn release(&mut self, range: std::ops::Range<u64>) {
        let shared = self
            .live
            .as_ref()
            .expect("a program is live")
            .memory
            .clone();
        let base = I::WINDOW.at(shared.borrow().image.entry).base;
        let (va, pages) = (
            base + range.start * PAGE,
            (range.end - range.start) as usize,
        );
        let step = LoadedStep::Release { va, pages };
        let (stop, _) = self.step(step, format!("release pages {range:?}"));
        if stop != LoadedStop::MemoryOk(0) {
            self.fail(format!("a release answers {stop:?}"));
        }
        self.count("released");
        let mut memory = shared.borrow_mut();
        for page in range.map(|page| base + page * PAGE) {
            if !memory.code.contains(&page) {
                memory.pages.remove(&page);
            } else if memory.of_image(page).is_none() {
                memory.dead.insert(page);
            }
        }
    }

    /// Whether a call can return on this stack.
    fn is_stack(&self, stack: u64) -> bool {
        let live = self.live.as_ref().expect("a program is live");
        let memory = live.memory.borrow();
        let below = |by: u64| memory.of_image(stack.wrapping_sub(by));
        let writable = [16, 1].map(below) == [Some(PageAccess::ReadWrite); 2];
        writable && stack.is_multiple_of(if I::ARCH == Arch::Arm { 16 } else { 8 })
    }

    /// `clone` for a thread. It has the memory of the others, but a stack and registers of its own.
    fn start_thread(&mut self, slot: usize) {
        let stack = match self.below(6) {
            0 => 0,
            1 => 8 + 16 * self.below(1 << 40),
            _ => self.place(Access::Write).unwrap_or(0) & !15,
        };
        let tls = self.below(1 << 48) & !7;
        let tls = self.one_in(2).then_some(tls);
        let live = self.live.as_ref().expect("a program is live");
        let (state, mut thread) = (live.state, live.thread);
        let set = tls.is_none_or(|address| I::set_tls(&mut thread, address));
        let taken = set && self.is_stack(stack);
        let free = self.ram.free();
        let what = format!("thread in {slot}, stack {stack:#x}, own data at {tls:x?}");
        let (stop, little) = self.step(LoadedStep::Thread { slot, stack, tls }, what);
        // It takes no page, only a place in a table of the loader.
        let limited = matches!(self.supply, Supply::Limit(_));
        if taken && little && !limited && stop == LoadedStop::NoMemory {
            self.count("no memory for a thread");
            self.gives_up("thread");
            self.look();
            return;
        }
        let right = if taken {
            LoadedStop::MemoryOk(0)
        } else {
            LoadedStop::MemoryDenied
        };
        // The kept program goes first when memory is short.
        let now = self.ram.free();
        let is_same = now == free || little && now > free;
        if stop != right || !is_same {
            self.fail(format!(
                "a thread: {stop:?}, {free} pages were free and {now} are"
            ));
        }
        if taken {
            let live = self.live.as_mut().expect("a program is live");
            live.others.push(Other {
                slot,
                state: State { sp: stack, ..state },
                thread,
                waits: Waits::Linux,
            });
            self.count("thread");
        } else {
            self.count("no stack for a thread");
        }
        self.look();
    }

    /// Another thread of the live program goes on. This one waits in its slot, or it has ended.
    fn switch_thread(&mut self, ending: bool) {
        let live = self.live.as_ref().expect("a program is live");
        let count = live.others.len() as u64;
        let at = self.below(count) as usize;
        let live = self.live.as_mut().expect("a program is live");
        let other = &mut live.others[at];
        let slot = other.slot;
        std::mem::swap(&mut live.state, &mut other.state);
        std::mem::swap(&mut live.thread, &mut other.thread);
        std::mem::swap(&mut live.waits, &mut other.waits);
        live.exited = false;
        if ending {
            live.others.remove(at);
        }
        let step = LoadedStep::SwitchThread { slot, ending };
        let (stop, _) = self.step(step, format!("thread {slot} goes on, ending {ending}"));
        if stop != LoadedStop::MemoryOk(0) {
            self.fail(format!("another thread answers {stop:?}"));
        }
        self.count(if ending {
            "thread ended"
        } else {
            "thread switched"
        });
        self.look();
    }

    /// `fork` or `vfork`, perhaps with a stack of its own for the child.
    fn fork(&mut self, slot: usize, lends: bool) {
        let stack = match self.below(4) {
            0 => self.place(Access::Write).unwrap_or(0) & !15,
            1 if self.one_in(4) => 8 + 16 * self.below(1 << 40),
            _ => 0,
        };
        let taken = stack == 0 || self.is_stack(stack);
        let what = format!("fork to {slot}, stack {stack:#x}, lends {lends}");
        let answer = self.step(LoadedStep::Fork { slot, stack, lends }, what);
        if !taken {
            if answer.0 != LoadedStop::MemoryDenied {
                self.fail(format!("no stack for a child: {answer:?}"));
            }
            self.count("no stack for a child");
        } else if self.took(answer, if lends { "vfork" } else { "fork" }, TABLES) {
            let name = (!lends).then(|| {
                self.refused(LoadedStep::Swap { slot }, "a child in no region's space");
                self.name(Some(slot))
            });
            let live = self.live.as_ref().expect("a program is live");
            let memory = if lends {
                live.memory.clone()
            } else {
                let copy = live.memory.borrow().clone();
                Rc::new(RefCell::new(Memory { name, ..copy }))
            };
            let sp = if stack == 0 { live.state.sp } else { stack };
            self.parked[slot] = Some(Process {
                memory,
                state: State { sp, ..live.state },
                thread: live.thread,
                waits: Waits::Linux,
                child: true,
                yielded: false,
                others: Vec::new(),
                exited: false,
            });
            if lends {
                let step = LoadedStep::Space { slot: Some(slot) };
                self.refused(step, "a name for the parent's space");
            }
        }
        self.look();
    }

    /// A `fork`, after which the child sometimes goes at once.
    fn fork_for_now(&mut self, slot: usize) {
        let lends = self.one_in(3);
        self.fork(slot, lends);
        if lends || self.parked[slot].is_none() {
            return;
        }
        if self.one_in(16) {
            self.count("nobody paid for a space");
            self.discard(slot);
        } else if self.one_in(4) {
            self.left_alone(slot);
        }
    }

    /// The child goes after its parent has read all that they share. The parent then has each page for
    /// itself, but its processor still knows them as pages to read.
    fn left_alone(&mut self, slot: usize) {
        self.all = Some(Access::Read);
        self.resume();
        self.discard(slot);
        let live = self.live.as_ref().expect("a program is live");
        if live.waits != Waits::Over {
            self.all = Some(Access::Write);
            self.resume();
            self.count("left alone");
        }
    }

    fn swap(&mut self, slot: usize) {
        let (stop, _) = self.step(LoadedStep::Swap { slot }, format!("swap {slot}"));
        if stop != LoadedStop::MemoryOk(0) {
            self.fail(format!("a swap answers {stop:?}"));
        }
        std::mem::swap(&mut self.live, &mut self.parked[slot]);
        self.count("swapped");
        self.end_unpaid();
        self.look();
    }

    /// `execve`: the old program waits until the new one is there.
    fn exec(&mut self, slot: usize) {
        let free = self.ram.free();
        self.swap(slot);
        self.refused(LoadedStep::Unload, "an end while a program waits");
        self.refused(LoadedStep::Replace { slot }, "a replacement without a plan");
        if self.start(Some(slot)) {
            self.count("execve");
        } else {
            self.swap(slot);
            self.gone = GONE;
            self.count("execve refused");
            let now = self.ram.free();
            if self.kept.is_none() && now < free {
                self.fail(format!(
                    "{free} pages were free before an execve, now {now}"
                ));
            }
        }
    }

    /// End a program for good, and with the last one the instance.
    fn end(&mut self) {
        let live = self.live.as_ref().expect("a program is live");
        if live.child {
            let free = self.ram.free();
            let (stop, _) = self.step(LoadedStep::Reap, "reap".to_owned());
            if stop != LoadedStop::Retired {
                self.fail(format!("a child answers {stop:?}"));
            }
            let old = self.live.take().expect("a program is live");
            self.count("reaped");
            self.ended(old, free);
        } else {
            // Each space goes with its last program, or all go when nobody is left.
            self.closing = self.one_in(2).then(Vec::new);
            for slot in 0..LOADED_SPARES {
                if self.parked[slot].is_some() {
                    self.discard(slot);
                }
            }
            let live = self.live.as_ref().expect("a program is live");
            if !live.others.is_empty() {
                self.refused(LoadedStep::Retire, "an end before the other threads");
                let (stop, _) = self.step(LoadedStep::EndThreads, "end threads".to_owned());
                if stop != LoadedStop::MemoryOk(0) {
                    self.fail(format!("the other threads answer {stop:?}"));
                }
                let live = self.live.as_mut().expect("a program is live");
                live.others.clear();
                self.count("other threads ended");
            }
            let live = self.live.as_ref().expect("a program is live");
            // The supervisor can kill one that has yielded and still runs, once.
            let kills = live.yielded && live.waits != Waits::Over && self.killed.is_none();
            let is_linux = live.memory.borrow().image.is_linux();
            let (step, what) = if kills {
                (LoadedStep::Kill, "killed")
            } else {
                (LoadedStep::Retire, "retired")
            };
            let free = self.ram.free();
            let (stop, _) = self.step(step, what.to_owned());
            if stop != LoadedStop::Retired {
                self.fail(format!("the first program answers {stop:?}"));
            }
            self.killed = kills.then_some(is_linux);
            if kills {
                self.called.clear();
            } else {
                self.count_calls();
            }
            let old = self.live.take().expect("a program is live");
            self.count(what);
            self.ended(old, free);
            for name in self.closing.clone().unwrap_or_default() {
                self.end_space(name);
            }
            self.closing = None;
            // All spaces have gone by their names, so only what was kept can be there.
            let nothing_kept = self.kept.is_none() && !self.may_have_gone;
            if nothing_kept && self.ram.free() != self.ram.all() {
                let missing = self.ram.all() - self.ram.free();
                self.fail(format!("{missing} pages are in no space"));
            }
            let image = self.files[0].image;
            self.refused(
                LoadedStep::Plan(&image),
                "a plan before the old one is unloaded",
            );
            self.unload();
        }
        self.look();
    }

    /// Frame prints what the programs called when the first one has ended with a call of its own.
    fn count_calls(&mut self) {
        let record = *self.programs.record();
        if !record.complete() || !record.linux {
            return;
        }
        let mut words = [0u64; 8];
        for nr in &self.called {
            words[*nr as usize / 64] |= 1 << (nr % 64);
        }
        let words = words.map(|word| format!("{word:016x}")).concat();
        let total = self.called.len();
        let right = format!(
            "FOS_GRAFT:calls arch=lab attempt=1 total={total} outside=0 words={words} ok\n"
        );
        let mut line = String::new();
        let calls = self.programs.calls();
        let written = calls.write_line(&mut line, &record, "lab", "1");
        if written.is_err() || line != right {
            self.fail(format!("{written:?}, {line} but it has to be {right}"));
        }
        self.count("calls counted");
    }

    fn discard(&mut self, slot: usize) {
        let free = self.ram.free();
        let (stop, _) = self.step(LoadedStep::Discard { slot }, format!("discard {slot}"));
        if stop != LoadedStop::MemoryOk(0) {
            self.fail(format!("a discard answers {stop:?}"));
        }
        let old = self.parked[slot].take().expect("a child waits there");
        self.count("discarded");
        self.ended(old, free);
        self.look();
    }

    fn clock(&mut self) {
        let (stop, _) = self.step(LoadedStep::CpuClock, "clock".to_owned());
        if !matches!(stop, LoadedStop::CpuClock { user, .. } if user == self.user_ns) {
            self.fail(format!("{stop:?}, but programs ran for {}", self.user_ns));
        }
    }

    fn set_pointers(&mut self) {
        let (address, gs) = (self.below(1 << 48) & !7, self.one_in(2));
        let live = self.live.as_mut().expect("a program is live");
        let set = if gs {
            I::set_gs_base(&mut live.thread, address)
        } else {
            I::set_thread_pointer(&mut live.thread, address)
        };
        // EL0 does that without the kernel, which ends the boot if it is asked.
        let Some(set) = set else {
            return;
        };
        let step = if gs {
            LoadedStep::SetGsBase(address)
        } else {
            LoadedStep::SetThreadPointer(address)
        };
        let (stop, _) = self.step(step, format!("set a base to {address:#x}"));
        let right = if set {
            LoadedStop::MemoryOk(0)
        } else {
            LoadedStop::MemoryDenied
        };
        if stop != right {
            self.fail(format!("a base answers {stop:?}"));
        }
        self.count("set a base");
    }

    /// So many programs, each the child of the one before, and only the first one stays. Each gives up the
    /// page that its parent could read and makes another one readable, so none has more than the first,
    /// and nothing may be refused.
    fn line(&mut self, count: u64) {
        while self.live.is_none() {
            self.start(None);
        }
        let live = self.live.as_ref().expect("a program is live");
        let memory = live.memory.borrow().clone();
        let base = I::WINDOW.at(memory.image.entry).base;
        let is_free = |page| memory.of_image(base + page * PAGE).is_none();
        let mut starts = 0..LOADED_WINDOW as u64 - 2 * count;
        let first = starts.find(|first| (*first..first + 2 * count).all(is_free));
        let first = first.expect("the window has room");
        for number in 0..count {
            let slot = usize::from(number != 0);
            while self
                .live
                .as_ref()
                .is_some_and(|live| live.waits != Waits::Linux)
            {
                self.all = Some(Access::Read);
                self.resume();
            }
            let page = first + 2 * number;
            if number != 0 {
                self.change(page - 2..page - 1, None);
            }
            self.change(page..page + 1, Some(PageAccess::Read));
            while self.parked[slot].is_none() {
                self.fork(slot, false);
            }
            self.swap(slot);
            if number != 0 {
                self.discard(slot);
            }
        }
        self.count("line of children");
    }

    /// Fork until a child waits in each slot. Then each program writes to all its pages. Only a `fork`
    /// can lack memory here, because a page that the first program does not get ends the run.
    fn crowd(&mut self) {
        let supply = std::mem::replace(&mut self.supply, Supply::Ample);
        while self.live.is_none() {
            self.start(None);
        }
        self.has_begun = true;
        for slot in 0..self.kind.slots() {
            while self.parked[slot].is_none() {
                let live = self.live.as_ref().expect("a program is live");
                match live.waits {
                    Waits::Linux => {
                        self.supply = match supply {
                            Supply::AtChild(children, call) if children == slot => {
                                let calls = self.programs.runner().calls.get();
                                Supply::Once(calls + call, 1)
                            }
                            Supply::AtChild(..) => Supply::Ample,
                            supply => supply,
                        };
                        self.fork(slot, false);
                        self.supply = Supply::Ample;
                    }
                    Waits::Over => self.fail("the first program ended before the crowd".to_owned()),
                    _ => self.resume(),
                }
            }
        }
        self.supply = supply;
        self.count("a child in each slot");
        for slot in 0..self.kind.slots() {
            self.swap(slot);
            let live = self.live.as_ref().expect("a program is live");
            if live.waits != Waits::Over {
                self.all = Some(Access::Write);
                self.resume();
            }
        }
    }

    /// One thing that the kernel does. False when the boot's one instance is over.
    fn turn(&mut self) -> bool {
        let slot = self.below(self.kind.slots() as u64) as usize;
        let Some(live) = self.live.as_ref() else {
            if self.parked.iter().all(Option::is_none) {
                if self.outcome.tally.contains_key("retired") {
                    return false;
                }
                self.start(None);
            } else if self.parked[slot].is_some() && !self.one_in(3) {
                self.swap(slot);
            } else {
                // Beside the parked ones.
                self.start(None);
            }
            return true;
        };
        let waits = live.waits;
        let has_others = !live.others.is_empty();
        let goes_on = live.exited && has_others;
        match waits {
            Waits::Over => {
                if goes_on && (!self.may_end() || !self.one_in(4)) {
                    self.switch_thread(true);
                } else {
                    self.end();
                }
                return true;
            }
            Waits::Linux | Waits::Tick if has_others && self.one_in(4) => {
                self.switch_thread(false);
                return true;
            }
            Waits::Linux => match self.below(24) {
                0..4 => return self.do_and(Self::remap),
                4..6 => return self.do_and(Self::copy),
                6..8 => {
                    if self.is_free(slot) {
                        self.fork_for_now(slot);
                    }
                    return true;
                }
                8 => {
                    if self.is_free(slot) {
                        self.exec(slot);
                    }
                    return true;
                }
                9 => {
                    // A range that begins in code goes on behind it, where the data lies.
                    let (access, more) = if self.one_in(2) {
                        (Access::Execute, self.below(8))
                    } else {
                        (Access::Write, 0)
                    };
                    if let Some(va) = self.place(access) {
                        let live = self.live.as_ref().expect("a program is live");
                        let base = I::WINDOW.at(live.memory.borrow().image.entry).base;
                        let page = (va - base) / PAGE;
                        let end = (page + 1 + more).min(LOADED_WINDOW as u64);
                        self.release(page..end);
                        self.look();
                    }
                    return true;
                }
                10 => return self.do_and(Self::set_pointers),
                11 | 12 => return self.do_and(Self::resume_elsewhere),
                13 | 14 => {
                    if self.is_free(slot) {
                        self.start_thread(slot);
                    }
                    return true;
                }
                _ => {}
            },
            Waits::Tick if self.one_in(3) => return self.do_and(Self::resume_elsewhere),
            _ => {}
        }
        match self.below(12) {
            0 | 1 => self.copy(),
            2 | 3 if self.parked[slot].is_some() || self.is_free(slot) => self.swap(slot),
            4 => {
                self.clock();
                self.refusals();
            }
            5 if self.may_end() && self.one_in(8) => self.end(),
            6 if self.parked[slot]
                .as_ref()
                .is_some_and(|parked| parked.child) =>
            {
                if self.one_in(3) {
                    self.discard(slot);
                }
            }
            _ => self.resume(),
        }
        true
    }

    fn do_and(&mut self, act: fn(&mut Self)) -> bool {
        act(self);
        true
    }

    /// Everybody ends. Then every page is free.
    fn finish(&mut self) {
        // A limit stays, and can be too low for any program.
        let mut tries = 32;
        if !matches!(self.supply, Supply::Limit(_)) {
            self.supply = Supply::Ample;
            tries = u32::MAX;
        }
        self.may_have_gone = true;
        while !self.outcome.tally.contains_key("retired") && tries > 0 {
            if self.live.is_some() {
                self.end();
            } else if let Some(slot) = self.parked.iter().position(Option::is_some) {
                self.swap(slot);
            } else if !self.start(None) {
                tries -= 1;
            }
        }
    }
}

fn play<I: Isa>(
    kind: Kind,
    seed: u64,
    steps: usize,
    supply: Supply,
    slip: Slip,
    said: &Rc<RefCell<VecDeque<String>>>,
) -> Outcome {
    let pages = match kind {
        Kind::Usual | Kind::Line | Kind::Interrupted => 1200,
        Kind::Crowd => 6400,
        Kind::Filled => 8000,
    };
    let ram = Arc::new(Ram::new(I::ARCH, slip, 1, pages, CODE));
    let spaces = (0..PLACES).map(|_| Space::empty()).collect();
    let board = Board::<I> {
        ram: ram.clone(),
        slip,
        mask: AtomicIrqMask::new(false),
        now: 0,
        draws: 0,
        calls: Cell::new(0),
        fails: None,
        turn: None,
        only_asks: false,
        places: BTreeMap::new(),
    };
    let limit = match supply {
        Supply::Limit(pages) => pages,
        _ => pages as u64,
    };
    let budget = &mut AllocBudget::unlimited();
    let hardware = Spaces::new(Port(ram.clone()), spaces);
    let programs = Processes::try_new(board, hardware, limit * PAGE, budget);
    let mut play = Play {
        kind,
        programs: programs.expect("the host has memory"),
        ram,
        rng: DetRng::new(seed + 1),
        supply,
        limit: limit as usize,
        had: limit as usize,
        room: limit as usize,
        away: Vec::new(),
        files: Vec::new(),
        live: None,
        parked: [const { None }; LOADED_SPARES],
        kept: None,
        may_have_gone: false,
        could_go: false,
        killed: None,
        gone: 0,
        all: None,
        late: false,
        has_begun: false,
        names: BTreeSet::new(),
        unpaid: None,
        closing: None,
        user_ns: 0,
        called: Vec::new(),
        outcome: Outcome::default(),
        said: said.clone(),
    };
    let first = match kind {
        Kind::Crowd => true,
        Kind::Interrupted => false,
        _ => !seed.is_multiple_of(4),
    };
    for linux in [first, true, true, seed.is_multiple_of(2)] {
        let file = play.file(linux);
        play.files.push(file);
    }
    let mut turns = 0..steps;
    match kind {
        Kind::Usual | Kind::Filled | Kind::Interrupted => {}
        Kind::Crowd => play.crowd(),
        Kind::Line => {
            play.line(steps as u64);
            turns = 0..0;
        }
    }
    for step in turns {
        play.late = 2 * step >= steps;
        if !play.turn() {
            break;
        }
    }
    play.finish();
    play.outcome
}

/// So many steps of a kernel with programs on this architecture. `Err` says what the judge saw, after
/// the last few steps.
pub fn run(
    seed: u64,
    steps: usize,
    arch: Arch,
    supply: Supply,
    slip: Slip,
) -> Result<Outcome, String> {
    go(Kind::Usual, seed, steps, arch, supply, slip)
}

/// The same with programs whose code fills a block of their window, so that nothing private is there.
pub fn filled(seed: u64, steps: usize, arch: Arch) -> Result<Outcome, String> {
    go(Kind::Filled, seed, steps, arch, Supply::Ample, Slip::None)
}

/// The same as `run`, but more interrupts than the loader ever waits come to the first program.
pub fn interrupted(seed: u64, steps: usize, arch: Arch) -> Result<Outcome, String> {
    go(
        Kind::Interrupted,
        seed,
        steps,
        arch,
        Supply::Ample,
        Slip::None,
    )
}

/// So many programs, each the child of the one before.
pub fn line(seed: u64, programs: usize, arch: Arch) -> Result<Outcome, String> {
    go(Kind::Line, seed, programs, arch, Supply::Ample, Slip::None)
}

/// The same as `run`, but it begins with a child in each slot that the loader has.
pub fn crowd(seed: u64, steps: usize, arch: Arch, supply: Supply) -> Result<Outcome, String> {
    go(Kind::Crowd, seed, steps, arch, supply, Slip::None)
}

fn go(
    kind: Kind,
    seed: u64,
    steps: usize,
    arch: Arch,
    supply: Supply,
    slip: Slip,
) -> Result<Outcome, String> {
    let said = Rc::new(RefCell::new(VecDeque::new()));
    let ran = catch_unwind(AssertUnwindSafe(|| match arch {
        Arch::X86 => play::<LoadedX86>(kind, seed, steps, supply, slip, &said),
        Arch::Arm => play::<LoadedArm>(kind, seed, steps, supply, slip, &said),
    }));
    ran.map_err(|panic| {
        let fault = match panic.downcast::<String>() {
            Ok(fault) => *fault,
            Err(panic) => match panic.downcast::<&'static str>() {
                Ok(fault) => (*fault).to_owned(),
                Err(_) => "a panic without words".to_owned(),
            },
        };
        let said: Vec<String> = said.borrow().iter().cloned().collect();
        format!("{fault}\n  after {}", said.join("\n  after "))
    })
}
