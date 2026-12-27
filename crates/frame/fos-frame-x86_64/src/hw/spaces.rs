//! Address spaces of programs on x86_64 (`fos-gmu0o.3.3`, `docs/spec/page-tables-and-seam.md`, item
//! 6): the memory below [`Spaces`], and the way into a program on whatever processor its thread runs.
//! What an entry looks like is in [`crate::paging`], and what a program keeps in [`crate::user`].

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{
    self, Drops, Machine, PageNumber, Sealed, Space, Spaces, Stop, Visit, Words,
};
use fos_frame_api::time::loaded_user_ns;
use fos_frame_api::trap::{self as loaded, LoadedCalls, LoadedRecord};
use fos_frame_mm::{BootFrames, FrameId, FreeOutcome, IrqMask, NoopYield, SMP_BOOT_FRAMES};

use super::threads::{self, Interrupts};
use super::{
    AP_GENERATION, AP_REPORTS, CALIBRATED_TICK, EARLY_TABLES, Probed, RunClock, USER_CPUS, UserCpu,
    enter_ring3, enter_until_tick, entry, fos_x86_call_gateway, probe_page, probe_processor,
    user_cpu, user_image, with_live_tables,
};
use crate::HandoffConfig;
use crate::paging::{EarlyPageTables, PAGE_SIZE_4K, PTE_WRITABLE, program_leaf, program_link};
use crate::smp;
use crate::user::{self, EntryPlan, Program, ThreadState, UserImage, UserTrap};

/// How many address spaces there can be at a time.
pub const PLACES: usize = 253;
/// How many pages of the image programs may run ([`code`]).
const CODE: usize = 2;

static SPACES: [Space; PLACES] = [const { Space::empty() }; PLACES];
static VISITS: [Visit; USER_CPUS.len()] = [const { Visit::none() }; USER_CPUS.len()];
static CODE_RECORDS: [AtomicU64; CODE] = [const { AtomicU64::new(0) }; CODE];
static DROPS: Drops<[AtomicU64; USER_CPUS.len()]> =
    Drops::new([const { AtomicU64::new(0) }; USER_CPUS.len()]);

/// The pages of the pool, their records and the code of the image. [`Spaces`] has the only one.
pub struct Memory {
    pool: &'static BootFrames,
    /// The address of the page with number 0.
    base: u64,
    records: &'static [AtomicU64],
    /// The kernel's own entries for the same pages.
    leaves: &'static [AtomicU64],
    sealed: Sealed,
    /// The kernel's own entry that every top table gets.
    entry_part: u64,
}

/// Every address space of the boot.
pub type Programs = Spaces<Memory, &'static [Space]>;

/// The addresses of these pages: the fixed program of an address space, and the call gateway of loaded
/// programs. Each is a page of its own in the image's text, which nobody can write to.
fn code() -> [u64; CODE] {
    [
        &raw const fos_x86_space_program as u64,
        &raw const fos_x86_call_gateway as u64,
    ]
}

/// Give each page that an address space can get an entry of its own in the kernel's tables, so that it
/// can be sealed. This is for the boot, before the tables are in use.
#[allow(unsafe_code)]
pub(super) fn split_blocks(
    tables: &mut EarlyPageTables,
    root: u64,
    pool: &BootFrames,
) -> Result<(), &'static str> {
    let (at, entries) = pool.leaves().ok_or("page_records")?;
    // SAFETY: SITE-X86-109: The firmware still maps all RAM writable at its own address. The pool
    // has set these bytes aside for good and names them to this function only, which runs once.
    // They are aligned, and any bytes are an `AtomicU64`. Later the processors read them too, and
    // set the accessed and dirty bits there themselves.
    let leaves = unsafe {
        let first = core::ptr::with_exposed_provenance::<AtomicU64>(at as usize);
        core::slice::from_raw_parts(first, entries)
    };
    let split = tables.split_blocks(root, pool.base(), leaves, &pool.numbered_blocks());
    split.map_err(|_| "page_leaves")?;
    let mapped = tables.maps_boot_data(root, at, (entries * size_of::<u64>()) as u64);
    mapped.then_some(()).ok_or("page_leaves_mapping")
}

/// Set up what programs need, once. It is for the boot processor, before threads run there.
#[allow(unsafe_code)]
pub fn prepare() -> Result<Programs, &'static str> {
    static DONE: AtomicBool = AtomicBool::new(false);
    let pool = &SMP_BOOT_FRAMES;
    let (at, pages) = pool.records().ok_or("page_records")?;
    if threads::cpu() != 0 || threads::on_thread() || DONE.swap(true, Ordering::Relaxed) {
        return Err("page_records_order");
    }
    // SAFETY: SITE-X86-104: Only the boot processor changes these tables, and never inside this
    // function, which runs there and on no thread. So this shared reference is the only one while
    // it lives.
    let tables = unsafe { &*EARLY_TABLES.get() };
    let root = EARLY_TABLES.get() as u64;
    let mapped = |start, len| tables.maps_boot_data(root, start, len);
    if !mapped(at, (pages * size_of::<u64>()) as u64) || !pool.numbered_mapped(mapped) {
        return Err("page_records_mapping");
    }
    if !code().iter().all(|&page| tables.maps_text(root, page)) {
        return Err("page_records_code");
    }
    let leaves = tables.leaves_of(root, &pool.numbered_blocks());
    // SAFETY: SITE-X86-105: The kernel's root maps these bytes writable at their own address,
    // as just checked, and nothing takes them out of it later. The pool has set them aside for good
    // and names them here only, once. They are aligned, and any bytes are an `AtomicU64`.
    let records = unsafe {
        let first = core::ptr::with_exposed_provenance::<AtomicU64>(at as usize);
        core::slice::from_raw_parts(first, pages)
    };
    for record in records {
        record.store(0, Ordering::Relaxed);
    }
    let memory = Memory {
        pool,
        base: pool.base(),
        records,
        leaves: leaves.ok_or("page_leaves")?,
        sealed: Sealed::new(),
        entry_part: tables.entry_part(),
    };
    memory.try_seal()?;
    Ok(Spaces::new(memory, &SPACES))
}

/// A program that begins at `pc` with these arguments.
pub fn program(pc: u64, args: [u64; 3]) -> Program {
    Program::new(pc, args)
}

/// With interrupts masked, so that the number stays that of the processor that this runs on.
fn here<R>(run: impl FnOnce(usize) -> R) -> R {
    let masked = Interrupts.save_and_mask();
    let done = run(threads::cpu());
    Interrupts.restore(masked);
    done
}

/// What each processor does for a flush of the kernel's own translations: when it is called, when it
/// begins to take part, and while it waits for others.
#[allow(unsafe_code)]
pub(super) fn forget_kernel() {
    // SAFETY: SITE-X86-110: It loads the root that is loaded already. Without PCIDs and global
    // entries that drops every translation, and only what is looked up again changes. Interrupts
    // are masked, so nothing loads another root between the two.
    let reload = || unsafe {
        asm!("mov {root}, cr3", "mov cr3, {root}", root = out(reg) _, options(nostack, preserves_flags));
    };
    here(|cpu| DROPS.answer(cpu, reload));
}

impl Memory {
    /// Seal a page and take that back, as it is done with the page of a program's code. The kernel's own
    /// store has to fault in between, and to arrive afterwards. Every processor that takes part in the
    /// flushes has to answer.
    fn try_seal(&self) -> Result<(), &'static str> {
        let page = self.take().ok_or("page_seal_memory")?;
        let word = &self.words(page)[0];
        let flush = || here(|cpu| self.drop_kernel_translations(cpu, &mut || {}));
        self.seal(page);
        flush();
        let is_refused = probe_page::<true>(Probed::Page(word));
        self.unseal(page);
        flush();
        let is_written =
            !probe_page::<true>(Probed::Page(word)) && word.load(Ordering::Relaxed) != 0;
        self.give(page);
        (is_refused && is_written).then_some(()).ok_or("page_seal")
    }

    fn id(&self, page: PageNumber) -> FrameId {
        FrameId {
            index: page.0 as usize,
            address: self.address(page),
        }
    }
}

impl Machine for Memory {
    fn pages(&self) -> u32 {
        self.records.len() as u32
    }

    fn record(&self, page: PageNumber) -> &AtomicU64 {
        let page = page.0 as usize;
        let code = || &CODE_RECORDS[page - self.records.len()];
        self.records.get(page).unwrap_or_else(code)
    }

    fn take(&self) -> Option<PageNumber> {
        let id = here(|cpu| self.pool.alloc_numbered(cpu, &Interrupts, &NoopYield));
        let page = PageNumber(id.ok()?.index as u32);
        for word in self.words(page) {
            word.store(0, Ordering::Relaxed);
        }
        Some(page)
    }

    fn give(&self, page: PageNumber) {
        let id = self.id(page);
        if here(|cpu| self.pool.free_id(id, cpu, &Interrupts, &NoopYield)) != Ok(FreeOutcome::Freed)
        {
            threads::stop(format_args!("reason=page_not_taken page={}", page.0));
        }
    }

    fn address(&self, page: PageNumber) -> u64 {
        let number = page.0 as usize;
        if number < self.records.len() {
            self.base + number as u64 * PAGE_SIZE_4K
        } else {
            // No index: the core gets here through pointers, so a panic would count for the stack of every
            // thread. No program gets a page with a number that does not exist, because `Spaces::install`
            // asks for its record first, which stops there. The kernel can write to neither page.
            debug_assert!(number - self.records.len() < CODE, "page {number}");
            let [program, gateway] = code();
            if number == self.records.len() {
                program
            } else {
                gateway
            }
        }
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        let page = |number: usize| PageNumber(number as u32);
        if let Some(which) = code().iter().position(|&at| at == address) {
            return Some(page(self.records.len() + which));
        }
        let number = (address.checked_sub(self.base)? / PAGE_SIZE_4K) as usize;
        (number < self.records.len()).then(|| page(number))
    }

    fn code(&self) -> u32 {
        CODE as u32
    }

    #[allow(unsafe_code)]
    fn words(&self, page: PageNumber) -> &Words {
        let at = core::ptr::with_exposed_provenance::<Words>(self.address(page) as usize);
        // SAFETY: SITE-X86-106: `Spaces` alone has this value, and it names a page that `take` has
        // given it and that it has not given back, or a page of code, to which it never writes.
        // So the pool lends the page to nobody else. The kernel's root maps all pages with a number
        // at their own address, and the pages of code: `prepare` has checked both. It writes only
        // where that is allowed: `Spaces` writes to no page that it has sealed, until a flush has followed
        // `unseal`. Every access of the kernel is atomic, and what programs and processors do there
        // meanwhile is none of Rust's.
        unsafe { &*at }
    }

    /// An entry is only written with a locked instruction. No later walk of any processor passes it.
    fn publish(&self) {}

    fn leaf(&self, address: u64, perm: Perm) -> u64 {
        program_leaf(address, perm)
    }

    fn table(&self, address: u64) -> u64 {
        program_link(address)
    }

    fn furnish(&self, top: PageNumber) {
        self.words(top)[crate::entry::SLOT].store(self.entry_part, Ordering::Relaxed);
    }

    /// The lower half of the addresses.
    fn own_entries(&self) -> usize {
        space::ENTRIES / 2
    }

    fn sealed(&self) -> &Sealed {
        &self.sealed
    }

    /// A processor sets the accessed and dirty bits itself, so only the one bit changes here.
    /// Instruction fetches see every store. One can have looked ahead only where it had a translation,
    /// and none has one of a page that no space has as code.
    fn seal(&self, page: PageNumber) {
        self.leaves[page.0 as usize].fetch_and(!PTE_WRITABLE, Ordering::SeqCst);
    }

    fn unseal(&self, page: PageNumber) {
        self.leaves[page.0 as usize].fetch_or(PTE_WRITABLE, Ordering::SeqCst);
    }

    /// A processor that has not offered itself for threads yet is not asked. It touches no page of an
    /// address space before it does, and then it forgets what it has.
    fn drop_kernel_translations(&self, _cpu: usize, pause: &mut dyn FnMut()) {
        let call = |cpu| here(|_| threads::interrupt(cpu));
        DROPS.run(threads::takes_part, call, forget_kernel, &mut || {
            pause();
            core::hint::spin_loop();
        });
    }

    /// For the processor that this runs on, whatever `_cpu` is. Interrupts are masked.
    fn say_inside(&self, _cpu: usize, space: Option<usize>) {
        let own = &VISITS[threads::cpu()];
        match space {
            Some(space) => own.enter(space),
            None => own.leave(),
        }
    }

    fn is_visited(&self, space: usize) -> bool {
        Visit::any(&VISITS, space)
    }

    fn await_exits(&self, space: usize, pause: &mut dyn FnMut()) {
        Visit::end_all(&VISITS, space, |_| {}, &mut || {
            pause();
            core::hint::spin_loop();
        });
    }

    /// Every way out of a program loads the kernel's root, and there are no PCIDs and no global
    /// entries, so a processor that has left keeps nothing. No two processors can wait here for
    /// each other: whoever runs this is inside no space, and a program takes the call at one of its
    /// next instructions.
    fn drop_translations(&self, _cpu: usize, space: usize, pause: &mut dyn FnMut()) {
        Visit::end_all(&VISITS, space, threads::interrupt, &mut || {
            pause();
            core::hint::spin_loop();
        });
    }
}

/// Let a program run in the space at `place` until it stops. Only a thread can do that, because
/// others have to be able to end the program's turn, and the scheduler has the timer. `is_open` is
/// asked when others can see this processor in the space (`Spaces::stay`). `None` if this is no thread,
/// if the space is not open or if the program has no next instruction.
pub fn enter(
    spaces: &Programs,
    place: usize,
    program: &mut Program,
    is_open: &dyn Fn() -> bool,
) -> Option<Stop> {
    let masked = Interrupts.save_and_mask();
    let stop = enter_masked(spaces, place, program, is_open);
    Interrupts.restore(masked);
    stop
}

fn enter_masked(
    spaces: &Programs,
    place: usize,
    program: &mut Program,
    is_open: &dyn Fn() -> bool,
) -> Option<Stop> {
    let cpu = threads::cpu();
    let block = user_cpu()?;
    if !threads::on_thread() || block.kernel_rsp.load(Ordering::Acquire) != 0 {
        return None;
    }
    let plan = program.plan()?;
    let trap = spaces.stay(cpu, place, is_open, |root| {
        // The entry part loads this root right before the program runs, and the kernel's root
        // first of all when it stops.
        let own = entry::program_root(cpu);
        let other = own.swap(root, Ordering::Relaxed);
        block.ticking.store(true, Ordering::Release);
        let (regs, thread) = program.registers();
        let trap = enter_ring3(block, plan, regs, thread);
        block.ticking.store(false, Ordering::Release);
        own.store(other, Ordering::Relaxed);
        trap
    })?;
    threads::hand_on(&trap);
    Some(program.stopped(&trap))
}

/// What a loaded program left when it came back ([`LoadedCpu::enter`]).
pub struct Came {
    pub trap: UserTrap,
    pub root: u64,
    /// So long it ran, if it had a time.
    pub ns: u64,
}

/// What a loaded program loads when it goes on, and where it leaves what is not in its trap.
pub type LoadedEntry<'a> = (EntryPlan, &'a [u64; 16], &'a mut ThreadState);

/// What the boot processor runs loaded programs with (`docs/spec/vm.md`, 16). They are on no thread yet,
/// so it has the timer for the turn of a Linux program itself.
pub struct LoadedCpu {
    clock: Option<RunClock>,
    /// The timer's count in one [`loaded::TICK_NS`].
    tick: u32,
    /// How many processors the firmware lists.
    listed: u16,
    /// The program that came with the image, until the first loaded one starts.
    bootstrap: Option<UserImage>,
    /// What became of the first program. Whoever runs them leaves it here for Frame's lines.
    pub record: LoadedRecord,
    /// The Linux calls of all programs.
    pub calls: LoadedCalls,
}

impl LoadedCpu {
    pub(super) fn new(cfg: &HandoffConfig<'_>) -> Self {
        let tick = CALIBRATED_TICK.load(Ordering::Acquire);
        Self {
            clock: RunClock::start(cfg),
            tick: if tick == 0 {
                user::tick_count(0, 0)
            } else {
                tick
            },
            listed: cfg.smp.map_or(1, |plan| plan.listed() as u16),
            bootstrap: Some(user_image(cfg.boot.is_some())),
            record: LoadedRecord::default(),
            calls: LoadedCalls::default(),
        }
    }

    /// Nanoseconds since the machine started.
    pub fn now(&mut self) -> Result<u64, &'static str> {
        self.clock.as_mut().ok_or("reason=no_clock")?.now()
    }

    /// What a new program has besides its integer registers.
    pub fn thread(&mut self) -> ThreadState {
        ThreadState::FRESH
    }

    /// What programs may know of the processors (`fos-9xdjs.2`). How much memory there is, others say.
    #[inline(never)]
    pub fn processors(&self) -> loaded::Machine {
        let generation = AP_GENERATION.load(Ordering::Relaxed);
        let joined = AP_REPORTS.iter().filter(|report| {
            let word = report.load(Ordering::Acquire);
            smp::slot::id(word, generation).is_some()
        });
        let online = 1 + joined.count() as u16;
        loaded::Machine {
            listed: self.listed.max(online),
            online,
            processor: loaded::Processor::X86(probe_processor()),
            ..loaded::Machine::default()
        }
    }

    /// Let a loaded program run in the space at `place` until it stops, or until the timer ends its turn
    /// after `time` ns (`fos-3k4gv`). A native program has no time and ends its turn with a call. An
    /// interrupt in flight can end a later turn early. `None` if the space is not open.
    pub fn enter(
        &mut self,
        spaces: &Programs,
        place: usize,
        entry: LoadedEntry<'_>,
        time: Option<u64>,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Result<Came, &'static str>> {
        if let Err(reason) = self.retire_bootstrap() {
            return Some(Err(reason));
        }
        let masked = Interrupts.save_and_mask();
        let came = self.enter_masked(spaces, place, entry, time, is_open);
        Interrupts.restore(masked);
        came
    }

    fn enter_masked(
        &mut self,
        spaces: &Programs,
        place: usize,
        (plan, regs, thread): LoadedEntry<'_>,
        time: Option<u64>,
        is_open: &dyn Fn() -> bool,
    ) -> Option<Result<Came, &'static str>> {
        let cpu = threads::cpu();
        let boots = cpu == 0 && !threads::on_thread();
        let free = |block: &&UserCpu| boots && block.kernel_rsp.load(Ordering::Acquire) == 0;
        let Some(block) = user_cpu().filter(free) else {
            return Some(Err("reason=user_cpu"));
        };
        spaces.stay(cpu, place, is_open, |root| {
            // As for the programs of threads above.
            let own = entry::program_root(cpu);
            let other = own.swap(root, Ordering::Relaxed);
            let ran = match time {
                None => Ok((enter_ring3(block, plan, regs, thread), 0)),
                Some(time) => self.now().and_then(|before| {
                    let count = user::turn_count(self.tick, time);
                    let trap = enter_until_tick(block, count, plan, regs, thread);
                    let ns = loaded_user_ns(0, before, self.now()?)?;
                    Ok((trap, ns))
                }),
            };
            own.store(other, Ordering::Relaxed);
            ran.map(|(trap, ns)| Came { trap, root, ns })
        })
    }

    /// Take the program that came with the image out of the kernel's tables, once.
    fn retire_bootstrap(&mut self) -> Result<(), &'static str> {
        let Some(image) = self.bootstrap.take() else {
            return Ok(());
        };
        with_live_tables(|tables, root| {
            if tables.maps_user_image(root, image) {
                tables.retire_user_image(root, image)
            } else {
                Ok(())
            }
        })
    }
}

// SAFETY: Nothing in the kernel calls this. A program of an address space runs it in ring 3. It is a
// page of its own, padded with INT3, without anything of the kernel. Each of the three parts begins at
// its offset in `fos_frame_api::space` and ends with a call that has its result in RAX.
#[allow(unsafe_code)]
mod program {
    use super::{global_asm, space};

    // SAFETY: SITE-X86-107: See the comment on this module.
    global_asm!(
        ".text",
        ".balign 4096, 0xcc",
        ".global fos_x86_space_program",
        "fos_x86_space_program:",
        ".org fos_x86_space_program + {store}, 0xcc",
        "mov [rdi], rsi",
        "mov rax, rsi",
        "syscall",
        ".org fos_x86_space_program + {load}, 0xcc",
        "mov rax, [rdi]",
        "syscall",
        // As often as RDX says: read, compare with RSI, add one to that and write it. At the
        // first difference it is over.
        ".org fos_x86_space_program + {count}, 0xcc",
        "2:",
        "mov rax, [rdi]",
        "cmp rax, rsi",
        "jne 3f",
        "inc rsi",
        "mov [rdi], rsi",
        "dec rdx",
        "jnz 2b",
        "mov rax, rsi",
        "3:",
        "syscall",
        ".org fos_x86_space_program + 4096, 0xcc",
        store = const space::STORE,
        load = const space::LOAD,
        count = const space::COUNT,
    );
}

// SAFETY: SITE-X86-108: The module above defines the label, and only its address is used.
#[allow(unsafe_code)]
unsafe extern "sysv64" {
    static fos_x86_space_program: u8;
}
