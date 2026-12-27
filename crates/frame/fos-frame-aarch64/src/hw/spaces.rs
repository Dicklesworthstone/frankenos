//! Address spaces of programs on aarch64 (`fos-gmu0o.3.3`, `docs/spec/page-tables-and-seam.md`, item
//! 6): the memory below [`Spaces`], and the way into a program on whatever processor its thread runs.
//! What an entry looks like is in [`crate::mmu`], and what a program keeps in [`crate::vectors`].

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fos_frame_api::Provenance;
use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{self, Machine, PageNumber, Sealed, Space, Spaces, Stop, Visit, Words};
use fos_frame_api::time::{MonotonicClock, TimeError, loaded_user_ns};
use fos_frame_api::trap::{self as loaded, LoadedCalls, LoadedIsa as _, LoadedRecord};
use fos_frame_mm::{BootFrames, FrameId, FreeOutcome, IrqMask, NoopYield, SMP_BOOT_FRAMES};

use super::threads::{self, Interrupts};
use super::{
    AP_GENERATION, AP_REPORTS, BootTimer, EARLY_TABLES, Probed, Secondaries, enter_el0, entry,
    finish_el0_tick, fos_arm_call_gateway, fresh_keys, probe_arm_ids, probe_page, set_tick,
    user_image, with_live_tables,
};
use crate::HandoffConfig;
use crate::discovery::MAX_CPUS;
use crate::mmu::{
    DESC_AP_RO_EL1, EarlyArmTables, FIRST_SPACE, PAGE_SIZE_4K, SPACES_END, program_leaf,
    program_link, space_base, space_page,
};
use crate::smp;
use crate::vectors::{self, EntryPlan, LoadedArm, Program, ThreadState, UserImage, UserTrap};

/// How many address spaces there can be at a time. Each has an identifier of its own.
pub const PLACES: usize = (SPACES_END - FIRST_SPACE) as usize;
/// How many pages of the image programs may run ([`code`]).
const CODE: usize = 2;

static SPACES: [Space; PLACES] = [const { Space::empty() }; PLACES];
static VISITS: [Visit; MAX_CPUS] = [const { Visit::none() }; MAX_CPUS];
static CODE_RECORDS: [AtomicU64; CODE] = [const { AtomicU64::new(0) }; CODE];

/// The pages of the pool, their records and the code of the image. [`Spaces`] has the only one.
pub struct Memory {
    pool: &'static BootFrames,
    /// The address of the page with number 0.
    base: u64,
    records: &'static [AtomicU64],
    /// The kernel's own entries for the same pages.
    leaves: &'static [AtomicU64],
    sealed: Sealed,
}

/// Every address space of the boot.
pub type Programs = Spaces<Memory, &'static [Space]>;

/// The addresses of these pages: the fixed program of an address space, and the call gateway of loaded
/// programs. Each is a page of its own in the image's text, which nobody can write to.
fn code() -> [u64; CODE] {
    [
        &raw const fos_aarch64_space_program as u64,
        &raw const fos_arm_call_gateway as u64,
    ]
}

/// Give each page that an address space can get an entry of its own in the kernel's tables, so that it
/// can be sealed. This is for the boot, before the tables are in use.
#[allow(unsafe_code)]
pub(super) fn split_blocks(
    tables: &mut EarlyArmTables,
    root: u64,
    pool: &BootFrames,
) -> Result<(), &'static str> {
    let (at, entries) = pool.leaves().ok_or("page_records")?;
    // SAFETY: SITE-ARM-105: The firmware still maps all RAM writable at its own address. The pool
    // has set these bytes aside for good and names them to this function only, which runs once.
    // They are aligned, and any bytes are an `AtomicU64`. Later the processors read them too, and
    // no walk writes there.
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
    // SAFETY: SITE-ARM-096: Only the boot processor changes these tables, and never inside this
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
    // SAFETY: SITE-ARM-097: The kernel's root maps these bytes writable at their own address, as
    // just checked, and nothing takes them out of it later. The pool has set them aside for good
    // and names them here only, once. They are aligned, and any bytes are an `AtomicU64`.
    let records = unsafe {
        let first = core::ptr::with_exposed_provenance::<AtomicU64>(at as usize);
        core::slice::from_raw_parts(first, pages)
    };
    for record in records {
        record.store(0, Ordering::Relaxed);
    }
    let base = pool.base();
    let memory = Memory {
        pool,
        base,
        records,
        leaves: leaves.ok_or("page_leaves")?,
        sealed: Sealed::new(),
    };
    memory.try_seal()?;
    Ok(Spaces::new(memory, &SPACES))
}

/// A program that begins at `pc` with these arguments, and with keys that nobody else has.
pub fn program(pc: u64, args: [u64; 3]) -> Program {
    Program::new(pc, args, fresh_keys())
}

/// With interrupts masked, so that the number stays that of the processor that this runs on.
fn here<R>(run: impl FnOnce(usize) -> R) -> R {
    let masked = Interrupts.save_and_mask();
    let done = run(threads::cpu());
    Interrupts.restore(masked);
    done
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
        // A walk that comes to this page as a table finds the zeros.
        self.publish();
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
        // SAFETY: SITE-ARM-098: `Spaces` alone has this value, and it names a page that `take` has
        // given it and that it has not given back, or a page of code, to which it never writes.
        // So the pool lends the page to nobody else. The kernel's root maps all pages with a number
        // at their own address, and the pages of code: `prepare` has checked both. It writes only
        // where that is allowed: `Spaces` writes to no page that it has sealed, until a flush has followed
        // `unseal`. Every access of the kernel is atomic, and what programs and processors do there
        // meanwhile is none of Rust's.
        unsafe { &*at }
    }

    /// Walks are observers of their own. The barrier ends when all of them see the store.
    #[allow(unsafe_code)]
    fn publish(&self) {
        // SAFETY: SITE-ARM-099: A barrier changes nothing.
        unsafe { asm!("dsb ishst", options(nostack, preserves_flags)) };
    }

    fn leaf(&self, address: u64, perm: Perm) -> u64 {
        program_leaf(address, perm)
    }

    fn table(&self, address: u64) -> u64 {
        program_link(address)
    }

    /// The entry part is what `TTBR1_EL1` translates, whatever this root is.
    fn furnish(&self, _top: PageNumber) {}

    /// A program's addresses end at `1 << 47`, as on x86_64. `TTBR0_EL1` translates as many again.
    fn own_entries(&self) -> usize {
        space::ENTRIES / 2
    }

    fn sealed(&self) -> &Sealed {
        &self.sealed
    }

    /// The data caches pass on what is in the page to where instructions are fetched from.
    #[allow(unsafe_code)]
    fn seal(&self, page: PageNumber) {
        self.leaves[page.0 as usize].fetch_or(DESC_AP_RO_EL1, Ordering::SeqCst);
        self.publish();
        let start = self.address(page);
        // SAFETY: SITE-ARM-104: Every processor has the register, and `mrs` only reads it. The
        // kernel's root maps the page at its own address, as in `words`. To write lines back
        // changes no contents.
        unsafe {
            let ctr: u64;
            asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
            let line = 4 << (ctr >> 16 & 0xf);
            for at in (start..start + PAGE_SIZE_4K).step_by(line) {
                asm!("dc cvau, {}", in(reg) at, options(nostack, preserves_flags));
            }
        }
    }

    fn unseal(&self, page: PageNumber) {
        self.leaves[page.0 as usize].fetch_and(!DESC_AP_RO_EL1, Ordering::SeqCst);
        self.publish();
    }

    /// Every processor hears of it and drops all the translations and all the instructions that it
    /// has. A cache may keep those of one page under each address at which a program had it, and only
    /// this is sure to find them all. The first barrier also ends when the lines of `seal` have been
    /// written back, and the second one when all processors have done their part.
    #[allow(unsafe_code)]
    fn drop_kernel_translations(&self, _cpu: usize, _pause: &mut dyn FnMut()) {
        // SAFETY: SITE-ARM-106: Fewer translations in a TLB and fewer instructions in a cache
        // change no meaning, only what is looked up and fetched again.
        unsafe {
            asm!(
                "dsb ish",
                "tlbi vmalle1is",
                "ic ialluis",
                "dsb ish",
                "isb",
                options(nostack, preserves_flags),
            );
        }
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

    /// Every processor hears of it and drops what it has under the space's identifier, also one that
    /// is inside or has only looked ahead. The second barrier ends when all have done that, and when
    /// what they did with an old translation is over. So nobody is called and nobody waited for.
    #[allow(unsafe_code)]
    fn drop_translations(&self, _cpu: usize, space: usize, _pause: &mut dyn FnMut()) {
        // SAFETY: SITE-ARM-100: The first barrier ends when the walks of all processors see the
        // stores before it. Fewer translations in a TLB change no meaning, only what is looked up
        // again.
        unsafe {
            asm!(
                "dsb ish",
                "tlbi aside1is, {}",
                "dsb ish",
                "isb",
                in(reg) space_base(0, space),
                options(nostack, preserves_flags),
            );
        }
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
    // The interrupt that has ended a turn is still with the controller. It comes now.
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
    if !threads::on_thread() {
        return None;
    }
    let plan = program.plan()?;
    let trap = spaces.stay(cpu, place, is_open, |root| {
        // The entry part loads this root right before the program runs, and the kernel's root
        // first of all when it stops.
        let own = entry::program_root(cpu);
        let other = own.swap(space_base(root, place), Ordering::Relaxed);
        let (regs, thread) = program.registers();
        let trap = enter_el0(plan, *regs, thread);
        own.store(other, Ordering::Relaxed);
        trap
    })?;
    let stop = program.stopped(&trap);
    if let Stop::Fault { address, .. } = stop {
        forget(place, address);
    }
    Some(stop)
}

/// What a loaded program left when it came back ([`LoadedCpu::enter`]).
pub struct Came {
    pub trap: UserTrap,
    pub root: u64,
    /// So long it ran, if it had a time.
    pub ns: u64,
}

/// What a loaded program loads when it goes on, and where it leaves what is not in its trap.
pub type LoadedEntry<'a> = (EntryPlan, &'a [u64; 31], &'a mut ThreadState);

/// What the boot processor runs loaded programs with (`docs/spec/vm.md`, 16). They are on no thread yet,
/// so it has the timer for the turn of a Linux program itself.
pub struct LoadedCpu {
    clock: Option<MonotonicClock>,
    /// Counts of the timer in a second, and in one [`loaded::TICK_NS`].
    timer_hz: u64,
    tick: u64,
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
    /// `frequency` is that of the generic counter, which is the clock.
    pub(super) fn new(cfg: &HandoffConfig<'_>, frequency: u64) -> Self {
        Self {
            clock: BootTimer::clock(frequency, Provenance::Native).ok(),
            timer_hz: frequency,
            tick: vectors::tick_count(frequency),
            listed: cfg.smp.map_or(1, |plan| plan.listed() as u16),
            bootstrap: Some(user_image(cfg.boot.is_some())),
            record: LoadedRecord::default(),
            calls: LoadedCalls::default(),
        }
    }

    /// Nanoseconds since the machine started.
    pub fn now(&mut self) -> Result<u64, &'static str> {
        let clock = self.clock.as_mut().ok_or("reason=no_clock")?;
        let count = smp::Machine::count(&mut Secondaries { entry: 0 });
        let time = clock.sample(0, count);
        Ok(time.map_err(TimeError::loaded_clock_reason)?.ns)
    }

    /// What a new program has besides its general registers. No program had its pointer keys before.
    pub fn thread(&mut self) -> ThreadState {
        ThreadState::fresh(fresh_keys())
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
        let ids = probe_arm_ids();
        loaded::Machine {
            listed: self.listed.max(online),
            online,
            processor: loaded::Processor::Arm(loaded::ArmProcessor {
                midr: ids.midr_el1,
                isar0: ids.id_aa64isar0_el1,
                pfr0: ids.id_aa64pfr0_el1,
                timer_hz: self.timer_hz,
            }),
            ..loaded::Machine::default()
        }
    }

    /// Let a loaded program run in the space at `place` until it stops, or until the timer ends its turn
    /// after `time` ns (`fos-3k4gv`). A native program has no time and ends its turn with a call. An
    /// interrupt in flight can end a later turn early, or bring back a native program, which then goes on.
    /// `None` if the space is not open.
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
        if cpu != 0 || threads::on_thread() {
            return Some(Err("reason=user_cpu"));
        }
        let ran = spaces.stay(cpu, place, is_open, |root| {
            // As for the programs of threads above.
            let own = entry::program_root(cpu);
            let other = own.swap(space_base(root, place), Ordering::Relaxed);
            let ran = match time {
                None => Ok((finish_el0_tick(enter_el0(plan, *regs, thread)), 0)),
                Some(time) => self.now().and_then(|before| {
                    set_tick(Some(vectors::turn_count(self.tick, time)));
                    let trap = finish_el0_tick(enter_el0(plan, *regs, thread));
                    set_tick(None);
                    let ns = loaded_user_ns(0, before, self.now()?)?;
                    Ok((trap, ns))
                }),
            };
            own.store(other, Ordering::Relaxed);
            ran.map(|(trap, ns)| Came { trap, root, ns })
        })?;
        if let Ok(came) = &ran
            && let Some((address, _)) = LoadedArm::fault(&came.trap)
        {
            forget(place, address);
        }
        Some(ran)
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

/// Drop what this processor has of one address in a space. It may have kept the translation that has
/// refused an access, and nobody tells it when the page gets more rights. It has the kernel's root,
/// so it learns no other one before it is inside again.
#[allow(unsafe_code)]
fn forget(place: usize, address: u64) {
    // SAFETY: SITE-ARM-101: Fewer translations in a TLB change no meaning, only what is looked up
    // again.
    unsafe {
        asm!(
            "tlbi vae1, {}",
            "dsb nsh",
            "isb",
            in(reg) space_page(place, address),
            options(nostack, preserves_flags),
        );
    }
}

// SAFETY: Nothing in the kernel calls this. A program of an address space runs it at EL0. It is a page
// of its own, padded with zeros, which are UDF, without anything of the kernel. Each of the three parts
// begins at its offset in `fos_frame_api::space` and ends with a call that has its result in X0.
#[allow(unsafe_code)]
mod program {
    use super::{global_asm, space};

    // SAFETY: SITE-ARM-102: See the comment on this module.
    global_asm!(
        ".text",
        ".balign 4096, 0",
        ".global fos_aarch64_space_program",
        "fos_aarch64_space_program:",
        ".org fos_aarch64_space_program + {store}, 0",
        "str x1, [x0]",
        "mov x0, x1",
        "svc #0",
        ".org fos_aarch64_space_program + {load}, 0",
        "ldr x0, [x0]",
        "svc #0",
        // As often as X2 says: read, compare with X1, add one to that and write it. At the
        // first difference it is over.
        ".org fos_aarch64_space_program + {count}, 0",
        "2:",
        "ldr x3, [x0]",
        "cmp x3, x1",
        "b.ne 3f",
        "add x1, x1, #1",
        "str x1, [x0]",
        "subs x2, x2, #1",
        "b.ne 2b",
        "mov x3, x1",
        "3:",
        "mov x0, x3",
        "svc #0",
        ".org fos_aarch64_space_program + 4096, 0",
        store = const space::STORE,
        load = const space::LOAD,
        count = const space::COUNT,
    );
}

// SAFETY: SITE-ARM-103: The module above defines the label, and only its address is used.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_aarch64_space_program: u8;
}
