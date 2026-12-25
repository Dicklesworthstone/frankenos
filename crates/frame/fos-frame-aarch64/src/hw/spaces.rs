//! Address spaces of programs on aarch64 (`fos-gmu0o.3.3`, `docs/spec/page-tables-and-seam.md`, item
//! 6): the memory below [`Spaces`], and the way into a program on whatever processor its thread runs.
//! What an entry looks like is in [`crate::mmu`], and what a program keeps in [`crate::vectors`].

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fos_frame_api::mmu::Perm;
use fos_frame_api::space::{self, Machine, PageNumber, Space, Spaces, Stop, Visit, Words};
use fos_frame_mm::{BootFrames, FrameId, FreeOutcome, IrqMask, NoopYield, SMP_BOOT_FRAMES};

use super::threads::{self, Interrupts};
use super::{EARLY_TABLES, enter_el0, entry, fresh_keys};
use crate::discovery::MAX_CPUS;
use crate::mmu::{
    FIRST_SPACE, PAGE_SIZE_4K, SPACES_END, program_leaf, program_link, space_base, space_page,
};
use crate::vectors::Program;

/// How many address spaces there can be at a time. Each has an identifier of its own.
pub const PLACES: usize = (SPACES_END - FIRST_SPACE) as usize;
/// How many pages of the image programs may run.
const CODE: usize = 1;

static SPACES: [Space; PLACES] = [const { Space::empty() }; PLACES];
static VISITS: [Visit; MAX_CPUS] = [const { Visit::none() }; MAX_CPUS];
static CODE_RECORDS: [AtomicU64; CODE] = [const { AtomicU64::new(0) }; CODE];

/// The pages of the pool, their records and the code of the image. [`Spaces`] has the only one.
pub struct Memory {
    pool: &'static BootFrames,
    /// The address of the page with number 0.
    base: u64,
    records: &'static [AtomicU64],
}

/// Every address space of the boot.
pub type Programs = Spaces<Memory, &'static [Space]>;

/// Set up what programs need, once. It is for the boot processor, before threads run there.
#[allow(unsafe_code)]
pub fn prepare() -> Result<Programs, &'static str> {
    static DONE: AtomicBool = AtomicBool::new(false);
    let pool = &SMP_BOOT_FRAMES;
    let (at, pages) = pool.records().ok_or("page_records")?;
    if threads::cpu() != 0 || threads::on_thread() || DONE.swap(true, Ordering::Relaxed) {
        return Err("page_records_order");
    }
    // SAFETY: Only the boot processor changes these tables, and never inside this function, which
    // runs there and on no thread. So this shared reference is the only one while it lives.
    let tables = unsafe { &*EARLY_TABLES.get() };
    let root = EARLY_TABLES.get() as u64;
    let mapped = |start, len| tables.maps_boot_data(root, start, len);
    if !mapped(at, (pages * size_of::<u64>()) as u64) || !pool.numbered_mapped(mapped) {
        return Err("page_records_mapping");
    }
    // SAFETY: The kernel's root maps these bytes writable at their own address, as just checked, and
    // nothing takes them out of it later. The pool has set them aside for good and names them here
    // only, once. They are aligned, and any bytes are an `AtomicU64`.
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
    };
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
            &raw const fos_aarch64_space_program as u64
        }
    }

    fn page_at(&self, address: u64) -> Option<PageNumber> {
        let page = |number: usize| PageNumber(number as u32);
        if address == &raw const fos_aarch64_space_program as u64 {
            return Some(page(self.records.len()));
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
        // SAFETY: `Spaces` alone has this value, and it names a page that `take` has given it and
        // that it has not given back, or the page of code, to which it never writes. So the pool
        // lends the page to nobody else. The kernel's root maps all pages with a number, writable
        // at their own address (`prepare`), and the page of code to be read. Every access of the
        // kernel is atomic, and what programs and processors do there meanwhile is none of Rust's.
        unsafe { &*at }
    }

    /// Walks are observers of their own. The barrier ends when all of them see the store.
    #[allow(unsafe_code)]
    fn publish(&self) {
        // SAFETY: A barrier changes nothing.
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

    /// For the processor that this runs on, whatever `_cpu` is. Interrupts are masked.
    fn say_inside(&self, _cpu: usize, space: Option<usize>) {
        let own = &VISITS[threads::cpu()];
        match space {
            Some(space) => own.enter(space),
            None => own.leave(),
        }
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
        // SAFETY: The first barrier ends when the walks of all processors see the stores before it.
        // Fewer translations in a TLB change no meaning, only what is looked up again.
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

/// Drop what this processor has of one address in a space. It may have kept the translation that has
/// refused an access, and nobody tells it when the page gets more rights. It has the kernel's root,
/// so it learns no other one before it is inside again.
#[allow(unsafe_code)]
fn forget(place: usize, address: u64) {
    // SAFETY: Fewer translations in a TLB change no meaning, only what is looked up again.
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

#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_aarch64_space_program: u8;
}
