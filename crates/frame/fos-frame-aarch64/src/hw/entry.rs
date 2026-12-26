//! The way into a program and out of it (`fos-gmu0o.3.3`; `docs/spec/trap-and-user.md`,
//! "The kernel's root and the program's root"). The code below is the entry part's. It is
//! one page, and it runs at its addresses in [`entry::BASE`]. `tests/two_roots.rs` reads
//! it from this file and runs it one instruction at a time, so each instruction has a
//! line of its own here.

use super::{BootCell, fos_aarch64_unhandled_handler};
use crate::HandoffConfig;
use crate::entry::{self, Behind, EntryFrames, EntryShared, EntryTables};
use crate::mmu::{ADDR_MASK_4K, EarlyArmTables, KERNEL_SPACE, translation_base};
use core::arch::{asm, global_asm};
use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, Ordering};

/// The page behind the code, as the entry part has it.
const SHARED: usize = 4096;

// SAFETY: Only the processor enters this page, by an exception, and `fos_el0_enter`,
// which names `fos_aarch64_entry_leave` by its address in the entry part. Interrupts and
// SErrors are masked in all of it. It uses the code page, the words behind it, both by
// their distance, and the page that the stack pointer names, and nothing else until it
// has the kernel's root and an ISB is behind that.
//
// A program runs with SP_EL1 at the end of its processor's stack in the entry part. All
// other stacks of the kernel are in the lower half, so the sign of the stack pointer says
// where an exception at EL1 came from. One of the kernel's own stays on the stack that it
// has, and the kernel's code goes on behind the frame that is begun here. The one kind
// that comes with a stack in the entry part is an ERET that the processor refused. It
// moves to the kernel's stack, as an exception from a program does, and every register is
// as it was. The kernel's stack pointer is found by the page, whatever is on the stack.
#[allow(unsafe_code)]
mod part {
    use super::*;

    // SAFETY: SITE-ARM-092: See the comment on this module.
    global_asm!(
        ".text",
        ".balign 4096, 0",
        ".global fos_aarch64_entry_text",
        "fos_aarch64_entry_text:",
        // From EL1: first on SP_EL0, as a kernel thread runs, then on SP_EL1. A thread's
        // faults come to SP_EL1. Its interrupts go on its own stack, because it may move
        // from in there.
        ".irp selected,0,1",
        ".balign 128, 0",
        "sub sp, sp, #704",
        "stp x0, x1, [sp]",
        ".if \\selected",
        "mov x0, sp",
        "tbnz x0, #63, fos_aarch64_entry_refused",
        ".endif",
        "ldr x0, .Lentry_behind + {sync}",
        "br x0",
        ".balign 128, 0",
        ".if 1 - \\selected",
        "msr spsel, #0",
        ".endif",
        "sub sp, sp, #720",
        "str x30, [sp, #704]", // The first store hits the guard of a full stack.
        "ldr x30, .Lentry_behind + {irq}",
        "br x30",
        ".rept 2",
        ".balign 128, 0",
        "b fos_aarch64_entry_unhandled",
        ".endr",
        ".endr",
        // From a program: an exception, then an interrupt.
        ".irp kind,0,1",
        ".balign 128, 0",
        "stp x0, x1, [sp, #-16]!",
        "ldr x0, .Lentry_behind + {kernel_root}",
        "msr ttbr0_el1, x0",
        "isb",
        "mov x0, sp",
        "and x0, x0, #0xfffffffffffff000",
        "ldr x0, [x0, #{kernel_sp}]",
        "str x1, [x0, #-8]",
        "ldr x1, [sp]",
        "str x1, [x0, #-16]!",
        "mov sp, x0",
        "ldr x0, .Lentry_behind + {program} + 8 * \\kind",
        "br x0",
        ".endr",
        // Everything else, and all that comes from AArch32.
        ".rept 6",
        ".balign 128, 0",
        "b fos_aarch64_entry_unhandled",
        ".endr",

        // To a program, from the kernel's stack. X0 has the stack pointer for here. X0 and
        // X1 as the program is to have them are there, and its root lies behind them.
        ".balign 2048, 0",
        ".global fos_aarch64_entry_leave",
        "fos_aarch64_entry_leave:",
        "mov sp, x0",
        "ldr x0, [x0, #16]",
        "msr ttbr0_el1, x0",
        "isb",
        "ldp x0, x1, [sp], #16",
        "eret", // a refusal here ends the entry (`return_refused`)

        "fos_aarch64_entry_refused:",
        "ldr x0, .Lentry_behind + {kernel_root}",
        "msr ttbr0_el1, x0",
        "isb",
        "mov x0, sp",
        "and x0, x0, #0xfffffffffffff000",
        "ldr x0, [x0, #{kernel_sp}]",
        "sub x0, x0, #704",
        "str x1, [x0, #8]",
        "ldr x1, [sp]",
        "str x1, [x0]",
        "mov sp, x0",
        "ldr x0, .Lentry_behind + {sync}",
        "br x0",

        "fos_aarch64_entry_unhandled:",
        "ldr x0, .Lentry_behind + {kernel_root}",
        "msr ttbr0_el1, x0",
        "isb",
        "mov x0, sp",
        "tbz x0, #63, 2f",
        "and x0, x0, #0xfffffffffffff000",
        "ldr x0, [x0, #{kernel_sp}]",
        "mov sp, x0",
        "2:",
        "ldr x0, .Lentry_behind + {unhandled}",
        "br x0",
        ".balign 4096, 0",
        ".global fos_aarch64_entry_text_end",
        "fos_aarch64_entry_text_end:",
        ".set .Lentry_behind, fos_aarch64_entry_text + {shared}",
        shared = const SHARED,
        kernel_root = const offset_of!(EntryShared, kernel_root),
        sync = const offset_of!(EntryShared, sync),
        irq = const offset_of!(EntryShared, irq),
        program = const offset_of!(EntryShared, program_sync),
        unhandled = const offset_of!(EntryShared, unhandled),
        kernel_sp = const offset_of!(EntryFrames, kernel_sp),
    );
}

const _: () = assert!(
    offset_of!(EntryShared, program_irq) == offset_of!(EntryShared, program_sync) + 8
        && entry::LEAVE == entry::BASE + 2048
);

// SAFETY: SITE-ARM-093: The `global_asm` blocks of this file and of `hw.rs` define these
// labels, and only their addresses are used.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_aarch64_entry_text: u8;
    static fos_aarch64_entry_leave: u8;
    static fos_aarch64_entry_text_end: u8;
    static fos_aarch64_sync_spx: u8;
    static fos_aarch64_irq_spx: u8;
    static fos_el0_sync: u8;
    static fos_el0_irq: u8;
}

static ENTRY_SHARED: EntryShared = EntryShared::empty();
static ENTRY_FRAMES: [EntryFrames; entry::CPUS] = [const { EntryFrames::empty() }; entry::CPUS];
static TABLES: BootCell<EntryTables> = BootCell::new(EntryTables::EMPTY);

/// Where the image has all this, and its length.
fn spans() -> [(u64, u64); 3] {
    fn span<T>(of: *const T) -> (u64, u64) {
        (of.expose_provenance() as u64, size_of::<T>() as u64)
    }
    [
        span(&raw const ENTRY_SHARED),
        span(&raw const ENTRY_FRAMES),
        span(TABLES.get()),
    ]
}

/// Fill the entry part and its tables, before any processor uses them. `tables` at `root`
/// are to be the kernel's. The answer is the value of `TTBR1_EL1`.
#[allow(unsafe_code)]
pub(super) fn link(
    tables: &EarlyArmTables,
    root: u64,
    cfg: &HandoffConfig<'_>,
) -> Result<u64, &'static str> {
    let text = &raw const fos_aarch64_entry_text as u64;
    if text & 4095 != 0
        || text < cfg.text_start
        || &raw const fos_aarch64_entry_text_end as u64 != text + 4096
        || text + 4096 > cfg.text_end
        || &raw const fos_aarch64_entry_leave as u64 - text != entry::LEAVE - entry::BASE
    {
        return Err("entry_text");
    }
    for (base, bytes) in spans() {
        if !cfg.frames.excludes_boot_span(base, bytes) || !tables.maps_boot_data(root, base, bytes)
        {
            return Err("entry_pages");
        }
    }
    let count = cfg.smp.as_ref().map_or(1, |plan| plan.listed().max(1));
    let frames = |cpu: usize| {
        let frames = ENTRY_FRAMES.get(cpu).filter(|_| cpu < count)?;
        Some(core::ptr::from_ref(frames) as u64)
    };
    let behind = Behind {
        text,
        shared: &raw const ENTRY_SHARED as u64,
        frames: &frames,
    };
    let at = TABLES.get() as u64;
    // SAFETY: SITE-ARM-094: Only the boot processor runs, and no root leads to these tables yet.
    let part = unsafe { &mut *TABLES.get() };
    part.build(at, &behind).map_err(|_| "entry_tables")?;
    if !part.maps(at, &behind) {
        return Err("entry_tables");
    }

    let kernel = translation_base(root, KERNEL_SPACE);
    for (word, value) in [
        (&ENTRY_SHARED.kernel_root, kernel),
        (&ENTRY_SHARED.sync, &raw const fos_aarch64_sync_spx as u64),
        (&ENTRY_SHARED.irq, &raw const fos_aarch64_irq_spx as u64),
        (&ENTRY_SHARED.program_sync, &raw const fos_el0_sync as u64),
        (&ENTRY_SHARED.program_irq, &raw const fos_el0_irq as u64),
        (
            &ENTRY_SHARED.unhandled,
            fos_aarch64_unhandled_handler as *const () as u64,
        ),
    ] {
        word.store(value, Ordering::Relaxed);
    }
    for frames in &ENTRY_FRAMES {
        frames.program_root.store(kernel, Ordering::Relaxed);
    }
    Ok(EntryTables::root(at))
}

/// Whether the processor itself finds the entry part's code at `address`, with the roots
/// that it has now.
#[allow(unsafe_code)]
pub(super) fn is_text(address: u64) -> bool {
    let found: u64;
    // SAFETY: SITE-ARM-095: The instruction asks for the translation of an address for a read at
    // EL1 and touches no memory. PAR_EL1 has the answer after the ISB, and nothing else uses it.
    unsafe {
        asm!(
            "at s1e1r, {address}",
            "isb",
            "mrs {found}, par_el1",
            address = in(reg) address,
            found = out(reg) found,
            options(nostack, preserves_flags),
        );
    }
    found & 1 == 0 && found & ADDR_MASK_4K == &raw const fos_aarch64_entry_text as u64
}

/// What `TTBR0_EL1` holds for the program that processor `cpu` runs next.
pub(super) fn program_root(cpu: usize) -> &'static AtomicU64 {
    &ENTRY_FRAMES[cpu].program_root
}
