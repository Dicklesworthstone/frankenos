//! FRM.16 on the boot processor. The isolated caller runs on SP_EL0 at EL1.
//! SP_EL1 always names the boot caller. The exception vector installs its
//! own landing page before touching memory, even on a stack guard fault.

use super::{
    AlignedPage, BootCell, BootStacks, EARLY_TABLES, HandoffConfig, MarkerBuf, STACKS, active_root,
    pl011_write_str,
};
use crate::mmu::{COMPONENT_SPACE, make_el1_page_4k, translation_base};
use core::arch::asm;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};
use fos_frame_api::unwind::component::{
    Bank, Boundary, Crossing, Cut, Failure, Fault, Layout, Machine, Observation, PAGE, Registers,
    STACK_BYTES, Tables, Transfer, exercise,
};
use fos_frame_api::unwind::{ComponentError, StackHandle};

static TABLES: BootCell<Tables> = BootCell::new(Tables::EMPTY);
static BANKS: [BootCell<Bank>; 2] = [const { BootCell::new(Bank::EMPTY) }; 2];
static LANDING: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));
static PRIVATE: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));
static PHASE: BootCell<AtomicU64> = BootCell::new(AtomicU64::new(0));

// SAFETY: The outer wrapper enters a guarded BootStacks stack by a balanced
// call on SP_EL0. SP_EL1 only changes by one fixed frame. The restricted
// interval fits one RX page. x7, x10..x12 and LR stay in registers throughout.
// The handler returns only to the fixed continuation after restoring TTBR0
// and invalidating both global translations and the reused ASID. Meanwhile
// TCR_EL1.EPD1 is set, so the entry part is not in the restricted view.
#[allow(unsafe_code)]
mod stub {
    use super::Registers;
    // SAFETY: SITE-FRM16-ARM-001: See the comment on this module.
    core::arch::global_asm!(
        r#"
        .text
        .global fos_component_on_core
    fos_component_on_core:
        stp x19, x30, [sp, #-16]!
        mrs x19, sp_el0
        msr sp_el0, x1
        msr spsel, #0
        isb
        bl {drive}
        msr spsel, #1
        isb
        msr sp_el0, x19
        ldp x19, x30, [sp], #16
        ret

        .p2align 12
        .global fos_component_vectors
    fos_component_vectors:
    .Lvectors:
        b .Lcomponent_fault
        .space 124
        .rept 15
        b .Lcomponent_invalid
        .space 124
        .endr
    .Lcomponent_invalid:
        dsb ish
        mrs x9, tcr_el1
        and x9, x9, #0xffffffffff7fffff
        msr tcr_el1, x9
        msr ttbr0_el1, x12
        isb
        tlbi vmalle1is
        dsb ish
        isb
        mov x14, xzr
        mov x15, xzr
        mov x16, xzr
        mov x9, #0x3c5
        orr x9, x9, #0x400000
        b .Leret_core
        .global fos_component_enter
    fos_component_enter:
        mov x10, sp
        mrs x11, vbar_el1
        mrs x12, ttbr0_el1
        ldp x1, x2, [x0]
        ldp x3, x4, [x0, #16]
        ldp x5, x6, [x0, #32]
        ldr x7, [x0, #48]
        add x8, x4, #4096
        adr x9, .Lvectors
        msr vbar_el1, x9
        isb
        cmp x1, #10
        b.eq .Linterrupt_core
        cmp x1, #9
        mov x9, #1
        mov x17, #5
        csel x9, x17, x9, hs
        stlr x9, [x6]
        dsb ishst
        mrs x9, tcr_el1
        orr x9, x9, #0x800000
        msr tcr_el1, x9
        msr ttbr0_el1, x3
        isb
        tlbi vmalle1is
        dsb ish
        isb
        cmp x1, #1
        b.ne .Lswitch_stack
        .global fos_component_entry_brk
    fos_component_entry_brk:
        brk #1
    .Lswitch_stack:
        sub x9, x4, #16
        msr spsel, #1
        msr sp_el0, x9
        msr spsel, #0
        isb
        cmp x1, #9
        b.hs .Lresume
        mov x9, #2
        stlr x9, [x6]
        str x2, [sp]
        ror x2, x2, #57
        str x2, [x8]
        cmp x1, #2
        b.ne .Lchecks
        .global fos_component_body_brk
    fos_component_body_brk:
        brk #2
    .Lchecks:
        cmp x1, #6
        b.eq .Lguard
        cmp x1, #7
        b.eq .Lprivate
        cmp x1, #8
        b.eq .Lforeign
        ldr x2, [x8]
        mov x9, #3
        stlr x9, [x6]
        cmp x1, #3
        b.ne .Lcallback
        .global fos_component_pivot_brk
    fos_component_pivot_brk:
        brk #3
    .Lcallback:
        mov x16, #1
        b .Lrestore
    .Linterrupt_core:
        mov x9, #4
        stlr x9, [x6]
        .global fos_component_core_brk
    fos_component_core_brk:
        brk #4
    .Lresume:
        cmp x1, #11
        b.ne .Lcomplete
        .global fos_component_return_brk
    fos_component_return_brk:
        brk #5
    .Lcomplete:
        mov x9, #2
        stlr x9, [x6]
        ldr x9, [sp]
        add x2, x2, x9
        ldr x9, [x8]
        eor x2, x2, x9
        mov x16, #2
        b .Lrestore
    .Lguard:
        sub x9, x4, #8192
        sub x9, x9, #16
        msr spsel, #1
        msr sp_el0, x9
        msr spsel, #0
        isb
        .global fos_component_guard_abort
    fos_component_guard_abort:
        ldr x9, [sp]
        b .Lescaped
        .global fos_component_private_abort
    fos_component_private_abort:
    .Lprivate:
        ldr x9, [x5]
        b .Lescaped
        .global fos_component_foreign_abort
    fos_component_foreign_abort:
    .Lforeign:
        ldr x9, [x5]
    .Lescaped:
        mov x16, #0
    .Lrestore:
        mrs x14, ttbr0_el1
        mov x15, sp
        msr spsel, #1
        dsb ish
        mrs x9, tcr_el1
        and x9, x9, #0xffffffffff7fffff
        msr tcr_el1, x9
        msr ttbr0_el1, x12
        isb
        tlbi vmalle1is
        dsb ish
        isb
        b .Lcontinuation
    .Lcomponent_fault:
        mrs x14, ttbr0_el1
        mrs x15, sp_el0
        msr sp_el0, x7
        msr spsel, #0
        isb
        stp x14, x15, [sp, #-16]!
        dsb ish
        mrs x9, tcr_el1
        and x9, x9, #0xffffffffff7fffff
        msr tcr_el1, x9
        msr ttbr0_el1, x12
        isb
        tlbi vmalle1is
        dsb ish
        isb
        mov x9, sp
        mrs x17, esr_el1
        stp x9, x17, [x0, #80]
        mrs x9, far_el1
        mrs x17, elr_el1
        stp x9, x17, [x0, #96]
        mov x16, #3
        mrs x9, spsr_el1
        orr x9, x9, #1
    .Leret_core:
        msr spsr_el1, x9
        adr x9, .Lcontinuation
        msr elr_el1, x9
        eret
        .global fos_component_continuation
    fos_component_continuation:
    .Lcontinuation:
        msr sp_el0, x10
        msr spsel, #0
        msr vbar_el1, x11
        isb
        str x2, [x0, #8]
        str x10, [x0, #56]
        stp x14, x15, [x0, #64]
        mrs x9, S3_0_C4_C2_3
        mrs x17, daif
        orr x17, x17, x9
        stp x16, x17, [x0, #112]
        ret
        .p2align 12
        .global fos_component_end
    fos_component_end:
        brk #0
        "#,
        drive = sym super::drive,
    );

    // SAFETY: SITE-FRM16-ARM-002: Signatures match the AAPCS64 stubs above. The other labels
    // are compared by address only, never invoked as C functions.
    unsafe extern "C" {
        pub(super) fn fos_component_on_core(host: *mut (), top: *mut u8);
        pub(super) fn fos_component_vectors();
        pub(super) fn fos_component_enter(registers: *mut Registers);
        pub(super) fn fos_component_end();
        pub(super) fn fos_component_continuation();
        pub(super) fn fos_component_entry_brk();
        pub(super) fn fos_component_body_brk();
        pub(super) fn fos_component_pivot_brk();
        pub(super) fn fos_component_core_brk();
        pub(super) fn fos_component_return_brk();
        pub(super) fn fos_component_guard_abort();
        pub(super) fn fos_component_private_abort();
        pub(super) fn fos_component_foreign_abort();
    }
}

fn text() -> u64 {
    stub::fos_component_vectors as *const () as u64
}

fn layout(stack: StackHandle) -> Result<Layout, Fault> {
    let bank = BANKS.get(stack.slot()).ok_or(Fault::Mapping)?;
    Ok(Layout {
        text: text(),
        bank: bank.get() as u64,
        other_bank: BANKS[1 - stack.slot()].get() as u64,
        landing: LANDING.get() as u64,
        transition: PHASE.get() as u64,
        private: PRIVATE.get() as u64,
        descriptors: None,
    })
}

fn trap(r: &Registers) -> Result<Option<Cut>, Fault> {
    const PAN_AND_DAIF: u64 = (1 << 22) | 0x3c0;
    if r.flags & PAN_AND_DAIF != PAN_AND_DAIF {
        return Err(Fault::Context);
    }
    if r.outcome != 3 {
        return Ok(None);
    }
    let labels = [
        (stub::fos_component_entry_brk as *const (), Cut::Entry),
        (stub::fos_component_body_brk as *const (), Cut::Body),
        (stub::fos_component_pivot_brk as *const (), Cut::Pivot),
        (stub::fos_component_core_brk as *const (), Cut::Core),
        (stub::fos_component_return_brk as *const (), Cut::Return),
        (stub::fos_component_guard_abort as *const (), Cut::Guard),
        (stub::fos_component_private_abort as *const (), Cut::Private),
        (stub::fos_component_foreign_abort as *const (), Cut::Foreign),
    ];
    let (_, cut) = labels
        .into_iter()
        .find(|(pc, _)| *pc as u64 == r.fault_pc)
        .ok_or(Fault::Exception)?;
    let syndrome_ok = if matches!(cut, Cut::Guard | Cut::Private | Cut::Foreign) {
        // Data abort at this EL, read, valid FAR, missing L1/L2/L3 translation.
        r.syndrome >> 26 == 0x25 && matches!(r.syndrome & 0x7ff, 5..=7)
    } else {
        r.syndrome >> 26 == 0x3c && r.syndrome & 0xffff == cut as u64
    };
    if !syndrome_ok || r.fault_sp != r.landing_top - 16 {
        return Err(Fault::Exception);
    }
    Ok(Some(cut))
}

const SENTINEL: u64 = 0xd54e_a037_17b9_4031;

struct Arm {
    root: u64,
    stack: core::ops::Range<u64>,
}

impl Machine for Arm {
    fn prepare(&mut self, stack: StackHandle) -> Result<Boundary, Fault> {
        let marker = 0_u8;
        let sp = core::ptr::from_ref(&marker) as u64;
        if !self.stack.contains(&sp) || stack.slot() >= BANKS.len() || active_root() != self.root {
            return Err(Fault::Context);
        }
        Ok(Boundary {
            core_root: self.root,
            continuation: stub::fos_component_continuation as *const () as u64,
            core_margin: (sp - self.stack.start) as usize,
            component_margin: STACK_BYTES,
        })
    }

    #[allow(unsafe_code)]
    fn cross(&mut self, stack: StackHandle, transfer: Transfer) -> Result<Crossing, Fault> {
        let view = layout(stack)?;
        // SAFETY: SITE-FRM16-ARM-003: No other CPU is running. The old view was invalidated
        // before the previous return. The fixed stub does not use core data
        // in the restricted interval. STLR publishes the aligned phase word.
        // Every return path restores the full core root, VBAR and SP_EL0.
        let (registers, phase) = unsafe {
            let root = (*TABLES.get()).install(view, |address, writable, executable| {
                make_el1_page_4k(address, writable, executable, false, true).ok()
            })?;
            let root = translation_base(root, COMPONENT_SPACE);
            let mut registers = Registers::new(view, root, transfer);
            let sentinel = PRIVATE.get().cast::<u64>();
            sentinel.write_volatile(SENTINEL);
            (*PHASE.get()).store(0, Ordering::Release);
            stub::fos_component_enter(&mut registers);
            let active: u64;
            asm!("mrs {}, ttbr0_el1", out(reg) active, options(nomem, nostack, preserves_flags));
            if active != self.root || sentinel.read_volatile() != SENTINEL {
                return Err(Fault::Context);
            }
            (registers, (*PHASE.get()).load(Ordering::Acquire))
        };
        registers.decode(
            view,
            self.root,
            self.stack.clone(),
            phase,
            trap(&registers)?,
        )
    }

    fn scrub(&mut self, stack: StackHandle) -> Result<(), ComponentError> {
        let bank = BANKS
            .get(stack.slot())
            .ok_or(ComponentError::InvalidStackHandle)?;
        if active_root() != self.root || !scrub(Storage::Bank(bank)) || !scrub(Storage::Landing) {
            return Err(ComponentError::ScrubFailed);
        }
        Ok(())
    }
}

enum Storage {
    Bank(&'static BootCell<Bank>),
    Landing,
    Core,
}

#[allow(unsafe_code)]
fn scrub(storage: Storage) -> bool {
    let (start, bytes) = match storage {
        Storage::Bank(bank) => (bank.get().cast::<u64>(), core::mem::size_of::<Bank>()),
        Storage::Landing => (LANDING.get().cast::<u64>(), PAGE as usize),
        Storage::Core => {
            let Some(top) = BootStacks::top(STACKS.get(), 0) else {
                return false;
            };
            let bytes = 4 * PAGE as usize;
            (top.wrapping_sub(bytes).cast::<u64>(), bytes)
        }
    };
    // SAFETY: SITE-FRM16-ARM-004: Inputs are limited to the detached bank, the retired exception
    // stack and the four usable pages of an inactive BootStacks stack. Each
    // is mapped writable and aligned in the active core view.
    unsafe {
        for i in 0..bytes / 8 {
            start.add(i).write_volatile(0);
        }
        (0..bytes / 8).all(|i| start.add(i).read_volatile() == 0)
    }
}

struct Trial<'a> {
    cpu: Arm,
    attempt: &'a str,
    observations: [Option<Observation>; Cut::ALL.len()],
    outcome: Option<Result<(), Failure>>,
}

#[allow(unsafe_code)]
extern "C" fn drive(context: *mut ()) {
    // SAFETY: SITE-FRM16-ARM-005: The outer stub passes the caller's unique pointer through
    // unchanged for this one synchronous call on the bounded kernel stack.
    let trial = unsafe { &mut *context.cast::<Trial<'_>>() };
    let mut outputs = trial.observations.iter_mut();
    trial.outcome = Some(exercise(&mut trial.cpu, trial.attempt, |sample| {
        if let Some(slot) = outputs.next() {
            *slot = Some(sample);
        }
    }));
}

#[allow(unsafe_code)]
fn run(cfg: &HandoffConfig<'_>) -> Result<(), &'static str> {
    let root = active_root();
    let top = BootStacks::top(STACKS.get(), 0).ok_or("component_stack")?;
    let start = BootStacks::guards(STACKS.get())[0] + PAGE;
    let spans = [
        (PHASE.get() as u64, PAGE),
        (LANDING.get() as u64, PAGE),
        (PRIVATE.get() as u64, PAGE),
        (TABLES.get() as u64, core::mem::size_of::<Tables>() as u64),
        (BANKS[0].get() as u64, core::mem::size_of_val(&BANKS) as u64),
    ];
    // SAFETY: SITE-FRM16-ARM-006: The live, exclusively owned BSP root has already checked
    // BootStacks. Verify the remaining spans and the interrupt, ASID and
    // stack selection preconditions before the balanced assembly call.
    // Its temporary stack is inactive again when the caller scrubs it.
    unsafe {
        let (select, masks, ttbr, tcr, vector): (u64, u64, u64, u64, u64);
        asm!(
            "mrs {}, spsel",
            "mrs {}, daif",
            "mrs {}, ttbr0_el1",
            "mrs {}, tcr_el1",
            "mrs {}, vbar_el1",
            out(reg) select, out(reg) masks, out(reg) ttbr, out(reg) tcr, out(reg) vector,
            options(nostack, nomem, preserves_flags),
        );
        if select != 1
            || masks & 0x3c0 != 0x3c0
            || ttbr != root
            || tcr != super::TCR_VALUE_4K
            || text() < cfg.text_start
            || text() + PAGE > cfg.text_end
            || stub::fos_component_end as *const () as u64 != text() + PAGE
            || !spans.into_iter().all(|(base, size)| {
                cfg.frames.excludes_boot_span(base, size)
                    && (*EARLY_TABLES.get()).maps_boot_data(root, base, size)
            })
        {
            return Err("component_mapping");
        }
        let mut trial = Trial {
            cpu: Arm {
                root,
                stack: start..top as u64,
            },
            attempt: cfg.attempt,
            observations: [None; Cut::ALL.len()],
            outcome: None,
        };
        let (saved_sp, saved_bank): (u64, u64);
        asm!(
            "mov {}, sp",
            "mrs {}, sp_el0",
            out(reg) saved_sp, out(reg) saved_bank,
            options(nostack, nomem, preserves_flags),
        );
        stub::fos_component_on_core(core::ptr::from_mut(&mut trial).cast(), top);
        let (installed, restored_sp, restored_bank, restored_masks, restored_tcr): (
            u64,
            u64,
            u64,
            u64,
            u64,
        );
        asm!(
            "mrs {}, vbar_el1",
            "mov {}, sp",
            "mrs {}, sp_el0",
            "mrs {}, daif",
            "mrs {}, tcr_el1",
            out(reg) installed, out(reg) restored_sp, out(reg) restored_bank, out(reg) restored_masks,
            out(reg) restored_tcr,
            options(nostack, nomem, preserves_flags),
        );
        if active_root() != root
            || installed != vector
            || restored_sp != saved_sp
            || restored_bank != saved_bank
            || restored_masks != masks
            || restored_tcr != tcr
            || !scrub(Storage::Core)
        {
            return Err("component_retirement");
        }
        if let Err(failure) = trial.outcome.ok_or("component_not_started")? {
            let mut line = MarkerBuf::new();
            line.add(format_args!(
                "FOS_COMPONENT:failure arch=aarch64 attempt={} {failure}\n",
                cfg.attempt
            ));
            pl011_write_str(line.as_str());
            return Err("component_retirement");
        }
        for sample in trial.observations {
            let sample = sample.ok_or("component_missing")?;
            let mut line = MarkerBuf::new();
            writeln!(
                line,
                "FOS_COMPONENT:pivot arch=aarch64 attempt={} {sample} ok",
                cfg.attempt
            )
            .map_err(|_| "component_marker")?;
            pl011_write_str(line.as_str());
        }
    }
    Ok(())
}

pub(super) fn check(cfg: &HandoffConfig<'_>) {
    if let Err(reason) = run(cfg) {
        let mut details = MarkerBuf::new();
        details.add(format_args!("reason={reason}"));
        super::emit_marker("timer", cfg.attempt, details.as_str(), false);
        super::psci_system_off();
    }
}
