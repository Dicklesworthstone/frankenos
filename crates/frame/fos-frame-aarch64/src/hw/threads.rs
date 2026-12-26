//! Kernel threads on aarch64 (`fos-gmu0o.3.2`, `docs/spec/smp.md`, "Kernel
//! threads"): their stacks, the switch between two of them, and the interrupt that
//! has a processor look. Who may be on which stack is decided in
//! [`fos_frame_api::threads`].
//!
//! The kernel uses the vector registers. The interrupt's frame has all of them,
//! and the address and the state to go back to. The switch itself saves what a call
//! keeps.
//!
//! A thread runs at EL1 on SP_EL0. SP_EL1 stays where the processor left its boot
//! stack, and a fault of the thread is told from there, also if its own stack is
//! full. `fos_el0_enter` has its frame there too, for the turn of a program.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use fos_frame_api::threads::{Hooks, Next, Processor, Rate, Saved, SwitchError, guard_of};
use fos_frame_mm::{BootFrames, IrqMask, Patience};

use super::{
    AlignedPage, BootCell, GIC_ACTIVE_VER, GICD_BASE_ACTIVE, GICR_BASE_ACTIVE, MarkerBuf,
    STUCK_SECONDS, mmio_read32, mmio_write8, mmio_write32, mpidr_el1, pl011_write_str,
    psci_system_off, read_arm_clock_serialized, route_timer_here, smp, take_pending_irq,
    wait_for_interrupt,
};
use crate::discovery::MAX_CPUS;
use crate::mmu::EarlyArmTables;

/// How many threads there can be at a time.
pub const STACKS: usize = 64;
/// The guard page, then four pages for the thread.
const PAGES: usize = 5;
/// The software-generated interrupts that have a processor look which thread it runs.
/// It has raised the first one itself, and another processor the second one.
const LOOK: u32 = 1;
const CALL: u32 = 2;

static POOL: BootCell<[AlignedPage; STACKS * PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; STACKS * PAGES]);
static SAVED: [Saved; STACKS] = [const { Saved::empty() }; STACKS];

/// What a processor has of its own here.
struct Part {
    /// Where the interrupt controller finds it, or [`NOWHERE`].
    target: AtomicU64,
    processor: Processor,
}

/// The controller delivers neither [`LOOK`] nor [`CALL`] to the processor, so they are
/// not raised. The processor looks when it takes part.
const NOWHERE: u64 = u64::MAX;

static PARTS: [Part; MAX_CPUS] = [const {
    Part {
        target: AtomicU64::new(NOWHERE),
        processor: Processor::new(),
    }
}; MAX_CPUS];

/// The threads of the run, for the processors that it has called.
struct Stage(UnsafeCell<Option<&'static dyn Hooks>>);

/// Whether there is a run. A second one would take the first one's place.
static RUNS: AtomicBool = AtomicBool::new(false);

// SAFETY: SITE-ARM-073: `run` alone writes, one at a time, while no processor is called. Only a
// called one reads, before its own `Seat::leave`, and `run` waits for that before it
// writes again.
#[allow(unsafe_code)]
unsafe impl Sync for Stage {}

static STAGE: Stage = Stage(UnsafeCell::new(None));
/// The rate of the generic counter and its timer.
static COUNTER: Rate = Rate::new();

// SAFETY: `fos_aarch64_thread_switch` has a word that the caller may write, a mask
// of all ones or zero, the stack pointer of a stack that `Saved::take` gave to
// this processor and that this same code or `spawn` has saved, and one if that is
// the boot stack, or else zero. It stores the registers that a call keeps. Those in
// which an exception keeps its return lie in the frame of the interrupt.
// SPSel makes the pointer of the new stack SP_EL1 for the boot stack and SP_EL0
// for a thread, and the other one stays as it is. After the one store that gives
// the old stack away it touches the new one only. A new thread begins in
// `fos_aarch64_thread_start` on an empty, aligned stack with its number in x19.
// `fos_aarch64_hold` and `fos_aarch64_keep` keep to their own frames, which have the
// registers that a call keeps, and leave x18 alone. The first one is called with
// interrupts off, lets them in on an ordinary frame of this stack, and turns them off
// again. The second one calls its second argument with the third one, on an aligned
// stack.
#[allow(unsafe_code)]
mod stubs {
    use super::{fos_aarch64_thread_main, global_asm};

    // SAFETY: SITE-ARM-074: See the comment on this module.
    global_asm!(
        ".text",
        ".macro FOS_KEEP",
        "sub sp, sp, #160",
        "stp x19, x20, [sp, #0]; stp x21, x22, [sp, #16]; stp x23, x24, [sp, #32]",
        "stp x25, x26, [sp, #48]; stp x27, x28, [sp, #64]; stp x29, x30, [sp, #80]",
        "stp d8, d9, [sp, #96]; stp d10, d11, [sp, #112]",
        "stp d12, d13, [sp, #128]; stp d14, d15, [sp, #144]",
        ".endm",
        ".macro FOS_KEPT",
        "ldp x19, x20, [sp, #0]; ldp x21, x22, [sp, #16]; ldp x23, x24, [sp, #32]",
        "ldp x25, x26, [sp, #48]; ldp x27, x28, [sp, #64]; ldp x29, x30, [sp, #80]",
        "ldp d8, d9, [sp, #96]; ldp d10, d11, [sp, #112]",
        "ldp d12, d13, [sp, #128]; ldp d14, d15, [sp, #144]",
        "add sp, sp, #160",
        ".endm",
        ".balign 4",
        ".global fos_aarch64_thread_switch",
        "fos_aarch64_thread_switch:",
        "FOS_KEEP",
        "mov x6, sp",
        "and x6, x6, x1",
        "msr spsel, x3",
        "mov sp, x2",
        "stlr x6, [x0]",
        "FOS_KEPT",
        "ret",
        ".global fos_aarch64_thread_start",
        "fos_aarch64_thread_start:",
        "mov x0, x19",
        "bl {main}",
        "brk #1",
        // Every general register but SP, x1, x18, x29 and x30, and every vector
        // register, holds a number that follows from x0, and goes up for as many
        // turns as x1 says. Interrupts come only while they do. x29 is zero at the end
        // if they still differ by what they differed at first. The number of turns
        // waits on the stack, and tells from x0 what it was.
        ".global fos_aarch64_hold",
        "fos_aarch64_hold:",
        "FOS_KEEP",
        "str x1, [sp, #-16]!",
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "add x30, x0, #(32 + \\n)",
        "dup v\\n\\().2d, x30",
        ".endr",
        "mov x30, #1",
        "dup v31.2d, x30",
        ".irp n,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28",
        "add x\\n, x0, #\\n",
        ".endr",
        "msr daifclr, #2",
        "2:",
        "add x0, x0, #1",
        ".irp n,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28",
        "add x\\n, x\\n, #1",
        ".endr",
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        "add v\\n\\().2d, v\\n\\().2d, v31.2d",
        ".endr",
        "subs x1, x1, #1",
        "b.ne 2b",
        "msr daifset, #2",
        "mov x29, xzr",
        ".irp n,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,19,20,21,22,23,24,25,26,27,28",
        "sub x\\n, x\\n, x0",
        "sub x\\n, x\\n, #\\n",
        "orr x29, x29, x\\n",
        ".endr",
        ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30",
        ".irp half,0,1",
        "umov x30, v\\n\\().d[\\half]",
        "sub x30, x30, x0",
        "sub x30, x30, #(32 + \\n)",
        "orr x29, x29, x30",
        ".endr",
        ".endr",
        ".irp half,0,1",
        "umov x30, v31.d[\\half]",
        "sub x30, x30, #1",
        "orr x29, x29, x30",
        ".endr",
        "ldr x2, [sp], #16",
        "sub x1, x0, x2",
        "mov x0, x29",
        "FOS_KEPT",
        "ret",
        // The registers that a call keeps hold numbers that follow from x0 while x1 is
        // called with x2. x0 is zero if they still do afterwards, and x1 is the number.
        ".global fos_aarch64_keep",
        "fos_aarch64_keep:",
        "FOS_KEEP",
        "str x0, [sp, #-16]!",
        ".irp n,19,20,21,22,23,24,25,26,27,28,29",
        "add x\\n, x0, #\\n",
        ".endr",
        ".irp n,8,9,10,11,12,13,14,15",
        "add x9, x0, #(32 + \\n)",
        "fmov d\\n, x9",
        ".endr",
        "mov x0, x2",
        "blr x1",
        "ldr x1, [sp], #16",
        "mov x0, xzr",
        ".irp n,19,20,21,22,23,24,25,26,27,28,29",
        "sub x\\n, x\\n, x1",
        "sub x\\n, x\\n, #\\n",
        "orr x0, x0, x\\n",
        ".endr",
        ".irp n,8,9,10,11,12,13,14,15",
        "fmov x9, d\\n",
        "sub x9, x9, x1",
        "sub x9, x9, #(32 + \\n)",
        "orr x0, x0, x9",
        ".endr",
        "FOS_KEPT",
        "ret",
        main = sym fos_aarch64_thread_main,
    );
}

/// The answer of `fos_aarch64_hold` and `fos_aarch64_keep`.
#[repr(C)]
struct Held {
    differs: u64,
    pattern: u64,
}

// SAFETY: SITE-ARM-075: The `global_asm` block above defines these symbols with these
// arguments. What `fos_aarch64_keep` calls is Rust's again, and it only hands on the argument.
#[allow(unsafe_code, improper_ctypes)]
unsafe extern "C" {
    fn fos_aarch64_thread_start();
    fn fos_aarch64_thread_switch(leaves: *const u64, keeps: u64, sp: u64, boot: u64);
    fn fos_aarch64_hold(pattern: u64, turns: u64) -> Held;
    fn fos_aarch64_keep(pattern: u64, call: extern "C" fn(&&dyn Fn()), with: &&dyn Fn()) -> Held;
}

/// This processor has this number from now on (`smp::number`). Nothing else uses
/// TPIDR_EL1. Its FPCR and FPSR are those of every other one, because a thread does
/// not take its own along.
#[allow(unsafe_code)]
pub(super) fn call_me(cpu: usize) {
    // SAFETY: SITE-ARM-076: TPIDR_EL1 has no effect of its own, and only `cpu` reads it. Zero in
    // the other two is the default that compiled code expects.
    unsafe {
        asm!("msr tpidr_el1, {}", "msr fpcr, xzr", "msr fpsr, xzr", in(reg) cpu as u64,
            options(nomem, nostack));
    }
}

#[allow(unsafe_code)]
pub fn cpu() -> usize {
    let cpu: u64;
    // SAFETY: SITE-ARM-077: Reading TPIDR_EL1 at EL1 changes nothing. Without `nomem` the read
    // stays behind a switch, after which it can be another processor's.
    unsafe { asm!("mrs {}, tpidr_el1", out(reg) cpu, options(nostack, preserves_flags)) };
    cpu as usize
}

fn here() -> &'static Part {
    &PARTS[cpu()]
}

/// Whether this is a thread, and not the processor on its boot stack.
pub(super) fn on_thread() -> bool {
    here().processor.thread().is_some()
}

/// The threads, for a processor that takes part. Its interrupts are masked, or it is
/// on its boot stack, so it stays the same one.
#[allow(unsafe_code)]
fn hooks() -> Option<&'static dyn Hooks> {
    if !here().processor.seat.is_called() {
        return None;
    }
    // SAFETY: SITE-ARM-078: `run` has written this before it called this processor, and writes
    // again only after it has left.
    unsafe { *STAGE.0.get() }
}

/// Interrupts of the processor that this runs on.
pub struct Interrupts;

impl IrqMask for Interrupts {
    #[allow(unsafe_code)]
    fn save_and_mask(&self) -> bool {
        let was = self.is_masked();
        // SAFETY: SITE-ARM-079: Masking interrupts at EL1 has no other effect. No ISB: the write
        // of DAIFSet takes effect in order.
        unsafe { asm!("msr daifset, #2", options(nostack, preserves_flags)) };
        was
    }

    #[allow(unsafe_code)]
    fn restore(&self, prev_masked: bool) {
        if !prev_masked {
            // SAFETY: SITE-ARM-080: All vectors are live, and an interrupt keeps what it needs for
            // its return in its own frame, so another one may come inside it. What the
            // section wrote is written, because this is not `nomem`.
            unsafe { asm!("msr daifclr, #2", options(nostack, preserves_flags)) };
        }
    }

    #[allow(unsafe_code)]
    fn is_masked(&self) -> bool {
        let daif: u64;
        // SAFETY: SITE-ARM-081: Reading DAIF changes nothing.
        unsafe { asm!("mrs {}, daif", out(reg) daif, options(nostack, preserves_flags)) };
        daif & (1 << 7) != 0
    }
}

/// The interrupt `intid` has come, and it is finished at the controller. Say whether
/// the processor was on a thread and has looked. One on its boot stack waits for its
/// call, or is on its way out.
pub(super) fn look(intid: u32) -> bool {
    let on_thread = on_thread();
    if on_thread && let Some(hooks) = hooks() {
        hooks.look(intid == CALL);
    }
    on_thread
}

// SAFETY: SITE-ARM-082: The name occurs once. Only the first frame of a thread calls it,
// with the number of the thread's own stack.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_thread_main(stack: usize) -> ! {
    if let Some(hooks) = hooks() {
        hooks.arrived();
        Interrupts.restore(false);
        hooks.main(stack);
        Interrupts.save_and_mask();
        if let Err(error) = go(hooks.ended(stack), true) {
            let error = error.reason();
            stop(format_args!("reason=end stack={stack} error={error}"));
        }
    }
    stop(format_args!("reason=came_back stack={stack}"))
}

/// Lay a thread on an empty stack. It begins in [`Hooks::main`].
#[allow(unsafe_code)]
pub fn spawn(stack: usize) -> Result<(), SwitchError> {
    let saved = SAVED.get(stack).ok_or(SwitchError::NoThread)?;
    saved.claim()?;
    let first = POOL.get().cast::<AlignedPage>();
    let top = first.wrapping_add((stack + 1) * PAGES).cast::<u64>();
    // What `fos_aarch64_thread_switch` takes from the stack: x19 to x30 and d8 to
    // d15. The stack is empty then.
    let mut words = [0; 20];
    words[0] = stack as u64;
    words[11] = fos_aarch64_thread_start as *const () as usize as u64;
    let sp = top.wrapping_sub(words.len());
    for (at, word) in words.into_iter().enumerate() {
        // SAFETY: SITE-ARM-083: The claim made this stack ours, nobody is on it, and the words
        // lie in its uppermost page, which is mapped writable and is not borrowed.
        unsafe { sp.add(at).write(word) };
    }
    saved.publish(sp.expose_provenance() as u64);
    Ok(())
}

/// Go to another stack. It returns once a processor, perhaps another one, has come
/// back to this one. It refuses with interrupts on, and on a processor that no run
/// has called.
pub fn switch_to(next: Next) -> Result<(), SwitchError> {
    go(next, false)?;
    if let Some(hooks) = hooks() {
        hooks.arrived();
    }
    Ok(())
}

#[allow(unsafe_code)]
fn go(next: Next, ends: bool) -> Result<(), SwitchError> {
    // Where this runs can change until the interrupts are masked, and then it stays.
    let masked = Interrupts.is_masked();
    let switch = here().processor.leave(&SAVED, next, ends, masked)?;
    let (word, boot) = (switch.leaves.word().as_ptr(), u64::from(next == Next::Home));
    // SAFETY: SITE-ARM-084: Interrupts are masked, or `leave` had refused. It took the stack at
    // `switch.sp` for this processor, and `spawn` or this same call left its
    // registers there. The word of the present stack is written after the processor
    // has left it, and from then on that stack belongs to whoever takes it.
    unsafe { fos_aarch64_thread_switch(word, switch.keeps(), switch.sp, boot) };
    Ok(())
}

/// Where this processor's own registers for the first 32 interrupts begin. Those
/// that both versions of the controller have lie at the same places from there.
fn own_registers() -> Result<u64, &'static str> {
    if GIC_ACTIVE_VER.load(Ordering::Acquire) != 3 {
        return Ok(GICD_BASE_ACTIVE.load(Ordering::Acquire));
    }
    let first = GICR_BASE_ACTIVE.load(Ordering::Acquire);
    let gicr = smp::redistributor(first, smp::own_affinity(mpidr_el1()), mmio_read32);
    Ok(gicr.ok_or("redistributor_missing")? + 0x1_0000)
}

/// Have the controller deliver [`LOOK`] and [`CALL`] to this processor, and note where
/// it finds it. `route_timer_here` has set up the rest. What was raised earlier is
/// forgotten.
fn route_look_here() -> Result<(), &'static str> {
    let (own, bits) = (own_registers()?, 1 << LOOK | 1 << CALL);
    mmio_write32(own + 0x0380, bits); // ICACTIVER0
    for sgi in [LOOK, CALL] {
        mmio_write8(own + 0x0400 + u64::from(sgi), 0x80); // IPRIORITYR
    }
    let target = if GIC_ACTIVE_VER.load(Ordering::Acquire) == 3 {
        mmio_write32(own + 0x0280, bits); // GICR_ICPENDR0
        mmio_write32(own + 0x0080, mmio_read32(own + 0x0080) | bits); // GICR_IGROUPR0
        smp::sgi_target(smp::own_affinity(mpidr_el1()))
    } else {
        for sgi in [LOOK, CALL] {
            mmio_write8(own + 0x0F10 + u64::from(sgi), 0xFF); // GICD_CPENDSGIR, from anybody
        }
        // A processor reads its own bit in its first target registers, and zero if
        // the controller has no other one. Its bit is the first one then.
        u64::from((mmio_read32(own + 0x0800) & 0xFF).max(1)) << 16
    };
    mmio_write32(own + 0x0100, bits); // ISENABLER0
    here().target.store(target, Ordering::Release);
    Ok(())
}

/// Nobody calls this processor any more. A call that is still on its way stays with
/// the controller, and the next [`route_look_here`] forgets it. A program would take
/// it for the end of its turn.
fn end_look_here() {
    here().target.store(NOWHERE, Ordering::Release);
    if let Ok(own) = own_registers() {
        mmio_write32(own + 0x0180, 1 << LOOK | 1 << CALL); // ICENABLER0
        if GIC_ACTIVE_VER.load(Ordering::Acquire) == 3 {
            // GICR_CTLR.RWP: until it is clear, an interrupt can still come.
            let _off = (0..1_000_000).any(|_| mmio_read32(own - 0x1_0000) & (1 << 3) == 0);
        }
    }
    take_pending_irq();
}

/// Have a processor look, if it has offered itself or runs the others. This one's
/// interrupts are masked, so it stays the same one.
#[allow(unsafe_code)]
pub fn interrupt(cpu: usize) {
    let Some(part) = PARTS.get(cpu) else { return };
    let target = part.target.load(Ordering::Acquire);
    if target == NOWHERE {
        return;
    }
    let sgi = if cpu == self::cpu() { LOOK } else { CALL };
    // SAFETY: SITE-ARM-085: What the other one has to see is written, for every observer, before
    // the interrupt is asked for.
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    if GIC_ACTIVE_VER.load(Ordering::Acquire) == 3 {
        let word = target | u64::from(sgi) << 24;
        // SAFETY: SITE-ARM-086: ICC_SGI1R_EL1 is there, because this controller's system registers
        // are on. It names one processor, whose own setup is done.
        unsafe { asm!("msr s3_0_c12_c11_5, {}", "isb", in(reg) word, options(nostack)) };
    } else {
        let gicd = GICD_BASE_ACTIVE.load(Ordering::Acquire);
        mmio_write32(gicd + 0x0F00, target as u32 | sgi); // GICD_SGIR
    }
}

/// The time that all processors share, in ns.
pub fn now_ns() -> u64 {
    COUNTER.ns(read_arm_clock_serialized())
}

/// Raise the timer's interrupt here in `delay_ns`, or no more.
#[allow(unsafe_code)]
pub fn look_in(delay_ns: Option<u64>) {
    let at = delay_ns.map(|delay| {
        let ticks = COUNTER.ticks(delay);
        read_arm_clock_serialized().saturating_add(ticks)
    });
    // SAFETY: SITE-ARM-087: The EL1 physical timer belongs to the threads while they run. It goes
    // off before the time is written, so that an old time raises nothing.
    unsafe {
        asm!("msr cntp_ctl_el0, xzr", "msr cntp_cval_el0, {}", "msr cntp_ctl_el0, {}", "isb",
            in(reg) at.unwrap_or(0), in(reg) u64::from(at.is_some()),
            options(nostack, preserves_flags));
    }
}

/// Wait until an interrupt came, masked before and after.
pub fn wait() {
    wait_for_interrupt();
    take_pending_irq();
}

/// Fill the registers from `pattern`, count with them and compare. Interrupts are off
/// before and after, and come only while it counts.
#[allow(unsafe_code)]
pub fn hold(pattern: u64) -> bool {
    const TURNS: u64 = 10_000;
    // SAFETY: SITE-ARM-088: It has no memory but its own frame, and it saves the registers that a
    // call keeps. An interrupt keeps all of them.
    let held = unsafe { fos_aarch64_hold(pattern, TURNS) };
    held.differs == 0 && held.pattern == pattern
}

/// Fill the registers that a call keeps from `pattern`, do `between`, and compare.
/// `between` may come back on another processor.
#[allow(unsafe_code)]
pub fn keep(pattern: u64, between: &dyn Fn()) -> bool {
    #[allow(improper_ctypes_definitions)]
    extern "C" fn call(between: &&dyn Fn()) {
        between();
    }
    // SAFETY: SITE-ARM-089: It has no memory but its own frame, it saves the registers that a call
    // keeps, and it calls `call` with the reference that it needs.
    let held = unsafe { fos_aarch64_keep(pattern, call, &between) };
    held.differs == 0 && held.pattern == pattern
}

/// Unmap the guards, before the tables are in use.
pub(super) fn guard_stacks(tables: &mut EarlyArmTables, root: u64) -> Result<(), &'static str> {
    let first = POOL.get().cast::<AlignedPage>();
    (0..STACKS).try_for_each(|stack| {
        let guard = first.wrapping_add(stack * PAGES).addr() as u64;
        let done = tables.unmap_guard(root, guard);
        done.map_err(|_| "thread_guard")
    })
}

/// Whether the frame pool has none of the stacks, their pages are mapped and the
/// guards are not.
pub(super) fn stacks_are_right(pool: &BootFrames, mapped: impl Fn(u64, u64) -> bool) -> bool {
    let bytes = size_of::<[AlignedPage; STACKS * PAGES]>() as u64;
    let first = POOL.get().expose_provenance() as u64;
    pool.excludes_boot_span(first, bytes)
        && (0..STACKS as u64).all(|stack| {
            let guard = first + stack * (PAGES * 4096) as u64;
            !mapped(guard, 4096) && mapped(guard + 4096, ((PAGES - 1) * 4096) as u64)
        })
}

/// Stop the machine if the address of a fault lies in the guard below a thread's
/// stack. That thread has used up its stack.
pub(super) fn stop_at_guard(far: u64) {
    let first = POOL.get().cast::<AlignedPage>().addr() as u64;
    if let Some(stack) = guard_of(far, first, PAGES, STACKS) {
        stop(format_args!(
            "attempt=unhandled reason=overflow stack={stack}"
        ));
    }
}

/// A secondary offers itself for one run after the other. One that the controller
/// cannot reach, or whose timer it cannot, does not, and this returns.
pub fn serve() {
    if route_timer_here().and_then(|()| route_look_here()).is_err() {
        return;
    }
    let seat = &here().processor.seat;
    loop {
        seat.wait();
        // The call that told it of the end of a run can still be on its way. It is
        // taken here, because left pending it would end every wait at once.
        while !seat.is_called() {
            wait();
        }
        if let Some(hooks) = hooks() {
            hooks.take_part();
        }
        be_quiet();
        seat.leave();
    }
}

/// No timer runs here any more. What was raised before is taken, or counts for
/// nothing when it comes ([`super::BootTimer::raised`]).
fn be_quiet() {
    look_in(None);
    take_pending_irq();
}

fn patience() -> Patience {
    let counts = COUNTER.ticks(STUCK_SECONDS.saturating_mul(1_000_000_000));
    Patience::new(read_arm_clock_serialized, counts)
}

/// The processors that can take part, as bits. The boot processor always can. It
/// waits until `expected` others have come, or none more does for a long time.
pub fn online(expected: usize) -> u128 {
    let waiting = || {
        let others = PARTS.iter().enumerate().skip(1);
        others.fold(1, |bits: u128, (cpu, part)| {
            bits | u128::from(part.processor.seat.is_waiting()) << cpu
        })
    };
    let others = || waiting().count_ones() as usize - 1;
    let _all_in_time = patience().until(|| others() >= expected, || others() as u64);
    waiting()
}

/// What [`now_ns`] and [`look_in`] need: the rate that the firmware gives.
pub(super) fn measure(frequency_hz: u64) {
    COUNTER.set(frequency_hz);
}

/// Whether there is a clock to run threads by.
pub fn has_clock() -> bool {
    COUNTER.is_known()
}

/// Run `threads` on the boot processor and on those others of `online` that wait.
/// It returns when each of them has left and every thread has ended. Otherwise the
/// machine stops here, because somebody may still use what `threads` borrows. It
/// stops, too, if there is a run already.
#[allow(unsafe_code)]
pub fn run(threads: &dyn Hooks, online: u128) {
    let own = here();
    if RUNS.swap(true, Ordering::Acquire) || own.processor.thread().is_some() {
        stop(format_args!("reason=second_run"));
    }
    if let Err(reason) = route_look_here() {
        stop(format_args!("reason={reason}"));
    }
    // SAFETY: SITE-ARM-090: This is the only run and no processor is called yet, so nobody reads
    // this. The lifetime is longer than the borrow in name only: everybody who is
    // called leaves before this function returns, no thread is left that could go
    // on later, and then the borrow is gone from here.
    unsafe {
        *STAGE.0.get() = Some(core::mem::transmute::<&dyn Hooks, &'static dyn Hooks>(
            threads,
        ));
    }
    // It takes part like the others, but nobody has to wait for it.
    own.processor.seat.wait();
    own.processor.seat.call();
    let mut called: u128 = 0;
    for cpu in (0..PARTS.len()).filter(|cpu| online >> cpu & 1 != 0) {
        if PARTS[cpu].processor.seat.call() {
            called |= 1 << cpu;
            interrupt(cpu);
        }
    }
    threads.take_part();
    be_quiet();
    let left = || {
        let others = PARTS.iter().enumerate();
        let left =
            others.filter(|(cpu, part)| called >> cpu & 1 != 0 && part.processor.seat.has_left());
        left.count()
    };
    if !patience().until(|| left() == called.count_ones() as usize, || left() as u64) {
        stop(format_args!(
            "reason=not_left called={called:#x} left={}",
            left()
        ));
    }
    if let Some(stack) = SAVED.iter().position(|saved| !saved.is_empty()) {
        stop(format_args!("reason=not_ended stack={stack}"));
    }
    own.processor.seat.leave();
    end_look_here();
    // SAFETY: SITE-ARM-091: Everybody has left, so nobody reads this.
    unsafe {
        *STAGE.0.get() = None;
    }
    RUNS.store(false, Ordering::Release);
}

/// Nothing may go on: say why and switch the machine off. If several processors come
/// here, the first one does.
pub fn stop(why: core::fmt::Arguments<'_>) -> ! {
    /// The processor that says it, plus one.
    static SAYS: AtomicUsize = AtomicUsize::new(0);
    Interrupts.save_and_mask();
    let mut line = MarkerBuf::<256>::sized();
    let cpu = cpu();
    let made = writeln!(line, "FOS_SCHED:threads arch=aarch64 cpu={cpu} {why} fail").is_ok();
    let first = SAYS.compare_exchange(0, cpu + 1, Ordering::AcqRel, Ordering::Acquire);
    // A thread's stack can end in here. The fault comes back on the boot stack, and
    // then the same processor says why once more.
    if first.is_ok() || first == Err(cpu + 1) {
        if first.is_err() {
            pl011_write_str("\n");
        }
        if made {
            pl011_write_str(line.as_str());
        }
        psci_system_off();
    }
    loop {
        core::hint::spin_loop();
    }
}
