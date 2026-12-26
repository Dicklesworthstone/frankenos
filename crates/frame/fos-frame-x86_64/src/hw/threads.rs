//! Kernel threads on x86_64 (`fos-gmu0o.3.2`, `docs/spec/smp.md`, "Kernel
//! threads"): their stacks, the switch between two of them, and the look vectors.
//! Who may be on which stack is decided in [`fos_frame_api::threads`].
//!
//! The kernel is built without vector registers, so a thread has the general
//! registers only.

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt::Write;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use fos_frame_api::threads::{Hooks, Next, Processor, Rate, Saved, SwitchError, guard_of};
use fos_frame_api::trap::TICK_NS;
use fos_frame_mm::{BootFrames, IrqMask, Patience};

use super::{
    AlignedPage, BootCell, CALIBRATED_TICK, HandoffConfig, MSR_X2APIC_EOI, MSR_X2APIC_ICR,
    MSR_X2APIC_ID, MSR_X2APIC_INIT_CNT, MSR_X2APIC_LVT_TIMER, MarkerBuf, PmClock, STUCK_COUNTS,
    USER_CPUS, UserTrap, com1_write_str, counter_sample, halt_once, poweroff_qemu, rdmsr, rdtsc,
    read_x86_clock_serialized, smp, take_pending_irq, user_cpu, wrmsr,
};
use crate::idt::{VECTOR_CALL, VECTOR_LOOK, VECTOR_TICK, VECTOR_TIMER};
use crate::paging::EarlyPageTables;
use crate::user::TICK_SYNDROME;

/// How many threads there can be at a time.
pub const STACKS: usize = 64;
/// The guard page, then four pages for the thread.
const PAGES: usize = 5;

static POOL: BootCell<[AlignedPage; STACKS * PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; STACKS * PAGES]);
static SAVED: [Saved; STACKS] = [const { Saved::empty() }; STACKS];

/// What a processor has of its own here.
struct Part {
    /// The ID of its local APIC, or [`NOWHERE`].
    apic: AtomicU32,
    processor: Processor,
}

/// The processor takes no part yet, so no look vector is raised there. It looks
/// when it does. No local APIC has this ID, which stands for all of them.
const NOWHERE: u32 = u32::MAX;

static PARTS: [Part; 1 + smp::MAX_APS] = [const {
    Part {
        apic: AtomicU32::new(NOWHERE),
        processor: Processor::new(),
    }
}; 1 + smp::MAX_APS];

/// The threads of the run, for the processors that it has called.
struct Stage(UnsafeCell<Option<&'static dyn Hooks>>);

// SAFETY: SITE-X86-082: `run` alone writes, one at a time, while no processor is called. Only a
// called one reads, before its own `Seat::leave`, and `run` waits for that before it
// writes again.
#[allow(unsafe_code)]
unsafe impl Sync for Stage {}

static STAGE: Stage = Stage(UnsafeCell::new(None));
/// Whether there is a run. A second one would take the first one's place.
static RUNS: AtomicBool = AtomicBool::new(false);
/// The rates of the cycle counter and of the local APIC's timer.
static COUNTER: Rate = Rate::new();
static TIMER: Rate = Rate::new();

// SAFETY: `fos_x86_thread_switch` has a word that the caller may write, a mask
// of all ones or zero, and the stack pointer of a stack that `Saved::take` gave to
// this processor and that this same code or `spawn` has saved. It pushes the
// registers that a call keeps, and after the one store that gives the old stack
// away it touches the new one only. A new thread begins in `fos_x86_thread_start`
// on an empty, aligned stack with its number in RBX. `fos_x86_hold` and
// `fos_x86_keep` keep to their own frames. The first one is called with interrupts
// off, lets them in on an ordinary frame of this stack, and turns them off again. The
// second one calls its second argument with the third one, on an aligned stack.
#[allow(unsafe_code)]
mod stubs {
    use super::{fos_x86_thread_main, global_asm};

    // SAFETY: SITE-X86-083: See the comment on this module.
    global_asm!(
        ".text",
        ".global fos_x86_thread_switch",
        "fos_x86_thread_switch:",
        ".irp r,rbp,rbx,r12,r13,r14,r15",
        "push \\r",
        ".endr",
        "mov rax, rsp",
        "and rax, rsi",
        "mov rsp, rdx",
        "mov [rdi], rax",
        ".irp r,r15,r14,r13,r12,rbx,rbp",
        "pop \\r",
        ".endr",
        "ret",
        ".global fos_x86_thread_start",
        "fos_x86_thread_start:",
        "mov rdi, rbx",
        "call {main}",
        "ud2",
        // Every register but RSP and the counter RSI holds a number that follows
        // from the first argument, and goes up for as many turns as the second one
        // says. Interrupts come only while they do. RAX is zero if they still differ
        // by what they differed at first. RDX is the first argument, as RDI and the
        // word on the stack know it.
        ".global fos_x86_hold",
        "fos_x86_hold:",
        ".irp r,rbp,rbx,r12,r13,r14,r15,rsi",
        "push \\r",
        ".endr",
        "lea rax, [rdi + 1]",
        "lea rbx, [rdi + 2]",
        "lea rcx, [rdi + 3]",
        "lea rdx, [rdi + 4]",
        "lea rbp, [rdi + 5]",
        "lea r8, [rdi + 6]",
        "lea r9, [rdi + 7]",
        "lea r10, [rdi + 8]",
        "lea r11, [rdi + 9]",
        "lea r12, [rdi + 10]",
        "lea r13, [rdi + 11]",
        "lea r14, [rdi + 12]",
        "lea r15, [rdi + 13]",
        "sti",
        "2:",
        ".irp r,rdi,rax,rbx,rcx,rdx,rbp,r8,r9,r10,r11,r12,r13,r14,r15",
        "inc \\r",
        ".endr",
        "dec rsi",
        "jnz 2b",
        "cli",
        "sub rax, rdi",
        "xor rax, 1",
        "sub rbx, rdi",
        "xor rbx, 2",
        "or rax, rbx",
        "sub rcx, rdi",
        "xor rcx, 3",
        "or rax, rcx",
        "sub rdx, rdi",
        "xor rdx, 4",
        "or rax, rdx",
        "sub rbp, rdi",
        "xor rbp, 5",
        "or rax, rbp",
        "sub r8, rdi",
        "xor r8, 6",
        "or rax, r8",
        "sub r9, rdi",
        "xor r9, 7",
        "or rax, r9",
        "sub r10, rdi",
        "xor r10, 8",
        "or rax, r10",
        "sub r11, rdi",
        "xor r11, 9",
        "or rax, r11",
        "sub r12, rdi",
        "xor r12, 10",
        "or rax, r12",
        "sub r13, rdi",
        "xor r13, 11",
        "or rax, r13",
        "sub r14, rdi",
        "xor r14, 12",
        "or rax, r14",
        "sub r15, rdi",
        "xor r15, 13",
        "or rax, r15",
        "pop rsi",
        "sub rdi, rsi",
        "mov rdx, rdi",
        ".irp r,r15,r14,r13,r12,rbx,rbp",
        "pop \\r",
        ".endr",
        "ret",
        // The registers that a call keeps hold numbers that follow from the first
        // argument while the second one is called with the third. RAX is zero if they
        // still do afterwards, and RDX is the first argument.
        ".global fos_x86_keep",
        "fos_x86_keep:",
        ".irp r,rbp,rbx,r12,r13,r14,r15,rdi",
        "push \\r",
        ".endr",
        "lea rbx, [rdi + 1]",
        "lea rbp, [rdi + 2]",
        "lea r12, [rdi + 3]",
        "lea r13, [rdi + 4]",
        "lea r14, [rdi + 5]",
        "lea r15, [rdi + 6]",
        "mov rdi, rdx",
        "call rsi",
        "pop rdx",
        "sub rbx, rdx",
        "xor rbx, 1",
        "mov rax, rbx",
        "sub rbp, rdx",
        "xor rbp, 2",
        "or rax, rbp",
        "sub r12, rdx",
        "xor r12, 3",
        "or rax, r12",
        "sub r13, rdx",
        "xor r13, 4",
        "or rax, r13",
        "sub r14, rdx",
        "xor r14, 5",
        "or rax, r14",
        "sub r15, rdx",
        "xor r15, 6",
        "or rax, r15",
        ".irp r,r15,r14,r13,r12,rbx,rbp",
        "pop \\r",
        ".endr",
        "ret",
        main = sym fos_x86_thread_main,
    );
}

/// The answer of `fos_x86_hold` and `fos_x86_keep`.
#[repr(C)]
struct Held {
    differs: u64,
    pattern: u64,
}

// SAFETY: SITE-X86-084: The `global_asm` block above defines these symbols with these
// arguments. What `fos_x86_keep` calls is Rust's again, and it only hands on the argument.
#[allow(unsafe_code, improper_ctypes)]
unsafe extern "sysv64" {
    fn fos_x86_thread_start();
    fn fos_x86_thread_switch(leaves: *const u64, keeps: u64, sp: u64);
    fn fos_x86_hold(pattern: u64, turns: u64) -> Held;
    fn fos_x86_keep(pattern: u64, call: extern "sysv64" fn(&&dyn Fn()), with: &&dyn Fn()) -> Held;
}

/// The number of this processor: zero for the boot processor, and its slot plus
/// one for any other.
pub fn cpu() -> usize {
    let base = USER_CPUS.as_ptr().addr();
    let own = user_cpu().map_or(base, |cpu| core::ptr::from_ref(cpu).addr());
    (own - base) / size_of_val(&USER_CPUS[0])
}

fn here() -> &'static Part {
    &PARTS[cpu()]
}

/// Whether this runs on a thread. Interrupts are masked, or it stays on this processor anyway.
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
    // SAFETY: SITE-X86-085: `run` has written this before it called this processor, and writes
    // again only after it has left.
    unsafe { *STAGE.0.get() }
}

/// Interrupts of the processor that this runs on.
pub struct Interrupts;

impl IrqMask for Interrupts {
    #[allow(unsafe_code)]
    fn save_and_mask(&self) -> bool {
        let was = self.is_masked();
        // SAFETY: SITE-X86-086: Masking interrupts at ring 0 has no other effect.
        unsafe { asm!("cli", options(nostack)) };
        was
    }

    #[allow(unsafe_code)]
    fn restore(&self, prev_masked: bool) {
        if !prev_masked {
            // SAFETY: SITE-X86-087: All gates are live, and what an interrupt needs for its return
            // lies on the stack, so another one may come inside it. What the section
            // wrote is written, because this is not `nomem`.
            unsafe { asm!("sti", options(nostack)) };
        }
    }

    #[allow(unsafe_code)]
    fn is_masked(&self) -> bool {
        let flags: u64;
        // SAFETY: SITE-X86-088: It reads RFLAGS by way of the present stack.
        unsafe { asm!("pushfq", "pop {}", out(reg) flags, options(preserves_flags)) };
        flags & (1 << 9) == 0
    }
}

/// A look or a call, and a tick that came when no program had a turn: nobody has to do
/// anything about that one. The interrupt is finished at the controller first, because
/// the thread may go on elsewhere before this returns.
pub(super) extern "sysv64" fn fos_x86_look_handler(vector: usize) {
    wrmsr(MSR_X2APIC_EOI, 0);
    // Another processor may wait until this one has forgotten its translations.
    super::spaces::forget_kernel();
    // A processor on its boot stack waits for its call, or is on its way out.
    if vector != VECTOR_TICK
        && here().processor.thread().is_some()
        && let Some(hooks) = hooks()
    {
        hooks.look(vector == VECTOR_CALL);
    }
}

/// A program's turn is over, and interrupts are masked. If a look or a call ended it,
/// the scheduler has not heard of it: the same vector comes here once more and is taken
/// when the kernel lets it in.
pub(super) fn hand_on(turn: &UserTrap) {
    if turn.syndrome == TICK_SYNDROME && turn.far != VECTOR_TICK as u64 {
        let own = rdmsr(MSR_X2APIC_ID) << 32;
        wrmsr(MSR_X2APIC_ICR, own | 0x4000 | turn.far);
    }
}

// SAFETY: SITE-X86-090: The name occurs once. Only the first frame of a thread calls it, with
// the number of the thread's own stack.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_thread_main(stack: usize) -> ! {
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
    // What `fos_x86_thread_switch` takes from the stack: R15 to R12, RBX, RBP and
    // the address where it goes on. The stack is empty and aligned then.
    let start = fos_x86_thread_start as *const () as usize as u64;
    let words = [0, 0, 0, 0, stack as u64, 0, start];
    let sp = top.wrapping_sub(words.len());
    for (at, word) in words.into_iter().enumerate() {
        // SAFETY: SITE-X86-091: The claim made this stack ours, nobody is on it, and the words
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
    // SAFETY: SITE-X86-092: Interrupts are masked, or `leave` had refused. It took the stack at
    // `switch.sp` for this processor, and `spawn` or this same call left its
    // registers there. The word of the present stack is written after the processor
    // has left it, and from then on that stack belongs to whoever takes it.
    unsafe { fos_x86_thread_switch(switch.leaves.word().as_ptr(), switch.keeps(), switch.sp) };
    Ok(())
}

/// Have a processor look, if it has offered itself or runs the others. This one's
/// interrupts are masked, so it stays the same one.
pub fn interrupt(cpu: usize) {
    let Some(part) = PARTS.get(cpu) else { return };
    let apic = part.apic.load(Ordering::Acquire);
    if apic != NOWHERE {
        settle_stores();
        let to = u64::from(apic) << 32;
        let own = cpu == self::cpu();
        let vector = if own { VECTOR_LOOK } else { VECTOR_CALL };
        wrmsr(MSR_X2APIC_ICR, to | 0x4000 | vector as u64);
    }
}

/// Whether [`interrupt`] reaches this processor.
pub(super) fn takes_part(cpu: usize) -> bool {
    PARTS[cpu].apic.load(Ordering::SeqCst) != NOWHERE
}

/// Whoever gets the interrupt that is sent next sees all that is written here so
/// far. The command does not wait for earlier stores in x2APIC mode, and MFENCE
/// alone does not hold it back.
#[allow(unsafe_code)]
pub(super) fn settle_stores() {
    // SAFETY: SITE-X86-093: The two instructions order others and change nothing.
    unsafe { asm!("mfence", "lfence", options(nostack, preserves_flags)) };
}

/// The time that all processors share, in ns.
pub fn now_ns() -> u64 {
    core::sync::atomic::fence(Ordering::SeqCst);
    COUNTER.ns(rdtsc())
}

/// Raise the look vector here in `delay_ns`, or no more.
pub fn look_in(delay_ns: Option<u64>) {
    let count = delay_ns.map_or(0, |delay| TIMER.ticks(delay).min(u32::MAX.into()));
    wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_LOOK as u64);
    wrmsr(MSR_X2APIC_INIT_CNT, count);
}

/// Halt until an interrupt came, masked before and after.
pub fn wait() {
    halt_once();
}

/// Fill the registers from `pattern`, count with them and compare. Interrupts are off
/// before and after, and come only while it counts.
#[allow(unsafe_code)]
pub fn hold(pattern: u64) -> bool {
    const TURNS: u64 = 20_000;
    // SAFETY: SITE-X86-094: It has no memory but its own frame, which it leaves as it was, and it
    // saves the registers that a call keeps. An interrupt keeps all of them.
    let held = unsafe { fos_x86_hold(pattern, TURNS) };
    held.differs == 0 && held.pattern == pattern
}

/// Fill the registers that a call keeps from `pattern`, do `between`, and compare.
/// `between` may come back on another processor.
#[allow(unsafe_code)]
pub fn keep(pattern: u64, between: &dyn Fn()) -> bool {
    #[allow(improper_ctypes_definitions)]
    extern "sysv64" fn call(between: &&dyn Fn()) {
        between();
    }
    // SAFETY: SITE-X86-095: It has no memory but its own frame, it saves the registers that a call
    // keeps, and it calls `call` with the reference that it needs.
    let held = unsafe { fos_x86_keep(pattern, call, &between) };
    held.differs == 0 && held.pattern == pattern
}

/// Unmap the guards, before the tables are in use.
pub(super) fn guard_stacks(tables: &mut EarlyPageTables, root: u64) -> Result<(), &'static str> {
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
    let (first, bytes) = span();
    pool.excludes_boot_span(first, bytes)
        && (0..STACKS as u64).all(|stack| {
            let guard = first + stack * (PAGES * 4096) as u64;
            !mapped(guard, 4096) && mapped(guard + 4096, ((PAGES - 1) * 4096) as u64)
        })
}

/// Where the stacks lie.
pub(super) fn span() -> (u64, u64) {
    let bytes = size_of::<[AlignedPage; STACKS * PAGES]>();
    (POOL.get().expose_provenance() as u64, bytes as u64)
}

/// Stop the machine if the address of a fault lies in the guard below a thread's
/// stack. That thread has used up its stack.
fn stop_at_guard(at: u64) {
    let (first, _) = span();
    if let Some(stack) = guard_of(at, first, PAGES, STACKS) {
        stop(format_args!(
            "attempt=unhandled reason=overflow stack={stack}"
        ));
    }
}

/// The same for a double fault at this stack pointer. Whoever uses up a stack has moved
/// it into the guard first, and the fault finds no room for its frame there.
#[allow(unsafe_code)]
pub(super) fn stop_at_double_fault(rsp: u64) {
    let cr2: u64;
    // SAFETY: SITE-X86-096: Reading CR2 changes nothing. It has the address of the last push that
    // failed, and that one can lie some words below the stack pointer.
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack, preserves_flags)) };
    stop_at_guard(cr2);
    stop_at_guard(rsp.wrapping_sub(8));
}

/// A secondary offers itself for one run after the other.
pub fn serve() -> ! {
    let part = here();
    let own = rdmsr(MSR_X2APIC_ID) as u32;
    // Whoever flushes from now on calls this processor. What came before is forgotten here.
    part.apic.store(own, Ordering::SeqCst);
    super::spaces::forget_kernel();
    let seat = &part.processor.seat;
    loop {
        seat.wait();
        while !seat.is_called() {
            halt_once();
        }
        if let Some(hooks) = hooks() {
            hooks.take_part();
        }
        be_quiet();
        seat.leave();
    }
}

/// No timer runs here any more, and none is pending.
fn be_quiet() {
    look_in(None);
    take_pending_irq();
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
    let patience = Patience::new(read_x86_clock_serialized, STUCK_COUNTS);
    let _all_in_time = patience.until(|| others() >= expected, || others() as u64);
    waiting()
}

/// Measure what [`now_ns`] and [`look_in`] need.
pub(super) fn measure(cfg: &HandoffConfig<'_>) {
    let sample = PmClock::start(cfg).and_then(|mut clock| counter_sample(&mut clock).ok());
    let hz = sample.and_then(|sample| sample.compute_local_hz().ok());
    COUNTER.set(hz.unwrap_or(0));
    let count = u64::from(CALIBRATED_TICK.load(Ordering::Acquire));
    TIMER.set(count * (1_000_000_000 / TICK_NS));
}

/// Whether there is a clock to run threads by.
pub fn has_clock() -> bool {
    COUNTER.is_known() && TIMER.is_known()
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
    let apic = rdmsr(MSR_X2APIC_ID) as u32;
    own.apic.store(apic, Ordering::SeqCst);
    super::spaces::forget_kernel();
    // SAFETY: SITE-X86-097: This is the only run and no processor is called yet, so nobody reads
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
    let patience = Patience::new(read_x86_clock_serialized, STUCK_COUNTS);
    if !patience.until(|| left() == called.count_ones() as usize, || left() as u64) {
        let left = left();
        stop(format_args!(
            "reason=not_left called={called:#x} left={left}"
        ));
    }
    if let Some(stack) = SAVED.iter().position(|saved| !saved.is_empty()) {
        stop(format_args!("reason=not_ended stack={stack}"));
    }
    own.processor.seat.leave();
    own.apic.store(NOWHERE, Ordering::Release);
    // SAFETY: SITE-X86-098: Everybody has left, so nobody reads this.
    unsafe {
        *STAGE.0.get() = None;
    }
    wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_TIMER as u64);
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
    let made = writeln!(line, "FOS_SCHED:threads arch=x86_64 cpu={cpu} {why} fail").is_ok();
    let first = SAYS.compare_exchange(0, cpu + 1, Ordering::AcqRel, Ordering::Acquire);
    // A thread's stack can end in here, because the line is drawn on the screen too.
    // The fault comes back on another stack, and then the same processor says why once
    // more.
    if first.is_ok() || first == Err(cpu + 1) {
        if first.is_err() {
            com1_write_str("\n");
        }
        if made {
            com1_write_str(line.as_str());
        }
        poweroff_qemu();
    }
    loop {
        core::hint::spin_loop();
    }
}
