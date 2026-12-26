//! aarch64 `ESR_EL1` exception syndrome decoding and fault-fixup lookup (`fos-hoi`, §6.6).
//! 100% safe Rust.

pub const EC_SVC64: u8 = 0x15;
pub const EC_INSTRUCTION_ABORT_LOWER_EL: u8 = 0x20;
pub const EC_DATA_ABORT_LOWER_EL: u8 = 0x24;
pub const EC_DATA_ABORT_SAME_EL: u8 = 0x25;
pub const EC_BRK64: u8 = 0x3C;
pub const EC_WATCHPOINT_LOWER_EL: u8 = 0x34;

use crate::mmu::LOADED;
use fos_frame_api::mmu::TaskLoss;
use fos_frame_api::space::{Access, Stop};
use fos_frame_api::trap::{
    AddrWidth, Arm64UserContext, CallReport, DebugRegs, Isa, LoadedContext, LoadedImage,
    LoadedStop, THREAD_YIELD_ID, TICK_NS, UserReturnPlan, UserStep, linux_exit_status,
    linux_is_yield, loaded_call_resumes,
};

/// `ESR_EL1` for A64 `SVC #0` from EL0: EC 0x15, IL=1, no immediate.
pub const SVC_SYNDROME: u64 = 0x5600_0000;
/// What `fos_el0_irq` puts in `ESR_EL1` at the end of a Linux program's turn
/// (`fos-3k4gv`): EC 0x3F, which no exception to EL1 has.
pub const TICK_SYNDROME: u64 = 0x3f << 26;
/// What `fos_el0_refused` puts there when the processor refused the way back
/// to the program itself (`fos-10ij`): EC 0x3E, which no exception has
/// either. Nothing of the program ran, and no step accepts it.
pub const REFUSED_RETURN: u64 = 0x3e << 26;
/// `SPSR_EL1` values with which `ERET` at EL1 is illegal, interrupts masked:
/// EL0 with an SP of its own, a mode with bit 1 set, EL2 and EL3. The
/// processor stays at EL1 and sets `PSTATE.IL`.
/// `Arm64UserContext::validate` lets none of them through.
pub const BROKEN_RETURNS: [u64; 6] = [0x3c1, 0x3c2, 0x3c6, 0x3c8, 0x3c9, 0x3cd];
/// The only `SPSR_EL1` bits EL0 code may change: the condition flags.
const NZCV: u64 = 0xf000_0000;
/// `PSTATE.BTYPE`: an indirect branch to a gateway stub (`BLR`) leaves its
/// branch type here on a processor with BTI. The program does not keep it
/// across the call; the resume clears it, as the next instruction would.
const BTYPE: u64 = 0b11 << 10;
const INSN: u64 = 4;

#[derive(Clone, Copy, Debug)]
pub struct UserImage {
    pub program: u64,
    pub gateway: u64,
    pub stack: u64,
    pub info: u64,
    pub boot_file: bool,
}

/// One EL0 stop: where it trapped, `SPSR_EL1`, `ESR_EL1`, `FAR_EL1`, X0 and
/// X1 as the call operands, then X0..X30 in order (`fos-jotdz`).
#[derive(Clone, Copy, Debug)]
pub struct UserTrap {
    pub pc: u64,
    pub sp: u64,
    pub status: u64,
    pub syndrome: u64,
    pub far: u64,
    pub value: u64,
    pub mask: u64,
    pub regs: [u64; 31],
}

/// What a loaded program keeps across its calls besides the integer registers
/// (`fos-lsuqz`), at the offsets `fos_el0_enter` and `fos_el0_sync` use: its
/// thread pointer TPIDR_EL0, FPCR, FPSR and, from byte 32, Q0..Q31. Its
/// watchpoints (`fos-zpsb`) and its keys (`fos-vggb`) follow, which
/// `enter_el0` installs.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct ThreadState {
    tpidr_el0: u64,
    fpcr: u64,
    fpsr: u64,
    reserved: u64,
    q: [[u64; 2]; 32],
    watch: DebugRegs,
    keys: PointerKeys,
}

impl ThreadState {
    /// How every program starts.
    pub const FRESH: Self = Self {
        tpidr_el0: 0,
        fpcr: 0,
        fpsr: 0,
        reserved: 0,
        q: [[0; 2]; 32],
        watch: DebugRegs::empty(false),
        keys: PointerKeys([0; PointerKeys::WORDS]),
    };

    /// How a program starts that has `keys` for itself. A fork and a thread
    /// copy the whole state, and with it the keys that signed their stack.
    pub const fn fresh(keys: PointerKeys) -> Self {
        Self {
            keys,
            ..Self::FRESH
        }
    }

    pub const fn keys(&self) -> &PointerKeys {
        &self.keys
    }

    pub const fn thread_pointer(&self) -> u64 {
        self.tpidr_el0
    }

    /// The new task's TPIDR_EL0. EL0 may itself put any word here.
    pub fn set_thread_pointer(&mut self, value: u64) {
        self.tpidr_el0 = value;
    }

    pub const fn watch(&self) -> &DebugRegs {
        &self.watch
    }

    /// Watch the eight bytes at `addr` in one of [`WATCH_SLOTS`] slots, or
    /// return false and change nothing. Only an aligned address of the loaded
    /// program's window is taken, the only one where a program has memory.
    pub fn set_watch(&mut self, slot: usize, addr: u64) -> bool {
        slot < WATCH_SLOTS
            && addr.is_multiple_of(8)
            && LOADED.range().contains(&addr)
            && (self.watch)
                .set_watchpoint(slot, addr, AddrWidth::Bits48)
                .is_ok()
    }
}

/// The five keys with which a processor signs and checks a program's pointers
/// (`fos-vggb`), in the order of their registers: APIAKey, APIBKey, APDAKey,
/// APDBKey and APGAKey, each with its low word first. No program can read
/// them, and `Debug` does not show them.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[repr(C)]
pub struct PointerKeys([u64; Self::WORDS]);

impl PointerKeys {
    pub const WORDS: usize = 10;

    /// The keys of the `draw`-th program to start, from this boot's `seed`:
    /// each word comes from the whole seed, the draw and its own place.
    pub fn draw(seed: &[u64; 4], draw: u64) -> Self {
        Self(core::array::from_fn(|place| {
            let start = draw
                .wrapping_mul(Self::WORDS as u64)
                .wrapping_add(place as u64);
            // Scrambled first, or a bit of the seed would only swap two starts.
            let start = scramble(start);
            seed.iter().fold(start, |word, &part| scramble(word ^ part))
        }))
    }

    pub const fn words(&self) -> &[u64; Self::WORDS] {
        &self.0
    }

    /// What the registers hold if the installation of these keys ends after
    /// `cut` words, with `before` in them.
    pub fn cut(&self, cut: usize, before: &Self) -> Self {
        Self(core::array::from_fn(|n| {
            if n < cut { self.0[n] } else { before.0[n] }
        }))
    }

    /// These keys with one bit of word `n` changed.
    pub fn changed(mut self, n: usize) -> Self {
        self.0[n] ^= 1 << (7 * n % 64);
        self
    }
}

impl core::fmt::Debug for PointerKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PointerKeys(..)")
    }
}

/// The finalizer of SplitMix64, a bijection.
const fn scramble(word: u64) -> u64 {
    let word = word.wrapping_add(0x9e37_79b9_7f4a_7c15);
    let word = (word ^ (word >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    let word = (word ^ (word >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    word ^ (word >> 31)
}

/// Whether a processor with these `ID_AA64ISAR1_EL1` and `ID_AA64ISAR2_EL1`
/// signs addresses (APA, API or APA3) and other words too (GPA, GPI or GPA3).
/// One that does half of it counts as one that does none.
pub const fn signs_pointers(isar1: u64, isar2: u64) -> bool {
    let address = isar1 >> 4 & 0xff | isar2 >> 12 & 0xf;
    let generic = isar1 >> 24 & 0xff | isar2 >> 8 & 0xf;
    address != 0 && generic != 0
}

/// `SCTLR_EL1.{EnIA, EnIB, EnDA, EnDB}`: without them the instructions that
/// sign an address leave it as it is.
pub const SIGN_ADDRESSES: u64 = 1 << 31 | 1 << 30 | 1 << 27 | 1 << 13;

/// What the probe of the keys found (`fos-vggb`): how often a task still had
/// all its keys after the installation of the other's was cut short, and how
/// often it noticed one changed word of its own.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct KeyReport {
    /// Whether this processor signs pointers. Without that there is no key.
    signs: bool,
    cuts: u32,
    kept: u32,
    changed: u32,
    caught: u32,
    /// The first miss, a cut if true and a changed word if not, its number
    /// and what the task said.
    first: Option<(bool, u32, Option<TaskLoss>)>,
}

impl KeyReport {
    pub const fn new(signs: bool) -> Self {
        Self {
            signs,
            cuts: 0,
            kept: 0,
            changed: 0,
            caught: 0,
            first: None,
        }
    }

    /// What a task lost after a cut.
    pub fn cut(&mut self, lost: Option<TaskLoss>) {
        if lost.is_none() {
            self.kept += 1;
        } else {
            self.first = self.first.or(Some((true, self.cuts, lost)));
        }
        self.cuts += 1;
    }

    /// What a task with one changed word lost.
    pub fn changed(&mut self, lost: Option<TaskLoss>) {
        if lost == Some(TaskLoss::Keys) {
            self.caught += 1;
        } else {
            self.first = self.first.or(Some((false, self.changed, lost)));
        }
        self.changed += 1;
    }

    /// Two tasks after a cut at every place, and each word changed once.
    pub fn passed(&self) -> bool {
        let words = PointerKeys::WORDS as u32;
        let expected = if self.signs {
            (2 * (words + 1), words)
        } else {
            (0, 0)
        };
        self.first.is_none() && (self.cuts, self.changed) == expected
    }
}

impl core::fmt::Display for KeyReport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "signs={} cuts={} kept={} changed={} caught={} first=",
            u32::from(self.signs),
            self.cuts,
            self.kept,
            self.changed,
            self.caught
        )?;
        match self.first {
            None => f.write_str("none")?,
            Some((cut, n, lost)) => write!(
                f,
                "{}:{n}:{}",
                if cut { "cut" } else { "changed" },
                lost.map_or("nothing", TaskLoss::name)
            )?,
        }
        f.write_str(if self.passed() { " ok" } else { " fail" })
    }
}

/// The watchpoints that every processor has at least.
pub const WATCH_SLOTS: usize = 2;

/// `DBGWCR<slot>_EL1` for `watch`: a slot in use traps EL0's reads and writes
/// of its eight bytes, and none of EL1's.
pub fn watch_control(watch: &DebugRegs, slot: usize) -> u64 {
    if watch.active_mask >> slot & 1 != 0 {
        0xFF << 5 | 0b11 << 3 | 0b10 << 1 | 1
    } else {
        0
    }
}

/// The bits of FPCR and FPSR that EL0 can set on this kernel, which lets it
/// use no SVE or SME: the rest read as zero.
const FPCR_USER: u32 = 0x07C8_9F00;
const FPSR_USER: u32 = 0xF800_009F;

impl ThreadState {
    /// The floating-point registers as [`LoadedContext`] has them.
    fn fp(&self) -> [u8; LoadedContext::FP] {
        let mut fp = [0; LoadedContext::FP];
        for (out, half) in fp
            .as_chunks_mut::<8>()
            .0
            .iter_mut()
            .zip(self.q.as_flattened())
        {
            *out = half.to_le_bytes();
        }
        fp[512..516].copy_from_slice(&(self.fpsr as u32).to_le_bytes());
        fp[516..].copy_from_slice(&(self.fpcr as u32).to_le_bytes());
        fp
    }

    fn set_fp(&mut self, fp: &[u8; LoadedContext::FP]) {
        let halves = fp.as_chunks::<8>().0;
        for (half, bytes) in self.q.as_flattened_mut().iter_mut().zip(halves) {
            *half = u64::from_le_bytes(*bytes);
        }
        let word = |at: usize| u32::from_le_bytes([fp[at], fp[at + 1], fp[at + 2], fp[at + 3]]);
        self.fpsr = u64::from(word(512) & FPSR_USER);
        self.fpcr = u64::from(word(516) & FPCR_USER);
    }
}

const _: () = assert!(
    core::mem::offset_of!(ThreadState, fpsr) == 16
        && core::mem::offset_of!(ThreadState, q) == 32
        && core::mem::offset_of!(ThreadState, watch) == 544
);

/// One of the two tasks that move between processors (`fos-zpsb`). It has a
/// page of code and no memory it can write, so what it knows is in registers.
/// They hold one sequence of numbers, [`TaskState::STEP`] apart: X0, the
/// registers from X3 to X28, SP, then V1 to V31 with two numbers each. The task
/// checks all of them against X0, adds one to each, and starts again. X30 holds
/// the word that its TPIDR_EL0 leads to, and X29 what its five keys make of
/// that word and TPIDR_EL0 (`fos-vggb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskState {
    pub regs: [u64; 31],
    pub sp: u64,
    pub pc: u64,
    pub flags: u64,
    pub thread: ThreadState,
}

impl TaskState {
    /// The task's page, and in it the entry that reads the watched word, the
    /// loop, and the tasks' words: the one for X30, the watched one, and the
    /// address of the other task's watched one.
    pub const PAGE: u64 = LOADED.base;
    pub const LOOP: u64 = 16;
    pub const WORDS: u64 = 2048;
    pub const WORDS_BYTES: u64 = 64;
    pub const WATCHED: u64 = 8;
    /// An immediate of `ADD`, shifted by 12.
    pub const STEP: u64 = 0x101 << 12;
    /// The tasks' words for X30.
    pub const WORD: [u64; 2] = [0x7A5C_0000_0000_0001, 0x7A5C_0000_0000_0002];
    /// Where the two sequences start.
    const FIRST: [u64; 2] = [0x1100_0000_0000, 0x2200_0000_0000];
    /// One task rounds up and the other down, and each has seen another
    /// exception. Their instructions change neither register.
    const FPCR: [u64; 2] = [0b01 << 22, 0b10 << 22];
    const FPSR: [u64; 2] = [1, 1 << 4];
    /// The register that holds what the task's keys make, the upper half of a
    /// word, or [`Self::UNSIGNED`] on a processor without keys.
    pub const SIGNED: usize = 29;
    pub const UNSIGNED: u64 = 1;
    /// What the tasks' keys are drawn from. They are the same on every boot.
    const KEYS: [u64; 4] = [1, 2, 3, 4];

    pub const EMPTY: Self = Self {
        regs: [0; 31],
        sp: 0,
        pc: 0,
        flags: 0,
        thread: ThreadState::FRESH,
    };

    /// Start `task`, 0 or 1, at its loop.
    #[inline(never)]
    pub fn reset(&mut self, task: usize) {
        *self = Self::EMPTY;
        let mut value = Self::FIRST[task];
        self.regs[0] = value;
        let mut next = || {
            value += Self::STEP;
            value
        };
        self.regs[3..29].fill_with(&mut next);
        self.sp = next();
        self.regs[Self::SIGNED] = Self::UNSIGNED;
        self.regs[30] = Self::WORD[task];
        self.pc = Self::PAGE + Self::LOOP;
        // V0 is the task's scratch register, as X1 and X2 are.
        self.thread.q.as_flattened_mut()[2..].fill_with(&mut next);
        self.thread.fpcr = Self::FPCR[task];
        self.thread.fpsr = Self::FPSR[task];
        let words = Self::words(task);
        self.thread.tpidr_el0 = words;
        // The address is in the window: it is not refused.
        self.thread.set_watch(task, words + Self::WATCHED);
        self.thread.keys = PointerKeys::draw(&Self::KEYS, task as u64);
    }

    /// Have the task compare what its keys make with nothing, so that its
    /// first check fails and says what they do make.
    pub fn unsign(&mut self) {
        self.regs[Self::SIGNED] = 0;
    }

    /// Take that from the `trap` of the failed check. False, changing nothing,
    /// if it was another trap or no signature.
    pub fn sign(&mut self, trap: &UserTrap) -> bool {
        let signed = trap.regs[1];
        let named = trap.syndrome & 0xFFFF == TaskLoss::Keys as u64;
        let fine = exception_class(trap) == EC_BRK64 && named;
        if !fine || signed == 0 || signed & 0xFFFF_FFFF != 0 {
            return false;
        }
        self.regs[Self::SIGNED] = signed;
        true
    }

    /// Change one bit of word `n` of the task's keys.
    pub fn change_key(&mut self, n: usize) {
        self.thread.keys = self.thread.keys.changed(n);
    }

    /// Where the words of `task` are.
    pub const fn words(task: usize) -> u64 {
        Self::PAGE + Self::WORDS + task as u64 * Self::WORDS_BYTES
    }

    /// Start `task` again with what the other task starts with, of one kind, so
    /// that its first check for that names the loss. Where a turn ended in the
    /// middle of a round, another check may come first and name something else.
    #[inline(never)]
    pub fn damage(&mut self, task: usize, loss: TaskLoss) {
        let signed = self.regs[Self::SIGNED];
        self.reset(task);
        self.regs[Self::SIGNED] = signed;
        let mut other = Self::EMPTY;
        other.reset(1 - task);
        let (to, from) = (&mut self.thread, &other.thread);
        match loss {
            // One register: all of them would only be another task's.
            TaskLoss::Integer => self.regs[28] = other.regs[28],
            TaskLoss::Vector => to.q[1..].copy_from_slice(&from.q[1..]),
            TaskLoss::Control => (to.fpcr, to.fpsr) = (from.fpcr, from.fpsr),
            TaskLoss::ThreadPointer => to.tpidr_el0 = from.tpidr_el0,
            TaskLoss::Watchpoint => to.watch = from.watch,
            TaskLoss::Keys => to.keys = from.keys,
            TaskLoss::X87 | TaskLoss::Stalled | TaskLoss::Trap => {}
        }
    }

    /// How often the task checked its registers, from an arbitrary start.
    pub const fn count(&self) -> u64 {
        self.regs[0]
    }

    /// Go on where the task stopped. As after any tick, its SP is no address.
    pub fn plan(&self) -> Option<EntryPlan> {
        Some(EntryPlan {
            sp: self.sp,
            flags: self.flags,
            ..eret_plan(self.pc, 0, &self.regs)?
        })
    }

    /// Read the watched word instead, which must trap.
    pub fn watch_plan(&self) -> Option<EntryPlan> {
        Some(EntryPlan {
            sp: self.sp,
            flags: self.flags,
            ..eret_plan(Self::PAGE, 0, &self.regs)?
        })
    }

    /// Whether `trap` is the watchpoint of `task`, at its own word.
    pub fn watched(task: usize, trap: &UserTrap) -> bool {
        exception_class(trap) == EC_WATCHPOINT_LOWER_EL
            && trap.far == Self::words(task) + Self::WATCHED
    }

    /// What the end of an entry of `task` says it lost. At the end of its turn
    /// the task keeps its registers from `trap`. A check that fails ends in a
    /// `BRK` that names the loss. It reads only through its thread pointer, so
    /// a read that faults has lost that.
    pub fn after(&mut self, task: usize, trap: &UserTrap) -> Option<TaskLoss> {
        if trap.syndrome != TICK_SYNDROME {
            let named = TaskLoss::from_code((trap.syndrome & 0xFFFF) as u32);
            return Some(match exception_class(trap) {
                EC_WATCHPOINT_LOWER_EL => TaskLoss::Watchpoint,
                EC_DATA_ABORT_LOWER_EL => TaskLoss::ThreadPointer,
                EC_BRK64 => named.unwrap_or(TaskLoss::Trap),
                _ => TaskLoss::Trap,
            });
        }
        self.regs = trap.regs;
        self.sp = trap.sp;
        self.pc = trap.pc;
        self.flags = trap.status & NZCV;
        let control = (self.thread.fpcr, self.thread.fpsr);
        (control != (Self::FPCR[task], Self::FPSR[task])).then_some(TaskLoss::Control)
    }
}

const fn exception_class(trap: &UserTrap) -> u8 {
    (trap.syndrome >> 26 & 0x3F) as u8
}

/// One checked `ERET` to EL0t: user PC, `SP_EL0` and `SPSR_EL1`, with X0..X30
/// loaded from the registers handed with it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryPlan {
    pub pc: u64,
    pub sp: u64,
    pub flags: u64,
}

fn eret_plan(pc: u64, sp: u64, regs: &[u64; 31]) -> Option<EntryPlan> {
    let context = Arm64UserContext {
        elr_el1: pc,
        sp_el0: sp,
        spsr_el1: 0,
        tpidr_el0: 0,
        x: *regs,
    };
    let flags = context.spsr_el1;
    (context.validate(AddrWidth::Bits48) == Ok(UserReturnPlan::Eret)).then_some(EntryPlan {
        pc,
        sp,
        flags,
    })
}

/// A program of an address space between two stays (`fos-gmu0o.3.3`): all that it has in registers.
#[derive(Clone, Debug)]
pub struct Program {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    flags: u64,
    thread: ThreadState,
}

impl Program {
    /// One that begins at `pc` with these arguments, where the ABI has them, and no stack. It signs
    /// its pointers with `keys`.
    pub fn new(pc: u64, args: [u64; 3], keys: PointerKeys) -> Self {
        let mut regs = [0; 31];
        regs[..3].copy_from_slice(&args);
        Self {
            regs,
            sp: 0,
            pc,
            flags: 0,
            thread: ThreadState::fresh(keys),
        }
    }

    /// The way into it. `None` if its next instruction is at no address that a program can have. Its
    /// stack pointer can be anything. Only the program uses it, and faults if that cannot be.
    pub fn plan(&self) -> Option<EntryPlan> {
        Some(EntryPlan {
            sp: self.sp,
            flags: self.flags & NZCV,
            ..eret_plan(self.pc, 0, &self.regs)?
        })
    }

    pub fn registers(&mut self) -> (&[u64; 31], &mut ThreadState) {
        (&self.regs, &mut self.thread)
    }

    /// Keep what the program left, and say why it stopped.
    pub fn stopped(&mut self, trap: &UserTrap) -> Stop {
        self.regs = trap.regs;
        self.sp = trap.sp;
        self.pc = trap.pc;
        self.flags = trap.status;
        let address = trap.far;
        match trap.syndrome {
            SVC_SYNDROME => Stop::Call,
            TICK_SYNDROME => Stop::Turn,
            other => page_access(trap).map_or(Stop::Refused(other), |access| Stop::Fault {
                address,
                access,
            }),
        }
    }

    /// The result that a call of the page of code has.
    pub const fn result(&self) -> u64 {
        self.regs[0]
    }
}

/// What a program did at the address of an abort. `None` if it was no such exception, or if it came
/// from anything but an entry that is not there, that has no access flag or that forbids it.
const fn page_access(trap: &UserTrap) -> Option<Access> {
    const WRITE: u64 = 1 << 6;
    /// An instruction for the caches. It needs what a read needs, but `WRITE` is set for it too.
    const CACHE: u64 = 1 << 8;
    const NO_ADDRESS: u64 = 1 << 10;
    // The status without its two bits for the level.
    if !matches!(trap.syndrome >> 2 & 0xF, 1..=3) || trap.syndrome & NO_ADDRESS != 0 {
        return None;
    }
    match exception_class(trap) {
        EC_INSTRUCTION_ABORT_LOWER_EL => Some(Access::Execute),
        EC_DATA_ABORT_LOWER_EL if trap.syndrome & (WRITE | CACHE) == WRITE => Some(Access::Write),
        EC_DATA_ABORT_LOWER_EL => Some(Access::Read),
        _ => None,
    }
}

/// The timer ticks that last one [`TICK_NS`] at `frequency` ticks a second.
pub const fn tick_count(frequency: u64) -> u64 {
    let ticks = frequency.div_ceil(1_000_000_000 / TICK_NS);
    if ticks == 0 { 1 } else { ticks }
}

/// The first entry of a loaded program (`fos-jotdz`): its entry and initial
/// SP. Under `Native`, every register is zero except X0 (call gateway), X1
/// (initial capability handle) and X2 (bootstrap service channel). Under
/// `Linux`, all 31 GPRs start zeroed (`FOS-INV-11`).
pub fn loaded_start(image: &LoadedImage) -> Option<(EntryPlan, [u64; 31])> {
    let mut regs = [0; 31];
    if !image.is_linux() {
        regs[0] = image.gateway;
        regs[1] = image.initial_handle;
        regs[2] = image.service_handle;
    }
    Some((eret_plan(image.entry, image.sp, &regs)?, regs))
}

/// What a loaded program's call from its own page is taken for, wherever its
/// call gateway lies (`fos-91zi`). The call returns to `after`.
pub fn stray_calls(image: &LoadedImage, trap: &UserTrap, after: u64) -> CallReport {
    let refused = LoadedStop::Refused {
        pc: trap.pc,
        syndrome: trap.syndrome,
    };
    image.judge_calls(after - INSN, refused, |image| loaded_stop(image, trap, 0))
}

/// The return from an accepted `thread_yield`: `ERET` to the `RET` after the
/// stub with every saved register and a zero result in X0.
pub fn loaded_resume(image: &LoadedImage, trap: &UserTrap) -> Option<(EntryPlan, [u64; 31])> {
    if !matches!(
        loaded_stop(image, trap, 0),
        LoadedStop::Call {
            id: THREAD_YIELD_ID,
            ..
        }
    ) {
        return None;
    }
    let mut regs = trap.regs;
    regs[0] = 0;
    Some((eret_plan(trap.pc, trap.sp, &regs)?, regs))
}

/// The return from an accepted capability handle call (`HANDLE_CLOSE_ID`,
/// `HANDLE_DUPLICATE_ID`, `HANDLE_REPLACE_ID`): `ERET` to the `RET` after the
/// stub with `(value, status)` in `(X0, X1)` and every other saved register
/// preserved.
pub fn loaded_resume_call(
    image: &LoadedImage,
    trap: &UserTrap,
    value: u64,
    status: u64,
) -> Option<(EntryPlan, [u64; 31])> {
    if !matches!(
        loaded_stop(image, trap, 0),
        LoadedStop::Call { id, .. } if id != THREAD_YIELD_ID && loaded_call_resumes(id)
    ) {
        return None;
    }
    let mut regs = trap.regs;
    regs[0] = value;
    regs[1] = status;
    Some((eret_plan(trap.pc, trap.sp, &regs)?, regs))
}

/// The return from an accepted `Personality::Linux` `SVC #0`: `ERET` to the
/// instruction after `SVC #0` with `ret` in `X0` and `X1..X30` preserved.
/// `stop` is what [`loaded_stop`] said of `trap` then. The call itself can
/// have taken its own page away since, and it returns all the same
/// (`fos-2fzdm`).
pub fn loaded_resume_linux(
    stop: &LoadedStop,
    trap: &UserTrap,
    ret: u64,
) -> Option<(EntryPlan, [u64; 31])> {
    if !matches!(
        stop,
        LoadedStop::LinuxSyscall {
            exit_status: None,
            ..
        }
    ) {
        return None;
    }
    let mut regs = trap.regs;
    regs[0] = ret;
    Some((eret_plan(trap.pc, trap.sp, &regs)?, regs))
}

/// The return from a tick (`fos-3k4gv`): `ERET` to the instruction the program
/// was at, with every register and the condition flags as they were. `ERET`
/// takes `SP_EL0` as it is and only EL0 ever uses it, so a program that keeps
/// something other than its stack there faults when it uses it, or not at all.
pub fn loaded_after_tick(image: &LoadedImage, trap: &UserTrap) -> Option<(EntryPlan, [u64; 31])> {
    if loaded_stop(image, trap, 0) != LoadedStop::Tick {
        return None;
    }
    let plan = EntryPlan {
        sp: trap.sp,
        flags: trap.status & NZCV,
        ..eret_plan(trap.pc, 0, &trap.regs)?
    };
    Some((plan, trap.regs))
}

/// The registers of a program that stopped with `trap` and left `thread`.
pub fn loaded_context(trap: &UserTrap, thread: &ThreadState) -> LoadedContext {
    LoadedContext {
        pc: trap.pc,
        sp: trap.sp,
        flags: trap.status,
        regs: trap.regs,
        fp: thread.fp(),
    }
}

/// The entry of a Linux program with every register from `context`, its
/// floating-point ones through `thread` (`fos-m9w0`), and the condition flags.
/// `None` changes nothing: its next instruction or its stack is no address of
/// a program's.
pub fn loaded_resume_at(
    image: &LoadedImage,
    at: &LoadedContext,
    thread: &mut ThreadState,
) -> Option<(EntryPlan, [u64; 31])> {
    let plan = eret_plan(at.pc, at.sp, &at.regs).filter(|_| image.is_linux())?;
    thread.set_fp(&at.fp);
    let flags = at.flags & NZCV;
    Some((EntryPlan { flags, ..plan }, at.regs))
}

/// Classify the trap that ended a loaded entry. Under `Native`, only `SVC #0`
/// at an exact call-gateway stub from EL0t is a call. Under `Linux`, `SVC #0`
/// from a mapped `ReadExecute` image page routes to Graft with AAPCS64 Linux
/// registers (`X8` nr; `X0..X5` args), and the end of its turn may find it at
/// any instruction. Anything else stops the program, and so does a stack
/// pointer at a call that no resume takes.
pub fn loaded_stop(image: &LoadedImage, trap: &UserTrap, root: u64) -> LoadedStop {
    let valid_svc = trap.syndrome == SVC_SYNDROME && trap.status & !(NZCV | BTYPE) == 0;
    if image.is_linux() {
        if trap.syndrome == TICK_SYNDROME && eret_plan(trap.pc, 0, &trap.regs).is_some() {
            return LoadedStop::Tick;
        }
        let site = (valid_svc && eret_plan(trap.pc, trap.sp, &trap.regs).is_some())
            .then(|| trap.pc.checked_sub(INSN))
            .flatten()
            .filter(|&site| image.exec_contains(site));
        return match site {
            Some(instruction) => {
                let nr = trap.regs[8];
                let args = [
                    trap.regs[0],
                    trap.regs[1],
                    trap.regs[2],
                    trap.regs[3],
                    trap.regs[4],
                    trap.regs[5],
                ];
                LoadedStop::LinuxSyscall {
                    root,
                    instruction,
                    nr,
                    args,
                    exit_status: linux_exit_status(Isa::Aarch64, nr, args[0]),
                    is_yield: linux_is_yield(Isa::Aarch64, nr),
                }
            }
            None => LoadedStop::Refused {
                pc: trap.pc,
                syndrome: trap.syndrome,
            },
        };
    }
    let call = valid_svc
        .then(|| trap.pc.checked_sub(INSN))
        .flatten()
        .and_then(|site| image.call_at(site).map(|id| (site, id)))
        .filter(|&(_, id)| {
            !loaded_call_resumes(id) || eret_plan(trap.pc, trap.sp, &trap.regs).is_some()
        });
    match call {
        Some((instruction, id)) => LoadedStop::Call {
            root,
            id,
            instruction,
            argument: trap.value,
            mask: trap.mask,
            args: [trap.regs[2], trap.regs[3], trap.regs[4], trap.regs[5]],
        },
        None => LoadedStop::Refused {
            pc: trap.pc,
            syndrome: trap.syndrome,
        },
    }
}

/// Whether the CPU refused an access to a page that `image` does not have but
/// the root does (`fos-gmu0o.3.3`). The lower half of a program's root has the
/// program's own pages only, so then the processor was on another root.
pub fn met_foreign_page(image: &LoadedImage, trap: &UserTrap) -> bool {
    const ABORTS: [u8; 2] = [EC_INSTRUCTION_ABORT_LOWER_EL, EC_DATA_ABORT_LOWER_EL];
    /// A permission fault, at whatever level.
    const PERMISSION: u64 = 0b0011;
    let gateway = image.gateway..image.gateway.saturating_add(4096);
    let own = image.access(trap.far).is_some() || image.gateway != 0 && gateway.contains(&trap.far);
    ABORTS.contains(&exception_class(trap))
        && trap.syndrome >> 2 & 0xF == PERMISSION
        && trap.far < 1 << 48
        && !own
}

impl UserImage {
    pub fn valid(self) -> bool {
        fos_frame_mm::BootPages::valid_user_layout(
            0x4000_0000..0x8000_0000,
            self.info,
            self.program,
            self.gateway,
            self.stack,
        )
    }

    /// ELR points at the faulting load for an abort but past the SVC for a call.
    /// Check the instruction site independently of any supplied call number.
    pub fn accepts(self, step: UserStep, trap: UserTrap) -> bool {
        if !self.valid() || trap.status & !0xf000_0000 != 0 {
            return false;
        }
        let top = self.stack + 4096;
        if step == UserStep::Isolation {
            return trap.pc == self.program
                && trap.sp == top
                && trap.far == self.info
                && trap.value == self.info
                && trap.syndrome == 0x9200_000f; // lower EL, IL=1, read, permission L3
        }
        if step == UserStep::BootFile {
            return self.boot_file
                && trap.pc == self.program + fos_frame_api::trap::FILE_STORE
                && trap.sp == top
                && trap.far == top + 4096
                && trap.value == trap.far
                && trap.syndrome == 0x9200_004f; // lower EL, write, permission L3
        }
        if trap.syndrome != SVC_SYNDROME {
            // A64 SVC #0, IL=1
            return false;
        }
        if !trap
            .pc
            .checked_sub(4)
            .is_some_and(|site| step.accepts_site(self.gateway, site))
        {
            return false;
        }
        step.accepts_operands(top, trap.sp, trap.value, trap.mask)
    }
}

/// Require a same-EL write permission fault at the final page descriptor.
/// Exclude invalid FAR, external abort, cache maintenance and table walks.
pub const fn boot_info_write_fault(info: u64, far: u64, esr: u64) -> bool {
    info == far
        && matches!(
            decode_esr_el1(esr),
            ExceptionClass::DataAbortSameEl {
                dfsc: 15,
                write_not_read: true
            }
        )
        && esr & (0xf << 7) == 0
}

/// Decoded `ESR_EL1` synchronous exception class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExceptionClass {
    Svc64,
    DataAbortSameEl { dfsc: u8, write_not_read: bool },
    Brk64 { imm16: u16 },
    Other(u8),
}

pub const fn decode_esr_el1(esr: u64) -> ExceptionClass {
    let ec = ((esr >> 26) & 0x3F) as u8;
    let iss = (esr & 0x01FF_FFFF) as u32;
    match ec {
        EC_SVC64 => ExceptionClass::Svc64,
        EC_DATA_ABORT_SAME_EL => ExceptionClass::DataAbortSameEl {
            dfsc: (iss & 0x3F) as u8,
            write_not_read: (iss & (1 << 6)) != 0,
        },
        EC_BRK64 => ExceptionClass::Brk64 {
            imm16: (iss & 0xFFFF) as u16,
        },
        other => ExceptionClass::Other(other),
    }
}

/// Check whether `dfsc` represents a Translation Fault (levels 0..3: `0b000100..=0b000111`).
pub const fn is_translation_fault(dfsc: u8) -> bool {
    matches!(dfsc, 0b00_0100..=0b00_0111)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArmFaultFixup {
    pub fault_pc: u64,
    pub recover_pc: u64,
}

/// Validate that an EL1 vector table base address is non-zero and 2048-byte aligned (ARMv8 D1.10.2).
pub const fn is_valid_vbar_el1(vbar: u64) -> bool {
    vbar != 0 && (vbar & 0x7FF) == 0
}

/// Resolve a synchronous exception `ELR_EL1` against a fixup table, verifying 4-byte alignment.
pub fn lookup_fixup(table: &[ArmFaultFixup], elr: u64) -> Option<u64> {
    for entry in table {
        if entry.fault_pc == elr && (entry.recover_pc & 0x3) == 0 && entry.recover_pc != 0 {
            return Some(entry.recover_pc);
        }
    }
    None
}
