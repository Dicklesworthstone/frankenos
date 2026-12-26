//! First ring-3 entry and `SYSCALL` return on x86_64 (`FRM.08`, `fos-10ij`, §6.5).
//! 100% safe Rust. The privilege transfers themselves live in `hw`.
//!
//! The contract matches `fos-frame-aarch64::vectors` step for step, so Nucleus
//! drives both guests through one `UserEntry`. The linked image is fixed: a
//! program page and a sealed gateway page (both RX), a zeroed stack page and a
//! read-only control page (both NX). There is no external program input and no
//! user-controlled return address. The fault probes and program launch take
//! `IRETQ`. Only the sealed continuations after yield, duplicate, replace and close
//! use `SYSRET`. `X86UserContext::validate` chooses the transfer on the
//! trusted kernel stack before either instruction runs.

use crate::paging::LOADED;
use fos_frame_api::mmu::TaskLoss;
use fos_frame_api::space::{Access, Stop};
use fos_frame_api::trap::{
    AddrWidth, BAD_HANDLE_RESULT, CallReport, DebugRegs, HANDLE_CLOSE_OFFSET,
    HANDLE_DUPLICATE_OFFSET, HANDLE_REPLACE_OFFSET, Isa, LoadedContext, LoadedImage, LoadedStop,
    THREAD_YIELD_ID, THREAD_YIELD_OFFSET, TICK_NS, UserReturnPlan, X86UserContext,
    is_user_canonical, linux_exit_status, linux_is_yield, loaded_call_resumes,
};
pub use fos_frame_api::trap::{UserEntry, UserStep, UserStop};

/// Kernel and user selectors in the GDT that `hw` installs. `SYSRET` derives
/// user CS and SS from `STAR[63:48]`, so the user data slot precedes user code.
pub const KERNEL_CODE: u16 = 0x08;
pub const KERNEL_DATA: u16 = 0x10;
pub const USER_DATA: u16 = 0x18 | 3;
pub const USER_CODE: u16 = 0x20 | 3;
pub const TSS_SELECTOR: u16 = 0x28;

/// `SYSCALL` loads CS from `STAR[47:32]`. `SYSRET` loads CS from
/// `STAR[63:48] + 16` and SS from `STAR[63:48] + 8`. That field has RPL 3
/// itself, because AMD processors do not add it to SS (`fos-dvffv`): with RPL
/// 0 the next interrupt could not return to the program.
pub const STAR: u64 = ((KERNEL_DATA as u64 | 3) << 48) | ((KERNEL_CODE as u64) << 32);

const RESERVED_1: u64 = 1 << 1;
const TF: u64 = 1 << 8;
const IF: u64 = 1 << 9;
pub(crate) const DF: u64 = 1 << 10;
const IOPL: u64 = 3 << 12;
const NT: u64 = 1 << 14;
const RF: u64 = 1 << 16;
pub(crate) const AC: u64 = 1 << 18;
const ID: u64 = 1 << 21;
/// CF, PF, AF, ZF, SF and OF: the only flags the program itself may change.
pub(crate) const ARITHMETIC: u64 = 0x8d5;
/// Linux programs may legitimately enter `SYSCALL` with `DF` or `ID` set (e.g.
/// `CPUID` probes or string routines); `SYSRET` restores clean `USER_RFLAGS`.
const LINUX_SYSCALL_FLAGS: u64 = ARITHMETIC | DF | ID;

/// `SYSCALL` clears these. Kernel code never runs with a user's IF, TF, DF,
/// AC, NT or IOPL (§6.5; SMAP stays effective until an explicit `STAC`).
pub const FMASK: u64 = TF | IF | DF | IOPL | NT | AC;

/// The RFLAGS a ring-3 entry installs: interrupts on, everything else clear.
pub const USER_RFLAGS: u64 = IF | RESERVED_1;

/// The flags a program goes on with where it did not choose to stop: those its
/// own instructions compute with, and interrupts on.
const fn kept_flags(flags: u64) -> u64 {
    flags & (ARITHMETIC | DF) | USER_RFLAGS
}

/// x86_64 has no syndrome register. Record the vector above bit 32 and the
/// architectural error code below it. `SYSCALL` uses pseudo-vector 256, and the
/// end of a Linux program's turn 257.
pub const fn fault_syndrome(vector: u8, error: u32) -> u64 {
    ((vector as u64) << 32) | error as u64
}
pub const SYSCALL_SYNDROME: u64 = 0x100 << 32;
pub const TICK_SYNDROME: u64 = 0x101 << 32;
/// The processor refused the way back to the program itself, with this fault
/// at `IRETQ` (`fos-10ij`): nothing of the program ran. No step accepts it.
pub const fn refused_return(vector: u8, error: u32) -> u64 {
    0x200 << 32 | fault_syndrome(vector, error)
}
/// Frames that `IRETQ` refuses with `#GP`: RIP, CS, SS and the error code,
/// which names the selector at fault, or is 0. `X86UserContext::validate`
/// lets none of them through.
pub const BROKEN_RETURNS: [(u64, u16, u16, u32); 10] = {
    const PC: u64 = 0x40_0000;
    [
        (PC, 0, USER_DATA, 0),                  // no code segment
        (PC, 0x38 | 3, USER_DATA, 0x38),        // past the end of the GDT
        (PC, USER_DATA, USER_DATA, 0x18),       // data as code
        (PC, 0x20, KERNEL_DATA, 0x20),          // the program's code at ring 0
        (PC, KERNEL_CODE | 3, USER_DATA, 0x08), // the kernel's code at ring 3
        (PC, USER_CODE, 0, 0),                  // no stack segment
        (PC, USER_CODE, 0x18, 0x18),            // SS at ring 0 (`fos-dvffv`)
        (PC, USER_CODE, KERNEL_DATA | 3, 0x10), // the kernel's data at ring 3
        (PC, USER_CODE, USER_CODE, 0x20),       // code as stack
        (1 << 47, USER_CODE, USER_DATA, 0),     // RIP past the program's half
    ]
};
/// A ring-3 read of a present supervisor page: `#PF` with P=1, W=0, U=1.
pub const USER_READ_PROTECTION: u64 = fault_syndrome(14, 0b101);
pub const USER_WRITE_PROTECTION: u64 = fault_syndrome(14, 0b111);

/// The early identity map covers RAM below 3 GiB with 4 KiB windows.
const IDENTITY_RAM: core::ops::Range<u64> = 0x1000..(3 << 30);
const PAGE: u64 = 4096;
/// `SYSCALL` is two bytes. RCX names the instruction after it.
const SYSCALL_LEN: u64 = 2;

/// Identity pages plus an optional file alias two pages above the stack.
#[derive(Clone, Copy, Debug)]
pub struct UserImage {
    pub program: u64,
    pub gateway: u64,
    pub stack: u64,
    pub info: u64,
    pub boot_file: bool,
}

/// The state captured by the first trap after an entry. `pc` is the faulting
/// RIP for an exception and the RCX return address for `SYSCALL`. `SYSCALL`
/// also saves every integer register in `regs`, in encoding order; an
/// exception leaves them zero.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct UserTrap {
    pub pc: u64,
    pub sp: u64,
    pub status: u64,
    pub syndrome: u64,
    pub far: u64,
    pub value: u64,
    pub mask: u64,
    pub regs: [u64; 16],
}

/// Integer registers in encoding order, as entry loads and `SYSCALL` saves them.
pub const RAX: usize = 0;
pub const RCX: usize = 1;
pub const RDX: usize = 2;
pub const RSP: usize = 4;
pub const RSI: usize = 6;
pub const RDI: usize = 7;
pub const R8: usize = 8;
pub const R9: usize = 9;
pub const R10: usize = 10;
pub const R11: usize = 11;

/// What a loaded program keeps across its calls besides the integer registers
/// (`fos-lsuqz`): the x87 and SSE state as `FXSAVE64` stores it, FS base, the
/// thread pointer of the System V ABI, GS base (`fos-9xdjs.2`) and its
/// watchpoints (`fos-zpsb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct ThreadState {
    fx: [u8; 512],
    fs_base: u64,
    gs_base: u64,
    watch: DebugRegs,
}

impl ThreadState {
    /// How every program starts: FCW 0x037F and MXCSR 0x1F80, the ABI's
    /// initial control words, with every register zero.
    pub const FRESH: Self = {
        let mut fx = [0; 512];
        (fx[0], fx[1]) = (0x7F, 0x03);
        (fx[24], fx[25]) = (0x80, 0x1F);
        Self {
            fx,
            fs_base: 0,
            gs_base: 0,
            watch: DebugRegs::empty(false),
        }
    };

    pub fn fx_area(&mut self) -> *mut u8 {
        self.fx.as_mut_ptr()
    }

    /// Take the floating-point registers of `image`, as `FXSAVE64` lays them
    /// out. `FXRSTOR64` faults on an MXCSR bit the processor does not have:
    /// it keeps none, by the mask that the last `FXSAVE64` here wrote.
    fn set_fx(&mut self, image: &[u8; LoadedContext::FP]) {
        let word = |fx: &[u8; 512], at: usize| {
            u32::from_le_bytes([fx[at], fx[at + 1], fx[at + 2], fx[at + 3]])
        };
        // The architecture's default, for a processor that writes none.
        let mask = match word(&self.fx, 28) {
            0 => 0xFFBF,
            mask => mask,
        };
        self.fx.copy_from_slice(&image[..512]);
        let mxcsr = word(&self.fx, 24) & mask;
        self.fx[24..28].copy_from_slice(&mxcsr.to_le_bytes());
        self.fx[28..32].copy_from_slice(&mask.to_le_bytes());
    }

    pub const fn fs_base(&self) -> u64 {
        self.fs_base
    }

    /// Take a new FS base, or return false and keep the old one. Only a
    /// canonical lower-half address is taken: `WRMSR` faults on a
    /// non-canonical one, and the upper half is the kernel's.
    pub const fn set_fs_base(&mut self, addr: u64) -> bool {
        let taken = is_user_canonical(addr, AddrWidth::Bits48);
        if taken {
            self.fs_base = addr;
        }
        taken
    }

    pub const fn gs_base(&self) -> u64 {
        self.gs_base
    }

    /// Take a new GS base, on the terms of [`Self::set_fs_base`].
    pub const fn set_gs_base(&mut self, addr: u64) -> bool {
        let taken = is_user_canonical(addr, AddrWidth::Bits48);
        if taken {
            self.gs_base = addr;
        }
        taken
    }

    pub const fn watch(&self) -> &DebugRegs {
        &self.watch
    }

    /// Watch the eight bytes at `addr` in one of four slots, or return false
    /// and change nothing. Only an aligned address of the loaded program's
    /// window is taken: a watchpoint stops the kernel's accesses too, and the
    /// kernel makes none there while a program runs.
    pub fn set_watch(&mut self, slot: usize, addr: u64) -> bool {
        addr.is_multiple_of(8)
            && LOADED.range().contains(&addr)
            && (self.watch)
                .set_watchpoint(slot, addr, AddrWidth::Bits48)
                .is_ok()
    }

    /// The x87 control word and MXCSR.
    fn control(&self) -> [u8; 6] {
        [0, 1, 24, 25, 26, 27].map(|at: usize| self.fx[at])
    }
}

impl Default for ThreadState {
    fn default() -> Self {
        Self::FRESH
    }
}

/// A program of an address space between two stays (`fos-gmu0o.3.3`): all that it has in registers.
#[derive(Clone, Debug)]
pub struct Program {
    regs: [u64; 16],
    pc: u64,
    flags: u64,
    thread: ThreadState,
}

impl Program {
    /// One that begins at `pc` with these arguments, where the System V ABI has them, and no stack.
    pub fn new(pc: u64, args: [u64; 3]) -> Self {
        let mut regs = [0; 16];
        [regs[RDI], regs[RSI], regs[RDX]] = args;
        Self {
            regs,
            pc,
            flags: USER_RFLAGS,
            thread: ThreadState::FRESH,
        }
    }

    /// The way into it. `None` if its next instruction is at no address that a program can have.
    pub fn plan(&self) -> Option<EntryPlan> {
        iretq_plan(self.pc, self.regs[RSP], self.regs[RAX], self.flags)
    }

    pub fn registers(&mut self) -> (&[u64; 16], &mut ThreadState) {
        (&self.regs, &mut self.thread)
    }

    /// Keep what the program left, and say why it stopped.
    pub fn stopped(&mut self, trap: &UserTrap) -> Stop {
        self.regs = trap.regs;
        self.regs[RSP] = trap.sp;
        self.pc = trap.pc;
        self.flags = trap.status;
        let address = trap.far;
        match trap.syndrome {
            SYSCALL_SYNDROME => Stop::Call,
            TICK_SYNDROME => Stop::Turn,
            other => page_access(other).map_or(Stop::Refused(other), |access| Stop::Fault {
                address,
                access,
            }),
        }
    }

    /// The result that a call of the page of code has.
    pub const fn result(&self) -> u64 {
        self.regs[RAX]
    }
}

/// What a program did at the address of a page fault. `None` if it was no such fault, if the kernel
/// was at the address or if an entry had a bit that has to be zero.
const fn page_access(syndrome: u64) -> Option<Access> {
    const PRESENT: u64 = 1 << 0;
    const WRITE: u64 = 1 << 1;
    const USER: u32 = 1 << 2;
    const FETCH: u64 = 1 << 4;
    match (syndrome ^ fault_syndrome(14, USER)) & !PRESENT {
        0 => Some(Access::Read),
        WRITE => Some(Access::Write),
        FETCH => Some(Access::Execute),
        _ => None,
    }
}

/// DR7 with every watchpoint off. Bit 10 is always one.
pub const DR7_OFF: u64 = 1 << 10;

/// DR7 for `watch`: each slot in use traps reads and writes of its eight bytes.
pub fn dr7(watch: &DebugRegs) -> u64 {
    (0..4)
        .filter(|slot| watch.active_mask >> slot & 1 != 0)
        .fold(DR7_OFF, |dr7, slot| {
            dr7 | 1 << (2 * slot) | 0b1011 << (16 + 4 * slot)
        })
}

/// One of the two tasks that move between processors (`fos-zpsb`). It has a
/// page of code and no memory it can write, so what it knows is in registers.
/// They hold one sequence of numbers, [`TaskState::STEP`] apart: RAX, the
/// registers from RDX to R13, the eight x87 registers, then XMM1 to XMM15 with
/// two numbers each. The task checks all of them against RAX, adds one to
/// each, and starts again. R15 holds the word that its FS base leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TaskState {
    pub regs: [u64; 16],
    pub pc: u64,
    pub flags: u64,
    pub thread: ThreadState,
}

impl TaskState {
    /// The task's page, and in it the entry that reads the watched word, the
    /// loop, and the tasks' words: the one for R15, the watched one, and the
    /// address of the other task's watched one.
    pub const PAGE: u64 = LOADED.base;
    pub const LOOP: u64 = 16;
    pub const WORDS: u64 = 2048;
    pub const WORDS_BYTES: u64 = 64;
    pub const WATCHED: u64 = 8;
    pub const STEP: u64 = 0x0101_0101;
    /// The tasks' words for R15.
    pub const WORD: [u64; 2] = [0x7A5C_0000_0000_0001, 0x7A5C_0000_0000_0002];
    /// Where the two sequences start: RSP, which is one of the numbers, stays a
    /// user address.
    const FIRST: [u64; 2] = [0x1100_0000_0000, 0x2200_0000_0000];
    /// Round to nearest is the ABI's. The tasks round up, and down.
    const FCW: [[u8; 2]; 2] = [[0x7F, 0x0B], [0x7F, 0x07]];
    const MXCSR: [[u8; 2]; 2] = [[0x80, 0x5F], [0x80, 0x3F]];

    pub const EMPTY: Self = Self {
        regs: [0; 16],
        pc: 0,
        flags: 0,
        thread: ThreadState::FRESH,
    };

    /// Start `task`, 0 or 1, at its loop.
    #[inline(never)]
    pub fn reset(&mut self, task: usize) {
        *self = Self::EMPTY;
        let mut value = Self::FIRST[task];
        self.regs[RAX] = value;
        let mut next = || {
            value += Self::STEP;
            value.to_le_bytes()
        };
        for reg in &mut self.regs[RDX..=13] {
            *reg = u64::from_le_bytes(next());
        }
        self.regs[15] = Self::WORD[task];
        self.pc = Self::PAGE + Self::LOOP;
        self.flags = USER_RFLAGS;
        let fx = &mut self.thread.fx;
        fx[..2].copy_from_slice(&Self::FCW[task]);
        fx[24..26].copy_from_slice(&Self::MXCSR[task]);
        // Every x87 register is in use. An MMX instruction leaves ones above
        // its 64 bits.
        fx[4] = 0xFF;
        for x87 in fx[32..160].as_chunks_mut::<16>().0 {
            x87[..8].copy_from_slice(&next());
            x87[8..10].fill(0xFF);
        }
        // XMM0 is the task's scratch register, as RCX and R14 are.
        for xmm in fx[176..416].as_chunks_mut::<16>().0 {
            xmm[..8].copy_from_slice(&next());
            xmm[8..].copy_from_slice(&next());
        }
        let words = Self::words(task);
        // Both addresses are in the window: neither is refused.
        self.thread.set_fs_base(words);
        self.thread.set_watch(task, words + Self::WATCHED);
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
        self.reset(task);
        let mut other = Self::EMPTY;
        other.reset(1 - task);
        let (to, from) = (&mut self.thread, &other.thread);
        match loss {
            // One register: all of them would only be another task's.
            TaskLoss::Integer => self.regs[13] = other.regs[13],
            TaskLoss::Vector => to.fx[176..416].copy_from_slice(&from.fx[176..416]),
            TaskLoss::X87 => to.fx[32..160].copy_from_slice(&from.fx[32..160]),
            TaskLoss::Control => {
                to.fx[..2].copy_from_slice(&from.fx[..2]);
                to.fx[24..28].copy_from_slice(&from.fx[24..28]);
            }
            TaskLoss::ThreadPointer => to.fs_base = from.fs_base,
            TaskLoss::Watchpoint => to.watch = from.watch,
            TaskLoss::Stalled | TaskLoss::Trap | TaskLoss::Keys => {}
        }
    }

    /// How often the task checked its registers, from an arbitrary start.
    pub const fn count(&self) -> u64 {
        self.regs[RAX]
    }

    /// Go on where the task stopped.
    pub fn plan(&self) -> Option<EntryPlan> {
        iretq_plan(self.pc, self.regs[RSP], self.regs[RAX], self.flags)
    }

    /// Read the watched word instead, which must trap.
    pub fn watch_plan(&self) -> Option<EntryPlan> {
        iretq_plan(Self::PAGE, self.regs[RSP], self.regs[RAX], self.flags)
    }

    /// What the end of an entry of `task` says it lost. At the end of its turn
    /// the task keeps its registers from `trap`. `failed` is where the four
    /// `UD2` lie that it runs into when a check fails. It reads only through
    /// its thread pointer, so a read that faults has lost that.
    pub fn after(&mut self, task: usize, trap: &UserTrap, failed: u64) -> Option<TaskLoss> {
        const WATCH: u64 = fault_syndrome(1, 0);
        const UD: u64 = fault_syndrome(6, 0);
        const UNMAPPED_READ: u64 = fault_syndrome(14, 0b100);
        match trap.syndrome {
            TICK_SYNDROME => {}
            WATCH => return Some(TaskLoss::Watchpoint),
            UNMAPPED_READ | USER_READ_PROTECTION => return Some(TaskLoss::ThreadPointer),
            UD => {
                return Some(match trap.pc.wrapping_sub(failed) {
                    0 => TaskLoss::ThreadPointer,
                    2 => TaskLoss::Integer,
                    4 => TaskLoss::X87,
                    6 => TaskLoss::Vector,
                    _ => TaskLoss::Trap,
                });
            }
            _ => return Some(TaskLoss::Trap),
        }
        self.regs = trap.regs;
        self.regs[RSP] = trap.sp;
        self.pc = trap.pc;
        self.flags = trap.status;
        let [a, b, c, d, rest @ ..] = self.thread.control();
        let kept = [a, b] == Self::FCW[task] && [c, d] == Self::MXCSR[task] && rest == [0; 2];
        (!kept).then_some(TaskLoss::Control)
    }
}

/// One validated entry: the privilege-lowering instruction, user RIP, user
/// RSP, initial RAX and RFLAGS. SYSRET also leaves its checked RIP and flags in
/// RCX and R11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EntryPlan {
    pub transfer: UserReturnPlan,
    pub pc: u64,
    pub sp: u64,
    pub value: u64,
    pub flags: u64,
}

/// The full ring-3 context an entry installs, as `X86UserContext` sees it.
/// `SYSRET` loads RIP from RCX, so only a context whose RCX equals RIP, and
/// that the kernel did not build, may take it.
pub fn context(pc: u64, sp: u64, kernel_built: bool) -> X86UserContext {
    X86UserContext {
        rip: pc,
        rcx: pc,
        rsp: sp,
        rflags: USER_RFLAGS,
        cs: USER_CODE,
        ss: USER_DATA,
        fs_base: 0,
        gs_base: 0,
        modified_by_kernel: kernel_built,
        gprs: [0; 16],
    }
}

impl UserImage {
    pub fn valid(self) -> bool {
        fos_frame_mm::BootPages::valid_user_layout(
            IDENTITY_RAM,
            self.info,
            self.program,
            self.gateway,
            self.stack,
        )
    }

    /// Kernel-built contexts enter through IRETQ. Each SYSRET resumes at the
    /// checked RCX following the preceding gateway instruction.
    pub fn plan(self, step: UserStep) -> Option<EntryPlan> {
        if !self.valid() || !step.has_valid_grant() {
            return None;
        }
        let top = self.stack + PAGE;
        let (pc, sp, value, expected) = match step {
            UserStep::Isolation => (
                self.program,
                top,
                self.info,
                UserReturnPlan::CheckedIretqWithFixup,
            ),
            UserStep::BootFile if !self.boot_file => return None,
            UserStep::BootFile => (
                self.program + fos_frame_api::trap::FILE_ENTRY,
                top,
                top + PAGE,
                UserReturnPlan::CheckedIretqWithFixup,
            ),
            UserStep::Start { handle } => (
                self.program + 8,
                top,
                handle,
                UserReturnPlan::CheckedIretqWithFixup,
            ),
            UserStep::AfterYield { .. } => (
                self.gateway + THREAD_YIELD_OFFSET + SYSCALL_LEN,
                top - 16,
                0,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterDuplicate { handle } => (
                self.gateway + HANDLE_DUPLICATE_OFFSET + SYSCALL_LEN,
                top - 16,
                handle,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterReplace { handle, .. } => (
                self.gateway + HANDLE_REPLACE_OFFSET + SYSCALL_LEN,
                top - 64,
                handle,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterStaleCopy { .. } => (
                self.gateway + HANDLE_CLOSE_OFFSET + SYSCALL_LEN,
                top - 64,
                BAD_HANDLE_RESULT,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterDuplicateClose { .. } => (
                self.gateway + HANDLE_CLOSE_OFFSET + SYSCALL_LEN,
                top - 48,
                0,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterClose { .. } => (
                self.gateway + HANDLE_CLOSE_OFFSET + SYSCALL_LEN,
                top - 16,
                0,
                UserReturnPlan::Sysret,
            ),
            UserStep::AfterBadHandle => (
                self.gateway + HANDLE_CLOSE_OFFSET + SYSCALL_LEN,
                top - 32,
                BAD_HANDLE_RESULT,
                UserReturnPlan::Sysret,
            ),
        };
        let transfer = context(
            pc,
            sp,
            matches!(
                step,
                UserStep::Isolation | UserStep::BootFile | UserStep::Start { .. }
            ),
        )
        .validate(AddrWidth::Bits48)
        .ok()?;
        (transfer == expected).then_some(EntryPlan {
            transfer,
            pc,
            sp,
            value,
            flags: USER_RFLAGS,
        })
    }

    /// RIP points at the faulting load for `#PF` but past the `SYSCALL` for a
    /// call. Check the instruction site independently of the supplied value.
    /// A fault-class exception saves RFLAGS with RF set so the instruction can
    /// restart. R11 after `SYSCALL` is the program's own RFLAGS, so RF is clear.
    pub fn accepts(self, step: UserStep, trap: UserTrap) -> bool {
        let restart = if matches!(step, UserStep::Isolation | UserStep::BootFile) {
            RF
        } else {
            0
        };
        if !self.valid() || trap.status & !ARITHMETIC != USER_RFLAGS | restart {
            return false;
        }
        let top = self.stack + PAGE;
        if step == UserStep::Isolation {
            return trap.pc == self.program
                && trap.sp == top
                && trap.far == self.info
                && trap.value == self.info
                && trap.syndrome == USER_READ_PROTECTION;
        }
        if step == UserStep::BootFile {
            return self.boot_file
                && trap.pc == self.program + fos_frame_api::trap::FILE_STORE
                && trap.sp == top
                && trap.far == top + PAGE
                && trap.value == trap.far
                && trap.syndrome == USER_WRITE_PROTECTION;
        }
        if trap.syndrome != SYSCALL_SYNDROME
            || trap.far != 0
            || !trap
                .pc
                .checked_sub(SYSCALL_LEN)
                .is_some_and(|site| step.accepts_site(self.gateway, site))
        {
            return false;
        }
        step.accepts_operands(top, trap.sp, trap.value, trap.mask)
    }

    /// What Nucleus sees of an accepted trap: the active root, the sealed
    /// gateway and the trapping instruction itself, never the return RIP.
    pub fn stop(self, step: UserStep, trap: UserTrap, root: u64) -> Option<UserStop> {
        let instruction = match step {
            UserStep::Isolation | UserStep::BootFile => trap.pc,
            _ => trap.pc.checked_sub(SYSCALL_LEN)?,
        };
        self.accepts(step, trap).then_some(UserStop {
            root,
            gateway: self.gateway,
            instruction,
            handle: step.handle_operand(trap.value),
            mask: trap.mask,
        })
    }
}

/// The first entry of a loaded program (`fos-jotdz`): its entry and initial
/// SP through checked `IRETQ`. Under `Native`, every register is zero except
/// RDI (call gateway), RSI (initial capability handle) and R8 (bootstrap
/// service channel). Under `Linux`, all GPRs start zeroed (`FOS-INV-11`).
pub fn loaded_start(image: &LoadedImage) -> Option<(EntryPlan, [u64; 16])> {
    let mut regs = [0; 16];
    if !image.is_linux() {
        regs[RDI] = image.gateway;
        regs[RSI] = image.initial_handle;
        regs[R8] = image.service_handle;
    }
    let transfer = context(image.entry, image.sp, true)
        .validate(AddrWidth::Bits48)
        .ok()?;
    (transfer == UserReturnPlan::CheckedIretqWithFixup).then_some((
        EntryPlan {
            transfer,
            pc: image.entry,
            sp: image.sp,
            value: 0,
            flags: USER_RFLAGS,
        },
        regs,
    ))
}

/// What a loaded program's call from its own page is taken for, wherever its
/// call gateway lies (`fos-91zi`). The call returns to `after`.
pub fn stray_calls(image: &LoadedImage, trap: &UserTrap, after: u64) -> CallReport {
    let refused = LoadedStop::Refused {
        pc: trap.pc,
        syndrome: trap.syndrome,
    };
    image.judge_calls(after - SYSCALL_LEN, refused, |image| {
        loaded_stop(image, trap, 0)
    })
}

/// The return from an accepted `thread_yield`: `SYSRET` to the `RET` after
/// the stub with every saved register and a zero result in RAX. `SYSRET`
/// owns RCX and R11.
pub fn loaded_resume(image: &LoadedImage, trap: &UserTrap) -> Option<(EntryPlan, [u64; 16])> {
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
    regs[RAX] = 0;
    regs[RCX] = trap.pc;
    regs[R11] = USER_RFLAGS;
    regs[RSP] = trap.sp;
    let transfer = context(trap.pc, trap.sp, false)
        .validate(AddrWidth::Bits48)
        .ok()?;
    (transfer == UserReturnPlan::Sysret).then_some((
        EntryPlan {
            transfer,
            pc: trap.pc,
            sp: trap.sp,
            value: 0,
            flags: USER_RFLAGS,
        },
        regs,
    ))
}

/// The return from an accepted capability handle call (`HANDLE_CLOSE_ID`,
/// `HANDLE_DUPLICATE_ID`, `HANDLE_REPLACE_ID`): `SYSRET` to the `RET` after
/// the stub with `(value, status)` in `(RAX, RDX)` and every other saved
/// register preserved.
pub fn loaded_resume_call(
    image: &LoadedImage,
    trap: &UserTrap,
    value: u64,
    status: u64,
) -> Option<(EntryPlan, [u64; 16])> {
    if !matches!(
        loaded_stop(image, trap, 0),
        LoadedStop::Call { id, .. } if id != THREAD_YIELD_ID && loaded_call_resumes(id)
    ) {
        return None;
    }
    let mut regs = trap.regs;
    regs[RAX] = value;
    regs[RDX] = status;
    regs[RCX] = trap.pc;
    regs[R11] = USER_RFLAGS;
    regs[RSP] = trap.sp;
    let transfer = context(trap.pc, trap.sp, false)
        .validate(AddrWidth::Bits48)
        .ok()?;
    (transfer == UserReturnPlan::Sysret).then_some((
        EntryPlan {
            transfer,
            pc: trap.pc,
            sp: trap.sp,
            value,
            flags: USER_RFLAGS,
        },
        regs,
    ))
}

/// The return from an accepted `Personality::Linux` `SYSCALL`: `SYSRET` to
/// the instruction after `SYSCALL` with `ret` in `RAX` and every other saved
/// register preserved (`RCX`/`R11` owned by `SYSRET`). `stop` is what
/// [`loaded_stop`] said of `trap` then. The call itself can have taken its own
/// page away since, and it returns all the same (`fos-2fzdm`).
pub fn loaded_resume_linux(
    stop: &LoadedStop,
    trap: &UserTrap,
    ret: u64,
) -> Option<(EntryPlan, [u64; 16])> {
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
    regs[RAX] = ret;
    regs[RCX] = trap.pc;
    regs[R11] = USER_RFLAGS;
    regs[RSP] = trap.sp;
    let transfer = context(trap.pc, trap.sp, false)
        .validate(AddrWidth::Bits48)
        .ok()?;
    (transfer == UserReturnPlan::Sysret).then_some((
        EntryPlan {
            transfer,
            pc: trap.pc,
            sp: trap.sp,
            value: ret,
            flags: USER_RFLAGS,
        },
        regs,
    ))
}

/// The return from a tick (`fos-3k4gv`): the checked `IRETQ` to the instruction
/// the program was at, with every register and the flags it computes with as
/// they were.
pub fn loaded_after_tick(image: &LoadedImage, trap: &UserTrap) -> Option<(EntryPlan, [u64; 16])> {
    if loaded_stop(image, trap, 0) != LoadedStop::Tick {
        return None;
    }
    let mut regs = trap.regs;
    regs[RSP] = trap.sp;
    Some((iretq_plan(trap.pc, trap.sp, regs[RAX], trap.status)?, regs))
}

/// The checked `IRETQ` to a Linux program at any of its instructions. `IRETQ`
/// takes RSP as it is and only ring 3 ever uses it, so a program that keeps
/// something other than its stack there faults when it uses it, or not at all.
fn iretq_plan(pc: u64, sp: u64, value: u64, flags: u64) -> Option<EntryPlan> {
    let flags = kept_flags(flags);
    let context = X86UserContext {
        rflags: flags,
        ..context(pc, 0, true)
    };
    let transfer = context.validate(AddrWidth::Bits48).ok()?;
    Some(EntryPlan {
        transfer,
        pc,
        sp,
        value,
        flags,
    })
}

/// The timer count that lasts one [`TICK_NS`], from `counted` ticks of the
/// timer in `passed` nanoseconds. Without a measurement it is that of QEMU's
/// timer: 1 GHz, divided by 16.
pub fn tick_count(counted: u32, passed: u64) -> u32 {
    (u64::from(counted) * TICK_NS)
        .checked_div(passed)
        .and_then(|count| u32::try_from(count).ok())
        .filter(|&count| count != 0)
        .unwrap_or((TICK_NS / 16) as u32)
}

/// The registers of a program that stopped with `trap` and left `thread`.
pub fn loaded_context(trap: &UserTrap, thread: &ThreadState) -> LoadedContext {
    let mut context = LoadedContext {
        pc: trap.pc,
        sp: trap.sp,
        flags: trap.status,
        ..LoadedContext::ZERO
    };
    context.regs[..16].copy_from_slice(&trap.regs);
    context.regs[RSP] = trap.sp;
    context.fp[..512].copy_from_slice(&thread.fx);
    context
}

/// The entry of a Linux program with every register from `context`, its
/// floating-point ones through `thread` (`fos-m9w0`), and the flags a program
/// computes with. It is the checked `IRETQ`, which alone can load RCX and R11.
/// `None` changes nothing: its next instruction or its stack is no address of
/// a program's.
pub fn loaded_resume_at(
    image: &LoadedImage,
    at: &LoadedContext,
    thread: &mut ThreadState,
) -> Option<(EntryPlan, [u64; 16])> {
    if !image.is_linux() || !is_user_canonical(at.sp, AddrWidth::Bits48) {
        return None;
    }
    let mut regs = [0; 16];
    regs.copy_from_slice(&at.regs[..16]);
    regs[RSP] = at.sp;
    let plan = iretq_plan(at.pc, at.sp, regs[RAX], at.flags)?;
    thread.set_fx(&at.fp);
    Some((plan, regs))
}

/// Classify the trap that ended a loaded entry. Under `Native`, only `SYSCALL`
/// at an exact call-gateway stub with clean flags is a call. Under `Linux`,
/// `SYSCALL` from a mapped `ReadExecute` image page routes to Graft with Linux
/// System V AMD64 registers (`RAX` nr; `RDI, RSI, RDX, R10, R8, R9` args), and
/// the end of its turn may find it at any instruction. Anything else stops the
/// program, and so does a stack pointer at a call that no resume takes.
pub fn loaded_stop(image: &LoadedImage, trap: &UserTrap, root: u64) -> LoadedStop {
    if image.is_linux() {
        if trap.syndrome == TICK_SYNDROME && is_user_canonical(trap.pc, AddrWidth::Bits48) {
            return LoadedStop::Tick;
        }
        let valid_linux_syscall = trap.syndrome == SYSCALL_SYNDROME
            && trap.far == 0
            && trap.status & !LINUX_SYSCALL_FLAGS == USER_RFLAGS;
        let site = (valid_linux_syscall && is_user_canonical(trap.sp, AddrWidth::Bits48))
            .then(|| trap.pc.checked_sub(SYSCALL_LEN))
            .flatten()
            .filter(|&site| image.exec_contains(site));
        return match site {
            Some(instruction) => {
                let nr = trap.regs[RAX];
                let args = [
                    trap.regs[RDI],
                    trap.regs[RSI],
                    trap.regs[RDX],
                    trap.regs[R10],
                    trap.regs[R8],
                    trap.regs[R9],
                ];
                LoadedStop::LinuxSyscall {
                    root,
                    instruction,
                    nr,
                    args,
                    exit_status: linux_exit_status(Isa::X86_64, nr, args[0]),
                    is_yield: linux_is_yield(Isa::X86_64, nr),
                }
            }
            None => LoadedStop::Refused {
                pc: trap.pc,
                syndrome: trap.syndrome,
            },
        };
    }
    let valid_syscall = trap.syndrome == SYSCALL_SYNDROME
        && trap.far == 0
        && trap.status & !ARITHMETIC == USER_RFLAGS;
    let call = valid_syscall
        .then(|| trap.pc.checked_sub(SYSCALL_LEN))
        .flatten()
        .and_then(|site| image.call_at(site).map(|id| (site, id)))
        .filter(|&(_, id)| {
            !loaded_call_resumes(id) || is_user_canonical(trap.sp, AddrWidth::Bits48)
        });
    match call {
        Some((instruction, id)) => LoadedStop::Call {
            root,
            id,
            instruction,
            argument: trap.value,
            mask: trap.mask,
            args: [trap.regs[RDI], trap.regs[RSI], trap.regs[R8], trap.regs[R9]],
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
    const PRESENT: u64 = 1;
    let gateway = image.gateway..image.gateway.saturating_add(4096);
    let own = image.access(trap.far).is_some() || image.gateway != 0 && gateway.contains(&trap.far);
    trap.syndrome & !0xFFFF_FFFF == fault_syndrome(14, 0)
        && trap.syndrome & PRESENT != 0
        && is_user_canonical(trap.far, AddrWidth::Bits48)
        && !own
}

/// 64-bit task-state segment. Only RSP0 is used: the kernel stack the CPU
/// loads when an interrupt or exception arrives from ring 3. The I/O map base
/// lies past the limit, so ring 3 has no port access.
#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Tss {
    words: [u32; 26],
}

pub const TSS_BYTES: u32 = 104;

impl Tss {
    pub const fn new() -> Self {
        let mut words = [0; 26];
        words[25] = TSS_BYTES << 16;
        Self { words }
    }

    pub fn rsp0(&self) -> u64 {
        u64::from(self.words[1]) | (u64::from(self.words[2]) << 32)
    }

    pub fn set_rsp0(&mut self, rsp: u64) {
        self.words[1] = rsp as u32;
        self.words[2] = (rsp >> 32) as u32;
    }

    /// Install an Interrupt Stack Table pointer (`index` in `1..=7`, byte offset `36 + (index-1)*8`).
    pub fn set_ist(&mut self, index: usize, rsp: u64) -> bool {
        if !(1..=7).contains(&index) || rsp == 0 || !rsp.is_multiple_of(16) {
            return false;
        }
        let slot = 7 + index * 2;
        self.words[slot] = rsp as u32;
        self.words[slot + 1] = (rsp >> 32) as u32;
        true
    }

    pub fn ist(&self, index: usize) -> u64 {
        if !(1..=7).contains(&index) {
            return 0;
        }
        let slot = 7 + index * 2;
        u64::from(self.words[slot]) | (u64::from(self.words[slot + 1]) << 32)
    }

    pub fn io_map_base(&self) -> u32 {
        self.words[25] >> 16
    }
}

impl Default for Tss {
    fn default() -> Self {
        Self::new()
    }
}

/// Null, kernel code and data, user data and code, then the 16-byte TSS descriptor. All
/// segments are marked accessed, so that the CPU never writes to the table for them.
pub const fn gdt(tss_base: u64) -> [u64; 7] {
    let limit = (TSS_BYTES - 1) as u64;
    let low = (limit & 0xffff)
        | ((tss_base & 0xff_ffff) << 16)
        | (0x89 << 40) // present, DPL 0, available 64-bit TSS
        | (((limit >> 16) & 0xf) << 48)
        | (((tss_base >> 24) & 0xff) << 56);
    [
        0,
        0x00af_9b00_0000_ffff, // kernel code: present, DPL 0, execute/read, L=1
        0x00cf_9300_0000_ffff, // kernel data: present, DPL 0, read/write
        0x00cf_f300_0000_ffff, // user data: present, DPL 3, read/write
        0x00af_fb00_0000_ffff, // user code: present, DPL 3, execute/read, L=1
        low,
        tss_base >> 32,
    ]
}
