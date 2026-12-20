//! aarch64 `ESR_EL1` exception syndrome decoding and fault-fixup lookup (`fos-hoi`, §6.6).
//! 100% safe Rust.

pub const EC_SVC64: u8 = 0x15;
pub const EC_DATA_ABORT_SAME_EL: u8 = 0x25;
pub const EC_BRK64: u8 = 0x3C;

use fos_frame_api::trap::{
    AddrWidth, Arm64UserContext, Isa, LoadedContext, LoadedImage, LoadedStop, THREAD_YIELD_ID,
    TICK_NS, UserReturnPlan, UserStep, linux_exit_status, linux_is_yield, loaded_call_resumes,
};

/// `ESR_EL1` for A64 `SVC #0` from EL0: EC 0x15, IL=1, no immediate.
pub const SVC_SYNDROME: u64 = 0x5600_0000;
/// What `fos_el0_irq` puts in `ESR_EL1` at the end of a Linux program's turn
/// (`fos-3k4gv`): EC 0x3F, which no exception to EL1 has.
pub const TICK_SYNDROME: u64 = 0x3f << 26;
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
/// thread pointer TPIDR_EL0, FPCR, FPSR and, from byte 32, Q0..Q31.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C, align(16))]
pub struct ThreadState {
    tpidr_el0: u64,
    fpcr: u64,
    fpsr: u64,
    reserved: u64,
    q: [[u64; 2]; 32],
}

impl ThreadState {
    /// How every program starts.
    pub const FRESH: Self = Self {
        tpidr_el0: 0,
        fpcr: 0,
        fpsr: 0,
        reserved: 0,
        q: [[0; 2]; 32],
    };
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
        && size_of::<ThreadState>() == 544
);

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
pub fn loaded_resume_linux(
    image: &LoadedImage,
    trap: &UserTrap,
    ret: u64,
) -> Option<(EntryPlan, [u64; 31])> {
    if !image.is_linux()
        || !matches!(
            loaded_stop(image, trap, 0),
            LoadedStop::LinuxSyscall {
                exit_status: None,
                ..
            }
        )
    {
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
        .and_then(|site| image.call_at(site).map(|id| (site, id)));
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
