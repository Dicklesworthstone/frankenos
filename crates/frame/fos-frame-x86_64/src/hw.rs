//! Bare-metal x86_64 UEFI/QEMU hardware bring-up layer (`FRM.02`, `fos-2u1kb`).
//!
//! Compiled ONLY for `x86_64-unknown-uefi`. Every `unsafe` site carries an explicit
//! `#[allow(unsafe_code)]` attribute and `// SAFETY:` justification per Doctrine C1.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use crate::HandoffConfig;
use crate::cpuid::{RawCpuid, X86Features};
use crate::entropy::condition_boot_entropy;
use crate::idt::{
    Idt, VECTOR_BP, VECTOR_CALL, VECTOR_LOOK, VECTOR_MSIX, VECTOR_NMI, VECTOR_PF, VECTOR_SPURIOUS,
    VECTOR_TICK, VECTOR_TIMER,
};
use crate::markers::{MarkerBuf, READY_CAPACITY, marker_line, ready_line};
use crate::paging::{ADDR_MASK_4K, EarlyPageTables, LOADED, PagingError, USER_DATA_PAGES};
use crate::smp;
use crate::user::{self, TaskState, Tss, UserImage, UserStep, UserTrap};
use fos_frame_api::time::{CpuTimerCaps, IrqController, IrqCx, IrqLine, WrappingClock};
use fos_frame_api::trap::{
    BlockPiece, DebugRegs, LOADED_BLOCKS, LOADED_SPARES, LoadedFrames, LoadedImage, LoadedRecord,
    LoadedStep, LoadedStop, LoadedWindow, Machine, Processor, THREAD_YIELD_ID, UserReturnPlan,
    UserStop, X86Processor, all_zero,
};
use fos_frame_mm::{BootPages, BootStacks};
const COM1_DATA: u16 = 0x3F8;
const COM1_IER: u16 = 0x3F9;
const COM1_FCR: u16 = 0x3FA;
const COM1_LCR: u16 = 0x3FB;
const COM1_MCR: u16 = 0x3FC;
const COM1_LSR: u16 = 0x3FD;

/// Invalid opcode and general protection: fatal in the kernel, typed traps in ring 3.
const VECTOR_UD: usize = 6;
const VECTOR_GP: usize = 13;

const MSR_IA32_APIC_BASE: u32 = 0x1B;
const MSR_IA32_EFER: u32 = 0xC000_0080;
const MSR_IA32_STAR: u32 = 0xC000_0081;
const MSR_IA32_LSTAR: u32 = 0xC000_0082;
const MSR_IA32_FMASK: u32 = 0xC000_0084;
const MSR_IA32_FS_BASE: u32 = 0xC000_0100;
const MSR_IA32_GS_BASE: u32 = 0xC000_0101;
const MSR_IA32_KERNEL_GS_BASE: u32 = 0xC000_0102;
const MSR_X2APIC_EOI: u32 = 0x80B;
const MSR_X2APIC_SVR: u32 = 0x80F;
// Intel SDM vol. 4, IA32_X2APIC_IRR0..7. Each MSR exposes 32 vector bits.
const MSR_X2APIC_TIMER_IRR: u32 = 0x820 + (VECTOR_TIMER / 32) as u32;
const TIMER_IRR_BIT: u64 = 1 << (VECTOR_TIMER % 32);
const MSR_X2APIC_LVT_TIMER: u32 = 0x832;
const MSR_X2APIC_INIT_CNT: u32 = 0x838;
// MSR_X2APIC_CUR_CNT (0x839) is avoided: QEMU TCG -icount faults on rdmsr(0x839).
const MSR_X2APIC_DIV_CFG: u32 = 0x83E;
const MSR_X2APIC_ID: u32 = 0x802;
const MSR_X2APIC_MSIX_IRR: u32 = 0x820 + (VECTOR_MSIX / 32) as u32;
const MSIX_IRR_BIT: u64 = 1 << (VECTOR_MSIX % 32);
/// The local APIC's message address (Intel SDM vol. 3 §11.11.1): physical
/// destination in bits 19:12; the data names the vector, fixed and edge.
const MSI_ADDRESS: u64 = 0xFEE0_0000;
/// IRR reads, with IF clear, before the disk's interrupt counts as lost.
const MSIX_POLLS: u32 = 100_000_000;

const Q35_PM1A_CNT_PORT: u16 = 0x604;
const Q35_ACPI_S5_SHUTDOWN: u16 = 0x2000;
const PIIX4_PM1A_CNT_PORT: u16 = 0xB004;

/// Single-core early-bring-up static container (avoids Rust 2024 `static_mut_refs`).
#[repr(C, align(4096))]
struct BootCell<T>(UnsafeCell<T>);

// SAFETY: `FRM.02` early bring-up executes strictly single-core on the BSP before SMP start.
// `threads` gives each stack of a kernel thread to one processor at a time.
#[allow(unsafe_code)]
unsafe impl<T> Sync for BootCell<T> {}

impl<T> BootCell<T> {
    const fn new(val: T) -> Self {
        Self(UnsafeCell::new(val))
    }

    fn get(&self) -> *mut T {
        self.0.get()
    }
}

#[repr(C, align(4096))]
struct AlignedPage([u8; 4096]);

static EARLY_TABLES: BootCell<EarlyPageTables> = BootCell::new(EarlyPageTables::empty());
static EARLY_IDT: BootCell<Idt> = BootCell::new(Idt::empty());
static STACKS: BootCell<BootStacks> = BootCell::new(BootStacks::EMPTY);
static HANDOFF: BootCell<BootPages> = BootCell::new(BootPages::EMPTY);

static BP_COUNT: AtomicUsize = AtomicUsize::new(0);
static BP_LAST_RIP: AtomicU64 = AtomicU64::new(0);

static PF_COUNT: AtomicUsize = AtomicUsize::new(0);
static PF_LAST_CR2: AtomicU64 = AtomicU64::new(0);
static PF_LAST_ERR: AtomicU64 = AtomicU64::new(0);
static PF_FIXUP_FAULT_RIP: AtomicU64 = AtomicU64::new(0);
static PF_FIXUP_RECOVER_RIP: AtomicU64 = AtomicU64::new(0);

static TIMER_IRQ_COUNT: AtomicUsize = AtomicUsize::new(0);
/// Interrupts the boot disk's MSI-X line delivered, counted by its handler.
static MSIX_DELIVERED: AtomicU64 = AtomicU64::new(0);
/// Frame's interrupt objects: the boot disk's MSI-X line.
static IRQS: BootCell<IrqController> = BootCell::new(IrqController::new());

// Reserve stack, immutable control page and a virtual file window. The file
// window's backing frame stays reserved even when it aliases the bootfs body.
// Access the file window only by virtual address after the root switch.
static USER_DATA: BootCell<[AlignedPage; USER_DATA_PAGES as usize]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; USER_DATA_PAGES as usize]);
/// What one processor needs to run ring 3 (`fos-zpsb`). Its
/// `IA32_KERNEL_GS_BASE` names its block and no other processor touches it.
/// The entry stubs reach it after SWAPGS and swap back before any Rust runs,
/// so Rust always finds the name in that register, with [`user_cpu`].
#[repr(C)]
struct UserCpu {
    /// The kernel continuation of the one ring-3 entry in flight, or zero.
    kernel_rsp: AtomicU64,
    /// Whether that entry is of a Linux program, whose turn the timer ends
    /// (`fos-3k4gv`).
    ticking: AtomicBool,
    trap: UnsafeCell<UserTrap>,
    gdt: UnsafeCell<[u64; 7]>,
    tss: UnsafeCell<Tss>,
}
// SAFETY: Each processor touches its own block only, with interrupts masked,
// and holds no reference to a cell while ring 3 or an entry stub runs.
#[allow(unsafe_code)]
unsafe impl Sync for UserCpu {}
static USER_CPUS: [UserCpu; 1 + smp::MAX_APS] = [const {
    UserCpu {
        kernel_rsp: AtomicU64::new(0),
        ticking: AtomicBool::new(false),
        trap: UnsafeCell::new(UserTrap {
            pc: 0,
            sp: 0,
            status: 0,
            syndrome: 0,
            far: 0,
            value: 0,
            mask: 0,
            regs: [0; 16],
        }),
        gdt: UnsafeCell::new([0; 7]),
        tss: UnsafeCell::new(Tss::new()),
    }
}; 1 + smp::MAX_APS];

/// Saved caller-clobbered GPRs, then the hardware `#PF` frame.
#[repr(C)]
struct PfFrame {
    r11: u64,
    r10: u64,
    r9: u64,
    r8: u64,
    rdi: u64,
    rsi: u64,
    rdx: u64,
    rcx: u64,
    rax: u64,
    err_code: u64,
    rip: u64,
    cs: u64,
    rflags: u64,
    rsp: u64,
    ss: u64,
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_bp_handler(rip: u64) {
    BP_LAST_RIP.store(rip, Ordering::Release);
    BP_COUNT.fetch_add(1, Ordering::AcqRel);
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_pf_handler(frame: *mut PfFrame, cr2: u64) {
    // SAFETY: `fos_x86_pf_stub` passes its saved GPRs, then the live hardware frame, on the kernel stack.
    let f = unsafe { &mut *frame };
    if retire_user(f, 14, cr2) {
        return;
    }
    let expected_fault = PF_FIXUP_FAULT_RIP.load(Ordering::Acquire);
    let recover = PF_FIXUP_RECOVER_RIP.load(Ordering::Acquire);
    if f.cs & 3 == 0 && expected_fault != 0 && f.rip == expected_fault && recover != 0 {
        PF_LAST_CR2.store(cr2, Ordering::Release);
        PF_LAST_ERR.store(f.err_code, Ordering::Release);
        PF_COUNT.fetch_add(1, Ordering::AcqRel);
        f.rip = recover;
        return;
    }
    // The fault of a thread whose stack is full does not get here: it is a double fault.
    // Unexpected page fault: emit fail marker on COM1 and power off cleanly (fail closed).
    com1_write_str("FOS_BOOT:trap arch=x86_64 attempt=unhandled reason=unexpected_pf fail\n");
    poweroff_qemu();
}

/// Ring-3 origin is decided by the hardware-pushed CS alone. Record the trap,
/// then retire the user context: the checked IRETQ resumes the kernel
/// continuation of `fos_x86_user_enter` with interrupts masked. Returns false,
/// changing nothing, for a kernel-origin trap or with no entry in flight.
#[allow(unsafe_code)]
fn retire_user(f: &mut PfFrame, vector: u8, far: u64) -> bool {
    let Some(cpu) = user_cpu() else { return false };
    let kernel = cpu.kernel_rsp.load(Ordering::Acquire);
    let syscall_db = is_syscall_entry_db(f, vector);
    if (f.cs & 3 != 3 && !syscall_db) || kernel == 0 {
        return false;
    }
    // Handle Ring-3 faults and the POPFQ(TF); SYSCALL #DB race on IST1.
    // SAFETY: Only this processor touches its block's trap, and no reference to it is live.
    unsafe {
        *cpu.trap.get() = UserTrap {
            pc: if syscall_db { f.rcx } else { f.rip },
            sp: f.rsp,
            status: if syscall_db { f.r11 } else { f.rflags },
            syndrome: user::fault_syndrome(vector, f.err_code as u32),
            far,
            value: f.rax,
            mask: 0,
            regs: [0; 16],
        };
    }
    end_entry(f, fos_x86_user_resume as *const () as u64, kernel);
    true
}

/// Let the handler's IRETQ go on at `resume` with the entry's kernel stack.
fn end_entry(f: &mut PfFrame, resume: u64, kernel: u64) {
    f.rip = resume;
    f.cs = u64::from(user::KERNEL_CODE);
    f.rflags = 0x2;
    f.rsp = kernel;
    f.ss = u64::from(user::KERNEL_DATA);
}

/// `#UD`, `#GP` and the other faults ring 3 can raise end the program with a
/// typed trap that no step accepts. In the kernel they are fatal: emit a fail
/// marker and power off.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_fault_handler(frame: *mut PfFrame, vector: u64) {
    // SAFETY: Every fault stub passes the live exception frame on the kernel stack.
    let f = unsafe { &mut *frame };
    if !retire_user(f, vector as u8, 0) && !refuse_return(f, vector as u8) {
        // A thread's full stack has no room for the frame of its page fault either.
        if vector == 8 {
            threads::stop_at_double_fault(f.rsp);
        }
        let mut line = MarkerBuf::<128>::sized();
        line.add(format_args!(
            "FOS_BOOT:trap arch=x86_64 attempt=unhandled reason=unexpected_fault vector={vector} error={:#x} fail\n",
            f.err_code
        ));
        com1_write_str(line.as_str());
        poweroff_qemu();
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_timer_handler() {
    TIMER_IRQ_COUNT.fetch_add(1, Ordering::AcqRel);
    // Acknowledge x2APIC timer interrupt via EOI MSR (0x80B).
    wrmsr(MSR_X2APIC_EOI, 0);
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_msix_handler() {
    // SAFETY: Only `fos_x86_msix_stub` calls this, through an interrupt gate
    // on the BSP, so IF stays clear until IRETQ. Everywhere else Frame
    // touches `IRQS` only with IF clear and holds no reference across the
    // one `sti` window, so this is the only reference while it lives.
    let irqs = unsafe { &mut *IRQS.get() };
    // A vector nobody allocated is still acknowledged at the APIC.
    #[expect(
        clippy::let_underscore_must_use,
        reason = "the message is spent either way, and the APIC waits for the write below"
    )]
    let _ = irqs.deliver(VECTOR_MSIX as u16);
    wrmsr(MSR_X2APIC_EOI, 0);
}

/// The boot disk's line in [`IRQS`]: count the delivery and acknowledge it.
fn msix_line(cx: &mut IrqCx<'_>) {
    MSIX_DELIVERED.fetch_add(1, Ordering::AcqRel);
    cx.acknowledge();
}

// SAFETY: Bare-metal x86_64 IDT entry stubs enforce `cld` + `clac` (SMAP §6.5), preserve all
// caller-saved GPRs, maintain 16-byte stack alignment before `sysv64` calls, pop `#PF` error
// code, and exit strictly through architectural `iretq`.
#[allow(unsafe_code)]
mod asm_stubs {
    use super::{
        fos_x86_bp_handler, fos_x86_fault_handler, fos_x86_msix_handler, fos_x86_pf_handler,
        fos_x86_timer_handler,
    };
    use core::arch::global_asm;

    global_asm!(
        ".text",
        ".global fos_x86_bp_stub",
        "fos_x86_bp_stub:",
        "cld",
        "clac",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "mov rdi, [rsp + 72]",
        "call {bp_handler}",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",

        ".global fos_x86_pf_stub",
        "fos_x86_pf_stub:",
        "cld",
        "clac",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "mov rdi, rsp",
        "mov rsi, cr2",
        "sub rsp, 8",
        "call {pf_handler}",
        "add rsp, 8",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "add rsp, 8",
        "iretq",

        ".global fos_x86_timer_stub",
        "fos_x86_timer_stub:",
        "cld",
        "clac",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "call {timer_handler}",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",

        ".global fos_x86_msix_stub",
        "fos_x86_msix_stub:",
        "cld",
        "clac",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "call {msix_handler}",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",

        ".global fos_x86_spurious_stub",
        "fos_x86_spurious_stub:",
        "iretq",

        // Every other fault ring 3 can raise (`fos-yyv4z`): #DE, #DB, #NM,
        // #MF and #XM push no error code; #NP, #SS and #AC do.
        ".irp v,0,1,7,16,19",
        ".global fos_x86_fault\\v",
        "fos_x86_fault\\v:",
        "cld",
        "clac",
        "push 0",
        "push rax",
        "mov eax, \\v",
        "jmp 2f",
        ".endr",
        ".irp v,8,11,12,17",
        ".global fos_x86_fault\\v",
        "fos_x86_fault\\v:",
        "cld",
        "clac",
        "push rax",
        "mov eax, \\v",
        "jmp 2f",
        ".endr",
        // #UD has no error code. Push a zero so both faults share the #PF
        // frame. The vector travels in RAX after the interrupted RAX is saved.
        ".global fos_x86_ud_stub",
        "fos_x86_ud_stub:",
        "cld",
        "clac",
        "push 0",
        "push rax",
        "mov eax, 6",
        "jmp 2f",
        ".global fos_x86_gp_stub",
        "fos_x86_gp_stub:",
        "cld",
        "clac",
        "push rax",
        "mov eax, 13",
        "2:",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "mov rdi, rsp",
        "mov esi, eax",
        "sub rsp, 8",
        "call {fault_handler}",
        "add rsp, 8",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "add rsp, 8",
        "iretq",

        bp_handler = sym fos_x86_bp_handler,
        pf_handler = sym fos_x86_pf_handler,
        timer_handler = sym fos_x86_timer_handler,
        msix_handler = sym fos_x86_msix_handler,
        fault_handler = sym fos_x86_fault_handler,
    );
}

// SAFETY: Entered only from `enter_ring3` with interrupts masked and R9 naming
// this processor's block, which IA32_KERNEL_GS_BASE names too. The
// kernel continuation is six callee-saved registers and a return address on the
// caller's stack. The block's kernel_rsp and TSS.RSP0 name it while ring 3 runs, so SYSCALL,
// a ring-3 #PF and the end of a program's turn all resume exactly there. Each
// privilege-lowering transfer installs constant selectors, a RIP, RSP and RFLAGS
// from a checked `EntryPlan`, RAX and only the required SYSRET operands. SYSCALL
// masks IF, TF, DF and AC via FMASK and moves to the kernel stack before any
// access through RSP. The tick stub runs on an interrupt gate with IF clear. It
// clears DF and AC and leaves the interrupted frame for that continuation only
// for one the CPU pushed with a ring-3 CS while the block's ticking is set. From anywhere
// else it only acknowledges the APIC, with the registers it uses restored.
// Each stub that swaps GS swaps it back before it jumps or falls through to
// `fos_x86_user_resume`, and no handler reads GS (fos-n1sn). LFENCE keeps the
// tick stub from reading through the program's GS ahead of its own SWAPGS. The
// program, gateway and tasks' pages
// are separately aligned, padded with INT3 and hold no privileged code or data.
#[allow(unsafe_code)]
mod user_stubs {
    use super::{MSR_X2APIC_EOI, UserCpu};
    use crate::user::{self, TaskState, UserTrap};
    use core::arch::global_asm;
    use core::mem::offset_of;
    use fos_frame_api::trap::{
        BAD_HANDLE_RESULT, HANDLE_CLOSE_OFFSET, HANDLE_REPLACE_OFFSET, MAILBOX_READ_MASK,
        THREAD_EXIT_OFFSET, THREAD_YIELD_OFFSET,
    };

    global_asm!(
        ".text",
        ".global fos_x86_user_enter",
        "fos_x86_user_enter:",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [r9 + {kernel_rsp}], rsp",
        "mov [r9 + {tss} + {rsp0}], rsp",
        // RDI names the 16 registers to install, in encoding order, and R8 is
        // RFLAGS.
        "test ecx, ecx",
        "jnz 2f",
        "push {udata}",
        "push rdx",
        "push r8",
        "push {ucode}",
        "push rsi",
        "mov rax, [rdi]",
        "mov rcx, [rdi + 8]",
        "mov rdx, [rdi + 16]",
        "mov rbx, [rdi + 24]",
        "mov rbp, [rdi + 40]",
        "mov rsi, [rdi + 48]",
        "mov r8, [rdi + 64]",
        "mov r9, [rdi + 72]",
        "mov r10, [rdi + 80]",
        "mov r11, [rdi + 88]",
        "mov r12, [rdi + 96]",
        "mov r13, [rdi + 104]",
        "mov r14, [rdi + 112]",
        "mov r15, [rdi + 120]",
        "mov rdi, [rdi + 56]",
        ".global fos_x86_user_iretq",
        "fos_x86_user_iretq:", // a refusal here ends the entry (`refuse_return`)
        "iretq",
        "2:",
        "mov rcx, rsi",
        "mov r11, r8",
        "mov rsp, rdx",
        ".global fos_x86_user_leave",
        "fos_x86_user_leave:",
        "mov rax, [rdi]",
        "mov rdx, [rdi + 16]",
        "mov rbx, [rdi + 24]",
        "mov rbp, [rdi + 40]",
        "mov rsi, [rdi + 48]",
        "mov r8, [rdi + 64]",
        "mov r9, [rdi + 72]",
        "mov r10, [rdi + 80]",
        "mov r12, [rdi + 96]",
        "mov r13, [rdi + 104]",
        "mov r14, [rdi + 112]",
        "mov r15, [rdi + 120]",
        "mov rdi, [rdi + 56]",
        "sysretq",
        ".global fos_x86_user_left",
        "fos_x86_user_left:",

        ".global fos_x86_syscall_entry",
        "fos_x86_syscall_entry:",
        "swapgs",
        ".global fos_x86_syscall_swapped",
        "fos_x86_syscall_swapped:",
        "mov gs:[{trap} + {t_sp}], rsp",
        "mov rsp, gs:[{kernel_rsp}]",
        "mov gs:[{trap} + {t_pc}], rcx",
        "mov gs:[{trap} + {t_status}], r11",
        "mov gs:[{trap} + {t_value}], rax",
        "mov gs:[{trap} + {t_mask}], rdx",
        // Every integer register but RSP, in encoding order (`fos-jotdz`).
        "mov gs:[{trap} + {t_regs}], rax",
        "mov gs:[{trap} + {t_regs} + 8], rcx",
        "mov gs:[{trap} + {t_regs} + 16], rdx",
        "mov gs:[{trap} + {t_regs} + 24], rbx",
        "mov gs:[{trap} + {t_regs} + 40], rbp",
        "mov gs:[{trap} + {t_regs} + 48], rsi",
        "mov gs:[{trap} + {t_regs} + 56], rdi",
        "mov gs:[{trap} + {t_regs} + 64], r8",
        "mov gs:[{trap} + {t_regs} + 72], r9",
        "mov gs:[{trap} + {t_regs} + 80], r10",
        "mov gs:[{trap} + {t_regs} + 88], r11",
        "mov gs:[{trap} + {t_regs} + 96], r12",
        "mov gs:[{trap} + {t_regs} + 104], r13",
        "mov gs:[{trap} + {t_regs} + 112], r14",
        "mov gs:[{trap} + {t_regs} + 120], r15",
        "mov qword ptr gs:[{trap} + {t_far}], 0",
        "movabs rax, {syscall}",
        "mov gs:[{trap} + {t_syndrome}], rax",
        "swapgs",
        ".global fos_x86_user_resume",
        "fos_x86_user_resume:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",

        // The end of a Linux program's turn (`fos-3k4gv`). The CPU pushed RIP,
        // CS, RFLAGS, RSP and SS.
        ".global fos_x86_tick_stub",
        "fos_x86_tick_stub:",
        "test byte ptr [rsp + 8], 3",
        "jz 2f",
        "swapgs",
        "lfence",
        "cmp byte ptr gs:[{ticking}], 0",
        "je 3f",
        "cld",
        "clac",
        "mov gs:[{trap} + {t_value}], rax",
        "mov gs:[{trap} + {t_mask}], rdx",
        "mov gs:[{trap} + {t_regs}], rax",
        "mov gs:[{trap} + {t_regs} + 8], rcx",
        "mov gs:[{trap} + {t_regs} + 16], rdx",
        "mov gs:[{trap} + {t_regs} + 24], rbx",
        "mov gs:[{trap} + {t_regs} + 40], rbp",
        "mov gs:[{trap} + {t_regs} + 48], rsi",
        "mov gs:[{trap} + {t_regs} + 56], rdi",
        "mov gs:[{trap} + {t_regs} + 64], r8",
        "mov gs:[{trap} + {t_regs} + 72], r9",
        "mov gs:[{trap} + {t_regs} + 80], r10",
        "mov gs:[{trap} + {t_regs} + 88], r11",
        "mov gs:[{trap} + {t_regs} + 96], r12",
        "mov gs:[{trap} + {t_regs} + 104], r13",
        "mov gs:[{trap} + {t_regs} + 112], r14",
        "mov gs:[{trap} + {t_regs} + 120], r15",
        "mov rax, [rsp]",
        "mov gs:[{trap} + {t_pc}], rax",
        "mov rax, [rsp + 16]",
        "mov gs:[{trap} + {t_status}], rax",
        "mov rax, [rsp + 24]",
        "mov gs:[{trap} + {t_sp}], rax",
        "mov qword ptr gs:[{trap} + {t_far}], 0",
        "movabs rax, {tick}",
        "mov gs:[{trap} + {t_syndrome}], rax",
        "mov ecx, {eoi}",
        "xor eax, eax",
        "xor edx, edx",
        "wrmsr",
        "mov eax, {kdata}", // the CPU left a null SS
        "mov ss, eax",
        "mov rsp, gs:[{kernel_rsp}]",
        "swapgs",
        "jmp fos_x86_user_resume",
        "3:",
        "swapgs",
        "2:",
        "push rax",
        "push rcx",
        "push rdx",
        "mov ecx, {eoi}",
        "xor eax, eax",
        "xor edx, edx",
        "wrmsr",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",

        ".balign 4096, 0xcc",
        ".global fos_x86_user_program",
        "fos_x86_user_program:",
        "mov rax, [rax]", // the isolated read of the privileged handoff must fault
        "ud2",
        ".balign 8, 0xcc",
        "cmp qword ptr [rsp], 0", // initial RSP is the control-page base
        "jnz 3f",
        "sub rsp, 16",
        "mov [rsp + 8], rax", // initial mailbox handle
        "mov eax, 42",
        "mov [rsp], rax",
        "jmp fos_x86_user_yield",
        "fos_x86_user_continuation:",
        "test rax, rax",
        "jnz 3f",
        "cmp qword ptr [rsp], 42",
        "jne 3f",
        "mov rax, [rsp + 8]",
        "mov edx, {read_mask}",
        "jmp fos_x86_user_duplicate",
        "fos_x86_duplicate_continuation:",
        "test rdx, rdx",
        "jnz 3f",
        "sub rsp, 48",
        "mov qword ptr [rsp], 44",
        "mov [rsp + 8], rax",
        "jmp fos_x86_user_replace", // RAX is the copy, RDX requests no rights
        "fos_x86_close_continuation:",
        "test rax, rax",
        "jnz 4f",
        "cmp qword ptr [rsp], 41",
        "jne 8f",
        "add rsp, 32",
        "cmp qword ptr [rsp], 42",
        "jne 3f",
        "mov rax, [rsp + 8]",
        "jmp fos_x86_user_close",
        "8:",
        "cmp qword ptr [rsp], 42", // success on the stale retry is fatal
        "jne 3f",
        "mov rax, [rsp + 8]",
        "sub rsp, 16",
        "mov qword ptr [rsp], 43",
        "jmp fos_x86_user_close",
        "4:",
        "movabs rcx, {bad_handle}",
        "cmp rax, rcx",
        "jne 3f",
        "cmp qword ptr [rsp], 44",
        "je 9f",
        "cmp qword ptr [rsp], 43",
        "jne 3f",
        "add rsp, 32",
        "xor eax, eax",
        "jmp fos_x86_user_exit",
        "3:",
        "ud2",
        // A successful comparison is the only path to the expected #PF.
        ".balign 256, 0xcc",
        "mov rsi, rax",
        "lea rdi, [rip + 7f]",
        "mov ecx, 28",
        "repe cmpsb",
        "jne 3b",
        "jmp 6f",
        ".balign 64, 0xcc",
        "6:",
        "mov byte ptr [rax], 0",
        "ud2",
        "7:",
        ".ascii \"NAME=FrankenOS\\nID=frankenos\\n\"",
        "fos_x86_replace_continuation:",
        "test rdx, rdx",
        "jnz 3b",
        "mov rcx, [rsp + 8]",
        "cmp rax, rcx",
        "je 3b",
        "mov [rsp + 8], rax", // preserve the successor across the stale close
        "mov rax, rcx",
        "jmp fos_x86_user_close",
        "9:",
        "mov rax, [rsp + 8]",
        "add rsp, 16",
        "mov qword ptr [rsp], 41",
        "jmp fos_x86_user_close",
        ".balign 4096, 0xcc",
        ".global fos_x86_user_gateway",
        "fos_x86_user_gateway:",
        ".fill {close_offset}, 1, 0xcc",
        "fos_x86_user_close:",
        "syscall",
        "jmp fos_x86_close_continuation",
        ".balign 16, 0xcc",
        "fos_x86_user_duplicate:",
        "syscall",
        "jmp fos_x86_duplicate_continuation",
        ".balign 16, 0xcc",
        "fos_x86_user_replace:",
        "syscall",
        "jmp fos_x86_replace_continuation",
        ".balign 16, 0xcc",
        ".fill {exit_gap}, 1, 0xcc",
        "fos_x86_user_exit:",
        "syscall", // thread_exit, native ABI v0 call 9
        "ud2",
        ".fill {yield_gap}, 1, 0xcc",
        "fos_x86_user_yield:",
        "syscall", // thread_yield, native ABI v0 call 10
        "jmp fos_x86_user_continuation",
        ".balign 4096, 0xcc",
        // The loaded program's call gateway (`fos-jotdz`): call and return.
        ".global fos_x86_call_gateway",
        "fos_x86_call_gateway:",
        "syscall\nret\n.balign 16, 0xcc\nsyscall\nret\n.balign 16, 0xcc",
        "syscall\nret\n.balign 16, 0xcc\nsyscall\nret\n.balign 16, 0xcc",
        "syscall\nret\n.balign 16, 0xcc\nsyscall\nret\n.balign 16, 0xcc",
        "syscall\nret\n.balign 16, 0xcc\n.fill 32, 1, 0xcc",
        "syscall\nud2\n.balign 16, 0xcc",
        "syscall\nret\n.balign 16, 0xcc\n.fill 48, 1, 0xcc",
        "syscall\nret\n.balign 16, 0xcc\nsyscall\nret\n.balign 16, 0xcc\nsyscall\nret\n.balign 4096, 0xcc",

        // The page of the two tasks that move between processors (`fos-zpsb`).
        // `user::TaskState` says what their registers hold and where the parts
        // of the page are. RCX, R14 and XMM0 are scratch.
        ".global fos_x86_tasks",
        "fos_x86_tasks:",
        "mov rcx, fs:[{watched}]", // the task's watchpoint stops it here
        "ud2",
        ".balign {task_loop}, 0xcc",
        "3:",
        "mov rcx, fs:[{watched} + 8]", // before the check: a turn may end in between, and
        "cmp r15, fs:[0]",             // the next begin with an FS base that is not the task's
        "jne 4f",
        "mov rcx, [rcx]", // the other task's watched word
        "mov rcx, rax",
        ".irp r,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13",
        "add rcx, {step}",
        "cmp \\r, rcx",
        "jne 5f",
        ".endr",
        ".irp k,0,1,2,3,4,5,6,7",
        "add rcx, {step}",
        "movq r14, mm\\k",
        "cmp r14, rcx",
        "jne 6f",
        ".endr",
        ".irp k,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "add rcx, {step}",
        "movq r14, xmm\\k",
        "cmp r14, rcx",
        "jne 7f",
        "add rcx, {step}",
        "movhlps xmm0, xmm\\k",
        "movq r14, xmm0",
        "cmp r14, rcx",
        "jne 7f",
        ".endr",
        ".irp r,rax,rdx,rbx,rsp,rbp,rsi,rdi,r8,r9,r10,r11,r12,r13",
        "inc \\r",
        ".endr",
        ".irp k,0,1,2,3,4,5,6,7",
        "movq r14, mm\\k",
        "inc r14",
        "movq mm\\k, r14",
        ".endr",
        "mov r14d, 1",
        "movq xmm0, r14",
        "punpcklqdq xmm0, xmm0",
        ".irp k,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
        "paddq xmm\\k, xmm0",
        ".endr",
        "jmp 3b",
        // One UD2 for each check, in the order of `TaskState::after`.
        ".global fos_x86_task_failed",
        "fos_x86_task_failed:",
        "4: ud2",
        "5: ud2",
        "6: ud2",
        "7: ud2",
        // The program that is interrupted while NMIs come (`fos-n1sn`).
        ".global fos_x86_task_calls",
        "fos_x86_task_calls:",
        "mov ecx, 8",
        "2: dec ecx",
        "jnz 2b",
        "syscall",
        ".global fos_x86_task_called",
        "fos_x86_task_called:",
        "ud2",
        ".balign {task_words}, 0xcc",
        ".global fos_x86_task_words",
        "fos_x86_task_words:",
        ".quad {word0}, 0, {watched1}",
        ".balign {task_words_bytes}, 0xcc",
        ".quad {word1}, 0, {watched0}",
        ".balign 4096, 0xcc",

        watched = const TaskState::WATCHED,
        task_loop = const TaskState::LOOP,
        task_words = const TaskState::WORDS,
        task_words_bytes = const TaskState::WORDS_BYTES,
        step = const TaskState::STEP,
        word0 = const TaskState::WORD[0],
        word1 = const TaskState::WORD[1],
        watched0 = const TaskState::words(0) + TaskState::WATCHED,
        watched1 = const TaskState::words(1) + TaskState::WATCHED,
        kernel_rsp = const offset_of!(UserCpu, kernel_rsp),
        tss = const offset_of!(UserCpu, tss),
        trap = const offset_of!(UserCpu, trap),
        rsp0 = const user::TSS_RSP0,
        t_pc = const offset_of!(UserTrap, pc),
        t_sp = const offset_of!(UserTrap, sp),
        t_status = const offset_of!(UserTrap, status),
        t_syndrome = const offset_of!(UserTrap, syndrome),
        t_far = const offset_of!(UserTrap, far),
        t_value = const offset_of!(UserTrap, value),
        t_mask = const offset_of!(UserTrap, mask),
        t_regs = const offset_of!(UserTrap, regs),
        udata = const user::USER_DATA,
        ucode = const user::USER_CODE,
        kdata = const user::KERNEL_DATA,
        ticking = const offset_of!(UserCpu, ticking),
        eoi = const MSR_X2APIC_EOI,
        syscall = const user::SYSCALL_SYNDROME,
        tick = const user::TICK_SYNDROME,
        bad_handle = const BAD_HANDLE_RESULT,
        close_offset = const HANDLE_CLOSE_OFFSET,
        // call gateway shares close_offset/exit_gap/yield_gap above.
        read_mask = const MAILBOX_READ_MASK,
        exit_gap = const THREAD_EXIT_OFFSET - HANDLE_REPLACE_OFFSET - 16,
        // The exit stub is SYSCALL then UD2: four bytes.
        yield_gap = const THREAD_YIELD_OFFSET - THREAD_EXIT_OFFSET - 4,
    );
}

// FRM.07 secondary startup (`docs/spec/smp.md`). The 16-bit stub is copied to
// the reserved startup page and runs there in real mode, never in place. It
// masks interrupts, loads an empty IDT and the page's GDT, turns protected
// mode on and jumps through the page's far pointer to the 32-bit entry. That
// entry, in `.text`, sets CR4, the root, EFER and CR0 and jumps on to the
// 64-bit entry, still in `.text`. There the processor finds its x2APIC ID in
// the page's list, takes the matching stack, calls the Rust entry with its
// slot and the page's generation, and parks. An unlisted processor parks at
// once without touching memory.
#[allow(unsafe_code)]
mod ap_start {
    use crate::smp::{STACK_SHIFT, layout};
    use core::arch::global_asm;

    /// PAE, OSFXSR, OSXMMEXCPT, SMEP and SMAP.
    const CR4: u32 = (1 << 5) | (1 << 9) | (1 << 10) | (1 << 20) | (1 << 21);
    /// LME and NXE: the tables' entries carry no-execute bits.
    const EFER: u32 = (1 << 8) | (1 << 11);
    /// PE, MP, ET, NE, WP and PG; caching back on (CD and NW clear).
    const CR0: u32 = 1 | (1 << 1) | (1 << 4) | (1 << 5) | (1 << 16) | (1 << 31);

    global_asm!(
        ".text",
        ".code16",
        ".global fos_x86_ap_stub_start",
        "fos_x86_ap_stub_start:",
        "cli",
        "cld",
        "movw %cs, %ax",
        "movw %ax, %ds",
        "movzwl %ax, %ebx",
        "shll $4, %ebx",
        "lidtl {idtr}",
        "lgdtl {gdtr}",
        "movl %cr0, %eax",
        "orl $1, %eax",
        "movl %eax, %cr0",
        "ljmpl *{far32}",
        ".global fos_x86_ap_stub_end",
        "fos_x86_ap_stub_end:",
        ".code32",
        ".global fos_x86_ap_entry32",
        "fos_x86_ap_entry32:",
        "movw ${data32}, %ax",
        "movw %ax, %ds",
        "movw %ax, %es",
        "movw %ax, %ss",
        "movl ${cr4}, %eax",
        "movl %eax, %cr4",
        "movl {cr3}(%ebx), %eax",
        "movl %eax, %cr3",
        "movl $0xC0000080, %ecx",
        "rdmsr",
        "orl ${efer}, %eax",
        "wrmsr",
        "movl ${cr0}, %eax",
        "movl %eax, %cr0",
        "ljmpl *{far64}(%ebx)",
        ".code64",
        ".global fos_x86_ap_entry64",
        "fos_x86_ap_entry64:",
        "movl %ebx, %esi",
        "xorl %eax, %eax",
        "movw %ax, %ds",
        "movw %ax, %es",
        "movw %ax, %ss",
        "movl $0x0B, %eax",
        "xorl %ecx, %ecx",
        "cpuid",
        "movl {count}(%rsi), %ecx",
        "xorl %eax, %eax",
        "2:",
        "cmpl %ecx, %eax",
        "jae 4f",
        "cmpl %edx, {ids}(%rsi,%rax,4)",
        "je 3f",
        "incl %eax",
        "jmp 2b",
        "3:",
        "movq {stacks}(%rsi), %rsp",
        "leaq 1(%rax), %rcx",
        "shlq ${shift}, %rcx",
        "addq %rcx, %rsp",
        "movl %eax, %edi",
        "xorl %ebp, %ebp",
        "movq {entry}(%rsi), %rax",
        "movzwl {generation}(%rsi), %esi",
        "callq *%rax",
        "4:",
        "cli",
        "hlt",
        "jmp 4b",
        idtr = const layout::IDTR,
        gdtr = const layout::GDTR,
        far32 = const layout::FAR32,
        data32 = const layout::DATA32,
        cr4 = const CR4,
        cr3 = const layout::CR3,
        efer = const EFER,
        cr0 = const CR0,
        far64 = const layout::FAR64,
        count = const layout::COUNT,
        ids = const layout::IDS,
        stacks = const layout::STACKS,
        shift = const STACK_SHIFT,
        entry = const layout::ENTRY,
        generation = const layout::GENERATION,
        options(att_syntax),
    );
}

#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_x86_ap_stub_start: u8;
    static fos_x86_ap_stub_end: u8;
    fn fos_x86_ap_entry32();
    fn fos_x86_ap_entry64();
    fn fos_x86_user_enter();
    fn fos_x86_syscall_entry();
    fn fos_x86_user_resume();
    fn fos_x86_user_iretq();
    static fos_x86_user_program: u8;
    static fos_x86_user_gateway: u8;
    static fos_x86_call_gateway: u8;
    static fos_x86_tasks: u8;
    static fos_x86_task_failed: u8;
    static fos_x86_task_words: u8;
    static fos_x86_task_calls: u8;
    static fos_x86_task_called: u8;
    fn fos_x86_bp_stub();
    fn fos_x86_pf_stub();
    fn fos_x86_timer_stub();
    fn fos_x86_tick_stub();
    fn fos_x86_msix_stub();
    fn fos_x86_spurious_stub();
    fn fos_x86_ud_stub();
    fn fos_x86_gp_stub();
    fn fos_x86_fault0();
    fn fos_x86_fault1();
    fn fos_x86_fault7();
    fn fos_x86_fault8();
    fn fos_x86_fault11();
    fn fos_x86_fault12();
    fn fos_x86_fault16();
    fn fos_x86_fault17();
    fn fos_x86_fault19();
}

#[allow(unsafe_code)]
#[inline(always)]
fn outb(port: u16, val: u8) {
    // SAFETY: Privileged ring-0 early serial/chipset port write.
    unsafe {
        asm!("out dx, al", in("dx") port, in("al") val, options(nomem, nostack, preserves_flags));
    }
}

#[allow(unsafe_code)]
#[inline(always)]
fn outw(port: u16, val: u16) {
    // SAFETY: Privileged ring-0 ACPI PM1a shutdown port write.
    unsafe {
        asm!("out dx, ax", in("dx") port, in("ax") val, options(nomem, nostack, preserves_flags));
    }
}

#[allow(unsafe_code)]
#[inline(always)]
fn inb(port: u16) -> u8 {
    let val: u8;
    // SAFETY: Privileged ring-0 early serial LSR status poll.
    unsafe {
        asm!("in al, dx", in("dx") port, out("al") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[allow(unsafe_code)]
#[inline(always)]
fn inl(port: u16) -> u32 {
    let val: u32;
    // SAFETY: Privileged ring-0 read of the ACPI PM timer count port the FADT
    // names. Reading the count changes nothing.
    unsafe {
        asm!("in eax, dx", in("dx") port, out("eax") val, options(nomem, nostack, preserves_flags));
    }
    val
}

#[allow(unsafe_code)]
#[inline(always)]
fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: Ring-0 MSR read. IRR is read only after x2APIC enablement.
    unsafe {
        asm!(
            "rdmsr",
            in("ecx") msr,
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[allow(unsafe_code)]
#[inline(always)]
fn wrmsr(msr: u32, val: u64) {
    let lo = val as u32;
    let hi = (val >> 32) as u32;
    // SAFETY: ring-0 MSR write: EFER, x2APIC and, where CPUID has them, the TSC deadline and KVM's page (a static).
    unsafe {
        asm!(
            "wrmsr",
            in("ecx") msr,
            in("eax") lo,
            in("edx") hi,
            options(nostack, preserves_flags),
        );
    }
}

#[allow(unsafe_code)]
#[inline(always)]
fn cpuid_query(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let eax: u32;
    let ebx_wide: u64;
    let ecx: u32;
    let edx: u32;
    // SAFETY: `cpuid` is always available in 64-bit long mode; `rbx` is preserved around LLVM's reserved reg.
    unsafe {
        asm!(
            "mov {tmp}, rbx",
            "cpuid",
            "xchg {tmp}, rbx",
            tmp = out(reg) ebx_wide,
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            lateout("edx") edx,
            options(nomem, nostack, preserves_flags),
        );
    }
    (eax, ebx_wide as u32, ecx, edx)
}

/// Read raw x86_64 CPUID leaves required by §6.5 and §6.8.
pub fn probe_cpuid() -> RawCpuid {
    let (max_basic_leaf, _, _, _) = cpuid_query(0, 0);
    let (_, _, leaf1_ecx, leaf1_edx) = if max_basic_leaf >= 1 {
        cpuid_query(1, 0)
    } else {
        (0, 0, 0, 0)
    };
    let (_, leaf7_ebx, leaf7_ecx, _) = if max_basic_leaf >= 7 {
        cpuid_query(7, 0)
    } else {
        (0, 0, 0, 0)
    };
    let (max_ext_leaf, _, _, _) = cpuid_query(0x8000_0000, 0);
    let (_, _, _, ext1_edx) = if max_ext_leaf >= 0x8000_0001 {
        cpuid_query(0x8000_0001, 0)
    } else {
        (0, 0, 0, 0)
    };
    let (_, _, _, ext7_edx) = if max_ext_leaf >= 0x8000_0007 {
        cpuid_query(0x8000_0007, 0)
    } else {
        (0, 0, 0, 0)
    };
    RawCpuid {
        max_basic_leaf,
        leaf1_ecx,
        leaf1_edx,
        leaf7_ebx,
        leaf7_ecx,
        max_ext_leaf,
        ext1_edx,
        ext7_edx,
    }
}

#[allow(unsafe_code)]
fn sample_rdrand_words() -> Option<[u64; 4]> {
    let mut words = [0u64; 4];
    for slot in &mut words {
        let mut ok = false;
        for _ in 0..16 {
            let mut val: u64 = 0;
            let cf: u8;
            // SAFETY: Called only after `CPUID.01H:ECX[30]` confirms `RDRAND` support.
            unsafe {
                asm!(
                    "rdrand {v}",
                    "setc {c}",
                    v = inout(reg) val,
                    c = out(reg_byte) cf,
                    options(nomem, nostack),
                );
            }
            if cf != 0 {
                *slot = val;
                ok = true;
                break;
            }
        }
        if !ok {
            return None;
        }
    }
    Some(words)
}

#[allow(unsafe_code)]
fn sample_rdseed_words() -> Option<[u64; 4]> {
    let mut words = [0u64; 4];
    for slot in &mut words {
        let mut ok = false;
        for _ in 0..16 {
            let mut val: u64 = 0;
            let cf: u8;
            // SAFETY: Called only after `CPUID.07H.0:EBX[18]` confirms `RDSEED` support.
            unsafe {
                asm!(
                    "rdseed {v}",
                    "setc {c}",
                    v = inout(reg) val,
                    c = out(reg_byte) cf,
                    options(nomem, nostack),
                );
            }
            if cf != 0 {
                *slot = val;
                ok = true;
                break;
            }
        }
        if !ok {
            return None;
        }
    }
    Some(words)
}

/// Initialize polled 16550A COM1 serial console (`0x3F8`, 115200 8N1).
pub fn com1_init() {
    outb(COM1_IER, 0x00);
    outb(COM1_LCR, 0x80);
    outb(COM1_DATA, 0x01);
    outb(COM1_IER, 0x00);
    outb(COM1_LCR, 0x03);
    outb(COM1_FCR, 0xC7);
    outb(COM1_MCR, 0x0B);
}

pub fn com1_write_byte(byte: u8) {
    // Bounded COM1 transmit with one-shot timeout latch for serial-less laptops.
    // Implemented below the ledgered unsafe sites so line numbers stay fixed.
    //
    //
    //
    com1_write_byte_checked(byte);
}

pub fn com1_write_str(s: &str) {
    // Mirror to the active UEFI GOP framebuffer console (when mapped) and COM1.
    // Implemented below the ledgered unsafe sites so line numbers stay fixed.
    //
    //
    //
    write_console_str(s);
}

fn emit_marker(stage: &str, attempt: &str, details: &str, ok: bool) {
    emit_marker_console(stage, attempt, details, ok);
    // Implemented below the ledgered unsafe sites so line numbers stay fixed.
    //
}

/// Cleanly power off QEMU Q35 / PIIX4 guest (never hangs on timeout).
#[allow(unsafe_code)]
pub fn poweroff_qemu() -> ! {
    outw(Q35_PM1A_CNT_PORT, Q35_ACPI_S5_SHUTDOWN);
    outw(PIIX4_PM1A_CNT_PORT, Q35_ACPI_S5_SHUTDOWN);
    loop {
        // SAFETY: Halted terminal loop after poweroff ports were signaled.
        unsafe {
            asm!("cli", "hlt", options(nomem, nostack));
        }
    }
}

#[allow(unsafe_code)]
fn read_cs() -> u16 {
    let cs: u16;
    // SAFETY: Reading the active 64-bit code segment selector has no side effects.
    unsafe {
        asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack, preserves_flags));
    }
    cs
}

#[allow(unsafe_code)]
fn rdtsc() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: reads the counter only. `lfence` and no `nomem` keep it after every earlier load, such as a lock's.
    unsafe {
        asm!("lfence", "rdtsc", out("eax") lo, out("edx") hi, options(nostack, preserves_flags));
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[repr(C, packed)]
struct GdtPointer {
    limit: u16,
    base: u64,
}

/// Replace this processor's GDT with that of its block, `cpu`, and its TSS,
/// with the fault stacks that end at `faults` and its own `nmi` area, then
/// program SYSCALL. An IDT must follow: every gate names the kernel code
/// selector.
#[allow(unsafe_code)]
fn install_user_cpu(cpu: &'static UserCpu, faults: [u64; 2], nmi: &'static NmiArea) {
    // SAFETY: Each processor does this once per start, with IRQs masked and
    // before it runs ring 3, for the one block it owns. The block lives
    // forever and stays mapped RW+NX. The far return reloads CS from the new
    // table, and SS, DS and ES are reloaded before any interrupt can arrive.
    // LTR marks the TSS descriptor busy in place.
    unsafe {
        *cpu.tss.get() = Tss::new();
        init_tss_ists(&mut *cpu.tss.get(), faults);
        let _ = (*cpu.tss.get()).set_ist(NMI_IST, nmi.landing());
        *cpu.gdt.get() = user::gdt(cpu.tss.get() as u64);
        let ptr = GdtPointer {
            limit: (core::mem::size_of::<[u64; 7]>() - 1) as u16,
            base: cpu.gdt.get() as u64,
        };
        asm!(
            "lgdt [{ptr}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov {tmp:e}, {data}",
            "mov ss, {tmp:x}",
            "mov ds, {tmp:x}",
            "mov es, {tmp:x}; xor {tmp:e}, {tmp:e}; mov fs, {tmp:x}; mov gs, {tmp:x}",
            "mov {tmp:e}, {tss}",
            "ltr {tmp:x}",
            ptr = in(reg) &ptr,
            code = const user::KERNEL_CODE,
            data = const user::KERNEL_DATA,
            tss = const user::TSS_SELECTOR,
            tmp = out(reg) _,
        );
    }
    wrmsr(MSR_IA32_STAR, user::STAR);
    wrmsr(
        MSR_IA32_LSTAR,
        fos_x86_syscall_entry as *const () as usize as u64,
    );
    wrmsr(MSR_IA32_FMASK, user::FMASK);
    wrmsr(MSR_IA32_KERNEL_GS_BASE, core::ptr::from_ref(cpu) as u64);
    wrmsr(MSR_IA32_EFER, rdmsr(MSR_IA32_EFER) | 1); // SCE
    // Whatever ran here before may have left watchpoints on.
    set_watches(&DebugRegs::empty(false));
}

#[allow(unsafe_code)]
fn install_checked_cr3(cfg: &HandoffConfig<'_>, heap: (u64, u64)) -> Result<u64, &'static str> {
    let (text_start, text_end) = (cfg.text_start, cfg.text_end);
    let bp_stub = fos_x86_bp_stub as *const () as usize as u64;
    if bp_stub < text_start || bp_stub >= text_end {
        return Err("stubs_outside_text_range");
    }

    // 1. Mask IRQs and install our IDT before switching CR3 so any fault terminates fail-closed.
    // SAFETY: Ring-0 interrupt mask during early CR3 switch.
    unsafe {
        asm!("cli", options(nomem, nostack));
    }
    let top = |stack: &BootCell<AlignedPage>| stack.get() as u64 + 4096;
    install_user_cpu(
        &USER_CPUS[0],
        [top(&IST_DB_STACK), top(&IST_DF_STACK)],
        &NMI_AREAS[0],
    );
    install_idt()?;

    // 2. Enable EFER.NXE (bit 11) BEFORE loading PTEs with bit 63 (NO_EXECUTE) set!
    let efer = rdmsr(MSR_IA32_EFER);
    wrmsr(MSR_IA32_EFER, efer | (1 << 11));

    // 3. Drop firmware global TLB entries before CR3 load; enable WP/SMEP/SMAP
    // and clear AC immediately after `mov cr3, {root}` so UEFI page tables with
    // user/RO bits cannot fault mid-handoff. Keep x87/SSE enabled for FXSAVE
    // while keeping AVX (OSXSAVE), PKE and FSGSBASE disabled.
    //
    // SAFETY: `X86Features::check_required` has already verified NX, SMEP, and SMAP via CPUID.
    unsafe {
        let mut cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
        // Clear CR4.PGE before loading our root so firmware global entries flush.
        cr4 &= !(1 << 7);
        asm!("mov cr4, {}", in(reg) cr4, options(nostack));
        // WP, SMEP, SMAP, OSFXSR, OSXMMEXCPT and CLAC activate in step 5 below.
        //
        //
        //
        //
        //
        //
    }

    // 4. Populate our static 4-level strict W^X identity page tables (`RO+X` `.text`, unmapped guard).
    let guards = BootStacks::guards(STACKS.get());
    let info_addr = HANDOFF.get() as u64;
    if !cfg.frames.excludes_boot_span(info_addr, BootPages::BYTES) {
        return Err("handoff_frame_overlap");
    }
    let run = cfg.frames.user_run().ok_or("user_run_missing")?;
    let stack_before: u64;
    // SAFETY: The BSP exclusively owns both aligned statics. Initialize the
    // copy under the firmware map. Only a shared borrow survives the switch.
    let (pml4_phys, snapshot) = unsafe {
        let page = &mut *HANDOFF.get();
        page.install(cfg.boot)?;
        let tables = &mut *EARLY_TABLES.get();
        let pml4_phys = &tables.pml4 as *const _ as u64;
        let pdpt_phys = &tables.pdpt as *const _ as u64;
        let pds_phys = [
            &tables.pds[0] as *const _ as u64,
            &tables.pds[1] as *const _ as u64,
            &tables.pds[2] as *const _ as u64,
            &tables.pds[3] as *const _ as u64,
        ];
        // One leaf table for each 2 MiB block that needs 4 KiB pages.
        let pts = &tables.pts;
        let pts_phys = core::array::from_fn(|split| &pts[split] as *const _ as u64);
        let user = user_image(cfg.boot.is_some());
        tables
            .build_identity_4g(
                pdpt_phys, pds_phys, pts_phys, text_start, text_end, guards, info_addr, user.stack,
            )
            .map_err(|_| "early_page_table_build_failed")?;
        if !cfg.frames.excludes_boot_span(user.program, 4096)
            || !cfg.frames.excludes_boot_span(user.gateway, 4096)
            || !cfg
                .frames
                .excludes_boot_span(user.stack, USER_DATA_PAGES * 4096)
            || !cfg.frames.excludes_boot_span(run, fos_frame_mm::USER_BYTES)
        {
            return Err("user_frame_overlap");
        }
        tables
            .install_user_image(pml4_phys, user)
            .map_err(|_| "user_mappings")?;
        threads::guard_stacks(tables, pml4_phys)?;
        asm!("mov {}, rsp", out(reg) stack_before, options(nomem, nostack, preserves_flags));
        prepare_fb_for_cr3(cfg, tables, pml4_phys);
        let mapped = |start, len| tables.maps_boot_data(pml4_phys, start, len);
        let cfg_addr = core::ptr::from_ref(cfg) as u64;
        let cfg_end = cfg_addr + core::mem::size_of_val(cfg) as u64;
        if !mapped(stack_before, cfg_end.saturating_sub(stack_before))
            || !BootStacks::check_backing(STACKS.get(), heap, cfg.frames, mapped)
            || !threads::stacks_are_right(cfg.frames, mapped)
            || !cfg.frames.prepare_heap(mapped)
            || !mapped(cfg_addr, core::mem::size_of_val(cfg) as u64)
            || !mapped(cfg.attempt.as_ptr() as u64, cfg.attempt.len() as u64)
            || cfg.boot.is_some_and(|input| !input.mapped(mapped))
            || cfg
                .smp
                .as_ref()
                .is_ok_and(|plan| !plan.memory_mapped(mapped))
            || !tables.maps_boot_info(pml4_phys, info_addr)
            || !tables.holds_run(pml4_phys, run)
        {
            return Err("handoff_mapping_invalid");
        }
        (pml4_phys, &*page)
    };

    // 5. Load our fresh PML4 into CR3 (flushes TLB and activates strict W^X + guard page!).
    // SAFETY: The checked root maps text RO+X, the copy RO+NX and the live stack RW+NX.
    let active: u64;
    let stack_after: u64;
    let (cr0_after, cr4_after): (u64, u64);
    unsafe {
        asm!("mov cr3, {root}", root = in(reg) pml4_phys, options(nostack));
        let (mut cr0, mut cr4): (u64, u64);
        asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        cr0 = (cr0 | (1 << 16) | (1 << 5) | (1 << 1)) & !((1 << 2) | (1 << 3));
        asm!("mov cr0, {}; mov {}, cr4", in(reg) cr0, out(reg) cr4, options(nostack));
        cr4 = (cr4 | (1 << 21) | (1 << 20) | (1 << 10) | (1 << 9))
            & !((1 << 22) | (1 << 18) | (1 << 16) | (1 << 7));
        asm!("mov cr4, {}; clac", in(reg) cr4, options(nostack));
        asm!("mov {a}, cr3; mov {s}, rsp; mov {w}, cr0; mov {f}, cr4",
            a = out(reg) active, s = out(reg) stack_after, w = out(reg) cr0_after, f = out(reg) cr4_after, options(nostack));
    }
    let retained = core::hint::black_box(cfg);
    let page = core::hint::black_box(snapshot);
    if active != pml4_phys
        || cr0_after & (1 << 16) == 0
        || cr4_after & ((1 << 21) | (1 << 20) | (1 << 7)) != ((1 << 21) | (1 << 20))
        || rdmsr(MSR_IA32_EFER) & (1 << 11) == 0
        || stack_before != stack_after
        || retained.text_start != text_start
        || retained.text_end != text_end
        || !page.matches(retained.boot)
    {
        return Err("handoff_changed_across_cr3");
    }
    // Whatever the firmware left in the user run never reaches a program.
    with_run(run, |window| window.fill(0)).map_err(|_| "user_run_mapping")?;
    Ok(guards[0])
}

#[allow(unsafe_code)]
fn install_idt() -> Result<(), &'static str> {
    let cs = read_cs();
    // SAFETY: Single-core BSP early bring-up; `EARLY_IDT` is static and lives forever.
    unsafe {
        let idt = &mut *EARLY_IDT.get();
        idt.set_gate(
            VECTOR_BP,
            fos_x86_bp_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_PF,
            fos_x86_pf_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_TIMER,
            fos_x86_timer_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_TICK,
            fos_x86_tick_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(VECTOR_LOOK, threads::look_stub(), cs, 0)?;
        idt.set_gate(VECTOR_CALL, threads::call_stub(), cs, 0)?;
        idt.set_gate(
            VECTOR_MSIX,
            fos_x86_msix_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_SPURIOUS,
            fos_x86_spurious_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_UD,
            fos_x86_ud_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        idt.set_gate(
            VECTOR_GP,
            fos_x86_gp_stub as *const () as usize as u64,
            cs,
            0,
        )?;
        for (vector, stub, ist) in [
            (0, fos_x86_fault0 as *const (), 0),
            (1, fos_x86_fault1 as *const (), 1),
            (VECTOR_NMI, fos_x86_nmi_stub as *const (), NMI_IST as u8),
            (7, fos_x86_fault7 as *const (), 0),
            (8, fos_x86_fault8 as *const (), 2),
            (11, fos_x86_fault11 as *const (), 0),
            (12, fos_x86_fault12 as *const (), 0),
            (16, fos_x86_fault16 as *const (), 0),
            (17, fos_x86_fault17 as *const (), 0),
            (19, fos_x86_fault19 as *const (), 0),
        ] {
            idt.set_gate(vector, stub as usize as u64, cs, ist)?;
        }
    }
    load_idt();
    Ok(())
}

#[allow(unsafe_code)]
fn trigger_breakpoint() {
    // SAFETY: Vector 3 (`#BP`) handler is installed in our IDT and returns cleanly via `iretq`.
    unsafe {
        asm!("int3", options(preserves_flags));
    }
}

#[allow(unsafe_code)]
fn probe_page<const STORE: bool>(index: usize) -> bool {
    let fault_slot = &PF_FIXUP_FAULT_RIP as *const AtomicU64 as u64;
    let recover_slot = &PF_FIXUP_RECOVER_RIP as *const AtomicU64 as u64;
    let recovered: u32;
    let target = if STORE {
        let Some(target) = BootPages::probe_target(HANDOFF.get(), index) else {
            return false;
        };
        target
    } else {
        let ptr = STACKS.get();
        let Some(&guard) = BootStacks::guards(ptr).get(index) else {
            return false;
        };
        ptr.cast::<u8>().with_addr(guard as usize)
    };
    // SAFETY: Only the BSP touches these BootCells. No borrow survives the
    // mapping check. The store targets a live byte even if WP is broken.
    // Vector 14 resumes only the instruction at 2: via iretq to 3:.
    unsafe {
        let before = if STORE { target.read_volatile() } else { 0 };
        asm!(
            "lea {fip}, [rip + 2f]",
            "lea {rip_rec}, [rip + 3f]",
            "mov [{fslot}], {fip}",
            "mov [{rslot}], {rip_rec}",
            "2:",
            ".if {store}",
            "mov byte ptr [{addr}], {changed}",
            ".else",
            "mov {rec:e}, dword ptr [{addr}]",
            ".endif",
            "xor {rec:e}, {rec:e}",
            "jmp 4f",
            "3:",
            "mov {rec:e}, 1",
            "4:",
            fip = out(reg) _,
            rip_rec = out(reg) _,
            fslot = in(reg) fault_slot,
            rslot = in(reg) recover_slot,
            addr = in(reg) target,
            changed = in(reg_byte) !before,
            store = const STORE as u8,
            rec = out(reg) recovered,
        );
        PF_FIXUP_FAULT_RIP.store(0, Ordering::Release);
        PF_FIXUP_RECOVER_RIP.store(0, Ordering::Release);
        recovered == 1 && (!STORE || target.read_volatile() == before)
    }
}

#[allow(unsafe_code)]
fn run_x2apic_oneshot_timer_check(cfg: &HandoffConfig<'_>) -> Result<(usize, bool), &'static str> {
    // SAFETY: Ring-0 interrupt mask during timer initialization.
    unsafe {
        asm!("cli", options(nostack));
    }
    TIMER_IRQ_COUNT.store(0, Ordering::Release);

    let t0 = rdtsc();
    // Two-step xAPIC -> x2APIC enable, TPR clear, SVR enable, and 8259 PIC mask.
    // Implemented below the ledgered unsafe sites so line numbers stay fixed.
    let mut pm = PmClock::start(cfg);
    enable_x2apic_clean();
    wrmsr(MSR_X2APIC_INIT_CNT, 0);
    if rdmsr(MSR_X2APIC_TIMER_IRR) & TIMER_IRR_BIT != 0 {
        return Err("x2apic_timer_already_pending");
    }
    // Divide by 16; LVT Timer = vector 32, one-shot mode, unmasked.
    wrmsr(MSR_X2APIC_DIV_CFG, 0x3);
    wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_TIMER as u64);
    let pm_start = pm.as_mut().and_then(|clock| clock.now().ok());
    wrmsr(MSR_X2APIC_INIT_CNT, 200_000);
    // IF is clear. Wait for the vector itself, independent of CPU spin speed.
    if !wait_x2apic_timer_pending() {
        return Err("x2apic_timer_not_pending");
    }
    record_calibrated_tick(pm_start, pm);
    // Confirm the vector did not deliver while IF remained clear.
    //
    let masked_irqs = TIMER_IRQ_COUNT.load(Ordering::Acquire);
    if masked_irqs != 0 {
        return Err("irq_fired_while_masked");
    }

    // Unmask IRQs and wait for the one-shot x2APIC interrupt to fire!
    // SAFETY: Vector 32 and vector 255 handlers are live in our IDT.
    unsafe {
        asm!("sti", options(nostack));
    }
    for _ in 0..50_000_000 {
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) >= 1 {
            break;
        }
        core::hint::spin_loop();
    }
    // SAFETY: Mask IRQs after timer verification completes.
    unsafe {
        asm!("cli", options(nostack));
    }
    let t1 = rdtsc();
    let fired = TIMER_IRQ_COUNT.load(Ordering::Acquire);
    if fired == 0 {
        return Err("x2apic_timer_did_not_fire");
    }
    if fired != 1 {
        return Err("x2apic_timer_multiple_irqs");
    }
    Ok((fired, t1 > t0))
}

/// Complete `FRM.02` G0 bare-metal bring-up after UEFI `ExitBootServices`.
/// Emits strict `LAB.06` ordered `FOS_BOOT:` markers on COM1 and powers off QEMU cleanly.
pub fn early_bringup(mut cfg: HandoffConfig<'_>, heap: (u64, u64), enter: BspEntry<'_>) -> ! {
    com1_init();
    compiler_fence(Ordering::SeqCst);

    // 1. Check required architectural CPU features via CPUID (§§6.5, 6.8).
    let raw_cpuid = probe_cpuid();
    let features = X86Features::from_raw(raw_cpuid);
    if let Err(missing) = features.check_required() {
        let mut details = MarkerBuf::new();
        details.add(format_args!("missing={}", missing.as_str()));
        emit_marker("handoff", cfg.attempt, details.as_str(), false);
        poweroff_qemu();
    }

    // 2. Qualify first-boot entropy sources (§6.8 — zero constant-seed fallback!).
    let mut rdrand_words = (!cfg.disable_hw_rng && features.rdrand)
        .then(sample_rdrand_words)
        .flatten();
    let mut rdseed_words = (!cfg.disable_hw_rng && features.rdseed)
        .then(sample_rdseed_words)
        .flatten();
    let mut fw = cfg.firmware_seed.take();
    let mut seed = match condition_boot_entropy(fw, rdrand_words, rdseed_words) {
        Ok(s) => s,
        Err(_) => {
            scrub_raw_entropy(&mut fw, &mut rdrand_words, &mut rdseed_words);
            emit_marker("handoff", cfg.attempt, "reason=no_entropy_source", false);
            poweroff_qemu();
        }
    };
    scrub_raw_entropy(&mut fw, &mut rdrand_words, &mut rdseed_words);
    // Exercise one draw (never printed!), derive one purpose-separated Nucleus seed,
    // and scrub Frame's conditioned state immediately (`fos-4954o`).
    // Nucleus must consume and wipe `boot_seed` before returning; Frame verifies it.
    let _canary_draw = seed.next_u64();
    let sources = seed.provenance().source_count();
    let mut boot_seed = Some(seed.derive_purpose_seed(b"frame.nucleus.csprng.v1"));
    seed.zeroize();
    // Raw firmware/hardware inputs and Frame's conditioned state are now all zeroed.
    // Only the single-use `boot_seed` slot survives until Nucleus wipes it.

    if !cfg.loader_scratch.retired(cfg.frames) {
        emit_marker("handoff", cfg.attempt, "reason=loader_scratch", false);
        poweroff_qemu();
    }
    let mut handoff_details = MarkerBuf::new();
    handoff_details.add(format_args!(
        "granule=4096 nx=1 smep=1 smap=1 x2apic=1 tsc_deadline={} invtsc={} entropy_sources={} acpi={} transfer_wiped=1",
        u8::from(features.tsc_deadline),
        u8::from(features.invtsc),
        sources,
        u8::from(cfg.acpi_rsdp.is_some()),
    ));
    emit_marker("handoff", cfg.attempt, handoff_details.as_str(), true);

    // 3. Early 4-level strict W^X paging, SMEP/SMAP/NXE/WP enable, unmapped guard page (`mmu`).
    let guard_addr = match install_checked_cr3(&cfg, heap) {
        Ok(addr) => addr,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            details.add(format_args!("reason={reason}"));
            emit_marker("mmu", cfg.attempt, details.as_str(), false);
            poweroff_qemu();
        }
    };
    let mut mmu_details = MarkerBuf::new();
    mmu_details.add(format_args!(
        "granule=4096 levels=4 wx=enforced smep=1 smap=1 guard=unmapped stack_mapped=1 handoff_mapped=1 bootinfo_bytes={} bootinfo_ro=1",
        cfg.boot.map_or(0, |b| b.wire.len()),
    ));
    emit_marker("mmu", cfg.attempt, mmu_details.as_str(), true);

    // 4. Trigger real `#BP` (int3) and `#PF` (unmapped guard page read) through installed IDT (`fos-721`).
    BP_COUNT.store(0, Ordering::Release);
    PF_COUNT.store(0, Ordering::Release);

    trigger_breakpoint();
    let bp_hits = BP_COUNT.load(Ordering::Acquire);
    let bp_rip_nonzero = BP_LAST_RIP.load(Ordering::Acquire) != 0;
    if bp_hits != 1 || !bp_rip_nonzero {
        emit_marker("trap", cfg.attempt, "reason=breakpoint_not_caught", false);
        poweroff_qemu();
    }

    let pf_recovered = probe_page::<false>(0);
    let pf_hits = PF_COUNT.load(Ordering::Acquire);
    let pf_cr2 = PF_LAST_CR2.load(Ordering::Acquire);
    let pf_err = PF_LAST_ERR.load(Ordering::Acquire);
    if !pf_recovered || pf_hits != 1 || pf_cr2 != guard_addr || pf_err != 0 {
        emit_marker("trap", cfg.attempt, "reason=page_fault_not_caught", false);
        poweroff_qemu();
    }

    for index in 0..BootPages::COUNT {
        let addr = HANDOFF.get() as u64 + index as u64 * fos_frame_mm::PAGE;
        if !probe_page::<true>(index)
            || PF_COUNT.load(Ordering::Acquire) != index + 2
            || !crate::idt::boot_info_write_fault(
                addr,
                PF_LAST_CR2.load(Ordering::Acquire),
                PF_LAST_ERR.load(Ordering::Acquire),
            )
        {
            emit_marker(
                "trap",
                cfg.attempt,
                "reason=boot_info_fault_mismatch",
                false,
            );
            poweroff_qemu();
        }
    }
    let info_err = PF_LAST_ERR.load(Ordering::Acquire);
    let protected = PF_COUNT.load(Ordering::Acquire).saturating_sub(pf_hits);
    let mut trap_details = MarkerBuf::new();
    trap_details.add(format_args!(
        "bp_vector=3 bp_count={bp_hits} pf_vector=14 pf_count={pf_hits} pf_err={pf_err} cr2_matched=1 info_write_fault=1 info_err={info_err} info_unchanged=1 protected={protected}",
    ));
    emit_marker("trap", cfg.attempt, trap_details.as_str(), true);
    component::check(&cfg);
    // 5. Bring up x2APIC one-shot timer with masked-during-init check (`timer`).
    let (timer_irqs, tsc_monotonic) = match run_x2apic_oneshot_timer_check(&cfg) {
        Ok(res) => res,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            details.add(format_args!("reason={reason}"));
            emit_marker("timer", cfg.attempt, details.as_str(), false);
            poweroff_qemu();
        }
    };
    let mut timer_details = MarkerBuf::new();
    timer_details.add(format_args!(
        "source=x2apic_oneshot irqs={timer_irqs} deferred_while_masked=1 tsc_monotonic={}",
        u8::from(tsc_monotonic),
    ));
    emit_marker("timer", cfg.attempt, timer_details.as_str(), true);
    check_deadlines(&cfg);
    threads::measure(&cfg);
    // FRM.07: start the other processors the MADT lists (`docs/spec/smp.md`),
    // then run the FRM.04 concurrent SMP frame-allocator check (`fos-gmu0o.8`).
    let started = start_secondaries(&cfg);
    let joined = emit_smp_and_mm(&cfg, &started);
    let _ = &started;

    // FRM.10: list the PCI functions on `FOS_PCI:` lines, stop their DMA and
    // claim the virtio-blk disk, the virtio-net function and the
    // virtio-console before Nucleus runs.
    let (claimed, nic, console) = scan_pci(&cfg);

    // Exercise the live pool with the new root active and IRQs masked.
    let mut ready = MarkerBuf::<READY_CAPACITY>::sized();
    let audited = joined.and_then(|()| cfg.frames.check_bootstrap(&mut ready));
    let result = audited.and_then(|()| {
        run_workers(
            &cfg,
            enter,
            claimed,
            nic,
            console,
            &mut boot_seed,
            &mut ready,
        )
    });
    match result {
        Ok(()) => emit_ready(cfg.attempt, ready.as_str(), true),
        Err(reason) => {
            scrub_opt_seed(&mut boot_seed);
            emit_ready(cfg.attempt, reason, false);
        }
    }
    finish(&cfg, result.is_ok());
}

/// Each secondary's report word (`smp::slot`).
static AP_REPORTS: [AtomicU64; smp::MAX_APS] = [const { AtomicU64::new(0) }; smp::MAX_APS];
/// The last start's generation.
static AP_GENERATION: AtomicU16 = AtomicU16::new(0);
const MSR_X2APIC_ICR: u32 = 0x830;
/// INIT, then startup with the vector in bits 7:0; both asserted, physical.
const ICR_INIT: u64 = 0x4500;
const ICR_STARTUP: u64 = 0x4600;

/// A secondary's first Rust, on its own stack, called by the 64-bit entry
/// with its slot and the page's generation: if its window is open, x2APIC
/// mode on, then its ID register swapped into the report word. It returns to
/// the stub, which parks the processor, joined or not.
extern "sysv64" fn fos_x86_ap_main(slot: u32, generation: u32) {
    let Some(word) = AP_REPORTS.get(slot as usize) else {
        return;
    };
    let generation = generation as u16;
    let open = smp::slot::open(generation);
    if word.load(Ordering::Acquire) != open {
        return;
    }
    let base = rdmsr(MSR_IA32_APIC_BASE);
    // Disabled, then xAPIC, then x2APIC: the direct step faults.
    wrmsr(MSR_IA32_APIC_BASE, base | (1 << 11));
    wrmsr(MSR_IA32_APIC_BASE, base | (1 << 11) | (1 << 10));
    let id = rdmsr(MSR_X2APIC_ID) as u32;
    // Fails if the window closed meanwhile: then the processor stays out.
    if word
        .compare_exchange(
            open,
            smp::slot::reported(generation, id),
            Ordering::AcqRel,
            Ordering::Relaxed,
        )
        .is_ok()
    {
        prepare_secondary(slot as usize);
        ap_joined_work(slot as usize + 1);
    }
}

/// What the start sequence drives here: this processor's interrupt command
/// register, the PM timer and the report slots.
struct Secondaries {
    port: u16,
}

impl smp::Machine for Secondaries {
    fn init(&mut self, apic: u32) {
        // The page and the open word must be visible before the processor
        // runs, and x2APIC register writes do not order stores.
        threads::settle_stores();
        wrmsr(MSR_X2APIC_ICR, (u64::from(apic) << 32) | ICR_INIT);
    }

    fn startup(&mut self, apic: u32, vector: u8) {
        let command = (u64::from(apic) << 32) | ICR_STARTUP | u64::from(vector);
        wrmsr(MSR_X2APIC_ICR, command);
    }

    fn count(&mut self) -> u32 {
        inl(self.port)
    }

    fn open(&mut self, slot: usize, word: u64) {
        if let Some(report) = AP_REPORTS.get(slot) {
            report.store(word, Ordering::Release);
        }
    }

    fn read(&mut self, slot: usize) -> u64 {
        AP_REPORTS
            .get(slot)
            .map_or(0, |report| report.load(Ordering::Acquire))
    }

    fn close(&mut self, slot: usize, from: u64, to: u64) -> Result<u64, u64> {
        AP_REPORTS.get(slot).map_or(Err(0), |report| {
            report.compare_exchange(from, to, Ordering::AcqRel, Ordering::Acquire)
        })
    }
}

/// `FRM.07`: start the processors the loader planned for. Their page and
/// stacks were checked mapped before the root switch.
#[allow(unsafe_code)]
fn start_secondaries(cfg: &HandoffConfig<'_>) -> Result<smp::SmpReport, smp::SmpRefusal> {
    let plan = cfg.smp?;
    let port = plan.clock().map_or(0, |(port, _)| port);
    let mut machine = Secondaries { port };
    if plan.ids().is_empty() {
        return Ok(smp::start(&plan, 0, 0, &mut machine));
    }
    let generation = AP_GENERATION
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    let to = smp::Entries {
        entry32: fos_x86_ap_entry32 as *const () as u64,
        entry64: fos_x86_ap_entry64 as *const () as u64,
        root: EARLY_TABLES.get() as u64,
        rust: cfg.ap_entry.unwrap_or(fos_x86_ap_main) as *const () as u64,
    };
    for report in &AP_REPORTS {
        report.store(0, Ordering::Relaxed);
    }
    AP_STACKS.store(plan.stacks(), Ordering::Release);
    // SAFETY: The stub is the bytes between two labels of one `global_asm`
    // block in `.text`, which stays mapped and readable. The startup page is
    // the one the loader reserved below 640 KiB as loader data, never in the
    // frame pool, and `install_checked_cr3` checked it mapped writable before
    // the switch. No secondary runs until the INIT below, so the BSP owns it.
    let vector = unsafe {
        let start = &raw const fos_x86_ap_stub_start;
        let end = &raw const fos_x86_ap_stub_end;
        let stub =
            core::slice::from_raw_parts(start, (end as usize).saturating_sub(start as usize));
        smp::fill_page(
            &mut *(plan.page() as *mut [u8; 4096]),
            &plan,
            stub,
            to,
            generation,
        )?
    };
    Ok(smp::start(&plan, vector, generation, &mut machine))
}

pub type BspEntry<'a> = &'a mut dyn FnMut(
    &fos_frame_mm::BootFrames,
    &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    &mut dyn core::fmt::Write,
    &mut user::UserEntry<'_>,
    &mut fos_frame_api::trap::LoadedEntry<'_>,
    LoadedWindow,
    &BootPages,
    Option<&mut dyn fos_frame_pci::Disk>,
    Option<&mut dyn fos_frame_pci::Nic>,
    Option<&mut dyn fos_frame_pci::Console>,
    &mut Option<[u8; 32]>,
) -> Result<(), &'static str>;

/// What `scan_pci` claimed for one kind of function.
type Claimed = Result<Option<fos_frame_pci::Claim>, crate::ecam::ScanError>;

/// Route the lent disk's MSI-X entry 0 to [`VECTOR_MSIX`] on this CPU
/// through a line Frame allocates in [`IRQS`] (`FRM.10`, fos-qjph; q35
/// only, by the owner's leave): the entry's page uncached in the identity
/// map, then the message for this CPU's x2APIC ID, all before bus mastering
/// is on. `None` when the disk has no MSI-X; otherwise the line, or why
/// not, `msix_fadt` when the FADT does not allow MSI. The loan's close masks
/// the entry and switches MSI-X off.
#[allow(unsafe_code)]
fn route_disk_msix(
    cfg: &HandoffConfig<'_>,
    lent: &mut fos_frame_pci::Lent<LoanPort>,
) -> Result<Option<IrqLine>, &'static str> {
    use fos_frame_pci::Device as _;
    let (msix, bars) = (lent.claim().msix, lent.claim().bars);
    let Some(m) = msix else {
        return Ok(None);
    };
    // ACPI: firmware that forbids MSI must not see it enabled. Nothing is
    // mapped or written, and the disk is served by polling.
    if !cfg.msi {
        return Err("msix_fadt");
    }
    let bar = bars
        .get(usize::from(m.table.bar))
        .copied()
        .flatten()
        .ok_or("msix_bar")?;
    let table = bar
        .base
        .checked_add(u64::from(m.table.offset))
        .ok_or("msix_bar")?;
    let page = table & ADDR_MASK_4K;
    if table - page + 16 > 4096 {
        return Err("msix_entry_page");
    }
    if !cfg.frames.excludes_boot_span(page, 4096) {
        return Err("msix_ram");
    }
    let apic = rdmsr(MSR_X2APIC_ID);
    if apic > 0xFE {
        return Err("msix_apic"); // 0xFF broadcasts; FRM.09 remaps the rest (TR-11)
    }
    if rdmsr(MSR_X2APIC_MSIX_IRR) & MSIX_IRR_BIT != 0 {
        return Err("msix_pending");
    }
    let active: u64;
    // SAFETY: The BSP owns the early root with IF clear and nothing else
    // changes it. `map_uncached_page` writes only this bundle: the unused
    // device table, then the one directory entry of a block still mapped
    // cached RW + NX to itself, with the same address and access for every
    // page of it and only `page`, a BAR page of the lent disk that holds no
    // free RAM, uncached. Frame never reached that block before, and
    // reloading CR3 (no global entries: CR4.PGE is clear) drops its cached
    // translation before anything reaches the page. The check that follows
    // requires the exact new leaves under this root.
    let mapped = unsafe {
        asm!("mov {}, cr3", out(reg) active, options(nomem, nostack, preserves_flags));
        let root = active & ADDR_MASK_4K;
        let tables = &mut *EARLY_TABLES.get();
        if tables.maps_mmio(root, page, 4096) {
            true
        } else if tables.map_uncached_page(root, page).is_ok() {
            asm!("mov cr3, {}", in(reg) active, options(nostack, preserves_flags));
            tables.maps_uncached_page(root, page)
        } else {
            false
        }
    };
    if !mapped {
        return Err("msix_unmapped");
    }
    // SAFETY: IF is clear, so the handler cannot run while this lives.
    let irqs = unsafe { &mut *IRQS.get() };
    let line = irqs
        .allocate_vector(VECTOR_MSIX as u16, 0, msix_line)
        .map_err(|_| "msix_vector")?;
    let route = fos_frame_pci::MsixRoute {
        entry: 0,
        address: MSI_ADDRESS | (apic << 12),
        data: VECTOR_MSIX as u32,
    };
    match lent.route_msix(table, route) {
        Ok(()) => Ok(Some(line)),
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "no message reaches a line without a route, and the refusal is returned"
            )]
            let _ = irqs.mask(line);
            Err(e.reason())
        }
    }
}

/// After the disk's loan ended: mask its line and read what it delivered.
#[allow(unsafe_code)]
fn msix_delivered(line: IrqLine) -> Result<fos_frame_pci::Delivered, &'static str> {
    // SAFETY: IF is clear, so the handler cannot run while this lives.
    let irqs = unsafe { &mut *IRQS.get() };
    irqs.mask(line).map_err(|_| "msix_vector")?;
    let deliveries = irqs.irq_seq(line.vector).map_err(|_| "msix_vector")?;
    Ok(fos_frame_pci::Delivered {
        entry: 0,
        vector: line.vector,
        deliveries,
    })
}

#[allow(unsafe_code)]
fn run_workers(
    cfg: &HandoffConfig<'_>,
    enter: BspEntry<'_>,
    claimed: Claimed,
    nic: Claimed,
    console: Claimed,
    boot_seed: &mut Option<[u8; 32]>,
    out: &mut MarkerBuf<READY_CAPACITY>,
) -> Result<(), &'static str> {
    // The first guard and all protected stores ran in the trap stage.
    if !probe_page::<false>(1)
        || PF_COUNT.load(Ordering::Acquire) != BootPages::COUNT + 2
        || PF_LAST_CR2.load(Ordering::Acquire) != BootStacks::guards(STACKS.get())[1]
        || PF_LAST_ERR.load(Ordering::Acquire) != 0
    {
        return Err("reason=worker_guard");
    }
    let mut saved = [None; 2];
    let pages = core::array::from_fn(|i| {
        DISK_PAGES
            .get()
            .cast::<AlignedPage>()
            .wrapping_add(i)
            .expose_provenance() as u64
    });
    let mut lent = match claimed {
        Ok(Some(claim)) => {
            let clock = PmClock::start(cfg);
            fos_frame_pci::Lent::new(claim, pages, LoanPort { clock })
        }
        _ => None,
    };
    let routed = match (&claimed, lent.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(_)), Some(lent)) => route_disk_msix(cfg, lent),
    };
    let nic_pages = core::array::from_fn(|i| {
        NIC_PAGES
            .get()
            .cast::<AlignedPage>()
            .wrapping_add(i)
            .expose_provenance() as u64
    });
    let mut lent_nic = match nic {
        Ok(Some(claim)) => fos_frame_pci::LentNic::new(claim, nic_pages, LoanPort::default()),
        _ => None,
    };
    let console_pages = core::array::from_fn(|i| {
        CONSOLE_PAGES
            .get()
            .cast::<AlignedPage>()
            .wrapping_add(i)
            .expose_provenance() as u64
    });
    let mut lent_console = match console {
        Ok(Some(claim)) => {
            fos_frame_pci::LentConsole::new(claim, console_pages, LoanPort::default())
        }
        _ => None,
    };
    // The frames behind the window, and a run for each program that may wait
    // outside it (`fos-tak1`). The pool set them all aside before it lent any
    // frame, and takes none of them back.
    let mut loaded = LoadedRun::over(cfg);
    loaded.listed = cfg.smp.map_or(1, |plan| plan.listed() as u16);
    let entered = enter(
        cfg.frames,
        &mut |id| {
            let context = saved.get_mut(id).ok_or("reason=worker_id")?;
            let top = BootStacks::top(STACKS.get(), id).ok_or("reason=worker_id")?;
            let base = context.unwrap_or(top);
            if context.is_some() && base != top.wrapping_sub(16) {
                return Err("reason=worker_stack");
            }
            let prior = TIMER_IRQ_COUNT.load(Ordering::Acquire);
            if rdmsr(MSR_X2APIC_TIMER_IRR) & TIMER_IRR_BIT != 0 {
                return Err("reason=worker_pending");
            }
            wrmsr(MSR_X2APIC_INIT_CNT, 200_000);
            let sp: *mut u8;
            let ordinal: u64;
            // SAFETY: The sole BSP owns these disjoint, aligned, RW+NX stacks.
            // Only the fixed integer worker runs on them. The timer stub preserves
            // its GPRs. Its interrupt frame grows below the two local words. No
            // Rust references or return addresses cross the suspension point.
            // Every path restores the dispatcher stack and IF=0 before returning.
            unsafe {
                asm!(
                    "mov r11, rsp",
                    "mov rsp, r8",
                    "test r9, r9",
                    "jnz 2f",
                    "push r10",
                    "push 0",
                    "2:",
                    "xor eax, eax",
                    "cmp [rsp + 8], r10",
                    "jne 5f",
                    "mov ecx, 50000000",
                    "sti",
                    "3:",
                    "pause",
                    "cmp [rdx], rsi",
                    "jne 4f",
                    "dec ecx",
                    "jnz 3b",
                    "4:",
                    "cli",
                    "inc qword ptr [rsp]",
                    "mov rax, [rsp]",
                    "5:",
                    "mov r8, rsp",
                    "mov rsp, r11",
                    inout("r8") base => sp,
                    in("r9") usize::from(context.is_some()), in("r10") id + 1,
                    in("rdx") &TIMER_IRQ_COUNT, in("rsi") prior,
                    out("rax") ordinal, clobber_abi("sysv64"),
                );
            }
            if TIMER_IRQ_COUNT.load(Ordering::Acquire) != prior.wrapping_add(1)
                || ordinal == 0
                || sp != top.wrapping_sub(16)
            {
                return Err("reason=worker_tick");
            }
            *context = Some(sp);
            Ok(ordinal)
        },
        out,
        &mut |step| enter_user(step, cfg.boot.is_some()),
        &mut |step| loaded.step(step),
        LOADED,
        // SAFETY: The BSP finished every store probe. The reserved pages
        // remain supervisor RO+NX under this root for the entire call.
        unsafe { &*HANDOFF.get() },
        lent.as_mut().map(|d| d as &mut dyn fos_frame_pci::Disk),
        lent_nic.as_mut().map(|n| n as &mut dyn fos_frame_pci::Nic),
        lent_console
            .as_mut()
            .map(|c| c as &mut dyn fos_frame_pci::Console),
        boot_seed,
    );
    let entered = finish_boot_seed(entered, boot_seed);
    let read = match (&claimed, lent.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.close().map(|(n, digest)| Some((claim, n, digest))),
    };
    if let Ok(line) = crate::ecam::read_line(cfg.attempt, read) {
        com1_write_str(line.as_str());
    }
    // The loan has ended: the entry is masked and MSI-X off.
    let irq = match (&claimed, routed) {
        (Ok(Some(claim)), Ok(Some(line))) => msix_delivered(line).map(|d| Some((claim, d))),
        (_, Ok(_)) => Ok(None),
        (_, Err(reason)) => Err(reason),
    };
    if let Ok(line) = crate::ecam::irq_line(cfg.attempt, irq) {
        com1_write_str(line.as_str());
    }
    let volume = match (&claimed, lent.as_ref()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.volume().map(|volume| Some((claim, volume))),
    };
    if let Ok(line) = crate::ecam::volume_line(cfg.attempt, volume) {
        com1_write_str(line.as_str());
    }
    let data = match (&claimed, lent.as_ref()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.data().map(|data| Some((claim, data))),
    };
    if let Ok(line) = crate::ecam::data_line(cfg.attempt, data) {
        com1_write_str(line.as_str());
    }
    let arp = match (&nic, lent_nic.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.close().map(|arp| Some((claim, arp))),
    };
    if let Ok(line) = crate::ecam::arp_line(cfg.attempt, arp) {
        com1_write_str(line.as_str());
    }
    let printed = match (&console, lent_console.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.close().map(|printed| Some((claim, printed))),
    };
    if let Ok(line) = crate::ecam::printed_line(cfg.attempt, printed) {
        com1_write_str(line.as_str());
    }
    // `fos-jotdz`: what Frame saw of the loaded program, once it is complete,
    // after the run its supervisor killed, if any (`fos-lbmwn`).
    let mut line = MarkerBuf::new();
    if loaded
        .record
        .write_kill_line(&mut line, "x86_64", cfg.attempt)
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
    let mut line = MarkerBuf::new();
    if loaded
        .record
        .write_line(&mut line, "x86_64", cfg.attempt)
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
    entered?;
    if !loaded.record.complete() {
        return Err("reason=loaded_missing");
    }
    let irqs = TIMER_IRQ_COUNT.load(Ordering::Acquire);
    if irqs != loaded.record.timer_irqs() {
        return Err("reason=worker_irq_count");
    }
    write!(out, " ticks={} guards=2", irqs - 1).map_err(|_| "reason=worker_marker")
}

fn user_image(boot_file: bool) -> UserImage {
    UserImage {
        boot_file,
        program: &raw const fos_x86_user_program as u64,
        gateway: &raw const fos_x86_user_gateway as u64,
        stack: USER_DATA.get() as u64,
        info: HANDOFF.get() as u64,
    }
}

#[allow(unsafe_code)]
fn enter_user(step: UserStep, boot_file: bool) -> Result<UserStop, &'static str> {
    let image = user_image(boot_file);
    let root = EARLY_TABLES.get() as u64;
    let plan = image.plan(step).ok_or("reason=user_plan")?;
    let cpu = user_cpu().ok_or("reason=user_cpu")?;
    let active: u64;
    // SAFETY: Reading CR3 has no side effects. The BSP owns the root and
    // USER_DATA; after the final bootstrap exit step, scrub USER_DATA[0].
    let trap = unsafe {
        asm!("mov {}, cr3", out(reg) active, options(nomem, nostack, preserves_flags));
        let mapped = (*EARLY_TABLES.get()).maps_user_image(root, image);
        if active & ADDR_MASK_4K != root || !mapped || cpu.kernel_rsp.load(Ordering::Acquire) != 0 {
            return Err("reason=user_root");
        }
        let mut regs = [0; 16];
        regs[user::RAX] = plan.value;
        let trap = enter_ring3(cpu, plan, &regs, &mut user::ThreadState::FRESH.clone());
        if step == UserStep::AfterBadHandle
            && (*EARLY_TABLES.get()).retire_user_image(root, image).is_ok()
        {
            asm!("mov cr3, {}", in(reg) root, options(nostack, preserves_flags));
            let s = &mut (*USER_DATA.get())[0].0;
            s.fill(0);
            core::hint::black_box(s);
        }
        trap
    };
    image.stop(step, trap, root).ok_or(match step {
        UserStep::Isolation => "reason=ring3_isolation",
        UserStep::BootFile => "reason=ring3_file",
        UserStep::Start { .. } => "reason=ring3_yield",
        UserStep::AfterYield { .. } => "reason=ring3_duplicate",
        UserStep::AfterDuplicate { .. } => "reason=ring3_replace",
        UserStep::AfterReplace { .. } => "reason=ring3_stale_copy",
        UserStep::AfterStaleCopy { .. } => "reason=ring3_close_copy",
        UserStep::AfterDuplicateClose { .. } => "reason=ring3_close",
        UserStep::AfterClose { .. } => "reason=ring3_retry",
        UserStep::AfterBadHandle => "reason=ring3_exit",
    })
}

/// Enter ring 3 with a checked plan, every integer register from `regs`, in
/// encoding order, and the rest of the program's state from `thread`, which
/// holds what the program left there afterwards. Return the trap that ended
/// the entry. DS, ES, FS and GS hold null selectors at every return to it.
fn enter_ring3(
    cpu: &'static UserCpu,
    plan: user::EntryPlan,
    regs: &[u64; 16],
    thread: &mut user::ThreadState,
) -> UserTrap {
    let gs_base = thread.gs_base();
    enter_ring3_with_gs(cpu, plan, regs, thread, gs_base)
}

/// [`enter_ring3`] with a GS base that need not be the program's own, which
/// only a probe gives it. It is a canonical address.
#[allow(unsafe_code)]
fn enter_ring3_with_gs(
    cpu: &'static UserCpu,
    plan: user::EntryPlan,
    regs: &[u64; 16],
    thread: &mut user::ThreadState,
    gs_base: u64,
) -> UserTrap {
    // `ThreadState` took only lower-half canonical addresses for its bases.
    wrmsr(MSR_IA32_FS_BASE, thread.fs_base());
    wrmsr(MSR_IA32_GS_BASE, gs_base);
    // Only a program with watchpoints pays for them, before and after.
    let watched = thread.watch().active_mask != 0;
    if watched {
        set_watches(thread.watch());
    }
    // SAFETY: `cpu` is this processor's block (`user_cpu`), and no reference
    // into it survives the entry. Only
    // a plan `X86UserContext::validate` checked (a linked or loaded entry, a
    // sealed gateway resume, or a tick's) reaches `fos_x86_user_enter`, which
    // reads `regs` before the transfer. It comes back only through
    // `fos_x86_user_resume`, with callee-saved registers restored and IRQs
    // masked. The kernel is built without x87 and SSE, so those registers hold
    // only ring 3's values: FXRSTOR loads them from the 16-byte aligned area
    // in `thread`, which R12 names across the call, and FXSAVE stores them
    // back. The area holds `FRESH` or what FXSAVE wrote, so its MXCSR has no
    // reserved bit. FNINIT first clears the x87 pointers some processors leave
    // out of both. Null data selectors have no effect in 64-bit kernel mode.
    let trap = unsafe {
        *cpu.trap.get() = UserTrap::default();
        asm!(
            "fninit",
            "fxrstor64 [r12]",
            "call {enter}",
            "fxsave64 [r12]",
            "xor eax, eax",
            "mov ds, eax",
            "mov es, eax",
            "mov fs, eax",
            "mov gs, eax",
            enter = sym fos_x86_user_enter,
            in("r12") thread.fx_area(),
            in("rdi") regs.as_ptr(),
            in("rsi") plan.pc,
            in("rdx") plan.sp,
            in("rcx") u64::from(plan.transfer == UserReturnPlan::Sysret),
            in("r8") plan.flags,
            in("r9") core::ptr::from_ref(cpu),
            clobber_abi("sysv64"),
        );
        *cpu.trap.get()
    };
    cpu.kernel_rsp.store(0, Ordering::Release);
    if watched {
        set_watches(&DebugRegs::empty(false));
    }
    trap
}

/// One run behind a block of the loaded window, through Frame's own mapping,
/// for staging, copies and scrubbing. Refused while a loaded program can
/// reach any run: callers hide or retire it first, with the TLB flushed.
#[allow(unsafe_code)]
fn with_run<R>(run: u64, op: impl FnOnce(&mut [u8]) -> R) -> Result<R, &'static str> {
    // SAFETY: The shared read of the BSP-owned tables ends at the check. It
    // found the run's one identity block writable and no user table linked,
    // so the whole slice is mapped and ring 3 cannot reach it. The pool took
    // the loaded runs out for good and only this function names them, on the
    // BSP. A call inside another names another run (`with_runs`).
    let window = unsafe {
        if !(*EARLY_TABLES.get()).holds_run(EARLY_TABLES.get() as u64, run) {
            return Err("reason=loaded_map");
        }
        core::slice::from_raw_parts_mut(
            core::ptr::with_exposed_provenance_mut::<u8>(run as usize),
            fos_frame_mm::USER_BYTES as usize,
        )
    };
    Ok(op(window))
}

/// Change the live tables, then reload CR3: every leaf is non-global, so the
/// reload drops each stale translation of the pages `op` changed.
#[allow(unsafe_code)]
fn with_live_tables(
    op: impl FnOnce(&mut EarlyPageTables, u64) -> Result<(), PagingError>,
) -> Result<(), &'static str> {
    let root = EARLY_TABLES.get() as u64;
    // SAFETY: The BSP exclusively owns the early tables; no reference to
    // them is live across this call. The CR3 reload names the same root.
    unsafe {
        let active: u64;
        asm!("mov {}, cr3", out(reg) active, options(nomem, nostack, preserves_flags));
        if active & ADDR_MASK_4K != root {
            return Err("reason=loaded_root");
        }
        let result = op(&mut *EARLY_TABLES.get(), root);
        asm!("mov cr3, {}", in(reg) active, options(nostack, preserves_flags));
        result.map_err(|_| "reason=loaded_map")
    }
}

/// Frame's loaded window (`fos-jotdz`), its staged and parked images, last
/// stop, thread state, `FOS_PROC:` record and clocks. The free runs are zero
/// (`fos-1njuo`). User time spans all Linux images on this CPU (`fos-1sq19`).
#[derive(Default)]
struct LoadedRun {
    runs: [Option<u64>; LOADED_BLOCKS],
    staged: Option<LoadedWindow>,
    image: Option<LoadedImage>,
    last: Option<(UserTrap, LoadedStop)>,
    thread: user::ThreadState,
    record: LoadedRecord,
    clock: Option<RunClock>,
    user_ns: u64,
    tick: u32,
    free: [Option<u64>; LOADED_POOL],
    parked: [Option<Parked>; LOADED_SPARES],
    /// Whether the pool set the fixed window's frames aside (`fos-1njuo`).
    hole: bool,
    boot_file: bool,
    bootstrap_retired: bool,
    kept: Option<KeptImage>,
    /// How many processors the firmware lists.
    listed: u16,
}

impl LoadedRun {
    const ORDER: &'static str = "reason=loaded_order";

    fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        // Delegated below the ledgered unsafe sites so line numbers stay fixed.
        // Handles Native calls, Linux syscalls (FOS-INV-11), SMAP UserCopy,
        // and loaded-page retirement/kill without shifting hw.rs unsafe rows.
        self.step_impl(step)
    }

    fn frames(&self) -> Result<LoadedFrames, &'static str> {
        Ok(LoadedFrames {
            runs: self.runs,
            gateway: &raw const fos_x86_call_gateway as u64,
        })
    }

    /// Copy one piece of the next program in, each block's on a run from the
    /// pool, all zero before it.
    fn stage(&mut self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        self.stage_impl(va, src)
        // Delegated below the ledgered unsafe sites so line numbers stay fixed.
        //
        //
    }

    /// Map the staged image and enter. A refused image leaves nothing staged.
    fn start(&mut self, image: LoadedImage) -> Result<LoadedStop, &'static str> {
        let Some(staged_window) = self.staged.take() else {
            return Err(Self::ORDER);
        };
        if self.image.is_some() || !self.record.startable() {
            return Err(Self::ORDER);
        }
        let mapped = self
            .accept(&image, staged_window)
            .and_then(|()| self.retire_bootstrap_user())
            .and_then(|()| user::loaded_start(&image).ok_or("reason=loaded_plan"))
            .and_then(|entry| {
                let frames = self.frames()?;
                with_live_tables(|tables, root| tables.install_loaded(root, frames, &image))?;
                Ok(entry)
            });
        let (plan, regs) = match mapped {
            Ok(entry) => entry,
            Err(reason) => {
                self.release()?;
                return Err(reason);
            }
        };
        self.image = Some(image);
        self.thread = user::ThreadState::FRESH;
        self.enter(&image, plan, &regs)
    }

    fn resume(&mut self, call: Option<(u64, u64)>) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((trap, LoadedStop::Call { id, .. })) = self.last else {
            return Err(Self::ORDER);
        };
        // Match AfterYield strictly to THREAD_YIELD_ID and AfterCall to handle stubs.
        let (plan, regs) = match call {
            None if id == THREAD_YIELD_ID => user::loaded_resume(&image, &trap),
            Some((v, s)) if id != THREAD_YIELD_ID => user::loaded_resume_call(&image, &trap, v, s),
            _ => return Err(Self::ORDER),
        }
        .ok_or("reason=loaded_resume")?;
        self.enter(&image, plan, &regs)
    }

    #[allow(unsafe_code)]
    fn enter(
        &mut self,
        image: &LoadedImage,
        plan: user::EntryPlan,
        regs: &[u64; 16],
    ) -> Result<LoadedStop, &'static str> {
        let root = EARLY_TABLES.get() as u64;
        let frames = self.frames()?;
        // SAFETY: A shared read of the BSP-owned tables; it ends before the
        // privilege transfer.
        let mapped = unsafe { (*EARLY_TABLES.get()).maps_loaded(root, frames, image) };
        let cpu = user_cpu().ok_or("reason=user_cpu")?;
        if !mapped || cpu.kernel_rsp.load(Ordering::Acquire) != 0 {
            return Err("reason=loaded_root");
        }
        let trap = self.enter_for_a_tick(cpu, image, plan, regs)?;
        let stop = user::loaded_stop(image, &trap, root);
        self.last = Some((trap, stop));
        Ok(stop)
    }

    /// Unmap every loaded page, flush, then scrub the runs back to the pool.
    fn retire(&mut self) -> Result<LoadedStop, &'static str> {
        let image = self.image.take().ok_or(Self::ORDER)?;
        let frames = self.frames()?;
        self.last = None;
        with_live_tables(|tables, root| tables.retire_loaded(root, frames, &image))?;
        self.release()?;
        Ok(LoadedStop::Retired)
    }
}

// The pages the claimed disk may reach while the boot path reads it: three
// rings, a buffer and a request's ends. Only the lent disk names them.
static DISK_PAGES: BootCell<[AlignedPage; fos_frame_pci::DISK_PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; fos_frame_pci::DISK_PAGES]);

// The pages the claimed network function may reach while the boot path
// resolves its gateway: three rings and one buffer for each of its two
// queues. Only the lent network function names them.
static NIC_PAGES: BootCell<[AlignedPage; fos_frame_pci::NIC_PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; fos_frame_pci::NIC_PAGES]);

// The pages the claimed console may reach while the boot path prints its
// first line: three rings and one buffer for port 0's transmit queue. Only
// the lent console names them.
static CONSOLE_PAGES: BootCell<[AlignedPage; fos_frame_pci::CONSOLE_PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; fos_frame_pci::CONSOLE_PAGES]);

/// Raw access for the functions Frame lends the boot path. Only a
/// `fos_frame_pci::Loan`, the disk's, the network function's or the
/// console's, reaches these, each time at an address it checked. The disk's
/// has a clock, so that a wait for it is bounded by time.
#[derive(Default)]
struct LoanPort {
    clock: Option<PmClock>,
}

impl fos_frame_pci::Port for LoanPort {
    fn now(&mut self) -> Option<u64> {
        self.clock.as_mut()?.now().ok()
    }

    #[allow(unsafe_code)]
    fn register(&mut self, va: u64, len: u8, store: Option<u32>) -> u32 {
        // SAFETY: A loan passes `len` bytes (1, 2 or 4) aligned to their
        // size, inside a memory BAR `ecam::claim` mapped uncached in this
        // root for the loan's function, at a configuration dword of it inside
        // its ECAM window, which `scan` checked is mapped uncached, or, from
        // Frame's own MSI-X routing and the loan's close only, in the table
        // entry `route_disk_msix` checked is mapped uncached; the borrower's
        // `Claim::register` refuses the table. None holds RAM or a Rust
        // object. One volatile access of that width is one bus transaction,
        // and uncached accesses stay in program order with the ring stores
        // before them.
        unsafe {
            match (len, store) {
                (1, None) => u32::from(core::ptr::read_volatile(va as *const u8)),
                (2, None) => u32::from(core::ptr::read_volatile(va as *const u16)),
                (4, None) => core::ptr::read_volatile(va as *const u32),
                (1, Some(value)) => {
                    core::ptr::write_volatile(va as *mut u8, value as u8);
                    0
                }
                (2, Some(value)) => {
                    core::ptr::write_volatile(va as *mut u16, value as u16);
                    0
                }
                (4, Some(value)) => {
                    core::ptr::write_volatile(va as *mut u32, value);
                    0
                }
                _ => u32::MAX,
            }
        }
    }

    #[allow(unsafe_code)]
    fn wait_interrupt(&mut self) -> Option<u64> {
        let before = MSIX_DELIVERED.load(Ordering::Acquire);
        // IF is clear: the disk's interrupt waits in the IRR.
        if !(0..MSIX_POLLS).any(|_| rdmsr(MSR_X2APIC_MSIX_IRR) & MSIX_IRR_BIT != 0) {
            return None;
        }
        // SAFETY: The MSI-X, timer and spurious gates are live in this IDT
        // and the vector is pending. IF is set only inside this block, which
        // holds no Rust reference, names every caller-saved register
        // clobbered for the handlers that may run in it, and leaves with IF
        // clear. A timer tick cannot be armed: each worker tick fires before
        // the next is armed.
        unsafe {
            asm!(
                "mov ecx, 1000000",
                "sti",
                "2:",
                "pause",
                "cmp [rdx], rsi",
                "jne 3f",
                "dec ecx",
                "jnz 2b",
                "3:",
                "cli",
                in("rdx") &MSIX_DELIVERED, in("rsi") before,
                clobber_abi("sysv64"),
            );
        }
        let delivered = MSIX_DELIVERED.load(Ordering::Acquire);
        // SAFETY: IF is clear again, so the handler cannot run while this
        // shared borrow lives.
        let seq = unsafe { (*IRQS.get()).irq_seq(VECTOR_MSIX as u16) };
        let taken = rdmsr(MSR_X2APIC_MSIX_IRR) & MSIX_IRR_BIT == 0;
        (delivered > before && seq == Ok(delivered) && taken).then_some(delivered)
    }

    #[allow(unsafe_code)]
    fn page(&mut self, va: u64, access: fos_frame_pci::PageAccess<'_>) {
        use fos_frame_pci::PageAccess;
        let at = core::ptr::with_exposed_provenance_mut::<u8>(va as usize);
        // SAFETY: A loan passes an access inside one of its own pages,
        // `DISK_PAGES` for the disk, `NIC_PAGES` for the network function or
        // `CONSOLE_PAGES` for the console,
        // which only that loan names: identity-mapped RW+NX write-back RAM in
        // the image, with no Rust reference to it. The device may write the
        // bytes at any time, so each is copied by one volatile access; a
        // `u16` is aligned. x86 keeps stores in order and loads in order and
        // its DMA is coherent, so release and acquire need only fences that
        // stop the compiler moving the other accesses.
        unsafe {
            match access {
                PageAccess::Read(out) => {
                    for (i, byte) in out.iter_mut().enumerate() {
                        *byte = at.add(i).read_volatile();
                    }
                }
                PageAccess::Write(bytes) => {
                    for (i, &byte) in bytes.iter().enumerate() {
                        at.add(i).write_volatile(byte);
                    }
                }
                PageAccess::Release(value) => {
                    core::sync::atomic::fence(Ordering::Release);
                    at.cast::<u16>().write_volatile(value.to_le());
                }
                PageAccess::Acquire(out) => {
                    *out = u16::from_le(at.cast::<u16>().read_volatile());
                    core::sync::atomic::fence(Ordering::Acquire);
                }
            }
        }
    }
}

/// FRM.10: list every PCI function the MCFG windows name, then clear bus
/// mastering on each, because nothing has been granted a device yet (plan
/// §11.1). Only when every function is quiet, claim the first virtio-blk
/// function, then the first virtio-net function, then the first
/// virtio-console: size its BARs, map its
/// memory BARs uncached and switch memory decoding on, bus mastering still
/// off. Each refuses before any access unless the active root maps each
/// window to itself uncached and the PAT keeps PWT and PCD uncached. A
/// refusal ends its line with the reason.
#[allow(unsafe_code)]
fn scan_pci(cfg: &HandoffConfig<'_>) -> (Claimed, Claimed, Claimed) {
    const MSR_IA32_PAT: u32 = 0x277;
    let pat = rdmsr(MSR_IA32_PAT);
    // CPUID 0x8000_0008 EAX[7:0] is the physical address width; 36 bits
    // when the leaf is missing.
    let phys_bits = if cpuid_query(0x8000_0000, 0).0 >= 0x8000_0008 {
        cpuid_query(0x8000_0008, 0).0 & 0xFF
    } else {
        36
    };
    let found = |ecam: &fos_frame_pci::Ecam, p: &fos_frame_pci::Present| {
        if let Ok(line) = crate::ecam::function_line(cfg.attempt, ecam, p) {
            com1_write_str(line.as_str());
        }
    };
    let active: u64;
    // SAFETY: Reading CR3 has no side effects. The BSP owns the early root
    // and nothing changes it during the scan. Before their first access,
    // `ecam::scan` and `ecam::quiesce` require the root CR3 names to be this
    // bundle and to map every byte of each window to itself uncached,
    // writable and never executable. `scan` reads only aligned identity,
    // class and header dwords inside a checked window, which changes no
    // device state. `quiesce` also writes, only to the command dword of a
    // function that read present: bus mastering clear and every other
    // command bit as read, the status half as zeros, which clears nothing.
    // No DMA has been set up, so stopping bus mastering ends nothing Frame
    // relies on. `claim` runs only once every function is quiet, once each
    // for the first virtio-blk function, the first virtio-net function and
    // the first virtio-console. Each time it writes that function's BAR
    // dwords with decoding off, restoring each, then sets memory decoding in
    // its command dword and reads its first 256 configuration bytes as aligned
    // dwords, clearing decoding again if their capabilities are refused. Its page-table
    // writes fill only entries that are not present, in this bundle, for
    // addresses below the physical width, so no cached translation changes
    // and the image and stacks stay as mapped. Nothing reaches a BAR here.
    let (result, quiet, claimed, nic, console, nvme) = unsafe {
        asm!("mov {}, cr3", out(reg) active, options(nomem, nostack, preserves_flags));
        let root = active & ADDR_MASK_4K;
        let read = |addr: u64| core::ptr::read_volatile(addr as *const u32);
        let write = |addr: u64, value: u32| core::ptr::write_volatile(addr as *mut u32, value);
        let tables = &*EARLY_TABLES.get();
        let result = crate::ecam::scan(&cfg.ecam, tables, root, pat, read, found);
        let quiet = crate::ecam::quiesce(&cfg.ecam, tables, root, pat, read, write);
        let tables = &mut *EARLY_TABLES.get();
        let (ecam, blk) = (&cfg.ecam, &fos_frame_pci::VIRTIO_BLK);
        let (net, con) = (&fos_frame_pci::VIRTIO_NET, &fos_frame_pci::VIRTIO_CONSOLE);
        let claimed =
            crate::ecam::claim(quiet, ecam, tables, root, pat, phys_bits, blk, read, write);
        let nic = crate::ecam::claim(quiet, ecam, tables, root, pat, phys_bits, net, read, write);
        let console =
            crate::ecam::claim(quiet, ecam, tables, root, pat, phys_bits, con, read, write);
        let low = |b, l| nvme_low_mmio_allowed(cfg, root, b, l);
        let (nvme, flush) =
            crate::ecam::claim_nvme(quiet, ecam, tables, root, pat, phys_bits, low, read, write);
        if flush {
            asm!("mov cr3, {}", in(reg) active, options(nostack, preserves_flags));
        }
        (result, quiet, claimed, nic, console, nvme)
    };
    // The new entries are in memory before anything reaches a BAR.
    core::sync::atomic::fence(Ordering::SeqCst);
    let windows = cfg.ecam.iter().flatten().count();
    if let Ok(line) = crate::ecam::inventory_line(cfg.attempt, windows, result) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::quiesce_line(cfg.attempt, quiet) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::claim_line(
        cfg.attempt,
        claimed.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        com1_write_str(line.as_str());
    }
    let cl = claimed.as_ref().map(Option::as_ref).map_err(|e| *e);
    if let Ok(line) = crate::ecam::caps_line(cfg.attempt, cl) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::nic_line(
        cfg.attempt,
        nic.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::caps_line(
        cfg.attempt,
        nic.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::console_line(
        cfg.attempt,
        console.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        com1_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::caps_line(
        cfg.attempt,
        console.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        com1_write_str(line.as_str());
    }
    probe_nvme_if_present(cfg.attempt, nvme);
    (claimed, nic, console)
}

/// The `ready` record in its larger buffer (fos-a5cnf), kept here so the
/// unsafe ledger's line numbers stay put.
fn emit_ready(attempt: &str, details: &str, ok: bool) {
    if let Ok(line) = ready_line(attempt, details, ok) {
        com1_write_str(line.as_str());
    }
    fb_write_halt_notice(ok);
}

impl LoadedRun {
    fn step_impl(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::ReadUser { va, dst } => self.read_user(va, dst),
            LoadedStep::WriteUser { va, src } => self.write_user(va, src),
            LoadedStep::SetThreadPointer(addr) => self.set_thread_pointer(addr),
            LoadedStep::Stage { va, src } => self.stage(va, src),
            LoadedStep::Start(image) => {
                let s = self.start(*image)?;
                self.finish(LoadedStep::Start(image), s)
            }
            LoadedStep::AfterYield => {
                let s = self.resume(None)?;
                self.finish(LoadedStep::AfterYield, s)
            }
            LoadedStep::AfterCall(v, r) => {
                let s = self.resume(Some((v, r)))?;
                self.finish(LoadedStep::AfterCall(v, r), s)
            }
            LoadedStep::AfterLinuxSyscall(ret) => {
                let s = self.resume_linux(ret)?;
                self.finish(LoadedStep::AfterLinuxSyscall(ret), s)
            }
            LoadedStep::Retire | LoadedStep::Kill => self.leave(step),
            // The steps of programs that wait are with the rest of that code
            // at the end, so the ledgered lines below stay put.
            other => self.step_parked(other),
        }
    }

    /// The next entry loads FS base from `thread`.
    fn set_thread_pointer(&mut self, addr: u64) -> Result<LoadedStop, &'static str> {
        let Some((_, LoadedStop::LinuxSyscall { .. })) = self.last else {
            return Err(Self::ORDER);
        };
        Ok(if self.thread.set_fs_base(addr) {
            LoadedStop::MemoryOk(0)
        } else {
            LoadedStop::MemoryDenied
        })
    }

    fn resume_linux(&mut self, ret: u64) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((
            trap,
            LoadedStop::LinuxSyscall {
                exit_status: None, ..
            },
        )) = self.last
        else {
            return Err(Self::ORDER);
        };
        let (plan, regs) =
            user::loaded_resume_linux(&image, &trap, ret).ok_or("reason=loaded_resume")?;
        self.enter(&image, plan, &regs)
    }

    fn finish(
        &mut self,
        step: LoadedStep<'_>,
        stop: LoadedStop,
    ) -> Result<LoadedStop, &'static str> {
        self.record.apply(step, stop)?;
        Ok(stop)
    }

    /// The live program, if it stopped where it can go on: at a call or a tick.
    fn stopped(&self) -> Option<LoadedImage> {
        let (_, stop) = self.last?;
        let goes_on = matches!(
            stop,
            LoadedStop::Call { .. } | LoadedStop::LinuxSyscall { .. } | LoadedStop::Tick
        );
        self.image.filter(|_| goes_on)
    }

    fn read_user(&self, va: u64, dst: &mut [u8]) -> Result<LoadedStop, &'static str> {
        let image = self.stopped().ok_or(Self::ORDER)?;
        let Some(offset) = image.user_slice_offset(LOADED, va, dst.len(), false) else {
            return Ok(LoadedStop::MemoryDenied);
        };
        if !dst.is_empty() {
            self.copy(&image, (offset, dst.len()), |block, piece| {
                dst[piece.from..][..piece.len].copy_from_slice(&block[piece.within..][..piece.len]);
            })?;
        }
        Ok(LoadedStop::MemoryOk(dst.len()))
    }

    /// Copy through Frame's own mapping, so SMAP stays enforced and no frame
    /// is writable here while it is executable there (`DEC-25`): `op` gets
    /// each block that the `len` bytes at `offset` of the window lie in, and
    /// where. The next entry rechecks every leaf.
    fn copy(
        &self,
        image: &LoadedImage,
        (offset, len): (usize, usize),
        mut op: impl FnMut(&mut [u8], BlockPiece),
    ) -> Result<(), &'static str> {
        let frames = self.frames()?;
        with_live_tables(|tables, root| tables.hide_loaded(root, frames, image))?;
        let copied = LoadedWindow::pieces(offset, len).try_for_each(|piece| {
            let run = frames.runs[piece.block].ok_or("reason=loaded_window")?;
            with_run(run, |block| op(block, piece))
        });
        with_live_tables(|tables, root| tables.show_loaded(root, frames, image))?;
        copied
    }

    fn write_user(&self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        let image = self.stopped().ok_or(Self::ORDER)?;
        let Some(offset) = image.user_slice_offset(LOADED, va, src.len(), true) else {
            return Ok(LoadedStop::MemoryDenied);
        };
        if !src.is_empty() {
            self.copy(&image, (offset, src.len()), |block, piece| {
                block[piece.within..][..piece.len].copy_from_slice(&src[piece.from..][..piece.len]);
            })?;
        }
        Ok(LoadedStop::MemoryOk(src.len()))
    }
}

/// Active UEFI GOP linear framebuffer console (single-CPU BSP, guarded by `FB_BUSY`).
static FB_CONSOLE: BootCell<Option<crate::fb::FbConsole>> = BootCell::new(None);
static FB_BUSY: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Borrow the BSP framebuffer console with atomic re-entrancy protection so a trap
/// firing mid-draw can never create an aliased `&mut` reference.
#[allow(unsafe_code)]
fn with_fb_console<R>(op: impl FnOnce(&mut Option<crate::fb::FbConsole>) -> R) -> Option<R> {
    FB_BUSY
        .compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed)
        .ok()?;
    // SAFETY: `FB_BUSY` guarantees sole exclusive BSP access to `FB_CONSOLE` until released below.
    let res = unsafe { op(&mut *FB_CONSOLE.get()) };
    FB_BUSY.store(false, Ordering::Release);
    Some(res)
}

/// Write-only MMIO sink targeting a validated, identity-mapped UEFI GOP framebuffer.
struct MmioSink {
    base: u64,
    size: u64,
}

impl MmioSink {
    #[allow(unsafe_code)]
    fn write_span(&mut self, byte_offset: usize, count: usize, pixel: u32) {
        let Some(bytes) = count.checked_mul(4) else {
            return;
        };
        let Some(end) = (byte_offset as u64).checked_add(bytes as u64) else {
            return;
        };
        if !byte_offset.is_multiple_of(4) || end > self.size {
            return;
        }
        let Some(start) = self.base.checked_add(byte_offset as u64) else {
            return;
        };
        // SAFETY: `MmioSink` is only constructed from a `ValidatedFb` whose aperture is
        // identity-mapped writable+NX (under UEFI before CR3 switch, and verified via
        // `EarlyPageTables::maps_framebuffer` + `BootFrames::excludes_boot_span` before CR3 load).
        // `byte_offset` is 4-byte aligned and `byte_offset + count * 4 <= size`.
        unsafe {
            let mut ptr = core::ptr::with_exposed_provenance_mut::<u32>(start as usize);
            let mut rem = count;
            if rem >= 2 && (ptr as usize).is_multiple_of(8) {
                let pair = (u64::from(pixel) << 32) | u64::from(pixel);
                let mut ptr64 = ptr.cast::<u64>();
                while rem >= 2 {
                    ptr64.write_volatile(pair);
                    ptr64 = ptr64.add(1);
                    rem -= 2;
                }
                ptr = ptr64.cast::<u32>();
            }
            while rem > 0 {
                ptr.write_volatile(pixel);
                ptr = ptr.add(1);
                rem -= 1;
            }
        }
    }
}

impl crate::fb::PixelSink for MmioSink {
    fn write_pixel(&mut self, byte_offset: usize, pixel: u32) {
        self.write_span(byte_offset, 1, pixel);
    }

    fn fill_span(&mut self, byte_offset: usize, count: usize, pixel: u32) {
        self.write_span(byte_offset, count, pixel);
    }
}

/// Attach a validated UEFI GOP framebuffer right after `ExitBootServices` (while UEFI's
/// identity map is active) so early loader, ACPI, topology, and handoff lines are visible
/// on serial-less bare-metal laptops.
#[inline(never)]
pub fn fb_attach_pre_cr3(info: crate::fb::FramebufferInfo) {
    let Ok(fb) = info.validate() else {
        return;
    };
    let mut sink = MmioSink {
        base: fb.base,
        size: fb.size,
    };
    let _ = with_fb_console(|slot| {
        *slot = Some(crate::fb::FbConsole::init(fb, &mut sink));
    });
}

/// Verify and map the GOP framebuffer into `EARLY_TABLES` BEFORE loading CR3.
/// Fails closed (disables `FB_CONSOLE`) if the framebuffer overlaps free RAM, exceeds
/// CPU physical address width, or cannot be mapped cleanly as RW+NX identity blocks.
#[inline(never)]
fn prepare_fb_for_cr3(cfg: &HandoffConfig<'_>, tables: &mut EarlyPageTables, pml4_phys: u64) {
    let phys_bits = if cpuid_query(0x8000_0000, 0).0 >= 0x8000_0008 {
        cpuid_query(0x8000_0008, 0).0 & 0xFF
    } else {
        36
    };
    let mapped_fb = cfg.framebuffer.and_then(|raw| {
        let fb = raw.validate().ok()?;
        if !cfg
            .frames
            .excludes_boot_span(fb.base, fb.page_aligned_size())
        {
            return None;
        }
        tables.map_framebuffer(pml4_phys, fb, phys_bits).ok()?;
        tables.maps_framebuffer(pml4_phys, fb).then_some(fb)
    });
    let _ = with_fb_console(|slot| match mapped_fb {
        Some(fb) => {
            if slot.as_ref().is_none_or(|c| c.geometry() != fb) {
                let mut sink = MmioSink {
                    base: fb.base,
                    size: fb.size,
                };
                *slot = Some(crate::fb::FbConsole::init(fb, &mut sink));
            }
        }
        None => {
            *slot = None;
        }
    });
}

#[inline(never)]
fn write_console_str(s: &str) {
    let _ = with_fb_console(|slot| {
        if let Some(con) = slot.as_mut() {
            let fb = con.geometry();
            let mut sink = MmioSink {
                base: fb.base,
                size: fb.size,
            };
            con.write_str(s, &mut sink);
        }
    });
    for &b in s.as_bytes() {
        if b == b'\n' {
            com1_write_byte(b'\r');
        }
        com1_write_byte(b);
    }
}

static FB_HALT_SHOWN: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline(never)]
fn emit_marker_console(stage: &str, attempt: &str, details: &str, ok: bool) {
    if let Ok(line) = marker_line(stage, attempt, details, ok) {
        com1_write_str(line.as_str());
    }
    if !ok {
        fb_write_halt_notice(false);
    }
}

#[inline(never)]
fn fb_write_halt_notice(ok: bool) {
    if FB_HALT_SHOWN
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let _ = with_fb_console(|slot| {
        if let Some(con) = slot.as_mut() {
            let fb = con.geometry();
            let mut sink = MmioSink {
                base: fb.base,
                size: fb.size,
            };
            con.write_halt_notice(ok, &mut sink);
        }
    });
}

const MSR_X2APIC_TPR: u32 = 0x808;

/// Safely transition `IA32_APIC_BASE` through xAPIC -> x2APIC per Intel SDM Vol. 3A §11.12.1,
/// zero x2APIC TPR (`CR8`) so firmware `TPL_HIGH_LEVEL` cannot mask vector 32, software-enable
/// SVR, and mask both legacy 8259 PICs.
#[inline(never)]
fn enable_x2apic_clean() {
    let apic_base = rdmsr(MSR_IA32_APIC_BASE);
    if (apic_base & (1 << 11)) == 0 {
        wrmsr(MSR_IA32_APIC_BASE, (apic_base & !(1 << 10)) | (1 << 11));
    }
    if (apic_base & (1 << 10)) == 0 {
        wrmsr(MSR_IA32_APIC_BASE, apic_base | (1 << 11) | (1 << 10));
    }
    wrmsr(MSR_X2APIC_TPR, 0);
    wrmsr(MSR_X2APIC_SVR, 0x100 | (VECTOR_SPURIOUS as u64));
    mask_legacy_8259_pic();
}

/// Mask both legacy 8259 PIC interrupt mask registers so bare-metal UEFI laptops cannot
/// deliver stray PIT/keyboard IRQs on vectors 0x08..0x27 when `sti` runs.
fn mask_legacy_8259_pic() {
    outb(0xA1, 0xFF);
    outb(0x21, 0xFF);
}

/// Wait for the armed one-shot x2APIC timer vector to latch in IRR with IF clear.
/// Bounded at 20M paused polls (>1 s on 24 MHz Skylake silicon where 200k div-16 ticks take ~133 ms,
/// while exiting in ~3 ms on QEMU).
fn wait_x2apic_timer_pending() -> bool {
    for _ in 0..20_000_000 {
        if rdmsr(MSR_X2APIC_TIMER_IRR) & TIMER_IRR_BIT != 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Safe CPUID feature + physical address width probe for OQ-60 pre-`ExitBootServices` telemetry.
#[inline(never)]
pub fn probe_cpuid_and_phys_bits() -> (crate::cpuid::X86Features, u32) {
    let features = X86Features::from_raw(probe_cpuid());
    let phys_bits = if cpuid_query(0x8000_0000, 0).0 >= 0x8000_0008 {
        cpuid_query(0x8000_0008, 0).0 & 0xFF
    } else {
        36
    };
    (features, phys_bits)
}

/// Latched once if `COM1_LSR` (`0x3FD`) stays permanently zero across 100k polls,
/// preventing multi-minute serial stalls on bare-metal laptops without a 16550A UART.
static COM1_TIMED_OUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

#[inline(never)]
fn com1_write_byte_checked(byte: u8) {
    if COM1_TIMED_OUT.load(Ordering::Relaxed) {
        return;
    }
    for _ in 0..100_000 {
        if (inb(COM1_LSR) & 0x20) != 0 {
            outb(COM1_DATA, byte);
            return;
        }
    }
    COM1_TIMED_OUT.store(true, Ordering::Relaxed);
}

/// Five dedicated 4 KiB DMA pages for the strictly read-only PCIe NVMe bring-up probe
/// (ASQ, ACQ, IOSQ1, IOCQ1, and 4 KiB PRP1 buffer).
static NVME_PAGES: BootCell<[AlignedPage; fos_frame_pci::nvme::NVME_PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; fos_frame_pci::nvme::NVME_PAGES]);

/// Safety predicate for converting a single 2 MiB block in `[2 GiB, 3 GiB)` to
/// uncached `MMIO_LEAF` for an NVMe BAR behind a PCIe Root Port. Proves the
/// entire 2 MiB block holds zero conventional RAM, zero GOP framebuffer, and
/// zero boot/EFI static, page-table, DMA-page, or stack addresses.
fn nvme_low_mmio_allowed(cfg: &HandoffConfig<'_>, root: u64, base: u64, len: u64) -> bool {
    let Some(end) = base.checked_add(len) else {
        return false;
    };
    if len == 0 || base < (2 << 30) || end > (3 << 30) {
        return false;
    }
    let block = base & crate::paging::ADDR_MASK_2M;
    if ((end - 1) & crate::paging::ADDR_MASK_2M) != block {
        return false;
    }
    let block_end = block + crate::paging::PAGE_SIZE_2M;
    if !cfg
        .frames
        .excludes_boot_span(block, crate::paging::PAGE_SIZE_2M)
    {
        return false;
    }
    let overlaps = |start: u64, size: u64| {
        if size == 0 {
            return false;
        }
        match start.checked_add(size) {
            Some(span_end) => block < span_end && start < block_end,
            None => true,
        }
    };
    if let Some(raw) = cfg.framebuffer
        && let Ok(fb) = raw.validate()
        && overlaps(fb.base, fb.page_aligned_size())
    {
        return false;
    }
    let stack_probe = core::ptr::addr_of!(block).expose_provenance() as u64;
    let stack_lo = stack_probe.saturating_sub(128 * 1024);
    let protected_spans = [
        (cfg.text_start, cfg.text_end.saturating_sub(cfg.text_start)),
        (root, core::mem::size_of::<EarlyPageTables>() as u64),
        (
            EARLY_IDT.get().expose_provenance() as u64,
            core::mem::size_of::<Idt>() as u64,
        ),
        (
            STACKS.get().expose_provenance() as u64,
            core::mem::size_of::<BootStacks>() as u64,
        ),
        threads::span(),
        (
            HANDOFF.get().expose_provenance() as u64,
            core::mem::size_of::<BootPages>() as u64,
        ),
        (
            USER_CPUS.as_ptr().expose_provenance() as u64,
            core::mem::size_of_val(&USER_CPUS) as u64,
        ),
        (
            USER_DATA.get().expose_provenance() as u64,
            USER_DATA_PAGES * 4096,
        ),
        (
            IRQS.get().expose_provenance() as u64,
            core::mem::size_of::<IrqController>() as u64,
        ),
        (IST_DB_STACK.get().expose_provenance() as u64, 4096),
        (IST_DF_STACK.get().expose_provenance() as u64, 4096),
        (
            DISK_PAGES.get().expose_provenance() as u64,
            (fos_frame_pci::DISK_PAGES * 4096) as u64,
        ),
        (
            NIC_PAGES.get().expose_provenance() as u64,
            (fos_frame_pci::NIC_PAGES * 4096) as u64,
        ),
        (
            CONSOLE_PAGES.get().expose_provenance() as u64,
            (fos_frame_pci::CONSOLE_PAGES * 4096) as u64,
        ),
        (
            NVME_PAGES.get().expose_provenance() as u64,
            (fos_frame_pci::nvme::NVME_PAGES * 4096) as u64,
        ),
        (stack_lo, 256 * 1024),
    ];
    if protected_spans.iter().any(|&(s, l)| overlaps(s, l)) {
        return false;
    }
    if core::iter::once(cfg.frames.user_run())
        .chain(cfg.frames.spare_runs())
        .flatten()
        .any(|run| overlaps(run, fos_frame_mm::USER_BYTES))
    {
        return false;
    }
    if let Ok(plan) = cfg.smp.as_ref()
        && !plan.memory_mapped(|s, l| !overlaps(s, l))
    {
        return false;
    }
    true
}

/// When a PCIe NVMe controller (`class == 0x010802`) is present, execute the pure-safe
/// read-only Identify + LBA 0 probe, confirm controller shutdown/disable and `BUS_MASTER = 0`
/// on the endpoint and any verified upstream PCIe bridges, and emit `FOS_NVME:probe`.
/// Emits nothing when no NVMe controller exists on the system.
#[inline(never)]
fn probe_nvme_if_present(
    attempt: &str,
    nvme: Result<Option<fos_frame_pci::NvmeClaim>, crate::ecam::ScanError>,
) {
    match nvme {
        Ok(Some(nc)) => {
            let pages = core::array::from_fn(|i| {
                NVME_PAGES
                    .get()
                    .cast::<AlignedPage>()
                    .wrapping_add(i)
                    .expose_provenance() as u64
            });
            let outcome = match fos_frame_pci::LentNvme::with_bridges(
                nc.claim,
                nc.bridges,
                pages,
                LoanPort::default(),
            ) {
                Some(mut loan) => {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the loan keeps the result, and `close` returns it"
                    )]
                    let _ = fos_frame_pci::nvme::probe_readonly(&mut loan);
                    loan.close()
                }
                None => Err("pages_refused"),
            };
            if let Ok(line) = crate::ecam::nvme_line(attempt, &nc.claim, outcome) {
                com1_write_str(line.as_str());
            }
            if let Ok(probe) = outcome {
                if let Ok(line) = crate::ecam::nvme_gpt_line(attempt, &nc.claim, probe.gpt) {
                    com1_write_str(line.as_str());
                }
                if let Some(fs) = probe.fs
                    && let Ok(line) = crate::ecam::nvme_fs_line(attempt, &nc.claim, fs)
                {
                    com1_write_str(line.as_str());
                }
            }
        }
        Err(crate::ecam::ScanError::Claim(err))
            if !matches!(err, fos_frame_pci::ClaimError::Full(_)) =>
        {
            if let Ok(line) = crate::ecam::nvme_claim_fail_line(attempt, err.reason()) {
                com1_write_str(line.as_str());
            }
        }
        Ok(None) | Err(_) => {}
    }
}

/// Scrub raw firmware and hardware RNG inputs immediately after conditioning (`fos-4954o`).
fn scrub_raw_entropy(
    fw: &mut Option<[u8; 32]>,
    rdrand: &mut Option<[u64; 4]>,
    rdseed: &mut Option<[u64; 4]>,
) {
    if let Some(buf) = fw.as_mut() {
        crate::entropy::scrub_transfer_buffer(buf);
    }
    *fw = None;
    if let Some(words) = rdrand.as_mut() {
        words.fill(0);
        core::hint::black_box(words);
    }
    *rdrand = None;
    if let Some(words) = rdseed.as_mut() {
        words.fill(0);
        core::hint::black_box(words);
    }
    *rdseed = None;
    compiler_fence(Ordering::SeqCst);
}

/// Dedicated 4 KiB IST stacks for `#DB` (IST1, isolating the `POPFQ(TF); SYSCALL`
/// Ring-3 entry race) and `#DF` (IST2, fail-closed double-fault reporting).
static IST_DB_STACK: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));
static IST_DF_STACK: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));

fn init_tss_ists(tss: &mut Tss, [db_top, df_top]: [u64; 2]) {
    let _ = tss.set_ist(1, db_top);
    let _ = tss.set_ist(2, df_top);
}

/// Detect a Ring-3 `POPFQ(TF=1); SYSCALL` `#DB` delivered on the first instruction
/// of `fos_x86_syscall_entry` (with `CS = KERNEL_CODE`, `RSP = user_rsp`, `RCX = user_rip`,
/// `R11 = user_rflags`). Because Vector 1 runs on IST1, user `RSP` is never touched.
fn is_syscall_entry_db(f: &PfFrame, vector: u8) -> bool {
    vector == 1
        && f.cs == u64::from(user::KERNEL_CODE)
        && f.rip == fos_x86_syscall_entry as *const () as usize as u64
}

/// Scrub an optional 32-byte handoff seed slot in place.
fn scrub_opt_seed(slot: &mut Option<[u8; 32]>) {
    if let Some(buf) = slot.as_mut() {
        crate::entropy::scrub_transfer_buffer(buf);
    }
    *slot = None;
}

/// Enforce that Nucleus consumed and wiped the secret boot seed handoff (`fos-4954o`),
/// and defensively scrub any leftover bytes on error paths before shutdown.
fn finish_boot_seed(
    entered: Result<(), &'static str>,
    slot: &mut Option<[u8; 32]>,
) -> Result<(), &'static str> {
    let unwiped = slot.is_some();
    scrub_opt_seed(slot);
    entered?;
    if unwiped {
        return Err("reason=entropy_handoff_not_wiped");
    }
    Ok(())
}

/// A program that waits outside the window (`fos-tak1`): all that
/// [`LoadedRun`] keeps of the live one, its runs included.
struct Parked {
    image: LoadedImage,
    last: (UserTrap, LoadedStop),
    thread: user::ThreadState,
    record: LoadedRecord,
    runs: [Option<u64>; LOADED_BLOCKS],
}

/// The runs the loaded programs share (`fos-1njuo`): the user run and the
/// spares.
const LOADED_POOL: usize = fos_frame_mm::USER_SPARES + 1;

/// Two different runs at once, each as [`with_run`] lends it.
fn with_runs<R>(
    one: u64,
    other: u64,
    op: impl FnOnce(&mut [u8], &mut [u8]) -> R,
) -> Result<R, &'static str> {
    if one == other {
        return Err("reason=loaded_spare");
    }
    with_run(one, |one| with_run(other, |other| op(one, other)))?
}

/// The ACPI PM timer as the clock of loaded programs, if the loader found one.
struct PmClock {
    port: u16,
    clock: WrappingClock,
}

impl PmClock {
    /// No claim about the cycle counter: the timer alone is the reference.
    const CAPS: CpuTimerCaps = CpuTimerCaps {
        isa: fos_frame_api::trap::Isa::X86_64,
        cpuid_tsc_deadline: false,
        invariant_tsc: false,
        cpuid_tsc_hz: None,
        hpet_hz: None,
        acpi_pm_hz: Some(smp::PM_HZ),
        paravirt_hz: None,
        arm_cntfrq_hz: None,
        provenance: fos_frame_api::Provenance::Native,
    };

    fn start(cfg: &HandoffConfig<'_>) -> Option<Self> {
        let (port, bits) = cfg.smp.ok()?.clock()?;
        let clock = WrappingClock::start(Self::CAPS, bits, || Self::read(port)).ok()?;
        Some(Self { port, clock })
    }

    /// The cycle counter and the timer, as close together as the best of a
    /// few tries: a host may stop this processor between the two.
    fn read(port: u16) -> (u64, u32) {
        let tries = (0..3).map(|_| {
            let (cycles, count) = (rdtsc(), inl(port));
            (rdtsc().wrapping_sub(cycles), (cycles, count))
        });
        let best = tries.min_by_key(|&(took, _)| took);
        best.map_or((0, 0), |(_, pair)| pair)
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        let (cycles, count) = Self::read(self.port);
        let time = self.clock.sample(cycles, count);
        time.map(|time| time.ns).map_err(|_| "reason=clock")
    }
}

/// Calibrated x2APIC timer count per [`user::TICK_NS`], recorded from the
/// 200,000-tick one-shot IRR check against the ACPI PM timer so `hw.rs` never
/// reads `MSR_X2APIC_CUR_CNT` (`0x839`, which triggers QEMU TCG `-icount`
/// `Bad icount read`).
static CALIBRATED_TICK: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

#[inline(never)]
fn record_calibrated_tick(start: Option<u64>, mut clock: Option<PmClock>) {
    let tick = start
        .and_then(|s| clock.as_mut()?.now().ok().map(|e| e.saturating_sub(s)))
        .map_or(0, |passed| user::tick_count(200_000, passed));
    CALIBRATED_TICK.store(tick, Ordering::Release);
}

impl LoadedRun {
    /// Every run starts all zero: a program's blocks take runs from the pool
    /// as they are, so no run may hold what firmware left in it. A run that
    /// cannot be scrubbed is no run.
    fn over(cfg: &HandoffConfig<'_>) -> Self {
        let clock = RunClock::start(cfg);
        let mut free = [None; LOADED_POOL];
        let hole_lo = LoadedWindow::FIXED.base;
        let hole_hi = hole_lo + (LOADED_BLOCKS * LoadedWindow::BLOCK_BYTES) as u64;
        let runs = core::iter::once(cfg.frames.user_run()).chain(cfg.frames.spare_runs());
        for (slot, run) in free.iter_mut().zip(runs) {
            *slot = run.filter(|&run| {
                run.checked_add(fos_frame_mm::USER_BYTES)
                    .is_some_and(|end| end <= hole_lo || run >= hole_hi)
                    && Self::scrub(run).is_ok()
            });
        }
        let calibrated = CALIBRATED_TICK.load(Ordering::Acquire);
        Self {
            free,
            tick: if calibrated != 0 {
                calibrated
            } else {
                user::tick_count(0, 0)
            },
            clock,
            hole: cfg.frames.hole() == Some(LoadedWindow::FIXED.base),
            boot_file: cfg.boot.is_some(),
            bootstrap_retired: false,
            ..Self::default()
        }
    }

    fn stage_impl(&mut self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        if self.image.is_some() || !self.record.startable() {
            return Err(Self::ORDER);
        }
        let window = LOADED.at(va);
        if self.staged.is_some_and(|w| w != window) {
            return Err("reason=loaded_layout");
        }
        let offset = self.place(va, src.len())?;
        self.put(offset, src)?;
        self.staged = Some(window);
        Ok(LoadedStop::MemoryOk(src.len()))
    }

    fn retire_bootstrap_user(&mut self) -> Result<(), &'static str> {
        if self.bootstrap_retired {
            return Ok(());
        }
        let image = user_image(self.boot_file);
        with_live_tables(|tables, root| {
            if tables.maps_user_image(root, image) {
                tables.retire_user_image(root, image)
            } else {
                Ok(())
            }
        })?;
        self.bootstrap_retired = true;
        Ok(())
    }

    /// Where `len` bytes at `va` lie in their window. A fixed program runs
    /// only where the pool set its window's frames aside (`fos-1njuo`).
    fn place(&self, va: u64, len: usize) -> Result<usize, &'static str> {
        let window = LOADED.at(va);
        let offset = window
            .offset(va, len)
            .filter(|_| window == LOADED || self.hole);
        offset.ok_or("reason=loaded_layout")
    }

    /// Enter ring 3, and let the timer end a Linux program's turn (`fos-3k4gv`).
    /// A native program ends its own with a call. The timer is off and back on
    /// the boot's own vector in the kernel. An interrupt in flight can end a
    /// later turn early or be acknowledged and forgotten elsewhere.
    fn enter_for_a_tick(
        &mut self,
        cpu: &'static UserCpu,
        image: &LoadedImage,
        plan: user::EntryPlan,
        regs: &[u64; 16],
    ) -> Result<UserTrap, &'static str> {
        if !image.is_linux() {
            return Ok(enter_ring3(cpu, plan, regs, &mut self.thread));
        }
        let before = self.now()?;
        let trap = enter_until_tick(cpu, self.tick, plan, regs, &mut self.thread);
        let elapsed = self.now()?.checked_sub(before).ok_or("reason=clock")?;
        self.user_ns = self.user_ns.checked_add(elapsed).ok_or("reason=clock")?;
        Ok(trap)
    }

    /// Go on after a tick exactly where it found the program.
    fn after_tick(&mut self) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((trap, LoadedStop::Tick)) = self.last else {
            return Err(Self::ORDER);
        };
        let (plan, regs) = user::loaded_after_tick(&image, &trap).ok_or("reason=loaded_resume")?;
        let stop = self.enter(&image, plan, &regs)?;
        self.finish(LoadedStep::AfterTick, stop)
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        self.clock.as_mut().ok_or("reason=no_clock")?.now()
    }

    fn step_parked(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::Fork { slot, stack } => self.fork(slot, stack),
            LoadedStep::Share { slot } => self.share(slot),
            LoadedStep::Swap { slot } => self.swap(slot),
            LoadedStep::Replace { slot } => self.replace(slot),
            LoadedStep::Discard { slot } => self.discard(slot),
            LoadedStep::Reap => self.reap(),
            LoadedStep::Clock { until } => LoadedStop::wait_until(until, || self.now()),
            LoadedStep::CpuClock => Ok(LoadedStop::CpuClock {
                now: self.now()?,
                user: self.user_ns,
            }),
            LoadedStep::Context(to) => self.context(to),
            LoadedStep::Remap(image) => self.remap(image),
            LoadedStep::Release(blocks) => self.release_blocks(blocks),
            LoadedStep::ResumeAt(at) => self.resume_at(at),
            LoadedStep::AfterTick => self.after_tick(),
            _ => self.step_kept(step),
        }
    }

    /// The first program ends, after every other.
    fn leave(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        if self.parked.iter().any(Option::is_some) {
            return Err(Self::ORDER);
        }
        let stop = self.retire_last()?;
        self.finish(step, stop)
    }

    /// The empty slot `slot`.
    fn empty_slot(&self, slot: usize) -> Result<(), &'static str> {
        match self.parked.get(slot) {
            Some(None) => Ok(()),
            _ => Err(Self::ORDER),
        }
    }

    fn fork(&mut self, slot: usize, stack: u64) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let (mut trap, stop) = self.last.ok_or(Self::ORDER)?;
        let record = self.record.forked().ok_or(Self::ORDER)?;
        let LoadedStop::LinuxSyscall { .. } = stop else {
            return Err(Self::ORDER);
        };
        self.empty_slot(slot)?;
        if stack != 0 {
            let room = stack.checked_sub(16);
            let room = room.and_then(|at| image.user_slice_offset(LOADED, at, 16, true));
            if !stack.is_multiple_of(8) || room.is_none() {
                return Ok(LoadedStop::MemoryDenied);
            }
            trap.sp = stack;
        }
        let Some(runs) = self.copy_out([None; LOADED_BLOCKS])? else {
            return Ok(LoadedStop::MemoryDenied);
        };
        self.parked[slot] = Some(Parked {
            image,
            last: (trap, stop),
            thread: self.thread,
            record,
            runs,
        });
        Ok(LoadedStop::MemoryOk(0))
    }

    /// Copy the live program's window into `into`, a waiting program's runs:
    /// each block onto its own run, from the pool where it has none, and the
    /// runs of blocks the live one has not back to the pool. `None`, with
    /// nothing changed, if the pool is short.
    fn copy_out(
        &mut self,
        mut into: [Option<u64>; LOADED_BLOCKS],
    ) -> Result<Option<[Option<u64>; LOADED_BLOCKS]>, &'static str> {
        let live = self.runs;
        let held = live.iter().enumerate().fold(0, |blocks, (block, run)| {
            blocks | u16::from(run.is_some()) << block
        });
        if !self.can_back(held, &into) {
            return Ok(None);
        }
        let orig = into;
        self.apart(|this| {
            for block in 0..LOADED_BLOCKS {
                if let Some(from) = live[block] {
                    let to = match into[block] {
                        Some(to) => to,
                        None => match this.take() {
                            Ok(Some(to)) => to,
                            res => {
                                for b in 0..block {
                                    if orig[b].is_none()
                                        && let Some(new_run) = into[b].take()
                                    {
                                        #[expect(
                                            clippy::let_underscore_must_use,
                                            reason = "the first error, returned below, ends the boot"
                                        )]
                                        let _ = this.give(new_run);
                                    }
                                }
                                return Err(res.err().unwrap_or("reason=loaded_spare"));
                            }
                        },
                    };
                    into[block] = Some(to);
                    if let Err(e) = with_runs(from, to, |from, to| to.copy_from_slice(from)) {
                        for b in 0..=block {
                            if orig[b].is_none()
                                && let Some(new_run) = into[b].take()
                            {
                                #[expect(
                                    clippy::let_underscore_must_use,
                                    reason = "the first error, returned below, ends the boot"
                                )]
                                let _ = this.give(new_run);
                            }
                        }
                        return Err(e);
                    }
                }
            }
            for block in 0..LOADED_BLOCKS {
                if live[block].is_none()
                    && let Some(to) = into[block].take()
                {
                    this.give(to)?;
                }
            }
            Ok(Some(into))
        })
    }

    /// Whether the pool has a run for each block of `blocks` that `runs`
    /// lacks.
    fn can_back(&self, blocks: u16, runs: &[Option<u64>; LOADED_BLOCKS]) -> bool {
        let need = (0..LOADED_BLOCKS).filter(|&block| blocks & 1 << block != 0);
        let short = need.filter(|&block| runs[block].is_none()).count();
        short <= self.in_reach()
    }

    /// Run `op` while no program is mapped, not even the live one, which
    /// keeps its runs. Frame touches no run otherwise ([`with_run`]).
    fn apart<R>(
        &mut self,
        op: impl FnOnce(&mut Self) -> Result<R, &'static str>,
    ) -> Result<R, &'static str> {
        let frames = self.frames()?;
        let Some(image) = self.image else {
            return op(self);
        };
        with_live_tables(|tables, root| tables.hide_loaded(root, frames, &image))?;
        let done = op(self);
        if self.runs != frames.runs {
            return Err("reason=loaded_window");
        }
        with_live_tables(|tables, root| tables.show_loaded(root, frames, &image))?;
        done
    }

    /// A run from the pool, checked all zero; `None` if the pool is empty.
    /// Nothing may be mapped.
    fn take(&mut self) -> Result<Option<u64>, &'static str> {
        let Some(run) = self.next_run()? else {
            return Ok(None);
        };
        let zero = with_run(run, |block| all_zero(block))?;
        zero.then_some(Some(run)).ok_or("reason=loaded_dirty")
    }

    /// Scrub `run` back into the pool. Nothing may be mapped.
    fn give(&mut self, run: u64) -> Result<(), &'static str> {
        Self::scrub(run)?;
        let slot = self.free.iter_mut().find(|slot| slot.is_none());
        *slot.ok_or("reason=loaded_spare")? = Some(run);
        Ok(())
    }

    /// Scrub every run of `runs` back into the pool.
    fn give_all(&mut self, runs: [Option<u64>; LOADED_BLOCKS]) -> Result<(), &'static str> {
        runs.into_iter()
            .flatten()
            .try_for_each(|run| self.give(run))
    }

    /// Give the window's runs back to the pool. Nothing may be mapped.
    fn release(&mut self) -> Result<(), &'static str> {
        let runs = core::mem::take(&mut self.runs);
        self.give_all(runs)
    }

    /// The run behind the window's `block`, from the pool if it has none.
    /// Nothing may be mapped.
    fn back(&mut self, block: usize) -> Result<u64, &'static str> {
        let slot = self.runs.get(block).ok_or("reason=loaded_window")?;
        if let Some(run) = *slot {
            return Ok(run);
        }
        let run = self.take()?.ok_or("reason=loaded_spare")?;
        self.runs[block] = Some(run);
        Ok(run)
    }

    /// Write `src` at `offset` of the window, each piece on its block's run.
    /// Nothing may be mapped.
    fn put(&mut self, offset: usize, src: &[u8]) -> Result<(), &'static str> {
        for piece in LoadedWindow::pieces(offset, src.len()) {
            let run = self.back(piece.block)?;
            with_run(run, |block| {
                block[piece.within..][..piece.len].copy_from_slice(&src[piece.from..][..piece.len]);
            })?;
        }
        Ok(())
    }

    /// Check the staged image block by block before anything is mapped: no
    /// byte where it names no page, and a run for each block it names, from
    /// the pool where nothing was staged. A block it names nothing in goes
    /// back to the pool.
    fn accept(
        &mut self,
        image: &LoadedImage,
        staged_window: LoadedWindow,
    ) -> Result<(), &'static str> {
        let window = LOADED.at(image.entry);
        if window != staged_window || (window != LOADED && !self.hole) {
            return Err("reason=loaded_layout");
        }
        let blocks = image.blocks(LOADED);
        for block in 0..LOADED_BLOCKS {
            if let Some(run) = self.runs[block] {
                with_run(run, |staged| LOADED.accepts_block(image, block, staged))?
                    .map_err(|_| "reason=loaded_layout")?;
            }
            if blocks & 1 << block != 0 {
                self.back(block)?;
            } else if let Some(run) = self.runs[block].take() {
                self.give(run)?;
            }
        }
        Ok(())
    }

    fn share(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let lender = self.parked.get(slot).ok_or(Self::ORDER)?.as_ref();
        let lender = lender.filter(|lender| lender.image.becomes(&image));
        let runs = lender.ok_or(Self::ORDER)?.runs;
        let Some(runs) = self.copy_out(runs)? else {
            return Ok(LoadedStop::MemoryDenied);
        };
        if let Some(lender) = &mut self.parked[slot] {
            lender.image = image;
            lender.runs = runs;
        }
        Ok(LoadedStop::MemoryOk(0))
    }

    /// The live program and the one in `slot` change places, each with its
    /// runs (`fos-1njuo`): only tables are written. An empty window holds no
    /// run: a staged image that never started goes back to the pool.
    fn swap(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        let incoming = self.parked.get_mut(slot).ok_or(Self::ORDER)?.take();
        let frames = self.frames()?;
        let leaving = match (self.image.take(), self.last.take()) {
            (Some(image), Some(last)) => {
                with_live_tables(|tables, root| tables.retire_loaded(root, frames, &image))?;
                let (thread, record) = (self.thread, self.record);
                Some(Parked {
                    image,
                    last,
                    thread,
                    record,
                    runs: core::mem::take(&mut self.runs),
                })
            }
            (None, None) => None,
            _ => return Err(Self::ORDER),
        };
        if leaving.is_none() && incoming.is_none() {
            return Err(Self::ORDER);
        }
        self.staged = None;
        self.release()?;
        self.parked[slot] = leaving;
        self.thread = user::ThreadState::FRESH;
        self.record = LoadedRecord::beside(self.parked.iter().any(Option::is_some));
        if let Some(program) = incoming {
            self.runs = program.runs;
            let frames = self.frames()?;
            with_live_tables(|tables, root| tables.install_loaded(root, frames, &program.image))?;
            self.image = Some(program.image);
            self.last = Some(program.last);
            self.thread = program.thread;
            self.record = program.record;
        }
        Ok(LoadedStop::MemoryOk(0))
    }

    fn replace(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        if self.image.is_some() || self.staged.is_none() {
            return Err(Self::ORDER);
        }
        let old = self.parked.get_mut(slot).ok_or(Self::ORDER)?.take();
        let old = old.ok_or(Self::ORDER)?;
        self.record = old.record.replaced().ok_or(Self::ORDER)?;
        self.give_all(old.runs)?;
        Ok(LoadedStop::MemoryOk(0))
    }

    fn discard(&mut self, slot: usize) -> Result<LoadedStop, &'static str> {
        let old = self.parked.get_mut(slot).ok_or(Self::ORDER)?.take();
        let old = old.filter(|old| old.record.child).ok_or(Self::ORDER)?;
        self.apart(|this| this.give_all(old.runs))?;
        Ok(LoadedStop::MemoryOk(0))
    }

    fn scrub(run: u64) -> Result<LoadedStop, &'static str> {
        with_run(run, |window| {
            window.fill(0);
            all_zero(window)
                .then_some(LoadedStop::MemoryOk(0))
                .ok_or("reason=loaded_scrub")
        })?
    }

    fn reap(&mut self) -> Result<LoadedStop, &'static str> {
        if !self.record.child {
            return Err(Self::ORDER);
        }
        self.record = LoadedRecord::beside(self.parked.iter().any(Option::is_some));
        self.retire()
    }
}

impl LoadedRun {
    fn remap(&mut self, to: &LoadedImage) -> Result<LoadedStop, &'static str> {
        let image = self.image.take().ok_or(Self::ORDER)?;
        let Some((_, LoadedStop::LinuxSyscall { .. })) = &self.last else {
            self.image = Some(image);
            return Err(Self::ORDER);
        };
        // A block the new layout names takes a run while nothing is mapped,
        // and keeps it until the program ends (`fos-1njuo`).
        let blocks = to.blocks(LOADED);
        if !image.becomes(to) || !LOADED.takes(to) || !self.can_back(blocks, &self.runs) {
            self.image = Some(image);
            return Ok(LoadedStop::MemoryDenied);
        }
        let frames = self.frames()?;
        if let Err(e) = with_live_tables(|tables, root| tables.retire_loaded(root, frames, &image))
        {
            self.image = Some(image);
            return Err(e);
        }
        let remapped = (0..LOADED_BLOCKS)
            .filter(|&block| blocks & 1 << block != 0)
            .try_for_each(|block| self.back(block).map(|_| ()))
            .and_then(|()| {
                let frames = self.frames()?;
                with_live_tables(|tables, root| tables.install_loaded(root, frames, to))
            });
        if let Err(e) = remapped {
            self.last = None;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the first error, returned below, ends the boot"
            )]
            let _ = self.release();
            return Err(e);
        }
        self.image = Some(*to);
        Ok(LoadedStop::MemoryOk(0))
    }

    /// The registers of the live Linux program, which stopped at a call or a
    /// tick.
    fn context(
        &self,
        to: &mut fos_frame_api::trap::LoadedContext,
    ) -> Result<LoadedStop, &'static str> {
        let Some((trap, LoadedStop::LinuxSyscall { .. } | LoadedStop::Tick)) = &self.last else {
            return Err(Self::ORDER);
        };
        *to = user::loaded_context(trap, &self.thread);
        Ok(LoadedStop::MemoryOk(0))
    }

    fn resume_at(
        &mut self,
        at: &fos_frame_api::trap::LoadedContext,
    ) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((
            _,
            LoadedStop::Tick
            | LoadedStop::LinuxSyscall {
                exit_status: None, ..
            },
        )) = self.last
        else {
            return Err(Self::ORDER);
        };
        let Some((plan, regs)) = user::loaded_resume_at(&image, at, &mut self.thread) else {
            return Ok(LoadedStop::MemoryDenied);
        };
        let stop = self.enter(&image, plan, &regs)?;
        self.finish(LoadedStep::ResumeAt(at), stop)
    }

    fn release_blocks(&mut self, blocks: u16) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((_, LoadedStop::LinuxSyscall { .. })) = &self.last else {
            return Err(Self::ORDER);
        };
        if blocks >> LOADED_BLOCKS != 0 || (blocks & image.blocks(LOADED)) != 0 {
            return Err(Self::ORDER);
        }
        let has_any = (0..LOADED_BLOCKS)
            .any(|block| (blocks & (1 << block)) != 0 && self.runs[block].is_some());
        if !has_any {
            return Ok(LoadedStop::MemoryOk(0));
        }
        let frames = self.frames()?;
        with_live_tables(|tables, root| tables.hide_loaded(root, frames, &image))?;
        let mut released = Ok(());
        for block in 0..LOADED_BLOCKS {
            if (blocks & (1 << block)) != 0
                && let Some(run) = self.runs[block].take()
                && let Err(e) = self.give(run)
            {
                released = Err(e);
                break;
            }
        }
        if let Err(e) = released {
            self.last = None;
            self.image = None;
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the first error, returned below, ends the boot"
            )]
            let _ = self.release();
            return Err(e);
        }
        let frames = self.frames()?;
        with_live_tables(|tables, root| tables.show_loaded(root, frames, &image))?;
        Ok(LoadedStop::MemoryOk(0))
    }
}

use fos_frame_api::time::{
    BOOT_DELAYS_NS, CalibrationSample, ClockSource, Interrupt, MAX_EARLY_PPM, MonotonicClock,
    OneShot, ParavirtualPage, TimeError, fire_deadlines, write_clock_check, write_deadlines,
};

/// The one-shot timer of this processor's route (plan §6.5), always timed on
/// the ACPI PM timer (`fos-5530c`). On KVM's clock also that and the PM timer
/// at one moment (`fos-qoppz.1`).
struct BootOneShot {
    clock: PmClock,
    /// The rate as it was measured, or by the interrupt since then that took
    /// the least time per tick.
    best: CalibrationSample,
    timer: MonotonicClock,
    caps: CpuTimerCaps,
    corrected: bool,
    both: Option<(u64, u64)>,
}

impl BootOneShot {
    /// One count of the PM timer in ns.
    const PM_TICK_NS: u64 = 1_000_000_000_u64.div_ceil(smp::PM_HZ);

    fn start(cfg: &HandoffConfig<'_>) -> Result<Self, TimeError> {
        let mut clock = PmClock::start(cfg).ok_or(TimeError::NoTrustedClockSource)?;
        let (caps, mut both) = (timer_caps(), None);
        let best = match MonotonicClock::route(&caps)? {
            ClockSource::X86TscDeadline => counter_sample(&mut clock)?,
            ClockSource::X86Paravirtual => {
                start_paravirt();
                both = Some(both_clocks(&mut clock)?);
                Self::sample(ParavirtualPage::HZ, &mut paravirt_now)?
            }
            _ => Self::sample(smp::PM_HZ, &mut || Self::read(&mut clock))?,
        };
        Ok(Self {
            clock,
            best,
            timer: MonotonicClock::calibrate(1, caps, Some(best))?,
            caps,
            corrected: false,
            both,
        })
    }

    /// The rate of the local APIC timer by the clock `now`, which runs at `hz`.
    fn sample(hz: u64, now: &mut Now<'_>) -> Result<CalibrationSample, TimeError> {
        CalibrationSample::of_one_shot(hz, |count| {
            let start = now()?;
            let end = Self::take(now, ClockSource::X86CalibratedLapicAcpiPm, count.into())?;
            Ok(end.saturating_sub(start))
        })
    }

    fn read(clock: &mut PmClock) -> Result<u64, TimeError> {
        clock.now().map_err(|_| TimeError::OneShotFault("clock"))
    }

    /// One interrupt of the timer of `source` after `count` ticks. It stays
    /// pending while IF is clear, so the clock is read before the handler runs.
    /// The boot's own count of interrupts does not include it.
    fn take(now: &mut Now<'_>, source: ClockSource, count: u64) -> Result<u64, TimeError> {
        let before = TIMER_IRQ_COUNT.load(Ordering::Acquire);
        arm_one_shot(source, count)?;
        if !wait_x2apic_timer_pending() {
            return Err(TimeError::OneShotFault("not_pending"));
        }
        let seen = now()?;
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) != before {
            return Err(TimeError::OneShotFault("not_masked"));
        }
        take_pending_irq();
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) != before + 1 {
            return Err(TimeError::OneShotFault("irqs"));
        }
        TIMER_IRQ_COUNT.store(before, Ordering::Release);
        Ok(seen)
    }
}

impl OneShot for BootOneShot {
    fn now(&mut self) -> Result<u64, TimeError> {
        Self::read(&mut self.clock)
    }

    fn fire(&mut self, delay_ns: u64) -> Result<Interrupt, TimeError> {
        let count = self.timer.ns_to_timer_ticks_ceil(delay_ns)?;
        let source = self.timer.source();
        let start = Self::read(&mut self.clock)?;
        let set_ns = start.saturating_add(self.timer.timer_ticks_to_ns(count)?);
        let seen_ns = Self::take(&mut || Self::read(&mut self.clock), source, count)?;
        // It never comes before its ticks are over, so they took this long at
        // the most. Two looks at the clock can miss one count of it.
        let most = seen_ns.saturating_sub(start) + Self::PM_TICK_NS;
        let sample = CalibrationSample::over(count, most, self.best.ref_hz)?;
        if sample.is_faster_than(&self.best) {
            self.timer = MonotonicClock::calibrate(1, self.caps, Some(sample))?;
            (self.best, self.corrected) = (sample, true);
        }
        Ok(Interrupt { set_ns, seen_ns })
    }

    fn corrected(&mut self) -> bool {
        core::mem::take(&mut self.corrected)
    }
}

/// Let a pending interrupt in, with IF clear before and after.
#[allow(unsafe_code)]
fn take_pending_irq() {
    // SAFETY: The gates of the timer, the look and the spurious vector are live in
    // our IDT and nothing else is armed. STI holds interrupts back for one more
    // instruction, so a pending one comes after NOP and before CLI.
    unsafe {
        asm!("sti", "nop", "cli", options(nostack));
    }
}

/// Arm deadlines out of order on the real timer and print when each one woke
/// (`fos-5530c`), and on KVM's clock how far that and the PM timer went
/// meanwhile (`fos-qoppz.1`). `judge_deadlines` in `scripts/test_frm02_e2e.py`
/// judges the first line, `scripts/test_frm06_cross_cpu_e2e.py` both. The boot
/// goes on after a bad one, but it ends here if no clock qualifies.
#[inline(never)]
fn check_deadlines(cfg: &HandoffConfig<'_>) {
    let mut paravirt = None;
    let run = BootOneShot::start(cfg).and_then(|mut hw| {
        let source = hw.timer.source();
        let native = PmClock::CAPS.provenance;
        let run = fire_deadlines(&mut hw, source, native, BOOT_DELAYS_NS);
        stop_one_shot(source);
        if let Some(first) = hw.both {
            let last = both_clocks(&mut hw.clock)?;
            let went = |from: u64, to: u64| to.saturating_sub(from);
            let (clock, pm) = (went(first.0, last.0), went(first.1, last.1));
            if CalibrationSample::verify_tolerance(clock, pm, MAX_EARLY_PPM).is_err() {
                stop_paravirt();
            }
            paravirt = Some((clock, pm));
        }
        run.map(|run| (source, run))
    });
    if crate::markers::is_valid_attempt(cfg.attempt) {
        let mut line = MarkerBuf::new();
        if write_deadlines(&mut line, "x86_64", cfg.attempt, &run).is_ok() {
            com1_write_str(line.as_str());
        }
        let mut line = MarkerBuf::new();
        if let Some((clock, pm)) = paravirt
            && write_clock_check(&mut line, "x86_64", cfg.attempt, clock, pm).is_ok()
        {
            com1_write_str(line.as_str());
        }
    }
    if run.is_err_and(TimeError::stops_boot) {
        poweroff_qemu();
    }
}

/// Counts of the time-stamp counter in which another processor gets nothing
/// done before the boot gives it up: 10 s at 4 GHz, 40 s at 1 GHz. A crowded
/// host can leave a virtual processor standing for a good part of a second.
const STUCK_COUNTS: u64 = 40_000_000_000;

/// Emit `FOS_SMP:start` and run the `FRM.04` concurrent SMP frame-allocator
/// check (`fos-gmu0o.8`) across the boot CPU and all started secondaries.
///
/// # Errors
///
/// A processor is missing. It may still take and free frames, so the boot ends
/// before anything counts the pool (`fos-ay93u`).
#[inline(never)]
fn emit_smp_and_mm(
    cfg: &HandoffConfig<'_>,
    started: &Result<smp::SmpReport, smp::SmpRefusal>,
) -> Result<(), &'static str> {
    if let Ok(line) = smp::smp_line(cfg.attempt, started) {
        com1_write_str(line.as_str());
    }
    let expected_aps = started.as_ref().map_or(0, |r| r.started + r.mismatched);
    let patience = fos_frame_mm::Patience::new(read_x86_clock_serialized, STUCK_COUNTS);
    let mm = match cfg.frames.run_smp_check(expected_aps, patience) {
        Ok(mm) => mm,
        Err(stuck) => {
            SMP_CLOCK_PHASE.store(2, Ordering::Release);
            let mut line = MarkerBuf::new();
            if crate::markers::is_valid_attempt(cfg.attempt)
                && writeln!(
                    line,
                    "FOS_MM:smp arch=x86_64 attempt={} cpus={} expected_cpus={} missing={} fail",
                    cfg.attempt, stuck.cpus, stuck.expected_cpus, stuck.first_missing,
                )
                .is_ok()
            {
                com1_write_str(line.as_str());
            }
            return Err(CPU_MISSING);
        }
    };
    if crate::markers::is_valid_attempt(cfg.attempt) {
        let mut line = MarkerBuf::new();
        if writeln!(
            line,
            "FOS_MM:smp arch=x86_64 attempt={} cpus={} expected_cpus={} ops={} high_total={} high_ops={} before={} after={} acquires={} contended={} spins={} errors={} {}",
            cfg.attempt,
            mm.cpus,
            mm.expected_cpus,
            mm.ops,
            mm.high_total,
            mm.high_ops,
            mm.before_free,
            mm.after_free,
            mm.lock_acquires,
            mm.lock_contended,
            mm.lock_spins,
            mm.errors,
            if mm.passed() { "ok" } else { "fail" },
        )
        .is_ok()
        {
            com1_write_str(line.as_str());
        }
    }
    let listed = started.as_ref().map_or(1, |r| r.listed);
    emit_cross_cpu_clock(cfg, listed, expected_aps, patience)
}

const CPU_MISSING: &str = "reason=boot_cpu_missing";

const CROSS_CPU_SAMPLES_PER_CPU: u32 = 64;
const CROSS_CPU_MAX_ROUNDS: u32 = 2048;
const CROSS_CPU_HINT_NONE: usize = usize::MAX;
const CROSS_CPU_HINT_DONE: usize = usize::MAX - 1;

static SMP_CLOCK_LOCK: fos_frame_mm::IrqSpinLock<fos_frame_api::time::CrossCpuClockAudit> =
    fos_frame_mm::IrqSpinLock::new(
        fos_frame_api::time::CLOCK_AUDIT_LOCK_ID,
        fos_frame_api::time::CrossCpuClockAudit::new(1, CROSS_CPU_SAMPLES_PER_CPU, u64::MAX),
    );
static SMP_CLOCK_PHASE: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);
static SMP_CLOCK_READY: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static SMP_CLOCK_DONE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static SMP_CLOCK_HINT: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(CROSS_CPU_HINT_NONE);

/// Safe secondary-CPU work executed after reporting in `fos_x86_ap_main`:
/// first `FRM.04` concurrent frame allocator exercise, then `FRM.06` (`fos-i1e28`)
/// lock-serialized cross-CPU monotonic clock audit, which gives this processor
/// its dense logical ID (`1..`).
fn ap_joined_work(cpu_id: usize) -> usize {
    fos_frame_mm::SMP_BOOT_FRAMES.smp_ap_worker(cpu_id);
    run_ap_cross_cpu_clock()
}

#[inline]
fn read_x86_clock_for_audit(cpu_id: usize) -> u64 {
    core::sync::atomic::fence(Ordering::SeqCst);
    let raw = rdtsc();
    #[cfg(feature = "lab-clock-skew")]
    if cpu_id == 1 {
        return raw.wrapping_sub(500_000_000);
    }
    let _ = cpu_id;
    raw
}

fn run_cross_cpu_clock_rounds(cpu_id: usize, is_ap: bool) {
    if is_ap {
        // Stagger secondary entry so CPUs join late relative to the BSP.
        for _ in 0..((cpu_id % 4) * 512) {
            core::hint::spin_loop();
        }
    }
    #[cfg(feature = "lab-clock-unlocked")]
    if cpu_id == 0 {
        // Negative control (`fos-i1e28`): take one read outside the lock.
        let _outside = rdtsc();
        let audit = SMP_CLOCK_LOCK.lock(
            cpu_id,
            &fos_frame_mm::AlreadyMaskedIrq,
            &fos_frame_mm::NoopYield,
        );
        audit.record_unlocked_violation();
    }

    let mut local_samples = 0u32;
    let mut paused_mid = false;
    let mut wait_spins = 0u64;
    while local_samples < CROSS_CPU_MAX_ROUNDS && wait_spins < 50_000_000 {
        if local_samples == 32 && !paused_mid {
            paused_mid = true;
            // Brief mid-run idle pause so post-idle cross-CPU pairs are exercised.
            for _ in 0..(256 * ((cpu_id & 3) + 1)) {
                core::hint::spin_loop();
            }
        }
        let hint = SMP_CLOCK_HINT.load(Ordering::Acquire);
        if hint == CROSS_CPU_HINT_DONE {
            break;
        }
        if local_samples >= CROSS_CPU_SAMPLES_PER_CPU && hint != cpu_id {
            wait_spins += 1;
            for _ in 0..64 {
                core::hint::spin_loop();
            }
            continue;
        }

        {
            let audit = SMP_CLOCK_LOCK.lock(
                cpu_id,
                &fos_frame_mm::AlreadyMaskedIrq,
                &fos_frame_mm::NoopYield,
            );
            // The hint may have moved on while it waited for the lock.
            if !audit.wants(cpu_id) {
                wait_spins += 1;
                continue;
            }
            let raw = read_x86_clock_for_audit(cpu_id);
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the audit keeps a step back itself, and `wants` refused a processor it does not know"
            )]
            let _ = audit.record_locked(cpu_id, raw);
            local_samples = local_samples.saturating_add(1);
            if audit.is_complete() {
                SMP_CLOCK_HINT.store(CROSS_CPU_HINT_DONE, Ordering::Release);
                break;
            }
            let next = audit.next_missing_partner().unwrap_or(CROSS_CPU_HINT_NONE);
            SMP_CLOCK_HINT.store(next, Ordering::Release);
        }
        for _ in 0..16 {
            core::hint::spin_loop();
        }
    }
}

/// This waits for the boot processor without a limit. That one always answers:
/// with the start, or with the end.
fn run_ap_cross_cpu_clock() -> usize {
    let my_cpu = SMP_CLOCK_READY.fetch_add(1, Ordering::AcqRel) + 1;
    let phase = loop {
        match SMP_CLOCK_PHASE.load(Ordering::Acquire) {
            0 => core::hint::spin_loop(),
            phase => break phase,
        }
    };
    if phase == 1 && my_cpu < fos_frame_api::time::MAX_CROSS_CPU_CLOCK_CPUS {
        run_cross_cpu_clock_rounds(my_cpu, true);
    }
    SMP_CLOCK_DONE.fetch_add(1, Ordering::Release);
    PROBE_GATE.follow(&mut ProbeSide, u64::MAX);
    my_cpu
}

#[inline(never)]
fn emit_cross_cpu_clock(
    cfg: &HandoffConfig<'_>,
    listed: usize,
    expected_aps: usize,
    patience: fos_frame_mm::Patience,
) -> Result<(), &'static str> {
    let ready = || SMP_CLOCK_READY.load(Ordering::Acquire);
    if !patience.until(|| ready() >= expected_aps, || ready() as u64) {
        SMP_CLOCK_PHASE.store(2, Ordering::Release);
        return Err(CPU_MISSING);
    }
    let ready_aps = ready();
    let online_cpus = (1 + ready_aps).min(fos_frame_api::time::MAX_CROSS_CPU_CLOCK_CPUS);
    let expected_cpus = (1 + expected_aps).min(fos_frame_api::time::MAX_CROSS_CPU_CLOCK_CPUS);

    SMP_CLOCK_DONE.store(0, Ordering::Relaxed);
    SMP_CLOCK_HINT.store(CROSS_CPU_HINT_NONE, Ordering::Relaxed);
    {
        let audit =
            SMP_CLOCK_LOCK.lock(0, &fos_frame_mm::AlreadyMaskedIrq, &fos_frame_mm::NoopYield);
        audit.reset(online_cpus, CROSS_CPU_SAMPLES_PER_CPU, u64::MAX);
    }
    let before_stats = SMP_CLOCK_LOCK.stats();

    SMP_CLOCK_PHASE.store(1, Ordering::Release);
    run_cross_cpu_clock_rounds(0, false);

    let done = || SMP_CLOCK_DONE.load(Ordering::Acquire);
    let work = || SMP_CLOCK_LOCK.stats().acquires + done() as u64;
    let all_done = patience.until(|| done() >= ready_aps, work);
    SMP_CLOCK_PHASE.store(2, Ordering::Release);
    if !all_done {
        return Err(CPU_MISSING);
    }

    let after_stats = SMP_CLOCK_LOCK.stats();
    let summary = {
        let audit =
            SMP_CLOCK_LOCK.lock(0, &fos_frame_mm::AlreadyMaskedIrq, &fos_frame_mm::NoopYield);
        audit.summary(
            expected_cpus,
            after_stats.acquires.saturating_sub(before_stats.acquires),
            after_stats.contended.saturating_sub(before_stats.contended),
            after_stats.spins.saturating_sub(before_stats.spins),
        )
    };
    if crate::markers::is_valid_attempt(cfg.attempt) {
        let mut line = MarkerBuf::new();
        let locked_flag = if summary.unlocked_reads == 0 { 1 } else { 0 };
        let ok = write!(
            line,
            "FOS_CLOCK:cross_cpu arch=x86_64 attempt={} cpus={} expected_cpus={} samples={} per_cpu_min={} pairs_obs={} pairs_exp={} min_pair={} max_pair={} backward={} unlocked={} wraps={} locked={} acquires={} contended={} spins={}",
            cfg.attempt,
            summary.online_cpus,
            summary.expected_cpus,
            summary.total_samples,
            summary.per_cpu_min,
            summary.pairs_observed,
            summary.pairs_expected,
            summary.min_pair_count,
            summary.max_pair_count,
            summary.backward_steps,
            summary.unlocked_reads,
            summary.wraps,
            locked_flag,
            summary.lock_acquires,
            summary.lock_contended,
            summary.lock_spins,
        )
        .is_ok();
        let mut suffix_ok = ok;
        if let Some((a, b)) = summary.first_backward_pair {
            suffix_ok &= write!(line, " first_backward={}->{}", a, b).is_ok();
        }
        if let Some((a, b)) = summary.first_missing_pair {
            suffix_ok &= write!(line, " first_missing={}->{}", a, b).is_ok();
        }
        if suffix_ok && writeln!(line, " {}", if summary.passed() { "ok" } else { "fail" }).is_ok()
        {
            com1_write_str(line.as_str());
        }
    }
    emit_mmu_probe(cfg, expected_aps, patience);
    if let Some(run_bsp) = cfg.smp_sched_bsp {
        run_bsp(
            listed,
            ready_aps,
            expected_aps,
            cfg.attempt,
            patience,
            com1_write_str,
        );
    }
    Ok(())
}

/// Safe serialized hardware clock reader for multicore scheduler linearizability stamps (`fos-gmu0o.3.2`).
pub fn read_x86_clock_serialized() -> u64 {
    core::sync::atomic::fence(Ordering::SeqCst);
    rdtsc()
}

/// Safe secondary-CPU entry helper for `fos-boot`: enables x2APIC, joins `AP_REPORTS`,
/// runs `FRM.04` allocator + `FRM.06` cross-CPU clock work, and returns the dense logical
/// CPU ID (`1..`) if this processor joined the current generation.
pub fn ap_join_and_frame_work(slot: u32, generation: u32) -> Option<usize> {
    let word = AP_REPORTS.get(slot as usize)?;
    let generation = generation as u16;
    let open = smp::slot::open(generation);
    if word.load(Ordering::Acquire) != open {
        return None;
    }
    let base = rdmsr(MSR_IA32_APIC_BASE);
    wrmsr(MSR_IA32_APIC_BASE, base | (1 << 11));
    wrmsr(MSR_IA32_APIC_BASE, base | (1 << 11) | (1 << 10));
    let id = rdmsr(MSR_X2APIC_ID) as u32;
    word.compare_exchange(
        open,
        smp::slot::reported(generation, id),
        Ordering::AcqRel,
        Ordering::Relaxed,
    )
    .ok()?;
    prepare_secondary(slot as usize);
    Some(ap_joined_work(slot as usize + 1))
}

/// The image of the last program file that was staged and found right, as it
/// was before it ran (`fos-atbv8`): its window, and its runs, which no program
/// has. The pool takes them back when it has no other.
type KeptImage = (LoadedWindow, [Option<u64>; LOADED_BLOCKS]);

/// What this processor says it is, for programs that ask (`fos-9xdjs.2`).
fn probe_processor() -> X86Processor {
    let (level, ebx, ecx, edx) = cpuid_query(0, 0);
    let last = cpuid_query(0x8000_0000, 0).0;
    let ask = |leaf: u32| {
        let most = if leaf < 0x8000_0000 { level } else { last };
        if leaf <= most {
            cpuid_query(leaf, 0)
        } else {
            (0, 0, 0, 0)
        }
    };
    let mut vendor = [0; 12];
    for (to, word) in vendor
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([ebx, edx, ecx])
    {
        *to = word.to_le_bytes();
    }
    let name = [0x8000_0002, 0x8000_0003, 0x8000_0004].map(|leaf| {
        let (a, b, c, d) = ask(leaf);
        let mut part = [0; 16];
        for (to, word) in part.as_chunks_mut::<4>().0.iter_mut().zip([a, b, c, d]) {
            *to = word.to_le_bytes();
        }
        part
    });
    let (version, sizes, one_ecx, one_edx) = ask(1);
    let (_, _, more_ecx, more_edx) = ask(0x8000_0001);
    X86Processor {
        level,
        vendor,
        version,
        sizes,
        leaf1: [one_edx, one_ecx],
        leaf7: ask(7).1,
        extended: [more_edx, more_ecx],
        name,
        address_bits: ask(0x8000_0008).0,
    }
}

impl LoadedRun {
    fn step_kept(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::Keep => self.keep(),
            LoadedStep::Kept => self.stage_kept(),
            LoadedStep::SetGsBase(addr) => self.set_gs_base(addr),
            LoadedStep::Machine(to) => {
                *to = self.machine();
                Ok(LoadedStop::MemoryOk(0))
            }
            _ => Err(Self::ORDER),
        }
    }

    /// The next entry loads GS base from `thread`.
    fn set_gs_base(&mut self, addr: u64) -> Result<LoadedStop, &'static str> {
        let Some((_, LoadedStop::LinuxSyscall { .. })) = self.last else {
            return Err(Self::ORDER);
        };
        Ok(if self.thread.set_gs_base(addr) {
            LoadedStop::MemoryOk(0)
        } else {
            LoadedStop::MemoryDenied
        })
    }

    /// What programs may know of the machine (`fos-9xdjs.2`).
    #[inline(never)]
    fn machine(&self) -> Machine {
        let generation = AP_GENERATION.load(Ordering::Relaxed);
        let joined = AP_REPORTS.iter().filter(|report| {
            let word = report.load(Ordering::Acquire);
            smp::slot::id(word, generation).is_some()
        });
        let online = 1 + joined.count() as u16;
        let count = |runs: &[Option<u64>]| runs.iter().flatten().count() as u16;
        let parked = self.parked.iter().flatten();
        let held: u16 = parked.map(|parked| count(&parked.runs)).sum();
        let spare = self.kept.map_or(0, |kept| count(&kept.1));
        let free = count(&self.free);
        Machine {
            listed: self.listed.max(online),
            online,
            runs: free + spare + held + count(&self.runs),
            spare,
            processor: Processor::X86(probe_processor()),
        }
    }

    fn keep(&mut self) -> Result<LoadedStop, &'static str> {
        let Some(window) = self.staged.filter(|_| self.image.is_none()) else {
            return Err(Self::ORDER);
        };
        self.forget()?;
        let copy = self.copy_out([None; LOADED_BLOCKS])?;
        self.kept = copy.map(|runs| (window, runs));
        Ok(match self.kept {
            Some(_) => LoadedStop::MemoryOk(0),
            None => LoadedStop::MemoryDenied,
        })
    }

    /// The window gets the kept runs themselves, and a copy of them is kept.
    /// Without room for the copy nothing is kept any more.
    fn stage_kept(&mut self) -> Result<LoadedStop, &'static str> {
        let staged = self.staged.is_some() || self.runs.iter().any(Option::is_some);
        if staged || self.image.is_some() || !self.record.startable() {
            return Err(Self::ORDER);
        }
        let Some((window, runs)) = self.kept.take() else {
            return Ok(LoadedStop::MemoryDenied);
        };
        self.runs = runs;
        self.staged = Some(window);
        let copy = self.copy_out([None; LOADED_BLOCKS])?;
        self.kept = copy.map(|runs| (window, runs));
        Ok(LoadedStop::MemoryOk(0))
    }

    /// Give the kept image's runs back to the pool. Nothing may be mapped.
    fn forget(&mut self) -> Result<(), &'static str> {
        let kept = self.kept.take();
        kept.map_or(Ok(()), |(_, runs)| self.give_all(runs))
    }

    /// The next free run, one of the kept image's if there is no other.
    /// Nothing may be mapped.
    fn next_run(&mut self) -> Result<Option<u64>, &'static str> {
        if self.free.iter().all(Option::is_none) {
            self.forget()?;
        }
        Ok(self.free.iter_mut().find_map(Option::take))
    }

    /// How many runs [`Self::next_run`] can still give.
    fn in_reach(&self) -> usize {
        let kept = self.kept.iter().flat_map(|(_, runs)| runs.iter().flatten());
        self.free.iter().flatten().count() + kept.count()
    }

    /// End the first program, and what was kept for the next start with it.
    fn retire_last(&mut self) -> Result<LoadedStop, &'static str> {
        let stop = self.retire()?;
        self.forget()?;
        Ok(stop)
    }
}

/// A clock in ns that a one-shot timer is measured with.
type Now<'a> = dyn FnMut() -> Result<u64, TimeError> + 'a;

/// How KVM names itself in EBX, ECX and EDX, and where its features are
/// (<https://docs.kernel.org/virt/kvm/x86/cpuid.html>).
const CPUID_HYPERVISOR: u32 = 0x4000_0000;
const KVM_SIGNATURE: (u32, u32, u32) = (0x4b4d_564b, 0x564b_4d56, 0x4d);
const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;
/// Where a processor says in which page KVM is to keep its time
/// (<https://docs.kernel.org/virt/kvm/x86/msr.html>).
const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
const MSR_IA32_TSC_DEADLINE: u32 = 0x6E0;
/// The timer mode that waits for a count of the cycle counter.
const LVT_TSC_DEADLINE: u64 = 0b10 << 17;

/// The boot processor's time as KVM keeps it. The host writes here for as long
/// as the guest runs, and the guest only ever loads it.
static PARAVIRT: ParavirtualPage = ParavirtualPage::new();

/// The clocks and timers this processor offers, by its own `CPUID` (plan §6.5).
fn timer_caps() -> CpuTimerCaps {
    let features = X86Features::from_raw(probe_cpuid());
    let (_, ebx, ecx, edx) = cpuid_query(CPUID_HYPERVISOR, 0);
    let kvm_clock = cpuid_query(1, 0).2 >> 31 != 0
        && (ebx, ecx, edx) == KVM_SIGNATURE
        && cpuid_query(CPUID_HYPERVISOR + 1, 0).0 & KVM_FEATURE_CLOCKSOURCE2 != 0;
    CpuTimerCaps {
        cpuid_tsc_deadline: features.tsc_deadline,
        invariant_tsc: features.invtsc,
        paravirt_hz: kvm_clock.then_some(ParavirtualPage::HZ),
        ..PmClock::CAPS
    }
}

/// Have KVM keep the time in [`PARAVIRT`], whose address is the same for the
/// processor and the host. Only for a processor whose `CPUID` offers it.
fn start_paravirt() {
    wrmsr(MSR_KVM_SYSTEM_TIME_NEW, PARAVIRT.0.as_ptr() as u64 | 1);
}

/// Take the page back from KVM. It then has no time, so programs get the PM
/// timer ([`RunClock::start`]).
fn stop_paravirt() {
    wrmsr(MSR_KVM_SYSTEM_TIME_NEW, 0);
    PARAVIRT.0[0].store(0, Ordering::Release);
}

fn paravirt_now() -> Result<u64, TimeError> {
    PARAVIRT.now(rdtsc)
}

/// KVM's clock and the PM timer at one moment: the look that took least of a
/// few, with the first clock read on both sides of the second.
fn both_clocks(clock: &mut PmClock) -> Result<(u64, u64), TimeError> {
    let mut best = (u64::MAX, (0, 0));
    for _ in 0..8 {
        let before = paravirt_now()?;
        let pm = BootOneShot::read(clock)?;
        let took = paravirt_now()?.saturating_sub(before);
        if took < best.0 {
            best = (took, (before + took / 2, pm));
        }
    }
    Ok(best.1)
}

/// The rate of the cycle counter over 20 ms of the PM timer. A timer that
/// stands still does not hold the boot.
fn counter_sample(clock: &mut PmClock) -> Result<CalibrationSample, TimeError> {
    let mut look = || {
        let (cycles, count) = PmClock::read(clock.port);
        clock.clock.sample(cycles, count).map(|at| (cycles, at.ns))
    };
    let (first, start) = look()?;
    for _ in 0..1_000_000 {
        let (last, now) = look()?;
        let passed = now.saturating_sub(start);
        if passed >= 20_000_000 {
            return CalibrationSample::over(last.wrapping_sub(first), passed, smp::PM_HZ);
        }
    }
    Err(TimeError::OneShotFault("clock"))
}

/// Ask the timer of a route for one interrupt after `count` of its ticks.
fn arm_one_shot(source: ClockSource, count: u64) -> Result<(), TimeError> {
    if source == ClockSource::X86TscDeadline {
        wrmsr(MSR_X2APIC_LVT_TIMER, LVT_TSC_DEADLINE | VECTOR_TIMER as u64);
        // Neither write waits for the other, and a deadline counts only in its
        // own mode (Intel SDM volume 3, "TSC-Deadline Mode").
        core::sync::atomic::fence(Ordering::SeqCst);
        wrmsr(MSR_IA32_TSC_DEADLINE, rdtsc().wrapping_add(count));
        return Ok(());
    }
    let count = u32::try_from(count).map_err(|_| TimeError::TimeOutOfRange)?;
    wrmsr(MSR_X2APIC_INIT_CNT, u64::from(count));
    Ok(())
}

/// Leave the timer as the rest of the boot uses it: off, and counting ticks.
fn stop_one_shot(source: ClockSource) {
    if source == ClockSource::X86TscDeadline {
        wrmsr(MSR_IA32_TSC_DEADLINE, 0);
        wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_TIMER as u64);
    }
}

/// The clock of loaded programs: KVM's if the boot took it, else the PM timer.
/// KVM's may step back a little when the host moves the processor, so a program
/// gets the latest time it had until the clock is past that.
enum RunClock {
    Pm(PmClock),
    Paravirt { began: u64, last: u64 },
}

impl RunClock {
    fn start(cfg: &HandoffConfig<'_>) -> Option<Self> {
        match paravirt_now() {
            Ok(began) => Some(Self::Paravirt { began, last: 0 }),
            Err(_) => PmClock::start(cfg).map(Self::Pm),
        }
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        match self {
            Self::Pm(clock) => clock.now(),
            Self::Paravirt { began, last } => {
                let now = paravirt_now().map_err(|_| "reason=clock")?;
                *last = now.saturating_sub(*began).max(*last);
                Ok(*last)
            }
        }
    }
}

use fos_frame_api::mmu::{
    PROBE_NEW, PROBE_OLD, ProbeCpu, ProbeGate, ProbeOwner, ProbePage, TaskLoss, TaskTurn,
};

/// The multi-CPU probe's address (`FRM.05`): the first page of the loaded
/// program's window, which leads nowhere until Nucleus stages a program.
const PROBE_AT: u64 = LOADED.base;
/// Counts of the time-stamp counter in one turn of a wait in the probe.
const PROBE_TURN: u64 = 20_000;

static PROBE_GATE: ProbeGate = ProbeGate::new();

#[repr(C, align(4096))]
struct ProbeFrame([u32; 1024]);

/// The two data frames, and the code frame. Every access goes through
/// [`PROBE_AT`]: here only their addresses count.
static PROBE_DATA: [ProbeFrame; 2] = [ProbeFrame([PROBE_OLD; 1024]), ProbeFrame([PROBE_NEW; 1024])];
static PROBE_CODE: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));

/// This processor in the multi-CPU probe. A fault in the kernel ends the boot,
/// so [`ProbeGate`] never has a processor use an address that leads nowhere,
/// or run a page of data.
struct ProbeSide;

impl ProbeSide {
    /// Drop this processor's translation of the probe address.
    #[allow(unsafe_code)]
    fn drop_translation() {
        // SAFETY: INVLPG at CPL 0 only discards cached translations.
        unsafe { asm!("invlpg [{at}]", at = in(reg) PROBE_AT, options(nostack, preserves_flags)) };
    }
}

impl ProbeCpu for ProbeSide {
    #[allow(unsafe_code)]
    fn load(&mut self) -> u32 {
        let word: u32;
        // SAFETY: The gate asks for a load only while the address leads to a
        // readable probe frame, before and after which it leads to another
        // one: a stale translation reads that. No Rust reference covers it.
        unsafe {
            asm!("mov {word:e}, dword ptr [{at}]", at = in(reg) PROBE_AT, word = lateout(reg) word,
                options(nostack, preserves_flags, readonly));
        }
        word
    }

    #[allow(unsafe_code)]
    fn call(&mut self) -> u32 {
        let word: u32;
        // SAFETY: The gate asks for a call only when every processor has seen
        // the last remap and acknowledged this one, to the code frame, RO+X.
        // It holds `mov eax, value; ret`, which changes only EAX.
        unsafe { asm!("call {at}", at = in(reg) PROBE_AT, lateout("eax") word) };
        word
    }

    fn relax(&mut self) {
        let from = read_x86_clock_serialized();
        while read_x86_clock_serialized().wrapping_sub(from) < PROBE_TURN {
            core::hint::spin_loop();
        }
    }

    fn invalidate(&mut self) {
        // The control build acknowledges without doing it.
        if !cfg!(feature = "lab-probe-no-invalidate") {
            Self::drop_translation();
        }
    }

    fn synchronize(&mut self) {
        // CPUID serializes: code another processor changed is fetched anew.
        let _ = cpuid_query(0, 0);
    }

    const RESIDUES: &'static [TaskLoss] = &[
        TaskLoss::Integer,
        TaskLoss::Vector,
        TaskLoss::X87,
        TaskLoss::Control,
        TaskLoss::ThreadPointer,
        TaskLoss::Watchpoint,
    ];

    fn task(&mut self, turn: TaskTurn) -> Option<TaskLoss> {
        let task = turn.task()?;
        let Some(cpu) = user_cpu() else {
            return Some(TaskLoss::Trap);
        };
        let run = |state: &mut TaskState| run_task(cpu, turn, task, state);
        // Nobody else has it: the turn before is over on every processor.
        PROBE_TASKS[task].with(run).unwrap_or(Some(TaskLoss::Trap))
    }

    fn interrupt(&mut self, id: u32, victim: u32) -> bool {
        interrupt_probe(id, victim)
    }
}

impl ProbeOwner for ProbeSide {
    const REPLACES_LIVE: bool = true;

    fn interrupts(&self) -> bool {
        NMI_COUNT.load(Ordering::Relaxed) > 0
    }

    #[allow(unsafe_code)]
    fn map(&mut self, page: ProbePage) -> bool {
        let [old, new] = &PROBE_DATA;
        let code = PROBE_CODE.get() as u64;
        let leaf = match page {
            ProbePage::Unmapped => None,
            ProbePage::Old => Some((old.0.as_ptr() as u64, false, false, false)),
            ProbePage::New => Some((new.0.as_ptr() as u64, false, false, false)),
            ProbePage::CodeWrite => Some((code, true, false, false)),
            ProbePage::CodeExecute => Some((code, false, true, false)),
            ProbePage::Tasks => Some((&raw const fos_x86_tasks as u64, false, true, true)),
        };
        let root = EARLY_TABLES.get() as u64;
        // SAFETY: Only the BSP changes the tables, here with IF clear and no
        // other borrow of them. The secondaries' page walks may set accessed
        // bits in them, never in the entries this writes while they answer
        // no step. The frames are this image's own.
        let set = unsafe { (*EARLY_TABLES.get()).set_probe_page(root, leaf) }.is_ok();
        Self::drop_translation();
        set
    }

    #[allow(unsafe_code)]
    fn write_code(&mut self, value: u32) {
        // `mov eax, value; ret`.
        let code = 0xB8 | u64::from(value) << 8 | 0xC3 << 40;
        // SAFETY: The address leads to the code frame, writable and not
        // executable, and every processor has acknowledged that.
        unsafe {
            asm!("mov qword ptr [{at}], {code}", at = in(reg) PROBE_AT, code = in(reg) code,
                options(nostack, preserves_flags));
        }
    }

    fn publish_code(&mut self) {
        // Instruction fetch is coherent with stores on x86; the next step's
        // release store orders this one before it.
    }

    fn stray_call(&mut self) -> CallReport {
        let at =
            |label: *const u8| TaskState::PAGE + (label as u64 - &raw const fos_x86_tasks as u64);
        let image = LoadedImage::stray(TaskState::PAGE, at(&raw const fos_x86_task_calls));
        let (Some(cpu), Some((plan, regs))) = (user_cpu(), user::loaded_start(&image)) else {
            return CallReport::default();
        };
        let trap = enter_ring3(cpu, plan, &regs, &mut user::ThreadState::FRESH.clone());
        user::stray_calls(&image, &trap, at(&raw const fos_x86_task_called))
    }
}

/// `FRM.05` (`fos-0pmt`, `fos-okdo`): whether any processor used a stale
/// translation or stale instructions, on one `FOS_MMU:probe` line.
#[inline(never)]
fn emit_mmu_probe(cfg: &HandoffConfig<'_>, others: usize, patience: fos_frame_mm::Patience) {
    emit_return_probe(cfg);
    NMI_COUNT.store(cfg.probe_nmi, Ordering::Relaxed);
    let turns = patience.turns(PROBE_TURN);
    let report = PROBE_GATE.run(&mut ProbeSide, others as u32, turns);
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_MMU:probe arch=x86_64 attempt={} {report}",
            cfg.attempt
        )
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
    // `FRM.08` (`fos-zpsb`): whether two tasks kept their registers on every
    // processor.
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:migrate arch=x86_64 attempt={} {}",
            cfg.attempt, report.tasks
        )
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
    // `fos-91zi`: whether a program's call is one only from the call gateway.
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:call arch=x86_64 attempt={} {}",
            cfg.attempt, report.calls
        )
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
    emit_nmi_probe(cfg);
}

/// One of the two tasks, and whether a processor has it.
struct ProbeTask {
    taken: AtomicBool,
    state: UnsafeCell<TaskState>,
}

// SAFETY: Only `ProbeTask::with` reaches the state, and `taken` admits one
// processor at a time.
#[allow(unsafe_code)]
unsafe impl Sync for ProbeTask {}

static PROBE_TASKS: [ProbeTask; 2] = [const {
    ProbeTask {
        taken: AtomicBool::new(false),
        state: UnsafeCell::new(TaskState::EMPTY),
    }
}; 2];

impl ProbeTask {
    /// Have the task for as long as `op` runs, unless another processor has it.
    #[allow(unsafe_code)]
    fn with<R>(&self, op: impl FnOnce(&mut TaskState) -> R) -> Option<R> {
        if self.taken.swap(true, Ordering::Acquire) {
            return None;
        }
        // SAFETY: The swap found nobody at the state, and nobody else gets
        // there before the store below, which comes after the last use.
        let result = op(unsafe { &mut *self.state.get() });
        self.taken.store(false, Ordering::Release);
        Some(result)
    }
}

/// Turns the timer may end before a task got through its checks: a slow host
/// can spend the first of them on getting to ring 3. Each is twice as long.
const TASK_TURNS: u32 = 12;

/// Run `task` here until its time is up, and return what it had lost. Its
/// registers all come from `state` and go back there, for the processor that
/// has it next.
fn run_task(
    cpu: &'static UserCpu,
    turn: TaskTurn,
    task: usize,
    state: &mut TaskState,
) -> Option<TaskLoss> {
    let at = |label: *const u8| label as u64 - &raw const fos_x86_tasks as u64;
    if at(&raw const fos_x86_task_words) != TaskState::WORDS {
        return Some(TaskLoss::Trap);
    }
    let failed = TaskState::PAGE + at(&raw const fos_x86_task_failed);
    if turn.first() {
        state.reset(task);
    }
    if let Some(loss) = turn.damage() {
        state.damage(task, loss);
    }
    let start = state.count();
    let calibrated = CALIBRATED_TICK.load(Ordering::Acquire);
    let mut ticks = match calibrated {
        0 => user::tick_count(0, 0),
        ticks => ticks,
    } / 8;
    for _ in 0..TASK_TURNS {
        let Some(plan) = state.plan() else {
            return Some(TaskLoss::Trap);
        };
        let trap = enter_until_tick(cpu, ticks.max(1), plan, &state.regs, &mut state.thread);
        if let Some(loss) = state.after(task, &trap, failed) {
            return Some(loss);
        }
        // The second round began here, so it checked every register as this
        // processor has it.
        if state.count().wrapping_sub(start) >= 2 {
            return watch_is_lost(cpu, task, state).then_some(TaskLoss::Watchpoint);
        }
        ticks = ticks.saturating_mul(2);
    }
    Some(TaskLoss::Stalled)
}

/// Whether `task` can read its watched word here without being stopped.
fn watch_is_lost(cpu: &'static UserCpu, task: usize, state: &mut TaskState) -> bool {
    let Some(plan) = state.watch_plan() else {
        return true;
    };
    take_debug_status();
    let trap = enter_ring3(cpu, plan, &state.regs, &mut state.thread);
    let slots = take_debug_status() & 0b1111;
    trap.syndrome != user::fault_syndrome(1, 0) || slots != 1 << task
}

/// Enter ring 3 for `ticks` of this processor's timer (`fos-3k4gv`). The timer
/// is off and back on the boot's own vector afterwards.
fn enter_until_tick(
    cpu: &'static UserCpu,
    ticks: u32,
    plan: user::EntryPlan,
    regs: &[u64; 16],
    thread: &mut user::ThreadState,
) -> UserTrap {
    cpu.ticking.store(true, Ordering::Release);
    wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_TICK as u64);
    wrmsr(MSR_X2APIC_INIT_CNT, u64::from(ticks));
    let trap = enter_ring3(cpu, plan, regs, thread);
    wrmsr(MSR_X2APIC_INIT_CNT, 0);
    wrmsr(MSR_X2APIC_LVT_TIMER, VECTOR_TIMER as u64);
    cpu.ticking.store(false, Ordering::Release);
    trap
}

/// Install a program's watchpoints, all at once, or with none in use turn them
/// off and forget their addresses.
#[allow(unsafe_code)]
fn set_watches(watch: &DebugRegs) {
    let [a, b, c, d] = watch.watch_addrs;
    // SAFETY: At CPL 0, and DR7 never has its GD bit, which would trap this.
    // `ThreadState::set_watch` takes only addresses the kernel does not use
    // while a program runs. In between, DR7 turns every watchpoint off.
    unsafe {
        asm!(
            "mov dr7, {off}",
            "mov dr0, {a}",
            "mov dr1, {b}",
            "mov dr2, {c}",
            "mov dr3, {d}",
            "mov dr7, {on}",
            off = in(reg) user::DR7_OFF,
            on = in(reg) user::dr7(watch),
            a = in(reg) a,
            b = in(reg) b,
            c = in(reg) c,
            d = in(reg) d,
            options(nostack),
        );
    }
}

/// Take DR6, which says what the last debug exceptions were, and clear it.
#[allow(unsafe_code)]
fn take_debug_status() -> u64 {
    let status: u64;
    // SAFETY: At CPL 0, with DR7's GD bit clear. DR6 only reports.
    unsafe {
        asm!("mov {status}, dr6", "mov dr6, {clear}", status = out(reg) status,
            clear = in(reg) 0xFFFF_0FF0_u64, options(nomem, nostack));
    }
    status
}

/// Where the secondaries' stacks begin, once they are about to start.
static AP_STACKS: AtomicU64 = AtomicU64::new(0);

/// Give a secondary what the boot processor has before it runs anything else
/// (`fos-zpsb`): its own GDT, TSS, fault stacks and SYSCALL registers, the
/// common IDT, and a local APIC that delivers its timer, at the same rate.
fn prepare_secondary(slot: usize) {
    let stacks = AP_STACKS.load(Ordering::Acquire);
    let (Some(cpu), Some(nmi)) = (USER_CPUS.get(slot + 1), NMI_AREAS.get(slot + 1)) else {
        return;
    };
    if stacks == 0 {
        return;
    }
    install_user_cpu(cpu, smp::ApPlan::fault_stacks(stacks, slot), nmi);
    load_idt();
    wrmsr(MSR_X2APIC_TPR, 0);
    wrmsr(MSR_X2APIC_SVR, 0x100 | VECTOR_SPURIOUS as u64);
    wrmsr(MSR_X2APIC_DIV_CFG, 0x3);
}

/// Use the IDT that `install_idt` filled in.
#[allow(unsafe_code)]
fn load_idt() {
    // SAFETY: The boot processor filled the static IDT in before any other
    // started, and nobody changes it. Its gates name the kernel code selector,
    // which every processor's own GDT has.
    unsafe {
        let ptr = (*EARLY_IDT.get()).pointer();
        asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
    }
}

/// This processor's own block, or none before `install_user_cpu`. The register
/// counts only if it names one of the blocks: firmware may leave any value.
fn user_cpu() -> Option<&'static UserCpu> {
    let at = rdmsr(MSR_IA32_KERNEL_GS_BASE).checked_sub(USER_CPUS.as_ptr() as u64)? as usize;
    let size = core::mem::size_of::<UserCpu>();
    USER_CPUS.get(at / size).filter(|_| at.is_multiple_of(size))
}

use crate::nmi::{self, NmiFault, NmiFrame, NmiPlace, NmiReport, NmiWindows, Pauses, WATCHDOGS};
use core::sync::atomic::AtomicU32;
use fos_frame_api::trap::CodeRange;

/// The interrupt stack of NMIs, after those of `#DB` and `#DF`.
const NMI_IST: usize = 3;
/// An NMI to one processor: asserted, physical.
const ICR_NMI: u64 = 0x4400;
const NMI_STACK_BYTES: usize = 4096 - 4 * 8;

/// Where one processor takes its NMIs (`fos-n1sn`). The CPU pushes every frame
/// to the end of `stack`, the landing. The stub moves it to the place below
/// and runs the handler on the rest, so an NMI that comes while another is
/// handled has the landing to itself. The words behind the landing are the
/// stub's, which finds them from RSP alone.
#[repr(C, align(4096))]
struct NmiArea {
    stack: UnsafeCell<[u8; NMI_STACK_BYTES]>,
    /// Set while the moved frame is in use.
    latch: AtomicU64,
    /// Set by an NMI that found it so. The handler then runs once more.
    pending: AtomicU64,
    /// How many NMIs came between the stub's last look at `pending` and its
    /// end, where they go on with the frame of the one they interrupted.
    last: AtomicU64,
}

// SAFETY: Only the processor that the area belongs to uses its stack, through
// the CPU's pushes and the stub. No Rust reference ever covers the stack.
#[allow(unsafe_code)]
unsafe impl Sync for NmiArea {}

/// One for each of [`USER_CPUS`], in the same order.
static NMI_AREAS: [NmiArea; 1 + smp::MAX_APS] = [const {
    NmiArea {
        stack: UnsafeCell::new([0; NMI_STACK_BYTES]),
        latch: AtomicU64::new(0),
        pending: AtomicU64::new(0),
        last: AtomicU64::new(0),
    }
}; 1 + smp::MAX_APS];

impl NmiArea {
    /// The end of the landing, for the TSS.
    fn landing(&self) -> u64 {
        core::ptr::from_ref(&self.latch) as u64
    }
}

// SAFETY: Entered only by the CPU, through the interrupt gate of vector 2, at
// the end of this processor's `NmiArea::stack`, which is 16-byte aligned. It
// uses no GS base and no other stack. NMIs stay blocked until an IRETQ, and
// before the first one the frame and the three scratch registers have moved
// off the landing. One that comes later finds the latch set and only notes
// itself. After the last look at `pending` nobody would see the note, and once
// the latch is clear a new NMI would write over the frame that is still needed:
// so one that interrupts that part, known by its RIP and a kernel CS, goes on
// with the frame there. All other registers are the interrupted code's again
// by then. The handler gets the moved frame, 16-byte aligned. The probe's
// copy sets AC only while it reads the page of the tasks, which is mapped, and
// swaps GS twice. The component runs on a stack of its own, and its caller's
// callee-saved registers wait on the caller's, which the handler makes the
// abandoned component return to.
#[allow(unsafe_code)]
mod nmi_stubs {
    use super::{NMI_STACK_BYTES, NmiArea, fos_x86_nmi_handler};
    use core::arch::global_asm;
    use core::mem::offset_of;

    const FRAME: usize = core::mem::size_of::<crate::nmi::NmiFrame>();

    global_asm!(
        ".text",
        ".global fos_x86_nmi_stub",
        "fos_x86_nmi_stub:",
        "cld",
        ".if {keep_ac} == 0",
        "clac",
        ".endif",
        "push rax",
        "push rcx",
        "push rdx",
        "test byte ptr [rsp + {cs}], 3",
        "jnz 2f",
        "mov rax, [rsp + {rip}]",
        "lea rcx, [rip + fos_x86_nmi_last]",
        "cmp rax, rcx",
        "jb 2f",
        "lea rcx, [rip + fos_x86_nmi_gone]",
        "cmp rax, rcx",
        "jae 2f",
        "inc qword ptr [rsp + {frame} + {last}]",
        ".if {forget_last} == 0",
        "mov qword ptr [rsp + {frame} + {latch}], 1",
        "sub rsp, {frame}",
        "jmp 3f",
        ".endif",
        "2:",
        "cmp qword ptr [rsp + {frame} + {latch}], 0",
        "jne 4f",
        "mov qword ptr [rsp + {frame} + {latch}], 1",
        ".irp at,0,8,16,24,32,40,48,56",
        "mov rax, [rsp + \\at]",
        "mov [rsp + \\at - {frame}], rax",
        ".endr",
        "sub rsp, {frame}",
        "3:",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "lea rdi, [rsp + 48]",
        "call {handler}",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        ".global fos_x86_nmi_last",
        "fos_x86_nmi_last:",
        "cmp qword ptr [rsp + 2 * {frame} - {rip} + {pending}], 0",
        "jne 5f",
        "mov qword ptr [rsp + 2 * {frame} - {rip} + {latch}], 0",
        "iretq",
        ".global fos_x86_nmi_gone",
        "fos_x86_nmi_gone:",
        "5:",
        "sub rsp, {rip}",
        "jmp 3b",
        "4:",
        "mov qword ptr [rsp + {frame} + {pending}], 1",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "iretq",

        // Add up the RSI words at RDI twice, into RAX and RDX, with AC set.
        // The second time GS is swapped.
        ".global fos_x86_nmi_copies",
        "fos_x86_nmi_copies:",
        "xor eax, eax",
        "xor edx, edx",
        "xor ecx, ecx",
        "stac",
        ".global fos_x86_nmi_copy",
        "fos_x86_nmi_copy:",
        "2: add rax, [rdi + rcx * 8]",
        "rol rax, 7",
        "inc rcx",
        "cmp rcx, rsi",
        "jb 2b",
        "xor ecx, ecx",
        "swapgs",
        ".global fos_x86_nmi_copy_swapped",
        "fos_x86_nmi_copy_swapped:",
        "2: add rdx, [rdi + rcx * 8]",
        "rol rdx, 7",
        "inc rcx",
        "cmp rcx, rsi",
        "jb 2b",
        "swapgs",
        ".global fos_x86_nmi_copied",
        "fos_x86_nmi_copied:",
        "clac",
        "ret",

        // Leave the caller's stack at [RDI], move to the one that ends at RSI
        // and count at [RDX] for ever.
        ".global fos_x86_component_enter",
        "fos_x86_component_enter:",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rdi], rsp",
        "mov rsp, rsi",
        ".irp r,rbx,rbp,r12,r13,r14,r15",
        "mov \\r, rsi",
        ".endr",
        ".global fos_x86_component_hangs",
        "fos_x86_component_hangs:",
        "inc qword ptr [rdx]",
        "pause",
        "jmp fos_x86_component_hangs",
        ".global fos_x86_component_end",
        "fos_x86_component_end:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",

        keep_ac = const cfg!(feature = "lab-nmi-keep-ac") as u8,
        forget_last = const cfg!(feature = "lab-nmi-forget-last") as u8,
        frame = const FRAME,
        rip = const offset_of!(crate::nmi::NmiFrame, rip),
        cs = const offset_of!(crate::nmi::NmiFrame, cs),
        latch = const offset_of!(NmiArea, latch) - NMI_STACK_BYTES,
        pending = const offset_of!(NmiArea, pending) - NMI_STACK_BYTES,
        last = const offset_of!(NmiArea, last) - NMI_STACK_BYTES,
        handler = sym fos_x86_nmi_handler,
    );
}

#[allow(unsafe_code)]
unsafe extern "C" {
    fn fos_x86_nmi_stub();
    static fos_x86_user_leave: u8;
    static fos_x86_user_left: u8;
    static fos_x86_syscall_swapped: u8;
    static fos_x86_nmi_copy: u8;
    static fos_x86_nmi_copy_swapped: u8;
    static fos_x86_nmi_copied: u8;
    static fos_x86_component_hangs: u8;
    static fos_x86_component_end: u8;
    fn fos_x86_nmi_copies();
    fn fos_x86_component_enter();
}

/// The ranges of the linked image that [`NmiWindows`] is about.
fn nmi_windows() -> NmiWindows {
    let range = |start: *const u8, end: *const u8| CodeRange {
        start: start as u64,
        end: end as u64,
    };
    let swapped = &raw const fos_x86_syscall_swapped;
    NmiWindows {
        entry: range(fos_x86_syscall_entry as *const u8, swapped),
        swapped: range(swapped, fos_x86_user_resume as *const u8),
        leave: range(&raw const fos_x86_user_leave, &raw const fos_x86_user_left),
        copy: range(
            &raw const fos_x86_nmi_copy,
            &raw const fos_x86_nmi_copy_swapped,
        ),
        copy_swapped: range(
            &raw const fos_x86_nmi_copy_swapped,
            &raw const fos_x86_nmi_copied,
        ),
    }
}

/// How many NMIs the probe sends each of its processors.
static NMI_COUNT: AtomicU32 = AtomicU32::new(0);
/// A program can leave any address in its GS base, also that of another
/// processor's block. This one's processor does not run the probe.
static NMI_DECOY: &UserCpu = &USER_CPUS[smp::MAX_APS];
/// How long a component may run before the probe's watchdog ends it.
const WATCHDOG_TURNS: u32 = 10_000;

/// One of the first two processors while the other sends it NMIs.
struct NmiProbe {
    /// The place of its block in [`USER_CPUS`], plus one, while it is ready
    /// for them, and its APIC ID.
    block: AtomicU32,
    apic: AtomicU32,
    sent: AtomicU32,
    taken: AtomicU32,
    places: [AtomicU32; NmiPlace::ALL.len()],
    nested: AtomicU32,
    last: AtomicU32,
    /// The first [`NmiFault`], or zero.
    fault: AtomicU32,
    /// Set when no more come but the watchdog's.
    finished: AtomicBool,
    /// What each hung component counts, and where its caller waits.
    beats: [AtomicU64; WATCHDOGS as usize],
    caller: AtomicU64,
    /// Set for the NMI that is to end the component, and how many have.
    abandon: AtomicBool,
    abandoned: AtomicU32,
}

static NMI_PROBES: [NmiProbe; 2] = [const {
    NmiProbe {
        block: AtomicU32::new(0),
        apic: AtomicU32::new(0),
        sent: AtomicU32::new(0),
        taken: AtomicU32::new(0),
        places: [const { AtomicU32::new(0) }; NmiPlace::ALL.len()],
        nested: AtomicU32::new(0),
        last: AtomicU32::new(0),
        fault: AtomicU32::new(0),
        finished: AtomicBool::new(false),
        beats: [const { AtomicU64::new(0) }; WATCHDOGS as usize],
        caller: AtomicU64::new(0),
        abandon: AtomicBool::new(false),
        abandoned: AtomicU32::new(0),
    }
}; 2];

static COMPONENT_STACK: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));

/// What every NMI runs, on this processor's [`NmiArea`]. Nobody but the probe
/// sends any, so another one ends the boot. The screen may be what it
/// interrupted, so that goes to the serial port alone.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "sysv64" fn fos_x86_nmi_handler(frame: *mut NmiFrame) {
    let flags: u64;
    // SAFETY: Reads the flags over one word of this stack.
    unsafe { asm!("pushfq", "pop {}", out(reg) flags) };
    let size = core::mem::size_of::<NmiArea>();
    let at = (frame as usize).wrapping_sub(NMI_AREAS.as_ptr() as usize) / size;
    let probe =
        (NMI_PROBES.iter()).find(|probe| probe.block.load(Ordering::Acquire) == at as u32 + 1);
    if let (Some(probe), Some(area), Some(cpu)) = (probe, NMI_AREAS.get(at), USER_CPUS.get(at)) {
        // SAFETY: The stub passes the moved frame, which it reads again only
        // after this returns. An NMI that comes meanwhile leaves it alone.
        probe.interrupted(area, cpu, unsafe { &mut *frame }, flags);
        return;
    }
    for byte in "FOS_BOOT:trap arch=x86_64 attempt=unhandled reason=unexpected_nmi fail\n".bytes() {
        com1_write_byte(byte);
    }
    poweroff_qemu();
}

impl NmiProbe {
    fn fail(&self, fault: NmiFault) {
        #[expect(clippy::let_underscore_must_use, reason = "only the first is kept")]
        let _ = (self.fault).compare_exchange(0, fault as u32, Ordering::AcqRel, Ordering::Relaxed);
    }

    fn sound(&self) -> bool {
        self.fault.load(Ordering::Acquire) == 0
    }

    /// The handler's part.
    fn interrupted(&self, area: &NmiArea, cpu: &UserCpu, frame: &mut NmiFrame, flags: u64) {
        let windows = nmi_windows();
        let place = windows.place(frame);
        if flags & nmi::CLEARED != 0 {
            self.fail(NmiFault::Flags);
        }
        let (live, saved) = (rdmsr(MSR_IA32_GS_BASE), rdmsr(MSR_IA32_KERNEL_GS_BASE));
        let [block, decoy] = [cpu, NMI_DECOY].map(|cpu| core::ptr::from_ref(cpu) as u64);
        if !place.has_bases(live, saved, block, decoy) {
            self.fail(NmiFault::GsBase);
        }
        self.places[place as usize].fetch_add(1, Ordering::Relaxed);
        if area.pending.swap(0, Ordering::AcqRel) != 0 {
            self.nested.fetch_add(1, Ordering::Relaxed);
        }
        self.last
            .store(area.last.load(Ordering::Relaxed) as u32, Ordering::Relaxed);
        frame.rflags = windows.flags(frame);
        self.end_component(frame);
        let taken = self.taken.load(Ordering::Relaxed) + 1;
        // Every second one takes a breakpoint, whose IRETQ lets NMIs in again,
        // and then stays for a while.
        let open = taken.is_multiple_of(2);
        if open {
            trigger_breakpoint();
        }
        self.taken.store(taken, Ordering::Release);
        if open {
            pause_for(Pauses::new(taken.wrapping_mul(0x9E37_79B9)).turns());
        }
    }

    /// Have a hung component go back to its caller instead of where it was, if
    /// the watchdog says so (`fos-yr6x`): the frame is the only thing that
    /// changes, and the stub leaves by the same IRETQ as ever.
    fn end_component(&self, frame: &mut NmiFrame) {
        let end = &raw const fos_x86_component_end as u64;
        let hangs = CodeRange {
            start: &raw const fos_x86_component_hangs as u64,
            end,
        };
        if frame.cs & 3 != 0
            || !hangs.contains(frame.rip)
            || !self.abandon.swap(false, Ordering::AcqRel)
        {
            return;
        }
        frame.rip = end;
        frame.rsp = self.caller.load(Ordering::Acquire);
        frame.rflags = 0x2;
        self.abandoned.fetch_add(1, Ordering::AcqRel);
    }

    /// The interrupted processor's part: enter ring 3 and copy from a
    /// program's page, over and over, until no more NMIs come, then run
    /// components that hang.
    fn suffer(&self) -> bool {
        let block = user_cpu().and_then(|cpu| {
            let at = USER_CPUS
                .iter()
                .position(|other| core::ptr::eq(other, cpu))?;
            Some((cpu, at as u32 + 1))
        });
        let task =
            |label: *const u8| TaskState::PAGE + (label as u64 - &raw const fos_x86_tasks as u64);
        let (pc, after) = (
            task(&raw const fos_x86_task_calls),
            task(&raw const fos_x86_task_called),
        );
        let words = TaskState::PAGE + TaskState::WORDS;
        // Nothing is mapped there.
        let sp = TaskState::PAGE + 0x2000;
        let plans = [false, true].map(|sysret| nmi::call_plan(pc, sp, sysret));
        let (Some((cpu, block)), [Some(by_iretq), Some(by_sysret)]) = (block, plans) else {
            self.fail(NmiFault::Trap);
            return false;
        };
        let undisturbed = sum_twice(words);
        if undisturbed.0 != undisturbed.1 || undisturbed.0 == 0 {
            self.fail(NmiFault::Copy);
        }
        self.apic
            .store(rdmsr(MSR_X2APIC_ID) as u32, Ordering::Relaxed);
        self.block.store(block, Ordering::Release);
        let mut thread = user::ThreadState::FRESH;
        let mut round = 0;
        while !self.finished.load(Ordering::Acquire) {
            for plan in [by_iretq, by_sysret] {
                let regs = nmi::call_regs(round);
                let base = core::ptr::from_ref(NMI_DECOY) as u64;
                let trap = enter_ring3_with_gs(cpu, plan, &regs, &mut thread, base);
                if let Some(fault) = nmi::call_lost(&trap, &regs, sp, after) {
                    self.fail(fault);
                }
                wrmsr(MSR_IA32_GS_BASE, base);
                if sum_twice(words) != undisturbed {
                    self.fail(NmiFault::Copy);
                }
                round += 1;
            }
        }
        for beats in &self.beats {
            if self.sound() && !run_component(&self.caller, beats) {
                self.fail(NmiFault::Abandoned);
            }
        }
        wrmsr(MSR_IA32_GS_BASE, 0);
        // After a fault one may still be on its way.
        if self.sound() {
            self.block.store(0, Ordering::Release);
        }
        self.sound()
    }

    /// The other processor's part: `count` NMIs, each once the one before was
    /// taken, then one for each component that does not come back.
    fn send(&self, count: u32) -> bool {
        if !wait_until(|| self.block.load(Ordering::Acquire) != 0) {
            self.fail(NmiFault::Lost);
        }
        let mut pauses = Pauses::new(self.apic.load(Ordering::Relaxed));
        for _ in 0..count {
            if !self.sound() {
                break;
            }
            pause_for(pauses.turns());
            self.send_one();
        }
        self.finished.store(true, Ordering::Release);
        for beats in &self.beats {
            if !wait_until(|| beats.load(Ordering::Relaxed) != 0 || !self.sound()) {
                self.fail(NmiFault::Lost);
            }
            if !self.sound() {
                break;
            }
            pause_for(WATCHDOG_TURNS);
            self.abandon.store(true, Ordering::Release);
            self.send_one();
        }
        self.sound()
    }

    fn send_one(&self) {
        let sent = self.sent.load(Ordering::Relaxed) + 1;
        self.sent.store(sent, Ordering::Relaxed);
        // x2APIC register writes do not order stores.
        let apic = u64::from(self.apic.load(Ordering::Relaxed));
        threads::settle_stores();
        wrmsr(MSR_X2APIC_ICR, apic << 32 | ICR_NMI);
        if !wait_until(|| self.taken.load(Ordering::Acquire) == sent) {
            self.fail(NmiFault::Lost);
        }
    }

    fn report(&self, cpu: u32) -> NmiReport {
        let load = |word: &AtomicU32| word.load(Ordering::Acquire);
        NmiReport {
            cpu,
            sent: load(&self.sent),
            taken: load(&self.taken),
            places: core::array::from_fn(|at| load(&self.places[at])),
            nested: load(&self.nested),
            last: load(&self.last),
            fault: NmiFault::from_code(load(&self.fault)),
            abandoned: load(&self.abandoned),
        }
    }
}

fn pause_for(turns: u32) {
    for _ in 0..turns {
        core::hint::spin_loop();
    }
}

/// Whether `done` holds before the other processor counts as stuck.
fn wait_until(done: impl Fn() -> bool) -> bool {
    let from = read_x86_clock_serialized();
    while !done() {
        if read_x86_clock_serialized().wrapping_sub(from) >= STUCK_COUNTS {
            return false;
        }
        core::hint::spin_loop();
    }
    true
}

/// What the words of the tasks' page add up to, before and after SWAPGS.
#[allow(unsafe_code)]
fn sum_twice(words: u64) -> (u64, u64) {
    let (first, second): (u64, u64);
    // SAFETY: The page of the tasks is mapped for ring 3 for the whole probe
    // step, and AC is set only for these reads. GS is swapped twice, so both
    // bases are back, and no Rust code runs in between.
    unsafe {
        asm!("call {copies}", copies = sym fos_x86_nmi_copies, in("rdi") words, in("rsi") 32_u64,
            lateout("rax") first, lateout("rdx") second, out("rcx") _);
    }
    (first, second)
}

/// Run a component that hangs, until a watchdog's NMI brings this back. False
/// if anything used the component's stack or the component goes on.
#[allow(unsafe_code)]
fn run_component(caller: &AtomicU64, beats: &AtomicU64) -> bool {
    let stack = COMPONENT_STACK.get();
    // SAFETY: The component gets this static stack, which nobody else has: the
    // probe runs one at a time. It writes only its count and `caller`. The
    // abandoned entry comes back through `fos_x86_component_end` on this
    // stack, with the callee-saved registers as they were.
    let untouched = unsafe {
        asm!("call {enter}", enter = sym fos_x86_component_enter, in("rdi") caller.as_ptr(),
            in("rsi") stack as u64 + 4096, in("rdx") beats.as_ptr(), clobber_abi("sysv64"));
        (*stack).0.iter().all(|&byte| byte == 0)
    };
    let then = beats.load(Ordering::Relaxed);
    pause_for(64);
    untouched && beats.load(Ordering::Relaxed) == then
}

/// This processor's part in the NMI probe, by its number in the gate.
fn interrupt_probe(id: u32, victim: u32) -> bool {
    match NMI_PROBES.get(victim as usize) {
        Some(probe) if id == victim => probe.suffer(),
        Some(probe) if id == 1 - victim => probe.send(NMI_COUNT.load(Ordering::Relaxed)),
        _ => true,
    }
}

/// `FRM.08` (`fos-n1sn`, `fos-yr6x`): whether the first two processors took
/// every NMI wherever it came, one `FOS_TRAP:nmi` line for each.
#[inline(never)]
fn emit_nmi_probe(cfg: &HandoffConfig<'_>) {
    if cfg.probe_nmi == 0 || !crate::markers::is_valid_attempt(cfg.attempt) {
        return;
    }
    let ranges = if nmi_windows().valid() { "ok" } else { "fail" };
    for cpu in [1, 0] {
        let mut line = MarkerBuf::new();
        if writeln!(
            line,
            "FOS_TRAP:nmi arch=x86_64 attempt={} ranges={ranges} {}",
            cfg.attempt,
            NMI_PROBES[cpu].report(cpu as u32)
        )
        .is_ok()
        {
            com1_write_str(line.as_str());
        }
    }
}

use crate::idt::{FaultFixup, lookup_fixup};
use fos_frame_api::trap::{AddrWidth, CallReport, ReturnReport, X86UserContext};

/// The processor refused the IRETQ of `fos_x86_user_enter` (`fos-10ij`).
/// `X86UserContext::validate` is there so that this never happens. If it
/// does, the entry ends with a typed trap and the machine goes on. False,
/// changing nothing, for any other fault.
#[allow(unsafe_code)]
fn refuse_return(f: &mut PfFrame, vector: u8) -> bool {
    let entry = FaultFixup {
        fault_ip: fos_x86_user_iretq as *const () as u64,
        recover_ip: fos_x86_user_resume as *const () as u64,
    };
    let (Some(resume), Some(cpu)) = (lookup_fixup(&[entry], f.rip), user_cpu()) else {
        return false;
    };
    let kernel = cpu.kernel_rsp.load(Ordering::Acquire);
    // IRETQ left RSP at its five words, the last that the entry pushed.
    if f.cs & 3 != 0 || kernel == 0 || f.rsp.wrapping_add(40) != kernel {
        return false;
    }
    // SAFETY: The five words are on this processor's kernel stack, just below
    // `kernel`, and the CPU pushed this exception's frame below them. Only this
    // processor touches its block's trap, and no reference to it is live.
    unsafe {
        let [pc, _, status, sp, _] = *(f.rsp as *const [u64; 5]);
        *cpu.trap.get() = UserTrap {
            pc,
            sp,
            status,
            syndrome: user::refused_return(vector, f.err_code as u32),
            ..UserTrap::default()
        };
    }
    end_entry(f, resume, kernel);
    true
}

// SAFETY: Called only by `refuses`, with RDI naming five words and RSI this
// processor's block. It saves the callee-saved registers and notes the stack
// as `fos_x86_user_enter` does, and pushes the words where that entry pushes
// its frame. The IRETQ it ends with is the entry's own. The processor refuses
// it, and the fault handler goes on at `fos_x86_user_resume`, which takes the
// registers off the stack and returns.
#[allow(unsafe_code)]
mod return_stub {
    use super::UserCpu;
    use crate::user;
    use core::arch::global_asm;
    use core::mem::offset_of;

    global_asm!(
        ".text",
        ".global fos_x86_return_broken",
        "fos_x86_return_broken:",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov [rsi + {kernel_rsp}], rsp",
        "mov [rsi + {tss} + {rsp0}], rsp",
        "push qword ptr [rdi + 32]",
        "push qword ptr [rdi + 24]",
        "push qword ptr [rdi + 16]",
        "push qword ptr [rdi + 8]",
        "push qword ptr [rdi]",
        "jmp fos_x86_user_iretq",
        kernel_rsp = const offset_of!(UserCpu, kernel_rsp),
        tss = const offset_of!(UserCpu, tss),
        rsp0 = const user::TSS_RSP0,
    );
}

#[allow(unsafe_code)]
unsafe extern "C" {
    fn fos_x86_return_broken();
}

/// Whether the processor refuses to return through this frame, one of
/// [`user::BROKEN_RETURNS`], and the entry ends with a trap that says so.
#[allow(unsafe_code)]
fn refuses(cpu: &'static UserCpu, (pc, cs, ss, error): (u64, u16, u16, u32)) -> bool {
    const SP: u64 = 0x40_0000;
    let frame = [pc, u64::from(cs), 0x2, SP, u64::from(ss)];
    // SAFETY: `cpu` is this processor's block, and no reference into it
    // survives the call. The stub comes back with the callee-saved registers
    // and the stack as they were. No frame of the table gives an instruction
    // to run: the page at 0x400000 is not ring 3's, and the last RIP is no
    // address at all.
    let trap = unsafe {
        *cpu.trap.get() = UserTrap::default();
        asm!(
            "call {stub}",
            stub = sym fos_x86_return_broken,
            in("rdi") frame.as_ptr(),
            in("rsi") core::ptr::from_ref(cpu),
            clobber_abi("sysv64"),
        );
        *cpu.trap.get()
    };
    cpu.kernel_rsp.store(0, Ordering::Release);
    let refused = trap.syndrome == user::refused_return(VECTOR_GP as u8, error);
    // A processor may also take that last RIP and fault in ring 3.
    let faulted = pc != SP && trap.syndrome == user::fault_syndrome(VECTOR_GP as u8, error);
    (trap.pc, trap.sp) == (pc, SP) && (refused || faulted)
}

/// `FRM.08` (`fos-10ij`): whether the check refuses every spoiled context, and
/// whether a return that the processor refuses ends as a typed trap, on one
/// `FOS_TRAP:return` line. The tasks that run next show that the way to ring 3
/// still works.
#[inline(never)]
fn emit_return_probe(cfg: &HandoffConfig<'_>) {
    let contexts = (0..)
        .map_while(X86UserContext::spoiled)
        .map(|context| context.validate(AddrWidth::Bits48).is_err());
    let returns = user_cpu()
        .into_iter()
        .flat_map(|cpu| user::BROKEN_RETURNS.map(|frame| refuses(cpu, frame)));
    let report = ReturnReport::new(contexts, returns);
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:return arch=x86_64 attempt={} {report}",
            cfg.attempt
        )
        .is_ok()
    {
        com1_write_str(line.as_str());
    }
}

use fos_frame_api::mmu::{KERNEL_ONLY_ROOT, RootId};
use fos_frame_api::power::{self, EndMethod, IdleDefect, LastCpu, PowerCaps};

/// The boot processor once the guest is ready (`fos-uf3v8`).
struct BootCpu<'a> {
    cfg: &'a HandoffConfig<'a>,
    timer: Option<BootOneShot>,
}

impl BootCpu<'_> {
    /// Timed at its first use: a guest that only ends needs no clock.
    fn timer(&mut self) -> Result<&mut BootOneShot, TimeError> {
        match &mut self.timer {
            Some(timer) => Ok(timer),
            none => Ok(none.insert(BootOneShot::start(self.cfg)?)),
        }
    }
}

impl LastCpu for BootCpu<'_> {
    fn now(&mut self) -> Result<u64, TimeError> {
        self.timer()?.now()
    }

    fn root(&mut self) -> RootId {
        let kernel =
            EARLY_TABLES.get() as u64 + core::mem::offset_of!(EarlyPageTables, pml4) as u64;
        if active_root() == kernel {
            KERNEL_ONLY_ROOT
        } else {
            RootId(1)
        }
    }

    fn halt_for(&mut self, delay_ns: u64) -> Result<(), TimeError> {
        let timer = &self.timer()?.timer;
        let count = timer.ns_to_timer_ticks_ceil(delay_ns)?;
        // A wake that comes too early is ignored, and the rest goes on.
        arm_one_shot(timer.source(), count.min(u32::MAX.into()))?;
        if self.cfg.after.idle_defect == Some(IdleDefect::Spin) {
            while !wait_x2apic_timer_pending() {}
            take_pending_irq();
        } else {
            halt_once();
        }
        Ok(())
    }

    fn print(&mut self, line: core::fmt::Arguments<'_>) {
        let mut buffer = MarkerBuf::new();
        if buffer.write_fmt(line).is_ok() {
            com1_write_str(buffer.as_str());
        }
    }

    fn end(&mut self, method: EndMethod) {
        // The last line leaves the transmitter before the machine stops.
        for _ in 0..200_000 {
            if inb(COM1_LSR) & 0x40 != 0 {
                break;
            }
        }
        match method {
            EndMethod::AcpiPm1a => poweroff_qemu(),
            EndMethod::FadtReset { port, value } => outb(port, value),
            EndMethod::ChipsetReset => {
                outb(CHIPSET_RESET_PORT, 0x02);
                outb(CHIPSET_RESET_PORT, 0x06);
            }
            EndMethod::PsciSystemOff | EndMethod::PsciSystemReset => {}
        }
        // A machine that obeys is gone long before the end of this loop.
        for _ in 0..100_000_000 {
            core::hint::spin_loop();
        }
    }
}

/// RST_CNT, the reset control register of Intel's chipsets (ICH9 datasheet):
/// bit 1 asks for a hard reset, and the change of bit 2 from 0 to 1 starts it.
const CHIPSET_RESET_PORT: u16 = 0xCF9;

/// The physical address of the page-table root in use.
#[allow(unsafe_code)]
fn active_root() -> u64 {
    let root: u64;
    // SAFETY: Reading CR3 at ring 0 changes nothing.
    unsafe {
        asm!("mov {}, cr3", out(reg) root, options(nomem, nostack, preserves_flags));
    }
    root & ADDR_MASK_4K
}

/// Halt until one interrupt came, with IF clear before and after.
#[allow(unsafe_code)]
fn halt_once() {
    // SAFETY: The gates of the timer, the look and the spurious vector are live in
    // our IDT and every device was given back. The timer is armed, or it is another
    // processor that ends the halt with a call. STI holds interrupts back for one
    // more instruction, so none comes before HLT and leaves this halted without a
    // wake.
    unsafe {
        asm!("sti", "hlt", "cli", options(nostack));
    }
}

/// Do what BOOT.CFG asks of a guest that is ready, and power off.
#[inline(never)]
fn finish(cfg: &HandoffConfig<'_>, ready: bool) -> ! {
    let caps = PowerCaps {
        isa: fos_frame_api::trap::Isa::X86_64,
        fadt_reset: cfg.reset,
        psci_hvc: false,
    };
    let mut cpu = BootCpu { cfg, timer: None };
    if crate::markers::is_valid_attempt(cfg.attempt) {
        power::after_ready(&mut cpu, cfg.after, &caps, "x86_64", cfg.attempt, ready);
    }
    poweroff_qemu();
}

mod component;
/// Kernel threads. They are here because they use this module's registers.
pub mod threads;
