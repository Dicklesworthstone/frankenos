//! The way into a program and out of it (`fos-gmu0o.3.3`; `docs/spec/trap-and-user.md`,
//! "The kernel's root and the program's root"). The first block is the entry part's
//! code. It is one page, and it runs at its addresses in [`entry::BASE`]. The second
//! block runs where it is linked, on the kernel's root. `tests/two_roots.rs` reads both
//! from this file and runs them with an NMI before every instruction, so each
//! instruction has a line of its own here.

use super::{
    AlignedPage, BootCell, GdtPointer, MSR_IA32_KERNEL_GS_BASE, MSR_X2APIC_EOI, NMI_AREAS, NMI_IST,
    NMI_STACK_BYTES, NmiArea, UserCpu,
};
use crate::HandoffConfig;
use crate::entry::{self, EntryFrames, EntryShared, EntryTables, PartPage, SegmentPage, Segments};
use crate::idt::{
    Idt, IdtPointer, VECTOR_BP, VECTOR_CALL, VECTOR_LOOK, VECTOR_MSIX, VECTOR_NMI, VECTOR_PF,
    VECTOR_SPURIOUS, VECTOR_TICK, VECTOR_TIMER,
};
use crate::nmi::{EntryLabels, NmiFrame, NmiWindows};
use crate::paging::EarlyPageTables;
use crate::smp::ApPlan;
use crate::user::{self, Tss, UserTrap};
use core::arch::{asm, global_asm};
use core::mem::offset_of;
use core::sync::atomic::{AtomicU64, Ordering};
use fos_frame_api::trap::CodeRange;

const FRAME: usize = size_of::<NmiFrame>();
/// Page offsets, from the start of a part.
const FRAMES: usize = PartPage::Frames as usize * 4096;
const SHARED: usize = PartPage::Shared as usize * 4096;

// The names below carry the numbers.
const _: () = assert!(
    VECTOR_BP == 3
        && VECTOR_PF == 14
        && VECTOR_TIMER == 32
        && VECTOR_TICK == 33
        && VECTOR_LOOK == 34
        && VECTOR_CALL == 35
        && VECTOR_MSIX == 64
        && VECTOR_SPURIOUS == 255
);

// SAFETY: Only the CPU enters this page, through a gate or by SYSCALL, and the three
// ways out below, which name `fos_x86_entry_leave` and `fos_x86_entry_sysret` by their
// addresses in the entry part. Interrupts are masked in all of it. Until it has the
// kernel's root it uses RIP-relative words of the entry part and the stack that the
// CPU's TSS gave it, both in the entry part, which each root maps. A frame that comes
// from a program or from this page (its RIP is negative) moves to the kernel's stack
// at `kernel_sp`, and the kernel's own stub finds there what the CPU pushed, with
// every register as it was. Any other frame stays where it is.
//
// #DB, #DF and NMI have stacks of their own and take the kernel's root always. The
// first two never come back to this page. An NMI does: it uses no GS base and gives
// back the root that it found. NMIs stay blocked until an IRETQ, and before the first
// one the frame and the three scratch registers have moved off the landing. One that
// comes later finds the latch set and only notes itself. After the last look at
// `pending` nobody would see the note, and once the latch is clear a new NMI would
// write over the frame that is still needed: so one that interrupts that part, known
// by its RIP and a kernel CS, goes on with the frame there. All other registers, and
// the root, are the interrupted code's again by then. The handler gets the moved
// frame, 16-byte aligned, and the root.
#[allow(unsafe_code)]
mod part {
    use super::*;

    // SAFETY: SITE-X86-099: See the comment on this module.
    global_asm!(
        ".text",
        ".balign 4096, 0xcc",
        ".global fos_x86_entry_text",
        "fos_x86_entry_text:",
        // To a program, by IRETQ. RAX has the program's root. RAX as the program is to
        // have it is on the stack, then the five words.
        ".global fos_x86_entry_leave",
        "fos_x86_entry_leave:",
        "mov cr3, rax",
        ".global fos_x86_entry_left",
        "fos_x86_entry_left:",
        "pop rax",
        ".global fos_x86_entry_iretq",
        "fos_x86_entry_iretq:", // a refusal here ends the entry (`refuse_return`)
        "iretq",
        // By SYSRETQ: RAX, then RSP. RCX and R11 have its operands.
        ".balign 16, 0xcc",
        ".global fos_x86_entry_sysret",
        "fos_x86_entry_sysret:",
        "mov cr3, rax",
        ".global fos_x86_entry_sysret_left",
        "fos_x86_entry_sysret_left:",
        "pop rax",
        "pop rsp",
        "sysretq",
        // SYSCALL comes in here, at the address in the processor's own part, and so
        // finds that part's words. Every register but RCX and R11 is the program's.
        ".balign 16, 0xcc",
        ".global fos_x86_entry_syscall",
        "fos_x86_entry_syscall:",
        "mov [rip + fos_x86_entry_text + {program_sp}], rsp",
        "mov rsp, [rip + fos_x86_entry_text + {kernel_root}]",
        "mov cr3, rsp",
        ".global fos_x86_entry_called",
        "fos_x86_entry_called:",
        "mov rsp, [rip + fos_x86_entry_text + {kernel_sp}]",
        "push qword ptr [rip + fos_x86_entry_text + {program_sp}]",
        "jmp qword ptr [rip + fos_x86_entry_text + {syscall}]",

        // One for each vector whose frame has no error code.
        ".global fos_x86_entry_gates",
        "fos_x86_entry_gates:",
        ".irp v,0,3,6,7,16,19,32,33,34,35,64,255",
        ".balign 16, 0xcc",
        ".global fos_x86_entry_\\v",
        "fos_x86_entry_\\v:",
        "test byte ptr [rsp + 8], 3",
        "jnz 2f",
        "cmp qword ptr [rsp], 0",
        "js 2f",
        "jmp qword ptr [rip + fos_x86_entry_text + {to} + 8 * \\v]",
        "2:",
        "push rax",
        "mov eax, \\v",
        "jmp fos_x86_entry_frame_0",
        ".endr",
        // And for each whose frame has one.
        ".irp v,11,12,13,14,17",
        ".balign 16, 0xcc",
        ".global fos_x86_entry_\\v",
        "fos_x86_entry_\\v:",
        "test byte ptr [rsp + 16], 3",
        "jnz 2f",
        "cmp qword ptr [rsp + 8], 0",
        "js 2f",
        "jmp qword ptr [rip + fos_x86_entry_text + {to} + 8 * \\v]",
        "2:",
        "push rax",
        "mov eax, \\v",
        "jmp fos_x86_entry_frame_8",
        ".endr",
        // Move the frame to the kernel's stack and go on at the stub for vector RAX.
        // There is a copy for each size of the error code.
        ".irp e,0,8",
        "fos_x86_entry_frame_\\e:",
        "push rcx",
        "push rdx",
        "mov rcx, [rip + fos_x86_entry_text + {kernel_root}]",
        "mov cr3, rcx",
        "lea rcx, [rip + fos_x86_entry_text + {to}]",
        "mov rax, [rcx + rax * 8]",
        "mov rcx, rsp", // the words are at the end of this page
        "or rcx, 4095",
        "mov rcx, [rcx + 1 - {frames_bytes} + {frames_sp}]",
        "and rcx, -16",
        "mov [rcx - 48 - \\e], rax",
        "mov rax, [rsp + 8]",
        "mov [rcx - 56 - \\e], rax",
        ".irp at,0,8,16,24,32",
        "mov rax, [rsp + 24 + \\at]",
        "mov [rcx - 40 - \\e + \\at], rax",
        ".endr",
        ".if \\e",
        "mov rax, [rsp + 64]",
        "mov [rcx - 8], rax",
        ".endif",
        "pop rdx",
        "mov rax, [rsp + 8]",
        "lea rsp, [rcx - 56 - \\e]",
        "pop rcx",
        "ret",
        ".endr",
        // #DB and #DF.
        ".irp v,1,8",
        ".balign 16, 0xcc",
        ".global fos_x86_entry_\\v",
        "fos_x86_entry_\\v:",
        "push rax",
        "mov rax, [rip + fos_x86_entry_text + {kernel_root}]",
        "mov cr3, rax",
        "pop rax",
        "jmp qword ptr [rip + fos_x86_entry_text + {to} + 8 * \\v]",
        ".endr",

        ".balign 16, 0xcc",
        ".global fos_x86_entry_2",
        "fos_x86_entry_2:",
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
        "mov rsi, cr3",
        "push rsi",
        "push rsi",
        "mov rax, [rip + fos_x86_entry_text + {kernel_root}]",
        "mov cr3, rax",
        "lea rdi, [rsp + 64]",
        "call qword ptr [rip + fos_x86_entry_text + {to} + 16]",
        "pop rax",
        "pop rax",
        "mov cr3, rax",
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
        ".global fos_x86_entry_text_end",
        "fos_x86_entry_text_end:",
        ".balign 4096, 0xcc",

        program_sp = const FRAMES + offset_of!(EntryFrames, program_sp),
        kernel_sp = const FRAMES + offset_of!(EntryFrames, kernel_sp),
        frames_sp = const offset_of!(EntryFrames, kernel_sp),
        frames_bytes = const size_of::<EntryFrames>(),
        kernel_root = const SHARED + offset_of!(EntryShared, kernel_root),
        syscall = const SHARED + offset_of!(EntryShared, syscall),
        to = const SHARED + offset_of!(EntryShared, to),
        keep_ac = const cfg!(feature = "lab-nmi-keep-ac") as u8,
        forget_last = const cfg!(feature = "lab-nmi-forget-last") as u8,
        frame = const FRAME,
        rip = const offset_of!(NmiFrame, rip),
        cs = const offset_of!(NmiFrame, cs),
        latch = const offset_of!(NmiArea, latch) - NMI_STACK_BYTES,
        pending = const offset_of!(NmiArea, pending) - NMI_STACK_BYTES,
        last = const offset_of!(NmiArea, last) - NMI_STACK_BYTES,
    );
}

// SAFETY: `fos_x86_user_enter` is called with interrupts masked and R9 naming this
// processor's block, whose `words` names the words of its entry part. The kernel
// continuation is six callee-saved registers and a return address on the caller's
// stack. Both `kernel_rsp` in the block and `kernel_sp` in the entry part name it
// while ring 3 runs, so SYSCALL, a fault and the end of a program's turn all resume
// exactly there. RDI names the 16 registers to install, in encoding order, RSI and RDX
// are the program's PC and SP, R8 its RFLAGS, and RCX is not zero for SYSRETQ, all
// from a checked `EntryPlan`. What the entry part needs to go on is on its own stack,
// and RET takes the address there.
//
// SYSCALL masks IF, TF, DF and AC via FMASK. The entry part has pushed the program's
// RSP. A tick, a look and a call of another processor share one stub, with the vector
// below the frame. It takes the frame for its own only if the CPU pushed it with a
// ring-3 CS while the block's ticking is set: then the program's turn is over, and all
// that it left is in the block. From anywhere else it calls the handler, as the other
// interrupts do: it saves what a call may change, keeps the stack aligned and ends in
// `fos_x86_return`, perhaps on another processor, because the frame lies on the
// thread's own stack. It clears DF and AC before both. Each stub that swaps GS swaps
// it back before it jumps, calls or falls through to `fos_x86_user_resume`, and no
// handler reads GS (`fos-n1sn`). LFENCE keeps it from reading through the program's GS
// ahead of its own SWAPGS. `fos_x86_return` ends an interrupt: to the kernel by IRETQ,
// and to a program by way of the entry part of the processor that it runs on now,
// which `IA32_KERNEL_GS_BASE` leads to.
#[allow(unsafe_code)]
mod kernel {
    use super::*;

    // SAFETY: SITE-X86-100: See the comment on this module.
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
        "mov r10, [r9 + {words}]",
        "mov [r10 + {kernel_sp}], rsp",
        "mov rax, [r10 + {program_root}]",
        "mov rsp, r10",
        "test ecx, ecx",
        "jnz 2f",
        "push {udata}",
        "push rdx",
        "push r8",
        "push {ucode}",
        "push rsi",
        "push qword ptr [rdi]",
        "movabs rbx, {leave}",
        "push rbx",
        "mov rcx, [rdi + 8]",
        "mov r11, [rdi + 88]",
        "jmp 3f",
        "2:",
        "push rdx",
        "push qword ptr [rdi]",
        "movabs rbx, {sysret}",
        "push rbx",
        "mov rcx, rsi",
        "mov r11, r8",
        "3:",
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
        "ret",

        ".global fos_x86_syscall_entry",
        "fos_x86_syscall_entry:",
        "swapgs",
        ".global fos_x86_syscall_swapped",
        "fos_x86_syscall_swapped:",
        "pop qword ptr gs:[{trap} + {t_sp}]",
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
        // A call and a turn both end here, with the program's GS base saved.
        "fos_x86_user_over:",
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

        // The three vectors that end a program's turn, or make the scheduler look. The
        // frame is RIP, CS, RFLAGS, RSP and SS.
        ".irp v,33,34,35",
        ".global fos_x86_turn_\\v",
        "fos_x86_turn_\\v:",
        "push \\v",
        "jmp fos_x86_turn",
        ".endr",
        "fos_x86_turn:",
        "test byte ptr [rsp + 16], 3",
        "jz 2f",
        "swapgs",
        ".global fos_x86_turn_swapped",
        "fos_x86_turn_swapped:",
        "lfence",
        "cmp byte ptr gs:[{ticking}], 0",
        "je 3f",
        "cld",
        "clac",
        "pop qword ptr gs:[{trap} + {t_far}]",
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
        "movabs rax, {tick}",
        "mov gs:[{trap} + {t_syndrome}], rax",
        "mov ecx, {eoi}",
        "xor eax, eax",
        "xor edx, edx",
        "wrmsr",
        "mov eax, {kdata}", // the CPU left a null SS
        "mov ss, eax",
        "mov rsp, gs:[{kernel_rsp}]",
        "jmp fos_x86_user_over",
        "3:",
        "swapgs",
        ".global fos_x86_turn_kept",
        "fos_x86_turn_kept:",
        "2:",
        "xchg rdi, [rsp]",
        "cld",
        "clac",
        ".irp r,rax,rcx,rdx,rsi,r8,r9,r10,r11",
        "push \\r",
        ".endr",
        "call {look}",
        ".irp r,r11,r10,r9,r8,rsi,rdx,rcx,rax",
        "pop \\r",
        ".endr",
        "pop rdi",
        ".global fos_x86_return",
        "fos_x86_return:",
        "test byte ptr [rsp + 8], 3",
        "jnz 2f",
        "iretq",
        "2:",
        "push rax",
        "push rcx",
        "push rdx",
        "mov ecx, {kernel_gs}",
        "rdmsr",
        "shl rdx, 32",
        "or rax, rdx",
        "mov rcx, [rax + {words}]",
        ".irp at,0,8,16,24,32",
        "mov rax, [rsp + 24 + \\at]",
        "mov [rcx - 40 + \\at], rax",
        ".endr",
        "mov rax, [rsp + 16]",
        "mov [rcx - 48], rax",
        "movabs rax, {leave}",
        "mov [rcx - 56], rax",
        "mov rax, [rsp + 8]",
        "mov [rcx - 64], rax",
        "mov rax, [rcx + {program_root}]",
        "pop rdx",
        "lea rsp, [rcx - 64]",
        "pop rcx",
        "ret",

        leave = const entry::LEAVE,
        sysret = const entry::SYSRET,
        words = const offset_of!(UserCpu, words),
        kernel_sp = const offset_of!(EntryFrames, kernel_sp) - offset_of!(EntryFrames, program_root),
        program_root = const 0,
        kernel_rsp = const offset_of!(UserCpu, kernel_rsp),
        trap = const offset_of!(UserCpu, trap),
        ticking = const offset_of!(UserCpu, ticking),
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
        eoi = const MSR_X2APIC_EOI,
        kernel_gs = const MSR_IA32_KERNEL_GS_BASE,
        syscall = const user::SYSCALL_SYNDROME,
        tick = const user::TICK_SYNDROME,
        look = sym super::super::threads::fos_x86_look_handler,
    );
}

// SAFETY: SITE-X86-101: The two `global_asm` blocks of this file define these symbols. Rust
// uses their addresses, and `hw.rs` calls the entry with the registers that its block asks for.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_x86_entry_text: u8;
    static fos_x86_entry_leave: u8;
    static fos_x86_entry_left: u8;
    static fos_x86_entry_iretq: u8;
    static fos_x86_entry_sysret: u8;
    static fos_x86_entry_sysret_left: u8;
    static fos_x86_entry_syscall: u8;
    static fos_x86_entry_called: u8;
    static fos_x86_entry_gates: u8;
    static fos_x86_entry_0: u8;
    static fos_x86_entry_1: u8;
    static fos_x86_entry_2: u8;
    static fos_x86_entry_3: u8;
    static fos_x86_entry_6: u8;
    static fos_x86_entry_7: u8;
    static fos_x86_entry_8: u8;
    static fos_x86_entry_11: u8;
    static fos_x86_entry_12: u8;
    static fos_x86_entry_13: u8;
    static fos_x86_entry_14: u8;
    static fos_x86_entry_16: u8;
    static fos_x86_entry_17: u8;
    static fos_x86_entry_19: u8;
    static fos_x86_entry_32: u8;
    static fos_x86_entry_33: u8;
    static fos_x86_entry_34: u8;
    static fos_x86_entry_35: u8;
    static fos_x86_entry_64: u8;
    static fos_x86_entry_255: u8;
    static fos_x86_entry_text_end: u8;
    static fos_x86_syscall_entry: u8;
    static fos_x86_syscall_swapped: u8;
    static fos_x86_turn_swapped: u8;
    static fos_x86_turn_kept: u8;
    pub(super) fn fos_x86_user_enter();
    pub(super) fn fos_x86_user_resume();
    fn fos_x86_turn_33();
    fn fos_x86_turn_34();
    fn fos_x86_turn_35();
}

/// A vector with a handler: its code in the entry part, the kernel's stub, and the
/// stack from the TSS that it runs on, or zero.
struct Gate {
    vector: usize,
    part: *const u8,
    stub: u64,
    stack: u8,
}

fn gates() -> [Gate; 20] {
    let gate = |vector, part, stub: *const (), stack| Gate {
        vector,
        part,
        stub: stub as u64,
        stack,
    };
    [
        gate(
            0,
            &raw const fos_x86_entry_0,
            super::fos_x86_fault0 as *const (),
            0,
        ),
        gate(
            1,
            &raw const fos_x86_entry_1,
            super::fos_x86_fault1 as *const (),
            1,
        ),
        // The entry part's code calls `fos_x86_nmi_handler`. This stub ends the boot.
        gate(
            VECTOR_NMI,
            &raw const fos_x86_entry_2,
            super::fos_x86_fault2 as *const (),
            NMI_IST as u8,
        ),
        gate(
            VECTOR_BP,
            &raw const fos_x86_entry_3,
            super::fos_x86_bp_stub as *const (),
            0,
        ),
        gate(
            6,
            &raw const fos_x86_entry_6,
            super::fos_x86_ud_stub as *const (),
            0,
        ),
        gate(
            7,
            &raw const fos_x86_entry_7,
            super::fos_x86_fault7 as *const (),
            0,
        ),
        gate(
            8,
            &raw const fos_x86_entry_8,
            super::fos_x86_fault8 as *const (),
            2,
        ),
        gate(
            11,
            &raw const fos_x86_entry_11,
            super::fos_x86_fault11 as *const (),
            0,
        ),
        gate(
            12,
            &raw const fos_x86_entry_12,
            super::fos_x86_fault12 as *const (),
            0,
        ),
        gate(
            13,
            &raw const fos_x86_entry_13,
            super::fos_x86_gp_stub as *const (),
            0,
        ),
        gate(
            VECTOR_PF,
            &raw const fos_x86_entry_14,
            super::fos_x86_pf_stub as *const (),
            0,
        ),
        gate(
            16,
            &raw const fos_x86_entry_16,
            super::fos_x86_fault16 as *const (),
            0,
        ),
        gate(
            17,
            &raw const fos_x86_entry_17,
            super::fos_x86_fault17 as *const (),
            0,
        ),
        gate(
            19,
            &raw const fos_x86_entry_19,
            super::fos_x86_fault19 as *const (),
            0,
        ),
        gate(
            VECTOR_TIMER,
            &raw const fos_x86_entry_32,
            super::fos_x86_timer_stub as *const (),
            0,
        ),
        gate(
            VECTOR_TICK,
            &raw const fos_x86_entry_33,
            fos_x86_turn_33 as *const (),
            0,
        ),
        gate(
            VECTOR_LOOK,
            &raw const fos_x86_entry_34,
            fos_x86_turn_34 as *const (),
            0,
        ),
        gate(
            VECTOR_CALL,
            &raw const fos_x86_entry_35,
            fos_x86_turn_35 as *const (),
            0,
        ),
        gate(
            VECTOR_MSIX,
            &raw const fos_x86_entry_64,
            super::fos_x86_msix_stub as *const (),
            0,
        ),
        gate(
            VECTOR_SPURIOUS,
            &raw const fos_x86_entry_255,
            super::fos_x86_spurious_stub as *const (),
            0,
        ),
    ]
}

static ENTRY_SHARED: EntryShared = EntryShared::empty();
static ENTRY_FRAMES: [EntryFrames; entry::CPUS] = [const { EntryFrames::empty() }; entry::CPUS];
static SEGMENTS: [BootCell<SegmentPage>; entry::CPUS.div_ceil(SegmentPage::CPUS)] =
    [const { BootCell::new(SegmentPage::EMPTY) }; entry::CPUS.div_ceil(SegmentPage::CPUS)];
/// The gates of the entry part, and those that serve until the kernel's root is there.
static GATES: BootCell<Idt> = BootCell::new(Idt::empty());
static EARLY_GATES: BootCell<Idt> = BootCell::new(Idt::empty());
static TABLES: BootCell<EntryTables> = BootCell::new(EntryTables::EMPTY);
/// The boot processor's stacks for `#DB` and `#DF`, half a page each, as the others have.
static FAULTS: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));

/// Where the image has all this, and its length.
pub(super) fn spans() -> [(u64, u64); 8] {
    fn span<T>(of: *const T) -> (u64, u64) {
        (of.expose_provenance() as u64, size_of::<T>() as u64)
    }
    [
        span(&raw const ENTRY_SHARED),
        span(&raw const ENTRY_FRAMES),
        span(&raw const SEGMENTS),
        span(&raw const GATES),
        span(&raw const EARLY_GATES),
        span(&raw const TABLES),
        span(&raw const FAULTS),
        span(&raw const NMI_AREAS),
    ]
}

/// The address in the first part of something in the linked text of the entry part.
fn in_part(label: *const u8) -> u64 {
    entry::BASE + (label as u64 - &raw const fos_x86_entry_text as u64)
}

/// The instruction that the processor refuses when a program cannot be entered.
pub(super) fn iretq() -> u64 {
    in_part(&raw const fos_x86_entry_iretq)
}

/// The pages behind the part of processor `cpu`, in the order of [`PartPage::ALL`].
/// The loader's pages for the other processors begin at `stacks`.
fn pages(cpu: usize, stacks: u64) -> Option<[u64; PartPage::ALL.len()]> {
    let faults = match cpu.checked_sub(1) {
        Some(slot) => ApPlan::fault_stacks(stacks, slot)[1] - 4096,
        None => FAULTS.get() as u64,
    };
    Some([
        &raw const fos_x86_entry_text as u64,
        core::ptr::from_ref(ENTRY_FRAMES.get(cpu)?) as u64,
        &raw const ENTRY_SHARED as u64,
        faults,
        GATES.get() as u64,
        core::ptr::from_ref(NMI_AREAS.get(cpu)?) as u64,
        SEGMENTS.get(cpu / SegmentPage::CPUS)?.get() as u64,
    ])
}

/// The tops of the stacks of `#DB` and `#DF` of the boot processor.
pub(super) fn fault_stacks() -> [u64; 2] {
    let page = FAULTS.get() as u64;
    [page + 2048, page + 4096]
}

/// Write this processor's descriptors and load them, with the pages of its part at
/// `place`. An IDT for the kernel's code selector has to follow.
#[allow(unsafe_code)]
fn load_segments(cpu: usize, place: impl Fn(PartPage) -> u64) {
    let Some(page) = SEGMENTS.get(cpu / SegmentPage::CPUS) else {
        return;
    };
    let own = page
        .get()
        .cast::<Segments>()
        .wrapping_add(cpu % SegmentPage::CPUS);
    let there = place(PartPage::Segments) + Segments::offset(cpu);
    let faults = place(PartPage::Faults);
    let mut tss = Tss::new();
    tss.set_rsp0(place(PartPage::Frames) + EntryFrames::TOP);
    for (index, stack) in [
        (1, faults + 2048),
        (2, faults + 4096),
        (NMI_IST, place(PartPage::Nmi) + NMI_STACK_BYTES as u64),
    ] {
        let _ = tss.set_ist(index, stack);
    }
    let gdt = user::gdt(there + offset_of!(Segments, tss) as u64);
    let limit = (size_of_val(&gdt) - 1) as u16;
    let [linked, there] = [own as u64, there].map(|base| GdtPointer { limit, base });
    // SAFETY: SITE-X86-034: Each processor does this with IRQs masked, for the descriptors that
    // nobody else uses, in a static page that stays mapped RW+NX at its own address.
    // `place` is that address or the one in the processor's part, on a root that has
    // it. The far return reloads CS from the new table, and SS, DS and ES are reloaded
    // before any interrupt can arrive. LTR marks the TSS descriptor busy, which it can
    // only do where the table is writable. Then the same table is used at its place.
    unsafe {
        own.write(Segments { gdt, tss });
        asm!(
            "lgdt [{linked}]",
            "push {code}",
            "lea {tmp}, [rip + 2f]",
            "push {tmp}",
            "retfq",
            "2:",
            "mov {tmp:e}, {data}",
            "mov ss, {tmp:x}",
            "mov ds, {tmp:x}",
            "mov es, {tmp:x}",
            "xor {tmp:e}, {tmp:e}",
            "mov fs, {tmp:x}",
            "mov gs, {tmp:x}",
            "mov {tmp:e}, {tss}",
            "ltr {tmp:x}",
            "lgdt [{there}]",
            linked = in(reg) &raw const linked,
            there = in(reg) &raw const there,
            code = const user::KERNEL_CODE,
            data = const user::KERNEL_DATA,
            tss = const user::TSS_SELECTOR,
            tmp = out(reg) _,
        );
    }
}

/// Load the boot processor's own descriptors again after others were in use.
pub(super) fn reload_segments() {
    load_segments(0, |page| entry::at(0, page));
}

#[allow(unsafe_code)]
fn load_gates(base: u64) {
    let table = IdtPointer {
        limit: (size_of::<Idt>() - 1) as u16,
        base,
    };
    // SAFETY: SITE-X86-066: The boot processor filled the static table in before it or any other
    // loads it, and nobody changes it. Its gates name the kernel's code selector, which every
    // processor's own GDT has.
    unsafe {
        asm!("lidt [{}]", in(reg) &raw const table, options(readonly, nostack, preserves_flags))
    };
}

/// Take exceptions at the kernel's own stubs and stacks, while the firmware's root is
/// still the live one. Interrupts are masked, and only the boot processor runs.
#[allow(unsafe_code)]
pub(super) fn install_early() -> Result<(), &'static str> {
    // SAFETY: SITE-X86-023: Only the boot processor runs, and neither table is in use.
    let (early, late) = unsafe { (&mut *EARLY_GATES.get(), &mut *GATES.get()) };
    for gate in gates() {
        early.set_gate(gate.vector, gate.stub, user::KERNEL_CODE, gate.stack)?;
        let part = in_part(gate.part);
        late.set_gate(gate.vector, part, user::KERNEL_CODE, gate.stack)?;
    }
    let pages = pages(0, 0).ok_or("entry_part")?;
    load_segments(0, |page| pages[page as usize]);
    load_gates(EARLY_GATES.get() as u64);
    Ok(())
}

/// Give the kernel's root, `tables` at `root`, the entry part, before anybody uses it.
#[allow(unsafe_code)]
pub(super) fn link(
    tables: &mut EarlyPageTables,
    root: u64,
    cfg: &HandoffConfig<'_>,
) -> Result<(), &'static str> {
    let plan = cfg.smp.as_ref().ok();
    let (count, stacks) = plan.map_or((0, 0), |plan| (plan.listed() - 1, plan.stacks()));
    let behind = |cpu| (cpu <= count).then(|| pages(cpu, stacks)).flatten();
    if &raw const fos_x86_entry_text as u64 & 4095 != 0
        || in_part(&raw const fos_x86_entry_leave) != entry::LEAVE
        || in_part(&raw const fos_x86_entry_sysret) != entry::SYSRET
        || in_part(&raw const fos_x86_entry_text_end) > entry::BASE + 4096
    {
        return Err("entry_text");
    }
    for (base, bytes) in spans() {
        if !cfg.frames.excludes_boot_span(base, bytes) || !tables.maps_boot_data(root, base, bytes)
        {
            return Err("entry_pages");
        }
    }
    let at = TABLES.get() as u64;
    // SAFETY: SITE-X86-102: Only the boot processor runs, and no root leads to these tables yet.
    let part = unsafe { &mut *TABLES.get() };
    part.build(at, &behind).map_err(|_| "entry_tables")?;
    if !part.maps(at, &behind) || tables.pml4.entries[entry::SLOT] != 0 {
        return Err("entry_tables");
    }
    tables.pml4.entries[entry::SLOT] = EntryTables::slot(at);

    ENTRY_SHARED.kernel_root.store(root, Ordering::Relaxed);
    let call = &raw const fos_x86_syscall_entry as u64;
    ENTRY_SHARED.syscall.store(call, Ordering::Relaxed);
    for gate in gates() {
        ENTRY_SHARED.to[gate.vector].store(gate.stub, Ordering::Relaxed);
    }
    let nmi = super::fos_x86_nmi_handler as *const () as u64;
    ENTRY_SHARED.to[VECTOR_NMI].store(nmi, Ordering::Relaxed);
    for frames in &ENTRY_FRAMES {
        frames.program_root.store(root, Ordering::Relaxed);
    }
    Ok(())
}

/// Take this processor's exceptions in its part. Its live root has it. The answer is
/// where its calls go, for `IA32_LSTAR`.
pub(super) fn install(cpu: usize, block: &UserCpu) -> u64 {
    block.words.store(EntryFrames::top(cpu), Ordering::Relaxed);
    load_segments(cpu, |page| entry::at(cpu, page));
    load_gates(entry::at(cpu, PartPage::Gates));
    in_part(&raw const fos_x86_entry_syscall) + cpu as u64 * entry::PART_BYTES
}

/// The root of the program that processor `cpu` runs next.
pub(super) fn program_root(cpu: usize) -> &'static AtomicU64 {
    &ENTRY_FRAMES[cpu].program_root
}

pub(super) fn kernel_root() -> u64 {
    ENTRY_SHARED.kernel_root.load(Ordering::Relaxed)
}

/// The code that [`NmiWindows`] is about, with the ranges of the probe's copy.
pub(super) fn nmi_windows(copy: CodeRange, copy_swapped: CodeRange) -> NmiWindows {
    let labels = EntryLabels {
        leave: in_part(&raw const fos_x86_entry_leave),
        left: in_part(&raw const fos_x86_entry_left),
        sysret: in_part(&raw const fos_x86_entry_sysret),
        sysret_left: in_part(&raw const fos_x86_entry_sysret_left),
        syscall: in_part(&raw const fos_x86_entry_syscall),
        called: in_part(&raw const fos_x86_entry_called),
        gates: in_part(&raw const fos_x86_entry_gates),
        text_end: in_part(&raw const fos_x86_entry_text_end),
        syscall_entry: &raw const fos_x86_syscall_entry as u64,
        syscall_swapped: &raw const fos_x86_syscall_swapped as u64,
        user_resume: fos_x86_user_resume as *const () as u64,
        turn_swapped: &raw const fos_x86_turn_swapped as u64,
        turn_kept: &raw const fos_x86_turn_kept as u64,
    };
    NmiWindows::new(&labels, copy, copy_swapped)
}
