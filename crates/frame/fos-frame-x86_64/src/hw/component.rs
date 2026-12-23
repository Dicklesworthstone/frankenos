//! FRM.16 on the boot processor, before timer or AP startup. All discardable
//! instructions are in a single page. No Rust frames live on a component stack.

use super::{
    AlignedPage, BootCell, BootStacks, EARLY_TABLES, GdtPointer, HandoffConfig, IST_DB_STACK,
    IST_DF_STACK, MarkerBuf, NMI_AREAS, STACKS, USER_CPUS, active_root, com1_write_str,
};
use crate::idt::{Idt, IdtPointer, VECTOR_BP, VECTOR_NMI, VECTOR_PF};
use crate::paging::make_leaf_4k;
use crate::user::{self, Tss};
use core::arch::asm;
use core::fmt::Write;
use core::sync::atomic::{AtomicU64, Ordering};
use fos_frame_api::unwind::component::{
    Bank, Boundary, Crossing, Cut, Failure, Fault, Layout, Machine, Observation, PAGE, Registers,
    STACK_BYTES, Tables, Transfer, exercise,
};
use fos_frame_api::unwind::{ComponentError, StackHandle};

#[repr(C)]
struct Descriptors {
    gdt: [u64; 7],
    tss: Tss,
}

static IDT: BootCell<Idt> = BootCell::new(Idt::empty());
static GDT: BootCell<Descriptors> = BootCell::new(Descriptors {
    gdt: [0; 7],
    tss: Tss::new(),
});
static TABLES: BootCell<Tables> = BootCell::new(Tables::EMPTY);
static BANKS: [BootCell<Bank>; 2] = [const { BootCell::new(Bank::EMPTY) }; 2];
static LANDING: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));
static PRIVATE: BootCell<AlignedPage> = BootCell::new(AlignedPage([0; 4096]));
static PHASE: BootCell<AtomicU64> = BootCell::new(AtomicU64::new(0));

// SAFETY: The outer stub makes an ordinary SysV call on an unused, guarded
// BootStacks stack. The inner stub preserves RSP and CR3 in r10 and r11. Only
// the fixed instruction page runs with that root installed. The #BP and #PF
// gates use a dedicated IST and restore CR3 before any core memory access.
// They discard the exception frame, never using its PC or SP as a return target.
// An unexpected NMI has a separate IST and a synthetic IRETQ frame to the
// fixed core failure path. r10 and r11 are live for the entire LIDT interval.
#[allow(unsafe_code)]
mod stub {
    use super::{IdtPointer, Registers};
    core::arch::global_asm!(
        r#"
        .text
        .global fos_component_on_core
    fos_component_on_core:
        push r12
        mov r12, rsp
        mov rsp, rsi
        call rdx
        mov rsp, r12
        pop r12
        ret

        .p2align 12, 0xcc
        .global fos_component_enter
    fos_component_enter:
        push r12
        push r13
        push r14
        push r15
        cld
        clac
        sub rsp, 16
        sidt [rsp]
        mov r10, rsp
        mov r11, cr3
        lidt [rsi]
        mov rcx, [rdi]
        mov r8,  [rdi + 8]
        mov rsi, [rdi + 16]
        mov rdx, [rdi + 24]
        mov r13, [rdi + 32]
        mov r12, [rdi + 40]
        lea r9, [rdx + 4096]
        cmp rcx, 10
        je .Linterrupt_core
        cmp rcx, 9
        jae .Lresume
        mov qword ptr [r12], 1
        mov cr3, rsi
        cmp rcx, 1
        jne .Lbody
        int3
        .global fos_component_entry_bp
    fos_component_entry_bp:
        ud2
    .Lbody:
        lea rsp, [rdx - 16]
        mov qword ptr [r12], 2
        mov [rsp], r8
        rol r8, 7
        mov [r9], r8
        cmp rcx, 2
        jne .Lchecks
        int3
        .global fos_component_body_bp
    fos_component_body_bp:
        ud2
    .Lchecks:
        cmp rcx, 6
        je .Lguard
        cmp rcx, 7
        je fos_component_private_pf
        cmp rcx, 8
        je fos_component_foreign_pf
        mov r8, [r9]
        mov qword ptr [r12], 3
        cmp rcx, 3
        jne .Lcallback
        int3
        .global fos_component_pivot_bp
    fos_component_pivot_bp:
        ud2
    .Lcallback:
        mov eax, 1
        jmp .Lrestore
    .Linterrupt_core:
        mov qword ptr [r12], 4
        int3
        .global fos_component_core_bp
    fos_component_core_bp:
        ud2
    .Lresume:
        mov qword ptr [r12], 5
        mov cr3, rsi
        lea rsp, [rdx - 16]
        cmp rcx, 11
        jne .Lcomplete
        int3
        .global fos_component_return_bp
    fos_component_return_bp:
        ud2
    .Lcomplete:
        mov qword ptr [r12], 2
        add r8, [rsp]
        xor r8, [r9]
        mov eax, 2
        jmp .Lrestore
    .Lguard:
        lea rsp, [rdx - 8208]
        .global fos_component_guard_pf
    fos_component_guard_pf:
        mov rax, [rsp]
        jmp .Lescaped
        .global fos_component_private_pf
    fos_component_private_pf:
        mov rax, [r13]
        jmp .Lescaped
        .global fos_component_foreign_pf
    fos_component_foreign_pf:
        mov rax, [r13]
    .Lescaped:
        xor eax, eax
    .Lrestore:
        mov r14, rsp
        mov r15, cr3
        mov cr3, r11
        jmp .Lreturn_core

        .global fos_component_nmi
    fos_component_nmi:
        cld
        clac
        mov cr3, r11
        push 0x10
        push r10
        push 2
        push 8
        lea rax, [rip + .Lunexpected]
        push rax
        iretq
    .Lunexpected:
        xor r15d, r15d
        xor r14d, r14d
        xor eax, eax
        jmp .Lreturn_core

        .global fos_component_bp
    fos_component_bp:
        cld
        clac
        mov r15, cr3
        mov cr3, r11
        mov r14, [rsp + 24]
        mov rdx, [rsp]
        xor ecx, ecx
        xor eax, eax
        jmp .Lexception
        .global fos_component_pf
    fos_component_pf:
        cld
        clac
        mov r15, cr3
        mov cr3, r11
        mov r14, [rsp + 32]
        mov rdx, [rsp + 8]
        mov rcx, cr2
        mov rax, [rsp]
    .Lexception:
        mov [rdi + 80], rsp
        mov [rdi + 88], rax
        mov [rdi + 96], rcx
        mov [rdi + 104], rdx
        mov edx, 0x10
        mov ss, dx
        mov eax, 3
        .global fos_component_continuation
    fos_component_continuation:
    .Lreturn_core:
        mov rsp, r10
        lidt [rsp]
        mov [rdi + 8], r8
        mov [rdi + 56], rsp
        mov [rdi + 64], r15
        mov [rdi + 72], r14
        mov [rdi + 112], rax
        pushfq
        pop rax
        mov [rdi + 120], rax
        add rsp, 16
        pop r15
        pop r14
        pop r13
        pop r12
        ret
        .p2align 12, 0xcc
        .global fos_component_end
    fos_component_end:
        ud2
        "#,
        options(raw)
    );

    // SAFETY: Only the two callable entries have arguments. The remaining
    // symbols are addresses in the same assembly page, never Rust callees.
    unsafe extern "sysv64" {
        pub(super) fn fos_component_on_core(
            host: *mut (),
            top: *mut u8,
            drive: extern "sysv64" fn(*mut ()),
        );
        pub(super) fn fos_component_enter(registers: *mut Registers, idt: *const IdtPointer);
        pub(super) fn fos_component_end();
        pub(super) fn fos_component_continuation();
        pub(super) fn fos_component_bp();
        pub(super) fn fos_component_pf();
        pub(super) fn fos_component_nmi();
        pub(super) fn fos_component_entry_bp();
        pub(super) fn fos_component_body_bp();
        pub(super) fn fos_component_pivot_bp();
        pub(super) fn fos_component_core_bp();
        pub(super) fn fos_component_return_bp();
        pub(super) fn fos_component_guard_pf();
        pub(super) fn fos_component_private_pf();
        pub(super) fn fos_component_foreign_pf();
    }
}

fn text() -> u64 {
    stub::fos_component_enter as *const () as u64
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
        descriptors: Some([IDT.get() as u64, GDT.get() as u64]),
    })
}

fn trap(r: &Registers) -> Result<Option<Cut>, Fault> {
    if r.flags & ((1 << 9) | (1 << 10) | (1 << 18)) != 0 {
        return Err(Fault::Context);
    }
    if r.outcome != 3 {
        return Ok(None);
    }
    let labels = [
        (stub::fos_component_entry_bp as *const (), Cut::Entry),
        (stub::fos_component_body_bp as *const (), Cut::Body),
        (stub::fos_component_pivot_bp as *const (), Cut::Pivot),
        (stub::fos_component_core_bp as *const (), Cut::Core),
        (stub::fos_component_return_bp as *const (), Cut::Return),
        (stub::fos_component_guard_pf as *const (), Cut::Guard),
        (stub::fos_component_private_pf as *const (), Cut::Private),
        (stub::fos_component_foreign_pf as *const (), Cut::Foreign),
    ];
    let (_, cut) = labels
        .into_iter()
        .find(|(pc, _)| *pc as u64 == r.fault_pc)
        .ok_or(Fault::Exception)?;
    let memory = matches!(cut, Cut::Guard | Cut::Private | Cut::Foreign);
    // #PF for a supervisor read of an absent leaf has error code zero.
    let frame = if memory { 48 } else { 40 };
    if r.syndrome != 0 || r.fault_sp != r.landing_top - frame {
        return Err(Fault::Exception);
    }
    Ok(Some(cut))
}

const SENTINEL: u64 = 0xd54e_a037_17b9_4031;

struct X86 {
    root: u64,
    stack: core::ops::Range<u64>,
    gates: IdtPointer,
}

impl Machine for X86 {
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
        // SAFETY: BSP only, interrupts masked. The inactive tables have no
        // live translations (PGE and PCIDE are off). No Rust reference into
        // them or a bank crosses the call. The aligned state word is published
        // with ordered x86 stores. The private sentinel stays in the core map.
        let (registers, phase) = unsafe {
            let root = (*TABLES.get()).install(view, |address, writable, executable| {
                make_leaf_4k(address, writable, executable, false).ok()
            })?;
            let mut registers = Registers::new(view, root, transfer);
            let sentinel = PRIVATE.get().cast::<u64>();
            sentinel.write_volatile(SENTINEL);
            (*PHASE.get()).store(0, Ordering::Release);
            stub::fos_component_enter(&mut registers, &self.gates);
            if active_root() != self.root || sentinel.read_volatile() != SENTINEL {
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
    // SAFETY: All callers are in this BSP-only module. Only the detached
    // bank, retired IST or four usable pages of an inactive BootStacks stack
    // reach here. Each is aligned and writable in full through the core map.
    unsafe {
        for i in 0..bytes / 8 {
            start.add(i).write_volatile(0);
        }
        (0..bytes / 8).all(|i| start.add(i).read_volatile() == 0)
    }
}

fn original_ists() -> [u64; 2] {
    [
        IST_DB_STACK.get() as u64 + PAGE,
        IST_DF_STACK.get() as u64 + PAGE,
    ]
}

#[allow(unsafe_code)]
fn install() -> Result<IdtPointer, &'static str> {
    // SAFETY: Exclusive early BSP ownership before any secondary starts.
    // Dedicated pages contain only descriptors. Preserve the original kernel
    // selectors and ISTs. IST4 and IST5 use disjoint halves of one page.
    // Neither stub uses more than 80 bytes. LTR sets busy in core memory.
    // Only the fixed assembly stub may load this temporary IDT.
    unsafe {
        let cr4: u64;
        asm!("mov {}, cr4", out(reg) cr4, options(nostack, nomem, preserves_flags));
        if cr4 & ((1 << 7) | (1 << 17) | (1 << 23)) != 0 {
            return Err("component_cr4");
        }
        let idt = &mut *IDT.get();
        idt.set_gate(
            VECTOR_BP,
            stub::fos_component_bp as *const () as u64,
            user::KERNEL_CODE,
            4,
        )?;
        idt.set_gate(
            VECTOR_PF,
            stub::fos_component_pf as *const () as u64,
            user::KERNEL_CODE,
            4,
        )?;
        idt.set_gate(
            VECTOR_NMI,
            stub::fos_component_nmi as *const () as u64,
            user::KERNEL_CODE,
            5,
        )?;
        let descriptors = &mut *GDT.get();
        super::init_tss_ists(&mut descriptors.tss, original_ists());
        if !descriptors
            .tss
            .set_ist(super::NMI_IST, NMI_AREAS[0].landing())
            || !descriptors.tss.set_ist(4, LANDING.get() as u64 + PAGE)
            || !descriptors.tss.set_ist(5, LANDING.get() as u64 + PAGE / 2)
        {
            return Err("component_ist");
        }
        descriptors.gdt = user::gdt(core::ptr::from_ref(&descriptors.tss) as u64);
        // The restricted mapping is read-only. Pre-set descriptor accessed bits.
        descriptors.gdt[1] |= 1 << 40;
        descriptors.gdt[2] |= 1 << 40;
        let gdtr = GdtPointer {
            limit: (core::mem::size_of_val(&descriptors.gdt) - 1) as u16,
            base: descriptors.gdt.as_ptr() as u64,
        };
        asm!(
            "lgdt [{}]",
            "ltr {:x}",
            in(reg) &gdtr,
            in(reg) user::TSS_SELECTOR,
            options(nostack),
        );
        Ok(idt.pointer())
    }
}

struct Trial<'a> {
    cpu: X86,
    attempt: &'a str,
    observations: [Option<Observation>; Cut::ALL.len()],
    outcome: Option<Result<(), Failure>>,
}

#[allow(unsafe_code)]
extern "sysv64" fn drive(context: *mut ()) {
    // SAFETY: The outer stub passes through the unique pointer from run,
    // synchronously, on the checked kernel stack with the original CR3.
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
        (IDT.get() as u64, PAGE),
        (GDT.get() as u64, PAGE),
        (PHASE.get() as u64, PAGE),
        (LANDING.get() as u64, PAGE),
        (PRIVATE.get() as u64, PAGE),
        (TABLES.get() as u64, core::mem::size_of::<Tables>() as u64),
        (BANKS[0].get() as u64, core::mem::size_of_val(&BANKS) as u64),
    ];
    // SAFETY: The active BSP identity map has already checked BootStacks.
    // Check the additional reserved image pages before lending any to the
    // processor. The controller returns normally and restores the original
    // stack before its temporary stack is wiped and used by a kernel worker.
    unsafe {
        if text() < cfg.text_start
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
            cpu: X86 {
                root,
                stack: start..top as u64,
                gates: install()?,
            },
            attempt: cfg.attempt,
            observations: [None; Cut::ALL.len()],
            outcome: None,
        };
        stub::fos_component_on_core(core::ptr::from_mut(&mut trial).cast(), top, drive);
        // The stub restored IDTR before returning to Rust. Reload the same
        // BSP task segment without reinitializing its stacks, syscall state
        // or debug state. LTR requires the inactive TSS descriptor available.
        let gdt = USER_CPUS[0].gdt.get();
        let tss = usize::from(user::TSS_SELECTOR) / 8;
        (*gdt)[tss] &= !(1 << 41);
        let original = GdtPointer {
            limit: (core::mem::size_of::<[u64; 7]>() - 1) as u16,
            base: gdt as u64,
        };
        asm!(
            "lgdt [{}]",
            "ltr {:x}",
            in(reg) &original,
            in(reg) user::TSS_SELECTOR,
            options(nostack),
        );
        if active_root() != root || !scrub(Storage::Core) {
            return Err("component_retirement");
        }
        if let Err(failure) = trial.outcome.ok_or("component_not_started")? {
            let mut line = MarkerBuf::new();
            let _ = writeln!(
                line,
                "FOS_COMPONENT:failure arch=x86_64 attempt={} {failure}",
                cfg.attempt
            );
            com1_write_str(line.as_str());
            return Err("component_retirement");
        }
        for sample in trial.observations {
            let sample = sample.ok_or("component_missing")?;
            let mut line = MarkerBuf::<384>::new();
            writeln!(
                line,
                "FOS_COMPONENT:pivot arch=x86_64 attempt={} {sample} ok",
                cfg.attempt
            )
            .map_err(|_| "component_marker")?;
            com1_write_str(line.as_str());
        }
    }
    Ok(())
}

pub(super) fn check(cfg: &HandoffConfig<'_>) {
    if let Err(reason) = run(cfg) {
        let mut details = MarkerBuf::new();
        let _ = write!(details, "reason={reason}");
        super::emit_marker("timer", cfg.attempt, details.as_str(), false);
        super::poweroff_qemu();
    }
}
