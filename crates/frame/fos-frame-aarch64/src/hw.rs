//! Bare-metal aarch64 UEFI/QEMU `virt` hardware bring-up layer (`FRM.03`, `fos-whf6d`).
//!
//! Compiled ONLY for `aarch64-unknown-uefi`. Every `unsafe` site carries an explicit
//! `#[allow(unsafe_code)]` attribute and `// SAFETY:` justification per Doctrine C1.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::sync::atomic::{
    AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, AtomicUsize, Ordering, compiler_fence,
};

use crate::HandoffConfig;
use crate::discovery::{DiscoverySource, MAX_CPUS, PlatformResources};
use crate::entropy::condition_boot_entropy;
use crate::entry::EntryFrames;
use crate::features::{ArmFeatures, BootTimer, RawArmIds};
use crate::markers::{MarkerBuf, READY_CAPACITY, marker_line, ready_line};
use crate::mmu::{
    EarlyArmTables, LOADED, MAIR_VALUE, MmuError, PROGRAM_SPACE, TCR_VALUE_4K, translation_base,
};
use crate::smp;
use crate::vectors::{EntryPlan, ExceptionClass, UserTrap, decode_esr_el1};
use fos_frame_api::trap::{
    ArmProcessor, BlockPiece, LOADED_BLOCKS, LOADED_SPARES, LoadedFrames, LoadedImage,
    LoadedRecord, LoadedStep, LoadedStop, LoadedWindow, Machine, PageAccess, Processor,
    THREAD_YIELD_ID, all_zero,
};
use fos_frame_mm::{BootPages, BootStacks};
const DEFAULT_PL011_BASE: u64 = 0x0900_0000;
const PSCI_SYSTEM_OFF: u64 = fos_frame_api::power::PSCI_SYSTEM_OFF as u64;

#[repr(C, align(4096))]
struct BootCell<T>(UnsafeCell<T>);

// SAFETY: SITE-ARM-001: `FRM.03` early bring-up executes strictly single-core on the BSP before SMP
// start. The secondaries `FRM.07` starts touch no `BootCell` but the stacks of kernel
// threads, and `threads` gives each of those to one processor at a time.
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

static EARLY_TABLES: BootCell<EarlyArmTables> = BootCell::new(EarlyArmTables::empty());
static STACKS: BootCell<BootStacks> = BootCell::new(BootStacks::EMPTY);
static HANDOFF: BootCell<BootPages> = BootCell::new(BootPages::EMPTY);

static PL011_BASE: AtomicU64 = AtomicU64::new(DEFAULT_PL011_BASE);
static GIC_ACTIVE_VER: AtomicU8 = AtomicU8::new(0);
static GICC_BASE_ACTIVE: AtomicU64 = AtomicU64::new(0);
static GICD_BASE_ACTIVE: AtomicU64 = AtomicU64::new(0);
/// The first redistributor of a GICv3.
static GICR_BASE_ACTIVE: AtomicU64 = AtomicU64::new(0);
static TIMER_PPI_ACTIVE: AtomicU32 = AtomicU32::new(0);
/// The counter's ticks in one turn of a program, once the timer is checked.
static EL0_TICK: AtomicU64 = AtomicU64::new(0);

static BP_COUNT: AtomicUsize = AtomicUsize::new(0);
static PF_COUNT: AtomicUsize = AtomicUsize::new(0);
static PF_LAST_FAR: AtomicU64 = AtomicU64::new(0);
static PF_LAST_ESR: AtomicU64 = AtomicU64::new(0);
static PF_FIXUP_FAULT_PC: AtomicU64 = AtomicU64::new(0);
static PF_FIXUP_RECOVER_PC: AtomicU64 = AtomicU64::new(0);
static TIMER_IRQ_COUNT: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_read32(addr: u64) -> u32 {
    // SAFETY: SITE-ARM-002: Caller supplies a discovered, 4-byte aligned MMIO register address.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_write32(addr: u64, val: u32) {
    // SAFETY: SITE-ARM-003: Caller supplies a discovered, 4-byte aligned MMIO register address.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_write8(addr: u64, val: u8) {
    // SAFETY: SITE-ARM-004: Caller supplies a discovered MMIO byte register address (GIC
    // IPRIORITYR).
    unsafe { core::ptr::write_volatile(addr as *mut u8, val) }
}

pub fn pl011_write_byte(byte: u8) {
    let base = PL011_BASE.load(Ordering::Acquire);
    // PL011 Flag Register (+0x18) bit 5 = TXFF (Transmit FIFO Full).
    for _ in 0..100_000 {
        if (mmio_read32(base + 0x18) & (1 << 5)) == 0 {
            break;
        }
    }
    mmio_write32(base, u32::from(byte));
}

pub fn pl011_write_str(s: &str) {
    for &b in s.as_bytes() {
        if b == b'\n' {
            pl011_write_byte(b'\r');
        }
        pl011_write_byte(b);
    }
}

fn pl011_flush() {
    let base = PL011_BASE.load(Ordering::Acquire);
    // Wait until BUSY (bit 3) clears so all markers flush before PSCI SYSTEM_OFF.
    for _ in 0..200_000 {
        if (mmio_read32(base + 0x18) & (1 << 3)) == 0 {
            break;
        }
    }
}

fn emit_marker(stage: &str, attempt: &str, details: &str, ok: bool) {
    if let Ok(line) = marker_line(stage, attempt, details, ok) {
        pl011_write_str(line.as_str());
    }
}

/// Cleanly power off QEMU `virt` via ARM PSCI `SYSTEM_OFF` (`hvc #0`, `x0 = 0x8400_0008`).
#[allow(unsafe_code)]
pub fn psci_system_off() -> ! {
    pl011_flush();
    // SAFETY: SITE-ARM-005: PSCI 0.2+ `SYSTEM_OFF` hypervisor call terminates QEMU `virt` cleanly.
    unsafe {
        asm!(
            "hvc #0; 2: wfi; b 2b",
            in("x0") PSCI_SYSTEM_OFF,
            options(nomem, nostack, noreturn),
        );
    }
}

// SAFETY: SITE-ARM-006: The name occurs once. Only the stub for a synchronous exception at EL1
// calls it.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_sync_handler(esr: u64, elr: u64, far: u64, sp: u64) -> u64 {
    if return_refused(elr, sp + 704) {
        return fos_el0_refused as *const () as u64;
    }
    match decode_esr_el1(esr) {
        ExceptionClass::Brk64 { .. } => {
            BP_COUNT.fetch_add(1, Ordering::AcqRel);
            elr.wrapping_add(4)
        }
        ExceptionClass::DataAbortSameEl { .. } => {
            let expected = PF_FIXUP_FAULT_PC.load(Ordering::Acquire);
            let recover = PF_FIXUP_RECOVER_PC.load(Ordering::Acquire);
            if expected != 0 && elr == expected && recover != 0 {
                PF_LAST_FAR.store(far, Ordering::Release);
                PF_LAST_ESR.store(esr, Ordering::Release);
                PF_COUNT.fetch_add(1, Ordering::AcqRel);
                return recover;
            }
            threads::stop_at_guard(far);
            pl011_write_str(
                "FOS_BOOT:trap arch=aarch64 attempt=unhandled reason=unexpected_data_abort fail\n",
            );
            psci_system_off();
        }
        _ => {
            pl011_write_str(
                "FOS_BOOT:trap arch=aarch64 attempt=unhandled reason=unexpected_sync_exception fail\n",
            );
            psci_system_off();
        }
    }
}

// SAFETY: SITE-ARM-007: The name occurs once. Only the stub for an IRQ at EL1 calls it.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_irq_handler() {
    let (intid, timer) = acknowledge_irq();
    if !threads::look(intid)
        && let Some(ctl) = timer
    {
        record_timer_irq(ctl);
    }
}

/// Take this processor's pending interrupt from the controller and give it
/// back finished. Return its number. If the timer raised it, turn the timer off
/// and return its control register as it was.
#[allow(unsafe_code)]
fn acknowledge_irq() -> (u32, Option<u64>) {
    let mut timer = None;
    let ppi = TIMER_PPI_ACTIVE.load(Ordering::Acquire);
    let ver = GIC_ACTIVE_VER.load(Ordering::Acquire);
    let intid = if ver == 3 {
        let iar: u64;
        // SAFETY: SITE-ARM-008: GICv3 system register interface is active (`ICC_SRE_EL1.SRE == 1`).
        unsafe {
            asm!("mrs {}, s3_0_c12_c12_0", out(reg) iar, options(nomem, nostack));
        }
        let intid = (iar & 0x00FF_FFFF) as u32;
        if intid < 1020 {
            if intid == ppi {
                let ctl: u64;
                // SAFETY: SITE-ARM-009: Sample and disable the EL1 physical timer before
                // ICC_EOIR1_EL1.
                unsafe {
                    asm!("mrs {}, cntp_ctl_el0", "msr cntp_ctl_el0, xzr", "isb", out(reg) ctl);
                }
                timer = BootTimer::raised(ctl);
            }
            // SAFETY: SITE-ARM-010: Only acknowledge real INTIDs via ICC_EOIR1_EL1.
            unsafe {
                asm!("msr s3_0_c12_c12_1, {}; dsb sy; isb", in(reg) iar, options(nomem, nostack));
            }
        }
        intid
    } else {
        let gicc = GICC_BASE_ACTIVE.load(Ordering::Acquire);
        let iar = mmio_read32(gicc + 0x000C);
        let intid = iar & 0x3FF;
        if intid == ppi {
            let ctl: u64;
            // SAFETY: SITE-ARM-011: Sample and disable the EL1 physical timer before GICC_EOIR.
            unsafe {
                asm!("mrs {}, cntp_ctl_el0", "msr cntp_ctl_el0, xzr", "isb", out(reg) ctl);
            }
            timer = BootTimer::raised(ctl);
        }
        if intid < 1020 {
            mmio_write32(gicc + 0x0010, iar);
        }
        intid
    };
    (intid, timer)
}
// SAFETY: SITE-ARM-012: The name occurs once. The vectors that nothing expects go here, and it
// powers off.
#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_unhandled_handler() -> ! {
    pl011_write_str("FOS_BOOT:trap arch=aarch64 attempt=unhandled reason=unexpected_vector fail\n");
    psci_system_off();
}

// SAFETY: Where the vectors in `hw::entry` go on after an exception or an interrupt that
// came at EL1. The frame is there already, with X0 and X1 in it for the first one and X30
// for the second. Both preserve all caller-saved registers (x0..x18, x29, x30) on a
// 16-byte aligned stack and return strictly through architectural `eret`. An IRQ keeps
// ELR_EL1 and SPSR_EL1 there too, so another one may come inside it. A kernel thread runs
// on SP_EL0. Its faults come to SP_EL1, the boot stack. Its interrupts go on the thread's
// stack, because it may move from in there.
#[allow(unsafe_code)]
mod asm_stubs {
    use super::{fos_aarch64_irq_handler, fos_aarch64_sync_handler};
    use core::arch::global_asm;

    // SAFETY: SITE-ARM-013: See the comment on this module.
    global_asm!(
        ".text",
        ".balign 4",
        ".global fos_aarch64_sync_spx",
        "fos_aarch64_sync_spx:",
        "stp x2, x3, [sp, #16]; stp x4, x5, [sp, #32]",
        "stp x6, x7, [sp, #48]; stp x8, x9, [sp, #64]; stp x10, x11, [sp, #80]",
        "stp x12, x13, [sp, #96]; stp x14, x15, [sp, #112]; stp x16, x17, [sp, #128]",
        "stp x18, x29, [sp, #144]; str x30, [sp, #160]",
        "mrs x0, fpcr; mrs x1, fpsr; stp x0, x1, [sp, #176]",
        "stp q0, q1, [sp, #192]; stp q2, q3, [sp, #224]; stp q4, q5, [sp, #256]",
        "stp q6, q7, [sp, #288]; stp q8, q9, [sp, #320]; stp q10, q11, [sp, #352]",
        "stp q12, q13, [sp, #384]; stp q14, q15, [sp, #416]; stp q16, q17, [sp, #448]",
        "stp q18, q19, [sp, #480]; stp q20, q21, [sp, #512]; stp q22, q23, [sp, #544]",
        "stp q24, q25, [sp, #576]; stp q26, q27, [sp, #608]; stp q28, q29, [sp, #640]",
        "stp q30, q31, [sp, #672]",
        "mrs x0, esr_el1",
        "mrs x1, elr_el1",
        "mrs x2, far_el1",
        "mov x3, sp",
        "bl {sync_handler}",
        "msr elr_el1, x0",
        "ldp q30, q31, [sp, #672]; ldp q28, q29, [sp, #640]; ldp q26, q27, [sp, #608]",
        "ldp q24, q25, [sp, #576]; ldp q22, q23, [sp, #544]; ldp q20, q21, [sp, #512]",
        "ldp q18, q19, [sp, #480]; ldp q16, q17, [sp, #448]; ldp q14, q15, [sp, #416]",
        "ldp q12, q13, [sp, #384]; ldp q10, q11, [sp, #352]; ldp q8, q9, [sp, #320]",
        "ldp q6, q7, [sp, #288]; ldp q4, q5, [sp, #256]; ldp q2, q3, [sp, #224]",
        "ldp q0, q1, [sp, #192]",
        "ldp x0, x1, [sp, #176]; msr fpcr, x0; msr fpsr, x1",
        "ldr x30, [sp, #160]; ldp x18, x29, [sp, #144]; ldp x16, x17, [sp, #128]",
        "ldp x14, x15, [sp, #112]; ldp x12, x13, [sp, #96]; ldp x10, x11, [sp, #80]",
        "ldp x8, x9, [sp, #64]; ldp x6, x7, [sp, #48]; ldp x4, x5, [sp, #32]",
        "ldp x2, x3, [sp, #16]; ldp x0, x1, [sp, #0]",
        "add sp, sp, #704",
        "eret",

        ".global fos_aarch64_irq_spx",
        "fos_aarch64_irq_spx:",
        "stp x0, x1, [sp, #0]; stp x2, x3, [sp, #16]; stp x4, x5, [sp, #32]",
        "stp x6, x7, [sp, #48]; stp x8, x9, [sp, #64]; stp x10, x11, [sp, #80]",
        "stp x12, x13, [sp, #96]; stp x14, x15, [sp, #112]; stp x16, x17, [sp, #128]",
        "stp x18, x29, [sp, #144]; mrs x0, elr_el1; mrs x1, spsr_el1; stp x0, x1, [sp, #160]",
        "mrs x0, fpcr; mrs x1, fpsr; stp x0, x1, [sp, #176]",
        "stp q0, q1, [sp, #192]; stp q2, q3, [sp, #224]; stp q4, q5, [sp, #256]",
        "stp q6, q7, [sp, #288]; stp q8, q9, [sp, #320]; stp q10, q11, [sp, #352]",
        "stp q12, q13, [sp, #384]; stp q14, q15, [sp, #416]; stp q16, q17, [sp, #448]",
        "stp q18, q19, [sp, #480]; stp q20, q21, [sp, #512]; stp q22, q23, [sp, #544]",
        "stp q24, q25, [sp, #576]; stp q26, q27, [sp, #608]; stp q28, q29, [sp, #640]",
        "stp q30, q31, [sp, #672]",
        "bl {irq_handler}",
        "ldp q30, q31, [sp, #672]; ldp q28, q29, [sp, #640]; ldp q26, q27, [sp, #608]",
        "ldp q24, q25, [sp, #576]; ldp q22, q23, [sp, #544]; ldp q20, q21, [sp, #512]",
        "ldp q18, q19, [sp, #480]; ldp q16, q17, [sp, #448]; ldp q14, q15, [sp, #416]",
        "ldp q12, q13, [sp, #384]; ldp q10, q11, [sp, #352]; ldp q8, q9, [sp, #320]",
        "ldp q6, q7, [sp, #288]; ldp q4, q5, [sp, #256]; ldp q2, q3, [sp, #224]",
        "ldp q0, q1, [sp, #192]; msr daifset, #2", // Another interrupt would overwrite the next two.
        "ldp x0, x1, [sp, #176]; msr fpcr, x0; msr fpsr, x1; ldp x0, x1, [sp, #160]; msr elr_el1, x0; msr spsr_el1, x1",
        "ldr x30, [sp, #704]; ldp x18, x29, [sp, #144]; ldp x16, x17, [sp, #128]",
        "ldp x14, x15, [sp, #112]; ldp x12, x13, [sp, #96]; ldp x10, x11, [sp, #80]",
        "ldp x8, x9, [sp, #64]; ldp x6, x7, [sp, #48]; ldp x4, x5, [sp, #32]",
        "ldp x2, x3, [sp, #16]; ldp x0, x1, [sp, #0]",
        "add sp, sp, #720",
        "eret",

        sync_handler = sym fos_aarch64_sync_handler,
        irq_handler = sym fos_aarch64_irq_handler,
    );
}

// SAFETY: SITE-ARM-014: `ap_stubs` defines the label, and only its address is used.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_aarch64_ap_entry: u8;
}

#[allow(unsafe_code)]
pub fn probe_arm_ids() -> RawArmIds {
    let current_el_raw: u64;
    let id_aa64mmfr0_el1: u64;
    let id_aa64mmfr1_el1: u64;
    let id_aa64isar0_el1: u64;
    let id_aa64pfr0_el1: u64;
    let midr_el1: u64;
    // SAFETY: SITE-ARM-015: Reading architectural EL1 ID system registers is read-only and
    // side-effect free.
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) current_el_raw, options(nomem, nostack));
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) id_aa64mmfr0_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) id_aa64mmfr1_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64isar0_el1", out(reg) id_aa64isar0_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) id_aa64pfr0_el1, options(nomem, nostack));
        asm!("mrs {}, midr_el1", out(reg) midr_el1, options(nomem, nostack));
    }
    RawArmIds {
        current_el_raw,
        id_aa64mmfr0_el1,
        id_aa64mmfr1_el1,
        id_aa64isar0_el1,
        id_aa64pfr0_el1,
        midr_el1,
    }
}

#[allow(unsafe_code)]
fn sample_rndr_words() -> Option<[u64; 4]> {
    let mut words = [0u64; 4];
    for slot in &mut words {
        let mut ok = false;
        for _ in 0..16 {
            let val: u64;
            let good: u64;
            // SAFETY: SITE-ARM-016: Called only after `ID_AA64ISAR0_EL1.RNDR >= 1` confirms
            // FEAT_RNG.
            unsafe {
                asm!(
                    "mrs {v}, s3_3_c2_c4_0",
                    "cset {g}, ne",
                    v = out(reg) val,
                    g = out(reg) good,
                    options(nomem, nostack),
                );
            }
            if good != 0 {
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
fn install_el1(
    cfg: &HandoffConfig<'_>,
    heap: (u64, u64),
    ecam: &[Option<fos_frame_pci::Ecam>],
) -> Result<(u64, bool), &'static str> {
    let (text_start, text_end) = (cfg.text_start, cfg.text_end);
    // Mask all EL1 interrupts/exceptions while switching VBAR_EL1 and both roots.
    // SAFETY: SITE-ARM-017: Single-core BSP early bring-up before enabling timer IRQs.
    unsafe {
        asm!("msr daifset, #0xf", "isb", options(nomem, nostack));
    }

    // Enable PAN via architectural system register S3_0_C4_C2_3 (bit 22 = PAN).
    // SAFETY: SITE-ARM-018: `ArmFeatures::check_required` already verified `ID_AA64MMFR1_EL1.PAN
    // >= 1`.
    unsafe {
        let pan_bit: u64 = 1 << 22;
        asm!("msr s3_0_c4_c2_3, {}", "isb", in(reg) pan_bit, options(nomem, nostack));
    }

    let guards = BootStacks::guards(STACKS.get());
    let info_addr = HANDOFF.get() as u64;
    if !cfg.frames.excludes_boot_span(info_addr, BootPages::BYTES) {
        return Err("handoff_frame_overlap");
    }
    let run = cfg.frames.user_run().ok_or("user_run_missing")?;
    let stack_before: u64;

    // SAFETY: SITE-ARM-019: Only the BSP owns the two aligned statics. Initialize the
    // copy under the firmware map. Only a shared borrow survives the switch.
    let (root, entry_root, snapshot) = unsafe {
        let page = &mut *HANDOFF.get();
        page.install(cfg.boot)?;
        let tables = &mut *EARLY_TABLES.get();
        let root = &tables.l0 as *const _ as u64;
        let l2_phys = &tables.l2_ram as *const _ as u64;
        let l3_a_phys = &tables.l3_a as *const _ as u64;
        let l3_b_phys = &tables.l3_b as *const _ as u64;
        tables
            .build_virt_early(
                l2_phys, l3_a_phys, l3_b_phys, text_start, text_end, guards, info_addr,
            )
            .map_err(|_| "early_arm_mmu_build_failed")?;
        let user = user_image(cfg.boot.is_some());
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
            .install_user_image(root, user)
            .map_err(|_| "user_mappings")?;
        threads::guard_stacks(tables, root)?;
        spaces::split_blocks(tables, root, cfg.frames)?;
        // FRM.10: map each PCI window writable. The scan and quiesce touch
        // none that failed to map, and say why.
        for w in ecam.iter().flatten() {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "the scan asks the live tables for each window"
            )]
            let _ = tables.map_device(root, w.base, w.span());
        }
        asm!("mov {}, sp", out(reg) stack_before, options(nomem, nostack, preserves_flags));
        let mapped = |start, len| tables.maps_boot_data(root, start, len);
        let cfg_addr = core::ptr::from_ref(cfg) as u64;
        let cfg_len = core::mem::size_of_val(cfg) as u64;
        let span = (cfg_addr + cfg_len).saturating_sub(stack_before);
        if !mapped(stack_before, span)
            || !BootStacks::check_backing(STACKS.get(), heap, cfg.frames, mapped)
            || !threads::stacks_are_right(cfg.frames, mapped)
            || !mapped(cfg_addr, cfg_len)
            || !cfg.frames.prepare_heap(mapped)
            || !mapped(cfg.attempt.as_ptr() as u64, cfg.attempt.len() as u64)
            || cfg.boot.is_some_and(|input| !input.mapped(mapped))
            || cfg
                .smp
                .as_ref()
                .is_ok_and(|plan| !plan.memory_mapped(mapped))
            || !tables.maps_boot_info(root, info_addr)
            || !tables.holds_run(root, run)
        {
            return Err("handoff_mapping_invalid");
        }
        (root, entry::link(tables, root, cfg)?, &*page)
    };
    threads::call_me(0);
    prepare_el0();

    // Switch TTBR0_EL1 cleanly to our strict W^X tables and enforce SCTLR_EL1.WXN=1, SPAN=0.
    // TTBR1_EL1 gets the entry part, and then the vectors are the ones there.
    // ARMv8 Break-Before-Make: briefly clear SCTLR_EL1.M while running at 1:1 identity PC (zero memory
    // accesses, all operands in registers, DAIF masked) so changing TCR_EL1.T0SZ + TTBR0_EL1 + MAIR_EL1
    // cannot fault against EDK2's old table depth.
    // The same ISB installs CPACR_EL1: FPEN on, and ZEN, SMEN and TTA off, so EL0 has only the
    // vector state `fos_el0_enter` saves, and an SVE or SME instruction traps (`fos-lsuqz`).
    // SAFETY: SITE-ARM-020: The checked root maps text RO+X, the copy RO+NX and the live stack
    // RW+NX. EL1 is compiled for NEON, which FPEN keeps on, and uses neither SVE nor SME.
    let vectors_valid = unsafe {
        let mut sctlr: u64;
        asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
        sctlr |= (1 << 0) | (1 << 2) | (1 << 12) | (1 << 19); // M | C | I | WXN
        sctlr &= !(1 << 23); // Clear SPAN so PAN is preserved on exception entry.
        let sctlr_mmu_off = sctlr & !1u64;
        asm!(
            "msr cpacr_el1, {cpacr}",
            "dsb ishst",
            "msr sctlr_el1, {off}",
            "isb",
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr}",
            "msr ttbr1_el1, {entry}",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            "msr sctlr_el1, {on}",
            "isb",
            "msr vbar_el1, {vbar}",
            "isb",
            cpacr = in(reg) 0b11u64 << 20,
            off = in(reg) sctlr_mmu_off,
            mair = in(reg) MAIR_VALUE,
            tcr = in(reg) TCR_VALUE_4K,
            ttbr = in(reg) root,
            entry = in(reg) entry_root,
            vbar = in(reg) crate::entry::VECTORS,
            on = in(reg) sctlr,
            options(nostack),
        );
        // SAFETY: read back the installed EL1 registers on the BSP. Only
        // inspect our own tables. Never install a probe's invalid vector base.
        let active: u64;
        let installed: u64;
        let stack_after: u64;
        let control: u64;
        asm!("mrs {}, ttbr0_el1", "mrs {}, vbar_el1", "mov {}, sp", "mrs {}, sctlr_el1",
            out(reg) active, out(reg) installed, out(reg) stack_after, out(reg) control, options(nostack));
        let retained = core::hint::black_box(cfg);
        let page = core::hint::black_box(snapshot);
        const MMU_WXN: u64 = 1 | (1 << 19);
        if active != root
            || control & MMU_WXN != MMU_WXN
            || stack_before != stack_after
            || retained.text_start != text_start
            || retained.text_end != text_end
            || !page.matches(retained.boot)
        {
            return Err("handoff_changed_across_ttbr0");
        }
        let candidate = if cfg.probe_unmapped_vectors {
            guards[0]
        } else {
            installed
        };
        installed == crate::entry::VECTORS && entry::is_text(candidate)
    };
    // Whatever the firmware left in the user run never reaches a program.
    with_run(run, |window| window.fill(0)).map_err(|_| "user_run_mapping")?;
    Ok((guards[0], vectors_valid))
}

#[allow(unsafe_code)]
fn install_vbar_el1() {
    // SAFETY: SITE-ARM-021: The entry part begins with the vectors, and TTBR1_EL1 leads to it
    // on every processor that has its MMU on.
    unsafe {
        asm!("msr vbar_el1, {}", "isb", in(reg) crate::entry::VECTORS, options(nomem, nostack));
    }
}

#[allow(unsafe_code)]
fn trigger_brk() {
    // SAFETY: SITE-ARM-022: `VBAR_EL1` Synchronous handler catches `EC=0x3C` and advances
    // `ELR_EL1 += 4`.
    unsafe {
        asm!("brk #0");
    }
}

/// The byte that a probe reads or writes.
enum Probed<'a> {
    /// One of the boot's own pages, by its number: a page of the handoff or a guard.
    Own(usize),
    /// The first of a page of the pool that the caller has for itself.
    Page(&'a AtomicU64),
}

#[allow(unsafe_code)]
fn probe_page<const STORE: bool>(at: Probed<'_>) -> bool {
    let fslot = &PF_FIXUP_FAULT_PC as *const AtomicU64 as u64;
    let rslot = &PF_FIXUP_RECOVER_PC as *const AtomicU64 as u64;
    let recovered: u32;
    let target = match at {
        Probed::Page(word) => word.as_ptr().cast::<u8>(),
        Probed::Own(index) if STORE => {
            let Some(target) = BootPages::probe_target(HANDOFF.get(), index) else {
                return false;
            };
            target
        }
        Probed::Own(index) => {
            let ptr = STACKS.get();
            let Some(&guard) = BootStacks::guards(ptr).get(index) else {
                return false;
            };
            ptr.cast::<u8>().with_addr(guard as usize)
        }
    };
    // SAFETY: SITE-ARM-023: The BSP owns both BootCells with no outstanding borrows.
    // Even a permitted store targets a live byte. One of a pool page is atomic,
    // and nobody else uses it meanwhile. The synchronous handler
    // resumes only the instruction at 2: via eret to 3:.
    unsafe {
        let before = if STORE { target.read_volatile() } else { 0 };
        asm!(
            "adr {fpc}, 2f",
            "adr {rpc}, 3f",
            "str {fpc}, [{fslot}]",
            "str {rpc}, [{rslot}]",
            "dsb ish",
            "mov {rec:w}, {changed:w}",
            "2:",
            ".if {store}",
            "strb {rec:w}, [{addr}]",
            ".else",
            "ldrb {rec:w}, [{addr}]",
            ".endif",
            "mov {rec:w}, #0",
            "b 4f",
            "3:",
            "mov {rec:w}, #1",
            "4:",
            fpc = out(reg) _,
            rpc = out(reg) _,
            fslot = in(reg) fslot,
            rslot = in(reg) rslot,
            addr = in(reg) target,
            changed = in(reg) u32::from(!before),
            store = const STORE as u8,
            rec = out(reg) recovered,
        );
        PF_FIXUP_FAULT_PC.store(0, Ordering::Release);
        PF_FIXUP_RECOVER_PC.store(0, Ordering::Release);
        recovered == 1 && (!STORE || target.read_volatile() == before)
    }
}

#[allow(unsafe_code)]
fn run_gic_and_generic_timer_check(
    res: PlatformResources,
    features: ArmFeatures,
) -> Result<(&'static str, usize, BootTimer), &'static str> {
    let ppi = res.timer_ppi;
    if !(16..32).contains(&ppi) {
        return Err("invalid_timer_ppi");
    }
    TIMER_PPI_ACTIVE.store(ppi, Ordering::Release);

    // Mask IRQs and silence any residual UEFI timer before configuring GIC (`fos-hoi`).
    // SAFETY: SITE-ARM-024: Masking DAIF.I and disabling EL1 physical/virtual timers before GIC
    // init.
    unsafe {
        asm!(
            "msr daifset, #2",
            "msr cntp_ctl_el0, xzr",
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nostack),
        );
    }
    TIMER_IRQ_COUNT.store(0, Ordering::Release);

    let source_name = if res.gic_version == 3 && res.gicr_base != 0 && features.gic_sysregs {
        GIC_ACTIVE_VER.store(3, Ordering::Release);
        // Enable GICv3 Distributor (ARE_NS | EnableGrp1NS).
        let ctlr = mmio_read32(res.gicd_base);
        mmio_write32(res.gicd_base, ctlr | (1 << 4) | (1 << 1));
        GICR_BASE_ACTIVE.store(res.gicr_base, Ordering::Release);
        route_timer_here()?;
        "gicv3_generic_timer"
    } else if res.gic_version == 2 && res.gicc_base != 0 {
        GIC_ACTIVE_VER.store(2, Ordering::Release);
        GICC_BASE_ACTIVE.store(res.gicc_base, Ordering::Release);
        GICD_BASE_ACTIVE.store(res.gicd_base, Ordering::Release);
        mmio_write32(res.gicd_base, 1);
        route_timer_here()?;
        "gicv2_generic_timer"
    } else {
        return Err("unsupported_gic_interface");
    };

    // Read CNTFRQ_EL0 and arm physical timer (~5ms) while IRQ is MASKED!
    let (freq, timer): (u64, BootTimer);
    // SAFETY: SITE-ARM-026: Reading CNTFRQ_EL0 and writing CNTP_TVAL_EL0/CNTP_CTL_EL0 are
    // architectural EL1 ops.
    unsafe {
        asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        timer = BootTimer::from_frequency(freq, fos_frame_api::Provenance::Native)?;
        asm!("msr cntp_tval_el0, {}", in(reg) timer.probe_ticks, options(nomem, nostack));
        let ctl: u64 = 1; // ENABLE=1, IMASK=0
        asm!("msr cntp_ctl_el0, {}", "isb", in(reg) ctl, options(nomem, nostack));
    }

    // Require ISTATUS=1, IMASK=0, ENABLE=1 before allowing handler entry.
    let mut expired = false;
    for _ in 0..20_000_000 {
        let ctl: u64;
        // SAFETY: SITE-ARM-027: Read-only status poll of CNTP_CTL_EL0.
        unsafe {
            asm!("mrs {}, cntp_ctl_el0", out(reg) ctl, options(nomem, nostack));
        }
        if BootTimer::pending(ctl) {
            expired = true;
            break;
        }
        core::hint::spin_loop();
    }
    if TIMER_IRQ_COUNT.load(Ordering::Acquire) != 0 {
        return Err("timer_irq_delivered_while_masked");
    }
    if !expired {
        return Err("generic_timer_not_pending");
    }

    // Now unmask IRQs -> deferred PPI MUST fire immediately!
    // SAFETY: SITE-ARM-028: `VBAR_EL1` IRQ handler acknowledges and disables timer cleanly.
    unsafe {
        asm!("msr daifclr, #2", "isb");
    }
    for _ in 0..10_000_000 {
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) >= 1 {
            break;
        }
        core::hint::spin_loop();
    }
    // SAFETY: SITE-ARM-029: Re-mask IRQs after timer delivery is verified.
    unsafe {
        asm!("msr daifset, #2", "isb", options(nostack));
    }

    let fired = BootTimer::check_irq(0, TIMER_IRQ_COUNT.load(Ordering::Acquire))?;
    EL0_TICK.store(crate::vectors::tick_count(freq), Ordering::Release);
    Ok((source_name, fired, timer))
}

/// Have the interrupt controller deliver the EL1 physical timer to this
/// processor. The distributor, which all share, is on, and so says
/// `GIC_ACTIVE_VER`. Everything here is this processor's own.
#[allow(unsafe_code)]
fn route_timer_here() -> Result<(), &'static str> {
    let ppi = TIMER_PPI_ACTIVE.load(Ordering::Acquire);
    if GIC_ACTIVE_VER.load(Ordering::Acquire) != 3 {
        let gicd = GICD_BASE_ACTIVE.load(Ordering::Acquire);
        let gicc = GICC_BASE_ACTIVE.load(Ordering::Acquire);
        if gicd == 0 || gicc == 0 {
            return Err("unsupported_gic_interface");
        }
        mmio_write32(gicd + 0x0280, 1u32 << ppi); // GICD_ICPENDR0
        mmio_write32(gicd + 0x0380, 1u32 << ppi); // GICD_ICACTIVER0
        mmio_write8(gicd + 0x0400 + u64::from(ppi), 0x80);
        mmio_write32(gicd + 0x0100, 1u32 << ppi);
        mmio_write32(gicc + 0x0004, 0xFF);
        mmio_write32(gicc, 1);
        return Ok(());
    }
    let first = GICR_BASE_ACTIVE.load(Ordering::Acquire);
    let gicr = smp::redistributor(first, smp::own_affinity(mpidr_el1()), mmio_read32)
        .ok_or("redistributor_missing")?;

    // Wake Redistributor (clear ProcessorSleep, wait for ChildrenAsleep == 0).
    let waker_addr = gicr + 0x0014;
    let waker = mmio_read32(waker_addr) & !(1 << 1);
    mmio_write32(waker_addr, waker);
    for _ in 0..1_000_000 {
        if (mmio_read32(waker_addr) & (1 << 2)) == 0 {
            break;
        }
    }
    if mmio_read32(waker_addr) & (1 << 2) != 0 {
        return Err("redistributor_asleep");
    }

    // Configure PPI in Redistributor SGI_base (+0x10000); clear any stale pending/active state.
    let sgi = gicr + 0x1_0000;
    mmio_write32(sgi + 0x0280, 1u32 << ppi); // GICR_ICPENDR0
    mmio_write32(sgi + 0x0380, 1u32 << ppi); // GICR_ICACTIVER0
    let grp0 = mmio_read32(sgi + 0x0080);
    mmio_write32(sgi + 0x0080, grp0 | (1u32 << ppi));
    mmio_write8(sgi + 0x0400 + u64::from(ppi), 0x80);
    mmio_write32(sgi + 0x0100, 1u32 << ppi);

    // Enable GICv3 CPU system register interface.
    // SAFETY: SITE-ARM-025: The boot processor's `features.gic_sysregs` verified
    // `ID_AA64PFR0_EL1.GIC >= 1`, and a GICv3 has one such interface for each
    // processor with a redistributor.
    unsafe {
        let mut sre: u64;
        asm!("mrs {}, s3_0_c12_c12_5", out(reg) sre, options(nomem, nostack));
        sre |= 1;
        asm!("msr s3_0_c12_c12_5, {s}; isb; mrs {s}, s3_0_c12_c12_4; bic {s}, {s}, #2; msr s3_0_c12_c12_4, {s}; isb", s = inout(reg) sre => _, options(nomem, nostack));
        let pmr: u64 = 0xFF;
        asm!("msr s3_0_c4_c6_0, {}", in(reg) pmr, options(nomem, nostack));
        asm!("msr s3_0_c12_c12_3, xzr", options(nomem, nostack)); // ICC_BPR1_EL1 = 0
        let en: u64 = 1;
        asm!("msr s3_0_c12_c12_7, {}", "isb", in(reg) en, options(nomem, nostack));
    }
    Ok(())
}

// The boot processor is the only writer, and its handler does not nest. The timer
// of another one is on only while it is on a thread, and then its interrupt is the
// thread's, or in a check that takes the interrupt itself.
fn record_timer_irq(ctl: u64) {
    let prior = TIMER_IRQ_COUNT.load(Ordering::Relaxed);
    TIMER_IRQ_COUNT.store(BootTimer::next_irq_count(prior, ctl), Ordering::Release);
}

/// Complete `FRM.03` G0 bare-metal bring-up after UEFI `ExitBootServices`.
/// Emits strict `LAB.06` ordered `FOS_BOOT:` markers on PL011 and powers off via PSCI.
pub fn early_bringup(mut cfg: HandoffConfig<'_>, heap: (u64, u64), enter: BspEntry<'_>) -> ! {
    compiler_fence(Ordering::SeqCst);

    // 1. Validate the description before using any address as an MMIO register.
    let (desc_label, resources) = match (cfg.acpi, cfg.dtb) {
        (Some(a), Some(d)) => {
            if !a.agrees_on_essentials(d) {
                emit_marker("handoff", cfg.attempt, "reason=acpi_dtb_mismatch", false);
                psci_system_off();
            }
            ("acpi_and_dtb", a)
        }
        (Some(a), None) => (DiscoverySource::Acpi.as_str(), a),
        (None, Some(d)) => (DiscoverySource::DeviceTree.as_str(), d),
        (None, None) => {
            emit_marker(
                "handoff",
                cfg.attempt,
                "reason=no_platform_description",
                false,
            );
            psci_system_off();
        }
    };

    if !resources.supports_early_mmio() {
        emit_marker(
            "handoff",
            cfg.attempt,
            "reason=invalid_platform_resources",
            false,
        );
        psci_system_off();
    }
    PL011_BASE.store(resources.pl011_base, Ordering::Release);

    // 2. Check required ARMv8.1+ features and requested granule (§§6.6, 6.8).
    let raw_ids = probe_arm_ids();
    let features = ArmFeatures::from_raw(raw_ids);
    if let Err(missing) = features.check_required(cfg.requested_granule) {
        let mut details = MarkerBuf::new();
        details.add(format_args!("missing={}", missing.as_str()));
        emit_marker("handoff", cfg.attempt, details.as_str(), false);
        psci_system_off();
    }
    if features.current_el != 1 {
        emit_marker("handoff", cfg.attempt, "missing=requires_el1", false);
        psci_system_off();
    }
    if cfg.requested_granule != crate::features::GRANULE_4K {
        emit_marker(
            "handoff",
            cfg.attempt,
            "reason=granule_16k_not_implemented_in_g0",
            false,
        );
        psci_system_off();
    }

    // 3. Qualify first-boot entropy sources (§6.8 — zero constant-seed fallback!).
    let mut rndr_words = (!cfg.disable_hw_rng && features.rndr)
        .then(sample_rndr_words)
        .flatten();
    let mut fw = cfg.firmware_seed.take();
    let mut seed = match condition_boot_entropy(fw, rndr_words) {
        Ok(s) => s,
        Err(_) => {
            scrub_raw_entropy(&mut fw, &mut rndr_words);
            emit_marker("handoff", cfg.attempt, "reason=no_entropy_source", false);
            psci_system_off();
        }
    };
    scrub_raw_entropy(&mut fw, &mut rndr_words);
    let _canary_draw = seed.next_u64();
    let sources = seed.provenance().source_count();
    let mut boot_seed = Some(seed.derive_purpose_seed(b"frame.nucleus.csprng.v1"));
    keep_key_seed(seed.derive_purpose_seed(b"frame.el0.pointer_keys.v1"));
    seed.zeroize();

    if !cfg.loader_scratch.retired(cfg.frames) {
        emit_marker("handoff", cfg.attempt, "reason=loader_scratch", false);
        psci_system_off();
    }
    let mut handoff_details = MarkerBuf::new();
    handoff_details.add(format_args!(
        "el={} granule={} desc={} pan=1 lse=1 gic={} entropy_sources={} transfer_wiped=1",
        features.current_el, cfg.requested_granule, desc_label, resources.gic_version, sources,
    ));
    emit_marker("handoff", cfg.attempt, handoff_details.as_str(), true);

    // 4. Enable PAN and load strict W^X EL1 translation tables (`SCTLR_EL1.WXN = 1`, guard unmapped).
    let (guard_addr, vectors_valid) = match install_el1(&cfg, heap, &resources.ecam) {
        Ok(addr) => addr,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            details.add(format_args!("reason={reason}"));
            emit_marker("mmu", cfg.attempt, details.as_str(), false);
            psci_system_off();
        }
    };
    let mut mmu_details = MarkerBuf::new();
    mmu_details.add(format_args!(
        "granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped pl011={:x} gicd={:x} gicr={:x} hvc={} stack_mapped=1 handoff_mapped=1 bootinfo_bytes={} bootinfo_ro=1",
        resources.pl011_base,
        resources.gicd_base,
        resources.gicr_base,
        u8::from(resources.psci_hvc),
        cfg.boot.map_or(0, |b| b.wire.len()),
    ));
    emit_marker("mmu", cfg.attempt, mmu_details.as_str(), true);

    // 5. Trigger real `brk #0` + guard-page Data Abort through our installed `VBAR_EL1` (`fos-hoi`).
    if !vectors_valid {
        emit_marker("trap", cfg.attempt, "reason=vector_mapping_invalid", false);
        psci_system_off();
    }
    BP_COUNT.store(0, Ordering::Release);
    PF_COUNT.store(0, Ordering::Release);

    trigger_brk();
    let bp_hits = BP_COUNT.load(Ordering::Acquire);
    if bp_hits != 1 {
        emit_marker("trap", cfg.attempt, "reason=brk_not_caught", false);
        psci_system_off();
    }

    let pf_recovered = probe_page::<false>(Probed::Own(0));
    let pf_hits = PF_COUNT.load(Ordering::Acquire);
    let pf_far = PF_LAST_FAR.load(Ordering::Acquire);
    let guard_esr = PF_LAST_ESR.load(Ordering::Acquire);
    let pf_dfsc = guard_esr & 0x3f;
    if !pf_recovered || pf_hits != 1 || pf_far != guard_addr || guard_esr & 0x7ff != 7 {
        emit_marker(
            "trap",
            cfg.attempt,
            "reason=translation_fault_not_caught",
            false,
        );
        psci_system_off();
    }

    for index in 0..BootPages::COUNT {
        let addr = HANDOFF.get() as u64 + index as u64 * fos_frame_mm::PAGE;
        if !probe_page::<true>(Probed::Own(index))
            || PF_COUNT.load(Ordering::Acquire) != index + 2
            || !crate::vectors::boot_info_write_fault(
                addr,
                PF_LAST_FAR.load(Ordering::Acquire),
                PF_LAST_ESR.load(Ordering::Acquire),
            )
        {
            emit_marker(
                "trap",
                cfg.attempt,
                "reason=boot_info_fault_mismatch",
                false,
            );
            psci_system_off();
        }
    }
    let info_dfsc = PF_LAST_ESR.load(Ordering::Acquire) & 0x3f;
    let protected = PF_COUNT.load(Ordering::Acquire).saturating_sub(pf_hits);
    let mut trap_details = MarkerBuf::new();
    trap_details.add(format_args!(
        "vectors_mapped=1 brk_ec=0x3c brk_count={bp_hits} abort_ec=0x25 abort_count={pf_hits} dfsc={pf_dfsc} far_matched=1 info_write_fault=1 info_dfsc={info_dfsc} info_unchanged=1 protected={protected}",
    ));
    emit_marker("trap", cfg.attempt, trap_details.as_str(), true);
    component::check(&cfg);
    // 6. Configure GIC + Generic Timer with masked-during-init verification (`fos-hoi`).
    let (source, irqs, timer) = match run_gic_and_generic_timer_check(resources, features) {
        Ok(v) => v,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            details.add(format_args!("reason={reason}"));
            emit_marker("timer", cfg.attempt, details.as_str(), false);
            psci_system_off();
        }
    };
    let mut timer_details = MarkerBuf::new();
    timer_details.add(format_args!(
        "source={source} ppi={} irqs={irqs} deferred_while_masked=1",
        resources.timer_ppi,
    ));
    emit_marker("timer", cfg.attempt, timer_details.as_str(), true);
    check_deadlines(cfg.attempt, timer.frequency_hz);
    threads::measure(timer.frequency_hz);
    // FRM.07: start the other processors the description lists, then run the
    // FRM.04 concurrent SMP frame-allocator check (`fos-gmu0o.8`).
    let started = start_secondaries(&cfg, timer.frequency_hz);
    let joined = emit_smp_and_mm(&cfg, &started, timer.frequency_hz);
    let _ = &started;
    // end smp + mm check

    // FRM.10: list PCI functions, stop DMA and claim the virtio disk, NIC
    // and console before Nucleus runs.
    let (claimed, nic, console) = scan_pci(&cfg, &resources.ecam);

    // Exercise the live pool with the new root active and IRQs masked.
    let mut ready = MarkerBuf::<READY_CAPACITY>::sized();
    let audited = joined.and_then(|()| cfg.frames.check_bootstrap(&mut ready));
    let result = audited.and_then(|()| {
        run_workers(
            &cfg,
            enter,
            timer,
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
    finish(&cfg, resources.psci_hvc, timer.frequency_hz, result.is_ok());
}

/// Each listed processor's report word (`smp::slot`); slot *i* is listed
/// processor *i*.
static AP_REPORTS: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// The last start's generation.
static AP_GENERATION: AtomicU16 = AtomicU16::new(0);
/// The boot processor's own slot.
static BOOT_SLOT: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// The boot record (`smp::Boot`), on a line of its own.
#[repr(C, align(64))]
struct ApBoot([AtomicU64; smp::layout::WORDS]);

static AP_BOOT: ApBoot = ApBoot([const { AtomicU64::new(0) }; smp::layout::WORDS]);

/// A secondary's first Rust, on its own stack with its MMU on, called by the
/// entry with its slot and generation: if its window is open, its affinity
/// swapped into the report word. It returns to the entry, which parks the
/// processor, joined or not.
extern "C" fn fos_aarch64_ap_main(slot: u64, generation: u64) {
    let Some(word) = usize::try_from(slot).ok().and_then(|at| AP_REPORTS.get(at)) else {
        return;
    };
    let generation = generation as u16;
    let open = smp::slot::open(generation);
    if word.load(Ordering::Acquire) != open {
        return;
    }
    let id = smp::own_affinity(mpidr_el1());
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
        ap_joined_work(slot as usize);
    }
}

/// This processor's `MPIDR_EL1`.
#[allow(unsafe_code)]
pub fn mpidr_el1() -> u64 {
    let mpidr: u64;
    // SAFETY: SITE-ARM-038: Reading MPIDR_EL1 at EL1 has no side effect.
    unsafe {
        asm!("mrs {}, mpidr_el1", out(reg) mpidr, options(nomem, nostack, preserves_flags));
    }
    mpidr
}

/// What the start sequence drives here: PSCI, the generic counter and the
/// report words.
struct Secondaries {
    entry: u64,
}

impl smp::Machine for Secondaries {
    #[allow(unsafe_code)]
    fn cpu_on(&mut self, mpidr: u64, context: u64) -> i64 {
        let status: u64;
        // SAFETY: SITE-ARM-039: PSCI CPU_ON over HVC, the conduit the description names
        // (`supports_early_mmio` requires it), powers a listed processor on at
        // the entry in `.text`; PSCI writes no memory of ours. DSB ISH first
        // completes the open word's and the record's stores. SMCCC may
        // clobber x0-x17.
        unsafe {
            asm!(
                "dsb ish",
                "hvc #0",
                inlateout("x0") smp::PSCI_CPU_ON => status,
                in("x1") mpidr,
                in("x2") self.entry,
                in("x3") context,
                clobber_abi("C"),
                options(nostack),
            );
        }
        status as i64
    }

    #[allow(unsafe_code)]
    fn count(&mut self) -> u64 {
        let ticks: u64;
        // SAFETY: SITE-ARM-040: CNTPCT_EL0 is readable at EL1 and reading it has no side effect.
        // The ISB, and no `nomem`, keep the read behind the loop or lock before it.
        unsafe {
            asm!("isb", "mrs {}, cntpct_el0", out(reg) ticks, options(nostack, preserves_flags));
        }
        ticks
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

/// `FRM.07`: start the processors the loader planned for, timing each window
/// on the generic counter at `frequency`. Their stacks were checked mapped
/// before the root switch.
#[allow(unsafe_code)]
fn start_secondaries(
    cfg: &HandoffConfig<'_>,
    frequency: u64,
) -> Result<smp::SmpReport, smp::SmpRefusal> {
    let plan = cfg.smp?;
    let reader = smp::own_affinity(mpidr_el1());
    let entry = &raw const fos_aarch64_ap_entry as u64;
    let mut machine = Secondaries { entry };
    if plan.listed() <= 1 {
        return smp::start(&plan, reader, 0, smp::Wait::reports(0), &mut machine);
    }
    if let Some(own) = plan.ids().iter().position(|&id| id == reader) {
        BOOT_SLOT.store(own, Ordering::Release);
    }
    let generation = AP_GENERATION
        .fetch_add(1, Ordering::Relaxed)
        .wrapping_add(1);
    for report in &AP_REPORTS {
        report.store(0, Ordering::Relaxed);
    }
    AP_ENTRY_FN.store(
        cfg.ap_entry.unwrap_or(fos_aarch64_ap_main) as *const () as u64,
        Ordering::Release,
    );
    let (mair, tcr, ttbr0, ttbr1, sctlr): (u64, u64, u64, u64, u64);
    // SAFETY: SITE-ARM-041: Reads the BSP's own live MAIR_EL1, TCR_EL1, TTBR0_EL1, TTBR1_EL1
    // and SCTLR_EL1, which reading does not change.
    unsafe {
        asm!(
            "mrs {}, mair_el1",
            "mrs {}, tcr_el1",
            "mrs {}, ttbr0_el1",
            "mrs {}, ttbr1_el1",
            "mrs {}, sctlr_el1",
            out(reg) mair,
            out(reg) tcr,
            out(reg) ttbr0,
            out(reg) ttbr1,
            out(reg) sctlr,
            options(nomem, nostack, preserves_flags),
        );
    }
    let boot = plan.boot(mair, tcr, [ttbr0, ttbr1], sctlr)?;
    for (word, value) in AP_BOOT.0.iter().zip(boot.words()) {
        word.store(value, Ordering::Relaxed);
    }
    // SAFETY: SITE-ARM-042: DC CVAC cleans each word of the record, a mapped static, to the
    // point of coherency, where a secondary with its MMU off reads it. DSB
    // ISH completes the cleans before the first CPU_ON.
    unsafe {
        for word in &AP_BOOT.0 {
            let at = core::ptr::from_ref(word) as u64;
            asm!("dc cvac, {}", in(reg) at, options(nostack, preserves_flags));
        }
        asm!("dsb sy", options(nostack, preserves_flags));
    }
    let wait = smp::Wait::reports(frequency);
    smp::start(&plan, reader, generation, wait, &mut machine)
}

#[allow(unsafe_code)]
mod ap_stubs {
    use super::{AP_BOOT, AP_ENTRY_FN};
    use crate::smp::{STACK_SHIFT, layout};
    use core::arch::global_asm;

    // SAFETY: SITE-ARM-043: FRM.07 (`docs/spec/smp.md`): PSCI CPU_ON enters at EL1 with the
    // MMU off, exceptions masked and x0 = generation << 32 | slot. Until the MMU
    // is on, data accesses are Device-nGnRnE, so the record is read from
    // memory, where the BSP cleaned it. Every vector of the secondary's
    // table parks, and so does a slot past the count or a record without a
    // root.
    global_asm!(
        ".text",
        ".balign 2048",
        "fos_aarch64_ap_vectors:",
        ".rept 16",
        ".balign 128",
        "7: wfi",
        "b 7b",
        ".endr",
        ".balign 4",
        ".global fos_aarch64_ap_entry",
        "fos_aarch64_ap_entry:",
        "msr daifset, #0xf",
        "adrp x1, {boot}",
        "add x1, x1, :lo12:{boot}",
        "ldr x2, [x1, #{count}]",
        "mov w3, w0",
        "cmp x3, x2",
        "b.hs 9f",
        "ldr x4, [x1, #{ttbr0}]",
        "cbz x4, 9f",
        "lsr x19, x0, #32",
        "mov x20, x3",
        "ldr x5, [x1, #{mair}]",
        "ldr x6, [x1, #{tcr}]",
        "ldr x7, [x1, #{sctlr}]",
        "ldr x8, [x1, #{stacks}]",
        "ldr x10, [x1, #{ttbr1}]",
        "adr x9, fos_aarch64_ap_vectors",
        "msr vbar_el1, x9",
        "msr mair_el1, x5",
        "msr tcr_el1, x6",
        "msr ttbr0_el1, x4",
        "msr ttbr1_el1, x10",
        "isb",
        "tlbi vmalle1is",
        "dsb ish",
        "isb",
        "msr sctlr_el1, x7; mov x9, #0x300000; msr cpacr_el1, x9; mov x9, #0x400000; msr s3_0_c4_c2_3, x9",
        "isb",
        "add x10, x20, #1",
        "lsl x10, x10, #{shift}",
        "add x10, x8, x10",
        "mov sp, x10",
        "mov x0, x20",
        "mov x1, x19",
        "adrp x11, {entry}; ldr x11, [x11, :lo12:{entry}]; cbz x11, 9f; blr x11",
        "9: wfi",
        "b 9b",
        boot = sym AP_BOOT,
        entry = sym AP_ENTRY_FN,
        count = const layout::COUNT,
        ttbr0 = const layout::TTBR0,
        ttbr1 = const layout::TTBR1,
        mair = const layout::MAIR,
        tcr = const layout::TCR,
        sctlr = const layout::SCTLR,
        stacks = const layout::STACKS,
        shift = const STACK_SHIFT,
    );
}

pub type BspEntry<'a> = &'a mut dyn FnMut(
    &fos_frame_mm::BootFrames,
    &mut dyn FnMut(usize) -> Result<u64, &'static str>,
    &mut dyn core::fmt::Write,
    &mut fos_frame_api::trap::UserEntry<'_>,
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

#[allow(unsafe_code, clippy::too_many_arguments)]
fn run_workers(
    cfg: &HandoffConfig<'_>,
    enter: BspEntry<'_>,
    timer: BootTimer,
    claimed: Claimed,
    nic: Claimed,
    console: Claimed,
    boot_seed: &mut Option<[u8; 32]>,
    out: &mut MarkerBuf<READY_CAPACITY>,
) -> Result<(), &'static str> {
    // The first guard and all protected stores ran in the trap stage.
    if !probe_page::<false>(Probed::Own(1))
        || PF_COUNT.load(Ordering::Acquire) != BootPages::COUNT + 2
        || PF_LAST_FAR.load(Ordering::Acquire) != BootStacks::guards(STACKS.get())[1]
        || PF_LAST_ESR.load(Ordering::Acquire) & 0x7ff != 7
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
            let clock =
                BootTimer::clock(timer.frequency_hz, fos_frame_api::Provenance::Native).ok();
            fos_frame_pci::Lent::new(claim, pages, LoanPort { clock })
        }
        _ => None,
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
    let mut loaded = LoadedRun::over(cfg.frames, timer.frequency_hz, cfg.boot.is_some());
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
            let sp: *mut u8;
            let ordinal: u64;
            // SAFETY: SITE-ARM-030: The BSP owns both stacks, checked RW+NX under the active
            // root. IRQ entry preserves the worker GPRs and grows below its
            // aligned local frame. No Rust borrow or control address is stored
            // across turns. Restore SP and mask interrupts on all exits.
            unsafe {
                asm!(
                    "mov x11, sp",
                    "mov sp, x8",
                    "cbnz x9, 2f",
                    "stp xzr, x10, [sp, #-16]!",
                    "2:",
                    "mov x0, xzr",
                    "ldr x12, [sp, #8]",
                    "cmp x12, x10",
                    "b.ne 5f",
                    "mrs x12, cntfrq_el0",
                    "cmp x12, x14",
                    "b.ne 5f",
                    "msr cntp_tval_el0, x15",
                    "mov x13, #1",
                    "msr cntp_ctl_el0, x13",
                    "isb",
                    "msr daifclr, #2",
                    "isb",
                    "3:",
                    "ldar x12, [x1]",
                    "cmp x12, x2",
                    "b.ne 4f",
                    "subs x3, x3, #1",
                    "b.ne 3b",
                    "4:",
                    "msr daifset, #2",
                    "isb",
                    "ldr x0, [sp]",
                    "add x0, x0, #1",
                    "str x0, [sp]",
                    "5:",
                    "mov x8, sp",
                    "mov sp, x11",
                    inout("x8") base => sp,
                    in("x9") usize::from(context.is_some()), in("x10") id + 1,
                    in("x14") timer.frequency_hz, in("x15") timer.worker_ticks,
                    in("x1") &TIMER_IRQ_COUNT, in("x2") prior, inout("x3") 50_000_000usize => _,
                    out("x0") ordinal, clobber_abi("C"),
                );
            }
            if BootTimer::check_irq(prior, TIMER_IRQ_COUNT.load(Ordering::Acquire)).is_err()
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
        // SAFETY: SITE-ARM-034: The BSP finished every store probe. The reserved pages
        // remain supervisor RO+PXN+UXN under this root for the entire call.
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
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::irq_line(cfg.attempt) {
        pl011_write_str(line.as_str());
    }
    let volume = match (&claimed, lent.as_ref()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.volume().map(|volume| Some((claim, volume))),
    };
    if let Ok(line) = crate::ecam::volume_line(cfg.attempt, volume) {
        pl011_write_str(line.as_str());
    }
    let data = match (&claimed, lent.as_ref()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.data().map(|data| Some((claim, data))),
    };
    if let Ok(line) = crate::ecam::data_line(cfg.attempt, data) {
        pl011_write_str(line.as_str());
    }
    let arp = match (&nic, lent_nic.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.close().map(|arp| Some((claim, arp))),
    };
    if let Ok(line) = crate::ecam::arp_line(cfg.attempt, arp) {
        pl011_write_str(line.as_str());
    }
    let printed = match (&console, lent_console.as_mut()) {
        (Err(_), _) => Err("unclaimed"),
        (Ok(None), _) => Ok(None),
        (Ok(Some(_)), None) => Err("pages_refused"),
        (Ok(Some(claim)), Some(lent)) => lent.close().map(|printed| Some((claim, printed))),
    };
    if let Ok(line) = crate::ecam::printed_line(cfg.attempt, printed) {
        pl011_write_str(line.as_str());
    }
    // Frame reports any killed run (`fos-lbmwn`) before the final run (`fos-jotdz`).
    let mut line = MarkerBuf::new();
    if loaded
        .record
        .write_kill_line(&mut line, "aarch64", cfg.attempt)
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
    let mut line = MarkerBuf::new();
    if loaded
        .record
        .write_line(&mut line, "aarch64", cfg.attempt)
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
    entered?;
    if !loaded.record.complete() {
        return Err("reason=loaded_missing");
    }
    loaded.write_calls(cfg.attempt)?;
    let irqs = TIMER_IRQ_COUNT.load(Ordering::Acquire);
    if irqs != loaded.record.timer_irqs() {
        return Err("reason=worker_irq_count");
    }
    write!(out, " ticks={} guards=2", irqs - 1).map_err(|_| "reason=worker_marker")
}

// Reserve stack, immutable control page and a virtual file window. The file
// window's backing frame stays reserved even when it aliases the bootfs body.
// Access the file window only by virtual address after the root switch.
const USER_DATA_PAGES: u64 = 3;
static USER_DATA: BootCell<[AlignedPage; USER_DATA_PAGES as usize]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; USER_DATA_PAGES as usize]);

// SAFETY: SITE-ARM-031: `user_stubs` defines these labels, and only their addresses are used.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_el0_program: u8;
    static fos_el0_gateway: u8;
    static fos_arm_call_gateway: u8;
    fn fos_el0_refused();
}

fn user_image(boot_file: bool) -> crate::vectors::UserImage {
    crate::vectors::UserImage {
        boot_file,
        program: &raw const fos_el0_program as u64,
        gateway: &raw const fos_el0_gateway as u64,
        stack: USER_DATA.get() as u64,
        info: HANDOFF.get() as u64,
    }
}

#[allow(unsafe_code)]
fn enter_user(
    step: fos_frame_api::trap::UserStep,
    boot_file: bool,
) -> Result<fos_frame_api::trap::UserStop, &'static str> {
    use fos_frame_api::trap::{AddrWidth, Arm64UserContext, UserReturnPlan, UserStep};
    let image = user_image(boot_file);
    let root = EARLY_TABLES.get() as u64;
    let active: u64;
    let trap;
    // SAFETY: SITE-ARM-032: The BSP exclusively owns the immutable translation root. Only
    // trusted linked offsets and the reserved stack reach ERET. The fixed
    // integer program uses no platform, vector or TLS registers. The lower
    // synchronous vector returns through the saved EL1 frame, never an EL0 LR.
    unsafe {
        asm!("mrs {}, ttbr0_el1", out(reg) active, options(nostack));
        if active != root || !(*EARLY_TABLES.get()).maps_user_image(root, image) {
            return Err("reason=user_root");
        }
        if !step.has_valid_grant() {
            return Err("reason=el0_handle");
        }
        let top = image.stack + 4096;
        let (pc, sp, value) = match step {
            UserStep::Isolation => (image.program, top, image.info),
            UserStep::BootFile if !boot_file => return Err("reason=el0_file"),
            UserStep::BootFile => (
                image.program + fos_frame_api::trap::FILE_ENTRY,
                top,
                top + 4096,
            ),
            UserStep::Start { handle } => (image.program + 8, top, handle),
            UserStep::AfterYield { .. } => (
                image.gateway + fos_frame_api::trap::THREAD_YIELD_OFFSET + 4,
                top - 16,
                0,
            ),
            UserStep::AfterDuplicate { handle } => (
                image.gateway + fos_frame_api::trap::HANDLE_DUPLICATE_OFFSET + 4,
                top - 16,
                handle,
            ),
            UserStep::AfterReplace { handle, .. } => (
                image.gateway + fos_frame_api::trap::HANDLE_REPLACE_OFFSET + 4,
                top - 64,
                handle,
            ),
            UserStep::AfterStaleCopy { .. } => (
                image.gateway + fos_frame_api::trap::HANDLE_CLOSE_OFFSET + 4,
                top - 64,
                fos_frame_api::trap::BAD_HANDLE_RESULT,
            ),
            UserStep::AfterDuplicateClose { .. } => (
                image.gateway + fos_frame_api::trap::HANDLE_CLOSE_OFFSET + 4,
                top - 48,
                0,
            ),
            UserStep::AfterClose { .. } => (
                image.gateway + fos_frame_api::trap::HANDLE_CLOSE_OFFSET + 4,
                top - 16,
                0,
            ),
            UserStep::AfterBadHandle => (
                image.gateway + fos_frame_api::trap::HANDLE_CLOSE_OFFSET + 4,
                top - 32,
                fos_frame_api::trap::BAD_HANDLE_RESULT,
            ),
        };
        let context = Arm64UserContext {
            elr_el1: pc,
            sp_el0: sp,
            spsr_el1: 0,
            tpidr_el0: 0,
            x: [0; 31],
        };
        if context.validate(AddrWidth::Bits48) != Ok(UserReturnPlan::Eret) {
            return Err("reason=el0_context");
        }
        let mut regs = [0; 31];
        regs[0] = value;
        // The linked worker uses integer registers only, so it keeps nothing here.
        trap = enter_el0(
            EntryPlan { pc, sp, flags: 0 },
            regs,
            &mut crate::vectors::ThreadState::FRESH.clone(),
        );
        if step == UserStep::AfterBadHandle
            && (*EARLY_TABLES.get()).retire_user_image(root, image).is_ok()
        {
            asm!(
                "dsb ishst; tlbi vmalle1is; dsb ish; isb",
                options(nostack, preserves_flags)
            );
            let s = &mut (*USER_DATA.get())[0].0;
            s.fill(0);
            core::hint::black_box(s);
        }
    }
    if !image.accepts(step, trap) {
        return Err(match step {
            UserStep::Isolation => "reason=el0_isolation",
            UserStep::BootFile => "reason=el0_file",
            UserStep::Start { .. } => "reason=el0_yield",
            UserStep::AfterYield { .. } => "reason=el0_duplicate",
            UserStep::AfterDuplicate { .. } => "reason=el0_replace",
            UserStep::AfterReplace { .. } => "reason=el0_stale_copy",
            UserStep::AfterStaleCopy { .. } => "reason=el0_close_copy",
            UserStep::AfterDuplicateClose { .. } => "reason=el0_close",
            UserStep::AfterClose { .. } => "reason=el0_retry",
            UserStep::AfterBadHandle => "reason=el0_exit",
        });
    }
    Ok(fos_frame_api::trap::UserStop {
        root: active,
        gateway: image.gateway,
        handle: step.handle_operand(trap.value),
        mask: if matches!(step, UserStep::Isolation | UserStep::BootFile) {
            0
        } else {
            trap.mask
        },
        instruction: if matches!(step, UserStep::Isolation | UserStep::BootFile) {
            trap.pc
        } else {
            trap.pc - 4 // UserImage::accepts checked the SVC site.
        },
    })
}

/// Enter EL0 with a checked plan, X0..X30 from `regs` and the rest of the
/// program's state from `thread`, which holds what the program left there
/// afterwards. Return the trap that ended the entry, with every integer
/// register EL0 held then.
#[allow(unsafe_code)]
fn enter_el0(
    plan: EntryPlan,
    regs: [u64; 31],
    thread: &mut crate::vectors::ThreadState,
) -> UserTrap {
    let mut regs = regs;
    let mut trap = UserTrap {
        pc: plan.pc,
        sp: plan.sp,
        value: 0,
        mask: 0,
        far: 0,
        syndrome: 0,
        status: 0,
        regs: [0; 31],
    };
    // Only a program with watchpoints pays for them, before and after.
    let watched = thread.watch().active_mask != 0;
    if watched {
        set_watches(thread.watch());
    }
    // Always all of them, whoever ran here last: what an interrupted entry
    // left in the registers does not count.
    if signs_here() {
        set_keys(thread.keys());
    }
    // SAFETY: SITE-ARM-044: Only a plan `Arm64UserContext::validate` accepted (a linked or
    // loaded entry, a sealed gateway resume, or a tick's) reaches ERET, or the
    // probe's, whose SPSR_EL1 makes ERET stay at EL1 and run nothing.
    // `fos_el0_enter` keeps the buffer's address in its EL1 frame; the lower
    // vector that ends the entry stores X0..X30 there and returns through it,
    // never an EL0 LR. It keeps `thread`'s address the same way and stores
    // TPIDR_EL0, FPCR, FPSR and Q0..Q31 there. Both outlive the call. The C
    // ABI's clobbers cover every vector register; EL1's FPCR and TPIDR_EL0
    // come back from the frame. X7 is the end of this processor's own stack in
    // the entry part, which nothing else uses, and the caller stays on this
    // processor: it is on its boot stack, or on a thread with interrupts masked.
    // On a thread the stack is SP_EL0's, and `fos_el0_enter` gives back both stack
    // pointers and the choice between them. It leaves D, A, I and F masked, as they
    // are whenever the kernel calls this.
    unsafe {
        asm!(
            "bl fos_el0_enter",
            inout("x0") regs.as_mut_ptr() as u64 => trap.value,
            inout("x1") trap.pc,
            inout("x2") trap.sp,
            inout("x3") core::ptr::from_mut(thread) => trap.status,
            inout("x4") plan.flags => trap.syndrome, out("x5") trap.far,
            inout("x7") EntryFrames::top(threads::cpu()) => _, out("x8") trap.mask,
            clobber_abi("C"),
        );
    }
    if watched {
        set_watches(&DebugRegs::empty(false));
    }
    trap.regs = regs;
    trap
}

/// One run behind a block of the loaded window, through Frame's own mapping,
/// for staging, copies and scrubbing. Refused while a loaded program can
/// reach any run: callers hide or retire it first, with the TLB invalidated.
#[allow(unsafe_code)]
fn with_run<R>(run: u64, op: impl FnOnce(&mut [u8]) -> R) -> Result<R, &'static str> {
    // SAFETY: SITE-ARM-045: The shared read of the BSP-owned tables ends at the check. It
    // found the run's one identity block writable and no user table linked,
    // so the whole slice is mapped and EL0 cannot reach it. The pool took the
    // loaded runs out for good and only this function names them, on the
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

/// Clean the staged image's executable pages from the data cache to the
/// point of unification, by Frame's addresses for them, and drop every
/// instruction cache line, so EL0 fetches the code just copied in. The
/// caller still holds the runs.
#[allow(unsafe_code)]
fn sync_staged_code(frames: &LoadedFrames, image: &LoadedImage) {
    let base = LOADED.at(image.entry).base;
    let code = image
        .image_spans()
        .filter(|span| span.access == PageAccess::ReadExecute);
    let pieces = code.flat_map(|span| {
        LoadedWindow::pieces(
            (span.base - base) as usize,
            (span.end() - span.base) as usize,
        )
    });
    // SAFETY: SITE-ARM-046: Cache maintenance by address on the runs, which `with_run` just
    // found mapped at EL1, for the pieces of spans `LOADED.accepts_block`
    // found inside them, then on this PE's instruction cache. No data changes.
    unsafe {
        let ctr: u64;
        asm!("mrs {}, ctr_el0", out(reg) ctr, options(nomem, nostack, preserves_flags));
        let line = 4u64 << ((ctr >> 16) & 0xf);
        for piece in pieces {
            let Some(run) = frames.runs[piece.block] else {
                continue;
            };
            let mut addr = run + piece.within as u64;
            let end = addr + piece.len as u64;
            while addr < end {
                asm!("dc cvau, {}", in(reg) addr, options(nostack, preserves_flags));
                addr += line;
            }
        }
        asm!(
            "dsb ish",
            "ic ialluis",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
    }
}

/// Change the live tables, then invalidate this PE's TLB, so no
/// translation of a page `op` changed survives.
#[allow(unsafe_code)]
fn with_live_tables(
    op: impl FnOnce(&mut EarlyArmTables, u64) -> Result<(), MmuError>,
) -> Result<(), &'static str> {
    let root = EARLY_TABLES.get() as u64;
    // SAFETY: SITE-ARM-047: The BSP exclusively owns the early tables; no reference to
    // them is live across this call. The barriers publish the descriptor
    // writes to the table walker before and after the invalidation.
    unsafe {
        let active: u64;
        asm!("mrs {}, ttbr0_el1", out(reg) active, options(nomem, nostack, preserves_flags));
        if active != root {
            return Err("reason=loaded_root");
        }
        let result = op(&mut *EARLY_TABLES.get(), root);
        asm!(
            "dsb ishst",
            "tlbi vmalle1is",
            "dsb ish",
            "isb",
            options(nostack, preserves_flags)
        );
        result.map_err(|_| "reason=loaded_map")
    }
}

/// Frame's loaded window (`fos-jotdz`) and its zeroed free runs (`fos-1njuo`).
/// User time spans all Linux images on this CPU (`fos-1sq19`).
#[derive(Default)]
struct LoadedRun {
    runs: [Option<u64>; LOADED_BLOCKS],
    staged: Option<LoadedWindow>,
    image: Option<LoadedImage>,
    last: Option<(UserTrap, LoadedStop)>,
    thread: crate::vectors::ThreadState,
    record: LoadedRecord,
    clock: Option<fos_frame_api::time::MonotonicClock>,
    user_ns: u64,
    tick: u64,
    free: [Option<u64>; LOADED_POOL],
    parked: [Option<Parked>; LOADED_SPARES],
    slots: fos_frame_api::trap::LoadedThreads,
    calls: fos_frame_api::trap::LoadedCalls,
    boot_file: bool,
    bootstrap_retired: bool,
    kept: Option<KeptImage>,
    /// How many processors the firmware lists.
    listed: u16,
    timer_hz: u64,
}

impl LoadedRun {
    const ORDER: &'static str = "reason=loaded_order";

    fn step(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        // Handles Native calls, Linux syscalls (FOS-INV-11), PAN UserCopy,
        // and loaded-page retirement/kill without shifting hw.rs unsafe rows.
        //
        //
        self.step_impl(step)
    }

    fn frames(&self) -> Result<LoadedFrames, &'static str> {
        Ok(LoadedFrames {
            runs: self.runs,
            gateway: &raw const fos_arm_call_gateway as u64,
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
            .and_then(|()| crate::vectors::loaded_start(&image).ok_or("reason=loaded_plan"))
            .and_then(|entry| {
                let frames = self.frames()?;
                sync_staged_code(&frames, &image);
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
        self.thread = crate::vectors::ThreadState::fresh(fresh_keys());
        self.enter(&image, plan, regs)
    }

    fn resume(&mut self, call: Option<(u64, u64)>) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((trap, LoadedStop::Call { id, .. })) = self.last else {
            return Err(Self::ORDER);
        };
        let (plan, regs) = match call {
            None if id == THREAD_YIELD_ID => crate::vectors::loaded_resume(&image, &trap),
            Some((v, s)) if id != THREAD_YIELD_ID => {
                crate::vectors::loaded_resume_call(&image, &trap, v, s)
            }
            _ => return Err(Self::ORDER),
        }
        .ok_or("reason=loaded_resume")?;
        self.enter(&image, plan, regs)
    }

    #[allow(unsafe_code)]
    fn enter(
        &mut self,
        image: &LoadedImage,
        plan: EntryPlan,
        regs: [u64; 31],
    ) -> Result<LoadedStop, &'static str> {
        let root = EARLY_TABLES.get() as u64;
        let frames = self.frames()?;
        // SAFETY: SITE-ARM-048: A shared read of the BSP-owned tables; it ends before the
        // exception return.
        if !unsafe { (*EARLY_TABLES.get()).maps_loaded(root, frames, image) } {
            return Err("reason=loaded_root");
        }
        // Until it stops, each way back to EL0 on this processor takes the
        // program's root.
        let root = EarlyArmTables::program_root(root);
        let own_root = entry::program_root(threads::cpu());
        let before = own_root.swap(translation_base(root, PROGRAM_SPACE), Ordering::Relaxed);
        let trap = self.enter_for_a_tick(image, plan, regs);
        own_root.store(before, Ordering::Relaxed);
        let trap = trap?;
        if crate::vectors::met_foreign_page(image, &trap) {
            return Err("reason=loaded_foreign_page");
        }
        let stop = crate::vectors::loaded_stop(image, &trap, root);
        self.last = Some((trap, stop));
        Ok(stop)
    }

    /// Unmap every loaded page, invalidate, then scrub the runs back to the
    /// pool.
    fn retire(&mut self) -> Result<LoadedStop, &'static str> {
        let image = self.image.take().ok_or(Self::ORDER)?;
        let frames = self.frames()?;
        self.last = None;
        self.retire_tables(frames, &image)?;
        self.release()?;
        Ok(LoadedStop::Retired)
    }
}

// SAFETY: Only the lower A64 synchronous and IRQ vectors use this frame. They bring
// SP_EL1 back to it (`hw::entry`). All values consumed by the privileged return, including
// LR, come from the kernel stack or constants. EL0 has exactly two RX pages,
// separately aligned and padded, containing no privileged instructions or data.
// SPSR_EL1 for the entry comes from a checked `EntryPlan`. The IRQ vector
// changes nothing but ESR_EL1 and FAR_EL1, which no other code expects to keep
// across an entry, and goes on as the synchronous one does. So does
// `fos_el0_refused`, which only the handler of an ERET that did not leave EL1
// returns to, with SP and X0..X30 as they were at that ERET.
#[allow(unsafe_code)]
mod user_stubs {
    use crate::vectors::TaskState;
    use core::arch::global_asm;
    use fos_frame_api::mmu::TaskLoss;
    // SAFETY: SITE-ARM-033: See the comment on this module.
    global_asm!(
        ".text",
        ".global fos_el0_enter",
        ".global fos_el0_sync",
        ".global fos_el0_irq",
        "fos_el0_enter:",
        // A kernel thread is on SP_EL0, which the program needs. So the frame below goes on
        // the processor's boot stack. It keeps SP_EL0 and gives it back. The thread cannot
        // move meanwhile: interrupts are masked, and the program's turn ends on this
        // processor.
        "mrs x9, spsel",
        "tbnz x9, #0, 2f",
        "str x30, [sp, #-16]!",
        "msr spsel, #1",
        "bl 2f",
        "msr spsel, #0",
        "ldr x30, [sp], #16",
        "ret",
        "2:",
        "sub sp, sp, #160",
        "stp x18, x19, [sp]",
        "stp x20, x21, [sp, #16]",
        "stp x22, x23, [sp, #32]",
        "stp x24, x25, [sp, #48]",
        "stp x26, x27, [sp, #64]",
        "stp x28, x29, [sp, #80]",
        "mrs x5, sp_el0",
        "mrs x6, tpidr_el0",
        "stp x30, x5, [sp, #96]",
        "stp x6, x0, [sp, #112]", // X0 names X0..X30 to load, and to save at the trap
        // X3 names the `ThreadState` to load, and to save at the trap
        // (`fos-lsuqz`): TPIDR_EL0, FPCR, FPSR, then Q0..Q31 from byte 32.
        "mrs x5, fpcr",
        "stp x5, x3, [sp, #128]",
        "str x1, [sp, #144]", // where the program goes on, for `return_refused`
        "ldp x5, x6, [x3]",
        "msr tpidr_el0, x5",
        "msr fpcr, x6",
        "ldr x5, [x3, #16]",
        "msr fpsr, x5",
        "ldp q0, q1, [x3, #32]",
        "ldp q2, q3, [x3, #64]",
        "ldp q4, q5, [x3, #96]",
        "ldp q6, q7, [x3, #128]",
        "ldp q8, q9, [x3, #160]",
        "ldp q10, q11, [x3, #192]",
        "ldp q12, q13, [x3, #224]",
        "ldp q14, q15, [x3, #256]",
        "ldp q16, q17, [x3, #288]",
        "ldp q18, q19, [x3, #320]",
        "ldp q20, q21, [x3, #352]",
        "ldp q22, q23, [x3, #384]",
        "ldp q24, q25, [x3, #416]",
        "ldp q26, q27, [x3, #448]",
        "ldp q28, q29, [x3, #480]",
        "ldp q30, q31, [x3, #512]",
        "msr sp_el0, x2",
        "msr elr_el1, x1",
        "msr spsr_el1, x4",
        // The last steps are in the entry part, on its stack, whose end is in X7. There
        // the program's root takes the place of the kernel's. The words behind the stack
        // are that root and the stack pointer to come back to. X1 has the stack pointer
        // for there until all other registers are the program's.
        "mov x6, sp",
        "str x6, [x7, #{kernel_sp}]",
        "ldp x5, x6, [x0]",
        "sub x1, x7, #16",
        "stp x5, x6, [x1]",
        "ldr x2, [x0, #16]",
        "ldp x3, x4, [x0, #24]",
        "ldp x5, x6, [x0, #40]",
        "ldp x7, x8, [x0, #56]",
        "ldp x9, x10, [x0, #72]",
        "ldp x11, x12, [x0, #88]",
        "ldp x13, x14, [x0, #104]",
        "ldp x15, x16, [x0, #120]",
        "ldp x17, x18, [x0, #136]",
        "ldp x19, x20, [x0, #152]",
        "ldp x21, x22, [x0, #168]",
        "ldp x23, x24, [x0, #184]",
        "ldp x25, x26, [x0, #200]",
        "ldp x27, x28, [x0, #216]",
        "ldp x29, x30, [x0, #232]",
        "mov x0, x1",
        "orr x1, xzr, #0xffffff8000000000",
        "add x1, x1, #2048",
        "br x1", // `entry::LEAVE`
        // ERET refused to leave EL1 (`fos-10ij`). The handler comes here with
        // the entry's frame on the stack and X0..X30 as they were.
        ".global fos_el0_refused",
        "fos_el0_refused:",
        "stp x0, x1, [sp, #-16]!",
        "ldr x0, [sp, #160]",
        "msr elr_el1, x0",
        "mov x0, #{refused}",
        "b 1f",
        // The end of a Linux program's turn (`fos-3k4gv`). The entry part has put X0 and
        // X1 on this stack, above the entry's frame.
        "fos_el0_irq:",
        "mov x0, #{tick}",
        "1:",
        "msr esr_el1, x0",
        "msr far_el1, xzr",
        "fos_el0_sync:",
        // Save X0..X30 in order (`fos-jotdz`), then restore X0 and X1.
        "ldr x0, [sp, #136]",
        "stp x2, x3, [x0, #16]",
        "stp x4, x5, [x0, #32]",
        "stp x6, x7, [x0, #48]",
        "stp x8, x9, [x0, #64]",
        "stp x10, x11, [x0, #80]",
        "stp x12, x13, [x0, #96]",
        "stp x14, x15, [x0, #112]",
        "stp x16, x17, [x0, #128]",
        "stp x18, x19, [x0, #144]",
        "stp x20, x21, [x0, #160]",
        "stp x22, x23, [x0, #176]",
        "stp x24, x25, [x0, #192]",
        "stp x26, x27, [x0, #208]",
        "stp x28, x29, [x0, #224]",
        "str x30, [x0, #240]",
        "ldp x2, x3, [sp], #16",
        "stp x2, x3, [x0]",
        "mov x0, x2",
        "mov x1, x3",
        "mov x8, x1", // preserve the rights operand before reading ELR
        "mrs x1, elr_el1",
        "mrs x2, sp_el0",
        "mrs x3, spsr_el1",
        "mrs x4, esr_el1",
        "mrs x5, far_el1",
        "ldp x9, x6, [sp, #128]",
        "mrs x7, tpidr_el0",
        "mrs x10, fpcr",
        "stp x7, x10, [x6]",
        "mrs x7, fpsr",
        "str x7, [x6, #16]",
        "stp q0, q1, [x6, #32]",
        "stp q2, q3, [x6, #64]",
        "stp q4, q5, [x6, #96]",
        "stp q6, q7, [x6, #128]",
        "stp q8, q9, [x6, #160]",
        "stp q10, q11, [x6, #192]",
        "stp q12, q13, [x6, #224]",
        "stp q14, q15, [x6, #256]",
        "stp q16, q17, [x6, #288]",
        "stp q18, q19, [x6, #320]",
        "stp q20, q21, [x6, #352]",
        "stp q22, q23, [x6, #384]",
        "stp q24, q25, [x6, #416]",
        "stp q26, q27, [x6, #448]",
        "stp q28, q29, [x6, #480]",
        "stp q30, q31, [x6, #512]",
        "msr fpcr, x9",
        "ldp x18, x19, [sp]",
        "ldp x20, x21, [sp, #16]",
        "ldp x22, x23, [sp, #32]",
        "ldp x24, x25, [sp, #48]",
        "ldp x26, x27, [sp, #64]",
        "ldp x28, x29, [sp, #80]",
        "ldp x30, x6, [sp, #96]",
        "ldr x7, [sp, #112]",
        "add sp, sp, #160",
        "msr sp_el0, x6",
        "msr tpidr_el0, x7",
        "msr elr_el1, x30",
        "mov x6, #0x3c5",
        "movk x6, #0x40, lsl #16", // EL1h, DAIF masked, PAN set
        "msr spsr_el1, x6",
        "eret",
        ".balign 4096",
        ".global fos_el0_program",
        "fos_el0_program:",
        "ldr x0, [x0]", // isolated read of the privileged handoff must abort
        "brk #1",
        "ldr x1, [sp]", // initial SP is the control-page base
        "cbnz x1, 2f",
        "mov x1, x0", // initial mailbox handle
        "mov x0, #42",
        "stp x0, x1, [sp, #-16]!",
        "mov x1, xzr",
        "b fos_el0_yield",
        "fos_el0_continuation:",
        "cbnz x0, 2f",
        "ldp x1, x0, [sp]",
        "cmp x1, #42",
        "b.ne 2f",
        "mov x1, #{read_mask}",
        "b fos_el0_duplicate",
        "fos_el0_duplicate_continuation:",
        "cbnz x1, 2f",
        "mov x2, #44",
        "stp x2, x0, [sp, #-48]!",
        "b fos_el0_replace", // X0 is the copy, X1 requests no rights
        "fos_el0_close_continuation:",
        "cbnz x0, 4f",
        "ldr x2, [sp]",
        "cmp x2, #41",
        "b.ne 8f",
        "add sp, sp, #32",
        "ldp x2, x0, [sp]",
        "cmp x2, #42",
        "b.ne 2f",
        "b fos_el0_close",
        "8:",
        "ldp x2, x0, [sp]",
        "cmp x2, #42", // success on the stale retry is fatal
        "b.ne 2f",
        "mov x2, #43",
        "str x2, [sp, #-16]!",
        "b fos_el0_close",
        "4:",
        "mov x1, #16",
        "movk x1, #1, lsl #32",
        "cmp x0, x1",
        "b.ne 2f",
        "ldr x1, [sp]",
        "cmp x1, #44",
        "b.eq 9f",
        "cmp x1, #43",
        "b.ne 2f",
        "add sp, sp, #32",
        "mov x0, xzr",
        "mov x1, xzr",
        "b fos_el0_exit",
        "2:",
        "brk #2",
        // Read every file byte before trying the forbidden store.
        ".balign 256, 0",
        "adr x1, 7f",
        "mov x2, #0",
        "5:",
        "ldrb w3, [x0, x2]",
        "ldrb w4, [x1, x2]",
        "cmp w3, w4",
        "b.ne 2b",
        "add x2, x2, #1",
        "cmp x2, #28",
        "b.ne 5b",
        "b 6f",
        ".balign 64, 0",
        "6:",
        "strb wzr, [x0]",
        "brk #3",
        "7:",
        ".ascii \"NAME=FrankenOS\\nID=frankenos\\n\"",
        "fos_el0_replace_continuation:",
        "cbnz x1, 2b",
        "ldr x2, [sp, #8]",
        "cmp x0, x2",
        "b.eq 2b",
        "str x0, [sp, #8]", // preserve the successor across the stale close
        "mov x0, x2",
        "b fos_el0_close",
        "9:",
        "ldr x0, [sp, #8]",
        "add sp, sp, #16",
        "mov x2, #41",
        "str x2, [sp]",
        "mov x1, xzr",
        "b fos_el0_close",
        ".balign 4096, 0",
        ".global fos_el0_gateway",
        "fos_el0_gateway:",
        ".space {close_offset}, 0",
        "fos_el0_close:",
        "svc #0",
        "b fos_el0_close_continuation",
        ".space {duplicate_gap}, 0",
        "fos_el0_duplicate:",
        "svc #0",
        "b fos_el0_duplicate_continuation",
        ".space {replace_gap}, 0",
        "fos_el0_replace:",
        "svc #0",
        "b fos_el0_replace_continuation",
        ".space {exit_gap}, 0",
        "fos_el0_exit:",
        "svc #0", // thread_exit
        "brk #3",
        ".space {padding}, 0",
        "fos_el0_yield:",
        "svc #0", // thread_yield
        "b fos_el0_continuation",
        ".balign 4096, 0",
        // The loaded program's call gateway (`fos-jotdz`): call and return.
        ".global fos_arm_call_gateway",
        "fos_arm_call_gateway:",
        "svc #0\nret\n.space 8, 0\nsvc #0\nret\n.space 8, 0",
        "svc #0\nret\n.space 8, 0\nsvc #0\nret\n.space 8, 0",
        "svc #0\nret\n.space 8, 0\nsvc #0\nret\n.space 8, 0",
        "svc #0\nret\n.space 8, 0\n.space 32, 0",
        "svc #0\nbrk #3\n.space 8, 0",
        "svc #0\nret\n.space 8, 0\n.space 48, 0",
        "svc #0\nret\n.space 8, 0\nsvc #0\nret\n.space 8, 0\nsvc #0\nret\n.balign 4096, 0",
        // The page of the two tasks that move between processors (`fos-zpsb`).
        // `vectors::TaskState` says what their registers hold and where the
        // parts of the page are. X1, X2 and V0 are scratch.
        ".global fos_el0_tasks",
        "fos_el0_tasks:",
        "mrs x1, tpidr_el0",
        "ldr x2, [x1, #{watched}]", // the task's watchpoint stops it here
        "brk #{watchpoint}",
        ".balign {task_loop}, 0",
        "3:",
        "mrs x1, tpidr_el0",
        "ldr x2, [x1]",
        "cmp x2, x30",
        "b.ne 4f",
        // What the task's keys make of X30 and TPIDR_EL0 (`fos-vggb`). Each
        // key signs the address with the last result, and the generic key takes
        // that into the next one. X29 has bit 0 set where there are no keys.
        "tbnz x29, #0, 8f",
        "mov x1, x30",
        ".irp sign,0xdac10022,0xdac10422,0xdac10822,0xdac10c22", // PACIA, PACIB, PACDA and PACDB X2, X1
        "mrs x2, tpidr_el0",
        ".inst \\sign",
        ".inst 0x9ac13041", // PACGA X1, X2, X1
        ".endr",
        "cmp x1, x29",
        "b.ne 7f",
        "8: mrs x1, tpidr_el0",
        "ldr x2, [x1, #{other_watched}]",
        "ldr x2, [x2]", // the other task's watched word
        "mov x1, x0",
        ".irp r,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x19,x20,x21,x22,x23,x24,x25,x26,x27,x28",
        "add x1, x1, #{step}, lsl #12",
        "cmp \\r, x1",
        "b.ne 5f",
        ".endr",
        "add x1, x1, #{step}, lsl #12",
        "mov x2, sp",
        "cmp x2, x1",
        "b.ne 5f",
        ".irp k,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "add x1, x1, #{step}, lsl #12",
        "mov x2, v\\k\\().d[0]",
        "cmp x2, x1",
        "b.ne 6f",
        "add x1, x1, #{step}, lsl #12",
        "mov x2, v\\k\\().d[1]",
        "cmp x2, x1",
        "b.ne 6f",
        ".endr",
        ".irp r,x0,x3,x4,x5,x6,x7,x8,x9,x10,x11,x12,x13,x14,x15,x16,x17,x18,x19,x20,x21,x22,x23,x24,x25,x26,x27,x28,sp",
        "add \\r, \\r, #1",
        ".endr",
        "mov x2, #1",
        "dup v0.2d, x2",
        ".irp k,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31",
        "add v\\k\\().2d, v\\k\\().2d, v0.2d",
        ".endr",
        "b 3b",
        // Each check that fails names what the task lost.
        "4: brk #{thread_pointer}",
        "5: brk #{integer}",
        "6: brk #{vector}",
        "7: brk #{keys}", // X1 says what they make
        // A program that makes a call from its own page (`fos-91zi`).
        ".global fos_el0_task_calls",
        "fos_el0_task_calls: svc #0",
        ".global fos_el0_task_called",
        "fos_el0_task_called: brk #{keys}",
        ".balign {task_words}, 0",
        ".global fos_el0_task_words",
        "fos_el0_task_words:",
        ".quad {word0}, 0, {watched1}",
        ".balign {task_words_bytes}, 0",
        ".quad {word1}, 0, {watched0}",
        ".balign 4096, 0",
        watched = const TaskState::WATCHED,
        other_watched = const TaskState::WATCHED + 8,
        task_loop = const TaskState::LOOP,
        task_words = const TaskState::WORDS,
        task_words_bytes = const TaskState::WORDS_BYTES,
        step = const TaskState::STEP >> 12,
        word0 = const TaskState::WORD[0],
        word1 = const TaskState::WORD[1],
        watched0 = const TaskState::words(0) + TaskState::WATCHED,
        watched1 = const TaskState::words(1) + TaskState::WATCHED,
        watchpoint = const TaskLoss::Watchpoint as u32,
        thread_pointer = const TaskLoss::ThreadPointer as u32,
        integer = const TaskLoss::Integer as u32,
        vector = const TaskLoss::Vector as u32,
        keys = const TaskLoss::Keys as u32,
        tick = const crate::vectors::TICK_SYNDROME,
        refused = const crate::vectors::REFUSED_RETURN,
        kernel_sp = const core::mem::offset_of!(crate::entry::EntryFrames, kernel_sp)
            - core::mem::offset_of!(crate::entry::EntryFrames, program_root),
        close_offset = const fos_frame_api::trap::HANDLE_CLOSE_OFFSET,
        // call gateway shares close_offset/duplicate_gap/replace_gap/exit_gap above.
        read_mask = const fos_frame_api::trap::MAILBOX_READ_MASK,
        duplicate_gap = const fos_frame_api::trap::HANDLE_DUPLICATE_OFFSET - fos_frame_api::trap::HANDLE_CLOSE_OFFSET - 8,
        replace_gap = const fos_frame_api::trap::HANDLE_REPLACE_OFFSET - fos_frame_api::trap::HANDLE_DUPLICATE_OFFSET - 8,
        exit_gap = const fos_frame_api::trap::THREAD_EXIT_OFFSET - fos_frame_api::trap::HANDLE_REPLACE_OFFSET - 8,
        padding = const fos_frame_api::trap::THREAD_YIELD_OFFSET - fos_frame_api::trap::THREAD_EXIT_OFFSET - 8,
    );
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
    clock: Option<fos_frame_api::time::MonotonicClock>,
}

impl fos_frame_pci::Port for LoanPort {
    fn now(&mut self) -> Option<u64> {
        let count = smp::Machine::count(&mut Secondaries { entry: 0 });
        Some(self.clock.as_mut()?.sample(0, count).ok()?.ns)
    }

    #[allow(unsafe_code)]
    fn register(&mut self, va: u64, len: u8, store: Option<u32>) -> u32 {
        // SAFETY: SITE-ARM-036: A loan passes `len` bytes (1, 2 or 4) aligned to their
        // size, inside a memory BAR `ecam::claim` mapped Device-nGnRnE in
        // this root (identity or the remap gigabyte) for the loan's function,
        // or at a configuration dword of it inside its ECAM window, which `scan`
        // checked is mapped Device-nGnRnE. Neither holds RAM or a Rust
        // object. One volatile access of that width is one single-copy
        // atomic device access. `dmb oshst` first makes every earlier store
        // to the lent pages visible to the device before a register store.
        unsafe {
            if store.is_some() {
                asm!("dmb oshst", options(nostack, preserves_flags));
            }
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
    fn page(&mut self, va: u64, access: fos_frame_pci::PageAccess<'_>) {
        use fos_frame_pci::PageAccess;
        let at = core::ptr::with_exposed_provenance_mut::<u8>(va as usize);
        // SAFETY: SITE-ARM-037: A loan passes an access inside one of its own pages,
        // `DISK_PAGES` for the disk, `NIC_PAGES` for the network function or
        // `CONSOLE_PAGES` for the console,
        // which only that loan names: identity-mapped RW, never executable,
        // normal write-back RAM in the image, with no Rust reference to it.
        // The device may write the bytes at any time, so each is copied by
        // one volatile access; a `u16` is aligned. `dmb oshst` before a
        // release store orders every earlier store before it for the device;
        // `dmb oshld` after an acquire load orders every later access after
        // it.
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
                    asm!("dmb oshst", options(nostack, preserves_flags));
                    at.cast::<u16>().write_volatile(value.to_le());
                }
                PageAccess::Acquire(out) => {
                    *out = u16::from_le(at.cast::<u16>().read_volatile());
                    asm!("dmb oshld", options(nostack, preserves_flags));
                }
            }
        }
    }
}

#[allow(unsafe_code)]
fn scan_pci(
    cfg: &HandoffConfig<'_>,
    windows: &[Option<fos_frame_pci::Ecam>],
) -> (Claimed, Claimed, Claimed) {
    let found = |ecam: &fos_frame_pci::Ecam, p: &fos_frame_pci::Present| {
        if let Ok(line) = crate::ecam::function_line(cfg.attempt, ecam, p) {
            pl011_write_str(line.as_str());
        }
    };
    let (root, mair): (u64, u64);
    // SAFETY: SITE-ARM-035: Reading TTBR0_EL1 and MAIR_EL1 has no side effects. `scan` and
    // `quiesce` touch ECAM only after the root they name maps every byte of
    // every window as writable Device-nGnRnE memory, and attribute 0 is
    // Device-nGnRnE. `scan` reads aligned dwords at offsets 0, 8 and 0xC of
    // a function's page inside its window, which changes no device state.
    // `quiesce` also writes, only to the command dword of a function that
    // read present: bus mastering clear and every other command bit as read,
    // the status half as zeros, which clears nothing. Device-nGnRnE keeps
    // the readback behind the write. No DMA has been set up, so stopping bus
    // mastering ends nothing Frame relies on. `claim` runs only once every
    // function is quiet, once each for the first virtio-blk function, the
    // first virtio-net function and the first virtio-console. Each time it
    // writes that function's BAR dwords with decoding off, restoring each,
    // then sets memory decoding in its command dword and reads its first 256
    // configuration bytes as aligned dwords, clearing decoding again if their
    // capabilities are refused.
    // Its table writes fill only invalid entries of this bundle's L1,
    // device and remap directories, so no cached translation changes and the
    // image and stacks stay as mapped; DSB ISHST and ISB make them visible to
    // the walker before anything reaches a BAR. Nothing reaches one here.
    let (result, quiet, claimed, nic, console, nvme) = unsafe {
        asm!("mrs {}, ttbr0_el1", "mrs {}, mair_el1", out(reg) root, out(reg) mair, options(nomem, nostack, preserves_flags));
        let root = root & crate::mmu::ADDR_MASK_4K;
        let read = |addr: u64| core::ptr::read_volatile(addr as *const u32);
        let write = |addr: u64, value: u32| core::ptr::write_volatile(addr as *mut u32, value);
        let tables = &*EARLY_TABLES.get();
        let result = crate::ecam::scan(windows, tables, root, mair, read, found);
        let quiet = crate::ecam::quiesce(windows, tables, root, mair, read, write);
        let tables = &mut *EARLY_TABLES.get();
        let (blk, net) = (&fos_frame_pci::VIRTIO_BLK, &fos_frame_pci::VIRTIO_NET);
        let con = &fos_frame_pci::VIRTIO_CONSOLE;
        let claimed = crate::ecam::claim(quiet, windows, tables, root, mair, blk, read, write);
        let nic = crate::ecam::claim(quiet, windows, tables, root, mair, net, read, write);
        let console = crate::ecam::claim(quiet, windows, tables, root, mair, con, read, write);
        let nvme = crate::ecam::claim_nvme(quiet, windows, tables, root, mair, read, write);
        asm!("dsb ishst", "isb", options(nostack, preserves_flags));
        (result, quiet, claimed, nic, console, nvme)
    };
    let count = windows.iter().flatten().count();
    if let Ok(line) = crate::ecam::inventory_line(cfg.attempt, count, result) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::quiesce_line(cfg.attempt, quiet) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::claim_line(
        cfg.attempt,
        claimed.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::caps_line(
        cfg.attempt,
        claimed.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::nic_line(
        cfg.attempt,
        nic.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::caps_line(
        cfg.attempt,
        nic.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::console_line(
        cfg.attempt,
        console.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    if let Ok(line) = crate::ecam::caps_line(
        cfg.attempt,
        console.as_ref().map(Option::as_ref).map_err(|e| *e),
    ) {
        pl011_write_str(line.as_str());
    }
    probe_nvme_if_present(cfg.attempt, nvme);
    (claimed, nic, console)
}

/// The `ready` record, in its own larger buffer (fos-a5cnf), as are its
/// details (about 337 bytes with the lab TCP and HTTP results). Kept last in
/// the file so the unsafe ledger's line numbers stay put.
fn emit_ready(attempt: &str, details: &str, ok: bool) {
    if let Ok(line) = ready_line(attempt, details, ok) {
        pl011_write_str(line.as_str());
    }
}

impl LoadedRun {
    fn step_impl(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::ReadUser { va, dst } => self.read_user(va, dst),
            LoadedStep::WriteUser { va, src } => self.write_user(va, src),
            LoadedStep::SetThreadPointer(_) => Err(Self::ORDER),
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

    fn resume_linux(&mut self, ret: u64) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((
            trap,
            stop @ LoadedStop::LinuxSyscall {
                exit_status: None, ..
            },
        )) = self.last
        else {
            return Err(Self::ORDER);
        };
        let (plan, regs) =
            crate::vectors::loaded_resume_linux(&stop, &trap, ret).ok_or("reason=loaded_resume")?;
        self.enter(&image, plan, regs)
    }

    fn finish(
        &mut self,
        step: LoadedStep<'_>,
        stop: LoadedStop,
    ) -> Result<LoadedStop, &'static str> {
        self.calls.finish(&mut self.record, step, stop)?;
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

    /// Copy through Frame's own mapping, so PAN stays enforced and no frame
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

/// Five dedicated 4 KiB DMA pages for the strictly read-only PCIe NVMe bring-up probe
/// (ASQ, ACQ, IOSQ1, IOCQ1, and 4 KiB PRP1 buffer).
static NVME_PAGES: BootCell<[AlignedPage; fos_frame_pci::nvme::NVME_PAGES]> =
    BootCell::new([const { AlignedPage([0; 4096]) }; fos_frame_pci::nvme::NVME_PAGES]);

/// When a PCIe NVMe controller (`class == 0x010802`) is present, execute the pure-safe
/// read-only Identify + multi-LBA GPT/ESP/ext4 probe, confirm controller shutdown/disable
/// and `BUS_MASTER = 0` on the endpoint and any verified upstream PCIe bridges, and emit
/// `FOS_NVME:probe` and `FOS_NVME:gpt`. Emits nothing when no NVMe controller exists.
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
                pl011_write_str(line.as_str());
            }
            if let Ok(probe) = outcome {
                if let Ok(line) = crate::ecam::nvme_gpt_line(attempt, &nc.claim, probe.gpt) {
                    pl011_write_str(line.as_str());
                }
                if let Some(fs) = probe.fs
                    && let Ok(line) = crate::ecam::nvme_fs_line(attempt, &nc.claim, fs)
                {
                    pl011_write_str(line.as_str());
                }
            }
        }
        Err(crate::ecam::ScanError::Claim(err))
            if !matches!(err, fos_frame_pci::ClaimError::Full(_)) =>
        {
            if let Ok(line) = crate::ecam::nvme_claim_fail_line(attempt, err.reason()) {
                pl011_write_str(line.as_str());
            }
        }
        Ok(None) | Err(_) => {}
    }
}

/// Scrub raw firmware and hardware RNG inputs immediately after conditioning (`fos-4954o`).
fn scrub_raw_entropy(fw: &mut Option<[u8; 32]>, rndr: &mut Option<[u64; 4]>) {
    if let Some(buf) = fw.as_mut() {
        crate::entropy::scrub_transfer_buffer(buf);
    }
    *fw = None;
    if let Some(words) = rndr.as_mut() {
        words.fill(0);
        core::hint::black_box(words);
    }
    *rndr = None;
    compiler_fence(Ordering::SeqCst);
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
    thread: crate::vectors::ThreadState,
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

impl LoadedRun {
    /// `frequency` is that of the generic counter, which is the clock. Every
    /// run starts all zero: a program's blocks take runs from the pool as
    /// they are, so no run may hold what firmware left in it. A run that
    /// cannot be scrubbed is no run.
    fn over(frames: &fos_frame_mm::BootFrames, frequency: u64, boot_file: bool) -> Self {
        let mut free = [None; LOADED_POOL];
        let runs = core::iter::once(frames.user_run()).chain(frames.spare_runs());
        for (slot, run) in free.iter_mut().zip(runs) {
            *slot = run.filter(|&run| Self::scrub(run).is_ok());
        }
        Self {
            free,
            clock: BootTimer::clock(frequency, fos_frame_api::Provenance::Native).ok(),
            tick: crate::vectors::tick_count(frequency),
            boot_file,
            timer_hz: frequency,
            ..Self::default()
        }
    }

    /// Enter EL0 with the Linux tick, or untimed for a native program (`fos-3k4gv`).
    fn enter_for_a_tick(
        &mut self,
        image: &LoadedImage,
        plan: EntryPlan,
        regs: [u64; 31],
    ) -> Result<UserTrap, &'static str> {
        if !image.is_linux() {
            return Ok(finish_el0_tick(enter_el0(plan, regs, &mut self.thread)));
        }
        let before = self.now()?;
        set_tick(Some(self.tick));
        let trap = finish_el0_tick(enter_el0(plan, regs, &mut self.thread));
        set_tick(None);
        self.user_ns = fos_frame_api::time::loaded_user_ns(self.user_ns, before, self.now()?)?;
        Ok(trap)
    }

    /// Go on after a tick exactly where it found the program.
    fn after_tick(&mut self) -> Result<LoadedStop, &'static str> {
        let image = self.image.ok_or(Self::ORDER)?;
        let Some((trap, LoadedStop::Tick)) = self.last else {
            return Err(Self::ORDER);
        };
        let (plan, regs) =
            crate::vectors::loaded_after_tick(&image, &trap).ok_or("reason=loaded_resume")?;
        let stop = self.enter(&image, plan, regs)?;
        self.finish(LoadedStep::AfterTick, stop)
    }

    fn now(&mut self) -> Result<u64, &'static str> {
        let clock = self.clock.as_mut().ok_or("reason=no_clock")?;
        let count = smp::Machine::count(&mut Secondaries { entry: 0 });
        let time = clock.sample(0, count);
        Ok(time.map_err(TimeError::loaded_clock_reason)?.ns)
    }

    fn step_window(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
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
            if !stack.is_multiple_of(16) || room.is_none() {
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
        into: [Option<u64>; LOADED_BLOCKS],
    ) -> Result<Option<[Option<u64>; LOADED_BLOCKS]>, &'static str> {
        self.copy_out_impl(into)
        // Delegated below `set_tick` so ledgered unsafe line numbers stay fixed.
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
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
        self.accept_impl(image, staged_window)
        // Delegated below `set_tick` so ledgered unsafe line numbers stay fixed.
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
        //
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
                self.retire_tables(frames, &image)?;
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
        self.thread = crate::vectors::ThreadState::FRESH;
        self.record = LoadedRecord::beside(self.parked.iter().any(Option::is_some));
        if let Some(program) = incoming {
            // A fork or a share wrote these runs' code as data.
            self.runs = program.runs;
            let frames = self.frames()?;
            sync_staged_code(&frames, &program.image);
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

/// Have the EL1 physical timer interrupt EL0 in `ticks` of the counter, or turn
/// it off. Its line is a level: off, it asks for nothing. It goes off before the
/// count is written, so a zero count never meets an old enable and pulses it.
#[allow(unsafe_code)]
fn set_tick(ticks: Option<u64>) {
    // SAFETY: SITE-ARM-049: Writes CNTP_TVAL_EL0 and CNTP_CTL_EL0 at EL1. The boot's own timer
    // checks arm the timer themselves each time and leave it off, and IRQs are
    // masked outside those, so nothing else is using it.
    unsafe {
        asm!("msr cntp_ctl_el0, xzr", "msr cntp_tval_el0, {}", "msr cntp_ctl_el0, {}", "isb",
            in(reg) ticks.unwrap_or(0), in(reg) u64::from(ticks.is_some()),
            options(nomem, nostack, preserves_flags));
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
        // and keeps it until the program ends (`fos-1njuo`). It holds no code.
        let blocks = to.blocks(LOADED);
        if !image.becomes(to) || !LOADED.holds(to) || !self.can_back(blocks, &self.runs) {
            self.image = Some(image);
            return Ok(LoadedStop::MemoryDenied);
        }
        let frames = self.frames()?;
        if let Err(e) = self.retire_tables(frames, &image) {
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

    fn stage_impl(&mut self, va: u64, src: &[u8]) -> Result<LoadedStop, &'static str> {
        if self.image.is_some() || !self.record.startable() {
            return Err(Self::ORDER);
        }
        let window = LOADED.at(va);
        if self.staged.is_some_and(|w| w != window) {
            return Err("reason=loaded_layout");
        }
        let offset = window.offset(va, src.len()).ok_or("reason=loaded_layout")?;
        self.put(offset, src)?;
        self.staged = Some(window);
        Ok(LoadedStop::MemoryOk(src.len()))
    }

    fn accept_impl(
        &mut self,
        image: &LoadedImage,
        staged_window: LoadedWindow,
    ) -> Result<(), &'static str> {
        if LOADED.at(image.entry) != staged_window {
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

    /// Two-phase ARMv8 break-before-make retirement: unlink and broadcast TLBI
    /// before zeroing the program's tables.
    fn retire_tables(&self, frames: LoadedFrames, image: &LoadedImage) -> Result<(), &'static str> {
        with_live_tables(|tables, root| tables.hide_loaded(root, frames, image))?;
        with_live_tables(|tables, root| tables.clear_loaded_tables(root, frames))
    }

    fn copy_out_impl(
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

    /// The registers of the live Linux program, which stopped at a call or a
    /// tick.
    fn context(
        &self,
        to: &mut fos_frame_api::trap::LoadedContext,
    ) -> Result<LoadedStop, &'static str> {
        let Some((trap, LoadedStop::LinuxSyscall { .. } | LoadedStop::Tick)) = &self.last else {
            return Err(Self::ORDER);
        };
        *to = crate::vectors::loaded_context(trap, &self.thread);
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
        let Some((plan, regs)) = crate::vectors::loaded_resume_at(&image, at, &mut self.thread)
        else {
            return Ok(LoadedStop::MemoryDenied);
        };
        let stop = self.enter(&image, plan, regs)?;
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

/// Acknowledge any GIC interrupt that ended an EL0 turn (`fos_el0_irq`):
/// read IAR, verify the generic timer PPI was genuinely pending before
/// disabling it, and write EOIR + `dsb sy; isb` via `acknowledge_irq`.
/// Clears `TICK_SYNDROME` if the IRQ was spurious or not the armed timer.
fn finish_el0_tick(mut trap: UserTrap) -> UserTrap {
    if trap.syndrome != crate::vectors::TICK_SYNDROME {
        return trap;
    }
    if !acknowledge_irq().1.is_some_and(BootTimer::pending) {
        trap.syndrome = 0;
    }
    trap
}

use fos_frame_api::Provenance;
use fos_frame_api::time::{
    BOOT_DELAYS_NS, Interrupt, MonotonicClock, OneShot, TimeError, fire_deadlines, write_deadlines,
};

/// The EL1 physical timer, timed on the counter it compares with (`fos-5530c`).
struct BootOneShot(MonotonicClock);

impl OneShot for BootOneShot {
    fn now(&mut self) -> Result<u64, TimeError> {
        let (_, _, count) = timer_state();
        self.0.sample(0, count).map(|time| time.ns)
    }

    /// The interrupt stays pending while IRQs are masked, so the counter is
    /// read before the handler runs. The boot's own count of interrupts does
    /// not include it.
    fn fire(&mut self, delay_ns: u64) -> Result<Interrupt, TimeError> {
        let ticks = self.0.ns_to_timer_ticks_ceil(delay_ns)?;
        if ticks > i32::MAX as u64 {
            return Err(TimeError::TimeOutOfRange);
        }
        let before = TIMER_IRQ_COUNT.load(Ordering::Acquire);
        set_tick(Some(ticks));
        let seen = (0..20_000_000).find_map(|_| {
            let (control, compare, count) = timer_state();
            BootTimer::pending(control).then_some((compare, count))
        });
        let Some((compare, seen)) = seen else {
            set_tick(None);
            return Err(TimeError::OneShotFault("not_pending"));
        };
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) != before {
            return Err(TimeError::OneShotFault("not_masked"));
        }
        // The GIC may take a moment to pass it on.
        for _ in 0..10_000_000 {
            take_pending_irq();
            if TIMER_IRQ_COUNT.load(Ordering::Acquire) != before {
                break;
            }
        }
        BootTimer::check_irq(before, TIMER_IRQ_COUNT.load(Ordering::Acquire))
            .map_err(|_| TimeError::OneShotFault("irqs"))?;
        TIMER_IRQ_COUNT.store(before, Ordering::Release);
        Ok(Interrupt {
            set_ns: self.0.ticks_to_ns(compare)?,
            seen_ns: self.0.sample(0, seen)?.ns,
        })
    }
}

/// CNTP_CTL_EL0 and CNTP_CVAL_EL0, and then the counter. The timer asks for its
/// interrupt once the counter has reached the compare value.
#[allow(unsafe_code)]
fn timer_state() -> (u64, u64, u64) {
    let (control, compare, count): (u64, u64, u64);
    // SAFETY: SITE-ARM-050: The three registers are readable at EL1 and reading them has no side
    // effect. The ISB before the last keeps the count from being the oldest one.
    unsafe {
        asm!("isb", "mrs {}, cntp_ctl_el0", "mrs {}, cntp_cval_el0", "isb", "mrs {}, cntpct_el0",
            out(reg) control, out(reg) compare, out(reg) count,
            options(nomem, nostack, preserves_flags));
    }
    (control, compare, count)
}

/// Let a pending interrupt in, with IRQs masked before and after.
#[allow(unsafe_code)]
fn take_pending_irq() {
    // SAFETY: SITE-ARM-051: The IRQ vector is live and finishes every line that the GIC
    // passes on. The ISB takes a pending interrupt before IRQs are masked again.
    unsafe {
        asm!(
            "msr daifclr, #2",
            "isb",
            "msr daifset, #2",
            options(nostack)
        );
    }
}

/// Arm deadlines out of order on the real timer and print when each one woke
/// (`fos-5530c`). The boot goes on either way: `judge_deadlines` in
/// `scripts/test_frm02_e2e.py` judges the line.
#[inline(never)]
fn check_deadlines(attempt: &str, frequency_hz: u64) {
    let clock = BootTimer::clock(frequency_hz, Provenance::Native);
    let run = clock
        .map_err(|_| TimeError::NoTrustedClockSource)
        .and_then(|clock| {
            let source = clock.source();
            let mut hw = BootOneShot(clock);
            fire_deadlines(&mut hw, source, Provenance::Native, BOOT_DELAYS_NS)
                .map(|run| (source, run))
        });
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(attempt)
        && write_deadlines(&mut line, "aarch64", attempt, &run).is_ok()
    {
        pl011_write_str(line.as_str());
    }
}

/// Seconds in which another processor gets nothing done before the boot gives
/// it up. A crowded host can leave a virtual processor standing for a good
/// part of one.
const STUCK_SECONDS: u64 = 20;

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
    frequency_hz: u64,
) -> Result<(), &'static str> {
    if let Ok(line) = smp::smp_line(cfg.attempt, started) {
        pl011_write_str(line.as_str());
    }
    let expected_aps = started.as_ref().map_or(0, |r| r.started + r.mismatched);
    let patience = fos_frame_mm::Patience::new(
        read_arm_clock_serialized,
        STUCK_SECONDS.saturating_mul(frequency_hz),
    );
    let mm = match cfg.frames.run_smp_check(expected_aps, patience) {
        Ok(mm) => mm,
        Err(stuck) => {
            SMP_CLOCK_PHASE.store(2, Ordering::Release);
            let mut line = MarkerBuf::new();
            if crate::markers::is_valid_attempt(cfg.attempt)
                && writeln!(
                    line,
                    "FOS_MM:smp arch=aarch64 attempt={} cpus={} expected_cpus={} missing={} fail",
                    cfg.attempt, stuck.cpus, stuck.expected_cpus, stuck.first_missing,
                )
                .is_ok()
            {
                pl011_write_str(line.as_str());
            }
            return Err(CPU_MISSING);
        }
    };
    if crate::markers::is_valid_attempt(cfg.attempt) {
        let mut line = MarkerBuf::new();
        if writeln!(
            line,
            "FOS_MM:smp arch=aarch64 attempt={} cpus={} expected_cpus={} ops={} high_total={} high_ops={} before={} after={} acquires={} contended={} spins={} errors={} {}",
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
            pl011_write_str(line.as_str());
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

/// Safe secondary-CPU work executed after reporting in `fos_aarch64_ap_main`:
/// first `FRM.04` concurrent frame allocator exercise, then `FRM.06` (`fos-i1e28`)
/// lock-serialized cross-CPU monotonic clock audit, which gives this processor
/// its dense logical ID (`1..`).
fn ap_joined_work(slot: usize) -> usize {
    let cpu_id = smp::number(slot, BOOT_SLOT.load(Ordering::Acquire));
    threads::call_me(cpu_id);
    let mut side = ProbeSide {
        timer: prepare_secondary(),
    };
    fos_frame_mm::SMP_BOOT_FRAMES.smp_ap_worker(cpu_id);
    run_ap_cross_cpu_clock(&mut side)
}

#[inline]
fn read_arm_clock_for_audit(cpu_id: usize) -> u64 {
    let mut reader = Secondaries { entry: 0 };
    let raw = smp::Machine::count(&mut reader);
    #[cfg(feature = "lab-clock-skew")]
    if cpu_id == 1 {
        return raw.wrapping_sub(50_000_000);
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
        let mut reader = Secondaries { entry: 0 };
        let _outside = smp::Machine::count(&mut reader);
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
            let raw = read_arm_clock_for_audit(cpu_id);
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
fn run_ap_cross_cpu_clock(side: &mut ProbeSide) -> usize {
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
    PROBE_GATE.follow(side, u64::MAX);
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
            "FOS_CLOCK:cross_cpu arch=aarch64 attempt={} cpus={} expected_cpus={} samples={} per_cpu_min={} pairs_obs={} pairs_exp={} min_pair={} max_pair={} backward={} unlocked={} wraps={} locked={} acquires={} contended={} spins={}",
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
            pl011_write_str(line.as_str());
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
            pl011_write_str,
        );
    }
    Ok(())
}

static AP_ENTRY_FN: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Safe serialized hardware clock reader for multicore scheduler linearizability stamps (`fos-gmu0o.3.2`).
pub fn read_arm_clock_serialized() -> u64 {
    let mut reader = Secondaries { entry: 0 };
    smp::Machine::count(&mut reader)
}

/// Safe secondary-CPU entry helper for `fos-boot`: joins `AP_REPORTS`, runs `FRM.04`
/// allocator + `FRM.06` cross-CPU clock work, and returns the dense logical CPU ID (`1..`)
/// if this processor joined the current generation.
pub fn ap_join_and_frame_work(slot: u64, generation: u64) -> Option<usize> {
    let word = usize::try_from(slot)
        .ok()
        .and_then(|at| AP_REPORTS.get(at))?;
    let generation = generation as u16;
    let open = smp::slot::open(generation);
    if word.load(Ordering::Acquire) != open {
        return None;
    }
    let id = smp::own_affinity(mpidr_el1());
    word.compare_exchange(
        open,
        smp::slot::reported(generation, id),
        Ordering::AcqRel,
        Ordering::Relaxed,
    )
    .ok()?;
    Some(ap_joined_work(slot as usize))
}

/// The image of the last program file that was staged and found right, as it
/// was before it ran (`fos-atbv8`): its window, and its runs, which no program
/// has. The pool takes them back when it has no other.
type KeptImage = (LoadedWindow, [Option<u64>; LOADED_BLOCKS]);

impl LoadedRun {
    fn step_kept(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        match step {
            LoadedStep::Keep => self.keep(),
            LoadedStep::Kept => self.stage_kept(),
            LoadedStep::Machine(to) => {
                *to = self.machine();
                Ok(LoadedStop::MemoryOk(0))
            }
            _ => Err(Self::ORDER),
        }
    }

    /// What programs may know of the machine (`fos-9xdjs.2`).
    #[inline(never)]
    fn machine(&self) -> Machine {
        let generation = AP_GENERATION.load(Ordering::Relaxed);
        let joined = AP_REPORTS.iter().filter(|report| {
            let word = report.load(Ordering::Acquire);
            fos_frame_api::smp::slot::id(word, generation).is_some()
        });
        let online = 1 + joined.count() as u16;
        let count = |runs: &[Option<u64>]| runs.iter().flatten().count() as u16;
        let parked = self.parked.iter().flatten();
        let held: u16 = parked.map(|parked| count(&parked.runs)).sum();
        let spare = self.kept.map_or(0, |kept| count(&kept.1));
        let free = count(&self.free);
        let ids = probe_arm_ids();
        Machine {
            listed: self.listed.max(online),
            online,
            runs: free + spare + held + count(&self.runs),
            spare,
            processor: Processor::Arm(ArmProcessor {
                midr: ids.midr_el1,
                isar0: ids.id_aa64isar0_el1,
                pfr0: ids.id_aa64pfr0_el1,
                timer_hz: self.timer_hz,
            }),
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

use crate::vectors::{KeyReport, PointerKeys, TaskState};
use fos_frame_api::mmu::{
    PROBE_NEW, PROBE_OLD, ProbeCpu, ProbeGate, ProbeOwner, ProbePage, TaskLoss, TaskTurn,
};
use fos_frame_api::trap::{CallReport, DebugRegs};

/// The multi-CPU probe's address (`FRM.05`): the first page of the loaded
/// program's window, which leads nowhere until Nucleus stages a program.
const PROBE_AT: u64 = LOADED.base;
/// Counts of the generic counter in one turn of a wait in the probe.
const PROBE_TURN: u64 = 500;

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
struct ProbeSide {
    /// Whether the timer can end a turn at EL0 here.
    timer: bool,
}

impl ProbeSide {
    /// End every processor's use of the address's old translation, once the
    /// tables no longer hold it.
    #[allow(unsafe_code)]
    fn broadcast() {
        let page = PROBE_AT >> 12;
        // SAFETY: SITE-ARM-052: At EL1 the barriers and TLBI only discard cached
        // translations. The control build tells no other processor.
        unsafe {
            if cfg!(feature = "lab-probe-no-invalidate") {
                asm!("dsb ishst", "tlbi vaae1, {page}", "dsb nsh", "isb",
                    page = in(reg) page, options(nostack, preserves_flags));
            } else {
                asm!("dsb ishst", "tlbi vaae1is, {page}", "dsb ish", "isb",
                    page = in(reg) page, options(nostack, preserves_flags));
            }
        }
    }
}

impl ProbeCpu for ProbeSide {
    #[allow(unsafe_code)]
    fn load(&mut self) -> u32 {
        let word: u32;
        // SAFETY: SITE-ARM-053: The gate asks for a load only while the address leads to a
        // readable probe frame, after a broadcast. If that was missed, the
        // stale translation leads to the other one. No Rust reference covers
        // either.
        unsafe {
            asm!("ldr {word:w}, [{at}]", at = in(reg) PROBE_AT, word = lateout(reg) word,
                options(nostack, preserves_flags, readonly));
        }
        word
    }

    #[allow(unsafe_code)]
    fn call(&mut self) -> u32 {
        let word: u32;
        // SAFETY: SITE-ARM-054: The gate asks for a call only when every processor has seen
        // the last remap and acknowledged this one, to the code frame, RO+X.
        // It holds `mov w0, value; ret`, which changes only W0.
        unsafe { asm!("blr {at}", at = in(reg) PROBE_AT, lateout("w0") word, out("lr") _) };
        word
    }

    fn relax(&mut self) {
        let from = read_arm_clock_serialized();
        while read_arm_clock_serialized().wrapping_sub(from) < PROBE_TURN {
            core::hint::spin_loop();
        }
    }

    fn invalidate(&mut self) {
        // The broadcast in `map` did it, and completed before this step.
    }

    #[allow(unsafe_code)]
    fn synchronize(&mut self) {
        // SAFETY: SITE-ARM-055: ISB only discards instructions already fetched.
        unsafe { asm!("isb", options(nostack, preserves_flags)) };
    }

    const RESIDUES: &'static [TaskLoss] = &[
        TaskLoss::Integer,
        TaskLoss::Vector,
        TaskLoss::Control,
        TaskLoss::ThreadPointer,
        TaskLoss::Watchpoint,
    ];

    fn task(&mut self, turn: TaskTurn) -> Option<TaskLoss> {
        let task = turn.task()?;
        if !self.timer {
            return Some(TaskLoss::Trap);
        }
        let run = |state: &mut TaskState| run_task(turn, task, state);
        // Nobody else has it: the turn before is over on every processor.
        PROBE_TASKS[task].with(run).unwrap_or(Some(TaskLoss::Trap))
    }
}

impl ProbeOwner for ProbeSide {
    const REPLACES_LIVE: bool = false;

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
            ProbePage::Tasks => Some((&raw const fos_el0_tasks as u64, false, true, true)),
        };
        let root = EARLY_TABLES.get() as u64;
        // SAFETY: SITE-ARM-056: Only the BSP changes the tables, here with interrupts
        // masked and no other borrow of them, and no processor uses the
        // address until the next step. The frames are this image's own.
        let broken = unsafe { (*EARLY_TABLES.get()).set_probe_page(root, None) }.is_ok();
        Self::broadcast();
        if !broken || leaf.is_none() {
            return broken;
        }
        // SAFETY: SITE-ARM-057: As above; the barriers show the new leaf to every walk.
        unsafe {
            let made = (*EARLY_TABLES.get()).set_probe_page(root, leaf).is_ok();
            asm!("dsb ishst", "isb", options(nostack, preserves_flags));
            made
        }
    }

    #[allow(unsafe_code)]
    fn write_code(&mut self, value: u32) {
        // `mov w0, value; ret`, for a value of 16 bits.
        let code = u64::from(0x5280_0000 | (value & 0xffff) << 5) | 0xD65F_03C0 << 32;
        // SAFETY: SITE-ARM-058: The address leads to the code frame, writable and not
        // executable, and every processor has acknowledged that.
        unsafe {
            asm!("str {code}, [{at}]", at = in(reg) PROBE_AT, code = in(reg) code,
                options(nostack, preserves_flags));
        }
    }

    #[allow(unsafe_code)]
    fn publish_code(&mut self) {
        // SAFETY: SITE-ARM-059: Cache maintenance by address, on the mapped code frame. The
        // function lies in one line, and DSB ISH completes it on every
        // processor. Each then needs its own ISB.
        unsafe {
            asm!("dc cvau, {at}", "dsb ish", "ic ivau, {at}", "dsb ish", "isb",
                at = in(reg) PROBE_AT, options(nostack, preserves_flags));
        }
    }

    fn stray_call(&mut self) -> CallReport {
        let at =
            |label: *const u8| TaskState::PAGE + (label as u64 - &raw const fos_el0_tasks as u64);
        let image = LoadedImage::stray(TaskState::PAGE, at(&raw const fos_el0_task_calls));
        let Some((plan, regs)) = crate::vectors::loaded_start(&image) else {
            return CallReport::default();
        };
        let mut thread = crate::vectors::ThreadState::fresh(fresh_keys());
        let trap = enter_el0(plan, regs, &mut thread);
        crate::vectors::stray_calls(&image, &trap, at(&raw const fos_el0_task_called))
    }
}

/// `FRM.05` (`fos-0pmt`, `fos-okdo`): whether any processor used a stale
/// translation or stale instructions, on one `FOS_MMU:probe` line.
#[inline(never)]
fn emit_mmu_probe(cfg: &HandoffConfig<'_>, others: usize, patience: fos_frame_mm::Patience) {
    emit_return_probe(cfg);
    let mut side = ProbeSide { timer: true };
    let turns = patience.turns(PROBE_TURN);
    let report = PROBE_GATE.run(&mut side, others as u32, turns);
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_MMU:probe arch=aarch64 attempt={} {report}",
            cfg.attempt
        )
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
    // `FRM.08` (`fos-zpsb`): whether two tasks kept their registers on every
    // processor.
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:migrate arch=aarch64 attempt={} {}",
            cfg.attempt, report.tasks
        )
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
    // `fos-91zi`: whether a program's call is one only from the call gateway.
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:call arch=aarch64 attempt={} {}",
            cfg.attempt, report.calls
        )
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
    emit_key_probe(cfg, &mut side, report.tasks.passed());
}

/// One of the two tasks, and whether a processor has it.
struct ProbeTask {
    taken: AtomicBool,
    state: UnsafeCell<TaskState>,
}

// SAFETY: SITE-ARM-060: Only `ProbeTask::with` reaches the state, and `taken` admits one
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
        // SAFETY: SITE-ARM-061: The swap found nobody at the state, and nobody else gets
        // there before the store below, which comes after the last use.
        let result = op(unsafe { &mut *self.state.get() });
        self.taken.store(false, Ordering::Release);
        Some(result)
    }
}

// SAFETY: SITE-ARM-062: `user_stubs` defines these labels, and only their addresses are used,
// to map their page and to check where its words are.
#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_el0_tasks: u8;
    static fos_el0_task_calls: u8;
    static fos_el0_task_called: u8;
    static fos_el0_task_words: u8;
}

/// Turns the timer may end before a task got through its checks: a slow host
/// can spend the first of them on getting to EL0. Each is twice as long.
const TASK_TURNS: u32 = 12;

/// Run `task` here until its time is up, and return what it had lost. Its
/// registers all come from `state` and go back there, for the processor that
/// has it next.
fn run_task(turn: TaskTurn, task: usize, state: &mut TaskState) -> Option<TaskLoss> {
    let Some(ticks) = task_ticks() else {
        return Some(TaskLoss::Trap);
    };
    if turn.first() {
        state.reset(task);
        if !sign_task(task, state, ticks) {
            return Some(TaskLoss::Keys);
        }
    }
    if let Some(loss) = turn.damage() {
        state.damage(task, loss);
    }
    task_rounds(task, state, ticks)
        .or_else(|| watch_is_lost(task, state).then_some(TaskLoss::Watchpoint))
}

/// How long a task's first turn is, if its page is as `TaskState` says.
fn task_ticks() -> Option<u64> {
    let words = &raw const fos_el0_task_words as u64 - &raw const fos_el0_tasks as u64;
    let ticks = EL0_TICK.load(Ordering::Acquire) / 8;
    (words == TaskState::WORDS && ticks != 0).then_some(ticks)
}

/// One turn of a task at EL0, which the timer ends after `ticks`.
fn task_turn(state: &mut TaskState, ticks: u64) -> Option<UserTrap> {
    let plan = state.plan()?;
    set_tick(Some(ticks));
    let trap = finish_el0_tick(enter_el0(plan, state.regs, &mut state.thread));
    set_tick(None);
    Some(trap)
}

/// Run `task` until it has checked its registers as this processor has them,
/// and return what it had lost.
fn task_rounds(task: usize, state: &mut TaskState, mut ticks: u64) -> Option<TaskLoss> {
    let start = state.count();
    for _ in 0..TASK_TURNS {
        let Some(trap) = task_turn(state, ticks) else {
            return Some(TaskLoss::Trap);
        };
        if let Some(loss) = state.after(task, &trap) {
            return Some(loss);
        }
        // The second round began here.
        if state.count().wrapping_sub(start) >= 2 {
            return None;
        }
        ticks = ticks.saturating_mul(2);
    }
    Some(TaskLoss::Stalled)
}

/// Have `task` say what its keys make, which it checks from then on. Nothing
/// to do on a processor without keys.
fn sign_task(task: usize, state: &mut TaskState, mut ticks: u64) -> bool {
    if !signs_here() {
        return true;
    }
    state.unsign();
    for _ in 0..TASK_TURNS {
        let Some(trap) = task_turn(state, ticks) else {
            return false;
        };
        if state.sign(&trap) {
            return true;
        }
        // Only the end of its turn lets the task try again.
        if state.after(task, &trap).is_some() {
            return false;
        }
        ticks = ticks.saturating_mul(2);
    }
    false
}

/// Whether `task` can read its watched word here without being stopped.
fn watch_is_lost(task: usize, state: &mut TaskState) -> bool {
    let Some(plan) = state.watch_plan() else {
        return true;
    };
    !TaskState::watched(task, &enter_el0(plan, state.regs, &mut state.thread))
}

/// Install a program's watchpoints, or with none in use turn them off and
/// forget their addresses.
#[allow(unsafe_code)]
fn set_watches(watch: &DebugRegs) {
    let [first, second, ..] = watch.watch_addrs;
    // SAFETY: SITE-ARM-063: At EL1, with the OS lock open (`prepare_el0`). Every processor
    // has these two watchpoints, and they stop only EL0's accesses. In between,
    // both are off.
    unsafe {
        asm!(
            "msr dbgwcr0_el1, xzr",
            "msr dbgwcr1_el1, xzr",
            "isb",
            "msr dbgwvr0_el1, {first}",
            "msr dbgwvr1_el1, {second}",
            "msr dbgwcr0_el1, {first_on}",
            "msr dbgwcr1_el1, {second_on}",
            "isb",
            first = in(reg) first,
            second = in(reg) second,
            first_on = in(reg) crate::vectors::watch_control(watch, 0),
            second_on = in(reg) crate::vectors::watch_control(watch, 1),
            options(nomem, nostack, preserves_flags),
        );
    }
}

/// Leave EL0 nothing of what ran on this processor before: no word in
/// TPIDRRO_EL0, and no breakpoint or watchpoint. Then let the ones that
/// `set_watches` installs trap, and the keys that `set_keys` installs sign.
#[allow(unsafe_code)]
fn prepare_el0() {
    // SAFETY: SITE-ARM-064: At EL1. ID_AA64DFR0_EL1 says how many breakpoints and watchpoints
    // there are, less one, and only those are written. MDSCR_EL1 gets MDE and
    // nothing else, so debug exceptions come from EL0 only.
    unsafe {
        asm!(
            "msr tpidrro_el0, xzr",
            "msr oslar_el1, xzr",
            "mrs {ids}, id_aa64dfr0_el1",
            "ubfx {count}, {ids}, #12, #4",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
            "cmp {count}, #\\n",
            "b.lo 2f",
            "msr dbgbcr\\n\\()_el1, xzr",
            ".endr",
            "2:",
            "ubfx {count}, {ids}, #20, #4",
            ".irp n,0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15",
            "cmp {count}, #\\n",
            "b.lo 3f",
            "msr dbgwcr\\n\\()_el1, xzr",
            ".endr",
            "3:",
            "msr mdscr_el1, {mde}",
            "isb",
            ids = out(reg) _,
            count = out(reg) _,
            mde = in(reg) 1u64 << 15,
            options(nomem, nostack),
        );
    }
    prepare_keys();
}

/// Give a secondary what the boot processor has before it enters EL0
/// (`fos-zpsb`): the kernel's vectors in place of those that park, its debug
/// registers in a known state, and its timer's interrupt. Return whether the
/// timer can end a turn here.
fn prepare_secondary() -> bool {
    install_vbar_el1();
    prepare_el0();
    set_tick(None);
    route_timer_here().is_ok()
}

/// Whether the processor refused the ERET of `fos_el0_enter` (`fos-10ij`),
/// whose frame is at `frame`. `Arm64UserContext::validate` is there so that
/// this never happens. If it does, the entry ends with a typed trap and the
/// machine goes on: this sets SPSR_EL1 for `fos_el0_refused`. False, changing
/// nothing, for any other exception.
#[allow(unsafe_code)]
fn return_refused(elr: u64, frame: u64) -> bool {
    /// Only an illegal ERET sets `PSTATE.IL`. The exception clears it.
    const IL: u64 = 1 << 20;
    /// EL1h, DAIF masked, PAN set.
    const STATUS: u64 = 0x0040_03c5;
    // SAFETY: SITE-ARM-065: The vector's code still has interrupts masked, so SPSR_EL1 is
    // this exception's. The word is the last of the entry's frame on this
    // processor's stack, just above the vector's own frame. If no entry made
    // it, it belongs to a caller of the code that faulted, and is only read.
    unsafe {
        let status: u64;
        asm!("mrs {}, spsr_el1", out(reg) status, options(nomem, nostack, preserves_flags));
        if status & IL == 0 || *((frame + 144) as *const u64) != elr {
            return false;
        }
        asm!("msr spsr_el1, {}", in(reg) STATUS, options(nomem, nostack, preserves_flags));
    }
    true
}

/// Whether the processor refuses to return to `pc` with this SPSR_EL1, one of
/// [`crate::vectors::BROKEN_RETURNS`], and the entry ends with a trap that
/// says so.
fn refuses(pc: u64, flags: u64) -> bool {
    const SP: u64 = 0x40_0000;
    let mut thread = crate::vectors::ThreadState::FRESH;
    let trap = enter_el0(EntryPlan { pc, sp: SP, flags }, [0; 31], &mut thread);
    (trap.pc, trap.sp, trap.syndrome) == (pc, SP, crate::vectors::REFUSED_RETURN)
}

/// `FRM.08` (`fos-10ij`): whether the check refuses every spoiled context, and
/// whether a return that the processor refuses ends as a typed trap, on one
/// `FOS_TRAP:return` line. Each status goes with an address that is not the
/// kernel's to run and with one that is, because EL1 fetches from the first
/// before it looks at `PSTATE.IL`. The tasks that run next show that the way to
/// EL0 still works.
#[inline(never)]
fn emit_return_probe(cfg: &HandoffConfig<'_>) {
    use fos_frame_api::trap::{AddrWidth, Arm64UserContext, ReturnReport};
    let contexts = (0..)
        .map_while(Arm64UserContext::spoiled)
        .map(|context| context.validate(AddrWidth::Bits48).is_err());
    let returns = crate::vectors::BROKEN_RETURNS
        .into_iter()
        .flat_map(|flags| {
            [0x40_0000, fos_el0_refused as *const () as u64].map(|pc| refuses(pc, flags))
        });
    let report = ReturnReport::new(contexts, returns);
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:return arch=aarch64 attempt={} {report}",
            cfg.attempt
        )
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
}

/// What the keys of this boot's programs are drawn from, and how many
/// programs have theirs (`fos-vggb`).
static KEY_SEED: [AtomicU64; 4] = [const { AtomicU64::new(0) }; 4];
static KEY_DRAWS: AtomicU64 = AtomicU64::new(0);

/// Keep the seed of the programs' keys, before the first program.
fn keep_key_seed(mut seed: [u8; 32]) {
    let (words, _) = seed.as_chunks::<8>();
    for (kept, word) in KEY_SEED.iter().zip(words) {
        kept.store(u64::from_le_bytes(*word), Ordering::Release);
    }
    crate::entropy::scrub_transfer_buffer(&mut seed);
}

/// Keys that no program had on this boot, for one that starts or replaces
/// another.
fn fresh_keys() -> PointerKeys {
    let seed = [0, 1, 2, 3].map(|n: usize| KEY_SEED[n].load(Ordering::Acquire));
    PointerKeys::draw(&seed, KEY_DRAWS.fetch_add(1, Ordering::Relaxed))
}

/// Have this processor sign EL0's pointers when EL0 asks for it, if it can.
/// The kernel itself is compiled without the instructions that do.
#[allow(unsafe_code)]
fn prepare_keys() {
    let (isar1, isar2, control): (u64, u64, u64);
    // SAFETY: SITE-ARM-066: Reads of ID registers and SCTLR_EL1 at EL1. A processor without
    // ID_AA64ISAR2_EL1, S3_0_C0_C6_2, reads it as zero.
    unsafe {
        asm!(
            "mrs {}, id_aa64isar1_el1", "mrs {}, s3_0_c0_c6_2", "mrs {}, sctlr_el1",
            out(reg) isar1, out(reg) isar2, out(reg) control,
            options(nomem, nostack, preserves_flags),
        );
    }
    let control = if crate::vectors::signs_pointers(isar1, isar2) {
        control | crate::vectors::SIGN_ADDRESSES
    } else {
        control & !crate::vectors::SIGN_ADDRESSES
    };
    // SAFETY: SITE-ARM-067: Only the four bits that let the signing instructions work are
    // other than they were. No code at EL1 has such an instruction, and the
    // firmware does not run again.
    unsafe {
        asm!("msr sctlr_el1, {}", "isb", in(reg) control,
            options(nomem, nostack, preserves_flags));
    }
}

/// Whether this processor signs EL0's pointers (`prepare_keys`).
#[allow(unsafe_code)]
fn signs_here() -> bool {
    let control: u64;
    // SAFETY: SITE-ARM-068: A read of SCTLR_EL1 at EL1.
    unsafe {
        asm!("mrs {}, sctlr_el1", out(reg) control, options(nomem, nostack, preserves_flags));
    }
    control & crate::vectors::SIGN_ADDRESSES != 0
}

/// Install all five keys, for the next entry to EL0 on a processor that has
/// `signs_here`.
#[allow(unsafe_code)]
fn set_keys(keys: &PointerKeys) {
    // SAFETY: SITE-ARM-069: Reads the ten words behind a live reference and writes the key
    // registers, which `signs_here` says exist. No code at EL1 uses them, and
    // the ERET to EL0 synchronizes them.
    unsafe {
        asm!(
            "ldp {low}, {high}, [{at}]",
            "msr s3_0_c2_c1_0, {low}", // APIAKeyLo_EL1
            "msr s3_0_c2_c1_1, {high}",
            "ldp {low}, {high}, [{at}, #16]",
            "msr s3_0_c2_c1_2, {low}", // APIBKeyLo_EL1
            "msr s3_0_c2_c1_3, {high}",
            "ldp {low}, {high}, [{at}, #32]",
            "msr s3_0_c2_c2_0, {low}", // APDAKeyLo_EL1
            "msr s3_0_c2_c2_1, {high}",
            "ldp {low}, {high}, [{at}, #48]",
            "msr s3_0_c2_c2_2, {low}", // APDBKeyLo_EL1
            "msr s3_0_c2_c2_3, {high}",
            "ldp {low}, {high}, [{at}, #64]",
            "msr s3_0_c2_c3_0, {low}", // APGAKeyLo_EL1
            "msr s3_0_c2_c3_1, {high}",
            at = in(reg) keys.words().as_ptr(),
            low = out(reg) _,
            high = out(reg) _,
            options(nostack, preserves_flags, readonly),
        );
    }
}

/// `FRM.08` (`fos-vggb`): whether a task has all its keys and no other after
/// the installation of another's was cut short, on one `FOS_TRAP:keys` line.
/// The page of the tasks is free, and only this processor uses it.
#[inline(never)]
fn emit_key_probe(cfg: &HandoffConfig<'_>, side: &mut ProbeSide, free: bool) {
    let mut report = KeyReport::new(signs_here());
    if signs_here() && free && side.map(ProbePage::Tasks) {
        let [first, second] = &PROBE_TASKS;
        first.with(|first| second.with(|second| probe_keys([first, second], &mut report)));
        if !side.map(ProbePage::Unmapped) {
            report = KeyReport::new(true);
        }
    }
    let mut line = MarkerBuf::new();
    if crate::markers::is_valid_attempt(cfg.attempt)
        && writeln!(
            line,
            "FOS_TRAP:keys arch=aarch64 attempt={} {report}",
            cfg.attempt
        )
        .is_ok()
    {
        pl011_write_str(line.as_str());
    }
}

/// Both tasks sign with their keys. Then the installation of one's keys ends
/// after each number of words, and the other goes on until the timer stops it.
/// At last one word of a task's keys is not its own, which it has to notice.
fn probe_keys(mut tasks: [&mut TaskState; 2], report: &mut KeyReport) -> Option<()> {
    let ticks = task_ticks()?;
    for (task, state) in tasks.iter_mut().enumerate() {
        state.reset(task);
        if !sign_task(task, state, ticks) {
            return None;
        }
    }
    for cut in 0..=PointerKeys::WORDS {
        for task in [0, 1] {
            let other = *tasks[1 - task].thread.keys();
            set_keys(&other.cut(cut, tasks[task].thread.keys()));
            report.cut(task_rounds(task, tasks[task], ticks));
        }
    }
    for word in 0..PointerKeys::WORDS {
        // A check that fails ends the task with its registers half changed.
        let whole = *tasks[0];
        tasks[0].change_key(word);
        report.changed(task_rounds(0, tasks[0], ticks));
        *tasks[0] = whole;
    }
    Some(())
}

use fos_frame_api::mmu::{KERNEL_ONLY_ROOT, RootId};
use fos_frame_api::power::{self, EndMethod, IdleDefect, LastCpu, PowerCaps};

/// The boot processor once the guest is ready (`fos-uf3v8`).
struct BootCpu<'a> {
    cfg: &'a HandoffConfig<'a>,
    clock: Result<MonotonicClock, TimeError>,
}

impl BootCpu<'_> {
    fn clock(&mut self) -> Result<&mut MonotonicClock, TimeError> {
        self.clock.as_mut().map_err(|e| *e)
    }
}

impl LastCpu for BootCpu<'_> {
    fn now(&mut self) -> Result<u64, TimeError> {
        let (_, _, count) = timer_state();
        self.clock()?.sample(0, count).map(|time| time.ns)
    }

    fn root(&mut self) -> RootId {
        let kernel = EARLY_TABLES.get() as u64 + core::mem::offset_of!(EarlyArmTables, l0) as u64;
        if active_root() == kernel {
            KERNEL_ONLY_ROOT
        } else {
            RootId(1)
        }
    }

    fn halt_for(&mut self, delay_ns: u64) -> Result<(), TimeError> {
        let ticks = self.clock()?.ns_to_timer_ticks_ceil(delay_ns)?;
        set_tick(Some(ticks.min(i32::MAX as u64)));
        if self.cfg.after.idle_defect == Some(IdleDefect::Spin) {
            while !BootTimer::pending(timer_state().0) {
                core::hint::spin_loop();
            }
        } else {
            wait_for_interrupt();
        }
        take_pending_irq();
        Ok(())
    }

    fn print(&mut self, line: core::fmt::Arguments<'_>) {
        let mut buffer = MarkerBuf::new();
        if buffer.write_fmt(line).is_ok() {
            pl011_write_str(buffer.as_str());
        }
    }

    fn end(&mut self, method: EndMethod) {
        match method {
            EndMethod::PsciSystemOff => psci_system_off(),
            EndMethod::PsciSystemReset => psci_system_reset(),
            EndMethod::AcpiPm1a | EndMethod::FadtReset { .. } | EndMethod::ChipsetReset => {}
        }
    }
}

/// The physical address of the translation root in use.
#[allow(unsafe_code)]
fn active_root() -> u64 {
    let root: u64;
    // SAFETY: SITE-ARM-070: Reading TTBR0_EL1 at EL1 changes nothing.
    unsafe {
        asm!("mrs {}, ttbr0_el1", out(reg) root, options(nomem, nostack, preserves_flags));
    }
    root & 0x0000_FFFF_FFFF_F000
}

/// Halt until an interrupt is pending. IRQs stay masked, so the interrupt ends
/// the wait but is not taken, and one that is pending already ends it at once.
#[allow(unsafe_code)]
fn wait_for_interrupt() {
    // SAFETY: SITE-ARM-071: WFI only pauses this processor. The timer is armed, or it is another
    // processor that ends the wait with a call.
    unsafe {
        asm!("dsb sy", "wfi", options(nostack, preserves_flags));
    }
}

/// Reset the machine through PSCI `SYSTEM_RESET`. This returns only if the
/// firmware refused.
#[allow(unsafe_code)]
fn psci_system_reset() {
    pl011_flush();
    // SAFETY: SITE-ARM-072: The platform description names HVC as the PSCI conduit. The call
    // takes no pointer, and every register it may change is given up.
    unsafe {
        asm!(
            "hvc #0",
            inout("x0") u64::from(power::PSCI_SYSTEM_RESET) => _,
            clobber_abi("C"),
            options(nostack),
        );
    }
}

/// Do what BOOT.CFG asks of a guest that is ready, and power off.
#[inline(never)]
fn finish(cfg: &HandoffConfig<'_>, psci_hvc: bool, frequency_hz: u64, ready: bool) -> ! {
    let caps = PowerCaps {
        isa: fos_frame_api::trap::Isa::Aarch64,
        fadt_reset: None,
        psci_hvc,
    };
    let clock = BootTimer::clock(frequency_hz, Provenance::Native)
        .map_err(|_| TimeError::NoTrustedClockSource);
    let mut cpu = BootCpu { cfg, clock };
    if crate::markers::is_valid_attempt(cfg.attempt) {
        power::after_ready(&mut cpu, cfg.after, &caps, "aarch64", cfg.attempt, ready);
    }
    psci_system_off();
}

impl LoadedRun {
    fn write_calls(&self, attempt: &str) -> Result<(), &'static str> {
        if self.record.linux {
            let mut line = MarkerBuf::new();
            self.calls
                .write_line(&mut line, &self.record, "aarch64", attempt)?;
            pl011_write_str(line.as_str());
        }
        Ok(())
    }

    /// Plan slot ownership before touching any program. The window operations
    /// can refuse a request, in which case their old ownership stays intact.
    fn step_parked(&mut self, step: LoadedStep<'_>) -> Result<LoadedStop, &'static str> {
        let (mut slots, mut record) = (self.slots, self.record);
        let last = self.last.map(|(_, stop)| stop);
        let retired = slots.change(fos_frame_api::trap::Isa::Aarch64, &mut record, last, &step)?;
        let result = match step {
            LoadedStep::Thread { slot, stack, tls } => self.start_thread(slot, stack, tls)?,
            LoadedStep::SwitchThread { slot, ending } => {
                let saved = self
                    .parked
                    .get_mut(slot)
                    .and_then(Option::as_mut)
                    .ok_or(Self::ORDER)?;
                let last = self.last.as_mut().ok_or(Self::ORDER)?;
                core::mem::swap(last, &mut saved.last);
                core::mem::swap(&mut self.thread, &mut saved.thread);
                if ending {
                    self.parked[slot] = None;
                }
                self.record = record;
                LoadedStop::MemoryOk(0)
            }
            LoadedStep::EndThreads => LoadedStop::MemoryOk(0),
            other => self.step_window(other)?,
        };
        if result != LoadedStop::MemoryDenied {
            self.slots = slots;
            if retired != 0 {
                for (at, saved) in self.parked.iter_mut().enumerate() {
                    if retired & (1 << at) != 0 {
                        *saved = None;
                    }
                }
            }
        }
        Ok(result)
    }

    /// Only the register file travels between siblings. Remaps, staging
    /// and the exit record always use the group's current image.
    fn start_thread(
        &mut self,
        slot: usize,
        stack: u64,
        tls: Option<u64>,
    ) -> Result<LoadedStop, &'static str> {
        self.empty_slot(slot)?;
        let image = self.image.ok_or(Self::ORDER)?;
        let (mut trap, stop) = self.last.ok_or(Self::ORDER)?;
        let room = stack
            .checked_sub(16)
            .and_then(|at| image.user_slice_offset(LOADED, at, 16, true));
        if !stack.is_multiple_of(16) || room.is_none() {
            return Ok(LoadedStop::MemoryDenied);
        }
        let mut thread = self.thread;
        if let Some(addr) = tls {
            thread.set_thread_pointer(addr);
        }
        trap.sp = stack;
        self.parked[slot] = Some(Parked {
            image,
            last: (trap, stop),
            thread,
            record: LoadedRecord::default(),
            runs: [None; LOADED_BLOCKS],
        });
        Ok(LoadedStop::MemoryOk(0))
    }
}

mod component;
/// The way into a program and out of it.
mod entry;
/// Kernel threads. They are here because they use this module's registers.
pub mod spaces;
pub mod threads;
