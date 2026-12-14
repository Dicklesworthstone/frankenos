//! Bare-metal aarch64 UEFI/QEMU `virt` hardware bring-up layer (`FRM.03`, `fos-whf6d`).
//!
//! Compiled ONLY for `aarch64-unknown-uefi`. Every `unsafe` site carries an explicit
//! `#[allow(unsafe_code)]` attribute and `// SAFETY:` justification per Doctrine C1.

use core::arch::asm;
use core::cell::UnsafeCell;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering, compiler_fence};

use crate::HandoffConfig;
use crate::discovery::{
    DiscoverySource, FDT_MAGIC, PlatformResources, apply_acpi_table, parse_acpi_rsdp, parse_dtb,
    validate_acpi_sdt,
};
use crate::entropy::condition_boot_entropy;
use crate::features::{ArmFeatures, RawArmIds};
use crate::markers::{MarkerBuf, format_marker};
use crate::mmu::{EarlyArmTables, MAIR_VALUE, TCR_VALUE_4K_39BIT};
use crate::vectors::{ExceptionClass, decode_esr_el1, is_translation_fault, is_valid_vbar_el1};

const DEFAULT_PL011_BASE: u64 = 0x0900_0000;
const PSCI_SYSTEM_OFF: u64 = 0x8400_0008;

#[repr(C, align(4096))]
struct BootCell<T>(UnsafeCell<T>);

// SAFETY: `FRM.03` early bring-up executes strictly single-core on the BSP before SMP start.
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
#[allow(dead_code)]
struct AlignedPage([u8; 4096]);

static EARLY_TABLES: BootCell<EarlyArmTables> = BootCell::new(EarlyArmTables::empty());
static GUARD_PAGE: BootCell<AlignedPage> = BootCell::new(AlignedPage([0xA5; 4096]));
static RW_DATA_PAGE: BootCell<AlignedPage> = BootCell::new(AlignedPage([0x5A; 4096]));

static PL011_BASE: AtomicU64 = AtomicU64::new(DEFAULT_PL011_BASE);
static GIC_ACTIVE_VER: AtomicU8 = AtomicU8::new(0);
static GICC_BASE_ACTIVE: AtomicU64 = AtomicU64::new(0);
static TIMER_PPI_ACTIVE: AtomicU32 = AtomicU32::new(30);

static BP_COUNT: AtomicUsize = AtomicUsize::new(0);
static PF_COUNT: AtomicUsize = AtomicUsize::new(0);
static PF_LAST_FAR: AtomicU64 = AtomicU64::new(0);
static PF_LAST_DFSC: AtomicU8 = AtomicU8::new(0);
static PF_FIXUP_FAULT_PC: AtomicU64 = AtomicU64::new(0);
static PF_FIXUP_RECOVER_PC: AtomicU64 = AtomicU64::new(0);
static TIMER_IRQ_COUNT: AtomicUsize = AtomicUsize::new(0);

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_read32(addr: u64) -> u32 {
    // SAFETY: Caller supplies a discovered, 4-byte aligned MMIO register address.
    unsafe { core::ptr::read_volatile(addr as *const u32) }
}

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_write32(addr: u64, val: u32) {
    // SAFETY: Caller supplies a discovered, 4-byte aligned MMIO register address.
    unsafe { core::ptr::write_volatile(addr as *mut u32, val) }
}

#[allow(unsafe_code)]
#[inline(always)]
fn mmio_write8(addr: u64, val: u8) {
    // SAFETY: Caller supplies a discovered MMIO byte register address (GIC IPRIORITYR).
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
    if let Ok(line) = format_marker(stage, attempt, details, ok) {
        pl011_write_str(line.as_str());
    }
}

/// Cleanly power off QEMU `virt` via ARM PSCI `SYSTEM_OFF` (`hvc #0`, `x0 = 0x8400_0008`).
#[allow(unsafe_code)]
pub fn psci_system_off() -> ! {
    pl011_flush();
    // SAFETY: PSCI 0.2+ `SYSTEM_OFF` hypervisor call terminates QEMU `virt` cleanly.
    unsafe {
        asm!(
            "hvc #0",
            in("x0") PSCI_SYSTEM_OFF,
            options(nomem, nostack, noreturn),
        );
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_sync_handler(esr: u64, elr: u64, far: u64) -> u64 {
    match decode_esr_el1(esr) {
        ExceptionClass::Brk64 { .. } => {
            BP_COUNT.fetch_add(1, Ordering::AcqRel);
            elr.wrapping_add(4)
        }
        ExceptionClass::DataAbortSameEl { dfsc, .. } => {
            let expected = PF_FIXUP_FAULT_PC.load(Ordering::Acquire);
            let recover = PF_FIXUP_RECOVER_PC.load(Ordering::Acquire);
            if expected != 0 && elr == expected && recover != 0 {
                PF_LAST_FAR.store(far, Ordering::Release);
                PF_LAST_DFSC.store(dfsc, Ordering::Release);
                PF_COUNT.fetch_add(1, Ordering::AcqRel);
                return recover;
            }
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

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_irq_handler() {
    let ppi = TIMER_PPI_ACTIVE.load(Ordering::Acquire);
    let ver = GIC_ACTIVE_VER.load(Ordering::Acquire);
    if ver == 3 {
        let iar: u64;
        // SAFETY: GICv3 system register interface is active (`ICC_SRE_EL1.SRE == 1`).
        unsafe {
            asm!("mrs {}, s3_0_c12_c12_0", out(reg) iar, options(nomem, nostack));
        }
        let intid = (iar & 0x00FF_FFFF) as u32;
        if intid == ppi {
            TIMER_IRQ_COUNT.fetch_add(1, Ordering::AcqRel);
            // Disable physical timer so the level-sensitive PPI deasserts cleanly.
            // SAFETY: Clearing CNTP_CTL_EL0 masks and disables the EL1 physical timer.
            unsafe {
                asm!("msr cntp_ctl_el0, xzr", "isb", options(nomem, nostack));
            }
        }
        if intid < 1020 {
            // SAFETY: Acknowledge IRQ via ICC_EOIR1_EL1.
            unsafe {
                asm!("msr s3_0_c12_c12_1, {}", in(reg) iar, options(nomem, nostack));
            }
        }
    } else {
        let gicc = GICC_BASE_ACTIVE.load(Ordering::Acquire);
        let iar = mmio_read32(gicc + 0x000C);
        let intid = iar & 0x3FF;
        if intid == ppi {
            TIMER_IRQ_COUNT.fetch_add(1, Ordering::AcqRel);
            // SAFETY: Clearing CNTP_CTL_EL0 disables the EL1 physical timer.
            unsafe {
                asm!("msr cntp_ctl_el0, xzr", "isb", options(nomem, nostack));
            }
        }
        if intid < 1020 {
            mmio_write32(gicc + 0x0010, iar);
        }
    }
}

#[allow(unsafe_code)]
#[unsafe(no_mangle)]
extern "C" fn fos_aarch64_unhandled_handler() -> ! {
    pl011_write_str("FOS_BOOT:trap arch=aarch64 attempt=unhandled reason=unexpected_vector fail\n");
    psci_system_off();
}

// SAFETY: 2048-byte aligned EL1 exception vector table per ARMv8 ARM D1.10.2.
// Every slot is 128-byte aligned; Current-EL SPx Synchronous (+0x200) and IRQ (+0x280)
// preserve all caller-saved registers (x0..x18, x29, x30) on a 16-byte aligned stack
// and return strictly through architectural `eret`.
#[allow(unsafe_code)]
mod asm_stubs {
    use super::{fos_aarch64_irq_handler, fos_aarch64_sync_handler, fos_aarch64_unhandled_handler};
    use core::arch::global_asm;

    global_asm!(
        ".text",
        ".balign 2048",
        ".global fos_aarch64_vectors",
        "fos_aarch64_vectors:",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b fos_aarch64_sync_spx",
        ".balign 128",
        "b fos_aarch64_irq_spx",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",
        ".balign 128",
        "b {unhandled}",

        "fos_aarch64_sync_spx:",
        "sub sp, sp, #176",
        "stp x0, x1, [sp, #0]",
        "stp x2, x3, [sp, #16]",
        "stp x4, x5, [sp, #32]",
        "stp x6, x7, [sp, #48]",
        "stp x8, x9, [sp, #64]",
        "stp x10, x11, [sp, #80]",
        "stp x12, x13, [sp, #96]",
        "stp x14, x15, [sp, #112]",
        "stp x16, x17, [sp, #128]",
        "stp x18, x29, [sp, #144]",
        "str x30, [sp, #160]",
        "mrs x0, esr_el1",
        "mrs x1, elr_el1",
        "mrs x2, far_el1",
        "bl {sync_handler}",
        "msr elr_el1, x0",
        "ldr x30, [sp, #160]",
        "ldp x18, x29, [sp, #144]",
        "ldp x16, x17, [sp, #128]",
        "ldp x14, x15, [sp, #112]",
        "ldp x12, x13, [sp, #96]",
        "ldp x10, x11, [sp, #80]",
        "ldp x8, x9, [sp, #64]",
        "ldp x6, x7, [sp, #48]",
        "ldp x4, x5, [sp, #32]",
        "ldp x2, x3, [sp, #16]",
        "ldp x0, x1, [sp, #0]",
        "add sp, sp, #176",
        "eret",

        "fos_aarch64_irq_spx:",
        "sub sp, sp, #176",
        "stp x0, x1, [sp, #0]",
        "stp x2, x3, [sp, #16]",
        "stp x4, x5, [sp, #32]",
        "stp x6, x7, [sp, #48]",
        "stp x8, x9, [sp, #64]",
        "stp x10, x11, [sp, #80]",
        "stp x12, x13, [sp, #96]",
        "stp x14, x15, [sp, #112]",
        "stp x16, x17, [sp, #128]",
        "stp x18, x29, [sp, #144]",
        "str x30, [sp, #160]",
        "bl {irq_handler}",
        "ldr x30, [sp, #160]",
        "ldp x18, x29, [sp, #144]",
        "ldp x16, x17, [sp, #128]",
        "ldp x14, x15, [sp, #112]",
        "ldp x12, x13, [sp, #96]",
        "ldp x10, x11, [sp, #80]",
        "ldp x8, x9, [sp, #64]",
        "ldp x6, x7, [sp, #48]",
        "ldp x4, x5, [sp, #32]",
        "ldp x2, x3, [sp, #16]",
        "ldp x0, x1, [sp, #0]",
        "add sp, sp, #176",
        "eret",

        sync_handler = sym fos_aarch64_sync_handler,
        irq_handler = sym fos_aarch64_irq_handler,
        unhandled = sym fos_aarch64_unhandled_handler,
    );
}

#[allow(unsafe_code)]
unsafe extern "C" {
    static fos_aarch64_vectors: u8;
}

#[allow(unsafe_code)]
pub fn probe_arm_ids() -> RawArmIds {
    let current_el_raw: u64;
    let id_aa64mmfr0_el1: u64;
    let id_aa64mmfr1_el1: u64;
    let id_aa64isar0_el1: u64;
    let id_aa64pfr0_el1: u64;
    // SAFETY: Reading architectural EL1 ID system registers is read-only and side-effect free.
    unsafe {
        asm!("mrs {}, CurrentEL", out(reg) current_el_raw, options(nomem, nostack));
        asm!("mrs {}, id_aa64mmfr0_el1", out(reg) id_aa64mmfr0_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64mmfr1_el1", out(reg) id_aa64mmfr1_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64isar0_el1", out(reg) id_aa64isar0_el1, options(nomem, nostack));
        asm!("mrs {}, id_aa64pfr0_el1", out(reg) id_aa64pfr0_el1, options(nomem, nostack));
    }
    RawArmIds {
        current_el_raw,
        id_aa64mmfr0_el1,
        id_aa64mmfr1_el1,
        id_aa64isar0_el1,
        id_aa64pfr0_el1,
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
            // SAFETY: Called only after `ID_AA64ISAR0_EL1.RNDR >= 1` confirms FEAT_RNG.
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
pub fn discover_from_acpi(rsdp_addr: u64) -> Option<PlatformResources> {
    if rsdp_addr == 0 {
        return None;
    }
    // SAFETY: `rsdp_addr` was handed over by UEFI Configuration Table (`EFI_ACPI_20_TABLE_GUID`).
    let rsdp_bytes = unsafe { core::slice::from_raw_parts(rsdp_addr as *const u8, 36) };
    let xsdt_addr = parse_acpi_rsdp(rsdp_bytes).ok()?;
    if xsdt_addr == 0 {
        return None;
    }
    // SAFETY: `xsdt_addr` is validated by RSDP checksum.
    let xsdt_hdr = unsafe { core::slice::from_raw_parts(xsdt_addr as *const u8, 36) };
    let xsdt_len =
        u32::from_le_bytes([xsdt_hdr[4], xsdt_hdr[5], xsdt_hdr[6], xsdt_hdr[7]]) as usize;
    if !(36..=1024 * 1024).contains(&xsdt_len) {
        return None;
    }
    // SAFETY: `xsdt_len` is bounded and verified by ACPI checksum below.
    let xsdt = unsafe { core::slice::from_raw_parts(xsdt_addr as *const u8, xsdt_len) };
    let (tag, valid_len) = validate_acpi_sdt(xsdt).ok()?;
    if &tag != b"XSDT" {
        return None;
    }
    let mut res = PlatformResources::default();
    let mut off = 36usize;
    while off + 8 <= valid_len {
        let ptr = u64::from_le_bytes([
            xsdt[off],
            xsdt[off + 1],
            xsdt[off + 2],
            xsdt[off + 3],
            xsdt[off + 4],
            xsdt[off + 5],
            xsdt[off + 6],
            xsdt[off + 7],
        ]);
        off += 8;
        if ptr == 0 {
            continue;
        }
        // SAFETY: Each XSDT entry points to a firmware-resident ACPI SDT with bounded length.
        let hdr = unsafe { core::slice::from_raw_parts(ptr as *const u8, 36) };
        let tlen = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
        if !(36..=1024 * 1024).contains(&tlen) {
            continue;
        }
        // SAFETY: `tlen` is bounded and checksum-verified inside `apply_acpi_table`.
        let tbl = unsafe { core::slice::from_raw_parts(ptr as *const u8, tlen) };
        apply_acpi_table(tbl, &mut res).ok()?;
    }
    if res.gicd_base != 0 || res.pl011_base != 0 {
        Some(res)
    } else {
        None
    }
}

#[allow(unsafe_code)]
pub fn discover_from_dtb(dtb_addr: u64) -> Option<PlatformResources> {
    if dtb_addr == 0 {
        return None;
    }
    // SAFETY: `dtb_addr` was handed over by UEFI Configuration Table (`EFI_DTB_TABLE_GUID`).
    let hdr = unsafe { core::slice::from_raw_parts(dtb_addr as *const u8, 40) };
    let magic = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
    if magic != FDT_MAGIC {
        return None;
    }
    let total = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
    if !(40..=2 * 1024 * 1024).contains(&total) {
        return None;
    }
    // SAFETY: `total` is bounded and parsed safely by `parse_dtb`.
    let blob = unsafe { core::slice::from_raw_parts(dtb_addr as *const u8, total) };
    let res = parse_dtb(blob).ok()?;
    if res.pl011_base != 0 && res.gicd_base != 0 {
        Some(res)
    } else {
        None
    }
}

#[allow(unsafe_code)]
fn enable_pan_and_el1_mmu(cfg: &HandoffConfig<'_>) -> Result<(u64, bool), &'static str> {
    let (text_start, text_end) = (cfg.text_start, cfg.text_end);
    let vbar = &raw const fos_aarch64_vectors as u64;
    if !is_valid_vbar_el1(vbar) || vbar < text_start || text_end.saturating_sub(vbar) < 2048 {
        return Err("vectors_outside_text_range");
    }

    // Mask all EL1 interrupts/exceptions while switching VBAR_EL1 and TTBR0_EL1.
    // SAFETY: Single-core BSP early bring-up before enabling timer IRQs.
    unsafe {
        asm!("msr daifset, #0xf", "isb", options(nomem, nostack));
    }

    // Enable PAN via architectural system register S3_0_C4_C2_3 (bit 22 = PAN).
    // SAFETY: `ArmFeatures::check_required` already verified `ID_AA64MMFR1_EL1.PAN >= 1`.
    unsafe {
        let pan_bit: u64 = 1 << 22;
        asm!("msr s3_0_c4_c2_3, {}", "isb", in(reg) pan_bit, options(nomem, nostack));
    }

    let guard_addr = GUARD_PAGE.get() as u64;
    let rw_addr = RW_DATA_PAGE.get() as u64;

    // SAFETY: Single-core BSP bring-up; `EARLY_TABLES` is 4 KiB aligned and uniquely owned here.
    let l1_phys = unsafe {
        let tables = &mut *EARLY_TABLES.get();
        let l1_phys = &tables.l1 as *const _ as u64;
        let l2_phys = &tables.l2_ram as *const _ as u64;
        let l3_a_phys = &tables.l3_a as *const _ as u64;
        let l3_b_phys = &tables.l3_b as *const _ as u64;
        tables
            .build_virt_early(
                l2_phys, l3_a_phys, l3_b_phys, text_start, text_end, guard_addr, rw_addr,
            )
            .map_err(|_| "early_arm_mmu_build_failed")?;
        if !tables.maps_vectors(l1_phys, vbar) {
            return Err("vector_mapping_invalid");
        }
        l1_phys
    };
    install_vbar_el1();

    // Switch TTBR0_EL1 cleanly to our strict W^X 3-level 4 KiB tables and enforce SCTLR_EL1.WXN=1, SPAN=0.
    // ARMv8 Break-Before-Make: briefly clear SCTLR_EL1.M while running at 1:1 identity PC (zero memory
    // accesses, all operands in registers, DAIF masked) so changing TCR_EL1.T0SZ + TTBR0_EL1 + MAIR_EL1
    // cannot fault against EDK2's old table depth.
    // SAFETY: `l1_phys` identity-maps `[text_start, text_end)` as RO+X+UXN and all RAM/MMIO as RW+PXN+UXN.
    let vectors_valid = unsafe {
        let mut sctlr: u64;
        asm!("mrs {}, sctlr_el1", out(reg) sctlr, options(nomem, nostack));
        sctlr |= (1 << 0) | (1 << 2) | (1 << 12) | (1 << 19); // M | C | I | WXN
        sctlr &= !(1 << 23); // Clear SPAN so PAN is preserved on exception entry.
        let sctlr_mmu_off = sctlr & !1u64;
        asm!(
            "dsb ishst",
            "msr sctlr_el1, {off}",
            "isb",
            "msr mair_el1, {mair}",
            "msr tcr_el1, {tcr}",
            "msr ttbr0_el1, {ttbr}",
            "tlbi vmalle1",
            "dsb ish",
            "isb",
            "msr sctlr_el1, {on}",
            "isb",
            off = in(reg) sctlr_mmu_off,
            mair = in(reg) MAIR_VALUE,
            tcr = in(reg) TCR_VALUE_4K_39BIT,
            ttbr = in(reg) l1_phys,
            on = in(reg) sctlr,
            options(nostack),
        );
        // SAFETY: read back the installed EL1 registers on the BSP. Only
        // inspect our own tables. Never install a probe's invalid vector base.
        let active: u64;
        let installed: u64;
        asm!("mrs {}, ttbr0_el1", "mrs {}, vbar_el1", out(reg) active, out(reg) installed, options(nostack));
        let candidate = if cfg.probe_unmapped_vectors {
            guard_addr
        } else {
            installed
        };
        active == l1_phys
            && installed == vbar
            && (&*EARLY_TABLES.get()).maps_vectors(active, candidate)
    };
    Ok((guard_addr, vectors_valid))
}

#[allow(unsafe_code)]
fn install_vbar_el1() {
    let vbar = &raw const fos_aarch64_vectors as u64;
    // SAFETY: `fos_aarch64_vectors` is 2048-byte aligned and permanently resident.
    unsafe {
        asm!("msr vbar_el1, {}", "isb", in(reg) vbar, options(nomem, nostack));
    }
}

#[allow(unsafe_code)]
fn trigger_brk() {
    // SAFETY: `VBAR_EL1` Synchronous handler catches `EC=0x3C` and advances `ELR_EL1 += 4`.
    unsafe {
        asm!("brk #0", options(nomem, nostack));
    }
}

#[allow(unsafe_code)]
fn trigger_guard_data_abort(guard_addr: u64) -> bool {
    let fslot = &PF_FIXUP_FAULT_PC as *const AtomicU64 as u64;
    let rslot = &PF_FIXUP_RECOVER_PC as *const AtomicU64 as u64;
    let recovered: u32;
    // SAFETY: `VBAR_EL1` Synchronous handler matches `2:` against `PF_FIXUP_FAULT_PC`
    // and redirects `ELR_EL1` to `3:` via `eret`.
    unsafe {
        asm!(
            "adr {fpc}, 2f",
            "adr {rpc}, 3f",
            "str {fpc}, [{fslot}]",
            "str {rpc}, [{rslot}]",
            "dsb ish",
            "2:",
            "ldr {scratch}, [{guard}]",
            "mov {rec:w}, #0",
            "b 4f",
            "3:",
            "mov {rec:w}, #1",
            "4:",
            fpc = out(reg) _,
            rpc = out(reg) _,
            fslot = in(reg) fslot,
            rslot = in(reg) rslot,
            guard = in(reg) guard_addr,
            scratch = out(reg) _,
            rec = out(reg) recovered,
        );
    }
    PF_FIXUP_FAULT_PC.store(0, Ordering::Release);
    PF_FIXUP_RECOVER_PC.store(0, Ordering::Release);
    recovered == 1
}

#[allow(unsafe_code)]
fn run_gic_and_generic_timer_check(
    res: PlatformResources,
    features: ArmFeatures,
) -> Result<(&'static str, usize), &'static str> {
    TIMER_IRQ_COUNT.store(0, Ordering::Release);
    let ppi = res.timer_ppi;
    if !(16..32).contains(&ppi) {
        return Err("invalid_timer_ppi");
    }
    TIMER_PPI_ACTIVE.store(ppi, Ordering::Release);

    // Mask IRQs and silence any residual UEFI timer before configuring GIC (`fos-hoi`).
    // SAFETY: Masking DAIF.I and disabling EL1 physical/virtual timers before GIC init.
    unsafe {
        asm!(
            "msr daifset, #2",
            "msr cntp_ctl_el0, xzr",
            "msr cntv_ctl_el0, xzr",
            "isb",
            options(nomem, nostack),
        );
    }

    let source_name = if res.gic_version == 3 && res.gicr_base != 0 && features.gic_sysregs {
        GIC_ACTIVE_VER.store(3, Ordering::Release);
        // Enable GICv3 Distributor (ARE_NS | EnableGrp1NS).
        let ctlr = mmio_read32(res.gicd_base);
        mmio_write32(res.gicd_base, ctlr | (1 << 4) | (1 << 1));

        // Wake Redistributor (clear ProcessorSleep, wait for ChildrenAsleep == 0).
        let waker_addr = res.gicr_base + 0x0014;
        let waker = mmio_read32(waker_addr) & !(1 << 1);
        mmio_write32(waker_addr, waker);
        for _ in 0..1_000_000 {
            if (mmio_read32(waker_addr) & (1 << 2)) == 0 {
                break;
            }
        }

        // Configure PPI in Redistributor SGI_base (+0x10000); clear any stale pending/active state.
        let sgi = res.gicr_base + 0x1_0000;
        mmio_write32(sgi + 0x0280, 1u32 << ppi); // GICR_ICPENDR0
        mmio_write32(sgi + 0x0380, 1u32 << ppi); // GICR_ICACTIVER0
        let grp0 = mmio_read32(sgi + 0x0080);
        mmio_write32(sgi + 0x0080, grp0 | (1u32 << ppi));
        mmio_write8(sgi + 0x0400 + u64::from(ppi), 0x80);
        mmio_write32(sgi + 0x0100, 1u32 << ppi);

        // Enable GICv3 CPU system register interface.
        // SAFETY: `features.gic_sysregs` verified `ID_AA64PFR0_EL1.GIC >= 1`.
        unsafe {
            let mut sre: u64;
            asm!("mrs {}, s3_0_c12_c12_5", out(reg) sre, options(nomem, nostack));
            sre |= 1;
            asm!("msr s3_0_c12_c12_5, {}", "isb", in(reg) sre, options(nomem, nostack));
            let pmr: u64 = 0xFF;
            asm!("msr s3_0_c4_c6_0, {}", in(reg) pmr, options(nomem, nostack));
            asm!("msr s3_0_c12_c12_3, xzr", options(nomem, nostack)); // ICC_BPR1_EL1 = 0
            let en: u64 = 1;
            asm!("msr s3_0_c12_c12_7, {}", "isb", in(reg) en, options(nomem, nostack));
        }
        "gicv3_generic_timer"
    } else {
        GIC_ACTIVE_VER.store(2, Ordering::Release);
        let gicc = if res.gicc_base != 0 {
            res.gicc_base
        } else {
            0x0801_0000
        };
        GICC_BASE_ACTIVE.store(gicc, Ordering::Release);
        mmio_write32(res.gicd_base + 0x0280, 1u32 << ppi); // GICD_ICPENDR0
        mmio_write32(res.gicd_base + 0x0380, 1u32 << ppi); // GICD_ICACTIVER0
        mmio_write8(res.gicd_base + 0x0400 + u64::from(ppi), 0x80);
        mmio_write32(res.gicd_base, 1);
        mmio_write32(res.gicd_base + 0x0100, 1u32 << ppi);
        mmio_write32(gicc + 0x0004, 0xFF);
        mmio_write32(gicc, 1);
        "gicv2_generic_timer"
    };

    // Read CNTFRQ_EL0 and arm physical timer (~5ms) while IRQ is MASKED!
    let freq: u64;
    // SAFETY: Reading CNTFRQ_EL0 and writing CNTP_TVAL_EL0/CNTP_CTL_EL0 are architectural EL1 ops.
    unsafe {
        asm!("mrs {}, cntfrq_el0", out(reg) freq, options(nomem, nostack));
        let tval = (freq / 200).max(1000);
        asm!("msr cntp_tval_el0, {}", in(reg) tval, options(nomem, nostack));
        let ctl: u64 = 1; // ENABLE=1, IMASK=0
        asm!("msr cntp_ctl_el0, {}", "isb", in(reg) ctl, options(nomem, nostack));
    }

    // Spin until ISTATUS (bit 2 of CNTP_CTL_EL0) asserts while IRQs remain masked!
    for _ in 0..20_000_000 {
        let ctl: u64;
        // SAFETY: Read-only status poll of CNTP_CTL_EL0.
        unsafe {
            asm!("mrs {}, cntp_ctl_el0", out(reg) ctl, options(nomem, nostack));
        }
        if (ctl & (1 << 2)) != 0 {
            break;
        }
        core::hint::spin_loop();
    }
    if TIMER_IRQ_COUNT.load(Ordering::Acquire) != 0 {
        return Err("timer_irq_delivered_while_masked");
    }

    // Now unmask IRQs -> deferred PPI MUST fire immediately!
    // SAFETY: `VBAR_EL1` IRQ handler acknowledges and disables timer cleanly.
    unsafe {
        asm!("msr daifclr, #2", "isb", options(nomem, nostack));
    }
    for _ in 0..10_000_000 {
        if TIMER_IRQ_COUNT.load(Ordering::Acquire) >= 1 {
            break;
        }
        core::hint::spin_loop();
    }
    // SAFETY: Re-mask IRQs after timer delivery is verified.
    unsafe {
        asm!("msr daifset, #2", "isb", options(nomem, nostack));
    }

    let fired = TIMER_IRQ_COUNT.load(Ordering::Acquire);
    if fired == 0 {
        return Err("generic_timer_irq_did_not_fire");
    }
    Ok((source_name, fired))
}

/// Complete `FRM.03` G0 bare-metal bring-up after UEFI `ExitBootServices`.
/// Emits strict `LAB.06` ordered `FOS_BOOT:` markers on PL011 and powers off via PSCI.
pub fn early_bringup(cfg: HandoffConfig<'_>) -> ! {
    compiler_fence(Ordering::SeqCst);

    // 1. Discover platform resources from ACPI and/or DTB (updates PL011_BASE immediately if present).
    let acpi_res = discover_from_acpi(cfg.acpi_rsdp);
    let dtb_res = discover_from_dtb(cfg.dtb_ptr);
    let (desc_label, resources) = match (acpi_res, dtb_res) {
        (Some(a), Some(d)) => {
            if a.pl011_base != 0 {
                PL011_BASE.store(a.pl011_base, Ordering::Release);
            }
            if !a.agrees_on_essentials(d) {
                emit_marker("handoff", cfg.attempt, "reason=acpi_dtb_mismatch", false);
                psci_system_off();
            }
            ("acpi_and_dtb", a)
        }
        (Some(a), None) => {
            if a.pl011_base == 0 || a.gicd_base == 0 {
                psci_system_off();
            }
            PL011_BASE.store(a.pl011_base, Ordering::Release);
            (DiscoverySource::Acpi.as_str(), a)
        }
        (None, Some(d)) => {
            if d.pl011_base == 0 || d.gicd_base == 0 {
                psci_system_off();
            }
            PL011_BASE.store(d.pl011_base, Ordering::Release);
            (DiscoverySource::DeviceTree.as_str(), d)
        }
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

    // 2. Check required ARMv8.1+ features and requested granule (§§6.6, 6.8).
    let raw_ids = probe_arm_ids();
    let features = ArmFeatures::from_raw(raw_ids);
    if let Err(missing) = features.check_required(cfg.requested_granule) {
        let mut details = MarkerBuf::new();
        let _ = write!(details, "missing={}", missing.as_str());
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
    let rndr_words = if !cfg.disable_hw_rng && features.rndr {
        sample_rndr_words()
    } else {
        None
    };
    let mut seed = match condition_boot_entropy(cfg.firmware_seed, rndr_words) {
        Ok(s) => s,
        Err(_) => {
            emit_marker("handoff", cfg.attempt, "reason=no_entropy_source", false);
            psci_system_off();
        }
    };
    let _canary_draw = seed.next_u64();
    let sources = seed.provenance().source_count();
    seed.zeroize();

    let mut handoff_details = MarkerBuf::new();
    let _ = write!(
        handoff_details,
        "el={} granule={} desc={} pan=1 lse=1 gic={} entropy_sources={} transfer_wiped={}",
        features.current_el,
        cfg.requested_granule,
        desc_label,
        resources.gic_version,
        sources,
        u8::from(cfg.transfer_secret_zeroized),
    );
    emit_marker("handoff", cfg.attempt, handoff_details.as_str(), true);

    // 4. Enable PAN and load strict W^X EL1 translation tables (`SCTLR_EL1.WXN = 1`, guard unmapped).
    let (guard_addr, vectors_valid) = match enable_pan_and_el1_mmu(&cfg) {
        Ok(addr) => addr,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            let _ = write!(details, "reason={reason}");
            emit_marker("mmu", cfg.attempt, details.as_str(), false);
            psci_system_off();
        }
    };
    let mut mmu_details = MarkerBuf::new();
    let _ = write!(
        mmu_details,
        "granule=4096 levels=3 pan=1 wx=enforced wxn=1 guard=unmapped pl011={:x} gicd={:x} gicr={:x} hvc={}",
        resources.pl011_base,
        resources.gicd_base,
        resources.gicr_base,
        u8::from(resources.psci_hvc),
    );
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

    let pf_recovered = trigger_guard_data_abort(guard_addr);
    let pf_hits = PF_COUNT.load(Ordering::Acquire);
    let pf_far = PF_LAST_FAR.load(Ordering::Acquire);
    let pf_dfsc = PF_LAST_DFSC.load(Ordering::Acquire);
    if !pf_recovered || pf_hits != 1 || pf_far != guard_addr || !is_translation_fault(pf_dfsc) {
        emit_marker(
            "trap",
            cfg.attempt,
            "reason=translation_fault_not_caught",
            false,
        );
        psci_system_off();
    }

    let mut trap_details = MarkerBuf::new();
    let _ = write!(
        trap_details,
        "vectors_mapped=1 brk_ec=0x3c brk_count={bp_hits} abort_ec=0x25 abort_count={pf_hits} dfsc={pf_dfsc} far_matched=1",
    );
    emit_marker("trap", cfg.attempt, trap_details.as_str(), true);

    // 6. Configure GIC + Generic Timer with masked-during-init verification (`fos-hoi`).
    let (timer_src, timer_irqs) = match run_gic_and_generic_timer_check(resources, features) {
        Ok(v) => v,
        Err(reason) => {
            let mut details = MarkerBuf::new();
            let _ = write!(details, "reason={reason}");
            emit_marker("timer", cfg.attempt, details.as_str(), false);
            psci_system_off();
        }
    };
    let mut timer_details = MarkerBuf::new();
    let _ = write!(
        timer_details,
        "source={timer_src} ppi={} irqs={timer_irqs} deferred_while_masked=1",
        resources.timer_ppi,
    );
    emit_marker("timer", cfg.attempt, timer_details.as_str(), true);

    // 7. Terminal success marker + clean PSCI SYSTEM_OFF!
    emit_marker("ready", cfg.attempt, "granule=4096 status=brought_up", true);
    psci_system_off();
}
