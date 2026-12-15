//! aarch64 `ESR_EL1` exception syndrome decoding and fault-fixup lookup (`fos-hoi`, §6.6).
//! 100% safe Rust.

pub const EC_SVC64: u8 = 0x15;
pub const EC_DATA_ABORT_SAME_EL: u8 = 0x25;
pub const EC_BRK64: u8 = 0x3C;

use fos_frame_api::trap::UserStep;

#[derive(Clone, Copy, Debug)]
pub struct UserImage {
    pub program: u64,
    pub gateway: u64,
    pub stack: u64,
    pub info: u64,
    pub boot_file: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct UserTrap {
    pub pc: u64,
    pub sp: u64,
    pub status: u64,
    pub syndrome: u64,
    pub far: u64,
    pub value: u64,
    pub mask: u64,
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
        if trap.syndrome != 0x5600_0000 {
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
