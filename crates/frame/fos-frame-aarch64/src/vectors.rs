//! aarch64 `ESR_EL1` exception syndrome decoding and fault-fixup lookup (`fos-hoi`, §6.6).
//! 100% safe Rust.

pub const EC_SVC64: u8 = 0x15;
pub const EC_DATA_ABORT_SAME_EL: u8 = 0x25;
pub const EC_BRK64: u8 = 0x3C;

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
