//! x86_64 64-bit IDT descriptor encoding, exception vectors, and fault-fixup table (plan §6.5).
//! 100% safe Rust.

use crate::paging::is_canonical_48;

pub const IDT_ENTRIES: usize = 256;

/// Architectural exception vectors exercised in `FRM.02` (`fos-721`).
pub const VECTOR_BP: usize = 3;
pub const VECTOR_NMI: usize = 2;
pub const VECTOR_DF: usize = 8;
pub const VECTOR_PF: usize = 14;
pub const VECTOR_MC: usize = 18;
pub const VECTOR_TIMER: usize = 32;
/// The timer ends a program's turn (`fos-3k4gv`). It is not `VECTOR_TIMER`, whose
/// deliveries the boot counts exactly. The next two end a turn as well.
pub const VECTOR_TICK: usize = 33;
/// A processor has to look which thread it runs (`fos-gmu0o.3.2`): its own timer
/// raises this, or the processor itself does.
pub const VECTOR_LOOK: usize = 34;
/// The same, raised by another processor. With one vector for both, an interrupt of
/// the timer that comes late would pass for a call that never came.
pub const VECTOR_CALL: usize = 35;
/// The vector Frame routes the boot disk's MSI-X entry to.
pub const VECTOR_MSIX: usize = 0x40;
pub const VECTOR_SPURIOUS: usize = 255;

/// #PF for a supervisor data store blocked by a present read-only mapping.
pub const fn boot_info_write_fault(info: u64, cr2: u64, error: u64) -> bool {
    cr2 == info && error == 0b11
}

/// 64-bit interrupt gate type attribute: Present(1) | DPL(0) | Interrupt Gate(0xE).
pub const GATE_INTERRUPT_KERNEL: u8 = 0x8E;

/// 16-byte x86_64 Interrupt Descriptor Table entry.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IdtEntry {
    pub offset_low: u16,
    pub selector: u16,
    pub ist: u8,
    pub type_attr: u8,
    pub offset_mid: u16,
    pub offset_high: u32,
    pub zero: u32,
}

impl IdtEntry {
    pub const MISSING: Self = Self {
        offset_low: 0,
        selector: 0,
        ist: 0,
        type_attr: 0,
        offset_mid: 0,
        offset_high: 0,
        zero: 0,
    };

    /// Encode a 64-bit kernel interrupt gate targeting `handler` in segment `cs_selector`.
    /// Rejects non-canonical handler addresses and out-of-range IST slots (`0..=7`).
    pub const fn interrupt_gate(handler: u64, cs_selector: u16, ist: u8) -> Option<Self> {
        if !is_canonical_48(handler) || ist > 7 || cs_selector == 0 || (cs_selector & 0x7) != 0 {
            return None;
        }
        Some(Self {
            offset_low: (handler & 0xFFFF) as u16,
            selector: cs_selector,
            ist,
            type_attr: GATE_INTERRUPT_KERNEL,
            offset_mid: ((handler >> 16) & 0xFFFF) as u16,
            offset_high: (handler >> 32) as u32,
            zero: 0,
        })
    }

    /// Reconstruct the 64-bit handler address encoded in this gate.
    pub const fn handler_addr(self) -> u64 {
        (self.offset_low as u64)
            | ((self.offset_mid as u64) << 16)
            | ((self.offset_high as u64) << 32)
    }

    pub const fn is_present(self) -> bool {
        (self.type_attr & 0x80) != 0
    }
}

/// Packed `lidt` descriptor (`limit` + 64-bit linear `base`).
#[repr(C, packed)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IdtPointer {
    pub limit: u16,
    pub base: u64,
}

/// 256-entry Interrupt Descriptor Table.
#[repr(C, align(4096))]
pub struct Idt {
    pub entries: [IdtEntry; IDT_ENTRIES],
}

impl Idt {
    pub const fn empty() -> Self {
        Self {
            entries: [IdtEntry::MISSING; IDT_ENTRIES],
        }
    }

    pub fn set_gate(
        &mut self,
        vector: usize,
        handler: u64,
        cs_selector: u16,
        ist: u8,
    ) -> Result<(), &'static str> {
        if vector >= IDT_ENTRIES {
            return Err("vector out of range");
        }
        let gate =
            IdtEntry::interrupt_gate(handler, cs_selector, ist).ok_or("invalid gate parameters")?;
        self.entries[vector] = gate;
        Ok(())
    }

    pub fn pointer(&self) -> IdtPointer {
        IdtPointer {
            limit: (core::mem::size_of::<Self>() - 1) as u16,
            base: self as *const Self as u64,
        }
    }
}

/// Checked fault-fixup mapping (`fault_ip -> recover_ip`) for deliberate `#PF` probes and
/// bounded user-copy recovery (plan §6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FaultFixup {
    pub fault_ip: u64,
    pub recover_ip: u64,
}

/// Resolve a faulting instruction pointer against the registered fixup table.
pub fn lookup_fixup(table: &[FaultFixup], rip: u64) -> Option<u64> {
    for entry in table {
        if entry.fault_ip == rip && is_canonical_48(entry.recover_ip) {
            return Some(entry.recover_ip);
        }
    }
    None
}

/// Validate return RIP canonicality before `SYSRET` / modified `IRETQ` (plan §6.5).
pub const fn validate_return_rip(rip: u64, user_mode: bool) -> bool {
    if !is_canonical_48(rip) {
        return false;
    }
    if user_mode {
        rip < 0x0000_8000_0000_0000
    } else {
        true
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn interrupt_gate_rejects_null_ldt_and_non_ring0_selectors() {
        let handler = 0xFFFF_8000_0010_0000;
        for bad in [0x0000, 0x0001, 0x0002, 0x0003, 0x0004, 0x000C, 0x000B] {
            assert_eq!(
                IdtEntry::interrupt_gate(handler, bad, 0),
                None,
                "selector {bad:#x} must be rejected"
            );
        }
        assert!(IdtEntry::interrupt_gate(handler, 0x0008, 0).is_some());
    }
}
