//! `FRM.07` secondary start on aarch64 (plan §6.7, `docs/spec/smp.md`): which
//! processors the boot processor starts, their stacks, the record they read
//! with the MMU off, the PSCI `CPU_ON` sequence and its report. The
//! privileged steps are in `hw`; everything here is safe and runs on the
//! host too.

use core::fmt::{self, Write as _};

use crate::discovery::{Cpus, MAX_CPUS};
use crate::markers::{MarkerBuf, is_valid_attempt};
pub use fos_frame_api::smp::{CpuPlace, SmpReport, Wait, slot};

/// Other processors one boot can start.
pub const MAX_APS: usize = MAX_CPUS - 1;
/// Each processor's stack is two pages. A secondary takes its exceptions on it
/// too, and enters EL0 from it (`fos-zpsb`).
pub const STACK_SHIFT: u32 = 13;
pub const STACK_BYTES: u64 = 1 << STACK_SHIFT;
/// The early tables map RAM read-write within 1–2 GiB.
pub const STACK_BASE: u64 = 1 << 30;
pub const STACK_LIMIT: u64 = 2 << 30;
/// PSCI `CPU_ON`, SMC64 calling convention, and its success status.
pub const PSCI_CPU_ON: u64 = 0xC400_0003;
pub const PSCI_SUCCESS: i64 = 0;
const PAGE: u64 = 4096;
/// MPIDR's affinity fields: Aff3 (bits 39:32) and Aff2..Aff0 (bits 23:0).
const AFFINITY: u64 = 0xFF_00FF_FFFF;

/// The packed affinity `Aff3:Aff2:Aff1:Aff0` of an MPIDR as a description
/// gives it, or `None` when bits outside the affinity fields are set.
pub const fn affinity(mpidr: u64) -> Option<u32> {
    if mpidr & !AFFINITY != 0 {
        None
    } else {
        Some(pack(mpidr))
    }
}

/// The packed affinity of a live `MPIDR_EL1`, whose other bits are flags.
pub const fn own_affinity(mpidr_el1: u64) -> u32 {
    pack(mpidr_el1)
}

/// `Aff3` from bits 39:32 and `Aff2..Aff0` from bits 23:0. Every other bit
/// drops out: bits 31:24 by the mask, bits 63:40 by the truncation.
const fn pack(mpidr: u64) -> u32 {
    (((mpidr >> 32) << 24) | (mpidr & 0xFF_FFFF)) as u32
}

/// The GICv3 redistributor of the processor with this packed affinity, in the
/// run of them that starts at `first`: GICR_TYPER names each one's processor,
/// and says which is the last. `read` reads a 32-bit register. The early
/// tables map devices below 1 GiB only.
pub fn redistributor(first: u64, affinity: u32, read: impl Fn(u64) -> u32) -> Option<u64> {
    let limit = STACK_BASE;
    let len = limit.saturating_sub(first);
    redistributor_bounded(first, len, affinity, read)
}

/// Bounded GICv3 redistributor scan within `[first, min(first + len, STACK_BASE))`,
/// ensuring both RD_base and SGI_base (`+0x1_0000..+0x2_0000`) stay strictly inside
/// the firmware-advertised GICR region and below Normal RAM (`STACK_BASE`).
pub fn redistributor_bounded(
    first: u64,
    len: u64,
    affinity: u32,
    read: impl Fn(u64) -> u32,
) -> Option<u64> {
    let limit = first.checked_add(len)?.min(STACK_BASE);
    let mut frame = first;
    for _ in 0..MAX_CPUS {
        if frame == 0
            || !frame.is_multiple_of(0x1_0000)
            || frame.checked_add(0x2_0000).is_none_or(|end| end > limit)
        {
            break;
        }
        let kind = read(frame + 0x0008);
        // GICv4 adds two 64 KiB frames for virtual interrupts.
        let frames = if kind & (1 << 1) != 0 { 4u64 } else { 2u64 };
        let stride = frames << 16;
        if frame.checked_add(stride).is_none_or(|end| end > limit) {
            break;
        }
        if read(frame + 0x000C) == affinity {
            return Some(frame);
        }
        if kind & (1 << 4) != 0 {
            break;
        }
        frame += stride;
    }
    None
}

/// The part of ICC_SGI1R_EL1 that names the one processor with this packed
/// affinity: its Aff3, Aff2 and Aff1, the range of sixteen that its Aff0 is in,
/// and its bit there. Bits 27:24 are for the interrupt (`fos-gmu0o.3.2`).
pub const fn sgi_target(affinity: u32) -> u64 {
    let [aff0, aff1, aff2, aff3] = affinity.to_le_bytes();
    (aff3 as u64) << 48
        | ((aff0 >> 4) as u64) << 44
        | (aff2 as u64) << 32
        | (aff1 as u64) << 16
        | 1 << (aff0 & 15)
}

/// The MPIDR that `CPU_ON` names for a packed affinity.
pub const fn mpidr(affinity: u32) -> u64 {
    ((affinity as u64 >> 24) << 32) | (affinity as u64 & 0xFF_FFFF)
}

/// The number of the processor in this slot, if the boot processor's own is `boot`.
/// The boot processor is 0. The others count from 1 in the order of their slots,
/// without a gap (`fos-gmu0o.3.2`).
pub const fn number(slot: usize, boot: usize) -> usize {
    if slot == boot {
        0
    } else if slot < boot {
        slot + 1
    } else {
        slot
    }
}

/// The slot of the processor that has this [`number`].
pub const fn slot_of(number: usize, boot: usize) -> usize {
    if number == 0 {
        boot
    } else if number <= boot {
        number - 1
    } else {
        number
    }
}

/// What `CPU_ON` hands the entry in x0: `generation << 32 | slot`.
pub const fn context(slot: usize, generation: u16) -> u64 {
    ((generation as u64) << 32) | (slot as u64 & 0xFFFF_FFFF)
}

/// Why no processor was started.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmpRefusal {
    AcpiDtbMismatch,
    /// More than `MAX_APS` other processors: the count listed.
    OverLimit(usize),
    NoPage,
    ReaderUnlisted,
}

impl SmpRefusal {
    pub const fn reason(self) -> &'static str {
        match self {
            Self::AcpiDtbMismatch => "acpi_dtb_mismatch",
            Self::OverLimit(_) => "over_limit",
            Self::NoPage => "no_page",
            Self::ReaderUnlisted => "reader_unlisted",
        }
    }
}

/// Offsets in the boot record, shared with the assembly in `hw`.
pub mod layout {
    pub const MAIR: usize = 0;
    pub const TCR: usize = 8;
    pub const TTBR0: usize = 16;
    pub const SCTLR: usize = 24;
    pub const STACKS: usize = 32;
    pub const COUNT: usize = 40;
    pub const TTBR1: usize = 48;
    pub const WORDS: usize = 7;
}

/// What a secondary reads with its MMU off: the boot processor's
/// translation registers and SCTLR, the stack base and the slot count.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Boot {
    pub mair: u64,
    pub tcr: u64,
    pub ttbr0: u64,
    pub sctlr: u64,
    pub stacks: u64,
    pub count: u64,
    pub ttbr1: u64,
}

impl Boot {
    /// The record's words, word *i* at byte offset `8 * i`.
    pub const fn words(self) -> [u64; layout::WORDS] {
        [
            self.mair,
            self.tcr,
            self.ttbr0,
            self.sctlr,
            self.stacks,
            self.count,
            self.ttbr1,
        ]
    }
}

/// The processors to start and their stacks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApPlan {
    cpus: Cpus,
    stacks: u64,
}

impl ApPlan {
    /// The processors the descriptions list, the boot processor among them.
    /// With both, their lists must be equal.
    pub fn new(acpi: Option<&Cpus>, dtb: Option<&Cpus>) -> Result<Self, SmpRefusal> {
        let cpus = match (acpi, dtb) {
            (Some(a), Some(d)) if a != d => return Err(SmpRefusal::AcpiDtbMismatch),
            (Some(c), _) | (None, Some(c)) => *c,
            (None, None) => Cpus::default(),
        };
        if cpus.listed() > MAX_CPUS {
            return Err(SmpRefusal::OverLimit(cpus.listed()));
        }
        Ok(Self { cpus, stacks: 0 })
    }

    /// The listed processors' packed affinities: slot *i* is entry *i*.
    pub fn ids(&self) -> &[u32] {
        self.cpus.ids()
    }

    /// Processors listed, the boot processor included.
    pub const fn listed(&self) -> usize {
        self.cpus.listed()
    }

    pub const fn stacks(&self) -> u64 {
        self.stacks
    }

    /// A stack for each listed processor, the boot processor's included.
    pub const fn stack_bytes(&self) -> u64 {
        self.cpus.listed() as u64 * STACK_BYTES
    }

    /// Reserve the stacks with `allocate(pages, below)`, which returns the
    /// base of `pages` pages ending at or below `below`. A machine with only
    /// the boot processor reserves nothing.
    pub fn reserve(
        mut self,
        mut allocate: impl FnMut(usize, u64) -> Option<u64>,
    ) -> Result<Self, SmpRefusal> {
        if self.listed() <= 1 {
            return Ok(self);
        }
        let bytes = self.stack_bytes();
        self.stacks = allocate((bytes / PAGE) as usize, STACK_LIMIT)
            .filter(|&base| {
                base.is_multiple_of(PAGE)
                    && base >= STACK_BASE
                    && base
                        .checked_add(bytes)
                        .is_some_and(|end| end <= STACK_LIMIT)
            })
            .ok_or(SmpRefusal::NoPage)?;
        Ok(self)
    }

    /// Whether `mapped(start, len)` holds for the stacks.
    pub fn memory_mapped(&self, mapped: impl Fn(u64, u64) -> bool) -> bool {
        self.stacks == 0 || mapped(self.stacks, self.stack_bytes())
    }

    /// The boot record, given the boot processor's live registers.
    pub fn boot(
        &self,
        mair: u64,
        tcr: u64,
        [ttbr0, ttbr1]: [u64; 2],
        sctlr: u64,
    ) -> Result<Boot, SmpRefusal> {
        if self.stacks == 0 {
            return Err(SmpRefusal::NoPage);
        }
        Ok(Boot {
            mair,
            tcr,
            ttbr0,
            sctlr,
            stacks: self.stacks,
            count: self.listed() as u64,
            ttbr1,
        })
    }
}

/// What the start sequence drives: PSCI, the generic counter and the report
/// words.
pub trait Machine {
    /// `CPU_ON` for `mpidr` at the entry, with `context`: PSCI's status.
    fn cpu_on(&mut self, mpidr: u64, context: u64) -> i64;
    /// The generic counter.
    fn count(&mut self) -> u64;
    fn open(&mut self, slot: usize, word: u64);
    fn read(&mut self, slot: usize) -> u64;
    /// Swap `to` into the slot if it holds `from`; otherwise what it holds.
    fn close(&mut self, slot: usize, from: u64, to: u64) -> Result<u64, u64>;
}

/// Start each listed processor other than the `reader` in turn, as
/// `generation`, and `wait` for its report. A processor joins only by
/// reporting inside its own window.
pub fn start(
    plan: &ApPlan,
    reader: u32,
    generation: u16,
    mut wait: Wait,
    m: &mut impl Machine,
) -> Result<SmpReport, SmpRefusal> {
    if !plan.ids().contains(&reader) {
        return Err(SmpRefusal::ReaderUnlisted);
    }
    let mut report = SmpReport::new(plan.listed());
    let open = slot::open(generation);
    for (at, &id) in plan.ids().iter().enumerate() {
        if id == reader {
            continue;
        }
        m.open(at, open);
        let answer = if m.cpu_on(mpidr(id), context(at, generation)) == PSCI_SUCCESS {
            let (begun, mut ticks) = (m.count(), 0);
            let found = loop {
                let found = slot::id(m.read(at), generation);
                if found.is_some() {
                    break found;
                }
                ticks = m.count().wrapping_sub(begun);
                if wait.is_over(ticks) {
                    break None;
                }
            };
            wait.took(ticks);
            found
        } else {
            None
        };
        // Close the window. If the report won the race, it counts.
        let close = || m.close(at, open, slot::closed(generation));
        report.count(id, slot::settle(answer, close, generation));
    }
    Ok(report)
}

/// The `FOS_SMP:start` line.
pub fn smp_line(
    attempt: &str,
    result: &Result<SmpReport, SmpRefusal>,
) -> Result<MarkerBuf, fmt::Error> {
    if !is_valid_attempt(attempt) {
        return Err(fmt::Error);
    }
    let mut out = MarkerBuf::new();
    write!(out, "FOS_SMP:start arch=aarch64 attempt={attempt} ")?;
    match result {
        Ok(r) => {
            r.write_counts(&mut out)?;
            writeln!(out, " {}", if r.complete() { "ok" } else { "fail" })?;
        }
        Err(e) => {
            write!(out, "reason={}", e.reason())?;
            if let SmpRefusal::OverLimit(listed) = e {
                write!(out, " listed={listed}")?;
            }
            writeln!(out, " fail")?;
        }
    }
    Ok(out)
}

#[cfg(test)]
mod audit_tests {
    use super::*;

    #[test]
    fn redistributor_never_returns_frame_whose_sgi_base_hits_stack_base_or_past_region() {
        // First frame at 0x3FFD_0000 does not match; next frame 0x3FFF_0000 would place
        // SGI_base at 0x4000_0000 (STACK_BASE / Normal RAM) and must be refused.
        let found = redistributor(0x3FFD_0000, 1, |addr| match addr {
            0x3FFD_0008 => 0,
            0x3FFD_000C => 0,
            _ => panic!("must not read truncated GICR frame at {addr:#x}"),
        });
        assert_eq!(found, None);

        // Bounded scan stops at advertised firmware GICR length (1 * 128 KiB).
        let bounded = redistributor_bounded(0x080A_0000, 0x2_0000, 1, |addr| match addr {
            0x080A_0008 => 0,
            0x080A_000C => 0,
            _ => panic!("must not walk past advertised GICR len at {addr:#x}"),
        });
        assert_eq!(bounded, None);
    }
}
