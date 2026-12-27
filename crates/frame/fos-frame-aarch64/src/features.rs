//! aarch64 system ID register feature decoder and policy checks (plan §§6.6, 6.8).
//! 100% safe Rust.

pub const GRANULE_4K: u32 = 4096;
pub const GRANULE_16K: u32 = 16384;

/// Relative CNTP_TVAL_EL0 counts for the masked probe and worker turns.
/// CNTFRQ_EL0 supplies a 32-bit frequency. At most 5 ms of this counter
/// always fits in a positive signed 32-bit TVAL.
#[derive(Clone, Copy)]
pub struct BootTimer {
    pub frequency_hz: u64,
    pub probe_ticks: u64,
    pub worker_ticks: u64,
}

impl BootTimer {
    /// CNTP_CTL_EL0 has ENABLE=1, IMASK=0 and ISTATUS=1.
    pub const fn pending(control: u64) -> bool {
        control & 0b111 == 0b101
    }

    /// Whether the timer raised the interrupt that has come. The controller can
    /// still pass one on from before the timer was turned off. Nobody waits for
    /// that one, so it counts for nothing.
    pub const fn raised(control: u64) -> Option<u64> {
        if control & 1 == 0 {
            None
        } else {
            Some(control)
        }
    }

    /// Whether the interrupt with this number, as the controller gives it, may end a turn of user mode.
    /// The timer's may, also when it comes late: a page fault ended the entry just before it, and the
    /// timer was armed again for the rest of the turn. Then it has not expired now, or the controller has
    /// nothing to name any more (1020 to 1023). The turn is a little shorter then.
    pub const fn ends_turn(number: u32, timer: u32) -> bool {
        number == timer || matches!(number, 1020..=1023)
    }

    /// A bad PPI must wake the wait loop to report failure. Reserve the
    /// saturated count as a sticky fault until the next boot.
    pub const fn next_irq_count(previous: usize, control: u64) -> usize {
        if Self::pending(control) {
            previous.saturating_add(1)
        } else {
            usize::MAX
        }
    }

    /// Return the actual count only if this arm produced exactly one valid PPI.
    pub fn check_irq(previous: usize, observed: usize) -> Result<usize, &'static str> {
        if observed == usize::MAX || observed < previous {
            return Err("generic_timer_invalid_irq");
        }
        if observed == previous {
            return Err("generic_timer_irq_did_not_fire");
        }
        if observed != previous + 1 {
            return Err("generic_timer_multiple_irqs");
        }
        Ok(observed)
    }

    /// The generic counter as a clock.
    pub fn clock(
        frequency_hz: u64,
        provenance: fos_frame_api::Provenance,
    ) -> Result<fos_frame_api::time::MonotonicClock, &'static str> {
        use fos_frame_api::time::{CpuTimerCaps, MonotonicClock};
        use fos_frame_api::trap::Isa;

        if frequency_hz > u64::from(u32::MAX) {
            return Err("invalid_timer_frequency");
        }
        let caps = CpuTimerCaps {
            isa: Isa::Aarch64,
            arm_cntfrq_hz: Some(frequency_hz),
            provenance,
            cpuid_tsc_deadline: false,
            invariant_tsc: false,
            cpuid_tsc_hz: None,
            hpet_hz: None,
            acpi_pm_hz: None,
            paravirt_hz: None,
        };
        MonotonicClock::calibrate(1, caps, None).map_err(|_| "invalid_timer_frequency")
    }

    pub fn from_frequency(
        frequency_hz: u64,
        provenance: fos_frame_api::Provenance,
    ) -> Result<Self, &'static str> {
        let clock = Self::clock(frequency_hz, provenance)?;
        let ticks = |ns| {
            clock
                .ns_to_timer_ticks_ceil(ns)
                .map_err(|_| "invalid_timer_interval")
        };
        Ok(Self {
            frequency_hz,
            probe_ticks: ticks(5_000_000)?.max(1_000),
            worker_ticks: ticks(4_000_000)?,
        })
    }
}

/// Raw ARMv8 system ID register values sampled at early EL1 bring-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawArmIds {
    /// `CurrentEL` register value (EL encoded in bits `[3:2]`).
    pub current_el_raw: u64,
    pub id_aa64mmfr0_el1: u64,
    pub id_aa64mmfr1_el1: u64,
    pub id_aa64isar0_el1: u64,
    pub id_aa64pfr0_el1: u64,
    pub midr_el1: u64,
}

/// Decoded aarch64 architectural feature profile (§6.6, §6.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ArmFeatures {
    pub current_el: u8,
    pub granule_4k: bool,
    pub granule_16k: bool,
    pub pa_bits: u8,
    pub pan: bool,
    pub lse: bool,
    pub rndr: bool,
    pub gic_sysregs: bool,
}

/// Required aarch64 feature or granule refusal (fail closed; no Armv8.0 fallback under §6.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingArmFeature {
    InvalidExceptionLevel,
    UnsupportedGranule,
    Pan,
    Lse,
}

impl MissingArmFeature {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidExceptionLevel => "exception_level",
            Self::UnsupportedGranule => "unsupported_granule",
            Self::Pan => "pan",
            Self::Lse => "lse",
        }
    }
}

impl ArmFeatures {
    pub const fn from_raw(raw: RawArmIds) -> Self {
        let current_el = ((raw.current_el_raw >> 2) & 0x3) as u8;
        let tgran4 = (raw.id_aa64mmfr0_el1 >> 28) & 0xF;
        let tgran16 = (raw.id_aa64mmfr0_el1 >> 20) & 0xF;
        let pa_code = (raw.id_aa64mmfr0_el1 & 0xF) as u8;
        let pa_bits = match pa_code {
            0 => 32,
            1 => 36,
            2 => 40,
            3 => 42,
            4 => 44,
            5 => 48,
            6 => 52,
            _ => 32,
        };
        let pan_field = (raw.id_aa64mmfr1_el1 >> 20) & 0xF;
        let atomic_field = (raw.id_aa64isar0_el1 >> 20) & 0xF;
        let rndr_field = (raw.id_aa64isar0_el1 >> 60) & 0xF;
        let gic_field = (raw.id_aa64pfr0_el1 >> 24) & 0xF;

        Self {
            current_el,
            granule_4k: tgran4 == 0x0 || tgran4 == 0x1,
            granule_16k: tgran16 == 0x1 || tgran16 == 0x2,
            pa_bits,
            pan: pan_field >= 1,
            lse: atomic_field >= 2,
            rndr: rndr_field >= 1,
            gic_sysregs: gic_field >= 1,
        }
    }

    /// Enforce required G0 aarch64 profile: EL1 (or EL2), requested granule supported, PAN, and LSE (§6.6).
    pub const fn check_required(self, requested_granule: u32) -> Result<(), MissingArmFeature> {
        if self.current_el != 1 && self.current_el != 2 {
            return Err(MissingArmFeature::InvalidExceptionLevel);
        }
        let granule_ok = match requested_granule {
            GRANULE_4K => self.granule_4k,
            GRANULE_16K => self.granule_16k,
            _ => false,
        };
        if !granule_ok {
            return Err(MissingArmFeature::UnsupportedGranule);
        }
        if !self.pan {
            return Err(MissingArmFeature::Pan);
        }
        if !self.lse {
            return Err(MissingArmFeature::Lse);
        }
        Ok(())
    }
}
