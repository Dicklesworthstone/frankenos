//! aarch64 system ID register feature decoder and policy checks (plan §§6.6, 6.8).
//! 100% safe Rust.

pub const GRANULE_4K: u32 = 4096;
pub const GRANULE_16K: u32 = 16384;

/// Raw ARMv8 system ID register values sampled at early EL1 bring-up.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawArmIds {
    /// `CurrentEL` register value (EL encoded in bits `[3:2]`).
    pub current_el_raw: u64,
    pub id_aa64mmfr0_el1: u64,
    pub id_aa64mmfr1_el1: u64,
    pub id_aa64isar0_el1: u64,
    pub id_aa64pfr0_el1: u64,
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
