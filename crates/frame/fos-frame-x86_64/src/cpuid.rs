//! x86_64 CPUID feature policy decoder (plan §§6.5, 6.8).
//! 100% safe Rust — exercised both on bare metal and in host/Miri unit tests.

/// Raw CPUID leaf outputs captured at early boot.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RawCpuid {
    pub max_basic_leaf: u32,
    pub leaf1_ecx: u32,
    pub leaf1_edx: u32,
    pub leaf7_ebx: u32,
    pub leaf7_ecx: u32,
    pub max_ext_leaf: u32,
    pub ext1_edx: u32,
    pub ext7_edx: u32,
}

/// Decoded x86_64 architectural feature set (§§6.5, 6.8).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X86Features {
    pub long_mode: bool,
    pub nx: bool,
    pub smep: bool,
    pub smap: bool,
    pub x2apic: bool,
    pub tsc_deadline: bool,
    pub rdrand: bool,
    pub rdseed: bool,
    pub umip: bool,
    pub invtsc: bool,
    pub pcid: bool,
}

/// Required feature refusal reason (fail closed; no degraded boot under §6.8 / `fos-2u1kb`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MissingFeature {
    LongMode,
    Nx,
    Smep,
    Smap,
    X2Apic,
}

impl MissingFeature {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LongMode => "long_mode",
            Self::Nx => "nx",
            Self::Smep => "smep",
            Self::Smap => "smap",
            Self::X2Apic => "x2apic",
        }
    }
}

impl X86Features {
    /// Decode raw CPUID leaves into typed feature flags.
    pub const fn from_raw(raw: RawCpuid) -> Self {
        let has_leaf1 = raw.max_basic_leaf >= 1;
        let has_leaf7 = raw.max_basic_leaf >= 7;
        let has_ext1 = raw.max_ext_leaf >= 0x8000_0001;
        let has_ext7 = raw.max_ext_leaf >= 0x8000_0007;

        Self {
            long_mode: has_ext1 && (raw.ext1_edx & (1 << 29)) != 0,
            nx: has_ext1 && (raw.ext1_edx & (1 << 20)) != 0,
            smep: has_leaf7 && (raw.leaf7_ebx & (1 << 7)) != 0,
            smap: has_leaf7 && (raw.leaf7_ebx & (1 << 20)) != 0,
            x2apic: has_leaf1 && (raw.leaf1_ecx & (1 << 21)) != 0,
            tsc_deadline: has_leaf1 && (raw.leaf1_ecx & (1 << 24)) != 0,
            rdrand: has_leaf1 && (raw.leaf1_ecx & (1 << 30)) != 0,
            rdseed: has_leaf7 && (raw.leaf7_ebx & (1 << 18)) != 0,
            umip: has_leaf7 && (raw.leaf7_ecx & (1 << 2)) != 0,
            invtsc: has_ext7 && (raw.ext7_edx & (1 << 8)) != 0,
            pcid: has_leaf1 && (raw.leaf1_ecx & (1 << 17)) != 0,
        }
    }

    /// Enforce every mandatory G0 x86_64 feature (§§6.5, 6.8).
    /// Returns the first missing required feature in deterministic order.
    pub const fn check_required(self) -> Result<(), MissingFeature> {
        if !self.long_mode {
            return Err(MissingFeature::LongMode);
        }
        if !self.nx {
            return Err(MissingFeature::Nx);
        }
        if !self.smep {
            return Err(MissingFeature::Smep);
        }
        if !self.smap {
            return Err(MissingFeature::Smap);
        }
        if !self.x2apic {
            return Err(MissingFeature::X2Apic);
        }
        Ok(())
    }
}
