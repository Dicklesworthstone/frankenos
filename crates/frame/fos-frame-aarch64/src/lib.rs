//! `FRM.03` (`fos-whf6d`, plan §§6.4, 6.6, 6.8) — aarch64 Frame early bring-up.
//!
//! Pure safe Rust (`#![no_std]`) owns all ID-register feature decoding (4 KiB / 16 KiB
//! granule, PAN, LSE, RNDR), ACPI (RSDP/XSDT/SPCR/MADT/GTDT/FADT) and FDT/DTB platform
//! discovery + equivalence checking, EL1 translation-table construction and W^X verification,
//! `ESR_EL1` syndrome decoding, entropy conditioning, and `FOS_BOOT:` marker formatting.
//!
//! Narrowly scoped `#[allow(unsafe_code)]` hardware sites live exclusively in `mod hw`,
//! compiled only for freestanding `aarch64-unknown-uefi` targets (admitted in
//! `registries/unsafe-crates.toml` as `fos-frame-aarch64/lib/fos_frame_aarch64`).
#![no_std]
#![deny(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod discovery;
pub mod ecam;
pub mod entropy;
pub mod entry;
pub mod features;
pub mod markers;
pub mod mmu;
pub mod seam;
pub mod smp;
pub mod topology;
pub mod vectors;

#[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
pub mod hw;

/// Safe BSP multicore scheduler coordinator callback invoked after `FOS_CLOCK:cross_cpu`.
/// The numbers are the listed processors with the BSP, and the others that are ready and
/// that are expected. One that is missing leaves a gap in the numbers of the processors.
pub type SmpSchedBspHook = fn(usize, usize, usize, &str, fos_frame_mm::Patience, fn(&str));

/// Boot-time handoff parameters passed by `fos-boot` after `ExitBootServices`.
/// Contains raw firmware entropy. Keep it out of diagnostics and move it once.
pub struct HandoffConfig<'a> {
    pub frames: &'a fos_frame_mm::BootFrames,
    pub attempt: &'a str,
    /// Authenticated fixture bytes only. Never follow the physical addresses inside.
    pub boot: Option<fos_frame_mm::BootInput<'a>>,
    pub requested_granule: u32,
    pub probe_unmapped_vectors: bool,
    pub firmware_seed: Option<[u8; 32]>,
    pub acpi: Option<discovery::PlatformResources>,
    pub dtb: Option<discovery::PlatformResources>,
    /// `FRM.07`: the processors to start, with their stacks
    /// (`docs/spec/smp.md`).
    pub smp: Result<smp::ApPlan, smp::SmpRefusal>,
    /// Page-aligned executable `.text` range `[text_start, text_end)` from the PE/COFF image.
    pub text_start: u64,
    pub text_end: u64,
    pub loader_scratch: &'a fos_frame_mm::LoaderScratch,
    pub disable_hw_rng: bool,
    /// What to do once the guest is ready (`fos-uf3v8`).
    pub after: fos_frame_api::power::AfterReady,
    /// Optional safe secondary-CPU entry override (`NUC.03` `fos-gmu0o.3.2`).
    #[cfg(all(target_arch = "aarch64", target_os = "uefi"))]
    pub ap_entry: Option<extern "C" fn(u64, u64)>,
    /// Optional safe BSP multicore scheduler coordinator invoked after `FOS_CLOCK:cross_cpu`.
    pub smp_sched_bsp: Option<SmpSchedBspHook>,
}
