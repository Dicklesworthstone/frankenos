//! `FRM.02` (`fos-2u1kb`, plan §§6.4, 6.5, 6.8) — x86_64 Frame early bring-up.
//!
//! Pure safe Rust (`#![no_std]`) owns all CPUID feature-policy decoding, 4-level
//! page-table construction and W^X verification, 64-bit IDT descriptor encoding,
//! canonicality checks, fault-fixup table lookup, first-boot entropy conditioning,
//! and `FOS_BOOT:` marker formatting so every logic layer runs under host unit
//! tests and Miri without touching hardware.
//!
//! Narrowly scoped `#[allow(unsafe_code)]` hardware sites live exclusively in
//! `mod hw`, compiled only for freestanding `x86_64-unknown-uefi` targets
//! (admitted in `registries/unsafe-crates.toml` as `fos-frame-x86_64/lib/fos_frame_x86_64`).
#![no_std]
#![deny(unsafe_code)]
#![deny(clippy::let_underscore_must_use)]

pub mod acpi;
pub mod cpuid;
pub mod ecam;
pub mod entropy;
pub mod entry;
pub mod fb;
pub mod idt;
pub mod markers;
pub mod nmi;
pub mod paging;
pub mod seam;
pub mod smp;
pub mod topology;
pub mod user;

#[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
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
    /// Authenticated data, without execution authority.
    pub boot: Option<fos_frame_mm::BootInput<'a>>,
    /// Optional 32-byte seed collected from UEFI `EFI_RNG_PROTOCOL` before `ExitBootServices`.
    pub firmware_seed: Option<[u8; 32]>,
    /// ACPI RSDP physical address, when supplied by UEFI.
    pub acpi_rsdp: Option<core::num::NonZeroU64>,
    /// The MCFG's ECAM windows, read through the ACPI root before
    /// `ExitBootServices`. None without ACPI or MCFG.
    pub ecam: [Option<fos_frame_pci::Ecam>; fos_frame_pci::MAX_ECAM],
    /// The FADT allows MSI (`acpi::Platform::msi_allowed`). False without
    /// ACPI; then no device interrupt is routed by message.
    pub msi: bool,
    /// The FADT's reset register (`acpi::Platform::reset_port`).
    pub reset: Option<(u16, u8)>,
    /// What to do once the guest is ready (`fos-uf3v8`).
    pub after: fos_frame_api::power::AfterReady,
    /// `FRM.07`: the other processors to start, with the page and stacks
    /// the loader reserved for them, or why none is started.
    pub smp: Result<smp::ApPlan, smp::SmpRefusal>,
    /// Page-aligned executable `.text` range `[text_start, text_end)` from the PE/COFF image.
    pub text_start: u64,
    pub text_end: u64,
    /// The loader's retired input page, checked against the final free pool.
    pub loader_scratch: &'a fos_frame_mm::LoaderScratch,
    /// Optional test knob allowing `fos-boot` to verify entropy refusal even on CPUs with RDRAND.
    pub disable_hw_rng: bool,
    /// Optional UEFI GOP linear framebuffer captured before `ExitBootServices`.
    pub framebuffer: Option<fb::FramebufferInfo>,
    /// Optional safe secondary-CPU entry override (`NUC.03` `fos-gmu0o.3.2`).
    #[cfg(all(target_arch = "x86_64", target_os = "uefi"))]
    pub ap_entry: Option<extern "sysv64" fn(u32, u32)>,
    /// Optional safe BSP multicore scheduler coordinator invoked after `FOS_CLOCK:cross_cpu`.
    pub smp_sched_bsp: Option<SmpSchedBspHook>,
    /// How many NMIs one processor sends another at most, to look for one that
    /// an entry stub cannot take (`fos-n1sn`). Zero sends none.
    pub probe_nmi: u32,
}
